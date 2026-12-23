// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Daniel Cook (cook0001), Matteo Iaccarino, Yan Zhaltkevich, Albert Steinhof, and T2TahoeFixup contributors. All Rights Reserved.

#include "pre_hooks.hpp"
#include "pre_config.hpp"
#include "pre_policy.hpp"

#include <libkern/c++/OSData.h>
#include <libkern/c++/OSObject.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSSymbol.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#include <stdint.h>
#include <string.h>

namespace t2pre {

namespace {

using t_sysctlHandler = int (*)(struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req);
using t_copyPropertyWithGUIDAndName = OSObject *(*)(const void *self, const uint8_t *guid, const char *name);
using t_efiNvramCopyProperty2 = OSObject *(*)(const void *self, const OSSymbol *aKey, bool bypassPermission);
using t_efiNvramCopyProperty1 = OSObject *(*)(const void *self, const OSSymbol *aKey);

// RFC 4122 big-endian bytes matching XNU IODTNVRAM's uuid_parse().
constexpr uint8_t kAppleSecureBootGuid[16] = {
	0x94, 0xB7, 0x35, 0x56, 0x21, 0x97, 0x47, 0x02,
	0x82, 0xA8, 0x3E, 0x13, 0x37, 0xDA, 0xFB, 0xFB
};
constexpr uint8_t kAppleVendorGuid[16] = {
	0x4D, 0x1E, 0xDE, 0x05, 0x38, 0xC7, 0x4A, 0x6A,
	0x9C, 0xC6, 0x4B, 0xCC, 0xA8, 0xB3, 0x8C, 0x14
};

constexpr int32_t kPolicyGateUnknown = 0;
constexpr int32_t kPolicyGateAllowed = 1;
constexpr int32_t kPolicyGateBlocked = 2;

sysctl_oid *vmmPresentOid = nullptr;
sysctl_oid *hwModelOid = nullptr;
sysctl_oid *hwTargetOid = nullptr;

t_sysctlHandler orgVmmPresentHandler = nullptr;
t_sysctlHandler orgHwGenericHandler = nullptr;
t_sysctlHandler orgHwModelHandler = nullptr;
t_sysctlHandler orgHwTargetHandler = nullptr;

t_copyPropertyWithGUIDAndName orgCopyPropertyWithGUIDAndName = nullptr;
t_efiNvramCopyProperty2 orgEfiNvramCopyProperty2 = nullptr;
t_efiNvramCopyProperty1 orgEfiNvramCopyProperty1 = nullptr;

// Persistent kext-owned spoof objects so AppleEFINVRAM::getProperty() callers
// (which call release() immediately on copyProperty()'s return value) never hit UAF.
OSData *sSpoofApBoardData[5] {};     // slots 0..3 -> 1..4 bytes, slot 4 -> 8 bytes
OSData *sSpoofModelData[2][2] {};    // [uppercase][hadTrailingNul]
OSString *sSpoofModelString[2] {};   // [uppercase]
const OSSymbol *sSecureBootPolicyKey = nullptr;
int32_t sSecureBootPolicyGate = kPolicyGateUnknown;
bool sLoggedPolicyAbsent = false;

sysctl_oid *scanOidList(sysctl_oid_list *list, const char *name) {
	if (!list || !name)
		return nullptr;
	for (sysctl_oid *oid = SLIST_FIRST(list); oid != nullptr; oid = SLIST_NEXT(oid, oid_link)) {
		if (oid->oid_number == INT32_MIN)
			continue;
		if (oid->oid_name && strcmp(oid->oid_name, name) == 0)
			return oid;
	}
	return nullptr;
}

sysctl_oid *findChildOid(sysctl_oid_list *list, const char *name) {
	if (!list || !name)
		return nullptr;

	if (sysctl_oid *match = scanOidList(list, name))
		return match;

	// XNU chains dynamically registered OIDs under sentinel nodes (oid_number == INT32_MIN).
	for (sysctl_oid *oid = SLIST_FIRST(list); oid != nullptr; oid = SLIST_NEXT(oid, oid_link)) {
		if (oid->oid_number == INT32_MIN && oid->oid_arg1) {
			if (sysctl_oid *match = scanOidList(static_cast<sysctl_oid_list *>(oid->oid_arg1), name))
				return match;
		}
	}
	return nullptr;
}

sysctl_oid *findSysctlOid(KernelPatcher &patcher, const char *parentName, const char *childName) {
	auto *root = reinterpret_cast<sysctl_oid_list *>(patcher.solveSymbol(KernelPatcher::KernelID, "_sysctl__children"));
	if (!root) {
		patcher.clearError();
		return nullptr;
	}

	sysctl_oid *parent = findChildOid(root, parentName);
	if (!parent || (parent->oid_kind & CTLTYPE) != CTLTYPE_NODE)
		return nullptr;

	return findChildOid(static_cast<sysctl_oid_list *>(parent->oid_arg1), childName);
}

bool getCallerProcessName(sysctl_req *req, char *buf, size_t size, int *outPid) {
	if (!req || !req->p || !buf || size == 0)
		return false;
	int pid = proc_pid(req->p);
	if (outPid)
		*outPid = pid;
	buf[0] = '\0';
	proc_name(pid, buf, static_cast<int>(size));
	buf[size - 1] = '\0';
	return buf[0] != '\0';
}

bool isCallerUpdateSysctl(sysctl_req *req, char *procName, size_t size, int *outPid) {
	if (!req || !req->p || state.isDormant || state.noSysctl)
		return false;
	return getCallerProcessName(req, procName, size, outPid) && isUpdateSysctlProcess(procName);
}

int sysctlVmmPresent(struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req) {
	if (req && req->newptr != 0)
		return orgVmmPresentHandler ? orgVmmPresentHandler(oidp, arg1, arg2, req) : EPERM;

	if (oidp == vmmPresentOid) {
		char procName[64] {};
		int pid = 0;
		if (isCallerUpdateSysctl(req, procName, sizeof(procName), &pid)) {
			SYSLOG_COND(state.isDebug, "t2pre", "sysctl kern.hv_vmm_present (%s[%d]) -> 1", procName, pid);
			int32_t v = 1;
			return SYSCTL_OUT(req, &v, sizeof(v));
		}
	}

	if (orgVmmPresentHandler)
		return orgVmmPresentHandler(oidp, arg1, arg2, req);

	if (req) {
		int32_t v = 0;
		return SYSCTL_OUT(req, &v, sizeof(v));
	}
	return EINVAL;
}

int respondUpdateSysctlString(struct sysctl_oid *oidp, void *arg1, int arg2,
                              struct sysctl_req *req, t_sysctlHandler fallback) {
	if (req && req->newptr != 0)
		return fallback ? fallback(oidp, arg1, arg2, req) : EPERM;

	if (oidp == hwModelOid || (oidp == hwTargetOid && !state.noHwTarget)) {
		char procName[64] {};
		int pid = 0;
		if (isCallerUpdateSysctl(req, procName, sizeof(procName), &pid)) {
			const char *reply = (oidp == hwModelOid) ? state.activeProductModel : state.activeBridgeModel;
			SYSLOG_COND(state.isDebug, "t2pre", "sysctl %s (%s[%d]) -> %s",
			            oidp == hwModelOid ? "hw.model" : "hw.target", procName, pid, reply);
			return SYSCTL_OUT(req, reply, strlen(reply) + 1);
		}
	}

	return fallback ? fallback(oidp, arg1, arg2, req) : EINVAL;
}

int sysctlHwGeneric(struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req) {
	return respondUpdateSysctlString(oidp, arg1, arg2, req, orgHwGenericHandler);
}

int sysctlHwModel(struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req) {
	return respondUpdateSysctlString(oidp, arg1, arg2, req, orgHwModelHandler);
}

int sysctlHwTarget(struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req) {
	return respondUpdateSysctlString(oidp, arg1, arg2, req, orgHwTargetHandler);
}

template <typename Fn>
Fn routeSysctlHandler(KernelPatcher &patcher, Fn targetHandler, Fn hookHandler) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
	auto orig = patcher.routeFunction(reinterpret_cast<mach_vm_address_t>(targetHandler),
	                                  reinterpret_cast<mach_vm_address_t>(hookHandler),
	                                  true, true, true);
#pragma clang diagnostic pop
	if (!orig || patcher.getError() != KernelPatcher::Error::NoError) {
		patcher.clearError();
		return nullptr;
	}
	return reinterpret_cast<Fn>(orig);
}

template <typename T>
LIBKERN_RETURNS_NOT_RETAINED T *publishCachedObject(T **slot, LIBKERN_CONSUMED T *fresh) {
	if (!fresh)
		return nullptr;
	T *expected = nullptr;
	if (__atomic_compare_exchange_n(slot, &expected, fresh, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
#ifdef __clang_analyzer__
		*slot = fresh;
#endif
		return fresh;
	}
	fresh->release();
	return expected;
}

LIBKERN_RETURNS_NOT_RETAINED OSData *getCachedSpoofApBoardData(uint32_t targetBoardId, unsigned int outLen) {
	size_t idx = 0;
	if (outLen >= 1 && outLen <= sizeof(uint32_t))
		idx = outLen - 1;
	else if (outLen == sizeof(uint64_t))
		idx = 4;
	else
		return nullptr;

	if (OSData *cached = __atomic_load_n(&sSpoofApBoardData[idx], __ATOMIC_ACQUIRE))
		return cached;

	uint64_t leVal = targetBoardId;
	return publishCachedObject(&sSpoofApBoardData[idx], OSData::withBytes(&leVal, outLen));
}

LIBKERN_RETURNS_NOT_RETAINED OSObject *getCachedSpoofModel(bool uppercase, bool isData, bool hadTrailingNul) {
	size_t caseIdx = uppercase ? 1U : 0U;
	if (isData) {
		size_t nulIdx = hadTrailingNul ? 1U : 0U;
		if (OSData *cached = __atomic_load_n(&sSpoofModelData[caseIdx][nulIdx], __ATOMIC_ACQUIRE))
			return cached;
	} else {
		if (OSString *cached = __atomic_load_n(&sSpoofModelString[caseIdx], __ATOMIC_ACQUIRE))
			return cached;
	}

	char modelBuf[sizeof(state.activeBridgeModel)] {};
	size_t len = strlcpy(modelBuf, state.activeBridgeModel, sizeof(modelBuf));
	if (len >= sizeof(modelBuf))
		len = sizeof(modelBuf) - 1;
	if (uppercase) {
		for (size_t i = 0; i < len; ++i) {
			if (modelBuf[i] >= 'a' && modelBuf[i] <= 'z')
				modelBuf[i] = static_cast<char>(modelBuf[i] - ('a' - 'A'));
		}
	}

	if (isData) {
		size_t nulIdx = hadTrailingNul ? 1U : 0U;
		unsigned int outLen = static_cast<unsigned int>(len + (hadTrailingNul ? 1U : 0U));
		return publishCachedObject(&sSpoofModelData[caseIdx][nulIdx], OSData::withBytes(modelBuf, outLen));
	}

	return publishCachedObject(&sSpoofModelString[caseIdx], OSString::withCString(modelBuf));
}

LIBKERN_RETURNS_NOT_RETAINED const OSSymbol *getSecureBootPolicyKey() {
	if (const OSSymbol *cached = __atomic_load_n(&sSecureBootPolicyKey, __ATOMIC_ACQUIRE))
		return cached;
	return publishCachedObject(
		&sSecureBootPolicyKey,
		OSSymbol::withCStringNoCopy("94B73556-2197-4702-82A8-3E1337DAFBFB:AppleSecureBootPolicy"));
}

bool publishSecureBootPolicyDecision(int32_t decision) {
	int32_t expected = kPolicyGateUnknown;
	return __atomic_compare_exchange_n(&sSecureBootPolicyGate, &expected, decision,
	                                   false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE);
}

// Always fail closed if AppleSecureBootPolicy is absent or not 0x00, even under
// -t2preforce, so Medium/Full Security never receives a mismatched ApBoardID.
// Avoid latching kPolicyGateBlocked on a null lookup so an early-boot read before
// NVRAM populates AppleSecureBootPolicy cannot permanently disable spoofing.
bool evaluateSecureBootPolicyObject(LIBKERN_CONSUMED OSObject *policyObj) {
	if (!policyObj) {
		bool expected = false;
		if (__atomic_compare_exchange_n(&sLoggedPolicyAbsent, &expected, true,
		                                false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
			SYSLOG("t2pre", "AppleSecureBootPolicy absent; failing closed until readable");
		}
		return false;
	}

	uint32_t policy = UINT32_MAX;
	bool parsed = false;
	if (auto *policyData = OSDynamicCast(OSData, policyObj)) {
		unsigned int len = policyData->getLength();
		if (len >= 1 && len <= sizeof(uint32_t)) {
			policy = 0;
			memcpy(&policy, policyData->getBytesNoCopy(), len);
			parsed = true;
		}
	}
	policyObj->release();

	if (parsed && policy == 0U) {
		if (publishSecureBootPolicyDecision(kPolicyGateAllowed))
			SYSLOG("t2pre", "AppleSecureBootPolicy=0x00 (No Security); NVRAM identity spoof active");
		return __atomic_load_n(&sSecureBootPolicyGate, __ATOMIC_ACQUIRE) == kPolicyGateAllowed;
	}

	if (publishSecureBootPolicyDecision(kPolicyGateBlocked)) {
		SYSLOG("t2pre", "AppleSecureBootPolicy=0x%x (requires No Security 0x00); NVRAM identity spoof disabled",
		       policy);
	}
	return __atomic_load_n(&sSecureBootPolicyGate, __ATOMIC_ACQUIRE) == kPolicyGateAllowed;
}

bool isEfiSecureBootPolicySafe2(const void *self) {
	int32_t gate = __atomic_load_n(&sSecureBootPolicyGate, __ATOMIC_ACQUIRE);
	if (gate != kPolicyGateUnknown)
		return gate == kPolicyGateAllowed;

	const OSSymbol *policyKey = getSecureBootPolicyKey();
	if (!policyKey || !orgEfiNvramCopyProperty2)
		return false;
	return evaluateSecureBootPolicyObject(orgEfiNvramCopyProperty2(self, policyKey, true));
}

bool isEfiSecureBootPolicySafe1(const void *self) {
	int32_t gate = __atomic_load_n(&sSecureBootPolicyGate, __ATOMIC_ACQUIRE);
	if (gate != kPolicyGateUnknown)
		return gate == kPolicyGateAllowed;

	const OSSymbol *policyKey = getSecureBootPolicyKey();
	if (!policyKey || !orgEfiNvramCopyProperty1)
		return false;
	return evaluateSecureBootPolicyObject(orgEfiNvramCopyProperty1(self, policyKey));
}

bool isDtSecureBootPolicySafe(const void *self) {
	int32_t gate = __atomic_load_n(&sSecureBootPolicyGate, __ATOMIC_ACQUIRE);
	if (gate != kPolicyGateUnknown)
		return gate == kPolicyGateAllowed;

	if (!orgCopyPropertyWithGUIDAndName)
		return false;
	return evaluateSecureBootPolicyObject(
		orgCopyPropertyWithGUIDAndName(self, kAppleSecureBootGuid, "AppleSecureBootPolicy"));
}

const char *nvramVarLabel(SecureBootNvramVar var) {
	switch (var) {
	case SecureBootNvramVar::ApBoardID:
		return "ApBoardID";
	case SecureBootNvramVar::HardwareModel:
		return "HardwareModel";
	case SecureBootNvramVar::BridgeOSHardwareModel:
		return "BridgeOSHardwareModel";
	case SecureBootNvramVar::None:
	default:
		return "unknown";
	}
}

LIBKERN_RETURNS_RETAINED OSObject *spoofApBoardIdObject(LIBKERN_CONSUMED OSObject *orig, const char *procName,
                                                        const char *sourceTag) {
	if (!orig)
		return nullptr;

	auto *origData = OSDynamicCast(OSData, orig);
	if (!origData)
		return orig;

	unsigned int origLen = origData->getLength();
	if (origLen == 0 || (origLen > sizeof(uint32_t) && origLen != sizeof(uint64_t)))
		return orig;

	uint64_t realBoardId = 0;
	memcpy(&realBoardId, origData->getBytesNoCopy(), origLen);

	if (!state.isForced && (realBoardId > UINT32_MAX || !isDroppedApBoardId(static_cast<uint32_t>(realBoardId))))
		return orig;

	uint32_t targetBoardId = state.activeApBoardId;
	if (realBoardId == targetBoardId)
		return orig;

	unsigned int outLen = origLen;
	if (outLen < sizeof(uint32_t) && (targetBoardId >> (outLen * 8)) != 0)
		outLen = sizeof(uint32_t);

	OSData *cached = getCachedSpoofApBoardData(targetBoardId, outLen);
	if (!cached)
		return orig;

	SYSLOG("t2pre", "%s ApBoardID (%s): 0x%02llx -> 0x%02x (%s, %u bytes)",
	       sourceTag, procName, static_cast<unsigned long long>(realBoardId),
	       targetBoardId, state.activeBridgeModel, outLen);
	cached->retain();
	orig->release();
	return cached;
}

LIBKERN_RETURNS_RETAINED OSObject *spoofHardwareModelObject(LIBKERN_CONSUMED OSObject *orig, const char *procName,
                                                            const char *sourceTag, const char *varTag, bool uppercase) {
	if (!orig)
		return nullptr;

	const char *realStr = nullptr;
	size_t realLen = 0;
	bool isData = false;
	bool hadTrailingNul = false;

	if (auto *origData = OSDynamicCast(OSData, orig)) {
		unsigned int rawLen = origData->getLength();
		if (rawLen == 0 || rawLen > 64)
			return orig;
		realStr = static_cast<const char *>(origData->getBytesNoCopy());
		realLen = rawLen;
		hadTrailingNul = (realStr[rawLen - 1] == '\0');
		while (realLen > 0 && realStr[realLen - 1] == '\0')
			--realLen;
		isData = true;
	} else if (auto *origStr = OSDynamicCast(OSString, orig)) {
		realStr = origStr->getCStringNoCopy();
		realLen = origStr->getLength();
	} else {
		return orig;
	}

	if (!realStr || realLen == 0)
		return orig;
	if (!state.isForced && !isDroppedBridgeModel(realStr, realLen))
		return orig;
	if (iequalsSpan(realStr, realLen, state.activeBridgeModel, strlen(state.activeBridgeModel)))
		return orig;

	OSObject *cached = getCachedSpoofModel(uppercase, isData, hadTrailingNul);
	if (!cached)
		return orig;

	SYSLOG("t2pre", "%s %s (%s): %.*s -> %s",
	       sourceTag, varTag, procName, static_cast<int>(realLen), realStr, state.activeBridgeModel);
	cached->retain();
	orig->release();
	return cached;
}

LIBKERN_RETURNS_RETAINED OSObject *applyNvramSpoof(LIBKERN_CONSUMED OSObject *orig, const char *procName,
                                                   const char *sourceTag, SecureBootNvramVar var) {
	if (var == SecureBootNvramVar::ApBoardID)
		return spoofApBoardIdObject(orig, procName, sourceTag);
	if (var == SecureBootNvramVar::BridgeOSHardwareModel)
		return spoofHardwareModelObject(orig, procName, sourceTag, "BridgeOSHardwareModel", true);
	return spoofHardwareModelObject(orig, procName, sourceTag, "HardwareModel", false);
}

void logUnmatchedNvramRead(const char *sourceTag, SecureBootNvramVar var, const char *procName) {
	if (!state.isDebug || !procName || procName[0] == '\0' || strcmp(procName, "kernel_task") == 0)
		return;
	SYSLOG("t2pre", "%s %s (pass-through proc=%s)", sourceTag, nvramVarLabel(var), procName);
}

__attribute__((noinline)) LIBKERN_RETURNS_RETAINED OSObject *copySpoofedDtNvramVar(const void *self, const uint8_t *guid,
                                                                                   const char *name, SecureBootNvramVar var) {
	char procName[64] {};
	proc_selfname(procName, sizeof(procName));
	procName[sizeof(procName) - 1] = '\0';
	if (!isUpdateNvramProcess(procName)) {
		logUnmatchedNvramRead("IODTNVRAM", var, procName);
		return orgCopyPropertyWithGUIDAndName(self, guid, name);
	}
	if (!isDtSecureBootPolicySafe(self))
		return orgCopyPropertyWithGUIDAndName(self, guid, name);

	return applyNvramSpoof(orgCopyPropertyWithGUIDAndName(self, guid, name), procName, "IODTNVRAM", var);
}

LIBKERN_RETURNS_RETAINED OSObject *hookCopyPropertyWithGUIDAndName(const void *self, const uint8_t *guid, const char *name) {
	if (!orgCopyPropertyWithGUIDAndName)
		return nullptr;

	if (state.isDormant || state.isNativeSupported || state.noNvram || !guid || !name)
		return orgCopyPropertyWithGUIDAndName(self, guid, name);

	if (memcmp(guid, kAppleSecureBootGuid, sizeof(kAppleSecureBootGuid)) == 0) {
		if (strcmp(name, "ApBoardID") == 0)
			return copySpoofedDtNvramVar(self, guid, name, SecureBootNvramVar::ApBoardID);
		if (strcmp(name, "HardwareModel") == 0)
			return copySpoofedDtNvramVar(self, guid, name, SecureBootNvramVar::HardwareModel);
	} else if (memcmp(guid, kAppleVendorGuid, sizeof(kAppleVendorGuid)) == 0) {
		if (strcmp(name, "BridgeOSHardwareModel") == 0)
			return copySpoofedDtNvramVar(self, guid, name, SecureBootNvramVar::BridgeOSHardwareModel);
	}

	return orgCopyPropertyWithGUIDAndName(self, guid, name);
}

__attribute__((noinline)) LIBKERN_RETURNS_RETAINED OSObject *copySpoofedEfiNvramVar2(const void *self, const OSSymbol *aKey,
                                                                                     bool bypassPermission, SecureBootNvramVar var) {
	char procName[64] {};
	proc_selfname(procName, sizeof(procName));
	procName[sizeof(procName) - 1] = '\0';
	if (!isUpdateNvramProcess(procName)) {
		logUnmatchedNvramRead("AppleEFINVRAM", var, procName);
		return orgEfiNvramCopyProperty2(self, aKey, bypassPermission);
	}
	if (!isEfiSecureBootPolicySafe2(self))
		return orgEfiNvramCopyProperty2(self, aKey, bypassPermission);

	return applyNvramSpoof(orgEfiNvramCopyProperty2(self, aKey, bypassPermission), procName, "AppleEFINVRAM", var);
}

LIBKERN_RETURNS_RETAINED OSObject *hookEfiNvramCopyProperty2(const void *self, const OSSymbol *aKey, bool bypassPermission) {
	if (!orgEfiNvramCopyProperty2)
		return nullptr;

	if (state.isDormant || state.isNativeSupported || state.noNvram || !aKey)
		return orgEfiNvramCopyProperty2(self, aKey, bypassPermission);

	SecureBootNvramVar var = classifySecureBootNvramKey(aKey->getCStringNoCopy());
	if (var == SecureBootNvramVar::None)
		return orgEfiNvramCopyProperty2(self, aKey, bypassPermission);

	return copySpoofedEfiNvramVar2(self, aKey, bypassPermission, var);
}

__attribute__((noinline)) LIBKERN_RETURNS_RETAINED OSObject *copySpoofedEfiNvramVar1(const void *self, const OSSymbol *aKey,
                                                                                     SecureBootNvramVar var) {
	char procName[64] {};
	proc_selfname(procName, sizeof(procName));
	procName[sizeof(procName) - 1] = '\0';
	if (!isUpdateNvramProcess(procName)) {
		logUnmatchedNvramRead("AppleEFINVRAM(1)", var, procName);
		return orgEfiNvramCopyProperty1(self, aKey);
	}
	if (!isEfiSecureBootPolicySafe1(self))
		return orgEfiNvramCopyProperty1(self, aKey);

	return applyNvramSpoof(orgEfiNvramCopyProperty1(self, aKey), procName, "AppleEFINVRAM(1)", var);
}

LIBKERN_RETURNS_RETAINED OSObject *hookEfiNvramCopyProperty1(const void *self, const OSSymbol *aKey) {
	if (!orgEfiNvramCopyProperty1)
		return nullptr;

	if (state.isDormant || state.isNativeSupported || state.noNvram || !aKey)
		return orgEfiNvramCopyProperty1(self, aKey);

	SecureBootNvramVar var = classifySecureBootNvramKey(aKey->getCStringNoCopy());
	if (var == SecureBootNvramVar::None)
		return orgEfiNvramCopyProperty1(self, aKey);

	return copySpoofedEfiNvramVar1(self, aKey, var);
}

} // namespace

bool installSysctlHooks(KernelPatcher &patcher) {
	if (state.noSysctl) {
		SYSLOG("t2pre", "Sysctl hooks disabled via -t2pre-nosysctl");
		return true;
	}

	sysctl_oid *vmmOid = findSysctlOid(patcher, "kern", "hv_vmm_present");
	if (!vmmOid || !vmmOid->oid_handler) {
		SYSLOG("t2pre", "kern.hv_vmm_present OID unavailable; staying dormant");
		state.isDormant = true;
		return false;
	}

	vmmPresentOid = vmmOid;
	orgVmmPresentHandler = routeSysctlHandler(patcher, vmmOid->oid_handler, sysctlVmmPresent);
	if (!orgVmmPresentHandler) {
		vmmPresentOid = nullptr;
		SYSLOG("t2pre", "Failed to route kern.hv_vmm_present; staying dormant");
		state.isDormant = true;
		return false;
	}
	SYSLOG("t2pre", "Hooked kern.hv_vmm_present");

	hwModelOid = findSysctlOid(patcher, "hw", "model");
	hwTargetOid = findSysctlOid(patcher, "hw", "target");

	if (!hwModelOid || !hwModelOid->oid_handler) {
		SYSLOG("t2pre", "hw.model OID unavailable");
		return true;
	}

	t_sysctlHandler modelHandler = hwModelOid->oid_handler;
	t_sysctlHandler targetHandler = hwTargetOid ? hwTargetOid->oid_handler : nullptr;

	if (modelHandler == targetHandler) {
		orgHwGenericHandler = routeSysctlHandler(patcher, modelHandler, sysctlHwGeneric);
		if (orgHwGenericHandler) {
			SYSLOG("t2pre", "Hooked shared sysctl handler for hw.model and hw.target");
		} else {
			SYSLOG("t2pre", "Failed to route shared sysctl handler for hw.model/hw.target");
		}
		return true;
	}

	orgHwModelHandler = routeSysctlHandler(patcher, modelHandler, sysctlHwModel);
	if (!orgHwModelHandler)
		SYSLOG("t2pre", "Failed to route hw.model sysctl handler");

	if (targetHandler && !state.noHwTarget) {
		orgHwTargetHandler = routeSysctlHandler(patcher, targetHandler, sysctlHwTarget);
		if (!orgHwTargetHandler)
			SYSLOG("t2pre", "Failed to route hw.target sysctl handler");
	}

	SYSLOG("t2pre", "Hooked hw.model=%s hw.target=%s",
	       orgHwModelHandler ? "ok" : "fail",
	       state.noHwTarget ? "disabled" : (orgHwTargetHandler ? "ok" : "absent/fail"));
	return true;
}

void hookEfiNvramSymbols(KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
	if (state.noNvram || state.isNativeSupported || state.isDormant ||
	    orgEfiNvramCopyProperty2 || orgEfiNvramCopyProperty1) {
		return;
	}

	KernelPatcher::RouteRequest req2(
		"__ZNK13AppleEFINVRAM12copyPropertyEPK8OSSymbolb",
		hookEfiNvramCopyProperty2,
		orgEfiNvramCopyProperty2);
	if (patcher.routeMultiple(index, &req2, 1, address, size)) {
		SYSLOG("t2pre", "Hooked AppleEFINVRAM::copyProperty(OSSymbol*, bool) (id=%zu, ApBoardID=0x%02x, model=%s)",
		       index, state.activeApBoardId, state.activeBridgeModel);
		return;
	}
	patcher.clearError();
	orgEfiNvramCopyProperty2 = nullptr;

	KernelPatcher::RouteRequest req1(
		"__ZNK13AppleEFINVRAM12copyPropertyEPK8OSSymbol",
		hookEfiNvramCopyProperty1,
		orgEfiNvramCopyProperty1);
	if (patcher.routeMultiple(index, &req1, 1, address, size)) {
		SYSLOG("t2pre", "Hooked AppleEFINVRAM::copyProperty(OSSymbol*) fallback (id=%zu, ApBoardID=0x%02x, model=%s)",
		       index, state.activeApBoardId, state.activeBridgeModel);
		return;
	}
	if (index != KernelPatcher::KernelID) {
		SYSLOG("t2pre", "Failed to hook AppleEFINVRAM::copyProperty in kext (%d)", patcher.getError());
	}
	patcher.clearError();
	orgEfiNvramCopyProperty1 = nullptr;
}

void installNvramHooks(KernelPatcher &patcher) {
	if (state.noNvram) {
		SYSLOG("t2pre", "NVRAM hooks disabled via -t2pre-nonvram");
		return;
	}

	hookEfiNvramSymbols(patcher, KernelPatcher::KernelID);

	KernelPatcher::RouteRequest req(
		"__ZNK9IODTNVRAM27copyPropertyWithGUIDAndNameEPKhPKc",
		hookCopyPropertyWithGUIDAndName,
		orgCopyPropertyWithGUIDAndName);
	if (patcher.routeMultiple(KernelPatcher::KernelID, &req, 1)) {
		SYSLOG("t2pre", "Hooked IODTNVRAM::copyPropertyWithGUIDAndName (ApBoardID=0x%02x, model=%s)",
		       state.activeApBoardId, state.activeBridgeModel);
	} else {
		SYSLOG("t2pre", "Failed to hook IODTNVRAM::copyPropertyWithGUIDAndName (%d)", patcher.getError());
		patcher.clearError();
		orgCopyPropertyWithGUIDAndName = nullptr;
	}
}

} // namespace t2pre
