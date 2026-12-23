// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Daniel Cook (cook0001), Matteo Iaccarino, Yan Zhaltkevich, Albert Steinhof, and T2TahoeFixup contributors. All Rights Reserved.

#include "pre_policy.hpp"

#include <string.h>

namespace t2pre {

const DroppedT2Model kDroppedT2Models[kDroppedT2Count] = {
	{ "Mac-937A206F2EE63C01", "j680ap",  0x0B }, // MacBookPro15,1
	{ "Mac-827FB448E656EC26", "j132ap",  0x0C }, // MacBookPro15,2
	{ "Mac-1E7E29AD0135F9BC", "j780ap",  0x07 }, // MacBookPro15,3
	{ "Mac-53FDB3D8DB8CA971", "j213ap",  0x18 }, // MacBookPro15,4
	{ "Mac-E7203C0F68AA0004", "j223ap",  0x3B }, // MacBookPro16,3
	{ "Mac-7BA5B2D9E42DDD94", "j137ap",  0x0A }, // iMacPro1,1
	{ "Mac-827FAC58A8FDFA22", "j140kap", 0x17 }, // MacBookAir8,1
	{ "Mac-226CB3C6A851A671", "j140aap", 0x37 }, // MacBookAir8,2
	{ "Mac-0CFF9C7C2B63DF8D", "j230kap", 0x3F }, // MacBookAir9,1
	{ "Mac-7BA5B2DFE22DDD8C", "j174ap",  0x0E }, // Macmini8,1
};

const TargetT2Profile kTargetT2Profiles[] = {
	{ "j214kap",     0x3E, "MacBookPro16,2" },
	{ "j214ap",      0x1E, "MacBookPro16,2" },
	{ "j152fap",     0x3A, "MacBookPro16,1" },
	{ "j215ap",      0x38, "MacBookPro16,4" },
	{ "j185ap",      0x22, "iMac20,1"       },
	{ "j185fap",     0x23, "iMac20,2"       },
	{ "j160ap",      0x0F, "MacPro7,1"      },
	{ "x86legacyap", 0xF0, "MacBookPro16,2" },
};
const size_t kTargetT2ProfileCount = sizeof(kTargetT2Profiles) / sizeof(kTargetT2Profiles[0]);

const NativeTahoeModel kNativeTahoeModels[] = {
	{ "MacBookPro16,1", "Mac-E1008331FDC96864" },
	{ "MacBookPro16,2", "Mac-5F9802EFE386AA28" },
	{ "MacBookPro16,4", "Mac-A61BADE1FDAD7B05" },
	{ "iMac20,1",       "Mac-CFF7D910A743CAAF" },
	{ "iMac20,2",       "Mac-AF89B6D9451A490B" },
	{ "MacPro7,1",      "Mac-27AD2F918AE68F61" },
};
const size_t kNativeTahoeModelCount = sizeof(kNativeTahoeModels) / sizeof(kNativeTahoeModels[0]);

namespace {

enum class MatchMode : uint8_t {
	ExactOrTrunc,
	ExactOnly,
	DotPrefix,
	SpacePrefix,
	Prefix,
};

struct ProcessPattern {
	const char *name;
	MatchMode mode;
};

// Processes that own live T2 communication, firmware flashing, kernel state,
// or user diagnostics must always observe genuine hardware identity.
constexpr ProcessPattern kExcludedFirmwareProcesses[] = {
	{ "bridgeosupdated",                  MatchMode::ExactOrTrunc },
	{ "bridgeOSUpdate",                   MatchMode::Prefix       },
	{ "bosUpdateProxy",                   MatchMode::ExactOrTrunc },
	{ "bosreporter",                      MatchMode::ExactOrTrunc },
	{ "boswatcher",                       MatchMode::ExactOrTrunc },
	{ "FirmwareUpdateLauncher",           MatchMode::ExactOrTrunc },
	{ "FirmwarePasswordService",          MatchMode::ExactOrTrunc },
	{ "firmwarepasswd",                   MatchMode::ExactOnly    },
	{ "firmwaresyncd",                    MatchMode::ExactOnly    },
	{ "efiupdater",                       MatchMode::ExactOrTrunc },
	{ "com.apple.MobileAccessoryUpdater",  MatchMode::Prefix       },
	{ "remoted",                          MatchMode::ExactOrTrunc },
	{ "eoshostd",                         MatchMode::ExactOrTrunc },
	{ "multiversed",                      MatchMode::ExactOrTrunc },
	{ "xartstorageremoted",               MatchMode::ExactOrTrunc },
	{ "kernel_task",                      MatchMode::ExactOnly    },
	{ "launchd",                          MatchMode::ExactOnly    },
	{ "nvram",                            MatchMode::ExactOnly    },
	{ "ioreg",                            MatchMode::ExactOnly    },
	{ "system_profiler",                  MatchMode::ExactOrTrunc },
};

// Core Software Update, MobileSoftwareUpdate, UpdateBrain, and Stage 1 installer
// daemons that may read both sysctls and T2 Secure Boot NVRAM variables.
// Excludes cryptexd/cryptexctl so background Safari/RSR Cryptex updates on
// Sonoma/Sequoia are never personalized for a spoofed ApBoardID without an
// AppleImage4 BORD hook.
constexpr ProcessPattern kUpdateNvramProcesses[] = {
	{ "softwareupdated",                             MatchMode::ExactOnly    },
	{ "softwareupdate",                              MatchMode::ExactOnly    },
	{ "suhelperd",                                   MatchMode::ExactOnly    },
	{ "com.apple.mobile.softwareupdated",            MatchMode::ExactOnly    },
	{ "SoftwareUpdateNotificationManager",           MatchMode::ExactOrTrunc },
	{ "com.apple.SoftwareUpdateNotificationManager", MatchMode::ExactOrTrunc },
	{ "SoftwareUpdateLauncher",                      MatchMode::ExactOrTrunc },
	{ "com.apple.SoftwareUpdate.",                   MatchMode::DotPrefix    },
	{ "com.apple.MobileSoftwareUpdate.",             MatchMode::DotPrefix    },
	{ "com.apple.NRD.",                              MatchMode::DotPrefix    },
	{ "MobileSoftwareUpdate",                        MatchMode::ExactOrTrunc },
	{ "UpdateBrainService",                          MatchMode::ExactOrTrunc },
	{ "CryptegraftService",                          MatchMode::ExactOrTrunc },
	{ "cryptegraft",                                 MatchMode::ExactOnly    },
	{ "InstallAssistant",                            MatchMode::ExactOrTrunc },
	{ "Install macOS ",                              MatchMode::SpacePrefix  },
	{ "osinstallersetupd",                           MatchMode::ExactOrTrunc },
	{ "OSInstaller",                                 MatchMode::ExactOrTrunc },
	{ "OSISetup",                                    MatchMode::ExactOrTrunc },
	{ "startosinstall",                              MatchMode::ExactOrTrunc },
	{ "OSUpdateAssistant",                           MatchMode::ExactOrTrunc },
	{ "osupdateassistd",                             MatchMode::ExactOrTrunc },
	{ "macOS Update Assistant",                      MatchMode::ExactOrTrunc },
	{ "macOS-Updateassistent",                       MatchMode::ExactOrTrunc },
	{ "system_installd",                             MatchMode::ExactOrTrunc },
	{ "installd",                                    MatchMode::ExactOnly    },
	{ "installer",                                   MatchMode::ExactOnly    },
	{ "bootinstalld",                                MatchMode::ExactOrTrunc },
	{ "CleanupPreparePathService",                   MatchMode::ExactOrTrunc },
	{ "ramrod",                                      MatchMode::ExactOnly    },
	{ "msu_run_update",                              MatchMode::ExactOnly    },
};

// MobileAsset daemons participate in Pallas/Software Update catalog discovery
// via sysctls, but should not receive spoofed NVRAM ApBoardID globally.
constexpr ProcessPattern kSysctlOnlyDiscoveryProcesses[] = {
	{ "mobileassetd",         MatchMode::ExactOnly },
	{ "com.apple.MobileAsset.", MatchMode::DotPrefix },
};

bool isComAppleName(const char *s, size_t len) {
	static constexpr char kPrefix[] = "com.apple.";
	static constexpr size_t kPrefixLen = sizeof(kPrefix) - 1;
	return len >= kPrefixLen && memcmp(s, kPrefix, kPrefixLen) == 0;
}

bool matchesPatternList(const char *procName, const ProcessPattern *patterns, size_t count) {
	if (!procName || procName[0] == '\0')
		return false;

	size_t nameLen = strlen(procName);
	for (size_t i = 0; i < count; ++i) {
		const char *pat = patterns[i].name;
		size_t patLen = strlen(pat);

		switch (patterns[i].mode) {
		case MatchMode::ExactOnly:
			if (nameLen == patLen && memcmp(procName, pat, patLen) == 0)
				return true;
			break;
		case MatchMode::ExactOrTrunc:
			if (nameLen == patLen && memcmp(procName, pat, patLen) == 0)
				return true;
			// XNU proc_name()/proc_selfname() copy p->p_name (32 chars + NUL).
			if (nameLen == 32 && patLen > 32 && memcmp(procName, pat, 32) == 0)
				return true;
			// BSD p_comm truncates at 16 bytes; never truncate com.apple.* to avoid
			// matching unrelated com.apple.Mobile* / com.apple.Softwa* daemons.
			if (nameLen == 16 && patLen > 16 && !isComAppleName(pat, patLen) &&
			    memcmp(procName, pat, 16) == 0) {
				return true;
			}
			break;
		case MatchMode::DotPrefix:
			// Explicit reverse-DNS namespace prefix (e.g. "com.apple.MobileSoftwareUpdate.");
			// matches full names and 32-char p_name, never 16-char "com.apple.Mobile".
			if (nameLen >= patLen && memcmp(procName, pat, patLen) == 0)
				return true;
			break;
		case MatchMode::SpacePrefix:
			// App-bundle title prefix (e.g. "Install macOS "); require a suffix after the space.
			if (nameLen > patLen && memcmp(procName, pat, patLen) == 0)
				return true;
			break;
		case MatchMode::Prefix:
			if (nameLen >= patLen && memcmp(procName, pat, patLen) == 0)
				return true;
			if (nameLen == 32 && patLen > 32 && memcmp(procName, pat, 32) == 0)
				return true;
			if (nameLen == 16 && patLen > 16 && !isComAppleName(pat, patLen) &&
			    memcmp(procName, pat, 16) == 0) {
				return true;
			}
			break;
		}
	}
	return false;
}

size_t trimTrailingNul(const char *s, size_t len) {
	while (len > 0 && s[len - 1] == '\0')
		--len;
	return len;
}

} // namespace

bool iequalsSpan(const char *a, size_t aLen, const char *b, size_t bLen) {
	if (!a || !b || aLen != bLen)
		return false;
	for (size_t i = 0; i < aLen; ++i) {
		if (asciiLower(a[i]) != asciiLower(b[i]))
			return false;
	}
	return true;
}

bool isDroppedApBoardId(uint32_t boardId) {
	for (const auto &entry : kDroppedT2Models) {
		if (entry.apBoardId == boardId)
			return true;
	}
	return false;
}

bool isDroppedBridgeModel(const char *model, size_t len) {
	if (!model || len == 0)
		return false;
	len = trimTrailingNul(model, len);
	if (len == 0)
		return false;
	for (const auto &entry : kDroppedT2Models) {
		if (iequalsSpan(model, len, entry.bridgeModel, strlen(entry.bridgeModel)))
			return true;
	}
	return false;
}

bool isDroppedBoardId(const char *boardId, size_t len) {
	if (!boardId || len == 0)
		return false;
	len = trimTrailingNul(boardId, len);
	if (len == 0)
		return false;
	for (const auto &entry : kDroppedT2Models) {
		if (iequalsSpan(boardId, len, entry.boardId, strlen(entry.boardId)))
			return true;
	}
	return false;
}

bool isNativeTahoeModelAndBoard(const char *model, size_t modelLen, const char *boardId, size_t boardLen) {
	if (!model || !boardId || modelLen == 0 || boardLen == 0)
		return false;
	modelLen = trimTrailingNul(model, modelLen);
	boardLen = trimTrailingNul(boardId, boardLen);
	if (modelLen == 0 || boardLen == 0)
		return false;
	for (size_t i = 0; i < kNativeTahoeModelCount; ++i) {
		const auto &native = kNativeTahoeModels[i];
		if (modelLen == strlen(native.model) && memcmp(model, native.model, modelLen) == 0 &&
		    iequalsSpan(boardId, boardLen, native.boardId, strlen(native.boardId))) {
			return true;
		}
	}
	return false;
}

bool isNativeTahoeModel(const char *model, size_t modelLen) {
	if (!model || modelLen == 0)
		return false;
	modelLen = trimTrailingNul(model, modelLen);
	if (modelLen == 0)
		return false;
	for (size_t i = 0; i < kNativeTahoeModelCount; ++i) {
		const auto &native = kNativeTahoeModels[i];
		if (modelLen == strlen(native.model) && memcmp(model, native.model, modelLen) == 0)
			return true;
	}
	return false;
}

const TargetT2Profile *findTargetProfile(const char *bridgeModel) {
	if (!bridgeModel || bridgeModel[0] == '\0')
		return nullptr;
	size_t len = strlen(bridgeModel);
	for (size_t i = 0; i < kTargetT2ProfileCount; ++i) {
		if (iequalsSpan(bridgeModel, len, kTargetT2Profiles[i].bridgeModel, strlen(kTargetT2Profiles[i].bridgeModel)))
			return &kTargetT2Profiles[i];
	}
	return nullptr;
}

uint32_t resolveTargetApBoardId(const char *bridgeModel) {
	if (const TargetT2Profile *p = findTargetProfile(bridgeModel))
		return p->apBoardId;
	return kDefaultTargetApBoardId;
}

const char *resolveTargetProductModel(const char *bridgeModel) {
	if (const TargetT2Profile *p = findTargetProfile(bridgeModel))
		return p->productModel;
	return kDefaultProductModel;
}

SecureBootNvramVar classifySecureBootNvramKey(const char *key) {
	if (!key || key[0] == '\0')
		return SecureBootNvramVar::None;

	if (key[0] == '9' && key[1] == '4') {
		static constexpr char kSbGuidPrefix[] = "94B73556-2197-4702-82A8-3E1337DAFBFB";
		static constexpr size_t kSbGuidLen = sizeof(kSbGuidPrefix) - 1;
		for (size_t i = 0; i < kSbGuidLen; ++i) {
			if (key[i] == '\0' || asciiLower(key[i]) != asciiLower(kSbGuidPrefix[i]))
				return SecureBootNvramVar::None;
		}
		if (key[kSbGuidLen] != ':')
			return SecureBootNvramVar::None;

		const char *varName = key + kSbGuidLen + 1;
		if (strcmp(varName, "ApBoardID") == 0)
			return SecureBootNvramVar::ApBoardID;
		if (strcmp(varName, "HardwareModel") == 0)
			return SecureBootNvramVar::HardwareModel;
		return SecureBootNvramVar::None;
	}

	if (key[0] == '4' && (key[1] == 'D' || key[1] == 'd')) {
		static constexpr char kVendorGuidPrefix[] = "4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14";
		static constexpr size_t kVendorGuidLen = sizeof(kVendorGuidPrefix) - 1;
		for (size_t i = 0; i < kVendorGuidLen; ++i) {
			if (key[i] == '\0' || asciiLower(key[i]) != asciiLower(kVendorGuidPrefix[i]))
				return SecureBootNvramVar::None;
		}
		if (key[kVendorGuidLen] != ':')
			return SecureBootNvramVar::None;

		const char *varName = key + kVendorGuidLen + 1;
		if (strcmp(varName, "BridgeOSHardwareModel") == 0)
			return SecureBootNvramVar::BridgeOSHardwareModel;
	}

	return SecureBootNvramVar::None;
}

bool isExcludedFirmwareProcess(const char *procName) {
	return matchesPatternList(procName, kExcludedFirmwareProcesses,
	                          sizeof(kExcludedFirmwareProcesses) / sizeof(kExcludedFirmwareProcesses[0]));
}

bool isUpdateSysctlProcess(const char *procName) {
	if (isExcludedFirmwareProcess(procName))
		return false;
	return matchesPatternList(procName, kUpdateNvramProcesses,
	                          sizeof(kUpdateNvramProcesses) / sizeof(kUpdateNvramProcesses[0])) ||
	       matchesPatternList(procName, kSysctlOnlyDiscoveryProcesses,
	                          sizeof(kSysctlOnlyDiscoveryProcesses) / sizeof(kSysctlOnlyDiscoveryProcesses[0]));
}

bool isUpdateNvramProcess(const char *procName) {
	if (isExcludedFirmwareProcess(procName))
		return false;
	return matchesPatternList(procName, kUpdateNvramProcesses,
	                          sizeof(kUpdateNvramProcesses) / sizeof(kUpdateNvramProcesses[0]));
}

} // namespace t2pre
