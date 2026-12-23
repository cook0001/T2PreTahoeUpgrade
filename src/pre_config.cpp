// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Daniel Cook (cook0001), Matteo Iaccarino, Yan Zhaltkevich, Albert Steinhof, and T2TahoeFixup contributors. All Rights Reserved.

#include "pre_config.hpp"
#include "pre_policy.hpp"

#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IORegistryEntry.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSString.h>
#include <pexpert/pexpert.h>
#include <string.h>

extern "C" EXPORT const char *const kPreDroppedBoardIds[] = {
	"Mac-937A206F2EE63C01", // MacBookPro15,1
	"Mac-827FB448E656EC26", // MacBookPro15,2
	"Mac-1E7E29AD0135F9BC", // MacBookPro15,3
	"Mac-53FDB3D8DB8CA971", // MacBookPro15,4
	"Mac-E7203C0F68AA0004", // MacBookPro16,3
	"Mac-7BA5B2D9E42DDD94", // iMacPro1,1
	"Mac-827FAC58A8FDFA22", // MacBookAir8,1
	"Mac-226CB3C6A851A671", // MacBookAir8,2
	"Mac-0CFF9C7C2B63DF8D", // MacBookAir9,1
	"Mac-7BA5B2DFE22DDD8C", // Macmini8,1
	nullptr
};

extern "C" EXPORT const char *const kPreDroppedBridgeModels[] = {
	"j680ap",
	"j132ap",
	"j780ap",
	"j213ap",
	"j223ap",
	"j137ap",
	"j140kap",
	"j140aap",
	"j230kap",
	"j174ap",
	nullptr
};

namespace t2pre {

PreUpgradeState state {
	"j214kap",              // activeBridgeModel
	"MacBookPro16,2",       // activeProductModel
	kDefaultTargetApBoardId,// activeApBoardId
	false,                  // isDebug
	false,                  // isForced
	false,                  // isDormant
	false,                  // isNativeSupported
	false,                  // hasT2Coprocessor
	false,                  // noSysctl
	false,                  // noNvram
	false                   // noHwTarget
};

namespace {

constexpr uint32_t kT2CoprocessorVersion = 0x20000U;

bool hasBootFlag(const char *arg) {
	char dummy[8] {};
	return PE_parse_boot_argn(arg, dummy, sizeof(dummy));
}

bool detectT2Coprocessor() {
	IORegistryEntry *platform = IORegistryEntry::fromPath("/efi/platform", gIODTPlane);
	if (!platform)
		return false;

	bool foundT2 = false;
	if (OSObject *obj = platform->copyProperty("apple-coprocessor-version")) {
		uint64_t val = 0;
		if (auto *num = OSDynamicCast(OSNumber, obj)) {
			val = num->unsigned64BitValue();
		} else if (auto *data = OSDynamicCast(OSData, obj)) {
			unsigned int len = data->getLength();
			if (len > 0 && len <= sizeof(val))
				memcpy(&val, data->getBytesNoCopy(), len);
		}
		foundT2 = (val == kT2CoprocessorVersion);
		obj->release();
	}

	platform->release();
	return foundT2;
}

bool inspectDroppedT2FirmwareIdentity() {
	IORegistryEntry *options = IORegistryEntry::fromPath("/options", gIODTPlane);
	if (!options)
		return false;

	bool dropped = false;

	if (OSObject *apBoardObj = options->copyProperty("94B73556-2197-4702-82A8-3E1337DAFBFB:ApBoardID")) {
		if (auto *apBoardData = OSDynamicCast(OSData, apBoardObj)) {
			unsigned int len = apBoardData->getLength();
			if (len > 0 && len <= sizeof(uint32_t)) {
				uint32_t boardId = 0;
				memcpy(&boardId, apBoardData->getBytesNoCopy(), len);
				if (isDroppedApBoardId(boardId)) {
					dropped = true;
					SYSLOG("t2pre", "Detected dropped T2 firmware ApBoardID 0x%02x", boardId);
				}
			}
		}
		apBoardObj->release();
	}

	if (!dropped) {
		if (OSObject *hwModelObj = options->copyProperty("94B73556-2197-4702-82A8-3E1337DAFBFB:HardwareModel")) {
			const char *bytes = nullptr;
			size_t len = 0;
			if (auto *hwData = OSDynamicCast(OSData, hwModelObj)) {
				bytes = static_cast<const char *>(hwData->getBytesNoCopy());
				len = hwData->getLength();
			} else if (auto *hwStr = OSDynamicCast(OSString, hwModelObj)) {
				bytes = hwStr->getCStringNoCopy();
				len = hwStr->getLength();
			}
			if (bytes && len > 0 && isDroppedBridgeModel(bytes, len)) {
				dropped = true;
				size_t printLen = len;
				while (printLen > 0 && bytes[printLen - 1] == '\0')
					--printLen;
				SYSLOG("t2pre", "Detected dropped T2 firmware HardwareModel %.*s",
				       static_cast<int>(printLen), bytes);
			}
			hwModelObj->release();
		}
	}

	options->release();
	return dropped;
}

} // namespace

void readBootArguments() {
	state.isDebug = ADDPR(debugEnabled) || hasBootFlag("-t2predbg") ||
	                hasBootFlag("-t2pretahoedbg") || hasBootFlag("-liludbgall");
	state.isForced = hasBootFlag("-t2preforce");
	state.noSysctl = hasBootFlag("-t2pre-nosysctl");
	state.noNvram = hasBootFlag("-t2pre-nonvram");
	state.noHwTarget = hasBootFlag("-t2pre-nohwtarget");

	char bridgeBuf[sizeof(state.activeBridgeModel)] {};
	if (PE_parse_boot_argn("t2pre-bridge", bridgeBuf, sizeof(bridgeBuf)) && bridgeBuf[0] != '\0') {
		strlcpy(state.activeBridgeModel, bridgeBuf, sizeof(state.activeBridgeModel));
	} else {
		strlcpy(state.activeBridgeModel, kDefaultBridgeModel, sizeof(state.activeBridgeModel));
	}
	for (size_t i = 0; state.activeBridgeModel[i] != '\0'; ++i)
		state.activeBridgeModel[i] = asciiLower(state.activeBridgeModel[i]);

	state.activeApBoardId = resolveTargetApBoardId(state.activeBridgeModel);

	char modelBuf[sizeof(state.activeProductModel)] {};
	if (PE_parse_boot_argn("t2pre-model", modelBuf, sizeof(modelBuf)) && modelBuf[0] != '\0') {
		strlcpy(state.activeProductModel, modelBuf, sizeof(state.activeProductModel));
	} else {
		strlcpy(state.activeProductModel, resolveTargetProductModel(state.activeBridgeModel),
		        sizeof(state.activeProductModel));
	}

	SYSLOG("t2pre", "Config: target=%s/%s (ApBoardID=0x%02x) debug=%d force=%d nosysctl=%d nonvram=%d nohwtarget=%d",
	       state.activeProductModel, state.activeBridgeModel, state.activeApBoardId,
	       state.isDebug ? 1 : 0, state.isForced ? 1 : 0, state.noSysctl ? 1 : 0,
	       state.noNvram ? 1 : 0, state.noHwTarget ? 1 : 0);
}

void detectTargetHardware() {
	state.isNativeSupported = false;
	state.isDormant = false;
	state.hasT2Coprocessor = false;

	if (!gIODTPlane) {
		state.isDormant = !state.isForced;
		return;
	}

	state.hasT2Coprocessor = detectT2Coprocessor();
	if (!state.hasT2Coprocessor && !state.isForced) {
		state.isDormant = true;
		SYSLOG("t2pre", "No T2 coprocessor (apple-coprocessor-version != 0x20000); staying dormant");
		return;
	}

	// Check hardware-protected T2 Secure Boot NVRAM before spoofable SMBIOS fields.
	if (inspectDroppedT2FirmwareIdentity())
		return;

	IORegistryEntry *root = IORegistryEntry::fromPath("/", gIODTPlane);
	if (!root) {
		state.isDormant = !state.isForced;
		return;
	}

	auto *modelData = OSDynamicCast(OSData, root->getProperty("model"));
	auto *boardData = OSDynamicCast(OSData, root->getProperty("board-id"));

	const char *modelStr = "";
	size_t modelLen = 0;
	if (modelData && modelData->getLength() > 0) {
		modelStr = static_cast<const char *>(modelData->getBytesNoCopy());
		modelLen = strnlen(modelStr, modelData->getLength());
	}

	const char *boardStr = "";
	size_t boardLen = 0;
	if (boardData && boardData->getLength() > 0) {
		boardStr = static_cast<const char *>(boardData->getBytesNoCopy());
		boardLen = strnlen(boardStr, boardData->getLength());
	}

	if (isDroppedBoardId(boardStr, boardLen)) {
		SYSLOG("t2pre", "Dropped T2 board-id %.*s detected (model=%.*s); staying active",
		       static_cast<int>(boardLen), boardStr, static_cast<int>(modelLen), modelStr);
		root->release();
		return;
	}

	if (state.isForced) {
		SYSLOG("t2pre", "Active mode forced via -t2preforce (model=%.*s, board=%.*s)",
		       static_cast<int>(modelLen), modelStr, static_cast<int>(boardLen), boardStr);
		root->release();
		return;
	}

	if (isNativeTahoeModelAndBoard(modelStr, modelLen, boardStr, boardLen)) {
		state.isNativeSupported = true;
		state.isDormant = true;
		SYSLOG("t2pre", "Native Tahoe T2 model %.*s (%.*s); staying dormant",
		       static_cast<int>(modelLen), modelStr, static_cast<int>(boardLen), boardStr);
		root->release();
		return;
	}

	if (isNativeTahoeModel(modelStr, modelLen)) {
		SYSLOG("t2pre", "Spoofed Tahoe model %.*s on non-native board %.*s; staying active",
		       static_cast<int>(modelLen), modelStr, static_cast<int>(boardLen), boardStr);
		root->release();
		return;
	}

	state.isDormant = true;
	SYSLOG("t2pre", "Unrecognized T2 board (%.*s / %.*s); staying dormant (pass -t2preforce to override)",
	       static_cast<int>(modelLen), modelStr, static_cast<int>(boardLen), boardStr);
	root->release();
}

} // namespace t2pre
