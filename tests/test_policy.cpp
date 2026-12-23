// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Daniel Cook (cook0001), Matteo Iaccarino, Yan Zhaltkevich, Albert Steinhof, and T2TahoeFixup contributors. All Rights Reserved.

#include "pre_policy.hpp"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

int gFailures = 0;

void expect(bool cond, const char *expr, int line) {
	if (!cond) {
		fprintf(stderr, "FAIL line %d: %s\n", line, expr);
		++gFailures;
	}
}

#define EXPECT(x) expect((x), #x, __LINE__)

void testDroppedModels() {
	// All 10 dropped T2 models must match by board-id, bridge model, and ApBoardID.
	for (size_t i = 0; i < t2pre::kDroppedT2Count; ++i) {
		const auto &m = t2pre::kDroppedT2Models[i];
		EXPECT(t2pre::isDroppedApBoardId(m.apBoardId));
		EXPECT(t2pre::isDroppedBridgeModel(m.bridgeModel, strlen(m.bridgeModel)));
		EXPECT(t2pre::isDroppedBoardId(m.boardId, strlen(m.boardId)));

		// Trailing NUL bytes from IODeviceTree OSData buffers must still match.
		char withNul[32] {};
		size_t blen = strlen(m.bridgeModel);
		memcpy(withNul, m.bridgeModel, blen);
		EXPECT(t2pre::isDroppedBridgeModel(withNul, blen + 2));

		// Must never overlap native Tahoe board IDs.
		for (size_t j = 0; j < t2pre::kNativeTahoeModelCount; ++j) {
			EXPECT(!t2pre::iequalsSpan(m.boardId, strlen(m.boardId),
			                           t2pre::kNativeTahoeModels[j].boardId,
			                           strlen(t2pre::kNativeTahoeModels[j].boardId)));
		}
	}

	// Case-insensitive matching for bridge models and board IDs.
	EXPECT(t2pre::isDroppedBridgeModel("J174AP", 6));
	EXPECT(t2pre::isDroppedBoardId("mac-7ba5b2dfe22ddd8c", 20));

	// Native Tahoe ApBoardIDs and bridge models must not match as dropped.
	EXPECT(!t2pre::isDroppedApBoardId(0x3E)); // j214kap
	EXPECT(!t2pre::isDroppedApBoardId(0x3A)); // j152fap
	EXPECT(!t2pre::isDroppedApBoardId(0x0F)); // j160ap
	EXPECT(!t2pre::isDroppedApBoardId(0x22)); // j185ap
	EXPECT(!t2pre::isDroppedApBoardId(0x23)); // j185fap
	EXPECT(!t2pre::isDroppedApBoardId(0x38)); // j215ap
	EXPECT(!t2pre::isDroppedApBoardId(0xF0)); // x86legacyap
	EXPECT(!t2pre::isDroppedBridgeModel("j214kap", 7));
	EXPECT(!t2pre::isDroppedBridgeModel("j160ap", 6));
	EXPECT(!t2pre::isDroppedBridgeModel("", 0));
	EXPECT(!t2pre::isDroppedBridgeModel(nullptr, 0));
}

void testNativeModels() {
	EXPECT(t2pre::isNativeTahoeModelAndBoard("MacBookPro16,2", 14, "Mac-5F9802EFE386AA28", 20));
	EXPECT(t2pre::isNativeTahoeModelAndBoard("iMac20,1", 8, "Mac-CFF7D910A743CAAF", 20));
	EXPECT(t2pre::isNativeTahoeModelAndBoard("MacPro7,1", 9, "Mac-27AD2F918AE68F61", 20));

	// Spoofed Tahoe SMBIOS on a dropped T2 board must NOT classify as native.
	EXPECT(t2pre::isNativeTahoeModel("iMac20,1", 8));
	EXPECT(!t2pre::isNativeTahoeModelAndBoard("iMac20,1", 8, "Mac-7BA5B2D9E42DDD94", 20));
	EXPECT(!t2pre::isNativeTahoeModel("Macmini8,1", 10));
	EXPECT(!t2pre::isNativeTahoeModelAndBoard(nullptr, 0, nullptr, 0));
}

void testTargetResolution() {
	EXPECT(t2pre::resolveTargetApBoardId("j214kap") == 0x3E);
	EXPECT(t2pre::resolveTargetApBoardId("J185AP") == 0x22);
	EXPECT(t2pre::resolveTargetApBoardId("j160ap") == 0x0F);
	EXPECT(t2pre::resolveTargetApBoardId("x86legacyap") == 0xF0);
	EXPECT(t2pre::resolveTargetApBoardId("unknown") == t2pre::kDefaultTargetApBoardId);
	EXPECT(t2pre::resolveTargetApBoardId(nullptr) == t2pre::kDefaultTargetApBoardId);

	EXPECT(strcmp(t2pre::resolveTargetProductModel("j214kap"), "MacBookPro16,2") == 0);
	EXPECT(strcmp(t2pre::resolveTargetProductModel("j185ap"), "iMac20,1") == 0);
	EXPECT(strcmp(t2pre::resolveTargetProductModel("j185fap"), "iMac20,2") == 0);
	EXPECT(strcmp(t2pre::resolveTargetProductModel("j152fap"), "MacBookPro16,1") == 0);
	EXPECT(strcmp(t2pre::resolveTargetProductModel("j215ap"), "MacBookPro16,4") == 0);
	EXPECT(strcmp(t2pre::resolveTargetProductModel("j160ap"), "MacPro7,1") == 0);
	EXPECT(strcmp(t2pre::resolveTargetProductModel("unknown"), t2pre::kDefaultProductModel) == 0);
}

void testNvramKeyClassification() {
	using Var = t2pre::SecureBootNvramVar;

	EXPECT(t2pre::classifySecureBootNvramKey("94B73556-2197-4702-82A8-3E1337DAFBFB:ApBoardID") == Var::ApBoardID);
	EXPECT(t2pre::classifySecureBootNvramKey("94b73556-2197-4702-82a8-3e1337dafbfb:ApBoardID") == Var::ApBoardID);
	EXPECT(t2pre::classifySecureBootNvramKey("94B73556-2197-4702-82A8-3E1337DAFBFB:HardwareModel") == Var::HardwareModel);
	EXPECT(t2pre::classifySecureBootNvramKey("4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:BridgeOSHardwareModel") == Var::BridgeOSHardwareModel);
	EXPECT(t2pre::classifySecureBootNvramKey("4d1ede05-38c7-4a6a-9cc6-4bcca8b38c14:BridgeOSHardwareModel") == Var::BridgeOSHardwareModel);

	// Must never touch AppleSecureBootPolicy or unrelated NVRAM variables.
	EXPECT(t2pre::classifySecureBootNvramKey("94B73556-2197-4702-82A8-3E1337DAFBFB:AppleSecureBootPolicy") == Var::None);
	EXPECT(t2pre::classifySecureBootNvramKey("94B73556-2197-4702-82A8-3E1337DAFBFB:ApECID") == Var::None);
	EXPECT(t2pre::classifySecureBootNvramKey("7C436110-AB2A-4BBB-A880-FE41995C9F82:boot-args") == Var::None);
	EXPECT(t2pre::classifySecureBootNvramKey("4D1EDE05-38C7-4A6A-9CC6-4BCCA8B38C14:ApBoardID") == Var::None);
	EXPECT(t2pre::classifySecureBootNvramKey("94B73556-2197-4702-82A8-3E1337DAFBFB") == Var::None);
	EXPECT(t2pre::classifySecureBootNvramKey("") == Var::None);
	EXPECT(t2pre::classifySecureBootNvramKey(nullptr) == Var::None);
}

void testProcessPolicy() {
	// Update / installer daemons allowed for both sysctl and NVRAM identity hooks
	// (full names, 32-char XNU p_name truncations, and non-com.apple.* 16-char p_comm truncations).
	const char *allowedBoth[] = {
		"softwareupdated",
		"softwareupdate",
		"suhelperd",
		"com.apple.mobile.softwareupdated",
		"SoftwareUpdateNotificationManager",
		"SoftwareUpdateNotificationManage", // 32-char XNU p_name truncation
		"SoftwareUpdateNo",                 // 16-char BSD p_comm truncation
		"com.apple.SoftwareUpdateNotificationManager",
		"com.apple.SoftwareUpdateNotifica", // 32-char XNU p_name truncation
		"SoftwareUpdateLauncher",
		"SoftwareUpdateLa",                 // 16-char p_comm truncation
		"com.apple.SoftwareUpdate.UpdateBrainService",
		"com.apple.SoftwareUpdate.UpdateB", // 32-char XNU p_name truncation
		"com.apple.MobileSoftwareUpdate.UpdateBrainService",
		"com.apple.MobileSoftwareUpdate.CleanupPreparePathService",
		"com.apple.MobileSoftwareUpdate.CryptegraftService",
		"com.apple.MobileSoftwareUpdate.U", // 32-char XNU p_name truncation
		"com.apple.MobileSoftwareUpdate.C", // 32-char XNU p_name truncation
		"com.apple.NRD.UpdateBrainService",
		"MobileSoftwareUpdate",
		"MobileSoftwareUp",                 // 16-char p_comm truncation
		"UpdateBrainService",
		"UpdateBrainServi",                 // 16-char p_comm truncation
		"CryptegraftService",
		"CryptegraftServi",                 // 16-char p_comm truncation
		"cryptegraft",
		"InstallAssistant",
		"Install macOS Tahoe",
		"Install macOS Ta",                 // 16-char p_comm truncation (still keeps space boundary)
		"osinstallersetupd",
		"osinstallersetup",                 // 16-char p_comm truncation
		"OSInstaller",
		"OSISetup",
		"startosinstall",
		"OSUpdateAssistant",
		"OSUpdateAssistan",                 // 16-char p_comm truncation
		"osupdateassistd",
		"macOS Update Assistant",
		"macOS Update Ass",                 // 16-char p_comm truncation
		"macOS-Updateassistent",
		"macOS-Updateassi",                 // 16-char p_comm truncation
		"system_installd",
		"installd",
		"installer",
		"bootinstalld",
		"CleanupPreparePathService",
		"CleanupPreparePa",                 // 16-char p_comm truncation
		"ramrod",
		"msu_run_update",
	};
	for (const char *proc : allowedBoth) {
		EXPECT(!t2pre::isExcludedFirmwareProcess(proc));
		EXPECT(t2pre::isUpdateSysctlProcess(proc));
		EXPECT(t2pre::isUpdateNvramProcess(proc));
	}

	// MobileAsset daemons get sysctl discovery hooks only (no global NVRAM ApBoardID spoof).
	const char *sysctlOnly[] = {
		"mobileassetd",
		"com.apple.MobileAsset.DownloadService.Builtin",
		"com.apple.MobileAsset.AssetServ", // 32-char XNU p_name truncation
	};
	for (const char *proc : sysctlOnly) {
		EXPECT(!t2pre::isExcludedFirmwareProcess(proc));
		EXPECT(t2pre::isUpdateSysctlProcess(proc));
		EXPECT(!t2pre::isUpdateNvramProcess(proc));
	}

	// Firmware, bridgeOS, kernel, launchd, and diagnostic processes must NEVER be spoofed.
	const char *excluded[] = {
		"bridgeosupdated",
		"bridgeOSUpdate",
		"bridgeOSUpdateProxy",
		"bosUpdateProxy",
		"bosreporter",
		"boswatcher",
		"FirmwareUpdateLauncher",
		"FirmwareUpdateLa",                 // 16-char p_comm truncation
		"FirmwarePasswordService",
		"FirmwarePassword",                 // 16-char p_comm truncation
		"firmwarepasswd",
		"firmwaresyncd",
		"efiupdater",
		"com.apple.MobileAccessoryUpdater.fudHelperAgent",
		"com.apple.MobileAccessoryUpdater", // 32-char XNU p_name truncation
		"remoted",
		"eoshostd",
		"multiversed",
		"xartstorageremoted",
		"xartstorageremot",                 // 16-char p_comm truncation
		"kernel_task",
		"launchd",
		"nvram",
		"ioreg",
		"system_profiler",
	};
	for (const char *proc : excluded) {
		EXPECT(t2pre::isExcludedFirmwareProcess(proc));
		EXPECT(!t2pre::isUpdateSysctlProcess(proc));
		EXPECT(!t2pre::isUpdateNvramProcess(proc));
	}

	// Cryptex daemons, unrelated processes, installer diagnostics, and ambiguous 16-char
	// com.apple.* prefixes must pass through untouched.
	const char *passthrough[] = {
		"cryptexd",
		"cryptexctl",
		"cryptexctl.research",
		"cryptexctl.resea",
		"Finder",
		"WindowServer",
		"Safari",
		"com.apple.Mobile",
		"com.apple.Softwa",
		"com.apple.mobile",
		"com.apple.MobileFileIntegrity",
		"com.apple.MobileInstallationHelperService",
		"Install macOSFake",
		"Install macOS",
		"installer-core",
		"installerauthagent",
		"installerauthage",
		"installerdiagd",
		"installerdiagwatcher",
		"installerdiagwat",
		"installer_helper",
		"installd_extra",
		"osupdateassist",
		"UpdateBrain",
		"Cryptegraft",
		"CleanupPrepare",
		"",
	};
	for (const char *proc : passthrough) {
		EXPECT(!t2pre::isUpdateSysctlProcess(proc));
		EXPECT(!t2pre::isUpdateNvramProcess(proc));
	}
	EXPECT(!t2pre::isUpdateSysctlProcess(nullptr));
	EXPECT(!t2pre::isUpdateNvramProcess(nullptr));
}

} // namespace

int main() {
	testDroppedModels();
	testNativeModels();
	testTargetResolution();
	testNvramKeyClassification();
	testProcessPolicy();

	if (gFailures != 0) {
		fprintf(stderr, "FAILED: %d assertion(s)\n", gFailures);
		return 1;
	}
	printf("test_policy: all assertions passed\n");
	return 0;
}
