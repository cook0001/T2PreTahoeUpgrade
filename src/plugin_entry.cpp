// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Daniel Cook (cook0001), Matteo Iaccarino, Yan Zhaltkevich, Albert Steinhof, and T2TahoeFixup contributors. All Rights Reserved.

#include <Headers/kern_api.hpp>
#include <Headers/kern_util.hpp>
#include <Headers/plugin_start.hpp>

#include "pre_config.hpp"
#include "pre_hooks.hpp"

namespace {

const char *kextPathEfiNvram =
	"/System/Library/Extensions/AppleEFIRuntime.kext/Contents/PlugIns/AppleEFINVRAM.kext/Contents/MacOS/AppleEFINVRAM";

KernelPatcher::KextInfo kextList[] = {
	{
		"com.apple.driver.AppleEFINVRAM",
		&kextPathEfiNvram,
		1,
		{true, false, false, false, false, false},
		{},
		KernelPatcher::KextInfo::Unloaded
	},
};

bool isSupportedPreTahoeKernel() {
	auto kver = getKernelVersion();
	return kver >= KernelVersion::Sonoma && kver <= KernelVersion::Sequoia;
}

void processKernel(KernelPatcher &patcher) {
	if (!isSupportedPreTahoeKernel()) {
		t2pre::state.isDormant = true;
		kextList[0].switchOff();
		return;
	}

	t2pre::detectTargetHardware();
	if (t2pre::state.isDormant || t2pre::state.isNativeSupported) {
		kextList[0].switchOff();
		return;
	}

	if (!t2pre::installSysctlHooks(patcher)) {
		kextList[0].switchOff();
		return;
	}

	if (t2pre::state.noNvram) {
		kextList[0].switchOff();
	}
	t2pre::installNvramHooks(patcher);

	SYSLOG("t2pre", "Pre-Tahoe hooks initialized on Darwin %d", static_cast<int>(getKernelVersion()));
}

void onPatcherLoad(void *, KernelPatcher &patcher) {
	processKernel(patcher);
}

void onKextLoad(void *, KernelPatcher &patcher, size_t index, mach_vm_address_t address, size_t size) {
	if (!isSupportedPreTahoeKernel() || t2pre::state.isDormant ||
	    t2pre::state.isNativeSupported || index == KernelPatcher::KextInfo::Unloaded) {
		return;
	}

	if (index == kextList[0].loadIndex && !t2pre::state.noNvram)
		t2pre::hookEfiNvramSymbols(patcher, index, address, size);
}

#ifndef T2PRE_BUILD_TAG
#define T2PRE_BUILD_TAG "local"
#endif

void pluginStart() {
	SYSLOG("t2pre", "T2PreTahoeUpgrade %s (%s) starting (Darwin %d)",
	       xStringify(MODULE_VERSION), T2PRE_BUILD_TAG, static_cast<int>(getKernelVersion()));

	if (!isSupportedPreTahoeKernel()) {
		SYSLOG("t2pre", "Kernel Darwin %d outside Sonoma..Sequoia (23..24); staying inactive",
		       static_cast<int>(getKernelVersion()));
		return;
	}

	t2pre::readBootArguments();

	auto err = lilu.onPatcherLoad(onPatcherLoad, nullptr);
	if (err != LiluAPI::Error::NoError) {
		SYSLOG("t2pre", "Failed to register onPatcherLoad callback (%d)", err);
	}

	err = lilu.onKextLoad(kextList, arrsize(kextList), onKextLoad, nullptr);
	if (err != LiluAPI::Error::NoError) {
		SYSLOG("t2pre", "Failed to register onKextLoad callback (%d)", err);
	}
}

const char *bootargOff[] = { "-t2preoff", "-t2pretahoeoff" };
const char *bootargDebug[] = { "-t2predbg", "-t2pretahoedbg" };
const char *bootargBeta[] = { "-t2prebeta", "-t2pretahoebeta" };

} // namespace

PluginConfiguration ADDPR(config) {
	xStringify(PRODUCT_NAME),
	parseModuleVersion(xStringify(MODULE_VERSION)),
	LiluAPI::AllowNormal | LiluAPI::AllowInstallerRecovery | LiluAPI::AllowSafeMode,
	bootargOff,
	arrsize(bootargOff),
	bootargDebug,
	arrsize(bootargDebug),
	bootargBeta,
	arrsize(bootargBeta),
	KernelVersion::Sonoma,
	KernelVersion::Sequoia,
	pluginStart
};
