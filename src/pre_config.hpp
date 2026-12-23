// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Daniel Cook (cook0001), Matteo Iaccarino, Yan Zhaltkevich, Albert Steinhof, and T2TahoeFixup contributors. All Rights Reserved.

#ifndef PRE_CONFIG_HPP
#define PRE_CONFIG_HPP

#include <Headers/kern_util.hpp>
#include <stdint.h>

extern "C" EXPORT const char *const kPreDroppedBoardIds[];
extern "C" EXPORT const char *const kPreDroppedBridgeModels[];

namespace t2pre {

struct PreUpgradeState {
	char activeBridgeModel[32];
	char activeProductModel[32];
	uint32_t activeApBoardId;
	bool isDebug;
	bool isForced;
	bool isDormant;
	bool isNativeSupported;
	bool hasT2Coprocessor;
	bool noSysctl;
	bool noNvram;
	bool noHwTarget;
};

extern PreUpgradeState state;

void readBootArguments();
void detectTargetHardware();

} // namespace t2pre

#endif // PRE_CONFIG_HPP
