// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Daniel Cook (cook0001), Matteo Iaccarino, Yan Zhaltkevich, Albert Steinhof, and T2TahoeFixup contributors. All Rights Reserved.

#ifndef PRE_POLICY_HPP
#define PRE_POLICY_HPP

#include <stddef.h>
#include <stdint.h>

namespace t2pre {

constexpr size_t kDroppedT2Count = 10;
constexpr const char *kDefaultBridgeModel = "j214kap";
constexpr const char *kDefaultProductModel = "MacBookPro16,2";
constexpr uint32_t kDefaultTargetApBoardId = 0x3E;

struct DroppedT2Model {
	const char *boardId;
	const char *bridgeModel;
	uint32_t apBoardId;
};

struct TargetT2Profile {
	const char *bridgeModel;
	uint32_t apBoardId;
	const char *productModel;
};

struct NativeTahoeModel {
	const char *model;
	const char *boardId;
};

enum class SecureBootNvramVar : uint8_t {
	None,
	ApBoardID,
	HardwareModel,
	BridgeOSHardwareModel,
};

extern const DroppedT2Model kDroppedT2Models[kDroppedT2Count];
extern const TargetT2Profile kTargetT2Profiles[];
extern const size_t kTargetT2ProfileCount;
extern const NativeTahoeModel kNativeTahoeModels[];
extern const size_t kNativeTahoeModelCount;

inline char asciiLower(char c) {
	return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

bool iequalsSpan(const char *a, size_t aLen, const char *b, size_t bLen);
bool isDroppedApBoardId(uint32_t boardId);
bool isDroppedBridgeModel(const char *model, size_t len);
bool isDroppedBoardId(const char *boardId, size_t len);
bool isNativeTahoeModelAndBoard(const char *model, size_t modelLen, const char *boardId, size_t boardLen);
bool isNativeTahoeModel(const char *model, size_t modelLen);

const TargetT2Profile *findTargetProfile(const char *bridgeModel);
uint32_t resolveTargetApBoardId(const char *bridgeModel);
const char *resolveTargetProductModel(const char *bridgeModel);

SecureBootNvramVar classifySecureBootNvramKey(const char *key);

bool isExcludedFirmwareProcess(const char *procName);
bool isUpdateSysctlProcess(const char *procName);
bool isUpdateNvramProcess(const char *procName);

} // namespace t2pre

#endif // PRE_POLICY_HPP
