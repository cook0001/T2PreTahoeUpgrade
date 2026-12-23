// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Daniel Cook (cook0001), Matteo Iaccarino, Yan Zhaltkevich, Albert Steinhof, and T2TahoeFixup contributors. All Rights Reserved.

#ifndef PRE_HOOKS_HPP
#define PRE_HOOKS_HPP

#include <Headers/kern_patcher.hpp>
#include <stddef.h>

namespace t2pre {

bool installSysctlHooks(KernelPatcher &patcher);
void installNvramHooks(KernelPatcher &patcher);
void hookEfiNvramSymbols(KernelPatcher &patcher, size_t index,
                         mach_vm_address_t address = 0, size_t size = 0);

} // namespace t2pre

#endif // PRE_HOOKS_HPP
