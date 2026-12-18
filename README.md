# T2PreTahoeUpgrade

> [!CAUTION]
> **Experimental Kernel Extension — Please Do Not Use Unless Told To or Given Permission.**
> This is an unreleased internal test kext for controlled upgrade testing only. Do not download, build, install, or load this kext on any machine unless a maintainer has explicitly asked you to test it or given you permission. Unsupervised use on a primary system can break macOS updates, Safari/Cryptex grafting, or leave an OS upgrade unbootable. No support is provided for unauthorized or unguided use.

Standalone Lilu test kext for dropped Apple T2 (`T8012`) Intel Macs running macOS Sonoma (Darwin 23) or macOS Sequoia (Darwin 24) to test in-place Software Update discovery and Stage 1 upgrade preparation to macOS Tahoe (Darwin 25).

## Scope

`T2PreTahoeUpgrade.kext` is strictly gated to **Darwin 23..24** (`KernelVersion::Sonoma` through `KernelVersion::Sequoia`) so it never activates on macOS Tahoe and cannot conflict with `T2TahoeFixup.kext` (`MinKernel = 25.0.0`).

When active on a dropped T2 Mac (detected via `apple-coprocessor-version == 0x20000` and T2 Secure Boot firmware identity before SMBIOS):

1. Hooks `kern.hv_vmm_present` (`-> 1`), `hw.model` (`-> MacBookPro16,2` by default), and `hw.target` (`-> j214kap` by default) strictly for Software Update, MobileAsset, MobileSoftwareUpdate, UpdateBrain, and Stage 1 installer processes.
2. Hooks in-memory `AppleEFINVRAM::copyProperty` (with 1-argument fallback) and `IODTNVRAM::copyPropertyWithGUIDAndName` strictly when `AppleSecureBootPolicy == 0x00` (`No Security`; always fails closed if absent or unreadable) to return the target `ApBoardID`, `HardwareModel`, and `BridgeOSHardwareModel` for Software Update, MobileSoftwareUpdate, UpdateBrain, and Stage 1 installer processes (`mobileassetd` and `com.apple.MobileAsset.*` receive sysctl hooks only, not NVRAM identity spoofing).
3. Explicitly excludes `bridgeosupdated`, `bridgeOSUpdate*`, `bosUpdateProxy`, `bosreporter`, `boswatcher`, `FirmwareUpdateLauncher`, `FirmwarePasswordService`, `firmwarepasswd`, `firmwaresyncd`, `efiupdater`, `com.apple.MobileAccessoryUpdater*`, `remoted`, `eoshostd`, `multiversed`, `xartstorageremoted`, `kernel_task`, `launchd`, `nvram`, `ioreg`, and `system_profiler` from all spoofing, and leaves `cryptexd` / `cryptexctl` untouched so Sonoma/Sequoia Safari and Rapid Security Response Cryptexes are not personalized for a mismatched `ApBoardID`.
4. Does not mutate `IODeviceTree`, does not write to T2 NVRAM flash, does not hook `_namei` / VFS, and does not touch `AppleImage4`.

## OpenCore Integration

Place `T2PreTahoeUpgrade.kext` after `Lilu.kext` and alongside `T2TahoeFixup.kext` with non-overlapping kernel ranges (and do not inject `RestrictEvents.kext`):

```xml
<dict>
	<key>Arch</key>
	<string>x86_64</string>
	<key>BundlePath</key>
	<string>T2PreTahoeUpgrade.kext</string>
	<key>Comment</key>
	<string>Pre-Tahoe T2 upgrade test kext (Sonoma/Sequoia only)</string>
	<key>Enabled</key>
	<true/>
	<key>ExecutablePath</key>
	<string>Contents/MacOS/T2PreTahoeUpgrade</string>
	<key>MaxKernel</key>
	<string>24.99.99</string>
	<key>MinKernel</key>
	<string>23.0.0</string>
	<key>PlistPath</key>
	<string>Contents/Info.plist</string>
</dict>
```

Keep Startup Security Utility set to **No Security (`%00`)** + Allow External Boot in native Recovery, `SecureBootModel = Disabled`, `ApECID = 0`, `DisableIoMapper = false`, and `DisableIoMapperMapping = false`.

For an actual Stage 1 -> Stage 2 in-place upgrade into macOS Tahoe, your OpenCore EFI must also have a current BridgePatcher T2 Tahoe configuration (`T2TahoeFixup.kext` 1.2.0+, `Skip Board ID check` and `Redirect T2 ARV root-hash manifest to x86legacyap` Booter patches, `csr-active-config = 03080000`, `IAS_ENV_SKIP_ATTESTATION = 1`, `run-efi-updater = No`, and staged T2 Wi-Fi firmware if your model requires it).

## Testing Safely

- **Do not leave this kext loaded on a daily-driver Sonoma/Sequoia install** and do not install Safari or Sonoma/Sequoia point updates while it is active.
- **Phase 1 (read-only discovery test):** Boot Sonoma/Sequoia with `-t2predbg`, check System Settings -> Software Update or `softwareupdate --list`, and collect logs without starting an upgrade.
- **Phase 2 (in-place upgrade test):** Test Stage 1 -> Stage 2 only on a separate test APFS volume or external SSD with a full backup and a current BridgePatcher Tahoe EFI.

## Boot Arguments

- `-t2preoff` / `-t2pretahoeoff`: Disable the kext.
- `-t2predbg` / `-t2pretahoedbg`: Enable verbose logging (including pass-through non-kernel readers of `ApBoardID` / `HardwareModel` / `BridgeOSHardwareModel`).
- `-t2prebeta` / `-t2pretahoebeta`: Allow loading on unsupported/beta Lilu configurations.
- `-t2preforce`: Force active mode even if native Tahoe checks match or coprocessor checks are absent (useful in VMs; NVRAM spoofing still fails closed unless `AppleSecureBootPolicy == 0x00`).
- `-t2pre-nosysctl`: Disable `kern.hv_vmm_present` / `hw.model` / `hw.target` hooks (A/B test NVRAM-only).
- `-t2pre-nonvram`: Disable `AppleEFINVRAM` / `IODTNVRAM` read hooks (A/B test sysctls-only).
- `-t2pre-nohwtarget`: Disable only `hw.target` spoofing (A/B test MobileAsset `BIDeviceInfo` fallback).
- `t2pre-bridge=<model>`: Override target bridge model (default `j214kap`; automatically pairs `ApBoardID` and `hw.model`).
- `t2pre-model=<product>`: Override spoofed `hw.model` string independently.

## Building & Verifying

Provide `MacKernelSDK` and `Lilu.kext` via `make deps` or explicit paths:

```sh
make deps
make test && make analyze && make all && make verify
```

Or reuse local checkouts without downloading:

```sh
make test && make analyze && make all && make verify \
  MACKERNELSDK=/path/to/MacKernelSDK \
  LILU_KEXT=/path/to/Lilu.kext
```

## Observing Results on Sonoma / Sequoia

Boot Sonoma/Sequoia with `-t2predbg`, check System Settings -> Software Update (or run `softwareupdate --list`), and capture kernel + updater logs:

```sh
log show --last 15m --predicate 'eventMessage CONTAINS "t2pre" OR process IN {"softwareupdated","suhelperd","mobileassetd","InstallAssistant","osinstallersetupd","bosUpdateProxy"}' --style compact
```

## Credits and Attribution

Derived from [T2TahoeFixup](https://github.com/cook0001/T2TahoeFixup) (BSD 3-Clause):

- **Daniel Cook (`@cook0001`)**: `T2TahoeFixup` `1.1.x` open-source implementation (`AppleEFINVRAM` / `IODTNVRAM` read-hook pattern, build/verification scripts) and `T2PreTahoeUpgrade`.
- **Matteo Iaccarino (`@matteoiacca`)**: Original `T2TahoeFixup` (`1.0.x`) dropped-T2 Lilu hooking design, boot-argument conventions, and `org.t2tahoefixup.*` bundle namespace.
- **Yan Zhaltkevich (`@yan-zhaltkevich`)**: `T2TahoeFixup` test and audit contributions retained under the upstream BSD 3-Clause notice.
- **Albert Steinhof (`@albert-steinhof`)**: Upstream `T2TahoeFixup` / BridgePatcher compatibility-check script design (`check_compat.py`).
- **Acidanthera / vit9696**: `Lilu` (BSD 3-Clause; `plugin_start.cpp` and SDK headers are compiled into binary builds) and `MacKernelSDK` (APSL 2.0, build-time headers fetched via `make deps`).

## Support

Optional support is welcome via [GitHub Sponsors](https://github.com/sponsors/cook0001) or [Ko-fi](https://ko-fi.com/patchcraft).

## License and Legal Disclaimer

Copyright (c) 2026, Daniel Cook (cook0001) and upstream `T2TahoeFixup` contributors. All rights reserved.

Source and binary distributions are licensed under the **BSD 3-Clause License**; see [LICENSE](LICENSE) for full copyright notices, conditions, and third-party notices.

**Disclaimer of Warranty and Limitation of Liability:** This software runs inside the macOS kernel and modifies runtime system identity responses for update and installer processes. It is provided **"AS IS"**, without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. By building, installing, or running this software, you assume all risk of kernel panics, failed OS upgrades, system instability, boot failure, or data loss. Always maintain a complete, verified backup and test only on a dedicated non-production volume or external drive. In no event shall the authors or copyright holders be liable for any direct, indirect, incidental, special, exemplary, or consequential damages arising in any way out of the use of this software.

**No Affiliation / Trademarks:** This project is an independent, unofficial research and testing project and is not affiliated with, endorsed by, or sponsored by Apple Inc. Apple, Mac, macOS, Safari, and FileVault are trademarks of Apple Inc., registered in the U.S. and other countries.
