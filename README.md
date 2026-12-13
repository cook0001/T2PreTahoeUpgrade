# T2PreTahoeUpgrade

Standalone Lilu test kext for dropped Apple T2 (`T8012`) Intel Macs running macOS Sonoma (Darwin 23) or macOS Sequoia (Darwin 24) to test in-place Software Update discovery and Stage 1 upgrade preparation to macOS Tahoe (Darwin 25).

## Scope

`T2PreTahoeUpgrade.kext` is strictly gated to **Darwin 23..24** (`KernelVersion::Sonoma` through `KernelVersion::Sequoia`) so it never activates on macOS Tahoe and cannot conflict with `T2TahoeFixup.kext` (`MinKernel = 25.0.0`).

When active on a dropped T2 Mac (detected via `apple-coprocessor-version == 0x20000` and T2 Secure Boot firmware identity before SMBIOS):

1. Hooks `kern.hv_vmm_present` (`-> 1`), `hw.model` (`-> MacBookPro16,2` by default), and `hw.target` (`-> j214kap` by default) strictly for Software Update, MobileAsset, MobileSoftwareUpdate, UpdateBrain, InstallAssistant, and Cryptex processes.
2. Hooks in-memory `AppleEFINVRAM::copyProperty` (with 1-argument fallback) and `IODTNVRAM::copyPropertyWithGUIDAndName` strictly when `AppleSecureBootPolicy == 0x00` (`No Security`) to return the target `ApBoardID`, `HardwareModel`, and `BridgeOSHardwareModel` for those same update/installer processes.
3. Explicitly excludes `bridgeosupdated`, `bridgeOSUpdate*`, `bosUpdateProxy`, `bosreporter`, `boswatcher`, `FirmwareUpdateLauncher`, `efiupdater`, `remoted`, `eoshostd`, `multiversed`, `xartstorageremoted`, `kernel_task`, `launchd`, `nvram`, `ioreg`, and `system_profiler` from all sysctl and NVRAM spoofing.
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

## Boot Arguments

- `-t2preoff` / `-t2pretahoeoff`: Disable the kext.
- `-t2predbg` / `-t2pretahoedbg`: Enable verbose logging (including pass-through non-kernel readers of `ApBoardID` / `HardwareModel` / `BridgeOSHardwareModel`).
- `-t2prebeta` / `-t2pretahoebeta`: Allow loading on unsupported/beta Lilu configurations.
- `-t2preforce`: Force active mode even if native Tahoe checks match or coprocessor/policy checks are absent (useful in VMs).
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

- **Matteo Iaccarino (`@matteoiacca`)**: Original `T2TahoeFixup` (`1.0.x`) dropped-T2 Lilu hooking design, boot-argument conventions, and `org.t2tahoefixup.*` bundle namespace.
- **Daniel Cook (`@cook0001`)**: `T2TahoeFixup` `1.1.x` open-source implementation (`AppleEFINVRAM` / `IODTNVRAM` read-hook pattern, build/verification scripts) and `T2PreTahoeUpgrade`.
- **Yan Zhaltkevich (`@yan-zhaltkevich`)**: `T2TahoeFixup` test and audit contributions retained under the upstream BSD 3-Clause notice.
- **Acidanthera**: `Lilu` and `MacKernelSDK` (build-time dependencies fetched via `make deps`).
