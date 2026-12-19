## Summary & Root Cause

Describe the problem being solved, the underlying root cause, and what this PR changes.

## Invariants & Kernel Safety Impact

List which subsystems and safety invariants this change touches (for example: strict Darwin 23..24 kernel range disjoint from `T2TahoeFixup`, read-only sysctl + NVRAM scope isolation without `AppleImage4`/`_namei`/ACM/WLAN hooks, fail-closed `AppleSecureBootPolicy` gate, `isExcludedFirmwareProcess` / `cryptexd` / `mobileassetd` scoping, persistent cached `OSObject` ownership, or BridgePatcher/`T2TahoeFixup` compatibility) and explain how those invariants remain intact.

## Verification

Check every command you ran locally and summarize the real output:

- [ ] `make test`
- [ ] `python3 -W error -m unittest discover -s tests -v`
- [ ] `python3 -I .github/scripts/check_agent_policy.py --root .`
- [ ] `make analyze` (macOS)
- [ ] `make all && make verify` (macOS)
- [ ] `actionlint` / `zizmor` (if `.github/` was touched)

**Not verified locally:** (Explicitly state what could not be verified, such as macOS kext builds on Linux or untested real Sonoma/Sequoia T2 hardware.)

**Hardware testing (if applicable):** If claiming verification on a real dropped Intel T2 Mac, note the exact Mac model, Sonoma/Sequoia build, and attach redacted `-t2predbg` logs with zero personal or hardware identifiers.

## AI Assistance Disclosure

State honestly whether an AI coding agent was used to draft, analyze, or modify any part of this PR. If yes, note which parts it assisted with and confirm that you reviewed and understand every changed line.

## Pre-Merge Checklist

- [ ] `VERSION` in `Makefile` and `CFBundleVersion` / `CFBundleShortVersionString` in `Info.plist` are synchronized and unchanged (unless explicitly preparing a release bump).
- [ ] `AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, and `.github/CODEOWNERS` are intact.
- [ ] No `AppleImage4`, `_namei`, `BuildManifest.plist`, `AppleCredentialManager`, or `AppleBCMWLANCore` hooks were added.
- [ ] Unit tests under `tests/` were added or updated for behavioral changes.
