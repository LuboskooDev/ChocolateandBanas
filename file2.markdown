# hwidspoof

Kernel-mode HWID profile spoofer (WDK/WDM, Windows 10/11 x64).
Four patch surfaces — SMBIOS cache, registry, storage IOCTLs, filesystem volume serial —
all driven from one config so every source reports the same fabricated machine.

## Layout

    driver/   the .sys
    tool/     hwidctl.exe — get / regen / test / flags
    scripts/  install, uninstall, gate, soak
    docs/     DESIGN.md

## Prerequisites

* Visual Studio 2022 + WDK + SDK (matching versions)
* Test signing on the target, Secure Boot off, Memory Integrity off
* Administrator shell

## Build

    .\build.ps1              # x64 Release, both projects
    .\sign.ps1               # self-signed cert + sign the .sys

Run once on a fresh machine to create the cert and trust it locally:

    .\sign.ps1 -NewCert

## Install

    .\scripts\install.ps1                  # create + start the service
    .\scripts\install.ps1 -Flags file_scan  # also enable the image allowlist

## Verify

    .\tool\x64\Release\hwidctl.exe get
    .\tool\x64\Release\hwidctl.exe test    # expect PASS ran=0xf
    .\scripts\gate.ps1                     # expect GATE: PASS
    .\scripts\gate.ps1; .\hwidctl.exe regen; .\scripts\gate.ps1   # idempotency

`ran` must be 0xf. A lower value means a check never executed, i.e. a filter
silently failed to attach — that failure mode is easy to miss.

## Unload

    .\scripts\uninstall.ps1

## Design

See `docs/DESIGN.md`. Coverage gaps are listed there too; read them before
concluding a ban was evaded.

## Notes

* `FILE_SCAN` allowlist is prefix-matched: `PsGetProcessImageFileName` truncates at 14 chars.
* Kernel-originated IRPs report no requesting process and are always allowed.
* Every replacement is length-matched to the value it replaces, so SMBIOS string
  tables and REG_SZ slots keep their shape.
* Volume serial changes apply to new queries only; some cache in the FS.