# hwidspoof

Kernel-mode HWID profile spoofer for **Rob Run** (Kefir, Steam — `RobRun-Win64-Shipping.exe`)
under **EasyAntiCheat**, WDK/WDM, Windows 10/11 x64.

Six patch surfaces fed from one config so every source reports the same machine:

    SMBIOS cache · registry values · STORAGE_QUERY_PROPERTY · ATA/SMART IDENTIFY
    SCSI inquiry · volume serial

## Layout

    driver/   the .sys
    tool/     hwidctl.exe — get / regen / test / flags
    scripts/  preflight, install, gate, launch, steam-reset, uninstall, soak
    docs/     DESIGN, EAC-SURFACE, RUNBOOK

## Prerequisites

* VS 2022 + WDK + SDK (matching), x64
* test signing on, Secure Boot off, Memory Integrity off
* elevated shell

## Build and sign

    .\build.ps1
    .\sign.ps1 -NewCert        # once; later runs: .\sign.ps1

## Install

    .\scripts\preflight.ps1
    .\scripts\install.ps1 -Flags both

## Gate, then launch

    .\scripts\gate.ps1                    # expect GATE: PASS ran=0x3f
    .\scripts\launch.ps1 -AppId <appid>

Ordering is not optional: the driver must be up before `start_protected_game.exe`
spawns `EasyAntiCheat_EOS.exe`, or EAC snapshots the real machine.

## Unload

    .\scripts\uninstall.ps1               # with the game closed

Hold one fake for a whole session; `regen` between sessions only.

## Audit trail

`docs/EAC-SURFACE.md` lists every EAC read path, which handler answers it, and which
ones are still open. Read the open column before concluding a ban was evaded.

## Notes

* `ran` must be `0x3f`. A lower value means a source never executed, not that it passed.
* Kernel-originated IRPs carry no requestor and are always allowed — that is EAC's own
  read path, so the allowlist never starves it.
* Nothing hooks `.text`.