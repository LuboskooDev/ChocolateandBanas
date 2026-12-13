# Runbook

## One-time

1. VS 2022 + WDK + SDK, x64
2. `bcdedit /set testsigning on`, `bcdedit /set nointegritychecks off`, reboot
3. Windows Security -> Device Security -> Core Isolation -> **Memory Integrity off**, reboot
4. Secure Boot off in firmware if present
5. `.\build.ps1`, then `.\sign.ps1 -NewCert`

## Every session

    .\scripts\preflight.ps1                 # expect PREFLIGHT PASS
    .\scripts\install.ps1 -Flags both
    .\scripts\gate.ps1                      # expect GATE: PASS ran=0x3f
    .\scripts\steam-reset.ps1               # only with the game and Steam closed
    .\scripts\launch.ps1 -AppId <appid>

## Between sessions

    .\hwidctl.exe regen
    .\scripts\uninstall.ps1                 # reboot if the service key survives

Keep one fake for one session. `regen` while the game is up changes values under a
running EAC heartbeats set and can get you kicked.

## Failure table

| symptom | first thing to check |
|---|---|
| `ran` below 0x3f | a filter did not attach - `!devstack \Device\PhysicalDrive0` |
| `mask=0x1` | disk filter missing; `FiltersStart` returned no device |
| `mask=0x20` | `GET_STORAGEID` scan found nothing; usually `Real.Serial` is empty |
| gate passes, EAC kicks in 10-30 s | game was already running when the driver loaded |
| gate passes, EAC kicks immediately | miniport/SMART path (surface row 22) |
| `0xC4` at `HwidReadSmbios` | raise the 0x40000 size cap |
| `STATUS_PRIVILEGE_NOT_HELD` on install | SDDL/PnP: check `IoCreateDeviceSecure` flags |
| SMBIOS never patches | VM firmware without `RSMB`; test on bare metal |
| Steam asks for a Guard code | expected after a serial change, not a fault |

## Debug output

`DbgView` -> Capture -> Log Level **All**, enable Capture Kernel. `DbgPrintEx(0,0,..)`
is dropped by the default filter.