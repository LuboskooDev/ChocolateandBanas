# EAC read surface

Every path EAC is known to collect, what answers it, and whether it is closed.
A row with no handler is a source that still leaks the real value.

| # | Read path | Handler | Status |
|---|---|---|---|
| 1 | `NtQuerySystemInformation(SystemFirmwareTableInformation)` | SMBIOS cache patch | closed |
| 2 | WMI `Win32_ComputerSystemProduct.UUID` | same cache | closed |
| 3 | WMI `Win32_BIOS.SerialNumber` | SMBIOS type 0/2 serials | closed |
| 4 | `HKLM\HARDWARE\DESCRIPTION\System\BIOS\*SerialNumber` | reg zone `Z_BIOS` | closed |
| 5 | `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` | reg zone `Z_CRYPTO` | closed |
| 6 | `HKLM\SOFTWARE\Microsoft\SQMClient\MachineId` | reg zone `Z_SQM` | closed |
| 7 | `...\Control\IDConfigDB\Hardware Profiles\*\HwProfileGuid` | reg zone `Z_IDCFG` | closed |
| 8 | `InstallDate`, `ProductId` | reg zone `Z_NTVERSION` | closed |
| 9 | `IOCTL_STORAGE_QUERY_PROPERTY` | serial field overwrite | closed |
| 10 | `IOCTL_SMART_RECEIVE_DRIVE_DATA` | IDENTIFY layout + checksum | closed |
| 11 | `IOCTL_ATA_PASS_THROUGH(_DIRECT)` | words 10-19 + checksum | closed |
| 12 | `IOCTL_SCSI_PASS_THROUGH(_DIRECT)` page 0x80 | strict serial field | closed |
| 13 | same, page 0x83 designators | real->fake scan | closed |
| 14 | `IOCTL_DISK_GET_STORAGEID` | real->fake scan | closed |
| 15 | `Enum\SCSI`, `Enum\STORAGE`, `DeviceMap\Scsi` enumeration | `Z_DEVICE` tail patch | closed |
| 16 | `Services\Disk\Enum`, `Services\PartMgr\Enum` | `Z_ENUM` scan | closed |
| 17 | path opens built from a serial | pre-open fake->real rewrite | closed |
| 18 | `GetVolumeInformation` / `FileFsVolumeInformation` | volume filter | closed |
| 19 | EDID serial bytes (`Enum\DISPLAY`, `EDID` value) | `Z_DISPLAY` + checksum | closed |
| 20 | NIC MAC | `NetworkAddress` via `HWID_FLAG_MAC` | closed, needs adapter restart |
| 21 | Steam machine auth (`ssfn*`, login timestamps) | `steam-reset.ps1` | manual |
| 22 | `IOCTL_SCSI_MINIPORT` | none | **open** |
| 23 | TPM endorsement key | none | **open** |
| 24 | `Win32_Processor.ProcessorId` beyond type 4 | partial | **open** |
| 25 | GPU EDID beyond serial bytes | none | **open** |

Rows 22-25 are the remaining leaks. Rows 9-17 are the ones EAC actually leans on;
if a ban survives a clean gate, work from 22 downward rather than rotating values.