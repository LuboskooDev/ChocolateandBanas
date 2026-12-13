# Design

## Threat model

EAC does not read one HWID. It reads several sources and checks they agree:

* SMBIOS type 1/2/3/4 strings and the system UUID
* `HKLM\HARDWARE\DESCRIPTION\System\BIOS` serials
* `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`
* volume serial numbers
* `STORAGE_DEVICE_DESCRIPTOR`, ATA IDENTIFY, SCSI inquiry, `Enum\SCSI` instance keys

One changed source among five is more suspicious than none. So every source is
served the same fabricated machine, and every fabricated value is
**length-matched** to the real one it replaces.

## Mechanisms

### SMBIOS cache patch (`smbios.c`)

`NtQuerySystemInformation(SystemFirmwareTableInformation)` returns a copy of a
table nt keeps in a writable section. `LocateCached` takes a 64-byte prefix of
the real table and scans nt's writable sections for a qword pointing at matching
bytes. The located table is edited in place, so all later queries see the fake.

Strings are overwritten in place with the same length. SMBIOS string tables are
NUL-delimited, so any length change shifts every following structure.

Type 2 (baseboard) has no UUID field: only its serial is patched. A 16-byte write
at offset 8 would land on the asset tag.

### Registry callback (`reg.c`)

`CmRegisterCallbackEx`. On `RegNtPostQueryValueKey` the returned buffer belongs
to the caller and is already filled, so it can be edited in place. `ZoneOf`
resolves the key object to its path so only relevant keys are touched.

On `RegNtPreOpenKey(Ex)` the requested path is scanned for the fake serial and
rewritten to the real one, so an open built from a fake ID still resolves. The
rewritten name must outlive the callback, so it lives in a pool allocation
anchored on the operation's `CallContext` and is released in the matching post
callback. `RegNtPostEnumerateKey` mirrors it, so directory listings show fakes.

### Storage filters (`disk.c`)

Devices are attached above the top of each stack and above every filesystem
volume, so user IRPs arrive there first. Reads, writes, PnP, power and open/close
are forwarded with `IoSkipCurrentIrpStackLocation`; the five HWID-bearing IOCTLs
get a completion routine that edits the filled buffer.

* `STORAGE_QUERY_PROPERTY` — serial field
* `ATA_PASS_THROUGH(_DIRECT)` — IDENTIFY words 10-19, drive checksum recomputed
* `SCSI_PASS_THROUGH(_DIRECT)` — EVPD page 0x80 unit serial
* `QUERY_VOLUME_INFORMATION` — `FileFsVolumeInformation.VolumeSerialNumber`

### Serial shaping (`HwidSerialFor`)

Disk serials are 20 characters; firmware serials are 8-12. A value that does not
match the shape of its slot is a tell. Every replacement is
`Fake.Serial[0..len(real)]`, and the disk index replaces the last character so
two drives differ.

## Gating

`HwidCallerAllowed` is a case-insensitive **prefix** match, because
`PsGetProcessImageFileName` truncates at 14 characters. `NULL` requestor means a
kernel-originated IRP and is always allowed.

## Known gaps

* `IOCTL_DISK_GET_STORAGEID` — instance path is not rebuilt
* SCSI page 0x83 device identification descriptors
* `IOCTL_SMART_RECEIVE_DRIVE_DATA`, `IOCTL_SCSI_MINIPORT`
* `Win32_Processor.ProcessorId` (SMBIOS type 4 processor ID field)
* TPM endorsement key
* GPU EDID beyond the four serial bytes
* `NetworkAddress` needs an adapter restart to take effect
* volume serial is patched per query; the FS may cache it