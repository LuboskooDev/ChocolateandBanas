# Design

## Threat model

EAC reads many sources and compares them. One changed source among many is more
suspicious than none, so every source is served the same fabricated machine and
every fabricated value is **length-matched** to the value it replaces.

`docs/EAC-SURFACE.md` is the audit list of what is answered and what is not.

## Mechanisms

### SMBIOS cache patch (`smbios.c`)

`NtQuerySystemInformation(SystemFirmwareTableInformation)` copies a table nt keeps
in a writable section. `LocateCached` takes a 64-byte prefix of the real table and
scans nt's writable sections for a qword pointing at those bytes, then edits the
table in place. Writable section means no code page is touched, which keeps EAC's
`ntoskrnl` integrity pass clean.

Type 1 gets the UUID and its serial. Types 2, 3 and 4 have no UUID field, so only
their serial string is replaced - a 16-byte write at type 2 offset 8 would land on
the asset tag.

Strings are overwritten at their original length; SMBIOS string tables are
NUL-delimited and any length change shifts every following structure.

### Registry callback (`reg.c`)

`CmRegisterCallbackEx`. Post-query buffers belong to the caller and are already
filled, so they are edited in place. `ZoneOf` resolves the key object to a path so
only relevant keys are touched.

Device zones get the trailing token rewritten only when it equals the captured real
serial or is plausibly a serial - `Rev_R022` is a firmware revision and must be
left alone. Everything else in those zones goes through a literal real->fake scan.

Pre-open rewrites a fake serial back to the real one so a path built from the fake
still resolves; the rewritten name lives in a pool block anchored on the
operation's CallContext and is freed in the post callback.

### Storage filters (`disk.c`)

Devices attach above the top of each stack and above every filesystem volume. Read,
write, PnP, power and open/close are forwarded; the HWID-bearing IOCTLs get a
completion routine:

    STORAGE_QUERY_PROPERTY      serial field
    SMART_RECEIVE_DRIVE_DATA    IDENTIFY layout, checksum recomputed
    ATA_PASS_THROUGH(_DIRECT)   IDENTIFY words 10-19, checksum recomputed
    DISK_GET_STORAGEID          real->fake scan
    SCSI_PASS_THROUGH(_DIRECT)  page 0x80 strict, page 0x83 scan
    QUERY_VOLUME_INFORMATION    VolumeSerialNumber

### Serial shaping (`HwidSerial`)

Firmware serials are 8-12 characters, disk serials 20. Every replacement is
`Fake.Serial[0..len(real)]`, and the disk index replaces the last character so two
drives differ. Values therefore keep their original shape and stay consistent
across sources.

## Gating

Case-insensitive **prefix** match, because `PsGetProcessImageFileName` truncates at
14 characters. `NULL` requestor means kernel-originated - EAC's own driver - and is
always allowed.

## Constraints

* no `.text` hook anywhere: SMBIOS writes include no code, registry and disk are
  filters
* filter devices are unnamed, so a `\Device\<name>` walk finds nothing; only the
  control device is named
* ambient artefact is the service key and `\Driver\hwidspoof` in the object
  directory

## Open, by priority

1. Steam machine-auth state (`ssfn*`, `loginusers.vdf`) - covered by
   `steam-reset.ps1`, usermode only
2. `IOCTL_SCSI_MINIPORT` (SMART via miniport)
3. TPM endorsement key and `Win32_Processor.ProcessorId` beyond SMBIOS type 4
4. GPU EDID beyond the four serial bytes
5. volume serial is patched per query; the filesystem may cache it
6. `NetworkAddress` needs an adapter restart