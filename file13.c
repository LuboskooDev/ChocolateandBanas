#include "hwid.h"

static BOOLEAN EqA(PCSTR a, PCSTR b)
{
    ULONG i = 0;
    for (; a[i] && b[i]; i++) if (a[i] != b[i]) return FALSE;
    return a[i] == b[i];
}

static BOOLEAN OpenDrive(PHANDLE h)
{
    UNICODE_STRING p;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;

    RtlInitUnicodeString(&p, L"\\??\\PhysicalDrive0");
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    return NT_SUCCESS(ZwCreateFile(h,
        FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_ATTRIBUTES,
        &oa, &iosb, NULL, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN, 0, NULL, 0));
}

static VOID TestScsi(HANDLE h, PHWID_REPORT r, PCHAR sn)
{
    SCSI_PASS_THROUGH_DIRECT* s;
    UCHAR cdb[16], data[252];
    UCHAR buf[sizeof(SCSI_PASS_THROUGH_DIRECT) + 64];
    IO_STATUS_BLOCK iosb;

    r->Ran |= ST_SCSI;
    RtlZeroMemory(buf, sizeof(buf));
    RtlZeroMemory(cdb, sizeof(cdb));
    RtlZeroMemory(data, sizeof(data));

    s = (SCSI_PASS_THROUGH_DIRECT*)buf;
    s->Length = sizeof(*s);
    s->CdbLength = 6;
    s->DataIn = TRUE;
    s->DataBuffer = data;
    s->DataTransferLength = sizeof(data);
    s->TimeOutValue = 10;
    s->Cdb[0] = 0x12;
    s->Cdb[1] = 0x01;      /* EVPD */
    s->Cdb[2] = 0x80;      /* unit serial */

    if (!NT_SUCCESS(ZwDeviceIoControlFile(h, NULL, NULL, NULL, &iosb,
            IOCTL_SCSI_PASS_THROUGH_DIRECT, s, sizeof(*s), s, sizeof(buf))) ||
        data[1] != 0x80 || !data[3]) {
        r->Mask |= ST_SCSI;
        return;
    }
    for (ULONG i = 0; i < data[3] && sn[i]; i++)
        if (data[4 + i] != (UCHAR)sn[i]) { r->Mask |= ST_SCSI; return; }
}

static VOID TestStorageId(HANDLE h, PHWID_REPORT r, PCHAR sn)
{
    UCHAR buf[1024];
    IO_STATUS_BLOCK iosb;
    ULONG n = HwidLenA(sn);

    r->Ran |= ST_STORAGEID;
    RtlZeroMemory(buf, sizeof(buf));

    if (!NT_SUCCESS(ZwDeviceIoControlFile(h, NULL, NULL, NULL, &iosb,
            IOCTL_DISK_GET_STORAGEID, NULL, 0, buf, sizeof(buf))) || !n) {
        r->Mask |= ST_STORAGEID;
        return;
    }
    for (ULONG i = 0; i + n <= sizeof(buf); i++)
        if (!_strnicmp((PCSTR)buf + i, sn, n)) return;
    r->Mask |= ST_STORAGEID;
}

NTSTATUS HwidSelfTest(PHWID_REPORT r)
{
    HANDLE h;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING p, v;
    IO_STATUS_BLOCK iosb;
    UCHAR b[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + 256];
    PKEY_VALUE_PARTIAL_INFORMATION pi = (PKEY_VALUE_PARTIAL_INFORMATION)b;
    ULONG len = 0;
    CHAR sn[HWID_SN_LEN + 2];

    RtlZeroMemory(r, sizeof(*r));

    if (OpenDrive(&h)) {
        CHAR want[HWID_SN_LEN + 1];

        r->Ran |= ST_DISK;
        RtlCopyMemory(want, g_Cfg.Fake.Serial, HWID_SN_LEN);
        want[HWID_SN_LEN - 1] = '0';
        want[HWID_SN_LEN] = 0;

        if (NT_SUCCESS(HwidDiskSerialVia(h, sn, sizeof(sn)))) {
            if (!EqA(sn, want)) r->Mask |= ST_DISK;
            else { TestScsi(h, r, sn); TestStorageId(h, r, sn); }
        } else {
            r->Mask |= ST_DISK;
        }
        ZwClose(h);
    } else {
        r->Mask |= ST_DISK;
    }

    r->Ran |= ST_GUID;
    RtlInitUnicodeString(&p, L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Cryptography");
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (NT_SUCCESS(ZwOpenKey(&h, KEY_READ, &oa))) {
        RtlInitUnicodeString(&v, L"MachineGuid");
        if (!(NT_SUCCESS(ZwQueryValueKey(h, &v, KeyValuePartialInformation, b, sizeof(b), &len)) &&
              pi->Type == REG_SZ && !wcscmp((PWSTR)pi->Data, g_Cfg.Fake.MachineGuid)))
            r->Mask |= ST_GUID;
        ZwClose(h);
    } else r->Mask |= ST_GUID;

    r->Ran |= ST_SMBIOS;
    {
        PVOID copy = NULL;
        ULONG clen = 0;

        if (NT_SUCCESS(HwidReadSmbios(&copy, &clen)) && clen > 0x20) {
            PUCHAR t = (PUCHAR)copy + 8, e = (PUCHAR)copy + clen;
            BOOLEAN ok = FALSE;
            __try {
                while (t + 4 <= e && t[1]) {
                    if (t[0] == 1 && t[1] >= 24) {
                        ok = RtlEqualMemory(t + 8, g_Cfg.Fake.SystemUuid, 16);
                        break;
                    }
                    t += t[1];
                    while (t + 1 < e && (t[0] || t[1])) t++;
                    t += 2;
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) { }
            if (!ok) r->Mask |= ST_SMBIOS;
            ExFreePoolWithTag(copy, HWID_TAG);
        } else r->Mask |= ST_SMBIOS;
    }

    r->Ran |= ST_VOLUME;
    {
        UCHAR vb[sizeof(FILE_FS_VOLUME_INFORMATION) + 64];
        FILE_FS_VOLUME_INFORMATION* vi = (FILE_FS_VOLUME_INFORMATION)vb;

        RtlInitUnicodeString(&p, L"\\??\\C:");
        InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (NT_SUCCESS(ZwCreateFile(&h, FILE_READ_ATTRIBUTES, &oa, &iosb, NULL,
                FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN, 0, NULL, 0))) {
            if (!(NT_SUCCESS(ZwQueryVolumeInformationFile(h, &iosb, vi, sizeof(vb),
                    FileFsVolumeInformation)) &&
                  vi->VolumeSerialNumber == g_Cfg.Fake.VolumeSerial))
                r->Mask |= ST_VOLUME;
            ZwClose(h);
        } else r->Mask |= ST_VOLUME;
    }

    return r->Mask ? STATUS_UNSUCCESSFUL : STATUS_SUCCESS;
}