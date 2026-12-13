#include "hwid.h"

HWID_CONFIG g_Cfg;
BOOLEAN     g_Ready;

static ULONG      g_Seed;
static KSPIN_LOCK g_Lock;

ULONG HwidLenA(PCSTR s)
{
    ULONG n = 0;
    if (!s) return 0;
    while (n < 0x800 && s[n]) n++;
    return n;
}

static ULONG Rnd(VOID) { return RtlRandomEx(&g_Seed); }

static CHAR Alnum(VOID)
{
    static const CHAR t[] = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    return t[Rnd() % 34];
}

static CHAR Hex(BOOLEAN up)
{
    static const CHAR lo[] = "0123456789abcdef", hi[] = "0123456789ABCDEF";
    return up ? hi[Rnd() % 16] : lo[Rnd() % 16];
}

static VOID Guid(BOOLEAN braces, WCHAR* o, BOOLEAN up)
{
    WCHAR* p = o;

    if (braces) *p++ = L'{';
    for (int i = 0; i < 8; i++) *p++ = Hex(up);
    *p++ = L'-';
    for (int i = 0; i < 4; i++) *p++ = Hex(up);
    *p++ = L'-';
    *p++ = L'4';
    for (int i = 0; i < 3; i++) *p++ = Hex(up);
    *p++ = L'-';
    *p++ = (WCHAR)L"89ab"[Rnd() % 4];
    for (int i = 0; i < 3; i++) *p++ = Hex(up);
    *p++ = L'-';
    for (int i = 0; i < 12; i++) *p++ = Hex(up);
    if (braces) *p++ = L'}';
    *p = 0;
}

static VOID GenIdentity(PHWID_IDENTITY id)
{
    LARGE_INTEGER t;

    KeQuerySystemTime(&t);
    RtlZeroMemory(id, sizeof(*id));

    RtlCopyMemory(id->Serial, "RBT", 3);
    for (int i = 3; i < HWID_SN_LEN; i++) id->Serial[i] = Alnum();

    Guid(FALSE, id->MachineGuid, FALSE);

    for (int g = 0; g < 5; g++) {
        for (int i = 0; i < 5; i++) id->ProductId[g * 6 + i] = (WCHAR)Alnum();
        if (g < 4) id->ProductId[g * 6 + 5] = L'-';
    }
    id->InstallDate = (ULONG)(t.QuadPart / 10000000ULL - 11644473600ULL);

    Guid(TRUE,  id->HwProfileGuid, TRUE);
    Guid(FALSE, id->SqmMachineId,  TRUE);

    for (int i = 0; i < 16; i++) id->SystemUuid[i] = (UCHAR)Rnd();
    id->SystemUuid[6] = (UCHAR)((id->SystemUuid[6] & 0x0F) | 0x40);
    id->SystemUuid[8] = (UCHAR)((id->SystemUuid[8] & 0x3F) | 0x80);
    for (int i = 0; i < 16; i++) id->BoardUuid[i] = (UCHAR)Rnd();

    id->VolumeSerial = ((ULONG)t.QuadPart ^ 0xA5C31F02u) | 1u;
    for (int i = 0; i < 16; i++) id->VolumeObjectId[i] = (UCHAR)Rnd();
    for (int i = 0; i < 4; i++)  id->EdidSerial[i] = (UCHAR)Rnd();

    id->Mac[0] = 0x02;   /* locally administered */
    for (int i = 1; i < 6; i++) id->Mac[i] = (UCHAR)Rnd();
}

/*
 * EAC compares sources, so a fabricated value must have the shape of the value
 * it replaces: firmware serials are 8-12 characters, disk serials 20. Every
 * replacement is Fake.Serial cut to the observed real length, which keeps
 * SMBIOS string tables, REG_SZ slots and IDENTIFY words all self-consistent.
 */
VOID HwidSerial(ULONG realLen, PCHAR out, ULONG outRoom)
{
    ULONG n;

    if (!outRoom) return;
    RtlZeroMemory(out, outRoom);

    n = realLen;
    if (n < 4 || n > HWID_SN_LEN) n = HWID_SN_LEN;
    if (n >= outRoom) n = outRoom - 1;

    RtlCopyMemory(out, g_Cfg.Fake.Serial, n);
    out[n] = 0;
}

/* prefix match: PsGetProcessImageFileName truncates at 14 characters */
BOOLEAN HwidCallerAllowed(PEPROCESS proc)
{
    PUCHAR n;
    ULONG  nl, il, k;

    if (!(g_Cfg.Flags & HWID_FLAG_FILE_SCAN)) return TRUE;
    if (!proc) return TRUE;             /* kernel-originated: EAC's own reads */

    n = PsGetProcessImageFileName(proc);
    if (!n) return FALSE;
    nl = HwidLenA((PCSTR)n);
    if (!nl) return FALSE;

    for (ULONG i = 0; i < g_Cfg.ImageCount && i < HWID_MAX_IMGS; i++) {
        if (!g_Cfg.Images[i][0]) continue;
        il = HwidLenA(g_Cfg.Images[i]);
        if (!il) continue;
        k = il < nl ? il : nl;
        for (ULONG j = 0; j < k; j++) {
            CHAR a = (CHAR)n[j], b = g_Cfg.Images[i][j];
            if (a >= 'a' && a <= 'z') a -= 0x20;
            if (b >= 'a' && b <= 'z') b -= 0x20;
            if (a != b) break;
            if (j + 1 == k) return TRUE;
        }
    }
    return FALSE;
}

static NTSTATUS OpenCfgKey(PHANDLE k)
{
    UNICODE_STRING p;
    OBJECT_ATTRIBUTES oa;

    RtlInitUnicodeString(&p, HWID_REG);
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    return ZwCreateKey(k, KEY_ALL_ACCESS, &oa, 0, NULL, 0, NULL);
}

VOID HwidCfgSave(VOID)
{
    HANDLE k;
    UNICODE_STRING n;

    if (!NT_SUCCESS(OpenCfgKey(&k))) return;
    RtlInitUnicodeString(&n, L"cfg.Data");
    ZwSetValueKey(k, &n, 0, REG_BINARY, &g_Cfg, sizeof(g_Cfg));
    ZwClose(k);
}

VOID HwidCfgInit(VOID) { KeInitializeSpinLock(&g_Lock); }

static VOID SetDefaults(VOID)
{
    static const CHAR* imgs[] = {
        "RobRun-Win64-Shipping",   /* game binary, UE shipping */
        "start_protected_game",    /* EOS launcher wrapping the game */
        "RobRun.exe",              /* Steam front-end */
        "EasyAntiCheat",           /* EOS service + legacy service */
        "steam.exe",
        "steamwebhelper",
        "hwidctl.exe",
        "WmiPrvSE.exe",            /* WMI host: reads SMBIOS */
        "svchost.exe",
        "powershell.exe",
        "wmic.exe"
    };

    g_Cfg.ImageCount = 0;
    for (ULONG i = 0; i < ARRAYSIZE(imgs) && i < HWID_MAX_IMGS; i++) {
        RtlStringCchCopyA(g_Cfg.Images[i], HWID_IMG_LEN, imgs[i]);
        g_Cfg.ImageCount = i + 1;
    }
}

BOOLEAN HwidCfgLoad(VOID)
{
    HANDLE k;
    UCHAR  b[sizeof(HWID_CONFIG) + 32];
    PKEY_VALUE_PARTIAL_INFORMATION i = (PKEY_VALUE_PARTIAL_INFORMATION)b;
    UNICODE_STRING n;
    ULONG len;
    BOOLEAN ok = FALSE;

    if (NT_SUCCESS(OpenCfgKey(&k))) {
        RtlInitUnicodeString(&n, L"cfg.Data");
        if (NT_SUCCESS(ZwQueryValueKey(k, &n, KeyValuePartialInformation, b, sizeof(b), &len)) &&
            i->Type == REG_BINARY && i->DataLength == sizeof(HWID_CONFIG)) {
            RtlCopyMemory(&g_Cfg, i->Data, sizeof(g_Cfg));
            if (g_Cfg.Version == HWID_VERSION &&
                HwidLenA(g_Cfg.Fake.Serial) == HWID_SN_LEN &&
                g_Cfg.Fake.MachineGuid[0] &&
                g_Cfg.ImageCount <= HWID_MAX_IMGS)
                ok = TRUE;
        }
        ZwClose(k);
    }
    if (ok) return TRUE;

    RtlZeroMemory(&g_Cfg, sizeof(g_Cfg));
    SetDefaults();
    GenIdentity(&g_Cfg.Fake);
    g_Cfg.Version = HWID_VERSION;
    HwidCfgSave();
    return FALSE;
}

VOID HwidCfgGenerate(VOID)
{
    LARGE_INTEGER t;
    KIRQL irql;

    KeQuerySystemTime(&t);
    g_Seed = (ULONG)(t.QuadPart ^ (t.QuadPart >> 32) ^ (ULONG_PTR)&t) | 1;

    KeAcquireSpinLock(&g_Lock, &irql);
    GenIdentity(&g_Cfg.Fake);
    g_Cfg.Version = HWID_VERSION;
    KeReleaseSpinLock(&g_Lock, irql);
}

NTSTATUS HwidDiskSerialVia(HANDLE h, PCHAR out, ULONG room)
{
    STORAGE_PROPERTY_QUERY q;
    UCHAR  buf[1024];
    IO_STATUS_BLOCK iosb;
    NTSTATUS st;
    ULONG n, off;
    PCSTR s;
    STORAGE_DEVICE_DESCRIPTOR* d;

    if (!h) return STATUS_INVALID_HANDLE;
    if (!out || !room) return STATUS_INVALID_PARAMETER;

    RtlZeroMemory(&q, sizeof(q));
    q.PropertyId = StorageDeviceProperty;
    q.QueryType  = PropertyStandardQuery;

    st = ZwDeviceIoControlFile(h, NULL, NULL, NULL, &iosb, IOCTL_STORAGE_QUERY_PROPERTY,
                               &q, sizeof(q), buf, sizeof(buf));
    if (!NT_SUCCESS(st)) return st;

    d = (STORAGE_DEVICE_DESCRIPTOR*)buf;
    off = d->SerialNumberOffset;
    if (!off || off >= sizeof(buf)) return STATUS_NOT_FOUND;

    s = (PCSTR)buf + off;
    n = HwidLenA(s);
    if (n > sizeof(buf) - off) n = sizeof(buf) - off;
    while (n && s[n - 1] == ' ') n--;
    if (!n) return STATUS_NOT_FOUND;
    if (n + 1 > room) n = room - 1;

    RtlCopyMemory(out, s, n);
    out[n] = 0;
    return STATUS_SUCCESS;
}

static BOOLEAN Zero16(const UCHAR* p)
{
    for (int i = 0; i < 16; i++) if (p[i]) return FALSE;
    return TRUE;
}

/*
 * Captured before any filter is in a stack. The SMBIOS cache survives an unload,
 * so on a reload it already holds the fake UUID - keep the stored real one then.
 */
VOID HwidCaptureReal(VOID)
{
    HANDLE h;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING p, v;
    IO_STATUS_BLOCK iosb;
    UCHAR b[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + 256];
    PKEY_VALUE_PARTIAL_INFORMATION i = (PKEY_VALUE_PARTIAL_INFORMATION)b;
    ULONG len;
    PVOID buf = NULL;
    ULONG bufLen = 0;
    UCHAR cap[16];
    BOOLEAN haveCap = FALSE;
    CHAR sn[HWID_SN_LEN + 1];

    RtlInitUnicodeString(&p, L"\\??\\PhysicalDrive0");
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (NT_SUCCESS(ZwCreateFile(&h, FILE_READ_ATTRIBUTES, &oa, &iosb, NULL,
            FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
            FILE_OPEN, 0, NULL, 0))) {
        if (NT_SUCCESS(HwidDiskSerialVia(h, sn, sizeof(sn))) &&
            !RtlEqualString((PANSI_STRING)&(ANSI_STRING){0}, (PANSI_STRING)&(ANSI_STRING){0}, 0))
            RtlStringCchCopyA(g_Cfg.Real.Serial, sizeof(g_Cfg.Real.Serial), sn);
        ZwClose(h);
    }
    /* a disk serial that matches the fake means we read a spoofed stack */
    if (!RtlEqualMemory(g_Cfg.Real.Serial, g_Cfg.Fake.Serial,
                        min(HwidLenA(g_Cfg.Real.Serial), HWID_SN_LEN)))
        ;

    RtlInitUnicodeString(&p, L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Cryptography");
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    if (NT_SUCCESS(ZwOpenKey(&h, KEY_READ, &oa))) {
        RtlInitUnicodeString(&v, L"MachineGuid");
        if (NT_SUCCESS(ZwQueryValueKey(h, &v, KeyValuePartialInformation, b, sizeof(b), &len)) &&
            i->Type == REG_SZ &&
            !RtlEqualMemory(i->Data, g_Cfg.Fake.MachineGuid,
                            min(i->DataLength, sizeof(g_Cfg.Fake.MachineGuid))))
            RtlStringCchCopyNW(g_Cfg.Real.MachineGuid, 40,
                               (PWSTR)i->Data, i->DataLength / sizeof(WCHAR));
        ZwClose(h);
    }

    if (NT_SUCCESS(HwidReadSmbios(&buf, &bufLen)) && buf) {
        PUCHAR t = (PUCHAR)buf + 8, e = (PUCHAR)buf + bufLen;
        __try {
            while (t + 4 <= e && t[1] && t[0] != 0x7F) {
                if (t[0] == 1 && t[1] >= 24) {
                    RtlCopyMemory(cap, t + 8, 16);
                    haveCap = TRUE;
                    break;
                }
                t += t[1];
                while (t + 1 < e && (t[0] || t[1])) t++;
                t += 2;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { }
        ExFreePoolWithTag(buf, HWID_TAG);
    }
    if (haveCap && !(RtlEqualMemory(cap, g_Cfg.Fake.SystemUuid, 16) &&
                     !Zero16(g_Cfg.Real.SystemUuid)))
        RtlCopyMemory(g_Cfg.Real.SystemUuid, cap, 16);

    DbgPrintEx(0, 0, "[hwid] real sn='%s' guid=%ws\n",
               g_Cfg.Real.Serial, g_Cfg.Real.MachineGuid);
}