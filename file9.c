#include "hwid.h"

static PCHAR   g_Table;
static ULONG   g_TableLen;
static BOOLEAN g_Patched;

NTSTATUS HwidReadSmbios(PVOID* out, ULONG* outLen)
{
    UNICODE_STRING u;
    typedef NTSTATUS (NTAPI* PFN)(ULONG, PVOID, ULONG, PULONG);
    PFN qsi;
    PVOID buf;
    ULONG need = 0, len = 0;
    NTSTATUS st;

    *out = NULL;
    *outLen = 0;

    RtlInitUnicodeString(&u, L"NtQuerySystemInformation");
    qsi = (PFN)MmGetSystemRoutineAddress(&u);
    if (!qsi) return STATUS_PROCEDURE_NOT_FOUND;

    st = qsi(SystemFirmwareTableInformation, NULL, 0, &need);
    if (st != STATUS_BUFFER_TOO_SMALL && !NT_SUCCESS(st)) return st;
    if (need < 32 || need > 0x40000) return STATUS_INVALID_PARAMETER;

    buf = ExAllocatePoolWithTag(NonPagedPool, need, HWID_TAG);
    if (!buf) return STATUS_INSUFFICIENT_RESOURCES;

    st = qsi(SystemFirmwareTableInformation, buf, need, &len);
    if (!NT_SUCCESS(st) || len < 0x18 || len > need) {
        ExFreePoolWithTag(buf, HWID_TAG);
        return NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
    }
    *out = buf;
    *outLen = len;
    return STATUS_SUCCESS;
}

static PUCHAR FindImageBase(PVOID anyVa)
{
    PUCHAR p = (PUCHAR)((ULONG_PTR)anyVa & ~(ULONG_PTR)0xFFF);
    PIMAGE_NT_HEADERS nt;

    for (int i = 0; i < 0x2000; i++, p -= 0x1000) {
        __try {
            if (p[0] == 'M' && p[1] == 'Z') {
                nt = (PIMAGE_NT_HEADERS)(p + ((PIMAGE_DOS_HEADER)p)->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE) return p;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { return NULL; }
    }
    return NULL;
}

static BOOLEAN SameBytes(PUCHAR a, PUCHAR b, ULONG n)
{
    __try { return RtlEqualMemory(a, b, n); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }
}

/* qword inside an nt writable section that points at a copy of the table */
static PCHAR LocateCached(PUCHAR probe, ULONG probeLen)
{
    UNICODE_STRING u;
    PVOID anchor;
    PUCHAR base, p;
    PIMAGE_NT_HEADERS nt;
    PIMAGE_SECTION_HEADER s;

    RtlInitUnicodeString(&u, L"PsGetCurrentProcess");
    anchor = MmGetSystemRoutineAddress(&u);
    if (!anchor) return NULL;
    base = FindImageBase(anchor);
    if (!base) return NULL;

    __try {
        nt = (PIMAGE_NT_HEADERS)(base + ((PIMAGE_DOS_HEADER)base)->e_lfanew);
        s  = IMAGE_FIRST_SECTION(nt);
        for (int sec = 0; sec < nt->FileHeader.NumberOfSections; sec++, s++) {
            if (!(s->Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
            p = base + s->VirtualAddress;
            for (ULONG i = 0; i + 8 <= s->Misc.VirtualSize; i += 8) {
                ULONG_PTR cand = *(ULONG_PTR*)(p + i);
                if (cand < 0xFFFF000000000000ULL) continue;
                if (SameBytes((PUCHAR)cand, probe, probeLen)) return (PCHAR)cand;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { }
    return NULL;
}

static BOOLEAN NthStr(PUCHAR* cur, PUCHAR end, UCHAR index)
{
    PUCHAR s = *cur;

    if (!index) return FALSE;
    while (index > 1) {
        while (s < end && *s) s++;
        s++;
        if (s >= end) return FALSE;
        index--;
    }
    if (s >= end || !*s) return FALSE;
    *cur = s;
    return TRUE;
}

/* same-length overwrite: SMBIOS strings are NUL-delimited, lengths must not move */
static VOID PutStr(PUCHAR end, PUCHAR s)
{
    CHAR  sn[HWID_SN_LEN + 1];
    ULONG have = 0, n;

    while (s + have < end && s[have]) have++;
    if (!have) return;

    HwidSerial(have, sn, sizeof(sn));
    n = HwidLenA(sn);
    if (n > have) n = have;

    RtlCopyMemory(s, sn, n);
    if (n < have) RtlZeroMemory(s + n, have - n);
}

static VOID Walk(VOID)
{
    PUCHAR t = (PUCHAR)g_Table, e = t + g_TableLen, s;
    UCHAR type, len, idx;

    while (t + 4 <= e) {
        type = t[0];
        len  = t[1];
        if (type == 0x7F) break;
        if (!len || t + len > e) break;

        idx = 0;
        switch (type) {
        case 1:
            if (len >= 24) RtlCopyMemory(t + 8, g_Cfg.Fake.SystemUuid, 16);
            if (len > 7) idx = t[7];            /* serial */
            break;
        case 2:                                  /* baseboard: serial only, no uuid field */
        case 3:                                  /* chassis: serial */
            if (len > 7) idx = t[7];
            break;
        case 4:
            if (len > 0x20) idx = t[0x20];        /* processor serial */
            break;
        default:
            break;
        }

        if (idx && t + len < e) {
            s = t + len;
            if (NthStr(&s, e, idx)) PutStr(e, s);
        }

        t += len;
        while (t + 1 < e && (t[0] || t[1])) t++;
        t += 2;
    }
}

VOID SmbiosReapply(VOID)
{
    if (!g_Patched || !g_Table) return;
    __try { Walk(); } __except (EXCEPTION_EXECUTE_HANDLER) { }
}

NTSTATUS SmbiosPatch(VOID)
{
    PVOID copy = NULL;
    ULONG len = 0, probeLen;
    PUCHAR structs;
    NTSTATUS st;

    st = HwidReadSmbios(&copy, &len);
    if (!NT_SUCCESS(st)) return st;

    g_TableLen = ((PULONG)copy)[2];
    structs    = (PUCHAR)copy + 8;
    if (g_TableLen < 8 || g_TableLen + 8 > len) {
        ExFreePoolWithTag(copy, HWID_TAG);
        return STATUS_UNSUCCESSFUL;
    }

    probeLen = g_TableLen > HWID_PROBE ? HWID_PROBE : g_TableLen;
    g_Patched = FALSE;

    __try {
        PCHAR cached = LocateCached(structs, probeLen);
        if (cached) {
            g_Table   = cached;
            g_Patched = TRUE;
            Walk();
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { }

    ExFreePoolWithTag(copy, HWID_TAG);
    DbgPrintEx(0, 0, "[hwid] smbios %s\n", g_Patched ? "patched" : "NOT patched");
    return g_Patched ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

BOOLEAN SmbiosIsPatched(VOID) { return g_Patched; }