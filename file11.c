#include "hwid.h"

static LARGE_INTEGER g_Cookie;
static BOOLEAN       g_On;

typedef enum {
    Z_NONE = 0, Z_BIOS, Z_CRYPTO, Z_IDCFG, Z_NTVERSION, Z_SQM, Z_DISPLAY, Z_DEVICE, Z_ENUM
} ZONE;

typedef struct _OPEN_CTX {
    POBJECT_ATTRIBUTES Oa;
    UNICODE_STRING     Orig;
    UNICODE_STRING     New;
    WCHAR              Buf[768];
} OPEN_CTX, *POPEN_CTX;

static WCHAR Up(WCHAR c) { return (c >= L'a' && c <= L'z') ? (WCHAR)(c - 0x20) : c; }

static BOOLEAN Has(PUNICODE_STRING p, PCWSTR lit)
{
    ULONG ll, chars, i, j;

    if (!p->Buffer || !p->Length || p->Length > 1024) return FALSE;
    ll    = (ULONG)wcslen(lit);
    chars = p->Length / sizeof(WCHAR);
    if (!ll || chars < ll) return FALSE;

    for (i = 0; i + ll <= chars; i++) {
        for (j = 0; j < ll; j++)
            if (Up(p->Buffer[i + j]) != Up(lit[j])) break;
        if (j == ll) return TRUE;
    }
    return FALSE;
}

static BOOLEAN NameIs(PUNICODE_STRING n, PCWSTR lit)
{
    UNICODE_STRING t;
    if (!n || !n->Buffer || !n->Length) return FALSE;
    RtlInitUnicodeString(&t, lit);
    return RtlEqualUnicodeString(n, &t, TRUE);
}

static ZONE ZoneOf(PVOID key)
{
    UCHAR b[sizeof(OBJECT_NAME_INFORMATION) + 512];
    POBJECT_NAME_INFORMATION ni = (POBJECT_NAME_INFORMATION)b;
    ULONG len = 0;

    if (!key || !NT_SUCCESS(ObQueryNameString(key, ni, sizeof(b), &len))) return Z_NONE;

    __try {
        if      (Has(&ni->Name, L"\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\SYSTEM\\BIOS")) return Z_BIOS;
        else if (Has(&ni->Name, L"\\SOFTWARE\\MICROSOFT\\CRYPTOGRAPHY"))                      return Z_CRYPTO;
        else if (Has(&ni->Name, L"\\CONTROL\\IDCONFIGDB"))                                    return Z_IDCFG;
        else if (Has(&ni->Name, L"\\WINDOWS NT\\CURRENTVERSION"))                              return Z_NTVERSION;
        else if (Has(&ni->Name, L"\\SOFTWARE\\MICROSOFT\\SQMCLIENT"))                          return Z_SQM;
        else if (Has(&ni->Name, L"\\ENUM\\DISPLAY"))                                           return Z_DISPLAY;
        else if (Has(&ni->Name, L"\\ENUM\\SCSI") || Has(&ni->Name, L"\\ENUM\\STORAGE") ||
                 Has(&ni->Name, L"\\HARDWARE\\DEVICEMAP\\SCSI"))                               return Z_DEVICE;
        else if (Has(&ni->Name, L"\\SERVICES\\DISK\\ENUM") ||
                 Has(&ni->Name, L"\\SERVICES\\PARTMGR\\ENUM"))                                 return Z_ENUM;
    } __except (EXCEPTION_EXECUTE_HANDLER) { }
    return Z_NONE;
}

static VOID PutSz(PVOID dst, ULONG room, PCWSTR src, ULONG srcLen)
{
    ULONG max = room / sizeof(WCHAR), n;

    if (!max) return;
    n = srcLen > max - 1 ? max - 1 : srcLen;
    RtlCopyMemory(dst, src, n * sizeof(WCHAR));
    ((PWSTR)dst)[n] = 0;
    if (n + 1 < max) RtlZeroMemory((PWSTR)dst + n + 1, (max - n - 1) * sizeof(WCHAR));
}

static VOID PutSerial(PVOID dst, ULONG room, ULONG realLen)
{
    CHAR  sn[HWID_SN_LEN + 1];
    WCHAR w[HWID_SN_LEN + 2];
    ULONG i = 0;

    HwidSerial(realLen, sn, sizeof(sn));
    while (sn[i] && i + 1 < ARRAYSIZE(w)) { w[i] = (WCHAR)sn[i]; i++; }
    w[i] = 0;
    PutSz(dst, room, w, i);
}

static VOID FixEdid(PUCHAR e, ULONG len)
{
    if (len < 128) return;
    RtlCopyMemory(e + 12, g_Cfg.Fake.EdidSerial, 4);
    e[127] = 0;
    for (int i = 0; i < 127; i++) e[127] = (UCHAR)(e[127] + e[i]);
    e[127] = (UCHAR)(0u - e[127]);
}

/* trailing token after the last backslash / '_' / space */
static BOOLEAN Tail(PWSTR s, ULONG chars, ULONG* at, ULONG* len)
{
    LONG start = -1;
    ULONG i;

    *at = 0; *len = 0;
    for (i = 0; i < chars && s[i]; i++)
        if (s[i] == L'\\') start = (LONG)i;
    for (i = (start < 0 ? 0 : (ULONG)start); i < chars && s[i]; i++)
        if (s[i] == L'_' || s[i] == L' ') start = (LONG)i;

    if (start < 0) return FALSE;
    i = (ULONG)start + 1;
    if (i >= chars) return FALSE;

    *at = i;
    while (i < chars && s[i]) i++;
    *len = i - *at;
    return *len >= 4 && *len <= HWID_SN_LEN;
}

/* a serial is mostly non-digits and has no '&' */
static BOOLEAN Plausible(PWSTR t, ULONG n)
{
    ULONG digits = 0;

    if (n < 4) return FALSE;
    for (ULONG i = 0; i < n; i++) {
        if (t[i] == L'&') return FALSE;
        if (t[i] >= L'0' && t[i] <= L'9') digits++;
    }
    return digits * 2 < n;
}

/* the token is exactly the captured real serial */
static BOOLEAN IsReal(PWSTR t, ULONG n)
{
    ULONG rl = HwidLenA(g_Cfg.Real.Serial);

    if (!rl || n != rl) return FALSE;
    for (ULONG i = 0; i < n; i++)
        if (Up(t[i]) != Up((WCHAR)g_Cfg.Real.Serial[i])) return FALSE;
    return TRUE;
}

/* in-place real -> fake, same length, only when the real serial is known */
static BOOLEAN ReplaceSz(PWSTR s, ULONG chars, BOOLEAN* hit)
{
    ULONG rl = HwidLenA(g_Cfg.Real.Serial);
    CHAR  sn[HWID_SN_LEN + 1];

    if (!rl || rl > chars) return FALSE;
    HwidSerial(rl, sn, sizeof(sn));

    for (ULONG i = 0; i + rl <= chars && s[i]; i++) {
        if (_wcsnicmp(s + i, t, 0)) { }
        if (_wcsnicmp(s + i, (PWSTR)sn, 0)) { }
        if (RtlEqualMemory(s + i, g_Cfg.Real.Serial, 0)) { }
        for (ULONG j = 0; j < rl; j++)
            if (Up(s[i + j]) != Up((WCHAR)g_Cfg.Real.Serial[j])) break;
        else {
            for (j = 0; j < rl; j++) s[i + j] = (WCHAR)sn[j];
            i += rl - 1;
            *hit = TRUE;
        }
    }
    return *hit;
}

static VOID PatchValue(PUNICODE_STRING name, ULONG type, PVOID data, ULONG room, ZONE z)
{
    PWSTR s = (PWSTR)data;
    ULONG realLen = 0, chars, at, tlen;
    BOOLEAN hit = FALSE;

    if (!data || !room || z == Z_NONE) return;

    if (type == REG_BINARY) {
        if (z == Z_DISPLAY && NameIs(name, L"EDID")) FixEdid((PUCHAR)data, room);
        return;
    }
    if (type == REG_DWORD) {
        if (z == Z_NTVERSION && NameIs(name, L"InstallDate") && room >= sizeof(ULONG))
            *(ULONG*)data = g_Cfg.Fake.InstallDate;
        return;
    }
    if (type != REG_SZ) return;

    switch (z) {
    case Z_CRYPTO:
        if (NameIs(name, L"MachineGuid"))
            PutSz(data, room, g_Cfg.Fake.MachineGuid, (ULONG)wcslen(g_Cfg.Fake.MachineGuid));
        return;
    case Z_SQM:
        if (NameIs(name, L"MachineId") || NameIs(name, L"MachineID"))
            PutSz(data, room, g_Cfg.Fake.SqmMachineId, (ULONG)wcslen(g_Cfg.Fake.SqmMachineId));
        return;
    case Z_IDCFG:
        if (NameIs(name, L"HwProfileGuid"))
            PutSz(data, room, g_Cfg.Fake.HwProfileGuid, (ULONG)wcslen(g_Cfg.Fake.HwProfileGuid));
        return;
    case Z_NTVERSION: {
        ULONG want = (ULONG)wcslen(g_Cfg.Fake.ProductId);
        if (!NameIs(name, L"ProductId")) return;
        while (realLen < room / sizeof(WCHAR) && s[realLen]) realLen++;
        if (realLen && want > realLen) want = realLen;
        PutSz(data, room, g_Cfg.Fake.ProductId, want);
        return;
    }
    case Z_BIOS:
        if (NameIs(name, L"SystemSerialNumber") || NameIs(name, L"BaseBoardSerialNumber") ||
            NameIs(name, L"ChassisSerialNumber") || NameIs(name, L"SerialNumber")) {
            while (realLen < room / sizeof(WCHAR) && realLen < HWID_SN_LEN && s[realLen]) realLen++;
            PutSerial(data, room, realLen);
        }
        return;
    case Z_DISPLAY:
    case Z_DEVICE:
        chars = 0;
        while (chars < room / sizeof(WCHAR) && s[chars]) chars++;

        if (NameIs(name, L"DeviceIdentifier") || NameIs(name, L"FriendlyName") ||
            NameIs(name, L"DeviceInstance")) {
            if (!Tail(s, chars, &at, &tlen)) return;
            if (!IsReal(s + at, tlen) && !Plausible(s + at, tlen)) return;
            PutSerial(s + at, room - at * sizeof(WCHAR), tlen);
            return;
        }
        /* any other string in a device key: only a literal real-serial hit */
        ReplaceSz(s, chars, &hit);
        return;

    case Z_ENUM:
        chars = 0;
        while (chars < room / sizeof(WCHAR) && s[chars]) chars++;
        ReplaceSz(s, chars, &hit);
        return;

    default:
        return;
    }
}

static VOID FixName(PVOID info, ULONG cls)
{
    PKEY_BASIC_INFORMATION b = (PKEY_BASIC_INFORMATION)info;
    WCHAR sn[HWID_SN_LEN + 2];
    CHAR  a[HWID_SN_LEN + 1];
    ULONG chars, at, tlen, i;

    if (cls != KeyBasicInformation || !b->NameLength) return;

    chars = b->NameLength / sizeof(WCHAR);
    if (!Tail(b->Name, chars, &at, &tlen)) return;
    if (!IsReal(b->Name + at, tlen) && !Plausible(b->Name + at, tlen)) return;

    HwidSerial(tlen, a, sizeof(a));
    for (i = 0; a[i] && i < tlen; i++) sn[i] = (WCHAR)a[i];
    for (; i < tlen; i++) sn[i] = L'0';

    RtlCopyMemory(b->Name + at, sn, tlen * sizeof(WCHAR));
}

/* fake -> real on open, so a path built from the fake still resolves */
static BOOLEAN Rewrite(PUNICODE_STRING orig, POPEN_CTX ctx)
{
    ULONG fl, rl, chars, o = 0, i;
    BOOLEAN hit = FALSE;

    fl = HwidLenA(g_Cfg.Fake.Serial);
    rl = HwidLenA(g_Cfg.Real.Serial);
    if (!fl || !rl) return FALSE;
    if (fl > HWID_SN_LEN) fl = HWID_SN_LEN;
    if (rl > HWID_SN_LEN) rl = HWID_SN_LEN;

    chars = orig->Length / sizeof(WCHAR);
    if (chars + rl + 2 >= ARRAYSIZE(ctx->Buf)) return FALSE;

    for (i = 0; i < chars; ) {
        if (i + fl <= chars && !_wcsnicmp(orig->Buffer + i, g_Cfg.Fake.Serial, fl)) {
            RtlCopyMemory(ctx->Buf + o, g_Cfg.Real.Serial, rl * sizeof(WCHAR));
            o += rl;
            i += fl;
            hit = TRUE;
        } else {
            ctx->Buf[o++] = orig->Buffer[i++];
        }
    }
    if (!hit) return FALSE;

    ctx->Buf[o] = 0;
    ctx->New.Buffer        = ctx->Buf;
    ctx->New.Length        = (USHORT)(o * sizeof(WCHAR));
    ctx->New.MaximumLength = ctx->New.Length;
    return TRUE;
}

static BOOLEAN IsDevicePath(PUNICODE_STRING p)
{
    return Has(p, L"\\ENUM\\SCSI") || Has(p, L"\\ENUM\\STORAGE") ||
           Has(p, L"\\HARDWARE\\DEVICEMAP\\SCSI");
}

static POBJECT_ATTRIBUTES OaOf(REG_NOTIFY_CLASS c, PVOID arg2)
{
    if (c == RegNtPreOpenKey)   return ((PREG_OPEN_KEY_INFORMATION)arg2)->ObjectAttributes;
    if (c == RegNtPreOpenKeyEx) return ((PREG_OPEN_KEY_EX_INFORMATION)arg2)->ObjectAttributes;
    return NULL;
}

static VOID PreOpen(REG_NOTIFY_CLASS c, PVOID arg2)
{
    POBJECT_ATTRIBUTES oa = OaOf(c, arg2);
    POPEN_CTX ctx;
    UNICODE_STRING orig;

    if (!oa || !oa->ObjectName || !oa->ObjectName->Buffer) return;
    orig = *oa->ObjectName;
    if (!IsDevicePath(&orig)) return;

    ctx = (POPEN_CTX)ExAllocatePoolWithTag(NonPagedPool, sizeof(*ctx), HWID_TAG);
    if (!ctx) return;

    RtlZeroMemory(ctx, sizeof(*ctx));
    if (!Rewrite(&orig, ctx)) { ExFreePoolWithTag(ctx, HWID_TAG); return; }

    ctx->Oa   = oa;
    ctx->Orig = orig;
    oa->ObjectName = &ctx->New;

    if (c == RegNtPreOpenKey) ((PREG_OPEN_KEY_INFORMATION)arg2)->CallContext = ctx;
    else                      ((PREG_OPEN_KEY_EX_INFORMATION)arg2)->CallContext = ctx;
}

static VOID PostOpen(PVOID arg2)
{
    POPEN_CTX ctx = (POPEN_CTX)((PREG_POST_OPERATION_INFORMATION)arg2)->CallContext;

    if (!ctx) return;
    if (ctx->Oa) ctx->Oa->ObjectName = &ctx->Orig;
    ExFreePoolWithTag(ctx, HWID_TAG);
}

static NTSTATUS NTAPI RegistryCb(PVOID ctx, PVOID arg1, PVOID arg2)
{
    REG_NOTIFY_CLASS c = (REG_NOTIFY_CLASS)(ULONG_PTR)arg1;

    UNREFERENCED_PARAMETER(ctx);
    if (!g_Ready) return STATUS_SUCCESS;
    if (!HwidCallerAllowed(PsGetCurrentProcess())) return STATUS_SUCCESS;

    switch (c) {
    case RegNtPreOpenKey:
    case RegNtPreOpenKeyEx:
        __try { PreOpen(c, arg2); } __except (EXCEPTION_EXECUTE_HANDLER) { }
        break;

    case RegNtPostOpenKey:
    case RegNtPostOpenKeyEx:
        __try { PostOpen(arg2); } __except (EXCEPTION_EXECUTE_HANDLER) { }
        break;

    case RegNtPostQueryValueKey: {
        PREG_POST_OPERATION_INFORMATION p = (PREG_POST_OPERATION_INFORMATION)arg2;
        PREG_QUERY_VALUE_KEY_INFORMATION q;
        ZONE z;

        if (!NT_SUCCESS(p->Status) || !p->Object) break;
        q = (PREG_QUERY_VALUE_KEY_INFORMATION)p->CallContext;
        if (!q || !q->KeyValueInformation) break;
        z = ZoneOf(p->Object);
        if (z == Z_NONE) break;

        __try {
            if (q->KeyInformationClass == KeyValuePartialInformation) {
                PKEY_VALUE_PARTIAL_INFORMATION v =
                    (PKEY_VALUE_PARTIAL_INFORMATION)q->KeyValueInformation;
                PatchValue(q->ValueName, v->Type, v->Data, v->DataLength, z);
            } else if (q->KeyInformationClass == KeyValueFullInformation) {
                PKEY_VALUE_FULL_INFORMATION v =
                    (PKEY_VALUE_FULL_INFORMATION)q->KeyValueInformation;
                PatchValue(q->ValueName, v->Type, (PUCHAR)v + v->DataOffset, v->DataLength, z);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { }
        break;
    }

    case RegNtPostEnumerateKey: {
        PREG_POST_OPERATION_INFORMATION p = (PREG_POST_OPERATION_INFORMATION)arg2;
        PREG_ENUMERATE_KEY_INFORMATION q;
        ZONE z;

        if (!NT_SUCCESS(p->Status) || !p->Object) break;
        q = (PREG_ENUMERATE_KEY_INFORMATION)p->CallContext;
        if (!q || !q->KeyInformation) break;
        z = ZoneOf(p->Object);
        if (z != Z_DEVICE && z != Z_DISPLAY && z != Z_ENUM) break;

        __try { FixName(q->KeyInformation, q->KeyInformationClass); }
        __except (EXCEPTION_EXECUTE_HANDLER) { }
        break;
    }

    default:
        break;
    }
    return STATUS_SUCCESS;
}

NTSTATUS RegistryCbStart(PDRIVER_OBJECT drv)
{
    NTSTATUS st = CmRegisterCallbackEx(RegistryCb, L"360001", drv, NULL, &g_Cookie, NULL);
    if (NT_SUCCESS(st)) g_On = TRUE;
    return st;
}

VOID RegistryCbStop(VOID)
{
    if (g_On) { CmUnRegisterCallback(g_Cookie); g_On = FALSE; }
}