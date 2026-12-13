#include "hwid.h"

#define NET_CLASS \
    L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}"

/*
 * NetworkAddress is the NDIS miniport's own override, read at bind time - no hook.
 * The adapter must be restarted (disable/enable or replug) to pick it up.
 */
NTSTATUS MacApply(VOID)
{
    HANDLE root, sub;
    NTSTATUS st;
    UNICODE_STRING p, v;
    OBJECT_ATTRIBUTES oa;
    UCHAR idx[128];
    PKEY_BASIC_INFORMATION bi = (PKEY_BASIC_INFORMATION)idx;
    WCHAR name[256], mac[13];
    ULONG i;

    if (g_Cfg.Fake.Mac[0] != 0x02) return STATUS_INVALID_PARAMETER;

    RtlStringCchPrintfW(mac, 13, L"%02X%02X%02X%02X%02X%02X",
        g_Cfg.Fake.Mac[0], g_Cfg.Fake.Mac[1], g_Cfg.Fake.Mac[2],
        g_Cfg.Fake.Mac[3], g_Cfg.Fake.Mac[4], g_Cfg.Fake.Mac[5]);

    RtlInitUnicodeString(&p, NET_CLASS);
    InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    st = ZwOpenKey(&root, KEY_READ, &oa);
    if (!NT_SUCCESS(st)) return st;

    for (i = 0; i < 16; i++) {
        st = ZwEnumerateKey(root, i, KeyBasicInformation, idx, sizeof(idx), NULL);
        if (!NT_SUCCESS(st)) break;
        if (!bi->NameLength) continue;

        RtlStringCchCopyW(name, ARRAYSIZE(name), NET_CLASS);
        RtlStringCchCatW(name, ARRAYSIZE(name), L"\\");
        RtlStringCchCatNW(name, ARRAYSIZE(name), bi->Name, bi->NameLength / sizeof(WCHAR));

        RtlInitUnicodeString(&p, name);
        InitializeObjectAttributes(&oa, &p, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
        if (!NT_SUCCESS(ZwOpenKey(&sub, KEY_SET_VALUE, &oa))) continue;

        RtlInitUnicodeString(&v, L"NetworkAddress");
        ZwSetValueKey(sub, &v, 0, REG_SZ, mac, (ULONG)((wcslen(mac) + 1) * sizeof(WCHAR)));
        ZwClose(sub);
    }

    ZwClose(root);
    return STATUS_SUCCESS;
}