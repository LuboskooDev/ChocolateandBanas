#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <string.h>

#include "hwidabi.h"

static const char* IMGS[] = {
    "RobRun-Win64-Shipping", "start_protected_game", "RobRun.exe",
    "EasyAntiCheat", "steam.exe", "steamwebhelper",
    "hwidctl.exe", "WmiPrvSE.exe", "svchost.exe",
    "powershell.exe", "wmic.exe"
};

static HANDLE Open(void)
{
    return CreateFileA("\\\\.\\HwidSpoof", GENERIC_READ | GENERIC_WRITE,
                       0, NULL, OPEN_EXISTING, 0, NULL);
}

static int CmdTest(void)
{
    HANDLE h = Open();
    HWID_REPORT r;
    DWORD out = 0;

    if (h == INVALID_HANDLE_VALUE) { printf("FAIL open %lu\n", GetLastError()); return 2; }

    memset(&r, 0, sizeof(r));
    if (DeviceIoControl(h, IOCTL_HWID_SELFTEST, NULL, 0, &r, sizeof(r), &out, NULL)) {
        printf("PASS ran=0x%x\n", r.Ran);
        CloseHandle(h);
        return (r.Ran & ST_ALL) == ST_ALL ? 0 : 1;
    }

    printf("FAIL mask=0x%x ran=0x%x err=%lu\n", r.Mask, r.Ran, GetLastError());
    if (r.Mask & ST_DISK)      puts("  disk serial mismatch (filter down?)");
    if (r.Mask & ST_GUID)      puts("  MachineGuid mismatch (callback dead?)");
    if (r.Mask & ST_SMBIOS)    puts("  SMBIOS uuid mismatch (cache scan failed)");
    if (r.Mask & ST_VOLUME)    puts("  volume serial mismatch (volume filter down?)");
    if (r.Mask & ST_SCSI)      puts("  SCSI page 0x80 mismatch");
    if (r.Mask & ST_STORAGEID) puts("  GET_STORAGEID mismatch");
    if (r.Ran != ST_ALL)       printf("  only 0x%x of 0x%x checks ran\n", r.Ran, ST_ALL);

    CloseHandle(h);
    return 1;
}

static int CmdGet(void)
{
    HANDLE h = Open();
    HWID_CONFIG c;
    DWORD out = 0;

    if (h == INVALID_HANDLE_VALUE) { printf("open %lu\n", GetLastError()); return 2; }

    if (DeviceIoControl(h, IOCTL_HWID_GET, NULL, 0, &c, sizeof(c), &out, NULL)) {
        printf("disk =%s\n", c.Fake.Serial);
        printf("guid =%ws\n", c.Fake.MachineGuid);
        printf("flags=0x%lx images=%lu\n", c.Flags, c.ImageCount);
        for (ULONG i = 0; i < c.ImageCount && i < HWID_MAX_IMGS; i++)
            printf("  [%lu] %s\n", i, c.Images[i]);
    } else printf("get err %lu\n", GetLastError());

    CloseHandle(h);
    return 0;
}

static int CmdFlags(ULONG flags)
{
    HANDLE h = Open();
    HWID_FLAGS_IN in;
    DWORD out = 0;

    if (h == INVALID_HANDLE_VALUE) { printf("open %lu\n", GetLastError()); return 2; }

    memset(&in, 0, sizeof(in));
    in.Flags = flags;
    for (size_t i = 0; i < sizeof(IMGS) / sizeof(IMGS[0]); i++) {
        strncpy_s(in.Images[i], HWID_IMG_LEN, IMGS[i], _TRUNCATE);
        in.ImageCount++;
    }

    if (DeviceIoControl(h, IOCTL_HWID_FLAGS, &in, sizeof(in), NULL, 0, &out, NULL))
        printf("flags=0x%lx\n", in.Flags);
    else
        printf("flags err %lu\n", GetLastError());

    CloseHandle(h);
    return 0;
}

static int CmdRegen(void)
{
    HANDLE h = Open();
    DWORD out = 0;

    if (h == INVALID_HANDLE_VALUE) { printf("open %lu\n", GetLastError()); return 2; }

    if (DeviceIoControl(h, IOCTL_HWID_REGEN, NULL, 0, NULL, 0, &out, NULL))
        puts("regenerated");
    else
        printf("regen err %lu\n", GetLastError());

    CloseHandle(h);
    return 0;
}

int main(int argc, char** argv)
{
    if (argc < 2) {
        puts("usage: hwidctl get|regen|test|flags [off|file_scan|mac|both]");
        return 0;
    }
    if (!strcmp(argv[1], "test"))  return CmdTest();
    if (!strcmp(argv[1], "get"))   return CmdGet();
    if (!strcmp(argv[1], "regen")) return CmdRegen();
    if (!strcmp(argv[1], "flags")) {
        const char* w = argc > 2 ? argv[2] : "off";
        if (!strcmp(w, "off"))       return CmdFlags(0);
        if (!strcmp(w, "file_scan")) return CmdFlags(HWID_FLAG_FILE_SCAN);
        if (!strcmp(w, "mac"))       return CmdFlags(HWID_FLAG_MAC);
        if (!strcmp(w, "both"))      return CmdFlags(HWID_FLAG_FILE_SCAN | HWID_FLAG_MAC);
        puts("bad flag word");
        return 2;
    }
    puts("unknown verb");
    return 2;
}