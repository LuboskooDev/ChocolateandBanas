#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <string.h>

#include "hwidabi.h"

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
    if (r.Mask & ST_DISK)   puts("  disk serial mismatch (filter down?)");
    if (r.Mask & ST_GUID)   puts("  MachineGuid mismatch (callback dead?)");
    if (r.Mask & ST_SMBIOS) puts("  SMBIOS uuid mismatch (cache scan failed?)");
    if (r.Mask & ST_VOLUME) puts("  volume serial mismatch (volume filter down?)");
    if (r.Ran != ST_ALL)    printf("  only 0x%x of 0x%x checks ran\n", r.Ran, ST_ALL);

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

static int CmdFlags(int on)
{
    static const char* imgs[] = {
        "RobRun-Win64-S", "RobloxPlayerBe", "EasyAntiCheat",
        "hwidctl.exe", "WmiPrvSE.exe", "svchost.exe",
        "powershell.exe", "wmic.exe"
    };
    HANDLE h = Open();
    HWID_FLAGS_IN in;
    DWORD out = 0;

    if (h == INVALID_HANDLE_VALUE) { printf("open %lu\n", GetLastError()); return 2; }

    memset(&in, 0, sizeof(in));
    if (on) {
        in.Flags = HWID_FLAG_FILE_SCAN;
        for (size_t i = 0; i < sizeof(imgs) / sizeof(imgs[0]); i++) {
            strncpy_s(in.Images[i], HWID_IMG_LEN, imgs[i], _TRUNCATE);
            in.ImageCount++;
        }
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
    if (argc < 2) { puts("usage: hwidctl get|regen|test|flags on|flags off"); return 0; }
    if (!strcmp(argv[1], "test"))  return CmdTest();
    if (!strcmp(argv[1], "get"))   return CmdGet();
    if (!strcmp(argv[1], "regen")) return CmdRegen();
    if (!strcmp(argv[1], "flags")) return CmdFlags(argc > 2 && !strcmp(argv[2], "on"));
    puts("unknown verb");
    return 2;
}