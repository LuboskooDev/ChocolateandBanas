#pragma once

#define HWID_SN_LEN   20
#define HWID_MAX_IMGS 12
#define HWID_IMG_LEN  24

#define HWID_VERSION 4

#define HWID_FLAG_FILE_SCAN 0x01
#define HWID_FLAG_MAC       0x02

#pragma pack(push, 1)

typedef struct _HWID_IDENTITY {
    CHAR  Serial[HWID_SN_LEN + 1];
    WCHAR MachineGuid[40];
    WCHAR ProductId[36];
    ULONG InstallDate;
    WCHAR HwProfileGuid[40];
    WCHAR SqmMachineId[40];
    UCHAR SystemUuid[16];
    UCHAR BoardUuid[16];
    ULONG VolumeSerial;
    UCHAR VolumeObjectId[16];
    UCHAR EdidSerial[4];
    UCHAR Mac[6];
} HWID_IDENTITY, *PHWID_IDENTITY;

typedef struct _HWID_CONFIG {
    ULONG         Version;
    HWID_IDENTITY Fake;
    HWID_IDENTITY Real;
    ULONG         Flags;
    ULONG         ImageCount;
    CHAR          Images[HWID_MAX_IMGS][HWID_IMG_LEN];
} HWID_CONFIG, *PHWID_CONFIG;

typedef struct _HWID_FLAGS_IN {
    ULONG Flags;
    ULONG ImageCount;
    CHAR  Images[HWID_MAX_IMGS][HWID_IMG_LEN];
} HWID_FLAGS_IN, *PHWID_FLAGS_IN;

typedef struct _HWID_REPORT {
    ULONG Mask;
    ULONG Ran;
} HWID_REPORT, *PHWID_REPORT;

#pragma pack(pop)

#define ST_DISK       0x01
#define ST_GUID       0x02
#define ST_SMBIOS     0x04
#define ST_VOLUME     0x08
#define ST_SCSI       0x10
#define ST_STORAGEID  0x20
#define ST_ALL        0x3F

#define IOCTL_HWID_GET      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_DATA)
#define IOCTL_HWID_REGEN    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_HWID_SELFTEST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_READ_DATA)
#define IOCTL_HWID_FLAGS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_WRITE_DATA)