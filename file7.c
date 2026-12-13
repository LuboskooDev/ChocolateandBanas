#pragma once

#include <ntifs.h>
#include <ntstrsafe.h>
#include <ntimage.h>
#include <ntdddisk.h>
#include <ntddstor.h>
#include <ntddscsi.h>
#include <ntddvol.h>
#include <wdmsec.h>

#include "hwidabi.h"

#define HWID_TAG       'SdwH'
#define HWID_DEV_NAME  L"\\Device\\HwidSpoof"
#define HWID_SYMLINK   L"\\DosDevices\\HwidSpoof"
#define HWID_REG       L"\\Registry\\Machine\\SOFTWARE\\HwidSpoof"
#define HWID_MAX_DISKS 16
#define HWID_MAX_VOLS  16
#define HWID_PROBE     64

extern HWID_CONFIG g_Cfg;
extern BOOLEAN     g_Ready;

VOID     HwidCfgInit(VOID);
VOID     HwidCfgGenerate(VOID);
BOOLEAN  HwidCfgLoad(VOID);
VOID     HwidCfgSave(VOID);
VOID     HwidCaptureReal(VOID);

/* fake serial cut to realLen; realLen == 0 means full length */
VOID     HwidSerial(ULONG realLen, PCHAR out, ULONG outRoom);
ULONG    HwidLenA(PCSTR s);
BOOLEAN  HwidCallerAllowed(PEPROCESS proc);

NTSTATUS HwidDiskSerialVia(HANDLE h, PCHAR out, ULONG room);

NTSTATUS HwidReadSmbios(PVOID* buf, ULONG* len);
NTSTATUS SmbiosPatch(VOID);
BOOLEAN  SmbiosIsPatched(VOID);
VOID     SmbiosReapply(VOID);

NTSTATUS FiltersStart(PDRIVER_OBJECT drv);
VOID     FiltersStop(VOID);
NTSTATUS RegistryCbStart(PDRIVER_OBJECT drv);
VOID     RegistryCbStop(VOID);
NTSTATUS MacApply(VOID);
NTSTATUS HwidSelfTest(PHWID_REPORT r);

NTSYSAPI PUCHAR NTAPI PsGetProcessImageFileName(PEPROCESS);