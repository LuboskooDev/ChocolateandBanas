#include "hwid.h"

static PDEVICE_OBJECT g_Dev;
static BOOLEAN g_Link, g_Reg, g_Filters;

VOID DriverUnload(PDRIVER_OBJECT drv);

static NTSTATUS Ctl(PDEVICE_OBJECT d, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;
    ULONG done = 0;

    UNREFERENCED_PARAMETER(d);

    switch (sp->Parameters.DeviceIoControl.IoControlCode) {
    case IOCTL_HWID_GET:
        if (sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(HWID_CONFIG)) {
            RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &g_Cfg, sizeof(HWID_CONFIG));
            done = sizeof(HWID_CONFIG);
            st = STATUS_SUCCESS;
        } else st = STATUS_BUFFER_TOO_SMALL;
        break;

    case IOCTL_HWID_REGEN:
        HwidCfgGenerate();
        HwidCfgSave();
        SmbiosReapply();
        if (g_Cfg.Flags & HWID_FLAG_MAC) MacApply();
        st = STATUS_SUCCESS;
        break;

    case IOCTL_HWID_FLAGS:
        if (sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(HWID_FLAGS_IN)) {
            PHWID_FLAGS_IN in = (PHWID_FLAGS_IN)Irp->AssociatedIrp.SystemBuffer;
            g_Cfg.Flags = in->Flags;
            g_Cfg.ImageCount = in->ImageCount > HWID_MAX_IMGS ? HWID_MAX_IMGS : in->ImageCount;
            RtlZeroMemory(g_Cfg.Images, sizeof(g_Cfg.Images));
            RtlCopyMemory(g_Cfg.Images, in->Images, sizeof(g_Cfg.Images));
            for (ULONG i = 0; i < HWID_MAX_IMGS; i++) g_Cfg.Images[i][HWID_IMG_LEN - 1] = 0;
            HwidCfgSave();
            if (g_Cfg.Flags & HWID_FLAG_MAC) MacApply();
            st = STATUS_SUCCESS;
        } else st = STATUS_BUFFER_TOO_SMALL;
        break;

    case IOCTL_HWID_SELFTEST:
        if (sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(HWID_REPORT)) {
            st = HwidSelfTest((PHWID_REPORT)Irp->AssociatedIrp.SystemBuffer);
            done = sizeof(HWID_REPORT);
        } else st = STATUS_BUFFER_TOO_SMALL;
        break;
    }

    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = done;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

static NTSTATUS CC(PDEVICE_OBJECT d, PIRP Irp)
{
    UNREFERENCED_PARAMETER(d);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 1;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static VOID Teardown(VOID)
{
    g_Ready = FALSE;
    if (g_Reg)     { RegistryCbStop(); g_Reg = FALSE; }
    if (g_Filters) { FiltersStop();    g_Filters = FALSE; }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg)
{
    UNICODE_STRING name, link;
    NTSTATUS st;

    UNREFERENCED_PARAMETER(reg);

    HwidCfgInit();
    HwidCfgLoad();
    HwidCaptureReal();          /* before anything is in the stacks */
    SmbiosPatch();

    RtlInitUnicodeString(&name, HWID_DEV_NAME);
    st = IoCreateDeviceSecure(drv, 0, &name, FILE_DEVICE_UNKNOWN,
                              FILE_DEVICE_SECURE_OPEN, FALSE,
                              SDDL_DEVOBJ_SYS_ALL_ADM_ALL, NULL, &g_Dev);
    if (!NT_SUCCESS(st)) return st;

    RtlInitUnicodeString(&link, HWID_SYMLINK);
    if (NT_SUCCESS(IoCreateSymbolicLink(&link, &name))) g_Link = TRUE;

    drv->MajorFunction[IRP_MJ_CREATE]         = CC;
    drv->MajorFunction[IRP_MJ_CLOSE]          = CC;
    drv->MajorFunction[IRP_MJ_CLEANUP]        = CC;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = Ctl;
    drv->DriverUnload = DriverUnload;

    if (NT_SUCCESS(RegistryCbStart(drv))) g_Reg = TRUE;
    if (NT_SUCCESS(FiltersStart(drv)))    g_Filters = TRUE;

    if (g_Cfg.Flags & HWID_FLAG_MAC) MacApply();
    g_Ready = TRUE;

    DbgPrintEx(0, 0, "[hwid] up smbios=%d reg=%d filters=%d\n",
               SmbiosIsPatched(), g_Reg, g_Filters);

    if (!SmbiosIsPatched() || !g_Reg || !g_Filters) {
        /* a failed DriverEntry does not call DriverUnload */
        Teardown();
        RtlInitUnicodeString(&link, HWID_SYMLINK);
        if (g_Link) { IoDeleteSymbolicLink(&link); g_Link = FALSE; }
        if (g_Dev)  { IoDeleteDevice(g_Dev); g_Dev = NULL; }
        return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}

VOID DriverUnload(PDRIVER_OBJECT drv)
{
    LARGE_INTEGER d;
    UNICODE_STRING ln;

    UNREFERENCED_PARAMETER(drv);

    Teardown();                    /* filters first, control device last */

    RtlInitUnicodeString(&ln, HWID_SYMLINK);
    if (g_Link) { IoDeleteSymbolicLink(&ln); g_Link = FALSE; }
    if (g_Dev)  { IoDeleteDevice(g_Dev); g_Dev = NULL; }

    d.QuadPart = -10LL * 10000LL;  /* 10 ms for in-flight IRPs */
    KeDelayExecutionThread(KernelMode, FALSE, &d);
    DbgPrintEx(0, 0, "[hwid] down\n");
}