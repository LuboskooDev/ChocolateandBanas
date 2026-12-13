#include "hwid.h"

typedef struct _FILTER {
    PDEVICE_OBJECT Self;
    PDEVICE_OBJECT Lower;
    PFILE_OBJECT   FileObj;
    ULONG          Idx;
} FILTER, *PFILTER;

static FILTER g_Disk[HWID_MAX_DISKS];
static ULONG  g_DiskCount;
static FILTER g_Vol[HWID_MAX_VOLS];
static ULONG  g_VolCount;

#define EXT(d) ((PFILTER)(d)->DeviceExtension)

static PUCHAR IoBuf(PIRP Irp, PIO_STACK_LOCATION sp)
{
    switch (sp->Parameters.DeviceIoControl.IoControlCode & 3) {
    case METHOD_BUFFERED:
        return (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
    case METHOD_IN_DIRECT:
    case METHOD_OUT_DIRECT:
        if (!Irp->MdlAddress) return NULL;
        return MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority);
    default:
        return NULL;
    }
}

/* full-length disk serial, last character distinguishes the drive */
static VOID DiskSn(PFILTER f, PCHAR out, ULONG room)
{
    ULONG n;

    if (!room) return;
    RtlZeroMemory(out, room);

    n = HwidLenA(g_Cfg.Fake.Serial);
    if (n > HWID_SN_LEN) n = HWID_SN_LEN;
    if (n >= room) n = room - 1;
    RtlCopyMemory(out, g_Cfg.Fake.Serial, n);
    if (n) out[n - 1] = (CHAR)('0' + (f->Idx % 10));
    out[n] = 0;
}

static VOID PutSn(PUCHAR p, ULONG room, PCSTR sn)
{
    ULONG n = HwidLenA(sn);
    if (!room) return;
    if (n + 1 > room) n = room - 1;
    RtlCopyMemory(p, sn, n);
    p[n] = 0;
}

/* IDENTIFY words 10..19 = bytes 20..39, already stored in string order */
static VOID PatchIdentify(PUCHAR id, PCSTR sn)
{
    ULONG sum = 0;
    PUSHORT w;

    RtlZeroMemory(id + 20, 20);
    for (int i = 0; i < HWID_SN_LEN && sn[i]; i++) id[20 + i] = (UCHAR)sn[i];

    w = (PUSHORT)id;
    for (int i = 0; i < 255; i++) sum += w[i];
    w[255] = (USHORT)(0u - sum);
}

/* SCSI EVPD page 0x80 (unit serial) */
static VOID PatchScsi(PUCHAR cdb, PUCHAR data, ULONG dataLen, PCSTR sn)
{
    UCHAR n;

    if (!data || dataLen < 5) return;
    if (cdb[0] != 0x12 || !(cdb[1] & 0x01) || cdb[2] != 0x80) return;

    n = data[3];
    if (!n || 4u + n > dataLen) return;

    RtlZeroMemory(data + 4, n);
    for (ULONG i = 0; i < n && sn[i]; i++) data[4 + i] = (UCHAR)sn[i];
}

static VOID FinishDisk(PIRP Irp, PFILTER f)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG in   = sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG out  = sp->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG len  = out > in ? out : in;
    PVOID buf  = IoBuf(Irp, sp);
    CHAR  sn[HWID_SN_LEN + 1];

    if (!buf || !len) return;

    DiskSn(f, sn, sizeof(sn));

    __try {
        if (code == IOCTL_STORAGE_QUERY_PROPERTY) {
            STORAGE_DEVICE_DESCRIPTOR* d = (STORAGE_DEVICE_DESCRIPTOR)buf;
            if (len < sizeof(*d) || !d->SerialNumberOffset) return;
            if (d->SerialNumberOffset >= len) return;
            PutSn((PUCHAR)buf + d->SerialNumberOffset, len - d->SerialNumberOffset, sn);

        } else if (code == IOCTL_ATA_PASS_THROUGH) {
            ATA_PASS_THROUGH_EX* a = (ATA_PASS_THROUGH_EX)buf;
            if (len < sizeof(*a) || a->CurrentTaskFile[6] != 0xEC) return;
            if (a->DataTransferLength < 512) return;
            if (a->DataBufferOffset + 512 > len) return;
            PatchIdentify((PUCHAR)buf + a->DataBufferOffset, sn);

        } else if (code == IOCTL_ATA_PASS_THROUGH_DIRECT) {
            ATA_PASS_THROUGH_DIRECT* a = (ATA_PASS_THROUGH_DIRECT)buf;
            PUCHAR data = (PUCHAR)a->DataBuffer;
            if (len < sizeof(*a) || a->CurrentTaskFile[6] != 0xEC) return;
            if (a->DataTransferLength < 512) return;
            if (Irp->MdlAddress)
                data = MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority);
            if (!data) return;
            PatchIdentify(data, sn);

        } else if (code == IOCTL_SCSI_PASS_THROUGH) {
            SCSI_PASS_THROUGH* s = (SCSI_PASS_THROUGH)buf;
            if (len < sizeof(*s)) return;
            if (!s->DataTransferLength || s->DataBufferOffset + s->DataTransferLength > len)
                return;
            PatchScsi(s->Cdb, (PUCHAR)buf + s->DataBufferOffset,
                      s->DataTransferLength, sn);

        } else if (code == IOCTL_SCSI_PASS_THROUGH_DIRECT) {
            SCSI_PASS_THROUGH_DIRECT* s = (SCSI_PASS_THROUGH_DIRECT)buf;
            PUCHAR data = (PUCHAR)s->DataBuffer;
            if (len < sizeof(*s) || !s->DataTransferLength) return;
            if (Irp->MdlAddress)
                data = MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority);
            if (!data) return;
            PatchScsi(s->Cdb, data, s->DataTransferLength, sn);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { }
}

static NTSTATUS NTAPI Done(PDEVICE_OBJECT dev, PIRP Irp, PVOID ctx)
{
    UNREFERENCED_PARAMETER(dev);

    if (Irp->PendingReturned) IoMarkIrpPending(Irp);
    if (g_Ready && NT_SUCCESS(Irp->IoStatus.Status) && Irp->IoStatus.Information)
        FinishDisk(Irp, (PFILTER)ctx);
    return STATUS_SUCCESS;
}

static NTSTATUS PassThru(PDEVICE_OBJECT d, PIRP Irp)
{
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(EXT(d)->Lower, Irp);
}

static NTSTATUS PassPower(PDEVICE_OBJECT d, PIRP Irp)
{
    PoStartNextPowerIrp(Irp);
    IoSkipCurrentIrpStackLocation(Irp);
    return PoCallDriver(EXT(d)->Lower, Irp);
}

static NTSTATUS DiskIoctl(PDEVICE_OBJECT d, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
    HANDLE owner;

    switch (code) {
    case IOCTL_STORAGE_QUERY_PROPERTY:
    case IOCTL_ATA_PASS_THROUGH:
    case IOCTL_ATA_PASS_THROUGH_DIRECT:
    case IOCTL_SCSI_PASS_THROUGH:
    case IOCTL_SCSI_PASS_THROUGH_DIRECT:
        break;
    default:
        return PassThru(d, Irp);
    }

    owner = IoGetRequestorProcess(Irp);
    if (owner && !HwidCallerAllowed((PEPROCESS)owner)) return PassThru(d, Irp);

    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, Done, EXT(d), TRUE, TRUE, TRUE);
    return IoCallDriver(EXT(d)->Lower, Irp);
}

static NTSTATUS NTAPI VolDone(PDEVICE_OBJECT dev, PIRP Irp, PVOID ctx)
{
    UNREFERENCED_PARAMETER(dev);
    UNREFERENCED_PARAMETER(ctx);

    if (Irp->PendingReturned) IoMarkIrpPending(Irp);

    if (g_Ready && NT_SUCCESS(Irp->IoStatus.Status) &&
        Irp->IoStatus.Information >= sizeof(FILE_FS_VOLUME_INFORMATION)) {
        FILE_FS_VOLUME_INFORMATION* v =
            (FILE_FS_VOLUME_INFORMATION)Irp->AssociatedIrp.SystemBuffer;
        if (v) v->VolumeSerialNumber = g_Cfg.Fake.VolumeSerial;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS VolQuery(PDEVICE_OBJECT d, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    HANDLE owner;

    if (sp->Parameters.QueryVolume.FsInformationClass != FileFsVolumeInformation)
        return PassThru(d, Irp);
    if (sp->Parameters.QueryVolume.Length < sizeof(FILE_FS_VOLUME_INFORMATION))
        return PassThru(d, Irp);

    owner = IoGetRequestorProcess(Irp);
    if (owner && !HwidCallerAllowed((PEPROCESS)owner)) return PassThru(d, Irp);

    IoCopyCurrentIrpStackLocationToNext(Irp);
    IoSetCompletionRoutine(Irp, VolDone, NULL, TRUE, TRUE, TRUE);
    return IoCallDriver(EXT(d)->Lower, Irp);
}

/*
 * one handler table for every filter device in this driver, so disk and
 * volume filters do not overwrite each other's dispatch entries
 */
static VOID InstallHandlers(PDRIVER_OBJECT drv)
{
    for (int i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        drv->MajorFunction[i] = PassThru;

    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL]         = DiskIoctl;
    drv->MajorFunction[IRP_MJ_QUERY_VOLUME_INFORMATION] = VolQuery;
    drv->MajorFunction[IRP_MJ_POWER]                  = PassPower;
}

static NTSTATUS Attach(PFILTER f, PUNICODE_STRING path, PDRIVER_OBJECT drv,
                       ULONG idx)
{
    NTSTATUS st;
    PDEVICE_OBJECT dev = NULL, top = NULL;
    PFILE_OBJECT fo = NULL;

    st = IoGetDeviceObjectPointer(path, FILE_READ_ATTRIBUTES, &fo, &dev);
    if (!NT_SUCCESS(st)) return st;

    /* climb: our device must sit above anything else already attached */
    top = IoGetAttachedDeviceReference(dev);

    st = IoCreateDevice(drv, sizeof(FILTER), NULL, top->DeviceType,
                        top->Characteristics | FILE_DEVICE_SECURE_OPEN,
                        FALSE, &f->Self);
    if (!NT_SUCCESS(st)) { top = top; goto out; }

    f->Lower = IoAttachDeviceToDeviceStack(f->Self, top);
    if (!f->Lower) {
        IoDeleteDevice(f->Self);
        f->Self = NULL;
        st = STATUS_NO_SUCH_DEVICE;
        goto out;
    }

    f->Self->Flags |= f->Lower->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_INVERTED_CALL);
    f->Self->Flags &= ~DO_DEVICE_INITIALIZING;

    f->FileObj = fo;
    f->Idx = idx;
    fo = NULL;
    st = STATUS_SUCCESS;

out:
    ObDereferenceObject(top);
    ObDereferenceObject(dev);
    if (fo) ObDereferenceObject(fo);
    return st;
}

NTSTATUS FiltersStart(PDRIVER_OBJECT drv)
{
    UNICODE_STRING p;
    WCHAR name[64];
    NTSTATUS st;
    ULONG miss = 0;

    InstallHandlers(drv);

    for (ULONG i = 0; i < HWID_MAX_DISKS && miss < 2; i++) {
        RtlStringCchPrintfW(name, 64, L"\\??\\PhysicalDrive%u", i);
        RtlInitUnicodeString(&p, name);
        st = Attach(&g_Disk[g_DiskCount], &p, drv, g_DiskCount);
        if (NT_SUCCESS(st)) { g_DiskCount++; miss = 0; } else miss++;
    }
    if (!g_DiskCount) return STATUS_NO_SUCH_DEVICE;

    miss = 0;
    for (ULONG i = 1; i <= HWID_MAX_VOLS && g_VolCount < HWID_MAX_VOLS && miss < 2; i++) {
        RtlStringCchPrintfW(name, 64, L"\\Device\\HarddiskVolume%u", i);
        RtlInitUnicodeString(&p, name);
        st = Attach(&g_Vol[g_VolCount], &p, drv, g_VolCount);
        if (NT_SUCCESS(st)) { g_VolCount++; miss = 0; } else miss++;
    }
    return STATUS_SUCCESS;
}

static VOID DetachAll(PFILTER f, PULONG n)
{
    for (ULONG i = 0; i < *n; i++) {
        if (f[i].Lower)   IoDetachDevice(f[i].Lower);
        if (f[i].Self)    IoDeleteDevice(f[i].Self);
        if (f[i].FileObj) ObDereferenceObject(f[i].FileObj);
        RtlZeroMemory(&f[i], sizeof(FILTER));
    }
    *n = 0;
}

VOID FiltersStop(VOID)
{
    DetachAll(g_Vol,  &g_VolCount);
    DetachAll(g_Disk, &g_DiskCount);
}