/*++
    Device.c - Device creation and IOCTL handling
--*/

#include "EDR.h"

//
// Create/Close handler
//
NTSTATUS DeviceCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

//
// IOCTL handler
//
NTSTATUS DeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    PIO_STACK_LOCATION irpStack;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG bytesReturned = 0;

    irpStack = IoGetCurrentIrpStackLocation(Irp);

    DbgPrint("[EDR] IOCTL received: 0x%x\n",
        irpStack->Parameters.DeviceIoControl.IoControlCode);

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = bytesReturned;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}