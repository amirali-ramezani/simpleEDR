#include "EDR.h"

#pragma alloc_text(PAGE, InitializeScoringSystem)
#pragma alloc_text(PAGE, IsMicrosoftProcess)
#pragma alloc_text(PAGE, UpdateProcessScore)
#pragma alloc_text(PAGE, BlockProcessIfNeeded)

PVOID           g_ProcessCallbackHandle = NULL;
PDEVICE_OBJECT  g_DeviceObject = NULL;
PETHREAD        g_WorkerThread = NULL;
BOOLEAN         g_ShutdownFlag = FALSE;

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NTSTATUS        status;
    UNICODE_STRING  deviceName;
    UNICODE_STRING  symLinkName;
    PDEVICE_OBJECT  deviceObject = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    DbgPrint("[EDR] ========================================\n");
    DbgPrint("[EDR] Simple EDR Driver Loading\n");
    DbgPrint("[EDR] ========================================\n");

    DriverObject->DriverUnload = DriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE] = DeviceCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DeviceCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DeviceControl;

    RtlInitUnicodeString(&deviceName, EDR_DEVICE_NAME);
    status = IoCreateDevice(DriverObject, 0, &deviceName, FILE_DEVICE_UNKNOWN,
        0, FALSE, &deviceObject);

    if (!NT_SUCCESS(status)) {
        DbgPrint("[EDR] IoCreateDevice failed: 0x%x (non-critical)\n", status);
    }
    else {
        RtlInitUnicodeString(&symLinkName, EDR_SYMBOLIC_LINK);
        IoCreateSymbolicLink(&symLinkName, &deviceName);
        g_DeviceObject = deviceObject;
        DbgPrint("[EDR] Device created: \\\\.\\SimpleEDR\n");
    }

    status = PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallback, FALSE);
    if (NT_SUCCESS(status)) {
        g_ProcessCallbackHandle = (PVOID)1;
        DbgPrint("[EDR] Process creation callback registered\n");
    }
    else {
        DbgPrint("[EDR] Failed to register process callback: 0x%x\n", status);
    }

    status = PsSetLoadImageNotifyRoutine(ImageLoadNotifyCallback);
    if (NT_SUCCESS(status)) {
        DbgPrint("[EDR] Image load callback registered\n");
    }
    else {
        DbgPrint("[EDR] Failed to register image callback: 0x%x\n", status);
    }

    status = CreateWorkerThread();
    if (NT_SUCCESS(status)) {
        DbgPrint("[EDR] High-priority worker thread created\n");
    }
    else {
        DbgPrint("[EDR] Worker thread creation failed (non-critical): 0x%x\n", status);
    }

    status = InitializeScoringSystem();
    if (NT_SUCCESS(status)) {
        DbgPrint("[EDR] Behavioral scoring system initialized\n");
    }
    else {
        DbgPrint("[EDR] Scoring system initialization failed: 0x%x\n", status);
    }

    status = RegisterLsassCallback();
    if (NT_SUCCESS(status))
        DbgPrint("[EDR] LSASS protection active\n");
    else
        DbgPrint("[EDR] LSASS protection failed (non-critical): 0x%X\n", status);

    DbgPrint("[EDR] ========================================\n");
    DbgPrint("[EDR] Driver loaded successfully!\n");
    DbgPrint("[EDR] ========================================\n");

    return STATUS_SUCCESS;
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING  symLinkName;
    LARGE_INTEGER   delay;
    LARGE_INTEGER   timeout;

    UNREFERENCED_PARAMETER(DriverObject);

    delay.LowPart = 0;
    delay.HighPart = 0;
    delay.HighPart = -1;
    delay.LowPart = (ULONG)(-100 * 10000);

    timeout.LowPart = 0;
    timeout.HighPart = 0;
    timeout.HighPart = -1;
    timeout.LowPart = (ULONG)(-5 * 1000 * 10000);

    UnregisterLsassCallback();

    KeDelayExecutionThread(KernelMode, FALSE, &delay);

    DbgPrint("[EDR] ========================================\n");
    DbgPrint("[EDR] Driver Unloading\n");
    DbgPrint("[EDR] ========================================\n");

    if (g_ProcessCallbackHandle) {
        PsSetCreateProcessNotifyRoutineEx(ProcessNotifyCallback, TRUE);
        g_ProcessCallbackHandle = NULL;
        DbgPrint("[EDR] Process callback unregistered\n");
    }

    PsRemoveLoadImageNotifyRoutine(ImageLoadNotifyCallback);
    DbgPrint("[EDR] Image callback unregistered\n");

    if (g_WorkerThread) {
        DbgPrint("[EDR] Shutting down worker thread...\n");
        g_ShutdownFlag = TRUE;
        KeWaitForSingleObject(g_WorkerThread, Executive, KernelMode, FALSE, &timeout);
        ObDereferenceObject(g_WorkerThread);
        g_WorkerThread = NULL;
        DbgPrint("[EDR] Worker thread terminated\n");
    }

    if (g_DeviceObject) {
        RtlInitUnicodeString(&symLinkName, EDR_SYMBOLIC_LINK);
        IoDeleteSymbolicLink(&symLinkName);
        IoDeleteDevice(g_DeviceObject);
        g_DeviceObject = NULL;
        DbgPrint("[EDR] Device deleted\n");
    }

    DbgPrint("[EDR] Driver unloaded successfully\n");
}