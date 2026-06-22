#include "EDR.h"

#pragma alloc_text(PAGE, CreateWorkerThread)
#pragma alloc_text(PAGE, WorkerThreadRoutine)

NTSTATUS CreateWorkerThread(VOID)
{
    HANDLE hThread = NULL;
    NTSTATUS status;

    status = PsCreateSystemThread(
        &hThread,
        THREAD_ALL_ACCESS,
        NULL,
        NULL,
        NULL,
        WorkerThreadRoutine,
        NULL);

    if (!NT_SUCCESS(status)) {
        DbgPrint("[EDR] Failed to create worker thread: 0x%x\n", status);
        return status;
    }

    status = ObReferenceObjectByHandle(
        hThread,
        THREAD_ALL_ACCESS,
        *PsThreadType,
        KernelMode,
        (PVOID*)&g_WorkerThread,
        NULL);

    ZwClose(hThread);

    if (NT_SUCCESS(status) && g_WorkerThread) {
        KeSetPriorityThread((PKTHREAD)g_WorkerThread, 25);
        DbgPrint("[EDR] Worker thread priority set to 25\n");
    }

    return status;
}

VOID WorkerThreadRoutine(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);

    DbgPrint("[EDR] 🔧 Worker thread started (Priority 25)\n");

    while (!g_ShutdownFlag)
    {

        LARGE_INTEGER interval;
        interval.QuadPart = -1 * 1000 * 10000LL; 
        KeDelayExecutionThread(KernelMode, FALSE, &interval);
    }

    DbgPrint("[EDR] Worker thread exiting...\n");
    PsTerminateSystemThread(STATUS_SUCCESS);
}