#pragma once

#include <ntifs.h>
#include <ntddk.h>      
#include <wdm.h>



DEFINE_GUID(GUID_DEVINTERFACE_EDR,
    0xc2adcf73, 0x9486, 0x4bbe, 0xb9, 0xe5, 0xfb, 0x73, 0x6, 0x5b, 0xf, 0x96);

#define EDR_DEVICE_NAME     L"\\Device\\SimpleEDR"
#define EDR_SYMBOLIC_LINK   L"\\DosDevices\\SimpleEDR"

#define IOCTL_EDR_GET_STATUS    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define MAX_SUSPICIOUS_PROCESSES  256

#define PROCESS_TERMINATE         0x0001
#define PROCESS_QUERY_INFORMATION 0x0400
#define PROCESS_VM_READ           0x0010


#define FLAG_FROM_TEMP                      0x040
#define FLAG_SUSPICIOUS_CMDLINE             0x080
#define FLAG_POWERSHELL_PS1_TEMP            0x100
#define FLAG_DLL_FROM_TEMP                  0x200
#define FLAG_NON_MICROSOFT                  0x400
#define FLAG_LSASS_DUMP_ATTEMPT             0x800


typedef struct _PROCESS_SCORE {
    HANDLE  ProcessId;
    ULONG   Score;
    ULONG   Flags;
    HANDLE  ClaimedParent;
    HANDLE  RealCreator;
} PROCESS_SCORE, * PPROCESS_SCORE;

extern PVOID            g_ProcessCallbackHandle;
extern PDEVICE_OBJECT   g_DeviceObject;
extern PETHREAD         g_WorkerThread;
extern BOOLEAN          g_ShutdownFlag;
extern PROCESS_SCORE    g_ProcessScores[MAX_SUSPICIOUS_PROCESSES];
extern KSPIN_LOCK       g_ScoreLock;
extern PVOID            g_LsassObHandle;

DRIVER_INITIALIZE DriverEntry;
VOID DriverUnload(PDRIVER_OBJECT DriverObject);

NTSTATUS DeviceCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp);
NTSTATUS DeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp);

VOID ProcessNotifyCallback(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo);
VOID ImageLoadNotifyCallback(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo);

NTSTATUS InitializeScoringSystem(VOID);
VOID UpdateProcessScore(HANDLE ProcessId, ULONG Points, PCWSTR Reason);
VOID BlockProcessIfNeeded(HANDLE ProcessId);
BOOLEAN IsMicrosoftProcess(PCUNICODE_STRING ImageName);  // Use PCUNICODE_STRING


BOOLEAN SafeContains(PCWSTR Buffer, SIZE_T MaxLen, PCWSTR SubStr);
BOOLEAN IsParentAlive(HANDLE ParentPid);
BOOLEAN IsSensitiveProcess(HANDLE ProcessId);
BOOLEAN IsUnusualParentChildRelationship(HANDLE ParentPid, PUNICODE_STRING ChildImage);

NTSTATUS CreateWorkerThread(VOID);
VOID WorkerThreadRoutine(PVOID Context);

#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ           0x0010
#endif

#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION 0x0400
#endif

#ifndef PROCESS_DUP_HANDLE
#define PROCESS_DUP_HANDLE        0x0040
#endif

NTSTATUS RegisterLsassCallback(VOID);
VOID UnregisterLsassCallback(VOID);

BOOLEAN IsPpidSpoofDetected(
    _In_ HANDLE ClaimedParentPid,
    _In_ HANDLE ActualCreatorPid,
    _In_ PEPROCESS NewProcess,
    _Out_opt_ PULONG DetectionFlags
);

NTKERNELAPI
ULONG
PsGetProcessSessionId(
    _In_ PEPROCESS Process
);