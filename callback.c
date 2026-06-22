#include "EDR.h"

//
// Safe string search with exception handling
//
BOOLEAN SafeContains(PCWSTR Buffer, SIZE_T MaxLen, PCWSTR SubStr)
{
    UNREFERENCED_PARAMETER(MaxLen);

    if (!Buffer || !SubStr)
        return FALSE;

    __try {
        return wcsstr(Buffer, SubStr) != NULL;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

BOOLEAN IsParentAlive(HANDLE ParentPid)
{
    if (ParentPid == (HANDLE)0 || ParentPid == (HANDLE)4)
        return TRUE;

    return TRUE;
}

BOOLEAN IsSensitiveProcess(HANDLE ProcessId)
{
    UNREFERENCED_PARAMETER(ProcessId);
    return FALSE;
}

BOOLEAN IsUnusualParentChildRelationship(HANDLE ParentPid, PUNICODE_STRING ChildImage)
{
    UNREFERENCED_PARAMETER(ParentPid);
    UNREFERENCED_PARAMETER(ChildImage);
    return FALSE;
}

//
// EDR PROCESS CREATION CALLBACK
//
VOID ProcessNotifyCallback(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    if (CreateInfo != NULL)
    {
        DbgPrint("[EDR] [PROCESS CREATE] PID=%Iu\n", (ULONG_PTR)ProcessId);

        UCHAR isMsft = FALSE;

        if (CreateInfo->ImageFileName != NULL && CreateInfo->ImageFileName->Buffer != NULL)
        {
            DbgPrint("[EDR]    Image: %wZ\n", CreateInfo->ImageFileName);
            isMsft = IsMicrosoftProcess(CreateInfo->ImageFileName);

            if (!isMsft)
            {
                UpdateProcessScore(ProcessId, 1, L"Non-Microsoft Process");
            }
        }

        if (!NT_SUCCESS(CreateInfo->CreationStatus))
            goto SkipPpidCheck;

        HANDLE claimedParentPid = CreateInfo->ParentProcessId;
        HANDLE actualCreatorPid = CreateInfo->CreatingThreadId.UniqueProcess;

        ULONG detectionFlags = 0;
        BOOLEAN spoofDetected = IsPpidSpoofDetected(
            claimedParentPid,
            actualCreatorPid,
            Process,
            &detectionFlags
        );

        if (spoofDetected)
        {
            DbgPrint("[EDR] PPID SPOOF DETECTED! Flags=0x%08X\n", detectionFlags);
            DbgPrint("[EDR]    Claimed Parent PID : %Iu\n", (ULONG_PTR)claimedParentPid);
            DbgPrint("[EDR]    Actual Creator PID : %Iu\n", (ULONG_PTR)actualCreatorPid);

            if (detectionFlags & 0x0010)
            {
                DbgPrint("[EDR]    [ACTION] BLOCKED - High confidence spoof\n");
                CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
            }
            else if (detectionFlags & 0x0002)
            {
                DbgPrint("[EDR]    [ACTION] BLOCKED - Invalid parent PID\n");
                CreateInfo->CreationStatus = STATUS_INVALID_PARAMETER;
            }
            else if (detectionFlags & 0x0004)
            {
                DbgPrint("[EDR]    [ACTION] BLOCKED - Parent process terminated\n");
                CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
            }
            else
            {
                DbgPrint("[EDR]    [ACTION] LOGGED - Monitoring only\n");
            }

            UpdateProcessScore(ProcessId, 10, L"PPID Spoofing Detected");
        }

    SkipPpidCheck:
        // ==========================================
        // END PPID DETECTION
        // ==========================================

        if (CreateInfo->CommandLine && CreateInfo->CommandLine->Buffer)
        {
            DbgPrint("[EDR]    CommandLine: %wZ\n", CreateInfo->CommandLine);

            if (!isMsft)
            {
                if (SafeContains(CreateInfo->CommandLine->Buffer, CreateInfo->CommandLine->Length / sizeof(WCHAR), L".ps1") ||
                    SafeContains(CreateInfo->CommandLine->Buffer, CreateInfo->CommandLine->Length / sizeof(WCHAR), L"powershell") ||
                    SafeContains(CreateInfo->CommandLine->Buffer, CreateInfo->CommandLine->Length / sizeof(WCHAR), L"cmd.exe /c") ||
                    SafeContains(CreateInfo->CommandLine->Buffer, CreateInfo->CommandLine->Length / sizeof(WCHAR), L"-ExecutionPolicy"))
                {
                    UpdateProcessScore(ProcessId, 2, L"Suspicious Command Line");
                }

                if (SafeContains(CreateInfo->CommandLine->Buffer, CreateInfo->CommandLine->Length / sizeof(WCHAR), L"\\Temp\\"))
                {
                    UpdateProcessScore(ProcessId, 1, L"Executing from Temp");
                }
            }
        }

        // PowerShell specific
        if (CreateInfo->ImageFileName != NULL && CreateInfo->CommandLine != NULL && CreateInfo->CommandLine->Buffer != NULL)
        {
            UNICODE_STRING powerShell;
            RtlInitUnicodeString(&powerShell, L"powershell.exe");

            if (RtlCompareUnicodeString(CreateInfo->ImageFileName, &powerShell, TRUE) == 0)
            {
                if (SafeContains(CreateInfo->CommandLine->Buffer, CreateInfo->CommandLine->Length / sizeof(WCHAR), L".ps1") &&
                    SafeContains(CreateInfo->CommandLine->Buffer, CreateInfo->CommandLine->Length / sizeof(WCHAR), L"\\Temp\\"))
                {
                    DbgPrint("[EDR] SUSPICIOUS: PowerShell .ps1 from Temp!\n");
                    UpdateProcessScore(ProcessId, 2, L"PowerShell .ps1 from Temp");
                }
            }
        }
    }
    else
    {
        DbgPrint("[EDR] [PROCESS EXIT] PID=%Iu\n", (ULONG_PTR)ProcessId);
    }
}

//
// EDR IMAGE LOAD CALLBACK
//
VOID ImageLoadNotifyCallback(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo)
{
    UNREFERENCED_PARAMETER(ImageInfo);

    if (FullImageName && FullImageName->Buffer)
    {
        DbgPrint("[EDR] [IMAGE LOAD] PID=%Iu, Image=%wZ\n", (ULONG_PTR)ProcessId, FullImageName);

        if (SafeContains(FullImageName->Buffer, FullImageName->Length / sizeof(WCHAR), L"\\Temp\\") ||
            SafeContains(FullImageName->Buffer, FullImageName->Length / sizeof(WCHAR), L"\\AppData\\Local\\Temp"))
        {
            DbgPrint("[EDR] SUSPICIOUS: DLL/EXE from Temp!\n");
            UpdateProcessScore(ProcessId, 2, L"DLL/EXE from Temp folder");
        }

        if (SafeContains(FullImageName->Buffer, FullImageName->Length / sizeof(WCHAR), L"powershell.exe"))
        {
            UpdateProcessScore(ProcessId, 1, L"PowerShell Loaded");
        }

        if (SafeContains(FullImageName->Buffer, FullImageName->Length / sizeof(WCHAR), L"cmd.exe"))
        {
            UpdateProcessScore(ProcessId, 1, L"CMD.exe Loaded");
        }
    }
}