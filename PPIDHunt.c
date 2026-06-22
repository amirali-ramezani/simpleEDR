#include "EDR.h"

BOOLEAN IsPpidSpoofDetected(
    _In_ HANDLE ClaimedParentPid,
    _In_ HANDLE ActualCreatorPid,
    _In_ PEPROCESS NewProcess,
    _Out_opt_ PULONG DetectionFlags
)
{
    BOOLEAN spoofDetected = FALSE;
    ULONG flags = 0;

    if (ClaimedParentPid != ActualCreatorPid)
    {
        flags |= 0x0001;
        spoofDetected = TRUE;

        PEPROCESS claimedParent = NULL;
        PEPROCESS actualCreator = NULL;

        NTSTATUS status1 = PsLookupProcessByProcessId(ClaimedParentPid, &claimedParent);
        NTSTATUS status2 = PsLookupProcessByProcessId(ActualCreatorPid, &actualCreator);

        if (!NT_SUCCESS(status1))
        {
            flags |= 0x0002;
            spoofDetected = TRUE;
        }
        else
        {
            if (PsGetProcessExitStatus(claimedParent) != STATUS_PENDING)
            {
                flags |= 0x0004;
                spoofDetected = TRUE;
            }

            if (NT_SUCCESS(status2))
            {
                ULONG parentSession = PsGetProcessSessionId(claimedParent);
                ULONG creatorSession = PsGetProcessSessionId(actualCreator);
                ULONG newSession = PsGetProcessSessionId(NewProcess);

                if (parentSession != newSession && creatorSession == newSession)
                {
                    flags |= 0x0008;
                    spoofDetected = TRUE;
                }
            }

            ObDereferenceObject(claimedParent);
        }

        if (NT_SUCCESS(status2))
        {
            PUNICODE_STRING creatorName = NULL;
            if (NT_SUCCESS(SeLocateProcessImageName(actualCreator, &creatorName)))
            {
                BOOLEAN isSystemProcess = FALSE;

                if (wcsstr(creatorName->Buffer, L"\\SystemRoot\\") ||
                    wcsstr(creatorName->Buffer, L"\\Windows\\System32\\svchost.exe") ||
                    wcsstr(creatorName->Buffer, L"\\Windows\\System32\\winlogon.exe") ||
                    wcsstr(creatorName->Buffer, L"\\Windows\\System32\\services.exe") ||
                    wcsstr(creatorName->Buffer, L"\\Windows\\System32\\lsass.exe") ||
                    wcsstr(creatorName->Buffer, L"\\Windows\\System32\\csrss.exe"))
                {
                    isSystemProcess = TRUE;
                }

                if (!isSystemProcess && NT_SUCCESS(status1))
                {
                    PEPROCESS claimedParent2 = NULL;
                    if (NT_SUCCESS(PsLookupProcessByProcessId(ClaimedParentPid, &claimedParent2)))
                    {
                        PUNICODE_STRING parentName = NULL;
                        if (NT_SUCCESS(SeLocateProcessImageName(claimedParent2, &parentName)))
                        {
                            if (wcsstr(parentName->Buffer, L"\\Windows\\System32\\"))
                            {
                                flags |= 0x0010;
                                spoofDetected = TRUE;
                            }
                            ExFreePool(parentName);
                        }
                        ObDereferenceObject(claimedParent2);
                    }
                }

                ExFreePool(creatorName);
            }

            ObDereferenceObject(actualCreator);
        }

        PUNICODE_STRING newProcessName = NULL;
        if (NT_SUCCESS(SeLocateProcessImageName(NewProcess, &newProcessName)))
        {
            if (wcsstr(newProcessName->Buffer, L"\\Temp\\") ||
                wcsstr(newProcessName->Buffer, L"\\Downloads\\") ||
                wcsstr(newProcessName->Buffer, L"\\AppData\\") ||
                wcsstr(newProcessName->Buffer, L"\\Desktop\\"))
            {
                flags |= 0x0020;
                spoofDetected = TRUE;
            }
            ExFreePool(newProcessName);
        }
    }

    if (DetectionFlags != NULL)
        *DetectionFlags = flags;

    return spoofDetected;
}