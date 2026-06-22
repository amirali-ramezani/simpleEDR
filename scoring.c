#include "EDR.h"


PROCESS_SCORE   g_ProcessScores[MAX_SUSPICIOUS_PROCESSES] = { {0} };
KSPIN_LOCK      g_ScoreLock;

NTSTATUS InitializeScoringSystem(VOID)
{
    KeInitializeSpinLock(&g_ScoreLock);
    RtlZeroMemory(g_ProcessScores, sizeof(g_ProcessScores));
    return STATUS_SUCCESS;
}

BOOLEAN IsMicrosoftProcess(PCUNICODE_STRING ImageName)
{
    if (!ImageName || !ImageName->Buffer)
        return FALSE;

    if (wcsstr(ImageName->Buffer, L"\\Windows\\System32\\") ||
        wcsstr(ImageName->Buffer, L"\\Windows\\SysWOW64\\") ||
        wcsstr(ImageName->Buffer, L"\\Program Files\\") ||
        wcsstr(ImageName->Buffer, L"\\Program Files (x86)\\"))
    {
        return TRUE;
    }

    return FALSE;
}

VOID UpdateProcessScore(HANDLE ProcessId, ULONG Points, PCWSTR Reason)
{
    KIRQL   oldIrql = 0;
    BOOLEAN shouldBlock = FALSE;
    int     i;

    KeAcquireSpinLock(&g_ScoreLock, &oldIrql);

    for (i = 0; i < MAX_SUSPICIOUS_PROCESSES; i++)
    {
        if (g_ProcessScores[i].ProcessId == ProcessId ||
            g_ProcessScores[i].ProcessId == (HANDLE)0)
        {
            if (g_ProcessScores[i].ProcessId == (HANDLE)0)
            {
                g_ProcessScores[i].ProcessId = ProcessId;
                g_ProcessScores[i].Score = 0;
            }

            g_ProcessScores[i].Score += Points;

            DbgPrint("[EDR] Score +%lu for PID=%Iu | Reason: %ws | Total=%lu\n",
                Points,
                (ULONG_PTR)ProcessId,
                Reason,
                g_ProcessScores[i].Score);

            if (g_ProcessScores[i].Score >= 5)
            {
                DbgPrint("[EDR] HIGHLY SUSPICIOUS PROCESS! PID=%Iu (Score=%lu)\n",
                    (ULONG_PTR)ProcessId,
                    g_ProcessScores[i].Score);

                shouldBlock = TRUE;
            }

            break;
        }
    }

    KeReleaseSpinLock(&g_ScoreLock, oldIrql);

    if (shouldBlock)
        BlockProcessIfNeeded(ProcessId);
}

VOID BlockProcessIfNeeded(HANDLE ProcessId)
{
    DbgPrint("[EDR] HIGH RISK - Would block PID=%Iu here\n",
        (ULONG_PTR)ProcessId);
}