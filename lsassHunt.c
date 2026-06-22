#include "EDR.h"

PVOID g_RegistrationHandle = NULL;

OB_PREOP_CALLBACK_STATUS PreProcessHandleCallback(
    PVOID RegistrationContext,
    POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    UNREFERENCED_PARAMETER(RegistrationContext);

    if (OperationInformation->ObjectType != *PsProcessType)
        return OB_PREOP_SUCCESS;

    PEPROCESS TargetProcess = (PEPROCESS)OperationInformation->Object;
    if (!TargetProcess) return OB_PREOP_SUCCESS;

    PUNICODE_STRING ProcessImageName = NULL;
    NTSTATUS status = SeLocateProcessImageName(TargetProcess, &ProcessImageName);

    if (NT_SUCCESS(status) && ProcessImageName && ProcessImageName->Buffer) {
        if (wcsstr(ProcessImageName->Buffer, L"lsass.exe") != NULL) {
            DbgPrint("[LSASS PROTECTOR] OpenProcess attempt to lsass.exe detected!\n");

            ACCESS_MASK OriginalAccess = OperationInformation->Parameters->CreateHandleInformation.OriginalDesiredAccess;
            ACCESS_MASK NewAccess = OriginalAccess & ~(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION);

            OperationInformation->Parameters->CreateHandleInformation.DesiredAccess = NewAccess;

            DbgPrint("[LSASS PROTECTOR] Access stripped. Original=0x%X | New=0x%X\n",
                OriginalAccess, NewAccess);
        }
        ExFreePool(ProcessImageName);
    }

    return OB_PREOP_SUCCESS;
}

NTSTATUS RegisterLsassCallback(VOID)
{
    OB_CALLBACK_REGISTRATION  callbackReg = { 0 };
    OB_OPERATION_REGISTRATION operationReg = { 0 };

    operationReg.ObjectType = PsProcessType;
    operationReg.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operationReg.PreOperation = PreProcessHandleCallback;
    operationReg.PostOperation = NULL;

    callbackReg.Version = OB_FLT_REGISTRATION_VERSION;
    callbackReg.OperationRegistrationCount = 1;
    callbackReg.RegistrationContext = NULL;
    callbackReg.OperationRegistration = &operationReg;
    RtlInitUnicodeString(&callbackReg.Altitude, L"321000");

    return ObRegisterCallbacks(&callbackReg, &g_RegistrationHandle);
}

VOID UnregisterLsassCallback(VOID)
{
    if (g_RegistrationHandle) {
        ObUnRegisterCallbacks(g_RegistrationHandle);
        g_RegistrationHandle = NULL;
    }
}