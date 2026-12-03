
#include <fltkernel.h>
#include <dontuse.h>
#include <suppress.h>

#define HONEYSHIELD_PORT_NAME           L"\\HoneyShieldFilterPort"
#define HONEYSHIELD_POOL_TAG            'HShl'
#define HONEYSHIELD_MAX_PATH_CHARS      520
#define HONEYSHIELD_MESSAGE_TIMEOUT_MS  500

typedef struct _HONEYSHIELD_FILTER_EVENT {
    ULONG ProcessId;
    ULONG DesiredAccess;
    BOOLEAN IsSetInformation;
    WCHAR FilePath[HONEYSHIELD_MAX_PATH_CHARS];
} HONEYSHIELD_FILTER_EVENT, *PHONEYSHIELD_FILTER_EVENT;

typedef struct _HONEYSHIELD_FILTER_REPLY {
    BOOLEAN BlockOperation;
} HONEYSHIELD_FILTER_REPLY, *PHONEYSHIELD_FILTER_REPLY;

typedef struct _HONEYSHIELD_GLOBALS {
    PFLT_FILTER Filter;
    PFLT_PORT ServerPort;
    PFLT_PORT ClientPort;
    ULONG ClientProcessId;
    EX_PUSH_LOCK PortLock;
} HONEYSHIELD_GLOBALS;

static HONEYSHIELD_GLOBALS g_HoneyShield = { 0 };

DRIVER_INITIALIZE DriverEntry;
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath);

NTSTATUS HoneyShieldFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
NTSTATUS HoneyShieldInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType);
NTSTATUS HoneyShieldInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags);

FLT_PREOP_CALLBACK_STATUS HoneyShieldPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);

FLT_PREOP_CALLBACK_STATUS HoneyShieldPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext);

NTSTATUS HoneyShieldPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID* ConnectionPortCookie);

VOID HoneyShieldPortDisconnect(_In_opt_ PVOID ConnectionCookie);

NTSTATUS HoneyShieldPortMessage(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength);

static const FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    {
        IRP_MJ_CREATE,
        0,
        HoneyShieldPreCreate,
        NULL
    },
    {
        IRP_MJ_SET_INFORMATION,
        0,
        HoneyShieldPreSetInformation,
        NULL
    },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION g_FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_Callbacks,
    HoneyShieldFilterUnload,
    HoneyShieldInstanceSetup,
    HoneyShieldInstanceQueryTeardown,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

static BOOLEAN IsPotentialHoneypotFilename(_In_ PCUNICODE_STRING FileName)
{
    static const UNICODE_STRING DecoySuffixes[] = {
        RTL_CONSTANT_STRING(L"!00_passwords.txt"),
        RTL_CONSTANT_STRING(L"passwords.txt"),
        RTL_CONSTANT_STRING(L"crypto_wallet_seed.txt"),
        RTL_CONSTANT_STRING(L".env.backup"),
        RTL_CONSTANT_STRING(L"zzz_backup_codes.txt")
    };

    if (FileName == NULL || FileName->Length == 0 || FileName->Buffer == NULL) {
        return FALSE;
    }

    for (ULONG i = 0; i < ARRAYSIZE(DecoySuffixes); i++) {
        if (RtlSuffixUnicodeString(&DecoySuffixes[i], FileName, TRUE)) {
            return TRUE;
        }
    }

    return FALSE;
}

static FLT_PREOP_CALLBACK_STATUS InspectAndMaybeBlock(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ ULONG DesiredAccess,
    _In_ BOOLEAN IsSetInformation)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    PFLT_PORT clientPort = NULL;
    ULONG callerPid = 0;

    if (Data->RequestorMode == KernelMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) ||
        FsRtlIsPagingFile(Data->Iopb->TargetFileObject)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    callerPid = FltGetRequestorProcessId(Data);
    if (callerPid <= 4) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    FltAcquirePushLockShared(&g_HoneyShield.PortLock);
    clientPort = g_HoneyShield.ClientPort;
    if (clientPort == NULL || callerPid == g_HoneyShield.ClientProcessId) {
        FltReleasePushLockShared(&g_HoneyShield.PortLock);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    FltReleasePushLockShared(&g_HoneyShield.PortLock);

    NTSTATUS status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo);

    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status) || !IsPotentialHoneypotFilename(&nameInfo->FinalComponent)) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PHONEYSHIELD_FILTER_EVENT eventMsg = (PHONEYSHIELD_FILTER_EVENT)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(HONEYSHIELD_FILTER_EVENT),
        HONEYSHIELD_POOL_TAG);

    if (eventMsg == NULL) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    RtlZeroMemory(eventMsg, sizeof(HONEYSHIELD_FILTER_EVENT));
    eventMsg->ProcessId = callerPid;
    eventMsg->DesiredAccess = DesiredAccess;
    eventMsg->IsSetInformation = IsSetInformation;

    USHORT copyBytes = min(
        nameInfo->Name.Length,
        (USHORT)((HONEYSHIELD_MAX_PATH_CHARS - 1) * sizeof(WCHAR)));
    RtlCopyMemory(eventMsg->FilePath, nameInfo->Name.Buffer, copyBytes);
    FltReleaseFileNameInformation(nameInfo);

    HONEYSHIELD_FILTER_REPLY reply = { 0 };
    ULONG replyLength = sizeof(reply);
    LARGE_INTEGER timeout;
    timeout.QuadPart = -((LONGLONG)HONEYSHIELD_MESSAGE_TIMEOUT_MS * 10000LL);

    status = FltSendMessage(
        g_HoneyShield.Filter,
        &g_HoneyShield.ClientPort,
        eventMsg,
        sizeof(HONEYSHIELD_FILTER_EVENT),
        &reply,
        &replyLength,
        &timeout);

    ExFreePoolWithTag(eventMsg, HONEYSHIELD_POOL_TAG);

    if (NT_SUCCESS(status) && replyLength >= sizeof(reply) && reply.BlockOperation) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS HoneyShieldPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    ULONG desiredAccess = 0;
    if (Data->Iopb->Parameters.Create.SecurityContext != NULL) {
        desiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    }

    return InspectAndMaybeBlock(Data, desiredAccess, FALSE);
}

FLT_PREOP_CALLBACK_STATUS HoneyShieldPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    FILE_INFORMATION_CLASS infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (infoClass != FileDispositionInformation &&
        infoClass != FileDispositionInformationEx &&
        infoClass != FileRenameInformation &&
        infoClass != FileRenameInformationEx) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    return InspectAndMaybeBlock(Data, DELETE | FILE_WRITE_ATTRIBUTES, TRUE);
}

NTSTATUS HoneyShieldPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID* ConnectionPortCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionPortCookie = NULL;

    FltAcquirePushLockExclusive(&g_HoneyShield.PortLock);
    g_HoneyShield.ClientPort = ClientPort;
    g_HoneyShield.ClientProcessId = HandleToULong(PsGetCurrentProcessId());
    FltReleasePushLockExclusive(&g_HoneyShield.PortLock);

    return STATUS_SUCCESS;
}

VOID HoneyShieldPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);

    FltAcquirePushLockExclusive(&g_HoneyShield.PortLock);
    if (g_HoneyShield.ClientPort != NULL) {
        FltCloseClientPort(g_HoneyShield.Filter, &g_HoneyShield.ClientPort);
        g_HoneyShield.ClientPort = NULL;
    }
    g_HoneyShield.ClientProcessId = 0;
    FltReleasePushLockExclusive(&g_HoneyShield.PortLock);
}

NTSTATUS HoneyShieldPortMessage(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength)
{
    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(InputBuffer);
    UNREFERENCED_PARAMETER(InputBufferLength);
    UNREFERENCED_PARAMETER(OutputBuffer);
    UNREFERENCED_PARAMETER(OutputBufferLength);

    *ReturnOutputBufferLength = 0;
    return STATUS_SUCCESS;
}

NTSTATUS HoneyShieldInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);
    return STATUS_SUCCESS;
}

NTSTATUS HoneyShieldInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

NTSTATUS HoneyShieldFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);

    if (g_HoneyShield.ServerPort != NULL) {
        FltCloseCommunicationPort(g_HoneyShield.ServerPort);
        g_HoneyShield.ServerPort = NULL;
    }

    if (g_HoneyShield.Filter != NULL) {
        FltUnregisterFilter(g_HoneyShield.Filter);
        g_HoneyShield.Filter = NULL;
    }

    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName = RTL_CONSTANT_STRING(HONEYSHIELD_PORT_NAME);

    FltInitializePushLock(&g_HoneyShield.PortLock);

    NTSTATUS status = FltRegisterFilter(DriverObject, &g_FilterRegistration, &g_HoneyShield.Filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_HoneyShield.Filter);
        g_HoneyShield.Filter = NULL;
        return status;
    }

    InitializeObjectAttributes(
        &oa,
        &portName,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        NULL,
        sd);

    status = FltCreateCommunicationPort(
        g_HoneyShield.Filter,
        &g_HoneyShield.ServerPort,
        &oa,
        NULL,
        HoneyShieldPortConnect,
        HoneyShieldPortDisconnect,
        HoneyShieldPortMessage,
        1);

    FltFreeSecurityDescriptor(sd);

    if (!NT_SUCCESS(status)) {
        FltUnregisterFilter(g_HoneyShield.Filter);
        g_HoneyShield.Filter = NULL;
        return status;
    }

    status = FltStartFiltering(g_HoneyShield.Filter);
    if (!NT_SUCCESS(status)) {
        FltCloseCommunicationPort(g_HoneyShield.ServerPort);
        g_HoneyShield.ServerPort = NULL;
        FltUnregisterFilter(g_HoneyShield.Filter);
        g_HoneyShield.Filter = NULL;
        return status;
    }

    return STATUS_SUCCESS;
}
