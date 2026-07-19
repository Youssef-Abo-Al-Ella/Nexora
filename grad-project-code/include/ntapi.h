#pragma once

#include <windows.h>
#include <winternl.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

// FILE_INFORMATION_CLASS values used by ntapi helpers.
// winternl.h provides a minimal enum; these constants give us the
// additional entries we need without colliding with it.
constexpr ULONG NtFileStandardInformation      = 5;
constexpr ULONG NtFileRenameInformation        = 10;
constexpr ULONG NtFileDispositionInformation   = 13;
constexpr ULONG NtFileRenameInformationEx      = 65; // Win10 RS1+

// Flags for FileRenameInformationEx (Flags field)
constexpr ULONG FILE_RENAME_REPLACE_IF_EXISTS  = 0x00000001;
constexpr ULONG FILE_RENAME_POSIX_SEMANTICS    = 0x00000002;

// Structures not exposed by winternl.h ----------------------------------------

struct NT_FILE_DIRECTORY_INFO {
    ULONG           NextEntryOffset;
    ULONG           FileIndex;
    LARGE_INTEGER   CreationTime;
    LARGE_INTEGER   LastAccessTime;
    LARGE_INTEGER   LastWriteTime;
    LARGE_INTEGER   ChangeTime;
    LARGE_INTEGER   EndOfFile;
    LARGE_INTEGER   AllocationSize;
    ULONG           FileAttributes;
    ULONG           FileNameLength;
    WCHAR           FileName[1];
};

struct NT_FILE_STANDARD_INFO {
    LARGE_INTEGER   AllocationSize;
    LARGE_INTEGER   EndOfFile;
    ULONG           NumberOfLinks;
    BOOLEAN         DeletePending;
    BOOLEAN         Directory;
};

struct NT_FILE_DISPOSITION_INFO {
    BOOLEAN DeleteFile;
};

// FILE_RENAME_INFORMATION / FILE_RENAME_INFORMATION_EX share the same layout.
// For FileRenameInformation (class 10): use ReplaceIfExists (BOOLEAN).
// For FileRenameInformationEx (class 65): use Flags (ULONG) with
//   FILE_RENAME_REPLACE_IF_EXISTS | FILE_RENAME_POSIX_SEMANTICS.
struct NT_FILE_RENAME_INFO {
    union {
        BOOLEAN     ReplaceIfExists;   // FileRenameInformation
        ULONG       Flags;             // FileRenameInformationEx
    };
    HANDLE          RootDirectory;
    ULONG           FileNameLength;
    WCHAR           FileName[1];
};

// Function-pointer types for dynamically-resolved ntdll syscalls --------------

using fn_NtCreateFile = NTSTATUS(NTAPI*)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

using fn_NtOpenFile = NTSTATUS(NTAPI*)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG);

using fn_NtReadFile = NTSTATUS(NTAPI*)(
    HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
    PVOID, ULONG, PLARGE_INTEGER, PULONG);

using fn_NtWriteFile = NTSTATUS(NTAPI*)(
    HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
    PVOID, ULONG, PLARGE_INTEGER, PULONG);

using fn_NtClose = NTSTATUS(NTAPI*)(HANDLE);

using fn_NtQueryDirectoryFile = NTSTATUS(NTAPI*)(
    HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
    PVOID, ULONG, int /*FILE_INFORMATION_CLASS*/, BOOLEAN,
    PUNICODE_STRING, BOOLEAN);

using fn_NtSetInformationFile = NTSTATUS(NTAPI*)(
    HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, int);

using fn_NtQueryInformationFile = NTSTATUS(NTAPI*)(
    HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, int);

using fn_NtFlushBuffersFile = NTSTATUS(NTAPI*)(HANDLE, PIO_STATUS_BLOCK);

using fn_NtDeleteFile = NTSTATUS(NTAPI*)(POBJECT_ATTRIBUTES);

using fn_RtlInitUnicodeString = VOID(NTAPI*)(PUNICODE_STRING, PCWSTR);

using fn_RtlDosPathNameToNtPathName_U = BOOLEAN(NTAPI*)(
    PCWSTR, PUNICODE_STRING, PWSTR*, PVOID);

using fn_RtlFreeUnicodeString = VOID(NTAPI*)(PUNICODE_STRING);

// Registry operation types (for reboot-scheduled rename via ntdll) ------------

// KEY_VALUE_INFORMATION_CLASS
constexpr int NtKeyValuePartialInformation = 2;

struct NT_KEY_VALUE_PARTIAL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataLength;
    UCHAR Data[1];
};

using fn_NtOpenKey = NTSTATUS(NTAPI*)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);

using fn_NtQueryValueKey = NTSTATUS(NTAPI*)(
    HANDLE, PUNICODE_STRING, int /*KEY_VALUE_INFORMATION_CLASS*/,
    PVOID, ULONG, PULONG);

using fn_NtSetValueKey = NTSTATUS(NTAPI*)(
    HANDLE, PUNICODE_STRING, ULONG /*TitleIndex*/,
    ULONG /*Type*/, PVOID, ULONG);

// This header intentionally exposes NT type/constant/function-pointer shims only.
// Runtime resolution and helpers are implemented in RuntimeAPILoader.
