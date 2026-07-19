#pragma once

#include <cstddef>
#include <string>
#include <intrin.h>
#include <unordered_map>

// Project-local NT shim that provides the custom file-information structs and
// the NT helper typedefs used by the runtime loader.
#include <ntapi.h>

// Ensure export directory index is available
#ifndef IMAGE_DIRECTORY_ENTRY_EXPORT
#define IMAGE_DIRECTORY_ENTRY_EXPORT 0
#endif

typedef decltype(LoadLibraryA)* LoadLibraryA_t;
typedef decltype(GetProcAddress)* GetProcAddress_t;

#ifndef CONTAINING_RECORD
#define CONTAINING_RECORD(address, type, field) ((type *)((char*)(address) - offsetof(type, field)))
#endif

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

using fn_RtlGenRandom = BOOLEAN(NTAPI*)(PVOID, ULONG);

using fn_NtOpenKey = NTSTATUS(NTAPI*)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);

using fn_NtQueryValueKey = NTSTATUS(NTAPI*)(
    HANDLE, PUNICODE_STRING, int /*KEY_VALUE_INFORMATION_CLASS*/,
    PVOID, ULONG, PULONG);

using fn_NtSetValueKey = NTSTATUS(NTAPI*)(
    HANDLE, PUNICODE_STRING, ULONG /*TitleIndex*/,
    ULONG /*Type*/, PVOID, ULONG);

// RuntimeAPILoader -- Unified static class for runtime API loading
// Provides a single runtime resolution path with caching and performance optimizations.
class RuntimeAPILoader {
private:
    static bool initialized_;
    static HMODULE kernel32_base_;
    static HMODULE ntdll_base_;
    static LoadLibraryA_t pLoadLibraryA_;
    static GetProcAddress_t pGetProcAddress_;

    // Cached deobfuscated strings
    static std::unordered_map<unsigned int, std::string> deobfuscated_strings_;

    // Resolved ntdll function pointers
    static fn_NtCreateFile              pNtCreateFile_;
    static fn_NtOpenFile                pNtOpenFile_;
    static fn_NtReadFile                pNtReadFile_;
    static fn_NtWriteFile               pNtWriteFile_;
    static fn_NtClose                   pNtClose_;
    static fn_NtQueryDirectoryFile      pNtQueryDirectoryFile_;
    static fn_NtSetInformationFile      pNtSetInformationFile_;
    static fn_NtQueryInformationFile    pNtQueryInformationFile_;
    static fn_NtFlushBuffersFile        pNtFlushBuffersFile_;
    static fn_NtDeleteFile              pNtDeleteFile_;
    static fn_RtlInitUnicodeString      pRtlInitUnicodeString_;
    static fn_RtlDosPathNameToNtPathName_U pRtlDosPathNameToNtPathName_U_;
    static fn_RtlFreeUnicodeString      pRtlFreeUnicodeString_;
    static fn_RtlGenRandom              pRtlGenRandom_;
    static fn_NtOpenKey                 pNtOpenKey_;
    static fn_NtQueryValueKey           pNtQueryValueKey_;
    static fn_NtSetValueKey             pNtSetValueKey_;

private:
    // Private helper methods
    static FARPROC find_export(HMODULE module, unsigned int hash);

public:
    // Public helper methods for facades
    static unsigned int djb2_hash(const char* str);
    static std::string deobfuscate_string_cached(unsigned int hash, const unsigned char* encrypted, size_t len);
    static HMODULE get_module_base(const char* module_name);

    // Initialization
    static void init();

    // API retrieval methods
    static FARPROC get_kernel32_api(const char* api_name);
    static FARPROC get_ntdll_api(const char* api_name);
    static FARPROC get_api(const char* dll_name, const char* api_name);

    // Direct access to resolved pointers (for performance)
    static auto get_LoadLibraryA() { return pLoadLibraryA_; }
    static auto get_GetProcAddress() { return pGetProcAddress_; }
    static auto get_NtClose() { return pNtClose_; }
    static auto get_NtCreateFile() { return pNtCreateFile_; }
    static auto get_NtOpenFile() { return pNtOpenFile_; }
    static auto get_NtReadFile() { return pNtReadFile_; }
    static auto get_NtWriteFile() { return pNtWriteFile_; }
    static auto get_NtQueryDirectoryFile() { return pNtQueryDirectoryFile_; }
    static auto get_NtSetInformationFile() { return pNtSetInformationFile_; }
    static auto get_NtQueryInformationFile() { return pNtQueryInformationFile_; }
    static auto get_NtFlushBuffersFile() { return pNtFlushBuffersFile_; }
    static auto get_NtDeleteFile() { return pNtDeleteFile_; }
    static auto get_NtOpenKey() { return pNtOpenKey_; }
    static auto get_NtQueryValueKey() { return pNtQueryValueKey_; }
    static auto get_NtSetValueKey() { return pNtSetValueKey_; }
    static auto get_RtlGenRandom() { return pRtlGenRandom_; }

    // Runtime NT convenience helpers
    static HANDLE nt_open(const std::string& dos_path,
                          ACCESS_MASK access,
                          ULONG share,
                          ULONG disposition,
                          ULONG options = 0);
    static HANDLE nt_open_dir(const std::string& dos_path);
    static std::string nt_read_all(HANDLE h);
    static bool nt_write(HANDLE h, const void* data, ULONG len);
    static bool nt_delete(const std::string& dos_path);
    static bool nt_copy_file(const std::string& src, const std::string& dst);
    static bool nt_rename(const std::string& src, const std::string& dst, bool replace_existing = true);
    static bool nt_schedule_rename_on_reboot(const std::string& src, const std::string& dst);
};