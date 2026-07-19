#pragma once

#include <RuntimeAPILoader.h>
#include <string>

// Facade class for file-related APIs
// Hides raw function pointers and provides a clean interface
class FileAPIs {
private:
    // Cached function pointers
    static inline FARPROC p_CreateFileA_ = nullptr;
    static inline FARPROC p_CloseHandle_ = nullptr;
    static inline FARPROC p_GetLogicalDrives_ = nullptr;
    static inline FARPROC p_FindFirstFileA_ = nullptr;
    static inline FARPROC p_FindNextFileA_ = nullptr;
    static inline FARPROC p_FindClose_ = nullptr;
    static inline FARPROC p_CopyFileA_ = nullptr;
    static inline FARPROC p_MoveFileXA_ = nullptr;
    static inline FARPROC p_DeleteFileA_ = nullptr;

    // Initialization flag
    static inline bool initialized_ = false;

    // Private init method
    static void init();

public:
    // Public accessor methods
    static FARPROC CreateFileA() { init(); return p_CreateFileA_; }
    static FARPROC CloseHandle() { init(); return p_CloseHandle_; }
    static FARPROC GetLogicalDrives() { init(); return p_GetLogicalDrives_; }
    static FARPROC FindFirstFileA() { init(); return p_FindFirstFileA_; }
    static FARPROC FindNextFileA() { init(); return p_FindNextFileA_; }
    static FARPROC FindClose() { init(); return p_FindClose_; }
    static FARPROC CopyFileA() { init(); return p_CopyFileA_; }
    static FARPROC MoveFileXA() { init(); return p_MoveFileXA_; }
    static FARPROC DeleteFileA() { init(); return p_DeleteFileA_; }

    // NtApi wrappers for advanced file operations
    static HANDLE nt_open(const std::string& path, ACCESS_MASK access, ULONG share, ULONG disposition, ULONG options = 0) {
        RuntimeAPILoader::init();
        return RuntimeAPILoader::nt_open(path, access, share, disposition, options);
    }

    static HANDLE nt_open_dir(const std::string& path) {
        RuntimeAPILoader::init();
        return RuntimeAPILoader::nt_open_dir(path);
    }

    static std::string nt_read_all(HANDLE h) {
        RuntimeAPILoader::init();
        return RuntimeAPILoader::nt_read_all(h);
    }

    static bool nt_write(HANDLE h, const void* data, ULONG len) {
        RuntimeAPILoader::init();
        return RuntimeAPILoader::nt_write(h, data, len);
    }

    static bool nt_delete(const std::string& path) {
        RuntimeAPILoader::init();
        return RuntimeAPILoader::nt_delete(path);
    }

    static bool nt_copy_file(const std::string& src, const std::string& dst) {
        RuntimeAPILoader::init();
        return RuntimeAPILoader::nt_copy_file(src, dst);
    }

    static bool nt_rename(const std::string& src, const std::string& dst, bool replace_existing = true) {
        RuntimeAPILoader::init();
        return RuntimeAPILoader::nt_rename(src, dst, replace_existing);
    }

    static bool nt_schedule_rename_on_reboot(const std::string& src, const std::string& dst) {
        RuntimeAPILoader::init();
        return RuntimeAPILoader::nt_schedule_rename_on_reboot(src, dst);
    }
};