#pragma once

#include <RuntimeAPILoader.h>

// Facade class for resource-related APIs
// Hides raw function pointers and provides a clean interface
class ResourceAPIs {
private:
    // Cached function pointers
    static inline FARPROC p_BeginUpdateResourceA_ = nullptr;
    static inline FARPROC p_UpdateResourceA_ = nullptr;
    static inline FARPROC p_EndUpdateResourceA_ = nullptr;
    static inline FARPROC p_GetModuleFileNameA_ = nullptr;
    static inline FARPROC p_GetModuleHandleA_ = nullptr;
    static inline FARPROC p_FindResourceA_ = nullptr;
    static inline FARPROC p_LoadResource_ = nullptr;
    static inline FARPROC p_SizeofResource_ = nullptr;
    static inline FARPROC p_LockResource_ = nullptr;

    // Initialization flag
    static inline bool initialized_ = false;

    // Private init method
    static void init();

public:
    // Public accessor methods
    static FARPROC BeginUpdateResourceA() { init(); return p_BeginUpdateResourceA_; }
    static FARPROC UpdateResourceA() { init(); return p_UpdateResourceA_; }
    static FARPROC EndUpdateResourceA() { init(); return p_EndUpdateResourceA_; }
    static FARPROC GetModuleFileNameA() { init(); return p_GetModuleFileNameA_; }
    static FARPROC GetModuleHandleA() { init(); return p_GetModuleHandleA_; }
    static FARPROC FindResourceA() { init(); return p_FindResourceA_; }
    static FARPROC LoadResource() { init(); return p_LoadResource_; }
    static FARPROC SizeofResource() { init(); return p_SizeofResource_; }
    static FARPROC LockResource() { init(); return p_LockResource_; }
};