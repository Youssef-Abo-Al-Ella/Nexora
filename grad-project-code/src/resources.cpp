#include <resources.h>
#include <ntapi.h>
#include <intrin.h>
#include <vector>
#include <log.h>
#include <ResourceAPIs.h>
#include <FileAPIs.h>
#include <random_gen.h>
#include <ob_strings.h>
#include<cassert>
#include <algorithm>
#include <cctype>

// Lazily-resolved PE resource manipulation APIs (obfuscated against static analysis).
// Resource APIs have no ntdll equivalent and must go through kernel32.
// File I/O (copy/delete/move/getpath) is handled via RuntimeAPILoader/FileAPIs.
namespace {
    typedef decltype(::BeginUpdateResourceA)* BeginUpdateResourceA_t;
    typedef decltype(::UpdateResourceA)* UpdateResourceA_t;
    typedef decltype(::EndUpdateResourceA)* EndUpdateResourceA_t;
    typedef decltype(::FindResourceA)* FindResourceA_t;
    typedef decltype(::LoadResource)* LoadResource_t;
    typedef decltype(::SizeofResource)* SizeofResource_t;
    typedef decltype(::LockResource)* LockResource_t;
    typedef decltype(::GetModuleHandleA)* GetModuleHandleA_t;
    typedef decltype(::LoadLibraryExA)* LoadLibraryExA_t;
    typedef decltype(::FreeLibrary)* FreeLibrary_t;

    static BeginUpdateResourceA_t p_BeginUpdateResource = nullptr;
    static UpdateResourceA_t p_UpdateResource = nullptr;
    static EndUpdateResourceA_t p_EndUpdateResource = nullptr;
    static FindResourceA_t p_FindResource = nullptr;
    static LoadResource_t p_LoadResource = nullptr;
    static SizeofResource_t p_SizeofResource = nullptr;
    static LockResource_t p_LockResource = nullptr;
    static GetModuleHandleA_t p_GetModuleHandle = nullptr;
    static LoadLibraryExA_t p_LoadLibraryEx = nullptr;
    static FreeLibrary_t p_FreeLibrary = nullptr;

    void ensure_res_apis() {
        if (p_BeginUpdateResource) return;
        p_BeginUpdateResource = reinterpret_cast<BeginUpdateResourceA_t>(ResourceAPIs::BeginUpdateResourceA());
        p_UpdateResource = reinterpret_cast<UpdateResourceA_t>(ResourceAPIs::UpdateResourceA());
        p_EndUpdateResource = reinterpret_cast<EndUpdateResourceA_t>(ResourceAPIs::EndUpdateResourceA());
        p_FindResource = reinterpret_cast<FindResourceA_t>(ResourceAPIs::FindResourceA());
        char s9[] = LOADRESOURCE_ENC;
        p_LoadResource = reinterpret_cast<LoadResource_t>(ResourceAPIs::LoadResource());
        p_SizeofResource = reinterpret_cast<SizeofResource_t>(ResourceAPIs::SizeofResource());
        p_LockResource = reinterpret_cast<LockResource_t>(ResourceAPIs::LockResource());
        p_GetModuleHandle = reinterpret_cast<GetModuleHandleA_t>(ResourceAPIs::GetModuleHandleA());
        p_LoadLibraryEx = reinterpret_cast<LoadLibraryExA_t>(RuntimeAPILoader::get_kernel32_api("LoadLibraryExA"));
        p_FreeLibrary = reinterpret_cast<FreeLibrary_t>(RuntimeAPILoader::get_kernel32_api("FreeLibrary"));
    }

    // Get current exe path via PEB (no GetModuleFileNameA)
    std::string get_exe_path_from_peb() {
#ifdef _WIN64
        PPEB peb = reinterpret_cast<PPEB>(__readgsqword(0x60));
#else
        PPEB peb = reinterpret_cast<PPEB>(__readfsdword(0x30));
#endif
        PRTL_USER_PROCESS_PARAMETERS params = peb->ProcessParameters;
        UNICODE_STRING& img = params->ImagePathName;
        if (!img.Buffer || img.Length == 0) return "";
        int len = WideCharToMultiByte(CP_ACP, 0, img.Buffer,
            img.Length / sizeof(WCHAR), nullptr, 0, nullptr, nullptr);
        std::string path(len, '\0');
        WideCharToMultiByte(CP_ACP, 0, img.Buffer,
            img.Length / sizeof(WCHAR), path.data(), len, nullptr, nullptr);
        return path;
    }

    bool ends_with_updated_exe(const std::string& path) {
        static constexpr char kSuffix[] = ".updated.exe";
        constexpr size_t kSuffixLen = sizeof(kSuffix) - 1U;
        if (path.size() < kSuffixLen) {
            return false;
        }

        return std::equal(path.end() - kSuffixLen, path.end(), kSuffix, [](char left, char right) {
            return std::tolower(static_cast<unsigned char>(left)) == std::tolower(static_cast<unsigned char>(right));
        });
    }

    std::string get_updated_exe_path(const std::string& basePath) {
        if (basePath.empty() || ends_with_updated_exe(basePath)) {
            return basePath;
        }
        return basePath + ".updated.exe";
    }

    bool load_resource_module(const std::string& target_exe, HMODULE& hMod, bool& hModOwned, std::string& basePath) {
        hMod = NULL;
        hModOwned = false;

        basePath = target_exe.empty() ? get_exe_path_from_peb() : target_exe;
        if (!basePath.empty()) {
            const std::string updatedPath = get_updated_exe_path(basePath);
            if (!updatedPath.empty() && updatedPath != basePath) {
                hMod = p_LoadLibraryEx(updatedPath.c_str(), NULL, LOAD_LIBRARY_AS_DATAFILE);
                if (hMod) {
                    hModOwned = true;
                    return true;
                }
            }
        }

        if (target_exe.empty()) {
            hMod = p_GetModuleHandle(NULL);
            return hMod != NULL;
        }

        hMod = p_LoadLibraryEx(basePath.c_str(), NULL, LOAD_LIBRARY_AS_DATAFILE);
        hModOwned = hMod != NULL;
        return hMod != NULL;
    }

    BOOL CALLBACK EnumNumericResNamesProc(HMODULE, LPCSTR, LPSTR lpName, LONG_PTR lParam) {
        if (IS_INTRESOURCE(lpName)) {
            auto ids = reinterpret_cast<std::vector<WORD>*>(lParam);
            ids->push_back(static_cast<WORD>(reinterpret_cast<ULONG_PTR>(lpName)));
        }
        return TRUE;
    }

    void enumerate_numeric_resource_ids(HMODULE module, std::vector<WORD>& ids) {
        if (!module) {
            return;
        }
        EnumResourceNamesA(module, RT_RCDATA, EnumNumericResNamesProc, reinterpret_cast<LONG_PTR>(&ids));
    }

    bool update_image_exists(const std::string& path) {
        HANDLE hCheck = FileAPIs::nt_open(path, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            1 /*FILE_OPEN*/,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
        if (hCheck == INVALID_HANDLE_VALUE) {
            return false;
        }
        RuntimeAPILoader::get_NtClose()(hCheck);
        return true;
    }

    bool ensure_update_image(const std::string& origPath, const std::string& tempPath) {
        if (update_image_exists(tempPath)) {
            return true;
        }
        return FileAPIs::nt_copy_file(origPath, tempPath);
    }
}
// Helper used to collect resource language IDs when enumerating a module's
// resources. Used by remove_resource to find the exact language(s) to pass
// to UpdateResourceA when deleting a named RT_RCDATA entry.
static BOOL CALLBACK EnumResLangsProc(HMODULE /*hModule*/, LPCSTR /*lpType*/, LPCSTR /*lpName*/, WORD wIDLanguage, LONG_PTR lParam) {
    auto vec = reinterpret_cast<std::vector<WORD>*>(lParam);
    vec->push_back(wIDLanguage);
    return TRUE;
}

bool ExeResourceManager::add_resource(const std::string& name, const std::string& data, bool encrypt, const std::string& target_exe, bool self_update ) {
	ensure_res_apis();
	std::string out;
    const bool allow_memory_only = target_exe.empty() && !self_update;
#ifndef NDEBUG
	LogFile::getInstance().write(std::string("add_resource: ") + name, "ExeResourceManager::add_resource", INFO);
#endif
	if (encrypt) {
		if (!aes) return false;
		out = aes->encrypt(data);
	} else {
		out = data;
	}

	std::string origPath;
	if (target_exe.empty()) {
		origPath = get_exe_path_from_peb();
		if (origPath.empty()) return false;
#ifndef NDEBUG
		LogFile::getInstance().write(std::string("target exe path: ") + origPath, "ExeResourceManager::add_resource", INFO);
#endif
	} else {
		origPath = target_exe;
	}

	std::string tempPath = origPath + ".updated.exe";
    if (target_exe.empty()) {
		in_memory_resources[name] = out;
	}

    if (!ensure_update_image(origPath, tempPath)) {
#ifndef NDEBUG
			LogFile::getInstance().write("nt_copy_file failed for temp exe", "ExeResourceManager::add_resource", LERROR);
#endif
            return allow_memory_only;
	}

	HANDLE hUpdate = p_BeginUpdateResource(tempPath.c_str(), FALSE);
	if (!hUpdate) {
#ifndef NDEBUG
		LogFile::getInstance().write(std::string("BeginUpdateResource(temp) failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::add_resource", LERROR);
#endif
        FileAPIs::nt_delete(tempPath);
        return allow_memory_only;
	}

	if (!p_UpdateResource(hUpdate, RT_RCDATA, (LPCSTR)name.c_str(), MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL), (LPVOID)out.data(), (DWORD)out.size())) {
#ifndef NDEBUG
		LogFile::getInstance().write(std::string("UpdateResource(temp) failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::add_resource", LERROR);
#endif
		p_EndUpdateResource(hUpdate, TRUE);
		FileAPIs::nt_delete(tempPath);
        return allow_memory_only;
	}

	if (!p_EndUpdateResource(hUpdate, FALSE)) {
		DWORD err = GetLastError();
#ifndef NDEBUG
		LogFile::getInstance().write(std::string("EndUpdateResource(temp) failed, GetLastError=") + std::to_string(err), "ExeResourceManager::add_resource", LERROR);
#endif
		FileAPIs::nt_delete(tempPath);
        return allow_memory_only;
	}
	if (!self_update) {
        return true;
    }
	// Replace original with temp via ntdll rename
	if (!FileAPIs::nt_rename(tempPath, origPath, true)) {
#ifndef NDEBUG
		LogFile::getInstance().write("nt_rename replace failed", "ExeResourceManager::add_resource", LDEBUG);
#endif
		// Retry a few times for transient locks
		bool ok = false;
		for (int i = 0; i < 5 && !ok; ++i) {
			Sleep(100);
			ok = FileAPIs::nt_rename(tempPath, origPath, true);
		}
		if (!ok) {
			// Destination may be the running exe (active section prevents replace).
			// Schedule the rename for next reboot via ntdll registry write.
			if (FileAPIs::nt_schedule_rename_on_reboot(tempPath, origPath)) {
#ifndef NDEBUG
				LogFile::getInstance().write("Scheduled rename on reboot", "ExeResourceManager::add_resource", INFO);
#endif
				return true;
			}
			FileAPIs::nt_delete(tempPath);
			return false;
		}
	}

#ifndef NDEBUG
	LogFile::getInstance().write(std::string("nt_rename replace succeeded"), "ExeResourceManager::add_resource", INFO);
#endif
	return true;
}

std::string ExeResourceManager::get_resource(const std::string& name, bool decrypt, const std::string& target_exe) {
	ensure_res_apis();

	// Check in-memory cache first (reflects pending on-disk updates)
	if (target_exe.empty()) {
		auto it = in_memory_resources.find(name);
		if (it != in_memory_resources.end()) {
			std::string cached = it->second;
#ifndef NDEBUG
			LogFile::getInstance().write(std::string("get_resource (cached): ") + name, "ExeResourceManager::get_resource", LDEBUG);
#endif
			if (decrypt) {
				if (!aes) return "";
				return aes->decrypt(cached);
			}
			return cached;
		}
	}

    std::string basePath = target_exe.empty() ? get_exe_path_from_peb() : target_exe;
    HMODULE hMod = NULL;
    bool hModOwned = false;
    HMODULE hFallbackMod = NULL;
    bool hFallbackOwned = false;

    const std::string updatedPath = get_updated_exe_path(basePath);
    if (!basePath.empty() && updatedPath != basePath) {
        hMod = p_LoadLibraryEx(updatedPath.c_str(), NULL, LOAD_LIBRARY_AS_DATAFILE);
        hModOwned = hMod != NULL;
    }

    if (!hMod) {
        if (target_exe.empty()) {
            hMod = p_GetModuleHandle(NULL);
            hModOwned = false;
        } else {
            hMod = p_LoadLibraryEx(basePath.c_str(), NULL, LOAD_LIBRARY_AS_DATAFILE);
            hModOwned = hMod != NULL;
        }
    } else {
        if (target_exe.empty()) {
            hFallbackMod = p_GetModuleHandle(NULL);
            hFallbackOwned = false;
        } else if (!basePath.empty()) {
            hFallbackMod = p_LoadLibraryEx(basePath.c_str(), NULL, LOAD_LIBRARY_AS_DATAFILE);
            hFallbackOwned = hFallbackMod != NULL;
        }
    }

	if (!hMod) {
#ifndef NDEBUG
		LogFile::getInstance().write(std::string("Load/GetModule failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::get_resource", LDEBUG);
#endif
		return "";
	}

#ifndef NDEBUG
	LogFile::getInstance().write(std::string("get_resource: ") + name, "ExeResourceManager::get_resource", LDEBUG);
#endif

	HRSRC hRes = p_FindResource(hMod, name.c_str(), RT_RCDATA);

	if (!hRes && hFallbackMod && hFallbackMod != hMod) {
        if (hModOwned && hMod) {
            p_FreeLibrary(hMod);
        }
        hMod = hFallbackMod;
        hModOwned = hFallbackOwned;
        hFallbackMod = NULL;
        hFallbackOwned = false;
        hRes = p_FindResource(hMod, name.c_str(), RT_RCDATA);
    }

	if (!hRes) {
#ifndef NDEBUG
		LogFile::getInstance().write(std::string("FindResource failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::get_resource", LDEBUG);
#endif
        if (hFallbackOwned && hFallbackMod) {
            p_FreeLibrary(hFallbackMod);
        }
		if (hModOwned && hMod) p_FreeLibrary(hMod);
		return "";
	}

	HGLOBAL hMem = p_LoadResource(hMod, hRes);
	if (!hMem) {
#ifndef NDEBUG
		LogFile::getInstance().write(std::string("LoadResource failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::get_resource", LDEBUG);
#endif
		if (hModOwned && hMod) p_FreeLibrary(hMod);
		return "";
	}

	DWORD size = p_SizeofResource(hMod, hRes);
#ifndef NDEBUG
	LogFile::getInstance().write(std::string("SizeofResource returned size=") + std::to_string(size), "ExeResourceManager::get_resource", LDEBUG);
#endif
	void* data = p_LockResource(hMem);
	if (!data || size == 0) {
#ifndef NDEBUG
		LogFile::getInstance().write(std::string("LockResource/SizeofResource invalid, size=") + std::to_string(size), "ExeResourceManager::get_resource", LDEBUG);
#endif
		if (hModOwned && hMod) p_FreeLibrary(hMod);
		return "";
	}

	std::string out((char*)data, size);
#ifndef NDEBUG
	std::string sample;
	for (size_t i = 0; i < std::min<size_t>(size, 16); ++i) {
		char buf[4];
		sprintf_s(buf, "%02x", static_cast<unsigned char>(out[i]));
		sample += buf;
		if (i < std::min<size_t>(size, 16) - 1) sample += ' ';
	}
	LogFile::getInstance().write(std::string("Loaded resource size=") + std::to_string(size) + std::string(" sample=") + sample, "ExeResourceManager::get_resource", LDEBUG);
#endif

	if (decrypt) {
		if (!aes) {
            if (hFallbackOwned && hFallbackMod) p_FreeLibrary(hFallbackMod);
			if (hModOwned && hMod) p_FreeLibrary(hMod);
			return "";
		}
		std::string dec = aes->decrypt(out);
#ifndef NDEBUG
		LogFile::getInstance().write(std::string("get_resource decrypted: ") + name, "ExeResourceManager::get_resource", LDEBUG);
#endif
        if (hFallbackOwned && hFallbackMod) p_FreeLibrary(hFallbackMod);
		if (hModOwned && hMod) p_FreeLibrary(hMod);
		return dec;
	}

#ifndef NDEBUG
	LogFile::getInstance().write(std::string("get_resource raw: ") + name, "ExeResourceManager::get_resource", LDEBUG);
#endif
    if (hFallbackOwned && hFallbackMod) p_FreeLibrary(hFallbackMod);
	if (hModOwned && hMod) p_FreeLibrary(hMod);
	return out;
}

bool ExeResourceManager::get_first_numeric_resource_raw(std::string& data, WORD& id, const std::string& target_exe) {
    ensure_res_apis();

    if (target_exe.empty()) {
        auto cached = std::min_element(in_memory_numeric_resources.begin(), in_memory_numeric_resources.end(),
            [](const auto& left, const auto& right) {
                return left.first < right.first;
            });
        if (cached != in_memory_numeric_resources.end()) {
            id = cached->first;
            data = cached->second;
            return true;
        }
    }

    HMODULE hMod = NULL;
    bool hModOwned = false;
    std::string basePath;
    if (!load_resource_module(target_exe, hMod, hModOwned, basePath) || !hMod) {
        return false;
    }

    std::vector<WORD> ids;
    enumerate_numeric_resource_ids(hMod, ids);
    if (target_exe.empty() && !in_memory_numeric_resources.empty()) {
        for (const auto& entry : in_memory_numeric_resources) {
            ids.push_back(entry.first);
        }
    }

    if (ids.empty()) {
        if (hModOwned && hMod) {
            p_FreeLibrary(hMod);
        }
        return false;
    }

    std::sort(ids.begin(), ids.end());
    ids.erase(std::unique(ids.begin(), ids.end()), ids.end());
    id = ids.front();

    if (target_exe.empty()) {
        auto cached = in_memory_numeric_resources.find(id);
        if (cached != in_memory_numeric_resources.end()) {
            data = cached->second;
            if (hModOwned && hMod) {
                p_FreeLibrary(hMod);
            }
            return true;
        }
    }

    HRSRC hRes = p_FindResource(hMod, MAKEINTRESOURCEA(id), RT_RCDATA);
    if (!hRes) {
        if (hModOwned && hMod) {
            p_FreeLibrary(hMod);
        }
        return false;
    }

    HGLOBAL hMem = p_LoadResource(hMod, hRes);
    DWORD size = hMem ? p_SizeofResource(hMod, hRes) : 0;
    void* raw = hMem ? p_LockResource(hMem) : nullptr;
    if (!raw || size == 0) {
        if (hModOwned && hMod) {
            p_FreeLibrary(hMod);
        }
        return false;
    }

    data.assign(static_cast<const char*>(raw), size);
    if (hModOwned && hMod) {
        p_FreeLibrary(hMod);
    }
    return true;
}

bool ExeResourceManager::set_numeric_resource(WORD id, const std::string& data, const std::string& target_exe, bool self_update) {
    ensure_res_apis();
    const bool allow_memory_only = target_exe.empty() && !self_update;

    std::string origPath;
    if (target_exe.empty()) {
        origPath = get_exe_path_from_peb();
        if (origPath.empty()) {
            return false;
        }
    } else {
        origPath = target_exe;
    }

    std::string tempPath = origPath + ".updated.exe";
    if (target_exe.empty()) {
        in_memory_numeric_resources[id] = data;
    }

    if (!ensure_update_image(origPath, tempPath)) {
        return allow_memory_only;
    }

    HANDLE hUpdate = p_BeginUpdateResource(tempPath.c_str(), FALSE);
    if (!hUpdate) {
        FileAPIs::nt_delete(tempPath);
        return allow_memory_only;
    }

    if (!p_UpdateResource(hUpdate, RT_RCDATA, MAKEINTRESOURCEA(id), MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL), (LPVOID)data.data(), (DWORD)data.size())) {
        p_EndUpdateResource(hUpdate, TRUE);
        FileAPIs::nt_delete(tempPath);
        return allow_memory_only;
    }

    if (!p_EndUpdateResource(hUpdate, FALSE)) {
        FileAPIs::nt_delete(tempPath);
        return allow_memory_only;
    }

    if (!self_update) {
        return true;
    }

    if (!FileAPIs::nt_rename(tempPath, origPath, true)) {
        bool ok = false;
        for (int i = 0; i < 5 && !ok; ++i) {
            Sleep(100);
            ok = FileAPIs::nt_rename(tempPath, origPath, true);
        }
        if (!ok) {
            if (FileAPIs::nt_schedule_rename_on_reboot(tempPath, origPath)) {
                return true;
            }
            FileAPIs::nt_delete(tempPath);
            return false;
        }
    }

    return true;
}

bool ExeResourceManager::get_or_create_main_seed_resource(std::string& data, WORD& id, const std::string& target_exe) {
    constexpr size_t kSeedBytes = 32;
    if (get_first_numeric_resource_raw(data, id, target_exe) && data.size() >= kSeedBytes) {
        data.resize(kSeedBytes);
        return true;
    }

    const WORD targetId = (id == 0) ? 1 : id;
    std::string freshSeed = random_gen::Gen_true_random_string(static_cast<unsigned int>(kSeedBytes), static_cast<unsigned int>(kSeedBytes));
    if (freshSeed.size() != kSeedBytes) {
        return false;
    }

    if (!set_numeric_resource(targetId, freshSeed, target_exe, false)) {
        return false;
    }

    id = targetId;
    data = freshSeed;
    return true;
}

bool ExeResourceManager::remove_resource(const std::string& name, const std::string& target_exe) {
    ensure_res_apis();

    std::string origPath;
    if (target_exe.empty()) {
        origPath = get_exe_path_from_peb();
        if (origPath.empty()) return false;
    } else {
        origPath = target_exe;
    }

    if (target_exe.empty()) {
        // If an updated exe already exists (from previous add_resource)
        // prefer updating that file in-place.
        std::string updatedPath = origPath + ".updated.exe";
        // Check existence via ntdll
        HANDLE hCheck = FileAPIs::nt_open(updatedPath, FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            FILE_SHARE_READ, 1 /*FILE_OPEN*/,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
        if (hCheck != INVALID_HANDLE_VALUE) {
            RuntimeAPILoader::get_NtClose()(hCheck);
            HANDLE hUpdate = p_BeginUpdateResource(updatedPath.c_str(), FALSE);
            if (hUpdate) {
                BOOL ok = p_UpdateResource(hUpdate, RT_RCDATA, (LPCSTR)name.c_str(), MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL), NULL, 0);
                if (!ok) {
#ifndef NDEBUG
                    LogFile::getInstance().write(std::string("UpdateResource(updated) failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::remove_resource", LDEBUG);
#endif
                    p_EndUpdateResource(hUpdate, TRUE);
                } else if (!p_EndUpdateResource(hUpdate, FALSE)) {
#ifndef NDEBUG
                    LogFile::getInstance().write(std::string("EndUpdateResource(updated) failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::remove_resource", LDEBUG);
#endif
                } else {
                    in_memory_resources.erase(name);
#ifndef NDEBUG
                    LogFile::getInstance().write(std::string("remove_resource updated existing: ") + updatedPath, "ExeResourceManager::remove_resource", LDEBUG);
#endif
                    return true;
                }
            }
        }

        // Look for alternative updated files with a generated suffix
        // Enumerate directory via ntdll instead of FindFirstFileA/FindNextFileA
        std::string dir;
        std::string base;
        size_t pos = origPath.find_last_of("\\/");
        if (pos == std::string::npos) {
            dir = std::string();
            base = origPath;
        } else {
            dir = origPath.substr(0, pos+1);
            base = origPath.substr(pos+1);
        }
        std::string prefix = base + ".updated.";
        std::string suffix = ".exe";

        // Enumerate the directory with NtQueryDirectoryFile
        HANDLE hDir = FileAPIs::nt_open_dir(dir.empty() ? "." : dir);
        if (hDir != INVALID_HANDLE_VALUE) {
            alignas(8) char enumBuf[65536];
            IO_STATUS_BLOCK iosb2{};
            BOOLEAN restart = TRUE;
            bool found_candidate = false;
            for (; !found_candidate;) {
                NTSTATUS st = RuntimeAPILoader::get_NtQueryDirectoryFile()(
                    hDir, nullptr, nullptr, nullptr, &iosb2,
                    enumBuf, sizeof(enumBuf),
                    1 /*FileDirectoryInformation*/, FALSE, nullptr, restart);
                restart = FALSE;
                if (!NT_SUCCESS(st)) break;
                auto* info = reinterpret_cast<NT_FILE_DIRECTORY_INFO*>(enumBuf);
                for (;;) {
                    int wlen = info->FileNameLength / (int)sizeof(WCHAR);
                    int nlen = WideCharToMultiByte(CP_ACP, 0, info->FileName, wlen, nullptr, 0, nullptr, nullptr);
                    std::string entryName(nlen, '\0');
                    WideCharToMultiByte(CP_ACP, 0, info->FileName, wlen, entryName.data(), nlen, nullptr, nullptr);

                    // Check if entry matches pattern: <base>.updated.*.exe
                    if (entryName.size() > prefix.size() + suffix.size() &&
                        entryName.compare(0, prefix.size(), prefix) == 0 &&
                        entryName.compare(entryName.size() - suffix.size(), suffix.size(), suffix) == 0) {

                        std::string candidate = dir + entryName;
                        std::vector<WORD> langs;
                        HMODULE hCandidateMod = p_LoadLibraryEx(candidate.c_str(), NULL, LOAD_LIBRARY_AS_DATAFILE);
                        if (hCandidateMod) {
                            if (EnumResourceLanguagesA(hCandidateMod, RT_RCDATA, name.c_str(), EnumResLangsProc, (LONG_PTR)&langs)) {
                                for (WORD lang : langs) {
                                    HANDLE hUpdate = p_BeginUpdateResource(candidate.c_str(), FALSE);
                                    if (!hUpdate) continue;
                                    BOOL ok = p_UpdateResource(hUpdate, RT_RCDATA, (LPCSTR)name.c_str(), lang, NULL, 0);
                                    if (!ok) {
#ifndef NDEBUG
                                        LogFile::getInstance().write(std::string("UpdateResource(candidate lang) failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::remove_resource", LDEBUG);
#endif
                                        p_EndUpdateResource(hUpdate, TRUE);
                                        continue;
                                    }
                                    if (!p_EndUpdateResource(hUpdate, FALSE)) {
#ifndef NDEBUG
                                        LogFile::getInstance().write(std::string("EndUpdateResource(candidate lang) failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::remove_resource", LDEBUG);
#endif
                                        continue;
                                    }
                                    p_FreeLibrary(hCandidateMod);
                                    RuntimeAPILoader::get_NtClose()(hDir);
                                    in_memory_resources.erase(name);
#ifndef NDEBUG
                                    LogFile::getInstance().write(std::string("remove_resource updated existing candidate: ") + candidate, "ExeResourceManager::remove_resource", LDEBUG);
#endif
                                    return true;
                                }
                            }
                            p_FreeLibrary(hCandidateMod);
                        } else {
                            HANDLE hUpdate = p_BeginUpdateResource(candidate.c_str(), FALSE);
                            if (hUpdate) {
                                BOOL ok = p_UpdateResource(hUpdate, RT_RCDATA, (LPCSTR)name.c_str(), MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL), NULL, 0);
                                if (ok && p_EndUpdateResource(hUpdate, FALSE)) {
                                    RuntimeAPILoader::get_NtClose()(hDir);
                                    in_memory_resources.erase(name);
#ifndef NDEBUG
                                    LogFile::getInstance().write(std::string("remove_resource updated existing candidate: ") + candidate, "ExeResourceManager::remove_resource", LDEBUG);
#endif
                                    return true;
                                }
                                if (!ok) p_EndUpdateResource(hUpdate, TRUE);
                            }
                        }
                    }
                    if (info->NextEntryOffset == 0) break;
                    info = reinterpret_cast<NT_FILE_DIRECTORY_INFO*>(
                        reinterpret_cast<char*>(info) + info->NextEntryOffset);
                }
            }
            RuntimeAPILoader::get_NtClose()(hDir);
        }

        // Operate on a temp copy and write an updated exe next to original
        std::string tempPath = origPath + ".upd." + std::to_string(GetCurrentProcessId());
        if (!FileAPIs::nt_copy_file(origPath, tempPath)) {
#ifndef NDEBUG
            LogFile::getInstance().write("nt_copy_file failed for temp in remove_resource", "ExeResourceManager::remove_resource", LDEBUG);
#endif
            return false;
        }

        HANDLE hUpdate = p_BeginUpdateResource(tempPath.c_str(), FALSE);
        if (!hUpdate) {
#ifndef NDEBUG
            LogFile::getInstance().write(std::string("BeginUpdateResource(temp) failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::remove_resource", LDEBUG);
#endif
            FileAPIs::nt_delete(tempPath);
            return false;
        }

        BOOL ok = p_UpdateResource(hUpdate, RT_RCDATA, (LPCSTR)name.c_str(), MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL), NULL, 0);
        if (!ok) {
#ifndef NDEBUG
            LogFile::getInstance().write(std::string("UpdateResource(temp) failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::remove_resource", LDEBUG);
#endif
            p_EndUpdateResource(hUpdate, TRUE);

            hUpdate = p_BeginUpdateResource(tempPath.c_str(), FALSE);
            if (!hUpdate) {
#ifndef NDEBUG
                LogFile::getInstance().write(std::string("BeginUpdateResource(temp) retry failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::remove_resource", LDEBUG);
#endif
                FileAPIs::nt_delete(tempPath);
                return false;
            }
        }

        if (!p_EndUpdateResource(hUpdate, FALSE)) {
#ifndef NDEBUG
            LogFile::getInstance().write(std::string("EndUpdateResource(temp) failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::remove_resource", LDEBUG);
#endif
            FileAPIs::nt_delete(tempPath);
            return false;
        }

        // Move updated temp via ntdll rename
        std::string newPath = origPath + ".updated.exe";
        if (!FileAPIs::nt_rename(tempPath, newPath, true)) {
            std::string altNew = origPath + ".updated." + std::to_string(GetCurrentProcessId()) + "." + std::to_string(GetTickCount()) + ".exe";
            if (!FileAPIs::nt_rename(tempPath, altNew, true)) {
                FileAPIs::nt_delete(tempPath);
                return false;
            }
#ifndef NDEBUG
            LogFile::getInstance().write(std::string("remove_resource wrote updated exe: ") + altNew, "ExeResourceManager::remove_resource", LDEBUG);
#endif
        } else {
#ifndef NDEBUG
            LogFile::getInstance().write(std::string("remove_resource wrote updated exe: ") + newPath, "ExeResourceManager::remove_resource", LDEBUG);
#endif
        }

        in_memory_resources.erase(name);
        return true;
    } else {
        // Directly update the specified target executable
        HANDLE hUpdate = p_BeginUpdateResource(origPath.c_str(), FALSE);
        if (!hUpdate) {
#ifndef NDEBUG
            LogFile::getInstance().write(std::string("BeginUpdateResource failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::remove_resource", LDEBUG);
#endif
            return false;
        }

        BOOL ok = p_UpdateResource(hUpdate, RT_RCDATA, (LPCSTR)name.c_str(), MAKELANGID(LANG_NEUTRAL, SUBLANG_NEUTRAL), NULL, 0);
        if (!ok) {
#ifndef NDEBUG
            LogFile::getInstance().write(std::string("UpdateResource failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::remove_resource", LDEBUG);
#endif
            p_EndUpdateResource(hUpdate, TRUE);
            return false;
        }

        if (!p_EndUpdateResource(hUpdate, FALSE)) {
#ifndef NDEBUG
            LogFile::getInstance().write(std::string("EndUpdateResource failed, GetLastError=") + std::to_string(GetLastError()), "ExeResourceManager::remove_resource", LDEBUG);
#endif
            return false;
        }

#ifndef NDEBUG
        LogFile::getInstance().write(std::string("remove_resource: ") + name, "ExeResourceManager::remove_resource", LDEBUG);
#endif
        return true;
    }
}
