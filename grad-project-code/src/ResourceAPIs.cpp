#include <ResourceAPIs.h>
#include <ob_strings.h>

void ResourceAPIs::init() {
    if (initialized_) return;

    RuntimeAPILoader::init();

    // Deobfuscate and cache APIs from kernel32.dll
    unsigned char beginupdateresource_api[] = BEGINUPDATERESOURCEA_ENC;
    std::string beginupdateresource_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("BeginUpdateResourceA"), beginupdateresource_api, sizeof(beginupdateresource_api));

    unsigned char updateresource_api[] = UPDATERESOURCEA_ENC;
    std::string updateresource_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("UpdateResourceA"), updateresource_api, sizeof(updateresource_api));

    unsigned char endupdateresource_api[] = ENDUPDATERESOURCEA_ENC;
    std::string endupdateresource_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("EndUpdateResourceA"), endupdateresource_api, sizeof(endupdateresource_api));

    unsigned char getmodulefilename_api[] = GETMODULEFILENAMEA_ENC;
    std::string getmodulefilename_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("GetModuleFileNameA"), getmodulefilename_api, sizeof(getmodulefilename_api));

    unsigned char getmodulehandle_api[] = GETMODULEHANDLEA_ENC;
    std::string getmodulehandle_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("GetModuleHandleA"), getmodulehandle_api, sizeof(getmodulehandle_api));

    unsigned char findresource_api[] = FINDRESOURCEA_ENC;
    std::string findresource_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("FindResourceA"), findresource_api, sizeof(findresource_api));

    unsigned char loadresource_api[] = LOADRESOURCE_ENC;
    std::string loadresource_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("LoadResource"), loadresource_api, sizeof(loadresource_api));

    unsigned char sizeofresource_api[] = SIZEOFRESOURCE_ENC;
    std::string sizeofresource_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("SizeofResource"), sizeofresource_api, sizeof(sizeofresource_api));

    unsigned char lockresource_api[] = LOCKRESOURCE_ENC;
    std::string lockresource_name = RuntimeAPILoader::deobfuscate_string_cached(
        RuntimeAPILoader::djb2_hash("LockResource"), lockresource_api, sizeof(lockresource_api));

    // Resolve function pointers
    p_BeginUpdateResourceA_ = RuntimeAPILoader::get_kernel32_api(beginupdateresource_name.c_str());
    p_UpdateResourceA_ = RuntimeAPILoader::get_kernel32_api(updateresource_name.c_str());
    p_EndUpdateResourceA_ = RuntimeAPILoader::get_kernel32_api(endupdateresource_name.c_str());
    p_GetModuleFileNameA_ = RuntimeAPILoader::get_kernel32_api(getmodulefilename_name.c_str());
    p_GetModuleHandleA_ = RuntimeAPILoader::get_kernel32_api(getmodulehandle_name.c_str());
    p_FindResourceA_ = RuntimeAPILoader::get_kernel32_api(findresource_name.c_str());
    p_LoadResource_ = RuntimeAPILoader::get_kernel32_api(loadresource_name.c_str());
    p_SizeofResource_ = RuntimeAPILoader::get_kernel32_api(sizeofresource_name.c_str());
    p_LockResource_ = RuntimeAPILoader::get_kernel32_api(lockresource_name.c_str());

    initialized_ = true;
}