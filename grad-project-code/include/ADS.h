#pragma once

#include <string>
#include <windows.h>
#include <mutex>
#include <vector>

class ExeResourceManager;

class ADS {
private:
    std::vector<HANDLE> file_handles; // handles for the ADS replicas
    std::string AES_key; // AES key derived from the shared seed
    std::vector<std::string> ADS_paths; // deterministic ADS stream names

    std::mutex files_mutex;

    ExeResourceManager* resource_mgr = nullptr;
    bool owns_resource_mgr = false;

    std::string seed_material;
    std::string metadata_resource_name;
    std::string section_name;
    std::string logical_name;
    std::string file_path;
    std::string ads_stream;
    HANDLE file_handle = INVALID_HANDLE_VALUE;
    size_t desired_copy_count = 5U;
    bool initialized = false;

    std::vector<std::string> host_paths;

    // inline simple helper to check key presence
    bool is_AES_key_set() { return !AES_key.empty(); }

    std::string encrypt(const std::string& data);
    std::string decrypt(const std::string& data);

    bool bootstrap_seed();
    bool open_file();
    void close_file();

    bool ensure_resource_manager();
    bool ensure_primary_open();
    bool load_metadata();
    bool save_metadata();
    bool generate_metadata();
    bool repair_host_paths();
    void reset_shared_handles();
    bool write_to_path(const std::string& path, const std::string& stream_name, const std::string& data);
    bool validate_host_path(const std::string& path) const noexcept;
    std::string make_stream_name(const std::string& logical_name) const;
    std::string derive_metadata_resource_name() const;
    std::string derive_section_name() const;
    bool derive_ads_names();
    std::string stream_for_index(size_t index) const;
    bool read_blob_from_slot(size_t index, std::string& encrypted_blob);
    bool load_canonical_blob(std::string& encrypted_blob);
    bool fill_missing_paths(const std::string& encrypted_blob);
    bool sync_replicas(const std::string& encrypted_blob);

public:
    ADS();
    ~ADS();

    // Inline simple accessors/setters
    std::vector<std::string> get_host_paths() const noexcept { return host_paths; }
    std::string get_AES_key() const noexcept { return AES_key; }
    std::string get_ads_stream() const noexcept { return ads_stream; }
    std::vector<std::string> get_ads_streams() const noexcept { return ADS_paths; }
    std::string get_metadata_resource_name() const noexcept { return metadata_resource_name; }
    //bool set_path(std::string path, std::string stream) { file_path = std::move(path); ads_stream = std::move(stream); return open_file(); }

    bool init(const std::string& logical_name, ExeResourceManager* resource_manager = nullptr, const std::string& stream_name = "");
    void set_AES_key(const std::string& key) { (void)key; }
    static bool derive_layout(const std::string& logical_name,
                              ExeResourceManager* resource_manager,
                              std::string& metadata_resource_name,
                              std::string& section_name,
                              std::vector<std::string>& ads_streams);

    bool recover();
    bool clear_file();
    std::string read(int line_index = 0);
    bool write(const std::string& data);

};
