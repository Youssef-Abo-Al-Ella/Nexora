#pragma once

#include <string>
#include "crypto.h"
#include <unordered_map>

// ExeResourceManager: add/get binary blobs into the current executable's
// resource section (RT_RCDATA). Optionally encrypt/decrypt blobs using an
// AES_wrapper instance.
class ExeResourceManager {
	AES_wrapper* aes = nullptr; // optional external AES wrapper
	bool aes_owned = false;     // true if we allocated the AES wrapper
	// In-memory cache for resources written to the running process. When
	// updating the current process exe we write the updated exe to disk
	// but also keep the data here so immediate reads reflect the change.
	std::unordered_map<std::string, std::string> in_memory_resources;
	std::unordered_map<WORD, std::string> in_memory_numeric_resources;

public:
	ExeResourceManager() = default;
	~ExeResourceManager() { if (aes_owned) delete aes; }
	ExeResourceManager(const ExeResourceManager&) = delete;
	ExeResourceManager& operator=(const ExeResourceManager&) = delete;
	// Set an AES wrapper to allow encrypt/decrypt operations. The manager
	// does not take ownership of the pointer.
	void set_aes_wrapper(AES_wrapper* a) { if (aes_owned) delete aes; aes = a; aes_owned = false; }
	void set_aes_wrapper(std::string key) {
		if (aes_owned) delete aes;
		aes = new AES_wrapper();
		aes_owned = true;
		aes->set(key);
	}
    // Add a resource named 'name' containing 'data'. If encrypt==true the
    // data will be encrypted before being written using the provided AES
    // wrapper. Returns true on success.
    // target_exe: path to an exe file whose resources will be updated/read.
    // If empty (default) the current process executable is used.
    bool add_resource(const std::string& name, const std::string& data, bool encrypt = false, const std::string& target_exe = "",bool self_update = false);
    // Update an existing resource (or add if not present). Same semantics as add_resource.
    bool update_resource(const std::string& name, const std::string& data, bool encrypt = false, const std::string& target_exe = "") { return add_resource(name, data, encrypt, target_exe); }

    // Retrieve a resource by name. If decrypt==true will attempt to decrypt
    // the resource using the AES wrapper. Returns empty string on failure
    // or when resource not found.
    std::string get_resource(const std::string& name, bool decrypt = false, const std::string& target_exe = "");

    // Retrieve the first numeric-ID RT_RCDATA entry as raw bytes. The first
    // entry is defined as the smallest numeric resource ID. Returns false
    // when no numeric resource is present.
    bool get_first_numeric_resource_raw(std::string& data, WORD& id, const std::string& target_exe = "");

    // Write a raw numeric-ID RT_RCDATA entry.
    bool set_numeric_resource(WORD id, const std::string& data, const std::string& target_exe = "", bool self_update = false);

    // Ensure the pseudo-random seed source exists and is at least 32 bytes.
    // If missing or too short, a fresh true-random 32-byte string is written.
    bool get_or_create_main_seed_resource(std::string& data, WORD& id, const std::string& target_exe = "");

    // Remove a resource by name (implemented by updating with zero-length
    // data). Returns true on success.
    bool remove_resource(const std::string& name, const std::string& target_exe = "");
};
