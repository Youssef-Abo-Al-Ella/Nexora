#pragma once

#include<node.h>
#include<ADS.h>
#include<unordered_map>
#include<shared_mutex>
#include<atomic>
#include<array>

struct NodeIdHasher {
    std::size_t operator()(const std::array<char, 32>& id) const noexcept {
        // Portable FNV-1a over the full 32-byte node identifier.
        std::size_t hash = 1469598103934665603ull;
        for (unsigned char byte : id) {
            hash ^= static_cast<std::size_t>(byte);
            hash *= 1099511628211ull;
        }
        return hash;
    }
};

class database {
private:
    std::unordered_map<std::array<char, 32>, node, NodeIdHasher> table;
    ADS file;
    mutable std::shared_mutex db_mtx;
    std::atomic<bool> is_dirty{false};

public:
    explicit database(const std::string& persistence_key = {},
                      ExeResourceManager* resource_manager = nullptr,
                      const std::string& logical_name = "database");
    void addNode(const node& newNode);
    node getNodeById(const std::array<char, 32>& id) const;
    void deleteNode(const std::array<char, 32>& id);
    void updateNode(const std::array<char, 32>& id, const node& newNode);
    
    // Explicitly flush to disk
    bool flush();

    // Prevent copies
    database(const database&) = delete;
    database& operator=(const database&) = delete;
};
