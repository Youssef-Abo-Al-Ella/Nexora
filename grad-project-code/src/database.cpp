#include <database.h>
#include <node.h>
#include <resources.h>
#include <mutex>
#include <sstream>

database::database(const std::string& persistence_key,
                   ExeResourceManager* resource_manager,
                   const std::string& logical_name) {
    if (!persistence_key.empty()) {
        file.set_AES_key(persistence_key);
    }
    file.init(logical_name, resource_manager);
    std::string data = file.read();
    size_t pos = 0;
    while (pos < data.size()) {
        auto nl = data.find('\n', pos);
        if (nl == std::string::npos) {
            if (pos < data.size()) {
                node n = node::from_string(data.substr(pos));
                table[n.get_id()] = std::move(n);
            }
            break;
        }
        node n = node::from_string(data.substr(pos, nl - pos));
        table[n.get_id()] = std::move(n);
        pos = nl + 1;
    }
}

void database::addNode(const node& newNode) {
    std::unique_lock<std::shared_mutex> lock(db_mtx);
    table[newNode.get_id()] = newNode;
    is_dirty.store(true, std::memory_order_relaxed);
}

node database::getNodeById(const std::array<char, 32>& id) const {
    std::shared_lock<std::shared_mutex> lock(db_mtx);
    auto it = table.find(id);
    if (it != table.end()) {
        return it->second;
    }
    return node();
}

void database::deleteNode(const std::array<char, 32>& id) {
    std::unique_lock<std::shared_mutex> lock(db_mtx);
    if (table.erase(id)) {
        is_dirty.store(true, std::memory_order_relaxed);
    }
}

void database::updateNode(const std::array<char, 32>& id, const node& newNode) {
    std::unique_lock<std::shared_mutex> lock(db_mtx);
    table[id] = newNode;
    is_dirty.store(true, std::memory_order_relaxed);
}

bool database::flush() {
    if (!is_dirty.exchange(false, std::memory_order_acquire)) {
        return true; // Nothing to write
    }

    std::ostringstream oss;
    {
        std::shared_lock<std::shared_mutex> lock(db_mtx);
        for (const auto& [id, n] : table) {
            oss << n.to_string() << "\n";
        }
    }

    if (file.write(oss.str())) {
        return true;
    }

    // Failed to write, re-mark as dirty so it tries again later
    is_dirty.store(true, std::memory_order_release);
    return false;
}
