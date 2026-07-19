#include <ADS.h>
#include <FileAPIs.h>
#include <RuntimeAPILoader.h>
#include <log.h>
#include <random_gen.h>
#include <resources.h>

#include <Windows.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <filesystem>
#include <fstream>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <set>
#include <sstream>
#include <string>
#include <vector>

static constexpr int ADS_AES_BLOCK_SIZE = 16;

namespace {
    constexpr size_t kSeedBytes = 32;
    constexpr size_t kAdsReplicaCount = 5;
    constexpr int kMinCopies = 5;
    constexpr int kMaxCopiesInclusive = 7;
    constexpr size_t kCandidateSearchSize = 4096;
    constexpr size_t kMetadataNameLength = 20;
    constexpr size_t kSectionNameLength = 18;
    constexpr size_t kAdsNameLength = 14;
    constexpr const char* kContainerMagic = "ADS2";

    struct SectionEntry {
        std::string name;
        std::string data;
    };

    uint64_t true_random_u64() {
        uint64_t value = 0;
        if (RAND_bytes(reinterpret_cast<unsigned char*>(&value), sizeof(value)) == 1) {
            return value;
        }
        return 0;
    }

    std::string digest_bytes(const std::string& prefix, const std::string& seed) {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (!ctx) {
            return {};
        }

        std::array<unsigned char, EVP_MAX_MD_SIZE> md{};
        unsigned int md_len = 0;
        const bool ok =
            EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1 &&
            EVP_DigestUpdate(ctx, prefix.data(), prefix.size()) == 1 &&
            EVP_DigestUpdate(ctx, seed.data(), seed.size()) == 1 &&
            EVP_DigestFinal_ex(ctx, md.data(), &md_len) == 1;
        EVP_MD_CTX_free(ctx);
        if (!ok) {
            return {};
        }

        return std::string(reinterpret_cast<const char*>(md.data()), md_len);
    }

    std::string derive_aes_key(const std::string& seed) {
        std::string digest = digest_bytes("ads-aes", seed);
        if (digest.size() < 32U) {
            return {};
        }
        return digest.substr(0, 32);
    }

    std::string sanitize_logical_name(const std::string& input) {
        std::string safe;
        safe.reserve(input.size());
        for (unsigned char c : input) {
            if (std::isalnum(c) != 0 || c == '_' || c == '-') {
                safe.push_back(static_cast<char>(c));
            }
        }
        return safe;
    }

    void log_ads_error(const std::string& message) {
        LogFile::getInstance().write(message, "ADS", LERROR);
    }

    std::string to_lower_ascii(std::string value) {
        std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        return value;
    }

    bool is_disallowed_host_path(const std::string& path) {
        if (path.empty()) {
            return true;
        }

        const std::string normalized = to_lower_ascii(path);
        static const std::array<const char*, 7> blocked_prefixes = {
            "c:\\windows\\",
            "c:\\program files\\",
            "c:\\program files (x86)\\",
            "c:\\programdata\\microsoft\\",
            "c:\\$recycle.bin\\",
            "c:\\system volume information\\",
            "\\\\?\\c:\\windows\\"
        };
        for (const char* prefix : blocked_prefixes) {
            if (normalized.rfind(prefix, 0) == 0) {
                return true;
            }
        }

        const std::filesystem::path fs_path(path);
        const std::string extension = to_lower_ascii(fs_path.extension().string());
        static const std::array<const char*, 8> blocked_extensions = {
            ".exe", ".dll", ".sys", ".cat", ".mof", ".pdf", ".msi", ".mui"
        };
        return std::find(blocked_extensions.begin(), blocked_extensions.end(), extension) != blocked_extensions.end();
    }

    void append_u16(std::string& out, uint16_t value) {
        out.push_back(static_cast<char>(value & 0xffU));
        out.push_back(static_cast<char>((value >> 8U) & 0xffU));
    }

    void append_u32(std::string& out, uint32_t value) {
        out.push_back(static_cast<char>(value & 0xffU));
        out.push_back(static_cast<char>((value >> 8U) & 0xffU));
        out.push_back(static_cast<char>((value >> 16U) & 0xffU));
        out.push_back(static_cast<char>((value >> 24U) & 0xffU));
    }

    bool read_u16(const std::string& in, size_t& pos, uint16_t& value) {
        if (pos + 2U > in.size()) {
            return false;
        }
        value = static_cast<uint16_t>(static_cast<unsigned char>(in[pos])) |
            (static_cast<uint16_t>(static_cast<unsigned char>(in[pos + 1U])) << 8U);
        pos += 2U;
        return true;
    }

    bool read_u32(const std::string& in, size_t& pos, uint32_t& value) {
        if (pos + 4U > in.size()) {
            return false;
        }
        value =
            static_cast<uint32_t>(static_cast<unsigned char>(in[pos])) |
            (static_cast<uint32_t>(static_cast<unsigned char>(in[pos + 1U])) << 8U) |
            (static_cast<uint32_t>(static_cast<unsigned char>(in[pos + 2U])) << 16U) |
            (static_cast<uint32_t>(static_cast<unsigned char>(in[pos + 3U])) << 24U);
        pos += 4U;
        return true;
    }

    std::string serialize_sections(const std::vector<SectionEntry>& sections) {
        std::string out(kContainerMagic, 4U);
        append_u32(out, static_cast<uint32_t>(sections.size()));
        for (const auto& section : sections) {
            if (section.name.size() > 0xffffU) {
                continue;
            }
            append_u16(out, static_cast<uint16_t>(section.name.size()));
            append_u32(out, static_cast<uint32_t>(section.data.size()));
            out.append(section.name);
            out.append(section.data);
        }
        return out;
    }

    bool deserialize_sections(const std::string& blob, std::vector<SectionEntry>& sections) {
        sections.clear();
        if (blob.empty()) {
            return true;
        }
        if (blob.size() < 8U || std::memcmp(blob.data(), kContainerMagic, 4U) != 0) {
            return false;
        }

        size_t pos = 4U;
        uint32_t count = 0;
        if (!read_u32(blob, pos, count)) {
            return false;
        }

        sections.reserve(count);
        for (uint32_t i = 0; i < count; ++i) {
            uint16_t name_len = 0;
            uint32_t data_len = 0;
            if (!read_u16(blob, pos, name_len) || !read_u32(blob, pos, data_len)) {
                return false;
            }
            if (pos + name_len + data_len > blob.size()) {
                return false;
            }

            SectionEntry entry;
            entry.name.assign(blob.data() + pos, name_len);
            pos += name_len;
            entry.data.assign(blob.data() + pos, data_len);
            pos += data_len;
            sections.push_back(std::move(entry));
        }

        return pos == blob.size();
    }

    std::string pkcs7_pad(const std::string& data) {
        const size_t pad_len = ADS_AES_BLOCK_SIZE - (data.size() % ADS_AES_BLOCK_SIZE);
        std::string out = data;
        out.append(pad_len, static_cast<char>(pad_len));
        return out;
    }

    std::string pkcs7_unpad(const std::string& data) {
        if (data.empty()) {
            return {};
        }
        const unsigned char pad = static_cast<unsigned char>(data.back());
        if (pad == 0 || pad > ADS_AES_BLOCK_SIZE || pad > data.size()) {
            return data;
        }
        for (size_t i = data.size() - pad; i < data.size(); ++i) {
            if (static_cast<unsigned char>(data[i]) != pad) {
                return data;
            }
        }
        return data.substr(0, data.size() - pad);
    }

    bool parse_encrypted_blob(const std::string& encrypted_blob,
                              const std::string& aes_key,
                              std::vector<SectionEntry>& sections) {
        sections.clear();
        if (encrypted_blob.empty() || aes_key.size() < 32U) {
            return false;
        }

        unsigned char iv[ADS_AES_BLOCK_SIZE] = {};
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) {
            return false;
        }

        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr,
            reinterpret_cast<const unsigned char*>(aes_key.data()), iv) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }

        EVP_CIPHER_CTX_set_padding(ctx, 0);
        std::vector<unsigned char> decrypted(encrypted_blob.size() + ADS_AES_BLOCK_SIZE);
        int out_len = 0;
        int final_len = 0;
        const bool ok =
            EVP_DecryptUpdate(ctx,
                decrypted.data(), &out_len,
                reinterpret_cast<const unsigned char*>(encrypted_blob.data()),
                static_cast<int>(encrypted_blob.size())) == 1 &&
            EVP_DecryptFinal_ex(ctx, decrypted.data() + out_len, &final_len) == 1;
        EVP_CIPHER_CTX_free(ctx);
        if (!ok) {
            return false;
        }

        out_len += final_len;
        const std::string plain_blob = pkcs7_unpad(std::string(reinterpret_cast<char*>(decrypted.data()), out_len));
        return !plain_blob.empty() && deserialize_sections(plain_blob, sections);
    }
}

ADS::ADS()
    : file_handles(1U, INVALID_HANDLE_VALUE) {}

ADS::~ADS()
{
    close_file();
    reset_shared_handles();
    if (owns_resource_mgr && resource_mgr) {
        delete resource_mgr;
        resource_mgr = nullptr;
        owns_resource_mgr = false;
    }
}

bool ADS::ensure_resource_manager()
{
    if (resource_mgr) {
        return true;
    }

    resource_mgr = new ExeResourceManager();
    owns_resource_mgr = true;
    return true;
}

bool ADS::bootstrap_seed()
{
    if (!ensure_resource_manager()) {
        return false;
    }

    std::string seed;
    WORD seed_id = 0;
    if (!resource_mgr->get_or_create_main_seed_resource(seed, seed_id) || seed.size() < kSeedBytes) {
        return false;
    }

    if (!random_gen::initialize_seed_from_material(std::string_view(seed.data(), kSeedBytes)) &&
        !random_gen::has_seed()) {
        return false;
    }

    seed_material.assign(seed.data(), kSeedBytes);
    AES_key = derive_aes_key(seed_material);
    return !AES_key.empty();
}

bool ADS::validate_host_path(const std::string& path) const noexcept
{
    if (path.empty() || is_disallowed_host_path(path)) {
        return false;
    }

    HANDLE h = FileAPIs::nt_open(path,
        FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        1 /*FILE_OPEN*/,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }

    RuntimeAPILoader::get_NtClose()(h);
    return true;
}

std::string ADS::make_stream_name(const std::string& name) const
{
    const std::string safe_name = sanitize_logical_name(name);
    if (safe_name.empty()) {
        return "ads_data";
    }
    return "ads_" + safe_name;
}

std::string ADS::derive_metadata_resource_name() const
{
    const std::string token = random_gen::Gen_string(static_cast<int>(kMetadataNameLength), "ads-meta:" + logical_name, 0);
    return "ADS_META_" + token;
}

std::string ADS::derive_section_name() const
{
    return "sec_" + random_gen::Gen_string(static_cast<int>(kSectionNameLength), "ads-section:" + logical_name, 0);
}

bool ADS::derive_ads_names()
{
    ADS_paths.clear();
    ADS_paths.reserve(kAdsReplicaCount);
    for (size_t i = 0; i < kAdsReplicaCount; ++i) {
        ADS_paths.push_back(
            make_stream_name(random_gen::Gen_string(static_cast<int>(kAdsNameLength), "ads-streams", static_cast<std::uint64_t>(i))));
    }
    if (!ADS_paths.empty()) {
        ads_stream = ADS_paths.front();
    }
    return ADS_paths.size() == kAdsReplicaCount;
}

std::string ADS::stream_for_index(size_t index) const
{
    if (ADS_paths.empty()) {
        return {};
    }
    return ADS_paths[index % ADS_paths.size()];
}

bool ADS::open_file()
{
    std::lock_guard<std::mutex> lock(files_mutex);

    if (host_paths.empty() || ADS_paths.empty()) {
        return false;
    }

    file_handles.resize(host_paths.size(), INVALID_HANDLE_VALUE);
    for (size_t i = 0; i < host_paths.size(); ++i) {
        if (host_paths[i].empty()) {
            continue;
        }

        const std::string stream_name = stream_for_index(i);
        const std::string full_path = host_paths[i] + ":" + stream_name;
        HANDLE& shared_handle = file_handles[i];
        if (shared_handle == INVALID_HANDLE_VALUE) {
            shared_handle = FileAPIs::nt_open(full_path,
                GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                3 /*FILE_OPEN_IF*/,
                FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
        }

        if (shared_handle != INVALID_HANDLE_VALUE) {
            file_path = host_paths[i];
            ads_stream = stream_name;
            file_handle = shared_handle;
            return true;
        }
    }

    return false;
}

void ADS::close_file()
{
    file_handle = INVALID_HANDLE_VALUE;
    file_path.clear();
    ads_stream = ADS_paths.empty() ? std::string() : ADS_paths.front();
}

void ADS::reset_shared_handles()
{
    std::lock_guard<std::mutex> lock(files_mutex);
    for (HANDLE& handle : file_handles) {
        if (handle != INVALID_HANDLE_VALUE) {
            RuntimeAPILoader::get_NtClose()(handle);
            handle = INVALID_HANDLE_VALUE;
        }
    }
    file_handles.assign(std::max<size_t>(1U, host_paths.size()), INVALID_HANDLE_VALUE);
}

bool ADS::write_to_path(const std::string& path, const std::string& stream_name, const std::string& data)
{
    if (path.empty() || stream_name.empty()) {
        return false;
    }

    const std::string full_path = path + ":" + stream_name;
    HANDLE handle = FileAPIs::nt_open(full_path,
        GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        5 /*FILE_OVERWRITE_IF*/,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }

    const bool ok = data.empty() || FileAPIs::nt_write(handle, data.data(), static_cast<ULONG>(data.size()));
    IO_STATUS_BLOCK iosb{};
    RuntimeAPILoader::get_NtFlushBuffersFile()(handle, &iosb);
    RuntimeAPILoader::get_NtClose()(handle);
    return ok;
}

bool ADS::read_blob_from_slot(size_t index, std::string& encrypted_blob)
{
    encrypted_blob.clear();
    if (index >= host_paths.size()) {
        return false;
    }

    const std::string stream_name = stream_for_index(index);
    if (host_paths[index].empty() || stream_name.empty()) {
        return false;
    }

    const std::string full_path = host_paths[index] + ":" + stream_name;
    HANDLE handle = FileAPIs::nt_open(full_path,
        GENERIC_READ | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        1 /*FILE_OPEN*/,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }

    encrypted_blob = FileAPIs::nt_read_all(handle);
    RuntimeAPILoader::get_NtClose()(handle);
    return !encrypted_blob.empty();
}

bool ADS::load_canonical_blob(std::string& encrypted_blob)
{
    encrypted_blob.clear();
    std::vector<SectionEntry> sections;
    for (size_t i = 0; i < host_paths.size(); ++i) {
        if (read_blob_from_slot(i, encrypted_blob) && parse_encrypted_blob(encrypted_blob, AES_key, sections)) {
            return true;
        }
    }

    const std::string empty_blob = encrypt(serialize_sections({}));
    if (empty_blob.empty()) {
        return false;
    }
    encrypted_blob = empty_blob;
    return true;
}

bool ADS::save_metadata()
{
    if (!ensure_resource_manager()) {
        return false;
    }

    std::ostringstream out;
    out << "version=3\n";
    out << "logical=" << logical_name << "\n";
    out << "section=" << section_name << "\n";
    out << "copies=" << desired_copy_count << "\n";
    for (const auto& path : host_paths) {
        out << "host=" << path << "\n";
    }
    for (const auto& stream_name : ADS_paths) {
        out << "ads=" << stream_name << "\n";
    }

    return resource_mgr->update_resource(metadata_resource_name, out.str(), false, "");
}

bool ADS::load_metadata()
{
    if (!ensure_resource_manager()) {
        return false;
    }

    const std::string raw = resource_mgr->get_resource(metadata_resource_name, false);
    if (raw.empty()) {
        return false;
    }

    std::istringstream iss(raw);
    std::string line;
    std::vector<std::string> parsed_hosts;
    std::vector<std::string> parsed_streams;
    std::string parsed_section;
    size_t copies = 0;

    while (std::getline(iss, line)) {
        if (line.rfind("section=", 0) == 0) {
            parsed_section = line.substr(8);
        } else if (line.rfind("copies=", 0) == 0) {
            copies = static_cast<size_t>(std::stoul(line.substr(7)));
        } else if (line.rfind("host=", 0) == 0) {
            parsed_hosts.push_back(line.substr(5));
        } else if (line.rfind("ads=", 0) == 0) {
            parsed_streams.push_back(line.substr(4));
        }
    }

    if (parsed_section.empty()) {
        parsed_section = derive_section_name();
    }
    if (parsed_streams.empty()) {
        derive_ads_names();
    } else {
        ADS_paths = std::move(parsed_streams);
    }

    section_name = parsed_section;
    desired_copy_count = std::clamp<size_t>(copies == 0 ? parsed_hosts.size() : copies, kMinCopies, kMaxCopiesInclusive);
    if (desired_copy_count == 0) {
        desired_copy_count = kMinCopies;
    }
    host_paths = std::move(parsed_hosts);
    if (!ADS_paths.empty()) {
        ads_stream = ADS_paths.front();
    }
    return true;
}

bool ADS::generate_metadata()
{
    if (!ensure_resource_manager()) {
        return false;
    }

    if (section_name.empty()) {
        section_name = derive_section_name();
    }
    if (!derive_ads_names()) {
        return false;
    }

    desired_copy_count = static_cast<size_t>(kMinCopies + (true_random_u64() % (kMaxCopiesInclusive - kMinCopies + 1)));
    host_paths.clear();

    const std::string empty_blob = encrypt(serialize_sections({}));
    if (empty_blob.empty()) {
        return false;
    }

    if (!fill_missing_paths(empty_blob)) {
        return false;
    }

    return save_metadata();
}

bool ADS::fill_missing_paths(const std::string& encrypted_blob)
{
    if (host_paths.size() >= desired_copy_count) {
        return true;
    }

    if (resource_mgr) {
        const std::string workspace = std::filesystem::current_path().string();
        if (!workspace.empty()) {
            const std::filesystem::path ads_root = std::filesystem::path(workspace) / "ads-hosts";
            std::error_code ec;
            std::filesystem::create_directories(ads_root, ec);

            std::set<std::string> existing(host_paths.begin(), host_paths.end());
            for (size_t i = host_paths.size(); i < desired_copy_count; ++i) {
                const std::filesystem::path candidate = ads_root / ("ads_host_" + std::to_string(i) + ".bin");
                const std::string candidate_path = candidate.string();
                if (existing.count(candidate_path) != 0U) {
                    continue;
                }

                std::ofstream touch(candidate_path, std::ios::binary | std::ios::app);
                touch.close();
                if (!validate_host_path(candidate_path)) {
                    continue;
                }

                const std::string stream_name = stream_for_index(host_paths.size());
                if (write_to_path(candidate_path, stream_name, encrypted_blob)) {
                    existing.insert(candidate_path);
                    host_paths.push_back(candidate_path);
                }
            }

            if (host_paths.size() >= kMinCopies) {
                return true;
            }
        }
    }

    random_gen seeded_rng(random_gen::get_main_seed() ^ static_cast<unsigned long long>(logical_name.size()));
    auto candidates = seeded_rng.Gen_path(kCandidateSearchSize, desired_copy_count * 32U);
    std::set<std::string> existing(host_paths.begin(), host_paths.end());

    for (const auto& candidate : candidates) {
        if (host_paths.size() >= desired_copy_count) {
            break;
        }
        if (existing.count(candidate) != 0U || !validate_host_path(candidate)) {
            continue;
        }

        const std::string stream_name = stream_for_index(host_paths.size());
        if (write_to_path(candidate, stream_name, encrypted_blob)) {
            existing.insert(candidate);
            host_paths.push_back(candidate);
        }
    }

    return host_paths.size() >= kMinCopies;
}

bool ADS::sync_replicas(const std::string& encrypted_blob)
{
    std::vector<std::string> healthy_paths;
    healthy_paths.reserve(host_paths.size());
    for (size_t i = 0; i < host_paths.size(); ++i) {
        const std::string stream_name = stream_for_index(i);
        if (validate_host_path(host_paths[i]) && write_to_path(host_paths[i], stream_name, encrypted_blob)) {
            healthy_paths.push_back(host_paths[i]);
        }
    }
    host_paths = std::move(healthy_paths);

    if (!fill_missing_paths(encrypted_blob)) {
        return false;
    }

    reset_shared_handles();
    if (!save_metadata()) {
        return false;
    }
    return open_file();
}

bool ADS::repair_host_paths()
{
    std::string canonical_blob;
    if (!load_canonical_blob(canonical_blob)) {
        return false;
    }

    std::vector<std::string> valid_paths;
    valid_paths.reserve(host_paths.size());
    for (const auto& path : host_paths) {
        if (validate_host_path(path)) {
            valid_paths.push_back(path);
        }
    }
    host_paths = std::move(valid_paths);

    if (host_paths.empty() && !fill_missing_paths(canonical_blob)) {
        return false;
    }

    return sync_replicas(canonical_blob);
}

bool ADS::ensure_primary_open()
{
    if (file_handle != INVALID_HANDLE_VALUE) {
        return true;
    }
    if (open_file()) {
        return true;
    }
    return repair_host_paths() && open_file();
}

bool ADS::init(const std::string& name, ExeResourceManager* resource_manager, const std::string& stream_name)
{
    if (name.empty()) {
        return false;
    }

    if (resource_manager) {
        if (owns_resource_mgr && resource_mgr && resource_mgr != resource_manager) {
            delete resource_mgr;
        }
        resource_mgr = resource_manager;
        owns_resource_mgr = false;
    }

    if (!bootstrap_seed()) {
        return false;
    }

    logical_name = name;
    metadata_resource_name = derive_metadata_resource_name();
    section_name = derive_section_name();

    if (!load_metadata() && !generate_metadata()) {
        return false;
    }

    if (!stream_name.empty()) {
        if (ADS_paths.empty()) {
            derive_ads_names();
        }
        ADS_paths[0] = make_stream_name(stream_name);
        ads_stream = ADS_paths[0];
        if (!save_metadata()) {
            return false;
        }
    }

    close_file();
    reset_shared_handles();

    if (!repair_host_paths()) {
        return false;
    }

    initialized = true;
    return true;
}

bool ADS::derive_layout(const std::string& logical_name,
                        ExeResourceManager* resource_manager,
                        std::string& metadata_resource_name_out,
                        std::string& section_name_out,
                        std::vector<std::string>& ads_streams_out)
{
    ADS preview;
    if (resource_manager) {
        if (preview.owns_resource_mgr && preview.resource_mgr && preview.resource_mgr != resource_manager) {
            delete preview.resource_mgr;
        }
        preview.resource_mgr = resource_manager;
        preview.owns_resource_mgr = false;
    }

    preview.logical_name = logical_name;
    if (!preview.bootstrap_seed()) {
        return false;
    }
    if (!preview.derive_ads_names()) {
        return false;
    }

    metadata_resource_name_out = preview.derive_metadata_resource_name();
    section_name_out = preview.derive_section_name();
    ads_streams_out = preview.ADS_paths;
    return true;
}

bool ADS::recover()
{
    return repair_host_paths();
}

std::string ADS::encrypt(const std::string& data)
{
    if (!is_AES_key_set() || AES_key.size() < 32U) {
        return {};
    }

    unsigned char iv[ADS_AES_BLOCK_SIZE] = {};
    const std::string padded = pkcs7_pad(data);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return {};
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr,
        reinterpret_cast<const unsigned char*>(AES_key.data()), iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }

    EVP_CIPHER_CTX_set_padding(ctx, 0);
    std::vector<unsigned char> encrypted(padded.size() + ADS_AES_BLOCK_SIZE);
    int out_len = 0;
    int final_len = 0;
    if (EVP_EncryptUpdate(ctx,
        encrypted.data(), &out_len,
        reinterpret_cast<const unsigned char*>(padded.data()),
        static_cast<int>(padded.size())) != 1 ||
        EVP_EncryptFinal_ex(ctx, encrypted.data() + out_len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }

    EVP_CIPHER_CTX_free(ctx);
    out_len += final_len;
    return std::string(reinterpret_cast<char*>(encrypted.data()), out_len);
}

std::string ADS::decrypt(const std::string& data)
{
    if (!is_AES_key_set() || AES_key.size() < 32U || data.empty()) {
        return {};
    }

    unsigned char iv[ADS_AES_BLOCK_SIZE] = {};
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return {};
    }

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr,
        reinterpret_cast<const unsigned char*>(AES_key.data()), iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }

    EVP_CIPHER_CTX_set_padding(ctx, 0);
    std::vector<unsigned char> decrypted(data.size() + ADS_AES_BLOCK_SIZE);
    int out_len = 0;
    int final_len = 0;
    if (EVP_DecryptUpdate(ctx,
        decrypted.data(), &out_len,
        reinterpret_cast<const unsigned char*>(data.data()),
        static_cast<int>(data.size())) != 1 ||
        EVP_DecryptFinal_ex(ctx, decrypted.data() + out_len, &final_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return {};
    }

    EVP_CIPHER_CTX_free(ctx);
    out_len += final_len;
    return pkcs7_unpad(std::string(reinterpret_cast<char*>(decrypted.data()), out_len));
}

std::string ADS::read(int /*line_index*/)
{
    if (!ensure_primary_open() && !repair_host_paths()) {
        return {};
    }

    std::string encrypted_blob;
    if (!load_canonical_blob(encrypted_blob) || encrypted_blob.empty()) {
        return {};
    }

    const std::string plain_blob = decrypt(encrypted_blob);
    if (plain_blob.empty()) {
        return {};
    }

    std::vector<SectionEntry> sections;
    if (!deserialize_sections(plain_blob, sections)) {
        return {};
    }

    for (const auto& section : sections) {
        if (section.name == section_name) {
            return section.data;
        }
    }

    return {};
}

bool ADS::write(const std::string& data)
{
    if (!ensure_primary_open() && !repair_host_paths()) {
        return false;
    }

    std::string encrypted_blob;
    if (!load_canonical_blob(encrypted_blob)) {
        return false;
    }

    std::vector<SectionEntry> sections;
    if (!encrypted_blob.empty()) {
        const std::string plain_blob = decrypt(encrypted_blob);
        if (plain_blob.empty() || !deserialize_sections(plain_blob, sections)) {
            return false;
        }
    }

    bool found = false;
    for (auto& section : sections) {
        if (section.name == section_name) {
            section.data += data;
            found = true;
            break;
        }
    }
    if (!found) {
        sections.push_back({ section_name, data });
    }

    const std::string out = encrypt(serialize_sections(sections));
    if (out.empty()) {
        return false;
    }

    return sync_replicas(out);
}

bool ADS::clear_file()
{
    if (!ensure_primary_open() && !repair_host_paths()) {
        return false;
    }

    std::string encrypted_blob;
    if (!load_canonical_blob(encrypted_blob)) {
        return false;
    }

    std::vector<SectionEntry> sections;
    if (!encrypted_blob.empty()) {
        const std::string plain_blob = decrypt(encrypted_blob);
        if (!plain_blob.empty()) {
            if (!deserialize_sections(plain_blob, sections)) {
                return false;
            }
        }
    }

    bool found = false;
    for (auto& section : sections) {
        if (section.name == section_name) {
            section.data.clear();
            found = true;
            break;
        }
    }
    if (!found) {
        sections.push_back({ section_name, {} });
    }

    const std::string out = encrypt(serialize_sections(sections));
    if (out.empty()) {
        return false;
    }

    return sync_replicas(out);
}
