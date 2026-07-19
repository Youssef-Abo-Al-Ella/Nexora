#include <iostream>
#include <string>
#include <random>
//#include <Windows.h>
#include <log.h>
#include <random_gen.h>
#include <RuntimeAPILoader.h>
#include <FileAPIs.h>
#include <resources.h>
#include <ntapi.h>
#include <ob_strings.h>
#include <cstdlib>
#include <vector>
#include <deque>
#include <cstring>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <algorithm>
#include <atomic>
#include <limits>
#include <sstream>

unsigned long long random_gen::main_seed = 0;
std::mutex random_gen::main_mutex;
std::atomic<bool> random_gen::seed_initialized{false};
constexpr const char* random_gen::CHARSET;
constexpr size_t random_gen::CHARSET_SIZE;

namespace {
    constexpr size_t kMainSeedBytes = 32;
    std::atomic<std::uint64_t> g_legacy_instance_counter{0};

    std::uint64_t fnv1a_hash_64(std::string_view value) {
        std::uint64_t hash = 1469598103934665603ULL;
        for (unsigned char c : value) {
            hash ^= c;
            hash *= 1099511628211ULL;
        }
        return hash;
    }

    std::uint64_t mix64(std::uint64_t value) {
        value ^= value >> 30U;
        value *= 0xbf58476d1ce4e5b9ULL;
        value ^= value >> 27U;
        value *= 0x94d049bb133111ebULL;
        value ^= value >> 31U;
        return value;
    }

    std::uint64_t compose_seed(std::uint64_t base_seed, std::string_view stream_key, std::uint64_t counter) {
        std::uint64_t key_hash = fnv1a_hash_64(stream_key);
        return mix64(base_seed ^ key_hash ^ mix64(counter + 0x9e3779b97f4a7c15ULL));
    }

    std::string make_legacy_thread_key() {
        std::ostringstream oss;
        oss << "legacy-thread:" << GetCurrentThreadId();
        return oss.str();
    }
}

// Helper to seed thread-local RNG with entropy from RtlGenRandom
static std::mt19937_64& get_seeded_rng() {
    thread_local std::mt19937_64 rng;
    thread_local bool rng_seeded = false;
    
    if (!rng_seeded) {
        RuntimeAPILoader::init();
        auto pRtlGenRandom = RuntimeAPILoader::get_RtlGenRandom();
        unsigned long long entropy = 0;
        
        if (pRtlGenRandom) {
            BOOLEAN result = pRtlGenRandom(&entropy, sizeof(entropy));
            if (result) {
                rng.seed(entropy);
                rng_seeded = true;
                return rng;
            }
        }
        
        // Fallback if RtlGenRandom fails: seed from std::random_device once per thread
        std::random_device rd;
        entropy = (static_cast<unsigned long long>(rd()) << 32) | rd();
        rng.seed(entropy);
        rng_seeded = true;
    }
    
    return rng;
}

random_gen::random_gen()
{
    const auto instance_counter = g_legacy_instance_counter.fetch_add(1, std::memory_order_relaxed);
    const auto stream_key = make_legacy_thread_key();
    const auto base_seed = get_main_seed();
    seed = compose_seed(base_seed, stream_key, instance_counter);
    rng.seed(seed);
}

random_gen::random_gen(unsigned long long seed_value)
{
    seed = seed_value;
    rng.seed(seed);
}

bool random_gen::initialize_seed(unsigned long long seed_value)
{
    std::lock_guard<std::mutex> guard(main_mutex);
    if (seed_initialized) {
        return main_seed == seed_value;
    }
    main_seed = seed_value;
    seed_initialized = true;
    return true;
}

bool random_gen::initialize_seed_from_material(std::string_view seed_bytes)
{
    if (seed_bytes.size() < kMainSeedBytes) {
        return false;
    }

    return initialize_seed(fnv1a_hash_64(seed_bytes.substr(0, kMainSeedBytes)));
}

bool random_gen::initialize_seed_from_resource(ExeResourceManager* resource_manager, const std::string& target_exe)
{
    if (seed_initialized.load(std::memory_order_acquire)) {
        return true;
    }

    ExeResourceManager owned_manager;
    ExeResourceManager* manager = resource_manager ? resource_manager : &owned_manager;
    std::string seed_bytes;
    WORD resource_id = 0;
    if (!manager->get_or_create_main_seed_resource(seed_bytes, resource_id, target_exe)) {
        return false;
    }

    return initialize_seed_from_material(seed_bytes);
}

unsigned long long random_gen::get_main_seed()
{
    if (!seed_initialized.load(std::memory_order_acquire)) {
        initialize_seed_from_resource();
    }

    std::lock_guard<std::mutex> guard(main_mutex);
    return main_seed;
}

bool random_gen::has_seed()
{
    return seed_initialized.load(std::memory_order_acquire);
}

std::mt19937_64& random_gen::get_thread_local_rng()
{
    return get_seeded_rng();
}

int random_gen::Gen_int(int min, int max)
{
	if (max <= min)
		return min;

	std::uniform_int_distribution<int> dist(min, max - 1);
	return dist(rng);
}

int random_gen::Gen_int(int min, int max, std::string_view stream_key, std::uint64_t counter)
{
    if (max <= min) {
        return min;
    }

    std::mt19937_64 local_rng(compose_seed(get_main_seed(), stream_key, counter));
    std::uniform_int_distribution<int> dist(min, max - 1);
    return dist(local_rng);
}

bool random_gen::check_file_permissions(const _WIN32_FIND_DATAA& file_info, std::string full_path) const noexcept
{

	if (file_info.dwFileAttributes & FILE_ATTRIBUTE_READONLY ||
		file_info.dwFileAttributes & FILE_ATTRIBUTE_SYSTEM ||
		file_info.dwFileAttributes & FILE_ATTRIBUTE_DEVICE ||
		file_info.dwFileAttributes & FILE_ATTRIBUTE_TEMPORARY ||
		file_info.dwFileAttributes & FILE_ATTRIBUTE_OFFLINE ||
		file_info.dwFileAttributes & FILE_ATTRIBUTE_VIRTUAL ||
		file_info.dwFileAttributes & FILE_ATTRIBUTE_RECALL_ON_OPEN ||
		file_info.dwFileAttributes & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
	{
		return false;
	}

	if (file_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
		return true;

	full_path += file_info.cFileName;

	HANDLE h = FileAPIs::nt_open(full_path,
		GENERIC_WRITE | SYNCHRONIZE,
		FILE_SHARE_READ | FILE_SHARE_WRITE,
		1 /*FILE_OPEN*/,
		FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE);

	if (h == INVALID_HANDLE_VALUE)
		return false;

		RuntimeAPILoader::get_NtClose()(h);
	return true;
}

// Helper: wide -> narrow conversion
static std::string rg_to_narrow(const wchar_t* ws, size_t wlen) {
	if (!ws || wlen == 0) return {};
	int len = WideCharToMultiByte(CP_ACP, 0, ws, static_cast<int>(wlen), nullptr, 0, nullptr, nullptr);
	std::string s(len, '\0');
	WideCharToMultiByte(CP_ACP, 0, ws, static_cast<int>(wlen), s.data(), len, nullptr, nullptr);
	return s;
}

// Enumerate directory entries via NtQueryDirectoryFile.
// Populates 'dirs' with subdirectory names and 'files' with file entries
// (as _WIN32_FIND_DATAA-compatible structs for permission checking).
struct NtDirEntry {
	std::string name;
	ULONG       attributes;
};
static void nt_enum_dir(const std::string& dir_path,
						std::vector<NtDirEntry>& entries) {
	HANDLE hDir = FileAPIs::nt_open_dir(dir_path);
	if (hDir == INVALID_HANDLE_VALUE) return;

	alignas(8) char buf[65536];
	IO_STATUS_BLOCK iosb{};
	BOOLEAN restart = TRUE;
	for (;;) {
		NTSTATUS st = RuntimeAPILoader::get_NtQueryDirectoryFile()(
			hDir, nullptr, nullptr, nullptr, &iosb,
			buf, sizeof(buf),
			1 /*FileDirectoryInformation*/, FALSE, nullptr, restart);
		restart = FALSE;
		if (!NT_SUCCESS(st)) break;

		auto* info = reinterpret_cast<NT_FILE_DIRECTORY_INFO*>(buf);
		for (;;) {
			std::string name = rg_to_narrow(info->FileName,
				info->FileNameLength / sizeof(WCHAR));
			if (name != "." && name != "..") {
				entries.push_back({ std::move(name), info->FileAttributes });
			}
			if (info->NextEntryOffset == 0) break;
			info = reinterpret_cast<NT_FILE_DIRECTORY_INFO*>(
				reinterpret_cast<char*>(info) + info->NextEntryOffset);
		}
	}
	RuntimeAPILoader::get_NtClose()(hDir);
}

std::vector<std::string> random_gen::Gen_path(size_t search_size, size_t file_count)
{
	const size_t desired_files = search_size;
	if (file_count == 0)
		return {};

	// Discover drives by probing A:\ - Z:\ with NtOpenFile (no kernel32 call).
	// Use an explicit queue so traversal stays breadth-first.
	std::vector<std::string> folder_list;
	std::deque<std::string> pending_folders;
	for (char letter = 'A'; letter <= 'Z'; ++letter) {
		std::string drive = std::string(1, letter) + ":\\";
		HANDLE h = FileAPIs::nt_open_dir(drive);
		if (h != INVALID_HANDLE_VALUE) {
			RuntimeAPILoader::get_NtClose()(h);
			folder_list.push_back(drive);
			pending_folders.push_back(std::move(drive));
		}
	}

	if (folder_list.empty())
		return {};

	const size_t max_folders = (search_size == 0) ? 100000UL : std::max<size_t>(1024UL, desired_files * 8UL);

	// Discover directories level by level.
	while (!pending_folders.empty() && folder_list.size() < max_folders)
	{
		const std::string parent = std::move(pending_folders.front());
		pending_folders.pop_front();
		std::vector<NtDirEntry> entries;
		nt_enum_dir(parent, entries);

		std::vector<std::string> new_subfolders;
		for (auto& e : entries) {
			if (!(e.attributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
			if (e.name == "$Recycle.Bin") continue;
			std::string full = parent + e.name;
			if (!full.empty() && full.back() != '\\')
				full += '\\';
			new_subfolders.push_back(std::move(full));
		}

		if (!new_subfolders.empty()) {
			std::sort(new_subfolders.begin(), new_subfolders.end());
			for (auto& s : new_subfolders) {
				if (folder_list.size() >= max_folders) break;
				folder_list.push_back(s);
				pending_folders.push_back(std::move(s));
			}
		}
	}

	const unsigned int hw = std::thread::hardware_concurrency();
	const unsigned int num_workers = (hw > 0 ? hw : 1) < 8u ? (hw > 0 ? hw : 1) : 8u;

	std::vector<std::vector<std::string>> assignments(num_workers);
	for (size_t i = 0; i < folder_list.size(); ++i) {
		assignments[i % num_workers].push_back(folder_list[i]);
	}

	std::vector<std::vector<std::string>> local_files(num_workers);
	std::vector<std::thread> workers;
	workers.reserve(num_workers);

	for (unsigned int w = 0; w < num_workers; ++w) {
		workers.emplace_back([w, &assignments, &local_files, desired_files, this]() {
			auto& assigned = assignments[w];
			auto& out = local_files[w];
			for (const auto& folder : assigned) {

				if (out.size() >= desired_files)
					break;

				std::vector<NtDirEntry> entries;
				nt_enum_dir(folder, entries);

				for (auto& e : entries) {
					if (e.attributes & FILE_ATTRIBUTE_DIRECTORY)
						continue;

					// Build a minimal WIN32_FIND_DATAA for permission check
					_WIN32_FIND_DATAA fi{};
					fi.dwFileAttributes = e.attributes;
					strncpy_s(fi.cFileName, e.name.c_str(), MAX_PATH - 1);
					if (!this->check_file_permissions(fi, folder))
						continue;
					std::string full = folder + e.name;
					out.push_back(std::move(full));
					if (out.size() >= desired_files)
						break;
				}
			}
		});
	}

	for (auto& t : workers)
		if (t.joinable())
			t.join();

	std::vector<std::string> all_files;
	size_t total = 0;
	for (auto& v : local_files) total += v.size();
	if (total == 0) return {};

	all_files.reserve(total);
	for (auto& v : local_files) {
		for (auto& s : v)
			all_files.push_back(std::move(s));
	}

	std::sort(all_files.begin(), all_files.end());
	all_files.erase(std::unique(all_files.begin(), all_files.end()), all_files.end());

	const size_t available = all_files.size();
	const size_t pick_count = std::min(file_count, available);
	if (pick_count == 0)
		return {};

	for (size_t i = 0; i < pick_count; ++i) {
		const int chosen = Gen_int(static_cast<int>(i), static_cast<int>(available));
		std::swap(all_files[i], all_files[static_cast<size_t>(chosen)]);
	}

	std::vector<std::string> selected;
	selected.reserve(pick_count);
	for (size_t i = 0; i < pick_count; ++i)
		selected.push_back(std::move(all_files[i]));

	return selected;
}

std::string random_gen::Gen_string(int length)
{
	if (length <= 0)
		return "";

    thread_local std::uint64_t legacy_counter = 0;
    return Gen_string(length, make_legacy_thread_key(), legacy_counter++);
}

std::string random_gen::Gen_string(int length, std::string_view stream_key, std::uint64_t counter)
{
    if (length <= 0) {
        return "";
    }

    std::string result;
    result.reserve(length);

    std::mt19937_64 local_rng(compose_seed(get_main_seed(), stream_key, counter));
    std::uniform_int_distribution<size_t> dist(0, CHARSET_SIZE - 1);

    for (int i = 0; i < length; ++i) {
        result += CHARSET[dist(local_rng)];
    }
    return result;
}

std::string random_gen::Gen_true_random_string(const unsigned int& min, const unsigned int& max)
{
	if (min > max)
		return "";
	
	std::uniform_int_distribution<unsigned int> len_dist(min, max);
	unsigned int length = len_dist(get_seeded_rng());
	
	std::string out;
	out.reserve(length);
	std::uniform_int_distribution<size_t> idx_dist(0, CHARSET_SIZE - 1);
	
	for (unsigned int i = 0; i < length; ++i) {
		out += CHARSET[idx_dist(get_seeded_rng())];
	}
	
	return out;
}
