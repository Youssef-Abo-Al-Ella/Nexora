#include <gtest/gtest.h>

#include <ADS.h>
#include <resources.h>

#include <atomic>
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace {
    std::string make_logical_name(const char* prefix) {
        static std::atomic<unsigned long> counter{ 0 };
        std::ostringstream oss;
        oss << prefix << "_" << GetCurrentProcessId() << "_" << counter.fetch_add(1, std::memory_order_relaxed);
        return oss.str();
    }

    std::vector<std::string> make_host_files(size_t count) {
        std::vector<std::string> paths;
        const auto temp_dir = std::filesystem::temp_directory_path() / "gradproject_ads_hosts";
        std::filesystem::create_directories(temp_dir);

        for (size_t i = 0; i < count; ++i) {
            std::ostringstream filename;
            filename << "host_" << GetCurrentProcessId() << "_" << i << ".bin";
            const auto path = temp_dir / filename.str();
            std::ofstream out(path, std::ios::binary | std::ios::trunc);
            out << "seed-host-" << i;
            out.close();
            paths.push_back(path.string());
        }
        return paths;
    }

    std::vector<std::string> parse_values(const std::string& blob, const std::string& prefix) {
        std::vector<std::string> values;
        std::istringstream iss(blob);
        std::string line;
        while (std::getline(iss, line)) {
            if (line.rfind(prefix, 0) == 0) {
                values.push_back(line.substr(prefix.size()));
            }
        }
        return values;
    }

    std::string prime_metadata(ExeResourceManager& mgr, const std::string& logical_name, const std::vector<std::string>& hosts) {
        std::string metadata_name;
        std::string section_name;
        std::vector<std::string> streams;
        EXPECT_TRUE(ADS::derive_layout(logical_name, &mgr, metadata_name, section_name, streams));

        std::ostringstream out;
        out << "version=3\n";
        out << "logical=" << logical_name << "\n";
        out << "section=" << section_name << "\n";
        out << "copies=" << hosts.size() << "\n";
        for (const auto& host : hosts) {
            out << "host=" << host << "\n";
        }
        for (const auto& stream : streams) {
            out << "ads=" << stream << "\n";
        }

        EXPECT_TRUE(mgr.update_resource(metadata_name, out.str(), false, ""));
        return metadata_name;
    }
}

TEST(ADSTest, BuildsMetadataFromSeedAndPersistsIt)
{
    ExeResourceManager mgr;
    const std::string logical_name = make_logical_name("ads_seed_bootstrap");
    const auto hosts = make_host_files(6);
    ASSERT_EQ(hosts.size(), 6U);
    const std::string metadata_name = prime_metadata(mgr, logical_name, hosts);

    ADS first;
    ASSERT_TRUE(first.init(logical_name, &mgr));

    EXPECT_EQ(first.get_AES_key().size(), 32U);
    EXPECT_EQ(first.get_ads_streams().size(), 5U);
    EXPECT_EQ(first.get_host_paths(), hosts);
    EXPECT_EQ(first.get_metadata_resource_name(), metadata_name);

    const std::string metadata = mgr.get_resource(metadata_name, false);
    ASSERT_FALSE(metadata.empty());

    const auto metadata_hosts = parse_values(metadata, "host=");
    const auto metadata_streams = parse_values(metadata, "ads=");
    EXPECT_EQ(metadata_hosts, first.get_host_paths());
    EXPECT_EQ(metadata_streams, first.get_ads_streams());

    ADS second;
    ASSERT_TRUE(second.init(logical_name, &mgr));
    EXPECT_EQ(second.get_host_paths(), first.get_host_paths());
    EXPECT_EQ(second.get_ads_streams(), first.get_ads_streams());
}

TEST(ADSTest, KeepsLogicalSectionsIndependentWhileSharingSeedDerivedStreams)
{
    ExeResourceManager mgr;
    const auto hosts_a = make_host_files(6);
    const auto hosts_b = make_host_files(7);
    ASSERT_EQ(hosts_a.size(), 6U);
    ASSERT_GE(hosts_b.size(), 6U);

    const std::string logical_a = make_logical_name("ads_section_a");
    const std::string logical_b = make_logical_name("ads_section_b");
    prime_metadata(mgr, logical_a, hosts_a);
    prime_metadata(mgr, logical_b, std::vector<std::string>(hosts_b.begin(), hosts_b.begin() + 6));

    ADS first;
    ADS second;

    ASSERT_TRUE(first.init(logical_a, &mgr));
    ASSERT_TRUE(second.init(logical_b, &mgr));

    EXPECT_EQ(first.get_ads_streams(), second.get_ads_streams());
    EXPECT_EQ(first.get_AES_key(), second.get_AES_key());

    ASSERT_TRUE(first.clear_file());
    ASSERT_TRUE(second.clear_file());

    ASSERT_TRUE(first.write("alpha"));
    ASSERT_TRUE(second.write("beta"));

    EXPECT_EQ(first.read(), "alpha");
    EXPECT_EQ(second.read(), "beta");
}

TEST(ADSTest, RecoverReplacesBrokenHostsAndKeepsReplicasInSync)
{
    ExeResourceManager mgr;
    const std::string logical_name = make_logical_name("ads_recover");
    const auto hosts = make_host_files(6);
    ASSERT_EQ(hosts.size(), 6U);
    const std::string metadata_name = prime_metadata(mgr, logical_name, hosts);

    ADS writer;
    ASSERT_TRUE(writer.init(logical_name, &mgr));
    ASSERT_TRUE(writer.clear_file());
    ASSERT_TRUE(writer.write("repair_payload"));

    const std::vector<std::string> original_hosts = writer.get_host_paths();
    ASSERT_GE(original_hosts.size(), 5U);

    const std::string metadata_before = mgr.get_resource(metadata_name, false);
    ASSERT_FALSE(metadata_before.empty());

    std::istringstream iss(metadata_before);
    std::ostringstream rewritten;
    std::string line;
    bool replaced_host = false;
    while (std::getline(iss, line)) {
        if (!replaced_host && line.rfind("host=", 0) == 0) {
            rewritten << "host=Z:\\__ads_missing_host__\\missing.file\n";
            replaced_host = true;
        } else {
            rewritten << line << "\n";
        }
    }
    ASSERT_TRUE(replaced_host);
    ASSERT_TRUE(mgr.update_resource(metadata_name, rewritten.str(), false, ""));

    ADS repaired;
    ASSERT_TRUE(repaired.init(logical_name, &mgr));
    EXPECT_EQ(repaired.read(), "repair_payload");
    EXPECT_GE(repaired.get_host_paths().size(), 5U);
    EXPECT_LE(repaired.get_host_paths().size(), 7U);

    const std::string metadata_after = mgr.get_resource(metadata_name, false);
    const auto repaired_hosts = parse_values(metadata_after, "host=");
    EXPECT_EQ(repaired_hosts, repaired.get_host_paths());
    for (const auto& host : repaired_hosts) {
        EXPECT_NE(host, "Z:\\__ads_missing_host__\\missing.file");
    }
}

TEST(ADSTest, RecoverRewritesAllReplicaCopies)
{
    ExeResourceManager mgr;
    const std::string logical_name = make_logical_name("ads_replica_sync");
    const auto hosts_seed = make_host_files(6);
    ASSERT_EQ(hosts_seed.size(), 6U);
    prime_metadata(mgr, logical_name, hosts_seed);

    ADS ads;
    ASSERT_TRUE(ads.init(logical_name, &mgr));
    ASSERT_TRUE(ads.clear_file());
    ASSERT_TRUE(ads.write("replicated_payload"));

    const auto hosts = ads.get_host_paths();
    const auto streams = ads.get_ads_streams();
    ASSERT_FALSE(hosts.empty());
    ASSERT_EQ(streams.size(), 5U);

    const std::string damaged_full_path = hosts.front() + ":" + streams.front();
    HANDLE damaged = CreateFileA(damaged_full_path.c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    ASSERT_NE(damaged, INVALID_HANDLE_VALUE);
    const char damaged_bytes[] = "broken";
    DWORD written = 0;
    ASSERT_TRUE(WriteFile(damaged, damaged_bytes, static_cast<DWORD>(sizeof(damaged_bytes) - 1), &written, nullptr));
    CloseHandle(damaged);

    ASSERT_TRUE(ads.recover());
    EXPECT_EQ(ads.read(), "replicated_payload");
}
