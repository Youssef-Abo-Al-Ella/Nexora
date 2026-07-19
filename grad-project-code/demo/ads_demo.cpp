#include <ADS.h>
#include <resources.h>

#include <iostream>
#include <sstream>
#include <string>

namespace {
    void print_deprecation_notice() {
        std::cerr
            << "ADSDemo is deprecated.\n"
            << "Use SimulatorDLL through the Python dashboard bridge instead.\n"
            << "The new dashboard provides a modern web UI and programmatic control\n"
            << "through ctypes, eliminating the need for individual CLI tools.\n";
    }

    std::string join_args(int argc, char** argv, int start_index) {
        std::ostringstream oss;
        for (int i = start_index; i < argc; ++i) {
            if (i > start_index) {
                oss << ' ';
            }
            oss << argv[i];
        }
        return oss.str();
    }

    void print_usage() {
        std::cout
            << "Usage:\n"
            << "  ADSDemo <logical-name> info\n"
            << "  ADSDemo <logical-name> read\n"
            << "  ADSDemo <logical-name> write <payload>\n"
            << "  ADSDemo <logical-name> clear\n"
            << "  ADSDemo <logical-name> recover\n";
    }
}

int main(int argc, char** argv)
{
    print_deprecation_notice();
    
    if (argc < 3) {
        print_usage();
        return 1;
    }

    const std::string logical_name = argv[1];
    const std::string command = argv[2];

    ExeResourceManager resource_mgr;
    ADS ads;
    if (!ads.init(logical_name, &resource_mgr)) {
        std::cerr << "ADS initialization failed for logical name: " << logical_name << "\n";
        return 1;
    }

    if (command == "info") {
        std::cout << "Logical name: " << logical_name << "\n";
        std::cout << "Metadata resource: " << ads.get_metadata_resource_name() << "\n";
        std::cout << "AES key size: " << ads.get_AES_key().size() << "\n";
        std::cout << "ADS streams:\n";
        for (const auto& stream_name : ads.get_ads_streams()) {
            std::cout << "  - " << stream_name << "\n";
        }
        std::cout << "Host files:\n";
        for (const auto& path : ads.get_host_paths()) {
            std::cout << "  - " << path << "\n";
        }
        return 0;
    }

    if (command == "read") {
        std::cout << ads.read() << "\n";
        return 0;
    }

    if (command == "write") {
        if (argc < 4) {
            std::cerr << "Missing payload for write command.\n";
            return 1;
        }
        if (!ads.write(join_args(argc, argv, 3))) {
            std::cerr << "ADS write failed.\n";
            return 1;
        }
        std::cout << "Write completed.\n";
        return 0;
    }

    if (command == "clear") {
        if (!ads.clear_file()) {
            std::cerr << "ADS clear failed.\n";
            return 1;
        }
        std::cout << "Section cleared.\n";
        return 0;
    }

    if (command == "recover") {
        if (!ads.recover()) {
            std::cerr << "ADS recover failed.\n";
            return 1;
        }
        std::cout << "Recovery completed.\n";
        return 0;
    }

    print_usage();
    return 1;
}
