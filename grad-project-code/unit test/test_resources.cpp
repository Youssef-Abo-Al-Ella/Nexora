#include <iostream>
#include <string>
#include "resources.h"
#include "log.h"
#include <windows.h>
#include <fstream>
#include <iostream>

int main() {
#ifdef _WIN32
    char exePathBuf[MAX_PATH];
    GetModuleFileNameA(NULL, exePathBuf, MAX_PATH);
    std::string exePath = exePathBuf;
    std::string rebootFlag = exePath + ".reboot_test";
    // If a reboot flag exists, this is a post-reboot run: verify resource in exe
    std::ifstream flagIn(rebootFlag, std::ios::binary);
    if (flagIn) {
        std::string name;
        std::string expected;
        std::getline(flagIn, name);
        std::getline(flagIn, expected);
        flagIn.close();

        ExeResourceManager mgr_post;
        // Do not attempt decrypt here (we write plaintext for reboot test)
        std::string loaded = mgr_post.get_resource(name, false, exePath);
        // remove the flag now
        std::remove(rebootFlag.c_str());

        if (loaded != expected) {
            std::cerr << "Post-reboot resource mismatch: got '" << loaded << "' expected '" << expected << "'\n";
            return 1;
        }

        std::cout << "Reboot test: resource present after reboot\n";
        std::cout << "Resources test passed\n";
        return 0;
    }
#endif
#ifndef NDEBUG
    // ensure logfile is initialized
    LogFile::getInstance("resources_test.log").set_level(INFO);
#endif

    ExeResourceManager mgr;

    // Prepare AES wrapper
    AES_wrapper aes;
    if (!aes.generate_key()) {
        std::cerr << "Failed to generate AES key\n";
        return 1;
    }
    mgr.set_aes_wrapper(&aes);

    std::string name = "TEST_BLOB";
    std::string data = "Hello resource world";

    // Add encrypted resource to current exe (regular test)
    if (!mgr.add_resource(name, data, true)) {
        std::cerr << "add_resource failed\n";
        return 1;
    }

    std::string loaded = mgr.get_resource(name, true);
    if (loaded != data) {
        std::cerr << "resource roundtrip mismatch: got: '" << loaded << "' expected '" << data << "'\n";
        return 1;
    }

    // Update resource
    std::string newdata = "Updated data";
    if (!mgr.update_resource(name, newdata, true)) {
        std::cerr << "update_resource failed\n";
        return 1;
    }
    loaded = mgr.get_resource(name, true);
    if (loaded != newdata) {
        std::cerr << "resource update mismatch: got: '" << loaded << "' expected '" << newdata << "'\n";
        return 1;
    }

    // Remove resource
    //if (!mgr.remove_resource(name)) {
    //    std::cerr << "remove_resource failed\n";
    //    return 1;
    //}

    // --- Reboot test: add a plain-text resource and prompt to reboot ---
    std::string rebootName = "REBOOT_TEST_BLOB";
    std::string rebootData = "PersistAcrossReboot";
    // write plain (no encryption) so the value can be verified after a reboot
    if (!mgr.add_resource(rebootName, rebootData, false)) {
        std::cerr << "add_resource (reboot test) failed\n";
        return 1;
    }

#ifdef _WIN32
    // write flag file next to exe so post-reboot run can validate
    std::ofstream flagOut(rebootFlag, std::ios::binary | std::ios::trunc);
    if (flagOut) {
        flagOut << rebootName << "\n";
        flagOut << rebootData << "\n";
        flagOut.close();
    }

    std::cout << "Reboot test resource written. Would you like to reboot now to verify? (y/N): ";
    std::string resp;
    std::getline(std::cin, resp);
    if (!resp.empty() && (resp[0] == 'y' || resp[0] == 'Y')) {
        std::cout << "Please reboot the system and re-run this program.\n";
        // exit with a special code to indicate a reboot was requested
        system("shutdown /r /t 5"); // reboot after 5 seconds
        return 100;
    }
#endif

    std::cout << "Resources test passed\n";
    return 0;
}
