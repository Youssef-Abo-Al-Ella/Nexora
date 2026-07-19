#include <iostream>
#include <chrono>
#include <random_gen.h>

int main() {
    std::cout << "Testing random_gen performance optimization...\n\n";

    // Test Gen_true_random_string - called frequently in UDP sock
    {
        std::cout << "Testing Gen_true_random_string(6, 18) - 1000 iterations:\n";
        auto start = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < 1000; ++i) {
            auto s = random_gen::Gen_true_random_string(6U, 18U);
            if (s.empty()) {
                std::cerr << "ERROR: Generated empty string\n";
                return 1;
            }
        }
        auto duration = std::chrono::high_resolution_clock::now() - start;
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(duration);
        std::cout << "  Total time: " << ms.count() << " ms\n";
        std::cout << "  Per-call:   " << (ms.count() / 1000.0) << " ms\n\n";
    }

    // Test Gen_string
    {
        std::cout << "Testing Gen_string(15) - 1000 iterations:\n";
        auto start = std::chrono::high_resolution_clock::now();
        for (int i = 0; i < 1000; ++i) {
            auto s = random_gen::Gen_string(15);
            if (s.empty()) {
                std::cerr << "ERROR: Generated empty string\n";
                return 1;
            }
        }
        auto duration = std::chrono::high_resolution_clock::now() - start;
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(duration);
        std::cout << "  Total time: " << ms.count() << " ms\n";
        std::cout << "  Per-call:   " << (ms.count() / 1000.0) << " ms\n\n";
    }

    // Verify charset and character validity
    {
        std::cout << "Verifying generated string validity:\n";
        const char* valid_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        for (int test = 0; test < 100; ++test) {
            auto s = random_gen::Gen_true_random_string(5U, 20U);
            for (char c : s) {
                if (c < '0' || (c > '9' && c < 'A') || (c > 'Z' && c < 'a') || c > 'z') {
                    std::cerr << "ERROR: Invalid character in generated string: " << (int)c << "\n";
                    return 1;
                }
            }
        }
        std::cout << "  All generated strings valid!\n\n";
    }

    std::cout << "Performance test completed successfully.\n";
    return 0;
}
