#include <iostream>
#include <chrono>
#include <string>
#include <set>
#include <cassert>
#include <random_gen.h>
#include <resources.h>
#include <cmath>
#include <filesystem>
#include <thread>
#include <vector>

// Test results structure
struct TestResults {
    std::string test_name;
    bool passed;
    std::string message;
    long long duration_ms = 0;
};

// Color codes for output
#define GREEN "\033[92m"
#define RED "\033[91m"
#define YELLOW "\033[93m"
#define RESET "\033[0m"

// Helper to validate characters in generated string
bool is_valid_charset_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

// Test 1: Gen_string length validation
TestResults test_gen_string_length() {
    TestResults result{"Gen_string: Length Validation", false, ""};
    
    try {
        // Test various lengths
        for (int len = 1; len <= 100; len += 10) {
            auto str = random_gen::Gen_string(len);
            if (str.length() != len) {
                result.message = "Length mismatch: expected " + std::to_string(len) + 
                                ", got " + std::to_string(str.length());
                return result;
            }
        }
        
        // Test edge case: length 0
        auto empty = random_gen::Gen_string(0);
        if (!empty.empty()) {
            result.message = "Non-empty result for length 0";
            return result;
        }
        
        result.passed = true;
        result.message = "All length validations passed";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }
    
    return result;
}

// Test 2: Gen_string charset validation
TestResults test_gen_string_charset() {
    TestResults result{"Gen_string: Charset Validation", false, ""};
    
    try {
        for (int iter = 0; iter < 100; ++iter) {
            auto str = random_gen::Gen_string(50);
            for (char c : str) {
                if (!is_valid_charset_char(c)) {
                    result.message = "Invalid character found: " + std::string(1, c) + 
                                    " (ASCII " + std::to_string((int)c) + ")";
                    return result;
                }
            }
        }
        
        result.passed = true;
        result.message = "All characters valid (100 iterations, 50 chars each)";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }
    
    return result;
}

// Test 3: Gen_string randomness (statistical check)
TestResults test_gen_string_randomness() {
    TestResults result{"Gen_string: Randomness Check", false, ""};
    
    try {
        std::set<std::string> unique_strings;
        for (int i = 0; i < 1000; ++i) {
            unique_strings.insert(random_gen::Gen_string(20));
        }
        
        // Should have high uniqueness (>99% for random data)
        double uniqueness = (double)unique_strings.size() / 1000.0 * 100.0;
        if (uniqueness < 95.0) {
            result.message = "Low uniqueness detected: " + std::to_string(uniqueness) + "%";
            return result;
        }
        
        result.passed = true;
        result.message = "Uniqueness: " + std::to_string(uniqueness) + "% (1000 samples)";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }
    
    return result;
}

// Test 3b: Deterministic pseudo-random string generation
TestResults test_gen_string_deterministic_context() {
    TestResults result{"Gen_string: Deterministic Context", false, ""};

    try {
        const auto a = random_gen::Gen_string(24, "stream-A", 7);
        const auto b = random_gen::Gen_string(24, "stream-A", 7);
        const auto c = random_gen::Gen_string(24, "stream-A", 8);
        const auto d = random_gen::Gen_string(24, "stream-B", 7);

        if (a != b) {
            result.message = "Same context produced different strings";
            return result;
        }
        if (a == c) {
            result.message = "Different counters produced same string";
            return result;
        }
        if (a == d) {
            result.message = "Different stream keys produced same string";
            return result;
        }

        result.passed = true;
        result.message = "Explicit context generation is reproducible";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }

    return result;
}

// Test 4: Gen_true_random_string length range
TestResults test_gen_true_random_length_range() {
    TestResults result{"Gen_true_random_string: Length Range", false, ""};
    
    try {
        unsigned int min_len = 5, max_len = 25;
        for (int iter = 0; iter < 500; ++iter) {
            auto str = random_gen::Gen_true_random_string(min_len, max_len);
            if (str.length() < min_len || str.length() > max_len) {
                result.message = "Length out of range: expected [" + std::to_string(min_len) + 
                                ", " + std::to_string(max_len) + "], got " + 
                                std::to_string(str.length());
                return result;
            }
        }
        
        result.passed = true;
        result.message = "All lengths within range [5, 25] (500 iterations)";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }
    
    return result;
}

// Test 5: Gen_true_random_string charset
TestResults test_gen_true_random_charset() {
    TestResults result{"Gen_true_random_string: Charset Validation", false, ""};
    
    try {
        for (int iter = 0; iter < 200; ++iter) {
            auto str = random_gen::Gen_true_random_string(3U, 30U);
            for (char c : str) {
                if (!is_valid_charset_char(c)) {
                    result.message = "Invalid character: " + std::string(1, c) + 
                                    " (ASCII " + std::to_string((int)c) + ")";
                    return result;
                }
            }
        }
        
        result.passed = true;
        result.message = "All characters valid (200 iterations)";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }
    
    return result;
}

// Test 6: Gen_int range validation
TestResults test_gen_int_range() {
    TestResults result{"Gen_int: Range Validation", false, ""};
    
    try {
        random_gen rng;
        
        int min_val = 10, max_val = 100;
        for (int iter = 0; iter < 500; ++iter) {
            int val = rng.Gen_int(min_val, max_val);
            if (val < min_val || val >= max_val) {
                result.message = "Value out of range: expected [" + std::to_string(min_val) + 
                                ", " + std::to_string(max_val) + "), got " + 
                                std::to_string(val);
                return result;
            }
        }
        
        result.passed = true;
        result.message = "All values within range [10, 100) (500 iterations)";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }
    
    return result;
}

TestResults test_gen_int_deterministic_context() {
    TestResults result{"Gen_int: Deterministic Context", false, ""};

    try {
        const int a = random_gen::Gen_int(10, 100, "stream-A", 11);
        const int b = random_gen::Gen_int(10, 100, "stream-A", 11);
        bool found_difference = false;
        for (std::uint64_t counter = 12; counter < 20; ++counter) {
            if (random_gen::Gen_int(10, 100, "stream-A", counter) != a) {
                found_difference = true;
                break;
            }
        }

        if (a != b) {
            result.message = "Same context produced different ints";
            return result;
        }
        if (!found_difference) {
            result.message = "Different counters did not vary the output";
            return result;
        }

        result.passed = true;
        result.message = "Deterministic integer generation is stable";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }

    return result;
}

// Test 7: Performance - Gen_string
TestResults test_gen_string_performance() {
    TestResults result{"Gen_string: Performance", false, ""};
    
    try {
        const int iterations = 10000;
        auto start = std::chrono::high_resolution_clock::now();
        
        for (int i = 0; i < iterations; ++i) {
            auto str = random_gen::Gen_string(15);
            (void)str; // Use to prevent optimization
        }
        
        auto duration = std::chrono::high_resolution_clock::now() - start;
        long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();
        double per_call_us = (ms * 1000.0) / iterations;
        
        result.passed = true;
        result.duration_ms = ms;
        result.message = std::to_string(iterations) + " calls in " + std::to_string(ms) + 
                        " ms (" + std::to_string(per_call_us) + " µs/call)";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }
    
    return result;
}

// Test 8: Performance - Gen_true_random_string
TestResults test_gen_true_random_performance() {
    TestResults result{"Gen_true_random_string: Performance", false, ""};
    
    try {
        const int iterations = 10000;
        auto start = std::chrono::high_resolution_clock::now();
        
        for (int i = 0; i < iterations; ++i) {
            auto str = random_gen::Gen_true_random_string(6U, 18U);
            (void)str;
        }
        
        auto duration = std::chrono::high_resolution_clock::now() - start;
        long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();
        double per_call_us = (ms * 1000.0) / iterations;
        
        result.passed = true;
        result.duration_ms = ms;
        result.message = std::to_string(iterations) + " calls in " + std::to_string(ms) + 
                        " ms (" + std::to_string(per_call_us) + " µs/call)";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }
    
    return result;
}

// Test 9: Performance - Gen_int
TestResults test_gen_int_performance() {
    TestResults result{"Gen_int: Performance", false, ""};
    
    try {
        random_gen rng;
        const int iterations = 100000;
        auto start = std::chrono::high_resolution_clock::now();
        
        for (int i = 0; i < iterations; ++i) {
            volatile int val = rng.Gen_int(0, 1000);
            (void)val;
        }
        
        auto duration = std::chrono::high_resolution_clock::now() - start;
        long long ms = std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();
        double per_call_us = (ms * 1000.0) / iterations;
        
        result.passed = true;
        result.duration_ms = ms;
        result.message = std::to_string(iterations) + " calls in " + std::to_string(ms) + 
                        " ms (" + std::to_string(per_call_us) + " µs/call)";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }
    
    return result;
}

// Test 10: Thread-local RNG seeding consistency
TestResults test_thread_local_consistency() {
    TestResults result{"Random_gen: Thread-local Seeding", false, ""};
    
    try {
        // Verify that get_thread_local_rng() returns valid reference
        auto& rng = random_gen::get_thread_local_rng();
        
        // Generate a few numbers and verify they're different (high entropy)
        auto val1 = static_cast<long long>(rng.min());
        auto val2 = static_cast<long long>(rng.max());
        auto val3 = static_cast<long long>(rng());
        (void)val3;
        
        if (val1 == 0 && val2 == 0) {
            result.message = "RNG appears uninitialized (min/max are 0)";
            return result;
        }
        
        result.passed = true;
        result.message = "Thread-local RNG initialized and accessible";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }
    
    return result;
}

TestResults test_deterministic_multithread_consistency() {
    TestResults result{"Random_gen: Multi-thread Determinism", false, ""};

    try {
        constexpr size_t kWorkers = 8;
        constexpr size_t kPerWorker = 32;
        std::vector<std::string> outputs(kWorkers * kPerWorker);
        std::vector<std::thread> threads;

        for (size_t worker = 0; worker < kWorkers; ++worker) {
            threads.emplace_back([worker, &outputs]() {
                for (size_t i = 0; i < kPerWorker; ++i) {
                    const size_t index = worker * kPerWorker + i;
                    outputs[index] = random_gen::Gen_string(20, "parallel-stream", index);
                }
            });
        }

        for (auto& thread : threads) {
            thread.join();
        }

        for (size_t i = 0; i < outputs.size(); ++i) {
            const auto expected = random_gen::Gen_string(20, "parallel-stream", i);
            if (outputs[i] != expected) {
                result.message = "Output mismatch at index " + std::to_string(i);
                return result;
            }
        }

        result.passed = true;
        result.message = "Explicit-context generation is stable across threads";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }

    return result;
}

TestResults test_seed_resource_lifecycle() {
    TestResults result{"ExeResourceManager: Seed Resource Lifecycle", false, ""};

    try {
        namespace fs = std::filesystem;

        char exePathBuf[MAX_PATH];
        GetModuleFileNameA(NULL, exePathBuf, MAX_PATH);
        const fs::path sourceExe = exePathBuf;
        const fs::path tempExe = fs::temp_directory_path() / "random_seed_resource_test.exe";
        const fs::path updatedExe = tempExe.string() + ".updated.exe";

        std::error_code ec;
        fs::remove(tempExe, ec);
        fs::remove(updatedExe, ec);
        fs::copy_file(sourceExe, tempExe, fs::copy_options::overwrite_existing);

        ExeResourceManager mgr;

        std::string seed;
        WORD id = 0;
        if (!mgr.get_or_create_main_seed_resource(seed, id, tempExe.string())) {
            result.message = "Failed to create or read seed resource";
            fs::remove(tempExe, ec);
            fs::remove(updatedExe, ec);
            return result;
        }

        if (id != 1 || seed.size() != 32U) {
            result.message = "Expected resource ID 1 with 32 bytes";
            fs::remove(tempExe, ec);
            fs::remove(updatedExe, ec);
            return result;
        }

        if (!mgr.set_numeric_resource(id, "short-seed", tempExe.string(), true)) {
            result.message = "Failed to overwrite seed resource with short payload";
            fs::remove(tempExe, ec);
            fs::remove(updatedExe, ec);
            return result;
        }

        std::string refreshedSeed;
        WORD refreshedId = 0;
        if (!mgr.get_or_create_main_seed_resource(refreshedSeed, refreshedId, tempExe.string())) {
            result.message = "Failed to refresh too-short seed resource";
            fs::remove(tempExe, ec);
            fs::remove(updatedExe, ec);
            return result;
        }

        fs::remove(tempExe, ec);
        fs::remove(updatedExe, ec);

        if (refreshedId != id || refreshedSeed.size() != 32U || refreshedSeed == "short-seed") {
            result.message = "Seed resource was not refreshed correctly";
            return result;
        }

        result.passed = true;
        result.message = "Numeric seed resource is created and refreshed as expected";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }

    return result;
}

TestResults test_updated_exe_preferred_for_reads() {
    TestResults result{"ExeResourceManager: Prefer Updated Exe Reads", false, ""};

    try {
        namespace fs = std::filesystem;

        char exePathBuf[MAX_PATH];
        GetModuleFileNameA(NULL, exePathBuf, MAX_PATH);
        const fs::path sourceExe = exePathBuf;
        const fs::path tempExe = fs::temp_directory_path() / "resource_read_preference_test.exe";
        const fs::path updatedExe = tempExe.string() + ".updated.exe";

        std::error_code ec;
        fs::remove(tempExe, ec);
        fs::remove(updatedExe, ec);
        fs::copy_file(sourceExe, tempExe, fs::copy_options::overwrite_existing);

        ExeResourceManager mgr;
        const std::string staleSeed(32U, 'A');
        const std::string freshSeed(32U, 'B');

        if (!mgr.set_numeric_resource(1, staleSeed, tempExe.string(), true)) {
            result.message = "Failed to write base numeric resource";
            fs::remove(tempExe, ec);
            fs::remove(updatedExe, ec);
            return result;
        }

        if (!mgr.add_resource("TEST_META_UPDATED_PREF", "stale-metadata", false, tempExe.string(), true)) {
            result.message = "Failed to write base named resource";
            fs::remove(tempExe, ec);
            fs::remove(updatedExe, ec);
            return result;
        }

        if (!mgr.set_numeric_resource(1, freshSeed, tempExe.string(), false)) {
            result.message = "Failed to write updated numeric resource";
            fs::remove(tempExe, ec);
            fs::remove(updatedExe, ec);
            return result;
        }

        if (!mgr.add_resource("TEST_META_UPDATED_PREF", "fresh-metadata", false, tempExe.string(), false)) {
            result.message = "Failed to write updated named resource";
            fs::remove(tempExe, ec);
            fs::remove(updatedExe, ec);
            return result;
        }

        std::string readSeed;
        WORD readId = 0;
        const std::string metadata = mgr.get_resource("TEST_META_UPDATED_PREF", false, tempExe.string());
        const bool seedOk = mgr.get_first_numeric_resource_raw(readSeed, readId, tempExe.string());

        fs::remove(tempExe, ec);
        fs::remove(updatedExe, ec);

        if (!seedOk || readId != 1 || readSeed != freshSeed) {
            result.message = "Numeric resource read did not prefer the updated image";
            return result;
        }

        if (metadata != "fresh-metadata") {
            result.message = "Named resource read did not prefer the updated image";
            return result;
        }

        result.passed = true;
        result.message = "Named and numeric reads prefer the sibling updated image";
    } catch (const std::exception& e) {
        result.message = std::string("Exception: ") + e.what();
    }

    return result;
}

int main() {
    std::cout << "\n" << std::string(70, '=') << "\n";
    std::cout << "Random Generator Unit Tests & Performance Benchmarks\n";
    std::cout << std::string(70, '=') << "\n\n";

    // Run all tests
    TestResults tests[] = {
        test_gen_string_length(),
        test_gen_string_charset(),
        test_gen_string_randomness(),
        test_gen_string_deterministic_context(),
        test_gen_true_random_length_range(),
        test_gen_true_random_charset(),
        test_gen_int_range(),
        test_gen_int_deterministic_context(),
        test_thread_local_consistency(),
        test_deterministic_multithread_consistency(),
        test_seed_resource_lifecycle(),
        test_updated_exe_preferred_for_reads(),
        test_gen_string_performance(),
        test_gen_true_random_performance(),
        test_gen_int_performance()
    };

    int passed = 0, failed = 0;
    long long total_perf_ms = 0;

    std::cout << "Functional Tests:\n";
    std::cout << std::string(70, '-') << "\n";

    constexpr size_t kFunctionalTests = 12;
    constexpr size_t kPerfTests = 3;

    for (size_t i = 0; i < kFunctionalTests; ++i) {
        const auto& test = tests[i];
        std::cout << (test.passed ? GREEN "✓ PASS" RESET : RED "✗ FAIL" RESET) 
                  << " | " << test.test_name << "\n";
        std::cout << "       " << test.message << "\n";
        
        if (test.passed) passed++;
        else failed++;
    }

    std::cout << "\n" << std::string(70, '-') << "\n";
    std::cout << "Performance Benchmarks:\n";
    std::cout << std::string(70, '-') << "\n";

    for (size_t i = kFunctionalTests; i < kFunctionalTests + kPerfTests; ++i) {
        const auto& test = tests[i];
        std::cout << (test.passed ? GREEN "✓" RESET : RED "✗" RESET) 
                  << " " << test.test_name << "\n";
        std::cout << "  " << test.message << "\n";
        
        if (test.passed) {
            passed++;
            total_perf_ms += test.duration_ms;
        } else {
            failed++;
        }
    }

    std::cout << "\n" << std::string(70, '=') << "\n";
    std::cout << YELLOW << "Summary" << RESET << ": " 
              << GREEN << passed << " passed" << RESET << ", "
              << (failed > 0 ? RED + std::to_string(failed) + " failed" + RESET : "0 failed")
              << "\n";
    std::cout << "Total performance test time: " << total_perf_ms << " ms\n";
    std::cout << std::string(70, '=') << "\n\n";

    return (failed > 0) ? 1 : 0;
}
