#pragma once

#include <fstream>
#include <iostream>
#include <string>
#include <cstring>
#include <cctype>
#include <cstdio>
#include <chrono>
#include <iomanip>
#include <sstream>

#define OFF 0
#define LERROR 1
#define LDEBUG 2 //add L to prevent maxing with the language NDEBUG var
#define WARNING 3
#define INFO 4

class LogFile {
private:
    std::ofstream log_file;
    unsigned short log_level = LDEBUG;
    std::string get_time();

    // Singleton instance
    static LogFile* instance;

    // Private constructors
    LogFile(const std::string &file_name);
    LogFile();

    // Delete copy constructor and assignment
    LogFile(const LogFile&) = delete;
    LogFile& operator=(const LogFile&) = delete;

public:
    static LogFile& getInstance(const std::string& file_name = "log.txt");

    void set_level(const unsigned short& level);
    bool write(const std::string &message, const std::string caller, const unsigned short& level);
    bool is_open() const;
    operator bool();
};