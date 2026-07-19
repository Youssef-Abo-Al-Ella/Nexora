#include <log.h>
#include <chrono>
#include <iomanip>
#include <sstream>

// Initialize static instance pointer
LogFile* LogFile::instance = nullptr;

LogFile& LogFile::getInstance(const std::string& file_name) {
    if (!instance) {
        instance = new LogFile(file_name);
    }
    return *instance;
}

void LogFile::set_level(const unsigned short& level){
    log_level = level;
}

bool LogFile::write(const std::string &message, const std::string caller, const unsigned short& level){
    if (log_level < level)
        return true;
    if (caller.empty())
        return false;
    if (message.empty())
        return false;
    if (!log_file.is_open() || !log_file.good())
        return false;
    log_file << get_time() << " [" << caller << "] " << message << std::endl;
    return true;
}

bool LogFile::is_open() const{
    return log_file.is_open();
}

// Private constructor
LogFile::LogFile(const std::string &file_name): log_level(LDEBUG) {
    log_file.open(file_name, std::ios::app);
}

// Private constructor
LogFile::LogFile(): log_level(LDEBUG) {
    log_file.open("log.txt", std::ios::app);
}

LogFile::operator bool(){
    return log_file.is_open() && log_file.good();
}

std::string LogFile::get_time() {
    using std::chrono::system_clock;

    auto now = system_clock::now();
    std::time_t now_time = system_clock::to_time_t(now);
    std::tm tm{};
    localtime_s(&tm, &now_time);

    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}
