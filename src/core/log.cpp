#include "starnet/log.hpp"

#include <chrono>
#include <cstdio>
#include <ctime>
#include <mutex>

namespace starnet {

namespace {
std::mutex g_log_mutex;

const char* level_str(LogLevel lvl) {
    switch (lvl) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info:  return "INFO ";
        case LogLevel::Warn:  return "WARN ";
        case LogLevel::Error: return "ERROR";
    }
    return "INFO ";
}
} // namespace

Logger& Logger::instance() {
    static Logger inst;
    return inst;
}

Logger::~Logger() {
    std::lock_guard<std::mutex> lk(g_log_mutex);
    if (file_handle_) {
        std::fclose(static_cast<FILE*>(file_handle_));
        file_handle_ = nullptr;
    }
}

void Logger::set_level(LogLevel level) {
    std::lock_guard<std::mutex> lk(g_log_mutex);
    level_ = level;
}

void Logger::set_log_file(const std::string& path) {
    std::lock_guard<std::mutex> lk(g_log_mutex);
    if (file_handle_) {
        std::fclose(static_cast<FILE*>(file_handle_));
        file_handle_ = nullptr;
    }
    log_path_ = path;
    if (!path.empty()) {
        file_handle_ = std::fopen(path.c_str(), "a");
    }
}

void Logger::enable_console(bool enabled) {
    std::lock_guard<std::mutex> lk(g_log_mutex);
    console_enabled_ = enabled;
}

void Logger::log(LogLevel level, std::string_view component, std::string_view message) {
    std::lock_guard<std::mutex> lk(g_log_mutex);
    if (static_cast<int>(level) < static_cast<int>(level_)) {
        return;
    }

    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_buf{};
#ifdef _WIN32
    localtime_s(&tm_buf, &tt);
#else
    localtime_r(&tt, &tm_buf);
#endif
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_buf);

    if (console_enabled_) {
        std::fprintf(stderr, "[%s] [%s] [%.*s] %.*s\n",
                     ts, level_str(level),
                     static_cast<int>(component.size()), component.data(),
                     static_cast<int>(message.size()), message.data());
        std::fflush(stderr);
    }

    if (file_handle_) {
        FILE* f = static_cast<FILE*>(file_handle_);
        std::fprintf(f, "[%s] [%s] [%.*s] %.*s\n",
                     ts, level_str(level),
                     static_cast<int>(component.size()), component.data(),
                     static_cast<int>(message.size()), message.data());
        std::fflush(f);
    }
}

void log_debug(std::string_view component, std::string_view msg) {
    Logger::instance().log(LogLevel::Debug, component, msg);
}
void log_info(std::string_view component, std::string_view msg) {
    Logger::instance().log(LogLevel::Info, component, msg);
}
void log_warn(std::string_view component, std::string_view msg) {
    Logger::instance().log(LogLevel::Warn, component, msg);
}
void log_error(std::string_view component, std::string_view msg) {
    Logger::instance().log(LogLevel::Error, component, msg);
}

} // namespace starnet
