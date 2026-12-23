#pragma once

#include <string>
#include <string_view>

namespace starnet {

enum class LogLevel {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3
};

class Logger {
public:
    static Logger& instance();

    void set_level(LogLevel level);
    void set_log_file(const std::string& path);
    void enable_console(bool enabled);

    void log(LogLevel level, std::string_view component, std::string_view message);

private:
    Logger() = default;
    ~Logger();

    LogLevel level_ = LogLevel::Info;
    bool console_enabled_ = true;
    std::string log_path_;
    void* file_handle_ = nullptr; // FILE* stored opaque to keep header lean
};

void log_debug(std::string_view component, std::string_view msg);
void log_info(std::string_view component, std::string_view msg);
void log_warn(std::string_view component, std::string_view msg);
void log_error(std::string_view component, std::string_view msg);

} // namespace starnet
