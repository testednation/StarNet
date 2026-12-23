#pragma once

#include <atomic>
#include <functional>
#include <optional>
#include <string>
#include <thread>

namespace starnet {

// Local IPC control server & client (Windows Named Pipe or POSIX Unix Domain Socket)
class IpcServer {
public:
    using CommandHandler = std::function<std::string(const std::string& command)>;

    IpcServer() = default;
    ~IpcServer();

    bool start(const std::string& endpoint, CommandHandler handler);
    void stop();
    bool is_running() const { return running_.load(); }

private:
    void serve_loop();

    std::string endpoint_;
    CommandHandler handler_;
    std::atomic<bool> running_{false};
    std::thread worker_;
#ifdef _WIN32
    void* stop_event_ = nullptr;
#else
    int listen_fd_ = -1;
#endif
};

class IpcClient {
public:
    static std::optional<std::string> send_command(const std::string& endpoint,
                                                   const std::string& command);
};

} // namespace starnet
