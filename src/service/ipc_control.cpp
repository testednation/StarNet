#include "starnet/ipc_control.hpp"
#include "starnet/log.hpp"

#include <cstring>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

namespace starnet {

IpcServer::~IpcServer() {
    stop();
}

bool IpcServer::start(const std::string& endpoint, CommandHandler handler) {
    if (running_.load()) return true;
    endpoint_ = endpoint;
    handler_ = std::move(handler);

#ifndef _WIN32
    unlink(endpoint_.c_str());
    listen_fd_ = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd_ < 0) return false;

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (endpoint_.size() >= sizeof(addr.sun_path)) {
        close(listen_fd_);
        listen_fd_ = -1;
        return false;
    }
    std::strncpy(addr.sun_path, endpoint_.c_str(), sizeof(addr.sun_path) - 1);
    if (bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listen_fd_, 8) != 0) {
        close(listen_fd_);
        listen_fd_ = -1;
        return false;
    }
#endif

    running_.store(true);
    worker_ = std::thread(&IpcServer::serve_loop, this);
    log_info("IPC", "Control endpoint listening on " + endpoint_);
    return true;
}

void IpcServer::stop() {
    if (!running_.exchange(false)) return;

#ifdef _WIN32
    // Poke the blocking ConnectNamedPipe so the thread exits cleanly
    HANDLE h = CreateFileA(endpoint_.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        CloseHandle(h);
    }
#else
    if (listen_fd_ >= 0) {
        shutdown(listen_fd_, SHUT_RDWR);
        close(listen_fd_);
        listen_fd_ = -1;
    }
    unlink(endpoint_.c_str());
#endif

    if (worker_.joinable()) {
        worker_.join();
    }
}

void IpcServer::serve_loop() {
#ifdef _WIN32
    while (running_.load()) {
        HANDLE pipe = CreateNamedPipeA(
            endpoint_.c_str(),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            65536,
            65536,
            1000,
            nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            Sleep(250);
            continue;
        }
        BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected && running_.load()) {
            char buf[4096];
            DWORD read_bytes = 0;
            if (ReadFile(pipe, buf, sizeof(buf) - 1, &read_bytes, nullptr) && read_bytes > 0) {
                buf[read_bytes] = '\0';
                std::string cmd(buf, read_bytes);
                while (!cmd.empty() && (cmd.back() == '\n' || cmd.back() == '\r')) cmd.pop_back();
                std::string resp = handler_ ? handler_(cmd) : "ERR no handler\n";
                DWORD written = 0;
                WriteFile(pipe, resp.data(), static_cast<DWORD>(resp.size()), &written, nullptr);
                FlushFileBuffers(pipe);
            }
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
#else
    while (running_.load()) {
        pollfd pfd{};
        pfd.fd = listen_fd_;
        pfd.events = POLLIN;
        if (poll(&pfd, 1, 200) <= 0) continue;

        int cfd = accept(listen_fd_, nullptr, nullptr);
        if (cfd < 0) continue;

        char buf[4096];
        ssize_t n = read(cfd, buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = '\0';
            std::string cmd(buf, static_cast<size_t>(n));
            while (!cmd.empty() && (cmd.back() == '\n' || cmd.back() == '\r')) cmd.pop_back();
            std::string resp = handler_ ? handler_(cmd) : "ERR no handler\n";
            ssize_t ignored = write(cfd, resp.data(), resp.size());
            (void)ignored;
        }
        close(cfd);
    }
#endif
}

std::optional<std::string> IpcClient::send_command(const std::string& endpoint,
                                                   const std::string& command) {
#ifdef _WIN32
    HANDLE pipe = CreateFileA(endpoint.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                              OPEN_EXISTING, 0, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        return std::nullopt;
    }
    std::string payload = command + "\n";
    DWORD written = 0;
    if (!WriteFile(pipe, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr)) {
        CloseHandle(pipe);
        return std::nullopt;
    }
    std::string resp;
    char buf[4096];
    DWORD read_bytes = 0;
    while (ReadFile(pipe, buf, sizeof(buf), &read_bytes, nullptr) && read_bytes > 0) {
        resp.append(buf, read_bytes);
    }
    CloseHandle(pipe);
    return resp;
#else
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return std::nullopt;

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (endpoint.size() >= sizeof(addr.sun_path)) {
        close(fd);
        return std::nullopt;
    }
    std::strncpy(addr.sun_path, endpoint.c_str(), sizeof(addr.sun_path) - 1);
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        close(fd);
        return std::nullopt;
    }
    std::string payload = command + "\n";
    if (write(fd, payload.data(), payload.size()) <= 0) {
        close(fd);
        return std::nullopt;
    }
    std::string resp;
    char buf[4096];
    ssize_t n = 0;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        resp.append(buf, static_cast<size_t>(n));
    }
    close(fd);
    return resp;
#endif
}

} // namespace starnet
