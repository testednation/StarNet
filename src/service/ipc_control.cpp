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

#ifdef _WIN32
    stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!stop_event_) return false;
#else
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
    if (stop_event_) {
        SetEvent(static_cast<HANDLE>(stop_event_));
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

#ifdef _WIN32
    if (stop_event_) {
        CloseHandle(static_cast<HANDLE>(stop_event_));
        stop_event_ = nullptr;
    }
#endif
}

void IpcServer::serve_loop() {
#ifdef _WIN32
    HANDLE io_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!io_event) return;

    HANDLE pipe = INVALID_HANDLE_VALUE;
    while (running_.load()) {
        if (pipe == INVALID_HANDLE_VALUE) {
            pipe = CreateNamedPipeA(
                endpoint_.c_str(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                1000,
                nullptr);
            if (pipe == INVALID_HANDLE_VALUE) {
                WaitForSingleObject(static_cast<HANDLE>(stop_event_), 150);
                continue;
            }
        }

        ResetEvent(io_event);
        OVERLAPPED ov{};
        ov.hEvent = io_event;

        BOOL ok = ConnectNamedPipe(pipe, &ov);
        bool connected = false;
        if (ok) {
            connected = true;
        } else {
            DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED) {
                connected = true;
            } else if (err == ERROR_IO_PENDING) {
                HANDLE waits[2] = {static_cast<HANDLE>(stop_event_), io_event};
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (w == WAIT_OBJECT_0 + 1) {
                    DWORD dummy = 0;
                    connected = (GetOverlappedResult(pipe, &ov, &dummy, FALSE) != FALSE);
                } else {
                    CancelIo(pipe);
                }
            }
        }

        if (connected && running_.load()) {
            char buf[4096];
            DWORD read_bytes = 0;
            ResetEvent(io_event);
            OVERLAPPED rov{};
            rov.hEvent = io_event;
            BOOL rok = ReadFile(pipe, buf, sizeof(buf) - 1, &read_bytes, &rov);
            if (!rok && GetLastError() == ERROR_IO_PENDING) {
                HANDLE waits[2] = {static_cast<HANDLE>(stop_event_), io_event};
                if (WaitForMultipleObjects(2, waits, FALSE, 2000) == WAIT_OBJECT_0 + 1) {
                    rok = GetOverlappedResult(pipe, &rov, &read_bytes, FALSE);
                } else {
                    CancelIo(pipe);
                }
            }
            if (rok && read_bytes > 0) {
                buf[read_bytes] = '\0';
                std::string cmd(buf, read_bytes);
                while (!cmd.empty() && (cmd.back() == '\n' || cmd.back() == '\r')) cmd.pop_back();
                std::string resp = handler_ ? handler_(cmd) : "ERR no handler\n";

                ResetEvent(io_event);
                OVERLAPPED wov{};
                wov.hEvent = io_event;
                DWORD written = 0;
                if (!WriteFile(pipe, resp.data(), static_cast<DWORD>(resp.size()), &written, &wov) &&
                    GetLastError() == ERROR_IO_PENDING) {
                    WaitForSingleObject(io_event, 2000);
                    GetOverlappedResult(pipe, &wov, &written, FALSE);
                }
                FlushFileBuffers(pipe);
            }
        }
        DisconnectNamedPipe(pipe);
    }
    if (pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(pipe);
    }
    CloseHandle(io_event);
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
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 8; ++attempt) {
        pipe = CreateFileA(endpoint.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, 0, nullptr);
        if (pipe != INVALID_HANDLE_VALUE) break;
        DWORD err = GetLastError();
        if (err == ERROR_PIPE_BUSY) {
            WaitNamedPipeA(endpoint.c_str(), 250);
        } else {
            Sleep(25);
        }
    }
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
