#pragma once

#include "starnet/config.hpp"
#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace starnet {

// Zero-config HTTP/1.1 + WebDAV peer file & folder sharing server.
// Works out-of-the-box with Windows Explorer (WebDAV / Map Network Drive),
// browsers, macOS Finder, Linux, and the StarNet CLI without SMB credential failures.
class FileShareEngine {
public:
    FileShareEngine() = default;
    ~FileShareEngine();

    bool start(uint16_t listen_port, const std::vector<ShareFolderConfig>& shares);
    void stop();
    bool is_running() const { return running_.load(); }
    uint16_t bound_port() const { return bound_port_.load(); }

    bool add_share(const ShareFolderConfig& share);
    bool remove_share(const std::string& name);
    std::vector<ShareFolderConfig> list_shares() const;
    std::vector<std::string> share_names() const;

    // Zero-config LAN shared clipboard (exposed at GET/PUT /__starnet/clipboard)
    std::string get_clipboard() const;
    void set_clipboard(const std::string& text);

private:
    void accept_loop();
    void handle_client(UniqueSocket client);

    std::optional<std::string> resolve_safe_path(const std::string& share_name,
                                                 const std::string& rel_path,
                                                 bool& out_read_only) const;

    mutable std::mutex mu_;
    std::unordered_map<std::string, ShareFolderConfig> shares_;
    std::string clipboard_text_;

    UniqueSocket listener_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    std::thread accept_thread_;
};

// Lightweight native C++ client for StarNet peer file sharing
class FileShareClient {
public:
    static std::optional<std::string> http_get(const std::string& host_ip, uint16_t port,
                                               const std::string& url_path, int& out_status);
    static bool http_put(const std::string& host_ip, uint16_t port,
                         const std::string& url_path, const std::string& body, int& out_status);
};

} // namespace starnet
