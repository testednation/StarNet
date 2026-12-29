#pragma once

#include "starnet/config.hpp"
#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace starnet {

// Pure-C++ zero-dependency SMB2 (dialect 0x0202 / 0x0210) server.
// Implements NetBIOS-over-TCP framing + SMB2 NEGOTIATE, SESSION_SETUP (guest),
// TREE_CONNECT, CREATE, READ, WRITE, QUERY_DIRECTORY, QUERY_INFO, CLOSE, ECHO,
// TREE_DISCONNECT, and LOGOFF — zero Samba/external libraries, XP through Win11 safe.
class Smb2Server {
public:
    Smb2Server() = default;
    ~Smb2Server();

    bool start(uint16_t listen_port, const std::vector<ShareFolderConfig>& shares);
    void stop();
    bool is_running() const { return running_.load(); }
    uint16_t bound_port() const { return bound_port_.load(); }

    void set_shares(const std::vector<ShareFolderConfig>& shares);
    void add_share(const ShareFolderConfig& share);

    // SMB 3.0 / 3.0.2 / 3.1.1 AES-128-CMAC packet signing & verification (RFC 4493)
    static bool sign_smb3_packet(std::vector<uint8_t>& pkt, const uint8_t signing_key[16]);
    static bool verify_smb3_packet(const uint8_t* pkt, size_t len, const uint8_t signing_key[16]);

private:
    void accept_loop();
    void handle_connection(UniqueSocket client);

    mutable std::mutex mu_;
    std::unordered_map<std::string, ShareFolderConfig> shares_;

    UniqueSocket listener_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    std::thread accept_thread_;
};

} // namespace starnet
