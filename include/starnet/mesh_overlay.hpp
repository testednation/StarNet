#pragma once

#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace starnet {

using Key32 = std::array<uint8_t, 32>;
using Nonce12 = std::array<uint8_t, 12>;
using Nonce24 = std::array<uint8_t, 24>;
using Tag16 = std::array<uint8_t, 16>;

struct StunResult {
    bool ok = false;
    uint32_t public_ip = 0; // Host byte order
    uint16_t public_port = 0;
    std::string server;
    std::string error;
};

struct MeshPeer {
    std::string name;
    std::string endpoint_ip;
    uint16_t endpoint_port = 47895;
    Key32 public_key{};
    Key32 shared_secret{};
    uint32_t virtual_ip = 0;
    uint64_t rx_packets = 0;
    uint64_t tx_packets = 0;
    std::chrono::steady_clock::time_point last_seen{};
};

// Pure-C++20 Zero-Dependency Encrypted Mesh Overlay:
// - RFC 7748 X25519 Elliptic Curve Diffie-Hellman (Curve25519)
// - RFC 8439 ChaCha20-Poly1305 & XChaCha20-Poly1305 AEAD authenticated encryption
// - RFC 5389 STUN & UPnP-IGD NAT traversal for internet-wide mesh connectivity
// - UDP NAT-friendly encrypted mesh tunnel (default UDP 47895)
class MeshOverlay {
public:
    using FrameCallback = std::function<void(const std::string& peer_name, const std::vector<uint8_t>& payload)>;

    MeshOverlay();
    ~MeshOverlay();

    // Pure cryptographic primitives (RFC 7748 & RFC 8439 compliant, zero external libs)
    static Key32 x25519_scalarmult(const Key32& scalar, const Key32& point);
    static Key32 x25519_public_from_private(const Key32& priv);
    static Key32 generate_private_key();

    static Key32 hchacha20(const Key32& key, const uint8_t nonce16[16]);

    static std::vector<uint8_t> chacha20_poly1305_encrypt(
        const Key32& key, const Nonce12& nonce,
        const uint8_t* aad, size_t aad_len,
        const uint8_t* plaintext, size_t pt_len,
        Tag16& out_tag);

    static std::optional<std::vector<uint8_t>> chacha20_poly1305_decrypt(
        const Key32& key, const Nonce12& nonce,
        const uint8_t* aad, size_t aad_len,
        const uint8_t* ciphertext, size_t ct_len,
        const Tag16& tag);

    static std::vector<uint8_t> xchacha20_poly1305_encrypt(
        const Key32& key, const Nonce24& nonce,
        const uint8_t* aad, size_t aad_len,
        const uint8_t* plaintext, size_t pt_len,
        Tag16& out_tag);

    static std::optional<std::vector<uint8_t>> xchacha20_poly1305_decrypt(
        const Key32& key, const Nonce24& nonce,
        const uint8_t* aad, size_t aad_len,
        const uint8_t* ciphertext, size_t ct_len,
        const Tag16& tag);

    // RFC 5389 STUN NAT Discovery & UPnP-IGD Port Mapping
    static std::vector<uint8_t> stun_build_binding_request(const uint8_t txid[12]);
    static StunResult stun_parse_binding_response(const uint8_t* data, size_t len, const uint8_t expected_txid[12]);
    static StunResult discover_public_endpoint(const std::string& stun_ip = "74.125.250.129",
                                               uint16_t stun_port = 19302,
                                               uint16_t local_port = 0,
                                               uint32_t timeout_ms = 1800);
    static std::string build_upnp_add_port_mapping_soap(uint16_t ext_port, uint16_t int_port,
                                                        const std::string& local_ip,
                                                        const std::string& proto = "UDP",
                                                        const std::string& desc = "StarNet Mesh");
    static bool upnp_request_port_mapping(uint16_t ext_port, uint16_t int_port,
                                          const std::string& local_ip,
                                          const std::string& proto = "UDP",
                                          uint32_t timeout_ms = 1500);

    static std::string key_to_hex(const Key32& k);
    static std::optional<Key32> hex_to_key(const std::string& hex);

    // Mesh node lifecycle
    void set_private_key(const Key32& priv);
    Key32 private_key() const;
    Key32 public_key() const;
    std::string public_key_hex() const { return key_to_hex(public_key()); }

    bool start(uint16_t port = 47895, FrameCallback on_frame = nullptr);
    void stop();
    bool is_running() const { return running_.load(); }
    uint16_t bound_port() const { return bound_port_.load(); }

    bool add_peer(const std::string& name, const std::string& endpoint_ip, uint16_t endpoint_port,
                  const std::string& pubkey_hex, uint32_t virtual_ip = 0);
    bool remove_peer(const std::string& name);
    std::vector<MeshPeer> list_peers() const;

    // Encrypt and transmit a payload frame to a named peer
    bool send_frame(const std::string& peer_name, const uint8_t* payload, size_t len);

private:
    void recv_loop();

    mutable std::mutex mu_;
    Key32 priv_key_{};
    Key32 pub_key_{};
    std::vector<MeshPeer> peers_;
    FrameCallback on_frame_;
    uint64_t tx_counter_ = 1;

    UniqueSocket sock_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    std::thread worker_;
};

} // namespace starnet
