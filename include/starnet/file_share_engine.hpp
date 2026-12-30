#pragma once

#include "starnet/config.hpp"
#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace starnet {

struct SpeedtestResult {
    bool ok = false;
    double download_mbps = 0.0;
    double upload_mbps = 0.0;
    uint64_t bytes_transferred = 0;
    std::string error;
};

struct DropOffer {
    std::string token;            // Short token -> GET /drop/<token>
    std::string file_name;        // Sanitized display filename
    std::string local_path;       // On-disk path (streamed zero-copy)
    uint64_t size_bytes = 0;
    std::string target_device_id; // "*" = any nearby device, or "web:<cid>" / "lan:<ip>"
    std::string sender_name;
    uint32_t downloads = 0;
    uint64_t created_sec = 0;     // Monotonic seconds for TTL expiry
};

struct LocalSendSession {
    std::string session_id;
    std::unordered_map<std::string, std::string> file_names;  // fileId -> clean filename
    std::unordered_map<std::string, std::string> file_tokens; // fileId -> token
    uint64_t created_sec = 0;
};

// Zero-config HTTP/1.1 + WebDAV + LocalSend v2 + AirDrop-style Instant Drop file server.
// Works out-of-the-box with Windows Explorer (WebDAV / Map Network Drive),
// browsers (iOS/Android/macOS/Linux/Windows), LocalSend apps, and StarNet CLI/Flyout.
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

    // Optional LAN Pairing PIN (empty = open LAN, non-empty = requires X-StarNet-Pin on writes/clipboard)
    void set_pairing_pin(const std::string& pin);
    std::string pairing_pin() const;

    // Zero-config LAN Shared Clipboard (GET/PUT /__starnet/clipboard, /history and /__starnet/clipboard_image)
    std::string get_clipboard() const;
    void set_clipboard(const std::string& text);
    std::vector<std::string> get_clipboard_history() const;
    std::string get_clipboard_image() const;
    void set_clipboard_image(const std::string& png_bytes);

    // Device identity served via /__starnet/upnp-device.xml, /__starnet/wsd-meta, and /api/localsend/v2/info
    void set_device_identity(const std::string& hostname, const std::string& uuid);
    std::string build_upnp_device_xml(const std::string& host_hdr) const;
    std::string build_wsd_metadata_xml() const;

    // Zero-config LAN Web Control Panel (/_starnet/ & /_starnet/api/cmd)
    using ControlHandler = std::function<std::string(const std::string& cmd)>;
    void set_control_handler(ControlHandler handler);

    // Universal LAN Device Radar & Instant Drop hooks (bridged by ServiceHost to DiscoveryEngine)
    using LanRadarJsonProvider = std::function<std::string()>;
    using WebClientHelloHandler = std::function<void(const std::string& client_id, const std::string& name,
                                                     uint32_t src_ip, const std::string& device_type)>;
    using PeerForwardHandler = std::function<std::string(const std::string& target_id,
                                                         const std::string& local_path,
                                                         const std::string& file_name)>;
    void set_lan_radar_provider(LanRadarJsonProvider fn);
    void set_web_client_hello_handler(WebClientHelloHandler fn);
    void set_peer_forward_handler(PeerForwardHandler fn);

    // Instant Drop (AirDrop/Snapdrop-style zero-copy file offers -> /drop/<token> + live browser push)
    std::optional<DropOffer> create_drop_offer(const std::string& local_path,
                                               const std::string& target_device_id = "*",
                                               const std::string& sender_name = "",
                                               const std::string& custom_display_name = "");
    std::vector<DropOffer> list_drop_offers(const std::string& for_device_id = "") const;
    bool remove_drop_offer(const std::string& token);
    void clear_drop_offers();

private:
    void accept_loop();
    void handle_client(UniqueSocket client);

    std::optional<std::string> resolve_safe_path(const std::string& share_name,
                                                 const std::string& rel_path,
                                                 bool& out_read_only) const;

    mutable std::mutex mu_;
    std::unordered_map<std::string, ShareFolderConfig> shares_;
    std::string pairing_pin_;
    std::string clipboard_text_;
    std::vector<std::string> clipboard_history_;
    std::string clipboard_image_;
    std::string device_hostname_ = "StarNet-Host";
    std::string device_uuid_ = "8d4f6a2e-7a9b-4e15-9c61-5e2b7f9a4c10";
    ControlHandler control_handler_;
    LanRadarJsonProvider lan_radar_provider_;
    WebClientHelloHandler web_client_hello_handler_;
    PeerForwardHandler peer_forward_handler_;
    std::unordered_map<std::string, DropOffer> drop_offers_;
    std::unordered_map<std::string, LocalSendSession> localsend_sessions_;

    UniqueSocket listener_;
    std::atomic<bool> running_{false};
    std::atomic<uint16_t> bound_port_{0};
    std::thread accept_thread_;
};

// Lightweight native C++ client for StarNet & LocalSend v2 peer file sharing (streaming multi-GB transfer)
class FileShareClient {
public:
    using ProgressCallback = std::function<void(uint64_t done, uint64_t total)>;

    static std::optional<std::string> http_get(const std::string& host_ip, uint16_t port,
                                               const std::string& url_path, int& out_status,
                                               const std::string& pin = "");
    static bool http_put(const std::string& host_ip, uint16_t port,
                         const std::string& url_path, const std::string& body, int& out_status,
                         const std::string& pin = "");

    // Streaming file transfer (handles multi-GB files with constant 64 KB memory)
    static bool http_put_file(const std::string& host_ip, uint16_t port,
                              const std::string& url_path, const std::string& local_path,
                              int& out_status, ProgressCallback progress_cb = nullptr,
                              const std::string& pin = "");
    static bool http_get_to_file(const std::string& host_ip, uint16_t port,
                                 const std::string& url_path, const std::string& local_path,
                                 int& out_status, uint64_t* out_bytes = nullptr,
                                 const std::string& pin = "");

    // LocalSend v2 HTTP direct file push (works with iOS/Android/macOS/Linux/Windows LocalSend apps)
    static bool localsend_send_file(const std::string& host_ip, uint16_t port,
                                    const std::string& local_path, const std::string& sender_alias,
                                    int& out_status, ProgressCallback progress_cb = nullptr);

    // Native LAN throughput benchmark against a StarNet peer
    static SpeedtestResult run_speedtest(const std::string& host_ip, uint16_t port,
                                         uint32_t megabytes = 16, const std::string& pin = "");
};

} // namespace starnet
