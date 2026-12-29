#pragma once

#include "starnet/wifi_crypto.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace starnet { struct WifiNetwork; struct ArpEntry; }

namespace starnet::wifi {

// ============================================================================
// IEEE 802.11 Cipher / AKM / IE Definitions (Zero OS Header Dependency)
// ============================================================================

enum class Dot11Cipher : uint8_t {
    None = 0,
    WEP40 = 1,
    TKIP = 2,
    CCMP128 = 4,
    WEP104 = 5,
    GCMP128 = 8,
    GCMP256 = 9,
    CCMP256 = 10
};

enum class Dot11Akm : uint8_t {
    Open = 0,
    WpaPsk = 1,         // WPA1-PSK (00-50-F2:2)
    Wpa2Psk = 2,        // WPA2-PSK (00-0F-AC:2)
    Wpa2PskSha256 = 3,  // WPA2-PSK-SHA256 (00-0F-AC:6)
    Wpa3Sae = 4,        // WPA3-SAE (00-0F-AC:8)
    Enterprise = 5      // 802.1X EAP (00-0F-AC:1 / 00-50-F2:1)
};

struct ParsedBeaconIes {
    std::string ssid;
    bool has_ssid = false;
    uint32_t ds_channel = 0;

    bool has_rsn = false;
    bool has_wpa1 = false;
    Dot11Cipher group_cipher = Dot11Cipher::None;
    std::vector<Dot11Cipher> pairwise_ciphers;
    std::vector<Dot11Akm> akms;
    uint16_t rsn_capabilities = 0;
    bool pmf_capable = false;
    bool pmf_required = false;

    // Wi-Fi Generation & Channel Width (IE 45/61 HT, IE 191/192 VHT, IE 255 ext 35/36 HE, ext 106/108 EHT)
    bool has_ht = false;   // 802.11n (Wi-Fi 4)
    bool has_vht = false;  // 802.11ac (Wi-Fi 5)
    bool has_he = false;   // 802.11ax (Wi-Fi 6 / 6E)
    bool has_eht = false;  // 802.11be (Wi-Fi 7)
    bool has_6ghz_op = false;
    uint16_t channel_width_mhz = 20;

    std::vector<uint8_t> raw_rsn_ie;
    std::vector<uint8_t> raw_wpa_ie;

    std::string auth_string() const;
    std::string cipher_string() const;
    std::string wifi_generation(const std::string& band_hint = "") const;
    Dot11Cipher preferred_pairwise_cipher() const;
    Dot11Akm preferred_akm() const;
};

// Parse variable-length 802.11 Information Elements from Beacon / Probe Response
ParsedBeaconIes parse_beacon_ies(const uint8_t* ies, size_t len);

// Build standard IEEE 802.11i RSN IE (ID 48) or WPA1 Vendor IE (ID 221)
std::vector<uint8_t> build_rsn_ie(Dot11Cipher pairwise, Dot11Cipher group, Dot11Akm akm);
std::vector<uint8_t> build_wpa1_ie(Dot11Cipher pairwise, Dot11Cipher group);

// Signal / Frequency utilities (accepts either kHz or MHz; supports 2.4 / 5 / 6 GHz)
uint32_t rssi_to_signal_quality(int32_t rssi_dbm);
void freq_khz_to_band_channel(uint32_t freq_khz_or_mhz, std::string& band, uint32_t& channel);
std::string format_mac_colon(const uint8_t mac[6]);
bool parse_mac_colon(const std::string& s, uint8_t out[6]);

// ============================================================================
// 2.4 / 5 / 6 GHz Channel Congestion Analyzer
// ============================================================================

struct ChannelCongestionEntry {
    std::string band;       // "2.4GHz", "5GHz", "6GHz"
    uint32_t channel = 0;
    uint32_t ap_count = 0;
    uint32_t score = 0;     // 0 (clean) .. 100 (heavily congested, includes +/-2 overlap on 2.4GHz)
    bool recommended = false;
};

struct ChannelAnalysisReport {
    std::vector<ChannelCongestionEntry> channels;
    uint32_t best_24ghz_channel = 1;
    uint32_t best_5ghz_channel = 36;
    uint32_t best_6ghz_channel = 37;
};

ChannelAnalysisReport analyze_channel_congestion(const std::vector<WifiNetwork>& networks);

// ============================================================================
// IEEE 802.11i EAPOL-Key 4-Way Handshake & Group Key Supplicant State Machine
// ============================================================================

inline constexpr uint16_t kEtherTypeEapol = 0x888Eu;
inline constexpr uint8_t  kEapolTypeKey   = 3u;

enum class HandshakeState {
    Idle,
    SentMsg2,
    Completed,
    Failed
};

struct GtkMaterial {
    uint8_t key_id = 1;
    bool tx = false;
    std::array<uint8_t, 32> key{};
    size_t key_len = 0;
};

struct SupplicantStepResult {
    bool consumed = false;            // Frame belonged to our handshake
    bool send_frame = false;          // Caller must transmit tx_frame on L2
    std::vector<uint8_t> tx_frame;    // Full 802.3 Ethernet frame (dst[6]+src[6]+0x888E+EAPOL)
    bool ptk_installed = false;       // Install ptk.tk into NIC pairwise key slot
    bool gtk_installed = false;       // Install gtk.key into NIC default/group key slot
    bool handshake_complete = false;  // 4-Way Handshake finished
    std::string status;
};

class WpaSupplicantStateMachine {
public:
    void init(const std::string& ssid,
              const std::string& passphrase,
              const uint8_t sta_mac[6],
              const uint8_t ap_mac[6],
              Dot11Akm akm = Dot11Akm::Wpa2Psk,
              Dot11Cipher pairwise = Dot11Cipher::CCMP128,
              Dot11Cipher group = Dot11Cipher::CCMP128);

    // Optional pre-derived PMK (e.g. from WPA3-SAE Dragonfly or PMKID cache)
    void init_with_pmk(const std::string& ssid,
                       const std::array<uint8_t, 32>& pmk,
                       const uint8_t sta_mac[6],
                       const uint8_t ap_mac[6],
                       Dot11Akm akm = Dot11Akm::Wpa3Sae,
                       Dot11Cipher pairwise = Dot11Cipher::CCMP128,
                       Dot11Cipher group = Dot11Cipher::CCMP128);

    // Optional deterministic SNonce injection for RFC/IEEE unit test vectors
    void set_fixed_snonce_for_test(const uint8_t snonce[32]);

    // Feed a received raw Ethernet frame (14-byte Ethernet header + EAPOL payload)
    SupplicantStepResult process_rx_frame(const uint8_t* eth_frame, size_t len);

    HandshakeState state() const { return state_; }
    const WpaPtk& ptk() const { return ptk_; }
    const GtkMaterial& gtk() const { return gtk_; }
    const std::array<uint8_t, 32>& pmk() const { return pmk_; }
    Dot11Cipher pairwise_cipher() const { return pairwise_; }
    Dot11Cipher group_cipher() const { return group_; }

    // Helper: compute EAPOL-Key MIC over EAPOL payload (with MIC field zeroed)
    static std::array<uint8_t, 16> compute_eapol_mic(uint16_t key_desc_ver,
                                                     const uint8_t kck[16],
                                                     const uint8_t* eapol_pdu,
                                                     size_t eapol_len);

private:
    bool extract_gtk_kde(const uint8_t* key_data, size_t key_data_len, GtkMaterial& out_gtk);
    std::vector<uint8_t> build_eapol_key_eth_frame(uint8_t desc_type,
                                                   uint16_t key_info,
                                                   uint16_t key_len_field,
                                                   uint64_t replay_counter,
                                                   const uint8_t nonce[32],
                                                   const std::vector<uint8_t>& key_data,
                                                   bool compute_mic,
                                                   uint16_t key_desc_ver);

    std::string ssid_;
    std::array<uint8_t, 32> pmk_{};
    bool pmk_valid_ = false;
    uint8_t sta_mac_[6]{};
    uint8_t ap_mac_[6]{};
    Dot11Akm akm_ = Dot11Akm::Wpa2Psk;
    Dot11Cipher pairwise_ = Dot11Cipher::CCMP128;
    Dot11Cipher group_ = Dot11Cipher::CCMP128;

    std::array<uint8_t, 32> anonce_{};
    std::array<uint8_t, 32> snonce_{};
    bool has_fixed_snonce_ = false;
    bool has_snonce_ = false;
    uint64_t last_replay_counter_ = 0;
    bool has_replay_counter_ = false;

    WpaPtk ptk_{};
    GtkMaterial gtk_{};
    HandshakeState state_ = HandshakeState::Idle;
};

// ============================================================================
// Standalone Encrypted Local Wi-Fi Profile Vault (Zero WlanSvc Dependency)
// ============================================================================

struct VaultWifiProfile {
    std::string ssid;
    std::string passphrase;
    std::string auth;      // "OPEN", "WPA2-PSK", "WPA-PSK", "WPA3-SAE", ...
    std::string cipher;    // "NONE", "AES", "TKIP"
    bool hidden = false;
    bool auto_connect = true;
    uint64_t last_used_epoch = 0;
    int32_t priority = 0;
    bool randomize_mac = false;
    bool metered = false;
    std::string static_ipv4;    // Optional e.g. "192.168.1.50/24"
    std::string static_gateway; // Optional e.g. "192.168.1.1"
    std::string custom_dns;     // Optional CSV e.g. "1.1.1.1,9.9.9.9"
};

class WifiProfileVault {
public:
    explicit WifiProfileVault(std::string vault_path = "");

    static std::string default_vault_path();

    bool save_profile(const VaultWifiProfile& profile);
    std::optional<VaultWifiProfile> get_profile(const std::string& ssid) const;
    std::vector<VaultWifiProfile> list_profiles() const;
    bool delete_profile(const std::string& ssid);
    const std::string& path() const { return path_; }

private:
    bool load_all(std::vector<VaultWifiProfile>& out) const;
    bool store_all(const std::vector<VaultWifiProfile>& profiles) const;
    static std::array<uint8_t, 32> derive_vault_key();

    std::string path_;
};

// ============================================================================
// Zero-Dependency Wireshark-Compatible .pcap Packet Capture Writer (DLT_EN10MB)
// ============================================================================

class PcapWriter {
public:
    PcapWriter() = default;
    ~PcapWriter();

    bool open(const std::string& file_path, uint32_t linktype = 1u /* DLT_EN10MB */);
    void close();
    bool is_open() const;
    bool write_packet(const uint8_t* data, size_t len);
    uint64_t packet_count() const;
    std::string file_path() const;

private:
    mutable std::mutex mu_;
    std::ofstream ofs_;
    std::string path_;
    uint64_t count_ = 0;
};

// ============================================================================
// Authenticated Encrypted StarNet Backup Bundle (.snbak)
// PBKDF2-HMAC-SHA1 (16384 rounds) + AES-128-CTR + HMAC-SHA256
// ============================================================================

bool pack_encrypted_backup(const std::map<std::string, std::string>& named_blobs,
                           const std::string& passphrase,
                           std::vector<uint8_t>& out_bytes);

bool unpack_encrypted_backup(const uint8_t* data, size_t len,
                             const std::string& passphrase,
                             std::map<std::string, std::string>& out_blobs);

// ============================================================================
// 802.11i / 802.11r PMKID Fast-Reconnect Cache
// ============================================================================

struct PmkidCacheEntry {
    std::string ssid;
    std::array<uint8_t, 6> bssid{};
    std::array<uint8_t, 32> pmk{};
    std::array<uint8_t, 16> pmkid{};
    Dot11Akm akm = Dot11Akm::Wpa2Psk;
    uint64_t created_epoch = 0;
};

class PmkidCache {
public:
    void put(const std::string& ssid, const uint8_t bssid[6], const uint8_t pmk[32],
             const uint8_t pmkid[16], Dot11Akm akm, uint64_t now_epoch = 0);
    std::optional<PmkidCacheEntry> find(const std::string& ssid, const uint8_t bssid[6],
                                        uint64_t now_epoch = 0) const;
    void erase_ssid(const std::string& ssid);
    void clear();
    size_t size() const;

    // Build RSN IE (Element ID 48) including PMKID List for fast-reconnect / 802.11r
    static std::vector<uint8_t> build_rsn_ie_with_pmkid(Dot11Akm akm, Dot11Cipher pairwise,
                                                        Dot11Cipher group, const uint8_t pmkid[16]);

private:
    mutable std::mutex mu_;
    std::vector<PmkidCacheEntry> entries_;
};

// ============================================================================
// Rogue AP / Evil-Twin & ARP Spoofing Security Guard
// ============================================================================

struct SecurityAlert {
    uint64_t timestamp_epoch = 0;
    std::string kind;      // "ROGUE_AP_DOWNGRADE", "EVIL_TWIN_BSSID", "ARP_SPOOF_GATEWAY"
    std::string severity;  // "HIGH", "MEDIUM"
    std::string target;    // SSID or Gateway IP
    std::string detail;
};

class SecurityGuard {
public:
    // Inspect a Wi-Fi scan for Evil-Twin / security downgrades (e.g. WPA2/3 -> Open)
    std::vector<SecurityAlert> inspect_wifi_scan(const std::vector<starnet::WifiNetwork>& networks,
                                                 uint64_t now_epoch = 0);

    // Inspect gateway ARP bindings for unexpected gateway MAC changes (ARP spoofing)
    std::vector<SecurityAlert> inspect_arp_table(uint32_t gateway_ip,
                                                 const std::vector<starnet::ArpEntry>& arp_entries,
                                                 uint64_t now_epoch = 0);

    std::vector<SecurityAlert> recent_alerts(size_t max_count = 32) const;
    void clear_alerts();
    void reset_baselines();

private:
    mutable std::mutex mu_;
    struct SsidBaseline {
        bool was_secured = false;
        std::string auth;
        std::vector<std::string> known_bssids;
    };
    std::map<std::string, SsidBaseline> ssid_baselines_;
    std::map<uint32_t, std::string> gateway_mac_baselines_;
    std::vector<SecurityAlert> alerts_;
};

// ============================================================================
// Pure-C++ Linux nl80211 NL80211_ATTR_BSS Netlink Attribute Parser (cross-platform testable/fuzzable)
// ============================================================================

bool parse_nl80211_bss_nlattrs(const uint8_t* data, size_t len, starnet::WifiNetwork& out);

} // namespace starnet::wifi
