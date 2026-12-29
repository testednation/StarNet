#pragma once

#include "starnet/dhcp_client.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/wifi_80211_protocol.hpp"

#include <atomic>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace starnet::wifi {

// Direct kernel-level Wi-Fi driver engine talking to \\.\Ndisuio (Native 802.11
// OID_DOT11_* on Vista–Win11/WDI + NDIS 5.1 OID_802_11_* on WinXP SP3) and
// running StarNet's own pure-C++ IEEE 802.11i 4-Way Handshake + RFC 2131 DHCP
// Client with ZERO dependency on Microsoft's WlanSvc, Location Privacy, Quick
// Settings, wlanapi.dll, or Dhcp Client service.

struct NdisWifiAdapter {
    std::string device_name;   // e.g. "\DEVICE\{GUID}"
    std::string guid;          // e.g. "{GUID}"
    std::string description;
    uint8_t mac[6]{};
    bool supports_dot11 = false; // NDIS 6 Native 802.11 (OID_DOT11_*)
    bool supports_ndis5 = false; // NDIS 5.1 Legacy 802.11 (OID_802_11_*)
    bool hw_radio_on = true;
    bool sw_radio_on = true;
    bool media_connected = false;
    uint8_t associated_bssid[6]{};
    std::string associated_ssid;
};

class NdisDirectWifiEngine {
public:
    NdisDirectWifiEngine();
    ~NdisDirectWifiEngine();

    // Check whether \\.\Ndisuio is accessible (auto-starts only kernel Ndisuio driver if privileged)
    bool is_available();

    // Enumerate all physical Wi-Fi adapters directly from NDIS kernel bindings (no WlanSvc)
    std::vector<NdisWifiAdapter> list_wifi_adapters();

    // Force software radio ON directly in the NIC miniport driver (OID_DOT11_NIC_POWER_STATE = TRUE)
    bool force_radio_on_all();

    // Trigger active hardware scan (broadcast or directed hidden SSID) via OID_DOT11_SCAN_REQUEST
    bool trigger_scan(const std::string& hidden_ssid = "");

    // Scan and decode all nearby Wi-Fi BSSs directly from NIC hardware (no Location Privacy block!)
    std::vector<WifiNetwork> scan_networks(bool active_trigger = false);

    // Connect directly to a Wi-Fi network with ZERO WlanSvc dependency:
    //   1. Hardware associate via OID_DOT11_* (or NDIS 5.1 OID_802_11_* fallback)
    //   2. From-scratch IEEE 802.11i WPA/WPA2-PSK 4-Way Handshake over \\.\Ndisuio (0x888E)
    //   3. Install PTK (OID_DOT11_CIPHER_KEY_MAPPING_KEY) + GTK (OID_DOT11_CIPHER_DEFAULT_KEY)
    //   4. Start background GTK Group Rekey responder thread
    //   5. Acquire IPv4 lease via built-in RFC 2131 DHCPv4 Client if OS Dhcp didn't assign one
    WifiConnectResult connect(const std::string& ssid,
                              const std::string& passphrase,
                              const std::string& auth_hint,
                              bool hidden,
                              INetHal* hal_for_ip_config,
                              std::function<void(const std::string&)> on_progress = nullptr);

    // Disconnect directly via OID_DOT11_DISCONNECT_REQUEST / OID_802_11_DISASSOCIATE
    bool disconnect(const std::string& iface_guid = "");

    // Standalone DHCPv4 lease acquisition over raw L2 \\.\Ndisuio (works even if MS Dhcp service is dead)
    std::optional<DhcpClientLease> acquire_dhcp_lease_l2(const std::string& device_name,
                                                         const uint8_t mac[6],
                                                         uint32_t timeout_ms = 5000);

    // Access the standalone encrypted profile vault & 802.11i/802.11r PMKID fast-reconnect cache
    WifiProfileVault& vault() { return vault_; }
    const WifiProfileVault& vault() const { return vault_; }
    PmkidCache& pmkid_cache() { return pmkid_cache_; }
    const PmkidCache& pmkid_cache() const { return pmkid_cache_; }

    // Autonomous Auto-Connect & Multi-AP Roaming Watchdog (Zero WlanSvc!)
    void set_auto_roam(bool enable, INetHal* hal_for_ip_config = nullptr);
    bool is_auto_roam_enabled() const { return auto_roam_running_.load(); }

    // Live .pcap packet capture of L2 EAPOL & DHCP frames from \\.\Ndisuio (Zero Npcap!)
    bool start_pcap_capture(const std::string& path);
    void stop_pcap_capture();
    bool is_pcap_active() const { return pcap_.is_open(); }
    uint64_t pcap_packet_count() const { return pcap_.packet_count(); }

    // Stop any background GTK rekey / auto-roam threads
    void stop_rekey_thread();

private:
    WifiProfileVault vault_;
    PmkidCache pmkid_cache_;
    PcapWriter pcap_;
    std::mutex mu_;
    std::atomic<bool> rekey_running_{false};
    std::thread rekey_thread_;
    void* rekey_handle_ = nullptr; // HANDLE on Win32
    std::atomic<bool> auto_roam_running_{false};
    std::thread auto_roam_thread_;
    INetHal* auto_roam_hal_ = nullptr;
    std::string active_ssid_;
    uint8_t active_bssid_[6]{};
};

} // namespace starnet::wifi
