#pragma once

#include "starnet/config.hpp"
#include "starnet/dhcp_server.hpp"
#include "starnet/discovery_engine.hpp"
#include "starnet/dns_forwarder.hpp"
#include "starnet/file_share_engine.hpp"
#include "starnet/ipc_control.hpp"
#include "starnet/kvm_engine.hpp"
#include "starnet/mesh_overlay.hpp"
#include "starnet/nat_ics_engine.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/peripheral_engine.hpp"
#include "starnet/port_forwarder.hpp"
#include "starnet/smb2_server.hpp"
#include "starnet/wifi_80211_protocol.hpp"
#include "starnet/windows_net_protocols.hpp"

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace starnet {

// Shared hex helpers for safe IPC transport of arbitrary SSIDs / passphrases
std::string ipc_hex_encode(const std::string& raw);
std::string ipc_hex_decode(const std::string& hex);

class ServiceHost {
public:
    explicit ServiceHost(std::unique_ptr<INetHal> hal = nullptr);
    ~ServiceHost();

    bool start(const Config& cfg);
    void stop();
    bool is_running() const { return running_.load(); }

    // Execute a control command (also exposed over IPC)
    std::string handle_control_command(const std::string& cmd);

    // Triggered automatically on Windows Modern Standby / Sleep resume (PBT_APMRESUMEAUTOMATIC)
    void on_system_resume();

    // Direct accessors for inspection & testing
    INetHal& hal() { return *hal_; }
    DhcpServer& dhcp() { return dhcp_; }
    DnsForwarder& dns() { return dns_; }
    NatIcsEngine& ics() { return *ics_; }
    DiscoveryEngine& discovery() { return discovery_; }
    WindowsNetProtocols& win_protocols() { return win_protocols_; }
    PortForwarder& port_forwarder() { return port_forwarder_; }
    FileShareEngine& file_share() { return file_share_; }
    Smb2Server& smb2() { return smb2_; }
    PeripheralEngine& peripherals() { return peripherals_; }
    MeshOverlay& mesh() { return mesh_; }
    KvmEngine& kvm() { return kvm_; }
    wifi::SecurityGuard& security_guard() { return security_guard_; }

#ifdef _WIN32
    static bool install_windows_service(const std::string& exe_path, const std::string& config_path);
    static bool uninstall_windows_service();
    static bool start_windows_service();
    static bool stop_windows_service();
    static int run_as_windows_service(const Config& cfg);
#endif

private:
    void sync_discovery_advertisement();
    std::string format_status_report() const;
    void watchdog_loop();

    Config cfg_;
    std::unique_ptr<INetHal> hal_;
    DhcpServer dhcp_;
    DnsForwarder dns_;
    std::unique_ptr<NatIcsEngine> ics_;
    DiscoveryEngine discovery_;
    WindowsNetProtocols win_protocols_;
    PortForwarder port_forwarder_;
    FileShareEngine file_share_;
    Smb2Server smb2_;
    PeripheralEngine peripherals_;
    MeshOverlay mesh_;
    KvmEngine kvm_;
    wifi::SecurityGuard security_guard_;
    IpcServer ipc_;
    std::atomic<bool> running_{false};
    std::thread watchdog_thread_;
    mutable std::mutex state_mu_;
    std::string last_wifi_ssid_;
};

} // namespace starnet
