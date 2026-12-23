#pragma once

#include "starnet/config.hpp"
#include "starnet/dhcp_server.hpp"
#include "starnet/discovery_engine.hpp"
#include "starnet/dns_forwarder.hpp"
#include "starnet/file_share_engine.hpp"
#include "starnet/ipc_control.hpp"
#include "starnet/nat_ics_engine.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/peripheral_engine.hpp"

#include <atomic>
#include <memory>
#include <string>

namespace starnet {

class ServiceHost {
public:
    explicit ServiceHost(std::unique_ptr<INetHal> hal = nullptr);
    ~ServiceHost();

    bool start(const Config& cfg);
    void stop();
    bool is_running() const { return running_.load(); }

    // Execute a control command (also exposed over IPC)
    std::string handle_control_command(const std::string& cmd);

    // Direct accessors for inspection & testing
    INetHal& hal() { return *hal_; }
    DhcpServer& dhcp() { return dhcp_; }
    DnsForwarder& dns() { return dns_; }
    NatIcsEngine& ics() { return *ics_; }
    DiscoveryEngine& discovery() { return discovery_; }
    FileShareEngine& file_share() { return file_share_; }
    PeripheralEngine& peripherals() { return peripherals_; }

#ifdef _WIN32
    // Windows Service Control Manager (SCM) helpers
    static bool install_windows_service(const std::string& exe_path, const std::string& config_path);
    static bool uninstall_windows_service();
    static bool start_windows_service();
    static bool stop_windows_service();
    static int run_as_windows_service(const Config& cfg);
#endif

private:
    void sync_discovery_advertisement();
    std::string format_status_report() const;

    Config cfg_;
    std::unique_ptr<INetHal> hal_;
    DhcpServer dhcp_;
    DnsForwarder dns_;
    std::unique_ptr<NatIcsEngine> ics_;
    DiscoveryEngine discovery_;
    FileShareEngine file_share_;
    PeripheralEngine peripherals_;
    IpcServer ipc_;
    std::atomic<bool> running_{false};
};

} // namespace starnet
