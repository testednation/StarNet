#include "starnet/service_host.hpp"
#include "starnet/log.hpp"
#include "starnet/qr_code.hpp"
#include "starnet/socket_util.hpp"
#include "starnet/wifi_80211_protocol.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#endif

namespace starnet {

std::string ipc_hex_encode(const std::string& raw) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(raw.size() * 2);
    for (unsigned char c : raw) {
        out.push_back(kHex[(c >> 4) & 0xF]);
        out.push_back(kHex[c & 0xF]);
    }
    return out;
}

std::string ipc_hex_decode(const std::string& hex) {
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    if (hex == "-" || hex.empty()) return {};
    std::string out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        int hi = val(hex[i]);
        int lo = val(hex[i + 1]);
        if (hi < 0 || lo < 0) break;
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return out;
}

ServiceHost::ServiceHost(std::unique_ptr<INetHal> hal)
    : hal_(hal ? std::move(hal) : create_platform_net_hal()),
      ics_(std::make_unique<NatIcsEngine>(*hal_, dhcp_, dns_)) {}

ServiceHost::~ServiceHost() {
    stop();
}

void ServiceHost::sync_discovery_advertisement() {
    auto topo = ics_->current_topology();
    uint32_t adv_ip = topo.gateway_ip;
    std::string adv_mac;
    if (topo.wan.has_value() && topo.wan->ipv4_addr != 0) {
        adv_ip = topo.wan->ipv4_addr;
        adv_mac = format_mac(topo.wan->mac);
    } else if (!topo.lan_shared.empty()) {
        adv_mac = format_mac(topo.lan_shared.front().mac);
    }

    uint32_t caps = STARNET_CAP_NONE;
    if (topo.nat_active) caps |= STARNET_CAP_ICS_GATEWAY;
    if (dns_.is_running()) caps |= STARNET_CAP_DNS_SERVER;
    if (dhcp_.is_running()) caps |= STARNET_CAP_DHCP_SERVER;
    if (file_share_.is_running()) caps |= STARNET_CAP_FILE_SHARE;

    auto devs = peripherals_.list_devices();
    for (const auto& d : devs) {
        if (d.kind == STARNET_DEV_PRINTER) caps |= STARNET_CAP_PRINTER;
        if (d.kind == STARNET_DEV_SERIAL) caps |= STARNET_CAP_SERIAL;
        if (d.kind == STARNET_DEV_USB) caps |= STARNET_CAP_USB_EXPORT;
    }

    discovery_.update_advertisement(adv_ip, caps, file_share_.share_names(),
                                    peripherals_.device_summaries(), adv_mac);
}

bool ServiceHost::start(const Config& cfg) {
    if (running_.load()) return true;
    cfg_ = cfg;
    {
        std::lock_guard<std::mutex> lk(state_mu_);
        last_wifi_ssid_ = cfg_.last_wifi_ssid;
    }
    SocketRuntime::init();

    if (!cfg_.log_file.empty()) {
        Logger::instance().set_log_file(cfg_.log_file);
    }

    log_info("StarNet", "Starting StarNet v" + std::string(STARNET_VERSION_STR) +
             " on node '" + cfg_.node_name + "' (elevated=" +
             std::string(hal_->is_elevated() ? "yes" : "no") + ")");

    // 1. Start Automatic ICS / NAT / DHCP / DNS
    ics_->start(cfg_);
    for (const auto& [dom, ip] : cfg_.custom_dns_records) {
        dns_.set_custom_record(dom, ip);
    }

    // 2. Start Zero-Config File & Folder Sharing (HTTP/WebDAV + native SMB2)
    file_share_.set_pairing_pin(cfg_.pairing_pin);
    if (cfg_.enable_file_sharing) {
        file_share_.set_device_identity(cfg_.node_name, "8d4f6a2e-7a9b-4e15-9c61-" + cfg_.node_name);
        file_share_.set_control_handler([this](const std::string& cmd) {
            return handle_control_command(cmd);
        });
        file_share_.set_web_client_hello_handler([this](const std::string& cid, const std::string& name,
                                                        uint32_t src_ip, const std::string& dtype) {
            discovery_.register_web_client(cid, name, src_ip, dtype);
        });
        file_share_.set_lan_radar_provider([this]() -> std::string {
            auto ifaces = hal_->list_interfaces();
            uint32_t local_ip = 0;
            for (const auto& iface : ifaces) {
                if (iface.kind != STARNET_ADAPTER_LOOPBACK && iface.oper_up && iface.ipv4_addr != 0) {
                    local_ip = iface.ipv4_addr;
                    break;
                }
            }
            for (const auto& row : hal_->list_arp_table()) {
                discovery_.ingest_arp_entry(row.ipv4, format_mac(row.mac), local_ip);
            }
            auto devs = discovery_.list_all_lan_devices();
            auto jesc = [](const std::string& s) {
                std::string out;
                for (unsigned char c : s) {
                    if (c == '"') out += "\\\"";
                    else if (c == '\\') out += "\\\\";
                    else if (c >= 0x20 && c < 0x7f) out.push_back(static_cast<char>(c));
                }
                return out;
            };
            std::ostringstream js;
            js << "[";
            for (size_t i = 0; i < devs.size(); ++i) {
                if (i > 0) js << ",";
                const auto& d = devs[i];
                std::string badge = "Instant QR Drop";
                if (d.protocol == "starnet") badge = "Direct StarNet Push";
                else if (d.protocol == "web-drop") badge = "Live Browser Drop";
                else if (d.protocol == "localsend") badge = d.can_direct_push ? "Direct LocalSend Push" : "LocalSend (QR Drop)";
                else if (d.protocol == "mdns") badge = "LAN mDNS (QR Drop)";
                js << "{\"id\":\"" << jesc(d.id)
                   << "\",\"name\":\"" << jesc(d.name)
                   << "\",\"ip\":\"" << format_ipv4(d.ipv4)
                   << "\",\"mac\":\"" << jesc(d.mac)
                   << "\",\"vendor\":\"" << jesc(d.vendor)
                   << "\",\"type\":\"" << jesc(d.device_type)
                   << "\",\"protocol\":\"" << jesc(d.protocol)
                   << "\",\"port\":" << d.port
                   << ",\"direct\":" << (d.can_direct_push ? "true" : "false")
                   << ",\"badge\":\"" << badge << "\"}";
            }
            js << "]";
            return js.str();
        });
        file_share_.set_peer_forward_handler([this](const std::string& target_id,
                                                    const std::string& local_path,
                                                    const std::string& file_name) -> std::string {
            auto dev = discovery_.find_lan_device(target_id);
            if (!dev.has_value()) return "ERR: Target device not found on LAN";
            int st = 0;
            if (dev->protocol == "starnet") {
                std::string url = "/Public/" + file_name;
                if (FileShareClient::http_put_file(format_ipv4(dev->ipv4), dev->port, url,
                                                   local_path, st, nullptr, cfg_.pairing_pin)) {
                    return "OK: Sent '" + file_name + "' directly to StarNet PC " + dev->name;
                }
                return "ERR: StarNet push failed (HTTP " + std::to_string(st) + ")";
            }
            if (dev->protocol == "localsend" && dev->can_direct_push) {
                if (FileShareClient::localsend_send_file(format_ipv4(dev->ipv4), dev->port,
                                                         local_path, cfg_.node_name, st)) {
                    return "OK: Sent '" + file_name + "' directly to LocalSend device " + dev->name;
                }
                return "ERR: LocalSend push failed (HTTP " + std::to_string(st) + ")";
            }
            return "ERR: Direct push not supported for protocol " + dev->protocol;
        });
        file_share_.start(cfg_.file_share_port, cfg_.shares);
    }
    if (cfg_.enable_smb2) {
        smb2_.start(cfg_.smb2_port, file_share_.list_shares());
    }

    // 3. Start Built-In Gateway Proxy (HTTP CONNECT / SOCKS5)
    if (cfg_.enable_gateway_proxy) {
        port_forwarder_.start_gateway_proxy(cfg_.gateway_proxy_port);
    }

    // 4. Start Automatic Peripheral Sharing (Printers, Serial/COM, USB)
    if (cfg_.enable_peripheral_sharing) {
        PeripheralConfig pcfg;
        pcfg.mux_port = cfg_.peripheral_port;
        pcfg.raw_print_port = cfg_.raw_print_port;
        pcfg.share_printers = cfg_.auto_share_printers;
        pcfg.share_serial = cfg_.auto_share_serial;
        pcfg.share_usb = cfg_.auto_share_usb;
        peripherals_.start(pcfg);
    }

    // 5. Start Zero-Config Discovery (UDP Beacon + mDNS) and wire peers -> DNS + Explorer Network Pane
    if (cfg_.enable_discovery) {
        DiscoveryConfig dcfg;
        dcfg.node_name = cfg_.node_name;
        dcfg.domain = cfg_.domain;
        dcfg.discovery_port = cfg_.discovery_port;
        dcfg.mdns_port = cfg_.mdns_port;
        dcfg.file_share_port = file_share_.bound_port() ? file_share_.bound_port() : cfg_.file_share_port;
        dcfg.peripheral_port = peripherals_.bound_mux_port() ? peripherals_.bound_mux_port() : cfg_.peripheral_port;
        dcfg.raw_print_port = peripherals_.bound_raw_print_port() ? peripherals_.bound_raw_print_port() : cfg_.raw_print_port;
        dcfg.announce_interval_ms = cfg_.discovery_interval_ms;
        dcfg.peer_timeout_ms = cfg_.peer_timeout_ms;
        discovery_.configure(dcfg);
        discovery_.set_peer_callback([this](const PeerInfo& peer) {
            if (peer.ipv4 != 0 && !peer.node_name.empty()) {
                dns_.set_local_record(peer.node_name, peer.ipv4);
            }
            auto all_peers = discovery_.list_peers();
            std::vector<WindowsNetProtocols::PeerAnnouncement> anns;
            anns.reserve(all_peers.size());
            for (const auto& p : all_peers) {
                anns.push_back({p.node_name, "starnet-" + p.node_name, p.ipv4, p.file_share_port});
            }
            win_protocols_.update_discovered_peers(anns);
        });
        sync_discovery_advertisement();
        discovery_.start();
    }

    // 6. Start 1:1 Windows LAN Protocol Responders (NBNS 137, LLMNR 5355, WS-Discovery 3702, SSDP 1900)
    if (cfg_.enable_win_protocols) {
        auto topo = ics_->current_topology();
        uint32_t adv_ip = (topo.wan && topo.wan->ipv4_addr != 0) ? topo.wan->ipv4_addr : topo.gateway_ip;
        WindowsNetProtoConfig wcfg;
        wcfg.hostname = cfg_.node_name;
        wcfg.workgroup = cfg_.workgroup;
        wcfg.advertise_ipv4 = adv_ip;
        wcfg.http_port = file_share_.bound_port() ? file_share_.bound_port() : cfg_.file_share_port;
        wcfg.nbns_port = cfg_.nbns_port;
        wcfg.llmnr_port = cfg_.llmnr_port;
        wcfg.wsd_port = cfg_.wsd_port;
        wcfg.ssdp_port = cfg_.ssdp_port;
        win_protocols_.configure(wcfg, [this](const std::string& name) {
            return dns_.resolve_local(name);
        });
        win_protocols_.start();
    }

    // 7. Start Local IPC Control Server
    if (!cfg_.ipc_endpoint.empty()) {
        ipc_.start(cfg_.ipc_endpoint, [this](const std::string& cmd) {
            return handle_control_command(cmd);
        });
    }

    running_.store(true);

    // 8. Start optional Multi-WAN failover / Wi-Fi health watchdog thread
    if (cfg_.auto_wan_failover) {
        watchdog_thread_ = std::thread(&ServiceHost::watchdog_loop, this);
    }

    log_info("StarNet", "All StarNet networking & automatic sharing subsystems initialized.");
    return true;
}

void ServiceHost::stop() {
    if (!running_.exchange(false)) return;
    log_info("StarNet", "Shutting down StarNet subsystems...");
    if (watchdog_thread_.joinable()) watchdog_thread_.join();
    ipc_.stop();
    kvm_.stop();
    mesh_.stop();
    win_protocols_.stop();
    discovery_.stop();
    peripherals_.stop();
    port_forwarder_.stop_all();
    smb2_.stop();
    file_share_.stop();
    ics_->stop();
    SocketRuntime::shutdown();
}

void ServiceHost::on_system_resume() {
    if (!running_.load() || !cfg_.wifi_auto_rescue) return;
    std::thread([this]() {
        // Wait briefly for PCIe/USB resume settle after Modern Standby (S0ix)
        std::this_thread::sleep_for(std::chrono::milliseconds(3500));
        if (!running_.load()) return;

        auto diags = hal_->diagnose_wifi();
        bool unhealthy = false;
        for (const auto& d : diags) {
            if (!d.wlansvc_running || d.pnp_problem_code != 0 || !d.present_in_wlanapi || !d.radio_sw_on) {
                unhealthy = true;
                log_warn("WiFiWatchdog", "Post-resume Wi-Fi fault detected on '" + d.description + "': " + d.diagnosis);
            }
        }
        if (unhealthy) {
            auto rep = hal_->rescue_wifi(true);
            log_info("WiFiWatchdog", "Auto-rescue after wake: " + rep.summary);
            std::string saved_ssid;
            {
                std::lock_guard<std::mutex> lk(state_mu_);
                saved_ssid = last_wifi_ssid_;
            }
            if (rep.ok && !saved_ssid.empty()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1500));
                auto cres = hal_->connect_wifi(saved_ssid, "", "", false);
                log_info("WiFiWatchdog", "Auto-reconnect to '" + saved_ssid + "': " + cres.message);
            }
        }
    }).detach();
}

void ServiceHost::watchdog_loop() {
    int consecutive_failures = 0;
    while (running_.load()) {
        for (int i = 0; i < 150 && running_.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        if (!running_.load()) break;

        auto ifaces = hal_->list_interfaces();
        std::vector<NetworkInterface> wans;
        for (const auto& iface : ifaces) {
            if (iface.kind != STARNET_ADAPTER_LOOPBACK && iface.oper_up &&
                iface.has_default_gateway && iface.ipv4_addr != 0) {
                wans.push_back(iface);
            }
        }
        // Continuous ARP Spoofing Guard + Universal LAN Device Radar feed
        {
            auto arp_rows = hal_->list_arp_table();
            uint32_t local_ip = wans.empty() ? 0 : wans.front().ipv4_addr;
            for (const auto& row : arp_rows) {
                discovery_.ingest_arp_entry(row.ipv4, format_mac(row.mac), local_ip);
            }
            for (const auto& w : wans) {
                auto new_alerts = security_guard_.inspect_arp_table(w.ipv4_gateway, arp_rows);
                for (const auto& a : new_alerts) {
                    log_warn("SecurityGuard", "[" + a.kind + "] " + a.detail);
                }
            }
        }
        if (wans.size() < 2) {
            consecutive_failures = 0;
            continue;
        }
        std::sort(wans.begin(), wans.end(), [](const NetworkInterface& a, const NetworkInterface& b) {
            return a.metric < b.metric;
        });

        auto ping = hal_->ping_ipv4(wans.front().ipv4_gateway, 1500);
        if (!ping.success) {
            ping = hal_->ping_ipv4(starnet_ipv4_make(1, 1, 1, 1), 1500);
        }
        if (ping.success) {
            consecutive_failures = 0;
        } else if (++consecutive_failures >= 3) {
            log_warn("Failover", "Primary WAN '" + wans[0].friendly_name +
                     "' stalled; failing over to '" + wans[1].friendly_name + "'");
            hal_->set_interface_metric(wans[0].if_index, 500);
            hal_->set_interface_metric(wans[1].if_index, 10);
            ics_->reconcile();
            sync_discovery_advertisement();
            consecutive_failures = 0;
        }
    }
}

std::string ServiceHost::format_status_report() const {
    auto topo = ics_->current_topology();
    auto peers = discovery_.list_peers();
    auto leases = dhcp_.list_leases();
    auto shares = file_share_.list_shares();
    auto devs = peripherals_.list_devices();
    auto fwds = port_forwarder_.list_rules();
    std::string pin = file_share_.pairing_pin();

    std::ostringstream oss;
    oss << "StarNet v" << STARNET_VERSION_STR << " Status\n"
        << "  Node:        " << cfg_.node_name << "." << cfg_.domain << " (" << cfg_.workgroup << ")\n"
        << "  Elevated:    " << (hal_->is_elevated() ? "yes" : "no") << "\n"
        << "  Pairing PIN: " << (pin.empty() ? "open LAN (none)" : "PROTECTED") << "\n"
        << "  Wi-Fi Guard: " << (cfg_.wifi_auto_rescue ? "auto-rescue ON" : "manual") << "\n"
        << "  WAN Adapter: " << (topo.wan ? (topo.wan->friendly_name + " (" + format_ipv4(topo.wan->ipv4_addr) + ")") : "none") << "\n"
        << "  Shared LANs: " << topo.lan_shared.size() << "\n";
    for (const auto& l : topo.lan_shared) {
        oss << "    - " << l.friendly_name << " (ifIndex=" << l.if_index << ", gw=" << format_ipv4(topo.gateway_ip) << ")\n";
    }
    oss << "  NAT/ICS:     " << (topo.nat_active ? "active" : "standby") << "\n"
        << "  DHCP Server: " << (dhcp_.is_running() ? ("listening UDP:" + std::to_string(dhcp_.bound_port())) : "stopped")
        << " (" << leases.size() << " active lease(s))\n"
        << "  DNS Proxy:   " << (dns_.is_running() ? ("listening UDP:" + std::to_string(dns_.bound_port())) : "stopped") << "\n"
        << "  WinNetProto: " << (win_protocols_.is_running() ? "active (NBNS/LLMNR/WSD/SSDP)" : "stopped") << "\n"
        << "  Discovery:   " << (discovery_.is_running() ? ("listening UDP:" + std::to_string(discovery_.bound_port())) : "stopped")
        << " (" << peers.size() << " peer(s))\n"
        << "  File Share:  " << (file_share_.is_running() ? ("listening TCP:" + std::to_string(file_share_.bound_port())) : "stopped")
        << " (" << shares.size() << " share(s))\n"
        << "  SMB2 Server: " << (smb2_.is_running() ? ("listening TCP:" + std::to_string(smb2_.bound_port())) : "stopped") << "\n"
        << "  Proxy/Fwd:   " << (port_forwarder_.is_proxy_running() ? ("proxy TCP:" + std::to_string(port_forwarder_.proxy_bound_port())) : "proxy stopped")
        << " (" << fwds.size() << " forward rule(s))\n"
        << "  Peripherals: " << (peripherals_.is_running() ? ("listening TCP:" + std::to_string(peripherals_.bound_mux_port())) : "stopped")
        << " (" << devs.size() << " device(s), raw-print TCP:" << peripherals_.bound_raw_print_port() << ")\n";
    return oss.str();
}

std::string ServiceHost::handle_control_command(const std::string& cmd) {
    std::istringstream iss(cmd);
    std::string verb;
    iss >> verb;

    if (verb == "status") {
        return format_status_report();
    }
    if (verb == "peers-raw") {
        auto peers = discovery_.list_peers();
        std::ostringstream oss;
        for (const auto& p : peers) {
            oss << p.node_name << "|" << p.domain << "|" << format_ipv4(p.ipv4) << "|"
                << p.file_share_port << "|" << p.peripheral_port << "|"
                << p.shares.size() << "|" << p.devices.size() << "|" << p.mac << "\n";
        }
        return oss.str();
    }
    if (verb == "peers") {
        auto peers = discovery_.list_peers();
        std::ostringstream oss;
        if (peers.empty()) return "No peers discovered yet.\n";
        for (const auto& p : peers) {
            oss << p.node_name << "." << p.domain << "  ip=" << format_ipv4(p.ipv4)
                << (p.mac.empty() ? "" : ("  mac=" + p.mac))
                << "  fs=" << p.file_share_port << "  periph=" << p.peripheral_port
                << "  shares=" << p.shares.size() << "  devices=" << p.devices.size() << "\n";
        }
        return oss.str();
    }
    auto pick_local_lan_ip = [this]() -> std::string {
        auto ifaces = hal_->list_interfaces();
        for (const auto& iface : ifaces) {
            if (iface.kind != STARNET_ADAPTER_LOOPBACK && iface.oper_up && iface.ipv4_addr != 0) {
                return format_ipv4(iface.ipv4_addr);
            }
        }
        return "127.0.0.1";
    };
    auto refresh_arp_radar = [this]() {
        uint32_t local_ip = 0;
        for (const auto& iface : hal_->list_interfaces()) {
            if (iface.kind != STARNET_ADAPTER_LOOPBACK && iface.oper_up && iface.ipv4_addr != 0) {
                local_ip = iface.ipv4_addr;
                break;
            }
        }
        for (const auto& row : hal_->list_arp_table()) {
            discovery_.ingest_arp_entry(row.ipv4, format_mac(row.mac), local_ip);
        }
    };
    if (verb == "lan-devices-raw") {
        refresh_arp_radar();
        auto devs = discovery_.list_all_lan_devices();
        std::ostringstream oss;
        for (const auto& d : devs) {
            oss << d.id << "|" << d.name << "|" << format_ipv4(d.ipv4) << "|"
                << d.mac << "|" << d.vendor << "|" << d.device_type << "|"
                << d.protocol << "|" << d.port << "|" << (d.can_direct_push ? 1 : 0) << "\n";
        }
        return oss.str();
    }
    if (verb == "lan-devices") {
        refresh_arp_radar();
        auto devs = discovery_.list_all_lan_devices();
        uint16_t fport = file_share_.bound_port() ? file_share_.bound_port() : cfg_.file_share_port;
        std::string lan_ip = pick_local_lan_ip();
        std::ostringstream oss;
        oss << "StarNet Universal LAN Radar (" << devs.size() << " device(s) detected)\n"
            << "  Browser Drop URL : http://" << lan_ip << ":" << fport << "/drop\n";
        if (devs.empty()) {
            oss << "  (No other LAN devices seen yet — open /drop on any phone or PC to join instantly)\n";
        } else {
            for (const auto& d : devs) {
                oss << "  [" << d.protocol << "] " << d.name
                    << "  ip=" << format_ipv4(d.ipv4)
                    << "  type=" << d.device_type
                    << (d.vendor.empty() ? "" : ("  vendor=" + d.vendor))
                    << (d.mac.empty() ? "" : ("  mac=" + d.mac))
                    << (d.can_direct_push ? "  [direct-push]" : "  [qr-drop]") << "\n";
            }
        }
        return oss.str();
    }
    if (verb == "drop-offer" || verb == "drop-offer-hex") {
        std::string target_id, raw_path;
        iss >> target_id;
        if (verb == "drop-offer-hex") {
            std::string hex_p;
            iss >> hex_p;
            raw_path = ipc_hex_decode(hex_p);
        } else {
            std::getline(iss, raw_path);
            while (!raw_path.empty() && (raw_path.front() == ' ' || raw_path.front() == '\t')) raw_path.erase(raw_path.begin());
        }
        if (target_id.empty() || raw_path.empty()) {
            return "ERR: usage: drop-offer <target_id|*> <local_file_path>\n";
        }
        auto offer = file_share_.create_drop_offer(raw_path, target_id, cfg_.node_name);
        if (!offer.has_value()) {
            return "ERR: Cannot read file for Instant Drop: " + raw_path + "\n";
        }
        uint16_t fport = file_share_.bound_port() ? file_share_.bound_port() : cfg_.file_share_port;
        std::string lan_ip = pick_local_lan_ip();
        std::string url = "http://" + lan_ip + ":" + std::to_string(fport) + "/drop/" + offer->token;
        std::string qr_url = url + "/qr.svg";
        return "OK|" + offer->token + "|" + url + "|" + qr_url + "|" + offer->file_name + "\n";
    }
    if (verb == "drop-list") {
        auto offers = file_share_.list_drop_offers();
        if (offers.empty()) return "No active Instant Drop links.\n";
        uint16_t fport = file_share_.bound_port() ? file_share_.bound_port() : cfg_.file_share_port;
        std::string lan_ip = pick_local_lan_ip();
        std::ostringstream oss;
        for (const auto& o : offers) {
            oss << "  [" << o.token << "] " << o.file_name << " (" << o.size_bytes << " bytes)"
                << "  target=" << o.target_device_id << "  downloads=" << o.downloads
                << "  url=http://" << lan_ip << ":" << fport << "/drop/" << o.token << "\n";
        }
        return oss.str();
    }
    if (verb == "drop-clear") {
        file_share_.clear_drop_offers();
        return "OK: Cleared all Instant Drop offers.\n";
    }
    if (verb == "localsend-send-hex") {
        std::string ip, port_s, hex_p;
        iss >> ip >> port_s >> hex_p;
        std::string path = ipc_hex_decode(hex_p);
        uint16_t port = static_cast<uint16_t>(std::atoi(port_s.c_str()));
        if (ip.empty() || port == 0 || path.empty()) return "ERR: invalid localsend-send-hex args\n";
        int st = 0;
        if (FileShareClient::localsend_send_file(ip, port, path, cfg_.node_name, st)) {
            return "OK: Sent via LocalSend v2 to " + ip + ":" + std::to_string(port) + "\n";
        }
        return "ERR: LocalSend transfer failed (HTTP " + std::to_string(st) + ")\n";
    }
    if (verb == "leases") {
        auto leases = dhcp_.list_leases();
        if (leases.empty()) return "No active DHCP leases.\n";
        std::ostringstream oss;
        for (const auto& l : leases) {
            oss << format_ipv4(l.ipv4) << "  mac=" << l.mac_str
                << "  host=" << (l.hostname.empty() ? "-" : l.hostname) << "\n";
        }
        return oss.str();
    }
    if (verb == "shares") {
        auto shares = file_share_.list_shares();
        if (shares.empty()) return "No exported shares.\n";
        std::ostringstream oss;
        for (const auto& s : shares) {
            oss << s.name << " -> " << s.path << (s.read_only ? " [ro]" : " [rw]") << "\n";
        }
        return oss.str();
    }
    if (verb == "share-add") {
        std::string name, path, mode;
        iss >> name >> path >> mode;
        if (name.empty() || path.empty()) return "ERR usage: share-add <name> <path> [ro|rw]\n";
        ShareFolderConfig s{name, path, (mode == "ro")};
        if (file_share_.add_share(s)) {
            smb2_.add_share(s);
            sync_discovery_advertisement();
            return "OK added share '" + name + "'\n";
        }
        return "ERR failed to add share\n";
    }
    if (verb == "portfwd-list") {
        auto rules = port_forwarder_.list_rules();
        if (rules.empty()) return "No active port-forwarding rules.\n";
        std::ostringstream oss;
        for (const auto& r : rules) {
            oss << r.id << "  bytes=" << r.bytes_forwarded << "\n";
        }
        return oss.str();
    }
    if (verb == "portfwd-add") {
        std::string proto, tip;
        uint16_t lp = 0, tp = 0;
        if (!(iss >> proto >> lp >> tip >> tp)) {
            return "ERR usage: portfwd-add <tcp|udp> <listen_port> <target_ip> <target_port>\n";
        }
        uint16_t bound = 0;
        if (port_forwarder_.add_rule(proto, lp, tip, tp, &bound)) {
            return "OK forwarding " + proto + ":" + std::to_string(bound) + " -> " + tip + ":" + std::to_string(tp) + "\n";
        }
        return "ERR failed to bind port forward rule\n";
    }
    if (verb == "portfwd-del") {
        std::string id;
        iss >> id;
        return port_forwarder_.remove_rule(id) ? "OK removed rule\n" : "ERR rule not found\n";
    }
    if (verb == "clipboard-get") {
        return file_share_.get_clipboard() + "\n";
    }
    if (verb == "clipboard-set") {
        std::string rest;
        std::getline(iss, rest);
        if (!rest.empty() && rest.front() == ' ') rest.erase(rest.begin());
        file_share_.set_clipboard(rest);
        return "OK clipboard updated (" + std::to_string(rest.size()) + " bytes)\n";
    }
    if (verb == "devices") {
        auto devs = peripherals_.list_devices();
        if (devs.empty()) return "No local shared peripherals found.\n";
        std::ostringstream oss;
        for (const auto& d : devs) {
            oss << d.id << "  name=\"" << d.name << "\"";
            if (!d.vendor_id.empty()) oss << "  vid:pid=" << d.vendor_id << ":" << d.product_id;
            oss << "  online=" << (d.online ? "yes" : "no") << "\n";
        }
        return oss.str();
    }
    if (verb == "dns") {
        auto recs = dns_.list_local_records();
        std::ostringstream oss;
        for (const auto& [name, ip] : recs) {
            oss << name << " -> " << format_ipv4(ip) << "\n";
        }
        return oss.str().empty() ? "No local DNS records.\n" : oss.str();
    }
    if (verb == "flushdns") {
        size_t cleared = dns_.flush_cache();
        bool os_ok = hal_->flush_dns_cache();
        return "OK flushed StarNet DNS cache (" + std::to_string(cleared) + " entries) & OS resolver (" +
               (os_ok ? "OK" : "skipped") + ")\n";
    }
    if (verb == "reconcile") {
        auto topo = ics_->reconcile();
        uint32_t adv_ip = (topo.wan && topo.wan->ipv4_addr != 0) ? topo.wan->ipv4_addr : topo.gateway_ip;
        win_protocols_.update_ip(adv_ip);
        peripherals_.refresh_devices();
        sync_discovery_advertisement();
        return "OK topology and peripherals reconciled.\n";
    }

    // ---- Unbreakable Wi-Fi & Win11 24H2 IPC Bypass Commands (run as LocalSystem!) ----
    if (verb == "wifi-scan-raw") {
        std::string opt;
        iss >> opt;
        if (opt == "active") {
            hal_->trigger_wifi_scan();
        }
        auto nets = hal_->scan_wifi();
        for (const auto& a : security_guard_.inspect_wifi_scan(nets)) {
            log_warn("SecurityGuard", "[" + a.kind + "] " + a.detail);
        }
        std::ostringstream oss;
        for (const auto& w : nets) {
            if (w.connected && !w.ssid.empty()) {
                std::lock_guard<std::mutex> lk(state_mu_);
                last_wifi_ssid_ = w.ssid;
            }
            oss << ipc_hex_encode(w.ssid) << "|"
                << w.signal_quality << "|"
                << w.auth << "|"
                << w.cipher << "|"
                << (w.secured ? 1 : 0) << "|"
                << (w.connected ? 1 : 0) << "|"
                << (w.has_profile ? 1 : 0) << "|"
                << w.band << "|"
                << w.channel << "|"
                << w.bssid << "\n";
        }
        return oss.str();
    }
    if (verb == "wifi-connect-hex") {
        std::string ssid_h, pass_h, auth;
        int hidden = 0;
        iss >> ssid_h >> pass_h >> auth >> hidden;
        std::string ssid = ipc_hex_decode(ssid_h);
        std::string pass = ipc_hex_decode(pass_h);
        if (auth == "-") auth.clear();
        auto r = hal_->connect_wifi(ssid, pass, auth, hidden != 0);
        if (r.ok) {
            std::lock_guard<std::mutex> lk(state_mu_);
            last_wifi_ssid_ = ssid;
        }
        return std::string(r.ok ? "OK " : "ERR ") + r.message + "\n";
    }
    if (verb == "wifi-disconnect") {
        bool ok = hal_->disconnect_wifi();
        return ok ? "OK disconnected from Wi-Fi\n" : "ERR failed to disconnect Wi-Fi\n";
    }
    if (verb == "wifi-profiles") {
        std::string opt;
        iss >> opt;
        bool keys = (opt == "keys");
        auto profs = hal_->list_wifi_profiles(keys);
        if (profs.empty()) return "No saved Wi-Fi profiles found.\n";
        std::ostringstream oss;
        for (const auto& p : profs) {
            oss << p.name << "  auth=" << (p.auth.empty() ? "-" : p.auth)
                << "  auto=" << (p.auto_connect ? "yes" : "no");
            if (keys && !p.key.empty()) oss << "  key=" << p.key;
            oss << "\n";
        }
        return oss.str();
    }
    if (verb == "wifi-forget-hex") {
        std::string ssid_h;
        iss >> ssid_h;
        std::string ssid = ipc_hex_decode(ssid_h);
        return hal_->forget_wifi_profile(ssid)
                   ? ("OK forgot Wi-Fi profile '" + ssid + "'\n")
                   : ("ERR could not delete profile '" + ssid + "'\n");
    }
    if (verb == "wifi-qr-hex") {
        std::string ssid_h;
        iss >> ssid_h;
        std::string target_ssid = ipc_hex_decode(ssid_h);
        if (target_ssid.empty()) {
            for (const auto& w : hal_->scan_wifi()) {
                if (w.connected) { target_ssid = w.ssid; break; }
            }
        }
        if (target_ssid.empty()) return "ERR no connected or specified Wi-Fi SSID\n";
        auto profs = hal_->list_wifi_profiles(true);
        for (const auto& p : profs) {
            if (p.name == target_ssid || p.ssid == target_ssid) {
                return "OK " + QrCode::format_wifi_payload(target_ssid, p.key, p.auth, false) + "\n";
            }
        }
        return "OK " + QrCode::format_wifi_payload(target_ssid, "", "OPEN", false) + "\n";
    }
    if (verb == "wifi-mode") {
        std::string m;
        iss >> m;
        if (m == "direct" || m == "ndis" || m == "1") {
            hal_->set_wifi_engine_mode(WifiEngineMode::DirectOnly);
        } else if (m == "wlanapi" || m == "2") {
            hal_->set_wifi_engine_mode(WifiEngineMode::WlanApiFirst);
        } else if (m == "auto" || m == "0") {
            hal_->set_wifi_engine_mode(WifiEngineMode::Auto);
        }
        return "OK mode=" + wifi_engine_mode_name(hal_->wifi_engine_mode()) +
               " direct_ready=" + (hal_->is_direct_wifi_available() ? "1" : "0") + "\n";
    }
    if (verb == "adapters") {
        auto ifaces = hal_->list_interfaces();
        if (ifaces.empty()) return "No network adapters detected.\n";
        std::ostringstream oss;
        for (const auto& iface : ifaces) {
            const char* kstr = "ETH";
            if (iface.kind == STARNET_ADAPTER_WIFI) kstr = "WIFI";
            else if (iface.kind == STARNET_ADAPTER_LOOPBACK) kstr = "LO";
            else if (iface.kind == STARNET_ADAPTER_VIRTUAL) kstr = "VIRT";
            else if (iface.kind == STARNET_ADAPTER_USB_RNDIS) kstr = "USB";
            oss << "[" << iface.if_index << "] " << iface.friendly_name
                << " (" << kstr << ", " << (iface.oper_up ? "UP" : "DOWN") << ")"
                << "  ip=" << format_ipv4(iface.ipv4_addr)
                << "  gw=" << (iface.ipv4_gateway ? format_ipv4(iface.ipv4_gateway) : "-")
                << "  mac=" << format_mac(iface.mac)
                << "  mtu=" << iface.mtu << "\n";
        }
        return oss.str();
    }
    if (verb == "wifi-channels") {
        auto nets = hal_->scan_wifi();
        auto rep = wifi::analyze_channel_congestion(nets);
        std::ostringstream oss;
        oss << "Recommended Cleanest Channels: 2.4GHz=Ch" << rep.best_24ghz_channel
            << "  5GHz=Ch" << rep.best_5ghz_channel
            << "  6GHz=Ch" << rep.best_6ghz_channel << "\n";
        for (const auto& c : rep.channels) {
            if (c.ap_count == 0 && !c.recommended) continue;
            oss << "  " << c.band << " Ch" << c.channel << "  APs=" << c.ap_count
                << "  congestion=" << c.score << "/100" << (c.recommended ? "  [BEST]" : "") << "\n";
        }
        return oss.str();
    }
    if (verb == "wifi-autoroam") {
        std::string opt;
        iss >> opt;
        if (opt == "on" || opt == "1") hal_->set_wifi_auto_roam(true);
        else if (opt == "off" || opt == "0") hal_->set_wifi_auto_roam(false);
        return std::string("OK auto_roam=") + (hal_->is_wifi_auto_roam() ? "ON\n" : "OFF\n");
    }
    if (verb == "wifi-pcap") {
        std::string sub, path;
        iss >> sub;
        std::getline(iss, path);
        while (!path.empty() && path.front() == ' ') path.erase(path.begin());
        if (sub == "start") {
            if (path.empty()) path = "starnet_wifi.pcap";
            bool ok = hal_->start_wifi_pcap(path);
            return ok ? ("OK PCAP capture started -> " + path + "\n") : ("ERR failed to open PCAP: " + path + "\n");
        }
        if (sub == "stop") {
            uint64_t pkts = hal_->wifi_pcap_packet_count();
            hal_->stop_wifi_pcap();
            return "OK PCAP capture stopped (packets=" + std::to_string(pkts) + ")\n";
        }
        return std::string("PCAP: ") + (hal_->is_wifi_pcap_active() ? "ACTIVE" : "IDLE") +
               "  packets=" + std::to_string(hal_->wifi_pcap_packet_count()) + "\n";
    }
    if (verb == "dnscrypt-status") {
        return dns_.encrypted_dns_status() + "\n";
    }
    if (verb == "dnscrypt-on") {
        std::string spec;
        iss >> spec;
        dns_.set_encrypted_dns(true, spec);
        return "OK " + dns_.encrypted_dns_status() + "\n";
    }
    if (verb == "dnscrypt-off") {
        dns_.set_encrypted_dns(false);
        return "OK " + dns_.encrypted_dns_status() + "\n";
    }
    if (verb == "mesh-nat") {
        std::string stun_ip = "74.125.250.129";
        uint16_t stun_port = 19302;
        iss >> stun_ip >> stun_port;
        uint16_t mport = mesh_.bound_port() ? mesh_.bound_port() : 47895;
        auto sr = MeshOverlay::discover_public_endpoint(stun_ip, stun_port, 0, 1500);
        auto topo = ics_->current_topology();
        std::string loc_ip = (topo.wan && topo.wan->ipv4_addr) ? format_ipv4(topo.wan->ipv4_addr) : "";
        bool upnp_ok = !loc_ip.empty() && MeshOverlay::upnp_request_port_mapping(mport, mport, loc_ip, "UDP", 1200);
        std::ostringstream oss;
        if (sr.ok) {
            oss << "OK STUN public=" << format_ipv4(sr.public_ip) << ":" << sr.public_port;
        } else {
            oss << "STUN unavailable (" << sr.error << ")";
        }
        oss << "  UPnP-IGD=" << (upnp_ok ? "MAPPED" : "unavailable") << "  mesh_port=" << mport << "\n";
        return oss.str();
    }
    if (verb == "wifi-takeover") {
        std::string opt;
        iss >> opt;
        bool stop_ms = (opt != "keep");
        bool ok = hal_->takeover_wifi_direct(stop_ms);
        return ok
            ? "OK StarNet Direct 802.11 takeover active (Zero MS WlanSvc dependency)\n"
            : "ERR Direct 802.11 takeover failed (requires Administrator / LocalSystem & Ndisuio)\n";
    }
    if (verb == "wifi-diag" || verb == "wifi-diag-raw") {
        auto diags = hal_->diagnose_wifi();
        std::string mode_str = wifi_engine_mode_name(hal_->wifi_engine_mode());
        if (verb == "wifi-diag-raw") {
            std::ostringstream oss;
            for (const auto& d : diags) {
                oss << d.description << "|"
                    << (d.present_in_wlanapi ? 1 : 0) << "|"
                    << d.pnp_problem_code << "|"
                    << (d.wlansvc_running ? 1 : 0) << "|"
                    << (d.radio_sw_on ? 1 : 0) << "|"
                    << (d.pnp_power_hardened ? 1 : 0) << "|"
                    << (d.location_access_denied ? 1 : 0) << "|"
                    << d.diagnosis << "|"
                    << (d.ndis_direct_available ? 1 : 0) << "|"
                    << mode_str << "\n";
            }
            return oss.str();
        }
        if (diags.empty()) return "No Wi-Fi hardware detected in Device Manager.\n";
        std::ostringstream oss;
        oss << "Wi-Fi Engine Mode : " << mode_str
            << " (Direct 802.11 NDISUIO: " << (hal_->is_direct_wifi_available() ? "READY" : "UNAVAILABLE") << ")\n";
        for (const auto& d : diags) {
            oss << "Adapter: " << d.description << "\n"
                << "  Direct 802.11   : " << (d.ndis_direct_available ? "READY (Zero MS Services)" : "NO (need Admin)") << "\n"
                << "  WlanSvc Running : " << (d.wlansvc_running ? "YES" : "NO") << "\n"
                << "  In WlanApi      : " << (d.present_in_wlanapi ? "YES" : "NO") << "\n"
                << "  PnP Problem Code: " << d.pnp_problem_code << "\n"
                << "  Radio HW / SW   : " << (d.radio_hw_on ? "ON" : "OFF") << " / " << (d.radio_sw_on ? "ON" : "OFF") << "\n"
                << "  Win11 Hardened  : " << (d.pnp_power_hardened ? "YES" : "NO") << "\n"
                << "  Diagnosis       : " << d.diagnosis << "\n";
        }
        return oss.str();
    }
    if (verb == "wifi-rescue") {
        std::string mode;
        iss >> mode;
        bool deep = (mode != "soft");
        auto rep = hal_->rescue_wifi(deep);
        std::ostringstream oss;
        oss << (rep.ok ? "OK " : "ERR ") << rep.summary << "\n";
        for (const auto& s : rep.steps) oss << "  - " << s << "\n";
        return oss.str();
    }
    if (verb == "wifi-harden") {
        std::string mode;
        iss >> mode;
        bool enable = (mode != "off" && mode != "0" && mode != "false");
        bool ok = hal_->harden_wifi_power_management(enable);
        return ok
            ? (enable ? "OK hardened Wi-Fi power management (PnPCapabilities=0x18 + WlanSvc auto-restart)\n"
                      : "OK restored original Wi-Fi power management settings\n")
            : "ERR failed to update Wi-Fi power management registry (requires Admin / LocalSystem)\n";
    }
    if (verb == "hotspot-start-hex") {
        std::string ssid_h, pass_h;
        iss >> ssid_h >> pass_h;
        bool ok = hal_->set_wifi_hotspot(true, ipc_hex_decode(ssid_h), ipc_hex_decode(pass_h));
        return ok ? "OK hotspot started\n" : "ERR failed to start hotspot\n";
    }
    if (verb == "hotspot-stop") {
        bool ok = hal_->set_wifi_hotspot(false, "", "");
        return ok ? "OK hotspot stopped\n" : "ERR failed to stop hotspot\n";
    }

    // ---- Adapter Control, Security PIN, WoL, Captive Portal & Nuclear Reset ----
    if (verb == "adapter-enable" || verb == "adapter-disable") {
        std::string name;
        std::getline(iss, name);
        while (!name.empty() && name.front() == ' ') name.erase(name.begin());
        bool ok = hal_->set_adapter_enabled(name, verb == "adapter-enable");
        return ok ? ("OK adapter '" + name + "' " + (verb == "adapter-enable" ? "enabled" : "disabled") + "\n")
                  : ("ERR failed to toggle adapter '" + name + "'\n");
    }
    if (verb == "dhcp-renew") {
        uint32_t if_idx = 0;
        iss >> if_idx;
        return hal_->renew_dhcp(if_idx, false) ? "OK DHCP lease renewed\n" : "ERR DHCP renew failed\n";
    }
    if (verb == "dns-set") {
        std::string adapter, csv;
        iss >> adapter >> csv;
        std::vector<uint32_t> ips;
        if (!csv.empty() && csv != "auto" && csv != "dhcp") {
            std::stringstream ss(csv);
            std::string item;
            while (std::getline(ss, item, ',')) {
                uint32_t ip = 0;
                if (parse_ipv4(item, ip)) ips.push_back(ip);
            }
        }
        bool ok = hal_->configure_dns_servers(adapter, ips);
        return ok ? "OK DNS updated\n" : "ERR failed to configure DNS\n";
    }
    if (verb == "net-reset") {
        dns_.flush_cache();
        return hal_->network_nuclear_reset();
    }
    if (verb == "wol") {
        std::string target;
        iss >> target;
        if (target.empty()) return "ERR usage: wol <peer_name | mac_address>\n";
        starnet_mac_t mac{};
        std::string resolved_mac = target;
        if (!parse_mac(target, mac)) {
            auto found = discovery_.lookup_known_mac(target);
            if (!found.has_value() || !parse_mac(*found, mac)) {
                return "ERR unknown peer or invalid MAC address: " + target + "\n";
            }
            resolved_mac = *found;
        }
        bool ok = hal_->send_wake_on_lan(mac);
        return ok ? ("OK sent Wake-on-LAN magic packet to " + resolved_mac + "\n")
                  : ("ERR failed to send Wake-on-LAN packet\n");
    }
    if (verb == "pin-set") {
        std::string pin;
        iss >> pin;
        file_share_.set_pairing_pin(pin);
        cfg_.pairing_pin = pin;
        return "OK LAN pairing PIN updated\n";
    }
    if (verb == "pin-clear") {
        file_share_.set_pairing_pin("");
        cfg_.pairing_pin.clear();
        return "OK LAN pairing PIN cleared (open LAN mode)\n";
    }
    if (verb == "captive-check") {
        auto url = hal_->check_captive_portal();
        if (url.has_value()) {
            return "PORTAL " + *url + "\n";
        }
        return "OK no captive portal detected\n";
    }
    if (verb == "clipboard-history") {
        auto hist = file_share_.get_clipboard_history();
        if (hist.empty()) return "Clipboard history is empty.\n";
        std::ostringstream oss;
        for (size_t i = 0; i < hist.size(); ++i) oss << (i + 1) << ". " << hist[i] << "\n";
        return oss.str();
    }
    if (verb == "adblock-status") {
        std::ostringstream oss;
        oss << "AdBlock: " << (dns_.adblock_enabled() ? "ON" : "OFF")
            << "  domains=" << dns_.blocked_domain_count()
            << "  blocked_queries=" << dns_.blocked_queries_count()
            << "  total_queries=" << dns_.total_queries_count() << "\n";
        return oss.str();
    }
    if (verb == "adblock-on") {
        dns_.set_adblock_enabled(true);
        return "OK DNS ad-blocker enabled (" + std::to_string(dns_.blocked_domain_count()) + " domains)\n";
    }
    if (verb == "adblock-off") {
        dns_.set_adblock_enabled(false);
        return "OK DNS ad-blocker disabled\n";
    }
    if (verb == "adblock-add") {
        std::string dom;
        iss >> dom;
        if (dom.empty()) return "ERR usage: adblock-add <domain>\n";
        dns_.add_blocked_domain(dom);
        return "OK blocked " + dom + "\n";
    }
    if (verb == "adblock-del") {
        std::string dom;
        iss >> dom;
        if (dom.empty()) return "ERR usage: adblock-del <domain>\n";
        dns_.remove_blocked_domain(dom);
        return "OK unblocked " + dom + "\n";
    }
    if (verb == "adblock-load") {
        std::string path;
        std::getline(iss, path);
        while (!path.empty() && path.front() == ' ') path.erase(path.begin());
        size_t added = dns_.load_blocklist_file(path);
        return "OK loaded " + std::to_string(added) + " domains from " + path + "\n";
    }
    if (verb == "adblock-log") {
        auto log = dns_.recent_queries();
        if (log.empty()) return "No recent DNS queries.\n";
        std::ostringstream oss;
        for (const auto& q : log) {
            oss << (q.blocked ? "[BLOCKED] " : "[ALLOW]   ") << q.domain << " (type=" << q.qtype << ")\n";
        }
        return oss.str();
    }
    if (verb == "mesh-status") {
        auto peers = mesh_.list_peers();
        std::ostringstream oss;
        oss << "Mesh: " << (mesh_.is_running() ? ("UDP:" + std::to_string(mesh_.bound_port())) : "standby")
            << "  pubkey=" << mesh_.public_key_hex() << "\n";
        for (const auto& p : peers) {
            oss << "  peer " << p.name << "  ep=" << p.endpoint_ip << ":" << p.endpoint_port
                << "  rx=" << p.rx_packets << "  tx=" << p.tx_packets << "\n";
        }
        return oss.str();
    }
    if (verb == "mesh-start") {
        uint16_t port = 47895;
        iss >> port;
        return mesh_.start(port) ? ("OK mesh started on UDP:" + std::to_string(mesh_.bound_port()) + "\n")
                                 : "ERR failed to start mesh\n";
    }
    if (verb == "mesh-add") {
        std::string name, ip, pub;
        uint16_t port = 47895;
        if (!(iss >> name >> ip >> port >> pub)) return "ERR usage: mesh-add <name> <ip> <port> <pubkey_hex>\n";
        return mesh_.add_peer(name, ip, port, pub) ? ("OK added mesh peer " + name + "\n") : "ERR invalid peer/key\n";
    }
    if (verb == "wifi-test-hardware") {
        auto rows = hal_->test_wifi_hardware();
        std::ostringstream oss;
        int passed = 0;
        for (const auto& r : rows) {
            if (r.passed) ++passed;
            oss << "[" << (r.passed ? "PASS" : "FAIL") << "] " << r.layer << " — " << r.detail << "\n";
        }
        oss << "Summary: " << passed << "/" << rows.size() << " layer(s) ready.\n";
        return oss.str();
    }
    if (verb == "wifi-connect-eap-hex") {
        std::string ssid_h, user_h, pass_h, eap = "PEAP", ca = "-", auth = "WPA2";
        int hidden = 0;
        iss >> ssid_h >> user_h >> pass_h >> eap >> ca >> auth >> hidden;
        WifiEnterpriseSpec spec{};
        spec.ssid = ipc_hex_decode(ssid_h);
        spec.username = ipc_hex_decode(user_h);
        spec.password = ipc_hex_decode(pass_h);
        spec.eap_method = (eap == "-" || eap.empty()) ? "PEAP" : eap;
        spec.ca_thumbprint = (ca == "-") ? "" : ca;
        spec.auth = (auth == "-" || auth.empty()) ? "WPA2" : auth;
        spec.hidden = (hidden != 0);
        auto r = hal_->connect_wifi_enterprise(spec);
        return std::string(r.ok ? "OK " : "ERR ") + r.message + "\n";
    }
    if (verb == "security-status" || verb == "security-alerts") {
        auto alerts = security_guard_.recent_alerts(32);
        std::ostringstream oss;
        oss << "SecurityGuard: ACTIVE (Rogue AP / Evil-Twin + Gateway ARP Spoof Guard)  alerts=" << alerts.size() << "\n";
        for (const auto& a : alerts) {
            oss << "  [" << a.severity << "] " << a.kind << " (" << a.target << "): " << a.detail << "\n";
        }
        if (alerts.empty()) oss << "  No security anomalies detected.\n";
        return oss.str();
    }
    if (verb == "security-clear") {
        security_guard_.clear_alerts();
        return "OK security alerts cleared\n";
    }
    if (verb == "dns-map") {
        std::string fqdn, ip;
        if (!(iss >> fqdn >> ip)) return "ERR usage: dns-map <fqdn> <ipv4_or_ipv6>\n";
        return dns_.set_custom_record(fqdn, ip) ? ("OK mapped " + fqdn + " -> " + ip + "\n")
                                                : ("ERR invalid IP address '" + ip + "'\n");
    }
    if (verb == "dns-unmap") {
        std::string fqdn;
        if (!(iss >> fqdn)) return "ERR usage: dns-unmap <fqdn>\n";
        dns_.remove_local_record(fqdn);
        return "OK removed DNS mapping for " + fqdn + "\n";
    }
    if (verb == "dns-list") {
        auto v4 = dns_.list_local_records();
        auto v6 = dns_.list_local_ipv6_records();
        std::ostringstream oss;
        oss << "Local DNS Records (" << v4.size() << " A, " << v6.size() << " AAAA):\n";
        for (const auto& [name, ip] : v4) {
            oss << "  A    " << name << " -> " << format_ipv4(ip) << "\n";
        }
        for (const auto& [name, ip6] : v6) {
            oss << "  AAAA " << name << " -> " << ip6 << "\n";
        }
        return oss.str();
    }
    if (verb == "adblock-allow") {
        std::string dom;
        iss >> dom;
        if (dom.empty()) return "ERR usage: adblock-allow <domain>\n";
        dns_.add_allowed_domain(dom);
        return "OK allowlisted " + dom + "\n";
    }
    if (verb == "adblock-deny") {
        std::string dom;
        iss >> dom;
        if (dom.empty()) return "ERR usage: adblock-deny <domain>\n";
        dns_.add_blocked_domain(dom);
        return "OK denylisted " + dom + "\n";
    }
    if (verb == "mesh-socks5") {
        uint16_t lport = 0;
        std::string peer;
        if (!(iss >> lport >> peer)) return "ERR usage: mesh-socks5 <local_port> <exit_peer>\n";
        if (!mesh_.is_running()) mesh_.start(47895);
        uint16_t bp = mesh_.start_socks5_exit(lport, peer);
        return bp ? ("OK Mesh SOCKS5 exit proxy listening on 127.0.0.1:" + std::to_string(bp) + " -> " + peer + "\n")
                  : "ERR failed to start Mesh SOCKS5 exit proxy\n";
    }
    if (verb == "mesh-tunnel") {
        uint16_t lport = 0, rport = 0;
        std::string peer, rhost;
        if (!(iss >> lport >> peer >> rhost >> rport)) {
            return "ERR usage: mesh-tunnel <local_port> <peer> <remote_host> <remote_port>\n";
        }
        if (!mesh_.is_running()) mesh_.start(47895);
        uint16_t bp = mesh_.start_tcp_tunnel(lport, peer, rhost, rport);
        return bp ? ("OK Mesh TCP tunnel 127.0.0.1:" + std::to_string(bp) + " -> " + peer + "/" + rhost + ":" + std::to_string(rport) + "\n")
                  : "ERR failed to start Mesh TCP tunnel\n";
    }
    if (verb == "mesh-punch") {
        std::string mode;
        iss >> mode;
        bool on = (mode != "off" && mode != "0" && mode != "false");
        if (on && !mesh_.is_running()) mesh_.start(47895);
        mesh_.enable_hole_punching(on);
        return std::string("OK Mesh UDP hole-punching keepalives ") + (on ? "ON\n" : "OFF\n");
    }
    if (verb == "mesh-relay") {
        std::string peer;
        iss >> peer;
        mesh_.set_relay_peer(peer == "none" ? "" : peer);
        return "OK Mesh relay peer=" + (mesh_.relay_peer().empty() ? "(none)" : mesh_.relay_peer()) + "\n";
    }
    if (verb == "kvm-start") {
        uint16_t port = 47894;
        iss >> port;
        return kvm_.start(port) ? ("OK Software KVM listening on TCP:" + std::to_string(kvm_.bound_port()) + "\n")
                                : "ERR failed to start Software KVM\n";
    }
    if (verb == "kvm-status") {
        return std::string("KVM: ") + (kvm_.is_running() ? ("TCP:" + std::to_string(kvm_.bound_port())) : "standby") +
               "  events=" + std::to_string(kvm_.received_events()) + "\n";
    }
    return "ERR unknown command: " + verb + "\n";
}

#ifdef _WIN32
namespace {
constexpr const wchar_t* kServiceName = L"StarNetService";
constexpr const wchar_t* kServiceDisplay = L"StarNet Automatic Networking & Device Sharing Stack";

SERVICE_STATUS_HANDLE g_svc_status_handle = nullptr;
HANDLE g_svc_stop_event = nullptr;
ServiceHost* g_active_host = nullptr;
Config g_svc_config;

std::wstring to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring w(static_cast<size_t>(n - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

void report_svc_status(DWORD state, DWORD win32_exit = NO_ERROR, DWORD wait_hint = 0) {
    if (!g_svc_status_handle) return;
    SERVICE_STATUS st{};
    st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    st.dwCurrentState = state;
    st.dwControlsAccepted = (state == SERVICE_RUNNING)
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_POWEREVENT)
        : 0;
    st.dwWin32ExitCode = win32_exit;
    st.dwWaitHint = wait_hint;
    SetServiceStatus(g_svc_status_handle, &st);
}

DWORD WINAPI svc_ctrl_handler_ex(DWORD ctrl, DWORD event_type, LPVOID /*event_data*/, LPVOID /*ctx*/) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        report_svc_status(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        if (g_svc_stop_event) SetEvent(g_svc_stop_event);
        return NO_ERROR;
    }
    if (ctrl == SERVICE_CONTROL_POWEREVENT) {
        if (event_type == PBT_APMRESUMEAUTOMATIC || event_type == PBT_APMRESUMESUSPEND) {
            if (g_active_host) g_active_host->on_system_resume();
        }
        return NO_ERROR;
    }
    if (ctrl == SERVICE_CONTROL_INTERROGATE) {
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

void WINAPI svc_main(DWORD /*argc*/, LPWSTR* /*argv*/) {
    g_svc_status_handle = RegisterServiceCtrlHandlerExW(kServiceName, svc_ctrl_handler_ex, nullptr);
    if (!g_svc_status_handle) return;

    report_svc_status(SERVICE_START_PENDING, NO_ERROR, 5000);
    g_svc_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    ServiceHost host;
    g_active_host = &host;
    host.start(g_svc_config);
    report_svc_status(SERVICE_RUNNING);

    if (g_svc_stop_event) {
        WaitForSingleObject(g_svc_stop_event, INFINITE);
        CloseHandle(g_svc_stop_event);
        g_svc_stop_event = nullptr;
    }

    g_active_host = nullptr;
    host.stop();
    report_svc_status(SERVICE_STOPPED);
}
} // namespace

bool ServiceHost::install_windows_service(const std::string& exe_path, const std::string& config_path) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) return false;

    std::wstring bin_path = L"\"" + to_wide(exe_path) + L"\"";
    if (!config_path.empty()) {
        bin_path += L" --config \"" + to_wide(config_path) + L"\"";
    }

    SC_HANDLE svc = CreateServiceW(
        scm, kServiceName, kServiceDisplay, SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        bin_path.c_str(), nullptr, nullptr, L"Tcpip\0Dhcp\0", nullptr, nullptr);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = OpenServiceW(scm, kServiceName, SERVICE_CHANGE_CONFIG);
        if (svc) {
            ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
                                 bin_path.c_str(), nullptr, nullptr, L"Tcpip\0Dhcp\0", nullptr, nullptr,
                                 kServiceDisplay);
        }
    }
    bool ok = (svc != nullptr);
    if (svc) {
        SERVICE_DESCRIPTIONW desc{};
        wchar_t text[] = L"Drop-in Windows networking, automatic ICS/NAT/DHCP/DNS, Unbreakable Wi-Fi rescue, and zero-config file/peripheral sharing stack.";
        desc.lpDescription = text;
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return ok;
}

bool ServiceHost::uninstall_windows_service() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_STATUS st{};
    ControlService(svc, SERVICE_CONTROL_STOP, &st);
    BOOL ok = DeleteService(svc);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
}

bool ServiceHost::start_windows_service() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_START);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }
    BOOL ok = StartServiceW(svc, 0, nullptr);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
}

bool ServiceHost::stop_windows_service() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP);
    if (!svc) {
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_STATUS st{};
    BOOL ok = ControlService(svc, SERVICE_CONTROL_STOP, &st);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
}

int ServiceHost::run_as_windows_service(const Config& cfg) {
    g_svc_config = cfg;
    wchar_t name_buf[64];
    wcsncpy(name_buf, kServiceName, 63);
    name_buf[63] = L'\0';
    SERVICE_TABLE_ENTRYW table[] = {
        {name_buf, svc_main},
        {nullptr, nullptr}
    };
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}
#endif

} // namespace starnet
