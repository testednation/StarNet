#include "starnet/nat_ics_engine.hpp"
#include "starnet/log.hpp"
#include "starnet/socket_util.hpp"

#include <algorithm>

namespace starnet {

NatSessionTable::NatSessionTable(uint16_t port_min, uint16_t port_max)
    : port_min_(port_min), port_max_(port_max), next_port_(port_min) {}

NatMapping NatSessionTable::translate_outbound(const NatFlowKey& key, uint32_t external_ip) {
    std::lock_guard<std::mutex> lk(mu_);
    auto now = std::chrono::steady_clock::now();
    auto it = outbound_.find(key);
    if (it != outbound_.end()) {
        it->second.last_seen = now;
        return it->second;
    }

    uint16_t chosen = 0;
    uint32_t span = static_cast<uint32_t>(port_max_ - port_min_ + 1);
    for (uint32_t i = 0; i < span; ++i) {
        uint16_t cand = static_cast<uint16_t>(port_min_ + ((next_port_ - port_min_ + i) % span));
        uint32_t idx = (static_cast<uint32_t>(key.protocol) << 16) | cand;
        if (inbound_index_.find(idx) == inbound_index_.end()) {
            chosen = cand;
            next_port_ = static_cast<uint16_t>(port_min_ + ((cand - port_min_ + 1) % span));
            break;
        }
    }
    if (chosen == 0) {
        chosen = next_port_;
    }

    NatMapping m;
    m.key = key;
    m.external_ip = external_ip;
    m.external_port = chosen;
    m.last_seen = now;
    outbound_[key] = m;
    inbound_index_[(static_cast<uint32_t>(key.protocol) << 16) | chosen] = key;
    return m;
}

std::optional<NatMapping> NatSessionTable::lookup_inbound(uint8_t protocol, uint16_t external_port,
                                                          uint32_t remote_ip, uint16_t remote_port) {
    std::lock_guard<std::mutex> lk(mu_);
    uint32_t idx = (static_cast<uint32_t>(protocol) << 16) | external_port;
    auto iit = inbound_index_.find(idx);
    if (iit == inbound_index_.end()) return std::nullopt;

    auto oit = outbound_.find(iit->second);
    if (oit == outbound_.end()) return std::nullopt;

    // Symmetric/endpoint-restricted check
    if (oit->second.key.remote_ip != 0 && oit->second.key.remote_ip != remote_ip) {
        return std::nullopt;
    }
    if (oit->second.key.remote_port != 0 && oit->second.key.remote_port != remote_port) {
        return std::nullopt;
    }
    oit->second.last_seen = std::chrono::steady_clock::now();
    return oit->second;
}

size_t NatSessionTable::purge_expired(std::chrono::seconds max_idle) {
    std::lock_guard<std::mutex> lk(mu_);
    auto now = std::chrono::steady_clock::now();
    size_t removed = 0;
    for (auto it = outbound_.begin(); it != outbound_.end(); ) {
        if (now - it->second.last_seen > max_idle) {
            uint32_t idx = (static_cast<uint32_t>(it->second.key.protocol) << 16) | it->second.external_port;
            inbound_index_.erase(idx);
            it = outbound_.erase(it);
            ++removed;
        } else {
            ++it;
        }
    }
    return removed;
}

size_t NatSessionTable::active_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return outbound_.size();
}

NatIcsEngine::NatIcsEngine(INetHal& hal, DhcpServer& dhcp, DnsForwarder& dns)
    : hal_(hal), dhcp_(dhcp), dns_(dns) {}

NatIcsEngine::~NatIcsEngine() {
    stop();
}

IcsTopology NatIcsEngine::plan_topology(const std::vector<NetworkInterface>& ifaces, const Config& cfg) {
    IcsTopology topo;
    topo.all_interfaces = ifaces;

    uint32_t net = 0, mask = 0;
    uint8_t prefix = 24;
    if (parse_cidr(cfg.lan_subnet, net, mask, prefix)) {
        topo.prefix_len = prefix;
    }
    if (!parse_ipv4(cfg.lan_gateway_ip, topo.gateway_ip)) {
        topo.gateway_ip = starnet_ipv4_make(192, 168, 137, 1);
    }

    // 1. Collect all healthy WAN upstream candidates (Ethernet, Wi-Fi, USB RNDIS tethering) ranked by metric
    std::vector<NetworkInterface> wan_candidates;
    for (const auto& iface : ifaces) {
        if (iface.kind == STARNET_ADAPTER_LOOPBACK) continue;
        if (!cfg.wan_interface.empty()) {
            if (iface.friendly_name == cfg.wan_interface || iface.name == cfg.wan_interface) {
                if (iface.oper_up && iface.ipv4_addr != 0) {
                    wan_candidates.insert(wan_candidates.begin(), iface);
                }
            } else if (iface.oper_up && iface.has_default_gateway && iface.ipv4_addr != 0) {
                wan_candidates.push_back(iface);
            }
            continue;
        }
        if (iface.oper_up && iface.has_default_gateway && iface.ipv4_addr != 0) {
            wan_candidates.push_back(iface);
        }
    }

    if (cfg.wan_interface.empty()) {
        std::sort(wan_candidates.begin(), wan_candidates.end(),
                  [](const NetworkInterface& a, const NetworkInterface& b) {
                      if (a.metric != b.metric) return a.metric < b.metric;
                      return a.if_index < b.if_index;
                  });
    } else if (wan_candidates.size() > 1) {
        std::sort(wan_candidates.begin() + 1, wan_candidates.end(),
                  [](const NetworkInterface& a, const NetworkInterface& b) {
                      if (a.metric != b.metric) return a.metric < b.metric;
                      return a.if_index < b.if_index;
                  });
    }

    if (!wan_candidates.empty()) {
        NetworkInterface w = wan_candidates[0];
        w.role = STARNET_ROLE_WAN_UPSTREAM;
        topo.wan = w;
        if (!cfg.wan_interface.empty() &&
            w.friendly_name != cfg.wan_interface && w.name != cfg.wan_interface) {
            topo.failover_active = true;
        }
        for (size_t i = 1; i < wan_candidates.size(); ++i) {
            NetworkInterface bw = wan_candidates[i];
            bw.role = STARNET_ROLE_WAN_UPSTREAM;
            topo.backup_wans.push_back(std::move(bw));
        }

        // Avoid subnet collision if upstream WAN is already on the same subnet as our LAN gateway!
        uint32_t lan_mask = starnet_prefix_to_mask(topo.prefix_len);
        if (w.ipv4_addr != 0 && (w.ipv4_addr & lan_mask) == (topo.gateway_ip & lan_mask)) {
            uint32_t cand1 = starnet_ipv4_make(192, 168, 138, 1);
            uint32_t cand2 = starnet_ipv4_make(10, 137, 1, 1);
            uint32_t wan_mask = w.ipv4_mask ? w.ipv4_mask : lan_mask;
            if ((w.ipv4_addr & wan_mask) != (cand1 & wan_mask)) {
                topo.gateway_ip = cand1;
            } else {
                topo.gateway_ip = cand2;
            }
            topo.prefix_len = 24;
        }
    }

    // 2. Pick downstream LAN interfaces to share internet to automatically
    auto is_explicit_lan = [&](const NetworkInterface& iface) {
        if (cfg.lan_interfaces.empty()) return false;
        return std::any_of(cfg.lan_interfaces.begin(), cfg.lan_interfaces.end(),
                           [&](const std::string& n) {
                               return n == iface.friendly_name || n == iface.name;
                           });
    };

    auto is_backup_wan = [&](uint32_t if_index) {
        return std::any_of(topo.backup_wans.begin(), topo.backup_wans.end(),
                           [&](const NetworkInterface& b) { return b.if_index == if_index; });
    };

    for (auto iface : ifaces) {
        if (iface.kind == STARNET_ADAPTER_LOOPBACK) continue;
        if (topo.wan.has_value() && iface.if_index == topo.wan->if_index) continue;
        if (is_backup_wan(iface.if_index) && !is_explicit_lan(iface)) continue;

        bool selected = false;
        if (!cfg.lan_interfaces.empty()) {
            selected = is_explicit_lan(iface);
        } else if (iface.oper_up) {
            // Auto-share on any active non-WAN physical / USB RNDIS / hotspot adapter without a default route
            if (!iface.has_default_gateway &&
                (iface.kind == STARNET_ADAPTER_ETHERNET ||
                 iface.kind == STARNET_ADAPTER_WIFI ||
                 iface.kind == STARNET_ADAPTER_USB_RNDIS)) {
                selected = true;
            }
        }

        if (selected) {
            iface.role = STARNET_ROLE_LAN_SHARED;
            topo.lan_shared.push_back(std::move(iface));
        }
    }

    return topo;
}

bool NatIcsEngine::start(const Config& cfg) {
    cfg_ = cfg;
    running_ = true;

    // Wire DHCP leases straight into local DNS so shared devices resolve automatically
    dhcp_.set_lease_callback([this](const DhcpLease& lease) {
        if (!lease.hostname.empty()) {
            dns_.set_local_record(lease.hostname, lease.ipv4);
        }
    });

    reconcile();

    // Watch for adapter hot-plug events (USB Ethernet, phones, Ethernet cables)
    hal_.start_interface_watcher([this]() {
        if (running_) {
            log_info("ICS", "Network interface change detected — automatically reconciling topology...");
            reconcile();
        }
    });

    return true;
}

void NatIcsEngine::stop() {
    running_ = false;
    hal_.stop_interface_watcher();
    dhcp_.stop();
    dns_.stop();
    if (cfg_.auto_ics) {
        hal_.remove_nat("StarNet-AutoICS");
    }
}

IcsTopology NatIcsEngine::reconcile() {
    auto ifaces = hal_.list_interfaces();
    auto topo = plan_topology(ifaces, cfg_);

    // Always register local node & gateway names in DNS
    uint32_t primary_ip = topo.gateway_ip;
    if (topo.wan.has_value() && topo.wan->ipv4_addr != 0) {
        primary_ip = topo.wan->ipv4_addr;
    }
    dns_.set_local_record(cfg_.node_name, primary_ip);
    dns_.set_local_record("gateway", topo.gateway_ip);

    // Start DNS forwarder if enabled
    if (cfg_.enable_dns) {
        DnsConfig dcfg;
        dcfg.listen_port = cfg_.dns_port;
        dcfg.local_domain = cfg_.domain;
        dcfg.upstreams = cfg_.upstream_dns;
        dns_.configure(dcfg);
        topo.dns_active = dns_.start();
    }

    if (cfg_.auto_ics) {
        // Ensure firewall allows ALL active StarNet TCP & UDP protocols (including SMB2, proxy, NBNS/LLMNR/WSD/SSDP)
        std::vector<uint16_t> tcp_ports = {cfg_.file_share_port, cfg_.peripheral_port, cfg_.raw_print_port};
        if (cfg_.enable_smb2) tcp_ports.push_back(cfg_.smb2_port);
        if (cfg_.enable_gateway_proxy) tcp_ports.push_back(cfg_.gateway_proxy_port);

        std::vector<uint16_t> udp_ports = {cfg_.dhcp_port, cfg_.dns_port, cfg_.discovery_port, cfg_.mdns_port};
        if (cfg_.enable_win_protocols) {
            udp_ports.push_back(cfg_.nbns_port);
            udp_ports.push_back(cfg_.llmnr_port);
            udp_ports.push_back(cfg_.wsd_port);
            udp_ports.push_back(cfg_.ssdp_port);
        }
        hal_.ensure_firewall_rules(tcp_ports, udp_ports);

        if (topo.wan.has_value()) {
            log_info("ICS", "WAN upstream detected: " + topo.wan->friendly_name +
                     " (" + format_ipv4(topo.wan->ipv4_addr) + ", gw " + format_ipv4(topo.wan->ipv4_gateway) + ")");
        } else {
            log_warn("ICS", "No active WAN default gateway detected; LAN sharing & discovery remain active");
        }

        if (!topo.lan_shared.empty()) {
            hal_.disable_legacy_windows_ics();
            hal_.enable_ip_forwarding(true);

            for (const auto& lan : topo.lan_shared) {
                log_info("ICS", "Sharing internet automatically to downstream adapter: " + lan.friendly_name +
                         " -> " + format_ipv4(topo.gateway_ip) + "/" + std::to_string(topo.prefix_len));
                hal_.configure_static_ipv4(lan.if_index, topo.gateway_ip, topo.prefix_len);
            }

            uint32_t lan_mask = starnet_prefix_to_mask(topo.prefix_len);
            uint32_t lan_net = topo.gateway_ip & lan_mask;

            NatRuleSpec nat_spec;
            nat_spec.name = "StarNet-AutoICS";
            nat_spec.internal_subnet_cidr = format_ipv4(lan_net) + "/" + std::to_string(topo.prefix_len);
            nat_spec.wan_if_index = topo.wan ? topo.wan->if_index : 0;
            nat_spec.lan_if_index = topo.lan_shared.front().if_index;
            topo.nat_active = hal_.configure_nat(nat_spec);

            // Configure and start DHCPv4 server for downstream devices (re-base pool if subnet auto-shifted)
            DhcpConfig dhcp_cfg;
            dhcp_cfg.server_ip = topo.gateway_ip;
            dhcp_cfg.gateway_ip = topo.gateway_ip;
            dhcp_cfg.dns_ip = topo.gateway_ip;
            dhcp_cfg.subnet_mask = lan_mask;
            parse_ipv4(cfg_.dhcp_pool_start, dhcp_cfg.pool_start);
            parse_ipv4(cfg_.dhcp_pool_end, dhcp_cfg.pool_end);
            if ((dhcp_cfg.pool_start & lan_mask) != lan_net || (dhcp_cfg.pool_end & lan_mask) != lan_net) {
                dhcp_cfg.pool_start = lan_net | 50u;
                dhcp_cfg.pool_end = lan_net | 240u;
            }
            dhcp_cfg.lease_seconds = cfg_.dhcp_lease_seconds;
            dhcp_cfg.listen_port = cfg_.dhcp_port;
            dhcp_cfg.domain = cfg_.domain;
            dhcp_.configure(dhcp_cfg);
            topo.dhcp_active = dhcp_.start();
        } else {
            log_info("ICS", "No secondary downstream LAN adapters currently attached (waiting for hot-plug)");
        }
    }

    std::lock_guard<std::mutex> lk(mu_);
    topology_ = topo;
    return topo;
}

IcsTopology NatIcsEngine::current_topology() const {
    std::lock_guard<std::mutex> lk(mu_);
    return topology_;
}

} // namespace starnet
