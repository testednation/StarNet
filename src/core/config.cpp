#include "starnet/config.hpp"
#include "starnet/wifi_crypto.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace starnet {

namespace {

std::string trim(std::string s) {
    auto not_space = [](unsigned char c) { return !std::isspace(c); };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
    s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
    return s;
}

std::string get_default_hostname() {
#ifdef _WIN32
    char buf[256] = {};
    DWORD sz = sizeof(buf) - 1;
    if (GetComputerNameA(buf, &sz) && sz > 0) {
        return std::string(buf, sz);
    }
#else
    char buf[256] = {};
    if (gethostname(buf, sizeof(buf) - 1) == 0 && buf[0] != '\0') {
        return std::string(buf);
    }
#endif
    return "starnet-node";
}

bool parse_bool(const std::string& v) {
    std::string lower = v;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return lower == "1" || lower == "true" || lower == "yes" || lower == "on";
}

std::vector<std::string> split_csv(const std::string& v) {
    std::vector<std::string> out;
    std::stringstream ss(v);
    std::string item;
    while (std::getline(ss, item, ',')) {
        item = trim(item);
        if (!item.empty()) {
            out.push_back(item);
        }
    }
    return out;
}

} // namespace

Config Config::load_default() {
    Config cfg;
    cfg.node_name = get_default_hostname();
#ifdef _WIN32
    cfg.ipc_endpoint = R"(\\.\pipe\StarNetControl)";
    const char* pub = std::getenv("PUBLIC");
    const char* all_users = std::getenv("ALLUSERSPROFILE");
    std::string default_share = R"(C:\StarNetShare)";
    if (pub && pub[0] != '\0') {
        default_share = std::string(pub) + R"(\StarNetShare)";
    } else if (all_users && all_users[0] != '\0') {
        default_share = std::string(all_users) + R"(\Documents\StarNetShare)";
    }
    cfg.shares.push_back({"Public", default_share, false});
#else
    cfg.ipc_endpoint = "/tmp/starnetd.sock";
    cfg.shares.push_back({"Public", "/tmp/starnet-share", false});
#endif
    return cfg;
}

Config Config::load_from_file(const std::string& path) {
    Config cfg = load_default();
    std::ifstream in(path);
    if (!in.is_open()) {
        return cfg;
    }

    bool custom_shares_seen = false;
    std::string line;
    while (std::getline(in, line)) {
        auto comment = line.find('#');
        if (comment != std::string::npos) line.erase(comment);
        auto semi = line.find(';');
        if (semi != std::string::npos) line.erase(semi);
        line = trim(line);
        if (line.empty() || line.front() == '[') continue;

        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim(line.substr(0, eq));
        std::string val = trim(line.substr(eq + 1));

        if (key == "node_name") cfg.node_name = val;
        else if (key == "domain") cfg.domain = val;
        else if (key == "log_file") cfg.log_file = val;
        else if (key == "log_level") cfg.log_level = val;
        else if (key == "auto_ics") cfg.auto_ics = parse_bool(val);
        else if (key == "wan_interface") cfg.wan_interface = val;
        else if (key == "lan_interfaces") cfg.lan_interfaces = split_csv(val);
        else if (key == "lan_subnet") cfg.lan_subnet = val;
        else if (key == "lan_gateway_ip") cfg.lan_gateway_ip = val;
        else if (key == "dhcp_pool_start") cfg.dhcp_pool_start = val;
        else if (key == "dhcp_pool_end") cfg.dhcp_pool_end = val;
        else if (key == "dhcp_lease_seconds") cfg.dhcp_lease_seconds = static_cast<uint32_t>(std::stoul(val));
        else if (key == "dhcp_port") cfg.dhcp_port = static_cast<uint16_t>(std::stoul(val));
        else if (key == "enable_dns") cfg.enable_dns = parse_bool(val);
        else if (key == "dns_port") cfg.dns_port = static_cast<uint16_t>(std::stoul(val));
        else if (key == "upstream_dns") cfg.upstream_dns = split_csv(val);
        else if (key == "enable_discovery") cfg.enable_discovery = parse_bool(val);
        else if (key == "discovery_port") cfg.discovery_port = static_cast<uint16_t>(std::stoul(val));
        else if (key == "mdns_port") cfg.mdns_port = static_cast<uint16_t>(std::stoul(val));
        else if (key == "discovery_interval_ms") cfg.discovery_interval_ms = static_cast<uint32_t>(std::stoul(val));
        else if (key == "peer_timeout_ms") cfg.peer_timeout_ms = static_cast<uint32_t>(std::stoul(val));
        else if (key == "enable_file_sharing") cfg.enable_file_sharing = parse_bool(val);
        else if (key == "file_share_port") cfg.file_share_port = static_cast<uint16_t>(std::stoul(val));
        else if (key == "enable_smb2") cfg.enable_smb2 = parse_bool(val);
        else if (key == "smb2_port") cfg.smb2_port = static_cast<uint16_t>(std::stoul(val));
        else if (key == "workgroup") cfg.workgroup = val;
        else if (key == "enable_gateway_proxy") cfg.enable_gateway_proxy = parse_bool(val);
        else if (key == "gateway_proxy_port") cfg.gateway_proxy_port = static_cast<uint16_t>(std::stoul(val));
        else if (key == "enable_win_protocols") cfg.enable_win_protocols = parse_bool(val);
        else if (key == "enable_peripheral_sharing") cfg.enable_peripheral_sharing = parse_bool(val);
        else if (key == "peripheral_port") cfg.peripheral_port = static_cast<uint16_t>(std::stoul(val));
        else if (key == "raw_print_port") cfg.raw_print_port = static_cast<uint16_t>(std::stoul(val));
        else if (key == "auto_share_printers") cfg.auto_share_printers = parse_bool(val);
        else if (key == "auto_share_serial") cfg.auto_share_serial = parse_bool(val);
        else if (key == "auto_share_usb") cfg.auto_share_usb = parse_bool(val);
        else if (key == "pairing_pin") cfg.pairing_pin = val;
        else if (key == "wifi_auto_rescue") cfg.wifi_auto_rescue = parse_bool(val);
        else if (key == "auto_wan_failover") cfg.auto_wan_failover = parse_bool(val);
        else if (key == "last_wifi_ssid") cfg.last_wifi_ssid = val;
        else if (key == "flyout_hotkey") cfg.flyout_hotkey = val;
        else if (key == "theme_mode") cfg.theme_mode = val;
        else if (key == "compact_flyout") cfg.compact_flyout = parse_bool(val);
        else if (key == "hotspot_ssid") cfg.hotspot_ssid = val;
        else if (key == "hotspot_pass") cfg.hotspot_pass = val;
        else if (key == "dns_map") {
            auto bar = val.find('|');
            if (bar != std::string::npos) {
                std::string dom = trim(val.substr(0, bar));
                std::string ip = trim(val.substr(bar + 1));
                if (!dom.empty() && !ip.empty()) cfg.custom_dns_records.push_back({dom, ip});
            }
        }
        else if (key == "ipc_endpoint") cfg.ipc_endpoint = val;
        else if (key == "share") {
            // Format: name|path|ro_or_rw
            if (!custom_shares_seen) {
                cfg.shares.clear();
                custom_shares_seen = true;
            }
            auto p1 = val.find('|');
            if (p1 != std::string::npos) {
                ShareFolderConfig s;
                s.name = trim(val.substr(0, p1));
                auto rest = val.substr(p1 + 1);
                auto p2 = rest.find('|');
                if (p2 != std::string::npos) {
                    s.path = trim(rest.substr(0, p2));
                    s.read_only = (trim(rest.substr(p2 + 1)) == "ro");
                } else {
                    s.path = trim(rest);
                }
                if (!s.name.empty() && !s.path.empty()) {
                    cfg.shares.push_back(std::move(s));
                }
            }
        }
    }
    return cfg;
}

bool Config::save_to_file(const std::string& path) const {
    std::ofstream out(path);
    if (!out.is_open()) return false;

    out << "# StarNet Configuration\n";
    out << "node_name = " << node_name << "\n";
    out << "domain = " << domain << "\n";
    if (!log_file.empty()) out << "log_file = " << log_file << "\n";
    out << "log_level = " << log_level << "\n\n";

    out << "[ics]\n";
    out << "auto_ics = " << (auto_ics ? "true" : "false") << "\n";
    if (!wan_interface.empty()) out << "wan_interface = " << wan_interface << "\n";
    out << "lan_subnet = " << lan_subnet << "\n";
    out << "lan_gateway_ip = " << lan_gateway_ip << "\n";
    out << "dhcp_pool_start = " << dhcp_pool_start << "\n";
    out << "dhcp_pool_end = " << dhcp_pool_end << "\n";
    out << "dhcp_lease_seconds = " << dhcp_lease_seconds << "\n";
    out << "dhcp_port = " << dhcp_port << "\n\n";

    out << "[dns]\n";
    out << "enable_dns = " << (enable_dns ? "true" : "false") << "\n";
    out << "dns_port = " << dns_port << "\n";
    out << "upstream_dns = ";
    for (size_t i = 0; i < upstream_dns.size(); ++i) {
        if (i > 0) out << ",";
        out << upstream_dns[i];
    }
    out << "\n";
    for (const auto& [dom, ip] : custom_dns_records) {
        out << "dns_map = " << dom << "|" << ip << "\n";
    }
    out << "\n";

    out << "[discovery]\n";
    out << "enable_discovery = " << (enable_discovery ? "true" : "false") << "\n";
    out << "discovery_port = " << discovery_port << "\n";
    out << "mdns_port = " << mdns_port << "\n";
    out << "discovery_interval_ms = " << discovery_interval_ms << "\n";
    out << "peer_timeout_ms = " << peer_timeout_ms << "\n\n";

    out << "[sharing]\n";
    out << "enable_file_sharing = " << (enable_file_sharing ? "true" : "false") << "\n";
    out << "file_share_port = " << file_share_port << "\n";
    for (const auto& s : shares) {
        out << "share = " << s.name << "|" << s.path << "|" << (s.read_only ? "ro" : "rw") << "\n";
    }
    out << "\n[peripherals]\n";
    out << "enable_peripheral_sharing = " << (enable_peripheral_sharing ? "true" : "false") << "\n";
    out << "peripheral_port = " << peripheral_port << "\n";
    out << "raw_print_port = " << raw_print_port << "\n";
    out << "auto_share_printers = " << (auto_share_printers ? "true" : "false") << "\n";
    out << "auto_share_serial = " << (auto_share_serial ? "true" : "false") << "\n";
    out << "auto_share_usb = " << (auto_share_usb ? "true" : "false") << "\n\n";
    out << "[resilience]\n";
    if (!pairing_pin.empty()) out << "pairing_pin = " << pairing_pin << "\n";
    out << "wifi_auto_rescue = " << (wifi_auto_rescue ? "true" : "false") << "\n";
    out << "auto_wan_failover = " << (auto_wan_failover ? "true" : "false") << "\n";
    if (!last_wifi_ssid.empty()) out << "last_wifi_ssid = " << last_wifi_ssid << "\n";
    out << "\n[ui]\n";
    out << "flyout_hotkey = " << flyout_hotkey << "\n";
    out << "theme_mode = " << theme_mode << "\n";
    out << "compact_flyout = " << (compact_flyout ? "true" : "false") << "\n";
    out << "hotspot_ssid = " << hotspot_ssid << "\n";
    out << "hotspot_pass = " << hotspot_pass << "\n";
    return true;
}

int compare_semver(const std::string& a, const std::string& b) {
    auto parse_parts = [](const std::string& s) {
        int p[3]{0, 0, 0};
        size_t i = 0;
        while (i < s.size() && (s[i] == 'v' || s[i] == 'V' || s[i] == ' ')) ++i;
        for (int idx = 0; idx < 3 && i < s.size(); ++idx) {
            int val = 0;
            while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
                val = val * 10 + (s[i] - '0');
                ++i;
            }
            p[idx] = val;
            if (i < s.size() && s[i] == '.') ++i;
            else break;
        }
        return std::array<int, 3>{p[0], p[1], p[2]};
    };
    auto pa = parse_parts(a);
    auto pb = parse_parts(b);
    for (int i = 0; i < 3; ++i) {
        if (pa[i] != pb[i]) return (pa[i] < pb[i]) ? -1 : 1;
    }
    return 0;
}

bool verify_sha256_sums_entry(const std::string& sha256sums_text,
                              const std::string& filename,
                              const uint8_t* data, size_t len) {
    if (!data || filename.empty()) return false;
    auto digest = wifi::sha256(data, len);
    static const char* kHex = "0123456789abcdef";
    std::string actual;
    actual.reserve(64);
    for (uint8_t b : digest) {
        actual.push_back(kHex[(b >> 4) & 0xF]);
        actual.push_back(kHex[b & 0xF]);
    }
    std::istringstream iss(sha256sums_text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::istringstream ls(line);
        std::string hash, name;
        if (!(ls >> hash >> name)) continue;
        while (!name.empty() && (name.front() == '*' || name.front() == '.')) {
            if (name.front() == '*') name.erase(name.begin());
            else break;
        }
        if (name == filename) {
            std::string low = hash;
            std::transform(low.begin(), low.end(), low.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            return low == actual;
        }
    }
    return false;
}

} // namespace starnet
