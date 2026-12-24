#include "starnet/net_hal.hpp"
#include "starnet/socket_util.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <sstream>

namespace starnet {

namespace {

std::string xml_escape_wlan(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&apos;"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

std::string to_hex_upper(const std::string& s) {
    static const char* kHex = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 2);
    for (unsigned char c : s) {
        out.push_back(kHex[(c >> 4) & 0xF]);
        out.push_back(kHex[c & 0xF]);
    }
    return out;
}

} // namespace

std::string build_wlan_profile_xml(const std::string& ssid,
                                   const std::string& passphrase,
                                   const std::string& auth_hint,
                                   bool hidden) {
    std::string auth_up = auth_hint;
    std::transform(auth_up.begin(), auth_up.end(), auth_up.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });

    std::string xml_auth = "WPA2PSK";
    std::string xml_enc = "AES";
    bool open_net = passphrase.empty() || auth_up == "OPEN" || auth_up == "NONE";
    if (open_net) {
        xml_auth = "open";
        xml_enc = "none";
    } else if (auth_up.find("WPA3") != std::string::npos || auth_up.find("SAE") != std::string::npos) {
        xml_auth = "WPA3SAE";
        xml_enc = "AES";
    } else if (auth_up == "WPA-PSK" || auth_up == "WPAPSK" || auth_up == "WPA") {
        xml_auth = "WPAPSK";
        xml_enc = "TKIP";
    }

    std::ostringstream xml;
    xml << "<?xml version=\"1.0\"?>\n"
        << "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\n"
        << "  <name>" << xml_escape_wlan(ssid) << "</name>\n"
        << "  <SSIDConfig>\n"
        << "    <SSID>\n"
        << "      <hex>" << to_hex_upper(ssid) << "</hex>\n"
        << "      <name>" << xml_escape_wlan(ssid) << "</name>\n"
        << "    </SSID>\n";
    if (hidden) {
        xml << "    <nonBroadcast>true</nonBroadcast>\n";
    }
    xml << "  </SSIDConfig>\n"
        << "  <connectionType>ESS</connectionType>\n"
        << "  <connectionMode>auto</connectionMode>\n"
        << "  <MSM>\n"
        << "    <security>\n"
        << "      <authEncryption>\n"
        << "        <authentication>" << xml_auth << "</authentication>\n"
        << "        <encryption>" << xml_enc << "</encryption>\n"
        << "        <useOneX>false</useOneX>\n"
        << "      </authEncryption>\n";
    if (!open_net) {
        xml << "      <sharedKey>\n"
            << "        <keyType>passPhrase</keyType>\n"
            << "        <protected>false</protected>\n"
            << "        <keyMaterial>" << xml_escape_wlan(passphrase) << "</keyMaterial>\n"
            << "      </sharedKey>\n";
    }
    xml << "    </security>\n"
        << "  </MSM>\n"
        << "</WLANProfile>";
    return xml.str();
}

bool INetHal::send_wake_on_lan(const starnet_mac_t& mac, uint32_t broadcast_ip) {
    // Standard AMD Magic Packet: 6 bytes of 0xFF followed by 16 repetitions of 6-byte MAC (102 bytes)
    uint8_t magic[102];
    std::memset(magic, 0xFF, 6);
    for (int i = 0; i < 16; ++i) {
        std::memcpy(magic + 6 + i * 6, mac.bytes, 6);
    }

    UniqueSocket sock = create_udp_socket(0, true);
    if (!sock.valid()) return false;

    auto send_to_ip = [&](uint32_t ip_host, uint16_t port) {
        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(port);
        dst.sin_addr.s_addr = htonl(ip_host);
        return sendto(sock.get(), reinterpret_cast<const char*>(magic), sizeof(magic), 0,
                      reinterpret_cast<const sockaddr*>(&dst), sizeof(dst)) == static_cast<int>(sizeof(magic));
    };

    bool ok = send_to_ip(broadcast_ip, 9);
    send_to_ip(broadcast_ip, 7);

    // Also broadcast on every active local IPv4 subnet directed broadcast address
    for (const auto& iface : list_interfaces()) {
        if (iface.kind == STARNET_ADAPTER_LOOPBACK || !iface.oper_up || iface.ipv4_addr == 0 || iface.ipv4_mask == 0) {
            continue;
        }
        uint32_t bcast = (iface.ipv4_addr & iface.ipv4_mask) | (~iface.ipv4_mask);
        if (bcast != broadcast_ip) {
            if (send_to_ip(bcast, 9)) ok = true;
        }
    }
    return ok;
}

std::optional<std::string> INetHal::check_captive_portal() {
    // Probe well-known lightweight HTTP 204 endpoint by IP/host using pure TCP sockets
    // 142.250.190.78 -> connectivitycheck.gstatic.com/generate_204 (or msftconnecttest fallback)
    auto probe = [](const std::string& host_or_ip, const std::string& host_hdr, const std::string& path)
        -> std::pair<int, std::string> {
        auto sock = tcp_connect(host_or_ip, 80, 2500);
        if (!sock.valid()) return {-1, ""};
        set_socket_recv_timeout(sock.get(), 2500);
        std::string req = "GET " + path + " HTTP/1.1\r\nHost: " + host_hdr +
                          "\r\nUser-Agent: StarNet/" + STARNET_VERSION_STR +
                          "\r\nConnection: close\r\n\r\n";
        if (!send_all(sock.get(), req.data(), req.size())) return {-1, ""};
        char buf[2048]{};
#ifdef _WIN32
        int n = recv(sock.get(), buf, sizeof(buf) - 1, 0);
#else
        ssize_t n = recv(sock.get(), buf, sizeof(buf) - 1, 0);
#endif
        if (n <= 0) return {-1, ""};
        std::string resp(buf, static_cast<size_t>(n));
        int status = 0;
        {
            std::istringstream iss(resp);
            std::string ver;
            iss >> ver >> status;
        }
        std::string location;
        std::istringstream lines(resp);
        std::string line;
        while (std::getline(lines, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            std::string low = line;
            std::transform(low.begin(), low.end(), low.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            if (low.rfind("location:", 0) == 0) {
                location = line.substr(9);
                while (!location.empty() && location.front() == ' ') location.erase(location.begin());
                break;
            }
        }
        return {status, location};
    };

    // Resolve or probe connectivitycheck.gstatic.com directly
    auto [st, loc] = probe("connectivitycheck.gstatic.com", "connectivitycheck.gstatic.com", "/generate_204");
    if (st == 204) return std::nullopt; // Clean open internet!
    if (st >= 300 && st < 400 && !loc.empty()) return loc;
    if (st == 200) return std::string("http://connectivitycheck.gstatic.com/generate_204");
    return std::nullopt;
}

} // namespace starnet
