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
    if (xml_auth == "WPA3SAE") {
        xml << "      <PMKCacheMode>enabled</PMKCacheMode>\n"
            << "      <PMKCacheTTL>720</PMKCacheTTL>\n"
            << "      <PMKCacheSize>128</PMKCacheSize>\n";
    }
    xml << "    </security>\n"
        << "  </MSM>\n";
    if (xml_auth == "WPA3SAE") {
        xml << "  <MacRandomization xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v3\">\n"
            << "    <enableRandomization>false</enableRandomization>\n"
            << "  </MacRandomization>\n";
    }
    xml << "</WLANProfile>";
    return xml.str();
}

std::string build_wlan_enterprise_profile_xml(const WifiEnterpriseSpec& spec) {
    std::string auth_up = spec.auth;
    std::transform(auth_up.begin(), auth_up.end(), auth_up.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    std::string eap_up = spec.eap_method;
    std::transform(eap_up.begin(), eap_up.end(), eap_up.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });

    const std::string xml_auth = (auth_up.find("WPA3") != std::string::npos) ? "WPA3ENT192" : "WPA2";
    const bool is_ttls = (eap_up.find("TTLS") != std::string::npos);
    const int eap_type = is_ttls ? 21 : 25; // 25 = PEAP, 21 = TTLS

    std::ostringstream xml;
    xml << "<?xml version=\"1.0\"?>\n"
        << "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\n"
        << "  <name>" << xml_escape_wlan(spec.ssid) << "</name>\n"
        << "  <SSIDConfig>\n"
        << "    <SSID>\n"
        << "      <hex>" << to_hex_upper(spec.ssid) << "</hex>\n"
        << "      <name>" << xml_escape_wlan(spec.ssid) << "</name>\n"
        << "    </SSID>\n";
    if (spec.hidden) {
        xml << "    <nonBroadcast>true</nonBroadcast>\n";
    }
    xml << "  </SSIDConfig>\n"
        << "  <connectionType>ESS</connectionType>\n"
        << "  <connectionMode>auto</connectionMode>\n"
        << "  <MSM>\n"
        << "    <security>\n"
        << "      <authEncryption>\n"
        << "        <authentication>" << xml_auth << "</authentication>\n"
        << "        <encryption>AES</encryption>\n"
        << "        <useOneX>true</useOneX>\n"
        << "      </authEncryption>\n"
        << "      <PMKCacheMode>enabled</PMKCacheMode>\n"
        << "      <PMKCacheTTL>720</PMKCacheTTL>\n"
        << "      <PMKCacheSize>128</PMKCacheSize>\n"
        << "      <OneX xmlns=\"http://www.microsoft.com/networking/OneX/v1\">\n"
        << "        <authMode>user</authMode>\n"
        << "        <EAPConfig>\n"
        << "          <EapHostConfig xmlns=\"http://www.microsoft.com/provisioning/EapHostConfig\">\n"
        << "            <EapMethod>\n"
        << "              <Type xmlns=\"http://www.microsoft.com/provisioning/EapCommon\">" << eap_type << "</Type>\n"
        << "              <AuthorId xmlns=\"http://www.microsoft.com/provisioning/EapCommon\">" << (is_ttls ? 311 : 0) << "</AuthorId>\n"
        << "            </EapMethod>\n"
        << "            <Config xmlns=\"http://www.microsoft.com/provisioning/EapHostConfig\">\n";
    if (is_ttls) {
        xml << "              <EapTtls xmlns=\"http://www.microsoft.com/provisioning/EapTtlsConnectionPropertiesV1\">\n"
            << "                <ServerValidation>\n"
            << "                  <DisablePrompt>" << (spec.ca_thumbprint.empty() ? "false" : "true") << "</DisablePrompt>\n";
        if (!spec.ca_thumbprint.empty()) {
            xml << "                  <TrustedRootCAHash>" << xml_escape_wlan(spec.ca_thumbprint) << "</TrustedRootCAHash>\n";
        }
        xml << "                </ServerValidation>\n"
            << "                <Phase2Authentication><PAPAuthentication/></Phase2Authentication>\n"
            << "              </EapTtls>\n";
    } else {
        xml << "              <Eap xmlns=\"http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1\">\n"
            << "                <Type>25</Type>\n"
            << "                <EapType xmlns=\"http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV1\">\n"
            << "                  <ServerValidation>\n"
            << "                    <DisableUserPromptForServerValidation>" << (spec.ca_thumbprint.empty() ? "false" : "true") << "</DisableUserPromptForServerValidation>\n";
        if (!spec.ca_thumbprint.empty()) {
            xml << "                    <TrustedRootCA>" << xml_escape_wlan(spec.ca_thumbprint) << "</TrustedRootCA>\n";
        }
        xml << "                  </ServerValidation>\n"
            << "                  <FastReconnect>true</FastReconnect>\n"
            << "                  <Eap xmlns=\"http://www.microsoft.com/provisioning/BaseEapConnectionPropertiesV1\">\n"
            << "                    <Type>26</Type>\n"
            << "                    <EapType xmlns=\"http://www.microsoft.com/provisioning/MsChapV2ConnectionPropertiesV1\">\n"
            << "                      <UseWinLogonCredentials>false</UseWinLogonCredentials>\n"
            << "                    </EapType>\n"
            << "                  </Eap>\n"
            << "                </EapType>\n"
            << "              </Eap>\n";
    }
    xml << "            </Config>\n"
        << "          </EapHostConfig>\n"
        << "        </EAPConfig>\n"
        << "      </OneX>\n"
        << "    </security>\n"
        << "  </MSM>\n"
        << "</WLANProfile>";
    return xml.str();
}

std::string build_wlan_eap_user_credentials_xml(const WifiEnterpriseSpec& spec) {
    std::string eap_up = spec.eap_method;
    std::transform(eap_up.begin(), eap_up.end(), eap_up.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    const bool is_ttls = (eap_up.find("TTLS") != std::string::npos);

    std::ostringstream xml;
    xml << "<?xml version=\"1.0\"?>\n"
        << "<EapHostUserCredentials xmlns=\"http://www.microsoft.com/provisioning/EapHostUserCredentials\" "
        << "xmlns:eapCommon=\"http://www.microsoft.com/provisioning/EapCommon\" "
        << "xmlns:baseEap=\"http://www.microsoft.com/provisioning/BaseEapMethodUserCredentials\">\n"
        << "  <EapMethod>\n"
        << "    <eapCommon:Type>" << (is_ttls ? 21 : 25) << "</eapCommon:Type>\n"
        << "    <eapCommon:AuthorId>" << (is_ttls ? 311 : 0) << "</eapCommon:AuthorId>\n"
        << "  </EapMethod>\n"
        << "  <Credentials xmlns:eapUser=\"http://www.microsoft.com/provisioning/EapUserPropertiesV1\">\n";
    if (is_ttls) {
        xml << "    <EapTtls xmlns=\"http://www.microsoft.com/provisioning/EapTtlsUserPropertiesV1\">\n"
            << "      <Username>" << xml_escape_wlan(spec.username) << "</Username>\n"
            << "      <Password>" << xml_escape_wlan(spec.password) << "</Password>\n"
            << "    </EapTtls>\n";
    } else {
        xml << "    <baseEap:Eap>\n"
            << "      <baseEap:Type>25</baseEap:Type>\n"
            << "      <EapType xmlns=\"http://www.microsoft.com/provisioning/MsPeapUserPropertiesV1\">\n"
            << "        <baseEap:Eap>\n"
            << "          <baseEap:Type>26</baseEap:Type>\n"
            << "          <EapType xmlns=\"http://www.microsoft.com/provisioning/MsChapV2UserPropertiesV1\">\n"
            << "            <Username>" << xml_escape_wlan(spec.username) << "</Username>\n"
            << "            <Password>" << xml_escape_wlan(spec.password) << "</Password>\n"
            << "          </EapType>\n"
            << "        </baseEap:Eap>\n"
            << "      </EapType>\n"
            << "    </baseEap:Eap>\n";
    }
    xml << "  </Credentials>\n"
        << "</EapHostUserCredentials>";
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
