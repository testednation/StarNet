#include "starnet/windows_net_protocols.hpp"
#include "starnet/log.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <random>
#include <sstream>

namespace starnet {

namespace {

constexpr const char* LLMNR_MCAST_GROUP = "224.0.0.252";
constexpr const char* WSD_SSDP_MCAST    = "239.255.255.250";

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string to_upper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return s;
}

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

void write_be16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

void write_be32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(v & 0xFF));
}

std::string generate_uuid_v4() {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    uint64_t a = gen();
    uint64_t b = gen();
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%08x-%04x-4%03x-%04x-%012llx",
                  static_cast<unsigned int>((a >> 32) & 0xFFFFFFFFu),
                  static_cast<unsigned int>((a >> 16) & 0xFFFFu),
                  static_cast<unsigned int>(a & 0x0FFFu),
                  static_cast<unsigned int>(0x8000u | ((b >> 48) & 0x3FFFu)),
                  static_cast<unsigned long long>(b & 0xFFFFFFFFFFFFull));
    return std::string(buf);
}

std::string extract_xml_tag(const std::string& xml, const std::string& tag) {
    auto open = xml.find("<" + tag);
    if (open == std::string::npos) return {};
    auto gt = xml.find('>', open);
    if (gt == std::string::npos) return {};
    auto close = xml.find("</" + tag, gt + 1);
    if (close == std::string::npos) return {};
    return xml.substr(gt + 1, close - gt - 1);
}

} // namespace

WindowsNetProtocols::~WindowsNetProtocols() {
    stop();
}

void WindowsNetProtocols::configure(const WindowsNetProtoConfig& cfg, NameLookupFn lookup) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_ = cfg;
    if (cfg_.uuid.empty()) {
        cfg_.uuid = generate_uuid_v4();
    }
    lookup_ = std::move(lookup);
}

void WindowsNetProtocols::update_ip(uint32_t ipv4_host) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_.advertise_ipv4 = ipv4_host;
}

std::string WindowsNetProtocols::nbns_encode_name(const std::string& name, uint8_t suffix) {
    // RFC 1002 First-Level Encoding: 15-byte space-padded uppercase + 1-byte suffix -> 32 chars ('A' + nibble)
    std::string padded = to_upper(name);
    auto dot = padded.find('.');
    if (dot != std::string::npos) padded.resize(dot);
    if (padded.size() > 15) padded.resize(15);
    while (padded.size() < 15) padded.push_back(' ');
    padded.push_back(static_cast<char>(suffix));

    std::string enc;
    enc.reserve(32);
    for (unsigned char c : padded) {
        enc.push_back(static_cast<char>('A' + ((c >> 4) & 0x0F)));
        enc.push_back(static_cast<char>('A' + (c & 0x0F)));
    }
    return enc;
}

std::optional<std::string> WindowsNetProtocols::nbns_decode_name(const uint8_t* encoded32) {
    if (!encoded32) return std::nullopt;
    char raw[16];
    for (int i = 0; i < 16; ++i) {
        uint8_t hi = encoded32[i * 2];
        uint8_t lo = encoded32[i * 2 + 1];
        if (hi < 'A' || hi > 'P' || lo < 'A' || lo > 'P') return std::nullopt;
        raw[i] = static_cast<char>(((hi - 'A') << 4) | (lo - 'A'));
    }
    std::string name(raw, 15);
    while (!name.empty() && name.back() == ' ') name.pop_back();
    return name;
}

std::vector<uint8_t> WindowsNetProtocols::build_nbns_query(uint16_t txid, const std::string& name) {
    std::vector<uint8_t> pkt;
    write_be16(pkt, txid);
    write_be16(pkt, 0x0110u); // Standard query, RD=1, B=1
    write_be16(pkt, 1);       // QDCOUNT=1
    write_be16(pkt, 0);
    write_be16(pkt, 0);
    write_be16(pkt, 0);
    std::string enc = nbns_encode_name(name, 0x20);
    pkt.push_back(32);
    pkt.insert(pkt.end(), enc.begin(), enc.end());
    pkt.push_back(0);
    write_be16(pkt, 0x0020u); // NB
    write_be16(pkt, 0x0001u); // IN
    return pkt;
}

std::optional<uint32_t> WindowsNetProtocols::resolve_name(const std::string& name) const {
    std::string norm = to_lower(name);
    WindowsNetProtoConfig cfg_copy;
    NameLookupFn lookup_copy;
    {
        std::lock_guard<std::mutex> lk(mu_);
        cfg_copy = cfg_;
        lookup_copy = lookup_;
    }

    if (to_lower(cfg_copy.hostname) == norm && cfg_copy.advertise_ipv4 != 0) {
        return cfg_copy.advertise_ipv4;
    }
    if (lookup_copy) {
        auto ip = lookup_copy(norm);
        if (ip.has_value() && *ip != 0) return ip;
    }
    return std::nullopt;
}

std::optional<std::vector<uint8_t>> WindowsNetProtocols::handle_nbns_packet(const uint8_t* data, size_t len) const {
    if (!data || len < 50) return std::nullopt;
    uint16_t flags = read_be16(data + 2);
    if ((flags & 0x8000u) != 0) return std::nullopt; // Ignore responses
    uint16_t qdcount = read_be16(data + 4);
    if (qdcount == 0) return std::nullopt;
    if (data[12] != 32) return std::nullopt;

    auto decoded = nbns_decode_name(data + 13);
    if (!decoded.has_value() || decoded->empty()) return std::nullopt;

    uint16_t qtype = read_be16(data + 46);
    if (qtype != 0x0020u) return std::nullopt; // Only NB name queries

    auto ip = resolve_name(*decoded);
    if (!ip.has_value()) return std::nullopt;

    // Positive Name Query Response (RFC 1002 section 4.2.13)
    std::vector<uint8_t> resp;
    resp.reserve(62);
    resp.push_back(data[0]);
    resp.push_back(data[1]);
    write_be16(resp, 0x8500u); // Response, AA=1, RD=1
    write_be16(resp, 0);       // QDCOUNT=0
    write_be16(resp, 1);       // ANCOUNT=1
    write_be16(resp, 0);
    write_be16(resp, 0);
    // Copy encoded 34-byte question name (len 32 + 32 chars + null)
    resp.insert(resp.end(), data + 12, data + 46);
    write_be16(resp, 0x0020u); // NB
    write_be16(resp, 0x0001u); // IN
    write_be32(resp, 300);     // TTL 5 min
    write_be16(resp, 6);       // RDLENGTH = 2 flags + 4 IP
    write_be16(resp, 0x0000u); // Unique B-node
    write_be32(resp, *ip);
    return resp;
}

std::optional<std::vector<uint8_t>> WindowsNetProtocols::handle_llmnr_packet(const uint8_t* data, size_t len) const {
    if (!data || len < 17) return std::nullopt;
    uint16_t flags = read_be16(data + 2);
    if ((flags & 0x8000u) != 0) return std::nullopt; // Ignore responses
    uint16_t qdcount = read_be16(data + 4);
    if (qdcount == 0) return std::nullopt;

    size_t pos = 12;
    std::string qname;
    while (pos < len) {
        uint8_t l = data[pos++];
        if (l == 0) break;
        if ((l & 0xC0u) != 0 || pos + l > len) return std::nullopt;
        if (!qname.empty()) qname.push_back('.');
        qname.append(reinterpret_cast<const char*>(data + pos), l);
        pos += l;
    }
    if (qname.empty() || pos + 4 > len) return std::nullopt;
    uint16_t qtype = read_be16(data + pos);
    uint16_t qclass = read_be16(data + pos + 2);
    size_t q_end = pos + 4;
    if (qclass != 1 || qtype != 1) return std::nullopt;

    auto ip = resolve_name(qname);
    if (!ip.has_value()) return std::nullopt;

    // RFC 4795 LLMNR Response
    std::vector<uint8_t> resp;
    resp.reserve(q_end + 16);
    resp.push_back(data[0]);
    resp.push_back(data[1]);
    write_be16(resp, 0x8000u); // QR=1, C=0, TC=0, T=0
    write_be16(resp, 1);       // QDCOUNT=1
    write_be16(resp, 1);       // ANCOUNT=1
    write_be16(resp, 0);
    write_be16(resp, 0);
    resp.insert(resp.end(), data + 12, data + q_end);
    write_be16(resp, 0xC00Cu); // Name ptr
    write_be16(resp, 1);       // TYPE A
    write_be16(resp, 1);       // CLASS IN
    write_be32(resp, 30);      // TTL 30s
    write_be16(resp, 4);
    write_be32(resp, *ip);
    return resp;
}

std::optional<std::string> WindowsNetProtocols::handle_wsd_packet(const std::string& xml) const {
    if (xml.find("Probe") == std::string::npos) return std::nullopt;
    if (xml.find("ProbeMatches") != std::string::npos) return std::nullopt;

    WindowsNetProtoConfig cfg_copy;
    {
        std::lock_guard<std::mutex> lk(mu_);
        cfg_copy = cfg_;
    }
    if (cfg_copy.advertise_ipv4 == 0) return std::nullopt;

    std::string relates_to = extract_xml_tag(xml, "wsa:MessageID");
    if (relates_to.empty()) relates_to = extract_xml_tag(xml, "a:MessageID");
    if (relates_to.empty()) relates_to = "urn:uuid:" + generate_uuid_v4();

    std::string ip_str = format_ipv4(cfg_copy.advertise_ipv4);
    std::ostringstream oss;
    oss << "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        << "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" "
        << "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
        << "xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" "
        << "xmlns:wsdp=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\" "
        << "xmlns:pub=\"http://schemas.microsoft.com/windows/pub/2005/07\">"
        << "<soap:Header>"
        << "<wsa:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:To>"
        << "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</wsa:Action>"
        << "<wsa:MessageID>urn:uuid:" << generate_uuid_v4() << "</wsa:MessageID>"
        << "<wsa:RelatesTo>" << relates_to << "</wsa:RelatesTo>"
        << "<wsd:AppSequence InstanceId=\"1\" MessageNumber=\"1\"/>"
        << "</soap:Header>"
        << "<soap:Body><wsd:ProbeMatches><wsd:ProbeMatch>"
        << "<wsa:EndpointReference><wsa:Address>urn:uuid:" << cfg_copy.uuid << "</wsa:Address></wsa:EndpointReference>"
        << "<wsd:Types>wsdp:Device pub:Computer</wsd:Types>"
        << "<wsd:XAddrs>http://" << ip_str << ":" << cfg_copy.http_port << "/</wsd:XAddrs>"
        << "<wsd:MetadataVersion>1</wsd:MetadataVersion>"
        << "<pub:Computer>" << cfg_copy.hostname << "/" << cfg_copy.workgroup << "</pub:Computer>"
        << "</wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>";
    return oss.str();
}

std::optional<std::string> WindowsNetProtocols::handle_ssdp_packet(const std::string& req) const {
    if (req.rfind("M-SEARCH ", 0) != 0) return std::nullopt;

    WindowsNetProtoConfig cfg_copy;
    {
        std::lock_guard<std::mutex> lk(mu_);
        cfg_copy = cfg_;
    }
    if (cfg_copy.advertise_ipv4 == 0) return std::nullopt;

    std::string ip_str = format_ipv4(cfg_copy.advertise_ipv4);
    std::ostringstream oss;
    oss << "HTTP/1.1 200 OK\r\n"
        << "CACHE-CONTROL: max-age=1800\r\n"
        << "EXT:\r\n"
        << "LOCATION: http://" << ip_str << ":" << cfg_copy.http_port << "/\r\n"
        << "SERVER: StarNet/" << STARNET_VERSION_STR << " UPnP/1.1 " << cfg_copy.hostname << "\r\n"
        << "ST: upnp:rootdevice\r\n"
        << "USN: uuid:" << cfg_copy.uuid << "::upnp:rootdevice\r\n\r\n";
    return oss.str();
}

bool WindowsNetProtocols::start() {
    if (running_.load()) return true;
    running_.store(true);

    auto launch_listener = [&](UniqueSocket& sock, uint16_t port, const char* mcast, int kind, const char* label) {
        if (port == 0) return;
        sock = create_udp_socket(port, 0, true, true);
        if (!sock.valid()) {
            log_warn("WinNetProto", std::string(label) + " UDP:" + std::to_string(port) +
                     " busy or unprivileged; skipping");
            return;
        }
        set_socket_recv_timeout(sock.get(), 250);
        if (mcast) {
            join_multicast_group(sock.get(), mcast);
        }
        workers_.emplace_back(&WindowsNetProtocols::udp_loop, this, sock.get(), kind);
        log_info("WinNetProto", std::string(label) + " active on UDP:" + std::to_string(get_bound_port(sock.get())));
    };

    if (cfg_.enable_nbns)  launch_listener(nbns_sock_, cfg_.nbns_port, nullptr, 0, "NetBIOS (NBNS)");
    if (cfg_.enable_llmnr) launch_listener(llmnr_sock_, cfg_.llmnr_port, LLMNR_MCAST_GROUP, 1, "LLMNR");
    if (cfg_.enable_wsd)   launch_listener(wsd_sock_, cfg_.wsd_port, WSD_SSDP_MCAST, 2, "WS-Discovery");
    if (cfg_.enable_ssdp)  launch_listener(ssdp_sock_, cfg_.ssdp_port, WSD_SSDP_MCAST, 3, "SSDP/UPnP");
    return true;
}

void WindowsNetProtocols::stop() {
    running_.store(false);
    nbns_sock_.reset();
    llmnr_sock_.reset();
    wsd_sock_.reset();
    ssdp_sock_.reset();
    for (auto& t : workers_) {
        if (t.joinable()) t.join();
    }
    workers_.clear();
}

void WindowsNetProtocols::udp_loop(starnet_socket_t fd, int kind) {
    uint8_t buf[4096];
    while (running_.load()) {
        sockaddr_in src{};
#ifdef _WIN32
        int srclen = sizeof(src);
        int n = recvfrom(fd, reinterpret_cast<char*>(buf), sizeof(buf) - 1, 0,
                         reinterpret_cast<sockaddr*>(&src), &srclen);
#else
        socklen_t srclen = sizeof(src);
        ssize_t n = recvfrom(fd, buf, sizeof(buf) - 1, 0,
                             reinterpret_cast<sockaddr*>(&src), &srclen);
#endif
        if (n <= 0) continue;
        buf[n] = 0;

        if (kind == 0) {
            auto resp = handle_nbns_packet(buf, static_cast<size_t>(n));
            if (resp.has_value()) {
                sendto(fd, reinterpret_cast<const char*>(resp->data()), static_cast<int>(resp->size()), 0,
                       reinterpret_cast<sockaddr*>(&src), sizeof(src));
            }
        } else if (kind == 1) {
            auto resp = handle_llmnr_packet(buf, static_cast<size_t>(n));
            if (resp.has_value()) {
                sendto(fd, reinterpret_cast<const char*>(resp->data()), static_cast<int>(resp->size()), 0,
                       reinterpret_cast<sockaddr*>(&src), sizeof(src));
            }
        } else if (kind == 2) {
            auto resp = handle_wsd_packet(std::string(reinterpret_cast<const char*>(buf), static_cast<size_t>(n)));
            if (resp.has_value()) {
                sendto(fd, resp->data(), static_cast<int>(resp->size()), 0,
                       reinterpret_cast<sockaddr*>(&src), sizeof(src));
            }
        } else if (kind == 3) {
            auto resp = handle_ssdp_packet(std::string(reinterpret_cast<const char*>(buf), static_cast<size_t>(n)));
            if (resp.has_value()) {
                sendto(fd, resp->data(), static_cast<int>(resp->size()), 0,
                       reinterpret_cast<sockaddr*>(&src), sizeof(src));
            }
        }
    }
}

} // namespace starnet
