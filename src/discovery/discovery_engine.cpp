#include "starnet/discovery_engine.hpp"
#include "starnet/log.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <random>
#include <sstream>

namespace starnet {

namespace {

constexpr const char* BEACON_MAGIC = "STARNET1";
constexpr const char* STARNET_MCAST_GROUP = "239.255.47.89";
constexpr const char* MDNS_MCAST_GROUP = "224.0.0.251";
constexpr const char* LOCALSEND_MCAST_GROUP = "224.0.0.167";

std::string json_escape_str(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c >= 0x20 && c < 0x7f) out.push_back(static_cast<char>(c));
    }
    return out;
}

std::string json_extract_string(const std::string& json, const std::string& key) {
    std::string needle = "\"" + key + "\"";
    auto pos = json.find(needle);
    if (pos == std::string::npos) return {};
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return {};
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) ++pos;
    if (pos >= json.size() || json[pos] != '"') return {};
    ++pos;
    std::string out;
    while (pos < json.size()) {
        char c = json[pos++];
        if (c == '\\' && pos < json.size()) {
            char esc = json[pos++];
            if (esc == 'n') out.push_back('\n');
            else if (esc == 'r') out.push_back('\r');
            else if (esc == 't') out.push_back('\t');
            else out.push_back(esc);
            continue;
        }
        if (c == '"') break;
        out.push_back(c);
    }
    return out;
}

int json_extract_int(const std::string& json, const std::string& key, int fallback = 0) {
    std::string needle = "\"" + key + "\"";
    auto pos = json.find(needle);
    if (pos == std::string::npos) return fallback;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return fallback;
    ++pos;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t')) ++pos;
    if (pos >= json.size()) return fallback;
    size_t end = pos;
    if (json[end] == '-') ++end;
    while (end < json.size() && std::isdigit(static_cast<unsigned char>(json[end]))) ++end;
    if (end == pos) return fallback;
    try {
        return std::stoi(json.substr(pos, end - pos));
    } catch (...) {
        return fallback;
    }
}

bool decode_dns_name_compressed(const uint8_t* pkt, size_t len, size_t& pos, std::string& out) {
    out.clear();
    if (pos >= len) return false;
    size_t cur = pos;
    size_t after_first_jump = 0;
    bool jumped = false;
    int hops = 0;
    while (cur < len && hops++ < 64) {
        uint8_t l = pkt[cur];
        if (l == 0) {
            if (!jumped) pos = cur + 1;
            else pos = after_first_jump;
            return !out.empty();
        }
        if ((l & 0xC0u) == 0xC0u) {
            if (cur + 1 >= len) return false;
            uint16_t offset = static_cast<uint16_t>(((l & 0x3Fu) << 8) | pkt[cur + 1]);
            if (offset >= len) return false;
            if (!jumped) {
                after_first_jump = cur + 2;
                jumped = true;
            }
            cur = offset;
            continue;
        }
        if ((l & 0xC0u) != 0) return false;
        ++cur;
        if (cur + l > len) return false;
        if (!out.empty()) out.push_back('.');
        out.append(reinterpret_cast<const char*>(pkt + cur), l);
        cur += l;
    }
    return false;
}

std::string generate_node_id() {
    std::random_device rd;
    std::mt19937_64 gen(rd());
    uint64_t v = gen();
    char buf[20];
    std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(v));
    return std::string(buf);
}

std::string join_csv(const std::vector<std::string>& items) {
    std::ostringstream oss;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) oss << ",";
        for (char c : items[i]) {
            if (c != ',' && c != '\n' && c != '\r' && c != '=') oss << c;
        }
    }
    return oss.str();
}

std::vector<std::string> split_csv(const std::string& s) {
    std::vector<std::string> out;
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, ',')) {
        if (!item.empty()) out.push_back(item);
    }
    return out;
}

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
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

void encode_dns_name(std::vector<uint8_t>& out, const std::string& name) {
    size_t start = 0;
    while (start < name.size()) {
        auto dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        size_t len = dot - start;
        if (len > 0 && len <= 63) {
            out.push_back(static_cast<uint8_t>(len));
            out.insert(out.end(), name.begin() + static_cast<std::ptrdiff_t>(start),
                       name.begin() + static_cast<std::ptrdiff_t>(dot));
        }
        start = dot + 1;
    }
    out.push_back(0);
}

bool parse_dns_first_qname(const uint8_t* pkt, size_t len, std::string& out_qname) {
    if (len < 17) return false;
    uint16_t qdcount = static_cast<uint16_t>((static_cast<uint16_t>(pkt[4]) << 8) | pkt[5]);
    if (qdcount == 0) return false;
    // Ignore responses (QR bit set)
    if ((pkt[2] & 0x80u) != 0) return false;

    size_t pos = 12;
    out_qname.clear();
    while (pos < len) {
        uint8_t l = pkt[pos++];
        if (l == 0) return !out_qname.empty();
        if ((l & 0xC0u) != 0 || pos + l > len) return false;
        if (!out_qname.empty()) out_qname.push_back('.');
        out_qname.append(reinterpret_cast<const char*>(pkt + pos), l);
        pos += l;
    }
    return false;
}

} // namespace

DiscoveryEngine::~DiscoveryEngine() {
    stop();
}

void DiscoveryEngine::configure(const DiscoveryConfig& cfg) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_ = cfg;
    if (cfg_.node_id.empty()) {
        cfg_.node_id = generate_node_id();
    }
}

void DiscoveryEngine::update_advertisement(uint32_t ipv4, uint32_t capabilities,
                                           const std::vector<std::string>& shares,
                                           const std::vector<std::string>& devices,
                                           const std::string& mac) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_.advertise_ipv4 = ipv4;
    cfg_.capabilities = capabilities;
    cfg_.shares = shares;
    cfg_.devices = devices;
    if (!mac.empty()) cfg_.advertise_mac = mac;
}

void DiscoveryEngine::set_peer_callback(PeerCallback cb) {
    std::lock_guard<std::mutex> lk(mu_);
    on_peer_ = std::move(cb);
}

std::string DiscoveryEngine::serialize_beacon(const PeerInfo& info) {
    std::ostringstream oss;
    oss << BEACON_MAGIC << "\n"
        << "id=" << info.node_id << "\n"
        << "name=" << info.node_name << "\n"
        << "domain=" << info.domain << "\n"
        << "ip=" << format_ipv4(info.ipv4) << "\n";
    if (!info.mac.empty()) {
        oss << "mac=" << info.mac << "\n";
    }
    oss << "caps=" << info.capabilities << "\n"
        << "fs_port=" << info.file_share_port << "\n"
        << "periph_port=" << info.peripheral_port << "\n"
        << "print_port=" << info.raw_print_port << "\n"
        << "shares=" << join_csv(info.shares) << "\n"
        << "devices=" << join_csv(info.devices) << "\n";
    return oss.str();
}

std::optional<PeerInfo> DiscoveryEngine::parse_beacon(const std::string& payload, uint32_t src_ip) {
    std::istringstream iss(payload);
    std::string header;
    if (!std::getline(iss, header)) return std::nullopt;
    if (!header.empty() && header.back() == '\r') header.pop_back();
    if (header != BEACON_MAGIC) return std::nullopt;

    PeerInfo info;
    info.ipv4 = src_ip;
    info.last_seen = std::chrono::steady_clock::now();

    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        try {
            if (k == "id") info.node_id = v;
            else if (k == "name") info.node_name = v;
            else if (k == "domain") info.domain = v;
            else if (k == "mac") info.mac = v;
            else if (k == "ip") {
                uint32_t advertised = 0;
                if (parse_ipv4(v, advertised) && advertised != 0 && info.ipv4 == 0) {
                    info.ipv4 = advertised;
                }
            } else if (k == "caps") info.capabilities = static_cast<uint32_t>(std::stoul(v));
            else if (k == "fs_port") info.file_share_port = static_cast<uint16_t>(std::stoul(v));
            else if (k == "periph_port") info.peripheral_port = static_cast<uint16_t>(std::stoul(v));
            else if (k == "print_port") info.raw_print_port = static_cast<uint16_t>(std::stoul(v));
            else if (k == "shares") info.shares = split_csv(v);
            else if (k == "devices") info.devices = split_csv(v);
        } catch (...) {
            // Ignore malformed individual field
        }
    }

    if (info.node_id.empty() || info.node_name.empty()) {
        return std::nullopt;
    }
    return info;
}

std::vector<uint8_t> DiscoveryEngine::build_mdns_a_response(const std::string& hostname_local, uint32_t ipv4_host) {
    std::vector<uint8_t> pkt;
    write_be16(pkt, 0);       // mDNS ID = 0
    write_be16(pkt, 0x8400u); // QR=1, AA=1
    write_be16(pkt, 0);       // QDCOUNT=0
    write_be16(pkt, 1);       // ANCOUNT=1
    write_be16(pkt, 0);
    write_be16(pkt, 0);
    encode_dns_name(pkt, to_lower(hostname_local));
    write_be16(pkt, 1);       // TYPE A
    write_be16(pkt, 0x8001u); // CLASS IN + cache-flush bit
    write_be32(pkt, 120);     // TTL 120s
    write_be16(pkt, 4);       // RDLENGTH
    write_be32(pkt, ipv4_host);
    return pkt;
}

bool DiscoveryEngine::ingest_beacon(const std::string& payload, uint32_t src_ip) {
    auto parsed = parse_beacon(payload, src_ip);
    if (!parsed.has_value()) return false;

    PeerCallback cb;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (parsed->node_id == cfg_.node_id) {
            return false; // Ignore self-beacon
        }
        peers_[parsed->node_id] = *parsed;
        if (!parsed->mac.empty()) {
            known_macs_[to_lower(parsed->node_name)] = parsed->mac;
            known_macs_[to_lower(parsed->node_id)] = parsed->mac;
            known_macs_[to_lower(parsed->node_name + "." + parsed->domain)] = parsed->mac;
        }
        cb = on_peer_;
    }

    if (cb) {
        cb(*parsed);
    }
    return true;
}

bool DiscoveryEngine::start() {
    if (running_.load()) return true;

    beacon_sock_ = create_udp_socket(cfg_.discovery_port, 0, true, true);
    if (!beacon_sock_.valid()) {
        log_warn("Discovery", "Failed to bind UDP discovery port " + std::to_string(cfg_.discovery_port));
        return false;
    }
    set_socket_recv_timeout(beacon_sock_.get(), 250);
    join_multicast_group(beacon_sock_.get(), STARNET_MCAST_GROUP);
    bound_port_.store(get_bound_port(beacon_sock_.get()));

    running_.store(true);
    beacon_thread_ = std::thread(&DiscoveryEngine::beacon_loop, this);

    if (cfg_.enable_mdns && cfg_.mdns_port != 0) {
        mdns_sock_ = create_udp_socket(cfg_.mdns_port, 0, false, true);
        if (mdns_sock_.valid()) {
            set_socket_recv_timeout(mdns_sock_.get(), 250);
            join_multicast_group(mdns_sock_.get(), MDNS_MCAST_GROUP);
            mdns_thread_ = std::thread(&DiscoveryEngine::mdns_loop, this);
            log_info("Discovery", "mDNS zero-config responder + passive LAN radar active on UDP " +
                     std::to_string(get_bound_port(mdns_sock_.get())));
        } else {
            log_warn("Discovery", "mDNS port " + std::to_string(cfg_.mdns_port) +
                     " busy; StarNet UDP discovery beacon still active");
        }
    }

    if (cfg_.enable_localsend && cfg_.localsend_port != 0) {
        localsend_sock_ = create_udp_socket(cfg_.localsend_port, 0, true, true);
        if (localsend_sock_.valid()) {
            set_socket_recv_timeout(localsend_sock_.get(), 250);
            join_multicast_group(localsend_sock_.get(), LOCALSEND_MCAST_GROUP);
            localsend_thread_ = std::thread(&DiscoveryEngine::localsend_loop, this);
            log_info("Discovery", "LocalSend v2 LAN radar active on UDP " +
                     std::to_string(get_bound_port(localsend_sock_.get())));
        }
    }

    log_info("Discovery", "Peer discovery active on UDP port " + std::to_string(bound_port_.load()));
    return true;
}

void DiscoveryEngine::stop() {
    running_.store(false);
    beacon_sock_.reset();
    mdns_sock_.reset();
    localsend_sock_.reset();
    if (beacon_thread_.joinable()) beacon_thread_.join();
    if (mdns_thread_.joinable()) mdns_thread_.join();
    if (localsend_thread_.joinable()) localsend_thread_.join();
    bound_port_.store(0);
}

void DiscoveryEngine::send_announce_once() {
    PeerInfo self;
    uint16_t port = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        self.node_id = cfg_.node_id;
        self.node_name = cfg_.node_name;
        self.domain = cfg_.domain;
        self.ipv4 = cfg_.advertise_ipv4;
        self.mac = cfg_.advertise_mac;
        self.capabilities = cfg_.capabilities;
        self.file_share_port = cfg_.file_share_port;
        self.peripheral_port = cfg_.peripheral_port;
        self.raw_print_port = cfg_.raw_print_port;
        self.shares = cfg_.shares;
        self.devices = cfg_.devices;
        port = bound_port_.load();
    }
    if (port == 0 || !beacon_sock_.valid()) return;

    std::string payload = serialize_beacon(self);

    // Send to LAN broadcast
    sockaddr_in bcast{};
    bcast.sin_family = AF_INET;
    bcast.sin_port = htons(port);
    bcast.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    sendto(beacon_sock_.get(), payload.data(), static_cast<int>(payload.size()), 0,
           reinterpret_cast<sockaddr*>(&bcast), sizeof(bcast));

    // Send to StarNet multicast group
    sockaddr_in mcast{};
    mcast.sin_family = AF_INET;
    mcast.sin_port = htons(port);
    uint32_t mcast_host = 0;
    if (parse_ipv4(STARNET_MCAST_GROUP, mcast_host)) {
        mcast.sin_addr.s_addr = htonl(mcast_host);
        sendto(beacon_sock_.get(), payload.data(), static_cast<int>(payload.size()), 0,
               reinterpret_cast<sockaddr*>(&mcast), sizeof(mcast));
    }
}

void DiscoveryEngine::send_localsend_announce_once() {
    if (!localsend_sock_.valid()) return;
    std::string alias;
    std::string fp;
    uint16_t fs_port = STARNET_FILESHARE_PORT;
    uint16_t ls_port = 53317;
    {
        std::lock_guard<std::mutex> lk(mu_);
        alias = cfg_.node_name.empty() ? "StarNet-PC" : cfg_.node_name;
        fp = cfg_.node_id;
        fs_port = cfg_.file_share_port;
        ls_port = cfg_.localsend_port;
    }
    std::string payload = build_localsend_announcement(alias, fp, fs_port, true);
    sockaddr_in mcast{};
    mcast.sin_family = AF_INET;
    mcast.sin_port = htons(ls_port);
    uint32_t mcast_host = 0;
    if (parse_ipv4(LOCALSEND_MCAST_GROUP, mcast_host)) {
        mcast.sin_addr.s_addr = htonl(mcast_host);
        sendto(localsend_sock_.get(), payload.data(), static_cast<int>(payload.size()), 0,
               reinterpret_cast<sockaddr*>(&mcast), sizeof(mcast));
    }
}

void DiscoveryEngine::prune_expired_locked() {
    auto now = std::chrono::steady_clock::now();
    auto timeout = std::chrono::milliseconds(cfg_.peer_timeout_ms);
    for (auto it = peers_.begin(); it != peers_.end(); ) {
        if (now - it->second.last_seen > timeout) {
            log_info("Discovery", "Peer timed out: " + it->second.node_name);
            it = peers_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = localsend_devices_.begin(); it != localsend_devices_.end(); ) {
        if (now - it->second.last_seen > std::chrono::seconds(45)) {
            it = localsend_devices_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = web_clients_.begin(); it != web_clients_.end(); ) {
        if (now - it->second.last_seen > std::chrono::seconds(25)) {
            it = web_clients_.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = passive_lan_devices_.begin(); it != passive_lan_devices_.end(); ) {
        if (now - it->second.last_seen > std::chrono::seconds(180)) {
            it = passive_lan_devices_.erase(it);
        } else {
            ++it;
        }
    }
}

void DiscoveryEngine::beacon_loop() {
    auto last_announce = std::chrono::steady_clock::now() - std::chrono::seconds(60);
    char buf[2048];

    while (running_.load()) {
        auto now = std::chrono::steady_clock::now();
        uint32_t interval_ms = 2000;
        {
            std::lock_guard<std::mutex> lk(mu_);
            interval_ms = cfg_.announce_interval_ms;
            prune_expired_locked();
        }
        if (now - last_announce >= std::chrono::milliseconds(interval_ms)) {
            send_announce_once();
            last_announce = now;
        }

        sockaddr_in src{};
#ifdef _WIN32
        int srclen = sizeof(src);
        int n = recvfrom(beacon_sock_.get(), buf, sizeof(buf) - 1, 0,
                         reinterpret_cast<sockaddr*>(&src), &srclen);
#else
        socklen_t srclen = sizeof(src);
        ssize_t n = recvfrom(beacon_sock_.get(), buf, sizeof(buf) - 1, 0,
                             reinterpret_cast<sockaddr*>(&src), &srclen);
#endif
        if (n > 0) {
            buf[n] = '\0';
            uint32_t src_ip = ntohl(src.sin_addr.s_addr);
            ingest_beacon(std::string(buf, static_cast<size_t>(n)), src_ip);
        }
    }
}

void DiscoveryEngine::localsend_loop() {
    auto last_announce = std::chrono::steady_clock::now() - std::chrono::seconds(60);
    char buf[4096];

    while (running_.load()) {
        auto now = std::chrono::steady_clock::now();
        if (now - last_announce >= std::chrono::seconds(5)) {
            send_localsend_announce_once();
            last_announce = now;
        }
        sockaddr_in src{};
#ifdef _WIN32
        int srclen = sizeof(src);
        int n = recvfrom(localsend_sock_.get(), buf, sizeof(buf) - 1, 0,
                         reinterpret_cast<sockaddr*>(&src), &srclen);
#else
        socklen_t srclen = sizeof(src);
        ssize_t n = recvfrom(localsend_sock_.get(), buf, sizeof(buf) - 1, 0,
                             reinterpret_cast<sockaddr*>(&src), &srclen);
#endif
        if (n > 0) {
            buf[n] = '\0';
            uint32_t src_ip = ntohl(src.sin_addr.s_addr);
            ingest_localsend_announcement(std::string(buf, static_cast<size_t>(n)), src_ip);
        }
    }
}

void DiscoveryEngine::mdns_loop() {
    uint8_t buf[1500];
    while (running_.load()) {
        sockaddr_in src{};
#ifdef _WIN32
        int srclen = sizeof(src);
        int n = recvfrom(mdns_sock_.get(), reinterpret_cast<char*>(buf), sizeof(buf), 0,
                         reinterpret_cast<sockaddr*>(&src), &srclen);
#else
        socklen_t srclen = sizeof(src);
        ssize_t n = recvfrom(mdns_sock_.get(), buf, sizeof(buf), 0,
                             reinterpret_cast<sockaddr*>(&src), &srclen);
#endif
        if (n <= 0) continue;

        uint32_t src_ip = ntohl(src.sin_addr.s_addr);

        // 1. Passive LAN radar: inspect mDNS responses from Macs, iPhones, Androids, Printers, Linux/Windows boxes
        if (n >= 12 && (buf[2] & 0x80u) != 0) {
            std::string dev_name, svc_hint;
            uint32_t dev_ip = src_ip;
            if (parse_mdns_response_device(buf, static_cast<size_t>(n), src_ip, dev_name, svc_hint, dev_ip)) {
                ingest_mdns_device(dev_ip, dev_name, svc_hint);
            }
            continue;
        }

        // 2. Active mDNS responder for <node_name>.local
        std::string qname;
        if (!parse_dns_first_qname(buf, static_cast<size_t>(n), qname)) continue;
        std::string qlower = to_lower(qname);

        std::string expected;
        uint32_t ip = 0;
        {
            std::lock_guard<std::mutex> lk(mu_);
            expected = to_lower(cfg_.node_name) + ".local";
            ip = cfg_.advertise_ipv4;
        }
        if (ip != 0 && qlower == expected) {
            auto resp = build_mdns_a_response(expected, ip);
            sockaddr_in dst{};
            dst.sin_family = AF_INET;
            dst.sin_port = htons(STARNET_MDNS_PORT);
            uint32_t mdns_host = 0;
            if (parse_ipv4(MDNS_MCAST_GROUP, mdns_host)) {
                dst.sin_addr.s_addr = htonl(mdns_host);
                sendto(mdns_sock_.get(), reinterpret_cast<const char*>(resp.data()),
                       static_cast<int>(resp.size()), 0,
                       reinterpret_cast<sockaddr*>(&dst), sizeof(dst));
            }
        }
    }
}

std::string DiscoveryEngine::lookup_mac_vendor(const std::string& mac) {
    // Normalize first 3 octets as uppercase "AABBCC"
    std::string hex;
    hex.reserve(6);
    for (char c : mac) {
        if (std::isxdigit(static_cast<unsigned char>(c))) {
            hex.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
            if (hex.size() == 6) break;
        }
    }
    if (hex.size() < 6) return "";

    struct OuiRow { const char* prefix; const char* vendor; };
    static constexpr OuiRow kOuiTable[] = {
        {"000393", "Apple"}, {"0017F2", "Apple"}, {"001B63", "Apple"}, {"0025BC", "Apple"},
        {"28CFE9", "Apple"}, {"3C0754", "Apple"}, {"40A6D9", "Apple"}, {"705681", "Apple"},
        {"88665A", "Apple"}, {"A483E7", "Apple"}, {"ACBC32", "Apple"}, {"D0A637", "Apple"},
        {"F01898", "Apple"}, {"F45C89", "Apple"},
        {"001247", "Samsung"}, {"001632", "Samsung"}, {"002119", "Samsung"}, {"3423BA", "Samsung"},
        {"50A4C8", "Samsung"}, {"8425DB", "Samsung"}, {"A89FBA", "Samsung"}, {"CC07AB", "Samsung"},
        {"F49F54", "Samsung"},
        {"001A11", "Google"}, {"3C5AB4", "Google"}, {"546009", "Google"}, {"94EB2C", "Google"},
        {"D86C63", "Google"}, {"F4F5D8", "Google"},
        {"001B21", "Intel"}, {"001E67", "Intel"}, {"3C970E", "Intel"}, {"4851B7", "Intel"},
        {"8086F2", "Intel"}, {"A434D9", "Intel"}, {"DC5360", "Intel"}, {"F81654", "Intel"},
        {"00E04C", "Realtek"}, {"525400", "QEMU/KVM"}, {"080027", "VirtualBox"},
        {"000C29", "VMware"}, {"005056", "VMware"}, {"00155D", "Microsoft"},
        {"281878", "Microsoft"}, {"7C1E52", "Microsoft"},
        {"B827EB", "Raspberry Pi"}, {"DC A632", "Raspberry Pi"}, {"DCA632", "Raspberry Pi"},
        {"E45F01", "Raspberry Pi"}, {"2CCF67", "Raspberry Pi"},
        {"001132", "Synology"}, {"245EBE", "QNAP"},
        {"001422", "Dell"}, {"180373", "Dell"}, {"F8B156", "Dell"},
        {"001CC4", "HP"}, {"3CD92B", "HP"}, {"EC8EB5", "HP"},
        {"002186", "Lenovo"}, {"28D244", "Lenovo"}, {"98FA9B", "Lenovo"},
        {"001D7E", "Cisco/Linksys"}, {"18E829", "Ubiquiti"}, {"7483C2", "Ubiquiti"},
        {"50C7BF", "TP-Link"}, {"B0BE76", "TP-Link"}, {"0024B2", "Netgear"},
        {"04D9F5", "ASUS"}, {"2CFDA1", "ASUS"},
        {"008077", "Brother"}, {"0026AB", "Epson"}, {"001E8F", "Canon"},
        {"000E58", "Sonos"}, {"B83E59", "Roku"}, {"0019C5", "Sony"},
        {"0017AB", "Nintendo"}, {"64B5C6", "Nintendo"},
        {"64CC2E", "Xiaomi"}, {"94652D", "OnePlus"}, {"A0C589", "Amazon"}
    };
    for (const auto& row : kOuiTable) {
        if (hex == row.prefix) return row.vendor;
    }
    // Check locally-administered randomized MAC bit (common on modern iOS/Android/Win11 phones)
    uint8_t b0 = static_cast<uint8_t>(std::stoul(hex.substr(0, 2), nullptr, 16));
    if ((b0 & 0x02u) != 0 && (b0 & 0x01u) == 0) {
        return "Mobile/Private MAC";
    }
    return "";
}

std::string DiscoveryEngine::classify_device_type(const std::string& name,
                                                  const std::string& vendor,
                                                  const std::string& service_hint) {
    std::string nl = to_lower(name);
    std::string vl = to_lower(vendor);
    std::string sl = to_lower(service_hint);

    if (nl.find("iphone") != std::string::npos || nl.find("ipad") != std::string::npos ||
        nl.find("android") != std::string::npos || nl.find("galaxy") != std::string::npos ||
        nl.find("pixel") != std::string::npos || nl.find("phone") != std::string::npos ||
        sl.find("companion-link") != std::string::npos) {
        return "Phone";
    }
    if (vl.find("apple") != std::string::npos || nl.find("macbook") != std::string::npos ||
        nl.find("imac") != std::string::npos || sl.find("airplay") != std::string::npos ||
        sl.find("raop") != std::string::npos) {
        return "Apple";
    }
    if (vl.find("synology") != std::string::npos || vl.find("qnap") != std::string::npos ||
        nl.find("nas") != std::string::npos) {
        return "NAS";
    }
    if (vl.find("brother") != std::string::npos || vl.find("epson") != std::string::npos ||
        vl.find("canon") != std::string::npos || sl.find("_ipp") != std::string::npos ||
        sl.find("_printer") != std::string::npos) {
        return "Printer";
    }
    if (vl.find("samsung") != std::string::npos || vl.find("google") != std::string::npos ||
        vl.find("xiaomi") != std::string::npos || vl.find("oneplus") != std::string::npos ||
        vl.find("mobile") != std::string::npos) {
        return "Phone";
    }
    if (sl.find("_smb") != std::string::npos || vl.find("microsoft") != std::string::npos ||
        nl.find("desktop-") != std::string::npos || nl.find("laptop-") != std::string::npos) {
        return "Windows";
    }
    if (vl.find("raspberry") != std::string::npos || sl.find("_workstation") != std::string::npos ||
        nl.find("ubuntu") != std::string::npos || nl.find("linux") != std::string::npos) {
        return "Linux";
    }
    if (vl.find("roku") != std::string::npos || vl.find("sonos") != std::string::npos ||
        sl.find("googlecast") != std::string::npos) {
        return "Media";
    }
    return "LAN Device";
}

std::string DiscoveryEngine::build_localsend_announcement(const std::string& alias,
                                                          const std::string& fingerprint,
                                                          uint16_t http_port,
                                                          bool announce) {
    std::ostringstream oss;
    oss << "{\"alias\":\"" << json_escape_str(alias.empty() ? "StarNet-PC" : alias)
        << "\",\"version\":\"2.1\""
        << ",\"deviceModel\":\"StarNet\""
        << ",\"deviceType\":\"desktop\""
        << ",\"fingerprint\":\"" << json_escape_str(fingerprint.empty() ? "starnet-node" : fingerprint)
        << "\",\"port\":" << http_port
        << ",\"protocol\":\"http\""
        << ",\"download\":true"
        << ",\"announce\":" << (announce ? "true" : "false") << "}";
    return oss.str();
}

std::optional<LanDevice> DiscoveryEngine::parse_localsend_announcement(const std::string& json_payload,
                                                                       uint32_t src_ip) {
    if (json_payload.size() < 10 || json_payload.find('{') == std::string::npos) return std::nullopt;
    std::string alias = json_extract_string(json_payload, "alias");
    std::string fp = json_extract_string(json_payload, "fingerprint");
    if (alias.empty() || fp.empty()) return std::nullopt;

    int port = json_extract_int(json_payload, "port", 53317);
    if (port <= 0 || port > 65535) port = 53317;
    std::string proto = to_lower(json_extract_string(json_payload, "protocol"));
    std::string model = json_extract_string(json_payload, "deviceModel");
    std::string dtype = to_lower(json_extract_string(json_payload, "deviceType"));

    LanDevice dev;
    dev.id = "ls:" + fp;
    dev.name = alias;
    dev.ipv4 = src_ip;
    dev.vendor = model.empty() ? "LocalSend" : model;
    if (dtype == "mobile") dev.device_type = "Phone";
    else if (dtype == "headless" || dtype == "server") dev.device_type = "Linux";
    else dev.device_type = "LocalSend";
    dev.protocol = "localsend";
    dev.port = static_cast<uint16_t>(port);
    dev.localsend_https = (proto == "https");
    dev.can_direct_push = !dev.localsend_https; // Zero-dep direct HTTP v2 push supported out of box
    dev.last_seen = std::chrono::steady_clock::now();
    return dev;
}

bool DiscoveryEngine::parse_mdns_response_device(const uint8_t* pkt, size_t len, uint32_t src_ip,
                                                 std::string& out_name, std::string& out_service_hint,
                                                 uint32_t& out_ipv4) {
    out_name.clear();
    out_service_hint.clear();
    out_ipv4 = src_ip;
    if (!pkt || len < 12) return false;
    if ((pkt[2] & 0x80u) == 0) return false; // Must be response (QR=1)

    uint16_t qdcount = static_cast<uint16_t>((static_cast<uint16_t>(pkt[4]) << 8) | pkt[5]);
    uint16_t ancount = static_cast<uint16_t>((static_cast<uint16_t>(pkt[6]) << 8) | pkt[7]);
    uint16_t nscount = static_cast<uint16_t>((static_cast<uint16_t>(pkt[8]) << 8) | pkt[9]);
    uint16_t arcount = static_cast<uint16_t>((static_cast<uint16_t>(pkt[10]) << 8) | pkt[11]);
    uint32_t total_rr = static_cast<uint32_t>(ancount) + nscount + arcount;
    if (total_rr == 0 || total_rr > 64) return false;

    size_t pos = 12;
    for (uint16_t i = 0; i < qdcount && pos < len; ++i) {
        std::string tmp;
        if (!decode_dns_name_compressed(pkt, len, pos, tmp)) return false;
        if (pos + 4 > len) return false;
        pos += 4;
    }

    for (uint32_t i = 0; i < total_rr && pos < len; ++i) {
        std::string rr_name;
        if (!decode_dns_name_compressed(pkt, len, pos, rr_name)) break;
        if (pos + 10 > len) break;
        uint16_t rtype = static_cast<uint16_t>((static_cast<uint16_t>(pkt[pos]) << 8) | pkt[pos + 1]);
        uint16_t rdlen = static_cast<uint16_t>((static_cast<uint16_t>(pkt[pos + 8]) << 8) | pkt[pos + 9]);
        pos += 10;
        if (pos + rdlen > len) break;

        if (rtype == 1 && rdlen == 4) { // A record
            uint32_t ip = (static_cast<uint32_t>(pkt[pos]) << 24) |
                          (static_cast<uint32_t>(pkt[pos + 1]) << 16) |
                          (static_cast<uint32_t>(pkt[pos + 2]) << 8) |
                          static_cast<uint32_t>(pkt[pos + 3]);
            if (ip != 0 && (ip >> 24) != 127) {
                out_ipv4 = ip;
                if (out_name.empty()) out_name = rr_name;
            }
        } else if (rtype == 12 || rtype == 33) { // PTR or SRV service hint
            std::string lower_rr = to_lower(rr_name);
            if (out_service_hint.empty() && lower_rr.find("._tcp") != std::string::npos) {
                out_service_hint = lower_rr;
            }
            if (rtype == 33 && rdlen > 6) {
                size_t tpos = pos + 6;
                std::string target;
                if (decode_dns_name_compressed(pkt, len, tpos, target) && out_name.empty()) {
                    out_name = target;
                }
            }
        }
        pos += rdlen;
    }

    if (out_name.empty()) return false;
    // Strip trailing ".local" for friendlier display
    std::string nl = to_lower(out_name);
    if (nl.size() > 6 && nl.substr(nl.size() - 6) == ".local") {
        out_name = out_name.substr(0, out_name.size() - 6);
    }
    return !out_name.empty() && out_ipv4 != 0;
}

bool DiscoveryEngine::ingest_localsend_announcement(const std::string& json_payload, uint32_t src_ip) {
    auto dev = parse_localsend_announcement(json_payload, src_ip);
    if (!dev.has_value()) return false;
    std::lock_guard<std::mutex> lk(mu_);
    if (dev->id == "ls:" + cfg_.node_id) return false; // Ignore self
    localsend_devices_[dev->id] = *dev;
    return true;
}

void DiscoveryEngine::ingest_arp_entry(uint32_t ipv4, const std::string& mac, uint32_t local_ipv4) {
    if (ipv4 == 0 || ipv4 == local_ipv4) return;
    // Skip multicast (224.0.0.0/4), loopback (127.0.0.0/8), and broadcast (x.x.x.255 / 255.255.255.255)
    uint8_t first = static_cast<uint8_t>((ipv4 >> 24) & 0xFFu);
    uint8_t last = static_cast<uint8_t>(ipv4 & 0xFFu);
    if (first == 127 || first >= 224 || last == 255 || last == 0) return;
    if (mac.empty() || mac == "00:00:00:00:00:00" || to_lower(mac) == "ff:ff:ff:ff:ff:ff") return;

    std::lock_guard<std::mutex> lk(mu_);
    if (ipv4 == cfg_.advertise_ipv4) return;

    auto& dev = passive_lan_devices_[ipv4];
    dev.id = "lan:" + format_ipv4(ipv4);
    dev.ipv4 = ipv4;
    dev.mac = mac;
    std::string vendor = lookup_mac_vendor(mac);
    if (!vendor.empty()) dev.vendor = vendor;
    if (dev.name.empty() || dev.name == format_ipv4(ipv4)) {
        dev.name = vendor.empty() ? ("Device " + format_ipv4(ipv4)) : (vendor + " (" + format_ipv4(ipv4) + ")");
    }
    if (dev.protocol.empty()) dev.protocol = "arp";
    dev.device_type = classify_device_type(dev.name, dev.vendor, "");
    dev.can_direct_push = false;
    dev.last_seen = std::chrono::steady_clock::now();
}

void DiscoveryEngine::ingest_mdns_device(uint32_t ipv4, const std::string& hostname,
                                         const std::string& service_hint) {
    if (ipv4 == 0 || hostname.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    if (ipv4 == cfg_.advertise_ipv4 || to_lower(hostname) == to_lower(cfg_.node_name)) return;

    auto& dev = passive_lan_devices_[ipv4];
    dev.id = "lan:" + format_ipv4(ipv4);
    dev.ipv4 = ipv4;
    dev.name = hostname;
    dev.protocol = "mdns";
    dev.device_type = classify_device_type(hostname, dev.vendor, service_hint);
    dev.can_direct_push = false;
    dev.last_seen = std::chrono::steady_clock::now();
}

void DiscoveryEngine::register_web_client(const std::string& client_id, const std::string& name,
                                          uint32_t ipv4, const std::string& device_type) {
    if (client_id.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    LanDevice dev;
    dev.id = "web:" + client_id;
    dev.name = name.empty() ? ("Browser (" + format_ipv4(ipv4) + ")") : name;
    dev.ipv4 = ipv4;
    dev.vendor = "Web Browser";
    dev.device_type = device_type.empty() ? "Phone/Browser" : device_type;
    dev.protocol = "web-drop";
    dev.port = 0;
    dev.can_direct_push = true; // Instant live browser push notification + 1-tap download!
    dev.last_seen = std::chrono::steady_clock::now();
    web_clients_[client_id] = std::move(dev);
}

std::vector<LanDevice> DiscoveryEngine::list_all_lan_devices() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<LanDevice> out;
    std::unordered_map<uint32_t, bool> covered_ips;
    auto now = std::chrono::steady_clock::now();

    // 1. StarNet PCs (highest priority — full multi-GB streaming + SMB3 + clipboard)
    for (const auto& [id, p] : peers_) {
        LanDevice d;
        d.id = "starnet:" + p.node_id;
        d.name = p.node_name;
        d.ipv4 = p.ipv4;
        d.mac = p.mac;
        d.vendor = p.mac.empty() ? "StarNet" : lookup_mac_vendor(p.mac);
        if (d.vendor.empty()) d.vendor = "StarNet";
        d.device_type = "StarNet";
        d.protocol = "starnet";
        d.port = p.file_share_port;
        d.can_direct_push = true;
        d.last_seen = p.last_seen;
        if (p.ipv4 != 0) covered_ips[p.ipv4] = true;
        out.push_back(std::move(d));
    }

    // 2. LocalSend v2 devices (iPhones, Androids, Macs, Linux, Windows running LocalSend)
    for (const auto& [id, d] : localsend_devices_) {
        if (now - d.last_seen > std::chrono::seconds(45)) continue;
        if (d.ipv4 != 0) covered_ips[d.ipv4] = true;
        out.push_back(d);
    }

    // 3. Live Web-Drop browsers / phones currently open on /drop or /_starnet/
    for (const auto& [cid, d] : web_clients_) {
        if (now - d.last_seen > std::chrono::seconds(25)) continue;
        if (d.ipv4 != 0) covered_ips[d.ipv4] = true;
        out.push_back(d);
    }

    // 4. Passive LAN devices (mDNS + ARP table — iPhones, Macs, Androids, Printers, NAS, etc.)
    for (const auto& [ip, d] : passive_lan_devices_) {
        if (now - d.last_seen > std::chrono::seconds(180)) continue;
        if (covered_ips.count(ip)) continue; // Already represented by StarNet/LocalSend/Web-Drop
        out.push_back(d);
    }

    auto rank = [](const std::string& proto) -> int {
        if (proto == "starnet") return 0;
        if (proto == "web-drop") return 1;
        if (proto == "localsend") return 2;
        if (proto == "mdns") return 3;
        return 4;
    };
    std::sort(out.begin(), out.end(), [&](const LanDevice& a, const LanDevice& b) {
        int ra = rank(a.protocol), rb = rank(b.protocol);
        if (ra != rb) return ra < rb;
        return to_lower(a.name) < to_lower(b.name);
    });
    return out;
}

std::optional<LanDevice> DiscoveryEngine::find_lan_device(const std::string& id_or_name_or_ip) const {
    auto all = list_all_lan_devices();
    std::string target = to_lower(id_or_name_or_ip);
    for (const auto& d : all) {
        if (to_lower(d.id) == target || to_lower(d.name) == target ||
            format_ipv4(d.ipv4) == target) {
            return d;
        }
    }
    return std::nullopt;
}

std::vector<PeerInfo> DiscoveryEngine::list_peers() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<PeerInfo> out;
    out.reserve(peers_.size());
    for (const auto& [id, p] : peers_) {
        out.push_back(p);
    }
    return out;
}

std::optional<PeerInfo> DiscoveryEngine::find_peer(const std::string& name_or_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::string target = to_lower(name_or_id);
    for (const auto& [id, p] : peers_) {
        if (to_lower(id) == target || to_lower(p.node_name) == target ||
            to_lower(p.node_name + "." + p.domain) == target) {
            return p;
        }
    }
    return std::nullopt;
}

std::optional<std::string> DiscoveryEngine::lookup_known_mac(const std::string& name_or_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::string target = to_lower(name_or_id);
    auto it = known_macs_.find(target);
    if (it != known_macs_.end()) return it->second;
    for (const auto& [id, p] : peers_) {
        if (!p.mac.empty() && (to_lower(id) == target || to_lower(p.node_name) == target)) {
            return p.mac;
        }
    }
    return std::nullopt;
}

} // namespace starnet
