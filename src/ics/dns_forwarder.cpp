#include "starnet/dns_forwarder.hpp"
#include "starnet/log.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <sstream>

namespace starnet {

namespace {

constexpr uint16_t DNS_TYPE_A    = 1;
constexpr uint16_t DNS_TYPE_PTR  = 12;
constexpr uint16_t DNS_TYPE_AAAA = 28;
constexpr uint16_t DNS_CLASS_IN  = 1;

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

bool parse_qname(const uint8_t* pkt, size_t len, size_t& offset, std::string& out_name) {
    out_name.clear();
    size_t pos = offset;
    bool jumped = false;
    int jumps = 0;

    while (pos < len) {
        uint8_t label_len = pkt[pos];
        if (label_len == 0) {
            if (!jumped) offset = pos + 1;
            return true;
        }
        if ((label_len & 0xC0u) == 0xC0u) {
            if (pos + 1 >= len || ++jumps > 10) return false;
            uint16_t ptr = static_cast<uint16_t>(((label_len & 0x3Fu) << 8) | pkt[pos + 1]);
            if (ptr >= len) return false;
            if (!jumped) {
                offset = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        pos++;
        if (pos + label_len > len) return false;
        if (!out_name.empty()) out_name.push_back('.');
        out_name.append(reinterpret_cast<const char*>(pkt + pos), label_len);
        pos += label_len;
    }
    return false;
}

void encode_qname(std::vector<uint8_t>& out, const std::string& name) {
    size_t start = 0;
    while (start < name.size()) {
        auto dot = name.find('.', start);
        if (dot == std::string::npos) dot = name.size();
        size_t seg_len = dot - start;
        if (seg_len > 0 && seg_len <= 63) {
            out.push_back(static_cast<uint8_t>(seg_len));
            out.insert(out.end(), name.begin() + static_cast<std::ptrdiff_t>(start),
                       name.begin() + static_cast<std::ptrdiff_t>(dot));
        }
        start = dot + 1;
    }
    out.push_back(0);
}

std::vector<uint8_t> build_a_response(const uint8_t* query, size_t q_end, uint32_t ipv4_host, uint32_t ttl = 60) {
    std::vector<uint8_t> resp;
    resp.reserve(q_end + 16);
    resp.push_back(query[0]);
    resp.push_back(query[1]);
    uint8_t rd = query[2] & 0x01u;
    resp.push_back(static_cast<uint8_t>(0x84u | rd));
    resp.push_back(0x80u);
    write_be16(resp, 1);
    write_be16(resp, 1);
    write_be16(resp, 0);
    write_be16(resp, 0);
    resp.insert(resp.end(), query + 12, query + q_end);
    write_be16(resp, 0xC00Cu);
    write_be16(resp, DNS_TYPE_A);
    write_be16(resp, DNS_CLASS_IN);
    write_be32(resp, ttl);
    write_be16(resp, 4);
    write_be32(resp, ipv4_host);
    return resp;
}

std::vector<uint8_t> build_aaaa_response(const uint8_t* query, size_t q_end, const std::vector<uint8_t>& ipv6, uint32_t ttl = 60) {
    std::vector<uint8_t> resp;
    resp.reserve(q_end + 28);
    resp.push_back(query[0]);
    resp.push_back(query[1]);
    uint8_t rd = query[2] & 0x01u;
    resp.push_back(static_cast<uint8_t>(0x84u | rd));
    resp.push_back(0x80u);
    write_be16(resp, 1);
    write_be16(resp, 1);
    write_be16(resp, 0);
    write_be16(resp, 0);
    resp.insert(resp.end(), query + 12, query + q_end);
    write_be16(resp, 0xC00Cu);
    write_be16(resp, DNS_TYPE_AAAA);
    write_be16(resp, DNS_CLASS_IN);
    write_be32(resp, ttl);
    write_be16(resp, 16);
    resp.insert(resp.end(), ipv6.begin(), ipv6.begin() + 16);
    return resp;
}

std::vector<uint8_t> build_ptr_response(const uint8_t* query, size_t q_end, const std::string& target_fqdn, uint32_t ttl = 60) {
    std::vector<uint8_t> rdata;
    encode_qname(rdata, target_fqdn);
    std::vector<uint8_t> resp;
    resp.reserve(q_end + 12 + rdata.size());
    resp.push_back(query[0]);
    resp.push_back(query[1]);
    uint8_t rd = query[2] & 0x01u;
    resp.push_back(static_cast<uint8_t>(0x84u | rd));
    resp.push_back(0x80u);
    write_be16(resp, 1);
    write_be16(resp, 1);
    write_be16(resp, 0);
    write_be16(resp, 0);
    resp.insert(resp.end(), query + 12, query + q_end);
    write_be16(resp, 0xC00Cu);
    write_be16(resp, DNS_TYPE_PTR);
    write_be16(resp, DNS_CLASS_IN);
    write_be32(resp, ttl);
    write_be16(resp, static_cast<uint16_t>(rdata.size()));
    resp.insert(resp.end(), rdata.begin(), rdata.end());
    return resp;
}

bool parse_in_addr_arpa(const std::string& qname, uint32_t& out_ip_host) {
    const std::string suffix = ".in-addr.arpa";
    if (qname.size() <= suffix.size() ||
        qname.compare(qname.size() - suffix.size(), suffix.size(), suffix) != 0) {
        return false;
    }
    std::string prefix = qname.substr(0, qname.size() - suffix.size());
    uint32_t rev = 0;
    if (!parse_ipv4(prefix, rev)) return false;
    // Reverse octet order: d.c.b.a -> a.b.c.d
    out_ip_host = ((rev & 0xFFu) << 24) | (((rev >> 8) & 0xFFu) << 16) |
                  (((rev >> 16) & 0xFFu) << 8) | ((rev >> 24) & 0xFFu);
    return true;
}

std::vector<uint8_t> build_nxdomain_response(const uint8_t* query, size_t q_end) {
    std::vector<uint8_t> resp;
    resp.reserve(q_end);
    resp.push_back(query[0]);
    resp.push_back(query[1]);
    uint8_t rd = query[2] & 0x01u;
    resp.push_back(static_cast<uint8_t>(0x84u | rd));
    resp.push_back(0x83u); // RA=1, RCODE=3 (NXDOMAIN)
    write_be16(resp, 1);
    write_be16(resp, 0);
    write_be16(resp, 0);
    write_be16(resp, 0);
    resp.insert(resp.end(), query + 12, query + q_end);
    return resp;
}

} // namespace

DnsForwarder::~DnsForwarder() {
    stop();
}

std::string DnsForwarder::normalize_name(std::string name) {
    while (!name.empty() && name.back() == '.') name.pop_back();
    std::transform(name.begin(), name.end(), name.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return name;
}

void DnsForwarder::configure(const DnsConfig& cfg) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_ = cfg;
    cfg_.local_domain = normalize_name(cfg_.local_domain);
    adblock_enabled_.store(cfg.enable_adblock);
    if (blocked_domains_.empty()) {
        static const char* kDefaultBlocked[] = {
            "doubleclick.net", "googlesyndication.com", "googleadservices.com",
            "adservice.google.com", "pagead2.googlesyndication.com",
            "ads.facebook.com", "pixel.facebook.com",
            "telemetry.microsoft.com", "vortex.data.microsoft.com",
            "settings-win.data.microsoft.com", "ads.yahoo.com", "adnxs.com"
        };
        for (const char* d : kDefaultBlocked) blocked_domains_.insert(d);
    }
}

void DnsForwarder::set_adblock_enabled(bool enabled) {
    adblock_enabled_.store(enabled);
}

void DnsForwarder::add_blocked_domain(const std::string& domain) {
    std::string norm = normalize_name(domain);
    if (norm.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    blocked_domains_.insert(norm);
}

void DnsForwarder::remove_blocked_domain(const std::string& domain) {
    std::string norm = normalize_name(domain);
    if (norm.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    blocked_domains_.erase(norm);
}

size_t DnsForwarder::load_blocklist_file(const std::string& path) {
    std::ifstream f(path);
    if (!f.is_open()) return 0;
    size_t added = 0;
    std::string line;
    std::lock_guard<std::mutex> lk(mu_);
    while (std::getline(f, line)) {
        auto hash = line.find('#');
        if (hash != std::string::npos) line.resize(hash);
        std::istringstream ss(line);
        std::string tok1, tok2;
        if (!(ss >> tok1)) continue;
        std::string dom = (ss >> tok2) ? tok2 : tok1;
        dom = normalize_name(dom);
        if (!dom.empty() && dom != "localhost" && dom.find('.') != std::string::npos) {
            if (blocked_domains_.insert(dom).second) ++added;
        }
    }
    return added;
}

bool DnsForwarder::is_domain_blocked(const std::string& qname) const {
    if (!adblock_enabled_.load()) return false;
    std::string norm = normalize_name(qname);
    if (norm.empty()) return false;
    std::lock_guard<std::mutex> lk(mu_);
    if (blocked_domains_.count(norm) > 0) return true;
    size_t pos = norm.find('.');
    while (pos != std::string::npos) {
        std::string parent = norm.substr(pos + 1);
        if (blocked_domains_.count(parent) > 0) return true;
        pos = norm.find('.', pos + 1);
    }
    return false;
}

size_t DnsForwarder::blocked_domain_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return blocked_domains_.size();
}

void DnsForwarder::record_query_log(const std::string& domain, uint16_t qtype, bool blocked) {
    std::lock_guard<std::mutex> lk(mu_);
    if (query_log_.size() >= 64) query_log_.erase(query_log_.begin());
    query_log_.push_back({domain, qtype, blocked});
}

std::vector<DnsQueryLogEntry> DnsForwarder::recent_queries() const {
    std::lock_guard<std::mutex> lk(mu_);
    return query_log_;
}

void DnsForwarder::set_local_record(const std::string& hostname, uint32_t ipv4_host) {
    std::lock_guard<std::mutex> lk(mu_);
    std::string norm = normalize_name(hostname);
    if (norm.empty()) return;
    local_records_[norm] = ipv4_host;

    auto dot = norm.find('.');
    std::string short_name = (dot == std::string::npos) ? norm : norm.substr(0, dot);
    local_records_[short_name] = ipv4_host;
    std::string fqdn = short_name;
    if (!cfg_.local_domain.empty()) {
        fqdn = short_name + "." + cfg_.local_domain;
        local_records_[fqdn] = ipv4_host;
    }
    local_records_[short_name + ".local"] = ipv4_host;
    if (ipv4_host != 0) {
        reverse_records_[ipv4_host] = fqdn;
    }
}

void DnsForwarder::set_local_ipv6_record(const std::string& hostname, const uint8_t ipv6_bytes[16]) {
    if (!ipv6_bytes) return;
    std::lock_guard<std::mutex> lk(mu_);
    std::string norm = normalize_name(hostname);
    if (norm.empty()) return;
    std::vector<uint8_t> v6(ipv6_bytes, ipv6_bytes + 16);
    auto dot = norm.find('.');
    std::string short_name = (dot == std::string::npos) ? norm : norm.substr(0, dot);
    local_ipv6_records_[norm] = v6;
    local_ipv6_records_[short_name] = v6;
    if (!cfg_.local_domain.empty()) {
        local_ipv6_records_[short_name + "." + cfg_.local_domain] = v6;
    }
    local_ipv6_records_[short_name + ".local"] = v6;
}

void DnsForwarder::remove_local_record(const std::string& hostname) {
    std::lock_guard<std::mutex> lk(mu_);
    std::string norm = normalize_name(hostname);
    auto dot = norm.find('.');
    std::string short_name = (dot == std::string::npos) ? norm : norm.substr(0, dot);
    auto it = local_records_.find(short_name);
    if (it != local_records_.end()) {
        reverse_records_.erase(it->second);
    }
    local_records_.erase(norm);
    local_records_.erase(short_name);
    local_ipv6_records_.erase(norm);
    local_ipv6_records_.erase(short_name);
    if (!cfg_.local_domain.empty()) {
        local_records_.erase(short_name + "." + cfg_.local_domain);
        local_ipv6_records_.erase(short_name + "." + cfg_.local_domain);
    }
    local_records_.erase(short_name + ".local");
    local_ipv6_records_.erase(short_name + ".local");
}

size_t DnsForwarder::flush_cache() {
    std::lock_guard<std::mutex> lk(mu_);
    size_t count = cache_.size();
    cache_.clear();
    return count;
}

std::optional<uint32_t> DnsForwarder::resolve_local(const std::string& qname) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::string norm = normalize_name(qname);
    auto it = local_records_.find(norm);
    if (it != local_records_.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::optional<std::string> DnsForwarder::reverse_lookup(uint32_t ipv4_host) const {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = reverse_records_.find(ipv4_host);
    if (it != reverse_records_.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::vector<std::pair<std::string, uint32_t>> DnsForwarder::list_local_records() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::pair<std::string, uint32_t>> out;
    out.reserve(local_records_.size());
    for (const auto& kv : local_records_) {
        out.push_back(kv);
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::vector<uint8_t> DnsForwarder::build_a_query(uint16_t txid, const std::string& qname) {
    std::vector<uint8_t> pkt;
    write_be16(pkt, txid);
    write_be16(pkt, 0x0100u);
    write_be16(pkt, 1);
    write_be16(pkt, 0);
    write_be16(pkt, 0);
    write_be16(pkt, 0);
    encode_qname(pkt, normalize_name(qname));
    write_be16(pkt, DNS_TYPE_A);
    write_be16(pkt, DNS_CLASS_IN);
    return pkt;
}

std::vector<uint8_t> DnsForwarder::build_ptr_query(uint16_t txid, uint32_t ipv4_host) {
    std::string rev = std::to_string(ipv4_host & 0xFFu) + "." +
                      std::to_string((ipv4_host >> 8) & 0xFFu) + "." +
                      std::to_string((ipv4_host >> 16) & 0xFFu) + "." +
                      std::to_string((ipv4_host >> 24) & 0xFFu) + ".in-addr.arpa";
    std::vector<uint8_t> pkt;
    write_be16(pkt, txid);
    write_be16(pkt, 0x0100u);
    write_be16(pkt, 1);
    write_be16(pkt, 0);
    write_be16(pkt, 0);
    write_be16(pkt, 0);
    encode_qname(pkt, rev);
    write_be16(pkt, DNS_TYPE_PTR);
    write_be16(pkt, DNS_CLASS_IN);
    return pkt;
}

bool DnsForwarder::start() {
    if (running_.load()) return true;
    sock_ = create_udp_socket(cfg_.listen_port, cfg_.bind_ip, false, true);
    if (!sock_.valid()) {
        log_warn("DNS", "Unable to bind UDP port " + std::to_string(cfg_.listen_port));
        return false;
    }
    set_socket_recv_timeout(sock_.get(), 250);
    bound_port_.store(get_bound_port(sock_.get()));
    running_.store(true);
    worker_ = std::thread(&DnsForwarder::serve_loop, this);
    log_info("DNS", "DNS forwarder listening on UDP port " + std::to_string(bound_port_.load()) +
             " (local zone: *." + cfg_.local_domain + ")");
    return true;
}

void DnsForwarder::stop() {
    running_.store(false);
    sock_.reset();
    if (worker_.joinable()) {
        worker_.join();
    }
    bound_port_.store(0);
}

void DnsForwarder::serve_loop() {
    uint8_t buf[1500];
    while (running_.load()) {
        sockaddr_in src{};
#ifdef _WIN32
        int srclen = sizeof(src);
        int n = recvfrom(sock_.get(), reinterpret_cast<char*>(buf), sizeof(buf), 0,
                         reinterpret_cast<sockaddr*>(&src), &srclen);
#else
        socklen_t srclen = sizeof(src);
        ssize_t n = recvfrom(sock_.get(), buf, sizeof(buf), 0,
                             reinterpret_cast<sockaddr*>(&src), &srclen);
#endif
        if (n <= 0) continue;

        auto resp = handle_query(buf, static_cast<size_t>(n), true);
        if (!resp.has_value()) continue;

        sendto(sock_.get(), reinterpret_cast<const char*>(resp->data()),
               static_cast<int>(resp->size()), 0,
               reinterpret_cast<sockaddr*>(&src), sizeof(src));
    }
}

std::optional<std::vector<uint8_t>> DnsForwarder::handle_query(const uint8_t* query, size_t len, bool allow_upstream) {
    if (!query || len < 17) return std::nullopt;
    uint16_t qdcount = read_be16(query + 4);
    if (qdcount == 0) return std::nullopt;

    size_t pos = 12;
    std::string qname;
    if (!parse_qname(query, len, pos, qname)) return std::nullopt;
    if (pos + 4 > len) return std::nullopt;

    uint16_t qtype = read_be16(query + pos);
    uint16_t qclass = read_be16(query + pos + 2);
    size_t q_end = pos + 4;
    std::string norm = normalize_name(qname);
    total_queries_.fetch_add(1);

    // 0. Built-in DNS Ad/Tracker Blocker sinkhole (0.0.0.0 for A, NXDOMAIN otherwise)
    if (is_domain_blocked(norm)) {
        blocked_queries_.fetch_add(1);
        record_query_log(norm, qtype, true);
        if (qclass == DNS_CLASS_IN && qtype == DNS_TYPE_A) {
            return build_a_response(query, q_end, 0u, 60);
        }
        return build_nxdomain_response(query, q_end);
    }
    record_query_log(norm, qtype, false);

    // 1. Check authoritative local LAN records first (A, AAAA, and reverse PTR)
    if (qclass == DNS_CLASS_IN && qtype == DNS_TYPE_A) {
        auto local_ip = resolve_local(norm);
        if (local_ip.has_value()) {
            return build_a_response(query, q_end, *local_ip, 30);
        }
    } else if (qclass == DNS_CLASS_IN && qtype == DNS_TYPE_AAAA) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = local_ipv6_records_.find(norm);
        if (it != local_ipv6_records_.end() && it->second.size() == 16) {
            return build_aaaa_response(query, q_end, it->second, 30);
        }
    } else if (qclass == DNS_CLASS_IN && qtype == DNS_TYPE_PTR) {
        uint32_t rev_ip = 0;
        if (parse_in_addr_arpa(norm, rev_ip)) {
            auto host = reverse_lookup(rev_ip);
            if (host.has_value()) {
                return build_ptr_response(query, q_end, *host, 30);
            }
        }
    }

    // If query is in our authoritative local zone (*.starnet) and not found, reply NXDOMAIN immediately
    bool is_local_zone = false;
    {
        std::lock_guard<std::mutex> lk(mu_);
        std::string suffix = "." + cfg_.local_domain;
        if (!cfg_.local_domain.empty() &&
            (norm == cfg_.local_domain ||
             (norm.size() > suffix.size() && norm.compare(norm.size() - suffix.size(), suffix.size(), suffix) == 0))) {
            is_local_zone = true;
        }
    }
    if (is_local_zone) {
        return build_nxdomain_response(query, q_end);
    }

    // 2. Check response cache
    std::string cache_key = norm + ":" + std::to_string(qtype);
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = cache_.find(cache_key);
        if (it != cache_.end() && it->second.expires_at > std::chrono::steady_clock::now()) {
            std::vector<uint8_t> resp;
            resp.reserve(2 + it->second.response_payload.size());
            resp.push_back(query[0]);
            resp.push_back(query[1]);
            resp.insert(resp.end(), it->second.response_payload.begin(), it->second.response_payload.end());
            return resp;
        }
    }

    if (!allow_upstream) return std::nullopt;

    // 3. Forward to upstream DNS
    auto upstream_resp = forward_to_upstream(query, len);
    if (upstream_resp.has_value() && upstream_resp->size() >= 12) {
        std::lock_guard<std::mutex> lk(mu_);
        CacheEntry entry;
        entry.response_payload.assign(upstream_resp->begin() + 2, upstream_resp->end());
        entry.expires_at = std::chrono::steady_clock::now() + std::chrono::seconds(60);
        cache_[cache_key] = std::move(entry);
    }
    return upstream_resp;
}

std::optional<std::vector<uint8_t>> DnsForwarder::forward_to_upstream(const uint8_t* query, size_t len) const {
    std::vector<std::string> upstreams;
    uint32_t timeout_ms = 1500;
    {
        std::lock_guard<std::mutex> lk(mu_);
        upstreams = cfg_.upstreams;
        timeout_ms = cfg_.upstream_timeout_ms;
    }

    for (const auto& up : upstreams) {
        UniqueSocket s(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
        if (!s.valid()) continue;
        set_socket_recv_timeout(s.get(), timeout_ms);

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(53);
        uint32_t up_host = 0;
        if (!parse_ipv4(up, up_host)) continue;
        dst.sin_addr.s_addr = htonl(up_host);

        if (sendto(s.get(), reinterpret_cast<const char*>(query), static_cast<int>(len), 0,
                   reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) <= 0) {
            continue;
        }

        uint8_t rbuf[1500];
        sockaddr_in from{};
#ifdef _WIN32
        int fromlen = sizeof(from);
        int n = recvfrom(s.get(), reinterpret_cast<char*>(rbuf), sizeof(rbuf), 0,
                         reinterpret_cast<sockaddr*>(&from), &fromlen);
#else
        socklen_t fromlen = sizeof(from);
        ssize_t n = recvfrom(s.get(), rbuf, sizeof(rbuf), 0,
                             reinterpret_cast<sockaddr*>(&from), &fromlen);
#endif
        if (n >= 12 && rbuf[0] == query[0] && rbuf[1] == query[1]) {
            return std::vector<uint8_t>(rbuf, rbuf + n);
        }
    }
    return std::nullopt;
}

} // namespace starnet
