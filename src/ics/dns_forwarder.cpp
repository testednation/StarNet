#include "starnet/dns_forwarder.hpp"
#include "starnet/log.hpp"
#include "starnet/mesh_overlay.hpp"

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
    allowed_domains_.erase(norm);
    blocked_domains_.insert(norm);
}

void DnsForwarder::remove_blocked_domain(const std::string& domain) {
    std::string norm = normalize_name(domain);
    if (norm.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    blocked_domains_.erase(norm);
}

void DnsForwarder::add_allowed_domain(const std::string& domain) {
    std::string norm = normalize_name(domain);
    if (norm.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    blocked_domains_.erase(norm);
    allowed_domains_.insert(norm);
}

void DnsForwarder::remove_allowed_domain(const std::string& domain) {
    std::string norm = normalize_name(domain);
    if (norm.empty()) return;
    std::lock_guard<std::mutex> lk(mu_);
    allowed_domains_.erase(norm);
}

std::vector<std::string> DnsForwarder::list_allowed_domains() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::string> out(allowed_domains_.begin(), allowed_domains_.end());
    std::sort(out.begin(), out.end());
    return out;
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
    // Allowlist always wins over denylist (exact or parent match)
    if (allowed_domains_.count(norm) > 0) return false;
    {
        size_t apos = norm.find('.');
        while (apos != std::string::npos) {
            if (allowed_domains_.count(norm.substr(apos + 1)) > 0) return false;
            apos = norm.find('.', apos + 1);
        }
    }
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

bool DnsForwarder::set_custom_record(const std::string& fqdn, const std::string& ip_str) {
    std::string norm = normalize_name(fqdn);
    if (norm.empty() || ip_str.empty()) return false;
    uint32_t ip4 = 0;
    if (parse_ipv4(ip_str, ip4)) {
        std::lock_guard<std::mutex> lk(mu_);
        local_records_[norm] = ip4;
        if (ip4 != 0) reverse_records_[ip4] = norm;
        cache_.erase(norm + ":1");
        return true;
    }
    uint8_t ip6[16]{};
    if (parse_ipv6(ip_str, ip6)) {
        std::lock_guard<std::mutex> lk(mu_);
        local_ipv6_records_[norm] = std::vector<uint8_t>(ip6, ip6 + 16);
        cache_.erase(norm + ":28");
        return true;
    }
    return false;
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

std::vector<std::pair<std::string, std::string>> DnsForwarder::list_local_ipv6_records() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::pair<std::string, std::string>> out;
    out.reserve(local_ipv6_records_.size());
    for (const auto& [name, bytes] : local_ipv6_records_) {
        if (bytes.size() != 16) continue;
        char buf[64]{};
        std::snprintf(buf, sizeof(buf), "%x:%x:%x:%x:%x:%x:%x:%x",
                      (bytes[0] << 8) | bytes[1], (bytes[2] << 8) | bytes[3],
                      (bytes[4] << 8) | bytes[5], (bytes[6] << 8) | bytes[7],
                      (bytes[8] << 8) | bytes[9], (bytes[10] << 8) | bytes[11],
                      (bytes[12] << 8) | bytes[13], (bytes[14] << 8) | bytes[15]);
        out.push_back({name, buf});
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

std::vector<uint8_t> DnsForwarder::build_aaaa_query(uint16_t txid, const std::string& qname) {
    std::vector<uint8_t> pkt;
    write_be16(pkt, txid);
    write_be16(pkt, 0x0100u);
    write_be16(pkt, 1);
    write_be16(pkt, 0);
    write_be16(pkt, 0);
    write_be16(pkt, 0);
    encode_qname(pkt, normalize_name(qname));
    write_be16(pkt, DNS_TYPE_AAAA);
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

    // 3. Forward to upstream DNS (Encrypted DNSCrypt v2 / DoH first if enabled, fallback to UDP:53)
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

namespace {

bool base64url_decode(const std::string& in, std::vector<uint8_t>& out) {
    out.clear();
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-' || c == '+') return 62;
        if (c == '_' || c == '/') return 63;
        return -1;
    };
    uint32_t acc = 0;
    int bits = 0;
    for (char c : in) {
        if (c == '=' || c == ' ' || c == '\r' || c == '\n') continue;
        int v = val(c);
        if (v < 0) return false;
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFFu));
        }
    }
    return !out.empty();
}

} // namespace

DnsCryptStamp DnsForwarder::parse_sdns_stamp(const std::string& stamp) {
    DnsCryptStamp s;
    if (stamp.rfind("sdns://", 0) != 0) return s;
    std::vector<uint8_t> bin;
    if (!base64url_decode(stamp.substr(7), bin) || bin.size() < 10) return s;

    s.proto = bin[0];
    size_t pos = 9; // proto(1) + props(8)
    auto read_lp = [&](std::string& out_str) -> bool {
        if (pos >= bin.size()) return false;
        uint8_t l = bin[pos++];
        if (pos + l > bin.size()) return false;
        out_str.assign(reinterpret_cast<const char*>(bin.data() + pos), l);
        pos += l;
        return true;
    };
    auto read_lp_bytes = [&](std::vector<uint8_t>& out_b) -> bool {
        if (pos >= bin.size()) return false;
        uint8_t l = bin[pos++];
        if (pos + l > bin.size()) return false;
        out_b.assign(bin.begin() + static_cast<std::ptrdiff_t>(pos),
                     bin.begin() + static_cast<std::ptrdiff_t>(pos + l));
        pos += l;
        return true;
    };

    std::string addr_raw;
    if (!read_lp(addr_raw)) return s;
    s.addr = addr_raw;
    auto colon = addr_raw.rfind(':');
    if (colon != std::string::npos) {
        try { s.port = static_cast<uint16_t>(std::stoi(addr_raw.substr(colon + 1))); } catch (...) {}
        s.addr = addr_raw.substr(0, colon);
    }

    if (s.proto == 0x01u) {
        // DNSCrypt v2 stamp: addr, pk(32), provider_name
        std::vector<uint8_t> pk;
        if (!read_lp_bytes(pk) || pk.size() != 32) return s;
        std::memcpy(s.resolver_pk.data(), pk.data(), 32);
        if (!read_lp(s.provider_name)) return s;
        // Default client_magic = first 8 bytes of resolver_pk if cert not fetched yet
        std::memcpy(s.client_magic.data(), pk.data(), 8);
        s.valid = true;
    } else if (s.proto == 0x02u) {
        // DoH stamp: addr, vlp(hashes), hostname, path
        while (pos < bin.size()) {
            uint8_t b = bin[pos++];
            uint8_t len = b & 0x7Fu;
            if (pos + len > bin.size()) return s;
            pos += len;
            if ((b & 0x80u) == 0) break;
        }
        if (!read_lp(s.doh_host)) return s;
        if (!read_lp(s.doh_path)) return s;
        if (s.doh_path.empty()) s.doh_path = "/dns-query";
        s.valid = true;
    }
    return s;
}

std::vector<uint8_t> DnsForwarder::dnscrypt_seal_query(const std::array<uint8_t, 8>& client_magic,
                                                       const std::array<uint8_t, 32>& client_sk,
                                                       const std::array<uint8_t, 32>& resolver_pk,
                                                       const uint8_t client_nonce[12],
                                                       const uint8_t* dns_query, size_t query_len) {
    // DNSCrypt v2 (X25519-XChaCha20Poly1305):
    // shared = HChaCha20(X25519(client_sk, resolver_pk), 0^16)
    // padded = dns_query || 0x80 || 0x00... (padded to multiple of 64, min 256 bytes)
    // wire = client_magic[8] || client_pk[32] || client_nonce[12] || tag[16] || ciphertext
    auto client_pk = MeshOverlay::x25519_public_from_private(client_sk);
    auto raw_shared = MeshOverlay::x25519_scalarmult(client_sk, resolver_pk);
    uint8_t zero16[16]{};
    auto shared_key = MeshOverlay::hchacha20(raw_shared, zero16);

    std::vector<uint8_t> padded(dns_query, dns_query + query_len);
    padded.push_back(0x80u);
    size_t target = std::max<size_t>(256, ((padded.size() + 63u) / 64u) * 64u);
    padded.resize(target, 0x00u);

    Nonce24 nonce24{};
    std::memcpy(nonce24.data(), client_nonce, 12); // server half is 12 zero bytes in query
    Tag16 tag{};
    auto ct = MeshOverlay::xchacha20_poly1305_encrypt(shared_key, nonce24, nullptr, 0,
                                                      padded.data(), padded.size(), tag);

    std::vector<uint8_t> wire;
    wire.reserve(8 + 32 + 12 + 16 + ct.size());
    wire.insert(wire.end(), client_magic.begin(), client_magic.end());
    wire.insert(wire.end(), client_pk.begin(), client_pk.end());
    wire.insert(wire.end(), client_nonce, client_nonce + 12);
    wire.insert(wire.end(), tag.begin(), tag.end());
    wire.insert(wire.end(), ct.begin(), ct.end());
    return wire;
}

std::optional<std::vector<uint8_t>> DnsForwarder::dnscrypt_unseal_response(const std::array<uint8_t, 32>& client_sk,
                                                                           const std::array<uint8_t, 32>& resolver_pk,
                                                                           const uint8_t expected_client_nonce[12],
                                                                           const uint8_t* resp, size_t resp_len) {
    // Response wire: "r6fnvWJ8"[8] || client_nonce[12] || server_nonce[12] || tag[16] || ciphertext
    static constexpr uint8_t kServerMagic[8] = {'r', '6', 'f', 'n', 'v', 'W', 'J', '8'};
    if (!resp || resp_len < 8 + 24 + 16 + 1) return std::nullopt;
    if (std::memcmp(resp, kServerMagic, 8) != 0) return std::nullopt;
    if (std::memcmp(resp + 8, expected_client_nonce, 12) != 0) return std::nullopt;

    auto raw_shared = MeshOverlay::x25519_scalarmult(client_sk, resolver_pk);
    uint8_t zero16[16]{};
    auto shared_key = MeshOverlay::hchacha20(raw_shared, zero16);

    Nonce24 nonce24{};
    std::memcpy(nonce24.data(), resp + 8, 24);
    Tag16 tag{};
    std::memcpy(tag.data(), resp + 32, 16);
    auto pt = MeshOverlay::xchacha20_poly1305_decrypt(shared_key, nonce24, nullptr, 0,
                                                      resp + 48, resp_len - 48, tag);
    if (!pt.has_value() || pt->empty()) return std::nullopt;

    // Strip ISO/IEC 7816-4 padding (trailing 0x00 bytes + final 0x80 marker)
    size_t end = pt->size();
    while (end > 0 && (*pt)[end - 1] == 0x00u) --end;
    if (end == 0 || (*pt)[end - 1] != 0x80u) return std::nullopt;
    pt->resize(end - 1);
    return pt;
}

void DnsForwarder::set_encrypted_dns(bool enabled, const std::string& stamp_or_doh_url) {
    std::lock_guard<std::mutex> lk(mu_);
    cfg_.enable_encrypted_dns = enabled;
    encrypted_dns_enabled_.store(enabled);
    if (!stamp_or_doh_url.empty()) {
        if (stamp_or_doh_url.rfind("sdns://", 0) == 0) {
            auto st = parse_sdns_stamp(stamp_or_doh_url);
            if (st.valid) {
                cfg_.dnscrypt = st;
                if (st.proto == 0x02u && !st.doh_host.empty()) {
                    cfg_.doh_url = "https://" + st.doh_host + st.doh_path;
                }
            }
        } else if (stamp_or_doh_url.rfind("https://", 0) == 0) {
            cfg_.doh_url = stamp_or_doh_url;
        }
    }
    if (enabled && cfg_.doh_url.empty() && !cfg_.dnscrypt.valid) {
        cfg_.doh_url = "https://1.1.1.1/dns-query";
    }
}

std::string DnsForwarder::encrypted_dns_status() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::string mode = "OFF";
    if (cfg_.enable_encrypted_dns) {
        if (cfg_.dnscrypt.valid && cfg_.dnscrypt.proto == 0x01u) {
            mode = "DNSCrypt-v2 (" + cfg_.dnscrypt.addr + ":" + std::to_string(cfg_.dnscrypt.port) + ")";
        } else if (!cfg_.doh_url.empty()) {
            mode = "DoH (" + cfg_.doh_url + ")";
        } else {
            mode = "ON";
        }
    }
    return "EncryptedDNS: " + mode + "  encrypted_queries=" + std::to_string(encrypted_queries_.load());
}

std::optional<std::vector<uint8_t>> DnsForwarder::forward_dnscrypt(const uint8_t* query, size_t len) const {
    DnsCryptStamp st;
    uint32_t timeout_ms = 1500;
    {
        std::lock_guard<std::mutex> lk(mu_);
        st = cfg_.dnscrypt;
        timeout_ms = cfg_.upstream_timeout_ms;
    }
    if (!st.valid || st.proto != 0x01u || st.addr.empty()) return std::nullopt;
    uint32_t ip_host = 0;
    if (!parse_ipv4(st.addr, ip_host)) return std::nullopt;

    auto client_sk = MeshOverlay::generate_private_key();
    auto nonce_seed = MeshOverlay::generate_private_key();
    uint8_t cnonce[12]{};
    std::memcpy(cnonce, nonce_seed.data(), 12);

    auto wire = dnscrypt_seal_query(st.client_magic, client_sk, st.resolver_pk, cnonce, query, len);
    UniqueSocket s(socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP));
    if (!s.valid()) return std::nullopt;
    set_socket_recv_timeout(s.get(), timeout_ms);

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(st.port ? st.port : 443);
    dst.sin_addr.s_addr = htonl(ip_host);
    if (sendto(s.get(), reinterpret_cast<const char*>(wire.data()), static_cast<int>(wire.size()), 0,
               reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) <= 0) {
        return std::nullopt;
    }
    uint8_t rbuf[2048]{};
    sockaddr_in from{};
    socklen_t flen = sizeof(from);
    auto n = recvfrom(s.get(), reinterpret_cast<char*>(rbuf), sizeof(rbuf), 0,
                      reinterpret_cast<sockaddr*>(&from), &flen);
    if (n <= 48) return std::nullopt;
    auto plain = dnscrypt_unseal_response(client_sk, st.resolver_pk, cnonce, rbuf, static_cast<size_t>(n));
    if (plain.has_value() && plain->size() >= 12) {
        const_cast<std::atomic<uint64_t>&>(encrypted_queries_).fetch_add(1);
        return plain;
    }
    return std::nullopt;
}

std::optional<std::vector<uint8_t>> DnsForwarder::forward_doh(const uint8_t* query, size_t len) const {
#ifdef _WIN32
    std::string url;
    uint32_t timeout_ms = 2000;
    {
        std::lock_guard<std::mutex> lk(mu_);
        url = cfg_.doh_url;
        timeout_ms = cfg_.upstream_timeout_ms;
    }
    if (url.rfind("https://", 0) != 0) return std::nullopt;
    std::string rest = url.substr(8);
    auto slash = rest.find('/');
    std::string host = (slash == std::string::npos) ? rest : rest.substr(0, slash);
    std::string path = (slash == std::string::npos) ? "/dns-query" : rest.substr(slash);

    // Dynamically load winhttp.dll (zero XP static imports; gracefully skipped if unavailable)
    HMODULE wh = LoadLibraryW(L"winhttp.dll");
    if (!wh) return std::nullopt;

    typedef PVOID (WINAPI *WinHttpOpenFn)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef PVOID (WINAPI *WinHttpConnectFn)(PVOID, LPCWSTR, WORD, DWORD);
    typedef PVOID (WINAPI *WinHttpOpenReqFn)(PVOID, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD);
    typedef BOOL  (WINAPI *WinHttpSendReqFn)(PVOID, LPCWSTR, DWORD, PVOID, DWORD, DWORD, DWORD_PTR);
    typedef BOOL  (WINAPI *WinHttpRecvRespFn)(PVOID, PVOID);
    typedef BOOL  (WINAPI *WinHttpReadDataFn)(PVOID, PVOID, DWORD, LPDWORD);
    typedef BOOL  (WINAPI *WinHttpCloseFn)(PVOID);
    typedef BOOL  (WINAPI *WinHttpSetTimeoutsFn)(PVOID, int, int, int, int);

    WinHttpOpenFn fn_open = nullptr;
    WinHttpConnectFn fn_conn = nullptr;
    WinHttpOpenReqFn fn_req = nullptr;
    WinHttpSendReqFn fn_send = nullptr;
    WinHttpRecvRespFn fn_recv = nullptr;
    WinHttpReadDataFn fn_read = nullptr;
    WinHttpCloseFn fn_close = nullptr;
    WinHttpSetTimeoutsFn fn_to = nullptr;

    auto bind = [&](const char* name, auto& fn) {
        FARPROC p = GetProcAddress(wh, name);
        if (p) std::memcpy(&fn, &p, sizeof(fn));
        return p != nullptr;
    };

    std::optional<std::vector<uint8_t>> result;
    if (bind("WinHttpOpen", fn_open) && bind("WinHttpConnect", fn_conn) &&
        bind("WinHttpOpenRequest", fn_req) && bind("WinHttpSendRequest", fn_send) &&
        bind("WinHttpReceiveResponse", fn_recv) && bind("WinHttpReadData", fn_read) &&
        bind("WinHttpCloseHandle", fn_close)) {
        bind("WinHttpSetTimeouts", fn_to);
        std::wstring whost(host.begin(), host.end());
        std::wstring wpath(path.begin(), path.end());
        if (PVOID h_sess = fn_open(L"StarNet-DoH/1.7", 0, nullptr, nullptr, 0)) {
            if (fn_to) fn_to(h_sess, static_cast<int>(timeout_ms), static_cast<int>(timeout_ms),
                             static_cast<int>(timeout_ms), static_cast<int>(timeout_ms));
            if (PVOID h_conn = fn_conn(h_sess, whost.c_str(), 443, 0)) {
                if (PVOID h_req = fn_req(h_conn, L"POST", wpath.c_str(), nullptr, nullptr, nullptr, 0x00800000u /*WINHTTP_FLAG_SECURE*/)) {
                    const wchar_t* hdrs = L"Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n";
                    if (fn_send(h_req, hdrs, static_cast<DWORD>(-1),
                                const_cast<uint8_t*>(query), static_cast<DWORD>(len),
                                static_cast<DWORD>(len), 0) &&
                        fn_recv(h_req, nullptr)) {
                        std::vector<uint8_t> body;
                        uint8_t chunk[1024];
                        DWORD got = 0;
                        while (fn_read(h_req, chunk, sizeof(chunk), &got) && got > 0) {
                            body.insert(body.end(), chunk, chunk + got);
                            if (body.size() > 4096) break;
                        }
                        if (body.size() >= 12) {
                            const_cast<std::atomic<uint64_t>&>(encrypted_queries_).fetch_add(1);
                            result = std::move(body);
                        }
                    }
                    fn_close(h_req);
                }
                fn_close(h_conn);
            }
            fn_close(h_sess);
        }
    }
    FreeLibrary(wh);
    return result;
#else
    (void)query; (void)len;
    return std::nullopt;
#endif
}

std::optional<std::vector<uint8_t>> DnsForwarder::forward_to_upstream(const uint8_t* query, size_t len) const {
    if (encrypted_dns_enabled_.load()) {
        if (auto dc = forward_dnscrypt(query, len)) return dc;
        if (auto dh = forward_doh(query, len)) return dh;
    }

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
