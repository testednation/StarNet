#include "starnet/file_share_engine.hpp"
#include "starnet/log.hpp"
#include "starnet/qr_code.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <fstream>
#include <random>
#include <sstream>

#ifdef STARNET_WINXP
#include <windows.h>
#else
#include <filesystem>
namespace fs = std::filesystem;
#endif

namespace starnet {

namespace {

#ifdef STARNET_WINXP
struct DirEntryInfo {
    std::string name;
    bool is_dir = false;
    uint64_t size = 0;
};

std::wstring xp_utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring w(static_cast<size_t>(n - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

std::string xp_wide_to_utf8(const wchar_t* w) {
    if (!w || !*w) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string s(static_cast<size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
    return s;
}

bool xp_create_directories(const std::string& path) {
    std::string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        char c = (path[i] == '/') ? '\\' : path[i];
        cur.push_back(c);
        if (c == '\\' && cur.size() > 3) {
            CreateDirectoryW(xp_utf8_to_wide(cur).c_str(), nullptr);
        }
    }
    if (!cur.empty()) {
        CreateDirectoryW(xp_utf8_to_wide(cur).c_str(), nullptr);
    }
    DWORD attr = GetFileAttributesW(xp_utf8_to_wide(cur).c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool xp_exists(const std::string& path) {
    return GetFileAttributesW(xp_utf8_to_wide(path).c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool xp_is_dir(const std::string& path) {
    DWORD a = GetFileAttributesW(xp_utf8_to_wide(path).c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

uint64_t xp_file_size(const std::string& path) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(xp_utf8_to_wide(path).c_str(), GetFileExInfoStandard, &fad)) return 0;
    return (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
}

std::vector<DirEntryInfo> xp_list_dir(const std::string& dir) {
    std::vector<DirEntryInfo> out;
    std::string pattern = dir;
    if (!pattern.empty() && pattern.back() != '\\' && pattern.back() != '/') pattern.push_back('\\');
    pattern.push_back('*');
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(xp_utf8_to_wide(pattern).c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return out;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        DirEntryInfo e;
        e.name = xp_wide_to_utf8(fd.cFileName);
        e.is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        e.size = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
        out.push_back(std::move(e));
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return out;
}

std::string xp_parent_dir(const std::string& path) {
    auto pos = path.find_last_of("\\/");
    if (pos == std::string::npos) return {};
    return path.substr(0, pos);
}

bool xp_remove_path(const std::string& path) {
    std::wstring w = xp_utf8_to_wide(path);
    if (xp_is_dir(path)) {
        for (const auto& e : xp_list_dir(path)) {
            xp_remove_path(path + "\\" + e.name);
        }
        return RemoveDirectoryW(w.c_str()) != FALSE;
    }
    return DeleteFileW(w.c_str()) != FALSE;
}

std::string xp_normalize_win_path(std::string p) {
    for (char& c : p) {
        if (c == '/') c = '\\';
    }
    while (p.size() > 3 && p.back() == '\\') p.pop_back();
    return p;
}
#endif

std::string url_decode(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '%' && i + 2 < in.size() &&
            std::isxdigit(static_cast<unsigned char>(in[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(in[i + 2]))) {
            int hi = std::isdigit(static_cast<unsigned char>(in[i + 1]))
                         ? (in[i + 1] - '0')
                         : (std::tolower(static_cast<unsigned char>(in[i + 1])) - 'a' + 10);
            int lo = std::isdigit(static_cast<unsigned char>(in[i + 2]))
                         ? (in[i + 2] - '0')
                         : (std::tolower(static_cast<unsigned char>(in[i + 2])) - 'a' + 10);
            out.push_back(static_cast<char>((hi << 4) | lo));
            i += 2;
        } else if (in[i] == '+') {
            out.push_back(' ');
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}

std::string xml_escape(const std::string& s) {
    std::string out;
    for (char c : s) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            default: out.push_back(c); break;
        }
    }
    return out;
}

void send_http_response(starnet_socket_t fd, int code, const std::string& status,
                        const std::string& content_type, const std::string& body,
                        const std::string& extra_headers = "") {
    std::ostringstream oss;
    oss << "HTTP/1.1 " << code << " " << status << "\r\n"
        << "Server: StarNet/" << STARNET_VERSION_STR << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "DAV: 1, 2\r\n"
        << "Connection: close\r\n"
        << extra_headers
        << "\r\n";
    std::string hdr = oss.str();
    send_all(fd, hdr.data(), hdr.size());
    if (!body.empty()) {
        send_all(fd, body.data(), body.size());
    }
}

// Read HTTP request headers only, leaving any already-read body prefix in `initial_body`
// so large PUT bodies can be streamed directly to disk without memory caps!
bool read_http_headers(starnet_socket_t fd, std::string& method, std::string& path,
                       std::unordered_map<std::string, std::string>& headers,
                       uint64_t& content_length, std::string& initial_body) {
    std::string raw;
    char chunk[4096];
    size_t hdr_end = std::string::npos;

    while (hdr_end == std::string::npos && raw.size() < 65536) {
#ifdef _WIN32
        int n = recv(fd, chunk, sizeof(chunk), 0);
#else
        ssize_t n = recv(fd, chunk, sizeof(chunk), 0);
#endif
        if (n <= 0) return false;
        raw.append(chunk, static_cast<size_t>(n));
        hdr_end = raw.find("\r\n\r\n");
    }
    if (hdr_end == std::string::npos) return false;

    std::string hdr_block = raw.substr(0, hdr_end);
    initial_body = raw.substr(hdr_end + 4);

    std::istringstream iss(hdr_block);
    std::string request_line;
    if (!std::getline(iss, request_line)) return false;
    if (!request_line.empty() && request_line.back() == '\r') request_line.pop_back();

    std::istringstream rls(request_line);
    std::string version;
    if (!(rls >> method >> path >> version)) return false;

    content_length = 0;
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string k = line.substr(0, colon);
        std::transform(k.begin(), k.end(), k.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        std::string v = line.substr(colon + 1);
        while (!v.empty() && v.front() == ' ') v.erase(v.begin());
        headers[k] = v;
        if (k == "content-length") {
            try {
                content_length = std::stoull(v);
            } catch (...) {
                content_length = 0;
            }
        }
    }
    return true;
}

bool read_remaining_body(starnet_socket_t fd, uint64_t content_length, uint64_t max_bytes,
                         std::string& body) {
    if (content_length > max_bytes) return false;
    char chunk[16384];
    while (body.size() < content_length) {
        size_t need = static_cast<size_t>(std::min<uint64_t>(sizeof(chunk), content_length - body.size()));
#ifdef _WIN32
        int n = recv(fd, chunk, static_cast<int>(need), 0);
#else
        ssize_t n = recv(fd, chunk, need, 0);
#endif
        if (n <= 0) return false;
        body.append(chunk, static_cast<size_t>(n));
    }
    if (content_length > 0 && body.size() > content_length) {
        body.resize(static_cast<size_t>(content_length));
    }
    return true;
}

bool stream_body_to_file(starnet_socket_t fd, uint64_t content_length,
                         const std::string& initial_body, std::ofstream& out) {
    uint64_t written = 0;
    if (!initial_body.empty()) {
        size_t take = (content_length > 0)
                          ? static_cast<size_t>(std::min<uint64_t>(initial_body.size(), content_length))
                          : initial_body.size();
        out.write(initial_body.data(), static_cast<std::streamsize>(take));
        if (!out.good()) return false;
        written += take;
    }
    char buf[65536];
    while (written < content_length) {
        size_t need = static_cast<size_t>(std::min<uint64_t>(sizeof(buf), content_length - written));
#ifdef _WIN32
        int n = recv(fd, buf, static_cast<int>(need), 0);
#else
        ssize_t n = recv(fd, buf, need, 0);
#endif
        if (n <= 0) return false;
        out.write(buf, static_cast<std::streamsize>(n));
        if (!out.good()) return false;
        written += static_cast<uint64_t>(n);
    }
    return true;
}

bool drain_body(starnet_socket_t fd, uint64_t content_length, const std::string& initial_body, uint64_t& total_read) {
    total_read = (content_length > 0)
                     ? std::min<uint64_t>(initial_body.size(), content_length)
                     : initial_body.size();
    char buf[65536];
    while (total_read < content_length) {
        size_t need = static_cast<size_t>(std::min<uint64_t>(sizeof(buf), content_length - total_read));
#ifdef _WIN32
        int n = recv(fd, buf, static_cast<int>(need), 0);
#else
        ssize_t n = recv(fd, buf, need, 0);
#endif
        if (n <= 0) return false;
        total_read += static_cast<uint64_t>(n);
    }
    return true;
}

uint64_t now_steady_sec() {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
}

std::string random_short_token(size_t len = 8) {
    static constexpr char kAlpha[] = "abcdefghjkmnpqrstuvwxyz23456789";
    std::random_device rd;
    std::mt19937_64 gen(rd());
    std::string out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kAlpha[gen() % (sizeof(kAlpha) - 1)]);
    }
    return out;
}

std::string query_param(const std::string& qs, const std::string& key) {
    std::string needle = key + "=";
    size_t pos = 0;
    while (pos < qs.size()) {
        size_t amp = qs.find('&', pos);
        if (amp == std::string::npos) amp = qs.size();
        if (amp - pos >= needle.size() && qs.compare(pos, needle.size(), needle) == 0) {
            return url_decode(qs.substr(pos + needle.size(), amp - pos - needle.size()));
        }
        pos = amp + 1;
    }
    return {};
}

std::string sanitize_basename(const std::string& raw, const std::string& fallback = "dropped_file.bin") {
    std::string fname = raw;
    auto slash = fname.find_last_of("\\/");
    if (slash != std::string::npos) fname = fname.substr(slash + 1);
    std::string clean;
    for (char c : fname) {
        if (c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|' ||
            static_cast<unsigned char>(c) < 32) continue;
        clean.push_back(c);
    }
    if (clean.empty() || clean == "." || clean == "..") return fallback;
    return clean;
}

std::string json_esc(const std::string& s) {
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

std::string json_get_str(const std::string& json, const std::string& key, size_t start_pos = 0) {
    std::string needle = "\"" + key + "\"";
    auto pos = json.find(needle, start_pos);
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

uint32_t get_peer_ipv4(starnet_socket_t fd) {
    sockaddr_storage ss{};
#ifdef _WIN32
    int len = sizeof(ss);
#else
    socklen_t len = sizeof(ss);
#endif
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &len) != 0) return 0;
    if (ss.ss_family == AF_INET) {
        const auto* a4 = reinterpret_cast<const sockaddr_in*>(&ss);
        return ntohl(a4->sin_addr.s_addr);
    }
    if (ss.ss_family == AF_INET6) {
        const auto* a6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        const uint8_t* b = reinterpret_cast<const uint8_t*>(&a6->sin6_addr);
        // Check IPv4-mapped IPv6 ::ffff:a.b.c.d
        bool mapped = true;
        for (int i = 0; i < 10; ++i) if (b[i] != 0) mapped = false;
        if (mapped && b[10] == 0xFF && b[11] == 0xFF) {
            return (static_cast<uint32_t>(b[12]) << 24) |
                   (static_cast<uint32_t>(b[13]) << 16) |
                   (static_cast<uint32_t>(b[14]) << 8) |
                   static_cast<uint32_t>(b[15]);
        }
        // IPv6 loopback ::1
        bool loop6 = true;
        for (int i = 0; i < 15; ++i) if (b[i] != 0) loop6 = false;
        if (loop6 && b[15] == 1) return 0x7F000001u;
    }
    return 0;
}

std::string render_qr_svg(const std::string& text, int px_size = 160) {
    auto qr = QrCode::encode_text(text);
    std::ostringstream svg;
    int quiet = 2;
    int dim = qr.empty() ? 25 : (qr.size + quiet * 2);
    svg << "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 " << dim << " " << dim
        << "' width='" << px_size << "' height='" << px_size << "' shape-rendering='crispEdges'>"
        << "<rect width='100%' height='100%' fill='#ffffff'/>";
    if (!qr.empty()) {
        svg << "<path fill='#0d1117' d='";
        for (int y = 0; y < qr.size; ++y) {
            for (int x = 0; x < qr.size; ++x) {
                if (qr.get(x, y)) {
                    svg << "M" << (x + quiet) << "," << (y + quiet) << "h1v1h-1z";
                }
            }
        }
        svg << "'/>";
    }
    svg << "</svg>";
    return svg.str();
}

bool stream_file_to_socket(starnet_socket_t fd, const std::string& local_path,
                           const std::string& content_type, const std::string& extra_headers) {
    std::ifstream in(local_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) return false;
    auto end_pos = in.tellg();
    if (end_pos < 0) return false;
    uint64_t fsize = static_cast<uint64_t>(end_pos);
    in.seekg(0, std::ios::beg);

    std::ostringstream hdr;
    hdr << "HTTP/1.1 200 OK\r\n"
        << "Server: StarNet/" << STARNET_VERSION_STR << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << fsize << "\r\n"
        << extra_headers
        << "Connection: close\r\n\r\n";
    std::string hstr = hdr.str();
    if (!send_all(fd, hstr.data(), hstr.size())) return false;

    char buf[65536];
    uint64_t rem = fsize;
    while (rem > 0 && in.good()) {
        size_t chunk = static_cast<size_t>(std::min<uint64_t>(sizeof(buf), rem));
        in.read(buf, static_cast<std::streamsize>(chunk));
        auto got = static_cast<size_t>(in.gcount());
        if (got == 0) break;
        if (!send_all(fd, buf, got)) return false;
        rem -= got;
    }
    return true;
}

} // namespace

FileShareEngine::~FileShareEngine() {
    stop();
}

bool FileShareEngine::start(uint16_t listen_port, const std::vector<ShareFolderConfig>& shares) {
    if (running_.load()) return true;

    for (const auto& s : shares) {
        add_share(s);
    }

    listener_ = create_tcp_listener_dualstack(listen_port);
    if (!listener_.valid()) {
        log_warn("FileShare", "Failed to bind TCP port " + std::to_string(listen_port));
        return false;
    }
    set_socket_recv_timeout(listener_.get(), 250);
    bound_port_.store(get_bound_port(listener_.get()));
    running_.store(true);
    accept_thread_ = std::thread(&FileShareEngine::accept_loop, this);
    log_info("FileShare", "Zero-config dual-stack HTTP/WebDAV & LAN Web UI listening on TCP port " +
             std::to_string(bound_port_.load()));
    return true;
}

void FileShareEngine::stop() {
    running_.store(false);
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    listener_.reset();
    bound_port_.store(0);
}

bool FileShareEngine::add_share(const ShareFolderConfig& share) {
    if (share.name.empty() || share.path.empty()) return false;
#ifdef STARNET_WINXP
    xp_create_directories(share.path);
#else
    std::error_code ec;
    fs::create_directories(share.path, ec);
#endif
    std::lock_guard<std::mutex> lk(mu_);
    shares_[share.name] = share;
    log_info("FileShare", "Exported share '" + share.name + "' -> " + share.path +
             (share.read_only ? " (read-only)" : " (read-write)"));
    return true;
}

bool FileShareEngine::remove_share(const std::string& name) {
    std::lock_guard<std::mutex> lk(mu_);
    return shares_.erase(name) > 0;
}

std::vector<ShareFolderConfig> FileShareEngine::list_shares() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<ShareFolderConfig> out;
    for (const auto& [k, v] : shares_) out.push_back(v);
    return out;
}

std::vector<std::string> FileShareEngine::share_names() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<std::string> out;
    for (const auto& [k, v] : shares_) out.push_back(k);
    return out;
}

void FileShareEngine::set_pairing_pin(const std::string& pin) {
    std::lock_guard<std::mutex> lk(mu_);
    pairing_pin_ = pin;
}

std::string FileShareEngine::pairing_pin() const {
    std::lock_guard<std::mutex> lk(mu_);
    return pairing_pin_;
}

std::string FileShareEngine::get_clipboard() const {
    std::lock_guard<std::mutex> lk(mu_);
    return clipboard_text_;
}

void FileShareEngine::set_clipboard(const std::string& text) {
    std::lock_guard<std::mutex> lk(mu_);
    clipboard_text_ = text;
    if (!text.empty()) {
        if (clipboard_history_.empty() || clipboard_history_.back() != text) {
            clipboard_history_.push_back(text);
            if (clipboard_history_.size() > 10) clipboard_history_.erase(clipboard_history_.begin());
        }
    }
}

std::vector<std::string> FileShareEngine::get_clipboard_history() const {
    std::lock_guard<std::mutex> lk(mu_);
    return clipboard_history_;
}

void FileShareEngine::set_device_identity(const std::string& hostname, const std::string& uuid) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!hostname.empty()) device_hostname_ = hostname;
    if (!uuid.empty()) device_uuid_ = uuid;
}

void FileShareEngine::set_control_handler(ControlHandler handler) {
    std::lock_guard<std::mutex> lk(mu_);
    control_handler_ = std::move(handler);
}

std::string FileShareEngine::build_upnp_device_xml(const std::string& host_hdr) const {
    std::string hname, uid;
    {
        std::lock_guard<std::mutex> lk(mu_);
        hname = device_hostname_;
        uid = device_uuid_;
    }
    std::string pres_url = host_hdr.empty()
                               ? ("http://127.0.0.1:" + std::to_string(bound_port_.load()) + "/")
                               : ("http://" + host_hdr + "/");
    std::ostringstream xml;
    xml << "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n"
        << "<root xmlns=\"urn:schemas-upnp-org:device-1-0\">\r\n"
        << "  <specVersion><major>1</major><minor>0</minor></specVersion>\r\n"
        << "  <device>\r\n"
        << "    <deviceType>urn:schemas-upnp-org:device:Basic:1</deviceType>\r\n"
        << "    <friendlyName>" << xml_escape(hname) << " (StarNet)</friendlyName>\r\n"
        << "    <manufacturer>StarNet</manufacturer>\r\n"
        << "    <manufacturerURL>https://github.com/testednation/StarNet</manufacturerURL>\r\n"
        << "    <modelDescription>StarNet Automatic Device &amp; File Sharing Node</modelDescription>\r\n"
        << "    <modelName>StarNet Node</modelName>\r\n"
        << "    <modelNumber>" << STARNET_VERSION_STR << "</modelNumber>\r\n"
        << "    <UDN>uuid:" << xml_escape(uid) << "</UDN>\r\n"
        << "    <presentationURL>" << xml_escape(pres_url) << "</presentationURL>\r\n"
        << "  </device>\r\n"
        << "</root>\r\n";
    return xml.str();
}

std::string FileShareEngine::build_wsd_metadata_xml() const {
    std::string hname, uid;
    {
        std::lock_guard<std::mutex> lk(mu_);
        hname = device_hostname_;
        uid = device_uuid_;
    }
    std::ostringstream xml;
    xml << "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
        << "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" "
        << "xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" "
        << "xmlns:wsx=\"http://schemas.xmlsoap.org/ws/2004/09/mex\" "
        << "xmlns:wsdp=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\" "
        << "xmlns:pub=\"http://schemas.microsoft.com/windows/pub/2005/07\">"
        << "<soap:Header>"
        << "<wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse</wsa:Action>"
        << "</soap:Header>"
        << "<soap:Body><wsx:Metadata>"
        << "<wsx:MetadataSection Dialect=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisModel\">"
        << "<wsdp:ThisModel><wsdp:Manufacturer>StarNet</wsdp:Manufacturer>"
        << "<wsdp:ModelName>StarNet Network Node</wsdp:ModelName>"
        << "<wsdp:ModelNumber>" << STARNET_VERSION_STR << "</wsdp:ModelNumber>"
        << "</wsdp:ThisModel></wsx:MetadataSection>"
        << "<wsx:MetadataSection Dialect=\"http://schemas.xmlsoap.org/ws/2006/02/devprof/ThisDevice\">"
        << "<wsdp:ThisDevice><wsdp:FriendlyName>" << xml_escape(hname) << "</wsdp:FriendlyName>"
        << "<wsdp:FirmwareVersion>" << STARNET_VERSION_STR << "</wsdp:FirmwareVersion>"
        << "<wsdp:SerialNumber>" << xml_escape(uid) << "</wsdp:SerialNumber>"
        << "</wsdp:ThisDevice></wsx:MetadataSection>"
        << "</wsx:Metadata></soap:Body></soap:Envelope>";
    return xml.str();
}

std::string FileShareEngine::get_clipboard_image() const {
    std::lock_guard<std::mutex> lk(mu_);
    return clipboard_image_;
}

void FileShareEngine::set_clipboard_image(const std::string& png_bytes) {
    std::lock_guard<std::mutex> lk(mu_);
    clipboard_image_ = png_bytes;
}

void FileShareEngine::set_lan_radar_provider(LanRadarJsonProvider fn) {
    std::lock_guard<std::mutex> lk(mu_);
    lan_radar_provider_ = std::move(fn);
}

void FileShareEngine::set_web_client_hello_handler(WebClientHelloHandler fn) {
    std::lock_guard<std::mutex> lk(mu_);
    web_client_hello_handler_ = std::move(fn);
}

void FileShareEngine::set_peer_forward_handler(PeerForwardHandler fn) {
    std::lock_guard<std::mutex> lk(mu_);
    peer_forward_handler_ = std::move(fn);
}

std::optional<DropOffer> FileShareEngine::create_drop_offer(const std::string& local_path,
                                                            const std::string& target_device_id,
                                                            const std::string& sender_name,
                                                            const std::string& custom_display_name) {
    std::ifstream probe(local_path, std::ios::binary | std::ios::ate);
    if (!probe.is_open()) return std::nullopt;
    auto sz = probe.tellg();
    if (sz < 0) return std::nullopt;
    probe.close();

    DropOffer offer;
    offer.token = random_short_token(8);
    offer.file_name = sanitize_basename(custom_display_name.empty() ? local_path : custom_display_name);
    offer.local_path = local_path;
    offer.size_bytes = static_cast<uint64_t>(sz);
    offer.target_device_id = target_device_id.empty() ? "*" : target_device_id;
    offer.created_sec = now_steady_sec();

    std::lock_guard<std::mutex> lk(mu_);
    offer.sender_name = sender_name.empty() ? device_hostname_ : sender_name;
    // Prune offers older than 2 hours
    uint64_t now_s = offer.created_sec;
    for (auto it = drop_offers_.begin(); it != drop_offers_.end(); ) {
        if (now_s > it->second.created_sec + 7200) it = drop_offers_.erase(it);
        else ++it;
    }
    drop_offers_[offer.token] = offer;
    return offer;
}

std::vector<DropOffer> FileShareEngine::list_drop_offers(const std::string& for_device_id) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<DropOffer> out;
    uint64_t now_s = now_steady_sec();
    for (const auto& [tok, o] : drop_offers_) {
        if (now_s > o.created_sec + 7200) continue;
        if (for_device_id.empty() || o.target_device_id == "*" ||
            o.target_device_id == for_device_id ||
            o.target_device_id == ("web:" + for_device_id)) {
            out.push_back(o);
        }
    }
    std::sort(out.begin(), out.end(), [](const DropOffer& a, const DropOffer& b) {
        return a.created_sec > b.created_sec;
    });
    return out;
}

bool FileShareEngine::remove_drop_offer(const std::string& token) {
    std::lock_guard<std::mutex> lk(mu_);
    return drop_offers_.erase(token) > 0;
}

void FileShareEngine::clear_drop_offers() {
    std::lock_guard<std::mutex> lk(mu_);
    drop_offers_.clear();
}

std::optional<std::string> FileShareEngine::resolve_safe_path(const std::string& share_name,
                                                              const std::string& rel_path,
                                                              bool& out_read_only) const {
    ShareFolderConfig cfg;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = shares_.find(share_name);
        if (it == shares_.end()) return std::nullopt;
        cfg = it->second;
    }
    out_read_only = cfg.read_only;

#ifdef STARNET_WINXP
    std::string root = xp_normalize_win_path(cfg.path);
    std::vector<std::string> segs;
    std::string cur;
    for (char ch : rel_path) {
        if (ch == '/' || ch == '\\') {
            if (!cur.empty()) {
                if (cur == "..") {
                    if (segs.empty()) return std::nullopt;
                    segs.pop_back();
                } else if (cur != ".") {
                    if (cur.find(':') != std::string::npos) return std::nullopt;
                    segs.push_back(cur);
                }
                cur.clear();
            }
        } else {
            cur.push_back(ch);
        }
    }
    if (!cur.empty()) {
        if (cur == "..") {
            if (segs.empty()) return std::nullopt;
            segs.pop_back();
        } else if (cur != ".") {
            if (cur.find(':') != std::string::npos) return std::nullopt;
            segs.push_back(cur);
        }
    }
    std::string full = root;
    for (const auto& s : segs) {
        if (!full.empty() && full.back() != '\\') full.push_back('\\');
        full += s;
    }
    return full;
#else
    std::error_code ec;
    fs::path root = fs::weakly_canonical(fs::path(cfg.path), ec);
    if (ec) return std::nullopt;

    std::string cleaned_rel = rel_path;
    while (!cleaned_rel.empty() && (cleaned_rel.front() == '/' || cleaned_rel.front() == '\\')) {
        cleaned_rel.erase(cleaned_rel.begin());
    }
    fs::path candidate = fs::weakly_canonical(root / fs::path(cleaned_rel), ec);
    if (ec) return std::nullopt;

    std::string root_str = root.string();
    std::string cand_str = candidate.string();
    if (cand_str.size() < root_str.size() || cand_str.compare(0, root_str.size(), root_str) != 0) {
        return std::nullopt;
    }
    if (cand_str.size() > root_str.size() &&
        cand_str[root_str.size()] != '/' && cand_str[root_str.size()] != '\\') {
        return std::nullopt;
    }
    return cand_str;
#endif
}

void FileShareEngine::accept_loop() {
    while (running_.load()) {
        starnet_socket_t lfd = listener_.get();
        if (lfd == STARNET_INVALID_SOCKET) break;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        timeval tv{0, 200000};
        int ready = select(static_cast<int>(lfd) + 1, &rfds, nullptr, nullptr, &tv);
        if (ready <= 0) continue;

        sockaddr_storage peer{};
#ifdef _WIN32
        int plen = sizeof(peer);
#else
        socklen_t plen = sizeof(peer);
#endif
        starnet_socket_t cfd = accept(lfd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (cfd == STARNET_INVALID_SOCKET) continue;
        UniqueSocket client(cfd);
        set_socket_recv_timeout(client.get(), 30000);
        std::thread(&FileShareEngine::handle_client, this, std::move(client)).detach();
    }
}

void FileShareEngine::handle_client(UniqueSocket client) {
    std::string method, raw_path, initial_body;
    std::unordered_map<std::string, std::string> headers;
    uint64_t content_length = 0;
    if (!read_http_headers(client.get(), method, raw_path, headers, content_length, initial_body)) {
        return;
    }

    auto qpos = raw_path.find('?');
    std::string query_str = (qpos == std::string::npos) ? "" : raw_path.substr(qpos + 1);
    std::string url_path = url_decode(qpos == std::string::npos ? raw_path : raw_path.substr(0, qpos));

    if (method == "OPTIONS") {
        send_http_response(client.get(), 200, "OK", "text/plain", "",
                           "Allow: OPTIONS, GET, HEAD, PUT, POST, DELETE, MKCOL, PROPFIND\r\n");
        return;
    }

    // Optional LAN Pairing PIN verification for mutating & clipboard endpoints
    std::string req_pin = pairing_pin();
    auto check_pin = [&]() -> bool {
        if (req_pin.empty()) return true;
        auto it = headers.find("x-starnet-pin");
        return it != headers.end() && it->second == req_pin;
    };

    // Inline SVG QR Code endpoint (/_starnet/qr.svg?path=/drop) for 1-tap phone scan
    if (url_path == "/_starnet/qr.svg" || url_path == "/__starnet/qr.svg") {
        std::string host_hdr;
        auto hit = headers.find("host");
        if (hit != headers.end() && !hit->second.empty()) host_hdr = hit->second;
        else host_hdr = "127.0.0.1:" + std::to_string(bound_port_.load());
        std::string sub = query_param(query_str, "path");
        if (sub.empty() || sub[0] != '/') sub = "/drop";
        std::string target_url = "http://" + host_hdr + sub;
        send_http_response(client.get(), 200, "OK", "image/svg+xml", render_qr_svg(target_url, 152));
        return;
    }

    // =========================================================================
    // LocalSend v2 HTTP Receiver (/api/localsend/v2/info, prepare-upload, upload, cancel)
    // Allows any iOS/Android/macOS/Linux/Windows LocalSend app on the LAN to send directly!
    // =========================================================================
    if (url_path == "/api/localsend/v2/info" && method == "GET") {
        std::string hname, uid;
        { std::lock_guard<std::mutex> lk(mu_); hname = device_hostname_; uid = device_uuid_; }
        std::string body = "{\"alias\":\"" + json_esc(hname) +
                           "\",\"version\":\"2.1\",\"deviceModel\":\"StarNet\",\"deviceType\":\"desktop\""
                           ",\"fingerprint\":\"" + json_esc(uid) + "\",\"download\":true}";
        send_http_response(client.get(), 200, "OK", "application/json", body);
        return;
    }

    if (url_path == "/api/localsend/v2/prepare-upload" && method == "POST") {
        if (!read_remaining_body(client.get(), content_length, 262144, initial_body)) {
            send_http_response(client.get(), 400, "Bad Request", "application/json", "{\"error\":\"bad body\"}");
            return;
        }
        // Extract each file entry's id & fileName from LocalSend v2 JSON payload
        LocalSendSession sess;
        sess.session_id = random_short_token(12);
        sess.created_sec = now_steady_sec();
        size_t fpos = initial_body.find("\"files\"");
        if (fpos != std::string::npos) {
            size_t scan = fpos;
            while ((scan = initial_body.find("\"fileName\"", scan)) != std::string::npos) {
                // Find the enclosing object start to look for "id"
                size_t obj_start = initial_body.rfind('{', scan);
                std::string fid = (obj_start != std::string::npos) ? json_get_str(initial_body, "id", obj_start) : "";
                std::string fname = json_get_str(initial_body, "fileName", scan);
                if (fid.empty()) fid = "file_" + std::to_string(sess.file_names.size() + 1);
                if (!fname.empty()) {
                    std::string tok = random_short_token(12);
                    sess.file_names[fid] = sanitize_basename(fname);
                    sess.file_tokens[fid] = tok;
                }
                scan += 10;
            }
        }
        if (sess.file_names.empty()) {
            send_http_response(client.get(), 400, "Bad Request", "application/json", "{\"error\":\"no files\"}");
            return;
        }
        std::ostringstream resp;
        resp << "{\"sessionId\":\"" << sess.session_id << "\",\"files\":{";
        bool first = true;
        for (const auto& [fid, tok] : sess.file_tokens) {
            if (!first) resp << ",";
            first = false;
            resp << "\"" << json_esc(fid) << "\":\"" << tok << "\"";
        }
        resp << "}}";
        {
            std::lock_guard<std::mutex> lk(mu_);
            localsend_sessions_[sess.session_id] = std::move(sess);
        }
        send_http_response(client.get(), 200, "OK", "application/json", resp.str());
        return;
    }

    if (url_path == "/api/localsend/v2/upload" && method == "POST") {
        std::string sid = query_param(query_str, "sessionId");
        std::string fid = query_param(query_str, "fileId");
        std::string tok = query_param(query_str, "token");
        std::string clean_name;
        ShareFolderConfig target_share{};
        bool found_rw = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto sit = localsend_sessions_.find(sid);
            if (sit == localsend_sessions_.end()) {
                send_http_response(client.get(), 403, "Forbidden", "text/plain", "Unknown session\n");
                return;
            }
            auto tit = sit->second.file_tokens.find(fid);
            if (tit == sit->second.file_tokens.end() || tit->second != tok) {
                send_http_response(client.get(), 403, "Forbidden", "text/plain", "Invalid token\n");
                return;
            }
            clean_name = sit->second.file_names[fid];
            for (const auto& [sname, scfg] : shares_) {
                if (!scfg.read_only && !scfg.path.empty()) {
                    target_share = scfg;
                    found_rw = true;
                    break;
                }
            }
        }
        if (!found_rw) {
            send_http_response(client.get(), 403, "Forbidden", "text/plain", "No writable share configured\n");
            return;
        }
        bool is_ro = false;
        auto resolved = resolve_safe_path(target_share.name, clean_name, is_ro);
        if (!resolved.has_value() || is_ro) {
            send_http_response(client.get(), 403, "Forbidden", "text/plain", "Invalid filename\n");
            return;
        }
        std::ofstream out_f(*resolved, std::ios::binary | std::ios::trunc);
        if (!out_f.good() || !stream_body_to_file(client.get(), content_length, initial_body, out_f)) {
            send_http_response(client.get(), 500, "Internal Server Error", "text/plain", "Write failed\n");
            return;
        }
        log_info("LocalSend", "Received '" + clean_name + "' (" + std::to_string(content_length) + " bytes) -> " + target_share.name);
        send_http_response(client.get(), 200, "OK", "application/json", "{\"ok\":true}");
        return;
    }

    if (url_path == "/api/localsend/v2/cancel" && method == "POST") {
        std::string sid = query_param(query_str, "sessionId");
        { std::lock_guard<std::mutex> lk(mu_); localsend_sessions_.erase(sid); }
        send_http_response(client.get(), 200, "OK", "application/json", "{\"ok\":true}");
        return;
    }

    // =========================================================================
    // StarNet Drop: AirDrop / Snapdrop-style Universal LAN Device Radar & Drag-and-Drop
    // =========================================================================
    if (url_path == "/_starnet/drop/hello" && method == "POST") {
        if (!read_remaining_body(client.get(), content_length, 4096, initial_body)) {
            send_http_response(client.get(), 400, "Bad Request", "application/json", "{\"ok\":false}");
            return;
        }
        std::string cid = query_param(query_str, "cid");
        std::string name = query_param(query_str, "name");
        std::string dtype = query_param(query_str, "type");
        if (cid.empty()) cid = json_get_str(initial_body, "cid");
        if (name.empty()) name = json_get_str(initial_body, "name");
        if (dtype.empty()) dtype = json_get_str(initial_body, "type");
        uint32_t peer_ip = get_peer_ipv4(client.get());
        WebClientHelloHandler h;
        { std::lock_guard<std::mutex> lk(mu_); h = web_client_hello_handler_; }
        if (h && !cid.empty()) {
            h(cid, name, peer_ip, dtype);
        }
        send_http_response(client.get(), 200, "OK", "application/json",
                           "{\"ok\":true,\"ip\":\"" + format_ipv4(peer_ip) + "\"}");
        return;
    }

    if (url_path == "/_starnet/drop/radar" && method == "GET") {
        std::string cid = query_param(query_str, "cid");
        std::string hname;
        LanRadarJsonProvider radar_fn;
        {
            std::lock_guard<std::mutex> lk(mu_);
            hname = device_hostname_;
            radar_fn = lan_radar_provider_;
        }
        std::string devices_json = radar_fn ? radar_fn() : "[]";
        auto offers = list_drop_offers(cid);
        std::ostringstream out;
        out << "{\"host\":\"" << json_esc(hname) << "\",\"port\":" << bound_port_.load()
            << ",\"devices\":" << devices_json << ",\"offers\":[";
        for (size_t i = 0; i < offers.size(); ++i) {
            if (i > 0) out << ",";
            const auto& o = offers[i];
            out << "{\"token\":\"" << json_esc(o.token)
                << "\",\"name\":\"" << json_esc(o.file_name)
                << "\",\"size\":" << o.size_bytes
                << ",\"sender\":\"" << json_esc(o.sender_name)
                << "\",\"target\":\"" << json_esc(o.target_device_id)
                << "\",\"downloads\":" << o.downloads
                << ",\"url\":\"/drop/" << json_esc(o.token)
                << "\",\"qr\":\"/drop/" << json_esc(o.token) << "/qr.svg\"}";
        }
        out << "]}";
        send_http_response(client.get(), 200, "OK", "application/json", out.str());
        return;
    }

    if (url_path == "/_starnet/drop/dismiss" && method == "POST") {
        std::string tok = query_param(query_str, "token");
        bool removed = remove_drop_offer(tok);
        send_http_response(client.get(), 200, "OK", "application/json",
                           removed ? "{\"ok\":true}" : "{\"ok\":false}");
        return;
    }

    if (url_path == "/_starnet/drop/send" && (method == "POST" || method == "PUT")) {
        if (!check_pin()) {
            send_http_response(client.get(), 401, "Unauthorized", "application/json", "{\"ok\":false,\"error\":\"Invalid StarNet PIN\"}");
            return;
        }
        std::string target_id = query_param(query_str, "to");
        std::string sender = query_param(query_str, "from");
        std::string clean_name = sanitize_basename(query_param(query_str, "name"));

        ShareFolderConfig target_share{};
        bool found_rw = false;
        PeerForwardHandler fwd_fn;
        {
            std::lock_guard<std::mutex> lk(mu_);
            fwd_fn = peer_forward_handler_;
            for (const auto& [sname, scfg] : shares_) {
                if (!scfg.read_only && !scfg.path.empty()) {
                    target_share = scfg;
                    found_rw = true;
                    break;
                }
            }
        }
        if (!found_rw) {
            send_http_response(client.get(), 403, "Forbidden", "application/json", "{\"ok\":false,\"error\":\"No writable share configured\"}");
            return;
        }
        bool is_ro = false;
        auto resolved = resolve_safe_path(target_share.name, clean_name, is_ro);
        if (!resolved.has_value() || is_ro) {
            send_http_response(client.get(), 403, "Forbidden", "application/json", "{\"ok\":false,\"error\":\"Invalid filename\"}");
            return;
        }
        std::ofstream out_f(*resolved, std::ios::binary | std::ios::trunc);
        if (!out_f.good() || !stream_body_to_file(client.get(), content_length, initial_body, out_f)) {
            send_http_response(client.get(), 500, "Internal Server Error", "application/json", "{\"ok\":false,\"error\":\"Upload failed\"}");
            return;
        }
        out_f.close();

        // Route based on target device:
        // 1) "self" or empty -> saved directly into this PC's share
        if (target_id.empty() || target_id == "self") {
            std::string body = "{\"ok\":true,\"mode\":\"saved\",\"message\":\"Saved '" +
                               json_esc(clean_name) + "' to " + json_esc(target_share.name) + "\"}";
            send_http_response(client.get(), 201, "Created", "application/json", body);
            return;
        }
        // 2) Remote StarNet PC ("starnet:...") or LocalSend device ("ls:...") -> forward directly!
        if ((target_id.rfind("starnet:", 0) == 0 || target_id.rfind("ls:", 0) == 0) && fwd_fn) {
            std::string fwd_res = fwd_fn(target_id, *resolved, clean_name);
            bool ok = (fwd_res.rfind("OK", 0) == 0);
            std::string body = std::string("{\"ok\":") + (ok ? "true" : "false") +
                               ",\"mode\":\"forwarded\",\"message\":\"" + json_esc(fwd_res) + "\"}";
            send_http_response(client.get(), ok ? 201 : 502, ok ? "Created" : "Bad Gateway", "application/json", body);
            return;
        }
        // 3) Live Web-Drop browser ("web:..."), passive LAN device ("lan:..."), or broadcast ("*") -> create Instant Drop Offer + QR!
        std::string offer_target = (target_id.rfind("web:", 0) == 0) ? target_id : "*";
        auto offer = create_drop_offer(*resolved, offer_target, sender.empty() ? "LAN Device" : sender, clean_name);
        if (!offer.has_value()) {
            send_http_response(client.get(), 500, "Internal Server Error", "application/json", "{\"ok\":false,\"error\":\"Drop offer creation failed\"}");
            return;
        }
        std::string body = "{\"ok\":true,\"mode\":\"drop\",\"token\":\"" + json_esc(offer->token) +
                           "\",\"url\":\"/drop/" + json_esc(offer->token) +
                           "\",\"qr\":\"/drop/" + json_esc(offer->token) + "/qr.svg"
                           "\",\"message\":\"Ready to download on target device!\"}";
        send_http_response(client.get(), 201, "Created", "application/json", body);
        return;
    }

    // Instant Drop download & per-offer QR code: GET /drop/<token> and GET /drop/<token>/qr.svg
    if (url_path.rfind("/drop/", 0) == 0 && url_path.size() > 6 && (method == "GET" || method == "HEAD")) {
        std::string rest = url_path.substr(6);
        bool want_qr = false;
        std::string token = rest;
        if (rest.size() > 7 && rest.substr(rest.size() - 7) == "/qr.svg") {
            want_qr = true;
            token = rest.substr(0, rest.size() - 7);
        }
        DropOffer found{};
        bool ok = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            auto it = drop_offers_.find(token);
            if (it != drop_offers_.end()) {
                found = it->second;
                if (!want_qr && method == "GET") it->second.downloads++;
                ok = true;
            }
        }
        if (!ok) {
            send_http_response(client.get(), 404, "Not Found", "text/plain", "Drop link expired or not found.\n");
            return;
        }
        if (want_qr) {
            std::string host_hdr;
            auto hit = headers.find("host");
            if (hit != headers.end() && !hit->second.empty()) host_hdr = hit->second;
            else host_hdr = "127.0.0.1:" + std::to_string(bound_port_.load());
            std::string dl_url = "http://" + host_hdr + "/drop/" + token;
            send_http_response(client.get(), 200, "OK", "image/svg+xml", render_qr_svg(dl_url, 180));
            return;
        }
        std::string disp = "Content-Disposition: attachment; filename=\"" + found.file_name + "\"\r\n";
        if (method == "HEAD") {
            send_http_response(client.get(), 200, "OK", "application/octet-stream", "",
                               disp + "Content-Length: " + std::to_string(found.size_bytes) + "\r\n");
            return;
        }
        if (!stream_file_to_socket(client.get(), found.local_path, "application/octet-stream", disp)) {
            send_http_response(client.get(), 404, "Not Found", "text/plain", "File no longer available on host.\n");
        }
        return;
    }

    // Dedicated AirDrop / Snapdrop-style Universal LAN File Drop UI (GET /drop)
    if (url_path == "/drop" || url_path == "/drop/") {
        std::string host_name;
        { std::lock_guard<std::mutex> lk(mu_); host_name = device_hostname_; }
        std::string html =
            "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>StarNet Drop — " + xml_escape(host_name) + "</title>"
            "<style>"
            "body{margin:0;background:radial-gradient(circle at top,#13233a 0%,#0d1117 60%);color:#e6edf3;font-family:system-ui,-apple-system,Segoe UI,sans-serif;min-height:100vh;padding:18px;box-sizing:border-box}"
            ".wrap{max-width:960px;margin:0 auto}"
            ".top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:18px}"
            ".brand{font-size:20px;font-weight:700;display:flex;align-items:center;gap:8px}"
            ".pill{background:#1f6feb;color:#fff;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600}"
            ".nav a{color:#58a6ff;text-decoration:none;margin-left:12px;font-size:13px}"
            ".me{display:flex;gap:8px;align-items:center;flex-wrap:wrap;background:#161b22cc;border:1px solid #30363d;border-radius:12px;padding:10px 14px;margin-bottom:16px}"
            ".me input{background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:8px;padding:6px 10px;font-size:13px}"
            ".inbox{display:none;background:linear-gradient(135deg,#132f22,#161b22);border:1px solid #2ea043;border-radius:12px;padding:14px;margin-bottom:16px}"
            ".offer{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;padding:10px;background:#0d1117aa;border-radius:8px;margin-top:8px}"
            ".btn{background:#238636;color:#fff;border:0;border-radius:8px;padding:8px 14px;cursor:pointer;font-size:13px;font-weight:600;text-decoration:none;display:inline-block}"
            ".btn.sec{background:#30363d}"
            ".grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:14px}"
            ".dev{background:#161b22;border:2px dashed #30363d;border-radius:14px;padding:18px 14px;text-align:center;cursor:pointer;transition:.15s;position:relative}"
            ".dev:hover,.dev.over{border-color:#58a6ff;background:#16253b;transform:translateY(-2px)}"
            ".dev.direct{border-style:solid;border-color:#23863688}"
            ".ico{font-size:34px;line-height:1.1;margin-bottom:6px}"
            ".dname{font-weight:700;font-size:15px;margin-bottom:4px;word-break:break-word}"
            ".dmeta{font-size:12px;color:#8b949e;margin-bottom:8px}"
            ".tag{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;background:#21262d;color:#79c0ff}"
            ".tag.live{background:#1b4721;color:#56d364}"
            ".bar{height:6px;background:#21262d;border-radius:99px;overflow:hidden;margin-top:10px;display:none}"
            ".bar>div{height:100%;background:#58a6ff;width:0%;transition:width .1s}"
            ".qrbox{margin-top:20px;background:#161b22;border:1px solid #30363d;border-radius:14px;padding:16px;display:flex;gap:16px;align-items:center;flex-wrap:wrap}"
            ".toast{position:fixed;bottom:18px;right:18px;background:#1f6feb;color:#fff;padding:10px 16px;border-radius:10px;font-size:13px;font-weight:600;display:none;box-shadow:0 8px 24px #0008;z-index:99}"
            "</style></head><body><div class=wrap>"
            "<div class=top><div class=brand><span>&#128225; StarNet Drop</span><span class=pill>v" STARNET_VERSION_STR "</span></div>"
            "<div class=nav><a href='/_starnet/'>Control Panel</a><a href='/'>Browse Shares</a></div></div>"
            "<div class=me><span><strong>You:</strong></span>"
            "<input id=myname value='' placeholder='Your device name'>"
            "<input id=pin type=password placeholder='Pairing PIN (optional)' style='width:155px'>"
            "<span id=status style='font-size:12px;color:#8b949e;margin-left:auto'>Scanning local network...</span></div>"
            "<div id=inbox class=inbox><div style='font-weight:700;color:#56d364'>&#128229; Incoming Files Ready to Download</div><div id=offers></div></div>"
            "<div id=grid class=grid></div>"
            "<div id=shareqr class=qrbox style='display:none'></div>"
            "<div class=qrbox><img src='/_starnet/qr.svg?path=/drop' width=124 height=124 style='border-radius:8px;border:1px solid #30363d'>"
            "<div><h3 style='margin:0 0 6px;color:#58a6ff'>Connect Any Phone, Tablet, Mac, or PC</h3>"
            "<div style='font-size:13px;color:#8b949e;line-height:1.5'>Scan this QR code with any device on your Wi-Fi — no app install needed.<br>"
            "Drag &amp; drop files onto any device card above (or tap a card on mobile) to send immediately.</div></div></div>"
            "<input id=fpick type=file multiple style='display:none'>"
            "</div><div id=toast class=toast></div>"
            "<script>"
            "const cid=localStorage.getItem('sn_cid')||('c'+Math.random().toString(36).slice(2,10));localStorage.setItem('sn_cid',cid);"
            "function guessName(){const u=navigator.userAgent;if(/iPhone/i.test(u))return 'iPhone (Browser)';if(/iPad/i.test(u))return 'iPad (Browser)';"
            "if(/Android/i.test(u))return 'Android Phone';if(/Macintosh/i.test(u))return 'Mac (Browser)';if(/Windows/i.test(u))return 'Windows (Browser)';return 'LAN Browser';}"
            "function guessType(){const u=navigator.userAgent;if(/iPhone|iPad|Android|Mobile/i.test(u))return 'Phone/Browser';return 'Browser';}"
            "const nameEl=document.getElementById('myname');nameEl.value=localStorage.getItem('sn_name')||guessName();"
            "nameEl.onchange=()=>{localStorage.setItem('sn_name',nameEl.value);sayHello();};"
            "let pickTarget='self';const fpick=document.getElementById('fpick');"
            "fpick.onchange=()=>{if(fpick.files.length)sendFiles(pickTarget,fpick.files);fpick.value='';};"
            "function toast(msg){const t=document.getElementById('toast');t.textContent=msg;t.style.display='block';clearTimeout(t._tm);t._tm=setTimeout(()=>t.style.display='none',4000);}"
            "function fmtSz(b){if(b<1024)return b+' B';if(b<1048576)return (b/1024).toFixed(1)+' KB';if(b<1073741824)return (b/1048576).toFixed(1)+' MB';return (b/1073741824).toFixed(2)+' GB';}"
            "function iconFor(d){if(d.protocol==='self'||d.protocol==='starnet')return '&#128187;';if(d.protocol==='web-drop'||d.type==='Phone'||d.type==='Phone/Browser')return '&#128241;';"
            "if(d.protocol==='localsend')return '&#128225;';if(d.type==='Apple')return '&#127822;';if(d.type==='Printer')return '&#128424;';if(d.type==='NAS')return '&#128452;';return '&#128421;';}"
            "async function sayHello(){try{await fetch('/_starnet/drop/hello?cid='+encodeURIComponent(cid)+'&name='+encodeURIComponent(nameEl.value)+'&type='+encodeURIComponent(guessType()),{method:'POST'});}catch(e){}}"
            "function sendFiles(targetId,files){"
            "const card=document.querySelector('[data-id=\"'+CSS.escape(targetId)+'\"]');const bar=card?card.querySelector('.bar'):null;const fill=bar?bar.firstElementChild:null;"
            "if(bar){bar.style.display='block';fill.style.width='5%';}"
            "(async()=>{let lastQr=null;for(let i=0;i<files.length;i++){const f=files[i];"
            "await new Promise((res,rej)=>{const x=new XMLHttpRequest();"
            "x.open('POST','/_starnet/drop/send?to='+encodeURIComponent(targetId)+'&name='+encodeURIComponent(f.name)+'&from='+encodeURIComponent(nameEl.value));"
            "const p=document.getElementById('pin').value;if(p)x.setRequestHeader('X-StarNet-Pin',p);"
            "x.upload.onprogress=e=>{if(fill&&e.lengthComputable){fill.style.width=Math.round(((i+e.loaded/e.total)/files.length)*100)+'%';}};"
            "x.onload=()=>{try{const j=JSON.parse(x.responseText);toast(j.message||('Sent '+f.name));if(j.qr)lastQr=j;}catch(e){toast('Sent '+f.name);}res();};"
            "x.onerror=()=>{toast('Transfer failed for '+f.name);res();};x.send(f);});}"
            "if(bar)setTimeout(()=>{bar.style.display='none';fill.style.width='0%';},800);"
            "if(lastQr){const q=document.getElementById('shareqr');q.style.display='flex';"
            "q.innerHTML='<img src=\"'+lastQr.qr+'\" width=124 height=124 style=\"border-radius:8px\"><div><h3 style=\"margin:0 0 6px;color:#56d364\">Instant Drop Link Ready!</h3>"
            "<div style=\"font-size:13px;color:#8b949e;margin-bottom:8px\">Target device can tap its popup or scan this QR code to download immediately:</div>"
            "<a class=btn href=\"'+lastQr.url+'\">Download ('+location.origin+lastQr.url+')</a></div>';}"
            "poll();})();}"
            "async function dismissOffer(tok){await fetch('/_starnet/drop/dismiss?token='+encodeURIComponent(tok),{method:'POST'});poll();}"
            "function mkCard(d){const el=document.createElement('div');el.className='dev'+(d.direct?' direct':'');el.dataset.id=d.id;"
            "const badge=d.direct?'<span class=\"tag live\">'+d.badge+'</span>':'<span class=tag>'+d.badge+'</span>';"
            "el.innerHTML='<div class=ico>'+iconFor(d)+'</div><div class=dname></div><div class=dmeta></div>'+badge+'<div class=bar><div></div></div>';"
            "el.querySelector('.dname').textContent=d.name;el.querySelector('.dmeta').textContent=(d.ip||'')+(d.vendor?' · '+d.vendor:'');"
            "el.onclick=()=>{pickTarget=d.id;fpick.click();};"
            "el.ondragover=e=>{e.preventDefault();el.classList.add('over');};"
            "el.ondragleave=()=>el.classList.remove('over');"
            "el.ondrop=e=>{e.preventDefault();el.classList.remove('over');if(e.dataTransfer.files.length)sendFiles(d.id,e.dataTransfer.files);};return el;}"
            "async function poll(){try{const r=await fetch('/_starnet/drop/radar?cid='+encodeURIComponent(cid));const data=await r.json();"
            "const g=document.getElementById('grid');g.innerHTML='';"
            "const list=[{id:'self',name:data.host+' (This PC)',ip:location.hostname,vendor:'StarNet Host',protocol:'self',type:'StarNet',direct:true,badge:'Drop -> Save to PC'}];"
            "for(const d of data.devices){if(d.id==='web:'+cid)continue;list.push(d);}"
            "list.push({id:'*',name:'Anyone via QR / Link',ip:'Instant Drop',vendor:'Zero-Install Share',protocol:'qr',type:'Phone',direct:true,badge:'Generate QR Link'});"
            "for(const d of list)g.appendChild(mkCard(d));"
            "document.getElementById('status').textContent=list.length+' drop targets on LAN';"
            "const inb=document.getElementById('inbox');const ofs=document.getElementById('offers');"
            "if(data.offers&&data.offers.length){inb.style.display='block';ofs.innerHTML='';"
            "for(const o of data.offers){const row=document.createElement('div');row.className='offer';"
            "const info=document.createElement('div');info.innerHTML='<strong></strong><div style=\"font-size:12px;color:#8b949e\"></div>';"
            "info.querySelector('strong').textContent=o.name+' ('+fmtSz(o.size)+')';info.querySelector('div').textContent='From '+o.sender;"
            "const act=document.createElement('div');act.style.display='flex';act.style.gap='8px';"
            "act.innerHTML='<a class=btn href=\"'+o.url+'\">Download</a><button class=\"btn sec\" onclick=\"dismissOffer(\\''+o.token+'\\')\">Dismiss</button>';"
            "row.appendChild(info);row.appendChild(act);ofs.appendChild(row);}}else{inb.style.display='none';}"
            "}catch(e){}}"
            "sayHello();poll();setInterval(()=>{sayHello();poll();},2500);"
            "</script></body></html>";
        send_http_response(client.get(), 200, "OK", "text/html; charset=utf-8", html);
        return;
    }

    // Phone-to-PC Drag-and-Drop Upload endpoint (POST /_starnet/upload?name=<filename>)
    if ((url_path == "/_starnet/upload" || url_path == "/__starnet/upload") && (method == "POST" || method == "PUT")) {
        if (!check_pin()) {
            send_http_response(client.get(), 401, "Unauthorized", "text/plain", "Invalid StarNet PIN\n");
            return;
        }
        std::string clean_name = sanitize_basename(query_param(query_str, "name"));

        ShareFolderConfig target_share{};
        bool found_rw = false;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (const auto& [sname, scfg] : shares_) {
                if (!scfg.read_only && !scfg.path.empty()) {
                    target_share = scfg;
                    found_rw = true;
                    break;
                }
            }
        }
        if (!found_rw) {
            send_http_response(client.get(), 403, "Forbidden", "text/plain", "No writable share folder configured\n");
            return;
        }
        bool is_ro = false;
        auto resolved = resolve_safe_path(target_share.name, clean_name, is_ro);
        if (!resolved.has_value() || is_ro) {
            send_http_response(client.get(), 403, "Forbidden", "text/plain", "Invalid filename\n");
            return;
        }
        std::ofstream out_f(*resolved, std::ios::binary | std::ios::trunc);
        if (!out_f.good() || !stream_body_to_file(client.get(), content_length, initial_body, out_f)) {
            send_http_response(client.get(), 500, "Internal Server Error", "text/plain", "Upload write failed\n");
            return;
        }
        send_http_response(client.get(), 201, "Created", "text/plain; charset=utf-8",
                           "Uploaded '" + clean_name + "' (" + std::to_string(content_length) + " bytes) -> " + target_share.name + "\n");
        return;
    }

    // Zero-config Mobile-Friendly LAN Web Control Panel (/_starnet/ & /_starnet/api/cmd)
    if (url_path == "/_starnet" || url_path == "/_starnet/" || url_path == "/__starnet" || url_path == "/__starnet/") {
        std::string host_name;
        { std::lock_guard<std::mutex> lk(mu_); host_name = device_hostname_; }
        std::string html =
            "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
            "<title>StarNet " STARNET_VERSION_STR " — " + xml_escape(host_name) + "</title>"
            "<style>body{margin:0;background:#0d1117;color:#e6edf3;font-family:system-ui,-apple-system,Segoe UI,sans-serif;padding:16px;}"
            ".hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #21262d;padding-bottom:12px;margin-bottom:16px;flex-wrap:wrap;gap:8px}"
            ".badge{background:#1f6feb;color:#fff;padding:3px 10px;border-radius:12px;font-size:12px;font-weight:600}"
            ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:14px}"
            ".card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:14px}"
            ".card h3{margin:0 0 10px;font-size:15px;color:#58a6ff}"
            "pre{background:#0d1117;border:1px solid #21262d;border-radius:6px;padding:10px;overflow:auto;font-size:12px;max-height:240px;margin:0;white-space:pre-wrap}"
            ".row{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;align-items:center}"
            ".drop{border:2px dashed #30363d;border-radius:8px;padding:16px;text-align:center;cursor:pointer;background:#0d1117;margin-bottom:8px;font-size:13px;color:#8b949e}"
            ".drop.over{border-color:#58a6ff;color:#e6edf3;background:#13233a}"
            "button,.cta{background:#238636;color:#fff;border:0;border-radius:6px;padding:7px 12px;cursor:pointer;font-size:13px;font-weight:600;text-decoration:none;display:inline-block}"
            "button.sec{background:#30363d}button:hover,.cta:hover{opacity:.9}input,textarea{background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:6px 10px;font-family:inherit}"
            "textarea{width:100%;box-sizing:border-box;min-height:64px;margin-bottom:8px}"
            "a{color:#58a6ff;text-decoration:none}</style></head><body>"
            "<div class=hdr><div><strong>StarNet Control Panel</strong> &middot; " + xml_escape(host_name) + "</div>"
            "<div style='display:flex;align-items:center;gap:10px'><span class=badge>v" STARNET_VERSION_STR "</span>"
            "<a class=cta href='/drop'>&#128225; StarNet Drop (Any Device) &rarr;</a>"
            "<a href='/'>Browse Shares &rarr;</a></div></div>"
            "<div class=row>"
            "<input id=pin placeholder='Pairing PIN (optional)' type=password>"
            "<button onclick='refreshAll()'>Refresh</button>"
            "<button class=sec onclick=\"runCmd('lan-devices','peers')\">Scan LAN Devices</button>"
            "<button class=sec onclick=\"runCmd('wifi-scan','wifi')\">Scan Wi-Fi</button>"
            "<button class=sec onclick=\"runCmd('wifi-channels','wifi')\">Channels</button>"
            "<button class=sec onclick=\"runCmd('wifi-test-hardware','status')\">HW Test</button>"
            "<button class=sec onclick=\"runCmd('security-alerts','sec')\">Security</button>"
            "<button class=sec onclick=\"runCmd('adblock-on','status')\">AdBlock ON</button>"
            "<button class=sec onclick=\"runCmd('adblock-off','status')\">AdBlock OFF</button>"
            "<button class=sec onclick=\"runCmd('dnscrypt-on','status')\">Encrypted DNS ON</button>"
            "</div>"
            "<div class=grid>"
            "<div class=card><h3>Phone-to-PC File Drop &amp; QR</h3>"
            "<div style='display:flex;gap:12px;align-items:center;flex-wrap:wrap'>"
            "<img src='/_starnet/qr.svg?path=/drop' alt='Scan QR' style='border-radius:6px;border:1px solid #30363d;width:112px;height:112px'>"
            "<div style='flex:1;min-width:170px'>"
            "<div id=drop class=drop onclick=\"document.getElementById('fup').click()\">Drop files here or tap to upload to PC Share</div>"
            "<input id=fup type=file multiple style='display:none' onchange='uploadFiles(this.files)'>"
            "<pre id=upst style='max-height:70px'>Ready for drag-and-drop upload.</pre></div></div></div>"
            "<div class=card><h3>LAN Clipboard Sync</h3>"
            "<textarea id=clip placeholder='Paste text to push to PC clipboard...'></textarea>"
            "<div class=row style='margin:0'><button onclick='pushClip()'>Push to PC</button>"
            "<button class=sec onclick='pullClip()'>Pull from PC</button></div></div>"
            "<div class=card><h3>Node &amp; Stack Status</h3><pre id=status>Loading...</pre></div>"
            "<div class=card><h3>Security Guard (Rogue AP / ARP)</h3><pre id=sec>Loading...</pre></div>"
            "<div class=card><h3>Detected Adapters</h3><pre id=adapters>Loading...</pre></div>"
            "<div class=card><h3>Wi-Fi Networks</h3><pre id=wifi>Loading...</pre></div>"
            "<div class=card><h3>All LAN Devices &amp; Peers</h3><pre id=peers>Loading...</pre></div>"
            "</div>"
            "<script>"
            "function hdrs(ct){const h={};if(ct)h['Content-Type']=ct;const p=document.getElementById('pin').value;if(p)h['X-StarNet-Pin']=p;return h;}"
            "async function runCmd(cmd,target){const r=await fetch('/_starnet/api/cmd',{method:'POST',headers:hdrs('text/plain'),body:cmd});"
            "document.getElementById(target).textContent=await r.text();}"
            "async function uploadFiles(files){const out=[];for(const f of files){"
            "const r=await fetch('/_starnet/upload?name='+encodeURIComponent(f.name),{method:'POST',headers:hdrs('application/octet-stream'),body:f});"
            "out.push(await r.text());}document.getElementById('upst').textContent=out.join('');}"
            "async function pushClip(){await fetch('/__starnet/clipboard',{method:'PUT',headers:hdrs('text/plain'),body:document.getElementById('clip').value});}"
            "async function pullClip(){const r=await fetch('/__starnet/clipboard',{headers:hdrs()});document.getElementById('clip').value=await r.text();}"
            "const dz=document.getElementById('drop');dz.ondragover=e=>{e.preventDefault();dz.classList.add('over');};"
            "dz.ondragleave=()=>dz.classList.remove('over');dz.ondrop=e=>{e.preventDefault();dz.classList.remove('over');uploadFiles(e.dataTransfer.files);};"
            "function refreshAll(){runCmd('status','status');runCmd('security-alerts','sec');runCmd('adapters','adapters');runCmd('wifi-scan','wifi');runCmd('lan-devices','peers');}"
            "refreshAll();</script></body></html>";
        send_http_response(client.get(), 200, "OK", "text/html; charset=utf-8", html);
        return;
    }

    if (url_path == "/_starnet/api/cmd" || url_path == "/__starnet/api/cmd") {
        if (!check_pin()) {
            send_http_response(client.get(), 401, "Unauthorized", "text/plain", "Invalid StarNet PIN\n");
            return;
        }
        if (method == "POST") {
            if (!read_remaining_body(client.get(), content_length, 4096, initial_body)) {
                send_http_response(client.get(), 400, "Bad Request", "text/plain", "Invalid command body\n");
                return;
            }
            ControlHandler h;
            { std::lock_guard<std::mutex> lk(mu_); h = control_handler_; }
            if (!h) {
                send_http_response(client.get(), 503, "Service Unavailable", "text/plain", "Control handler not attached\n");
                return;
            }
            // Allowlist safe read & toggle commands for browser control
            std::string cmd = initial_body;
            while (!cmd.empty() && (cmd.back() == '\r' || cmd.back() == '\n' || cmd.back() == ' ')) cmd.pop_back();
            std::string verb = cmd.substr(0, cmd.find(' '));
            bool allowed = (verb == "status" || verb == "adapters" || verb == "peers" || verb == "shares" ||
                            verb == "lan-devices" || verb == "drop-list" ||
                            verb == "wifi-scan" || verb == "wifi-diag" || verb == "wifi-mode" || verb == "wifi-channels" ||
                            verb == "wifi-test-hardware" || verb == "security-alerts" || verb == "security-status" ||
                            verb == "dns-list" || verb == "adblock-status" || verb == "adblock-on" || verb == "adblock-off" ||
                            verb == "adblock-allow" || verb == "adblock-deny" ||
                            verb == "dnscrypt-status" || verb == "dnscrypt-on" || verb == "dnscrypt-off" ||
                            verb == "mesh-status" || verb == "mesh-nat" || verb == "wol");
            if (!allowed) {
                send_http_response(client.get(), 403, "Forbidden", "text/plain", "Command not allowed via Web UI\n");
                return;
            }
            std::string out = h(cmd);
            send_http_response(client.get(), 200, "OK", "text/plain; charset=utf-8", out);
            return;
        }
    }

    // Built-in LAN Speedtest endpoint (/__starnet/speedtest?mb=16)
    if (url_path == "/__starnet/speedtest") {
        if (method == "GET") {
            uint32_t mb = 8;
            auto pos = query_str.find("mb=");
            if (pos != std::string::npos) {
                try { mb = static_cast<uint32_t>(std::stoul(query_str.substr(pos + 3))); } catch (...) {}
            }
            mb = std::clamp<uint32_t>(mb, 1, 256);
            uint64_t total_bytes = static_cast<uint64_t>(mb) * 1024ull * 1024ull;
            std::ostringstream hdr;
            hdr << "HTTP/1.1 200 OK\r\n"
                << "Server: StarNet/" << STARNET_VERSION_STR << "\r\n"
                << "Content-Type: application/octet-stream\r\n"
                << "Content-Length: " << total_bytes << "\r\n"
                << "Connection: close\r\n\r\n";
            std::string hstr = hdr.str();
            if (!send_all(client.get(), hstr.data(), hstr.size())) return;
            std::vector<char> block(65536, 'S');
            uint64_t sent = 0;
            while (sent < total_bytes) {
                size_t chunk = static_cast<size_t>(std::min<uint64_t>(block.size(), total_bytes - sent));
                if (!send_all(client.get(), block.data(), chunk)) break;
                sent += chunk;
            }
            return;
        }
        if (method == "PUT" || method == "POST") {
            if (!check_pin()) {
                send_http_response(client.get(), 401, "Unauthorized", "text/plain", "Invalid StarNet PIN\n");
                return;
            }
            auto t0 = std::chrono::steady_clock::now();
            uint64_t got = 0;
            if (!drain_body(client.get(), content_length, initial_body, got)) return;
            double secs = std::max(0.0001, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
            double mbps = (static_cast<double>(got) * 8.0) / (secs * 1000000.0);
            std::ostringstream msg;
            msg << "OK bytes=" << got << " mbps=" << mbps << "\n";
            send_http_response(client.get(), 200, "OK", "text/plain", msg.str());
            return;
        }
    }

    // Zero-config LAN Shared Text Clipboard
    if (url_path == "/__starnet/clipboard") {
        if (!check_pin()) {
            send_http_response(client.get(), 401, "Unauthorized", "text/plain", "Invalid StarNet PIN\n");
            return;
        }
        if (method == "GET") {
            send_http_response(client.get(), 200, "OK", "text/plain; charset=utf-8", get_clipboard());
            return;
        }
        if (method == "PUT" || method == "POST") {
            if (!read_remaining_body(client.get(), content_length, 4u * 1024u * 1024u, initial_body)) {
                send_http_response(client.get(), 413, "Payload Too Large", "text/plain", "Clipboard too large\n");
                return;
            }
            set_clipboard(initial_body);
            send_http_response(client.get(), 200, "OK", "text/plain", "Clipboard updated\n");
            return;
        }
        send_http_response(client.get(), 405, "Method Not Allowed", "text/plain", "Use GET or PUT\n");
        return;
    }

    if (url_path == "/__starnet/clipboard/history") {
        if (!check_pin()) {
            send_http_response(client.get(), 401, "Unauthorized", "text/plain", "Invalid StarNet PIN\n");
            return;
        }
        auto hist = get_clipboard_history();
        std::ostringstream out;
        for (size_t i = 0; i < hist.size(); ++i) out << (i + 1) << ". " << hist[i] << "\n";
        send_http_response(client.get(), 200, "OK", "text/plain; charset=utf-8", out.str());
        return;
    }

    // UPnP/SSDP Device Description XML for Windows Explorer "Network" Pane
    if (url_path == "/__starnet/upnp-device.xml") {
        std::string host_hdr = headers.count("host") ? headers["host"] : "";
        send_http_response(client.get(), 200, "OK", "text/xml; charset=utf-8",
                           build_upnp_device_xml(host_hdr));
        return;
    }

    // WS-Transfer / Function Discovery Metadata XML for Windows 7-11 Explorer "Network" Pane
    if (url_path == "/__starnet/wsd-meta") {
        send_http_response(client.get(), 200, "OK", "application/soap+xml; charset=utf-8",
                           build_wsd_metadata_xml());
        return;
    }

    // Zero-config LAN Shared Image Clipboard (PNG/BMP up to 16 MB)
    if (url_path == "/__starnet/clipboard_image") {
        if (!check_pin()) {
            send_http_response(client.get(), 401, "Unauthorized", "text/plain", "Invalid StarNet PIN\n");
            return;
        }
        if (method == "GET") {
            std::string img = get_clipboard_image();
            if (img.empty()) {
                send_http_response(client.get(), 204, "No Content", "application/octet-stream", "");
                return;
            }
            send_http_response(client.get(), 200, "OK", "image/png", img);
            return;
        }
        if (method == "PUT" || method == "POST") {
            if (!read_remaining_body(client.get(), content_length, 16u * 1024u * 1024u, initial_body)) {
                send_http_response(client.get(), 413, "Payload Too Large", "text/plain", "Image too large (max 16 MB)\n");
                return;
            }
            set_clipboard_image(initial_body);
            send_http_response(client.get(), 200, "OK", "text/plain", "Image clipboard updated\n");
            return;
        }
        send_http_response(client.get(), 405, "Method Not Allowed", "text/plain", "Use GET or PUT\n");
        return;
    }

    if (url_path.empty() || url_path == "/") {
        auto shares = list_shares();
        if (method == "PROPFIND") {
            std::ostringstream xml;
            xml << "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                << "<D:multistatus xmlns:D=\"DAV:\">"
                << "<D:response><D:href>/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop>"
                << "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";
            for (const auto& s : shares) {
                xml << "<D:response><D:href>/" << xml_escape(s.name) << "/</D:href>"
                    << "<D:propstat><D:prop><D:displayname>" << xml_escape(s.name) << "</D:displayname>"
                    << "<D:resourcetype><D:collection/></D:resourcetype></D:prop>"
                    << "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";
            }
            xml << "</D:multistatus>";
            send_http_response(client.get(), 207, "Multi-Status", "application/xml; charset=utf-8", xml.str());
            return;
        }
        std::ostringstream html;
        html << "<!doctype html><html><head><title>StarNet Shares</title></head><body><h1>StarNet Shared Folders</h1><ul>";
        for (const auto& s : shares) {
            html << "<li><a href=\"/" << xml_escape(s.name) << "/\">" << xml_escape(s.name) << "</a>"
                 << (s.read_only ? " (read-only)" : " (read-write)") << "</li>";
        }
        html << "</ul></body></html>";
        send_http_response(client.get(), 200, "OK", "text/html; charset=utf-8", html.str());
        return;
    }

    std::string trimmed = url_path.front() == '/' ? url_path.substr(1) : url_path;
    auto slash = trimmed.find('/');
    std::string share_name = (slash == std::string::npos) ? trimmed : trimmed.substr(0, slash);
    std::string rel_path = (slash == std::string::npos) ? "" : trimmed.substr(slash + 1);

    bool read_only = false;
    auto full_opt = resolve_safe_path(share_name, rel_path, read_only);
    if (!full_opt.has_value()) {
        send_http_response(client.get(), 404, "Not Found", "text/plain", "Share or path not found\n");
        return;
    }

    const std::string& target_str = *full_opt;
#ifndef STARNET_WINXP
    fs::path target(target_str);
    std::error_code ec;
    auto path_exists = [&]() { return fs::exists(target, ec); };
    auto path_is_dir = [&]() { return fs::is_directory(target, ec); };
#else
    auto path_exists = [&]() { return xp_exists(target_str); };
    auto path_is_dir = [&]() { return xp_is_dir(target_str); };
#endif

    if (method == "GET" || method == "HEAD") {
        if (!path_exists()) {
            send_http_response(client.get(), 404, "Not Found", "text/plain", "Not Found\n");
            return;
        }
        if (path_is_dir()) {
            std::ostringstream html;
            html << "<!doctype html><html><head><title>Index of " << xml_escape(url_path)
                 << "</title></head><body><h1>Index of " << xml_escape(url_path) << "</h1><ul>";
#ifdef STARNET_WINXP
            for (const auto& entry : xp_list_dir(target_str)) {
                html << "<li><a href=\"" << xml_escape(entry.name) << (entry.is_dir ? "/" : "") << "\">"
                     << xml_escape(entry.name) << (entry.is_dir ? "/" : "") << "</a></li>";
            }
#else
            for (const auto& entry : fs::directory_iterator(target, ec)) {
                std::string name = entry.path().filename().string();
                bool is_dir = entry.is_directory(ec);
                html << "<li><a href=\"" << xml_escape(name) << (is_dir ? "/" : "") << "\">"
                     << xml_escape(name) << (is_dir ? "/" : "") << "</a></li>";
            }
#endif
            html << "</ul></body></html>";
            send_http_response(client.get(), 200, "OK", "text/html; charset=utf-8",
                               method == "HEAD" ? "" : html.str());
            return;
        }
        std::ifstream f(target_str, std::ios::binary | std::ios::ate);
        if (!f.is_open()) {
            send_http_response(client.get(), 403, "Forbidden", "text/plain", "Cannot open file\n");
            return;
        }
        std::streamoff fsize = f.tellg();
        if (fsize < 0) fsize = 0;
        f.seekg(0, std::ios::beg);

        std::ostringstream hdr;
        hdr << "HTTP/1.1 200 OK\r\n"
            << "Server: StarNet/" << STARNET_VERSION_STR << "\r\n"
            << "Content-Type: application/octet-stream\r\n"
            << "Content-Length: " << static_cast<uint64_t>(fsize) << "\r\n"
            << "DAV: 1, 2\r\n"
            << "Connection: close\r\n\r\n";
        std::string hstr = hdr.str();
        if (!send_all(client.get(), hstr.data(), hstr.size())) return;

        if (method != "HEAD") {
            char stream_buf[65536];
            while (f.good()) {
                f.read(stream_buf, sizeof(stream_buf));
                std::streamsize n = f.gcount();
                if (n <= 0) break;
                if (!send_all(client.get(), stream_buf, static_cast<size_t>(n))) break;
            }
        }
        return;
    }

    if (method == "PROPFIND") {
        if (!path_exists()) {
            send_http_response(client.get(), 404, "Not Found", "text/plain", "Not Found\n");
            return;
        }
        std::ostringstream xml;
        xml << "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">";
        if (path_is_dir()) {
            std::string base_href = url_path;
            if (base_href.back() != '/') base_href.push_back('/');
            xml << "<D:response><D:href>" << xml_escape(base_href)
                << "</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop>"
                << "<D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";
#ifdef STARNET_WINXP
            for (const auto& entry : xp_list_dir(target_str)) {
                xml << "<D:response><D:href>" << xml_escape(base_href + entry.name + (entry.is_dir ? "/" : "")) << "</D:href>"
                    << "<D:propstat><D:prop><D:displayname>" << xml_escape(entry.name) << "</D:displayname>";
                if (entry.is_dir) {
                    xml << "<D:resourcetype><D:collection/></D:resourcetype>";
                } else {
                    xml << "<D:resourcetype/><D:getcontentlength>" << entry.size << "</D:getcontentlength>";
                }
                xml << "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";
            }
#else
            for (const auto& entry : fs::directory_iterator(target, ec)) {
                std::string name = entry.path().filename().string();
                bool is_dir = entry.is_directory(ec);
                uint64_t fsz = is_dir ? 0 : entry.file_size(ec);
                xml << "<D:response><D:href>" << xml_escape(base_href + name + (is_dir ? "/" : "")) << "</D:href>"
                    << "<D:propstat><D:prop><D:displayname>" << xml_escape(name) << "</D:displayname>";
                if (is_dir) {
                    xml << "<D:resourcetype><D:collection/></D:resourcetype>";
                } else {
                    xml << "<D:resourcetype/><D:getcontentlength>" << fsz << "</D:getcontentlength>";
                }
                xml << "</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";
            }
#endif
        } else {
#ifdef STARNET_WINXP
            uint64_t fsz = xp_file_size(target_str);
#else
            uint64_t fsz = fs::file_size(target, ec);
#endif
            xml << "<D:response><D:href>" << xml_escape(url_path) << "</D:href>"
                << "<D:propstat><D:prop><D:resourcetype/><D:getcontentlength>" << fsz
                << "</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>";
        }
        xml << "</D:multistatus>";
        send_http_response(client.get(), 207, "Multi-Status", "application/xml; charset=utf-8", xml.str());
        return;
    }

    if (method == "PUT") {
        if (!check_pin()) {
            send_http_response(client.get(), 401, "Unauthorized", "text/plain", "Invalid StarNet PIN\n");
            return;
        }
        if (read_only) {
            send_http_response(client.get(), 403, "Forbidden", "text/plain", "Share is read-only\n");
            return;
        }
#ifdef STARNET_WINXP
        std::string parent = xp_parent_dir(target_str);
        if (!parent.empty()) xp_create_directories(parent);
#else
        fs::create_directories(target.parent_path(), ec);
#endif
        std::ofstream f(target_str, std::ios::binary | std::ios::trunc);
        if (!f.is_open()) {
            send_http_response(client.get(), 500, "Internal Server Error", "text/plain", "Write failed\n");
            return;
        }
        if (!stream_body_to_file(client.get(), content_length, initial_body, f)) {
            f.close();
            send_http_response(client.get(), 500, "Internal Server Error", "text/plain", "Stream interrupted\n");
            return;
        }
        f.close();
        send_http_response(client.get(), 201, "Created", "text/plain", "Created\n");
        return;
    }

    if (method == "MKCOL") {
        if (!check_pin()) {
            send_http_response(client.get(), 401, "Unauthorized", "text/plain", "Invalid StarNet PIN\n");
            return;
        }
        if (read_only) {
            send_http_response(client.get(), 403, "Forbidden", "text/plain", "Share is read-only\n");
            return;
        }
#ifdef STARNET_WINXP
        bool ok = xp_create_directories(target_str);
#else
        bool ok = fs::create_directories(target, ec);
#endif
        if (ok) {
            send_http_response(client.get(), 201, "Created", "text/plain", "Directory created\n");
        } else {
            send_http_response(client.get(), 405, "Method Not Allowed", "text/plain", "Directory exists or failed\n");
        }
        return;
    }

    if (method == "DELETE") {
        if (!check_pin()) {
            send_http_response(client.get(), 401, "Unauthorized", "text/plain", "Invalid StarNet PIN\n");
            return;
        }
        if (read_only) {
            send_http_response(client.get(), 403, "Forbidden", "text/plain", "Share is read-only\n");
            return;
        }
#ifdef STARNET_WINXP
        bool removed = xp_remove_path(target_str);
#else
        bool removed = fs::remove_all(target, ec) > 0;
#endif
        if (removed) {
            send_http_response(client.get(), 204, "No Content", "text/plain", "");
        } else {
            send_http_response(client.get(), 404, "Not Found", "text/plain", "Not Found\n");
        }
        return;
    }

    send_http_response(client.get(), 405, "Method Not Allowed", "text/plain", "Unsupported method\n");
}

std::optional<std::string> FileShareClient::http_get(const std::string& host_ip, uint16_t port,
                                                     const std::string& url_path, int& out_status,
                                                     const std::string& pin) {
    out_status = 0;
    auto sock = tcp_connect(host_ip, port);
    if (!sock.valid()) return std::nullopt;
    set_socket_recv_timeout(sock.get(), 10000);

    std::ostringstream req;
    req << "GET " << url_path << " HTTP/1.1\r\nHost: " << host_ip << ":" << port << "\r\n";
    if (!pin.empty()) req << "X-StarNet-Pin: " << pin << "\r\n";
    req << "Connection: close\r\n\r\n";
    std::string rstr = req.str();
    if (!send_all(sock.get(), rstr.data(), rstr.size())) return std::nullopt;

    std::string raw;
    char buf[8192];
    for (;;) {
#ifdef _WIN32
        int n = recv(sock.get(), buf, sizeof(buf), 0);
#else
        ssize_t n = recv(sock.get(), buf, sizeof(buf), 0);
#endif
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
    }
    auto sep = raw.find("\r\n\r\n");
    if (sep == std::string::npos) return std::nullopt;
    std::istringstream iss(raw.substr(0, sep));
    std::string http_ver;
    iss >> http_ver >> out_status;
    return raw.substr(sep + 4);
}

bool FileShareClient::http_put(const std::string& host_ip, uint16_t port,
                               const std::string& url_path, const std::string& body, int& out_status,
                               const std::string& pin) {
    out_status = 0;
    auto sock = tcp_connect(host_ip, port);
    if (!sock.valid()) return false;
    set_socket_recv_timeout(sock.get(), 10000);

    std::ostringstream req;
    req << "PUT " << url_path << " HTTP/1.1\r\nHost: " << host_ip << ":" << port
        << "\r\nContent-Length: " << body.size() << "\r\n";
    if (!pin.empty()) req << "X-StarNet-Pin: " << pin << "\r\n";
    req << "Connection: close\r\n\r\n";
    std::string hdr = req.str();
    if (!send_all(sock.get(), hdr.data(), hdr.size())) return false;
    if (!body.empty() && !send_all(sock.get(), body.data(), body.size())) return false;

    std::string raw;
    char buf[1024];
    for (;;) {
#ifdef _WIN32
        int n = recv(sock.get(), buf, sizeof(buf), 0);
#else
        ssize_t n = recv(sock.get(), buf, sizeof(buf), 0);
#endif
        if (n <= 0) break;
        raw.append(buf, static_cast<size_t>(n));
    }
    std::istringstream iss(raw);
    std::string http_ver;
    iss >> http_ver >> out_status;
    return out_status >= 200 && out_status < 300;
}

bool FileShareClient::http_put_file(const std::string& host_ip, uint16_t port,
                                    const std::string& url_path, const std::string& local_path,
                                    int& out_status, ProgressCallback progress_cb,
                                    const std::string& pin) {
    out_status = 0;
    std::ifstream in(local_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) return false;
    std::streamoff sz_off = in.tellg();
    if (sz_off < 0) return false;
    uint64_t total_size = static_cast<uint64_t>(sz_off);
    in.seekg(0, std::ios::beg);

    auto sock = tcp_connect(host_ip, port);
    if (!sock.valid()) return false;
    set_socket_recv_timeout(sock.get(), 30000);

    std::ostringstream req;
    req << "PUT " << url_path << " HTTP/1.1\r\nHost: " << host_ip << ":" << port
        << "\r\nContent-Length: " << total_size << "\r\n";
    if (!pin.empty()) req << "X-StarNet-Pin: " << pin << "\r\n";
    req << "Connection: close\r\n\r\n";
    std::string hdr = req.str();
    if (!send_all(sock.get(), hdr.data(), hdr.size())) return false;

    char buf[65536];
    uint64_t sent = 0;
    while (in.good() && sent < total_size) {
        in.read(buf, sizeof(buf));
        std::streamsize n = in.gcount();
        if (n <= 0) break;
        if (!send_all(sock.get(), buf, static_cast<size_t>(n))) return false;
        sent += static_cast<uint64_t>(n);
        if (progress_cb) progress_cb(sent, total_size);
    }

    std::string raw;
    char rbuf[1024];
    for (;;) {
#ifdef _WIN32
        int n = recv(sock.get(), rbuf, sizeof(rbuf), 0);
#else
        ssize_t n = recv(sock.get(), rbuf, sizeof(rbuf), 0);
#endif
        if (n <= 0) break;
        raw.append(rbuf, static_cast<size_t>(n));
    }
    std::istringstream iss(raw);
    std::string http_ver;
    iss >> http_ver >> out_status;
    return out_status >= 200 && out_status < 300;
}

bool FileShareClient::http_get_to_file(const std::string& host_ip, uint16_t port,
                                       const std::string& url_path, const std::string& local_path,
                                       int& out_status, uint64_t* out_bytes,
                                       const std::string& pin) {
    out_status = 0;
    if (out_bytes) *out_bytes = 0;
    auto sock = tcp_connect(host_ip, port);
    if (!sock.valid()) return false;
    set_socket_recv_timeout(sock.get(), 30000);

    std::ostringstream req;
    req << "GET " << url_path << " HTTP/1.1\r\nHost: " << host_ip << ":" << port << "\r\n";
    if (!pin.empty()) req << "X-StarNet-Pin: " << pin << "\r\n";
    req << "Connection: close\r\n\r\n";
    std::string rstr = req.str();
    if (!send_all(sock.get(), rstr.data(), rstr.size())) return false;

    std::string hdr_buf;
    char buf[65536];
    size_t hdr_end = std::string::npos;
    while (hdr_end == std::string::npos && hdr_buf.size() < 65536) {
#ifdef _WIN32
        int n = recv(sock.get(), buf, sizeof(buf), 0);
#else
        ssize_t n = recv(sock.get(), buf, sizeof(buf), 0);
#endif
        if (n <= 0) return false;
        hdr_buf.append(buf, static_cast<size_t>(n));
        hdr_end = hdr_buf.find("\r\n\r\n");
    }
    if (hdr_end == std::string::npos) return false;
    {
        std::istringstream iss(hdr_buf.substr(0, hdr_end));
        std::string ver;
        iss >> ver >> out_status;
    }
    if (out_status != 200) return false;

    std::ofstream out(local_path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) return false;
    std::string first = hdr_buf.substr(hdr_end + 4);
    uint64_t total = 0;
    if (!first.empty()) {
        out.write(first.data(), static_cast<std::streamsize>(first.size()));
        total += first.size();
    }
    for (;;) {
#ifdef _WIN32
        int n = recv(sock.get(), buf, sizeof(buf), 0);
#else
        ssize_t n = recv(sock.get(), buf, sizeof(buf), 0);
#endif
        if (n <= 0) break;
        out.write(buf, static_cast<std::streamsize>(n));
        total += static_cast<uint64_t>(n);
    }
    if (out_bytes) *out_bytes = total;
    return out.good();
}

SpeedtestResult FileShareClient::run_speedtest(const std::string& host_ip, uint16_t port,
                                               uint32_t megabytes, const std::string& pin) {
    SpeedtestResult res;
    megabytes = std::clamp<uint32_t>(megabytes, 1, 256);
    uint64_t total_bytes = static_cast<uint64_t>(megabytes) * 1024ull * 1024ull;

    // 1. Download test
    {
        auto sock = tcp_connect(host_ip, port);
        if (!sock.valid()) {
            res.error = "Failed to connect to " + host_ip + ":" + std::to_string(port);
            return res;
        }
        set_socket_recv_timeout(sock.get(), 30000);
        std::ostringstream req;
        req << "GET /__starnet/speedtest?mb=" << megabytes << " HTTP/1.1\r\nHost: " << host_ip << ":" << port << "\r\n";
        if (!pin.empty()) req << "X-StarNet-Pin: " << pin << "\r\n";
        req << "Connection: close\r\n\r\n";
        std::string rstr = req.str();
        if (!send_all(sock.get(), rstr.data(), rstr.size())) {
            res.error = "Download request failed";
            return res;
        }
        auto t0 = std::chrono::steady_clock::now();
        char buf[65536];
        uint64_t got = 0;
        for (;;) {
#ifdef _WIN32
            int n = recv(sock.get(), buf, sizeof(buf), 0);
#else
            ssize_t n = recv(sock.get(), buf, sizeof(buf), 0);
#endif
            if (n <= 0) break;
            got += static_cast<uint64_t>(n);
        }
        double secs = std::max(0.0001, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
        res.download_mbps = (static_cast<double>(got) * 8.0) / (secs * 1000000.0);
        res.bytes_transferred += got;
    }

    // 2. Upload test
    {
        auto sock = tcp_connect(host_ip, port);
        if (!sock.valid()) {
            res.error = "Upload connection failed";
            return res;
        }
        set_socket_recv_timeout(sock.get(), 30000);
        std::ostringstream req;
        req << "PUT /__starnet/speedtest HTTP/1.1\r\nHost: " << host_ip << ":" << port
            << "\r\nContent-Length: " << total_bytes << "\r\n";
        if (!pin.empty()) req << "X-StarNet-Pin: " << pin << "\r\n";
        req << "Connection: close\r\n\r\n";
        std::string hdr = req.str();
        auto t0 = std::chrono::steady_clock::now();
        if (!send_all(sock.get(), hdr.data(), hdr.size())) {
            res.error = "Upload header failed";
            return res;
        }
        std::vector<char> block(65536, 'U');
        uint64_t sent = 0;
        while (sent < total_bytes) {
            size_t chunk = static_cast<size_t>(std::min<uint64_t>(block.size(), total_bytes - sent));
            if (!send_all(sock.get(), block.data(), chunk)) break;
            sent += chunk;
        }
        char rbuf[512];
#ifdef _WIN32
        recv(sock.get(), rbuf, sizeof(rbuf), 0);
#else
        recv(sock.get(), rbuf, sizeof(rbuf), 0);
#endif
        double secs = std::max(0.0001, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
        res.upload_mbps = (static_cast<double>(sent) * 8.0) / (secs * 1000000.0);
        res.bytes_transferred += sent;
    }

    res.ok = true;
    return res;
}

bool FileShareClient::localsend_send_file(const std::string& host_ip, uint16_t port,
                                          const std::string& local_path, const std::string& sender_alias,
                                          int& out_status, ProgressCallback progress_cb) {
    out_status = 0;
    std::ifstream in(local_path, std::ios::binary | std::ios::ate);
    if (!in.is_open()) return false;
    auto sz = in.tellg();
    if (sz < 0) return false;
    uint64_t fsize = static_cast<uint64_t>(sz);
    in.seekg(0, std::ios::beg);

    std::string fname = sanitize_basename(local_path);
    std::string fid = "f1";
    std::ostringstream prep_json;
    prep_json << "{\"info\":{\"alias\":\"" << json_esc(sender_alias.empty() ? "StarNet-PC" : sender_alias)
              << "\",\"version\":\"2.1\",\"deviceModel\":\"StarNet\",\"deviceType\":\"desktop\",\"fingerprint\":\"starnet-client\"}"
              << ",\"files\":{\"" << fid << "\":{\"id\":\"" << fid << "\",\"fileName\":\"" << json_esc(fname)
              << "\",\"size\":" << fsize << ",\"fileType\":\"application/octet-stream\"}}}";
    std::string prep_body = prep_json.str();

    // Step 1: POST /api/localsend/v2/prepare-upload
    std::string session_id, file_token;
    {
        auto sock = tcp_connect(host_ip, port);
        if (!sock.valid()) return false;
        set_socket_recv_timeout(sock.get(), 15000);
        std::ostringstream req;
        req << "POST /api/localsend/v2/prepare-upload HTTP/1.1\r\n"
            << "Host: " << host_ip << ":" << port << "\r\n"
            << "Content-Type: application/json\r\n"
            << "Content-Length: " << prep_body.size() << "\r\n"
            << "Connection: close\r\n\r\n" << prep_body;
        std::string rstr = req.str();
        if (!send_all(sock.get(), rstr.data(), rstr.size())) return false;

        std::string resp;
        char buf[4096];
        for (;;) {
#ifdef _WIN32
            int n = recv(sock.get(), buf, sizeof(buf), 0);
#else
            ssize_t n = recv(sock.get(), buf, sizeof(buf), 0);
#endif
            if (n <= 0) break;
            resp.append(buf, static_cast<size_t>(n));
            if (resp.size() > 65536) break;
        }
        auto sep = resp.find("\r\n\r\n");
        if (sep == std::string::npos) return false;
        {
            std::istringstream iss(resp.substr(0, sep));
            std::string ver;
            iss >> ver >> out_status;
        }
        if (out_status < 200 || out_status >= 300) return false;
        std::string jbody = resp.substr(sep + 4);
        session_id = json_get_str(jbody, "sessionId");
        file_token = json_get_str(jbody, fid);
        if (session_id.empty() || file_token.empty()) return false;
    }

    // Step 2: POST /api/localsend/v2/upload?sessionId=...&fileId=...&token=...
    {
        auto sock = tcp_connect(host_ip, port);
        if (!sock.valid()) return false;
        set_socket_recv_timeout(sock.get(), 30000);
        std::ostringstream req;
        req << "POST /api/localsend/v2/upload?sessionId=" << session_id
            << "&fileId=" << fid << "&token=" << file_token << " HTTP/1.1\r\n"
            << "Host: " << host_ip << ":" << port << "\r\n"
            << "Content-Type: application/octet-stream\r\n"
            << "Content-Length: " << fsize << "\r\n"
            << "Connection: close\r\n\r\n";
        std::string hstr = req.str();
        if (!send_all(sock.get(), hstr.data(), hstr.size())) return false;

        char buf[65536];
        uint64_t sent = 0;
        while (in.good() && sent < fsize) {
            in.read(buf, sizeof(buf));
            auto got = static_cast<size_t>(in.gcount());
            if (got == 0) break;
            if (!send_all(sock.get(), buf, got)) return false;
            sent += got;
            if (progress_cb) progress_cb(sent, fsize);
        }
        char rbuf[1024];
#ifdef _WIN32
        int n = recv(sock.get(), rbuf, sizeof(rbuf) - 1, 0);
#else
        ssize_t n = recv(sock.get(), rbuf, sizeof(rbuf) - 1, 0);
#endif
        if (n <= 0) return false;
        rbuf[n] = '\0';
        std::istringstream iss(rbuf);
        std::string ver;
        iss >> ver >> out_status;
        return out_status >= 200 && out_status < 300;
    }
}

} // namespace starnet
