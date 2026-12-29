#include "starnet/file_share_engine.hpp"
#include "starnet/log.hpp"
#include "starnet/qr_code.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <fstream>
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

    // Inline SVG QR Code endpoint (/_starnet/qr.svg) for 1-tap phone scan
    if (url_path == "/_starnet/qr.svg" || url_path == "/__starnet/qr.svg") {
        std::string host_hdr;
        auto hit = headers.find("host");
        if (hit != headers.end() && !hit->second.empty()) host_hdr = hit->second;
        else host_hdr = "127.0.0.1:" + std::to_string(bound_port_.load());
        std::string target_url = "http://" + host_hdr + "/_starnet/";
        auto qr = QrCode::encode_text(target_url);
        std::ostringstream svg;
        int quiet = 2;
        int dim = qr.empty() ? 25 : (qr.size + quiet * 2);
        svg << "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 " << dim << " " << dim
            << "' width='136' height='136' shape-rendering='crispEdges'>"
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
        send_http_response(client.get(), 200, "OK", "image/svg+xml", svg.str());
        return;
    }

    // Phone-to-PC Drag-and-Drop Upload endpoint (POST /_starnet/upload?name=<filename>)
    if ((url_path == "/_starnet/upload" || url_path == "/__starnet/upload") && (method == "POST" || method == "PUT")) {
        if (!check_pin()) {
            send_http_response(client.get(), 401, "Unauthorized", "text/plain", "Invalid StarNet PIN\n");
            return;
        }
        std::string fname = "dropped_file.bin";
        auto npos = query_str.find("name=");
        if (npos != std::string::npos) {
            auto nend = query_str.find('&', npos + 5);
            fname = url_decode(query_str.substr(npos + 5, nend == std::string::npos ? std::string::npos : (nend - npos - 5)));
        }
        // Sanitize basename (strip any path separators or traversal)
        auto slash = fname.find_last_of("\\/");
        if (slash != std::string::npos) fname = fname.substr(slash + 1);
        std::string clean_name;
        for (char c : fname) {
            if (c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|' ||
                static_cast<unsigned char>(c) < 32) continue;
            clean_name.push_back(c);
        }
        if (clean_name.empty() || clean_name == "." || clean_name == "..") clean_name = "dropped_file.bin";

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
            "button{background:#238636;color:#fff;border:0;border-radius:6px;padding:7px 12px;cursor:pointer;font-size:13px;font-weight:600}"
            "button.sec{background:#30363d}button:hover{opacity:.9}input,textarea{background:#0d1117;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:6px 10px;font-family:inherit}"
            "textarea{width:100%;box-sizing:border-box;min-height:64px;margin-bottom:8px}"
            "a{color:#58a6ff;text-decoration:none}</style></head><body>"
            "<div class=hdr><div><strong>StarNet Control Panel</strong> &middot; " + xml_escape(host_name) + "</div>"
            "<div><span class=badge>v" STARNET_VERSION_STR "</span> &nbsp;<a href='/'>Browse Shares &rarr;</a></div></div>"
            "<div class=row>"
            "<input id=pin placeholder='Pairing PIN (optional)' type=password>"
            "<button onclick='refreshAll()'>Refresh</button>"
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
            "<img src='/_starnet/qr.svg' alt='Scan QR' style='border-radius:6px;border:1px solid #30363d;width:112px;height:112px'>"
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
            "<div class=card><h3>Peers &amp; Shares</h3><pre id=peers>Loading...</pre></div>"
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
            "function refreshAll(){runCmd('status','status');runCmd('security-alerts','sec');runCmd('adapters','adapters');runCmd('wifi-scan','wifi');runCmd('peers','peers');}"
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

} // namespace starnet
