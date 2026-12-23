#include "starnet/file_share_engine.hpp"
#include "starnet/log.hpp"

#include <algorithm>
#include <cctype>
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

bool read_http_request(starnet_socket_t fd, std::string& method, std::string& path,
                       std::unordered_map<std::string, std::string>& headers, std::string& body) {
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
    body = raw.substr(hdr_end + 4);

    std::istringstream iss(hdr_block);
    std::string request_line;
    if (!std::getline(iss, request_line)) return false;
    if (!request_line.empty() && request_line.back() == '\r') request_line.pop_back();

    std::istringstream rls(request_line);
    std::string version;
    if (!(rls >> method >> path >> version)) return false;

    std::string line;
    size_t content_length = 0;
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
                content_length = static_cast<size_t>(std::stoull(v));
            } catch (...) {
                content_length = 0;
            }
        }
    }

    if (content_length > 64u * 1024u * 1024u) return false;
    while (body.size() < content_length) {
        size_t need = std::min(sizeof(chunk), content_length - body.size());
#ifdef _WIN32
        int n = recv(fd, chunk, static_cast<int>(need), 0);
#else
        ssize_t n = recv(fd, chunk, need, 0);
#endif
        if (n <= 0) return false;
        body.append(chunk, static_cast<size_t>(n));
    }
    if (body.size() > content_length && content_length > 0) {
        body.resize(content_length);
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

    listener_ = create_tcp_listener(listen_port);
    if (!listener_.valid()) {
        log_warn("FileShare", "Failed to bind TCP port " + std::to_string(listen_port));
        return false;
    }
    set_socket_recv_timeout(listener_.get(), 250);
    bound_port_.store(get_bound_port(listener_.get()));
    running_.store(true);
    accept_thread_ = std::thread(&FileShareEngine::accept_loop, this);
    log_info("FileShare", "Zero-config HTTP/WebDAV file sharing listening on TCP port " +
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

std::string FileShareEngine::get_clipboard() const {
    std::lock_guard<std::mutex> lk(mu_);
    return clipboard_text_;
}

void FileShareEngine::set_clipboard(const std::string& text) {
    std::lock_guard<std::mutex> lk(mu_);
    clipboard_text_ = text;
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
    // XP-safe strict lexical path containment (no Vista+ GetFinalPathNameByHandleW)
    std::string root = xp_normalize_win_path(cfg.path);
    std::vector<std::string> segs;
    std::string cur;
    for (char ch : rel_path) {
        if (ch == '/' || ch == '\\') {
            if (!cur.empty()) {
                if (cur == "..") {
                    if (segs.empty()) return std::nullopt; // traversal escape rejected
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

        sockaddr_in peer{};
#ifdef _WIN32
        int plen = sizeof(peer);
#else
        socklen_t plen = sizeof(peer);
#endif
        starnet_socket_t cfd = accept(lfd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (cfd == STARNET_INVALID_SOCKET) continue;
        UniqueSocket client(cfd);
        set_socket_recv_timeout(client.get(), 10000);
        std::thread(&FileShareEngine::handle_client, this, std::move(client)).detach();
    }
}

void FileShareEngine::handle_client(UniqueSocket client) {
    std::string method, raw_path, body;
    std::unordered_map<std::string, std::string> headers;
    if (!read_http_request(client.get(), method, raw_path, headers, body)) {
        return;
    }

    auto qpos = raw_path.find('?');
    std::string url_path = url_decode(qpos == std::string::npos ? raw_path : raw_path.substr(0, qpos));

    if (method == "OPTIONS") {
        send_http_response(client.get(), 200, "OK", "text/plain", "",
                           "Allow: OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, PROPFIND\r\n");
        return;
    }

    // Zero-config LAN Shared Clipboard endpoint
    if (url_path == "/__starnet/clipboard") {
        if (method == "GET") {
            send_http_response(client.get(), 200, "OK", "text/plain; charset=utf-8", get_clipboard());
            return;
        }
        if (method == "PUT" || method == "POST") {
            set_clipboard(body);
            send_http_response(client.get(), 200, "OK", "text/plain", "Clipboard updated\n");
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
        f.write(body.data(), static_cast<std::streamsize>(body.size()));
        f.close();
        send_http_response(client.get(), 201, "Created", "text/plain", "Created\n");
        return;
    }

    if (method == "MKCOL") {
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
                                                     const std::string& url_path, int& out_status) {
    out_status = 0;
    auto sock = tcp_connect(host_ip, port);
    if (!sock.valid()) return std::nullopt;
    set_socket_recv_timeout(sock.get(), 5000);

    std::ostringstream req;
    req << "GET " << url_path << " HTTP/1.1\r\nHost: " << host_ip << ":" << port
        << "\r\nConnection: close\r\n\r\n";
    std::string rstr = req.str();
    if (!send_all(sock.get(), rstr.data(), rstr.size())) return std::nullopt;

    std::string raw;
    char buf[4096];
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
                               const std::string& url_path, const std::string& body, int& out_status) {
    out_status = 0;
    auto sock = tcp_connect(host_ip, port);
    if (!sock.valid()) return false;
    set_socket_recv_timeout(sock.get(), 5000);

    std::ostringstream req;
    req << "PUT " << url_path << " HTTP/1.1\r\nHost: " << host_ip << ":" << port
        << "\r\nContent-Length: " << body.size() << "\r\nConnection: close\r\n\r\n";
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

} // namespace starnet
