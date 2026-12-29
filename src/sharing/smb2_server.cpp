#include "starnet/smb2_server.hpp"
#include "starnet/log.hpp"
#include "starnet/wifi_crypto.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <unordered_map>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace starnet {

namespace {

constexpr uint16_t SMB2_NEGOTIATE       = 0x0000;
constexpr uint16_t SMB2_SESSION_SETUP   = 0x0001;
constexpr uint16_t SMB2_LOGOFF          = 0x0002;
constexpr uint16_t SMB2_TREE_CONNECT    = 0x0003;
constexpr uint16_t SMB2_TREE_DISCONNECT = 0x0004;
constexpr uint16_t SMB2_CREATE          = 0x0005;
constexpr uint16_t SMB2_CLOSE           = 0x0006;
constexpr uint16_t SMB2_FLUSH           = 0x0007;
constexpr uint16_t SMB2_READ            = 0x0008;
constexpr uint16_t SMB2_WRITE           = 0x0009;
constexpr uint16_t SMB2_CANCEL          = 0x000C;
constexpr uint16_t SMB2_ECHO            = 0x000D;
constexpr uint16_t SMB2_QUERY_DIRECTORY = 0x000E;
constexpr uint16_t SMB2_QUERY_INFO      = 0x0010;
constexpr uint16_t SMB2_SET_INFO        = 0x0011;

constexpr uint32_t NT_STATUS_SUCCESS               = 0x00000000u;
constexpr uint32_t NT_STATUS_NO_MORE_FILES         = 0x80000006u;
constexpr uint32_t NT_STATUS_END_OF_FILE           = 0xC0000011u;
constexpr uint32_t NT_STATUS_INVALID_PARAMETER     = 0xC000000Du;
constexpr uint32_t NT_STATUS_ACCESS_DENIED         = 0xC0000022u;
constexpr uint32_t NT_STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034u;
constexpr uint32_t NT_STATUS_BAD_NETWORK_NAME      = 0xC00000CCu;
constexpr uint32_t NT_STATUS_NOT_SUPPORTED         = 0xC00000BBu;

uint16_t rd_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
uint32_t rd_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t rd_le64(const uint8_t* p) {
    return static_cast<uint64_t>(rd_le32(p)) | (static_cast<uint64_t>(rd_le32(p + 4)) << 32);
}

void wr_le16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}
void wr_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}
void wr_le64(uint8_t* p, uint64_t v) {
    wr_le32(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    wr_le32(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFu));
}

std::string utf16le_to_ascii(const uint8_t* data, size_t byte_len) {
    // Full RFC 3629 UTF-16LE -> UTF-8 decoder (preserves international & emoji filenames!)
    std::string out;
    out.reserve(byte_len / 2);
    for (size_t i = 0; i + 1 < byte_len; i += 2) {
        uint32_t cp = rd_le16(data + i);
        if (cp == 0) break;
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 3 < byte_len) {
            uint32_t low = rd_le16(data + i + 2);
            if (low >= 0xDC00u && low <= 0xDFFFu) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                i += 2;
            }
        }
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

std::vector<uint8_t> ascii_to_utf16le(const std::string& s) {
    // Full RFC 3629 UTF-8 -> UTF-16LE encoder (with surrogate pair support)
    std::vector<uint8_t> out;
    out.reserve(s.size() * 2);
    size_t i = 0;
    while (i < s.size()) {
        uint8_t c = static_cast<uint8_t>(s[i]);
        uint32_t cp = 0xFFFDu;
        if (c < 0x80u) {
            cp = c;
            i += 1;
        } else if ((c & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((c & 0x1Fu) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((c & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((c & 0x0Fu) << 12) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(s[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((c & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((c & 0x07u) << 18) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<uint8_t>(s[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(s[i + 3]) & 0x3Fu);
            i += 4;
        } else {
            i += 1;
        }
        if (cp <= 0xFFFFu) {
            out.push_back(static_cast<uint8_t>(cp & 0xFFu));
            out.push_back(static_cast<uint8_t>((cp >> 8) & 0xFFu));
        } else {
            cp -= 0x10000u;
            uint16_t hi = static_cast<uint16_t>(0xD800u + (cp >> 10));
            uint16_t lo = static_cast<uint16_t>(0xDC00u + (cp & 0x3FFu));
            out.push_back(static_cast<uint8_t>(hi & 0xFFu));
            out.push_back(static_cast<uint8_t>((hi >> 8) & 0xFFu));
            out.push_back(static_cast<uint8_t>(lo & 0xFFu));
            out.push_back(static_cast<uint8_t>((lo >> 8) & 0xFFu));
        }
    }
    return out;
}

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool safe_join_share_path(const std::string& root, const std::string& rel, std::string& out_full) {
    std::vector<std::string> segs;
    std::string cur;
    for (char ch : rel) {
        if (ch == '/' || ch == '\\') {
            if (!cur.empty()) {
                if (cur == "..") {
                    if (segs.empty()) return false;
                    segs.pop_back();
                } else if (cur != ".") {
                    if (cur.find(':') != std::string::npos) return false;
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
            if (segs.empty()) return false;
            segs.pop_back();
        } else if (cur != ".") {
            if (cur.find(':') != std::string::npos) return false;
            segs.push_back(cur);
        }
    }
    out_full = root;
#ifdef _WIN32
    const char sep = '\\';
#else
    const char sep = '/';
#endif
    for (const auto& s : segs) {
        if (!out_full.empty() && out_full.back() != '/' && out_full.back() != '\\') {
            out_full.push_back(sep);
        }
        out_full += s;
    }
    return true;
}

struct StatResult {
    bool exists = false;
    bool is_dir = false;
    uint64_t size = 0;
};

StatResult portable_stat(const std::string& path) {
    StatResult r{};
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExA(path.c_str(), GetFileExInfoStandard, &fad)) {
        r.exists = true;
        r.is_dir = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        r.size = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
    }
#else
    struct stat st{};
    if (stat(path.c_str(), &st) == 0) {
        r.exists = true;
        r.is_dir = S_ISDIR(st.st_mode);
        r.size = static_cast<uint64_t>(st.st_size);
    }
#endif
    return r;
}

struct SmbDirEntry {
    std::string name;
    bool is_dir = false;
    uint64_t size = 0;
};

std::vector<SmbDirEntry> portable_list_dir(const std::string& dir) {
    std::vector<SmbDirEntry> out;
#ifdef _WIN32
    std::string pat = dir;
    if (!pat.empty() && pat.back() != '\\' && pat.back() != '/') pat.push_back('\\');
    pat.push_back('*');
    WIN32_FIND_DATAA fd{};
    HANDLE h = FindFirstFileA(pat.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return out;
    do {
        if (std::strcmp(fd.cFileName, ".") == 0 || std::strcmp(fd.cFileName, "..") == 0) continue;
        SmbDirEntry e;
        e.name = fd.cFileName;
        e.is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        e.size = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
        out.push_back(std::move(e));
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR* d = opendir(dir.c_str());
    if (!d) return out;
    while (dirent* ent = readdir(d)) {
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
        std::string full = dir + "/" + ent->d_name;
        auto st = portable_stat(full);
        out.push_back({ent->d_name, st.is_dir, st.size});
    }
    closedir(d);
#endif
    return out;
}

bool send_nbss_frame(starnet_socket_t fd, const std::vector<uint8_t>& smb_msg) {
    uint32_t sz = static_cast<uint32_t>(smb_msg.size());
    uint8_t hdr[4] = {
        0x00,
        static_cast<uint8_t>((sz >> 16) & 0xFF),
        static_cast<uint8_t>((sz >> 8) & 0xFF),
        static_cast<uint8_t>(sz & 0xFF)
    };
    return send_all(fd, hdr, 4) && send_all(fd, smb_msg.data(), smb_msg.size());
}

std::vector<uint8_t> make_smb2_header(uint16_t cmd, uint32_t status, uint64_t msg_id,
                                      uint32_t tree_id, uint64_t session_id, size_t body_len) {
    std::vector<uint8_t> msg(64 + body_len, 0);
    msg[0] = 0xFE; msg[1] = 'S'; msg[2] = 'M'; msg[3] = 'B';
    wr_le16(&msg[4], 64);         // StructureSize
    wr_le16(&msg[6], 0);          // CreditCharge
    wr_le32(&msg[8], status);     // Status
    wr_le16(&msg[12], cmd);       // Command
    wr_le16(&msg[14], 1);         // CreditResponse
    wr_le32(&msg[16], 0x00000001u);// Flags: SMB2_FLAGS_SERVER_TO_REDIR
    wr_le64(&msg[24], msg_id);    // MessageId
    wr_le32(&msg[36], tree_id);   // TreeId
    wr_le64(&msg[40], session_id);// SessionId
    return msg;
}

std::vector<uint8_t> make_smb2_error(uint16_t cmd, uint32_t status, uint64_t msg_id,
                                     uint32_t tree_id, uint64_t session_id) {
    auto msg = make_smb2_header(cmd, status, msg_id, tree_id, session_id, 9);
    wr_le16(&msg[64], 9); // Error StructureSize
    return msg;
}

bool portable_mkdir(const std::string& path) {
#ifdef _WIN32
    return CreateDirectoryA(path.c_str(), nullptr) != FALSE || GetLastError() == ERROR_ALREADY_EXISTS;
#else
    return mkdir(path.c_str(), 0755) == 0 || errno == EEXIST;
#endif
}

bool portable_delete(const std::string& path, bool is_dir) {
#ifdef _WIN32
    return is_dir ? (RemoveDirectoryA(path.c_str()) != FALSE) : (DeleteFileA(path.c_str()) != FALSE);
#else
    return is_dir ? (rmdir(path.c_str()) == 0) : (unlink(path.c_str()) == 0);
#endif
}

bool portable_rename(const std::string& old_path, const std::string& new_path, bool replace) {
#ifdef _WIN32
    return MoveFileExA(old_path.c_str(), new_path.c_str(), replace ? MOVEFILE_REPLACE_EXISTING : 0) != FALSE;
#else
    (void)replace;
    return std::rename(old_path.c_str(), new_path.c_str()) == 0;
#endif
}

bool portable_truncate(const std::string& path, uint64_t new_size) {
#ifdef _WIN32
    HANDLE h = CreateFileA(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(new_size);
    BOOL ok = SetFilePointerEx(h, li, nullptr, FILE_BEGIN) && SetEndOfFile(h);
    CloseHandle(h);
    return ok != FALSE;
#else
    return truncate(path.c_str(), static_cast<off_t>(new_size)) == 0;
#endif
}

} // namespace

Smb2Server::~Smb2Server() {
    stop();
}

void Smb2Server::set_shares(const std::vector<ShareFolderConfig>& shares) {
    std::lock_guard<std::mutex> lk(mu_);
    shares_.clear();
    for (const auto& s : shares) {
        shares_[to_lower(s.name)] = s;
    }
}

void Smb2Server::add_share(const ShareFolderConfig& share) {
    std::lock_guard<std::mutex> lk(mu_);
    shares_[to_lower(share.name)] = share;
}

bool Smb2Server::sign_smb3_packet(std::vector<uint8_t>& pkt, const uint8_t signing_key[16]) {
    if (pkt.size() < 64 || !signing_key) return false;
    if (pkt[0] != 0xFE || pkt[1] != 'S' || pkt[2] != 'M' || pkt[3] != 'B') return false;
    uint32_t flags = rd_le32(&pkt[16]);
    wr_le32(&pkt[16], flags | 0x00000008u); // SMB2_FLAGS_SIGNED
    std::memset(&pkt[48], 0, 16);
    auto mac = wifi::aes128_cmac(signing_key, pkt.data(), pkt.size());
    std::memcpy(&pkt[48], mac.data(), 16);
    return true;
}

bool Smb2Server::verify_smb3_packet(const uint8_t* pkt, size_t len, const uint8_t signing_key[16]) {
    if (!pkt || len < 64 || !signing_key) return false;
    if (pkt[0] != 0xFE || pkt[1] != 'S' || pkt[2] != 'M' || pkt[3] != 'B') return false;
    if ((rd_le32(&pkt[16]) & 0x00000008u) == 0) return false;
    std::vector<uint8_t> tmp(pkt, pkt + len);
    std::memset(&tmp[48], 0, 16);
    auto expected = wifi::aes128_cmac(signing_key, tmp.data(), tmp.size());
    return wifi::constant_time_equal(expected.data(), &pkt[48], 16);
}

bool Smb2Server::start(uint16_t listen_port, const std::vector<ShareFolderConfig>& shares) {
    if (running_.load()) return true;
    set_shares(shares);

    listener_ = create_tcp_listener_dualstack(listen_port);
    if (!listener_.valid()) {
        log_warn("SMB2", "Unable to bind TCP port " + std::to_string(listen_port) +
                 " (port may be held by Windows LanmanServer)");
        return false;
    }
    bound_port_.store(get_bound_port(listener_.get()));
    running_.store(true);
    accept_thread_ = std::thread(&Smb2Server::accept_loop, this);
    log_info("SMB2", "Native SMB2/SMB3 (0x0202..0x0311) server listening on TCP:" + std::to_string(bound_port_.load()));
    return true;
}

void Smb2Server::stop() {
    running_.store(false);
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    listener_.reset();
    bound_port_.store(0);
}

void Smb2Server::accept_loop() {
    while (running_.load()) {
        starnet_socket_t lfd = listener_.get();
        if (lfd == STARNET_INVALID_SOCKET) break;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        timeval tv{0, 200000};
        if (select(static_cast<int>(lfd) + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;

        sockaddr_storage peer{};
#ifdef _WIN32
        int plen = sizeof(peer);
#else
        socklen_t plen = sizeof(peer);
#endif
        starnet_socket_t cfd = accept(lfd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (cfd == STARNET_INVALID_SOCKET) continue;
        UniqueSocket client(cfd);
        set_socket_recv_timeout(client.get(), 15000);
        std::thread(&Smb2Server::handle_connection, this, std::move(client)).detach();
    }
}

void Smb2Server::handle_connection(UniqueSocket client) {
    struct TreeBinding {
        ShareFolderConfig cfg;
        bool is_ipc = false;
    };
    struct OpenHandle {
        std::string share_root;
        std::string full_path;
        bool is_dir = false;
        bool read_only = false;
        bool dir_enumerated = false;
        bool delete_on_close = false;
    };

    uint64_t active_session_id = 0x0000000100000001ull;
    uint16_t negotiated_dialect = 0x0202;
    uint32_t next_tree_id = 1;
    uint64_t next_file_id = 1;
    std::unordered_map<uint32_t, TreeBinding> trees;
    std::unordered_map<uint64_t, OpenHandle> handles;

    while (running_.load()) {
        uint8_t nbss[4];
        if (!recv_exact(client.get(), nbss, 4)) break;
        uint32_t frame_len = (static_cast<uint32_t>(nbss[1]) << 16) |
                             (static_cast<uint32_t>(nbss[2]) << 8) | nbss[3];
        if (frame_len < 32 || frame_len > 8u * 1024u * 1024u) break;

        std::vector<uint8_t> req(frame_len);
        if (!recv_exact(client.get(), req.data(), frame_len)) break;

        // Handle SMB1 multi-protocol NEGOTIATE upgrade to SMB 2/3
        if (req[0] == 0xFF && req[1] == 'S' && req[2] == 'M' && req[3] == 'B') {
            auto resp = make_smb2_header(SMB2_NEGOTIATE, NT_STATUS_SUCCESS, 0, 0, 0, 65);
            wr_le16(&resp[64], 65);       // StructureSize
            wr_le16(&resp[66], 0x0001);   // SecurityMode: signing enabled (not required)
            wr_le16(&resp[68], 0x02FF);   // DialectRevision: SMB 2.??? wildcard upgrade
            wr_le32(&resp[92], 65536);    // MaxTransactSize
            wr_le32(&resp[96], 65536);    // MaxReadSize
            wr_le32(&resp[100], 65536);   // MaxWriteSize
            wr_le16(&resp[120], 128);     // SecurityBufferOffset
            wr_le16(&resp[122], 0);       // SecurityBufferLength
            if (!send_nbss_frame(client.get(), resp)) break;
            continue;
        }

        if (frame_len < 64 || req[0] != 0xFE || req[1] != 'S' || req[2] != 'M' || req[3] != 'B') {
            break;
        }

        uint16_t cmd = rd_le16(&req[12]);
        uint64_t msg_id = rd_le64(&req[24]);
        uint32_t tree_id = rd_le32(&req[36]);
        uint64_t session_id = rd_le64(&req[40]);

        std::vector<uint8_t> resp;

        if (cmd == SMB2_NEGOTIATE) {
            // Select best supported dialect among 0x0302, 0x0300, 0x0210, 0x0202
            uint16_t chosen = 0x0202;
            if (frame_len >= 100) {
                uint16_t dcount = rd_le16(&req[66]);
                for (uint16_t i = 0; i < dcount && static_cast<size_t>(100 + i * 2 + 2) <= frame_len; ++i) {
                    uint16_t d = rd_le16(&req[100 + i * 2]);
                    if ((d == 0x0202 || d == 0x0210 || d == 0x0300 || d == 0x0302) && d > chosen) {
                        chosen = d;
                    }
                }
            }
            negotiated_dialect = chosen;
            resp = make_smb2_header(SMB2_NEGOTIATE, NT_STATUS_SUCCESS, msg_id, 0, 0, 65);
            wr_le16(&resp[64], 65);
            wr_le16(&resp[66], 0x0001); // SMB2_NEGOTIATE_SIGNING_ENABLED
            wr_le16(&resp[68], negotiated_dialect);
            // Server GUID (deterministic non-zero StarNet ID)
            resp[72] = 0x53; resp[73] = 0x4E; resp[74] = 0x33; resp[75] = 0x00;
            wr_le32(&resp[92], 65536);
            wr_le32(&resp[96], 65536);
            wr_le32(&resp[100], 65536);
            wr_le16(&resp[120], 128);
            wr_le16(&resp[122], 0);
        } else if (cmd == SMB2_SESSION_SETUP) {
            resp = make_smb2_header(SMB2_SESSION_SETUP, NT_STATUS_SUCCESS, msg_id, 0, active_session_id, 9);
            wr_le16(&resp[64], 9);      // StructureSize
            wr_le16(&resp[66], 0x0001); // SMB2_SESSION_FLAG_IS_GUEST
            wr_le16(&resp[68], 72);     // SecurityBufferOffset
            wr_le16(&resp[70], 0);      // SecurityBufferLength
        } else if (cmd == SMB2_LOGOFF) {
            resp = make_smb2_header(SMB2_LOGOFF, NT_STATUS_SUCCESS, msg_id, 0, session_id, 4);
            wr_le16(&resp[64], 4);
            send_nbss_frame(client.get(), resp);
            break;
        } else if (cmd == SMB2_ECHO) {
            resp = make_smb2_header(SMB2_ECHO, NT_STATUS_SUCCESS, msg_id, 0, session_id, 4);
            wr_le16(&resp[64], 4);
        } else if (cmd == SMB2_CANCEL) {
            // Per MS-SMB2 3.3.5.16, SMB2_CANCEL does not generate its own response
            continue;
        } else if (cmd == SMB2_FLUSH && frame_len >= 88) {
            resp = make_smb2_header(SMB2_FLUSH, NT_STATUS_SUCCESS, msg_id, tree_id, session_id, 4);
            wr_le16(&resp[64], 4);
        } else if (cmd == SMB2_TREE_CONNECT && frame_len >= 72) {
            uint16_t path_off = rd_le16(&req[68]);
            uint16_t path_len = rd_le16(&req[70]);
            std::string unc;
            if (path_off + path_len <= frame_len) {
                unc = utf16le_to_ascii(&req[path_off], path_len);
            }
            // Extract share name from "\\host\ShareName"
            auto slash = unc.find_last_of("\\/");
            std::string share = to_lower(slash == std::string::npos ? unc : unc.substr(slash + 1));

            if (share == "ipc$") {
                uint32_t tid = next_tree_id++;
                trees[tid] = {{}, true};
                resp = make_smb2_header(SMB2_TREE_CONNECT, NT_STATUS_SUCCESS, msg_id, tid, session_id, 16);
                wr_le16(&resp[64], 16);
                resp[66] = 0x02; // SMB2_SHARE_TYPE_PIPE
                wr_le32(&resp[76], 0x001F01FFu);
            } else {
                ShareFolderConfig found{};
                bool ok = false;
                {
                    std::lock_guard<std::mutex> lk(mu_);
                    auto it = shares_.find(share);
                    if (it != shares_.end()) {
                        found = it->second;
                        ok = true;
                    }
                }
                if (ok) {
                    uint32_t tid = next_tree_id++;
                    trees[tid] = {found, false};
                    resp = make_smb2_header(SMB2_TREE_CONNECT, NT_STATUS_SUCCESS, msg_id, tid, session_id, 16);
                    wr_le16(&resp[64], 16);
                    resp[66] = 0x01; // SMB2_SHARE_TYPE_DISK
                    wr_le32(&resp[76], 0x001F01FFu);
                } else {
                    resp = make_smb2_error(SMB2_TREE_CONNECT, NT_STATUS_BAD_NETWORK_NAME, msg_id, 0, session_id);
                }
            }
        } else if (cmd == SMB2_TREE_DISCONNECT) {
            trees.erase(tree_id);
            resp = make_smb2_header(SMB2_TREE_DISCONNECT, NT_STATUS_SUCCESS, msg_id, tree_id, session_id, 4);
            wr_le16(&resp[64], 4);
        } else if (cmd == SMB2_CREATE && frame_len >= 120) {
            auto tit = trees.find(tree_id);
            if (tit == trees.end() || tit->second.is_ipc) {
                resp = make_smb2_error(SMB2_CREATE, NT_STATUS_BAD_NETWORK_NAME, msg_id, tree_id, session_id);
            } else {
                uint32_t disp = rd_le32(&req[100]); // CreateDisposition: 1=OPEN, 2=CREATE, 3=OPEN_IF, 5=OVERWRITE_IF
                uint32_t create_opts = rd_le32(&req[104]); // 0x01=FILE_DIRECTORY_FILE, 0x1000=FILE_DELETE_ON_CLOSE
                uint16_t name_off = rd_le16(&req[108]);
                uint16_t name_len = rd_le16(&req[110]);
                std::string rel;
                if (name_len > 0 && name_off + name_len <= frame_len) {
                    rel = utf16le_to_ascii(&req[name_off], name_len);
                }

                std::string full_path;
                if (!safe_join_share_path(tit->second.cfg.path, rel, full_path)) {
                    resp = make_smb2_error(SMB2_CREATE, NT_STATUS_ACCESS_DENIED, msg_id, tree_id, session_id);
                } else {
                    auto st = portable_stat(full_path);
                    bool want_create = (disp == 2 || disp == 3 || disp == 5);
                    bool want_dir = ((create_opts & 0x00000001u) != 0);
                    if (!st.exists && want_create) {
                        if (tit->second.cfg.read_only) {
                            resp = make_smb2_error(SMB2_CREATE, NT_STATUS_ACCESS_DENIED, msg_id, tree_id, session_id);
                        } else if (want_dir) {
                            portable_mkdir(full_path);
                            st = portable_stat(full_path);
                        } else {
                            std::ofstream nf(full_path, std::ios::binary | std::ios::trunc);
                            nf.close();
                            st = portable_stat(full_path);
                        }
                    } else if (st.exists && !st.is_dir && disp == 5 && !tit->second.cfg.read_only) {
                        portable_truncate(full_path, 0);
                        st = portable_stat(full_path);
                    }
                    if (resp.empty()) {
                        if (!st.exists) {
                            resp = make_smb2_error(SMB2_CREATE, NT_STATUS_OBJECT_NAME_NOT_FOUND, msg_id, tree_id, session_id);
                        } else {
                            uint64_t fid = next_file_id++;
                            bool del_on_close = ((create_opts & 0x00001000u) != 0) && !tit->second.cfg.read_only;
                            handles[fid] = {tit->second.cfg.path, full_path, st.is_dir, tit->second.cfg.read_only, false, del_on_close};
                            resp = make_smb2_header(SMB2_CREATE, NT_STATUS_SUCCESS, msg_id, tree_id, session_id, 89);
                            wr_le16(&resp[64], 89);
                            wr_le32(&resp[68], 1); // FILE_OPENED
                            wr_le64(&resp[104], st.size); // AllocationSize
                            wr_le64(&resp[112], st.size); // EndOfFile
                            wr_le32(&resp[120], st.is_dir ? 0x10u : 0x80u); // Attributes
                            wr_le64(&resp[128], fid); // FileId.Persistent
                            wr_le64(&resp[136], fid); // FileId.Volatile
                        }
                    }
                }
            }
        } else if (cmd == SMB2_CLOSE && frame_len >= 88) {
            uint64_t fid = rd_le64(&req[72]);
            auto hit = handles.find(fid);
            if (hit != handles.end()) {
                if (hit->second.delete_on_close && !hit->second.read_only &&
                    hit->second.full_path != hit->second.share_root) {
                    portable_delete(hit->second.full_path, hit->second.is_dir);
                }
                handles.erase(hit);
            }
            resp = make_smb2_header(SMB2_CLOSE, NT_STATUS_SUCCESS, msg_id, tree_id, session_id, 60);
            wr_le16(&resp[64], 60);
        } else if (cmd == SMB2_READ && frame_len >= 112) {
            uint32_t read_len = std::min<uint32_t>(rd_le32(&req[68]), 65536u);
            uint64_t offset = rd_le64(&req[72]);
            uint64_t fid = rd_le64(&req[80]);
            auto hit = handles.find(fid);
            if (hit == handles.end() || hit->second.is_dir) {
                resp = make_smb2_error(SMB2_READ, NT_STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id);
            } else {
                std::ifstream f(hit->second.full_path, std::ios::binary);
                f.seekg(static_cast<std::streamoff>(offset));
                std::vector<uint8_t> buf(read_len);
                f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(read_len));
                size_t got = static_cast<size_t>(f.gcount());
                if (got == 0) {
                    resp = make_smb2_error(SMB2_READ, NT_STATUS_END_OF_FILE, msg_id, tree_id, session_id);
                } else {
                    resp = make_smb2_header(SMB2_READ, NT_STATUS_SUCCESS, msg_id, tree_id, session_id, 16 + got);
                    wr_le16(&resp[64], 17);       // StructureSize
                    resp[66] = 80;                // DataOffset (64 + 16)
                    wr_le32(&resp[68], static_cast<uint32_t>(got));
                    std::memcpy(&resp[80], buf.data(), got);
                }
            }
        } else if (cmd == SMB2_WRITE && frame_len >= 112) {
            uint16_t data_off = rd_le16(&req[66]);
            uint32_t write_len = rd_le32(&req[68]);
            uint64_t offset = rd_le64(&req[72]);
            uint64_t fid = rd_le64(&req[80]);
            auto hit = handles.find(fid);
            if (hit == handles.end() || hit->second.is_dir) {
                resp = make_smb2_error(SMB2_WRITE, NT_STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id);
            } else if (hit->second.read_only) {
                resp = make_smb2_error(SMB2_WRITE, NT_STATUS_ACCESS_DENIED, msg_id, tree_id, session_id);
            } else if (data_off + write_len > frame_len) {
                resp = make_smb2_error(SMB2_WRITE, NT_STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id);
            } else {
                std::fstream f(hit->second.full_path, std::ios::binary | std::ios::in | std::ios::out);
                if (!f.is_open()) {
                    f.open(hit->second.full_path, std::ios::binary | std::ios::out | std::ios::trunc);
                }
                f.seekp(static_cast<std::streamoff>(offset));
                f.write(reinterpret_cast<const char*>(&req[data_off]), static_cast<std::streamsize>(write_len));
                f.flush();
                resp = make_smb2_header(SMB2_WRITE, NT_STATUS_SUCCESS, msg_id, tree_id, session_id, 17);
                wr_le16(&resp[64], 17);
                wr_le32(&resp[68], write_len); // Count
            }
        } else if (cmd == SMB2_QUERY_DIRECTORY && frame_len >= 96) {
            uint64_t fid = rd_le64(&req[72]);
            auto hit = handles.find(fid);
            if (hit == handles.end() || !hit->second.is_dir) {
                resp = make_smb2_error(SMB2_QUERY_DIRECTORY, NT_STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id);
            } else if (hit->second.dir_enumerated) {
                resp = make_smb2_error(SMB2_QUERY_DIRECTORY, NT_STATUS_NO_MORE_FILES, msg_id, tree_id, session_id);
            } else {
                hit->second.dir_enumerated = true;
                auto entries = portable_list_dir(hit->second.full_path);
                // Pack FileDirectoryInformation records (fixed 64 bytes + UTF-16LE name, 8-byte aligned)
                std::vector<uint8_t> dir_buf;
                for (size_t i = 0; i < entries.size(); ++i) {
                    auto u16 = ascii_to_utf16le(entries[i].name);
                    size_t rec_len = 64 + u16.size();
                    size_t padded = (i + 1 < entries.size()) ? ((rec_len + 7) & ~size_t(7)) : rec_len;
                    size_t base = dir_buf.size();
                    dir_buf.resize(base + padded, 0);
                    wr_le32(&dir_buf[base + 0], (i + 1 < entries.size()) ? static_cast<uint32_t>(padded) : 0);
                    wr_le64(&dir_buf[base + 40], entries[i].size);
                    wr_le64(&dir_buf[base + 48], entries[i].size);
                    wr_le32(&dir_buf[base + 56], entries[i].is_dir ? 0x10u : 0x80u);
                    wr_le32(&dir_buf[base + 60], static_cast<uint32_t>(u16.size()));
                    std::memcpy(&dir_buf[base + 64], u16.data(), u16.size());
                }
                if (dir_buf.empty()) {
                    resp = make_smb2_error(SMB2_QUERY_DIRECTORY, NT_STATUS_NO_MORE_FILES, msg_id, tree_id, session_id);
                } else {
                    resp = make_smb2_header(SMB2_QUERY_DIRECTORY, NT_STATUS_SUCCESS, msg_id, tree_id, session_id,
                                            8 + dir_buf.size());
                    wr_le16(&resp[64], 9);
                    wr_le16(&resp[66], 72); // OutputBufferOffset
                    wr_le32(&resp[68], static_cast<uint32_t>(dir_buf.size()));
                    std::memcpy(&resp[72], dir_buf.data(), dir_buf.size());
                }
            }
        } else if (cmd == SMB2_QUERY_INFO && frame_len >= 104) {
            uint64_t fid = rd_le64(&req[88]);
            auto hit = handles.find(fid);
            if (hit == handles.end()) {
                resp = make_smb2_error(SMB2_QUERY_INFO, NT_STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id);
            } else {
                auto st = portable_stat(hit->second.full_path);
                // Return 24-byte FileStandardInformation
                resp = make_smb2_header(SMB2_QUERY_INFO, NT_STATUS_SUCCESS, msg_id, tree_id, session_id, 8 + 24);
                wr_le16(&resp[64], 9);
                wr_le16(&resp[66], 72);
                wr_le32(&resp[68], 24);
                wr_le64(&resp[72], st.size);
                wr_le64(&resp[80], st.size);
                wr_le32(&resp[88], 1); // NumberOfLinks
                resp[93] = st.is_dir ? 1 : 0;
            }
        } else if (cmd == SMB2_SET_INFO && frame_len >= 96) {
            uint8_t info_type = req[66];
            uint8_t file_info_class = req[67];
            uint32_t buf_len = rd_le32(&req[68]);
            uint16_t buf_off = rd_le16(&req[72]);
            uint64_t fid = rd_le64(&req[80]);
            auto hit = handles.find(fid);
            if (hit == handles.end() || info_type != 1 /* SMB2_0_INFO_FILE */ ||
                buf_off + buf_len > frame_len) {
                resp = make_smb2_error(SMB2_SET_INFO, NT_STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id);
            } else if (hit->second.read_only) {
                resp = make_smb2_error(SMB2_SET_INFO, NT_STATUS_ACCESS_DENIED, msg_id, tree_id, session_id);
            } else if (file_info_class == 13 /* FileDispositionInformation */ && buf_len >= 1) {
                hit->second.delete_on_close = (req[buf_off] != 0);
                resp = make_smb2_header(SMB2_SET_INFO, NT_STATUS_SUCCESS, msg_id, tree_id, session_id, 2);
                wr_le16(&resp[64], 2);
            } else if (file_info_class == 20 /* FileEndOfFileInformation */ && buf_len >= 8 && !hit->second.is_dir) {
                uint64_t eof = rd_le64(&req[buf_off]);
                if (portable_truncate(hit->second.full_path, eof)) {
                    resp = make_smb2_header(SMB2_SET_INFO, NT_STATUS_SUCCESS, msg_id, tree_id, session_id, 2);
                    wr_le16(&resp[64], 2);
                } else {
                    resp = make_smb2_error(SMB2_SET_INFO, NT_STATUS_ACCESS_DENIED, msg_id, tree_id, session_id);
                }
            } else if (file_info_class == 10 /* FileRenameInformation */ && buf_len >= 20) {
                bool replace = (req[buf_off] != 0);
                uint32_t name_len = rd_le32(&req[buf_off + 16]);
                if (20u + name_len <= buf_len) {
                    std::string new_rel = utf16le_to_ascii(&req[buf_off + 20], name_len);
                    std::string new_full;
                    if (safe_join_share_path(hit->second.share_root, new_rel, new_full) &&
                        portable_rename(hit->second.full_path, new_full, replace)) {
                        hit->second.full_path = new_full;
                        resp = make_smb2_header(SMB2_SET_INFO, NT_STATUS_SUCCESS, msg_id, tree_id, session_id, 2);
                        wr_le16(&resp[64], 2);
                    } else {
                        resp = make_smb2_error(SMB2_SET_INFO, NT_STATUS_ACCESS_DENIED, msg_id, tree_id, session_id);
                    }
                } else {
                    resp = make_smb2_error(SMB2_SET_INFO, NT_STATUS_INVALID_PARAMETER, msg_id, tree_id, session_id);
                }
            } else if (file_info_class == 4 /* FileBasicInformation */) {
                resp = make_smb2_header(SMB2_SET_INFO, NT_STATUS_SUCCESS, msg_id, tree_id, session_id, 2);
                wr_le16(&resp[64], 2);
            } else {
                resp = make_smb2_error(SMB2_SET_INFO, NT_STATUS_NOT_SUPPORTED, msg_id, tree_id, session_id);
            }
        } else {
            resp = make_smb2_error(cmd, NT_STATUS_NOT_SUPPORTED, msg_id, tree_id, session_id);
        }

        if (!send_nbss_frame(client.get(), resp)) break;
    }
}

} // namespace starnet
