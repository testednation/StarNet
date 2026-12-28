#include "starnet/dll_swap_manager.hpp"
#include "starnet/log.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace starnet {

namespace {

// ============================================================================
// Pure C++ FIPS 180-4 SHA-256 (zero OpenSSL / BCrypt dependency, XP–Win11 safe)
// ============================================================================
class Sha256 {
public:
    Sha256() { reset(); }

    void reset() {
        state_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                  0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
        bit_len_ = 0;
        buf_len_ = 0;
    }

    void update(const uint8_t* data, size_t len) {
        for (size_t i = 0; i < len; ++i) {
            buf_[buf_len_++] = data[i];
            if (buf_len_ == 64) {
                transform(buf_);
                bit_len_ += 512;
                buf_len_ = 0;
            }
        }
    }

    std::string finalize_hex() {
        bit_len_ += static_cast<uint64_t>(buf_len_) * 8;
        buf_[buf_len_++] = 0x80;
        if (buf_len_ > 56) {
            while (buf_len_ < 64) buf_[buf_len_++] = 0;
            transform(buf_);
            buf_len_ = 0;
        }
        while (buf_len_ < 56) buf_[buf_len_++] = 0;
        for (int i = 7; i >= 0; --i) {
            buf_[buf_len_++] = static_cast<uint8_t>((bit_len_ >> (i * 8)) & 0xFF);
        }
        transform(buf_);

        static const char* hex = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (uint32_t w : state_) {
            for (int shift = 28; shift >= 0; shift -= 4) {
                out.push_back(hex[(w >> shift) & 0xF]);
            }
        }
        return out;
    }

private:
    static inline uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

    void transform(const uint8_t block[64]) {
        static const uint32_t K[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };

        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(block[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = state_[0], b = state_[1], c = state_[2], d = state_[3];
        uint32_t e = state_[4], f = state_[5], g = state_[6], h = state_[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state_[0] += a; state_[1] += b; state_[2] += c; state_[3] += d;
        state_[4] += e; state_[5] += f; state_[6] += g; state_[7] += h;
    }

    std::array<uint32_t, 8> state_{};
    uint64_t bit_len_ = 0;
    uint8_t buf_[64]{};
    size_t buf_len_ = 0;
};

#ifdef _WIN32
constexpr char kSep = '\\';

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring w(static_cast<size_t>(n - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

bool enable_win32_privilege(const wchar_t* priv_name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, priv_name, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = (AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) != FALSE) &&
             (GetLastError() == ERROR_SUCCESS);
    }
    CloseHandle(token);
    return ok;
}
#else
constexpr char kSep = '/';
#endif

std::string path_dir(const std::string& p) {
    auto pos = p.find_last_of("\\/");
    return (pos == std::string::npos) ? "." : p.substr(0, pos);
}

std::string path_base(const std::string& p) {
    auto pos = p.find_last_of("\\/");
    return (pos == std::string::npos) ? p : p.substr(pos + 1);
}

std::string make_default_renamed_name(const std::string& filename) {
    auto dot = filename.rfind('.');
    if (dot == std::string::npos) return filename + ".starnet_orig";
    return filename.substr(0, dot) + ".starnet_orig" + filename.substr(dot);
}

std::string normalize_cmp(std::string s) {
#ifdef _WIN32
    for (char& c : s) {
        if (c == '/') c = '\\';
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
#endif
    return s;
}

} // namespace

DllSwapManager::DllSwapManager(std::string state_dir)
    : state_dir_(state_dir.empty() ? default_state_dir() : std::move(state_dir)) {}

std::string DllSwapManager::default_state_dir() {
#ifdef _WIN32
    const char* pd = std::getenv("ProgramData");
    if (pd && pd[0] != '\0') return std::string(pd) + R"(\StarNet\swaps)";
    const char* aup = std::getenv("ALLUSERSPROFILE");
    if (aup && aup[0] != '\0') return std::string(aup) + R"(\StarNet\swaps)";
    return R"(C:\StarNet\swaps)";
#else
    return "/tmp/starnet-swaps";
#endif
}

std::string DllSwapManager::manifest_path() const {
    return state_dir_ + kSep + "swap_manifest.ini";
}

std::string DllSwapManager::backups_dir() const {
    return state_dir_ + kSep + "backups";
}

std::string DllSwapManager::sha256_bytes(const void* data, size_t len) {
    Sha256 h;
    if (data && len > 0) h.update(static_cast<const uint8_t*>(data), len);
    return h.finalize_hex();
}

std::optional<std::string> DllSwapManager::sha256_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) return std::nullopt;
    Sha256 h;
    char buf[16384];
    while (f.good()) {
        f.read(buf, sizeof(buf));
        std::streamsize n = f.gcount();
        if (n > 0) h.update(reinterpret_cast<const uint8_t*>(buf), static_cast<size_t>(n));
    }
    return h.finalize_hex();
}

bool DllSwapManager::ensure_dir(const std::string& dir) {
    if (dir.empty()) return false;
#ifdef _WIN32
    std::string cur;
    for (size_t i = 0; i < dir.size(); ++i) {
        char c = (dir[i] == '/') ? '\\' : dir[i];
        cur.push_back(c);
        if (c == '\\' && cur.size() > 3) {
            CreateDirectoryW(utf8_to_wide(cur).c_str(), nullptr);
        }
    }
    CreateDirectoryW(utf8_to_wide(cur).c_str(), nullptr);
    DWORD attr = GetFileAttributesW(utf8_to_wide(cur).c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
#else
    std::string cur;
    for (size_t i = 0; i < dir.size(); ++i) {
        cur.push_back(dir[i]);
        if (dir[i] == '/' && cur.size() > 1) mkdir(cur.c_str(), 0755);
    }
    mkdir(cur.c_str(), 0755);
    struct stat st{};
    return stat(cur.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
#endif
}

bool DllSwapManager::file_exists(const std::string& path) {
#ifdef _WIN32
    DWORD a = GetFileAttributesW(utf8_to_wide(path).c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY) == 0;
#else
    struct stat st{};
    return stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode);
#endif
}

bool DllSwapManager::copy_file_binary(const std::string& src, const std::string& dst) {
#ifdef _WIN32
    return CopyFileW(utf8_to_wide(src).c_str(), utf8_to_wide(dst).c_str(), FALSE) != FALSE;
#else
    std::ifstream in(src, std::ios::binary);
    std::ofstream out(dst, std::ios::binary | std::ios::trunc);
    if (!in.is_open() || !out.is_open()) return false;
    out << in.rdbuf();
    return out.good();
#endif
}

bool DllSwapManager::move_or_rename_file(const std::string& src, const std::string& dst) {
#ifdef _WIN32
    return MoveFileExW(utf8_to_wide(src).c_str(), utf8_to_wide(dst).c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED) != FALSE;
#else
    if (std::rename(src.c_str(), dst.c_str()) == 0) return true;
    if (copy_file_binary(src, dst)) {
        std::remove(src.c_str());
        return true;
    }
    return false;
#endif
}

bool DllSwapManager::remove_or_defer_file(const std::string& path) {
#ifdef _WIN32
    std::wstring w = utf8_to_wide(path);
    if (DeleteFileW(w.c_str())) return true;
    // File is mapped by a running process: rename aside and schedule deletion on next reboot
    std::wstring tmp = w + L".starnet_del_" + std::to_wstring(GetCurrentProcessId()) + L".tmp";
    if (MoveFileExW(w.c_str(), tmp.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        MoveFileExW(tmp.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        return true;
    }
    return false;
#else
    return std::remove(path.c_str()) == 0;
#endif
}

bool DllSwapManager::grant_file_write_access(const std::string& path) {
#ifdef _WIN32
    // Pure Win32 Security API (no takeown.exe / icacls.exe shell-outs!)
    enable_win32_privilege(SE_TAKE_OWNERSHIP_NAME);
    enable_win32_privilege(SE_RESTORE_NAME);
    enable_win32_privilege(SE_BACKUP_NAME);

    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID admin_sid = nullptr;
    if (!AllocateAndInitializeSid(&nt_auth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admin_sid)) {
        return false;
    }

    std::wstring wpath = utf8_to_wide(path);
    SetNamedSecurityInfoW(wpath.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                          admin_sid, nullptr, nullptr, nullptr);

    PACL old_dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(wpath.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &old_dacl, nullptr, &sd) == ERROR_SUCCESS) {
        EXPLICIT_ACCESSW ea{};
        ea.grfAccessPermissions = GENERIC_ALL;
        ea.grfAccessMode = GRANT_ACCESS;
        ea.grfInheritance = NO_INHERITANCE;
        ea.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        ea.Trustee.TrusteeType = TRUSTEE_IS_GROUP;
        ea.Trustee.ptstrName = reinterpret_cast<LPWSTR>(admin_sid);

        PACL new_dacl = nullptr;
        if (SetEntriesInAclW(1, &ea, old_dacl, &new_dacl) == ERROR_SUCCESS && new_dacl) {
            SetNamedSecurityInfoW(wpath.data(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, new_dacl, nullptr);
            LocalFree(new_dacl);
        }
        if (sd) LocalFree(sd);
    }
    FreeSid(admin_sid);
    return true;
#else
    (void)path;
    return true;
#endif
}

std::string DllSwapManager::resolve_target_path(const std::string& dll_name_or_path,
                                                const std::string& override_dir) {
    if (!override_dir.empty()) {
        std::string d = override_dir;
        while (!d.empty() && (d.back() == '\\' || d.back() == '/')) d.pop_back();
        return d + kSep + path_base(dll_name_or_path);
    }
    if (dll_name_or_path.find('\\') != std::string::npos || dll_name_or_path.find('/') != std::string::npos) {
        return dll_name_or_path;
    }
#ifdef _WIN32
    wchar_t sys_dir[MAX_PATH]{};
    UINT len = GetSystemDirectoryW(sys_dir, MAX_PATH);
    if (len > 0 && len < MAX_PATH) {
        int n = WideCharToMultiByte(CP_UTF8, 0, sys_dir, -1, nullptr, 0, nullptr, nullptr);
        if (n > 1) {
            std::string s(static_cast<size_t>(n - 1), '\0');
            WideCharToMultiByte(CP_UTF8, 0, sys_dir, -1, s.data(), n, nullptr, nullptr);
            return s + "\\" + dll_name_or_path;
        }
    }
    return R"(C:\Windows\System32\)" + dll_name_or_path;
#else
    return "/tmp/" + dll_name_or_path;
#endif
}

bool DllSwapManager::load_manifest(std::vector<SwapRecord>& out) const {
    out.clear();
    std::ifstream f(manifest_path());
    if (!f.is_open()) return true;
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> parts;
        std::stringstream ss(line);
        std::string item;
        while (std::getline(ss, item, '|')) parts.push_back(item);
        if (parts.size() >= 6) {
            out.push_back({parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]});
        }
    }
    return true;
}

bool DllSwapManager::save_manifest(const std::vector<SwapRecord>& records) const {
    if (!ensure_dir(state_dir_)) return false;
    std::ofstream f(manifest_path(), std::ios::trunc);
    if (!f.is_open()) return false;
    f << "# StarNet DLL Swap Manifest (target|renamed_orig|backup_copy|proxy_src|orig_sha256|proxy_sha256)\n";
    for (const auto& r : records) {
        f << r.target_path << "|" << r.renamed_orig_path << "|" << r.backup_copy_path << "|"
          << r.proxy_source_path << "|" << r.original_sha256 << "|" << r.proxy_sha256 << "\n";
    }
    return f.good();
}

std::vector<SwapRecord> DllSwapManager::list_swaps() const {
    std::vector<SwapRecord> records;
    load_manifest(records);
    return records;
}

SwapResult DllSwapManager::apply_swap(const std::string& target_path,
                                      const std::string& proxy_dll_path,
                                      const std::string& renamed_orig_filename) {
    SwapResult res;
    if (target_path.empty() || proxy_dll_path.empty()) {
        res.message = "Target path and proxy DLL path are required";
        return res;
    }
    if (!file_exists(target_path)) {
        res.message = "Target file does not exist: " + target_path;
        return res;
    }
    if (!file_exists(proxy_dll_path)) {
        res.message = "Proxy DLL does not exist: " + proxy_dll_path;
        return res;
    }

    auto records = list_swaps();
    std::string norm_target = normalize_cmp(target_path);
    for (const auto& existing : records) {
        if (normalize_cmp(existing.target_path) == norm_target) {
            res.ok = true;
            res.record = existing;
            res.message = "Already replaced (restore first to re-apply): " + target_path;
            return res;
        }
    }

    auto orig_hash = sha256_file(target_path);
    auto proxy_hash = sha256_file(proxy_dll_path);
    if (!orig_hash.has_value() || !proxy_hash.has_value()) {
        res.message = "Failed to compute SHA-256 checksums";
        return res;
    }
    if (*orig_hash == *proxy_hash) {
        res.message = "Target already matches proxy DLL SHA-256 (refusing to overwrite original backup): " + target_path;
        return res;
    }

    if (!ensure_dir(state_dir_) || !ensure_dir(backups_dir())) {
        res.message = "Cannot create StarNet backup directory: " + backups_dir();
        return res;
    }

    std::string base = path_base(target_path);
    std::string dir = path_dir(target_path);
    std::string renamed_name = renamed_orig_filename.empty()
                                   ? make_default_renamed_name(base)
                                   : renamed_orig_filename;
    std::string renamed_orig_path = dir + kSep + renamed_name;
    std::string backup_copy_path = backups_dir() + kSep + base + "." + orig_hash->substr(0, 12) + ".bak";

    // 1. Save secondary verified backup copy before touching the target
    if (!copy_file_binary(target_path, backup_copy_path)) {
        res.message = "Failed to write secondary backup copy to " + backup_copy_path;
        return res;
    }
    auto bak_hash = sha256_file(backup_copy_path);
    if (!bak_hash.has_value() || *bak_hash != *orig_hash) {
        res.message = "Backup verification checksum mismatch — aborting safely";
        return res;
    }

    // 2. Acquire write access on Windows (handles TrustedInstaller / protected system files cleanly)
    grant_file_write_access(target_path);

    // 3. Rename original target -> renamed_orig_path (Windows allows renaming mapped DLLs atomically!)
    if (!move_or_rename_file(target_path, renamed_orig_path)) {
        res.message = "Failed to rename original " + target_path + " -> " + renamed_orig_path +
                      " (ensure Administrator privileges)";
        return res;
    }

    // 4. Copy StarNet proxy DLL into the original target slot
    if (!copy_file_binary(proxy_dll_path, target_path)) {
        // Immediate rollback so target is NEVER left missing!
        move_or_rename_file(renamed_orig_path, target_path);
        res.message = "Failed to install proxy DLL into " + target_path + " (rolled back original)";
        return res;
    }

    SwapRecord rec;
    rec.target_path = target_path;
    rec.renamed_orig_path = renamed_orig_path;
    rec.backup_copy_path = backup_copy_path;
    rec.proxy_source_path = proxy_dll_path;
    rec.original_sha256 = *orig_hash;
    rec.proxy_sha256 = *proxy_hash;

    records.push_back(rec);
    save_manifest(records);

    log_info("DllSwap", "Replaced " + target_path + " (original renamed to " + renamed_orig_path + ")");
    res.ok = true;
    res.record = rec;
    res.message = "Renamed " + base + " -> " + renamed_name + " and installed StarNet drop-in proxy";
    return res;
}

SwapResult DllSwapManager::restore_one(const std::string& target_path) {
    SwapResult res;
    auto records = list_swaps();
    std::string norm_target = normalize_cmp(target_path);
    std::string base_target = normalize_cmp(path_base(target_path));

    auto it = std::find_if(records.begin(), records.end(), [&](const SwapRecord& r) {
        return normalize_cmp(r.target_path) == norm_target ||
               normalize_cmp(path_base(r.target_path)) == base_target;
    });
    if (it == records.end()) {
        res.message = "No tracked replacement found for: " + target_path;
        return res;
    }

    SwapRecord rec = *it;
    res.record = rec;

    // Pick best intact source of original binary (prefer in-place renamed original, fallback to backup copy)
    std::string restore_src;
    bool using_renamed = false;
    if (file_exists(rec.renamed_orig_path)) {
        auto h = sha256_file(rec.renamed_orig_path);
        if (h.has_value() && *h == rec.original_sha256) {
            restore_src = rec.renamed_orig_path;
            using_renamed = true;
        }
    }
    if (restore_src.empty() && file_exists(rec.backup_copy_path)) {
        auto h = sha256_file(rec.backup_copy_path);
        if (h.has_value() && *h == rec.original_sha256) {
            restore_src = rec.backup_copy_path;
        }
    }
    if (restore_src.empty()) {
        res.message = "Original backup missing or checksum mismatch for " + rec.target_path;
        return res;
    }

    grant_file_write_access(rec.target_path);

    // Move active proxy DLL out of the way (works even if currently loaded in memory on Windows!)
    if (file_exists(rec.target_path)) {
        if (!remove_or_defer_file(rec.target_path)) {
            res.message = "Unable to vacate active proxy DLL at " + rec.target_path;
            return res;
        }
    }

    // Restore original file into exact original path
    bool moved_back = using_renamed
                          ? move_or_rename_file(restore_src, rec.target_path)
                          : copy_file_binary(restore_src, rec.target_path);
    if (!moved_back) {
        res.message = "Failed to restore original binary to " + rec.target_path;
        return res;
    }

    // Verify restored file matches original SHA-256 bit-for-bit!
    auto restored_hash = sha256_file(rec.target_path);
    if (!restored_hash.has_value() || *restored_hash != rec.original_sha256) {
        res.message = "Post-restore SHA-256 verification failed for " + rec.target_path;
        return res;
    }

    // Clean up any leftover renamed/backup copies
    if (file_exists(rec.renamed_orig_path)) remove_or_defer_file(rec.renamed_orig_path);
    if (file_exists(rec.backup_copy_path)) remove_or_defer_file(rec.backup_copy_path);

    records.erase(it);
    save_manifest(records);

    log_info("DllSwap", "Restored original " + rec.target_path + " (SHA-256 verified)");
    res.ok = true;
    res.message = "Restored original " + rec.target_path + " (SHA-256 verified)";
    return res;
}

std::vector<SwapResult> DllSwapManager::restore_all() {
    auto records = list_swaps();
    std::vector<SwapResult> results;
    results.reserve(records.size());
    for (const auto& rec : records) {
        results.push_back(restore_one(rec.target_path));
    }
    return results;
}

std::vector<SwapResult> DllSwapManager::verify_and_repair(bool repair) {
    auto records = list_swaps();
    std::vector<SwapResult> results;
    bool manifest_dirty = false;

    for (auto& rec : records) {
        SwapResult r;
        r.record = rec;
        auto cur_hash = sha256_file(rec.target_path);
        if (cur_hash.has_value() && *cur_hash == rec.proxy_sha256) {
            r.ok = true;
            r.message = "OK (ACTIVE_PROXY): " + rec.target_path;
            results.push_back(std::move(r));
            continue;
        }
        if (!repair) {
            r.ok = false;
            r.message = cur_hash.has_value()
                ? ("DRIFT (Windows Update / modified): " + rec.target_path)
                : ("MISSING: " + rec.target_path);
            results.push_back(std::move(r));
            continue;
        }
        // Repair: back up the newly updated Windows DLL as the new renamed original, then re-install proxy
        if (!file_exists(rec.proxy_source_path)) {
            r.ok = false;
            r.message = "Cannot repair (proxy source missing): " + rec.proxy_source_path;
            results.push_back(std::move(r));
            continue;
        }
        if (cur_hash.has_value() && *cur_hash != rec.original_sha256) {
            std::string new_bak = backups_dir() + kSep + path_base(rec.target_path) + "." + cur_hash->substr(0, 12) + ".bak";
            if (copy_file_binary(rec.target_path, new_bak)) {
                rec.backup_copy_path = new_bak;
                rec.original_sha256 = *cur_hash;
                grant_file_write_access(rec.target_path);
                move_or_rename_file(rec.target_path, rec.renamed_orig_path);
            }
        } else if (file_exists(rec.target_path)) {
            grant_file_write_access(rec.target_path);
            remove_or_defer_file(rec.target_path);
        }
        if (copy_file_binary(rec.proxy_source_path, rec.target_path)) {
            auto ph = sha256_file(rec.target_path);
            if (ph.has_value()) rec.proxy_sha256 = *ph;
            r.ok = true;
            r.record = rec;
            r.message = "REPAIRED (re-applied proxy after update): " + rec.target_path;
            manifest_dirty = true;
        } else {
            r.ok = false;
            r.message = "FAILED to repair: " + rec.target_path;
        }
        results.push_back(std::move(r));
    }

    if (manifest_dirty) {
        save_manifest(records);
    }
    return results;
}

std::string DllSwapManager::boot_guard_path() const {
    return state_dir_ + kSep + "boot_guard.ini";
}

SwapResult DllSwapManager::apply_app_bind(const std::string& app_dir_or_exe,
                                          const std::string& ws2_proxy_dll_path,
                                          const std::string& bind_ip,
                                          bool lan_only,
                                          const std::string& socks5_proxy,
                                          uint32_t max_kbps,
                                          bool block_all) {
    SwapResult res;
    if (app_dir_or_exe.empty() || ws2_proxy_dll_path.empty()) {
        res.message = "App folder/exe path and ws2_32 proxy DLL path are required";
        return res;
    }
    if (!file_exists(ws2_proxy_dll_path)) {
        res.message = "Proxy DLL not found: " + ws2_proxy_dll_path;
        return res;
    }

    std::string dir = app_dir_or_exe;
    if (file_exists(dir)) dir = path_dir(dir);
    while (!dir.empty() && (dir.back() == '\\' || dir.back() == '/')) dir.pop_back();
    if (!ensure_dir(dir)) {
        res.message = "Target application directory does not exist: " + dir;
        return res;
    }

    std::string local_ws2 = dir + kSep + "ws2_32.dll";
    std::string policy_path = dir + kSep + "starnet_app_policy.ini";

    if (file_exists(local_ws2)) {
        auto swap_r = apply_swap(local_ws2, ws2_proxy_dll_path);
        if (!swap_r.ok) return swap_r;
        res = swap_r;
    } else {
        if (!copy_file_binary(ws2_proxy_dll_path, local_ws2)) {
            res.message = "Failed to copy app-local ws2_32.dll to " + local_ws2;
            return res;
        }
        auto ph = sha256_file(local_ws2).value_or("");
        res.record.target_path = local_ws2;
        res.record.proxy_source_path = ws2_proxy_dll_path;
        res.record.proxy_sha256 = ph;
    }

    std::ofstream pf(policy_path, std::ios::trunc);
    if (!pf.is_open()) {
        res.ok = false;
        res.message = "Failed to write policy file: " + policy_path;
        return res;
    }
    pf << "# StarNet Per-App Network Policy\n";
    if (!bind_ip.empty()) pf << "bind_ip=" << bind_ip << "\n";
    pf << "lan_only=" << (lan_only ? "1" : "0") << "\n";
    if (!socks5_proxy.empty()) pf << "socks5_proxy=" << socks5_proxy << "\n";
    if (max_kbps > 0) pf << "max_kbps=" << max_kbps << "\n";
    if (block_all) pf << "block_all=1\n";
    pf.close();

    res.ok = true;
    res.message = "Installed per-app network policy in " + dir;
    return res;
}

SwapResult DllSwapManager::remove_app_bind(const std::string& app_dir_or_exe) {
    SwapResult res;
    std::string dir = app_dir_or_exe;
    if (file_exists(dir)) dir = path_dir(dir);
    while (!dir.empty() && (dir.back() == '\\' || dir.back() == '/')) dir.pop_back();

    std::string local_ws2 = dir + kSep + "ws2_32.dll";
    std::string policy_path = dir + kSep + "starnet_app_policy.ini";

    auto swaps = list_swaps();
    bool tracked = false;
    for (const auto& s : swaps) {
        if (normalize_cmp(s.target_path) == normalize_cmp(local_ws2)) {
            tracked = true;
            break;
        }
    }
    if (tracked) {
        res = restore_one(local_ws2);
    } else if (file_exists(local_ws2)) {
        remove_or_defer_file(local_ws2);
        res.ok = true;
    } else {
        res.ok = true;
    }
    if (file_exists(policy_path)) remove_or_defer_file(policy_path);
    if (res.ok) res.message = "Removed per-app network policy from " + dir;
    return res;
}

void DllSwapManager::arm_boot_guard() {
    if (!ensure_dir(state_dir_)) return;
    std::ofstream f(boot_guard_path(), std::ios::trunc);
    if (f.is_open()) f << "armed=1\nfailures=0\n";
}

void DllSwapManager::mark_boot_healthy() {
    if (!ensure_dir(state_dir_)) return;
    std::ofstream f(boot_guard_path(), std::ios::trunc);
    if (f.is_open()) f << "armed=0\nfailures=0\n";
}

int DllSwapManager::boot_guard_failure_count() const {
    std::ifstream f(boot_guard_path());
    if (!f.is_open()) return 0;
    std::string line;
    int fails = 0;
    while (std::getline(f, line)) {
        if (line.rfind("failures=", 0) == 0) fails = std::atoi(line.c_str() + 9);
    }
    return fails;
}

bool DllSwapManager::record_boot_failure_and_maybe_rollback(int max_failures) {
    if (list_swaps().empty()) return false;
    int fails = boot_guard_failure_count() + 1;
    if (ensure_dir(state_dir_)) {
        std::ofstream f(boot_guard_path(), std::ios::trunc);
        if (f.is_open()) f << "armed=1\nfailures=" << fails << "\n";
    }
    if (fails >= max_failures) {
        log_warn("DllSwap", "Boot-safe watchdog triggered after " + std::to_string(fails) +
                            " consecutive failures — rolling back all DLL swaps!");
        restore_all();
        mark_boot_healthy();
        return true;
    }
    return false;
}

} // namespace starnet
