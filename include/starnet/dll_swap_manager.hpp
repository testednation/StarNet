#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace starnet {

struct SwapRecord {
    std::string target_path;        // Original location, e.g. C:\Windows\System32\wlanapi.dll
    std::string renamed_orig_path;  // In-place renamed original, e.g. C:\Windows\System32\wlanapi.starnet_orig.dll
    std::string backup_copy_path;   // Secondary safe backup copy inside backup_dir
    std::string proxy_source_path;  // StarNet proxy DLL that was installed
    std::string original_sha256;    // SHA-256 of the original DLL before replacement
    std::string proxy_sha256;       // SHA-256 of the installed StarNet proxy DLL
};

struct SwapResult {
    bool ok = false;
    std::string message;
    SwapRecord record;
};

// Zero-dependency transactional DLL rename/replace & atomic uninstall-rollback manager.
// - Supports renaming & replacing wlanapi.dll, dnsapi.dll, ws2_32.dll, iphlpapi.dll,
//   or any custom networking DLL in app-local folders or System32/SysWOW64.
// - Records SHA-256 checksums + secondary backup copies in a persistent manifest.
// - Reverses every rename/replacement atomically on uninstall (using in-use DLL
//   rename-aside + MoveFileExW MOVEFILE_DELAY_UNTIL_REBOOT on Windows when locked).
class DllSwapManager {
public:
    explicit DllSwapManager(std::string state_dir = "");

    static std::string default_state_dir();
    static std::string sha256_bytes(const void* data, size_t len);
    static std::optional<std::string> sha256_file(const std::string& path);

    // Rename target_path -> <stem><rename_suffix><ext> (or explicit renamed_orig_filename)
    // and copy proxy_dll_path into target_path. Always saves a verified backup + manifest entry.
    SwapResult apply_swap(const std::string& target_path,
                          const std::string& proxy_dll_path,
                          const std::string& renamed_orig_filename = "");

    // Reverse a single replaced DLL back to its exact original file (verified by SHA-256)
    SwapResult restore_one(const std::string& target_path);

    // Reverse ALL tracked DLL renames/replacements (invoked automatically on uninstall)
    std::vector<SwapResult> restore_all();

    // List all currently active tracked swaps
    std::vector<SwapRecord> list_swaps() const;

    // Verify all active swaps (detect Windows Update / SFC overwrites) and optionally re-apply
    std::vector<SwapResult> verify_and_repair(bool repair = false);

    // Resolve standard networking DLL name (e.g., "wlanapi.dll") to System32 or custom dir
    static std::string resolve_target_path(const std::string& dll_name_or_path,
                                           const std::string& override_dir = "");

private:
    std::string manifest_path() const;
    std::string backups_dir() const;
    bool load_manifest(std::vector<SwapRecord>& out) const;
    bool save_manifest(const std::vector<SwapRecord>& records) const;

    static bool ensure_dir(const std::string& dir);
    static bool file_exists(const std::string& path);
    static bool copy_file_binary(const std::string& src, const std::string& dst);
    static bool move_or_rename_file(const std::string& src, const std::string& dst);
    static bool remove_or_defer_file(const std::string& path);
    static bool grant_file_write_access(const std::string& path);

    std::string state_dir_;
};

} // namespace starnet
