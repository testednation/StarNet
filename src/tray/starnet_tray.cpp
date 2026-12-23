#include "starnet/config.hpp"
#include "starnet/discovery_engine.hpp"
#include "starnet/file_share_engine.hpp"
#include "starnet/ipc_control.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr UINT WM_STARNET_TRAY      = WM_APP + 1;
constexpr UINT WM_STARNET_REFRESHED = WM_APP + 2;
constexpr UINT WM_STARNET_PROGRESS  = WM_APP + 3;

constexpr UINT ID_TRAY_OPEN_FLYOUT  = 1001;
constexpr UINT ID_TRAY_TAB_NETWORK  = 1002;
constexpr UINT ID_TRAY_TAB_INFO     = 1003;
constexpr UINT ID_TRAY_OPEN_SHARE   = 1004;
constexpr UINT ID_TRAY_COPY_IP      = 1005;
constexpr UINT ID_TRAY_CLIP_SYNC    = 1006;
constexpr UINT ID_TRAY_RECONCILE    = 1007;
constexpr UINT ID_TRAY_TOGGLE_PIN   = 1008;
constexpr UINT ID_TRAY_EXIT         = 1009;

constexpr UINT_PTR TIMER_POLL_STATE = 1;

constexpr int FLYOUT_W  = 412;
constexpr int FLYOUT_H  = 576;
constexpr int HEADER_H  = 78;
constexpr int TABBAR_H  = 34;
constexpr int CARD_H    = 72;
constexpr int CARD_GAP  = 8;
constexpr int FOOTER_H  = 112;

enum class FlyoutTab {
    Devices = 0,
    Network = 1,
    Info    = 2
};

struct TrayPeer {
    std::string name;
    std::string domain;
    std::string ip;
    uint16_t fs_port = STARNET_FILESHARE_PORT;
    uint16_t periph_port = STARNET_PERIPHERAL_PORT;
    size_t share_count = 0;
    size_t device_count = 0;
};

struct CardLayout {
    RECT card_rect{};
    RECT browse_btn{};
    RECT send_btn{};
};

struct AppState {
    HWND hwnd = nullptr;
    UINT wm_taskbar_created = 0;
    HICON icon_online = nullptr;
    HICON icon_standby = nullptr;
    HICON icon_large = nullptr;
    HFONT font_title = nullptr;
    HFONT font_bold = nullptr;
    HFONT font_regular = nullptr;
    HFONT font_small = nullptr;
    HFONT font_mono = nullptr;

    starnet::Config cfg;
    std::unique_ptr<starnet::INetHal> hal;
    starnet::DiscoveryEngine fallback_discovery;

    std::mutex mu;
    FlyoutTab active_tab = FlyoutTab::Devices;
    bool pinned = true; // Keeps flyout open while dragging files from Explorer
    bool dialog_open = false;

    // Live telemetry & stack status
    bool daemon_connected = false;
    std::string wan_name = "Offline";
    std::string wan_ip = "0.0.0.0";
    std::string wan_ipv6;
    double rx_kbps = 0.0;
    double tx_kbps = 0.0;
    uint64_t prev_rx_bytes = 0;
    uint64_t prev_tx_bytes = 0;
    std::chrono::steady_clock::time_point prev_sample_time{};
    bool has_prev_sample = false;

    std::vector<starnet::NetworkInterface> interfaces;
    std::vector<starnet::WifiNetwork> wifi_networks;
    std::vector<TrayPeer> peers;
    std::vector<std::string> status_lines;
    std::vector<std::string> lease_lines;
    bool hotspot_active = false;

    int selected_index = 0;
    int hover_index = -1;
    std::string status_text = "Drag & drop files onto any device below";
    int progress_pct = 0;
    bool transferring = false;
    std::atomic<bool> polling{false};

    // Hit-test rectangles
    RECT btn_pin{};
    RECT btn_refresh{};
    RECT btn_local_share{};
    RECT btn_close{};
    RECT tab_rects[3]{};
    RECT btn_clipboard{};
    RECT btn_hotspot{};
    RECT btn_copy_ip{};
    RECT btn_reconcile{};
    RECT btn_console{};
    RECT drop_zone{};
    std::vector<CardLayout> cards;
};

AppState g_app;

void copy_wstr(wchar_t* dst, size_t dst_count, const std::wstring& src) {
    if (!dst || dst_count == 0) return;
    size_t n = std::min(dst_count - 1, src.size());
    if (n > 0) std::memcpy(dst, src.data(), n * sizeof(wchar_t));
    dst[n] = L'\0';
}

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring w(static_cast<size_t>(n - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

std::string wide_to_utf8(const wchar_t* w) {
    if (!w || !*w) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string s(static_cast<size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
    return s;
}

std::string format_rate(double kbps) {
    char buf[32];
    if (kbps >= 1024.0) {
        std::snprintf(buf, sizeof(buf), "%.1f MB/s", kbps / 1024.0);
    } else if (kbps >= 1.0) {
        std::snprintf(buf, sizeof(buf), "%.0f KB/s", kbps);
    } else {
        std::snprintf(buf, sizeof(buf), "0 KB/s");
    }
    return std::string(buf);
}

std::string format_bytes_short(uint64_t b) {
    char buf[32];
    if (b >= 1024ull * 1024ull * 1024ull) {
        std::snprintf(buf, sizeof(buf), "%.2f GB", static_cast<double>(b) / (1024.0 * 1024.0 * 1024.0));
    } else if (b >= 1024ull * 1024ull) {
        std::snprintf(buf, sizeof(buf), "%.1f MB", static_cast<double>(b) / (1024.0 * 1024.0));
    } else if (b >= 1024ull) {
        std::snprintf(buf, sizeof(buf), "%.0f KB", static_cast<double>(b) / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(b));
    }
    return std::string(buf);
}

std::string url_encode_segment(const std::string& s) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : s) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' || c == '/') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(hex[(c >> 4) & 0xF]);
            out.push_back(hex[c & 0xF]);
        }
    }
    return out;
}

HICON create_fallback_starnet_icon(COLORREF dot_color) {
    const int sz = 16;
    HDC screen_dc = GetDC(nullptr);
    HDC mem_dc = CreateCompatibleDC(screen_dc);
    HBITMAP color_bmp = CreateCompatibleBitmap(screen_dc, sz, sz);
    HBITMAP mask_bmp = CreateBitmap(sz, sz, 1, 1, nullptr);

    HGDIOBJ old = SelectObject(mem_dc, color_bmp);
    HBRUSH bg = CreateSolidBrush(RGB(14, 116, 214));
    RECT rc{0, 0, sz, sz};
    FillRect(mem_dc, &rc, bg);
    DeleteObject(bg);

    HPEN pen = CreatePen(PS_SOLID, 2, RGB(255, 255, 255));
    HGDIOBJ old_pen = SelectObject(mem_dc, pen);
    MoveToEx(mem_dc, 8, 2, nullptr); LineTo(mem_dc, 8, 14);
    MoveToEx(mem_dc, 2, 8, nullptr); LineTo(mem_dc, 14, 8);
    SelectObject(mem_dc, old_pen);
    DeleteObject(pen);

    // Status dot in bottom-right corner
    HBRUSH dot_br = CreateSolidBrush(dot_color);
    RECT dot_rc{10, 10, 16, 16};
    FillRect(mem_dc, &dot_rc, dot_br);
    DeleteObject(dot_br);

    SelectObject(mem_dc, old);
    DeleteDC(mem_dc);
    ReleaseDC(nullptr, screen_dc);

    ICONINFO ii{};
    ii.fIcon = TRUE;
    ii.hbmMask = mask_bmp;
    ii.hbmColor = color_bmp;
    HICON icon = CreateIconIndirect(&ii);
    DeleteObject(color_bmp);
    DeleteObject(mask_bmp);
    return icon ? icon : LoadIconW(nullptr, IDI_APPLICATION);
}

void add_or_update_tray_icon(DWORD action) {
    if (!g_app.hwnd) return;
    std::wstring tip;
    bool online = false;
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        online = g_app.daemon_connected || (g_app.wan_ip != "0.0.0.0");
        std::ostringstream oss;
        oss << "StarNet v" << STARNET_VERSION_STR << " - " << g_app.wan_name << " (" << g_app.wan_ip << ")\n"
            << "Peers: " << g_app.peers.size()
            << " | Down " << format_rate(g_app.rx_kbps)
            << " Up " << format_rate(g_app.tx_kbps);
        tip = utf8_to_wide(oss.str());
    }

    NOTIFYICONDATAW nid{};
    nid.cbSize = NOTIFYICONDATAW_V2_SIZE;
    nid.hWnd = g_app.hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_STARNET_TRAY;
    nid.hIcon = online ? g_app.icon_online : g_app.icon_standby;
    copy_wstr(nid.szTip, 128, tip);
    Shell_NotifyIconW(action, &nid);
}

void show_tray_balloon(const std::wstring& title, const std::wstring& text) {
    if (!g_app.hwnd) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = NOTIFYICONDATAW_V2_SIZE;
    nid.hWnd = g_app.hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_INFO;
    copy_wstr(nid.szInfoTitle, 64, title);
    copy_wstr(nid.szInfo, 256, text);
    Shell_NotifyIconW(NIM_MODIFY, &nid);
}

bool set_win32_clipboard_text(const std::string& utf8_text) {
    if (!OpenClipboard(g_app.hwnd)) return false;
    EmptyClipboard();
    std::wstring w = utf8_to_wide(utf8_text);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, (w.size() + 1) * sizeof(wchar_t));
    bool ok = false;
    if (hg) {
        void* p = GlobalLock(hg);
        if (p) {
            std::memcpy(p, w.c_str(), (w.size() + 1) * sizeof(wchar_t));
            GlobalUnlock(hg);
            ok = (SetClipboardData(CF_UNICODETEXT, hg) != nullptr);
        }
        if (!ok) GlobalFree(hg);
    }
    CloseClipboard();
    return ok;
}

std::string get_win32_clipboard_text() {
    std::string out;
    if (!OpenClipboard(g_app.hwnd)) return out;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    if (h) {
        const wchar_t* p = static_cast<const wchar_t*>(GlobalLock(h));
        if (p) {
            out = wide_to_utf8(p);
            GlobalUnlock(h);
        }
    }
    CloseClipboard();
    return out;
}

void position_flyout_near_tray(HWND hwnd) {
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int x = work.right - FLYOUT_W - 12;
    int y = work.bottom - FLYOUT_H - 12;
    if (x < work.left + 8) x = work.left + 8;
    if (y < work.top + 8) y = work.top + 8;
    SetWindowPos(hwnd, HWND_TOPMOST, x, y, FLYOUT_W, FLYOUT_H, SWP_NOACTIVATE);
}

void toggle_flyout(HWND hwnd, bool force_show = false, FlyoutTab* select_tab = nullptr) {
    if (select_tab) {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.active_tab = *select_tab;
    }
    if (IsWindowVisible(hwnd) && !force_show && !select_tab) {
        ShowWindow(hwnd, SW_HIDE);
    } else {
        position_flyout_near_tray(hwnd);
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        InvalidateRect(hwnd, nullptr, FALSE);
    }
}

std::vector<std::string> split_lines(const std::string& text) {
    std::vector<std::string> out;
    std::istringstream iss(text);
    std::string line;
    while (std::getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) out.push_back(line);
    }
    return out;
}

void poll_state_once(bool include_wifi) {
    if (g_app.polling.exchange(true)) return;

    // 1. Live OS adapters & throughput delta (zero external tools!)
    auto ifaces = g_app.hal ? g_app.hal->list_interfaces() : std::vector<starnet::NetworkInterface>{};
    uint64_t total_rx = 0, total_tx = 0;
    const starnet::NetworkInterface* primary_wan = nullptr;
    for (const auto& iface : ifaces) {
        if (iface.kind == STARNET_ADAPTER_LOOPBACK) continue;
        total_rx += iface.rx_bytes;
        total_tx += iface.tx_bytes;
        if (iface.oper_up && iface.ipv4_addr != 0) {
            if (!primary_wan || (iface.has_default_gateway && !primary_wan->has_default_gateway) ||
                (iface.has_default_gateway == primary_wan->has_default_gateway && iface.metric < primary_wan->metric)) {
                primary_wan = &iface;
            }
        }
    }

    // 2. Poll Wi-Fi networks when requested or on Network tab
    std::vector<starnet::WifiNetwork> wifi;
    bool scan_wifi_now = include_wifi;
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        if (g_app.active_tab == FlyoutTab::Network) scan_wifi_now = true;
    }
    if (scan_wifi_now && g_app.hal) {
        wifi = g_app.hal->scan_wifi();
    }

    // 3. Poll StarNet daemon over Named Pipe IPC
    std::vector<TrayPeer> fetched_peers;
    std::vector<std::string> st_lines;
    std::vector<std::string> ls_lines;
    bool connected = false;

    auto resp = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "peers-raw");
    if (resp.has_value()) {
        connected = true;
        for (const auto& line : split_lines(*resp)) {
            std::vector<std::string> parts;
            std::stringstream ss(line);
            std::string item;
            while (std::getline(ss, item, '|')) parts.push_back(item);
            if (parts.size() >= 7) {
                TrayPeer p;
                p.name = parts[0];
                p.domain = parts[1];
                p.ip = parts[2];
                try {
                    p.fs_port = static_cast<uint16_t>(std::stoul(parts[3]));
                    p.periph_port = static_cast<uint16_t>(std::stoul(parts[4]));
                    p.share_count = static_cast<size_t>(std::stoull(parts[5]));
                    p.device_count = static_cast<size_t>(std::stoull(parts[6]));
                } catch (...) {}
                fetched_peers.push_back(std::move(p));
            }
        }
        if (auto s = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "status")) {
            st_lines = split_lines(*s);
        }
        if (auto l = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "leases")) {
            ls_lines = split_lines(*l);
        }
    } else {
        for (const auto& dp : g_app.fallback_discovery.list_peers()) {
            TrayPeer p;
            p.name = dp.node_name;
            p.domain = dp.domain;
            p.ip = starnet::format_ipv4(dp.ipv4);
            p.fs_port = dp.file_share_port;
            p.periph_port = dp.peripheral_port;
            p.share_count = dp.shares.size();
            p.device_count = dp.devices.size();
            fetched_peers.push_back(std::move(p));
        }
    }

    auto now = std::chrono::steady_clock::now();
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        if (g_app.has_prev_sample) {
            double dt = std::chrono::duration<double>(now - g_app.prev_sample_time).count();
            if (dt >= 0.25) {
                uint64_t drx = (total_rx >= g_app.prev_rx_bytes) ? (total_rx - g_app.prev_rx_bytes) : 0;
                uint64_t dtx = (total_tx >= g_app.prev_tx_bytes) ? (total_tx - g_app.prev_tx_bytes) : 0;
                g_app.rx_kbps = (static_cast<double>(drx) / 1024.0) / dt;
                g_app.tx_kbps = (static_cast<double>(dtx) / 1024.0) / dt;
            }
        }
        g_app.prev_rx_bytes = total_rx;
        g_app.prev_tx_bytes = total_tx;
        g_app.prev_sample_time = now;
        g_app.has_prev_sample = true;

        g_app.interfaces = std::move(ifaces);
        if (scan_wifi_now) g_app.wifi_networks = std::move(wifi);
        g_app.daemon_connected = connected;
        g_app.peers = std::move(fetched_peers);
        if (!st_lines.empty()) g_app.status_lines = std::move(st_lines);
        g_app.lease_lines = std::move(ls_lines);

        if (primary_wan) {
            g_app.wan_name = primary_wan->friendly_name;
            g_app.wan_ip = starnet::format_ipv4(primary_wan->ipv4_addr);
            g_app.wan_ipv6 = primary_wan->ipv6_addr;
        } else {
            g_app.wan_name = "No Uplink";
            g_app.wan_ip = "0.0.0.0";
            g_app.wan_ipv6.clear();
        }
        if (g_app.selected_index >= static_cast<int>(g_app.peers.size())) {
            g_app.selected_index = g_app.peers.empty() ? 0 : static_cast<int>(g_app.peers.size()) - 1;
        }
    }

    g_app.polling.store(false);
    if (g_app.hwnd) {
        PostMessageW(g_app.hwnd, WM_STARNET_REFRESHED, 0, 0);
    }
}

void collect_files_recursive(const std::wstring& path, const std::string& rel_prefix,
                             std::vector<std::pair<std::wstring, std::string>>& out) {
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return;

    auto base_pos = path.find_last_of(L"\\/");
    std::wstring base_w = (base_pos == std::wstring::npos) ? path : path.substr(base_pos + 1);
    std::string base_u8 = wide_to_utf8(base_w.c_str());
    std::string rel = rel_prefix.empty() ? base_u8 : (rel_prefix + "/" + base_u8);

    if ((attr & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        out.push_back({path, rel});
        return;
    }

    std::wstring pattern = path + L"\\*";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        collect_files_recursive(path + L"\\" + fd.cFileName, rel, out);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

void start_upload_files_to_peer(const TrayPeer& peer, std::vector<std::wstring> local_paths) {
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        if (g_app.transferring) {
            g_app.status_text = "Transfer already in progress — please wait...";
            InvalidateRect(g_app.hwnd, nullptr, FALSE);
            return;
        }
        g_app.transferring = true;
        g_app.progress_pct = 5;
        g_app.status_text = "Preparing transfer to " + peer.name + "...";
    }
    InvalidateRect(g_app.hwnd, nullptr, FALSE);

    std::thread([peer, paths = std::move(local_paths)]() {
        std::vector<std::pair<std::wstring, std::string>> files;
        for (const auto& p : paths) {
            collect_files_recursive(p, "", files);
        }

        size_t ok_count = 0;
        size_t total = files.size();
        for (size_t i = 0; i < total; ++i) {
            const auto& [full_w, rel_u8] = files[i];
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                g_app.status_text = "Sending (" + std::to_string(i + 1) + "/" +
                                    std::to_string(total) + ") " + rel_u8 + " -> " + peer.name;
                g_app.progress_pct = static_cast<int>((i * 100) / std::max<size_t>(1, total));
            }
            PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);

            HANDLE hf = CreateFileW(full_w.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hf == INVALID_HANDLE_VALUE) continue;
            LARGE_INTEGER sz{};
            std::string data;
            if (GetFileSizeEx(hf, &sz) && sz.QuadPart >= 0 && sz.QuadPart <= 64LL * 1024LL * 1024LL) {
                data.resize(static_cast<size_t>(sz.QuadPart));
                DWORD total_read = 0;
                while (total_read < data.size()) {
                    DWORD chunk = 0;
                    if (!ReadFile(hf, data.data() + total_read,
                                  static_cast<DWORD>(data.size() - total_read), &chunk, nullptr) ||
                        chunk == 0) {
                        break;
                    }
                    total_read += chunk;
                }
                data.resize(total_read);
            }
            CloseHandle(hf);

            int http_status = 0;
            std::string url = "/Public/" + url_encode_segment(rel_u8);
            if (starnet::FileShareClient::http_put(peer.ip, peer.fs_port, url, data, http_status)) {
                ++ok_count;
            }
        }

        std::string summary;
        if (total == 0) {
            summary = "No readable files found in drop.";
        } else if (ok_count == total) {
            summary = "Sent " + std::to_string(ok_count) + " file(s) to " + peer.name + "!";
        } else {
            summary = "Sent " + std::to_string(ok_count) + "/" + std::to_string(total) +
                      " file(s) to " + peer.name + " (some failed).";
        }
        {
            std::lock_guard<std::mutex> lk(g_app.mu);
            g_app.transferring = false;
            g_app.progress_pct = (ok_count == total && total > 0) ? 100 : 0;
            g_app.status_text = summary;
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
        show_tray_balloon(L"StarNet File Transfer", utf8_to_wide(summary));
    }).detach();
}

void pick_and_send_files(HWND hwnd, const TrayPeer& peer) {
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.dialog_open = true;
    }
    std::vector<wchar_t> buf(32768, L'\0');
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = static_cast<DWORD>(buf.size());
    ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    ofn.lpstrTitle = L"Select files to send via StarNet";

    BOOL ok = GetOpenFileNameW(&ofn);
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.dialog_open = false;
    }
    if (!ok) return;

    std::vector<std::wstring> files;
    const wchar_t* p = buf.data();
    std::wstring first = p;
    p += first.size() + 1;
    if (*p == L'\0') {
        files.push_back(first);
    } else {
        while (*p != L'\0') {
            std::wstring name = p;
            files.push_back(first + L"\\" + name);
            p += name.size() + 1;
        }
    }
    if (!files.empty()) {
        start_upload_files_to_peer(peer, std::move(files));
    }
}

void sync_clipboard_with_selected_peer() {
    std::string local_text = get_win32_clipboard_text();
    TrayPeer peer;
    bool has_peer = false;
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        if (!g_app.peers.empty()) {
            int idx = std::clamp(g_app.selected_index, 0, static_cast<int>(g_app.peers.size()) - 1);
            peer = g_app.peers[idx];
            has_peer = true;
        }
    }
    std::thread([local_text, peer, has_peer]() {
        if (!local_text.empty()) {
            starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "clipboard-set " + local_text);
            if (has_peer) {
                int st = 0;
                starnet::FileShareClient::http_put(peer.ip, peer.fs_port, "/__starnet/clipboard", local_text, st);
            }
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                g_app.status_text = has_peer ? ("Shared clipboard to " + peer.name) : "Updated local StarNet clipboard";
            }
            show_tray_balloon(L"StarNet Clipboard", L"Clipboard synced to StarNet mesh.");
        } else if (has_peer) {
            int st = 0;
            auto remote = starnet::FileShareClient::http_get(peer.ip, peer.fs_port, "/__starnet/clipboard", st);
            if (remote.has_value() && !remote->empty()) {
                set_win32_clipboard_text(*remote);
                std::lock_guard<std::mutex> lk(g_app.mu);
                g_app.status_text = "Pulled clipboard from " + peer.name;
            }
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
    }).detach();
}

void draw_rounded_box(HDC hdc, const RECT& r, COLORREF fill, COLORREF border, int radius = 8) {
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pn = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ ob = SelectObject(hdc, br);
    HGDIOBJ op = SelectObject(hdc, pn);
    RoundRect(hdc, r.left, r.top, r.right, r.bottom, radius, radius);
    SelectObject(hdc, ob);
    SelectObject(hdc, op);
    DeleteObject(br);
    DeleteObject(pn);
}

void open_local_share_folder() {
    std::string path = g_app.cfg.shares.empty() ? R"(C:\StarNetShare)" : g_app.cfg.shares.front().path;
    CreateDirectoryW(utf8_to_wide(path).c_str(), nullptr);
    ShellExecuteW(nullptr, L"open", utf8_to_wide(path).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void open_status_console() {
    wchar_t exe_dir[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exe_dir, MAX_PATH);
    std::wstring p(exe_dir);
    auto pos = p.find_last_of(L"\\/");
    std::wstring cli = (pos == std::wstring::npos) ? L"starnet.exe" : (p.substr(0, pos + 1) + L"starnet.exe");
    std::wstring args = L"/k \"\"" + cli + L"\" status && \"" + cli + L"\" ipconfig\"";
    ShellExecuteW(nullptr, L"open", L"cmd.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
}

void paint_flyout(HWND hwnd) {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);

    RECT client{};
    GetClientRect(hwnd, &client);
    int w = client.right - client.left;
    int h = client.bottom - client.top;

    HDC mem = CreateCompatibleDC(hdc);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
    HGDIOBJ old_bmp = SelectObject(mem, bmp);

    // Base background
    HBRUSH bg = CreateSolidBrush(RGB(18, 23, 33));
    FillRect(mem, &client, bg);
    DeleteObject(bg);

    // Outer border
    HPEN border_pen = CreatePen(PS_SOLID, 1, RGB(52, 68, 96));
    HGDIOBJ old_pen = SelectObject(mem, border_pen);
    HGDIOBJ old_br = SelectObject(mem, GetStockObject(NULL_BRUSH));
    Rectangle(mem, 0, 0, w, h);
    SelectObject(mem, old_pen);
    SelectObject(mem, old_br);
    DeleteObject(border_pen);

    SetBkMode(mem, TRANSPARENT);

    // Snapshot state
    FlyoutTab tab = FlyoutTab::Devices;
    bool pinned = true;
    bool daemon_ok = false;
    std::string wan_name, wan_ip, wan_ipv6;
    double rx_kbps = 0, tx_kbps = 0;
    std::vector<TrayPeer> peers_copy;
    std::vector<starnet::NetworkInterface> ifaces_copy;
    std::vector<starnet::WifiNetwork> wifi_copy;
    std::vector<std::string> status_lines_copy;
    std::vector<std::string> lease_lines_copy;
    bool hotspot_on = false;
    int selected = 0, hovered = -1, progress = 0;
    std::string status_copy;
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        tab = g_app.active_tab;
        pinned = g_app.pinned;
        daemon_ok = g_app.daemon_connected;
        wan_name = g_app.wan_name;
        wan_ip = g_app.wan_ip;
        wan_ipv6 = g_app.wan_ipv6;
        rx_kbps = g_app.rx_kbps;
        tx_kbps = g_app.tx_kbps;
        peers_copy = g_app.peers;
        ifaces_copy = g_app.interfaces;
        wifi_copy = g_app.wifi_networks;
        status_lines_copy = g_app.status_lines;
        lease_lines_copy = g_app.lease_lines;
        hotspot_on = g_app.hotspot_active;
        selected = g_app.selected_index;
        hovered = g_app.hover_index;
        status_copy = g_app.status_text;
        progress = g_app.progress_pct;
    }

    // ---- HEADER BAR (Icon + Title + Live Telemetry + Controls) ----
    RECT hdr{1, 1, w - 1, HEADER_H};
    HBRUSH hbr = CreateSolidBrush(RGB(24, 32, 46));
    FillRect(mem, &hdr, hbr);
    DeleteObject(hbr);

    if (g_app.icon_large) {
        DrawIconEx(mem, 14, 14, g_app.icon_large, 30, 30, 0, nullptr, DI_NORMAL);
    }

    SelectObject(mem, g_app.font_title);
    SetTextColor(mem, RGB(242, 248, 255));
    RECT title_rc{52, 10, 224, 32};
    DrawTextW(mem, L"StarNet", -1, &title_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SelectObject(mem, g_app.font_small);
    SetTextColor(mem, daemon_ok ? RGB(74, 222, 128) : RGB(250, 204, 21));
    RECT sub_rc{52, 31, 250, 48};
    std::wstring sub = daemon_ok ? L"● Service Active  •  Auto-Sharing" : L"● Direct Discovery Mode";
    DrawTextW(mem, sub.c_str(), -1, &sub_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Live uplink & bandwidth strip inside header
    SetTextColor(mem, RGB(154, 184, 222));
    RECT net_rc{14, 52, w - 14, 72};
    std::wstring net_line = utf8_to_wide(wan_name + " (" + wan_ip + ")   •   Down " +
                                         format_rate(rx_kbps) + "  Up " + format_rate(tx_kbps));
    DrawTextW(mem, net_line.c_str(), -1, &net_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    // Header control buttons: Pin, Refresh, Folder, Close
    g_app.btn_pin         = {w - 178, 13, w - 134, 38};
    g_app.btn_refresh     = {w - 128, 13, w - 84, 38};
    g_app.btn_local_share = {w - 78,  13, w - 36, 38};
    g_app.btn_close       = {w - 30,  13, w - 8,  38};

    draw_rounded_box(mem, g_app.btn_pin, pinned ? RGB(24, 92, 168) : RGB(36, 46, 66),
                     pinned ? RGB(64, 156, 255) : RGB(64, 82, 114), 6);
    draw_rounded_box(mem, g_app.btn_refresh, RGB(36, 46, 66), RGB(64, 82, 114), 6);
    draw_rounded_box(mem, g_app.btn_local_share, RGB(36, 46, 66), RGB(64, 82, 114), 6);
    draw_rounded_box(mem, g_app.btn_close, RGB(60, 32, 42), RGB(122, 58, 72), 6);

    SelectObject(mem, g_app.font_small);
    SetTextColor(mem, RGB(230, 240, 255));
    DrawTextW(mem, pinned ? L"Pinned" : L"Pin", -1, &g_app.btn_pin, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    DrawTextW(mem, L"Sync", -1, &g_app.btn_refresh, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    DrawTextW(mem, L"Share", -1, &g_app.btn_local_share, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    DrawTextW(mem, L"X", -1, &g_app.btn_close, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    // ---- 3-TAB BAR (Devices & Drop | Network & Wi-Fi | Info & Stack) ----
    int tab_y = HEADER_H + 6;
    int tab_w = (w - 36) / 3;
    const wchar_t* tab_labels[3] = {L"Devices & Drop", L"Network & Wi-Fi", L"Info & Stack"};
    for (int i = 0; i < 3; ++i) {
        g_app.tab_rects[i] = {12 + i * (tab_w + 6), tab_y, 12 + i * (tab_w + 6) + tab_w, tab_y + TABBAR_H - 6};
        bool active = (static_cast<int>(tab) == i);
        draw_rounded_box(mem, g_app.tab_rects[i],
                         active ? RGB(22, 108, 200) : RGB(28, 36, 52),
                         active ? RGB(72, 168, 255) : RGB(50, 64, 88), 6);
        SelectObject(mem, active ? g_app.font_bold : g_app.font_small);
        SetTextColor(mem, active ? RGB(255, 255, 255) : RGB(170, 190, 218));
        DrawTextW(mem, tab_labels[i], -1, &g_app.tab_rects[i], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    int content_top = HEADER_H + TABBAR_H + 10;
    int content_bottom = h - FOOTER_H - 8;
    g_app.cards.clear();
    g_app.btn_clipboard = {};
    g_app.btn_hotspot = {};
    g_app.btn_copy_ip = {};
    g_app.btn_reconcile = {};
    g_app.btn_console = {};

    // ---- TAB 1: DEVICES & DRAG-AND-DROP ----
    if (tab == FlyoutTab::Devices) {
        int y = content_top;
        if (peers_copy.empty()) {
            RECT empty_rc{14, y + 24, w - 14, y + 114};
            draw_rounded_box(mem, empty_rc, RGB(26, 33, 46), RGB(50, 64, 88), 8);
            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, RGB(192, 208, 232));
            RECT e1{24, y + 38, w - 24, y + 62};
            DrawTextW(mem, L"Listening for nearby StarNet devices...", -1, &e1, DT_CENTER | DT_SINGLELINE);
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(134, 152, 180));
            RECT e2{24, y + 66, w - 24, y + 102};
            DrawTextW(mem, L"Any PC running StarNet on this LAN or shared adapter\nappears here automatically for drag & drop.",
                      -1, &e2, DT_CENTER | DT_WORDBREAK);
        } else {
            for (size_t i = 0; i < peers_copy.size(); ++i) {
                if (y + CARD_H > content_bottom - 38) break;
                const auto& p = peers_copy[i];
                bool is_sel = (static_cast<int>(i) == selected);
                bool is_hov = (static_cast<int>(i) == hovered);

                CardLayout cl{};
                cl.card_rect = {14, y, w - 14, y + CARD_H};
                cl.browse_btn = {w - 134, y + 21, w - 78, y + 49};
                cl.send_btn = {w - 72, y + 21, w - 22, y + 49};
                g_app.cards.push_back(cl);

                COLORREF fill = is_sel ? RGB(28, 50, 82) : (is_hov ? RGB(30, 40, 56) : RGB(25, 32, 46));
                COLORREF bdr = is_sel ? RGB(56, 152, 255) : RGB(52, 65, 88);
                draw_rounded_box(mem, cl.card_rect, fill, bdr, 8);

                SelectObject(mem, g_app.font_bold);
                SetTextColor(mem, RGB(242, 248, 255));
                std::wstring wname = utf8_to_wide(p.name + "." + p.domain);
                RECT nr{26, y + 8, w - 140, y + 28};
                DrawTextW(mem, wname.c_str(), -1, &nr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                SelectObject(mem, g_app.font_small);
                SetTextColor(mem, RGB(150, 178, 214));
                std::wstring wip = utf8_to_wide(p.ip + "  •  " + std::to_string(p.share_count) +
                                                " share(s), " + std::to_string(p.device_count) + " dev(s)");
                RECT ir{26, y + 30, w - 140, y + 46};
                DrawTextW(mem, wip.c_str(), -1, &ir, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                SetTextColor(mem, RGB(100, 216, 152));
                RECT dr{26, y + 48, w - 140, y + 64};
                DrawTextW(mem, L"Drop files or folders here to send", -1, &dr, DT_LEFT | DT_SINGLELINE);

                draw_rounded_box(mem, cl.browse_btn, RGB(40, 54, 78), RGB(76, 98, 134), 6);
                draw_rounded_box(mem, cl.send_btn, RGB(22, 118, 210), RGB(64, 162, 255), 6);
                SetTextColor(mem, RGB(238, 246, 255));
                DrawTextW(mem, L"Open", -1, &cl.browse_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                DrawTextW(mem, L"Send", -1, &cl.send_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                y += CARD_H + CARD_GAP;
            }
        }

        // Quick Share Clipboard bar above drop zone
        g_app.btn_clipboard = {14, content_bottom - 32, w - 14, content_bottom - 4};
        draw_rounded_box(mem, g_app.btn_clipboard, RGB(30, 42, 62), RGB(66, 94, 136), 6);
        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(196, 224, 255));
        DrawTextW(mem, L"Sync Windows Clipboard <-> LAN Mesh", -1, &g_app.btn_clipboard,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // ---- TAB 2: NETWORK & WI-FI (1:1 Windows Taskbar Network Flyout) ----
    else if (tab == FlyoutTab::Network) {
        int y = content_top;
        SelectObject(mem, g_app.font_bold);
        SetTextColor(mem, RGB(180, 208, 245));
        RECT h1{16, y, w - 16, y + 18};
        DrawTextW(mem, L"Active Network Adapters", -1, &h1, DT_LEFT | DT_SINGLELINE);
        y += 22;

        int shown_if = 0;
        for (const auto& iface : ifaces_copy) {
            if (iface.kind == STARNET_ADAPTER_LOOPBACK) continue;
            if (shown_if >= 3 || y + 48 > content_bottom - 148) break;
            RECT r{14, y, w - 14, y + 44};
            draw_rounded_box(mem, r, RGB(25, 33, 47),
                             iface.oper_up ? RGB(54, 110, 96) : RGB(54, 62, 76), 6);

            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, iface.oper_up ? RGB(104, 232, 160) : RGB(150, 160, 175));
            std::wstring l1 = utf8_to_wide((iface.oper_up ? "● " : "○ ") + iface.friendly_name +
                                           "  —  " + starnet::format_ipv4(iface.ipv4_addr));
            RECT r1{24, y + 5, w - 24, y + 22};
            DrawTextW(mem, l1.c_str(), -1, &r1, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(148, 172, 206));
            std::wstring l2 = utf8_to_wide("GW: " + (iface.has_default_gateway ? starnet::format_ipv4(iface.ipv4_gateway) : "-") +
                                           "  •  RX " + format_bytes_short(iface.rx_bytes) +
                                           " / TX " + format_bytes_short(iface.tx_bytes));
            RECT r2{24, y + 23, w - 24, y + 39};
            DrawTextW(mem, l2.c_str(), -1, &r2, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
            y += 50;
            ++shown_if;
        }

        // Nearby Wi-Fi Networks
        y += 4;
        SelectObject(mem, g_app.font_bold);
        SetTextColor(mem, RGB(180, 208, 245));
        RECT h2{16, y, w - 16, y + 18};
        DrawTextW(mem, L"Nearby Wi-Fi Networks", -1, &h2, DT_LEFT | DT_SINGLELINE);
        y += 22;

        if (wifi_copy.empty()) {
            RECT wr{14, y, w - 14, y + 34};
            draw_rounded_box(mem, wr, RGB(24, 31, 44), RGB(48, 60, 82), 6);
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(140, 158, 184));
            DrawTextW(mem, L"No Wi-Fi networks detected (Ethernet / no WLAN adapter)", -1, &wr,
                      DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        } else {
            int shown_w = 0;
            for (const auto& wn : wifi_copy) {
                if (shown_w >= 3 || y + 32 > content_bottom - 42) break;
                RECT wr{14, y, w - 14, y + 28};
                draw_rounded_box(mem, wr, wn.connected ? RGB(26, 52, 76) : RGB(24, 31, 44),
                                 wn.connected ? RGB(56, 152, 255) : RGB(48, 60, 82), 6);
                SelectObject(mem, g_app.font_small);
                SetTextColor(mem, RGB(232, 242, 255));
                std::wstring wt = utf8_to_wide(wn.ssid + "  (" + std::to_string(wn.signal_quality) + "%, " + wn.auth + ")" +
                                               (wn.connected ? "  [Connected]" : ""));
                RECT wtr{24, y + 4, w - 24, y + 24};
                DrawTextW(mem, wt.c_str(), -1, &wtr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                y += 32;
                ++shown_w;
            }
        }

        // Quick action buttons at bottom of Network tab
        int by = content_bottom - 34;
        int bw = (w - 40) / 3;
        g_app.btn_hotspot   = {14, by, 14 + bw, by + 28};
        g_app.btn_copy_ip   = {20 + bw, by, 20 + bw * 2, by + 28};
        g_app.btn_reconcile = {26 + bw * 2, by, w - 14, by + 28};

        draw_rounded_box(mem, g_app.btn_hotspot, hotspot_on ? RGB(22, 134, 86) : RGB(36, 48, 68),
                         hotspot_on ? RGB(74, 222, 128) : RGB(70, 92, 126), 6);
        draw_rounded_box(mem, g_app.btn_copy_ip, RGB(36, 48, 68), RGB(70, 92, 126), 6);
        draw_rounded_box(mem, g_app.btn_reconcile, RGB(22, 108, 200), RGB(64, 162, 255), 6);

        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(235, 244, 255));
        DrawTextW(mem, hotspot_on ? L"Stop Hotspot" : L"Start Hotspot", -1, &g_app.btn_hotspot,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"Copy My IP", -1, &g_app.btn_copy_ip, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"Reconcile ICS", -1, &g_app.btn_reconcile, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // ---- TAB 3: INFO & STACK DIAGNOSTICS ----
    else {
        int y = content_top;
        RECT box{14, y, w - 14, content_bottom - 42};
        draw_rounded_box(mem, box, RGB(22, 29, 42), RGB(50, 64, 88), 8);

        SelectObject(mem, g_app.font_mono);
        SetTextColor(mem, RGB(196, 222, 252));
        int ly = y + 10;
        if (status_lines_copy.empty()) {
            std::vector<std::string> fallback = {
                "StarNet v" + std::string(STARNET_VERSION_STR),
                "  Node:   " + g_app.cfg.node_name + "." + g_app.cfg.domain,
                "  Uplink: " + wan_name + " (" + wan_ip + ")",
                "  IPv6:   " + (wan_ipv6.empty() ? "-" : wan_ipv6),
                "  Daemon: not connected (start StarNetService)",
                "  Peers:  " + std::to_string(peers_copy.size()) + " discovered"
            };
            for (const auto& l : fallback) {
                RECT lr{24, ly, w - 24, ly + 18};
                DrawTextW(mem, utf8_to_wide(l).c_str(), -1, &lr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
                ly += 19;
            }
        } else {
            for (const auto& l : status_lines_copy) {
                if (ly + 18 > box.bottom - 8) break;
                RECT lr{24, ly, w - 24, ly + 17};
                DrawTextW(mem, utf8_to_wide(l).c_str(), -1, &lr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
                ly += 18;
            }
            if (!lease_lines_copy.empty() && ly + 36 < box.bottom - 8) {
                ly += 6;
                SetTextColor(mem, RGB(120, 220, 168));
                RECT lh{24, ly, w - 24, ly + 17};
                DrawTextW(mem, L"Active DHCP Leases:", -1, &lh, DT_LEFT | DT_SINGLELINE);
                ly += 18;
                for (const auto& ll : lease_lines_copy) {
                    if (ly + 17 > box.bottom - 6) break;
                    RECT lr{28, ly, w - 24, ly + 16};
                    DrawTextW(mem, utf8_to_wide(ll).c_str(), -1, &lr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
                    ly += 17;
                }
            }
        }

        g_app.btn_console = {14, content_bottom - 34, w - 14, content_bottom - 6};
        draw_rounded_box(mem, g_app.btn_console, RGB(28, 86, 156), RGB(68, 152, 242), 6);
        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(240, 248, 255));
        DrawTextW(mem, L"Open StarNet Status & ipconfig Console", -1, &g_app.btn_console,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // ---- PERSISTENT FOOTER: DRAG & DROP ZONE + PROGRESS BAR ----
    g_app.drop_zone = {14, h - FOOTER_H, w - 14, h - 14};
    draw_rounded_box(mem, g_app.drop_zone, RGB(22, 36, 56), RGB(56, 132, 214), 10);

    SelectObject(mem, g_app.font_bold);
    SetTextColor(mem, RGB(164, 212, 255));
    RECT dz1{24, g_app.drop_zone.top + 10, w - 24, g_app.drop_zone.top + 30};
    std::wstring drop_title = L"Drop Files Anywhere to Send";
    if (!peers_copy.empty() && selected >= 0 && selected < static_cast<int>(peers_copy.size())) {
        drop_title = L"Drop Files -> " + utf8_to_wide(peers_copy[selected].name);
    }
    DrawTextW(mem, drop_title.c_str(), -1, &dz1, DT_CENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    SelectObject(mem, g_app.font_small);
    SetTextColor(mem, RGB(210, 224, 242));
    RECT dz2{24, g_app.drop_zone.top + 34, w - 24, g_app.drop_zone.top + 64};
    DrawTextW(mem, utf8_to_wide(status_copy).c_str(), -1, &dz2, DT_CENTER | DT_WORDBREAK);

    RECT bar_bg{28, g_app.drop_zone.bottom - 22, w - 28, g_app.drop_zone.bottom - 10};
    draw_rounded_box(mem, bar_bg, RGB(14, 22, 34), RGB(48, 66, 94), 4);
    if (progress > 0) {
        int fill_w = ((bar_bg.right - bar_bg.left) * std::min(100, progress)) / 100;
        RECT bar_fg{bar_bg.left, bar_bg.top, bar_bg.left + fill_w, bar_bg.bottom};
        draw_rounded_box(mem, bar_fg, RGB(34, 197, 94), RGB(74, 222, 128), 4);
    }

    BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem);
    EndPaint(hwnd, &ps);
}

LRESULT CALLBACK flyout_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    // Automatically re-register taskbar tray icon if Windows Explorer restarts
    if (g_app.wm_taskbar_created != 0 && msg == g_app.wm_taskbar_created) {
        add_or_update_tray_icon(NIM_ADD);
        return 0;
    }

    switch (msg) {
        case WM_CREATE:
            DragAcceptFiles(hwnd, TRUE);
            SetTimer(hwnd, TIMER_POLL_STATE, 3000, nullptr);
            return 0;

        case WM_TIMER:
            if (wp == TIMER_POLL_STATE) {
                std::thread([]() { poll_state_once(false); }).detach();
            }
            return 0;

        case WM_STARNET_REFRESHED:
            add_or_update_tray_icon(NIM_MODIFY);
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;

        case WM_STARNET_PROGRESS:
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;

        case WM_ACTIVATE:
            if (LOWORD(wp) == WA_INACTIVE) {
                bool should_hide = false;
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    should_hide = (!g_app.pinned && !g_app.dialog_open && !g_app.transferring);
                }
                if (should_hide) {
                    ShowWindow(hwnd, SW_HIDE);
                }
            }
            return 0;

        case WM_PAINT:
            paint_flyout(hwnd);
            return 0;

        case WM_ERASEBKGND:
            return 1;

        case WM_MOUSEMOVE: {
            POINT pt{static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp))};
            int new_hover = -1;
            for (size_t i = 0; i < g_app.cards.size(); ++i) {
                if (PtInRect(&g_app.cards[i].card_rect, pt)) {
                    new_hover = static_cast<int>(i);
                    break;
                }
            }
            bool changed = false;
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                if (g_app.hover_index != new_hover) {
                    g_app.hover_index = new_hover;
                    changed = true;
                }
            }
            if (changed) InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }

        case WM_LBUTTONDOWN: {
            POINT pt{static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp))};
            if (PtInRect(&g_app.btn_close, pt)) {
                ShowWindow(hwnd, SW_HIDE);
                return 0;
            }
            if (PtInRect(&g_app.btn_pin, pt)) {
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    g_app.pinned = !g_app.pinned;
                }
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (PtInRect(&g_app.btn_refresh, pt)) {
                std::thread([]() { poll_state_once(true); }).detach();
                return 0;
            }
            if (PtInRect(&g_app.btn_local_share, pt)) {
                open_local_share_folder();
                return 0;
            }

            // Tab switching
            for (int i = 0; i < 3; ++i) {
                if (PtInRect(&g_app.tab_rects[i], pt)) {
                    {
                        std::lock_guard<std::mutex> lk(g_app.mu);
                        g_app.active_tab = static_cast<FlyoutTab>(i);
                    }
                    if (i == 1) {
                        std::thread([]() { poll_state_once(true); }).detach();
                    }
                    InvalidateRect(hwnd, nullptr, FALSE);
                    return 0;
                }
            }

            if (PtInRect(&g_app.btn_clipboard, pt)) {
                sync_clipboard_with_selected_peer();
                return 0;
            }
            if (PtInRect(&g_app.btn_copy_ip, pt)) {
                std::string ip;
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    ip = g_app.wan_ip;
                    g_app.status_text = "Copied IP " + ip + " to clipboard";
                }
                set_win32_clipboard_text(ip);
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (PtInRect(&g_app.btn_reconcile, pt)) {
                std::thread([]() {
                    starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "reconcile");
                    poll_state_once(true);
                }).detach();
                return 0;
            }
            if (PtInRect(&g_app.btn_hotspot, pt)) {
                std::thread([]() {
                    bool next_state = false;
                    {
                        std::lock_guard<std::mutex> lk(g_app.mu);
                        next_state = !g_app.hotspot_active;
                    }
                    bool ok = g_app.hal && g_app.hal->set_wifi_hotspot(next_state, "StarNet-Hotspot", "StarNetShare2026");
                    {
                        std::lock_guard<std::mutex> lk(g_app.mu);
                        if (ok) g_app.hotspot_active = next_state;
                        g_app.status_text = ok ? (next_state ? "Hotspot 'StarNet-Hotspot' started!" : "Hotspot stopped.")
                                               : "Hotspot toggle failed (requires WLAN Hosted Network + Admin)";
                    }
                    PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
                }).detach();
                return 0;
            }
            if (PtInRect(&g_app.btn_console, pt)) {
                open_status_console();
                return 0;
            }

            std::vector<TrayPeer> peers_copy;
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                peers_copy = g_app.peers;
            }
            for (size_t i = 0; i < g_app.cards.size() && i < peers_copy.size(); ++i) {
                if (PtInRect(&g_app.cards[i].browse_btn, pt)) {
                    std::string url = "http://" + peers_copy[i].ip + ":" + std::to_string(peers_copy[i].fs_port) + "/";
                    ShellExecuteW(nullptr, L"open", utf8_to_wide(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                    return 0;
                }
                if (PtInRect(&g_app.cards[i].send_btn, pt)) {
                    pick_and_send_files(hwnd, peers_copy[i]);
                    return 0;
                }
                if (PtInRect(&g_app.cards[i].card_rect, pt)) {
                    {
                        std::lock_guard<std::mutex> lk(g_app.mu);
                        g_app.selected_index = static_cast<int>(i);
                    }
                    InvalidateRect(hwnd, nullptr, FALSE);
                    return 0;
                }
            }
            if (PtInRect(&g_app.drop_zone, pt) && !peers_copy.empty()) {
                int sel = 0;
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    sel = std::clamp(g_app.selected_index, 0, static_cast<int>(peers_copy.size()) - 1);
                }
                pick_and_send_files(hwnd, peers_copy[sel]);
                return 0;
            }
            return 0;
        }

        case WM_DROPFILES: {
            HDROP hdrop = reinterpret_cast<HDROP>(wp);
            POINT drop_pt{};
            DragQueryPoint(hdrop, &drop_pt);

            UINT count = DragQueryFileW(hdrop, 0xFFFFFFFFu, nullptr, 0);
            std::vector<std::wstring> dropped_paths;
            for (UINT i = 0; i < count; ++i) {
                UINT chars = DragQueryFileW(hdrop, i, nullptr, 0);
                if (chars == 0) continue;
                std::wstring path(chars, L'\0');
                DragQueryFileW(hdrop, i, path.data(), chars + 1);
                dropped_paths.push_back(std::move(path));
            }
            DragFinish(hdrop);
            if (dropped_paths.empty()) return 0;

            TrayPeer target;
            bool have_target = false;
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                int target_idx = g_app.selected_index;
                for (size_t i = 0; i < g_app.cards.size() && i < g_app.peers.size(); ++i) {
                    if (PtInRect(&g_app.cards[i].card_rect, drop_pt)) {
                        target_idx = static_cast<int>(i);
                        g_app.selected_index = target_idx;
                        break;
                    }
                }
                if (target_idx >= 0 && target_idx < static_cast<int>(g_app.peers.size())) {
                    target = g_app.peers[target_idx];
                    have_target = true;
                } else {
                    g_app.status_text = "No target StarNet device found yet — wait for peer discovery.";
                }
            }

            if (have_target) {
                start_upload_files_to_peer(target, std::move(dropped_paths));
            } else {
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }

        case WM_STARNET_TRAY: {
            if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) {
                toggle_flyout(hwnd);
            } else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
                std::wstring header_line;
                bool is_pinned = true;
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    header_line = utf8_to_wide("StarNet (" + g_app.wan_name + ": " + g_app.wan_ip + ")");
                    is_pinned = g_app.pinned;
                }

                HMENU menu = CreatePopupMenu();
                AppendMenuW(menu, MF_STRING | MF_DISABLED, 0, header_line.c_str());
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_FLYOUT, L"Devices & Drag-Drop Flyout");
                AppendMenuW(menu, MF_STRING, ID_TRAY_TAB_NETWORK, L"Network & Wi-Fi Status");
                AppendMenuW(menu, MF_STRING, ID_TRAY_TAB_INFO, L"Stack Info & DHCP Leases");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_SHARE, L"Open Local Shared Folder");
                AppendMenuW(menu, MF_STRING, ID_TRAY_COPY_IP, L"Copy Local IPv4 Address");
                AppendMenuW(menu, MF_STRING, ID_TRAY_CLIP_SYNC, L"Sync Clipboard to LAN Mesh");
                AppendMenuW(menu, MF_STRING, ID_TRAY_RECONCILE, L"Reconcile ICS & Peripherals");
                AppendMenuW(menu, MF_STRING | (is_pinned ? MF_CHECKED : 0), ID_TRAY_TOGGLE_PIN, L"Keep Flyout Pinned");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, L"Exit StarNet Taskbar");

                POINT cur{};
                GetCursorPos(&cur);
                SetForegroundWindow(hwnd);
                UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_BOTTOMALIGN | TPM_RIGHTALIGN,
                                          cur.x, cur.y, 0, hwnd, nullptr);
                DestroyMenu(menu);

                if (cmd == ID_TRAY_OPEN_FLYOUT) {
                    FlyoutTab t = FlyoutTab::Devices;
                    toggle_flyout(hwnd, true, &t);
                } else if (cmd == ID_TRAY_TAB_NETWORK) {
                    FlyoutTab t = FlyoutTab::Network;
                    toggle_flyout(hwnd, true, &t);
                    std::thread([]() { poll_state_once(true); }).detach();
                } else if (cmd == ID_TRAY_TAB_INFO) {
                    FlyoutTab t = FlyoutTab::Info;
                    toggle_flyout(hwnd, true, &t);
                } else if (cmd == ID_TRAY_OPEN_SHARE) {
                    open_local_share_folder();
                } else if (cmd == ID_TRAY_COPY_IP) {
                    std::string ip;
                    { std::lock_guard<std::mutex> lk(g_app.mu); ip = g_app.wan_ip; }
                    set_win32_clipboard_text(ip);
                    show_tray_balloon(L"StarNet", utf8_to_wide("Copied IP: " + ip));
                } else if (cmd == ID_TRAY_CLIP_SYNC) {
                    sync_clipboard_with_selected_peer();
                } else if (cmd == ID_TRAY_RECONCILE) {
                    std::thread([]() {
                        starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "reconcile");
                        poll_state_once(true);
                    }).detach();
                } else if (cmd == ID_TRAY_TOGGLE_PIN) {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    g_app.pinned = !g_app.pinned;
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else if (cmd == ID_TRAY_EXIT) {
                    DestroyWindow(hwnd);
                }
            }
            return 0;
        }

        case WM_CLOSE:
            ShowWindow(hwnd, SW_HIDE);
            return 0;

        case WM_DESTROY:
            KillTimer(hwnd, TIMER_POLL_STATE);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int WINAPI WinMain(HINSTANCE hinst, HINSTANCE, LPSTR cmdline, int) {
    HANDLE single_mutex = CreateMutexW(nullptr, TRUE, L"Local\\StarNetTraySingleInstance");
    if (single_mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(L"StarNetFlyoutClass", nullptr);
        if (existing) {
            ShowWindow(existing, SW_SHOW);
            SetForegroundWindow(existing);
        }
        CloseHandle(single_mutex);
        return 0;
    }

    starnet::SocketRuntime::init();
    g_app.cfg = starnet::Config::load_default();
    g_app.hal = starnet::create_platform_net_hal();
    g_app.wm_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");

    starnet::DiscoveryConfig dcfg;
    dcfg.node_name = g_app.cfg.node_name + "-tray";
    dcfg.domain = g_app.cfg.domain;
    dcfg.discovery_port = g_app.cfg.discovery_port;
    dcfg.enable_mdns = false;
    g_app.fallback_discovery.configure(dcfg);
    g_app.fallback_discovery.start();

    // Load embedded multi-resolution StarNet icon resource (ID 101)
    HICON res_small = static_cast<HICON>(LoadImageW(hinst, MAKEINTRESOURCEW(101), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    HICON res_large = static_cast<HICON>(LoadImageW(hinst, MAKEINTRESOURCEW(101), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
    g_app.icon_online = res_small ? res_small : create_fallback_starnet_icon(RGB(74, 222, 128));
    g_app.icon_standby = res_small ? res_small : create_fallback_starnet_icon(RGB(250, 204, 21));
    g_app.icon_large = res_large ? res_large : g_app.icon_online;

#ifdef STARNET_WINXP
    const wchar_t* ui_font = L"Tahoma";
#else
    const wchar_t* ui_font = L"Segoe UI";
#endif

    g_app.font_title   = CreateFontW(20, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, ui_font);
    g_app.font_bold    = CreateFontW(15, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, ui_font);
    g_app.font_regular = CreateFontW(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, ui_font);
    g_app.font_small   = CreateFontW(12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, ui_font);
    g_app.font_mono    = CreateFontW(12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas");

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = flyout_wnd_proc;
    wc.hInstance = hinst;
    wc.hIcon = g_app.icon_large;
    wc.hIconSm = g_app.icon_online;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"StarNetFlyoutClass";
    RegisterClassExW(&wc);

    // Show in taskbar when --taskbar is passed, or float cleanly as taskbar notification flyout by default
    bool show_taskbar_btn = (cmdline && std::strstr(cmdline, "--taskbar") != nullptr);
    DWORD ex_style = WS_EX_TOPMOST | WS_EX_ACCEPTFILES | (show_taskbar_btn ? WS_EX_APPWINDOW : WS_EX_TOOLWINDOW);

    g_app.hwnd = CreateWindowExW(
        ex_style,
        L"StarNetFlyoutClass",
        L"StarNet Network & Device Flyout",
        WS_POPUP,
        0, 0, FLYOUT_W, FLYOUT_H,
        nullptr, nullptr, hinst, nullptr);

    add_or_update_tray_icon(NIM_ADD);

    std::thread([]() { poll_state_once(true); }).detach();

    bool start_minimized = (cmdline && std::strstr(cmdline, "--minimized") != nullptr);
    if (!start_minimized) {
        toggle_flyout(g_app.hwnd, true);
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    NOTIFYICONDATAW nid{};
    nid.cbSize = NOTIFYICONDATAW_V2_SIZE;
    nid.hWnd = g_app.hwnd;
    nid.uID = 1;
    Shell_NotifyIconW(NIM_DELETE, &nid);

    g_app.fallback_discovery.stop();
    if (g_app.font_title) DeleteObject(g_app.font_title);
    if (g_app.font_bold) DeleteObject(g_app.font_bold);
    if (g_app.font_regular) DeleteObject(g_app.font_regular);
    if (g_app.font_small) DeleteObject(g_app.font_small);
    if (g_app.font_mono) DeleteObject(g_app.font_mono);
    starnet::SocketRuntime::shutdown();
    if (single_mutex) CloseHandle(single_mutex);
    return 0;
}
