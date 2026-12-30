#include "starnet/config.hpp"
#include "starnet/discovery_engine.hpp"
#include "starnet/dll_swap_manager.hpp"
#include "starnet/file_share_engine.hpp"
#include "starnet/ipc_control.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/qr_code.hpp"
#include "starnet/service_host.hpp"
#include "starnet/socket_util.hpp"
#include "starnet/types.h"
#include "starnet/wifi_80211_protocol.hpp"

#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <deque>
#include <fstream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr UINT WM_STARNET_TRAY      = WM_APP + 1;
constexpr UINT WM_STARNET_WIFI_TRAY = WM_APP + 2;
constexpr UINT WM_STARNET_REFRESHED = WM_APP + 3;
constexpr UINT WM_STARNET_PROGRESS  = WM_APP + 4;
constexpr UINT WM_STARNET_EDIT_OK   = WM_APP + 5;
constexpr UINT WM_STARNET_EDIT_ESC     = WM_APP + 6;
constexpr UINT WM_STARNET_SHOW_DROP_QR = WM_APP + 7;
#ifndef WM_CLIPBOARDUPDATE
constexpr UINT WM_CLIPBOARDUPDATE   = 0x031D;
#endif

constexpr UINT ID_TRAY_OPEN_WIFI    = 1000;
constexpr UINT ID_TRAY_OPEN_DEVICES = 1001;
constexpr UINT ID_TRAY_OPEN_ADAPTER = 1002;
constexpr UINT ID_TRAY_OPEN_STACK   = 1003;
constexpr UINT ID_TRAY_OPEN_DLLS    = 1022;
constexpr UINT ID_TRAY_EXPLORER_NET = 1023;
constexpr UINT ID_TRAY_ADBLOCK      = 1024;
constexpr UINT ID_TRAY_OPEN_SHARE   = 1004;
constexpr UINT ID_TRAY_COPY_IP      = 1005;
constexpr UINT ID_TRAY_CLIP_SYNC    = 1006;
constexpr UINT ID_TRAY_AUTO_CLIP    = 1007;
constexpr UINT ID_TRAY_WIFI_SCAN    = 1008;
constexpr UINT ID_TRAY_WIFI_HIDDEN  = 1009;
constexpr UINT ID_TRAY_WIFI_DISCONN = 1010;
constexpr UINT ID_TRAY_WIFI_QR      = 1011;
constexpr UINT ID_TRAY_WIFI_RESCUE  = 1012;
constexpr UINT ID_TRAY_WIFI_HARDEN  = 1013;
constexpr UINT ID_TRAY_HOTSPOT      = 1014;
constexpr UINT ID_TRAY_DNS_CF       = 1015;
constexpr UINT ID_TRAY_DNS_Q9       = 1016;
constexpr UINT ID_TRAY_DNS_AUTO     = 1017;
constexpr UINT ID_TRAY_NET_RESET    = 1018;
constexpr UINT ID_TRAY_RECONCILE    = 1019;
constexpr UINT ID_TRAY_TOGGLE_PIN   = 1020;
constexpr UINT ID_TRAY_EXIT         = 1021;
constexpr UINT ID_TRAY_WIFI_DIRECT  = 1030;
constexpr UINT ID_TRAY_WIFI_TAKEOVER= 1031;
constexpr UINT ID_TRAY_TOGGLE_PILL  = 1032;
constexpr UINT ID_TRAY_ELEVATE      = 1033;
constexpr UINT ID_TRAY_OPEN_WEBUI   = 1034;
constexpr UINT ID_TRAY_CYCLE_THEME  = 1035;
constexpr UINT ID_TRAY_HW_TEST      = 1036;
constexpr UINT ID_TRAY_SUPPORT_BUNDLE = 1037;

constexpr UINT IDC_INLINE_SSID      = 2001;
constexpr UINT IDC_INLINE_PASS      = 2002;

constexpr UINT_PTR TIMER_POLL_STATE = 1;
constexpr int HOTKEY_WIFI_FLYOUT    = 0x5746; // Ctrl+Alt+W

// Base 96-DPI design metrics (scaled dynamically via S(px) for Per-Monitor DPI!)
constexpr int BASE_FLYOUT_W = 420;
constexpr int BASE_FLYOUT_H = 612;
constexpr int BASE_HEADER_H = 82;
constexpr int BASE_TABBAR_H = 34;
constexpr int BASE_CARD_H   = 74;
constexpr int BASE_CARD_GAP = 8;
constexpr int BASE_FOOTER_H = 92;

enum class FlyoutTab {
    Wifi     = 0,
    Devices  = 1,
    Adapters = 2,
    Stack    = 3,
    Dlls     = 4
};

constexpr const char* kManagedDllNames[4] = {
    "wlanapi.dll",
    "dnsapi.dll",
    "iphlpapi.dll",
    "ws2_32.dll"
};

struct TrayPeer {
    std::string id;
    std::string name;
    std::string domain;
    std::string ip;
    std::string mac;
    std::string vendor;
    std::string device_type = "StarNet";
    std::string protocol = "starnet"; // "starnet", "localsend", "web-drop", "mdns", "arp", "qr-any"
    bool can_direct_push = true;
    uint16_t fs_port = STARNET_FILESHARE_PORT;
    uint16_t periph_port = STARNET_PERIPHERAL_PORT;
    size_t share_count = 0;
    size_t device_count = 0;
};

struct CardLayout {
    RECT card_rect{};
    RECT wake_btn{};
    RECT mount_btn{};
    RECT browse_btn{};
    RECT send_btn{};
};

struct DllRowLayout {
    RECT row_rect{};
    RECT action_btn{};
};

struct WifiRowLayout {
    size_t wifi_index = 0;
    RECT row_rect{};
    RECT header_rect{};
    RECT primary_btn{};       // Connect / Disconnect
    RECT aux_btn{};           // QR / Forget / Enter New Key
    RECT aux2_btn{};          // Secondary Forget when connected or saved
    RECT show_btn{};          // Show/Hide password toggle
    RECT cancel_btn{};        // Cancel inline entry
    RECT pref_autoconn_btn{}; // Per-network Auto-Connect toggle
    RECT pref_randmac_btn{};  // Per-network Random MAC toggle
    RECT pref_metered_btn{};  // Per-network Metered toggle
    RECT pass_edit_rc{};
    bool expanded = false;
    bool has_password_input = false;
};

struct AppState {
    HWND hwnd = nullptr;
    HWND pill_hwnd = nullptr; // Zero-Explorer always-reachable floating Wi-Fi pill
    HWND edit_ssid = nullptr;
    HWND edit_pass = nullptr;
    WNDPROC orig_edit_ssid_proc = nullptr;
    WNDPROC orig_edit_pass_proc = nullptr;
    HBRUSH edit_bg_brush = nullptr;

    UINT wm_taskbar_created = 0;
    UINT wm_open_wifi_flyout = 0;
    int dpi = 96;
    bool pill_visible = false;
    bool pill_dragging = false;
    POINT pill_drag_offset{};
    POINT pill_down_screen{};

    HICON icon_online = nullptr;
    HICON icon_standby = nullptr;
    HICON icon_large = nullptr;
    HICON icon_wifi_current = nullptr;
    int last_wifi_icon_key = -999;

    HFONT font_title = nullptr;
    HFONT font_bold = nullptr;
    HFONT font_regular = nullptr;
    HFONT font_small = nullptr;
    HFONT font_mono = nullptr;

    starnet::Config cfg;
    std::unique_ptr<starnet::INetHal> hal;
    starnet::DiscoveryEngine fallback_discovery;

    std::mutex mu;
    FlyoutTab active_tab = FlyoutTab::Wifi;
    bool pinned = false; // Auto-dismisses like Win11 taskbar flyout unless user pins it!
    bool dialog_open = false;
    bool auto_clipboard_sync = false;
    std::string last_synced_clip;

    // Live telemetry & sparkline history
    bool daemon_connected = false;
    std::string wan_name = "Offline";
    std::string wan_guid;
    std::string wan_ip = "0.0.0.0";
    std::string wan_ipv6;
    double rx_kbps = 0.0;
    double tx_kbps = 0.0;
    std::deque<double> rx_history;
    std::deque<double> tx_history;
    std::deque<uint32_t> signal_history;
    std::deque<int> ping_history;
    int last_ping_ms = -1;
    int ping_poll_tick = 0;
    std::string security_alert_text;
    bool light_theme = false;
    uint64_t prev_rx_bytes = 0;
    uint64_t prev_tx_bytes = 0;
    std::chrono::steady_clock::time_point prev_sample_time{};
    bool has_prev_sample = false;

    std::vector<starnet::NetworkInterface> interfaces;
    std::vector<starnet::WifiNetwork> wifi_networks;
    std::string wifi_diag_alert;
    std::string captive_portal_url;
    std::string wifi_engine_mode = "auto"; // "auto", "direct", "wlanapi"
    bool ndis_direct_ready = false;
    bool wifi_hardened = false;
    bool wifi_scanning = false;
    bool wifi_show_channels = false;
    int wifi_scroll = 0;
    int kb_wifi_index = -1;

    // Inline Wi-Fi Connect state (Win11-style expandable card inside taskbar flyout!)
    std::string expanded_ssid;
    bool expanded_force_key = false;
    bool joining_hidden = false;
    bool show_password = false;

    std::vector<TrayPeer> peers;
    std::vector<std::string> status_lines;
    std::vector<std::string> lease_lines;
    bool hotspot_active = false;
    bool adblock_enabled = false;
    bool dll_swapped[4]{false, false, false, false};

    int selected_index = 0;
    int hover_index = -1;
    int hover_wifi_index = -1;
    std::string status_text = "Click any Wi-Fi network (Up/Down/Enter or Ctrl+Alt+W anytime)";
    int progress_pct = 0;
    bool transferring = false;
    std::string pending_qr_title;
    std::string pending_qr_url;
    std::atomic<bool> polling{false};

    // Hit-test rectangles
    RECT btn_pin{};
    RECT btn_refresh{};
    RECT btn_local_share{};
    RECT btn_close{};
    RECT tab_rects[5]{};
    RECT btn_clipboard{};
    RECT btn_auto_clip{};
    RECT btn_wifi_mode{};
    RECT btn_wifi_channels{};
    RECT btn_wifi_scan{};
    RECT btn_wifi_hidden{};
    RECT btn_captive_open{};
    RECT btn_wifi_rescue{};
    RECT btn_wifi_rescue_bar{};
    RECT btn_wifi_harden{};
    RECT btn_hotspot{};
    RECT btn_hidden_connect{};
    RECT btn_hidden_cancel{};
    RECT btn_hidden_show{};
    RECT btn_dns_cf{};
    RECT btn_dns_q9{};
    RECT btn_dns_auto{};
    RECT btn_copy_ip{};
    RECT btn_reconcile{};
    RECT btn_net_reset{};
    RECT btn_console{};
    RECT btn_adblock_toggle{};
    RECT btn_explorer_net{};
    RECT btn_dll_restore_all{};
    DllRowLayout dll_rows[4]{};
    RECT drop_zone{};
    std::vector<CardLayout> cards;
    std::vector<WifiRowLayout> wifi_rows;
};

AppState g_app;

int S(int px) {
    return MulDiv(px, g_app.dpi, 96);
}

void enable_dpi_awareness() {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (!u32) return;
    typedef BOOL (WINAPI *SetCtxFn)(HANDLE);
    FARPROC p_ctx = GetProcAddress(u32, "SetProcessDpiAwarenessContext");
    if (p_ctx) {
        SetCtxFn fn = nullptr;
        std::memcpy(&fn, &p_ctx, sizeof(fn));
        if (fn(reinterpret_cast<HANDLE>(static_cast<intptr_t>(-4)))) return;
    }
    typedef BOOL (WINAPI *SetAwareFn)(void);
    FARPROC p_aw = GetProcAddress(u32, "SetProcessDPIAware");
    if (p_aw) {
        SetAwareFn fn = nullptr;
        std::memcpy(&fn, &p_aw, sizeof(fn));
        fn();
    }
}

int query_window_dpi(HWND hwnd) {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (u32 && hwnd) {
        typedef UINT (WINAPI *GetDpiFn)(HWND);
        FARPROC p = GetProcAddress(u32, "GetDpiForWindow");
        if (p) {
            GetDpiFn fn = nullptr;
            std::memcpy(&fn, &p, sizeof(fn));
            UINT d = fn(hwnd);
            if (d >= 96) return static_cast<int>(d);
        }
    }
    HDC dc = GetDC(nullptr);
    int d = dc ? GetDeviceCaps(dc, LOGPIXELSX) : 96;
    if (dc) ReleaseDC(nullptr, dc);
    return (d >= 96) ? d : 96;
}

void register_clipboard_listener(HWND hwnd) {
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (!u32) return;
    typedef BOOL (WINAPI *AddClipFn)(HWND);
    FARPROC p = GetProcAddress(u32, "AddClipboardFormatListener");
    if (p) {
        AddClipFn fn = nullptr;
        std::memcpy(&fn, &p, sizeof(fn));
        fn(hwnd);
    }
}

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
    if (kbps >= 1024.0) std::snprintf(buf, sizeof(buf), "%.1f MB/s", kbps / 1024.0);
    else if (kbps >= 1.0) std::snprintf(buf, sizeof(buf), "%.0f KB/s", kbps);
    else std::snprintf(buf, sizeof(buf), "0 KB/s");
    return std::string(buf);
}

std::string format_bytes_short(uint64_t b) {
    char buf[32];
    if (b >= 1024ull * 1024ull * 1024ull)
        std::snprintf(buf, sizeof(buf), "%.2f GB", static_cast<double>(b) / (1024.0 * 1024.0 * 1024.0));
    else if (b >= 1024ull * 1024ull)
        std::snprintf(buf, sizeof(buf), "%.1f MB", static_cast<double>(b) / (1024.0 * 1024.0));
    else if (b >= 1024ull)
        std::snprintf(buf, sizeof(buf), "%.0f KB", static_cast<double>(b) / 1024.0);
    else
        std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(b));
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

// ============================================================================
// Crisp Anti-Aliased 32-bit ARGB Wi-Fi Signal Taskbar Icon (Pure GDI, XP-Win11)
// ============================================================================

HICON create_wifi_signal_icon(int lit_arcs, bool connected, bool fault) {
    const int sz = 32;
    BITMAPV5HEADER bi{};
    bi.bV5Size = sizeof(bi);
    bi.bV5Width = sz;
    bi.bV5Height = -sz; // top-down
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask   = 0x00FF0000u;
    bi.bV5GreenMask = 0x0000FF00u;
    bi.bV5BlueMask  = 0x000000FFu;
    bi.bV5AlphaMask = 0xFF000000u;

    void* bits = nullptr;
    HDC screen_dc = GetDC(nullptr);
    HBITMAP color_bmp = CreateDIBSection(screen_dc, reinterpret_cast<BITMAPINFO*>(&bi), DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, screen_dc);
    if (!color_bmp || !bits) {
        if (color_bmp) DeleteObject(color_bmp);
        return LoadIconW(nullptr, IDI_APPLICATION);
    }

    auto* px = static_cast<uint32_t*>(bits);
    std::memset(px, 0, static_cast<size_t>(sz * sz) * sizeof(uint32_t));

    auto blend_px = [&](int x, int y, uint8_t r, uint8_t g, uint8_t b, double alpha) {
        if (x < 0 || y < 0 || x >= sz || y >= sz || alpha <= 0.0) return;
        uint8_t a = static_cast<uint8_t>(std::clamp(alpha, 0.0, 1.0) * 255.0);
        // Premultiplied BGRA
        uint8_t pr = static_cast<uint8_t>((r * a) / 255);
        uint8_t pg = static_cast<uint8_t>((g * a) / 255);
        uint8_t pb = static_cast<uint8_t>((b * a) / 255);
        px[y * sz + x] = (static_cast<uint32_t>(a) << 24) |
                         (static_cast<uint32_t>(pr) << 16) |
                         (static_cast<uint32_t>(pg) << 8) | pb;
    };

    const double cx = 15.5;
    const double cy = 24.5;
    const double radii[3] = {7.2, 12.6, 18.0};

    for (int y = 0; y < sz; ++y) {
        for (int x = 0; x < sz; ++x) {
            double dx = static_cast<double>(x) - cx;
            double dy = static_cast<double>(y) - cy;
            double dist = std::sqrt(dx * dx + dy * dy);

            // Bottom Wi-Fi dot
            if (dist <= 3.1) {
                double cov = std::clamp(3.1 - dist, 0.0, 1.0);
                if (fault) blend_px(x, y, 251, 146, 60, cov);
                else if (connected) blend_px(x, y, 96, 205, 255, cov);
                else blend_px(x, y, 160, 178, 204, cov * 0.9);
                continue;
            }

            // Upper 96-degree fan for the 3 concentric Wi-Fi arcs
            if (dy < 0.0 && std::abs(dx) <= -dy * 1.12) {
                for (int a = 0; a < 3; ++a) {
                    double d_ring = std::abs(dist - radii[a]);
                    if (d_ring < 1.95) {
                        double cov = std::clamp(1.95 - d_ring, 0.0, 1.0);
                        bool is_lit = connected && (a < lit_arcs);
                        if (fault) {
                            blend_px(x, y, 245, 158, 11, cov * 0.92);
                        } else if (is_lit) {
                            blend_px(x, y, 96, 205, 255, cov);
                        } else {
                            blend_px(x, y, 148, 168, 198, cov * 0.42);
                        }
                    }
                }
            }

            // Amber/Red alert badge dot in bottom-right when Win11 Wi-Fi bug detected!
            if (fault) {
                double bdx = static_cast<double>(x) - 25.0;
                double bdy = static_cast<double>(y) - 24.0;
                double bd = std::sqrt(bdx * bdx + bdy * bdy);
                if (bd <= 5.5) {
                    double cov = std::clamp(5.5 - bd, 0.0, 1.0);
                    blend_px(x, y, 239, 68, 68, cov);
                }
            }
        }
    }

    HBITMAP mask_bmp = CreateBitmap(sz, sz, 1, 1, nullptr);
    ICONINFO ii{};
    ii.fIcon = TRUE;
    ii.hbmMask = mask_bmp;
    ii.hbmColor = color_bmp;
    HICON icon = CreateIconIndirect(&ii);
    DeleteObject(color_bmp);
    DeleteObject(mask_bmp);
    return icon ? icon : LoadIconW(nullptr, IDI_APPLICATION);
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

void add_or_update_tray_icons(DWORD action) {
    if (!g_app.hwnd) return;
    std::wstring main_tip;
    std::wstring wifi_tip;
    bool online = false;
    bool wifi_conn = false;
    bool wifi_fault = false;
    int wifi_arcs = 0;
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        online = g_app.daemon_connected || (g_app.wan_ip != "0.0.0.0");
        std::ostringstream oss;
        oss << "StarNet v" << STARNET_VERSION_STR << " - " << g_app.wan_name << " (" << g_app.wan_ip << ")\n"
            << "Peers: " << g_app.peers.size()
            << " | Down " << format_rate(g_app.rx_kbps)
            << " Up " << format_rate(g_app.tx_kbps);
        main_tip = utf8_to_wide(oss.str());

        wifi_fault = !g_app.wifi_diag_alert.empty();
        std::string conn_ssid, conn_band;
        uint32_t conn_sig = 0;
        for (const auto& wn : g_app.wifi_networks) {
            if (wn.connected) {
                wifi_conn = true;
                conn_ssid = wn.ssid;
                conn_sig = wn.signal_quality;
                conn_band = wn.band;
                break;
            }
        }
        if (wifi_conn) {
            wifi_arcs = (conn_sig >= 75) ? 3 : (conn_sig >= 40 ? 2 : 1);
            std::ostringstream wos;
            wos << "StarNet Wi-Fi: " << conn_ssid << " (" << conn_sig << "%"
                << (conn_band.empty() ? "" : (" " + conn_band)) << ")\n"
                << "IP: " << g_app.wan_ip << " - Click to connect/switch Wi-Fi";
            wifi_tip = utf8_to_wide(wos.str());
        } else if (wifi_fault) {
            wifi_tip = L"StarNet Wi-Fi: Win11 Wi-Fi Bug Detected!\nClick to Revive & Connect Wi-Fi";
        } else {
            std::ostringstream wos;
            wos << "StarNet Wi-Fi: Not connected (" << g_app.wifi_networks.size() << " networks)\n"
                << "Click to open Wi-Fi flyout";
            wifi_tip = utf8_to_wide(wos.str());
        }
    }

    // 1. Main StarNet Taskbar Icon (uID = 1) — self-healing if Explorer restarted or dropped it
    NOTIFYICONDATAW nid{};
    nid.cbSize = NOTIFYICONDATAW_V2_SIZE;
    nid.hWnd = g_app.hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_STARNET_TRAY;
    nid.hIcon = online ? g_app.icon_online : g_app.icon_standby;
    copy_wstr(nid.szTip, 128, main_tip);
    if (!Shell_NotifyIconW(action, &nid) && action == NIM_MODIFY) {
        Shell_NotifyIconW(NIM_ADD, &nid);
    }

    // 2. Dedicated Wi-Fi Signal Taskbar Icon (uID = 2) — always available even when Win11 hides Wi-Fi!
    int icon_key = (wifi_fault ? 100 : 0) + (wifi_conn ? (10 + wifi_arcs) : 0);
    if (!g_app.icon_wifi_current || icon_key != g_app.last_wifi_icon_key) {
        HICON next_icon = create_wifi_signal_icon(wifi_arcs, wifi_conn, wifi_fault);
        if (g_app.icon_wifi_current) DestroyIcon(g_app.icon_wifi_current);
        g_app.icon_wifi_current = next_icon;
        g_app.last_wifi_icon_key = icon_key;
    }

    NOTIFYICONDATAW wid{};
    wid.cbSize = NOTIFYICONDATAW_V2_SIZE;
    wid.hWnd = g_app.hwnd;
    wid.uID = 2;
    wid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    wid.uCallbackMessage = WM_STARNET_WIFI_TRAY;
    wid.hIcon = g_app.icon_wifi_current;
    copy_wstr(wid.szTip, 128, wifi_tip);
    if (!Shell_NotifyIconW(action, &wid) && action == NIM_MODIFY) {
        Shell_NotifyIconW(NIM_ADD, &wid);
    }

    if (g_app.pill_hwnd && IsWindowVisible(g_app.pill_hwnd)) {
        InvalidateRect(g_app.pill_hwnd, nullptr, FALSE);
    }
}

void show_tray_balloon(const std::wstring& title, const std::wstring& text, UINT icon_id = 2) {
    if (!g_app.hwnd) return;
    NOTIFYICONDATAW nid{};
    nid.cbSize = NOTIFYICONDATAW_V2_SIZE;
    nid.hWnd = g_app.hwnd;
    nid.uID = icon_id;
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

// ============================================================================
// Subclassed Inline EDIT Controls (Enter = Connect, Esc = Collapse, Tab = Next)
// ============================================================================

LRESULT CALLBACK inline_edit_subclass_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    bool is_ssid = (hwnd == g_app.edit_ssid);
    WNDPROC orig = is_ssid ? g_app.orig_edit_ssid_proc : g_app.orig_edit_pass_proc;
    if (msg == WM_KEYDOWN) {
        if (wp == VK_RETURN) {
            PostMessageW(g_app.hwnd, WM_STARNET_EDIT_OK, 0, 0);
            return 0;
        }
        if (wp == VK_ESCAPE) {
            PostMessageW(g_app.hwnd, WM_STARNET_EDIT_ESC, 0, 0);
            return 0;
        }
        if (wp == VK_TAB && g_app.edit_ssid && g_app.edit_pass && IsWindowVisible(g_app.edit_ssid)) {
            SetFocus(is_ssid ? g_app.edit_pass : g_app.edit_ssid);
            return 0;
        }
    }
    if (msg == WM_CHAR && (wp == '\r' || wp == '\n' || wp == '\t' || wp == 27)) {
        return 0; // Suppress system beep on Enter/Esc/Tab
    }
    return CallWindowProcW(orig, hwnd, msg, wp, lp);
}

void hide_inline_inputs() {
    if (g_app.edit_ssid && IsWindowVisible(g_app.edit_ssid)) ShowWindow(g_app.edit_ssid, SW_HIDE);
    if (g_app.edit_pass && IsWindowVisible(g_app.edit_pass)) ShowWindow(g_app.edit_pass, SW_HIDE);
}

void collapse_inline_wifi_editor() {
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.expanded_ssid.clear();
        g_app.expanded_force_key = false;
        g_app.joining_hidden = false;
        g_app.show_password = false;
    }
    if (g_app.edit_ssid) SetWindowTextW(g_app.edit_ssid, L"");
    if (g_app.edit_pass) {
        SetWindowTextW(g_app.edit_pass, L"");
        SendMessageW(g_app.edit_pass, EM_SETPASSWORDCHAR, L'*', 0);
    }
    hide_inline_inputs();
}

// ============================================================================
// Native Win32 GDI Wi-Fi QR Code Popup Window (Scannable by phones!)
// ============================================================================

struct QrPopupData {
    std::string ssid;
    starnet::QrMatrix qr;
};

LRESULT CALLBACK qr_popup_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* d = reinterpret_cast<QrPopupData*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
            return 0;
        }
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT cr{};
            GetClientRect(hwnd, &cr);
            HBRUSH wbr = CreateSolidBrush(RGB(255, 255, 255));
            FillRect(hdc, &cr, wbr);
            DeleteObject(wbr);

            if (d && !d->qr.empty()) {
                int pad = S(22);
                int avail = std::min(cr.right - cr.left, cr.bottom - cr.top - S(40)) - pad * 2;
                int cell = std::max(2, avail / (d->qr.size + 4));
                int total_px = cell * d->qr.size;
                int ox = (cr.right - total_px) / 2;
                int oy = S(14) + ((cr.bottom - S(44) - total_px) / 2);

                HBRUSH blk = CreateSolidBrush(RGB(12, 16, 24));
                for (int y = 0; y < d->qr.size; ++y) {
                    for (int x = 0; x < d->qr.size; ++x) {
                        if (d->qr.get(x, y)) {
                            RECT r{ox + x * cell, oy + y * cell, ox + (x + 1) * cell, oy + (y + 1) * cell};
                            FillRect(hdc, &r, blk);
                        }
                    }
                }
                DeleteObject(blk);

                SetBkMode(hdc, TRANSPARENT);
                SetTextColor(hdc, RGB(24, 34, 52));
                SelectObject(hdc, g_app.font_bold);
                RECT tr{S(10), cr.bottom - S(34), cr.right - S(10), cr.bottom - S(8)};
                std::wstring lbl = L"Scan to join: " + utf8_to_wide(d->ssid);
                DrawTextW(hdc, lbl.c_str(), -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            }
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_LBUTTONDOWN:
        case WM_KEYDOWN:
            DestroyWindow(hwnd);
            return 0;
        case WM_NCDESTROY:
            delete d;
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

void show_wifi_qr_popup(HWND owner, const std::string& ssid, const std::string& payload) {
    static bool s_reg = false;
    if (!s_reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = qr_popup_proc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.lpszClassName = L"StarNetQrPopupClass";
        RegisterClassExW(&wc);
        s_reg = true;
    }
    auto* data = new QrPopupData();
    data->ssid = ssid;
    data->qr = starnet::QrCode::encode_text(payload);
    if (data->qr.empty()) {
        delete data;
        return;
    }
    RECT rc{};
    GetWindowRect(owner, &rc);
    int w = S(300), h = S(340);
    int x = rc.left + ((rc.right - rc.left) - w) / 2;
    int y = rc.top + ((rc.bottom - rc.top) - h) / 2;
    CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"StarNetQrPopupClass",
                    L"StarNet Wi-Fi QR Code", WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                    x, y, w, h, owner, nullptr, GetModuleHandleW(nullptr), data);
}

// ============================================================================
// Smart Taskbar-Edge Flyout Positioning (Multi-Monitor + Any Taskbar Edge)
// ============================================================================

void position_flyout_near_tray(HWND hwnd, bool use_cursor_monitor = true) {
    POINT cur{};
    GetCursorPos(&cur);

    RECT work{};
    MONITORINFO mi{};
    mi.cbSize = sizeof(mi);
    HMONITOR mon = use_cursor_monitor ? MonitorFromPoint(cur, MONITOR_DEFAULTTONEAREST)
                                      : MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY);
    if (mon && GetMonitorInfoW(mon, &mi)) {
        work = mi.rcWork;
    } else {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    }

    int fw = S(BASE_FLYOUT_W);
    int fh = S(BASE_FLYOUT_H);
    int margin = S(10);

    // Anchor horizontally near tray icon (right-aligned for bottom/top taskbar)
    int x = work.right - fw - margin;
    int y = work.bottom - fh - margin;

    if (use_cursor_monitor && mon) {
        // Detect top/left taskbar edges cleanly
        if (mi.rcWork.top > mi.rcMonitor.top) {
            y = work.top + margin; // Top taskbar
        } else if (mi.rcWork.left > mi.rcMonitor.left) {
            x = work.left + margin; // Left taskbar
        } else if (cur.x >= work.left && cur.x <= work.right) {
            // Center-bias toward clicked tray icon while clamping to right edge
            int centered = cur.x - fw / 2;
            if (centered > work.right - fw - margin) centered = work.right - fw - margin;
            if (centered < work.left + margin) centered = work.left + margin;
            x = centered;
        }
    }

    if (x < work.left + margin) x = work.left + margin;
    if (y < work.top + margin) y = work.top + margin;
    if (x + fw > work.right - margin) x = std::max(static_cast<int>(work.left), static_cast<int>(work.right) - fw - margin);
    if (y + fh > work.bottom - margin) y = std::max(static_cast<int>(work.top), static_cast<int>(work.bottom) - fh - margin);

    SetWindowPos(hwnd, HWND_TOPMOST, x, y, fw, fh, SWP_NOACTIVATE);
}

void open_or_toggle_flyout(HWND hwnd, bool force_show, FlyoutTab* select_tab, bool near_cursor = true) {
    bool tab_changed = false;
    if (select_tab) {
        std::lock_guard<std::mutex> lk(g_app.mu);
        if (g_app.active_tab != *select_tab) {
            g_app.active_tab = *select_tab;
            tab_changed = true;
        }
    }
    if (tab_changed) {
        hide_inline_inputs();
    }
    if (IsWindowVisible(hwnd) && !force_show && !tab_changed) {
        hide_inline_inputs();
        ShowWindow(hwnd, SW_HIDE);
    } else {
        position_flyout_near_tray(hwnd, near_cursor);
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        InvalidateRect(hwnd, nullptr, FALSE);
    }
}

void poll_state_once(bool include_wifi) {
    if (g_app.polling.exchange(true)) return;
    if (include_wifi) {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.wifi_scanning = true;
    }

    // 1. Live OS adapters & 64-bit throughput delta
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

    // 2. Poll StarNetService over Named Pipe IPC
    std::vector<TrayPeer> fetched_peers;
    std::vector<std::string> st_lines;
    std::vector<std::string> ls_lines;
    bool connected = false;

    auto lan_resp = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "lan-devices-raw");
    if (lan_resp.has_value()) {
        connected = true;
        for (const auto& line : split_lines(*lan_resp)) {
            std::vector<std::string> parts;
            std::stringstream ss(line);
            std::string item;
            while (std::getline(ss, item, '|')) parts.push_back(item);
            if (parts.size() >= 9) {
                TrayPeer p;
                p.id = parts[0];
                p.name = parts[1];
                p.ip = parts[2];
                p.mac = parts[3];
                p.vendor = parts[4];
                p.device_type = parts[5];
                p.protocol = parts[6];
                try { p.fs_port = static_cast<uint16_t>(std::stoul(parts[7])); } catch (...) {}
                p.can_direct_push = (parts[8] == "1");
                p.domain = (p.protocol == "starnet") ? g_app.cfg.domain : p.device_type;
                fetched_peers.push_back(std::move(p));
            }
        }
        if (auto s = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "status")) st_lines = split_lines(*s);
        if (auto l = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "leases")) ls_lines = split_lines(*l);
    } else {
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
                    p.id = "starnet:" + parts[0];
                    p.name = parts[0];
                    p.domain = parts[1];
                    p.ip = parts[2];
                    p.protocol = "starnet";
                    p.device_type = "StarNet";
                    p.can_direct_push = true;
                    try {
                        p.fs_port = static_cast<uint16_t>(std::stoul(parts[3]));
                        p.periph_port = static_cast<uint16_t>(std::stoul(parts[4]));
                        p.share_count = static_cast<size_t>(std::stoull(parts[5]));
                        p.device_count = static_cast<size_t>(std::stoull(parts[6]));
                    } catch (...) {}
                    if (parts.size() >= 8) p.mac = parts[7];
                    fetched_peers.push_back(std::move(p));
                }
            }
            if (auto s = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "status")) st_lines = split_lines(*s);
            if (auto l = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "leases")) ls_lines = split_lines(*l);
        } else {
            for (const auto& dp : g_app.fallback_discovery.list_peers()) {
                TrayPeer p;
                p.id = "starnet:" + dp.node_id;
                p.name = dp.node_name;
                p.domain = dp.domain;
                p.ip = starnet::format_ipv4(dp.ipv4);
                p.mac = dp.mac;
                p.protocol = "starnet";
                p.device_type = "StarNet";
                p.can_direct_push = true;
                p.fs_port = dp.file_share_port;
                p.periph_port = dp.peripheral_port;
                p.share_count = dp.shares.size();
                p.device_count = dp.devices.size();
                fetched_peers.push_back(std::move(p));
            }
        }
    }
    // Always include a zero-install Instant Drop card so users can drag-and-drop to ANY phone, Mac, or PC via QR!
    {
        TrayPeer any_dev;
        any_dev.id = "*";
        any_dev.name = "Any Phone / Device (QR Drop)";
        any_dev.domain = "Zero-Install";
        any_dev.ip = "http://LAN:" + std::to_string(g_app.cfg.file_share_port) + "/drop";
        any_dev.vendor = "iOS / Android / Mac / PC";
        any_dev.device_type = "Instant Drop";
        any_dev.protocol = "qr-any";
        any_dev.can_direct_push = true;
        any_dev.fs_port = g_app.cfg.file_share_port;
        fetched_peers.push_back(std::move(any_dev));
    }

    // 3. Always keep Wi-Fi list & Win11 diagnostics fresh (via LocalSystem IPC or local Direct 802.11!)
    std::vector<starnet::WifiNetwork> wifi;
    std::string diag_alert;
    std::string engine_mode = g_app.hal ? starnet::wifi_engine_mode_name(g_app.hal->wifi_engine_mode()) : "auto";
    bool direct_ready = false;
    bool hardened = false;
    bool got_via_ipc = false;
    if (connected) {
        std::string wcmd = include_wifi ? "wifi-scan-raw active" : "wifi-scan-raw";
        if (auto wr = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, wcmd)) {
            got_via_ipc = true;
            for (const auto& line : split_lines(*wr)) {
                std::vector<std::string> p;
                std::stringstream ss(line);
                std::string tok;
                while (std::getline(ss, tok, '|')) p.push_back(tok);
                if (p.size() >= 10) {
                    starnet::WifiNetwork w;
                    w.ssid = starnet::ipc_hex_decode(p[0]);
                    try { w.signal_quality = static_cast<uint32_t>(std::stoul(p[1])); } catch (...) {}
                    w.auth = p[2];
                    w.cipher = p[3];
                    w.secured = (p[4] == "1");
                    w.connected = (p[5] == "1");
                    w.has_profile = (p[6] == "1");
                    w.band = p[7];
                    try { w.channel = static_cast<uint32_t>(std::stoul(p[8])); } catch (...) {}
                    w.bssid = p[9];
                    wifi.push_back(std::move(w));
                }
            }
        }
        if (auto dr = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-diag-raw")) {
            for (const auto& line : split_lines(*dr)) {
                std::vector<std::string> p;
                std::stringstream ss(line);
                std::string tok;
                while (std::getline(ss, tok, '|')) p.push_back(tok);
                if (p.size() >= 8) {
                    if (p[5] == "1") hardened = true;
                    if (p.size() >= 9 && p[8] == "1") direct_ready = true;
                    if (p.size() >= 10 && !p[9].empty()) engine_mode = p[9];
                    if (p[7] != "Healthy" && diag_alert.empty()) {
                        diag_alert = p[0] + ": " + p[7];
                    }
                }
            }
        }
    }
    if (!got_via_ipc && g_app.hal) {
        if (include_wifi) g_app.hal->trigger_wifi_scan();
        wifi = g_app.hal->scan_wifi();
        direct_ready = g_app.hal->is_direct_wifi_available();
        engine_mode = starnet::wifi_engine_mode_name(g_app.hal->wifi_engine_mode());
        for (const auto& d : g_app.hal->diagnose_wifi()) {
            if (d.pnp_power_hardened) hardened = true;
            if (d.ndis_direct_available) direct_ready = true;
            if (d.diagnosis != "Healthy" && diag_alert.empty()) {
                diag_alert = d.description + ": " + d.diagnosis;
            }
        }
    }

    // 4. Poll AdBlock status, SecurityGuard alerts, ping RTT & System DLL replacement state
    bool adblock_on = false;
    std::string sec_alert;
    if (connected) {
        if (auto abr = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "adblock-status")) {
            adblock_on = (abr->find("ENABLED") != std::string::npos);
        }
        if (auto sr = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "security-alerts")) {
            if (sr->find("alerts=0") == std::string::npos) {
                auto nl = sr->find('\n');
                if (nl != std::string::npos && nl + 1 < sr->size()) {
                    sec_alert = sr->substr(nl + 1);
                    auto nl2 = sec_alert.find('\n');
                    if (nl2 != std::string::npos) sec_alert.resize(nl2);
                    while (!sec_alert.empty() && sec_alert.front() == ' ') sec_alert.erase(sec_alert.begin());
                }
            }
        }
    }
    int sampled_ping = -2; // -2 = skipped this tick
    if (g_app.hal && primary_wan && (g_app.ping_poll_tick++ % 3 == 0)) {
        uint32_t target = primary_wan->ipv4_gateway ? primary_wan->ipv4_gateway : starnet_ipv4_make(1, 1, 1, 1);
        auto pr = g_app.hal->ping_ipv4(target, 600);
        sampled_ping = pr.success ? static_cast<int>(pr.rtt_ms) : -1;
    }
    bool swapped_flags[4]{false, false, false, false};
    {
        starnet::DllSwapManager swap_mgr;
        auto swaps = swap_mgr.list_swaps();
        for (const auto& r : swaps) {
            std::string lp = r.target_path;
            for (char& c : lp) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            for (int i = 0; i < 4; ++i) {
                if (lp.find(kManagedDllNames[i]) != std::string::npos) swapped_flags[i] = true;
            }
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
                g_app.rx_history.push_back(g_app.rx_kbps);
                g_app.tx_history.push_back(g_app.tx_kbps);
                if (g_app.rx_history.size() > 28) g_app.rx_history.pop_front();
                if (g_app.tx_history.size() > 28) g_app.tx_history.pop_front();
            }
        }
        g_app.prev_rx_bytes = total_rx;
        g_app.prev_tx_bytes = total_tx;
        g_app.prev_sample_time = now;
        g_app.has_prev_sample = true;

        g_app.interfaces = std::move(ifaces);
        uint32_t conn_sig = 0;
        bool wifi_conn_now = false;
        for (const auto& wn : wifi) {
            if (wn.connected) { conn_sig = wn.signal_quality; wifi_conn_now = true; break; }
        }
        g_app.signal_history.push_back(conn_sig);
        if (g_app.signal_history.size() > 28) g_app.signal_history.pop_front();
        if (!wifi_conn_now) g_app.captive_portal_url.clear();
        g_app.wifi_networks = std::move(wifi);
        g_app.wifi_diag_alert = std::move(diag_alert);
        g_app.wifi_engine_mode = std::move(engine_mode);
        g_app.ndis_direct_ready = direct_ready;
        g_app.wifi_hardened = hardened;
        g_app.wifi_scanning = false;
        if (g_app.wifi_scroll >= static_cast<int>(g_app.wifi_networks.size())) g_app.wifi_scroll = 0;
        if (wifi_conn_now && include_wifi && g_app.hal) {
            std::thread([]() {
                if (!g_app.hal) return;
                auto portal = g_app.hal->check_captive_portal();
                std::lock_guard<std::mutex> lk2(g_app.mu);
                g_app.captive_portal_url = portal.value_or("");
                if (g_app.hwnd && IsWindowVisible(g_app.hwnd)) PostMessageW(g_app.hwnd, WM_STARNET_REFRESHED, 0, 0);
            }).detach();
        }

        g_app.daemon_connected = connected;
        g_app.peers = std::move(fetched_peers);
        if (!st_lines.empty()) g_app.status_lines = std::move(st_lines);
        g_app.lease_lines = std::move(ls_lines);
        g_app.adblock_enabled = adblock_on;
        g_app.security_alert_text = std::move(sec_alert);
        if (sampled_ping != -2) {
            g_app.last_ping_ms = sampled_ping;
            g_app.ping_history.push_back(sampled_ping);
            if (g_app.ping_history.size() > 28) g_app.ping_history.pop_front();
        }
        for (int i = 0; i < 4; ++i) g_app.dll_swapped[i] = swapped_flags[i];

        if (primary_wan) {
            g_app.wan_name = primary_wan->friendly_name;
            g_app.wan_guid = primary_wan->name;
            g_app.wan_ip = starnet::format_ipv4(primary_wan->ipv4_addr);
            g_app.wan_ipv6 = primary_wan->ipv6_addr;
        } else {
            g_app.wan_name = "No Uplink";
            g_app.wan_guid.clear();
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

std::wstring tray_exe_dir() {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return L".";
    std::wstring s(buf, n);
    auto pos = s.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L"." : s.substr(0, pos);
}

void open_explorer_network() {
    std::wstring dir = tray_exe_dir();
    std::wstring dll = dir + L"\\starnet_shell_ext.dll";
    // Ensure Shell Namespace Extension is registered in HKCU/HKLM if present alongside tray exe
    if (GetFileAttributesW(dll.c_str()) != INVALID_FILE_ATTRIBUTES) {
        std::wstring reg_args = L"/s \"" + dll + L"\"";
        ShellExecuteW(nullptr, L"open", L"regsvr32.exe", reg_args.c_str(), nullptr, SW_HIDE);
    }
    ShellExecuteW(nullptr, L"open", L"explorer.exe",
                  L"shell:::{7E4A91B2-5C3D-4F88-9A12-3D6E8F0B4C51}", nullptr, SW_SHOWNORMAL);
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.status_text = "Opened StarNet Network in Windows Explorer";
    }
    if (g_app.hwnd) InvalidateRect(g_app.hwnd, nullptr, FALSE);
}

void run_elevated_starnet_cli(const std::wstring& args, const std::string& status_msg) {
    std::wstring cli = tray_exe_dir() + L"\\starnet.exe";
    ShellExecuteW(g_app.hwnd, L"runas", cli.c_str(), args.c_str(), nullptr, SW_SHOWNORMAL);
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.status_text = status_msg;
    }
    if (g_app.hwnd) InvalidateRect(g_app.hwnd, nullptr, FALSE);
    std::thread([]() {
        Sleep(1500);
        poll_state_once(false);
    }).detach();
}

void toggle_adblock_async() {
    std::thread([]() {
        bool cur = false;
        { std::lock_guard<std::mutex> lk(g_app.mu); cur = g_app.adblock_enabled; }
        std::string cmd = cur ? "adblock-off" : "adblock-on";
        auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, cmd);
        {
            std::lock_guard<std::mutex> lk(g_app.mu);
            if (r.has_value()) {
                g_app.adblock_enabled = !cur;
                g_app.status_text = g_app.adblock_enabled ? "DNS Ad/Tracker Blocker ENABLED"
                                                          : "DNS Ad/Tracker Blocker disabled";
            } else {
                g_app.status_text = "Start StarNetService to toggle DNS AdBlocker";
            }
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
        poll_state_once(false);
    }).detach();
}

void mount_peer_share_async(const TrayPeer& peer) {
    std::thread([peer]() {
        std::string url = "http://" + peer.ip + ":" + std::to_string(peer.fs_port) + "/Public";
        std::string err;
        bool ok = starnet::map_network_drive(url, "Z:", &err);
        if (!ok) {
            std::string unc = "\\\\" + peer.ip + "\\Public";
            ok = starnet::map_network_drive(unc, "Z:", &err);
        }
        {
            std::lock_guard<std::mutex> lk(g_app.mu);
            g_app.status_text = ok ? ("Mounted " + peer.name + " as drive Z:")
                                   : ("Mount Z: failed: " + (err.empty() ? "check WebClient/SMB" : err));
        }
        if (ok) ShellExecuteW(nullptr, L"open", L"Z:\\", nullptr, nullptr, SW_SHOWNORMAL);
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
    }).detach();
}

void cycle_wifi_engine_mode_async(const std::string& explicit_mode = "") {
    std::string next_mode = explicit_mode;
    if (next_mode.empty()) {
        std::lock_guard<std::mutex> lk(g_app.mu);
        if (g_app.wifi_engine_mode == "auto") next_mode = "direct";
        else if (g_app.wifi_engine_mode == "direct") next_mode = "wlanapi";
        else next_mode = "auto";
    }
    std::thread([next_mode]() {
        if (g_app.hal) {
            if (next_mode == "direct") g_app.hal->set_wifi_engine_mode(starnet::WifiEngineMode::DirectOnly);
            else if (next_mode == "wlanapi") g_app.hal->set_wifi_engine_mode(starnet::WifiEngineMode::WlanApiFirst);
            else g_app.hal->set_wifi_engine_mode(starnet::WifiEngineMode::Auto);
        }
        starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-mode " + next_mode);
        {
            std::lock_guard<std::mutex> lk(g_app.mu);
            g_app.wifi_engine_mode = next_mode;
            g_app.status_text = (next_mode == "direct")
                ? "Wi-Fi Engine: DIRECT 802.11 (Zero Microsoft WlanSvc / Location / Dhcp)"
                : ((next_mode == "auto") ? "Wi-Fi Engine: BULLETPROOF AUTO (Direct 802.11 + Auto-Fallback)"
                                         : "Wi-Fi Engine: WlanAPI First (with Direct 802.11 Fallback)");
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
        poll_state_once(true);
    }).detach();
}

void trigger_wifi_takeover_async() {
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.status_text = "Taking over Wi-Fi directly (stopping MS WlanSvc -> Direct 802.11)...";
    }
    InvalidateRect(g_app.hwnd, nullptr, FALSE);
    std::thread([]() {
        std::string msg;
        if (auto resp = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-takeover stop")) {
            msg = *resp;
            while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r')) msg.pop_back();
        } else if (g_app.hal) {
            bool ok = g_app.hal->takeover_wifi_direct(true);
            msg = ok ? "OK: Direct 802.11 takeover active (Zero MS WlanSvc!)"
                     : "ERR: Direct 802.11 takeover needs Admin (use right-click -> Run Elevated)";
        }
        {
            std::lock_guard<std::mutex> lk(g_app.mu);
            g_app.status_text = msg;
            if (msg.rfind("OK", 0) == 0) g_app.wifi_engine_mode = "direct";
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
        show_tray_balloon(L"StarNet Direct 802.11", utf8_to_wide(msg), 2);
        poll_state_once(true);
    }).detach();
}

void relaunch_elevated_direct() {
    wchar_t exe_path[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe_path, MAX_PATH) == 0) return;
    HINSTANCE hi = ShellExecuteW(nullptr, L"runas", exe_path, L"--wifi --direct", nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<intptr_t>(hi) > 32) {
        DestroyWindow(g_app.hwnd);
    }
}

void toggle_floating_wifi_pill(bool force_show = false) {
    if (!g_app.pill_hwnd) return;
    bool next = force_show ? true : !g_app.pill_visible;
    g_app.pill_visible = next;
    if (next) {
        RECT work{};
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
        int pw = S(132), ph = S(32);
        SetWindowPos(g_app.pill_hwnd, HWND_TOPMOST, work.right - pw - S(16), work.bottom - ph - S(16),
                     pw, ph, SWP_SHOWWINDOW | SWP_NOACTIVATE);
        InvalidateRect(g_app.pill_hwnd, nullptr, FALSE);
    } else {
        ShowWindow(g_app.pill_hwnd, SW_HIDE);
    }
}
void trigger_wifi_connect_async(const std::string& ssid, const std::string& pass,
                                const std::string& auth, bool hidden) {
    collapse_inline_wifi_editor();
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.status_text = "Connecting to Wi-Fi '" + ssid + "'...";
    }
    InvalidateRect(g_app.hwnd, nullptr, FALSE);

    std::thread([ssid, pass, auth, hidden]() {
        std::ostringstream ipc_cmd;
        ipc_cmd << "wifi-connect-hex " << starnet::ipc_hex_encode(ssid) << " "
                << (pass.empty() ? "-" : starnet::ipc_hex_encode(pass)) << " "
                << (auth.empty() ? "-" : auth) << " " << (hidden ? 1 : 0);
        std::string msg;
        if (auto resp = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, ipc_cmd.str())) {
            msg = *resp;
            while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r')) msg.pop_back();
        } else if (g_app.hal) {
            auto r = g_app.hal->connect_wifi(ssid, pass, auth, hidden);
            msg = (r.ok ? "OK: " : "ERR: ") + r.message;
        }
        {
            std::lock_guard<std::mutex> lk(g_app.mu);
            g_app.status_text = msg;
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
        show_tray_balloon(L"StarNet Wi-Fi", utf8_to_wide(msg), 2);
        Sleep(1800);
        poll_state_once(true);
    }).detach();
}

void submit_inline_wifi_form() {
    bool is_hidden = false;
    std::string target_ssid;
    std::string auth_hint;
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        is_hidden = g_app.joining_hidden;
        target_ssid = g_app.expanded_ssid;
        for (const auto& wn : g_app.wifi_networks) {
            if (wn.ssid == target_ssid) {
                auth_hint = wn.auth;
                break;
            }
        }
    }

    if (is_hidden) {
        wchar_t sb[128]{}, pb[256]{};
        if (g_app.edit_ssid) GetWindowTextW(g_app.edit_ssid, sb, 128);
        if (g_app.edit_pass) GetWindowTextW(g_app.edit_pass, pb, 256);
        std::string ssid = wide_to_utf8(sb);
        std::string pass = wide_to_utf8(pb);
        if (ssid.empty()) {
            std::lock_guard<std::mutex> lk(g_app.mu);
            g_app.status_text = "Enter a Hidden Network SSID first.";
            InvalidateRect(g_app.hwnd, nullptr, FALSE);
            if (g_app.edit_ssid) SetFocus(g_app.edit_ssid);
            return;
        }
        trigger_wifi_connect_async(ssid, pass, pass.empty() ? "OPEN" : "WPA2-PSK", true);
        return;
    }

    if (!target_ssid.empty()) {
        wchar_t pb[256]{};
        if (g_app.edit_pass && IsWindowVisible(g_app.edit_pass)) {
            GetWindowTextW(g_app.edit_pass, pb, 256);
        }
        std::string pass = wide_to_utf8(pb);
        trigger_wifi_connect_async(target_ssid, pass, auth_hint, false);
    }
}

void trigger_wifi_rescue_async() {
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.status_text = "Reviving Wi-Fi (WlanSvc + Radio + PnP Reset)...";
    }
    InvalidateRect(g_app.hwnd, nullptr, FALSE);

    std::thread([]() {
        std::string summary;
        if (auto resp = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-rescue deep")) {
            auto lines = split_lines(*resp);
            summary = lines.empty() ? "Wi-Fi rescue finished" : lines.front();
        } else if (g_app.hal) {
            auto rep = g_app.hal->rescue_wifi(true);
            summary = rep.summary;
        }
        {
            std::lock_guard<std::mutex> lk(g_app.mu);
            g_app.status_text = summary;
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
        show_tray_balloon(L"StarNet Wi-Fi Rescue", utf8_to_wide(summary), 2);
        poll_state_once(true);
    }).detach();
}

void trigger_wifi_disconnect_async() {
    collapse_inline_wifi_editor();
    std::thread([]() {
        if (!starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-disconnect")) {
            if (g_app.hal) g_app.hal->disconnect_wifi();
        }
        {
            std::lock_guard<std::mutex> lk(g_app.mu);
            g_app.status_text = "Disconnected from Wi-Fi";
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
        poll_state_once(true);
    }).detach();
}

void trigger_wifi_qr_for_ssid(HWND hwnd, const std::string& ssid, const std::string& auth) {
    std::string payload;
    if (auto r = starnet::IpcClient::send_command(
            g_app.cfg.ipc_endpoint, "wifi-qr-hex " + (ssid.empty() ? "-" : starnet::ipc_hex_encode(ssid)))) {
        if (r->rfind("OK ", 0) == 0) {
            payload = r->substr(3);
            while (!payload.empty() && (payload.back() == '\n' || payload.back() == '\r')) payload.pop_back();
        }
    }
    if (payload.empty() && !ssid.empty()) {
        payload = starnet::QrCode::format_wifi_payload(ssid, "", auth, false);
    }
    if (!payload.empty()) {
        show_wifi_qr_popup(hwnd, ssid.empty() ? "Wi-Fi" : ssid, payload);
    }
}

void trigger_hotspot_toggle_async() {
    std::thread([]() {
        bool next_state = false;
        { std::lock_guard<std::mutex> lk(g_app.mu); next_state = !g_app.hotspot_active; }
        std::string hs_ssid = g_app.cfg.hotspot_ssid.empty() ? "StarNet-Hotspot" : g_app.cfg.hotspot_ssid;
        std::string hs_pass = g_app.cfg.hotspot_pass.empty() ? "StarNetShare2026" : g_app.cfg.hotspot_pass;
        bool ok = false;
        if (next_state) {
            if (auto r = starnet::IpcClient::send_command(
                    g_app.cfg.ipc_endpoint,
                    "hotspot-start-hex " + starnet::ipc_hex_encode(hs_ssid) + " " +
                    starnet::ipc_hex_encode(hs_pass))) {
                ok = (r->rfind("OK", 0) == 0);
            } else if (g_app.hal) {
                ok = g_app.hal->set_wifi_hotspot(true, hs_ssid, hs_pass);
            }
        } else {
            if (auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "hotspot-stop")) {
                ok = (r->rfind("OK", 0) == 0);
            } else if (g_app.hal) {
                ok = g_app.hal->set_wifi_hotspot(false, "", "");
            }
        }
        {
            std::lock_guard<std::mutex> lk(g_app.mu);
            if (ok) g_app.hotspot_active = next_state;
            g_app.status_text = ok ? (next_state ? "Mobile Hotspot 'StarNet-Hotspot' started!" : "Hotspot stopped.")
                                   : "Hotspot toggle failed (requires Wi-Fi adapter / Admin)";
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
    }).detach();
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
        g_app.progress_pct = 2;
        g_app.status_text = "Preparing transfer to " + peer.name + "...";
    }
    InvalidateRect(g_app.hwnd, nullptr, FALSE);

    std::thread([peer, paths = std::move(local_paths)]() {
        std::vector<std::pair<std::wstring, std::string>> files;
        for (const auto& p : paths) collect_files_recursive(p, "", files);

        size_t ok_count = 0;
        size_t total = files.size();
        std::string last_qr_url;
        std::string last_qr_name;

        for (size_t i = 0; i < total; ++i) {
            const auto& [full_w, rel_u8] = files[i];
            std::string local_u8 = wide_to_utf8(full_w.c_str());
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                g_app.status_text = "Sharing (" + std::to_string(i + 1) + "/" +
                                    std::to_string(total) + ") " + rel_u8 + " -> " + peer.name;
            }
            PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);

            auto prog = [i, total](uint64_t done, uint64_t ftotal) {
                double frac = (ftotal > 0) ? (static_cast<double>(done) / static_cast<double>(ftotal)) : 1.0;
                int pct = static_cast<int>(((static_cast<double>(i) + frac) * 100.0) / std::max<size_t>(1, total));
                std::lock_guard<std::mutex> lk(g_app.mu);
                if (pct != g_app.progress_pct) {
                    g_app.progress_pct = std::clamp(pct, 1, 100);
                    PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
                }
            };

            int http_status = 0;
            if (peer.protocol == "starnet") {
                std::string url = "/Public/" + url_encode_segment(rel_u8);
                if (starnet::FileShareClient::http_put_file(peer.ip, peer.fs_port, url, local_u8,
                                                            http_status, prog, g_app.cfg.pairing_pin)) {
                    ++ok_count;
                }
            } else if (peer.protocol == "localsend" && peer.can_direct_push && peer.fs_port > 0) {
                if (starnet::FileShareClient::localsend_send_file(peer.ip, peer.fs_port, local_u8,
                                                                  g_app.cfg.node_name, http_status, prog)) {
                    ++ok_count;
                }
            } else {
                // Universal Instant Drop (Live Web-Drop push + scannable QR code + LAN URL!)
                std::string target = (peer.protocol == "web-drop" && !peer.id.empty()) ? peer.id : "*";
                auto resp = starnet::IpcClient::send_command(
                    g_app.cfg.ipc_endpoint,
                    "drop-offer-hex " + target + " " + starnet::ipc_hex_encode(local_u8));
                if (resp.has_value() && resp->rfind("OK|", 0) == 0) {
                    std::string r = *resp;
                    while (!r.empty() && (r.back() == '\r' || r.back() == '\n')) r.pop_back();
                    std::vector<std::string> parts;
                    std::stringstream ss(r);
                    std::string item;
                    while (std::getline(ss, item, '|')) parts.push_back(item);
                    if (parts.size() >= 5) {
                        last_qr_url = parts[2];
                        last_qr_name = parts[4];
                        ++ok_count;
                    }
                }
            }
        }

        std::string summary;
        if (total == 0) {
            summary = "No readable files found in drop.";
        } else if (!last_qr_url.empty()) {
            set_win32_clipboard_text(last_qr_url);
            summary = "Instant Drop ready (" + std::to_string(ok_count) + " file) — URL copied & QR opened!";
        } else if (ok_count == total) {
            summary = "Sent " + std::to_string(ok_count) + " file(s) to " + peer.name + "!";
        } else {
            summary = "Sent " + std::to_string(ok_count) + "/" + std::to_string(total) + " file(s) to " + peer.name + ".";
        }

        {
            std::lock_guard<std::mutex> lk(g_app.mu);
            g_app.transferring = false;
            g_app.progress_pct = (ok_count == total && total > 0) ? 100 : 0;
            g_app.status_text = summary;
            if (!last_qr_url.empty()) {
                g_app.pending_qr_title = "Drop -> " + peer.name + " (" + last_qr_name + ")";
                g_app.pending_qr_url = last_qr_url;
            }
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
        if (!last_qr_url.empty()) {
            PostMessageW(g_app.hwnd, WM_STARNET_SHOW_DROP_QR, 0, 0);
        }
        show_tray_balloon(L"StarNet File Drop", utf8_to_wide(summary), 1);
    }).detach();
}

void pick_and_send_files(HWND hwnd, const TrayPeer& peer) {
    { std::lock_guard<std::mutex> lk(g_app.mu); g_app.dialog_open = true; }
    std::vector<wchar_t> buf(32768, L'\0');
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = static_cast<DWORD>(buf.size());
    ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    ofn.lpstrTitle = L"Select files to stream via StarNet";

    BOOL ok = GetOpenFileNameW(&ofn);
    { std::lock_guard<std::mutex> lk(g_app.mu); g_app.dialog_open = false; }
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
    if (!files.empty()) start_upload_files_to_peer(peer, std::move(files));
}

void sync_clipboard_with_selected_peer(bool silent = false) {
    std::string local_text = get_win32_clipboard_text();
    TrayPeer peer;
    bool has_peer = false;
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        if (silent && local_text == g_app.last_synced_clip) return;
        g_app.last_synced_clip = local_text;
        if (!g_app.peers.empty()) {
            int idx = std::clamp(g_app.selected_index, 0, static_cast<int>(g_app.peers.size()) - 1);
            peer = g_app.peers[idx];
            has_peer = true;
        }
    }
    std::thread([local_text, peer, has_peer, silent]() {
        if (!local_text.empty()) {
            starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "clipboard-set " + local_text);
            if (has_peer) {
                int st = 0;
                starnet::FileShareClient::http_put(peer.ip, peer.fs_port, "/__starnet/clipboard",
                                                   local_text, st, g_app.cfg.pairing_pin);
            }
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                g_app.status_text = has_peer ? ("Synced clipboard -> " + peer.name) : "Updated local StarNet clipboard";
            }
            if (!silent) show_tray_balloon(L"StarNet Clipboard", L"Clipboard synced to StarNet mesh.", 1);
        } else if (has_peer && !silent) {
            int st = 0;
            auto remote = starnet::FileShareClient::http_get(peer.ip, peer.fs_port, "/__starnet/clipboard",
                                                             st, g_app.cfg.pairing_pin);
            if (remote.has_value() && !remote->empty()) {
                set_win32_clipboard_text(*remote);
                std::lock_guard<std::mutex> lk(g_app.mu);
                g_app.status_text = "Pulled clipboard from " + peer.name;
            }
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
    }).detach();
}

void draw_rounded_box(HDC hdc, const RECT& r, COLORREF fill, COLORREF border, int radius = 6) {
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pn = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ ob = SelectObject(hdc, br);
    HGDIOBJ op = SelectObject(hdc, pn);
    RoundRect(hdc, r.left, r.top, r.right, r.bottom, S(radius), S(radius));
    SelectObject(hdc, ob);
    SelectObject(hdc, op);
    DeleteObject(br);
    DeleteObject(pn);
}

void draw_signal_bars(HDC hdc, int x, int y, uint32_t quality, bool connected) {
    int bars = (quality >= 80) ? 4 : (quality >= 55 ? 3 : (quality >= 30 ? 2 : (quality > 0 ? 1 : 0)));
    COLORREF lit_col = connected ? RGB(96, 205, 255) : RGB(74, 222, 128);
    for (int i = 0; i < 4; ++i) {
        int bh = S(4 + i * 3);
        int bx = x + i * S(4);
        int by = y + S(14) - bh;
        RECT r{bx, by, bx + S(3), y + S(14)};
        HBRUSH br = CreateSolidBrush(i < bars ? lit_col : RGB(56, 70, 96));
        FillRect(hdc, &r, br);
        DeleteObject(br);
    }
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
    std::wstring args = L"/k \"\"" + cli + L"\" status && \"" + cli + L"\" wifi diag\"";
    ShellExecuteW(nullptr, L"open", L"cmd.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
}

void apply_quick_dns(const std::string& csv, const std::string& label) {
    std::string adapter;
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        adapter = g_app.wan_guid.empty() ? g_app.wan_name : g_app.wan_guid;
    }
    std::thread([adapter, csv, label]() {
        bool ok = false;
        if (auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "dns-set " + adapter + " " + csv)) {
            ok = (r->rfind("OK", 0) == 0);
        } else if (g_app.hal) {
            std::vector<uint32_t> ips;
            if (csv != "auto") {
                std::stringstream ss(csv);
                std::string tok;
                while (std::getline(ss, tok, ',')) {
                    uint32_t ip = 0;
                    if (starnet::parse_ipv4(tok, ip)) ips.push_back(ip);
                }
            }
            ok = g_app.hal->configure_dns_servers(adapter, ips);
        }
        std::string msg = ok ? ("DNS switched to " + label) : ("DNS switch failed (needs Admin / Service)");
        { std::lock_guard<std::mutex> lk(g_app.mu); g_app.status_text = msg; }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
        show_tray_balloon(L"StarNet DNS", utf8_to_wide(msg), 1);
    }).detach();
}

void sync_inline_edit_position(HWND ctrl, const RECT& rc, bool visible) {
    if (!ctrl) return;
    if (!visible) {
        if (IsWindowVisible(ctrl)) ShowWindow(ctrl, SW_HIDE);
        return;
    }
    SetWindowPos(ctrl, HWND_TOP, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top,
                 SWP_NOACTIVATE | SWP_SHOWWINDOW);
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

    HBRUSH bg = CreateSolidBrush(RGB(18, 23, 33));
    FillRect(mem, &client, bg);
    DeleteObject(bg);

    HPEN border_pen = CreatePen(PS_SOLID, 1, RGB(52, 68, 96));
    HGDIOBJ old_pen = SelectObject(mem, border_pen);
    HGDIOBJ old_br = SelectObject(mem, GetStockObject(NULL_BRUSH));
    Rectangle(mem, 0, 0, w, h);
    SelectObject(mem, old_pen);
    SelectObject(mem, old_br);
    DeleteObject(border_pen);
    SetBkMode(mem, TRANSPARENT);

    FlyoutTab tab = FlyoutTab::Wifi;
    bool pinned = false, daemon_ok = false, hotspot_on = false, auto_clip = false, adblock_on = false;
    bool hardened = false, scanning = false, join_hidden = false, show_pass = false, force_key = false, direct_ready = false;
    bool dll_swapped[4]{false, false, false, false};
    bool show_channels = false;
    std::string wan_name, wan_ip, wan_ipv6, status_copy, diag_alert, captive_url, exp_ssid, engine_mode;
    double rx_kbps = 0, tx_kbps = 0;
    std::deque<double> rx_hist, tx_hist;
    std::deque<int> ping_hist;
    int last_ping = -1;
    std::string sec_alert;
    bool light_mode = false;
    std::vector<TrayPeer> peers_copy;
    std::vector<starnet::NetworkInterface> ifaces_copy;
    std::vector<starnet::WifiNetwork> wifi_copy;
    std::vector<std::string> status_lines_copy, lease_lines_copy;
    int selected = 0, hovered = -1, hover_wifi = -1, kb_wifi = -1, progress = 0, wscroll = 0;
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
        rx_hist = g_app.rx_history;
        tx_hist = g_app.tx_history;
        ping_hist = g_app.ping_history;
        last_ping = g_app.last_ping_ms;
        sec_alert = g_app.security_alert_text;
        light_mode = g_app.light_theme;
        peers_copy = g_app.peers;
        ifaces_copy = g_app.interfaces;
        wifi_copy = g_app.wifi_networks;
        diag_alert = g_app.wifi_diag_alert;
        captive_url = g_app.captive_portal_url;
        engine_mode = g_app.wifi_engine_mode;
        direct_ready = g_app.ndis_direct_ready;
        hardened = g_app.wifi_hardened;
        scanning = g_app.wifi_scanning;
        show_channels = g_app.wifi_show_channels;
        wscroll = g_app.wifi_scroll;
        kb_wifi = g_app.kb_wifi_index;
        exp_ssid = g_app.expanded_ssid;
        force_key = g_app.expanded_force_key;
        join_hidden = g_app.joining_hidden;
        show_pass = g_app.show_password;
        status_lines_copy = g_app.status_lines;
        lease_lines_copy = g_app.lease_lines;
        hotspot_on = g_app.hotspot_active;
        auto_clip = g_app.auto_clipboard_sync;
        adblock_on = g_app.adblock_enabled;
        for (int i = 0; i < 4; ++i) dll_swapped[i] = g_app.dll_swapped[i];
        selected = g_app.selected_index;
        hovered = g_app.hover_index;
        hover_wifi = g_app.hover_wifi_index;
        status_copy = g_app.status_text;
        progress = g_app.progress_pct;
    }

    int header_h = S(BASE_HEADER_H);
    int tabbar_h = S(BASE_TABBAR_H);
    int footer_h = S(BASE_FOOTER_H);

    // ---- HEADER BAR + LIVE THROUGHPUT & PING SPARKLINE ----
    RECT hdr{1, 1, w - 1, header_h};
    HBRUSH hbr = CreateSolidBrush(light_mode ? RGB(234, 240, 248) : RGB(24, 32, 46));
    FillRect(mem, &hdr, hbr);
    DeleteObject(hbr);

    if (g_app.icon_large) {
        DrawIconEx(mem, S(12), S(11), g_app.icon_large, S(28), S(28), 0, nullptr, DI_NORMAL);
    }
    SelectObject(mem, g_app.font_title);
    SetTextColor(mem, light_mode ? RGB(18, 28, 44) : RGB(242, 248, 255));
    RECT title_rc{S(46), S(7), S(220), S(29)};
    DrawTextW(mem, L"StarNet", -1, &title_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SelectObject(mem, g_app.font_small);
    if (!sec_alert.empty()) {
        SetTextColor(mem, RGB(248, 113, 113));
    } else {
        SetTextColor(mem, (daemon_ok || direct_ready) ? (light_mode ? RGB(16, 140, 74) : RGB(74, 222, 128))
                                                      : RGB(220, 150, 10));
    }
    RECT sub_rc{S(46), S(29), S(244), S(45)};
    std::wstring sub = !sec_alert.empty()
        ? utf8_to_wide("! " + sec_alert)
        : ((engine_mode == "direct")
            ? L"● Direct 802.11 • Zero MS Services"
            : (daemon_ok ? L"● Service Active • Direct 802.11 Ready"
                         : (direct_ready ? L"● Standalone • Direct 802.11 Ready" : L"● Standalone • Ctrl+Alt+W")));
    DrawTextW(mem, sub.c_str(), -1, &sub_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    SetTextColor(mem, light_mode ? RGB(54, 78, 112) : RGB(154, 184, 222));
    RECT net_rc{S(12), S(52), w - S(104), S(74)};
    std::string ping_badge = (last_ping >= 0) ? (" • " + std::to_string(last_ping) + "ms") : "";
    std::wstring net_line = utf8_to_wide(wan_name + " (" + wan_ip + ") ↓" +
                                         format_rate(rx_kbps) + " ↑" + format_rate(tx_kbps) + ping_badge);
    DrawTextW(mem, net_line.c_str(), -1, &net_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    RECT spk{w - S(96), S(48), w - S(10), S(74)};
    draw_rounded_box(mem, spk, light_mode ? RGB(220, 228, 240) : RGB(14, 20, 32),
                     light_mode ? RGB(166, 182, 204) : RGB(44, 60, 86), 4);
    if (!rx_hist.empty() || !ping_hist.empty()) {
        double max_v = 10.0;
        for (double v : rx_hist) if (v > max_v) max_v = v;
        for (double v : tx_hist) if (v > max_v) max_v = v;
        int inner_w = (spk.right - spk.left) - S(4);
        int inner_h = (spk.bottom - spk.top) - S(4);
        int count = static_cast<int>(rx_hist.size());
        int bw = std::max(1, inner_w / 28);
        for (int i = 0; i < count; ++i) {
            int bx = spk.left + S(2) + (28 - count + i) * bw;
            int rh = std::max(1, static_cast<int>((rx_hist[static_cast<size_t>(i)] / max_v) * inner_h));
            RECT rr{bx, spk.bottom - S(2) - rh, bx + std::max(1, bw - 1), spk.bottom - S(2)};
            HBRUSH rb = CreateSolidBrush(RGB(56, 204, 134));
            FillRect(mem, &rr, rb);
            DeleteObject(rb);
        }
        int pcnt = static_cast<int>(ping_hist.size());
        for (int i = 0; i < pcnt; ++i) {
            int ms = ping_hist[static_cast<size_t>(i)];
            int bx = spk.left + S(2) + (28 - pcnt + i) * bw;
            int ph = (ms < 0) ? inner_h : std::clamp(static_cast<int>((ms / 120.0) * inner_h), 1, inner_h);
            RECT pr{bx, spk.bottom - S(2) - ph, bx + std::max(1, bw - 1), spk.bottom - S(2) - ph + S(2)};
            HBRUSH pb = CreateSolidBrush(ms < 0 ? RGB(239, 68, 68) : RGB(250, 204, 21));
            FillRect(mem, &pr, pb);
            DeleteObject(pb);
        }
    }

    g_app.btn_pin         = {w - S(176), S(11), w - S(132), S(35)};
    g_app.btn_refresh     = {w - S(126), S(11), w - S(84),  S(35)};
    g_app.btn_local_share = {w - S(78),  S(11), w - S(36),  S(35)};
    g_app.btn_close       = {w - S(30),  S(11), w - S(8),   S(35)};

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

    // ---- 5-TAB BAR (Wi-Fi | Devices | Adapters | Stack | DLLs) ----
    int tab_y = header_h + S(6);
    int tab_w = (w - S(48)) / 5;
    const wchar_t* tab_labels[5] = {L"Wi-Fi", L"Devices", L"Adapters", L"Stack", L"DLLs"};
    for (int i = 0; i < 5; ++i) {
        g_app.tab_rects[i] = {S(12) + i * (tab_w + S(6)), tab_y, S(12) + i * (tab_w + S(6)) + tab_w, tab_y + tabbar_h - S(6)};
        bool active = (static_cast<int>(tab) == i);
        draw_rounded_box(mem, g_app.tab_rects[i],
                         active ? RGB(22, 108, 200) : RGB(28, 36, 52),
                         active ? RGB(72, 168, 255) : RGB(50, 64, 88), 6);
        SelectObject(mem, active ? g_app.font_bold : g_app.font_small);
        SetTextColor(mem, active ? RGB(255, 255, 255) : RGB(170, 190, 218));
        DrawTextW(mem, tab_labels[i], -1, &g_app.tab_rects[i], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    int content_top = header_h + tabbar_h + S(8);
    int content_bottom = h - footer_h - S(8);

    // Clear tab-specific hit-rects
    g_app.cards.clear();
    g_app.wifi_rows.clear();
    g_app.btn_clipboard = {};
    g_app.btn_auto_clip = {};
    g_app.btn_wifi_mode = {};
    g_app.btn_wifi_channels = {};
    g_app.btn_wifi_scan = {};
    g_app.btn_wifi_hidden = {};
    g_app.btn_captive_open = {};
    g_app.btn_wifi_rescue = {};
    g_app.btn_wifi_rescue_bar = {};
    g_app.btn_wifi_harden = {};
    g_app.btn_hotspot = {};
    g_app.btn_hidden_connect = {};
    g_app.btn_hidden_cancel = {};
    g_app.btn_hidden_show = {};
    g_app.btn_dns_cf = {};
    g_app.btn_dns_q9 = {};
    g_app.btn_dns_auto = {};
    g_app.btn_copy_ip = {};
    g_app.btn_reconcile = {};
    g_app.btn_net_reset = {};
    g_app.btn_console = {};
    g_app.btn_adblock_toggle = {};
    g_app.btn_explorer_net = {};
    g_app.btn_dll_restore_all = {};
    for (int i = 0; i < 4; ++i) g_app.dll_rows[i] = {};

    RECT desired_ssid_rc{};
    RECT desired_pass_rc{};
    bool show_ssid_edit = false;
    bool show_pass_edit = false;

    // ---- TAB 0: DEDICATED WINDOWS 11-STYLE WI-FI CONNECT FLYOUT ----
    if (tab == FlyoutTab::Wifi) {
        int y = content_top;

        // Top Wi-Fi status & Direct 802.11 Engine Mode / Channels / Scan / + Hidden controls
        std::string conn_ssid;
        for (const auto& wn : wifi_copy) {
            if (wn.connected) { conn_ssid = wn.ssid; break; }
        }
        SelectObject(mem, g_app.font_bold);
        SetTextColor(mem, conn_ssid.empty() ? RGB(194, 214, 244) : RGB(104, 232, 160));
        RECT hdr_lbl{S(14), y, w - S(262), y + S(22)};
        std::wstring wtitle = scanning ? L"Scanning..."
                             : (!conn_ssid.empty() ? utf8_to_wide("● " + conn_ssid)
                                                   : utf8_to_wide("Wi-Fi (" + std::to_string(wifi_copy.size()) + ")"));
        DrawTextW(mem, wtitle.c_str(), -1, &hdr_lbl, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

        g_app.btn_wifi_mode     = {w - S(258), y, w - S(178), y + S(22)};
        g_app.btn_wifi_channels = {w - S(174), y, w - S(138), y + S(22)};
        g_app.btn_wifi_scan     = {w - S(134), y, w - S(84),  y + S(22)};
        g_app.btn_wifi_hidden   = {w - S(80),  y, w - S(14),  y + S(22)};
        bool is_direct = (engine_mode == "direct");
        draw_rounded_box(mem, g_app.btn_wifi_mode,
                         is_direct ? RGB(18, 108, 92) : RGB(30, 44, 68),
                         is_direct ? RGB(52, 211, 153) : RGB(68, 98, 144), 5);
        draw_rounded_box(mem, g_app.btn_wifi_channels,
                         show_channels ? RGB(22, 108, 200) : RGB(34, 48, 72),
                         show_channels ? RGB(72, 168, 255) : RGB(68, 98, 144), 5);
        draw_rounded_box(mem, g_app.btn_wifi_scan, RGB(34, 48, 72), RGB(68, 98, 144), 5);
        draw_rounded_box(mem, g_app.btn_wifi_hidden, join_hidden ? RGB(22, 108, 200) : RGB(34, 48, 72),
                         join_hidden ? RGB(72, 168, 255) : RGB(68, 98, 144), 5);
        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, is_direct ? RGB(167, 243, 208) : RGB(224, 238, 255));
        DrawTextW(mem, is_direct ? L"802.11 Direct" : (engine_mode == "wlanapi" ? L"WlanAPI" : L"Auto 802.11"),
                  -1, &g_app.btn_wifi_mode, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        SetTextColor(mem, RGB(224, 238, 255));
        DrawTextW(mem, L"Ch", -1, &g_app.btn_wifi_channels, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, scanning ? L"..." : L"Scan", -1, &g_app.btn_wifi_scan, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"+ Hidden", -1, &g_app.btn_wifi_hidden, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        y += S(28);

        // Win11 Disappearing Wi-Fi Diagnostic Banner
        if (!diag_alert.empty()) {
            RECT alert_rc{S(14), y, w - S(14), y + S(44)};
            draw_rounded_box(mem, alert_rc, RGB(74, 42, 18), RGB(245, 158, 11), 7);
            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, RGB(254, 215, 170));
            RECT at1{S(22), y + S(4), w - S(104), y + S(21)};
            DrawTextW(mem, L"Win11 Wi-Fi Bug Detected!", -1, &at1, DT_LEFT | DT_SINGLELINE);
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(255, 237, 213));
            RECT at2{S(22), y + S(22), w - S(104), y + S(40)};
            DrawTextW(mem, utf8_to_wide(diag_alert).c_str(), -1, &at2, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
            g_app.btn_wifi_rescue = {w - S(98), y + S(8), w - S(20), y + S(36)};
            draw_rounded_box(mem, g_app.btn_wifi_rescue, RGB(217, 119, 6), RGB(251, 191, 36), 6);
            SetTextColor(mem, RGB(255, 255, 255));
            DrawTextW(mem, L"Revive", -1, &g_app.btn_wifi_rescue, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            y += S(50);
        }

        // Captive Portal Auto-Detector Banner
        if (!captive_url.empty()) {
            RECT cap_rc{S(14), y, w - S(14), y + S(32)};
            draw_rounded_box(mem, cap_rc, RGB(20, 56, 94), RGB(56, 189, 248), 6);
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(224, 242, 254));
            RECT ct{S(22), y, w - S(98), y + S(32)};
            DrawTextW(mem, L"Captive Portal Login Required", -1, &ct, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            g_app.btn_captive_open = {w - S(94), y + S(4), w - S(20), y + S(28)};
            draw_rounded_box(mem, g_app.btn_captive_open, RGB(14, 116, 144), RGB(56, 189, 248), 5);
            SetTextColor(mem, RGB(255, 255, 255));
            DrawTextW(mem, L"Sign In", -1, &g_app.btn_captive_open, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            y += S(38);
        }

        int list_bottom = content_bottom - S(38);

        // Channel Congestion Visual Bar Graph View (when "Ch" toggle is active)
        if (show_channels) {
            auto rep = starnet::wifi::analyze_channel_congestion(wifi_copy);
            RECT ccard{S(14), y, w - S(14), list_bottom - S(4)};
            draw_rounded_box(mem, ccard, RGB(20, 28, 42), RGB(54, 76, 112), 8);
            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, RGB(230, 242, 255));
            std::string rec_str = "Cleanest: 2.4G Ch" + std::to_string(rep.best_24ghz_channel) +
                                  " | 5G Ch" + std::to_string(rep.best_5ghz_channel) +
                                  " | 6G Ch" + std::to_string(rep.best_6ghz_channel);
            RECT rt{S(22), y + S(8), w - S(22), y + S(26)};
            DrawTextW(mem, utf8_to_wide(rec_str).c_str(), -1, &rt, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

            int cy = y + S(32);
            SelectObject(mem, g_app.font_small);
            for (const auto& ce : rep.channels) {
                if (cy + S(18) > list_bottom - S(10)) break;
                if (ce.ap_count == 0 && !ce.recommended && ce.band != "2.4GHz") continue;
                std::string lbl = ce.band + " Ch" + std::to_string(ce.channel);
                RECT lr{S(22), cy, S(110), cy + S(16)};
                SetTextColor(mem, ce.recommended ? RGB(104, 232, 160) : RGB(180, 198, 224));
                DrawTextW(mem, utf8_to_wide(lbl).c_str(), -1, &lr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

                int bar_x = S(114);
                int bar_max = std::max(S(40), w - S(196));
                RECT bgb{bar_x, cy + S(3), bar_x + bar_max, cy + S(13)};
                draw_rounded_box(mem, bgb, RGB(14, 20, 32), RGB(38, 50, 72), 3);
                int fill_w = std::max(S(4), static_cast<int>((ce.score * static_cast<uint32_t>(bar_max)) / 100u));
                COLORREF bcol = (ce.score >= 70) ? RGB(239, 68, 68)
                              : (ce.score >= 35 ? RGB(245, 158, 11) : RGB(52, 211, 153));
                RECT fgb{bar_x, cy + S(3), bar_x + fill_w, cy + S(13)};
                HBRUSH fb = CreateSolidBrush(bcol);
                FillRect(mem, &fgb, fb);
                DeleteObject(fb);

                std::string stat = std::to_string(ce.ap_count) + " AP" + (ce.recommended ? " ★" : "");
                RECT sr{bar_x + bar_max + S(6), cy, w - S(20), cy + S(16)};
                SetTextColor(mem, ce.recommended ? RGB(104, 232, 160) : RGB(148, 168, 198));
                DrawTextW(mem, utf8_to_wide(stat).c_str(), -1, &sr, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
                cy += S(19);
            }
        } else {
        // Inline Hidden Network Card (when "+ Hidden" is active)
        if (join_hidden && y + S(132) <= list_bottom) {
            RECT hcard{S(14), y, w - S(14), y + S(128)};
            draw_rounded_box(mem, hcard, RGB(24, 40, 66), RGB(68, 156, 255), 8);
            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, RGB(236, 246, 255));
            RECT ht{S(24), y + S(6), w - S(24), y + S(24)};
            DrawTextW(mem, L"Join Hidden Wi-Fi Network", -1, &ht, DT_LEFT | DT_SINGLELINE);

            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(170, 196, 230));
            RECT l1{S(24), y + S(28), S(82), y + S(50)};
            DrawTextW(mem, L"SSID:", -1, &l1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            RECT l2{S(24), y + S(58), S(82), y + S(80)};
            DrawTextW(mem, L"Password:", -1, &l2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

            desired_ssid_rc = {S(86), y + S(28), w - S(24), y + S(50)};
            desired_pass_rc = {S(86), y + S(58), w - S(76), y + S(80)};
            show_ssid_edit = true;
            show_pass_edit = true;

            g_app.btn_hidden_show = {w - S(70), y + S(58), w - S(24), y + S(80)};
            draw_rounded_box(mem, g_app.btn_hidden_show, RGB(36, 52, 78), RGB(76, 108, 154), 5);
            SetTextColor(mem, RGB(220, 236, 255));
            DrawTextW(mem, show_pass ? L"Hide" : L"Show", -1, &g_app.btn_hidden_show, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            g_app.btn_hidden_connect = {S(24), y + S(90), w - S(112), y + S(118)};
            g_app.btn_hidden_cancel  = {w - S(104), y + S(90), w - S(24), y + S(118)};
            draw_rounded_box(mem, g_app.btn_hidden_connect, RGB(22, 118, 214), RGB(72, 168, 255), 6);
            draw_rounded_box(mem, g_app.btn_hidden_cancel, RGB(40, 50, 68), RGB(76, 94, 122), 6);
            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, RGB(255, 255, 255));
            DrawTextW(mem, L"Connect Hidden Network", -1, &g_app.btn_hidden_connect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            SelectObject(mem, g_app.font_small);
            DrawTextW(mem, L"Cancel", -1, &g_app.btn_hidden_cancel, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            y += S(134);
        }

        // Scrollable Wi-Fi Network Cards (Click or Up/Down/Enter to expand inline!)
        if (wifi_copy.empty()) {
            RECT wr{S(14), y + S(8), w - S(14), y + S(96)};
            draw_rounded_box(mem, wr, RGB(24, 31, 44), RGB(50, 64, 88), 8);
            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, RGB(214, 228, 248));
            RECT w1{S(24), y + S(22), w - S(24), y + S(44)};
            DrawTextW(mem, L"No Wi-Fi networks visible yet", -1, &w1, DT_CENTER | DT_SINGLELINE);
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(148, 168, 198));
            RECT w2{S(24), y + S(48), w - S(24), y + S(86)};
            DrawTextW(mem, L"If Windows 11 hid your Wi-Fi adapter or Code 10/43 occurred,\nclick 'Revive Wi-Fi' below to restore & connect.",
                      -1, &w2, DT_CENTER | DT_WORDBREAK);
        } else {
            size_t start_idx = static_cast<size_t>(std::max(0, wscroll));
            int list_top = y;
            int right_edge = (wifi_copy.size() > 7) ? (w - S(22)) : (w - S(14));

            for (size_t i = start_idx; i < wifi_copy.size(); ++i) {
                const auto& wn = wifi_copy[i];
                bool is_exp = (!join_hidden && !exp_ssid.empty() && exp_ssid == wn.ssid);
                bool needs_pass_box = is_exp && !wn.connected && ((wn.secured && !wn.has_profile) || force_key);
                int row_h = is_exp ? (needs_pass_box ? S(136) : S(108)) : S(42);
                if (y + row_h > list_bottom) break;

                bool is_hov = (static_cast<int>(i) == hover_wifi || static_cast<int>(i) == kb_wifi);
                WifiRowLayout wl{};
                wl.wifi_index = i;
                wl.expanded = is_exp;
                wl.has_password_input = needs_pass_box;
                wl.row_rect = {S(14), y, right_edge, y + row_h - S(4)};
                wl.header_rect = {S(14), y, right_edge, y + S(38)};

                COLORREF fill = is_exp ? RGB(26, 44, 72)
                              : (wn.connected ? RGB(22, 46, 68) : (is_hov ? RGB(30, 39, 56) : RGB(24, 31, 44)));
                COLORREF bdr  = is_exp ? RGB(68, 162, 255)
                              : (wn.connected ? RGB(56, 152, 255) : (static_cast<int>(i) == kb_wifi ? RGB(104, 182, 255) : RGB(48, 60, 82)));
                draw_rounded_box(mem, wl.row_rect, fill, bdr, 7);

                draw_signal_bars(mem, S(24), y + S(12), wn.signal_quality, wn.connected);

                SelectObject(mem, (wn.connected || is_exp) ? g_app.font_bold : g_app.font_regular);
                SetTextColor(mem, RGB(240, 246, 255));
                RECT tr1{S(46), y + S(4), right_edge - S(82), y + S(21)};
                DrawTextW(mem, utf8_to_wide(wn.ssid).c_str(), -1, &tr1, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                SelectObject(mem, g_app.font_small);
                SetTextColor(mem, wn.connected ? RGB(104, 232, 160) : RGB(144, 166, 198));
                std::string meta = std::to_string(wn.signal_quality) + "% • " + wn.auth;
                if (!wn.wifi_gen.empty()) meta += " • " + wn.wifi_gen;
                if (!wn.band.empty()) meta += " • " + wn.band;
                if (wn.channel > 0 && is_exp) {
                    meta += " Ch" + std::to_string(wn.channel);
                    if (wn.channel_width_mhz > 20) meta += "/" + std::to_string(wn.channel_width_mhz) + "M";
                }
                RECT tr2{S(46), y + S(21), right_edge - S(82), y + S(36)};
                DrawTextW(mem, utf8_to_wide(meta).c_str(), -1, &tr2, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                RECT badge{right_edge - S(78), y + S(9), right_edge - S(10), y + S(29)};
                if (wn.connected) {
                    draw_rounded_box(mem, badge, RGB(20, 92, 66), RGB(68, 204, 136), 5);
                    SetTextColor(mem, RGB(220, 255, 234));
                    DrawTextW(mem, L"Connected", -1, &badge, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else if (wn.has_profile) {
                    draw_rounded_box(mem, badge, RGB(34, 48, 70), RGB(70, 98, 140), 5);
                    SetTextColor(mem, RGB(196, 222, 255));
                    DrawTextW(mem, L"Saved", -1, &badge, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else if (wn.secured) {
                    SetTextColor(mem, RGB(148, 170, 202));
                    DrawTextW(mem, L"Secured ▾", -1, &badge, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
                } else {
                    SetTextColor(mem, RGB(120, 212, 164));
                    DrawTextW(mem, L"Open ▾", -1, &badge, DT_RIGHT | DT_VCENTER | DT_SINGLELINE);
                }

                if (is_exp) {
                    int pref_y = y + (needs_pass_box ? S(106) : S(78));
                    int pw = (right_edge - S(36)) / 3;
                    wl.pref_autoconn_btn = {S(22), pref_y, S(22) + pw, pref_y + S(20)};
                    wl.pref_randmac_btn  = {S(28) + pw, pref_y, S(28) + pw * 2, pref_y + S(20)};
                    wl.pref_metered_btn  = {S(34) + pw * 2, pref_y, right_edge - S(10), pref_y + S(20)};

                    if (wn.connected) {
                        int by = y + S(44);
                        int uw = (right_edge - S(36)) / 3;
                        wl.primary_btn = {S(22), by, S(22) + uw, by + S(28)};
                        wl.aux_btn     = {S(28) + uw, by, S(28) + uw * 2, by + S(28)};
                        wl.aux2_btn    = {S(34) + uw * 2, by, right_edge - S(10), by + S(28)};

                        draw_rounded_box(mem, wl.primary_btn, RGB(108, 34, 46), RGB(210, 74, 94), 6);
                        draw_rounded_box(mem, wl.aux_btn, RGB(28, 76, 128), RGB(76, 158, 240), 6);
                        draw_rounded_box(mem, wl.aux2_btn, RGB(46, 44, 60), RGB(98, 92, 124), 6);

                        SelectObject(mem, g_app.font_small);
                        SetTextColor(mem, RGB(255, 230, 234));
                        DrawTextW(mem, L"Disconnect", -1, &wl.primary_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                        SetTextColor(mem, RGB(234, 246, 255));
                        DrawTextW(mem, L"Wi-Fi QR", -1, &wl.aux_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                        SetTextColor(mem, RGB(214, 210, 232));
                        DrawTextW(mem, L"Forget", -1, &wl.aux2_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                    } else if (needs_pass_box) {
                        wl.pass_edit_rc = {S(22), y + S(44), right_edge - S(66), y + S(67)};
                        desired_pass_rc = wl.pass_edit_rc;
                        show_pass_edit = true;

                        wl.show_btn = {right_edge - S(60), y + S(44), right_edge - S(10), y + S(67)};
                        draw_rounded_box(mem, wl.show_btn, RGB(36, 52, 78), RGB(76, 108, 154), 5);
                        SelectObject(mem, g_app.font_small);
                        SetTextColor(mem, RGB(220, 236, 255));
                        DrawTextW(mem, show_pass ? L"Hide" : L"Show", -1, &wl.show_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                        int by = y + S(74);
                        wl.primary_btn = {S(22), by, right_edge - S(94), by + S(28)};
                        wl.cancel_btn  = {right_edge - S(88), by, right_edge - S(10), by + S(28)};
                        draw_rounded_box(mem, wl.primary_btn, RGB(22, 118, 214), RGB(72, 168, 255), 6);
                        draw_rounded_box(mem, wl.cancel_btn, RGB(40, 50, 68), RGB(76, 94, 122), 6);
                        SelectObject(mem, g_app.font_bold);
                        SetTextColor(mem, RGB(255, 255, 255));
                        DrawTextW(mem, L"Connect", -1, &wl.primary_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                        SelectObject(mem, g_app.font_small);
                        DrawTextW(mem, L"Cancel", -1, &wl.cancel_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                    } else {
                        int by = y + S(44);
                        if (wn.has_profile) {
                            wl.primary_btn = {S(22), by, right_edge - S(150), by + S(28)};
                            wl.aux_btn     = {right_edge - S(144), by, right_edge - S(72), by + S(28)};
                            wl.aux2_btn    = {right_edge - S(66), by, right_edge - S(10), by + S(28)};
                            draw_rounded_box(mem, wl.primary_btn, RGB(22, 118, 214), RGB(72, 168, 255), 6);
                            draw_rounded_box(mem, wl.aux_btn, RGB(38, 52, 76), RGB(76, 102, 142), 6);
                            draw_rounded_box(mem, wl.aux2_btn, RGB(52, 42, 62), RGB(112, 86, 126), 6);
                            SelectObject(mem, g_app.font_bold);
                            SetTextColor(mem, RGB(255, 255, 255));
                            DrawTextW(mem, L"Connect", -1, &wl.primary_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                            SelectObject(mem, g_app.font_small);
                            DrawTextW(mem, L"New Key", -1, &wl.aux_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                            DrawTextW(mem, L"Forget", -1, &wl.aux2_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                        } else {
                            wl.primary_btn = {S(22), by, right_edge - S(94), by + S(28)};
                            wl.cancel_btn  = {right_edge - S(88), by, right_edge - S(10), by + S(28)};
                            draw_rounded_box(mem, wl.primary_btn, RGB(22, 118, 214), RGB(72, 168, 255), 6);
                            draw_rounded_box(mem, wl.cancel_btn, RGB(40, 50, 68), RGB(76, 94, 122), 6);
                            SelectObject(mem, g_app.font_bold);
                            SetTextColor(mem, RGB(255, 255, 255));
                            DrawTextW(mem, L"Connect (Open)", -1, &wl.primary_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                            SelectObject(mem, g_app.font_small);
                            DrawTextW(mem, L"Cancel", -1, &wl.cancel_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                        }
                    }

                    // Per-Network Quick Settings Strip (Auto-Connect | Rand MAC | Metered)
                    draw_rounded_box(mem, wl.pref_autoconn_btn,
                                     wn.auto_connect ? RGB(20, 82, 62) : RGB(30, 38, 54),
                                     wn.auto_connect ? RGB(52, 211, 153) : RGB(58, 72, 98), 4);
                    draw_rounded_box(mem, wl.pref_randmac_btn,
                                     wn.randomize_mac ? RGB(28, 72, 124) : RGB(30, 38, 54),
                                     wn.randomize_mac ? RGB(72, 168, 255) : RGB(58, 72, 98), 4);
                    draw_rounded_box(mem, wl.pref_metered_btn,
                                     wn.metered ? RGB(92, 64, 24) : RGB(30, 38, 54),
                                     wn.metered ? RGB(245, 158, 11) : RGB(58, 72, 98), 4);
                    SelectObject(mem, g_app.font_small);
                    SetTextColor(mem, RGB(220, 238, 255));
                    DrawTextW(mem, wn.auto_connect ? L"Auto: ON" : L"Auto: OFF", -1, &wl.pref_autoconn_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                    DrawTextW(mem, wn.randomize_mac ? L"RandMAC: ON" : L"RandMAC", -1, &wl.pref_randmac_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                    DrawTextW(mem, wn.metered ? L"Metered: ON" : L"Metered", -1, &wl.pref_metered_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }

                g_app.wifi_rows.push_back(wl);
                y += row_h;
            }

            // Subtle scroll indicator bar when list overflows
            if (wifi_copy.size() > 7) {
                int track_h = std::max(S(24), list_bottom - list_top);
                int thumb_h = std::max(S(24), (track_h * 7) / static_cast<int>(wifi_copy.size()));
                int max_s = std::max(1, static_cast<int>(wifi_copy.size()) - 1);
                int thumb_y = list_top + ((track_h - thumb_h) * std::min(wscroll, max_s)) / max_s;
                RECT track{w - S(18), list_top, w - S(14), list_bottom};
                RECT thumb{w - S(18), thumb_y, w - S(14), thumb_y + thumb_h};
                HBRUSH tb = CreateSolidBrush(RGB(26, 36, 52));
                HBRUSH hb = CreateSolidBrush(RGB(76, 128, 196));
                FillRect(mem, &track, tb);
                FillRect(mem, &thumb, hb);
                DeleteObject(tb);
                DeleteObject(hb);
            }
        }
        } // end !show_channels

        // Bottom Wi-Fi Action Strip: Revive Wi-Fi | Harden Win11 | Hotspot
        int by = content_bottom - S(30);
        int bw = (w - S(40)) / 3;
        g_app.btn_wifi_rescue_bar = {S(14), by, S(14) + bw, by + S(28)};
        g_app.btn_wifi_harden     = {S(20) + bw, by, S(20) + bw * 2, by + S(28)};
        g_app.btn_hotspot         = {S(26) + bw * 2, by, w - S(14), by + S(28)};

        draw_rounded_box(mem, g_app.btn_wifi_rescue_bar,
                         diag_alert.empty() ? RGB(64, 46, 24) : RGB(154, 82, 14),
                         diag_alert.empty() ? RGB(196, 134, 44) : RGB(251, 191, 36), 6);
        draw_rounded_box(mem, g_app.btn_wifi_harden, hardened ? RGB(22, 112, 74) : RGB(36, 48, 68),
                         hardened ? RGB(74, 222, 128) : RGB(70, 92, 126), 6);
        draw_rounded_box(mem, g_app.btn_hotspot, hotspot_on ? RGB(22, 134, 86) : RGB(36, 48, 68),
                         hotspot_on ? RGB(74, 222, 128) : RGB(70, 92, 126), 6);

        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(242, 248, 255));
        DrawTextW(mem, L"Revive Wi-Fi", -1, &g_app.btn_wifi_rescue_bar, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, hardened ? L"Win11 Guard: ON" : L"Harden Win11", -1, &g_app.btn_wifi_harden, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, hotspot_on ? L"Stop Hotspot" : L"Hotspot", -1, &g_app.btn_hotspot, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // ---- TAB 1: DEVICES & STREAMING DRAG-AND-DROP ----
    else if (tab == FlyoutTab::Devices) {
        int y = content_top;
        int card_h = S(BASE_CARD_H);
        int card_gap = S(BASE_CARD_GAP);
        if (peers_copy.empty()) {
            RECT empty_rc{S(14), y + S(20), w - S(14), y + S(114)};
            draw_rounded_box(mem, empty_rc, RGB(26, 33, 46), RGB(50, 64, 88), 8);
            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, RGB(192, 208, 232));
            RECT e1{S(24), y + S(34), w - S(24), y + S(58)};
            DrawTextW(mem, L"Listening for nearby StarNet devices...", -1, &e1, DT_CENTER | DT_SINGLELINE);
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(134, 152, 180));
            RECT e2{S(24), y + S(62), w - S(24), y + S(100)};
            DrawTextW(mem, L"Any PC running StarNet on this LAN or shared adapter\nappears here automatically for multi-GB streaming drop.",
                      -1, &e2, DT_CENTER | DT_WORDBREAK);
        } else {
            for (size_t i = 0; i < peers_copy.size(); ++i) {
                if (y + card_h > content_bottom - S(38)) break;
                const auto& p = peers_copy[i];
                bool is_sel = (static_cast<int>(i) == selected);
                bool is_hov = (static_cast<int>(i) == hovered);

                CardLayout cl{};
                cl.card_rect  = {S(14), y, w - S(14), y + card_h};
                cl.browse_btn = {w - S(124), y + S(8),  w - S(76), y + S(33)};
                cl.send_btn   = {w - S(70),  y + S(8),  w - S(22), y + S(33)};
                cl.mount_btn  = {w - S(124), y + S(40), w - S(76), y + S(65)};
                if (!p.mac.empty()) cl.wake_btn = {w - S(70), y + S(40), w - S(22), y + S(65)};
                g_app.cards.push_back(cl);

                COLORREF fill = is_sel ? RGB(28, 50, 82) : (is_hov ? RGB(30, 40, 56) : RGB(25, 32, 46));
                COLORREF bdr  = is_sel ? RGB(56, 152, 255) : RGB(52, 65, 88);
                draw_rounded_box(mem, cl.card_rect, fill, bdr, 8);

                int text_r = w - S(132);
                SelectObject(mem, g_app.font_bold);
                SetTextColor(mem, RGB(242, 248, 255));
                RECT nr{S(24), y + S(8), text_r, y + S(28)};
                std::string title = (p.protocol == "starnet" && !p.domain.empty())
                                        ? (p.name + "." + p.domain)
                                        : ("[" + p.device_type + "] " + p.name);
                DrawTextW(mem, utf8_to_wide(title).c_str(), -1, &nr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                SelectObject(mem, g_app.font_small);
                SetTextColor(mem, RGB(150, 178, 214));
                RECT ir{S(24), y + S(30), text_r, y + S(46)};
                std::string meta = p.ip;
                if (p.protocol == "starnet") {
                    meta += " • " + std::to_string(p.share_count) + " sh, " + std::to_string(p.device_count) + " dev";
                } else if (!p.vendor.empty()) {
                    meta += " • " + p.vendor;
                }
                DrawTextW(mem, utf8_to_wide(meta).c_str(), -1, &ir, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                SetTextColor(mem, p.can_direct_push ? RGB(100, 216, 152) : RGB(125, 185, 255));
                RECT dr{S(24), y + S(49), text_r, y + S(65)};
                const wchar_t* hint = L"Drop files -> Instant QR & LAN Link";
                if (p.protocol == "starnet") hint = L"Drop files/folders -> Direct multi-GB stream";
                else if (p.protocol == "localsend") hint = p.can_direct_push ? L"Drop files -> Direct LocalSend v2 push" : L"Drop files -> Instant QR Drop";
                else if (p.protocol == "web-drop") hint = L"Drop files -> Live popup on this phone/browser!";
                else if (p.protocol == "qr-any") hint = L"Drop files here -> Instant QR for iPhone/Android/Mac";
                DrawTextW(mem, hint, -1, &dr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                draw_rounded_box(mem, cl.browse_btn, RGB(40, 54, 78), RGB(76, 98, 134), 6);
                draw_rounded_box(mem, cl.send_btn, RGB(22, 118, 210), RGB(64, 162, 255), 6);
                SetTextColor(mem, RGB(238, 246, 255));
                DrawTextW(mem, (p.protocol == "qr-any") ? L"DropUI" : L"Open", -1, &cl.browse_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                DrawTextW(mem, L"Send", -1, &cl.send_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                if (p.protocol == "starnet") {
                    draw_rounded_box(mem, cl.mount_btn, RGB(28, 72, 68), RGB(62, 164, 148), 6);
                    DrawTextW(mem, L"Z:", -1, &cl.mount_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }
                if (!p.mac.empty()) {
                    draw_rounded_box(mem, cl.wake_btn, RGB(52, 46, 78), RGB(114, 98, 168), 6);
                    SetTextColor(mem, RGB(226, 218, 255));
                    DrawTextW(mem, L"Wake", -1, &cl.wake_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }

                y += card_h + card_gap;
            }
        }

        int cby = content_bottom - S(30);
        g_app.btn_clipboard    = {S(14), cby, S(186), content_bottom - S(2)};
        g_app.btn_auto_clip    = {S(192), cby, S(282), content_bottom - S(2)};
        g_app.btn_explorer_net = {S(288), cby, w - S(14), content_bottom - S(2)};
        draw_rounded_box(mem, g_app.btn_clipboard, RGB(30, 42, 62), RGB(66, 94, 136), 6);
        draw_rounded_box(mem, g_app.btn_auto_clip, auto_clip ? RGB(22, 126, 82) : RGB(30, 42, 62),
                         auto_clip ? RGB(74, 222, 128) : RGB(66, 94, 136), 6);
        draw_rounded_box(mem, g_app.btn_explorer_net, RGB(26, 74, 138), RGB(72, 152, 244), 6);
        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(196, 224, 255));
        DrawTextW(mem, L"Sync Clipboard", -1, &g_app.btn_clipboard, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, auto_clip ? L"Auto: ON" : L"Auto: OFF", -1, &g_app.btn_auto_clip, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        SetTextColor(mem, RGB(240, 248, 255));
        DrawTextW(mem, L"Explorer Net", -1, &g_app.btn_explorer_net, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // ---- TAB 2: NETWORK ADAPTERS, QUICK DNS & ICS ----
    else if (tab == FlyoutTab::Adapters) {
        int y = content_top;
        SelectObject(mem, g_app.font_bold);
        SetTextColor(mem, RGB(180, 208, 245));
        RECT h1{S(16), y, w - S(16), y + S(18)};
        DrawTextW(mem, L"Network Adapters (64-bit Counters)", -1, &h1, DT_LEFT | DT_SINGLELINE);
        y += S(22);

        int shown_if = 0;
        for (const auto& iface : ifaces_copy) {
            if (iface.kind == STARNET_ADAPTER_LOOPBACK) continue;
            if (shown_if >= 5 || y + S(52) > content_bottom - S(72)) break;
            RECT r{S(14), y, w - S(14), y + S(46)};
            draw_rounded_box(mem, r, RGB(25, 33, 47),
                             iface.oper_up ? RGB(54, 110, 96) : RGB(54, 62, 76), 6);
            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, iface.oper_up ? RGB(104, 232, 160) : RGB(150, 160, 175));
            RECT r1{S(22), y + S(4), w - S(22), y + S(21)};
            DrawTextW(mem, utf8_to_wide((iface.oper_up ? "● " : "○ ") + iface.friendly_name +
                                        "  —  " + starnet::format_ipv4(iface.ipv4_addr)).c_str(),
                      -1, &r1, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(148, 172, 206));
            RECT r2{S(22), y + S(24), w - S(22), y + S(41)};
            DrawTextW(mem, utf8_to_wide("GW " + (iface.has_default_gateway ? starnet::format_ipv4(iface.ipv4_gateway) : "-") +
                                        " • RX " + format_bytes_short(iface.rx_bytes) +
                                        " / TX " + format_bytes_short(iface.tx_bytes)).c_str(),
                      -1, &r2, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
            y += S(52);
            ++shown_if;
        }

        int bw = (w - S(40)) / 3;
        int row1_y = content_bottom - S(64);
        int row2_y = content_bottom - S(30);
        g_app.btn_dns_cf    = {S(14), row1_y, S(14) + bw, row1_y + S(28)};
        g_app.btn_dns_q9    = {S(20) + bw, row1_y, S(20) + bw * 2, row1_y + S(28)};
        g_app.btn_dns_auto  = {S(26) + bw * 2, row1_y, w - S(14), row1_y + S(28)};
        g_app.btn_copy_ip   = {S(14), row2_y, S(14) + bw, row2_y + S(28)};
        g_app.btn_reconcile = {S(20) + bw, row2_y, S(20) + bw * 2, row2_y + S(28)};
        g_app.btn_net_reset = {S(26) + bw * 2, row2_y, w - S(14), row2_y + S(28)};

        draw_rounded_box(mem, g_app.btn_dns_cf, RGB(32, 46, 70), RGB(68, 96, 138), 6);
        draw_rounded_box(mem, g_app.btn_dns_q9, RGB(32, 46, 70), RGB(68, 96, 138), 6);
        draw_rounded_box(mem, g_app.btn_dns_auto, RGB(32, 46, 70), RGB(68, 96, 138), 6);
        draw_rounded_box(mem, g_app.btn_copy_ip, RGB(36, 48, 68), RGB(70, 92, 126), 6);
        draw_rounded_box(mem, g_app.btn_reconcile, RGB(22, 108, 200), RGB(64, 162, 255), 6);
        draw_rounded_box(mem, g_app.btn_net_reset, RGB(88, 42, 34), RGB(184, 90, 74), 6);

        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(238, 246, 255));
        DrawTextW(mem, L"DNS 1.1.1.1", -1, &g_app.btn_dns_cf, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"DNS 9.9.9.9", -1, &g_app.btn_dns_q9, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"DNS Auto", -1, &g_app.btn_dns_auto, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"Copy My IP", -1, &g_app.btn_copy_ip, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"Reconcile ICS", -1, &g_app.btn_reconcile, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"Net Reset", -1, &g_app.btn_net_reset, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // ---- TAB 3: INFO & STACK DIAGNOSTICS ----
    else if (tab == FlyoutTab::Stack) {
        int y = content_top;
        RECT box{S(14), y, w - S(14), content_bottom - S(40)};
        draw_rounded_box(mem, box, RGB(22, 29, 42), RGB(50, 64, 88), 8);

        SelectObject(mem, g_app.font_mono);
        SetTextColor(mem, RGB(196, 222, 252));
        int ly = y + S(10);
        int line_h = S(17);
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
                RECT lr{S(24), ly, w - S(24), ly + line_h};
                DrawTextW(mem, utf8_to_wide(l).c_str(), -1, &lr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
                ly += line_h + S(1);
            }
        } else {
            for (const auto& l : status_lines_copy) {
                if (ly + line_h > box.bottom - S(8)) break;
                RECT lr{S(24), ly, w - S(24), ly + line_h};
                DrawTextW(mem, utf8_to_wide(l).c_str(), -1, &lr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
                ly += line_h;
            }
            if (!lease_lines_copy.empty() && ly + line_h * 2 < box.bottom - S(8)) {
                ly += S(6);
                SetTextColor(mem, RGB(120, 220, 168));
                RECT lh{S(24), ly, w - S(24), ly + line_h};
                DrawTextW(mem, L"Active DHCP Leases:", -1, &lh, DT_LEFT | DT_SINGLELINE);
                ly += line_h;
                for (const auto& ll : lease_lines_copy) {
                    if (ly + line_h > box.bottom - S(6)) break;
                    RECT lr{S(28), ly, w - S(24), ly + line_h};
                    DrawTextW(mem, utf8_to_wide(ll).c_str(), -1, &lr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
                    ly += line_h;
                }
            }
        }

        int bw = (w - S(40)) / 3;
        int by = content_bottom - S(32);
        g_app.btn_adblock_toggle = {S(14), by, S(14) + bw, by + S(28)};
        g_app.btn_explorer_net   = {S(20) + bw, by, S(20) + bw * 2, by + S(28)};
        g_app.btn_console        = {S(26) + bw * 2, by, w - S(14), by + S(28)};

        draw_rounded_box(mem, g_app.btn_adblock_toggle, adblock_on ? RGB(22, 126, 82) : RGB(36, 48, 68),
                         adblock_on ? RGB(74, 222, 128) : RGB(70, 92, 126), 6);
        draw_rounded_box(mem, g_app.btn_explorer_net, RGB(26, 74, 138), RGB(72, 152, 244), 6);
        draw_rounded_box(mem, g_app.btn_console, RGB(28, 86, 156), RGB(68, 152, 242), 6);

        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(240, 248, 255));
        DrawTextW(mem, adblock_on ? L"AdBlock: ON" : L"AdBlock: OFF", -1, &g_app.btn_adblock_toggle,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"Explorer Net", -1, &g_app.btn_explorer_net,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"Diagnostics", -1, &g_app.btn_console,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // ---- TAB 4: DROP-IN SYSTEM DLLs & EXPLORER SHELL NAMESPACE ----
    else {
        int y = content_top;
        SelectObject(mem, g_app.font_bold);
        SetTextColor(mem, RGB(180, 208, 245));
        RECT h1{S(16), y, w - S(16), y + S(18)};
        DrawTextW(mem, L"Drop-In Windows System DLL Replacements", -1, &h1, DT_LEFT | DT_SINGLELINE);
        y += S(22);

        const wchar_t* dll_desc[4] = {
            L"Wi-Fi Native API proxy (Win11 24H2 Location bypass)",
            L"DNS Resolver proxy (*.starnet / AdBlock / cache)",
            L"IP Helper proxy (Adapter & routing hooks)",
            L"Winsock2 proxy (Per-app NIC bind & SOCKS5 policy)"
        };

        for (int i = 0; i < 4; ++i) {
            bool active = dll_swapped[i];
            RECT rr{S(14), y, w - S(14), y + S(56)};
            RECT ab{w - S(104), y + S(14), w - S(22), y + S(42)};
            g_app.dll_rows[i].row_rect = rr;
            g_app.dll_rows[i].action_btn = ab;

            draw_rounded_box(mem, rr, active ? RGB(22, 46, 42) : RGB(25, 33, 47),
                             active ? RGB(56, 178, 128) : RGB(52, 65, 88), 8);

            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, active ? RGB(112, 242, 174) : RGB(236, 244, 255));
            RECT nr{S(24), y + S(8), w - S(112), y + S(26)};
            std::wstring label = utf8_to_wide(std::string(kManagedDllNames[i]) +
                                              (active ? "  [STARNET PROXY]" : "  [WINDOWS ORIG]"));
            DrawTextW(mem, label.c_str(), -1, &nr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(148, 172, 206));
            RECT dr{S(24), y + S(30), w - S(112), y + S(48)};
            DrawTextW(mem, dll_desc[i], -1, &dr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

            draw_rounded_box(mem, ab, active ? RGB(106, 46, 42) : RGB(22, 108, 200),
                             active ? RGB(214, 96, 86) : RGB(72, 168, 255), 6);
            SetTextColor(mem, RGB(244, 248, 255));
            DrawTextW(mem, active ? L"Restore" : L"Replace", -1, &ab, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            y += S(62);
        }

        int half_w = (w - S(34)) / 2;
        int by = content_bottom - S(32);
        g_app.btn_dll_restore_all = {S(14), by, S(14) + half_w, by + S(28)};
        g_app.btn_explorer_net    = {S(20) + half_w, by, w - S(14), by + S(28)};

        draw_rounded_box(mem, g_app.btn_dll_restore_all, RGB(94, 42, 38), RGB(194, 90, 78), 6);
        draw_rounded_box(mem, g_app.btn_explorer_net, RGB(24, 94, 178), RGB(72, 168, 255), 6);

        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(244, 248, 255));
        DrawTextW(mem, L"Restore All Originals", -1, &g_app.btn_dll_restore_all,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"Open Explorer Network", -1, &g_app.btn_explorer_net,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // ---- PERSISTENT FOOTER: STATUS + DRAG-DROP + PROGRESS BAR ----
    g_app.drop_zone = {S(14), h - footer_h, w - S(14), h - S(12)};
    draw_rounded_box(mem, g_app.drop_zone, RGB(22, 36, 56), RGB(56, 132, 214), 10);

    SelectObject(mem, g_app.font_bold);
    SetTextColor(mem, RGB(164, 212, 255));
    RECT dz1{S(24), g_app.drop_zone.top + S(6), w - S(24), g_app.drop_zone.top + S(23)};
    std::wstring drop_title = (tab == FlyoutTab::Wifi) ? L"StarNet Taskbar Wi-Fi Flyout"
                                                       : L"Drop Files Anywhere to Stream";
    if (tab != FlyoutTab::Wifi && !peers_copy.empty() && selected >= 0 && selected < static_cast<int>(peers_copy.size())) {
        drop_title = L"Drop Files -> " + utf8_to_wide(peers_copy[selected].name);
    }
    DrawTextW(mem, drop_title.c_str(), -1, &dz1, DT_CENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    SelectObject(mem, g_app.font_small);
    SetTextColor(mem, RGB(210, 224, 242));
    RECT dz2{S(22), g_app.drop_zone.top + S(25), w - S(22), g_app.drop_zone.top + S(56)};
    DrawTextW(mem, utf8_to_wide(status_copy).c_str(), -1, &dz2, DT_CENTER | DT_WORDBREAK);

    RECT bar_bg{S(26), g_app.drop_zone.bottom - S(18), w - S(26), g_app.drop_zone.bottom - S(8)};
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

    // Position or hide inline dark-themed Win32 EDIT controls cleanly
    sync_inline_edit_position(g_app.edit_ssid, desired_ssid_rc, show_ssid_edit);
    sync_inline_edit_position(g_app.edit_pass, desired_pass_rc, show_pass_edit);
}

LRESULT CALLBACK floating_pill_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            DragAcceptFiles(hwnd, TRUE);
            return 0;
        case WM_DROPFILES: {
            HDROP hdrop = reinterpret_cast<HDROP>(wp);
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
            if (!dropped_paths.empty()) {
                TrayPeer target;
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    if (!g_app.peers.empty()) {
                        int idx = std::clamp(g_app.selected_index, 0, static_cast<int>(g_app.peers.size()) - 1);
                        target = g_app.peers[idx];
                    } else {
                        target.id = "*";
                        target.name = "Any Phone / Device (QR Drop)";
                        target.protocol = "qr-any";
                        target.fs_port = g_app.cfg.file_share_port;
                    }
                }
                if (g_app.hwnd) {
                    FlyoutTab dt = FlyoutTab::Devices;
                    open_or_toggle_flyout(g_app.hwnd, true, &dt, false);
                }
                start_upload_files_to_peer(target, std::move(dropped_paths));
            }
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc{};
            GetClientRect(hwnd, &rc);
            int w = rc.right - rc.left;
            int h = rc.bottom - rc.top;
            HDC mem = CreateCompatibleDC(hdc);
            HBITMAP bmp = CreateCompatibleBitmap(hdc, w, h);
            HGDIOBJ old = SelectObject(mem, bmp);

            HBRUSH bg = CreateSolidBrush(RGB(14, 22, 38));
            FillRect(mem, &rc, bg);
            DeleteObject(bg);
            bool direct = false, conn = false;
            uint32_t sig = 0;
            std::string label = "Wi-Fi";
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                direct = (g_app.wifi_engine_mode == "direct");
                for (const auto& wn : g_app.wifi_networks) {
                    if (wn.connected) { conn = true; sig = wn.signal_quality; label = wn.ssid; break; }
                }
            }
            draw_rounded_box(mem, {0, 0, w, h}, RGB(18, 30, 50),
                             direct ? RGB(52, 211, 153) : (conn ? RGB(72, 178, 255) : RGB(90, 118, 160)), 10);
            if (g_app.icon_wifi_current) {
                DrawIconEx(mem, S(7), (h - S(18)) / 2, g_app.icon_wifi_current, S(18), S(18), 0, nullptr, DI_NORMAL);
            }
            SetBkMode(mem, TRANSPARENT);
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(236, 246, 255));
            RECT tr{S(30), 0, w - (conn ? S(28) : S(8)), h};
            DrawTextW(mem, utf8_to_wide(label).c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            if (conn) {
                draw_signal_bars(mem, w - S(24), (h - S(12)) / 2, sig, true);
            }

            BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
            DeleteObject(bmp);
            DeleteDC(mem);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_LBUTTONDOWN: {
            SetCapture(hwnd);
            g_app.pill_dragging = true;
            POINT cur{};
            GetCursorPos(&cur);
            g_app.pill_down_screen = cur;
            RECT wr{};
            GetWindowRect(hwnd, &wr);
            g_app.pill_drag_offset = {cur.x - wr.left, cur.y - wr.top};
            return 0;
        }
        case WM_MOUSEMOVE: {
            if (g_app.pill_dragging && (wp & MK_LBUTTON)) {
                POINT cur{};
                GetCursorPos(&cur);
                SetWindowPos(hwnd, HWND_TOPMOST,
                             cur.x - g_app.pill_drag_offset.x,
                             cur.y - g_app.pill_drag_offset.y,
                             0, 0, SWP_NOSIZE | SWP_NOACTIVATE);
            }
            return 0;
        }
        case WM_LBUTTONUP: {
            if (g_app.pill_dragging) {
                g_app.pill_dragging = false;
                ReleaseCapture();
                POINT cur{};
                GetCursorPos(&cur);
                int dx = cur.x - g_app.pill_down_screen.x;
                int dy = cur.y - g_app.pill_down_screen.y;
                if (dx * dx + dy * dy <= 25 && g_app.hwnd) {
                    FlyoutTab t = FlyoutTab::Wifi;
                    open_or_toggle_flyout(g_app.hwnd, false, &t, true);
                    if (IsWindowVisible(g_app.hwnd)) {
                        std::thread([]() { poll_state_once(true); }).detach();
                    }
                } else {
                    // Smart Edge & Corner Snapping within 24px of screen work area
                    RECT wr{}, wa{};
                    GetWindowRect(hwnd, &wr);
                    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
                    int pw = wr.right - wr.left;
                    int ph = wr.bottom - wr.top;
                    int nx = wr.left, ny = wr.top;
                    const int snap = S(24);
                    if (std::abs(nx - wa.left) <= snap || nx < wa.left) nx = wa.left + S(6);
                    else if (std::abs((nx + pw) - wa.right) <= snap || nx + pw > wa.right) nx = wa.right - pw - S(6);
                    if (std::abs(ny - wa.top) <= snap || ny < wa.top) ny = wa.top + S(6);
                    else if (std::abs((ny + ph) - wa.bottom) <= snap || ny + ph > wa.bottom) ny = wa.bottom - ph - S(6);
                    SetWindowPos(hwnd, HWND_TOPMOST, nx, ny, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE);
                }
            }
            return 0;
        }
        case WM_RBUTTONUP: {
            if (g_app.hwnd) PostMessageW(g_app.hwnd, WM_STARNET_WIFI_TRAY, 2, WM_RBUTTONUP);
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

bool detect_windows_light_theme() {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER,
                      L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
                      0, KEY_READ, &hk) == ERROR_SUCCESS) {
        DWORD val = 0, sz = sizeof(val);
        bool light = (RegQueryValueExW(hk, L"AppsUseLightTheme", nullptr, nullptr,
                                       reinterpret_cast<LPBYTE>(&val), &sz) == ERROR_SUCCESS && val == 1u);
        RegCloseKey(hk);
        return light;
    }
    return false;
}

void sync_flyout_theme(HWND hwnd) {
    bool light = false;
    if (g_app.cfg.theme_mode == "light") light = true;
    else if (g_app.cfg.theme_mode == "dark") light = false;
    else light = detect_windows_light_theme();
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.light_theme = light;
    }
    // Dynamically apply Win11 rounded corners + dark/light frame via dwmapi.dll (zero XP static import!)
    HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
    if (dwm) {
        typedef HRESULT (WINAPI *DwmSetWindowAttributeFn)(HWND, DWORD, LPCVOID, DWORD);
        DwmSetWindowAttributeFn fn_set = nullptr;
        FARPROC p = GetProcAddress(dwm, "DwmSetWindowAttribute");
        if (p) {
            std::memcpy(&fn_set, &p, sizeof(fn_set));
            DWORD corner = 2u; // DWMWCP_ROUND
            fn_set(hwnd, 33u /* DWMWA_WINDOW_CORNER_PREFERENCE */, &corner, sizeof(corner));
            BOOL dark = light ? FALSE : TRUE;
            fn_set(hwnd, 20u /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));
        }
        FreeLibrary(dwm);
    }
}

void parse_hotkey_spec(const std::string& spec, UINT& out_mods, UINT& out_vk) {
    out_mods = MOD_CONTROL | MOD_ALT;
    out_vk = 'W';
    if (spec.empty()) return;
    UINT mods = 0;
    UINT vk = 0;
    std::istringstream iss(spec);
    std::string tok;
    while (std::getline(iss, tok, '+')) {
        std::string low;
        for (char c : tok) {
            if (c != ' ') low.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
        if (low == "ctrl" || low == "control") mods |= MOD_CONTROL;
        else if (low == "alt") mods |= MOD_ALT;
        else if (low == "shift") mods |= MOD_SHIFT;
        else if (low == "win") mods |= MOD_WIN;
        else if (low.size() == 1 && std::isalnum(static_cast<unsigned char>(low[0]))) {
            vk = static_cast<UINT>(std::toupper(static_cast<unsigned char>(low[0])));
        }
    }
    if (mods != 0 && vk != 0) {
        out_mods = mods;
        out_vk = vk;
    }
}

LRESULT CALLBACK flyout_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (g_app.wm_taskbar_created != 0 && msg == g_app.wm_taskbar_created) {
        add_or_update_tray_icons(NIM_ADD);
        return 0;
    }
    if (g_app.wm_open_wifi_flyout != 0 && msg == g_app.wm_open_wifi_flyout) {
        FlyoutTab t = FlyoutTab::Wifi;
        open_or_toggle_flyout(hwnd, true, &t, false);
        std::thread([]() { poll_state_once(true); }).detach();
        return 0;
    }

    switch (msg) {
        case WM_CREATE: {
            DragAcceptFiles(hwnd, TRUE);
            register_clipboard_listener(hwnd);
            SetTimer(hwnd, TIMER_POLL_STATE, 3000, nullptr);
            sync_flyout_theme(hwnd);
            // Configurable global hotkey (default Ctrl+Alt+W) opens Wi-Fi Flyout even if explorer.exe is dead!
            UINT hk_mods = MOD_CONTROL | MOD_ALT, hk_vk = 'W';
            parse_hotkey_spec(g_app.cfg.flyout_hotkey, hk_mods, hk_vk);
            RegisterHotKey(hwnd, HOTKEY_WIFI_FLYOUT, hk_mods, hk_vk);

            g_app.edit_bg_brush = CreateSolidBrush(RGB(14, 20, 32));
            g_app.edit_ssid = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | ES_AUTOHSCROLL,
                0, 0, S(120), S(22), hwnd,
                reinterpret_cast<HMENU>(static_cast<intptr_t>(IDC_INLINE_SSID)), nullptr, nullptr);
            g_app.edit_pass = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | ES_AUTOHSCROLL | ES_PASSWORD,
                0, 0, S(120), S(22), hwnd,
                reinterpret_cast<HMENU>(static_cast<intptr_t>(IDC_INLINE_PASS)), nullptr, nullptr);
            if (g_app.edit_ssid) {
                SendMessageW(g_app.edit_ssid, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.font_regular), TRUE);
                g_app.orig_edit_ssid_proc = reinterpret_cast<WNDPROC>(
                    SetWindowLongPtrW(g_app.edit_ssid, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(inline_edit_subclass_proc)));
            }
            if (g_app.edit_pass) {
                SendMessageW(g_app.edit_pass, WM_SETFONT, reinterpret_cast<WPARAM>(g_app.font_regular), TRUE);
                g_app.orig_edit_pass_proc = reinterpret_cast<WNDPROC>(
                    SetWindowLongPtrW(g_app.edit_pass, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(inline_edit_subclass_proc)));
            }
            return 0;
        }

        case WM_HOTKEY:
            if (static_cast<int>(wp) == HOTKEY_WIFI_FLYOUT) {
                FlyoutTab t = FlyoutTab::Wifi;
                open_or_toggle_flyout(hwnd, false, &t, false);
                if (IsWindowVisible(hwnd)) {
                    std::thread([]() { poll_state_once(true); }).detach();
                }
            }
            return 0;

        case WM_SETTINGCHANGE:
            sync_flyout_theme(hwnd);
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;

        case WM_CTLCOLOREDIT: {
            HDC ehdc = reinterpret_cast<HDC>(wp);
            SetTextColor(ehdc, RGB(240, 246, 255));
            SetBkColor(ehdc, RGB(14, 20, 32));
            return reinterpret_cast<LRESULT>(g_app.edit_bg_brush);
        }

        case WM_STARNET_EDIT_OK:
            submit_inline_wifi_form();
            return 0;

        case WM_STARNET_EDIT_ESC:
            collapse_inline_wifi_editor();
            InvalidateRect(hwnd, nullptr, FALSE);
            SetFocus(hwnd);
            return 0;


        case WM_CLIPBOARDUPDATE: {
            bool auto_sync = false;
            { std::lock_guard<std::mutex> lk(g_app.mu); auto_sync = g_app.auto_clipboard_sync; }
            if (auto_sync) sync_clipboard_with_selected_peer(true);
            return 0;
        }

        case WM_MOUSEWHEEL: {
            int delta = GET_WHEEL_DELTA_WPARAM(wp);
            std::lock_guard<std::mutex> lk(g_app.mu);
            if (g_app.active_tab == FlyoutTab::Wifi && !g_app.wifi_networks.empty()) {
                if (delta < 0 && g_app.wifi_scroll + 1 < static_cast<int>(g_app.wifi_networks.size())) {
                    ++g_app.wifi_scroll;
                } else if (delta > 0 && g_app.wifi_scroll > 0) {
                    --g_app.wifi_scroll;
                }
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }

        case WM_TIMER:
            if (wp == TIMER_POLL_STATE) {
                std::thread([]() { poll_state_once(false); }).detach();
            }
            return 0;

        case WM_STARNET_REFRESHED:
            add_or_update_tray_icons(NIM_MODIFY);
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;

        case WM_STARNET_PROGRESS:
            InvalidateRect(hwnd, nullptr, FALSE);
            return 0;

        case WM_STARNET_SHOW_DROP_QR: {
            std::string title, url;
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                title = g_app.pending_qr_title;
                url = g_app.pending_qr_url;
                g_app.pending_qr_title.clear();
                g_app.pending_qr_url.clear();
            }
            if (!url.empty()) {
                show_wifi_qr_popup(hwnd, title.empty() ? "StarNet Instant Drop" : title, url);
            }
            return 0;
        }

        case WM_ACTIVATE:
            if (LOWORD(wp) == WA_INACTIVE) {
                // Keep flyout open if user clicked into our own inline EDIT controls, floating pill, or modal dialog
                HWND next_wnd = reinterpret_cast<HWND>(lp);
                if (next_wnd && (next_wnd == g_app.edit_ssid || next_wnd == g_app.edit_pass ||
                                 next_wnd == g_app.pill_hwnd || GetParent(next_wnd) == hwnd)) {
                    return 0;
                }
                bool should_hide = false;
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    should_hide = (!g_app.pinned && !g_app.dialog_open && !g_app.transferring);
                }
                if (should_hide) {
                    hide_inline_inputs();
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
                if (PtInRect(&g_app.cards[i].card_rect, pt)) { new_hover = static_cast<int>(i); break; }
            }
            int new_whover = -1;
            for (const auto& wl : g_app.wifi_rows) {
                if (PtInRect(&wl.row_rect, pt)) { new_whover = static_cast<int>(wl.wifi_index); break; }
            }
            bool changed = false;
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                if (g_app.hover_index != new_hover) { g_app.hover_index = new_hover; changed = true; }
                if (g_app.hover_wifi_index != new_whover) { g_app.hover_wifi_index = new_whover; changed = true; }
            }
            if (changed) InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }

        case WM_KEYDOWN: {
            FlyoutTab cur_tab = FlyoutTab::Wifi;
            std::vector<starnet::WifiNetwork> wcopy;
            int kb_idx = -1;
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                cur_tab = g_app.active_tab;
                wcopy = g_app.wifi_networks;
                kb_idx = g_app.kb_wifi_index;
            }
            if (wp == VK_ESCAPE) {
                bool had_exp = false;
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    had_exp = !g_app.expanded_ssid.empty() || g_app.joining_hidden || g_app.wifi_show_channels;
                    g_app.wifi_show_channels = false;
                }
                if (had_exp) {
                    collapse_inline_wifi_editor();
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else {
                    hide_inline_inputs();
                    ShowWindow(hwnd, SW_HIDE);
                }
                return 0;
            }
            if (wp == VK_F5) {
                std::thread([]() { poll_state_once(true); }).detach();
                return 0;
            }
            if (wp == VK_TAB) {
                collapse_inline_wifi_editor();
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    int nt = (static_cast<int>(g_app.active_tab) + 1) % 5;
                    g_app.active_tab = static_cast<FlyoutTab>(nt);
                }
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (cur_tab == FlyoutTab::Wifi && !wcopy.empty()) {
                if (wp == VK_DOWN) {
                    kb_idx = (kb_idx + 1) % static_cast<int>(wcopy.size());
                    {
                        std::lock_guard<std::mutex> lk(g_app.mu);
                        g_app.kb_wifi_index = kb_idx;
                        if (kb_idx >= g_app.wifi_scroll + 6) g_app.wifi_scroll = kb_idx - 5;
                        else if (kb_idx < g_app.wifi_scroll) g_app.wifi_scroll = kb_idx;
                    }
                    InvalidateRect(hwnd, nullptr, FALSE);
                    return 0;
                }
                if (wp == VK_UP) {
                    kb_idx = (kb_idx <= 0) ? (static_cast<int>(wcopy.size()) - 1) : (kb_idx - 1);
                    {
                        std::lock_guard<std::mutex> lk(g_app.mu);
                        g_app.kb_wifi_index = kb_idx;
                        if (kb_idx < g_app.wifi_scroll) g_app.wifi_scroll = kb_idx;
                        else if (kb_idx >= g_app.wifi_scroll + 6) g_app.wifi_scroll = std::max(0, kb_idx - 5);
                    }
                    InvalidateRect(hwnd, nullptr, FALSE);
                    return 0;
                }
                if (wp == VK_RETURN && kb_idx >= 0 && kb_idx < static_cast<int>(wcopy.size())) {
                    const auto& wn = wcopy[static_cast<size_t>(kb_idx)];
                    bool already_exp = false;
                    {
                        std::lock_guard<std::mutex> lk(g_app.mu);
                        already_exp = (g_app.expanded_ssid == wn.ssid);
                        if (!already_exp) {
                            g_app.expanded_ssid = wn.ssid;
                            g_app.expanded_force_key = false;
                            g_app.joining_hidden = false;
                            g_app.wifi_show_channels = false;
                        }
                    }
                    if (already_exp && !wn.connected && (!wn.secured || wn.has_profile)) {
                        trigger_wifi_connect_async(wn.ssid, "", wn.auth, false);
                    } else {
                        InvalidateRect(hwnd, nullptr, FALSE);
                        UpdateWindow(hwnd);
                        if (wn.secured && !wn.has_profile && !wn.connected && g_app.edit_pass) {
                            SetFocus(g_app.edit_pass);
                        }
                    }
                    return 0;
                }
            }
            return 0;
        }

        case WM_LBUTTONDOWN: {
            POINT pt{static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp))};
            if (PtInRect(&g_app.btn_close, pt)) { hide_inline_inputs(); ShowWindow(hwnd, SW_HIDE); return 0; }
            if (PtInRect(&g_app.btn_pin, pt)) {
                { std::lock_guard<std::mutex> lk(g_app.mu); g_app.pinned = !g_app.pinned; }
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (PtInRect(&g_app.btn_wifi_mode, pt)) {
                cycle_wifi_engine_mode_async();
                return 0;
            }
            if (PtInRect(&g_app.btn_wifi_channels, pt)) {
                collapse_inline_wifi_editor();
                { std::lock_guard<std::mutex> lk(g_app.mu); g_app.wifi_show_channels = !g_app.wifi_show_channels; }
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (PtInRect(&g_app.btn_captive_open, pt)) {
                std::string curl;
                { std::lock_guard<std::mutex> lk(g_app.mu); curl = g_app.captive_portal_url; }
                if (!curl.empty()) {
                    ShellExecuteW(nullptr, L"open", utf8_to_wide(curl).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                }
                return 0;
            }
            if (PtInRect(&g_app.btn_refresh, pt) || PtInRect(&g_app.btn_wifi_scan, pt)) {
                std::thread([]() { poll_state_once(true); }).detach();
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (PtInRect(&g_app.btn_local_share, pt)) { open_local_share_folder(); return 0; }

            // 5-Tab switching
            for (int i = 0; i < 5; ++i) {
                if (PtInRect(&g_app.tab_rects[i], pt)) {
                    collapse_inline_wifi_editor();
                    {
                        std::lock_guard<std::mutex> lk(g_app.mu);
                        g_app.active_tab = static_cast<FlyoutTab>(i);
                    }
                    if (i == 0 || i == 4) std::thread([active_scan = (i == 0)]() { poll_state_once(active_scan); }).detach();
                    InvalidateRect(hwnd, nullptr, FALSE);
                    return 0;
                }
            }

            // Hidden Wi-Fi toggle & inline Hidden form buttons
            if (PtInRect(&g_app.btn_wifi_hidden, pt)) {
                bool next_h = false;
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    next_h = !g_app.joining_hidden;
                    g_app.joining_hidden = next_h;
                    g_app.wifi_show_channels = false;
                    g_app.expanded_ssid.clear();
                    g_app.expanded_force_key = false;
                    g_app.show_password = false;
                }
                if (g_app.edit_ssid) SetWindowTextW(g_app.edit_ssid, L"");
                if (g_app.edit_pass) {
                    SetWindowTextW(g_app.edit_pass, L"");
                    SendMessageW(g_app.edit_pass, EM_SETPASSWORDCHAR, L'*', 0);
                }
                InvalidateRect(hwnd, nullptr, FALSE);
                UpdateWindow(hwnd);
                if (next_h && g_app.edit_ssid) SetFocus(g_app.edit_ssid);
                return 0;
            }
            if (PtInRect(&g_app.btn_hidden_show, pt)) {
                bool sp = false;
                { std::lock_guard<std::mutex> lk(g_app.mu); g_app.show_password = !g_app.show_password; sp = g_app.show_password; }
                if (g_app.edit_pass) {
                    SendMessageW(g_app.edit_pass, EM_SETPASSWORDCHAR, sp ? 0 : L'*', 0);
                    InvalidateRect(g_app.edit_pass, nullptr, TRUE);
                }
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (PtInRect(&g_app.btn_hidden_connect, pt)) { submit_inline_wifi_form(); return 0; }
            if (PtInRect(&g_app.btn_hidden_cancel, pt))  { collapse_inline_wifi_editor(); InvalidateRect(hwnd, nullptr, FALSE); return 0; }

            // Inline Expandable Wi-Fi Network Rows
            std::vector<starnet::WifiNetwork> wifi_copy;
            { std::lock_guard<std::mutex> lk(g_app.mu); wifi_copy = g_app.wifi_networks; }
            for (const auto& wl : g_app.wifi_rows) {
                if (wl.wifi_index >= wifi_copy.size()) continue;
                const auto& wn = wifi_copy[wl.wifi_index];

                if (wl.expanded) {
                    if (PtInRect(&wl.pref_autoconn_btn, pt) || PtInRect(&wl.pref_randmac_btn, pt) || PtInRect(&wl.pref_metered_btn, pt)) {
                        bool na = PtInRect(&wl.pref_autoconn_btn, pt) ? !wn.auto_connect : wn.auto_connect;
                        bool nr = PtInRect(&wl.pref_randmac_btn, pt) ? !wn.randomize_mac : wn.randomize_mac;
                        bool nm = PtInRect(&wl.pref_metered_btn, pt) ? !wn.metered : wn.metered;
                        std::string ssid = wn.ssid;
                        {
                            std::lock_guard<std::mutex> lk(g_app.mu);
                            if (wl.wifi_index < g_app.wifi_networks.size()) {
                                g_app.wifi_networks[wl.wifi_index].auto_connect = na;
                                g_app.wifi_networks[wl.wifi_index].randomize_mac = nr;
                                g_app.wifi_networks[wl.wifi_index].metered = nm;
                            }
                            g_app.status_text = "Updated preferences for '" + ssid + "'";
                        }
                        std::thread([ssid, na, nr, nm]() {
                            if (g_app.hal) g_app.hal->update_wifi_profile_prefs(ssid, na, nr, nm, "");
                        }).detach();
                        InvalidateRect(hwnd, nullptr, FALSE);
                        return 0;
                    }
                    if (PtInRect(&wl.show_btn, pt)) {
                        bool sp = false;
                        { std::lock_guard<std::mutex> lk(g_app.mu); g_app.show_password = !g_app.show_password; sp = g_app.show_password; }
                        if (g_app.edit_pass) {
                            SendMessageW(g_app.edit_pass, EM_SETPASSWORDCHAR, sp ? 0 : L'*', 0);
                            InvalidateRect(g_app.edit_pass, nullptr, TRUE);
                        }
                        InvalidateRect(hwnd, nullptr, FALSE);
                        return 0;
                    }
                    if (PtInRect(&wl.cancel_btn, pt)) {
                        collapse_inline_wifi_editor();
                        InvalidateRect(hwnd, nullptr, FALSE);
                        return 0;
                    }
                    if (PtInRect(&wl.primary_btn, pt)) {
                        if (wn.connected) {
                            trigger_wifi_disconnect_async();
                        } else if (wl.has_password_input) {
                            submit_inline_wifi_form();
                        } else {
                            trigger_wifi_connect_async(wn.ssid, "", wn.auth, false);
                        }
                        return 0;
                    }
                    if (PtInRect(&wl.aux_btn, pt)) {
                        if (wn.connected) {
                            trigger_wifi_qr_for_ssid(hwnd, wn.ssid, wn.auth);
                        } else if (wn.has_profile) {
                            {
                                std::lock_guard<std::mutex> lk(g_app.mu);
                                g_app.expanded_force_key = true;
                                g_app.show_password = false;
                            }
                            if (g_app.edit_pass) {
                                SetWindowTextW(g_app.edit_pass, L"");
                                SendMessageW(g_app.edit_pass, EM_SETPASSWORDCHAR, L'*', 0);
                            }
                            InvalidateRect(hwnd, nullptr, FALSE);
                            UpdateWindow(hwnd);
                            if (g_app.edit_pass) SetFocus(g_app.edit_pass);
                        }
                        return 0;
                    }
                    if (PtInRect(&wl.aux2_btn, pt)) {
                        std::string ssid = wn.ssid;
                        collapse_inline_wifi_editor();
                        std::thread([ssid]() {
                            if (!starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-forget-hex " + starnet::ipc_hex_encode(ssid))) {
                                if (g_app.hal) g_app.hal->forget_wifi_profile(ssid);
                            }
                            { std::lock_guard<std::mutex> lk(g_app.mu); g_app.status_text = "Forgot Wi-Fi profile '" + ssid + "'"; }
                            poll_state_once(true);
                        }).detach();
                        return 0;
                    }
                    if (PtInRect(&wl.header_rect, pt)) {
                        collapse_inline_wifi_editor();
                        InvalidateRect(hwnd, nullptr, FALSE);
                        return 0;
                    }
                } else if (PtInRect(&wl.row_rect, pt)) {
                    // Expand clicked Wi-Fi network card inline!
                    bool will_need_pass = (!wn.connected && wn.secured && !wn.has_profile);
                    {
                        std::lock_guard<std::mutex> lk(g_app.mu);
                        g_app.joining_hidden = false;
                        g_app.expanded_ssid = wn.ssid;
                        g_app.expanded_force_key = false;
                        g_app.show_password = false;
                        g_app.status_text = will_need_pass
                            ? ("Enter password for '" + wn.ssid + "' and press Enter")
                            : (wn.connected ? ("Connected to '" + wn.ssid + "'") : ("Click Connect to join '" + wn.ssid + "'"));
                    }
                    if (g_app.edit_pass) {
                        SetWindowTextW(g_app.edit_pass, L"");
                        SendMessageW(g_app.edit_pass, EM_SETPASSWORDCHAR, L'*', 0);
                    }
                    InvalidateRect(hwnd, nullptr, FALSE);
                    UpdateWindow(hwnd);
                    if (will_need_pass && g_app.edit_pass) SetFocus(g_app.edit_pass);
                    return 0;
                }
            }

            if (PtInRect(&g_app.btn_wifi_rescue, pt) || PtInRect(&g_app.btn_wifi_rescue_bar, pt)) {
                trigger_wifi_rescue_async();
                return 0;
            }
            if (PtInRect(&g_app.btn_wifi_harden, pt)) {
                std::thread([]() {
                    bool cur = false;
                    { std::lock_guard<std::mutex> lk(g_app.mu); cur = g_app.wifi_hardened; }
                    std::string mode = cur ? "off" : "on";
                    std::string msg;
                    if (auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-harden " + mode)) {
                        msg = *r;
                        while (!msg.empty() && (msg.back() == '\n' || msg.back() == '\r')) msg.pop_back();
                    } else if (g_app.hal) {
                        bool ok = g_app.hal->harden_wifi_power_management(!cur);
                        msg = ok ? "Wi-Fi power guard toggled" : "Needs Administrator / StarNetService";
                    }
                    { std::lock_guard<std::mutex> lk(g_app.mu); g_app.status_text = msg; }
                    PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
                    poll_state_once(true);
                }).detach();
                return 0;
            }
            if (PtInRect(&g_app.btn_hotspot, pt)) { trigger_hotspot_toggle_async(); return 0; }
            if (PtInRect(&g_app.btn_clipboard, pt)) { sync_clipboard_with_selected_peer(false); return 0; }
            if (PtInRect(&g_app.btn_auto_clip, pt)) {
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    g_app.auto_clipboard_sync = !g_app.auto_clipboard_sync;
                    g_app.status_text = g_app.auto_clipboard_sync ? "Auto-Clipboard Sync ENABLED" : "Auto-Clipboard Sync disabled";
                }
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (PtInRect(&g_app.btn_dns_cf, pt))   { apply_quick_dns("1.1.1.1,1.0.0.1", "Cloudflare 1.1.1.1"); return 0; }
            if (PtInRect(&g_app.btn_dns_q9, pt))   { apply_quick_dns("9.9.9.9,149.112.112.112", "Quad9 9.9.9.9"); return 0; }
            if (PtInRect(&g_app.btn_dns_auto, pt)) { apply_quick_dns("auto", "Automatic (DHCP)"); return 0; }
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
            if (PtInRect(&g_app.btn_net_reset, pt)) {
                std::thread([]() {
                    auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "net-reset");
                    if (!r && g_app.hal) g_app.hal->network_nuclear_reset();
                    { std::lock_guard<std::mutex> lk(g_app.mu); g_app.status_text = "Flushed DNS/ARP, renewed DHCP & verified Wi-Fi"; }
                    PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
                    poll_state_once(true);
                }).detach();
                return 0;
            }
            if (PtInRect(&g_app.btn_console, pt)) { open_status_console(); return 0; }
            if (PtInRect(&g_app.btn_adblock_toggle, pt)) { toggle_adblock_async(); return 0; }
            if (PtInRect(&g_app.btn_explorer_net, pt)) { open_explorer_network(); return 0; }
            if (PtInRect(&g_app.btn_dll_restore_all, pt)) {
                run_elevated_starnet_cli(L"swap restore --all", "Restoring all Windows original DLLs...");
                return 0;
            }
            for (int i = 0; i < 4; ++i) {
                if (PtInRect(&g_app.dll_rows[i].action_btn, pt)) {
                    bool is_swapped = false;
                    { std::lock_guard<std::mutex> lk(g_app.mu); is_swapped = g_app.dll_swapped[i]; }
                    std::wstring wname = utf8_to_wide(kManagedDllNames[i]);
                    if (is_swapped) {
                        run_elevated_starnet_cli(L"swap restore " + wname,
                                                 std::string("Restoring original ") + kManagedDllNames[i] + "...");
                    } else {
                        run_elevated_starnet_cli(L"swap apply " + wname + L" --both",
                                                 std::string("Applying StarNet proxy for ") + kManagedDllNames[i] + "...");
                    }
                    return 0;
                }
            }

            std::vector<TrayPeer> peers_copy;
            { std::lock_guard<std::mutex> lk(g_app.mu); peers_copy = g_app.peers; }
            for (size_t i = 0; i < g_app.cards.size() && i < peers_copy.size(); ++i) {
                if (!peers_copy[i].mac.empty() && PtInRect(&g_app.cards[i].wake_btn, pt)) {
                    std::string pname = peers_copy[i].name;
                    std::string pmac = peers_copy[i].mac;
                    std::thread([pname, pmac]() {
                        if (!starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wol " + pmac)) {
                            starnet_mac_t m{};
                            if (g_app.hal && starnet::parse_mac(pmac, m)) g_app.hal->send_wake_on_lan(m);
                        }
                        { std::lock_guard<std::mutex> lk(g_app.mu); g_app.status_text = "Sent Wake-on-LAN to " + pname; }
                        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
                    }).detach();
                    return 0;
                }
                if (peers_copy[i].protocol == "starnet" && PtInRect(&g_app.cards[i].mount_btn, pt)) {
                    mount_peer_share_async(peers_copy[i]);
                    return 0;
                }
                if (PtInRect(&g_app.cards[i].browse_btn, pt)) {
                    std::string url;
                    if (peers_copy[i].protocol == "starnet") {
                        url = "http://" + peers_copy[i].ip + ":" + std::to_string(peers_copy[i].fs_port) + "/";
                    } else {
                        url = "http://127.0.0.1:" + std::to_string(g_app.cfg.file_share_port) + "/drop";
                    }
                    ShellExecuteW(nullptr, L"open", utf8_to_wide(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                    return 0;
                }
                if (PtInRect(&g_app.cards[i].send_btn, pt)) { pick_and_send_files(hwnd, peers_copy[i]); return 0; }
                if (PtInRect(&g_app.cards[i].card_rect, pt)) {
                    { std::lock_guard<std::mutex> lk(g_app.mu); g_app.selected_index = static_cast<int>(i); }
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
            if (have_target) start_upload_files_to_peer(target, std::move(dropped_paths));
            else InvalidateRect(hwnd, nullptr, FALSE);
            return 0;
        }

        // Dedicated Wi-Fi Signal Taskbar Tray Icon (uID = 2)
        case WM_STARNET_WIFI_TRAY: {
            if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) {
                FlyoutTab t = FlyoutTab::Wifi;
                open_or_toggle_flyout(hwnd, false, &t, true);
                if (IsWindowVisible(hwnd)) {
                    std::thread([]() { poll_state_once(true); }).detach();
                }
            } else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
                std::string conn_ssid, conn_auth, emode;
                bool hotspot_on = false, direct_ok = false;
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    hotspot_on = g_app.hotspot_active;
                    emode = g_app.wifi_engine_mode;
                    direct_ok = g_app.ndis_direct_ready;
                    for (const auto& wn : g_app.wifi_networks) {
                        if (wn.connected) { conn_ssid = wn.ssid; conn_auth = wn.auth; break; }
                    }
                }
                HMENU menu = CreatePopupMenu();
                std::wstring hdr_s = conn_ssid.empty() ? L"StarNet Wi-Fi (Disconnected)"
                                                       : utf8_to_wide("StarNet Wi-Fi: " + conn_ssid);
                AppendMenuW(menu, MF_STRING | MF_DISABLED, 0, hdr_s.c_str());
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_WIFI, L"Open Wi-Fi Connect Flyout (Ctrl+Alt+W)");
                AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_SCAN, L"Scan for Wi-Fi Networks");
                AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_HIDDEN, L"Join Hidden Wi-Fi Network...");
                if (!conn_ssid.empty()) {
                    AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_QR, L"Show Connected Wi-Fi QR Code");
                    AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_DISCONN, L"Disconnect Wi-Fi");
                }
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING | (emode == "direct" ? MF_CHECKED : 0), ID_TRAY_WIFI_DIRECT,
                            L"Direct 802.11 Mode (Zero MS Services)");
                AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_TAKEOVER,
                            L"Take Over Wi-Fi (Stop MS WlanSvc -> Direct 802.11)");
                if (!direct_ok && g_app.hal && !g_app.hal->is_elevated()) {
                    AppendMenuW(menu, MF_STRING, ID_TRAY_ELEVATE, L"Restart Elevated (Unlock Direct 802.11)");
                }
                AppendMenuW(menu, MF_STRING | (g_app.pill_visible ? MF_CHECKED : 0), ID_TRAY_TOGGLE_PILL,
                            L"Show Floating Wi-Fi Pill (No Explorer Needed)");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_RESCUE, L"Revive Disappeared Wi-Fi (Win11 Fix)");
                AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_HARDEN, L"Harden Win11 Wi-Fi Power Management");
                AppendMenuW(menu, MF_STRING, ID_TRAY_HOTSPOT, hotspot_on ? L"Stop Mobile Hotspot" : L"Start Mobile Hotspot");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, L"Exit StarNet Taskbar");

                POINT cur{};
                GetCursorPos(&cur);
                SetForegroundWindow(hwnd);
                UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_BOTTOMALIGN | TPM_RIGHTALIGN,
                                          cur.x, cur.y, 0, hwnd, nullptr);
                DestroyMenu(menu);

                if (cmd == ID_TRAY_OPEN_WIFI) {
                    FlyoutTab t = FlyoutTab::Wifi;
                    open_or_toggle_flyout(hwnd, true, &t, true);
                    std::thread([]() { poll_state_once(true); }).detach();
                } else if (cmd == ID_TRAY_WIFI_SCAN) {
                    FlyoutTab t = FlyoutTab::Wifi;
                    open_or_toggle_flyout(hwnd, true, &t, true);
                    std::thread([]() { poll_state_once(true); }).detach();
                } else if (cmd == ID_TRAY_WIFI_HIDDEN) {
                    FlyoutTab t = FlyoutTab::Wifi;
                    open_or_toggle_flyout(hwnd, true, &t, true);
                    { std::lock_guard<std::mutex> lk(g_app.mu); g_app.joining_hidden = true; g_app.expanded_ssid.clear(); }
                    InvalidateRect(hwnd, nullptr, FALSE);
                    UpdateWindow(hwnd);
                    if (g_app.edit_ssid) SetFocus(g_app.edit_ssid);
                } else if (cmd == ID_TRAY_WIFI_QR) {
                    trigger_wifi_qr_for_ssid(hwnd, conn_ssid, conn_auth);
                } else if (cmd == ID_TRAY_WIFI_DISCONN) {
                    trigger_wifi_disconnect_async();
                } else if (cmd == ID_TRAY_WIFI_DIRECT) {
                    cycle_wifi_engine_mode_async(emode == "direct" ? "auto" : "direct");
                } else if (cmd == ID_TRAY_WIFI_TAKEOVER) {
                    trigger_wifi_takeover_async();
                } else if (cmd == ID_TRAY_ELEVATE) {
                    relaunch_elevated_direct();
                } else if (cmd == ID_TRAY_TOGGLE_PILL) {
                    toggle_floating_wifi_pill();
                } else if (cmd == ID_TRAY_WIFI_RESCUE) {
                    trigger_wifi_rescue_async();
                } else if (cmd == ID_TRAY_WIFI_HARDEN) {
                    std::thread([]() {
                        auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-harden on");
                        if (!r && g_app.hal) g_app.hal->harden_wifi_power_management(true);
                        show_tray_balloon(L"StarNet Wi-Fi Guard", L"Hardened Wi-Fi adapter against Win11 dropouts.", 2);
                        poll_state_once(true);
                    }).detach();
                } else if (cmd == ID_TRAY_HOTSPOT) {
                    trigger_hotspot_toggle_async();
                } else if (cmd == ID_TRAY_EXIT) {
                    DestroyWindow(hwnd);
                }
            }
            return 0;
        }

        // Main StarNet Taskbar Icon (uID = 1)
        case WM_STARNET_TRAY: {
            if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) {
                open_or_toggle_flyout(hwnd, false, nullptr, true);
                if (IsWindowVisible(hwnd)) std::thread([]() { poll_state_once(true); }).detach();
            } else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
                std::wstring header_line;
                bool is_pinned = false, is_auto_clip = false;
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    header_line = utf8_to_wide("StarNet v" + std::string(STARNET_VERSION_STR) + " (" + g_app.wan_name + ": " + g_app.wan_ip + ")");
                    is_pinned = g_app.pinned;
                    is_auto_clip = g_app.auto_clipboard_sync;
                }

                HMENU menu = CreatePopupMenu();
                AppendMenuW(menu, MF_STRING | MF_DISABLED, 0, header_line.c_str());
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_WIFI, L"Wi-Fi Connect Flyout (Ctrl+Alt+W)");
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_DEVICES, L"Devices & Drag-Drop Flyout");
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_ADAPTER, L"Adapters, DNS & ICS");
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_STACK, L"Stack Info & DHCP Leases");
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_DLLS, L"System DLLs & Proxy Manager");
                AppendMenuW(menu, MF_STRING, ID_TRAY_EXPLORER_NET, L"Open StarNet Network in Explorer");
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_WEBUI, L"Open LAN Web Control Panel (/_starnet/)");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_ADBLOCK, L"Toggle DNS Ad/Tracker Blocker");
                AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_TAKEOVER, L"Take Over Wi-Fi (Direct 802.11 / Zero MS Services)");
                AppendMenuW(menu, MF_STRING | (g_app.pill_visible ? MF_CHECKED : 0), ID_TRAY_TOGGLE_PILL, L"Show Floating Wi-Fi Pill (No Explorer Needed)");
                AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_RESCUE, L"Revive Disappeared Wi-Fi (Win11 Fix)");
                AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_HARDEN, L"Harden Wi-Fi Against Win11 Dropouts");
                AppendMenuW(menu, MF_STRING, ID_TRAY_HW_TEST, L"Run Wi-Fi Hardware Self-Test (7-Tier)");
                AppendMenuW(menu, MF_STRING, ID_TRAY_SUPPORT_BUNDLE, L"Export Diagnostic Support Bundle");
                AppendMenuW(menu, MF_STRING, ID_TRAY_CYCLE_THEME,
                            utf8_to_wide("Flyout Theme: " + g_app.cfg.theme_mode + " (Click to Cycle)").c_str());
                AppendMenuW(menu, MF_STRING, ID_TRAY_NET_RESET, L"Full Native Network Reset (DNS/ARP/DHCP)");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_DNS_CF, L"Quick DNS: Cloudflare (1.1.1.1)");
                AppendMenuW(menu, MF_STRING, ID_TRAY_DNS_Q9, L"Quick DNS: Quad9 (9.9.9.9)");
                AppendMenuW(menu, MF_STRING, ID_TRAY_DNS_AUTO, L"Quick DNS: Automatic (DHCP)");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_SHARE, L"Open Local Shared Folder");
                AppendMenuW(menu, MF_STRING, ID_TRAY_COPY_IP, L"Copy Local IPv4 Address");
                AppendMenuW(menu, MF_STRING, ID_TRAY_CLIP_SYNC, L"Sync Clipboard Now");
                AppendMenuW(menu, MF_STRING | (is_auto_clip ? MF_CHECKED : 0), ID_TRAY_AUTO_CLIP, L"Auto-Sync Clipboard");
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

                if (cmd == ID_TRAY_OPEN_WIFI) {
                    FlyoutTab t = FlyoutTab::Wifi;
                    open_or_toggle_flyout(hwnd, true, &t, true);
                    std::thread([]() { poll_state_once(true); }).detach();
                } else if (cmd == ID_TRAY_OPEN_DEVICES) { FlyoutTab t = FlyoutTab::Devices;  open_or_toggle_flyout(hwnd, true, &t, true); }
                else if (cmd == ID_TRAY_OPEN_ADAPTER)   { FlyoutTab t = FlyoutTab::Adapters; open_or_toggle_flyout(hwnd, true, &t, true); }
                else if (cmd == ID_TRAY_OPEN_STACK)     { FlyoutTab t = FlyoutTab::Stack;    open_or_toggle_flyout(hwnd, true, &t, true); }
                else if (cmd == ID_TRAY_OPEN_DLLS)      { FlyoutTab t = FlyoutTab::Dlls;     open_or_toggle_flyout(hwnd, true, &t, true); std::thread([]() { poll_state_once(false); }).detach(); }
                else if (cmd == ID_TRAY_EXPLORER_NET)   { open_explorer_network(); }
                else if (cmd == ID_TRAY_OPEN_WEBUI) {
                    std::wstring url = L"http://127.0.0.1:" + std::to_wstring(g_app.cfg.file_share_port) + L"/_starnet/";
                    ShellExecuteW(nullptr, L"open", url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
                } else if (cmd == ID_TRAY_CYCLE_THEME) {
                    if (g_app.cfg.theme_mode == "auto") g_app.cfg.theme_mode = "dark";
                    else if (g_app.cfg.theme_mode == "dark") g_app.cfg.theme_mode = "light";
                    else g_app.cfg.theme_mode = "auto";
                    sync_flyout_theme(hwnd);
                    InvalidateRect(hwnd, nullptr, FALSE);
                } else if (cmd == ID_TRAY_HW_TEST) {
                    std::thread([]() {
                        std::string out;
                        if (auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-test-hardware")) {
                            out = *r;
                        } else if (g_app.hal) {
                            for (const auto& row : g_app.hal->test_wifi_hardware()) {
                                out += std::string(row.passed ? "[PASS] " : "[FAIL] ") + row.layer + "\n";
                            }
                        }
                        show_tray_balloon(L"StarNet Wi-Fi Hardware Self-Test", utf8_to_wide(out.substr(0, 240)), 1);
                    }).detach();
                } else if (cmd == ID_TRAY_SUPPORT_BUNDLE) {
                    std::thread([]() {
                        wchar_t tmp[MAX_PATH]{};
                        GetTempPathW(MAX_PATH, tmp);
                        std::string out_path = wide_to_utf8(tmp) + "starnet-support-bundle.txt";
                        std::ofstream of(out_path, std::ios::trunc);
                        if (of.good() && g_app.hal) {
                            of << "StarNet Support Bundle v" << STARNET_VERSION_STR << "\n";
                            for (const auto& i : g_app.hal->list_interfaces()) {
                                of << "IF[" << i.if_index << "] " << i.friendly_name << " ip=" << starnet::format_ipv4(i.ipv4_addr) << "\n";
                            }
                            for (const auto& r : g_app.hal->test_wifi_hardware()) {
                                of << (r.passed ? "[PASS] " : "[FAIL] ") << r.layer << " — " << r.detail << "\n";
                            }
                            of.close();
                            show_tray_balloon(L"StarNet Support Bundle", utf8_to_wide("Exported to " + out_path), 1);
                        }
                    }).detach();
                }
                else if (cmd == ID_TRAY_ADBLOCK)        { toggle_adblock_async(); }
                else if (cmd == ID_TRAY_WIFI_TAKEOVER)  { trigger_wifi_takeover_async(); }
                else if (cmd == ID_TRAY_TOGGLE_PILL)    { toggle_floating_wifi_pill(); }
                else if (cmd == ID_TRAY_WIFI_RESCUE)    { trigger_wifi_rescue_async(); }
                else if (cmd == ID_TRAY_WIFI_HARDEN) {
                    std::thread([]() {
                        auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-harden on");
                        if (!r && g_app.hal) g_app.hal->harden_wifi_power_management(true);
                        show_tray_balloon(L"StarNet Wi-Fi Guard", L"Hardened Wi-Fi adapter against Win11 dropouts.", 2);
                        poll_state_once(true);
                    }).detach();
                } else if (cmd == ID_TRAY_NET_RESET) {
                    std::thread([]() {
                        auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "net-reset");
                        if (!r && g_app.hal) g_app.hal->network_nuclear_reset();
                        show_tray_balloon(L"StarNet Network Reset", L"Flushed DNS/ARP, renewed DHCP & verified Wi-Fi.", 1);
                        poll_state_once(true);
                    }).detach();
                }
                else if (cmd == ID_TRAY_DNS_CF)    { apply_quick_dns("1.1.1.1,1.0.0.1", "Cloudflare 1.1.1.1"); }
                else if (cmd == ID_TRAY_DNS_Q9)    { apply_quick_dns("9.9.9.9,149.112.112.112", "Quad9 9.9.9.9"); }
                else if (cmd == ID_TRAY_DNS_AUTO)  { apply_quick_dns("auto", "Automatic (DHCP)"); }
                else if (cmd == ID_TRAY_OPEN_SHARE){ open_local_share_folder(); }
                else if (cmd == ID_TRAY_COPY_IP) {
                    std::string ip;
                    { std::lock_guard<std::mutex> lk(g_app.mu); ip = g_app.wan_ip; }
                    set_win32_clipboard_text(ip);
                    show_tray_balloon(L"StarNet", utf8_to_wide("Copied IP: " + ip), 1);
                } else if (cmd == ID_TRAY_CLIP_SYNC) { sync_clipboard_with_selected_peer(false); }
                else if (cmd == ID_TRAY_AUTO_CLIP) {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    g_app.auto_clipboard_sync = !g_app.auto_clipboard_sync;
                    InvalidateRect(hwnd, nullptr, FALSE);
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
            hide_inline_inputs();
            ShowWindow(hwnd, SW_HIDE);
            return 0;

        case WM_DESTROY:
            UnregisterHotKey(hwnd, HOTKEY_WIFI_FLYOUT);
            KillTimer(hwnd, TIMER_POLL_STATE);
            if (g_app.pill_hwnd) { DestroyWindow(g_app.pill_hwnd); g_app.pill_hwnd = nullptr; }
            if (g_app.edit_bg_brush) { DeleteObject(g_app.edit_bg_brush); g_app.edit_bg_brush = nullptr; }
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

} // namespace

int WINAPI WinMain(HINSTANCE hinst, HINSTANCE, LPSTR cmdline, int) {
    enable_dpi_awareness();
    UINT wm_open_wifi = RegisterWindowMessageW(L"StarNetOpenWifiFlyout");
    bool open_wifi_arg = (cmdline && std::strstr(cmdline, "--wifi") != nullptr);
    bool direct_arg    = (cmdline && std::strstr(cmdline, "--direct") != nullptr);
    bool pill_arg      = (cmdline && std::strstr(cmdline, "--pill") != nullptr);

    HANDLE single_mutex = CreateMutexW(nullptr, TRUE, L"Local\\StarNetTraySingleInstance");
    if (single_mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(L"StarNetFlyoutClass", nullptr);
        if (existing) {
            if (open_wifi_arg && wm_open_wifi) {
                PostMessageW(existing, wm_open_wifi, 0, 0);
            } else {
                ShowWindow(existing, SW_SHOW);
                SetForegroundWindow(existing);
            }
        }
        CloseHandle(single_mutex);
        return 0;
    }

    starnet::SocketRuntime::init();
    g_app.cfg = starnet::Config::load_default();
    g_app.hal = starnet::create_platform_net_hal();
    if (direct_arg && g_app.hal) {
        g_app.hal->set_wifi_engine_mode(starnet::WifiEngineMode::DirectOnly);
        g_app.wifi_engine_mode = "direct";
    }
    g_app.wm_taskbar_created = RegisterWindowMessageW(L"TaskbarCreated");
    g_app.wm_open_wifi_flyout = wm_open_wifi;
    g_app.dpi = query_window_dpi(nullptr);

    starnet::DiscoveryConfig dcfg;
    dcfg.node_name = g_app.cfg.node_name + "-tray";
    dcfg.domain = g_app.cfg.domain;
    dcfg.discovery_port = g_app.cfg.discovery_port;
    dcfg.enable_mdns = false;
    g_app.fallback_discovery.configure(dcfg);
    g_app.fallback_discovery.start();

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

    g_app.font_title   = CreateFontW(S(20), 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, ui_font);
    g_app.font_bold    = CreateFontW(S(14), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, ui_font);
    g_app.font_regular = CreateFontW(S(14), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, ui_font);
    g_app.font_small   = CreateFontW(S(12), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, ui_font);
    g_app.font_mono    = CreateFontW(S(12), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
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

    WNDCLASSEXW pwc{};
    pwc.cbSize = sizeof(pwc);
    pwc.style = CS_HREDRAW | CS_VREDRAW;
    pwc.lpfnWndProc = floating_pill_wnd_proc;
    pwc.hInstance = hinst;
    pwc.hCursor = LoadCursorW(nullptr, IDC_HAND);
    pwc.lpszClassName = L"StarNetWifiPillClass";
    RegisterClassExW(&pwc);

    bool show_taskbar_btn = (cmdline && std::strstr(cmdline, "--taskbar") != nullptr);
    DWORD ex_style = WS_EX_TOPMOST | WS_EX_ACCEPTFILES | (show_taskbar_btn ? WS_EX_APPWINDOW : WS_EX_TOOLWINDOW);

    g_app.hwnd = CreateWindowExW(
        ex_style, L"StarNetFlyoutClass", L"StarNet Wi-Fi & Network Flyout",
        WS_POPUP | WS_CLIPCHILDREN,
        0, 0, S(BASE_FLYOUT_W), S(BASE_FLYOUT_H), nullptr, nullptr, hinst, nullptr);

    g_app.pill_hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        L"StarNetWifiPillClass", L"StarNet Wi-Fi",
        WS_POPUP,
        0, 0, S(132), S(32), nullptr, nullptr, hinst, nullptr);

    add_or_update_tray_icons(NIM_ADD);

    // If Explorer taskbar is missing/dead (FindWindowW("Shell_TrayWnd") == NULL) OR --pill requested,
    // automatically display the floating Wi-Fi pill so Wi-Fi is ALWAYS clickable!
    if (pill_arg || FindWindowW(L"Shell_TrayWnd", nullptr) == nullptr) {
        toggle_floating_wifi_pill(true);
    }

    std::thread([]() { poll_state_once(true); }).detach();

    bool start_minimized = (cmdline && std::strstr(cmdline, "--minimized") != nullptr);
    if (!start_minimized || open_wifi_arg || direct_arg) {
        FlyoutTab t = FlyoutTab::Wifi;
        open_or_toggle_flyout(g_app.hwnd, true, &t, false);
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    for (UINT uid : {1u, 2u}) {
        NOTIFYICONDATAW nid{};
        nid.cbSize = NOTIFYICONDATAW_V2_SIZE;
        nid.hWnd = g_app.hwnd;
        nid.uID = uid;
        Shell_NotifyIconW(NIM_DELETE, &nid);
    }

    g_app.fallback_discovery.stop();
    if (g_app.icon_wifi_current) DestroyIcon(g_app.icon_wifi_current);
    if (g_app.font_title) DeleteObject(g_app.font_title);
    if (g_app.font_bold) DeleteObject(g_app.font_bold);
    if (g_app.font_regular) DeleteObject(g_app.font_regular);
    if (g_app.font_small) DeleteObject(g_app.font_small);
    if (g_app.font_mono) DeleteObject(g_app.font_mono);
    starnet::SocketRuntime::shutdown();
    if (single_mutex) CloseHandle(single_mutex);
    return 0;
}
