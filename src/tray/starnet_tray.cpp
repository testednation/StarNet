#include "starnet/config.hpp"
#include "starnet/discovery_engine.hpp"
#include "starnet/file_share_engine.hpp"
#include "starnet/ipc_control.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/qr_code.hpp"
#include "starnet/service_host.hpp"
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
constexpr UINT WM_STARNET_REFRESHED = WM_APP + 2;
constexpr UINT WM_STARNET_PROGRESS  = WM_APP + 3;
#ifndef WM_CLIPBOARDUPDATE
constexpr UINT WM_CLIPBOARDUPDATE   = 0x031D;
#endif

constexpr UINT ID_TRAY_OPEN_FLYOUT  = 1001;
constexpr UINT ID_TRAY_TAB_NETWORK  = 1002;
constexpr UINT ID_TRAY_TAB_INFO     = 1003;
constexpr UINT ID_TRAY_OPEN_SHARE   = 1004;
constexpr UINT ID_TRAY_COPY_IP      = 1005;
constexpr UINT ID_TRAY_CLIP_SYNC    = 1006;
constexpr UINT ID_TRAY_AUTO_CLIP    = 1007;
constexpr UINT ID_TRAY_WIFI_RESCUE  = 1008;
constexpr UINT ID_TRAY_WIFI_HARDEN  = 1009;
constexpr UINT ID_TRAY_DNS_CF       = 1010;
constexpr UINT ID_TRAY_DNS_Q9       = 1011;
constexpr UINT ID_TRAY_DNS_AUTO     = 1012;
constexpr UINT ID_TRAY_NET_RESET    = 1013;
constexpr UINT ID_TRAY_RECONCILE    = 1014;
constexpr UINT ID_TRAY_TOGGLE_PIN   = 1015;
constexpr UINT ID_TRAY_EXIT         = 1016;

constexpr UINT_PTR TIMER_POLL_STATE = 1;

// Base 96-DPI design metrics (scaled dynamically via S(px) for Per-Monitor DPI!)
constexpr int BASE_FLYOUT_W = 436;
constexpr int BASE_FLYOUT_H = 620;
constexpr int BASE_HEADER_H = 84;
constexpr int BASE_TABBAR_H = 34;
constexpr int BASE_CARD_H   = 74;
constexpr int BASE_CARD_GAP = 8;
constexpr int BASE_FOOTER_H = 104;

enum class FlyoutTab {
    Devices = 0,
    Network = 1,
    Info    = 2
};

struct TrayPeer {
    std::string name;
    std::string domain;
    std::string ip;
    std::string mac;
    uint16_t fs_port = STARNET_FILESHARE_PORT;
    uint16_t periph_port = STARNET_PERIPHERAL_PORT;
    size_t share_count = 0;
    size_t device_count = 0;
};

struct CardLayout {
    RECT card_rect{};
    RECT wake_btn{};
    RECT browse_btn{};
    RECT send_btn{};
};

struct WifiRowLayout {
    size_t wifi_index = 0;
    RECT row_rect{};
    RECT primary_btn{}; // Connect or Disconnect
    RECT aux_btn{};     // QR (if connected) or Forget (if saved)
};

struct AppState {
    HWND hwnd = nullptr;
    UINT wm_taskbar_created = 0;
    int dpi = 96;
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
    bool pinned = true;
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
    uint64_t prev_rx_bytes = 0;
    uint64_t prev_tx_bytes = 0;
    std::chrono::steady_clock::time_point prev_sample_time{};
    bool has_prev_sample = false;

    std::vector<starnet::NetworkInterface> interfaces;
    std::vector<starnet::WifiNetwork> wifi_networks;
    std::string wifi_diag_alert; // Non-empty when Win11 Wi-Fi bug / fault detected!
    bool wifi_hardened = false;
    int wifi_scroll = 0;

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
    RECT btn_auto_clip{};
    RECT btn_wifi_rescue{};
    RECT btn_wifi_hidden{};
    RECT btn_wifi_harden{};
    RECT btn_hotspot{};
    RECT btn_copy_ip{};
    RECT btn_reconcile{};
    RECT btn_console{};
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
    // Dynamically load SetProcessDpiAwarenessContext (Win10 1703+) -> fallback SetProcessDPIAware (Vista+)
    typedef BOOL (WINAPI *SetCtxFn)(HANDLE);
    FARPROC p_ctx = GetProcAddress(u32, "SetProcessDpiAwarenessContext");
    if (p_ctx) {
        SetCtxFn fn = nullptr;
        std::memcpy(&fn, &p_ctx, sizeof(fn));
        if (fn(reinterpret_cast<HANDLE>(static_cast<intptr_t>(-4)))) return; // PER_MONITOR_AWARE_V2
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

// ============================================================================
// Native Win32 Wi-Fi Password / Hidden SSID Modal (Zero external dependencies)
// ============================================================================

struct WifiPromptData {
    std::string ssid;
    std::string passphrase;
    std::string auth;
    bool hidden = false;
    bool allow_edit_ssid = false;
    bool accepted = false;
    HWND edit_ssid = nullptr;
    HWND edit_pass = nullptr;
    HWND chk_show = nullptr;
    HWND chk_hidden = nullptr;
};

LRESULT CALLBACK wifi_prompt_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    auto* d = reinterpret_cast<WifiPromptData*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
            d = reinterpret_cast<WifiPromptData*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(d));

            HFONT f = g_app.font_regular ? g_app.font_regular : static_cast<HFONT>(GetStockObject(DEFAULT_GUI_FONT));
            auto mk = [&](const wchar_t* cls, const wchar_t* txt, DWORD style, int x, int y, int w, int h, int id) {
                HWND c = CreateWindowExW(0, cls, txt, WS_CHILD | WS_VISIBLE | style,
                                         S(x), S(y), S(w), S(h), hwnd,
                                         reinterpret_cast<HMENU>(static_cast<intptr_t>(id)), nullptr, nullptr);
                SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(f), TRUE);
                return c;
            };
            mk(L"STATIC", L"Wi-Fi Network Name (SSID):", 0, 14, 12, 290, 18, 0);
            d->edit_ssid = mk(L"EDIT", utf8_to_wide(d->ssid).c_str(),
                              WS_BORDER | ES_AUTOHSCROLL | (d->allow_edit_ssid ? 0 : ES_READONLY),
                              14, 32, 310, 24, 101);
            mk(L"STATIC", L"Password (leave empty for Open / Saved):", 0, 14, 64, 290, 18, 0);
            d->edit_pass = mk(L"EDIT", L"", WS_BORDER | ES_AUTOHSCROLL | ES_PASSWORD,
                              14, 84, 310, 24, 102);
            d->chk_show = mk(L"BUTTON", L"Show password", BS_AUTOCHECKBOX, 14, 114, 140, 20, 103);
            d->chk_hidden = mk(L"BUTTON", L"Hidden network", BS_AUTOCHECKBOX, 170, 114, 140, 20, 104);
            if (d->hidden) SendMessageW(d->chk_hidden, BM_SETCHECK, BST_CHECKED, 0);

            mk(L"BUTTON", L"Connect", BS_DEFPUSHBUTTON, 150, 146, 84, 28, IDOK);
            mk(L"BUTTON", L"Cancel", BS_PUSHBUTTON, 240, 146, 84, 28, IDCANCEL);
            SetFocus(d->allow_edit_ssid ? d->edit_ssid : d->edit_pass);
            return 0;
        }
        case WM_COMMAND: {
            int id = LOWORD(wp);
            if (id == 103 && d && d->edit_pass) {
                bool show = (SendMessageW(d->chk_show, BM_GETCHECK, 0, 0) == BST_CHECKED);
                SendMessageW(d->edit_pass, EM_SETPASSWORDCHAR, show ? 0 : L'*', 0);
                InvalidateRect(d->edit_pass, nullptr, TRUE);
                return 0;
            }
            if (id == IDOK && d) {
                wchar_t sb[128]{}, pb[256]{};
                GetWindowTextW(d->edit_ssid, sb, 128);
                GetWindowTextW(d->edit_pass, pb, 256);
                d->ssid = wide_to_utf8(sb);
                d->passphrase = wide_to_utf8(pb);
                d->hidden = (SendMessageW(d->chk_hidden, BM_GETCHECK, 0, 0) == BST_CHECKED);
                d->accepted = !d->ssid.empty();
                DestroyWindow(hwnd);
                return 0;
            }
            if (id == IDCANCEL) {
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        }
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

bool show_wifi_connect_modal(HWND owner, WifiPromptData& data) {
    static bool s_reg = false;
    if (!s_reg) {
        WNDCLASSEXW wc{};
        wc.cbSize = sizeof(wc);
        wc.lpfnWndProc = wifi_prompt_proc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
        wc.lpszClassName = L"StarNetWifiPromptClass";
        RegisterClassExW(&wc);
        s_reg = true;
    }
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.dialog_open = true;
    }

    RECT rc{};
    GetWindowRect(owner, &rc);
    int w = S(354), h = S(222);
    int x = rc.left + ((rc.right - rc.left) - w) / 2;
    int y = rc.top + ((rc.bottom - rc.top) - h) / 2;

    HWND dlg = CreateWindowExW(WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
                               L"StarNetWifiPromptClass",
                               L"StarNet Wi-Fi Connect (Bypass Win11)",
                               WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               x, y, w, h, owner, nullptr, GetModuleHandleW(nullptr), &data);
    if (dlg) {
        EnableWindow(owner, FALSE);
        MSG m{};
        while (IsWindow(dlg) && GetMessageW(&m, nullptr, 0, 0) > 0) {
            if (!IsDialogMessageW(dlg, &m)) {
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
        }
        EnableWindow(owner, TRUE);
        SetForegroundWindow(owner);
    }
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.dialog_open = false;
    }
    return data.accepted;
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
// Flyout Positioning, Polling & Actions
// ============================================================================

void position_flyout_near_tray(HWND hwnd) {
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int fw = S(BASE_FLYOUT_W);
    int fh = S(BASE_FLYOUT_H);
    int x = work.right - fw - S(12);
    int y = work.bottom - fh - S(12);
    if (x < work.left + 8) x = work.left + 8;
    if (y < work.top + 8) y = work.top + 8;
    SetWindowPos(hwnd, HWND_TOPMOST, x, y, fw, fh, SWP_NOACTIVATE);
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

void poll_state_once(bool include_wifi) {
    if (g_app.polling.exchange(true)) return;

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
                if (parts.size() >= 8) p.mac = parts[7];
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
            p.mac = dp.mac;
            p.fs_port = dp.file_share_port;
            p.periph_port = dp.peripheral_port;
            p.share_count = dp.shares.size();
            p.device_count = dp.devices.size();
            fetched_peers.push_back(std::move(p));
        }
    }

    // 3. Poll Wi-Fi & Win11 Health Diagnostics via StarNetService IPC first (bypasses 24H2 Location Lockout!)
    std::vector<starnet::WifiNetwork> wifi;
    std::string diag_alert;
    bool hardened = false;
    bool scan_wifi_now = include_wifi;
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        if (g_app.active_tab == FlyoutTab::Network) scan_wifi_now = true;
    }
    if (scan_wifi_now) {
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
            for (const auto& d : g_app.hal->diagnose_wifi()) {
                if (d.pnp_power_hardened) hardened = true;
                if (d.diagnosis != "Healthy" && diag_alert.empty()) {
                    diag_alert = d.description + ": " + d.diagnosis;
                }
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
        if (scan_wifi_now) {
            g_app.wifi_networks = std::move(wifi);
            g_app.wifi_diag_alert = std::move(diag_alert);
            g_app.wifi_hardened = hardened;
            if (g_app.wifi_scroll > static_cast<int>(g_app.wifi_networks.size())) g_app.wifi_scroll = 0;
        }
        g_app.daemon_connected = connected;
        g_app.peers = std::move(fetched_peers);
        if (!st_lines.empty()) g_app.status_lines = std::move(st_lines);
        g_app.lease_lines = std::move(ls_lines);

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

void trigger_wifi_connect_async(const std::string& ssid, const std::string& pass,
                                const std::string& auth, bool hidden) {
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
        show_tray_balloon(L"StarNet Wi-Fi", utf8_to_wide(msg));
        Sleep(1800);
        poll_state_once(true);
    }).detach();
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
        show_tray_balloon(L"StarNet Wi-Fi Rescue", utf8_to_wide(summary));
        poll_state_once(true);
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
        g_app.status_text = "Streaming files to " + peer.name + "...";
    }
    InvalidateRect(g_app.hwnd, nullptr, FALSE);

    std::thread([peer, paths = std::move(local_paths)]() {
        std::vector<std::pair<std::wstring, std::string>> files;
        for (const auto& p : paths) collect_files_recursive(p, "", files);

        size_t ok_count = 0;
        size_t total = files.size();
        for (size_t i = 0; i < total; ++i) {
            const auto& [full_w, rel_u8] = files[i];
            std::string local_u8 = wide_to_utf8(full_w.c_str());
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                g_app.status_text = "Streaming (" + std::to_string(i + 1) + "/" +
                                    std::to_string(total) + ") " + rel_u8 + " -> " + peer.name;
            }
            PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);

            int http_status = 0;
            std::string url = "/Public/" + url_encode_segment(rel_u8);
            auto prog = [i, total](uint64_t done, uint64_t ftotal) {
                double frac = (ftotal > 0) ? (static_cast<double>(done) / static_cast<double>(ftotal)) : 1.0;
                int pct = static_cast<int>(((static_cast<double>(i) + frac) * 100.0) / std::max<size_t>(1, total));
                std::lock_guard<std::mutex> lk(g_app.mu);
                if (pct != g_app.progress_pct) {
                    g_app.progress_pct = std::clamp(pct, 1, 100);
                    PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
                }
            };
            if (starnet::FileShareClient::http_put_file(peer.ip, peer.fs_port, url, local_u8,
                                                        http_status, prog, g_app.cfg.pairing_pin)) {
                ++ok_count;
            }
        }

        std::string summary;
        if (total == 0) summary = "No readable files found in drop.";
        else if (ok_count == total) summary = "Sent " + std::to_string(ok_count) + " file(s) to " + peer.name + "!";
        else summary = "Sent " + std::to_string(ok_count) + "/" + std::to_string(total) + " file(s) to " + peer.name + ".";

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
    ofn.lpstrTitle = L"Select files to stream via StarNet";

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
            if (!silent) show_tray_balloon(L"StarNet Clipboard", L"Clipboard synced to StarNet mesh.");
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

void draw_signal_bars(HDC hdc, int x, int y, uint32_t quality) {
    int bars = (quality >= 80) ? 4 : (quality >= 55 ? 3 : (quality >= 30 ? 2 : (quality > 0 ? 1 : 0)));
    for (int i = 0; i < 4; ++i) {
        int bh = S(4 + i * 3);
        int bx = x + i * S(4);
        int by = y + S(14) - bh;
        RECT r{bx, by, bx + S(3), y + S(14)};
        HBRUSH br = CreateSolidBrush(i < bars ? RGB(74, 222, 128) : RGB(56, 70, 96));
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
        {
            std::lock_guard<std::mutex> lk(g_app.mu);
            g_app.status_text = msg;
        }
        PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);
        show_tray_balloon(L"StarNet DNS", utf8_to_wide(msg));
    }).detach();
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

    FlyoutTab tab = FlyoutTab::Devices;
    bool pinned = true, daemon_ok = false, hotspot_on = false, auto_clip = false, hardened = false;
    std::string wan_name, wan_ip, wan_ipv6, status_copy, diag_alert;
    double rx_kbps = 0, tx_kbps = 0;
    std::deque<double> rx_hist, tx_hist;
    std::vector<TrayPeer> peers_copy;
    std::vector<starnet::NetworkInterface> ifaces_copy;
    std::vector<starnet::WifiNetwork> wifi_copy;
    std::vector<std::string> status_lines_copy, lease_lines_copy;
    int selected = 0, hovered = -1, progress = 0, wscroll = 0;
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
        peers_copy = g_app.peers;
        ifaces_copy = g_app.interfaces;
        wifi_copy = g_app.wifi_networks;
        diag_alert = g_app.wifi_diag_alert;
        hardened = g_app.wifi_hardened;
        wscroll = g_app.wifi_scroll;
        status_lines_copy = g_app.status_lines;
        lease_lines_copy = g_app.lease_lines;
        hotspot_on = g_app.hotspot_active;
        auto_clip = g_app.auto_clipboard_sync;
        selected = g_app.selected_index;
        hovered = g_app.hover_index;
        status_copy = g_app.status_text;
        progress = g_app.progress_pct;
    }

    int header_h = S(BASE_HEADER_H);
    int tabbar_h = S(BASE_TABBAR_H);
    int footer_h = S(BASE_FOOTER_H);

    // ---- HEADER BAR + LIVE SPARKLINE ----
    RECT hdr{1, 1, w - 1, header_h};
    HBRUSH hbr = CreateSolidBrush(RGB(24, 32, 46));
    FillRect(mem, &hdr, hbr);
    DeleteObject(hbr);

    if (g_app.icon_large) {
        DrawIconEx(mem, S(12), S(12), g_app.icon_large, S(28), S(28), 0, nullptr, DI_NORMAL);
    }
    SelectObject(mem, g_app.font_title);
    SetTextColor(mem, RGB(242, 248, 255));
    RECT title_rc{S(48), S(8), S(220), S(30)};
    DrawTextW(mem, L"StarNet", -1, &title_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SelectObject(mem, g_app.font_small);
    SetTextColor(mem, daemon_ok ? RGB(74, 222, 128) : RGB(250, 204, 21));
    RECT sub_rc{S(48), S(30), S(245), S(46)};
    std::wstring sub = daemon_ok ? L"● Service Active  •  Win11 Wi-Fi Guard" : L"● Direct Mode (Start StarNetService)";
    DrawTextW(mem, sub.c_str(), -1, &sub_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Live uplink text + mini RX/TX sparkline bar graph
    SetTextColor(mem, RGB(154, 184, 222));
    RECT net_rc{S(12), S(54), w - S(106), S(76)};
    std::wstring net_line = utf8_to_wide(wan_name + " (" + wan_ip + ")  ↓" +
                                         format_rate(rx_kbps) + " ↑" + format_rate(tx_kbps));
    DrawTextW(mem, net_line.c_str(), -1, &net_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    RECT spk{w - S(98), S(50), w - S(10), S(76)};
    draw_rounded_box(mem, spk, RGB(14, 20, 32), RGB(44, 60, 86), 4);
    if (!rx_hist.empty()) {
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
    }

    // Header buttons
    g_app.btn_pin         = {w - S(182), S(12), w - S(136), S(36)};
    g_app.btn_refresh     = {w - S(130), S(12), w - S(86),  S(36)};
    g_app.btn_local_share = {w - S(80),  S(12), w - S(36),  S(36)};
    g_app.btn_close       = {w - S(30),  S(12), w - S(8),   S(36)};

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

    // ---- 3-TAB BAR ----
    int tab_y = header_h + S(6);
    int tab_w = (w - S(36)) / 3;
    const wchar_t* tab_labels[3] = {L"Devices & Drop", L"Network & Wi-Fi", L"Info & Stack"};
    for (int i = 0; i < 3; ++i) {
        g_app.tab_rects[i] = {S(12) + i * (tab_w + S(6)), tab_y, S(12) + i * (tab_w + S(6)) + tab_w, tab_y + tabbar_h - S(6)};
        bool active = (static_cast<int>(tab) == i);
        draw_rounded_box(mem, g_app.tab_rects[i],
                         active ? RGB(22, 108, 200) : RGB(28, 36, 52),
                         active ? RGB(72, 168, 255) : RGB(50, 64, 88), 6);
        SelectObject(mem, active ? g_app.font_bold : g_app.font_small);
        SetTextColor(mem, active ? RGB(255, 255, 255) : RGB(170, 190, 218));
        DrawTextW(mem, tab_labels[i], -1, &g_app.tab_rects[i], DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    int content_top = header_h + tabbar_h + S(10);
    int content_bottom = h - footer_h - S(8);
    g_app.cards.clear();
    g_app.wifi_rows.clear();
    g_app.btn_clipboard = {};
    g_app.btn_auto_clip = {};
    g_app.btn_wifi_rescue = {};
    g_app.btn_wifi_hidden = {};
    g_app.btn_wifi_harden = {};
    g_app.btn_hotspot = {};
    g_app.btn_copy_ip = {};
    g_app.btn_reconcile = {};
    g_app.btn_console = {};

    // ---- TAB 1: DEVICES & DRAG-AND-DROP ----
    if (tab == FlyoutTab::Devices) {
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
                cl.card_rect = {S(14), y, w - S(14), y + card_h};
                if (!p.mac.empty()) {
                    cl.wake_btn = {w - S(186), y + S(22), w - S(138), y + S(50)};
                }
                cl.browse_btn = {w - S(132), y + S(22), w - S(78), y + S(50)};
                cl.send_btn   = {w - S(72),  y + S(22), w - S(22), y + S(50)};
                g_app.cards.push_back(cl);

                COLORREF fill = is_sel ? RGB(28, 50, 82) : (is_hov ? RGB(30, 40, 56) : RGB(25, 32, 46));
                COLORREF bdr = is_sel ? RGB(56, 152, 255) : RGB(52, 65, 88);
                draw_rounded_box(mem, cl.card_rect, fill, bdr, 8);

                int text_r = p.mac.empty() ? (w - S(138)) : (w - S(192));
                SelectObject(mem, g_app.font_bold);
                SetTextColor(mem, RGB(242, 248, 255));
                RECT nr{S(24), y + S(8), text_r, y + S(28)};
                DrawTextW(mem, utf8_to_wide(p.name + "." + p.domain).c_str(), -1, &nr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                SelectObject(mem, g_app.font_small);
                SetTextColor(mem, RGB(150, 178, 214));
                RECT ir{S(24), y + S(30), text_r, y + S(46)};
                std::wstring wip = utf8_to_wide(p.ip + " • " + std::to_string(p.share_count) + " sh, " +
                                                std::to_string(p.device_count) + " dev");
                DrawTextW(mem, wip.c_str(), -1, &ir, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                SetTextColor(mem, RGB(100, 216, 152));
                RECT dr{S(24), y + S(49), text_r, y + S(65)};
                DrawTextW(mem, L"Drop files or folders (multi-GB streaming)", -1, &dr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                if (!p.mac.empty()) {
                    draw_rounded_box(mem, cl.wake_btn, RGB(52, 46, 78), RGB(114, 98, 168), 6);
                    SetTextColor(mem, RGB(226, 218, 255));
                    DrawTextW(mem, L"Wake", -1, &cl.wake_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }
                draw_rounded_box(mem, cl.browse_btn, RGB(40, 54, 78), RGB(76, 98, 134), 6);
                draw_rounded_box(mem, cl.send_btn, RGB(22, 118, 210), RGB(64, 162, 255), 6);
                SetTextColor(mem, RGB(238, 246, 255));
                DrawTextW(mem, L"Open", -1, &cl.browse_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                DrawTextW(mem, L"Send", -1, &cl.send_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                y += card_h + card_gap;
            }
        }

        // Clipboard Sync + Auto-Sync Toggle bar
        int cby = content_bottom - S(32);
        g_app.btn_clipboard = {S(14), cby, w - S(124), content_bottom - S(4)};
        g_app.btn_auto_clip = {w - S(118), cby, w - S(14), content_bottom - S(4)};
        draw_rounded_box(mem, g_app.btn_clipboard, RGB(30, 42, 62), RGB(66, 94, 136), 6);
        draw_rounded_box(mem, g_app.btn_auto_clip, auto_clip ? RGB(22, 126, 82) : RGB(30, 42, 62),
                         auto_clip ? RGB(74, 222, 128) : RGB(66, 94, 136), 6);
        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(196, 224, 255));
        DrawTextW(mem, L"Sync Clipboard <-> LAN Mesh", -1, &g_app.btn_clipboard, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, auto_clip ? L"Auto: ON" : L"Auto: OFF", -1, &g_app.btn_auto_clip, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // ---- TAB 2: UNBREAKABLE NETWORK & WI-FI MANAGER ----
    else if (tab == FlyoutTab::Network) {
        int y = content_top;

        // Win11 Disappearing Wi-Fi Diagnostic Banner (shown immediately if any Wi-Fi fault detected!)
        if (!diag_alert.empty()) {
            RECT alert_rc{S(14), y, w - S(14), y + S(44)};
            draw_rounded_box(mem, alert_rc, RGB(74, 42, 18), RGB(245, 158, 11), 6);
            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, RGB(254, 215, 170));
            RECT at1{S(22), y + S(4), w - S(104), y + S(21)};
            DrawTextW(mem, L"Win11 Wi-Fi Fault Detected!", -1, &at1, DT_LEFT | DT_SINGLELINE);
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

        // Active Adapters (compact top summary)
        SelectObject(mem, g_app.font_bold);
        SetTextColor(mem, RGB(180, 208, 245));
        RECT h1{S(16), y, w - S(16), y + S(18)};
        DrawTextW(mem, L"Active Network Adapters", -1, &h1, DT_LEFT | DT_SINGLELINE);
        y += S(20);

        int shown_if = 0;
        for (const auto& iface : ifaces_copy) {
            if (iface.kind == STARNET_ADAPTER_LOOPBACK) continue;
            if (shown_if >= 2) break;
            RECT r{S(14), y, w - S(14), y + S(36)};
            draw_rounded_box(mem, r, RGB(25, 33, 47),
                             iface.oper_up ? RGB(54, 110, 96) : RGB(54, 62, 76), 6);
            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, iface.oper_up ? RGB(104, 232, 160) : RGB(150, 160, 175));
            RECT r1{S(22), y + S(3), w - S(22), y + S(19)};
            DrawTextW(mem, utf8_to_wide((iface.oper_up ? "● " : "○ ") + iface.friendly_name +
                                        "  —  " + starnet::format_ipv4(iface.ipv4_addr)).c_str(),
                      -1, &r1, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(148, 172, 206));
            RECT r2{S(22), y + S(19), w - S(22), y + S(33)};
            DrawTextW(mem, utf8_to_wide("GW " + (iface.has_default_gateway ? starnet::format_ipv4(iface.ipv4_gateway) : "-") +
                                        " • RX " + format_bytes_short(iface.rx_bytes) +
                                        " / TX " + format_bytes_short(iface.tx_bytes)).c_str(),
                      -1, &r2, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);
            y += S(40);
            ++shown_if;
        }

        // Scrollable Clickable Wi-Fi Network Manager (bypasses Win11 Quick Settings!)
        y += S(4);
        SelectObject(mem, g_app.font_bold);
        SetTextColor(mem, RGB(180, 208, 245));
        RECT h2{S(16), y, w - S(140), y + S(18)};
        std::wstring whdr = L"Wi-Fi Networks (" + std::to_wstring(wifi_copy.size()) + L" — scroll)";
        DrawTextW(mem, whdr.c_str(), -1, &h2, DT_LEFT | DT_SINGLELINE);

        g_app.btn_wifi_hidden = {w - S(104), y - S(2), w - S(14), y + S(18)};
        draw_rounded_box(mem, g_app.btn_wifi_hidden, RGB(34, 48, 72), RGB(68, 98, 144), 4);
        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(204, 226, 255));
        DrawTextW(mem, L"+ Hidden SSID", -1, &g_app.btn_wifi_hidden, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        y += S(22);

        int actions_top = content_bottom - S(68);
        if (wifi_copy.empty()) {
            RECT wr{S(14), y, w - S(14), y + S(44)};
            draw_rounded_box(mem, wr, RGB(24, 31, 44), RGB(48, 60, 82), 6);
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(154, 174, 204));
            DrawTextW(mem, L"No Wi-Fi networks visible.\nClick 'Revive Wi-Fi' below if Windows 11 hid your adapter.",
                      -1, &wr, DT_CENTER | DT_VCENTER | DT_WORDBREAK);
        } else {
            int row_h = S(34);
            size_t start_idx = static_cast<size_t>(std::max(0, wscroll));
            for (size_t i = start_idx; i < wifi_copy.size(); ++i) {
                if (y + row_h > actions_top - S(4)) break;
                const auto& wn = wifi_copy[i];

                WifiRowLayout wl{};
                wl.wifi_index = i;
                wl.row_rect = {S(14), y, w - S(14), y + row_h - S(2)};
                wl.primary_btn = {w - S(86), y + S(5), w - S(20), y + row_h - S(7)};
                if (wn.connected || wn.has_profile) {
                    wl.aux_btn = {w - S(128), y + S(5), w - S(90), y + row_h - S(7)};
                }
                g_app.wifi_rows.push_back(wl);

                draw_rounded_box(mem, wl.row_rect, wn.connected ? RGB(22, 50, 78) : RGB(24, 31, 44),
                                 wn.connected ? RGB(56, 152, 255) : RGB(48, 60, 82), 6);

                draw_signal_bars(mem, S(22), y + S(9), wn.signal_quality);

                int text_right = (wn.connected || wn.has_profile) ? (w - S(134)) : (w - S(92));
                SelectObject(mem, wn.connected ? g_app.font_bold : g_app.font_small);
                SetTextColor(mem, RGB(236, 244, 255));
                RECT tr1{S(44), y + S(3), text_right, y + S(18)};
                DrawTextW(mem, utf8_to_wide(wn.ssid).c_str(), -1, &tr1, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                SelectObject(mem, g_app.font_small);
                SetTextColor(mem, wn.connected ? RGB(104, 232, 160) : RGB(144, 166, 198));
                std::string meta = std::to_string(wn.signal_quality) + "% • " + wn.auth;
                if (!wn.band.empty()) meta += " • " + wn.band;
                if (wn.connected) meta += " [Connected]";
                else if (wn.has_profile) meta += " [Saved]";
                RECT tr2{S(44), y + S(17), text_right, y + S(30)};
                DrawTextW(mem, utf8_to_wide(meta).c_str(), -1, &tr2, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

                if (wn.connected) {
                    draw_rounded_box(mem, wl.aux_btn, RGB(34, 62, 92), RGB(76, 148, 220), 5);
                    SetTextColor(mem, RGB(226, 240, 255));
                    DrawTextW(mem, L"QR", -1, &wl.aux_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

                    draw_rounded_box(mem, wl.primary_btn, RGB(96, 36, 46), RGB(190, 74, 92), 5);
                    SetTextColor(mem, RGB(255, 228, 232));
                    DrawTextW(mem, L"Disconn", -1, &wl.primary_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                } else {
                    if (wn.has_profile) {
                        draw_rounded_box(mem, wl.aux_btn, RGB(44, 42, 58), RGB(98, 86, 118), 5);
                        SetTextColor(mem, RGB(212, 204, 228));
                        DrawTextW(mem, L"Del", -1, &wl.aux_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                    }
                    draw_rounded_box(mem, wl.primary_btn, RGB(22, 114, 204), RGB(68, 166, 255), 5);
                    SetTextColor(mem, RGB(242, 248, 255));
                    DrawTextW(mem, L"Connect", -1, &wl.primary_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
                }

                y += row_h;
            }
        }

        // Two compact rows of Quick Actions at bottom of Network tab
        int bw = (w - S(40)) / 3;
        int row1_y = content_bottom - S(64);
        int row2_y = content_bottom - S(30);

        if (diag_alert.empty()) {
            g_app.btn_wifi_rescue = {S(14), row1_y, S(14) + bw, row1_y + S(28)};
        } else {
            // Also keep bottom rescue slot active as a second target
            RECT r_alt = {S(14), row1_y, S(14) + bw, row1_y + S(28)};
            draw_rounded_box(mem, r_alt, RGB(140, 78, 14), RGB(245, 158, 11), 6);
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(255, 244, 220));
            DrawTextW(mem, L"Revive Wi-Fi", -1, &r_alt, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
        RECT rescue_box = {S(14), row1_y, S(14) + bw, row1_y + S(28)};
        g_app.btn_wifi_harden = {S(20) + bw, row1_y, S(20) + bw * 2, row1_y + S(28)};
        g_app.btn_hotspot     = {S(26) + bw * 2, row1_y, w - S(14), row1_y + S(28)};

        g_app.btn_copy_ip   = {S(14), row2_y, S(14) + bw, row2_y + S(28)};
        g_app.btn_reconcile = {S(20) + bw, row2_y, w - S(14), row2_y + S(28)};

        if (diag_alert.empty()) {
            draw_rounded_box(mem, rescue_box, RGB(64, 46, 24), RGB(196, 134, 44), 6);
        }
        draw_rounded_box(mem, g_app.btn_wifi_harden, hardened ? RGB(22, 112, 74) : RGB(36, 48, 68),
                         hardened ? RGB(74, 222, 128) : RGB(70, 92, 126), 6);
        draw_rounded_box(mem, g_app.btn_hotspot, hotspot_on ? RGB(22, 134, 86) : RGB(36, 48, 68),
                         hotspot_on ? RGB(74, 222, 128) : RGB(70, 92, 126), 6);
        draw_rounded_box(mem, g_app.btn_copy_ip, RGB(36, 48, 68), RGB(70, 92, 126), 6);
        draw_rounded_box(mem, g_app.btn_reconcile, RGB(22, 108, 200), RGB(64, 162, 255), 6);

        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(238, 246, 255));
        if (diag_alert.empty()) {
            DrawTextW(mem, L"Revive Wi-Fi", -1, &rescue_box, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
        DrawTextW(mem, hardened ? L"Win11 Guard: ON" : L"Harden Win11", -1, &g_app.btn_wifi_harden, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, hotspot_on ? L"Stop Hotspot" : L"Hotspot", -1, &g_app.btn_hotspot, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"Copy My IP", -1, &g_app.btn_copy_ip, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        DrawTextW(mem, L"Reconcile ICS & Peripherals", -1, &g_app.btn_reconcile, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // ---- TAB 3: INFO & STACK DIAGNOSTICS ----
    else {
        int y = content_top;
        RECT box{S(14), y, w - S(14), content_bottom - S(42)};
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

        g_app.btn_console = {S(14), content_bottom - S(34), w - S(14), content_bottom - S(6)};
        draw_rounded_box(mem, g_app.btn_console, RGB(28, 86, 156), RGB(68, 152, 242), 6);
        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(240, 248, 255));
        DrawTextW(mem, L"Open StarNet Status & Wi-Fi Diagnostics Console", -1, &g_app.btn_console,
                  DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    // ---- PERSISTENT FOOTER: DRAG & DROP ZONE + PROGRESS BAR ----
    g_app.drop_zone = {S(14), h - footer_h, w - S(14), h - S(12)};
    draw_rounded_box(mem, g_app.drop_zone, RGB(22, 36, 56), RGB(56, 132, 214), 10);

    SelectObject(mem, g_app.font_bold);
    SetTextColor(mem, RGB(164, 212, 255));
    RECT dz1{S(24), g_app.drop_zone.top + S(8), w - S(24), g_app.drop_zone.top + S(26)};
    std::wstring drop_title = L"Drop Files Anywhere to Stream";
    if (!peers_copy.empty() && selected >= 0 && selected < static_cast<int>(peers_copy.size())) {
        drop_title = L"Drop Files -> " + utf8_to_wide(peers_copy[selected].name);
    }
    DrawTextW(mem, drop_title.c_str(), -1, &dz1, DT_CENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    SelectObject(mem, g_app.font_small);
    SetTextColor(mem, RGB(210, 224, 242));
    RECT dz2{S(24), g_app.drop_zone.top + S(28), w - S(24), g_app.drop_zone.top + S(62)};
    DrawTextW(mem, utf8_to_wide(status_copy).c_str(), -1, &dz2, DT_CENTER | DT_WORDBREAK);

    RECT bar_bg{S(28), g_app.drop_zone.bottom - S(20), w - S(28), g_app.drop_zone.bottom - S(8)};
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
    if (g_app.wm_taskbar_created != 0 && msg == g_app.wm_taskbar_created) {
        add_or_update_tray_icon(NIM_ADD);
        return 0;
    }

    switch (msg) {
        case WM_CREATE:
            DragAcceptFiles(hwnd, TRUE);
            register_clipboard_listener(hwnd);
            SetTimer(hwnd, TIMER_POLL_STATE, 3000, nullptr);
            return 0;

        case WM_CLIPBOARDUPDATE: {
            bool auto_sync = false;
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                auto_sync = g_app.auto_clipboard_sync;
            }
            if (auto_sync) {
                sync_clipboard_with_selected_peer(true);
            }
            return 0;
        }

        case WM_MOUSEWHEEL: {
            int delta = GET_WHEEL_DELTA_WPARAM(wp);
            std::lock_guard<std::mutex> lk(g_app.mu);
            if (g_app.active_tab == FlyoutTab::Network && !g_app.wifi_networks.empty()) {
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
                if (should_hide) ShowWindow(hwnd, SW_HIDE);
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
            if (PtInRect(&g_app.btn_close, pt)) { ShowWindow(hwnd, SW_HIDE); return 0; }
            if (PtInRect(&g_app.btn_pin, pt)) {
                { std::lock_guard<std::mutex> lk(g_app.mu); g_app.pinned = !g_app.pinned; }
                InvalidateRect(hwnd, nullptr, FALSE);
                return 0;
            }
            if (PtInRect(&g_app.btn_refresh, pt)) {
                std::thread([]() { poll_state_once(true); }).detach();
                return 0;
            }
            if (PtInRect(&g_app.btn_local_share, pt)) { open_local_share_folder(); return 0; }

            for (int i = 0; i < 3; ++i) {
                if (PtInRect(&g_app.tab_rects[i], pt)) {
                    {
                        std::lock_guard<std::mutex> lk(g_app.mu);
                        g_app.active_tab = static_cast<FlyoutTab>(i);
                    }
                    if (i == 1) std::thread([]() { poll_state_once(true); }).detach();
                    InvalidateRect(hwnd, nullptr, FALSE);
                    return 0;
                }
            }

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

            // Wi-Fi Network Row Actions (Connect / Disconnect / QR / Forget)
            std::vector<starnet::WifiNetwork> wifi_copy;
            {
                std::lock_guard<std::mutex> lk(g_app.mu);
                wifi_copy = g_app.wifi_networks;
            }
            for (const auto& wl : g_app.wifi_rows) {
                if (wl.wifi_index >= wifi_copy.size()) continue;
                const auto& wn = wifi_copy[wl.wifi_index];
                if (PtInRect(&wl.aux_btn, pt)) {
                    if (wn.connected) {
                        std::string ssid = wn.ssid;
                        std::string payload;
                        if (auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-qr-hex " + starnet::ipc_hex_encode(ssid))) {
                            if (r->rfind("OK ", 0) == 0) {
                                payload = r->substr(3);
                                while (!payload.empty() && (payload.back() == '\n' || payload.back() == '\r')) payload.pop_back();
                            }
                        }
                        if (payload.empty()) payload = starnet::QrCode::format_wifi_payload(ssid, "", wn.auth, false);
                        show_wifi_qr_popup(hwnd, ssid, payload);
                    } else if (wn.has_profile) {
                        std::string ssid = wn.ssid;
                        std::thread([ssid]() {
                            if (!starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-forget-hex " + starnet::ipc_hex_encode(ssid))) {
                                if (g_app.hal) g_app.hal->forget_wifi_profile(ssid);
                            }
                            { std::lock_guard<std::mutex> lk(g_app.mu); g_app.status_text = "Forgot profile '" + ssid + "'"; }
                            poll_state_once(true);
                        }).detach();
                    }
                    return 0;
                }
                if (PtInRect(&wl.primary_btn, pt) || PtInRect(&wl.row_rect, pt)) {
                    if (wn.connected && PtInRect(&wl.primary_btn, pt)) {
                        std::thread([]() {
                            if (!starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-disconnect")) {
                                if (g_app.hal) g_app.hal->disconnect_wifi();
                            }
                            { std::lock_guard<std::mutex> lk(g_app.mu); g_app.status_text = "Disconnected from Wi-Fi"; }
                            poll_state_once(true);
                        }).detach();
                        return 0;
                    }
                    if (!wn.connected) {
                        if (!wn.secured || wn.has_profile) {
                            trigger_wifi_connect_async(wn.ssid, "", wn.auth, false);
                        } else {
                            WifiPromptData pd;
                            pd.ssid = wn.ssid;
                            pd.auth = wn.auth;
                            pd.allow_edit_ssid = false;
                            if (show_wifi_connect_modal(hwnd, pd)) {
                                trigger_wifi_connect_async(pd.ssid, pd.passphrase, pd.auth, pd.hidden);
                            }
                        }
                        return 0;
                    }
                }
            }

            if (PtInRect(&g_app.btn_wifi_rescue, pt)) { trigger_wifi_rescue_async(); return 0; }
            if (PtInRect(&g_app.btn_wifi_hidden, pt)) {
                WifiPromptData pd;
                pd.allow_edit_ssid = true;
                pd.hidden = true;
                if (show_wifi_connect_modal(hwnd, pd)) {
                    trigger_wifi_connect_async(pd.ssid, pd.passphrase, "WPA2-PSK", pd.hidden);
                }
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
                    { std::lock_guard<std::mutex> lk(g_app.mu); next_state = !g_app.hotspot_active; }
                    bool ok = false;
                    if (next_state) {
                        if (auto r = starnet::IpcClient::send_command(
                                g_app.cfg.ipc_endpoint,
                                "hotspot-start-hex " + starnet::ipc_hex_encode("StarNet-Hotspot") + " " +
                                starnet::ipc_hex_encode("StarNetShare2026"))) {
                            ok = (r->rfind("OK", 0) == 0);
                        } else if (g_app.hal) {
                            ok = g_app.hal->set_wifi_hotspot(true, "StarNet-Hotspot", "StarNetShare2026");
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
                return 0;
            }
            if (PtInRect(&g_app.btn_console, pt)) { open_status_console(); return 0; }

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

        case WM_STARNET_TRAY: {
            if (lp == WM_LBUTTONUP || lp == WM_LBUTTONDBLCLK) {
                toggle_flyout(hwnd);
            } else if (lp == WM_RBUTTONUP || lp == WM_CONTEXTMENU) {
                std::wstring header_line;
                bool is_pinned = true, is_auto_clip = false;
                {
                    std::lock_guard<std::mutex> lk(g_app.mu);
                    header_line = utf8_to_wide("StarNet v" + std::string(STARNET_VERSION_STR) + " (" + g_app.wan_name + ": " + g_app.wan_ip + ")");
                    is_pinned = g_app.pinned;
                    is_auto_clip = g_app.auto_clipboard_sync;
                }

                HMENU menu = CreatePopupMenu();
                AppendMenuW(menu, MF_STRING | MF_DISABLED, 0, header_line.c_str());
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_FLYOUT, L"Devices & Drag-Drop Flyout");
                AppendMenuW(menu, MF_STRING, ID_TRAY_TAB_NETWORK, L"Wi-Fi Manager & Adapters (Bypass Win11)");
                AppendMenuW(menu, MF_STRING, ID_TRAY_TAB_INFO, L"Stack Info & DHCP Leases");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_RESCUE, L"Revive Disappeared Wi-Fi (Win11 Fix)");
                AppendMenuW(menu, MF_STRING, ID_TRAY_WIFI_HARDEN, L"Harden Wi-Fi Against Win11 Dropouts");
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

                if (cmd == ID_TRAY_OPEN_FLYOUT) { FlyoutTab t = FlyoutTab::Devices; toggle_flyout(hwnd, true, &t); }
                else if (cmd == ID_TRAY_TAB_NETWORK) {
                    FlyoutTab t = FlyoutTab::Network;
                    toggle_flyout(hwnd, true, &t);
                    std::thread([]() { poll_state_once(true); }).detach();
                } else if (cmd == ID_TRAY_TAB_INFO) { FlyoutTab t = FlyoutTab::Info; toggle_flyout(hwnd, true, &t); }
                else if (cmd == ID_TRAY_WIFI_RESCUE) { trigger_wifi_rescue_async(); }
                else if (cmd == ID_TRAY_WIFI_HARDEN) {
                    std::thread([]() {
                        auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "wifi-harden on");
                        if (!r && g_app.hal) g_app.hal->harden_wifi_power_management(true);
                        show_tray_balloon(L"StarNet Wi-Fi Guard", L"Hardened Wi-Fi adapter against Win11 power-off dropouts.");
                        poll_state_once(true);
                    }).detach();
                } else if (cmd == ID_TRAY_NET_RESET) {
                    std::thread([]() {
                        auto r = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "net-reset");
                        if (!r && g_app.hal) g_app.hal->network_nuclear_reset();
                        show_tray_balloon(L"StarNet Network Reset", L"Flushed DNS/ARP, renewed DHCP & verified Wi-Fi.");
                        poll_state_once(true);
                    }).detach();
                }
                else if (cmd == ID_TRAY_DNS_CF)   { apply_quick_dns("1.1.1.1,1.0.0.1", "Cloudflare 1.1.1.1"); }
                else if (cmd == ID_TRAY_DNS_Q9)   { apply_quick_dns("9.9.9.9,149.112.112.112", "Quad9 9.9.9.9"); }
                else if (cmd == ID_TRAY_DNS_AUTO) { apply_quick_dns("auto", "Automatic (DHCP)"); }
                else if (cmd == ID_TRAY_OPEN_SHARE) { open_local_share_folder(); }
                else if (cmd == ID_TRAY_COPY_IP) {
                    std::string ip;
                    { std::lock_guard<std::mutex> lk(g_app.mu); ip = g_app.wan_ip; }
                    set_win32_clipboard_text(ip);
                    show_tray_balloon(L"StarNet", utf8_to_wide("Copied IP: " + ip));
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
    enable_dpi_awareness();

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

    bool show_taskbar_btn = (cmdline && std::strstr(cmdline, "--taskbar") != nullptr);
    DWORD ex_style = WS_EX_TOPMOST | WS_EX_ACCEPTFILES | (show_taskbar_btn ? WS_EX_APPWINDOW : WS_EX_TOOLWINDOW);

    g_app.hwnd = CreateWindowExW(
        ex_style, L"StarNetFlyoutClass", L"StarNet Network & Wi-Fi Flyout", WS_POPUP,
        0, 0, S(BASE_FLYOUT_W), S(BASE_FLYOUT_H), nullptr, nullptr, hinst, nullptr);

    add_or_update_tray_icon(NIM_ADD);
    std::thread([]() { poll_state_once(true); }).detach();

    bool start_minimized = (cmdline && std::strstr(cmdline, "--minimized") != nullptr);
    if (!start_minimized) toggle_flyout(g_app.hwnd, true);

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
