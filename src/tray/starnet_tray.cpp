#include "starnet/config.hpp"
#include "starnet/discovery_engine.hpp"
#include "starnet/file_share_engine.hpp"
#include "starnet/ipc_control.hpp"
#include "starnet/socket_util.hpp"
#include "starnet/types.h"

#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <fstream>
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
constexpr UINT ID_TRAY_OPEN_SHARE   = 1002;
constexpr UINT ID_TRAY_RECONCILE    = 1003;
constexpr UINT ID_TRAY_REFRESH      = 1004;
constexpr UINT ID_TRAY_EXIT         = 1005;

constexpr UINT_PTR TIMER_POLL_PEERS = 1;

constexpr int FLYOUT_W = 380;
constexpr int FLYOUT_H = 510;
constexpr int HEADER_H = 58;
constexpr int CARD_H   = 74;
constexpr int CARD_GAP = 10;
constexpr int FOOTER_H = 112;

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
    HICON tray_icon = nullptr;
    HFONT font_title = nullptr;
    HFONT font_bold = nullptr;
    HFONT font_regular = nullptr;
    HFONT font_small = nullptr;

    starnet::Config cfg;
    starnet::DiscoveryEngine fallback_discovery;

    std::mutex mu;
    std::vector<TrayPeer> peers;
    bool daemon_connected = false;
    int selected_index = 0;
    int hover_index = -1;
    std::string status_text = "Drag & drop files onto any device below";
    int progress_pct = 0;
    bool transferring = false;
    std::atomic<bool> shutting_down{false};

    // Header button rects
    RECT btn_refresh{};
    RECT btn_local_share{};
    RECT btn_close{};
    RECT drop_zone{};
    std::vector<CardLayout> cards;
};

AppState g_app;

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

// Create a crisp 16x16 StarNet icon purely in memory (works on XP through Win11)
HICON create_starnet_icon() {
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
    MoveToEx(mem_dc, 4, 4, nullptr); LineTo(mem_dc, 12, 12);
    MoveToEx(mem_dc, 12, 4, nullptr); LineTo(mem_dc, 4, 12);
    SelectObject(mem_dc, old_pen);
    DeleteObject(pen);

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

void show_tray_balloon(const std::wstring& title, const std::wstring& text) {
    NOTIFYICONDATAW nid{};
    nid.cbSize = NOTIFYICONDATAW_V2_SIZE;
    nid.hWnd = g_app.hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_INFO;
    wcsncpy(nid.szInfoTitle, title.c_str(), 63);
    nid.szInfoTitle[63] = L'\0';
    wcsncpy(nid.szInfo, text.c_str(), 255);
    nid.szInfo[255] = L'\0';
    Shell_NotifyIconW(NIM_MODIFY, &nid);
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

void toggle_flyout(HWND hwnd, bool force_show = false) {
    if (IsWindowVisible(hwnd) && !force_show) {
        ShowWindow(hwnd, SW_HIDE);
    } else {
        position_flyout_near_tray(hwnd);
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        InvalidateRect(hwnd, nullptr, FALSE);
    }
}

void poll_peers_once() {
    std::vector<TrayPeer> fetched;
    bool connected = false;

    auto resp = starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "peers-raw");
    if (resp.has_value()) {
        connected = true;
        std::istringstream iss(*resp);
        std::string line;
        while (std::getline(iss, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;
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
                fetched.push_back(std::move(p));
            }
        }
    } else {
        // Fallback: use local discovery engine peers directly when daemon is not running
        for (const auto& dp : g_app.fallback_discovery.list_peers()) {
            TrayPeer p;
            p.name = dp.node_name;
            p.domain = dp.domain;
            p.ip = starnet::format_ipv4(dp.ipv4);
            p.fs_port = dp.file_share_port;
            p.periph_port = dp.peripheral_port;
            p.share_count = dp.shares.size();
            p.device_count = dp.devices.size();
            fetched.push_back(std::move(p));
        }
    }

    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        g_app.daemon_connected = connected;
        g_app.peers = std::move(fetched);
        if (g_app.selected_index >= static_cast<int>(g_app.peers.size())) {
            g_app.selected_index = g_app.peers.empty() ? 0 : static_cast<int>(g_app.peers.size()) - 1;
        }
    }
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
                g_app.progress_pct = static_cast<int>(((i) * 100) / std::max<size_t>(1, total));
            }
            PostMessageW(g_app.hwnd, WM_STARNET_PROGRESS, 0, 0);

            // Read file via Win32 CreateFileW (handles full Unicode paths on XP through Win11)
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
    std::vector<wchar_t> buf(32768, L'\0');
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = hwnd;
    ofn.lpstrFilter = L"All Files (*.*)\0*.*\0";
    ofn.lpstrFile = buf.data();
    ofn.nMaxFile = static_cast<DWORD>(buf.size());
    ofn.Flags = OFN_ALLOWMULTISELECT | OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    ofn.lpstrTitle = L"Select files to send via StarNet";

    if (!GetOpenFileNameW(&ofn)) return;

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

    // Background
    HBRUSH bg = CreateSolidBrush(RGB(20, 25, 35));
    FillRect(mem, &client, bg);
    DeleteObject(bg);

    // Outer border
    HPEN border_pen = CreatePen(PS_SOLID, 1, RGB(54, 68, 92));
    HGDIOBJ old_pen = SelectObject(mem, border_pen);
    HGDIOBJ old_br = SelectObject(mem, GetStockObject(NULL_BRUSH));
    Rectangle(mem, 0, 0, w, h);
    SelectObject(mem, old_pen);
    SelectObject(mem, old_br);
    DeleteObject(border_pen);

    SetBkMode(mem, TRANSPARENT);

    std::vector<TrayPeer> peers_copy;
    bool daemon_ok = false;
    int selected = 0;
    int hovered = -1;
    std::string status_copy;
    int progress = 0;
    {
        std::lock_guard<std::mutex> lk(g_app.mu);
        peers_copy = g_app.peers;
        daemon_ok = g_app.daemon_connected;
        selected = g_app.selected_index;
        hovered = g_app.hover_index;
        status_copy = g_app.status_text;
        progress = g_app.progress_pct;
    }

    // Header bar
    RECT hdr{1, 1, w - 1, HEADER_H};
    HBRUSH hbr = CreateSolidBrush(RGB(27, 34, 48));
    FillRect(mem, &hdr, hbr);
    DeleteObject(hbr);

    SelectObject(mem, g_app.font_title);
    SetTextColor(mem, RGB(240, 246, 255));
    RECT title_rc{14, 10, 210, 32};
    DrawTextW(mem, L"StarNet Devices", -1, &title_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    SelectObject(mem, g_app.font_small);
    SetTextColor(mem, daemon_ok ? RGB(74, 222, 128) : RGB(250, 204, 21));
    RECT sub_rc{14, 33, 215, 50};
    DrawTextW(mem, daemon_ok ? L"● Service Active  •  Auto-Sharing" : L"● Direct Discovery Mode",
              -1, &sub_rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE);

    // Header buttons: Refresh, Folder, Close
    g_app.btn_refresh = {w - 150, 15, w - 92, 41};
    g_app.btn_local_share = {w - 86, 15, w - 36, 41};
    g_app.btn_close = {w - 30, 15, w - 8, 41};

    draw_rounded_box(mem, g_app.btn_refresh, RGB(37, 48, 68), RGB(68, 86, 118), 6);
    draw_rounded_box(mem, g_app.btn_local_share, RGB(37, 48, 68), RGB(68, 86, 118), 6);
    draw_rounded_box(mem, g_app.btn_close, RGB(58, 34, 44), RGB(118, 58, 72), 6);

    SelectObject(mem, g_app.font_small);
    SetTextColor(mem, RGB(220, 232, 248));
    DrawTextW(mem, L"Refresh", -1, &g_app.btn_refresh, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    DrawTextW(mem, L"Folder", -1, &g_app.btn_local_share, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    DrawTextW(mem, L"X", -1, &g_app.btn_close, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    // Device cards list
    g_app.cards.clear();
    int y = HEADER_H + 12;
    int list_bottom = h - FOOTER_H - 8;

    if (peers_copy.empty()) {
        RECT empty_rc{16, y + 36, w - 16, y + 120};
        draw_rounded_box(mem, empty_rc, RGB(26, 33, 46), RGB(50, 63, 86), 8);
        SelectObject(mem, g_app.font_bold);
        SetTextColor(mem, RGB(180, 196, 220));
        RECT e1{24, y + 48, w - 24, y + 72};
        DrawTextW(mem, L"Searching for nearby StarNet devices...", -1, &e1, DT_CENTER | DT_SINGLELINE);
        SelectObject(mem, g_app.font_small);
        SetTextColor(mem, RGB(130, 148, 175));
        RECT e2{24, y + 78, w - 24, y + 110};
        DrawTextW(mem, L"Install StarNet on another PC on this LAN or shared NIC\nand it will appear here automatically.",
                  -1, &e2, DT_CENTER | DT_WORDBREAK);
    } else {
        for (size_t i = 0; i < peers_copy.size(); ++i) {
            if (y + CARD_H > list_bottom) break;
            const auto& p = peers_copy[i];
            bool is_sel = (static_cast<int>(i) == selected);
            bool is_hov = (static_cast<int>(i) == hovered);

            CardLayout cl{};
            cl.card_rect = {14, y, w - 14, y + CARD_H};
            cl.browse_btn = {w - 134, y + 22, w - 78, y + 50};
            cl.send_btn = {w - 72, y + 22, w - 22, y + 50};
            g_app.cards.push_back(cl);

            COLORREF fill = is_sel ? RGB(30, 52, 82) : (is_hov ? RGB(31, 40, 56) : RGB(26, 33, 46));
            COLORREF bdr = is_sel ? RGB(56, 152, 255) : RGB(52, 65, 88);
            draw_rounded_box(mem, cl.card_rect, fill, bdr, 8);

            // Device name
            SelectObject(mem, g_app.font_bold);
            SetTextColor(mem, RGB(240, 246, 255));
            std::wstring wname = utf8_to_wide(p.name + "." + p.domain);
            RECT nr{26, y + 10, w - 140, y + 30};
            DrawTextW(mem, wname.c_str(), -1, &nr, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

            // IP + port
            SelectObject(mem, g_app.font_small);
            SetTextColor(mem, RGB(148, 174, 210));
            std::wstring wip = utf8_to_wide(p.ip + "  •  " + std::to_string(p.share_count) +
                                            " share(s), " + std::to_string(p.device_count) + " dev(s)");
            RECT ir{26, y + 32, w - 140, y + 48};
            DrawTextW(mem, wip.c_str(), -1, &ir, DT_LEFT | DT_SINGLELINE | DT_END_ELLIPSIS);

            SetTextColor(mem, RGB(100, 210, 150));
            RECT dr{26, y + 50, w - 140, y + 66};
            DrawTextW(mem, L"Drop files here to send", -1, &dr, DT_LEFT | DT_SINGLELINE);

            // Card action buttons
            draw_rounded_box(mem, cl.browse_btn, RGB(40, 54, 78), RGB(76, 98, 134), 6);
            draw_rounded_box(mem, cl.send_btn, RGB(22, 118, 210), RGB(64, 162, 255), 6);
            SetTextColor(mem, RGB(236, 244, 255));
            DrawTextW(mem, L"Open", -1, &cl.browse_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            DrawTextW(mem, L"Send", -1, &cl.send_btn, DT_CENTER | DT_VCENTER | DT_SINGLELINE);

            y += CARD_H + CARD_GAP;
        }
    }

    // Footer Drop Zone + Transfer Progress
    g_app.drop_zone = {14, h - FOOTER_H, w - 14, h - 14};
    draw_rounded_box(mem, g_app.drop_zone, RGB(24, 38, 58), RGB(56, 132, 214), 10);

    SelectObject(mem, g_app.font_bold);
    SetTextColor(mem, RGB(164, 212, 255));
    RECT dz1{24, g_app.drop_zone.top + 12, w - 24, g_app.drop_zone.top + 32};
    std::wstring drop_title = L"Drop Files Anywhere to Send";
    if (!peers_copy.empty() && selected >= 0 && selected < static_cast<int>(peers_copy.size())) {
        drop_title = L"Drop Files -> " + utf8_to_wide(peers_copy[selected].name);
    }
    DrawTextW(mem, drop_title.c_str(), -1, &dz1, DT_CENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    SelectObject(mem, g_app.font_small);
    SetTextColor(mem, RGB(210, 224, 242));
    RECT dz2{24, g_app.drop_zone.top + 36, w - 24, g_app.drop_zone.top + 66};
    std::wstring wstat = utf8_to_wide(status_copy);
    DrawTextW(mem, wstat.c_str(), -1, &dz2, DT_CENTER | DT_WORDBREAK);

    // Progress bar track
    RECT bar_bg{28, g_app.drop_zone.bottom - 22, w - 28, g_app.drop_zone.bottom - 10};
    draw_rounded_box(mem, bar_bg, RGB(16, 24, 36), RGB(48, 66, 94), 4);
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

void open_local_share_folder() {
    std::string path = g_app.cfg.shares.empty() ? R"(C:\StarNetShare)" : g_app.cfg.shares.front().path;
    CreateDirectoryW(utf8_to_wide(path).c_str(), nullptr);
    ShellExecuteW(nullptr, L"open", utf8_to_wide(path).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

LRESULT CALLBACK flyout_wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            DragAcceptFiles(hwnd, TRUE);
            SetTimer(hwnd, TIMER_POLL_PEERS, 3000, nullptr);
            return 0;

        case WM_TIMER:
            if (wp == TIMER_POLL_PEERS) {
                std::thread([]() { poll_peers_once(); }).detach();
            }
            return 0;

        case WM_STARNET_REFRESHED:
        case WM_STARNET_PROGRESS:
            InvalidateRect(hwnd, nullptr, FALSE);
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
            if (PtInRect(&g_app.btn_refresh, pt)) {
                std::thread([]() { poll_peers_once(); }).detach();
                return 0;
            }
            if (PtInRect(&g_app.btn_local_share, pt)) {
                open_local_share_folder();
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

            // Determine which device card was dropped onto (or fall back to selected peer)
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
                HMENU menu = CreatePopupMenu();
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_FLYOUT, L"Open StarNet Device Flyout");
                AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN_SHARE, L"Open Local Shared Folder");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_REFRESH, L"Refresh Nearby Devices");
                AppendMenuW(menu, MF_STRING, ID_TRAY_RECONCILE, L"Reconcile Network & Peripherals");
                AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
                AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, L"Exit StarNet Tray");

                POINT cur{};
                GetCursorPos(&cur);
                SetForegroundWindow(hwnd);
                UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_BOTTOMALIGN | TPM_RIGHTALIGN,
                                          cur.x, cur.y, 0, hwnd, nullptr);
                DestroyMenu(menu);

                if (cmd == ID_TRAY_OPEN_FLYOUT) {
                    toggle_flyout(hwnd, true);
                } else if (cmd == ID_TRAY_OPEN_SHARE) {
                    open_local_share_folder();
                } else if (cmd == ID_TRAY_REFRESH) {
                    std::thread([]() { poll_peers_once(); }).detach();
                } else if (cmd == ID_TRAY_RECONCILE) {
                    std::thread([]() {
                        starnet::IpcClient::send_command(g_app.cfg.ipc_endpoint, "reconcile");
                        poll_peers_once();
                    }).detach();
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
            KillTimer(hwnd, TIMER_POLL_PEERS);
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

    // Start lightweight passive discovery fallback so peers still appear if service isn't installed
    starnet::DiscoveryConfig dcfg;
    dcfg.node_name = g_app.cfg.node_name + "-tray";
    dcfg.domain = g_app.cfg.domain;
    dcfg.discovery_port = g_app.cfg.discovery_port;
    dcfg.enable_mdns = false;
    g_app.fallback_discovery.configure(dcfg);
    g_app.fallback_discovery.start();

    // Load embedded multi-resolution StarNet icon resource (ID 101); fall back to in-memory GDI icon
    HICON res_small = static_cast<HICON>(LoadImageW(hinst, MAKEINTRESOURCEW(101), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
    HICON res_large = static_cast<HICON>(LoadImageW(hinst, MAKEINTRESOURCEW(101), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
    g_app.tray_icon = res_small ? res_small : create_starnet_icon();

#ifdef STARNET_WINXP
    const wchar_t* ui_font = L"Tahoma";
#else
    const wchar_t* ui_font = L"Segoe UI";
#endif

    g_app.font_title = CreateFontW(20, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                   OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                   DEFAULT_PITCH | FF_SWISS, ui_font);
    g_app.font_bold = CreateFontW(15, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                  OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                  DEFAULT_PITCH | FF_SWISS, ui_font);
    g_app.font_regular = CreateFontW(14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                     OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                     DEFAULT_PITCH | FF_SWISS, ui_font);
    g_app.font_small = CreateFontW(12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                   OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                   DEFAULT_PITCH | FF_SWISS, ui_font);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = flyout_wnd_proc;
    wc.hInstance = hinst;
    wc.hIcon = res_large ? res_large : g_app.tray_icon;
    wc.hIconSm = g_app.tray_icon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = L"StarNetFlyoutClass";
    RegisterClassExW(&wc);

    g_app.hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_ACCEPTFILES,
        L"StarNetFlyoutClass",
        L"StarNet Device Flyout",
        WS_POPUP,
        0, 0, FLYOUT_W, FLYOUT_H,
        nullptr, nullptr, hinst, nullptr);

    NOTIFYICONDATAW nid{};
    nid.cbSize = NOTIFYICONDATAW_V2_SIZE;
    nid.hWnd = g_app.hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_STARNET_TRAY;
    nid.hIcon = g_app.tray_icon;
    wcsncpy(nid.szTip, L"StarNet — Click to open drag & drop device flyout", 127);
    nid.szTip[127] = L'\0';
    Shell_NotifyIconW(NIM_ADD, &nid);

    // Initial peer fetch
    std::thread([]() { poll_peers_once(); }).detach();

    // Show flyout immediately unless started with --minimized (e.g., Windows boot autostart)
    bool start_minimized = (cmdline && std::strstr(cmdline, "--minimized") != nullptr);
    if (!start_minimized) {
        toggle_flyout(g_app.hwnd, true);
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    Shell_NotifyIconW(NIM_DELETE, &nid);
    g_app.fallback_discovery.stop();
    if (g_app.font_title) DeleteObject(g_app.font_title);
    if (g_app.font_bold) DeleteObject(g_app.font_bold);
    if (g_app.font_regular) DeleteObject(g_app.font_regular);
    if (g_app.font_small) DeleteObject(g_app.font_small);
    if (g_app.tray_icon) DestroyIcon(g_app.tray_icon);
    starnet::SocketRuntime::shutdown();
    if (single_mutex) CloseHandle(single_mutex);
    return 0;
}
