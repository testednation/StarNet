#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace starnet {

// Pure C++ zero-dependency ISO/IEC 18004 QR Code encoder (Versions 1-10, Byte mode, EC Level L).
// Used for terminal Wi-Fi QR rendering and native Win32 GDI QR display in starnet_tray.exe.
struct QrMatrix {
    int size = 0; // Width == height (21..57)
    int version = 0;
    std::vector<uint8_t> modules; // size * size, 1 = dark, 0 = light

    bool get(int x, int y) const {
        if (x < 0 || y < 0 || x >= size || y >= size) return false;
        return modules[static_cast<size_t>(y * size + x)] != 0;
    }
    bool empty() const { return size <= 0 || modules.empty(); }
};

class QrCode {
public:
    static QrMatrix encode_text(const std::string& text);

    // Format standard Android/iOS Wi-Fi QR payload: WIFI:T:WPA;S:<ssid>;P:<pass>;H:<hidden>;;
    static std::string format_wifi_payload(const std::string& ssid,
                                           const std::string& passphrase,
                                           const std::string& auth = "WPA",
                                           bool hidden = false);

    // Render compact Unicode half-block QR code for terminal output
    static std::string render_unicode_terminal(const QrMatrix& qr, int quiet_zone = 2);
};

} // namespace starnet
