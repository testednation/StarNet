#include "starnet/qr_code.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <limits>
#include <sstream>

namespace starnet {

namespace {

struct VersionSpec {
    int version;
    int total_codewords;
    int ec_per_block;
    int g1_blocks;
    int g1_data;
    int g2_blocks;
    int g2_data;
};

// ISO/IEC 18004 Error Correction Level L specifications for Versions 1..10
constexpr VersionSpec kVersionSpecs[10] = {
    { 1,  26,  7, 1,  19, 0,  0},
    { 2,  44, 10, 1,  34, 0,  0},
    { 3,  70, 15, 1,  55, 0,  0},
    { 4, 100, 20, 1,  80, 0,  0},
    { 5, 134, 26, 1, 108, 0,  0},
    { 6, 172, 18, 2,  68, 0,  0},
    { 7, 196, 20, 2,  78, 0,  0},
    { 8, 242, 24, 2,  97, 0,  0},
    { 9, 292, 30, 2, 116, 0,  0},
    {10, 346, 18, 2,  68, 2, 69},
};

std::vector<int> alignment_positions(int version) {
    switch (version) {
        case 1:  return {};
        case 2:  return {6, 18};
        case 3:  return {6, 22};
        case 4:  return {6, 26};
        case 5:  return {6, 30};
        case 6:  return {6, 34};
        case 7:  return {6, 22, 38};
        case 8:  return {6, 24, 42};
        case 9:  return {6, 26, 46};
        case 10: return {6, 28, 50};
        default: return {};
    }
}

// GF(256) arithmetic with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1u) p ^= a;
        bool hi = (a & 0x80u) != 0;
        a = static_cast<uint8_t>(a << 1);
        if (hi) a ^= 0x1Du;
        b >>= 1;
    }
    return p;
}

std::vector<uint8_t> rs_generator_poly(int degree) {
    std::vector<uint8_t> poly(static_cast<size_t>(degree), 0);
    poly.back() = 1;
    uint8_t root = 1;
    for (int i = 0; i < degree; ++i) {
        for (int j = 0; j < degree; ++j) {
            poly[static_cast<size_t>(j)] = gf_mul(poly[static_cast<size_t>(j)], root);
            if (j + 1 < degree) {
                poly[static_cast<size_t>(j)] ^= poly[static_cast<size_t>(j + 1)];
            }
        }
        root = gf_mul(root, 2);
    }
    return poly;
}

std::vector<uint8_t> rs_compute_ec(const uint8_t* data, size_t len, int ec_len) {
    auto gen = rs_generator_poly(ec_len);
    std::vector<uint8_t> rem(static_cast<size_t>(ec_len), 0);
    for (size_t i = 0; i < len; ++i) {
        uint8_t factor = static_cast<uint8_t>(data[i] ^ rem[0]);
        rem.erase(rem.begin());
        rem.push_back(0);
        for (int j = 0; j < ec_len; ++j) {
            rem[static_cast<size_t>(j)] ^= gf_mul(gen[static_cast<size_t>(j)], factor);
        }
    }
    return rem;
}

void append_bits(std::vector<uint8_t>& bits, uint32_t val, int count) {
    for (int i = count - 1; i >= 0; --i) {
        bits.push_back(static_cast<uint8_t>((val >> i) & 1u));
    }
}

uint32_t format_bits_for_mask(int mask) {
    // EC Level L = 01 (binary)
    uint32_t data = (1u << 3) | static_cast<uint32_t>(mask & 7);
    uint32_t rem = data;
    for (int i = 0; i < 10; ++i) {
        rem = (rem << 1) ^ (((rem >> 9) & 1u) * 0x537u);
    }
    return ((data << 10) | rem) ^ 0x5412u;
}

uint32_t version_bits_for(int version) {
    uint32_t rem = static_cast<uint32_t>(version);
    for (int i = 0; i < 12; ++i) {
        rem = (rem << 1) ^ (((rem >> 11) & 1u) * 0x1F25u);
    }
    return (static_cast<uint32_t>(version) << 12) | rem;
}

bool mask_condition(int mask, int x, int y) {
    switch (mask) {
        case 0: return ((x + y) % 2) == 0;
        case 1: return (y % 2) == 0;
        case 2: return (x % 3) == 0;
        case 3: return ((x + y) % 3) == 0;
        case 4: return (((y / 2) + (x / 3)) % 2) == 0;
        case 5: return ((x * y) % 2 + (x * y) % 3) == 0;
        case 6: return (((x * y) % 2 + (x * y) % 3) % 2) == 0;
        case 7: return (((x + y) % 2 + (x * y) % 3) % 2) == 0;
        default: return false;
    }
}

int compute_penalty(const std::vector<uint8_t>& mod, int n) {
    int penalty = 0;
    auto at = [&](int x, int y) -> uint8_t { return mod[static_cast<size_t>(y * n + x)]; };

    // Rule 1: 5+ consecutive same-color modules in rows/cols
    for (int y = 0; y < n; ++y) {
        int run = 1;
        for (int x = 1; x < n; ++x) {
            if (at(x, y) == at(x - 1, y)) {
                ++run;
                if (run == 5) penalty += 3;
                else if (run > 5) penalty += 1;
            } else {
                run = 1;
            }
        }
    }
    for (int x = 0; x < n; ++x) {
        int run = 1;
        for (int y = 1; y < n; ++y) {
            if (at(x, y) == at(x, y - 1)) {
                ++run;
                if (run == 5) penalty += 3;
                else if (run > 5) penalty += 1;
            } else {
                run = 1;
            }
        }
    }

    // Rule 2: 2x2 blocks of same color
    for (int y = 0; y < n - 1; ++y) {
        for (int x = 0; x < n - 1; ++x) {
            uint8_t c = at(x, y);
            if (c == at(x + 1, y) && c == at(x, y + 1) && c == at(x + 1, y + 1)) {
                penalty += 3;
            }
        }
    }

    // Rule 3: finder-like 1:1:3:1:1 patterns
    auto match_finder_row = [&](int x, int y) {
        static const uint8_t p1[11] = {1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0};
        static const uint8_t p2[11] = {0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1};
        bool m1 = true, m2 = true;
        for (int k = 0; k < 11; ++k) {
            if (at(x + k, y) != p1[k]) m1 = false;
            if (at(x + k, y) != p2[k]) m2 = false;
        }
        return (m1 || m2) ? 40 : 0;
    };
    auto match_finder_col = [&](int x, int y) {
        static const uint8_t p1[11] = {1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0};
        static const uint8_t p2[11] = {0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1};
        bool m1 = true, m2 = true;
        for (int k = 0; k < 11; ++k) {
            if (at(x, y + k) != p1[k]) m1 = false;
            if (at(x, y + k) != p2[k]) m2 = false;
        }
        return (m1 || m2) ? 40 : 0;
    };
    for (int y = 0; y < n; ++y) {
        for (int x = 0; x <= n - 11; ++x) penalty += match_finder_row(x, y);
    }
    for (int x = 0; x < n; ++x) {
        for (int y = 0; y <= n - 11; ++y) penalty += match_finder_col(x, y);
    }

    // Rule 4: dark/light balance
    int dark = 0;
    for (uint8_t v : mod) dark += (v != 0 ? 1 : 0);
    int pct = (dark * 100) / (n * n);
    int diff = std::abs(pct - 50) / 5;
    penalty += diff * 10;
    return penalty;
}

std::string escape_wifi_field(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (char c : s) {
        if (c == '\\' || c == ';' || c == ',' || c == ':' || c == '"') {
            out.push_back('\\');
        }
        out.push_back(c);
    }
    return out;
}

} // namespace

QrMatrix QrCode::encode_text(const std::string& text) {
    QrMatrix out;
    if (text.empty()) return out;

    // 1. Select smallest QR Version (1..10) that fits byte-mode payload
    const VersionSpec* spec = nullptr;
    for (const auto& vs : kVersionSpecs) {
        int total_data_bytes = vs.g1_blocks * vs.g1_data + vs.g2_blocks * vs.g2_data;
        int len_bits = (vs.version <= 9) ? 8 : 16;
        size_t needed_bits = 4u + static_cast<size_t>(len_bits) + text.size() * 8u;
        if (needed_bits <= static_cast<size_t>(total_data_bytes) * 8u) {
            spec = &vs;
            break;
        }
    }
    if (!spec) return out;

    int ver = spec->version;
    int n = 17 + 4 * ver;
    int total_data_bytes = spec->g1_blocks * spec->g1_data + spec->g2_blocks * spec->g2_data;

    // 2. Build bit stream: Mode 0100 (Byte) + char count + bytes + terminator + padding
    std::vector<uint8_t> bits;
    bits.reserve(static_cast<size_t>(total_data_bytes) * 8u);
    append_bits(bits, 0x4u, 4);
    append_bits(bits, static_cast<uint32_t>(text.size()), (ver <= 9) ? 8 : 16);
    for (unsigned char c : text) {
        append_bits(bits, c, 8);
    }
    size_t cap_bits = static_cast<size_t>(total_data_bytes) * 8u;
    int term = static_cast<int>(std::min<size_t>(4, cap_bits - bits.size()));
    append_bits(bits, 0, term);
    while (bits.size() % 8 != 0) bits.push_back(0);

    std::vector<uint8_t> data_cw;
    data_cw.reserve(static_cast<size_t>(total_data_bytes));
    for (size_t i = 0; i < bits.size(); i += 8) {
        uint8_t b = 0;
        for (int k = 0; k < 8; ++k) b = static_cast<uint8_t>((b << 1) | bits[i + static_cast<size_t>(k)]);
        data_cw.push_back(b);
    }
    uint8_t pad_bytes[2] = {0xEC, 0x11};
    int pi = 0;
    while (static_cast<int>(data_cw.size()) < total_data_bytes) {
        data_cw.push_back(pad_bytes[pi++ & 1]);
    }

    // 3. Split into blocks, compute RS EC codewords, and interleave
    std::vector<std::vector<uint8_t>> data_blocks;
    std::vector<std::vector<uint8_t>> ec_blocks;
    size_t offset = 0;
    for (int b = 0; b < spec->g1_blocks; ++b) {
        std::vector<uint8_t> blk(data_cw.begin() + static_cast<std::ptrdiff_t>(offset),
                                 data_cw.begin() + static_cast<std::ptrdiff_t>(offset + static_cast<size_t>(spec->g1_data)));
        offset += static_cast<size_t>(spec->g1_data);
        ec_blocks.push_back(rs_compute_ec(blk.data(), blk.size(), spec->ec_per_block));
        data_blocks.push_back(std::move(blk));
    }
    for (int b = 0; b < spec->g2_blocks; ++b) {
        std::vector<uint8_t> blk(data_cw.begin() + static_cast<std::ptrdiff_t>(offset),
                                 data_cw.begin() + static_cast<std::ptrdiff_t>(offset + static_cast<size_t>(spec->g2_data)));
        offset += static_cast<size_t>(spec->g2_data);
        ec_blocks.push_back(rs_compute_ec(blk.data(), blk.size(), spec->ec_per_block));
        data_blocks.push_back(std::move(blk));
    }

    std::vector<uint8_t> interleaved;
    interleaved.reserve(static_cast<size_t>(spec->total_codewords));
    int max_data_len = std::max(spec->g1_data, spec->g2_data);
    for (int i = 0; i < max_data_len; ++i) {
        for (const auto& blk : data_blocks) {
            if (static_cast<size_t>(i) < blk.size()) interleaved.push_back(blk[static_cast<size_t>(i)]);
        }
    }
    for (int i = 0; i < spec->ec_per_block; ++i) {
        for (const auto& blk : ec_blocks) {
            interleaved.push_back(blk[static_cast<size_t>(i)]);
        }
    }

    // 4. Place function patterns & mark reserved cells
    std::vector<uint8_t> base(static_cast<size_t>(n * n), 0);
    std::vector<uint8_t> is_func(static_cast<size_t>(n * n), 0);
    auto set_func = [&](int x, int y, bool dark) {
        if (x < 0 || y < 0 || x >= n || y >= n) return;
        base[static_cast<size_t>(y * n + x)] = dark ? 1 : 0;
        is_func[static_cast<size_t>(y * n + x)] = 1;
    };

    auto draw_finder = [&](int cx, int cy) {
        for (int dy = -4; dy <= 4; ++dy) {
            for (int dx = -4; dx <= 4; ++dx) {
                int x = cx + dx, y = cy + dy;
                if (x < 0 || y < 0 || x >= n || y >= n) continue;
                int dist = std::max(std::abs(dx), std::abs(dy));
                bool dark = (dist != 2 && dist != 4);
                set_func(x, y, dark);
            }
        }
    };
    draw_finder(3, 3);
    draw_finder(n - 4, 3);
    draw_finder(3, n - 4);

    // Timing patterns
    for (int i = 0; i < n; ++i) {
        if (!is_func[static_cast<size_t>(6 * n + i)]) set_func(i, 6, (i % 2) == 0);
        if (!is_func[static_cast<size_t>(i * n + 6)]) set_func(6, i, (i % 2) == 0);
    }

    // Alignment patterns
    auto aligns = alignment_positions(ver);
    for (int ay : aligns) {
        for (int ax : aligns) {
            if ((ax == 6 && ay == 6) || (ax == 6 && ay == n - 7) || (ax == n - 7 && ay == 6)) continue;
            for (int dy = -2; dy <= 2; ++dy) {
                for (int dx = -2; dx <= 2; ++dx) {
                    int dist = std::max(std::abs(dx), std::abs(dy));
                    set_func(ax + dx, ay + dy, dist != 1);
                }
            }
        }
    }

    // Reserve format info strips & dark module
    auto draw_format = [&](std::vector<uint8_t>& grid, int mask) {
        uint32_t fb = format_bits_for_mask(mask);
        auto put = [&](int x, int y, bool dark) {
            grid[static_cast<size_t>(y * n + x)] = dark ? 1 : 0;
        };
        for (int i = 0; i <= 5; ++i) put(8, i, ((fb >> i) & 1u) != 0);
        put(8, 7, ((fb >> 6) & 1u) != 0);
        put(8, 8, ((fb >> 7) & 1u) != 0);
        put(7, 8, ((fb >> 8) & 1u) != 0);
        for (int i = 9; i < 15; ++i) put(14 - i, 8, ((fb >> i) & 1u) != 0);

        for (int i = 0; i < 8; ++i) put(n - 1 - i, 8, ((fb >> i) & 1u) != 0);
        for (int i = 8; i < 15; ++i) put(8, n - 15 + i, ((fb >> i) & 1u) != 0);
        put(8, n - 8, true); // Dark module
    };
    for (int i = 0; i < 9; ++i) {
        if (i != 6) {
            is_func[static_cast<size_t>(8 * n + i)] = 1;
            is_func[static_cast<size_t>(i * n + 8)] = 1;
        }
    }
    for (int i = 0; i < 8; ++i) {
        is_func[static_cast<size_t>(8 * n + (n - 1 - i))] = 1;
        is_func[static_cast<size_t>((n - 1 - i) * n + 8)] = 1;
    }
    set_func(8, n - 8, true);

    // Version info blocks for V7+
    if (ver >= 7) {
        uint32_t vb = version_bits_for(ver);
        for (int i = 0; i < 18; ++i) {
            bool dark = ((vb >> i) & 1u) != 0;
            int a = n - 11 + (i % 3);
            int b = i / 3;
            set_func(a, b, dark);
            set_func(b, a, dark);
        }
    }

    // 5. Place interleaved data bits in zig-zag order
    size_t bit_idx = 0;
    size_t total_bits = interleaved.size() * 8u;
    for (int right = n - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        bool upward = (((right + 1) & 2) == 0);
        for (int step = 0; step < n; ++step) {
            int y = upward ? (n - 1 - step) : step;
            for (int dx = 0; dx < 2; ++dx) {
                int x = right - dx;
                if (is_func[static_cast<size_t>(y * n + x)]) continue;
                bool bit = false;
                if (bit_idx < total_bits) {
                    bit = ((interleaved[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1u) != 0;
                }
                base[static_cast<size_t>(y * n + x)] = bit ? 1 : 0;
                ++bit_idx;
            }
        }
    }

    // 6. Pick optimal mask (0..7) minimizing ISO penalty
    int best_penalty = std::numeric_limits<int>::max();
    std::vector<uint8_t> best_grid;
    for (int mask = 0; mask < 8; ++mask) {
        std::vector<uint8_t> cand = base;
        for (int y = 0; y < n; ++y) {
            for (int x = 0; x < n; ++x) {
                size_t idx = static_cast<size_t>(y * n + x);
                if (!is_func[idx] && mask_condition(mask, x, y)) {
                    cand[idx] ^= 1u;
                }
            }
        }
        draw_format(cand, mask);
        int pen = compute_penalty(cand, n);
        if (pen < best_penalty) {
            best_penalty = pen;
            best_grid = std::move(cand);
        }
    }

    out.size = n;
    out.version = ver;
    out.modules = std::move(best_grid);
    return out;
}

std::string QrCode::format_wifi_payload(const std::string& ssid,
                                        const std::string& passphrase,
                                        const std::string& auth,
                                        bool hidden) {
    std::string a = auth;
    std::transform(a.begin(), a.end(), a.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    std::string t = "WPA";
    if (passphrase.empty() || a == "OPEN" || a == "NOPASS" || a == "NONE") {
        t = "nopass";
    } else if (a.find("WEP") != std::string::npos) {
        t = "WEP";
    } else if (a.find("SAE") != std::string::npos || a.find("WPA3") != std::string::npos) {
        t = "WPA"; // Standard universal compatibility across iOS/Android cameras
    }
    std::ostringstream oss;
    oss << "WIFI:T:" << t << ";S:" << escape_wifi_field(ssid) << ";";
    if (t != "nopass") {
        oss << "P:" << escape_wifi_field(passphrase) << ";";
    }
    if (hidden) oss << "H:true;";
    oss << ";";
    return oss.str();
}

std::string QrCode::render_unicode_terminal(const QrMatrix& qr, int quiet_zone) {
    if (qr.empty()) return {};
    int total = qr.size + quiet_zone * 2;
    auto is_dark = [&](int x, int y) {
        return qr.get(x - quiet_zone, y - quiet_zone);
    };
    std::ostringstream oss;
    for (int y = 0; y < total; y += 2) {
        for (int x = 0; x < total; ++x) {
            bool top = is_dark(x, y);
            bool bot = (y + 1 < total) ? is_dark(x, y + 1) : false;
            // Invert for dark terminal backgrounds: light modules use full white blocks so cameras scan cleanly
            if (!top && !bot) oss << "\xE2\x96\x88";      // █
            else if (!top && bot) oss << "\xE2\x96\x80";  // ▀
            else if (top && !bot) oss << "\xE2\x96\x84";  // ▄
            else oss << " ";
        }
        oss << "\n";
    }
    return oss.str();
}

} // namespace starnet
