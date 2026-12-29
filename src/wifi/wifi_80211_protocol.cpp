#include "starnet/wifi_80211_protocol.hpp"
#include "starnet/net_hal.hpp"
#include "starnet/socket_util.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#endif

namespace starnet::wifi {

namespace {

inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint16_t read_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

inline uint64_t read_be64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

inline void write_be16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

inline void write_be64(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(v & 0xFFu);
        v >>= 8;
    }
}

Dot11Cipher map_oui_cipher(const uint8_t oui[3], uint8_t type) {
    static constexpr uint8_t kRsnOui[3] = {0x00, 0x0F, 0xAC};
    static constexpr uint8_t kWpaOui[3] = {0x00, 0x50, 0xF2};
    if (std::memcmp(oui, kRsnOui, 3) == 0 || std::memcmp(oui, kWpaOui, 3) == 0) {
        switch (type) {
            case 1: return Dot11Cipher::WEP40;
            case 2: return Dot11Cipher::TKIP;
            case 4: return Dot11Cipher::CCMP128;
            case 5: return Dot11Cipher::WEP104;
            case 8: return Dot11Cipher::GCMP128;
            case 9: return Dot11Cipher::GCMP256;
            case 10: return Dot11Cipher::CCMP256;
            default: break;
        }
    }
    return Dot11Cipher::None;
}

Dot11Akm map_rsn_akm(const uint8_t oui[3], uint8_t type) {
    static constexpr uint8_t kRsnOui[3] = {0x00, 0x0F, 0xAC};
    if (std::memcmp(oui, kRsnOui, 3) == 0) {
        switch (type) {
            case 1: return Dot11Akm::Enterprise;
            case 2: return Dot11Akm::Wpa2Psk;
            case 6: return Dot11Akm::Wpa2PskSha256;
            case 8: return Dot11Akm::Wpa3Sae;
            default: break;
        }
    }
    return Dot11Akm::Open;
}

Dot11Akm map_wpa_akm(const uint8_t oui[3], uint8_t type) {
    static constexpr uint8_t kWpaOui[3] = {0x00, 0x50, 0xF2};
    if (std::memcmp(oui, kWpaOui, 3) == 0) {
        if (type == 1) return Dot11Akm::Enterprise;
        if (type == 2) return Dot11Akm::WpaPsk;
    }
    return Dot11Akm::Open;
}

std::string hex_encode_str(const std::string& s) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(s.size() * 2);
    for (unsigned char c : s) {
        out.push_back(kHex[(c >> 4) & 0xFu]);
        out.push_back(kHex[c & 0xFu]);
    }
    return out;
}

std::string hex_decode_str(const std::string& h) {
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    std::string out;
    out.reserve(h.size() / 2);
    for (size_t i = 0; i + 1 < h.size(); i += 2) {
        int hi = nib(h[i]), lo = nib(h[i + 1]);
        if (hi < 0 || lo < 0) break;
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return out;
}

} // namespace

// ============================================================================
// ParsedBeaconIes
// ============================================================================

Dot11Akm ParsedBeaconIes::preferred_akm() const {
    auto has = [&](Dot11Akm a) {
        return std::find(akms.begin(), akms.end(), a) != akms.end();
    };
    if (has(Dot11Akm::Wpa2Psk)) return Dot11Akm::Wpa2Psk;
    if (has(Dot11Akm::Wpa2PskSha256)) return Dot11Akm::Wpa2PskSha256;
    if (has(Dot11Akm::Wpa3Sae)) return Dot11Akm::Wpa3Sae;
    if (has(Dot11Akm::WpaPsk)) return Dot11Akm::WpaPsk;
    if (has(Dot11Akm::Enterprise)) return Dot11Akm::Enterprise;
    return Dot11Akm::Open;
}

Dot11Cipher ParsedBeaconIes::preferred_pairwise_cipher() const {
    auto has = [&](Dot11Cipher c) {
        return std::find(pairwise_ciphers.begin(), pairwise_ciphers.end(), c) != pairwise_ciphers.end();
    };
    if (has(Dot11Cipher::CCMP128)) return Dot11Cipher::CCMP128;
    if (has(Dot11Cipher::GCMP128)) return Dot11Cipher::GCMP128;
    if (has(Dot11Cipher::GCMP256)) return Dot11Cipher::GCMP256;
    if (has(Dot11Cipher::TKIP)) return Dot11Cipher::TKIP;
    return group_cipher;
}

std::string ParsedBeaconIes::auth_string() const {
    auto has = [&](Dot11Akm a) {
        return std::find(akms.begin(), akms.end(), a) != akms.end();
    };
    if (has(Dot11Akm::Wpa3Sae) && has(Dot11Akm::Wpa2Psk)) return "WPA2/WPA3-PSK";
    if (has(Dot11Akm::Wpa3Sae)) return "WPA3-SAE";
    if (has(Dot11Akm::Wpa2PskSha256)) return "WPA2-PSK-SHA256";
    if (has(Dot11Akm::Wpa2Psk)) return "WPA2-PSK";
    if (has(Dot11Akm::WpaPsk)) return "WPA-PSK";
    if (has(Dot11Akm::Enterprise)) return "WPA2-Enterprise";
    return "OPEN";
}

std::string ParsedBeaconIes::cipher_string() const {
    switch (preferred_pairwise_cipher()) {
        case Dot11Cipher::CCMP128:
        case Dot11Cipher::CCMP256: return "AES";
        case Dot11Cipher::GCMP128:
        case Dot11Cipher::GCMP256: return "GCMP";
        case Dot11Cipher::TKIP:    return "TKIP";
        case Dot11Cipher::WEP40:
        case Dot11Cipher::WEP104:  return "WEP";
        default:                   return "NONE";
    }
}

std::string ParsedBeaconIes::wifi_generation(const std::string& band_hint) const {
    if (has_eht) return "Wi-Fi 7";
    if (has_he) {
        if (has_6ghz_op || band_hint == "6GHz") return "Wi-Fi 6E";
        return "Wi-Fi 6";
    }
    if (has_vht) return "Wi-Fi 5";
    if (has_ht) return "Wi-Fi 4";
    return {};
}

ParsedBeaconIes parse_beacon_ies(const uint8_t* ies, size_t len) {
    ParsedBeaconIes out;
    if (!ies || len < 2) return out;

    size_t pos = 0;
    while (pos + 2 <= len) {
        uint8_t id = ies[pos];
        uint8_t elen = ies[pos + 1];
        if (pos + 2 + elen > len) break;
        const uint8_t* body = ies + pos + 2;

        if (id == 0 && elen <= 32) {
            out.has_ssid = true;
            bool all_zero = true;
            for (uint8_t i = 0; i < elen; ++i) {
                if (body[i] != 0) { all_zero = false; break; }
            }
            if (!all_zero) {
                out.ssid.assign(reinterpret_cast<const char*>(body), elen);
            }
        } else if (id == 3 && elen >= 1) {
            out.ds_channel = body[0];
        } else if (id == 45 && elen >= 2) {
            out.has_ht = true;
            uint16_t ht_cap = read_le16(body);
            if ((ht_cap & 0x0002u) != 0 && out.channel_width_mhz < 40) out.channel_width_mhz = 40;
        } else if (id == 61 && elen >= 2) {
            out.has_ht = true;
            if (out.ds_channel == 0) out.ds_channel = body[0];
            if ((body[1] & 0x04u) != 0 && out.channel_width_mhz < 40) out.channel_width_mhz = 40;
        } else if (id == 191 && elen >= 4) {
            out.has_vht = true;
            if (out.channel_width_mhz < 80) out.channel_width_mhz = 80;
            uint8_t sw = (body[0] >> 2) & 0x03u;
            if ((sw == 1 || sw == 2) && out.channel_width_mhz < 160) out.channel_width_mhz = 160;
        } else if (id == 192 && elen >= 1) {
            out.has_vht = true;
            if (body[0] == 1 && out.channel_width_mhz < 80) out.channel_width_mhz = 80;
            else if ((body[0] == 2 || body[0] == 3) && out.channel_width_mhz < 160) out.channel_width_mhz = 160;
        } else if (id == 255 && elen >= 1) {
            uint8_t ext = body[0];
            if (ext == 35 || ext == 36) {
                out.has_he = true;
                if (out.channel_width_mhz < 80) out.channel_width_mhz = 80;
                if (ext == 36 && elen >= 7) {
                    uint32_t he_op = static_cast<uint32_t>(body[1]) |
                                     (static_cast<uint32_t>(body[2]) << 8) |
                                     (static_cast<uint32_t>(body[3]) << 16);
                    if ((he_op & (1u << 17)) != 0) {
                        out.has_6ghz_op = true;
                        size_t off6 = 7;
                        if (he_op & (1u << 14)) off6 += 3;
                        if (he_op & (1u << 15)) off6 += 1;
                        if (off6 + 2 <= elen) {
                            if (out.ds_channel == 0) out.ds_channel = body[off6];
                            uint8_t cw = body[off6 + 1] & 0x03u;
                            if (cw == 1 && out.channel_width_mhz < 40) out.channel_width_mhz = 40;
                            else if (cw == 2 && out.channel_width_mhz < 80) out.channel_width_mhz = 80;
                            else if (cw == 3 && out.channel_width_mhz < 160) out.channel_width_mhz = 160;
                        }
                    }
                }
            } else if (ext == 106 || ext == 108) {
                out.has_eht = true;
                out.has_he = true;
                if (out.channel_width_mhz < 160) out.channel_width_mhz = 160;
                if (ext == 106 && elen >= 7 && (body[1] & 0x01u)) {
                    uint8_t cw = body[2] & 0x07u;
                    if (cw == 4) out.channel_width_mhz = 320;
                    else if (cw == 3 && out.channel_width_mhz < 160) out.channel_width_mhz = 160;
                }
            }
        } else if (id == 48 && elen >= 2) {
            out.has_rsn = true;
            out.raw_rsn_ie.assign(ies + pos, ies + pos + 2 + elen);
            size_t off = 2;
            if (off + 4 <= elen) {
                out.group_cipher = map_oui_cipher(body + off, body[off + 3]);
                off += 4;
            }
            if (off + 2 <= elen) {
                uint16_t pc = read_le16(body + off);
                off += 2;
                for (uint16_t i = 0; i < pc && off + 4 <= elen; ++i, off += 4) {
                    auto c = map_oui_cipher(body + off, body[off + 3]);
                    if (c != Dot11Cipher::None) out.pairwise_ciphers.push_back(c);
                }
            }
            if (off + 2 <= elen) {
                uint16_t ac = read_le16(body + off);
                off += 2;
                for (uint16_t i = 0; i < ac && off + 4 <= elen; ++i, off += 4) {
                    auto a = map_rsn_akm(body + off, body[off + 3]);
                    if (a != Dot11Akm::Open) out.akms.push_back(a);
                }
            }
            if (off + 2 <= elen) {
                out.rsn_capabilities = read_le16(body + off);
                out.pmf_required = (out.rsn_capabilities & 0x0040u) != 0;
                out.pmf_capable  = (out.rsn_capabilities & 0x0080u) != 0;
            }
        } else if (id == 221 && elen >= 8) {
            if (body[0] == 0x00 && body[1] == 0x50 && body[2] == 0xF2 && body[3] == 0x01) {
                out.has_wpa1 = true;
                out.raw_wpa_ie.assign(ies + pos, ies + pos + 2 + elen);
                size_t off = 6;
                if (off + 4 <= elen) {
                    if (out.group_cipher == Dot11Cipher::None) {
                        out.group_cipher = map_oui_cipher(body + off, body[off + 3]);
                    }
                    off += 4;
                }
                if (off + 2 <= elen) {
                    uint16_t pc = read_le16(body + off);
                    off += 2;
                    for (uint16_t i = 0; i < pc && off + 4 <= elen; ++i, off += 4) {
                        auto c = map_oui_cipher(body + off, body[off + 3]);
                        if (c != Dot11Cipher::None) out.pairwise_ciphers.push_back(c);
                    }
                }
                if (off + 2 <= elen) {
                    uint16_t ac = read_le16(body + off);
                    off += 2;
                    for (uint16_t i = 0; i < ac && off + 4 <= elen; ++i, off += 4) {
                        auto a = map_wpa_akm(body + off, body[off + 3]);
                        if (a != Dot11Akm::Open) out.akms.push_back(a);
                    }
                }
            }
        }

        pos += 2 + elen;
    }

    return out;
}

std::vector<uint8_t> build_rsn_ie(Dot11Cipher pairwise, Dot11Cipher group, Dot11Akm akm) {
    uint8_t p_type = (pairwise == Dot11Cipher::TKIP) ? 2u : 4u;
    uint8_t g_type = (group == Dot11Cipher::TKIP) ? 2u : 4u;
    uint8_t a_type = 2u; // WPA2-PSK
    if (akm == Dot11Akm::Wpa2PskSha256) a_type = 6u;
    else if (akm == Dot11Akm::Wpa3Sae) a_type = 8u;
    else if (akm == Dot11Akm::Enterprise) a_type = 1u;

    uint16_t caps = (akm == Dot11Akm::Wpa2PskSha256 || akm == Dot11Akm::Wpa3Sae) ? 0x0080u : 0x0000u;

    return {
        48, 20,                         // Element ID = RSN (48), Length = 20
        0x01, 0x00,                     // Version = 1
        0x00, 0x0F, 0xAC, g_type,       // Group Data Cipher Suite
        0x01, 0x00,                     // Pairwise Cipher Suite Count = 1
        0x00, 0x0F, 0xAC, p_type,       // Pairwise Cipher Suite
        0x01, 0x00,                     // AKM Suite Count = 1
        0x00, 0x0F, 0xAC, a_type,       // AKM Suite
        static_cast<uint8_t>(caps & 0xFFu),
        static_cast<uint8_t>((caps >> 8) & 0xFFu)
    };
}

std::vector<uint8_t> build_wpa1_ie(Dot11Cipher pairwise, Dot11Cipher group) {
    uint8_t p_type = (pairwise == Dot11Cipher::CCMP128) ? 4u : 2u;
    uint8_t g_type = (group == Dot11Cipher::CCMP128) ? 4u : 2u;
    return {
        221, 22,                        // Vendor Specific IE (221), Length = 22
        0x00, 0x50, 0xF2, 0x01,         // Microsoft WPA1 OUI + Type 1
        0x01, 0x00,                     // Version = 1
        0x00, 0x50, 0xF2, g_type,       // Multicast Cipher Suite
        0x01, 0x00,                     // Unicast Cipher Count = 1
        0x00, 0x50, 0xF2, p_type,       // Unicast Cipher Suite
        0x01, 0x00,                     // Auth Suite Count = 1
        0x00, 0x50, 0xF2, 0x02          // WPA1-PSK
    };
}

uint32_t rssi_to_signal_quality(int32_t rssi_dbm) {
    if (rssi_dbm <= -100) return 0;
    if (rssi_dbm >= -50) return 100;
    return static_cast<uint32_t>(2 * (rssi_dbm + 100));
}

void freq_khz_to_band_channel(uint32_t freq_khz, std::string& band, uint32_t& channel) {
    uint32_t mhz = (freq_khz > 100000u) ? (freq_khz / 1000u) : freq_khz;
    if (mhz >= 2412 && mhz <= 2484) {
        band = "2.4GHz";
        channel = (mhz == 2484) ? 14u : ((mhz - 2407u) / 5u);
    } else if (mhz >= 5160 && mhz <= 5895) {
        band = "5GHz";
        channel = (mhz - 5000u) / 5u;
    } else if (mhz == 5935) {
        band = "6GHz";
        channel = 2;
    } else if (mhz >= 5955 && mhz <= 7115) {
        band = "6GHz";
        channel = (mhz - 5950u) / 5u;
    } else {
        band.clear();
        channel = 0;
    }
}

ChannelAnalysisReport analyze_channel_congestion(const std::vector<WifiNetwork>& networks) {
    ChannelAnalysisReport rep;
    const uint32_t ch24[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
    const uint32_t ch5[]  = {36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165};
    const uint32_t ch6[]  = {5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213};

    // 2.4 GHz (weighted by +/-2 adjacent channel overlap)
    uint32_t best24_score = 999999;
    for (uint32_t c : ch24) {
        uint32_t ap_cnt = 0;
        uint32_t raw_score = 0;
        for (const auto& n : networks) {
            if (n.band != "2.4GHz" || n.channel == 0) continue;
            uint32_t dist = (n.channel > c) ? (n.channel - c) : (c - n.channel);
            if (dist == 0) {
                ++ap_cnt;
                raw_score += 20 + n.signal_quality / 4;
            } else if (dist <= 3) {
                raw_score += (4 - dist) * (5 + n.signal_quality / 10);
            }
        }
        uint32_t sc = std::min<uint32_t>(100u, raw_score);
        rep.channels.push_back({"2.4GHz", c, ap_cnt, sc, false});
        if ((c == 1 || c == 6 || c == 11) && raw_score < best24_score) {
            best24_score = raw_score;
            rep.best_24ghz_channel = c;
        }
    }

    // 5 GHz (non-overlapping 20 MHz channels, check +/-4 for 80/160 MHz width)
    uint32_t best5_score = 999999;
    for (uint32_t c : ch5) {
        uint32_t ap_cnt = 0;
        uint32_t raw_score = 0;
        for (const auto& n : networks) {
            if (n.band != "5GHz" || n.channel == 0) continue;
            uint32_t dist = (n.channel > c) ? (n.channel - c) : (c - n.channel);
            if (dist == 0) {
                ++ap_cnt;
                raw_score += 22 + n.signal_quality / 4;
            } else if (n.channel_width_mhz >= 80 && dist <= 8) {
                raw_score += 8 + n.signal_quality / 12;
            }
        }
        uint32_t sc = std::min<uint32_t>(100u, raw_score);
        if (ap_cnt > 0 || c == 36 || c == 44 || c == 149 || c == 157) {
            rep.channels.push_back({"5GHz", c, ap_cnt, sc, false});
        }
        if ((c == 36 || c == 40 || c == 44 || c == 48 || c == 149 || c == 153 || c == 157 || c == 161) &&
            raw_score < best5_score) {
            best5_score = raw_score;
            rep.best_5ghz_channel = c;
        }
    }

    // 6 GHz PSC channels
    uint32_t best6_score = 999999;
    for (uint32_t c : ch6) {
        uint32_t ap_cnt = 0;
        uint32_t raw_score = 0;
        for (const auto& n : networks) {
            if (n.band != "6GHz" || n.channel == 0) continue;
            uint32_t dist = (n.channel > c) ? (n.channel - c) : (c - n.channel);
            if (dist <= 4) {
                if (dist == 0) ++ap_cnt;
                raw_score += 20 + n.signal_quality / 5;
            }
        }
        uint32_t sc = std::min<uint32_t>(100u, raw_score);
        if (ap_cnt > 0 || c == 5 || c == 37 || c == 69) {
            rep.channels.push_back({"6GHz", c, ap_cnt, sc, false});
        }
        if (raw_score < best6_score) {
            best6_score = raw_score;
            rep.best_6ghz_channel = c;
        }
    }

    for (auto& e : rep.channels) {
        if ((e.band == "2.4GHz" && e.channel == rep.best_24ghz_channel) ||
            (e.band == "5GHz" && e.channel == rep.best_5ghz_channel) ||
            (e.band == "6GHz" && e.channel == rep.best_6ghz_channel)) {
            e.recommended = true;
        }
    }
    return rep;
}

std::string format_mac_colon(const uint8_t mac[6]) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

bool parse_mac_colon(const std::string& s, uint8_t out[6]) {
    unsigned int b[6]{};
    if (std::sscanf(s.c_str(), "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
        return false;
    }
    for (int i = 0; i < 6; ++i) out[i] = static_cast<uint8_t>(b[i] & 0xFFu);
    return true;
}

// ============================================================================
// WpaSupplicantStateMachine (IEEE 802.11i 4-Way Handshake + Group Key)
// ============================================================================

void WpaSupplicantStateMachine::init(const std::string& ssid,
                                     const std::string& passphrase,
                                     const uint8_t sta_mac[6],
                                     const uint8_t ap_mac[6],
                                     Dot11Akm akm,
                                     Dot11Cipher pairwise,
                                     Dot11Cipher group) {
    ssid_ = ssid;
    akm_ = akm;
    pairwise_ = pairwise;
    group_ = group;
    std::memcpy(sta_mac_, sta_mac, 6);
    std::memcpy(ap_mac_, ap_mac, 6);
    pmk_valid_ = derive_wpa_pmk(passphrase, ssid, pmk_);
    has_snonce_ = false;
    has_replay_counter_ = false;
    last_replay_counter_ = 0;
    anonce_.fill(0);
    ptk_ = {};
    gtk_ = {};
    state_ = HandshakeState::Idle;
}

void WpaSupplicantStateMachine::init_with_pmk(const std::string& ssid,
                                              const std::array<uint8_t, 32>& pmk,
                                              const uint8_t sta_mac[6],
                                              const uint8_t ap_mac[6],
                                              Dot11Akm akm,
                                              Dot11Cipher pairwise,
                                              Dot11Cipher group) {
    ssid_ = ssid;
    akm_ = akm;
    pairwise_ = pairwise;
    group_ = group;
    std::memcpy(sta_mac_, sta_mac, 6);
    std::memcpy(ap_mac_, ap_mac, 6);
    pmk_ = pmk;
    pmk_valid_ = true;
    has_snonce_ = false;
    has_replay_counter_ = false;
    last_replay_counter_ = 0;
    anonce_.fill(0);
    ptk_ = {};
    gtk_ = {};
    state_ = HandshakeState::Idle;
}

void WpaSupplicantStateMachine::set_fixed_snonce_for_test(const uint8_t snonce[32]) {
    std::memcpy(snonce_.data(), snonce, 32);
    has_fixed_snonce_ = true;
}

std::array<uint8_t, 16> WpaSupplicantStateMachine::compute_eapol_mic(uint16_t key_desc_ver,
                                                                     const uint8_t kck[16],
                                                                     const uint8_t* eapol_pdu,
                                                                     size_t eapol_len) {
    std::array<uint8_t, 16> mic{};
    if (key_desc_ver == 1) {
        mic = hmac_md5(kck, 16, eapol_pdu, eapol_len);
    } else if (key_desc_ver == 3) {
        mic = aes128_cmac(kck, eapol_pdu, eapol_len);
    } else {
        // Version 2 (standard WPA2-PSK): HMAC-SHA1-128 (first 16 bytes)
        auto h = hmac_sha1(kck, 16, eapol_pdu, eapol_len);
        std::memcpy(mic.data(), h.data(), 16);
    }
    return mic;
}

bool WpaSupplicantStateMachine::extract_gtk_kde(const uint8_t* key_data, size_t key_data_len, GtkMaterial& out_gtk) {
    // IEEE 802.11i Table 12-6 KDE format:
    // Type = 0xDD, Length = len, OUI = 00-0F-AC, DataType = 0x01 (GTK KDE)
    // Body: [KeyID(bits 0..1) | Tx(bit 2) | Reserved(bits 3..7)], [Reserved=0], [GTK bytes (16 or 32)]
    size_t pos = 0;
    while (pos + 2 <= key_data_len) {
        uint8_t tag = key_data[pos];
        if (tag == 0xDD && pos + 2 <= key_data_len) {
            uint8_t len = key_data[pos + 1];
            if (len == 0) break; // Padding delimiter (0xDD 0x00)
            if (pos + 2 + len > key_data_len) break;
            const uint8_t* body = key_data + pos + 2;
            if (len >= 6 && body[0] == 0x00 && body[1] == 0x0F && body[2] == 0xAC && body[3] == 0x01) {
                uint8_t key_flags = body[4];
                size_t klen = static_cast<size_t>(len - 6);
                if (klen == 16 || klen == 32) {
                    out_gtk.key_id = static_cast<uint8_t>(key_flags & 0x03u);
                    out_gtk.tx = (key_flags & 0x04u) != 0;
                    out_gtk.key.fill(0);
                    std::memcpy(out_gtk.key.data(), body + 6, klen);
                    out_gtk.key_len = klen;
                    return true;
                }
            }
            pos += 2 + len;
        } else {
            uint8_t len = key_data[pos + 1];
            if (pos + 2 + len > key_data_len) break;
            pos += 2 + len;
        }
    }
    return false;
}

std::vector<uint8_t> WpaSupplicantStateMachine::build_eapol_key_eth_frame(
    uint8_t desc_type,
    uint16_t key_info,
    uint16_t key_len_field,
    uint64_t replay_counter,
    const uint8_t nonce[32],
    const std::vector<uint8_t>& key_data,
    bool do_mic,
    uint16_t key_desc_ver) {

    const size_t eapol_body_len = 95 + key_data.size();
    const size_t eapol_total = 4 + eapol_body_len;
    std::vector<uint8_t> frame(14 + eapol_total, 0);

    // 802.3 Ethernet header: dst = AP MAC, src = STA MAC, EtherType = 0x888E
    std::memcpy(frame.data(), ap_mac_, 6);
    std::memcpy(frame.data() + 6, sta_mac_, 6);
    write_be16(frame.data() + 12, kEtherTypeEapol);

    uint8_t* ep = frame.data() + 14;
    ep[0] = 0x01u; // EAPOL Protocol Version 1 (broadest AP compatibility, accepted by WPA/WPA2/WPA3)
    ep[1] = kEapolTypeKey;
    write_be16(ep + 2, static_cast<uint16_t>(eapol_body_len));

    uint8_t* kd = ep + 4;
    kd[0] = desc_type; // 2 = RSN (802.11i), 254 = WPA1
    write_be16(kd + 1, key_info);
    write_be16(kd + 3, key_len_field);
    write_be64(kd + 5, replay_counter);
    if (nonce) std::memcpy(kd + 13, nonce, 32);
    // Key IV (16B at +45), Key RSC (8B at +61), Reserved (8B at +69), Key MIC (16B at +77) remain zeroed
    write_be16(kd + 93, static_cast<uint16_t>(key_data.size()));
    if (!key_data.empty()) {
        std::memcpy(kd + 95, key_data.data(), key_data.size());
    }

    if (do_mic) {
        auto mic = compute_eapol_mic(key_desc_ver, ptk_.kck.data(), ep, eapol_total);
        std::memcpy(kd + 77, mic.data(), 16);
    }
    return frame;
}

SupplicantStepResult WpaSupplicantStateMachine::process_rx_frame(const uint8_t* eth_frame, size_t len) {
    SupplicantStepResult res;
    if (!eth_frame || len < 14 + 4 + 95 || !pmk_valid_) return res;

    // Verify EtherType == 0x888E (EAPOL)
    uint16_t eth_type = read_be16(eth_frame + 12);
    if (eth_type != kEtherTypeEapol) return res;

    // Verify source MAC matches AP (unless AP MAC was wildcard/unset, in which case adopt it)
    const uint8_t* src_mac = eth_frame + 6;
    static constexpr uint8_t kZeroMac[6]{};
    static constexpr uint8_t kBcastMac[6]{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    if (std::memcmp(ap_mac_, kZeroMac, 6) == 0 || std::memcmp(ap_mac_, kBcastMac, 6) == 0) {
        std::memcpy(ap_mac_, src_mac, 6);
    } else if (std::memcmp(src_mac, ap_mac_, 6) != 0) {
        return res; // Not from our AP
    }

    const uint8_t* ep = eth_frame + 14;
    const size_t ep_avail = len - 14;
    uint8_t ep_type = ep[1];
    uint16_t ep_body_len = read_be16(ep + 2);
    if (ep_type != kEapolTypeKey || ep_body_len < 95 || static_cast<size_t>(4 + ep_body_len) > ep_avail) {
        return res;
    }

    const size_t ep_total = 4u + ep_body_len;
    const uint8_t* kd = ep + 4;
    uint8_t desc_type = kd[0];
    if (desc_type != 2u && desc_type != 254u) return res; // Must be RSN (2) or WPA (254)

    uint16_t key_info = read_be16(kd + 1);
    uint16_t key_desc_ver = key_info & 0x0007u;
    bool is_pairwise  = (key_info & 0x0008u) != 0;
    bool is_install   = (key_info & 0x0040u) != 0;
    bool is_ack       = (key_info & 0x0080u) != 0;
    bool is_mic       = (key_info & 0x0100u) != 0;
    bool is_secure    = (key_info & 0x0200u) != 0;
    bool is_encrypted = (key_info & 0x1000u) != 0;

    uint64_t replay = read_be64(kd + 5);
    const uint8_t* rx_nonce = kd + 13;
    const uint8_t* rx_mic = kd + 77;
    uint16_t kd_len = read_be16(kd + 93);
    if (static_cast<size_t>(95 + kd_len) > ep_body_len) return res;
    const uint8_t* key_data = kd + 95;

    res.consumed = true;

    // ------------------------------------------------------------------------
    // Case 1: 4-Way Handshake Message 1/4 (Pairwise=1, Ack=1, MIC=0)
    // ------------------------------------------------------------------------
    if (is_pairwise && is_ack && !is_mic) {
        std::memcpy(anonce_.data(), rx_nonce, 32);
        if (!has_snonce_) {
            if (!has_fixed_snonce_) fill_secure_random(snonce_.data(), 32);
            has_snonce_ = true;
        }
        last_replay_counter_ = replay;
        has_replay_counter_ = true;

        bool tkip_tk = (pairwise_ == Dot11Cipher::TKIP);
        bool sha256_kdf = (key_desc_ver == 3) || (akm_ == Dot11Akm::Wpa2PskSha256);
        ptk_ = derive_wpa_ptk(pmk_, ap_mac_, sta_mac_, anonce_.data(), snonce_.data(), tkip_tk, sha256_kdf);

        // Build RSN IE (for desc_type 2) or WPA1 IE (for desc_type 254)
        std::vector<uint8_t> ie = (desc_type == 254u)
            ? build_wpa1_ie(pairwise_, group_)
            : build_rsn_ie(pairwise_, group_, akm_);

        // Msg 2 Key Info: same desc_ver, Pairwise=1 (0x0008), MIC=1 (0x0100)
        uint16_t m2_info = static_cast<uint16_t>(key_desc_ver | 0x0008u | 0x0100u);
        res.tx_frame = build_eapol_key_eth_frame(desc_type, m2_info, 0, replay,
                                                 snonce_.data(), ie, true, key_desc_ver);
        res.send_frame = true;
        state_ = HandshakeState::SentMsg2;
        res.status = "WPA 4-Way Handshake: Received Msg 1/4, sent Msg 2/4";
        return res;
    }

    // ------------------------------------------------------------------------
    // Case 2: 4-Way Handshake Message 3/4 (Pairwise=1, Ack=1, MIC=1)
    // ------------------------------------------------------------------------
    if (is_pairwise && is_ack && is_mic && state_ == HandshakeState::SentMsg2) {
        // Verify ANonce matches Message 1
        if (!constant_time_equal(anonce_.data(), rx_nonce, 32)) {
            res.status = "WPA Msg 3/4 rejected: ANonce mismatch";
            return res;
        }
        // Verify MIC in constant time
        std::vector<uint8_t> ep_zero(ep, ep + ep_total);
        std::memset(ep_zero.data() + 4 + 77, 0, 16);
        auto expected_mic = compute_eapol_mic(key_desc_ver, ptk_.kck.data(), ep_zero.data(), ep_zero.size());
        if (!constant_time_equal(expected_mic.data(), rx_mic, 16)) {
            state_ = HandshakeState::Failed;
            res.status = "WPA Msg 3/4 rejected: invalid MIC (wrong passphrase?)";
            return res;
        }
        if (has_replay_counter_ && replay < last_replay_counter_) {
            res.status = "WPA Msg 3/4 rejected: stale replay counter";
            return res;
        }
        last_replay_counter_ = replay;

        // Decrypt Key Data (RFC 3394 AES Key Unwrap) and extract GTK KDE if encrypted
        if (is_encrypted && kd_len >= 24 && (key_desc_ver == 2 || key_desc_ver == 3)) {
            std::vector<uint8_t> unwrapped;
            if (aes128_key_unwrap(ptk_.kek.data(), key_data, kd_len, unwrapped)) {
                GtkMaterial parsed_gtk;
                if (extract_gtk_kde(unwrapped.data(), unwrapped.size(), parsed_gtk)) {
                    gtk_ = parsed_gtk;
                    res.gtk_installed = true;
                }
            }
        }

        // Build Message 4/4: Pairwise=1 (0x0008), MIC=1 (0x0100), Secure=1 (0x0200)
        uint16_t m4_info = static_cast<uint16_t>(key_desc_ver | 0x0008u | 0x0100u | 0x0200u);
        uint8_t zero_nonce[32]{};
        res.tx_frame = build_eapol_key_eth_frame(desc_type, m4_info, 0, replay,
                                                 zero_nonce, {}, true, key_desc_ver);
        res.send_frame = true;
        res.ptk_installed = is_install || true;
        res.handshake_complete = true;
        state_ = HandshakeState::Completed;
        res.status = "WPA 4-Way Handshake COMPLETE (Msg 3/4 verified, Msg 4/4 sent, PTK+GTK ready)";
        return res;
    }

    // ------------------------------------------------------------------------
    // Case 3: Group Key Handshake Message 1/2 (Pairwise=0, Ack=1, MIC=1, Secure=1)
    // ------------------------------------------------------------------------
    if (!is_pairwise && is_ack && is_mic && is_secure && state_ == HandshakeState::Completed) {
        std::vector<uint8_t> ep_zero(ep, ep + ep_total);
        std::memset(ep_zero.data() + 4 + 77, 0, 16);
        auto expected_mic = compute_eapol_mic(key_desc_ver, ptk_.kck.data(), ep_zero.data(), ep_zero.size());
        if (!constant_time_equal(expected_mic.data(), rx_mic, 16)) {
            res.status = "Group Key Msg 1/2 rejected: invalid MIC";
            return res;
        }
        if (has_replay_counter_ && replay <= last_replay_counter_) {
            res.status = "Group Key Msg 1/2 rejected: replay counter";
            return res;
        }
        last_replay_counter_ = replay;

        if (is_encrypted && kd_len >= 24 && (key_desc_ver == 2 || key_desc_ver == 3)) {
            std::vector<uint8_t> unwrapped;
            if (aes128_key_unwrap(ptk_.kek.data(), key_data, kd_len, unwrapped)) {
                GtkMaterial parsed_gtk;
                if (extract_gtk_kde(unwrapped.data(), unwrapped.size(), parsed_gtk)) {
                    gtk_ = parsed_gtk;
                    res.gtk_installed = true;
                }
            }
        }

        // Build Group Key Message 2/2: Pairwise=0, MIC=1 (0x0100), Secure=1 (0x0200)
        uint16_t g2_info = static_cast<uint16_t>(key_desc_ver | 0x0100u | 0x0200u);
        uint8_t zero_nonce[32]{};
        res.tx_frame = build_eapol_key_eth_frame(desc_type, g2_info, 0, replay,
                                                 zero_nonce, {}, true, key_desc_ver);
        res.send_frame = true;
        res.status = "WPA Group Key Rekey COMPLETE (GTK updated)";
        return res;
    }

    return res;
}

// ============================================================================
// Standalone Encrypted Local Wi-Fi Profile Vault
// ============================================================================

WifiProfileVault::WifiProfileVault(std::string vault_path)
    : path_(vault_path.empty() ? default_vault_path() : std::move(vault_path)) {}

std::string WifiProfileVault::default_vault_path() {
#ifdef _WIN32
    char buf[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableA("ProgramData", buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::filesystem::path dir = std::filesystem::path(buf) / "StarNet";
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        if (!ec) return (dir / "wifi_profiles.vault").string();
    }
    n = GetEnvironmentVariableA("LOCALAPPDATA", buf, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::filesystem::path dir = std::filesystem::path(buf) / "StarNet";
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        return (dir / "wifi_profiles.vault").string();
    }
    return "starnet_wifi_profiles.vault";
#else
    const char* home = std::getenv("HOME");
    std::filesystem::path dir = home ? (std::filesystem::path(home) / ".starnet") : std::filesystem::path("/tmp/starnet");
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    return (dir / "wifi_profiles.vault").string();
#endif
}

std::array<uint8_t, 32> WifiProfileVault::derive_vault_key() {
    std::string material = "StarNet-Autonomous-80211-ProfileVault-v1";
#ifdef _WIN32
    char cname[256]{};
    DWORD sz = sizeof(cname);
    if (GetComputerNameA(cname, &sz) && sz > 0) {
        material += "|";
        material.append(cname, sz);
    }
#endif
    return sha256(reinterpret_cast<const uint8_t*>(material.data()), material.size());
}

bool WifiProfileVault::load_all(std::vector<VaultWifiProfile>& out) const {
    out.clear();
    std::ifstream in(path_, std::ios::binary);
    if (!in.good()) return false;
    std::vector<uint8_t> raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    // Format: "SNWV" (4) + IV (16) + HMAC-SHA256 (32) + Ciphertext (N)
    if (raw.size() < 4 + 16 + 32) return false;
    if (std::memcmp(raw.data(), "SNWV", 4) != 0) return false;

    const uint8_t* iv = raw.data() + 4;
    const uint8_t* tag = raw.data() + 20;
    const uint8_t* ct = raw.data() + 52;
    const size_t ct_len = raw.size() - 52;

    auto key = derive_vault_key();
    std::vector<uint8_t> mac_in(16 + ct_len);
    std::memcpy(mac_in.data(), iv, 16);
    if (ct_len > 0) std::memcpy(mac_in.data() + 16, ct, ct_len);
    auto calc_tag = hmac_sha256(key.data() + 16, 16, mac_in.data(), mac_in.size());
    if (!constant_time_equal(calc_tag.data(), tag, 32)) return false;

    std::string plain(ct_len, '\0');
    if (ct_len > 0) {
        aes128_ctr_xor(key.data(), iv, ct, reinterpret_cast<uint8_t*>(plain.data()), ct_len);
    }

    std::istringstream iss(plain);
    std::string line;
    while (std::getline(iss, line)) {
        if (line.empty()) continue;
        std::vector<std::string> p;
        std::stringstream ls(line);
        std::string tok;
        while (std::getline(ls, tok, '|')) p.push_back(tok);
        if (p.size() >= 7) {
            VaultWifiProfile vp;
            vp.ssid = hex_decode_str(p[0]);
            vp.passphrase = hex_decode_str(p[1]);
            vp.auth = p[2];
            vp.cipher = p[3];
            vp.hidden = (p[4] == "1");
            vp.auto_connect = (p[5] == "1");
            try { vp.last_used_epoch = std::stoull(p[6]); } catch (...) {}
            if (p.size() >= 13) {
                try { vp.priority = std::stoi(p[7]); } catch (...) {}
                vp.randomize_mac = (p[8] == "1");
                vp.metered = (p[9] == "1");
                vp.static_ipv4 = hex_decode_str(p[10]);
                vp.static_gateway = hex_decode_str(p[11]);
                vp.custom_dns = hex_decode_str(p[12]);
            }
            if (!vp.ssid.empty()) out.push_back(std::move(vp));
        }
    }
    return true;
}

bool WifiProfileVault::store_all(const std::vector<VaultWifiProfile>& profiles) const {
    std::ostringstream oss;
    for (const auto& p : profiles) {
        oss << hex_encode_str(p.ssid) << "|"
            << hex_encode_str(p.passphrase) << "|"
            << (p.auth.empty() ? "WPA2-PSK" : p.auth) << "|"
            << (p.cipher.empty() ? "AES" : p.cipher) << "|"
            << (p.hidden ? 1 : 0) << "|"
            << (p.auto_connect ? 1 : 0) << "|"
            << p.last_used_epoch << "|"
            << p.priority << "|"
            << (p.randomize_mac ? 1 : 0) << "|"
            << (p.metered ? 1 : 0) << "|"
            << hex_encode_str(p.static_ipv4) << "|"
            << hex_encode_str(p.static_gateway) << "|"
            << hex_encode_str(p.custom_dns) << "\n";
    }
    std::string plain = oss.str();

    auto key = derive_vault_key();
    uint8_t iv[16]{};
    fill_secure_random(iv, sizeof(iv));

    std::vector<uint8_t> ct(plain.size());
    if (!plain.empty()) {
        aes128_ctr_xor(key.data(), iv,
                       reinterpret_cast<const uint8_t*>(plain.data()),
                       ct.data(), plain.size());
    }

    std::vector<uint8_t> mac_in(16 + ct.size());
    std::memcpy(mac_in.data(), iv, 16);
    if (!ct.empty()) std::memcpy(mac_in.data() + 16, ct.data(), ct.size());
    auto tag = hmac_sha256(key.data() + 16, 16, mac_in.data(), mac_in.size());

    std::error_code ec;
    auto parent = std::filesystem::path(path_).parent_path();
    if (!parent.empty()) std::filesystem::create_directories(parent, ec);

    std::ofstream f(path_, std::ios::binary | std::ios::trunc);
    if (!f.good()) return false;
    f.write("SNWV", 4);
    f.write(reinterpret_cast<const char*>(iv), 16);
    f.write(reinterpret_cast<const char*>(tag.data()), 32);
    if (!ct.empty()) f.write(reinterpret_cast<const char*>(ct.data()), static_cast<std::streamsize>(ct.size()));
    return f.good();
}

bool WifiProfileVault::save_profile(const VaultWifiProfile& profile) {
    if (profile.ssid.empty() || profile.ssid.size() > 32) return false;
    std::vector<VaultWifiProfile> all;
    load_all(all);

    VaultWifiProfile copy = profile;
    if (copy.last_used_epoch == 0) {
        copy.last_used_epoch = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
    }

    bool updated = false;
    for (auto& existing : all) {
        if (existing.ssid == copy.ssid) {
            if (copy.passphrase.empty() && !existing.passphrase.empty() && copy.auth != "OPEN") {
                copy.passphrase = existing.passphrase;
            }
            existing = copy;
            updated = true;
            break;
        }
    }
    if (!updated) all.push_back(std::move(copy));
    return store_all(all);
}

std::optional<VaultWifiProfile> WifiProfileVault::get_profile(const std::string& ssid) const {
    std::vector<VaultWifiProfile> all;
    if (!load_all(all)) return std::nullopt;
    for (const auto& p : all) {
        if (p.ssid == ssid) return p;
    }
    return std::nullopt;
}

std::vector<VaultWifiProfile> WifiProfileVault::list_profiles() const {
    std::vector<VaultWifiProfile> all;
    load_all(all);
    std::sort(all.begin(), all.end(), [](const VaultWifiProfile& a, const VaultWifiProfile& b) {
        if (a.priority != b.priority) return a.priority > b.priority;
        return a.last_used_epoch > b.last_used_epoch;
    });
    return all;
}

bool WifiProfileVault::delete_profile(const std::string& ssid) {
    std::vector<VaultWifiProfile> all;
    if (!load_all(all)) return false;
    auto old_sz = all.size();
    all.erase(std::remove_if(all.begin(), all.end(), [&](const VaultWifiProfile& p) {
        return p.ssid == ssid;
    }), all.end());
    if (all.size() == old_sz) return false;
    return store_all(all);
}

// ============================================================================
// PcapWriter (Standard Libpcap Little-Endian Format, Zero External Deps)
// ============================================================================

PcapWriter::~PcapWriter() {
    close();
}

bool PcapWriter::open(const std::string& file_path, uint32_t linktype) {
    std::lock_guard<std::mutex> lk(mu_);
    if (ofs_.is_open()) ofs_.close();
    count_ = 0;
    path_ = file_path;
    std::error_code ec;
    auto parent = std::filesystem::path(file_path).parent_path();
    if (!parent.empty()) std::filesystem::create_directories(parent, ec);
    ofs_.open(file_path, std::ios::binary | std::ios::trunc);
    if (!ofs_.good()) return false;
    struct PcapGlobalHdr {
        uint32_t magic;
        uint16_t ver_major;
        uint16_t ver_minor;
        int32_t  thiszone;
        uint32_t sigfigs;
        uint32_t snaplen;
        uint32_t network;
    } hdr{0xa1b2c3d4u, 2, 4, 0, 0, 65535u, linktype};
    ofs_.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
    ofs_.flush();
    return ofs_.good();
}

void PcapWriter::close() {
    std::lock_guard<std::mutex> lk(mu_);
    if (ofs_.is_open()) {
        ofs_.flush();
        ofs_.close();
    }
}

bool PcapWriter::is_open() const {
    std::lock_guard<std::mutex> lk(mu_);
    return ofs_.is_open();
}

bool PcapWriter::write_packet(const uint8_t* data, size_t len) {
    if (!data || len == 0 || len > 65535u) return false;
    std::lock_guard<std::mutex> lk(mu_);
    if (!ofs_.is_open()) return false;
    auto now = std::chrono::system_clock::now().time_since_epoch();
    auto sec = std::chrono::duration_cast<std::chrono::seconds>(now).count();
    auto usec = std::chrono::duration_cast<std::chrono::microseconds>(now).count() % 1000000LL;
    struct PcapRecHdr {
        uint32_t ts_sec;
        uint32_t ts_usec;
        uint32_t incl_len;
        uint32_t orig_len;
    } rec{static_cast<uint32_t>(sec), static_cast<uint32_t>(usec),
          static_cast<uint32_t>(len), static_cast<uint32_t>(len)};
    ofs_.write(reinterpret_cast<const char*>(&rec), sizeof(rec));
    ofs_.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
    ofs_.flush();
    ++count_;
    return ofs_.good();
}

uint64_t PcapWriter::packet_count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return count_;
}

std::string PcapWriter::file_path() const {
    std::lock_guard<std::mutex> lk(mu_);
    return path_;
}

// ============================================================================
// Authenticated Encrypted StarNet Backup Bundle (.snbak)
// ============================================================================

bool pack_encrypted_backup(const std::map<std::string, std::string>& named_blobs,
                           const std::string& passphrase,
                           std::vector<uint8_t>& out_bytes) {
    if (passphrase.empty()) return false;
    std::vector<uint8_t> plain;
    auto push_u32 = [&](uint32_t v) {
        plain.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
        plain.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
        plain.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
        plain.push_back(static_cast<uint8_t>(v & 0xFFu));
    };
    push_u32(static_cast<uint32_t>(named_blobs.size()));
    for (const auto& [k, v] : named_blobs) {
        push_u32(static_cast<uint32_t>(k.size()));
        plain.insert(plain.end(), k.begin(), k.end());
        push_u32(static_cast<uint32_t>(v.size()));
        plain.insert(plain.end(), v.begin(), v.end());
    }

    uint8_t salt[16]{}, iv[16]{};
    fill_secure_random(salt, sizeof(salt));
    fill_secure_random(iv, sizeof(iv));

    uint8_t key_mat[32]{};
    pbkdf2_hmac_sha1(reinterpret_cast<const uint8_t*>(passphrase.data()), passphrase.size(),
                     salt, sizeof(salt), 16384u, key_mat, sizeof(key_mat));

    std::vector<uint8_t> ct(plain.size());
    if (!plain.empty()) {
        aes128_ctr_xor(key_mat, iv, plain.data(), ct.data(), plain.size());
    }

    // Header: "SNBK"(4) + version(1=0x01) + salt(16) + iv(16) + tag(32) + ct
    std::vector<uint8_t> mac_in;
    mac_in.reserve(1 + 16 + 16 + ct.size());
    mac_in.push_back(0x01u);
    mac_in.insert(mac_in.end(), salt, salt + 16);
    mac_in.insert(mac_in.end(), iv, iv + 16);
    mac_in.insert(mac_in.end(), ct.begin(), ct.end());
    auto tag = hmac_sha256(key_mat + 16, 16, mac_in.data(), mac_in.size());
    secure_zero(key_mat, sizeof(key_mat));

    out_bytes.clear();
    out_bytes.reserve(4 + 1 + 16 + 16 + 32 + ct.size());
    out_bytes.insert(out_bytes.end(), {'S', 'N', 'B', 'K', 0x01u});
    out_bytes.insert(out_bytes.end(), salt, salt + 16);
    out_bytes.insert(out_bytes.end(), iv, iv + 16);
    out_bytes.insert(out_bytes.end(), tag.begin(), tag.end());
    out_bytes.insert(out_bytes.end(), ct.begin(), ct.end());
    return true;
}

bool unpack_encrypted_backup(const uint8_t* data, size_t len,
                             const std::string& passphrase,
                             std::map<std::string, std::string>& out_blobs) {
    out_blobs.clear();
    if (!data || len < 4 + 1 + 16 + 16 + 32 || passphrase.empty()) return false;
    if (std::memcmp(data, "SNBK", 4) != 0 || data[4] != 0x01u) return false;

    const uint8_t* salt = data + 5;
    const uint8_t* iv   = data + 21;
    const uint8_t* tag  = data + 37;
    const uint8_t* ct   = data + 69;
    const size_t ct_len = len - 69;

    uint8_t key_mat[32]{};
    pbkdf2_hmac_sha1(reinterpret_cast<const uint8_t*>(passphrase.data()), passphrase.size(),
                     salt, 16, 16384u, key_mat, sizeof(key_mat));

    std::vector<uint8_t> mac_in;
    mac_in.reserve(1 + 16 + 16 + ct_len);
    mac_in.push_back(0x01u);
    mac_in.insert(mac_in.end(), salt, salt + 16);
    mac_in.insert(mac_in.end(), iv, iv + 16);
    mac_in.insert(mac_in.end(), ct, ct + ct_len);
    auto calc = hmac_sha256(key_mat + 16, 16, mac_in.data(), mac_in.size());
    if (!constant_time_equal(calc.data(), tag, 32)) {
        secure_zero(key_mat, sizeof(key_mat));
        return false;
    }

    std::vector<uint8_t> plain(ct_len);
    if (ct_len > 0) {
        aes128_ctr_xor(key_mat, iv, ct, plain.data(), ct_len);
    }
    secure_zero(key_mat, sizeof(key_mat));

    auto read_u32 = [&](size_t& pos, uint32_t& out_v) -> bool {
        if (pos + 4 > plain.size()) return false;
        out_v = (static_cast<uint32_t>(plain[pos]) << 24) |
                (static_cast<uint32_t>(plain[pos + 1]) << 16) |
                (static_cast<uint32_t>(plain[pos + 2]) << 8) |
                static_cast<uint32_t>(plain[pos + 3]);
        pos += 4;
        return true;
    };

    size_t pos = 0;
    uint32_t count = 0;
    if (!read_u32(pos, count) || count > 10000u) return false;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t klen = 0, vlen = 0;
        if (!read_u32(pos, klen) || pos + klen > plain.size()) return false;
        std::string k(reinterpret_cast<const char*>(plain.data() + pos), klen);
        pos += klen;
        if (!read_u32(pos, vlen) || pos + vlen > plain.size()) return false;
        std::string v(reinterpret_cast<const char*>(plain.data() + pos), vlen);
        pos += vlen;
        out_blobs[std::move(k)] = std::move(v);
    }
    return true;
}

// ============================================================================
// 802.11i / 802.11r PMKID Fast-Reconnect Cache
// ============================================================================

void PmkidCache::put(const std::string& ssid, const uint8_t bssid[6], const uint8_t pmk[32],
                     const uint8_t pmkid[16], Dot11Akm akm, uint64_t now_epoch) {
    if (ssid.empty() || !bssid || !pmk || !pmkid) return;
    if (now_epoch == 0) {
        now_epoch = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    }
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& e : entries_) {
        if (e.ssid == ssid && std::memcmp(e.bssid.data(), bssid, 6) == 0) {
            std::memcpy(e.pmk.data(), pmk, 32);
            std::memcpy(e.pmkid.data(), pmkid, 16);
            e.akm = akm;
            e.created_epoch = now_epoch;
            return;
        }
    }
    if (entries_.size() >= 64) {
        entries_.erase(entries_.begin());
    }
    PmkidCacheEntry e{};
    e.ssid = ssid;
    std::memcpy(e.bssid.data(), bssid, 6);
    std::memcpy(e.pmk.data(), pmk, 32);
    std::memcpy(e.pmkid.data(), pmkid, 16);
    e.akm = akm;
    e.created_epoch = now_epoch;
    entries_.push_back(std::move(e));
}

std::optional<PmkidCacheEntry> PmkidCache::find(const std::string& ssid, const uint8_t bssid[6],
                                                uint64_t now_epoch) const {
    if (ssid.empty() || !bssid) return std::nullopt;
    if (now_epoch == 0) {
        now_epoch = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    }
    constexpr uint64_t kTtlSeconds = 12ULL * 3600ULL;
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& e : entries_) {
        if (e.ssid == ssid && std::memcmp(e.bssid.data(), bssid, 6) == 0) {
            if (now_epoch >= e.created_epoch && (now_epoch - e.created_epoch) <= kTtlSeconds) {
                return e;
            }
        }
    }
    return std::nullopt;
}

void PmkidCache::erase_ssid(const std::string& ssid) {
    std::lock_guard<std::mutex> lk(mu_);
    entries_.erase(std::remove_if(entries_.begin(), entries_.end(), [&](const PmkidCacheEntry& e) {
        return e.ssid == ssid;
    }), entries_.end());
}

void PmkidCache::clear() {
    std::lock_guard<std::mutex> lk(mu_);
    entries_.clear();
}

size_t PmkidCache::size() const {
    std::lock_guard<std::mutex> lk(mu_);
    return entries_.size();
}

std::vector<uint8_t> PmkidCache::build_rsn_ie_with_pmkid(Dot11Akm akm, Dot11Cipher pairwise,
                                                         Dot11Cipher group, const uint8_t pmkid[16]) {
    auto ie = build_rsn_ie(pairwise, group, akm);
    if (!pmkid || ie.size() < 22) return ie;
    // Append PMKID Count (1, LE16) + 16-byte PMKID and update IE length byte
    ie.push_back(0x01);
    ie.push_back(0x00);
    ie.insert(ie.end(), pmkid, pmkid + 16);
    if (ie.size() >= 2 && ie.size() - 2 <= 255) {
        ie[1] = static_cast<uint8_t>(ie.size() - 2);
    }
    return ie;
}

// ============================================================================
// Rogue AP / Evil-Twin & ARP Spoofing Security Guard
// ============================================================================

std::vector<SecurityAlert> SecurityGuard::inspect_wifi_scan(const std::vector<starnet::WifiNetwork>& networks,
                                                            uint64_t now_epoch) {
    if (now_epoch == 0) {
        now_epoch = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    }
    std::vector<SecurityAlert> fresh;
    std::lock_guard<std::mutex> lk(mu_);

    for (const auto& wn : networks) {
        if (wn.ssid.empty()) continue;
        auto it = ssid_baselines_.find(wn.ssid);
        if (it == ssid_baselines_.end()) {
            SsidBaseline b{};
            b.was_secured = wn.secured;
            b.auth = wn.auth;
            if (!wn.bssid.empty()) b.known_bssids.push_back(wn.bssid);
            ssid_baselines_[wn.ssid] = std::move(b);
            continue;
        }

        auto& base = it->second;
        // 1. Critical: Known secured network suddenly advertising Open / Unencrypted (Evil Twin downgrade!)
        if (base.was_secured && !wn.secured) {
            SecurityAlert a{};
            a.timestamp_epoch = now_epoch;
            a.kind = "ROGUE_AP_DOWNGRADE";
            a.severity = "HIGH";
            a.target = wn.ssid;
            a.detail = "Previously " + base.auth + " SSID '" + wn.ssid + "' now seen OPEN (BSSID " +
                       (wn.bssid.empty() ? "unknown" : wn.bssid) + ", Ch " + std::to_string(wn.channel) + ")";
            fresh.push_back(a);
            alerts_.push_back(std::move(a));
        } else if (base.was_secured && wn.secured && !wn.bssid.empty()) {
            // Check for WPA3 -> WPA1/TKIP downgrade on same SSID
            bool prev_wpa3 = (base.auth.find("WPA3") != std::string::npos);
            bool now_weak = (wn.auth == "WPA-PSK" || wn.auth == "WEP" || wn.cipher == "TKIP");
            if (prev_wpa3 && now_weak) {
                SecurityAlert a{};
                a.timestamp_epoch = now_epoch;
                a.kind = "ROGUE_AP_DOWNGRADE";
                a.severity = "HIGH";
                a.target = wn.ssid;
                a.detail = "WPA3 SSID '" + wn.ssid + "' downgraded to " + wn.auth + "/" + wn.cipher +
                           " on BSSID " + wn.bssid;
                fresh.push_back(a);
                alerts_.push_back(std::move(a));
            }
            // Track multi-AP BSSID list (allow up to 6 mesh APs; alert if sudden unexpected BSSID appears with different auth)
            if (std::find(base.known_bssids.begin(), base.known_bssids.end(), wn.bssid) == base.known_bssids.end()) {
                if (base.known_bssids.size() < 8) base.known_bssids.push_back(wn.bssid);
            }
        }
        if (!base.was_secured && wn.secured) {
            base.was_secured = true;
            base.auth = wn.auth;
        }
    }

    if (alerts_.size() > 128) {
        alerts_.erase(alerts_.begin(), alerts_.begin() + static_cast<std::ptrdiff_t>(alerts_.size() - 128));
    }
    return fresh;
}

std::vector<SecurityAlert> SecurityGuard::inspect_arp_table(uint32_t gateway_ip,
                                                            const std::vector<starnet::ArpEntry>& arp_entries,
                                                            uint64_t now_epoch) {
    if (gateway_ip == 0) return {};
    if (now_epoch == 0) {
        now_epoch = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
    }
    std::vector<SecurityAlert> fresh;
    std::lock_guard<std::mutex> lk(mu_);

    for (const auto& e : arp_entries) {
        if (e.ipv4 != gateway_ip) continue;
        bool all_zero = true;
        for (uint8_t b : e.mac.bytes) { if (b != 0) { all_zero = false; break; } }
        if (all_zero) continue;

        std::string mac_str = starnet::format_mac(e.mac);
        auto it = gateway_mac_baselines_.find(gateway_ip);
        if (it == gateway_mac_baselines_.end()) {
            gateway_mac_baselines_[gateway_ip] = mac_str;
        } else if (it->second != mac_str) {
            SecurityAlert a{};
            a.timestamp_epoch = now_epoch;
            a.kind = "ARP_SPOOF_GATEWAY";
            a.severity = "HIGH";
            a.target = starnet::format_ipv4(gateway_ip);
            a.detail = "Default gateway " + a.target + " MAC changed from " + it->second + " to " + mac_str;
            it->second = mac_str;
            fresh.push_back(a);
            alerts_.push_back(std::move(a));
        }
        break;
    }

    if (alerts_.size() > 128) {
        alerts_.erase(alerts_.begin(), alerts_.begin() + static_cast<std::ptrdiff_t>(alerts_.size() - 128));
    }
    return fresh;
}

std::vector<SecurityAlert> SecurityGuard::recent_alerts(size_t max_count) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (alerts_.size() <= max_count) return alerts_;
    return std::vector<SecurityAlert>(alerts_.end() - static_cast<std::ptrdiff_t>(max_count), alerts_.end());
}

void SecurityGuard::clear_alerts() {
    std::lock_guard<std::mutex> lk(mu_);
    alerts_.clear();
}

void SecurityGuard::reset_baselines() {
    std::lock_guard<std::mutex> lk(mu_);
    ssid_baselines_.clear();
    gateway_mac_baselines_.clear();
    alerts_.clear();
}

// ============================================================================
// Pure-C++ Linux nl80211 NL80211_ATTR_BSS Nested Netlink Attribute Parser
// ============================================================================

bool parse_nl80211_bss_nlattrs(const uint8_t* data, size_t len, starnet::WifiNetwork& out) {
    if (!data || len < 4) return false;

    // Standard Linux nl80211_bss enum values (linux/nl80211.h)
    constexpr uint16_t kBssBssid       = 1;
    constexpr uint16_t kBssFrequency   = 2;
    constexpr uint16_t kBssCapability  = 5;
    constexpr uint16_t kBssInfoElems   = 6;
    constexpr uint16_t kBssSignalMbm   = 7;
    constexpr uint16_t kBssStatus      = 9;
    constexpr uint16_t kBssBeaconIes   = 11;

    bool got_bssid = false;
    bool got_ies = false;
    uint16_t cap_info = 0;
    const uint8_t* ies_ptr = nullptr;
    size_t ies_len = 0;

    size_t pos = 0;
    while (pos + 4 <= len) {
        uint16_t nla_len = read_le16(data + pos);
        uint16_t nla_type = read_le16(data + pos + 2) & 0x3FFFu; // mask NLA_F_NESTED/NET_BYTEORDER
        if (nla_len < 4 || pos + nla_len > len) break;

        const uint8_t* payload = data + pos + 4;
        size_t plen = static_cast<size_t>(nla_len - 4);

        switch (nla_type) {
            case kBssBssid:
                if (plen >= 6) {
                    char mbuf[24]{};
                    std::snprintf(mbuf, sizeof(mbuf), "%02X:%02X:%02X:%02X:%02X:%02X",
                                  payload[0], payload[1], payload[2], payload[3], payload[4], payload[5]);
                    out.bssid = mbuf;
                    got_bssid = true;
                }
                break;
            case kBssFrequency:
                if (plen >= 4) {
                    uint32_t freq_mhz = static_cast<uint32_t>(payload[0]) |
                                        (static_cast<uint32_t>(payload[1]) << 8) |
                                        (static_cast<uint32_t>(payload[2]) << 16) |
                                        (static_cast<uint32_t>(payload[3]) << 24);
                    freq_khz_to_band_channel(freq_mhz, out.band, out.channel);
                }
                break;
            case kBssCapability:
                if (plen >= 2) cap_info = read_le16(payload);
                break;
            case kBssInfoElems:
            case kBssBeaconIes:
                if (plen > 0 && (!got_ies || nla_type == kBssInfoElems)) {
                    ies_ptr = payload;
                    ies_len = plen;
                    got_ies = true;
                }
                break;
            case kBssSignalMbm:
                if (plen >= 4) {
                    uint32_t raw = static_cast<uint32_t>(payload[0]) |
                                   (static_cast<uint32_t>(payload[1]) << 8) |
                                   (static_cast<uint32_t>(payload[2]) << 16) |
                                   (static_cast<uint32_t>(payload[3]) << 24);
                    int32_t mbm = static_cast<int32_t>(raw);
                    out.rssi_dbm = mbm / 100;
                    out.signal_quality = rssi_to_signal_quality(out.rssi_dbm);
                }
                break;
            case kBssStatus:
                if (plen >= 4) {
                    uint32_t st = static_cast<uint32_t>(payload[0]) |
                                  (static_cast<uint32_t>(payload[1]) << 8) |
                                  (static_cast<uint32_t>(payload[2]) << 16) |
                                  (static_cast<uint32_t>(payload[3]) << 24);
                    // NL80211_BSS_STATUS_AUTHENTICATED=0, ASSOCIATED=1, IBSS_JOINED=2
                    if (st == 1u || st == 2u) out.connected = true;
                }
                break;
            default:
                break;
        }

        size_t aligned = (static_cast<size_t>(nla_len) + 3u) & ~size_t(3u);
        if (aligned == 0 || pos + aligned > len) break;
        pos += aligned;
    }

    if (got_ies && ies_ptr && ies_len > 0) {
        auto parsed = parse_beacon_ies(ies_ptr, ies_len);
        if (!parsed.ssid.empty()) out.ssid = parsed.ssid;
        out.auth = parsed.auth_string();
        out.cipher = parsed.cipher_string();
        out.secured = (parsed.preferred_akm() != Dot11Akm::Open || (cap_info & 0x0010u) != 0);
        out.wifi_gen = parsed.wifi_generation(out.band);
        out.channel_width_mhz = parsed.channel_width_mhz;
        if (out.channel == 0 && parsed.ds_channel > 0) out.channel = parsed.ds_channel;
        if (parsed.has_6ghz_op) out.band = "6GHz";
    } else if (got_bssid) {
        out.secured = ((cap_info & 0x0010u) != 0);
        if (out.auth.empty()) out.auth = out.secured ? "WPA2-PSK" : "OPEN";
        if (out.cipher.empty()) out.cipher = out.secured ? "AES" : "NONE";
    }

    return got_bssid || !out.ssid.empty();
}

} // namespace starnet::wifi
