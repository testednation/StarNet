#include "starnet/wifi_80211_protocol.hpp"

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
            // SSID IE
            out.has_ssid = true;
            // Hidden SSIDs can be 0-length or all-NUL bytes
            bool all_zero = true;
            for (uint8_t i = 0; i < elen; ++i) {
                if (body[i] != 0) { all_zero = false; break; }
            }
            if (!all_zero) {
                out.ssid.assign(reinterpret_cast<const char*>(body), elen);
            }
        } else if (id == 3 && elen >= 1) {
            // DS Parameter Set (current channel)
            out.ds_channel = body[0];
        } else if (id == 48 && elen >= 2) {
            // IEEE 802.11i RSN IE
            out.has_rsn = true;
            out.raw_rsn_ie.assign(ies + pos, ies + pos + 2 + elen);
            size_t off = 2; // skip version (LE16 = 1)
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
            // Vendor Specific: check Microsoft WPA1 OUI (00-50-F2 type 01)
            if (body[0] == 0x00 && body[1] == 0x50 && body[2] == 0xF2 && body[3] == 0x01) {
                out.has_wpa1 = true;
                out.raw_wpa_ie.assign(ies + pos, ies + pos + 2 + elen);
                size_t off = 6; // skip OUI(4) + Version(2)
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
    } else if (mhz >= 5955 && mhz <= 7115) {
        band = "6GHz";
        channel = (mhz - 5950u) / 5u;
    } else {
        band.clear();
        channel = 0;
    }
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
            << p.last_used_epoch << "\n";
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

} // namespace starnet::wifi
