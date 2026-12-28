#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace starnet::wifi {

// Pure zero-dependency RFC/FIPS cryptographic primitives for IEEE 802.11i (WPA/WPA2)
// Works identically on Linux, Windows XP SP3, and Windows 7-11 without CryptoAPI/CNG/OpenSSL.

// FIPS 180-4 SHA-1 (20 bytes)
std::array<uint8_t, 20> sha1(const uint8_t* data, size_t len);
std::array<uint8_t, 20> hmac_sha1(const uint8_t* key, size_t key_len,
                                  const uint8_t* data, size_t data_len);

// FIPS 180-4 SHA-256 (32 bytes)
std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len);
std::array<uint8_t, 32> hmac_sha256(const uint8_t* key, size_t key_len,
                                    const uint8_t* data, size_t data_len);

// RFC 1321 MD5 & RFC 2104 HMAC-MD5 (16 bytes, used for legacy WPA1 EAPOL-Key version 1)
std::array<uint8_t, 16> md5(const uint8_t* data, size_t len);
std::array<uint8_t, 16> hmac_md5(const uint8_t* key, size_t key_len,
                                 const uint8_t* data, size_t data_len);

// RFC 2898 PBKDF2-HMAC-SHA1 (IEEE 802.11i uses 4096 iterations -> 32-byte PMK)
void pbkdf2_hmac_sha1(const uint8_t* password, size_t password_len,
                      const uint8_t* salt, size_t salt_len,
                      uint32_t iterations,
                      uint8_t* out, size_t out_len);

// Convenience: derive 32-byte WPA/WPA2 PMK from ASCII passphrase (8..63 chars) or 64-hex PSK
bool derive_wpa_pmk(const std::string& passphrase, const std::string& ssid,
                    std::array<uint8_t, 32>& out_pmk);

// FIPS 197 AES-128 block cipher
void aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
void aes128_decrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);

// AES-128-CTR stream cipher (used for standalone local profile vault)
void aes128_ctr_xor(const uint8_t key[16], const uint8_t iv[16],
                    const uint8_t* in, uint8_t* out, size_t len);

// RFC 4493 AES-128-CMAC (used for IEEE 802.11i Key Descriptor Version 3 MIC)
std::array<uint8_t, 16> aes128_cmac(const uint8_t key[16], const uint8_t* data, size_t len);

// RFC 3394 AES-128 Key Wrap & Key Unwrap (used for GTK decryption in EAPOL-Key Msg 3)
bool aes128_key_wrap(const uint8_t kek[16], const uint8_t* plaintext, size_t pt_len,
                     std::vector<uint8_t>& out_ciphertext);
bool aes128_key_unwrap(const uint8_t kek[16], const uint8_t* ciphertext, size_t ct_len,
                       std::vector<uint8_t>& out_plaintext);

// IEEE 802.11i PRF-X (HMAC-SHA1 based) & KDF-SHA256-X (for WPA2-PSK-SHA256)
void ieee80211_prf_sha1(const uint8_t* key, size_t key_len,
                        const char* label,
                        const uint8_t* data, size_t data_len,
                        uint8_t* out, size_t out_len);

void ieee80211_kdf_sha256(const uint8_t* key, size_t key_len,
                          const char* label,
                          const uint8_t* data, size_t data_len,
                          uint8_t* out, size_t out_len);

struct WpaPtk {
    std::array<uint8_t, 16> kck{}; // Key Confirmation Key (MIC)
    std::array<uint8_t, 16> kek{}; // Key Encryption Key (AES Key Wrap/Unwrap)
    std::array<uint8_t, 32> tk{};  // Temporal Key (16 bytes for CCMP-128, 32 bytes for TKIP)
    size_t tk_len = 16;
};

// Derive PTK from PMK + AP MAC (AA) + STA MAC (SPA) + ANonce + SNonce
// use_sha256_kdf=true for Key Descriptor Version 3 (WPA2-PSK-SHA256 / 802.11w)
WpaPtk derive_wpa_ptk(const std::array<uint8_t, 32>& pmk,
                      const uint8_t aa[6], const uint8_t spa[6],
                      const uint8_t anonce[32], const uint8_t snonce[32],
                      bool tkip_32byte_tk = false,
                      bool use_sha256_kdf = false);

// Constant-time memory comparison & zeroization
bool constant_time_equal(const uint8_t* a, const uint8_t* b, size_t len);
void secure_zero(void* ptr, size_t len);

// Cryptographic random bytes (RtlGenRandom on Windows XP-11, /dev/urandom on POSIX)
void fill_secure_random(uint8_t* out, size_t len);

// ============================================================================
// Pure Zero-Dependency NIST P-256 (secp256r1) ECC & IEEE 802.11-2020 WPA3-SAE
// (Dragonfly Key Exchange: Hunt-and-Peck & H2E PWE, Commit/Confirm -> PMK/PMKID)
// ============================================================================

struct P256Point {
    std::array<uint8_t, 32> x{}; // Big-endian
    std::array<uint8_t, 32> y{}; // Big-endian
    bool infinity = true;
};

bool p256_point_is_on_curve(const P256Point& pt);
P256Point p256_point_add(const P256Point& a, const P256Point& b);
P256Point p256_scalar_mul(const std::array<uint8_t, 32>& scalar_be, const P256Point& base);
P256Point p256_scalar_mul_base(const std::array<uint8_t, 32>& scalar_be);
bool p256_decompress_x(const std::array<uint8_t, 32>& x_be, bool odd_y, P256Point& out);

struct SaeCommitMsg {
    uint16_t group_id = 19; // IANA Group 19 = NIST P-256 (secp256r1)
    std::array<uint8_t, 32> scalar{};
    P256Point element{};
};

struct SaeConfirmMsg {
    uint16_t send_confirm = 1;
    std::array<uint8_t, 32> confirm{};
};

struct SaePeerState {
    uint8_t own_mac[6]{};
    uint8_t peer_mac[6]{};
    P256Point pwe{};
    std::array<uint8_t, 32> rand_val{};
    std::array<uint8_t, 32> mask_val{};
    SaeCommitMsg own_commit{};
    SaeCommitMsg peer_commit{};
    std::array<uint8_t, 32> kck{};
    std::array<uint8_t, 32> pmk{};
    std::array<uint8_t, 16> pmkid{};
    bool commit_ready = false;
    bool keys_derived = false;
};

// Derive Password Element (PWE) on NIST P-256 via Hunt-and-Peck (IEEE 802.11-2020 12.4.4.2.2)
bool sae_derive_pwe_hunt_and_peck(const std::string& passphrase,
                                  const uint8_t mac_a[6], const uint8_t mac_b[6],
                                  P256Point& out_pwe);

// Derive Password Element (PWE) on NIST P-256 via Hash-to-Element H2E (WPA3 R3 / 6 GHz)
bool sae_derive_pwe_h2e(const std::string& passphrase, const std::string& ssid,
                        P256Point& out_pwe);

// Generate SAE Commit message (optional deterministic rand/mask for RFC/IEEE test vectors)
bool sae_generate_commit(SaePeerState& st,
                         const uint8_t own_mac[6], const uint8_t peer_mac[6],
                         const std::string& passphrase, const std::string& ssid,
                         bool use_h2e = false,
                         const uint8_t* fixed_rand = nullptr,
                         const uint8_t* fixed_mask = nullptr);

// Process peer's SAE Commit -> derives KCK, PMK, and PMKID
bool sae_process_peer_commit(SaePeerState& st, const SaeCommitMsg& peer_commit);

// Compute & verify SAE Confirm tokens (prevents MITM and wrong-passphrase attacks)
SaeConfirmMsg sae_compute_confirm(const SaePeerState& st, uint16_t send_confirm = 1);
bool sae_verify_peer_confirm(const SaePeerState& st, const SaeConfirmMsg& peer_confirm);

// Compute standard 16-byte WPA2 PMKID = Trunc128(HMAC-SHA1(PMK, "PMK Name" || AA || SPA))
std::array<uint8_t, 16> compute_pmkid_wpa2(const std::array<uint8_t, 32>& pmk,
                                           const uint8_t aa[6], const uint8_t spa[6]);

} // namespace starnet::wifi
