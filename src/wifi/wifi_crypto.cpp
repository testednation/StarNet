#include "starnet/wifi_crypto.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>

#ifdef _WIN32
#include <windows.h>
#else
#include <fstream>
#endif

namespace starnet::wifi {

namespace {

inline uint32_t rotl32(uint32_t x, uint32_t n) {
    return (x << n) | (x >> (32u - n));
}

inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

inline uint32_t load_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

inline void store_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

inline uint32_t load_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline uint64_t load_be64(const uint8_t* p) {
    return (static_cast<uint64_t>(load_be32(p)) << 32) | load_be32(p + 4);
}

inline void store_be64(uint8_t* p, uint64_t v) {
    store_be32(p, static_cast<uint32_t>(v >> 32));
    store_be32(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFu));
}

// ============================================================================
// SHA-1 (FIPS 180-4)
// ============================================================================
struct Sha1Ctx {
    uint32_t h[5]{0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    uint8_t buf[64]{};
    size_t buf_len = 0;
    uint64_t total_bits = 0;

    void process_block(const uint8_t block[64]) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i) w[i] = load_be32(block + i * 4);
        for (int i = 16; i < 80; ++i) w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; ++i) {
            uint32_t f = 0, k = 0;
            if (i < 20)      { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d;            k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else             { f = b ^ c ^ d;            k = 0xCA62C1D6u; }
            uint32_t temp = rotl32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl32(b, 30); b = a; a = temp;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }

    void update(const uint8_t* data, size_t len) {
        total_bits += static_cast<uint64_t>(len) * 8u;
        size_t idx = 0;
        if (buf_len > 0) {
            size_t take = std::min(64 - buf_len, len);
            std::memcpy(buf + buf_len, data, take);
            buf_len += take;
            idx += take;
            if (buf_len == 64) {
                process_block(buf);
                buf_len = 0;
            }
        }
        while (idx + 64 <= len) {
            process_block(data + idx);
            idx += 64;
        }
        if (idx < len) {
            buf_len = len - idx;
            std::memcpy(buf, data + idx, buf_len);
        }
    }

    std::array<uint8_t, 20> finalize() {
        buf[buf_len++] = 0x80u;
        if (buf_len > 56) {
            std::memset(buf + buf_len, 0, 64 - buf_len);
            process_block(buf);
            buf_len = 0;
        }
        std::memset(buf + buf_len, 0, 56 - buf_len);
        store_be64(buf + 56, total_bits);
        process_block(buf);

        std::array<uint8_t, 20> out{};
        for (int i = 0; i < 5; ++i) store_be32(out.data() + i * 4, h[i]);
        return out;
    }
};

// ============================================================================
// SHA-256 (FIPS 180-4)
// ============================================================================
struct Sha256Ctx {
    uint32_t h[8]{
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    uint8_t buf[64]{};
    size_t buf_len = 0;
    uint64_t total_bits = 0;

    void process_block(const uint8_t block[64]) {
        static constexpr uint32_t K[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) w[i] = load_be32(block + i * 4);
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    void update(const uint8_t* data, size_t len) {
        total_bits += static_cast<uint64_t>(len) * 8u;
        size_t idx = 0;
        if (buf_len > 0) {
            size_t take = std::min(64 - buf_len, len);
            std::memcpy(buf + buf_len, data, take);
            buf_len += take;
            idx += take;
            if (buf_len == 64) {
                process_block(buf);
                buf_len = 0;
            }
        }
        while (idx + 64 <= len) {
            process_block(data + idx);
            idx += 64;
        }
        if (idx < len) {
            buf_len = len - idx;
            std::memcpy(buf, data + idx, buf_len);
        }
    }

    std::array<uint8_t, 32> finalize() {
        buf[buf_len++] = 0x80u;
        if (buf_len > 56) {
            std::memset(buf + buf_len, 0, 64 - buf_len);
            process_block(buf);
            buf_len = 0;
        }
        std::memset(buf + buf_len, 0, 56 - buf_len);
        store_be64(buf + 56, total_bits);
        process_block(buf);

        std::array<uint8_t, 32> out{};
        for (int i = 0; i < 8; ++i) store_be32(out.data() + i * 4, h[i]);
        return out;
    }
};

// ============================================================================
// MD5 (RFC 1321) — for legacy WPA1 EAPOL-Key Version 1 MIC
// ============================================================================
struct Md5Ctx {
    uint32_t h[4]{0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};
    uint8_t buf[64]{};
    size_t buf_len = 0;
    uint64_t total_bits = 0;

    void process_block(const uint8_t block[64]) {
        static constexpr uint32_t S[64] = {
            7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
            5, 9,14,20,5, 9,14,20,5, 9,14,20,5, 9,14,20,
            4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
            6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
        };
        static constexpr uint32_t K[64] = {
            0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
            0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
            0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
            0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
            0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
            0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
            0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
            0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
        };
        uint32_t m[16];
        for (int i = 0; i < 16; ++i) m[i] = load_le32(block + i * 4);
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        for (int i = 0; i < 64; ++i) {
            uint32_t f = 0, g = 0;
            if (i < 16)      { f = (b & c) | ((~b) & d); g = static_cast<uint32_t>(i); }
            else if (i < 32) { f = (d & b) | ((~d) & c); g = static_cast<uint32_t>((5 * i + 1) % 16); }
            else if (i < 48) { f = b ^ c ^ d;            g = static_cast<uint32_t>((3 * i + 5) % 16); }
            else             { f = c ^ (b | (~d));       g = static_cast<uint32_t>((7 * i) % 16); }
            uint32_t tmp = d;
            d = c;
            c = b;
            b = b + rotl32(a + f + K[i] + m[g], S[i]);
            a = tmp;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    }

    void update(const uint8_t* data, size_t len) {
        total_bits += static_cast<uint64_t>(len) * 8u;
        size_t idx = 0;
        if (buf_len > 0) {
            size_t take = std::min(64 - buf_len, len);
            std::memcpy(buf + buf_len, data, take);
            buf_len += take;
            idx += take;
            if (buf_len == 64) {
                process_block(buf);
                buf_len = 0;
            }
        }
        while (idx + 64 <= len) {
            process_block(data + idx);
            idx += 64;
        }
        if (idx < len) {
            buf_len = len - idx;
            std::memcpy(buf, data + idx, buf_len);
        }
    }

    std::array<uint8_t, 16> finalize() {
        buf[buf_len++] = 0x80u;
        if (buf_len > 56) {
            std::memset(buf + buf_len, 0, 64 - buf_len);
            process_block(buf);
            buf_len = 0;
        }
        std::memset(buf + buf_len, 0, 56 - buf_len);
        store_le32(buf + 56, static_cast<uint32_t>(total_bits & 0xFFFFFFFFu));
        store_le32(buf + 60, static_cast<uint32_t>(total_bits >> 32));
        process_block(buf);

        std::array<uint8_t, 16> out{};
        for (int i = 0; i < 4; ++i) store_le32(out.data() + i * 4, h[i]);
        return out;
    }
};

// ============================================================================
// AES-128 (FIPS 197)
// ============================================================================
constexpr uint8_t kAesSbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

constexpr uint8_t kAesInvSbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

inline uint8_t xtime(uint8_t x) {
    return static_cast<uint8_t>((x << 1) ^ ((x & 0x80u) ? 0x1Bu : 0x00u));
}

inline uint8_t gf_mul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1u) r ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return r;
}

void aes128_expand_key(const uint8_t key[16], uint8_t rk[176]) {
    static constexpr uint8_t kRcon[10] = {0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36};
    std::memcpy(rk, key, 16);
    for (int i = 4; i < 44; ++i) {
        uint8_t t[4];
        std::memcpy(t, rk + (i - 1) * 4, 4);
        if (i % 4 == 0) {
            uint8_t tmp = t[0];
            t[0] = kAesSbox[t[1]] ^ kRcon[i / 4 - 1];
            t[1] = kAesSbox[t[2]];
            t[2] = kAesSbox[t[3]];
            t[3] = kAesSbox[tmp];
        }
        for (int j = 0; j < 4; ++j) {
            rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ t[j];
        }
    }
}

inline void add_round_key(uint8_t s[16], const uint8_t* rk) {
    for (int i = 0; i < 16; ++i) s[i] ^= rk[i];
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

} // namespace

std::array<uint8_t, 20> sha1(const uint8_t* data, size_t len) {
    Sha1Ctx ctx;
    if (data && len > 0) ctx.update(data, len);
    return ctx.finalize();
}

std::array<uint8_t, 20> hmac_sha1(const uint8_t* key, size_t key_len,
                                  const uint8_t* data, size_t data_len) {
    uint8_t k[64]{};
    if (key_len > 64) {
        auto kh = sha1(key, key_len);
        std::memcpy(k, kh.data(), 20);
    } else if (key && key_len > 0) {
        std::memcpy(k, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = k[i] ^ 0x36u;
        opad[i] = k[i] ^ 0x5cu;
    }
    Sha1Ctx inner;
    inner.update(ipad, 64);
    if (data && data_len > 0) inner.update(data, data_len);
    auto idig = inner.finalize();

    Sha1Ctx outer;
    outer.update(opad, 64);
    outer.update(idig.data(), idig.size());
    secure_zero(k, sizeof(k));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
    return outer.finalize();
}

std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len) {
    Sha256Ctx ctx;
    if (data && len > 0) ctx.update(data, len);
    return ctx.finalize();
}

std::array<uint8_t, 32> hmac_sha256(const uint8_t* key, size_t key_len,
                                    const uint8_t* data, size_t data_len) {
    uint8_t k[64]{};
    if (key_len > 64) {
        auto kh = sha256(key, key_len);
        std::memcpy(k, kh.data(), 32);
    } else if (key && key_len > 0) {
        std::memcpy(k, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = k[i] ^ 0x36u;
        opad[i] = k[i] ^ 0x5cu;
    }
    Sha256Ctx inner;
    inner.update(ipad, 64);
    if (data && data_len > 0) inner.update(data, data_len);
    auto idig = inner.finalize();

    Sha256Ctx outer;
    outer.update(opad, 64);
    outer.update(idig.data(), idig.size());
    secure_zero(k, sizeof(k));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
    return outer.finalize();
}

std::array<uint8_t, 16> md5(const uint8_t* data, size_t len) {
    Md5Ctx ctx;
    if (data && len > 0) ctx.update(data, len);
    return ctx.finalize();
}

std::array<uint8_t, 16> hmac_md5(const uint8_t* key, size_t key_len,
                                 const uint8_t* data, size_t data_len) {
    uint8_t k[64]{};
    if (key_len > 64) {
        auto kh = md5(key, key_len);
        std::memcpy(k, kh.data(), 16);
    } else if (key && key_len > 0) {
        std::memcpy(k, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = k[i] ^ 0x36u;
        opad[i] = k[i] ^ 0x5cu;
    }
    Md5Ctx inner;
    inner.update(ipad, 64);
    if (data && data_len > 0) inner.update(data, data_len);
    auto idig = inner.finalize();

    Md5Ctx outer;
    outer.update(opad, 64);
    outer.update(idig.data(), idig.size());
    secure_zero(k, sizeof(k));
    secure_zero(ipad, sizeof(ipad));
    secure_zero(opad, sizeof(opad));
    return outer.finalize();
}

void pbkdf2_hmac_sha1(const uint8_t* password, size_t password_len,
                      const uint8_t* salt, size_t salt_len,
                      uint32_t iterations,
                      uint8_t* out, size_t out_len) {
    if (!out || out_len == 0 || iterations == 0) return;

    std::vector<uint8_t> salt_block(salt_len + 4);
    if (salt && salt_len > 0) std::memcpy(salt_block.data(), salt, salt_len);

    size_t produced = 0;
    uint32_t block_idx = 1;
    while (produced < out_len) {
        store_be32(salt_block.data() + salt_len, block_idx++);
        auto u = hmac_sha1(password, password_len, salt_block.data(), salt_block.size());
        auto t = u;
        for (uint32_t iter = 1; iter < iterations; ++iter) {
            u = hmac_sha1(password, password_len, u.data(), u.size());
            for (size_t j = 0; j < 20; ++j) t[j] ^= u[j];
        }
        size_t take = std::min<size_t>(20, out_len - produced);
        std::memcpy(out + produced, t.data(), take);
        produced += take;
    }
}

bool derive_wpa_pmk(const std::string& passphrase, const std::string& ssid,
                    std::array<uint8_t, 32>& out_pmk) {
    if (ssid.empty() || ssid.size() > 32) return false;
    if (passphrase.size() == 64) {
        // Raw 64-hex-char pre-shared key
        bool all_hex = true;
        for (size_t i = 0; i < 32; ++i) {
            int hi = hex_nibble(passphrase[i * 2]);
            int lo = hex_nibble(passphrase[i * 2 + 1]);
            if (hi < 0 || lo < 0) { all_hex = false; break; }
            out_pmk[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        if (all_hex) return true;
    }
    if (passphrase.size() < 8 || passphrase.size() > 63) return false;
    pbkdf2_hmac_sha1(reinterpret_cast<const uint8_t*>(passphrase.data()), passphrase.size(),
                     reinterpret_cast<const uint8_t*>(ssid.data()), ssid.size(),
                     4096, out_pmk.data(), out_pmk.size());
    return true;
}

void aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t rk[176];
    aes128_expand_key(key, rk);
    uint8_t s[16];
    std::memcpy(s, in, 16);
    add_round_key(s, rk);

    for (int round = 1; round <= 10; ++round) {
        // SubBytes
        for (int i = 0; i < 16; ++i) s[i] = kAesSbox[s[i]];
        // ShiftRows (column-major state)
        uint8_t t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
        // MixColumns (skip on final round)
        if (round < 10) {
            for (int c = 0; c < 4; ++c) {
                uint8_t* col = s + c * 4;
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                uint8_t xo = a0 ^ a1 ^ a2 ^ a3;
                col[0] ^= xo ^ xtime(a0 ^ a1);
                col[1] ^= xo ^ xtime(a1 ^ a2);
                col[2] ^= xo ^ xtime(a2 ^ a3);
                col[3] ^= xo ^ xtime(a3 ^ a0);
            }
        }
        add_round_key(s, rk + round * 16);
    }
    std::memcpy(out, s, 16);
    secure_zero(rk, sizeof(rk));
}

void aes128_decrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t rk[176];
    aes128_expand_key(key, rk);
    uint8_t s[16];
    std::memcpy(s, in, 16);
    add_round_key(s, rk + 160);

    for (int round = 9; round >= 0; --round) {
        // InvShiftRows
        uint8_t t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
        t = s[2]; s[2] = s[10]; s[10] = t;
        t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;
        // InvSubBytes
        for (int i = 0; i < 16; ++i) s[i] = kAesInvSbox[s[i]];
        add_round_key(s, rk + round * 16);
        // InvMixColumns (skip on round 0)
        if (round > 0) {
            for (int c = 0; c < 4; ++c) {
                uint8_t* col = s + c * 4;
                uint8_t a0 = col[0], a1 = col[1], a2 = col[2], a3 = col[3];
                col[0] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
                col[1] = gf_mul(a0, 9)  ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
                col[2] = gf_mul(a0, 13) ^ gf_mul(a1, 9)  ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
                col[3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9)  ^ gf_mul(a3, 14);
            }
        }
    }
    std::memcpy(out, s, 16);
    secure_zero(rk, sizeof(rk));
}

void aes128_ctr_xor(const uint8_t key[16], const uint8_t iv[16],
                    const uint8_t* in, uint8_t* out, size_t len) {
    uint8_t ctr[16];
    std::memcpy(ctr, iv, 16);
    uint8_t ks[16];
    size_t pos = 0;
    while (pos < len) {
        aes128_encrypt_block(key, ctr, ks);
        // Big-endian increment of counter
        for (int i = 15; i >= 0; --i) {
            if (++ctr[i] != 0) break;
        }
        size_t take = std::min<size_t>(16, len - pos);
        for (size_t j = 0; j < take; ++j) out[pos + j] = in[pos + j] ^ ks[j];
        pos += take;
    }
    secure_zero(ks, sizeof(ks));
}

std::array<uint8_t, 16> aes128_cmac(const uint8_t key[16], const uint8_t* data, size_t len) {
    auto dbl = [](const uint8_t in[16], uint8_t out[16]) {
        uint8_t carry = (in[0] & 0x80u) ? 0x87u : 0x00u;
        for (int i = 0; i < 15; ++i) {
            out[i] = static_cast<uint8_t>((in[i] << 1) | (in[i + 1] >> 7));
        }
        out[15] = static_cast<uint8_t>((in[15] << 1) ^ carry);
    };

    uint8_t zero[16]{};
    uint8_t L[16], K1[16], K2[16];
    aes128_encrypt_block(key, zero, L);
    dbl(L, K1);
    dbl(K1, K2);

    size_t n = (len + 15) / 16;
    bool complete = (len > 0) && ((len % 16) == 0);
    if (n == 0) n = 1;

    uint8_t last[16]{};
    if (complete) {
        const uint8_t* p = data + (n - 1) * 16;
        for (int i = 0; i < 16; ++i) last[i] = p[i] ^ K1[i];
    } else {
        size_t rem = len - (n - 1) * 16;
        if (rem > 0 && data) std::memcpy(last, data + (n - 1) * 16, rem);
        last[rem] = 0x80u;
        for (int i = 0; i < 16; ++i) last[i] ^= K2[i];
    }

    uint8_t x[16]{};
    uint8_t y[16]{};
    for (size_t i = 0; i + 1 < n; ++i) {
        const uint8_t* blk = data + i * 16;
        for (int j = 0; j < 16; ++j) y[j] = x[j] ^ blk[j];
        aes128_encrypt_block(key, y, x);
    }
    for (int j = 0; j < 16; ++j) y[j] = x[j] ^ last[j];
    std::array<uint8_t, 16> mac{};
    aes128_encrypt_block(key, y, mac.data());
    secure_zero(L, sizeof(L));
    secure_zero(K1, sizeof(K1));
    secure_zero(K2, sizeof(K2));
    return mac;
}

bool aes128_key_wrap(const uint8_t kek[16], const uint8_t* plaintext, size_t pt_len,
                     std::vector<uint8_t>& out_ciphertext) {
    if (!plaintext || pt_len < 16 || (pt_len % 8) != 0) return false;
    const size_t n = pt_len / 8;
    out_ciphertext.assign(pt_len + 8, 0);
    uint64_t A = 0xA6A6A6A6A6A6A6A6ULL;
    std::memcpy(out_ciphertext.data() + 8, plaintext, pt_len);

    uint8_t B[16];
    for (size_t j = 0; j < 6; ++j) {
        for (size_t i = 1; i <= n; ++i) {
            uint8_t in[16];
            store_be64(in, A);
            std::memcpy(in + 8, out_ciphertext.data() + i * 8, 8);
            aes128_encrypt_block(kek, in, B);
            uint64_t t = static_cast<uint64_t>(n * j + i);
            A = load_be64(B) ^ t;
            std::memcpy(out_ciphertext.data() + i * 8, B + 8, 8);
        }
    }
    store_be64(out_ciphertext.data(), A);
    return true;
}

bool aes128_key_unwrap(const uint8_t kek[16], const uint8_t* ciphertext, size_t ct_len,
                       std::vector<uint8_t>& out_plaintext) {
    if (!ciphertext || ct_len < 24 || (ct_len % 8) != 0) return false;
    const size_t n = (ct_len / 8) - 1;
    uint64_t A = load_be64(ciphertext);
    out_plaintext.assign(ciphertext + 8, ciphertext + ct_len);

    uint8_t B[16];
    for (int j = 5; j >= 0; --j) {
        for (size_t i = n; i >= 1; --i) {
            uint8_t in[16];
            uint64_t t = static_cast<uint64_t>(n * static_cast<size_t>(j) + i);
            store_be64(in, A ^ t);
            std::memcpy(in + 8, out_plaintext.data() + (i - 1) * 8, 8);
            aes128_decrypt_block(kek, in, B);
            A = load_be64(B);
            std::memcpy(out_plaintext.data() + (i - 1) * 8, B + 8, 8);
        }
    }
    if (A != 0xA6A6A6A6A6A6A6A6ULL) {
        secure_zero(out_plaintext.data(), out_plaintext.size());
        out_plaintext.clear();
        return false;
    }
    return true;
}

void ieee80211_prf_sha1(const uint8_t* key, size_t key_len,
                        const char* label,
                        const uint8_t* data, size_t data_len,
                        uint8_t* out, size_t out_len) {
    size_t label_len = std::strlen(label);
    std::vector<uint8_t> msg(label_len + 1 + data_len + 1, 0);
    std::memcpy(msg.data(), label, label_len);
    msg[label_len] = 0x00u;
    if (data && data_len > 0) std::memcpy(msg.data() + label_len + 1, data, data_len);

    size_t pos = 0;
    uint8_t counter = 0;
    while (pos < out_len) {
        msg.back() = counter++;
        auto dig = hmac_sha1(key, key_len, msg.data(), msg.size());
        size_t take = std::min<size_t>(20, out_len - pos);
        std::memcpy(out + pos, dig.data(), take);
        pos += take;
    }
}

void ieee80211_kdf_sha256(const uint8_t* key, size_t key_len,
                          const char* label,
                          const uint8_t* data, size_t data_len,
                          uint8_t* out, size_t out_len) {
    // IEEE 802.11-2016 12.7.1.7.2 KDF-Hash-Length:
    // result = HMAC-SHA256(K, LE16(i) || Label || Context || LE16(Length_in_bits))
    size_t label_len = std::strlen(label);
    uint16_t bits = static_cast<uint16_t>(out_len * 8);
    std::vector<uint8_t> msg(2 + label_len + data_len + 2, 0);
    std::memcpy(msg.data() + 2, label, label_len);
    if (data && data_len > 0) std::memcpy(msg.data() + 2 + label_len, data, data_len);
    msg[msg.size() - 2] = static_cast<uint8_t>(bits & 0xFFu);
    msg[msg.size() - 1] = static_cast<uint8_t>((bits >> 8) & 0xFFu);

    size_t pos = 0;
    uint16_t counter = 1;
    while (pos < out_len) {
        msg[0] = static_cast<uint8_t>(counter & 0xFFu);
        msg[1] = static_cast<uint8_t>((counter >> 8) & 0xFFu);
        ++counter;
        auto dig = hmac_sha256(key, key_len, msg.data(), msg.size());
        size_t take = std::min<size_t>(32, out_len - pos);
        std::memcpy(out + pos, dig.data(), take);
        pos += take;
    }
}

WpaPtk derive_wpa_ptk(const std::array<uint8_t, 32>& pmk,
                      const uint8_t aa[6], const uint8_t spa[6],
                      const uint8_t anonce[32], const uint8_t snonce[32],
                      bool tkip_32byte_tk,
                      bool use_sha256_kdf) {
    uint8_t ctx[76];
    if (std::memcmp(aa, spa, 6) < 0) {
        std::memcpy(ctx, aa, 6);
        std::memcpy(ctx + 6, spa, 6);
    } else {
        std::memcpy(ctx, spa, 6);
        std::memcpy(ctx + 6, aa, 6);
    }
    if (std::memcmp(anonce, snonce, 32) < 0) {
        std::memcpy(ctx + 12, anonce, 32);
        std::memcpy(ctx + 44, snonce, 32);
    } else {
        std::memcpy(ctx + 12, snonce, 32);
        std::memcpy(ctx + 44, anonce, 32);
    }

    const size_t total = tkip_32byte_tk ? 64 : 48;
    uint8_t raw[64]{};
    if (use_sha256_kdf) {
        ieee80211_kdf_sha256(pmk.data(), pmk.size(), "Pairwise key expansion", ctx, sizeof(ctx), raw, total);
    } else {
        ieee80211_prf_sha1(pmk.data(), pmk.size(), "Pairwise key expansion", ctx, sizeof(ctx), raw, total);
    }

    WpaPtk ptk;
    std::memcpy(ptk.kck.data(), raw, 16);
    std::memcpy(ptk.kek.data(), raw + 16, 16);
    ptk.tk_len = tkip_32byte_tk ? 32 : 16;
    std::memcpy(ptk.tk.data(), raw + 32, ptk.tk_len);
    secure_zero(raw, sizeof(raw));
    return ptk;
}

bool constant_time_equal(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= (a[i] ^ b[i]);
    return diff == 0;
}

void secure_zero(void* ptr, size_t len) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) *p++ = 0;
}

void fill_secure_random(uint8_t* out, size_t len) {
    if (!out || len == 0) return;
    bool ok = false;
#ifdef _WIN32
    // RtlGenRandom (SystemFunction036 in advapi32.dll) — available on Windows XP through Windows 11!
    HMODULE adv = GetModuleHandleW(L"advapi32.dll");
    bool loaded = false;
    if (!adv) {
        adv = LoadLibraryW(L"advapi32.dll");
        loaded = (adv != nullptr);
    }
    if (adv) {
        typedef BOOLEAN (WINAPI *RtlGenRandomFn)(PVOID, ULONG);
        FARPROC fp = GetProcAddress(adv, "SystemFunction036");
        if (fp) {
            RtlGenRandomFn fn = nullptr;
            std::memcpy(&fn, &fp, sizeof(fn));
            if (fn(out, static_cast<ULONG>(len))) ok = true;
        }
        if (loaded) FreeLibrary(adv);
    }
#else
    std::ifstream ur("/dev/urandom", std::ios::binary);
    if (ur.good()) {
        ur.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(len));
        if (static_cast<size_t>(ur.gcount()) == len) ok = true;
    }
#endif
    if (!ok) {
        // Fallback SHA-256 CTR mixer seeded from high-res clock + stack pointer
        static uint64_t counter = 0;
        uint64_t seed[4]{
            static_cast<uint64_t>(std::chrono::high_resolution_clock::now().time_since_epoch().count()),
            reinterpret_cast<uintptr_t>(out),
            ++counter,
            0x537461724E657431ULL
        };
        size_t pos = 0;
        while (pos < len) {
            ++seed[2];
            auto dig = sha256(reinterpret_cast<const uint8_t*>(seed), sizeof(seed));
            size_t take = std::min<size_t>(32, len - pos);
            std::memcpy(out + pos, dig.data(), take);
            pos += take;
        }
    }
}

} // namespace starnet::wifi
