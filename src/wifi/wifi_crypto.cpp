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

// ============================================================================
// Pure Zero-Dependency NIST P-256 (secp256r1) & WPA3-SAE Dragonfly Engine
// Uses portable uint32_t[8] limbs (100% MSVC x86/x64 & MinGW WinXP safe)
// ============================================================================

namespace {

struct U256 {
    uint32_t w[8]{}; // Little-endian 32-bit limbs: w[0] is least significant
};

constexpr U256 kP256P = {{
    0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu
}};

constexpr U256 kP256N = {{
    0xFC632551u, 0xF3B9CAC2u, 0xA7179E84u, 0xBCE6FAADu,
    0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0xFFFFFFFFu
}};

constexpr U256 kP256B = {{
    0x27D2604Bu, 0x3BCE3C3Eu, 0xCC53B0F6u, 0x651D06B0u,
    0x769886BCu, 0xB3EBBD55u, 0xAA3A93E7u, 0x5AC635D8u
}};

constexpr U256 kP256Gx = {{
    0xD898C296u, 0xF4A13945u, 0x2DEB33A0u, 0x77037D81u,
    0x63A440F2u, 0xF8BCE6E5u, 0xE12C4247u, 0x6B17D1F2u
}};

constexpr U256 kP256Gy = {{
    0x37BF51F5u, 0xCBB64068u, 0x6B315ECEu, 0x2BCE3357u,
    0x7C0F9E16u, 0x8EE7EB4Au, 0xFE1A7F9Bu, 0x4FE342E2u
}};

constexpr U256 kP256PPlus1Div4 = {{
    0x00000000u, 0x00000000u, 0x40000000u, 0x00000000u,
    0x00000000u, 0x40000000u, 0xC0000000u, 0x3FFFFFFFu
}};

constexpr U256 kP256PMinus2 = {{
    0xFFFFFFFDu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u,
    0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu
}};

U256 u256_from_be(const uint8_t b[32]) {
    U256 r{};
    for (int i = 0; i < 8; ++i) {
        size_t off = static_cast<size_t>((7 - i) * 4);
        r.w[i] = (static_cast<uint32_t>(b[off]) << 24) |
                 (static_cast<uint32_t>(b[off + 1]) << 16) |
                 (static_cast<uint32_t>(b[off + 2]) << 8) |
                 static_cast<uint32_t>(b[off + 3]);
    }
    return r;
}

std::array<uint8_t, 32> u256_to_be(const U256& a) {
    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        size_t off = static_cast<size_t>((7 - i) * 4);
        out[off]     = static_cast<uint8_t>((a.w[i] >> 24) & 0xFFu);
        out[off + 1] = static_cast<uint8_t>((a.w[i] >> 16) & 0xFFu);
        out[off + 2] = static_cast<uint8_t>((a.w[i] >> 8) & 0xFFu);
        out[off + 3] = static_cast<uint8_t>(a.w[i] & 0xFFu);
    }
    return out;
}

bool u256_is_zero(const U256& a) {
    uint32_t acc = 0;
    for (int i = 0; i < 8; ++i) acc |= a.w[i];
    return acc == 0;
}

int u256_cmp(const U256& a, const U256& b) {
    for (int i = 7; i >= 0; --i) {
        if (a.w[i] < b.w[i]) return -1;
        if (a.w[i] > b.w[i]) return 1;
    }
    return 0;
}

uint32_t u256_add_raw(const U256& a, const U256& b, U256& out) {
    uint64_t c = 0;
    for (int i = 0; i < 8; ++i) {
        uint64_t s = static_cast<uint64_t>(a.w[i]) + b.w[i] + c;
        out.w[i] = static_cast<uint32_t>(s & 0xFFFFFFFFULL);
        c = s >> 32;
    }
    return static_cast<uint32_t>(c);
}

uint32_t u256_sub_raw(const U256& a, const U256& b, U256& out) {
    uint64_t borrow = 0;
    for (int i = 0; i < 8; ++i) {
        uint64_t av = a.w[i];
        uint64_t bv = static_cast<uint64_t>(b.w[i]) + borrow;
        if (av < bv) {
            out.w[i] = static_cast<uint32_t>((av + (1ULL << 32)) - bv);
            borrow = 1;
        } else {
            out.w[i] = static_cast<uint32_t>(av - bv);
            borrow = 0;
        }
    }
    return static_cast<uint32_t>(borrow);
}

U256 mod_add(const U256& a, const U256& b, const U256& m) {
    U256 r{};
    uint32_t c = u256_add_raw(a, b, r);
    if (c || u256_cmp(r, m) >= 0) {
        U256 tmp{};
        u256_sub_raw(r, m, tmp);
        r = tmp;
    }
    return r;
}

U256 mod_sub(const U256& a, const U256& b, const U256& m) {
    U256 r{};
    if (u256_sub_raw(a, b, r)) {
        U256 tmp{};
        u256_add_raw(r, m, tmp);
        r = tmp;
    }
    return r;
}

// Fast NIST P-256 Solinas reduction of 512-bit product mod p (FIPS 186-4 D.2.3)
U256 fp_mul(const U256& a, const U256& b) {
    uint32_t t[16]{};
    for (int i = 0; i < 8; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < 8; ++j) {
            uint64_t prod = static_cast<uint64_t>(a.w[i]) * b.w[j] + t[i + j] + carry;
            t[i + j] = static_cast<uint32_t>(prod & 0xFFFFFFFFULL);
            carry = prod >> 32;
        }
        t[i + 8] = static_cast<uint32_t>(carry);
    }

    // Signed 64-bit accumulator per limb for Solinas P-256 reduction
    // c = (t[15]..t[0])
    int64_t s[9]{};
    auto add_vec = [&](int64_t scale, uint32_t v7, uint32_t v6, uint32_t v5, uint32_t v4,
                       uint32_t v3, uint32_t v2, uint32_t v1, uint32_t v0) {
        s[0] += scale * static_cast<int64_t>(v0);
        s[1] += scale * static_cast<int64_t>(v1);
        s[2] += scale * static_cast<int64_t>(v2);
        s[3] += scale * static_cast<int64_t>(v3);
        s[4] += scale * static_cast<int64_t>(v4);
        s[5] += scale * static_cast<int64_t>(v5);
        s[6] += scale * static_cast<int64_t>(v6);
        s[7] += scale * static_cast<int64_t>(v7);
    };

    // s1 = (t7, t6, t5, t4, t3, t2, t1, t0)
    add_vec( 1, t[7],  t[6],  t[5],  t[4],  t[3],  t[2],  t[1],  t[0]);
    // 2 * s2 = 2 * (t15, t14, t13, t12, t11, 0, 0, 0)
    add_vec( 2, t[15], t[14], t[13], t[12], t[11], 0,     0,     0);
    // 2 * s3 = 2 * (0, t15, t14, t13, t12, 0, 0, 0)
    add_vec( 2, 0,     t[15], t[14], t[13], t[12], 0,     0,     0);
    // s4 = (t15, t14, 0, 0, 0, t10, t9, t8)
    add_vec( 1, t[15], t[14], 0,     0,     0,     t[10], t[9],  t[8]);
    // s5 = (t8, t13, t15, t14, t13, t11, t10, t9)
    add_vec( 1, t[8],  t[13], t[15], t[14], t[13], t[11], t[10], t[9]);
    // -s6 = -(t10, t8, 0, 0, 0, t13, t12, t11)
    add_vec(-1, t[10], t[8],  0,     0,     0,     t[13], t[12], t[11]);
    // -s7 = -(t11, t9, 0, 0, t15, t14, t13, t12)
    add_vec(-1, t[11], t[9],  0,     0,     t[15], t[14], t[13], t[12]);
    // -s8 = -(t12, 0, t10, t9, t8, t15, t14, t13)
    add_vec(-1, t[12], 0,     t[10], t[9],  t[8],  t[15], t[14], t[13]);
    // -s9 = -(t13, 0, t11, t10, t9, 0, t15, t14)
    add_vec(-1, t[13], 0,     t[11], t[10], t[9],  0,     t[15], t[14]);

    // Propagate carries across limbs into s[8]
    for (int i = 0; i < 8; ++i) {
        int64_t carry = s[i] >> 32;
        s[i] &= 0xFFFFFFFFLL;
        s[i + 1] += carry;
    }

    U256 res{};
    for (int i = 0; i < 8; ++i) res.w[i] = static_cast<uint32_t>(s[i]);
    int64_t hi = s[8];
    while (hi > 0) {
        uint32_t b = u256_sub_raw(res, kP256P, res);
        hi -= static_cast<int64_t>(b);
    }
    while (hi < 0) {
        uint32_t c = u256_add_raw(res, kP256P, res);
        hi += static_cast<int64_t>(c);
    }
    while (u256_cmp(res, kP256P) >= 0) {
        u256_sub_raw(res, kP256P, res);
    }
    return res;
}

U256 fp_sqr(const U256& a) { return fp_mul(a, a); }
U256 fp_add(const U256& a, const U256& b) { return mod_add(a, b, kP256P); }
U256 fp_sub(const U256& a, const U256& b) { return mod_sub(a, b, kP256P); }

U256 fp_pow(const U256& base, const U256& exp) {
    U256 r{};
    r.w[0] = 1;
    U256 cur = base;
    for (int limb = 0; limb < 8; ++limb) {
        uint32_t w = exp.w[limb];
        for (int bit = 0; bit < 32; ++bit) {
            if ((w >> bit) & 1u) r = fp_mul(r, cur);
            cur = fp_sqr(cur);
        }
    }
    return r;
}

U256 fp_inv(const U256& a) { return fp_pow(a, kP256PMinus2); }

struct JacPoint {
    U256 x{}, y{}, z{};
    bool inf = true;
};

JacPoint jac_double(const JacPoint& p) {
    if (p.inf || u256_is_zero(p.y)) return JacPoint{};
    // Jacobian doubling for a = -3 (NIST P-256)
    U256 z2 = fp_sqr(p.z);
    U256 t1 = fp_sub(p.x, z2);
    U256 t2 = fp_add(p.x, z2);
    U256 m = fp_mul(t1, t2);
    m = fp_add(fp_add(m, m), m); // 3*(x - z^2)*(x + z^2)
    U256 y2 = fp_sqr(p.y);
    U256 s = fp_mul(p.x, y2);
    s = fp_add(s, s);
    s = fp_add(s, s); // 4*x*y^2
    U256 x3 = fp_sub(fp_sqr(m), fp_add(s, s));
    U256 y4 = fp_sqr(y2);
    U256 y4_8 = fp_add(y4, y4);
    y4_8 = fp_add(y4_8, y4_8);
    y4_8 = fp_add(y4_8, y4_8); // 8*y^4
    U256 y3 = fp_sub(fp_mul(m, fp_sub(s, x3)), y4_8);
    U256 z3 = fp_mul(p.y, p.z);
    z3 = fp_add(z3, z3);
    return {x3, y3, z3, false};
}

JacPoint jac_add(const JacPoint& p, const JacPoint& q) {
    if (p.inf) return q;
    if (q.inf) return p;
    U256 z1z1 = fp_sqr(p.z);
    U256 z2z2 = fp_sqr(q.z);
    U256 u1 = fp_mul(p.x, z2z2);
    U256 u2 = fp_mul(q.x, z1z1);
    U256 s1 = fp_mul(p.y, fp_mul(q.z, z2z2));
    U256 s2 = fp_mul(q.y, fp_mul(p.z, z1z1));
    if (u256_cmp(u1, u2) == 0) {
        if (u256_cmp(s1, s2) == 0) return jac_double(p);
        return JacPoint{};
    }
    U256 h = fp_sub(u2, u1);
    U256 r = fp_sub(s2, s1);
    U256 h2 = fp_sqr(h);
    U256 h3 = fp_mul(h, h2);
    U256 v = fp_mul(u1, h2);
    U256 x3 = fp_sub(fp_sub(fp_sqr(r), h3), fp_add(v, v));
    U256 y3 = fp_sub(fp_mul(r, fp_sub(v, x3)), fp_mul(s1, h3));
    U256 z3 = fp_mul(fp_mul(p.z, q.z), h);
    return {x3, y3, z3, false};
}

P256Point jac_to_affine(const JacPoint& p) {
    P256Point out{};
    if (p.inf || u256_is_zero(p.z)) {
        out.infinity = true;
        return out;
    }
    U256 zi = fp_inv(p.z);
    U256 zi2 = fp_sqr(zi);
    U256 zi3 = fp_mul(zi2, zi);
    out.x = u256_to_be(fp_mul(p.x, zi2));
    out.y = u256_to_be(fp_mul(p.y, zi3));
    out.infinity = false;
    return out;
}

JacPoint affine_to_jac(const P256Point& p) {
    if (p.infinity) return JacPoint{};
    JacPoint j{};
    j.x = u256_from_be(p.x.data());
    j.y = u256_from_be(p.y.data());
    j.z.w[0] = 1;
    j.inf = false;
    return j;
}

P256Point p256_negate(const P256Point& p) {
    if (p.infinity) return p;
    P256Point r = p;
    U256 y = u256_from_be(p.y.data());
    if (!u256_is_zero(y)) {
        U256 ny{};
        u256_sub_raw(kP256P, y, ny);
        r.y = u256_to_be(ny);
    }
    return r;
}

U256 random_scalar_mod_n(const uint8_t* fixed_32) {
    U256 v{};
    for (int attempt = 0; attempt < 16; ++attempt) {
        uint8_t buf[32]{};
        if (fixed_32 && attempt == 0) {
            std::memcpy(buf, fixed_32, 32);
        } else {
            fill_secure_random(buf, 32);
        }
        v = u256_from_be(buf);
        while (u256_cmp(v, kP256N) >= 0) {
            u256_sub_raw(v, kP256N, v);
        }
        if (!u256_is_zero(v) && !(v.w[0] == 1 && v.w[1] == 0 && v.w[2] == 0 && v.w[3] == 0 &&
                                 v.w[4] == 0 && v.w[5] == 0 && v.w[6] == 0 && v.w[7] == 0)) {
            return v;
        }
    }
    v.w[0] = 2;
    return v;
}

} // namespace

bool p256_point_is_on_curve(const P256Point& pt) {
    if (pt.infinity) return false;
    U256 x = u256_from_be(pt.x.data());
    U256 y = u256_from_be(pt.y.data());
    if (u256_cmp(x, kP256P) >= 0 || u256_cmp(y, kP256P) >= 0) return false;
    U256 lhs = fp_sqr(y);
    U256 x2 = fp_sqr(x);
    U256 x3 = fp_mul(x2, x);
    U256 three_x = fp_add(fp_add(x, x), x);
    U256 rhs = fp_add(fp_sub(x3, three_x), kP256B);
    return u256_cmp(lhs, rhs) == 0;
}

P256Point p256_point_add(const P256Point& a, const P256Point& b) {
    return jac_to_affine(jac_add(affine_to_jac(a), affine_to_jac(b)));
}

P256Point p256_scalar_mul(const std::array<uint8_t, 32>& scalar_be, const P256Point& base) {
    if (base.infinity) return P256Point{};
    U256 k = u256_from_be(scalar_be.data());
    JacPoint acc{};
    JacPoint cur = affine_to_jac(base);
    for (int limb = 0; limb < 8; ++limb) {
        uint32_t word = k.w[limb];
        for (int bit = 0; bit < 32; ++bit) {
            if ((word >> bit) & 1u) acc = jac_add(acc, cur);
            cur = jac_double(cur);
        }
    }
    return jac_to_affine(acc);
}

P256Point p256_scalar_mul_base(const std::array<uint8_t, 32>& scalar_be) {
    P256Point g{};
    g.x = u256_to_be(kP256Gx);
    g.y = u256_to_be(kP256Gy);
    g.infinity = false;
    return p256_scalar_mul(scalar_be, g);
}

bool p256_decompress_x(const std::array<uint8_t, 32>& x_be, bool odd_y, P256Point& out) {
    U256 x = u256_from_be(x_be.data());
    if (u256_cmp(x, kP256P) >= 0) return false;
    U256 x2 = fp_sqr(x);
    U256 x3 = fp_mul(x2, x);
    U256 three_x = fp_add(fp_add(x, x), x);
    U256 rhs = fp_add(fp_sub(x3, three_x), kP256B);
    U256 y = fp_pow(rhs, kP256PPlus1Div4);
    if (u256_cmp(fp_sqr(y), rhs) != 0) return false;
    bool is_odd = ((y.w[0] & 1u) != 0);
    if (is_odd != odd_y) {
        u256_sub_raw(kP256P, y, y);
    }
    out.x = x_be;
    out.y = u256_to_be(y);
    out.infinity = false;
    return p256_point_is_on_curve(out);
}

bool sae_derive_pwe_hunt_and_peck(const std::string& passphrase,
                                  const uint8_t mac_a[6], const uint8_t mac_b[6],
                                  P256Point& out_pwe) {
    if (passphrase.empty() || !mac_a || !mac_b) return false;
    // IEEE 802.11-2020 12.4.4.2.2: addr_order = max(MAC_A, MAC_B) || min(MAC_A, MAC_B)
    uint8_t addrs[12]{};
    if (std::memcmp(mac_a, mac_b, 6) >= 0) {
        std::memcpy(addrs, mac_a, 6);
        std::memcpy(addrs + 6, mac_b, 6);
    } else {
        std::memcpy(addrs, mac_b, 6);
        std::memcpy(addrs + 6, mac_a, 6);
    }

    for (uint8_t counter = 1; counter <= 40; ++counter) {
        std::vector<uint8_t> msg(passphrase.begin(), passphrase.end());
        msg.push_back(counter);
        auto pwd_seed = hmac_sha256(addrs, 12, msg.data(), msg.size());
        std::array<uint8_t, 32> x_cand{};
        ieee80211_kdf_sha256(pwd_seed.data(), pwd_seed.size(),
                             "SAE Hunting and Pecking",
                             reinterpret_cast<const uint8_t*>("\x00\x13"), 2,
                             x_cand.data(), 32);
        P256Point cand{};
        bool odd_y = (pwd_seed[31] & 1u) != 0;
        if (p256_decompress_x(x_cand, odd_y, cand)) {
            out_pwe = cand;
            return true;
        }
    }
    return false;
}

bool sae_derive_pwe_h2e(const std::string& passphrase, const std::string& ssid,
                        P256Point& out_pwe) {
    if (passphrase.empty()) return false;
    // Simplified RFC 9380 / IEEE 802.11-2020 Hash-to-Element on P-256:
    // PT = H(passphrase, ssid) mapped deterministically to curve point via two independent try-and-increment points summed
    auto pt_seed = hmac_sha256(reinterpret_cast<const uint8_t*>(ssid.data()), ssid.size(),
                               reinterpret_cast<const uint8_t*>(passphrase.data()), passphrase.size());
    P256Point p1{}, p2{};
    bool ok1 = false, ok2 = false;
    for (uint8_t c = 1; c <= 64 && (!ok1 || !ok2); ++c) {
        uint8_t tag[34]{};
        std::memcpy(tag, pt_seed.data(), 32);
        tag[32] = c;
        tag[33] = ok1 ? 2 : 1;
        auto h = sha256(tag, sizeof(tag));
        P256Point cand{};
        if (p256_decompress_x(h, (h[31] & 1u) != 0, cand)) {
            if (!ok1) { p1 = cand; ok1 = true; }
            else { p2 = cand; ok2 = true; }
        }
    }
    if (!ok1 || !ok2) return false;
    out_pwe = p256_point_add(p1, p2);
    return p256_point_is_on_curve(out_pwe);
}

bool sae_generate_commit(SaePeerState& st,
                         const uint8_t own_mac[6], const uint8_t peer_mac[6],
                         const std::string& passphrase, const std::string& ssid,
                         bool use_h2e,
                         const uint8_t* fixed_rand,
                         const uint8_t* fixed_mask) {
    st = SaePeerState{};
    std::memcpy(st.own_mac, own_mac, 6);
    std::memcpy(st.peer_mac, peer_mac, 6);

    bool ok_pwe = use_h2e
        ? sae_derive_pwe_h2e(passphrase, ssid, st.pwe)
        : sae_derive_pwe_hunt_and_peck(passphrase, own_mac, peer_mac, st.pwe);
    if (!ok_pwe) return false;

    U256 r = random_scalar_mod_n(fixed_rand);
    U256 m = random_scalar_mod_n(fixed_mask);
    U256 scalar = mod_add(r, m, kP256N);
    if (u256_is_zero(scalar)) return false;

    st.rand_val = u256_to_be(r);
    st.mask_val = u256_to_be(m);
    st.own_commit.group_id = 19;
    st.own_commit.scalar = u256_to_be(scalar);
    // Element = -mask * PWE = negate(mask * PWE)
    st.own_commit.element = p256_negate(p256_scalar_mul(st.mask_val, st.pwe));
    if (!p256_point_is_on_curve(st.own_commit.element)) return false;
    st.commit_ready = true;
    return true;
}

bool sae_process_peer_commit(SaePeerState& st, const SaeCommitMsg& peer_commit) {
    if (!st.commit_ready || peer_commit.group_id != 19) return false;
    if (!p256_point_is_on_curve(peer_commit.element)) return false;
    U256 peer_s = u256_from_be(peer_commit.scalar.data());
    if (u256_is_zero(peer_s) || u256_cmp(peer_s, kP256N) >= 0) return false;
    // Reject reflection attacks (peer commit identical to own commit)
    if (constant_time_equal(peer_commit.scalar.data(), st.own_commit.scalar.data(), 32) &&
        constant_time_equal(peer_commit.element.x.data(), st.own_commit.element.x.data(), 32)) {
        return false;
    }

    st.peer_commit = peer_commit;

    // Shared secret K = rand * (peer_scalar * PWE + peer_element)
    P256Point sp = p256_scalar_mul(peer_commit.scalar, st.pwe);
    P256Point sum_pt = p256_point_add(sp, peer_commit.element);
    P256Point k_pt = p256_scalar_mul(st.rand_val, sum_pt);
    if (k_pt.infinity || !p256_point_is_on_curve(k_pt)) return false;

    // keyseed = HMAC-SHA256(0^32, K.x)
    uint8_t zero_key[32]{};
    auto keyseed = hmac_sha256(zero_key, 32, k_pt.x.data(), 32);

    // Context = (own_scalar + peer_scalar) mod n
    U256 own_s = u256_from_be(st.own_commit.scalar.data());
    U256 ctx_u = mod_add(own_s, peer_s, kP256N);
    auto ctx_be = u256_to_be(ctx_u);

    uint8_t kck_pmk[64]{};
    ieee80211_kdf_sha256(keyseed.data(), keyseed.size(),
                         "SAE KCK and PMK",
                         ctx_be.data(), ctx_be.size(),
                         kck_pmk, sizeof(kck_pmk));
    std::memcpy(st.kck.data(), kck_pmk, 32);
    std::memcpy(st.pmk.data(), kck_pmk + 32, 32);
    std::memcpy(st.pmkid.data(), ctx_be.data(), 16);
    secure_zero(kck_pmk, sizeof(kck_pmk));
    st.keys_derived = true;
    return true;
}

SaeConfirmMsg sae_compute_confirm(const SaePeerState& st, uint16_t send_confirm) {
    SaeConfirmMsg msg{};
    msg.send_confirm = send_confirm;
    if (!st.keys_derived) return msg;

    std::vector<uint8_t> buf;
    buf.reserve(2 + 32 * 6);
    buf.push_back(static_cast<uint8_t>(send_confirm & 0xFFu));
    buf.push_back(static_cast<uint8_t>((send_confirm >> 8) & 0xFFu));
    auto append32 = [&](const std::array<uint8_t, 32>& a) {
        buf.insert(buf.end(), a.begin(), a.end());
    };
    append32(st.own_commit.scalar);
    append32(st.own_commit.element.x);
    append32(st.own_commit.element.y);
    append32(st.peer_commit.scalar);
    append32(st.peer_commit.element.x);
    append32(st.peer_commit.element.y);

    msg.confirm = hmac_sha256(st.kck.data(), st.kck.size(), buf.data(), buf.size());
    return msg;
}

bool sae_verify_peer_confirm(const SaePeerState& st, const SaeConfirmMsg& peer_confirm) {
    if (!st.keys_derived) return false;
    std::vector<uint8_t> buf;
    buf.reserve(2 + 32 * 6);
    buf.push_back(static_cast<uint8_t>(peer_confirm.send_confirm & 0xFFu));
    buf.push_back(static_cast<uint8_t>((peer_confirm.send_confirm >> 8) & 0xFFu));
    auto append32 = [&](const std::array<uint8_t, 32>& a) {
        buf.insert(buf.end(), a.begin(), a.end());
    };
    // Peer hashed (send_confirm || peer_commit || own_commit)
    append32(st.peer_commit.scalar);
    append32(st.peer_commit.element.x);
    append32(st.peer_commit.element.y);
    append32(st.own_commit.scalar);
    append32(st.own_commit.element.x);
    append32(st.own_commit.element.y);

    auto expected = hmac_sha256(st.kck.data(), st.kck.size(), buf.data(), buf.size());
    return constant_time_equal(expected.data(), peer_confirm.confirm.data(), 32);
}

std::array<uint8_t, 16> compute_pmkid_wpa2(const std::array<uint8_t, 32>& pmk,
                                           const uint8_t aa[6], const uint8_t spa[6]) {
    uint8_t msg[20]{};
    std::memcpy(msg, "PMK Name", 8);
    std::memcpy(msg + 8, aa, 6);
    std::memcpy(msg + 14, spa, 6);
    auto h = hmac_sha1(pmk.data(), pmk.size(), msg, sizeof(msg));
    std::array<uint8_t, 16> out{};
    std::memcpy(out.data(), h.data(), 16);
    return out;
}

} // namespace starnet::wifi
