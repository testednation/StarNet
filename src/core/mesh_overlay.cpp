#include "starnet/mesh_overlay.hpp"
#include "starnet/log.hpp"

#include <algorithm>
#include <cstring>
#include <random>

namespace starnet {

namespace {

// ============================================================================
// Pure-C++ RFC 7748 X25519 (Curve25519 Montgomery ladder, 16x16-bit limbs)
// ============================================================================
using Fe = int64_t[16];

void fe_set(Fe o, const Fe a) {
    for (int i = 0; i < 16; ++i) o[i] = a[i];
}

void fe_car(Fe o) {
    for (int i = 0; i < 16; ++i) {
        o[i] += (1LL << 16);
        int64_t c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

void fe_sel(Fe p, Fe q, int b) {
    int64_t c = ~(static_cast<int64_t>(b) - 1);
    for (int i = 0; i < 16; ++i) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

void fe_unpack(Fe o, const uint8_t n[32]) {
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(n[2 * i]) + (static_cast<int64_t>(n[2 * i + 1]) << 8);
    }
    o[15] &= 0x7FFF;
}

void fe_pack(uint8_t o[32], const Fe n) {
    Fe t, m;
    for (int i = 0; i < 16; ++i) t[i] = n[i];
    fe_car(t);
    fe_car(t);
    fe_car(t);
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xFFED;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xFFFF - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xFFFF;
        }
        m[15] = t[15] - 0x7FFF - ((m[14] >> 16) & 1);
        int b = static_cast<int>((m[15] >> 16) & 1);
        m[14] &= 0xFFFF;
        fe_sel(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<uint8_t>(t[i] & 0xFF);
        o[2 * i + 1] = static_cast<uint8_t>((t[i] >> 8) & 0xFF);
    }
}

void fe_add(Fe o, const Fe a, const Fe b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

void fe_sub(Fe o, const Fe a, const Fe b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

void fe_mul(Fe o, const Fe a, const Fe b) {
    int64_t t[31]{};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    fe_car(o);
    fe_car(o);
}

void fe_sq(Fe o, const Fe a) {
    fe_mul(o, a, a);
}

void fe_inv(Fe o, const Fe i) {
    Fe c;
    fe_set(c, i);
    for (int a = 253; a >= 0; --a) {
        fe_sq(c, c);
        if (a != 2 && a != 4) fe_mul(c, c, i);
    }
    fe_set(o, c);
}

// ============================================================================
// Pure-C++ RFC 8439 ChaCha20 + Poly1305 AEAD
// ============================================================================
inline uint32_t load_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline void store_le32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

inline void store_le64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFF);
}

inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

inline void qr(uint32_t& a, uint32_t& b, uint32_t& c, uint32_t& d) {
    a += b; d ^= a; d = rotl32(d, 16);
    c += d; b ^= c; b = rotl32(b, 12);
    a += b; d ^= a; d = rotl32(d, 8);
    c += d; b ^= c; b = rotl32(b, 7);
}

void chacha20_block(const Key32& key, uint32_t counter, const Nonce12& nonce, uint8_t out[64]) {
    uint32_t state[16] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
        load_le32(&key[0]),  load_le32(&key[4]),  load_le32(&key[8]),  load_le32(&key[12]),
        load_le32(&key[16]), load_le32(&key[20]), load_le32(&key[24]), load_le32(&key[28]),
        counter,
        load_le32(&nonce[0]), load_le32(&nonce[4]), load_le32(&nonce[8])
    };
    uint32_t w[16];
    std::memcpy(w, state, sizeof(w));
    for (int i = 0; i < 10; ++i) {
        qr(w[0], w[4], w[8],  w[12]);
        qr(w[1], w[5], w[9],  w[13]);
        qr(w[2], w[6], w[10], w[14]);
        qr(w[3], w[7], w[11], w[15]);
        qr(w[0], w[5], w[10], w[15]);
        qr(w[1], w[6], w[11], w[12]);
        qr(w[2], w[7], w[8],  w[13]);
        qr(w[3], w[4], w[9],  w[14]);
    }
    for (int i = 0; i < 16; ++i) store_le32(out + i * 4, w[i] + state[i]);
}

void chacha20_xor(const Key32& key, uint32_t counter, const Nonce12& nonce,
                  const uint8_t* in, uint8_t* out, size_t len) {
    uint8_t block[64];
    size_t off = 0;
    while (off < len) {
        chacha20_block(key, counter++, nonce, block);
        size_t chunk = std::min<size_t>(64, len - off);
        for (size_t i = 0; i < chunk; ++i) out[off + i] = static_cast<uint8_t>(in[off + i] ^ block[i]);
        off += chunk;
    }
}

class Poly1305 {
public:
    explicit Poly1305(const uint8_t key32[32]) {
        r0_ = (load_le32(key32 + 0)) & 0x3ffffffu;
        r1_ = (load_le32(key32 + 3) >> 2) & 0x3ffff03u;
        r2_ = (load_le32(key32 + 6) >> 4) & 0x3ffc0ffu;
        r3_ = (load_le32(key32 + 9) >> 6) & 0x3f03fffu;
        r4_ = (load_le32(key32 + 12) >> 8) & 0x00fffffu;
        s1_ = r1_ * 5; s2_ = r2_ * 5; s3_ = r3_ * 5; s4_ = r4_ * 5;
        pad0_ = load_le32(key32 + 16);
        pad1_ = load_le32(key32 + 20);
        pad2_ = load_le32(key32 + 24);
        pad3_ = load_le32(key32 + 28);
    }

    void update(const uint8_t* data, size_t len) {
        size_t i = 0;
        if (left_ > 0) {
            size_t want = std::min<size_t>(16 - left_, len);
            std::memcpy(buf_ + left_, data, want);
            left_ += want;
            i += want;
            if (left_ == 16) {
                block(buf_, false);
                left_ = 0;
            }
        }
        while (len - i >= 16) {
            block(data + i, false);
            i += 16;
        }
        if (i < len) {
            left_ = len - i;
            std::memcpy(buf_, data + i, left_);
        }
    }

    void pad16(size_t data_len) {
        size_t rem = data_len % 16;
        if (rem != 0) {
            uint8_t zeros[16]{};
            update(zeros, 16 - rem);
        }
    }

    Tag16 finish() {
        if (left_ > 0) {
            buf_[left_] = 1;
            for (size_t i = left_ + 1; i < 16; ++i) buf_[i] = 0;
            block(buf_, true);
        }

        uint32_t c;
        c = h1_ >> 26; h1_ &= 0x3ffffffu; h2_ += c;
        c = h2_ >> 26; h2_ &= 0x3ffffffu; h3_ += c;
        c = h3_ >> 26; h3_ &= 0x3ffffffu; h4_ += c;
        c = h4_ >> 26; h4_ &= 0x3ffffffu; h0_ += c * 5;
        c = h0_ >> 26; h0_ &= 0x3ffffffu; h1_ += c;

        uint32_t g0 = h0_ + 5; c = g0 >> 26; g0 &= 0x3ffffffu;
        uint32_t g1 = h1_ + c; c = g1 >> 26; g1 &= 0x3ffffffu;
        uint32_t g2 = h2_ + c; c = g2 >> 26; g2 &= 0x3ffffffu;
        uint32_t g3 = h3_ + c; c = g3 >> 26; g3 &= 0x3ffffffu;
        uint32_t g4 = h4_ + c - (1u << 26);

        uint32_t mask = (g4 >> 31) - 1u;
        g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
        mask = ~mask;
        h0_ = (h0_ & mask) | g0;
        h1_ = (h1_ & mask) | g1;
        h2_ = (h2_ & mask) | g2;
        h3_ = (h3_ & mask) | g3;
        h4_ = (h4_ & mask) | g4;

        h0_ = (h0_ | (h1_ << 26)) & 0xffffffffu;
        h1_ = ((h1_ >> 6) | (h2_ << 20)) & 0xffffffffu;
        h2_ = ((h2_ >> 12) | (h3_ << 14)) & 0xffffffffu;
        h3_ = ((h3_ >> 18) | (h4_ << 8)) & 0xffffffffu;

        uint64_t f;
        f = static_cast<uint64_t>(h0_) + pad0_;             h0_ = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h1_) + pad1_ + (f >> 32); h1_ = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h2_) + pad2_ + (f >> 32); h2_ = static_cast<uint32_t>(f);
        f = static_cast<uint64_t>(h3_) + pad3_ + (f >> 32); h3_ = static_cast<uint32_t>(f);

        Tag16 tag{};
        store_le32(&tag[0], h0_);
        store_le32(&tag[4], h1_);
        store_le32(&tag[8], h2_);
        store_le32(&tag[12], h3_);
        return tag;
    }

private:
    void block(const uint8_t m[16], bool is_final_partial) {
        uint32_t hibit = is_final_partial ? 0u : (1u << 24);
        h0_ += (load_le32(m + 0)) & 0x3ffffffu;
        h1_ += (load_le32(m + 3) >> 2) & 0x3ffffffu;
        h2_ += (load_le32(m + 6) >> 4) & 0x3ffffffu;
        h3_ += (load_le32(m + 9) >> 6) & 0x3ffffffu;
        h4_ += (load_le32(m + 12) >> 8) | hibit;

        uint64_t d0 = static_cast<uint64_t>(h0_) * r0_ + static_cast<uint64_t>(h1_) * s4_ +
                      static_cast<uint64_t>(h2_) * s3_ + static_cast<uint64_t>(h3_) * s2_ +
                      static_cast<uint64_t>(h4_) * s1_;
        uint64_t d1 = static_cast<uint64_t>(h0_) * r1_ + static_cast<uint64_t>(h1_) * r0_ +
                      static_cast<uint64_t>(h2_) * s4_ + static_cast<uint64_t>(h3_) * s3_ +
                      static_cast<uint64_t>(h4_) * s2_;
        uint64_t d2 = static_cast<uint64_t>(h0_) * r2_ + static_cast<uint64_t>(h1_) * r1_ +
                      static_cast<uint64_t>(h2_) * r0_ + static_cast<uint64_t>(h3_) * s4_ +
                      static_cast<uint64_t>(h4_) * s3_;
        uint64_t d3 = static_cast<uint64_t>(h0_) * r3_ + static_cast<uint64_t>(h1_) * r2_ +
                      static_cast<uint64_t>(h2_) * r1_ + static_cast<uint64_t>(h3_) * r0_ +
                      static_cast<uint64_t>(h4_) * s4_;
        uint64_t d4 = static_cast<uint64_t>(h0_) * r4_ + static_cast<uint64_t>(h1_) * r3_ +
                      static_cast<uint64_t>(h2_) * r2_ + static_cast<uint64_t>(h3_) * r1_ +
                      static_cast<uint64_t>(h4_) * r0_;

        uint32_t c;
        c = static_cast<uint32_t>(d0 >> 26); h0_ = static_cast<uint32_t>(d0) & 0x3ffffffu; d1 += c;
        c = static_cast<uint32_t>(d1 >> 26); h1_ = static_cast<uint32_t>(d1) & 0x3ffffffu; d2 += c;
        c = static_cast<uint32_t>(d2 >> 26); h2_ = static_cast<uint32_t>(d2) & 0x3ffffffu; d3 += c;
        c = static_cast<uint32_t>(d3 >> 26); h3_ = static_cast<uint32_t>(d3) & 0x3ffffffu; d4 += c;
        c = static_cast<uint32_t>(d4 >> 26); h4_ = static_cast<uint32_t>(d4) & 0x3ffffffu; h0_ += c * 5;
        c = h0_ >> 26; h0_ &= 0x3ffffffu; h1_ += c;
    }

    uint32_t r0_ = 0, r1_ = 0, r2_ = 0, r3_ = 0, r4_ = 0;
    uint32_t s1_ = 0, s2_ = 0, s3_ = 0, s4_ = 0;
    uint32_t pad0_ = 0, pad1_ = 0, pad2_ = 0, pad3_ = 0;
    uint32_t h0_ = 0, h1_ = 0, h2_ = 0, h3_ = 0, h4_ = 0;
    uint8_t buf_[16]{};
    size_t left_ = 0;
};

constexpr uint8_t kMeshMagic[4] = {'S', 'N', 'M', '1'};

} // namespace

MeshOverlay::MeshOverlay() {
    set_private_key(generate_private_key());
}

MeshOverlay::~MeshOverlay() {
    stop();
}

Key32 MeshOverlay::x25519_scalarmult(const Key32& scalar, const Key32& point) {
    uint8_t z[32];
    std::memcpy(z, scalar.data(), 32);
    z[0] &= 248;
    z[31] = static_cast<uint8_t>((z[31] & 127) | 64);

    Fe x{}, a{}, b{}, c{}, d{}, e{}, f{};
    fe_unpack(x, point.data());
    fe_set(b, x);
    a[0] = 1;
    d[0] = 1;
    Fe _121665{};
    _121665[0] = 0xDB41;
    _121665[1] = 1;

    for (int i = 254; i >= 0; --i) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        fe_sel(a, b, r);
        fe_sel(c, d, r);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_add(c, b, d);
        fe_sub(b, b, d);
        fe_sq(d, e);
        fe_sq(f, a);
        fe_mul(a, c, a);
        fe_mul(c, b, e);
        fe_add(e, a, c);
        fe_sub(a, a, c);
        fe_sq(b, a);
        fe_sub(c, d, f);
        fe_mul(a, c, _121665);
        fe_add(a, a, d);
        fe_mul(c, c, a);
        fe_mul(a, d, f);
        fe_mul(d, b, x);
        fe_sq(b, e);
        fe_sel(a, b, r);
        fe_sel(c, d, r);
    }

    fe_inv(c, c);
    fe_mul(a, a, c);
    Key32 out{};
    fe_pack(out.data(), a);
    return out;
}

Key32 MeshOverlay::x25519_public_from_private(const Key32& priv) {
    Key32 base{};
    base[0] = 9;
    return x25519_scalarmult(priv, base);
}

Key32 MeshOverlay::generate_private_key() {
    std::random_device rd;
    std::mt19937_64 gen((static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd()));
    Key32 k{};
    for (size_t i = 0; i < 32; ++i) k[i] = static_cast<uint8_t>(gen() & 0xFF);
    k[0] &= 248;
    k[31] = static_cast<uint8_t>((k[31] & 127) | 64);
    return k;
}

std::vector<uint8_t> MeshOverlay::chacha20_poly1305_encrypt(
    const Key32& key, const Nonce12& nonce,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t pt_len,
    Tag16& out_tag) {
    uint8_t poly_key[64];
    chacha20_block(key, 0, nonce, poly_key);

    std::vector<uint8_t> ct(pt_len);
    if (pt_len > 0) chacha20_xor(key, 1, nonce, plaintext, ct.data(), pt_len);

    Poly1305 poly(poly_key);
    if (aad && aad_len > 0) {
        poly.update(aad, aad_len);
        poly.pad16(aad_len);
    }
    if (pt_len > 0) {
        poly.update(ct.data(), pt_len);
        poly.pad16(pt_len);
    }
    uint8_t lens[16];
    store_le64(lens, aad_len);
    store_le64(lens + 8, pt_len);
    poly.update(lens, 16);
    out_tag = poly.finish();
    return ct;
}

std::optional<std::vector<uint8_t>> MeshOverlay::chacha20_poly1305_decrypt(
    const Key32& key, const Nonce12& nonce,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext, size_t ct_len,
    const Tag16& tag) {
    uint8_t poly_key[64];
    chacha20_block(key, 0, nonce, poly_key);

    Poly1305 poly(poly_key);
    if (aad && aad_len > 0) {
        poly.update(aad, aad_len);
        poly.pad16(aad_len);
    }
    if (ct_len > 0) {
        poly.update(ciphertext, ct_len);
        poly.pad16(ct_len);
    }
    uint8_t lens[16];
    store_le64(lens, aad_len);
    store_le64(lens + 8, ct_len);
    poly.update(lens, 16);
    Tag16 calc = poly.finish();

    uint8_t diff = 0;
    for (size_t i = 0; i < 16; ++i) diff |= static_cast<uint8_t>(calc[i] ^ tag[i]);
    if (diff != 0) return std::nullopt;

    std::vector<uint8_t> pt(ct_len);
    if (ct_len > 0) chacha20_xor(key, 1, nonce, ciphertext, pt.data(), ct_len);
    return pt;
}

Key32 MeshOverlay::hchacha20(const Key32& key, const uint8_t nonce16[16]) {
    uint32_t w[16] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u,
        load_le32(&key[0]),  load_le32(&key[4]),  load_le32(&key[8]),  load_le32(&key[12]),
        load_le32(&key[16]), load_le32(&key[20]), load_le32(&key[24]), load_le32(&key[28]),
        load_le32(&nonce16[0]), load_le32(&nonce16[4]), load_le32(&nonce16[8]), load_le32(&nonce16[12])
    };
    for (int i = 0; i < 10; ++i) {
        qr(w[0], w[4], w[8],  w[12]);
        qr(w[1], w[5], w[9],  w[13]);
        qr(w[2], w[6], w[10], w[14]);
        qr(w[3], w[7], w[11], w[15]);
        qr(w[0], w[5], w[10], w[15]);
        qr(w[1], w[6], w[11], w[12]);
        qr(w[2], w[7], w[8],  w[13]);
        qr(w[3], w[4], w[9],  w[14]);
    }
    Key32 out{};
    store_le32(&out[0],  w[0]);  store_le32(&out[4],  w[1]);
    store_le32(&out[8],  w[2]);  store_le32(&out[12], w[3]);
    store_le32(&out[16], w[12]); store_le32(&out[20], w[13]);
    store_le32(&out[24], w[14]); store_le32(&out[28], w[15]);
    return out;
}

std::vector<uint8_t> MeshOverlay::xchacha20_poly1305_encrypt(
    const Key32& key, const Nonce24& nonce,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* plaintext, size_t pt_len,
    Tag16& out_tag) {
    Key32 subkey = hchacha20(key, nonce.data());
    Nonce12 n12{};
    std::memcpy(n12.data() + 4, nonce.data() + 16, 8);
    return chacha20_poly1305_encrypt(subkey, n12, aad, aad_len, plaintext, pt_len, out_tag);
}

std::optional<std::vector<uint8_t>> MeshOverlay::xchacha20_poly1305_decrypt(
    const Key32& key, const Nonce24& nonce,
    const uint8_t* aad, size_t aad_len,
    const uint8_t* ciphertext, size_t ct_len,
    const Tag16& tag) {
    Key32 subkey = hchacha20(key, nonce.data());
    Nonce12 n12{};
    std::memcpy(n12.data() + 4, nonce.data() + 16, 8);
    return chacha20_poly1305_decrypt(subkey, n12, aad, aad_len, ciphertext, ct_len, tag);
}

std::vector<uint8_t> MeshOverlay::stun_build_binding_request(const uint8_t txid[12]) {
    // RFC 5389 20-byte Binding Request: Type=0x0001, Len=0x0000, Magic=0x2112A442, TxID[12]
    std::vector<uint8_t> pkt(20, 0);
    pkt[0] = 0x00; pkt[1] = 0x01;
    pkt[2] = 0x00; pkt[3] = 0x00;
    pkt[4] = 0x21; pkt[5] = 0x12; pkt[6] = 0xA4; pkt[7] = 0x42;
    if (txid) std::memcpy(pkt.data() + 8, txid, 12);
    return pkt;
}

StunResult MeshOverlay::stun_parse_binding_response(const uint8_t* data, size_t len, const uint8_t expected_txid[12]) {
    StunResult r;
    if (!data || len < 20) { r.error = "STUN response too short"; return r; }
    uint16_t mtype = static_cast<uint16_t>((data[0] << 8) | data[1]);
    uint16_t mlen  = static_cast<uint16_t>((data[2] << 8) | data[3]);
    if (mtype != 0x0101u) { r.error = "Not a STUN Binding Success Response"; return r; }
    if (data[4] != 0x21 || data[5] != 0x12 || data[6] != 0xA4 || data[7] != 0x42) {
        r.error = "Invalid STUN magic cookie";
        return r;
    }
    if (expected_txid && std::memcmp(data + 8, expected_txid, 12) != 0) {
        r.error = "STUN transaction ID mismatch";
        return r;
    }
    size_t end = std::min<size_t>(len, static_cast<size_t>(20) + mlen);
    size_t off = 20;
    while (off + 4 <= end) {
        uint16_t atype = static_cast<uint16_t>((data[off] << 8) | data[off + 1]);
        uint16_t alen  = static_cast<uint16_t>((data[off + 2] << 8) | data[off + 3]);
        off += 4;
        if (off + alen > end) break;
        if ((atype == 0x0020u /*XOR-MAPPED-ADDRESS*/ || atype == 0x0001u /*MAPPED-ADDRESS*/) &&
            alen >= 8 && data[off + 1] == 0x01u /*IPv4*/) {
            uint16_t port = static_cast<uint16_t>((data[off + 2] << 8) | data[off + 3]);
            uint32_t ip   = (static_cast<uint32_t>(data[off + 4]) << 24) |
                            (static_cast<uint32_t>(data[off + 5]) << 16) |
                            (static_cast<uint32_t>(data[off + 6]) << 8) |
                            static_cast<uint32_t>(data[off + 7]);
            if (atype == 0x0020u) {
                port ^= 0x2112u;
                ip   ^= 0x2112A442u;
            }
            r.ok = true;
            r.public_ip = ip;
            r.public_port = port;
            return r;
        }
        off += (static_cast<size_t>(alen) + 3u) & ~static_cast<size_t>(3u);
    }
    r.error = "No XOR-MAPPED-ADDRESS found in STUN response";
    return r;
}

StunResult MeshOverlay::discover_public_endpoint(const std::string& stun_ip, uint16_t stun_port,
                                                 uint16_t local_port, uint32_t timeout_ms) {
    StunResult r;
    r.server = stun_ip + ":" + std::to_string(stun_port);
    uint32_t dst_ip = 0;
    if (!parse_ipv4(stun_ip, dst_ip)) {
        r.error = "Invalid STUN server IPv4: " + stun_ip;
        return r;
    }
    UniqueSocket s = create_udp_socket(local_port, 0, false, true);
    if (!s.valid()) {
        r.error = "Unable to create UDP socket for STUN";
        return r;
    }
    set_socket_recv_timeout(s.get(), timeout_ms);

    uint8_t txid[12]{};
    auto rk = generate_private_key();
    std::memcpy(txid, rk.data(), 12);
    auto req = stun_build_binding_request(txid);

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(stun_port);
    dst.sin_addr.s_addr = htonl(dst_ip);
    if (sendto(s.get(), reinterpret_cast<const char*>(req.data()), static_cast<int>(req.size()), 0,
               reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) <= 0) {
        r.error = "STUN sendto failed";
        return r;
    }

    uint8_t buf[512]{};
    sockaddr_in from{};
    socklen_t flen = sizeof(from);
    auto n = recvfrom(s.get(), reinterpret_cast<char*>(buf), sizeof(buf), 0,
                      reinterpret_cast<sockaddr*>(&from), &flen);
    if (n <= 0) {
        r.error = "STUN request timed out";
        return r;
    }
    r = stun_parse_binding_response(buf, static_cast<size_t>(n), txid);
    r.server = stun_ip + ":" + std::to_string(stun_port);
    return r;
}

std::string MeshOverlay::build_upnp_add_port_mapping_soap(uint16_t ext_port, uint16_t int_port,
                                                          const std::string& local_ip,
                                                          const std::string& proto,
                                                          const std::string& desc) {
    return "<?xml version=\"1.0\"?>\r\n"
           "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
           "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">"
           "<s:Body>"
           "<u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">"
           "<NewRemoteHost></NewRemoteHost>"
           "<NewExternalPort>" + std::to_string(ext_port) + "</NewExternalPort>"
           "<NewProtocol>" + proto + "</NewProtocol>"
           "<NewInternalPort>" + std::to_string(int_port) + "</NewInternalPort>"
           "<NewInternalClient>" + local_ip + "</NewInternalClient>"
           "<NewEnabled>1</NewEnabled>"
           "<NewPortMappingDescription>" + desc + "</NewPortMappingDescription>"
           "<NewLeaseDuration>3600</NewLeaseDuration>"
           "</u:AddPortMapping>"
           "</s:Body></s:Envelope>";
}

bool MeshOverlay::upnp_request_port_mapping(uint16_t ext_port, uint16_t int_port,
                                            const std::string& local_ip,
                                            const std::string& proto,
                                            uint32_t timeout_ms) {
    // 1. SSDP M-SEARCH for InternetGatewayDevice / WANIPConnection
    UniqueSocket s = create_udp_socket(0, 0, false, true);
    if (!s.valid()) return false;
    set_socket_recv_timeout(s.get(), timeout_ms);
    const std::string msearch =
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 1\r\n"
        "ST: urn:schemas-upnp-org:service:WANIPConnection:1\r\n\r\n";
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(1900);
    uint32_t mcast = 0;
    parse_ipv4("239.255.255.250", mcast);
    dst.sin_addr.s_addr = htonl(mcast);
    if (sendto(s.get(), msearch.data(), static_cast<int>(msearch.size()), 0,
               reinterpret_cast<sockaddr*>(&dst), sizeof(dst)) <= 0) {
        return false;
    }

    char buf[2048]{};
    sockaddr_in from{};
    socklen_t flen = sizeof(from);
    auto n = recvfrom(s.get(), buf, sizeof(buf) - 1, 0, reinterpret_cast<sockaddr*>(&from), &flen);
    if (n <= 0) return false;
    std::string resp(buf, static_cast<size_t>(n));
    // Extract LOCATION: http://host:port/path
    auto loc_pos = resp.find("LOCATION:");
    if (loc_pos == std::string::npos) loc_pos = resp.find("Location:");
    if (loc_pos == std::string::npos) return false;
    auto url_start = resp.find("http://", loc_pos);
    if (url_start == std::string::npos) return false;
    auto url_end = resp.find_first_of("\r\n", url_start);
    std::string loc = resp.substr(url_start + 7, url_end == std::string::npos ? std::string::npos : (url_end - url_start - 7));
    auto slash = loc.find('/');
    std::string hostport = (slash == std::string::npos) ? loc : loc.substr(0, slash);
    std::string host = hostport;
    uint16_t port = 80;
    auto colon = hostport.find(':');
    if (colon != std::string::npos) {
        host = hostport.substr(0, colon);
        try { port = static_cast<uint16_t>(std::stoi(hostport.substr(colon + 1))); } catch (...) {}
    }
    uint32_t igd_ip = 0;
    if (!parse_ipv4(host, igd_ip)) return false;

    // 2. Fetch device XML to locate controlURL for WANIPConnection
    auto http_exchange = [&](const std::string& req_str, std::string& out_reply) -> bool {
        UniqueSocket tc(socket(AF_INET, SOCK_STREAM, IPPROTO_TCP));
        if (!tc.valid()) return false;
        set_socket_recv_timeout(tc.get(), timeout_ms);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        a.sin_addr.s_addr = htonl(igd_ip);
        if (connect(tc.get(), reinterpret_cast<sockaddr*>(&a), sizeof(a)) != 0) return false;
        if (send(tc.get(), req_str.data(), static_cast<int>(req_str.size()), 0) <= 0) return false;
        char rb[4096];
        for (;;) {
            auto rn = recv(tc.get(), rb, sizeof(rb), 0);
            if (rn <= 0) break;
            out_reply.append(rb, static_cast<size_t>(rn));
            if (out_reply.size() > 65536) break;
        }
        return !out_reply.empty();
    };

    std::string xml_path = (slash == std::string::npos) ? "/" : loc.substr(slash);
    std::string xml_resp;
    if (!http_exchange("GET " + xml_path + " HTTP/1.1\r\nHost: " + hostport + "\r\nConnection: close\r\n\r\n", xml_resp)) {
        return false;
    }
    auto svc_pos = xml_resp.find("WANIPConnection");
    if (svc_pos == std::string::npos) return false;
    auto cu1 = xml_resp.find("<controlURL>", svc_pos);
    auto cu2 = (cu1 != std::string::npos) ? xml_resp.find("</controlURL>", cu1) : std::string::npos;
    if (cu1 == std::string::npos || cu2 == std::string::npos) return false;
    std::string ctrl_url = xml_resp.substr(cu1 + 12, cu2 - (cu1 + 12));
    if (ctrl_url.empty() || ctrl_url[0] != '/') ctrl_url = "/" + ctrl_url;

    // 3. Send SOAP AddPortMapping request
    std::string soap = build_upnp_add_port_mapping_soap(ext_port, int_port, local_ip, proto);
    std::string post =
        "POST " + ctrl_url + " HTTP/1.1\r\n"
        "Host: " + hostport + "\r\n"
        "Content-Type: text/xml; charset=\"utf-8\"\r\n"
        "SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping\"\r\n"
        "Content-Length: " + std::to_string(soap.size()) + "\r\n"
        "Connection: close\r\n\r\n" + soap;
    std::string soap_resp;
    if (!http_exchange(post, soap_resp)) return false;
    return soap_resp.find("200 OK") != std::string::npos;
}

std::string MeshOverlay::key_to_hex(const Key32& k) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t b : k) {
        out.push_back(hex[(b >> 4) & 0xF]);
        out.push_back(hex[b & 0xF]);
    }
    return out;
}

std::optional<Key32> MeshOverlay::hex_to_key(const std::string& hex) {
    if (hex.size() != 64) return std::nullopt;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    Key32 out{};
    for (size_t i = 0; i < 32; ++i) {
        int hi = nibble(hex[i * 2]);
        int lo = nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

void MeshOverlay::set_private_key(const Key32& priv) {
    std::lock_guard<std::mutex> lk(mu_);
    priv_key_ = priv;
    pub_key_ = x25519_public_from_private(priv_key_);
    for (auto& p : peers_) {
        p.shared_secret = x25519_scalarmult(priv_key_, p.public_key);
    }
}

Key32 MeshOverlay::private_key() const {
    std::lock_guard<std::mutex> lk(mu_);
    return priv_key_;
}

Key32 MeshOverlay::public_key() const {
    std::lock_guard<std::mutex> lk(mu_);
    return pub_key_;
}

bool MeshOverlay::start(uint16_t port, FrameCallback on_frame) {
    if (running_.load()) return true;
    {
        std::lock_guard<std::mutex> lk(mu_);
        on_frame_ = std::move(on_frame);
    }
    sock_ = create_udp_socket(port, 0, true, false);
    if (!sock_.valid()) {
        log_warn("Mesh", "Failed to bind encrypted mesh UDP socket on port " + std::to_string(port));
        return false;
    }
    bound_port_.store(get_bound_port(sock_.get()));
    running_.store(true);
    worker_ = std::thread(&MeshOverlay::recv_loop, this);
    log_info("Mesh", "Encrypted X25519/ChaCha20-Poly1305 mesh listening on UDP " + std::to_string(bound_port_.load()));
    return true;
}

void MeshOverlay::stop() {
    enable_hole_punching(false);
    stop_tunnels();
    if (!running_.exchange(false)) return;
    if (worker_.joinable()) worker_.join();
    sock_.reset();
    bound_port_.store(0);
}

bool MeshOverlay::add_peer(const std::string& name, const std::string& endpoint_ip, uint16_t endpoint_port,
                           const std::string& pubkey_hex, uint32_t virtual_ip) {
    auto pk = hex_to_key(pubkey_hex);
    if (!pk.has_value() || name.empty() || endpoint_ip.empty()) return false;
    std::lock_guard<std::mutex> lk(mu_);
    peers_.erase(std::remove_if(peers_.begin(), peers_.end(),
                                [&](const MeshPeer& p) { return p.name == name; }),
                 peers_.end());
    MeshPeer peer;
    peer.name = name;
    peer.endpoint_ip = endpoint_ip;
    peer.endpoint_port = endpoint_port;
    peer.public_key = *pk;
    peer.shared_secret = x25519_scalarmult(priv_key_, peer.public_key);
    peer.virtual_ip = virtual_ip;
    peers_.push_back(std::move(peer));
    return true;
}

bool MeshOverlay::remove_peer(const std::string& name) {
    std::lock_guard<std::mutex> lk(mu_);
    size_t before = peers_.size();
    peers_.erase(std::remove_if(peers_.begin(), peers_.end(),
                                [&](const MeshPeer& p) { return p.name == name; }),
                 peers_.end());
    return peers_.size() != before;
}

std::vector<MeshPeer> MeshOverlay::list_peers() const {
    std::lock_guard<std::mutex> lk(mu_);
    return peers_;
}

void MeshOverlay::set_relay_peer(const std::string& relay_peer_name) {
    std::lock_guard<std::mutex> lk(mu_);
    relay_peer_ = relay_peer_name;
}

std::string MeshOverlay::relay_peer() const {
    std::lock_guard<std::mutex> lk(mu_);
    return relay_peer_;
}

bool MeshOverlay::send_frame(const std::string& peer_name, const uint8_t* payload, size_t len) {
    if (!sock_.valid() || !payload) return false;
    Key32 secret{};
    std::string ep_ip;
    uint16_t ep_port = 0;
    uint64_t ctr = 0;
    {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = std::find_if(peers_.begin(), peers_.end(),
                               [&](const MeshPeer& p) { return p.name == peer_name; });
        if (it == peers_.end()) return false;
        secret = it->shared_secret;
        ep_ip = it->endpoint_ip;
        ep_port = it->endpoint_port;
        ctr = tx_counter_++;
        it->tx_packets++;
    }

    uint32_t ip_host = 0;
    if (!parse_ipv4(ep_ip, ip_host)) return false;

    Nonce12 nonce{};
    store_le64(nonce.data() + 4, ctr);
    Tag16 tag{};
    auto ct = chacha20_poly1305_encrypt(secret, nonce, kMeshMagic, 4, payload, len, tag);

    std::vector<uint8_t> wire;
    wire.reserve(4 + 12 + ct.size() + 16);
    wire.insert(wire.end(), kMeshMagic, kMeshMagic + 4);
    wire.insert(wire.end(), nonce.begin(), nonce.end());
    wire.insert(wire.end(), ct.begin(), ct.end());
    wire.insert(wire.end(), tag.begin(), tag.end());

    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(ep_port);
    dst.sin_addr.s_addr = htonl(ip_host);
    auto sent = sendto(sock_.get(), reinterpret_cast<const char*>(wire.data()),
                       static_cast<int>(wire.size()), 0,
                       reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
    return sent == static_cast<decltype(sent)>(wire.size());
}

bool MeshOverlay::send_via_relay(const std::string& target_peer_name, const uint8_t* payload, size_t len) {
    if (!payload || len == 0) return false;
    std::string relay;
    Key32 target_pk{};
    {
        std::lock_guard<std::mutex> lk(mu_);
        relay = relay_peer_;
        if (relay.empty() || relay == target_peer_name) return false;
        auto it = std::find_if(peers_.begin(), peers_.end(),
                               [&](const MeshPeer& p) { return p.name == target_peer_name; });
        if (it == peers_.end()) return false;
        target_pk = it->public_key;
    }
    std::vector<uint8_t> frame;
    frame.reserve(4 + 32 + len);
    frame.push_back('S'); frame.push_back('N'); frame.push_back('C'); frame.push_back(0x02); // RELAY
    frame.insert(frame.end(), target_pk.begin(), target_pk.end());
    frame.insert(frame.end(), payload, payload + len);
    return send_frame(relay, frame.data(), frame.size());
}

bool MeshOverlay::send_keepalive_all() {
    auto plist = list_peers();
    if (plist.empty()) return false;
    const uint8_t ka[4] = {'S', 'N', 'C', 0x01}; // KEEPALIVE
    bool any = false;
    for (const auto& p : plist) {
        if (send_frame(p.name, ka, sizeof(ka))) any = true;
    }
    return any;
}

void MeshOverlay::enable_hole_punching(bool enable, uint32_t interval_ms) {
    if (!enable) {
        punch_running_.store(false);
        if (punch_thread_.joinable()) punch_thread_.join();
        return;
    }
    punch_interval_ms_ = std::max<uint32_t>(1000, interval_ms);
    if (punch_running_.exchange(true)) return;
    punch_thread_ = std::thread([this]() {
        while (punch_running_.load() && running_.load()) {
            send_keepalive_all();
            for (uint32_t waited = 0; waited < punch_interval_ms_ && punch_running_.load() && running_.load(); waited += 200) {
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
        }
    });
}

void MeshOverlay::pump_stream_to_mesh(uint32_t stream_id, std::shared_ptr<ActiveStream> st) {
    uint8_t buf[1200];
    while (running_.load() && !st->closed.load()) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(st->sock, &rfds);
        timeval tv{0, 200000};
        int ready = select(static_cast<int>(st->sock) + 1, &rfds, nullptr, nullptr, &tv);
        if (ready < 0) break;
        if (ready == 0) continue;
#ifdef _WIN32
        int n = recv(st->sock, reinterpret_cast<char*>(buf), sizeof(buf), 0);
#else
        ssize_t n = recv(st->sock, reinterpret_cast<char*>(buf), sizeof(buf), 0);
#endif
        if (n <= 0) break;
        std::vector<uint8_t> pkt(8 + static_cast<size_t>(n));
        pkt[0] = 'S'; pkt[1] = 'N'; pkt[2] = 'C'; pkt[3] = 0x11; // TCP_DATA
        store_le32(pkt.data() + 4, stream_id);
        std::memcpy(pkt.data() + 8, buf, static_cast<size_t>(n));
        send_frame(st->peer_name, pkt.data(), pkt.size());
    }
    if (!st->closed.exchange(true)) {
        uint8_t fin[8] = {'S', 'N', 'C', 0x12, 0, 0, 0, 0}; // TCP_CLOSE
        store_le32(fin + 4, stream_id);
        send_frame(st->peer_name, fin, sizeof(fin));
        UniqueSocket closer(st->sock);
        st->sock = STARNET_INVALID_SOCKET;
    }
    std::lock_guard<std::mutex> lk(streams_mu_);
    streams_.erase(std::remove_if(streams_.begin(), streams_.end(),
                                  [&](const auto& kv) { return kv.first == stream_id; }),
                   streams_.end());
}

void MeshOverlay::tunnel_accept_loop(UniqueSocket listener, std::string peer_name,
                                     std::string remote_host, uint16_t remote_port, bool socks5_mode) {
    while (tunnels_running_.load() && running_.load()) {
        starnet_socket_t lfd = listener.get();
        if (lfd == STARNET_INVALID_SOCKET) break;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        timeval tv{0, 200000};
        if (select(static_cast<int>(lfd) + 1, &rfds, nullptr, nullptr, &tv) <= 0) continue;

        sockaddr_storage peer{};
#ifdef _WIN32
        int plen = sizeof(peer);
#else
        socklen_t plen = sizeof(peer);
#endif
        starnet_socket_t cfd = accept(lfd, reinterpret_cast<sockaddr*>(&peer), &plen);
        if (cfd == STARNET_INVALID_SOCKET) continue;

        std::string target_host = remote_host;
        uint16_t target_port = remote_port;

        if (socks5_mode) {
            set_socket_recv_timeout(cfd, 5000);
            uint8_t greeting[2]{};
            if (!recv_exact(cfd, greeting, 2) || greeting[0] != 0x05) {
                UniqueSocket drop(cfd);
                continue;
            }
            std::vector<uint8_t> methods(greeting[1]);
            if (greeting[1] > 0 && !recv_exact(cfd, methods.data(), methods.size())) {
                UniqueSocket drop(cfd);
                continue;
            }
            const uint8_t auth_ok[2] = {0x05, 0x00}; // No auth
            if (!send_all(cfd, auth_ok, 2)) {
                UniqueSocket drop(cfd);
                continue;
            }
            uint8_t req_hdr[4]{};
            if (!recv_exact(cfd, req_hdr, 4) || req_hdr[0] != 0x05 || req_hdr[1] != 0x01) {
                UniqueSocket drop(cfd);
                continue;
            }
            if (req_hdr[3] == 0x01) { // IPv4
                uint8_t ip4[4]{};
                if (!recv_exact(cfd, ip4, 4)) { UniqueSocket drop(cfd); continue; }
                target_host = format_ipv4(starnet_ipv4_make(ip4[0], ip4[1], ip4[2], ip4[3]));
            } else if (req_hdr[3] == 0x03) { // Domain name
                uint8_t dlen = 0;
                if (!recv_exact(cfd, &dlen, 1) || dlen == 0) { UniqueSocket drop(cfd); continue; }
                std::string dom(dlen, '\0');
                if (!recv_exact(cfd, dom.data(), dlen)) { UniqueSocket drop(cfd); continue; }
                target_host = dom;
            } else {
                UniqueSocket drop(cfd);
                continue;
            }
            uint8_t pbuf[2]{};
            if (!recv_exact(cfd, pbuf, 2)) { UniqueSocket drop(cfd); continue; }
            target_port = static_cast<uint16_t>((static_cast<uint16_t>(pbuf[0]) << 8) | pbuf[1]);
            const uint8_t rep[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
            if (!send_all(cfd, rep, sizeof(rep))) { UniqueSocket drop(cfd); continue; }
        }

        uint32_t sid = next_stream_id_.fetch_add(1);
        auto st = std::make_shared<ActiveStream>();
        st->peer_name = peer_name;
        st->sock = cfd;
        {
            std::lock_guard<std::mutex> lk(streams_mu_);
            streams_.push_back({sid, st});
        }
        // Send TCP_OPEN to remote mesh peer
        std::string h_trunc = target_host.substr(0, 200);
        std::vector<uint8_t> open_pkt(11 + h_trunc.size());
        open_pkt[0] = 'S'; open_pkt[1] = 'N'; open_pkt[2] = 'C'; open_pkt[3] = 0x10; // TCP_OPEN
        store_le32(open_pkt.data() + 4, sid);
        open_pkt[8] = static_cast<uint8_t>((target_port >> 8) & 0xFF);
        open_pkt[9] = static_cast<uint8_t>(target_port & 0xFF);
        open_pkt[10] = static_cast<uint8_t>(h_trunc.size());
        std::memcpy(open_pkt.data() + 11, h_trunc.data(), h_trunc.size());
        send_frame(peer_name, open_pkt.data(), open_pkt.size());

        std::thread(&MeshOverlay::pump_stream_to_mesh, this, sid, st).detach();
    }
}

uint16_t MeshOverlay::start_tcp_tunnel(uint16_t local_port, const std::string& peer_name,
                                       const std::string& remote_host, uint16_t remote_port) {
    if (!running_.load() || peer_name.empty() || remote_host.empty() || remote_port == 0) return 0;
    auto listener = create_tcp_listener(local_port, starnet_ipv4_make(127, 0, 0, 1));
    if (!listener.valid()) return 0;
    uint16_t bp = get_bound_port(listener.get());
    tunnels_running_.store(true);
    std::lock_guard<std::mutex> lk(streams_mu_);
    tunnel_threads_.emplace_back(&MeshOverlay::tunnel_accept_loop, this,
                                 std::move(listener), peer_name, remote_host, remote_port, false);
    return bp;
}

uint16_t MeshOverlay::start_socks5_exit(uint16_t local_port, const std::string& exit_peer_name) {
    if (!running_.load() || exit_peer_name.empty()) return 0;
    auto listener = create_tcp_listener(local_port, starnet_ipv4_make(127, 0, 0, 1));
    if (!listener.valid()) return 0;
    uint16_t bp = get_bound_port(listener.get());
    tunnels_running_.store(true);
    std::lock_guard<std::mutex> lk(streams_mu_);
    tunnel_threads_.emplace_back(&MeshOverlay::tunnel_accept_loop, this,
                                 std::move(listener), exit_peer_name, std::string{}, uint16_t(0), true);
    return bp;
}

void MeshOverlay::stop_tunnels() {
    tunnels_running_.store(false);
    std::vector<std::thread> to_join;
    {
        std::lock_guard<std::mutex> lk(streams_mu_);
        to_join.swap(tunnel_threads_);
        for (auto& [sid, st] : streams_) {
            if (!st->closed.exchange(true) && st->sock != STARNET_INVALID_SOCKET) {
                UniqueSocket closer(st->sock);
                st->sock = STARNET_INVALID_SOCKET;
            }
        }
        streams_.clear();
    }
    for (auto& t : to_join) {
        if (t.joinable()) t.join();
    }
}

size_t MeshOverlay::active_tunnel_count() const {
    std::lock_guard<std::mutex> lk(streams_mu_);
    return tunnel_threads_.size();
}

void MeshOverlay::handle_control_frame(const std::string& peer_name, const uint8_t* data, size_t len) {
    if (!data || len < 4) return;
    uint8_t cmd = data[3];
    if (cmd == 0x01) {
        // KEEPALIVE (endpoint already refreshed in recv_loop)
        return;
    }
    if (cmd == 0x02 && len > 36) {
        // RELAY: forward payload to peer matching target public key
        Key32 target_pk{};
        std::memcpy(target_pk.data(), data + 4, 32);
        std::string target_name;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (const auto& p : peers_) {
                if (p.public_key == target_pk) {
                    target_name = p.name;
                    break;
                }
            }
        }
        if (!target_name.empty()) {
            send_frame(target_name, data + 36, len - 36);
        }
        return;
    }
    if (cmd == 0x10 && len >= 11) {
        // TCP_OPEN: open outbound TCP connection and start pumping replies back over Mesh
        uint32_t sid = load_le32(data + 4);
        uint16_t rport = static_cast<uint16_t>((static_cast<uint16_t>(data[8]) << 8) | data[9]);
        uint8_t hlen = data[10];
        if (static_cast<size_t>(11) + hlen > len || hlen == 0 || rport == 0) return;
        std::string rhost(reinterpret_cast<const char*>(data + 11), hlen);
        auto out_sock = tcp_connect(rhost, rport, 3000);
        if (!out_sock.valid()) {
            uint8_t fin[8] = {'S', 'N', 'C', 0x12, 0, 0, 0, 0};
            store_le32(fin + 4, sid);
            send_frame(peer_name, fin, sizeof(fin));
            return;
        }
        auto st = std::make_shared<ActiveStream>();
        st->peer_name = peer_name;
        st->sock = out_sock.release();
        {
            std::lock_guard<std::mutex> lk(streams_mu_);
            streams_.push_back({sid, st});
        }
        std::thread(&MeshOverlay::pump_stream_to_mesh, this, sid, st).detach();
        return;
    }
    if (cmd == 0x11 && len > 8) {
        // TCP_DATA
        uint32_t sid = load_le32(data + 4);
        std::shared_ptr<ActiveStream> st;
        {
            std::lock_guard<std::mutex> lk(streams_mu_);
            for (const auto& kv : streams_) {
                if (kv.first == sid) { st = kv.second; break; }
            }
        }
        if (st && !st->closed.load() && st->sock != STARNET_INVALID_SOCKET) {
            send_all(st->sock, data + 8, len - 8);
        }
        return;
    }
    if (cmd == 0x12 && len >= 8) {
        // TCP_CLOSE
        uint32_t sid = load_le32(data + 4);
        std::shared_ptr<ActiveStream> st;
        {
            std::lock_guard<std::mutex> lk(streams_mu_);
            for (auto it = streams_.begin(); it != streams_.end(); ++it) {
                if (it->first == sid) {
                    st = it->second;
                    streams_.erase(it);
                    break;
                }
            }
        }
        if (st && !st->closed.exchange(true) && st->sock != STARNET_INVALID_SOCKET) {
            UniqueSocket closer(st->sock);
            st->sock = STARNET_INVALID_SOCKET;
        }
    }
}

void MeshOverlay::recv_loop() {
    std::vector<uint8_t> buf(4096);
    while (running_.load()) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sock_.get(), &rfds);
        timeval tv{0, 150000};
        int ready = select(static_cast<int>(sock_.get()) + 1, &rfds, nullptr, nullptr, &tv);
        if (ready <= 0) continue;

        sockaddr_in from{};
        socklen_t flen = sizeof(from);
        auto n = recvfrom(sock_.get(), reinterpret_cast<char*>(buf.data()),
                          static_cast<int>(buf.size()), 0,
                          reinterpret_cast<sockaddr*>(&from), &flen);
        if (n < 32) continue;
        if (std::memcmp(buf.data(), kMeshMagic, 4) != 0) continue;

        Nonce12 nonce{};
        std::memcpy(nonce.data(), buf.data() + 4, 12);
        size_t ct_len = static_cast<size_t>(n) - 4 - 12 - 16;
        Tag16 tag{};
        std::memcpy(tag.data(), buf.data() + 16 + ct_len, 16);

        std::string matched_name;
        std::vector<uint8_t> plaintext;
        FrameCallback cb;
        {
            std::lock_guard<std::mutex> lk(mu_);
            for (auto& p : peers_) {
                auto pt = chacha20_poly1305_decrypt(p.shared_secret, nonce, kMeshMagic, 4,
                                                    buf.data() + 16, ct_len, tag);
                if (pt.has_value()) {
                    p.rx_packets++;
                    p.last_seen = std::chrono::steady_clock::now();
                    // Refresh live NAT-mapped endpoint dynamically (hole-punching roaming!)
                    std::string src_ip = format_ipv4(ntohl(from.sin_addr.s_addr));
                    uint16_t src_port = ntohs(from.sin_port);
                    if (!src_ip.empty() && src_port != 0) {
                        p.endpoint_ip = src_ip;
                        p.endpoint_port = src_port;
                    }
                    matched_name = p.name;
                    plaintext = std::move(*pt);
                    cb = on_frame_;
                    break;
                }
            }
        }
        if (!matched_name.empty()) {
            if (plaintext.size() >= 4 && plaintext[0] == 'S' && plaintext[1] == 'N' && plaintext[2] == 'C') {
                handle_control_frame(matched_name, plaintext.data(), plaintext.size());
            } else if (cb) {
                cb(matched_name, plaintext);
            }
        }
    }
}

} // namespace starnet
