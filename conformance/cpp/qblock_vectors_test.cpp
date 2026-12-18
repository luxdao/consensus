// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.
//
// Standalone C++17 LP-4015 Q-Block conformance verifier.
//
// Zero external library dependencies: implements FIPS 202 (Keccak-f[1600],
// SHA3-256, SHA3-384, SHAKE128, SHAKE256), NIST SP 800-185 (cSHAKE256,
// TupleHash256), unmodified FIPS 204 ML-DSA-65 Verify (Algorithm 3 & 8),
// LP-4015 Q-Block wire codec & TranscriptHash("QUASAR-Q-BLOCK-V1"), Z-Chain
// EpochCommitment SHA3-384 root, and explicit rejection of individual
// validator signatures inside Q-Blocks.
//
// Build & run from repo root:
//   g++ -std=c++17 -O2 -Wall -Wextra conformance/cpp/qblock_vectors_test.cpp -o /tmp/qblock_vectors_test
//   /tmp/qblock_vectors_test conformance/qblock_lp4015_vectors.json

#include <algorithm>
#include <array>
#include <cassert>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

// ============================================================================
// Minimal self-contained JSON parser (for conformance vector file only)
// ============================================================================

struct JsonValue {
    enum Type { Null, Bool, Int, String, Array, Object } type = Null;
    bool b = false;
    int64_t i = 0;
    std::string s;
    std::vector<JsonValue> arr;
    std::map<std::string, JsonValue> obj;

    bool has(const std::string& k) const { return type == Object && obj.count(k) > 0; }
    const JsonValue& at(const std::string& k) const {
        if (type != Object || !obj.count(k)) throw std::runtime_error("missing JSON key: " + k);
        return obj.at(k);
    }
};

struct JsonParser {
    const std::string& src;
    size_t pos = 0;

    void skip_ws() {
        while (pos < src.size() && std::isspace(static_cast<unsigned char>(src[pos]))) pos++;
    }
    char peek() {
        skip_ws();
        if (pos >= src.size()) throw std::runtime_error("unexpected EOF in JSON");
        return src[pos];
    }
    char get() {
        skip_ws();
        if (pos >= src.size()) throw std::runtime_error("unexpected EOF in JSON");
        return src[pos++];
    }
    std::string parse_string() {
        if (get() != '"') throw std::runtime_error("expected '\"'");
        std::string out;
        while (pos < src.size()) {
            char c = src[pos++];
            if (c == '"') return out;
            if (c == '\\') {
                if (pos >= src.size()) throw std::runtime_error("bad escape");
                char e = src[pos++];
                switch (e) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    default: throw std::runtime_error("unsupported JSON escape");
                }
            } else {
                out.push_back(c);
            }
        }
        throw std::runtime_error("unterminated string");
    }
    JsonValue parse_value() {
        char c = peek();
        if (c == '"') {
            JsonValue v; v.type = JsonValue::String; v.s = parse_string(); return v;
        }
        if (c == '{') {
            get();
            JsonValue v; v.type = JsonValue::Object;
            if (peek() == '}') { get(); return v; }
            while (true) {
                std::string k = parse_string();
                if (get() != ':') throw std::runtime_error("expected ':'");
                v.obj[k] = parse_value();
                char sep = get();
                if (sep == '}') break;
                if (sep != ',') throw std::runtime_error("expected ',' or '}'");
            }
            return v;
        }
        if (c == '[') {
            get();
            JsonValue v; v.type = JsonValue::Array;
            if (peek() == ']') { get(); return v; }
            while (true) {
                v.arr.push_back(parse_value());
                char sep = get();
                if (sep == ']') break;
                if (sep != ',') throw std::runtime_error("expected ',' or ']'");
            }
            return v;
        }
        if (c == 't' && src.compare(pos, 4, "true") == 0) {
            pos += 4; JsonValue v; v.type = JsonValue::Bool; v.b = true; return v;
        }
        if (c == 'f' && src.compare(pos, 5, "false") == 0) {
            pos += 5; JsonValue v; v.type = JsonValue::Bool; v.b = false; return v;
        }
        if (c == 'n' && src.compare(pos, 4, "null") == 0) {
            pos += 4; return JsonValue{};
        }
        if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
            size_t start = pos;
            if (src[pos] == '-') pos++;
            while (pos < src.size() && std::isdigit(static_cast<unsigned char>(src[pos]))) pos++;
            JsonValue v; v.type = JsonValue::Int;
            v.i = std::stoll(src.substr(start, pos - start));
            return v;
        }
        throw std::runtime_error(std::string("unexpected char in JSON: ") + c);
    }
};

std::vector<uint8_t> hex_decode(const std::string& h) {
    if (h.size() % 2 != 0) throw std::runtime_error("odd hex length");
    std::vector<uint8_t> out(h.size() / 2);
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(10 + c - 'a');
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(10 + c - 'A');
        throw std::runtime_error("invalid hex char");
    };
    for (size_t i = 0; i < out.size(); i++) {
        out[i] = static_cast<uint8_t>((nib(h[2 * i]) << 4) | nib(h[2 * i + 1]));
    }
    return out;
}

std::string hex_encode(const uint8_t* p, size_t n) {
    static const char* digits = "0123456789abcdef";
    std::string s(2 * n, '0');
    for (size_t i = 0; i < n; i++) {
        s[2 * i] = digits[p[i] >> 4];
        s[2 * i + 1] = digits[p[i] & 0x0f];
    }
    return s;
}

// ============================================================================
// FIPS 202 Keccak-f[1600] + SHA3-256/384 + SHAKE128/256 + SP 800-185 cSHAKE256
// ============================================================================

inline uint64_t rotl64(uint64_t x, unsigned r) {
    return (x << r) | (x >> (64 - r));
}

void keccak_f1600(uint64_t st[25]) {
    static constexpr uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
        0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
        0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
        0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
        0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
        0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
        0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    static constexpr unsigned RHO[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    };
    static constexpr unsigned PI[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    };
    for (int r = 0; r < 24; r++) {
        uint64_t bc[5];
        for (int i = 0; i < 5; i++)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; i++) {
            unsigned j = PI[i];
            uint64_t tmp = st[j];
            st[j] = rotl64(t, RHO[i]);
            t = tmp;
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= RC[r];
    }
}

struct KeccakSponge {
    uint64_t st[25]{};
    size_t rate = 136;
    size_t pos = 0;
    bool finalized = false;

    explicit KeccakSponge(size_t r) : rate(r) {}

    void absorb(const uint8_t* data, size_t len) {
        for (size_t i = 0; i < len; i++) {
            reinterpret_cast<uint8_t*>(st)[pos++] ^= data[i];
            if (pos == rate) {
                keccak_f1600(st);
                pos = 0;
            }
        }
    }
    void absorb(const std::vector<uint8_t>& v) { absorb(v.data(), v.size()); }

    void pad_and_finalize(uint8_t ds) {
        reinterpret_cast<uint8_t*>(st)[pos] ^= ds;
        reinterpret_cast<uint8_t*>(st)[rate - 1] ^= 0x80;
        keccak_f1600(st);
        pos = 0;
        finalized = true;
    }

    void squeeze(uint8_t* out, size_t len) {
        for (size_t i = 0; i < len; i++) {
            if (pos == rate) {
                keccak_f1600(st);
                pos = 0;
            }
            out[i] = reinterpret_cast<uint8_t*>(st)[pos++];
        }
    }
};

std::array<uint8_t, 32> sha3_256(const uint8_t* data, size_t len) {
    KeccakSponge s(136);
    s.absorb(data, len);
    s.pad_and_finalize(0x06);
    std::array<uint8_t, 32> out{};
    s.squeeze(out.data(), out.size());
    return out;
}

std::array<uint8_t, 48> sha3_384(const uint8_t* data, size_t len) {
    KeccakSponge s(104);
    s.absorb(data, len);
    s.pad_and_finalize(0x06);
    std::array<uint8_t, 48> out{};
    s.squeeze(out.data(), out.size());
    return out;
}

std::vector<uint8_t> left_encode(uint64_t x) {
    if (x == 0) return {0x01, 0x00};
    uint8_t be[8];
    for (int i = 7; i >= 0; i--) { be[i] = static_cast<uint8_t>(x & 0xff); x >>= 8; }
    int lead = 0;
    while (lead < 7 && be[lead] == 0) lead++;
    std::vector<uint8_t> out;
    out.push_back(static_cast<uint8_t>(8 - lead));
    for (int i = lead; i < 8; i++) out.push_back(be[i]);
    return out;
}

std::vector<uint8_t> right_encode(uint64_t x) {
    if (x == 0) return {0x00, 0x01};
    uint8_t be[8];
    for (int i = 7; i >= 0; i--) { be[i] = static_cast<uint8_t>(x & 0xff); x >>= 8; }
    int lead = 0;
    while (lead < 7 && be[lead] == 0) lead++;
    std::vector<uint8_t> out;
    for (int i = lead; i < 8; i++) out.push_back(be[i]);
    out.push_back(static_cast<uint8_t>(8 - lead));
    return out;
}

std::vector<uint8_t> encode_string(const uint8_t* s, size_t len) {
    auto out = left_encode(static_cast<uint64_t>(len) * 8);
    out.insert(out.end(), s, s + len);
    return out;
}

std::vector<uint8_t> cshake256(const std::string& fn, const std::string& cust,
                               const uint8_t* input, size_t len, size_t out_len) {
    KeccakSponge s(136);
    if (fn.empty() && cust.empty()) {
        s.absorb(input, len);
        s.pad_and_finalize(0x1f);
    } else {
        // bytepad(encode_string(N) || encode_string(S), 136)
        std::vector<uint8_t> prefix = left_encode(136);
        auto en = encode_string(reinterpret_cast<const uint8_t*>(fn.data()), fn.size());
        auto es = encode_string(reinterpret_cast<const uint8_t*>(cust.data()), cust.size());
        prefix.insert(prefix.end(), en.begin(), en.end());
        prefix.insert(prefix.end(), es.begin(), es.end());
        while (prefix.size() % 136 != 0) prefix.push_back(0x00);
        s.absorb(prefix);
        s.absorb(input, len);
        s.pad_and_finalize(0x04);
    }
    std::vector<uint8_t> out(out_len);
    s.squeeze(out.data(), out.size());
    return out;
}

std::array<uint8_t, 32> tuplehash256_32(const std::vector<std::vector<uint8_t>>& parts,
                                        const std::string& customization) {
    std::vector<uint8_t> x;
    for (const auto& p : parts) {
        auto enc = encode_string(p.data(), p.size());
        x.insert(x.end(), enc.begin(), enc.end());
    }
    auto re = right_encode(32ULL * 8ULL);
    x.insert(x.end(), re.begin(), re.end());
    auto raw = cshake256("TupleHash", customization, x.data(), x.size(), 32);
    std::array<uint8_t, 32> out{};
    std::memcpy(out.data(), raw.data(), 32);
    return out;
}

// ============================================================================
// Unmodified FIPS 204 ML-DSA-65 Verify (Algorithm 3 & Algorithm 8)
// ============================================================================

namespace mldsa65 {

constexpr int32_t Q = 8380417;
constexpr int K = 6;
constexpr int L = 5;
constexpr int TAU = 49;
constexpr int32_t BETA = 196;
constexpr int32_t GAMMA1 = 1 << 19; // 524288
constexpr int32_t GAMMA2 = (Q - 1) / 32; // 261888
constexpr int OMEGA = 55;
constexpr size_t PK_SIZE = 1952;
constexpr size_t SIG_SIZE = 3309;
constexpr size_t CTILDE_SIZE = 48;

using Poly = std::array<int32_t, 256>;

inline int32_t mod_q(int64_t a) {
    int64_t r = a % Q;
    return static_cast<int32_t>(r < 0 ? r + Q : r);
}

int32_t pow_mod(int64_t base, int exp) {
    int64_t r = 1;
    base %= Q;
    while (exp > 0) {
        if (exp & 1) r = (r * base) % Q;
        base = (base * base) % Q;
        exp >>= 1;
    }
    return static_cast<int32_t>(r);
}

const std::array<int32_t, 256>& zetas() {
    static const std::array<int32_t, 256> table = [] {
        std::array<int32_t, 256> z{};
        for (int i = 0; i < 256; i++) {
            int br = 0;
            for (int b = 0; b < 8; b++) br = (br << 1) | ((i >> b) & 1);
            z[i] = pow_mod(1753, br);
        }
        return z;
    }();
    return table;
}

void ntt(Poly& w) {
    const auto& z = zetas();
    int m = 0;
    for (int len = 128; len >= 1; len >>= 1) {
        for (int start = 0; start < 256; start += 2 * len) {
            int64_t zeta = z[++m];
            for (int j = start; j < start + len; j++) {
                int32_t t = mod_q(zeta * w[j + len]);
                w[j + len] = mod_q(static_cast<int64_t>(w[j]) - t);
                w[j] = mod_q(static_cast<int64_t>(w[j]) + t);
            }
        }
    }
}

void inv_ntt(Poly& w) {
    const auto& z = zetas();
    int m = 256;
    for (int len = 1; len < 256; len <<= 1) {
        for (int start = 0; start < 256; start += 2 * len) {
            int64_t zeta = mod_q(-static_cast<int64_t>(z[--m]));
            for (int j = start; j < start + len; j++) {
                int32_t t = w[j];
                w[j] = mod_q(static_cast<int64_t>(t) + w[j + len]);
                w[j + len] = mod_q(zeta * (static_cast<int64_t>(t) - w[j + len]));
            }
        }
    }
    constexpr int64_t F = 8347681; // 256^{-1} mod Q
    for (int j = 0; j < 256; j++) w[j] = mod_q(F * w[j]);
}

Poly rej_ntt_poly(const uint8_t rho[32], uint8_t s, uint8_t r) {
    KeccakSponge sp(168); // SHAKE128
    sp.absorb(rho, 32);
    uint8_t idx[2] = {s, r};
    sp.absorb(idx, 2);
    sp.pad_and_finalize(0x1f);
    Poly a{};
    int j = 0;
    while (j < 256) {
        uint8_t b[3];
        sp.squeeze(b, 3);
        int32_t val = static_cast<int32_t>(b[0]) |
                      (static_cast<int32_t>(b[1]) << 8) |
                      ((static_cast<int32_t>(b[2]) & 0x7f) << 16);
        if (val < Q) a[j++] = val;
    }
    return a;
}

Poly sample_in_ball(const uint8_t c_tilde[CTILDE_SIZE]) {
    KeccakSponge sp(136); // SHAKE256
    sp.absorb(c_tilde, CTILDE_SIZE);
    sp.pad_and_finalize(0x1f);
    uint8_t signs[8];
    sp.squeeze(signs, 8);
    uint64_t h = 0;
    for (int i = 0; i < 8; i++) h |= static_cast<uint64_t>(signs[i]) << (8 * i);
    Poly c{};
    for (int i = 256 - TAU; i < 256; i++) {
        uint8_t j = 0;
        do { sp.squeeze(&j, 1); } while (j > i);
        c[i] = c[j];
        c[j] = (h & 1ULL) ? (Q - 1) : 1;
        h >>= 1;
    }
    return c;
}

int32_t use_hint(uint8_t hint, int32_t r) {
    int32_t rp = mod_q(r);
    int32_t two_g2 = 2 * GAMMA2;
    int32_t r0 = rp % two_g2;
    if (r0 > GAMMA2) r0 -= two_g2;
    int32_t r1 = 0;
    if (rp - r0 == Q - 1) {
        r1 = 0;
        r0 -= 1;
    } else {
        r1 = (rp - r0) / two_g2;
    }
    constexpr int32_t M = (Q - 1) / (2 * GAMMA2); // 16
    if (hint == 0) return r1;
    if (r0 > 0) return (r1 + 1) % M;
    return (r1 - 1 + M) % M;
}

bool verify(const uint8_t* pk, size_t pk_len,
            const uint8_t* msg, size_t msg_len,
            const uint8_t* ctx, size_t ctx_len,
            const uint8_t* sig, size_t sig_len) {
    if (pk_len != PK_SIZE || sig_len != SIG_SIZE || ctx_len > 255) return false;

    // 1. pkDecode: rho[32] || t1[K] (10 bits per coeff, 320 bytes each)
    const uint8_t* rho = pk;
    std::array<Poly, K> t1{};
    for (int i = 0; i < K; i++) {
        const uint8_t* p = pk + 32 + i * 320;
        for (int j = 0; j < 64; j++) {
            const uint8_t* b = p + j * 5;
            t1[i][4 * j + 0] = (static_cast<int32_t>(b[0]) | (static_cast<int32_t>(b[1]) << 8)) & 0x3ff;
            t1[i][4 * j + 1] = ((static_cast<int32_t>(b[1]) >> 2) | (static_cast<int32_t>(b[2]) << 6)) & 0x3ff;
            t1[i][4 * j + 2] = ((static_cast<int32_t>(b[2]) >> 4) | (static_cast<int32_t>(b[3]) << 4)) & 0x3ff;
            t1[i][4 * j + 3] = ((static_cast<int32_t>(b[3]) >> 6) | (static_cast<int32_t>(b[4]) << 2)) & 0x3ff;
        }
    }

    // 2. sigDecode: c_tilde[48] || z[L] (20 bits per coeff, 640 bytes each) || h[OMEGA + K]
    const uint8_t* c_tilde = sig;
    std::array<Poly, L> z{};
    for (int i = 0; i < L; i++) {
        const uint8_t* p = sig + CTILDE_SIZE + i * 640;
        for (int j = 0; j < 128; j++) {
            const uint8_t* b = p + j * 5;
            int32_t t0 = static_cast<int32_t>(b[0]) |
                         (static_cast<int32_t>(b[1]) << 8) |
                         ((static_cast<int32_t>(b[2]) & 0x0f) << 16);
            int32_t t1v = (static_cast<int32_t>(b[2]) >> 4) |
                          (static_cast<int32_t>(b[3]) << 4) |
                          (static_cast<int32_t>(b[4]) << 12);
            int32_t c0 = GAMMA1 - t0;
            int32_t c1 = GAMMA1 - t1v;
            // Norm check ||z||_inf < GAMMA1 - BETA
            if (c0 <= -(GAMMA1 - BETA) || c0 >= (GAMMA1 - BETA)) return false;
            if (c1 <= -(GAMMA1 - BETA) || c1 >= (GAMMA1 - BETA)) return false;
            z[i][2 * j + 0] = mod_q(c0);
            z[i][2 * j + 1] = mod_q(c1);
        }
    }

    // HintBitUnpack (FIPS 204 Algorithm 21)
    const uint8_t* h_bytes = sig + CTILDE_SIZE + L * 640;
    std::array<std::array<uint8_t, 256>, K> h{};
    int idx = 0;
    for (int i = 0; i < K; i++) {
        int lim = h_bytes[OMEGA + i];
        if (lim < idx || lim > OMEGA) return false;
        int first = idx;
        while (idx < lim) {
            if (idx > first && h_bytes[idx - 1] >= h_bytes[idx]) return false;
            h[i][h_bytes[idx]] = 1;
            idx++;
        }
    }
    for (int i = idx; i < OMEGA; i++) {
        if (h_bytes[i] != 0) return false;
    }

    // 3. tr = SHAKE256(pk, 64), mu = SHAKE256(tr || 0x00 || len(ctx) || ctx || msg, 64)
    uint8_t tr[64];
    {
        KeccakSponge sp(136);
        sp.absorb(pk, PK_SIZE);
        sp.pad_and_finalize(0x1f);
        sp.squeeze(tr, 64);
    }
    uint8_t mu[64];
    {
        KeccakSponge sp(136);
        sp.absorb(tr, 64);
        uint8_t hdr[2] = {0x00, static_cast<uint8_t>(ctx_len)};
        sp.absorb(hdr, 2);
        if (ctx_len > 0) sp.absorb(ctx, ctx_len);
        if (msg_len > 0) sp.absorb(msg, msg_len);
        sp.pad_and_finalize(0x1f);
        sp.squeeze(mu, 64);
    }

    // 4. c = SampleInBall(c_tilde), NTT(c), NTT(z)
    Poly c = sample_in_ball(c_tilde);
    ntt(c);
    for (int j = 0; j < L; j++) ntt(z[j]);

    // 5. w'_approx = InvNTT(A * NTT(z) - NTT(c) * NTT(t1 * 2^13)), w'_1 = UseHint(h, w'_approx)
    std::array<uint8_t, K * 128> w1_encoded{};
    for (int i = 0; i < K; i++) {
        Poly acc{};
        for (int j = 0; j < L; j++) {
            Poly a_ij = rej_ntt_poly(rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
            for (int n = 0; n < 256; n++) {
                acc[n] = mod_q(acc[n] + static_cast<int64_t>(a_ij[n]) * z[j][n]);
            }
        }
        Poly t1_scaled{};
        for (int n = 0; n < 256; n++) t1_scaled[n] = mod_q(static_cast<int64_t>(t1[i][n]) << 13);
        ntt(t1_scaled);
        for (int n = 0; n < 256; n++) {
            acc[n] = mod_q(acc[n] - static_cast<int64_t>(c[n]) * t1_scaled[n]);
        }
        inv_ntt(acc);
        uint8_t* w1_out = w1_encoded.data() + i * 128;
        for (int n = 0; n < 128; n++) {
            uint8_t lo = static_cast<uint8_t>(use_hint(h[i][2 * n], acc[2 * n]));
            uint8_t hi = static_cast<uint8_t>(use_hint(h[i][2 * n + 1], acc[2 * n + 1]));
            w1_out[n] = static_cast<uint8_t>(lo | (hi << 4));
        }
    }

    // 6. c'_tilde = SHAKE256(mu || w1Encode(w'_1), 48)
    uint8_t c_prime[CTILDE_SIZE];
    {
        KeccakSponge sp(136);
        sp.absorb(mu, 64);
        sp.absorb(w1_encoded.data(), w1_encoded.size());
        sp.pad_and_finalize(0x1f);
        sp.squeeze(c_prime, CTILDE_SIZE);
    }

    return std::memcmp(c_prime, c_tilde, CTILDE_SIZE) == 0;
}

} // namespace mldsa65

// ============================================================================
// LP-4015 Q-Block wire codec, TranscriptHash, EpochCommitment & strict rules
// ============================================================================

struct EpochCommitment {
    std::array<uint8_t, 48> zchain_state_root{};
    std::array<uint8_t, 48> validator_set_root{};
    std::array<uint8_t, 48> committee_root{};
    std::array<uint8_t, 48> dkg_transcript_root{};
    std::array<uint8_t, 48> group_public_key_hash{};

    std::array<uint8_t, 48> commitment_root() const {
        const std::string tag = "QUASAR-ZCHAIN-EPOCH-COMMITMENT-V1";
        std::vector<uint8_t> buf(tag.begin(), tag.end());
        auto append48 = [&](const std::array<uint8_t, 48>& a) {
            buf.insert(buf.end(), a.begin(), a.end());
        };
        append48(zchain_state_root);
        append48(validator_set_root);
        append48(committee_root);
        append48(dkg_transcript_root);
        append48(group_public_key_hash);
        return sha3_384(buf.data(), buf.size());
    }
};

struct QBlock {
    uint16_t version = 0;
    uint32_t profile_id = 0;
    uint32_t network_id = 0;
    uint32_t chain_id = 0;
    uint64_t height = 0;
    uint32_t round_or_view = 0;
    std::array<uint8_t, 32> parent_qblock_hash{};
    std::array<uint8_t, 48> state_root{};
    std::array<uint8_t, 48> zchain_state_root{};
    std::array<uint8_t, 48> validator_set_root{};
    std::array<uint8_t, 48> committee_root{};
    std::array<uint8_t, 48> dkg_transcript_root{};
    std::array<uint8_t, 48> group_public_key_hash{};
    std::array<uint8_t, 48> payload_root{};
    std::array<uint8_t, 48> da_root{};
    std::array<uint8_t, 48> signer_bitmap_commitment{};
    uint8_t hash_suite_id = 0;
    uint8_t identity_scheme_id = 0;
    uint8_t finality_scheme_id = 0;
    uint8_t proof_policy_id = 0;
    uint8_t proof_backend_id = 0;
    uint8_t proof_format_id = 0;
    uint16_t verifier_id = 0;
    std::vector<uint8_t> pulsar_signature;

    std::array<uint8_t, 32> transcript_hash() const {
        auto u16be = [](uint16_t v) -> std::vector<uint8_t> {
            return {static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v & 0xff)};
        };
        auto u32be = [](uint32_t v) -> std::vector<uint8_t> {
            return {static_cast<uint8_t>(v >> 24), static_cast<uint8_t>(v >> 16),
                    static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v & 0xff)};
        };
        auto u64be = [](uint64_t v) -> std::vector<uint8_t> {
            std::vector<uint8_t> b(8);
            for (int i = 7; i >= 0; i--) { b[i] = static_cast<uint8_t>(v & 0xff); v >>= 8; }
            return b;
        };
        const std::string tag = "Q-Chain";
        std::vector<std::vector<uint8_t>> parts = {
            std::vector<uint8_t>(tag.begin(), tag.end()),
            u16be(version),
            u32be(profile_id),
            u32be(network_id),
            u32be(chain_id),
            u64be(height),
            u32be(round_or_view),
            std::vector<uint8_t>(parent_qblock_hash.begin(), parent_qblock_hash.end()),
            std::vector<uint8_t>(payload_root.begin(), payload_root.end()),
            std::vector<uint8_t>(da_root.begin(), da_root.end()),
            std::vector<uint8_t>(state_root.begin(), state_root.end()),
            std::vector<uint8_t>(zchain_state_root.begin(), zchain_state_root.end()),
            std::vector<uint8_t>(validator_set_root.begin(), validator_set_root.end()),
            std::vector<uint8_t>(committee_root.begin(), committee_root.end()),
            std::vector<uint8_t>(dkg_transcript_root.begin(), dkg_transcript_root.end()),
            std::vector<uint8_t>(group_public_key_hash.begin(), group_public_key_hash.end()),
            {hash_suite_id},
            {identity_scheme_id},
            {finality_scheme_id},
            {proof_policy_id},
            {proof_backend_id},
            {proof_format_id},
            u16be(verifier_id),
            std::vector<uint8_t>(signer_bitmap_commitment.begin(), signer_bitmap_commitment.end()),
        };
        return tuplehash256_32(parts, "QUASAR-Q-BLOCK-V1");
    }

    static bool unmarshal(const std::vector<uint8_t>& raw, QBlock& out, std::string& err) {
        size_t pos = 0;
        auto need = [&](size_t n) -> bool {
            if (raw.size() - pos < n) { err = "truncated"; return false; }
            return true;
        };
        auto r8 = [&](uint8_t& v) -> bool { if (!need(1)) return false; v = raw[pos++]; return true; };
        auto r16 = [&](uint16_t& v) -> bool {
            if (!need(2)) return false;
            v = (static_cast<uint16_t>(raw[pos]) << 8) | raw[pos + 1];
            pos += 2; return true;
        };
        auto r32 = [&](uint32_t& v) -> bool {
            if (!need(4)) return false;
            v = (static_cast<uint32_t>(raw[pos]) << 24) | (static_cast<uint32_t>(raw[pos + 1]) << 16) |
                (static_cast<uint32_t>(raw[pos + 2]) << 8) | raw[pos + 3];
            pos += 4; return true;
        };
        auto r64 = [&](uint64_t& v) -> bool {
            if (!need(8)) return false;
            v = 0;
            for (int i = 0; i < 8; i++) v = (v << 8) | raw[pos++];
            return true;
        };
        auto r32b = [&](std::array<uint8_t, 32>& a) -> bool {
            if (!need(32)) return false;
            std::memcpy(a.data(), raw.data() + pos, 32); pos += 32; return true;
        };
        auto r48b = [&](std::array<uint8_t, 48>& a) -> bool {
            if (!need(48)) return false;
            std::memcpy(a.data(), raw.data() + pos, 48); pos += 48; return true;
        };

        if (!r16(out.version) || !r32(out.profile_id) || !r32(out.network_id) ||
            !r32(out.chain_id) || !r64(out.height) || !r32(out.round_or_view) ||
            !r32b(out.parent_qblock_hash) || !r48b(out.state_root) ||
            !r48b(out.zchain_state_root) || !r48b(out.validator_set_root) ||
            !r48b(out.committee_root) || !r48b(out.dkg_transcript_root) ||
            !r48b(out.group_public_key_hash) || !r48b(out.payload_root) ||
            !r48b(out.da_root) || !r48b(out.signer_bitmap_commitment) ||
            !r8(out.hash_suite_id) || !r8(out.identity_scheme_id) ||
            !r8(out.finality_scheme_id) || !r8(out.proof_policy_id) ||
            !r8(out.proof_backend_id) || !r8(out.proof_format_id) ||
            !r16(out.verifier_id)) {
            return false;
        }
        uint32_t sig_len = 0;
        if (!r32(sig_len) || !need(sig_len)) return false;
        out.pulsar_signature.assign(raw.begin() + pos, raw.begin() + pos + sig_len);
        pos += sig_len;
        if (pos != raw.size()) {
            err = "trailing_bytes_or_individual_signatures";
            return false;
        }
        return true;
    }
};

std::string validate_qblock_strict_pq(const QBlock& b,
                                      const std::array<uint8_t, 32>& chain_tip,
                                      const EpochCommitment& epoch,
                                      const std::vector<uint8_t>& group_pk) {
    if (b.parent_qblock_hash != chain_tip) return "parent_mismatch";
    if (b.zchain_state_root != epoch.zchain_state_root ||
        b.validator_set_root != epoch.validator_set_root ||
        b.committee_root != epoch.committee_root ||
        b.dkg_transcript_root != epoch.dkg_transcript_root ||
        b.group_public_key_hash != epoch.group_public_key_hash) {
        return "epoch_commitment_mismatch";
    }
    if (b.proof_policy_id == 0x80 || b.proof_policy_id == 0x81 ||
        b.proof_policy_id == 0x82 || b.proof_policy_id == 0x83 ||
        b.proof_policy_id != 0x10) {
        return "forbidden_proof_system";
    }
    if (b.hash_suite_id != 0x01) return "hash_suite_refused";
    if (b.finality_scheme_id != 0x52 && b.finality_scheme_id != 0x53) return "sig_scheme_refused";
    std::array<uint8_t, 48> zero48{};
    if (b.signer_bitmap_commitment == zero48) return "signer_bitmap_below_threshold";
    auto th = b.transcript_hash();
    if (!mldsa65::verify(group_pk.data(), group_pk.size(),
                         th.data(), th.size(),
                         nullptr, 0,
                         b.pulsar_signature.data(), b.pulsar_signature.size())) {
        return "pulsar_signature_invalid";
    }
    return "";
}

bool has_forbidden_individual_signature_fields(const JsonValue& raw_json) {
    static const std::vector<std::string> forbidden = {
        "validator_signatures", "validatorSignatures",
        "individual_signatures", "individualSignatures",
        "signatures", "validator_public_keys", "validatorPublicKeys",
        "dkg_messages", "dkgMessages", "attestations",
        "zchain_proof", "zchainProof",
    };
    for (const auto& k : forbidden) {
        if (raw_json.has(k)) return true;
    }
    return false;
}

template <size_t N>
std::array<uint8_t, N> hex_to_array(const std::string& h) {
    auto v = hex_decode(h);
    if (v.size() != N) throw std::runtime_error("unexpected hex byte length");
    std::array<uint8_t, N> out{};
    std::memcpy(out.data(), v.data(), N);
    return out;
}

} // namespace

int main(int argc, char** argv) {
    const std::string path = (argc > 1) ? argv[1] : "conformance/qblock_lp4015_vectors.json";
    std::ifstream in(path);
    if (!in) {
        std::cerr << "FAIL: cannot open " << path << "\n";
        return 1;
    }
    std::stringstream buf;
    buf << in.rdbuf();
    std::string content = buf.str();
    JsonParser parser{content, 0};
    JsonValue root = parser.parse_value();

    // 1. Assert canonical LP-4015 domain tags.
    if (root.at("standard").s != "LP-4015" ||
        root.at("customization").s != "QUASAR-Q-BLOCK-V1" ||
        root.at("protocol_tag").s != "Q-Chain" ||
        root.at("epoch_commitment_domain").s != "QUASAR-ZCHAIN-EPOCH-COMMITMENT-V1") {
        std::cerr << "FAIL: domain tag mismatch\n";
        return 1;
    }

    // 2. Verify group_public_key_hash = SHA3-384(group_public_key).
    auto group_pk = hex_decode(root.at("group_public_key_hex").s);
    auto got_pk_hash = sha3_384(group_pk.data(), group_pk.size());
    auto want_pk_hash = hex_to_array<48>(root.at("group_public_key_hash_hex").s);
    if (got_pk_hash != want_pk_hash) {
        std::cerr << "FAIL: group_public_key_hash mismatch\n";
        return 1;
    }

    // 3. Verify Z-Chain EpochCommitment SHA3-384 root.
    const auto& ec_json = root.at("epoch_commitment");
    EpochCommitment epoch{
        hex_to_array<48>(ec_json.at("zchain_state_root_hex").s),
        hex_to_array<48>(ec_json.at("validator_set_root_hex").s),
        hex_to_array<48>(ec_json.at("committee_root_hex").s),
        hex_to_array<48>(ec_json.at("dkg_transcript_root_hex").s),
        hex_to_array<48>(ec_json.at("group_public_key_hash_hex").s),
    };
    auto got_ec_root = epoch.commitment_root();
    auto want_ec_root = hex_to_array<48>(ec_json.at("commitment_root_hex").s);
    if (got_ec_root != want_ec_root) {
        std::cerr << "FAIL: epoch commitment root mismatch\n";
        return 1;
    }

    // 4. Verify every vector case.
    int passed = 0;
    for (const auto& tc : root.at("cases").arr) {
        const std::string name = tc.at("name").s;
        const bool accept = tc.at("accept").b;
        const std::string expected_err = tc.has("expected_error") ? tc.at("expected_error").s : "";

        if (tc.has("raw_json")) {
            bool forbidden = has_forbidden_individual_signature_fields(tc.at("raw_json"));
            if (accept || !forbidden || expected_err != "individual_validator_signatures_forbidden") {
                std::cerr << "FAIL [" << name << "]: expected forbidden individual validator signatures rejection\n";
                return 1;
            }
            std::cout << "PASS [C++] " << name << " (rejected individual validator signatures)\n";
            passed++;
            continue;
        }

        auto wire = hex_decode(tc.at("wire_hex").s);
        QBlock blk;
        std::string decode_err;
        if (!QBlock::unmarshal(wire, blk, decode_err)) {
            if (!accept && decode_err == expected_err) {
                std::cout << "PASS [C++] " << name << " (rejected wire: " << decode_err << ")\n";
                passed++;
                continue;
            }
            std::cerr << "FAIL [" << name << "]: unexpected decode_err=" << decode_err << "\n";
            return 1;
        }

        auto got_th = blk.transcript_hash();
        auto want_th = hex_to_array<32>(tc.at("transcript_hash_hex").s);
        if (got_th != want_th) {
            std::cerr << "FAIL [" << name << "]: TranscriptHash mismatch got="
                      << hex_encode(got_th.data(), 32) << " want=" << tc.at("transcript_hash_hex").s << "\n";
            return 1;
        }

        auto got_qhash = sha3_256(wire.data(), wire.size());
        auto want_qhash = hex_to_array<32>(tc.at("qblock_hash_hex").s);
        if (got_qhash != want_qhash) {
            std::cerr << "FAIL [" << name << "]: QBlockHash mismatch\n";
            return 1;
        }

        auto chain_tip = hex_to_array<32>(tc.at("chain_tip_hash_hex").s);
        std::string err = validate_qblock_strict_pq(blk, chain_tip, epoch, group_pk);
        if (accept) {
            if (!err.empty()) {
                std::cerr << "FAIL [" << name << "]: expected accept, got err=" << err << "\n";
                return 1;
            }
            std::cout << "PASS [C++] " << name << " (accepted: TupleHash256 + FIPS 204 ML-DSA-65 verified)\n";
        } else {
            if (err != expected_err) {
                std::cerr << "FAIL [" << name << "]: got err=" << err << " want=" << expected_err << "\n";
                return 1;
            }
            std::cout << "PASS [C++] " << name << " (rejected: " << err << ")\n";
        }
        passed++;
    }

    std::cout << "ALL " << passed << " C++ LP-4015 Q-Block conformance vectors PASSED.\n";
    return 0;
}
