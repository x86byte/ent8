#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace std;

// --- 1. SHA-256 ---
static constexpr uint32_t kSha256K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

static array<uint8_t, 32> sha256(const uint8_t* data, size_t len) {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    vector<uint8_t> msg(data, data + len);
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56)
        msg.push_back(0);
    uint64_t bitlen = (uint64_t)len * 8ULL;
    for (int i = 7; i >= 0; --i)
        msg.push_back((uint8_t)((bitlen >> (i * 8)) & 0xFF));

    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = ((uint32_t)msg[off + i * 4] << 24) | ((uint32_t)msg[off + i * 4 + 1] << 16) |
                   ((uint32_t)msg[off + i * 4 + 2] << 8) | ((uint32_t)msg[off + i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + kSha256K[i] + w[i];
            uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += hh;
    }
    array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(h[i]);
    }
    return out;
}

// --- 2. LZ-RLE Compressor / Decompressor ---
static vector<uint8_t> lz_compress(const vector<uint8_t>& in) {
    vector<uint8_t> out;
    size_t i = 0;
    while (i < in.size()) {
        size_t best_len = 0, best_dist = 0;
        size_t win = (i > 255) ? i - 255 : 0;
        for (size_t j = win; j < i; ++j) {
            size_t l = 0;
            while (l < 63 && i + l < in.size() && in[j + l] == in[i + l])
                ++l;
            if (l >= 4 && l > best_len) {
                best_len = l;
                best_dist = i - j;
            }
        }
        if (best_len >= 4) {
            out.push_back((uint8_t)(0x80u | best_len));
            out.push_back((uint8_t)best_dist);
            i += best_len;
        } else {
            size_t lit_start = i;
            size_t lit_len = 0;
            while (lit_len < 127 && i < in.size()) {
                ++i;
                ++lit_len;
                if (i + 4 <= in.size() && in[i] == in[i - 1] && in[i] == in[i + 1])
                    break;
            }
            out.push_back((uint8_t)lit_len);
            for (size_t k = 0; k < lit_len; ++k)
                out.push_back(in[lit_start + k]);
        }
    }
    return out;
}

static vector<uint8_t> lz_decompress(const vector<uint8_t>& in) {
    vector<uint8_t> out;
    size_t i = 0;
    while (i < in.size()) {
        uint8_t tag = in[i++];
        if (tag & 0x80u) {
            size_t len = tag & 0x7Fu;
            size_t dist = in[i++];
            size_t base = out.size() - dist;
            for (size_t k = 0; k < len; ++k)
                out.push_back(out[base + k]);
        } else {
            for (size_t k = 0; k < tag; ++k)
                out.push_back(in[i++]);
        }
    }
    return out;
}

// --- 3. Polymorphic Stage Pipeline (virtual dispatch) ---
struct Stage {
    virtual ~Stage() = default;
    virtual uint64_t apply(uint64_t x, uint32_t idx) const = 0;
};

struct XorRotStage final : Stage {
    uint64_t k;
    uint32_t r;

    XorRotStage(uint64_t k_, uint32_t r_) : k(k_), r(r_) {}

    uint64_t apply(uint64_t x, uint32_t idx) const override {
        uint64_t v = x ^ (k + idx * 0x9E3779B97F4A7C15ULL);
        return (v << r) | (v >> (64 - r));
    }
};

struct AffineStage final : Stage {
    uint64_t m, c;

    AffineStage(uint64_t m_, uint64_t c_) : m(m_), c(c_) {}

    uint64_t apply(uint64_t x, uint32_t idx) const override { return x * m + (c ^ idx); }
};

// --- 4. Recursive-descent expression evaluator with exception recovery ---
struct Parser {
    const char* s;
    size_t p = 0;

    void skip() {
        while (s[p] == ' ' || s[p] == '\t')
            ++p;
    }

    int64_t expr() {
        int64_t v = term();
        for (;;) {
            skip();
            if (s[p] == '+') {
                ++p;
                v += term();
            } else if (s[p] == '-') {
                ++p;
                v -= term();
            } else
                break;
        }
        return v;
    }

    int64_t term() {
        int64_t v = factor();
        for (;;) {
            skip();
            if (s[p] == '*') {
                ++p;
                v *= factor();
            } else if (s[p] == '/') {
                ++p;
                int64_t d = factor();
                if (d == 0)
                    throw runtime_error("div0");
                v /= d;
            } else
                break;
        }
        return v;
    }

    int64_t factor() {
        skip();
        if (s[p] == '(') {
            ++p;
            int64_t v = expr();
            skip();
            if (s[p] != ')')
                throw runtime_error("rparen");
            ++p;
            return v;
        }
        int64_t sign = 1;
        if (s[p] == '-') {
            sign = -1;
            ++p;
        }
        int64_t num = 0;
        if (s[p] < '0' || s[p] > '9')
            throw runtime_error("digit");
        while (s[p] >= '0' && s[p] <= '9') {
            num = num * 10 + (s[p++] - '0');
        }
        return sign * num;
    }
};

int main() {
    // Multi-threaded SHA-256 + LZ round-trip
    constexpr int kThreads = 4;
    array<uint64_t, kThreads> thread_res{};
    vector<thread> workers;
    for (int t = 0; t < kThreads; ++t) {
        workers.emplace_back([&, t]() {
            vector<uint8_t> data(2048);
            for (size_t i = 0; i < data.size(); ++i)
                data[i] = (uint8_t)(((i / 8) * 13 + t * 37 + (i % 11)) & 0xFF);
            auto comp = lz_compress(data);
            auto decomp = lz_decompress(comp);
            if (decomp != data)
                abort();
            auto h1 = sha256(comp.data(), comp.size());
            auto h2 = sha256(decomp.data(), decomp.size());
            uint64_t acc = 0;
            for (int i = 0; i < 32; ++i)
                acc = acc * 131ULL + h1[i] ^ ((uint64_t)h2[i] << (i & 7));
            thread_res[t] = acc ^ (uint64_t)comp.size();
        });
    }
    for (auto& w : workers)
        w.join();

    // Virtual dispatch pipeline
    vector<unique_ptr<Stage>> stages;
    stages.push_back(make_unique<XorRotStage>(0x123456789ABCDEF0ULL, 13));
    stages.push_back(make_unique<AffineStage>(0x5851F42D4C957F2DULL, 0x14057B7EF767814FULL));
    stages.push_back(make_unique<XorRotStage>(0xFEDCBA9876543210ULL, 29));
    uint64_t pipe = 0xDEADBEEFCAFEBABEULL;
    for (uint32_t i = 0; i < 500; ++i)
        for (const auto& st : stages)
            pipe = st->apply(pipe, i);

    // Parser + exception recovery
    Parser p1{"((12 + 34 * 5) - (88 / 4)) * (7 + 3) + 19"};
    int64_t v1 = p1.expr();
    int caught = 0;
    try {
        Parser p2{"100 / (5 - 5)"};
        (void)p2.expr();
    } catch (const runtime_error&) {
        caught = 1;
    }

    uint64_t combined = pipe ^ (uint64_t)v1 ^ (uint64_t)(caught * 0x55AA);
    for (auto r : thread_res)
        combined ^= r;
    printf("realworld_cpp ok=1 v1=%lld caught=%d combined=%016llx\n", (long long)v1, caught,
           (unsigned long long)combined);
    return 0;
}
