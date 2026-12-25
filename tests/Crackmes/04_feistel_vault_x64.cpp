// Crackme 04 — Feistel Vault (Hard, C++ x64, VM-targeted + loops + masked constants)
// Usage: 04_feistel_vault_x64.exe <32-hex-chars>

#include <cstdint>
#include <cstdio>
#include <cstring>

static inline uint64_t rotl64(uint64_t x, unsigned r) {
    return r == 0 ? x : ((x << r) | (x >> (64u - r)));
}

static inline uint64_t feistel_round_key(unsigned i) {
    const uint64_t base = 0x517CC1B727220A95ULL + static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL;
    return rotl64(base, (i * 7u + 3u) & 63u);
}

static inline uint64_t feistel_f(uint64_t r, uint64_t rk) {
    uint64_t x = r ^ rk;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x = rotl64(x, 19u);
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F')
        return 10 + (c - 'A');
    return -1;
}

__declspec(noinline) static bool parse_hex16(const char* s, uint64_t& hi, uint64_t& lo) {
    if (!s || std::strlen(s) != 32)
        return false;
    uint8_t bytes[16]{};
    for (int i = 0; i < 16; ++i) {
        const int a = hex_nibble(s[i * 2]);
        const int b = hex_nibble(s[i * 2 + 1]);
        if (a < 0 || b < 0)
            return false;
        bytes[i] = static_cast<uint8_t>((a << 4) | b);
    }
    hi = 0;
    lo = 0;
    for (int i = 0; i < 8; ++i) {
        hi = (hi << 8) | bytes[i];
        lo = (lo << 8) | bytes[8 + i];
    }
    return true;
}

// Masked target constants (decoded only inside the VM-targeted checker).
static constexpr uint64_t kMaskL = 0xA3C59E17D28B4F61ULL;
static constexpr uint64_t kMaskR = 0x3F91C4B802E75AD3ULL;
static constexpr uint64_t kTargetLM = 0x454E54385641554CULL ^ kMaskL;
static constexpr uint64_t kTargetRM = 0x545F4F4B5F323036ULL ^ kMaskR;

extern "C" __declspec(noinline) int ent8_vm_check_block(uint64_t l, uint64_t r) {
    for (int i = 15; i >= 0; --i) {
        const uint64_t prev_r = l;
        const uint64_t prev_l = r ^ feistel_f(l, feistel_round_key(static_cast<unsigned>(i)));
        l = prev_l;
        r = prev_r;
    }
    const uint64_t want_l = kTargetLM ^ kMaskL;
    const uint64_t want_r = kTargetRM ^ kMaskR;
    return ((l ^ want_l) | (r ^ want_r)) == 0 ? 1 : 0;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::puts("usage: 04_feistel_vault_x64 <32-hex-chars>");
        return 2;
    }
    uint64_t hi = 0, lo = 0;
    if (!parse_hex16(argv[1], hi, lo)) {
        std::puts("BAD HEX BLOCK");
        return 1;
    }
    if (ent8_vm_check_block(hi, lo)) {
        std::puts("VAULT OPEN");
        return 0;
    }
    std::puts("VAULT LOCKED");
    return 1;
}
