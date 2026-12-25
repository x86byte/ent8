// Crackme 02 — Keygen (Easy-Medium, C++ x86 PE32)
// Usage: 02_keygen_x86.exe <name> <XXXX-XXXX-XXXX-XXXX>

#include <cstdint>
#include <cstdio>
#include <cstring>

static inline uint32_t rotl32(uint32_t x, unsigned r) {
    return (x << r) | (x >> (32u - r));
}

__declspec(noinline) static void derive_serial(const char* name, char out[20]) {
    uint32_t h = 0x811C9DC5u;
    const size_t n = std::strlen(name);
    for (size_t i = 0; i < n; ++i) {
        h ^= static_cast<uint8_t>(name[i]);
        h *= 0x01000193u;
        h = rotl32(h + static_cast<uint32_t>(i) * 0x9E37u, 5u);
    }
    const uint16_t s0 = static_cast<uint16_t>((h ^ 0xA53Cu) & 0xFFFFu);
    const uint16_t s1 = static_cast<uint16_t>(((h >> 16) ^ rotl32(static_cast<uint32_t>(s0) * 0x45D9u, 3u)) & 0xFFFFu);
    const uint16_t s2 = static_cast<uint16_t>(((((uint32_t)s0 + s1) * 0x27D4u) ^ 0x7F4Au) & 0xFFFFu);
    const uint16_t s3 = static_cast<uint16_t>(((s0 ^ (s1 << 1) ^ (s2 >> 1)) + 0x1337u) & 0xFFFFu);
    std::snprintf(out, 20, "%04X-%04X-%04X-%04X", s0, s1, s2, s3);
}

__declspec(noinline) static bool verify_pair(const char* name, const char* serial) {
    if (!name || !serial || std::strlen(name) < 3 || std::strlen(serial) != 19)
        return false;
    char expected[20]{};
    derive_serial(name, expected);
    uint8_t diff = 0;
    for (int i = 0; i < 19; ++i) {
        char c = serial[i];
        if (c >= 'a' && c <= 'f')
            c = static_cast<char>(c - ('a' - 'A'));
        diff |= static_cast<uint8_t>(static_cast<uint8_t>(c) ^ static_cast<uint8_t>(expected[i]));
    }
    return diff == 0;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        std::puts("usage: 02_keygen_x86 <name> <XXXX-XXXX-XXXX-XXXX>");
        return 2;
    }
    if (verify_pair(argv[1], argv[2])) {
        std::puts("REGISTERED");
        return 0;
    }
    std::puts("INVALID REGISTRATION");
    return 1;
}
