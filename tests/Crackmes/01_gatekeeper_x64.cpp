// Crackme 01 — Gatekeeper (Easy, C++ x64)
// Usage: 01_gatekeeper_x64.exe <serial>

#include <cstdint>
#include <cstdio>
#include <cstring>

static inline uint8_t rotl8(uint8_t x, unsigned r) {
    return static_cast<uint8_t>((x << r) | (x >> (8u - r)));
}

static const uint8_t kExpected[16] = {
    0x13, 0x7B, 0x7F, 0x7D, 0x10, 0x57, 0x18, 0x12,
    0x38, 0x90, 0xE9, 0x90, 0xF0, 0xB7, 0x61, 0xC5,
};

__declspec(noinline) static bool check_serial(const char* input) {
    if (!input)
        return false;
    const size_t len = std::strlen(input);
    if (len != sizeof(kExpected))
        return false;

    uint8_t state = 0x5A;
    uint8_t diff = 0;
    for (size_t i = 0; i < sizeof(kExpected); ++i) {
        state = static_cast<uint8_t>(
            rotl8(static_cast<uint8_t>(state ^ static_cast<uint8_t>(i * 0x1Du + 0x37u)), 3u) + 0x61u);
        const uint8_t b = static_cast<uint8_t>(input[i]);
        const uint8_t enc = static_cast<uint8_t>(
            rotl8(static_cast<uint8_t>(b ^ state), static_cast<unsigned>(i % 5u) + 1u) +
            static_cast<uint8_t>(i * 7u));
        diff |= static_cast<uint8_t>(enc ^ kExpected[i]);
    }
    return diff == 0;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::puts("usage: 01_gatekeeper_x64 <serial>");
        return 2;
    }
    if (check_serial(argv[1])) {
        std::puts("ACCESS GRANTED");
        return 0;
    }
    std::puts("ACCESS DENIED");
    return 1;
}
