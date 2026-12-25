// Crackme 03 — State Machine (Medium, C++ x64, VM-targeted + C++ EH)
// Usage: 03_state_machine_x64.exe <token>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>

static inline uint32_t rotl32(uint32_t x, unsigned r) {
    return r == 0 ? x : ((x << r) | (x >> (32u - r)));
}

static const uint8_t kDigest[22] = {
    0x3B, 0x45, 0xD4, 0x4B, 0x2B, 0x10, 0x81, 0x01,
    0x3B, 0x56, 0x23, 0xA0, 0x9F, 0xEA, 0xDE, 0xC6,
    0x8C, 0xD6, 0xCB, 0x4C, 0x07, 0x1E,
};
static const uint32_t kFinalAcc = 0x6E6B931Eu;

// Named ent8_vm_* so ent8 virtualizes this function deterministically.
extern "C" __declspec(noinline) int ent8_vm_verify_license(const char* input, size_t len) {
    if (len != sizeof(kDigest))
        return 0;

    uint32_t acc = 0x6A09E667u;
    uint32_t state = 0;
    uint32_t mismatch = 0;

    for (size_t i = 0; i < sizeof(kDigest); ++i) {
        const uint32_t b = static_cast<uint8_t>(input[i]);
        switch (state) {
            case 0:
                acc = rotl32((acc ^ b) * 0x85EBCA6Bu, 7u);
                break;
            case 1:
                acc = acc + (b * 0x1B873593u) + static_cast<uint32_t>(i);
                break;
            case 2:
                acc = rotl32(acc ^ ((b << 8) | ((b * 3u) & 0xFFu)), 11u);
                break;
            case 3:
                acc = (acc ^ (acc >> 13)) + b + 0xC2B2AE35u;
                break;
            case 4:
                acc = rotl32(acc, 5u) ^ (b * 0x9E3779B1u);
                break;
            case 5:
                acc = (acc + b) * 0x27D4EB2Du;
                break;
            case 6:
                acc = acc ^ rotl32(b + 0x517CC1B7u, static_cast<unsigned>(i & 15u));
                break;
            default:
                acc = rotl32((acc + 0x94D049BBu) ^ b, 13u);
                break;
        }
        state = (state + (b & 3u) + 1u) & 7u;
        mismatch |= (acc & 0xFFu) ^ kDigest[i];
    }
    return (mismatch == 0 && acc == kFinalAcc) ? 1 : 0;
}

__declspec(noinline) static int parse_and_check(const char* arg) {
    const size_t len = std::strlen(arg);
    if (len == 0 || len > 64)
        throw std::invalid_argument("token length out of range");
    return ent8_vm_verify_license(arg, len);
}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::puts("usage: 03_state_machine_x64 <token>");
        return 2;
    }
    try {
        if (parse_and_check(argv[1])) {
            std::puts("STATE MACHINE UNLOCKED");
            return 0;
        }
    } catch (const std::invalid_argument&) {
        std::puts("MALFORMED TOKEN");
        return 1;
    }
    std::puts("WRONG TOKEN");
    return 1;
}
