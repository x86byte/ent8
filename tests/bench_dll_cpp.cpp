#include <windows.h>
#include <cstdint>
#include <cstring>

static uint64_t g_init_cookie = 0;

static uint64_t mix64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

extern "C" __declspec(dllexport)
uint64_t dll_compute_digest(uint64_t seed, uint32_t rounds) {
    uint64_t acc = seed ^ g_init_cookie ^ 0x9E3779B97F4A7C15ULL;
    for (uint32_t i = 0; i < rounds; ++i) {
        uint32_t mode = (uint32_t)((acc ^ i) & 3u);
        if (mode == 0) {
            acc = mix64(acc + (uint64_t)i * 0x100000001B3ULL);
        } else if (mode == 1) {
            acc = ((acc << 13) | (acc >> 51)) ^ (0xA5A55A5A3C3CC3C3ULL + i);
        } else if (mode == 2) {
            acc = (acc * 0x5851F42D4C957F2DULL) + 0x14057B7EF767814FULL;
        } else {
            acc ^= (acc >> 17) ^ ((uint64_t)i * 0x2545F4914F6CDD1DULL);
        }
    }
    return acc;
}

extern "C" __declspec(dllexport)
uint32_t dll_transform_buffer(uint8_t* buf, uint32_t len, uint32_t key) {
    uint32_t crc = 0x811C9DC5u ^ key;
    for (uint32_t i = 0; i < len; ++i) {
        uint8_t b = buf[i];
        if ((i & 1u) == 0u) {
            b = (uint8_t)((b ^ (uint8_t)(key >> ((i & 3u) * 8u))) + (i & 0x1Fu));
        } else {
            b = (uint8_t)(((b << 3) | (b >> 5)) ^ (uint8_t)(crc & 0xFFu));
        }
        buf[i] = b;
        crc ^= b;
        crc *= 0x01000193u;
    }
    return crc;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)hinst;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_init_cookie = 0xCAFEBABE12345678ULL;
    }
    return TRUE;
}
