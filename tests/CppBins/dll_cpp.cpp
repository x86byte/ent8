#include <cstdint>
#include <cstring>

extern "C" __declspec(dllexport) uint64_t dll_compute_digest(uint64_t seed, uint32_t rounds) {
    uint64_t x = seed ^ 0xBF58476D1CE4E5B9ULL;
    for (uint32_t i = 0; i < rounds; ++i) {
        x ^= x >> 30;
        x *= 0xBF58476D1CE4E5B9ULL;
        x ^= x >> 27;
        x *= 0x94D049BB133111EBULL;
        x ^= x >> 31;
        x ^= (uint64_t)i * 0x9E3779B97F4A7C15ULL;
    }
    return x;
}

extern "C" __declspec(dllexport) uint32_t dll_transform_buffer(uint8_t* buf, uint32_t len, uint32_t seed) {
    uint32_t crc = ~seed;
    for (uint32_t i = 0; i < len; ++i) {
        crc ^= buf[i];
        for (int b = 0; b < 8; ++b)
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        buf[i] = (uint8_t)(buf[i] ^ (uint8_t)(crc * 131u + i));
    }
    return ~crc;
}
