#include <cstdint>

struct FakeIrpPacket {
    uint32_t ioctl;
    uint32_t length;
    uint64_t payload[4];
};

static uint64_t g_driver_cookie = 0x517CC1B727220A95ULL;
static uint32_t g_ring[64]{};

static __forceinline uint64_t k_rotl64(uint64_t x, uint8_t r) {
    return (x << r) | (x >> (64u - r));
}

static __forceinline uint64_t k_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

static __forceinline uint32_t k_crc_step(uint32_t crc, uint32_t word) {
    crc ^= word;
    for (int bit = 0; bit < 32; ++bit) {
        uint32_t mask = (uint32_t)-(int32_t)(crc & 1u);
        crc = (crc >> 1) ^ (0xEDB88320u & mask);
    }
    return crc;
}

__declspec(noinline) uint32_t k_xtea_enc(uint32_t* v, const uint32_t k[4]) {
    volatile uint32_t scratch[4]{ v[0], v[1], k[0], k[1] };
    uint32_t v0 = scratch[0], v1 = scratch[1], sum = 0u, delta = 0x9E3779B9u;
    for (uint32_t i = 0; i < 16u; ++i) {
        v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + k[sum & 3u]);
        sum += delta;
        v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + k[(sum >> 11) & 3u]);
    }
    v[0] = v0;
    v[1] = v1;
    return v0 ^ v1 ^ scratch[2];
}

__declspec(noinline) uint64_t k_ring_fold(uint32_t seed) {
    volatile uint64_t frame_buf[4]{ seed, g_driver_cookie, 0, 0 };
    uint64_t acc = frame_buf[0] ^ frame_buf[1];
    for (uint32_t i = 0; i < 64u; ++i) {
        g_ring[i] = k_crc_step(seed + i * 0x9E3779B1u, (uint32_t)(acc >> (i & 15u)));
        acc = k_rotl64(acc ^ g_ring[i], (uint8_t)((i % 29u) + 1u));
    }
    frame_buf[2] = acc;
    return k_splitmix64(frame_buf[2]);
}

__declspec(noinline) uint32_t k_dispatch_irp(const FakeIrpPacket* pkt) {
    if (!pkt)
        return 0xC000000Du;
    uint32_t v[2] = { pkt->ioctl, pkt->length };
    uint32_t key[4] = { 0x13572468u, 0x9BDF0246u, 0xCAFEBABEu, 0xDEADC0DEu };
    uint32_t chk = k_xtea_enc(v, key);
    uint64_t h = k_splitmix64((((uint64_t)v[0] << 32) | v[1]) ^ chk);
    for (uint32_t i = 0; i < 4u; ++i)
        h ^= k_rotl64(pkt->payload[i], (uint8_t)(7u + i * 5u));
    if ((h & 1u) != 0u)
        return (uint32_t)(h >> 32);
    return ((uint32_t)(h ^ (h >> 32)) == 0u) ? 0xC0000001u : 0u;
}

extern "C" uint32_t DriverEntry(void* DriverObject, void* RegistryPath) {
    FakeIrpPacket pkt{};
    pkt.ioctl = 0x222004u;
    pkt.length = 32u;
    pkt.payload[0] = (uint64_t)DriverObject ^ 0x1020304050607080ULL;
    pkt.payload[1] = (uint64_t)RegistryPath ^ 0x8070605040302010ULL;
    pkt.payload[2] = k_ring_fold(pkt.ioctl);
    pkt.payload[3] = k_splitmix64(pkt.payload[2]);
    uint32_t st = k_dispatch_irp(&pkt);
    if (st != 0u)
        return st ^ (uint32_t)(g_driver_cookie & 0xFFu);
    return 0u;
}
