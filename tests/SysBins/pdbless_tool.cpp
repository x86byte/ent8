#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <thread>
#include <vector>

static uint64_t rotl64(uint64_t x, uint8_t r) {
    return (x << r) | (x >> (64u - r));
}

__declspec(noinline) uint64_t splitmix_step(uint64_t s) {
    s += 0x9E3779B97F4A7C15ULL;
    s = (s ^ (s >> 30)) * 0xBF58476D1CE4E5B9ULL;
    s = (s ^ (s >> 27)) * 0x94D049BB133111EBULL;
    return s ^ (s >> 31);
}

__declspec(noinline) uint32_t fnv1a_buf(const uint8_t* p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

__declspec(noinline) void xtea_rounds(uint32_t v[2], const uint32_t k[4]) {
    uint32_t v0 = v[0], v1 = v[1], sum = 0u, delta = 0x9E3779B9u;
    for (int r = 0; r < 16; ++r) {
        v0 += (((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + k[sum & 3u]);
        sum += delta;
        v1 += (((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + k[(sum >> 11) & 3u]);
    }
    v[0] = v0;
    v[1] = v1;
}

struct Handler {
    virtual ~Handler() = default;
    virtual uint64_t step(uint64_t x, uint32_t i) const = 0;
};
struct MulHandler final : Handler {
    uint64_t step(uint64_t x, uint32_t i) const override {
        return rotl64(x ^ (0x9E3779B97F4A7C15ULL + i), (uint8_t)((i % 29u) + 1u)) * 0xBF58476D1CE4E5B9ULL;
    }
};
struct MixHandler final : Handler {
    uint64_t step(uint64_t x, uint32_t i) const override {
        return splitmix_step(x + ((uint64_t)i * 0x517CC1B727220A95ULL));
    }
};

__declspec(noinline) int guarded_probe(int v) {
    if ((v & 63) == 41)
        throw std::runtime_error("probe_trap");
    return (v * 7) ^ 0x5A5A;
}

int main() {
    std::vector<uint32_t> vals(512);
    uint64_t seed = 0xCAFEBABE12345678ULL;
    for (size_t i = 0; i < vals.size(); ++i) {
        seed = splitmix_step(seed + i);
        vals[i] = (uint32_t)(seed ^ (seed >> 32));
    }
    std::sort(vals.begin(), vals.end());

    uint32_t xtea_pair[2] = { vals[17], vals[291] };
    const uint32_t key[4] = { 0x11223344u, 0x55667788u, 0x99AABBCCu, 0xDDEEFF00u };
    xtea_rounds(xtea_pair, key);

    MulHandler mh;
    MixHandler xh;
    const Handler* table[2] = { &mh, &xh };
    uint64_t state = ((uint64_t)xtea_pair[0] << 32) | xtea_pair[1];
    for (uint32_t i = 0; i < 640u; ++i)
        state = table[i & 1u]->step(state, i);

    int caught = 0;
    int probe_acc = 0;
    for (int i = 0; i < 256; ++i) {
        try {
            probe_acc += guarded_probe(i);
        } catch (const std::exception&) {
            ++caught;
        }
    }

    std::array<uint64_t, 4> slot_acc{};
    std::vector<std::thread> workers;
    for (size_t tid = 0; tid < slot_acc.size(); ++tid) {
        workers.emplace_back([&, tid]() {
            uint64_t acc = state ^ (uint64_t)(tid * 0x9E3779B97F4A7C15ULL);
            for (int k = 0; k < 500; ++k)
                acc = splitmix_step(acc + (uint64_t)vals[(tid * 64 + k) % vals.size()]);
            slot_acc[tid] = acc;
        });
    }
    for (auto& w : workers) w.join();

    uint64_t final_acc = state ^ (uint64_t)probe_acc ^ (uint64_t)caught;
    for (uint64_t s : slot_acc) final_acc ^= s;
    uint32_t digest = fnv1a_buf(reinterpret_cast<const uint8_t*>(&final_acc), sizeof(final_acc));
    std::printf("sys_pdbless_ok=1 state=%016llx caught=%d probe=%d digest=%08x\n",
        (unsigned long long)final_acc, caught, probe_acc, digest);
    return 0;
}
