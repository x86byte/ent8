#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <numeric>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace std;

static uint64_t xorshift64(uint64_t& s) {
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    return s;
}

static uint32_t fnv1a(const uint8_t* p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

struct Base {
    virtual ~Base() = default;
    virtual uint64_t calc(uint64_t v) const = 0;
};

struct Add : Base {
    uint64_t calc(uint64_t v) const override { return v + 0x9e3779b97f4a7c15ULL; }
};

struct Xor : Base {
    uint64_t calc(uint64_t v) const override { return v ^ 0xbf58476d1ce4e5b9ULL; }
};

static int may_throw(int v) {
    if (v == 7777)
        throw runtime_error("boom");
    return v * 3 + 1;
}

static void worker(vector<uint32_t>& out, uint32_t seed) {
    uint64_t s = 0x12345678ULL ^ seed;
    uint32_t acc = seed;
    for (int i = 0; i < 2000; ++i) {
        uint64_t v = xorshift64(s);
        acc ^= (uint32_t)v + (uint32_t)(v >> 32) + (uint32_t)i;
        acc = (acc << 5) | (acc >> 27);
    }
    out[seed % out.size()] = acc;
}

int main() {
    uint64_t s = 0xD1B54A32D192ED03ULL;
    vector<uint32_t> vals;
    vals.reserve(1024);
    for (int i = 0; i < 1024; ++i)
        vals.push_back((uint32_t)xorshift64(s));

    array<uint8_t, 256> buf{};
    for (size_t i = 0; i < buf.size(); ++i)
        buf[i] = (uint8_t)(vals[i] ^ (vals[i + 256] >> 8));

    sort(vals.begin(), vals.end());
    uint64_t sum = 0;
    for (size_t i = 0; i < vals.size(); i += 7)
        sum += vals[i];

    Add a;
    Xor x;
    const Base* objs[2] = {&a, &x};
    uint64_t v = 42;
    for (int i = 0; i < 1000; ++i)
        v = objs[i & 1]->calc(v + i);

    int caught = 0;
    int tw = 0;
    for (int i = 0; i < 200; ++i) {
        try {
            tw += may_throw(i == 150 ? 7777 : i);
        } catch (const exception&) {
            caught++;
        }
    }

    vector<uint32_t> tout(8, 0);
    vector<thread> ts;
    for (uint32_t i = 0; i < 8; ++i)
        ts.emplace_back(worker, ref(tout), i);
    for (auto& t : ts)
        t.join();
    uint32_t thread_mix = 0;
    for (uint32_t x : tout)
        thread_mix ^= x;

    uint32_t hash = fnv1a(buf.data(), buf.size());
    printf("cpp_ok=1 sum=%016llx v=%016llx caught=%d tw=%d hash=%08x thread=%08x\n", (unsigned long long)sum,
           (unsigned long long)v, caught, tw, hash, thread_mix);
    return 0;
}
