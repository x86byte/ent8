#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <cstring>

using namespace std;

typedef uint64_t(__cdecl* fn_digest_t)(uint64_t, uint32_t);
typedef uint32_t(__cdecl* fn_xform_t)(uint8_t*, uint32_t, uint32_t);

static void write_u32(uint8_t* p, uint32_t v) {
    memcpy(p, &v, 4);
}

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: dll_host_cpp <dll>\n");
        return 2;
    }
    HMODULE h = LoadLibraryA(argv[1]);
    if (!h) {
        fprintf(stderr, "LoadLibraryA failed %lu\n", GetLastError());
        return 3;
    }
    auto digest = (fn_digest_t)GetProcAddress(h, "dll_compute_digest");
    auto xform = (fn_xform_t)GetProcAddress(h, "dll_transform_buffer");
    if (!digest || !xform) {
        fprintf(stderr, "exports missing\n");
        return 4;
    }

    uint64_t d1 = digest(0x1122334455667788ULL, 1000);
    uint64_t d2 = digest(d1 ^ 0xA5A5A5A5A5A5A5A5ULL, 777);

    uint8_t buf[256];
    for (int i = 0; i < 256; ++i)
        buf[i] = (uint8_t)(i * 7 + 3);
    uint32_t crc = xform(buf, 256, 0x9EDCBA98u);
    uint32_t mix = 0;
    for (int i = 0; i < 256; i += 4) {
        uint32_t v;
        memcpy(&v, buf + i, 4);
        mix ^= v;
    }

    printf("cpp_dll_ok=1 d1=%016llx d2=%016llx crc=%08x mix=%08x\n", (unsigned long long)d1, (unsigned long long)d2,
           crc, mix);
    FreeLibrary(h);
    return 0;
}
