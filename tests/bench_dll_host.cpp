#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

typedef uint64_t (*fn_digest_t)(uint64_t, uint32_t);
typedef uint32_t (*fn_xform_t)(uint8_t*, uint32_t, uint32_t);

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: bench_dll_host <dll_path>\n");
        return 2;
    }
    HMODULE h = LoadLibraryA(argv[1]);
    if (!h) {
        fprintf(stderr, "LoadLibraryA(%s) failed: %lu\n", argv[1], GetLastError());
        return 1;
    }
    auto f_digest = (fn_digest_t)GetProcAddress(h, "dll_compute_digest");
    auto f_xform  = (fn_xform_t)GetProcAddress(h, "dll_transform_buffer");
    if (!f_digest || !f_xform) {
        fprintf(stderr, "GetProcAddress failed\n");
        FreeLibrary(h);
        return 1;
    }
    uint64_t d1 = f_digest(0x1122334455667788ULL, 2500);
    uint64_t d2 = f_digest(d1, 1000);

    uint8_t buf[256];
    for (uint32_t i = 0; i < 256; ++i)
        buf[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
    uint32_t crc = f_xform(buf, 256, 0xDEADBEEFu);

    uint32_t sum = 0;
    for (uint32_t i = 0; i < 256; ++i)
        sum = sum * 31u + buf[i];

    printf("digest1=%016llx digest2=%016llx crc=%08x sum=%08x\n",
           (unsigned long long)d1, (unsigned long long)d2, crc, sum);
    FreeLibrary(h);
    return 0;
}
