#include <Windows.h>
#include <cstdio>
#include <cstdint>

using namespace std;

int main(int argc, char** argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: huge_dll_host <dll>\n");
        return 2;
    }
    HMODULE h = LoadLibraryA(argv[1]);
    if (!h) {
        fprintf(stderr, "LoadLibraryA failed: %lu\n", GetLastError());
        return 3;
    }
    auto add_fn = reinterpret_cast<int(__cdecl*)(int, int)>(GetProcAddress(h, "Add"));
    auto mul_fn = reinterpret_cast<int(__cdecl*)(int, int)>(GetProcAddress(h, "Multiply"));
    auto fac_fn = reinterpret_cast<int(__cdecl*)(int)>(GetProcAddress(h, "Factorial"));
    auto fib_fn = reinterpret_cast<int(__cdecl*)(int)>(GetProcAddress(h, "Fibonacci"));
    auto pri_fn = reinterpret_cast<int(__cdecl*)(int)>(GetProcAddress(h, "IsPrime"));
    auto gcd_fn = reinterpret_cast<int(__cdecl*)(int, int)>(GetProcAddress(h, "GCD"));
    auto pow_fn = reinterpret_cast<int(__cdecl*)(int, int)>(GetProcAddress(h, "Power"));
    auto rev_fn = reinterpret_cast<int(__cdecl*)(int)>(GetProcAddress(h, "ReverseNumber"));
    auto cnt_fn = reinterpret_cast<int(__cdecl*)(unsigned int)>(GetProcAddress(h, "CountBits"));
    auto srt_fn = reinterpret_cast<int(__cdecl*)(int*, int)>(GetProcAddress(h, "BubbleSort"));
    if (!add_fn || !mul_fn || !fac_fn || !fib_fn || !pri_fn || !gcd_fn || !pow_fn || !rev_fn || !cnt_fn || !srt_fn) {
        fprintf(stderr, "missing export\n");
        FreeLibrary(h);
        return 4;
    }
    int arr[5] = {5, 1, 4, 2, 3};
    const int srt_res = srt_fn(arr, 5);
    printf("add=%d mul=%d fac=%d fib=%d prime=%d gcd=%d pow=%d rev=%d bits=%d srt=%d:%d,%d,%d,%d,%d\n", add_fn(17, 25),
           mul_fn(6, 7), fac_fn(6), fib_fn(10), pri_fn(97), gcd_fn(48, 18), pow_fn(3, 5), rev_fn(12345),
           cnt_fn(0xF0F00F0Fu), srt_res, arr[0], arr[1], arr[2], arr[3], arr[4]);
    FreeLibrary(h);
    return 0;
}
