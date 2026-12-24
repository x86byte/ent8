#include <windows.h>

extern "C" __declspec(dllexport) int __cdecl Add(int a, int b) {
    return a + b;
}

extern "C" __declspec(dllexport) int __cdecl Multiply(int a, int b) {
    int r = 0;
    for (int i = 0; i < b; i++)
        r += a;
    return r;
}

extern "C" __declspec(dllexport) int __cdecl Factorial(int n) {
    if (n <= 1)
        return 1;
    return n * Factorial(n - 1);
}

extern "C" __declspec(dllexport) int __cdecl Fibonacci(int n) {
    if (n <= 0)
        return 0;
    if (n == 1)
        return 1;
    int a = 0, b = 1;
    for (int i = 2; i <= n; i++) {
        int t = a + b;
        a = b;
        b = t;
    }
    return b;
}

extern "C" __declspec(dllexport) int __cdecl IsPrime(int n) {
    if (n < 2)
        return 0;
    if (n == 2)
        return 1;
    if (n % 2 == 0)
        return 0;
    for (int i = 3; (long long)i * i <= n; i += 2) {
        if (n % i == 0)
            return 0;
    }
    return 1;
}

extern "C" __declspec(dllexport) int __cdecl GCD(int a, int b) {
    while (b != 0) {
        int t = b;
        b = a % b;
        a = t;
    }
    return a;
}

extern "C" __declspec(dllexport) int __cdecl Power(int base, int exp) {
    int r = 1;
    for (int i = 0; i < exp; i++)
        r *= base;
    return r;
}

extern "C" __declspec(dllexport) int __cdecl ReverseNumber(int n) {
    int rev = 0;
    while (n != 0) {
        rev = rev * 10 + n % 10;
        n /= 10;
    }
    return rev;
}

extern "C" __declspec(dllexport) int __cdecl CountBits(unsigned int n) {
    int c = 0;
    while (n) {
        c += n & 1;
        n >>= 1;
    }
    return c;
}

extern "C" __declspec(dllexport) int __cdecl BubbleSort(int* arr, int len) {
    for (int i = 0; i < len - 1; i++)
        for (int j = 0; j < len - i - 1; j++)
            if (arr[j] > arr[j + 1]) {
                int t = arr[j];
                arr[j] = arr[j + 1];
                arr[j + 1] = t;
            }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(hModule);
    return TRUE;
}
