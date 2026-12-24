#include <windows.h>
#include <stdio.h>
typedef int(__cdecl* FII)(int, int);
typedef int(__cdecl* FI)(int);
typedef int(__cdecl* FUI)(unsigned int);
typedef int(__cdecl* FBI)(int*, int);

int main() {
    HMODULE h = LoadLibraryA("huge_dll.dll");
    if (!h) {
        printf("FAIL: LoadLibrary err=%lu\n", GetLastError());
        return 1;
    }
    FII Add = (FII)GetProcAddress(h, "Add"), Multiply = (FII)GetProcAddress(h, "Multiply");
    FII GCD = (FII)GetProcAddress(h, "GCD"), Power = (FII)GetProcAddress(h, "Power");
    FI Factorial = (FI)GetProcAddress(h, "Factorial"), Fibonacci = (FI)GetProcAddress(h, "Fibonacci");
    FI IsPrime = (FI)GetProcAddress(h, "IsPrime"), ReverseNumber = (FI)GetProcAddress(h, "ReverseNumber");
    FUI CountBits = (FUI)GetProcAddress(h, "CountBits");
    FBI BubbleSort = (FBI)GetProcAddress(h, "BubbleSort");
    int pass = 0, fail = 0;
#define C(n, e, x)                                                                                                     \
    do {                                                                                                               \
        int g = (e);                                                                                                   \
        if (g == (x)) {                                                                                                \
            pass++;                                                                                                    \
        } else {                                                                                                       \
            printf("FAIL %s=%d exp %d\n", n, g, x);                                                                    \
            fail++;                                                                                                    \
        }                                                                                                              \
    } while (0)
    C("Add(3,4)", Add(3, 4), 7);
    C("Add(100,200)", Add(100, 200), 300);
    C("Mul(6,7)", Multiply(6, 7), 42);
    C("Mul(0,999)", Multiply(0, 999), 0);
    C("Fact(5)", Factorial(5), 120);
    C("Fact(10)", Factorial(10), 3628800);
    C("Fib(10)", Fibonacci(10), 55);
    C("Fib(20)", Fibonacci(20), 6765);
    C("Prime(17)", IsPrime(17), 1);
    C("Prime(4)", IsPrime(4), 0);
    C("Prime(97)", IsPrime(97), 1);
    C("GCD(12,8)", GCD(12, 8), 4);
    C("GCD(100,75)", GCD(100, 75), 25);
    C("Pow(2,10)", Power(2, 10), 1024);
    C("Pow(3,5)", Power(3, 5), 243);
    C("Rev(1234)", ReverseNumber(1234), 4321);
    C("Bits(0xFF)", CountBits(0xFF), 8);
    C("Bits(0x1001)", CountBits(0x1001), 2);
    int a1[] = {5, 3, 1, 4, 2};
    BubbleSort(a1, 5);
    C("Sort1", a1[0] == 1 && a1[4] == 5, 1);
    int a2[] = {10, 9, 8, 7, 6, 5};
    BubbleSort(a2, 6);
    C("Sort2", a2[0] == 5 && a2[5] == 10, 1);
    printf("=== %d passed %d failed ===\n", pass, fail);
    FreeLibrary(h);
    return fail;
}
