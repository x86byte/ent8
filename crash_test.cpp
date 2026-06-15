#include <windows.h>
#include <stdio.h>
#include <dbghelp.h>
#include <psapi.h>
#pragma comment(lib, "dbghelp.lib")

int main(int argc, char* argv[]) {
    if (argc < 2) { printf("Usage: crash_test.exe <target>\n"); return 1; }

    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(argv[1], NULL, NULL, NULL, FALSE,
                        DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi)) {
        printf("CreateProcess failed: %u\n", GetLastError());
        return 1;
    }

    DEBUG_EVENT de;
    BOOL waiting = TRUE;
    while (waiting) {
        if (!WaitForDebugEvent(&de, 30000)) {
            printf("No debug event (target may have exited)\n");
            break;
        }

        DWORD continueStatus = DBG_CONTINUE;

        if (de.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            auto& exc = de.u.Exception;
            if (!exc.dwFirstChance) {
                printf("\n=== Second-chance exception ===\n");
                printf("Exception code: 0x%08X\n", exc.ExceptionRecord.ExceptionCode);
                printf("Exception address: 0x%p\n", exc.ExceptionRecord.ExceptionAddress);
                if (exc.ExceptionRecord.ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
                    printf("Access violation: %s address 0x%p\n",
                           exc.ExceptionRecord.ExceptionInformation[0] ? "WRITE" : "READ",
                           (void*)exc.ExceptionRecord.ExceptionInformation[1]);
                }

                HANDLE hThread = OpenThread(THREAD_ALL_ACCESS, FALSE, de.dwThreadId);
                if (hThread) {
                    CONTEXT ctx = { CONTEXT_FULL };
                    if (GetThreadContext(hThread, &ctx)) {
                        printf("\nRegisters:\n");
                        printf("  RAX=0x%016llX  RBX=0x%016llX  RCX=0x%016llX  RDX=0x%016llX\n",
                               ctx.Rax, ctx.Rbx, ctx.Rcx, ctx.Rdx);
                        printf("  RSI=0x%016llX  RDI=0x%016llX  RBP=0x%016llX  RSP=0x%016llX\n",
                               ctx.Rsi, ctx.Rdi, ctx.Rbp, ctx.Rsp);
                        printf("  RIP=0x%016llX\n", ctx.Rip);
                        printf("  R8 =0x%016llX  R9 =0x%016llX  R10=0x%016llX  R11=0x%016llX\n",
                               ctx.R8, ctx.R9, ctx.R10, ctx.R11);
                        printf("  R12=0x%016llX  R13=0x%016llX  R14=0x%016llX  R15=0x%016llX\n",
                               ctx.R12, ctx.R13, ctx.R14, ctx.R15);

                        HANDLE hProc = de.dwProcessId == pi.dwProcessId
                                       ? pi.hProcess
                                       : OpenProcess(PROCESS_ALL_ACCESS, FALSE, de.dwProcessId);
                        if (hProc) {
                            SymInitialize(hProc, NULL, TRUE);
                            STACKFRAME64 sf = {};
                            sf.AddrPC.Offset    = ctx.Rip;
                            sf.AddrPC.Mode      = AddrModeFlat;
                            sf.AddrStack.Offset = ctx.Rsp;
                            sf.AddrStack.Mode   = AddrModeFlat;
                            sf.AddrFrame.Offset = ctx.Rbp;
                            sf.AddrFrame.Mode   = AddrModeFlat;

                            printf("\nCall stack:\n");
                            for (int i = 0; i < 32; i++) {
                                if (!StackWalk64(IMAGE_FILE_MACHINE_AMD64, hProc, hThread,
                                                 &sf, &ctx, NULL,
                                                 SymFunctionTableAccess64,
                                                 SymGetModuleBase64, NULL))
                                    break;
                                if (sf.AddrPC.Offset == 0) break;
                                char buf[sizeof(SYMBOL_INFO) + 256] = {};
                                auto* sym = (SYMBOL_INFO*)buf;
                                sym->SizeOfStruct = sizeof(SYMBOL_INFO);
                                sym->MaxNameLen   = 255;
                                DWORD64 disp = 0;
                                CHAR modname[MAX_PATH] = {};
                                if (SymFromAddr(hProc, sf.AddrPC.Offset, &disp, sym)) {
                                    HMODULE hMod = NULL;
                                    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                                                       (LPCSTR)sf.AddrPC.Offset, &hMod);
                                    if (hMod) GetModuleBaseNameA(hProc, hMod, modname, sizeof(modname));
                                    printf("    %s!%s+0x%llX\n",
                                           modname[0] ? modname : "?", sym->Name, disp);
                                } else {
                                    HMODULE hMod = NULL;
                                    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                                                       (LPCSTR)sf.AddrPC.Offset, &hMod);
                                    if (hMod) GetModuleBaseNameA(hProc, hMod, modname, sizeof(modname));
                                    printf("    0x%llX (%s)\n", sf.AddrPC.Offset, modname[0] ? modname : "?");
                                }
                            }
                            SymCleanup(hProc);
                            if (hProc != pi.hProcess) CloseHandle(hProc);
                        }
                    }
                    CloseHandle(hThread);
                }
                waiting = FALSE;
            }
        } else if (de.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            printf("Process exited normally\n");
            break;
        }

        ContinueDebugEvent(de.dwProcessId, de.dwThreadId, continueStatus);
    }

    TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return 0;
}
