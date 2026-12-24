/* ###
 * IP: ent8
 * Copyright (c) 2026 x86byte
 *
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * You may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.gnu.org/licenses/agpl-3.0.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "ent8/Core/Ent8Engine.hpp"
#include "ent8/Core/OepVm.hpp"
#include "ent8/Support/Ent8Macros.hpp"
#include <algorithm>
#include <cstring>
#ifdef _WIN32
#include <intrin.h>
#include <Windows.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#endif
#include <set>
#include <stdexcept>
#include <vector>

using namespace std;

void obfuscator::inject_entry_trampoline(PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_stub) {
    uint8_t* buf = pe->buffer()->data();
    auto* nt = pe->nt();
    auto* opt = &nt->OptionalHeader;
    auto* fh = pe->file_hdr();

    const uint32_t orig_ep = opt->AddressOfEntryPoint;
    if (orig_ep == 0) {
        dbg_log("[dbg] AddressOfEntryPoint is 0 (/NOENTRY image) — skipping entry trampoline\n");
        return;
    }

    const uint64_t buf_sz64 = pe->buffer()->size();
    if (!sec_keys || !sec_stub || (uint64_t)sec_keys->VirtualAddress + PE_NDATA_TABLES_OFFSET > buf_sz64 ||
        sec_keys->SizeOfRawData < PE_NDATA_TABLES_OFFSET)
        throw runtime_error("inject_entry_trampoline: .ndata buffer out of bounds");
    const uint32_t ndata_rva = sec_keys->VirtualAddress;

    // Resolve directly to relocated .textx body when the entry function was relocated.
    uint32_t target_ep = orig_ep;
    if (auto* txt_s = pe->section(".text")) {
        if (orig_ep >= txt_s->VirtualAddress &&
            orig_ep < txt_s->VirtualAddress + max(txt_s->Misc.VirtualSize, txt_s->SizeOfRawData)) {
            const uint32_t ep_off = orig_ep - txt_s->VirtualAddress;
            for (const auto& fn : functions) {
                if (fn.offset == ep_off && !fn.has_jumptables && fn.compacted_size > 0 &&
                    fn.reloc_base_va >= reinterpret_cast<uint64_t>(buf)) {
                    const uint64_t rel_rva = fn.reloc_base_va - reinterpret_cast<uint64_t>(buf);
                    if (rel_rva > 0 && rel_rva < buf_sz64)
                        target_ep = static_cast<uint32_t>(rel_rva);
                    break;
                }
            }
        }
    }

    // Scatter secret key, EP, TLS, VM metadata, and resolver slots across randomized .ndata noise region.
    for (uint32_t d_off = 0; d_off < 256u; d_off += 4u) {
        uint32_t dj = ent8_rand32() ^ (d_off * 0x9E3779B9u);
        memcpy(buf + ndata_rva + d_off, &dj, sizeof(dj));
    }
    const auto oep_slots = ent8::oep::pick_scattered_slots();
    const uint32_t resolver_slot_off = oep_slots.resolver_off;
    const array<uint32_t, 4> oep_key_shares = {ent8_rand32() | 0x01010101u, ent8_rand32() | 0x02040811u,
                                               ent8_rand32() | 0x10204081u, ent8_rand32() | 0x80402011u};
    for (size_t i = 0; i < 4; ++i)
        memcpy(buf + ndata_rva + oep_slots.key_offs[i], &oep_key_shares[i], 4);

    static_assert(offsetof(Ent8SealHeader, session_salt) == 0u, "Ent8SealHeader::session_salt offset mismatch");
    static_assert(offsetof(Ent8SealHeader, tamper_cookie) == 16u, "Ent8SealHeader::tamper_cookie offset mismatch");
    asmjit::JitRuntime oep_rt;
    ent8::oep::Plan oep_vm{};
    oep_vm.init_random();
    const bool is_dll_img = (fh->Characteristics & IMAGE_FILE_DLL) != 0;
    bool early_has_tls = false;
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS &&
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0) {
        const uint32_t t_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
        if (static_cast<uint64_t>(t_rva) + sizeof(IMAGE_TLS_DIRECTORY64) <= buf_sz64) {
            uint64_t cb_va = 0;
            memcpy(&cb_va, buf + t_rva + offsetof(IMAGE_TLS_DIRECTORY64, AddressOfCallBacks), sizeof(cb_va));
            if (cb_va >= opt->ImageBase && (cb_va - opt->ImageBase) + sizeof(uint64_t) <= buf_sz64) {
                uint64_t cb0 = 0;
                memcpy(&cb0, buf + (cb_va - opt->ImageBase), sizeof(cb0));
                if (cb0 != 0)
                    early_has_tls = true;
            }
        }
    }
    const uint32_t cookie_ok = cookie_ok_;
    const uint32_t cookie_poison = cookie_poison_;
    auto oep_eng = oep_vm.emit_x64(oep_rt, oep_slots, true, opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE, !is_dll_img,
                                   !early_has_tls, cookie_ok);
    const uint32_t vm_code_sz = oep_eng.code_sz();
    const uint32_t vm_htab_sz = 256u * 4u;
    const uint32_t vm_sbox_sz = 512u;
    const uint32_t vm_bc_sz = oep_vm.bytecode_size();
    uint32_t code_sealed_end = total_size_used;
    uint32_t vm_code_rva = 0u, vm_htab_rva = 0u, vm_sbox_rva = 0u, vm_bc_rva = 0u;
    if (sec_code_) {
        const uint32_t code_off = (total_size_used + 15u) & ~15u;
        const uint32_t htab_off = (code_off + vm_code_sz + 15u) & ~15u;
        const uint32_t sbox_off = (htab_off + vm_htab_sz + 15u) & ~15u;
        const uint32_t bc_off = (sbox_off + vm_sbox_sz + 15u) & ~15u;
        const uint32_t end_off = bc_off + vm_bc_sz;
        if (end_off <= sec_code_->SizeOfRawData &&
            static_cast<uint64_t>(sec_code_->VirtualAddress) + end_off <= buf_sz64) {
            code_sealed_end = code_off;
            vm_code_rva = sec_code_->VirtualAddress + code_off;
            vm_htab_rva = sec_code_->VirtualAddress + htab_off;
            vm_sbox_rva = sec_code_->VirtualAddress + sbox_off;
            vm_bc_rva = sec_code_->VirtualAddress + bc_off;
            memcpy(buf + vm_code_rva, oep_eng.code.data(), oep_eng.code.size());
            total_size_used = end_off;
        } else {
            throw runtime_error("inject_entry_trampoline: no space for OEP VM engine");
        }
    } else {
        throw runtime_error("inject_entry_trampoline: missing code section for OEP VM engine");
    }

    // ---- 1. Hide sensitive KERNEL32.dll imports in .idata ----
    struct HiddenIatEntry {
        uint32_t iat_rva;
        uint32_t fnv_hash;
    };

    vector<HiddenIatEntry> hidden_iats;
    vector<pair<uint32_t, uint32_t>> ro_restore_ranges;
    auto mark_section_rw_for_init = [&](PIMAGE_SECTION_HEADER sec_hdr) {
        if (!sec_hdr)
            return;
        if ((sec_hdr->Characteristics & IMAGE_SCN_MEM_WRITE) == 0u) {
            if ((sec_hdr->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0u) {
                const uint32_t rva = sec_hdr->VirtualAddress;
                const uint32_t sz = sec_hdr->Misc.VirtualSize ? sec_hdr->Misc.VirtualSize : sec_hdr->SizeOfRawData;
                if (rva && sz) {
                    bool seen = false;
                    for (const auto& r : ro_restore_ranges) {
                        if (r.first == rva) {
                            seen = true;
                            break;
                        }
                    }
                    if (!seen)
                        ro_restore_ranges.emplace_back(rva, sz);
                }
            }
            sec_hdr->Characteristics |= IMAGE_SCN_MEM_WRITE;
        }
    };
    // Helper: confirm an API exists as a non-forwarded export in kernel32/kernelbase/ntdll
    // so the runtime PEB export walker can always resolve it safely without forwarder parsing.
    auto is_non_forwarded_core_export = [](const char* api_name) -> bool {
#ifdef _WIN32
        static const char* const kCoreMods[] = {"kernel32.dll", "kernelbase.dll", "ntdll.dll"};
        for (const char* mname : kCoreMods) {
            HMODULE hm = GetModuleHandleA(mname);
            if (!hm)
                continue;
            auto* base = reinterpret_cast<const uint8_t*>(hm);
            auto* dos_h = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
            if (dos_h->e_magic != IMAGE_DOS_SIGNATURE || dos_h->e_lfanew <= 0)
                continue;
            auto* nt_h = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos_h->e_lfanew);
            if (nt_h->Signature != IMAGE_NT_SIGNATURE ||
                nt_h->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT)
                continue;
            const auto& exp_dd = nt_h->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (!exp_dd.VirtualAddress || !exp_dd.Size)
                continue;
            auto* ed = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + exp_dd.VirtualAddress);
            const auto* names = reinterpret_cast<const uint32_t*>(base + ed->AddressOfNames);
            const auto* ords = reinterpret_cast<const uint16_t*>(base + ed->AddressOfNameOrdinals);
            const auto* funcs = reinterpret_cast<const uint32_t*>(base + ed->AddressOfFunctions);
            for (DWORD ni = 0; ni < ed->NumberOfNames; ++ni) {
                const char* en = reinterpret_cast<const char*>(base + names[ni]);
                if (strcmp(en, api_name) == 0) {
                    const uint32_t frva = funcs[ords[ni]];
                    if (frva >= exp_dd.VirtualAddress && frva < exp_dd.VirtualAddress + exp_dd.Size)
                        break; // forwarded in this DLL; keep searching other core DLLs
                    return frva != 0u;
                }
            }
        }
        return false;
#else
        // On non-Windows hosts we cannot inspect live kernel32/kernelbase/ntdll export tables.
        // Exclude the 8 APIs known to be forwarded-only across Windows 11 core DLLs; the
        // runtime PEB walker skips forwarded entries and resolves direct exports across all 3 DLLs.
        static const char* const kForwardedOnly[] = {
            "HeapAlloc",
            "HeapReAlloc",
            "HeapSize",
            "InitializeCriticalSection",
            "EnterCriticalSection",
            "LeaveCriticalSection",
            "DeleteCriticalSection",
            "InitializeSListHead",
        };
        for (const char* fw : kForwardedOnly) {
            if (strcmp(api_name, fw) == 0)
                return false;
        }
        return true;
#endif
    };
    uint32_t total_imp_count = 0u;
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT &&
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0) {
        const uint32_t imp_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        const uint32_t imp_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
        const uint64_t imp_end = (imp_sz > 0) ? min<uint64_t>(buf_sz64, (uint64_t)imp_rva + imp_sz) : buf_sz64;
        for (uint64_t doff = imp_rva; doff + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= imp_end;
             doff += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(buf + doff);
            if (desc->Name == 0 && desc->FirstThunk == 0)
                break;
            if (desc->Name == 0 || desc->Name >= buf_sz64)
                continue;
            const char* dll_name = reinterpret_cast<const char*>(buf + desc->Name);
            const size_t dll_max = (size_t)(buf_sz64 - desc->Name);
            if (strnlen(dll_name, dll_max) == dll_max)
                continue;
            uint32_t ilt_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            uint32_t iat_rva = desc->FirstThunk;
            if (!ilt_rva || !iat_rva || (uint64_t)ilt_rva >= buf_sz64 || (uint64_t)iat_rva >= buf_sz64)
                continue;
            auto* ilt = reinterpret_cast<uint64_t*>(buf + ilt_rva);
            const size_t max_thunks = min<size_t>((size_t)((buf_sz64 - ilt_rva) / sizeof(uint64_t)),
                                                  (size_t)((buf_sz64 - iat_rva) / sizeof(uint64_t)));
            for (size_t ti = 0; ti < max_thunks && ilt[ti] != 0; ++ti)
                ++total_imp_count;
            const bool is_target_dll =
                (_stricmp(dll_name, "KERNEL32.dll") == 0) || (_stricmp(dll_name, "KERNELBASE.dll") == 0) ||
                (_stricmp(dll_name, "ntdll.dll") == 0) || (_strnicmp(dll_name, "api-ms-win-core-", 16) == 0);
            if (!is_target_dll)
                continue;
            static const char* const kSensitiveApis[] = {"IsDebuggerPresent",
                                                         "CheckRemoteDebuggerPresent",
                                                         "GetProcAddress",
                                                         "LoadLibraryA",
                                                         "LoadLibraryW",
                                                         "LoadLibraryExA",
                                                         "LoadLibraryExW",
                                                         "VirtualProtect",
                                                         "VirtualAlloc",
                                                         "VirtualFree",
                                                         "VirtualQuery",
                                                         "ReadProcessMemory",
                                                         "WriteProcessMemory",
                                                         "OutputDebugStringA",
                                                         "OutputDebugStringW",
                                                         "DebugBreak",
                                                         "GetModuleHandleA",
                                                         "GetModuleHandleW",
                                                         "GetModuleFileNameA",
                                                         "GetModuleFileNameW",
                                                         "CreateFileA",
                                                         "CreateFileW",
                                                         "ReadFile",
                                                         "WriteFile",
                                                         "CopyFileW",
                                                         "MoveFileExW",
                                                         "DeleteFileW",
                                                         "FindFirstFileW",
                                                         "FindFirstFileExW",
                                                         "FindNextFileW",
                                                         "FindClose",
                                                         "GetFullPathNameW",
                                                         "GetFileAttributesW",
                                                         "GetFileInformationByHandleEx",
                                                         "GetDiskFreeSpaceExW",
                                                         "CreateHardLinkW",
                                                         "CreateSymbolicLinkW",
                                                         "DeviceIoControl",
                                                         "CloseHandle",
                                                         "DuplicateHandle",
                                                         "GetCommandLineA",
                                                         "GetCommandLineW",
                                                         "GetEnvironmentVariableA",
                                                         "GetEnvironmentVariableW",
                                                         "GetWindowsDirectoryW",
                                                         "GetSystemDirectoryW",
                                                         "GetLocalTime",
                                                         "GetSystemTime",
                                                         "SetLocalTime",
                                                         "FileTimeToSystemTime",
                                                         "SystemTimeToFileTime",
                                                         "GetDateFormatW",
                                                         "GetTimeFormatW",
                                                         "QueryPerformanceCounter",
                                                         "GetTickCount64",
                                                         "GetTickCount",
                                                         "GetCurrentProcessId",
                                                         "GetCurrentThreadId",
                                                         "GetCurrentProcess",
                                                         "OpenThread",
                                                         "OpenProcess",
                                                         "GetSystemInfo",
                                                         "GetSystemTimeAsFileTime",
                                                         "IsProcessorFeaturePresent",
                                                         "MultiByteToWideChar",
                                                         "WideCharToMultiByte",
                                                         "CompareStringOrdinal",
                                                         "GetStdHandle",
                                                         "GetFileType",
                                                         "GetModuleHandleExW",
                                                         "GetModuleHandleExA",
                                                         "GetProcessHeap",
                                                         "HeapAlloc",
                                                         "HeapReAlloc",
                                                         "HeapFree",
                                                         "HeapSize",
                                                         "HeapSetInformation",
                                                         "GlobalAlloc",
                                                         "GlobalFree",
                                                         "LocalFree",
                                                         "SetLastError",
                                                         "GetLastError",
                                                         "SetErrorMode",
                                                         "SetUnhandledExceptionFilter",
                                                         "UnhandledExceptionFilter",
                                                         "GetEnvironmentStringsW",
                                                         "FreeEnvironmentStringsW",
                                                         "GetConsoleMode",
                                                         "GetConsoleOutputCP",
                                                         "GetConsoleWindow",
                                                         "GetConsoleTitleW",
                                                         "SetConsoleTitleW",
                                                         "SetConsoleCursorPosition",
                                                         "SetConsoleTextAttribute",
                                                         "ScrollConsoleScreenBufferW",
                                                         "FillConsoleOutputAttribute",
                                                         "ReadConsoleW",
                                                         "WriteConsoleW",
                                                         "GetACP",
                                                         "GetCPInfo",
                                                         "GetLocaleInfoW",
                                                         "FormatMessageW",
                                                         "GetThreadLocale",
                                                         "RegOpenKeyExW",
                                                         "RegQueryValueExW",
                                                         "RegGetValueW",
                                                         "RegEnumKeyExW",
                                                         "RegDeleteKeyExW",
                                                         "RegCloseKey",
                                                         "InitializeCriticalSection",
                                                         "EnterCriticalSection",
                                                         "LeaveCriticalSection",
                                                         "DeleteCriticalSection",
                                                         "CreateSemaphoreExW",
                                                         "ReleaseSemaphore",
                                                         "InitOnceBeginInitialize",
                                                         "InitOnceComplete",
                                                         "InitializeSListHead",
                                                         "RtlLookupFunctionEntry",
                                                         "RtlVirtualUnwind",
                                                         "NtOpenProcessToken",
                                                         "RtlReleaseRelativeName",
                                                         "Sleep",
                                                         "TerminateProcess"};
            auto is_sensitive = [&](const char* name) -> bool {
                for (const char* s : kSensitiveApis) {
                    if (strcmp(name, s) == 0)
                        return true;
                }
                return false;
            };
            uint64_t dummy_ilt = 0;
            uint64_t fallback_dummy_ilt = 0;
            for (size_t i = 0; i < max_thunks && ilt[i] != 0; ++i) {
                if (ilt[i] & IMAGE_ORDINAL_FLAG64)
                    continue;
                uint64_t ibn_rva = ilt[i] & 0x7FFFFFFFULL;
                if (ibn_rva + 3ULL > buf_sz64)
                    continue;
                const char* fn = reinterpret_cast<const char*>(buf + ibn_rva + 2);
                const size_t fn_max = (size_t)(buf_sz64 - (ibn_rva + 2));
                if (strnlen(fn, fn_max) == fn_max)
                    continue;
                if (!is_sensitive(fn) && fallback_dummy_ilt == 0)
                    fallback_dummy_ilt = ilt[i];
                if (strcmp(fn, "GetCurrentProcessId") == 0 || strcmp(fn, "GetLastError") == 0 ||
                    strcmp(fn, "QueryPerformanceCounter") == 0 || strcmp(fn, "GetTickCount64") == 0) {
                    dummy_ilt = ilt[i];
                    break;
                }
            }
            if (dummy_ilt == 0)
                dummy_ilt = fallback_dummy_ilt;
            if (dummy_ilt == 0)
                continue;
            for (size_t i = 0; i < max_thunks && ilt[i] != 0 && hidden_iats.size() < 256; ++i) {
                if (ilt[i] & IMAGE_ORDINAL_FLAG64)
                    continue;
                if (ilt[i] == dummy_ilt)
                    continue;
                uint64_t ibn_rva = ilt[i] & 0x7FFFFFFFULL;
                if (ibn_rva + 3ULL > buf_sz64)
                    continue;
                char* fn = reinterpret_cast<char*>(buf + ibn_rva + 2);
                const size_t fn_max = (size_t)(buf_sz64 - (ibn_rva + 2));
                const size_t fn_len = strnlen(fn, fn_max);
                if (fn_len == fn_max)
                    continue;
                if (!is_sensitive(fn))
                    continue;
                if (!is_non_forwarded_core_export(fn))
                    continue;
                uint32_t h = keyed_hash_cstr(fn);
                uint32_t slot_rva = iat_rva + (uint32_t)(i * sizeof(uint64_t));
                hidden_iats.push_back({slot_rva, h});
                memset(buf + ibn_rva, 0, 2 + fn_len);
                ilt[i] = dummy_ilt;
                if (auto* sec_hdr = pe->section_at_rva(slot_rva)) {
                    mark_section_rw_for_init(sec_hdr);
                }
            }
        }
    }
    last_hidden_imports = (uint32_t)hidden_iats.size();
    summary_.total_imports = total_imp_count;

    // ---- 2. Multi-cipher polymorphic .rdata string encryption (ASCII, UTF-16LE, Rust &str) ----
    uint8_t str_rot = (uint8_t)(5 + (ent8_rand32() % 11));
    uint32_t str_mul = (ent8_rand32() | 1u) | 0x01000001u;
    uint8_t aff_mul = (uint8_t)((ent8_rand32() & 0xFEu) | 1u);
    if (aff_mul == 1u)
        aff_mul = 0xB5u;
    uint8_t aff_inv = 1u;
    for (int ni = 0; ni < 4; ++ni)
        aff_inv = (uint8_t)(aff_inv * (uint8_t)(2u - aff_mul * aff_inv));

    struct EncStrEntry {
        uint32_t rva;
        uint32_t len_mode; // [23:0] = byte_len, [31:24] = cipher_mode (0..4)
        uint32_t key0;
        uint32_t key1;
    };

    vector<EncStrEntry> enc_strings;

    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
        if (auto* sec_rdata = pe->section(".rdata")) {
            const uint32_t buf_sz = (uint32_t)pe->buffer()->size();
            const uint32_t rd_start = (sec_rdata->VirtualAddress < buf_sz) ? sec_rdata->VirtualAddress : 0u;
            const uint32_t rd_span =
                (sec_rdata->VirtualAddress < buf_sz) ? min(sec_rdata->Misc.VirtualSize, sec_rdata->SizeOfRawData) : 0u;
            const uint32_t rd_end = (sec_rdata->VirtualAddress < buf_sz)
                                        ? (uint32_t)min<uint64_t>(buf_sz, (uint64_t)rd_start + rd_span)
                                        : 0u;
            const uint64_t img_base = opt->ImageBase;

            // Build protected interval list in .rdata so PE directories, .xdata unwind tables,
            // and .reloc pointer slots are never modified by string encryption.
            vector<pair<uint32_t, uint32_t>> excluded;
            for (uint32_t di = 0; di < opt->NumberOfRvaAndSizes && di < 16; ++di) {
                uint32_t dva = opt->DataDirectory[di].VirtualAddress;
                uint32_t dsz = opt->DataDirectory[di].Size;
                if (dva && dsz && (uint64_t)dva < buf_sz) {
                    uint32_t dend = (uint32_t)min<uint64_t>(buf_sz, (uint64_t)dva + dsz);
                    excluded.push_back({dva, dend});
                }
            }
            if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
                uint32_t p_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
                uint32_t p_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
                if (p_rva && p_sz && (uint64_t)p_rva + p_sz <= buf_sz) {
                    uint32_t np = p_sz / 12u;
                    for (uint32_t pi = 0; pi < np; ++pi) {
                        const auto* pe_ent = reinterpret_cast<const uint32_t*>(buf + p_rva + (size_t)pi * 12u);
                        uint32_t uw = pe_ent[2] & ~1u;
                        if (uw >= rd_start && (uint64_t)uw + 4u <= rd_end) {
                            uint8_t uflags = buf[uw] >> 3;
                            uint8_t ucodes = buf[uw + 2];
                            uint32_t usz = 4u + ((uint32_t)((ucodes + 1u) & ~1u) * 2u);
                            if (uflags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER | UNW_FLAG_CHAININFO))
                                usz += 64u;
                            excluded.push_back({uw, (uint32_t)min<uint64_t>(rd_end, (uint64_t)uw + usz)});
                        }
                    }
                }
            }

            unordered_set<uint32_t> reloc_dir64_rvas;
            if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
                uint32_t rel_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
                uint32_t rel_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
                if (rel_rva && rel_sz && (uint64_t)rel_rva + rel_sz <= buf_sz) {
                    uint32_t pos = 0;
                    while ((uint64_t)pos + sizeof(IMAGE_BASE_RELOCATION) <= rel_sz) {
                        const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(buf + rel_rva + pos);
                        if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
                            (uint64_t)pos + blk->SizeOfBlock > rel_sz)
                            break;
                        uint32_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                        const auto* ents = reinterpret_cast<const uint16_t*>(blk + 1);
                        for (uint32_t ei = 0; ei < cnt; ++ei) {
                            uint16_t typ = ents[ei] >> 12;
                            uint64_t tr64 = (uint64_t)blk->VirtualAddress + (ents[ei] & 0x0FFFu);
                            if (tr64 + 8ULL > buf_sz)
                                continue;
                            uint32_t tr = (uint32_t)tr64;
                            if (typ == IMAGE_REL_BASED_DIR64) {
                                reloc_dir64_rvas.insert(tr);
                                excluded.push_back({tr, tr + 8u});
                            } else if (typ != IMAGE_REL_BASED_ABSOLUTE) {
                                excluded.push_back({tr, tr + 4u});
                            }
                        }
                        pos += blk->SizeOfBlock;
                    }
                }
            }

            // Merge and sort protected intervals for O(log N) overlap queries.
            sort(excluded.begin(), excluded.end());
            vector<pair<uint32_t, uint32_t>> merged_excl;
            merged_excl.reserve(excluded.size());
            for (const auto& iv : excluded) {
                if (merged_excl.empty() || iv.first > merged_excl.back().second)
                    merged_excl.push_back(iv);
                else if (iv.second > merged_excl.back().second)
                    merged_excl.back().second = iv.second;
            }
            auto overlaps_excluded = [&](uint32_t s, uint32_t e) -> bool {
                auto it = upper_bound(merged_excl.begin(), merged_excl.end(), s,
                                      [](uint32_t val, const pair<uint32_t, uint32_t>& iv) { return val < iv.first; });
                if (it != merged_excl.end() && it->first < e)
                    return true;
                if (it != merged_excl.begin()) {
                    const auto& prev = *(it - 1);
                    if (prev.second > s)
                        return true;
                }
                return false;
            };

            auto is_printable_ascii = [](uint8_t c) -> bool {
                return (c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t';
            };

            struct RawStrCand {
                uint32_t rva;
                uint32_t blen;
                int priority; // 0 = high (app string), 1 = low (compiler panic path)
            };

            vector<RawStrCand> candidates;
            unordered_set<uint32_t> seen_starts;
            seen_starts.reserve(cached_str_cands.size() * 2u + 256u);

            auto classify_priority = [&](uint32_t rva, uint32_t blen) -> int {
                const char* p = reinterpret_cast<const char*>(buf + rva);
                if (blen >= 7 && (memcmp(p, "/rustc/", 7) == 0 || memcmp(p, "library\\", 8) == 0))
                    return 1;
                for (uint32_t k = 0; k + 6 <= blen; ++k) {
                    if (memcmp(p + k, ".rs", 3) == 0 || memcmp(p + k, "cargo\\", 6) == 0)
                        return 1;
                }
                return 0;
            };

            // Source A: Use pre-scanned LEA [rip + disp32] .rdata string candidates collected prior to compaction
            for (const auto& sc : cached_str_cands) {
                if (!seen_starts.insert(sc.rva).second)
                    continue;
                if (!overlaps_excluded(sc.rva, sc.rva + sc.blen))
                    candidates.push_back({sc.rva, sc.blen, sc.priority});
            }

            // Source B: Rust indirect (ptr, len) slices & static fmt::Arguments templates in .rdata
            for (uint32_t drva = rd_start; drva + 16u <= rd_end; drva += 8u) {
                if (!reloc_dir64_rvas.count(drva))
                    continue;
                uint64_t ptr_va = *reinterpret_cast<const uint64_t*>(buf + drva);
                if (ptr_va < img_base + rd_start || ptr_va >= img_base + rd_end)
                    continue;
                uint32_t srva = (uint32_t)(ptr_va - img_base);

                if (!reloc_dir64_rvas.count(drva + 8u)) {
                    uint64_t slen64 = *reinterpret_cast<const uint64_t*>(buf + drva + 8u);
                    if (slen64 >= 4 && slen64 <= 220) {
                        uint32_t slen = (uint32_t)slen64;
                        if (srva + slen <= rd_end && !(srva + 4 < rd_end && memcmp(buf + srva, ".?A", 3) == 0) &&
                            seen_starts.insert(srva).second) {
                            bool slice_ok = true;
                            int alpha_cnt = 0;
                            for (uint32_t k = 0; k < slen; ++k) {
                                uint8_t c = buf[srva + k];
                                if (!is_printable_ascii(c)) {
                                    slice_ok = false;
                                    break;
                                }
                                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                                    ++alpha_cnt;
                            }
                            if (slice_ok && alpha_cnt >= 2 && !overlaps_excluded(srva, srva + slen))
                                candidates.push_back({srva, slen, classify_priority(srva, slen)});
                        }
                    }
                }

                // Indirect static fmt::Arguments packed bytecode template: [L0][ASCII...][0x00 | >=0xC0]
                if (srva + 7u <= rd_end && buf[srva] >= 5u && buf[srva] <= 120u) {
                    const uint32_t L0 = buf[srva];
                    if (srva + 1u + L0 < rd_end && (buf[srva + 1u + L0] == 0u || buf[srva + 1u + L0] >= 0xC0u) &&
                        !(L0 >= 3 && memcmp(buf + srva + 1u, ".?A", 3) == 0)) {
                        bool f_ok = true;
                        int f_alpha = 0;
                        for (uint32_t k = 0; k < L0; ++k) {
                            uint8_t c = buf[srva + 1u + k];
                            if (!is_printable_ascii(c)) {
                                f_ok = false;
                                break;
                            }
                            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                                ++f_alpha;
                        }
                        if (f_ok && f_alpha >= 3 && !overlaps_excluded(srva + 1u, srva + 1u + L0) &&
                            seen_starts.insert(srva + 1u).second) {
                            candidates.push_back({srva + 1u, L0, classify_priority(srva + 1u, L0)});
                        }
                    }
                }

                // Indirect .rdata const wchar_t* UTF-16LE string pointer tables
                if ((srva & 1u) == 0u && srva + 10u <= rd_end && !seen_starts.count(srva)) {
                    uint32_t wlen = 0;
                    int walpha = 0;
                    bool wok = true;
                    while (srva + (wlen + 1u) * 2u <= rd_end && wlen <= 110u) {
                        uint8_t lo = buf[srva + wlen * 2u];
                        uint8_t hi = buf[srva + wlen * 2u + 1u];
                        if (lo == 0u && hi == 0u)
                            break;
                        if (hi != 0u || !is_printable_ascii(lo)) {
                            wok = false;
                            break;
                        }
                        if ((lo >= 'A' && lo <= 'Z') || (lo >= 'a' && lo <= 'z'))
                            ++walpha;
                        ++wlen;
                    }
                    uint32_t wbytes = (wlen + 1u) * 2u;
                    if (wok && wlen >= 4u && wlen <= 110u && walpha >= 2 && srva + wbytes <= rd_end &&
                        buf[srva + wlen * 2u] == 0u && buf[srva + wlen * 2u + 1u] == 0u &&
                        !overlaps_excluded(srva, srva + wbytes) && seen_starts.insert(srva).second) {
                        candidates.push_back({srva, wbytes, 0});
                    }
                }
            }

            // Source C: Inline [uint32 len][ASCII] literals in .rdata (e.g. merged Rust panic! messages)
            for (uint32_t drva = (rd_start + 3u) & ~3u; drva + 12u <= rd_end; drva += 4u) {
                uint32_t ilen = *reinterpret_cast<const uint32_t*>(buf + drva);
                if (ilen < 8u || ilen > 120u || drva + 4u + ilen > rd_end)
                    continue;
                uint32_t srva = drva + 4u;
                if (seen_starts.count(srva))
                    continue;
                if (srva + 4u <= rd_end && memcmp(buf + srva, ".?A", 3) == 0)
                    continue;
                bool ok = true;
                int alpha_cnt = 0;
                int space_cnt = 0;
                for (uint32_t k = 0; k < ilen; ++k) {
                    uint8_t c = buf[srva + k];
                    if (!is_printable_ascii(c)) {
                        ok = false;
                        break;
                    }
                    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                        ++alpha_cnt;
                    else if (c == ' ')
                        ++space_cnt;
                }
                if (ok && alpha_cnt >= 6 && space_cnt >= 1 && !overlaps_excluded(srva, srva + ilen) &&
                    seen_starts.insert(srva).second) {
                    candidates.push_back({srva, ilen, classify_priority(srva, ilen)});
                }
            }

            stable_sort(candidates.begin(), candidates.end(), [](const RawStrCand& a, const RawStrCand& b) {
                if (a.priority != b.priority)
                    return a.priority < b.priority;
                if (a.blen != b.blen)
                    return a.blen > b.blen;
                return a.rva < b.rva;
            });

            const uint32_t iat_tbl_bytes = (uint32_t)hidden_iats.size() * (uint32_t)sizeof(HiddenIatEntry);
            uint32_t keys_limit = (lazy_pool_start_ > 0) ? lazy_pool_start_ : sec_keys->SizeOfRawData;
            if (tramp_table_off_ > 0u && tramp_table_off_ < keys_limit)
                keys_limit = tramp_table_off_;
            const uint32_t max_str_cap =
                (keys_limit > PE_NDATA_TABLES_OFFSET + iat_tbl_bytes)
                    ? ((keys_limit - PE_NDATA_TABLES_OFFSET - iat_tbl_bytes) / (uint32_t)sizeof(EncStrEntry))
                    : 0u;

            vector<pair<uint32_t, uint32_t>> chosen_spans = lazy_str_spans_;
            for (const auto& cand : candidates) {
                if (enc_strings.size() >= max_str_cap)
                    break;
                bool clash = false;
                for (const auto& sp : chosen_spans) {
                    if (cand.rva < sp.second && (cand.rva + cand.blen) > sp.first) {
                        clash = true;
                        break;
                    }
                }
                if (clash)
                    continue;
                chosen_spans.push_back({cand.rva, cand.rva + cand.blen});

                uint8_t cmode = (uint8_t)(enc_strings.size() % 5u);
                uint32_t skey0 = (ent8_rand32() | 0x01010101u);
                uint32_t skey1 = (ent8_rand32() | 0x02040811u);

                if (cmode == 0u) {
                    // Mode 0: Dual-key ARX + odd-multiply stream cipher
                    for (uint32_t j = 0; j < cand.blen; ++j) {
                        uint32_t st = (skey0 + (j * 0x9E3779B1u)) ^ skey1;
                        st = ((st << str_rot) | (st >> (32 - str_rot))) * str_mul;
                        st ^= (st >> 16);
                        st ^= (st >> 8);
                        buf[cand.rva + j] ^= (uint8_t)st;
                    }
                } else if (cmode == 1u) {
                    // Mode 1: 3-round XTEA Feistel block-keystream cipher
                    for (uint32_t j = 0; j < cand.blen; ++j) {
                        uint32_t v0 = skey0 ^ (j * 0x85EBCA6Bu);
                        uint32_t v1 = skey1 + (j * 0xC2B2AE35u);
                        uint32_t sum = 0x9E3779B9u;
                        for (int r = 0; r < 3; ++r) {
                            v0 += ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + skey0));
                            sum += 0x9E3779B9u;
                            v1 += ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + skey1));
                        }
                        uint32_t fold = v0 ^ v1 ^ (v0 >> 16);
                        buf[cand.rva + j] ^= (uint8_t)fold;
                    }
                } else if (cmode == 2u) {
                    // Mode 2: Non-XOR modular-inverse multiplicative affine byte cipher
                    for (uint32_t j = 0; j < cand.blen; ++j) {
                        uint32_t mix0 = skey0 + (j * 0x27D4EB2Du);
                        uint32_t mix1 = skey1 ^ (j * 0x165667B1u);
                        uint8_t k_add = (uint8_t)(mix0 ^ (mix0 >> 16));
                        uint8_t k_xor = (uint8_t)(mix1 ^ (mix1 >> 13));
                        uint8_t p = buf[cand.rva + j];
                        buf[cand.rva + j] = (uint8_t)(((uint8_t)((p ^ k_xor) + k_add)) * aff_mul);
                    }
                } else if (cmode == 3u) {
                    // Mode 3: Stateful ciphertext-feedback ARX ratchet cipher
                    uint32_t state = skey0 ^ ((skey1 << 13) | (skey1 >> 19));
                    for (uint32_t j = 0; j < cand.blen; ++j) {
                        uint32_t mix = state + 0x85EBCA6Bu + j;
                        mix = ((mix << 7) | (mix >> 25)) * 0xC2B2AE35u;
                        uint8_t ks = (uint8_t)(mix ^ (mix >> 16));
                        uint8_t s8 = (uint8_t)(state >> 8);
                        uint8_t p = buf[cand.rva + j];
                        uint8_t c = (uint8_t)(((uint8_t)(p + ks)) ^ s8);
                        buf[cand.rva + j] = c;
                        uint32_t sc = state ^ (uint32_t)c;
                        state = ((sc << 5) | (sc >> 27)) + skey1;
                    }
                } else {
                    // Mode 4: 4-round ARX Feistel sponge with ciphertext feedback & affine layer
                    uint32_t s0 = skey0 ^ 0xA5A55A5Au;
                    uint32_t s1 = skey1 + 0x3C6EF372u;
                    for (uint32_t j = 0; j < cand.blen; ++j) {
                        uint32_t t0 = s0 + (j * 0x9E3779B1u);
                        uint32_t t1 = s1 ^ (j * 0x85EBCA6Bu);
                        for (int r = 0; r < 4; ++r) {
                            uint32_t f = ((t1 << 7) | (t1 >> 25)) * 0xC2B2AE35u;
                            uint32_t nxt = t0 ^ (f + t1);
                            t0 = t1;
                            t1 = nxt;
                        }
                        uint8_t ks = (uint8_t)(t0 ^ (t0 >> 16) ^ (t1 >> 8));
                        uint8_t p = buf[cand.rva + j];
                        uint8_t c = (uint8_t)(((uint8_t)(p ^ ks)) * aff_mul);
                        buf[cand.rva + j] = c;
                        s0 = ((s0 << 9) | (s0 >> 23)) + (uint32_t)c;
                        s1 = ((s1 >> 7) | (s1 << 25)) ^ (s0 * 0x27D4EB2Du);
                    }
                }

                uint32_t packed_len = (cand.blen & 0x00FFFFFFu) | ((uint32_t)cmode << 24);
                enc_strings.push_back({cand.rva, packed_len, skey0, skey1});
            }

            if (!enc_strings.empty())
                mark_section_rw_for_init(sec_rdata);
        }
    }
    last_enc_strings = (uint32_t)enc_strings.size();

    // ---- 2b. Compute PE Structural Hash & Immutable Sealed Code Windows ----
    const uint32_t stub_rva = sec_stub->VirtualAddress + stub_entry_off_;
    const uint32_t stub_base = stub_rva + 5u;
    const uint32_t ndata_seal_rva = ndata_rva + PE_NDATA_SEAL_OFFSET;
    const uint32_t kPreInitCookiePoison = cookie_poison;
    pe->set_entry_rva(stub_rva);

    auto fnv1a_span = [&](const uint8_t* p, size_t n) -> uint32_t { return keyed_hash_span(p, n); };
    auto mix32_hdr = [&](uint32_t& h, uint32_t v) { keyed_mix32(h, v); };

    // Break verbatim TimeDateStamp correlation with the original PE, rename .00cfg to .ent83+ watermark,
    // and expand SizeOfHeaders to cover disk padding up to the first section so hdr_pad seals 100% of page 0.
    const char* cfg_sec_name = ".00cfg";
    char cfg_buf[16]{};
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
        const_cast<IMAGE_FILE_HEADER&>(nt->FileHeader).TimeDateStamp = (ent8_rand32() | 1u);
        uint32_t min_sec_va = UINT32_MAX;
        auto* sh_all = IMAGE_FIRST_SECTION(nt);
        for (WORD si = 0; si < fh->NumberOfSections; ++si) {
            if (sh_all[si].SizeOfRawData > 0u && sh_all[si].VirtualAddress < min_sec_va)
                min_sec_va = sh_all[si].VirtualAddress;
        }
        if (min_sec_va != UINT32_MAX && min_sec_va > opt->SizeOfHeaders &&
            static_cast<uint64_t>(min_sec_va) <= buf_sz64)
            pe->set_size_of_headers(min_sec_va);
        if (auto* cfg_s = pe->section(".00cfg")) {
            bool renamed = false;
            for (int attempt = 0; attempt < 64; ++attempt) {
                snprintf(cfg_buf, sizeof(cfg_buf), ".ent8%u", ent8_rand32() % 10u);
                if (!pe->section(cfg_buf)) {
                    memset(cfg_s->Name, 0, sizeof(cfg_s->Name));
                    memcpy(cfg_s->Name, cfg_buf, strlen(cfg_buf));
                    cfg_sec_name = cfg_buf;
                    renamed = true;
                    break;
                }
            }
            if (!renamed) {
                for (int ci = 0; ci < 100; ++ci) {
                    snprintf(cfg_buf, sizeof(cfg_buf), ".ent8%d", ci);
                    if (!pe->section(cfg_buf)) {
                        memset(cfg_s->Name, 0, sizeof(cfg_s->Name));
                        memcpy(cfg_s->Name, cfg_buf, strlen(cfg_buf));
                        cfg_sec_name = cfg_buf;
                        break;
                    }
                }
            }
        }
        // Keep .reloc mapped read-only so init_go can authenticate it instead of relying on discarded pages.
        if (auto* rel_s = pe->section(".reloc"))
            rel_s->Characteristics &= ~IMAGE_SCN_MEM_DISCARDABLE;

        // Embed visible ent8 ownership signature in the DOS stub [0x40..e_lfanew); covered by real_hdr_hash ->
        // real_win_mix key derivation so editing or removing any byte breaks runtime unpacking.
        const uint32_t sig_lfanew = static_cast<uint32_t>(pe->dos()->e_lfanew);
        static constexpr char kEnt8DosSig[] = "Protected by ent8 - x86byte";
        if (sig_lfanew >= 0x80u && sig_lfanew < PE_HEADER_CAP && sig_lfanew <= buf_sz64) {
            memset(buf + 0x40u, 0, sig_lfanew - 0x40u);
            memcpy(buf + 0x40u, kEnt8DosSig, sizeof(kEnt8DosSig));
        }
    }

    uint32_t real_hdr_hash = seal_hash_basis_;
    // Hash full DOS header [0x00..e_lfanew) and immutable NT/OptionalHeader64 DWORDs [0x04..0x88)
    // excluding only ImageBase (0x30/0x34, rebased by ASLR), SizeOfImage (0x50), and CheckSum (0x58).
    {
        const uint32_t lfanew = static_cast<uint32_t>(pe->dos()->e_lfanew);
        if (lfanew >= 4u && lfanew < PE_HEADER_CAP && lfanew <= buf_sz64) {
            for (uint32_t di = 0u; di + 4u <= lfanew; di += 4u) {
                uint32_t dw = 0;
                memcpy(&dw, buf + di, 4);
                mix32_hdr(real_hdr_hash, dw);
            }
        }
    }
    for (uint32_t no = 0x04u; no + 4u <= 0x88u; no += 4u) {
        if (no == 0x30u || no == 0x34u || no == 0x50u || no == 0x58u)
            continue;
        uint32_t dw = 0;
        memcpy(&dw, reinterpret_cast<const uint8_t*>(nt) + no, 4);
        mix32_hdr(real_hdr_hash, dw);
    }
    for (uint32_t di = 0u; di < 16u; ++di) {
        if (di == IMAGE_DIRECTORY_ENTRY_SECURITY)
            continue;
        if (opt->NumberOfRvaAndSizes > di) {
            mix32_hdr(real_hdr_hash, opt->DataDirectory[di].VirtualAddress);
            mix32_hdr(real_hdr_hash, opt->DataDirectory[di].Size);
        } else {
            mix32_hdr(real_hdr_hash, 0u);
            mix32_hdr(real_hdr_hash, 0u);
        }
    }
    {
        auto* sh0 = IMAGE_FIRST_SECTION(nt);
        const WORD nsec0 = min<WORD>(fh->NumberOfSections, 96);
        for (WORD si = 0; si < nsec0; ++si) {
            uint32_t n0 = 0, n1 = 0;
            memcpy(&n0, sh0[si].Name, 4);
            memcpy(&n1, sh0[si].Name + 4, 4);
            mix32_hdr(real_hdr_hash, n0);
            mix32_hdr(real_hdr_hash, n1);
            if (si + 1u < nsec0) {
                mix32_hdr(real_hdr_hash, sh0[si].Misc.VirtualSize);
                mix32_hdr(real_hdr_hash, sh0[si].SizeOfRawData);
            }
            mix32_hdr(real_hdr_hash, sh0[si].VirtualAddress);
            mix32_hdr(real_hdr_hash, sh0[si].PointerToRawData);
            mix32_hdr(real_hdr_hash, sh0[si].PointerToRelocations);
            mix32_hdr(real_hdr_hash, sh0[si].PointerToLinenumbers);
            mix32_hdr(real_hdr_hash, static_cast<uint32_t>(sh0[si].NumberOfRelocations) |
                                         (static_cast<uint32_t>(sh0[si].NumberOfLinenumbers) << 16));
            mix32_hdr(real_hdr_hash, sh0[si].Characteristics);
        }
    }
    const uint32_t hdr_pad_start = static_cast<uint32_t>(pe->dos()->e_lfanew) + 24u + fh->SizeOfOptionalHeader +
                                   static_cast<uint32_t>(fh->NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
    const uint32_t hdr_pad_end = static_cast<uint32_t>(min<uint64_t>(buf_sz64, opt->SizeOfHeaders));
    const uint32_t hdr_pad_len = (hdr_pad_end > hdr_pad_start) ? (hdr_pad_end - hdr_pad_start) : 0u;
    const uint32_t hdr_pad_fnv = (hdr_pad_len > 0u) ? fnv1a_span(buf + hdr_pad_start, hdr_pad_len) : 0u;

    vector<pair<uint32_t, uint32_t>> active_relocs;
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
        const uint32_t rel_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        const uint32_t rel_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
        if (rel_rva && rel_sz && (uint64_t)rel_rva + rel_sz <= buf_sz64) {
            uint32_t pos = 0;
            while ((uint64_t)pos + sizeof(IMAGE_BASE_RELOCATION) <= rel_sz) {
                const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(buf + rel_rva + pos);
                if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || (uint64_t)pos + blk->SizeOfBlock > rel_sz)
                    break;
                const uint32_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                const auto* ents = reinterpret_cast<const uint16_t*>(blk + 1);
                for (uint32_t ei = 0; ei < cnt; ++ei) {
                    const uint16_t typ = ents[ei] >> 12;
                    if (typ == IMAGE_REL_BASED_ABSOLUTE)
                        continue;
                    const uint32_t tr = blk->VirtualAddress + (ents[ei] & 0x0FFFu);
                    active_relocs.emplace_back(tr, tr + (typ == IMAGE_REL_BASED_DIR64 ? 8u : 4u));
                }
                pos += blk->SizeOfBlock;
            }
            sort(active_relocs.begin(), active_relocs.end());
        }
    }
    auto clip_reloc_end = [&](uint32_t start, uint32_t cand_end) -> uint32_t {
        if (cand_end <= start)
            return start;
        auto it = upper_bound(active_relocs.begin(), active_relocs.end(), start,
                              [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
        if (it != active_relocs.begin() && (it - 1)->second > start)
            return start;
        if (it != active_relocs.end() && it->first < cand_end)
            cand_end = it->first;
        return (cand_end > start) ? cand_end : start;
    };

    Ent8SealHeader seal_hdr{};
    seal_hdr.session_salt = (ent8_rand32() | 0x01010101u);

    auto add_seal_window = [&](uint32_t rva, uint32_t len, uint32_t flags) {
        if (seal_hdr.win_count >= 4u || rva == 0u || len < 16u || (uint64_t)rva + len > buf_sz64)
            return;
        for (uint32_t w = 0; w < seal_hdr.win_count; ++w) {
            if (rva < seal_hdr.windows[w].rva + seal_hdr.windows[w].len && (rva + len) > seal_hdr.windows[w].rva)
                return;
        }
        auto& dst = seal_hdr.windows[seal_hdr.win_count++];
        dst.rva = rva;
        dst.len = len;
        dst.masked_fnv = 0u;
        dst.flags = flags;
    };

    auto* sec_textx = sec_code_;
    if (sec_textx && code_sealed_end >= 64u) {
        const uint32_t max_w0 = (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE) ? (256u * 1024u) : (16u * 1024u * 1024u);
        const uint32_t raw_end = (uint32_t)min<uint64_t>(buf_sz64, (uint64_t)sec_textx->VirtualAddress +
                                                                       min<uint32_t>(code_sealed_end, max_w0));
        const uint32_t safe_end = clip_reloc_end(sec_textx->VirtualAddress, raw_end);
        if (safe_end > sec_textx->VirtualAddress + 32u)
            add_seal_window(sec_textx->VirtualAddress, safe_end - sec_textx->VirtualAddress, 1u);
    }
    if (auto* txt_s = pe->section(".text")) {
        if ((txt_s->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u && txt_s->VirtualAddress < buf_sz64) {
            vector<size_t> w_cands;
            w_cands.reserve(min<size_t>(functions.size(), 512u));
            for (size_t fi = 0; fi < functions.size(); ++fi) {
                const auto& fn = functions[fi];
                if (fn.has_jumptables || fn.reloc_base_va == 0 || fn.size < 24u)
                    continue;
                const uint32_t wrva = txt_s->VirtualAddress + fn.offset;
                if (wrva < buf_sz64) {
                    const uint8_t b0 = buf[wrva];
                    if (b0 == 0xE9 || b0 == 0xEB || b0 == 0xFF || b0 == 0x0F || b0 == 0x66 || b0 == 0x48 || b0 == 0x49)
                        w_cands.push_back(fi);
                }
            }
            sort(w_cands.begin(), w_cands.end(),
                 [&](size_t a, size_t b) { return functions[a].size > functions[b].size; });
            for (size_t fi : w_cands) {
                if (seal_hdr.win_count >= 4u)
                    break;
                const auto& fn = functions[fi];
                const uint32_t w_rva = txt_s->VirtualAddress + fn.offset;
                const uint32_t w_lim =
                    (uint32_t)min<uint64_t>(buf_sz64, (uint64_t)w_rva + min<uint32_t>(fn.size, 4096u));
                const uint32_t w_end = clip_reloc_end(w_rva, w_lim);
                if (w_end > w_rva + 16u)
                    add_seal_window(w_rva, w_end - w_rva, 2u);
            }
        }
    }

    // Build extended seal table at PE_NDATA_EXT_SEAL_OFF (keeps base seal header 256..360 unchanged).
    struct ExtSealTable {
        uint32_t win_count;
        uint32_t meta_digest;
        Ent8WindowSeal windows[ENT8_EXT_SEAL_MAX_WINS];
    } ext_seal{};

    static_assert(sizeof(ExtSealTable) == 8u + ENT8_EXT_SEAL_MAX_WINS * 16u, "ExtSealTable layout");
    static_assert(PE_NDATA_EXT_SEAL_OFF + sizeof(ExtSealTable) <= PE_NDATA_TABLES_OFFSET,
                  "ExtSealTable must fit before PE_NDATA_TABLES_OFFSET");

    auto add_ext_window = [&](uint32_t rva, uint32_t len, uint32_t flags) {
        if (ext_seal.win_count >= ENT8_EXT_SEAL_MAX_WINS || rva == 0u || len < 16u ||
            static_cast<uint64_t>(rva) + len > buf_sz64)
            return;
        for (uint32_t w = 0; w < ext_seal.win_count; ++w) {
            if (rva < ext_seal.windows[w].rva + ext_seal.windows[w].len && (rva + len) > ext_seal.windows[w].rva)
                return;
        }
        auto& dst = ext_seal.windows[ext_seal.win_count++];
        dst.rva = rva;
        dst.len = len;
        dst.masked_fnv = 0u;
        dst.flags = flags;
    };
    // Exclude loader-mutated tables (IAT, import/delay-import thunks, TLS) alongside active_relocs
    // when choosing reloc-free/immutable seal spans for .rdata.
    vector<pair<uint32_t, uint32_t>> rdata_excl = active_relocs;
    auto push_excl = [&](uint32_t s, uint32_t sz) {
        if (s == 0u || sz == 0u)
            return;
        const uint32_t e = static_cast<uint32_t>(min<uint64_t>(buf_sz64, static_cast<uint64_t>(s) + sz));
        if (e > s)
            rdata_excl.emplace_back(s, e);
    };
    // Exclude only loader-mutated tables (IAT, FirstThunk arrays, delay-import, TLS, bound-import)
    // so read-only import descriptors, ILTs, and DLL/symbol strings stay sealed.
    for (uint32_t di :
         {static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IAT), static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT),
          static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_TLS),
          static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT)}) {
        if (opt->NumberOfRvaAndSizes > di)
            push_excl(opt->DataDirectory[di].VirtualAddress, opt->DataDirectory[di].Size);
    }
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT &&
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0) {
        const uint32_t ir = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        const uint32_t isz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
        const uint64_t iend = isz ? min<uint64_t>(buf_sz64, static_cast<uint64_t>(ir) + isz) : buf_sz64;
        for (uint64_t off = ir; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= iend; off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            const auto* dsc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(buf + off);
            if (!dsc->Name && !dsc->FirstThunk)
                break;
            if (dsc->FirstThunk && dsc->FirstThunk < buf_sz64) {
                uint32_t n = 0;
                while (static_cast<uint64_t>(dsc->FirstThunk) + (static_cast<uint64_t>(n) + 1u) * 8u <= buf_sz64) {
                    uint64_t tv = 0;
                    memcpy(&tv, buf + dsc->FirstThunk + static_cast<size_t>(n) * 8u, 8);
                    ++n;
                    if (tv == 0)
                        break;
                }
                push_excl(dsc->FirstThunk, n * 8u);
            }
        }
    }
    sort(rdata_excl.begin(), rdata_excl.end());

    auto add_reloc_free_span = [&](uint32_t start, uint32_t end, uint32_t max_len, uint32_t flags,
                                   const vector<pair<uint32_t, uint32_t>>& excl_list) {
        if (end <= start + 16u)
            return;
        uint32_t cur = start;
        uint32_t added_bytes = 0u;
        while (cur + 16u < end && added_bytes < max_len && ext_seal.win_count < ENT8_EXT_SEAL_MAX_WINS) {
            auto it = upper_bound(excl_list.begin(), excl_list.end(), cur,
                                  [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
            if (it != excl_list.begin() && (it - 1)->second > cur) {
                cur = (it - 1)->second;
                continue;
            }
            const uint32_t seg_end = (it != excl_list.end() && it->first < end) ? it->first : end;
            if (seg_end > cur + 16u) {
                const uint32_t take = min<uint32_t>(seg_end - cur, max_len - added_bytes);
                add_ext_window(cur, take, flags);
                added_bytes += take;
            }
            cur = (seg_end < end) ? seg_end : end;
        }
    };

    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
        // 1. Seal .textx tail (up to OEP VM bytecode boundary; VM bytecode is self-authenticating via ratchet).
        if (sec_textx && code_sealed_end >= 64u) {
            const uint32_t tx_end = static_cast<uint32_t>(
                min<uint64_t>(buf_sz64, static_cast<uint64_t>(sec_textx->VirtualAddress) + code_sealed_end));
            const uint32_t tx_tail_start = (code_sealed_end > 4096u) ? (tx_end - 4096u) : sec_textx->VirtualAddress;
            const uint32_t tx_safe_end = clip_reloc_end(tx_tail_start, tx_end);
            if (tx_safe_end > tx_tail_start + 16u)
                add_ext_window(tx_tail_start, tx_safe_end - tx_tail_start, 3u);
        }
        // 2. Seal .text tail (last 4 KB of raw .text, reloc-free).
        if (auto* txt_s = pe->section(".text")) {
            if ((txt_s->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u) {
                const uint32_t txt_raw_end = static_cast<uint32_t>(
                    min<uint64_t>(buf_sz64, static_cast<uint64_t>(txt_s->VirtualAddress) + txt_s->SizeOfRawData));
                if (txt_raw_end > txt_s->VirtualAddress + 32u) {
                    const uint32_t tail_start =
                        (txt_s->SizeOfRawData > 4096u) ? (txt_raw_end - 4096u) : txt_s->VirtualAddress;
                    add_reloc_free_span(tail_start, txt_raw_end, 4096u, 4u, active_relocs);
                }
            }
        }
        // 3. Always reserve immutable .pdata (original + rebuilt) and .xdata windows (<=4KB, flags=6)
        // for deterministic post-init Variant C re-verification before filling remaining slots with .rdata.
        for (const char* pnm : {".pdata", ".xdata"}) {
            if (auto* ps = pe->section(pnm)) {
                if ((ps->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u && ps->SizeOfRawData >= 16u) {
                    const uint32_t pe_end = static_cast<uint32_t>(
                        min<uint64_t>(buf_sz64, static_cast<uint64_t>(ps->VirtualAddress) + ps->SizeOfRawData));
                    add_reloc_free_span(ps->VirtualAddress, pe_end, 4096u, 6u, rdata_excl);
                }
            }
        }
        if (sec_stub->SizeOfRawData > 8192u + 16u) {
            const uint32_t rp_len = min<uint32_t>(sec_stub->SizeOfRawData - 8192u, 4096u);
            if (static_cast<uint64_t>(sec_stub->VirtualAddress) + 8192u + rp_len <= buf_sz64)
                add_ext_window(sec_stub->VirtualAddress + 8192u, rp_len, 6u);
        }
        // 4. Fill remaining ExtSealTable slots with pre-decrypt .rdata (flags=5).
        if (auto* rd_s = pe->section(".rdata")) {
            if ((rd_s->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u) {
                const uint32_t rd_start = rd_s->VirtualAddress;
                const uint32_t rd_span = min(rd_s->Misc.VirtualSize, rd_s->SizeOfRawData);
                const uint32_t rd_end =
                    static_cast<uint32_t>(min<uint64_t>(buf_sz64, static_cast<uint64_t>(rd_start) + rd_span));
                add_reloc_free_span(rd_start, rd_end, 2u * 1024u * 1024u, 5u, rdata_excl);
            }
        }
    }

    // Build full reloc-free integrity manifest covering 100% of .text (every trampoline) and .textx.
    struct SpanEntry {
        uint32_t rva;
        uint32_t len;
    };

    vector<SpanEntry> full_spans;
    auto append_excl_spans = [&](uint32_t start, uint32_t end, uint32_t max_bytes,
                                 const vector<pair<uint32_t, uint32_t>>& excl_list) {
        if (end <= start)
            return;
        uint32_t cur = start;
        uint32_t added = 0u;
        while (cur < end && added < max_bytes && full_spans.size() < 16384u) {
            auto it = upper_bound(excl_list.begin(), excl_list.end(), cur,
                                  [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
            if (it != excl_list.begin() && (it - 1)->second > cur) {
                cur = (it - 1)->second;
                continue;
            }
            const uint32_t seg_end = (it != excl_list.end() && it->first < end) ? it->first : end;
            if (seg_end > cur) {
                const uint32_t take = min<uint32_t>(seg_end - cur, max_bytes - added);
                if (!full_spans.empty() && full_spans.back().rva + full_spans.back().len == cur)
                    full_spans.back().len += take;
                else
                    full_spans.push_back({cur, take});
                added += take;
            }
            cur = (seg_end < end) ? seg_end : end;
        }
    };
    const uint32_t full_code_cap =
        (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE) ? (2u * 1024u * 1024u) : (32u * 1024u * 1024u);
    if (auto* txt_s = pe->section(".text")) {
        if ((txt_s->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u && txt_s->VirtualAddress < buf_sz64) {
            const uint32_t txt_span = min(txt_s->Misc.VirtualSize, txt_s->SizeOfRawData);
            const uint32_t txt_end =
                static_cast<uint32_t>(min<uint64_t>(buf_sz64, static_cast<uint64_t>(txt_s->VirtualAddress) + txt_span));
            append_excl_spans(txt_s->VirtualAddress, txt_end, full_code_cap, rdata_excl);
        }
    }
    if (sec_textx && code_sealed_end >= 64u) {
        const uint32_t tx_end = static_cast<uint32_t>(
            min<uint64_t>(buf_sz64, static_cast<uint64_t>(sec_textx->VirtualAddress) + code_sealed_end));
        append_excl_spans(sec_textx->VirtualAddress, tx_end, full_code_cap, active_relocs);
    }
    uint32_t manifest_rva = 0u, manifest_cnt = 0u, manifest_meta = seal_hash_basis_, manifest_fnv = seal_hash_basis_;
    if (!full_spans.empty() && sec_textx) {
        const uint32_t m_off = (total_size_used + 15u) & ~15u;
        const uint32_t m_bytes = static_cast<uint32_t>(full_spans.size() * sizeof(SpanEntry));
        if (m_off + m_bytes <= sec_textx->SizeOfRawData &&
            static_cast<uint64_t>(sec_textx->VirtualAddress) + m_off + m_bytes <= buf_sz64) {
            manifest_rva = sec_textx->VirtualAddress + m_off;
            manifest_cnt = static_cast<uint32_t>(full_spans.size());
            memcpy(buf + manifest_rva, full_spans.data(), m_bytes);
            total_size_used = m_off + m_bytes;
            for (const auto& sp : full_spans) {
                mix32_hdr(manifest_meta, sp.rva);
                mix32_hdr(manifest_meta, sp.len);
                const uint8_t* p = buf + sp.rva;
                uint32_t rem = sp.len;
                while (rem >= 4u) {
                    uint32_t dw = 0;
                    memcpy(&dw, p, 4);
                    manifest_fnv ^= dw;
                    manifest_fnv *= seal_hash_prime_;
                    manifest_fnv = _rotl(manifest_fnv, seal_hash_rot_);
                    p += 4;
                    rem -= 4u;
                }
                while (rem > 0u) {
                    manifest_fnv ^= static_cast<uint32_t>(*p++);
                    manifest_fnv *= seal_hash_prime_;
                    manifest_fnv = _rotl(manifest_fnv, seal_hash_rot_);
                    --rem;
                }
            }
        }
    }

    // Build full reloc/table-free immutable manifest verified once inside init_go before CRT/user code.
    vector<SpanEntry> rd_spans;
    uint32_t rd_mf_rva = 0u, rd_mf_cnt = 0u, rd_mf_meta = seal_hash_basis_, rd_mf_fnv = seal_hash_basis_;
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && sec_textx) {
        // Exclude LoadConfig SecurityCookie slot written by ntdll before EP runs.
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
            const uint32_t lc_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
            const uint32_t lc_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
            if (lc_rva != 0u && lc_sz >= 0x60u && static_cast<uint64_t>(lc_rva) + 0x60u <= buf_sz64) {
                uint64_t sc_va = 0;
                memcpy(&sc_va, buf + lc_rva + 0x58u, 8u);
                if (sc_va >= opt->ImageBase && (sc_va - opt->ImageBase) + 16u <= buf_sz64)
                    push_excl(static_cast<uint32_t>(sc_va - opt->ImageBase), 16u);
            }
        }
        sort(rdata_excl.begin(), rdata_excl.end());
        vector<const char*> ro_secs = {".rdata", ".pdata", ".xdata", ".idata", ".tls", cfg_sec_name, ".reloc"};
        // On non-DLL EXEs, .data (minus SecurityCookie and relocs) is untouched before init_go runs.
        if (!is_dll_img)
            ro_secs.push_back(".data");
        for (const char* sec_nm : ro_secs) {
            if (auto* rd_s = pe->section(sec_nm)) {
                if ((rd_s->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u && rd_s->VirtualAddress < buf_sz64) {
                    const uint32_t rd_start = rd_s->VirtualAddress;
                    const uint32_t rd_span = rd_s->SizeOfRawData;
                    const uint32_t rd_end =
                        static_cast<uint32_t>(min<uint64_t>(buf_sz64, static_cast<uint64_t>(rd_start) + rd_span));
                    uint32_t cur = rd_start;
                    uint32_t added = 0u;
                    const uint32_t rd_cap = 16u * 1024u * 1024u;
                    while (cur < rd_end && added < rd_cap && rd_spans.size() < 8192u) {
                        auto it =
                            upper_bound(rdata_excl.begin(), rdata_excl.end(), cur,
                                        [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
                        if (it != rdata_excl.begin() && (it - 1)->second > cur) {
                            cur = (it - 1)->second;
                            continue;
                        }
                        const uint32_t seg_end = (it != rdata_excl.end() && it->first < rd_end) ? it->first : rd_end;
                        if (seg_end > cur) {
                            const uint32_t take = min<uint32_t>(seg_end - cur, rd_cap - added);
                            if (!rd_spans.empty() && rd_spans.back().rva + rd_spans.back().len == cur)
                                rd_spans.back().len += take;
                            else
                                rd_spans.push_back({cur, take});
                            added += take;
                        }
                        cur = (seg_end < rd_end) ? seg_end : rd_end;
                    }
                }
            }
        }
        if (!rd_spans.empty()) {
            const uint32_t rm_off = (total_size_used + 15u) & ~15u;
            const uint32_t rm_bytes = static_cast<uint32_t>(rd_spans.size() * sizeof(SpanEntry));
            if (rm_off + rm_bytes <= sec_textx->SizeOfRawData &&
                static_cast<uint64_t>(sec_textx->VirtualAddress) + rm_off + rm_bytes <= buf_sz64) {
                rd_mf_rva = sec_textx->VirtualAddress + rm_off;
                rd_mf_cnt = static_cast<uint32_t>(rd_spans.size());
                memcpy(buf + rd_mf_rva, rd_spans.data(), rm_bytes);
                total_size_used = rm_off + rm_bytes;
                for (const auto& sp : rd_spans) {
                    mix32_hdr(rd_mf_meta, sp.rva);
                    mix32_hdr(rd_mf_meta, sp.len);
                    const uint8_t* p = buf + sp.rva;
                    uint32_t rem = sp.len;
                    while (rem >= 4u) {
                        uint32_t dw = 0;
                        memcpy(&dw, p, 4);
                        rd_mf_fnv ^= dw;
                        rd_mf_fnv *= seal_hash_prime_;
                        rd_mf_fnv = _rotl(rd_mf_fnv, seal_hash_rot_);
                        p += 4;
                        rem -= 4u;
                    }
                    while (rem > 0u) {
                        rd_mf_fnv ^= static_cast<uint32_t>(*p++);
                        rd_mf_fnv *= seal_hash_prime_;
                        rd_mf_fnv = _rotl(rd_mf_fnv, seal_hash_rot_);
                        --rem;
                    }
                }
            }
        }
    }

    uint32_t ext_meta_digest = seal_hash_basis_;
    for (uint32_t wi = 0; wi < ext_seal.win_count; ++wi) {
        mix32_hdr(ext_meta_digest, ext_seal.windows[wi].rva);
        mix32_hdr(ext_meta_digest, ext_seal.windows[wi].len);
        mix32_hdr(ext_meta_digest, ext_seal.windows[wi].flags);
        const uint32_t w_fnv = fnv1a_span(buf + ext_seal.windows[wi].rva, ext_seal.windows[wi].len);
        ext_seal.windows[wi].masked_fnv = w_fnv ^ seal_domain_mask(seal_hdr.session_salt, kSealDomWin + 16u + wi);
    }
    ext_seal.meta_digest = ext_meta_digest;

    uint32_t win_meta_digest = seal_hash_basis_;
    for (uint32_t wi = 0; wi < seal_hdr.win_count; ++wi) {
        mix32_hdr(win_meta_digest, seal_hdr.windows[wi].rva);
        mix32_hdr(win_meta_digest, seal_hdr.windows[wi].len);
        mix32_hdr(win_meta_digest, seal_hdr.windows[wi].flags);
    }

    uint32_t real_win_mix = seal_hash_basis_ ^ real_hdr_hash;
    mix32_hdr(real_win_mix, win_meta_digest);
    for (uint32_t w = 0; w < seal_hdr.win_count; ++w) {
        const uint32_t w_fnv = fnv1a_span(buf + seal_hdr.windows[w].rva, seal_hdr.windows[w].len);
        seal_hdr.windows[w].masked_fnv = w_fnv ^ seal_domain_mask(seal_hdr.session_salt, kSealDomWin + w);
        mix32_hdr(real_win_mix, w_fnv);
    }

    // Encrypt indirect trampoline slot table and bind its key to real_win_mix.
    uint32_t tramp_tbl_fnv = seal_hash_basis_;
    uint32_t tramp_key_obf = 0u;
    if (tramp_table_rva_ != 0u && tramp_table_cnt_ > 0u &&
        static_cast<uint64_t>(tramp_table_rva_) + static_cast<uint64_t>(tramp_table_cnt_) * 8u <= buf_sz64) {
        tramp_key_obf = tramp_table_key_ ^ real_win_mix;
        for (uint32_t ti = 0; ti < tramp_table_cnt_; ++ti) {
            const uint32_t m = _rotl((tramp_table_key_ ^ (ti * tramp_table_mul_)) + tramp_table_add_, 11);
            const uint32_t enc_lo = tramp_table_dsts_[ti] ^ m;
            const uint32_t enc_hi = ent8_rand32();
            const uint64_t slot_val = static_cast<uint64_t>(enc_lo) | (static_cast<uint64_t>(enc_hi) << 32);
            memcpy(buf + tramp_table_rva_ + ti * 8u, &slot_val, 8u);
            mix32_hdr(tramp_tbl_fnv, enc_lo);
            mix32_hdr(tramp_tbl_fnv, enc_hi);
        }
        ro_restore_ranges.emplace_back(tramp_table_rva_, tramp_table_pages_sz_);
    }

    // ---- 3. Polymorphic .ndata descriptor table encryption (3 selectable modes) ----
    uint8_t tbl_mode = (uint8_t)(ent8_rand32() % 3u);
    uint32_t tbl_key = (ent8_rand32() | 0x01010101u);
    const uint32_t tbl_key_obf = tbl_key ^ real_win_mix;
    uint8_t tbl_rot = (uint8_t)(7 + (ent8_rand32() % 11));
    uint32_t tbl_mul = (ent8_rand32() | 1u) | 0x01000001u;
    uint32_t tbl_inv = 1u;
    for (int ni = 0; ni < 5; ++ni)
        tbl_inv *= (2u - tbl_mul * tbl_inv);

    auto compute_tbl_mask = [&](uint32_t idx) -> uint32_t {
        if (tbl_mode == 1u) {
            uint32_t h = tbl_key + idx * 0x85EBCA6Bu;
            h ^= (h >> 16);
            h *= 0x85EBCA6Bu;
            h ^= (h >> 13);
            h *= tbl_mul;
            h ^= (h >> 16);
            return h;
        }
        if (tbl_mode == 2u) {
            uint32_t h = (tbl_key ^ (idx * 0x27D4EB2Du)) + 0x165667B1u;
            h = ((h >> 11) | (h << 21)) ^ tbl_mul;
            h *= 0xC2B2AE35u;
            return h ^ (h >> 15);
        }
        uint32_t m = tbl_key ^ (idx * 0x9E3779B1u);
        return ((m << tbl_rot) | (m >> (32 - tbl_rot))) * tbl_mul;
    };

    auto enc_tbl_word = [&](uint32_t w, uint32_t m) -> uint32_t {
        if (tbl_mode == 2u)
            return (w ^ m) * tbl_mul;
        return w ^ m;
    };

    uint32_t iat_tbl_rva = 0, iat_cnt = (uint32_t)hidden_iats.size();
    uint32_t str_tbl_rva = 0, str_cnt = (uint32_t)enc_strings.size();
    memset(buf + ndata_seal_rva, 0, PE_NDATA_TABLES_OFFSET - PE_NDATA_SEAL_OFFSET);
    memcpy(buf + ndata_rva + PE_NDATA_EXT_SEAL_OFF, &ext_seal, sizeof(ext_seal));
    uint32_t nd_off = PE_NDATA_TABLES_OFFSET;
    uint32_t nd_limit = (lazy_pool_start_ > 0) ? lazy_pool_start_ : sec_keys->SizeOfRawData;
    if (tramp_table_off_ > 0u && tramp_table_off_ < nd_limit)
        nd_limit = tramp_table_off_;
    if (iat_cnt > 0 && nd_off + iat_cnt * sizeof(HiddenIatEntry) <= nd_limit) {
        iat_tbl_rva = ndata_rva + nd_off;
        for (uint32_t idx = 0; idx < iat_cnt; ++idx) {
            HiddenIatEntry e = hidden_iats[idx];
            uint32_t m = compute_tbl_mask(idx);
            e.iat_rva = enc_tbl_word(e.iat_rva, m);
            e.fnv_hash = enc_tbl_word(e.fnv_hash, m);
            memcpy(buf + iat_tbl_rva + idx * sizeof(HiddenIatEntry), &e, sizeof(e));
        }
        nd_off += (uint32_t)(iat_cnt * sizeof(HiddenIatEntry));
    } else {
        iat_cnt = 0;
    }
    if (str_cnt > 0 && nd_off + str_cnt * sizeof(EncStrEntry) <= nd_limit) {
        str_tbl_rva = ndata_rva + nd_off;
        for (uint32_t idx = 0; idx < str_cnt; ++idx) {
            EncStrEntry e = enc_strings[idx];
            uint32_t m = compute_tbl_mask(idx);
            e.rva = enc_tbl_word(e.rva, m);
            e.len_mode = enc_tbl_word(e.len_mode, m);
            e.key0 = enc_tbl_word(e.key0, m);
            e.key1 = enc_tbl_word(e.key1, m);
            memcpy(buf + str_tbl_rva + idx * sizeof(EncStrEntry), &e, sizeof(e));
        }
        nd_off += (uint32_t)(str_cnt * sizeof(EncStrEntry));
    } else {
        str_cnt = 0;
    }

    // Seal full ExtSealTable (including unused window slots + padding up to PE_NDATA_TABLES_OFFSET)
    // and full .ent80 table+slack region up to nd_limit (before any mutable lazy pool or tramp table).
    const uint32_t ext_blk_len = PE_NDATA_TABLES_OFFSET - PE_NDATA_EXT_SEAL_OFF;
    const uint32_t ext_blk_fnv = fnv1a_span(buf + ndata_rva + PE_NDATA_EXT_SEAL_OFF, ext_blk_len);
    const uint32_t tables_chk_len = (nd_limit > PE_NDATA_TABLES_OFFSET) ? (nd_limit - PE_NDATA_TABLES_OFFSET) : 0u;
    const uint32_t tables_chk_fnv =
        (tables_chk_len > 0u) ? fnv1a_span(buf + ndata_rva + PE_NDATA_TABLES_OFFSET, tables_chk_len) : 0u;
    // Seal trailing immutable bytes past used tramp_table_cnt_ * 8 (including unused 4KB page tail).
    uint32_t ent80_tail_off = 0u, ent80_tail_len = 0u, ent80_tail_fnv = 0u;
    if (tramp_table_off_ > 0u) {
        const uint32_t after_tramp = tramp_table_off_ + tramp_table_cnt_ * 8u;
        const uint32_t tail_end = (lazy_pool_start_ > after_tramp) ? lazy_pool_start_ : sec_keys->SizeOfRawData;
        if (tail_end > after_tramp && static_cast<uint64_t>(ndata_rva) + tail_end <= buf_sz64) {
            ent80_tail_off = after_tramp;
            ent80_tail_len = tail_end - after_tramp;
            ent80_tail_fnv = fnv1a_span(buf + ndata_rva + ent80_tail_off, ent80_tail_len);
        }
    }

    for (uint32_t p = 0; p < stub_entry_off_;) {
        const uint32_t rem = stub_entry_off_ - p;
        const uint32_t pick = ent8_rand32() % 4u;
        if (pick == 0u && rem >= 3u) {
            buf[sec_stub->VirtualAddress + p] = 0x0F;
            buf[sec_stub->VirtualAddress + p + 1u] = 0x1F;
            buf[sec_stub->VirtualAddress + p + 2u] = 0x00;
            p += 3u;
        } else if (pick == 1u && rem >= 2u) {
            buf[sec_stub->VirtualAddress + p] = 0x66;
            buf[sec_stub->VirtualAddress + p + 1u] = 0x90;
            p += 2u;
        } else {
            buf[sec_stub->VirtualAddress + p] = (ent8_rand32() & 1u) ? 0xCCu : 0x90u;
            ++p;
        }
    }
    const uint32_t pre_stub_fnv =
        (stub_entry_off_ > 0u) ? fnv1a_span(buf + sec_stub->VirtualAddress, stub_entry_off_) : 0u;

    constexpr uint32_t kResolverOff = 7680u;
    uint32_t resolver_rva_sealed = 0u;
    uint32_t resolver_sz_sealed = 0u;
    uint32_t resolver_fnv_sealed = 0u;
    const uint64_t res_limit =
        min<uint64_t>(buf_sz64, (uint64_t)sec_stub->VirtualAddress + min<uint32_t>(8192u, sec_stub->SizeOfRawData));
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE &&
        (uint64_t)sec_stub->VirtualAddress + kResolverOff + 128u <= res_limit) {
        const uint32_t resolver_rva = sec_stub->VirtualAddress + kResolverOff;
        asmjit::CodeHolder rch;
        rch.init(rt.environment());
        asmjit::x86::Assembler ra(&rch);
        const uint32_t h_k32 = keyed_hash_cstr("kernel32.dll");
        const uint32_t h_kb = keyed_hash_cstr("kernelbase.dll");
        const uint32_t h_nt = keyed_hash_cstr("ntdll.dll");
        asmjit::x86::Mem peb_m = x86::qword_ptr(0x60);
        peb_m.setSegment(x86::gs);
        ra.mov(x86::rax, peb_m);
        ra.mov(x86::rax, x86::qword_ptr(x86::rax, 0x18));
        ra.lea(x86::r8, x86::qword_ptr(x86::rax, 0x20));
        ra.mov(x86::rax, x86::qword_ptr(x86::r8));
        asmjit::Label rm_lp = ra.newLabel(), rm_hl = ra.newLabel(), rm_lc = ra.newLabel();
        asmjit::Label rm_next = ra.newLabel(), rm_match = ra.newLabel(), not_found = ra.newLabel();
        asmjit::Label loop_n = ra.newLabel(), hash_l = ra.newLabel(), hash_done = ra.newLabel();
        ra.push(x86::rbx);
        ra.push(x86::rsi);
        ra.push(x86::r12);
        ra.mov(x86::r12d, x86::ecx);
        ra.mov(x86::rbx, x86::rax);
        ra.bind(rm_lp);
        ra.cmp(x86::rbx, x86::r8);
        ra.je(not_found);
        ra.movzx(x86::ecx, x86::word_ptr(x86::rbx, 0x48));
        ra.shr(x86::ecx, 1);
        ra.test(x86::ecx, x86::ecx);
        ra.jz(rm_next);
        ra.mov(x86::r10, x86::qword_ptr(x86::rbx, 0x50));
        ra.test(x86::r10, x86::r10);
        ra.jz(rm_next);
        ra.mov(x86::eax, (int32_t)seal_hash_basis_);
        ra.bind(rm_hl);
        ra.movzx(x86::esi, x86::word_ptr(x86::r10));
        ra.cmp(x86::esi, 'A');
        ra.jb(rm_lc);
        ra.cmp(x86::esi, 'Z');
        ra.ja(rm_lc);
        ra.or_(x86::esi, 0x20);
        ra.bind(rm_lc);
        ra.xor_(x86::eax, x86::esi);
        ra.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        ra.rol(x86::eax, seal_hash_rot_);
        ra.add(x86::r10, 2);
        ra.dec(x86::ecx);
        ra.jnz(rm_hl);
        ra.cmp(x86::eax, (int32_t)h_k32);
        ra.je(rm_match);
        ra.cmp(x86::eax, (int32_t)h_kb);
        ra.je(rm_match);
        ra.cmp(x86::eax, (int32_t)h_nt);
        ra.je(rm_match);
        ra.bind(rm_next);
        ra.mov(x86::rbx, x86::qword_ptr(x86::rbx));
        ra.jmp(rm_lp);
        ra.bind(rm_match);
        ra.mov(x86::r9, x86::qword_ptr(x86::rbx, 0x20));
        ra.test(x86::r9, x86::r9);
        ra.jz(rm_next);
        ra.mov(x86::edx, x86::dword_ptr(x86::r9, 0x3C));
        ra.add(x86::rdx, x86::r9);
        ra.mov(x86::edx, x86::dword_ptr(x86::rdx, 0x88));
        ra.test(x86::edx, x86::edx);
        ra.jz(rm_next);
        ra.add(x86::rdx, x86::r9);
        ra.mov(x86::ecx, x86::dword_ptr(x86::rdx, 0x18));
        ra.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x20));
        ra.add(x86::r10, x86::r9);
        ra.bind(loop_n);
        ra.test(x86::ecx, x86::ecx);
        ra.jz(rm_next);
        ra.dec(x86::ecx);
        ra.mov(x86::r11d, x86::dword_ptr(x86::r10, x86::rcx, 2));
        ra.add(x86::r11, x86::r9);
        ra.mov(x86::eax, (int32_t)seal_hash_basis_);
        ra.bind(hash_l);
        ra.movzx(x86::esi, x86::byte_ptr(x86::r11));
        ra.test(x86::esi, x86::esi);
        ra.jz(hash_done);
        ra.xor_(x86::eax, x86::esi);
        ra.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        ra.rol(x86::eax, seal_hash_rot_);
        ra.inc(x86::r11);
        ra.jmp(hash_l);
        ra.bind(hash_done);
        ra.cmp(x86::eax, x86::r12d);
        ra.jne(loop_n);
        ra.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x24));
        ra.add(x86::r10, x86::r9);
        ra.movzx(x86::ecx, x86::word_ptr(x86::r10, x86::rcx, 1));
        ra.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x1C));
        ra.add(x86::r10, x86::r9);
        ra.mov(x86::eax, x86::dword_ptr(x86::r10, x86::rcx, 2));
        ra.test(x86::eax, x86::eax);
        ra.jz(rm_next);
        // Skip forwarded exports (RVA inside DataDirectory[EXPORT]) so mixed core APIs resolve directly.
        ra.mov(x86::r11d, x86::dword_ptr(x86::r9, 0x3C));
        ra.add(x86::r11, x86::r9);
        ra.mov(x86::esi, x86::dword_ptr(x86::r11, 0x88));
        ra.mov(x86::r11d, x86::dword_ptr(x86::r11, 0x8C));
        ra.mov(x86::ecx, x86::eax);
        ra.sub(x86::ecx, x86::esi);
        ra.cmp(x86::ecx, x86::r11d);
        ra.jb(rm_next);
        ra.add(x86::rax, x86::r9);
        ra.pop(x86::r12);
        ra.pop(x86::rsi);
        ra.pop(x86::rbx);
        ra.ret();
        ra.bind(not_found);
        ra.pop(x86::r12);
        ra.pop(x86::rsi);
        ra.pop(x86::rbx);
        ra.xor_(x86::eax, x86::eax);
        ra.ret();
        const uint8_t* rb = rch.textSection()->buffer().data();
        const size_t rsz = rch.textSection()->buffer().size();
        if (resolver_rva + rsz <= res_limit) {
            memcpy(buf + resolver_rva, rb, rsz);
            if (resolver_slot_off + 4u <= sec_keys->SizeOfRawData) {
                memcpy(buf + ndata_rva + resolver_slot_off, &resolver_rva, sizeof(resolver_rva));
            }
            resolver_rva_sealed = resolver_rva;
            resolver_sz_sealed = static_cast<uint32_t>(res_limit - resolver_rva);
            resolver_fnv_sealed = fnv1a_span(buf + resolver_rva, resolver_sz_sealed);
        }
    }

    uint32_t pdata_seal_rva = 0u;
    uint32_t pdata_seal_len = 0u;
    uint32_t pdata_seal_fnv = 0u;
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION && sec_stub->SizeOfRawData > 8192u) {
        const uint32_t ex_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
        const uint32_t ex_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        if (ex_rva == sec_stub->VirtualAddress + 8200u && ex_sz > 0u) {
            const uint32_t avail = sec_stub->SizeOfRawData - 8192u;
            pdata_seal_rva = sec_stub->VirtualAddress + 8192u;
            pdata_seal_len = avail;
            if (static_cast<uint64_t>(pdata_seal_rva) + pdata_seal_len <= buf_sz64)
                pdata_seal_fnv = fnv1a_span(buf + pdata_seal_rva, pdata_seal_len);
            else
                pdata_seal_len = 0u;
        }
    }

    /* ---- Locate pre-OEP TLS callback slot if IMAGE_DIRECTORY_ENTRY_TLS has active callbacks ---- */
    bool has_tls = false;
    uint32_t cb_arr_rva = 0u;
    uint32_t cb0_rva = 0u;
    uint32_t tls_thunk_rva = 0u;
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS &&
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0) {
        const uint32_t tls_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
        if ((uint64_t)tls_rva + sizeof(IMAGE_TLS_DIRECTORY64) <= buf_sz64) {
            uint64_t cb_arr_va = 0;
            memcpy(&cb_arr_va, buf + tls_rva + offsetof(IMAGE_TLS_DIRECTORY64, AddressOfCallBacks), sizeof(cb_arr_va));
            if (cb_arr_va >= opt->ImageBase && (cb_arr_va - opt->ImageBase) + sizeof(uint64_t) <= buf_sz64) {
                const uint32_t arr_rva = (uint32_t)(cb_arr_va - opt->ImageBase);
                uint64_t cb0_va = 0;
                memcpy(&cb0_va, buf + arr_rva, sizeof(cb0_va));
                if (cb0_va > opt->ImageBase && (cb0_va - opt->ImageBase) < buf_sz64) {
                    has_tls = true;
                    cb_arr_rva = arr_rva;
                    cb0_rva = (uint32_t)(cb0_va - opt->ImageBase);
                }
            }
        }
    }

    /* ---- Polymorphic key-chained decryptor & integrity verifier (.rsdata) ---- */
    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    asmjit::x86::Assembler a(&ch);
    if (!stub_prologue_bytes_.empty()) {
        a.embed(stub_prologue_bytes_.data(), (uint32_t)stub_prologue_bytes_.size());
        if (stub_prologue_mode_ == 2u) {
            a.pop(x86::r11);
            a.sub(x86::r11, (int32_t)stub_base);
        } else if (stub_prologue_mode_ == 3u) {
            a.lea(x86::r11, x86::qword_ptr(x86::r11, -(int32_t)stub_base));
        }
    } else {
        a.embed("\xE8\x00\x00\x00\x00", 5);  // call $+5
        a.pop(x86::r11);                     // r11 = image_base + stub_base
        a.sub(x86::r11, (int32_t)stub_base); // r11 = image_base
    }

    // Save all entry caller registers (DLL hinstDLL/fdwReason/lpvReserved, SYS DriverObject/RegistryPath)
    a.push(x86::rcx);
    a.push(x86::rdx);
    a.push(x86::r8);
    a.push(x86::r9);
    a.push(x86::rbx);
    a.push(x86::rbp);
    a.push(x86::rsi);
    a.push(x86::rdi);
    a.push(x86::r12);
    a.push(x86::r13);
    a.push(x86::r14);
    a.push(x86::r15);

    if (has_tls) {
        a.push(0); // mode = 0 (OEP path)
        asmjit::Label common_body = a.newLabel();
        a.jmp(common_body);

        const uint32_t tls_off = ch.textSection() ? (uint32_t)ch.textSection()->buffer().size() : 0u;
        tls_thunk_rva = stub_rva + tls_off;
        const uint32_t tls_base = tls_thunk_rva + 5u;
        a.embed("\xE8\x00\x00\x00\x00", 5);
        a.pop(x86::r11);
        a.sub(x86::r11, (int32_t)tls_base);

        asmjit::Label tls_slow = a.newLabel(), tls_bad = a.newLabel(), tls_fast_ok = a.newLabel();
        a.lea(x86::r10, x86::qword_ptr(x86::r11, (int32_t)ndata_seal_rva));
        a.cmp(x86::dword_ptr(x86::r10, (int32_t)(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
        a.jne(tls_slow);
        a.cmp(x86::dword_ptr(x86::r10, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)), 0);
        a.jne(tls_bad);
        a.mov(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)));
        a.xor_(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.cmp(x86::eax, (int32_t)cookie_ok);
        a.je(tls_fast_ok);
        a.bind(tls_bad);
        a.mov(x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.lock().inc(x86::dword_ptr(x86::r10, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
        a.ud2();
        a.bind(tls_fast_ok);
        // Route re-entrant TLS callbacks through the VM as well so cb0_rva never appears in plaintext.
        a.jmp(tls_slow);

        a.bind(tls_slow);
        a.push(x86::rcx);
        a.push(x86::rdx);
        a.push(x86::r8);
        a.push(x86::r9);
        a.push(x86::rbx);
        a.push(x86::rbp);
        a.push(x86::rsi);
        a.push(x86::rdi);
        a.push(x86::r12);
        a.push(x86::r13);
        a.push(x86::r14);
        a.push(x86::r15);
        a.push(1); // mode = 1 (TLS pre-OEP init -> jump to cb0_rva)
        a.bind(common_body);
    }

    asmjit::Label nt_find = a.newLabel();
    const bool has_nt_find = (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE);
    if (has_nt_find) {
        asmjit::Label dbg_ok = a.newLabel();
        asmjit::x86::Mem peb_mem = x86::qword_ptr(0x60);
        peb_mem.setSegment(x86::gs);
        a.mov(x86::r10, peb_mem);
        a.movzx(x86::r10d, x86::byte_ptr(x86::r10, 2));
        a.test(x86::r10d, x86::r10d);
        a.jz(dbg_ok);
        a.ud2();
        a.bind(dbg_ok);

        asmjit::Label ngf_ok = a.newLabel();
        a.mov(x86::r10, peb_mem);
        a.mov(x86::r10d, x86::dword_ptr(x86::r10, 0xBC));
        a.and_(x86::r10d, 0x70);
        a.jz(ngf_ok);
        a.ud2();
        a.bind(ngf_ok);

        // Helper inline walker over PEB -> Ldr -> InMemoryOrderModuleList matching ntdll.dll by hash
        const uint32_t h_ntdll = keyed_hash_cstr("ntdll.dll");
        asmjit::Label nt_after = a.newLabel();
        a.jmp(nt_after);
        a.bind(nt_find);
        {
            asmjit::Label mod_loop = a.newLabel(), mod_hl = a.newLabel(), mod_lc = a.newLabel();
            asmjit::Label mod_next = a.newLabel(), mod_found = a.newLabel(), mod_nf = a.newLabel();
            asmjit::Label nl = a.newLabel(), nf = a.newLabel(), hl = a.newLabel(), hd = a.newLabel();
            a.push(x86::rbx);
            a.push(x86::r12);
            a.mov(x86::r12d, x86::ecx);
            asmjit::x86::Mem peb_nt = x86::qword_ptr(0x60);
            peb_nt.setSegment(x86::gs);
            a.mov(x86::rax, peb_nt);
            a.mov(x86::rax, x86::qword_ptr(x86::rax, 0x18)); // Ldr
            a.lea(x86::rdx, x86::qword_ptr(x86::rax, 0x20)); // &InMemoryOrderModuleList head
            a.mov(x86::rbx, x86::qword_ptr(x86::rdx));       // first entry
            a.mov(x86::r11d, 64);
            a.bind(mod_loop);
            a.cmp(x86::rbx, x86::rdx);
            a.je(mod_nf);
            a.test(x86::r11d, x86::r11d);
            a.jz(mod_nf);
            a.dec(x86::r11d);
            a.movzx(x86::ecx, x86::word_ptr(x86::rbx, 0x48)); // BaseDllName.Length (bytes)
            a.shr(x86::ecx, 1);
            a.test(x86::ecx, x86::ecx);
            a.jz(mod_next);
            a.mov(x86::r10, x86::qword_ptr(x86::rbx, 0x50)); // BaseDllName.Buffer
            a.test(x86::r10, x86::r10);
            a.jz(mod_next);
            a.mov(x86::eax, (int32_t)seal_hash_basis_);
            a.bind(mod_hl);
            a.movzx(x86::esi, x86::word_ptr(x86::r10));
            a.cmp(x86::esi, 'A');
            a.jb(mod_lc);
            a.cmp(x86::esi, 'Z');
            a.ja(mod_lc);
            a.or_(x86::esi, 0x20);
            a.bind(mod_lc);
            a.xor_(x86::eax, x86::esi);
            a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
            a.rol(x86::eax, seal_hash_rot_);
            a.add(x86::r10, 2);
            a.dec(x86::ecx);
            a.jnz(mod_hl);
            a.cmp(x86::eax, (int32_t)h_ntdll);
            a.je(mod_found);
            a.bind(mod_next);
            a.mov(x86::rbx, x86::qword_ptr(x86::rbx));
            a.jmp(mod_loop);
            a.bind(mod_nf);
            a.pop(x86::r12);
            a.pop(x86::rbx);
            a.xor_(x86::eax, x86::eax);
            a.ret();
            a.bind(mod_found);
            a.mov(x86::r8, x86::qword_ptr(x86::rbx, 0x20)); // DllBase
            a.mov(x86::ecx, x86::r12d);
            a.pop(x86::r12);
            a.pop(x86::rbx);
            a.test(x86::r8, x86::r8);
            a.jz(nf);
            a.mov(x86::edx, x86::dword_ptr(x86::r8, 0x3C));
            a.add(x86::rdx, x86::r8);
            a.mov(x86::edx, x86::dword_ptr(x86::rdx, 0x88));
            a.test(x86::edx, x86::edx);
            a.jz(nf);
            a.add(x86::rdx, x86::r8);
            a.mov(x86::r9d, x86::dword_ptr(x86::rdx, 0x18));
            a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x20));
            a.add(x86::r10, x86::r8);
            a.bind(nl);
            a.test(x86::r9d, x86::r9d);
            a.jz(nf);
            a.dec(x86::r9d);
            a.mov(x86::r11d, x86::dword_ptr(x86::r10, x86::r9, 2));
            a.add(x86::r11, x86::r8);
            a.mov(x86::eax, (int32_t)seal_hash_basis_);
            a.bind(hl);
            a.movzx(x86::esi, x86::byte_ptr(x86::r11));
            a.test(x86::esi, x86::esi);
            a.jz(hd);
            a.xor_(x86::eax, x86::esi);
            a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
            a.rol(x86::eax, seal_hash_rot_);
            a.inc(x86::r11);
            a.jmp(hl);
            a.bind(hd);
            a.cmp(x86::eax, x86::ecx);
            a.jne(nl);
            a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x24));
            a.add(x86::r10, x86::r8);
            a.movzx(x86::r9d, x86::word_ptr(x86::r10, x86::r9, 1));
            a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x1C));
            a.add(x86::r10, x86::r8);
            a.mov(x86::eax, x86::dword_ptr(x86::r10, x86::r9, 2));
            a.add(x86::rax, x86::r8);
            a.ret();
            a.bind(nf);
            a.xor_(x86::eax, x86::eax);
            a.ret();
        }
        a.bind(nt_after);
    }

    const uint32_t h_nt_qip_decl = keyed_hash_cstr("NtQueryInformationProcess");
    const uint32_t h_nt_gct_decl = keyed_hash_cstr("NtGetContextThread");
    const int32_t off_cflags_decl = (int32_t)offsetof(CONTEXT, ContextFlags);
    const int32_t off_dr0_decl = (int32_t)offsetof(CONTEXT, Dr0);
    const int32_t off_dr1_decl = (int32_t)offsetof(CONTEXT, Dr1);
    const int32_t off_dr2_decl = (int32_t)offsetof(CONTEXT, Dr2);
    const int32_t off_dr3_decl = (int32_t)offsetof(CONTEXT, Dr3);
    auto emit_nt_ad_stage = [&](int stage) {
        if (!has_nt_find)
            return;
        asmjit::Label ad_bad = a.newLabel(), ad_ok = a.newLabel();
        auto emit_hook_chk = [&](const x86::Gp& fn_reg) {
            a.cmp(x86::byte_ptr(fn_reg), (int8_t)0xCC);
            a.je(ad_bad);
            a.cmp(x86::byte_ptr(fn_reg), (int8_t)0xE9);
            a.je(ad_bad);
            a.cmp(x86::byte_ptr(fn_reg), (int8_t)0xEB);
            a.je(ad_bad);
            a.cmp(x86::word_ptr(fn_reg), (int16_t)0x25FF);
            a.je(ad_bad);
        };
        a.push(x86::r11);
        a.push(x86::r12);
        a.push(x86::r15);
        a.push(x86::rbx);
        a.mov(x86::rbx, x86::rsp);
        a.and_(x86::rsp, -16);
        a.sub(x86::rsp, (stage == 3) ? 0x540 : 0x50);
        if (stage == 0 || stage == 1 || stage == 2) {
            a.mov(x86::ecx, (int32_t)h_nt_qip_decl);
            a.call(nt_find);
            a.test(x86::rax, x86::rax);
            a.jz(ad_bad);
            emit_hook_chk(x86::rax);
            a.mov(x86::qword_ptr(x86::rsp, 0x30), 0);
            a.mov(x86::qword_ptr(x86::rsp, 0x20), 0);
            a.mov(x86::r9d, (stage == 2) ? 4 : 8);
            a.lea(x86::r8, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::edx, (stage == 0) ? 7 : ((stage == 1) ? 0x1E : 0x1F));
            a.mov(x86::rcx, -1);
            a.call(x86::rax);
            if (stage == 0) {
                a.test(x86::eax, x86::eax);
                a.jnz(ad_bad);
                a.cmp(x86::qword_ptr(x86::rsp, 0x30), 0);
                a.jne(ad_bad);
            } else if (stage == 1) {
                asmjit::Label dgo_ok = a.newLabel();
                a.cmp(x86::eax, (int32_t)0xC0000353u);
                a.je(dgo_ok);
                a.test(x86::eax, x86::eax);
                a.jnz(ad_bad);
                a.cmp(x86::qword_ptr(x86::rsp, 0x30), 0);
                a.jne(ad_bad);
                a.bind(dgo_ok);
            } else {
                a.test(x86::eax, x86::eax);
                a.jnz(ad_bad);
                a.cmp(x86::dword_ptr(x86::rsp, 0x30), 0);
                a.je(ad_bad);
            }
        } else {
            a.mov(x86::ecx, (int32_t)h_nt_gct_decl);
            a.call(nt_find);
            a.test(x86::rax, x86::rax);
            a.jz(ad_bad);
            emit_hook_chk(x86::rax);
            a.lea(x86::rdi, x86::qword_ptr(x86::rsp, 0x40));
            a.mov(x86::dword_ptr(x86::rdi, off_cflags_decl), (int32_t)CONTEXT_DEBUG_REGISTERS);
            a.xor_(x86::edx, x86::edx);
            a.mov(x86::qword_ptr(x86::rdi, off_dr0_decl), x86::rdx);
            a.mov(x86::qword_ptr(x86::rdi, off_dr1_decl), x86::rdx);
            a.mov(x86::qword_ptr(x86::rdi, off_dr2_decl), x86::rdx);
            a.mov(x86::qword_ptr(x86::rdi, off_dr3_decl), x86::rdx);
            a.mov(x86::rdx, x86::rdi);
            a.mov(x86::rcx, -2);
            a.call(x86::rax);
            a.test(x86::eax, x86::eax);
            a.jnz(ad_bad);
            a.lea(x86::rdi, x86::qword_ptr(x86::rsp, 0x40));
            a.mov(x86::rax, x86::qword_ptr(x86::rdi, off_dr0_decl));
            a.or_(x86::rax, x86::qword_ptr(x86::rdi, off_dr1_decl));
            a.or_(x86::rax, x86::qword_ptr(x86::rdi, off_dr2_decl));
            a.or_(x86::rax, x86::qword_ptr(x86::rdi, off_dr3_decl));
            a.test(x86::rax, x86::rax);
            a.jnz(ad_bad);
        }
        a.jmp(ad_ok);
        a.bind(ad_bad);
        a.ud2();
        a.bind(ad_ok);
        a.mov(x86::rsp, x86::rbx);
        a.pop(x86::rbx);
        a.pop(x86::r15);
        a.pop(x86::r12);
        a.pop(x86::r11);
    };
    if (has_nt_find)
        emit_nt_ad_stage(0); // ProcessDebugPort (class 7) before hdr_hash

    // Verify initial strike==0 and valid pre-init or armed seal cookie before computing hdr_hash (r12d)
    a.lea(x86::r15, x86::qword_ptr(x86::r11, (int32_t)ndata_seal_rva));
    {
        asmjit::Label pre_ok = a.newLabel(), pre_bad = a.newLabel();
        a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)), 0);
        a.jne(pre_bad);
        a.mov(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)));
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.cmp(x86::eax, (int32_t)(cookie_ok ^ kPreInitCookiePoison));
        a.je(pre_ok);
        a.cmp(x86::eax, (int32_t)cookie_ok);
        a.je(pre_ok);
        a.bind(pre_bad);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.lock().inc(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
        a.ud2();
        a.bind(pre_ok);
    }
    // Compute live PE structural digest (hdr_hash -> r12d) matching compile-time real_hdr_hash
    {
        asmjit::Label sec_lp = a.newLabel();
        auto mix_r32 = [&](const x86::Gp& r32) {
            a.xor_(x86::eax, r32);
            a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
            a.rol(x86::eax, seal_hash_rot_);
        };
        a.mov(x86::edx, x86::dword_ptr(x86::r11, 0x3C));
        a.lea(x86::rsi, x86::qword_ptr(x86::r11, x86::rdx));
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        // Hash full DOS header [0x00..e_lfanew) matching compile-time real_hdr_hash.
        {
            asmjit::Label dos_lp = a.newLabel(), dos_done = a.newLabel();
            a.cmp(x86::edx, 4);
            a.jb(dos_done);
            a.cmp(x86::edx, (int32_t)PE_HEADER_CAP);
            a.jae(dos_done);
            a.xor_(x86::ecx, x86::ecx);
            a.bind(dos_lp);
            a.lea(x86::r14d, x86::dword_ptr(x86::rcx, 4));
            a.cmp(x86::r14d, x86::edx);
            a.ja(dos_done);
            a.mov(x86::r14d, x86::dword_ptr(x86::r11, x86::rcx));
            mix_r32(x86::r14d);
            a.add(x86::ecx, 4);
            a.jmp(dos_lp);
            a.bind(dos_done);
        }
        // Hash immutable NT/OptionalHeader64 DWORDs [0x04..0x88) skipping ImageBase (0x30/0x34), 0x50, and 0x58.
        {
            asmjit::Label nt_lp = a.newLabel(), nt_skip = a.newLabel(), nt_done = a.newLabel();
            a.mov(x86::ecx, 0x04);
            a.bind(nt_lp);
            a.cmp(x86::ecx, 0x88);
            a.jae(nt_done);
            a.cmp(x86::ecx, 0x30);
            a.je(nt_skip);
            a.cmp(x86::ecx, 0x34);
            a.je(nt_skip);
            a.cmp(x86::ecx, 0x50);
            a.je(nt_skip);
            a.cmp(x86::ecx, 0x58);
            a.je(nt_skip);
            a.mov(x86::edx, x86::dword_ptr(x86::rsi, x86::rcx));
            mix_r32(x86::edx);
            a.bind(nt_skip);
            a.add(x86::ecx, 4);
            a.jmp(nt_lp);
            a.bind(nt_done);
        }
        a.movzx(x86::r14d, x86::word_ptr(x86::rsi, 0x06));
        a.cmp(x86::r14d, 96);
        asmjit::Label nsec_ok = a.newLabel();
        a.jbe(nsec_ok);
        a.mov(x86::r14d, 96);
        a.bind(nsec_ok);

        {
            asmjit::Label dd_lp = a.newLabel(), dd_zero = a.newLabel(), dd_mix = a.newLabel(), dd_nx = a.newLabel();
            a.xor_(x86::edi, x86::edi);
            a.bind(dd_lp);
            a.cmp(x86::edi, IMAGE_DIRECTORY_ENTRY_SECURITY);
            a.je(dd_nx);
            a.xor_(x86::edx, x86::edx);
            a.xor_(x86::ecx, x86::ecx);
            a.cmp(x86::edi, x86::dword_ptr(x86::rsi, 0x84));
            a.jae(dd_zero);
            a.mov(x86::edx, x86::dword_ptr(x86::rsi, x86::rdi, 3, 0x88));
            a.mov(x86::ecx, x86::dword_ptr(x86::rsi, x86::rdi, 3, 0x8C));
            a.bind(dd_zero);
            a.bind(dd_mix);
            mix_r32(x86::edx);
            mix_r32(x86::ecx);
            a.bind(dd_nx);
            a.inc(x86::edi);
            a.cmp(x86::edi, 16);
            a.jb(dd_lp);
        }

        a.movzx(x86::ecx, x86::word_ptr(x86::rsi, 0x14));
        a.lea(x86::rcx, x86::qword_ptr(x86::rsi, x86::rcx, 0, 0x18));
        a.bind(sec_lp);
        a.test(x86::r14d, x86::r14d);
        asmjit::Label sec_done = a.newLabel();
        a.jz(sec_done);
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 0));
        mix_r32(x86::edx);
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 4));
        mix_r32(x86::edx);
        {
            asmjit::Label skip_sz = a.newLabel();
            a.cmp(x86::r14d, 1);
            a.je(skip_sz);
            a.mov(x86::edx, x86::dword_ptr(x86::rcx, 8));
            mix_r32(x86::edx);
            a.mov(x86::edx, x86::dword_ptr(x86::rcx, 16));
            mix_r32(x86::edx);
            a.bind(skip_sz);
        }
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 12));
        mix_r32(x86::edx);
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 20));
        mix_r32(x86::edx);
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 24));
        mix_r32(x86::edx);
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 28));
        mix_r32(x86::edx);
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 32));
        mix_r32(x86::edx);
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 36));
        mix_r32(x86::edx);
        a.add(x86::rcx, 40);
        a.dec(x86::r14d);
        a.jmp(sec_lp);
        a.bind(sec_done);

        a.mov(x86::r12d, x86::eax);
        a.mov(x86::edx, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.xor_(x86::edx, (int32_t)kSealDomHdr);
        a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
        a.rol(x86::edx, seal_hash_rot_);
        a.xor_(x86::eax, x86::edx);
        asmjit::Label hdr_match = a.newLabel();
        a.cmp(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, sealed_hdr_hash)));
        a.je(hdr_match);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.ud2();
        a.bind(hdr_match);
        a.xor_(x86::r12d, (int32_t)seal_hash_basis_);
    }
    if (has_nt_find)
        emit_nt_ad_stage(1); // ProcessDebugObjectHandle (0x1E) after hdr_hash

    asmjit::Label tf_slow_lbl = a.newLabel();
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
        asmjit::Label tf_skip_def = a.newLabel();
        asmjit::Label tf_tsc_ok = a.newLabel();
        asmjit::Label tf_bad = a.newLabel();
        a.jmp(tf_skip_def);
        a.bind(tf_slow_lbl);
        a.push(x86::rax);
        a.push(x86::rcx);
        a.push(x86::rdx);
        a.pushfq();
        a.mov(x86::rax, x86::qword_ptr(x86::rsp));
        a.test(x86::eax, 0x100);
        a.jnz(tf_bad);
        a.rdtsc();
        a.shl(x86::rdx, 32);
        a.or_(x86::rax, x86::rdx);
        a.mov(x86::rcx, x86::qword_ptr(x86::rsp, 40));
        a.cmp(x86::rax, x86::rcx);
        a.jb(tf_tsc_ok);
        a.sub(x86::rax, x86::rcx);
        a.shr(x86::rax, 30);
        a.jnz(tf_bad);
        a.bind(tf_tsc_ok);
        a.popfq();
        a.pop(x86::rdx);
        a.pop(x86::rcx);
        a.pop(x86::rax);
        a.ret();
        a.bind(tf_bad);
        a.mov(x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, tamper_cookie))), 0);
        a.lock().inc(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
        a.ud2();
        a.bind(tf_skip_def);
    }
    auto emit_loop_t0_begin = [&]() {
        if (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE)
            return;
        a.sub(x86::rsp, 8);
        a.push(x86::rax);
        a.push(x86::rdx);
        a.rdtsc();
        a.shl(x86::rdx, 32);
        a.or_(x86::rax, x86::rdx);
        a.mov(x86::qword_ptr(x86::rsp, 16), x86::rax);
        a.pop(x86::rdx);
        a.pop(x86::rax);
    };
    auto emit_loop_t0_end = [&]() {
        if (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE)
            return;
        a.lea(x86::rsp, x86::qword_ptr(x86::rsp, 8));
    };
    auto emit_periodic_tf_trap = [&](const x86::Gp& ctr32, uint32_t mask, const x86::Gp&) {
        if (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE)
            return;
        asmjit::Label tf_ok = a.newLabel();
        a.test(ctr32, static_cast<int32_t>(mask));
        a.jnz(tf_ok);
        a.call(tf_slow_lbl);
        a.bind(tf_ok);
    };

    // Fold sealed code windows into runtime win_mix (r12d)
    {
        asmjit::Label wc_ok = a.newLabel(), w_lp = a.newLabel(), b_lp = a.newLabel();
        asmjit::Label w_len_ok = a.newLabel(), w_match = a.newLabel(), w_done = a.newLabel();
        asmjit::Label ck_ok = a.newLabel();

        a.mov(x86::r13d, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, win_count)));
        a.cmp(x86::r13d, (int32_t)seal_hdr.win_count);
        a.je(wc_ok);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.ud2();
        a.bind(wc_ok);

        // Pin immutable window layout (rva, len, flags) inside .rsdata and fold into win_mix
        {
            asmjit::Label wm_lp = a.newLabel(), wm_done = a.newLabel(), wm_ok = a.newLabel();
            a.mov(x86::eax, (int32_t)seal_hash_basis_);
            a.xor_(x86::ebx, x86::ebx);
            a.bind(wm_lp);
            a.cmp(x86::ebx, x86::r13d);
            a.jae(wm_done);
            a.mov(x86::r14, x86::rbx);
            a.shl(x86::r14, 4);
            for (int32_t foff : {0, 4, 12}) {
                a.xor_(x86::eax,
                       x86::dword_ptr(x86::r15, x86::r14, 0, (int32_t)offsetof(Ent8SealHeader, windows) + foff));
                a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
                a.rol(x86::eax, seal_hash_rot_);
            }

            a.inc(x86::ebx);
            a.jmp(wm_lp);
            a.bind(wm_done);
            a.cmp(x86::eax, (int32_t)win_meta_digest);
            a.je(wm_ok);
            a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
            a.lock().inc(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
            a.ud2();
            a.bind(wm_ok);
            a.xor_(x86::r12d, x86::eax);
            a.imul(x86::r12d, x86::r12d, (int32_t)seal_hash_prime_);
            a.rol(x86::r12d, seal_hash_rot_);
        }

        a.xor_(x86::ebx, x86::ebx);
        a.bind(w_lp);
        a.cmp(x86::ebx, x86::r13d);
        a.jae(w_done);
        a.mov(x86::r14, x86::rbx);
        a.shl(x86::r14, 4);
        a.mov(x86::esi, x86::dword_ptr(x86::r15, x86::r14, 0, (int32_t)offsetof(Ent8SealHeader, windows)));
        a.lea(x86::rdi, x86::qword_ptr(x86::r11, x86::rsi));
        a.mov(x86::ecx, x86::dword_ptr(x86::r15, x86::r14, 0, (int32_t)offsetof(Ent8SealHeader, windows) + 4));
        a.cmp(x86::ecx, 16);
        a.jae(w_len_ok);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.ud2();
        a.bind(w_len_ok);

        a.lea(x86::r14, x86::qword_ptr(x86::rdi, x86::rcx));
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        emit_loop_t0_begin();
        a.bind(b_lp);
        emit_periodic_tf_trap(x86::edi, 0x3FFu, x86::rdx);
        a.movzx(x86::edx, x86::byte_ptr(x86::rdi));
        a.xor_(x86::eax, x86::edx);
        a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        a.rol(x86::eax, seal_hash_rot_);
        a.inc(x86::rdi);
        a.cmp(x86::rdi, x86::r14);
        a.jb(b_lp);
        emit_loop_t0_end();

        a.mov(x86::r14, x86::rbx);
        a.shl(x86::r14, 4);
        a.mov(x86::edx, x86::dword_ptr(x86::r15, x86::r14, 0, (int32_t)offsetof(Ent8SealHeader, windows) + 8));
        a.lea(x86::r14d, x86::dword_ptr(x86::rbx, (int32_t)kSealDomWin));
        a.xor_(x86::r14d, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.imul(x86::r14d, x86::r14d, (int32_t)seal_mask_mul_);
        a.rol(x86::r14d, seal_hash_rot_);
        a.xor_(x86::edx, x86::r14d);
        a.cmp(x86::eax, x86::edx);
        a.je(w_match);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.ud2();
        a.bind(w_match);

        a.xor_(x86::r12d, x86::eax);
        a.imul(x86::r12d, x86::r12d, (int32_t)seal_hash_prime_);
        a.rol(x86::r12d, seal_hash_rot_);
        a.inc(x86::ebx);
        a.jmp(w_lp);
        a.bind(w_done);

        // Verify extended seal windows (.textx tail, .text tail, pre-decrypt .rdata) before string decryption.
        if (ext_seal.win_count > 0) {
            asmjit::Label ew_ok = a.newLabel(), ewm_lp = a.newLabel(), ewm_done = a.newLabel();
            asmjit::Label ewm_ok = a.newLabel(), ew_lp = a.newLabel(), eb_lp = a.newLabel();
            asmjit::Label ew_match = a.newLabel(), ew_done = a.newLabel();
            a.lea(x86::r14, x86::qword_ptr(x86::r15, (int32_t)(PE_NDATA_EXT_SEAL_OFF - PE_NDATA_SEAL_OFFSET)));
            a.mov(x86::r13d, x86::dword_ptr(x86::r14, 0));
            a.cmp(x86::r13d, (int32_t)ext_seal.win_count);
            a.je(ew_ok);
            a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
            a.ud2();
            a.bind(ew_ok);
            a.mov(x86::eax, (int32_t)seal_hash_basis_);
            a.xor_(x86::ebx, x86::ebx);
            a.bind(ewm_lp);
            a.cmp(x86::ebx, x86::r13d);
            a.jae(ewm_done);
            a.mov(x86::rcx, x86::rbx);
            a.shl(x86::rcx, 4);
            for (int32_t foff : {0, 4, 12}) {
                a.xor_(x86::eax, x86::dword_ptr(x86::r14, x86::rcx, 0, 8 + foff));
                a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
                a.rol(x86::eax, seal_hash_rot_);
            }
            a.inc(x86::ebx);
            a.jmp(ewm_lp);
            a.bind(ewm_done);
            a.cmp(x86::eax, x86::dword_ptr(x86::r14, 4));
            a.je(ewm_ok);
            a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
            a.ud2();
            a.bind(ewm_ok);
            a.xor_(x86::ebx, x86::ebx);
            a.bind(ew_lp);
            a.cmp(x86::ebx, x86::r13d);
            a.jae(ew_done);
            // Skip pre-decrypt .rdata windows (flags == 5) once init_flag == 1 (already decrypted in place).
            {
                asmjit::Label chk_this_ew = a.newLabel();
                a.mov(x86::rcx, x86::rbx);
                a.shl(x86::rcx, 4);
                a.cmp(x86::dword_ptr(x86::r14, x86::rcx, 0, 20), 5);
                a.jne(chk_this_ew);
                a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
                a.je(ew_match);
                a.bind(chk_this_ew);
            }
            a.push(x86::r14);
            a.mov(x86::rcx, x86::rbx);
            a.shl(x86::rcx, 4);
            a.mov(x86::esi, x86::dword_ptr(x86::r14, x86::rcx, 0, 8));
            a.lea(x86::rdi, x86::qword_ptr(x86::r11, x86::rsi));
            a.mov(x86::ecx, x86::dword_ptr(x86::r14, x86::rcx, 0, 12));
            a.lea(x86::r14, x86::qword_ptr(x86::rdi, x86::rcx));
            a.mov(x86::eax, (int32_t)seal_hash_basis_);
            emit_loop_t0_begin();
            a.bind(eb_lp);
            emit_periodic_tf_trap(x86::edi, 0x3FFu, x86::rdx);
            a.movzx(x86::edx, x86::byte_ptr(x86::rdi));
            a.xor_(x86::eax, x86::edx);
            a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
            a.rol(x86::eax, seal_hash_rot_);
            a.inc(x86::rdi);
            a.cmp(x86::rdi, x86::r14);
            a.jb(eb_lp);
            emit_loop_t0_end();
            a.pop(x86::r14);
            a.mov(x86::rcx, x86::rbx);
            a.shl(x86::rcx, 4);
            a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 0, 16));
            a.lea(x86::ecx, x86::dword_ptr(x86::rbx, (int32_t)(kSealDomWin + 16u)));
            a.xor_(x86::ecx, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
            a.imul(x86::ecx, x86::ecx, (int32_t)seal_mask_mul_);
            a.rol(x86::ecx, seal_hash_rot_);
            a.xor_(x86::edx, x86::ecx);
            a.cmp(x86::eax, x86::edx);
            a.je(ew_match);
            a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
            a.ud2();
            a.bind(ew_match);
            a.inc(x86::ebx);
            a.jmp(ew_lp);
            a.bind(ew_done);
        }
        if (has_nt_find)
            emit_nt_ad_stage(2); // ProcessDebugFlags (0x1F) after window sealing

        // Verify full reloc-free .text/.textx span manifest and combined DWORD+tail digest.
        if (manifest_cnt > 0u && manifest_rva != 0u) {
            asmjit::Label mf_lp = a.newLabel(), mf_bad = a.newLabel(), mf_dw = a.newLabel();
            asmjit::Label mf_b_chk = a.newLabel(), mf_b_lp = a.newLabel(), mf_next = a.newLabel(),
                          mf_done = a.newLabel();
            a.push(x86::r12);
            a.push(x86::r13);
            a.push(x86::r14);
            a.lea(x86::rsi, x86::qword_ptr(x86::r11, static_cast<int32_t>(manifest_rva)));
            a.mov(x86::r12d, static_cast<int32_t>(manifest_cnt));
            a.mov(x86::r13d, static_cast<int32_t>(seal_hash_basis_)); // meta
            a.mov(x86::r14d, static_cast<int32_t>(seal_hash_basis_)); // data fnv
            a.bind(mf_lp);
            a.test(x86::r12d, x86::r12d);
            a.jz(mf_done);
            if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
                a.pushfq();
                a.pop(x86::rax);
                a.and_(x86::eax, 0x100);
                a.xor_(x86::r14d, x86::eax);
            }
            a.mov(x86::eax, x86::dword_ptr(x86::rsi, 0)); // sp.rva
            a.mov(x86::ecx, x86::dword_ptr(x86::rsi, 4)); // sp.len
            a.add(x86::rsi, 8);
            a.xor_(x86::r13d, x86::eax);
            a.imul(x86::r13d, x86::r13d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r13d, seal_hash_rot_);
            a.xor_(x86::r13d, x86::ecx);
            a.imul(x86::r13d, x86::r13d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r13d, seal_hash_rot_);
            a.lea(x86::rdi, x86::qword_ptr(x86::r11, x86::rax));
            emit_loop_t0_begin();
            a.bind(mf_dw);
            a.cmp(x86::ecx, 4);
            a.jb(mf_b_chk);
            emit_periodic_tf_trap(x86::edi, 0x3FCu, x86::rdx);
            a.mov(x86::edx, x86::dword_ptr(x86::rdi));
            a.xor_(x86::r14d, x86::edx);
            a.imul(x86::r14d, x86::r14d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r14d, seal_hash_rot_);
            a.add(x86::rdi, 4);
            a.sub(x86::ecx, 4);
            a.jmp(mf_dw);
            a.bind(mf_b_chk);
            emit_loop_t0_end();
            a.test(x86::ecx, x86::ecx);
            a.jz(mf_next);
            a.bind(mf_b_lp);
            a.movzx(x86::edx, x86::byte_ptr(x86::rdi));
            a.xor_(x86::r14d, x86::edx);
            a.imul(x86::r14d, x86::r14d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r14d, seal_hash_rot_);
            a.inc(x86::rdi);
            a.dec(x86::ecx);
            a.jnz(mf_b_lp);
            a.bind(mf_next);
            a.dec(x86::r12d);
            a.jmp(mf_lp);
            a.bind(mf_done);
            a.xor_(x86::r13d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.cmp(x86::r13d, static_cast<int32_t>(manifest_meta ^ seal_hdr.session_salt));
            a.jne(mf_bad);
            a.xor_(x86::r14d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.cmp(x86::r14d, static_cast<int32_t>(manifest_fnv ^ seal_hdr.session_salt));
            asmjit::Label mf_ok = a.newLabel();
            a.je(mf_ok);
            a.bind(mf_bad);
            a.mov(x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, tamper_cookie))), 0);
            a.lock().inc(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
            a.ud2();
            a.bind(mf_ok);
            a.pop(x86::r14);
            a.pop(x86::r13);
            a.pop(x86::r12);
        }

        asmjit::Label ck_bad = a.newLabel();
        a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)), 0);
        a.jne(ck_bad);
        a.mov(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)));
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.cmp(x86::eax, (int32_t)(cookie_ok ^ kPreInitCookiePoison));
        a.je(ck_ok);
        a.cmp(x86::eax, (int32_t)cookie_ok);
        a.je(ck_ok);
        a.bind(ck_bad);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.lock().inc(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
        a.xor_(x86::r12d, (int32_t)0xBAD5EC01u);
        a.bind(ck_ok);
    }

    // Derive runtime descriptor table key ebp = tbl_key_obf ^ win_mix
    a.mov(x86::ebp, (int32_t)tbl_key_obf);
    a.xor_(x86::ebp, x86::r12d);

    auto emit_tbl_mask = [&](const x86::Gp& idx_reg32) {
        if (tbl_mode == 1u) {
            a.imul(x86::eax, idx_reg32, (int32_t)0x85EBCA6Bu);
            a.add(x86::eax, x86::ebp);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::eax, x86::ecx);
            a.imul(x86::eax, x86::eax, (int32_t)0x85EBCA6Bu);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 13);
            a.xor_(x86::eax, x86::ecx);
            a.imul(x86::eax, x86::eax, (int32_t)tbl_mul);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::eax, x86::ecx);
        } else if (tbl_mode == 2u) {
            a.imul(x86::eax, idx_reg32, (int32_t)0x27D4EB2Du);
            a.xor_(x86::eax, x86::ebp);
            a.add(x86::eax, (int32_t)0x165667B1u);
            a.ror(x86::eax, 11);
            a.xor_(x86::eax, (int32_t)tbl_mul);
            a.imul(x86::eax, x86::eax, (int32_t)0xC2B2AE35u);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 15);
            a.xor_(x86::eax, x86::ecx);
        } else {
            a.imul(x86::eax, idx_reg32, (int32_t)0x9E3779B1u);
            a.xor_(x86::eax, x86::ebp);
            a.rol(x86::eax, tbl_rot);
            a.imul(x86::eax, x86::eax, (int32_t)tbl_mul);
        }
    };

    auto emit_dec_tbl_word = [&](const x86::Gp& dst32, int32_t disp) {
        a.mov(dst32, x86::dword_ptr(x86::rsi, disp));
        if (tbl_mode == 2u)
            a.imul(dst32, dst32, (int32_t)tbl_inv);
        a.xor_(dst32, x86::eax);
    };

    asmjit::Label resolver_lbl = a.newLabel();
    size_t stub_gap_rva_end = 0, stub_gap_len_end = 0, stub_gap_fnv_end = 0;
    {
        a.push(x86::r12);

        // Atomic 0 -> 2 -> 1 init guard prevents repeat-attach double decryption and fails closed on corrupt state.
        asmjit::Label init_wait = a.newLabel(), init_skip = a.newLabel(), init_go = a.newLabel();
        asmjit::Label init_bad = a.newLabel();
        asmjit::Label arm_ok = a.newLabel(), post_ok = a.newLabel();
        a.lea(x86::r14, x86::qword_ptr(x86::r11, (int32_t)(ndata_rva + PE_NDATA_INIT_FLAG_OFF)));
        a.mov(x86::r13d, 0x00200000);
        a.bind(init_wait);
        a.xor_(x86::eax, x86::eax);
        a.mov(x86::ecx, 2);
        a.lock().cmpxchg(x86::dword_ptr(x86::r14), x86::ecx);
        a.jz(init_go);
        a.cmp(x86::eax, 1);
        a.je(init_skip);
        a.cmp(x86::eax, 2);
        a.jne(init_bad);
        a.dec(x86::r13d);
        a.jz(init_bad);
        a.pause();
        a.jmp(init_wait);
        a.bind(init_bad);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.lock().inc(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
        a.ud2();
        a.bind(init_go);

        // Verify .ndata descriptor tables, pre-stub padding, stub gap, standalone resolver, HDR padding, and .pdata.
        asmjit::Label span_chk_lbl = a.newLabel();
        {
            asmjit::Label sc_skip = a.newLabel(), sc_lp = a.newLabel(), sc_ret = a.newLabel();
            a.jmp(sc_skip);
            a.bind(span_chk_lbl);
            a.test(x86::ecx, x86::ecx);
            a.jz(sc_ret);
            a.push(x86::rax);
            a.add(x86::rsi, x86::r11);
            a.mov(x86::eax, static_cast<int32_t>(seal_hash_basis_));
            emit_loop_t0_begin();
            a.bind(sc_lp);
            emit_periodic_tf_trap(x86::ecx, 0x3FFu, x86::rdx);
            a.movzx(x86::edx, x86::byte_ptr(x86::rsi));
            a.xor_(x86::eax, x86::edx);
            a.imul(x86::eax, x86::eax, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::eax, seal_hash_rot_);
            a.inc(x86::rsi);
            a.dec(x86::ecx);
            a.jnz(sc_lp);
            emit_loop_t0_end();
            if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
                a.pushfq();
                a.pop(x86::rdx);
                a.and_(x86::edx, 0x100);
                a.xor_(x86::eax, x86::edx);
            }
            a.xor_(x86::eax, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.pop(x86::rdx);
            a.cmp(x86::eax, x86::edx);
            a.je(sc_ret);
            a.mov(x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, tamper_cookie))), 0);
            a.lock().inc(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
            a.ud2();
            a.bind(sc_ret);
            a.ret();
            a.bind(sc_skip);
        }
        auto emit_seal_span_check = [&](uint32_t rva, uint32_t len, uint32_t expected_fnv) {
            if (len == 0u)
                return;
            a.mov(x86::esi, static_cast<int32_t>(rva));
            a.mov(x86::ecx, static_cast<int32_t>(len));
            a.mov(x86::eax, static_cast<int32_t>(expected_fnv ^ seal_hdr.session_salt));
            a.call(span_chk_lbl);
        };
        if (hdr_pad_len > 0u)
            emit_seal_span_check(hdr_pad_start, hdr_pad_len, hdr_pad_fnv);
        emit_seal_span_check(ndata_rva + PE_NDATA_EXT_SEAL_OFF, ext_blk_len, ext_blk_fnv);
        if (tables_chk_len > 0u)
            emit_seal_span_check(ndata_rva + PE_NDATA_TABLES_OFFSET, tables_chk_len, tables_chk_fnv);
        if (ent80_tail_len > 0u)
            emit_seal_span_check(ndata_rva + ent80_tail_off, ent80_tail_len, ent80_tail_fnv);
        if (lazy_desc_end_ > 0u && lazy_slot_start_ > lazy_desc_end_ &&
            static_cast<uint64_t>(ndata_rva) + lazy_slot_start_ <= buf_sz64) {
            const uint32_t lg_len = lazy_slot_start_ - lazy_desc_end_;
            const uint32_t lg_fnv = fnv1a_span(buf + ndata_rva + lazy_desc_end_, lg_len);
            emit_seal_span_check(ndata_rva + lazy_desc_end_, lg_len, lg_fnv);
        }
        // Seal immutable fields of every LazyStrDesc (skipping only mutable state dword at +20).
        if (lazy_pool_start_ > 0u && lazy_desc_end_ > lazy_pool_start_ &&
            static_cast<uint64_t>(ndata_rva) + lazy_desc_end_ <= buf_sz64) {
            uint32_t ld_fnv = seal_hash_basis_;
            uint32_t ld_cnt = 0u;
            for (uint32_t off = lazy_pool_start_; off + 24u <= lazy_desc_end_; off += 24u) {
                for (uint32_t f = 0u; f < 5u; ++f) {
                    uint32_t dw = 0u;
                    memcpy(&dw, buf + ndata_rva + off + f * 4u, 4u);
                    mix32_hdr(ld_fnv, dw);
                }
                ++ld_cnt;
            }
            if (ld_cnt > 0u) {
                asmjit::Label ld_lp = a.newLabel(), ld_in = a.newLabel(), ld_ok = a.newLabel();
                a.lea(x86::rsi, x86::qword_ptr(x86::r11, static_cast<int32_t>(ndata_rva + lazy_pool_start_)));
                a.mov(x86::ecx, static_cast<int32_t>(ld_cnt));
                a.mov(x86::eax, static_cast<int32_t>(seal_hash_basis_));
                a.bind(ld_lp);
                a.xor_(x86::edi, x86::edi);
                a.bind(ld_in);
                a.mov(x86::edx, x86::dword_ptr(x86::rsi, x86::rdi, 2));
                a.xor_(x86::eax, x86::edx);
                a.imul(x86::eax, x86::eax, static_cast<int32_t>(seal_hash_prime_));
                a.rol(x86::eax, seal_hash_rot_);
                a.inc(x86::edi);
                a.cmp(x86::edi, 5);
                a.jb(ld_in);
                a.add(x86::rsi, 24);
                a.dec(x86::ecx);
                a.jnz(ld_lp);
                a.xor_(x86::eax,
                       x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
                a.cmp(x86::eax, static_cast<int32_t>(ld_fnv ^ seal_hdr.session_salt));
                a.je(ld_ok);
                a.mov(x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, tamper_cookie))), 0);
                a.lock().inc(
                    x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
                a.ud2();
                a.bind(ld_ok);
            }
        }
        if (stub_entry_off_ > 0u)
            emit_seal_span_check(sec_stub->VirtualAddress, stub_entry_off_, pre_stub_fnv);
        // Placeholder span check patched after stub emission to seal [stub_entry_off_ + ssz, kResolverOff).
        a.mov(x86::esi, 0x11223344);
        stub_gap_rva_end = ch.textSection()->buffer().size();
        a.mov(x86::ecx, 0x22334455);
        stub_gap_len_end = ch.textSection()->buffer().size();
        a.mov(x86::eax, 0x33445566);
        stub_gap_fnv_end = ch.textSection()->buffer().size();
        a.call(span_chk_lbl);
        if (resolver_rva_sealed != 0u && resolver_sz_sealed > 0u)
            emit_seal_span_check(resolver_rva_sealed, resolver_sz_sealed, resolver_fnv_sealed);
        if (pdata_seal_rva != 0u && pdata_seal_len > 0u)
            emit_seal_span_check(pdata_seal_rva, pdata_seal_len, pdata_seal_fnv);

        if (rd_mf_cnt > 0u && rd_mf_rva != 0u) {
            asmjit::Label rm_lp = a.newLabel(), rm_dw = a.newLabel(), rm_bc = a.newLabel();
            asmjit::Label rm_bl = a.newLabel(), rm_nx = a.newLabel(), rm_dn = a.newLabel();
            asmjit::Label rm_bad = a.newLabel(), rm_ok = a.newLabel();
            a.push(x86::r12);
            a.push(x86::r13);
            a.push(x86::r14);
            a.lea(x86::rsi, x86::qword_ptr(x86::r11, static_cast<int32_t>(rd_mf_rva)));
            a.mov(x86::r12d, static_cast<int32_t>(rd_mf_cnt));
            a.mov(x86::r13d, static_cast<int32_t>(seal_hash_basis_));
            a.mov(x86::r14d, static_cast<int32_t>(seal_hash_basis_));
            a.bind(rm_lp);
            a.test(x86::r12d, x86::r12d);
            a.jz(rm_dn);
            if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
                a.pushfq();
                a.pop(x86::rax);
                a.and_(x86::eax, 0x100);
                a.xor_(x86::r14d, x86::eax);
            }
            a.mov(x86::eax, x86::dword_ptr(x86::rsi, 0));
            a.mov(x86::ecx, x86::dword_ptr(x86::rsi, 4));
            a.add(x86::rsi, 8);
            a.xor_(x86::r13d, x86::eax);
            a.imul(x86::r13d, x86::r13d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r13d, seal_hash_rot_);
            a.xor_(x86::r13d, x86::ecx);
            a.imul(x86::r13d, x86::r13d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r13d, seal_hash_rot_);
            a.lea(x86::rdi, x86::qword_ptr(x86::r11, x86::rax));
            emit_loop_t0_begin();
            a.bind(rm_dw);
            a.cmp(x86::ecx, 4);
            a.jb(rm_bc);
            emit_periodic_tf_trap(x86::edi, 0x3FCu, x86::rdx);
            a.mov(x86::edx, x86::dword_ptr(x86::rdi));
            a.xor_(x86::r14d, x86::edx);
            a.imul(x86::r14d, x86::r14d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r14d, seal_hash_rot_);
            a.add(x86::rdi, 4);
            a.sub(x86::ecx, 4);
            a.jmp(rm_dw);
            a.bind(rm_bc);
            emit_loop_t0_end();
            a.test(x86::ecx, x86::ecx);
            a.jz(rm_nx);
            a.bind(rm_bl);
            a.movzx(x86::edx, x86::byte_ptr(x86::rdi));
            a.xor_(x86::r14d, x86::edx);
            a.imul(x86::r14d, x86::r14d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r14d, seal_hash_rot_);
            a.inc(x86::rdi);
            a.dec(x86::ecx);
            a.jnz(rm_bl);
            a.bind(rm_nx);
            a.dec(x86::r12d);
            a.jmp(rm_lp);
            a.bind(rm_dn);
            a.xor_(x86::r13d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.cmp(x86::r13d, static_cast<int32_t>(rd_mf_meta ^ seal_hdr.session_salt));
            a.jne(rm_bad);
            a.xor_(x86::r14d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.cmp(x86::r14d, static_cast<int32_t>(rd_mf_fnv ^ seal_hdr.session_salt));
            a.je(rm_ok);
            a.bind(rm_bad);
            a.mov(x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, tamper_cookie))), 0);
            a.lock().inc(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
            a.ud2();
            a.bind(rm_ok);
            a.pop(x86::r14);
            a.pop(x86::r13);
            a.pop(x86::r12);
        }

        if (tramp_table_rva_ != 0u && tramp_table_cnt_ > 0u) {
            asmjit::Label tt_h = a.newLabel(), tt_ok = a.newLabel(), tt_d = a.newLabel();
            a.lea(x86::rsi, x86::qword_ptr(x86::r11, static_cast<int32_t>(tramp_table_rva_)));
            a.mov(x86::ecx, static_cast<int32_t>(tramp_table_cnt_ * 2u));
            a.mov(x86::eax, static_cast<int32_t>(seal_hash_basis_));
            a.bind(tt_h);
            a.xor_(x86::eax, x86::dword_ptr(x86::rsi));
            a.imul(x86::eax, x86::eax, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::eax, seal_hash_rot_);
            a.add(x86::rsi, 4);
            a.dec(x86::ecx);
            a.jnz(tt_h);
            a.xor_(x86::eax, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.cmp(x86::eax, static_cast<int32_t>(tramp_tbl_fnv ^ seal_hdr.session_salt));
            a.je(tt_ok);
            a.mov(x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, tamper_cookie))), 0);
            a.lock().inc(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
            a.ud2();
            a.bind(tt_ok);

            a.lea(x86::rsi, x86::qword_ptr(x86::r11, static_cast<int32_t>(tramp_table_rva_)));
            a.mov(x86::ebx, static_cast<int32_t>(tramp_key_obf));
            a.xor_(x86::ebx, x86::r12d);
            a.xor_(x86::r10d, x86::r10d);
            a.bind(tt_d);
            a.imul(x86::eax, x86::r10d, static_cast<int32_t>(tramp_table_mul_));
            a.xor_(x86::eax, x86::ebx);
            a.add(x86::eax, static_cast<int32_t>(tramp_table_add_));
            a.rol(x86::eax, 11);
            a.xor_(x86::eax, x86::dword_ptr(x86::rsi));
            a.add(x86::rax, x86::r11);
            a.mov(x86::qword_ptr(x86::rsi), x86::rax);
            a.add(x86::rsi, 8);
            a.inc(x86::r10d);
            a.cmp(x86::r10d, static_cast<int32_t>(tramp_table_cnt_));
            a.jb(tt_d);
        }

        if (str_cnt > 0) {
            a.lea(x86::rsi, x86::qword_ptr(x86::r11, (int32_t)str_tbl_rva));
            a.xor_(x86::r10d, x86::r10d);

            asmjit::Label sloop = a.newLabel();
            asmjit::Label snext = a.newLabel();
            asmjit::Label m0_loop = a.newLabel();
            asmjit::Label m1_entry = a.newLabel(), m1_loop = a.newLabel(), m1_rnd = a.newLabel();
            asmjit::Label m2_entry = a.newLabel(), m2_loop = a.newLabel();
            asmjit::Label m3_entry = a.newLabel(), m3_loop = a.newLabel();
            asmjit::Label m4_entry = a.newLabel(), m4_loop = a.newLabel(), m4_rnd = a.newLabel();

            a.bind(sloop);
            emit_tbl_mask(x86::r10d);
            emit_dec_tbl_word(x86::edi, 0);
            a.add(x86::rdi, x86::r11);
            emit_dec_tbl_word(x86::edx, 4);
            emit_dec_tbl_word(x86::ebx, 8);
            emit_dec_tbl_word(x86::r9d, 12);

            a.mov(x86::ecx, x86::edx);
            a.shr(x86::ecx, 24);
            a.and_(x86::edx, 0x00FFFFFF);

            a.cmp(x86::ecx, 1);
            a.je(m1_entry);
            a.cmp(x86::ecx, 2);
            a.je(m2_entry);
            a.cmp(x86::ecx, 3);
            a.je(m3_entry);
            a.cmp(x86::ecx, 4);
            a.je(m4_entry);

            // Cipher Mode 0: Dual-key ARX + odd-multiply stream decrypt
            a.xor_(x86::r8d, x86::r8d);
            a.bind(m0_loop);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.imul(x86::eax, x86::r8d, (int32_t)0x9E3779B1u);
            a.add(x86::eax, x86::ebx);
            a.xor_(x86::eax, x86::r9d);
            a.rol(x86::eax, str_rot);
            a.imul(x86::eax, x86::eax, (int32_t)str_mul);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::eax, x86::ecx);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 8);
            a.xor_(x86::eax, x86::ecx);
            a.xor_(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
            a.inc(x86::r8d);
            a.jmp(m0_loop);

            // Cipher Mode 1: 3-round XTEA Feistel keystream decrypt
            a.bind(m1_entry);
            a.xor_(x86::r8d, x86::r8d);
            a.bind(m1_loop);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.imul(x86::eax, x86::r8d, (int32_t)0x85EBCA6Bu);
            a.xor_(x86::eax, x86::ebx);
            a.imul(x86::ecx, x86::r8d, (int32_t)0xC2B2AE35u);
            a.add(x86::ecx, x86::r9d);
            a.mov(x86::r12d, (int32_t)0x9E3779B9u);
            a.mov(x86::r15d, 3);
            a.bind(m1_rnd);
            a.mov(x86::r13d, x86::ecx);
            a.shl(x86::r13d, 4);
            a.mov(x86::r14d, x86::ecx);
            a.shr(x86::r14d, 5);
            a.xor_(x86::r13d, x86::r14d);
            a.add(x86::r13d, x86::ecx);
            a.mov(x86::r14d, x86::r12d);
            a.add(x86::r14d, x86::ebx);
            a.xor_(x86::r13d, x86::r14d);
            a.add(x86::eax, x86::r13d);
            a.add(x86::r12d, (int32_t)0x9E3779B9u);
            a.mov(x86::r13d, x86::eax);
            a.shl(x86::r13d, 4);
            a.mov(x86::r14d, x86::eax);
            a.shr(x86::r14d, 5);
            a.xor_(x86::r13d, x86::r14d);
            a.add(x86::r13d, x86::eax);
            a.mov(x86::r14d, x86::r12d);
            a.add(x86::r14d, x86::r9d);
            a.xor_(x86::r13d, x86::r14d);
            a.add(x86::ecx, x86::r13d);
            a.dec(x86::r15d);
            a.jnz(m1_rnd);
            a.mov(x86::r13d, x86::eax);
            a.shr(x86::r13d, 16);
            a.xor_(x86::eax, x86::ecx);
            a.xor_(x86::eax, x86::r13d);
            a.xor_(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
            a.inc(x86::r8d);
            a.jmp(m1_loop);

            // Cipher Mode 2: Non-XOR modular-inverse multiplicative affine byte decrypt
            a.bind(m2_entry);
            a.xor_(x86::r8d, x86::r8d);
            a.bind(m2_loop);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.imul(x86::eax, x86::r8d, (int32_t)0x27D4EB2Du);
            a.add(x86::eax, x86::ebx);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::ecx, x86::eax);
            a.imul(x86::eax, x86::r8d, (int32_t)0x165667B1u);
            a.xor_(x86::eax, x86::r9d);
            a.mov(x86::r13d, x86::eax);
            a.shr(x86::r13d, 13);
            a.xor_(x86::r13d, x86::eax);
            a.movzx(x86::eax, x86::byte_ptr(x86::rdi, x86::r8));
            a.imul(x86::eax, x86::eax, (int32_t)(uint32_t)aff_inv);
            a.sub(x86::al, x86::cl);
            a.xor_(x86::al, x86::r13b);
            a.mov(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
            a.inc(x86::r8d);
            a.jmp(m2_loop);

            // Cipher Mode 3: Stateful ciphertext-feedback ARX ratchet decrypt
            a.bind(m3_entry);
            a.mov(x86::r12d, x86::r9d);
            a.rol(x86::r12d, 13);
            a.xor_(x86::r12d, x86::ebx);
            a.xor_(x86::r8d, x86::r8d);
            a.bind(m3_loop);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.mov(x86::eax, x86::r12d);
            a.add(x86::eax, x86::r8d);
            a.add(x86::eax, (int32_t)0x85EBCA6Bu);
            a.rol(x86::eax, 7);
            a.imul(x86::eax, x86::eax, (int32_t)0xC2B2AE35u);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::ecx, x86::eax);
            a.mov(x86::r13d, x86::r12d);
            a.shr(x86::r13d, 8);
            a.movzx(x86::eax, x86::byte_ptr(x86::rdi, x86::r8));
            a.mov(x86::r14d, x86::eax);
            a.xor_(x86::al, x86::r13b);
            a.sub(x86::al, x86::cl);
            a.mov(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
            a.xor_(x86::r12d, x86::r14d);
            a.rol(x86::r12d, 5);
            a.add(x86::r12d, x86::r9d);
            a.inc(x86::r8d);
            a.jmp(m3_loop);

            // Cipher Mode 4: 4-round ARX Feistel sponge with ciphertext feedback & affine layer
            a.bind(m4_entry);
            a.mov(x86::r12d, x86::ebx);
            a.xor_(x86::r12d, (int32_t)0xA5A55A5Au);
            a.mov(x86::r13d, x86::r9d);
            a.add(x86::r13d, (int32_t)0x3C6EF372u);
            a.xor_(x86::r8d, x86::r8d);
            a.bind(m4_loop);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.imul(x86::r14d, x86::r8d, (int32_t)0x9E3779B1u);
            a.add(x86::r14d, x86::r12d);
            a.imul(x86::r15d, x86::r8d, (int32_t)0x85EBCA6Bu);
            a.xor_(x86::r15d, x86::r13d);
            a.mov(x86::ecx, 4);
            a.bind(m4_rnd);
            a.mov(x86::eax, x86::r15d);
            a.rol(x86::eax, 7);
            a.imul(x86::eax, x86::eax, (int32_t)0xC2B2AE35u);
            a.add(x86::eax, x86::r15d);
            a.xor_(x86::r14d, x86::eax);
            a.xchg(x86::r14d, x86::r15d);
            a.dec(x86::ecx);
            a.jnz(m4_rnd);
            a.mov(x86::eax, x86::r14d);
            a.shr(x86::eax, 16);
            a.xor_(x86::eax, x86::r14d);
            a.mov(x86::ecx, x86::r15d);
            a.shr(x86::ecx, 8);
            a.xor_(x86::eax, x86::ecx);
            a.movzx(x86::ecx, x86::byte_ptr(x86::rdi, x86::r8));
            a.push(x86::rcx);
            a.imul(x86::ecx, x86::ecx, (int32_t)(uint32_t)aff_inv);
            a.xor_(x86::cl, x86::al);
            a.mov(x86::byte_ptr(x86::rdi, x86::r8), x86::cl);
            a.pop(x86::rax);
            a.rol(x86::r12d, 9);
            a.add(x86::r12d, x86::eax);
            a.imul(x86::eax, x86::r12d, (int32_t)0x27D4EB2Du);
            a.ror(x86::r13d, 7);
            a.xor_(x86::r13d, x86::eax);
            a.inc(x86::r8d);
            a.jmp(m4_loop);

            a.bind(snext);
            a.add(x86::rsi, 16);
            a.inc(x86::r10d);
            a.cmp(x86::r10d, str_cnt);
            a.jb(sloop);
        }

        if (iat_cnt > 0) {
            a.lea(x86::rsi, x86::qword_ptr(x86::r11, (int32_t)iat_tbl_rva));
            a.xor_(x86::ebx, x86::ebx);
            asmjit::Label iloop = a.newLabel();
            a.bind(iloop);
            emit_tbl_mask(x86::ebx);
            emit_dec_tbl_word(x86::edi, 0);
            emit_dec_tbl_word(x86::ecx, 4);
            a.push(x86::rsi);
            a.push(x86::rdi);
            a.push(x86::rbx);
            a.push(x86::r11);
            a.call(resolver_lbl);
            a.pop(x86::r11);
            a.pop(x86::rbx);
            a.pop(x86::rdi);
            a.pop(x86::rsi);
            a.test(x86::rax, x86::rax);
            asmjit::Label iskip = a.newLabel();
            a.jz(iskip);
            a.mov(x86::qword_ptr(x86::r11, x86::rdi), x86::rax);
            a.bind(iskip);
            a.add(x86::rsi, 8);
            a.inc(x86::ebx);
            a.cmp(x86::ebx, iat_cnt);
            a.jb(iloop);
        }

        // Erase decrypted string descriptor keys and hidden-IAT hash table from .ndata post-init
        // so post-OEP memory dumps cannot recover per-string keys, RVAs, or API hashes.
        if (str_cnt > 0 && str_tbl_rva != 0) {
            a.lea(x86::rdi, x86::qword_ptr(x86::r11, (int32_t)str_tbl_rva));
            a.mov(x86::ecx, (int32_t)(str_cnt * 16u));
            a.xor_(x86::eax, x86::eax);
            a.rep().stosb();
        }
        if (iat_cnt > 0 && iat_tbl_rva != 0) {
            a.lea(x86::rdi, x86::qword_ptr(x86::r11, (int32_t)iat_tbl_rva));
            a.mov(x86::ecx, (int32_t)(iat_cnt * 8u));
            a.xor_(x86::eax, x86::eax);
            a.rep().stosb();
        }

        if (has_nt_find && !ro_restore_ranges.empty()) {
            const uint32_t h_nt_prot = keyed_hash_cstr("NtProtectVirtualMemory");
            asmjit::Label skip_prot = a.newLabel();
            a.push(x86::r11);
            a.push(x86::rbx);
            a.mov(x86::rbx, x86::rsp);
            a.and_(x86::rsp, -16);
            a.sub(x86::rsp, 0x48);
            a.mov(x86::ecx, (int32_t)h_nt_prot);
            a.call(nt_find);
            a.test(x86::rax, x86::rax);
            a.jz(skip_prot);
            a.mov(x86::r15, x86::rax);
            for (const auto& rr : ro_restore_ranges) {
                a.mov(x86::r11, x86::qword_ptr(x86::rbx, 8));
                a.lea(x86::rax, x86::qword_ptr(x86::r11, (int32_t)rr.first));
                a.mov(x86::qword_ptr(x86::rsp, 0x28), x86::rax);
                a.mov(x86::qword_ptr(x86::rsp, 0x30), (int64_t)rr.second);
                a.lea(x86::rax, x86::qword_ptr(x86::rsp, 0x38));
                a.mov(x86::qword_ptr(x86::rsp, 0x20), x86::rax);
                a.mov(x86::r9d, 2); // PAGE_READONLY
                a.lea(x86::r8, x86::qword_ptr(x86::rsp, 0x30));
                a.lea(x86::rdx, x86::qword_ptr(x86::rsp, 0x28));
                a.mov(x86::rcx, -1);
                a.call(x86::r15);
            }
            a.bind(skip_prot);
            a.mov(x86::rsp, x86::rbx);
            a.pop(x86::rbx);
            a.pop(x86::r11);
        }

        asmjit::Label arm_bad = a.newLabel();
        a.lea(x86::r15, x86::qword_ptr(x86::r11, (int32_t)ndata_seal_rva));
        a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)), 0);
        a.jne(arm_bad);
        a.mov(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)));
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.cmp(x86::eax, (int32_t)(cookie_ok ^ kPreInitCookiePoison));
        a.je(arm_ok);
        a.bind(arm_bad);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.lock().inc(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
        a.ud2();
        a.bind(arm_ok);
        a.mov(x86::eax, (int32_t)cookie_ok);
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), x86::eax);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);

        a.bind(init_skip);
        a.pop(x86::r12);
        a.lea(x86::r15, x86::qword_ptr(x86::r11, (int32_t)ndata_seal_rva));
        a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
        a.jne(arm_bad);
        a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)), 0);
        a.jne(arm_bad);
        a.mov(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)));
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.cmp(x86::eax, (int32_t)cookie_ok);
        a.je(post_ok);
        a.jmp(arm_bad);
        a.bind(post_ok);
    }
    if (has_nt_find)
        emit_nt_ad_stage(3); // NtGetContextThread(-2) DR0..DR3 after init guard

    // Key-chained self-verification over all stub code emitted before this point
    const uint32_t tail_hash_off = ch.textSection() ? (uint32_t)ch.textSection()->buffer().size() : 0u;
    {
        asmjit::Label th_loop = a.newLabel();
        a.mov(x86::ebx, (int32_t)seal_hash_basis_);
        a.lea(x86::rsi, x86::qword_ptr(x86::r11, (int32_t)stub_rva));
        a.xor_(x86::edx, x86::edx);
        emit_loop_t0_begin();
        a.bind(th_loop);
        emit_periodic_tf_trap(x86::edx, 0xFFu, x86::rax);
        a.movzx(x86::eax, x86::byte_ptr(x86::rsi, x86::rdx));
        a.xor_(x86::ebx, x86::eax);
        a.imul(x86::ebx, x86::ebx, (int32_t)seal_hash_prime_);
        a.rol(x86::ebx, seal_hash_rot_);
        a.inc(x86::edx);
        a.cmp(x86::edx, (int32_t)tail_hash_off);
        a.jb(th_loop);
        emit_loop_t0_end();
    }

    // Per-build keystream constants for on-disk OepVm code encryption (non-driver images).
    const uint32_t vm_enc_mul = ent8_rand32() | 1u;
    const uint32_t vm_enc_add = ent8_rand32() | 1u;
    const uint32_t vm_ks_mul = (ent8_rand32() | 1u) | 0x01000001u;
    const uint32_t vm_ks_add = ent8_rand32() | 1u;
    const uint32_t vm_alloc_sz = (vm_code_sz + 0xFFFu) & ~0xFFFu;
    const uint32_t h_nt_alloc = keyed_hash_cstr("NtAllocateVirtualMemory");
    const uint32_t h_nt_prot_vm = keyed_hash_cstr("NtProtectVirtualMemory");
    const uint32_t h_nt_free = keyed_hash_cstr("NtFreeVirtualMemory");

    // Invoke table-driven OEP VM engine in .textx with (img_base, win_mix, tail_fnv, vm_fnv, mode, bad_delta,
    // ndata_rva).
    {
        // Compute branchless bad_delta -> ebp (0 when clean, non-zero if debugged or seal bypassed).
        a.lea(x86::r15, x86::qword_ptr(x86::r11, static_cast<int32_t>(ndata_seal_rva)));
        a.mov(x86::ebp, x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)));
        a.xor_(x86::ebp, 1);
        a.or_(x86::ebp, x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
        a.mov(x86::eax, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, tamper_cookie))));
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x86::eax, static_cast<int32_t>(cookie_ok));
        a.or_(x86::ebp, x86::eax);
        if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
            asmjit::x86::Mem peb_m = x86::qword_ptr(0x60);
            peb_m.setSegment(x86::gs);
            a.mov(x86::rax, peb_m);
            a.movzx(x86::ecx, x86::byte_ptr(x86::rax, 2));
            a.or_(x86::ebp, x86::ecx);
            a.mov(x86::ecx, x86::dword_ptr(x86::rax, 0xBC));
            a.and_(x86::ecx, 0x70);
            a.or_(x86::ebp, x86::ecx);
        }

        // Unmask vm_code_rva via non-invertible 3-round ARX PRF(win_mix, tail_fnv, key_sh0).
        a.mov(x86::eax, x86::r12d);
        a.xor_(x86::eax, static_cast<int32_t>(oep_vm.code_mix_k0));
        a.xor_(x86::eax, x86::dword_ptr(x86::r11, static_cast<int32_t>(ndata_rva + oep_slots.key_offs[0])));
        a.mov(x86::ecx, x86::r12d);
        a.rol(x86::ecx, oep_vm.code_mix_rot);
        a.add(x86::ecx, static_cast<int32_t>(oep_vm.code_mix_k1));
        for (int r = 0; r < 3; ++r) {
            a.xor_(x86::eax, x86::ecx);
            a.imul(x86::eax, x86::eax, static_cast<int32_t>(oep_vm.sp_mul));
            a.rol(x86::eax, oep_vm.sp_rot);
            a.add(x86::eax, static_cast<int32_t>(oep_vm.code_mix_k2));
            a.add(x86::ecx, x86::eax);
            a.imul(x86::ecx, x86::ecx, static_cast<int32_t>(oep_vm.ks_mul));
            a.ror(x86::ecx, oep_vm.ks_rot);
            a.xor_(x86::ecx, x86::ebx);
        }
        a.rol(x86::ecx, 13);
        a.xor_(x86::eax, x86::ecx);
        a.xor_(x86::eax, static_cast<int32_t>(oep_vm.ptr_mask));
        a.xor_(x86::eax, x86::dword_ptr(x86::r11, static_cast<int32_t>(ndata_rva + oep_slots.vm_code_off)));
        a.lea(x86::rsi, x86::qword_ptr(x86::r11, x86::rax)); // rsi = vm_code VA

        // Save mode_flag in edi before touching rsp (2 = single-shot EXE -> wipe 25 OEP slots).
        if (has_tls) {
            a.mov(x86::edi, x86::dword_ptr(x86::rsp, 0));
        } else if (!is_dll_img) {
            a.mov(x86::edi, 2);
        } else {
            a.xor_(x86::edi, x86::edi);
        }

        if (has_nt_find) {
            // Allocate PAGE_READWRITE page, decrypt OepVm into it, hash plaintext, flip to PAGE_EXECUTE_READ,
            // execute, flip back to RW, wipe with zeros, and release (zero plaintext on disk, zero RWX).
            asmjit::Label vm_alloc_bad = a.newLabel(), vm_dec_lp = a.newLabel(), vmh_lp = a.newLabel();
            a.mov(x86::r13, x86::rsp);
            a.and_(x86::rsp, -16);
            a.sub(x86::rsp, 0x80);
            a.mov(x86::dword_ptr(x86::rsp, 0x60), x86::r12d);
            a.mov(x86::dword_ptr(x86::rsp, 0x64), x86::ebx);
            a.mov(x86::dword_ptr(x86::rsp, 0x68), x86::ebp);
            a.mov(x86::dword_ptr(x86::rsp, 0x6C), x86::edi);
            a.mov(x86::qword_ptr(x86::rsp, 0x70), x86::r11);
            a.mov(x86::qword_ptr(x86::rsp, 0x78), x86::rsi);

            auto resolve_nt_to_slot = [&](uint32_t hash_val, int32_t slot_off) {
                a.mov(x86::ecx, static_cast<int32_t>(hash_val));
                a.call(nt_find);
                a.test(x86::rax, x86::rax);
                a.jz(vm_alloc_bad);
                a.mov(x86::qword_ptr(x86::rsp, slot_off), x86::rax);
            };
            resolve_nt_to_slot(h_nt_alloc, 0x48);
            resolve_nt_to_slot(h_nt_prot_vm, 0x50);
            resolve_nt_to_slot(h_nt_free, 0x58);

            a.mov(x86::qword_ptr(x86::rsp, 0x30), 0);
            a.mov(x86::qword_ptr(x86::rsp, 0x38), static_cast<int64_t>(vm_alloc_sz));
            a.mov(x86::qword_ptr(x86::rsp, 0x20), 0x3000); // MEM_COMMIT | MEM_RESERVE
            a.mov(x86::qword_ptr(x86::rsp, 0x28), 0x04);   // PAGE_READWRITE
            a.lea(x86::r9, x86::qword_ptr(x86::rsp, 0x38));
            a.xor_(x86::r8d, x86::r8d);
            a.lea(x86::rdx, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::rcx, -1);
            a.call(x86::qword_ptr(x86::rsp, 0x48));
            a.test(x86::eax, x86::eax);
            a.jnz(vm_alloc_bad);

            // Decrypt OepVm into newly allocated RW buffer.
            a.mov(x86::rdi, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::rsi, x86::qword_ptr(x86::rsp, 0x78));
            a.mov(x86::r11, x86::qword_ptr(x86::rsp, 0x70));
            a.lea(x86::r15, x86::qword_ptr(x86::r11, static_cast<int32_t>(ndata_seal_rva)));
            a.mov(x86::r8d, x86::dword_ptr(x86::rsp, 0x60));
            a.xor_(x86::r8d, x86::dword_ptr(x86::rsp, 0x64));
            a.imul(x86::r8d, x86::r8d, static_cast<int32_t>(vm_enc_mul));
            a.xor_(x86::r8d, x86::dword_ptr(x86::r11, static_cast<int32_t>(ndata_seal_rva +
                                                                           offsetof(Ent8SealHeader, session_salt))));
            a.xor_(x86::r8d, static_cast<int32_t>(vm_enc_add));
            a.xor_(x86::edx, x86::edx);
            emit_loop_t0_begin();
            a.bind(vm_dec_lp);
            emit_periodic_tf_trap(x86::edx, 0xFFu, x86::rax);
            a.imul(x86::r8d, x86::r8d, static_cast<int32_t>(vm_ks_mul));
            a.add(x86::r8d, static_cast<int32_t>(vm_ks_add));
            a.rol(x86::r8d, 7);
            a.mov(x86::al, x86::byte_ptr(x86::rsi, x86::rdx));
            a.xor_(x86::al, x86::r8b);
            a.mov(x86::byte_ptr(x86::rdi, x86::rdx), x86::al);
            a.inc(x86::edx);
            a.cmp(x86::edx, static_cast<int32_t>(vm_code_sz));
            a.jb(vm_dec_lp);
            emit_loop_t0_end();

            // Hash decrypted VM engine code [0..vm_code_sz) into r14d (preserved across NtProtectVirtualMemory).
            a.mov(x86::r14d, static_cast<int32_t>(seal_hash_basis_));
            a.xor_(x86::edx, x86::edx);
            emit_loop_t0_begin();
            a.bind(vmh_lp);
            emit_periodic_tf_trap(x86::edx, 0xFFu, x86::rax);
            a.movzx(x86::eax, x86::byte_ptr(x86::rdi, x86::rdx));
            a.xor_(x86::r14d, x86::eax);
            a.imul(x86::r14d, x86::r14d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r14d, seal_hash_rot_);
            a.inc(x86::edx);
            a.cmp(x86::edx, static_cast<int32_t>(vm_code_sz));
            a.jb(vmh_lp);
            emit_loop_t0_end();

            // Flip PAGE_READWRITE -> PAGE_EXECUTE_READ (zero RWX).
            a.mov(x86::r15, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::qword_ptr(x86::rsp, 0x38), static_cast<int64_t>(vm_alloc_sz));
            a.lea(x86::rax, x86::qword_ptr(x86::rsp, 0x40));
            a.mov(x86::qword_ptr(x86::rsp, 0x20), x86::rax);
            a.mov(x86::r9d, 0x20); // PAGE_EXECUTE_READ
            a.lea(x86::r8, x86::qword_ptr(x86::rsp, 0x38));
            a.lea(x86::rdx, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::rcx, -1);
            a.call(x86::qword_ptr(x86::rsp, 0x50));
            a.test(x86::eax, x86::eax);
            a.jnz(vm_alloc_bad);

            // Compute ephemeral return blinding mask -> ebx (callee-saved across OepVm call).
            a.mov(x86::edx, x86::dword_ptr(x86::rsp, 0x60)); // win_mix
            a.mov(x86::r8d, x86::dword_ptr(x86::rsp, 0x64)); // tail_fnv
            a.mov(x86::ebx, x86::edx);
            a.xor_(x86::ebx, x86::r8d);
            a.xor_(x86::ebx, static_cast<int32_t>(oep_vm.ret_blind_k0));
            a.imul(x86::ebx, x86::ebx, static_cast<int32_t>(oep_vm.sp_mul));
            a.rol(x86::ebx, oep_vm.ret_blind_rot);
            a.mov(x86::eax, x86::r14d);
            a.add(x86::eax, static_cast<int32_t>(oep_vm.ret_blind_k1));
            a.xor_(x86::ebx, x86::eax);

            a.mov(x86::rcx, x86::qword_ptr(x86::rsp, 0x70)); // image_base
            a.mov(x86::r9d, x86::r14d);                      // vm_fnv
            a.mov(x86::ebp, x86::dword_ptr(x86::rsp, 0x68)); // bad_delta
            a.mov(x86::edi, x86::dword_ptr(x86::rsp, 0x6C)); // mode_flag
            a.push(static_cast<int32_t>(ndata_rva));
            a.push(x86::rbp);
            a.push(x86::rdi);
            a.call(x86::r15);
            a.add(x86::rsp, 24);
            a.mov(x86::r12d, x86::eax); // preserve blinded return RVA

            // Revert to PAGE_READWRITE, wipe decrypted interpreter, and release region.
            a.mov(x86::qword_ptr(x86::rsp, 0x30), x86::r15);
            a.mov(x86::qword_ptr(x86::rsp, 0x38), static_cast<int64_t>(vm_alloc_sz));
            a.lea(x86::rax, x86::qword_ptr(x86::rsp, 0x40));
            a.mov(x86::qword_ptr(x86::rsp, 0x20), x86::rax);
            a.mov(x86::r9d, 0x04); // PAGE_READWRITE
            a.lea(x86::r8, x86::qword_ptr(x86::rsp, 0x38));
            a.lea(x86::rdx, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::rcx, -1);
            a.call(x86::qword_ptr(x86::rsp, 0x50));
            a.cld();
            a.mov(x86::rdi, x86::r15);
            a.mov(x86::ecx, static_cast<int32_t>(vm_code_sz));
            a.xor_(x86::eax, x86::eax);
            a.rep().stosb();
            a.mov(x86::qword_ptr(x86::rsp, 0x30), x86::r15);
            a.mov(x86::qword_ptr(x86::rsp, 0x40), 0);
            a.mov(x86::r9d, 0x8000); // MEM_RELEASE
            a.lea(x86::r8, x86::qword_ptr(x86::rsp, 0x40));
            a.lea(x86::rdx, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::rcx, -1);
            a.call(x86::qword_ptr(x86::rsp, 0x58));

            a.mov(x86::eax, x86::r12d);
            a.mov(x86::r10d, x86::ebx);
            a.mov(x86::r11, x86::qword_ptr(x86::rsp, 0x70));
            a.mov(x86::rsp, x86::r13);
            asmjit::Label vm_alloc_ok = a.newLabel();
            a.jmp(vm_alloc_ok);
            a.bind(vm_alloc_bad);
            a.ud2();
            a.bind(vm_alloc_ok);
        } else {
            // Kernel driver fallback: execute in-place plaintext OepVm engine.
            asmjit::Label vmh_lp = a.newLabel();
            a.mov(x86::r9d, static_cast<int32_t>(seal_hash_basis_));
            a.xor_(x86::edx, x86::edx);
            a.bind(vmh_lp);
            a.movzx(x86::eax, x86::byte_ptr(x86::rsi, x86::rdx));
            a.xor_(x86::r9d, x86::eax);
            a.imul(x86::r9d, x86::r9d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r9d, seal_hash_rot_);
            a.inc(x86::edx);
            a.cmp(x86::edx, static_cast<int32_t>(vm_code_sz));
            a.jb(vmh_lp);

            a.mov(x86::r10d, x86::r12d);
            a.xor_(x86::r10d, x86::ebx);
            a.xor_(x86::r10d, static_cast<int32_t>(oep_vm.ret_blind_k0));
            a.imul(x86::r10d, x86::r10d, static_cast<int32_t>(oep_vm.sp_mul));
            a.rol(x86::r10d, oep_vm.ret_blind_rot);
            a.mov(x86::eax, x86::r9d);
            a.add(x86::eax, static_cast<int32_t>(oep_vm.ret_blind_k1));
            a.xor_(x86::r10d, x86::eax);

            a.push(x86::r10);
            a.push(x86::r11);
            a.push(static_cast<int32_t>(ndata_rva));
            a.push(x86::rbp);
            a.push(x86::rdi);
            a.mov(x86::rcx, x86::r11);
            a.mov(x86::edx, x86::r12d);
            a.mov(x86::r8d, x86::ebx);
            a.call(x86::rsi);
            a.add(x86::rsp, 24);
            a.pop(x86::r11);
            a.pop(x86::r10);
        }
        a.cmp(x86::eax, x86::r10d);
        asmjit::Label vm_ok = a.newLabel();
        a.jne(vm_ok);
        a.ud2();
        a.bind(vm_ok);
        if (has_tls)
            a.add(x86::rsp, 8); // discard saved mode slot
    }

    // Restore caller entry registers, unblind target RVA, verify no 0xCC, CET-safe indirect transfer.
    a.pop(x86::r15);
    a.pop(x86::r14);
    a.pop(x86::r13);
    a.pop(x86::r12);
    a.pop(x86::rdi);
    a.pop(x86::rsi);
    a.pop(x86::rbp);
    a.pop(x86::rbx);
    a.pop(x86::r9);
    a.pop(x86::r8);
    a.pop(x86::rdx);
    a.pop(x86::rcx);

    a.xor_(x86::eax, x86::r10d); // eax = resolved target RVA (32-bit zero-extended)
    a.xor_(x86::r10d, x86::r10d);
    if (oep_vm.transfer_variant == 1u) {
        a.lea(x86::r10, x86::qword_ptr(x86::r11, x86::rax));
        a.xor_(x86::eax, x86::eax);
        a.xor_(x86::r11d, x86::r11d);
        if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
            asmjit::Label target_ok = a.newLabel();
            a.cmp(x86::byte_ptr(x86::r10), static_cast<int8_t>(0xCC));
            a.jne(target_ok);
            a.ud2();
            a.bind(target_ok);
        }
        a.jmp(x86::r10);
    } else if (oep_vm.transfer_variant == 2u) {
        a.add(x86::r11, x86::rax);
        a.xor_(x86::eax, x86::eax);
        if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
            asmjit::Label target_ok = a.newLabel();
            a.cmp(x86::byte_ptr(x86::r11), static_cast<int8_t>(0xCC));
            a.jne(target_ok);
            a.ud2();
            a.bind(target_ok);
        }
        a.jmp(x86::r11);
    } else {
        a.add(x86::rax, x86::r11);
        a.xor_(x86::r11d, x86::r11d);
        if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
            asmjit::Label target_ok = a.newLabel();
            a.cmp(x86::byte_ptr(x86::rax), static_cast<int8_t>(0xCC));
            a.jne(target_ok);
            a.ud2();
            a.bind(target_ok);
        }
        a.jmp(x86::rax);
    }
    const uint32_t transfer_end_off = ch.textSection() ? (uint32_t)ch.textSection()->buffer().size() : 0u;
    if (iat_cnt > 0) {
        const uint32_t h_k32 = keyed_hash_cstr("kernel32.dll");
        const uint32_t h_kb = keyed_hash_cstr("kernelbase.dll");
        const uint32_t h_nt = keyed_hash_cstr("ntdll.dll");
        a.bind(resolver_lbl);
        a.push(x86::rbx);
        a.push(x86::r12);
        a.push(x86::r13);
        a.push(x86::r14);
        a.mov(x86::r12d, x86::ecx); // target export hash

        asmjit::x86::Mem peb_m = x86::qword_ptr(0x60);
        peb_m.setSegment(x86::gs);
        a.mov(x86::rax, peb_m);
        a.mov(x86::rax, x86::qword_ptr(x86::rax, 0x18)); // Ldr
        a.lea(x86::r14, x86::qword_ptr(x86::rax, 0x20)); // &InMemoryOrderModuleList head
        a.mov(x86::rbx, x86::qword_ptr(x86::r14));       // first entry
        a.mov(x86::r13d, 64);                            // module cap

        asmjit::Label m_loop = a.newLabel(), m_hl = a.newLabel(), m_lc = a.newLabel();
        asmjit::Label m_match = a.newLabel(), m_next = a.newLabel(), not_found = a.newLabel();
        asmjit::Label loop_n = a.newLabel(), hash_l = a.newLabel(), hash_done = a.newLabel();

        a.bind(m_loop);
        a.cmp(x86::rbx, x86::r14);
        a.je(not_found);
        a.test(x86::r13d, x86::r13d);
        a.jz(not_found);
        a.dec(x86::r13d);

        a.movzx(x86::ecx, x86::word_ptr(x86::rbx, 0x48)); // BaseDllName.Length (bytes)
        a.shr(x86::ecx, 1);
        a.test(x86::ecx, x86::ecx);
        a.jz(m_next);
        a.mov(x86::r10, x86::qword_ptr(x86::rbx, 0x50)); // BaseDllName.Buffer
        a.test(x86::r10, x86::r10);
        a.jz(m_next);
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        a.bind(m_hl);
        a.movzx(x86::esi, x86::word_ptr(x86::r10));
        a.cmp(x86::esi, 'A');
        a.jb(m_lc);
        a.cmp(x86::esi, 'Z');
        a.ja(m_lc);
        a.or_(x86::esi, 0x20);
        a.bind(m_lc);
        a.xor_(x86::eax, x86::esi);
        a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        a.rol(x86::eax, seal_hash_rot_);
        a.add(x86::r10, 2);
        a.dec(x86::ecx);
        a.jnz(m_hl);

        a.cmp(x86::eax, (int32_t)h_k32);
        a.je(m_match);
        a.cmp(x86::eax, (int32_t)h_kb);
        a.je(m_match);
        a.cmp(x86::eax, (int32_t)h_nt);
        a.je(m_match);
        a.jmp(m_next);

        a.bind(m_match);
        a.mov(x86::r8, x86::qword_ptr(x86::rbx, 0x20)); // DllBase
        a.test(x86::r8, x86::r8);
        a.jz(m_next);
        a.mov(x86::edx, x86::dword_ptr(x86::r8, 0x3C));
        a.add(x86::rdx, x86::r8);
        a.mov(x86::ecx, x86::dword_ptr(x86::rdx, 0x8C)); // Export directory size
        a.mov(x86::edx, x86::dword_ptr(x86::rdx, 0x88)); // Export directory RVA
        a.test(x86::edx, x86::edx);
        a.jz(m_next);
        a.push(x86::rdx); // [rsp+8] = exp_rva
        a.push(x86::rcx); // [rsp+0] = exp_sz
        a.add(x86::rdx, x86::r8);
        a.mov(x86::r9d, x86::dword_ptr(x86::rdx, 0x18));
        a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x20));
        a.add(x86::r10, x86::r8);
        a.bind(loop_n);
        a.test(x86::r9d, x86::r9d);
        asmjit::Label m_next_pop = a.newLabel();
        a.jz(m_next_pop);
        a.dec(x86::r9d);
        a.mov(x86::r11d, x86::dword_ptr(x86::r10, x86::r9, 2));
        a.add(x86::r11, x86::r8);
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        a.bind(hash_l);
        a.movzx(x86::esi, x86::byte_ptr(x86::r11));
        a.test(x86::esi, x86::esi);
        a.jz(hash_done);
        a.xor_(x86::eax, x86::esi);
        a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        a.rol(x86::eax, seal_hash_rot_);
        a.inc(x86::r11);
        a.jmp(hash_l);
        a.bind(hash_done);
        a.cmp(x86::eax, x86::r12d);
        a.jne(loop_n);
        a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x24));
        a.add(x86::r10, x86::r8);
        a.movzx(x86::r9d, x86::word_ptr(x86::r10, x86::r9, 1));
        a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x1C));
        a.add(x86::r10, x86::r8);
        a.mov(x86::eax, x86::dword_ptr(x86::r10, x86::r9, 2));
        // Skip forwarder string RVAs inside [exp_rva, exp_rva + exp_sz)
        a.mov(x86::r10d, x86::dword_ptr(x86::rsp, 8)); // exp_rva
        a.mov(x86::r11d, x86::dword_ptr(x86::rsp, 0)); // exp_sz
        a.add(x86::r11d, x86::r10d);                   // exp_end
        a.cmp(x86::eax, x86::r10d);
        asmjit::Label direct_ok = a.newLabel();
        a.jb(direct_ok);
        a.cmp(x86::eax, x86::r11d);
        a.jb(m_next_pop);
        a.bind(direct_ok);
        a.add(x86::rsp, 16);
        a.add(x86::rax, x86::r8);
        a.pop(x86::r14);
        a.pop(x86::r13);
        a.pop(x86::r12);
        a.pop(x86::rbx);
        a.ret();

        a.bind(m_next_pop);
        a.add(x86::rsp, 16);
        a.bind(m_next);
        a.mov(x86::rbx, x86::qword_ptr(x86::rbx));
        a.jmp(m_loop);

        a.bind(not_found);
        a.pop(x86::r14);
        a.pop(x86::r13);
        a.pop(x86::r12);
        a.pop(x86::rbx);
        a.xor_(x86::eax, x86::eax);
        a.ret();
    }

    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if ((uint64_t)stub_entry_off_ + ssz > kResolverOff || (uint64_t)stub_rva + ssz > buf_sz64 ||
        (uint64_t)stub_entry_off_ + ssz > sec_stub->SizeOfRawData)
        throw runtime_error("Entry stub exceeded reserved stub region");
    memcpy(buf + stub_rva, sb, ssz);
    {
        const uint32_t stub_end_off = stub_entry_off_ + static_cast<uint32_t>(ssz);
        const uint32_t gap_rva = sec_stub->VirtualAddress + stub_end_off;
        const uint32_t gap_len = (stub_end_off < kResolverOff) ? (kResolverOff - stub_end_off) : 0u;
        const uint32_t gap_fnv = (gap_len > 0u) ? (fnv1a_span(buf + gap_rva, gap_len) ^ seal_hdr.session_salt) : 0u;
        if (stub_gap_rva_end >= 4 && stub_gap_rva_end <= ssz)
            memcpy(buf + stub_rva + stub_gap_rva_end - 4, &gap_rva, 4);
        if (stub_gap_len_end >= 4 && stub_gap_len_end <= ssz)
            memcpy(buf + stub_rva + stub_gap_len_end - 4, &gap_len, 4);
        if (stub_gap_fnv_end >= 4 && stub_gap_fnv_end <= ssz)
            memcpy(buf + stub_rva + stub_gap_fnv_end - 4, &gap_fnv, 4);
    }
    if (has_tls && tls_thunk_rva != 0 && (uint64_t)cb_arr_rva + sizeof(uint64_t) <= buf_sz64) {
        const uint64_t patched_cb0 = opt->ImageBase + (uint64_t)tls_thunk_rva;
        memcpy(buf + cb_arr_rva, &patched_cb0, sizeof(patched_cb0));
    }

    // Patch stub epilogue/transfer tail & target prologue integrity checks into OepVm before hashing it.
    const uint32_t epi_len = (transfer_end_off > tail_hash_off) ? (transfer_end_off - tail_hash_off) : 0u;
    const uint32_t epi_rva = stub_rva + tail_hash_off;
    const uint32_t epi_fnv = (epi_len > 0u) ? oep_vm.hash_span_vm(buf + stub_rva + tail_hash_off, epi_len) : 0u;
    uint32_t prolog_len = 0u, prolog_fnv = 0u;
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && (uint64_t)target_ep + 8u <= buf_sz64) {
        bool hits_r = false;
        for (const auto& rr : active_relocs) {
            if (rr.first < target_ep + 8u && rr.second > target_ep) {
                hits_r = true;
                break;
            }
        }
        if (!hits_r) {
            prolog_len = 8u;
            prolog_fnv = oep_vm.hash_span_vm(buf + target_ep, prolog_len);
        }
    }
    ent8::oep::Plan::patch_integrity_checks(oep_eng, epi_rva, epi_len, epi_fnv, prolog_len, prolog_fnv);
    ent8::oep::Plan::patch_decoy_fnv(oep_eng, oep_vm.hash_decoy_ndata(buf + ndata_rva, oep_slots, !early_has_tls));

    // Seal table-driven OEP VM handler table, encrypted S-boxes, bytecode, masked RVAs, and split target shares.
    const uint32_t real_tail_fnv = fnv1a_span(buf + stub_rva, tail_hash_off);
    const uint32_t real_vm_fnv = fnv1a_span(oep_eng.code.data(), oep_eng.code.size());
    if (has_nt_find) {
        uint32_t ek = ((real_win_mix ^ real_tail_fnv) * vm_enc_mul) ^ seal_hdr.session_salt ^ vm_enc_add;
        vector<uint8_t> enc_vm = oep_eng.code;
        for (size_t i = 0; i < enc_vm.size(); ++i) {
            ek = _rotl(ek * vm_ks_mul + vm_ks_add, 7);
            enc_vm[i] ^= static_cast<uint8_t>(ek);
        }
        memcpy(buf + vm_code_rva, enc_vm.data(), enc_vm.size());
    } else {
        memcpy(buf + vm_code_rva, oep_eng.code.data(), oep_eng.code.size());
    }
    uint32_t oep_state[8]{};
    oep_vm.derive_state(real_win_mix, real_tail_fnv, real_vm_fnv, oep_key_shares, 0u, oep_state);
    const auto oep_htab = oep_vm.emit_encrypted_htab(oep_eng.raw_handler_offs, oep_state);
    const auto oep_sbox = oep_vm.emit_encrypted_sbox(oep_state);
    const auto oep_bc = oep_vm.emit_bytecode(oep_state);
    if (oep_htab.size() != vm_htab_sz || oep_sbox.size() != vm_sbox_sz || oep_bc.size() != vm_bc_sz)
        throw runtime_error("OEP VM blob size mismatch");
    memcpy(buf + vm_htab_rva, oep_htab.data(), oep_htab.size());
    memcpy(buf + vm_sbox_rva, oep_sbox.data(), oep_sbox.size());
    memcpy(buf + vm_bc_rva, oep_bc.data(), oep_bc.size());

    const uint32_t masked_code_rva =
        vm_code_rva ^ oep_vm.compute_code_mask(real_win_mix, real_tail_fnv, oep_key_shares[0]);
    const uint32_t masked_htab_rva = vm_htab_rva ^ oep_vm.ptr_mask ^ oep_state[2];
    const uint32_t masked_sbox_rva = vm_sbox_rva ^ oep_vm.ptr_mask ^ oep_state[3];
    const uint32_t masked_bc_rva = vm_bc_rva ^ oep_vm.ptr_mask ^ oep_state[4];
    const uint32_t masked_bc_cnt = oep_vm.bytecode_count() ^ oep_vm.ptr_mask ^ oep_state[5];
    memcpy(buf + ndata_rva + oep_slots.vm_code_off, &masked_code_rva, 4);
    memcpy(buf + ndata_rva + oep_slots.vm_htab_off, &masked_htab_rva, 4);
    memcpy(buf + ndata_rva + oep_slots.vm_sbox_off, &masked_sbox_rva, 4);
    memcpy(buf + ndata_rva + oep_slots.vm_bc_off, &masked_bc_rva, 4);
    memcpy(buf + ndata_rva + oep_slots.vm_bc_cnt_off, &masked_bc_cnt, 4);

    const auto [ep_acc_sh, ep_aux_sh] = oep_vm.encode_target(target_ep, oep_state, 0u);
    uint32_t ep_check = 0u;
    if (!oep_vm.run_ref(oep_bc, oep_sbox, ep_acc_sh, ep_aux_sh, oep_state, 0u, ep_check) || ep_check != target_ep)
        throw runtime_error("OEP VM reference check failed for entry target");
    for (size_t i = 0; i < 4; ++i) {
        memcpy(buf + ndata_rva + oep_slots.ep_acc_offs[i], &ep_acc_sh[i], 4);
        memcpy(buf + ndata_rva + oep_slots.ep_aux_offs[i], &ep_aux_sh[i], 4);
    }
    if (has_tls) {
        const auto [tls_acc_sh, tls_aux_sh] = oep_vm.encode_target(cb0_rva, oep_state, oep_vm.tls_dom);
        uint32_t tls_check = 0u;
        if (!oep_vm.run_ref(oep_bc, oep_sbox, tls_acc_sh, tls_aux_sh, oep_state, oep_vm.tls_dom, tls_check) ||
            tls_check != cb0_rva)
            throw runtime_error("OEP VM reference check failed for TLS target");
        for (size_t i = 0; i < 4; ++i) {
            memcpy(buf + ndata_rva + oep_slots.tls_acc_offs[i], &tls_acc_sh[i], 4);
            memcpy(buf + ndata_rva + oep_slots.tls_aux_offs[i], &tls_aux_sh[i], 4);
        }
    }

    // Populate Ent8SealHeader in .ndata for cross-function runtime tamper checks
    const uint32_t full_stub_fnv = fnv1a_span(buf + stub_rva, ssz);
    const uint32_t head_fnv = fnv1a_span(buf + stub_rva, min<size_t>(ssz, 128u));
    seal_hdr.stub_rva = stub_rva;
    seal_hdr.stub_len = (uint32_t)ssz;
    seal_hdr.sealed_stub_fnv = full_stub_fnv ^ seal_domain_mask(seal_hdr.session_salt, kSealDomStub);
    seal_hdr.tamper_cookie = (cookie_ok ^ kPreInitCookiePoison) ^ seal_hdr.session_salt;
    seal_hdr.sealed_head_fnv = head_fnv ^ seal_domain_mask(seal_hdr.session_salt, kSealDomHead);
    seal_hdr.sealed_hdr_hash = real_hdr_hash ^ seal_domain_mask(seal_hdr.session_salt, kSealDomHdr);
    memcpy(buf + ndata_seal_rva, &seal_hdr, sizeof(seal_hdr));

    dbg_log("[dbg] OEP VM: code_rva=0x%08X code_sz=%u insns=%zu stub_size=%zu stub_fnv=0x%08X windows=%u hdr=0x%08X\n",
            vm_code_rva, vm_code_sz, oep_vm.insns.size(), ssz, full_stub_fnv, seal_hdr.win_count, real_hdr_hash);
    vector<str_cand_t>().swap(cached_str_cands);
}
