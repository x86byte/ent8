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

#include "Ent8StubInternal.hpp"
#include "ent8/Support/Ent8Macros.hpp"
#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <numeric>
#include <unordered_map>
#include <unordered_set>

using namespace std;

namespace ent8_stub {

    void mark_section_rw_for_init(PIMAGE_SECTION_HEADER sec_hdr, vector<pair<uint32_t, uint32_t>>& ro_restore_ranges) {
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
    }

    const char* pick_unique_decoy_export(const char* dll_name, unordered_set<string>& used_lower) {
        static const char* const kK32[] = {
            "CompareFileTime",
            "CompareStringA",
            "CompareStringW",
            "DecodePointer",
            "EncodePointer",
            "ExpandEnvironmentStringsA",
            "ExpandEnvironmentStringsW",
            "FileTimeToLocalFileTime",
            "FileTimeToSystemTime",
            "FormatMessageA",
            "FormatMessageW",
            "GetACP",
            "GetActiveProcessorCount",
            "GetCPInfo",
            "GetCalendarInfoW",
            "GetCommandLineA",
            "GetCommandLineW",
            "GetComputerNameA",
            "GetComputerNameW",
            "GetConsoleCP",
            "GetConsoleCursorInfo",
            "GetConsoleMode",
            "GetConsoleOutputCP",
            "GetConsoleScreenBufferInfo",
            "GetConsoleTitleW",
            "GetCurrencyFormatW",
            "GetCurrentDirectoryA",
            "GetCurrentDirectoryW",
            "GetCurrentProcess",
            "GetCurrentProcessId",
            "GetCurrentProcessorNumber",
            "GetCurrentThread",
            "GetCurrentThreadId",
            "GetDateFormatW",
            "GetDiskFreeSpaceW",
            "GetDriveTypeA",
            "GetDriveTypeW",
            "GetDynamicTimeZoneInformation",
            "GetEnvironmentStringsW",
            "GetEnvironmentVariableA",
            "GetEnvironmentVariableW",
            "GetFileAttributesA",
            "GetFileAttributesW",
            "GetFileSize",
            "GetFileSizeEx",
            "GetFileTime",
            "GetFileType",
            "GetFullPathNameA",
            "GetFullPathNameW",
            "GetGeoInfoW",
            "GetLargestConsoleWindowSize",
            "GetLastError",
            "GetLocalTime",
            "GetLocaleInfoA",
            "GetLocaleInfoW",
            "GetLogicalDrives",
            "GetLogicalProcessorInformation",
            "GetLongPathNameA",
            "GetLongPathNameW",
            "GetMaximumProcessorCount",
            "GetModuleFileNameA",
            "GetModuleFileNameW",
            "GetModuleHandleA",
            "GetModuleHandleW",
            "GetNativeSystemInfo",
            "GetNumberFormatW",
            "GetNumberOfConsoleInputEvents",
            "GetOEMCP",
            "GetPrivateProfileIntW",
            "GetProcessAffinityMask",
            "GetProcessHandleCount",
            "GetProcessHeap",
            "GetProcessId",
            "GetProcessIoCounters",
            "GetProcessPriorityBoost",
            "GetProcessTimes",
            "GetProcessVersion",
            "GetProcessWorkingSetSize",
            "GetProductInfo",
            "GetShortPathNameW",
            "GetStartupInfoW",
            "GetStdHandle",
            "GetStringTypeA",
            "GetStringTypeExW",
            "GetStringTypeW",
            "GetSystemDefaultLCID",
            "GetSystemDefaultLangID",
            "GetSystemDirectoryA",
            "GetSystemDirectoryW",
            "GetSystemInfo",
            "GetSystemPowerStatus",
            "GetSystemTime",
            "GetSystemTimeAdjustment",
            "GetSystemTimeAsFileTime",
            "GetSystemTimes",
            "GetSystemWindowsDirectoryA",
            "GetSystemWindowsDirectoryW",
            "GetTempFileNameW",
            "GetTempPathA",
            "GetTempPathW",
            "GetThreadId",
            "GetThreadLocale",
            "GetThreadPriority",
            "GetThreadTimes",
            "GetTickCount",
            "GetTickCount64",
            "GetTimeFormatW",
            "GetTimeZoneInformation",
            "GetUserDefaultLCID",
            "GetUserDefaultLangID",
            "GetUserGeoID",
            "GetVersion",
            "GetVolumeInformationW",
            "GetWindowsDirectoryA",
            "GetWindowsDirectoryW",
            "GlobalMemoryStatus",
            "InitializeSListHead",
            "IsDBCSLeadByte",
            "IsDBCSLeadByteEx",
            "IsProcessorFeaturePresent",
            "IsValidCodePage",
            "IsValidLocale",
            "LocalFileTimeToFileTime",
            "MulDiv",
            "QueryDepthSList",
            "QueryDosDeviceW",
            "QueryPerformanceCounter",
            "QueryPerformanceFrequency",
            "SystemTimeToFileTime",
            "VerifyVersionInfoW",
            "lstrcmpA",
            "lstrcmpW",
            "lstrcmpiA",
            "lstrcmpiW",
            "lstrlenA",
            "lstrlenW",
            "Beep",
            "CompareCalendarDates",
            "CompareStringEx",
            "ConvertDefaultLocale",
            "DosDateTimeToFileTime",
            "EnumCalendarInfoA",
            "EnumCalendarInfoExA",
            "EnumCalendarInfoExW",
            "EnumCalendarInfoW",
            "EnumDateFormatsA",
            "EnumDateFormatsExA",
            "EnumDateFormatsExW",
            "EnumDateFormatsW",
            "EnumLanguageGroupLocalesA",
            "EnumLanguageGroupLocalesW",
            "EnumResourceLanguagesA",
            "EnumResourceLanguagesExA",
            "EnumResourceLanguagesExW",
            "EnumResourceLanguagesW",
            "EnumResourceNamesA",
            "EnumResourceNamesExA",
            "EnumResourceNamesExW",
            "EnumResourceNamesW",
            "EnumResourceTypesA",
            "EnumResourceTypesExA",
            "EnumResourceTypesExW",
            "EnumResourceTypesW",
            "EnumSystemCodePagesA",
            "EnumSystemCodePagesW",
            "EnumSystemGeoID",
            "EnumSystemLocalesA",
            "EnumSystemLocalesEx",
            "EnumSystemLocalesW",
            "EnumTimeFormatsA",
            "EnumTimeFormatsEx",
            "EnumTimeFormatsW",
            "FileTimeToDosDateTime",
            "FindFirstVolumeA",
            "FindFirstVolumeMountPointA",
            "FindFirstVolumeMountPointW",
            "FindFirstVolumeW",
            "FindNextVolumeA",
            "FindNextVolumeMountPointA",
            "FindNextVolumeMountPointW",
            "FindNextVolumeW",
            "FindVolumeClose",
            "FoldStringA",
            "FoldStringW",
            "GetBinaryType",
            "GetBinaryTypeA",
            "GetBinaryTypeW",
            "GetCPInfoExA",
            "GetCPInfoExW",
            "GetCalendarInfoA",
            "GetCalendarInfoEx",
            "GetCompressedFileSizeA",
            "GetCompressedFileSizeW",
            "GetComputerNameExA",
            "GetComputerNameExW",
            "GetCurrencyFormatA",
            "GetCurrencyFormatEx",
            "GetDateFormatA",
            "GetDateFormatEx",
            "GetDiskFreeSpaceA",
            "GetDiskFreeSpaceExA",
            "GetEnvironmentStrings",
            "GetEnvironmentStringsA",
            "GetFileAttributesExA",
            "GetFileAttributesExW",
            "GetLogicalDriveStringsA",
            "GetLogicalDriveStringsW",
            "GetNumberFormatA",
            "GetNumberFormatEx",
            "GetPriorityClass",
            "GetSystemDefaultUILanguage",
            "GetTimeFormatA",
            "GetTimeFormatEx",
            "GetUserDefaultUILanguage",
            "GetVolumeInformationA",
            "GetVolumeNameForVolumeMountPointA",
            "GetVolumeNameForVolumeMountPointW",
            "GetVolumePathNameA",
            "GetVolumePathNameW",
            "GetVolumePathNamesForVolumeNameA",
            "GetVolumePathNamesForVolumeNameW",
            "GlobalMemoryStatusEx",
            "LCMapStringA",
            "LCMapStringEx",
            "LCMapStringW",
            "SearchPathA",
            "SearchPathW",
            "SystemTimeToTzSpecificLocalTime",
            "TzSpecificLocalTimeToSystemTime",
            "VerLanguageNameA",
            "VerLanguageNameW",
        };
        static const char* const kNtdll[] = {
            "NtQuerySystemTime",
            "RtlCharToInteger",
            "RtlCompareMemory",
            "RtlEqualString",
            "RtlEqualUnicodeString",
            "RtlGetCurrentPeb",
            "RtlGetLastNtStatus",
            "RtlGetLastWin32Error",
            "RtlGetVersion",
            "RtlHashUnicodeString",
            "RtlInitAnsiString",
            "RtlInitUnicodeString",
            "RtlIsNameLegalDOS8Dot3",
            "RtlNtStatusToDosError",
            "RtlNtStatusToDosErrorNoTeb",
            "RtlSecondsSince1970ToTime",
            "RtlTimeFieldsToTime",
            "RtlTimeToSecondsSince1970",
            "RtlUnicodeStringToInteger",
        };
        static const char* const kWs2[] = {
            "FreeAddrInfoW",
            "GetAddrInfoW",
            "GetHostNameW",
            "GetNameInfoW",
            "WSAAddressToStringW",
            "WSACancelBlockingCall",
            "WSACloseEvent",
            "WSAGetLastError",
            "WSAGetServiceClassInfoW",
            "WSAHtonl",
            "WSAHtons",
            "WSAIsBlocking",
            "WSALookupServiceEnd",
            "WSANtohl",
            "WSANtohs",
            "WSAResetEvent",
            "WSASetEvent",
            "WSAStringToAddressW",
            "__WSAFDIsSet",
            "freeaddrinfo",
            "getaddrinfo",
            "gethostname",
            "getnameinfo",
            "getprotobyname",
            "getprotobynumber",
            "getservbyname",
            "getservbyport",
            "htonl",
            "htons",
            "inet_addr",
            "inet_ntoa",
            "ntohl",
            "ntohs",
        };
        const char* const* list = nullptr;
        size_t count = 0u;
        if (_stricmp(dll_name, "KERNEL32.dll") == 0 || _stricmp(dll_name, "KERNELBASE.dll") == 0) {
            list = kK32;
            count = sizeof(kK32) / sizeof(kK32[0]);
        } else if (_stricmp(dll_name, "ntdll.dll") == 0) {
            list = kNtdll;
            count = sizeof(kNtdll) / sizeof(kNtdll[0]);
        } else if (_stricmp(dll_name, "WS2_32.dll") == 0) {
            list = kWs2;
            count = sizeof(kWs2) / sizeof(kWs2[0]);
        } else {
            return nullptr;
        }
        const size_t start = ent8_rand32() % count;
        for (size_t k = 0; k < count; ++k) {
            const char* cand = list[(start + k) % count];
            string low;
            for (const char* p = cand; *p; ++p)
                low.push_back(static_cast<char>(tolower(static_cast<unsigned char>(*p))));
            if (used_lower.insert(low).second)
                return cand;
        }
        return nullptr;
    }

    uint32_t hide_sensitive_imports(PeFile* pe, uint8_t* buf, uint64_t buf_sz64, PIMAGE_OPTIONAL_HEADER64 opt,
                                    const function<uint32_t(const char*)>& keyed_hash_cstr,
                                    vector<HiddenIatEntry>& hidden_iats,
                                    vector<pair<uint32_t, uint32_t>>& ro_restore_ranges, uint32_t decoy_rva_start,
                                    uint32_t decoy_rva_end, uint32_t* decoy_rva_used_out) {
        auto resolve_core_export_name = [](const char* dll_name, const char* api_name, string& resolved_out) -> bool {
#ifdef _WIN32
            static const char* const kCoreMods[] = {"kernel32.dll", "kernelbase.dll", "ntdll.dll", "ws2_32.dll"};
            auto is_core_mod_prefix = [](const char* s, size_t n) -> const char* {
                auto ieq = [&](const char* lit) -> bool {
                    size_t ln = strlen(lit);
                    if (n != ln)
                        return false;
                    for (size_t i = 0; i < n; ++i) {
                        if (tolower((unsigned char)s[i]) != tolower((unsigned char)lit[i]))
                            return false;
                    }
                    return true;
                };
                if (ieq("kernel32"))
                    return "kernel32.dll";
                if (ieq("kernelbase"))
                    return "kernelbase.dll";
                if (ieq("ntdll"))
                    return "ntdll.dll";
                if (ieq("ws2_32"))
                    return "ws2_32.dll";
                return nullptr;
            };
            string cur = api_name;
            const char* hint_mod = (dll_name && _stricmp(dll_name, "ws2_32.dll") == 0) ? "ws2_32.dll" : nullptr;
            for (int hop = 0; hop < 3; ++hop) {
                bool found_fwd = false;
                for (const char* mname : kCoreMods) {
                    if (hint_mod && _stricmp(mname, hint_mod) != 0)
                        continue;
                    HMODULE hm = GetModuleHandleA(mname);
                    bool loaded_temp = false;
                    if (!hm && _stricmp(mname, "ws2_32.dll") == 0) {
                        hm = LoadLibraryExA(mname, nullptr, DONT_RESOLVE_DLL_REFERENCES);
                        loaded_temp = (hm != nullptr);
                    }
                    if (!hm)
                        continue;
                    auto* base = reinterpret_cast<const uint8_t*>(hm);
                    auto* dos_h = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
                    if (dos_h->e_magic != IMAGE_DOS_SIGNATURE || dos_h->e_lfanew <= 0) {
                        if (loaded_temp)
                            FreeLibrary(hm);
                        continue;
                    }
                    auto* nt_h = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos_h->e_lfanew);
                    if (nt_h->Signature != IMAGE_NT_SIGNATURE ||
                        nt_h->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) {
                        if (loaded_temp)
                            FreeLibrary(hm);
                        continue;
                    }
                    const auto& exp_dd = nt_h->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
                    if (!exp_dd.VirtualAddress || !exp_dd.Size) {
                        if (loaded_temp)
                            FreeLibrary(hm);
                        continue;
                    }
                    auto* ed = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(base + exp_dd.VirtualAddress);
                    const auto* names = reinterpret_cast<const uint32_t*>(base + ed->AddressOfNames);
                    const auto* ords = reinterpret_cast<const uint16_t*>(base + ed->AddressOfNameOrdinals);
                    const auto* funcs = reinterpret_cast<const uint32_t*>(base + ed->AddressOfFunctions);
                    bool matched_direct = false;
                    for (DWORD ni = 0; ni < ed->NumberOfNames; ++ni) {
                        const char* en = reinterpret_cast<const char*>(base + names[ni]);
                        if (strcmp(en, cur.c_str()) == 0) {
                            const uint32_t frva = funcs[ords[ni]];
                            if (frva >= exp_dd.VirtualAddress && frva < exp_dd.VirtualAddress + exp_dd.Size) {
                                const char* fwd = reinterpret_cast<const char*>(base + frva);
                                const char* dot = strchr(fwd, '.');
                                if (!dot || dot[1] == '\0' || dot[1] == '#')
                                    break;
                                const char* target_mod = is_core_mod_prefix(fwd, static_cast<size_t>(dot - fwd));
                                if (!target_mod)
                                    break;
                                cur = string(dot + 1);
                                hint_mod = target_mod;
                                found_fwd = true;
                                break;
                            }
                            if (frva != 0u) {
                                resolved_out = cur;
                                matched_direct = true;
                                break;
                            }
                        }
                    }
                    if (loaded_temp)
                        FreeLibrary(hm);
                    if (matched_direct)
                        return true;
                    if (found_fwd)
                        break;
                }
                if (!found_fwd)
                    break;
            }
            return false;
#else
            (void)dll_name;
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
            resolved_out = api_name;
            return true;
#endif
        };
        uint32_t total_imp_count = 0u;
        unordered_map<string, unordered_set<string>> used_by_dll;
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
                    (_stricmp(dll_name, "ntdll.dll") == 0) || (_stricmp(dll_name, "WS2_32.dll") == 0) ||
                    (_strnicmp(dll_name, "api-ms-win-core-", 16) == 0);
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
                                                             "TerminateProcess",
                                                             "CreateProcessA",
                                                             "CreateProcessW",
                                                             "CreateThread",
                                                             "CreateRemoteThread",
                                                             "CreateToolhelp32Snapshot",
                                                             "AddVectoredExceptionHandler",
                                                             "RemoveVectoredExceptionHandler",
                                                             "ExitProcess",
                                                             "GetThreadContext",
                                                             "SetThreadContext",
                                                             "SuspendThread",
                                                             "ResumeThread",
                                                             "CreateFileMappingA",
                                                             "CreateFileMappingW",
                                                             "MapViewOfFile",
                                                             "UnmapViewOfFile",
                                                             "CopyFileExW",
                                                             "CreateDirectoryW",
                                                             "CreatePipe",
                                                             "CreateEventW",
                                                             "CreateWaitableTimerExW",
                                                             "WaitForSingleObject",
                                                             "WaitForMultipleObjects",
                                                             "SetFilePointerEx",
                                                             "GetExitCodeProcess",
                                                             "GetExitCodeThread",
                                                             "GetProcessTimes",
                                                             "GetFileSizeEx",
                                                             "FlushFileBuffers",
                                                             "DeleteProcThreadAttributeList",
                                                             "InitializeProcThreadAttributeList",
                                                             "UpdateProcThreadAttribute",
                                                             "CancelIo",
                                                             "SetEvent",
                                                             "ResetEvent",
                                                             "FlsAlloc",
                                                             "FlsFree",
                                                             "FlsSetValue",
                                                             "FlsGetValue",
                                                             "TlsAlloc",
                                                             "TlsFree",
                                                             "TlsGetValue",
                                                             "TlsSetValue",
                                                             "GetCurrentDirectoryW",
                                                             "SetCurrentDirectoryW",
                                                             "GetCurrentThread",
                                                             "GetFileInformationByHandle",
                                                             "GetFinalPathNameByHandleW",
                                                             "GetOverlappedResult",
                                                             "GetProcessId",
                                                             "GetSystemTimePreciseAsFileTime",
                                                             "GetTempPathW",
                                                             "IsThreadAFiber",
                                                             "LockFileEx",
                                                             "Module32FirstW",
                                                             "Module32NextW",
                                                             "QueryPerformanceFrequency",
                                                             "RaiseException",
                                                             "ReadFileEx",
                                                             "RemoveDirectoryW",
                                                             "RtlCaptureContext",
                                                             "RtlUnwindEx",
                                                             "SetEnvironmentVariableW",
                                                             "SetFileAttributesW",
                                                             "SetFileInformationByHandle",
                                                             "SetFileTime",
                                                             "SetHandleInformation",
                                                             "SetThreadStackGuarantee",
                                                             "SetWaitableTimer",
                                                             "SleepEx",
                                                             "SwitchToThread",
                                                             "WaitForSingleObjectEx",
                                                             "DeleteCriticalSection",
                                                             "EnterCriticalSection",
                                                             "LeaveCriticalSection",
                                                             "InitializeCriticalSection",
                                                             "InitializeSListHead",
                                                             "HeapAlloc",
                                                             "HeapReAlloc",
                                                             "HeapFree",
                                                             "HeapSize",
                                                             "UnlockFile",
                                                             "WriteFileEx",
                                                             "NtCreateFile",
                                                             "NtCreateNamedPipeFile",
                                                             "NtOpenFile",
                                                             "NtReadFile",
                                                             "NtWriteFile",
                                                             "WSACleanup",
                                                             "WSADuplicateSocketW",
                                                             "WSARecv",
                                                             "WSASend",
                                                             "WSASocketW",
                                                             "WSAStartup",
                                                             "WSAConnect",
                                                             "WSASendTo",
                                                             "WSARecvFrom",
                                                             "WSAEventSelect",
                                                             "WSACreateEvent",
                                                             "WSACloseEvent",
                                                             "accept",
                                                             "bind",
                                                             "closesocket",
                                                             "connect",
                                                             "getaddrinfo",
                                                             "getpeername",
                                                             "getsockname",
                                                             "getsockopt",
                                                             "listen",
                                                             "recv",
                                                             "recvfrom",
                                                             "select",
                                                             "send",
                                                             "sendto",
                                                             "setsockopt",
                                                             "shutdown"};
                auto is_sensitive = [&](const char* name) -> bool {
                    for (const char* s : kSensitiveApis) {
                        if (strcmp(name, s) == 0)
                            return true;
                    }
                    return false;
                };
                vector<uint64_t> dummy_pool;
                unordered_set<uint64_t> dummy_set;
                string dll_low;
                for (const char* p = dll_name; *p; ++p)
                    dll_low.push_back(static_cast<char>(tolower(static_cast<unsigned char>(*p))));
                unordered_set<string>& used_lower = used_by_dll[dll_low];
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
                    string low;
                    for (const char* p = fn; *p; ++p)
                        low.push_back(static_cast<char>(tolower(static_cast<unsigned char>(*p))));
                    used_lower.insert(move(low));
                    if (!is_sensitive(fn) && dummy_set.insert(ilt[i]).second)
                        dummy_pool.push_back(ilt[i]);
                }
                if (dummy_pool.size() < 4u) {
                    static const char* const kSafeDummies[] = {"GetCurrentProcessId", "GetLastError",
                                                               "QueryPerformanceCounter", "GetTickCount64"};
                    for (size_t i = 0; i < max_thunks && ilt[i] != 0 && dummy_pool.size() < 4u; ++i) {
                        if (ilt[i] & IMAGE_ORDINAL_FLAG64)
                            continue;
                        uint64_t ibn_rva = ilt[i] & 0x7FFFFFFFULL;
                        if (ibn_rva + 3ULL > buf_sz64)
                            continue;
                        const char* fn = reinterpret_cast<const char*>(buf + ibn_rva + 2);
                        const size_t fn_max = (size_t)(buf_sz64 - (ibn_rva + 2));
                        if (strnlen(fn, fn_max) == fn_max)
                            continue;
                        for (const char* sn : kSafeDummies) {
                            if (strcmp(fn, sn) == 0 && dummy_set.insert(ilt[i]).second) {
                                dummy_pool.push_back(ilt[i]);
                                break;
                            }
                        }
                    }
                }
                uint32_t decoy_cur = decoy_rva_used_out ? *decoy_rva_used_out : decoy_rva_start;
                if (decoy_cur < decoy_rva_start)
                    decoy_cur = decoy_rva_start;
                if (dummy_pool.empty() && decoy_rva_end <= decoy_rva_start)
                    continue;
                for (size_t i = 0; i < max_thunks && ilt[i] != 0 && hidden_iats.size() < 256; ++i) {
                    if (ilt[i] & IMAGE_ORDINAL_FLAG64)
                        continue;
                    if (dummy_set.count(ilt[i]) != 0u)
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
                    string resolved_name;
                    if (!resolve_core_export_name(dll_name, fn, resolved_name))
                        continue;
                    uint64_t replacement_thunk = 0u;
                    if (decoy_rva_end > decoy_cur + 4u) {
                        if (const char* dn = pick_unique_decoy_export(dll_name, used_lower)) {
                            const size_t dlen = strlen(dn);
                            const uint32_t rec_sz = static_cast<uint32_t>((2u + dlen + 1u + 1u) & ~1u);
                            if (decoy_cur + rec_sz <= decoy_rva_end &&
                                static_cast<uint64_t>(decoy_cur) + rec_sz <= buf_sz64) {
                                memset(buf + decoy_cur, 0, rec_sz);
                                memcpy(buf + decoy_cur + 2u, dn, dlen);
                                replacement_thunk = static_cast<uint64_t>(decoy_cur);
                                decoy_cur += rec_sz;
                            }
                        }
                    }
                    if (replacement_thunk == 0u) {
                        if (dummy_pool.empty())
                            continue;
                        replacement_thunk = dummy_pool[ent8_rand32() % dummy_pool.size()];
                    }
                    uint32_t h = keyed_hash_cstr(resolved_name.c_str());
                    uint32_t slot_rva = iat_rva + (uint32_t)(i * sizeof(uint64_t));
                    hidden_iats.push_back({slot_rva, h});
                    memset(buf + ibn_rva, 0, 2 + fn_len);
                    ilt[i] = replacement_thunk;
                    if (auto* sec_hdr = pe->section_at_rva(slot_rva)) {
                        mark_section_rw_for_init(sec_hdr, ro_restore_ranges);
                    }
                }
                if (decoy_rva_used_out)
                    *decoy_rva_used_out = decoy_cur;
            }
        }
        return total_imp_count;
    }

    StrCipherParams encrypt_rdata_strings(PeFile* pe, uint8_t* buf, PIMAGE_OPTIONAL_HEADER64 opt,
                                          const vector<Ent8Engine::str_cand_t>& cached_str_cands, uint32_t max_str_cap,
                                          const vector<pair<uint32_t, uint32_t>>& lazy_str_spans,
                                          vector<EncStrEntry>& enc_strings,
                                          vector<pair<uint32_t, uint32_t>>& ro_restore_ranges,
                                          const StrCipherParams* preset) {
        StrCipherParams params{};
        if (preset) {
            params = *preset;
        } else {
            params.str_rot = (uint8_t)(5 + (ent8_rand32() % 11));
            params.str_mul = (ent8_rand32() | 1u) | 0x01000001u;
            params.aff_mul = (uint8_t)((ent8_rand32() & 0xFEu) | 1u);
            if (params.aff_mul == 1u)
                params.aff_mul = 0xB5u;
            params.aff_inv = 1u;
            for (int ni = 0; ni < 4; ++ni)
                params.aff_inv = (uint8_t)(params.aff_inv * (uint8_t)(2u - params.aff_mul * params.aff_inv));
            params.m0 = ent8_rand32() | 0x01010101u;
            params.m1 = ent8_rand32() | 0x01010101u;
            params.m2 = ent8_rand32() | 0x01010101u;
            params.m3 = ent8_rand32() | 0x01010101u;
            params.m4 = ent8_rand32() | 0x01010101u;
            params.m5 = ent8_rand32() | 0x01010101u;
            params.m6 = ent8_rand32() | 0x01010101u;
            params.m7 = ent8_rand32() | 0x01010101u;
            params.f0 = ent8_rand32() | 0x01010101u;
            params.f1 = ent8_rand32() | 0x01010101u;
        }
        const uint8_t str_rot = params.str_rot;
        const uint32_t str_mul = params.str_mul;
        const uint8_t aff_mul = params.aff_mul;

        if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
            if (auto* sec_rdata = pe->section(".rdata")) {
                const uint32_t buf_sz = (uint32_t)pe->buffer()->size();
                const uint32_t rd_start = (sec_rdata->VirtualAddress < buf_sz) ? sec_rdata->VirtualAddress : 0u;
                const uint32_t rd_span = (sec_rdata->VirtualAddress < buf_sz)
                                             ? min(sec_rdata->Misc.VirtualSize, sec_rdata->SizeOfRawData)
                                             : 0u;
                const uint32_t rd_end = (sec_rdata->VirtualAddress < buf_sz)
                                            ? (uint32_t)min<uint64_t>(buf_sz, (uint64_t)rd_start + rd_span)
                                            : 0u;
                const uint64_t img_base = opt->ImageBase;

                // Build protected interval list in .rdata so PE directories, loader-read import metadata,
                // .xdata unwind tables, and .reloc pointer slots are never modified by string encryption.
                vector<pair<uint32_t, uint32_t>> excluded;
                vector<pair<uint32_t, uint32_t>> loader_dir_excl;
                auto push_excl_pair = [&](vector<pair<uint32_t, uint32_t>>& dst, uint32_t s, uint32_t sz) {
                    if (s == 0u || sz == 0u || (uint64_t)s >= buf_sz)
                        return;
                    dst.push_back({s, (uint32_t)min<uint64_t>(buf_sz, (uint64_t)s + sz)});
                };
                for (uint32_t di = 0; di < opt->NumberOfRvaAndSizes && di < 16; ++di) {
                    uint32_t dva = opt->DataDirectory[di].VirtualAddress;
                    uint32_t dsz = opt->DataDirectory[di].Size;
                    if (dva && dsz && (uint64_t)dva < buf_sz) {
                        uint32_t dend = (uint32_t)min<uint64_t>(buf_sz, (uint64_t)dva + dsz);
                        excluded.push_back({dva, dend});
                        if (di == IMAGE_DIRECTORY_ENTRY_EXPORT || di == IMAGE_DIRECTORY_ENTRY_IMPORT ||
                            di == IMAGE_DIRECTORY_ENTRY_EXCEPTION || di == IMAGE_DIRECTORY_ENTRY_SECURITY ||
                            di == IMAGE_DIRECTORY_ENTRY_BASERELOC || di == IMAGE_DIRECTORY_ENTRY_TLS ||
                            di == IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG || di == IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT ||
                            di == IMAGE_DIRECTORY_ENTRY_IAT || di == IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) {
                            loader_dir_excl.push_back({dva, dend});
                        }
                    }
                }
                // Exclude Import DLL names, ILT arrays, and Hint/Name strings read by the OS loader before EP.
                if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT &&
                    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0u) {
                    const uint32_t ir = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
                    const uint32_t isz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
                    const uint64_t iend = isz ? min<uint64_t>(buf_sz, (uint64_t)ir + isz) : buf_sz;
                    for (uint64_t off = ir; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= iend;
                         off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
                        const auto* dsc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(buf + off);
                        if (!dsc->Name && !dsc->FirstThunk)
                            break;
                        if (dsc->Name && dsc->Name < buf_sz) {
                            size_t nlen = strnlen(reinterpret_cast<const char*>(buf + dsc->Name), buf_sz - dsc->Name);
                            push_excl_pair(excluded, dsc->Name, static_cast<uint32_t>(nlen + 1u));
                        }
                        const uint32_t ilt_rva = dsc->OriginalFirstThunk ? dsc->OriginalFirstThunk : dsc->FirstThunk;
                        if (ilt_rva && ilt_rva < buf_sz) {
                            uint32_t n = 0u;
                            while ((uint64_t)ilt_rva + ((uint64_t)n + 1u) * 8u <= buf_sz) {
                                uint64_t tv = 0;
                                memcpy(&tv, buf + ilt_rva + (size_t)n * 8u, 8);
                                ++n;
                                if (tv == 0)
                                    break;
                                if ((tv & IMAGE_ORDINAL_FLAG64) == 0u) {
                                    uint32_t ibn = (uint32_t)(tv & 0x7FFFFFFFULL);
                                    if (ibn + 2u < buf_sz) {
                                        size_t fl =
                                            strnlen(reinterpret_cast<const char*>(buf + ibn + 2u), buf_sz - ibn - 2u);
                                        push_excl_pair(excluded, ibn, static_cast<uint32_t>(fl + 3u));
                                    }
                                }
                            }
                            push_excl_pair(excluded, ilt_rva, n * 8u);
                        }
                    }
                }
                // Exclude RVA-based Delay-Import descriptors' DLL names, INT/IAT arrays, and Hint/Name entries.
                if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT &&
                    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress != 0u) {
                    const uint32_t dr = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress;
                    const uint32_t dsz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].Size;
                    const uint64_t dend = dsz ? min<uint64_t>(buf_sz, (uint64_t)dr + dsz) : buf_sz;
                    for (uint64_t off = dr; off + 32u <= dend; off += 32u) {
                        uint32_t dfields[8]{};
                        memcpy(dfields, buf + off, 32u);
                        if (!dfields[1] && !dfields[3] && !dfields[4])
                            break;
                        if ((dfields[0] & 1u) == 0u)
                            continue;
                        if (dfields[1] && dfields[1] < buf_sz) {
                            size_t nlen = strnlen(reinterpret_cast<const char*>(buf + dfields[1]), buf_sz - dfields[1]);
                            push_excl_pair(excluded, dfields[1], static_cast<uint32_t>(nlen + 1u));
                        }
                        if (dfields[3] && dfields[3] < buf_sz) {
                            uint32_t n = 0u;
                            while ((uint64_t)dfields[3] + ((uint64_t)n + 1u) * 8u <= buf_sz) {
                                uint64_t tv = 0;
                                memcpy(&tv, buf + dfields[3] + (size_t)n * 8u, 8);
                                ++n;
                                if (tv == 0)
                                    break;
                            }
                            push_excl_pair(excluded, dfields[3], n * 8u);
                        }
                        if (dfields[4] && dfields[4] < buf_sz) {
                            uint32_t n = 0u;
                            while ((uint64_t)dfields[4] + ((uint64_t)n + 1u) * 8u <= buf_sz) {
                                uint64_t tv = 0;
                                memcpy(&tv, buf + dfields[4] + (size_t)n * 8u, 8);
                                ++n;
                                if (tv == 0)
                                    break;
                                if ((tv & IMAGE_ORDINAL_FLAG64) == 0u) {
                                    uint32_t ibn = (uint32_t)(tv & 0x7FFFFFFFULL);
                                    if (ibn + 2u < buf_sz) {
                                        size_t fl =
                                            strnlen(reinterpret_cast<const char*>(buf + ibn + 2u), buf_sz - ibn - 2u);
                                        push_excl_pair(excluded, ibn, static_cast<uint32_t>(fl + 3u));
                                    }
                                }
                            }
                            push_excl_pair(excluded, dfields[4], n * 8u);
                        }
                    }
                }
                // Exclude LoadConfig loader-written pointer slots if any lie inside .rdata.
                if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG &&
                    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress != 0u) {
                    const uint32_t lc_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
                    const uint32_t lc_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
                    static constexpr uint32_t kLcPtrOffs[] = {0x58u,  0x70u,  0x78u,  0xD8u,  0xE8u, 0x118u,
                                                              0x120u, 0x128u, 0x130u, 0x138u, 0x140u};
                    for (uint32_t loff : kLcPtrOffs) {
                        if (lc_sz >= loff + 8u && (uint64_t)lc_rva + loff + 8u <= buf_sz) {
                            uint64_t pva = 0;
                            memcpy(&pva, buf + lc_rva + loff, 8u);
                            if (pva >= img_base && (pva - img_base) + 8u <= buf_sz)
                                push_excl_pair(excluded, static_cast<uint32_t>(pva - img_base), 8u);
                        }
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
                    auto it =
                        upper_bound(merged_excl.begin(), merged_excl.end(), s,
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

                vector<uint32_t> sorted_dir64(reloc_dir64_rvas.begin(), reloc_dir64_rvas.end());
                sort(sorted_dir64.begin(), sorted_dir64.end());

                sort(loader_dir_excl.begin(), loader_dir_excl.end());
                auto in_loader_dir = [&](uint32_t rva) -> bool {
                    for (const auto& iv : loader_dir_excl) {
                        if (rva >= iv.first && rva < iv.second)
                            return true;
                    }
                    return false;
                };

                // Build .rdata boundary index (excluded regions, DIR64 targets, cached starts, .text LEA targets)
                // so un-NUL-terminated merged Rust literals are split cleanly before Source A & Source D consume them.
                vector<uint32_t> rd_bounds;
                rd_bounds.reserve(merged_excl.size() * 2u + sorted_dir64.size() + cached_str_cands.size() + 256u);
                rd_bounds.push_back(rd_end);
                for (const auto& iv : merged_excl) {
                    if (iv.first >= rd_start && iv.first <= rd_end)
                        rd_bounds.push_back(iv.first);
                    if (iv.second >= rd_start && iv.second <= rd_end)
                        rd_bounds.push_back(iv.second);
                }
                for (const auto& sc : cached_str_cands) {
                    if (sc.rva >= rd_start && sc.rva < rd_end)
                        rd_bounds.push_back(sc.rva);
                }
                for (uint32_t drva : sorted_dir64) {
                    if ((uint64_t)drva + 8u > buf_sz || in_loader_dir(drva))
                        continue;
                    uint64_t ptr_va = 0;
                    memcpy(&ptr_va, buf + drva, sizeof(ptr_va));
                    if (ptr_va >= img_base + rd_start && ptr_va < img_base + rd_end)
                        rd_bounds.push_back(static_cast<uint32_t>(ptr_va - img_base));
                }
                vector<uint32_t> lea_rd_targets;
                if (auto* txt_s = pe->section(".text")) {
                    const uint32_t ts = txt_s->VirtualAddress;
                    const uint32_t tspan = min(txt_s->Misc.VirtualSize, txt_s->SizeOfRawData);
                    const uint32_t te = (uint32_t)min<uint64_t>(buf_sz, (uint64_t)ts + tspan);
                    for (uint32_t pos = ts + 2u; pos + 4u <= te; ++pos) {
                        if (buf[pos - 2u] != 0x8Du || (buf[pos - 1u] & 0xC7u) != 0x05u)
                            continue;
                        int32_t disp = 0;
                        memcpy(&disp, buf + pos, sizeof(disp));
                        const int64_t trva64 = (int64_t)(pos + 4u) + (int64_t)disp;
                        if (trva64 >= (int64_t)rd_start && trva64 < (int64_t)rd_end) {
                            const uint32_t trva = (uint32_t)trva64;
                            lea_rd_targets.push_back(trva);
                            rd_bounds.push_back(trva);
                        }
                    }
                }
                sort(rd_bounds.begin(), rd_bounds.end());
                rd_bounds.erase(unique(rd_bounds.begin(), rd_bounds.end()), rd_bounds.end());
                sort(lea_rd_targets.begin(), lea_rd_targets.end());
                lea_rd_targets.erase(unique(lea_rd_targets.begin(), lea_rd_targets.end()), lea_rd_targets.end());

                // Source A: Use pre-scanned LEA [rip + disp32] .rdata string candidates collected prior to compaction.
                // Split ASCII runs at interior .rdata boundaries (even if NUL-terminated) so merged Rust
                // literals and pooled suffixes never clash with adjacent DIR64/lazy slices.
                for (const auto& sc : cached_str_cands) {
                    const uint32_t sc_end = sc.rva + sc.blen;
                    if (sc.blen == 0u || sc_end > rd_end)
                        continue;
                    const bool is_utf16le = (sc.blen >= 4u && (sc.blen & 1u) == 0u && buf[sc.rva + 1u] == 0u);
                    if (is_utf16le) {
                        if (seen_starts.insert(sc.rva).second && !overlaps_excluded(sc.rva, sc_end))
                            candidates.push_back({sc.rva, sc.blen, sc.priority});
                        continue;
                    }
                    uint32_t cur = sc.rva;
                    auto bit = upper_bound(rd_bounds.begin(), rd_bounds.end(), sc.rva);
                    bool split_any = false;
                    while (bit != rd_bounds.end() && *bit < sc_end) {
                        const uint32_t seg_end = *bit;
                        const uint32_t seg_len = seg_end - cur;
                        if (seg_len >= 4u && !(seg_len == 1u && buf[cur] == 0u) && seen_starts.insert(cur).second &&
                            !overlaps_excluded(cur, seg_end)) {
                            candidates.push_back({cur, seg_len, classify_priority(cur, seg_len)});
                        }
                        cur = seg_end;
                        split_any = true;
                        ++bit;
                    }
                    if (!split_any) {
                        if (seen_starts.insert(sc.rva).second && !overlaps_excluded(sc.rva, sc_end))
                            candidates.push_back({sc.rva, sc.blen, sc.priority});
                    } else {
                        const uint32_t tail_len = sc_end - cur;
                        if (tail_len >= 4u && seen_starts.insert(cur).second && !overlaps_excluded(cur, sc_end))
                            candidates.push_back({cur, tail_len, classify_priority(cur, tail_len)});
                    }
                }

                // Source B: All DIR64-relocated pointers (.rdata & .data) targeting .rdata strings:
                // Rust (ptr, len) slices, C/C++ const wchar_t*, C/C++ const char* tables, and fmt::Arguments.
                for (uint32_t drva : sorted_dir64) {
                    if ((uint64_t)drva + 8u > buf_sz || in_loader_dir(drva))
                        continue;
                    uint64_t ptr_va = 0;
                    memcpy(&ptr_va, buf + drva, sizeof(ptr_va));
                    if (ptr_va < img_base + rd_start || ptr_va >= img_base + rd_end)
                        continue;
                    uint32_t srva = (uint32_t)(ptr_va - img_base);
                    const bool in_rdata = (drva >= rd_start && drva < rd_end);

                    // B1: Rust indirect (ptr, len) slice in .rdata
                    if (in_rdata && drva + 16u <= rd_end && !reloc_dir64_rvas.count(drva + 8u)) {
                        uint64_t slen64 = 0;
                        memcpy(&slen64, buf + drva + 8u, sizeof(slen64));
                        if (slen64 >= 4 && slen64 <= 512) {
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

                    // B3: Indirect .rdata/.data const wchar_t* UTF-16LE NUL-terminated string
                    if ((srva & 1u) == 0u && srva + 10u <= rd_end && !seen_starts.count(srva)) {
                        uint32_t wlen = 0;
                        int walpha = 0;
                        bool wok = true;
                        while (srva + (wlen + 1u) * 2u <= rd_end && wlen <= 256u) {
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
                        if (wok && wlen >= 4u && wlen <= 256u && walpha >= 2 && srva + wbytes <= rd_end &&
                            buf[srva + wlen * 2u] == 0u && buf[srva + wlen * 2u + 1u] == 0u &&
                            !overlaps_excluded(srva, srva + wbytes) && seen_starts.insert(srva).second) {
                            candidates.push_back({srva, wbytes, 0});
                        }
                    }

                    // B4: Indirect .rdata/.data const char* NUL-terminated ASCII string tables
                    bool cstr_matched = seen_starts.count(srva) != 0u;
                    if (!cstr_matched && srva + 5u <= rd_end &&
                        !(srva + 3u <= rd_end && memcmp(buf + srva, ".?A", 3) == 0)) {
                        uint32_t slen = 0u;
                        int salpha = 0;
                        bool sok = true;
                        while (srva + slen < rd_end && slen <= 512u) {
                            uint8_t c = buf[srva + slen];
                            if (c == 0u)
                                break;
                            if (!is_printable_ascii(c)) {
                                sok = false;
                                break;
                            }
                            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                                ++salpha;
                            ++slen;
                        }
                        const uint32_t cbytes = slen + 1u;
                        if (sok && slen >= 4u && slen <= 512u && salpha >= 2 && srva + cbytes <= rd_end &&
                            buf[srva + slen] == 0u && !overlaps_excluded(srva, srva + cbytes) &&
                            seen_starts.insert(srva).second) {
                            candidates.push_back({srva, cbytes, classify_priority(srva, slen)});
                            cstr_matched = true;
                        }
                    }

                    // B2: Indirect static fmt::Arguments packed bytecode template in .rdata: [L0][ASCII...][0x00 |
                    // >=0xC0]
                    if (in_rdata && !cstr_matched && srva + 7u <= rd_end && buf[srva] >= 5u && buf[srva] <= 120u) {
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

                // Source D: Boundary-delimited un-NUL-terminated string slices referenced by RIP-relative
                // LEA instructions in .text or DIR64 pointers (catches merged Rust panic!/&str literals).
                for (uint32_t srva : lea_rd_targets) {
                    if (seen_starts.count(srva) || srva + 6u > rd_end)
                        continue;
                    if (srva + 3u <= rd_end && memcmp(buf + srva, ".?A", 3) == 0)
                        continue;
                    if (!is_printable_ascii(buf[srva]))
                        continue;
                    auto bit = upper_bound(rd_bounds.begin(), rd_bounds.end(), srva);
                    const uint32_t next_b = (bit != rd_bounds.end()) ? *bit : rd_end;
                    const uint32_t limit = min<uint32_t>(min<uint32_t>(next_b, rd_end), srva + 256u);
                    uint32_t slen = 0u;
                    int alpha_cnt = 0;
                    while (srva + slen < limit) {
                        const uint8_t c = buf[srva + slen];
                        if (!is_printable_ascii(c))
                            break;
                        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                            ++alpha_cnt;
                        ++slen;
                    }
                    // Accept only slices terminating cleanly at a known boundary, NUL, or non-printable byte.
                    const bool clean_end = (srva + slen == next_b) || (srva + slen == rd_end) ||
                                           (srva + slen < rd_end && !is_printable_ascii(buf[srva + slen]));
                    if (clean_end && slen >= 6u && alpha_cnt >= 4 && (uint32_t)alpha_cnt * 2u >= slen &&
                        !overlaps_excluded(srva, srva + slen) && seen_starts.insert(srva).second) {
                        candidates.push_back({srva, slen, classify_priority(srva, slen)});
                    }
                }

                stable_sort(candidates.begin(), candidates.end(), [](const RawStrCand& a, const RawStrCand& b) {
                    if (a.priority != b.priority)
                        return a.priority < b.priority;
                    if (a.blen != b.blen)
                        return a.blen > b.blen;
                    return a.rva < b.rva;
                });

                vector<pair<uint32_t, uint32_t>> chosen_spans = lazy_str_spans;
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
                            uint32_t st = (skey0 + (j * params.m0)) ^ skey1;
                            st = ((st << str_rot) | (st >> (32 - str_rot))) * str_mul;
                            st ^= (st >> 16);
                            st ^= (st >> 8);
                            buf[cand.rva + j] ^= (uint8_t)st;
                        }
                    } else if (cmode == 1u) {
                        // Mode 1: 3-round XTEA Feistel block-keystream cipher
                        for (uint32_t j = 0; j < cand.blen; ++j) {
                            uint32_t v0 = skey0 ^ (j * params.m1);
                            uint32_t v1 = skey1 + (j * params.m2);
                            uint32_t sum = params.m3;
                            for (int r = 0; r < 3; ++r) {
                                v0 += ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + skey0));
                                sum += params.m3;
                                v1 += ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + skey1));
                            }
                            uint32_t fold = v0 ^ v1 ^ (v0 >> 16);
                            buf[cand.rva + j] ^= (uint8_t)fold;
                        }
                    } else if (cmode == 2u) {
                        // Mode 2: Non-XOR modular-inverse multiplicative affine byte cipher
                        for (uint32_t j = 0; j < cand.blen; ++j) {
                            uint32_t mix0 = skey0 + (j * params.m4);
                            uint32_t mix1 = skey1 ^ (j * params.m5);
                            uint8_t k_add = (uint8_t)(mix0 ^ (mix0 >> 16));
                            uint8_t k_xor = (uint8_t)(mix1 ^ (mix1 >> 13));
                            uint8_t p = buf[cand.rva + j];
                            buf[cand.rva + j] = (uint8_t)(((uint8_t)((p ^ k_xor) + k_add)) * aff_mul);
                        }
                    } else if (cmode == 3u) {
                        // Mode 3: Stateful ciphertext-feedback ARX ratchet cipher
                        uint32_t state = skey0 ^ ((skey1 << 13) | (skey1 >> 19));
                        for (uint32_t j = 0; j < cand.blen; ++j) {
                            uint32_t mix = state + params.m6 + j;
                            mix = ((mix << 7) | (mix >> 25)) * params.m2;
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
                        uint32_t s0 = skey0 ^ params.f0;
                        uint32_t s1 = skey1 + params.f1;
                        for (uint32_t j = 0; j < cand.blen; ++j) {
                            uint32_t t0 = s0 + (j * params.m0);
                            uint32_t t1 = s1 ^ (j * params.m1);
                            for (int r = 0; r < 4; ++r) {
                                uint32_t f = ((t1 << 7) | (t1 >> 25)) * params.m7;
                                uint32_t nxt = t0 ^ (f + t1);
                                t0 = t1;
                                t1 = nxt;
                            }
                            uint8_t ks = (uint8_t)(t0 ^ (t0 >> 16) ^ (t1 >> 8));
                            uint8_t p = buf[cand.rva + j];
                            uint8_t c = (uint8_t)(((uint8_t)(p ^ ks)) * aff_mul);
                            buf[cand.rva + j] = c;
                            s0 = ((s0 << 9) | (s0 >> 23)) + (uint32_t)c;
                            s1 = ((s1 >> 7) | (s1 << 25)) ^ (s0 * params.m4);
                        }
                    }

                    uint32_t packed_len = (cand.blen & 0x00FFFFFFu) | ((uint32_t)cmode << 24);
                    enc_strings.push_back({cand.rva, packed_len, skey0, skey1});
                }

                if (!enc_strings.empty())
                    mark_section_rw_for_init(sec_rdata, ro_restore_ranges);
            }
        }
        return params;
    }

    void emit_peb_resolver_asm(asmjit::x86::Assembler& ra, uint32_t seal_hash_basis, uint32_t seal_hash_prime,
                               uint8_t seal_hash_rot, uint32_t h_k32, uint32_t h_kb, uint32_t h_nt, uint32_t h_ws2,
                               bool skip_forwarders) {
        // Assign 10 distinct GPR roles randomly per build (excluding rsp/rbp).
        array<x86::Gp, 14> pool = {x86::rax, x86::rbx, x86::rcx, x86::rdx, x86::rsi, x86::rdi, x86::r8,
                                   x86::r9,  x86::r10, x86::r11, x86::r12, x86::r13, x86::r14, x86::r15};
        for (size_t i = pool.size(); i > 1u; --i) {
            const size_t j = ent8_rand32() % i;
            swap(pool[i - 1u], pool[j]);
        }
        const x86::Gp r_mod = pool[0];
        const x86::Gp r_head = pool[1];
        const x86::Gp r_cnt = pool[2];
        const x86::Gp r_ptr = pool[3];
        const x86::Gp r_hash = pool[4];
        const x86::Gp r_ch = pool[5];
        const x86::Gp r_tgt = pool[6];
        const x86::Gp r_base = pool[7];
        const x86::Gp r_exp = pool[8];
        const x86::Gp r_tmp = pool[9];

        auto is_nonvol = [](const x86::Gp& g) -> bool {
            const uint32_t id = g.id();
            return id == x86::rbx.id() || id == x86::rsi.id() || id == x86::rdi.id() || id == x86::r12.id() ||
                   id == x86::r13.id() || id == x86::r14.id() || id == x86::r15.id();
        };
        vector<x86::Gp> saved;
        saved.reserve(7);
        for (size_t i = 0; i < 10u; ++i) {
            if (is_nonvol(pool[i]))
                saved.push_back(pool[i]);
        }
        // Shuffle non-volatile push order (pop in exact reverse order).
        for (size_t i = saved.size(); i > 1u; --i) {
            const size_t j = ent8_rand32() % i;
            swap(saved[i - 1u], saved[j]);
        }

        auto emit_noise = [&]() {
            const uint32_t k = ent8_rand32() % 5u;
            if (k == 0u)
                ra.nop();
            else if (k == 1u)
                ra.mov(r_tmp, r_tmp);
            else if (k == 2u)
                ra.lea(r_tmp, x86::qword_ptr(r_tmp, 0));
            else if (k == 3u)
                ra.embed("\x66\x90", 2);
            else
                ra.embed("\x0F\x1F\x00", 3);
        };
        auto emit_zero32 = [&](const x86::Gp& r32) {
            if (ent8_rand32() & 1u)
                ra.xor_(r32, r32);
            else
                ra.sub(r32, r32);
        };
        auto emit_is_zero32 = [&](const x86::Gp& r32) {
            if (ent8_rand32() & 1u)
                ra.test(r32, r32);
            else
                ra.cmp(r32, 0);
        };
        auto emit_is_zero64 = [&](const x86::Gp& r64) {
            if (ent8_rand32() & 1u)
                ra.test(r64, r64);
            else
                ra.cmp(r64, 0);
        };
        auto emit_dec32 = [&](const x86::Gp& r32) {
            if (ent8_rand32() & 1u)
                ra.dec(r32);
            else
                ra.sub(r32, 1);
        };
        auto emit_step_ptr = [&](const x86::Gp& r64, int32_t step) {
            if (ent8_rand32() & 1u)
                ra.add(r64, step);
            else
                ra.lea(r64, x86::qword_ptr(r64, step));
        };
        auto emit_load_off32 = [&](uint32_t off) {
            const uint32_t mode = ent8_rand32() % 3u;
            const uint32_t k = 0x11u + (ent8_rand32() & 0x3FFu);
            if (mode == 0u) {
                ra.mov(r_tmp.r32(), static_cast<int32_t>(off + k));
                ra.sub(r_tmp.r32(), static_cast<int32_t>(k));
            } else if (mode == 1u) {
                ra.mov(r_tmp.r32(), static_cast<int32_t>(off ^ k));
                ra.xor_(r_tmp.r32(), static_cast<int32_t>(k));
            } else {
                ra.mov(r_tmp.r32(), static_cast<int32_t>(off - k));
                ra.add(r_tmp.r32(), static_cast<int32_t>(k));
            }
        };
        auto emit_mov_q = [&](const x86::Gp& dst, const x86::Gp& src, uint32_t off) {
            if ((ent8_rand32() % 5u) != 0u) {
                ra.mov(dst, x86::qword_ptr(src, static_cast<int32_t>(off)));
            } else {
                emit_load_off32(off);
                ra.mov(dst, x86::qword_ptr(src, r_tmp));
            }
        };
        auto emit_mov_d = [&](const x86::Gp& dst32, const x86::Gp& src64, uint32_t off) {
            if ((ent8_rand32() % 5u) != 0u) {
                ra.mov(dst32, x86::dword_ptr(src64, static_cast<int32_t>(off)));
            } else {
                emit_load_off32(off);
                ra.mov(dst32, x86::dword_ptr(src64, r_tmp));
            }
        };
        auto emit_mov_zx_w = [&](const x86::Gp& dst32, const x86::Gp& src64, uint32_t off) {
            if ((ent8_rand32() % 5u) != 0u) {
                ra.movzx(dst32, x86::word_ptr(src64, static_cast<int32_t>(off)));
            } else {
                emit_load_off32(off);
                ra.movzx(dst32, x86::word_ptr(src64, r_tmp));
            }
        };
        auto emit_imm32_eq = [&](const x86::Gp& dst32, uint32_t val) {
            const uint32_t m = ent8_rand32() % 4u;
            const uint32_t k = ent8_rand32() | 0x01010101u;
            if (m < 3u) {
                ra.mov(dst32, static_cast<int32_t>(val));
            } else {
                ra.mov(dst32, static_cast<int32_t>(val ^ k));
                ra.xor_(dst32, static_cast<int32_t>(k));
            }
        };
        auto emit_hash_step = [&](const x86::Gp& h32, const x86::Gp& ch32) {
            ra.xor_(h32, ch32);
            ra.imul(h32, h32, static_cast<int32_t>(seal_hash_prime));
            ra.rol(h32, seal_hash_rot);
        };
        auto emit_restore = [&]() {
            for (auto it = saved.rbegin(); it != saved.rend(); ++it)
                ra.pop(*it);
        };

        for (const auto& sv : saved)
            ra.push(sv);
        // Save incoming target hash (ecx) before clobbering rcx.
        if (r_tgt.id() != x86::rcx.id())
            ra.mov(r_tgt.r32(), x86::ecx);
        emit_noise();

        // Read PEB -> Ldr -> &InMemoryOrderModuleList.
        const uint32_t peb_off = 0x60u;
        const uint32_t peb_k = 0x10u + (ent8_rand32() & 0x7Fu);
        if (ent8_rand32() & 1u) {
            asmjit::x86::Mem peb_m = x86::qword_ptr(static_cast<int32_t>(peb_off));
            peb_m.setSegment(x86::gs);
            ra.mov(r_head, peb_m);
        } else {
            ra.mov(r_tmp.r32(), static_cast<int32_t>(peb_off + peb_k));
            ra.sub(r_tmp.r32(), static_cast<int32_t>(peb_k));
            asmjit::x86::Mem peb_m = x86::qword_ptr(r_tmp);
            peb_m.setSegment(x86::gs);
            ra.mov(r_head, peb_m);
        }
        emit_mov_q(r_head, r_head, 0x18u);
        if (ent8_rand32() & 1u) {
            ra.lea(r_head, x86::qword_ptr(r_head, 0x20));
        } else {
            emit_load_off32(0x20u);
            ra.add(r_head, r_tmp);
        }
        ra.mov(r_mod, x86::qword_ptr(r_head));
        emit_noise();

        vector<uint32_t> dll_hashes;
        if (h_k32 != 0u)
            dll_hashes.push_back(h_k32);
        if (h_kb != 0u)
            dll_hashes.push_back(h_kb);
        if (h_nt != 0u)
            dll_hashes.push_back(h_nt);
        if (h_ws2 != 0u)
            dll_hashes.push_back(h_ws2);
        for (size_t i = dll_hashes.size(); i > 1u; --i) {
            const size_t j = ent8_rand32() % i;
            swap(dll_hashes[i - 1u], dll_hashes[j]);
        }

        asmjit::Label rm_lp = ra.newLabel(), rm_hl = ra.newLabel(), rm_lc = ra.newLabel();
        asmjit::Label rm_next = ra.newLabel(), rm_match = ra.newLabel(), not_found = ra.newLabel();
        asmjit::Label loop_n = ra.newLabel(), hash_l = ra.newLabel(), hash_done = ra.newLabel();

        ra.bind(rm_lp);
        ra.cmp(r_mod, r_head);
        ra.je(not_found);
        emit_mov_zx_w(r_cnt.r32(), r_mod, 0x48u);
        if (ent8_rand32() & 1u)
            ra.shr(r_cnt.r32(), 1);
        else
            ra.sar(r_cnt.r32(), 1);
        emit_is_zero32(r_cnt.r32());
        ra.jz(rm_next);
        emit_mov_q(r_ptr, r_mod, 0x50u);
        emit_is_zero64(r_ptr);
        ra.jz(rm_next);
        emit_imm32_eq(r_hash.r32(), seal_hash_basis);

        ra.bind(rm_hl);
        ra.movzx(r_ch.r32(), x86::word_ptr(r_ptr));
        if (ent8_rand32() & 1u) {
            ra.cmp(r_ch.r32(), 'A');
            ra.jb(rm_lc);
            ra.cmp(r_ch.r32(), 'Z');
            ra.ja(rm_lc);
        } else {
            ra.lea(r_tmp.r32(), x86::dword_ptr(r_ch, -'A'));
            ra.cmp(r_tmp.r32(), 'Z' - 'A');
            ra.ja(rm_lc);
        }
        if (ent8_rand32() & 1u)
            ra.or_(r_ch.r32(), 0x20);
        else
            ra.add(r_ch.r32(), 0x20);
        ra.bind(rm_lc);
        emit_hash_step(r_hash.r32(), r_ch.r32());
        emit_step_ptr(r_ptr, 2);
        emit_dec32(r_cnt.r32());
        ra.jnz(rm_hl);

        for (uint32_t dh : dll_hashes) {
            if ((ent8_rand32() & 1u) == 0u) {
                ra.cmp(r_hash.r32(), static_cast<int32_t>(dh));
            } else {
                emit_imm32_eq(r_tmp.r32(), dh);
                ra.cmp(r_hash.r32(), r_tmp.r32());
            }
            ra.je(rm_match);
        }

        ra.bind(rm_next);
        ra.mov(r_mod, x86::qword_ptr(r_mod));
        ra.jmp(rm_lp);

        ra.bind(rm_match);
        emit_noise();
        emit_mov_q(r_base, r_mod, 0x20u);
        emit_is_zero64(r_base);
        ra.jz(rm_next);
        emit_mov_d(r_exp.r32(), r_base, 0x3Cu);
        ra.add(r_exp, r_base);
        emit_mov_d(r_exp.r32(), r_exp, 0x88u);
        emit_is_zero32(r_exp.r32());
        ra.jz(rm_next);
        ra.add(r_exp, r_base);
        emit_mov_d(r_cnt.r32(), r_exp, 0x18u);
        emit_mov_d(r_tmp.r32(), r_exp, 0x20u);
        ra.lea(r_tmp, x86::qword_ptr(r_tmp, r_base));

        ra.bind(loop_n);
        emit_is_zero32(r_cnt.r32());
        ra.jz(rm_next);
        emit_dec32(r_cnt.r32());
        // Recompute AddressOfNames base inside loop only on r_ptr? No, cache in r_tmp!
        // Note: reload r_ptr = r_base + AddressOfNames[r_cnt] using r_exp.
        emit_mov_d(r_ptr.r32(), r_exp, 0x20u);
        ra.add(r_ptr, r_base);
        ra.mov(r_ptr.r32(), x86::dword_ptr(r_ptr, r_cnt, 2));
        ra.add(r_ptr, r_base);
        emit_imm32_eq(r_hash.r32(), seal_hash_basis);

        ra.bind(hash_l);
        ra.movzx(r_ch.r32(), x86::byte_ptr(r_ptr));
        emit_is_zero32(r_ch.r32());
        ra.jz(hash_done);
        emit_hash_step(r_hash.r32(), r_ch.r32());
        emit_step_ptr(r_ptr, 1);
        ra.jmp(hash_l);

        ra.bind(hash_done);
        ra.cmp(r_hash.r32(), r_tgt.r32());
        ra.jne(loop_n);

        emit_mov_d(r_ptr.r32(), r_exp, 0x24u);
        ra.add(r_ptr, r_base);
        ra.movzx(r_cnt.r32(), x86::word_ptr(r_ptr, r_cnt, 1));
        emit_mov_d(r_ptr.r32(), r_exp, 0x1Cu);
        ra.add(r_ptr, r_base);
        ra.mov(r_ch.r32(), x86::dword_ptr(r_ptr, r_cnt, 2));
        emit_is_zero32(r_ch.r32());
        ra.jz(rm_next);

        if (skip_forwarders) {
            emit_mov_d(r_ptr.r32(), r_base, 0x3Cu);
            ra.add(r_ptr, r_base);
            emit_mov_d(r_hash.r32(), r_ptr, 0x88u);
            emit_mov_d(r_ptr.r32(), r_ptr, 0x8Cu);
            ra.mov(r_cnt.r32(), r_ch.r32());
            ra.sub(r_cnt.r32(), r_hash.r32());
            ra.cmp(r_cnt.r32(), r_ptr.r32());
            ra.jb(rm_next);
        }

        if (r_ch.id() == x86::rax.id()) {
            ra.add(x86::rax, r_base);
        } else {
            ra.lea(x86::rax, x86::qword_ptr(r_base, r_ch));
        }
        emit_restore();
        ra.ret();

        ra.bind(not_found);
        emit_zero32(x86::eax);
        emit_restore();
        ra.ret();
    }

    vector<uint8_t> emit_peb_export_resolver(asmjit::JitRuntime& rt, uint32_t seal_hash_basis, uint32_t seal_hash_prime,
                                             uint8_t seal_hash_rot, uint32_t h_k32, uint32_t h_kb, uint32_t h_nt,
                                             uint32_t h_ws2) {
        asmjit::CodeHolder rch;
        rch.init(rt.environment());
        asmjit::x86::Assembler ra(&rch);
        emit_peb_resolver_asm(ra, seal_hash_basis, seal_hash_prime, seal_hash_rot, h_k32, h_kb, h_nt, h_ws2, true);
        const uint8_t* rb = rch.textSection()->buffer().data();
        const size_t rsz = rch.textSection()->buffer().size();
        return vector<uint8_t>(rb, rb + rsz);
    }

} // namespace ent8_stub
