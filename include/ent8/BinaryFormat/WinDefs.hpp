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

#pragma once
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <windows.h>
#include <cstdint>
#else
#include <cstddef>
#include <cstdint>
#include <cstring>

using BYTE = uint8_t;
using UCHAR = uint8_t;
using PUCHAR = uint8_t*;
using CHAR = char;
using WCHAR = char16_t;
using WORD = uint16_t;
using USHORT = uint16_t;
using DWORD = uint32_t;
using ULONG = uint32_t;
using UINT = uint32_t;
using LONG = int32_t;
using ULONGLONG = uint64_t;
using LONGLONG = int64_t;
using DWORD64 = uint64_t;
using ULONG_PTR = uintptr_t;
using LONG_PTR = intptr_t;
using SIZE_T = size_t;
using BOOL = int;
using BOOLEAN = uint8_t;
using PVOID = void*;
using LPSTR = char*;
using LPCSTR = const char*;
using PBYTE = uint8_t*;
using PDWORD = uint32_t*;

#ifndef TRUE
#define TRUE 1
#endif
#ifndef FALSE
#define FALSE 0
#endif

static constexpr WORD IMAGE_DOS_SIGNATURE = 0x5A4D;
static constexpr DWORD IMAGE_NT_SIGNATURE = 0x00004550;
static constexpr WORD IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x010B;
static constexpr WORD IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020B;
static constexpr size_t IMAGE_SIZEOF_SHORT_NAME = 8;
static constexpr size_t IMAGE_NUMBEROF_DIRECTORY_ENTRIES = 16;

static constexpr WORD IMAGE_FILE_MACHINE_I386 = 0x014C;
static constexpr WORD IMAGE_FILE_MACHINE_AMD64 = 0x8664;
static constexpr WORD IMAGE_FILE_EXECUTABLE_IMAGE = 0x0002;
static constexpr WORD IMAGE_FILE_SYSTEM = 0x1000;
static constexpr WORD IMAGE_FILE_DLL = 0x2000;
static constexpr WORD IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020;
static constexpr WORD IMAGE_FILE_RELOCS_STRIPPED = 0x0001;

static constexpr WORD IMAGE_SUBSYSTEM_NATIVE = 1;
static constexpr WORD IMAGE_SUBSYSTEM_WINDOWS_GUI = 2;
static constexpr WORD IMAGE_SUBSYSTEM_WINDOWS_CUI = 3;

static constexpr WORD IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040;
static constexpr WORD IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000;

static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_EXPORT = 0;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_IMPORT = 1;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_RESOURCE = 2;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_EXCEPTION = 3;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_SECURITY = 4;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_BASERELOC = 5;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_DEBUG = 6;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_TLS = 9;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = 10;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT = 11;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_IAT = 12;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = 13;
static constexpr uint32_t IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR = 14;

static constexpr DWORD IMAGE_SCN_CNT_CODE = 0x00000020;
static constexpr DWORD IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040;
static constexpr DWORD IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080;
static constexpr DWORD IMAGE_SCN_MEM_DISCARDABLE = 0x02000000;
static constexpr DWORD IMAGE_SCN_MEM_EXECUTE = 0x20000000;
static constexpr DWORD IMAGE_SCN_MEM_READ = 0x40000000;
static constexpr DWORD IMAGE_SCN_MEM_WRITE = 0x80000000;

static constexpr uint16_t IMAGE_REL_BASED_ABSOLUTE = 0;
static constexpr uint16_t IMAGE_REL_BASED_HIGHLOW = 3;
static constexpr uint16_t IMAGE_REL_BASED_DIR64 = 10;

static constexpr DWORD IMAGE_DEBUG_TYPE_CODEVIEW = 2;
static constexpr DWORD IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS = 20;
static constexpr DWORD IMAGE_DLLCHARACTERISTICS_EX_CET_COMPAT = 0x0001;
static constexpr DWORD IMAGE_GUARD_CF_INSTRUMENTED = 0x00000100;
static constexpr ULONGLONG IMAGE_ORDINAL_FLAG64 = 0x8000000000000000ULL;
static constexpr DWORD IMAGE_ORDINAL_FLAG32 = 0x80000000u;

static constexpr DWORD CONTEXT_DEBUG_REGISTERS = 0x00100010u;

#pragma pack(push, 1)

struct IMAGE_DOS_HEADER {
    WORD e_magic;
    WORD e_cblp;
    WORD e_cp;
    WORD e_crlc;
    WORD e_cparhdr;
    WORD e_minalloc;
    WORD e_maxalloc;
    WORD e_ss;
    WORD e_sp;
    WORD e_csum;
    WORD e_ip;
    WORD e_cs;
    WORD e_lfarlc;
    WORD e_ovno;
    WORD e_res[4];
    WORD e_oemid;
    WORD e_oeminfo;
    WORD e_res2[10];
    LONG e_lfanew;
};

using PIMAGE_DOS_HEADER = IMAGE_DOS_HEADER*;

struct IMAGE_FILE_HEADER {
    WORD Machine;
    WORD NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD SizeOfOptionalHeader;
    WORD Characteristics;
};

using PIMAGE_FILE_HEADER = IMAGE_FILE_HEADER*;

struct IMAGE_DATA_DIRECTORY {
    DWORD VirtualAddress;
    DWORD Size;
};

using PIMAGE_DATA_DIRECTORY = IMAGE_DATA_DIRECTORY*;

struct IMAGE_OPTIONAL_HEADER32 {
    WORD Magic;
    BYTE MajorLinkerVersion;
    BYTE MinorLinkerVersion;
    DWORD SizeOfCode;
    DWORD SizeOfInitializedData;
    DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint;
    DWORD BaseOfCode;
    DWORD BaseOfData;
    DWORD ImageBase;
    DWORD SectionAlignment;
    DWORD FileAlignment;
    WORD MajorOperatingSystemVersion;
    WORD MinorOperatingSystemVersion;
    WORD MajorImageVersion;
    WORD MinorImageVersion;
    WORD MajorSubsystemVersion;
    WORD MinorSubsystemVersion;
    DWORD Win32VersionValue;
    DWORD SizeOfImage;
    DWORD SizeOfHeaders;
    DWORD CheckSum;
    WORD Subsystem;
    WORD DllCharacteristics;
    DWORD SizeOfStackReserve;
    DWORD SizeOfStackCommit;
    DWORD SizeOfHeapReserve;
    DWORD SizeOfHeapCommit;
    DWORD LoaderFlags;
    DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
};

using PIMAGE_OPTIONAL_HEADER32 = IMAGE_OPTIONAL_HEADER32*;

struct IMAGE_OPTIONAL_HEADER64 {
    WORD Magic;
    BYTE MajorLinkerVersion;
    BYTE MinorLinkerVersion;
    DWORD SizeOfCode;
    DWORD SizeOfInitializedData;
    DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint;
    DWORD BaseOfCode;
    ULONGLONG ImageBase;
    DWORD SectionAlignment;
    DWORD FileAlignment;
    WORD MajorOperatingSystemVersion;
    WORD MinorOperatingSystemVersion;
    WORD MajorImageVersion;
    WORD MinorImageVersion;
    WORD MajorSubsystemVersion;
    WORD MinorSubsystemVersion;
    DWORD Win32VersionValue;
    DWORD SizeOfImage;
    DWORD SizeOfHeaders;
    DWORD CheckSum;
    WORD Subsystem;
    WORD DllCharacteristics;
    ULONGLONG SizeOfStackReserve;
    ULONGLONG SizeOfStackCommit;
    ULONGLONG SizeOfHeapReserve;
    ULONGLONG SizeOfHeapCommit;
    DWORD LoaderFlags;
    DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
};

using PIMAGE_OPTIONAL_HEADER64 = IMAGE_OPTIONAL_HEADER64*;

struct IMAGE_NT_HEADERS32 {
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER32 OptionalHeader;
};

using PIMAGE_NT_HEADERS32 = IMAGE_NT_HEADERS32*;

struct IMAGE_NT_HEADERS64 {
    DWORD Signature;
    IMAGE_FILE_HEADER FileHeader;
    IMAGE_OPTIONAL_HEADER64 OptionalHeader;
};

using PIMAGE_NT_HEADERS64 = IMAGE_NT_HEADERS64*;

struct IMAGE_SECTION_HEADER {
    BYTE Name[IMAGE_SIZEOF_SHORT_NAME];

    union {
        DWORD PhysicalAddress;
        DWORD VirtualSize;
    } Misc;

    DWORD VirtualAddress;
    DWORD SizeOfRawData;
    DWORD PointerToRawData;
    DWORD PointerToRelocations;
    DWORD PointerToLinenumbers;
    WORD NumberOfRelocations;
    WORD NumberOfLinenumbers;
    DWORD Characteristics;
};

using PIMAGE_SECTION_HEADER = IMAGE_SECTION_HEADER*;

struct IMAGE_IMPORT_DESCRIPTOR {
    union {
        DWORD Characteristics;
        DWORD OriginalFirstThunk;
    };

    DWORD TimeDateStamp;
    DWORD ForwarderChain;
    DWORD Name;
    DWORD FirstThunk;
};

using PIMAGE_IMPORT_DESCRIPTOR = IMAGE_IMPORT_DESCRIPTOR*;

struct IMAGE_THUNK_DATA64 {
    union {
        ULONGLONG ForwarderString;
        ULONGLONG Function;
        ULONGLONG Ordinal;
        ULONGLONG AddressOfData;
    } u1;
};

using PIMAGE_THUNK_DATA64 = IMAGE_THUNK_DATA64*;

struct IMAGE_THUNK_DATA32 {
    union {
        DWORD ForwarderString;
        DWORD Function;
        DWORD Ordinal;
        DWORD AddressOfData;
    } u1;
};

using PIMAGE_THUNK_DATA32 = IMAGE_THUNK_DATA32*;

struct IMAGE_IMPORT_BY_NAME {
    WORD Hint;
    CHAR Name[1];
};

using PIMAGE_IMPORT_BY_NAME = IMAGE_IMPORT_BY_NAME*;

struct IMAGE_EXPORT_DIRECTORY {
    DWORD Characteristics;
    DWORD TimeDateStamp;
    WORD MajorVersion;
    WORD MinorVersion;
    DWORD Name;
    DWORD Base;
    DWORD NumberOfFunctions;
    DWORD NumberOfNames;
    DWORD AddressOfFunctions;
    DWORD AddressOfNames;
    DWORD AddressOfNameOrdinals;
};

using PIMAGE_EXPORT_DIRECTORY = IMAGE_EXPORT_DIRECTORY*;

struct IMAGE_BASE_RELOCATION {
    DWORD VirtualAddress;
    DWORD SizeOfBlock;
};

using PIMAGE_BASE_RELOCATION = IMAGE_BASE_RELOCATION*;

struct IMAGE_DEBUG_DIRECTORY {
    DWORD Characteristics;
    DWORD TimeDateStamp;
    WORD MajorVersion;
    WORD MinorVersion;
    DWORD Type;
    DWORD SizeOfData;
    DWORD AddressOfRawData;
    DWORD PointerToRawData;
};

using PIMAGE_DEBUG_DIRECTORY = IMAGE_DEBUG_DIRECTORY*;

struct IMAGE_TLS_DIRECTORY64 {
    ULONGLONG StartAddressOfRawData;
    ULONGLONG EndAddressOfRawData;
    ULONGLONG AddressOfIndex;
    ULONGLONG AddressOfCallBacks;
    DWORD SizeOfZeroFill;
    DWORD Characteristics;
};

using PIMAGE_TLS_DIRECTORY64 = IMAGE_TLS_DIRECTORY64*;

struct IMAGE_TLS_DIRECTORY32 {
    DWORD StartAddressOfRawData;
    DWORD EndAddressOfRawData;
    DWORD AddressOfIndex;
    DWORD AddressOfCallBacks;
    DWORD SizeOfZeroFill;
    DWORD Characteristics;
};

using PIMAGE_TLS_DIRECTORY32 = IMAGE_TLS_DIRECTORY32*;

struct RUNTIME_FUNCTION {
    DWORD BeginAddress;
    DWORD EndAddress;
    DWORD UnwindData;
};

using PRUNTIME_FUNCTION = RUNTIME_FUNCTION*;

struct IMAGE_LOAD_CONFIG_CODE_INTEGRITY {
    WORD Flags;
    WORD Catalog;
    DWORD CatalogOffset;
    DWORD Reserved;
};

struct IMAGE_LOAD_CONFIG_DIRECTORY64 {
    DWORD Size;
    DWORD TimeDateStamp;
    WORD MajorVersion;
    WORD MinorVersion;
    DWORD GlobalFlagsClear;
    DWORD GlobalFlagsSet;
    DWORD CriticalSectionDefaultTimeout;
    ULONGLONG DeCommitFreeBlockThreshold;
    ULONGLONG DeCommitTotalFreeThreshold;
    ULONGLONG LockPrefixTable;
    ULONGLONG MaximumAllocationSize;
    ULONGLONG VirtualMemoryThreshold;
    ULONGLONG ProcessAffinityMask;
    DWORD ProcessHeapFlags;
    WORD CSDVersion;
    WORD DependentLoadFlags;
    ULONGLONG EditList;
    ULONGLONG SecurityCookie;
    ULONGLONG SEHandlerTable;
    ULONGLONG SEHandlerCount;
    ULONGLONG GuardCFCheckFunctionPointer;
    ULONGLONG GuardCFDispatchFunctionPointer;
    ULONGLONG GuardCFFunctionTable;
    ULONGLONG GuardCFFunctionCount;
    DWORD GuardFlags;
    IMAGE_LOAD_CONFIG_CODE_INTEGRITY CodeIntegrity;
    ULONGLONG GuardAddressTakenIatEntryTable;
    ULONGLONG GuardAddressTakenIatEntryCount;
    ULONGLONG GuardLongJumpTargetTable;
    ULONGLONG GuardLongJumpTargetCount;
    ULONGLONG DynamicValueRelocTable;
    ULONGLONG CHPEMetadataPointer;
    ULONGLONG GuardRFFailureRoutine;
    ULONGLONG GuardRFFailureRoutineFunctionPointer;
    DWORD DynamicValueRelocTableOffset;
    WORD DynamicValueRelocTableSection;
    WORD Reserved2;
    ULONGLONG GuardRFVerifyStackPointerFunctionPointer;
    DWORD HotPatchTableOffset;
    DWORD Reserved3;
    ULONGLONG EnclaveConfigurationPointer;
    ULONGLONG VolatileMetadataPointer;
    ULONGLONG GuardEHContinuationTable;
    ULONGLONG GuardEHContinuationCount;
    ULONGLONG GuardXFGCheckFunctionPointer;
    ULONGLONG GuardXFGDispatchFunctionPointer;
    ULONGLONG GuardXFGTableDispatchFunctionPointer;
    ULONGLONG CastGuardOsDeterminedFailureMode;
    ULONGLONG GuardMemcpyFunctionPointer;
};

struct IMAGE_SYMBOL {
    union {
        BYTE ShortName[8];

        struct {
            DWORD Short;
            DWORD Long;
        } Name;

        DWORD LongName[2];
    } N;

    DWORD Value;
    int16_t SectionNumber;
    WORD Type;
    BYTE StorageClass;
    BYTE NumberOfAuxSymbols;
};

#pragma pack(pop)

// Windows x64 CONTEXT subset matching the exact offsets inspected by the generated PE stub.
struct alignas(16) CONTEXT {
    uint64_t P1Home;
    uint64_t P2Home;
    uint64_t P3Home;
    uint64_t P4Home;
    uint64_t P5Home;
    uint64_t P6Home;
    DWORD ContextFlags;
    DWORD MxCsr;
    WORD SegCs;
    WORD SegDs;
    WORD SegEs;
    WORD SegFs;
    WORD SegGs;
    WORD SegSs;
    DWORD EFlags;
    uint64_t Dr0;
    uint64_t Dr1;
    uint64_t Dr2;
    uint64_t Dr3;
    uint64_t Dr6;
    uint64_t Dr7;
    uint8_t pad[0x460];
};

static_assert(sizeof(IMAGE_DOS_HEADER) == 64, "IMAGE_DOS_HEADER size mismatch");
static_assert(sizeof(IMAGE_FILE_HEADER) == 20, "IMAGE_FILE_HEADER size mismatch");
static_assert(sizeof(IMAGE_OPTIONAL_HEADER32) == 224, "IMAGE_OPTIONAL_HEADER32 size mismatch");
static_assert(sizeof(IMAGE_OPTIONAL_HEADER64) == 240, "IMAGE_OPTIONAL_HEADER64 size mismatch");
static_assert(sizeof(IMAGE_SECTION_HEADER) == 40, "IMAGE_SECTION_HEADER size mismatch");
static_assert(sizeof(IMAGE_IMPORT_DESCRIPTOR) == 20, "IMAGE_IMPORT_DESCRIPTOR size mismatch");
static_assert(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, SecurityCookie) == 0x58, "LC64 SecurityCookie mismatch");
static_assert(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardFlags) == 0x90, "LC64 GuardFlags mismatch");
static_assert(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardMemcpyFunctionPointer) == 0x138,
              "LC64 GuardMemcpyFunctionPointer mismatch");
static_assert(offsetof(CONTEXT, ContextFlags) == 0x30, "CONTEXT::ContextFlags offset mismatch");
static_assert(offsetof(CONTEXT, Dr0) == 0x48, "CONTEXT::Dr0 offset mismatch");
static_assert(offsetof(CONTEXT, Dr3) == 0x60, "CONTEXT::Dr3 offset mismatch");

#ifndef IMAGE_FIRST_SECTION
#define IMAGE_FIRST_SECTION(ntheader)                                                                                  \
    ((PIMAGE_SECTION_HEADER)((ULONG_PTR)(ntheader) + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +                    \
                             ((ntheader)->FileHeader.SizeOfOptionalHeader)))
#endif

static inline uint32_t _rotl(uint32_t v, int s) {
    const unsigned int r = static_cast<unsigned int>(s) & 31u;
    return r ? ((v << r) | (v >> (32u - r))) : v;
}

static inline uint32_t _rotr(uint32_t v, int s) {
    const unsigned int r = static_cast<unsigned int>(s) & 31u;
    return r ? ((v >> r) | (v << (32u - r))) : v;
}

static inline uint64_t _rotl64(uint64_t v, int s) {
    const unsigned int r = static_cast<unsigned int>(s) & 63u;
    return r ? ((v << r) | (v >> (64u - r))) : v;
}

static inline uint64_t _rotr64(uint64_t v, int s) {
    const unsigned int r = static_cast<unsigned int>(s) & 63u;
    return r ? ((v >> r) | (v << (64u - r))) : v;
}

static inline uint64_t __rdtsc() {
#if defined(__x86_64__) || defined(__i386__)
    uint32_t lo = 0, hi = 0;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return (static_cast<uint64_t>(hi) << 32) | lo;
#else
    return 0;
#endif
}

static inline unsigned int __popcnt(unsigned int v) {
    return static_cast<unsigned int>(__builtin_popcount(v));
}

static inline long long _InterlockedExchange64(volatile long long* dst, long long val) {
    return __atomic_exchange_n(dst, val, __ATOMIC_SEQ_CST);
}

static inline long long _InterlockedIncrement64(volatile long long* dst) {
    return __atomic_add_fetch(dst, 1, __ATOMIC_SEQ_CST);
}

static inline long long _InterlockedCompareExchange64(volatile long long* dst, long long exch, long long cmp) {
    __atomic_compare_exchange_n(dst, &cmp, exch, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return cmp;
}

#ifndef _stricmp
#include <strings.h>
#define _stricmp strcasecmp
#endif
#ifndef _strnicmp
#define _strnicmp strncasecmp
#endif
#endif

using namespace std;

#ifndef UNW_FLAG_NHANDLER
static constexpr BYTE UNW_FLAG_NHANDLER = 0x0;
static constexpr BYTE UNW_FLAG_EHANDLER = 0x1;
static constexpr BYTE UNW_FLAG_UHANDLER = 0x2;
static constexpr BYTE UNW_FLAG_CHAININFO = 0x4;
#endif
