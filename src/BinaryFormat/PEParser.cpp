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

#include "ent8/BinaryFormat/PEParser.hpp"
#include "ent8/Support/Ent8Macros.hpp"
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <algorithm>
#include <cstring>
#include <limits>
#ifndef _WIN32
#include <cerrno>
#include <cstdio>
#include <unistd.h>
#endif

using namespace std;

uint32_t PeFile::align_up(uint32_t val, uint32_t alignment) {
    if (alignment == 0)
        return val;
    const uint32_t rem = val % alignment;
    if (rem == 0)
        return val;
    const uint32_t add = alignment - rem;
    if (val > (numeric_limits<uint32_t>::max)() - add)
        throw runtime_error("PeFile: integer overflow in align_up");
    return val + add;
}

PeFile::PeFile(const string& path) : path_(path) {
    const filesystem::path fpath = ent8_path_from_utf8(path);
    if (!filesystem::exists(fpath))
        throw runtime_error("PeFile: path does not exist: " + path);
    ifstream fs(fpath, ios::binary | ios::ate);
    if (!fs)
        throw runtime_error("PeFile: cannot open: " + path);
    const streamoff file_sz = fs.tellg();
    if (file_sz <= 0)
        throw runtime_error("PeFile: empty file: " + path);
    raw_.resize(static_cast<size_t>(file_sz));
    fs.seekg(0, ios::beg);
    if (!fs.read(reinterpret_cast<char*>(raw_.data()), file_sz))
        throw runtime_error("PeFile: read failed: " + path);
    fs.close();
    if (raw_.size() < sizeof(IMAGE_DOS_HEADER))
        throw runtime_error("PeFile: file too small for DOS header");
    auto* dos_raw = reinterpret_cast<PIMAGE_DOS_HEADER>(raw_.data());
    if (dos_raw->e_magic != IMAGE_DOS_SIGNATURE)
        throw runtime_error("PeFile: not a valid PE (bad MZ magic)");
    if (dos_raw->e_lfanew <= 0 || (size_t)dos_raw->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > raw_.size())
        throw runtime_error("PeFile: bad e_lfanew offset");
    auto* nt_sig = reinterpret_cast<DWORD*>(raw_.data() + dos_raw->e_lfanew);
    if (*nt_sig != IMAGE_NT_SIGNATURE)
        throw runtime_error("PeFile: not a valid PE (bad NT signature)");
    auto* fh_raw = reinterpret_cast<PIMAGE_FILE_HEADER>(raw_.data() + dos_raw->e_lfanew + sizeof(DWORD));
    const bool is_amd64 = (fh_raw->Machine == IMAGE_FILE_MACHINE_AMD64);
    const bool is_i386 = (fh_raw->Machine == IMAGE_FILE_MACHINE_I386);
    if (!is_amd64 && !is_i386)
        throw runtime_error("PeFile: only AMD64 (x64) and I386 (x86) binaries are supported");
    if (fh_raw->NumberOfSections == 0)
        throw runtime_error("PeFile: image has no sections");

    const size_t min_nt_sz = is_amd64 ? sizeof(IMAGE_NT_HEADERS64) : sizeof(IMAGE_NT_HEADERS32);
    const size_t min_opt_sz = is_amd64 ? sizeof(IMAGE_OPTIONAL_HEADER64) : sizeof(IMAGE_OPTIONAL_HEADER32);
    if (fh_raw->SizeOfOptionalHeader < min_opt_sz)
        throw runtime_error("PeFile: optional header too small");
    if ((size_t)dos_raw->e_lfanew + min_nt_sz > raw_.size())
        throw runtime_error("PeFile: NT headers out of bounds");

    const size_t opt_hdr_off = (size_t)dos_raw->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    const size_t opt_hdr_end = opt_hdr_off + fh_raw->SizeOfOptionalHeader;
    if (opt_hdr_end > raw_.size() || opt_hdr_end < opt_hdr_off)
        throw runtime_error("PeFile: optional header out of bounds");
    const size_t sec_table_off = opt_hdr_end;
    const size_t sec_table_bytes = (size_t)fh_raw->NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    const size_t sec_table_end = sec_table_off + sec_table_bytes;
    if (sec_table_end > raw_.size() || sec_table_end < sec_table_off)
        throw runtime_error("PeFile: section table out of bounds");

    uint32_t image_size = 0;
    uint32_t hdr_bytes = 0;
    uint32_t n_data_dirs = 0;
    IMAGE_DATA_DIRECTORY dbg_dir{};
    PIMAGE_SECTION_HEADER first_sec = nullptr;
    if (is_amd64) {
        auto* nt64 = reinterpret_cast<PIMAGE_NT_HEADERS64>(raw_.data() + dos_raw->e_lfanew);
        if (nt64->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
            throw runtime_error("PeFile: bad PE32+ optional header magic");
        image_size = nt64->OptionalHeader.SizeOfImage;
        hdr_bytes = nt64->OptionalHeader.SizeOfHeaders;
        n_data_dirs = nt64->OptionalHeader.NumberOfRvaAndSizes;
        if (n_data_dirs > IMAGE_DIRECTORY_ENTRY_DEBUG)
            dbg_dir = nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
        first_sec = IMAGE_FIRST_SECTION(nt64);
    } else {
        auto* nt32_raw = reinterpret_cast<PIMAGE_NT_HEADERS32>(raw_.data() + dos_raw->e_lfanew);
        if (nt32_raw->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
            throw runtime_error("PeFile: bad PE32 optional header magic");
        image_size = nt32_raw->OptionalHeader.SizeOfImage;
        hdr_bytes = nt32_raw->OptionalHeader.SizeOfHeaders;
        n_data_dirs = nt32_raw->OptionalHeader.NumberOfRvaAndSizes;
        if (n_data_dirs > IMAGE_DIRECTORY_ENTRY_DEBUG)
            dbg_dir = nt32_raw->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
        first_sec = IMAGE_FIRST_SECTION(nt32_raw);
    }

    constexpr uint32_t kMaxInputImageSize = 512u * 1024u * 1024u;
    if (n_data_dirs > IMAGE_NUMBEROF_DIRECTORY_ENTRIES)
        throw runtime_error("PeFile: too many data directories");
    if (image_size == 0 || image_size > kMaxInputImageSize)
        throw runtime_error("PeFile: invalid or oversized SizeOfImage");
    if (hdr_bytes < sec_table_end || hdr_bytes > raw_.size() || hdr_bytes > image_size)
        throw runtime_error("PeFile: SizeOfHeaders does not cover PE headers");
    buf_.assign(image_size, 0);
    memcpy(buf_.data(), raw_.data(), hdr_bytes);
    for (int i = 0; i < fh_raw->NumberOfSections; ++i) {
        auto& s = first_sec[i];
        if ((s.Misc.VirtualSize != 0 || s.SizeOfRawData != 0) && s.VirtualAddress < hdr_bytes)
            throw runtime_error("PeFile: section overlaps PE headers");
        if (s.SizeOfRawData == 0)
            continue;
        const uint64_t raw_end = (uint64_t)s.PointerToRawData + (uint64_t)s.SizeOfRawData;
        const uint64_t va_end = (uint64_t)s.VirtualAddress + (uint64_t)s.SizeOfRawData;
        if (s.PointerToRawData == 0 || raw_end > raw_.size() || va_end > image_size)
            throw runtime_error("PeFile: section data out of bounds");
        memcpy(buf_.data() + s.VirtualAddress, raw_.data() + s.PointerToRawData, s.SizeOfRawData);
    }

    // Extract CodeView PDB path before discarding the on-disk raw buffer.
    if (n_data_dirs > IMAGE_DIRECTORY_ENTRY_DEBUG) {
        if (dbg_dir.VirtualAddress && dbg_dir.Size >= sizeof(IMAGE_DEBUG_DIRECTORY) &&
            (size_t)dbg_dir.VirtualAddress + dbg_dir.Size <= buf_.size()) {
            const size_t cnt = dbg_dir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
            const auto* dirs = reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(buf_.data() + dbg_dir.VirtualAddress);
            for (size_t i = 0; i < cnt; ++i) {
                if (dirs[i].Type == 20u && dirs[i].SizeOfData >= sizeof(uint32_t) && dirs[i].PointerToRawData != 0 &&
                    (size_t)dirs[i].PointerToRawData + sizeof(uint32_t) <= raw_.size()) {
                    uint32_t ex_chars = 0;
                    memcpy(&ex_chars, raw_.data() + dirs[i].PointerToRawData, sizeof(ex_chars));
                    if ((ex_chars & 0x0001u) != 0u)
                        cet_compat_ = true;
                    continue;
                }
                if (dirs[i].Type != IMAGE_DEBUG_TYPE_CODEVIEW || dirs[i].PointerToRawData == 0)
                    continue;
                constexpr size_t kCvPathOff =
                    sizeof(uint32_t) + 16u + sizeof(uint32_t); // CvSignature + Signature(16) + Age
                if (dirs[i].SizeOfData <= kCvPathOff ||
                    (size_t)dirs[i].PointerToRawData + dirs[i].SizeOfData > raw_.size())
                    continue;
                const char* pname = reinterpret_cast<const char*>(raw_.data() + dirs[i].PointerToRawData + kCvPathOff);
                const size_t max_len = dirs[i].SizeOfData - kCvPathOff;
                const size_t slen = strnlen(pname, max_len);
                if (slen > 0 && pdb_hint_.empty())
                    pdb_hint_.assign(pname, slen);
            }
        }
    }

    // Strip trailing unreferenced discardable COFF long-name debug sections (e.g. DWARF /4, /19, ...).
    {
        auto* fh_buf = reinterpret_cast<PIMAGE_FILE_HEADER>(buf_.data() + dos_raw->e_lfanew + sizeof(DWORD));
        const uint16_t subsys =
            is_amd64 ? reinterpret_cast<PIMAGE_NT_HEADERS64>(buf_.data() + dos_raw->e_lfanew)->OptionalHeader.Subsystem
                     : reinterpret_cast<PIMAGE_NT_HEADERS32>(buf_.data() + dos_raw->e_lfanew)->OptionalHeader.Subsystem;
        const uint32_t sec_align = is_amd64 ? reinterpret_cast<PIMAGE_NT_HEADERS64>(buf_.data() + dos_raw->e_lfanew)
                                                  ->OptionalHeader.SectionAlignment
                                            : reinterpret_cast<PIMAGE_NT_HEADERS32>(buf_.data() + dos_raw->e_lfanew)
                                                  ->OptionalHeader.SectionAlignment;
        const uint32_t ep_in = is_amd64 ? reinterpret_cast<PIMAGE_NT_HEADERS64>(buf_.data() + dos_raw->e_lfanew)
                                              ->OptionalHeader.AddressOfEntryPoint
                                        : reinterpret_cast<PIMAGE_NT_HEADERS32>(buf_.data() + dos_raw->e_lfanew)
                                              ->OptionalHeader.AddressOfEntryPoint;
        if (subsys != IMAGE_SUBSYSTEM_NATIVE && sec_align > 0u) {
            auto* sh_buf =
                reinterpret_cast<PIMAGE_SECTION_HEADER>(buf_.data() + dos_raw->e_lfanew + sizeof(DWORD) +
                                                        sizeof(IMAGE_FILE_HEADER) + fh_buf->SizeOfOptionalHeader);
            auto overlaps_any_dir = [&](uint64_t s, uint64_t e) -> bool {
                const uint32_t nd = min<uint32_t>(n_data_dirs, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
                for (uint32_t di = 0; di < nd; ++di) {
                    const auto dd = is_amd64 ? reinterpret_cast<PIMAGE_NT_HEADERS64>(buf_.data() + dos_raw->e_lfanew)
                                                   ->OptionalHeader.DataDirectory[di]
                                             : reinterpret_cast<PIMAGE_NT_HEADERS32>(buf_.data() + dos_raw->e_lfanew)
                                                   ->OptionalHeader.DataDirectory[di];
                    if (dd.VirtualAddress && dd.Size && s < static_cast<uint64_t>(dd.VirtualAddress) + dd.Size &&
                        e > static_cast<uint64_t>(dd.VirtualAddress))
                        return true;
                }
                return false;
            };
            bool stripped_any = false;
            while (fh_buf->NumberOfSections > 1) {
                const size_t idx = fh_buf->NumberOfSections - 1;
                auto& s = sh_buf[idx];
                bool is_coff_long = (s.Name[0] == '/' && s.Name[1] >= '0' && s.Name[1] <= '9');
                for (size_t k = 2; is_coff_long && k < 8 && s.Name[k] != '\0'; ++k)
                    is_coff_long = (s.Name[k] >= '0' && s.Name[k] <= '9');
                const bool discardable_ro = (s.Characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0u &&
                                            (s.Characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)) == 0u;
                const uint64_t s_start = s.VirtualAddress;
                const uint64_t s_span = max<uint32_t>(s.Misc.VirtualSize, s.SizeOfRawData);
                const uint64_t s_end = s_start + s_span;
                const bool has_ep = (ep_in >= s_start && ep_in < s_end);
                if (!is_coff_long || !discardable_ro || has_ep || overlaps_any_dir(s_start, s_end))
                    break;
                memset(&s, 0, sizeof(IMAGE_SECTION_HEADER));
                --fh_buf->NumberOfSections;
                stripped_any = true;
            }
            if (stripped_any) {
                const auto& last = sh_buf[fh_buf->NumberOfSections - 1];
                const uint64_t raw_end = static_cast<uint64_t>(last.VirtualAddress) +
                                         max<uint32_t>(last.Misc.VirtualSize, last.SizeOfRawData);
                const uint64_t aligned = (raw_end + sec_align - 1u) & ~(static_cast<uint64_t>(sec_align) - 1u);
                if (aligned >= hdr_bytes && aligned <= buf_.size()) {
                    buf_.resize(static_cast<size_t>(aligned));
                    if (is_amd64)
                        reinterpret_cast<PIMAGE_NT_HEADERS64>(buf_.data() + dos_raw->e_lfanew)
                            ->OptionalHeader.SizeOfImage = static_cast<uint32_t>(aligned);
                    else
                        reinterpret_cast<PIMAGE_NT_HEADERS32>(buf_.data() + dos_raw->e_lfanew)
                            ->OptionalHeader.SizeOfImage = static_cast<uint32_t>(aligned);
                }
                fh_buf->PointerToSymbolTable = 0;
                fh_buf->NumberOfSymbols = 0;
            }
        }
    }

    release_raw();
    detect_arch();
    detect_type();
}

void PeFile::detect_arch() {
    switch (file_hdr()->Machine) {
    case IMAGE_FILE_MACHINE_AMD64:
        arch_ = PeArch::X64;
        break;
    case IMAGE_FILE_MACHINE_I386:
        arch_ = PeArch::X86;
        break;
    default:
        arch_ = PeArch::UNKNOWN;
    }
}

void PeFile::detect_type() {
    uint16_t chars = file_hdr()->Characteristics;
    uint16_t sub = subsystem();
    if (chars & IMAGE_FILE_DLL) {
        type_ = PeType::DLL;
    } else if ((chars & IMAGE_FILE_SYSTEM) || sub == IMAGE_SUBSYSTEM_NATIVE) {
        type_ = PeType::SYS;
    } else if (chars & IMAGE_FILE_EXECUTABLE_IMAGE) {
        type_ = PeType::EXE;
    } else {
        type_ = PeType::UNKNOWN;
    }
}

vector<uint8_t>* PeFile::buffer() {
    return &buf_;
}

void PeFile::release_raw() {
    vector<uint8_t>().swap(raw_);
}

string PeFile::path() const {
    return path_;
}

const string& PeFile::pdb_hint() const {
    return pdb_hint_;
}

bool PeFile::cet_compat() const {
    return cet_compat_;
}

bool PeFile::has_authenticode() const {
    if (buf_.size() < sizeof(IMAGE_DOS_HEADER))
        return false;
    auto* dos_h = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf_.data());
    if (dos_h->e_lfanew <= 0)
        return false;
    if (arch_ == PeArch::X64) {
        auto* nt_h = reinterpret_cast<const IMAGE_NT_HEADERS64*>(buf_.data() + dos_h->e_lfanew);
        return nt_h->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_SECURITY &&
               nt_h->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size > 0;
    }
    if (arch_ == PeArch::X86) {
        auto* nt_h = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf_.data() + dos_h->e_lfanew);
        return nt_h->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_SECURITY &&
               nt_h->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size > 0;
    }
    return false;
}

bool PeFile::has_cfg() const {
    if (buf_.size() < sizeof(IMAGE_DOS_HEADER))
        return false;
    auto* dos_h = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf_.data());
    if (dos_h->e_lfanew <= 0)
        return false;
    if (arch_ == PeArch::X64) {
        auto* nt_h = reinterpret_cast<const IMAGE_NT_HEADERS64*>(buf_.data() + dos_h->e_lfanew);
        return (nt_h->OptionalHeader.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;
    }
    if (arch_ == PeArch::X86) {
        auto* nt_h = reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf_.data() + dos_h->e_lfanew);
        return (nt_h->OptionalHeader.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;
    }
    return false;
}

bool PeFile::is_already_protected() const {
    if (buf_.size() < sizeof(IMAGE_DOS_HEADER))
        return false;
    auto* dos_h = reinterpret_cast<const IMAGE_DOS_HEADER*>(buf_.data());
    if (dos_h->e_lfanew <= 0 ||
        static_cast<size_t>(dos_h->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > buf_.size())
        return false;
    auto* fh = reinterpret_cast<const IMAGE_FILE_HEADER*>(buf_.data() + dos_h->e_lfanew + sizeof(DWORD));
    if (fh->NumberOfSections < 4)
        return false;
    const auto* sh = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        reinterpret_cast<const uint8_t*>(fh) + sizeof(IMAGE_FILE_HEADER) + fh->SizeOfOptionalHeader);
    const size_t nsec = fh->NumberOfSections;
    const uint8_t* sh_end = reinterpret_cast<const uint8_t*>(sh + nsec);
    if (sh_end > buf_.data() + buf_.size())
        return false;
    const auto& keys_sec = sh[nsec - 3];
    const auto& stub_sec = sh[nsec - 2];
    const auto& code_sec = sh[nsec - 1];
    const bool chars_match =
        (keys_sec.Characteristics == (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_CNT_INITIALIZED_DATA)) &&
        (stub_sec.Characteristics == (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE)) &&
        (code_sec.Characteristics == (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE));
    if (!chars_match)
        return false;
    if (keys_sec.SizeOfRawData < PE_NDATA_SIZE)
        return false;
    const uint64_t seal_off = static_cast<uint64_t>(keys_sec.VirtualAddress) + PE_NDATA_SEAL_OFFSET;
    if (seal_off + 32u > buf_.size())
        return false;
    uint32_t salt = 0, raw_stub_rva = 0, raw_stub_len = 0, cookie = 0, win_cnt = 0;
    memcpy(&salt, buf_.data() + seal_off + 0u, 4);
    memcpy(&raw_stub_rva, buf_.data() + seal_off + 4u, 4);
    memcpy(&raw_stub_len, buf_.data() + seal_off + 8u, 4);
    memcpy(&cookie, buf_.data() + seal_off + 16u, 4);
    memcpy(&win_cnt, buf_.data() + seal_off + 20u, 4);
    uint32_t stub_rva = raw_stub_rva ^ (salt ^ ENT8_SEAL_DOM_STUB_RVA);
    uint32_t stub_len = raw_stub_len ^ (salt ^ ENT8_SEAL_DOM_STUB_LEN);
    // Support legacy binaries written before stub_rva/stub_len were masked by session_salt.
    if (!(stub_rva >= stub_sec.VirtualAddress && stub_rva < stub_sec.VirtualAddress + 12288u && stub_len > 0u &&
          stub_len <= 12288u)) {
        stub_rva = raw_stub_rva;
        stub_len = raw_stub_len;
    }
    uint32_t ext_win_cnt = 0;
    memcpy(&ext_win_cnt, buf_.data() + static_cast<uint64_t>(keys_sec.VirtualAddress) + PE_NDATA_EXT_SEAL_OFF, 4);
    const uint32_t unmasked = cookie ^ salt;
    // Legacy disarmed cookie kept only so older protected binaries are still refused double-protection.
    constexpr uint32_t kDisarmedCookie = ENT8_TAMPER_COOKIE_OK ^ 0x5A3C96C3u;
    const bool legacy_cookie_ok = (unmasked == kDisarmedCookie || unmasked == ENT8_TAMPER_COOKIE_OK);
    const bool watermarks_match = (strncmp(reinterpret_cast<const char*>(keys_sec.Name), ".ent8", 5) == 0 &&
                                   strncmp(reinterpret_cast<const char*>(stub_sec.Name), ".ent8", 5) == 0 &&
                                   strncmp(reinterpret_cast<const char*>(code_sec.Name), ".ent8", 5) == 0);
    const uint32_t img_ep = is_x86() ? reinterpret_cast<const IMAGE_NT_HEADERS32*>(buf_.data() + dos_h->e_lfanew)
                                           ->OptionalHeader.AddressOfEntryPoint
                                     : reinterpret_cast<const IMAGE_NT_HEADERS64*>(buf_.data() + dos_h->e_lfanew)
                                           ->OptionalHeader.AddressOfEntryPoint;
    bool wins_valid = (win_cnt >= 1u && win_cnt <= 16u && stub_len >= 64u && stub_len <= 12288u && img_ep == stub_rva &&
                       salt != 0u && cookie != 0u && ext_win_cnt <= ENT8_EXT_SEAL_MAX_WINS);
    if (wins_valid) {
        const uint32_t inline_wins = min<uint32_t>(win_cnt, 4u);
        for (uint32_t wi = 0; wi < inline_wins; ++wi) {
            const uint64_t w_off = seal_off + 32u + static_cast<uint64_t>(wi) * 16u;
            if (w_off + 16u > buf_.size()) {
                wins_valid = false;
                break;
            }
            uint32_t wrva = 0, wlen = 0, wflags = 0;
            memcpy(&wrva, buf_.data() + w_off + 0u, 4);
            memcpy(&wlen, buf_.data() + w_off + 4u, 4);
            memcpy(&wflags, buf_.data() + w_off + 12u, 4);
            if (wrva == 0u || wlen == 0u || static_cast<uint64_t>(wrva) + wlen > buf_.size() || wflags > 7u) {
                wins_valid = false;
                break;
            }
        }
    }
    if ((legacy_cookie_ok || wins_valid ||
         (watermarks_match && salt != 0u && cookie != 0u && ext_win_cnt <= ENT8_EXT_SEAL_MAX_WINS)) &&
        stub_rva >= stub_sec.VirtualAddress && stub_rva < stub_sec.VirtualAddress + 12288u && stub_len > 0u &&
        win_cnt > 0u && win_cnt <= 16u) {
        return true;
    }
    return false;
}

void PeFile::reserve_buffer(uint32_t capacity) {
    if (capacity > buf_.capacity())
        buf_.reserve(capacity);
}

PeType PeFile::type() const {
    return type_;
}

PeArch PeFile::arch() const {
    return arch_;
}

PIMAGE_DOS_HEADER PeFile::dos() {
    return reinterpret_cast<PIMAGE_DOS_HEADER>(buf_.data());
}

PIMAGE_NT_HEADERS64 PeFile::nt() {
    return reinterpret_cast<PIMAGE_NT_HEADERS64>(buf_.data() + dos()->e_lfanew);
}

PIMAGE_NT_HEADERS32 PeFile::nt32() {
    return reinterpret_cast<PIMAGE_NT_HEADERS32>(buf_.data() + dos()->e_lfanew);
}

PIMAGE_FILE_HEADER PeFile::file_hdr() {
    return reinterpret_cast<PIMAGE_FILE_HEADER>(buf_.data() + dos()->e_lfanew + sizeof(DWORD));
}

PIMAGE_OPTIONAL_HEADER64 PeFile::opt_hdr() {
    return &nt()->OptionalHeader;
}

PIMAGE_OPTIONAL_HEADER32 PeFile::opt_hdr32() {
    return &nt32()->OptionalHeader;
}

PIMAGE_SECTION_HEADER PeFile::first_section() {
    auto* fh = file_hdr();
    return reinterpret_cast<PIMAGE_SECTION_HEADER>(reinterpret_cast<uint8_t*>(fh) + sizeof(IMAGE_FILE_HEADER) +
                                                   fh->SizeOfOptionalHeader);
}

bool PeFile::is_x64() const {
    return arch_ == PeArch::X64;
}

bool PeFile::is_x86() const {
    return arch_ == PeArch::X86;
}

uint64_t PeFile::image_base() {
    return is_x86() ? (uint64_t)opt_hdr32()->ImageBase : opt_hdr()->ImageBase;
}

uint32_t PeFile::size_of_image() {
    return is_x86() ? opt_hdr32()->SizeOfImage : opt_hdr()->SizeOfImage;
}

void PeFile::set_size_of_image(uint32_t v) {
    if (is_x86())
        opt_hdr32()->SizeOfImage = v;
    else
        opt_hdr()->SizeOfImage = v;
}

uint32_t PeFile::size_of_headers() {
    return is_x86() ? opt_hdr32()->SizeOfHeaders : opt_hdr()->SizeOfHeaders;
}

void PeFile::set_size_of_headers(uint32_t v) {
    if (is_x86())
        opt_hdr32()->SizeOfHeaders = v;
    else
        opt_hdr()->SizeOfHeaders = v;
}

uint32_t PeFile::section_alignment() {
    return is_x86() ? opt_hdr32()->SectionAlignment : opt_hdr()->SectionAlignment;
}

uint32_t PeFile::file_alignment() {
    return is_x86() ? opt_hdr32()->FileAlignment : opt_hdr()->FileAlignment;
}

uint16_t PeFile::subsystem() {
    return is_x86() ? opt_hdr32()->Subsystem : opt_hdr()->Subsystem;
}

uint32_t PeFile::num_data_dirs() {
    return is_x86() ? opt_hdr32()->NumberOfRvaAndSizes : opt_hdr()->NumberOfRvaAndSizes;
}

IMAGE_DATA_DIRECTORY PeFile::data_dir(uint32_t idx) {
    if (idx >= num_data_dirs())
        return IMAGE_DATA_DIRECTORY{};
    return is_x86() ? opt_hdr32()->DataDirectory[idx] : opt_hdr()->DataDirectory[idx];
}

void PeFile::set_data_dir(uint32_t idx, uint32_t rva, uint32_t size) {
    if (idx >= num_data_dirs())
        return;
    if (is_x86()) {
        opt_hdr32()->DataDirectory[idx].VirtualAddress = rva;
        opt_hdr32()->DataDirectory[idx].Size = size;
    } else {
        opt_hdr()->DataDirectory[idx].VirtualAddress = rva;
        opt_hdr()->DataDirectory[idx].Size = size;
    }
}

size_t PeFile::checksum_offset() {
    const size_t base = (size_t)dos()->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    return base +
           (is_x86() ? offsetof(IMAGE_OPTIONAL_HEADER32, CheckSum) : offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum));
}

static int safe_section_count(const vector<uint8_t>& buf, PIMAGE_FILE_HEADER fh) {
    if (!fh || buf.empty())
        return 0;
    const uint8_t* base = buf.data();
    const uint8_t* first = reinterpret_cast<const uint8_t*>(fh) + sizeof(IMAGE_FILE_HEADER) + fh->SizeOfOptionalHeader;
    if (first < base || first > base + buf.size())
        return 0;
    const size_t avail = static_cast<size_t>((base + buf.size()) - first) / sizeof(IMAGE_SECTION_HEADER);
    const size_t decl = fh->NumberOfSections;
    return static_cast<int>(min(avail, decl));
}

PIMAGE_SECTION_HEADER PeFile::section(const string& name) {
    auto* fh = file_hdr();
    auto* first = first_section();
    const int n = safe_section_count(buf_, fh);
    for (int i = 0; i < n; ++i) {
        if (_strnicmp(reinterpret_cast<char*>(first[i].Name), name.c_str(), IMAGE_SIZEOF_SHORT_NAME) == 0)
            return &first[i];
    }
    return nullptr;
}

PIMAGE_SECTION_HEADER PeFile::section_at_rva(uint32_t rva) {
    auto* fh = file_hdr();
    auto* first = first_section();
    const int n = safe_section_count(buf_, fh);
    for (int i = 0; i < n; ++i) {
        const uint64_t va = first[i].VirtualAddress;
        const uint64_t end = va + static_cast<uint64_t>(first[i].Misc.VirtualSize);
        if (static_cast<uint64_t>(rva) >= va && static_cast<uint64_t>(rva) < end)
            return &first[i];
    }
    return nullptr;
}

int PeFile::section_count() {
    return static_cast<int>(file_hdr()->NumberOfSections);
}

uint32_t PeFile::entry_rva() {
    return is_x86() ? opt_hdr32()->AddressOfEntryPoint : opt_hdr()->AddressOfEntryPoint;
}

void PeFile::set_entry_rva(uint32_t rva) {
    if (is_x86())
        opt_hdr32()->AddressOfEntryPoint = rva;
    else
        opt_hdr()->AddressOfEntryPoint = rva;
}

static uint32_t checked_u32_add(uint64_t a, uint64_t b) {
    const uint64_t sum = a + b;
    if (sum < a || sum > (numeric_limits<uint32_t>::max)())
        throw runtime_error("PeFile: integer overflow in section layout");
    return static_cast<uint32_t>(sum);
}

void PeFile::grow_buffer(uint32_t new_size) {
    if (new_size <= (uint32_t)buf_.size())
        return;
    buf_.resize(new_size, 0);
    set_size_of_image(new_size);
}

PIMAGE_SECTION_HEADER PeFile::push_section_header(const string& name, uint32_t virt_addr, uint32_t virt_size,
                                                  uint32_t raw_ptr, uint32_t raw_size, uint32_t chars) {
    if (name.size() > IMAGE_SIZEOF_SHORT_NAME)
        throw runtime_error("PeFile: section name exceeds 8 characters");
    auto* fh = file_hdr();
    auto* first = first_section();
    const int n = fh->NumberOfSections;
    if (n < 0 || n >= 96)
        throw runtime_error("PeFile: section count limit exceeded");
    const size_t first_off = static_cast<size_t>(reinterpret_cast<const uint8_t*>(first) - buf_.data());
    const uint64_t hdr_end64 =
        static_cast<uint64_t>(first_off) + static_cast<uint64_t>(n + 1) * sizeof(IMAGE_SECTION_HEADER);
    uint64_t min_sec_va = buf_.size();
    for (int i = 0; i < n; ++i) {
        if (first[i].VirtualAddress > 0 && first[i].VirtualAddress < min_sec_va)
            min_sec_va = first[i].VirtualAddress;
    }
    if (hdr_end64 > buf_.size() || hdr_end64 > min_sec_va)
        throw runtime_error("PeFile: insufficient header room for new section");
    auto* hdr = &first[n];
    memset(hdr, 0, sizeof(IMAGE_SECTION_HEADER));
    memcpy(hdr->Name, name.c_str(), name.size());
    hdr->Misc.VirtualSize = virt_size;
    hdr->VirtualAddress = virt_addr;
    hdr->SizeOfRawData = raw_size;
    hdr->PointerToRawData = raw_ptr;
    hdr->Characteristics = chars;
    fh->NumberOfSections++;
    const uint32_t min_hdr = align_up(static_cast<uint32_t>(hdr_end64), file_alignment());
    if (min_hdr > size_of_headers() && static_cast<uint64_t>(min_hdr) <= min_sec_va) {
        set_size_of_headers(min_hdr);
    }
    return section(name);
}

PIMAGE_SECTION_HEADER PeFile::append_section(const string& name, uint32_t size, uint32_t chars) {
    uint32_t sec_align = section_alignment();
    uint32_t file_align = file_alignment();
    int n = file_hdr()->NumberOfSections;
    if (n <= 0)
        throw runtime_error("PeFile::append_section: no existing sections");
    auto* last = &first_section()[n - 1];
    uint32_t virt_addr = align_up(checked_u32_add(last->VirtualAddress, last->Misc.VirtualSize), sec_align);
    uint32_t raw_ptr = align_up(checked_u32_add(last->PointerToRawData, last->SizeOfRawData), file_align);
    uint32_t alloc_size = align_up(size, sec_align);
    uint32_t new_image_size = align_up(checked_u32_add(virt_addr, alloc_size), sec_align);
    grow_buffer(new_image_size);
    return push_section_header(name, virt_addr, alloc_size, raw_ptr, alloc_size, chars);
}

PIMAGE_SECTION_HEADER PeFile::compact_section(const string& name, uint32_t size, uint32_t chars) {
    const uint32_t MIN_RAW = PE_MIN_RAW_SIZE;
    uint32_t sec_align = section_alignment();
    uint32_t file_align = file_alignment();
    int n = file_hdr()->NumberOfSections;
    if (n <= 0)
        throw runtime_error("PeFile::compact_section: no existing sections");
    auto* last = &first_section()[n - 1];
    uint32_t virt_addr = align_up(checked_u32_add(last->VirtualAddress, last->Misc.VirtualSize), sec_align);
    uint32_t raw_granule = max(MIN_RAW, file_align);
    uint32_t raw_ptr = align_up(checked_u32_add(last->PointerToRawData, last->SizeOfRawData), raw_granule);
    uint32_t raw_size = align_up(size, MIN_RAW);
    uint32_t virt_size = size;
    uint32_t new_image_size = align_up(checked_u32_add(virt_addr, align_up(virt_size, sec_align)), sec_align);
    grow_buffer(new_image_size);
    return push_section_header(name, virt_addr, virt_size, raw_ptr, raw_size, chars);
}

PIMAGE_SECTION_HEADER PeFile::adjacent_section(const string& name, uint32_t size, uint32_t chars,
                                               PIMAGE_SECTION_HEADER sibling) {
    if (!sibling)
        throw runtime_error("PeFile::adjacent_section: null sibling");
    uint32_t sec_align = section_alignment();
    uint32_t file_align = file_alignment();
    int n = file_hdr()->NumberOfSections;
    if (n <= 0)
        throw runtime_error("PeFile::adjacent_section: no existing sections");
    auto* last = &first_section()[n - 1];
    uint32_t virt_addr = align_up(checked_u32_add(last->VirtualAddress, last->Misc.VirtualSize), sec_align);
    uint32_t raw_ptr = checked_u32_add(sibling->PointerToRawData, sibling->SizeOfRawData);
    uint32_t alloc_size = align_up(size, file_align);
    uint32_t new_image_size = align_up(checked_u32_add(virt_addr, alloc_size), sec_align);
    grow_buffer(new_image_size);
    return push_section_header(name, virt_addr, alloc_size, raw_ptr, alloc_size, chars);
}

void PeFile::save(const string& out_path, PIMAGE_SECTION_HEADER new_section, uint32_t actual_used,
                  uint32_t raw_override) {
    if (!new_section)
        throw runtime_error("PeFile::save: null section header");
    const uint32_t sec_align = section_alignment();
    const uint32_t file_align = file_alignment();
    const uint32_t trimmed = align_up(actual_used, sec_align);
    const uint32_t original = new_section->Misc.VirtualSize;
    uint32_t raw_sz = trimmed;
    if (raw_override > 0u) {
        raw_sz = align_up(raw_override, file_align);
        if (raw_sz > trimmed)
            raw_sz = trimmed;
    }
    new_section->SizeOfRawData = raw_sz;
    new_section->Misc.VirtualSize = trimmed;
    if (original > trimmed) {
        const uint32_t delta = original - trimmed;
        set_size_of_image((size_of_image() > delta) ? (size_of_image() - delta) : size_of_headers());
    }
    if (size_of_image() > buf_.size())
        throw runtime_error("PeFile::save: SizeOfImage exceeds backing image buffer");
    uint32_t bytes_to_write = size_of_image();
    if (raw_override > 0u) {
        uint64_t file_end = size_of_headers();
        auto* first = first_section();
        const int nsec = safe_section_count(buf_, file_hdr());
        for (int i = 0; i < nsec; ++i) {
            if (first[i].SizeOfRawData == 0u)
                continue;
            const uint64_t sec_end =
                static_cast<uint64_t>(first[i].PointerToRawData) + static_cast<uint64_t>(first[i].SizeOfRawData);
            if (sec_end > file_end)
                file_end = sec_end;
        }
        if (file_end > buf_.size())
            throw runtime_error("PeFile::save: packed file extent exceeds backing image buffer");
        bytes_to_write = static_cast<uint32_t>(file_end);
    }
    const filesystem::path out_fpath = ent8_path_from_utf8(out_path);
#ifdef _WIN32
    const filesystem::path tmp_fpath =
        out_fpath.wstring() + L".ent8_tmp_" + to_wstring(GetCurrentProcessId()) + L".tmp";
#else
    const filesystem::path tmp_fpath = out_fpath.string() + ".ent8_tmp_" + to_string(getpid()) + ".tmp";
#endif
    {
        ofstream ofs(tmp_fpath, ios::binary | ios::trunc);
        if (!ofs)
            throw runtime_error("PeFile::save: cannot open temp output: " + out_path);
        vector<char> io_buf(1024u * 1024u);
        ofs.rdbuf()->pubsetbuf(io_buf.data(), (streamsize)io_buf.size());
        if (!ofs.write(reinterpret_cast<char*>(buf_.data()), bytes_to_write) || !ofs.flush()) {
            ofs.close();
            error_code ec;
            filesystem::remove(tmp_fpath, ec);
            throw runtime_error("PeFile::save: write failed");
        }
        ofs.close();
        if (ofs.fail()) {
            error_code ec;
            filesystem::remove(tmp_fpath, ec);
            throw runtime_error("PeFile::save: close failed");
        }
    }
#ifdef _WIN32
    if (!MoveFileExW(tmp_fpath.c_str(), out_fpath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD err = GetLastError();
        error_code ec;
        filesystem::remove(tmp_fpath, ec);
        throw runtime_error("PeFile::save: atomic rename failed (err=" + to_string(err) + ")");
    }
#else
    if (rename(tmp_fpath.c_str(), out_fpath.c_str()) != 0) {
        const int err = errno;
        error_code ec;
        filesystem::remove(tmp_fpath, ec);
        throw runtime_error("PeFile::save: atomic rename failed (errno=" + to_string(err) + ")");
    }
#endif
}
