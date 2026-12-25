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
#include <filesystem>
#include <string>
#include <vector>
#include <utility>
#include <cstdint>
#include "ent8/BinaryFormat/WinDefs.hpp"

using namespace std;

#ifdef _WIN32
inline wstring ent8_utf8_to_wide(const string& s) {
    if (s.empty())
        return {};
    const int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0)
        return {};
    wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

inline string ent8_wide_to_utf8(const wstring& ws) {
    if (ws.empty())
        return {};
    const int needed =
        WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0)
        return {};
    string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.data(), static_cast<int>(ws.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

inline filesystem::path ent8_path_from_utf8(const string& s) {
    return filesystem::path(ent8_utf8_to_wide(s));
}
#else
inline wstring ent8_utf8_to_wide(const string& s) {
    wstring out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const uint8_t b0 = static_cast<uint8_t>(s[i]);
        uint32_t cp = 0xFFFDu;
        if (b0 < 0x80u) {
            cp = b0;
            i += 1;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((b0 & 0x0Fu) << 12) | ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(s[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((b0 & 0x07u) << 18) | ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<uint8_t>(s[i + 2]) & 0x3Fu) << 6) | (static_cast<uint8_t>(s[i + 3]) & 0x3Fu);
            i += 4;
        } else {
            i += 1;
        }
        out.push_back(static_cast<wchar_t>(cp));
    }
    return out;
}

inline string ent8_wide_to_utf8(const wstring& ws) {
    string out;
    out.reserve(ws.size());
    for (wchar_t wc : ws) {
        const uint32_t cp = static_cast<uint32_t>(wc);
        if (cp < 0x80u) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800u) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp < 0x10000u) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0x10FFFFu) {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }
    return out;
}

inline filesystem::path ent8_path_from_utf8(const string& s) {
    return filesystem::path(s);
}
#endif

enum class PeType { EXE, DLL, SYS, UNKNOWN };
enum class PeArch { X64, X86, UNKNOWN };

class PeFile {
  public:
    explicit PeFile(const string& path);
    vector<uint8_t>* buffer();
    void release_raw();
    PIMAGE_DOS_HEADER dos();
    PIMAGE_NT_HEADERS64 nt();
    PIMAGE_NT_HEADERS32 nt32();
    PIMAGE_FILE_HEADER file_hdr();
    PIMAGE_OPTIONAL_HEADER64 opt_hdr();
    PIMAGE_OPTIONAL_HEADER32 opt_hdr32();
    PIMAGE_SECTION_HEADER first_section();
    bool is_x64() const;
    bool is_x86() const;
    uint64_t image_base();
    uint32_t size_of_image();
    void set_size_of_image(uint32_t v);
    uint32_t size_of_headers();
    void set_size_of_headers(uint32_t v);
    uint32_t section_alignment();
    uint32_t file_alignment();
    uint16_t subsystem();
    uint32_t num_data_dirs();
    IMAGE_DATA_DIRECTORY data_dir(uint32_t idx);
    void set_data_dir(uint32_t idx, uint32_t rva, uint32_t size);
    size_t checksum_offset();
    PeType type() const;
    PeArch arch() const;
    string path() const;
    const string& pdb_hint() const;
    bool cet_compat() const;
    bool has_authenticode() const;
    bool has_cfg() const;
    bool is_already_protected() const;
    void reserve_buffer(uint32_t capacity);
    PIMAGE_SECTION_HEADER section(const string& name);
    PIMAGE_SECTION_HEADER section_at_rva(uint32_t rva);
    int section_count();
    uint32_t entry_rva();
    void set_entry_rva(uint32_t rva);
    PIMAGE_SECTION_HEADER append_section(const string& name, uint32_t size, uint32_t chars);
    PIMAGE_SECTION_HEADER compact_section(const string& name, uint32_t size, uint32_t chars);
    PIMAGE_SECTION_HEADER adjacent_section(const string& name, uint32_t size, uint32_t chars,
                                           PIMAGE_SECTION_HEADER sibling);
    static uint32_t align_up(uint32_t val, uint32_t align);
    void save(const string& out_path, PIMAGE_SECTION_HEADER new_section, uint32_t actual_used,
              uint32_t raw_override = 0u);

  private:
    string path_;
    string pdb_hint_;
    bool cet_compat_ = false;
    vector<uint8_t> buf_;
    vector<uint8_t> raw_;
    PeType type_ = PeType::UNKNOWN;
    PeArch arch_ = PeArch::UNKNOWN;
    void detect_type();
    void detect_arch();
    void grow_buffer(uint32_t new_size);
    PIMAGE_SECTION_HEADER push_section_header(const string& name, uint32_t virt_addr, uint32_t virt_size,
                                              uint32_t raw_ptr, uint32_t raw_size, uint32_t chars);
};
