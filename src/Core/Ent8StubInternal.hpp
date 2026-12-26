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

#include "ent8/Core/Ent8Engine.hpp"
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>
#ifdef _WIN32
#include <Windows.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#endif

using namespace std;

namespace ent8_stub {

    struct HiddenIatEntry {
        uint32_t iat_rva;
        uint32_t fnv_hash;
    };

    struct EncStrEntry {
        uint32_t rva;
        uint32_t len_mode;
        uint32_t key0;
        uint32_t key1;
    };

    struct StrCipherParams {
        uint8_t str_rot = 5u;
        uint32_t str_mul = 1u;
        uint8_t aff_mul = 0xB5u;
        uint8_t aff_inv = 1u;
        uint32_t m0 = 1u;
        uint32_t m1 = 1u;
        uint32_t m2 = 1u;
        uint32_t m3 = 1u;
        uint32_t m4 = 1u;
        uint32_t m5 = 1u;
        uint32_t m6 = 1u;
        uint32_t m7 = 1u;
        uint32_t f0 = 1u;
        uint32_t f1 = 1u;
    };

    const char* pick_unique_decoy_export(const char* dll_name, unordered_set<string>& used_lower);

    void mark_section_rw_for_init(PIMAGE_SECTION_HEADER sec_hdr, vector<pair<uint32_t, uint32_t>>& ro_restore_ranges);

    uint32_t hide_sensitive_imports(PeFile* pe, uint8_t* buf, uint64_t buf_sz64, PIMAGE_OPTIONAL_HEADER64 opt,
                                    const function<uint32_t(const char*)>& keyed_hash_cstr,
                                    vector<HiddenIatEntry>& hidden_iats,
                                    vector<pair<uint32_t, uint32_t>>& ro_restore_ranges, uint32_t decoy_rva_start = 0u,
                                    uint32_t decoy_rva_end = 0u, uint32_t* decoy_rva_used_out = nullptr);

    StrCipherParams encrypt_rdata_strings(PeFile* pe, uint8_t* buf, PIMAGE_OPTIONAL_HEADER64 opt,
                                          const vector<Ent8Engine::str_cand_t>& cached_str_cands, uint32_t max_str_cap,
                                          const vector<pair<uint32_t, uint32_t>>& lazy_str_spans,
                                          vector<EncStrEntry>& enc_strings,
                                          vector<pair<uint32_t, uint32_t>>& ro_restore_ranges,
                                          const StrCipherParams* preset = nullptr);

    void emit_peb_resolver_asm(asmjit::x86::Assembler& ra, uint32_t seal_hash_basis, uint32_t seal_hash_prime,
                               uint8_t seal_hash_rot, uint32_t h_k32, uint32_t h_kb, uint32_t h_nt, uint32_t h_ws2,
                               bool skip_forwarders);

    vector<uint8_t> emit_peb_export_resolver(asmjit::JitRuntime& rt, uint32_t seal_hash_basis, uint32_t seal_hash_prime,
                                             uint8_t seal_hash_rot, uint32_t h_k32, uint32_t h_kb, uint32_t h_nt,
                                             uint32_t h_ws2 = 0u);

} // namespace ent8_stub
