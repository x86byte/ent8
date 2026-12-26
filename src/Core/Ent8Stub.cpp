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
#include "ent8/Core/Ent8Pack.hpp"
#include "ent8/Core/OEPVM.hpp"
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

#include "Ent8StubInternal.hpp"

using namespace ent8_stub;

void Ent8Engine::inject_entry_trampoline(PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_stub) {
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
                if (fn.offset == ep_off && !fn.has_pass(CodeUnit::kSkipUnsafe) && fn.compacted_size > 0 &&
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
        uint32_t dj = ent8_rand32() ^ (d_off * cipher_c_.m0);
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

    // ---- 1. Hide sensitive KERNEL32/NTDLL/WS2_32 imports in .idata with unique real benign decoys ----
    uint32_t keys_limit = (lazy_pool_start_ > 0) ? lazy_pool_start_ : sec_keys->SizeOfRawData;
    if (tramp_table_off_ > 0u && tramp_table_off_ < keys_limit)
        keys_limit = tramp_table_off_;
    uint32_t decoy_rva_start = 0u, decoy_rva_end = 0u, decoy_rva_used = 0u;
    decoy_ibn_start_off_ = 0u;
    decoy_ibn_end_off_ = 0u;
    if (keys_limit > PE_NDATA_TABLES_OFFSET + 16384u) {
        const uint32_t reserve = 8192u;
        decoy_ibn_start_off_ = (keys_limit - reserve) & ~15u;
        decoy_ibn_end_off_ = keys_limit;
        decoy_rva_start = ndata_rva + decoy_ibn_start_off_;
        decoy_rva_end = ndata_rva + decoy_ibn_end_off_;
        decoy_rva_used = decoy_rva_start;
        uint32_t ds = ent8_rand32() | 1u;
        for (uint32_t p = 0u; p < decoy_rva_end - decoy_rva_start; ++p) {
            ds ^= ds << 13;
            ds ^= ds >> 17;
            ds ^= ds << 5;
            buf[decoy_rva_start + p] = static_cast<uint8_t>(ds);
        }
        keys_limit = decoy_ibn_start_off_;
    }
    vector<HiddenIatEntry> hidden_iats;
    vector<pair<uint32_t, uint32_t>> ro_restore_ranges;
    const uint32_t total_imp_count = hide_sensitive_imports(
        pe, buf, buf_sz64, opt, [&](const char* s) { return keyed_hash_cstr(s); }, hidden_iats, ro_restore_ranges,
        decoy_rva_start, decoy_rva_end, &decoy_rva_used);
    last_hidden_imports = (uint32_t)hidden_iats.size();
    summary_.total_imports = total_imp_count;

    // ---- 2. Multi-cipher polymorphic .rdata string encryption (ASCII, UTF-16LE, Rust &str) ----
    vector<EncStrEntry> enc_strings;
    const uint32_t iat_tbl_bytes = (uint32_t)hidden_iats.size() * (uint32_t)sizeof(HiddenIatEntry);
    const uint32_t max_str_cap =
        (keys_limit > PE_NDATA_TABLES_OFFSET + iat_tbl_bytes)
            ? ((keys_limit - PE_NDATA_TABLES_OFFSET - iat_tbl_bytes) / (uint32_t)sizeof(EncStrEntry))
            : 0u;
    StrCipherParams str_preset{};
    if (lazy_str_mul_ != 0x01000001u) {
        str_preset.str_rot = lazy_str_rot_;
        str_preset.str_mul = lazy_str_mul_;
        str_preset.aff_mul = lazy_aff_mul_;
        str_preset.aff_inv = lazy_aff_inv_;
    } else {
        str_preset.str_rot = (uint8_t)(5u + (ent8_rand32() % 11u));
        str_preset.str_mul = (ent8_rand32() | 1u) | 0x01000001u;
        str_preset.aff_mul = (uint8_t)((ent8_rand32() & 0xFEu) | 1u);
        if (str_preset.aff_mul == 1u)
            str_preset.aff_mul = 0xB5u;
        str_preset.aff_inv = 1u;
        for (int ni = 0; ni < 4; ++ni)
            str_preset.aff_inv =
                (uint8_t)(str_preset.aff_inv * (uint8_t)(2u - str_preset.aff_mul * str_preset.aff_inv));
    }
    str_preset.m0 = cipher_c_.m0;
    str_preset.m1 = cipher_c_.m1;
    str_preset.m2 = cipher_c_.m2;
    str_preset.m3 = cipher_c_.m3;
    str_preset.m4 = cipher_c_.m4;
    str_preset.m5 = cipher_c_.m5;
    str_preset.m6 = cipher_c_.m6;
    str_preset.m7 = cipher_c_.m7;
    str_preset.f0 = cipher_c_.f0;
    str_preset.f1 = cipher_c_.f1;
    const StrCipherParams str_params = encrypt_rdata_strings(
        pe, buf, opt, cached_str_cands, max_str_cap, lazy_str_spans_, enc_strings, ro_restore_ranges, &str_preset);
    const uint8_t str_rot = str_params.str_rot;
    const uint32_t str_mul = str_params.str_mul;
    const uint8_t aff_inv = str_params.aff_inv;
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
    vector<uint32_t> dir64_relocs;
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
                    if (typ == IMAGE_REL_BASED_DIR64)
                        dir64_relocs.push_back(tr);
                }
                pos += blk->SizeOfBlock;
            }
            sort(active_relocs.begin(), active_relocs.end());
            sort(dir64_relocs.begin(), dir64_relocs.end());
            dir64_relocs.erase(unique(dir64_relocs.begin(), dir64_relocs.end()), dir64_relocs.end());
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
                if (fn.has_pass(CodeUnit::kSkipUnsafe) || fn.reloc_base_va == 0 || fn.size < 24u)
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
        if (sec_stub->SizeOfRawData > 16384u + 16u) {
            const uint32_t rp_len = min<uint32_t>(sec_stub->SizeOfRawData - 16384u, 4096u);
            if (static_cast<uint64_t>(sec_stub->VirtualAddress) + 16384u + rp_len <= buf_sz64)
                add_ext_window(sec_stub->VirtualAddress + 16384u, rp_len, 6u);
        }
        // 4. Fill remaining ExtSealTable slots with the largest reloc-free .rdata spans (flags=7),
        // sealed live post-decrypt inside init_go and re-verified at runtime by Variant C.
        if (auto* rd_s = pe->section(".rdata")) {
            if ((rd_s->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u) {
                const uint32_t rd_start = rd_s->VirtualAddress;
                const uint32_t rd_span = min(rd_s->Misc.VirtualSize, rd_s->SizeOfRawData);
                const uint32_t rd_end =
                    static_cast<uint32_t>(min<uint64_t>(buf_sz64, static_cast<uint64_t>(rd_start) + rd_span));
                vector<pair<uint32_t, uint32_t>> rd_cands;
                uint32_t cur = rd_start;
                while (cur + 64u < rd_end) {
                    auto it = upper_bound(rdata_excl.begin(), rdata_excl.end(), cur,
                                          [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
                    if (it != rdata_excl.begin() && (it - 1)->second > cur) {
                        cur = (it - 1)->second;
                        continue;
                    }
                    const uint32_t seg_end = (it != rdata_excl.end() && it->first < rd_end) ? it->first : rd_end;
                    if (seg_end > cur + 64u)
                        rd_cands.emplace_back(cur, min<uint32_t>(seg_end - cur, 4096u));
                    cur = (seg_end < rd_end) ? seg_end : rd_end;
                }
                sort(rd_cands.begin(), rd_cands.end(), [](const auto& a, const auto& b) {
                    if (a.second != b.second)
                        return a.second > b.second;
                    return a.first < b.first;
                });
                for (const auto& rc : rd_cands) {
                    if (ext_seal.win_count >= ENT8_EXT_SEAL_MAX_WINS)
                        break;
                    add_ext_window(rc.first, rc.second, 7u);
                }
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

    // Build full reloc/table-free immutable manifest + ASLR-normalized DIR64 reloc manifest
    // verified once inside init_go before CRT/user code.
    vector<SpanEntry> rd_spans;
    vector<uint32_t> rd_reloc_rvas;
    uint32_t rd_mf_rva = 0u, rd_mf_cnt = 0u, rd_mf_meta = seal_hash_basis_, rd_mf_fnv = seal_hash_basis_;
    uint32_t rd_rel_rva = 0u, rd_rel_cnt = 0u, rd_rel_meta = seal_hash_basis_, rd_rel_fnv = seal_hash_basis_;
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && sec_textx) {
        // Track loader/ent8-mutated slots separately so DIR64 reloc sealing skips them while sealing all other slots.
        vector<pair<uint32_t, uint32_t>> reloc_mut_excl;
        auto push_mut_excl = [&](uint32_t s, uint32_t sz) {
            if (s == 0u || sz == 0u)
                return;
            const uint32_t e = static_cast<uint32_t>(min<uint64_t>(buf_sz64, static_cast<uint64_t>(s) + sz));
            if (e > s) {
                reloc_mut_excl.emplace_back(s, e);
                push_excl(s, sz);
            }
        };
        for (uint32_t di : {static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IAT),
                            static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT),
                            static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_TLS),
                            static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT)}) {
            if (opt->NumberOfRvaAndSizes > di)
                push_mut_excl(opt->DataDirectory[di].VirtualAddress, opt->DataDirectory[di].Size);
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT &&
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0) {
            const uint32_t ir = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            const uint32_t isz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
            const uint64_t iend = isz ? min<uint64_t>(buf_sz64, static_cast<uint64_t>(ir) + isz) : buf_sz64;
            for (uint64_t off = ir; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= iend;
                 off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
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
                    push_mut_excl(dsc->FirstThunk, n * 8u);
                }
            }
        }
        // Exclude LoadConfig SecurityCookie and loader-written CFG/RF/XFG/CastGuard pointer slots.
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
            const uint32_t lc_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
            const uint32_t lc_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
#ifdef _WIN32
            static_assert(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, SecurityCookie) == 0x58u, "lc sc");
            static_assert(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardCFCheckFunctionPointer) == 0x70u, "lc cfchk");
            static_assert(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardCFDispatchFunctionPointer) == 0x78u, "lc cfdsp");
            static_assert(offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, GuardXFGCheckFunctionPointer) == 0x118u, "lc xfg");
#endif
            static constexpr uint32_t kLcMutOffs[] = {0x58u,  0x70u,  0x78u,  0xD8u,  0xE8u, 0x118u,
                                                      0x120u, 0x128u, 0x130u, 0x138u, 0x140u};
            for (uint32_t loff : kLcMutOffs) {
                if (lc_rva != 0u && lc_sz >= loff + 8u && static_cast<uint64_t>(lc_rva) + loff + 8u <= buf_sz64) {
                    uint64_t slot_va = 0;
                    memcpy(&slot_va, buf + lc_rva + loff, 8u);
                    if (slot_va >= opt->ImageBase && (slot_va - opt->ImageBase) + 16u <= buf_sz64)
                        push_mut_excl(static_cast<uint32_t>(slot_va - opt->ImageBase), loff == 0x58u ? 16u : 8u);
                }
            }
        }
        // Exclude TLS callback[0] slot because Ent8Stub patches it to tls_thunk_rva after hashing.
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS &&
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0u) {
            const uint32_t tls_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
            if (static_cast<uint64_t>(tls_rva) + sizeof(IMAGE_TLS_DIRECTORY64) <= buf_sz64) {
                uint64_t cb_arr_va = 0;
                memcpy(&cb_arr_va, buf + tls_rva + offsetof(IMAGE_TLS_DIRECTORY64, AddressOfCallBacks),
                       sizeof(cb_arr_va));
                if (cb_arr_va >= opt->ImageBase && (cb_arr_va - opt->ImageBase) + 8u <= buf_sz64)
                    push_mut_excl(static_cast<uint32_t>(cb_arr_va - opt->ImageBase), 8u);
            }
        }
        auto merge_intervals = [](vector<pair<uint32_t, uint32_t>>& v) {
            sort(v.begin(), v.end());
            size_t out = 0u;
            for (const auto& iv : v) {
                if (out == 0u || iv.first > v[out - 1u].second)
                    v[out++] = iv;
                else if (iv.second > v[out - 1u].second)
                    v[out - 1u].second = iv.second;
            }
            v.resize(out);
        };
        merge_intervals(reloc_mut_excl);
        merge_intervals(rdata_excl);
        vector<const char*> ro_secs = {".rdata", ".pdata",     ".xdata",   ".idata",
                                       ".tls",   cfg_sec_name, ".fptable", ".reloc"};
        // On non-DLL EXEs, .data (minus SecurityCookie and relocs) is untouched before init_go runs.
        if (!is_dll_img)
            ro_secs.push_back(".data");
        vector<pair<uint32_t, uint32_t>> ro_sec_ranges;
        for (const char* sec_nm : ro_secs) {
            if (auto* rd_s = pe->section(sec_nm)) {
                if ((rd_s->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u && rd_s->VirtualAddress < buf_sz64) {
                    const uint32_t rd_start = rd_s->VirtualAddress;
                    const uint32_t rd_span = rd_s->SizeOfRawData;
                    const uint32_t rd_end =
                        static_cast<uint32_t>(min<uint64_t>(buf_sz64, static_cast<uint64_t>(rd_start) + rd_span));
                    if (rd_end > rd_start)
                        ro_sec_ranges.emplace_back(rd_start, rd_end);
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
        auto overlaps_mut = [&](uint32_t s, uint32_t e) -> bool {
            auto it = upper_bound(reloc_mut_excl.begin(), reloc_mut_excl.end(), s,
                                  [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
            if (it != reloc_mut_excl.end() && it->first < e)
                return true;
            if (it != reloc_mut_excl.begin() && (it - 1)->second > s)
                return true;
            return false;
        };
        for (uint32_t tr : dir64_relocs) {
            if (rd_reloc_rvas.size() >= 65536u || static_cast<uint64_t>(tr) + 8u > buf_sz64)
                continue;
            bool in_ro = false;
            for (const auto& rg : ro_sec_ranges) {
                if (tr >= rg.first && tr + 8u <= rg.second) {
                    in_ro = true;
                    break;
                }
            }
            if (in_ro && !overlaps_mut(tr, tr + 8u))
                rd_reloc_rvas.push_back(tr);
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
        if (!rd_reloc_rvas.empty()) {
            const uint32_t rr_off = (total_size_used + 15u) & ~15u;
            const uint32_t rr_bytes = static_cast<uint32_t>(rd_reloc_rvas.size() * sizeof(uint32_t));
            if (rr_off + rr_bytes <= sec_textx->SizeOfRawData &&
                static_cast<uint64_t>(sec_textx->VirtualAddress) + rr_off + rr_bytes <= buf_sz64) {
                rd_rel_rva = sec_textx->VirtualAddress + rr_off;
                rd_rel_cnt = static_cast<uint32_t>(rd_reloc_rvas.size());
                memcpy(buf + rd_rel_rva, rd_reloc_rvas.data(), rr_bytes);
                total_size_used = rr_off + rr_bytes;
                for (uint32_t tr : rd_reloc_rvas) {
                    mix32_hdr(rd_rel_meta, tr);
                    uint64_t qv = 0;
                    memcpy(&qv, buf + tr, 8u);
                    mix32_hdr(rd_rel_fnv, static_cast<uint32_t>(qv));
                    mix32_hdr(rd_rel_fnv, static_cast<uint32_t>(qv >> 32));
                }
            }
        }
    }

    auto mask_win_field = [&](uint32_t idx, uint32_t field_id) -> uint32_t {
        return seal_domain_mask(seal_hdr.session_salt, kSealDomWinMeta + idx * 4u + field_id);
    };

    bool has_ext_f7 = false;
    uint32_t ext_meta_digest = seal_hash_basis_;
    for (uint32_t wi = 0; wi < ext_seal.win_count; ++wi) {
        const uint32_t raw_rva = ext_seal.windows[wi].rva;
        const uint32_t raw_len = ext_seal.windows[wi].len;
        const uint32_t raw_flg = ext_seal.windows[wi].flags;
        if (raw_flg == 7u) {
            has_ext_f7 = true;
            ext_seal.windows[wi].masked_fnv = 0u;
        } else {
            const uint32_t w_fnv = fnv1a_span(buf + raw_rva, raw_len);
            ext_seal.windows[wi].masked_fnv = w_fnv ^ seal_domain_mask(seal_hdr.session_salt, kSealDomWin + 16u + wi);
        }
        ext_seal.windows[wi].rva = raw_rva ^ mask_win_field(16u + wi, 0u);
        ext_seal.windows[wi].len = raw_len ^ mask_win_field(16u + wi, 1u);
        ext_seal.windows[wi].flags = raw_flg ^ mask_win_field(16u + wi, 2u);
        mix32_hdr(ext_meta_digest, ext_seal.windows[wi].rva);
        mix32_hdr(ext_meta_digest, ext_seal.windows[wi].len);
        mix32_hdr(ext_meta_digest, ext_seal.windows[wi].flags);
    }
    ext_seal.meta_digest = ext_meta_digest;

    uint32_t win_meta_digest = seal_hash_basis_;
    uint32_t base_win_fnvs[4]{};
    for (uint32_t wi = 0; wi < seal_hdr.win_count; ++wi) {
        const uint32_t raw_rva = seal_hdr.windows[wi].rva;
        const uint32_t raw_len = seal_hdr.windows[wi].len;
        const uint32_t raw_flg = seal_hdr.windows[wi].flags;
        const uint32_t w_fnv = fnv1a_span(buf + raw_rva, raw_len);
        base_win_fnvs[wi] = w_fnv;
        seal_hdr.windows[wi].masked_fnv = w_fnv ^ seal_domain_mask(seal_hdr.session_salt, kSealDomWin + wi);
        seal_hdr.windows[wi].rva = raw_rva ^ mask_win_field(wi, 0u);
        seal_hdr.windows[wi].len = raw_len ^ mask_win_field(wi, 1u);
        seal_hdr.windows[wi].flags = raw_flg ^ mask_win_field(wi, 2u);
        mix32_hdr(win_meta_digest, seal_hdr.windows[wi].rva);
        mix32_hdr(win_meta_digest, seal_hdr.windows[wi].len);
        mix32_hdr(win_meta_digest, seal_hdr.windows[wi].flags);
    }

    uint32_t real_win_mix = seal_hash_basis_ ^ real_hdr_hash;
    mix32_hdr(real_win_mix, win_meta_digest);
    for (uint32_t w = 0; w < seal_hdr.win_count; ++w)
        mix32_hdr(real_win_mix, base_win_fnvs[w]);

    // Encrypt indirect trampoline slot table with non-linear SplitMix bijection bound to real_win_mix.
    uint32_t tramp_tbl_fnv = seal_hash_basis_;
    uint32_t tramp_key_obf = 0u;
    const uint32_t tt_mix2 = (ent8_rand32() | 1u) | 0x01000001u;
    const uint32_t tt_mix3 = (ent8_rand32() | 1u) | 0x01000001u;
    const uint8_t tt_rot1 = static_cast<uint8_t>(7u + (ent8_rand32() % 17u));
    if (tramp_table_rva_ != 0u && tramp_table_cnt_ > 0u &&
        static_cast<uint64_t>(tramp_table_rva_) + static_cast<uint64_t>(tramp_table_cnt_) * 8u <= buf_sz64) {
        tramp_key_obf = tramp_table_key_ ^ real_win_mix;
        for (uint32_t ti = 0; ti < tramp_table_cnt_; ++ti) {
            uint32_t m = (tramp_table_key_ ^ (ti * tramp_table_mul_)) + tramp_table_add_;
            m ^= (m >> 16);
            m *= tt_mix2;
            m = _rotl(m, tt_rot1);
            m ^= (m >> 13);
            m *= tt_mix3;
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
            uint32_t h = tbl_key + idx * cipher_c_.tbl_c0;
            h ^= (h >> 16);
            h *= cipher_c_.tbl_c0;
            h ^= (h >> 13);
            h *= tbl_mul;
            h ^= (h >> 16);
            return h;
        }
        if (tbl_mode == 2u) {
            uint32_t h = (tbl_key ^ (idx * cipher_c_.tbl_c1)) + cipher_c_.tbl_c2;
            h = ((h >> 11) | (h << 21)) ^ tbl_mul;
            h *= cipher_c_.tbl_c3;
            return h ^ (h >> 15);
        }
        uint32_t m = tbl_key ^ (idx * cipher_c_.tbl_c0);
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
    // Precompute post-antidump scrubbed header hash for runtime insert_data_corruption_trap checks.
    if (!is_dll_img && opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
        const uint32_t hdr_cp_len =
            static_cast<uint32_t>(min<uint64_t>(buf_sz64, max<uint32_t>(opt->SizeOfHeaders, PE_HEADER_CAP)));
        vector<uint8_t> hdr_cp(buf, buf + hdr_cp_len);
        const uint32_t lf = static_cast<uint32_t>(pe->dos()->e_lfanew);
        if (lf > 0x40u && lf <= hdr_cp_len)
            memset(hdr_cp.data() + 0x40u, 0, lf - 0x40u);
        if (lf + sizeof(IMAGE_NT_HEADERS64) <= hdr_cp_len) {
            uint8_t* nt_cp = hdr_cp.data() + lf;
            memset(nt_cp + 0x08u, 0, 4u); // TimeDateStamp
            memset(nt_cp + 0x0Cu, 0, 4u); // PointerToSymbolTable
            memset(nt_cp + 0x10u, 0, 4u); // NumberOfSymbols
            memset(nt_cp + 0x1Cu, 0, 4u); // SizeOfCode
            memset(nt_cp + 0x20u, 0, 4u); // SizeOfInitializedData
            memset(nt_cp + 0x24u, 0, 4u); // SizeOfUninitializedData
            memset(nt_cp + 0x28u, 0, 4u); // AddressOfEntryPoint
            memset(nt_cp + 0x2Cu, 0, 4u); // BaseOfCode
            memset(nt_cp + 0x58u, 0, 4u); // CheckSum
            memset(nt_cp + 0x80u, 0, 4u); // LoaderFlags
            auto* fh_cp = reinterpret_cast<PIMAGE_FILE_HEADER>(nt_cp + 4u);
            auto* opt_cp = reinterpret_cast<PIMAGE_OPTIONAL_HEADER64>(nt_cp + 24u);
            for (uint32_t di : {static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IMPORT),
                                static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_BASERELOC),
                                static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_DEBUG),
                                static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IAT)}) {
                if (opt_cp->NumberOfRvaAndSizes > di) {
                    opt_cp->DataDirectory[di].VirtualAddress = 0u;
                    opt_cp->DataDirectory[di].Size = 0u;
                }
            }
            const size_t sec_base_off = static_cast<size_t>(lf) + 24u + fh_cp->SizeOfOptionalHeader;
            const WORD nsec_cp = min<WORD>(fh_cp->NumberOfSections, 96);
            for (WORD si = 0; si < nsec_cp; ++si) {
                const size_t s_off = sec_base_off + static_cast<size_t>(si) * sizeof(IMAGE_SECTION_HEADER);
                if (s_off + sizeof(IMAGE_SECTION_HEADER) <= hdr_cp_len)
                    memset(hdr_cp.data() + s_off, 0, IMAGE_SIZEOF_SHORT_NAME);
            }
            uint32_t post_h = seal_hash_basis_;
            if (lf >= 4u && lf < PE_HEADER_CAP && lf <= hdr_cp_len) {
                for (uint32_t di = 0u; di + 4u <= lf; di += 4u) {
                    uint32_t dw = 0u;
                    memcpy(&dw, hdr_cp.data() + di, 4u);
                    mix32_hdr(post_h, dw);
                }
            }
            for (uint32_t no = 0x04u; no + 4u <= 0x88u; no += 4u) {
                if (no == 0x30u || no == 0x34u || no == 0x50u || no == 0x58u)
                    continue;
                uint32_t dw = 0u;
                memcpy(&dw, nt_cp + no, 4u);
                mix32_hdr(post_h, dw);
            }
            for (uint32_t di = 0u; di < 16u; ++di) {
                if (di == IMAGE_DIRECTORY_ENTRY_SECURITY)
                    continue;
                if (opt_cp->NumberOfRvaAndSizes > di) {
                    mix32_hdr(post_h, opt_cp->DataDirectory[di].VirtualAddress);
                    mix32_hdr(post_h, opt_cp->DataDirectory[di].Size);
                } else {
                    mix32_hdr(post_h, 0u);
                    mix32_hdr(post_h, 0u);
                }
            }
            for (WORD si = 0; si < nsec_cp; ++si) {
                const size_t s_off = sec_base_off + static_cast<size_t>(si) * sizeof(IMAGE_SECTION_HEADER);
                if (s_off + sizeof(IMAGE_SECTION_HEADER) > hdr_cp_len)
                    break;
                IMAGE_SECTION_HEADER shc{};
                memcpy(&shc, hdr_cp.data() + s_off, sizeof(shc));
                uint32_t n0 = 0u, n1 = 0u;
                memcpy(&n0, shc.Name, 4u);
                memcpy(&n1, shc.Name + 4u, 4u);
                mix32_hdr(post_h, n0);
                mix32_hdr(post_h, n1);
                if (si + 1u < nsec_cp) {
                    mix32_hdr(post_h, shc.Misc.VirtualSize);
                    mix32_hdr(post_h, shc.SizeOfRawData);
                }
                mix32_hdr(post_h, shc.VirtualAddress);
                mix32_hdr(post_h, shc.PointerToRawData);
                mix32_hdr(post_h, shc.PointerToRelocations);
                mix32_hdr(post_h, shc.PointerToLinenumbers);
                mix32_hdr(post_h, static_cast<uint32_t>(shc.NumberOfRelocations) |
                                      (static_cast<uint32_t>(shc.NumberOfLinenumbers) << 16));
                mix32_hdr(post_h, shc.Characteristics);
            }
            const uint32_t post_h_masked = post_h ^ seal_domain_mask(seal_hdr.session_salt, kSealDomHdr);
            memcpy(buf + ndata_rva + PE_NDATA_POST_HDR_HASH_OFF, &post_h_masked, sizeof(post_h_masked));
        }
    }
    uint32_t nd_off = PE_NDATA_TABLES_OFFSET;
    uint32_t nd_limit = (lazy_pool_start_ > 0) ? lazy_pool_start_ : sec_keys->SizeOfRawData;
    if (tramp_table_off_ > 0u && tramp_table_off_ < nd_limit)
        nd_limit = tramp_table_off_;
    if (decoy_ibn_start_off_ > 0u && decoy_ibn_start_off_ < nd_limit)
        nd_limit = decoy_ibn_start_off_;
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

    auto fill_decoy_bytes = [&](uint32_t rva, uint32_t len) {
        uint32_t s = ent8_rand32() | 1u;
        uint8_t* dst = buf + rva;
        uint32_t i = 0u;
        for (; i + 4u <= len; i += 4u) {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            memcpy(dst + i, &s, 4u);
        }
        for (; i < len; ++i) {
            s ^= s << 13;
            s ^= s >> 17;
            s ^= s << 5;
            dst[i] = static_cast<uint8_t>(s);
        }
    };

    // Fill unused .ent80 slack with high-entropy decoy bytes before sealing so table boundaries are hidden.
    if (nd_limit > nd_off && static_cast<uint64_t>(ndata_rva) + nd_limit <= buf_sz64)
        fill_decoy_bytes(ndata_rva + nd_off, nd_limit - nd_off);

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
            fill_decoy_bytes(ndata_rva + ent80_tail_off, ent80_tail_len);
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

    const uint32_t kResolverOff = 11456u + ((ent8_rand32() % 17u) * 16u);
    const uint32_t kPackMetaOff = 12288u; // dedicated 4 KB data page [12288..16384), masked on disk & wiped post-init
    const uint32_t kPackMetaSpansOff = 256u;
    const uint32_t kMaxRdataSpans = 480u;
    const uint32_t pack_meta_rva = sec_stub->VirtualAddress + kPackMetaOff;
    const uint32_t pm_mask_salt = ent8_rand32() | 0x01010101u;
    const uint32_t pm_mask_mul = (ent8_rand32() | 1u) | 0x01000001u;
    const uint32_t pm_mask_add = ent8_rand32() | 0x01010101u;
    const uint8_t pm_mask_rot = static_cast<uint8_t>(5u + (ent8_rand32() % 19u));

    struct PackMeta {
        uint32_t unpacked_len;
        uint32_t blob_len;
        uint32_t raw_len;
        uint32_t virt_len;
        uint32_t mode;
        uint32_t pack_salt;
        uint32_t ks_mul;
        uint32_t ks_add;
        uint32_t ks_rot;
        uint32_t cipher_fnv;
        uint32_t text_rva;
        uint32_t text_enc_len;
        uint32_t text_virt_len;
        uint32_t text_salt;
        uint32_t text_ks_mul;
        uint32_t text_ks_add;
        uint32_t text_ks_rot;
        uint32_t rdata_span_cnt;
        uint32_t rdata_salt;
        uint32_t rdata_ks_mul;
        uint32_t rdata_ks_add;
        uint32_t rdata_ks_rot;
        uint32_t rdata_sec_rva;
        uint32_t rdata_sec_vsz;
        uint32_t pad[8];
    };

    static_assert(sizeof(PackMeta) == 128u, "PackMeta layout");
    uint32_t resolver_rva_sealed = 0u;
    uint32_t resolver_sz_sealed = 0u;
    uint32_t resolver_fnv_sealed = 0u;
    const uint64_t res_limit =
        min<uint64_t>(buf_sz64, (uint64_t)sec_stub->VirtualAddress + min<uint32_t>(12288u, sec_stub->SizeOfRawData));
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE &&
        (uint64_t)sec_stub->VirtualAddress + kResolverOff + 128u <= res_limit) {
        const uint32_t resolver_rva = sec_stub->VirtualAddress + kResolverOff;
        const uint32_t h_k32 = keyed_hash_cstr("kernel32.dll");
        const uint32_t h_kb = keyed_hash_cstr("kernelbase.dll");
        const uint32_t h_nt = keyed_hash_cstr("ntdll.dll");
        const uint32_t h_ws2 = keyed_hash_cstr("ws2_32.dll");
        const vector<uint8_t> res_bytes =
            emit_peb_export_resolver(rt, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_, h_k32, h_kb, h_nt, h_ws2);
        const uint8_t* rb = res_bytes.data();
        const size_t rsz = res_bytes.size();
        if (resolver_rva + rsz <= res_limit) {
            memcpy(buf + resolver_rva, rb, rsz);
            if (static_cast<uint64_t>(resolver_rva) + rsz < res_limit)
                fill_decoy_bytes(resolver_rva + static_cast<uint32_t>(rsz),
                                 static_cast<uint32_t>(res_limit - (resolver_rva + rsz)));
            if (resolver_slot_off + 4u <= sec_keys->SizeOfRawData) {
                memcpy(buf + ndata_rva + resolver_slot_off, &resolver_rva, sizeof(resolver_rva));
            }
            resolver_rva_sealed = resolver_rva;
            resolver_sz_sealed = static_cast<uint32_t>(res_limit - resolver_rva);
            resolver_fnv_sealed = fnv1a_span(buf + resolver_rva, resolver_sz_sealed);
        } else {
            throw runtime_error("inject_entry_trampoline: no space for PEB export resolver");
        }
    }

    uint32_t pdata_seal_rva = 0u;
    uint32_t pdata_seal_len = 0u;
    uint32_t pdata_seal_fnv = 0u;
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION && sec_stub->SizeOfRawData > 16384u) {
        const uint32_t ex_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
        const uint32_t ex_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        if (ex_rva == sec_stub->VirtualAddress + 16392u && ex_sz > 0u) {
            const uint32_t avail = sec_stub->SizeOfRawData - 16384u;
            pdata_seal_rva = sec_stub->VirtualAddress + 16384u;
            pdata_seal_len = avail;
            if (static_cast<uint64_t>(pdata_seal_rva) + pdata_seal_len <= buf_sz64) {
                // Keep ExtSealTable's flags==6 window (first 4096 B from pdata_seal_rva) and any
                // GuardCFFunctionTable placed after .pdata in sec_stub untouched by decoy fill.
                uint64_t ex_end =
                    max<uint64_t>(static_cast<uint64_t>(ex_rva) + ex_sz,
                                  static_cast<uint64_t>(pdata_seal_rva) + min<uint32_t>(pdata_seal_len, 4096u));
                const uint64_t sec_end = static_cast<uint64_t>(pdata_seal_rva) + pdata_seal_len;
                if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
                    const uint32_t lc_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
                    const uint32_t lc_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
                    if (lc_rva != 0u && lc_sz >= 4u && static_cast<uint64_t>(lc_rva) + 4u <= buf_sz64) {
                        uint32_t struct_sz = 0u;
                        memcpy(&struct_sz, buf + lc_rva, 4u);
                        const uint32_t eff_sz =
                            static_cast<uint32_t>(min<uint64_t>(max(lc_sz, struct_sz), buf_sz64 - lc_rva));
                        if (eff_sz >= 0x94u) {
                            uint64_t tbl_va = 0u, tbl_cnt = 0u;
                            uint32_t gflags = 0u;
                            memcpy(&tbl_va, buf + lc_rva + 0x80u, 8u);
                            memcpy(&tbl_cnt, buf + lc_rva + 0x88u, 8u);
                            memcpy(&gflags, buf + lc_rva + 0x90u, 4u);
                            const uint64_t stride = 4u + ((gflags >> 28) & 0xFu);
                            if (tbl_va >= opt->ImageBase && tbl_cnt > 0u && tbl_cnt <= buf_sz64 / stride) {
                                const uint64_t tbl_rva = tbl_va - opt->ImageBase;
                                const uint64_t tbl_end = tbl_rva + tbl_cnt * stride;
                                if (tbl_rva >= pdata_seal_rva && tbl_end <= sec_end)
                                    ex_end = max<uint64_t>(ex_end, tbl_end);
                            }
                        }
                    }
                }
                if (ex_end > pdata_seal_rva && ex_end < sec_end)
                    fill_decoy_bytes(static_cast<uint32_t>(ex_end), static_cast<uint32_t>(sec_end - ex_end));
                pdata_seal_fnv = fnv1a_span(buf + pdata_seal_rva, pdata_seal_len);
            } else {
                pdata_seal_len = 0u;
            }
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

    // Save all entry caller registers in a per-build permuted order (DLL / SYS args preserved).
    array<x86::Gp, 12> ep_saved_regs = {x86::rcx, x86::rdx, x86::r8,  x86::r9,  x86::rbx, x86::rbp,
                                        x86::rsi, x86::rdi, x86::r12, x86::r13, x86::r14, x86::r15};
    for (size_t i = ep_saved_regs.size(); i > 1u; --i) {
        const size_t j = ent8_rand32() % i;
        swap(ep_saved_regs[i - 1u], ep_saved_regs[j]);
    }
    for (const auto& rg : ep_saved_regs)
        a.push(rg);

    // Emit polymorphic tamper-cookie wipe + atomic strike increment (+ optional ud2 trap).
    auto emit_tamper_strike = [&](const x86::Gp& base_reg, bool emit_ud2) {
        const int32_t ck_off = static_cast<int32_t>(offsetof(Ent8SealHeader, tamper_cookie));
        const int32_t st_off = static_cast<int32_t>(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET);
        const bool regs_free = emit_ud2 && base_reg.id() != x86::rax.id() && base_reg.id() != x86::rcx.id();
        auto emit_zero_cookie = [&]() {
            const uint32_t zv = regs_free ? (ent8_rand32() % 3u) : (ent8_rand32() % 2u);
            if (zv == 0u) {
                a.mov(x86::dword_ptr(base_reg, ck_off), 0);
            } else if (zv == 1u) {
                a.and_(x86::dword_ptr(base_reg, ck_off), 0);
            } else {
                a.xor_(x86::eax, x86::eax);
                a.mov(x86::dword_ptr(base_reg, ck_off), x86::eax);
            }
        };
        auto emit_inc_strike = [&]() {
            const uint32_t iv = regs_free ? (ent8_rand32() % 3u) : (ent8_rand32() % 2u);
            if (iv == 0u) {
                a.lock().inc(x86::dword_ptr(base_reg, st_off));
            } else if (iv == 1u) {
                a.lock().add(x86::dword_ptr(base_reg, st_off), 1);
            } else {
                a.mov(x86::ecx, 1);
                a.lock().xadd(x86::dword_ptr(base_reg, st_off), x86::ecx);
            }
        };
        if ((ent8_rand32() & 1u) != 0u) {
            emit_inc_strike();
            emit_zero_cookie();
        } else {
            emit_zero_cookie();
            emit_inc_strike();
        }
        if (emit_ud2) {
            if (regs_free && (ent8_rand32() & 1u) != 0u)
                a.xor_(x86::eax, static_cast<int32_t>(ent8_rand32()));
            a.ud2();
        }
    };
    auto emit_poly_rcx_neg1 = [&]() {
        switch (ent8_rand32() % 4u) {
        case 0u:
            a.mov(x86::rcx, -1);
            break;
        case 1u:
            a.xor_(x86::ecx, x86::ecx);
            a.not_(x86::rcx);
            break;
        case 2u:
            a.or_(x86::rcx, -1);
            break;
        default:
            a.xor_(x86::ecx, x86::ecx);
            a.dec(x86::rcx);
            break;
        }
    };
    auto emit_poly_nt_prot = [&](int32_t fn_slot, int32_t base_slot, int32_t sz_slot, int32_t old_prot_slot,
                                 uint32_t prot_imm, int32_t prot_slot) {
        array<int, 5> ord = {0, 1, 2, 3, 4};
        for (size_t i = ord.size() - 1; i > 0; --i)
            swap(ord[i], ord[ent8_rand32() % (i + 1u)]);
        for (int step : ord) {
            if (step == 0) {
                emit_poly_rcx_neg1();
            } else if (step == 1) {
                a.lea(x86::rdx, x86::qword_ptr(x86::rsp, base_slot));
            } else if (step == 2) {
                a.lea(x86::r8, x86::qword_ptr(x86::rsp, sz_slot));
            } else if (step == 3) {
                if (prot_slot >= 0) {
                    a.mov(x86::r9d, x86::dword_ptr(x86::rsp, prot_slot));
                } else {
                    const uint32_t pv = ent8_rand32() % 3u;
                    if (pv == 0u) {
                        a.mov(x86::r9d, static_cast<int32_t>(prot_imm));
                    } else if (pv == 1u) {
                        a.xor_(x86::r9d, x86::r9d);
                        a.add(x86::r9d, static_cast<int32_t>(prot_imm));
                    } else {
                        a.push(static_cast<int32_t>(prot_imm));
                        a.pop(x86::r9);
                    }
                }
            } else {
                a.lea(x86::rax, x86::qword_ptr(x86::rsp, old_prot_slot));
                a.mov(x86::qword_ptr(x86::rsp, 0x20), x86::rax);
            }
        }
        a.call(x86::qword_ptr(x86::rsp, fn_slot));
    };
    auto emit_poly_zero_mem = [&](const x86::Gp& dst, uint32_t imm_len, bool use_reg_len, const x86::Gp& len_reg32) {
        if ((ent8_rand32() & 1u) == 0u) {
            a.cld();
            if (!use_reg_len)
                a.mov(x86::ecx, static_cast<int32_t>(imm_len));
            else if (len_reg32.id() != x86::ecx.id())
                a.mov(x86::ecx, len_reg32);
            if (dst.id() != x86::rdi.id())
                a.mov(x86::rdi, dst);
            a.xor_(x86::eax, x86::eax);
            if (!use_reg_len && (imm_len % 4u) == 0u && (ent8_rand32() & 1u) == 0u) {
                a.mov(x86::ecx, static_cast<int32_t>(imm_len / 4u));
                a.rep().stosd();
            } else {
                a.rep().stosb();
            }
        } else {
            asmjit::Label zlp = a.newLabel(), zd = a.newLabel();
            if (!use_reg_len)
                a.mov(x86::ecx, static_cast<int32_t>(imm_len));
            else if (len_reg32.id() != x86::ecx.id())
                a.mov(x86::ecx, len_reg32);
            if (dst.id() != x86::rdi.id())
                a.mov(x86::rdi, dst);
            a.test(x86::ecx, x86::ecx);
            a.jz(zd);
            a.xor_(x86::eax, x86::eax);
            a.bind(zlp);
            a.mov(x86::byte_ptr(x86::rdi), x86::al);
            a.lea(x86::rdi, x86::qword_ptr(x86::rdi, 1));
            a.sub(x86::ecx, 1);
            a.jnz(zlp);
            a.bind(zd);
        }
    };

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
        emit_tamper_strike(x86::r10, true);
        a.bind(tls_fast_ok);
        // Route re-entrant TLS callbacks through the VM as well so cb0_rva never appears in plaintext.
        a.jmp(tls_slow);

        a.bind(tls_slow);
        for (const auto& rg : ep_saved_regs)
            a.push(rg);
        a.push(1); // mode = 1 (TLS pre-OEP init -> jump to cb0_rva)
        a.bind(common_body);
    }

    asmjit::Label nt_find = a.newLabel();
    const bool has_nt_find = (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE);
    packed_code_raw_sz_ = 0u;
    bool pack_eligible = (!config_.no_pack && has_nt_find && sec_code_ && fh->NumberOfSections > 0u &&
                          &IMAGE_FIRST_SECTION(nt)[fh->NumberOfSections - 1u] == sec_code_ &&
                          sec_code_->PointerToRawData == sec_code_->VirtualAddress && total_size_used >= 256u &&
                          (uint64_t)sec_stub->VirtualAddress + kPackMetaOff + 4096u <= buf_sz64 &&
                          sec_stub->SizeOfRawData >= kPackMetaOff + 4096u);
    auto overlaps_load_config = [&](uint32_t r_begin, uint64_t r_end) -> bool {
        if (opt->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG)
            return false;
        const uint32_t drva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
        uint32_t dsz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
        if (drva == 0u || static_cast<uint64_t>(drva) + 4u > buf_sz64)
            return false;
        uint32_t struct_sz = 0u;
        memcpy(&struct_sz, buf + drva, 4u);
        if (struct_sz >= 0x40u && struct_sz <= 4096u)
            dsz = max(dsz, struct_sz);
        const uint32_t eff_sz = static_cast<uint32_t>(min<uint64_t>(dsz, buf_sz64 - drva));
        auto hits_va = [&](uint32_t off, uint64_t bytes) -> bool {
            if (off + 8u > eff_sz || bytes == 0u)
                return false;
            uint64_t va = 0u;
            memcpy(&va, buf + drva + off, 8u);
            if (va < opt->ImageBase)
                return false;
            const uint64_t rva = va - opt->ImageBase;
            if (rva >= buf_sz64)
                return false;
            const uint64_t span_end = min<uint64_t>(buf_sz64, rva + bytes);
            return rva < r_end && span_end > r_begin;
        };
        uint32_t guard_flags = 0u;
        if (eff_sz >= 0x94u)
            memcpy(&guard_flags, buf + drva + 0x90u, 4u);
        const uint64_t stride = 4u + ((guard_flags >> 28) & 0xFu);
        auto hits_tbl = [&](uint32_t tbl_off, uint32_t cnt_off) -> bool {
            if (cnt_off + 8u > eff_sz)
                return false;
            uint64_t cnt = 0u;
            memcpy(&cnt, buf + drva + cnt_off, 8u);
            if (cnt == 0u || cnt > buf_sz64 / stride)
                return false;
            return hits_va(tbl_off, cnt * stride);
        };
        return hits_va(0x58u, 8u) || hits_va(0x70u, 8u) || hits_va(0x78u, 8u) || hits_tbl(0x80u, 0x88u) ||
               hits_tbl(0xA0u, 0xA8u) || hits_tbl(0xB0u, 0xB8u) || hits_tbl(0x108u, 0x110u);
    };
    if (pack_eligible) {
        const uint32_t sc_begin = sec_code_->VirtualAddress;
        const uint32_t sc_trimmed = PeFile::align_up(total_size_used, pe->section_alignment());
        const uint64_t sc_end = static_cast<uint64_t>(sc_begin) + sc_trimmed;
        if (sc_end > buf_sz64)
            pack_eligible = false;
        for (const auto& rr : active_relocs) {
            if (rr.first < sc_end && rr.second > sc_begin) {
                pack_eligible = false;
                break;
            }
        }
        for (uint32_t di = 0u; di < min<uint32_t>(opt->NumberOfRvaAndSizes, 16u); ++di) {
            if (di == IMAGE_DIRECTORY_ENTRY_SECURITY)
                continue;
            const uint32_t drva = opt->DataDirectory[di].VirtualAddress;
            const uint32_t dsz = opt->DataDirectory[di].Size;
            if (drva != 0u && dsz != 0u && drva<sc_end&& static_cast<uint64_t>(drva) + dsz> sc_begin) {
                pack_eligible = false;
                break;
            }
        }
        if (pack_eligible && overlaps_load_config(sc_begin, sc_end))
            pack_eligible = false;
    }
    PIMAGE_SECTION_HEADER sec_orig_text = pe->section(".text");
    bool text_enc_eligible =
        (pack_eligible && sec_orig_text && sec_orig_text != sec_stub && sec_orig_text != sec_code_ &&
         sec_orig_text != sec_keys && (sec_orig_text->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u &&
         sec_orig_text->PointerToRawData == sec_orig_text->VirtualAddress && sec_orig_text->SizeOfRawData >= 64u);
    if (text_enc_eligible) {
        const uint32_t tb = sec_orig_text->VirtualAddress;
        const uint32_t tv = PeFile::align_up(max(sec_orig_text->Misc.VirtualSize, sec_orig_text->SizeOfRawData), 4096u);
        const uint64_t te = static_cast<uint64_t>(tb) + tv;
        if (te > buf_sz64 || static_cast<uint64_t>(tb) + sec_orig_text->SizeOfRawData > buf_sz64)
            text_enc_eligible = false;
        for (const auto& rr : active_relocs) {
            if (rr.first < te && rr.second > tb) {
                text_enc_eligible = false;
                break;
            }
        }
        for (uint32_t di = 0u; di < min<uint32_t>(opt->NumberOfRvaAndSizes, 16u); ++di) {
            if (di == IMAGE_DIRECTORY_ENTRY_SECURITY)
                continue;
            const uint32_t drva = opt->DataDirectory[di].VirtualAddress;
            const uint32_t dsz = opt->DataDirectory[di].Size;
            if (drva != 0u && dsz != 0u && drva<te&& static_cast<uint64_t>(drva) + dsz> tb) {
                text_enc_eligible = false;
                break;
            }
        }
        if (text_enc_eligible && overlaps_load_config(tb, te))
            text_enc_eligible = false;
    }
    PIMAGE_SECTION_HEADER sec_orig_rdata = pe->section(".rdata");
    const bool rdata_enc_eligible =
        (pack_eligible && sec_orig_rdata && sec_orig_rdata != sec_stub && sec_orig_rdata != sec_code_ &&
         sec_orig_rdata != sec_keys && (sec_orig_rdata->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u &&
         sec_orig_rdata->PointerToRawData == sec_orig_rdata->VirtualAddress &&
         min(sec_orig_rdata->Misc.VirtualSize, sec_orig_rdata->SizeOfRawData) >= 64u &&
         static_cast<uint64_t>(sec_orig_rdata->VirtualAddress) + sec_orig_rdata->SizeOfRawData <= buf_sz64);
    if (has_nt_find) {
        asmjit::x86::Mem peb_mem = x86::qword_ptr(0x60);
        peb_mem.setSegment(x86::gs);
        const bool peb_swap = (ent8_rand32() & 1u) != 0u;
        const x86::Gp peb_r = (ent8_rand32() & 1u) ? x86::rax : x86::r10;
        const x86::Gp peb_t = (peb_r.id() == x86::rax.id()) ? x86::r10 : x86::rax;
        const x86::Gp peb_r32 = peb_r.r32();
        const x86::Gp peb_t32 = peb_t.r32();
        // Branchless PEB flag folding into PE_NDATA_STRIKE_OFF (zero conditional ud2 signposts at EP).
        const uint32_t ngf_split = 0x10u + (ent8_rand32() & 0x3Fu);
        const uint32_t bd_split = 0x41u + (ent8_rand32() & 0x1Fu);
        auto emit_bd_fold = [&]() {
            a.mov(peb_r, peb_mem);
            a.mov(peb_t32, static_cast<int32_t>(bd_split));
            a.sub(peb_t32, static_cast<int32_t>(bd_split - 2u));
            a.movzx(peb_r32, x86::byte_ptr(peb_r, peb_t));
            a.lock().add(x86::dword_ptr(x86::r11, static_cast<int32_t>(ndata_rva + PE_NDATA_STRIKE_OFF)), peb_r32);
        };
        auto emit_ngf_fold = [&]() {
            a.mov(peb_r, peb_mem);
            a.mov(peb_t32, static_cast<int32_t>(0xBCu + ngf_split));
            a.sub(peb_t32, static_cast<int32_t>(ngf_split));
            a.mov(peb_r32, x86::dword_ptr(peb_r, peb_t));
            a.and_(peb_r32, 0x70);
            a.lock().add(x86::dword_ptr(x86::r11, static_cast<int32_t>(ndata_rva + PE_NDATA_STRIKE_OFF)), peb_r32);
        };
        if (peb_swap) {
            emit_ngf_fold();
            emit_bd_fold();
        } else {
            emit_bd_fold();
            emit_ngf_fold();
        }

        // Polymorphic inline walker over PEB -> Ldr -> InMemoryOrderModuleList matching ntdll.dll by hash
        const uint32_t h_ntdll = keyed_hash_cstr("ntdll.dll");
        asmjit::Label nt_after = a.newLabel();
        a.jmp(nt_after);
        a.bind(nt_find);
        emit_peb_resolver_asm(a, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_, 0u, 0u, h_ntdll, 0u, false);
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
        array<x86::Gp, 4> ad_regs = {x86::r11, x86::r12, x86::r15, x86::rbx};
        for (size_t ri = ad_regs.size() - 1; ri > 0; --ri)
            swap(ad_regs[ri], ad_regs[ent8_rand32() % (ri + 1u)]);
        for (const auto& reg : ad_regs)
            a.push(reg);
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
        for (size_t ri = ad_regs.size(); ri > 0; --ri)
            a.pop(ad_regs[ri - 1u]);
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
        emit_tamper_strike(x86::r15, true);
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
        asmjit::Label hdr_match = a.newLabel(), hdr_pre = a.newLabel(), hdr_fail = a.newLabel();
        a.cmp(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
        a.jne(hdr_pre);
        a.cmp(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_ANTIDUMP_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
        a.jne(hdr_pre);
        a.cmp(x86::eax,
              x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_POST_HDR_HASH_OFF - PE_NDATA_SEAL_OFFSET)));
        a.jne(hdr_fail);
        // Recover pre-scrub header hash into r12d so re-entrant TLS callbacks keep win_mix intact.
        a.mov(x86::r12d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, sealed_hdr_hash))));
        a.xor_(x86::r12d, x86::edx);
        a.jmp(hdr_match);
        a.bind(hdr_pre);
        a.cmp(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, sealed_hdr_hash)));
        a.je(hdr_match);
        a.bind(hdr_fail);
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
        const bool tf_rev = (ent8_rand32() & 1u) != 0u;
        a.push(x86::rax);
        if (tf_rev) {
            a.push(x86::rdx);
            a.push(x86::rcx);
        } else {
            a.push(x86::rcx);
            a.push(x86::rdx);
        }
        a.pushfq();
        a.mov(x86::rax, x86::qword_ptr(x86::rsp));
        a.test(x86::eax, 0x100);
        a.jnz(tf_bad);
        a.rdtsc();
        if ((ent8_rand32() & 1u) == 0u) {
            a.shl(x86::rdx, 32);
            a.or_(x86::rax, x86::rdx);
        } else {
            a.mov(x86::ecx, x86::eax);
            a.shl(x86::rdx, 32);
            a.add(x86::rdx, x86::rcx);
            a.mov(x86::rax, x86::rdx);
        }
        a.mov(x86::rcx, x86::qword_ptr(x86::rsp, 40));
        a.cmp(x86::rax, x86::rcx);
        a.jb(tf_tsc_ok);
        a.sub(x86::rax, x86::rcx);
        a.shr(x86::rax, 30);
        a.jnz(tf_bad);
        a.bind(tf_tsc_ok);
        a.popfq();
        if (tf_rev) {
            a.pop(x86::rcx);
            a.pop(x86::rdx);
        } else {
            a.pop(x86::rdx);
            a.pop(x86::rcx);
        }
        a.pop(x86::rax);
        a.ret();
        a.bind(tf_bad);
        emit_tamper_strike(x86::r15, true);
        a.bind(tf_skip_def);
    }
    auto emit_loop_t0_begin = [&]() {
        if (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE)
            return;
        if ((ent8_rand32() & 1u) == 0u)
            a.sub(x86::rsp, 8);
        else
            a.lea(x86::rsp, x86::qword_ptr(x86::rsp, -8));
        const bool t0_rev = (ent8_rand32() & 1u) != 0u;
        if (t0_rev) {
            a.push(x86::rdx);
            a.push(x86::rax);
        } else {
            a.push(x86::rax);
            a.push(x86::rdx);
        }
        a.rdtsc();
        a.shl(x86::rdx, 32);
        if ((ent8_rand32() & 1u) == 0u)
            a.or_(x86::rax, x86::rdx);
        else
            a.add(x86::rax, x86::rdx);
        a.mov(x86::qword_ptr(x86::rsp, 16), x86::rax);
        if (t0_rev) {
            a.pop(x86::rax);
            a.pop(x86::rdx);
        } else {
            a.pop(x86::rdx);
            a.pop(x86::rax);
        }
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

    // Unpack & decrypt sec_code (LZ4 + ARX stream cipher) before any window seal hashes or OEPVM run.
    if (pack_eligible) {
        const uint32_t h_nt_alloc_pk = keyed_hash_cstr("NtAllocateVirtualMemory");
        const uint32_t h_nt_prot_pk = keyed_hash_cstr("NtProtectVirtualMemory");
        const uint32_t h_nt_free_pk = keyed_hash_cstr("NtFreeVirtualMemory");

        asmjit::Label pk_wait = a.newLabel(), pk_go = a.newLabel(), pk_done = a.newLabel();
        asmjit::Label pk_bad_raw = a.newLabel(), pk_bad = a.newLabel();
        asmjit::Label pk_h_meta = a.newLabel(), pk_h_meta_nx = a.newLabel();
        asmjit::Label pk_h_dw = a.newLabel(), pk_h_b_chk = a.newLabel(), pk_h_b = a.newLabel(), pk_h_dn = a.newLabel();
        asmjit::Label pk_dec_dw = a.newLabel(), pk_dec_tail_chk = a.newLabel(), pk_dec_tail = a.newLabel();
        asmjit::Label pk_dec_dn = a.newLabel();
        asmjit::Label pk_raw_copy = a.newLabel(), pk_unp_done = a.newLabel(), pk_zero_skip = a.newLabel();
        asmjit::Label pk_lz4_lp = a.newLabel(), pk_lz4_lit_ext = a.newLabel(), pk_lz4_lit_ok = a.newLabel();
        asmjit::Label pk_lz4_m_ext = a.newLabel(), pk_lz4_m_ok = a.newLabel(), pk_lz4_m_cp = a.newLabel();
        asmjit::Label pk_lz4_dn = a.newLabel();

        // Atomic 0 -> 2 -> 1 guard ensures thread-safe one-time unpack across TLS / DLL attaches.
        a.lea(x86::r14, x86::qword_ptr(x86::r11, static_cast<int32_t>(ndata_rva + PE_NDATA_PACK_FLAG_OFF)));
        a.mov(x86::r13d, 0x00200000);
        a.bind(pk_wait);
        a.xor_(x86::eax, x86::eax);
        a.mov(x86::ecx, 2);
        a.lock().cmpxchg(x86::dword_ptr(x86::r14), x86::ecx);
        a.jz(pk_go);
        a.cmp(x86::eax, 1);
        a.je(pk_done);
        a.cmp(x86::eax, 2);
        a.jne(pk_bad_raw);
        a.dec(x86::r13d);
        a.jz(pk_bad_raw);
        a.pause();
        a.jmp(pk_wait);
        a.bind(pk_bad_raw);
        emit_tamper_strike(x86::r15, true);

        a.bind(pk_go);
        array<x86::Gp, 9> pk_regs = {x86::rbx, x86::rbp, x86::rsi, x86::rdi, x86::r12,
                                     x86::r13, x86::r14, x86::r15, x86::r11};
        for (size_t ri = pk_regs.size() - 1; ri > 0; --ri)
            swap(pk_regs[ri], pk_regs[ent8_rand32() % (ri + 1u)]);
        for (const auto& reg : pk_regs)
            a.push(reg);
        array<int32_t, 15> pk_sl;
        for (int32_t i = 0; i < 15; ++i)
            pk_sl[(size_t)i] = 0x30 + i * 8;
        for (size_t i = pk_sl.size() - 1; i > 0; --i)
            swap(pk_sl[i], pk_sl[ent8_rand32() % (i + 1u)]);
        const int32_t pk_tmp = pk_sl[0], pk_sz = pk_sl[1], pk_base = pk_sl[2];
        const int32_t pk_fn_alloc = pk_sl[3], pk_fn_prot = pk_sl[4], pk_fn_free = pk_sl[5];
        const int32_t pk_img = pk_sl[6], pk_seal = pk_sl[7], pk_hdr_h = pk_sl[8];
        const int32_t pk_old_p = pk_sl[9], pk_sec_base = pk_sl[10], pk_mask_st = pk_sl[11];
        const int32_t pk_spans_left = pk_sl[12], pk_meta_ptr = pk_sl[13], pk_saved_rsp = pk_sl[14];
        const int32_t pk_meta_copy = 0xB0 + static_cast<int32_t>((ent8_rand32() % 4u) * 0x10u);
        const int32_t pk_frame_sz = pk_meta_copy + 0x80;
        a.mov(x86::r13, x86::rsp);
        a.and_(x86::rsp, -16);
        a.sub(x86::rsp, pk_frame_sz);
        a.mov(x86::qword_ptr(x86::rsp, pk_saved_rsp), x86::r13);
        a.mov(x86::qword_ptr(x86::rsp, pk_img), x86::r11);
        a.mov(x86::qword_ptr(x86::rsp, pk_seal), x86::r15);
        a.mov(x86::dword_ptr(x86::rsp, pk_hdr_h), x86::r12d);

        a.lea(x86::rsi, x86::qword_ptr(x86::r11, static_cast<int32_t>(pack_meta_rva)));
        a.lea(x86::rdi, x86::qword_ptr(x86::r11, static_cast<int32_t>(sec_code_->VirtualAddress)));
        a.mov(x86::qword_ptr(x86::rsp, pk_sec_base), x86::rdi);
        // Decrypt masked PackMeta header into [rsp+0x90..0x110) using header-bound rolling ARX mask.
        {
            asmjit::Label pm_dec_lp = a.newLabel();
            a.mov(x86::r8d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.xor_(x86::r8d, x86::r12d);
            a.xor_(x86::r8d, static_cast<int32_t>(pm_mask_salt));
            a.lea(x86::rdi, x86::qword_ptr(x86::rsp, pk_meta_copy));
            a.xor_(x86::ecx, x86::ecx);
            a.bind(pm_dec_lp);
            a.imul(x86::r8d, x86::r8d, static_cast<int32_t>(pm_mask_mul));
            a.add(x86::r8d, static_cast<int32_t>(pm_mask_add));
            a.rol(x86::r8d, pm_mask_rot);
            a.mov(x86::eax, x86::dword_ptr(x86::rsi, x86::rcx, 2));
            a.cmp(x86::ecx, 9);
            asmjit::Label pm_dec_w = a.newLabel();
            a.je(pm_dec_w);
            a.xor_(x86::eax, x86::r8d);
            a.bind(pm_dec_w);
            a.mov(x86::dword_ptr(x86::rdi, x86::rcx, 2), x86::eax);
            a.inc(x86::ecx);
            a.cmp(x86::ecx, 32);
            a.jb(pm_dec_lp);
            a.mov(x86::qword_ptr(x86::rsp, pk_meta_ptr), x86::rdi);
            a.mov(x86::rdi, x86::qword_ptr(x86::rsp, pk_sec_base));
            a.mov(x86::rsi, x86::qword_ptr(x86::rsp, pk_meta_ptr)); // decrypted PackMeta copy for bounds checks
        }

        // Sanity-check decrypted PackMeta bounds (sec_code + optional .text + optional .rdata spans).
        a.mov(x86::eax, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, unpacked_len))));
        a.mov(x86::ebx, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, blob_len))));
        a.mov(x86::ecx, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, raw_len))));
        a.mov(x86::edx, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, virt_len))));
        a.cmp(x86::eax, 256);
        a.jb(pk_bad);
        a.cmp(x86::eax, x86::edx);
        a.ja(pk_bad);
        a.test(x86::ebx, x86::ebx);
        a.jz(pk_bad);
        a.cmp(x86::ebx, x86::ecx);
        a.ja(pk_bad);
        a.cmp(x86::ecx, 16);
        a.jb(pk_bad);
        a.cmp(x86::ecx, x86::edx);
        a.ja(pk_bad);
        a.cmp(x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, mode))), 1);
        a.ja(pk_bad);
        {
            asmjit::Label pk_t_ok = a.newLabel();
            a.mov(x86::eax, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, text_rva))));
            a.test(x86::eax, x86::eax);
            a.jz(pk_t_ok);
            a.mov(x86::eax, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, text_enc_len))));
            a.mov(x86::edx, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, text_virt_len))));
            a.cmp(x86::eax, 64);
            a.jb(pk_bad);
            a.cmp(x86::eax, x86::edx);
            a.ja(pk_bad);
            a.bind(pk_t_ok);
        }
        a.cmp(x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, rdata_span_cnt))),
              static_cast<int32_t>(kMaxRdataSpans));
        a.ja(pk_bad);

        // Verify keyed hash of full masked PackMeta page [0..4096) (excluding cipher_fnv),
        // full on-disk sec_code ciphertext [0..raw_len), optional encrypted .text, and optional encrypted .rdata spans.
        asmjit::Label pk_th_skip = a.newLabel(), pk_th_dw = a.newLabel(), pk_th_b_chk = a.newLabel();
        asmjit::Label pk_th_b = a.newLabel(), pk_rh_lp = a.newLabel(), pk_rh_dw = a.newLabel();
        asmjit::Label pk_rh_bc = a.newLabel(), pk_rh_b = a.newLabel(), pk_rh_nx = a.newLabel();
        asmjit::Label pk_rh_skip = a.newLabel();
        a.mov(x86::r11, x86::qword_ptr(x86::rsp, pk_img));
        a.lea(x86::r14, x86::qword_ptr(x86::r11, static_cast<int32_t>(pack_meta_rva))); // raw masked page
        a.mov(x86::eax, static_cast<int32_t>(seal_hash_basis_));
        a.xor_(x86::ebx, x86::ebx);
        a.bind(pk_h_meta);
        a.cmp(x86::ebx, 1024);
        a.jae(pk_h_dw);
        a.cmp(x86::ebx, 9);
        a.je(pk_h_meta_nx);
        a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rbx, 2));
        a.xor_(x86::eax, x86::edx);
        a.imul(x86::eax, x86::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x86::eax, seal_hash_rot_);
        a.bind(pk_h_meta_nx);
        a.inc(x86::ebx);
        a.jmp(pk_h_meta);

        a.bind(pk_h_dw);
        a.cmp(x86::ecx, 4);
        a.jb(pk_h_b_chk);
        a.mov(x86::edx, x86::dword_ptr(x86::rdi));
        a.xor_(x86::eax, x86::edx);
        a.imul(x86::eax, x86::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x86::eax, seal_hash_rot_);
        a.add(x86::rdi, 4);
        a.sub(x86::ecx, 4);
        a.jmp(pk_h_dw);
        a.bind(pk_h_b_chk);
        a.test(x86::ecx, x86::ecx);
        a.jz(pk_th_skip);
        a.bind(pk_h_b);
        a.movzx(x86::edx, x86::byte_ptr(x86::rdi));
        a.xor_(x86::eax, x86::edx);
        a.imul(x86::eax, x86::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x86::eax, seal_hash_rot_);
        a.inc(x86::rdi);
        a.dec(x86::ecx);
        a.jnz(pk_h_b);
        a.bind(pk_th_skip);
        a.mov(x86::edx, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, text_rva))));
        a.test(x86::edx, x86::edx);
        a.jz(pk_rh_skip);
        a.mov(x86::rdi, x86::qword_ptr(x86::rsp, pk_img));
        a.add(x86::rdi, x86::rdx);
        a.mov(x86::ecx, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, text_enc_len))));
        a.bind(pk_th_dw);
        a.cmp(x86::ecx, 4);
        a.jb(pk_th_b_chk);
        a.mov(x86::edx, x86::dword_ptr(x86::rdi));
        a.xor_(x86::eax, x86::edx);
        a.imul(x86::eax, x86::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x86::eax, seal_hash_rot_);
        a.add(x86::rdi, 4);
        a.sub(x86::ecx, 4);
        a.jmp(pk_th_dw);
        a.bind(pk_th_b_chk);
        a.test(x86::ecx, x86::ecx);
        a.jz(pk_rh_skip);
        a.bind(pk_th_b);
        a.movzx(x86::edx, x86::byte_ptr(x86::rdi));
        a.xor_(x86::eax, x86::edx);
        a.imul(x86::eax, x86::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x86::eax, seal_hash_rot_);
        a.inc(x86::rdi);
        a.dec(x86::ecx);
        a.jnz(pk_th_b);
        a.bind(pk_rh_skip);
        // Hash encrypted .rdata spans when rdata_span_cnt > 0.
        a.mov(x86::r9d, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, rdata_span_cnt))));
        a.test(x86::r9d, x86::r9d);
        a.jz(pk_h_dn);
        a.mov(x86::r15, x86::qword_ptr(x86::rsp, pk_seal));
        a.mov(x86::r8d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x86::r8d, x86::dword_ptr(x86::rsp, pk_hdr_h));
        a.xor_(x86::r8d, static_cast<int32_t>(pm_mask_salt ^ 0x5A3D1C9Bu));
        a.lea(x86::r10, x86::qword_ptr(x86::r14, static_cast<int32_t>(kPackMetaSpansOff)));
        a.bind(pk_rh_lp);
        a.imul(x86::r8d, x86::r8d, static_cast<int32_t>(pm_mask_mul));
        a.add(x86::r8d, static_cast<int32_t>(pm_mask_add));
        a.rol(x86::r8d, pm_mask_rot);
        a.mov(x86::ebx, x86::dword_ptr(x86::r10, 0));
        a.xor_(x86::ebx, x86::r8d); // span rva
        a.imul(x86::r8d, x86::r8d, static_cast<int32_t>(pm_mask_mul));
        a.add(x86::r8d, static_cast<int32_t>(pm_mask_add));
        a.rol(x86::r8d, pm_mask_rot);
        a.mov(x86::ecx, x86::dword_ptr(x86::r10, 4));
        a.xor_(x86::ecx, x86::r8d); // span len
        a.add(x86::r10, 8);
        a.mov(x86::rdi, x86::qword_ptr(x86::rsp, pk_img));
        a.add(x86::rdi, x86::rbx);
        a.bind(pk_rh_dw);
        a.cmp(x86::ecx, 4);
        a.jb(pk_rh_bc);
        a.mov(x86::edx, x86::dword_ptr(x86::rdi));
        a.xor_(x86::eax, x86::edx);
        a.imul(x86::eax, x86::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x86::eax, seal_hash_rot_);
        a.add(x86::rdi, 4);
        a.sub(x86::ecx, 4);
        a.jmp(pk_rh_dw);
        a.bind(pk_rh_bc);
        a.test(x86::ecx, x86::ecx);
        a.jz(pk_rh_nx);
        a.bind(pk_rh_b);
        a.movzx(x86::edx, x86::byte_ptr(x86::rdi));
        a.xor_(x86::eax, x86::edx);
        a.imul(x86::eax, x86::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x86::eax, seal_hash_rot_);
        a.inc(x86::rdi);
        a.dec(x86::ecx);
        a.jnz(pk_rh_b);
        a.bind(pk_rh_nx);
        a.dec(x86::r9d);
        a.jnz(pk_rh_lp);
        a.bind(pk_h_dn);
        a.mov(x86::r11, x86::qword_ptr(x86::rsp, pk_img));
        a.mov(x86::r15, x86::qword_ptr(x86::rsp, pk_seal));
        a.cmp(x86::eax, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, cipher_fnv))));
        a.jne(pk_bad);

        // Resolve NtAllocateVirtualMemory, NtProtectVirtualMemory, NtFreeVirtualMemory.
        auto pk_resolve_nt = [&](uint32_t hash_val, int32_t slot_off) {
            a.mov(x86::ecx, static_cast<int32_t>(hash_val));
            a.call(nt_find);
            a.test(x86::rax, x86::rax);
            a.jz(pk_bad);
            a.mov(x86::qword_ptr(x86::rsp, slot_off), x86::rax);
        };
        pk_resolve_nt(h_nt_alloc_pk, pk_fn_alloc);
        pk_resolve_nt(h_nt_prot_pk, pk_fn_prot);
        pk_resolve_nt(h_nt_free_pk, pk_fn_free);

        // Allocate temporary PAGE_READWRITE staging buffer for decrypted blob.
        a.mov(x86::rsi, x86::qword_ptr(x86::rsp, pk_meta_ptr));
        a.mov(x86::eax, x86::dword_ptr(x86::rsi, static_cast<int32_t>(offsetof(PackMeta, raw_len))));
        a.add(x86::eax, 0xFFF);
        a.and_(x86::eax, ~0xFFF);
        a.mov(x86::qword_ptr(x86::rsp, pk_tmp), 0);
        a.mov(x86::qword_ptr(x86::rsp, pk_sz), x86::rax);
        a.mov(x86::qword_ptr(x86::rsp, 0x20), 0x3000); // MEM_COMMIT | MEM_RESERVE
        a.mov(x86::qword_ptr(x86::rsp, 0x28), 0x04);   // PAGE_READWRITE
        a.lea(x86::r9, x86::qword_ptr(x86::rsp, pk_sz));
        a.xor_(x86::r8d, x86::r8d);
        a.lea(x86::rdx, x86::qword_ptr(x86::rsp, pk_tmp));
        emit_poly_rcx_neg1();
        a.call(x86::qword_ptr(x86::rsp, pk_fn_alloc));
        a.test(x86::eax, x86::eax);
        a.jnz(pk_bad);

        // Copy encrypted blob into staging buffer and decrypt in-place.
        a.cld();
        a.mov(x86::r14, x86::qword_ptr(x86::rsp, pk_tmp));      // tmp_base
        a.mov(x86::r13, x86::qword_ptr(x86::rsp, pk_meta_ptr)); // meta_ptr
        a.mov(x86::rsi, x86::qword_ptr(x86::rsp, pk_sec_base)); // sec_base
        a.mov(x86::rdi, x86::r14);
        a.mov(x86::ecx, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, blob_len))));
        a.rep().movsb();

        a.mov(x86::r15, x86::qword_ptr(x86::rsp, pk_seal));
        a.mov(x86::r8d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x86::r8d, x86::dword_ptr(x86::rsp, pk_hdr_h));
        a.xor_(x86::r8d, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, pack_salt))));
        a.mov(x86::r9d, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, ks_mul))));
        a.mov(x86::r10d, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, ks_add))));
        a.mov(x86::ecx, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, ks_rot))));
        a.mov(x86::edi, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, blob_len))));
        a.xor_(x86::ebx, x86::ebx);
        a.bind(pk_dec_dw);
        a.mov(x86::eax, x86::ebx);
        a.add(x86::eax, 4);
        a.cmp(x86::eax, x86::edi);
        a.ja(pk_dec_tail_chk);
        a.imul(x86::r8d, x86::r9d);
        a.add(x86::r8d, x86::r10d);
        a.rol(x86::r8d, x86::cl);
        a.xor_(x86::dword_ptr(x86::r14, x86::rbx), x86::r8d);
        if ((ent8_rand32() & 1u) == 0u)
            a.add(x86::ebx, 4);
        else
            a.lea(x86::ebx, x86::dword_ptr(x86::rbx, 4));
        a.jmp(pk_dec_dw);
        a.bind(pk_dec_tail_chk);
        a.cmp(x86::ebx, x86::edi);
        a.jae(pk_dec_dn);
        a.imul(x86::r8d, x86::r9d);
        a.add(x86::r8d, x86::r10d);
        a.rol(x86::r8d, x86::cl);
        a.bind(pk_dec_tail);
        a.xor_(x86::byte_ptr(x86::r14, x86::rbx), x86::r8b);
        a.shr(x86::r8d, 8);
        a.inc(x86::ebx);
        a.cmp(x86::ebx, x86::edi);
        a.jb(pk_dec_tail);
        a.bind(pk_dec_dn);

        // Temporarily switch sec_code to PAGE_READWRITE (zero RWX).
        a.mov(x86::r13, x86::qword_ptr(x86::rsp, pk_meta_ptr));
        a.mov(x86::rax, x86::qword_ptr(x86::rsp, pk_sec_base));
        a.mov(x86::qword_ptr(x86::rsp, pk_base), x86::rax); // prot_base
        a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, virt_len))));
        a.mov(x86::qword_ptr(x86::rsp, pk_sz), x86::rax); // prot_sz
        emit_poly_nt_prot(pk_fn_prot, pk_base, pk_sz, pk_old_p, 0x04u, -1);
        a.test(x86::eax, x86::eax);
        a.jnz(pk_bad);

        // Unpack staging buffer into sec_code (mode 1 = LZ4 raw block, mode 0 = raw copy).
        a.cld();
        a.mov(x86::r13, x86::qword_ptr(x86::rsp, pk_meta_ptr));
        a.mov(x86::rsi, x86::qword_ptr(x86::rsp, pk_tmp));      // src = tmp_base
        a.mov(x86::rdi, x86::qword_ptr(x86::rsp, pk_sec_base)); // dst = sec_base
        a.cmp(x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, mode))), 0);
        a.je(pk_raw_copy);

        // Bounds-checked PIC x64 LZ4 block decompressor.
        a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, blob_len))));
        a.lea(x86::r12, x86::qword_ptr(x86::rsi, x86::rax)); // src_end
        a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, unpacked_len))));
        a.lea(x86::r14, x86::qword_ptr(x86::rdi, x86::rax)); // dst_end
        a.mov(x86::r9, x86::rdi);                            // dst_base

        a.bind(pk_lz4_lp);
        a.cmp(x86::rsi, x86::r12);
        a.jae(pk_bad);
        a.movzx(x86::r8d, x86::byte_ptr(x86::rsi)); // token
        a.inc(x86::rsi);
        a.mov(x86::eax, x86::r8d);
        a.shr(x86::eax, 4);
        a.cmp(x86::eax, 15);
        a.jne(pk_lz4_lit_ok);
        a.bind(pk_lz4_lit_ext);
        a.cmp(x86::rsi, x86::r12);
        a.jae(pk_bad);
        a.movzx(x86::edx, x86::byte_ptr(x86::rsi));
        a.inc(x86::rsi);
        a.add(x86::eax, x86::edx);
        a.jc(pk_bad);
        a.cmp(x86::edx, 255);
        a.je(pk_lz4_lit_ext);
        a.bind(pk_lz4_lit_ok);
        a.mov(x86::rdx, x86::r12);
        a.sub(x86::rdx, x86::rsi);
        a.cmp(x86::rax, x86::rdx);
        a.ja(pk_bad);
        a.mov(x86::rdx, x86::r14);
        a.sub(x86::rdx, x86::rdi);
        a.cmp(x86::rax, x86::rdx);
        a.ja(pk_bad);
        a.mov(x86::ecx, x86::eax);
        if ((ent8_rand32() & 1u) == 0u) {
            a.rep().movsb();
        } else {
            asmjit::Label lc_lp = a.newLabel(), lc_dn = a.newLabel();
            a.test(x86::ecx, x86::ecx);
            a.jz(lc_dn);
            a.bind(lc_lp);
            a.mov(x86::dl, x86::byte_ptr(x86::rsi));
            a.mov(x86::byte_ptr(x86::rdi), x86::dl);
            a.lea(x86::rsi, x86::qword_ptr(x86::rsi, 1));
            a.lea(x86::rdi, x86::qword_ptr(x86::rdi, 1));
            a.sub(x86::ecx, 1);
            a.jnz(lc_lp);
            a.bind(lc_dn);
        }

        a.cmp(x86::rsi, x86::r12);
        a.je(pk_lz4_dn);
        a.mov(x86::rdx, x86::r12);
        a.sub(x86::rdx, x86::rsi);
        a.cmp(x86::rdx, 2);
        a.jb(pk_bad);
        a.movzx(x86::edx, x86::word_ptr(x86::rsi));
        a.add(x86::rsi, 2);
        a.test(x86::edx, x86::edx);
        a.jz(pk_bad);
        a.mov(x86::rax, x86::rdi);
        a.sub(x86::rax, x86::r9);
        a.cmp(x86::rdx, x86::rax);
        a.ja(pk_bad);
        a.mov(x86::r10, x86::rdi);
        a.sub(x86::r10, x86::rdx);

        a.mov(x86::eax, x86::r8d);
        a.and_(x86::eax, 15);
        a.cmp(x86::eax, 15);
        a.jne(pk_lz4_m_ok);
        a.bind(pk_lz4_m_ext);
        a.cmp(x86::rsi, x86::r12);
        a.jae(pk_bad);
        a.movzx(x86::edx, x86::byte_ptr(x86::rsi));
        a.inc(x86::rsi);
        a.add(x86::eax, x86::edx);
        a.jc(pk_bad);
        a.cmp(x86::edx, 255);
        a.je(pk_lz4_m_ext);
        a.bind(pk_lz4_m_ok);
        a.add(x86::eax, 4);
        a.jc(pk_bad);
        a.mov(x86::rdx, x86::r14);
        a.sub(x86::rdx, x86::rdi);
        a.cmp(x86::rax, x86::rdx);
        a.ja(pk_bad);
        a.mov(x86::ecx, x86::eax);
        a.bind(pk_lz4_m_cp);
        a.mov(x86::dl, x86::byte_ptr(x86::r10));
        a.mov(x86::byte_ptr(x86::rdi), x86::dl);
        if ((ent8_rand32() & 1u) == 0u) {
            a.inc(x86::r10);
            a.inc(x86::rdi);
            a.dec(x86::ecx);
        } else {
            a.lea(x86::rdi, x86::qword_ptr(x86::rdi, 1));
            a.lea(x86::r10, x86::qword_ptr(x86::r10, 1));
            a.sub(x86::ecx, 1);
        }
        a.jnz(pk_lz4_m_cp);
        a.jmp(pk_lz4_lp);

        a.bind(pk_lz4_dn);
        a.cmp(x86::rdi, x86::r14);
        a.jne(pk_bad);
        a.jmp(pk_unp_done);

        a.bind(pk_raw_copy);
        a.mov(x86::ecx, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, unpacked_len))));
        a.rep().movsb();

        a.bind(pk_unp_done);
        // Zero any trailing file-alignment bytes when raw_len > unpacked_len (incompressible fallback).
        a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, unpacked_len))));
        a.mov(x86::ecx, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, raw_len))));
        a.cmp(x86::ecx, x86::eax);
        a.jbe(pk_zero_skip);
        a.sub(x86::ecx, x86::eax);
        a.mov(x86::rdi, x86::qword_ptr(x86::rsp, pk_sec_base));
        a.add(x86::rdi, x86::rax);
        emit_poly_zero_mem(x86::rdi, 0u, true, x86::ecx);
        a.bind(pk_zero_skip);

        // Restore sec_code to PAGE_EXECUTE_READ.
        a.mov(x86::rax, x86::qword_ptr(x86::rsp, pk_sec_base));
        a.mov(x86::qword_ptr(x86::rsp, pk_base), x86::rax);
        a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, virt_len))));
        a.mov(x86::qword_ptr(x86::rsp, pk_sz), x86::rax);
        emit_poly_nt_prot(pk_fn_prot, pk_base, pk_sz, pk_old_p, 0x20u, -1);
        a.test(x86::eax, x86::eax);
        a.jnz(pk_bad);

        // Wipe and release temporary staging buffer.
        a.mov(x86::r13, x86::qword_ptr(x86::rsp, pk_meta_ptr));
        a.mov(x86::rdi, x86::qword_ptr(x86::rsp, pk_tmp));
        a.mov(x86::ecx, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, blob_len))));
        emit_poly_zero_mem(x86::rdi, 0u, true, x86::ecx);
        a.mov(x86::qword_ptr(x86::rsp, pk_base), 0);
        a.mov(x86::r9d, 0x8000); // MEM_RELEASE
        a.lea(x86::r8, x86::qword_ptr(x86::rsp, pk_base));
        a.lea(x86::rdx, x86::qword_ptr(x86::rsp, pk_tmp));
        emit_poly_rcx_neg1();
        a.call(x86::qword_ptr(x86::rsp, pk_fn_free));

        // Decrypt original .text in-place (zero RWX) when text_rva != 0.
        {
            asmjit::Label td_skip = a.newLabel(), td_dw = a.newLabel(), td_tc = a.newLabel();
            asmjit::Label td_tl = a.newLabel(), td_dn = a.newLabel();
            a.mov(x86::r13, x86::qword_ptr(x86::rsp, pk_meta_ptr));
            a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, text_rva))));
            a.test(x86::eax, x86::eax);
            a.jz(td_skip);
            a.mov(x86::r14, x86::qword_ptr(x86::rsp, pk_img));
            a.add(x86::r14, x86::rax); // r14 = image_base + text_rva
            a.mov(x86::qword_ptr(x86::rsp, pk_base), x86::r14);
            a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, text_virt_len))));
            a.mov(x86::qword_ptr(x86::rsp, pk_sz), x86::rax);
            emit_poly_nt_prot(pk_fn_prot, pk_base, pk_sz, pk_old_p, 0x04u, -1);
            a.test(x86::eax, x86::eax);
            a.jnz(pk_bad);

            a.mov(x86::r13, x86::qword_ptr(x86::rsp, pk_meta_ptr));
            a.mov(x86::r15, x86::qword_ptr(x86::rsp, pk_seal));
            a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, text_rva))));
            a.mov(x86::r14, x86::qword_ptr(x86::rsp, pk_img));
            a.add(x86::r14, x86::rax);
            a.mov(x86::r8d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.xor_(x86::r8d, x86::dword_ptr(x86::rsp, pk_hdr_h));
            a.xor_(x86::r8d, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, text_salt))));
            a.mov(x86::r9d, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, text_ks_mul))));
            a.mov(x86::r10d, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, text_ks_add))));
            a.mov(x86::ecx, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, text_ks_rot))));
            a.mov(x86::edi, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, text_enc_len))));
            a.xor_(x86::ebx, x86::ebx);
            a.bind(td_dw);
            a.mov(x86::eax, x86::ebx);
            a.add(x86::eax, 4);
            a.cmp(x86::eax, x86::edi);
            a.ja(td_tc);
            a.imul(x86::r8d, x86::r9d);
            a.add(x86::r8d, x86::r10d);
            a.rol(x86::r8d, x86::cl);
            a.xor_(x86::dword_ptr(x86::r14, x86::rbx), x86::r8d);
            if ((ent8_rand32() & 1u) == 0u)
                a.add(x86::ebx, 4);
            else
                a.lea(x86::ebx, x86::dword_ptr(x86::rbx, 4));
            a.jmp(td_dw);
            a.bind(td_tc);
            a.cmp(x86::ebx, x86::edi);
            a.jae(td_dn);
            a.imul(x86::r8d, x86::r9d);
            a.add(x86::r8d, x86::r10d);
            a.rol(x86::r8d, x86::cl);
            a.bind(td_tl);
            a.xor_(x86::byte_ptr(x86::r14, x86::rbx), x86::r8b);
            a.shr(x86::r8d, 8);
            a.inc(x86::ebx);
            a.cmp(x86::ebx, x86::edi);
            a.jb(td_tl);
            a.bind(td_dn);

            a.mov(x86::r13, x86::qword_ptr(x86::rsp, pk_meta_ptr));
            a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, text_rva))));
            a.mov(x86::r14, x86::qword_ptr(x86::rsp, pk_img));
            a.add(x86::r14, x86::rax);
            a.mov(x86::qword_ptr(x86::rsp, pk_base), x86::r14);
            a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, text_virt_len))));
            a.mov(x86::qword_ptr(x86::rsp, pk_sz), x86::rax);
            emit_poly_nt_prot(pk_fn_prot, pk_base, pk_sz, pk_old_p, 0x20u, -1);
            a.test(x86::eax, x86::eax);
            a.jnz(pk_bad);
            a.bind(td_skip);
        }

        // Decrypt reloc/dir/lazy-free .rdata spans in-place (preserving original protection, zero RWX).
        {
            asmjit::Label rd_skip = a.newLabel(), rd_lp = a.newLabel();
            asmjit::Label rd_dw = a.newLabel(), rd_tc = a.newLabel(), rd_tl = a.newLabel(), rd_nx = a.newLabel();
            a.mov(x86::r13, x86::qword_ptr(x86::rsp, pk_meta_ptr));
            a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, rdata_span_cnt))));
            a.test(x86::eax, x86::eax);
            a.jz(rd_skip);
            a.mov(x86::dword_ptr(x86::rsp, pk_spans_left), x86::eax);
            a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, rdata_sec_rva))));
            a.mov(x86::r14, x86::qword_ptr(x86::rsp, pk_img));
            a.add(x86::r14, x86::rax);
            a.mov(x86::qword_ptr(x86::rsp, pk_base), x86::r14);
            a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, rdata_sec_vsz))));
            a.mov(x86::qword_ptr(x86::rsp, pk_sz), x86::rax);
            emit_poly_nt_prot(pk_fn_prot, pk_base, pk_sz, pk_old_p, 0x04u, -1);
            a.test(x86::eax, x86::eax);
            a.jnz(pk_bad);

            a.mov(x86::eax, x86::dword_ptr(x86::rsp, pk_old_p));
            a.mov(x86::dword_ptr(x86::rsp, pk_tmp), x86::eax); // saved old_prot
            a.mov(x86::r15, x86::qword_ptr(x86::rsp, pk_seal));
            a.mov(x86::r13, x86::qword_ptr(x86::rsp, pk_meta_ptr));
            a.mov(x86::r8d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.xor_(x86::r8d, x86::dword_ptr(x86::rsp, pk_hdr_h));
            a.mov(x86::eax, x86::r8d);
            a.xor_(x86::eax, static_cast<int32_t>(pm_mask_salt ^ 0x5A3D1C9Bu));
            a.mov(x86::dword_ptr(x86::rsp, pk_mask_st), x86::eax);
            a.xor_(x86::r8d, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, rdata_salt))));
            a.mov(x86::dword_ptr(x86::rsp, pk_sz), x86::r8d); // rdata_ks_state
            a.mov(x86::r11, x86::qword_ptr(x86::rsp, pk_img));
            a.lea(x86::rax, x86::qword_ptr(x86::r11, static_cast<int32_t>(pack_meta_rva + kPackMetaSpansOff)));
            a.mov(x86::qword_ptr(x86::rsp, pk_base), x86::rax); // span_ptr

            a.bind(rd_lp);
            a.mov(x86::rsi, x86::qword_ptr(x86::rsp, pk_base));
            a.mov(x86::r8d, x86::dword_ptr(x86::rsp, pk_mask_st));
            a.imul(x86::r8d, x86::r8d, static_cast<int32_t>(pm_mask_mul));
            a.add(x86::r8d, static_cast<int32_t>(pm_mask_add));
            a.rol(x86::r8d, pm_mask_rot);
            a.mov(x86::eax, x86::dword_ptr(x86::rsi, 0));
            a.xor_(x86::eax, x86::r8d); // span_rva
            a.imul(x86::r8d, x86::r8d, static_cast<int32_t>(pm_mask_mul));
            a.add(x86::r8d, static_cast<int32_t>(pm_mask_add));
            a.rol(x86::r8d, pm_mask_rot);
            a.mov(x86::edi, x86::dword_ptr(x86::rsi, 4));
            a.xor_(x86::edi, x86::r8d); // span_len
            a.mov(x86::dword_ptr(x86::rsp, pk_mask_st), x86::r8d);
            a.add(x86::rsi, 8);
            a.mov(x86::qword_ptr(x86::rsp, pk_base), x86::rsi);

            a.mov(x86::r14, x86::qword_ptr(x86::rsp, pk_img));
            a.add(x86::r14, x86::rax);
            a.mov(x86::r13, x86::qword_ptr(x86::rsp, pk_meta_ptr));
            a.mov(x86::r8d, x86::dword_ptr(x86::rsp, pk_sz));
            a.mov(x86::r9d, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, rdata_ks_mul))));
            a.mov(x86::r10d, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, rdata_ks_add))));
            a.mov(x86::ecx, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, rdata_ks_rot))));
            a.xor_(x86::ebx, x86::ebx);
            a.bind(rd_dw);
            a.mov(x86::eax, x86::ebx);
            a.add(x86::eax, 4);
            a.cmp(x86::eax, x86::edi);
            a.ja(rd_tc);
            a.imul(x86::r8d, x86::r9d);
            a.add(x86::r8d, x86::r10d);
            a.rol(x86::r8d, x86::cl);
            a.xor_(x86::dword_ptr(x86::r14, x86::rbx), x86::r8d);
            if ((ent8_rand32() & 1u) == 0u)
                a.add(x86::ebx, 4);
            else
                a.lea(x86::ebx, x86::dword_ptr(x86::rbx, 4));
            a.jmp(rd_dw);
            a.bind(rd_tc);
            a.cmp(x86::ebx, x86::edi);
            a.jae(rd_nx);
            a.imul(x86::r8d, x86::r9d);
            a.add(x86::r8d, x86::r10d);
            a.rol(x86::r8d, x86::cl);
            a.mov(x86::r9d, x86::r8d);
            a.bind(rd_tl);
            a.xor_(x86::byte_ptr(x86::r14, x86::rbx), x86::r9b);
            a.shr(x86::r9d, 8);
            a.inc(x86::ebx);
            a.cmp(x86::ebx, x86::edi);
            a.jb(rd_tl);
            a.bind(rd_nx);
            a.mov(x86::dword_ptr(x86::rsp, pk_sz), x86::r8d);
            a.dec(x86::dword_ptr(x86::rsp, pk_spans_left));
            a.jnz(rd_lp);

            // Restore original .rdata page protection.
            a.mov(x86::r13, x86::qword_ptr(x86::rsp, pk_meta_ptr));
            a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, rdata_sec_rva))));
            a.mov(x86::r14, x86::qword_ptr(x86::rsp, pk_img));
            a.add(x86::r14, x86::rax);
            a.mov(x86::qword_ptr(x86::rsp, pk_base), x86::r14);
            a.mov(x86::eax, x86::dword_ptr(x86::r13, static_cast<int32_t>(offsetof(PackMeta, rdata_sec_vsz))));
            a.mov(x86::qword_ptr(x86::rsp, pk_sz), x86::rax);
            emit_poly_nt_prot(pk_fn_prot, pk_base, pk_sz, pk_old_p, 0u, pk_tmp);
            a.test(x86::eax, x86::eax);
            a.jnz(pk_bad);
            a.bind(rd_skip);
        }

        // Wipe stack-decrypted PackMeta copy before returning.
        a.lea(x86::rdi, x86::qword_ptr(x86::rsp, pk_meta_copy));
        emit_poly_zero_mem(x86::rdi, 128u, false, x86::ecx);
        a.mov(x86::r15, x86::qword_ptr(x86::rsp, pk_seal));
        a.mov(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_PACK_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
        a.mov(x86::rsp, x86::qword_ptr(x86::rsp, pk_saved_rsp));
        for (size_t ri = pk_regs.size(); ri > 0; --ri)
            a.pop(pk_regs[ri - 1u]);
        a.jmp(pk_done);

        a.bind(pk_bad);
        a.mov(x86::r15, x86::qword_ptr(x86::rsp, pk_seal));
        emit_tamper_strike(x86::r15, true);
        a.bind(pk_done);
    }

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
        // Unmask window rva (field 0) and len (field 1) from session_salt + kSealDomWinMeta.
        a.mov(x86::esi, x86::dword_ptr(x86::r15, x86::r14, 0, (int32_t)offsetof(Ent8SealHeader, windows)));
        a.lea(x86::edx, x86::dword_ptr(x86::rbx, 0));
        a.shl(x86::edx, 2);
        a.add(x86::edx, (int32_t)kSealDomWinMeta);
        a.xor_(x86::edx, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
        a.rol(x86::edx, seal_hash_rot_);
        a.xor_(x86::esi, x86::edx);
        a.lea(x86::rdi, x86::qword_ptr(x86::r11, x86::rsi));
        a.mov(x86::ecx, x86::dword_ptr(x86::r15, x86::r14, 0, (int32_t)offsetof(Ent8SealHeader, windows) + 4));
        a.lea(x86::edx, x86::dword_ptr(x86::rbx, 0));
        a.shl(x86::edx, 2);
        a.add(x86::edx, (int32_t)(kSealDomWinMeta + 1u));
        a.xor_(x86::edx, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
        a.rol(x86::edx, seal_hash_rot_);
        a.xor_(x86::ecx, x86::edx);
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
            // Skip flags == 7 (post-init .rdata self-sealed inside init_go) and flags == 5 post-init.
            {
                asmjit::Label chk_this_ew = a.newLabel();
                a.mov(x86::rcx, x86::rbx);
                a.shl(x86::rcx, 4);
                a.mov(x86::eax, x86::dword_ptr(x86::r14, x86::rcx, 0, 20));
                a.mov(x86::edx, x86::ebx);
                a.shl(x86::edx, 2);
                a.add(x86::edx, (int32_t)(kSealDomWinMeta + 16u * 4u + 2u));
                a.xor_(x86::edx, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
                a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
                a.rol(x86::edx, seal_hash_rot_);
                a.xor_(x86::eax, x86::edx);
                a.cmp(x86::eax, 7);
                a.je(ew_match);
                a.cmp(x86::eax, 5);
                a.jne(chk_this_ew);
                a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
                a.je(ew_match);
                a.bind(chk_this_ew);
            }
            a.push(x86::r14);
            a.mov(x86::rcx, x86::rbx);
            a.shl(x86::rcx, 4);
            a.mov(x86::esi, x86::dword_ptr(x86::r14, x86::rcx, 0, 8));
            a.mov(x86::edx, x86::ebx);
            a.shl(x86::edx, 2);
            a.add(x86::edx, (int32_t)(kSealDomWinMeta + 16u * 4u + 0u));
            a.xor_(x86::edx, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
            a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
            a.rol(x86::edx, seal_hash_rot_);
            a.xor_(x86::esi, x86::edx);
            a.lea(x86::rdi, x86::qword_ptr(x86::r11, x86::rsi));
            a.mov(x86::ecx, x86::dword_ptr(x86::r14, x86::rcx, 0, 12));
            a.mov(x86::edx, x86::ebx);
            a.shl(x86::edx, 2);
            a.add(x86::edx, (int32_t)(kSealDomWinMeta + 16u * 4u + 1u));
            a.xor_(x86::edx, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
            a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
            a.rol(x86::edx, seal_hash_rot_);
            a.xor_(x86::ecx, x86::edx);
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
            a.imul(x86::eax, idx_reg32, (int32_t)cipher_c_.tbl_c0);
            a.add(x86::eax, x86::ebp);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::eax, x86::ecx);
            a.imul(x86::eax, x86::eax, (int32_t)cipher_c_.tbl_c0);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 13);
            a.xor_(x86::eax, x86::ecx);
            a.imul(x86::eax, x86::eax, (int32_t)tbl_mul);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::eax, x86::ecx);
        } else if (tbl_mode == 2u) {
            a.imul(x86::eax, idx_reg32, (int32_t)cipher_c_.tbl_c1);
            a.xor_(x86::eax, x86::ebp);
            a.add(x86::eax, (int32_t)cipher_c_.tbl_c2);
            a.ror(x86::eax, 11);
            a.xor_(x86::eax, (int32_t)tbl_mul);
            a.imul(x86::eax, x86::eax, (int32_t)cipher_c_.tbl_c3);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 15);
            a.xor_(x86::eax, x86::ecx);
        } else {
            a.imul(x86::eax, idx_reg32, (int32_t)cipher_c_.tbl_c0);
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
    size_t hdr_soi_imm_end = 0, hdr_lvsz_imm_end = 0;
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
        emit_tamper_strike(x86::r15, true);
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
        if (sec_textx) {
            const uint32_t code_trimmed = PeFile::align_up(total_size_used, pe->section_alignment());
            if (code_trimmed > total_size_used &&
                static_cast<uint64_t>(sec_textx->VirtualAddress) + code_trimmed <= buf_sz64) {
                const uint32_t ct_rva = sec_textx->VirtualAddress + total_size_used;
                const uint32_t ct_len = code_trimmed - total_size_used;
                const uint32_t ct_fnv = fnv1a_span(buf + ct_rva, ct_len);
                emit_seal_span_check(ct_rva, ct_len, ct_fnv);
            }
        }
        if (lazy_slot_start_ > 0u && sec_keys->SizeOfRawData > lazy_slot_start_ &&
            static_cast<uint64_t>(ndata_rva) + sec_keys->SizeOfRawData <= buf_sz64) {
            const uint32_t ls_len = sec_keys->SizeOfRawData - lazy_slot_start_;
            const uint32_t ls_fnv = fnv1a_span(buf + ndata_rva + lazy_slot_start_, ls_len);
            emit_seal_span_check(ndata_rva + lazy_slot_start_, ls_len, ls_fnv);
        }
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
        // Verify predicted post-save SizeOfImage and final section sizes (CheckSum stays excluded for signing).
        if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && fh->NumberOfSections > 0u) {
            asmjit::Label soi_ok = a.newLabel();
            const int32_t soi_off = static_cast<int32_t>(pe->dos()->e_lfanew) + 0x50;
            const int32_t last_sec_off =
                static_cast<int32_t>(pe->dos()->e_lfanew) + 0x18 + static_cast<int32_t>(fh->SizeOfOptionalHeader) +
                static_cast<int32_t>(fh->NumberOfSections - 1u) * static_cast<int32_t>(sizeof(IMAGE_SECTION_HEADER));
            a.mov(x86::eax, 0x44556677);
            hdr_soi_imm_end = ch.textSection()->buffer().size();
            a.xor_(x86::eax, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.cmp(x86::dword_ptr(x86::r11, soi_off), x86::eax);
            asmjit::Label soi_bad = a.newLabel();
            a.jne(soi_bad);
            a.mov(x86::eax, 0x55667788);
            hdr_lvsz_imm_end = ch.textSection()->buffer().size();
            a.xor_(x86::eax, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.cmp(x86::dword_ptr(x86::r11, last_sec_off + 8), x86::eax);
            a.jne(soi_bad);
            if (pack_eligible) {
                // Unmask PackMeta::raw_len (word 2) using the header-bound rolling ARX mask.
                a.mov(x86::edx, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
                a.mov(x86::r8d, x86::edx);
                a.xor_(x86::edx, static_cast<int32_t>(kSealDomHdr));
                a.imul(x86::edx, x86::edx, static_cast<int32_t>(seal_mask_mul_));
                a.rol(x86::edx, seal_hash_rot_);
                a.xor_(x86::edx,
                       x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, sealed_hdr_hash))));
                a.xor_(x86::edx, static_cast<int32_t>(seal_hash_basis_));
                a.xor_(x86::r8d, x86::edx);
                a.xor_(x86::r8d, static_cast<int32_t>(pm_mask_salt));
                for (int wi = 0; wi < 3; ++wi) {
                    a.imul(x86::r8d, x86::r8d, static_cast<int32_t>(pm_mask_mul));
                    a.add(x86::r8d, static_cast<int32_t>(pm_mask_add));
                    a.rol(x86::r8d, pm_mask_rot);
                }
                a.mov(x86::eax,
                      x86::dword_ptr(x86::r11, static_cast<int32_t>(pack_meta_rva + offsetof(PackMeta, raw_len))));
                a.xor_(x86::eax, x86::r8d);
                a.cmp(x86::dword_ptr(x86::r11, last_sec_off + 16), x86::eax);
            } else {
                a.cmp(x86::dword_ptr(x86::r11, last_sec_off + 16), x86::eax);
            }
            a.je(soi_ok);
            a.bind(soi_bad);
            a.mov(x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, tamper_cookie))), 0);
            a.lock().inc(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
            a.ud2();
            a.bind(soi_ok);
        }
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

        // Verify ASLR-normalized DIR64 reloc slots across sealed read-only / EXE .data sections.
        if (rd_rel_cnt > 0u && rd_rel_rva != 0u) {
            asmjit::Label rr_lp = a.newLabel(), rr_dn = a.newLabel(), rr_bad = a.newLabel(), rr_ok = a.newLabel();
            a.push(x86::r12);
            a.push(x86::r13);
            a.push(x86::r14);
            a.push(x86::rbx);
            a.mov(x86::rbx, opt->ImageBase);
            a.neg(x86::rbx);
            a.add(x86::rbx, x86::r11); // rbx = live_base - preferred_base
            a.lea(x86::rsi, x86::qword_ptr(x86::r11, static_cast<int32_t>(rd_rel_rva)));
            a.mov(x86::r12d, static_cast<int32_t>(rd_rel_cnt));
            a.mov(x86::r13d, static_cast<int32_t>(seal_hash_basis_));
            a.mov(x86::r14d, static_cast<int32_t>(seal_hash_basis_));
            a.bind(rr_lp);
            a.test(x86::r12d, x86::r12d);
            a.jz(rr_dn);
            a.pushfq();
            a.pop(x86::rax);
            a.and_(x86::eax, 0x100);
            a.xor_(x86::r14d, x86::eax);
            a.mov(x86::eax, x86::dword_ptr(x86::rsi));
            a.add(x86::rsi, 4);
            a.xor_(x86::r13d, x86::eax);
            a.imul(x86::r13d, x86::r13d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r13d, seal_hash_rot_);
            a.mov(x86::rcx, x86::qword_ptr(x86::r11, x86::rax));
            a.sub(x86::rcx, x86::rbx);
            a.xor_(x86::r14d, x86::ecx);
            a.imul(x86::r14d, x86::r14d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r14d, seal_hash_rot_);
            a.shr(x86::rcx, 32);
            a.xor_(x86::r14d, x86::ecx);
            a.imul(x86::r14d, x86::r14d, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::r14d, seal_hash_rot_);
            a.dec(x86::r12d);
            a.jmp(rr_lp);
            a.bind(rr_dn);
            a.xor_(x86::r13d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.cmp(x86::r13d, static_cast<int32_t>(rd_rel_meta ^ seal_hdr.session_salt));
            a.jne(rr_bad);
            a.xor_(x86::r14d, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.cmp(x86::r14d, static_cast<int32_t>(rd_rel_fnv ^ seal_hdr.session_salt));
            a.je(rr_ok);
            a.bind(rr_bad);
            a.mov(x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, tamper_cookie))), 0);
            a.lock().inc(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
            a.ud2();
            a.bind(rr_ok);
            a.pop(x86::rbx);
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
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::eax, x86::ecx);
            a.imul(x86::eax, x86::eax, static_cast<int32_t>(tt_mix2));
            a.rol(x86::eax, tt_rot1);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 13);
            a.xor_(x86::eax, x86::ecx);
            a.imul(x86::eax, x86::eax, static_cast<int32_t>(tt_mix3));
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
            a.imul(x86::eax, x86::r8d, (int32_t)str_params.m0);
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
            a.imul(x86::eax, x86::r8d, (int32_t)str_params.m1);
            a.xor_(x86::eax, x86::ebx);
            a.imul(x86::ecx, x86::r8d, (int32_t)str_params.m2);
            a.add(x86::ecx, x86::r9d);
            a.mov(x86::r12d, (int32_t)str_params.m3);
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
            a.add(x86::r12d, (int32_t)str_params.m3);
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
            a.imul(x86::eax, x86::r8d, (int32_t)str_params.m4);
            a.add(x86::eax, x86::ebx);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::ecx, x86::eax);
            a.imul(x86::eax, x86::r8d, (int32_t)str_params.m5);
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
            a.add(x86::eax, (int32_t)str_params.m6);
            a.rol(x86::eax, 7);
            a.imul(x86::eax, x86::eax, (int32_t)str_params.m2);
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
            a.xor_(x86::r12d, (int32_t)str_params.f0);
            a.mov(x86::r13d, x86::r9d);
            a.add(x86::r13d, (int32_t)str_params.f1);
            a.xor_(x86::r8d, x86::r8d);
            a.bind(m4_loop);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.imul(x86::r14d, x86::r8d, (int32_t)str_params.m0);
            a.add(x86::r14d, x86::r12d);
            a.imul(x86::r15d, x86::r8d, (int32_t)str_params.m1);
            a.xor_(x86::r15d, x86::r13d);
            a.mov(x86::ecx, 4);
            a.bind(m4_rnd);
            a.mov(x86::eax, x86::r15d);
            a.rol(x86::eax, 7);
            a.imul(x86::eax, x86::eax, (int32_t)str_params.m7);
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
            a.imul(x86::eax, x86::r12d, (int32_t)str_params.m4);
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

        // Seal post-decrypt live .rdata windows (flags == 7) before restoring PAGE_READONLY and arming init_flag.
        if (has_ext_f7 && ext_seal.win_count > 0u) {
            asmjit::Label p7_lp = a.newLabel(), p7_nxt = a.newLabel(), p7_h = a.newLabel(), p7_dn = a.newLabel();
            a.push(x86::rbx);
            a.push(x86::r14);
            a.lea(x86::r15, x86::qword_ptr(x86::r11, static_cast<int32_t>(ndata_seal_rva)));
            a.lea(x86::r14,
                  x86::qword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_EXT_SEAL_OFF - PE_NDATA_SEAL_OFFSET)));
            a.xor_(x86::ebx, x86::ebx);
            a.bind(p7_lp);
            a.cmp(x86::ebx, x86::dword_ptr(x86::r14, 0));
            a.jae(p7_dn);
            a.mov(x86::rcx, x86::rbx);
            a.shl(x86::rcx, 4);
            a.mov(x86::eax, x86::dword_ptr(x86::r14, x86::rcx, 0, 20));
            a.mov(x86::edx, x86::ebx);
            a.shl(x86::edx, 2);
            a.add(x86::edx, static_cast<int32_t>(kSealDomWinMeta + 16u * 4u + 2u));
            a.xor_(x86::edx, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.imul(x86::edx, x86::edx, static_cast<int32_t>(seal_mask_mul_));
            a.rol(x86::edx, seal_hash_rot_);
            a.xor_(x86::eax, x86::edx);
            a.cmp(x86::eax, 7);
            a.jne(p7_nxt);
            a.mov(x86::esi, x86::dword_ptr(x86::r14, x86::rcx, 0, 8));
            a.mov(x86::edx, x86::ebx);
            a.shl(x86::edx, 2);
            a.add(x86::edx, static_cast<int32_t>(kSealDomWinMeta + 16u * 4u + 0u));
            a.xor_(x86::edx, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.imul(x86::edx, x86::edx, static_cast<int32_t>(seal_mask_mul_));
            a.rol(x86::edx, seal_hash_rot_);
            a.xor_(x86::esi, x86::edx);
            a.lea(x86::rsi, x86::qword_ptr(x86::r11, x86::rsi));
            a.mov(x86::ecx, x86::dword_ptr(x86::r14, x86::rcx, 0, 12));
            a.mov(x86::edx, x86::ebx);
            a.shl(x86::edx, 2);
            a.add(x86::edx, static_cast<int32_t>(kSealDomWinMeta + 16u * 4u + 1u));
            a.xor_(x86::edx, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.imul(x86::edx, x86::edx, static_cast<int32_t>(seal_mask_mul_));
            a.rol(x86::edx, seal_hash_rot_);
            a.xor_(x86::ecx, x86::edx);
            a.lea(x86::rdi, x86::qword_ptr(x86::rsi, x86::rcx));
            a.mov(x86::eax, static_cast<int32_t>(seal_hash_basis_));
            a.bind(p7_h);
            a.movzx(x86::edx, x86::byte_ptr(x86::rsi));
            a.xor_(x86::eax, x86::edx);
            a.imul(x86::eax, x86::eax, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x86::eax, seal_hash_rot_);
            a.inc(x86::rsi);
            a.cmp(x86::rsi, x86::rdi);
            a.jb(p7_h);
            a.lea(x86::edx, x86::dword_ptr(x86::rbx, static_cast<int32_t>(kSealDomWin + 16u)));
            a.xor_(x86::edx, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.imul(x86::edx, x86::edx, static_cast<int32_t>(seal_mask_mul_));
            a.rol(x86::edx, seal_hash_rot_);
            a.xor_(x86::eax, x86::edx);
            a.mov(x86::rcx, x86::rbx);
            a.shl(x86::rcx, 4);
            a.mov(x86::dword_ptr(x86::r14, x86::rcx, 0, 16), x86::eax);
            a.bind(p7_nxt);
            a.inc(x86::ebx);
            a.jmp(p7_lp);
            a.bind(p7_dn);
            a.pop(x86::r14);
            a.pop(x86::rbx);
        }

        if (has_nt_find && !ro_restore_ranges.empty()) {
            const uint32_t h_nt_prot = keyed_hash_cstr("NtProtectVirtualMemory");
            asmjit::Label skip_prot = a.newLabel();
            a.push(x86::r11);
            a.push(x86::rbx);
            a.mov(x86::rbx, x86::rsp);
            a.and_(x86::rsp, -16);
            a.sub(x86::rsp, 0x50);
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
        emit_tamper_strike(x86::r15, true);
        a.bind(arm_ok);
        a.mov(x86::eax, (int32_t)cookie_ok);
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), x86::eax);

        // Post-init anti-dump part A (while init_flag == 2 so concurrent threads wait):
        // wipe full PackMeta page for both EXEs and DLLs.
        if (has_nt_find && pack_eligible) {
            const uint32_t h_nt_prot_ad = keyed_hash_cstr("NtProtectVirtualMemory");
            array<x86::Gp, 9> pm_regs = {x86::rbx, x86::rbp, x86::rsi, x86::rdi, x86::r12,
                                         x86::r13, x86::r14, x86::r15, x86::r11};
            for (size_t ri = pm_regs.size() - 1; ri > 0; --ri)
                swap(pm_regs[ri], pm_regs[ent8_rand32() % (ri + 1u)]);
            for (const auto& reg : pm_regs)
                a.push(reg);
            array<int32_t, 6> pm_slots = {0x30, 0x38, 0x40, 0x48, 0x50, 0x58};
            for (size_t si = pm_slots.size() - 1; si > 0; --si)
                swap(pm_slots[si], pm_slots[ent8_rand32() % (si + 1u)]);
            const int32_t pm_base = pm_slots[0], pm_sz = pm_slots[1], pm_old = pm_slots[2];
            const int32_t pm_fn = pm_slots[3], pm_img = pm_slots[4], pm_srsp = pm_slots[5];
            const int32_t pm_frame = 0x70 + static_cast<int32_t>((ent8_rand32() % 4u) * 0x10u);
            a.mov(x86::r13, x86::rsp);
            a.and_(x86::rsp, -16);
            a.sub(x86::rsp, pm_frame);
            a.mov(x86::qword_ptr(x86::rsp, pm_srsp), x86::r13);
            a.mov(x86::qword_ptr(x86::rsp, pm_img), x86::r11);

            asmjit::Label pm_wipe_skip = a.newLabel();
            a.mov(x86::ecx, static_cast<int32_t>(h_nt_prot_ad));
            a.call(nt_find);
            a.mov(x86::qword_ptr(x86::rsp, pm_fn), x86::rax);
            a.test(x86::rax, x86::rax);
            a.jz(pm_wipe_skip);

            a.mov(x86::r11, x86::qword_ptr(x86::rsp, pm_img));
            a.lea(x86::rax, x86::qword_ptr(x86::r11, static_cast<int32_t>(pack_meta_rva)));
            a.mov(x86::qword_ptr(x86::rsp, pm_base), x86::rax);
            a.mov(x86::qword_ptr(x86::rsp, pm_sz), 0x1000);
            emit_poly_nt_prot(pm_fn, pm_base, pm_sz, pm_old, 0x04u, -1);
            a.test(x86::eax, x86::eax);
            a.jnz(pm_wipe_skip);

            a.mov(x86::r11, x86::qword_ptr(x86::rsp, pm_img));
            a.lea(x86::rdi, x86::qword_ptr(x86::r11, static_cast<int32_t>(pack_meta_rva)));
            emit_poly_zero_mem(x86::rdi, 0x1000u, false, x86::ecx);

            a.mov(x86::r11, x86::qword_ptr(x86::rsp, pm_img));
            a.lea(x86::rax, x86::qword_ptr(x86::r11, static_cast<int32_t>(pack_meta_rva)));
            a.mov(x86::qword_ptr(x86::rsp, pm_base), x86::rax);
            a.mov(x86::qword_ptr(x86::rsp, pm_sz), 0x1000);
            emit_poly_nt_prot(pm_fn, pm_base, pm_sz, pm_old, 0x02u, -1);
            a.bind(pm_wipe_skip);

            a.mov(x86::rsp, x86::qword_ptr(x86::rsp, pm_srsp));
            for (size_t ri = pm_regs.size(); ri > 0; --ri)
                a.pop(pm_regs[ri - 1u]);
        }

        a.lea(x86::r15, x86::qword_ptr(x86::r11, (int32_t)ndata_seal_rva));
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

        // Post-init anti-dump parts B/C/D (EXEs, run once on real OEP entry after TLS callbacks finish):
        // hide main thread, inflate PEB->Ldr SizeOfImage / clear EntryPoint, and scrub non-essential PE headers.
        if (has_nt_find && !is_dll_img) {
            const uint32_t h_nt_prot_ad = keyed_hash_cstr("NtProtectVirtualMemory");
            const uint32_t h_nt_sit_ad = keyed_hash_cstr("NtSetInformationThread");
            const uint32_t ldr_soi_delta = (0x20u + (ent8_rand32() % 0x51u)) * 0x00100000u; // 32..112 MB
            const uint32_t hdr_prot_sz = PeFile::align_up(max<uint32_t>(opt->SizeOfHeaders, 0x1000u), 0x1000u);
            asmjit::Label ad_bcd_skip = a.newLabel();
            if (has_tls) {
                a.cmp(x86::dword_ptr(x86::rsp, 0), 0);
                a.jne(ad_bcd_skip);
            }
            a.cmp(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_ANTIDUMP_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 0);
            a.jne(ad_bcd_skip);

            array<x86::Gp, 9> bcd_regs = {x86::rbx, x86::rbp, x86::rsi, x86::rdi, x86::r12,
                                          x86::r13, x86::r14, x86::r15, x86::r11};
            for (size_t ri = bcd_regs.size() - 1; ri > 0; --ri)
                swap(bcd_regs[ri], bcd_regs[ent8_rand32() % (ri + 1u)]);
            for (const auto& reg : bcd_regs)
                a.push(reg);
            a.mov(x86::r13, x86::rsp);
            a.and_(x86::rsp, -16);
            a.sub(x86::rsp, 0x80);
            a.mov(x86::qword_ptr(x86::rsp, 0x78), x86::r13);
            a.mov(x86::qword_ptr(x86::rsp, 0x60), x86::r11);
            a.mov(x86::qword_ptr(x86::rsp, 0x68), x86::r15);

            // B: Hide main thread from debuggers (NtSetInformationThread(ThreadHideFromDebugger=0x11)).
            asmjit::Label sit_skip = a.newLabel();
            a.mov(x86::ecx, static_cast<int32_t>(h_nt_sit_ad));
            a.call(nt_find);
            a.test(x86::rax, x86::rax);
            a.jz(sit_skip);
            a.xor_(x86::r9d, x86::r9d);
            a.xor_(x86::r8d, x86::r8d);
            a.mov(x86::edx, 0x11);
            a.mov(x86::rcx, -2);
            a.call(x86::rax);
            a.bind(sit_skip);

            // C: Inflate LDR_DATA_TABLE_ENTRY.SizeOfImage and clear EntryPoint in PEB->Ldr.
            {
                asmjit::Label ldr_lp = a.newLabel(), ldr_nx = a.newLabel(), ldr_dn = a.newLabel();
                asmjit::x86::Mem peb_ad = x86::qword_ptr(0x60);
                peb_ad.setSegment(x86::gs);
                a.mov(x86::r11, x86::qword_ptr(x86::rsp, 0x60));
                a.mov(x86::rax, peb_ad);
                a.mov(x86::rax, x86::qword_ptr(x86::rax, 0x18)); // Ldr
                a.lea(x86::r14, x86::qword_ptr(x86::rax, 0x20)); // InMemoryOrderModuleList
                a.mov(x86::rbx, x86::qword_ptr(x86::r14));
                a.mov(x86::ecx, 64);
                a.bind(ldr_lp);
                a.cmp(x86::rbx, x86::r14);
                a.je(ldr_dn);
                a.test(x86::ecx, x86::ecx);
                a.jz(ldr_dn);
                a.cmp(x86::qword_ptr(x86::rbx, 0x20), x86::r11); // DllBase
                a.jne(ldr_nx);
                a.mov(x86::qword_ptr(x86::rbx, 0x28), 0); // EntryPoint
                a.add(x86::dword_ptr(x86::rbx, 0x30), static_cast<int32_t>(ldr_soi_delta));
                a.jmp(ldr_dn);
                a.bind(ldr_nx);
                a.mov(x86::rbx, x86::qword_ptr(x86::rbx));
                a.dec(x86::ecx);
                a.jmp(ldr_lp);
                a.bind(ldr_dn);
            }

            // D: Selectively scrub PE header fields & section names while keeping MZ/e_lfanew/EXCEPTION intact.
            asmjit::Label hs_skip = a.newLabel(), hs_dos_sk = a.newLabel(), hs_sec_lp = a.newLabel();
            asmjit::Label hs_sec_dn = a.newLabel();
            a.mov(x86::ecx, static_cast<int32_t>(h_nt_prot_ad));
            a.call(nt_find);
            a.mov(x86::qword_ptr(x86::rsp, 0x50), x86::rax);
            a.test(x86::rax, x86::rax);
            a.jz(hs_skip);

            a.mov(x86::r11, x86::qword_ptr(x86::rsp, 0x60));
            a.mov(x86::qword_ptr(x86::rsp, 0x30), x86::r11);
            a.mov(x86::qword_ptr(x86::rsp, 0x38), static_cast<int64_t>(hdr_prot_sz));
            a.lea(x86::rax, x86::qword_ptr(x86::rsp, 0x40));
            a.mov(x86::qword_ptr(x86::rsp, 0x20), x86::rax);
            a.mov(x86::r9d, 0x04); // PAGE_READWRITE
            a.lea(x86::r8, x86::qword_ptr(x86::rsp, 0x38));
            a.lea(x86::rdx, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::rcx, -1);
            a.call(x86::qword_ptr(x86::rsp, 0x50));
            a.test(x86::eax, x86::eax);
            a.jnz(hs_skip);

            a.cld();
            a.mov(x86::rsi, x86::qword_ptr(x86::rsp, 0x60));
            a.mov(x86::edx, x86::dword_ptr(x86::rsi, 0x3C)); // e_lfanew
            a.cmp(x86::edx, static_cast<int32_t>(PE_HEADER_CAP));
            a.jae(hs_skip);
            a.cmp(x86::edx, 0x40);
            a.jbe(hs_dos_sk);
            a.mov(x86::ecx, x86::edx);
            a.sub(x86::ecx, 0x40);
            a.lea(x86::rdi, x86::qword_ptr(x86::rsi, 0x40));
            a.xor_(x86::eax, x86::eax);
            a.rep().stosb();
            a.bind(hs_dos_sk);

            a.lea(x86::r8, x86::qword_ptr(x86::rsi, x86::rdx)); // nt
            a.mov(x86::dword_ptr(x86::r8, 0x08), 0);            // TimeDateStamp
            a.mov(x86::dword_ptr(x86::r8, 0x0C), 0);            // PointerToSymbolTable
            a.mov(x86::dword_ptr(x86::r8, 0x10), 0);            // NumberOfSymbols
            a.mov(x86::dword_ptr(x86::r8, 0x1C), 0);            // SizeOfCode
            a.mov(x86::dword_ptr(x86::r8, 0x20), 0);            // SizeOfInitializedData
            a.mov(x86::dword_ptr(x86::r8, 0x24), 0);            // SizeOfUninitializedData
            a.mov(x86::dword_ptr(x86::r8, 0x28), 0);            // AddressOfEntryPoint
            a.mov(x86::dword_ptr(x86::r8, 0x2C), 0);            // BaseOfCode
            a.mov(x86::dword_ptr(x86::r8, 0x58), 0);            // CheckSum
            a.mov(x86::dword_ptr(x86::r8, 0x80), 0);            // LoaderFlags
            a.mov(x86::ecx, x86::dword_ptr(x86::r8, 0x84));     // NumberOfRvaAndSizes
            for (uint32_t di : {static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IMPORT),
                                static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_BASERELOC),
                                static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_DEBUG),
                                static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IAT)}) {
                asmjit::Label dd_sk = a.newLabel();
                a.cmp(x86::ecx, static_cast<int32_t>(di));
                a.jbe(dd_sk);
                a.mov(x86::qword_ptr(x86::r8, static_cast<int32_t>(0x88u + di * 8u)), 0);
                a.bind(dd_sk);
            }
            a.movzx(x86::ecx, x86::word_ptr(x86::r8, 0x06)); // NumberOfSections
            a.cmp(x86::ecx, 96);
            asmjit::Label ns_ok = a.newLabel();
            a.jbe(ns_ok);
            a.mov(x86::ecx, 96);
            a.bind(ns_ok);
            a.movzx(x86::r9d, x86::word_ptr(x86::r8, 0x14)); // SizeOfOptionalHeader
            a.lea(x86::rdi, x86::qword_ptr(x86::r8, x86::r9, 0, 0x18));
            a.bind(hs_sec_lp);
            a.test(x86::ecx, x86::ecx);
            a.jz(hs_sec_dn);
            a.mov(x86::qword_ptr(x86::rdi, 0), 0);
            a.add(x86::rdi, 40);
            a.dec(x86::ecx);
            a.jmp(hs_sec_lp);
            a.bind(hs_sec_dn);

            a.mov(x86::r11, x86::qword_ptr(x86::rsp, 0x60));
            a.mov(x86::qword_ptr(x86::rsp, 0x30), x86::r11);
            a.mov(x86::qword_ptr(x86::rsp, 0x38), static_cast<int64_t>(hdr_prot_sz));
            a.lea(x86::rax, x86::qword_ptr(x86::rsp, 0x40));
            a.mov(x86::qword_ptr(x86::rsp, 0x20), x86::rax);
            a.mov(x86::r9d, 0x02); // PAGE_READONLY
            a.lea(x86::r8, x86::qword_ptr(x86::rsp, 0x38));
            a.lea(x86::rdx, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::rcx, -1);
            a.call(x86::qword_ptr(x86::rsp, 0x50));

            a.mov(x86::r15, x86::qword_ptr(x86::rsp, 0x68));
            a.mov(x86::dword_ptr(x86::r15, static_cast<int32_t>(PE_NDATA_ANTIDUMP_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
            a.bind(hs_skip);

            a.mov(x86::rsp, x86::qword_ptr(x86::rsp, 0x78));
            for (size_t ri = bcd_regs.size(); ri > 0; --ri)
                a.pop(bcd_regs[ri - 1u]);
            a.bind(ad_bcd_skip);
        }
    }
    if (has_nt_find)
        emit_nt_ad_stage(3); // NtGetContextThread(-2) DR0..DR3 after init guard

    // Key-chained self-verification over all stub code emitted before this point
    const uint32_t tail_hash_off = ch.textSection() ? (uint32_t)ch.textSection()->buffer().size() : 0u;
    {
        asmjit::Label th_loop = a.newLabel();
        a.mov(x86::ebx, (int32_t)seal_hash_basis_);
        a.mov(x86::esi, static_cast<int32_t>(stub_rva ^ seal_hdr.session_salt ^ kSealDomStubRva));
        a.xor_(x86::esi, x86::dword_ptr(x86::r15, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x86::esi, static_cast<int32_t>(kSealDomStubRva));
        a.add(x86::rsi, x86::r11);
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
            const uint32_t k_peb = 0x10u + (ent8_rand32() & 0x3Fu);
            const uint32_t k_bd = 0x11u + (ent8_rand32() & 0x3Fu);
            const uint32_t k_ngf = 0x19u + (ent8_rand32() & 0x7Fu);
            const bool swap_r = (ent8_rand32() & 1u) != 0u;
            const x86::Gp pr = swap_r ? x86::rcx : x86::rax;
            const x86::Gp pt = swap_r ? x86::rax : x86::rcx;
            a.mov(pt.r32(), static_cast<int32_t>(0x60u + k_peb));
            a.sub(pt.r32(), static_cast<int32_t>(k_peb));
            asmjit::x86::Mem peb_m = x86::qword_ptr(pt);
            peb_m.setSegment(x86::gs);
            a.mov(pr, peb_m);
            auto emit_bd = [&]() {
                a.mov(pt.r32(), static_cast<int32_t>(2u + k_bd));
                a.sub(pt.r32(), static_cast<int32_t>(k_bd));
                a.movzx(pt.r32(), x86::byte_ptr(pr, pt));
                a.or_(x86::ebp, pt.r32());
            };
            auto emit_ngf = [&]() {
                a.mov(pt.r32(), static_cast<int32_t>(0xBCu + k_ngf));
                a.sub(pt.r32(), static_cast<int32_t>(k_ngf));
                a.mov(pt.r32(), x86::dword_ptr(pr, pt));
                a.and_(pt.r32(), 0x70);
                a.or_(x86::ebp, pt.r32());
            };
            if (ent8_rand32() & 1u) {
                emit_ngf();
                emit_bd();
            } else {
                emit_bd();
                emit_ngf();
            }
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

    // Restore caller entry registers in exact reverse permuted order, unblind target RVA, CET-safe transfer.
    for (size_t i = ep_saved_regs.size(); i > 0u; --i)
        a.pop(ep_saved_regs[i - 1u]);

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
        const uint32_t h_ws2 = keyed_hash_cstr("ws2_32.dll");
        a.bind(resolver_lbl);
        emit_peb_resolver_asm(a, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_, h_k32, h_kb, h_nt, h_ws2, true);
    }

    const uint32_t gap_end_limit = kResolverOff;
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if ((uint64_t)stub_entry_off_ + ssz > gap_end_limit || (uint64_t)stub_rva + ssz > buf_sz64 ||
        (uint64_t)stub_entry_off_ + ssz > sec_stub->SizeOfRawData)
        throw runtime_error("Entry stub exceeded reserved stub region");
    memcpy(buf + stub_rva, sb, ssz);
    {
        const uint32_t stub_end_off = stub_entry_off_ + static_cast<uint32_t>(ssz);
        const uint32_t gap_rva = sec_stub->VirtualAddress + stub_end_off;
        const uint32_t gap_len = (stub_end_off < gap_end_limit) ? (gap_end_limit - stub_end_off) : 0u;
        if (gap_len > 0u)
            fill_decoy_bytes(gap_rva, gap_len);
        const uint32_t gap_fnv = (gap_len > 0u) ? (fnv1a_span(buf + gap_rva, gap_len) ^ seal_hdr.session_salt) : 0u;
        if (stub_gap_rva_end >= 4 && stub_gap_rva_end <= ssz)
            memcpy(buf + stub_rva + stub_gap_rva_end - 4, &gap_rva, 4);
        if (stub_gap_len_end >= 4 && stub_gap_len_end <= ssz)
            memcpy(buf + stub_rva + stub_gap_len_end - 4, &gap_len, 4);
        if (stub_gap_fnv_end >= 4 && stub_gap_fnv_end <= ssz)
            memcpy(buf + stub_rva + stub_gap_fnv_end - 4, &gap_fnv, 4);
        if (sec_textx && fh->NumberOfSections > 0u) {
            auto* last_sec = &IMAGE_FIRST_SECTION(nt)[fh->NumberOfSections - 1u];
            const uint32_t trimmed = PeFile::align_up(total_size_used, pe->section_alignment());
            const uint32_t final_soi = (last_sec == sec_textx && last_sec->Misc.VirtualSize > trimmed)
                                           ? (opt->SizeOfImage - (last_sec->Misc.VirtualSize - trimmed))
                                           : opt->SizeOfImage;
            const uint32_t final_vsz = (last_sec == sec_textx) ? trimmed : last_sec->Misc.VirtualSize;
            const uint32_t m_soi = final_soi ^ seal_hdr.session_salt;
            const uint32_t m_vsz = final_vsz ^ seal_hdr.session_salt;
            if (hdr_soi_imm_end >= 4 && hdr_soi_imm_end <= ssz)
                memcpy(buf + stub_rva + hdr_soi_imm_end - 4, &m_soi, 4);
            if (hdr_lvsz_imm_end >= 4 && hdr_lvsz_imm_end <= ssz)
                memcpy(buf + stub_rva + hdr_lvsz_imm_end - 4, &m_vsz, 4);
        }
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
    seal_hdr.stub_rva = stub_rva ^ (seal_hdr.session_salt ^ kSealDomStubRva);
    seal_hdr.stub_len = static_cast<uint32_t>(ssz) ^ (seal_hdr.session_salt ^ kSealDomStubLen);
    seal_hdr.sealed_stub_fnv = full_stub_fnv ^ seal_domain_mask(seal_hdr.session_salt, kSealDomStub);
    seal_hdr.tamper_cookie = (cookie_ok ^ kPreInitCookiePoison) ^ seal_hdr.session_salt;
    seal_hdr.sealed_head_fnv = head_fnv ^ seal_domain_mask(seal_hdr.session_salt, kSealDomHead);
    seal_hdr.sealed_hdr_hash = real_hdr_hash ^ seal_domain_mask(seal_hdr.session_salt, kSealDomHdr);
    memcpy(buf + ndata_seal_rva, &seal_hdr, sizeof(seal_hdr));

    // Compress and encrypt final sec_code (including OEPVM engine & bytecode) after all hashes are sealed.
    if (pack_eligible) {
        const uint32_t sc_va = sec_code_->VirtualAddress;
        const uint32_t sc_virt = PeFile::align_up(total_size_used, pe->section_alignment());
        const uint32_t file_align = pe->file_alignment();
        const uint8_t* plain_ptr = buf + sc_va;
        vector<uint8_t> comp;
        bool use_lz4 = ent8::pack::lz4_compress_block(plain_ptr, total_size_used, comp);
        if (use_lz4) {
            vector<uint8_t> verify_buf(total_size_used);
            size_t verify_len = 0u;
            if (!ent8::pack::lz4_decompress_block(comp.data(), comp.size(), verify_buf.data(), verify_buf.size(),
                                                  verify_len) ||
                verify_len != total_size_used || memcmp(verify_buf.data(), plain_ptr, total_size_used) != 0)
                throw runtime_error("sec_code LZ4 round-trip verification failed");
            if (PeFile::align_up(static_cast<uint32_t>(comp.size()), file_align) >= sc_virt)
                use_lz4 = false;
        }
        const uint32_t blob_len = use_lz4 ? static_cast<uint32_t>(comp.size()) : total_size_used;
        const uint32_t raw_len = PeFile::align_up(blob_len, file_align);
        if (raw_len <= sc_virt && static_cast<uint64_t>(sc_va) + raw_len <= buf_sz64) {
            PackMeta pm{};
            pm.unpacked_len = total_size_used;
            pm.blob_len = blob_len;
            pm.raw_len = raw_len;
            pm.virt_len = sc_virt;
            pm.mode = use_lz4 ? 1u : 0u;
            pm.pack_salt = ent8_rand32() | 0x01010101u;
            pm.ks_mul = (ent8_rand32() | 1u) | 0x01000001u;
            pm.ks_add = ent8_rand32() | 1u;
            pm.ks_rot = 1u + (ent8_rand32() % 31u);
            if (text_enc_eligible && sec_orig_text) {
                pm.text_rva = sec_orig_text->VirtualAddress;
                pm.text_enc_len = sec_orig_text->SizeOfRawData;
                pm.text_virt_len =
                    PeFile::align_up(max(sec_orig_text->Misc.VirtualSize, sec_orig_text->SizeOfRawData), 4096u);
                pm.text_salt = ent8_rand32() | 0x01010101u;
                pm.text_ks_mul = (ent8_rand32() | 1u) | 0x01000001u;
                pm.text_ks_add = ent8_rand32() | 1u;
                pm.text_ks_rot = 1u + (ent8_rand32() % 31u);
            }
            // Collect safe reloc/dir/import/lazy-free .rdata spans for on-disk encryption.
            vector<pair<uint32_t, uint32_t>> rdata_enc_spans;
            if (rdata_enc_eligible && sec_orig_rdata) {
                const uint32_t rb = sec_orig_rdata->VirtualAddress;
                const uint32_t rspan = min(sec_orig_rdata->Misc.VirtualSize, sec_orig_rdata->SizeOfRawData);
                const uint32_t re = static_cast<uint32_t>(min<uint64_t>(buf_sz64, static_cast<uint64_t>(rb) + rspan));
                const uint32_t rvirt =
                    PeFile::align_up(max(sec_orig_rdata->Misc.VirtualSize, sec_orig_rdata->SizeOfRawData), 4096u);
                if (static_cast<uint64_t>(rb) + rvirt <= buf_sz64 && re > rb) {
                    vector<pair<uint32_t, uint32_t>> excl = active_relocs;
                    auto add_ex = [&](uint32_t s, uint32_t len) {
                        if (s == 0u || len == 0u || static_cast<uint64_t>(s) >= buf_sz64)
                            return;
                        const uint32_t e =
                            static_cast<uint32_t>(min<uint64_t>(buf_sz64, static_cast<uint64_t>(s) + len));
                        if (e > s)
                            excl.emplace_back(s, e);
                    };
                    for (uint32_t di = 0u; di < min<uint32_t>(opt->NumberOfRvaAndSizes, 16u); ++di) {
                        if (di == IMAGE_DIRECTORY_ENTRY_SECURITY)
                            continue;
                        const uint32_t drva = opt->DataDirectory[di].VirtualAddress;
                        uint32_t dsz = opt->DataDirectory[di].Size;
                        if (di == IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG && drva != 0u &&
                            static_cast<uint64_t>(drva) + 4u <= buf_sz64) {
                            uint32_t struct_sz = 0u;
                            memcpy(&struct_sz, buf + drva, 4u);
                            if (struct_sz >= 0x40u && struct_sz <= 4096u)
                                dsz = max(dsz, struct_sz);
                            const uint32_t eff_sz = static_cast<uint32_t>(min<uint64_t>(dsz, buf_sz64 - drva));
                            auto ex_va64 = [&](uint32_t off, uint64_t bytes) {
                                if (off + 8u > eff_sz || bytes == 0u)
                                    return;
                                uint64_t va = 0u;
                                memcpy(&va, buf + drva + off, 8u);
                                if (va >= opt->ImageBase) {
                                    const uint64_t rva = va - opt->ImageBase;
                                    if (rva < buf_sz64)
                                        add_ex(static_cast<uint32_t>(rva),
                                               static_cast<uint32_t>(min<uint64_t>(bytes, buf_sz64 - rva)));
                                }
                            };
                            uint32_t guard_flags = 0u;
                            if (eff_sz >= 0x94u)
                                memcpy(&guard_flags, buf + drva + 0x90u, 4u);
                            const uint64_t stride = 4u + ((guard_flags >> 28) & 0xFu);
                            auto ex_tbl64 = [&](uint32_t tbl_off, uint32_t cnt_off) {
                                if (cnt_off + 8u > eff_sz)
                                    return;
                                uint64_t cnt = 0u;
                                memcpy(&cnt, buf + drva + cnt_off, 8u);
                                if (cnt > 0u && cnt <= buf_sz64 / stride)
                                    ex_va64(tbl_off, cnt * stride);
                            };
                            ex_va64(0x58u, 8u);
                            ex_va64(0x70u, 8u);
                            ex_va64(0x78u, 8u);
                            ex_tbl64(0x80u, 0x88u);
                            ex_tbl64(0xA0u, 0xA8u);
                            ex_tbl64(0xB0u, 0xB8u);
                            ex_tbl64(0x108u, 0x110u);
                        }
                        add_ex(drva, dsz);
                    }
                    // Exclude loader-read Import metadata (DLL names, ILT, IAT, Hint/Name strings).
                    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT &&
                        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0u) {
                        const uint32_t irva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
                        const uint32_t isz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
                        const uint64_t iend =
                            isz ? min<uint64_t>(buf_sz64, static_cast<uint64_t>(irva) + isz) : buf_sz64;
                        for (uint64_t off = irva; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= iend;
                             off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
                            const auto* id = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(buf + off);
                            if (!id->Name && !id->FirstThunk)
                                break;
                            if (id->Name && id->Name < buf_sz64) {
                                const size_t nmax = static_cast<size_t>(buf_sz64 - id->Name);
                                add_ex(id->Name,
                                       static_cast<uint32_t>(
                                           strnlen(reinterpret_cast<const char*>(buf + id->Name), nmax) + 1u));
                            }
                            auto excl_thunks = [&](uint32_t trva) {
                                if (!trva || trva >= buf_sz64)
                                    return;
                                uint32_t n = 0u;
                                while (static_cast<uint64_t>(trva) + (static_cast<uint64_t>(n) + 1u) * 8u <= buf_sz64) {
                                    uint64_t tv = 0u;
                                    memcpy(&tv, buf + trva + n * 8u, 8u);
                                    ++n;
                                    if (tv == 0u)
                                        break;
                                    if ((tv & IMAGE_ORDINAL_FLAG64) == 0u) {
                                        const uint64_t hrva = tv & 0x7FFFFFFFULL;
                                        if (hrva + 3u <= buf_sz64) {
                                            const size_t hmax = static_cast<size_t>(buf_sz64 - (hrva + 2u));
                                            const size_t hlen =
                                                strnlen(reinterpret_cast<const char*>(buf + hrva + 2u), hmax);
                                            add_ex(static_cast<uint32_t>(hrva), static_cast<uint32_t>(2u + hlen + 1u));
                                        }
                                    }
                                }
                                add_ex(trva, n * 8u);
                            };
                            if (id->OriginalFirstThunk)
                                excl_thunks(id->OriginalFirstThunk);
                            if (id->FirstThunk)
                                excl_thunks(id->FirstThunk);
                        }
                    }
                    // Exclude DelayImport descriptors/tables/names if present.
                    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT &&
                        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT].VirtualAddress != 0u) {
                        const auto& ddd = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
                        add_ex(ddd.VirtualAddress, ddd.Size);
                    }
                    // Exclude TLS callback pointer array & template range.
                    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS &&
                        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0u &&
                        static_cast<uint64_t>(opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress) +
                                sizeof(IMAGE_TLS_DIRECTORY64) <=
                            buf_sz64) {
                        const auto* td = reinterpret_cast<const IMAGE_TLS_DIRECTORY64*>(
                            buf + opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
                        if (td->AddressOfCallBacks >= opt->ImageBase) {
                            const uint64_t cbrva = td->AddressOfCallBacks - opt->ImageBase;
                            uint32_t n = 0u;
                            while (cbrva + (static_cast<uint64_t>(n) + 1u) * 8u <= buf_sz64) {
                                uint64_t fnv = 0u;
                                memcpy(&fnv, buf + cbrva + n * 8u, 8u);
                                ++n;
                                if (fnv == 0u)
                                    break;
                            }
                            add_ex(static_cast<uint32_t>(cbrva), n * 8u);
                        }
                        if (td->StartAddressOfRawData >= opt->ImageBase &&
                            td->EndAddressOfRawData > td->StartAddressOfRawData) {
                            add_ex(static_cast<uint32_t>(td->StartAddressOfRawData - opt->ImageBase),
                                   static_cast<uint32_t>(td->EndAddressOfRawData - td->StartAddressOfRawData));
                        }
                    }
                    // Exclude lazy strings (must stay ciphertext in memory forever).
                    for (const auto& sp : lazy_str_spans_)
                        excl.push_back(sp);
                    sort(excl.begin(), excl.end());
                    // Build complement spans inside [rb, re).
                    uint32_t cur = rb;
                    for (const auto& iv : excl) {
                        if (iv.second <= cur)
                            continue;
                        if (iv.first >= re)
                            break;
                        if (iv.first > cur)
                            rdata_enc_spans.emplace_back(cur, iv.first - cur);
                        cur = max(cur, min(iv.second, re));
                    }
                    if (cur < re)
                        rdata_enc_spans.emplace_back(cur, re - cur);
                    // Drop pure zero-only spans? Keep all >= 1B non-zero spans so kExpected & strings are encrypted.
                    rdata_enc_spans.erase(remove_if(rdata_enc_spans.begin(), rdata_enc_spans.end(),
                                                    [&](const pair<uint32_t, uint32_t>& sp) {
                                                        for (uint32_t k = 0u; k < sp.second; ++k) {
                                                            if (buf[sp.first + k] != 0u)
                                                                return false;
                                                        }
                                                        return true;
                                                    }),
                                          rdata_enc_spans.end());
                    if (rdata_enc_spans.size() > kMaxRdataSpans) {
                        sort(rdata_enc_spans.begin(), rdata_enc_spans.end(),
                             [](const pair<uint32_t, uint32_t>& a, const pair<uint32_t, uint32_t>& b) {
                                 return a.second > b.second;
                             });
                        rdata_enc_spans.resize(kMaxRdataSpans);
                        sort(rdata_enc_spans.begin(), rdata_enc_spans.end());
                    }
                    if (!rdata_enc_spans.empty()) {
                        pm.rdata_span_cnt = static_cast<uint32_t>(rdata_enc_spans.size());
                        pm.rdata_salt = ent8_rand32() | 0x01010101u;
                        pm.rdata_ks_mul = (ent8_rand32() | 1u) | 0x01000001u;
                        pm.rdata_ks_add = ent8_rand32() | 1u;
                        pm.rdata_ks_rot = 1u + (ent8_rand32() % 31u);
                        pm.rdata_sec_rva = rb;
                        pm.rdata_sec_vsz = rvirt;
                    }
                }
            }
            for (uint32_t pi = 0u; pi < 8u; ++pi)
                pm.pad[pi] = ent8_rand32();

            vector<uint8_t> disk(raw_len, 0u);
            memcpy(disk.data(), use_lz4 ? comp.data() : plain_ptr, blob_len);
            for (uint32_t p = blob_len; p < raw_len; ++p)
                disk[p] = static_cast<uint8_t>(ent8_rand32() & 0xFFu);

            const uint32_t hdr_mix = real_hdr_hash ^ seal_hash_basis_;
            const uint32_t pack_seed = seal_hdr.session_salt ^ hdr_mix ^ pm.pack_salt;
            ent8::pack::stream_xor_arx(disk.data(), blob_len, pack_seed, pm.ks_mul, pm.ks_add,
                                       static_cast<uint8_t>(pm.ks_rot));

            if (pm.text_rva != 0u && pm.text_enc_len > 0u) {
                const uint32_t text_seed = seal_hdr.session_salt ^ hdr_mix ^ pm.text_salt;
                ent8::pack::stream_xor_arx(buf + pm.text_rva, pm.text_enc_len, text_seed, pm.text_ks_mul,
                                           pm.text_ks_add, static_cast<uint8_t>(pm.text_ks_rot));
            }
            if (!rdata_enc_spans.empty()) {
                uint32_t rs = seal_hdr.session_salt ^ hdr_mix ^ pm.rdata_salt;
                const uint32_t rmul = pm.rdata_ks_mul;
                const uint32_t radd = pm.rdata_ks_add;
                const uint8_t rrot = static_cast<uint8_t>(pm.rdata_ks_rot);
                for (const auto& sp : rdata_enc_spans) {
                    uint32_t off = 0u;
                    while (off + 4u <= sp.second) {
                        rs = _rotl(rs * rmul + radd, rrot);
                        uint32_t w = 0u;
                        memcpy(&w, buf + sp.first + off, 4u);
                        w ^= rs;
                        memcpy(buf + sp.first + off, &w, 4u);
                        off += 4u;
                    }
                    if (off < sp.second) {
                        rs = _rotl(rs * rmul + radd, rrot);
                        uint32_t tmp = rs;
                        while (off < sp.second) {
                            buf[sp.first + off] ^= static_cast<uint8_t>(tmp);
                            tmp >>= 8;
                            ++off;
                        }
                    }
                }
            }

            // Fill remainder of dedicated 4 KB PackMeta page with decoy bytes, write masked header & spans.
            fill_decoy_bytes(pack_meta_rva + static_cast<uint32_t>(sizeof(pm)),
                             4096u - static_cast<uint32_t>(sizeof(pm)));
            auto mask_and_store_pm = [&](const PackMeta& src_pm) {
                uint32_t words[32]{};
                memcpy(words, &src_pm, sizeof(words));
                uint32_t ms = seal_hdr.session_salt ^ hdr_mix ^ pm_mask_salt;
                for (uint32_t wi = 0u; wi < 32u; ++wi) {
                    ms = _rotl(ms * pm_mask_mul + pm_mask_add, pm_mask_rot);
                    if (wi != 9u)
                        words[wi] ^= ms;
                }
                memcpy(buf + pack_meta_rva, words, sizeof(words));
            };
            mask_and_store_pm(pm);
            if (!rdata_enc_spans.empty()) {
                uint32_t ms = seal_hdr.session_salt ^ hdr_mix ^ (pm_mask_salt ^ 0x5A3D1C9Bu);
                for (uint32_t si = 0u; si < static_cast<uint32_t>(rdata_enc_spans.size()); ++si) {
                    ms = _rotl(ms * pm_mask_mul + pm_mask_add, pm_mask_rot);
                    const uint32_t er = rdata_enc_spans[si].first ^ ms;
                    ms = _rotl(ms * pm_mask_mul + pm_mask_add, pm_mask_rot);
                    const uint32_t el = rdata_enc_spans[si].second ^ ms;
                    memcpy(buf + pack_meta_rva + kPackMetaSpansOff + si * 8u, &er, 4u);
                    memcpy(buf + pack_meta_rva + kPackMetaSpansOff + si * 8u + 4u, &el, 4u);
                }
            }

            uint32_t h = seal_hash_basis_;
            auto mix_u32 = [&](uint32_t v) {
                h ^= v;
                h *= seal_hash_prime_;
                h = (h << seal_hash_rot_) | (h >> (32u - seal_hash_rot_));
            };
            for (uint32_t wi = 0u; wi < 1024u; ++wi) {
                if (wi == 9u)
                    continue;
                uint32_t dv = 0u;
                memcpy(&dv, buf + pack_meta_rva + wi * 4u, 4u);
                mix_u32(dv);
            }
            uint32_t pos = 0u;
            while (pos + 4u <= raw_len) {
                uint32_t dv = 0u;
                memcpy(&dv, disk.data() + pos, 4u);
                mix_u32(dv);
                pos += 4u;
            }
            while (pos < raw_len)
                mix_u32(static_cast<uint32_t>(disk[pos++]));
            if (pm.text_rva != 0u && pm.text_enc_len > 0u) {
                uint32_t tpos = 0u;
                while (tpos + 4u <= pm.text_enc_len) {
                    uint32_t dv = 0u;
                    memcpy(&dv, buf + pm.text_rva + tpos, 4u);
                    mix_u32(dv);
                    tpos += 4u;
                }
                while (tpos < pm.text_enc_len)
                    mix_u32(static_cast<uint32_t>(buf[pm.text_rva + tpos++]));
            }
            for (const auto& sp : rdata_enc_spans) {
                uint32_t rpos = 0u;
                while (rpos + 4u <= sp.second) {
                    uint32_t dv = 0u;
                    memcpy(&dv, buf + sp.first + rpos, 4u);
                    mix_u32(dv);
                    rpos += 4u;
                }
                while (rpos < sp.second)
                    mix_u32(static_cast<uint32_t>(buf[sp.first + rpos++]));
            }
            pm.cipher_fnv = h;

            memset(buf + sc_va, 0, sc_virt);
            memcpy(buf + sc_va, disk.data(), raw_len);
            mask_and_store_pm(pm);
            packed_code_raw_sz_ = raw_len;
            dbg_log("[dbg] sec_code packed: mode=%u unpacked=%u blob=%u raw=%u text_enc=%u rdata_spans=%u fnv=0x%08X\n",
                    pm.mode, pm.unpacked_len, pm.blob_len, pm.raw_len, pm.text_enc_len, pm.rdata_span_cnt,
                    pm.cipher_fnv);
        }
    }

    dbg_log("[dbg] OEP VM: code_rva=0x%08X code_sz=%u insns=%zu stub_size=%zu stub_fnv=0x%08X windows=%u hdr=0x%08X\n",
            vm_code_rva, vm_code_sz, oep_vm.insns.size(), ssz, full_stub_fnv, seal_hdr.win_count, real_hdr_hash);
    vector<str_cand_t>().swap(cached_str_cands);
}
