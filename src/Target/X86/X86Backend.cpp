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
#include "ent8/Core/OEPVM.hpp"
#include "ent8/Support/Ent8Macros.hpp"
#include "ent8/Support/PDBParser.hpp"
#include <Zydis/Zydis.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#ifdef _WIN32
#include <intrin.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#endif
#include <map>
#include <numeric>
#include <set>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#ifdef _WIN32
#include <Windows.h>
#endif

#include "../../Core/Ent8StubInternal.hpp"
#include "X86BackendInternal.hpp"

using namespace std;
using namespace ent8_x86;

void Ent8Engine::run_x86(PIMAGE_SECTION_HEADER sec_code, PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_stub,
                         bool patch_ep) {
    auto* opt = pe->opt_hdr32();
    uint8_t* buf = pe->buffer()->data();
    const uint32_t buf_sz = (uint32_t)pe->buffer()->size();
    const uint32_t img_base32 = opt->ImageBase;

    auto* sec_text = pe->section(".text");
    if (!sec_text || !sec_code || !sec_keys || !sec_stub)
        throw runtime_error("x86: missing required PE32 sections");
    const uint32_t txt_start = sec_text->VirtualAddress;
    const uint32_t txt_end =
        min<uint32_t>(buf_sz, txt_start + max(sec_text->Misc.VirtualSize, sec_text->SizeOfRawData));

    // Per-build randomized keyed hash parameters for seal + hidden IAT resolver.
    seal_hash_basis_ = ent8_rand32() | 0x01010101u;
    seal_hash_prime_ = (ent8_rand32() | 1u) | 0x01000001u;
    if (seal_hash_prime_ == 0x01000193u)
        seal_hash_prime_ ^= 0x02040810u;
    seal_hash_rot_ = (uint8_t)(1u + (ent8_rand32() % 15u));
    seal_mask_mul_ = (ent8_rand32() | 1u) | 0x01000001u;
    ndata_seal_rva_ = sec_keys->VirtualAddress + PE_NDATA_SEAL_OFFSET;

    // 1. Parse original PE32 base relocations (IMAGE_REL_BASED_HIGHLOW).
    unordered_set<uint32_t> orig_hl_rvas;
    unordered_set<uint32_t> hl_ptr_targets;
    vector<uint32_t> kept_hl_rvas;
    const auto rel_dir = pe->data_dir(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    const bool has_relocs = (rel_dir.VirtualAddress && rel_dir.Size >= sizeof(IMAGE_BASE_RELOCATION) &&
                             (uint64_t)rel_dir.VirtualAddress + rel_dir.Size <= buf_sz);
    if (has_relocs) {
        uint32_t pos = 0;
        while ((uint64_t)pos + sizeof(IMAGE_BASE_RELOCATION) <= rel_dir.Size) {
            const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(buf + rel_dir.VirtualAddress + pos);
            if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || (uint64_t)pos + blk->SizeOfBlock > rel_dir.Size)
                break;
            uint32_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
            const auto* ents = reinterpret_cast<const uint16_t*>(blk + 1);
            for (uint32_t i = 0; i < cnt; ++i) {
                uint16_t typ = ents[i] >> 12;
                if (typ != IMAGE_REL_BASED_HIGHLOW)
                    continue;
                uint32_t rva = blk->VirtualAddress + (ents[i] & 0x0FFFu);
                if ((uint64_t)rva + 4u > buf_sz)
                    continue;
                orig_hl_rvas.insert(rva);
                uint32_t va = 0;
                memcpy(&va, buf + rva, sizeof(va));
                if (va >= img_base32 && (va - img_base32) < buf_sz)
                    hl_ptr_targets.insert(va - img_base32);
            }
            pos += blk->SizeOfBlock;
        }
    }

    // 2. Disassemble functions with Zydis LEGACY_32 and relocate eligible ones into sec_code.
    ZydisDecoder dec{};
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32)))
        throw runtime_error("x86: failed to initialize Zydis 32-bit decoder");

    vector<uint32_t> sorted_hl_targets(hl_ptr_targets.begin(), hl_ptr_targets.end());
    sort(sorted_hl_targets.begin(), sorted_hl_targets.end());

    const uint32_t ep_rva_x86 = pe->entry_rva();
    const bool ep_in_text_x86 = (ep_rva_x86 >= txt_start && ep_rva_x86 < txt_end);
    const uint32_t ep_text_off_x86 = ep_in_text_x86 ? (ep_rva_x86 - txt_start) : 0u;
    auto is_fn_filtered_out = [&](const CodeUnit& fn) -> bool {
        const bool is_ep = ep_in_text_x86 && fn.offset <= ep_text_off_x86 && ep_text_off_x86 < (fn.offset + fn.size);
        if (is_ep)
            return false;
        for (const auto& pat : config_.exclude_functions) {
            if (!pat.empty() && fn.name.find(pat) != string::npos)
                return true;
        }
        if (!config_.include_functions.empty()) {
            for (const auto& pat : config_.include_functions) {
                if (!pat.empty() && fn.name.find(pat) != string::npos)
                    return false;
            }
            return true;
        }
        return false;
    };

    vector<X86Func> xfuncs;
    xfuncs.reserve(functions.size());
    int next_id = 1;
    for (const auto& f : functions) {
        if (f.size < 5u || (uint64_t)txt_start + f.offset + f.size > txt_end)
            continue;
        if (is_fn_filtered_out(f))
            continue;
        X86Func xf{};
        xf.name = f.name;
        xf.offset = f.offset;
        xf.size = f.size;
        xf.orig_rva = txt_start + f.offset;

        // Disallow moving functions with interior HIGHLOW code pointers (e.g. switch tables).
        auto hl_it = upper_bound(sorted_hl_targets.begin(), sorted_hl_targets.end(), xf.orig_rva);
        if (hl_it != sorted_hl_targets.end() && *hl_it < xf.orig_rva + xf.size) {
            xf.skip = true;
            xfuncs.push_back(move(xf));
            continue;
        }

        uint32_t cur = 0;
        unordered_map<uint32_t, int32_t> rva_to_id;
        while (cur < xf.size) {
            X86Insn xi{};
            xi.orig_rva = xf.orig_rva + cur;
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, buf + xi.orig_rva, xf.size - cur, &xi.info, xi.ops)) ||
                xi.info.length == 0) {
                xf.skip = true;
                break;
            }
            xi.bytes.assign(buf + xi.orig_rva, buf + xi.orig_rva + xi.info.length);
            xi.id = next_id++;
            rva_to_id[xi.orig_rva] = xi.id;

            const auto mn = xi.info.mnemonic;
            // Skip indirect jumps (jump tables), loop/jcxz, and int3 padding functions.
            if (mn == ZYDIS_MNEMONIC_JMP && xi.info.operand_count >= 1 &&
                xi.ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                xf.skip = true;
                break;
            }
            if (mn == ZYDIS_MNEMONIC_LOOP || mn == ZYDIS_MNEMONIC_LOOPE || mn == ZYDIS_MNEMONIC_LOOPNE ||
                mn == ZYDIS_MNEMONIC_JCXZ || mn == ZYDIS_MNEMONIC_JECXZ || mn == ZYDIS_MNEMONIC_INT3) {
                xf.skip = true;
                break;
            }
            if ((xi.info.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0) {
                ZydisInstructionSegments segs{};
                ZydisGetInstructionSegments(&xi.info, &segs);
                for (uint8_t o = 0; o < xi.info.operand_count; ++o) {
                    if (xi.ops[o].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && xi.ops[o].imm.is_relative) {
                        xi.is_branch = true;
                        xi.rel_off = xi.info.raw.imm->offset;
                        xi.rel_size = xi.info.raw.imm->size;
                        const int64_t tgt = (int64_t)xi.orig_rva + xi.info.length + xi.ops[o].imm.value.s;
                        if (tgt < 0 || tgt >= (int64_t)buf_sz) {
                            xf.skip = true;
                            break;
                        }
                        xi.target_rva = (uint32_t)tgt;
                        // Self-relative call $+5 (GetPC thunk) breaks if relocated because pushed EIP shifts.
                        if (mn == ZYDIS_MNEMONIC_CALL && xi.target_rva == xi.orig_rva + xi.info.length) {
                            xf.skip = true;
                            break;
                        }
                        break;
                    }
                }
                if (xf.skip)
                    break;
            }
            for (uint8_t k = 0; k + 4u <= xi.info.length && k < 16u; ++k) {
                if (orig_hl_rvas.count(xi.orig_rva + k)) {
                    xi.has_hl_reloc = true;
                    xi.hl_rel_mask |= (uint16_t)(1u << k);
                }
            }
            cur += xi.info.length;
            xf.insns.push_back(move(xi));
        }

        if (!xf.skip && !xf.insns.empty()) {
            const auto last_mn = xf.insns.back().info.mnemonic;
            const bool ends_term = last_mn == ZYDIS_MNEMONIC_RET || last_mn == ZYDIS_MNEMONIC_JMP ||
                                   last_mn == ZYDIS_MNEMONIC_IRET || last_mn == ZYDIS_MNEMONIC_IRETD ||
                                   last_mn == ZYDIS_MNEMONIC_UD2 || last_mn == ZYDIS_MNEMONIC_HLT;
            if (!ends_term)
                xf.skip = true;
        }
        if (!xf.skip && !xf.insns.empty()) {
            for (auto& xi : xf.insns) {
                if (!xi.is_branch)
                    continue;
                if (xi.target_rva >= xf.orig_rva && xi.target_rva < xf.orig_rva + xf.size) {
                    auto tit = rva_to_id.find(xi.target_rva);
                    if (tit == rva_to_id.end()) {
                        xf.skip = true;
                        break;
                    }
                    xi.is_internal_branch = true;
                    xi.target_id = tit->second;
                }
            }
        }
        xfuncs.push_back(move(xf));
    }

    // Disqualify any function whose interior bytes are targeted by another function's branch.
    vector<uint32_t> sorted_ext_targets;
    for (const auto& xf : xfuncs) {
        if (xf.skip)
            continue;
        for (const auto& xi : xf.insns) {
            if (xi.is_branch && !xi.is_internal_branch)
                sorted_ext_targets.push_back(xi.target_rva);
        }
    }
    sort(sorted_ext_targets.begin(), sorted_ext_targets.end());
    sorted_ext_targets.erase(unique(sorted_ext_targets.begin(), sorted_ext_targets.end()), sorted_ext_targets.end());
    for (auto& xf : xfuncs) {
        if (xf.skip)
            continue;
        auto et_it = upper_bound(sorted_ext_targets.begin(), sorted_ext_targets.end(), xf.orig_rva);
        if (et_it != sorted_ext_targets.end() && *et_it < xf.orig_rva + xf.size)
            xf.skip = true;
    }

    // Preserve MinGW/GCC x86-32 DWARF exception unwinding: if .eh_frame contains personality/LSDA
    // CIEs, keep FDE-covered routines in original .text (still protected on disk by .text encryption).
    {
        vector<PdbReader::EhFrameFde> eh_fdes;
        bool has_dwarf_eh = false;
        if (PdbReader::parse_eh_frame(pe, eh_fdes, has_dwarf_eh) && has_dwarf_eh) {
            uint32_t eh_kept = 0u;
            for (auto& xf : xfuncs) {
                if (xf.skip)
                    continue;
                const uint32_t xf_end = xf.orig_rva + xf.size;
                auto it = lower_bound(eh_fdes.begin(), eh_fdes.end(), xf.orig_rva,
                                      [](const PdbReader::EhFrameFde& f, uint32_t r) { return f.end_rva <= r; });
                if (it != eh_fdes.end() && it->begin_rva < xf_end) {
                    xf.skip = true;
                    ++eh_kept;
                }
            }
            if (eh_kept > 0u) {
                dbg_log("[dbg] x86 DWARF EH detected (%zu FDEs): kept %u functions in place to preserve unwinding\n",
                        eh_fdes.size(), eh_kept);
            }
        }
    }

    // 3. Apply x86-32 obfuscation passes (multi-block threaded VM, mutation, opaque predicates, lazy/key-chained pack).
    Ent8FastRng rng{};
    uint32_t moved_hl_count = 0;
    unordered_set<uint32_t> replaced_hl_rvas;
    vector<uint32_t> new_hl_rvas;
    uint32_t textx_used = 0;
    uint32_t stat_vm = 0, stat_mvm = 0, stat_superop = 0, stat_mut = 0, stat_op = 0, stat_desync = 0, stat_fns = 0;
    uint32_t stat_loop_obf = 0, stat_loop_hoist = 0;
    const uint32_t raw_code_lim = min<uint32_t>(sec_code->SizeOfRawData, buf_sz - sec_code->VirtualAddress);
    const uint32_t oep_headroom = (raw_code_lim > 0x100000u) ? 0x80000u : min<uint32_t>(raw_code_lim / 4u, 0x10000u);
    const uint32_t code_limit = (raw_code_lim > oep_headroom) ? (raw_code_lim - oep_headroom) : raw_code_lim;
    uint32_t mvm_bytes_used = 0u;

    // Master runtime key bound cryptographically to x86_oep_vm's unblinded output (stored only as share ^ oep_digest).
    const uint32_t rt_key_exp = ent8_rand32() | 0x01010101u;
    const uint32_t rt_k_mul = (ent8_rand32() | 1u) | 0x01000001u;
    const uint32_t rt_k_add = ent8_rand32() | 0x01010101u;
    const uint32_t ephem_tbl_k1 = ent8_rand32() | 0x01010101u;
    const uint32_t ephem_tbl_mul = (ent8_rand32() | 1u) | 0x01000001u;
    const uint32_t x86_fn_kmul = (ent8_rand32() | 1u) | 0x01000001u;
    const uint32_t x86_fn_kadd = ent8_rand32() | 0x01010101u;
    const uint32_t x86_desc_mask_mul = (ent8_rand32() | 1u) | 0x01000001u;
    const uint32_t x86_desc_mask_k = ent8_rand32() | 0x01010101u;
    const bool x86_user_ep = (patch_ep && pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE && pe->entry_rva() != 0u);
    const bool x86_code_enc_flag = (!config_.no_pack && x86_user_ep);

    // Prepare 5-mode string cipher parameters early so both MVM ephemeral calls and eager strings share them.
    lazy_str_rot_ = (uint8_t)(5u + (ent8_rand32() % 11u));
    lazy_str_mul_ = (ent8_rand32() | 1u) | 0x01000001u;
    lazy_aff_mul_ = (uint8_t)((ent8_rand32() & 0xFEu) | 1u);
    if (lazy_aff_mul_ == 1u)
        lazy_aff_mul_ = 0xB5u;
    lazy_aff_inv_ = 1u;
    for (int ni = 0; ni < 4; ++ni)
        lazy_aff_inv_ = (uint8_t)(lazy_aff_inv_ * (uint8_t)(2u - lazy_aff_mul_ * lazy_aff_inv_));

    uint32_t x86_tramp_off = 0u, x86_tramp_rva = 0u, x86_tramp_pages_sz = 0u, x86_tramp_cnt = 0u;
    uint32_t x86_tramp_key = 0u, x86_tramp_mul = 0u, x86_tramp_add = 0u;
    vector<uint32_t> x86_tramp_dsts;
    vector<uint32_t> x86_tramp_imm_rvas;
    unordered_map<size_t, uint32_t> x86_fn_to_slot;
    if (x86_user_ep) {
        vector<size_t> indir_idx;
        indir_idx.reserve(xfuncs.size());
        for (size_t fi = 0; fi < xfuncs.size(); ++fi) {
            if (!xfuncs[fi].skip && !xfuncs[fi].insns.empty() && xfuncs[fi].size >= 5u)
                indir_idx.push_back(fi);
        }
        const uint32_t needed = static_cast<uint32_t>(indir_idx.size() * sizeof(uint32_t));
        const uint32_t pages_sz = (needed + 0xFFFu) & ~0xFFFu;
        if (!indir_idx.empty() && sec_keys->SizeOfRawData > pages_sz + PE_NDATA_TABLES_OFFSET + 8192u &&
            static_cast<uint64_t>(sec_keys->VirtualAddress) + sec_keys->SizeOfRawData <= buf_sz) {
            x86_tramp_off = (sec_keys->SizeOfRawData - pages_sz) & ~0xFFFu;
            x86_tramp_rva = sec_keys->VirtualAddress + x86_tramp_off;
            x86_tramp_pages_sz = pages_sz;
            x86_tramp_cnt = static_cast<uint32_t>(indir_idx.size());
            x86_tramp_key = ent8_rand32() | 0x01010101u;
            x86_tramp_mul = (ent8_rand32() | 1u) | 0x01000001u;
            x86_tramp_add = ent8_rand32() | 0x01010101u;
            x86_tramp_dsts.assign(x86_tramp_cnt, 0u);
            memset(buf + x86_tramp_rva, 0, pages_sz);
            vector<uint32_t> perm(x86_tramp_cnt);
            for (uint32_t i = 0; i < x86_tramp_cnt; ++i)
                perm[i] = i;
            for (uint32_t i = x86_tramp_cnt; i > 1u; --i) {
                const uint32_t j = ent8_rand32() % i;
                swap(perm[i - 1u], perm[j]);
            }
            x86_fn_to_slot.reserve(indir_idx.size());
            for (size_t i = 0; i < indir_idx.size(); ++i)
                x86_fn_to_slot[indir_idx[i]] = perm[i];
        }
    }

    // Reserve runtime slots in sec_keys for rt_vm_key, lazy per-function decryption, MVM pool, & ephemeral strings.
    const uint32_t ndata_rva = sec_keys->VirtualAddress;
    auto fill_prng_decoy = [&](uint8_t* dst, uint32_t len) {
        uint32_t pos = 0u;
        while (pos + 4u <= len) {
            const uint32_t v = ent8_rand32();
            memcpy(dst + pos, &v, 4u);
            pos += 4u;
        }
        while (pos < len)
            dst[pos++] = static_cast<uint8_t>(ent8_rand32() & 0xFFu);
    };
    // Reserve 8 KB before x86_tramp_off for unique real Win32 decoy IMAGE_IMPORT_BY_NAME records.
    uint32_t x86_nd_limit = (x86_tramp_off > 0u) ? x86_tramp_off : sec_keys->SizeOfRawData;
    uint32_t x86_decoy_ibn_rva = 0u, x86_decoy_ibn_end = 0u, x86_decoy_ibn_cur = 0u;
    if (x86_user_ep && x86_nd_limit > PE_NDATA_TABLES_OFFSET + 24576u) {
        const uint32_t res = 8192u;
        const uint32_t dec_off = (x86_nd_limit - res) & ~15u;
        x86_decoy_ibn_rva = ndata_rva + dec_off;
        x86_decoy_ibn_end = ndata_rva + x86_nd_limit;
        x86_decoy_ibn_cur = x86_decoy_ibn_rva;
        fill_prng_decoy(buf + x86_decoy_ibn_rva, x86_decoy_ibn_end - x86_decoy_ibn_rva);
        x86_nd_limit = dec_off;
    }
    uint32_t x86_rt_off = PE_NDATA_TABLES_OFFSET;
    uint32_t x86_rt_key_rva = 0u, x86_rt_share_rva = 0u, x86_nt_prot_rva = 0u, x86_bad_delta_rva = 0u;
    uint32_t x86_call_lock_rva = 0u, x86_tls_ep_rva = 0u, x86_pool_rva = 0u, x86_pool_cnt = 0u;
    uint32_t x86_call_ctx_rva = 0u, x86_call_ctx_cnt = 0u;
    uint32_t x86_lazy_state_rva = 0u, x86_lazy_dst_rva = 0u, x86_lazy_desc_rva = 0u;
    uint32_t x86_ephem_tbl_rva = 0u, x86_ephem_cnt_cap = 0u;
    bool x86_mvm_on = false;
    bool x86_lazy_on = false;
    constexpr uint32_t kMvmPoolCnt = 64u;
    constexpr uint32_t kMvmPoolSz = kMvmPoolCnt * 96u;
    constexpr uint32_t kMvmCallCtxCnt = 32u;
    constexpr uint32_t kMvmCallCtxSz = kMvmCallCtxCnt * 72u;
    if (x86_user_ep && x86_nd_limit > x86_rt_off + 16384u) {
        x86_rt_key_rva = ndata_rva + x86_rt_off;
        x86_rt_off += 4u;
        x86_rt_share_rva = ndata_rva + x86_rt_off;
        x86_rt_off += 4u;
        x86_nt_prot_rva = ndata_rva + x86_rt_off;
        x86_rt_off += 4u;
        x86_bad_delta_rva = ndata_rva + x86_rt_off;
        x86_rt_off += 4u;
        x86_call_lock_rva = ndata_rva + x86_rt_off;
        x86_rt_off += 4u;
        x86_tls_ep_rva = ndata_rva + x86_rt_off;
        x86_rt_off += 4u;
        x86_pool_rva = ndata_rva + x86_rt_off;
        x86_pool_cnt = kMvmPoolCnt;
        x86_rt_off += kMvmPoolSz;
        x86_call_ctx_rva = ndata_rva + x86_rt_off;
        x86_call_ctx_cnt = kMvmCallCtxCnt;
        x86_rt_off += kMvmCallCtxSz;
        // Fill runtime pool/call_ctx with PRNG decoys on disk (zeroed inside init_go after integrity check).
        memset(buf + x86_rt_key_rva, 0, 24u);
        fill_prng_decoy(buf + x86_pool_rva, kMvmPoolSz + kMvmCallCtxSz);
        x86_mvm_on = true;
    }
    const uint32_t x86_lazy_state_sz = x86_tramp_cnt * 4u;
    const uint32_t x86_lazy_dst_sz = x86_tramp_cnt * 4u;
    const uint32_t x86_lazy_desc_sz = x86_tramp_cnt * 28u; // 7 x uint32_t
    if (x86_mvm_on && x86_code_enc_flag && x86_tramp_cnt > 0u && x86_tramp_cnt <= 128u &&
        x86_nd_limit > x86_rt_off + x86_lazy_state_sz + x86_lazy_dst_sz + x86_lazy_desc_sz + 4096u) {
        x86_lazy_state_rva = ndata_rva + x86_rt_off;
        x86_rt_off += x86_lazy_state_sz;
        x86_lazy_dst_rva = ndata_rva + x86_rt_off;
        x86_rt_off += x86_lazy_dst_sz;
        x86_lazy_desc_rva = ndata_rva + x86_rt_off;
        x86_rt_off += x86_lazy_desc_sz;
        fill_prng_decoy(buf + x86_lazy_state_rva, x86_lazy_state_sz + x86_lazy_dst_sz + x86_lazy_desc_sz);
        x86_lazy_on = true;
    }

    // Reserve ephem_tbl slots (up to 64 ephemeral strings) so MVM knows ephem_tbl_rva before emitting blobs.
    constexpr uint32_t kMaxEphemStrs = 64u;
    if (x86_mvm_on && x86_nd_limit > x86_rt_off + kMaxEphemStrs * 16u + 4096u) {
        x86_ephem_tbl_rva = ndata_rva + x86_rt_off;
        x86_ephem_cnt_cap = kMaxEphemStrs;
        x86_rt_off += kMaxEphemStrs * 16u;
        fill_prng_decoy(buf + x86_ephem_tbl_rva, kMaxEphemStrs * 16u);
    }

    // Helper slot RVAs in sec_stub[0x4000..] (filled after .reloc size is known, offset fixed at 0x4000 if reloc fits).
    // Note: X86Backend emits ephem_helper + lazy_fn_stub + lazy_thunks cleanly right after .reloc (offset >= 8192).
    // For MVM, reserve a fixed helper entry offset at sec_stub + 0x4000 (16 KB) when sec_stub >= 32 KB.
    constexpr uint32_t kX86HelperOff = 0x2000u;
    constexpr uint32_t kX86RelocOutOff = 0x6000u;
    const uint32_t x86_ephem_helper_rva =
        (x86_mvm_on && x86_ephem_tbl_rva != 0u && sec_stub->SizeOfRawData >= kX86RelocOutOff)
            ? (sec_stub->VirtualAddress + kX86HelperOff)
            : 0u;

    // Pre-scan .rdata ASCII strings eligible for call-site ephemeral stack decryption inside MVM calls.
    unordered_map<uint32_t, X86EphemStrMeta> ephem_meta_by_rva;
    unordered_map<uint32_t, uint32_t> ephem_rva_to_idx;
    unordered_map<uint32_t, uint32_t> call_ephem_info;
    unordered_map<uint32_t, uint32_t> push_rva_to_ephem_rva;
    unordered_map<uint32_t, uint32_t> str_ref_count;
    unordered_set<uint32_t> ephem_mvm_used;
    unordered_set<uint32_t> ephem_native_used;
    vector<X86EphemStrMeta> ephem_strs;
    if (x86_ephem_helper_rva != 0u) {
        if (auto* sec_rd = pe->section(".rdata")) {
            const uint32_t rd_s = sec_rd->VirtualAddress;
            const uint32_t rd_e = min<uint32_t>(buf_sz, rd_s + min(sec_rd->Misc.VirtualSize, sec_rd->SizeOfRawData));
            auto is_rd_ascii = [&](uint32_t rva, uint32_t& out_blen) -> bool {
                if (rva < rd_s || rva >= rd_e)
                    return false;
                uint32_t len = 0u;
                int alpha = 0;
                while (rva + len < rd_e && len < 120u) {
                    uint8_t c = buf[rva + len];
                    if (!c)
                        break;
                    if (!x86_is_printable(c))
                        return false;
                    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                        ++alpha;
                    ++len;
                }
                if (len < 4u || alpha < 1 || rva + len >= rd_e || buf[rva + len] != 0u)
                    return false;
                out_blen = len + 1u;
                return true;
            };
            // Count every HIGHLOW reference targeting .rdata string RVAs across the whole image.
            for (uint32_t rr : orig_hl_rvas) {
                if (rr + 4u > buf_sz)
                    continue;
                uint32_t va = 0u;
                memcpy(&va, buf + rr, 4u);
                if (va >= img_base32 && (va - img_base32) >= rd_s && (va - img_base32) < rd_e)
                    ++str_ref_count[va - img_base32];
            }
            // Identify safe cdecl push-str ... call; add esp, N sites inside xfuncs.
            unordered_map<uint32_t, uint32_t> safe_str_refs;

            struct PendingCall {
                uint32_t call_rva;
                uint8_t argc;
                uint8_t amask;
                vector<uint32_t> str_rvas;
            };

            vector<PendingCall> cand_calls;
            for (const auto& xf : xfuncs) {
                if (xf.skip)
                    continue;
                for (size_t k = 0; k < xf.insns.size(); ++k) {
                    const auto& ci = xf.insns[k];
                    if (ci.info.mnemonic != ZYDIS_MNEMONIC_CALL || k + 1u >= xf.insns.size())
                        continue;
                    size_t add_idx = xf.insns.size();
                    for (size_t skip = 1u; skip <= 3u && k + skip < xf.insns.size(); ++skip) {
                        const auto& nx = xf.insns[k + skip];
                        if (nx.is_branch)
                            break;
                        if (nx.info.mnemonic == ZYDIS_MNEMONIC_ADD && nx.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                            nx.ops[0].reg.value == ZYDIS_REGISTER_ESP &&
                            nx.ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                            add_idx = k + skip;
                            break;
                        }
                        const bool ok_mid =
                            ((nx.info.mnemonic == ZYDIS_MNEMONIC_MOV && nx.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                              nx.ops[0].reg.value != ZYDIS_REGISTER_ESP &&
                              nx.ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) ||
                             (nx.info.mnemonic == ZYDIS_MNEMONIC_XOR && nx.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                              nx.ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                              nx.ops[0].reg.value == nx.ops[1].reg.value && nx.ops[0].reg.value != ZYDIS_REGISTER_ESP));
                        if (!ok_mid)
                            break;
                    }
                    if (add_idx >= xf.insns.size())
                        continue;
                    const auto& nx = xf.insns[add_idx];
                    const uint32_t cleanup = static_cast<uint32_t>(nx.ops[1].imm.value.u);
                    if (cleanup == 0u || (cleanup & 3u) != 0u || cleanup > 32u)
                        continue;
                    const uint8_t argc = static_cast<uint8_t>(cleanup / 4u);
                    uint8_t pushed = 0u;
                    uint8_t amask = 0u;
                    vector<uint32_t> srvas;
                    bool ok = true;
                    for (ptrdiff_t j = static_cast<ptrdiff_t>(k) - 1; j >= 0 && pushed < argc; --j) {
                        const auto& pi = xf.insns[(size_t)j];
                        if (pi.is_branch || pi.info.mnemonic == ZYDIS_MNEMONIC_CALL ||
                            pi.info.mnemonic == ZYDIS_MNEMONIC_RET || pi.info.mnemonic == ZYDIS_MNEMONIC_POP) {
                            ok = false;
                            break;
                        }
                        if (pi.info.mnemonic == ZYDIS_MNEMONIC_PUSH) {
                            if (pi.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && pi.has_hl_reloc) {
                                const uint32_t va = static_cast<uint32_t>(pi.ops[0].imm.value.u);
                                uint32_t blen = 0u;
                                if (va >= img_base32 && is_rd_ascii(va - img_base32, blen)) {
                                    const uint32_t srva = va - img_base32;
                                    amask |= static_cast<uint8_t>(1u << pushed);
                                    srvas.push_back(srva);
                                    push_rva_to_ephem_rva[pi.orig_rva] = srva;
                                }
                            }
                            ++pushed;
                        } else if (pi.info.mnemonic == ZYDIS_MNEMONIC_SUB &&
                                   pi.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                                   pi.ops[0].reg.value == ZYDIS_REGISTER_ESP) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok && pushed == argc && amask != 0u)
                        cand_calls.push_back({ci.orig_rva, argc, amask, move(srvas)});
                }
            }
            for (const auto& pc : cand_calls) {
                for (uint32_t srva : pc.str_rvas)
                    ++safe_str_refs[srva];
            }
            for (const auto& pc : cand_calls) {
                uint8_t real_mask = 0u;
                bool any = false;
                for (uint32_t srva : pc.str_rvas) {
                    if (str_ref_count[srva] > 0u && safe_str_refs[srva] == str_ref_count[srva] &&
                        ephem_meta_by_rva.size() < x86_ephem_cnt_cap) {
                        if (!ephem_meta_by_rva.count(srva)) {
                            uint32_t blen = 0u;
                            if (is_rd_ascii(srva, blen)) {
                                const uint8_t cmode = static_cast<uint8_t>(ephem_strs.size() % 5u);
                                X86EphemStrMeta em{};
                                em.rva = srva;
                                em.len_mode = (blen & 0x00FFFFFFu) | (static_cast<uint32_t>(cmode) << 24);
                                em.key0 = ent8_rand32() | 0x01010101u;
                                em.key1 = ent8_rand32() | 0x02040811u;
                                ephem_rva_to_idx[srva] = static_cast<uint32_t>(ephem_strs.size());
                                ephem_meta_by_rva[srva] = em;
                                ephem_strs.push_back(em);
                            }
                        }
                        any = true;
                    }
                }
                if (any) {
                    real_mask = 0u;
                    for (const auto& xf : xfuncs) {
                        if (xf.skip)
                            continue;
                        for (size_t k = 0; k < xf.insns.size(); ++k) {
                            if (xf.insns[k].orig_rva != pc.call_rva)
                                continue;
                            uint8_t pushed = 0u;
                            for (ptrdiff_t jj = static_cast<ptrdiff_t>(k) - 1; jj >= 0 && pushed < pc.argc; --jj) {
                                const auto& pi = xf.insns[(size_t)jj];
                                if (pi.info.mnemonic == ZYDIS_MNEMONIC_PUSH) {
                                    if (pi.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && pi.has_hl_reloc) {
                                        const uint32_t va = static_cast<uint32_t>(pi.ops[0].imm.value.u);
                                        if (va >= img_base32 && ephem_meta_by_rva.count(va - img_base32) != 0u)
                                            real_mask |= static_cast<uint8_t>(1u << pushed);
                                    }
                                    ++pushed;
                                }
                            }
                            break;
                        }
                    }
                    if (real_mask != 0u) {
                        call_ephem_info[pc.call_rva] =
                            static_cast<uint32_t>(pc.argc) | (static_cast<uint32_t>(real_mask) << 8);
                    }
                }
            }
        }
    }

    // Hoist reusable asmjit CodeHolder and per-function scratch maps outside the function loop.
    asmjit::Environment x86_env(asmjit::Arch::kX86);
    asmjit::CodeHolder x86_ch;
    auto reset_x86_ch = [&]() -> asmjit::CodeHolder& {
        x86_ch.reset(asmjit::ResetPolicy::kSoft);
        x86_ch.init(x86_env);
        return x86_ch;
    };
    unordered_set<int32_t> br_targets;
    unordered_map<int32_t, size_t> id_to_idx;
    vector<bool> in_loop;
    unordered_set<size_t> loop_preheaders;
    vector<X86Insn> out_insns;
    unordered_map<int32_t, uint32_t> id_to_off;
    const bool do_loops = config_.profile != ProtectionProfile::Light;
    const bool max_loops = (config_.profile == ProtectionProfile::Max);
    const size_t x86_vm_cap = max_loops ? ((xfuncs.size() > 200u) ? 16u : 32u) : (do_loops ? 8u : 2u);
    const uint32_t x86_vm_gate = max_loops ? 1u : (do_loops ? 4u : 8u);
    const size_t x86_vm_max_seq = max_loops ? 16u : (do_loops ? 12u : 8u);
    const uint32_t x86_mut_gate = max_loops ? 1u : (do_loops ? 2u : 4u);

    auto x86_modinv32 = [](uint32_t a) -> uint32_t {
        uint32_t inv = a;
        for (int i = 0; i < 5; ++i)
            inv *= 2u - a * inv;
        return inv;
    };
    auto x86_pick_scratch32 = [](int excl0, int excl1) -> int {
        static constexpr int kPool[6] = {0, 1, 2, 3, 6, 7};
        const int start = (int)(ent8_rand32() % 6u);
        for (int k = 0; k < 6; ++k) {
            const int r = kPool[(start + k) % 6];
            if (r != excl0 && r != excl1 && r != 4)
                return r;
        }
        if (excl0 != 5 && excl1 != 5)
            return 5;
        return -1;
    };
    auto x86_emit_enc_imm32 = [&](asmjit::x86::Assembler& a, const asmjit::x86::Gp& t, uint32_t plain) {
        const uint32_t scheme = rng() % 3u;
        if (scheme == 0u) {
            uint32_t mul = rng() | 1u;
            if (mul == 1u)
                mul = 0x9E3779B1u;
            const uint32_t inv = x86_modinv32(mul);
            const uint32_t add_k = rng() | 1u;
            const uint32_t enc = plain * mul + add_k;
            a.mov(t, static_cast<int32_t>(enc));
            a.sub(t, static_cast<int32_t>(add_k));
            a.imul(t, t, static_cast<int32_t>(inv));
        } else if (scheme == 1u) {
            const uint32_t k = rng() | 0x01010101u;
            const uint32_t b = rng() | 1u;
            const uint8_t r = static_cast<uint8_t>(1u + (rng() % 31u));
            const uint32_t xv = plain ^ k;
            const uint32_t enc = ((xv >> r) | (xv << (32u - r))) + b;
            a.mov(t, static_cast<int32_t>(enc));
            a.sub(t, static_cast<int32_t>(b));
            a.rol(t, r);
            a.xor_(t, static_cast<int32_t>(k));
        } else {
            const uint32_t k = rng() | 0x01010101u;
            const uint32_t b = rng() | 1u;
            const uint32_t enc = (~(plain + b)) ^ k;
            a.mov(t, static_cast<int32_t>(enc));
            a.xor_(t, static_cast<int32_t>(k));
            a.not_(t);
            a.sub(t, static_cast<int32_t>(b));
        }
    };
    auto x86_flags_dead_from = [&](const vector<X86Insn>& insns, size_t idx) -> bool {
        for (size_t step = 0; step < 12u && idx < insns.size(); ++step, ++idx) {
            if (br_targets.count(insns[idx].id) != 0u)
                return false;
            const auto m = insns[idx].info.mnemonic;
            if (m == ZYDIS_MNEMONIC_CMP || m == ZYDIS_MNEMONIC_TEST || m == ZYDIS_MNEMONIC_ADD ||
                m == ZYDIS_MNEMONIC_SUB || m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_AND || m == ZYDIS_MNEMONIC_OR)
                return true;
            if (m == ZYDIS_MNEMONIC_NOP || m == ZYDIS_MNEMONIC_MOV || m == ZYDIS_MNEMONIC_MOVZX ||
                m == ZYDIS_MNEMONIC_MOVSX || m == ZYDIS_MNEMONIC_LEA || m == ZYDIS_MNEMONIC_PUSH ||
                m == ZYDIS_MNEMONIC_POP)
                continue;
            return false;
        }
        return false;
    };

    // Per-function lazy encryption metadata (each relocated function gets dedicated 4 KB page(s) when x86_lazy_on).
    struct X86LazyFnRec {
        uint32_t slot = 0u;
        uint32_t orig_rva = 0u;
        uint32_t fn_rva = 0u;
        uint32_t fn_size = 0u;
        uint32_t page_rva = 0u;
        uint32_t page_sz = 0u;
        uint32_t fn_key_salt = 0u;
        vector<uint32_t> rel_offs; // offsets relative to fn_rva
    };

    vector<X86LazyFnRec> x86_lazy_recs;
    vector<uint32_t> x86_slot_to_lazy_idx(x86_tramp_cnt, UINT32_MAX);
    unordered_set<uint32_t> lifted_call_rvas;
    unordered_set<uint32_t> native_str_push_rvas;

    for (size_t fi = 0; fi < xfuncs.size(); ++fi) {
        auto& xf = xfuncs[fi];
        if (xf.skip || xf.insns.empty())
            continue;

        // Collect internal branch targets so we never split a target instruction mid-sequence.
        br_targets.clear();
        id_to_idx.clear();
        for (size_t idx = 0; idx < xf.insns.size(); ++idx) {
            const auto& xi = xf.insns[idx];
            if (xi.id != -1)
                id_to_idx[xi.id] = idx;
            if (xi.is_internal_branch && xi.target_id != -1)
                br_targets.insert(xi.target_id);
        }

        // Attempt whole-function / multi-block direct-threaded MVM lifting before peephole passes.
        // Align to dedicated 4 KB page(s) when x86_lazy_on so per-function RX->RW->RX is 100% thread/DEP-safe.
        if (x86_lazy_on) {
            const uint32_t aligned = (textx_used + 0xFFFu) & ~0xFFFu;
            if (aligned > textx_used && static_cast<uint64_t>(sec_code->VirtualAddress) + aligned <= buf_sz)
                fill_prng_decoy(buf + sec_code->VirtualAddress + textx_used, aligned - textx_used);
            textx_used = aligned;
        }
        const uint32_t fn_start_off = textx_used;
        bool mvm_whole_fn = false;
        X86MvmResult mvm_res{};
        size_t mvm_hi = 0u;
        if (x86_mvm_on && do_loops && xf.size >= 16u && xf.insns.size() >= 4u &&
            xf.insns.size() <= (max_loops ? 160u : 80u) && stat_mvm < (max_loops ? 128u : 48u) &&
            mvm_bytes_used < code_limit / 2u && textx_used + 32768u < code_limit) {
            X86MvmEnv menv{};
            menv.img_base = img_base32;
            menv.rt_key_rva = x86_rt_key_rva;
            menv.rt_key_expected = rt_key_exp;
            menv.pool_rva = x86_pool_rva;
            menv.pool_cnt = x86_pool_cnt;
            menv.call_ctx_rva = x86_call_ctx_rva;
            menv.call_ctx_cnt = x86_call_ctx_cnt;
            menv.call_lock_rva = x86_call_lock_rva;
            menv.ephem_helper_rva = x86_ephem_helper_rva;
            menv.ephem_tbl_rva = x86_ephem_tbl_rva;
            menv.ephem_tbl_cnt = static_cast<uint32_t>(ephem_strs.size());
            menv.ephem_tbl_k1 = ephem_tbl_k1;
            menv.ephem_tbl_mul = ephem_tbl_mul;
            menv.call_ephem_info = call_ephem_info.empty() ? nullptr : &call_ephem_info;
            menv.orig_hl_rvas = &orig_hl_rvas;
            menv.has_exit_target = false;
            menv.max_mode = max_loops;
            if (emit_x86_vm_region(xf.insns, 0u, xf.insns.size(), menv, mvm_res, rng)) {
                mvm_whole_fn = true;
                mvm_hi = xf.insns.size();
            }
        }

        if (mvm_whole_fn) {
            const uint32_t entry_sz = static_cast<uint32_t>(mvm_res.entry_bytes.size());
            const uint32_t blob_off_rel = (entry_sz + 15u) & ~15u;
            const uint32_t total_fn_sz = blob_off_rel + static_cast<uint32_t>(mvm_res.blob_bytes.size());
            if (static_cast<uint64_t>(textx_used) + total_fn_sz <= code_limit &&
                static_cast<uint64_t>(sec_code->VirtualAddress) + textx_used + total_fn_sz <= buf_sz) {
                xf.new_rva = sec_code->VirtualAddress + textx_used;
                xf.new_size = total_fn_sz;
                const uint32_t blob_rva = xf.new_rva + blob_off_rel;
                int32_t jdisp = static_cast<int32_t>(blob_rva - (xf.new_rva + mvm_res.entry_to_blob_off + 4u));
                memcpy(mvm_res.entry_bytes.data() + mvm_res.entry_to_blob_off, &jdisp, 4u);
                for (uint32_t po : mvm_res.blob_rva_patch_offs) {
                    if (po + 4u <= mvm_res.blob_bytes.size())
                        memcpy(mvm_res.blob_bytes.data() + po, &blob_rva, 4u);
                }
                memcpy(buf + xf.new_rva, mvm_res.entry_bytes.data(), entry_sz);
                if (blob_off_rel > entry_sz)
                    fill_prng_decoy(buf + xf.new_rva + entry_sz, blob_off_rel - entry_sz);
                memcpy(buf + blob_rva, mvm_res.blob_bytes.data(), mvm_res.blob_bytes.size());
                textx_used += total_fn_sz;
                mvm_bytes_used += total_fn_sz;
                ++stat_mvm;
                ++stat_vm;
                stat_superop += mvm_res.superops_fused;
                for (size_t k = 0; k < mvm_hi; ++k) {
                    if (xf.insns[k].info.mnemonic == ZYDIS_MNEMONIC_CALL)
                        lifted_call_rvas.insert(xf.insns[k].orig_rva);
                    if (xf.insns[k].has_hl_reloc) {
                        for (uint8_t b = 0; b < 16u; ++b) {
                            if ((xf.insns[k].hl_rel_mask & static_cast<uint16_t>(1u << b)) != 0u)
                                replaced_hl_rvas.insert(xf.insns[k].orig_rva + b);
                        }
                    }
                }
                auto slot_it_m = x86_fn_to_slot.find(fi);
                if (x86_lazy_on && slot_it_m != x86_fn_to_slot.end()) {
                    const uint32_t page_sz = (total_fn_sz + 0xFFFu) & ~0xFFFu;
                    if (static_cast<uint64_t>(fn_start_off) + page_sz <= code_limit) {
                        if (page_sz > total_fn_sz)
                            fill_prng_decoy(buf + xf.new_rva + total_fn_sz, page_sz - total_fn_sz);
                        textx_used = fn_start_off + page_sz;
                        X86LazyFnRec rec{};
                        rec.slot = slot_it_m->second;
                        rec.orig_rva = xf.orig_rva;
                        rec.fn_rva = xf.new_rva;
                        rec.fn_size = total_fn_sz;
                        rec.page_rva = xf.new_rva;
                        rec.page_sz = page_sz;
                        rec.fn_key_salt = ent8_rand32() | 0x01010101u;
                        x86_slot_to_lazy_idx[rec.slot] = static_cast<uint32_t>(x86_lazy_recs.size());
                        x86_lazy_recs.push_back(move(rec));
                    }
                }
                goto x86_patch_tramp;
            }
        }

        if (!mvm_whole_fn) {
            // Detect back-edge loops for tiered flag-safe loop noise and O(1) preheader hoisting.
            in_loop.assign(xf.insns.size(), false);
            loop_preheaders.clear();
            if (do_loops) {
                for (size_t idx = 0; idx < xf.insns.size(); ++idx) {
                    const auto& bi = xf.insns[idx];
                    if (!bi.is_internal_branch || bi.target_id == -1)
                        continue;
                    auto tit = id_to_idx.find(bi.target_id);
                    if (tit == id_to_idx.end() || tit->second > idx)
                        continue;
                    const size_t hdr = tit->second;
                    for (size_t k = hdr; k <= idx; ++k)
                        in_loop[k] = true;
                    if (hdr > 1u && loop_preheaders.size() < 8u) {
                        const size_t pre = hdr - 1u;
                        if (!in_loop[pre] && !xf.insns[pre].is_branch && br_targets.count(xf.insns[pre].id) == 0u)
                            loop_preheaders.insert(pre);
                    }
                }
            }

            out_insns.clear();
            out_insns.reserve(xf.insns.size() * 2u);
            size_t vm_sites = 0;
            size_t loop_sites = 0;
            const size_t loop_cap = max_loops ? 32u : 16u;

            for (size_t i = 0; i < xf.insns.size(); ++i) {
                const auto& xi = xf.insns[i];
                const bool is_tgt = (i == 0 || br_targets.count(xi.id) != 0);

                // Hoist one clean algebraic opaque predicate into each loop preheader outside the hot path.
                if (do_loops && !is_tgt && !in_loop[i] && !xi.is_branch && loop_preheaders.count(i) != 0u) {
                    auto& ch = reset_x86_ch();
                    asmjit::x86::Assembler a(&ch);
                    asmjit::Label ok_l = a.newLabel();
                    a.pushfd();
                    a.push(asmjit::x86::eax);
                    a.push(asmjit::x86::edx);
                    a.lea(asmjit::x86::edx, asmjit::x86::ptr(asmjit::x86::eax, 1));
                    a.imul(asmjit::x86::eax, asmjit::x86::edx);
                    a.test(asmjit::x86::eax, 1);
                    a.jz(ok_l);
                    a.ud2();
                    a.bind(ok_l);
                    a.pop(asmjit::x86::edx);
                    a.pop(asmjit::x86::eax);
                    a.popfd();
                    X86Insn hi_op{};
                    const auto& hb = ch.textSection()->buffer();
                    hi_op.bytes.assign(hb.data(), hb.data() + hb.size());
                    out_insns.push_back(move(hi_op));
                    ++stat_loop_hoist;
                    ++stat_op;
                }

                // Emit compact flag-preserving loop noise without pushfd/popfd microcode stalls.
                if (do_loops && in_loop[i] && !is_tgt && !xi.is_branch && !xi.has_hl_reloc && loop_sites < loop_cap &&
                    (rng() % (max_loops ? 2u : 3u)) == 0u) {
                    static const int kSafeRegs[7] = {0, 1, 2, 3, 5, 6, 7};
                    const auto r = x86_gp32(kSafeRegs[rng() % 7u]);
                    auto& ch = reset_x86_ch();
                    asmjit::x86::Assembler a(&ch);
                    const uint32_t k_add = static_cast<int32_t>(rng() | 1u);
                    const uint32_t pat = rng() % 3u;
                    a.push(r);
                    if (pat == 0u) {
                        a.lea(r, asmjit::x86::ptr(r, static_cast<int32_t>(k_add)));
                        a.bswap(r);
                    } else if (pat == 1u) {
                        a.not_(r);
                        a.lea(r, asmjit::x86::ptr(r, r, 0, static_cast<int32_t>(k_add)));
                    } else {
                        a.bswap(r);
                        a.lea(r, asmjit::x86::ptr(r, r, 2, static_cast<int32_t>(k_add)));
                    }
                    if (max_loops)
                        a.bswap(r);
                    a.pop(r);
                    X86Insn li{};
                    const auto& lb = ch.textSection()->buffer();
                    li.bytes.assign(lb.data(), lb.data() + lb.size());
                    out_insns.push_back(move(li));
                    ++stat_loop_obf;
                    ++loop_sites;
                }

                // Try compact x86-32 VM lifting on straight-line 2..N instruction sequences (branch targets allowed at
                // entry because vi.id preserves xi.id).
                if (vm_sites < x86_vm_cap && textx_used + 65536u < code_limit && i + 1u < xf.insns.size() &&
                    (rng() % x86_vm_gate) == 0u) {
                    size_t hi = i;
                    while (hi < xf.insns.size() && (hi - i) < x86_vm_max_seq) {
                        if (hi > i && br_targets.count(xf.insns[hi].id))
                            break;
                        if (xf.insns[hi].is_branch || xf.insns[hi].has_hl_reloc)
                            break;
                        array<bool, X86VM_COUNT> pu{};
                        array<uint8_t, X86VM_COUNT> pm{};
                        array<uint8_t, 8> pr = {0, 1, 2, 3, 4, 5, 6, 7};
                        X86VmImmBlind pb{};
                        vector<uint8_t> pbc;
                        if (!x86_encode_vm_insn(xf.insns[hi], pm, pr, pb, pbc, pu))
                            break;
                        ++hi;
                    }
                    if (hi - i >= 2u) {
                        vector<uint8_t> vm_bytes;
                        if (emit_x86_vm_sequence(xf.insns, i, hi, vm_bytes, rng)) {
                            X86Insn vi{};
                            vi.bytes = move(vm_bytes);
                            vi.id = xi.id;
                            out_insns.push_back(move(vi));
                            ++stat_vm;
                            ++vm_sites;
                            i = hi - 1u;
                            continue;
                        }
                    }
                }

                // Anti-disasm overlapping desync gadget before non-target instructions.
                if (!is_tgt && !xi.is_branch && (rng() % 10u) == 0u) {
                    static const uint8_t kPairs[4][2] = {{0x74, 0x75}, {0x72, 0x73}, {0x7A, 0x7B}, {0x70, 0x71}};
                    static const uint8_t kRogues[4][2] = {{0xE8, 0x01}, {0xE9, 0x02}, {0xFF, 0x25}, {0x0F, 0x84}};
                    const auto& p = kPairs[rng() % 4u];
                    const auto& r = kRogues[rng() % 4u];
                    X86Insn gi{};
                    gi.bytes = {p[0], 0x04, p[1], 0x02, r[0], r[1]};
                    out_insns.push_back(move(gi));
                    ++stat_desync;
                }

                // Track any push of an ephemeral string candidate left in native code so init_go keeps it readable.
                if (xi.has_hl_reloc && push_rva_to_ephem_rva.count(xi.orig_rva) != 0u)
                    native_str_push_rvas.insert(push_rva_to_ephem_rva[xi.orig_rva]);

                // Flag/register-neutral x86-32 quadratic opaque predicate (hoisted out of loops in Balanced).
                if (!is_tgt && !xi.is_branch && (!in_loop[i] || max_loops) && (rng() % 20u) == 0u) {
                    auto& ch = reset_x86_ch();
                    asmjit::x86::Assembler a(&ch);
                    asmjit::Label ok_l = a.newLabel();
                    a.pushfd();
                    a.push(asmjit::x86::eax);
                    a.push(asmjit::x86::edx);
                    a.lea(asmjit::x86::edx, asmjit::x86::ptr(asmjit::x86::eax, 1));
                    a.imul(asmjit::x86::eax, asmjit::x86::edx);
                    a.test(asmjit::x86::eax, 1);
                    a.jz(ok_l);
                    a.ud2();
                    a.bind(ok_l);
                    a.pop(asmjit::x86::edx);
                    a.pop(asmjit::x86::eax);
                    a.popfd();
                    X86Insn oi{};
                    const auto& ob = ch.textSection()->buffer();
                    oi.bytes.assign(ob.data(), ob.data() + ob.size());
                    out_insns.push_back(move(oi));
                    ++stat_op;
                }

                // Comprehensive x86-32 immediate encoding & MBA mutation (zero plaintext constants on Max).
                if (!xi.is_branch && !xi.has_hl_reloc && (rng() % x86_mut_gate) == 0u) {
                    const auto mn = xi.info.mnemonic;
                    const uint8_t nvis = xi.info.operand_count_visible;
                    const auto& op0 = xi.ops[0];
                    const auto& op1 = xi.ops[1];
                    const auto& op2 = xi.ops[2];
                    bool mutated = false;
                    auto& ch = reset_x86_ch();
                    asmjit::x86::Assembler a(&ch);

                    // 3-op IMUL dst32, src32, imm32 (and 2-op IMUL dst32, imm32).
                    if (mn == ZYDIS_MNEMONIC_IMUL &&
                        ((nvis == 3 && op0.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                          op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op2.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) ||
                         (nvis == 2 && op0.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                          op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)) &&
                        op0.size == 32) {
                        const int r0 = x86_reg_idx(op0.reg.value);
                        const int r1 = (nvis == 3) ? x86_reg_idx(op1.reg.value) : r0;
                        const int sc = x86_pick_scratch32(r0, r1);
                        if (r0 >= 0 && r0 != 4 && r1 >= 0 && r1 != 4 && sc >= 0) {
                            const auto& imm_op = (nvis == 3) ? op2 : op1;
                            const uint32_t imm = imm_op.imm.is_signed ? (uint32_t)(int32_t)imm_op.imm.value.s
                                                                      : (uint32_t)imm_op.imm.value.u;
                            const auto d = x86_gp32(r0);
                            const auto s = x86_gp32(r1);
                            const auto t = x86_gp32(sc);
                            a.push(t);
                            x86_emit_enc_imm32(a, t, imm);
                            if (r0 != r1)
                                a.mov(d, s);
                            a.imul(d, t);
                            a.pop(t);
                            mutated = true;
                        }
                    }
                    // 2-op MOV/ADD/SUB/XOR/AND/OR/CMP/TEST r32/r16, imm.
                    else if (nvis == 2 && op0.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                             op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op1.imm.is_relative &&
                             (op0.size == 32 || op0.size == 16)) {
                        const bool is16 = (op0.size == 16);
                        const int r0 = is16 ? x86_reg16_idx(op0.reg.value) : x86_reg_idx(op0.reg.value);
                        const uint32_t imm =
                            op1.imm.is_signed ? (uint32_t)(int32_t)op1.imm.value.s : (uint32_t)op1.imm.value.u;
                        if (r0 >= 0 && r0 != 4) {
                            if (mn == ZYDIS_MNEMONIC_MOV && !is16) {
                                const bool keep_f = !x86_flags_dead_from(xf.insns, i + 1u);
                                if (keep_f)
                                    a.pushfd();
                                x86_emit_enc_imm32(a, x86_gp32(r0), imm);
                                if (keep_f)
                                    a.popfd();
                                mutated = true;
                            } else if (mn == ZYDIS_MNEMONIC_MOV || mn == ZYDIS_MNEMONIC_ADD ||
                                       mn == ZYDIS_MNEMONIC_SUB || mn == ZYDIS_MNEMONIC_XOR ||
                                       mn == ZYDIS_MNEMONIC_AND || mn == ZYDIS_MNEMONIC_OR ||
                                       mn == ZYDIS_MNEMONIC_CMP || mn == ZYDIS_MNEMONIC_TEST) {
                                const int sc = x86_pick_scratch32(r0, -1);
                                if (sc >= 0) {
                                    const auto d = is16 ? x86_gp32(r0).r16() : x86_gp32(r0);
                                    const auto t32 = x86_gp32(sc);
                                    const auto t = is16 ? t32.r16() : t32;
                                    const bool keep_f =
                                        (mn == ZYDIS_MNEMONIC_MOV) && !x86_flags_dead_from(xf.insns, i + 1u);
                                    if (keep_f)
                                        a.pushfd();
                                    a.push(t32);
                                    x86_emit_enc_imm32(a, t32, is16 ? (imm & 0xFFFFu) : imm);
                                    if (mn == ZYDIS_MNEMONIC_MOV)
                                        a.mov(d, t);
                                    else if (mn == ZYDIS_MNEMONIC_ADD)
                                        a.add(d, t);
                                    else if (mn == ZYDIS_MNEMONIC_SUB)
                                        a.sub(d, t);
                                    else if (mn == ZYDIS_MNEMONIC_XOR)
                                        a.xor_(d, t);
                                    else if (mn == ZYDIS_MNEMONIC_AND)
                                        a.and_(d, t);
                                    else if (mn == ZYDIS_MNEMONIC_OR)
                                        a.or_(d, t);
                                    else if (mn == ZYDIS_MNEMONIC_CMP)
                                        a.cmp(d, t);
                                    else
                                        a.test(d, t);
                                    a.pop(t32);
                                    if (keep_f)
                                        a.popfd();
                                    mutated = true;
                                }
                            } else if ((mn == ZYDIS_MNEMONIC_SHL || mn == ZYDIS_MNEMONIC_SHR ||
                                        mn == ZYDIS_MNEMONIC_SAR || mn == ZYDIS_MNEMONIC_ROL ||
                                        mn == ZYDIS_MNEMONIC_ROR) &&
                                       r0 != 1 && (imm & 0x1Fu) != 0u) {
                                const auto d = is16 ? x86_gp32(r0).r16() : x86_gp32(r0);
                                a.push(asmjit::x86::ecx);
                                x86_emit_enc_imm32(a, asmjit::x86::ecx, imm & 0x1Fu);
                                if (mn == ZYDIS_MNEMONIC_SHL)
                                    a.shl(d, asmjit::x86::cl);
                                else if (mn == ZYDIS_MNEMONIC_SHR)
                                    a.shr(d, asmjit::x86::cl);
                                else if (mn == ZYDIS_MNEMONIC_SAR)
                                    a.sar(d, asmjit::x86::cl);
                                else if (mn == ZYDIS_MNEMONIC_ROL)
                                    a.rol(d, asmjit::x86::cl);
                                else
                                    a.ror(d, asmjit::x86::cl);
                                a.pop(asmjit::x86::ecx);
                                mutated = true;
                            }
                        }
                    }
                    // 2-op reg-reg MBA (ADD/SUB/XOR/AND/OR/IMUL r32, r32) when flags are dead.
                    else if (nvis == 2 && op0.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                             op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op0.size == 32 && op1.size == 32 &&
                             x86_flags_dead_from(xf.insns, i + 1u)) {
                        const int r0 = x86_reg_idx(op0.reg.value);
                        const int r1 = x86_reg_idx(op1.reg.value);
                        const int sc = x86_pick_scratch32(r0, r1);
                        if (r0 >= 0 && r0 != 4 && r1 >= 0 && r1 != 4 && r0 != r1 && sc >= 0) {
                            const auto x = x86_gp32(r0);
                            const auto y = x86_gp32(r1);
                            const auto t = x86_gp32(sc);
                            const uint32_t v = rng() % 2u;
                            if (mn == ZYDIS_MNEMONIC_ADD) {
                                a.push(t);
                                a.mov(t, x);
                                a.and_(t, y);
                                if (v == 0u) {
                                    a.xor_(x, y);
                                    a.shl(t, 1);
                                } else {
                                    a.or_(x, y);
                                }
                                a.add(x, t);
                                a.pop(t);
                                mutated = true;
                            } else if (mn == ZYDIS_MNEMONIC_SUB) {
                                a.push(t);
                                if (v == 0u) {
                                    a.mov(t, x);
                                    a.not_(t);
                                    a.and_(t, y);
                                    a.xor_(x, y);
                                    a.shl(t, 1);
                                    a.sub(x, t);
                                } else {
                                    a.not_(x);
                                    a.add(x, y);
                                    a.not_(x);
                                }
                                a.pop(t);
                                mutated = true;
                            } else if (mn == ZYDIS_MNEMONIC_XOR) {
                                a.push(t);
                                a.mov(t, x);
                                a.and_(t, y);
                                if (v == 0u) {
                                    a.or_(x, y);
                                } else {
                                    a.add(x, y);
                                    a.shl(t, 1);
                                }
                                a.sub(x, t);
                                a.pop(t);
                                mutated = true;
                            } else if (mn == ZYDIS_MNEMONIC_AND) {
                                a.push(t);
                                a.mov(t, x);
                                a.or_(t, y);
                                a.add(x, y);
                                a.sub(x, t);
                                a.pop(t);
                                mutated = true;
                            } else if (mn == ZYDIS_MNEMONIC_OR) {
                                a.push(t);
                                a.mov(t, x);
                                a.and_(t, y);
                                a.add(x, y);
                                a.sub(x, t);
                                a.pop(t);
                                mutated = true;
                            } else if (mn == ZYDIS_MNEMONIC_IMUL) {
                                const int32_t k = static_cast<int32_t>((rng() & 0x7FFFu) | 0x135u);
                                a.push(t);
                                a.mov(t, y);
                                a.imul(t, t, k);
                                a.add(x, k);
                                a.imul(x, y);
                                a.sub(x, t);
                                a.pop(t);
                                mutated = true;
                            }
                        }
                    }

                    if (mutated) {
                        const auto& mb = ch.textSection()->buffer();
                        if (!mb.empty()) {
                            X86Insn mi = xi;
                            mi.bytes.assign(mb.data(), mb.data() + mb.size());
                            out_insns.push_back(move(mi));
                            ++stat_mut;
                            continue;
                        }
                    }
                }

                // Widen short rel8 branches to rel32 so relocation distance is never limited.
                if (xi.is_branch && xi.rel_size == 8u) {
                    X86Insn wi = xi;
                    if (xi.info.mnemonic == ZYDIS_MNEMONIC_JMP) {
                        wi.bytes = {0xE9, 0, 0, 0, 0};
                        wi.rel_off = 1;
                        wi.rel_size = 32;
                        out_insns.push_back(move(wi));
                        continue;
                    }
                    uint16_t jcc_op = x86_expand_jcc_opcode(xi.info.mnemonic);
                    if (jcc_op != 0u) {
                        wi.bytes = {(uint8_t)(jcc_op & 0xFFu), (uint8_t)(jcc_op >> 8), 0, 0, 0, 0};
                        wi.rel_off = 2;
                        wi.rel_size = 32;
                        out_insns.push_back(move(wi));
                        continue;
                    }
                }
                out_insns.push_back(xi);
            }

            // Compute function layout in sec_code.
            uint32_t fn_bytes = 0;
            id_to_off.clear();
            for (auto& oi : out_insns) {
                oi.new_off = fn_bytes;
                if (oi.id != -1)
                    id_to_off[oi.id] = fn_bytes;
                fn_bytes += (uint32_t)oi.bytes.size();
            }
            if ((uint64_t)textx_used + fn_bytes > code_limit) {
                xf.skip = true;
                continue;
            }
            xf.new_rva = sec_code->VirtualAddress + textx_used;
            xf.new_size = fn_bytes;

            vector<uint32_t> fn_hl_rel_offs;
            for (auto& oi : out_insns) {
                const uint32_t ins_rva = xf.new_rva + oi.new_off;
                if (oi.is_branch && oi.rel_size == 32u && (uint32_t)oi.rel_off + 4u <= oi.bytes.size()) {
                    uint32_t tgt_rva = oi.target_rva;
                    if (oi.is_internal_branch) {
                        auto it = id_to_off.find(oi.target_id);
                        if (it != id_to_off.end())
                            tgt_rva = xf.new_rva + it->second;
                    }
                    int32_t disp = (int32_t)(tgt_rva - (ins_rva + (uint32_t)oi.bytes.size()));
                    memcpy(oi.bytes.data() + oi.rel_off, &disp, sizeof(disp));
                }
                memcpy(buf + ins_rva, oi.bytes.data(), oi.bytes.size());
                if (oi.has_hl_reloc) {
                    for (uint8_t k = 0; k < 16u; ++k) {
                        if ((oi.hl_rel_mask & (uint16_t)(1u << k)) == 0u)
                            continue;
                        const uint32_t old_r = oi.orig_rva + k;
                        const uint32_t new_r = ins_rva + k;
                        if (orig_hl_rvas.count(old_r)) {
                            replaced_hl_rvas.insert(old_r);
                            fn_hl_rel_offs.push_back(new_r - xf.new_rva);
                            new_hl_rvas.push_back(new_r);
                            ++moved_hl_count;
                        }
                    }
                }
            }
            textx_used += fn_bytes;
            {
                auto slot_it_n = x86_fn_to_slot.find(fi);
                if (x86_lazy_on && slot_it_n != x86_fn_to_slot.end()) {
                    const uint32_t page_sz = (fn_bytes + 0xFFFu) & ~0xFFFu;
                    if (static_cast<uint64_t>(fn_start_off) + page_sz <= code_limit) {
                        if (page_sz > fn_bytes)
                            fill_prng_decoy(buf + xf.new_rva + fn_bytes, page_sz - fn_bytes);
                        textx_used = fn_start_off + page_sz;
                        X86LazyFnRec rec{};
                        rec.slot = slot_it_n->second;
                        rec.orig_rva = xf.orig_rva;
                        rec.fn_rva = xf.new_rva;
                        rec.fn_size = fn_bytes;
                        rec.page_rva = xf.new_rva;
                        rec.page_sz = page_sz;
                        rec.fn_key_salt = ent8_rand32() | 0x01010101u;
                        rec.rel_offs = move(fn_hl_rel_offs);
                        x86_slot_to_lazy_idx[rec.slot] = static_cast<uint32_t>(x86_lazy_recs.size());
                        x86_lazy_recs.push_back(move(rec));
                    }
                }
            }
        } // end if (!mvm_whole_fn)

    x86_patch_tramp:
        auto x86_fill_code_decoys = [&](uint32_t from, uint32_t to) {
            static const uint8_t kX86Decoys[][4] = {
                {3, 0x83, 0xEC, 0x00}, // sub esp, imm8
                {2, 0x8B, 0xC1, 0x00}, // mov eax, ecx
                {2, 0x85, 0xC0, 0x00}, // test eax, eax
                {2, 0x31, 0xC0, 0x00}, // xor eax, eax
                {2, 0x89, 0xD8, 0x00}, // mov eax, ebx
                {1, 0x53, 0x00, 0x00}, // push ebx
                {1, 0x5B, 0x00, 0x00}, // pop ebx
                {1, 0x90, 0x00, 0x00}, // nop
                {2, 0x89, 0xD0, 0x00}, // mov eax, edx
                {1, 0xC3, 0x00, 0x00}, // ret
                {1, 0xCC, 0x00, 0x00}, // int3
            };
            constexpr size_t kDecoyCnt = sizeof(kX86Decoys) / sizeof(kX86Decoys[0]);
            uint32_t pos = from;
            while (pos < to) {
                const uint32_t rem = to - pos;
                const auto& f = kX86Decoys[ent8_rand32() % kDecoyCnt];
                if (f[0] == 3u && rem >= 3u) {
                    buf[pos + 0u] = f[1];
                    buf[pos + 1u] = f[2];
                    buf[pos + 2u] = static_cast<uint8_t>(0x04u + (ent8_rand32() & 0x3Cu));
                    pos += 3u;
                } else if (f[0] <= 2u && f[0] <= rem) {
                    for (uint32_t k = 0; k < f[0]; ++k)
                        buf[pos + k] = f[k + 1u];
                    pos += f[0];
                } else {
                    buf[pos++] = (ent8_rand32() & 1u) ? 0x90u : 0xCCu;
                }
            }
        };

        // Patch original function entry with diversified indirect FF 25 trampoline to .ent80 slot.
        // For 5-byte functions, route E9 rel32 to a shuffled indirect FF 25 bounce thunk in sec_code.
        auto slot_it = x86_fn_to_slot.find(fi);
        if (slot_it != x86_fn_to_slot.end() && x86_tramp_rva != 0u && xf.size == 5u) {
            const uint32_t sidx = slot_it->second;
            const uint32_t slot_rva = x86_tramp_rva + sidx * static_cast<uint32_t>(sizeof(uint32_t));
            const uint32_t slot_va = static_cast<uint32_t>(pe->image_base() + slot_rva);
            const uint32_t b_off = (textx_used + 15u) & ~15u;
            const uint32_t pfx_len = ent8_rand32() % 3u;
            const uint32_t thunk_sz = pfx_len + 6u;
            if (b_off + thunk_sz <= code_limit && (uint64_t)sec_code->VirtualAddress + b_off + thunk_sz <= buf_sz) {
                const uint32_t brva = sec_code->VirtualAddress + b_off;
                x86_tramp_dsts[sidx] = xf.new_rva;
                if (pfx_len == 1u) {
                    buf[brva] = 0x90u;
                } else if (pfx_len == 2u) {
                    buf[brva] = 0x66u;
                    buf[brva + 1u] = 0x90u;
                }
                buf[brva + pfx_len + 0u] = 0xFFu;
                buf[brva + pfx_len + 1u] = 0x25u;
                memcpy(buf + brva + pfx_len + 2u, &slot_va, sizeof(slot_va));
                const uint32_t imm_rva = brva + pfx_len + 2u;
                x86_tramp_imm_rvas.push_back(imm_rva);
                new_hl_rvas.push_back(imm_rva);
                textx_used = b_off + thunk_sz;
                int32_t disp = (int32_t)(brva - (xf.orig_rva + 5u));
                buf[xf.orig_rva] = 0xE9u;
                memcpy(buf + xf.orig_rva + 1u, &disp, sizeof(disp));
            } else {
                int32_t disp = (int32_t)(xf.new_rva - (xf.orig_rva + 5u));
                buf[xf.orig_rva] = 0xE9u;
                memcpy(buf + xf.orig_rva + 1u, &disp, sizeof(disp));
            }
        } else if (slot_it != x86_fn_to_slot.end() && x86_tramp_rva != 0u && xf.size >= 6u) {
            const uint32_t sidx = slot_it->second;
            const uint32_t slot_rva = x86_tramp_rva + sidx * static_cast<uint32_t>(sizeof(uint32_t));
            const uint32_t slot_va = static_cast<uint32_t>(pe->image_base() + slot_rva);
            x86_tramp_dsts[sidx] = xf.new_rva;
            auto write_x86_ff25 = [&](uint32_t at_rva) {
                buf[at_rva + 0u] = 0xFFu;
                buf[at_rva + 1u] = 0x25u;
                memcpy(buf + at_rva + 2u, &slot_va, sizeof(slot_va));
                const uint32_t imm_rva = at_rva + 2u;
                x86_tramp_imm_rvas.push_back(imm_rva);
                new_hl_rvas.push_back(imm_rva);
            };
            const uint32_t form = ent8_rand32() % 4u;
            uint32_t end_off = 6u;
            if (form == 1u && xf.size >= 14u) {
                const uint32_t skip = 2u + (ent8_rand32() % 5u);
                const uint32_t jmp_off = 2u + skip;
                buf[xf.orig_rva + 0u] = 0xEBu;
                buf[xf.orig_rva + 1u] = static_cast<uint8_t>(skip);
                for (uint32_t k = 0; k < skip; ++k)
                    buf[xf.orig_rva + 2u + k] = (k & 1u) ? 0x90u : 0xCCu;
                write_x86_ff25(xf.orig_rva + jmp_off);
                end_off = jmp_off + 6u;
            } else if (form == 2u && xf.size >= 12u) {
                static const uint8_t kNops[][6] = {
                    {3, 0x0F, 0x1F, 0x00, 0x00, 0x00},
                    {4, 0x0F, 0x1F, 0x40, 0x00, 0x00},
                    {5, 0x0F, 0x1F, 0x44, 0x00, 0x00},
                };
                const auto& np = kNops[ent8_rand32() % 3u];
                for (uint32_t k = 0; k < np[0]; ++k)
                    buf[xf.orig_rva + k] = np[1u + k];
                write_x86_ff25(xf.orig_rva + np[0]);
                end_off = static_cast<uint32_t>(np[0]) + 6u;
            } else if (form == 3u && xf.size >= 8u) {
                static const uint8_t kIdMovs[][2] = {
                    {0x8B, 0xC0}, // mov eax, eax
                    {0x8B, 0xC9}, // mov ecx, ecx
                    {0x8B, 0xD2}, // mov edx, edx
                };
                const auto& mv = kIdMovs[ent8_rand32() % 3u];
                memcpy(buf + xf.orig_rva, mv, 2u);
                write_x86_ff25(xf.orig_rva + 2u);
                end_off = 8u;
            } else if (xf.size >= 8u && (ent8_rand32() & 1u) != 0u) {
                buf[xf.orig_rva + 0u] = 0x66u;
                buf[xf.orig_rva + 1u] = 0x90u;
                write_x86_ff25(xf.orig_rva + 2u);
                end_off = 8u;
            } else {
                write_x86_ff25(xf.orig_rva);
                end_off = 6u;
            }
            if (xf.size > end_off)
                x86_fill_code_decoys(xf.orig_rva + end_off, xf.orig_rva + xf.size);
        } else if (xf.size >= 5u) {
            const uint32_t dform = ent8_rand32() % 4u;
            uint32_t pfx = 0u;
            if (dform == 1u && xf.size >= 9u) {
                const uint32_t max_skip = min<uint32_t>(5u, xf.size - 7u);
                const uint32_t skip = (max_skip > 2u) ? (2u + (ent8_rand32() % (max_skip - 1u))) : 2u;
                buf[xf.orig_rva + 0u] = 0xEBu;
                buf[xf.orig_rva + 1u] = static_cast<uint8_t>(skip);
                for (uint32_t k = 0; k < skip; ++k)
                    buf[xf.orig_rva + 2u + k] = (k & 1u) ? 0x90u : 0xCCu;
                pfx = 2u + skip;
            } else if (dform == 2u && xf.size >= 8u) {
                buf[xf.orig_rva + 0u] = 0x0Fu;
                buf[xf.orig_rva + 1u] = 0x1Fu;
                buf[xf.orig_rva + 2u] = 0x00u;
                pfx = 3u;
            } else if (dform == 3u && xf.size >= 7u) {
                buf[xf.orig_rva + 0u] = 0x66u;
                buf[xf.orig_rva + 1u] = 0x90u;
                pfx = 2u;
            } else if (xf.size >= 6u && (ent8_rand32() & 1u) != 0u) {
                buf[xf.orig_rva + 0u] = 0x90u;
                pfx = 1u;
            }
            const uint32_t end_off = pfx + 5u;
            if (xf.size > end_off)
                x86_fill_code_decoys(xf.orig_rva + end_off, xf.orig_rva + xf.size);
            int32_t disp = (int32_t)(xf.new_rva - (xf.orig_rva + pfx + 5u));
            buf[xf.orig_rva + pfx] = 0xE9u;
            memcpy(buf + xf.orig_rva + pfx + 1u, &disp, sizeof(disp));
        }
        ++stat_fns;
    }
    total_size_used = textx_used;

    // 4. Rebuild PE32 .reloc table in sec_stub[8192..] if any HIGHLOW entries moved into .textx.
    //    When using lazy per-function encryption or bulk encryption, strip sec_code HIGHLOW entries from .reloc
    //    and store them in x86_code_rel_offs so the Windows loader never corrupts ciphertext.
    const uint32_t x86_funcs_end_off = textx_used;
    const bool x86_use_lazy_enc = (x86_lazy_on && !x86_lazy_recs.empty());
    const bool x86_code_enc_on = (!config_.no_pack && pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE &&
                                  x86_funcs_end_off >= 32u && !x86_use_lazy_enc);
    bool x86_has_tls_cb = false;
    uint32_t x86_tls_cb_arr_rva = 0u;
    uint32_t x86_tls_cb0_rva = 0u;
    uint32_t x86_tls_thunk_rva = 0u;
    if (pe->num_data_dirs() > IMAGE_DIRECTORY_ENTRY_TLS) {
        const auto tls_dd = pe->data_dir(IMAGE_DIRECTORY_ENTRY_TLS);
        if (tls_dd.VirtualAddress && static_cast<uint64_t>(tls_dd.VirtualAddress) + 16u <= buf_sz) {
            uint32_t cb_va = 0u;
            memcpy(&cb_va, buf + tls_dd.VirtualAddress + 12u, 4u);
            if (cb_va >= img_base32 && static_cast<uint64_t>(cb_va - img_base32) + 4u <= buf_sz) {
                const uint32_t arr_rva = cb_va - img_base32;
                uint32_t cb0 = 0u;
                memcpy(&cb0, buf + arr_rva, 4u);
                if (cb0 > img_base32 && (cb0 - img_base32) < buf_sz) {
                    x86_has_tls_cb = true;
                    x86_tls_cb_arr_rva = arr_rva;
                    x86_tls_cb0_rva = cb0 - img_base32;
                } else if (cb0 != 0u) {
                    x86_has_tls_cb = true;
                }
            }
        }
    }
    const bool x86_wrap_tls = (x86_has_tls_cb && x86_user_ep && x86_tls_cb0_rva != 0u && x86_tls_cb_arr_rva != 0u);
    const bool x86_tls_safe = (!x86_has_tls_cb || x86_wrap_tls);
    PIMAGE_SECTION_HEADER sec_orig_text = pe->section(".text");
    bool x86_txt_enc_on =
        (x86_user_ep && !config_.no_pack && x86_tls_safe && sec_orig_text && sec_orig_text != sec_code &&
         sec_orig_text != sec_keys && sec_orig_text != sec_stub &&
         (sec_orig_text->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u && sec_orig_text->SizeOfRawData >= 64u &&
         static_cast<uint64_t>(sec_orig_text->VirtualAddress) + sec_orig_text->SizeOfRawData <= buf_sz);
    if (x86_txt_enc_on) {
        const uint32_t tb = sec_orig_text->VirtualAddress;
        const uint32_t te = tb + sec_orig_text->SizeOfRawData;
        for (uint32_t di = 0u; di < pe->num_data_dirs() && di < 16u; ++di) {
            if (di == IMAGE_DIRECTORY_ENTRY_SECURITY)
                continue;
            const auto dd = pe->data_dir(di);
            if (dd.VirtualAddress && dd.Size &&
                dd.VirtualAddress<te&& static_cast<uint64_t>(dd.VirtualAddress) + dd.Size> tb) {
                x86_txt_enc_on = false;
                break;
            }
        }
    }
    vector<uint32_t> x86_code_rel_offs;
    vector<uint32_t> x86_txt_rel_offs;
    vector<pair<uint32_t, uint32_t>> x86_lazy_rel_slices(x86_lazy_recs.size(), {0u, 0u});
    uint32_t x86_reloc_out_sz = 0u;
    if (x86_use_lazy_enc) {
        unordered_set<uint32_t> stripped_lazy_rvas;
        for (size_t ri = 0; ri < x86_lazy_recs.size(); ++ri) {
            auto& rec = x86_lazy_recs[ri];
            const uint32_t roff = static_cast<uint32_t>(x86_code_rel_offs.size());
            for (uint32_t o : rec.rel_offs) {
                x86_code_rel_offs.push_back(o);
                stripped_lazy_rvas.insert(rec.fn_rva + o);
            }
            x86_lazy_rel_slices[ri] = {roff, static_cast<uint32_t>(rec.rel_offs.size())};
        }
        if (has_relocs && !new_hl_rvas.empty()) {
            for (uint32_t rva : orig_hl_rvas) {
                if (!replaced_hl_rvas.count(rva))
                    kept_hl_rvas.push_back(rva);
            }
            for (uint32_t rva : new_hl_rvas) {
                if (!stripped_lazy_rvas.count(rva))
                    kept_hl_rvas.push_back(rva);
            }
        }
    } else if (has_relocs && !new_hl_rvas.empty()) {
        for (uint32_t rva : orig_hl_rvas) {
            if (!replaced_hl_rvas.count(rva))
                kept_hl_rvas.push_back(rva);
        }
        for (uint32_t rva : new_hl_rvas) {
            if (x86_code_enc_on && rva >= sec_code->VirtualAddress &&
                rva < sec_code->VirtualAddress + x86_funcs_end_off) {
                x86_code_rel_offs.push_back(rva - sec_code->VirtualAddress);
            } else {
                kept_hl_rvas.push_back(rva);
            }
        }
        sort(x86_code_rel_offs.begin(), x86_code_rel_offs.end());
        x86_code_rel_offs.erase(unique(x86_code_rel_offs.begin(), x86_code_rel_offs.end()), x86_code_rel_offs.end());
    }
    if (has_relocs && x86_txt_enc_on && sec_orig_text) {
        if (kept_hl_rvas.empty()) {
            for (uint32_t rva : orig_hl_rvas) {
                if (!replaced_hl_rvas.count(rva))
                    kept_hl_rvas.push_back(rva);
            }
        }
        const uint32_t tb = sec_orig_text->VirtualAddress;
        const uint32_t te = tb + sec_orig_text->SizeOfRawData;
        vector<uint32_t> remain;
        remain.reserve(kept_hl_rvas.size());
        for (uint32_t rva : kept_hl_rvas) {
            if (rva >= tb && rva < te)
                x86_txt_rel_offs.push_back(rva - tb);
            else
                remain.push_back(rva);
        }
        kept_hl_rvas.swap(remain);
        sort(x86_txt_rel_offs.begin(), x86_txt_rel_offs.end());
        x86_txt_rel_offs.erase(unique(x86_txt_rel_offs.begin(), x86_txt_rel_offs.end()), x86_txt_rel_offs.end());
    }
    if (has_relocs && (!new_hl_rvas.empty() || !replaced_hl_rvas.empty() || !x86_txt_rel_offs.empty())) {
        if (kept_hl_rvas.empty() && x86_txt_rel_offs.empty()) {
            for (uint32_t rva : orig_hl_rvas) {
                if (!replaced_hl_rvas.count(rva))
                    kept_hl_rvas.push_back(rva);
            }
        }
        sort(kept_hl_rvas.begin(), kept_hl_rvas.end());
        kept_hl_rvas.erase(unique(kept_hl_rvas.begin(), kept_hl_rvas.end()), kept_hl_rvas.end());

        constexpr uint32_t kRelocOutOff = kX86RelocOutOff;
        vector<uint8_t> reloc_blob;
        size_t idx = 0;
        while (idx < kept_hl_rvas.size()) {
            const uint32_t page = kept_hl_rvas[idx] & ~0xFFFu;
            vector<uint16_t> ents;
            while (idx < kept_hl_rvas.size() && (kept_hl_rvas[idx] & ~0xFFFu) == page) {
                ents.push_back((uint16_t)((IMAGE_REL_BASED_HIGHLOW << 12) | (kept_hl_rvas[idx] & 0x0FFFu)));
                ++idx;
            }
            if ((ents.size() & 1u) != 0u)
                ents.push_back(0u);
            IMAGE_BASE_RELOCATION hdr{};
            hdr.VirtualAddress = page;
            hdr.SizeOfBlock = (uint32_t)(sizeof(hdr) + ents.size() * sizeof(uint16_t));
            const size_t base = reloc_blob.size();
            reloc_blob.resize(base + hdr.SizeOfBlock);
            memcpy(reloc_blob.data() + base, &hdr, sizeof(hdr));
            memcpy(reloc_blob.data() + base + sizeof(hdr), ents.data(), ents.size() * sizeof(uint16_t));
        }
        if (kRelocOutOff + reloc_blob.size() > sec_stub->SizeOfRawData ||
            (uint64_t)sec_stub->VirtualAddress + kRelocOutOff + reloc_blob.size() > buf_sz) {
            throw runtime_error("x86: stub section too small for rebuilt .reloc table");
        }
        if (!reloc_blob.empty()) {
            const uint32_t new_rel_rva = sec_stub->VirtualAddress + kRelocOutOff;
            memcpy(buf + new_rel_rva, reloc_blob.data(), reloc_blob.size());
            pe->set_data_dir(IMAGE_DIRECTORY_ENTRY_BASERELOC, new_rel_rva, (uint32_t)reloc_blob.size());
            x86_reloc_out_sz = static_cast<uint32_t>(reloc_blob.size());
        } else {
            pe->set_data_dir(IMAGE_DIRECTORY_ENTRY_BASERELOC, 0u, 0u);
        }
    }

    // 5. Flatten raw section offsets to match VirtualAddress layout.
    auto* sh = pe->first_section();
    const int nsec = pe->section_count();
    for (int i = 0; i < nsec; ++i)
        sh[i].PointerToRawData = (sh[i].SizeOfRawData > 0) ? sh[i].VirtualAddress : 0u;
    {
        uint32_t min_va = UINT32_MAX;
        for (int i = 0; i < nsec; ++i) {
            if (sh[i].SizeOfRawData > 0 && sh[i].VirtualAddress < min_va)
                min_va = sh[i].VirtualAddress;
        }
        if (min_va != UINT32_MAX && min_va > pe->size_of_headers())
            pe->set_size_of_headers(min_va);
    }

    // 6. Wipe PE32 debug directory payloads & entries.
    if (pe->num_data_dirs() > IMAGE_DIRECTORY_ENTRY_DEBUG) {
        const auto dbg_dir = pe->data_dir(IMAGE_DIRECTORY_ENTRY_DEBUG);
        if (dbg_dir.VirtualAddress && dbg_dir.Size >= sizeof(IMAGE_DEBUG_DIRECTORY) &&
            (uint64_t)dbg_dir.VirtualAddress + dbg_dir.Size <= buf_sz) {
            const size_t cnt = dbg_dir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
            auto* dirs = reinterpret_cast<IMAGE_DEBUG_DIRECTORY*>(buf + dbg_dir.VirtualAddress);
            for (size_t i = 0; i < cnt; ++i) {
                if (dirs[i].Type == IMAGE_DEBUG_TYPE_CODEVIEW || dirs[i].Type == 13u || dirs[i].Type == 14u ||
                    dirs[i].Type == 16u) {
                    if (dirs[i].AddressOfRawData && dirs[i].SizeOfData &&
                        (uint64_t)dirs[i].AddressOfRawData + dirs[i].SizeOfData <= buf_sz) {
                        memset(buf + dirs[i].AddressOfRawData, 0, dirs[i].SizeOfData);
                    }
                    memset(&dirs[i], 0, sizeof(IMAGE_DEBUG_DIRECTORY));
                }
            }
            pe->set_data_dir(IMAGE_DIRECTORY_ENTRY_DEBUG, 0u, 0u);
        }
    }
    {
        auto x86_overlaps_active_dir = [&](uint64_t start, uint64_t end) -> bool {
            const uint32_t ndd = pe->num_data_dirs();
            for (uint32_t di = 0u; di < ndd && di < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++di) {
                if (di == IMAGE_DIRECTORY_ENTRY_DEBUG || di == IMAGE_DIRECTORY_ENTRY_SECURITY)
                    continue;
                const auto dd = pe->data_dir(di);
                if (!dd.VirtualAddress || !dd.Size)
                    continue;
                if (start < static_cast<uint64_t>(dd.VirtualAddress) + dd.Size && end > dd.VirtualAddress)
                    return true;
            }
            return false;
        };
        auto* sh_rsds = pe->first_section();
        const int nsec_rsds = pe->section_count();
        const uint64_t hdr_fl = pe->size_of_headers();
        for (int si = 0; si < nsec_rsds; ++si) {
            const uint32_t ch = sh_rsds[si].Characteristics;
            if ((ch & IMAGE_SCN_MEM_EXECUTE) != 0u || (ch & IMAGE_SCN_MEM_DISCARDABLE) != 0u)
                continue;
            if (sh_rsds[si].VirtualAddress < hdr_fl || sh_rsds[si].SizeOfRawData < 32u)
                continue;
            const uint64_t s_begin = sh_rsds[si].VirtualAddress;
            const uint64_t s_end = min<uint64_t>(buf_sz, s_begin + sh_rsds[si].SizeOfRawData);
            for (uint64_t p = s_begin; p + 30u <= s_end; ++p) {
                if (buf[p] != 'R' || buf[p + 1] != 'S' || buf[p + 2] != 'D' || buf[p + 3] != 'S')
                    continue;
                uint32_t age = 0u;
                memcpy(&age, buf + p + 20u, sizeof(age));
                if (age == 0u || age >= 0x01000000u)
                    continue;
                const uint64_t str_off = p + 24u;
                const size_t max_len = static_cast<size_t>(min<uint64_t>(260u, s_end - str_off));
                size_t slen = 0u;
                bool ok_str = true;
                while (slen < max_len && buf[str_off + slen] != 0u) {
                    const uint8_t c = buf[str_off + slen];
                    if (c < 0x20u || c > 0x7Eu) {
                        ok_str = false;
                        break;
                    }
                    ++slen;
                }
                if (!ok_str || slen < 5u || slen >= max_len)
                    continue;
                const char* ext = reinterpret_cast<const char*>(buf + str_off + slen - 4u);
                const bool is_pdb = (ext[0] == '.' && (ext[1] == 'p' || ext[1] == 'P') &&
                                     (ext[2] == 'd' || ext[2] == 'D') && (ext[3] == 'b' || ext[3] == 'B'));
                if (!is_pdb)
                    continue;
                const uint64_t rec_len = 24u + slen + 1u;
                if (!x86_overlaps_active_dir(p, p + rec_len)) {
                    memset(buf + p, 0, static_cast<size_t>(rec_len));
                    p += rec_len - 1u;
                }
            }
        }
    }

    if (!patch_ep)
        return;

    const uint32_t orig_ep = pe->entry_rva();
    if (orig_ep == 0)
        return;

    // 7. Hide sensitive imports in x86 IMAGE_THUNK_DATA32 IAT.
    struct HiddenIatEntry {
        uint32_t iat_rva;
        uint32_t fnv_hash;
    };

    vector<HiddenIatEntry> hidden_iats;
    vector<pair<uint32_t, uint32_t>> ro_restore_ranges;
    auto mark_rw = [&](PIMAGE_SECTION_HEADER s) {
        if (!s || (s->Characteristics & IMAGE_SCN_MEM_WRITE) != 0u)
            return;
        if ((s->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0u) {
            uint32_t sz = s->Misc.VirtualSize ? s->Misc.VirtualSize : s->SizeOfRawData;
            if (s->VirtualAddress && sz) {
                bool dup = false;
                for (const auto& r : ro_restore_ranges) {
                    if (r.first == s->VirtualAddress)
                        dup = true;
                }
                if (!dup)
                    ro_restore_ranges.emplace_back(s->VirtualAddress, sz);
            }
        }
        s->Characteristics |= IMAGE_SCN_MEM_WRITE;
    };

    const auto imp_dir = pe->data_dir(IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (imp_dir.VirtualAddress && pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
        const uint64_t imp_end =
            imp_dir.Size ? min<uint64_t>(buf_sz, (uint64_t)imp_dir.VirtualAddress + imp_dir.Size) : buf_sz;
        for (uint64_t doff = imp_dir.VirtualAddress; doff + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= imp_end;
             doff += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(buf + doff);
            if (!desc->Name && !desc->FirstThunk)
                break;
            if (desc->Name >= buf_sz)
                continue;
            const string dll_nm = reinterpret_cast<const char*>(buf + desc->Name);
            if (!x86_is_hideable_dll(dll_nm))
                continue;
            uint32_t ilt_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            uint32_t iat_rva = desc->FirstThunk;
            vector<uint32_t> dummy_pool;
            unordered_set<string> used_lower;
            uint32_t kept = 0;
            vector<uint32_t> hide_indices;
            for (uint32_t idx = 0;; ++idx) {
                uint64_t ie = (uint64_t)ilt_rva + (uint64_t)idx * 4u;
                uint64_t ae = (uint64_t)iat_rva + (uint64_t)idx * 4u;
                if (ie + 4u > buf_sz || ae + 4u > buf_sz)
                    break;
                uint32_t th = 0;
                memcpy(&th, buf + ie, sizeof(th));
                if (!th)
                    break;
                if (th & IMAGE_ORDINAL_FLAG32) {
                    ++kept;
                    continue;
                }
                uint32_t nm_rva = (th & 0x7FFFFFFFu) + 2u;
                if (nm_rva >= buf_sz)
                    continue;
                const string fn_nm = reinterpret_cast<const char*>(buf + nm_rva);
                string low;
                for (unsigned char ch_c : fn_nm)
                    low.push_back(static_cast<char>(tolower(ch_c)));
                used_lower.insert(move(low));
                if (x86_is_sensitive_api(fn_nm)) {
                    hide_indices.push_back(idx);
                } else {
                    dummy_pool.push_back(th);
                    ++kept;
                }
            }
            if (kept == 0 || (dummy_pool.empty() && x86_decoy_ibn_end <= x86_decoy_ibn_rva))
                continue;
            for (uint32_t idx : hide_indices) {
                uint32_t ie = ilt_rva + idx * 4u;
                uint32_t ae = iat_rva + idx * 4u;
                uint32_t th = 0;
                memcpy(&th, buf + ie, sizeof(th));
                const uint32_t nm_rva = (th & 0x7FFFFFFFu) + 2u;
                const char* fn_nm = reinterpret_cast<const char*>(buf + nm_rva);
                const uint32_t h = x86_fnv1a_cstr(fn_nm, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
                uint32_t picked = 0u;
                if (x86_decoy_ibn_end > x86_decoy_ibn_cur + 4u) {
                    if (const char* dn = ent8_stub::pick_unique_decoy_export(dll_nm.c_str(), used_lower)) {
                        const size_t dlen = strlen(dn);
                        const uint32_t rec_sz = static_cast<uint32_t>((2u + dlen + 1u + 1u) & ~1u);
                        if (x86_decoy_ibn_cur + rec_sz <= x86_decoy_ibn_end &&
                            static_cast<uint64_t>(x86_decoy_ibn_cur) + rec_sz <= buf_sz) {
                            memset(buf + x86_decoy_ibn_cur, 0, rec_sz);
                            memcpy(buf + x86_decoy_ibn_cur + 2u, dn, dlen);
                            picked = x86_decoy_ibn_cur;
                            x86_decoy_ibn_cur += rec_sz;
                        }
                    }
                }
                if (picked == 0u) {
                    if (dummy_pool.empty())
                        continue;
                    picked = dummy_pool[ent8_rand32() % dummy_pool.size()];
                }
                hidden_iats.push_back({ae, h});
                memset(buf + (th & 0x7FFFFFFFu), 0, 2u + strlen(fn_nm));
                memcpy(buf + ie, &picked, sizeof(picked));
                memcpy(buf + ae, &picked, sizeof(picked));
                if (auto* s = pe->section_at_rva(ae))
                    mark_rw(s);
            }
        }
    }

    // 8. Encrypt .rdata strings (ephemeral call-site stack strings for MVM-only refs + rt_vm_key-bound eager strings).
    struct EncStrEntry {
        uint32_t rva;
        uint32_t len_mode;
        uint32_t key0;
        uint32_t key1;
    };

    vector<X86EphemStrMeta> ephem_final;
    vector<EncStrEntry> enc_strings;
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
        if (auto* sec_rdata = pe->section(".rdata")) {
            const uint32_t rd_s = sec_rdata->VirtualAddress;
            const uint32_t rd_e =
                min<uint32_t>(buf_sz, rd_s + min(sec_rdata->Misc.VirtualSize, sec_rdata->SizeOfRawData));
            vector<pair<uint32_t, uint32_t>> excl;
            for (uint32_t di = 0; di < pe->num_data_dirs() && di < 16u; ++di) {
                const auto dd = pe->data_dir(di);
                if (dd.VirtualAddress && dd.Size && dd.VirtualAddress < buf_sz)
                    excl.push_back({dd.VirtualAddress, min<uint32_t>(buf_sz, dd.VirtualAddress + dd.Size)});
            }
            for (uint32_t r : orig_hl_rvas)
                excl.push_back({r, min<uint32_t>(buf_sz, r + 4u)});
            auto bad_span = [&](uint32_t s, uint32_t e) {
                for (const auto& iv : excl) {
                    if (s < iv.second && e > iv.first)
                        return true;
                }
                return false;
            };
            unordered_set<uint32_t> seen;
            vector<pair<uint32_t, uint32_t>> chosen;
            // Finalize ephemeral strings whose every call site was lifted into MVM (remain ciphertext in .rdata!).
            if (x86_ephem_helper_rva != 0u && !ephem_strs.empty()) {
                unordered_set<uint32_t> mvm_safe_srvas;
                for (const auto& kv : call_ephem_info) {
                    if (!lifted_call_rvas.count(kv.first))
                        continue;
                    const uint8_t argc = static_cast<uint8_t>(kv.second & 0xFFu);
                    const uint8_t amask = static_cast<uint8_t>((kv.second >> 8) & 0xFFu);
                    for (const auto& xf : xfuncs) {
                        if (xf.skip)
                            continue;
                        for (size_t k = 0; k < xf.insns.size(); ++k) {
                            if (xf.insns[k].orig_rva != kv.first)
                                continue;
                            uint8_t pushed = 0u;
                            for (ptrdiff_t jj = static_cast<ptrdiff_t>(k) - 1; jj >= 0 && pushed < argc; --jj) {
                                const auto& pi = xf.insns[(size_t)jj];
                                if (pi.info.mnemonic == ZYDIS_MNEMONIC_PUSH) {
                                    if ((amask & static_cast<uint8_t>(1u << pushed)) != 0u && pi.has_hl_reloc) {
                                        const uint32_t va = static_cast<uint32_t>(pi.ops[0].imm.value.u);
                                        if (va >= img_base32)
                                            mvm_safe_srvas.insert(va - img_base32);
                                    }
                                    ++pushed;
                                }
                            }
                            break;
                        }
                    }
                }
                for (const auto& em : ephem_strs) {
                    const uint32_t blen = em.len_mode & 0x00FFFFFFu;
                    const uint8_t cmode = static_cast<uint8_t>(em.len_mode >> 24);
                    if (!mvm_safe_srvas.count(em.rva) || native_str_push_rvas.count(em.rva))
                        continue;
                    if (em.rva + blen > rd_e || bad_span(em.rva, em.rva + blen))
                        continue;
                    seen.insert(em.rva);
                    chosen.push_back({em.rva, em.rva + blen});
                    vector<uint8_t> tmp(blen);
                    memcpy(tmp.data(), buf + em.rva, blen);
                    encrypt_str_bytes(buf + em.rva, tmp.data(), blen, cmode, em.key0, em.key1);
                    ephem_final.push_back(em);
                }
            }
            const uint32_t max_caps = (x86_nd_limit > x86_rt_off + (uint32_t)hidden_iats.size() * 8u)
                                          ? ((x86_nd_limit - x86_rt_off - (uint32_t)hidden_iats.size() * 8u) / 16u)
                                          : 0u;

            // Collect ASCII and UTF-16LE candidates sorted longest-first so interior HIGHLOW pointers
            // (e.g., inlined memcpy tails) never shadow the start of a longer string.
            struct StrCand {
                uint32_t rva;
                uint32_t blen;
            };

            vector<StrCand> ascii_cands;
            for (uint32_t rva : sorted_hl_targets) {
                if (rva < rd_s || rva >= rd_e)
                    continue;
                uint32_t len = 0;
                int alpha = 0;
                while (rva + len < rd_e && len < 256u) {
                    uint8_t c = buf[rva + len];
                    if (!c)
                        break;
                    if (!x86_is_printable(c)) {
                        len = 0;
                        break;
                    }
                    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                        ++alpha;
                    ++len;
                }
                if (len < 6u || alpha < 2 || rva + len >= rd_e || buf[rva + len] != 0u)
                    continue;
                const uint32_t blen = len + 1u;
                if (bad_span(rva, rva + blen))
                    continue;
                ascii_cands.push_back({rva, blen});
            }
            sort(ascii_cands.begin(), ascii_cands.end(), [](const StrCand& a, const StrCand& b) {
                if (a.blen != b.blen)
                    return a.blen > b.blen;
                return a.rva < b.rva;
            });
            for (const auto& sc : ascii_cands) {
                if (enc_strings.size() >= max_caps)
                    break;
                const uint32_t rva = sc.rva;
                const uint32_t blen = sc.blen;
                if (seen.count(rva))
                    continue;
                bool clash = false;
                for (const auto& sp : chosen) {
                    if (rva < sp.second && (rva + blen) > sp.first) {
                        clash = true;
                        break;
                    }
                }
                if (clash)
                    continue;
                seen.insert(rva);
                chosen.push_back({rva, rva + blen});
                const uint8_t cmode = (uint8_t)(enc_strings.size() % 5u);
                const uint32_t k0 = ent8_rand32() | 0x01010101u;
                const uint32_t k1 = ent8_rand32() | 0x02040811u;
                vector<uint8_t> tmp(blen);
                memcpy(tmp.data(), buf + rva, blen);
                encrypt_str_bytes(buf + rva, tmp.data(), blen, cmode, k0, k1);
                enc_strings.push_back({rva, (blen & 0x00FFFFFFu) | ((uint32_t)cmode << 24), k0, k1});
            }
            // Encrypt .rdata UTF-16LE wide strings referenced by HIGHLOW pointers (all 5 cipher modes).
            vector<StrCand> wide_cands;
            for (uint32_t rva : sorted_hl_targets) {
                if (rva < rd_s || rva >= rd_e || (rva & 1u) != 0u || seen.count(rva))
                    continue;
                uint32_t wlen = 0;
                int walpha = 0;
                while (rva + (wlen + 1u) * 2u <= rd_e && wlen < 128u) {
                    const uint8_t lo = buf[rva + wlen * 2u];
                    const uint8_t hi = buf[rva + wlen * 2u + 1u];
                    if (lo == 0u && hi == 0u)
                        break;
                    if (hi != 0u || !x86_is_printable(lo)) {
                        wlen = 0u;
                        break;
                    }
                    if ((lo >= 'A' && lo <= 'Z') || (lo >= 'a' && lo <= 'z'))
                        ++walpha;
                    ++wlen;
                }
                if (wlen < 5u || walpha < 2 || rva + (wlen + 1u) * 2u > rd_e)
                    continue;
                if (buf[rva + wlen * 2u] != 0u || buf[rva + wlen * 2u + 1u] != 0u)
                    continue;
                const uint32_t blen = (wlen + 1u) * 2u;
                if (bad_span(rva, rva + blen))
                    continue;
                wide_cands.push_back({rva, blen});
            }
            sort(wide_cands.begin(), wide_cands.end(), [](const StrCand& a, const StrCand& b) {
                if (a.blen != b.blen)
                    return a.blen > b.blen;
                return a.rva < b.rva;
            });
            for (const auto& sc : wide_cands) {
                if (enc_strings.size() >= max_caps)
                    break;
                const uint32_t rva = sc.rva;
                const uint32_t blen = sc.blen;
                if (seen.count(rva))
                    continue;
                bool clash = false;
                for (const auto& sp : chosen) {
                    if (rva < sp.second && (rva + blen) > sp.first) {
                        clash = true;
                        break;
                    }
                }
                if (clash)
                    continue;
                seen.insert(rva);
                chosen.push_back({rva, rva + blen});
                const uint8_t cmode = static_cast<uint8_t>(enc_strings.size() % 5u);
                const uint32_t k0 = ent8_rand32() | 0x01010101u;
                const uint32_t k1 = ent8_rand32() | 0x02040811u;
                vector<uint8_t> tmp(blen);
                memcpy(tmp.data(), buf + rva, blen);
                encrypt_str_bytes(buf + rva, tmp.data(), blen, cmode, k0, k1);
                enc_strings.push_back({rva, (blen & 0x00FFFFFFu) | (static_cast<uint32_t>(cmode) << 24), k0, k1});
            }
            if (!enc_strings.empty())
                mark_rw(sec_rdata);
        }
    }

    // 9. Populate scattered .ndata key & OEP VM shares (zero plaintext EP/keys).
    for (uint32_t d = 0; d < 256u; d += 4u) {
        uint32_t junk = ent8_rand32() ^ (d * cipher_c_.m0);
        memcpy(buf + ndata_rva + d, &junk, sizeof(junk));
    }
    const auto x86_oep_slots = ent8::oep::pick_scattered_slots();
    const array<uint32_t, 4> x86_key_shares = {ent8_rand32() | 0x01010101u, ent8_rand32() | 0x02040811u,
                                               ent8_rand32() | 0x10204081u, ent8_rand32() | 0x80402011u};
    for (size_t i = 0; i < 4; ++i)
        memcpy(buf + ndata_rva + x86_oep_slots.key_offs[i], &x86_key_shares[i], 4);

    asmjit::JitRuntime x86_oep_rt;
    ent8::oep::Plan x86_oep_vm{};
    x86_oep_vm.init_random();
    const bool x86_is_dll = (pe->file_hdr()->Characteristics & IMAGE_FILE_DLL) != 0;
    auto x86_oep_eng = x86_oep_vm.emit_x86(x86_oep_rt, x86_oep_slots, pe->subsystem() == IMAGE_SUBSYSTEM_NATIVE,
                                           !x86_is_dll, true, cookie_ok_, x86_mvm_on ? cookie_poison_ : 0u);
    const uint32_t x86_vm_code_sz = x86_oep_eng.code_sz();
    const uint32_t x86_vm_htab_sz = 256u * 4u;
    const uint32_t x86_vm_sbox_sz = 512u;
    const uint32_t x86_bc_sz = x86_oep_vm.bytecode_size();
    const uint32_t x86_code_off = (total_size_used + 15u) & ~15u;
    const uint32_t x86_htab_off = (x86_code_off + x86_vm_code_sz + 15u) & ~15u;
    const uint32_t x86_sbox_off = (x86_htab_off + x86_vm_htab_sz + 15u) & ~15u;
    const uint32_t x86_bc_off = (x86_sbox_off + x86_vm_sbox_sz + 15u) & ~15u;
    const uint32_t x86_end_off = x86_bc_off + x86_bc_sz;
    if (x86_end_off > sec_code->SizeOfRawData ||
        static_cast<uint64_t>(sec_code->VirtualAddress) + x86_end_off > buf_sz) {
        throw runtime_error("x86: no space for OEP VM engine");
    }
    const uint32_t x86_code_rva = sec_code->VirtualAddress + x86_code_off;
    const uint32_t x86_htab_rva = sec_code->VirtualAddress + x86_htab_off;
    const uint32_t x86_sbox_rva = sec_code->VirtualAddress + x86_sbox_off;
    const uint32_t x86_bc_rva = sec_code->VirtualAddress + x86_bc_off;
    memcpy(buf + x86_code_rva, x86_oep_eng.code.data(), x86_oep_eng.code.size());
    total_size_used = x86_end_off;

    memset(buf + ndata_seal_rva_, 0, PE_NDATA_TABLES_OFFSET - PE_NDATA_SEAL_OFFSET);
    if (PE_NDATA_POST_HDR_HASH_OFF > PE_NDATA_EXT_SEAL_OFF + 4u) {
        // Keep ext_win_cnt (at PE_NDATA_EXT_SEAL_OFF) strictly 0 on x86 while filling trailing slack with decoys.
        fill_prng_decoy(buf + ndata_rva + PE_NDATA_EXT_SEAL_OFF + 4u,
                        PE_NDATA_POST_HDR_HASH_OFF - (PE_NDATA_EXT_SEAL_OFF + 4u));
    }
    const uint32_t tbl_k1 = ent8_rand32() | 0x01010101u;
    const uint32_t tbl_mul = (ent8_rand32() | 1u) | 0x01000001u;
    uint32_t nd_off = x86_rt_off;
    uint32_t iat_tbl_rva = 0, iat_cnt = (uint32_t)hidden_iats.size();
    uint32_t str_tbl_rva = 0, str_cnt = (uint32_t)enc_strings.size();
    const uint32_t ephem_cnt = static_cast<uint32_t>(ephem_final.size());
    const uint32_t tbl_rt_mask = x86_mvm_on ? rt_key_exp : 0u;
    if (x86_ephem_tbl_rva != 0u && ephem_cnt > 0u) {
        for (uint32_t i = 0; i < ephem_cnt; ++i) {
            const uint32_t m = (ephem_tbl_k1 ^ tbl_rt_mask ^ (i * ephem_tbl_mul));
            EncStrEntry e{ephem_final[i].rva ^ m, ephem_final[i].len_mode ^ m, ephem_final[i].key0 ^ m,
                          ephem_final[i].key1 ^ m};
            memcpy(buf + x86_ephem_tbl_rva + i * 16u, &e, 16u);
        }
    }
    if (iat_cnt > 0 && nd_off + iat_cnt * 8u <= x86_nd_limit) {
        iat_tbl_rva = ndata_rva + nd_off;
        for (uint32_t i = 0; i < iat_cnt; ++i) {
            uint32_t m = ((tbl_k1 ^ tbl_rt_mask) ^ (i * tbl_mul));
            HiddenIatEntry e{hidden_iats[i].iat_rva ^ m, hidden_iats[i].fnv_hash ^ m};
            memcpy(buf + iat_tbl_rva + i * 8u, &e, 8u);
        }
        nd_off += iat_cnt * 8u;
    } else {
        iat_cnt = 0;
    }
    if (str_cnt > 0 && nd_off + str_cnt * 16u <= x86_nd_limit) {
        str_tbl_rva = ndata_rva + nd_off;
        for (uint32_t i = 0; i < str_cnt; ++i) {
            uint32_t m = ((tbl_k1 ^ tbl_rt_mask) ^ (i * tbl_mul));
            EncStrEntry e{enc_strings[i].rva ^ m, enc_strings[i].len_mode ^ m, enc_strings[i].key0 ^ m,
                          enc_strings[i].key1 ^ m};
            memcpy(buf + str_tbl_rva + i * 16u, &e, 16u);
        }
        nd_off += str_cnt * 16u;
    } else {
        str_cnt = 0;
    }
    if (x86_nd_limit > nd_off && static_cast<uint64_t>(ndata_rva) + x86_nd_limit <= buf_sz)
        fill_prng_decoy(buf + ndata_rva + nd_off, x86_nd_limit - nd_off);

    // Break verbatim TimeDateStamp correlation, rename .00cfg to .ent83+ watermark, and keep .reloc mapped.
    const char* x86_cfg_name = ".00cfg";
    char x86_cfg_buf[16]{};
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
        pe->file_hdr()->TimeDateStamp = (ent8_rand32() | 1u);
        if (auto* cfg_s = pe->section(".00cfg")) {
            bool renamed = false;
            for (int attempt = 0; attempt < 64; ++attempt) {
                snprintf(x86_cfg_buf, sizeof(x86_cfg_buf), ".ent8%u", ent8_rand32() % 10u);
                if (!pe->section(x86_cfg_buf)) {
                    memset(cfg_s->Name, 0, sizeof(cfg_s->Name));
                    memcpy(cfg_s->Name, x86_cfg_buf, strlen(x86_cfg_buf));
                    x86_cfg_name = x86_cfg_buf;
                    renamed = true;
                    break;
                }
            }
            if (!renamed) {
                for (int ci = 0; ci < 100; ++ci) {
                    snprintf(x86_cfg_buf, sizeof(x86_cfg_buf), ".ent8%d", ci);
                    if (!pe->section(x86_cfg_buf)) {
                        memset(cfg_s->Name, 0, sizeof(cfg_s->Name));
                        memcpy(cfg_s->Name, x86_cfg_buf, strlen(x86_cfg_buf));
                        x86_cfg_name = x86_cfg_buf;
                        break;
                    }
                }
            }
        }
        if (auto* rel_s = pe->section(".reloc"))
            rel_s->Characteristics &= ~IMAGE_SCN_MEM_DISCARDABLE;

        // Embed visible ent8 ownership signature in the DOS stub [0x40..e_lfanew); covered by x86_dos_hash ->
        // x86_tramp_key_obf / x86_win_mix key derivation so editing or removing any byte breaks runtime execution.
        const uint32_t sig_lfanew = static_cast<uint32_t>(pe->dos()->e_lfanew);
        static constexpr char kEnt8DosSig[] = "Protected by ent8 - x86byte";
        if (sig_lfanew >= 0x80u && sig_lfanew < PE_HEADER_CAP && sig_lfanew <= buf_sz) {
            memset(buf + 0x40u, 0, sig_lfanew - 0x40u);
            memcpy(buf + 0x40u, kEnt8DosSig, sizeof(kEnt8DosSig));
        }
    }

    // Pre-compute x86 full DOS header + immutable NT/OptionalHeader32 + DataDirs + section table digest
    // BEFORE emitting the stub so the stub can verify them at load time.
    const uint32_t x86_dos_lfanew = static_cast<uint32_t>(pe->dos()->e_lfanew);
    uint32_t x86_dos_hash = seal_hash_basis_;
    auto x86_mix32 = [&](uint32_t& h, uint32_t v) {
        h ^= v;
        h *= seal_hash_prime_;
        h = _rotl(h, seal_hash_rot_);
    };
    if (x86_dos_lfanew >= 4u && x86_dos_lfanew < PE_HEADER_CAP && x86_dos_lfanew <= buf_sz) {
        x86_dos_hash = x86_fnv1a_span(buf, x86_dos_lfanew, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    }
    if (x86_dos_lfanew + 0x78u <= buf_sz) {
        uint32_t dw = 0;
        for (uint32_t no = 0x04u; no + 4u <= 0x78u; no += 4u) {
            if (no == 0x28u || no == 0x34u || no == 0x50u || no == 0x58u)
                continue;
            memcpy(&dw, buf + x86_dos_lfanew + no, 4u);
            x86_mix32(x86_dos_hash, dw);
        }
        const uint32_t ndd = pe->num_data_dirs();
        for (uint32_t di = 0u; di < 16u; ++di) {
            if (di == IMAGE_DIRECTORY_ENTRY_SECURITY)
                continue;
            if (di < ndd) {
                const auto dd = pe->data_dir(di);
                x86_mix32(x86_dos_hash, dd.VirtualAddress);
                x86_mix32(x86_dos_hash, dd.Size);
            } else {
                x86_mix32(x86_dos_hash, 0u);
                x86_mix32(x86_dos_hash, 0u);
            }
        }
        auto* sh0 = pe->first_section();
        const int nsec0 = min(pe->section_count(), 96);
        for (int si = 0; si < nsec0; ++si) {
            uint32_t n0 = 0, n1 = 0;
            memcpy(&n0, sh0[si].Name, 4);
            memcpy(&n1, sh0[si].Name + 4, 4);
            x86_mix32(x86_dos_hash, n0);
            x86_mix32(x86_dos_hash, n1);
            if (si + 1 < nsec0) {
                x86_mix32(x86_dos_hash, sh0[si].Misc.VirtualSize);
                x86_mix32(x86_dos_hash, sh0[si].SizeOfRawData);
            }
            x86_mix32(x86_dos_hash, sh0[si].VirtualAddress);
            x86_mix32(x86_dos_hash, sh0[si].PointerToRawData);
            x86_mix32(x86_dos_hash, sh0[si].PointerToRelocations);
            x86_mix32(x86_dos_hash, sh0[si].PointerToLinenumbers);
            x86_mix32(x86_dos_hash, static_cast<uint32_t>(sh0[si].NumberOfRelocations) |
                                        (static_cast<uint32_t>(sh0[si].NumberOfLinenumbers) << 16));
            x86_mix32(x86_dos_hash, sh0[si].Characteristics);
        }
    }
    const uint32_t x86_hdr_pad_start = x86_dos_lfanew + 24u + pe->file_hdr()->SizeOfOptionalHeader +
                                       static_cast<uint32_t>(pe->section_count()) * sizeof(IMAGE_SECTION_HEADER);
    const uint32_t x86_hdr_pad_end = min<uint32_t>(buf_sz, pe->size_of_headers());
    const uint32_t x86_hdr_pad_len = (x86_hdr_pad_end > x86_hdr_pad_start) ? (x86_hdr_pad_end - x86_hdr_pad_start) : 0u;
    const uint32_t x86_hdr_pad_fnv = (x86_hdr_pad_len > 0u)
                                         ? x86_fnv1a_span(buf + x86_hdr_pad_start, x86_hdr_pad_len, seal_hash_basis_,
                                                          seal_hash_prime_, seal_hash_rot_)
                                         : 0u;
    // Emit ephemeral call-site stack string decrypt helper + lazy per-function decrypt stub & thunks
    // into sec_stub[0x4000..] BEFORE sealing x86_e81_tail_fnv so all helper code is integrity-checked.
    uint32_t x86_lazy_stub_rva = 0u;
    uint32_t x86_lazy_thunks_base_rva = 0u;
    uint32_t x86_code_rel_rva = 0u;
    uint32_t x86_code_rel_cnt = 0u;
    uint32_t x86_helper_enc_len = 0u;
    uint32_t x86_txt_rel_rva = 0u;
    uint32_t x86_txt_rel_cnt = 0u;
    if (x86_txt_enc_on && !x86_txt_rel_offs.empty()) {
        const uint32_t tr_off = (total_size_used + 15u) & ~15u;
        const uint32_t tr_bytes = static_cast<uint32_t>(x86_txt_rel_offs.size() * sizeof(uint32_t));
        if (tr_off + tr_bytes <= sec_code->SizeOfRawData &&
            static_cast<uint64_t>(sec_code->VirtualAddress) + tr_off + tr_bytes <= buf_sz) {
            x86_txt_rel_rva = sec_code->VirtualAddress + tr_off;
            x86_txt_rel_cnt = static_cast<uint32_t>(x86_txt_rel_offs.size());
            memcpy(buf + x86_txt_rel_rva, x86_txt_rel_offs.data(), tr_bytes);
            total_size_used = tr_off + tr_bytes;
        } else {
            throw runtime_error("x86: no space for .text relocation table");
        }
    }
    if (x86_use_lazy_enc && !x86_code_rel_offs.empty()) {
        const uint32_t cr_off = (total_size_used + 15u) & ~15u;
        const uint32_t cr_bytes = static_cast<uint32_t>(x86_code_rel_offs.size() * sizeof(uint32_t));
        if (cr_off + cr_bytes <= sec_code->SizeOfRawData &&
            static_cast<uint64_t>(sec_code->VirtualAddress) + cr_off + cr_bytes <= buf_sz) {
            x86_code_rel_rva = sec_code->VirtualAddress + cr_off;
            x86_code_rel_cnt = static_cast<uint32_t>(x86_code_rel_offs.size());
            memcpy(buf + x86_code_rel_rva, x86_code_rel_offs.data(), cr_bytes);
            total_size_used = cr_off + cr_bytes;
        }
    }
    if (x86_ephem_helper_rva != 0u || x86_use_lazy_enc) {
        const uint32_t helper_off = kX86HelperOff;
        if (sec_stub->SizeOfRawData >= kX86RelocOutOff) {
            asmjit::Environment henv(asmjit::Arch::kX86);
            asmjit::CodeHolder hch;
            hch.init(henv);
            asmjit::x86::Assembler ha(&hch);
            namespace hx = asmjit::x86;

            // Helper 1: x86_ephem_helper (at helper_off + 0).
            // In: eax=target_va, ecx=argc, edx=amask, ebp=img_base, esi=slot_ptr (kSlotRtKey=+0x34), [esp]=ret,
            // [esp+4..]=args Out: eax/edx/eflags from target; preserves exact caller esp and callee-saved regs.
            if (x86_ephem_helper_rva != 0u) {
                asmjit::Label eh_arg_lp = ha.newLabel(), eh_arg_nx = ha.newLabel(), eh_call = ha.newLabel();
                asmjit::Label eh_tbl_lp = ha.newLabel(), eh_tbl_miss = ha.newLabel();
                asmjit::Label eh_cp_lp = ha.newLabel();
                asmjit::Label em0 = ha.newLabel(), em1 = ha.newLabel(), em1_l = ha.newLabel(), em1_r = ha.newLabel();
                asmjit::Label em2 = ha.newLabel(), em2_l = ha.newLabel();
                asmjit::Label em3 = ha.newLabel(), em3_l = ha.newLabel();
                asmjit::Label em4 = ha.newLabel(), em4_l = ha.newLabel(), em4_r = ha.newLabel();
                asmjit::Label eh_dec_dn = ha.newLabel();

                ha.push(hx::ebx);
                ha.push(hx::esi);
                ha.push(hx::edi);
                ha.push(hx::ebp);
                // Frame layout on stack: save orig_esp in [ebp_frame]; 0x800 scratch buf + up to 32B args.
                ha.push(hx::esp); // saved_esp_ptr at [esp]
                ha.mov(hx::ebx, hx::esp);
                // Local meta at [ebx - 32 .. ebx):
                //   -4:  target_va
                //   -8:  argc
                //   -12: amask
                //   -16: img_base
                //   -20: rt_key
                //   -24: buf_base
                //   -28: buf_cur
                //   -32: orig_args_ptr (ebx + 24)
                ha.sub(hx::esp, 32);
                ha.mov(hx::dword_ptr(hx::ebx, -4), hx::eax);
                ha.mov(hx::dword_ptr(hx::ebx, -8), hx::ecx);
                ha.mov(hx::dword_ptr(hx::ebx, -12), hx::edx);
                ha.mov(hx::dword_ptr(hx::ebx, -16), hx::ebp);
                ha.mov(hx::eax, hx::dword_ptr(hx::esi, 0x34));
                ha.mov(hx::dword_ptr(hx::ebx, -20), hx::eax);
                ha.lea(hx::eax, hx::dword_ptr(hx::ebx, 24));
                ha.mov(hx::dword_ptr(hx::ebx, -32), hx::eax);
                ha.sub(hx::esp, 0x800);
                ha.mov(hx::dword_ptr(hx::ebx, -24), hx::esp);
                ha.mov(hx::dword_ptr(hx::ebx, -28), hx::esp);
                // Copy argc dwords below scratch buffer for callee.
                ha.mov(hx::ecx, hx::dword_ptr(hx::ebx, -8));
                ha.shl(hx::ecx, 2);
                ha.sub(hx::esp, hx::ecx);
                ha.mov(hx::esi, hx::dword_ptr(hx::ebx, -32));
                ha.mov(hx::edi, hx::esp);
                ha.mov(hx::ecx, hx::dword_ptr(hx::ebx, -8));
                ha.cld();
                ha.rep().movsd();
                ha.mov(hx::ebp, hx::ebx); // ebp = frame pointer

                // Scan arg k=0..argc-1 for set bits in amask.
                ha.xor_(hx::ebx, hx::ebx);
                ha.bind(eh_arg_lp);
                ha.cmp(hx::ebx, hx::dword_ptr(hx::ebp, -8));
                ha.jae(eh_call);
                ha.mov(hx::eax, hx::dword_ptr(hx::ebp, -12));
                ha.bt(hx::eax, hx::ebx);
                ha.jnc(eh_arg_nx);
                if (ephem_cnt > 0u && x86_ephem_tbl_rva != 0u) {
                    ha.mov(hx::edx, hx::dword_ptr(hx::esp, hx::ebx, 2)); // str_va
                    ha.sub(hx::edx, hx::dword_ptr(hx::ebp, -16));        // str_rva
                    ha.xor_(hx::ecx, hx::ecx);                           // tbl idx
                    ha.bind(eh_tbl_lp);
                    ha.cmp(hx::ecx, static_cast<int32_t>(ephem_cnt));
                    ha.jae(eh_tbl_miss);
                    ha.imul(hx::eax, hx::ecx, static_cast<int32_t>(ephem_tbl_mul));
                    ha.xor_(hx::eax, static_cast<int32_t>(ephem_tbl_k1));
                    ha.xor_(hx::eax, hx::dword_ptr(hx::ebp, -20)); // mask m
                    ha.mov(hx::esi, hx::ecx);
                    ha.shl(hx::esi, 4);
                    ha.add(hx::esi, hx::dword_ptr(hx::ebp, -16));
                    ha.add(hx::esi, static_cast<int32_t>(x86_ephem_tbl_rva));
                    ha.mov(hx::edi, hx::dword_ptr(hx::esi, 0));
                    ha.xor_(hx::edi, hx::eax);
                    ha.cmp(hx::edi, hx::edx);
                    ha.je(eh_cp_lp);
                    ha.inc(hx::ecx);
                    ha.jmp(eh_tbl_lp);

                    ha.bind(eh_cp_lp);
                    // Found! Extract len_mode, k0, k1.
                    ha.mov(hx::edx, hx::dword_ptr(hx::esi, 4));
                    ha.xor_(hx::edx, hx::eax); // len_mode
                    ha.push(hx::ebx);          // save arg k
                    ha.push(hx::ebp);          // save frame ptr
                    ha.mov(hx::ecx, hx::dword_ptr(hx::esi, 8));
                    ha.xor_(hx::ecx, hx::eax); // k0
                    ha.mov(hx::esi, hx::dword_ptr(hx::esi, 12));
                    ha.xor_(hx::esi, hx::eax); // k1
                    ha.mov(hx::eax, hx::edx);
                    ha.shr(hx::eax, 24);          // mode
                    ha.and_(hx::edx, 0x00FFFFFF); // blen
                    // Check scratch overflow (max 0x7F0 total).
                    ha.push(hx::eax); // mode
                    ha.push(hx::esi); // k1
                    ha.push(hx::ecx); // k0
                    ha.push(hx::edx); // blen
                    // Copy ciphertext [img_base + str_rva .. +blen) -> buf_cur.
                    ha.mov(hx::esi, hx::edi);
                    ha.add(hx::esi, hx::dword_ptr(hx::ebp, -16));
                    ha.mov(hx::edi, hx::dword_ptr(hx::ebp, -28)); // buf_cur
                    ha.mov(hx::ecx, hx::edx);
                    ha.cld();
                    ha.rep().movsb();
                    ha.mov(hx::edi, hx::dword_ptr(hx::ebp, -28)); // dst = buf_cur
                    ha.mov(hx::eax, hx::dword_ptr(hx::esp, 12));  // mode
                    // Stack: [0]=blen [4]=k0 [8]=k1 [12]=mode [16]=frame [20]=arg_k
                    ha.cmp(hx::eax, 1);
                    ha.je(em1);
                    ha.cmp(hx::eax, 2);
                    ha.je(em2);
                    ha.cmp(hx::eax, 3);
                    ha.je(em3);
                    ha.cmp(hx::eax, 4);
                    ha.je(em4);

                    // Mode 0
                    ha.xor_(hx::ebx, hx::ebx);
                    ha.bind(em0);
                    ha.cmp(hx::ebx, hx::dword_ptr(hx::esp, 0));
                    ha.jae(eh_dec_dn);
                    ha.imul(hx::eax, hx::ebx, static_cast<int32_t>(cipher_c_.m0));
                    ha.add(hx::eax, hx::dword_ptr(hx::esp, 4));
                    ha.xor_(hx::eax, hx::dword_ptr(hx::esp, 8));
                    ha.rol(hx::eax, lazy_str_rot_);
                    ha.imul(hx::eax, hx::eax, static_cast<int32_t>(lazy_str_mul_));
                    ha.mov(hx::ecx, hx::eax);
                    ha.shr(hx::ecx, 16);
                    ha.xor_(hx::eax, hx::ecx);
                    ha.mov(hx::ecx, hx::eax);
                    ha.shr(hx::ecx, 8);
                    ha.xor_(hx::eax, hx::ecx);
                    ha.xor_(hx::byte_ptr(hx::edi, hx::ebx), hx::al);
                    ha.inc(hx::ebx);
                    ha.jmp(em0);

                    // Mode 1 (3-round XTEA)
                    ha.bind(em1);
                    ha.xor_(hx::ebx, hx::ebx);
                    ha.bind(em1_l);
                    ha.cmp(hx::ebx, hx::dword_ptr(hx::esp, 0));
                    ha.jae(eh_dec_dn);
                    ha.imul(hx::eax, hx::ebx, static_cast<int32_t>(cipher_c_.m1));
                    ha.xor_(hx::eax, hx::dword_ptr(hx::esp, 4));
                    ha.imul(hx::ecx, hx::ebx, static_cast<int32_t>(cipher_c_.m2));
                    ha.add(hx::ecx, hx::dword_ptr(hx::esp, 8));
                    ha.push(hx::ebx);
                    ha.push(hx::edi);
                    ha.mov(hx::ebp, static_cast<int32_t>(cipher_c_.m3));
                    ha.mov(hx::esi, 3);
                    ha.bind(em1_r);
                    ha.mov(hx::edx, hx::ecx);
                    ha.shl(hx::edx, 4);
                    ha.mov(hx::ebx, hx::ecx);
                    ha.shr(hx::ebx, 5);
                    ha.xor_(hx::edx, hx::ebx);
                    ha.add(hx::edx, hx::ecx);
                    ha.mov(hx::ebx, hx::ebp);
                    ha.add(hx::ebx, hx::dword_ptr(hx::esp, 12));
                    ha.xor_(hx::edx, hx::ebx);
                    ha.add(hx::eax, hx::edx);
                    ha.add(hx::ebp, static_cast<int32_t>(cipher_c_.m3));
                    ha.mov(hx::edx, hx::eax);
                    ha.shl(hx::edx, 4);
                    ha.mov(hx::ebx, hx::eax);
                    ha.shr(hx::ebx, 5);
                    ha.xor_(hx::edx, hx::ebx);
                    ha.add(hx::edx, hx::eax);
                    ha.mov(hx::ebx, hx::ebp);
                    ha.add(hx::ebx, hx::dword_ptr(hx::esp, 16));
                    ha.xor_(hx::edx, hx::ebx);
                    ha.add(hx::ecx, hx::edx);
                    ha.dec(hx::esi);
                    ha.jnz(em1_r);
                    ha.pop(hx::edi);
                    ha.pop(hx::ebx);
                    ha.mov(hx::edx, hx::eax);
                    ha.shr(hx::edx, 16);
                    ha.xor_(hx::eax, hx::ecx);
                    ha.xor_(hx::eax, hx::edx);
                    ha.xor_(hx::byte_ptr(hx::edi, hx::ebx), hx::al);
                    ha.inc(hx::ebx);
                    ha.jmp(em1_l);

                    // Mode 2 (affine)
                    ha.bind(em2);
                    ha.xor_(hx::ebx, hx::ebx);
                    ha.bind(em2_l);
                    ha.cmp(hx::ebx, hx::dword_ptr(hx::esp, 0));
                    ha.jae(eh_dec_dn);
                    ha.imul(hx::eax, hx::ebx, static_cast<int32_t>(cipher_c_.m4));
                    ha.add(hx::eax, hx::dword_ptr(hx::esp, 4));
                    ha.mov(hx::ecx, hx::eax);
                    ha.shr(hx::ecx, 16);
                    ha.xor_(hx::ecx, hx::eax);
                    ha.imul(hx::eax, hx::ebx, static_cast<int32_t>(cipher_c_.m5));
                    ha.xor_(hx::eax, hx::dword_ptr(hx::esp, 8));
                    ha.mov(hx::edx, hx::eax);
                    ha.shr(hx::edx, 13);
                    ha.xor_(hx::edx, hx::eax);
                    ha.movzx(hx::eax, hx::byte_ptr(hx::edi, hx::ebx));
                    ha.imul(hx::eax, hx::eax, static_cast<int32_t>(static_cast<uint32_t>(lazy_aff_inv_)));
                    ha.sub(hx::al, hx::cl);
                    ha.xor_(hx::al, hx::dl);
                    ha.mov(hx::byte_ptr(hx::edi, hx::ebx), hx::al);
                    ha.inc(hx::ebx);
                    ha.jmp(em2_l);

                    // Mode 3 (ARX feedback)
                    ha.bind(em3);
                    ha.mov(hx::ebp, hx::dword_ptr(hx::esp, 8));
                    ha.rol(hx::ebp, 13);
                    ha.xor_(hx::ebp, hx::dword_ptr(hx::esp, 4));
                    ha.xor_(hx::ebx, hx::ebx);
                    ha.bind(em3_l);
                    ha.cmp(hx::ebx, hx::dword_ptr(hx::esp, 0));
                    ha.jae(eh_dec_dn);
                    ha.mov(hx::eax, hx::ebp);
                    ha.add(hx::eax, hx::ebx);
                    ha.add(hx::eax, static_cast<int32_t>(cipher_c_.m6));
                    ha.rol(hx::eax, 7);
                    ha.imul(hx::eax, hx::eax, static_cast<int32_t>(cipher_c_.m2));
                    ha.mov(hx::ecx, hx::eax);
                    ha.shr(hx::ecx, 16);
                    ha.xor_(hx::ecx, hx::eax);
                    ha.mov(hx::edx, hx::ebp);
                    ha.shr(hx::edx, 8);
                    ha.movzx(hx::eax, hx::byte_ptr(hx::edi, hx::ebx));
                    ha.push(hx::eax);
                    ha.xor_(hx::al, hx::dl);
                    ha.sub(hx::al, hx::cl);
                    ha.mov(hx::byte_ptr(hx::edi, hx::ebx), hx::al);
                    ha.pop(hx::eax);
                    ha.xor_(hx::ebp, hx::eax);
                    ha.rol(hx::ebp, 5);
                    ha.add(hx::ebp, hx::dword_ptr(hx::esp, 8));
                    ha.inc(hx::ebx);
                    ha.jmp(em3_l);

                    // Mode 4 (4-round ARX Feistel)
                    ha.bind(em4);
                    ha.mov(hx::ebp, hx::dword_ptr(hx::esp, 4));
                    ha.xor_(hx::ebp, static_cast<int32_t>(cipher_c_.f0));
                    ha.mov(hx::esi, hx::dword_ptr(hx::esp, 8));
                    ha.add(hx::esi, static_cast<int32_t>(cipher_c_.f1));
                    ha.xor_(hx::ebx, hx::ebx);
                    ha.bind(em4_l);
                    ha.cmp(hx::ebx, hx::dword_ptr(hx::esp, 0));
                    ha.jae(eh_dec_dn);
                    ha.push(hx::ebp);
                    ha.push(hx::esi);
                    ha.push(hx::ebx);
                    ha.push(hx::edi);
                    ha.imul(hx::edx, hx::ebx, static_cast<int32_t>(cipher_c_.m0));
                    ha.add(hx::edx, hx::ebp);
                    ha.imul(hx::ebp, hx::ebx, static_cast<int32_t>(cipher_c_.m1));
                    ha.xor_(hx::ebp, hx::esi);
                    ha.mov(hx::ecx, 4);
                    ha.bind(em4_r);
                    ha.mov(hx::eax, hx::ebp);
                    ha.rol(hx::eax, 7);
                    ha.imul(hx::eax, hx::eax, static_cast<int32_t>(cipher_c_.m7));
                    ha.add(hx::eax, hx::ebp);
                    ha.xor_(hx::edx, hx::eax);
                    ha.xchg(hx::edx, hx::ebp);
                    ha.dec(hx::ecx);
                    ha.jnz(em4_r);
                    ha.mov(hx::eax, hx::edx);
                    ha.shr(hx::eax, 16);
                    ha.xor_(hx::eax, hx::edx);
                    ha.mov(hx::ecx, hx::ebp);
                    ha.shr(hx::ecx, 8);
                    ha.xor_(hx::eax, hx::ecx);
                    ha.pop(hx::edi);
                    ha.pop(hx::ebx);
                    ha.movzx(hx::ecx, hx::byte_ptr(hx::edi, hx::ebx));
                    ha.push(hx::ecx);
                    ha.imul(hx::ecx, hx::ecx, static_cast<int32_t>(static_cast<uint32_t>(lazy_aff_inv_)));
                    ha.xor_(hx::cl, hx::al);
                    ha.mov(hx::byte_ptr(hx::edi, hx::ebx), hx::cl);
                    ha.pop(hx::eax);
                    ha.pop(hx::esi);
                    ha.pop(hx::ebp);
                    ha.rol(hx::ebp, 9);
                    ha.add(hx::ebp, hx::eax);
                    ha.imul(hx::eax, hx::ebp, static_cast<int32_t>(cipher_c_.m4));
                    ha.ror(hx::esi, 7);
                    ha.xor_(hx::esi, hx::eax);
                    ha.inc(hx::ebx);
                    ha.jmp(em4_l);

                    ha.bind(eh_dec_dn);
                    ha.pop(hx::edx); // blen
                    ha.add(hx::esp, 12);
                    ha.pop(hx::ebp); // frame ptr
                    ha.pop(hx::ebx); // arg k
                    ha.mov(hx::eax, hx::dword_ptr(hx::ebp, -28));
                    ha.mov(hx::dword_ptr(hx::esp, hx::ebx, 2), hx::eax); // replace arg[k] with stack plaintext ptr!
                    ha.add(hx::edx, 3);
                    ha.and_(hx::edx, ~3);
                    ha.add(hx::dword_ptr(hx::ebp, -28), hx::edx);
                    ha.bind(eh_tbl_miss);
                }
                ha.bind(eh_arg_nx);
                ha.inc(hx::ebx);
                ha.jmp(eh_arg_lp);

                ha.bind(eh_call);
                ha.mov(hx::eax, hx::dword_ptr(hx::ebp, -4));
                ha.call(hx::eax);
                // Save cdecl return value (eax, edx) & eflags, zero stack buffers, restore esp & callee-saved regs.
                ha.pushfd();
                ha.push(hx::eax);
                ha.push(hx::edx);
                ha.mov(hx::edi, hx::dword_ptr(hx::ebp, -24));
                ha.mov(hx::ecx, hx::dword_ptr(hx::ebp, -28));
                ha.sub(hx::ecx, hx::edi);
                ha.xor_(hx::eax, hx::eax);
                ha.cld();
                ha.rep().stosb();
                ha.pop(hx::edx);
                ha.pop(hx::eax);
                ha.popfd();
                ha.mov(hx::esp, hx::ebp);
                ha.add(hx::esp, 4); // drop saved_esp slot
                ha.pop(hx::ebp);
                ha.pop(hx::edi);
                ha.pop(hx::esi);
                ha.pop(hx::ebx);
                ha.ret();
            }

            // Helper 2: x86_lazy_fn_stub + per-slot thunks (when x86_use_lazy_enc).
            asmjit::Label lazy_stub_lbl = ha.newLabel();
            vector<asmjit::Label> thunk_lbls(x86_lazy_recs.size());
            if (x86_use_lazy_enc) {
                ha.align(asmjit::AlignMode::kCode, 16);
                ha.bind(lazy_stub_lbl);
                // Entry from thunk: [esp]=slot_idx, [esp+4]=caller ret_addr.
                ha.pushfd();
                ha.pushad();
                asmjit::Label lpic = ha.newLabel(), lfast = ha.newLabel(), lspin = ha.newLabel();
                asmjit::Label lown = ha.newLabel(), lwait = ha.newLabel(), ldec_lp = ha.newLabel();
                asmjit::Label ldec_dn = ha.newLabel(), lrel_lp = ha.newLabel(), lrel_dn = ha.newLabel();
                asmjit::Label lbad = ha.newLabel();
                ha.call(lpic);
                ha.bind(lpic);
                const uint32_t lpic_rva =
                    sec_stub->VirtualAddress + helper_off + static_cast<uint32_t>(hch.textSection()->buffer().size());
                ha.pop(hx::ebp);
                ha.sub(hx::ebp, static_cast<int32_t>(lpic_rva)); // ebp = img_base
                ha.mov(hx::ebx, hx::dword_ptr(hx::esp, 36));     // slot_idx

                ha.bind(lspin);
                ha.mov(hx::eax, hx::dword_ptr(hx::ebp, hx::ebx, 2, static_cast<int32_t>(x86_lazy_state_rva)));
                ha.cmp(hx::eax, 2);
                ha.je(lfast);
                ha.xor_(hx::eax, hx::eax);
                ha.mov(hx::ecx, 1);
                ha.lock().cmpxchg(hx::dword_ptr(hx::ebp, hx::ebx, 2, static_cast<int32_t>(x86_lazy_state_rva)),
                                  hx::ecx);
                ha.jz(lown);
                ha.cmp(hx::eax, 2);
                ha.je(lfast);
                ha.bind(lwait);
                ha.pause();
                ha.jmp(lspin);

                ha.bind(lown);
                // Decrypt 7-dword X86LazyFnDesc[slot] on stack frame [esp..esp+64).
                ha.sub(hx::esp, 64);
                ha.mov(hx::edi, hx::dword_ptr(hx::ebp, static_cast<int32_t>(x86_rt_key_rva)));
                ha.mov(hx::dword_ptr(hx::esp, 48), hx::edi); // rt_key
                ha.mov(hx::eax, hx::dword_ptr(hx::ebp, static_cast<int32_t>(x86_nt_prot_rva)));
                ha.xor_(hx::eax, hx::edi);
                ha.mov(hx::dword_ptr(hx::esp, 44), hx::eax); // NtProtectVirtualMemory
                ha.test(hx::eax, hx::eax);
                ha.jz(lbad);
                // Compute descriptor base mask with non-linear avalanche.
                ha.imul(hx::eax, hx::ebx, static_cast<int32_t>(x86_desc_mask_mul));
                ha.xor_(hx::eax, hx::edi);
                ha.add(hx::eax, static_cast<int32_t>(x86_desc_mask_k));
                ha.mov(hx::ecx, hx::eax);
                ha.shr(hx::ecx, 16);
                ha.xor_(hx::eax, hx::ecx);
                ha.imul(hx::eax, hx::eax, static_cast<int32_t>(cipher_c_.tbl_c2));
                ha.rol(hx::eax, 7);
                ha.imul(hx::esi, hx::ebx, 28);
                ha.add(hx::esi, hx::ebp);
                ha.add(hx::esi, static_cast<int32_t>(x86_lazy_desc_rva));
                for (int d = 0; d < 7; ++d) {
                    ha.mov(hx::ecx, hx::dword_ptr(hx::esi, d * 4));
                    ha.xor_(hx::ecx, hx::eax);
                    ha.mov(hx::dword_ptr(hx::esp, d * 4), hx::ecx);
                    ha.add(hx::eax, static_cast<int32_t>(cipher_c_.desc_step));
                }
                // [0]=fn_rva [4]=fn_size [8]=page_rva [12]=page_sz [16]=fn_key [20]=rel_off [24]=rel_cnt
                // Flip page RX -> RW.
                ha.mov(hx::eax, hx::dword_ptr(hx::esp, 8));
                ha.add(hx::eax, hx::ebp);
                ha.mov(hx::dword_ptr(hx::esp, 28), hx::eax); // BaseAddress
                ha.mov(hx::eax, hx::dword_ptr(hx::esp, 12));
                ha.mov(hx::dword_ptr(hx::esp, 32), hx::eax); // RegionSize
                ha.lea(hx::eax, hx::dword_ptr(hx::esp, 36));
                ha.lea(hx::ecx, hx::dword_ptr(hx::esp, 32));
                ha.lea(hx::edx, hx::dword_ptr(hx::esp, 28));
                ha.push(hx::eax);
                ha.push(0x04); // PAGE_READWRITE
                ha.push(hx::ecx);
                ha.push(hx::edx);
                ha.push(-1);
                ha.call(hx::dword_ptr(hx::esp, 44 + 20));
                ha.test(hx::eax, hx::eax);
                ha.jnz(lbad);

                // Inline 4-round ARX-Feistel decrypt (exact match to x86_arx_feistel_crypt).
                // Save ebp/ebx/esi in [esp+52, 56, 60].
                ha.mov(hx::dword_ptr(hx::esp, 52), hx::ebp);
                ha.mov(hx::dword_ptr(hx::esp, 56), hx::ebx);
                ha.mov(hx::dword_ptr(hx::esp, 60), hx::esi);
                ha.mov(hx::edi, hx::dword_ptr(hx::esp, 0));
                ha.add(hx::edi, hx::ebp);                    // data = img_base + fn_rva
                ha.mov(hx::eax, hx::dword_ptr(hx::esp, 16)); // fn_key
                ha.mov(hx::esi, hx::eax);
                ha.xor_(hx::esi, static_cast<int32_t>(cipher_c_.arx_s0)); // s0
                ha.rol(hx::eax, 11);
                ha.add(hx::eax, static_cast<int32_t>(x86_fn_kadd)); // s1
                ha.push(hx::eax);
                ha.push(hx::esi);
                ha.pop(hx::eax);
                ha.pop(hx::eax);
                ha.sub(hx::esp, 16);                              // [0]=s0 [4]=s1 [8]=off [12]=len
                ha.mov(hx::eax, hx::dword_ptr(hx::esp, 16 + 16)); // fn_key
                ha.mov(hx::ecx, hx::eax);
                ha.xor_(hx::ecx, static_cast<int32_t>(cipher_c_.arx_s0));
                ha.mov(hx::dword_ptr(hx::esp, 0), hx::ecx); // s0
                ha.rol(hx::eax, 11);
                ha.add(hx::eax, static_cast<int32_t>(x86_fn_kadd));
                ha.mov(hx::dword_ptr(hx::esp, 4), hx::eax); // s1
                ha.mov(hx::dword_ptr(hx::esp, 8), 0);       // off
                ha.mov(hx::eax, hx::dword_ptr(hx::esp, 16 + 4));
                ha.mov(hx::dword_ptr(hx::esp, 12), hx::eax); // len
                ha.bind(ldec_lp);
                ha.mov(hx::ebx, hx::dword_ptr(hx::esp, 8)); // off
                ha.cmp(hx::ebx, hx::dword_ptr(hx::esp, 12));
                ha.jae(ldec_dn);
                // l = s0 + off * mul, r = s1 ^ (off * r_mul)
                ha.imul(hx::eax, hx::ebx, static_cast<int32_t>(x86_fn_kmul));
                ha.add(hx::eax, hx::dword_ptr(hx::esp, 0)); // l
                ha.imul(hx::edx, hx::ebx, static_cast<int32_t>(cipher_c_.arx_rmul));
                ha.xor_(hx::edx, hx::dword_ptr(hx::esp, 4)); // r
                ha.mov(hx::ebp, 4);
                asmjit::Label lrd_lp = ha.newLabel();
                ha.bind(lrd_lp);
                ha.mov(hx::ecx, hx::edx);
                ha.imul(hx::ecx, hx::ecx, static_cast<int32_t>(x86_fn_kmul));
                ha.add(hx::ecx, static_cast<int32_t>(x86_fn_kadd));
                ha.rol(hx::ecx, 7);
                ha.mov(hx::esi, hx::edx);
                ha.shr(hx::esi, 3);
                ha.xor_(hx::ecx, hx::esi); // f
                ha.xor_(hx::eax, hx::ecx); // new_r = l ^ f
                ha.xchg(hx::eax, hx::edx); // l = old_r, r = new_r
                ha.dec(hx::ebp);
                ha.jnz(lrd_lp);
                // ks = l ^ rotl(r, 13); update s0 = rotl(s0+ks, 5) ^ mul, s1 = rotr(s1^l, 9) + add
                ha.mov(hx::esi, hx::edx);
                ha.rol(hx::esi, 13);
                ha.xor_(hx::esi, hx::eax); // ks
                ha.mov(hx::ecx, hx::dword_ptr(hx::esp, 0));
                ha.add(hx::ecx, hx::esi);
                ha.rol(hx::ecx, 5);
                ha.xor_(hx::ecx, static_cast<int32_t>(x86_fn_kmul));
                ha.mov(hx::dword_ptr(hx::esp, 0), hx::ecx); // s0
                ha.mov(hx::ecx, hx::dword_ptr(hx::esp, 4));
                ha.xor_(hx::ecx, hx::eax);
                ha.ror(hx::ecx, 9);
                ha.add(hx::ecx, static_cast<int32_t>(x86_fn_kadd));
                ha.mov(hx::dword_ptr(hx::esp, 4), hx::ecx); // s1
                // XOR up to 4 bytes at [edi + off].
                ha.mov(hx::ecx, hx::dword_ptr(hx::esp, 12));
                ha.sub(hx::ecx, hx::ebx);
                ha.cmp(hx::ecx, 4);
                asmjit::Label ltake_ok = ha.newLabel(), lxor_lp = ha.newLabel();
                ha.jbe(ltake_ok);
                ha.mov(hx::ecx, 4);
                ha.bind(ltake_ok);
                ha.add(hx::dword_ptr(hx::esp, 8), hx::ecx);
                ha.bind(lxor_lp);
                ha.mov(hx::eax, hx::esi);
                ha.xor_(hx::byte_ptr(hx::edi, hx::ebx), hx::al);
                ha.shr(hx::esi, 8);
                ha.inc(hx::ebx);
                ha.dec(hx::ecx);
                ha.jnz(lxor_lp);
                ha.jmp(ldec_lp);
                ha.bind(ldec_dn);
                ha.add(hx::esp, 16);
                ha.mov(hx::ebp, hx::dword_ptr(hx::esp, 52));
                ha.mov(hx::ebx, hx::dword_ptr(hx::esp, 56));
                ha.mov(hx::esi, hx::dword_ptr(hx::esp, 60));

                // Apply stripped per-function HIGHLOW relocs relative to runtime image base.
                if (x86_code_rel_cnt > 0u && x86_code_rel_rva != 0u) {
                    ha.mov(hx::ecx, hx::dword_ptr(hx::esp, 24)); // rel_cnt
                    ha.test(hx::ecx, hx::ecx);
                    ha.jz(lrel_dn);
                    ha.mov(hx::edx, hx::ebp);
                    ha.sub(hx::edx, static_cast<int32_t>(img_base32));
                    ha.test(hx::edx, hx::edx);
                    ha.jz(lrel_dn);
                    ha.mov(hx::eax, hx::dword_ptr(hx::esp, 20)); // rel_off
                    ha.lea(hx::edi, hx::dword_ptr(hx::ebp, hx::eax, 2, static_cast<int32_t>(x86_code_rel_rva)));
                    ha.mov(hx::eax, hx::dword_ptr(hx::esp, 0));
                    ha.add(hx::eax, hx::ebp); // fn_va
                    ha.bind(lrel_lp);
                    ha.push(hx::esi);
                    ha.mov(hx::esi, hx::dword_ptr(hx::edi));
                    ha.add(hx::dword_ptr(hx::eax, hx::esi), hx::edx);
                    ha.pop(hx::esi);
                    ha.add(hx::edi, 4);
                    ha.dec(hx::ecx);
                    ha.jnz(lrel_lp);
                    ha.bind(lrel_dn);
                }

                // Flip page RW -> RX (strict zero RWX).
                ha.mov(hx::eax, hx::dword_ptr(hx::esp, 8));
                ha.add(hx::eax, hx::ebp);
                ha.mov(hx::dword_ptr(hx::esp, 28), hx::eax);
                ha.mov(hx::eax, hx::dword_ptr(hx::esp, 12));
                ha.mov(hx::dword_ptr(hx::esp, 32), hx::eax);
                ha.lea(hx::eax, hx::dword_ptr(hx::esp, 36));
                ha.lea(hx::ecx, hx::dword_ptr(hx::esp, 32));
                ha.lea(hx::edx, hx::dword_ptr(hx::esp, 28));
                ha.push(hx::eax);
                ha.push(0x20); // PAGE_EXECUTE_READ
                ha.push(hx::ecx);
                ha.push(hx::edx);
                ha.push(-1);
                ha.call(hx::dword_ptr(hx::esp, 44 + 20));
                ha.test(hx::eax, hx::eax);
                ha.jnz(lbad);

                // Wipe X86LazyFnDesc[slot], publish lazy_dst[slot], flip state -> 2.
                ha.xor_(hx::eax, hx::eax);
                for (int d = 0; d < 7; ++d)
                    ha.mov(hx::dword_ptr(hx::esi, d * 4), hx::eax);
                ha.mov(hx::eax, hx::dword_ptr(hx::esp, 0));
                ha.add(hx::eax, hx::ebp);
                ha.mov(hx::dword_ptr(hx::ebp, hx::ebx, 2, static_cast<int32_t>(x86_lazy_dst_rva)), hx::eax);
                ha.mov(hx::dword_ptr(hx::ebp, hx::ebx, 2, static_cast<int32_t>(x86_lazy_state_rva)), 2);
                ha.add(hx::esp, 64);

                ha.bind(lfast);
                ha.mov(hx::eax, hx::dword_ptr(hx::ebp, hx::ebx, 2, static_cast<int32_t>(x86_lazy_dst_rva)));
                ha.mov(hx::dword_ptr(hx::esp, 36), hx::eax);
                ha.popad();
                ha.popfd();
                ha.ret();
                ha.bind(lbad);
                ha.ud2();

                // Emit per-function 10-byte lazy thunks: push slot_idx; jmp lazy_stub_lbl.
                for (size_t ri = 0; ri < x86_lazy_recs.size(); ++ri) {
                    thunk_lbls[ri] = ha.newLabel();
                    ha.bind(thunk_lbls[ri]);
                    ha.push(static_cast<int32_t>(x86_lazy_recs[ri].slot));
                    ha.jmp(lazy_stub_lbl);
                }
            }

            if (hch.textSection()) {
                const auto& hb = hch.textSection()->buffer();
                if (helper_off + hb.size() <= kX86RelocOutOff &&
                    static_cast<uint64_t>(sec_stub->VirtualAddress) + helper_off + hb.size() <= buf_sz) {
                    memcpy(buf + sec_stub->VirtualAddress + helper_off, hb.data(), hb.size());
                    if (x86_use_lazy_enc) {
                        x86_lazy_stub_rva = sec_stub->VirtualAddress + helper_off +
                                            static_cast<uint32_t>(hch.labelOffset(lazy_stub_lbl));
                        x86_lazy_thunks_base_rva = sec_stub->VirtualAddress + helper_off;
                        for (size_t ri = 0; ri < x86_lazy_recs.size(); ++ri) {
                            auto& rec = x86_lazy_recs[ri];
                            const uint32_t thunk_rva = sec_stub->VirtualAddress + helper_off +
                                                       static_cast<uint32_t>(hch.labelOffset(thunk_lbls[ri]));
                            x86_tramp_dsts[rec.slot] = thunk_rva;
                            const uint32_t fn_key =
                                _rotl((rt_key_exp ^ rec.fn_key_salt) * x86_fn_kmul, 9) + rec.orig_rva;
                            x86_arx_feistel_crypt(buf + rec.fn_rva, rec.fn_size, fn_key, x86_fn_kmul, x86_fn_kadd,
                                                  cipher_c_.arx_s0, cipher_c_.arx_rmul);
                            uint32_t dm = (rt_key_exp ^ (rec.slot * x86_desc_mask_mul)) + x86_desc_mask_k;
                            dm ^= (dm >> 16);
                            dm *= cipher_c_.tbl_c2;
                            dm = _rotl(dm, 7);
                            uint32_t desc[7] = {rec.fn_rva,
                                                rec.fn_size,
                                                rec.page_rva,
                                                rec.page_sz,
                                                fn_key,
                                                x86_lazy_rel_slices[ri].first,
                                                x86_lazy_rel_slices[ri].second};
                            for (int d = 0; d < 7; ++d) {
                                desc[d] ^= dm;
                                dm += cipher_c_.desc_step;
                            }
                            memcpy(buf + x86_lazy_desc_rva + rec.slot * 28u, desc, 28u);
                        }
                    }
                    // Fill unused helper slot padding [helper_off + hb.size(), kX86RelocOutOff) with decoys.
                    const uint32_t helper_end = helper_off + static_cast<uint32_t>(hb.size());
                    if (helper_end < kX86RelocOutOff)
                        fill_prng_decoy(buf + sec_stub->VirtualAddress + helper_end, kX86RelocOutOff - helper_end);
                    x86_helper_enc_len = static_cast<uint32_t>(hb.size());
                } else {
                    throw runtime_error("x86: helper stub exceeded reserved 16 KB slot");
                }
            }
        }
    }
    (void)x86_lazy_stub_rva;
    (void)x86_lazy_thunks_base_rva;

    // Encrypt x86_ephem_helper + x86_lazy_fn_stub + lazy thunks on disk (decrypted RX->RW->RX inside init_go).
    uint32_t x86_helper_enc_fnv = 0u, x86_helper_key_obf = 0u, x86_helper_ks_mul = 0u, x86_helper_ks_add = 0u;
    const uint32_t x86_helper_enc_on =
        (!config_.no_pack && x86_user_ep && x86_tls_safe && x86_helper_enc_len >= 16u) ? 1u : 0u;
    if (x86_helper_enc_on) {
        const uint32_t hk = ent8_rand32() | 0x01010101u;
        x86_helper_key_obf = hk ^ x86_dos_hash ^ tbl_rt_mask;
        x86_helper_ks_mul = (ent8_rand32() | 1u) | 0x01000001u;
        x86_helper_ks_add = ent8_rand32() | 0x01010101u;
        uint32_t ek = hk;
        for (uint32_t i = 0u; i < x86_helper_enc_len; ++i) {
            ek = _rotl(ek * x86_helper_ks_mul + x86_helper_ks_add, 7);
            buf[sec_stub->VirtualAddress + kX86HelperOff + i] ^= static_cast<uint8_t>(ek);
        }
        x86_helper_enc_fnv = x86_fnv1a_span(buf + sec_stub->VirtualAddress + kX86HelperOff, x86_helper_enc_len,
                                            seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    }

    // Non-linear SplitMix bijection for indirect trampoline slot table (zero linear stride on disk).
    uint32_t x86_tramp_fnv = seal_hash_basis_;
    uint32_t x86_tramp_key_obf = 0u;
    const uint32_t x86_tramp_mix2 = (ent8_rand32() | 1u) | 0x01000001u;
    const uint32_t x86_tramp_mix3 = (ent8_rand32() | 1u) | 0x01000001u;
    const uint8_t x86_tramp_rot1 = static_cast<uint8_t>(7u + (ent8_rand32() % 17u));
    if (x86_tramp_rva != 0u && x86_tramp_cnt > 0u) {
        x86_tramp_key_obf = x86_tramp_key ^ x86_dos_hash ^ tbl_rt_mask;
        for (uint32_t ti = 0; ti < x86_tramp_cnt; ++ti) {
            uint32_t m = (x86_tramp_key ^ (ti * x86_tramp_mul)) + x86_tramp_add;
            m ^= (m >> 16);
            m *= x86_tramp_mix2;
            m = _rotl(m, x86_tramp_rot1);
            m ^= (m >> 13);
            m *= x86_tramp_mix3;
            const uint32_t enc = x86_tramp_dsts[ti] ^ m;
            memcpy(buf + x86_tramp_rva + ti * 4u, &enc, 4u);
            x86_mix32(x86_tramp_fnv, enc);
        }
        ro_restore_ranges.emplace_back(x86_tramp_rva, x86_tramp_pages_sz);
    }
    // Encrypt .text on disk (stripped .text relocs applied inside init_go after RX->RW->RX decrypt).
    vector<uint8_t> x86_txt_plain_copy;
    uint32_t x86_txt_enc_rva = 0u, x86_txt_enc_len = 0u, x86_txt_enc_fnv = 0u;
    uint32_t x86_txt_key_obf = 0u, x86_txt_ks_mul = 0u, x86_txt_ks_add = 0u;
    if (x86_txt_enc_on && sec_orig_text) {
        x86_txt_enc_rva = sec_orig_text->VirtualAddress;
        x86_txt_enc_len = sec_orig_text->SizeOfRawData;
        x86_txt_plain_copy.assign(buf + x86_txt_enc_rva, buf + x86_txt_enc_rva + x86_txt_enc_len);
        const uint32_t tk = ent8_rand32() | 0x01010101u;
        x86_txt_key_obf = tk ^ x86_dos_hash ^ tbl_rt_mask;
        x86_txt_ks_mul = (ent8_rand32() | 1u) | 0x01000001u;
        x86_txt_ks_add = ent8_rand32() | 0x01010101u;
        uint32_t ek = tk;
        for (uint32_t i = 0u; i < x86_txt_enc_len; ++i) {
            ek = _rotl(ek * x86_txt_ks_mul + x86_txt_ks_add, 7);
            buf[x86_txt_enc_rva + i] ^= static_cast<uint8_t>(ek);
        }
        x86_txt_enc_fnv =
            x86_fnv1a_span(buf + x86_txt_enc_rva, x86_txt_enc_len, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    }

    // Collect & encrypt safe reloc/dir/import/ephem-free .rdata spans on disk (hides SIMD tables, constants, etc.).
    struct X86RdEncSpan {
        uint32_t rva;
        uint32_t len;
    };

    vector<X86RdEncSpan> x86_rdata_enc_spans;
    uint32_t x86_rd_enc_tbl_rva = 0u, x86_rd_enc_tbl_cnt = 0u;
    uint32_t x86_rd_enc_sec_rva = 0u, x86_rd_enc_sec_vsz = 0u;
    uint32_t x86_rd_enc_key_obf = 0u, x86_rd_enc_ks_mul = 0u, x86_rd_enc_ks_add = 0u;
    if (x86_user_ep && !config_.no_pack && x86_tls_safe) {
        if (auto* rd_es = pe->section(".rdata")) {
            const uint32_t rb = rd_es->VirtualAddress;
            const uint32_t rspan = min(rd_es->Misc.VirtualSize, rd_es->SizeOfRawData);
            const uint32_t re = min<uint32_t>(buf_sz, rb + rspan);
            const uint32_t rvirt = (max(rd_es->Misc.VirtualSize, rd_es->SizeOfRawData) + 0xFFFu) & ~0xFFFu;
            if ((rd_es->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u && re > rb &&
                static_cast<uint64_t>(rb) + rvirt <= buf_sz) {
                vector<pair<uint32_t, uint32_t>> rexcl;
                auto add_rx = [&](uint32_t s, uint32_t len) {
                    if (!s || !len || s >= buf_sz)
                        return;
                    const uint32_t e = min<uint32_t>(buf_sz, s + len);
                    if (e > s)
                        rexcl.emplace_back(s, e);
                };
                for (uint32_t r : orig_hl_rvas)
                    add_rx(r, 4u);
                for (uint32_t di = 0u; di < pe->num_data_dirs() && di < 16u; ++di) {
                    if (di == IMAGE_DIRECTORY_ENTRY_SECURITY)
                        continue;
                    const auto dd = pe->data_dir(di);
                    uint32_t dsz = dd.Size;
                    if (di == IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG && dd.VirtualAddress != 0u &&
                        static_cast<uint64_t>(dd.VirtualAddress) + 4u <= buf_sz) {
                        uint32_t struct_sz = 0u;
                        memcpy(&struct_sz, buf + dd.VirtualAddress, 4u);
                        if (struct_sz >= 0x40u && struct_sz <= 4096u)
                            dsz = max(dsz, struct_sz);
                        const uint32_t eff_sz = static_cast<uint32_t>(min<uint64_t>(dsz, buf_sz - dd.VirtualAddress));
                        auto ex_va32 = [&](uint32_t off, uint64_t bytes) {
                            if (off + 4u > eff_sz || bytes == 0u)
                                return;
                            uint32_t va = 0u;
                            memcpy(&va, buf + dd.VirtualAddress + off, 4u);
                            if (va >= img_base32) {
                                const uint32_t rva = va - img_base32;
                                if (rva < buf_sz)
                                    add_rx(rva, static_cast<uint32_t>(min<uint64_t>(bytes, buf_sz - rva)));
                            }
                        };
                        uint32_t guard_flags = 0u;
                        if (eff_sz >= 0x5Cu)
                            memcpy(&guard_flags, buf + dd.VirtualAddress + 0x58u, 4u);
                        const uint64_t stride = 4u + ((guard_flags >> 28) & 0xFu);
                        auto ex_tbl32 = [&](uint32_t tbl_off, uint32_t cnt_off, uint64_t elem_sz) {
                            if (cnt_off + 4u > eff_sz)
                                return;
                            uint32_t cnt = 0u;
                            memcpy(&cnt, buf + dd.VirtualAddress + cnt_off, 4u);
                            if (cnt > 0u && cnt <= buf_sz / elem_sz)
                                ex_va32(tbl_off, static_cast<uint64_t>(cnt) * elem_sz);
                        };
                        ex_va32(0x3Cu, 4u);
                        ex_tbl32(0x40u, 0x44u, 4u);
                        ex_va32(0x48u, 4u);
                        ex_va32(0x4Cu, 4u);
                        ex_tbl32(0x50u, 0x54u, stride);
                        ex_tbl32(0x68u, 0x6Cu, stride);
                        ex_tbl32(0x70u, 0x74u, stride);
                        ex_tbl32(0xA4u, 0xA8u, stride);
                    }
                    add_rx(dd.VirtualAddress, dsz);
                }
                if (pe->num_data_dirs() > IMAGE_DIRECTORY_ENTRY_TLS) {
                    const auto tdd = pe->data_dir(IMAGE_DIRECTORY_ENTRY_TLS);
                    if (tdd.VirtualAddress != 0u &&
                        static_cast<uint64_t>(tdd.VirtualAddress) + sizeof(IMAGE_TLS_DIRECTORY32) <= buf_sz) {
                        const auto* td = reinterpret_cast<const IMAGE_TLS_DIRECTORY32*>(buf + tdd.VirtualAddress);
                        if (td->AddressOfCallBacks >= img_base32) {
                            const uint32_t cbrva = td->AddressOfCallBacks - img_base32;
                            uint32_t n = 0u;
                            while (static_cast<uint64_t>(cbrva) + (static_cast<uint64_t>(n) + 1u) * 4u <= buf_sz) {
                                uint32_t fnv = 0u;
                                memcpy(&fnv, buf + cbrva + n * 4u, 4u);
                                ++n;
                                if (fnv == 0u)
                                    break;
                            }
                            add_rx(cbrva, n * 4u);
                        }
                        if (td->StartAddressOfRawData >= img_base32 &&
                            td->EndAddressOfRawData > td->StartAddressOfRawData) {
                            add_rx(td->StartAddressOfRawData - img_base32,
                                   td->EndAddressOfRawData - td->StartAddressOfRawData);
                        }
                    }
                }
                if (pe->num_data_dirs() > IMAGE_DIRECTORY_ENTRY_IMPORT) {
                    const auto idd = pe->data_dir(IMAGE_DIRECTORY_ENTRY_IMPORT);
                    if (idd.VirtualAddress) {
                        const uint32_t iend = idd.Size ? min<uint32_t>(buf_sz, idd.VirtualAddress + idd.Size) : buf_sz;
                        for (uint32_t off = idd.VirtualAddress; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= iend;
                             off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
                            const auto* id = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(buf + off);
                            if (!id->Name && !id->FirstThunk)
                                break;
                            if (id->Name && id->Name < buf_sz) {
                                add_rx(id->Name,
                                       static_cast<uint32_t>(
                                           strnlen(reinterpret_cast<const char*>(buf + id->Name), buf_sz - id->Name) +
                                           1u));
                            }
                            auto ex_t32 = [&](uint32_t trva) {
                                if (!trva || trva >= buf_sz)
                                    return;
                                uint32_t n = 0u;
                                while (static_cast<uint64_t>(trva) + (static_cast<uint64_t>(n) + 1u) * 4u <= buf_sz) {
                                    uint32_t tv = 0u;
                                    memcpy(&tv, buf + trva + n * 4u, 4u);
                                    ++n;
                                    if (!tv)
                                        break;
                                    if ((tv & IMAGE_ORDINAL_FLAG32) == 0u) {
                                        const uint32_t hrva = tv & 0x7FFFFFFFu;
                                        if (hrva + 3u <= buf_sz) {
                                            const size_t hl = strnlen(reinterpret_cast<const char*>(buf + hrva + 2u),
                                                                      buf_sz - (hrva + 2u));
                                            add_rx(hrva, static_cast<uint32_t>(2u + hl + 1u));
                                        }
                                    }
                                }
                                add_rx(trva, n * 4u);
                            };
                            if (id->OriginalFirstThunk)
                                ex_t32(id->OriginalFirstThunk);
                            if (id->FirstThunk)
                                ex_t32(id->FirstThunk);
                        }
                    }
                }
                for (const auto& ef : ephem_final)
                    add_rx(ef.rva, ef.len_mode & 0x00FFFFFFu);
                sort(rexcl.begin(), rexcl.end());
                uint32_t cur = rb;
                for (const auto& iv : rexcl) {
                    if (iv.second <= cur)
                        continue;
                    if (iv.first >= re)
                        break;
                    if (iv.first > cur)
                        x86_rdata_enc_spans.push_back({cur, iv.first - cur});
                    cur = max(cur, min(iv.second, re));
                }
                if (cur < re)
                    x86_rdata_enc_spans.push_back({cur, re - cur});
                x86_rdata_enc_spans.erase(remove_if(x86_rdata_enc_spans.begin(), x86_rdata_enc_spans.end(),
                                                    [&](const X86RdEncSpan& sp) {
                                                        for (uint32_t k = 0u; k < sp.len; ++k) {
                                                            if (buf[sp.rva + k] != 0u)
                                                                return false;
                                                        }
                                                        return true;
                                                    }),
                                          x86_rdata_enc_spans.end());
                if (x86_rdata_enc_spans.size() > 256u) {
                    sort(x86_rdata_enc_spans.begin(), x86_rdata_enc_spans.end(),
                         [](const X86RdEncSpan& a, const X86RdEncSpan& b) { return a.len > b.len; });
                    x86_rdata_enc_spans.resize(256u);
                    sort(x86_rdata_enc_spans.begin(), x86_rdata_enc_spans.end(),
                         [](const X86RdEncSpan& a, const X86RdEncSpan& b) { return a.rva < b.rva; });
                }
                if (!x86_rdata_enc_spans.empty()) {
                    const uint32_t rt_off = (total_size_used + 15u) & ~15u;
                    const uint32_t rt_bytes = static_cast<uint32_t>(x86_rdata_enc_spans.size() * sizeof(X86RdEncSpan));
                    if (rt_off + rt_bytes <= sec_code->SizeOfRawData &&
                        static_cast<uint64_t>(sec_code->VirtualAddress) + rt_off + rt_bytes <= buf_sz) {
                        x86_rd_enc_tbl_rva = sec_code->VirtualAddress + rt_off;
                        x86_rd_enc_tbl_cnt = static_cast<uint32_t>(x86_rdata_enc_spans.size());
                        memcpy(buf + x86_rd_enc_tbl_rva, x86_rdata_enc_spans.data(), rt_bytes);
                        total_size_used = rt_off + rt_bytes;
                        x86_rd_enc_sec_rva = rb;
                        x86_rd_enc_sec_vsz = rvirt;
                        const uint32_t rk = ent8_rand32() | 0x01010101u;
                        x86_rd_enc_key_obf = rk ^ x86_dos_hash ^ tbl_rt_mask;
                        x86_rd_enc_ks_mul = (ent8_rand32() | 1u) | 0x01000001u;
                        x86_rd_enc_ks_add = ent8_rand32() | 0x01010101u;
                        uint32_t ek = rk;
                        for (const auto& sp : x86_rdata_enc_spans) {
                            for (uint32_t i = 0u; i < sp.len; ++i) {
                                ek = _rotl(ek * x86_rd_enc_ks_mul + x86_rd_enc_ks_add, 7);
                                buf[sp.rva + i] ^= static_cast<uint8_t>(ek);
                            }
                        }
                    } else {
                        x86_rdata_enc_spans.clear();
                    }
                }
            }
        }
    }

    vector<pair<uint32_t, uint32_t>> x86_relocs;
    for (uint32_t rr : orig_hl_rvas)
        x86_relocs.emplace_back(rr, rr + 4u);
    for (uint32_t tr : x86_tramp_imm_rvas)
        x86_relocs.emplace_back(tr, tr + 4u);
    sort(x86_relocs.begin(), x86_relocs.end());
    auto x86_add_reloc_free_win = [&](Ent8SealHeader& sh, uint32_t start, uint32_t end, uint32_t max_len,
                                      uint32_t flags) {
        if (sh.win_count >= 4u || end <= start + 32u || end > buf_sz)
            return;
        uint32_t cur = start;
        while (cur + 32u < end && sh.win_count < 4u) {
            auto it = upper_bound(x86_relocs.begin(), x86_relocs.end(), cur,
                                  [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
            if (it != x86_relocs.begin() && (it - 1)->second > cur) {
                cur = (it - 1)->second;
                continue;
            }
            const uint32_t seg_end = (it != x86_relocs.end() && it->first < end) ? it->first : end;
            if (seg_end >= cur + 32u) {
                const uint32_t len = min<uint32_t>(seg_end - cur, max_len);
                bool overlap = false;
                for (uint32_t w = 0; w < sh.win_count; ++w) {
                    if (cur < sh.windows[w].rva + sh.windows[w].len && (cur + len) > sh.windows[w].rva)
                        overlap = true;
                }
                if (!overlap) {
                    auto& dst = sh.windows[sh.win_count++];
                    dst.rva = cur;
                    dst.len = len;
                    dst.masked_fnv = 0u;
                    dst.flags = flags;
                    return;
                }
            }
            cur = (seg_end < end) ? seg_end : end;
        }
    };
    Ent8SealHeader hdr{};
    hdr.session_salt = ent8_rand32() | 1u;
    if (auto* txt_s = pe->section(".text")) {
        const uint32_t ts = txt_s->VirtualAddress;
        const uint32_t te = min<uint32_t>(buf_sz, ts + min(txt_s->Misc.VirtualSize, txt_s->SizeOfRawData));
        if (te > ts + 64u) {
            const uint32_t tspan = te - ts;
            x86_add_reloc_free_win(hdr, ts, te, 4096u, 1u);
            x86_add_reloc_free_win(hdr, ts + tspan / 2u, te, 4096u, 2u);
            if (tspan > 4096u)
                x86_add_reloc_free_win(hdr, te - 4096u, te, 4096u, 3u);
        }
    }
    if (auto* rd_s = pe->section(".rdata")) {
        const uint32_t rs = rd_s->VirtualAddress;
        const uint32_t re = min<uint32_t>(buf_sz, rs + min(rd_s->Misc.VirtualSize, rd_s->SizeOfRawData));
        for (uint32_t di :
             {static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IAT), static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IMPORT),
              static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_TLS)}) {
            if (pe->num_data_dirs() > di) {
                const auto dd = pe->data_dir(di);
                if (dd.VirtualAddress && dd.Size)
                    x86_relocs.emplace_back(dd.VirtualAddress, min<uint32_t>(buf_sz, dd.VirtualAddress + dd.Size));
            }
        }
        sort(x86_relocs.begin(), x86_relocs.end());
        if (re > rs + 64u)
            x86_add_reloc_free_win(hdr, rs, re, 4096u, 4u);
    }
    for (uint32_t w = 0; w < hdr.win_count; ++w) {
        const uint32_t wfnv = x86_fnv1a_span(buf + hdr.windows[w].rva, hdr.windows[w].len, seal_hash_basis_,
                                             seal_hash_prime_, seal_hash_rot_);
        hdr.windows[w].masked_fnv = wfnv ^ hdr.session_salt;
    }
    hdr.sealed_hdr_hash = x86_dos_hash ^ hdr.session_salt;

    // 10. Emit pure PIC x86-32 polymorphic entry stub (zero relocations needed!).
    const uint32_t kPreInitCookiePoison = cookie_poison_;
    const uint32_t x86_stub_off = (4u + (ent8_rand32() % 96u)) * 16u;
    const uint32_t stub_rva = sec_stub->VirtualAddress + x86_stub_off;
    for (uint32_t p = 0; p < x86_stub_off;) {
        const uint32_t rem = x86_stub_off - p;
        if ((ent8_rand32() & 1u) && rem >= 2u) {
            buf[sec_stub->VirtualAddress + p] = 0x66;
            buf[sec_stub->VirtualAddress + p + 1u] = 0x90;
            p += 2u;
        } else {
            buf[sec_stub->VirtualAddress + p] = (ent8_rand32() & 1u) ? 0xCCu : 0x90u;
            ++p;
        }
    }
    const uint32_t x86_pre_stub_fnv = x86_fnv1a_span(buf + sec_stub->VirtualAddress, x86_stub_off, seal_hash_basis_,
                                                     seal_hash_prime_, seal_hash_rot_);
    const uint32_t x86_wins_off = ndata_seal_rva_ + static_cast<uint32_t>(offsetof(Ent8SealHeader, windows));
    const uint32_t x86_wins_len = static_cast<uint32_t>(sizeof(hdr.windows));
    const uint32_t x86_wins_fnv = x86_fnv1a_span(reinterpret_cast<const uint8_t*>(hdr.windows), x86_wins_len,
                                                 seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    const uint32_t x86_gap_off = ndata_rva + PE_NDATA_EXT_SEAL_OFF;
    const uint32_t x86_gap_len = PE_NDATA_TABLES_OFFSET - PE_NDATA_EXT_SEAL_OFF;
    const uint32_t x86_gap_fnv =
        x86_fnv1a_span(buf + x86_gap_off, x86_gap_len, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    const uint32_t x86_tbl_chk_off = x86_mvm_on ? (PE_NDATA_TABLES_OFFSET + 24u) : PE_NDATA_TABLES_OFFSET;
    const uint32_t x86_tbl_chk_len = (x86_nd_limit > x86_tbl_chk_off) ? (x86_nd_limit - x86_tbl_chk_off) : 0u;
    const uint32_t x86_tbl_chk_fnv = (x86_tbl_chk_len > 0u)
                                         ? x86_fnv1a_span(buf + ndata_rva + x86_tbl_chk_off, x86_tbl_chk_len,
                                                          seal_hash_basis_, seal_hash_prime_, seal_hash_rot_)
                                         : 0u;
    uint32_t x86_e80_tail_off = 0u, x86_e80_tail_len = 0u, x86_e80_tail_fnv = 0u;
    if (x86_tramp_off > 0u) {
        const uint32_t after_tramp = x86_tramp_off + x86_tramp_cnt * 4u;
        if (sec_keys->SizeOfRawData > after_tramp &&
            static_cast<uint64_t>(ndata_rva) + sec_keys->SizeOfRawData <= buf_sz) {
            x86_e80_tail_off = after_tramp;
            x86_e80_tail_len = sec_keys->SizeOfRawData - after_tramp;
            fill_prng_decoy(buf + ndata_rva + x86_e80_tail_off, x86_e80_tail_len);
            x86_e80_tail_fnv = x86_fnv1a_span(buf + ndata_rva + x86_e80_tail_off, x86_e80_tail_len, seal_hash_basis_,
                                              seal_hash_prime_, seal_hash_rot_);
        }
    }
    const uint32_t x86_e81_tail_len = (sec_stub->SizeOfRawData > 8192u) ? (sec_stub->SizeOfRawData - 8192u) : 0u;
    if (sec_stub->SizeOfRawData > kX86RelocOutOff + x86_reloc_out_sz &&
        static_cast<uint64_t>(sec_stub->VirtualAddress) + sec_stub->SizeOfRawData <= buf_sz) {
        fill_prng_decoy(buf + sec_stub->VirtualAddress + kX86RelocOutOff + x86_reloc_out_sz,
                        sec_stub->SizeOfRawData - kX86RelocOutOff - x86_reloc_out_sz);
    }
    const uint32_t x86_e81_tail_fnv =
        (x86_e81_tail_len > 0u && static_cast<uint64_t>(sec_stub->VirtualAddress) + sec_stub->SizeOfRawData <= buf_sz)
            ? x86_fnv1a_span(buf + sec_stub->VirtualAddress + 8192u, x86_e81_tail_len, seal_hash_basis_,
                             seal_hash_prime_, seal_hash_rot_)
            : 0u;

    // Encrypt relocated x86 functions in sec_code[0..x86_funcs_end_off) on disk (bulk fallback only when !lazy).
    uint32_t x86_code_enc_fnv = 0u;
    uint32_t x86_code_key_obf = 0u;
    uint32_t x86_code_ks_mul = 0u;
    uint32_t x86_code_ks_add = 0u;
    if (x86_code_enc_on && static_cast<uint64_t>(sec_code->VirtualAddress) + x86_funcs_end_off <= buf_sz) {
        const uint32_t code_key = ent8_rand32() | 0x01010101u;
        x86_code_key_obf = code_key ^ x86_dos_hash ^ tbl_rt_mask;
        x86_code_ks_mul = (ent8_rand32() | 1u) | 0x01000001u;
        x86_code_ks_add = ent8_rand32() | 0x01010101u;
        uint32_t ek = code_key;
        for (uint32_t i = 0u; i < x86_funcs_end_off; ++i) {
            ek = _rotl(ek * x86_code_ks_mul + x86_code_ks_add, 7);
            buf[sec_code->VirtualAddress + i] ^= static_cast<uint8_t>(ek);
        }
        x86_code_enc_fnv = x86_fnv1a_span(buf + sec_code->VirtualAddress, x86_funcs_end_off, seal_hash_basis_,
                                          seal_hash_prime_, seal_hash_rot_);
    }

    // Build full reloc/table-free immutable section manifest verified once inside init_go before string decryption.
    struct X86RdSpan {
        uint32_t rva;
        uint32_t len;
    };

    vector<pair<uint32_t, uint32_t>> x86_rd_excl;
    for (uint32_t rr : orig_hl_rvas)
        x86_rd_excl.emplace_back(rr, rr + 4u);
    for (uint32_t tr : x86_tramp_imm_rvas)
        x86_rd_excl.emplace_back(tr, tr + 4u);
    auto x86_push_excl = [&](uint32_t s, uint32_t sz) {
        if (s == 0u || sz == 0u)
            return;
        const uint32_t e = min<uint32_t>(buf_sz, s + sz);
        if (e > s)
            x86_rd_excl.emplace_back(s, e);
    };
    for (uint32_t di :
         {static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IAT), static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT),
          static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_TLS),
          static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT)}) {
        if (pe->num_data_dirs() > di) {
            const auto dd = pe->data_dir(di);
            x86_push_excl(dd.VirtualAddress, dd.Size);
        }
    }
    if (pe->num_data_dirs() > IMAGE_DIRECTORY_ENTRY_IMPORT) {
        const auto imp_dd = pe->data_dir(IMAGE_DIRECTORY_ENTRY_IMPORT);
        if (imp_dd.VirtualAddress != 0u) {
            const uint32_t iend = imp_dd.Size ? min<uint32_t>(buf_sz, imp_dd.VirtualAddress + imp_dd.Size) : buf_sz;
            for (uint32_t off = imp_dd.VirtualAddress; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= iend;
                 off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
                const auto* dsc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(buf + off);
                if (!dsc->Name && !dsc->FirstThunk)
                    break;
                if (dsc->FirstThunk && dsc->FirstThunk < buf_sz) {
                    uint32_t n = 0;
                    while (static_cast<uint64_t>(dsc->FirstThunk) + (static_cast<uint64_t>(n) + 1u) * 4u <= buf_sz) {
                        uint32_t tv = 0;
                        memcpy(&tv, buf + dsc->FirstThunk + n * 4u, 4u);
                        ++n;
                        if (tv == 0u)
                            break;
                    }
                    x86_push_excl(dsc->FirstThunk, n * 4u);
                }
            }
        }
    }
    if (pe->num_data_dirs() > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
        const auto lc_dd = pe->data_dir(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG);
        if (lc_dd.VirtualAddress != 0u && lc_dd.Size >= 0x40u &&
            static_cast<uint64_t>(lc_dd.VirtualAddress) + 0x40u <= buf_sz) {
            uint32_t sc_va = 0u;
            memcpy(&sc_va, buf + lc_dd.VirtualAddress + 0x3Cu, 4u);
            const uint32_t img_base32 = pe->opt_hdr32()->ImageBase;
            if (sc_va >= img_base32 && (sc_va - img_base32) + 8u <= buf_sz)
                x86_push_excl(sc_va - img_base32, 8u);
        }
    }
    sort(x86_rd_excl.begin(), x86_rd_excl.end());

    vector<X86RdSpan> x86_rd_spans;
    vector<const char*> x86_ro_secs = {".rdata", ".pdata",     ".xdata",   ".idata",
                                       ".tls",   x86_cfg_name, ".fptable", ".reloc"};
    if (!x86_is_dll && pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE)
        x86_ro_secs.push_back(".data");
    for (const char* snm : x86_ro_secs) {
        if (auto* rd_s = pe->section(snm)) {
            if ((rd_s->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0u || rd_s->VirtualAddress >= buf_sz)
                continue;
            const uint32_t rs = rd_s->VirtualAddress;
            const uint32_t re = min<uint32_t>(buf_sz, rs + rd_s->SizeOfRawData);
            uint32_t cur = rs;
            while (cur < re && x86_rd_spans.size() < 8192u) {
                auto it = upper_bound(x86_rd_excl.begin(), x86_rd_excl.end(), cur,
                                      [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
                if (it != x86_rd_excl.begin() && (it - 1)->second > cur) {
                    cur = (it - 1)->second;
                    continue;
                }
                const uint32_t seg_end = (it != x86_rd_excl.end() && it->first < re) ? it->first : re;
                if (seg_end > cur) {
                    if (!x86_rd_spans.empty() && x86_rd_spans.back().rva + x86_rd_spans.back().len == cur)
                        x86_rd_spans.back().len += (seg_end - cur);
                    else
                        x86_rd_spans.push_back({cur, seg_end - cur});
                }
                cur = (seg_end < re) ? seg_end : re;
            }
        }
    }
    uint32_t x86_rd_rva = 0u, x86_rd_cnt = 0u, x86_rd_meta = seal_hash_basis_, x86_rd_fnv = seal_hash_basis_;
    if (!x86_rd_spans.empty()) {
        const uint32_t rm_off = (total_size_used + 15u) & ~15u;
        const uint32_t rm_bytes = static_cast<uint32_t>(x86_rd_spans.size() * sizeof(X86RdSpan));
        if (rm_off + rm_bytes <= sec_code->SizeOfRawData &&
            static_cast<uint64_t>(sec_code->VirtualAddress) + rm_off + rm_bytes <= buf_sz) {
            x86_rd_rva = sec_code->VirtualAddress + rm_off;
            x86_rd_cnt = static_cast<uint32_t>(x86_rd_spans.size());
            memcpy(buf + x86_rd_rva, x86_rd_spans.data(), rm_bytes);
            total_size_used = rm_off + rm_bytes;
            for (const auto& sp : x86_rd_spans) {
                x86_mix32(x86_rd_meta, sp.rva);
                x86_mix32(x86_rd_meta, sp.len);
                const uint8_t* p = buf + sp.rva;
                uint32_t rem = sp.len;
                while (rem >= 4u) {
                    uint32_t dw = 0;
                    memcpy(&dw, p, 4);
                    x86_mix32(x86_rd_fnv, dw);
                    p += 4;
                    rem -= 4u;
                }
                while (rem > 0u) {
                    x86_mix32(x86_rd_fnv, static_cast<uint32_t>(*p++));
                    --rem;
                }
            }
        }
    }
    if (x86_code_enc_on && !x86_code_rel_offs.empty()) {
        const uint32_t cr_off = (total_size_used + 15u) & ~15u;
        const uint32_t cr_bytes = static_cast<uint32_t>(x86_code_rel_offs.size() * sizeof(uint32_t));
        if (cr_off + cr_bytes <= sec_code->SizeOfRawData &&
            static_cast<uint64_t>(sec_code->VirtualAddress) + cr_off + cr_bytes <= buf_sz) {
            x86_code_rel_rva = sec_code->VirtualAddress + cr_off;
            x86_code_rel_cnt = static_cast<uint32_t>(x86_code_rel_offs.size());
            memcpy(buf + x86_code_rel_rva, x86_code_rel_offs.data(), cr_bytes);
            total_size_used = cr_off + cr_bytes;
        }
    }
    asmjit::Environment env(asmjit::Arch::kX86);
    asmjit::CodeHolder ch;
    ch.init(env);
    asmjit::x86::Assembler a(&ch);
    namespace x = asmjit::x86;

    // Polymorphic x86-32 entry prologue (optional TLS pre-OEP thunk shares common_body via stack mode word).
    auto emit_x86_stub_prologue = [&]() {
        const uint32_t noise = ent8_rand32() % 4u;
        if (noise == 1u) {
            a.embed("\x66\x90", 2);
        } else if (noise == 2u) {
            a.xchg(x::eax, x::eax);
        } else if (noise == 3u) {
            a.lea(x::ecx, x::dword_ptr(x::ecx, 0));
        }
        const uint32_t slot_mode = ent8_rand32() % 3u;
        if (slot_mode == 0u) {
            a.push(0);
        } else if (slot_mode == 1u) {
            a.sub(x::esp, 4);
            a.mov(x::dword_ptr(x::esp), 0);
        } else {
            a.push(x::eax);
            a.mov(x::dword_ptr(x::esp), 0);
        }
        a.pushfd();
        a.pushad();
    };
    const int32_t x86_ret_slot = x86_wrap_tls ? 40 : 36;
    emit_x86_stub_prologue();
    if (x86_wrap_tls) {
        asmjit::Label x86_common_body = a.newLabel();
        a.push(0); // mode = 0 (entry point path)
        a.jmp(x86_common_body);
        x86_tls_thunk_rva = stub_rva + static_cast<uint32_t>(ch.textSection()->buffer().size());
        emit_x86_stub_prologue();
        a.push(1); // mode = 1 (TLS pre-OEP callback -> return to cb0_rva)
        a.bind(x86_common_body);
    }

    asmjit::Label pic_l = a.newLabel();
    a.call(pic_l);
    const uint32_t pic_off = (uint32_t)ch.textSection()->buffer().size();
    const uint32_t pic_base = stub_rva + pic_off;
    if ((ent8_rand32() & 1u) != 0u) {
        const uint32_t jn = 1u + (ent8_rand32() % 6u);
        uint8_t jb[6]{};
        for (uint32_t ji = 0; ji < jn; ++ji)
            jb[ji] = static_cast<uint8_t>(0x10u + (ent8_rand32() % 0xE0u));
        a.embed(jb, jn);
    }
    a.bind(pic_l);
    a.pop(x::ebp);
    const uint32_t sub_mode = ent8_rand32() % 3u;
    if (sub_mode == 0u) {
        a.sub(x::ebp, static_cast<int32_t>(pic_base));
    } else if (sub_mode == 1u) {
        a.lea(x::ebp, x::dword_ptr(x::ebp, -static_cast<int32_t>(pic_base)));
    } else {
        const uint32_t split = 0x1000u + (ent8_rand32() & 0x7FF0u);
        a.sub(x::ebp, static_cast<int32_t>(pic_base + split));
        a.add(x::ebp, static_cast<int32_t>(split));
    } // ebp = runtime image_base

    asmjit::Label nt_find_lbl = a.newLabel();
    asmjit::Label x86_run_oep_lbl = a.newLabel();
    asmjit::Label x86_oep_done_lbl = a.newLabel();
    // Silent branchless anti-debug: fold PEB, NtQueryInformationProcess (7, 0x1E, 0x1F), and DR0..DR3
    // into x86_bad_delta_rva (fed directly into OEP VM -> poisons orig_ep AND rt_vm_key without ud2 signposts).
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE && x86_mvm_on) {
        const uint32_t peb_split = 0x11u + (ent8_rand32() & 0x3Eu);
        const uint32_t ngf_split = 0x13u + (ent8_rand32() & 0x3Eu);
        const bool swap_peb_chk = (ent8_rand32() & 1u) != 0u;
        a.push(x::ebp);
        a.xor_(x::edx, x::edx);
        a.mov(x::dword_ptr(x::ebp, static_cast<int32_t>(x86_bad_delta_rva)), x::edx);
        a.mov(x::eax, static_cast<int32_t>(0x30u + peb_split));
        a.sub(x::eax, static_cast<int32_t>(peb_split));
        asmjit::x86::Mem peb_m = x::dword_ptr(x::eax);
        peb_m.setSegment(x::fs);
        a.mov(x::eax, peb_m);
        auto emit_x86_bd = [&]() {
            a.movzx(x::edx, x::byte_ptr(x::eax, 2));
            a.or_(x::dword_ptr(x::ebp, static_cast<int32_t>(x86_bad_delta_rva)), x::edx);
        };
        auto emit_x86_ngf = [&]() {
            a.mov(x::ecx, static_cast<int32_t>(0x68u + ngf_split));
            a.sub(x::ecx, static_cast<int32_t>(ngf_split));
            a.mov(x::edx, x::dword_ptr(x::eax, x::ecx));
            a.and_(x::edx, 0x70);
            a.or_(x::dword_ptr(x::ebp, static_cast<int32_t>(x86_bad_delta_rva)), x::edx);
        };
        if (swap_peb_chk) {
            emit_x86_ngf();
            emit_x86_bd();
        } else {
            emit_x86_bd();
            emit_x86_ngf();
        }

        const uint32_t h_nqip =
            x86_fnv1a_cstr("NtQueryInformationProcess", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        const uint32_t h_ngct =
            x86_fnv1a_cstr("NtGetContextThread", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        asmjit::Label ad_nq_miss = a.newLabel(), ad_ng_miss = a.newLabel(), ad_dgo_ok = a.newLabel();
        a.push(x::ebp);
        a.mov(x::ecx, static_cast<int32_t>(h_nqip));
        a.call(nt_find_lbl);
        a.pop(x::ebp);
        a.test(x::eax, x::eax);
        a.jz(ad_nq_miss);
        a.mov(x::esi, x::eax);
        a.sub(x::esp, 8);
        // Class 7: ProcessDebugPort (0 expected)
        a.mov(x::dword_ptr(x::esp), 0);
        a.lea(x::edx, x::dword_ptr(x::esp));
        a.push(0);
        a.push(4);
        a.push(x::edx);
        a.push(7);
        a.push(-1);
        a.call(x::esi);
        a.or_(x::eax, x::dword_ptr(x::esp));
        a.or_(x::dword_ptr(x::ebp, static_cast<int32_t>(x86_bad_delta_rva)), x::eax);
        // Class 0x1E: ProcessDebugObjectHandle (STATUS_PORT_NOT_SET expected)
        a.mov(x::dword_ptr(x::esp), 0);
        a.lea(x::edx, x::dword_ptr(x::esp));
        a.push(0);
        a.push(4);
        a.push(x::edx);
        a.push(0x1E);
        a.push(-1);
        a.call(x::esi);
        a.cmp(x::eax, static_cast<int32_t>(0xC0000353u));
        a.je(ad_dgo_ok);
        a.or_(x::eax, x::dword_ptr(x::esp));
        a.or_(x::dword_ptr(x::ebp, static_cast<int32_t>(x86_bad_delta_rva)), x::eax);
        a.bind(ad_dgo_ok);
        // Class 0x1F: ProcessDebugFlags (non-zero expected)
        a.mov(x::dword_ptr(x::esp), 0);
        a.lea(x::edx, x::dword_ptr(x::esp));
        a.push(0);
        a.push(4);
        a.push(x::edx);
        a.push(0x1F);
        a.push(-1);
        a.call(x::esi);
        a.cmp(x::dword_ptr(x::esp), 0);
        asmjit::Label ad_df_ok = a.newLabel();
        a.jne(ad_df_ok);
        a.or_(x::dword_ptr(x::ebp, static_cast<int32_t>(x86_bad_delta_rva)), 0x1Fu);
        a.bind(ad_df_ok);
        a.or_(x::dword_ptr(x::ebp, static_cast<int32_t>(x86_bad_delta_rva)), x::eax);
        a.add(x::esp, 8);
        a.bind(ad_nq_miss);

        // NtGetContextThread(-2, &ctx32) DR0..DR3 folded branchlessly into bad_delta.
        a.push(x::ebp);
        a.mov(x::ecx, static_cast<int32_t>(h_ngct));
        a.call(nt_find_lbl);
        a.pop(x::ebp);
        a.test(x::eax, x::eax);
        a.jz(ad_ng_miss);
        a.sub(x::esp, 0x2D0);
        a.mov(x::dword_ptr(x::esp, 0x00), 0x00010010);
        a.xor_(x::edx, x::edx);
        a.mov(x::dword_ptr(x::esp, 0x04), x::edx);
        a.mov(x::dword_ptr(x::esp, 0x08), x::edx);
        a.mov(x::dword_ptr(x::esp, 0x0C), x::edx);
        a.mov(x::dword_ptr(x::esp, 0x10), x::edx);
        a.mov(x::edx, x::esp);
        a.push(x::edx);
        a.push(-2);
        a.call(x::eax);
        a.or_(x::eax, x::dword_ptr(x::esp, 0x04));
        a.or_(x::eax, x::dword_ptr(x::esp, 0x08));
        a.or_(x::eax, x::dword_ptr(x::esp, 0x0C));
        a.or_(x::eax, x::dword_ptr(x::esp, 0x10));
        a.add(x::esp, 0x2D0);
        a.or_(x::dword_ptr(x::ebp, static_cast<int32_t>(x86_bad_delta_rva)), x::eax);
        a.bind(ad_ng_miss);
        a.pop(x::ebp);
    }

    // Atomic 0 -> 2 -> 1 init guard (safe for EXE/DLL re-entry; rejects corrupt states & bounds spin).
    asmjit::Label init_wait = a.newLabel(), init_go = a.newLabel(), init_skip = a.newLabel();
    asmjit::Label init_bad = a.newLabel();
    asmjit::Label resolver_lbl = a.newLabel();
    asmjit::Label x86_tf_slow_lbl = a.newLabel();
    asmjit::Label x86_span_chk_lbl = a.newLabel();
    size_t x86_sg_rva_end = 0, x86_sg_len_end = 0, x86_sg_fnv_end = 0;
    size_t x86_ct_rva_end = 0, x86_ct_len_end = 0, x86_ct_fnv_end = 0;
    size_t x86_soi_end = 0, x86_lvsz_end = 0;
    a.lea(x::edi, x::dword_ptr(x::ebp, (int32_t)(ndata_rva + PE_NDATA_INIT_FLAG_OFF)));
    a.mov(x::edx, 0x00200000);
    a.bind(init_wait);
    a.xor_(x::eax, x::eax);
    a.mov(x::ecx, 2);
    a.lock().cmpxchg(x::dword_ptr(x::edi), x::ecx);
    a.jz(init_go);
    a.cmp(x::eax, 1);
    a.je(init_skip);
    a.cmp(x::eax, 2);
    a.jne(init_bad);
    a.dec(x::edx);
    a.jz(init_bad);
    a.pause();
    a.jmp(init_wait);
    a.bind(init_bad);
    a.ud2();
    a.bind(init_go);

    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
        asmjit::Label tf_skip = a.newLabel(), tf_tsc_ok = a.newLabel(), tf_bad = a.newLabel();
        a.jmp(tf_skip);
        a.bind(x86_tf_slow_lbl);
        const bool tf_rev = (ent8_rand32() & 1u) != 0u;
        if (tf_rev) {
            a.push(x::eax);
            a.push(x::edx);
            a.push(x::ecx);
        } else {
            a.push(x::eax);
            a.push(x::ecx);
            a.push(x::edx);
        }
        a.pushfd();
        a.mov(x::eax, x::dword_ptr(x::esp));
        a.test(x::eax, 0x100);
        a.jnz(tf_bad);
        a.rdtsc();
        a.sub(x::eax, x::dword_ptr(x::esp, 20));
        a.sbb(x::edx, x::dword_ptr(x::esp, 24));
        a.jb(tf_tsc_ok);
        a.test(x::edx, x::edx);
        a.jnz(tf_bad);
        a.cmp(x::eax, 0x40000000);
        a.jae(tf_bad);
        a.bind(tf_tsc_ok);
        a.popfd();
        if (tf_rev) {
            a.pop(x::ecx);
            a.pop(x::edx);
            a.pop(x::eax);
        } else {
            a.pop(x::edx);
            a.pop(x::ecx);
            a.pop(x::eax);
        }
        a.ret();
        a.bind(tf_bad);
        a.ud2();
        a.bind(tf_skip);
    }
    auto x86_loop_t0_begin = [&]() {
        if (pe->subsystem() == IMAGE_SUBSYSTEM_NATIVE)
            return;
        if ((ent8_rand32() & 1u) == 0u)
            a.sub(x::esp, 8);
        else
            a.lea(x::esp, x::dword_ptr(x::esp, -8));
        const bool rev = (ent8_rand32() & 1u) != 0u;
        if (rev) {
            a.push(x::edx);
            a.push(x::eax);
        } else {
            a.push(x::eax);
            a.push(x::edx);
        }
        a.rdtsc();
        if ((ent8_rand32() & 1u) == 0u) {
            a.mov(x::dword_ptr(x::esp, 8), x::eax);
            a.mov(x::dword_ptr(x::esp, 12), x::edx);
        } else {
            a.mov(x::dword_ptr(x::esp, 12), x::edx);
            a.mov(x::dword_ptr(x::esp, 8), x::eax);
        }
        if (rev) {
            a.pop(x::eax);
            a.pop(x::edx);
        } else {
            a.pop(x::edx);
            a.pop(x::eax);
        }
    };
    auto x86_loop_t0_end = [&]() {
        if (pe->subsystem() == IMAGE_SUBSYSTEM_NATIVE)
            return;
        a.lea(x::esp, x::dword_ptr(x::esp, 8));
    };
    auto x86_emit_tf_trap = [&](const x::Gp& ctr32, uint32_t mask) {
        if (pe->subsystem() == IMAGE_SUBSYSTEM_NATIVE)
            return;
        asmjit::Label tf_ok = a.newLabel();
        a.test(ctr32, static_cast<int32_t>(mask));
        a.jnz(tf_ok);
        a.call(x86_tf_slow_lbl);
        a.bind(tf_ok);
    };

    // Enforce strike==0 and poisoned pre-init tamper cookie before running one-time init.
    {
        asmjit::Label pi_ok = a.newLabel(), pi_bad = a.newLabel();
        a.cmp(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + PE_NDATA_STRIKE_OFF)), 0);
        a.jne(pi_bad);
        a.mov(x::eax,
              x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, tamper_cookie))));
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(cookie_ok_ ^ kPreInitCookiePoison));
        a.je(pi_ok);
        a.bind(pi_bad);
        a.ud2();
        a.bind(pi_ok);
    }

    // Shared compact span integrity helper (esi=rva, ecx=len, eax=expected_fnv^salt; ebp=image_base).
    {
        asmjit::Label sc_skip = a.newLabel(), sc_lp = a.newLabel(), sc_ret = a.newLabel();
        a.jmp(sc_skip);
        a.bind(x86_span_chk_lbl);
        a.test(x::ecx, x::ecx);
        a.jz(sc_ret);
        a.push(x::eax);
        a.add(x::esi, x::ebp);
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        x86_loop_t0_begin();
        a.bind(sc_lp);
        x86_emit_tf_trap(x::ecx, 0x3FFu);
        a.movzx(x::edx, x::byte_ptr(x::esi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::esi);
        a.dec(x::ecx);
        a.jnz(sc_lp);
        x86_loop_t0_end();
        if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
            a.pushfd();
            a.pop(x::edx);
            a.and_(x::edx, 0x100);
            a.xor_(x::eax, x::edx);
        }
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.pop(x::edx);
        a.cmp(x::eax, x::edx);
        a.je(sc_ret);
        a.ud2();
        a.bind(sc_ret);
        a.ret();
        a.bind(sc_skip);
    }
    auto x86_emit_span_check = [&](uint32_t rva, uint32_t len, uint32_t fnv) {
        if (len == 0u)
            return;
        a.mov(x::esi, static_cast<int32_t>(rva));
        a.mov(x::ecx, static_cast<int32_t>(len));
        a.mov(x::eax, static_cast<int32_t>(fnv ^ hdr.session_salt));
        a.call(x86_span_chk_lbl);
    };
    if (x86_hdr_pad_len > 0u)
        x86_emit_span_check(x86_hdr_pad_start, x86_hdr_pad_len, x86_hdr_pad_fnv);
    x86_emit_span_check(sec_stub->VirtualAddress, x86_stub_off, x86_pre_stub_fnv);
    x86_emit_span_check(x86_wins_off, x86_wins_len, x86_wins_fnv);
    x86_emit_span_check(x86_gap_off, x86_gap_len, x86_gap_fnv);
    if (x86_tbl_chk_len > 0u)
        x86_emit_span_check(ndata_rva + x86_tbl_chk_off, x86_tbl_chk_len, x86_tbl_chk_fnv);
    if (x86_e80_tail_len > 0u)
        x86_emit_span_check(ndata_rva + x86_e80_tail_off, x86_e80_tail_len, x86_e80_tail_fnv);
    if (x86_e81_tail_len > 0u)
        x86_emit_span_check(sec_stub->VirtualAddress + 8192u, x86_e81_tail_len, x86_e81_tail_fnv);
    // Patched after stub emission to seal [x86_stub_off + sb.size(), 8192).
    a.mov(x::esi, 0x11223344);
    x86_sg_rva_end = ch.textSection()->buffer().size();
    a.mov(x::ecx, 0x22334455);
    x86_sg_len_end = ch.textSection()->buffer().size();
    a.mov(x::eax, 0x33445566);
    x86_sg_fnv_end = ch.textSection()->buffer().size();
    a.call(x86_span_chk_lbl);
    // Patched after stub emission to seal .ent82 tail [total_size_used, sec_code->SizeOfRawData).
    a.mov(x::esi, 0x11223344);
    x86_ct_rva_end = ch.textSection()->buffer().size();
    a.mov(x::ecx, 0x22334455);
    x86_ct_len_end = ch.textSection()->buffer().size();
    a.mov(x::eax, 0x33445566);
    x86_ct_fnv_end = ch.textSection()->buffer().size();
    a.call(x86_span_chk_lbl);
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE && pe->section_count() > 0) {
        asmjit::Label xs_ok = a.newLabel(), xs_bad = a.newLabel();
        const int32_t soi_off = static_cast<int32_t>(x86_dos_lfanew) + 0x50;
        const int32_t last_sec_off = static_cast<int32_t>(x86_dos_lfanew) + 0x18 +
                                     static_cast<int32_t>(pe->file_hdr()->SizeOfOptionalHeader) +
                                     (pe->section_count() - 1) * static_cast<int32_t>(sizeof(IMAGE_SECTION_HEADER));
        a.mov(x::eax, 0x44556677);
        x86_soi_end = ch.textSection()->buffer().size();
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::dword_ptr(x::ebp, soi_off), x::eax);
        a.jne(xs_bad);
        a.mov(x::eax, 0x55667788);
        x86_lvsz_end = ch.textSection()->buffer().size();
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::dword_ptr(x::ebp, last_sec_off + 8), x::eax);
        a.jne(xs_bad);
        a.cmp(x::dword_ptr(x::ebp, last_sec_off + 16), x::eax);
        a.je(xs_ok);
        a.bind(xs_bad);
        a.ud2();
        a.bind(xs_ok);
    }

    // Verify full reloc/table-free .rdata manifest once before string decryption.
    if (x86_rd_cnt > 0u && x86_rd_rva != 0u) {
        asmjit::Label rm_lp = a.newLabel(), rm_dw = a.newLabel(), rm_bc = a.newLabel();
        asmjit::Label rm_bl = a.newLabel(), rm_nx = a.newLabel(), rm_dn = a.newLabel();
        asmjit::Label rm_bad = a.newLabel(), rm_ok = a.newLabel();
        a.push(x::ebp);
        a.push(static_cast<int32_t>(x86_rd_cnt)); // [esp+8]
        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rd_rva)));
        a.push(static_cast<int32_t>(seal_hash_basis_)); // meta [esp+4]
        a.push(static_cast<int32_t>(seal_hash_basis_)); // fnv  [esp+0]
        a.bind(rm_lp);
        a.cmp(x::dword_ptr(x::esp, 8), 0);
        a.je(rm_dn);
        a.mov(x::eax, x::dword_ptr(x::esi, 0));
        a.mov(x::ecx, x::dword_ptr(x::esi, 4));
        a.add(x::esi, 8);
        a.mov(x::edx, x::dword_ptr(x::esp, 4));
        a.xor_(x::edx, x::eax);
        a.imul(x::edx, x::edx, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::edx, seal_hash_rot_);
        a.xor_(x::edx, x::ecx);
        a.imul(x::edx, x::edx, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::edx, seal_hash_rot_);
        a.mov(x::dword_ptr(x::esp, 4), x::edx);
        a.mov(x::edi, x::dword_ptr(x::esp, 12));
        a.add(x::edi, x::eax);
        a.mov(x::eax, x::dword_ptr(x::esp, 0));
        x86_loop_t0_begin();
        a.bind(rm_dw);
        a.cmp(x::ecx, 4);
        a.jb(rm_bc);
        x86_emit_tf_trap(x::edi, 0x3FCu);
        a.xor_(x::eax, x::dword_ptr(x::edi));
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.add(x::edi, 4);
        a.sub(x::ecx, 4);
        a.jmp(rm_dw);
        a.bind(rm_bc);
        x86_loop_t0_end();
        a.test(x::ecx, x::ecx);
        a.jz(rm_nx);
        a.bind(rm_bl);
        a.movzx(x::edx, x::byte_ptr(x::edi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::edi);
        a.dec(x::ecx);
        a.jnz(rm_bl);
        a.bind(rm_nx);
        a.mov(x::dword_ptr(x::esp, 0), x::eax);
        a.dec(x::dword_ptr(x::esp, 8));
        a.jmp(rm_lp);
        a.bind(rm_dn);
        a.pop(x::eax); // fnv
        a.pop(x::edx); // meta
        a.add(x::esp, 4);
        a.pop(x::ebp);
        a.xor_(x::edx,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::edx, static_cast<int32_t>(x86_rd_meta ^ hdr.session_salt));
        a.jne(rm_bad);
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(x86_rd_fnv ^ hdr.session_salt));
        a.je(rm_ok);
        a.bind(rm_bad);
        a.ud2();
        a.bind(rm_ok);
    }

    // Verify encrypted .ndata descriptor tables once before invoking OEP VM or decryption/wiping.
    {
        const uint32_t tbl_chk_len2 =
            min<uint32_t>(x86_nd_limit - x86_tbl_chk_off, max<uint32_t>(nd_off - x86_tbl_chk_off, 64u));
        const uint32_t tbl_chk_fnv2 = x86_fnv1a_span(buf + ndata_rva + x86_tbl_chk_off, tbl_chk_len2, seal_hash_basis_,
                                                     seal_hash_prime_, seal_hash_rot_);
        asmjit::Label tb_l = a.newLabel(), tb_ok = a.newLabel();
        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + x86_tbl_chk_off)));
        a.mov(x::ecx, static_cast<int32_t>(tbl_chk_len2));
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        a.bind(tb_l);
        a.movzx(x::edx, x::byte_ptr(x::esi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::esi);
        a.dec(x::ecx);
        a.jnz(tb_l);
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(tbl_chk_fnv2 ^ hdr.session_salt));
        a.je(tb_ok);
        a.ud2();
        a.bind(tb_ok);
    }

    // Zero runtime-mutable tables (PRNG-filled on disk) after integrity checks and before OEP VM / first call.
    auto emit_x86_zero_span = [&](uint32_t rva, uint32_t sz) {
        if (rva == 0u || sz == 0u)
            return;
        a.lea(x::edi, x::dword_ptr(x::ebp, static_cast<int32_t>(rva)));
        if ((ent8_rand32() & 1u) == 0u) {
            a.mov(x::ecx, static_cast<int32_t>(sz));
            a.xor_(x::eax, x::eax);
            a.cld();
            a.rep().stosb();
        } else {
            asmjit::Label zlp = a.newLabel();
            a.mov(x::ecx, static_cast<int32_t>(sz));
            a.xor_(x::eax, x::eax);
            a.bind(zlp);
            a.mov(x::byte_ptr(x::edi), x::al);
            a.lea(x::edi, x::dword_ptr(x::edi, 1));
            a.sub(x::ecx, 1);
            a.jnz(zlp);
        }
    };
    if (x86_mvm_on) {
        emit_x86_zero_span(x86_pool_rva, kMvmPoolSz);
        emit_x86_zero_span(x86_call_ctx_rva, kMvmCallCtxSz);
    }
    if (x86_lazy_on) {
        emit_x86_zero_span(x86_lazy_state_rva, x86_lazy_state_sz);
        emit_x86_zero_span(x86_lazy_dst_rva, x86_lazy_dst_sz);
    }

    // Run OEP VM FIRST inside init_go to unlock rt_vm_key (and orig_ep -> [esp+36]) BEFORE decrypting any
    // helper, .text, .rdata span, trampoline slot, string, hidden IAT entry, or code page.
    if (x86_mvm_on) {
        a.push(x::ebp);
        a.push(1);
        a.call(x86_run_oep_lbl);
        a.add(x::esp, 4);
        a.pop(x::ebp);
        a.mov(x::dword_ptr(x::esp, x86_ret_slot), x::eax);
        if (x86_wrap_tls && x86_tls_ep_rva != 0u) {
            a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rt_key_rva)));
            a.mov(x::dword_ptr(x::ebp, static_cast<int32_t>(x86_tls_ep_rva)), x::eax);
        }
    }

    auto x86_emit_push_neg1 = [&]() {
        const uint32_t v = ent8_rand32() % 3u;
        if (v == 0u) {
            a.push(-1);
        } else if (v == 1u) {
            a.xor_(x::eax, x::eax);
            a.dec(x::eax);
            a.push(x::eax);
        } else {
            a.or_(x::eax, -1);
            a.push(x::eax);
        }
    };
    // Emit NtProtectVirtualMemory call with randomized argument setup; clobbers eax/ecx/edx.
    auto x86_emit_nt_prot_call = [&](int32_t base_off, int32_t sz_off, int32_t old_off, uint32_t prot_imm,
                                     const x::Gp* fn_reg, int32_t fn_slot) {
        a.lea(x::eax, x::dword_ptr(x::esp, old_off));
        a.push(x::eax);
        a.push(static_cast<int32_t>(prot_imm));
        a.lea(x::ecx, x::dword_ptr(x::esp, sz_off + 8));
        a.push(x::ecx);
        a.lea(x::edx, x::dword_ptr(x::esp, base_off + 12));
        a.push(x::edx);
        x86_emit_push_neg1();
        if (fn_reg)
            a.call(*fn_reg);
        else
            a.call(x::dword_ptr(x::esp, fn_slot + 20));
    };

    // Reusable strict zero-RWX RX->RW->RX ARX stream decrypt + optional HIGHLOW reloc apply.
    auto emit_x86_rx_decrypt = [&](uint32_t target_rva, uint32_t target_len, uint32_t expected_fnv, uint32_t key_obf,
                                   uint32_t ks_mul, uint32_t ks_add, uint32_t rel_rva, uint32_t rel_cnt) {
        x86_emit_span_check(target_rva, target_len, expected_fnv);
        const uint32_t h_np =
            x86_fnv1a_cstr("NtProtectVirtualMemory", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        asmjit::Label d_bad = a.newLabel(), d_lp = a.newLabel(), d_rld = a.newLabel(), d_ok = a.newLabel();
        a.mov(x::ecx, static_cast<int32_t>(h_np));
        a.push(x::ebp);
        a.call(nt_find_lbl);
        a.pop(x::ebp);
        a.test(x::eax, x::eax);
        a.jz(d_bad);
        const int32_t d_slack = static_cast<int32_t>((ent8_rand32() % 4u) * 4u);
        array<int32_t, 4> d_slots = {0, 4, 8, 12};
        for (size_t i = 3; i > 0; --i)
            swap(d_slots[i], d_slots[ent8_rand32() % (i + 1u)]);
        const int32_t s_base = d_slots[0], s_sz = d_slots[1], s_old = d_slots[2], s_fn = d_slots[3];
        a.sub(x::esp, 16 + d_slack);
        a.mov(x::dword_ptr(x::esp, s_fn), x::eax);

        a.lea(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(target_rva)));
        a.mov(x::dword_ptr(x::esp, s_base), x::eax);
        a.mov(x::dword_ptr(x::esp, s_sz), static_cast<int32_t>(target_len));
        x86_emit_nt_prot_call(s_base, s_sz, s_old, 0x04u, nullptr, s_fn);
        a.test(x::eax, x::eax);
        a.jnz(d_bad);

        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(target_rva)));
        a.mov(x::ebx,
              x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, sealed_hdr_hash))));
        a.xor_(x::ebx,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x::ebx, static_cast<int32_t>(key_obf));
        if (x86_mvm_on)
            a.xor_(x::ebx, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rt_key_rva)));
        a.xor_(x::edx, x::edx);
        a.bind(d_lp);
        a.imul(x::ebx, x::ebx, static_cast<int32_t>(ks_mul));
        a.add(x::ebx, static_cast<int32_t>(ks_add));
        a.rol(x::ebx, 7);
        a.xor_(x::byte_ptr(x::esi, x::edx), x::bl);
        a.inc(x::edx);
        a.cmp(x::edx, static_cast<int32_t>(target_len));
        a.jb(d_lp);

        if (rel_cnt > 0u && rel_rva != 0u) {
            asmjit::Label rl_lp = a.newLabel();
            a.mov(x::edx, x::ebp);
            a.sub(x::edx, static_cast<int32_t>(img_base32));
            a.test(x::edx, x::edx);
            a.jz(d_rld);
            a.lea(x::edi, x::dword_ptr(x::ebp, static_cast<int32_t>(rel_rva)));
            a.mov(x::ecx, static_cast<int32_t>(rel_cnt));
            a.bind(rl_lp);
            a.mov(x::eax, x::dword_ptr(x::edi));
            a.add(x::dword_ptr(x::esi, x::eax), x::edx);
            a.add(x::edi, 4);
            a.dec(x::ecx);
            a.jnz(rl_lp);
            a.bind(d_rld);
        }

        a.lea(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(target_rva)));
        a.mov(x::dword_ptr(x::esp, s_base), x::eax);
        a.mov(x::dword_ptr(x::esp, s_sz), static_cast<int32_t>(target_len));
        x86_emit_nt_prot_call(s_base, s_sz, s_old, 0x20u, nullptr, s_fn);
        a.test(x::eax, x::eax);
        a.jnz(d_bad);
        a.add(x::esp, 16 + d_slack);
        a.jmp(d_ok);
        a.bind(d_bad);
        a.ud2();
        a.bind(d_ok);
    };

    if (x86_helper_enc_on && x86_helper_enc_len >= 16u) {
        emit_x86_rx_decrypt(sec_stub->VirtualAddress + kX86HelperOff, x86_helper_enc_len, x86_helper_enc_fnv,
                            x86_helper_key_obf, x86_helper_ks_mul, x86_helper_ks_add, 0u, 0u);
    }
    if (x86_txt_enc_on && x86_txt_enc_len >= 64u) {
        emit_x86_rx_decrypt(x86_txt_enc_rva, x86_txt_enc_len, x86_txt_enc_fnv, x86_txt_key_obf, x86_txt_ks_mul,
                            x86_txt_ks_add, x86_txt_rel_rva, x86_txt_rel_cnt);
    }

    // Verify and decrypt indirect trampoline slot table (non-linear SplitMix keyed by rt_vm_key from OEP VM).
    if (x86_tramp_rva != 0u && x86_tramp_cnt > 0u) {
        asmjit::Label xt_h = a.newLabel(), xt_ok = a.newLabel(), xt_d = a.newLabel();
        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_tramp_rva)));
        a.mov(x::ecx, static_cast<int32_t>(x86_tramp_cnt));
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        x86_loop_t0_begin();
        a.bind(xt_h);
        x86_emit_tf_trap(x::ecx, 0xFFu);
        a.xor_(x::eax, x::dword_ptr(x::esi));
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.add(x::esi, 4);
        a.dec(x::ecx);
        a.jnz(xt_h);
        x86_loop_t0_end();
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(x86_tramp_fnv ^ hdr.session_salt));
        a.je(xt_ok);
        a.ud2();
        a.bind(xt_ok);

        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_tramp_rva)));
        a.mov(x::ebx,
              x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, sealed_hdr_hash))));
        a.xor_(x::ebx,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x::ebx, static_cast<int32_t>(x86_tramp_key_obf));
        if (x86_mvm_on)
            a.xor_(x::ebx, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rt_key_rva)));
        a.xor_(x::edi, x::edi);
        a.bind(xt_d);
        a.imul(x::eax, x::edi, static_cast<int32_t>(x86_tramp_mul));
        a.xor_(x::eax, x::ebx);
        a.add(x::eax, static_cast<int32_t>(x86_tramp_add));
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 16);
        a.xor_(x::eax, x::ecx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(x86_tramp_mix2));
        a.rol(x::eax, x86_tramp_rot1);
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 13);
        a.xor_(x::eax, x::ecx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(x86_tramp_mix3));
        a.xor_(x::eax, x::dword_ptr(x::esi));
        a.add(x::eax, x::ebp);
        a.mov(x::dword_ptr(x::esi), x::eax);
        a.add(x::esi, 4);
        a.inc(x::edi);
        a.cmp(x::edi, static_cast<int32_t>(x86_tramp_cnt));
        a.jb(xt_d);
    }

    // Verify pre-decrypt .rdata window(s) once before bulk .rdata span decryption and eager string decryption.
    for (uint32_t w = 0; w < hdr.win_count; ++w) {
        if (hdr.windows[w].flags != 4u)
            continue;
        asmjit::Label rdh_l = a.newLabel(), rdh_ok = a.newLabel();
        const int32_t woff = static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, windows) + w * 16u);
        a.mov(x::esi, x::dword_ptr(x::ebp, woff));
        a.add(x::esi, x::ebp);
        a.mov(x::ecx, x::dword_ptr(x::ebp, woff + 4));
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        a.bind(rdh_l);
        a.movzx(x::edx, x::byte_ptr(x::esi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::esi);
        a.dec(x::ecx);
        a.jnz(rdh_l);
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, x::dword_ptr(x::ebp, woff + 8));
        a.je(rdh_ok);
        a.ud2();
        a.bind(rdh_ok);
    }

    // Decrypt reloc/dir/import/ephem-free .rdata spans (preserving original page protection, zero RWX).
    if (x86_rd_enc_tbl_cnt > 0u && x86_rd_enc_tbl_rva != 0u) {
        const uint32_t h_np_r =
            x86_fnv1a_cstr("NtProtectVirtualMemory", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        asmjit::Label re_bad = a.newLabel(), re_sp = a.newLabel(), re_lp = a.newLabel();
        asmjit::Label re_nx = a.newLabel(), re_ok = a.newLabel();
        a.mov(x::ecx, static_cast<int32_t>(h_np_r));
        a.push(x::ebp);
        a.call(nt_find_lbl);
        a.pop(x::ebp);
        a.test(x::eax, x::eax);
        a.jz(re_bad);
        a.sub(x::esp, 20); // [0]=base, [4]=size, [8]=old_prot, [12]=fn, [16]=saved_prot
        a.mov(x::dword_ptr(x::esp, 12), x::eax);
        a.lea(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rd_enc_sec_rva)));
        a.mov(x::dword_ptr(x::esp, 0), x::eax);
        a.mov(x::dword_ptr(x::esp, 4), static_cast<int32_t>(x86_rd_enc_sec_vsz));
        a.lea(x::eax, x::dword_ptr(x::esp, 8));
        a.lea(x::ecx, x::dword_ptr(x::esp, 4));
        a.lea(x::edx, x::dword_ptr(x::esp, 0));
        a.push(x::eax);
        a.push(0x04); // PAGE_READWRITE
        a.push(x::ecx);
        a.push(x::edx);
        a.push(-1);
        a.call(x::dword_ptr(x::esp, 12 + 20));
        a.test(x::eax, x::eax);
        a.jnz(re_bad);
        a.mov(x::eax, x::dword_ptr(x::esp, 8));
        a.mov(x::dword_ptr(x::esp, 16), x::eax);

        a.mov(x::ebx,
              x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, sealed_hdr_hash))));
        a.xor_(x::ebx,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x::ebx, static_cast<int32_t>(x86_rd_enc_key_obf));
        if (x86_mvm_on)
            a.xor_(x::ebx, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rt_key_rva)));
        a.lea(x::edi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rd_enc_tbl_rva)));
        a.push(x::ebp);
        a.mov(x::ebp, static_cast<int32_t>(x86_rd_enc_tbl_cnt));
        a.bind(re_sp);
        a.mov(x::esi, x::dword_ptr(x::esp)); // img_base
        a.add(x::esi, x::dword_ptr(x::edi, 0));
        a.mov(x::ecx, x::dword_ptr(x::edi, 4));
        a.xor_(x::edx, x::edx);
        a.bind(re_lp);
        a.cmp(x::edx, x::ecx);
        a.jae(re_nx);
        a.imul(x::ebx, x::ebx, static_cast<int32_t>(x86_rd_enc_ks_mul));
        a.add(x::ebx, static_cast<int32_t>(x86_rd_enc_ks_add));
        a.rol(x::ebx, 7);
        a.xor_(x::byte_ptr(x::esi, x::edx), x::bl);
        a.inc(x::edx);
        a.jmp(re_lp);
        a.bind(re_nx);
        a.add(x::edi, 8);
        a.dec(x::ebp);
        a.jnz(re_sp);
        a.pop(x::ebp);

        a.lea(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rd_enc_sec_rva)));
        a.mov(x::dword_ptr(x::esp, 0), x::eax);
        a.mov(x::dword_ptr(x::esp, 4), static_cast<int32_t>(x86_rd_enc_sec_vsz));
        a.lea(x::eax, x::dword_ptr(x::esp, 8));
        a.lea(x::ecx, x::dword_ptr(x::esp, 4));
        a.lea(x::edx, x::dword_ptr(x::esp, 0));
        a.push(x::eax);
        a.push(x::dword_ptr(x::esp, 16 + 4)); // saved old_prot
        a.push(x::ecx);
        a.push(x::edx);
        a.push(-1);
        a.call(x::dword_ptr(x::esp, 12 + 20));
        a.test(x::eax, x::eax);
        a.jnz(re_bad);
        a.add(x::esp, 20);
        a.jmp(re_ok);
        a.bind(re_bad);
        a.ud2();
        a.bind(re_ok);
    }

    // Decrypt eager .rdata strings (all 5 cipher modes).
    if (str_cnt > 0) {
        asmjit::Label sloop = a.newLabel(), snext = a.newLabel();
        asmjit::Label m0 = a.newLabel(), m1 = a.newLabel(), m1_l = a.newLabel(), m1_r = a.newLabel();
        asmjit::Label m2 = a.newLabel(), m2_l = a.newLabel();
        asmjit::Label m3 = a.newLabel(), m3_l = a.newLabel();
        asmjit::Label m4 = a.newLabel(), m4_l = a.newLabel(), m4_r = a.newLabel();
        a.push(x::ebp); // save image_base at [esp]
        a.xor_(x::ebx, x::ebx);
        a.bind(sloop);
        a.mov(x::ebp, x::dword_ptr(x::esp));
        a.imul(x::eax, x::ebx, (int32_t)tbl_mul);
        a.xor_(x::eax, (int32_t)tbl_k1);
        if (x86_mvm_on)
            a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rt_key_rva)));
        a.mov(x::esi, x::ebx);
        a.shl(x::esi, 4);
        a.add(x::esi, x::ebp);
        a.add(x::esi, (int32_t)str_tbl_rva);
        a.mov(x::edi, x::dword_ptr(x::esi, 0));
        a.xor_(x::edi, x::eax);
        a.add(x::edi, x::ebp); // dst ptr in .rdata
        a.mov(x::edx, x::dword_ptr(x::esi, 4));
        a.xor_(x::edx, x::eax);
        a.mov(x::ecx, x::dword_ptr(x::esi, 8));
        a.xor_(x::ecx, x::eax);
        a.mov(x::esi, x::dword_ptr(x::esi, 12));
        a.xor_(x::esi, x::eax);
        // Save [k1, k0, mode, len, idx] on stack
        a.push(x::ebx);
        a.push(x::esi); // k1
        a.push(x::ecx); // k0
        a.mov(x::eax, x::edx);
        a.shr(x::eax, 24);
        a.and_(x::edx, 0x00FFFFFF);
        a.push(x::edx); // len
        // Stack: [len][k0][k1][idx][image_base]
        a.cmp(x::eax, 1);
        a.je(m1);
        a.cmp(x::eax, 2);
        a.je(m2);
        a.cmp(x::eax, 3);
        a.je(m3);
        a.cmp(x::eax, 4);
        a.je(m4);

        // Mode 0
        a.xor_(x::ebx, x::ebx);
        a.bind(m0);
        a.cmp(x::ebx, x::dword_ptr(x::esp, 0));
        a.jae(snext);
        a.imul(x::eax, x::ebx, (int32_t)cipher_c_.m0);
        a.add(x::eax, x::dword_ptr(x::esp, 4));
        a.xor_(x::eax, x::dword_ptr(x::esp, 8));
        a.rol(x::eax, lazy_str_rot_);
        a.imul(x::eax, x::eax, (int32_t)lazy_str_mul_);
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 16);
        a.xor_(x::eax, x::ecx);
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 8);
        a.xor_(x::eax, x::ecx);
        a.xor_(x::byte_ptr(x::edi, x::ebx), x::al);
        a.inc(x::ebx);
        a.jmp(m0);

        // Mode 1 (3-round XTEA)
        a.bind(m1);
        a.xor_(x::ebx, x::ebx);
        a.bind(m1_l);
        a.cmp(x::ebx, x::dword_ptr(x::esp, 0));
        a.jae(snext);
        a.imul(x::eax, x::ebx, (int32_t)cipher_c_.m1);
        a.xor_(x::eax, x::dword_ptr(x::esp, 4)); // v0
        a.imul(x::ecx, x::ebx, (int32_t)cipher_c_.m2);
        a.add(x::ecx, x::dword_ptr(x::esp, 8)); // v1
        a.push(x::ebx);
        a.push(x::edi);
        a.mov(x::ebp, (int32_t)cipher_c_.m3); // sum
        a.mov(x::esi, 3);
        a.bind(m1_r);
        a.mov(x::edx, x::ecx);
        a.shl(x::edx, 4);
        a.mov(x::ebx, x::ecx);
        a.shr(x::ebx, 5);
        a.xor_(x::edx, x::ebx);
        a.add(x::edx, x::ecx);
        a.mov(x::ebx, x::ebp);
        a.add(x::ebx, x::dword_ptr(x::esp, 12)); // k0
        a.xor_(x::edx, x::ebx);
        a.add(x::eax, x::edx);
        a.add(x::ebp, (int32_t)cipher_c_.m3);
        a.mov(x::edx, x::eax);
        a.shl(x::edx, 4);
        a.mov(x::ebx, x::eax);
        a.shr(x::ebx, 5);
        a.xor_(x::edx, x::ebx);
        a.add(x::edx, x::eax);
        a.mov(x::ebx, x::ebp);
        a.add(x::ebx, x::dword_ptr(x::esp, 16)); // k1
        a.xor_(x::edx, x::ebx);
        a.add(x::ecx, x::edx);
        a.dec(x::esi);
        a.jnz(m1_r);
        a.pop(x::edi);
        a.pop(x::ebx);
        a.mov(x::edx, x::eax);
        a.shr(x::edx, 16);
        a.xor_(x::eax, x::ecx);
        a.xor_(x::eax, x::edx);
        a.xor_(x::byte_ptr(x::edi, x::ebx), x::al);
        a.inc(x::ebx);
        a.jmp(m1_l);

        // Mode 2 (affine)
        a.bind(m2);
        a.xor_(x::ebx, x::ebx);
        a.bind(m2_l);
        a.cmp(x::ebx, x::dword_ptr(x::esp, 0));
        a.jae(snext);
        a.imul(x::eax, x::ebx, (int32_t)cipher_c_.m4);
        a.add(x::eax, x::dword_ptr(x::esp, 4));
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 16);
        a.xor_(x::ecx, x::eax);
        a.imul(x::eax, x::ebx, (int32_t)cipher_c_.m5);
        a.xor_(x::eax, x::dword_ptr(x::esp, 8));
        a.mov(x::edx, x::eax);
        a.shr(x::edx, 13);
        a.xor_(x::edx, x::eax);
        a.movzx(x::eax, x::byte_ptr(x::edi, x::ebx));
        a.imul(x::eax, x::eax, (int32_t)(uint32_t)lazy_aff_inv_);
        a.sub(x::al, x::cl);
        a.xor_(x::al, x::dl);
        a.mov(x::byte_ptr(x::edi, x::ebx), x::al);
        a.inc(x::ebx);
        a.jmp(m2_l);

        // Mode 3 (ARX feedback ratchet)
        a.bind(m3);
        a.mov(x::ebp, x::dword_ptr(x::esp, 8));
        a.rol(x::ebp, 13);
        a.xor_(x::ebp, x::dword_ptr(x::esp, 4));
        a.xor_(x::ebx, x::ebx);
        a.bind(m3_l);
        a.cmp(x::ebx, x::dword_ptr(x::esp, 0));
        a.jae(snext);
        a.mov(x::eax, x::ebp);
        a.add(x::eax, x::ebx);
        a.add(x::eax, (int32_t)cipher_c_.m6);
        a.rol(x::eax, 7);
        a.imul(x::eax, x::eax, (int32_t)cipher_c_.m2);
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 16);
        a.xor_(x::ecx, x::eax);
        a.mov(x::edx, x::ebp);
        a.shr(x::edx, 8);
        a.movzx(x::eax, x::byte_ptr(x::edi, x::ebx));
        a.push(x::eax);
        a.xor_(x::al, x::dl);
        a.sub(x::al, x::cl);
        a.mov(x::byte_ptr(x::edi, x::ebx), x::al);
        a.pop(x::eax);
        a.xor_(x::ebp, x::eax);
        a.rol(x::ebp, 5);
        a.add(x::ebp, x::dword_ptr(x::esp, 8));
        a.inc(x::ebx);
        a.jmp(m3_l);

        // Mode 4 (4-round ARX Feistel sponge)
        a.bind(m4);
        a.mov(x::ebp, x::dword_ptr(x::esp, 4));
        a.xor_(x::ebp, (int32_t)cipher_c_.f0); // s0
        a.mov(x::esi, x::dword_ptr(x::esp, 8));
        a.add(x::esi, (int32_t)cipher_c_.f1); // s1
        a.xor_(x::ebx, x::ebx);
        a.bind(m4_l);
        a.cmp(x::ebx, x::dword_ptr(x::esp, 0));
        a.jae(snext);
        a.push(x::ebp);
        a.push(x::esi);
        a.push(x::ebx);
        a.push(x::edi);
        a.imul(x::edx, x::ebx, (int32_t)cipher_c_.m0);
        a.add(x::edx, x::ebp);
        a.imul(x::ebp, x::ebx, (int32_t)cipher_c_.m1);
        a.xor_(x::ebp, x::esi);
        a.mov(x::ecx, 4);
        a.bind(m4_r);
        a.mov(x::eax, x::ebp);
        a.rol(x::eax, 7);
        a.imul(x::eax, x::eax, (int32_t)cipher_c_.m7);
        a.add(x::eax, x::ebp);
        a.xor_(x::edx, x::eax);
        a.xchg(x::edx, x::ebp);
        a.dec(x::ecx);
        a.jnz(m4_r);
        a.mov(x::eax, x::edx);
        a.shr(x::eax, 16);
        a.xor_(x::eax, x::edx);
        a.mov(x::ecx, x::ebp);
        a.shr(x::ecx, 8);
        a.xor_(x::eax, x::ecx);
        a.pop(x::edi);
        a.pop(x::ebx);
        a.movzx(x::ecx, x::byte_ptr(x::edi, x::ebx));
        a.push(x::ecx);
        a.imul(x::ecx, x::ecx, (int32_t)(uint32_t)lazy_aff_inv_);
        a.xor_(x::cl, x::al);
        a.mov(x::byte_ptr(x::edi, x::ebx), x::cl);
        a.pop(x::eax);
        a.pop(x::esi);
        a.pop(x::ebp);
        a.rol(x::ebp, 9);
        a.add(x::ebp, x::eax);
        a.imul(x::eax, x::ebp, (int32_t)cipher_c_.m4);
        a.ror(x::esi, 7);
        a.xor_(x::esi, x::eax);
        a.inc(x::ebx);
        a.jmp(m4_l);

        a.bind(snext);
        a.add(x::esp, 12); // pop len, k0, k1
        a.pop(x::ebx);
        a.inc(x::ebx);
        a.cmp(x::ebx, str_cnt);
        a.jb(sloop);
        a.pop(x::ebp);
    }

    // Resolve hidden IAT entries via PEB export hash walk.
    if (iat_cnt > 0) {
        asmjit::Label iloop = a.newLabel(), iskip = a.newLabel();
        a.xor_(x::ebx, x::ebx);
        a.bind(iloop);
        a.imul(x::eax, x::ebx, (int32_t)tbl_mul);
        a.xor_(x::eax, (int32_t)tbl_k1);
        if (x86_mvm_on)
            a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rt_key_rva)));
        a.lea(x::esi, x::dword_ptr(x::ebp, x::ebx, 3, (int32_t)iat_tbl_rva));
        a.mov(x::edi, x::dword_ptr(x::esi, 0));
        a.xor_(x::edi, x::eax);
        a.mov(x::ecx, x::dword_ptr(x::esi, 4));
        a.xor_(x::ecx, x::eax);
        a.push(x::ebp);
        a.push(x::ebx);
        a.push(x::edi);
        a.call(resolver_lbl);
        a.pop(x::edi);
        a.pop(x::ebx);
        a.pop(x::ebp);
        a.test(x::eax, x::eax);
        a.jz(iskip);
        a.mov(x::dword_ptr(x::ebp, x::edi), x::eax);
        a.bind(iskip);
        a.inc(x::ebx);
        a.cmp(x::ebx, iat_cnt);
        a.jb(iloop);
    }

    // Erase string descriptor & hidden-IAT tables from .ndata post-init.
    if (str_cnt > 0 && str_tbl_rva != 0) {
        a.lea(x::edi, x::dword_ptr(x::ebp, (int32_t)str_tbl_rva));
        a.mov(x::ecx, (int32_t)(str_cnt * 16u));
        a.xor_(x::eax, x::eax);
        a.cld();
        a.rep().stosb();
    }
    if (iat_cnt > 0 && iat_tbl_rva != 0) {
        a.lea(x::edi, x::dword_ptr(x::ebp, (int32_t)iat_tbl_rva));
        a.mov(x::ecx, (int32_t)(iat_cnt * 8u));
        a.xor_(x::eax, x::eax);
        a.cld();
        a.rep().stosb();
    }

    // Restore PAGE_READONLY on originally read-only non-exec sections and cache NtProtectVirtualMemory ^ rt_key.
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE && (!ro_restore_ranges.empty() || x86_use_lazy_enc)) {
        const uint32_t h_nt_prot =
            x86_fnv1a_cstr("NtProtectVirtualMemory", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        asmjit::Label skip_prot = a.newLabel();
        a.mov(x::ecx, (int32_t)h_nt_prot);
        a.push(x::ebp);
        a.call(nt_find_lbl);
        a.pop(x::ebp);
        a.test(x::eax, x::eax);
        a.jz(skip_prot);
        if (x86_mvm_on) {
            a.mov(x::edx, x::eax);
            a.xor_(x::edx, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rt_key_rva)));
            a.mov(x::dword_ptr(x::ebp, static_cast<int32_t>(x86_nt_prot_rva)), x::edx);
        }
        a.mov(x::esi, x::eax);
        if (!ro_restore_ranges.empty()) {
            const int32_t ro_slack = static_cast<int32_t>((ent8_rand32() % 4u) * 4u);
            array<int32_t, 3> ro_slots = {0, 4, 8};
            for (size_t i = 2; i > 0; --i)
                swap(ro_slots[i], ro_slots[ent8_rand32() % (i + 1u)]);
            a.sub(x::esp, 12 + ro_slack);
            for (const auto& rr : ro_restore_ranges) {
                a.lea(x::eax, x::dword_ptr(x::ebp, (int32_t)rr.first));
                a.mov(x::dword_ptr(x::esp, ro_slots[0]), x::eax);
                a.mov(x::dword_ptr(x::esp, ro_slots[1]), (int32_t)rr.second);
                x86_emit_nt_prot_call(ro_slots[0], ro_slots[1], ro_slots[2], 2u, &x::esi, -1);
            }
            a.add(x::esp, 12 + ro_slack);
        }
        a.bind(skip_prot);
    }

    // Decrypt & relocate sec_code[0..x86_funcs_end_off) once inside init_go (zero RWX: RX -> RW -> RX).
    if (x86_code_enc_on && x86_funcs_end_off >= 32u) {
        x86_emit_span_check(sec_code->VirtualAddress, x86_funcs_end_off, x86_code_enc_fnv);
        const uint32_t h_nt_prot_c =
            x86_fnv1a_cstr("NtProtectVirtualMemory", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        asmjit::Label cd_bad = a.newLabel(), cd_lp = a.newLabel(), cd_rel_done = a.newLabel();
        a.mov(x::ecx, static_cast<int32_t>(h_nt_prot_c));
        a.push(x::ebp);
        a.call(nt_find_lbl);
        a.pop(x::ebp);
        a.test(x::eax, x::eax);
        a.jz(cd_bad);
        const int32_t cd_slack = static_cast<int32_t>((ent8_rand32() % 4u) * 4u);
        array<int32_t, 4> cd_slots = {0, 4, 8, 12};
        for (size_t i = 3; i > 0; --i)
            swap(cd_slots[i], cd_slots[ent8_rand32() % (i + 1u)]);
        const int32_t c_base = cd_slots[0], c_sz = cd_slots[1], c_old = cd_slots[2], c_fn = cd_slots[3];
        a.sub(x::esp, 16 + cd_slack);
        a.mov(x::dword_ptr(x::esp, c_fn), x::eax);

        // RX -> RW
        a.lea(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(sec_code->VirtualAddress)));
        a.mov(x::dword_ptr(x::esp, c_base), x::eax);
        a.mov(x::dword_ptr(x::esp, c_sz), static_cast<int32_t>(x86_funcs_end_off));
        x86_emit_nt_prot_call(c_base, c_sz, c_old, 0x04u, nullptr, c_fn);
        a.test(x::eax, x::eax);
        a.jnz(cd_bad);

        // ARX stream decrypt using key bound to x86_dos_hash (DOS signature + NT headers).
        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(sec_code->VirtualAddress)));
        a.mov(x::ebx,
              x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, sealed_hdr_hash))));
        a.xor_(x::ebx,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x::ebx, static_cast<int32_t>(x86_code_key_obf));
        if (x86_mvm_on)
            a.xor_(x::ebx, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rt_key_rva)));
        a.xor_(x::edx, x::edx);
        a.bind(cd_lp);
        a.imul(x::ebx, x::ebx, static_cast<int32_t>(x86_code_ks_mul));
        a.add(x::ebx, static_cast<int32_t>(x86_code_ks_add));
        a.rol(x::ebx, 7);
        a.xor_(x::byte_ptr(x::esi, x::edx), x::bl);
        a.inc(x::edx);
        a.cmp(x::edx, static_cast<int32_t>(x86_funcs_end_off));
        a.jb(cd_lp);

        // Apply stripped HIGHLOW relocations relative to runtime image base.
        if (x86_code_rel_cnt > 0u && x86_code_rel_rva != 0u) {
            asmjit::Label cr_lp = a.newLabel();
            a.mov(x::edx, x::ebp);
            a.sub(x::edx, static_cast<int32_t>(img_base32));
            a.test(x::edx, x::edx);
            a.jz(cd_rel_done);
            a.lea(x::edi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_code_rel_rva)));
            a.mov(x::ecx, static_cast<int32_t>(x86_code_rel_cnt));
            a.bind(cr_lp);
            a.mov(x::eax, x::dword_ptr(x::edi));
            a.add(x::dword_ptr(x::esi, x::eax), x::edx);
            a.add(x::edi, 4);
            a.dec(x::ecx);
            a.jnz(cr_lp);
            a.bind(cd_rel_done);
        }

        // RW -> RX (strict zero RWX).
        a.lea(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(sec_code->VirtualAddress)));
        a.mov(x::dword_ptr(x::esp, c_base), x::eax);
        a.mov(x::dword_ptr(x::esp, c_sz), static_cast<int32_t>(x86_funcs_end_off));
        x86_emit_nt_prot_call(c_base, c_sz, c_old, 0x20u, nullptr, c_fn);
        a.test(x::eax, x::eax);
        a.jnz(cd_bad);
        a.add(x::esp, 16 + cd_slack);
        asmjit::Label cd_ok = a.newLabel();
        a.jmp(cd_ok);
        a.bind(cd_bad);
        a.ud2();
        a.bind(cd_ok);
    }

    // Arm tamper cookie only after all one-time init checks & decryption succeed.
    a.mov(x::eax, static_cast<int32_t>(cookie_ok_));
    a.xor_(x::eax,
           x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
    a.mov(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, tamper_cookie))),
          x::eax);
    a.mov(x::dword_ptr(x::ebp, (int32_t)(ndata_rva + PE_NDATA_INIT_FLAG_OFF)), 1);
    a.bind(init_skip);
    // Reject forged init_flag=1 with disarmed/corrupted cookie or non-zero strike count.
    {
        asmjit::Label ask_ok = a.newLabel(), ask_bad = a.newLabel();
        a.cmp(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + PE_NDATA_INIT_FLAG_OFF)), 1);
        a.jne(ask_bad);
        a.cmp(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + PE_NDATA_STRIKE_OFF)), 0);
        a.jne(ask_bad);
        a.mov(x::eax,
              x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, tamper_cookie))));
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(cookie_ok_));
        a.je(ask_ok);
        a.bind(ask_bad);
        a.ud2();
        a.bind(ask_ok);
    }

    // Self-integrity check over stub code emitted before this point.
    const size_t hash_end_off = ch.textSection()->buffer().size();
    asmjit::Label hash_l = a.newLabel(), hash_ok = a.newLabel();
    a.mov(x::esi, static_cast<int32_t>(stub_rva ^ hdr.session_salt ^ kSealDomStubRva));
    a.xor_(x::esi,
           x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
    a.xor_(x::esi, static_cast<int32_t>(kSealDomStubRva));
    a.add(x::esi, x::ebp);
    a.mov(x::ecx, (int32_t)hash_end_off);
    a.mov(x::eax, (int32_t)seal_hash_basis_);
    x86_loop_t0_begin();
    a.bind(hash_l);
    x86_emit_tf_trap(x::ecx, 0x3FFu);
    a.movzx(x::edx, x::byte_ptr(x::esi));
    a.xor_(x::eax, x::edx);
    a.imul(x::eax, x::eax, (int32_t)seal_hash_prime_);
    a.rol(x::eax, seal_hash_rot_);
    a.inc(x::esi);
    a.dec(x::ecx);
    a.jnz(hash_l);
    x86_loop_t0_end();
    a.xor_(x::eax, x::dword_ptr(x::ebp, (int32_t)(ndata_seal_rva_ + offsetof(Ent8SealHeader, sealed_stub_fnv))));
    a.cmp(x::eax, (int32_t)seal_mask_mul_);
    a.je(hash_ok);
    a.ud2();
    a.bind(hash_ok);

    // Pin Ent8SealHeader stub metadata and .ndata descriptor tables.
    {
        asmjit::Label sm_ok = a.newLabel(), sm_pass = a.newLabel();
        a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, stub_rva))));
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x::eax, static_cast<int32_t>(kSealDomStubRva));
        a.xor_(x::eax, static_cast<int32_t>(stub_rva ^ hdr.session_salt));
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.test(x::eax, x::eax);
        a.jnz(sm_ok);
        a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, stub_len))));
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x::eax, static_cast<int32_t>(kSealDomStubLen));
        a.cmp(x::eax, static_cast<int32_t>(hash_end_off));
        a.je(sm_pass);
        a.bind(sm_ok);
        a.ud2();
        a.bind(sm_pass);
    }

    // Build full reloc-free .text and .textx manifest so patching ANY trampoline or relocated code byte is caught on
    // x86.
    struct X86SpanEntry {
        uint32_t rva;
        uint32_t len;
    };

    vector<pair<uint32_t, uint32_t>> x86_all_relocs = x86_relocs;
    for (uint32_t nr : new_hl_rvas)
        x86_all_relocs.emplace_back(nr, nr + 4u);
    sort(x86_all_relocs.begin(), x86_all_relocs.end());

    vector<X86SpanEntry> x86_spans;
    auto x86_append_spans = [&](uint32_t start, uint32_t end) {
        uint32_t cur = start;
        while (cur < end && x86_spans.size() < 65536u) {
            auto it = upper_bound(x86_all_relocs.begin(), x86_all_relocs.end(), cur,
                                  [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
            if (it != x86_all_relocs.begin() && (it - 1)->second > cur) {
                cur = (it - 1)->second;
                continue;
            }
            const uint32_t seg_end = (it != x86_all_relocs.end() && it->first < end) ? it->first : end;
            if (seg_end > cur) {
                if (!x86_spans.empty() && x86_spans.back().rva + x86_spans.back().len == cur)
                    x86_spans.back().len += (seg_end - cur);
                else
                    x86_spans.push_back({cur, seg_end - cur});
            }
            cur = (seg_end < end) ? seg_end : end;
        }
    };
    if (auto* txt_s = pe->section(".text")) {
        const uint32_t ts = txt_s->VirtualAddress;
        const uint32_t te = min<uint32_t>(buf_sz, ts + txt_s->SizeOfRawData);
        x86_append_spans(ts, te);
    }
    if (!x86_code_enc_on && !x86_use_lazy_enc && sec_code && x86_code_off >= 32u) {
        const uint32_t cs = sec_code->VirtualAddress;
        const uint32_t ce = min<uint32_t>(buf_sz, cs + x86_code_off);
        x86_append_spans(cs, ce);
    }
    uint32_t x86_mf_rva = 0u, x86_mf_cnt = 0u, x86_mf_meta = seal_hash_basis_, x86_mf_fnv = seal_hash_basis_;
    if (!x86_spans.empty()) {
        const uint32_t m_off = (total_size_used + 15u) & ~15u;
        const uint32_t m_bytes = static_cast<uint32_t>(x86_spans.size() * sizeof(X86SpanEntry));
        if (m_off + m_bytes <= sec_code->SizeOfRawData &&
            static_cast<uint64_t>(sec_code->VirtualAddress) + m_off + m_bytes <= buf_sz) {
            x86_mf_rva = sec_code->VirtualAddress + m_off;
            x86_mf_cnt = static_cast<uint32_t>(x86_spans.size());
            memcpy(buf + x86_mf_rva, x86_spans.data(), m_bytes);
            total_size_used = m_off + m_bytes;
            for (const auto& sp : x86_spans) {
                x86_mix32(x86_mf_meta, sp.rva);
                x86_mix32(x86_mf_meta, sp.len);
                const uint8_t* p = buf + sp.rva;
                if (x86_txt_enc_on && !x86_txt_plain_copy.empty() && sp.rva >= x86_txt_enc_rva &&
                    static_cast<uint64_t>(sp.rva) + sp.len <=
                        static_cast<uint64_t>(x86_txt_enc_rva) + x86_txt_enc_len) {
                    p = x86_txt_plain_copy.data() + (sp.rva - x86_txt_enc_rva);
                }
                uint32_t rem = sp.len;
                while (rem >= 4u) {
                    uint32_t dw = 0;
                    memcpy(&dw, p, 4);
                    x86_mix32(x86_mf_fnv, dw);
                    p += 4;
                    rem -= 4u;
                }
                while (rem > 0u) {
                    x86_mix32(x86_mf_fnv, static_cast<uint32_t>(*p++));
                    --rem;
                }
            }
        }
    }

    // Verify full DOS header + immutable NT/OptionalHeader32 + section table digest against sealed_hdr_hash.
    if (x86_dos_lfanew >= 4u && x86_dos_lfanew < PE_HEADER_CAP && x86_dos_lfanew <= buf_sz) {
        asmjit::Label dh_l = a.newLabel(), dh_ok = a.newLabel();
        a.mov(x::esi, x::ebp);
        a.mov(x::ecx, static_cast<int32_t>(x86_dos_lfanew));
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        a.bind(dh_l);
        a.movzx(x::edx, x::byte_ptr(x::esi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::esi);
        a.dec(x::ecx);
        a.jnz(dh_l);
        if (x86_dos_lfanew + 0x78u <= buf_sz) {
            asmjit::Label nt_lp = a.newLabel(), nt_sk = a.newLabel(), nt_dn = a.newLabel();
            a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_dos_lfanew)));
            a.mov(x::ecx, 0x04);
            a.bind(nt_lp);
            a.cmp(x::ecx, 0x78);
            a.jae(nt_dn);
            a.cmp(x::ecx, 0x28);
            a.je(nt_sk);
            a.cmp(x::ecx, 0x34);
            a.je(nt_sk);
            a.cmp(x::ecx, 0x50);
            a.je(nt_sk);
            a.cmp(x::ecx, 0x58);
            a.je(nt_sk);
            a.xor_(x::eax, x::dword_ptr(x::esi, x::ecx));
            a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x::eax, seal_hash_rot_);
            a.bind(nt_sk);
            a.add(x::ecx, 4);
            a.jmp(nt_lp);
            a.bind(nt_dn);

            {
                asmjit::Label dd_lp = a.newLabel(), dd_z = a.newLabel(), dd_nx = a.newLabel();
                a.xor_(x::ecx, x::ecx);
                a.bind(dd_lp);
                a.cmp(x::ecx, IMAGE_DIRECTORY_ENTRY_SECURITY);
                a.je(dd_nx);
                a.xor_(x::edx, x::edx);
                a.xor_(x::edi, x::edi);
                a.cmp(x::ecx, x::dword_ptr(x::esi, 0x74));
                a.jae(dd_z);
                a.mov(x::edx, x::dword_ptr(x::esi, x::ecx, 3, 0x78));
                a.mov(x::edi, x::dword_ptr(x::esi, x::ecx, 3, 0x7C));
                a.bind(dd_z);
                a.xor_(x::eax, x::edx);
                a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
                a.rol(x::eax, seal_hash_rot_);
                a.xor_(x::eax, x::edi);
                a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
                a.rol(x::eax, seal_hash_rot_);
                a.bind(dd_nx);
                a.inc(x::ecx);
                a.cmp(x::ecx, 16);
                a.jb(dd_lp);
            }

            asmjit::Label s_lp = a.newLabel(), s_dn = a.newLabel();
            a.movzx(x::ecx, x::word_ptr(x::esi, 0x06)); // NumberOfSections
            a.cmp(x::ecx, 96);
            asmjit::Label nc_ok = a.newLabel();
            a.jbe(nc_ok);
            a.mov(x::ecx, 96);
            a.bind(nc_ok);
            a.movzx(x::edx, x::word_ptr(x::esi, 0x14)); // SizeOfOptionalHeader
            a.lea(x::esi, x::dword_ptr(x::esi, x::edx, 0, 0x18));
            a.bind(s_lp);
            a.test(x::ecx, x::ecx);
            a.jz(s_dn);
            for (int32_t foff : {0, 4}) {
                a.xor_(x::eax, x::dword_ptr(x::esi, foff));
                a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
                a.rol(x::eax, seal_hash_rot_);
            }
            {
                asmjit::Label s_sk = a.newLabel();
                a.cmp(x::ecx, 1);
                a.je(s_sk);
                for (int32_t foff : {8, 16}) {
                    a.xor_(x::eax, x::dword_ptr(x::esi, foff));
                    a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
                    a.rol(x::eax, seal_hash_rot_);
                }
                a.bind(s_sk);
            }
            for (int32_t foff : {12, 20, 24, 28, 32, 36}) {
                a.xor_(x::eax, x::dword_ptr(x::esi, foff));
                a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
                a.rol(x::eax, seal_hash_rot_);
            }
            a.add(x::esi, 40);
            a.dec(x::ecx);
            a.jmp(s_lp);
            a.bind(s_dn);
        }
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax,
              x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, sealed_hdr_hash))));
        a.je(dh_ok);
        a.ud2();
        a.bind(dh_ok);
    }

    // Verify full reloc-free .text span manifest (DWORD+tail digest).
    if (x86_mf_cnt > 0u && x86_mf_rva != 0u) {
        asmjit::Label m_lp = a.newLabel(), m_dw = a.newLabel(), m_bc = a.newLabel();
        asmjit::Label m_bl = a.newLabel(), m_nx = a.newLabel(), m_dn = a.newLabel(), m_ok = a.newLabel();
        asmjit::Label m_bad = a.newLabel();
        a.push(x::ebp);
        a.push(static_cast<int32_t>(x86_mf_cnt));       // [esp+8]
        a.push(static_cast<int32_t>(seal_hash_basis_)); // [esp+4] meta
        a.push(static_cast<int32_t>(seal_hash_basis_)); // [esp+0] data fnv
        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_mf_rva)));
        a.bind(m_lp);
        a.cmp(x::dword_ptr(x::esp, 8), 0);
        a.je(m_dn);
        a.mov(x::eax, x::dword_ptr(x::esi, 0));
        a.mov(x::ecx, x::dword_ptr(x::esi, 4));
        a.add(x::esi, 8);
        a.mov(x::edx, x::dword_ptr(x::esp, 4));
        a.xor_(x::edx, x::eax);
        a.imul(x::edx, x::edx, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::edx, seal_hash_rot_);
        a.xor_(x::edx, x::ecx);
        a.imul(x::edx, x::edx, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::edx, seal_hash_rot_);
        a.mov(x::dword_ptr(x::esp, 4), x::edx);
        a.mov(x::edi, x::dword_ptr(x::esp, 12)); // img_base
        a.add(x::edi, x::eax);
        a.mov(x::eax, x::dword_ptr(x::esp, 0)); // data fnv
        x86_loop_t0_begin();
        a.bind(m_dw);
        a.cmp(x::ecx, 4);
        a.jb(m_bc);
        x86_emit_tf_trap(x::edi, 0x3FCu);
        a.xor_(x::eax, x::dword_ptr(x::edi));
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.add(x::edi, 4);
        a.sub(x::ecx, 4);
        a.jmp(m_dw);
        a.bind(m_bc);
        x86_loop_t0_end();
        a.test(x::ecx, x::ecx);
        a.jz(m_nx);
        a.bind(m_bl);
        a.movzx(x::edx, x::byte_ptr(x::edi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::edi);
        a.dec(x::ecx);
        a.jnz(m_bl);
        a.bind(m_nx);
        a.mov(x::dword_ptr(x::esp, 0), x::eax);
        a.dec(x::dword_ptr(x::esp, 8));
        a.jmp(m_lp);
        a.bind(m_dn);
        a.pop(x::eax); // data fnv
        a.pop(x::edx); // meta
        a.add(x::esp, 4);
        a.pop(x::ebp);
        a.xor_(x::edx,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::edx, static_cast<int32_t>(x86_mf_meta ^ hdr.session_salt));
        a.jne(m_bad);
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(x86_mf_fnv ^ hdr.session_salt));
        a.je(m_ok);
        a.bind(m_bad);
        a.ud2();
        a.bind(m_ok);
    }

    // Fold sealed .text windows + DOS hash into win_mix (accumulated into [esp-4] via esi -> edi).
    uint32_t x86_win_mix = x86_dos_hash ^ seal_hash_basis_;
    for (uint32_t w = 0; w < hdr.win_count; ++w) {
        if (hdr.windows[w].flags == 4u)
            continue;
        const uint32_t wfnv = x86_fnv1a_span(buf + hdr.windows[w].rva, hdr.windows[w].len, seal_hash_basis_,
                                             seal_hash_prime_, seal_hash_rot_);
        x86_win_mix ^= wfnv;
        x86_win_mix = _rotl(x86_win_mix * seal_hash_prime_, seal_hash_rot_);
    }

    if (x86_mvm_on) {
        asmjit::Label need_oep = a.newLabel();
        // [esp+x86_ret_slot] is 0 on init_skip (re-entry) and orig_ep_va when init_go already ran OEP VM.
        a.cmp(x::dword_ptr(x::esp, x86_ret_slot), 0);
        a.je(need_oep);
        a.jmp(x86_oep_done_lbl);
        a.bind(need_oep);
        if (x86_wrap_tls && x86_tls_ep_rva != 0u) {
            // TLS init_go already verified ciphertext windows/prologue and cached orig_ep_va ^ rt_vm_key.
            a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_tls_ep_rva)));
            a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rt_key_rva)));
        } else {
            a.push(x::ebp);
            a.push(x86_is_dll ? 0 : 2);
            a.call(x86_run_oep_lbl);
            a.add(x::esp, 4);
            a.pop(x::ebp);
        }
        a.mov(x::dword_ptr(x::esp, x86_ret_slot), x::eax);
        a.bind(x86_oep_done_lbl);
        if (x86_wrap_tls) {
            asmjit::Label x86_ep_mode = a.newLabel();
            a.pop(x::ecx);
            a.test(x::ecx, x::ecx);
            a.jz(x86_ep_mode);
            a.mov(x::eax,
                  x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
            a.xor_(x::eax, static_cast<int32_t>(x86_tls_cb0_rva ^ hdr.session_salt));
            a.add(x::eax, x::ebp);
            a.mov(x::dword_ptr(x::esp, 36), x::eax);
            a.bind(x86_ep_mode);
        }
        a.popad();
        a.popfd();
        a.ret();
    }
    a.bind(x86_run_oep_lbl);

    // Verify sealed x86 .text windows always (pre-decrypt .rdata checked below only when init_flag==0).
    a.push(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, sealed_hdr_hash))));
    a.pop(x::edi);
    a.xor_(x::edi,
           x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
    a.xor_(x::edi, static_cast<int32_t>(seal_hash_basis_));
    for (uint32_t w = 0; w < hdr.win_count; ++w) {
        if (hdr.windows[w].flags == 4u)
            continue;
        asmjit::Label wh_l = a.newLabel(), wh_ok = a.newLabel();
        const int32_t woff = static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, windows) + w * 16u);
        a.mov(x::esi, x::dword_ptr(x::ebp, woff));
        a.add(x::esi, x::ebp);
        a.mov(x::ecx, x::dword_ptr(x::ebp, woff + 4));
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        x86_loop_t0_begin();
        a.bind(wh_l);
        x86_emit_tf_trap(x::ecx, 0x3FFu);
        a.movzx(x::edx, x::byte_ptr(x::esi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::esi);
        a.dec(x::ecx);
        a.jnz(wh_l);
        x86_loop_t0_end();
        a.xor_(x::edi, x::eax);
        a.imul(x::edi, x::edi, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::edi, seal_hash_rot_);
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, x::dword_ptr(x::ebp, woff + 8));
        a.je(wh_ok);
        a.ud2();
        a.bind(wh_ok);
    }

    const uint32_t x86_vm_enc_mul = ent8_rand32() | 1u;
    const uint32_t x86_vm_enc_add = ent8_rand32() | 1u;
    const uint32_t x86_vm_ks_mul = (ent8_rand32() | 1u) | 0x01000001u;
    const uint32_t x86_vm_ks_add = ent8_rand32() | 1u;
    const uint32_t x86_vm_alloc_sz = (x86_vm_code_sz + 0xFFFu) & ~0xFFFu;
    const uint32_t x86_h_nt_alloc =
        x86_fnv1a_cstr("NtAllocateVirtualMemory", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    const uint32_t x86_h_nt_prot_vm =
        x86_fnv1a_cstr("NtProtectVirtualMemory", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    const uint32_t x86_h_nt_free =
        x86_fnv1a_cstr("NtFreeVirtualMemory", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);

    // Invoke 32-bit table-driven OEP VM engine in .textx.
    {
        a.push(x::ebp); // save image_base

        // Re-hash stub[0..hash_end_off) into esi (without disturbing edi=win_mix, ebp=image_base).
        asmjit::Label sh2_l = a.newLabel();
        a.mov(x::ebx, static_cast<int32_t>(stub_rva ^ hdr.session_salt ^ kSealDomStubRva));
        a.xor_(x::ebx,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x::ebx, static_cast<int32_t>(kSealDomStubRva));
        a.add(x::ebx, x::ebp);
        a.mov(x::ecx, static_cast<int32_t>(hash_end_off));
        a.mov(x::esi, static_cast<int32_t>(seal_hash_basis_));
        a.bind(sh2_l);
        a.movzx(x::edx, x::byte_ptr(x::ebx));
        a.xor_(x::esi, x::edx);
        a.imul(x::esi, x::esi, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::esi, seal_hash_rot_);
        a.inc(x::ebx);
        a.dec(x::ecx);
        a.jnz(sh2_l);

        // Compute branchless anti-debug bad_delta -> [esp-4] via push.
        if (x86_mvm_on && pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE)
            a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_bad_delta_rva)));
        else
            a.xor_(x::eax, x::eax);
        if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
            asmjit::x86::Mem peb_m = x::dword_ptr(0x30);
            peb_m.setSegment(x::fs);
            a.mov(x::ecx, peb_m);
            a.movzx(x::edx, x::byte_ptr(x::ecx, 2));
            a.or_(x::eax, x::edx);
            a.mov(x::edx, x::dword_ptr(x::ecx, 0x68));
            a.and_(x::edx, 0x70);
            a.or_(x::eax, x::edx);
        }
        a.push(x::eax); // bad_delta temporarily at [esp]

        // Unmask x86_code_rva via non-invertible 3-round ARX PRF(win_mix, tail_fnv, key_sh0).
        a.mov(x::eax, x::edi);
        a.xor_(x::eax, static_cast<int32_t>(x86_oep_vm.code_mix_k0));
        a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + x86_oep_slots.key_offs[0])));
        a.mov(x::ecx, x::edi);
        a.rol(x::ecx, x86_oep_vm.code_mix_rot);
        a.add(x::ecx, static_cast<int32_t>(x86_oep_vm.code_mix_k1));
        for (int r = 0; r < 3; ++r) {
            a.xor_(x::eax, x::ecx);
            a.imul(x::eax, x::eax, static_cast<int32_t>(x86_oep_vm.sp_mul));
            a.rol(x::eax, x86_oep_vm.sp_rot);
            a.add(x::eax, static_cast<int32_t>(x86_oep_vm.code_mix_k2));
            a.add(x::ecx, x::eax);
            a.imul(x::ecx, x::ecx, static_cast<int32_t>(x86_oep_vm.ks_mul));
            a.ror(x::ecx, x86_oep_vm.ks_rot);
            a.xor_(x::ecx, x::esi);
        }
        a.rol(x::ecx, 13);
        a.xor_(x::eax, x::ecx);
        a.xor_(x::eax, static_cast<int32_t>(x86_oep_vm.ptr_mask));
        a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + x86_oep_slots.vm_code_off)));
        a.add(x::eax, x::ebp); // eax = vm_code VA

        if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
            asmjit::Label x86_vm_bad = a.newLabel(), x86_dec_lp = a.newLabel(), vmh32_l = a.newLabel();
            a.pop(x::edx); // bad_delta
            a.pop(x::ebp); // image_base
            const int32_t ov_slack = static_cast<int32_t>((ent8_rand32() % 4u) * 4u);
            array<int32_t, 14> ov_sl;
            for (int32_t i = 0; i < 14; ++i)
                ov_sl[(size_t)i] = i * 4;
            for (size_t i = ov_sl.size() - 1; i > 0; --i)
                swap(ov_sl[i], ov_sl[ent8_rand32() % (i + 1u)]);
            const int32_t ov_base = ov_sl[0], ov_sz = ov_sl[1], ov_old = ov_sl[2];
            const int32_t ov_alloc = ov_sl[3], ov_prot = ov_sl[4], ov_free = ov_sl[5];
            const int32_t ov_win = ov_sl[6], ov_tail = ov_sl[7], ov_badd = ov_sl[8];
            const int32_t ov_img = ov_sl[9], ov_src = ov_sl[10], ov_vmh = ov_sl[11];
            const int32_t ov_retb = ov_sl[12], ov_retv = ov_sl[13];
            a.sub(x::esp, 0x38 + ov_slack);
            a.mov(x::dword_ptr(x::esp, ov_win), x::edi);  // win_mix
            a.mov(x::dword_ptr(x::esp, ov_tail), x::esi); // tail_fnv
            a.mov(x::dword_ptr(x::esp, ov_badd), x::edx); // bad_delta
            a.mov(x::dword_ptr(x::esp, ov_img), x::ebp);  // image_base
            a.mov(x::dword_ptr(x::esp, ov_src), x::eax);  // vm_enc_src

            auto x86_resolve_to = [&](uint32_t h_val, int32_t off) {
                a.mov(x::ecx, static_cast<int32_t>(h_val));
                a.call(nt_find_lbl);
                a.test(x::eax, x::eax);
                a.jz(x86_vm_bad);
                a.mov(x::dword_ptr(x::esp, off), x::eax);
            };
            x86_resolve_to(x86_h_nt_alloc, ov_alloc);
            x86_resolve_to(x86_h_nt_prot_vm, ov_prot);
            x86_resolve_to(x86_h_nt_free, ov_free);

            // Allocate PAGE_READWRITE region for OepVm.
            a.mov(x::dword_ptr(x::esp, ov_base), 0);
            a.mov(x::dword_ptr(x::esp, ov_sz), static_cast<int32_t>(x86_vm_alloc_sz));
            a.lea(x::ecx, x::dword_ptr(x::esp, ov_sz));
            a.lea(x::edx, x::dword_ptr(x::esp, ov_base));
            a.push(0x04);   // PAGE_READWRITE
            a.push(0x3000); // MEM_COMMIT | MEM_RESERVE
            a.push(x::ecx); // &RegionSize
            a.push(0);      // ZeroBits
            a.push(x::edx); // &BaseAddress
            x86_emit_push_neg1();
            a.call(x::dword_ptr(x::esp, ov_alloc + 24));
            a.test(x::eax, x::eax);
            a.jnz(x86_vm_bad);

            // Decrypt OepVm into newly allocated RW buffer.
            a.mov(x::edi, x::dword_ptr(x::esp, ov_base));
            a.mov(x::esi, x::dword_ptr(x::esp, ov_src));
            a.mov(x::ebp, x::dword_ptr(x::esp, ov_img));
            a.mov(x::ebx, x::dword_ptr(x::esp, ov_win));
            a.xor_(x::ebx, x::dword_ptr(x::esp, ov_tail));
            a.imul(x::ebx, x::ebx, static_cast<int32_t>(x86_vm_enc_mul));
            a.xor_(x::ebx, x::dword_ptr(
                               x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
            a.xor_(x::ebx, static_cast<int32_t>(x86_vm_enc_add));
            a.xor_(x::edx, x::edx);
            a.bind(x86_dec_lp);
            a.imul(x::ebx, x::ebx, static_cast<int32_t>(x86_vm_ks_mul));
            a.add(x::ebx, static_cast<int32_t>(x86_vm_ks_add));
            a.rol(x::ebx, 7);
            a.mov(x::al, x::byte_ptr(x::esi, x::edx));
            a.xor_(x::al, x::bl);
            a.mov(x::byte_ptr(x::edi, x::edx), x::al);
            a.inc(x::edx);
            a.cmp(x::edx, static_cast<int32_t>(x86_vm_code_sz));
            a.jb(x86_dec_lp);

            // Hash decrypted VM engine code [0..x86_vm_code_sz) into ov_vmh.
            a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
            a.xor_(x::edx, x::edx);
            a.bind(vmh32_l);
            a.movzx(x::ecx, x::byte_ptr(x::edi, x::edx));
            a.xor_(x::eax, x::ecx);
            a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x::eax, seal_hash_rot_);
            a.inc(x::edx);
            a.cmp(x::edx, static_cast<int32_t>(x86_vm_code_sz));
            a.jb(vmh32_l);
            a.mov(x::dword_ptr(x::esp, ov_vmh), x::eax);

            // Flip RW -> RX (zero RWX).
            a.mov(x::ebx, x::dword_ptr(x::esp, ov_base));
            a.mov(x::dword_ptr(x::esp, ov_sz), static_cast<int32_t>(x86_vm_alloc_sz));
            x86_emit_nt_prot_call(ov_base, ov_sz, ov_old, 0x20u, nullptr, ov_prot);
            a.test(x::eax, x::eax);
            a.jnz(x86_vm_bad);

            // Compute ephemeral return blinding mask -> ov_retb.
            a.mov(x::eax, x::dword_ptr(x::esp, ov_win));
            a.xor_(x::eax, x::dword_ptr(x::esp, ov_tail));
            a.xor_(x::eax, static_cast<int32_t>(x86_oep_vm.ret_blind_k0));
            a.imul(x::eax, x::eax, static_cast<int32_t>(x86_oep_vm.sp_mul));
            a.rol(x::eax, x86_oep_vm.ret_blind_rot);
            a.mov(x::ecx, x::dword_ptr(x::esp, ov_vmh));
            a.add(x::ecx, static_cast<int32_t>(x86_oep_vm.ret_blind_k1));
            a.xor_(x::eax, x::ecx);
            a.mov(x::dword_ptr(x::esp, ov_retb), x::eax);

            // Invoke decrypted OepVm via cdecl.
            a.push(static_cast<int32_t>(ndata_rva));
            a.push(x::dword_ptr(x::esp, ov_badd + 4));
            if (x86_mvm_on)
                a.push(x::dword_ptr(x::esp, 0x3C + ov_slack + 8));
            else
                a.push(x86_is_dll ? 0 : 2);
            a.push(x::dword_ptr(x::esp, ov_vmh + 12));
            a.push(x::dword_ptr(x::esp, ov_tail + 16));
            a.push(x::dword_ptr(x::esp, ov_win + 20));
            a.push(x::dword_ptr(x::esp, ov_img + 24));
            a.call(x::ebx);
            a.add(x::esp, 28);
            a.mov(x::dword_ptr(x::esp, ov_retv), x::eax);

            // Flip RX -> RW, wipe decrypted buffer, and release.
            a.mov(x::dword_ptr(x::esp, ov_base), x::ebx);
            a.mov(x::dword_ptr(x::esp, ov_sz), static_cast<int32_t>(x86_vm_alloc_sz));
            x86_emit_nt_prot_call(ov_base, ov_sz, ov_old, 0x04u, nullptr, ov_prot);
            if ((ent8_rand32() & 1u) == 0u) {
                a.cld();
                a.mov(x::edi, x::ebx);
                a.mov(x::ecx, static_cast<int32_t>(x86_vm_code_sz));
                a.xor_(x::eax, x::eax);
                a.rep().stosb();
            } else {
                asmjit::Label vw_lp = a.newLabel();
                a.mov(x::edi, x::ebx);
                a.mov(x::ecx, static_cast<int32_t>(x86_vm_code_sz));
                a.xor_(x::eax, x::eax);
                a.bind(vw_lp);
                a.mov(x::byte_ptr(x::edi), x::al);
                a.lea(x::edi, x::dword_ptr(x::edi, 1));
                a.sub(x::ecx, 1);
                a.jnz(vw_lp);
            }
            a.mov(x::dword_ptr(x::esp, ov_base), x::ebx);
            a.mov(x::dword_ptr(x::esp, ov_old), 0);
            a.lea(x::ecx, x::dword_ptr(x::esp, ov_old));
            a.lea(x::edx, x::dword_ptr(x::esp, ov_base));
            a.push(0x8000); // MEM_RELEASE
            a.push(x::ecx);
            a.push(x::edx);
            x86_emit_push_neg1();
            a.call(x::dword_ptr(x::esp, ov_free + 16));

            a.mov(x::eax, x::dword_ptr(x::esp, ov_retv));
            a.mov(x::edx, x::dword_ptr(x::esp, ov_retb));
            a.mov(x::ebp, x::dword_ptr(x::esp, ov_img));
            a.mov(x::edi, x::dword_ptr(x::esp, ov_win));  // win_mix
            a.mov(x::esi, x::dword_ptr(x::esp, ov_tail)); // tail_fnv
            a.mov(x::ebx, x::dword_ptr(x::esp, ov_vmh));  // vm_fnv
            a.add(x::esp, 0x38 + ov_slack);
            asmjit::Label x86_vm_ok = a.newLabel();
            a.jmp(x86_vm_ok);
            a.bind(x86_vm_bad);
            a.ud2();
            a.bind(x86_vm_ok);
        } else {
            a.push(x::eax); // save vm_code VA at [esp], bad_delta at [esp+4], img_base at [esp+8]

            // Hash entire VM engine code [0..x86_vm_code_sz) into ebx.
            asmjit::Label vmh32_l = a.newLabel();
            a.mov(x::ebx, x::eax);
            a.mov(x::ecx, static_cast<int32_t>(x86_vm_code_sz));
            a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
            a.bind(vmh32_l);
            a.movzx(x::edx, x::byte_ptr(x::ebx));
            a.xor_(x::eax, x::edx);
            a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x::eax, seal_hash_rot_);
            a.inc(x::ebx);
            a.dec(x::ecx);
            a.jnz(vmh32_l);

            a.mov(x::ebx, x::eax);
            a.pop(x::ecx);
            a.pop(x::edx);

            a.mov(x::eax, x::edi);
            a.xor_(x::eax, x::esi);
            a.xor_(x::eax, static_cast<int32_t>(x86_oep_vm.ret_blind_k0));
            a.imul(x::eax, x::eax, static_cast<int32_t>(x86_oep_vm.sp_mul));
            a.rol(x::eax, x86_oep_vm.ret_blind_rot);
            a.push(x::ecx);
            a.mov(x::ecx, x::ebx);
            a.add(x::ecx, static_cast<int32_t>(x86_oep_vm.ret_blind_k1));
            a.xor_(x::eax, x::ecx);
            a.pop(x::ecx);
            a.push(x::eax);

            a.push(static_cast<int32_t>(ndata_rva));
            a.push(x::edx);
            a.push(x86_is_dll ? 0 : 2);
            a.push(x::ebx);
            a.push(x::esi);
            a.push(x::edi);
            a.push(x::ebp);
            a.call(x::ecx);
            a.add(x::esp, 28);
            a.pop(x::edx);
            a.pop(x::ebp);
        }
        asmjit::Label vm32_ok = a.newLabel();
        a.cmp(x::eax, x::edx);
        a.jne(vm32_ok);
        a.ud2();
        a.bind(vm32_ok);
        a.xor_(x::eax, x::edx);
        if (x86_mvm_on) {
            a.mov(x::ecx, x::eax);
            a.xor_(x::ecx, x::edi);
            a.xor_(x::ecx, x::ebx);
            a.imul(x::ecx, x::ecx, static_cast<int32_t>(rt_k_mul));
            a.rol(x::ecx, 11);
            a.xor_(x::esi, static_cast<int32_t>(rt_k_add));
            a.add(x::ecx, x::esi);
            a.xor_(x::ecx, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rt_share_rva)));
            a.mov(x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rt_key_rva)), x::ecx);
        }
        a.xor_(x::edx, x::edx);
        a.add(x::eax, x::ebp);
        if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
            asmjit::Label x86_t_ok = a.newLabel();
            a.cmp(x::byte_ptr(x::eax), static_cast<int8_t>(0xCC));
            a.jne(x86_t_ok);
            a.ud2();
            a.bind(x86_t_ok);
        }
        if (x86_mvm_on) {
            a.ret();
        } else {
            a.mov(x::dword_ptr(x::esp, x86_ret_slot), x::eax);
            if (x86_wrap_tls) {
                asmjit::Label x86_ep_mode2 = a.newLabel();
                a.pop(x::ecx);
                a.test(x::ecx, x::ecx);
                a.jz(x86_ep_mode2);
                a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ +
                                                                        offsetof(Ent8SealHeader, session_salt))));
                a.xor_(x::eax, static_cast<int32_t>(x86_tls_cb0_rva ^ hdr.session_salt));
                a.add(x::eax, x::ebp);
                a.mov(x::dword_ptr(x::esp, 36), x::eax);
                a.bind(x86_ep_mode2);
            }
            a.popad();
            a.popfd();
            a.ret();
        }
    }
    const uint32_t x86_xfer_end_off = static_cast<uint32_t>(ch.textSection()->buffer().size());

    // Shared x86-32 PEB export resolver: ecx = keyed API hash; edx = 1 (ntdll only) or 0 (k32/kbase/ntdll).
    auto emit_x86_resolver = [&](asmjit::Label lbl, bool ntdll_only) {
        a.bind(lbl);
        a.push(x::ebx);
        a.push(x::esi);
        a.push(x::edi);
        a.push(x::ebp);
        a.push(x::ecx); // target api hash at [esp]
        asmjit::x86::Mem peb_m = x::dword_ptr(0x30);
        peb_m.setSegment(x::fs);
        a.mov(x::eax, peb_m);
        a.mov(x::eax, x::dword_ptr(x::eax, 0x0C)); // PEB.Ldr
        a.lea(x::edi, x::dword_ptr(x::eax, 0x14)); // &InMemoryOrderModuleList head
        a.mov(x::ebx, x::dword_ptr(x::edi));       // Flink
        a.push(x::edi);                            // head at [esp], hash at [esp+4]

        const uint32_t h_nt = x86_fnv1a_cstr("ntdll.dll", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        const uint32_t h_k32 = x86_fnv1a_cstr("kernel32.dll", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        const uint32_t h_kb = x86_fnv1a_cstr("kernelbase.dll", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);

        asmjit::Label m_loop = a.newLabel(), m_next = a.newLabel(), m_ok = a.newLabel(), m_nf = a.newLabel();
        asmjit::Label nm_l = a.newLabel(), nm_d = a.newLabel();
        asmjit::Label ex_l = a.newLabel(), ex_hl = a.newLabel(), ex_hd = a.newLabel(), ex_ok = a.newLabel();
        asmjit::Label ex_next_pop = a.newLabel();

        a.bind(m_loop);
        a.cmp(x::ebx, x::dword_ptr(x::esp));
        a.je(m_nf);
        a.mov(x::esi, x::dword_ptr(x::ebx, 0x28)); // BaseDllName.Buffer
        a.movzx(x::ecx, x::word_ptr(x::ebx, 0x24));
        a.test(x::esi, x::esi);
        a.jz(m_next);
        a.shr(x::ecx, 1);
        a.test(x::ecx, x::ecx);
        a.jz(m_next);
        a.mov(x::eax, (int32_t)seal_hash_basis_);
        a.bind(nm_l);
        a.movzx(x::edx, x::word_ptr(x::esi));
        a.cmp(x::edx, 'A');
        asmjit::Label no_lc = a.newLabel();
        a.jb(no_lc);
        a.cmp(x::edx, 'Z');
        a.ja(no_lc);
        a.add(x::edx, 32);
        a.bind(no_lc);
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, (int32_t)seal_hash_prime_);
        a.rol(x::eax, seal_hash_rot_);
        a.add(x::esi, 2);
        a.dec(x::ecx);
        a.jnz(nm_l);
        a.bind(nm_d);
        a.cmp(x::eax, (int32_t)h_nt);
        a.je(m_ok);
        if (!ntdll_only) {
            a.cmp(x::eax, (int32_t)h_k32);
            a.je(m_ok);
            a.cmp(x::eax, (int32_t)h_kb);
            a.je(m_ok);
        }
        a.jmp(m_next);

        a.bind(m_ok);
        a.mov(x::ebp, x::dword_ptr(x::ebx, 0x10)); // DllBase
        a.test(x::ebp, x::ebp);
        a.jz(m_next);
        a.mov(x::edx, x::dword_ptr(x::ebp, 0x3C)); // e_lfanew
        a.add(x::edx, x::ebp);                     // IMAGE_NT_HEADERS32
        a.mov(x::eax, x::dword_ptr(x::edx, 0x78)); // ExportDir RVA
        a.mov(x::ecx, x::dword_ptr(x::edx, 0x7C)); // ExportDir Size
        a.test(x::eax, x::eax);
        a.jz(m_next);
        a.push(x::ecx); // [esp]=exp_sz, [esp+4]=exp_rva, [esp+8]=head, [esp+12]=target_hash
        a.push(x::eax);
        a.add(x::eax, x::ebp);
        a.mov(x::esi, x::eax);                     // IMAGE_EXPORT_DIRECTORY
        a.mov(x::ecx, x::dword_ptr(x::esi, 0x18)); // NumberOfNames
        a.bind(ex_l);
        a.test(x::ecx, x::ecx);
        a.jz(ex_next_pop);
        a.dec(x::ecx);
        a.push(x::ecx);
        a.mov(x::edi, x::dword_ptr(x::esi, 0x20)); // AddressOfNames
        a.add(x::edi, x::ebp);
        a.mov(x::edi, x::dword_ptr(x::edi, x::ecx, 2));
        a.add(x::edi, x::ebp);
        a.mov(x::eax, (int32_t)seal_hash_basis_);
        a.bind(ex_hl);
        a.movzx(x::edx, x::byte_ptr(x::edi));
        a.test(x::edx, x::edx);
        a.jz(ex_hd);
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, (int32_t)seal_hash_prime_);
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::edi);
        a.jmp(ex_hl);
        a.bind(ex_hd);
        a.pop(x::ecx);
        a.cmp(x::eax, x::dword_ptr(x::esp, 12));
        a.jne(ex_l);
        a.mov(x::edi, x::dword_ptr(x::esi, 0x24)); // AddressOfNameOrdinals
        a.add(x::edi, x::ebp);
        a.movzx(x::ecx, x::word_ptr(x::edi, x::ecx, 1));
        a.mov(x::edi, x::dword_ptr(x::esi, 0x1C)); // AddressOfFunctions
        a.add(x::edi, x::ebp);
        a.mov(x::eax, x::dword_ptr(x::edi, x::ecx, 2));
        // Skip forwarder string RVAs inside [exp_rva, exp_rva + exp_sz)
        a.mov(x::edx, x::dword_ptr(x::esp, 0));
        a.mov(x::edi, x::dword_ptr(x::esp, 4));
        a.add(x::edi, x::edx);
        a.cmp(x::eax, x::edx);
        a.jb(ex_ok);
        a.cmp(x::eax, x::edi);
        a.jb(ex_next_pop);
        a.bind(ex_ok);
        a.add(x::esp, 16); // exp_rva, exp_sz, head, target_hash
        a.add(x::eax, x::ebp);
        a.pop(x::ebp);
        a.pop(x::edi);
        a.pop(x::esi);
        a.pop(x::ebx);
        a.ret();

        a.bind(ex_next_pop);
        a.add(x::esp, 8);
        a.bind(m_next);
        a.mov(x::ebx, x::dword_ptr(x::ebx));
        a.jmp(m_loop);

        a.bind(m_nf);
        a.add(x::esp, 8); // head, target_hash
        a.pop(x::ebp);
        a.pop(x::edi);
        a.pop(x::esi);
        a.pop(x::ebx);
        a.xor_(x::eax, x::eax);
        a.ret();
    };

    emit_x86_resolver(nt_find_lbl, true);
    emit_x86_resolver(resolver_lbl, false);

    const auto& sb = ch.textSection()->buffer();
    if ((uint64_t)x86_stub_off + sb.size() > 8192u || (uint64_t)stub_rva + sb.size() > buf_sz)
        throw runtime_error("x86: entry stub exceeded 8192 bytes");
    memcpy(buf + stub_rva, sb.data(), sb.size());
    if (x86_wrap_tls && x86_tls_thunk_rva != 0u && static_cast<uint64_t>(x86_tls_cb_arr_rva) + 4u <= buf_sz) {
        const uint32_t patched_cb0 = img_base32 + x86_tls_thunk_rva;
        memcpy(buf + x86_tls_cb_arr_rva, &patched_cb0, 4u);
    }
    {
        const uint32_t stub_end = x86_stub_off + static_cast<uint32_t>(sb.size());
        const uint32_t sg_rva = sec_stub->VirtualAddress + stub_end;
        const uint32_t sg_len = (stub_end < 8192u) ? (8192u - stub_end) : 0u;
        if (sg_len > 0u)
            fill_prng_decoy(buf + sg_rva, sg_len);
        const uint32_t sg_fnv =
            (sg_len > 0u) ? (x86_fnv1a_span(buf + sg_rva, sg_len, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_) ^
                             hdr.session_salt)
                          : 0u;
        if (x86_sg_rva_end >= 4 && x86_sg_rva_end <= sb.size())
            memcpy(buf + stub_rva + x86_sg_rva_end - 4, &sg_rva, 4);
        if (x86_sg_len_end >= 4 && x86_sg_len_end <= sb.size())
            memcpy(buf + stub_rva + x86_sg_len_end - 4, &sg_len, 4);
        if (x86_sg_fnv_end >= 4 && x86_sg_fnv_end <= sb.size())
            memcpy(buf + stub_rva + x86_sg_fnv_end - 4, &sg_fnv, 4);

        const uint32_t sec_align = max<uint32_t>(pe->section_alignment(), 1u);
        const uint32_t trimmed_code = (total_size_used + sec_align - 1u) & ~(sec_align - 1u);
        const uint32_t ct_rva = sec_code->VirtualAddress + total_size_used;
        const uint32_t ct_len = (trimmed_code > total_size_used && trimmed_code <= sec_code->SizeOfRawData &&
                                 static_cast<uint64_t>(sec_code->VirtualAddress) + trimmed_code <= buf_sz)
                                    ? (trimmed_code - total_size_used)
                                    : 0u;
        if (ct_len > 0u)
            fill_prng_decoy(buf + ct_rva, ct_len);
        const uint32_t ct_fnv =
            (ct_len > 0u) ? (x86_fnv1a_span(buf + ct_rva, ct_len, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_) ^
                             hdr.session_salt)
                          : 0u;
        if (x86_ct_rva_end >= 4 && x86_ct_rva_end <= sb.size())
            memcpy(buf + stub_rva + x86_ct_rva_end - 4, &ct_rva, 4);
        if (x86_ct_len_end >= 4 && x86_ct_len_end <= sb.size())
            memcpy(buf + stub_rva + x86_ct_len_end - 4, &ct_len, 4);
        if (x86_ct_fnv_end >= 4 && x86_ct_fnv_end <= sb.size())
            memcpy(buf + stub_rva + x86_ct_fnv_end - 4, &ct_fnv, 4);
        if (pe->section_count() > 0) {
            auto* last_sec = &pe->first_section()[pe->section_count() - 1];
            const uint32_t final_soi = (last_sec == sec_code && last_sec->Misc.VirtualSize > trimmed_code)
                                           ? (pe->size_of_image() - (last_sec->Misc.VirtualSize - trimmed_code))
                                           : pe->size_of_image();
            const uint32_t final_vsz = (last_sec == sec_code) ? trimmed_code : last_sec->Misc.VirtualSize;
            const uint32_t m_soi = final_soi ^ hdr.session_salt;
            const uint32_t m_vsz = final_vsz ^ hdr.session_salt;
            if (x86_soi_end >= 4 && x86_soi_end <= sb.size())
                memcpy(buf + stub_rva + x86_soi_end - 4, &m_soi, 4);
            if (x86_lvsz_end >= 4 && x86_lvsz_end <= sb.size())
                memcpy(buf + stub_rva + x86_lvsz_end - 4, &m_vsz, 4);
        }
    }

    // Patch stub epilogue/transfer tail & target prologue integrity checks into x86 OepVm before hashing it.
    const uint32_t x86_epi_len = (x86_xfer_end_off > hash_end_off) ? (x86_xfer_end_off - (uint32_t)hash_end_off) : 0u;
    const uint32_t x86_epi_rva = stub_rva + (uint32_t)hash_end_off;
    const uint32_t x86_epi_fnv =
        (x86_epi_len > 0u) ? x86_oep_vm.hash_span_vm(buf + stub_rva + hash_end_off, x86_epi_len) : 0u;
    uint32_t x86_prolog_len = 0u, x86_prolog_fnv = 0u;
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE && (uint64_t)orig_ep + 8u <= buf_sz) {
        bool hits_r = false;
        for (const auto& rr : x86_all_relocs) {
            if (rr.first < orig_ep + 8u && rr.second > orig_ep) {
                hits_r = true;
                break;
            }
        }
        if (!hits_r) {
            x86_prolog_len = 8u;
            x86_prolog_fnv = x86_oep_vm.hash_span_vm(buf + orig_ep, x86_prolog_len);
        }
    }
    ent8::oep::Plan::patch_integrity_checks(x86_oep_eng, x86_epi_rva, x86_epi_len, x86_epi_fnv, x86_prolog_len,
                                            x86_prolog_fnv);
    ent8::oep::Plan::patch_decoy_fnv(x86_oep_eng, x86_oep_vm.hash_decoy_ndata(buf + ndata_rva, x86_oep_slots, true));

    hdr.stub_rva = stub_rva ^ (hdr.session_salt ^ kSealDomStubRva);
    hdr.stub_len = static_cast<uint32_t>(hash_end_off) ^ (hdr.session_salt ^ kSealDomStubLen);
    const uint32_t real_hash =
        x86_fnv1a_span(buf + stub_rva, hash_end_off, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    const uint32_t real_vm_hash = x86_fnv1a_span(x86_oep_eng.code.data(), x86_oep_eng.code.size(), seal_hash_basis_,
                                                 seal_hash_prime_, seal_hash_rot_);
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
        uint32_t ek = ((x86_win_mix ^ real_hash) * x86_vm_enc_mul) ^ hdr.session_salt ^ x86_vm_enc_add;
        vector<uint8_t> enc_vm = x86_oep_eng.code;
        for (size_t i = 0; i < enc_vm.size(); ++i) {
            ek = _rotl(ek * x86_vm_ks_mul + x86_vm_ks_add, 7);
            enc_vm[i] ^= static_cast<uint8_t>(ek);
        }
        memcpy(buf + x86_code_rva, enc_vm.data(), enc_vm.size());
    } else {
        memcpy(buf + x86_code_rva, x86_oep_eng.code.data(), x86_oep_eng.code.size());
    }
    uint32_t x86_state[8]{};
    x86_oep_vm.derive_state(x86_win_mix, real_hash, real_vm_hash, x86_key_shares, 0u, x86_state);
    const auto x86_htab = x86_oep_vm.emit_encrypted_htab(x86_oep_eng.raw_handler_offs, x86_state);
    const auto x86_sbox = x86_oep_vm.emit_encrypted_sbox(x86_state);
    const auto x86_bc = x86_oep_vm.emit_bytecode(x86_state);
    if (x86_htab.size() != x86_vm_htab_sz || x86_sbox.size() != x86_vm_sbox_sz || x86_bc.size() != x86_bc_sz)
        throw runtime_error("x86: OEP VM blob size mismatch");
    memcpy(buf + x86_htab_rva, x86_htab.data(), x86_htab.size());
    memcpy(buf + x86_sbox_rva, x86_sbox.data(), x86_sbox.size());
    memcpy(buf + x86_bc_rva, x86_bc.data(), x86_bc.size());

    const uint32_t x86_masked_code =
        x86_code_rva ^ x86_oep_vm.compute_code_mask(x86_win_mix, real_hash, x86_key_shares[0]);
    const uint32_t x86_masked_htab = x86_htab_rva ^ x86_oep_vm.ptr_mask ^ x86_state[2];
    const uint32_t x86_masked_sbox = x86_sbox_rva ^ x86_oep_vm.ptr_mask ^ x86_state[3];
    const uint32_t x86_masked_bc = x86_bc_rva ^ x86_oep_vm.ptr_mask ^ x86_state[4];
    const uint32_t x86_masked_cnt = x86_oep_vm.bytecode_count() ^ x86_oep_vm.ptr_mask ^ x86_state[5];
    memcpy(buf + ndata_rva + x86_oep_slots.vm_code_off, &x86_masked_code, 4);
    memcpy(buf + ndata_rva + x86_oep_slots.vm_htab_off, &x86_masked_htab, 4);
    memcpy(buf + ndata_rva + x86_oep_slots.vm_sbox_off, &x86_masked_sbox, 4);
    memcpy(buf + ndata_rva + x86_oep_slots.vm_bc_off, &x86_masked_bc, 4);
    memcpy(buf + ndata_rva + x86_oep_slots.vm_bc_cnt_off, &x86_masked_cnt, 4);

    const auto [x86_acc_sh, x86_aux_sh] = x86_oep_vm.encode_target(orig_ep, x86_state, 0u);
    uint32_t x86_check = 0u;
    if (!x86_oep_vm.run_ref(x86_bc, x86_sbox, x86_acc_sh, x86_aux_sh, x86_state, 0u, x86_check) || x86_check != orig_ep)
        throw runtime_error("x86: OEP VM reference check failed");
    for (size_t i = 0; i < 4; ++i) {
        memcpy(buf + ndata_rva + x86_oep_slots.ep_acc_offs[i], &x86_acc_sh[i], 4);
        memcpy(buf + ndata_rva + x86_oep_slots.ep_aux_offs[i], &x86_aux_sh[i], 4);
    }
    hdr.sealed_stub_fnv = real_hash ^ seal_mask_mul_;
    hdr.tamper_cookie = (cookie_ok_ ^ kPreInitCookiePoison) ^ hdr.session_salt;
    if (x86_mvm_on && x86_rt_share_rva != 0u) {
        const uint32_t oep_digest =
            _rotl((orig_ep ^ x86_win_mix ^ real_vm_hash) * rt_k_mul, 11) + (real_hash ^ rt_k_add);
        const uint32_t rt_share = rt_key_exp ^ oep_digest;
        memcpy(buf + x86_rt_share_rva, &rt_share, 4u);
    }
    memcpy(buf + ndata_seal_rva_, &hdr, sizeof(hdr));

    pe->set_entry_rva(stub_rva);
    last_enc_strings = str_cnt;
    last_hidden_imports = iat_cnt;
    summary_.fns_total = static_cast<uint32_t>(functions.size());
    summary_.fns_protected = stat_fns;
    summary_.fns_virtualized = stat_vm;
    summary_.fns_skipped = (functions.size() > stat_fns) ? static_cast<uint32_t>(functions.size() - stat_fns) : 0u;
    summary_.loops_obfuscated = stat_loop_obf;
    summary_.loop_hoisted = stat_loop_hoist;
    summary_.enc_strings = str_cnt;
    summary_.lazy_strings = ephem_cnt;
    summary_.ephemeral_strings = ephem_cnt;
    summary_.hidden_imports = iat_cnt;
    summary_.seal_windows = hdr.win_count;
    summary_.cfg_cleared = (pe && !pe->has_cfg());
    dbg_log("[dbg] x86 summary: fns=%u vm=%u mvm=%u superop=%u mut=%u opaque=%u desync=%u loops=%u hoist=%u "
            "lazy_fns=%zu hl_moved=%u enc_str=%u ephem_str=%u hidden_iat=%u stub=%zu\n",
            stat_fns, stat_vm, stat_mvm, stat_superop, stat_mut, stat_op, stat_desync, stat_loop_obf, stat_loop_hoist,
            x86_lazy_recs.size(), moved_hl_count, str_cnt, ephem_cnt, iat_cnt, sb.size());
}
