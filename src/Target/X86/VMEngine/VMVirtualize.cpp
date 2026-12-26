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
#include "ent8/Analysis/SemanticBridge.hpp"
#include <algorithm>
#include <array>
#include <deque>
#include <numeric>
#include <random>

using namespace std;

#include "VMVirtualizeInternal.hpp"

using namespace ent8_vm;

static int mnemonic_to_jcc_cc(ZydisMnemonic mn) {
    switch (mn) {
    case ZYDIS_MNEMONIC_JO:
        return 0;
    case ZYDIS_MNEMONIC_JNO:
        return 1;
    case ZYDIS_MNEMONIC_JB:
        return 2;
    case ZYDIS_MNEMONIC_JNB:
        return 3;
    case ZYDIS_MNEMONIC_JZ:
        return 4;
    case ZYDIS_MNEMONIC_JNZ:
        return 5;
    case ZYDIS_MNEMONIC_JBE:
        return 6;
    case ZYDIS_MNEMONIC_JNBE:
        return 7;
    case ZYDIS_MNEMONIC_JS:
        return 8;
    case ZYDIS_MNEMONIC_JNS:
        return 9;
    case ZYDIS_MNEMONIC_JP:
        return 10;
    case ZYDIS_MNEMONIC_JNP:
        return 11;
    case ZYDIS_MNEMONIC_JL:
        return 12;
    case ZYDIS_MNEMONIC_JNL:
        return 13;
    case ZYDIS_MNEMONIC_JLE:
        return 14;
    case ZYDIS_MNEMONIC_JNLE:
        return 15;
    default:
        return -1;
    }
}

static void emit_leading_vm_noise(VmSite& s, Ent8FastRng& rng) {
    const uint32_t lead_n = 1u + (rng() % 2u);
    for (uint32_t li = 0; li < lead_n; ++li) {
        const uint32_t pick = rng() % 3u;
        if (pick == 0u) {
            s.plain_bc.push_back(s.op_map[VM_NOP_JUNK]);
            s.used_ops[VM_NOP_JUNK] = true;
            s.plain_bc.push_back((uint8_t)(rng() & 0xFFu));
        } else if (pick == 1u) {
            const uint8_t skip_n = (uint8_t)(2u + (rng() % 3u));
            s.plain_bc.push_back(s.op_map[VM_SKIP_FWD]);
            s.plain_bc.push_back(skip_n);
            for (uint8_t k = 0; k < skip_n; ++k)
                s.plain_bc.push_back((uint8_t)(rng() & 0xFFu));
            s.used_ops[VM_SKIP_FWD] = true;
        } else {
            const uint8_t delta = (uint8_t)((rng() & 0xFEu) | 1u);
            s.plain_bc.push_back(s.op_map[VM_KEY_RATCHET]);
            s.used_ops[VM_KEY_RATCHET] = true;
            s.plain_bc.push_back(delta);
            s.ratchet_points.push_back({s.plain_bc.size() - 1u, delta});
        }
    }
}

static bool try_encode_multiblock_region(const vector<Ent8Engine::CodeInsn>& insns, int unit_id, size_t start_idx,
                                         VmSite& out_site, size_t& out_count, Ent8FastRng& rng,
                                         uint64_t img_buf_base, uint64_t img_buf_size, bool allow_rip_lea,
                                         const vector<pair<uint32_t, uint32_t>>* lazy_str_spans,
                                         const vector<pair<uint32_t, uint32_t>>* nonexec_ranges) {
    if (start_idx + 2u >= insns.size())
        return false;
    const size_t max_end = min(insns.size(), start_idx + 36u);

    // Map op_id -> index across the entire function for closure checks.
    unordered_map<int, size_t> iid_to_idx;
    iid_to_idx.reserve(insns.size());
    for (size_t i = 0; i < insns.size(); ++i)
        iid_to_idx[insns[i].op_id] = i;

    static const array<uint8_t, VM_OP_COUNT> kProbeOpMap{};
    static const array<uint8_t, 16> kProbeRegPerm = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    static const VmImmBlind kProbeBlind{};

    auto is_jcc_rel = [&](const Ent8Engine::CodeInsn& ins) -> int {
        if (!ins.has_reloc || !ins.is_ctrl_xfer || ins.relative.target_unit_id != unit_id ||
            ins.relative.target_op_id == -1)
            return -1;
        return mnemonic_to_jcc_cc(ins.decoded->info.mnemonic);
    };
    auto is_jmp_rel = [&](const Ent8Engine::CodeInsn& ins) -> bool {
        return ins.decoded->info.mnemonic == ZYDIS_MNEMONIC_JMP && ins.has_reloc && ins.is_ctrl_xfer &&
               ins.relative.target_unit_id == unit_id && ins.relative.target_op_id != -1;
    };

    // Grow candidate region to the smallest closed SESE prefix containing >= 1 branch.
    size_t region_end = 0;
    size_t cur_end = start_idx + 1u;
    size_t branch_cnt = 0;
    size_t est_bc = 0;
    for (size_t i = start_idx; i < max_end && est_bc < 410u; ++i) {
        const auto& ins = insns[i];
        if (i > start_idx && ins.is_first_instruction)
            break;
        const int jcc = is_jcc_rel(ins);
        const bool is_jmp = is_jmp_rel(ins);
        if (jcc >= 0 || is_jmp) {
            auto tit = iid_to_idx.find(ins.relative.target_op_id);
            if (tit == iid_to_idx.end())
                return false;
            const size_t tidx = tit->second;
            if (tidx < start_idx || tidx > max_end)
                return false;
            if (is_jmp && tidx == i)
                return false; // reject trivial self-loop
            if (tidx > cur_end)
                cur_end = tidx;
            ++branch_cnt;
            est_bc += (jcc >= 0) ? 8u : 7u;
        } else {
            if (ins.is_ctrl_xfer)
                return false;
            array<bool, VM_OP_COUNT> p_used{};
            vector<uint8_t> p_bc;
            if (!encode_vm_insn(ins, kProbeOpMap, kProbeRegPerm, kProbeBlind, p_bc, p_used, img_buf_base, img_buf_size,
                                allow_rip_lea, lazy_str_spans, nonexec_ranges))
                return false;
            est_bc += p_bc.size();
        }
        if (i + 1u >= cur_end && branch_cnt >= 1u) {
            region_end = i + 1u;
            break;
        }
    }
    if (region_end == 0 || region_end - start_idx < 3u || branch_cnt == 0u)
        return false;

    // Verify single-entry invariant: no external instruction targets (start_idx, region_end).
    for (size_t i = 0; i < insns.size(); ++i) {
        if (i >= start_idx && i < region_end)
            continue;
        const auto& ins = insns[i];
        if (!ins.has_reloc || ins.relative.target_unit_id != unit_id || ins.relative.target_op_id == -1)
            continue;
        auto tit = iid_to_idx.find(ins.relative.target_op_id);
        if (tit != iid_to_idx.end() && tit->second > start_idx && tit->second < region_end)
            return false;
    }

    // Collect basic block boundaries inside [start_idx, region_end].
    set<size_t> bstarts;
    bstarts.insert(start_idx);
    bstarts.insert(region_end); // synthetic exit block
    for (size_t i = start_idx; i < region_end; ++i) {
        const int jcc = is_jcc_rel(insns[i]);
        const bool is_jmp = is_jmp_rel(insns[i]);
        if (jcc >= 0 || is_jmp) {
            const size_t tidx = iid_to_idx[insns[i].relative.target_op_id];
            if (tidx < start_idx || tidx > region_end)
                return false;
            bstarts.insert(tidx);
            if (i + 1u < region_end)
                bstarts.insert(i + 1u);
        }
    }
    if (bstarts.size() < 3u || bstarts.size() > 8u) // at least 2 real blocks + exit block
        return false;

    vector<size_t> blk_list(bstarts.begin(), bstarts.end());
    unordered_map<size_t, size_t> idx_to_blk;
    for (size_t b = 0; b < blk_list.size(); ++b)
        idx_to_blk[blk_list[b]] = b;
    const size_t exit_blk = blk_list.size() - 1u;

    VmSite s{};
    init_vm_site_keys(s, rng);
    s.is_multiblock = true;
    s.block_bc_offs.assign(blk_list.size(), 0u);

    vector<uint32_t> blk_seeds(blk_list.size(), 0u);
    blk_seeds[0] = (s.stream_mode < 4u) ? (uint32_t)s.key0 : s.key32;
    for (size_t b = 1; b < blk_list.size(); ++b)
        blk_seeds[b] = (rng() | 0x01010101u);

    auto emit_jmp_op = [&](VmOpKind op, int cc, size_t target_blk) {
        s.plain_bc.push_back(s.op_map[op]);
        s.used_ops[op] = true;
        if (op == VM_JCC_ABS16)
            s.plain_bc.push_back((uint8_t)cc);
        const size_t off_pos = s.plain_bc.size();
        s.plain_bc.push_back(0u);
        s.plain_bc.push_back(0u);
        s.jmp_patches.push_back({off_pos, target_blk});
        const uint32_t seed_val =
            (op == VM_JCC_ABS16) ? (blk_seeds[target_blk] ^ s.branch_seed_salt) : blk_seeds[target_blk];
        push_u32(s.plain_bc, seed_val, s.imm_blind);
    };

    emit_leading_vm_noise(s, rng);
    s.plain_bc.push_back(s.op_map[VM_FRAME_GUARD]);
    s.used_ops[VM_FRAME_GUARD] = true;

    for (size_t b = 0; b < exit_blk; ++b) {
        s.block_bc_offs[b] = s.plain_bc.size();
        if (b >= 1u)
            s.block_resets.push_back({s.block_bc_offs[b], blk_seeds[b]});

        const size_t lo = blk_list[b];
        const size_t hi = blk_list[b + 1u];
        bool ended_uncond = false;
        for (size_t i = lo; i < hi; ++i) {
            const auto& ins = insns[i];
            const int jcc = is_jcc_rel(ins);
            if (jcc >= 0) {
                const size_t tidx = iid_to_idx[ins.relative.target_op_id];
                emit_jmp_op(VM_JCC_ABS16, jcc, idx_to_blk[tidx]);
                continue;
            }
            if (is_jmp_rel(ins)) {
                const size_t tidx = iid_to_idx[ins.relative.target_op_id];
                emit_jmp_op(VM_JMP_ABS16, 0, idx_to_blk[tidx]);
                ended_uncond = true;
                break;
            }
            if (!encode_vm_insn(ins, s.op_map, s.reg_perm, s.imm_blind, s.plain_bc, s.used_ops, img_buf_base,
                                img_buf_size, allow_rip_lea, lazy_str_spans, nonexec_ranges))
                return false;
            if (s.plain_bc.size() > 470u)
                return false;
        }
        if (!ended_uncond)
            emit_jmp_op(VM_JMP_ABS16, 0, b + 1u);
    }

    // Synthetic single-exit block.
    s.block_bc_offs[exit_blk] = s.plain_bc.size();
    s.block_resets.push_back({s.block_bc_offs[exit_blk], blk_seeds[exit_blk]});
    s.plain_bc.push_back(s.op_map[VM_HALT]);

    if (s.plain_bc.size() > 510u)
        return false;
    finalize_vm_site(s, rng);
    if (s.enc_bc.size() > 512u)
        return false;

    out_site = move(s);
    out_count = region_end - start_idx;
    return true;
}

bool Ent8Engine::vm_virtualize_sequence(vector<CodeUnit>::iterator& func, vector<CodeInsn>::iterator& ins,
                                        bool multiblock_only) {
    if (ins->is_first_instruction)
        return false;

    size_t start_idx = (size_t)(ins - func->instructions.begin());
    if (start_idx + 1 >= func->instructions.size())
        return false;
    int seq_bid = func->instructions[start_idx].block_id;

    Ent8FastRng rng{};
    VmSite outer{};
    VmSite inner{};
    size_t count = 0;
    bool use_nested = false;
    bool use_multiblock = false;

    const bool is_kernel = (!pe || !pe->buffer() || pe->nt()->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE);
    const bool anti_dbg = !is_kernel;
    const bool seal_bind = (!is_kernel && ndata_seal_rva_ != 0 && pe->entry_rva() != 0);
    const uint64_t img_buf_base = (pe && pe->buffer()) ? reinterpret_cast<uint64_t>(pe->buffer()->data()) : 0ULL;
    const uint64_t img_buf_size = (pe && pe->buffer()) ? static_cast<uint64_t>(pe->buffer()->size()) : 0ULL;
    const bool allow_rip_lea = seal_bind;
    vector<pair<uint32_t, uint32_t>> nonexec_ranges;
    if (allow_rip_lea && pe && pe->nt()) {
        const auto* sh = IMAGE_FIRST_SECTION(pe->nt());
        const WORD nsec = pe->file_hdr()->NumberOfSections;
        for (WORD si = 0; si < nsec; ++si) {
            if ((sh[si].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0u)
                continue;
            const uint32_t vsz = max(sh[si].Misc.VirtualSize, sh[si].SizeOfRawData);
            if (vsz > 0u && sh[si].VirtualAddress > 0u)
                nonexec_ranges.emplace_back(sh[si].VirtualAddress, sh[si].VirtualAddress + vsz);
        }
    }

    // Attempt full multi-block closed SESE CFG lift (diamonds, if/else, short loops).
    if (try_encode_multiblock_region(func->instructions, func->unit_id, start_idx, outer, count, rng, img_buf_base,
                                     img_buf_size, allow_rip_lea, &lazy_str_spans_, &nonexec_ranges)) {
        use_multiblock = true;
    } else if (multiblock_only) {
        return false;
    } else {
        if (ins->is_ctrl_xfer)
            return false;
        if (func->instructions[start_idx + 1].block_id != seq_bid)
            return false;

        static const array<uint8_t, VM_OP_COUNT> kProbeOpMap{};
        static const array<uint8_t, 16> kProbeRegPerm = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
        static const VmImmBlind kProbeBlind{};
        {
            array<bool, VM_OP_COUNT> probe_used{};
            vector<uint8_t> probe_bc;
            probe_bc.reserve(24);
            if (!encode_vm_insn(func->instructions[start_idx], kProbeOpMap, kProbeRegPerm, kProbeBlind, probe_bc,
                                probe_used, img_buf_base, img_buf_size, allow_rip_lea, &lazy_str_spans_,
                                &nonexec_ranges))
                return false;
            if (!encode_vm_insn(func->instructions[start_idx + 1], kProbeOpMap, kProbeRegPerm, kProbeBlind, probe_bc,
                                probe_used, img_buf_base, img_buf_size, allow_rip_lea, &lazy_str_spans_,
                                &nonexec_ranges))
                return false;
        }

        unordered_set<int> branch_targets;
        branch_targets.reserve(func->instructions.size() / 4u + 8u);
        for (const auto& other : func->instructions) {
            if (other.has_reloc && other.relative.target_op_id != -1)
                branch_targets.insert(other.relative.target_op_id);
        }

        {
            array<bool, VM_OP_COUNT> probe_used{};
            vector<uint8_t> probe_bc;
            probe_bc.reserve(512);
            for (size_t k = 0; k < 28 && (start_idx + k) < func->instructions.size() && probe_bc.size() < 420; ++k) {
                const auto& cand = func->instructions[start_idx + k];
                if (k > 0) {
                    if (cand.block_id != seq_bid)
                        break;
                    if (branch_targets.count(cand.op_id))
                        break;
                }
                if (!encode_vm_insn(cand, kProbeOpMap, kProbeRegPerm, kProbeBlind, probe_bc, probe_used, img_buf_base,
                                    img_buf_size, allow_rip_lea, &lazy_str_spans_, &nonexec_ranges))
                    break;
                ++count;
            }
        }
        if (count < 2)
            return false;

        init_vm_site_keys(outer, rng);
        emit_leading_vm_noise(outer, rng);
        outer.plain_bc.push_back(outer.op_map[VM_FRAME_GUARD]);
        outer.used_ops[VM_FRAME_GUARD] = true;

        const size_t seq_end = start_idx + count;
        if (count >= 4 && (rng() % 2u) == 0u) {
            const size_t inner_len = (count >= 6 && (rng() & 1u) == 0u) ? 3u : 2u;
            const size_t max_lo = count - inner_len - 1u;
            const size_t split_lo = start_idx + 1u + (max_lo > 1u ? (rng() % max_lo) : 0u);
            const size_t split_hi = split_lo + inner_len;
            init_vm_site_keys(inner, rng);
            emit_leading_vm_noise(inner, rng);
            inner.plain_bc.push_back(inner.op_map[VM_FRAME_GUARD]);
            inner.used_ops[VM_FRAME_GUARD] = true;
            if (encode_vm_slice(func->instructions, start_idx, split_lo, outer, rng, img_buf_base, img_buf_size,
                                allow_rip_lea, &lazy_str_spans_, &nonexec_ranges) &&
                encode_vm_slice(func->instructions, split_lo, split_hi, inner, rng, img_buf_base, img_buf_size,
                                allow_rip_lea, &lazy_str_spans_, &nonexec_ranges)) {
                outer.plain_bc.push_back(outer.op_map[VM_NESTED_EXEC]);
                outer.used_ops[VM_NESTED_EXEC] = true;
                if (encode_vm_slice(func->instructions, split_hi, seq_end, outer, rng, img_buf_base, img_buf_size,
                                    allow_rip_lea, &lazy_str_spans_, &nonexec_ranges) &&
                    outer.plain_bc.size() <= 508u && inner.plain_bc.size() <= 508u) {
                    finalize_vm_site(outer, rng);
                    finalize_vm_site(inner, rng);
                    use_nested = (outer.enc_bc.size() <= 512u && inner.enc_bc.size() <= 512u);
                }
            }
            if (!use_nested) {
                outer = VmSite{};
                init_vm_site_keys(outer, rng);
                emit_leading_vm_noise(outer, rng);
                outer.plain_bc.push_back(outer.op_map[VM_FRAME_GUARD]);
                outer.used_ops[VM_FRAME_GUARD] = true;
            }
        }
        if (!use_nested) {
            if (!encode_vm_slice(func->instructions, start_idx, seq_end, outer, rng, img_buf_base, img_buf_size,
                                 allow_rip_lea, &lazy_str_spans_, &nonexec_ranges))
                return false;
            if (outer.plain_bc.size() > 510u)
                return false;
            finalize_vm_site(outer, rng);
            if (outer.enc_bc.size() > 512u)
                return false;
        }
    }
    if (use_multiblock) {
        dbg_log("[dbg] vm_multiblock: fn='%s' insns=%zu blks=%zu bc=%zu\n", func->name.c_str(), count,
                outer.block_bc_offs.size() - 1u, outer.enc_bc.size());
    }

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    asmjit::Label loop_lbl = a.newLabel();
    asmjit::Label done_lbl = a.newLabel();
    asmjit::Label trap_lbl = a.newLabel();

    const x86::Gp host_regs[16] = {x86::rax, x86::rcx, x86::rdx, x86::rbx, x86::rsp, x86::rbp, x86::rsi, x86::rdi,
                                   x86::r8,  x86::r9,  x86::r10, x86::r11, x86::r12, x86::r13, x86::r14, x86::r15};
    array<int, 15> save_order = {0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    array<int, 15> rest_order = save_order;
    shuffle(save_order.begin(), save_order.end(), rng);
    shuffle(rest_order.begin(), rest_order.end(), rng);
    const int32_t fs = static_cast<int32_t>(outer.frame_size);
    const int32_t off_fl = static_cast<int32_t>(outer.off_vflags);
    const int32_t off_bc = static_cast<int32_t>(outer.off_bc_base);
    const int32_t off_vm = static_cast<int32_t>(outer.off_vreg_mask);
    const int32_t off_ib = static_cast<int32_t>(outer.off_img_base);
    // Use strictly flag-preserving LEA sequences so incoming RFLAGS survive into pushfq().
    const uint8_t frame_alloc_mode = static_cast<uint8_t>(rng() % 3u);
    if (frame_alloc_mode == 0u) {
        a.lea(x86::rsp, x86::ptr(x86::rsp, -fs));
    } else if (frame_alloc_mode == 1u) {
        const int32_t part = static_cast<int32_t>(64u + (rng() % 6u) * 8u);
        a.lea(x86::rsp, x86::ptr(x86::rsp, -part));
        a.lea(x86::rsp, x86::ptr(x86::rsp, -(fs - part)));
    } else {
        const int32_t p1 = static_cast<int32_t>(32u + (rng() % 4u) * 8u);
        const int32_t p2 = static_cast<int32_t>(32u + (rng() % 4u) * 8u);
        a.lea(x86::rsp, x86::ptr(x86::rsp, -p1));
        a.lea(x86::rsp, x86::ptr(x86::rsp, -p2));
        a.lea(x86::rsp, x86::ptr(x86::rsp, -(fs - p1 - p2)));
    }
    const uint8_t frame_mode = (uint8_t)(rng() % 2u);
    if (frame_mode == 0u) {
        for (int i : save_order)
            a.mov(x86::qword_ptr(x86::rsp, (int)outer.reg_perm[(size_t)i] * 8), host_regs[i]);
        a.pushfq();
        a.pop(x86::qword_ptr(x86::rsp, off_fl));
    } else {
        for (int i : save_order)
            a.mov(x86::qword_ptr(x86::rsp, (int)outer.reg_perm[(size_t)i] * 8), host_regs[i]);
        a.pushfq();
        a.pop(x86::rax);
        a.mov(x86::qword_ptr(x86::rsp, off_fl), x86::rax);
    }

    a.lea(x86::rax, x86::ptr(x86::rsp, fs));
    a.mov(x86::qword_ptr(x86::rsp, (int)outer.reg_perm[4] * 8), x86::rax);
    a.lea(x86::r14, x86::ptr(x86::rsp));

    vector<pair<size_t, size_t>> bc_spans;
    vector<const vector<uint8_t>*> bc_blobs;
    deque<vector<uint8_t>> raw_storage;
    vector<size_t> seal_lea_offs;
    bc_spans.reserve(8);
    bc_blobs.reserve(8);
    seal_lea_offs.reserve(2);
    emit_vm_core(outer, use_nested ? &inner : nullptr, seal_bind, anti_dbg, a, ch, loop_lbl, done_lbl, trap_lbl,
                 bc_spans, bc_blobs, raw_storage, seal_lea_offs, rng, cookie_ok_, ndata_seal_rva_);

    a.bind(done_lbl);
    // Use strictly flag-preserving LEA sequences because emit_frame_free runs after popfq().
    const uint8_t frame_free_mode = static_cast<uint8_t>(rng() % 3u);
    auto emit_frame_free = [&]() {
        if (frame_free_mode == 0u) {
            a.lea(x86::rsp, x86::ptr(x86::rsp, fs));
        } else if (frame_free_mode == 1u) {
            const int32_t part = static_cast<int32_t>(64u + (rng() % 6u) * 8u);
            a.lea(x86::rsp, x86::ptr(x86::rsp, part));
            a.lea(x86::rsp, x86::ptr(x86::rsp, fs - part));
        } else {
            const int32_t p1 = static_cast<int32_t>(32u + (rng() % 4u) * 8u);
            const int32_t p2 = static_cast<int32_t>(32u + (rng() % 4u) * 8u);
            a.lea(x86::rsp, x86::ptr(x86::rsp, p1));
            a.lea(x86::rsp, x86::ptr(x86::rsp, p2));
            a.lea(x86::rsp, x86::ptr(x86::rsp, fs - p1 - p2));
        }
    };
    if (frame_mode == 0u) {
        a.mov(x86::rax, x86::qword_ptr(x86::rsp, off_fl));
        a.mov(x86::qword_ptr(x86::rsp, off_fl), 0);
        a.mov(x86::qword_ptr(x86::rsp, off_bc), 0);
        a.mov(x86::qword_ptr(x86::rsp, off_vm), 0);
        a.mov(x86::qword_ptr(x86::rsp, off_ib), 0);
        a.push(x86::rax);
        for (int i : rest_order) {
            const int slot_off = (int)outer.reg_perm[(size_t)i] * 8;
            a.mov(host_regs[i], x86::qword_ptr(x86::rsp, slot_off + 8));
            a.mov(x86::qword_ptr(x86::rsp, slot_off + 8), 0);
        }
        a.mov(x86::qword_ptr(x86::rsp, (int)outer.reg_perm[4] * 8 + 8), 0);
        a.popfq();
        emit_frame_free();
    } else {
        a.mov(x86::rax, x86::qword_ptr(x86::rsp, off_fl));
        a.mov(x86::qword_ptr(x86::rsp, off_fl), 0);
        a.mov(x86::qword_ptr(x86::rsp, off_bc), 0);
        a.mov(x86::qword_ptr(x86::rsp, off_vm), 0);
        a.mov(x86::qword_ptr(x86::rsp, off_ib), 0);
        a.push(x86::rax);
        a.popfq();
        for (int i : rest_order) {
            const int slot_off = (int)outer.reg_perm[(size_t)i] * 8;
            a.mov(host_regs[i], x86::qword_ptr(x86::rsp, slot_off));
            a.mov(x86::qword_ptr(x86::rsp, slot_off), 0);
        }
        a.mov(x86::qword_ptr(x86::rsp, (int)outer.reg_perm[4] * 8), 0);
        emit_frame_free();
    }

    const uint8_t* bytes = ch.textSection()->buffer().data();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0 || bc_spans.empty())
        return false;

    // Split emitted buffer around all raw encrypted bytecode spans while recording
    // exact CodeHolder offsets so branches and seal LEA targets resolve across spans.
    vector<Ent8Engine::CodeInsn> combined;
    vector<size_t> combined_ch_offs;
    unordered_map<int64_t, int> ch_off_to_inst_id;
    const uint64_t seal_va = seal_bind ? ((uint64_t)pe->buffer()->data() + ndata_seal_rva_) : 0ULL;

    size_t cursor = 0;
    for (size_t si = 0; si <= bc_spans.size(); ++si) {
        const size_t seg_end = (si < bc_spans.size()) ? bc_spans[si].first : sz;
        if (seg_end < cursor || seg_end > sz)
            return false;
        if (seg_end > cursor) {
            auto seg = this->disassemble_blob(bytes + cursor, (uint32_t)(seg_end - cursor));
            if (seg.empty())
                return false;
            size_t local_off = 0;
            for (auto& ji : seg) {
                const size_t abs_off = cursor + local_off;
                ji.block_id = seq_bid;
                ch_off_to_inst_id[(int64_t)abs_off] = ji.op_id;
                combined_ch_offs.push_back(abs_off);
                combined.push_back(move(ji));
                local_off += combined.back().decoded->info.length;
            }
        }
        if (si < bc_spans.size()) {
            Ent8Engine::CodeInsn bc_ins{};
            bc_ins.load(func->unit_id, {0x90});
            bc_ins.block_id = seq_bid;
            bc_ins.bytes = *bc_blobs[si];
            bc_ins.decoded->info.length = (ZyanU8)bc_blobs[si]->size();
            bc_ins.decoded->info.mnemonic = ZYDIS_MNEMONIC_NOP;
            bc_ins.orig_va = 0;
            bc_ins.has_reloc = false;
            bc_ins.is_ctrl_xfer = false;
            bc_ins.relative.target_op_id = -1;
            combined_ch_offs.push_back(bc_spans[si].first);
            combined.push_back(move(bc_ins));
            cursor = bc_spans[si].second;
        }
    }
    if (combined.empty())
        return false;

    for (size_t i = 0; i < combined.size(); ++i) {
        auto& ji = combined[i];
        const size_t abs_off = combined_ch_offs[i];
        if (seal_bind && ji.decoded->info.mnemonic == ZYDIS_MNEMONIC_LEA && ji.has_reloc) {
            bool is_seal_lea = false;
            for (size_t sl : seal_lea_offs) {
                if (abs_off == sl) {
                    is_seal_lea = true;
                    break;
                }
            }
            if (is_seal_lea) {
                ji.is_ctrl_xfer = false;
                ji.data_target_va = seal_va;
                ji.orig_va = seal_va;
                continue;
            }
        }
        if (!ji.is_ctrl_xfer || !ji.has_reloc)
            continue;
        int64_t rel = 0;
        if (ji.relative.size == 8)
            rel = *(int8_t*)(&ji.bytes[ji.relative.offset]);
        else if (ji.relative.size == 32)
            rel = *(int32_t*)(&ji.bytes[ji.relative.offset]);
        int64_t target_off = (int64_t)abs_off + ji.decoded->info.length + rel;
        auto tit = ch_off_to_inst_id.find(target_off);
        if (tit != ch_off_to_inst_id.end()) {
            ji.relative.target_unit_id = func->unit_id;
            ji.relative.target_op_id = tit->second;
        }
    }

    int preserved_id = func->instructions[start_idx].op_id;
    combined.front().op_id = preserved_id;

    func->instructions.erase(func->instructions.begin() + start_idx, func->instructions.begin() + start_idx + count);
    ins = func->instructions.insert(func->instructions.begin() + start_idx, make_move_iterator(combined.begin()),
                                    make_move_iterator(combined.end()));
    ins += (int)combined.size() - 1;
    return true;
}

bool Ent8Engine::vm_virtualize_multiblock(vector<CodeUnit>::iterator& func) {
    bool any = false;
    const uint64_t fn_va_start = (!func->instructions.empty()) ? func->instructions.front().orig_va : 0;
    for (size_t idx = 0; idx < func->instructions.size(); ++idx) {
        auto it = func->instructions.begin() + idx;
        if (it->orig_va == 0)
            continue;
        if (func->prolog_size > 0 && fn_va_start > 0 && (it->orig_va - fn_va_start) < func->prolog_size)
            continue;
        if (vm_virtualize_sequence(func, it, true)) {
            any = true;
            idx = (size_t)(it - func->instructions.begin());
        }
    }
    return any;
}

bool Ent8Engine::vm_virtualize_function(vector<CodeUnit>::iterator& func) {
    bool any = false;
    const uint64_t fn_va_start = (!func->instructions.empty()) ? func->instructions.front().orig_va : 0;
    for (size_t idx = 0; idx < func->instructions.size(); ++idx) {
        auto it = func->instructions.begin() + idx;
        if (it->orig_va == 0)
            continue;
        if (func->prolog_size > 0 && fn_va_start > 0 && (it->orig_va - fn_va_start) < func->prolog_size)
            continue;
        if (vm_virtualize_sequence(func, it)) {
            any = true;
            idx = (size_t)(it - func->instructions.begin());
        }
    }
    if (any)
        func->is_virtualized = true;
    return any;
}
