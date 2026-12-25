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
#include <cstddef>

using namespace std;

static vector<ZydisRegister> get_function_dead_registers(vector<Ent8Engine::CodeUnit>::iterator& func_iter,
                                                         bool skip_rsp = true) {
    (void)skip_rsp;
    vector<ZydisRegister> result;
    RegSet used_regs;
    for (auto& instr : func_iter->instructions) {
        auto& zy = *instr.decoded;
        for (size_t i = 0; i < zy.info.operand_count; ++i) {
            auto& op = zy.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                used_regs.add(op.reg.value);
            }
        }
    }
    static const ZydisRegister volatile_regs[] = {ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX,
                                                  ZYDIS_REGISTER_R8,  ZYDIS_REGISTER_R9,  ZYDIS_REGISTER_R10,
                                                  ZYDIS_REGISTER_R11};
    for (auto reg : volatile_regs) {
        if (!used_regs.contains(reg))
            result.push_back(reg);
    }
    static const ZydisRegister callee_saved[] = {ZYDIS_REGISTER_RBX, ZYDIS_REGISTER_RDI, ZYDIS_REGISTER_RSI,
                                                 ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13,
                                                 ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15};
    for (auto reg : callee_saved) {
        if (!used_regs.contains(reg))
            result.push_back(reg);
    }
    return result;
}

static bool emit_lea_rip_patch(x86::Assembler& a, asmjit::CodeHolder& ch, const x86::Gp& dst,
                               vector<pair<uint32_t, uint64_t>>& rip_patches, uint64_t target_va) {
    if (!ch.textSection())
        return false;
    const uint32_t off = (uint32_t)ch.textSection()->buffer().size();
    a.lea(dst, x86::qword_ptr(x86::rip, 0));
    rip_patches.emplace_back(off, target_va);
    return true;
}

static void emit_mix32_eax(x86::Assembler& a, const x86::Gp& reg32, uint32_t prime, uint8_t rot) {
    a.xor_(x86::eax, reg32);
    a.imul(x86::eax, x86::eax, (int32_t)prime);
    a.rol(x86::eax, rot);
}

static void emit_tamper_fail(x86::Assembler& a, asmjit::Label fail_lbl, const x86::Gp& r_seal, bool is_kernel) {
    a.bind(fail_lbl);
    a.mov(x86::dword_ptr(r_seal, (int32_t)offsetof(Ent8Engine::Ent8SealHeader, tamper_cookie)), 0);
    a.lock().inc(x86::dword_ptr(r_seal, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
    if (!is_kernel && (ent8_rand32() % 2u) == 0u) {
        a.mov(x86::ecx, 7);
        a.int_(0x29);
    } else if ((ent8_rand32() % 2u) == 0u) {
        a.ud2();
    } else {
        a.xor_(x86::eax, x86::eax);
        a.mov(x86::rax, x86::qword_ptr(x86::rax));
    }
}

static void emit_seal_cookie_check(x86::Assembler& a, const x86::Gp& r_seal, asmjit::Label fail_lbl,
                                   uint32_t cookie_ok) {
    a.cmp(x86::dword_ptr(r_seal, (int32_t)(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
    a.jne(fail_lbl);
    a.cmp(x86::dword_ptr(r_seal, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)), 0);
    a.jne(fail_lbl);
    a.mov(x86::eax, x86::dword_ptr(r_seal, (int32_t)offsetof(Ent8Engine::Ent8SealHeader, tamper_cookie)));
    a.xor_(x86::eax, x86::dword_ptr(r_seal, (int32_t)offsetof(Ent8Engine::Ent8SealHeader, session_salt)));
    a.cmp(x86::eax, (int32_t)cookie_ok);
    a.jne(fail_lbl);
}

static PolyFrameState emit_tamper_prologue(x86::Assembler& a) {
    return emit_poly_frame_save(a, {x86::rax, x86::rcx, x86::rdx, x86::r8, x86::r9, x86::r10, x86::r11});
}

static PolyFrameState emit_tamper_fast_prologue(x86::Assembler& a, bool save_flags) {
    return emit_poly_frame_save(a, {x86::rax, x86::r10}, save_flags);
}

static void emit_tamper_cold_push(x86::Assembler& a) {
    a.push(x86::rcx);
    a.push(x86::rdx);
    a.push(x86::r8);
    a.push(x86::r9);
    a.push(x86::r11);
}

static void emit_tamper_cold_pop(x86::Assembler& a) {
    a.pop(x86::r11);
    a.pop(x86::r9);
    a.pop(x86::r8);
    a.pop(x86::rdx);
    a.pop(x86::rcx);
}

static void emit_sample_gate(x86::Assembler& a, const x86::Gp& r_seal, asmjit::Label run_lbl, asmjit::Label skip_lbl) {
    // Atomic lock xadd strictly for the first 16 startup calls; lock-free steady-state sampling after.
    asmjit::Label fast_cnt = a.newLabel();
    asmjit::Label gate_chk = a.newLabel();
    const int32_t ctr_off = (int32_t)(PE_NDATA_CHK_CTR_OFF - PE_NDATA_SEAL_OFFSET);
    a.mov(x86::eax, x86::dword_ptr(r_seal, ctr_off));
    a.cmp(x86::eax, 16);
    a.jae(fast_cnt);
    a.mov(x86::eax, 1);
    a.lock().xadd(x86::dword_ptr(r_seal, ctr_off), x86::eax);
    a.jmp(gate_chk);
    a.bind(fast_cnt);
    a.inc(x86::dword_ptr(r_seal, ctr_off));
    a.bind(gate_chk);
    a.cmp(x86::eax, 16);
    a.jb(run_lbl);
    a.test(x86::eax, 0x3FF);
    a.jnz(skip_lbl);
    a.bind(run_lbl);
}

static void emit_stub_len_check(x86::Assembler& a, const x86::Gp& r_seal, asmjit::Label fail_lbl,
                                uint32_t dom_stub_len) {
    a.mov(x86::ecx, x86::dword_ptr(r_seal, (int32_t)offsetof(Ent8Engine::Ent8SealHeader, stub_len)));
    a.xor_(x86::ecx, x86::dword_ptr(r_seal, (int32_t)offsetof(Ent8Engine::Ent8SealHeader, session_salt)));
    a.xor_(x86::ecx, (int32_t)dom_stub_len);
    a.test(x86::ecx, x86::ecx);
    a.jz(fail_lbl);
    a.cmp(x86::ecx, 12288);
    a.ja(fail_lbl);
}

static void emit_tamper_epilogue(x86::Assembler& a, asmjit::Label ok_lbl, const PolyFrameState& pf) {
    a.bind(ok_lbl);
    emit_poly_frame_restore(a, pf);
}

static bool finalize_tamper_jit(Ent8Engine* self, asmjit::CodeHolder& ch,
                                vector<Ent8Engine::CodeUnit>::iterator& func_iter,
                                vector<Ent8Engine::CodeInsn>::iterator& instr_iter,
                                const vector<pair<uint32_t, uint64_t>>& rip_patches) {
    if (!ch.textSection())
        return false;
    const size_t sz = ch.textSection()->buffer().size();
    if (sz == 0 || sz > 1408u)
        return false;
    auto jit = self->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;

    vector<uint32_t> offs(jit.size(), 0u);
    uint32_t cur_off = 0u;
    for (size_t i = 0; i < jit.size(); ++i) {
        offs[i] = cur_off;
        cur_off += jit[i].decoded->info.length;
    }

    for (size_t i = 0; i < jit.size(); ++i) {
        jit[i].orig_va = 0;
        for (const auto& rp : rip_patches) {
            if (offs[i] == rp.first && jit[i].decoded->info.mnemonic == ZYDIS_MNEMONIC_LEA && jit[i].has_reloc) {
                jit[i].is_ctrl_xfer = false;
                jit[i].data_target_va = rp.second;
                jit[i].orig_va = rp.second;
                break;
            }
        }
        if (!jit[i].is_ctrl_xfer || !jit[i].has_reloc)
            continue;
        const int64_t rel = (jit[i].relative.size == 8) ? *(const int8_t*)(&jit[i].bytes[jit[i].relative.offset])
                                                        : *(const int32_t*)(&jit[i].bytes[jit[i].relative.offset]);
        const int64_t target_off = (int64_t)offs[i] + jit[i].decoded->info.length + rel;
        for (size_t j = 0; j < jit.size(); ++j) {
            if ((int64_t)offs[j] == target_off) {
                jit[i].relative.target_unit_id = func_iter->unit_id;
                jit[i].relative.target_op_id = jit[j].op_id;
                break;
            }
        }
    }

    const int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    const size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}

bool Ent8Engine::inject_code_integrity_check(vector<Ent8Engine::CodeUnit>::iterator& func_iter,
                                             vector<Ent8Engine::CodeInsn>::iterator& instr_iter,
                                             const InstrInfo& info) {
    if (info.is_loop_body || ndata_seal_rva_ == 0 || !pe || !pe->buffer())
        return false;
    if (pe->entry_rva() == 0)
        return false;

    const bool is_kernel = (pe->nt()->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE);
    const uint64_t fb = (uint64_t)pe->buffer()->data();

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    vector<pair<uint32_t, uint64_t>> rip_patches;

    asmjit::Label ok_lbl = a.newLabel();
    asmjit::Label cold_done = a.newLabel();
    asmjit::Label fail_lbl = a.newLabel();

    PolyFrameState pf = emit_tamper_fast_prologue(a, !flags_dead_from(func_iter->instructions, instr_iter));
    emit_lea_rip_patch(a, ch, x86::r10, rip_patches, fb + ndata_seal_rva_);

    // Cookie/strike/init check runs on every call using only rax and r10.
    emit_seal_cookie_check(a, x86::r10, fail_lbl, cookie_ok_);

    const uint32_t ci_pick = ent8_rand32() % 4u;
    if (ci_pick == 0u) {
        // Variant A: Full .rsdata entry stub keyed hash verification + PE MZ check
        // (sample after the first 16 calls so hot CRT helpers like memcmp stay fast).
        asmjit::Label a_run = a.newLabel();
        asmjit::Label s_loop = a.newLabel();
        emit_sample_gate(a, x86::r10, a_run, ok_lbl);
        emit_tamper_cold_push(a);
        emit_lea_rip_patch(a, ch, x86::r8, rip_patches, fb);
        emit_stub_len_check(a, x86::r10, fail_lbl, kSealDomStubLen);
        a.cmp(x86::word_ptr(x86::r8), 0x5A4D);
        a.jne(fail_lbl);
        a.mov(x86::r9d, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, stub_rva)));
        a.xor_(x86::r9d, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.xor_(x86::r9d, (int32_t)kSealDomStubRva);
        a.add(x86::r9, x86::r8);
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        a.xor_(x86::edx, x86::edx);
        a.bind(s_loop);
        a.movzx(x86::r11d, x86::byte_ptr(x86::r9, x86::rdx));
        a.xor_(x86::eax, x86::r11d);
        a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        a.rol(x86::eax, seal_hash_rot_);
        a.inc(x86::edx);
        a.cmp(x86::edx, x86::ecx);
        a.jb(s_loop);
        a.mov(x86::edx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.xor_(x86::edx, (int32_t)kSealDomStub);
        a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
        a.rol(x86::edx, seal_hash_rot_);
        a.xor_(x86::eax, x86::edx);
        a.cmp(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, sealed_stub_fnv)));
        a.jne(fail_lbl);
    } else if (ci_pick == 1u) {
        // Variant B: .rsdata 128B prologue keyed hash + multi-window (.text trampolines & .textx) check
        // (sample after the first 16 calls to avoid multi-KB per-call loops in hot CRT functions).
        asmjit::Label b_run = a.newLabel();
        emit_sample_gate(a, x86::r10, b_run, ok_lbl);
        emit_tamper_cold_push(a);
        emit_lea_rip_patch(a, ch, x86::r8, rip_patches, fb);
        emit_stub_len_check(a, x86::r10, fail_lbl, kSealDomStubLen);
        asmjit::Label h_cap = a.newLabel(), h_loop = a.newLabel();
        a.cmp(x86::ecx, 128);
        a.jbe(h_cap);
        a.mov(x86::ecx, 128);
        a.bind(h_cap);
        a.mov(x86::r9d, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, stub_rva)));
        a.xor_(x86::r9d, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.xor_(x86::r9d, (int32_t)kSealDomStubRva);
        a.add(x86::r9, x86::r8);
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        a.xor_(x86::edx, x86::edx);
        a.bind(h_loop);
        a.movzx(x86::r11d, x86::byte_ptr(x86::r9, x86::rdx));
        a.xor_(x86::eax, x86::r11d);
        a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        a.rol(x86::eax, seal_hash_rot_);
        a.inc(x86::edx);
        a.cmp(x86::edx, x86::ecx);
        a.jb(h_loop);
        a.mov(x86::edx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.xor_(x86::edx, (int32_t)kSealDomHead);
        a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
        a.rol(x86::edx, seal_hash_rot_);
        a.xor_(x86::eax, x86::edx);
        a.cmp(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, sealed_head_fnv)));
        a.jne(fail_lbl);

        // Verify immutable code windows: small windows (<=16KB) on every sampled call;
        // large windows (>16KB, e.g. multi-MB .textx) during the first 16 calls and every 65536th call.
        a.mov(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, win_count)));
        a.cmp(x86::eax, 4);
        a.ja(fail_lbl);
        a.test(x86::eax, x86::eax);
        a.jz(fail_lbl);

        asmjit::Label w_loop = a.newLabel(), w_small = a.newLabel(), w_hash = a.newLabel(), w_next = a.newLabel();
        a.xor_(x86::ecx, x86::ecx);
        a.bind(w_loop);
        a.mov(x86::r11, x86::rcx);
        a.shl(x86::r11, 4);
        a.mov(x86::edx, x86::dword_ptr(x86::r10, x86::r11, 0, (int32_t)offsetof(Ent8SealHeader, windows) + 4));
        a.mov(x86::eax, x86::ecx);
        a.shl(x86::eax, 2);
        a.add(x86::eax, (int32_t)(kSealDomWinMeta + 1u));
        a.xor_(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.imul(x86::eax, x86::eax, (int32_t)seal_mask_mul_);
        a.rol(x86::eax, seal_hash_rot_);
        a.xor_(x86::edx, x86::eax);
        a.cmp(x86::edx, 16);
        a.jb(fail_lbl);
        a.cmp(x86::edx, 16384);
        a.jbe(w_small);
        a.mov(x86::eax, x86::dword_ptr(x86::r10, (int32_t)(PE_NDATA_CHK_CTR_OFF - PE_NDATA_SEAL_OFFSET)));
        a.dec(x86::eax);
        a.cmp(x86::eax, 16);
        a.jb(w_small);
        a.test(x86::eax, 0xFFFF);
        a.jnz(w_next);
        a.bind(w_small);
        a.mov(x86::r9d, x86::dword_ptr(x86::r10, x86::r11, 0, (int32_t)offsetof(Ent8SealHeader, windows)));
        a.mov(x86::eax, x86::ecx);
        a.shl(x86::eax, 2);
        a.add(x86::eax, (int32_t)kSealDomWinMeta);
        a.xor_(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.imul(x86::eax, x86::eax, (int32_t)seal_mask_mul_);
        a.rol(x86::eax, seal_hash_rot_);
        a.xor_(x86::r9d, x86::eax);
        a.add(x86::r9, x86::r8);
        a.lea(x86::r11, x86::qword_ptr(x86::r9, x86::rdx));
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        a.bind(w_hash);
        a.movzx(x86::edx, x86::byte_ptr(x86::r9));
        a.xor_(x86::eax, x86::edx);
        a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        a.rol(x86::eax, seal_hash_rot_);
        a.inc(x86::r9);
        a.cmp(x86::r9, x86::r11);
        a.jb(w_hash);
        a.lea(x86::edx, x86::dword_ptr(x86::rcx, (int32_t)kSealDomWin));
        a.xor_(x86::edx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
        a.rol(x86::edx, seal_hash_rot_);
        a.xor_(x86::eax, x86::edx);
        a.mov(x86::r11, x86::rcx);
        a.shl(x86::r11, 4);
        a.cmp(x86::eax, x86::dword_ptr(x86::r10, x86::r11, 0, (int32_t)offsetof(Ent8SealHeader, windows) + 8));
        a.jne(fail_lbl);
        a.bind(w_next);
        a.inc(x86::ecx);
        a.cmp(x86::ecx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, win_count)));
        a.jb(w_loop);
    } else {
        // Variant C: Post-init ExtSealTable (.rdata/.pdata/.text) window re-verification + anti-debug check.
        asmjit::Label c_run = a.newLabel();
        emit_sample_gate(a, x86::r10, c_run, ok_lbl);
        emit_tamper_cold_push(a);
        if (!is_kernel) {
            // Check RFLAGS.TF without clobbering r10 or eax.
            if (pf.save_flags) {
                a.mov(x86::r11, x86::qword_ptr(x86::rsp, pf.flags_off + 40));
            } else {
                a.pushfq();
                a.pop(x86::r11);
            }
            a.test(x86::r11d, 0x100);
            a.jnz(fail_lbl);
            x86::Mem peb_m = x86::qword_ptr(0x60);
            peb_m.setSegment(x86::gs);
            a.mov(x86::r11, peb_m);
            a.cmp(x86::byte_ptr(x86::r11, 2), 0);
            a.jne(fail_lbl);
            a.test(x86::dword_ptr(x86::r11, 0xBC), 0x70);
            a.jnz(fail_lbl);
        }
        emit_lea_rip_patch(a, ch, x86::r8, rip_patches, fb);
        const int32_t ext_rel = static_cast<int32_t>(PE_NDATA_EXT_SEAL_OFF - PE_NDATA_SEAL_OFFSET);
        a.mov(x86::ecx, x86::dword_ptr(x86::r10, ext_rel));
        a.test(x86::ecx, x86::ecx);
        a.jz(cold_done);
        a.cmp(x86::ecx, ENT8_EXT_SEAL_MAX_WINS);
        a.ja(fail_lbl);
        auto emit_ext_mask = [&](const x86::Gp& dst32, const x86::Gp& idx32, uint32_t field_id) {
            a.mov(dst32, idx32);
            a.shl(dst32, 2);
            a.add(dst32, static_cast<int32_t>(kSealDomWinMeta + 16u * 4u + field_id));
            a.xor_(dst32, x86::dword_ptr(x86::r10, static_cast<int32_t>(offsetof(Ent8SealHeader, session_salt))));
            a.imul(dst32, dst32, static_cast<int32_t>(seal_mask_mul_));
            a.rol(dst32, seal_hash_rot_);
        };
        a.push(x86::rax); // [rsp] = counter snapshot
        {
            asmjit::Label f6_go = a.newLabel(), f6_lp = a.newLabel(), f6_do = a.newLabel(), f6_next = a.newLabel();
            asmjit::Label f6_done = a.newLabel(), f6_skip = a.newLabel(), f6_hash = a.newLabel();
            a.bind(f6_go);
            a.push(x86::rcx); // [rsp] = ext_win_count, [rsp+8] = counter snapshot
            a.xor_(x86::edx, x86::edx);
            a.bind(f6_lp);
            a.cmp(x86::edx, x86::dword_ptr(x86::rsp));
            a.jae(f6_done);
            a.mov(x86::r11, x86::rdx);
            a.shl(x86::r11, 4);
            // Deterministically verify flags == 6 (.pdata/.xdata/rebuilt .pdata) and flags == 7 (live .rdata).
            a.mov(x86::eax, x86::dword_ptr(x86::r10, x86::r11, 0, ext_rel + 8 + 12));
            emit_ext_mask(x86::ecx, x86::edx, 2u);
            a.xor_(x86::eax, x86::ecx);
            a.cmp(x86::eax, 6);
            a.je(f6_do);
            a.cmp(x86::eax, 7);
            a.jne(f6_next);
            a.bind(f6_do);
            a.mov(x86::ecx, x86::dword_ptr(x86::r10, x86::r11, 0, ext_rel + 8 + 4));
            emit_ext_mask(x86::eax, x86::edx, 1u);
            a.xor_(x86::ecx, x86::eax);
            a.cmp(x86::ecx, 16);
            a.jb(fail_lbl);
            a.cmp(x86::ecx, 16384);
            a.ja(f6_next);
            a.push(x86::rdx);
            a.mov(x86::r9d, x86::dword_ptr(x86::r10, x86::r11, 0, ext_rel + 8));
            emit_ext_mask(x86::eax, x86::edx, 0u);
            a.xor_(x86::r9d, x86::eax);
            a.add(x86::r9, x86::r8);
            a.lea(x86::r11, x86::qword_ptr(x86::r9, x86::rcx));
            a.mov(x86::eax, (int32_t)seal_hash_basis_);
            a.bind(f6_hash);
            a.movzx(x86::ecx, x86::byte_ptr(x86::r9));
            a.xor_(x86::eax, x86::ecx);
            a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
            a.rol(x86::eax, seal_hash_rot_);
            a.inc(x86::r9);
            a.cmp(x86::r9, x86::r11);
            a.jb(f6_hash);
            a.pop(x86::rdx);
            a.mov(x86::ecx, x86::edx);
            a.add(x86::ecx, (int32_t)(kSealDomWin + 16u));
            a.xor_(x86::ecx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
            a.imul(x86::ecx, x86::ecx, (int32_t)seal_mask_mul_);
            a.rol(x86::ecx, seal_hash_rot_);
            a.xor_(x86::eax, x86::ecx);
            a.mov(x86::r11, x86::rdx);
            a.shl(x86::r11, 4);
            a.cmp(x86::eax, x86::dword_ptr(x86::r10, x86::r11, 0, ext_rel + 8 + 8));
            a.jne(fail_lbl);
            a.bind(f6_next);
            a.inc(x86::edx);
            a.jmp(f6_lp);
            a.bind(f6_done);
            a.pop(x86::rcx);
            a.bind(f6_skip);
        }

        // On early fail_lbl jumps, [rsp] still holds pushed value(s); emit_tamper_fail terminates immediately.
        a.pop(x86::rax); // restore counter snapshot
        a.xor_(x86::edx, x86::edx);
        a.div(x86::ecx); // edx = start index
        a.mov(x86::r9d, x86::ecx);
        a.mov(x86::ecx, x86::edx);
        asmjit::Label rot_lp = a.newLabel(), rot_go = a.newLabel(), rot_nxt = a.newLabel();
        a.xor_(x86::eax, x86::eax);
        a.bind(rot_lp);
        a.cmp(x86::eax, x86::r9d);
        a.jae(cold_done);
        a.mov(x86::r11, x86::rcx);
        a.shl(x86::r11, 4);
        a.push(x86::rax);
        a.mov(x86::eax, x86::dword_ptr(x86::r10, x86::r11, 0, ext_rel + 8 + 12));
        emit_ext_mask(x86::edx, x86::ecx, 2u);
        a.xor_(x86::eax, x86::edx);
        a.cmp(x86::eax, 5);
        a.je(rot_nxt);
        a.cmp(x86::eax, 6);
        a.je(rot_nxt);
        a.cmp(x86::eax, 7);
        a.je(rot_nxt);
        a.mov(x86::eax, x86::dword_ptr(x86::r10, x86::r11, 0, ext_rel + 8 + 4));
        emit_ext_mask(x86::edx, x86::ecx, 1u);
        a.xor_(x86::eax, x86::edx);
        a.cmp(x86::eax, 16384);
        a.jbe(rot_go);
        a.bind(rot_nxt);
        a.pop(x86::rax);
        a.inc(x86::eax);
        a.inc(x86::ecx);
        a.cmp(x86::ecx, x86::r9d);
        a.jb(rot_lp);
        a.xor_(x86::ecx, x86::ecx);
        a.jmp(rot_lp);
        a.bind(rot_go);
        a.mov(x86::edx, x86::eax); // edx = unmasked len
        a.pop(x86::rax);
        a.cmp(x86::edx, 16);
        a.jb(fail_lbl);
        a.mov(x86::r9d, x86::dword_ptr(x86::r10, x86::r11, 0, ext_rel + 8));
        emit_ext_mask(x86::eax, x86::ecx, 0u);
        a.xor_(x86::r9d, x86::eax);
        a.add(x86::r9, x86::r8);
        a.lea(x86::r11, x86::qword_ptr(x86::r9, x86::rdx));
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        asmjit::Label ew_lp = a.newLabel();
        a.bind(ew_lp);
        a.movzx(x86::edx, x86::byte_ptr(x86::r9));
        a.xor_(x86::eax, x86::edx);
        a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        a.rol(x86::eax, seal_hash_rot_);
        a.inc(x86::r9);
        a.cmp(x86::r9, x86::r11);
        a.jb(ew_lp);
        a.lea(x86::edx, x86::dword_ptr(x86::rcx, (int32_t)(kSealDomWin + 16u)));
        a.xor_(x86::edx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
        a.rol(x86::edx, seal_hash_rot_);
        a.xor_(x86::eax, x86::edx);
        a.mov(x86::r11, x86::rcx);
        a.shl(x86::r11, 4);
        a.cmp(x86::eax, x86::dword_ptr(x86::r10, x86::r11, 0, ext_rel + 8 + 8));
        a.jne(fail_lbl);
    }

    a.bind(cold_done);
    emit_tamper_cold_pop(a);
    a.jmp(ok_lbl);
    emit_tamper_fail(a, fail_lbl, x86::r10, is_kernel);
    emit_tamper_epilogue(a, ok_lbl, pf);

    return finalize_tamper_jit(this, ch, func_iter, instr_iter, rip_patches);
}

bool Ent8Engine::insert_timing_check(vector<Ent8Engine::CodeUnit>::iterator& func_iter,
                                     vector<Ent8Engine::CodeInsn>::iterator& instr_iter, const InstrInfo& info,
                                     bool force) {
    if (!force && (ent8_rand32() % 30u) != 0u)
        return false;
    (void)info;
    const bool is_kernel = (pe && pe->nt()->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE);
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    asmjit::Label ok_lbl = a.newLabel();
    PolyFrameState pf =
        emit_poly_frame_save(a, {x86::rax, x86::rcx, x86::rdx}, !flags_dead_from(func_iter->instructions, instr_iter));
    if (!is_kernel) {
        x86::Mem peb_m = x86::qword_ptr(0x60);
        peb_m.setSegment(x86::gs);
        a.mov(x86::rax, peb_m);
        a.cmp(x86::byte_ptr(x86::rax, 2), 0);
        asmjit::Label dbg_bad = a.newLabel();
        a.jne(dbg_bad);
        a.test(x86::dword_ptr(x86::rax, 0xBC), 0x70);
        a.jnz(dbg_bad);
        a.pushfq();
        a.pop(x86::rax);
        a.test(x86::eax, 0x100);
        asmjit::Label dbg_ok = a.newLabel();
        a.jz(dbg_ok);
        a.bind(dbg_bad);
        a.ud2();
        a.bind(dbg_ok);
    }
    a.rdtsc();
    a.shl(x86::rdx, 32);
    a.or_(x86::rax, x86::rdx);
    a.mov(x86::rcx, x86::rax);
    a.rdtsc();
    a.shl(x86::rdx, 32);
    a.or_(x86::rax, x86::rdx);
    a.sub(x86::rax, x86::rcx);
    a.cmp(x86::rax, 0x08000000);
    a.jb(ok_lbl);
    a.ud2();
    a.bind(ok_lbl);
    emit_poly_frame_restore(a, pf);

    vector<pair<uint32_t, uint64_t>> no_rip;
    return finalize_tamper_jit(this, ch, func_iter, instr_iter, no_rip);
}

bool Ent8Engine::insert_stack_canary(vector<Ent8Engine::CodeUnit>::iterator& func_iter,
                                     vector<Ent8Engine::CodeInsn>::iterator& instr_iter, const InstrInfo& info) {
    if (info.is_loop_body || ndata_seal_rva_ == 0 || !pe || !pe->buffer())
        return false;
    if (pe->entry_rva() == 0)
        return false;

    const bool is_kernel = (pe->nt()->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE);
    const uint64_t fb = (uint64_t)pe->buffer()->data();
    const uint32_t salt_imm = (ent8_rand32() | 0x01010101u);

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    vector<pair<uint32_t, uint64_t>> rip_patches;

    asmjit::Label ok_lbl = a.newLabel();
    asmjit::Label fail_lbl = a.newLabel();

    PolyFrameState pf = emit_tamper_prologue(a);
    emit_lea_rip_patch(a, ch, x86::r10, rip_patches, fb + ndata_seal_rva_);
    emit_lea_rip_patch(a, ch, x86::r8, rip_patches, fb);

    a.mov(x86::ecx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, stub_len)));
    a.xor_(x86::ecx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
    a.xor_(x86::ecx, (int32_t)kSealDomStubLen);
    a.test(x86::ecx, x86::ecx);
    a.jz(fail_lbl);

    emit_seal_cookie_check(a, x86::r10, fail_lbl, cookie_ok_);

    // Salted stack canary roundtrip coupled with session_salt & tamper_cookie
    a.mov(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
    a.mov(x86::edx, x86::eax);
    a.xor_(x86::edx, (int32_t)salt_imm);
    a.push(x86::rdx);

    a.cmp(x86::word_ptr(x86::r8), 0x5A4D);
    a.jne(fail_lbl);
    a.mov(x86::eax, x86::dword_ptr(x86::r8, 0x3C));
    a.cmp(x86::eax, (int32_t)PE_HEADER_CAP);
    a.jae(fail_lbl);
    a.cmp(x86::dword_ptr(x86::r8, x86::rax), 0x00004550);
    a.jne(fail_lbl);

    a.pop(x86::rcx);
    a.xor_(x86::ecx, (int32_t)salt_imm);
    a.cmp(x86::ecx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
    a.jne(fail_lbl);

    a.jmp(ok_lbl);
    emit_tamper_fail(a, fail_lbl, x86::r10, is_kernel);
    emit_tamper_epilogue(a, ok_lbl, pf);

    return finalize_tamper_jit(this, ch, func_iter, instr_iter, rip_patches);
}

bool Ent8Engine::insert_control_flow_guard(vector<Ent8Engine::CodeUnit>::iterator& func_iter,
                                           vector<Ent8Engine::CodeInsn>::iterator& instr_iter, const InstrInfo& info) {
    if (info.is_loop_body || ndata_seal_rva_ == 0 || !pe || !pe->buffer())
        return false;
    if (pe->entry_rva() == 0)
        return false;

    const bool is_kernel = (pe->nt()->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE);
    const uint64_t fb = (uint64_t)pe->buffer()->data();

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    vector<pair<uint32_t, uint64_t>> rip_patches;

    asmjit::Label ok_lbl = a.newLabel();
    asmjit::Label fail_lbl = a.newLabel();

    PolyFrameState pf = emit_tamper_prologue(a);
    emit_lea_rip_patch(a, ch, x86::r10, rip_patches, fb + ndata_seal_rva_);
    emit_lea_rip_patch(a, ch, x86::r8, rip_patches, fb);

    a.mov(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, stub_len)));
    a.xor_(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
    a.xor_(x86::eax, (int32_t)kSealDomStubLen);
    a.cmp(x86::eax, 64);
    a.jb(fail_lbl);
    a.cmp(x86::eax, 12288);
    a.ja(fail_lbl);

    emit_seal_cookie_check(a, x86::r10, fail_lbl, cookie_ok_);

    a.mov(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, win_count)));
    a.test(x86::eax, x86::eax);
    a.jz(fail_lbl);
    a.cmp(x86::eax, 4);
    a.ja(fail_lbl);

    // Verify EP stub prologue matches the per-build emitted sequence
    a.mov(x86::r9d, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, stub_rva)));
    a.xor_(x86::r9d, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
    a.xor_(x86::r9d, (int32_t)kSealDomStubRva);
    a.add(x86::r9, x86::r8);
    if (stub_prologue_bytes_.size() >= 7u) {
        uint32_t sig0 = 0;
        uint16_t sig1 = 0;
        memcpy(&sig0, stub_prologue_bytes_.data(), 4);
        memcpy(&sig1, stub_prologue_bytes_.data() + 4, 2);
        a.cmp(x86::dword_ptr(x86::r9, 0), (int32_t)sig0);
        a.jne(fail_lbl);
        a.cmp(x86::word_ptr(x86::r9, 4), (int16_t)sig1);
        a.jne(fail_lbl);
        a.cmp(x86::byte_ptr(x86::r9, 6), (int8_t)stub_prologue_bytes_[6]);
        a.jne(fail_lbl);
    } else if (stub_prologue_bytes_.size() >= 4u) {
        uint32_t sig0 = 0;
        memcpy(&sig0, stub_prologue_bytes_.data(), 4);
        a.cmp(x86::dword_ptr(x86::r9, 0), (int32_t)sig0);
        a.jne(fail_lbl);
    } else {
        a.cmp(x86::byte_ptr(x86::r9, 0), (int8_t)0xE8);
        a.jne(fail_lbl);
    }

    a.jmp(ok_lbl);
    emit_tamper_fail(a, fail_lbl, x86::r10, is_kernel);
    emit_tamper_epilogue(a, ok_lbl, pf);

    return finalize_tamper_jit(this, ch, func_iter, instr_iter, rip_patches);
}

bool Ent8Engine::insert_anti_patch_trap(vector<Ent8Engine::CodeUnit>::iterator& func_iter,
                                        vector<Ent8Engine::CodeInsn>::iterator& instr_iter, const InstrInfo& info) {
    if (info.is_loop_body || ndata_seal_rva_ == 0 || !pe || !pe->buffer())
        return false;
    if (pe->entry_rva() == 0)
        return false;

    const bool is_kernel = (pe->nt()->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE);
    const uint64_t fb = (uint64_t)pe->buffer()->data();

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    vector<pair<uint32_t, uint64_t>> rip_patches;

    asmjit::Label ok_lbl = a.newLabel();
    asmjit::Label cold_done = a.newLabel();
    asmjit::Label fail_lbl = a.newLabel();

    PolyFrameState pf = emit_tamper_fast_prologue(a, !flags_dead_from(func_iter->instructions, instr_iter));
    emit_lea_rip_patch(a, ch, x86::r10, rip_patches, fb + ndata_seal_rva_);

    // Cookie/strike/init check runs on every call using only rax and r10.
    emit_seal_cookie_check(a, x86::r10, fail_lbl, cookie_ok_);

    // Sample after the first 16 calls so hot inner helpers stay fast while keeping deterministic startup coverage.
    asmjit::Label ap_run = a.newLabel();
    emit_sample_gate(a, x86::r10, ap_run, ok_lbl);

    // 1. Check RFLAGS.TF (bit 8 = 0x100) for single-stepping before pushing cold-path registers.
    if (pf.save_flags) {
        a.mov(x86::rax, x86::qword_ptr(x86::rsp, pf.flags_off));
    } else {
        a.pushfq();
        a.pop(x86::rax);
    }
    a.test(x86::eax, 0x100);
    a.jnz(fail_lbl);

    emit_tamper_cold_push(a);
    emit_lea_rip_patch(a, ch, x86::r8, rip_patches, fb);

    // 2. Userland PEB BeingDebugged & NtGlobalFlag trap
    if (!is_kernel) {
        asmjit::x86::Mem peb_m = x86::qword_ptr(0x60);
        peb_m.setSegment(x86::gs);
        a.mov(x86::rax, peb_m);
        a.movzx(x86::ecx, x86::byte_ptr(x86::rax, 2));
        a.test(x86::ecx, x86::ecx);
        a.jnz(fail_lbl);
        a.mov(x86::ecx, x86::dword_ptr(x86::rax, 0xBC));
        a.and_(x86::ecx, 0x70);
        a.jnz(fail_lbl);
    }

    // 3. Seal stub_len & INT3/hook trap on .rsdata prologue + .text trampolines (flags & 2)
    a.mov(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, stub_len)));
    a.xor_(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
    a.xor_(x86::eax, (int32_t)kSealDomStubLen);
    a.test(x86::eax, x86::eax);
    a.jz(fail_lbl);

    a.mov(x86::r9d, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, stub_rva)));
    a.xor_(x86::r9d, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
    a.xor_(x86::r9d, (int32_t)kSealDomStubRva);
    a.add(x86::r9, x86::r8);
    const uint8_t ep0 = stub_prologue_bytes_.empty() ? 0xE8u : stub_prologue_bytes_[0];
    a.cmp(x86::byte_ptr(x86::r9, 0), (int8_t)ep0);
    a.jne(fail_lbl);

    a.mov(x86::ecx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, win_count)));
    a.cmp(x86::ecx, 4);
    a.ja(fail_lbl);
    asmjit::Label t_loop = a.newLabel(), t_next = a.newLabel();
    a.test(x86::ecx, x86::ecx);
    a.jz(fail_lbl);
    a.bind(t_loop);
    a.dec(x86::ecx);
    a.mov(x86::r11, x86::rcx);
    a.shl(x86::r11, 4);
    a.mov(x86::eax, x86::dword_ptr(x86::r10, x86::r11, 0, (int32_t)offsetof(Ent8SealHeader, windows) + 12));
    a.mov(x86::edx, x86::ecx);
    a.shl(x86::edx, 2);
    a.add(x86::edx, (int32_t)(kSealDomWinMeta + 2u));
    a.xor_(x86::edx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
    a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
    a.rol(x86::edx, seal_hash_rot_);
    a.xor_(x86::eax, x86::edx);
    a.test(x86::eax, 2);
    a.jz(t_next);
    a.mov(x86::r9d, x86::dword_ptr(x86::r10, x86::r11, 0, (int32_t)offsetof(Ent8SealHeader, windows)));
    a.mov(x86::edx, x86::ecx);
    a.shl(x86::edx, 2);
    a.add(x86::edx, (int32_t)kSealDomWinMeta);
    a.xor_(x86::edx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
    a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
    a.rol(x86::edx, seal_hash_rot_);
    a.xor_(x86::r9d, x86::edx);
    a.add(x86::r9, x86::r8);
    asmjit::Label jmp_ok = a.newLabel();
    a.movzx(x86::eax, x86::byte_ptr(x86::r9));
    a.cmp(x86::eax, 0xE9);
    a.je(jmp_ok);
    a.cmp(x86::eax, 0xEB);
    a.je(jmp_ok);
    a.cmp(x86::eax, 0xFF);
    a.je(jmp_ok);
    a.cmp(x86::eax, 0x0F);
    a.je(jmp_ok);
    a.cmp(x86::eax, 0x66);
    a.je(jmp_ok);
    a.cmp(x86::eax, 0x48);
    a.je(jmp_ok);
    a.cmp(x86::eax, 0x49);
    a.jne(fail_lbl);
    a.bind(jmp_ok);
    a.bind(t_next);
    a.test(x86::ecx, x86::ecx);
    a.jnz(t_loop);

    a.bind(cold_done);
    emit_tamper_cold_pop(a);
    a.jmp(ok_lbl);
    emit_tamper_fail(a, fail_lbl, x86::r10, is_kernel);
    emit_tamper_epilogue(a, ok_lbl, pf);

    return finalize_tamper_jit(this, ch, func_iter, instr_iter, rip_patches);
}

bool Ent8Engine::insert_data_corruption_trap(vector<Ent8Engine::CodeUnit>::iterator& func_iter,
                                             vector<Ent8Engine::CodeInsn>::iterator& instr_iter,
                                             const InstrInfo& info) {
    if (info.is_loop_body || ndata_seal_rva_ == 0 || !pe || !pe->buffer())
        return false;
    if (pe->entry_rva() == 0)
        return false;

    const bool is_kernel = (pe->nt()->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE);
    const uint64_t fb = (uint64_t)pe->buffer()->data();

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    vector<pair<uint32_t, uint64_t>> rip_patches;

    asmjit::Label ok_lbl = a.newLabel();
    asmjit::Label fail_lbl = a.newLabel();

    PolyFrameState pf = emit_tamper_prologue(a);
    emit_lea_rip_patch(a, ch, x86::r10, rip_patches, fb + ndata_seal_rva_);
    emit_lea_rip_patch(a, ch, x86::r8, rip_patches, fb);

    a.mov(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, stub_len)));
    a.xor_(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
    a.xor_(x86::eax, (int32_t)kSealDomStubLen);
    a.test(x86::eax, x86::eax);
    a.jz(fail_lbl);

    emit_seal_cookie_check(a, x86::r10, fail_lbl, cookie_ok_);

    // Verify PE header & section table structural hash against sealed_hdr_hash
    a.cmp(x86::word_ptr(x86::r8), 0x5A4D);
    a.jne(fail_lbl);
    a.mov(x86::edx, x86::dword_ptr(x86::r8, 0x3C));
    a.cmp(x86::edx, (int32_t)PE_HEADER_CAP);
    a.jae(fail_lbl);
    a.lea(x86::r9, x86::qword_ptr(x86::r8, x86::rdx));
    a.cmp(x86::dword_ptr(x86::r9), 0x00004550);
    a.jne(fail_lbl);

    a.mov(x86::eax, (int32_t)seal_hash_basis_);
    // Hash full DOS header [0x00..e_lfanew) and immutable NT/OptionalHeader64 DWORDs [0x04..0x88)
    // matching Ent8Stub real_hdr_hash (skipping ImageBase 0x30/0x34, SizeOfImage 0x50, and CheckSum 0x58).
    {
        asmjit::Label dos_lp = a.newLabel(), dos_done = a.newLabel();
        a.cmp(x86::edx, 4);
        a.jb(dos_done);
        a.xor_(x86::ecx, x86::ecx);
        a.bind(dos_lp);
        a.lea(x86::r11d, x86::dword_ptr(x86::rcx, 4));
        a.cmp(x86::r11d, x86::edx);
        a.ja(dos_done);
        a.mov(x86::r11d, x86::dword_ptr(x86::r8, x86::rcx));
        emit_mix32_eax(a, x86::r11d, seal_hash_prime_, seal_hash_rot_);
        a.add(x86::ecx, 4);
        a.jmp(dos_lp);
        a.bind(dos_done);
    }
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
        a.mov(x86::edx, x86::dword_ptr(x86::r9, x86::rcx));
        emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
        a.bind(nt_skip);
        a.add(x86::ecx, 4);
        a.jmp(nt_lp);
        a.bind(nt_done);
    }
    a.movzx(x86::ecx, x86::word_ptr(x86::r9, 0x06)); // NumberOfSections
    a.test(x86::ecx, x86::ecx);
    a.jz(fail_lbl);
    a.cmp(x86::ecx, 96);
    a.ja(fail_lbl);

    {
        asmjit::Label dd_lp = a.newLabel(), dd_zero = a.newLabel(), dd_nx = a.newLabel();
        a.push(x86::rcx);
        a.xor_(x86::ecx, x86::ecx);
        a.bind(dd_lp);
        a.cmp(x86::ecx, IMAGE_DIRECTORY_ENTRY_SECURITY);
        a.je(dd_nx);
        a.xor_(x86::edx, x86::edx);
        a.xor_(x86::r11d, x86::r11d);
        a.cmp(x86::ecx, x86::dword_ptr(x86::r9, 0x84));
        a.jae(dd_zero);
        a.mov(x86::edx, x86::dword_ptr(x86::r9, x86::rcx, 3, 0x88));
        a.mov(x86::r11d, x86::dword_ptr(x86::r9, x86::rcx, 3, 0x8C));
        a.bind(dd_zero);
        emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
        emit_mix32_eax(a, x86::r11d, seal_hash_prime_, seal_hash_rot_);
        a.bind(dd_nx);
        a.inc(x86::ecx);
        a.cmp(x86::ecx, 16);
        a.jb(dd_lp);
        a.pop(x86::rcx);
    }

    a.movzx(x86::r11d, x86::word_ptr(x86::r9, 0x14)); // SizeOfOptionalHeader
    a.lea(x86::r9, x86::qword_ptr(x86::r9, x86::r11, 0, 0x18));
    asmjit::Label sec_loop = a.newLabel();
    a.bind(sec_loop);
    a.mov(x86::edx, x86::dword_ptr(x86::r9, 0));
    emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
    a.mov(x86::edx, x86::dword_ptr(x86::r9, 4));
    emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
    {
        asmjit::Label skip_sz = a.newLabel();
        a.cmp(x86::ecx, 1);
        a.je(skip_sz);
        a.mov(x86::edx, x86::dword_ptr(x86::r9, 8));
        emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
        a.mov(x86::edx, x86::dword_ptr(x86::r9, 16));
        emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
        a.bind(skip_sz);
    }
    a.mov(x86::edx, x86::dword_ptr(x86::r9, 12));
    emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
    a.mov(x86::edx, x86::dword_ptr(x86::r9, 20));
    emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
    a.mov(x86::edx, x86::dword_ptr(x86::r9, 24));
    emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
    a.mov(x86::edx, x86::dword_ptr(x86::r9, 28));
    emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
    a.mov(x86::edx, x86::dword_ptr(x86::r9, 32));
    emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
    a.mov(x86::edx, x86::dword_ptr(x86::r9, 36));
    emit_mix32_eax(a, x86::edx, seal_hash_prime_, seal_hash_rot_);
    a.add(x86::r9, 40);
    a.dec(x86::ecx);
    a.jnz(sec_loop);

    a.mov(x86::edx, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
    a.xor_(x86::edx, (int32_t)kSealDomHdr);
    a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
    a.rol(x86::edx, seal_hash_rot_);
    a.xor_(x86::eax, x86::edx);
    {
        asmjit::Label use_pre_hdr = a.newLabel(), hdr_cmp_done = a.newLabel();
        a.cmp(x86::dword_ptr(x86::r10, static_cast<int32_t>(PE_NDATA_ANTIDUMP_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
        a.jne(use_pre_hdr);
        a.cmp(x86::eax,
              x86::dword_ptr(x86::r10, static_cast<int32_t>(PE_NDATA_POST_HDR_HASH_OFF - PE_NDATA_SEAL_OFFSET)));
        a.jne(fail_lbl);
        a.jmp(hdr_cmp_done);
        a.bind(use_pre_hdr);
        a.cmp(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, sealed_hdr_hash)));
        a.jne(fail_lbl);
        a.bind(hdr_cmp_done);
    }

    a.jmp(ok_lbl);
    emit_tamper_fail(a, fail_lbl, x86::r10, is_kernel);
    emit_tamper_epilogue(a, ok_lbl, pf);

    return finalize_tamper_jit(this, ch, func_iter, instr_iter, rip_patches);
}

bool Ent8Engine::insert_dead_code_anti_analysis(vector<Ent8Engine::CodeUnit>::iterator& func_iter,
                                                vector<Ent8Engine::CodeInsn>::iterator& instr_iter,
                                                const InstrInfo& info, bool force) {
    if (!force && (ent8_rand32() % 15u) != 0u)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = dead_list[1];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE)
        rs = dead_list.size() > 2 ? dead_list[2] : dead_list[0];
    if (rs == ZYDIS_REGISTER_NONE)
        return false;
    auto asmrd1 = resolve_reg(rd1);
    auto asmrd2 = resolve_reg(rd2);
    auto asms = resolve_reg(rs);
    if (!asmrd1.isValid() || !asmrd2.isValid() || !asms.isValid())
        return false;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0x3FFFFFu + 1u);
    int32_t k2 = (int32_t)(ent8_rand32() % 0x3FFFFFu + 1u);
    uint8_t rot = (uint8_t)(ent8_rand32() % 62u + 1u);
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    PolyFrameState pf =
        emit_poly_frame_save(a, {asmrd1, asmrd2}, !flags_dead_from(func_iter->instructions, instr_iter));
    a.mov(asmrd1, asms);
    a.mov(asmrd2, asms);
    a.add(asmrd1, (int64_t)k1);
    a.ror(asmrd1, rot);
    a.xor_(asmrd1, (int64_t)k2);
    a.add(asmrd2, (int64_t)k2);
    a.rol(asmrd2, rot);
    a.xor_(asmrd2, (int64_t)k1);
    emit_poly_frame_restore(a, pf);
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}

bool Ent8Engine::insert_branch_predictor_poison(vector<Ent8Engine::CodeUnit>::iterator& func_iter,
                                                vector<Ent8Engine::CodeInsn>::iterator& instr_iter,
                                                const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) {
        dead_list = get_function_dead_registers(func_iter);
    }
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = dead_list.size() > 1 ? dead_list[1] : dead_list[0];
    ZydisRegister rs = dead_list.size() > 2 ? dead_list[2] : dead_list[0];
    auto asmrd1 = resolve_reg(rd1);
    auto asmrd2 = resolve_reg(rd2);
    auto asms = resolve_reg(rs);
    if (!asmrd1.isValid() || !asmrd2.isValid() || !asms.isValid())
        return false;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0xFFFFu + 1u);
    int32_t k2 = (int32_t)(ent8_rand32() % 0xFFFFu + 1u);
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    PolyFrameState pf = emit_poly_frame_save(a, {asmrd1, asmrd2});
    a.mov(asmrd1, asms);
    a.mov(asmrd2, asms);
    a.add(asmrd1, (int64_t)k1);
    a.sub(asmrd2, (int64_t)k2);
    a.xor_(asmrd1, asmrd2);
    a.xor_(asmrd2, (int64_t)k1);
    emit_poly_frame_restore(a, pf);
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0 || sz > 260)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}