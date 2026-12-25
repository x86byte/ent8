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

namespace ent8::oep {

    inline EmittedEngine Plan::emit_x64(asmjit::JitRuntime& rt, const ScatteredSlots& slots, bool has_tls,
                                        bool is_native, bool allow_wipe, bool seal_tls_slots,
                                        uint32_t cookie_ok) const {
        namespace x = asmjit::x86;
        asmjit::CodeHolder ch;
        ch.init(rt.environment());
        x::Assembler a(&ch);

        const x::Gp callee64[8] = {x::rbx, x::rbp, x::rsi, x::rdi, x::r12, x::r13, x::r14, x::r15};
        const int32_t fsz = total_frame();
        for (size_t i = 0; i < 8; ++i)
            a.push(callee64[push_order64[i]]);
        if (prologue_variant == 1u)
            a.lea(x::rax, x::qword_ptr(x::rsp, -fsz));
        else if (prologue_variant == 2u)
            a.xor_(x::eax, x::eax);
        else if (prologue_variant == 3u)
            a.mov(x::eax, static_cast<int32_t>(code_mix_k0));
        a.sub(x::rsp, fsz);

        // Stack args sit at [rsp + fsz + 64 + 8 + {0,8,16}].
        const int32_t kArgBase = fsz + 72;
        a.mov(x::qword_ptr(x::rsp, frame::kImgBase), x::rcx);
        a.mov(x::eax, x::dword_ptr(x::rsp, kArgBase + 0));
        a.mov(x::dword_ptr(x::rsp, frame::kMode), x::eax);
        a.mov(x::eax, x::dword_ptr(x::rsp, kArgBase + 8));
        a.mov(x::dword_ptr(x::rsp, frame::kBadDelta), x::eax);
        a.mov(x::eax, x::dword_ptr(x::rsp, kArgBase + 16));
        a.add(x::rax, x::rcx);
        a.mov(x::qword_ptr(x::rsp, frame::kNdataBase), x::rax);
        a.mov(x::r11, x::rax); // r11 = ndata_base

        // Save initial inputs in r12d=win_mix, r13d=tail_fnv, r14d=vm_fnv and frame slots.
        a.mov(x::r12d, x::edx);
        a.mov(x::r13d, x::r8d);
        a.mov(x::r14d, x::r9d);
        a.mov(x::dword_ptr(x::rsp, frame::kWinMix), x::edx);
        a.mov(x::dword_ptr(x::rsp, frame::kTailFnv), x::r8d);
        a.mov(x::dword_ptr(x::rsp, frame::kVmFnv), x::r9d);

        // Independent seal-header verification (blocks direct VM call bypassing init_go).
        a.mov(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(PE_NDATA_INIT_FLAG_OFF)));
        a.xor_(x::eax, 1);
        a.or_(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(PE_NDATA_STRIKE_OFF)));
        a.mov(x::ebx, x::dword_ptr(x::r11, static_cast<int32_t>(PE_NDATA_SEAL_OFFSET + 16u)));
        a.xor_(x::ebx, x::dword_ptr(x::r11, static_cast<int32_t>(PE_NDATA_SEAL_OFFSET + 0u)));
        a.xor_(x::ebx, static_cast<int32_t>(cookie_ok));
        a.or_(x::eax, x::ebx);
        a.or_(x::dword_ptr(x::rsp, frame::kBadDelta), x::eax);

        if (!is_native) {
            // Independent PEB.BeingDebugged / NtGlobalFlag / RFLAGS.TF checks + RDTSC baseline.
            x::Mem peb_m = x::qword_ptr(0x60);
            peb_m.setSegment(x::gs);
            a.mov(x::rax, peb_m);
            a.movzx(x::ebx, x::byte_ptr(x::rax, 2));
            a.mov(x::esi, x::dword_ptr(x::rax, 0xBC));
            a.and_(x::esi, 0x70);
            a.or_(x::ebx, x::esi);
            a.pushfq();
            a.pop(x::rax);
            a.and_(x::eax, 0x100);
            a.or_(x::ebx, x::eax);
            a.or_(x::dword_ptr(x::rsp, frame::kBadDelta), x::ebx);
            a.rdtsc();
            a.mov(x::dword_ptr(x::rsp, frame::kT0Lo), x::eax);
            a.mov(x::dword_ptr(x::rsp, frame::kT0Hi), x::edx);
        }

        // Compute initial 8-word sponge state directly into [rsp + kSponge + 0..28].
        a.mov(x::eax, x::r12d);
        a.xor_(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(slots.key_offs[0])));
        a.mov(x::dword_ptr(x::rsp, frame::kSponge + 0), x::eax);

        a.mov(x::eax, x::r13d);
        a.xor_(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(slots.key_offs[1])));
        a.mov(x::dword_ptr(x::rsp, frame::kSponge + 4), x::eax);

        a.mov(x::eax, x::r14d);
        a.xor_(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(slots.key_offs[2])));
        a.mov(x::dword_ptr(x::rsp, frame::kSponge + 8), x::eax);

        a.mov(x::eax, x::r12d);
        a.add(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(slots.key_offs[3])));
        a.xor_(x::eax, static_cast<int32_t>(sp_add));
        a.mov(x::dword_ptr(x::rsp, frame::kSponge + 12), x::eax);

        a.mov(x::eax, x::r13d);
        a.xor_(x::eax, x::r14d);
        a.rol(x::eax, sp_rot);
        a.add(x::eax, static_cast<int32_t>(ks_add));
        a.mov(x::dword_ptr(x::rsp, frame::kSponge + 16), x::eax);

        a.mov(x::eax, x::r12d);
        a.add(x::eax, x::r13d);
        a.ror(x::eax, ks_rot);
        a.xor_(x::eax, static_cast<int32_t>(ht_add));
        a.mov(x::dword_ptr(x::rsp, frame::kSponge + 20), x::eax);

        a.mov(x::eax, x::r14d);
        a.xor_(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(slots.key_offs[0])));
        a.rol(x::eax, 13);
        a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
        a.mov(x::dword_ptr(x::rsp, frame::kSponge + 24), x::eax);

        a.mov(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(slots.key_offs[1])));
        a.add(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(slots.key_offs[2])));
        a.ror(x::eax, 7);
        a.xor_(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(slots.key_offs[3])));
        a.mov(x::dword_ptr(x::rsp, frame::kSponge + 28), x::eax);

        // Branchlessly diffuse bad_delta into all 8 sponge words.
        a.mov(x::ebp, x::dword_ptr(x::rsp, frame::kBadDelta));
        a.imul(x::ebp, x::ebp, static_cast<int32_t>(0x9E3779B1u));
        a.xor_(x::dword_ptr(x::rsp, frame::kSponge + 0), x::ebp);
        a.add(x::dword_ptr(x::rsp, frame::kSponge + 4), x::ebp);
        a.mov(x::eax, x::ebp);
        a.rol(x::eax, 11);
        a.xor_(x::dword_ptr(x::rsp, frame::kSponge + 8), x::eax);
        a.mov(x::eax, x::ebp);
        a.ror(x::eax, 7);
        a.sub(x::dword_ptr(x::rsp, frame::kSponge + 12), x::eax);
        a.mov(x::eax, x::ebp);
        a.rol(x::eax, 17);
        a.xor_(x::dword_ptr(x::rsp, frame::kSponge + 16), x::eax);
        a.mov(x::eax, x::ebp);
        a.ror(x::eax, 3);
        a.add(x::dword_ptr(x::rsp, frame::kSponge + 20), x::eax);
        a.mov(x::eax, x::ebp);
        a.rol(x::eax, 23);
        a.xor_(x::dword_ptr(x::rsp, frame::kSponge + 24), x::eax);
        a.sub(x::dword_ptr(x::rsp, frame::kSponge + 28), x::ebp);

        // 8 nonlinear ARX sponge rounds.
        asmjit::Label sp_lp = a.newLabel();
        a.mov(x::ecx, 8);
        a.bind(sp_lp);
        auto sp_step_xor = [&](int dst_i, int src_i, uint8_t rot, uint32_t mul) {
            a.mov(x::eax, x::dword_ptr(x::rsp, frame::kSponge + dst_i * 4));
            a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + src_i * 4));
            if (dst_i == 0 || dst_i == 4)
                a.rol(x::eax, rot);
            else
                a.ror(x::eax, rot);
            a.imul(x::eax, x::eax, static_cast<int32_t>(mul));
            a.mov(x::dword_ptr(x::rsp, frame::kSponge + dst_i * 4), x::eax);
        };
        auto sp_step_add = [&](int dst_i, int src_i, uint32_t addk) {
            a.mov(x::eax, x::dword_ptr(x::rsp, frame::kSponge + dst_i * 4));
            a.add(x::eax, x::dword_ptr(x::rsp, frame::kSponge + src_i * 4));
            a.add(x::eax, static_cast<int32_t>(addk));
            a.mov(x::dword_ptr(x::rsp, frame::kSponge + dst_i * 4), x::eax);
        };
        sp_step_xor(0, 1, sp_rot, sp_mul);
        sp_step_add(1, 2, ks_add);
        sp_step_xor(2, 3, ks_rot, ks_mul);
        sp_step_add(3, 4, sp_add);
        sp_step_xor(4, 5, sp_rot, ht_mul);
        sp_step_add(5, 6, ht_add);
        sp_step_xor(6, 7, ks_rot, sp_mul);
        sp_step_add(7, 0, ks_add);
        a.dec(x::ecx);
        a.jnz(sp_lp);

        // Unmask blob RVAs from scattered .ent80 slots using ptr_mask ^ s[0..3].
        a.mov(x::r10, x::qword_ptr(x::rsp, frame::kImgBase));
        auto load_masked_ptr = [&](uint32_t slot_off, int32_t s_idx, int32_t dst_frame) {
            a.mov(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(slot_off)));
            a.xor_(x::eax, static_cast<int32_t>(ptr_mask));
            a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + s_idx * 4));
            a.add(x::rax, x::r10);
            a.mov(x::qword_ptr(x::rsp, dst_frame), x::rax);
        };
        load_masked_ptr(slots.vm_htab_off, 2, frame::kHtabPtr);
        load_masked_ptr(slots.vm_sbox_off, 3, frame::kSboxPtr);
        load_masked_ptr(slots.vm_bc_off, 4, frame::kBcPtr);

        a.mov(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(slots.vm_bc_cnt_off)));
        a.xor_(x::eax, static_cast<int32_t>(ptr_mask));
        a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 5 * 4));
        a.mov(x::dword_ptr(x::rsp, frame::kBcCount), x::eax);

        // Decrypt 256B sbox + 256B inv_sbox into [rsp + kSbox .. kSbox+511] while hashing all 512 bytes.
        const uint32_t expected_sb_fnv = compute_sbox_digest();
        asmjit::Label sb_lp = a.newLabel();
        a.mov(x::rsi, x::qword_ptr(x::rsp, frame::kSboxPtr));
        a.mov(x::r15d, static_cast<int32_t>(2166136261u ^ tag_dom));
        a.xor_(x::ecx, x::ecx);
        a.bind(sb_lp);
        a.mov(x::edx, x::ecx);
        a.and_(x::edx, 7);
        a.mov(x::eax, x::dword_ptr(x::rsp, x::rdx, 2, frame::kSponge));
        a.mov(x::ebx, x::ecx);
        a.imul(x::ebx, x::ebx, static_cast<int32_t>(sp_mul));
        a.add(x::eax, x::ebx);
        a.xor_(x::eax, static_cast<int32_t>(sp_add));
        a.rol(x::eax, sp_rot);
        a.mov(x::edx, x::eax);
        a.shr(x::edx, 16);
        a.xor_(x::eax, x::edx);
        a.xor_(x::al, x::byte_ptr(x::rsi, x::rcx));
        a.mov(x::byte_ptr(x::rsp, x::rcx, 0, frame::kSbox), x::al);
        a.movzx(x::eax, x::al);
        a.xor_(x::r15d, x::eax);
        a.imul(x::r15d, x::r15d, static_cast<int32_t>(sp_mul));
        a.rol(x::r15d, sp_rot);
        a.inc(x::ecx);
        a.cmp(x::ecx, 512);
        a.jb(sb_lp);
        // Branchlessly fold any S-box tamper or bc_count mismatch into bad_delta -> kDomMask-independent check.
        a.xor_(x::r15d, static_cast<int32_t>(expected_sb_fnv));
        a.mov(x::eax, x::dword_ptr(x::rsp, frame::kBcCount));
        a.xor_(x::eax, static_cast<int32_t>(bytecode_count()));
        a.or_(x::r15d, x::eax);
        a.or_(x::dword_ptr(x::rsp, frame::kBadDelta), x::r15d);

        // Initialize vregs[0..15]: v[i] = rotl(s[i&7] + i*0x9E3779B9, i+3).
        for (int i = 0; i < 16; ++i) {
            a.mov(x::eax, x::dword_ptr(x::rsp, frame::kSponge + (i & 7) * 4));
            a.add(x::eax, static_cast<int32_t>(static_cast<uint32_t>(i) * 0x9E3779B9u));
            a.rol(x::eax, static_cast<uint8_t>((i + 3) & 31));
            a.mov(x::dword_ptr(x::rsp, frame::kVreg + i * 4), x::eax);
        }
        a.mov(x::dword_ptr(x::rsp, frame::kVreg + pr(R_CNT) * 4), static_cast<int32_t>(feistel_rounds));
        a.mov(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 0));
        a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 5 * 4));
        a.mov(x::dword_ptr(x::rsp, frame::kVreg + pr(R_KEY) * 4), x::eax);
        for (int k = 0; k < 4; ++k) {
            a.mov(x::eax, x::dword_ptr(x::rsp, frame::kSponge + (1 + k) * 4));
            a.mov(x::dword_ptr(x::rsp, frame::kVreg + reg_perm[R_SP0 + k] * 4), x::eax);
        }

        // Load scattered (acc_sh, aux_sh) shares according to mode_flag (EP vs TLS).
        auto emit_combine_4 = [&](const array<uint32_t, 4>& offs) {
            a.mov(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(offs[0])));
            a.add(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(offs[1])));
            a.xor_(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(offs[2])));
            a.add(x::eax, x::dword_ptr(x::r11, static_cast<int32_t>(offs[3])));
        };
        asmjit::Label sh_ep = a.newLabel(), sh_done = a.newLabel();
        a.mov(x::dword_ptr(x::rsp, frame::kDomMask), 0);
        if (has_tls) {
            a.cmp(x::dword_ptr(x::rsp, frame::kMode), 1);
            a.jne(sh_ep);
            a.mov(x::dword_ptr(x::rsp, frame::kDomMask), static_cast<int32_t>(tls_dom));
            emit_combine_4(slots.tls_acc_offs);
            a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 0));
            a.xor_(x::eax, static_cast<int32_t>(tls_dom));
            a.mov(x::dword_ptr(x::rsp, frame::kVreg + pr(R_ACC) * 4), x::eax);
            emit_combine_4(slots.tls_aux_offs);
            a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 4));
            a.xor_(x::eax, static_cast<int32_t>(_rotl(tls_dom, 9)));
            a.mov(x::dword_ptr(x::rsp, frame::kVreg + pr(R_AUX) * 4), x::eax);
            a.jmp(sh_done);
        }
        a.bind(sh_ep);
        emit_combine_4(slots.ep_acc_offs);
        a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 0));
        a.mov(x::dword_ptr(x::rsp, frame::kVreg + pr(R_ACC) * 4), x::eax);
        emit_combine_4(slots.ep_aux_offs);
        a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 4));
        a.mov(x::dword_ptr(x::rsp, frame::kVreg + pr(R_AUX) * 4), x::eax);
        a.bind(sh_done);

        // Compute raw handler-table digest right after emitting handlers and patch placeholder imm32.
        asmjit::Label htab_chk_lbl = a.newLabel();
        a.bind(htab_chk_lbl);
        a.mov(x::rsi, x::qword_ptr(x::rsp, frame::kHtabPtr));
        a.mov(x::r15d, static_cast<int32_t>(2166136261u ^ ht_add));
        a.xor_(x::r12d, x::r12d);
        asmjit::Label ht_chk_lp = a.newLabel();
        a.bind(ht_chk_lp);
        a.mov(x::eax, x::r12d);
        a.and_(x::eax, 7);
        a.mov(x::ebx, x::dword_ptr(x::rsp, x::rax, 2, frame::kSponge));
        a.mov(x::ecx, x::r12d);
        a.imul(x::ecx, x::ecx, static_cast<int32_t>(ht_mul));
        a.xor_(x::ebx, x::ecx);
        a.add(x::ebx, static_cast<int32_t>(ht_add));
        a.lea(x::eax, x::dword_ptr(x::r12d, 3));
        a.and_(x::eax, 7);
        a.mov(x::edx, x::dword_ptr(x::rsp, x::rax, 2, frame::kSponge));
        a.mov(x::ecx, x::r12d);
        a.and_(x::ecx, 15);
        a.inc(x::ecx);
        a.rol(x::edx, x::cl);
        a.xor_(x::ebx, x::edx);
        a.mov(x::eax, x::dword_ptr(x::rsi, x::r12, 2, 0));
        a.xor_(x::eax, x::ebx);
        a.xor_(x::r15d, x::eax);
        a.imul(x::r15d, x::r15d, static_cast<int32_t>(ht_mul));
        a.rol(x::r15d, ks_rot);
        a.inc(x::r12d);
        a.cmp(x::r12d, 256);
        a.jb(ht_chk_lp);
        a.xor_(x::r15d, 0x22334455); // patched below to expected raw htab digest
        const size_t x64_ht_patch_end = ch.textSection()->buffer().size();
        a.or_(x::dword_ptr(x::rsp, frame::kBadDelta), x::r15d);

        // Init ks_lo, ks_hi, bc_mac, pc, vsp, step_cnt.
        a.mov(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 0));
        a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kSponge + 8));
        a.rol(x::ecx, 7);
        a.xor_(x::eax, x::ecx);
        a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kSponge + 16));
        a.ror(x::ecx, 11);
        a.xor_(x::eax, x::ecx);
        a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 24));
        a.mov(x::dword_ptr(x::rsp, frame::kKsLo), x::eax);

        a.mov(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 4));
        a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kSponge + 12));
        a.rol(x::ecx, 13);
        a.xor_(x::eax, x::ecx);
        a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kSponge + 20));
        a.ror(x::ecx, 5);
        a.xor_(x::eax, x::ecx);
        a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 28));
        a.mov(x::dword_ptr(x::rsp, frame::kKsHi), x::eax);

        a.mov(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 28));
        a.xor_(x::eax, static_cast<int32_t>(mac_init));
        a.mov(x::dword_ptr(x::rsp, frame::kBcMac), x::eax);
        a.mov(x::dword_ptr(x::rsp, frame::kPc), 0);
        a.mov(x::dword_ptr(x::rsp, frame::kVsp), 0);
        a.mov(x::dword_ptr(x::rsp, frame::kStepCnt), 0);

        asmjit::Label disp_base = a.newLabel();
        asmjit::Label trap_lbl = a.newLabel();
        asmjit::Label halt_lbl = a.newLabel();
        array<asmjit::Label, OP_COUNT> h_lbls{};
        for (size_t i = 0; i < OP_COUNT; ++i)
            h_lbls[i] = a.newLabel();

        a.lea(x::rax, x::qword_ptr(disp_base));
        a.mov(x::qword_ptr(x::rsp, frame::kDispPtr), x::rax);

        // Helper: substitute 4 bytes of reg (eax) using sbox/inv_sbox at frame_off (clobbers ebx, ecx, edx, esi).
        auto emit_sbox_eax = [&](int32_t tb_frame_off) {
            a.lea(x::rsi, x::qword_ptr(x::rsp, tb_frame_off));
            a.xor_(x::edx, x::edx);
            for (int b = 0; b < 4; ++b) {
                a.movzx(x::ecx, x::al);
                a.movzx(x::ecx, x::byte_ptr(x::rsi, x::rcx));
                if (b > 0)
                    a.shl(x::ecx, b * 8);
                a.or_(x::edx, x::ecx);
                if (b < 3)
                    a.shr(x::eax, 8);
            }
            a.mov(x::eax, x::edx);
        };

        // ---- Fetch / Decrypt / Ratchet / Encrypted Table Indirect Dispatch ----
        a.bind(disp_base);
        if (!is_native) {
            a.pushfq();
            a.pop(x::rax);
            a.and_(x::eax, 0x100);
            a.or_(x::dword_ptr(x::rsp, frame::kBadDelta), x::eax);
        }
        a.mov(x::eax, x::dword_ptr(x::rsp, frame::kStepCnt));
        a.cmp(x::eax, 512);
        a.jae(trap_lbl);
        a.inc(x::eax);
        a.mov(x::dword_ptr(x::rsp, frame::kStepCnt), x::eax);
        if (!is_native) {
            // Every 16 dispatch steps, re-check PEB debugger flags and 64-bit RDTSC delta
            // branchlessly into kBadDelta and poison kKsLo immediately on anomaly.
            asmjit::Label skip_periodic_dbg = a.newLabel();
            a.test(x::eax, 0x0F);
            a.jnz(skip_periodic_dbg);
            x::Mem peb_m = x::qword_ptr(0x60);
            peb_m.setSegment(x::gs);
            a.mov(x::rcx, peb_m);
            a.movzx(x::ebx, x::byte_ptr(x::rcx, 2));
            a.mov(x::esi, x::dword_ptr(x::rcx, 0xBC));
            a.and_(x::esi, 0x70);
            a.or_(x::ebx, x::esi);
            a.rdtsc();
            a.shl(x::rdx, 32);
            a.or_(x::rax, x::rdx);
            a.mov(x::edx, x::dword_ptr(x::rsp, frame::kT0Hi));
            a.shl(x::rdx, 32);
            a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kT0Lo));
            a.or_(x::rdx, x::rcx);
            a.sub(x::rax, x::rdx);
            a.mov(x::rcx, static_cast<uint64_t>(0x0000000040000000ULL));
            a.cmp(x::rax, x::rcx);
            a.seta(x::cl);
            a.movzx(x::ecx, x::cl);
            a.or_(x::ebx, x::ecx);
            a.or_(x::dword_ptr(x::rsp, frame::kBadDelta), x::ebx);
            a.imul(x::ebx, x::ebx, static_cast<int32_t>(0x9E3779B1u));
            a.xor_(x::dword_ptr(x::rsp, frame::kKsLo), x::ebx);
            a.bind(skip_periodic_dbg);
        }

        a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kPc));
        a.cmp(x::ecx, x::dword_ptr(x::rsp, frame::kBcCount));
        a.jae(trap_lbl);
        a.mov(x::rsi, x::qword_ptr(x::rsp, frame::kBcPtr));
        a.mov(x::r8d, x::dword_ptr(x::rsi, x::rcx, 3, 0)); // w0
        a.mov(x::r9d, x::dword_ptr(x::rsi, x::rcx, 3, 4)); // w1
        a.inc(x::ecx);
        a.mov(x::dword_ptr(x::rsp, frame::kPc), x::ecx);

        a.mov(x::r10d, x::dword_ptr(x::rsp, frame::kKsLo));
        a.mov(x::r11d, x::dword_ptr(x::rsp, frame::kKsHi));

        // k0 = (ks_lo * ks_mul) ^ rotl(ks_hi, ks_rot)
        a.mov(x::eax, x::r10d);
        a.imul(x::eax, x::eax, static_cast<int32_t>(ks_mul));
        a.mov(x::ebx, x::r11d);
        a.rol(x::ebx, ks_rot);
        a.xor_(x::eax, x::ebx);
        a.xor_(x::eax, x::r8d); // p0

        // k1 = (ks_hi * sp_mul) ^ rotr(ks_lo, sp_rot) ^ ks_add
        a.mov(x::edx, x::r11d);
        a.imul(x::edx, x::edx, static_cast<int32_t>(sp_mul));
        a.mov(x::ebx, x::r10d);
        a.ror(x::ebx, sp_rot);
        a.xor_(x::edx, x::ebx);
        a.xor_(x::edx, static_cast<int32_t>(ks_add));
        a.xor_(x::edx, x::r9d); // imm
        a.mov(x::dword_ptr(x::rsp, frame::kImm), x::edx);

        // Save pre_mac in r15d, update bc_mac = rotl((bc_mac ^ w0) * sp_mul, sp_rot) ^ w1.
        a.mov(x::r15d, x::dword_ptr(x::rsp, frame::kBcMac));
        a.mov(x::ebx, x::r15d);
        a.xor_(x::ebx, x::r8d);
        a.imul(x::ebx, x::ebx, static_cast<int32_t>(sp_mul));
        a.rol(x::ebx, sp_rot);
        a.xor_(x::ebx, x::r9d);
        a.mov(x::dword_ptr(x::rsp, frame::kBcMac), x::ebx);

        // Ratchet ks_lo, ks_hi on ciphertext w0, w1.
        a.mov(x::ebx, x::r10d);
        a.xor_(x::ebx, x::r8d);
        a.rol(x::ebx, ks_rot);
        a.mov(x::ecx, x::r11d);
        a.imul(x::ecx, x::ecx, static_cast<int32_t>(ks_mul));
        a.add(x::ebx, x::ecx);
        a.add(x::ebx, static_cast<int32_t>(ks_add));
        a.mov(x::dword_ptr(x::rsp, frame::kKsLo), x::ebx);

        a.mov(x::ecx, x::r11d);
        a.xor_(x::ecx, x::r9d);
        a.ror(x::ecx, sp_rot);
        a.add(x::ebx, static_cast<int32_t>(sp_add));
        a.xor_(x::ecx, x::ebx);
        a.mov(x::dword_ptr(x::rsp, frame::kKsHi), x::ecx);

        // Unpack p0: rop (r12d), dst (kDst), src (kSrc), aux (kAux).
        a.mov(x::r12d, x::eax);
        a.and_(x::r12d, 0xFF);
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 8);
        a.and_(x::ecx, 15);
        a.mov(x::dword_ptr(x::rsp, frame::kDst), x::ecx);
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 12);
        a.and_(x::ecx, 15);
        a.mov(x::dword_ptr(x::rsp, frame::kSrc), x::ecx);
        a.shr(x::eax, 16);
        a.and_(x::eax, 0xFF);
        a.mov(x::dword_ptr(x::rsp, frame::kAux), x::eax);

        // Compute htab_mask(rop, s) and indirect-jump through encrypted 256-entry table.
        a.mov(x::eax, x::r12d);
        a.and_(x::eax, 7);
        a.mov(x::ebx, x::dword_ptr(x::rsp, x::rax, 2, frame::kSponge));
        a.mov(x::ecx, x::r12d);
        a.imul(x::ecx, x::ecx, static_cast<int32_t>(ht_mul));
        a.xor_(x::ebx, x::ecx);
        a.add(x::ebx, static_cast<int32_t>(ht_add));

        a.lea(x::eax, x::dword_ptr(x::r12d, 3));
        a.and_(x::eax, 7);
        a.mov(x::edx, x::dword_ptr(x::rsp, x::rax, 2, frame::kSponge));
        a.mov(x::ecx, x::r12d);
        a.and_(x::ecx, 15);
        a.inc(x::ecx);
        a.rol(x::edx, x::cl);
        a.xor_(x::ebx, x::edx); // mask

        a.mov(x::rsi, x::qword_ptr(x::rsp, frame::kHtabPtr));
        a.mov(x::eax, x::dword_ptr(x::rsi, x::r12, 2, 0));
        a.xor_(x::eax, x::ebx);
        a.movsxd(x::rax, x::eax);
        a.add(x::rax, x::qword_ptr(x::rsp, frame::kDispPtr));
        a.jmp(x::rax);

        // ---- Shuffled Handlers ----
        for (size_t hi = 0; hi < OP_COUNT; ++hi) {
            const uint8_t op = handler_order[hi];
            a.bind(h_lbls[op]);
            switch (op) {
            case OP_XOR_IMM:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kImm));
                a.xor_(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg), x::eax);
                break;
            case OP_ADD_IMM:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kImm));
                a.add(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg), x::eax);
                break;
            case OP_SUB_IMM:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kImm));
                a.sub(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg), x::eax);
                break;
            case OP_ROTL_IMM:
                a.mov(x::edx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kImm));
                a.and_(x::ecx, 31);
                a.rol(x::dword_ptr(x::rsp, x::rdx, 2, frame::kVreg), x::cl);
                break;
            case OP_ROTR_IMM:
                a.mov(x::edx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kImm));
                a.and_(x::ecx, 31);
                a.ror(x::dword_ptr(x::rsp, x::rdx, 2, frame::kVreg), x::cl);
                break;
            case OP_MUL_IMM:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::rsp, frame::kImm));
                a.or_(x::edx, 1);
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg));
                a.imul(x::eax, x::edx);
                a.mov(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg), x::eax);
                break;
            case OP_NEG_REG:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.neg(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg));
                break;
            case OP_NOT_REG:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.not_(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg));
                break;
            case OP_BSWAP_REG:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg));
                a.bswap(x::eax);
                a.mov(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg), x::eax);
                break;
            case OP_XCHG_REG:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::rsp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::rsp, x::rdx, 2, frame::kVreg));
                a.mov(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg), x::ebx);
                a.mov(x::dword_ptr(x::rsp, x::rdx, 2, frame::kVreg), x::eax);
                break;
            case OP_XOR_REG: // MBA: (a | b) - (a & b)
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::rsp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::rsp, x::rdx, 2, frame::kVreg));
                a.mov(x::r8d, x::eax);
                a.or_(x::r8d, x::ebx);
                a.and_(x::eax, x::ebx);
                a.sub(x::r8d, x::eax);
                a.mov(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg), x::r8d);
                break;
            case OP_ADD_REG: // MBA: (a ^ b) + 2*(a & b)
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::rsp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::rsp, x::rdx, 2, frame::kVreg));
                a.mov(x::r8d, x::eax);
                a.xor_(x::r8d, x::ebx);
                a.and_(x::eax, x::ebx);
                a.lea(x::eax, x::dword_ptr(x::r8d, x::rax, 1, 0));
                a.mov(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg), x::eax);
                break;
            case OP_SUB_REG: // MBA: a + (~b) + 1
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::rsp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::rsp, x::rdx, 2, frame::kVreg));
                a.not_(x::ebx);
                a.add(x::eax, x::ebx);
                a.inc(x::eax);
                a.mov(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg), x::eax);
                break;
            case OP_MBA_MIX_REG: // v[d] ^= ((v[s] ^ imm) + 2*(v[s] & imm))
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::rsp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rdx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::rsp, frame::kImm));
                a.mov(x::r8d, x::eax);
                a.xor_(x::r8d, x::ebx);
                a.and_(x::eax, x::ebx);
                a.lea(x::eax, x::dword_ptr(x::r8d, x::rax, 1, 0));
                a.xor_(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg), x::eax);
                break;
            case OP_SBOX_SUB:
                a.mov(x::r8d, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::r8, 2, frame::kVreg));
                emit_sbox_eax(frame::kSbox);
                a.mov(x::dword_ptr(x::rsp, x::r8, 2, frame::kVreg), x::eax);
                break;
            case OP_SBOX_INV:
                a.mov(x::r8d, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::r8, 2, frame::kVreg));
                emit_sbox_eax(frame::kInvSbox);
                a.mov(x::dword_ptr(x::rsp, x::r8, 2, frame::kVreg), x::eax);
                break;
            case OP_FEISTEL_STEP:
                a.mov(x::edx, x::dword_ptr(x::rsp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rdx, 2, frame::kVreg));
                a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kImm));
                emit_sbox_eax(frame::kSbox);
                a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
                a.rol(x::eax, sp_rot);
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kAux));
                a.and_(x::ecx, 7);
                a.mov(x::edx, x::dword_ptr(x::rsp, x::rcx, 2, frame::kSponge));
                a.xor_(x::edx, static_cast<int32_t>(sp_add));
                a.add(x::eax, x::edx);
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.xor_(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg), x::eax);
                break;
            case OP_MIX_SPONGE:
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kVreg + pr(R_SP0) * 4));
                a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kVreg + pr(R_SP1) * 4));
                a.rol(x::eax, sp_rot);
                a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
                emit_sbox_eax(frame::kSbox);
                a.mov(x::dword_ptr(x::rsp, frame::kVreg + pr(R_SP0) * 4), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kVreg + pr(R_SP2) * 4));
                a.add(x::dword_ptr(x::rsp, frame::kVreg + pr(R_SP1) * 4), x::ecx);
                a.add(x::dword_ptr(x::rsp, frame::kVreg + pr(R_SP1) * 4), static_cast<int32_t>(sp_add));
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kVreg + pr(R_SP2) * 4));
                a.xor_(x::ecx, x::dword_ptr(x::rsp, frame::kVreg + pr(R_SP3) * 4));
                a.ror(x::ecx, ks_rot);
                a.imul(x::ecx, x::ecx, static_cast<int32_t>(ks_mul));
                a.mov(x::dword_ptr(x::rsp, frame::kVreg + pr(R_SP2) * 4), x::ecx);
                a.xor_(x::dword_ptr(x::rsp, frame::kVreg + pr(R_SP3) * 4), x::eax);
                break;
            case OP_KEY_RATCHET:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg));
                a.mov(x::edx, x::eax);
                a.add(x::eax, x::dword_ptr(x::rsp, frame::kImm));
                a.xor_(x::dword_ptr(x::rsp, frame::kKsLo), x::eax);
                a.xor_(x::edx, x::dword_ptr(x::rsp, frame::kKsHi));
                a.rol(x::edx, 7);
                a.mov(x::dword_ptr(x::rsp, frame::kKsHi), x::edx);
                break;
            case OP_LOOP_BEGIN:
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kPc));
                a.mov(x::dword_ptr(x::rsp, frame::kLoopPc), x::eax);
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kKsLo));
                a.mov(x::dword_ptr(x::rsp, frame::kLoopKsLo), x::eax);
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kKsHi));
                a.mov(x::dword_ptr(x::rsp, frame::kLoopKsHi), x::eax);
                break;
            case OP_DEC_JNZ: {
                asmjit::Label lp_done = a.newLabel();
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.dec(x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg));
                a.jz(lp_done);
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kLoopPc));
                a.mov(x::dword_ptr(x::rsp, frame::kPc), x::eax);
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kLoopKsLo));
                a.mov(x::dword_ptr(x::rsp, frame::kKsLo), x::eax);
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kLoopKsHi));
                a.mov(x::dword_ptr(x::rsp, frame::kKsHi), x::eax);
                a.bind(lp_done);
                break;
            }
            case OP_CALL:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kVsp));
                a.cmp(x::ecx, 8);
                a.jae(trap_lbl);
                a.lea(x::rdx, x::qword_ptr(x::rcx, x::rcx, 1)); // vsp*3
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kPc));
                a.mov(x::dword_ptr(x::rsp, x::rdx, 2, frame::kVstack + 0), x::eax);
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kKsLo));
                a.mov(x::dword_ptr(x::rsp, x::rdx, 2, frame::kVstack + 4), x::eax);
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kKsHi));
                a.mov(x::dword_ptr(x::rsp, x::rdx, 2, frame::kVstack + 8), x::eax);
                a.inc(x::ecx);
                a.mov(x::dword_ptr(x::rsp, frame::kVsp), x::ecx);
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kImm));
                a.mov(x::dword_ptr(x::rsp, frame::kPc), x::eax);
                break;
            case OP_RET:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kVsp));
                a.test(x::ecx, x::ecx);
                a.jz(trap_lbl);
                a.dec(x::ecx);
                a.mov(x::dword_ptr(x::rsp, frame::kVsp), x::ecx);
                a.lea(x::rdx, x::qword_ptr(x::rcx, x::rcx, 1));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rdx, 2, frame::kVstack + 0));
                a.mov(x::dword_ptr(x::rsp, frame::kPc), x::eax);
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rdx, 2, frame::kVstack + 4));
                a.mov(x::dword_ptr(x::rsp, frame::kKsLo), x::eax);
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rdx, 2, frame::kVstack + 8));
                a.mov(x::dword_ptr(x::rsp, frame::kKsHi), x::eax);
                break;
            case OP_JMP:
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kImm));
                a.mov(x::dword_ptr(x::rsp, frame::kPc), x::eax);
                break;
            case OP_OPAQUE_SKIP: {
                asmjit::Label no_skip = a.newLabel();
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::rsp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rcx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::rsp, x::rdx, 2, frame::kVreg));
                a.mov(x::r8d, x::eax);
                a.or_(x::r8d, x::ebx);
                a.mov(x::r9d, x::eax);
                a.and_(x::r9d, x::ebx);
                a.sub(x::r8d, x::r9d);
                a.xor_(x::eax, x::ebx);
                a.xor_(x::r8d, x::eax);
                a.jnz(no_skip);
                a.mov(x::eax, x::dword_ptr(x::rsp, frame::kAux));
                a.add(x::dword_ptr(x::rsp, frame::kPc), x::eax);
                a.bind(no_skip);
                break;
            }
            case OP_STAGE_GATE:
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kAux));
                a.and_(x::ecx, 7);
                a.mov(x::eax, x::dword_ptr(x::rsp, x::rcx, 2, frame::kSponge));
                a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kImm));
                a.xor_(x::eax, x::r15d); // diff = pre_mac ^ expected
                a.mov(x::ecx, x::eax);
                a.imul(x::ecx, x::ecx, static_cast<int32_t>(0x9E3779B1u));
                a.xor_(x::dword_ptr(x::rsp, frame::kVreg + pr(R_ACC) * 4), x::ecx);
                a.add(x::dword_ptr(x::rsp, frame::kVreg + pr(R_AUX) * 4), x::eax);
                break;
            case OP_DECOY_ALU:
                a.mov(x::r8d, x::dword_ptr(x::rsp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::rsp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::rsp, x::r8, 2, frame::kVreg));
                a.xor_(x::eax, x::dword_ptr(x::rsp, x::rdx, 2, frame::kVreg));
                a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kImm));
                a.rol(x::eax, 7);
                emit_sbox_eax(frame::kSbox);
                a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kAux));
                a.and_(x::ecx, 7);
                a.add(x::eax, x::dword_ptr(x::rsp, x::rcx, 2, frame::kSponge));
                a.mov(x::dword_ptr(x::rsp, x::r8, 2, frame::kVreg), x::eax);
                break;
            case OP_HALT:
                a.jmp(halt_lbl);
                continue;
            default:
                break;
            }
            a.jmp(disp_base);
        }

        // ---- Halt: verify tag, wipe full stack frame, return resolved RVA in eax ----
        a.bind(halt_lbl);
        if (!is_native) {
            a.pushfq();
            a.pop(x::rax);
            a.and_(x::eax, 0x100);
            a.or_(x::dword_ptr(x::rsp, frame::kBadDelta), x::eax);
            a.rdtsc();
            a.shl(x::rdx, 32);
            a.or_(x::rax, x::rdx);
            a.mov(x::ecx, x::dword_ptr(x::rsp, frame::kT0Hi));
            a.shl(x::rcx, 32);
            a.mov(x::edx, x::dword_ptr(x::rsp, frame::kT0Lo));
            a.or_(x::rcx, x::rdx);
            a.sub(x::rax, x::rcx);
            a.shr(x::rax, 26);
            a.or_(x::dword_ptr(x::rsp, frame::kBadDelta), x::eax);
        }
        a.mov(x::r12d, x::dword_ptr(x::rsp, frame::kVreg + pr(R_ACC) * 4));
        a.mov(x::r13d, x::dword_ptr(x::rsp, frame::kVreg + pr(R_AUX) * 4));
        a.test(x::r12d, x::r12d);
        a.jz(trap_lbl);

        // Verify stub epilogue/transfer tail bytes (closes gap past tail_hash_off).
        a.mov(x::ecx, 0x11223344);
        const size_t x64_epi_len_end = ch.textSection()->buffer().size();
        asmjit::Label skip_epi64 = a.newLabel();
        a.test(x::ecx, x::ecx);
        a.jz(skip_epi64);
        a.mov(x::eax, 0x22334455);
        const size_t x64_epi_rva_end = ch.textSection()->buffer().size();
        a.mov(x::rsi, x::qword_ptr(x::rsp, frame::kImgBase));
        a.add(x::rsi, x::rax);
        a.mov(x::eax, static_cast<int32_t>(2166136261u ^ tag_dom));
        asmjit::Label epi64_lp = a.newLabel();
        a.bind(epi64_lp);
        a.movzx(x::edx, x::byte_ptr(x::rsi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
        a.rol(x::eax, sp_rot);
        a.inc(x::rsi);
        a.dec(x::ecx);
        a.jnz(epi64_lp);
        a.xor_(x::eax, 0x33445566);
        const size_t x64_epi_fnv_end = ch.textSection()->buffer().size();
        a.or_(x::dword_ptr(x::rsp, frame::kBadDelta), x::eax);
        a.bind(skip_epi64);

        // Verify target entry prologue bytes when not running TLS callback (mode != 1).
        size_t x64_prolog_len_end = 0;
        size_t x64_prolog_fnv_end = 0;
        if (!is_native) {
            a.mov(x::ecx, 0x44556677);
            x64_prolog_len_end = ch.textSection()->buffer().size();
            asmjit::Label skip_pr64 = a.newLabel();
            a.test(x::ecx, x::ecx);
            a.jz(skip_pr64);
            a.cmp(x::dword_ptr(x::rsp, frame::kMode), 1);
            a.je(skip_pr64);
            a.mov(x::esi, x::r12d);
            a.add(x::rsi, x::qword_ptr(x::rsp, frame::kImgBase));
            a.mov(x::eax, static_cast<int32_t>(2166136261u ^ tag_dom));
            asmjit::Label pr64_lp = a.newLabel();
            a.bind(pr64_lp);
            a.movzx(x::edx, x::byte_ptr(x::rsi));
            a.xor_(x::eax, x::edx);
            a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
            a.rol(x::eax, sp_rot);
            a.inc(x::rsi);
            a.dec(x::ecx);
            a.jnz(pr64_lp);
            a.xor_(x::eax, 0x55667788);
            x64_prolog_fnv_end = ch.textSection()->buffer().size();
            a.or_(x::dword_ptr(x::rsp, frame::kBadDelta), x::eax);
            a.bind(skip_pr64);
        }

        // Seal all unused/decoy DWORDs (and resolver_off) in .ent80[0..256) so flipping any byte fails closed.
        const uint64_t dmask64 = decoy_dword_mask(slots, seal_tls_slots);
        a.mov(x::edx, 0x66778899);
        const size_t x64_decoy_fnv_end = ch.textSection()->buffer().size();
        asmjit::Label skip_dec64 = a.newLabel();
        a.test(x::edx, x::edx);
        a.jz(skip_dec64);
        a.mov(x::rsi, x::qword_ptr(x::rsp, frame::kNdataBase));
        a.mov(x::rdi, static_cast<int64_t>(dmask64));
        a.mov(x::eax, static_cast<int32_t>(2166136261u ^ tag_dom));
        a.xor_(x::ecx, x::ecx);
        asmjit::Label dec64_lp = a.newLabel(), dec64_nx = a.newLabel();
        a.bind(dec64_lp);
        a.bt(x::rdi, x::rcx);
        a.jnc(dec64_nx);
        a.xor_(x::eax, x::dword_ptr(x::rsi, x::rcx, 2, 0));
        a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
        a.rol(x::eax, sp_rot);
        a.bind(dec64_nx);
        a.inc(x::ecx);
        a.cmp(x::ecx, 64);
        a.jb(dec64_lp);
        a.xor_(x::eax, x::edx);
        a.or_(x::dword_ptr(x::rsp, frame::kBadDelta), x::eax);
        a.bind(skip_dec64);

        a.mov(x::eax, x::r12d);
        a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 24));
        a.rol(x::eax, 13);
        a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kSponge + 28));
        a.xor_(x::eax, static_cast<int32_t>(tag_dom));
        a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kDomMask));
        a.xor_(x::eax, x::dword_ptr(x::rsp, frame::kBadDelta)); // 0 iff full 512B S-box & bc_count intact
        a.cmp(x::eax, x::r13d);
        a.jne(trap_lbl);

        // Compute ephemeral return blinding mask before wiping the stack frame.
        a.mov(x::r14d, x::dword_ptr(x::rsp, frame::kWinMix));
        a.xor_(x::r14d, x::dword_ptr(x::rsp, frame::kTailFnv));
        a.xor_(x::r14d, static_cast<int32_t>(ret_blind_k0));
        a.imul(x::r14d, x::r14d, static_cast<int32_t>(sp_mul));
        a.rol(x::r14d, ret_blind_rot);
        a.mov(x::eax, x::dword_ptr(x::rsp, frame::kVmFnv));
        a.add(x::eax, static_cast<int32_t>(ret_blind_k1));
        a.xor_(x::r14d, x::eax);
        a.xor_(x::r12d, x::r14d); // r12d = target_ep ^ ret_blind

        if (allow_wipe) {
            // Overwrite EP shares on mode==0 (non-DLL TLS EXE), and all 25 OEP slots on mode==2 (non-TLS EXE).
            asmjit::Label skip_wipe = a.newLabel(), wipe_ep_only = a.newLabel();
            a.cmp(x::dword_ptr(x::rsp, frame::kMode), 1);
            a.je(skip_wipe);
            a.mov(x::rsi, x::qword_ptr(x::rsp, frame::kNdataBase));
            a.mov(x::ebx, x::dword_ptr(x::rsp, frame::kSponge + 0));
            auto wipe_slot = [&](uint32_t off) {
                a.imul(x::ebx, x::ebx, static_cast<int32_t>(ks_mul));
                a.add(x::ebx, static_cast<int32_t>(ks_add));
                a.mov(x::dword_ptr(x::rsi, static_cast<int32_t>(off)), x::ebx);
            };
            for (size_t i = 0; i < 4; ++i) {
                wipe_slot(slots.ep_acc_offs[i]);
                wipe_slot(slots.ep_aux_offs[i]);
            }
            a.cmp(x::dword_ptr(x::rsp, frame::kMode), 2);
            a.jne(wipe_ep_only);
            for (size_t i = 0; i < 4; ++i) {
                wipe_slot(slots.key_offs[i]);
                wipe_slot(slots.tls_acc_offs[i]);
                wipe_slot(slots.tls_aux_offs[i]);
            }
            wipe_slot(slots.vm_code_off);
            wipe_slot(slots.vm_htab_off);
            wipe_slot(slots.vm_sbox_off);
            wipe_slot(slots.vm_bc_off);
            wipe_slot(slots.vm_bc_cnt_off);
            a.bind(wipe_ep_only);
            a.bind(skip_wipe);
        }

        // Wipe frame (zero sbox, inv_sbox, vregs, sponge, ks, vstack, pad) before returning.
        a.cld();
        a.mov(x::rdi, x::rsp);
        a.mov(x::ecx, fsz / 8);
        a.xor_(x::eax, x::eax);
        a.rep().stosq();

        a.mov(x::eax, x::r12d);
        a.add(x::rsp, fsz);
        for (int i = 7; i >= 0; --i)
            a.pop(callee64[push_order64[static_cast<size_t>(i)]]);
        a.ret();

        // ---- Poison/Trap Handler: wipe frame and fault ----
        a.bind(trap_lbl);
        a.cld();
        a.mov(x::rdi, x::rsp);
        a.mov(x::ecx, fsz / 8);
        a.xor_(x::eax, x::eax);
        a.rep().stosq();
        a.ud2();

        EmittedEngine out{};
        const auto& buf = ch.textSection()->buffer();
        out.code.assign(buf.data(), buf.data() + buf.size());
        out.epi_len_imm_end = x64_epi_len_end;
        out.epi_rva_imm_end = x64_epi_rva_end;
        out.epi_fnv_imm_end = x64_epi_fnv_end;
        out.prolog_len_imm_end = x64_prolog_len_end;
        out.prolog_fnv_imm_end = x64_prolog_fnv_end;
        out.decoy_fnv_imm_end = x64_decoy_fnv_end;
        const int32_t disp_off = static_cast<int32_t>(ch.labelOffsetFromBase(disp_base));
        const int32_t trap_rel = static_cast<int32_t>(ch.labelOffsetFromBase(trap_lbl)) - disp_off;
        out.raw_handler_offs.assign(256u, trap_rel);
        for (size_t op = 0; op < OP_COUNT; ++op) {
            const int32_t h_rel = static_cast<int32_t>(ch.labelOffsetFromBase(h_lbls[op])) - disp_off;
            out.raw_handler_offs[op_map[op]] = h_rel;
        }
        const uint32_t ht_digest = compute_htab_digest(out.raw_handler_offs);
        if (x64_ht_patch_end >= 4u && x64_ht_patch_end <= out.code.size())
            memcpy(out.code.data() + x64_ht_patch_end - 4u, &ht_digest, 4u);
        else
            throw runtime_error("OepVm: x64 htab digest patch out of bounds");
        return out;
    }

} // namespace ent8::oep
