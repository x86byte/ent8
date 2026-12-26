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

    inline EmittedEngine Plan::emit_x86(asmjit::JitRuntime&, const ScatteredSlots& slots, bool is_native,
                                        bool allow_wipe, bool seal_tls_slots, uint32_t cookie_ok,
                                        uint32_t preinit_cookie_poison) const {
        namespace x = asmjit::x86;
        asmjit::CodeHolder ch;
        ch.init(asmjit::Environment(asmjit::Arch::kX86));
        x::Assembler a(&ch);

        const x::Gp callee32[4] = {x::ebx, x::ebp, x::esi, x::edi};
        const int32_t fsz = total_frame();
        for (size_t i = 0; i < 4; ++i)
            a.push(callee32[push_order32[i]]);
        if (prologue_variant == 1u)
            a.lea(x::eax, x::dword_ptr(x::esp, -fsz));
        else if (prologue_variant == 2u)
            a.xor_(x::eax, x::eax);
        else if (prologue_variant == 3u)
            a.mov(x::eax, static_cast<int32_t>(code_mix_k0));
        a.sub(x::esp, fsz);

        // Args sit at [esp + fsz + 16 + 4 + idx*4].
        const int32_t kArg = fsz + 20;
        a.mov(x::eax, x::dword_ptr(x::esp, kArg + 0));
        a.mov(x::dword_ptr(x::esp, frame::kImgBase), x::eax); // img_base
        a.mov(x::ecx, x::dword_ptr(x::esp, kArg + 24));
        a.add(x::ecx, x::eax);
        a.mov(x::dword_ptr(x::esp, frame::kNdataBase), x::ecx); // ndata_base
        a.mov(x::eax, x::dword_ptr(x::esp, kArg + 16));
        a.mov(x::dword_ptr(x::esp, frame::kMode), x::eax);
        a.mov(x::eax, x::dword_ptr(x::esp, kArg + 20));
        a.mov(x::dword_ptr(x::esp, frame::kBadDelta), x::eax);
        a.mov(x::dword_ptr(x::esp, frame::kDomMask), 0);

        a.mov(x::ebx, x::dword_ptr(x::esp, kArg + 4));  // win_mix
        a.mov(x::esi, x::dword_ptr(x::esp, kArg + 8));  // tail_fnv
        a.mov(x::edi, x::dword_ptr(x::esp, kArg + 12)); // vm_fnv
        a.mov(x::dword_ptr(x::esp, frame::kWinMix), x::ebx);
        a.mov(x::dword_ptr(x::esp, frame::kTailFnv), x::esi);
        a.mov(x::dword_ptr(x::esp, frame::kVmFnv), x::edi);
        a.mov(x::ebp, x::ecx); // ebp = ndata_base

        // Independent seal-header verification (blocks direct VM call bypassing init_go).
        if (preinit_cookie_poison != 0u) {
            // Mode 1 runs inside init_go prior to arming tamper_cookie/init_flag=1.
            asmjit::Label sh_post = a.newLabel(), sh_chk = a.newLabel();
            a.cmp(x::dword_ptr(x::esp, frame::kMode), 1);
            a.jne(sh_post);
            a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_INIT_FLAG_OFF)));
            a.xor_(x::eax, 2);
            a.mov(x::edx, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_SEAL_OFFSET + 16u)));
            a.xor_(x::edx, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_SEAL_OFFSET + 0u)));
            a.xor_(x::edx, static_cast<int32_t>(cookie_ok ^ preinit_cookie_poison));
            a.jmp(sh_chk);
            a.bind(sh_post);
            a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_INIT_FLAG_OFF)));
            a.xor_(x::eax, 1);
            a.mov(x::edx, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_SEAL_OFFSET + 16u)));
            a.xor_(x::edx, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_SEAL_OFFSET + 0u)));
            a.xor_(x::edx, static_cast<int32_t>(cookie_ok));
            a.bind(sh_chk);
            a.or_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_STRIKE_OFF)));
            a.or_(x::eax, x::edx);
            a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::eax);
        } else {
            a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_INIT_FLAG_OFF)));
            a.xor_(x::eax, 1);
            a.or_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_STRIKE_OFF)));
            a.mov(x::edx, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_SEAL_OFFSET + 16u)));
            a.xor_(x::edx, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_SEAL_OFFSET + 0u)));
            a.xor_(x::edx, static_cast<int32_t>(cookie_ok));
            a.or_(x::eax, x::edx);
            a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::eax);
        }

        if (!is_native) {
            x::Mem peb_m = x::dword_ptr(0x30);
            peb_m.setSegment(x::fs);
            a.mov(x::eax, peb_m);
            a.movzx(x::ecx, x::byte_ptr(x::eax, 2));
            a.mov(x::edx, x::dword_ptr(x::eax, 0x68));
            a.and_(x::edx, 0x70);
            a.or_(x::ecx, x::edx);
            a.pushfd();
            a.pop(x::eax);
            a.and_(x::eax, 0x100);
            a.or_(x::ecx, x::eax);
            a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::ecx);
            a.rdtsc();
            a.mov(x::dword_ptr(x::esp, frame::kT0Lo), x::eax);
            a.mov(x::dword_ptr(x::esp, frame::kT0Hi), x::edx);
        }

        // Initial 8-word sponge state.
        a.mov(x::eax, x::ebx);
        a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(slots.key_offs[0])));
        a.mov(x::dword_ptr(x::esp, frame::kSponge + 0), x::eax);

        a.mov(x::eax, x::esi);
        a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(slots.key_offs[1])));
        a.mov(x::dword_ptr(x::esp, frame::kSponge + 4), x::eax);

        a.mov(x::eax, x::edi);
        a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(slots.key_offs[2])));
        a.mov(x::dword_ptr(x::esp, frame::kSponge + 8), x::eax);

        a.mov(x::eax, x::ebx);
        a.add(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(slots.key_offs[3])));
        a.xor_(x::eax, static_cast<int32_t>(sp_add));
        a.mov(x::dword_ptr(x::esp, frame::kSponge + 12), x::eax);

        a.mov(x::eax, x::esi);
        a.xor_(x::eax, x::edi);
        a.rol(x::eax, sp_rot);
        a.add(x::eax, static_cast<int32_t>(ks_add));
        a.mov(x::dword_ptr(x::esp, frame::kSponge + 16), x::eax);

        a.mov(x::eax, x::ebx);
        a.add(x::eax, x::esi);
        a.ror(x::eax, ks_rot);
        a.xor_(x::eax, static_cast<int32_t>(ht_add));
        a.mov(x::dword_ptr(x::esp, frame::kSponge + 20), x::eax);

        a.mov(x::eax, x::edi);
        a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(slots.key_offs[0])));
        a.rol(x::eax, 13);
        a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
        a.mov(x::dword_ptr(x::esp, frame::kSponge + 24), x::eax);

        a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(slots.key_offs[1])));
        a.add(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(slots.key_offs[2])));
        a.ror(x::eax, 7);
        a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(slots.key_offs[3])));
        a.mov(x::dword_ptr(x::esp, frame::kSponge + 28), x::eax);

        // Diffuse bad_delta into sponge.
        a.mov(x::edx, x::dword_ptr(x::esp, frame::kBadDelta));
        a.imul(x::edx, x::edx, static_cast<int32_t>(0x9E3779B1u));
        a.xor_(x::dword_ptr(x::esp, frame::kSponge + 0), x::edx);
        a.add(x::dword_ptr(x::esp, frame::kSponge + 4), x::edx);
        a.mov(x::eax, x::edx);
        a.rol(x::eax, 11);
        a.xor_(x::dword_ptr(x::esp, frame::kSponge + 8), x::eax);
        a.mov(x::eax, x::edx);
        a.ror(x::eax, 7);
        a.sub(x::dword_ptr(x::esp, frame::kSponge + 12), x::eax);
        a.mov(x::eax, x::edx);
        a.rol(x::eax, 17);
        a.xor_(x::dword_ptr(x::esp, frame::kSponge + 16), x::eax);
        a.mov(x::eax, x::edx);
        a.ror(x::eax, 3);
        a.add(x::dword_ptr(x::esp, frame::kSponge + 20), x::eax);
        a.mov(x::eax, x::edx);
        a.rol(x::eax, 23);
        a.xor_(x::dword_ptr(x::esp, frame::kSponge + 24), x::eax);
        a.sub(x::dword_ptr(x::esp, frame::kSponge + 28), x::edx);

        asmjit::Label sp_lp = a.newLabel();
        a.mov(x::ecx, 8);
        a.bind(sp_lp);
        auto sp_xor = [&](int d, int s_i, uint8_t rot, uint32_t mul) {
            a.mov(x::eax, x::dword_ptr(x::esp, frame::kSponge + d * 4));
            a.xor_(x::eax, x::dword_ptr(x::esp, frame::kSponge + s_i * 4));
            if (d == 0 || d == 4)
                a.rol(x::eax, rot);
            else
                a.ror(x::eax, rot);
            a.imul(x::eax, x::eax, static_cast<int32_t>(mul));
            a.mov(x::dword_ptr(x::esp, frame::kSponge + d * 4), x::eax);
        };
        auto sp_add_s = [&](int d, int s_i, uint32_t addk) {
            a.mov(x::eax, x::dword_ptr(x::esp, frame::kSponge + d * 4));
            a.add(x::eax, x::dword_ptr(x::esp, frame::kSponge + s_i * 4));
            a.add(x::eax, static_cast<int32_t>(addk));
            a.mov(x::dword_ptr(x::esp, frame::kSponge + d * 4), x::eax);
        };
        sp_xor(0, 1, sp_rot, sp_mul);
        sp_add_s(1, 2, ks_add);
        sp_xor(2, 3, ks_rot, ks_mul);
        sp_add_s(3, 4, sp_add);
        sp_xor(4, 5, sp_rot, ht_mul);
        sp_add_s(5, 6, ht_add);
        sp_xor(6, 7, ks_rot, sp_mul);
        sp_add_s(7, 0, ks_add);
        a.dec(x::ecx);
        a.jnz(sp_lp);

        // Unmask blob RVAs.
        a.mov(x::edx, x::dword_ptr(x::esp, frame::kImgBase));
        auto load_ptr = [&](uint32_t off, int s_i, int dst_f) {
            a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(off)));
            a.xor_(x::eax, static_cast<int32_t>(ptr_mask));
            a.xor_(x::eax, x::dword_ptr(x::esp, frame::kSponge + s_i * 4));
            a.add(x::eax, x::edx);
            a.mov(x::dword_ptr(x::esp, dst_f), x::eax);
        };
        load_ptr(slots.vm_htab_off, 2, frame::kHtabPtr);
        load_ptr(slots.vm_sbox_off, 3, frame::kSboxPtr);
        load_ptr(slots.vm_bc_off, 4, frame::kBcPtr);

        a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(slots.vm_bc_cnt_off)));
        a.xor_(x::eax, static_cast<int32_t>(ptr_mask));
        a.xor_(x::eax, x::dword_ptr(x::esp, frame::kSponge + 5 * 4));
        a.mov(x::dword_ptr(x::esp, frame::kBcCount), x::eax);

        // Decrypt sbox + inv_sbox into stack frame while hashing all 512 bytes.
        const uint32_t expected_sb_fnv = compute_sbox_digest();
        asmjit::Label sb_lp = a.newLabel();
        a.mov(x::esi, x::dword_ptr(x::esp, frame::kSboxPtr));
        a.mov(x::edi, static_cast<int32_t>(2166136261u ^ tag_dom));
        a.xor_(x::ecx, x::ecx);
        a.bind(sb_lp);
        a.mov(x::edx, x::ecx);
        a.and_(x::edx, 7);
        a.mov(x::eax, x::dword_ptr(x::esp, x::edx, 2, frame::kSponge));
        a.mov(x::ebx, x::ecx);
        a.imul(x::ebx, x::ebx, static_cast<int32_t>(sp_mul));
        a.add(x::eax, x::ebx);
        a.xor_(x::eax, static_cast<int32_t>(sp_add));
        a.rol(x::eax, sp_rot);
        a.mov(x::edx, x::eax);
        a.shr(x::edx, 16);
        a.xor_(x::eax, x::edx);
        a.xor_(x::al, x::byte_ptr(x::esi, x::ecx));
        a.mov(x::byte_ptr(x::esp, x::ecx, 0, frame::kSbox), x::al);
        a.movzx(x::eax, x::al);
        a.xor_(x::edi, x::eax);
        a.imul(x::edi, x::edi, static_cast<int32_t>(sp_mul));
        a.rol(x::edi, sp_rot);
        a.inc(x::ecx);
        a.cmp(x::ecx, 512);
        a.jb(sb_lp);
        a.xor_(x::edi, static_cast<int32_t>(expected_sb_fnv));
        a.mov(x::eax, x::dword_ptr(x::esp, frame::kBcCount));
        a.xor_(x::eax, static_cast<int32_t>(bytecode_count()));
        a.or_(x::edi, x::eax);
        a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::edi);

        // Init vregs[0..15].
        for (int i = 0; i < 16; ++i) {
            a.mov(x::eax, x::dword_ptr(x::esp, frame::kSponge + (i & 7) * 4));
            a.add(x::eax, static_cast<int32_t>(static_cast<uint32_t>(i) * 0x9E3779B9u));
            a.rol(x::eax, static_cast<uint8_t>((i + 3) & 31));
            a.mov(x::dword_ptr(x::esp, frame::kVreg + i * 4), x::eax);
        }
        a.mov(x::dword_ptr(x::esp, frame::kVreg + pr(R_CNT) * 4), static_cast<int32_t>(feistel_rounds));
        a.mov(x::eax, x::dword_ptr(x::esp, frame::kSponge + 0));
        a.xor_(x::eax, x::dword_ptr(x::esp, frame::kSponge + 5 * 4));
        a.mov(x::dword_ptr(x::esp, frame::kVreg + pr(R_KEY) * 4), x::eax);
        for (int k = 0; k < 4; ++k) {
            a.mov(x::eax, x::dword_ptr(x::esp, frame::kSponge + (1 + k) * 4));
            a.mov(x::dword_ptr(x::esp, frame::kVreg + reg_perm[R_SP0 + k] * 4), x::eax);
        }

        // Combine EP target shares.
        auto emit_c4 = [&](const array<uint32_t, 4>& offs) {
            a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(offs[0])));
            a.add(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(offs[1])));
            a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(offs[2])));
            a.add(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(offs[3])));
        };
        emit_c4(slots.ep_acc_offs);
        a.xor_(x::eax, x::dword_ptr(x::esp, frame::kSponge + 0));
        a.mov(x::dword_ptr(x::esp, frame::kVreg + pr(R_ACC) * 4), x::eax);
        emit_c4(slots.ep_aux_offs);
        a.xor_(x::eax, x::dword_ptr(x::esp, frame::kSponge + 4));
        a.mov(x::dword_ptr(x::esp, frame::kVreg + pr(R_AUX) * 4), x::eax);

        // Verify all 256 encrypted handler table entries match expected raw digest.
        a.mov(x::esi, x::dword_ptr(x::esp, frame::kHtabPtr));
        a.mov(x::edi, static_cast<int32_t>(2166136261u ^ ht_add));
        a.xor_(x::ebp, x::ebp);
        asmjit::Label ht32_lp = a.newLabel();
        a.bind(ht32_lp);
        a.mov(x::eax, x::ebp);
        a.and_(x::eax, 7);
        a.mov(x::ebx, x::dword_ptr(x::esp, x::eax, 2, frame::kSponge));
        a.mov(x::ecx, x::ebp);
        a.imul(x::ecx, x::ecx, static_cast<int32_t>(ht_mul));
        a.xor_(x::ebx, x::ecx);
        a.add(x::ebx, static_cast<int32_t>(ht_add));
        a.lea(x::eax, x::dword_ptr(x::ebp, 3));
        a.and_(x::eax, 7);
        a.mov(x::edx, x::dword_ptr(x::esp, x::eax, 2, frame::kSponge));
        a.mov(x::ecx, x::ebp);
        a.and_(x::ecx, 15);
        a.inc(x::ecx);
        a.rol(x::edx, x::cl);
        a.xor_(x::ebx, x::edx);
        a.mov(x::eax, x::dword_ptr(x::esi, x::ebp, 2, 0));
        a.xor_(x::eax, x::ebx);
        a.xor_(x::edi, x::eax);
        a.imul(x::edi, x::edi, static_cast<int32_t>(ht_mul));
        a.rol(x::edi, ks_rot);
        a.inc(x::ebp);
        a.cmp(x::ebp, 256);
        a.jb(ht32_lp);
        a.xor_(x::edi, 0x22334455); // patched below to expected raw htab digest
        const size_t x86_ht_patch_end = ch.textSection()->buffer().size();
        a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::edi);

        // Init ks_lo, ks_hi, bc_mac, pc, vsp, step_cnt.
        a.mov(x::eax, x::dword_ptr(x::esp, frame::kSponge + 0));
        a.mov(x::ecx, x::dword_ptr(x::esp, frame::kSponge + 8));
        a.rol(x::ecx, 7);
        a.xor_(x::eax, x::ecx);
        a.mov(x::ecx, x::dword_ptr(x::esp, frame::kSponge + 16));
        a.ror(x::ecx, 11);
        a.xor_(x::eax, x::ecx);
        a.xor_(x::eax, x::dword_ptr(x::esp, frame::kSponge + 24));
        a.mov(x::dword_ptr(x::esp, frame::kKsLo), x::eax);

        a.mov(x::eax, x::dword_ptr(x::esp, frame::kSponge + 4));
        a.mov(x::ecx, x::dword_ptr(x::esp, frame::kSponge + 12));
        a.rol(x::ecx, 13);
        a.xor_(x::eax, x::ecx);
        a.mov(x::ecx, x::dword_ptr(x::esp, frame::kSponge + 20));
        a.ror(x::ecx, 5);
        a.xor_(x::eax, x::ecx);
        a.xor_(x::eax, x::dword_ptr(x::esp, frame::kSponge + 28));
        a.mov(x::dword_ptr(x::esp, frame::kKsHi), x::eax);

        a.mov(x::eax, x::dword_ptr(x::esp, frame::kSponge + 28));
        a.xor_(x::eax, static_cast<int32_t>(mac_init));
        a.mov(x::dword_ptr(x::esp, frame::kBcMac), x::eax);
        a.mov(x::dword_ptr(x::esp, frame::kPc), 0);
        a.mov(x::dword_ptr(x::esp, frame::kVsp), 0);
        a.mov(x::dword_ptr(x::esp, frame::kStepCnt), 0);

        asmjit::Label pic_lbl = a.newLabel(), disp_base = a.newLabel();
        asmjit::Label trap_lbl = a.newLabel(), halt_lbl = a.newLabel();
        array<asmjit::Label, OP_COUNT> h_lbls{};
        for (size_t i = 0; i < OP_COUNT; ++i)
            h_lbls[i] = a.newLabel();

        // Compute exact runtime VA of disp_base position-independently.
        a.call(pic_lbl);
        a.bind(pic_lbl);
        a.pop(x::eax);
        a.add(x::eax, 0x11223344); // patched below to (disp_off - pic_off)
        const size_t pic_imm_end = ch.textSection()->buffer().size();
        a.mov(x::dword_ptr(x::esp, frame::kDispPtr), x::eax);

        auto emit_sbox_eax = [&](int32_t tb_off) {
            a.lea(x::esi, x::dword_ptr(x::esp, tb_off));
            a.xor_(x::edx, x::edx);
            for (int b = 0; b < 4; ++b) {
                a.movzx(x::ecx, x::al);
                a.movzx(x::ecx, x::byte_ptr(x::esi, x::ecx));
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
            a.pushfd();
            a.pop(x::eax);
            a.and_(x::eax, 0x100);
            a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::eax);
        }
        a.mov(x::eax, x::dword_ptr(x::esp, frame::kStepCnt));
        a.cmp(x::eax, 512);
        a.jae(trap_lbl);
        a.inc(x::eax);
        a.mov(x::dword_ptr(x::esp, frame::kStepCnt), x::eax);

        a.mov(x::ecx, x::dword_ptr(x::esp, frame::kPc));
        a.cmp(x::ecx, x::dword_ptr(x::esp, frame::kBcCount));
        a.jae(trap_lbl);
        a.mov(x::esi, x::dword_ptr(x::esp, frame::kBcPtr));
        a.mov(x::edi, x::dword_ptr(x::esi, x::ecx, 3, 0)); // w0
        a.mov(x::ebp, x::dword_ptr(x::esi, x::ecx, 3, 4)); // w1
        a.inc(x::ecx);
        a.mov(x::dword_ptr(x::esp, frame::kPc), x::ecx);

        // k0 = (ks_lo * ks_mul) ^ rotl(ks_hi, ks_rot)
        a.mov(x::eax, x::dword_ptr(x::esp, frame::kKsLo));
        a.imul(x::eax, x::eax, static_cast<int32_t>(ks_mul));
        a.mov(x::ebx, x::dword_ptr(x::esp, frame::kKsHi));
        a.rol(x::ebx, ks_rot);
        a.xor_(x::eax, x::ebx);
        a.xor_(x::eax, x::edi); // p0

        // k1 = (ks_hi * sp_mul) ^ rotr(ks_lo, sp_rot) ^ ks_add
        a.mov(x::edx, x::dword_ptr(x::esp, frame::kKsHi));
        a.imul(x::edx, x::edx, static_cast<int32_t>(sp_mul));
        a.mov(x::ebx, x::dword_ptr(x::esp, frame::kKsLo));
        a.ror(x::ebx, sp_rot);
        a.xor_(x::edx, x::ebx);
        a.xor_(x::edx, static_cast<int32_t>(ks_add));
        a.xor_(x::edx, x::ebp); // imm
        a.mov(x::dword_ptr(x::esp, frame::kImm), x::edx);

        // Save pre_mac in esi, update bc_mac.
        a.mov(x::esi, x::dword_ptr(x::esp, frame::kBcMac));
        a.mov(x::ebx, x::esi);
        a.xor_(x::ebx, x::edi);
        a.imul(x::ebx, x::ebx, static_cast<int32_t>(sp_mul));
        a.rol(x::ebx, sp_rot);
        a.xor_(x::ebx, x::ebp);
        a.mov(x::dword_ptr(x::esp, frame::kBcMac), x::ebx);

        // Ratchet ks_lo, ks_hi.
        a.mov(x::ebx, x::dword_ptr(x::esp, frame::kKsLo));
        a.xor_(x::ebx, x::edi);
        a.rol(x::ebx, ks_rot);
        a.mov(x::ecx, x::dword_ptr(x::esp, frame::kKsHi));
        a.imul(x::ecx, x::ecx, static_cast<int32_t>(ks_mul));
        a.add(x::ebx, x::ecx);
        a.add(x::ebx, static_cast<int32_t>(ks_add));
        a.mov(x::ecx, x::dword_ptr(x::esp, frame::kKsHi));
        a.mov(x::dword_ptr(x::esp, frame::kKsLo), x::ebx);
        a.xor_(x::ecx, x::ebp);
        a.ror(x::ecx, sp_rot);
        a.add(x::ebx, static_cast<int32_t>(sp_add));
        a.xor_(x::ecx, x::ebx);
        a.mov(x::dword_ptr(x::esp, frame::kKsHi), x::ecx);

        // Unpack p0 (eax): rop -> edi, dst/src/aux -> frame, pre_mac -> ebp.
        a.mov(x::edi, x::eax);
        a.and_(x::edi, 0xFF);
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 8);
        a.and_(x::ecx, 15);
        a.mov(x::dword_ptr(x::esp, frame::kDst), x::ecx);
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 12);
        a.and_(x::ecx, 15);
        a.mov(x::dword_ptr(x::esp, frame::kSrc), x::ecx);
        a.shr(x::eax, 16);
        a.and_(x::eax, 0xFF);
        a.mov(x::dword_ptr(x::esp, frame::kAux), x::eax);
        a.mov(x::ebp, x::esi);

        // Compute htab_mask(rop=edi, s) -> ebx, indirect jump through encrypted table.
        a.mov(x::eax, x::edi);
        a.and_(x::eax, 7);
        a.mov(x::ebx, x::dword_ptr(x::esp, x::eax, 2, frame::kSponge));
        a.mov(x::ecx, x::edi);
        a.imul(x::ecx, x::ecx, static_cast<int32_t>(ht_mul));
        a.xor_(x::ebx, x::ecx);
        a.add(x::ebx, static_cast<int32_t>(ht_add));

        a.lea(x::eax, x::dword_ptr(x::edi, 3));
        a.and_(x::eax, 7);
        a.mov(x::edx, x::dword_ptr(x::esp, x::eax, 2, frame::kSponge));
        a.mov(x::ecx, x::edi);
        a.and_(x::ecx, 15);
        a.inc(x::ecx);
        a.rol(x::edx, x::cl);
        a.xor_(x::ebx, x::edx);

        a.mov(x::esi, x::dword_ptr(x::esp, frame::kHtabPtr));
        a.mov(x::eax, x::dword_ptr(x::esi, x::edi, 2, 0));
        a.xor_(x::eax, x::ebx);
        a.add(x::eax, x::dword_ptr(x::esp, frame::kDispPtr));
        a.jmp(x::eax);

        // ---- Shuffled Handlers ----
        for (size_t hi = 0; hi < OP_COUNT; ++hi) {
            const uint8_t op = handler_order[hi];
            a.bind(h_lbls[op]);
            switch (op) {
            case OP_XOR_IMM:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kImm));
                a.xor_(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg), x::eax);
                break;
            case OP_ADD_IMM:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kImm));
                a.add(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg), x::eax);
                break;
            case OP_SUB_IMM:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kImm));
                a.sub(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg), x::eax);
                break;
            case OP_ROTL_IMM:
                a.mov(x::edx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kImm));
                a.and_(x::ecx, 31);
                a.rol(x::dword_ptr(x::esp, x::edx, 2, frame::kVreg), x::cl);
                break;
            case OP_ROTR_IMM:
                a.mov(x::edx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kImm));
                a.and_(x::ecx, 31);
                a.ror(x::dword_ptr(x::esp, x::edx, 2, frame::kVreg), x::cl);
                break;
            case OP_MUL_IMM:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::esp, frame::kImm));
                a.or_(x::edx, 1);
                a.mov(x::eax, x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg));
                a.imul(x::eax, x::edx);
                a.mov(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg), x::eax);
                break;
            case OP_NEG_REG:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.neg(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg));
                break;
            case OP_NOT_REG:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.not_(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg));
                break;
            case OP_BSWAP_REG:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg));
                a.bswap(x::eax);
                a.mov(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg), x::eax);
                break;
            case OP_XCHG_REG:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::esp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::esp, x::edx, 2, frame::kVreg));
                a.mov(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg), x::ebx);
                a.mov(x::dword_ptr(x::esp, x::edx, 2, frame::kVreg), x::eax);
                break;
            case OP_XOR_REG: // MBA: (a | b) - (a & b)
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::esp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::esp, x::edx, 2, frame::kVreg));
                a.mov(x::edi, x::eax);
                a.or_(x::edi, x::ebx);
                a.and_(x::eax, x::ebx);
                a.sub(x::edi, x::eax);
                a.mov(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg), x::edi);
                break;
            case OP_ADD_REG: // MBA: (a ^ b) + 2*(a & b)
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::esp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::esp, x::edx, 2, frame::kVreg));
                a.mov(x::edi, x::eax);
                a.xor_(x::edi, x::ebx);
                a.and_(x::eax, x::ebx);
                a.lea(x::eax, x::dword_ptr(x::edi, x::eax, 1, 0));
                a.mov(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg), x::eax);
                break;
            case OP_SUB_REG: // MBA: a + (~b) + 1
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::esp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::esp, x::edx, 2, frame::kVreg));
                a.not_(x::ebx);
                a.add(x::eax, x::ebx);
                a.inc(x::eax);
                a.mov(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg), x::eax);
                break;
            case OP_MBA_MIX_REG: // v[d] ^= ((v[s] ^ imm) + 2*(v[s] & imm))
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::esp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::esp, x::edx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::esp, frame::kImm));
                a.mov(x::edi, x::eax);
                a.xor_(x::edi, x::ebx);
                a.and_(x::eax, x::ebx);
                a.lea(x::eax, x::dword_ptr(x::edi, x::eax, 1, 0));
                a.xor_(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg), x::eax);
                break;
            case OP_SBOX_SUB:
                a.mov(x::edi, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::esp, x::edi, 2, frame::kVreg));
                emit_sbox_eax(frame::kSbox);
                a.mov(x::dword_ptr(x::esp, x::edi, 2, frame::kVreg), x::eax);
                break;
            case OP_SBOX_INV:
                a.mov(x::edi, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::eax, x::dword_ptr(x::esp, x::edi, 2, frame::kVreg));
                emit_sbox_eax(frame::kInvSbox);
                a.mov(x::dword_ptr(x::esp, x::edi, 2, frame::kVreg), x::eax);
                break;
            case OP_FEISTEL_STEP:
                a.mov(x::edx, x::dword_ptr(x::esp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::esp, x::edx, 2, frame::kVreg));
                a.xor_(x::eax, x::dword_ptr(x::esp, frame::kImm));
                emit_sbox_eax(frame::kSbox);
                a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
                a.rol(x::eax, sp_rot);
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kAux));
                a.and_(x::ecx, 7);
                a.mov(x::edx, x::dword_ptr(x::esp, x::ecx, 2, frame::kSponge));
                a.xor_(x::edx, static_cast<int32_t>(sp_add));
                a.add(x::eax, x::edx);
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.xor_(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg), x::eax);
                break;
            case OP_MIX_SPONGE:
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kVreg + pr(R_SP0) * 4));
                a.xor_(x::eax, x::dword_ptr(x::esp, frame::kVreg + pr(R_SP1) * 4));
                a.rol(x::eax, sp_rot);
                a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
                emit_sbox_eax(frame::kSbox);
                a.mov(x::dword_ptr(x::esp, frame::kVreg + pr(R_SP0) * 4), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kVreg + pr(R_SP2) * 4));
                a.add(x::dword_ptr(x::esp, frame::kVreg + pr(R_SP1) * 4), x::ecx);
                a.add(x::dword_ptr(x::esp, frame::kVreg + pr(R_SP1) * 4), static_cast<int32_t>(sp_add));
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kVreg + pr(R_SP2) * 4));
                a.xor_(x::ecx, x::dword_ptr(x::esp, frame::kVreg + pr(R_SP3) * 4));
                a.ror(x::ecx, ks_rot);
                a.imul(x::ecx, x::ecx, static_cast<int32_t>(ks_mul));
                a.mov(x::dword_ptr(x::esp, frame::kVreg + pr(R_SP2) * 4), x::ecx);
                a.xor_(x::dword_ptr(x::esp, frame::kVreg + pr(R_SP3) * 4), x::eax);
                break;
            case OP_KEY_RATCHET:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg));
                a.mov(x::edx, x::eax);
                a.add(x::eax, x::dword_ptr(x::esp, frame::kImm));
                a.xor_(x::dword_ptr(x::esp, frame::kKsLo), x::eax);
                a.xor_(x::edx, x::dword_ptr(x::esp, frame::kKsHi));
                a.rol(x::edx, 7);
                a.mov(x::dword_ptr(x::esp, frame::kKsHi), x::edx);
                break;
            case OP_LOOP_BEGIN:
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kPc));
                a.mov(x::dword_ptr(x::esp, frame::kLoopPc), x::eax);
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kKsLo));
                a.mov(x::dword_ptr(x::esp, frame::kLoopKsLo), x::eax);
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kKsHi));
                a.mov(x::dword_ptr(x::esp, frame::kLoopKsHi), x::eax);
                break;
            case OP_DEC_JNZ: {
                asmjit::Label lp_done = a.newLabel();
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.dec(x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg));
                a.jz(lp_done);
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kLoopPc));
                a.mov(x::dword_ptr(x::esp, frame::kPc), x::eax);
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kLoopKsLo));
                a.mov(x::dword_ptr(x::esp, frame::kKsLo), x::eax);
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kLoopKsHi));
                a.mov(x::dword_ptr(x::esp, frame::kKsHi), x::eax);
                a.bind(lp_done);
                break;
            }
            case OP_CALL:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kVsp));
                a.cmp(x::ecx, 8);
                a.jae(trap_lbl);
                a.lea(x::edx, x::dword_ptr(x::ecx, x::ecx, 1));
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kPc));
                a.mov(x::dword_ptr(x::esp, x::edx, 2, frame::kVstack + 0), x::eax);
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kKsLo));
                a.mov(x::dword_ptr(x::esp, x::edx, 2, frame::kVstack + 4), x::eax);
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kKsHi));
                a.mov(x::dword_ptr(x::esp, x::edx, 2, frame::kVstack + 8), x::eax);
                a.inc(x::ecx);
                a.mov(x::dword_ptr(x::esp, frame::kVsp), x::ecx);
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kImm));
                a.mov(x::dword_ptr(x::esp, frame::kPc), x::eax);
                break;
            case OP_RET:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kVsp));
                a.test(x::ecx, x::ecx);
                a.jz(trap_lbl);
                a.dec(x::ecx);
                a.mov(x::dword_ptr(x::esp, frame::kVsp), x::ecx);
                a.lea(x::edx, x::dword_ptr(x::ecx, x::ecx, 1));
                a.mov(x::eax, x::dword_ptr(x::esp, x::edx, 2, frame::kVstack + 0));
                a.mov(x::dword_ptr(x::esp, frame::kPc), x::eax);
                a.mov(x::eax, x::dword_ptr(x::esp, x::edx, 2, frame::kVstack + 4));
                a.mov(x::dword_ptr(x::esp, frame::kKsLo), x::eax);
                a.mov(x::eax, x::dword_ptr(x::esp, x::edx, 2, frame::kVstack + 8));
                a.mov(x::dword_ptr(x::esp, frame::kKsHi), x::eax);
                break;
            case OP_JMP:
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kImm));
                a.mov(x::dword_ptr(x::esp, frame::kPc), x::eax);
                break;
            case OP_OPAQUE_SKIP: {
                asmjit::Label no_skip = a.newLabel();
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::esp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::esp, x::ecx, 2, frame::kVreg));
                a.mov(x::ebx, x::dword_ptr(x::esp, x::edx, 2, frame::kVreg));
                a.mov(x::edi, x::eax);
                a.or_(x::edi, x::ebx);
                a.mov(x::esi, x::eax);
                a.and_(x::esi, x::ebx);
                a.sub(x::edi, x::esi);
                a.xor_(x::eax, x::ebx);
                a.xor_(x::edi, x::eax);
                a.jnz(no_skip);
                a.mov(x::eax, x::dword_ptr(x::esp, frame::kAux));
                a.add(x::dword_ptr(x::esp, frame::kPc), x::eax);
                a.bind(no_skip);
                break;
            }
            case OP_STAGE_GATE:
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kAux));
                a.and_(x::ecx, 7);
                a.mov(x::eax, x::dword_ptr(x::esp, x::ecx, 2, frame::kSponge));
                a.xor_(x::eax, x::dword_ptr(x::esp, frame::kImm));
                a.xor_(x::eax, x::ebp);
                a.mov(x::ecx, x::eax);
                a.imul(x::ecx, x::ecx, static_cast<int32_t>(0x9E3779B1u));
                a.xor_(x::dword_ptr(x::esp, frame::kVreg + pr(R_ACC) * 4), x::ecx);
                a.add(x::dword_ptr(x::esp, frame::kVreg + pr(R_AUX) * 4), x::eax);
                break;
            case OP_DECOY_ALU:
                a.mov(x::edi, x::dword_ptr(x::esp, frame::kDst));
                a.mov(x::edx, x::dword_ptr(x::esp, frame::kSrc));
                a.mov(x::eax, x::dword_ptr(x::esp, x::edi, 2, frame::kVreg));
                a.xor_(x::eax, x::dword_ptr(x::esp, x::edx, 2, frame::kVreg));
                a.xor_(x::eax, x::dword_ptr(x::esp, frame::kImm));
                a.rol(x::eax, 7);
                emit_sbox_eax(frame::kSbox);
                a.mov(x::ecx, x::dword_ptr(x::esp, frame::kAux));
                a.and_(x::ecx, 7);
                a.add(x::eax, x::dword_ptr(x::esp, x::ecx, 2, frame::kSponge));
                a.mov(x::dword_ptr(x::esp, x::edi, 2, frame::kVreg), x::eax);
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
            a.pushfd();
            a.pop(x::eax);
            a.and_(x::eax, 0x100);
            a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::eax);
            a.rdtsc();
            a.sub(x::eax, x::dword_ptr(x::esp, frame::kT0Lo));
            a.sbb(x::edx, x::dword_ptr(x::esp, frame::kT0Hi));
            a.shrd(x::eax, x::edx, 30);
            a.shr(x::edx, 30);
            a.or_(x::eax, x::edx);
            a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::eax);
        }
        a.mov(x::esi, x::dword_ptr(x::esp, frame::kVreg + pr(R_ACC) * 4));
        a.mov(x::edi, x::dword_ptr(x::esp, frame::kVreg + pr(R_AUX) * 4));
        a.test(x::esi, x::esi);
        a.jz(trap_lbl);

        // Verify stub epilogue/transfer tail bytes (closes gap past hash_end_off).
        a.mov(x::ecx, 0x11223344);
        const size_t x86_epi_len_end = ch.textSection()->buffer().size();
        asmjit::Label skip_epi32 = a.newLabel();
        a.test(x::ecx, x::ecx);
        a.jz(skip_epi32);
        a.mov(x::eax, 0x22334455);
        const size_t x86_epi_rva_end = ch.textSection()->buffer().size();
        a.add(x::eax, x::dword_ptr(x::esp, frame::kImgBase));
        a.mov(x::ebx, x::eax);
        a.mov(x::eax, static_cast<int32_t>(2166136261u ^ tag_dom));
        asmjit::Label epi32_lp = a.newLabel();
        a.bind(epi32_lp);
        a.movzx(x::edx, x::byte_ptr(x::ebx));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
        a.rol(x::eax, sp_rot);
        a.inc(x::ebx);
        a.dec(x::ecx);
        a.jnz(epi32_lp);
        a.xor_(x::eax, 0x33445566);
        const size_t x86_epi_fnv_end = ch.textSection()->buffer().size();
        a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::eax);
        a.bind(skip_epi32);

        // Verify target entry prologue bytes on userland PE32 binaries.
        size_t x86_prolog_len_end = 0;
        size_t x86_prolog_fnv_end = 0;
        if (!is_native) {
            a.mov(x::ecx, 0x44556677);
            x86_prolog_len_end = ch.textSection()->buffer().size();
            asmjit::Label skip_pr32 = a.newLabel();
            a.test(x::ecx, x::ecx);
            a.jz(skip_pr32);
            a.mov(x::ebx, x::esi);
            a.add(x::ebx, x::dword_ptr(x::esp, frame::kImgBase));
            a.mov(x::eax, static_cast<int32_t>(2166136261u ^ tag_dom));
            asmjit::Label pr32_lp = a.newLabel();
            a.bind(pr32_lp);
            a.movzx(x::edx, x::byte_ptr(x::ebx));
            a.xor_(x::eax, x::edx);
            a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
            a.rol(x::eax, sp_rot);
            a.inc(x::ebx);
            a.dec(x::ecx);
            a.jnz(pr32_lp);
            a.xor_(x::eax, 0x55667788);
            x86_prolog_fnv_end = ch.textSection()->buffer().size();
            a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::eax);
            a.bind(skip_pr32);
        }

        // Seal all unused/decoy DWORDs in .ent80[0..256) so flipping any byte fails closed.
        const uint64_t dmask32 = decoy_dword_mask(slots, seal_tls_slots);
        const uint32_t dm_lo = static_cast<uint32_t>(dmask32 & 0xFFFFFFFFu);
        const uint32_t dm_hi = static_cast<uint32_t>(dmask32 >> 32);
        a.mov(x::eax, 0x66778899);
        const size_t x86_decoy_fnv_end = ch.textSection()->buffer().size();
        asmjit::Label skip_dec32 = a.newLabel();
        a.test(x::eax, x::eax);
        a.jz(skip_dec32);
        a.push(x::eax); // [esp] = expected decoy fnv
        a.mov(x::ebp, x::dword_ptr(x::esp, frame::kNdataBase + 4));
        a.mov(x::eax, static_cast<int32_t>(2166136261u ^ tag_dom));
        a.xor_(x::ecx, x::ecx);
        asmjit::Label dec32_lp = a.newLabel(), dec32_nx = a.newLabel(), dec32_hi = a.newLabel(),
                      dec32_do = a.newLabel();
        a.bind(dec32_lp);
        a.cmp(x::ecx, 32);
        a.jae(dec32_hi);
        a.mov(x::ebx, static_cast<int32_t>(dm_lo));
        a.bt(x::ebx, x::ecx);
        a.jnc(dec32_nx);
        a.jmp(dec32_do);
        a.bind(dec32_hi);
        a.mov(x::ebx, static_cast<int32_t>(dm_hi));
        a.lea(x::edx, x::dword_ptr(x::ecx, -32));
        a.bt(x::ebx, x::edx);
        a.jnc(dec32_nx);
        a.bind(dec32_do);
        a.xor_(x::eax, x::dword_ptr(x::ebp, x::ecx, 2, 0));
        a.imul(x::eax, x::eax, static_cast<int32_t>(sp_mul));
        a.rol(x::eax, sp_rot);
        a.bind(dec32_nx);
        a.inc(x::ecx);
        a.cmp(x::ecx, 64);
        a.jb(dec32_lp);
        a.pop(x::ebx);
        a.xor_(x::eax, x::ebx);
        a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::eax);
        a.bind(skip_dec32);

        a.mov(x::eax, x::esi);
        a.xor_(x::eax, x::dword_ptr(x::esp, frame::kSponge + 24));
        a.rol(x::eax, 13);
        a.xor_(x::eax, x::dword_ptr(x::esp, frame::kSponge + 28));
        a.xor_(x::eax, static_cast<int32_t>(tag_dom));
        a.xor_(x::eax, x::dword_ptr(x::esp, frame::kDomMask));
        a.xor_(x::eax, x::dword_ptr(x::esp, frame::kBadDelta)); // 0 iff full 512B S-box & bc_count intact
        a.cmp(x::eax, x::edi);
        a.jne(trap_lbl);

        // Compute ephemeral return blinding mask before wiping the stack frame.
        a.mov(x::ebx, x::dword_ptr(x::esp, frame::kWinMix));
        a.xor_(x::ebx, x::dword_ptr(x::esp, frame::kTailFnv));
        a.xor_(x::ebx, static_cast<int32_t>(ret_blind_k0));
        a.imul(x::ebx, x::ebx, static_cast<int32_t>(sp_mul));
        a.rol(x::ebx, ret_blind_rot);
        a.mov(x::eax, x::dword_ptr(x::esp, frame::kVmFnv));
        a.add(x::eax, static_cast<int32_t>(ret_blind_k1));
        a.xor_(x::ebx, x::eax);
        a.xor_(x::esi, x::ebx); // esi = target_ep ^ ret_blind

        if (allow_wipe) {
            asmjit::Label skip_wipe32 = a.newLabel();
            if (preinit_cookie_poison != 0u) {
                a.cmp(x::dword_ptr(x::esp, frame::kMode), 0);
                a.je(skip_wipe32);
            } else {
                a.cmp(x::dword_ptr(x::esp, frame::kMode), 2);
                a.jne(skip_wipe32);
            }
            a.mov(x::ebp, x::dword_ptr(x::esp, frame::kNdataBase));
            a.mov(x::ebx, x::dword_ptr(x::esp, frame::kSponge + 0));
            auto wipe32 = [&](uint32_t off) {
                a.imul(x::ebx, x::ebx, static_cast<int32_t>(ks_mul));
                a.add(x::ebx, static_cast<int32_t>(ks_add));
                a.mov(x::dword_ptr(x::ebp, static_cast<int32_t>(off)), x::ebx);
            };
            for (size_t i = 0; i < 4; ++i) {
                wipe32(slots.key_offs[i]);
                wipe32(slots.ep_acc_offs[i]);
                wipe32(slots.ep_aux_offs[i]);
                wipe32(slots.tls_acc_offs[i]);
                wipe32(slots.tls_aux_offs[i]);
            }
            wipe32(slots.vm_code_off);
            wipe32(slots.vm_htab_off);
            wipe32(slots.vm_sbox_off);
            wipe32(slots.vm_bc_off);
            wipe32(slots.vm_bc_cnt_off);
            a.bind(skip_wipe32);
        }

        a.cld();
        a.mov(x::edi, x::esp);
        a.mov(x::ecx, fsz / 4);
        a.xor_(x::eax, x::eax);
        a.rep().stosd();

        a.mov(x::eax, x::esi);
        a.add(x::esp, fsz);
        for (int i = 3; i >= 0; --i)
            a.pop(callee32[push_order32[static_cast<size_t>(i)]]);
        a.ret();

        // ---- Poison/Trap Handler: wipe frame and fault ----
        a.bind(trap_lbl);
        a.cld();
        a.mov(x::edi, x::esp);
        a.mov(x::ecx, fsz / 4);
        a.xor_(x::eax, x::eax);
        a.rep().stosd();
        a.ud2();

        EmittedEngine out{};
        const auto& buf = ch.textSection()->buffer();
        out.code.assign(buf.data(), buf.data() + buf.size());
        out.epi_len_imm_end = x86_epi_len_end;
        out.epi_rva_imm_end = x86_epi_rva_end;
        out.epi_fnv_imm_end = x86_epi_fnv_end;
        out.prolog_len_imm_end = x86_prolog_len_end;
        out.prolog_fnv_imm_end = x86_prolog_fnv_end;
        out.decoy_fnv_imm_end = x86_decoy_fnv_end;
        const int32_t disp_off = static_cast<int32_t>(ch.labelOffsetFromBase(disp_base));
        const int32_t pic_off = static_cast<int32_t>(ch.labelOffsetFromBase(pic_lbl));
        const int32_t pic_delta = disp_off - pic_off;
        if (pic_imm_end >= 4u && pic_imm_end <= out.code.size())
            memcpy(out.code.data() + pic_imm_end - 4u, &pic_delta, 4u);
        else
            throw runtime_error("OepVm: x86 PIC delta patch out of bounds");

        const int32_t trap_rel = static_cast<int32_t>(ch.labelOffsetFromBase(trap_lbl)) - disp_off;
        out.raw_handler_offs.assign(256u, trap_rel);
        for (size_t op = 0; op < OP_COUNT; ++op) {
            const int32_t h_rel = static_cast<int32_t>(ch.labelOffsetFromBase(h_lbls[op])) - disp_off;
            out.raw_handler_offs[op_map[op]] = h_rel;
        }
        const uint32_t ht_digest = compute_htab_digest(out.raw_handler_offs);
        if (x86_ht_patch_end >= 4u && x86_ht_patch_end <= out.code.size())
            memcpy(out.code.data() + x86_ht_patch_end - 4u, &ht_digest, 4u);
        else
            throw runtime_error("OepVm: x86 htab digest patch out of bounds");
        return out;
    }

} // namespace ent8::oep
