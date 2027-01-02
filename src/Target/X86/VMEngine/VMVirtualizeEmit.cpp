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

#include "VMVirtualizeInternal.hpp"
#include <algorithm>
#include <numeric>
#include <random>

using namespace std;

namespace ent8_vm {

    void emit_vm_core(VmSite& site, VmSite* nested_inner, bool seal_bind, bool anti_dbg, x86::Assembler& a,
                      asmjit::CodeHolder& ch, asmjit::Label loop_lbl, asmjit::Label done_lbl, asmjit::Label trap_lbl,
                      vector<pair<size_t, size_t>>& bc_spans, vector<const vector<uint8_t>*>& bc_blobs,
                      deque<vector<uint8_t>>& raw_storage, vector<size_t>& seal_lea_offs, Ent8FastRng& rng,
                      uint32_t cookie_ok, uint32_t ndata_seal_rva) {
        const int32_t fs = static_cast<int32_t>(site.frame_size);
        const int32_t off_fl = static_cast<int32_t>(site.off_vflags);
        const int32_t off_bc = static_cast<int32_t>(site.off_bc_base);
        const int32_t off_vm = static_cast<int32_t>(site.off_vreg_mask);
        const int32_t off_ib = static_cast<int32_t>(site.off_img_base);
        auto& op_map = site.op_map;
        auto& reg_perm = site.reg_perm;
        auto& imm_blind = site.imm_blind;
        auto& used_ops = site.used_ops;
        const uint8_t stream_mode = site.stream_mode;
        const uint8_t key0 = site.key0;
        const uint32_t key32 = site.key32;
        const uint32_t step_mul32 = site.step_mul32;
        const uint32_t step_add32 = site.step_add32;
        const uint8_t rot32 = site.rot32;
        const uint8_t salt = site.salt;
        const uint8_t mul = site.mul;
        const uint8_t mul_inv = site.mul_inv;
        const uint8_t step_xor = site.step_xor;
        const uint8_t rot_r = site.rot_r;
        const uint8_t ratchet_rot = site.ratchet_rot;
        const uint8_t ratchet_xor = site.ratchet_xor;
        const uint32_t nop_junk_mul = site.nop_junk_mul;
        const uint8_t dispatch_mode = site.dispatch_mode;
        const uint8_t disp_mask = site.disp_mask;
        const uint8_t disp_mul = site.disp_mul;
        const uint8_t disp_rot = site.disp_rot;
        const uint8_t disp_mask2 = site.disp_mask2;
        const uint8_t disp_tbl_xor = site.disp_tbl_xor;
        const uint8_t opaque_variant = site.opaque_variant;
        const uint32_t opaque_mul = site.opaque_mul;
        const uint32_t opaque_mul_inv = site.opaque_mul_inv;

        array<asmjit::Label, VM_OP_COUNT> h_lbl;
        for (size_t i = 0; i < VM_OP_COUNT - 1; ++i) {
            if (used_ops[i])
                h_lbl[i] = a.newLabel();
        }

        asmjit::Label after_bc_init = a.newLabel();
        a.call(after_bc_init);
        for (size_t off = 0; off < site.enc_bc.size(); off += 128u) {
            const size_t chunk_len = min<size_t>(128u, site.enc_bc.size() - off);
            raw_storage.emplace_back(site.enc_bc.begin() + (ptrdiff_t)off,
                                     site.enc_bc.begin() + (ptrdiff_t)(off + chunk_len));
            const auto& g = raw_storage.back();
            const size_t gs = ch.textSection()->buffer().size();
            a.embed(g.data(), (uint32_t)g.size());
            bc_spans.push_back({gs, ch.textSection()->buffer().size()});
            bc_blobs.push_back(&g);
        }
        a.bind(after_bc_init);

        const uint8_t bc_init_mode = (uint8_t)(rng() % 3u);
        if (bc_init_mode == 0u) {
            a.pop(x86::r12);
        } else if (bc_init_mode == 1u) {
            a.mov(x86::r12, x86::qword_ptr(x86::rsp));
            a.lea(x86::rsp, x86::ptr(x86::rsp, 8));
        } else {
            a.xchg(x86::qword_ptr(x86::rsp), x86::r12);
            a.lea(x86::rsp, x86::ptr(x86::rsp, 8));
        }
        // Persist contiguous encrypted bytecode base for intra-VM multi-block jumps.
        a.mov(x86::qword_ptr(x86::r14, off_bc), x86::r12);

        auto emit_multi_anti_dbg_fold = [&](const x86::Gp& acc32) {
            const bool swap_sc = (rng() & 1u) != 0u;
            const x86::Gp p_r = swap_sc ? x86::rcx : x86::rdx;
            const x86::Gp t_r = swap_sc ? x86::rdx : x86::rcx;
            const x86::Gp t32 = t_r.r32();
            const uint32_t k_peb = 0x10u + (rng() & 0x3Fu);
            const uint32_t k_bd = 0x13u + (rng() & 0x3Fu);
            const uint32_t k_ngf = 0x1Bu + (rng() & 0x7Fu);
            const uint32_t k_tf = 0x07u + (rng() & 0x3Fu);
            const uint32_t k_off = 0x05u + (rng() & 0x3Fu);
            auto emit_nz_mask = [&](const x86::Gp& v32) {
                const uint32_t m = rng() % 3u;
                if (m == 0u) {
                    a.neg(v32);
                    a.sbb(v32, v32);
                } else if (m == 1u) {
                    a.test(v32, v32);
                    a.setnz(v32.r8());
                    a.movzx(v32, v32.r8());
                    a.neg(v32);
                } else {
                    a.cmp(v32, 0);
                    a.setne(v32.r8());
                    a.movzx(v32, v32.r8());
                    a.imul(v32, v32, -1);
                }
                a.xor_(acc32, v32);
            };
            auto load_peb = [&]() {
                if (rng() & 1u) {
                    asmjit::x86::Mem peb_mem = x86::qword_ptr(0x60);
                    peb_mem.setSegment(x86::gs);
                    a.mov(p_r, peb_mem);
                } else {
                    a.mov(t32, static_cast<int32_t>(0x60u + k_peb));
                    a.sub(t32, static_cast<int32_t>(k_peb));
                    asmjit::x86::Mem peb_mem = x86::qword_ptr(t_r);
                    peb_mem.setSegment(x86::gs);
                    a.mov(p_r, peb_mem);
                }
            };
            array<int, 4> order = {0, 1, 2, 3};
            shuffle(order.begin(), order.end(), rng);
            for (int kind : order) {
                if (kind == 0) {
                    load_peb();
                    a.mov(t32, static_cast<int32_t>(2u + k_bd));
                    a.sub(t32, static_cast<int32_t>(k_bd));
                    a.movzx(t32, x86::byte_ptr(p_r, t_r));
                    emit_nz_mask(t32);
                } else if (kind == 1) {
                    load_peb();
                    a.mov(t32, static_cast<int32_t>(0xBCu + k_ngf));
                    a.sub(t32, static_cast<int32_t>(k_ngf));
                    a.mov(t32, x86::dword_ptr(p_r, t_r));
                    a.and_(t32, 0x70);
                    emit_nz_mask(t32);
                } else if (kind == 2) {
                    a.mov(t32, static_cast<int32_t>(static_cast<uint32_t>(off_fl) + k_off));
                    a.sub(t32, static_cast<int32_t>(k_off));
                    a.mov(t32, x86::dword_ptr(x86::r14, t_r));
                    a.and_(t32, 0x100);
                    emit_nz_mask(t32);
                } else {
                    a.pushfq();
                    a.pop(t_r);
                    if (rng() & 1u) {
                        a.and_(t32, 0x100);
                    } else {
                        a.shr(t32, 8);
                        a.and_(t32, 1);
                    }
                    emit_nz_mask(t32);
                }
            }
        };

        if (seal_bind) {
            // Branchless cryptographic binding: tamper_cookie, session_salt, init_flag,
            // strike count, and multi-signal anti-debug state fold directly into key0/key32.
            const uint8_t c_shift = (uint8_t)((rng() % 4u) * 8u);
            const uint8_t cookie_byte = (uint8_t)((cookie_ok >> c_shift) & 0xFFu);
            const uint8_t key0_masked = (uint8_t)(key0 ^ cookie_byte);
            seal_lea_offs.push_back(ch.textSection()->buffer().size());
            a.lea(x86::r15, x86::qword_ptr(x86::rip, 0));
            if (ndata_seal_rva != 0u) {
                a.mov(x86::rax, x86::r15);
                a.sub(x86::rax, static_cast<int32_t>(ndata_seal_rva));
                a.mov(x86::qword_ptr(x86::r14, off_ib), x86::rax);
            }
            a.mov(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8Engine::Ent8SealHeader, tamper_cookie)));
            a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8Engine::Ent8SealHeader, session_salt)));
            a.mov(x86::edx, x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)));
            a.dec(x86::edx);
            a.or_(x86::edx, x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
            a.xor_(x86::eax, x86::edx);
            if (anti_dbg)
                emit_multi_anti_dbg_fold(x86::eax);
            if (stream_mode >= 4u) {
                a.mov(x86::r13d, (int32_t)(key32 ^ cookie_ok));
                a.xor_(x86::r13d, x86::eax);
            } else {
                if (c_shift != 0u)
                    a.shr(x86::eax, c_shift);
                a.mov(x86::r13d, (uint32_t)key0_masked);
                a.xor_(x86::r13b, x86::al);
            }
        } else if (anti_dbg) {
            a.xor_(x86::eax, x86::eax);
            emit_multi_anti_dbg_fold(x86::eax);
            if (stream_mode >= 4u) {
                a.mov(x86::r13d, (int32_t)key32);
                a.xor_(x86::r13d, x86::eax);
            } else {
                a.mov(x86::r13d, (uint32_t)key0);
                a.xor_(x86::r13b, x86::al);
            }
        } else {
            a.mov(x86::r13d, (stream_mode >= 4u) ? (int32_t)key32 : (int32_t)(uint32_t)key0);
        }
        // Initialize live per-instruction vreg slot encryption seed (re-keyed on every dispatch).
        a.mov(x86::rax, (int64_t)site.vreg_mask);
        a.xor_(x86::eax, x86::r13d);
        a.mov(x86::qword_ptr(x86::r14, off_vm), x86::rax);

        auto next_byte = [&]() {
            a.movzx(x86::eax, x86::byte_ptr(x86::r12));
            a.inc(x86::r12);
            if (stream_mode == 0u) {
                a.imul(x86::eax, x86::eax, (int32_t)mul_inv);
                a.xor_(x86::al, x86::r13b);
                a.sub(x86::al, salt);
                a.rol(x86::r13b, rot_r);
                a.xor_(x86::r13b, step_xor);
            } else if (stream_mode == 1u) {
                a.sub(x86::al, salt);
                a.imul(x86::eax, x86::eax, (int32_t)mul_inv);
                a.xor_(x86::al, x86::r13b);
                a.rol(x86::r13b, rot_r);
                a.xor_(x86::r13b, step_xor);
            } else if (stream_mode == 2u) {
                a.push(x86::rcx);
                a.mov(x86::cl, x86::al);
                a.xor_(x86::al, salt);
                a.ror(x86::al, rot_r);
                a.sub(x86::al, x86::r13b);
                a.imul(x86::eax, x86::eax, (int32_t)mul_inv);
                a.add(x86::r13b, x86::cl);
                a.movzx(x86::r13d, x86::r13b);
                a.imul(x86::r13d, x86::r13d, (int32_t)mul);
                a.xor_(x86::r13b, step_xor);
                a.pop(x86::rcx);
            } else if (stream_mode == 3u) {
                a.ror(x86::al, rot_r);
                a.imul(x86::eax, x86::eax, (int32_t)mul_inv);
                a.xor_(x86::al, x86::r13b);
                a.sub(x86::al, salt);
                a.add(x86::r13b, x86::al);
                a.movzx(x86::r13d, x86::r13b);
                a.imul(x86::r13d, x86::r13d, (int32_t)mul);
                a.xor_(x86::r13b, step_xor);
            } else if (stream_mode == 4u) {
                a.imul(x86::eax, x86::eax, (int32_t)mul_inv);
                a.push(x86::rcx);
                a.mov(x86::ecx, x86::r13d);
                a.shr(x86::ecx, 16);
                a.xor_(x86::cl, x86::r13b);
                a.xor_(x86::al, x86::cl);
                a.sub(x86::al, salt);
                a.imul(x86::r13d, x86::r13d, (int32_t)step_mul32);
                a.add(x86::r13d, (int32_t)step_add32);
                a.rol(x86::r13d, rot32);
                a.pop(x86::rcx);
            } else {
                a.push(x86::rcx);
                a.push(x86::rdx);
                a.mov(x86::edx, x86::eax);
                a.ror(x86::al, rot_r);
                a.sub(x86::al, salt);
                a.mov(x86::ecx, x86::r13d);
                a.shr(x86::ecx, 8);
                a.xor_(x86::al, x86::cl);
                a.shr(x86::ecx, 16);
                a.xor_(x86::al, x86::cl);
                a.imul(x86::edx, x86::edx, (int32_t)step_mul32);
                a.xor_(x86::r13d, x86::edx);
                a.rol(x86::r13d, rot32);
                a.add(x86::r13d, (int32_t)step_add32);
                a.pop(x86::rdx);
                a.pop(x86::rcx);
            }
        };

        const uint8_t vreg_rekey_rot = static_cast<uint8_t>(5u + (rng() % 25u));
        const uint64_t vreg_rekey_mul = ((static_cast<uint64_t>(rng()) << 32) | static_cast<uint64_t>(rng())) | 1ULL;
        const bool vreg_rekey_swap = (rng() & 1u) != 0u;
        const bool vflags_alt = (rng() & 1u) != 0u;
        auto save_vflags = [&]() {
            if (!vflags_alt) {
                a.pushfq();
                a.pop(x86::qword_ptr(x86::r14, off_fl));
            } else {
                a.pushfq();
                a.push(x86::rax);
                a.mov(x86::rax, x86::qword_ptr(x86::rsp, 8));
                a.mov(x86::qword_ptr(x86::r14, off_fl), x86::rax);
                a.pop(x86::rax);
                a.lea(x86::rsp, x86::ptr(x86::rsp, 8));
            }
        };

        auto load_vflags = [&]() {
            if (!vflags_alt) {
                a.push(x86::qword_ptr(x86::r14, off_fl));
                a.popfq();
            } else {
                a.sub(x86::rsp, 8);
                a.push(x86::rax);
                a.mov(x86::rax, x86::qword_ptr(x86::r14, off_fl));
                a.mov(x86::qword_ptr(x86::rsp, 8), x86::rax);
                a.pop(x86::rax);
                a.popfq();
            }
        };

        auto verify_no_frame_alias = [&](const x86::Gp& addr_reg) {
            asmjit::Label alias_ok = a.newLabel();
            a.cmp(addr_reg, x86::r14);
            a.jb(alias_ok);
            a.lea(x86::rdx, x86::ptr(x86::r14, fs));
            a.cmp(addr_reg, x86::rdx);
            a.jae(alias_ok);
            a.ud2();
            a.bind(alias_ok);
        };

        auto emit_vreg_rekey = [&]() {
            const x86::Gp vr_a = vreg_rekey_swap ? x86::rdx : x86::rax;
            const x86::Gp vr_b = vreg_rekey_swap ? x86::rax : x86::rdx;
            a.mov(vr_a, x86::qword_ptr(x86::r14, off_vm));
            a.rol(vr_a, vreg_rekey_rot);
            a.mov(vr_b, static_cast<int64_t>(vreg_rekey_mul));
            a.imul(vr_a, vr_b);
            a.mov(vr_b.r32(), x86::r13d);
            a.xor_(vr_a, vr_b);
            a.mov(x86::qword_ptr(x86::r14, off_vm), vr_a);
        };

        auto emit_vreg_toggle = [&]() {
            asmjit::Label vt_lp = a.newLabel();
            a.mov(x86::rax, x86::qword_ptr(x86::r14, off_vm));
            a.mov(x86::rdx, (int64_t)site.vreg_stride);
            a.xor_(x86::ecx, x86::ecx);
            a.bind(vt_lp);
            a.xor_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.add(x86::rax, x86::rdx);
            a.inc(x86::ecx);
            a.cmp(x86::ecx, 16);
            a.jb(vt_lp);
        };

        // Emit a flag/reg/RSP-neutral overlapping anti-disasm desync before loop_lbl
        // so recursive-descent disassemblers lose sync at the VM dispatch header
        // while per-bytecode loop iterations jump directly past it.
        {
            raw_storage.push_back(make_vm_desync_gadget(rng, false));
            const auto& g = raw_storage.back();
            const size_t g_start = ch.textSection()->buffer().size();
            a.embed(g.data(), (uint32_t)g.size());
            const size_t g_end = ch.textSection()->buffer().size();
            bc_spans.push_back({g_start, g_end});
            bc_blobs.push_back(&g);
        }

        auto hash_op = [&](uint8_t op) -> uint8_t {
            uint8_t x = (uint8_t)(op ^ disp_mask);
            if (dispatch_mode >= 3u)
                x = (uint8_t)(x * disp_mul);
            if (dispatch_mode >= 4u) {
                x = (uint8_t)((x << disp_rot) | (x >> (8u - disp_rot)));
                x = (uint8_t)(x ^ disp_mask2);
            }
            return x;
        };

        a.bind(loop_lbl);
        if (anti_dbg) {
            // Branchlessly fold live RFLAGS.TF into rolling bytecode key on every dispatch step.
            const x86::Gp tf_r = (rng() & 1u) ? x86::rdx : x86::rax;
            const x86::Gp tf32 = tf_r.r32();
            a.pushfq();
            a.pop(tf_r);
            if (rng() & 1u) {
                a.and_(tf32, 0x100);
                a.neg(tf32);
                a.sbb(tf32, tf32);
            } else {
                a.shr(tf32, 8);
                a.and_(tf32, 1);
                a.imul(tf32, tf32, -1);
            }
            a.xor_(x86::r13d, tf32);
        }
        emit_vreg_rekey();
        emit_vreg_toggle();
        next_byte();
        if (disp_mask != 0u)
            a.xor_(x86::al, (int32_t)disp_mask);
        if (dispatch_mode >= 3u)
            a.imul(x86::eax, x86::eax, (int32_t)disp_mul);
        if (dispatch_mode >= 4u) {
            a.rol(x86::al, disp_rot);
            a.xor_(x86::al, (int32_t)disp_mask2);
        }
        // Decrypt all 16 vreg slots immediately before handler dispatch (keeps slots encrypted
        // throughout fetch/decrypt/hash, and keeps dispatch_mode 5's next_off..lut_off branch-free).
        a.push(x86::rax);
        emit_vreg_toggle();
        a.pop(x86::rax);
        if (dispatch_mode == 5u) {
            a.movzx(x86::eax, x86::al);
            vector<pair<uint8_t, asmjit::Label>> entries;
            entries.reserve(VM_OP_COUNT);
            entries.push_back({hash_op(op_map[VM_HALT]), done_lbl});
            for (size_t idx = 0; idx < VM_OP_COUNT - 1; ++idx) {
                if (used_ops[idx])
                    entries.push_back({hash_op(op_map[idx]), h_lbl[idx]});
            }
            array<uint8_t, 256> lut{};
            lut.fill(disp_tbl_xor);
            for (size_t k = 0; k < entries.size() && k < 254u; ++k)
                lut[entries[k].first] = (uint8_t)((uint8_t)(k + 1u) ^ disp_tbl_xor);

            asmjit::Label next_lbl = a.newLabel();
            a.call(next_lbl);
            a.bind(next_lbl);
            const size_t next_off = ch.textSection()->buffer().size();
            a.pop(x86::rcx);
            const size_t lut_mov_start = ch.textSection()->buffer().size();
            a.mov(x86::edx, (int32_t)0x11111111);
            const size_t lut_imm_off = lut_mov_start + 1u;
            a.add(x86::rdx, x86::rcx);
            a.movzx(x86::eax, x86::byte_ptr(x86::rdx, x86::rax));
            if (disp_tbl_xor != 0u)
                a.xor_(x86::al, (int32_t)disp_tbl_xor);
            const size_t tramp_mov_start = ch.textSection()->buffer().size();
            a.mov(x86::edx, (int32_t)0x22222222);
            const size_t tramp_imm_off = tramp_mov_start + 1u;
            a.add(x86::rcx, x86::rdx);
            a.lea(x86::rdx, x86::qword_ptr(x86::rax, x86::rax, 2)); // slot * 5
            a.add(x86::rcx, x86::rdx);
            a.jmp(x86::rcx);

            const size_t lut_off = ch.textSection()->buffer().size();
            for (size_t half = 0; half < 2u; ++half) {
                raw_storage.emplace_back(lut.begin() + (ptrdiff_t)(half * 128u),
                                         lut.begin() + (ptrdiff_t)((half + 1u) * 128u));
                const auto& g = raw_storage.back();
                const size_t gs = ch.textSection()->buffer().size();
                a.embed(g.data(), (uint32_t)g.size());
                bc_spans.push_back({gs, ch.textSection()->buffer().size()});
                bc_blobs.push_back(&g);
            }

            const size_t tramp_off = ch.textSection()->buffer().size();
            a.long_().jmp(trap_lbl);
            for (size_t k = 0; k < entries.size() && k < 254u; ++k)
                a.long_().jmp(entries[k].second);

            auto& raw_buf = ch.textSection()->buffer();
            const int32_t lut_delta = (int32_t)(lut_off - next_off);
            const int32_t tramp_delta = (int32_t)(tramp_off - next_off);
            memcpy(raw_buf.data() + lut_imm_off, &lut_delta, sizeof(lut_delta));
            memcpy(raw_buf.data() + tramp_imm_off, &tramp_delta, sizeof(tramp_delta));
        } else if (dispatch_mode >= 2u) {
            vector<pair<uint8_t, asmjit::Label>> entries;
            entries.reserve(VM_OP_COUNT);
            entries.push_back({hash_op(op_map[VM_HALT]), done_lbl});
            for (size_t idx = 0; idx < VM_OP_COUNT - 1; ++idx) {
                if (used_ops[idx])
                    entries.push_back({hash_op(op_map[idx]), h_lbl[idx]});
            }
            sort(entries.begin(), entries.end(),
                 [](const pair<uint8_t, asmjit::Label>& lhs, const pair<uint8_t, asmjit::Label>& rhs) {
                     return lhs.first < rhs.first;
                 });
            auto emit_bst = [&](auto&& self, size_t lo, size_t hi) -> void {
                const size_t n = hi - lo;
                if (n == 0) {
                    a.jmp(trap_lbl);
                    return;
                }
                if (n == 1) {
                    a.cmp(x86::al, entries[lo].first);
                    a.je(entries[lo].second);
                    a.jmp(trap_lbl);
                    return;
                }
                if (n == 2) {
                    a.cmp(x86::al, entries[lo].first);
                    a.je(entries[lo].second);
                    a.cmp(x86::al, entries[lo + 1].first);
                    a.je(entries[lo + 1].second);
                    a.jmp(trap_lbl);
                    return;
                }
                const size_t mid = lo + n / 2;
                asmjit::Label right_lbl = a.newLabel();
                a.cmp(x86::al, entries[mid].first);
                a.je(entries[mid].second);
                a.ja(right_lbl);
                self(self, lo, mid);
                a.bind(right_lbl);
                self(self, mid + 1, hi);
            };
            emit_bst(emit_bst, 0, entries.size());
        } else {
            array<size_t, VM_OP_COUNT - 1> disp_order{};
            iota(disp_order.begin(), disp_order.end(), 0);
            shuffle(disp_order.begin(), disp_order.end(), rng);
            a.cmp(x86::al, (uint8_t)(op_map[VM_HALT] ^ disp_mask));
            a.je(done_lbl);
            for (size_t idx : disp_order) {
                if (!used_ops[idx])
                    continue;
                a.cmp(x86::al, (uint8_t)(op_map[idx] ^ disp_mask));
                a.je(h_lbl[idx]);
            }
        }
        a.bind(trap_lbl);
        a.ud2();
        {
            raw_storage.push_back(make_vm_desync_gadget(rng, true));
            const auto& g = raw_storage.back();
            const size_t g_start = ch.textSection()->buffer().size();
            a.embed(g.data(), (uint32_t)g.size());
            const size_t g_end = ch.textSection()->buffer().size();
            bc_spans.push_back({g_start, g_end});
            bc_blobs.push_back(&g);
        }

        auto decode_dst_src64 = [&]() {
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::rax, x86::qword_ptr(x86::r14, x86::rdx, 3));
        };

        auto decode_dst_src32 = [&]() {
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::eax, x86::dword_ptr(x86::r14, x86::rdx, 3));
        };

        auto read_imm32_to_rax = [&]() {
            a.xor_(x86::edx, x86::edx);
            a.sub(x86::rsp, 8);
            asmjit::Label b32 = a.newLabel();
            a.bind(b32);
            next_byte();
            a.mov(x86::byte_ptr(x86::rsp, x86::rdx), x86::al);
            a.inc(x86::edx);
            a.cmp(x86::edx, 4);
            a.jb(b32);
            a.mov(x86::eax, x86::dword_ptr(x86::rsp));
            a.add(x86::rsp, 8);
            a.sub(x86::eax, (int32_t)imm_blind.k2);
            a.imul(x86::eax, x86::eax, (int32_t)imm_blind.mul_inv);
            a.xor_(x86::eax, (int32_t)imm_blind.k1);
            a.ror(x86::eax, imm_blind.rot);
            a.movsxd(x86::rax, x86::eax);
        };

        auto read_imm64_to_rax = [&]() {
            a.xor_(x86::edx, x86::edx);
            a.sub(x86::rsp, 8);
            asmjit::Label b64 = a.newLabel();
            a.bind(b64);
            next_byte();
            a.mov(x86::byte_ptr(x86::rsp, x86::rdx), x86::al);
            a.inc(x86::edx);
            a.cmp(x86::edx, 8);
            a.jb(b64);
            a.pop(x86::rax);
            a.mov(x86::r15, (int64_t)imm_blind.k2_64);
            a.sub(x86::rax, x86::r15);
            a.mov(x86::r15, (int64_t)imm_blind.mul64_inv);
            a.imul(x86::rax, x86::r15);
            a.mov(x86::r15, (int64_t)imm_blind.k1_64);
            a.xor_(x86::rax, x86::r15);
            a.ror(x86::rax, imm_blind.rot64);
        };

        // --- 64-bit & 32-bit Register-Register ALU ---
        if (used_ops[VM_MOV_RR]) {
            a.bind(h_lbl[VM_MOV_RR]);
            decode_dst_src64();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_MOV32_RR]) {
            a.bind(h_lbl[VM_MOV32_RR]);
            decode_dst_src32();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.jmp(loop_lbl);
        }

        // VM_ADD_RR: capture hardware flags + per-site polymorphic MBA value
        if (used_ops[VM_ADD_RR]) {
            a.bind(h_lbl[VM_ADD_RR]);
            decode_dst_src64();
            a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rcx, 3));
            a.mov(x86::r15, x86::rdx);
            a.add(x86::r15, x86::rax);
            save_vflags();
            if ((rng() % 3u) == 0u) {
                a.mov(x86::r15, x86::rdx);
                a.and_(x86::r15, x86::rax);
                a.shl(x86::r15, 1);
                a.xor_(x86::rdx, x86::rax);
                a.add(x86::rdx, x86::r15);
            } else if ((rng() % 2u) == 0u) {
                a.mov(x86::r15, x86::rdx);
                a.and_(x86::r15, x86::rax);
                a.or_(x86::rdx, x86::rax);
                a.add(x86::rdx, x86::r15);
            } else {
                int32_t ak = (int32_t)((rng() & 0x3FFFFFFFu) + 1u);
                a.mov(x86::r15, x86::rdx);
                a.and_(x86::r15, x86::rax);
                a.xor_(x86::rdx, x86::rax);
                a.shl(x86::r15, 1);
                a.add(x86::rdx, ak);
                a.add(x86::rdx, x86::r15);
                a.sub(x86::rdx, ak);
            }
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_ADD32_RR]) {
            a.bind(h_lbl[VM_ADD32_RR]);
            decode_dst_src32();
            a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 3));
            a.mov(x86::r15d, x86::edx);
            a.add(x86::r15d, x86::eax);
            save_vflags();
            if ((rng() & 1u) == 0u) {
                a.mov(x86::r15d, x86::edx);
                a.and_(x86::r15d, x86::eax);
                a.shl(x86::r15d, 1);
                a.xor_(x86::edx, x86::eax);
                a.add(x86::edx, x86::r15d);
            } else {
                a.mov(x86::r15d, x86::edx);
                a.and_(x86::r15d, x86::eax);
                a.or_(x86::edx, x86::eax);
                a.add(x86::edx, x86::r15d);
            }
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_ADC_RR]) {
            a.bind(h_lbl[VM_ADC_RR]);
            decode_dst_src64();
            load_vflags();
            a.adc(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_ADC32_RR]) {
            a.bind(h_lbl[VM_ADC32_RR]);
            decode_dst_src32();
            a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 3));
            load_vflags();
            a.adc(x86::edx, x86::eax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        // VM_SUB_RR: capture hardware CMP flags + per-site polymorphic MBA value
        if (used_ops[VM_SUB_RR]) {
            a.bind(h_lbl[VM_SUB_RR]);
            decode_dst_src64();
            a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rcx, 3));
            a.cmp(x86::rdx, x86::rax);
            save_vflags();
            if ((rng() & 1u) == 0u) {
                a.mov(x86::r15, x86::rdx);
                a.not_(x86::r15);
                a.and_(x86::r15, x86::rax);
                a.shl(x86::r15, 1);
                a.xor_(x86::rdx, x86::rax);
                a.sub(x86::rdx, x86::r15);
            } else {
                a.not_(x86::rdx);
                a.add(x86::rdx, x86::rax);
                a.not_(x86::rdx);
            }
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SUB32_RR]) {
            a.bind(h_lbl[VM_SUB32_RR]);
            decode_dst_src32();
            a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 3));
            a.cmp(x86::edx, x86::eax);
            save_vflags();
            if ((rng() & 1u) == 0u) {
                a.mov(x86::r15d, x86::edx);
                a.not_(x86::r15d);
                a.and_(x86::r15d, x86::eax);
                a.shl(x86::r15d, 1);
                a.xor_(x86::edx, x86::eax);
                a.sub(x86::edx, x86::r15d);
            } else {
                a.not_(x86::edx);
                a.add(x86::edx, x86::eax);
                a.not_(x86::edx);
            }
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SBB_RR]) {
            a.bind(h_lbl[VM_SBB_RR]);
            decode_dst_src64();
            load_vflags();
            a.sbb(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SBB32_RR]) {
            a.bind(h_lbl[VM_SBB32_RR]);
            decode_dst_src32();
            a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 3));
            load_vflags();
            a.sbb(x86::edx, x86::eax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        // VM_XOR_RR: polymorphic MBA value + exact logical flags via TEST
        if (used_ops[VM_XOR_RR]) {
            a.bind(h_lbl[VM_XOR_RR]);
            decode_dst_src64();
            a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rcx, 3));
            if ((rng() & 1u) == 0u) {
                a.mov(x86::r15, x86::rdx);
                a.or_(x86::rdx, x86::rax);
                a.and_(x86::r15, x86::rax);
                a.sub(x86::rdx, x86::r15);
            } else {
                a.mov(x86::r15, x86::rdx);
                a.and_(x86::r15, x86::rax);
                a.add(x86::rdx, x86::rax);
                a.shl(x86::r15, 1);
                a.sub(x86::rdx, x86::r15);
            }
            a.test(x86::rdx, x86::rdx);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_XOR32_RR]) {
            a.bind(h_lbl[VM_XOR32_RR]);
            decode_dst_src32();
            a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 3));
            a.mov(x86::r15d, x86::edx);
            a.or_(x86::edx, x86::eax);
            a.and_(x86::r15d, x86::eax);
            a.sub(x86::edx, x86::r15d);
            a.test(x86::edx, x86::edx);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_AND_RR]) {
            a.bind(h_lbl[VM_AND_RR]);
            decode_dst_src64();
            a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rcx, 3));
            a.mov(x86::r15, x86::rdx);
            a.or_(x86::rdx, x86::rax);
            a.xor_(x86::r15, x86::rax);
            a.sub(x86::rdx, x86::r15);
            a.test(x86::rdx, x86::rdx);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_AND32_RR]) {
            a.bind(h_lbl[VM_AND32_RR]);
            decode_dst_src32();
            a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 3));
            a.and_(x86::edx, x86::eax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_OR_RR]) {
            a.bind(h_lbl[VM_OR_RR]);
            decode_dst_src64();
            a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rcx, 3));
            a.mov(x86::r15, x86::rdx);
            a.xor_(x86::rdx, x86::rax);
            a.and_(x86::r15, x86::rax);
            a.add(x86::rdx, x86::r15);
            a.test(x86::rdx, x86::rdx);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_OR32_RR]) {
            a.bind(h_lbl[VM_OR32_RR]);
            decode_dst_src32();
            a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 3));
            a.or_(x86::edx, x86::eax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_IMUL_RR]) {
            a.bind(h_lbl[VM_IMUL_RR]);
            decode_dst_src64();
            a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rcx, 3));
            a.imul(x86::rdx, x86::rax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_IMUL32_RR]) {
            a.bind(h_lbl[VM_IMUL32_RR]);
            decode_dst_src32();
            a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 3));
            a.imul(x86::edx, x86::eax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_IMUL_RRI32]) {
            a.bind(h_lbl[VM_IMUL_RRI32]);
            decode_dst_src64();
            a.mov(x86::r15, x86::rax);
            read_imm32_to_rax();
            a.imul(x86::r15, x86::rax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_IMUL32_RRI32]) {
            a.bind(h_lbl[VM_IMUL32_RRI32]);
            decode_dst_src32();
            a.mov(x86::r15d, x86::eax);
            read_imm32_to_rax();
            a.imul(x86::r15d, x86::eax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        // --- 64-bit & 32-bit Immediate ALU ---
        if (used_ops[VM_MOV_RI64]) {
            a.bind(h_lbl[VM_MOV_RI64]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            read_imm64_to_rax();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_MOV32_RI32]) {
            a.bind(h_lbl[VM_MOV32_RI32]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            read_imm32_to_rax();
            a.mov(x86::eax, x86::eax);
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.jmp(loop_lbl);
        }

        auto emit_ri64_alu = [&](VmOpKind k, int mode) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            read_imm32_to_rax();
            if (mode == 0)
                a.add(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            else if (mode == 1)
                a.sub(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            else if (mode == 2)
                a.xor_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            else if (mode == 3)
                a.and_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            else
                a.or_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            save_vflags();
            a.jmp(loop_lbl);
        };
        emit_ri64_alu(VM_ADD_RI32, 0);
        emit_ri64_alu(VM_SUB_RI32, 1);
        emit_ri64_alu(VM_XOR_RI32, 2);
        emit_ri64_alu(VM_AND_RI32, 3);
        emit_ri64_alu(VM_OR_RI32, 4);

        auto emit_ri32_alu = [&](VmOpKind k, int mode) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            read_imm32_to_rax();
            a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 3));
            if (mode == 0)
                a.add(x86::edx, x86::eax);
            else if (mode == 1)
                a.sub(x86::edx, x86::eax);
            else if (mode == 2)
                a.xor_(x86::edx, x86::eax);
            else if (mode == 3)
                a.and_(x86::edx, x86::eax);
            else
                a.or_(x86::edx, x86::eax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        };
        emit_ri32_alu(VM_ADD32_RI32, 0);
        emit_ri32_alu(VM_SUB32_RI32, 1);
        emit_ri32_alu(VM_XOR32_RI32, 2);
        emit_ri32_alu(VM_AND32_RI32, 3);
        emit_ri32_alu(VM_OR32_RI32, 4);

        // --- 64-bit & 32-bit Immediate and Variable-CL Shifts & Rotates ---
        auto emit_shift64 = [&](VmOpKind k, int mode, bool by_cl) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::edx, x86::al);
            if (by_cl) {
                a.mov(x86::cl, x86::byte_ptr(x86::r14, (int)reg_perm[1] * 8));
            } else {
                next_byte();
                a.mov(x86::cl, x86::al);
            }
            load_vflags();
            if (mode == 0)
                a.shl(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
            else if (mode == 1)
                a.shr(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
            else if (mode == 2)
                a.sar(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
            else if (mode == 3)
                a.rol(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
            else
                a.ror(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
            save_vflags();
            a.jmp(loop_lbl);
        };
        emit_shift64(VM_SHL_RI8, 0, false);
        emit_shift64(VM_SHR_RI8, 1, false);
        emit_shift64(VM_SAR_RI8, 2, false);
        emit_shift64(VM_ROL_RI8, 3, false);
        emit_shift64(VM_ROR_RI8, 4, false);
        emit_shift64(VM_SHL_CL, 0, true);
        emit_shift64(VM_SHR_CL, 1, true);
        emit_shift64(VM_SAR_CL, 2, true);
        emit_shift64(VM_ROL_CL, 3, true);
        emit_shift64(VM_ROR_CL, 4, true);

        auto emit_shift32 = [&](VmOpKind k, int mode, bool by_cl) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::edx, x86::al);
            if (by_cl) {
                a.mov(x86::cl, x86::byte_ptr(x86::r14, (int)reg_perm[1] * 8));
            } else {
                next_byte();
                a.mov(x86::cl, x86::al);
            }
            a.mov(x86::r15d, x86::dword_ptr(x86::r14, x86::rdx, 3));
            load_vflags();
            if (mode == 0)
                a.shl(x86::r15d, x86::cl);
            else if (mode == 1)
                a.shr(x86::r15d, x86::cl);
            else if (mode == 2)
                a.sar(x86::r15d, x86::cl);
            else if (mode == 3)
                a.rol(x86::r15d, x86::cl);
            else
                a.ror(x86::r15d, x86::cl);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::r15);
            a.jmp(loop_lbl);
        };
        emit_shift32(VM_SHL32_RI8, 0, false);
        emit_shift32(VM_SHR32_RI8, 1, false);
        emit_shift32(VM_SAR32_RI8, 2, false);
        emit_shift32(VM_ROL32_RI8, 3, false);
        emit_shift32(VM_ROR32_RI8, 4, false);
        emit_shift32(VM_SHL32_CL, 0, true);
        emit_shift32(VM_SHR32_CL, 1, true);
        emit_shift32(VM_SAR32_CL, 2, true);
        emit_shift32(VM_ROL32_CL, 3, true);
        emit_shift32(VM_ROR32_CL, 4, true);

        // --- 64-bit & 32-bit Unary (preserving CF across INC/DEC) ---
        auto emit_unary64 = [&](VmOpKind k, int mode) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            if (mode < 2)
                load_vflags();
            if (mode == 0)
                a.inc(x86::qword_ptr(x86::r14, x86::rcx, 3));
            else if (mode == 1)
                a.dec(x86::qword_ptr(x86::r14, x86::rcx, 3));
            else if (mode == 2)
                a.neg(x86::qword_ptr(x86::r14, x86::rcx, 3));
            else
                a.not_(x86::qword_ptr(x86::r14, x86::rcx, 3));
            if (mode < 3)
                save_vflags();
            a.jmp(loop_lbl);
        };
        emit_unary64(VM_INC_R, 0);
        emit_unary64(VM_DEC_R, 1);
        emit_unary64(VM_NEG_R, 2);
        emit_unary64(VM_NOT_R, 3);

        auto emit_unary32 = [&](VmOpKind k, int mode) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 3));
            if (mode < 2)
                load_vflags();
            if (mode == 0)
                a.inc(x86::edx);
            else if (mode == 1)
                a.dec(x86::edx);
            else if (mode == 2)
                a.neg(x86::edx);
            else
                a.not_(x86::edx);
            if (mode < 3)
                save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
            a.jmp(loop_lbl);
        };
        emit_unary32(VM_INC32_R, 0);
        emit_unary32(VM_DEC32_R, 1);
        emit_unary32(VM_NEG32_R, 2);
        emit_unary32(VM_NOT32_R, 3);

        // --- LEA & Safe Memory Load/Store ---
        if (used_ops[VM_LEA_DISP]) {
            a.bind(h_lbl[VM_LEA_DISP]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
            read_imm32_to_rax();
            a.add(x86::r15, x86::rax);
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_LEA_SIB]) {
            a.bind(h_lbl[VM_LEA_SIB]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rdx, 3));
            next_byte();
            a.push(x86::rcx);
            a.mov(x86::cl, x86::al);
            a.shl(x86::rdx, x86::cl);
            a.pop(x86::rcx);
            a.add(x86::r15, x86::rdx);
            read_imm32_to_rax();
            a.add(x86::r15, x86::rax);
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_LEA_RVA]) {
            a.bind(h_lbl[VM_LEA_RVA]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            read_imm32_to_rax();
            a.mov(x86::eax, x86::eax);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, off_ib));
            a.add(x86::r15, x86::rax);
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        auto emit_load = [&](VmOpKind k, int mode) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
            read_imm32_to_rax();
            a.add(x86::r15, x86::rax);
            verify_no_frame_alias(x86::r15);
            if (mode == 0)
                a.mov(x86::rax, x86::qword_ptr(x86::r15));
            else if (mode == 1)
                a.mov(x86::eax, x86::dword_ptr(x86::r15));
            else if (mode == 2)
                a.movzx(x86::eax, x86::word_ptr(x86::r15));
            else if (mode == 3)
                a.movzx(x86::eax, x86::byte_ptr(x86::r15));
            else if (mode == 4)
                a.movsx(x86::rax, x86::byte_ptr(x86::r15));
            else if (mode == 5)
                a.movsx(x86::eax, x86::byte_ptr(x86::r15));
            else if (mode == 6)
                a.movsx(x86::rax, x86::word_ptr(x86::r15));
            else if (mode == 7)
                a.movsx(x86::eax, x86::word_ptr(x86::r15));
            else
                a.movsxd(x86::rax, x86::dword_ptr(x86::r15));
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.jmp(loop_lbl);
        };
        emit_load(VM_LOAD64, 0);
        emit_load(VM_LOAD32, 1);
        emit_load(VM_LOAD16_ZX, 2);
        emit_load(VM_LOAD8_ZX, 3);
        emit_load(VM_LOAD8_SX64, 4);
        emit_load(VM_LOAD8_SX32, 5);
        emit_load(VM_LOAD16_SX64, 6);
        emit_load(VM_LOAD16_SX32, 7);
        emit_load(VM_LOAD32_SX64, 8);

        auto emit_load_sib = [&](VmOpKind k, bool is64) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rdx, 3));
            next_byte();
            a.push(x86::rcx);
            a.mov(x86::cl, x86::al);
            a.shl(x86::rdx, x86::cl);
            a.pop(x86::rcx);
            a.add(x86::r15, x86::rdx);
            read_imm32_to_rax();
            a.add(x86::r15, x86::rax);
            verify_no_frame_alias(x86::r15);
            if (is64)
                a.mov(x86::rax, x86::qword_ptr(x86::r15));
            else
                a.mov(x86::eax, x86::dword_ptr(x86::r15));
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.jmp(loop_lbl);
        };
        emit_load_sib(VM_LOAD64_SIB, true);
        emit_load_sib(VM_LOAD32_SIB, false);

        auto emit_store = [&](VmOpKind k, int width_bytes) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rcx, 3));
            a.push(x86::rdx);
            read_imm32_to_rax();
            a.add(x86::r15, x86::rax);
            verify_no_frame_alias(x86::r15);
            a.pop(x86::rdx);
            if (width_bytes == 8) {
                a.mov(x86::rax, x86::qword_ptr(x86::r14, x86::rdx, 3));
                a.mov(x86::qword_ptr(x86::r15), x86::rax);
            } else if (width_bytes == 4) {
                a.mov(x86::eax, x86::dword_ptr(x86::r14, x86::rdx, 3));
                a.mov(x86::dword_ptr(x86::r15), x86::eax);
            } else if (width_bytes == 2) {
                a.mov(x86::ax, x86::word_ptr(x86::r14, x86::rdx, 3));
                a.mov(x86::word_ptr(x86::r15), x86::ax);
            } else {
                a.mov(x86::al, x86::byte_ptr(x86::r14, x86::rdx, 3));
                a.mov(x86::byte_ptr(x86::r15), x86::al);
            }
            a.jmp(loop_lbl);
        };
        emit_store(VM_STORE64, 8);
        emit_store(VM_STORE32, 4);
        emit_store(VM_STORE16, 2);
        emit_store(VM_STORE8, 1);

        auto emit_store_mem_i32 = [&](VmOpKind k, bool is64) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rcx, 3));
            read_imm32_to_rax();
            a.add(x86::r15, x86::rax);
            verify_no_frame_alias(x86::r15);
            read_imm32_to_rax();
            if (is64)
                a.mov(x86::qword_ptr(x86::r15), x86::rax);
            else
                a.mov(x86::dword_ptr(x86::r15), x86::eax);
            a.jmp(loop_lbl);
        };
        emit_store_mem_i32(VM_STORE64_MEM_I32, true);
        emit_store_mem_i32(VM_STORE32_MEM_I32, false);

        // --- Virtual RFLAGS (64-bit & 32-bit CMP / TEST) ---
        if (used_ops[VM_CMP64_RR]) {
            a.bind(h_lbl[VM_CMP64_RR]);
            decode_dst_src64();
            a.cmp(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_CMP64_RI32]) {
            a.bind(h_lbl[VM_CMP64_RI32]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            read_imm32_to_rax();
            a.cmp(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_CMP32_RR]) {
            a.bind(h_lbl[VM_CMP32_RR]);
            decode_dst_src32();
            a.cmp(x86::dword_ptr(x86::r14, x86::rcx, 3), x86::eax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_CMP32_RI32]) {
            a.bind(h_lbl[VM_CMP32_RI32]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            read_imm32_to_rax();
            a.cmp(x86::dword_ptr(x86::r14, x86::rcx, 3), x86::eax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_TEST64_RR]) {
            a.bind(h_lbl[VM_TEST64_RR]);
            decode_dst_src64();
            a.test(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_TEST64_RI32]) {
            a.bind(h_lbl[VM_TEST64_RI32]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            read_imm32_to_rax();
            a.test(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_TEST32_RR]) {
            a.bind(h_lbl[VM_TEST32_RR]);
            decode_dst_src32();
            a.test(x86::dword_ptr(x86::r14, x86::rcx, 3), x86::eax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_TEST32_RI32]) {
            a.bind(h_lbl[VM_TEST32_RI32]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            read_imm32_to_rax();
            a.test(x86::dword_ptr(x86::r14, x86::rcx, 3), x86::eax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        // --- XCHG, BSWAP, CDQE, CQO, MOVSXD, MOVZX, MOVSX ---
        if (used_ops[VM_XCHG_RR]) {
            a.bind(h_lbl[VM_XCHG_RR]);
            decode_dst_src64();
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rcx, 3));
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.mov(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_XCHG32_RR]) {
            a.bind(h_lbl[VM_XCHG32_RR]);
            decode_dst_src32();
            a.mov(x86::r15d, x86::dword_ptr(x86::r14, x86::rcx, 3));
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.mov(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_BSWAP64]) {
            a.bind(h_lbl[VM_BSWAP64]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            a.mov(x86::rax, x86::qword_ptr(x86::r14, x86::rcx, 3));
            a.bswap(x86::rax);
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_BSWAP32]) {
            a.bind(h_lbl[VM_BSWAP32]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            a.mov(x86::eax, x86::dword_ptr(x86::r14, x86::rcx, 3));
            a.bswap(x86::eax);
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_CDQE]) {
            a.bind(h_lbl[VM_CDQE]);
            a.movsxd(x86::rax, x86::dword_ptr(x86::r14, (int)reg_perm[0] * 8));
            a.mov(x86::qword_ptr(x86::r14, (int)reg_perm[0] * 8), x86::rax);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_CQO]) {
            a.bind(h_lbl[VM_CQO]);
            a.mov(x86::rax, x86::qword_ptr(x86::r14, (int)reg_perm[0] * 8));
            a.cqo();
            a.mov(x86::qword_ptr(x86::r14, (int)reg_perm[2] * 8), x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_MOVSXD_RR]) {
            a.bind(h_lbl[VM_MOVSXD_RR]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.movsxd(x86::rax, x86::dword_ptr(x86::r14, x86::rdx, 3));
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.jmp(loop_lbl);
        }

        auto emit_ext_rr = [&](VmOpKind k, int mode) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            if (mode == 0)
                a.movzx(x86::eax, x86::byte_ptr(x86::r14, x86::rdx, 3));
            else if (mode == 1)
                a.movzx(x86::eax, x86::word_ptr(x86::r14, x86::rdx, 3));
            else if (mode == 2)
                a.movsx(x86::rax, x86::byte_ptr(x86::r14, x86::rdx, 3));
            else if (mode == 3)
                a.movsx(x86::rax, x86::word_ptr(x86::r14, x86::rdx, 3));
            else if (mode == 4)
                a.movsx(x86::eax, x86::byte_ptr(x86::r14, x86::rdx, 3));
            else
                a.movsx(x86::eax, x86::word_ptr(x86::r14, x86::rdx, 3));
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            a.jmp(loop_lbl);
        };
        emit_ext_rr(VM_MOVZX_R8, 0);
        emit_ext_rr(VM_MOVZX_R16, 1);
        emit_ext_rr(VM_MOVSX64_R8, 2);
        emit_ext_rr(VM_MOVSX64_R16, 3);
        emit_ext_rr(VM_MOVSX32_R8, 4);
        emit_ext_rr(VM_MOVSX32_R16, 5);

        // Helper that evaluates x86 condition code (0..15 in dl) against vflags into al (0 or 1).
        auto emit_eval_cc_to_al = [&]() {
            array<asmjit::Label, 16> cc_lbl;
            for (int c = 0; c < 16; ++c)
                cc_lbl[c] = a.newLabel();
            asmjit::Label cc_done = a.newLabel();
            for (int c = 0; c < 15; ++c) {
                a.cmp(x86::dl, (uint8_t)c);
                a.je(cc_lbl[c]);
            }
            a.jmp(cc_lbl[15]);
            for (int c = 0; c < 16; ++c) {
                a.bind(cc_lbl[c]);
                load_vflags();
                switch (c) {
                case 0:
                    a.seto(x86::al);
                    break;
                case 1:
                    a.setno(x86::al);
                    break;
                case 2:
                    a.setb(x86::al);
                    break;
                case 3:
                    a.setnb(x86::al);
                    break;
                case 4:
                    a.setz(x86::al);
                    break;
                case 5:
                    a.setnz(x86::al);
                    break;
                case 6:
                    a.setbe(x86::al);
                    break;
                case 7:
                    a.setnbe(x86::al);
                    break;
                case 8:
                    a.sets(x86::al);
                    break;
                case 9:
                    a.setns(x86::al);
                    break;
                case 10:
                    a.setp(x86::al);
                    break;
                case 11:
                    a.setnp(x86::al);
                    break;
                case 12:
                    a.setl(x86::al);
                    break;
                case 13:
                    a.setnl(x86::al);
                    break;
                case 14:
                    a.setle(x86::al);
                    break;
                default:
                    a.setnle(x86::al);
                    break;
                }
                if (c < 15)
                    a.jmp(cc_done);
            }
            a.bind(cc_done);
        };

        // --- Universal 16-condition CMOVcc (64-bit & 32-bit) and SETcc ---
        if (used_ops[VM_CMOVCC64_RR]) {
            a.bind(h_lbl[VM_CMOVCC64_RR]);
            next_byte();
            a.movzx(x86::ecx, x86::al); // dst
            next_byte();
            a.movzx(x86::edx, x86::al); // src
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
            next_byte();
            a.mov(x86::dl, x86::al); // cc
            emit_eval_cc_to_al();
            {
                asmjit::Label skip64 = a.newLabel();
                a.test(x86::al, x86::al);
                a.jz(skip64);
                a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
                a.bind(skip64);
            }
            a.jmp(loop_lbl);
        }

        // Note: Intel x64 CMOVcc r32, r32 zero-extends dst[63:32] unconditionally even when cc is false.
        if (used_ops[VM_CMOVCC32_RR]) {
            a.bind(h_lbl[VM_CMOVCC32_RR]);
            next_byte();
            a.movzx(x86::ecx, x86::al); // dst
            next_byte();
            a.movzx(x86::edx, x86::al); // src
            a.mov(x86::r15d, x86::dword_ptr(x86::r14, x86::rdx, 3));
            next_byte();
            a.mov(x86::dl, x86::al); // cc
            emit_eval_cc_to_al();
            {
                asmjit::Label take32 = a.newLabel();
                a.test(x86::al, x86::al);
                a.jnz(take32);
                a.mov(x86::r15d, x86::dword_ptr(x86::r14, x86::rcx, 3));
                a.bind(take32);
                a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            }
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SETCC_R8]) {
            a.bind(h_lbl[VM_SETCC_R8]);
            next_byte();
            a.movzx(x86::ecx, x86::al); // dst8
            next_byte();
            a.mov(x86::dl, x86::al); // cc
            emit_eval_cc_to_al();
            a.mov(x86::byte_ptr(x86::r14, x86::rcx, 3), x86::al);
            a.jmp(loop_lbl);
        }

        // --- Bit Test / Manipulate (BT, BTS, BTR, BTC) & Bit Scan (BSF, BSR) ---
        auto emit_bt64 = [&](VmOpKind k, int mode) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::edx, x86::al);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            load_vflags();
            if (mode == 0)
                a.bt(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::rcx);
            else if (mode == 1)
                a.bts(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::rcx);
            else if (mode == 2)
                a.btr(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::rcx);
            else
                a.btc(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::rcx);
            save_vflags();
            a.jmp(loop_lbl);
        };
        emit_bt64(VM_BT64_RI8, 0);
        emit_bt64(VM_BTS64_RI8, 1);
        emit_bt64(VM_BTR64_RI8, 2);
        emit_bt64(VM_BTC64_RI8, 3);

        auto emit_bt32 = [&](VmOpKind k, int mode) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::edx, x86::al);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            a.mov(x86::r15d, x86::dword_ptr(x86::r14, x86::rdx, 3));
            load_vflags();
            if (mode == 0)
                a.bt(x86::r15d, x86::ecx);
            else if (mode == 1)
                a.bts(x86::r15d, x86::ecx);
            else if (mode == 2)
                a.btr(x86::r15d, x86::ecx);
            else
                a.btc(x86::r15d, x86::ecx);
            save_vflags();
            if (mode != 0)
                a.mov(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::r15);
            a.jmp(loop_lbl);
        };
        emit_bt32(VM_BT32_RI8, 0);
        emit_bt32(VM_BTS32_RI8, 1);
        emit_bt32(VM_BTR32_RI8, 2);
        emit_bt32(VM_BTC32_RI8, 3);

        auto emit_bitscan = [&](VmOpKind k, bool is_bsr, bool is32) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            if (!is32) {
                decode_dst_src64();
                a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rcx, 3));
                load_vflags();
                if (is_bsr)
                    a.bsr(x86::r15, x86::rax);
                else
                    a.bsf(x86::r15, x86::rax);
                save_vflags();
                a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            } else {
                decode_dst_src32();
                a.mov(x86::r15d, x86::dword_ptr(x86::r14, x86::rcx, 3));
                load_vflags();
                if (is_bsr)
                    a.bsr(x86::r15d, x86::eax);
                else
                    a.bsf(x86::r15d, x86::eax);
                save_vflags();
                // Note: on x86-64, if src == 0, BSF/BSR leaves dst undefined/unchanged;
                // only write zero-extended 32-bit result when ZF == 0.
                asmjit::Label zskip = a.newLabel();
                a.test(x86::eax, x86::eax);
                a.jz(zskip);
                a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
                a.bind(zskip);
            }
            a.jmp(loop_lbl);
        };
        emit_bitscan(VM_BSF64_RR, false, false);
        emit_bitscan(VM_BSR64_RR, true, false);
        emit_bitscan(VM_BSF32_RR, false, true);
        emit_bitscan(VM_BSR32_RR, true, true);

        // --- Anti-Analysis & Dynamic Stream-Cipher Key-Ratchet Handlers ---
        if (used_ops[VM_NOP_JUNK]) {
            a.bind(h_lbl[VM_NOP_JUNK]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            a.imul(x86::edx, x86::ecx, (int32_t)nop_junk_mul);
            a.xor_(x86::edx, x86::ecx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_KEY_RATCHET]) {
            a.bind(h_lbl[VM_KEY_RATCHET]);
            next_byte();
            if (stream_mode < 4u) {
                a.add(x86::r13b, x86::al);
                a.rol(x86::r13b, ratchet_rot);
                a.xor_(x86::r13b, (int32_t)ratchet_xor);
            } else {
                a.movzx(x86::eax, x86::al);
                a.imul(x86::eax, x86::eax, 0x01010101);
                a.add(x86::eax, (int32_t)step_add32);
                a.xor_(x86::r13d, x86::eax);
                a.rol(x86::r13d, ratchet_rot);
                a.imul(x86::r13d, x86::r13d, (int32_t)step_mul32);
                a.xor_(x86::r13d, (int32_t)ratchet_xor);
            }
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_FRAME_GUARD]) {
            a.bind(h_lbl[VM_FRAME_GUARD]);
            a.mov(x86::rax, x86::r14);
            a.cmp(x86::rax, x86::qword_ptr(x86::r14, (int)reg_perm[4] * 8));
            a.jae(trap_lbl);
            a.lea(x86::rdx, x86::ptr(x86::rax, 1));
            a.imul(x86::rax, x86::rdx);
            a.test(x86::rax, 1);
            a.jnz(trap_lbl);
            a.jmp(loop_lbl);
        }

        // --- Fused Multi-Instruction Super-Operators ---
        auto emit_sup_mov_alu_ri32 = [&](VmOpKind k, bool is32, bool is_xor) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            if (!is32) {
                a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
                read_imm32_to_rax();
                if (is_xor)
                    a.xor_(x86::r15, x86::rax);
                else
                    a.add(x86::r15, x86::rax);
                save_vflags();
                a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            } else {
                a.mov(x86::r15d, x86::dword_ptr(x86::r14, x86::rdx, 3));
                read_imm32_to_rax();
                if (is_xor)
                    a.xor_(x86::r15d, x86::eax);
                else
                    a.add(x86::r15d, x86::eax);
                save_vflags();
                a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            }
            a.jmp(loop_lbl);
        };
        emit_sup_mov_alu_ri32(VM_SUP_MOV64_ADD_RI32, false, false);
        emit_sup_mov_alu_ri32(VM_SUP_MOV32_ADD_RI32, true, false);
        emit_sup_mov_alu_ri32(VM_SUP_MOV64_XOR_RI32, false, true);
        emit_sup_mov_alu_ri32(VM_SUP_MOV32_XOR_RI32, true, true);

        auto emit_sup_alu_shift64 = [&](VmOpKind k, bool is_xor_rol) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            decode_dst_src64();
            if (is_xor_rol)
                a.xor_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            else
                a.add(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            save_vflags();
            a.mov(x86::edx, x86::ecx);
            next_byte();
            a.mov(x86::cl, x86::al);
            load_vflags();
            if (is_xor_rol)
                a.rol(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
            else
                a.shl(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
            save_vflags();
            a.jmp(loop_lbl);
        };
        emit_sup_alu_shift64(VM_SUP_ADD64_SHL_RI8, false);
        emit_sup_alu_shift64(VM_SUP_XOR64_ROL_RI8, true);

        auto emit_sup_cmp_setcc = [&](VmOpKind k, bool is32) {
            if (!used_ops[k])
                return;
            a.bind(h_lbl[k]);
            if (!is32) {
                decode_dst_src64();
                a.cmp(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            } else {
                decode_dst_src32();
                a.cmp(x86::dword_ptr(x86::r14, x86::rcx, 3), x86::eax);
            }
            save_vflags();
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.mov(x86::dl, x86::al);
            emit_eval_cc_to_al();
            a.mov(x86::byte_ptr(x86::r14, x86::rcx, 3), x86::al);
            a.jmp(loop_lbl);
        };
        emit_sup_cmp_setcc(VM_SUP_CMP64_SETCC, false);
        emit_sup_cmp_setcc(VM_SUP_CMP32_SETCC, true);

        if (used_ops[VM_SUP_INC64_CMP_RI32]) {
            a.bind(h_lbl[VM_SUP_INC64_CMP_RI32]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            a.inc(x86::qword_ptr(x86::r14, x86::rcx, 3));
            read_imm32_to_rax();
            a.cmp(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SUP_LOAD64_ADD_R]) {
            a.bind(h_lbl[VM_SUP_LOAD64_ADD_R]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
            next_byte();
            a.push(x86::rax);
            read_imm32_to_rax();
            a.add(x86::r15, x86::rax);
            verify_no_frame_alias(x86::r15);
            a.mov(x86::r15, x86::qword_ptr(x86::r15));
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.pop(x86::rdx);
            a.movzx(x86::edx, x86::dl);
            a.mov(x86::rax, x86::qword_ptr(x86::r14, x86::rdx, 3));
            a.add(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_OPAQUE_GUARD]) {
            a.bind(h_lbl[VM_OPAQUE_GUARD]);
            if (opaque_variant == 0u) {
                a.mov(x86::rax, x86::r14);
                a.lea(x86::rdx, x86::ptr(x86::rax, 1));
                a.imul(x86::rax, x86::rdx);
                a.test(x86::rax, 1);
                a.jnz(trap_lbl);
            } else if (opaque_variant == 1u) {
                a.mov(x86::rax, x86::r14);
                a.or_(x86::rax, 1);
                a.imul(x86::rax, x86::rax);
                a.sub(x86::rax, 1);
                a.test(x86::rax, 7);
                a.jnz(trap_lbl);
            } else if (opaque_variant == 2u) {
                a.mov(x86::rax, x86::r14);
                a.imul(x86::rax, x86::rax);
                a.test(x86::rax, 2);
                a.jnz(trap_lbl);
            } else if (opaque_variant == 3u) {
                a.lea(x86::rax, x86::ptr(x86::r14, x86::r14, 1, 7));
                a.imul(x86::rax, x86::rax);
                a.test(x86::rax, 2);
                a.jnz(trap_lbl);
            } else if (opaque_variant == 4u) {
                a.mov(x86::rax, x86::r14);
                a.or_(x86::rax, 1);
                a.imul(x86::rax, x86::rax);
                a.mov(x86::rdx, x86::rax);
                a.imul(x86::rax, x86::rax);
                a.sub(x86::rax, x86::rdx);
                a.test(x86::rax, 7);
                a.jnz(trap_lbl);
            } else if (opaque_variant == 5u) {
                a.mov(x86::rax, x86::r14);
                a.mov(x86::rdx, x86::rax);
                a.imul(x86::rdx, x86::rax);
                a.add(x86::rdx, x86::rax);
                a.inc(x86::rdx);
                a.test(x86::rdx, 1);
                a.jz(trap_lbl);
            } else if (opaque_variant == 6u) {
                a.mov(x86::rax, x86::r14);
                a.lea(x86::rdx, x86::ptr(x86::rax, static_cast<int32_t>(ent8_rand32() | 1u)));
                a.mov(x86::rcx, x86::rax);
                a.or_(x86::rcx, x86::rdx);
                a.mov(x86::r15, x86::rax);
                a.and_(x86::r15, x86::rdx);
                a.sub(x86::rcx, x86::r15);
                a.xor_(x86::rax, x86::rdx);
                a.cmp(x86::rcx, x86::rax);
                a.jne(trap_lbl);
            } else {
                a.mov(x86::eax, x86::r14d);
                a.mov(x86::edx, x86::eax);
                a.imul(x86::eax, x86::eax, (int32_t)opaque_mul);
                a.imul(x86::eax, x86::eax, (int32_t)opaque_mul_inv);
                a.cmp(x86::eax, x86::edx);
                a.jne(trap_lbl);
            }
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SUP_MOV64_SUB_RI32]) {
            a.bind(h_lbl[VM_SUP_MOV64_SUB_RI32]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
            read_imm32_to_rax();
            a.sub(x86::r15, x86::rax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SUP_MOV64_SHL_RI8]) {
            a.bind(h_lbl[VM_SUP_MOV64_SHL_RI8]);
            next_byte();
            a.movzx(x86::edx, x86::al);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rcx, 3));
            next_byte();
            a.mov(x86::cl, x86::al);
            load_vflags();
            a.shl(x86::r15, x86::cl);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SUP_ADD32_SHL_RI8]) {
            a.bind(h_lbl[VM_SUP_ADD32_SHL_RI8]);
            decode_dst_src32();
            a.mov(x86::r15d, x86::dword_ptr(x86::r14, x86::rcx, 3));
            a.add(x86::r15d, x86::eax);
            save_vflags();
            a.mov(x86::edx, x86::ecx);
            next_byte();
            a.mov(x86::cl, x86::al);
            load_vflags();
            a.shl(x86::r15d, x86::cl);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SUP_MOV64_ADD_R]) {
            a.bind(h_lbl[VM_SUP_MOV64_ADD_R]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.mov(x86::rax, x86::qword_ptr(x86::r14, x86::rdx, 3));
            a.add(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SUP_LOAD32_CMP_RI32]) {
            a.bind(h_lbl[VM_SUP_LOAD32_CMP_RI32]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
            read_imm32_to_rax();
            a.add(x86::r15, x86::rax);
            verify_no_frame_alias(x86::r15);
            a.mov(x86::r15d, x86::dword_ptr(x86::r15));
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            read_imm32_to_rax();
            a.cmp(x86::r15d, x86::eax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SUP_MOV64_SUB_R]) {
            a.bind(h_lbl[VM_SUP_MOV64_SUB_R]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.mov(x86::rax, x86::qword_ptr(x86::r14, x86::rdx, 3));
            a.sub(x86::r15, x86::rax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SUP_MOV32_SUB_RI32]) {
            a.bind(h_lbl[VM_SUP_MOV32_SUB_RI32]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15d, x86::dword_ptr(x86::r14, x86::rdx, 3));
            read_imm32_to_rax();
            a.sub(x86::r15d, x86::eax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SUP_MOV64_AND_RI32]) {
            a.bind(h_lbl[VM_SUP_MOV64_AND_RI32]);
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
            read_imm32_to_rax();
            a.and_(x86::r15, x86::rax);
            save_vflags();
            a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SUP_TEST32_SETCC]) {
            a.bind(h_lbl[VM_SUP_TEST32_SETCC]);
            decode_dst_src32();
            a.test(x86::dword_ptr(x86::r14, x86::rcx, 3), x86::eax);
            save_vflags();
            next_byte();
            a.movzx(x86::ecx, x86::al);
            next_byte();
            a.mov(x86::dl, x86::al);
            emit_eval_cc_to_al();
            a.mov(x86::byte_ptr(x86::r14, x86::rcx, 3), x86::al);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_SKIP_FWD]) {
            a.bind(h_lbl[VM_SKIP_FWD]);
            asmjit::Label sk_loop = a.newLabel();
            asmjit::Label sk_done = a.newLabel();
            next_byte();
            a.movzx(x86::ebx, x86::al);
            a.bind(sk_loop);
            a.test(x86::ebx, x86::ebx);
            a.jz(sk_done);
            next_byte();
            a.dec(x86::ebx);
            a.jmp(sk_loop);
            a.bind(sk_done);
            a.jmp(loop_lbl);
        }

        auto read_u16_blind_to_rdx = [&]() {
            next_byte();
            a.movzx(x86::edx, x86::al);
            a.push(x86::rdx);
            next_byte();
            a.movzx(x86::eax, x86::al);
            a.shl(x86::eax, 8);
            a.pop(x86::rdx);
            a.or_(x86::edx, x86::eax);
            a.xor_(x86::edx, (int32_t)(uint32_t)(imm_blind.k1 & 0xFFFFu));
            a.movzx(x86::edx, x86::dx);
        };

        if (used_ops[VM_JMP_ABS16]) {
            a.bind(h_lbl[VM_JMP_ABS16]);
            read_u16_blind_to_rdx();
            a.push(x86::rdx);
            read_imm32_to_rax();
            a.mov(x86::r13d, x86::eax);
            a.pop(x86::rdx);
            a.mov(x86::r12, x86::qword_ptr(x86::r14, off_bc));
            a.add(x86::r12, x86::rdx);
            a.jmp(loop_lbl);
        }

        if (used_ops[VM_JCC_ABS16]) {
            a.bind(h_lbl[VM_JCC_ABS16]);
            next_byte();
            a.mov(x86::dl, x86::al);
            emit_eval_cc_to_al();
            a.movzx(x86::eax, x86::al);
            a.push(x86::rax);
            read_u16_blind_to_rdx();
            a.push(x86::rdx);
            read_imm32_to_rax();
            a.pop(x86::rdx);
            a.pop(x86::rcx);
            a.test(x86::cl, x86::cl);
            a.jz(loop_lbl);
            a.movzx(x86::ecx, x86::cl);
            a.imul(x86::ecx, x86::ecx, static_cast<int32_t>(site.branch_seed_salt));
            a.xor_(x86::eax, x86::ecx);
            a.mov(x86::r13d, x86::eax);
            a.mov(x86::r12, x86::qword_ptr(x86::r14, off_bc));
            a.add(x86::r12, x86::rdx);
            a.jmp(loop_lbl);
        }

        if (nested_inner != nullptr && used_ops[VM_NESTED_EXEC]) {
            const int32_t in_fs = static_cast<int32_t>(nested_inner->frame_size);
            const int32_t in_fl = static_cast<int32_t>(nested_inner->off_vflags);
            const int32_t in_bc = static_cast<int32_t>(nested_inner->off_bc_base);
            const int32_t in_vm = static_cast<int32_t>(nested_inner->off_vreg_mask);
            const int32_t in_ib = static_cast<int32_t>(nested_inner->off_img_base);
            a.bind(h_lbl[VM_NESTED_EXEC]);
            a.push(x86::r12);
            a.push(x86::r13);
            a.push(x86::r14);
            a.mov(x86::r15, x86::r14);
            a.sub(x86::rsp, in_fs);
            for (int i = 0; i < 16; ++i) {
                a.mov(x86::rax, x86::qword_ptr(x86::r15, (int)reg_perm[(size_t)i] * 8));
                a.mov(x86::qword_ptr(x86::rsp, (int)nested_inner->reg_perm[(size_t)i] * 8), x86::rax);
            }
            a.mov(x86::rax, x86::qword_ptr(x86::r15, off_fl));
            a.mov(x86::qword_ptr(x86::rsp, in_fl), x86::rax);
            // Blind outer frame's saved registers and vflags while inner VM executes.
            a.mov(x86::rax, (int64_t)site.xfer_mask);
            for (int i = 0; i < 16; ++i) {
                if (i == 4)
                    continue;
                a.xor_(x86::qword_ptr(x86::r15, (int)reg_perm[(size_t)i] * 8), x86::rax);
            }
            a.xor_(x86::qword_ptr(x86::r15, off_fl), x86::rax);
            a.mov(x86::r14, x86::rsp);

            asmjit::Label inner_loop = a.newLabel();
            asmjit::Label inner_done = a.newLabel();
            asmjit::Label inner_trap = a.newLabel();
            emit_vm_core(*nested_inner, nullptr, seal_bind, anti_dbg, a, ch, inner_loop, inner_done, inner_trap,
                         bc_spans, bc_blobs, raw_storage, seal_lea_offs, rng, cookie_ok, ndata_seal_rva);
            a.bind(inner_done);
            a.mov(x86::r15, x86::qword_ptr(x86::r14, in_fs));
            for (int i = 0; i < 16; ++i) {
                if (i == 4)
                    continue;
                a.mov(x86::rax, x86::qword_ptr(x86::r14, (int)nested_inner->reg_perm[(size_t)i] * 8));
                a.mov(x86::qword_ptr(x86::r15, (int)reg_perm[(size_t)i] * 8), x86::rax);
                a.mov(x86::qword_ptr(x86::r14, (int)nested_inner->reg_perm[(size_t)i] * 8), 0);
            }
            a.mov(x86::rax, x86::qword_ptr(x86::r14, in_fl));
            a.mov(x86::qword_ptr(x86::r15, off_fl), x86::rax);
            a.mov(x86::qword_ptr(x86::r14, in_fl), 0);
            a.mov(x86::qword_ptr(x86::r14, in_bc), 0);
            a.mov(x86::qword_ptr(x86::r14, in_vm), 0);
            a.mov(x86::qword_ptr(x86::r14, in_ib), 0);
            a.add(x86::rsp, in_fs);
            a.pop(x86::r14);
            a.pop(x86::r13);
            a.pop(x86::r12);
            a.jmp(loop_lbl);
        }
    }

} // namespace ent8_vm
