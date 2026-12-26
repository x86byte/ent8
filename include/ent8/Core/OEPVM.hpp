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

#include "ent8/Support/Ent8Macros.hpp"
#include <algorithm>
#include <array>
#include <asmjit/x86.h>
#include <cstdint>
#include <cstring>
#ifdef _WIN32
#include <intrin.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#endif
#include <stdexcept>
#include <vector>

namespace ent8::oep {

    using namespace std;

    enum Op : uint8_t {
        OP_XOR_IMM = 0,
        OP_ADD_IMM,
        OP_SUB_IMM,
        OP_ROTL_IMM,
        OP_ROTR_IMM,
        OP_MUL_IMM,
        OP_NEG_REG,
        OP_NOT_REG,
        OP_BSWAP_REG,
        OP_XCHG_REG,
        OP_XOR_REG,
        OP_ADD_REG,
        OP_SUB_REG,
        OP_MBA_MIX_REG,
        OP_SBOX_SUB,
        OP_SBOX_INV,
        OP_FEISTEL_STEP,
        OP_MIX_SPONGE,
        OP_KEY_RATCHET,
        OP_LOOP_BEGIN,
        OP_DEC_JNZ,
        OP_CALL,
        OP_RET,
        OP_JMP,
        OP_OPAQUE_SKIP,
        OP_STAGE_GATE,
        OP_DECOY_ALU,
        OP_HALT,
        OP_COUNT
    };

    enum LReg : uint8_t {
        R_ACC = 0,
        R_AUX = 1,
        R_CNT = 2,
        R_KEY = 3,
        R_SP0 = 4,
        R_SP1 = 5,
        R_SP2 = 6,
        R_SP3 = 7,
        R_DEC0 = 8,
        R_DEC1 = 9,
        R_DEC2 = 10,
        R_DEC3 = 11,
        R_DEC4 = 12,
        R_DEC5 = 13,
        R_DEC6 = 14,
        R_DEC7 = 15
    };

    struct Insn {
        uint8_t op = 0;
        uint8_t dst = 0; // physical register [0..15]
        uint8_t src = 0; // physical register [0..15]
        uint8_t aux = 0; // round sponge index / skip count / stage gate idx
        uint8_t pad = 0; // random entropy byte folded into ks & bc_mac
        uint32_t imm = 0;
    };

    // Shared stack frame layout (0x360 bytes base + per-build random pad, 16-byte aligned).
    namespace frame {
        constexpr int32_t kSize = 0x360;
        constexpr int32_t kVreg = 0x000;      // 16 x u32
        constexpr int32_t kSponge = 0x040;    // 8 x u32
        constexpr int32_t kKsLo = 0x060;      // u32
        constexpr int32_t kKsHi = 0x064;      // u32
        constexpr int32_t kBcMac = 0x068;     // u32
        constexpr int32_t kPc = 0x06C;        // u32
        constexpr int32_t kBcCount = 0x070;   // u32
        constexpr int32_t kVsp = 0x074;       // u32
        constexpr int32_t kLoopPc = 0x078;    // u32
        constexpr int32_t kLoopKsLo = 0x07C;  // u32
        constexpr int32_t kLoopKsHi = 0x080;  // u32
        constexpr int32_t kMode = 0x084;      // u32
        constexpr int32_t kDst = 0x088;       // u32
        constexpr int32_t kSrc = 0x08C;       // u32
        constexpr int32_t kAux = 0x090;       // u32
        constexpr int32_t kImm = 0x094;       // u32
        constexpr int32_t kDomMask = 0x098;   // u32
        constexpr int32_t kStepCnt = 0x09C;   // u32
        constexpr int32_t kVstack = 0x0A0;    // 8 entries * 12 bytes (ret_pc, ks_lo, ks_hi)
        constexpr int32_t kSbox = 0x100;      // 256 bytes
        constexpr int32_t kInvSbox = 0x200;   // 256 bytes
        constexpr int32_t kBcPtr = 0x300;     // ptr
        constexpr int32_t kHtabPtr = 0x308;   // ptr
        constexpr int32_t kSboxPtr = 0x310;   // ptr
        constexpr int32_t kDispPtr = 0x318;   // ptr
        constexpr int32_t kImgBase = 0x320;   // ptr
        constexpr int32_t kBadDelta = 0x328;  // u32
        constexpr int32_t kNdataBase = 0x330; // ptr
        constexpr int32_t kT0Lo = 0x340;      // u32 (rdtsc baseline low)
        constexpr int32_t kT0Hi = 0x344;      // u32 (rdtsc baseline high)
        constexpr int32_t kWinMix = 0x348;    // u32
        constexpr int32_t kTailFnv = 0x34C;   // u32
        constexpr int32_t kVmFnv = 0x350;     // u32
    } // namespace frame

    // Scattered .ent80 slot indices (26 non-overlapping 4-byte slots in [16..244]).
    struct ScatteredSlots {
        array<uint32_t, 4> key_offs{};
        array<uint32_t, 4> ep_acc_offs{};
        array<uint32_t, 4> ep_aux_offs{};
        array<uint32_t, 4> tls_acc_offs{};
        array<uint32_t, 4> tls_aux_offs{};
        uint32_t resolver_off = 0;
        uint32_t vm_code_off = 0;
        uint32_t vm_htab_off = 0;
        uint32_t vm_sbox_off = 0;
        uint32_t vm_bc_off = 0;
        uint32_t vm_bc_cnt_off = 0;
    };

    inline ScatteredSlots pick_scattered_slots() {
        array<uint32_t, 58> slots{};
        for (size_t i = 0; i < slots.size(); ++i)
            slots[i] = static_cast<uint32_t>(16u + i * 4u);
        for (size_t i = slots.size() - 1; i > 0; --i) {
            const size_t j = ent8_rand32() % (i + 1u);
            swap(slots[i], slots[j]);
        }
        ScatteredSlots out{};
        for (size_t i = 0; i < 4; ++i) {
            out.key_offs[i] = slots[i];
            out.ep_acc_offs[i] = slots[4u + i];
            out.ep_aux_offs[i] = slots[8u + i];
            out.tls_acc_offs[i] = slots[12u + i];
            out.tls_aux_offs[i] = slots[16u + i];
        }
        out.resolver_off = slots[20];
        out.vm_code_off = slots[21];
        out.vm_htab_off = slots[22];
        out.vm_sbox_off = slots[23];
        out.vm_bc_off = slots[24];
        out.vm_bc_cnt_off = slots[25];
        return out;
    }

    struct EmittedEngine {
        vector<uint8_t> code;
        vector<int32_t> raw_handler_offs; // indexed by physical opcode byte [0..255]
        size_t epi_rva_imm_end = 0;
        size_t epi_len_imm_end = 0;
        size_t epi_fnv_imm_end = 0;
        size_t prolog_len_imm_end = 0;
        size_t prolog_fnv_imm_end = 0;
        size_t decoy_fnv_imm_end = 0;

        uint32_t code_sz() const { return static_cast<uint32_t>(code.size()); }
    };

    struct Plan {
        array<uint8_t, OP_COUNT> op_map{};
        array<uint8_t, 16> reg_perm{};
        array<uint8_t, OP_COUNT> handler_order{};
        array<uint8_t, 256> sbox{};
        array<uint8_t, 256> inv_sbox{};

        uint32_t ks_mul = 0;
        uint32_t ks_add = 0;
        uint8_t ks_rot = 5;
        uint32_t sp_mul = 0;
        uint32_t sp_add = 0;
        uint8_t sp_rot = 7;
        uint32_t ht_mul = 0;
        uint32_t ht_add = 0;
        uint32_t tls_dom = 0;
        uint32_t tag_dom = 0;
        uint32_t ptr_mask = 0;
        uint32_t mba_variant = 0;
        uint32_t feistel_rounds = 4;
        uint32_t mac_init = 0;
        uint32_t code_mix_k0 = 0;
        uint32_t code_mix_k1 = 0;
        uint32_t code_mix_k2 = 0;
        uint8_t code_mix_rot = 11;
        uint32_t ret_blind_k0 = 0;
        uint32_t ret_blind_k1 = 0;
        uint8_t ret_blind_rot = 13;
        uint32_t transfer_variant = 0;
        uint32_t frame_pad = 0;
        uint32_t prologue_variant = 0;
        array<uint8_t, 8> push_order64{};
        array<uint8_t, 4> push_order32{};
        array<uint32_t, 4> round_keys{};
        vector<Insn> insns;

        int32_t total_frame() const { return frame::kSize + static_cast<int32_t>(frame_pad); }

        uint32_t compute_ret_blind(uint32_t win_mix, uint32_t tail_fnv, uint32_t vm_fnv) const {
            return _rotl((win_mix ^ tail_fnv ^ ret_blind_k0) * sp_mul, ret_blind_rot) ^ (vm_fnv + ret_blind_k1);
        }

        uint32_t hash_span_vm(const uint8_t* p, size_t n) const {
            uint32_t h = 2166136261u ^ tag_dom;
            for (size_t i = 0; i < n; ++i) {
                h ^= p[i];
                h *= sp_mul;
                h = _rotl(h, sp_rot);
            }
            return h;
        }

        static void patch_u32_end(vector<uint8_t>& code, size_t end_off, uint32_t val) {
            if (end_off >= 4u && end_off <= code.size())
                memcpy(code.data() + end_off - 4u, &val, 4u);
        }

        static void patch_integrity_checks(EmittedEngine& eng, uint32_t epi_rva, uint32_t epi_len, uint32_t epi_fnv,
                                           uint32_t prolog_len, uint32_t prolog_fnv) {
            patch_u32_end(eng.code, eng.epi_rva_imm_end, epi_rva);
            patch_u32_end(eng.code, eng.epi_len_imm_end, epi_len);
            patch_u32_end(eng.code, eng.epi_fnv_imm_end, epi_fnv);
            patch_u32_end(eng.code, eng.prolog_len_imm_end, prolog_len);
            patch_u32_end(eng.code, eng.prolog_fnv_imm_end, prolog_fnv);
        }

        static uint64_t decoy_dword_mask(const ScatteredSlots& slots, bool seal_tls_slots = false) {
            uint64_t mask = ~0ULL;
            auto clear_slot = [&](uint32_t off) {
                const uint32_t idx = off >> 2;
                if (idx < 64u)
                    mask &= ~(1ULL << idx);
            };
            for (size_t i = 0; i < 4; ++i) {
                clear_slot(slots.key_offs[i]);
                clear_slot(slots.ep_acc_offs[i]);
                clear_slot(slots.ep_aux_offs[i]);
                if (!seal_tls_slots) {
                    clear_slot(slots.tls_acc_offs[i]);
                    clear_slot(slots.tls_aux_offs[i]);
                }
            }
            clear_slot(slots.vm_code_off);
            clear_slot(slots.vm_htab_off);
            clear_slot(slots.vm_sbox_off);
            clear_slot(slots.vm_bc_off);
            clear_slot(slots.vm_bc_cnt_off);
            return mask;
        }

        uint32_t hash_decoy_ndata(const uint8_t* ndata0, const ScatteredSlots& slots,
                                  bool seal_tls_slots = false) const {
            const uint64_t mask = decoy_dword_mask(slots, seal_tls_slots);
            uint32_t h = 2166136261u ^ tag_dom;
            for (uint32_t i = 0; i < 64u; ++i) {
                if ((mask & (1ULL << i)) == 0ULL)
                    continue;
                uint32_t w = 0u;
                memcpy(&w, ndata0 + i * 4u, 4u);
                h ^= w;
                h *= sp_mul;
                h = _rotl(h, sp_rot);
            }
            return h;
        }

        static void patch_decoy_fnv(EmittedEngine& eng, uint32_t decoy_fnv) {
            patch_u32_end(eng.code, eng.decoy_fnv_imm_end, decoy_fnv);
        }

        uint32_t compute_code_mask(uint32_t win_mix, uint32_t tail_fnv, uint32_t key_sh0) const {
            uint32_t x = win_mix ^ code_mix_k0 ^ key_sh0;
            uint32_t y = _rotl(win_mix, code_mix_rot) + code_mix_k1;
            for (int r = 0; r < 3; ++r) {
                x = _rotl((x ^ y) * sp_mul, sp_rot) + code_mix_k2;
                y = _rotr((y + x) * ks_mul, ks_rot) ^ tail_fnv;
            }
            return (x ^ _rotl(y, 13)) ^ ptr_mask;
        }

        static uint32_t modinv32(uint32_t a) {
            uint32_t x = a;
            for (int i = 0; i < 5; ++i)
                x *= (2u - a * x);
            return x;
        }

        static uint32_t bswap32(uint32_t v) {
            return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) | ((v & 0x00FF0000u) >> 8) |
                   ((v & 0xFF000000u) >> 24);
        }

        static uint32_t combine_shares(const array<uint32_t, 4>& sh) { return ((sh[0] + sh[1]) ^ sh[2]) + sh[3]; }

        static array<uint32_t, 4> split_shares(uint32_t val) {
            array<uint32_t, 4> sh{};
            sh[0] = ent8_rand32();
            sh[1] = ent8_rand32();
            sh[2] = ent8_rand32();
            sh[3] = val - ((sh[0] + sh[1]) ^ sh[2]);
            return sh;
        }

        static uint32_t pack_p0(uint8_t rop, uint8_t dst, uint8_t src, uint8_t aux, uint8_t pad) {
            return static_cast<uint32_t>(rop) | (static_cast<uint32_t>(dst & 15u) << 8) |
                   (static_cast<uint32_t>(src & 15u) << 12) | (static_cast<uint32_t>(aux) << 16) |
                   (static_cast<uint32_t>(pad) << 24);
        }

        uint8_t pr(LReg r) const { return reg_perm[static_cast<size_t>(r)]; }

        uint32_t sbox_word(uint32_t v, bool inverse) const {
            const auto& tb = inverse ? inv_sbox : sbox;
            return static_cast<uint32_t>(tb[v & 0xFFu]) | (static_cast<uint32_t>(tb[(v >> 8) & 0xFFu]) << 8) |
                   (static_cast<uint32_t>(tb[(v >> 16) & 0xFFu]) << 16) |
                   (static_cast<uint32_t>(tb[(v >> 24) & 0xFFu]) << 24);
        }

        uint32_t feistel_f(uint32_t r_val, uint32_t imm, uint8_t s_idx, const uint32_t s[8]) const {
            const uint32_t t = sbox_word(r_val ^ imm, false);
            return _rotl(t * sp_mul, sp_rot) + (s[s_idx & 7u] ^ sp_add);
        }

        uint32_t htab_mask(uint32_t op, const uint32_t s[8]) const {
            const uint32_t a = (s[op & 7u] ^ (op * ht_mul)) + ht_add;
            const uint32_t b = _rotl(s[(op + 3u) & 7u], (op & 15u) + 1u);
            return a ^ b;
        }

        uint8_t sbox_mask(uint32_t idx, const uint32_t s[8]) const {
            const uint32_t w = _rotl((s[idx & 7u] + idx * sp_mul) ^ sp_add, sp_rot);
            return static_cast<uint8_t>(w ^ (w >> 16));
        }

        void mix_sponge(uint32_t v[16]) const {
            const uint8_t p0 = pr(R_SP0);
            const uint8_t p1 = pr(R_SP1);
            const uint8_t p2 = pr(R_SP2);
            const uint8_t p3 = pr(R_SP3);
            v[p0] = sbox_word(_rotl(v[p0] ^ v[p1], sp_rot) * sp_mul, false);
            v[p1] = v[p1] + v[p2] + sp_add;
            v[p2] = _rotr(v[p2] ^ v[p3], ks_rot) * ks_mul;
            v[p3] = v[p3] ^ v[p0];
        }

        uint32_t compute_htab_digest(const vector<int32_t>& raw_offs) const {
            uint32_t h = 2166136261u ^ ht_add;
            for (uint32_t op = 0; op < 256u; ++op) {
                h ^= static_cast<uint32_t>(raw_offs[op]);
                h *= ht_mul;
                h = _rotl(h, ks_rot);
            }
            return h;
        }

        uint32_t compute_sbox_digest() const {
            uint32_t h = 2166136261u ^ tag_dom;
            for (uint32_t i = 0; i < 256u; ++i) {
                h ^= sbox[i];
                h *= sp_mul;
                h = _rotl(h, sp_rot);
            }
            for (uint32_t i = 0; i < 256u; ++i) {
                h ^= inv_sbox[i];
                h *= sp_mul;
                h = _rotl(h, sp_rot);
            }
            return h;
        }

        uint32_t compute_tag(uint32_t target_rva, const uint32_t s[8], uint32_t dom) const {
            return _rotl(target_rva ^ s[6], 13) ^ s[7] ^ tag_dom ^ dom;
        }

        void push_insn(Op op, uint8_t dst, uint8_t src, uint8_t aux, uint32_t imm) {
            Insn in{};
            in.op = static_cast<uint8_t>(op);
            in.dst = dst;
            in.src = src;
            in.aux = aux;
            in.pad = static_cast<uint8_t>(ent8_rand32() & 0xFFu);
            in.imm = imm;
            insns.push_back(in);
        }

        void emit_invertible_block(size_t count, bool allow_decoy) {
            for (size_t i = 0; i < count; ++i) {
                if (allow_decoy && (ent8_rand32() % 5u) == 0u) {
                    const uint8_t dr = reg_perm[R_DEC0 + (ent8_rand32() % 8u)];
                    push_insn(OP_DECOY_ALU, dr, pr(R_SP0), static_cast<uint8_t>(ent8_rand32() & 7u), ent8_rand32());
                    continue;
                }
                const bool use_aux = ((i & 3u) == 2u);
                const uint8_t d = use_aux ? pr(R_AUX) : pr(R_ACC);
                const uint8_t r_other = reg_perm[R_SP0 + (ent8_rand32() % 4u)];
                const uint32_t pick = ent8_rand32() % 100u;
                if (pick < 12u)
                    push_insn(OP_XOR_IMM, d, 0, 0, ent8_rand32());
                else if (pick < 24u)
                    push_insn(OP_ADD_IMM, d, 0, 0, ent8_rand32());
                else if (pick < 36u)
                    push_insn(OP_SUB_IMM, d, 0, 0, ent8_rand32());
                else if (pick < 44u)
                    push_insn(OP_ROTL_IMM, d, 0, 0, 1u + (ent8_rand32() % 30u));
                else if (pick < 52u)
                    push_insn(OP_ROTR_IMM, d, 0, 0, 1u + (ent8_rand32() % 30u));
                else if (pick < 62u)
                    push_insn(OP_MUL_IMM, d, 0, 0, (ent8_rand32() | 1u) | 0x01000001u);
                else if (pick < 67u)
                    push_insn(OP_NEG_REG, d, 0, 0, ent8_rand32());
                else if (pick < 72u)
                    push_insn(OP_NOT_REG, d, 0, 0, ent8_rand32());
                else if (pick < 76u)
                    push_insn(OP_BSWAP_REG, d, 0, 0, ent8_rand32());
                else if (pick < 82u)
                    push_insn(OP_XOR_REG, d, r_other, 0, ent8_rand32());
                else if (pick < 88u)
                    push_insn(OP_ADD_REG, d, r_other, 0, ent8_rand32());
                else if (pick < 92u)
                    push_insn(OP_SUB_REG, d, r_other, 0, ent8_rand32());
                else if (pick < 96u)
                    push_insn(OP_MBA_MIX_REG, d, r_other, 0, ent8_rand32());
                else
                    push_insn((ent8_rand32() & 1u) ? OP_SBOX_SUB : OP_SBOX_INV, d, 0, 0, ent8_rand32());
            }
        }

        void emit_opaque_dead_block(size_t n_dead) {
            push_insn(OP_OPAQUE_SKIP, pr(R_DEC0), pr(R_DEC1), static_cast<uint8_t>(n_dead), ent8_rand32());
            for (size_t i = 0; i < n_dead; ++i) {
                const uint8_t d = reg_perm[R_DEC0 + (ent8_rand32() % 8u)];
                const uint8_t s = reg_perm[R_DEC0 + (ent8_rand32() % 8u)];
                const Op dop = (i % 3u == 0u) ? OP_XOR_IMM : ((i % 3u == 1u) ? OP_FEISTEL_STEP : OP_SBOX_SUB);
                push_insn(dop, d, s, static_cast<uint8_t>(i & 7u), 0x00400000u ^ ent8_rand32());
            }
        }

        void init_random() {
            array<uint8_t, 256> pool{};
            for (size_t i = 0; i < 256; ++i)
                pool[i] = static_cast<uint8_t>(i);
            for (size_t i = 255; i > 0; --i) {
                const size_t j = ent8_rand32() % (i + 1u);
                swap(pool[i], pool[j]);
            }
            for (size_t i = 0; i < OP_COUNT; ++i)
                op_map[i] = pool[i];

            for (size_t i = 0; i < 16; ++i)
                reg_perm[i] = static_cast<uint8_t>(i);
            for (size_t i = 15; i > 0; --i) {
                const size_t j = ent8_rand32() % (i + 1u);
                swap(reg_perm[i], reg_perm[j]);
            }

            for (size_t i = 0; i < OP_COUNT; ++i)
                handler_order[i] = static_cast<uint8_t>(i);
            for (size_t i = OP_COUNT - 1; i > 0; --i) {
                const size_t j = ent8_rand32() % (i + 1u);
                swap(handler_order[i], handler_order[j]);
            }

            for (size_t i = 0; i < 256; ++i)
                sbox[i] = static_cast<uint8_t>(i);
            for (size_t i = 255; i > 0; --i) {
                const size_t j = ent8_rand32() % (i + 1u);
                swap(sbox[i], sbox[j]);
            }
            for (size_t i = 0; i < 256; ++i)
                inv_sbox[sbox[i]] = static_cast<uint8_t>(i);

            ks_mul = (ent8_rand32() | 1u) | 0x01000001u;
            ks_add = ent8_rand32() | 0x01010101u;
            ks_rot = static_cast<uint8_t>(1u + (ent8_rand32() % 29u));
            sp_mul = (ent8_rand32() | 1u) | 0x01000001u;
            sp_add = ent8_rand32() | 0x01010101u;
            sp_rot = static_cast<uint8_t>(1u + (ent8_rand32() % 29u));
            ht_mul = (ent8_rand32() | 1u) | 0x01000001u;
            ht_add = ent8_rand32() | 0x01010101u;
            tls_dom = ent8_rand32() | 0x01010101u;
            tag_dom = ent8_rand32() | 0x01010101u;
            ptr_mask = ent8_rand32() | 0x01010101u;
            mba_variant = ent8_rand32() & 1u;
            feistel_rounds = 4u;
            mac_init = ent8_rand32() | 0x01010101u;
            code_mix_k0 = ent8_rand32() | 0x01010101u;
            code_mix_k1 = ent8_rand32() | 0x01010101u;
            code_mix_k2 = ent8_rand32() | 0x01010101u;
            code_mix_rot = static_cast<uint8_t>(1u + (ent8_rand32() % 29u));
            ret_blind_k0 = ent8_rand32() | 0x01010101u;
            ret_blind_k1 = ent8_rand32() | 0x01010101u;
            ret_blind_rot = static_cast<uint8_t>(1u + (ent8_rand32() % 29u));
            transfer_variant = ent8_rand32() % 3u;
            frame_pad = (ent8_rand32() & 0xFu) * 16u;
            prologue_variant = ent8_rand32() & 3u;
            for (size_t i = 0; i < 8; ++i)
                push_order64[i] = static_cast<uint8_t>(i);
            for (size_t i = 7; i > 0; --i) {
                const size_t j = ent8_rand32() % (i + 1u);
                swap(push_order64[i], push_order64[j]);
            }
            for (size_t i = 0; i < 4; ++i)
                push_order32[i] = static_cast<uint8_t>(i);
            for (size_t i = 3; i > 0; --i) {
                const size_t j = ent8_rand32() % (i + 1u);
                swap(push_order32[i], push_order32[j]);
            }
            for (auto& rk : round_keys)
                rk = ent8_rand32() | 0x01010101u;

            insns.clear();
            emit_invertible_block(10u + (ent8_rand32() % 5u), true);
            emit_opaque_dead_block(3u + (ent8_rand32() % 3u));
            push_insn(OP_MIX_SPONGE, 0, 0, 0, ent8_rand32());
            push_insn(OP_KEY_RATCHET, 0, pr(R_SP1), 0, ent8_rand32());
            push_insn(OP_STAGE_GATE, 0, 0, 0, 0u);

            const uint32_t call_a_idx = static_cast<uint32_t>(insns.size());
            push_insn(OP_CALL, 0, 0, 0, 0u);
            const uint32_t jmp_after_a = static_cast<uint32_t>(insns.size());
            push_insn(OP_JMP, 0, 0, 0, 0u);

            const uint32_t sub_a_idx = static_cast<uint32_t>(insns.size());
            emit_invertible_block(8u + (ent8_rand32() % 4u), true);
            push_insn(OP_MIX_SPONGE, 0, 0, 0, ent8_rand32());
            push_insn(OP_RET, 0, 0, 0, ent8_rand32());

            const uint32_t after_a_idx = static_cast<uint32_t>(insns.size());
            insns[call_a_idx].imm = sub_a_idx;
            insns[jmp_after_a].imm = after_a_idx;

            // 4-round nonlinear Feistel loop driven by OP_LOOP_BEGIN / OP_DEC_JNZ.
            push_insn(OP_LOOP_BEGIN, 0, 0, 0, ent8_rand32());
            push_insn(OP_FEISTEL_STEP, pr(R_ACC), pr(R_AUX), 1, round_keys[0]);
            push_insn(OP_FEISTEL_STEP, pr(R_AUX), pr(R_ACC), 3, round_keys[1]);
            push_insn(OP_MIX_SPONGE, 0, 0, 0, ent8_rand32());
            push_insn(OP_DECOY_ALU, pr(R_DEC3), pr(R_ACC), 2, ent8_rand32());
            push_insn(OP_DEC_JNZ, pr(R_CNT), 0, 0, ent8_rand32());

            emit_opaque_dead_block(4u + (ent8_rand32() % 3u));
            push_insn(OP_KEY_RATCHET, 0, pr(R_SP2), 0, ent8_rand32());
            push_insn(OP_STAGE_GATE, 0, 0, 2, 0u);

            const uint32_t call_b_idx = static_cast<uint32_t>(insns.size());
            push_insn(OP_CALL, 0, 0, 0, 0u);
            const uint32_t jmp_after_b = static_cast<uint32_t>(insns.size());
            push_insn(OP_JMP, 0, 0, 0, 0u);

            const uint32_t sub_b_idx = static_cast<uint32_t>(insns.size());
            emit_invertible_block(8u + (ent8_rand32() % 4u), true);
            push_insn(OP_FEISTEL_STEP, pr(R_ACC), pr(R_SP0), 5, round_keys[2]);
            push_insn(OP_FEISTEL_STEP, pr(R_AUX), pr(R_SP3), 7, round_keys[3]);
            push_insn(OP_RET, 0, 0, 0, ent8_rand32());

            const uint32_t after_b_idx = static_cast<uint32_t>(insns.size());
            insns[call_b_idx].imm = sub_b_idx;
            insns[jmp_after_b].imm = after_b_idx;

            // Stage 3 subroutine with extra sponge mix, Feistel step, key ratchet, and stage gate.
            push_insn(OP_KEY_RATCHET, 0, pr(R_SP3), 0, ent8_rand32());
            const uint32_t call_c_idx = static_cast<uint32_t>(insns.size());
            push_insn(OP_CALL, 0, 0, 0, 0u);
            const uint32_t jmp_after_c = static_cast<uint32_t>(insns.size());
            push_insn(OP_JMP, 0, 0, 0, 0u);

            const uint32_t sub_c_idx = static_cast<uint32_t>(insns.size());
            emit_invertible_block(6u + (ent8_rand32() % 4u), true);
            push_insn(OP_MIX_SPONGE, 0, 0, 0, ent8_rand32());
            push_insn(OP_FEISTEL_STEP, pr(R_ACC), pr(R_SP1), 2, round_keys[0] ^ round_keys[3]);
            push_insn(OP_FEISTEL_STEP, pr(R_AUX), pr(R_SP2), 6, round_keys[1] ^ round_keys[2]);
            push_insn(OP_RET, 0, 0, 0, ent8_rand32());

            const uint32_t after_c_idx = static_cast<uint32_t>(insns.size());
            insns[call_c_idx].imm = sub_c_idx;
            insns[jmp_after_c].imm = after_c_idx;

            emit_invertible_block(10u + (ent8_rand32() % 5u), true);
            push_insn(OP_STAGE_GATE, 0, 0, 4, 0u);
            push_insn(OP_HALT, 0, 0, 0, ent8_rand32());
        }

        uint32_t bytecode_count() const { return static_cast<uint32_t>(insns.size()); }

        uint32_t bytecode_size() const { return static_cast<uint32_t>(insns.size() * 8u); }

        void derive_state(uint32_t win_mix, uint32_t tail_fnv, uint32_t vm_fnv, const array<uint32_t, 4>& ksh,
                          uint32_t bad_delta, uint32_t s[8]) const {
            s[0] = win_mix ^ ksh[0];
            s[1] = tail_fnv ^ ksh[1];
            s[2] = vm_fnv ^ ksh[2];
            s[3] = (win_mix + ksh[3]) ^ sp_add;
            s[4] = _rotl(tail_fnv ^ vm_fnv, sp_rot) + ks_add;
            s[5] = _rotr(win_mix + tail_fnv, ks_rot) ^ ht_add;
            s[6] = _rotl(vm_fnv ^ ksh[0], 13) * sp_mul;
            s[7] = _rotr(ksh[1] + ksh[2], 7) ^ ksh[3];

            const uint32_t p = bad_delta * 0x9E3779B1u;
            s[0] ^= p;
            s[1] += p;
            s[2] ^= _rotl(p, 11);
            s[3] -= _rotr(p, 7);
            s[4] ^= _rotl(p, 17);
            s[5] += _rotr(p, 3);
            s[6] ^= _rotl(p, 23);
            s[7] -= p;

            for (int r = 0; r < 8; ++r) {
                s[0] = _rotl(s[0] ^ s[1], sp_rot) * sp_mul;
                s[1] = s[1] + s[2] + ks_add;
                s[2] = _rotr(s[2] ^ s[3], ks_rot) * ks_mul;
                s[3] = s[3] + s[4] + sp_add;
                s[4] = _rotl(s[4] ^ s[5], sp_rot) * ht_mul;
                s[5] = s[5] + s[6] + ht_add;
                s[6] = _rotr(s[6] ^ s[7], ks_rot) * sp_mul;
                s[7] = s[7] + s[0] + ks_add;
            }
        }

        void init_ks(const uint32_t s[8], uint32_t& ks_lo, uint32_t& ks_hi) const {
            ks_lo = s[0] ^ _rotl(s[2], 7) ^ _rotr(s[4], 11) ^ s[6];
            ks_hi = s[1] ^ _rotl(s[3], 13) ^ _rotr(s[5], 5) ^ s[7];
        }

        void init_vregs(const uint32_t s[8], uint32_t v0_acc, uint32_t v1_aux, uint32_t v[16]) const {
            for (size_t i = 0; i < 16; ++i)
                v[i] = _rotl(s[i & 7u] + static_cast<uint32_t>(i) * 0x9E3779B9u, static_cast<int>(i + 3u));
            v[pr(R_ACC)] = v0_acc;
            v[pr(R_AUX)] = v1_aux;
            v[pr(R_CNT)] = feistel_rounds;
            v[pr(R_KEY)] = s[0] ^ s[5];
            v[pr(R_SP0)] = s[1];
            v[pr(R_SP1)] = s[2];
            v[pr(R_SP2)] = s[3];
            v[pr(R_SP3)] = s[4];
        }

        vector<uint8_t> emit_encrypted_sbox(const uint32_t s[8]) const {
            vector<uint8_t> out(512u, 0);
            for (uint32_t i = 0; i < 256u; ++i)
                out[i] = static_cast<uint8_t>(sbox[i] ^ sbox_mask(i, s));
            for (uint32_t i = 0; i < 256u; ++i)
                out[256u + i] = static_cast<uint8_t>(inv_sbox[i] ^ sbox_mask(256u + i, s));
            return out;
        }

        vector<uint8_t> emit_encrypted_htab(const vector<int32_t>& raw_offs, const uint32_t s[8]) const {
            vector<uint8_t> out(256u * 4u, 0);
            for (uint32_t op = 0; op < 256u; ++op) {
                const uint32_t enc = static_cast<uint32_t>(raw_offs[op]) ^ htab_mask(op, s);
                memcpy(out.data() + op * 4u, &enc, 4);
            }
            return out;
        }

        vector<uint8_t> emit_bytecode(const uint32_t s[8]) {
            vector<uint8_t> out(bytecode_size(), 0);
            vector<uint8_t> encrypted(insns.size(), 0);
            for (size_t i = 0; i < out.size(); ++i)
                out[i] = static_cast<uint8_t>(ent8_rand32() & 0xFFu);

            uint32_t v[16]{};
            init_vregs(s, 0u, 0u, v);
            uint32_t ks_lo = 0, ks_hi = 0;
            init_ks(s, ks_lo, ks_hi);
            uint32_t bc_mac = mac_init ^ s[7];

            struct RetFrame {
                uint32_t pc, ks_lo, ks_hi;
            };

            RetFrame vstack[8]{};
            uint32_t vsp = 0;
            uint32_t loop_pc = 0, loop_ks_lo = 0, loop_ks_hi = 0;
            uint32_t pc = 0;

            for (uint32_t step = 0; step < 512u; ++step) {
                if (pc >= insns.size())
                    throw runtime_error("OepVm: pc out of bounds during emit_bytecode");
                Insn& in = insns[pc];

                if (in.op == OP_STAGE_GATE)
                    in.imm = bc_mac ^ s[in.aux & 7u];

                const uint32_t k0 = (ks_lo * ks_mul) ^ _rotl(ks_hi, ks_rot);
                const uint32_t k1 = (ks_hi * sp_mul) ^ _rotr(ks_lo, sp_rot) ^ ks_add;

                const uint32_t p0 = pack_p0(op_map[in.op], in.dst, in.src, in.aux, in.pad);
                const uint32_t p1 = in.imm;

                const uint32_t w0 = p0 ^ k0;
                const uint32_t w1 = p1 ^ k1;
                if (!encrypted[pc]) {
                    memcpy(out.data() + pc * 8u, &w0, 4);
                    memcpy(out.data() + pc * 8u + 4u, &w1, 4);
                    encrypted[pc] = 1;
                } else {
                    uint32_t prev0 = 0, prev1 = 0;
                    memcpy(&prev0, out.data() + pc * 8u, 4);
                    memcpy(&prev1, out.data() + pc * 8u + 4u, 4);
                    if (prev0 != w0 || prev1 != w1)
                        throw runtime_error("OepVm: keystream desync in loop body");
                }

                bc_mac = _rotl((bc_mac ^ w0) * sp_mul, sp_rot) ^ w1;
                ks_lo = _rotl(ks_lo ^ w0, ks_rot) + (ks_hi * ks_mul) + ks_add;
                ks_hi = _rotr(ks_hi ^ w1, sp_rot) ^ (ks_lo + sp_add);

                ++pc;
                switch (in.op) {
                case OP_MIX_SPONGE:
                    mix_sponge(v);
                    break;
                case OP_KEY_RATCHET:
                    ks_lo ^= (v[in.src & 15u] + in.imm);
                    ks_hi = _rotl(ks_hi ^ v[in.src & 15u], 7);
                    break;
                case OP_LOOP_BEGIN:
                    loop_pc = pc;
                    loop_ks_lo = ks_lo;
                    loop_ks_hi = ks_hi;
                    break;
                case OP_DEC_JNZ:
                    v[in.dst & 15u] -= 1u;
                    if (v[in.dst & 15u] != 0u) {
                        pc = loop_pc;
                        ks_lo = loop_ks_lo;
                        ks_hi = loop_ks_hi;
                    }
                    break;
                case OP_CALL:
                    if (vsp >= 8u)
                        throw runtime_error("OepVm: vstack overflow");
                    vstack[vsp++] = {pc, ks_lo, ks_hi};
                    pc = in.imm;
                    break;
                case OP_RET:
                    if (vsp == 0u)
                        throw runtime_error("OepVm: vstack underflow");
                    --vsp;
                    pc = vstack[vsp].pc;
                    ks_lo = vstack[vsp].ks_lo;
                    ks_hi = vstack[vsp].ks_hi;
                    break;
                case OP_JMP:
                    pc = in.imm;
                    break;
                case OP_OPAQUE_SKIP: {
                    const uint32_t x = v[in.dst & 15u];
                    const uint32_t y = v[in.src & 15u];
                    if ((((x | y) - (x & y)) ^ (x ^ y)) == 0u)
                        pc += in.aux;
                    break;
                }
                case OP_HALT:
                    return out;
                default:
                    break;
                }
            }
            throw runtime_error("OepVm: bytecode exceeded step cap during emit");
        }

        struct TraceStep {
            Insn in;
            array<uint32_t, 16> v_before;
        };

        pair<array<uint32_t, 4>, array<uint32_t, 4>> encode_target(uint32_t target_rva, const uint32_t s[8],
                                                                   uint32_t dom) const {
            vector<TraceStep> trace;
            trace.reserve(256);

            uint32_t v[16]{};
            init_vregs(s, 0u, 0u, v);
            uint32_t vstack[8]{};
            uint32_t vsp = 0;
            uint32_t loop_pc = 0;
            uint32_t pc = 0;

            for (uint32_t step = 0; step < 512u; ++step) {
                const auto& in = insns[pc];
                TraceStep ts{};
                ts.in = in;
                for (size_t i = 0; i < 16; ++i)
                    ts.v_before[i] = v[i];
                trace.push_back(ts);
                ++pc;

                if (in.op == OP_HALT)
                    break;
                switch (in.op) {
                case OP_MIX_SPONGE:
                    mix_sponge(v);
                    break;
                case OP_DECOY_ALU: {
                    const uint8_t d = in.dst & 15u;
                    const uint8_t r = in.src & 15u;
                    v[d] = sbox_word(_rotl(v[d] ^ v[r] ^ in.imm, 7), false) + s[in.aux & 7u];
                    break;
                }
                case OP_LOOP_BEGIN:
                    loop_pc = pc;
                    break;
                case OP_DEC_JNZ:
                    v[in.dst & 15u] -= 1u;
                    if (v[in.dst & 15u] != 0u)
                        pc = loop_pc;
                    break;
                case OP_CALL:
                    vstack[vsp++] = pc;
                    pc = in.imm;
                    break;
                case OP_RET:
                    pc = vstack[--vsp];
                    break;
                case OP_JMP:
                    pc = in.imm;
                    break;
                case OP_OPAQUE_SKIP:
                    pc += in.aux;
                    break;
                default:
                    break;
                }
            }

            uint32_t acc = target_rva;
            uint32_t aux = compute_tag(target_rva, s, dom);
            const uint8_t p_acc = pr(R_ACC);
            const uint8_t p_aux = pr(R_AUX);

            for (size_t i = trace.size(); i-- > 0;) {
                const auto& in = trace[i].in;
                if (in.op == OP_HALT || in.op == OP_MIX_SPONGE || in.op == OP_DECOY_ALU || in.op == OP_KEY_RATCHET ||
                    in.op == OP_LOOP_BEGIN || in.op == OP_DEC_JNZ || in.op == OP_CALL || in.op == OP_RET ||
                    in.op == OP_JMP || in.op == OP_OPAQUE_SKIP || in.op == OP_STAGE_GATE)
                    continue;
                const bool is_acc = (in.dst == p_acc);
                const bool is_aux = (in.dst == p_aux);
                if (!is_acc && !is_aux)
                    continue;
                uint32_t& tgt = is_acc ? acc : aux;
                const uint32_t rhs = (in.src == p_acc) ? acc : ((in.src == p_aux) ? aux : trace[i].v_before[in.src]);
                switch (in.op) {
                case OP_XOR_IMM:
                    tgt ^= in.imm;
                    break;
                case OP_ADD_IMM:
                    tgt -= in.imm;
                    break;
                case OP_SUB_IMM:
                    tgt += in.imm;
                    break;
                case OP_ROTL_IMM:
                    tgt = _rotr(tgt, in.imm & 31u);
                    break;
                case OP_ROTR_IMM:
                    tgt = _rotl(tgt, in.imm & 31u);
                    break;
                case OP_MUL_IMM:
                    tgt *= modinv32(in.imm | 1u);
                    break;
                case OP_NEG_REG:
                    tgt = static_cast<uint32_t>(0u - tgt);
                    break;
                case OP_NOT_REG:
                    tgt = ~tgt;
                    break;
                case OP_BSWAP_REG:
                    tgt = bswap32(tgt);
                    break;
                case OP_XOR_REG:
                    tgt ^= rhs;
                    break;
                case OP_ADD_REG:
                    tgt -= rhs;
                    break;
                case OP_SUB_REG:
                    tgt += rhs;
                    break;
                case OP_MBA_MIX_REG:
                    tgt ^= (rhs + in.imm);
                    break;
                case OP_SBOX_SUB:
                    tgt = sbox_word(tgt, true);
                    break;
                case OP_SBOX_INV:
                    tgt = sbox_word(tgt, false);
                    break;
                case OP_FEISTEL_STEP:
                    tgt ^= feistel_f(rhs, in.imm, in.aux, s);
                    break;
                default:
                    break;
                }
            }

            return {split_shares(acc ^ s[0] ^ dom), split_shares(aux ^ s[1] ^ _rotl(dom, 9))};
        }

        bool run_ref(const vector<uint8_t>& bc, const vector<uint8_t>& enc_sbox, const array<uint32_t, 4>& acc_sh,
                     const array<uint32_t, 4>& aux_sh, const uint32_t s[8], uint32_t dom, uint32_t& out_target) const {
            array<uint8_t, 256> rsbox{}, risbox{};
            for (uint32_t i = 0; i < 256u; ++i) {
                rsbox[i] = static_cast<uint8_t>(enc_sbox[i] ^ sbox_mask(i, s));
                risbox[i] = static_cast<uint8_t>(enc_sbox[256u + i] ^ sbox_mask(256u + i, s));
            }
            auto sbw = [&](uint32_t v, bool inv) -> uint32_t {
                const auto& tb = inv ? risbox : rsbox;
                return static_cast<uint32_t>(tb[v & 0xFFu]) | (static_cast<uint32_t>(tb[(v >> 8) & 0xFFu]) << 8) |
                       (static_cast<uint32_t>(tb[(v >> 16) & 0xFFu]) << 16) |
                       (static_cast<uint32_t>(tb[(v >> 24) & 0xFFu]) << 24);
            };

            uint32_t v[16]{};
            const uint32_t init_acc = combine_shares(acc_sh) ^ s[0] ^ dom;
            const uint32_t init_aux = combine_shares(aux_sh) ^ s[1] ^ _rotl(dom, 9);
            init_vregs(s, init_acc, init_aux, v);

            uint32_t ks_lo = 0, ks_hi = 0;
            init_ks(s, ks_lo, ks_hi);
            uint32_t bc_mac = mac_init ^ s[7];
            const uint32_t bc_cnt = static_cast<uint32_t>(bc.size() / 8u);

            struct RetFrame {
                uint32_t pc, ks_lo, ks_hi;
            };

            RetFrame vstack[8]{};
            uint32_t vsp = 0;
            uint32_t loop_pc = 0, loop_ks_lo = 0, loop_ks_hi = 0;
            uint32_t pc = 0;

            for (uint32_t step = 0; step < 512u; ++step) {
                if (pc >= bc_cnt)
                    return false;
                uint32_t w0 = 0, w1 = 0;
                memcpy(&w0, bc.data() + pc * 8u, 4);
                memcpy(&w1, bc.data() + pc * 8u + 4u, 4);
                const uint32_t k0 = (ks_lo * ks_mul) ^ _rotl(ks_hi, ks_rot);
                const uint32_t k1 = (ks_hi * sp_mul) ^ _rotr(ks_lo, sp_rot) ^ ks_add;
                const uint32_t p0 = w0 ^ k0;
                const uint32_t imm = w1 ^ k1;
                const uint32_t pre_mac = bc_mac;
                bc_mac = _rotl((bc_mac ^ w0) * sp_mul, sp_rot) ^ w1;
                ks_lo = _rotl(ks_lo ^ w0, ks_rot) + (ks_hi * ks_mul) + ks_add;
                ks_hi = _rotr(ks_hi ^ w1, sp_rot) ^ (ks_lo + sp_add);

                const uint8_t rop = static_cast<uint8_t>(p0 & 0xFFu);
                const uint8_t d = static_cast<uint8_t>((p0 >> 8) & 15u);
                const uint8_t sr = static_cast<uint8_t>((p0 >> 12) & 15u);
                const uint8_t ax = static_cast<uint8_t>((p0 >> 16) & 0xFFu);
                ++pc;

                if (rop == op_map[OP_XOR_IMM])
                    v[d] ^= imm;
                else if (rop == op_map[OP_ADD_IMM])
                    v[d] += imm;
                else if (rop == op_map[OP_SUB_IMM])
                    v[d] -= imm;
                else if (rop == op_map[OP_ROTL_IMM])
                    v[d] = _rotl(v[d], imm & 31u);
                else if (rop == op_map[OP_ROTR_IMM])
                    v[d] = _rotr(v[d], imm & 31u);
                else if (rop == op_map[OP_MUL_IMM])
                    v[d] *= (imm | 1u);
                else if (rop == op_map[OP_NEG_REG])
                    v[d] = static_cast<uint32_t>(0u - v[d]);
                else if (rop == op_map[OP_NOT_REG])
                    v[d] = ~v[d];
                else if (rop == op_map[OP_BSWAP_REG])
                    v[d] = bswap32(v[d]);
                else if (rop == op_map[OP_XCHG_REG])
                    swap(v[d], v[sr]);
                else if (rop == op_map[OP_XOR_REG])
                    v[d] = (v[d] | v[sr]) - (v[d] & v[sr]);
                else if (rop == op_map[OP_ADD_REG])
                    v[d] = (v[d] ^ v[sr]) + 2u * (v[d] & v[sr]);
                else if (rop == op_map[OP_SUB_REG])
                    v[d] = v[d] + (~v[sr]) + 1u;
                else if (rop == op_map[OP_MBA_MIX_REG])
                    v[d] ^= ((v[sr] ^ imm) + 2u * (v[sr] & imm));
                else if (rop == op_map[OP_SBOX_SUB])
                    v[d] = sbw(v[d], false);
                else if (rop == op_map[OP_SBOX_INV])
                    v[d] = sbw(v[d], true);
                else if (rop == op_map[OP_FEISTEL_STEP]) {
                    const uint32_t t = sbw(v[sr] ^ imm, false);
                    v[d] ^= _rotl(t * sp_mul, sp_rot) + (s[ax & 7u] ^ sp_add);
                } else if (rop == op_map[OP_MIX_SPONGE])
                    mix_sponge(v);
                else if (rop == op_map[OP_KEY_RATCHET]) {
                    ks_lo ^= (v[sr] + imm);
                    ks_hi = _rotl(ks_hi ^ v[sr], 7);
                } else if (rop == op_map[OP_LOOP_BEGIN]) {
                    loop_pc = pc;
                    loop_ks_lo = ks_lo;
                    loop_ks_hi = ks_hi;
                } else if (rop == op_map[OP_DEC_JNZ]) {
                    v[d] -= 1u;
                    if (v[d] != 0u) {
                        pc = loop_pc;
                        ks_lo = loop_ks_lo;
                        ks_hi = loop_ks_hi;
                    }
                } else if (rop == op_map[OP_CALL]) {
                    if (vsp >= 8u)
                        return false;
                    vstack[vsp++] = {pc, ks_lo, ks_hi};
                    pc = imm;
                } else if (rop == op_map[OP_RET]) {
                    if (vsp == 0u)
                        return false;
                    --vsp;
                    pc = vstack[vsp].pc;
                    ks_lo = vstack[vsp].ks_lo;
                    ks_hi = vstack[vsp].ks_hi;
                } else if (rop == op_map[OP_JMP])
                    pc = imm;
                else if (rop == op_map[OP_OPAQUE_SKIP]) {
                    const uint32_t x = v[d], y = v[sr];
                    if ((((x | y) - (x & y)) ^ (x ^ y)) == 0u)
                        pc += ax;
                } else if (rop == op_map[OP_STAGE_GATE]) {
                    const uint32_t diff = pre_mac ^ (imm ^ s[ax & 7u]);
                    v[pr(R_ACC)] ^= diff * 0x9E3779B1u;
                    v[pr(R_AUX)] += diff;
                } else if (rop == op_map[OP_DECOY_ALU]) {
                    v[d] = sbw(_rotl(v[d] ^ v[sr] ^ imm, 7), false) + s[ax & 7u];
                } else if (rop == op_map[OP_HALT]) {
                    const uint32_t res = v[pr(R_ACC)];
                    const uint32_t tag = v[pr(R_AUX)];
                    if (res == 0u || tag != compute_tag(res, s, dom))
                        return false;
                    out_target = res;
                    return true;
                } else
                    return false;
            }
            return false;
        }

        // Emit position-independent x64 table-driven VM engine.
        // Calling convention from stub:
        //   rcx = image_base, edx = win_mix, r8d = tail_fnv, r9d = vm_fnv
        //   stack before call: [rsp+0]=mode_flag, [rsp+8]=bad_delta, [rsp+16]=ndata_rva
        // Returns resolved target RVA in eax (wipes frame and faults with ud2 on tamper).
        inline EmittedEngine emit_x64(asmjit::JitRuntime& rt, const ScatteredSlots& slots, bool has_tls, bool is_native,
                                      bool allow_wipe, bool seal_tls_slots, uint32_t cookie_ok) const;
        inline EmittedEngine emit_x86(asmjit::JitRuntime&, const ScatteredSlots& slots, bool is_native, bool allow_wipe,
                                      bool seal_tls_slots, uint32_t cookie_ok,
                                      uint32_t preinit_cookie_poison = 0u) const;
    };

} // namespace ent8::oep

#include "ent8/Core/OEPVMEmitX64.hpp"
#include "ent8/Core/OEPVMEmitX86.hpp"
