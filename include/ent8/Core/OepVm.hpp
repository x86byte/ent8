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
        EmittedEngine emit_x64(asmjit::JitRuntime& rt, const ScatteredSlots& slots, bool has_tls,
                               bool is_native = false, bool allow_wipe = false, bool seal_tls_slots = false,
                               uint32_t cookie_ok = ENT8_TAMPER_COOKIE_OK) const {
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

        // Emit position-independent x86 (32-bit) table-driven VM engine.
        // Calling convention from stub:
        //   cdecl pushed args: image_base, win_mix, tail_fnv, vm_fnv, mode_flag, bad_delta, ndata_rva
        // Returns resolved target RVA in eax (wipes frame and faults with ud2 on tamper).
        EmittedEngine emit_x86(asmjit::JitRuntime&, const ScatteredSlots& slots, bool is_native = false,
                               bool allow_wipe = false, bool seal_tls_slots = false,
                               uint32_t cookie_ok = ENT8_TAMPER_COOKIE_OK) const {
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
            a.mov(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_INIT_FLAG_OFF)));
            a.xor_(x::eax, 1);
            a.or_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_STRIKE_OFF)));
            a.mov(x::edx, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_SEAL_OFFSET + 16u)));
            a.xor_(x::edx, x::dword_ptr(x::ebp, static_cast<int32_t>(PE_NDATA_SEAL_OFFSET + 0u)));
            a.xor_(x::edx, static_cast<int32_t>(cookie_ok));
            a.or_(x::eax, x::edx);
            a.or_(x::dword_ptr(x::esp, frame::kBadDelta), x::eax);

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
                a.cmp(x::dword_ptr(x::esp, frame::kMode), 2);
                a.jne(skip_wipe32);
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
    };

} // namespace ent8::oep
