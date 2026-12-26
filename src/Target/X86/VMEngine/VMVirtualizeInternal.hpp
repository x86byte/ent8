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
#include "ent8/Analysis/SemanticBridge.hpp"
#include <array>
#include <cstdint>
#include <deque>
#include <utility>
#include <vector>

using namespace std;

namespace ent8_vm {

    enum VmOpKind : size_t {
        VM_MOV_RR = 0,
        VM_MOV_RI64,
        VM_MOV32_RR,
        VM_MOV32_RI32,
        VM_ADD_RR,
        VM_ADD32_RR,
        VM_ADC_RR,
        VM_ADC32_RR,
        VM_SUB_RR,
        VM_SUB32_RR,
        VM_SBB_RR,
        VM_SBB32_RR,
        VM_XOR_RR,
        VM_XOR32_RR,
        VM_AND_RR,
        VM_AND32_RR,
        VM_OR_RR,
        VM_OR32_RR,
        VM_IMUL_RR,
        VM_IMUL32_RR,
        VM_IMUL_RRI32,
        VM_IMUL32_RRI32,
        VM_ADD_RI32,
        VM_ADD32_RI32,
        VM_SUB_RI32,
        VM_SUB32_RI32,
        VM_XOR_RI32,
        VM_XOR32_RI32,
        VM_AND_RI32,
        VM_AND32_RI32,
        VM_OR_RI32,
        VM_OR32_RI32,
        VM_SHL_RI8,
        VM_SHR_RI8,
        VM_SAR_RI8,
        VM_ROL_RI8,
        VM_ROR_RI8,
        VM_SHL32_RI8,
        VM_SHR32_RI8,
        VM_SAR32_RI8,
        VM_ROL32_RI8,
        VM_ROR32_RI8,
        VM_SHL_CL,
        VM_SHR_CL,
        VM_SAR_CL,
        VM_ROL_CL,
        VM_ROR_CL,
        VM_SHL32_CL,
        VM_SHR32_CL,
        VM_SAR32_CL,
        VM_ROL32_CL,
        VM_ROR32_CL,
        VM_INC_R,
        VM_DEC_R,
        VM_NEG_R,
        VM_NOT_R,
        VM_INC32_R,
        VM_DEC32_R,
        VM_NEG32_R,
        VM_NOT32_R,
        VM_LEA_DISP,
        VM_LEA_SIB,
        VM_LEA_RVA,
        VM_LOAD64,
        VM_LOAD32,
        VM_LOAD16_ZX,
        VM_LOAD8_ZX,
        VM_LOAD8_SX64,
        VM_LOAD8_SX32,
        VM_LOAD16_SX64,
        VM_LOAD16_SX32,
        VM_LOAD32_SX64,
        VM_LOAD64_SIB,
        VM_LOAD32_SIB,
        VM_STORE64,
        VM_STORE32,
        VM_STORE16,
        VM_STORE8,
        VM_STORE64_MEM_I32,
        VM_STORE32_MEM_I32,
        VM_CMP64_RR,
        VM_CMP64_RI32,
        VM_CMP32_RR,
        VM_CMP32_RI32,
        VM_TEST64_RR,
        VM_TEST64_RI32,
        VM_TEST32_RR,
        VM_TEST32_RI32,
        VM_XCHG_RR,
        VM_XCHG32_RR,
        VM_BSWAP64,
        VM_BSWAP32,
        VM_CDQE,
        VM_CQO,
        VM_MOVSXD_RR,
        VM_MOVZX_R8,
        VM_MOVZX_R16,
        VM_MOVSX64_R8,
        VM_MOVSX64_R16,
        VM_MOVSX32_R8,
        VM_MOVSX32_R16,
        VM_CMOVCC64_RR,
        VM_CMOVCC32_RR,
        VM_SETCC_R8,
        VM_BT64_RI8,
        VM_BTS64_RI8,
        VM_BTR64_RI8,
        VM_BTC64_RI8,
        VM_BT32_RI8,
        VM_BTS32_RI8,
        VM_BTR32_RI8,
        VM_BTC32_RI8,
        VM_BSF64_RR,
        VM_BSR64_RR,
        VM_BSF32_RR,
        VM_BSR32_RR,
        VM_SUP_MOV64_ADD_RI32,
        VM_SUP_MOV32_ADD_RI32,
        VM_SUP_MOV64_XOR_RI32,
        VM_SUP_MOV32_XOR_RI32,
        VM_SUP_ADD64_SHL_RI8,
        VM_SUP_XOR64_ROL_RI8,
        VM_SUP_CMP64_SETCC,
        VM_SUP_CMP32_SETCC,
        VM_SUP_INC64_CMP_RI32,
        VM_SUP_LOAD64_ADD_R,
        VM_SUP_MOV64_SUB_RI32,
        VM_SUP_MOV64_SHL_RI8,
        VM_SUP_ADD32_SHL_RI8,
        VM_SUP_MOV64_ADD_R,
        VM_SUP_LOAD32_CMP_RI32,
        VM_SUP_MOV64_SUB_R,
        VM_SUP_MOV32_SUB_RI32,
        VM_SUP_MOV64_AND_RI32,
        VM_SUP_TEST32_SETCC,
        VM_OPAQUE_GUARD,
        VM_SKIP_FWD,
        VM_JMP_ABS16,
        VM_JCC_ABS16,
        VM_NESTED_EXEC,
        VM_NOP_JUNK,
        VM_KEY_RATCHET,
        VM_FRAME_GUARD,
        VM_HALT,
        VM_OP_COUNT
    };

    struct VmImmBlind {
        uint32_t k1 = 0u;
        uint32_t k2 = 0u;
        uint32_t mul = 1u;
        uint32_t mul_inv = 1u;
        uint8_t rot = 0u;
        uint64_t k1_64 = 0ULL;
        uint64_t k2_64 = 0ULL;
        uint64_t mul64 = 1ULL;
        uint64_t mul64_inv = 1ULL;
        uint8_t rot64 = 0u;

        uint32_t encode(uint32_t v) const {
            uint32_t r = (rot == 0u) ? v : ((v << rot) | (v >> (32u - rot)));
            return ((r ^ k1) * mul) + k2;
        }

        uint64_t encode64(uint64_t v) const {
            uint64_t r = (rot64 == 0u) ? v : ((v << rot64) | (v >> (64u - rot64)));
            return ((r ^ k1_64) * mul64) + k2_64;
        }
    };

    struct VmSite {
        array<uint8_t, VM_OP_COUNT> op_map{};
        array<uint8_t, 16> reg_perm{};
        VmImmBlind imm_blind{};
        array<bool, VM_OP_COUNT> used_ops{};
        vector<uint8_t> plain_bc;
        vector<uint8_t> enc_bc;
        vector<pair<size_t, uint8_t>> ratchet_points;
        uint8_t stream_mode = 0u;
        uint8_t key0 = 1u;
        uint32_t key32 = 1u;
        uint32_t step_mul32 = 0x9E3779B1u;
        uint32_t step_add32 = 0x85EBCA6Bu;
        uint8_t rot32 = 7u;
        uint8_t salt = 0x13u;
        uint8_t mul = 0xB5u;
        uint8_t mul_inv = 1u;
        uint8_t step_xor = 0x5Au;
        uint8_t rot_r = 1u;
        uint8_t ratchet_rot = 1u;
        uint8_t ratchet_xor = 1u;
        uint32_t nop_junk_mul = 0x01000001u;
        uint8_t dispatch_mode = 0u;
        uint8_t disp_mask = 0u;
        uint8_t disp_mul = 1u;
        uint8_t disp_rot = 0u;
        uint8_t disp_mask2 = 0u;
        uint8_t disp_tbl_xor = 0u;
        uint8_t opaque_variant = 0u;
        uint32_t opaque_mul = 1u;
        uint32_t opaque_mul_inv = 1u;
        uint64_t xfer_mask = 0ULL;
        uint64_t vreg_mask = 0ULL;
        uint64_t vreg_stride = 0ULL;
        uint16_t frame_size = 160u;
        uint16_t off_vflags = 128u;
        uint16_t off_bc_base = 136u;
        uint16_t off_vreg_mask = 144u;
        uint16_t off_img_base = 152u;
        uint32_t branch_seed_salt = 0u;
        bool is_multiblock = false;

        struct BlockKeyReset {
            size_t bc_off;
            uint32_t seed;
        };

        struct JmpPatch {
            size_t off_pos;
            size_t target_blk;
        };

        vector<BlockKeyReset> block_resets;
        vector<JmpPatch> jmp_patches;
        vector<size_t> block_bc_offs;
    };

    int zyreg_to_vm_idx(ZydisRegister r, bool& is32);
    int zyreg_to_low8_idx(ZydisRegister r);
    int zyreg_to_16_idx(ZydisRegister r);
    int mnemonic_to_cc(ZydisMnemonic mn, bool& is_cmov, bool& is_setcc);
    uint32_t vm_modinv32(uint32_t m);
    uint64_t vm_modinv64(uint64_t m);
    void push_u32(vector<uint8_t>& bc, uint32_t v, const VmImmBlind& ib);
    void push_u64(vector<uint8_t>& bc, uint64_t v, const VmImmBlind& ib);
    bool try_encode_superop(const Ent8Engine::CodeInsn& i0, const Ent8Engine::CodeInsn& i1,
                            const array<uint8_t, VM_OP_COUNT>& op_map, const array<uint8_t, 16>& reg_perm,
                            const VmImmBlind& ib, vector<uint8_t>& bc, array<bool, VM_OP_COUNT>& used_ops);
    bool encode_vm_insn(const Ent8Engine::CodeInsn& ins, const array<uint8_t, VM_OP_COUNT>& op_map,
                        const array<uint8_t, 16>& reg_perm, const VmImmBlind& ib, vector<uint8_t>& bc,
                        array<bool, VM_OP_COUNT>& used_ops, uint64_t img_buf_base = 0ULL,
                        uint64_t img_buf_size = 0ULL, bool allow_rip_lea = false,
                        const vector<pair<uint32_t, uint32_t>>* lazy_str_spans = nullptr,
                        const vector<pair<uint32_t, uint32_t>>* nonexec_ranges = nullptr);
    uint32_t vm_rotl32(uint32_t x, uint8_t r);
    void init_vm_site_keys(VmSite& s, Ent8FastRng& rng);
    bool encode_vm_slice(const vector<Ent8Engine::CodeInsn>& insns, size_t lo, size_t hi, VmSite& s, Ent8FastRng& rng,
                         uint64_t img_buf_base = 0ULL, uint64_t img_buf_size = 0ULL, bool allow_rip_lea = false,
                         const vector<pair<uint32_t, uint32_t>>* lazy_str_spans = nullptr,
                         const vector<pair<uint32_t, uint32_t>>* nonexec_ranges = nullptr);
    void finalize_vm_site(VmSite& s, Ent8FastRng& rng);
    vector<uint8_t> make_vm_desync_gadget(Ent8FastRng& rng, bool unreachable_sp);
    void emit_vm_core(VmSite& site, VmSite* nested_inner, bool seal_bind, bool anti_dbg, x86::Assembler& a,
                      asmjit::CodeHolder& ch, asmjit::Label loop_lbl, asmjit::Label done_lbl, asmjit::Label trap_lbl,
                      vector<pair<size_t, size_t>>& bc_spans, vector<const vector<uint8_t>*>& bc_blobs,
                      deque<vector<uint8_t>>& raw_storage, vector<size_t>& seal_lea_offs, Ent8FastRng& rng,
                      uint32_t cookie_ok, uint32_t ndata_seal_rva = 0u);

} // namespace ent8_vm
