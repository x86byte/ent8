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

// Hardened x64 Register-Based Bytecode Virtual Machine (ent8 VM v9):
// - 140 virtual opcodes (incl. 19 fused super-operators, VM_NESTED_EXEC, VM_OPAQUE_GUARD)
// - Branchless multi-signal anti-debug key folding: PEB.BeingDebugged, PEB.NtGlobalFlag,
//   and saved caller RFLAGS.TF all fold silently into key0/key32 via neg+sbb
// - 6-mode polymorphic bytecode stream cipher (incl. 32-bit LCG+rotate and 32-bit
//   ciphertext-feedback ARX rolling keystates) with full-width VM_KEY_RATCHET mutation
// - Coupled 64-bit affine-rotate blinding on VM_MOV_RI64 + 32-bit blinding on imm32/disp32
// - 5 dispatch modes (incl. double-hashed bijective byte-permuted balanced BST)
// - 8 nonlinear VM_OPAQUE_GUARD invariants (incl. runtime modular-inverse identity)
// - 2-level sandwich nested VM execution with outer-frame transit blinding
// - Hardware-exact virtual RFLAGS (vflags at [r14 + 128]) across all 64/32-bit
//   ALU, MBA, shift/rotate (incl. CL rotates), unary, IMUL, CMP/TEST, CMOVcc, and SETcc
// - Caller-accurate RSP snapshot at vreg[reg_perm[4]] with frame-alias bounds checking
//   for safe 8/16/32/64-bit, sign-extended, SIB-indexed, and immediate memory operations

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

static int zyreg_to_vm_idx(ZydisRegister r, bool& is32) {
    is32 = false;
    switch (r) {
    case ZYDIS_REGISTER_RAX:
        return 0;
    case ZYDIS_REGISTER_RCX:
        return 1;
    case ZYDIS_REGISTER_RDX:
        return 2;
    case ZYDIS_REGISTER_RBX:
        return 3;
    case ZYDIS_REGISTER_RSP:
        return 4;
    case ZYDIS_REGISTER_RBP:
        return 5;
    case ZYDIS_REGISTER_RSI:
        return 6;
    case ZYDIS_REGISTER_RDI:
        return 7;
    case ZYDIS_REGISTER_R8:
        return 8;
    case ZYDIS_REGISTER_R9:
        return 9;
    case ZYDIS_REGISTER_R10:
        return 10;
    case ZYDIS_REGISTER_R11:
        return 11;
    case ZYDIS_REGISTER_R12:
        return 12;
    case ZYDIS_REGISTER_R13:
        return 13;
    case ZYDIS_REGISTER_R14:
        return 14;
    case ZYDIS_REGISTER_R15:
        return 15;
    case ZYDIS_REGISTER_EAX:
        is32 = true;
        return 0;
    case ZYDIS_REGISTER_ECX:
        is32 = true;
        return 1;
    case ZYDIS_REGISTER_EDX:
        is32 = true;
        return 2;
    case ZYDIS_REGISTER_EBX:
        is32 = true;
        return 3;
    case ZYDIS_REGISTER_ESP:
        is32 = true;
        return 4;
    case ZYDIS_REGISTER_EBP:
        is32 = true;
        return 5;
    case ZYDIS_REGISTER_ESI:
        is32 = true;
        return 6;
    case ZYDIS_REGISTER_EDI:
        is32 = true;
        return 7;
    case ZYDIS_REGISTER_R8D:
        is32 = true;
        return 8;
    case ZYDIS_REGISTER_R9D:
        is32 = true;
        return 9;
    case ZYDIS_REGISTER_R10D:
        is32 = true;
        return 10;
    case ZYDIS_REGISTER_R11D:
        is32 = true;
        return 11;
    case ZYDIS_REGISTER_R12D:
        is32 = true;
        return 12;
    case ZYDIS_REGISTER_R13D:
        is32 = true;
        return 13;
    case ZYDIS_REGISTER_R14D:
        is32 = true;
        return 14;
    case ZYDIS_REGISTER_R15D:
        is32 = true;
        return 15;
    default:
        return -1;
    }
}

// Maps strictly low-8-bit GPRs (AL..R15B, excluding AH/CH/DH/BH and SPL).
static int zyreg_to_low8_idx(ZydisRegister r) {
    switch (r) {
    case ZYDIS_REGISTER_AL:
        return 0;
    case ZYDIS_REGISTER_CL:
        return 1;
    case ZYDIS_REGISTER_DL:
        return 2;
    case ZYDIS_REGISTER_BL:
        return 3;
    case ZYDIS_REGISTER_BPL:
        return 5;
    case ZYDIS_REGISTER_SIL:
        return 6;
    case ZYDIS_REGISTER_DIL:
        return 7;
    case ZYDIS_REGISTER_R8B:
        return 8;
    case ZYDIS_REGISTER_R9B:
        return 9;
    case ZYDIS_REGISTER_R10B:
        return 10;
    case ZYDIS_REGISTER_R11B:
        return 11;
    case ZYDIS_REGISTER_R12B:
        return 12;
    case ZYDIS_REGISTER_R13B:
        return 13;
    case ZYDIS_REGISTER_R14B:
        return 14;
    case ZYDIS_REGISTER_R15B:
        return 15;
    default:
        return -1;
    }
}

// Maps 16-bit GPRs (AX..R15W, excluding SP).
static int zyreg_to_16_idx(ZydisRegister r) {
    switch (r) {
    case ZYDIS_REGISTER_AX:
        return 0;
    case ZYDIS_REGISTER_CX:
        return 1;
    case ZYDIS_REGISTER_DX:
        return 2;
    case ZYDIS_REGISTER_BX:
        return 3;
    case ZYDIS_REGISTER_BP:
        return 5;
    case ZYDIS_REGISTER_SI:
        return 6;
    case ZYDIS_REGISTER_DI:
        return 7;
    case ZYDIS_REGISTER_R8W:
        return 8;
    case ZYDIS_REGISTER_R9W:
        return 9;
    case ZYDIS_REGISTER_R10W:
        return 10;
    case ZYDIS_REGISTER_R11W:
        return 11;
    case ZYDIS_REGISTER_R12W:
        return 12;
    case ZYDIS_REGISTER_R13W:
        return 13;
    case ZYDIS_REGISTER_R14W:
        return 14;
    case ZYDIS_REGISTER_R15W:
        return 15;
    default:
        return -1;
    }
}

// Maps CMOVcc / SETcc mnemonics to x86 condition code 0..15.
static int mnemonic_to_cc(ZydisMnemonic mn, bool& is_cmov, bool& is_setcc) {
    is_cmov = false;
    is_setcc = false;
    switch (mn) {
    case ZYDIS_MNEMONIC_CMOVO:
        is_cmov = true;
        return 0;
    case ZYDIS_MNEMONIC_CMOVNO:
        is_cmov = true;
        return 1;
    case ZYDIS_MNEMONIC_CMOVB:
        is_cmov = true;
        return 2;
    case ZYDIS_MNEMONIC_CMOVNB:
        is_cmov = true;
        return 3;
    case ZYDIS_MNEMONIC_CMOVZ:
        is_cmov = true;
        return 4;
    case ZYDIS_MNEMONIC_CMOVNZ:
        is_cmov = true;
        return 5;
    case ZYDIS_MNEMONIC_CMOVBE:
        is_cmov = true;
        return 6;
    case ZYDIS_MNEMONIC_CMOVNBE:
        is_cmov = true;
        return 7;
    case ZYDIS_MNEMONIC_CMOVS:
        is_cmov = true;
        return 8;
    case ZYDIS_MNEMONIC_CMOVNS:
        is_cmov = true;
        return 9;
    case ZYDIS_MNEMONIC_CMOVP:
        is_cmov = true;
        return 10;
    case ZYDIS_MNEMONIC_CMOVNP:
        is_cmov = true;
        return 11;
    case ZYDIS_MNEMONIC_CMOVL:
        is_cmov = true;
        return 12;
    case ZYDIS_MNEMONIC_CMOVNL:
        is_cmov = true;
        return 13;
    case ZYDIS_MNEMONIC_CMOVLE:
        is_cmov = true;
        return 14;
    case ZYDIS_MNEMONIC_CMOVNLE:
        is_cmov = true;
        return 15;

    case ZYDIS_MNEMONIC_SETO:
        is_setcc = true;
        return 0;
    case ZYDIS_MNEMONIC_SETNO:
        is_setcc = true;
        return 1;
    case ZYDIS_MNEMONIC_SETB:
        is_setcc = true;
        return 2;
    case ZYDIS_MNEMONIC_SETNB:
        is_setcc = true;
        return 3;
    case ZYDIS_MNEMONIC_SETZ:
        is_setcc = true;
        return 4;
    case ZYDIS_MNEMONIC_SETNZ:
        is_setcc = true;
        return 5;
    case ZYDIS_MNEMONIC_SETBE:
        is_setcc = true;
        return 6;
    case ZYDIS_MNEMONIC_SETNBE:
        is_setcc = true;
        return 7;
    case ZYDIS_MNEMONIC_SETS:
        is_setcc = true;
        return 8;
    case ZYDIS_MNEMONIC_SETNS:
        is_setcc = true;
        return 9;
    case ZYDIS_MNEMONIC_SETP:
        is_setcc = true;
        return 10;
    case ZYDIS_MNEMONIC_SETNP:
        is_setcc = true;
        return 11;
    case ZYDIS_MNEMONIC_SETL:
        is_setcc = true;
        return 12;
    case ZYDIS_MNEMONIC_SETNL:
        is_setcc = true;
        return 13;
    case ZYDIS_MNEMONIC_SETLE:
        is_setcc = true;
        return 14;
    case ZYDIS_MNEMONIC_SETNLE:
        is_setcc = true;
        return 15;
    default:
        return -1;
    }
}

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

static uint32_t vm_modinv32(uint32_t m) {
    uint32_t inv = 1u;
    for (int i = 0; i < 5; ++i)
        inv *= (2u - m * inv);
    return inv;
}

static uint64_t vm_modinv64(uint64_t m) {
    uint64_t inv = 1ULL;
    for (int i = 0; i < 6; ++i)
        inv *= (2ULL - m * inv);
    return inv;
}

static void push_u32(vector<uint8_t>& bc, uint32_t v, const VmImmBlind& ib) {
    uint32_t ev = ib.encode(v);
    for (int i = 0; i < 4; ++i)
        bc.push_back((uint8_t)(ev >> (i * 8)));
}

static void push_u64(vector<uint8_t>& bc, uint64_t v, const VmImmBlind& ib) {
    uint64_t ev = ib.encode64(v);
    for (int i = 0; i < 8; ++i)
        bc.push_back((uint8_t)(ev >> (i * 8)));
}

static bool try_encode_superop(const obfuscator::instruction_t& i0, const obfuscator::instruction_t& i1,
                               const array<uint8_t, VM_OP_COUNT>& op_map, const array<uint8_t, 16>& reg_perm,
                               const VmImmBlind& ib, vector<uint8_t>& bc, array<bool, VM_OP_COUNT>& used_ops) {
    if (i0.is_first_instruction || i0.has_relative || i0.isjmpcall)
        return false;
    if (i1.is_first_instruction || i1.has_relative || i1.isjmpcall)
        return false;

    auto emit_op = [&](VmOpKind k) {
        bc.push_back(op_map[k]);
        used_ops[k] = true;
    };
    auto rp = [&](int logical_idx) -> uint8_t { return reg_perm[(size_t)logical_idx]; };

    const auto& z0 = *i0.zyinstr;
    const auto& z1 = *i1.zyinstr;
    const auto m0 = z0.info.mnemonic;
    const auto m1 = z1.info.mnemonic;

    // 1. CMP r, r2 ; SETcc dst8  |  TEST r, r2 ; SETcc dst8 (64-bit / 32-bit)
    if ((m0 == ZYDIS_MNEMONIC_CMP || m0 == ZYDIS_MNEMONIC_TEST) && z0.info.operand_count_visible == 2 &&
        z1.info.operand_count_visible == 1 && z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER && z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        bool is_cmov = false, is_setcc = false;
        int cc = mnemonic_to_cc(m1, is_cmov, is_setcc);
        if (is_setcc && cc >= 0) {
            bool d32 = false, s32 = false;
            int r1 = zyreg_to_vm_idx(z0.operands[0].reg.value, d32);
            int r2 = zyreg_to_vm_idx(z0.operands[1].reg.value, s32);
            int dst8 = zyreg_to_low8_idx(z1.operands[0].reg.value);
            if (r1 >= 0 && r1 != 4 && r2 >= 0 && r2 != 4 && d32 == s32 && dst8 >= 0) {
                if (m0 == ZYDIS_MNEMONIC_CMP) {
                    emit_op(d32 ? VM_SUP_CMP32_SETCC : VM_SUP_CMP64_SETCC);
                    bc.push_back(rp(r1));
                    bc.push_back(rp(r2));
                    bc.push_back(rp(dst8));
                    bc.push_back((uint8_t)cc);
                    return true;
                }
                if (d32) {
                    emit_op(VM_SUP_TEST32_SETCC);
                    bc.push_back(rp(r1));
                    bc.push_back(rp(r2));
                    bc.push_back(rp(dst8));
                    bc.push_back((uint8_t)cc);
                    return true;
                }
            }
        }
    }

    if (z0.info.operand_count_visible == 2 && z1.info.operand_count_visible == 2) {
        // 2a. MOV dst32, [base + disp32] ; CMP dst32, imm32 (32-bit)
        if (m0 == ZYDIS_MNEMONIC_MOV && m1 == ZYDIS_MNEMONIC_CMP &&
            z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z0.operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            z0.operands[1].size == 32 && z0.operands[1].mem.index == ZYDIS_REGISTER_NONE &&
            z0.operands[1].mem.segment != ZYDIS_REGISTER_FS && z0.operands[1].mem.segment != ZYDIS_REGISTER_GS &&
            z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            bool d32 = false, b32 = false, d1_32 = false;
            int dst = zyreg_to_vm_idx(z0.operands[0].reg.value, d32);
            int base = zyreg_to_vm_idx(z0.operands[1].mem.base, b32);
            int dst1 = zyreg_to_vm_idx(z1.operands[0].reg.value, d1_32);
            int64_t disp = z0.operands[1].mem.disp.has_displacement ? z0.operands[1].mem.disp.value : 0;
            int64_t imm =
                z1.operands[1].imm.is_signed ? z1.operands[1].imm.value.s : (int64_t)z1.operands[1].imm.value.u;
            if (d32 && !b32 && d1_32 && dst >= 0 && dst != 4 && dst == dst1 && base >= 0 && disp >= INT32_MIN &&
                disp <= INT32_MAX && !(base == 4 && disp < 0)) {
                emit_op(VM_SUP_LOAD32_CMP_RI32);
                bc.push_back(rp(dst));
                bc.push_back(rp(base));
                push_u32(bc, (uint32_t)(int32_t)disp, ib);
                push_u32(bc, (uint32_t)imm, ib);
                return true;
            }
        }

        // 2. MOV dst, [base + disp32] ; ADD dst, src (64-bit)
        if (m0 == ZYDIS_MNEMONIC_MOV && m1 == ZYDIS_MNEMONIC_ADD &&
            z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z0.operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
            z0.operands[1].size == 64 && z0.operands[1].mem.index == ZYDIS_REGISTER_NONE &&
            z0.operands[1].mem.segment != ZYDIS_REGISTER_FS && z0.operands[1].mem.segment != ZYDIS_REGISTER_GS &&
            z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z1.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            bool d32 = false, b32 = false, d1_32 = false, s32 = false;
            int dst = zyreg_to_vm_idx(z0.operands[0].reg.value, d32);
            int base = zyreg_to_vm_idx(z0.operands[1].mem.base, b32);
            int dst1 = zyreg_to_vm_idx(z1.operands[0].reg.value, d1_32);
            int src = zyreg_to_vm_idx(z1.operands[1].reg.value, s32);
            int64_t disp = z0.operands[1].mem.disp.has_displacement ? z0.operands[1].mem.disp.value : 0;
            if (!d32 && !b32 && !d1_32 && !s32 && dst >= 0 && dst != 4 && dst == dst1 && base >= 0 && src >= 0 &&
                src != 4 && disp >= INT32_MIN && disp <= INT32_MAX && !(base == 4 && disp < 0)) {
                emit_op(VM_SUP_LOAD64_ADD_R);
                bc.push_back(rp(dst));
                bc.push_back(rp(base));
                bc.push_back(rp(src));
                push_u32(bc, (uint32_t)(int32_t)disp, ib);
                return true;
            }
        }

        // 3a. MOV dst, src ; ADD dst, r2 (64-bit)
        if (m0 == ZYDIS_MNEMONIC_MOV && m1 == ZYDIS_MNEMONIC_ADD &&
            z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z1.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            bool d32 = false, s32 = false, d1_32 = false, r2_32 = false;
            int dst = zyreg_to_vm_idx(z0.operands[0].reg.value, d32);
            int src = zyreg_to_vm_idx(z0.operands[1].reg.value, s32);
            int dst1 = zyreg_to_vm_idx(z1.operands[0].reg.value, d1_32);
            int r2 = zyreg_to_vm_idx(z1.operands[1].reg.value, r2_32);
            if (!d32 && !s32 && !d1_32 && !r2_32 && dst >= 0 && dst != 4 && src >= 0 && src != 4 && r2 >= 0 &&
                r2 != 4 && dst == dst1) {
                emit_op(VM_SUP_MOV64_ADD_R);
                bc.push_back(rp(dst));
                bc.push_back(rp(src));
                bc.push_back(rp(r2));
                return true;
            }
        }

        // 3b. MOV dst, src ; SUB dst, imm32 (64-bit)
        if (m0 == ZYDIS_MNEMONIC_MOV && m1 == ZYDIS_MNEMONIC_SUB &&
            z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            bool d32 = false, s32 = false, d1_32 = false;
            int dst = zyreg_to_vm_idx(z0.operands[0].reg.value, d32);
            int src = zyreg_to_vm_idx(z0.operands[1].reg.value, s32);
            int dst1 = zyreg_to_vm_idx(z1.operands[0].reg.value, d1_32);
            int64_t imm =
                z1.operands[1].imm.is_signed ? z1.operands[1].imm.value.s : (int64_t)z1.operands[1].imm.value.u;
            if (!d32 && !s32 && !d1_32 && dst >= 0 && dst != 4 && src >= 0 && src != 4 && dst == dst1 &&
                imm >= INT32_MIN && imm <= INT32_MAX) {
                emit_op(VM_SUP_MOV64_SUB_RI32);
                bc.push_back(rp(dst));
                bc.push_back(rp(src));
                push_u32(bc, (uint32_t)(int32_t)imm, ib);
                return true;
            }
        }

        // 3c. MOV dst, src ; SHL dst, imm8 (64-bit)
        if (m0 == ZYDIS_MNEMONIC_MOV && m1 == ZYDIS_MNEMONIC_SHL &&
            z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            bool d32 = false, s32 = false, d1_32 = false;
            int dst = zyreg_to_vm_idx(z0.operands[0].reg.value, d32);
            int src = zyreg_to_vm_idx(z0.operands[1].reg.value, s32);
            int dst1 = zyreg_to_vm_idx(z1.operands[0].reg.value, d1_32);
            int64_t imm =
                z1.operands[1].imm.is_signed ? z1.operands[1].imm.value.s : (int64_t)z1.operands[1].imm.value.u;
            if (!d32 && !s32 && !d1_32 && dst >= 0 && dst != 4 && src >= 0 && src != 4 && dst == dst1) {
                emit_op(VM_SUP_MOV64_SHL_RI8);
                bc.push_back(rp(dst));
                bc.push_back(rp(src));
                bc.push_back((uint8_t)(imm & 0x3F));
                return true;
            }
        }

        // 3d. ADD dst32, src32 ; SHL dst32, imm8 (32-bit)
        if (m0 == ZYDIS_MNEMONIC_ADD && m1 == ZYDIS_MNEMONIC_SHL &&
            z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            bool d32 = false, s32 = false, d1_32 = false;
            int dst = zyreg_to_vm_idx(z0.operands[0].reg.value, d32);
            int src = zyreg_to_vm_idx(z0.operands[1].reg.value, s32);
            int dst1 = zyreg_to_vm_idx(z1.operands[0].reg.value, d1_32);
            int64_t imm =
                z1.operands[1].imm.is_signed ? z1.operands[1].imm.value.s : (int64_t)z1.operands[1].imm.value.u;
            if (d32 && s32 && d1_32 && dst >= 0 && dst != 4 && src >= 0 && src != 4 && dst == dst1) {
                emit_op(VM_SUP_ADD32_SHL_RI8);
                bc.push_back(rp(dst));
                bc.push_back(rp(src));
                bc.push_back((uint8_t)(imm & 0x1F));
                return true;
            }
        }

        // 3. MOV dst, src ; ADD/XOR/AND/SUB dst, imm32 (64-bit / 32-bit)
        if (m0 == ZYDIS_MNEMONIC_MOV &&
            (m1 == ZYDIS_MNEMONIC_ADD || m1 == ZYDIS_MNEMONIC_XOR || m1 == ZYDIS_MNEMONIC_AND ||
             m1 == ZYDIS_MNEMONIC_SUB) &&
            z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            bool d32 = false, s32 = false, d1_32 = false;
            int dst = zyreg_to_vm_idx(z0.operands[0].reg.value, d32);
            int src = zyreg_to_vm_idx(z0.operands[1].reg.value, s32);
            int dst1 = zyreg_to_vm_idx(z1.operands[0].reg.value, d1_32);
            int64_t imm =
                z1.operands[1].imm.is_signed ? z1.operands[1].imm.value.s : (int64_t)z1.operands[1].imm.value.u;
            if (dst >= 0 && dst != 4 && src >= 0 && src != 4 && dst == dst1 && d32 == s32 && d32 == d1_32 &&
                (d32 || (imm >= INT32_MIN && imm <= INT32_MAX))) {
                VmOpKind sk = VM_OP_COUNT;
                if (m1 == ZYDIS_MNEMONIC_ADD)
                    sk = d32 ? VM_SUP_MOV32_ADD_RI32 : VM_SUP_MOV64_ADD_RI32;
                else if (m1 == ZYDIS_MNEMONIC_XOR)
                    sk = d32 ? VM_SUP_MOV32_XOR_RI32 : VM_SUP_MOV64_XOR_RI32;
                else if (m1 == ZYDIS_MNEMONIC_AND && !d32)
                    sk = VM_SUP_MOV64_AND_RI32;
                else if (m1 == ZYDIS_MNEMONIC_SUB && d32)
                    sk = VM_SUP_MOV32_SUB_RI32;
                if (sk != VM_OP_COUNT) {
                    emit_op(sk);
                    bc.push_back(rp(dst));
                    bc.push_back(rp(src));
                    push_u32(bc, d32 ? (uint32_t)imm : (uint32_t)(int32_t)imm, ib);
                    return true;
                }
            }
        }

        // 3e. MOV dst64, src64 ; SUB dst64, rhs64
        if (m0 == ZYDIS_MNEMONIC_MOV && m1 == ZYDIS_MNEMONIC_SUB &&
            z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z1.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            bool d32 = false, s32 = false, d1_32 = false, r32 = false;
            int dst = zyreg_to_vm_idx(z0.operands[0].reg.value, d32);
            int src = zyreg_to_vm_idx(z0.operands[1].reg.value, s32);
            int dst1 = zyreg_to_vm_idx(z1.operands[0].reg.value, d1_32);
            int rhs = zyreg_to_vm_idx(z1.operands[1].reg.value, r32);
            if (!d32 && !s32 && !d1_32 && !r32 && dst >= 0 && dst != 4 && src >= 0 && src != 4 && rhs >= 0 &&
                rhs != 4 && dst == dst1) {
                emit_op(VM_SUP_MOV64_SUB_R);
                bc.push_back(rp(dst));
                bc.push_back(rp(src));
                bc.push_back(rp(rhs));
                return true;
            }
        }

        // 4. ADD dst, src ; SHL dst, imm8  |  XOR dst, src ; ROL dst, imm8 (64-bit)
        if (((m0 == ZYDIS_MNEMONIC_ADD && m1 == ZYDIS_MNEMONIC_SHL) ||
             (m0 == ZYDIS_MNEMONIC_XOR && m1 == ZYDIS_MNEMONIC_ROL)) &&
            z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            bool d32 = false, s32 = false, d1_32 = false;
            int dst = zyreg_to_vm_idx(z0.operands[0].reg.value, d32);
            int src = zyreg_to_vm_idx(z0.operands[1].reg.value, s32);
            int dst1 = zyreg_to_vm_idx(z1.operands[0].reg.value, d1_32);
            int64_t imm =
                z1.operands[1].imm.is_signed ? z1.operands[1].imm.value.s : (int64_t)z1.operands[1].imm.value.u;
            if (!d32 && !s32 && !d1_32 && dst >= 0 && dst != 4 && src >= 0 && src != 4 && dst == dst1) {
                emit_op(m0 == ZYDIS_MNEMONIC_ADD ? VM_SUP_ADD64_SHL_RI8 : VM_SUP_XOR64_ROL_RI8);
                bc.push_back(rp(dst));
                bc.push_back(rp(src));
                bc.push_back((uint8_t)(imm & 0x3F));
                return true;
            }
        }
    }

    // 5. INC dst ; CMP dst, imm32 (64-bit)
    if (m0 == ZYDIS_MNEMONIC_INC && m1 == ZYDIS_MNEMONIC_CMP && z0.info.operand_count_visible == 1 &&
        z1.info.operand_count_visible == 2 && z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        bool d32 = false, d1_32 = false;
        int dst = zyreg_to_vm_idx(z0.operands[0].reg.value, d32);
        int dst1 = zyreg_to_vm_idx(z1.operands[0].reg.value, d1_32);
        int64_t imm = z1.operands[1].imm.is_signed ? z1.operands[1].imm.value.s : (int64_t)z1.operands[1].imm.value.u;
        if (!d32 && !d1_32 && dst >= 0 && dst != 4 && dst == dst1 && imm >= INT32_MIN && imm <= INT32_MAX) {
            emit_op(VM_SUP_INC64_CMP_RI32);
            bc.push_back(rp(dst));
            push_u32(bc, (uint32_t)(int32_t)imm, ib);
            return true;
        }
    }

    return false;
}

static bool encode_vm_insn(const obfuscator::instruction_t& ins, const array<uint8_t, VM_OP_COUNT>& op_map,
                           const array<uint8_t, 16>& reg_perm, const VmImmBlind& ib, vector<uint8_t>& bc,
                           array<bool, VM_OP_COUNT>& used_ops) {
    auto emit_op = [&](VmOpKind k) {
        bc.push_back(op_map[k]);
        used_ops[k] = true;
    };
    auto rp = [&](int logical_idx) -> uint8_t { return reg_perm[(size_t)logical_idx]; };
    if (ins.is_first_instruction || ins.has_relative || ins.isjmpcall)
        return false;

    const auto& zy = *ins.zyinstr;
    auto mn = zy.info.mnemonic;
    if (mn == ZYDIS_MNEMONIC_NOP)
        return true;

    // 0-operand implicit instructions
    if (zy.info.operand_count_visible == 0) {
        if (mn == ZYDIS_MNEMONIC_CDQE) {
            emit_op(VM_CDQE);
            return true;
        }
        if (mn == ZYDIS_MNEMONIC_CQO) {
            emit_op(VM_CQO);
            return true;
        }
        return false;
    }

    // 1-operand instructions (SETcc r8, BSWAP, INC, DEC, NEG, NOT)
    if (zy.info.operand_count_visible == 1) {
        const auto& op0 = zy.operands[0];
        if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
            return false;

        bool is_cmov = false, is_setcc = false;
        int cc = mnemonic_to_cc(mn, is_cmov, is_setcc);
        if (is_setcc && cc >= 0) {
            int dst8 = zyreg_to_low8_idx(op0.reg.value);
            if (dst8 < 0)
                return false;
            emit_op(VM_SETCC_R8);
            bc.push_back(rp(dst8));
            bc.push_back((uint8_t)cc);
            return true;
        }

        bool is32 = false;
        int dst = zyreg_to_vm_idx(op0.reg.value, is32);
        if (dst < 0 || dst == 4)
            return false;

        if (mn == ZYDIS_MNEMONIC_BSWAP) {
            emit_op(is32 ? VM_BSWAP32 : VM_BSWAP64);
            bc.push_back(rp(dst));
            return true;
        }

        VmOpKind kind = VM_OP_COUNT;
        if (!is32) {
            if (mn == ZYDIS_MNEMONIC_INC)
                kind = VM_INC_R;
            else if (mn == ZYDIS_MNEMONIC_DEC)
                kind = VM_DEC_R;
            else if (mn == ZYDIS_MNEMONIC_NEG)
                kind = VM_NEG_R;
            else if (mn == ZYDIS_MNEMONIC_NOT)
                kind = VM_NOT_R;
            else
                return false;
        } else {
            if (mn == ZYDIS_MNEMONIC_INC)
                kind = VM_INC32_R;
            else if (mn == ZYDIS_MNEMONIC_DEC)
                kind = VM_DEC32_R;
            else if (mn == ZYDIS_MNEMONIC_NEG)
                kind = VM_NEG32_R;
            else if (mn == ZYDIS_MNEMONIC_NOT)
                kind = VM_NOT32_R;
            else
                return false;
        }
        emit_op(kind);
        bc.push_back(rp(dst));
        return true;
    }

    // 3-operand IMUL: imul dst, src, imm32
    if (zy.info.operand_count_visible == 3) {
        if (mn != ZYDIS_MNEMONIC_IMUL)
            return false;
        const auto& op0 = zy.operands[0];
        const auto& op1 = zy.operands[1];
        const auto& op2 = zy.operands[2];
        if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op1.type != ZYDIS_OPERAND_TYPE_REGISTER ||
            op2.type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
            return false;
        bool d32 = false, s32 = false;
        int dst = zyreg_to_vm_idx(op0.reg.value, d32);
        int src = zyreg_to_vm_idx(op1.reg.value, s32);
        if (dst < 0 || dst == 4 || src < 0 || src == 4 || d32 != s32)
            return false;
        int64_t imm = op2.imm.is_signed ? op2.imm.value.s : (int64_t)op2.imm.value.u;
        if (imm < INT32_MIN || imm > INT32_MAX)
            return false;
        emit_op(d32 ? VM_IMUL32_RRI32 : VM_IMUL_RRI32);
        bc.push_back(rp(dst));
        bc.push_back(rp(src));
        push_u32(bc, (uint32_t)(int32_t)imm, ib);
        return true;
    }

    if (zy.info.operand_count_visible != 2)
        return false;

    const auto& op0 = zy.operands[0];
    const auto& op1 = zy.operands[1];

    // Memory store: mov [base + disp32], reg (64/32/16/8-bit) or mov [base + disp32], imm32
    if (mn == ZYDIS_MNEMONIC_MOV && op0.type == ZYDIS_OPERAND_TYPE_MEMORY && op0.mem.segment != ZYDIS_REGISTER_FS &&
        op0.mem.segment != ZYDIS_REGISTER_GS && op0.mem.index == ZYDIS_REGISTER_NONE) {
        bool b32 = false;
        int base = zyreg_to_vm_idx(op0.mem.base, b32);
        if (base < 0 || b32)
            return false;
        int64_t disp = op0.mem.disp.has_displacement ? op0.mem.disp.value : 0;
        if (disp < INT32_MIN || disp > INT32_MAX)
            return false;
        if (base == 4 && disp < 0)
            return false;

        if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            int64_t imm = op1.imm.is_signed ? op1.imm.value.s : (int64_t)op1.imm.value.u;
            if (op0.size == 64 && imm >= INT32_MIN && imm <= INT32_MAX) {
                emit_op(VM_STORE64_MEM_I32);
                bc.push_back(rp(base));
                push_u32(bc, (uint32_t)(int32_t)disp, ib);
                push_u32(bc, (uint32_t)(int32_t)imm, ib);
                return true;
            }
            if (op0.size == 32) {
                emit_op(VM_STORE32_MEM_I32);
                bc.push_back(rp(base));
                push_u32(bc, (uint32_t)(int32_t)disp, ib);
                push_u32(bc, (uint32_t)imm, ib);
                return true;
            }
            return false;
        }

        if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            if (op0.size == 16) {
                int s16 = zyreg_to_16_idx(op1.reg.value);
                if (s16 < 0)
                    return false;
                emit_op(VM_STORE16);
                bc.push_back(rp(base));
                bc.push_back(rp(s16));
                push_u32(bc, (uint32_t)(int32_t)disp, ib);
                return true;
            }
            if (op0.size == 8) {
                int s8 = zyreg_to_low8_idx(op1.reg.value);
                if (s8 < 0)
                    return false;
                emit_op(VM_STORE8);
                bc.push_back(rp(base));
                bc.push_back(rp(s8));
                push_u32(bc, (uint32_t)(int32_t)disp, ib);
                return true;
            }
            bool s32 = false;
            int src = zyreg_to_vm_idx(op1.reg.value, s32);
            if (src < 0 || src == 4)
                return false;
            if (op0.size == 64 && !s32) {
                emit_op(VM_STORE64);
                bc.push_back(rp(base));
                bc.push_back(rp(src));
                push_u32(bc, (uint32_t)(int32_t)disp, ib);
                return true;
            }
            if (op0.size == 32 && s32) {
                emit_op(VM_STORE32);
                bc.push_back(rp(base));
                bc.push_back(rp(src));
                push_u32(bc, (uint32_t)(int32_t)disp, ib);
                return true;
            }
        }
        return false;
    }

    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    bool d32 = false;
    int dst = zyreg_to_vm_idx(op0.reg.value, d32);
    if (dst < 0 || dst == 4)
        return false;

    // Memory load or LEA
    if (op1.type == ZYDIS_OPERAND_TYPE_MEMORY && op1.mem.segment != ZYDIS_REGISTER_FS &&
        op1.mem.segment != ZYDIS_REGISTER_GS) {
        bool b32 = false;
        int base = zyreg_to_vm_idx(op1.mem.base, b32);
        if (base < 0 || b32)
            return false;
        int64_t disp = op1.mem.disp.has_displacement ? op1.mem.disp.value : 0;
        if (disp < INT32_MIN || disp > INT32_MAX)
            return false;

        if (mn == ZYDIS_MNEMONIC_LEA && !d32) {
            if (op1.mem.index == ZYDIS_REGISTER_NONE) {
                emit_op(VM_LEA_DISP);
                bc.push_back(rp(dst));
                bc.push_back(rp(base));
                push_u32(bc, (uint32_t)(int32_t)disp, ib);
                return true;
            }
            bool i32 = false;
            int idx = zyreg_to_vm_idx(op1.mem.index, i32);
            if (idx >= 0 && !i32 &&
                (op1.mem.scale == 1 || op1.mem.scale == 2 || op1.mem.scale == 4 || op1.mem.scale == 8)) {
                uint8_t sc_shift = (op1.mem.scale == 1) ? 0 : (op1.mem.scale == 2) ? 1 : (op1.mem.scale == 4) ? 2 : 3;
                emit_op(VM_LEA_SIB);
                bc.push_back(rp(dst));
                bc.push_back(rp(base));
                bc.push_back(rp(idx));
                bc.push_back(sc_shift);
                push_u32(bc, (uint32_t)(int32_t)disp, ib);
                return true;
            }
            return false;
        }

        // SIB-indexed 64/32-bit loads (non-RSP base to avoid unexpected stack aliasing)
        if (mn == ZYDIS_MNEMONIC_MOV && op1.mem.index != ZYDIS_REGISTER_NONE && base != 4) {
            bool i32 = false;
            int idx = zyreg_to_vm_idx(op1.mem.index, i32);
            if (idx >= 0 && !i32 &&
                (op1.mem.scale == 1 || op1.mem.scale == 2 || op1.mem.scale == 4 || op1.mem.scale == 8)) {
                uint8_t sc_shift = (op1.mem.scale == 1) ? 0 : (op1.mem.scale == 2) ? 1 : (op1.mem.scale == 4) ? 2 : 3;
                if (op1.size == 64 && !d32) {
                    emit_op(VM_LOAD64_SIB);
                    bc.push_back(rp(dst));
                    bc.push_back(rp(base));
                    bc.push_back(rp(idx));
                    bc.push_back(sc_shift);
                    push_u32(bc, (uint32_t)(int32_t)disp, ib);
                    return true;
                }
                if (op1.size == 32 && d32) {
                    emit_op(VM_LOAD32_SIB);
                    bc.push_back(rp(dst));
                    bc.push_back(rp(base));
                    bc.push_back(rp(idx));
                    bc.push_back(sc_shift);
                    push_u32(bc, (uint32_t)(int32_t)disp, ib);
                    return true;
                }
            }
            return false;
        }

        if (op1.mem.index == ZYDIS_REGISTER_NONE && !(base == 4 && disp < 0)) {
            if (mn == ZYDIS_MNEMONIC_MOV) {
                if (op1.size == 64 && !d32) {
                    emit_op(VM_LOAD64);
                    bc.push_back(rp(dst));
                    bc.push_back(rp(base));
                    push_u32(bc, (uint32_t)(int32_t)disp, ib);
                    return true;
                }
                if (op1.size == 32 && d32) {
                    emit_op(VM_LOAD32);
                    bc.push_back(rp(dst));
                    bc.push_back(rp(base));
                    push_u32(bc, (uint32_t)(int32_t)disp, ib);
                    return true;
                }
            }
            if (mn == ZYDIS_MNEMONIC_MOVZX) {
                if (op1.size == 8) {
                    emit_op(VM_LOAD8_ZX);
                    bc.push_back(rp(dst));
                    bc.push_back(rp(base));
                    push_u32(bc, (uint32_t)(int32_t)disp, ib);
                    return true;
                }
                if (op1.size == 16) {
                    emit_op(VM_LOAD16_ZX);
                    bc.push_back(rp(dst));
                    bc.push_back(rp(base));
                    push_u32(bc, (uint32_t)(int32_t)disp, ib);
                    return true;
                }
            }
            if (mn == ZYDIS_MNEMONIC_MOVSX) {
                if (op1.size == 8) {
                    emit_op(d32 ? VM_LOAD8_SX32 : VM_LOAD8_SX64);
                    bc.push_back(rp(dst));
                    bc.push_back(rp(base));
                    push_u32(bc, (uint32_t)(int32_t)disp, ib);
                    return true;
                }
                if (op1.size == 16) {
                    emit_op(d32 ? VM_LOAD16_SX32 : VM_LOAD16_SX64);
                    bc.push_back(rp(dst));
                    bc.push_back(rp(base));
                    push_u32(bc, (uint32_t)(int32_t)disp, ib);
                    return true;
                }
            }
            if (mn == ZYDIS_MNEMONIC_MOVSXD && !d32 && op1.size == 32) {
                emit_op(VM_LOAD32_SX64);
                bc.push_back(rp(dst));
                bc.push_back(rp(base));
                push_u32(bc, (uint32_t)(int32_t)disp, ib);
                return true;
            }
        }
        return false;
    }

    // Register-register operations (including MOVZX, MOVSX, MOVSXD, CL shifts/rotates, CMOVcc)
    if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        // Variable shift / rotate by CL
        if (op1.reg.value == ZYDIS_REGISTER_CL) {
            VmOpKind sk = VM_OP_COUNT;
            if (!d32) {
                if (mn == ZYDIS_MNEMONIC_SHL)
                    sk = VM_SHL_CL;
                else if (mn == ZYDIS_MNEMONIC_SHR)
                    sk = VM_SHR_CL;
                else if (mn == ZYDIS_MNEMONIC_SAR)
                    sk = VM_SAR_CL;
                else if (mn == ZYDIS_MNEMONIC_ROL)
                    sk = VM_ROL_CL;
                else if (mn == ZYDIS_MNEMONIC_ROR)
                    sk = VM_ROR_CL;
            } else {
                if (mn == ZYDIS_MNEMONIC_SHL)
                    sk = VM_SHL32_CL;
                else if (mn == ZYDIS_MNEMONIC_SHR)
                    sk = VM_SHR32_CL;
                else if (mn == ZYDIS_MNEMONIC_SAR)
                    sk = VM_SAR32_CL;
                else if (mn == ZYDIS_MNEMONIC_ROL)
                    sk = VM_ROL32_CL;
                else if (mn == ZYDIS_MNEMONIC_ROR)
                    sk = VM_ROR32_CL;
            }
            if (sk != VM_OP_COUNT) {
                emit_op(sk);
                bc.push_back(rp(dst));
                return true;
            }
        }

        // Zero / sign extension from 8-bit or 16-bit GPR
        if (mn == ZYDIS_MNEMONIC_MOVZX || mn == ZYDIS_MNEMONIC_MOVSX) {
            int s8 = zyreg_to_low8_idx(op1.reg.value);
            if (s8 >= 0) {
                VmOpKind zk = (mn == ZYDIS_MNEMONIC_MOVZX) ? VM_MOVZX_R8 : (d32 ? VM_MOVSX32_R8 : VM_MOVSX64_R8);
                emit_op(zk);
                bc.push_back(rp(dst));
                bc.push_back(rp(s8));
                return true;
            }
            int s16 = zyreg_to_16_idx(op1.reg.value);
            if (s16 >= 0) {
                VmOpKind zk = (mn == ZYDIS_MNEMONIC_MOVZX) ? VM_MOVZX_R16 : (d32 ? VM_MOVSX32_R16 : VM_MOVSX64_R16);
                emit_op(zk);
                bc.push_back(rp(dst));
                bc.push_back(rp(s16));
                return true;
            }
            return false;
        }

        bool s32 = false;
        int src = zyreg_to_vm_idx(op1.reg.value, s32);
        if (src < 0 || src == 4)
            return false;

        if (!d32 && s32 && mn == ZYDIS_MNEMONIC_MOVSXD) {
            emit_op(VM_MOVSXD_RR);
            bc.push_back(rp(dst));
            bc.push_back(rp(src));
            return true;
        }

        if (d32 != s32)
            return false;

        bool is_cmov = false, is_setcc = false;
        int cc = mnemonic_to_cc(mn, is_cmov, is_setcc);
        if (is_cmov && cc >= 0) {
            emit_op(d32 ? VM_CMOVCC32_RR : VM_CMOVCC64_RR);
            bc.push_back(rp(dst));
            bc.push_back(rp(src));
            bc.push_back((uint8_t)cc);
            return true;
        }

        VmOpKind kind = VM_OP_COUNT;
        if (!d32) {
            if (mn == ZYDIS_MNEMONIC_MOV)
                kind = VM_MOV_RR;
            else if (mn == ZYDIS_MNEMONIC_ADD)
                kind = VM_ADD_RR;
            else if (mn == ZYDIS_MNEMONIC_ADC)
                kind = VM_ADC_RR;
            else if (mn == ZYDIS_MNEMONIC_SUB)
                kind = VM_SUB_RR;
            else if (mn == ZYDIS_MNEMONIC_SBB)
                kind = VM_SBB_RR;
            else if (mn == ZYDIS_MNEMONIC_XOR)
                kind = VM_XOR_RR;
            else if (mn == ZYDIS_MNEMONIC_AND)
                kind = VM_AND_RR;
            else if (mn == ZYDIS_MNEMONIC_OR)
                kind = VM_OR_RR;
            else if (mn == ZYDIS_MNEMONIC_IMUL)
                kind = VM_IMUL_RR;
            else if (mn == ZYDIS_MNEMONIC_CMP)
                kind = VM_CMP64_RR;
            else if (mn == ZYDIS_MNEMONIC_TEST)
                kind = VM_TEST64_RR;
            else if (mn == ZYDIS_MNEMONIC_XCHG)
                kind = VM_XCHG_RR;
            else if (mn == ZYDIS_MNEMONIC_BSF)
                kind = VM_BSF64_RR;
            else if (mn == ZYDIS_MNEMONIC_BSR)
                kind = VM_BSR64_RR;
            else
                return false;
        } else {
            if (mn == ZYDIS_MNEMONIC_MOV)
                kind = VM_MOV32_RR;
            else if (mn == ZYDIS_MNEMONIC_ADD)
                kind = VM_ADD32_RR;
            else if (mn == ZYDIS_MNEMONIC_ADC)
                kind = VM_ADC32_RR;
            else if (mn == ZYDIS_MNEMONIC_SUB)
                kind = VM_SUB32_RR;
            else if (mn == ZYDIS_MNEMONIC_SBB)
                kind = VM_SBB32_RR;
            else if (mn == ZYDIS_MNEMONIC_XOR)
                kind = VM_XOR32_RR;
            else if (mn == ZYDIS_MNEMONIC_AND)
                kind = VM_AND32_RR;
            else if (mn == ZYDIS_MNEMONIC_OR)
                kind = VM_OR32_RR;
            else if (mn == ZYDIS_MNEMONIC_IMUL)
                kind = VM_IMUL32_RR;
            else if (mn == ZYDIS_MNEMONIC_CMP)
                kind = VM_CMP32_RR;
            else if (mn == ZYDIS_MNEMONIC_TEST)
                kind = VM_TEST32_RR;
            else if (mn == ZYDIS_MNEMONIC_XCHG)
                kind = VM_XCHG32_RR;
            else if (mn == ZYDIS_MNEMONIC_BSF)
                kind = VM_BSF32_RR;
            else if (mn == ZYDIS_MNEMONIC_BSR)
                kind = VM_BSR32_RR;
            else
                return false;
        }
        emit_op(kind);
        bc.push_back(rp(dst));
        bc.push_back(rp(src));
        return true;
    }

    // Register-immediate operations (64-bit & 32-bit)
    if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        int64_t imm = op1.imm.is_signed ? op1.imm.value.s : (int64_t)op1.imm.value.u;

        if (mn == ZYDIS_MNEMONIC_MOV) {
            if (!d32) {
                emit_op(VM_MOV_RI64);
                bc.push_back(rp(dst));
                push_u64(bc, (uint64_t)imm, ib);
                return true;
            }
            emit_op(VM_MOV32_RI32);
            bc.push_back(rp(dst));
            push_u32(bc, (uint32_t)imm, ib);
            return true;
        }

        if (mn == ZYDIS_MNEMONIC_BT || mn == ZYDIS_MNEMONIC_BTS || mn == ZYDIS_MNEMONIC_BTR ||
            mn == ZYDIS_MNEMONIC_BTC) {
            uint8_t bit_idx = (uint8_t)(imm & (d32 ? 0x1F : 0x3F));
            VmOpKind bk = VM_OP_COUNT;
            if (!d32) {
                if (mn == ZYDIS_MNEMONIC_BT)
                    bk = VM_BT64_RI8;
                else if (mn == ZYDIS_MNEMONIC_BTS)
                    bk = VM_BTS64_RI8;
                else if (mn == ZYDIS_MNEMONIC_BTR)
                    bk = VM_BTR64_RI8;
                else
                    bk = VM_BTC64_RI8;
            } else {
                if (mn == ZYDIS_MNEMONIC_BT)
                    bk = VM_BT32_RI8;
                else if (mn == ZYDIS_MNEMONIC_BTS)
                    bk = VM_BTS32_RI8;
                else if (mn == ZYDIS_MNEMONIC_BTR)
                    bk = VM_BTR32_RI8;
                else
                    bk = VM_BTC32_RI8;
            }
            emit_op(bk);
            bc.push_back(rp(dst));
            bc.push_back(bit_idx);
            return true;
        }

        if (mn == ZYDIS_MNEMONIC_SHL || mn == ZYDIS_MNEMONIC_SHR || mn == ZYDIS_MNEMONIC_SAR ||
            mn == ZYDIS_MNEMONIC_ROL || mn == ZYDIS_MNEMONIC_ROR) {
            uint8_t sh = (uint8_t)(imm & (d32 ? 0x1F : 0x3F));
            VmOpKind kind = VM_OP_COUNT;
            if (!d32) {
                if (mn == ZYDIS_MNEMONIC_SHL)
                    kind = VM_SHL_RI8;
                else if (mn == ZYDIS_MNEMONIC_SHR)
                    kind = VM_SHR_RI8;
                else if (mn == ZYDIS_MNEMONIC_SAR)
                    kind = VM_SAR_RI8;
                else if (mn == ZYDIS_MNEMONIC_ROL)
                    kind = VM_ROL_RI8;
                else
                    kind = VM_ROR_RI8;
            } else {
                if (mn == ZYDIS_MNEMONIC_SHL)
                    kind = VM_SHL32_RI8;
                else if (mn == ZYDIS_MNEMONIC_SHR)
                    kind = VM_SHR32_RI8;
                else if (mn == ZYDIS_MNEMONIC_SAR)
                    kind = VM_SAR32_RI8;
                else if (mn == ZYDIS_MNEMONIC_ROL)
                    kind = VM_ROL32_RI8;
                else
                    kind = VM_ROR32_RI8;
            }
            emit_op(kind);
            bc.push_back(rp(dst));
            bc.push_back(sh);
            return true;
        }

        if (!d32 && imm >= INT32_MIN && imm <= INT32_MAX) {
            VmOpKind kind = VM_OP_COUNT;
            if (mn == ZYDIS_MNEMONIC_ADD)
                kind = VM_ADD_RI32;
            else if (mn == ZYDIS_MNEMONIC_SUB)
                kind = VM_SUB_RI32;
            else if (mn == ZYDIS_MNEMONIC_XOR)
                kind = VM_XOR_RI32;
            else if (mn == ZYDIS_MNEMONIC_AND)
                kind = VM_AND_RI32;
            else if (mn == ZYDIS_MNEMONIC_OR)
                kind = VM_OR_RI32;
            else if (mn == ZYDIS_MNEMONIC_CMP)
                kind = VM_CMP64_RI32;
            else if (mn == ZYDIS_MNEMONIC_TEST)
                kind = VM_TEST64_RI32;
            else
                return false;
            emit_op(kind);
            bc.push_back(rp(dst));
            push_u32(bc, (uint32_t)(int32_t)imm, ib);
            return true;
        }

        if (d32) {
            VmOpKind kind = VM_OP_COUNT;
            if (mn == ZYDIS_MNEMONIC_ADD)
                kind = VM_ADD32_RI32;
            else if (mn == ZYDIS_MNEMONIC_SUB)
                kind = VM_SUB32_RI32;
            else if (mn == ZYDIS_MNEMONIC_XOR)
                kind = VM_XOR32_RI32;
            else if (mn == ZYDIS_MNEMONIC_AND)
                kind = VM_AND32_RI32;
            else if (mn == ZYDIS_MNEMONIC_OR)
                kind = VM_OR32_RI32;
            else if (mn == ZYDIS_MNEMONIC_CMP)
                kind = VM_CMP32_RI32;
            else if (mn == ZYDIS_MNEMONIC_TEST)
                kind = VM_TEST32_RI32;
            else
                return false;
            emit_op(kind);
            bc.push_back(rp(dst));
            push_u32(bc, (uint32_t)imm, ib);
            return true;
        }
    }

    return false;
}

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

static uint32_t vm_rotl32(uint32_t x, uint8_t r) {
    return (r == 0u) ? x : ((x << r) | (x >> (32u - r)));
}

static void init_vm_site_keys(VmSite& s, Ent8FastRng& rng) {
    array<uint8_t, 256> pool{};
    iota(pool.begin(), pool.end(), 0);
    shuffle(pool.begin(), pool.end(), rng);
    for (size_t i = 0; i < VM_OP_COUNT; ++i)
        s.op_map[i] = pool[i];

    iota(s.reg_perm.begin(), s.reg_perm.end(), 0);
    shuffle(s.reg_perm.begin(), s.reg_perm.end(), rng);

    s.imm_blind.k1 = rng();
    if (s.imm_blind.k1 == 0u)
        s.imm_blind.k1 = 0xA5C35A3Cu;
    s.imm_blind.k2 = rng();
    if (s.imm_blind.k2 == 0u)
        s.imm_blind.k2 = 0x3C5AA5C3u;
    s.imm_blind.mul = rng() | 1u;
    if (s.imm_blind.mul == 1u)
        s.imm_blind.mul = 0x9E3779B1u;
    s.imm_blind.mul_inv = vm_modinv32(s.imm_blind.mul);
    s.imm_blind.rot = (uint8_t)(1u + (rng() % 31u));
    s.imm_blind.k1_64 = ((uint64_t)rng() << 32) | (uint64_t)(rng() | 1u);
    s.imm_blind.k2_64 = ((uint64_t)rng() << 32) | (uint64_t)(rng() | 1u);
    s.imm_blind.mul64 = (((uint64_t)rng() << 32) | (uint64_t)rng()) | 1ULL;
    if (s.imm_blind.mul64 == 1ULL)
        s.imm_blind.mul64 = 0xBF58476D1CE4E5B9ULL;
    s.imm_blind.mul64_inv = vm_modinv64(s.imm_blind.mul64);
    s.imm_blind.rot64 = (uint8_t)(1u + (rng() % 63u));

    s.stream_mode = (uint8_t)(rng() % 6u);
    s.key0 = (uint8_t)((rng() & 0xFFu) | 1u);
    s.key32 = rng() | 0x01010101u;
    s.step_mul32 = rng() | 1u;
    if (s.step_mul32 == 1u)
        s.step_mul32 = 0x9E3779B1u;
    s.step_add32 = rng() | 1u;
    s.rot32 = (uint8_t)(1u + (rng() % 31u));
    s.salt = (uint8_t)((rng() & 0xFFu) | 0x13u);
    s.mul = (uint8_t)((rng() & 0xFFu) | 1u);
    if (s.mul == 1u)
        s.mul = 0xB5u;
    s.mul_inv = 1u;
    for (int i = 0; i < 4; ++i)
        s.mul_inv = (uint8_t)(s.mul_inv * (uint8_t)(2u - s.mul * s.mul_inv));
    s.step_xor = (uint8_t)(((rng() & 0xFEu) | 1u) ^ 0x5Au);
    s.rot_r = (uint8_t)(1u + (rng() % 7u));
    s.ratchet_rot = (uint8_t)(1u + (rng() % 7u));
    s.ratchet_xor = (uint8_t)((rng() & 0xFEu) | 1u);
    s.nop_junk_mul = (uint32_t)(rng() | 0x01000001u);
    s.dispatch_mode = (uint8_t)(rng() % 6u);
    s.disp_mask = (s.dispatch_mode == 0u) ? 0u : (uint8_t)((rng() & 0xFEu) | 1u);
    s.disp_mul = (s.dispatch_mode >= 3u) ? (uint8_t)((rng() & 0xFEu) | 1u) : 1u;
    if (s.dispatch_mode >= 3u && s.disp_mul == 1u)
        s.disp_mul = 0xB3u;
    s.disp_rot = (s.dispatch_mode >= 4u) ? (uint8_t)(1u + (rng() % 7u)) : 0u;
    s.disp_mask2 = (s.dispatch_mode >= 4u) ? (uint8_t)((rng() & 0xFEu) | 1u) : 0u;
    s.disp_tbl_xor = (s.dispatch_mode == 5u) ? (uint8_t)((rng() & 0x7Fu) | 1u) : 0u;
    s.opaque_variant = (uint8_t)(rng() % 8u);
    s.opaque_mul = rng() | 1u;
    if (s.opaque_mul == 1u)
        s.opaque_mul = 0x85EBCA6Bu;
    s.opaque_mul_inv = vm_modinv32(s.opaque_mul);
    s.xfer_mask = ((uint64_t)rng() << 32) | (uint64_t)(rng() | 1u);
    s.vreg_mask = ((uint64_t)rng() << 32) | (uint64_t)(rng() | 1u);
    s.vreg_stride = (((uint64_t)rng() << 32) | (uint64_t)rng()) | 1ULL;
    if (s.vreg_stride == 1ULL)
        s.vreg_stride = 0x9E3779B97F4A7C15ULL;
}

static bool encode_vm_slice(const vector<obfuscator::instruction_t>& insns, size_t lo, size_t hi, VmSite& s,
                            Ent8FastRng& rng) {
    for (size_t idx = lo; idx < hi && s.plain_bc.size() < 440;) {
        if ((rng() % 4u) == 0u && s.plain_bc.size() < 420u) {
            const uint8_t skip_n = (uint8_t)(2u + (rng() % 4u));
            s.plain_bc.push_back(s.op_map[VM_SKIP_FWD]);
            s.plain_bc.push_back(skip_n);
            for (uint8_t k = 0; k < skip_n; ++k)
                s.plain_bc.push_back((uint8_t)(rng() & 0xFFu));
            s.used_ops[VM_SKIP_FWD] = true;
        }
        bool fused = false;
        if (idx + 1 < hi) {
            if (try_encode_superop(insns[idx], insns[idx + 1], s.op_map, s.reg_perm, s.imm_blind, s.plain_bc,
                                   s.used_ops)) {
                idx += 2;
                fused = true;
            }
        }
        if (!fused) {
            if (!encode_vm_insn(insns[idx], s.op_map, s.reg_perm, s.imm_blind, s.plain_bc, s.used_ops))
                return false;
            ++idx;
        }
        uint32_t roll = rng() % 6u;
        if (roll == 2u) {
            s.plain_bc.push_back(s.op_map[VM_OPAQUE_GUARD]);
            s.used_ops[VM_OPAQUE_GUARD] = true;
        } else if (roll == 0u) {
            uint8_t delta = (uint8_t)((rng() & 0xFEu) | 1u);
            s.plain_bc.push_back(s.op_map[VM_KEY_RATCHET]);
            s.used_ops[VM_KEY_RATCHET] = true;
            s.plain_bc.push_back(delta);
            s.ratchet_points.push_back({s.plain_bc.size() - 1, delta});
        } else if (roll == 1u) {
            s.plain_bc.push_back(s.op_map[VM_NOP_JUNK]);
            s.used_ops[VM_NOP_JUNK] = true;
            s.plain_bc.push_back((uint8_t)(rng() & 0xFFu));
        }
    }
    return true;
}

static void finalize_vm_site(VmSite& s, Ent8FastRng& rng) {
    if (!s.is_multiblock)
        s.plain_bc.push_back(s.op_map[VM_HALT]);
    // Patch multi-block jump target offsets into plain_bc before encrypting.
    for (const auto& jp : s.jmp_patches) {
        if (jp.target_blk >= s.block_bc_offs.size() || jp.off_pos + 2u > s.plain_bc.size())
            continue;
        const uint16_t raw_off = (uint16_t)s.block_bc_offs[jp.target_blk];
        const uint16_t blinded = (uint16_t)(raw_off ^ (uint16_t)(s.imm_blind.k1 & 0xFFFFu));
        s.plain_bc[jp.off_pos] = (uint8_t)(blinded & 0xFFu);
        s.plain_bc[jp.off_pos + 1u] = (uint8_t)((blinded >> 8) & 0xFFu);
    }
    static const VmOpKind kCompactDecoys[] = {VM_ADD_RR,     VM_SUB_RR,  VM_XOR_RR,   VM_AND_RR,    VM_OR_RR,
                                              VM_SHL_RI8,    VM_ROR_RI8, VM_CMP64_RR, VM_TEST64_RR, VM_LEA_DISP,
                                              VM_INC_R,      VM_NEG_R,   VM_BSWAP64,  VM_NOP_JUNK,  VM_KEY_RATCHET,
                                              VM_LOAD8_SX64, VM_STORE8,  VM_ROL_CL};
    for (int dc = 0; dc < 3; ++dc)
        s.used_ops[kCompactDecoys[rng() % ARRAY_SIZE(kCompactDecoys)]] = true;

    uint8_t key = s.key0;
    uint32_t state32 = s.key32;
    size_t rp_cursor = 0;
    size_t br_cursor = 0;
    s.enc_bc.resize(s.plain_bc.size());
    for (size_t i = 0; i < s.plain_bc.size(); ++i) {
        if (br_cursor < s.block_resets.size() && s.block_resets[br_cursor].bc_off == i) {
            if (s.stream_mode < 4u)
                key = (uint8_t)(s.block_resets[br_cursor].seed & 0xFFu);
            else
                state32 = s.block_resets[br_cursor].seed;
            ++br_cursor;
        }
        if (s.stream_mode == 0u) {
            uint8_t v = (uint8_t)(((uint8_t)(s.plain_bc[i] + s.salt)) ^ key);
            s.enc_bc[i] = (uint8_t)(v * s.mul);
            key = (uint8_t)(((key << s.rot_r) | (key >> (8u - s.rot_r))) ^ s.step_xor);
        } else if (s.stream_mode == 1u) {
            uint8_t v = (uint8_t)((uint8_t)(s.plain_bc[i] ^ key) * s.mul);
            s.enc_bc[i] = (uint8_t)(v + s.salt);
            key = (uint8_t)(((key << s.rot_r) | (key >> (8u - s.rot_r))) ^ s.step_xor);
        } else if (s.stream_mode == 2u) {
            uint8_t v = (uint8_t)((uint8_t)(s.plain_bc[i] * s.mul) + key);
            uint8_t c = (uint8_t)(((v << s.rot_r) | (v >> (8u - s.rot_r))) ^ s.salt);
            s.enc_bc[i] = c;
            key = (uint8_t)((uint8_t)((uint8_t)(key + c) * s.mul) ^ s.step_xor);
        } else if (s.stream_mode == 3u) {
            uint8_t p = s.plain_bc[i];
            uint8_t v = (uint8_t)((uint8_t)(p + s.salt) ^ key);
            uint8_t c = (uint8_t)(v * s.mul);
            c = (uint8_t)((c << s.rot_r) | (c >> (8u - s.rot_r)));
            s.enc_bc[i] = c;
            key = (uint8_t)((uint8_t)((uint8_t)(key + p) * s.mul) ^ s.step_xor);
        } else if (s.stream_mode == 4u) {
            uint8_t ks = (uint8_t)((state32 >> 16) ^ state32);
            uint8_t v = (uint8_t)((uint8_t)(s.plain_bc[i] + s.salt) ^ ks);
            s.enc_bc[i] = (uint8_t)(v * s.mul);
            state32 = vm_rotl32(state32 * s.step_mul32 + s.step_add32, s.rot32);
        } else {
            uint8_t p = s.plain_bc[i];
            uint8_t ks = (uint8_t)((state32 >> 8) ^ (state32 >> 24));
            uint8_t v = (uint8_t)((uint8_t)(p ^ ks) + s.salt);
            uint8_t c = (uint8_t)((v << s.rot_r) | (v >> (8u - s.rot_r)));
            s.enc_bc[i] = c;
            state32 = vm_rotl32(state32 ^ ((uint32_t)c * s.step_mul32), s.rot32) + s.step_add32;
        }
        if (rp_cursor < s.ratchet_points.size() && s.ratchet_points[rp_cursor].first == i) {
            const uint8_t d = s.ratchet_points[rp_cursor].second;
            if (s.stream_mode < 4u) {
                uint8_t st = (uint8_t)(key + d);
                key = (uint8_t)(((st << s.ratchet_rot) | (st >> (8u - s.ratchet_rot))) ^ s.ratchet_xor);
            } else {
                uint32_t st = state32 ^ ((uint32_t)d * 0x01010101u + s.step_add32);
                state32 = (vm_rotl32(st, s.ratchet_rot) * s.step_mul32) ^ (uint32_t)s.ratchet_xor;
            }
            ++rp_cursor;
        }
    }
}

static vector<uint8_t> make_vm_desync_gadget(Ent8FastRng& rng, bool unreachable_sp) {
    static const pair<uint8_t, uint8_t> kPairs[] = {{0x74, 0x75}, {0x72, 0x73}, {0x70, 0x71}, {0x78, 0x79},
                                                    {0x7A, 0x7B}, {0x7C, 0x7D}, {0x7E, 0x7F}};
    if (unreachable_sp) {
        if ((rng() & 1u) == 0u)
            return {0x48, 0x81, 0xEC, 0x18, 0x3F, 0x00, 0x00, 0xE8};
        return {0x48, 0x83, 0xC4, 0x48, 0x5D, 0xC3, 0x68, 0xCC};
    }
    static const uint8_t kRogues[][2] = {{0xE8, 0x00}, {0xE9, 0x01}, {0x48, 0xB8}, {0x0F, 0x84},
                                         {0x0F, 0x85}, {0xFF, 0x25}, {0xFF, 0x15}, {0x81, 0xEC}};
    auto [c1, c2] = kPairs[rng() % 7u];
    const auto& r = kRogues[rng() % 8u];
    return {c1, 0x04, c2, 0x02, r[0], r[1]};
}

static void emit_vm_core(VmSite& site, VmSite* nested_inner, bool seal_bind, bool anti_dbg, x86::Assembler& a,
                         asmjit::CodeHolder& ch, asmjit::Label loop_lbl, asmjit::Label done_lbl, asmjit::Label trap_lbl,
                         vector<pair<size_t, size_t>>& bc_spans, vector<const vector<uint8_t>*>& bc_blobs,
                         deque<vector<uint8_t>>& raw_storage, vector<size_t>& seal_lea_offs, Ent8FastRng& rng,
                         uint32_t cookie_ok) {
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
    a.mov(x86::qword_ptr(x86::r14, 136), x86::r12);

    auto emit_multi_anti_dbg_fold = [&](const x86::Gp& acc32) {
        asmjit::x86::Mem peb_mem = x86::qword_ptr(0x60);
        peb_mem.setSegment(x86::gs);
        a.mov(x86::rdx, peb_mem);
        // 1. PEB.BeingDebugged
        a.movzx(x86::ecx, x86::byte_ptr(x86::rdx, 2));
        a.neg(x86::ecx);
        a.sbb(x86::ecx, x86::ecx);
        a.xor_(acc32, x86::ecx);
        // 2. PEB.NtGlobalFlag (0x70 = heap tail/free/param debug checks)
        a.mov(x86::ecx, x86::dword_ptr(x86::rdx, 0xBC));
        a.and_(x86::ecx, 0x70);
        a.neg(x86::ecx);
        a.sbb(x86::ecx, x86::ecx);
        a.xor_(acc32, x86::ecx);
        // 3. Saved caller RFLAGS.TF + live RFLAGS.TF (0x100 = single-step trap flag)
        a.mov(x86::ecx, x86::dword_ptr(x86::r14, 128));
        a.and_(x86::ecx, 0x100);
        a.neg(x86::ecx);
        a.sbb(x86::ecx, x86::ecx);
        a.xor_(acc32, x86::ecx);
        a.pushfq();
        a.pop(x86::rcx);
        a.and_(x86::ecx, 0x100);
        a.neg(x86::ecx);
        a.sbb(x86::ecx, x86::ecx);
        a.xor_(acc32, x86::ecx);
    };

    if (seal_bind) {
        // Branchless cryptographic binding: tamper_cookie, session_salt, init_flag,
        // strike count, and multi-signal anti-debug state fold directly into key0/key32.
        const uint8_t c_shift = (uint8_t)((rng() % 4u) * 8u);
        const uint8_t cookie_byte = (uint8_t)((cookie_ok >> c_shift) & 0xFFu);
        const uint8_t key0_masked = (uint8_t)(key0 ^ cookie_byte);
        seal_lea_offs.push_back(ch.textSection()->buffer().size());
        a.lea(x86::r15, x86::qword_ptr(x86::rip, 0));
        a.mov(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(obfuscator::Ent8SealHeader, tamper_cookie)));
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(obfuscator::Ent8SealHeader, session_salt)));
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
    a.mov(x86::qword_ptr(x86::r14, 144), x86::rax);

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

    auto save_vflags = [&]() {
        a.pushfq();
        a.pop(x86::qword_ptr(x86::r14, 128));
    };

    auto load_vflags = [&]() {
        a.push(x86::qword_ptr(x86::r14, 128));
        a.popfq();
    };

    auto verify_no_frame_alias = [&](const x86::Gp& addr_reg) {
        asmjit::Label alias_ok = a.newLabel();
        a.cmp(addr_reg, x86::r14);
        a.jb(alias_ok);
        a.lea(x86::rdx, x86::ptr(x86::r14, 152));
        a.cmp(addr_reg, x86::rdx);
        a.jae(alias_ok);
        a.ud2();
        a.bind(alias_ok);
    };

    auto emit_vreg_rekey = [&]() {
        a.mov(x86::rax, x86::qword_ptr(x86::r14, 144));
        a.rol(x86::rax, 13);
        a.mov(x86::rdx, (int64_t)0xBF58476D1CE4E5B9ULL);
        a.imul(x86::rax, x86::rdx);
        a.mov(x86::edx, x86::r13d);
        a.xor_(x86::rax, x86::rdx);
        a.mov(x86::qword_ptr(x86::r14, 144), x86::rax);
    };

    auto emit_vreg_toggle = [&]() {
        asmjit::Label vt_lp = a.newLabel();
        a.mov(x86::rax, x86::qword_ptr(x86::r14, 144));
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
        a.pushfq();
        a.pop(x86::rax);
        a.and_(x86::eax, 0x100);
        a.neg(x86::eax);
        a.sbb(x86::eax, x86::eax);
        a.xor_(x86::r13d, x86::eax);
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
            asmjit::Label take32 = a.newLabel(), store32 = a.newLabel();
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
        a.mov(x86::r12, x86::qword_ptr(x86::r14, 136));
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
        a.mov(x86::r13d, x86::eax);
        a.mov(x86::r12, x86::qword_ptr(x86::r14, 136));
        a.add(x86::r12, x86::rdx);
        a.jmp(loop_lbl);
    }

    if (nested_inner != nullptr && used_ops[VM_NESTED_EXEC]) {
        a.bind(h_lbl[VM_NESTED_EXEC]);
        a.push(x86::r12);
        a.push(x86::r13);
        a.push(x86::r14);
        a.mov(x86::r15, x86::r14);
        a.sub(x86::rsp, 152);
        for (int i = 0; i < 16; ++i) {
            a.mov(x86::rax, x86::qword_ptr(x86::r15, (int)reg_perm[(size_t)i] * 8));
            a.mov(x86::qword_ptr(x86::rsp, (int)nested_inner->reg_perm[(size_t)i] * 8), x86::rax);
        }
        a.mov(x86::rax, x86::qword_ptr(x86::r15, 128));
        a.mov(x86::qword_ptr(x86::rsp, 128), x86::rax);
        // Blind outer frame's saved registers and vflags while inner VM executes.
        a.mov(x86::rax, (int64_t)site.xfer_mask);
        for (int i = 0; i < 16; ++i) {
            if (i == 4)
                continue;
            a.xor_(x86::qword_ptr(x86::r15, (int)reg_perm[(size_t)i] * 8), x86::rax);
        }
        a.xor_(x86::qword_ptr(x86::r15, 128), x86::rax);
        a.mov(x86::r14, x86::rsp);

        asmjit::Label inner_loop = a.newLabel();
        asmjit::Label inner_done = a.newLabel();
        asmjit::Label inner_trap = a.newLabel();
        emit_vm_core(*nested_inner, nullptr, seal_bind, anti_dbg, a, ch, inner_loop, inner_done, inner_trap, bc_spans,
                     bc_blobs, raw_storage, seal_lea_offs, rng, cookie_ok);
        a.bind(inner_done);
        a.mov(x86::r15, x86::qword_ptr(x86::r14, 152));
        for (int i = 0; i < 16; ++i) {
            if (i == 4)
                continue;
            a.mov(x86::rax, x86::qword_ptr(x86::r14, (int)nested_inner->reg_perm[(size_t)i] * 8));
            a.mov(x86::qword_ptr(x86::r15, (int)reg_perm[(size_t)i] * 8), x86::rax);
            a.mov(x86::qword_ptr(x86::r14, (int)nested_inner->reg_perm[(size_t)i] * 8), 0);
        }
        a.mov(x86::rax, x86::qword_ptr(x86::r14, 128));
        a.mov(x86::qword_ptr(x86::r15, 128), x86::rax);
        a.mov(x86::qword_ptr(x86::r14, 128), 0);
        a.mov(x86::qword_ptr(x86::r14, 136), 0);
        a.mov(x86::qword_ptr(x86::r14, 144), 0);
        a.add(x86::rsp, 152);
        a.pop(x86::r14);
        a.pop(x86::r13);
        a.pop(x86::r12);
        a.jmp(loop_lbl);
    }
}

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

static bool try_encode_multiblock_region(const vector<obfuscator::instruction_t>& insns, int func_id, size_t start_idx,
                                         VmSite& out_site, size_t& out_count, Ent8FastRng& rng) {
    if (start_idx + 2u >= insns.size())
        return false;
    const size_t max_end = min(insns.size(), start_idx + 36u);

    // Map inst_id -> index across the entire function for closure checks.
    unordered_map<int, size_t> iid_to_idx;
    iid_to_idx.reserve(insns.size());
    for (size_t i = 0; i < insns.size(); ++i)
        iid_to_idx[insns[i].inst_id] = i;

    static const array<uint8_t, VM_OP_COUNT> kProbeOpMap{};
    static const array<uint8_t, 16> kProbeRegPerm = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    static const VmImmBlind kProbeBlind{};

    auto is_jcc_rel = [&](const obfuscator::instruction_t& ins) -> int {
        if (!ins.has_relative || !ins.isjmpcall || ins.relative.target_func_id != func_id ||
            ins.relative.target_inst_id == -1)
            return -1;
        return mnemonic_to_jcc_cc(ins.zyinstr->info.mnemonic);
    };
    auto is_jmp_rel = [&](const obfuscator::instruction_t& ins) -> bool {
        return ins.zyinstr->info.mnemonic == ZYDIS_MNEMONIC_JMP && ins.has_relative && ins.isjmpcall &&
               ins.relative.target_func_id == func_id && ins.relative.target_inst_id != -1;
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
            auto tit = iid_to_idx.find(ins.relative.target_inst_id);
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
            if (ins.has_relative || ins.isjmpcall)
                return false;
            array<bool, VM_OP_COUNT> p_used{};
            vector<uint8_t> p_bc;
            if (!encode_vm_insn(ins, kProbeOpMap, kProbeRegPerm, kProbeBlind, p_bc, p_used))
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
        if (!ins.has_relative || ins.relative.target_func_id != func_id || ins.relative.target_inst_id == -1)
            continue;
        auto tit = iid_to_idx.find(ins.relative.target_inst_id);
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
            const size_t tidx = iid_to_idx[insns[i].relative.target_inst_id];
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
        push_u32(s.plain_bc, blk_seeds[target_blk], s.imm_blind);
    };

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
                const size_t tidx = iid_to_idx[ins.relative.target_inst_id];
                emit_jmp_op(VM_JCC_ABS16, jcc, idx_to_blk[tidx]);
                continue;
            }
            if (is_jmp_rel(ins)) {
                const size_t tidx = iid_to_idx[ins.relative.target_inst_id];
                emit_jmp_op(VM_JMP_ABS16, 0, idx_to_blk[tidx]);
                ended_uncond = true;
                break;
            }
            if (!encode_vm_insn(ins, s.op_map, s.reg_perm, s.imm_blind, s.plain_bc, s.used_ops))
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

bool obfuscator::vm_virtualize_sequence(vector<function_t>::iterator& func, vector<instruction_t>::iterator& ins,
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

    // Attempt full multi-block closed SESE CFG lift (diamonds, if/else, short loops).
    if (try_encode_multiblock_region(func->instructions, func->func_id, start_idx, outer, count, rng)) {
        use_multiblock = true;
    } else if (multiblock_only) {
        return false;
    } else {
        if (ins->has_relative || ins->isjmpcall)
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
                                probe_used))
                return false;
            if (!encode_vm_insn(func->instructions[start_idx + 1], kProbeOpMap, kProbeRegPerm, kProbeBlind, probe_bc,
                                probe_used))
                return false;
        }

        unordered_set<int> branch_targets;
        branch_targets.reserve(func->instructions.size() / 4u + 8u);
        for (const auto& other : func->instructions) {
            if (other.has_relative && other.relative.target_inst_id != -1)
                branch_targets.insert(other.relative.target_inst_id);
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
                    if (branch_targets.count(cand.inst_id))
                        break;
                }
                if (!encode_vm_insn(cand, kProbeOpMap, kProbeRegPerm, kProbeBlind, probe_bc, probe_used))
                    break;
                ++count;
            }
        }
        if (count < 2)
            return false;

        init_vm_site_keys(outer, rng);
        outer.plain_bc.push_back(outer.op_map[VM_FRAME_GUARD]);
        outer.used_ops[VM_FRAME_GUARD] = true;

        const size_t seq_end = start_idx + count;
        if (count >= 4 && (rng() % 2u) == 0u) {
            const size_t inner_len = (count >= 6 && (rng() & 1u) == 0u) ? 3u : 2u;
            const size_t max_lo = count - inner_len - 1u;
            const size_t split_lo = start_idx + 1u + (max_lo > 1u ? (rng() % max_lo) : 0u);
            const size_t split_hi = split_lo + inner_len;
            init_vm_site_keys(inner, rng);
            inner.plain_bc.push_back(inner.op_map[VM_FRAME_GUARD]);
            inner.used_ops[VM_FRAME_GUARD] = true;
            if (encode_vm_slice(func->instructions, start_idx, split_lo, outer, rng) &&
                encode_vm_slice(func->instructions, split_lo, split_hi, inner, rng)) {
                outer.plain_bc.push_back(outer.op_map[VM_NESTED_EXEC]);
                outer.used_ops[VM_NESTED_EXEC] = true;
                if (encode_vm_slice(func->instructions, split_hi, seq_end, outer, rng) &&
                    outer.plain_bc.size() <= 508u && inner.plain_bc.size() <= 508u) {
                    finalize_vm_site(outer, rng);
                    finalize_vm_site(inner, rng);
                    use_nested = (outer.enc_bc.size() <= 512u && inner.enc_bc.size() <= 512u);
                }
            }
            if (!use_nested) {
                outer = VmSite{};
                init_vm_site_keys(outer, rng);
                outer.plain_bc.push_back(outer.op_map[VM_FRAME_GUARD]);
                outer.used_ops[VM_FRAME_GUARD] = true;
            }
        }
        if (!use_nested) {
            if (!encode_vm_slice(func->instructions, start_idx, seq_end, outer, rng))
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

    const bool is_kernel = (!pe || !pe->buffer() || pe->nt()->OptionalHeader.Subsystem == IMAGE_SUBSYSTEM_NATIVE);
    const bool anti_dbg = !is_kernel;
    const bool seal_bind = (!is_kernel && ndata_seal_rva_ != 0 && pe->entry_rva() != 0);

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
    const uint8_t frame_mode = (uint8_t)(rng() % 2u);
    if (frame_mode == 0u) {
        a.lea(x86::rsp, x86::ptr(x86::rsp, -152));
        for (int i : save_order)
            a.mov(x86::qword_ptr(x86::rsp, (int)outer.reg_perm[(size_t)i] * 8), host_regs[i]);
        a.pushfq();
        a.pop(x86::qword_ptr(x86::rsp, 128));
    } else {
        a.lea(x86::rsp, x86::ptr(x86::rsp, -152));
        for (int i : save_order)
            a.mov(x86::qword_ptr(x86::rsp, (int)outer.reg_perm[(size_t)i] * 8), host_regs[i]);
        a.pushfq();
        a.pop(x86::rax);
        a.mov(x86::qword_ptr(x86::rsp, 128), x86::rax);
    }

    a.lea(x86::rax, x86::ptr(x86::rsp, 152));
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
                 bc_spans, bc_blobs, raw_storage, seal_lea_offs, rng, cookie_ok_);

    a.bind(done_lbl);
    if (frame_mode == 0u) {
        a.mov(x86::rax, x86::qword_ptr(x86::rsp, 128));
        a.mov(x86::qword_ptr(x86::rsp, 128), 0);
        a.mov(x86::qword_ptr(x86::rsp, 136), 0);
        a.mov(x86::qword_ptr(x86::rsp, 144), 0);
        a.push(x86::rax);
        for (int i : rest_order) {
            const int slot_off = (int)outer.reg_perm[(size_t)i] * 8;
            a.mov(host_regs[i], x86::qword_ptr(x86::rsp, slot_off + 8));
            a.mov(x86::qword_ptr(x86::rsp, slot_off + 8), 0);
        }
        a.mov(x86::qword_ptr(x86::rsp, (int)outer.reg_perm[4] * 8 + 8), 0);
        a.popfq();
        a.lea(x86::rsp, x86::ptr(x86::rsp, 152));
    } else {
        a.mov(x86::rax, x86::qword_ptr(x86::rsp, 128));
        a.mov(x86::qword_ptr(x86::rsp, 128), 0);
        a.mov(x86::qword_ptr(x86::rsp, 136), 0);
        a.mov(x86::qword_ptr(x86::rsp, 144), 0);
        a.push(x86::rax);
        a.popfq();
        for (int i : rest_order) {
            const int slot_off = (int)outer.reg_perm[(size_t)i] * 8;
            a.mov(host_regs[i], x86::qword_ptr(x86::rsp, slot_off));
            a.mov(x86::qword_ptr(x86::rsp, slot_off), 0);
        }
        a.mov(x86::qword_ptr(x86::rsp, (int)outer.reg_perm[4] * 8), 0);
        a.lea(x86::rsp, x86::ptr(x86::rsp, 152));
    }

    const uint8_t* bytes = ch.textSection()->buffer().data();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0 || bc_spans.empty())
        return false;

    // Split emitted buffer around all raw encrypted bytecode spans while recording
    // exact CodeHolder offsets so branches and seal LEA targets resolve across spans.
    vector<obfuscator::instruction_t> combined;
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
                ch_off_to_inst_id[(int64_t)abs_off] = ji.inst_id;
                combined_ch_offs.push_back(abs_off);
                combined.push_back(move(ji));
                local_off += combined.back().zyinstr->info.length;
            }
        }
        if (si < bc_spans.size()) {
            obfuscator::instruction_t bc_ins{};
            bc_ins.load(func->func_id, {0x90});
            bc_ins.block_id = seq_bid;
            bc_ins.raw_bytes = *bc_blobs[si];
            bc_ins.zyinstr->info.length = (ZyanU8)bc_blobs[si]->size();
            bc_ins.zyinstr->info.mnemonic = ZYDIS_MNEMONIC_NOP;
            bc_ins.runtime_address = 0;
            bc_ins.has_relative = false;
            bc_ins.isjmpcall = false;
            bc_ins.relative.target_inst_id = -1;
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
        if (seal_bind && ji.zyinstr->info.mnemonic == ZYDIS_MNEMONIC_LEA && ji.has_relative) {
            bool is_seal_lea = false;
            for (size_t sl : seal_lea_offs) {
                if (abs_off == sl) {
                    is_seal_lea = true;
                    break;
                }
            }
            if (is_seal_lea) {
                ji.isjmpcall = false;
                ji.location_of_data = seal_va;
                ji.runtime_address = seal_va;
                continue;
            }
        }
        if (!ji.isjmpcall || !ji.has_relative)
            continue;
        int64_t rel = 0;
        if (ji.relative.size == 8)
            rel = *(int8_t*)(&ji.raw_bytes[ji.relative.offset]);
        else if (ji.relative.size == 32)
            rel = *(int32_t*)(&ji.raw_bytes[ji.relative.offset]);
        int64_t target_off = (int64_t)abs_off + ji.zyinstr->info.length + rel;
        auto tit = ch_off_to_inst_id.find(target_off);
        if (tit != ch_off_to_inst_id.end()) {
            ji.relative.target_func_id = func->func_id;
            ji.relative.target_inst_id = tit->second;
        }
    }

    int preserved_id = func->instructions[start_idx].inst_id;
    combined.front().inst_id = preserved_id;

    func->instructions.erase(func->instructions.begin() + start_idx, func->instructions.begin() + start_idx + count);
    ins = func->instructions.insert(func->instructions.begin() + start_idx, make_move_iterator(combined.begin()),
                                    make_move_iterator(combined.end()));
    ins += (int)combined.size() - 1;
    return true;
}

bool obfuscator::vm_virtualize_multiblock(vector<function_t>::iterator& func) {
    bool any = false;
    const uint64_t fn_va_start = (!func->instructions.empty()) ? func->instructions.front().runtime_address : 0;
    for (size_t idx = 0; idx < func->instructions.size(); ++idx) {
        auto it = func->instructions.begin() + idx;
        if (it->runtime_address == 0)
            continue;
        if (func->prolog_size > 0 && fn_va_start > 0 && (it->runtime_address - fn_va_start) < func->prolog_size)
            continue;
        if (vm_virtualize_sequence(func, it, true)) {
            any = true;
            idx = (size_t)(it - func->instructions.begin());
        }
    }
    return any;
}

bool obfuscator::vm_virtualize_function(vector<function_t>::iterator& func) {
    bool any = false;
    const uint64_t fn_va_start = (!func->instructions.empty()) ? func->instructions.front().runtime_address : 0;
    for (size_t idx = 0; idx < func->instructions.size(); ++idx) {
        auto it = func->instructions.begin() + idx;
        if (it->runtime_address == 0)
            continue;
        if (func->prolog_size > 0 && fn_va_start > 0 && (it->runtime_address - fn_va_start) < func->prolog_size)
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
