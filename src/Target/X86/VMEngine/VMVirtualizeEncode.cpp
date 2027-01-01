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

    int zyreg_to_vm_idx(ZydisRegister r, bool& is32) {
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
    int zyreg_to_low8_idx(ZydisRegister r) {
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
    int zyreg_to_16_idx(ZydisRegister r) {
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
    int mnemonic_to_cc(ZydisMnemonic mn, bool& is_cmov, bool& is_setcc) {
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

    uint32_t vm_modinv32(uint32_t m) {
        uint32_t inv = 1u;
        for (int i = 0; i < 5; ++i)
            inv *= (2u - m * inv);
        return inv;
    }

    uint64_t vm_modinv64(uint64_t m) {
        uint64_t inv = 1ULL;
        for (int i = 0; i < 6; ++i)
            inv *= (2ULL - m * inv);
        return inv;
    }

    void push_u32(vector<uint8_t>& bc, uint32_t v, const VmImmBlind& ib) {
        uint32_t ev = ib.encode(v);
        for (int i = 0; i < 4; ++i)
            bc.push_back((uint8_t)(ev >> (i * 8)));
    }

    void push_u64(vector<uint8_t>& bc, uint64_t v, const VmImmBlind& ib) {
        uint64_t ev = ib.encode64(v);
        for (int i = 0; i < 8; ++i)
            bc.push_back((uint8_t)(ev >> (i * 8)));
    }

    bool try_encode_superop(const Ent8Engine::CodeInsn& i0, const Ent8Engine::CodeInsn& i1,
                            const array<uint8_t, VM_OP_COUNT>& op_map, const array<uint8_t, 16>& reg_perm,
                            const VmImmBlind& ib, vector<uint8_t>& bc, array<bool, VM_OP_COUNT>& used_ops) {
        if (i0.is_first_instruction || i0.has_reloc || i0.is_ctrl_xfer)
            return false;
        if (i1.is_first_instruction || i1.has_reloc || i1.is_ctrl_xfer)
            return false;

        auto emit_op = [&](VmOpKind k) {
            bc.push_back(op_map[k]);
            used_ops[k] = true;
        };
        auto rp = [&](int logical_idx) -> uint8_t { return reg_perm[(size_t)logical_idx]; };

        const auto& z0 = *i0.decoded;
        const auto& z1 = *i1.decoded;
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
                z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z0.operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY && z0.operands[1].size == 32 &&
                z0.operands[1].mem.index == ZYDIS_REGISTER_NONE && z0.operands[1].mem.segment != ZYDIS_REGISTER_FS &&
                z0.operands[1].mem.segment != ZYDIS_REGISTER_GS && z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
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
                z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z0.operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY && z0.operands[1].size == 64 &&
                z0.operands[1].mem.index == ZYDIS_REGISTER_NONE && z0.operands[1].mem.segment != ZYDIS_REGISTER_FS &&
                z0.operands[1].mem.segment != ZYDIS_REGISTER_GS && z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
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
                z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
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
                z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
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
                z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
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
                z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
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
                z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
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
                z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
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
                z0.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z0.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                z1.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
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
            int64_t imm =
                z1.operands[1].imm.is_signed ? z1.operands[1].imm.value.s : (int64_t)z1.operands[1].imm.value.u;
            if (!d32 && !d1_32 && dst >= 0 && dst != 4 && dst == dst1 && imm >= INT32_MIN && imm <= INT32_MAX) {
                emit_op(VM_SUP_INC64_CMP_RI32);
                bc.push_back(rp(dst));
                push_u32(bc, (uint32_t)(int32_t)imm, ib);
                return true;
            }
        }

        return false;
    }

    bool encode_vm_insn(const Ent8Engine::CodeInsn& ins, const array<uint8_t, VM_OP_COUNT>& op_map,
                        const array<uint8_t, 16>& reg_perm, const VmImmBlind& ib, vector<uint8_t>& bc,
                        array<bool, VM_OP_COUNT>& used_ops, uint64_t img_buf_base, uint64_t img_buf_size,
                        bool allow_rip_lea, const vector<pair<uint32_t, uint32_t>>* lazy_str_spans,
                        const vector<pair<uint32_t, uint32_t>>* nonexec_ranges) {
        auto emit_op = [&](VmOpKind k) {
            bc.push_back(op_map[k]);
            used_ops[k] = true;
        };
        auto rp = [&](int logical_idx) -> uint8_t { return reg_perm[(size_t)logical_idx]; };
        if (ins.is_first_instruction || ins.is_ctrl_xfer)
            return false;
        if (ins.has_reloc) {
            if (!allow_rip_lea || !ins.decoded || ins.decoded->info.mnemonic != ZYDIS_MNEMONIC_LEA ||
                ins.decoded->info.operand_count_visible != 2 || img_buf_base == 0ULL || img_buf_size == 0ULL)
                return false;
            const auto& op0 = ins.decoded->operands[0];
            const auto& op1 = ins.decoded->operands[1];
            if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op1.type != ZYDIS_OPERAND_TYPE_MEMORY ||
                op1.mem.base != ZYDIS_REGISTER_RIP || op1.mem.index != ZYDIS_REGISTER_NONE)
                return false;
            bool d32 = false;
            int dst = zyreg_to_vm_idx(op0.reg.value, d32);
            if (d32 || dst < 0 || dst == 4)
                return false;
            if (ins.data_target_va <= img_buf_base || (ins.data_target_va - img_buf_base) >= img_buf_size)
                return false;
            const uint32_t data_rva = static_cast<uint32_t>(ins.data_target_va - img_buf_base);
            if (nonexec_ranges) {
                bool in_data = false;
                for (const auto& nr : *nonexec_ranges) {
                    if (data_rva >= nr.first && data_rva < nr.second) {
                        in_data = true;
                        break;
                    }
                }
                if (!in_data)
                    return false;
            } else {
                return false;
            }
            if (lazy_str_spans) {
                for (const auto& ls : *lazy_str_spans) {
                    if (data_rva >= ls.first && data_rva < ls.second)
                        return false;
                }
            }
            emit_op(VM_LEA_RVA);
            bc.push_back(rp(dst));
            push_u32(bc, data_rva, ib);
            return true;
        }

        const auto& zy = *ins.decoded;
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
                    uint8_t sc_shift = (op1.mem.scale == 1)   ? 0
                                       : (op1.mem.scale == 2) ? 1
                                       : (op1.mem.scale == 4) ? 2
                                                              : 3;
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
                    uint8_t sc_shift = (op1.mem.scale == 1)   ? 0
                                       : (op1.mem.scale == 2) ? 1
                                       : (op1.mem.scale == 4) ? 2
                                                              : 3;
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

    uint32_t vm_rotl32(uint32_t x, uint8_t r) {
        return (r == 0u) ? x : ((x << r) | (x >> (32u - r)));
    }

    void init_vm_site_keys(VmSite& s, Ent8FastRng& rng) {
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
        s.frame_size = static_cast<uint16_t>(160u + (rng() % 8u) * 8u);
        vector<uint16_t> meta_slots;
        for (uint16_t off = 128u; off < s.frame_size; off += 8u)
            meta_slots.push_back(off);
        shuffle(meta_slots.begin(), meta_slots.end(), rng);
        s.off_vflags = meta_slots[0];
        s.off_bc_base = meta_slots[1];
        s.off_vreg_mask = meta_slots[2];
        s.off_img_base = meta_slots[3];
        s.branch_seed_salt = rng() | 0x01010101u;
    }

    bool encode_vm_slice(const vector<Ent8Engine::CodeInsn>& insns, size_t lo, size_t hi, VmSite& s, Ent8FastRng& rng,
                         uint64_t img_buf_base, uint64_t img_buf_size, bool allow_rip_lea,
                         const vector<pair<uint32_t, uint32_t>>* lazy_str_spans,
                         const vector<pair<uint32_t, uint32_t>>* nonexec_ranges) {
        size_t idx = lo;
        for (; idx < hi && s.plain_bc.size() < 440;) {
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
                if (!encode_vm_insn(insns[idx], s.op_map, s.reg_perm, s.imm_blind, s.plain_bc, s.used_ops, img_buf_base,
                                    img_buf_size, allow_rip_lea, lazy_str_spans, nonexec_ranges))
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
        return idx == hi;
    }

    void finalize_vm_site(VmSite& s, Ent8FastRng& rng) {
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

    vector<uint8_t> make_vm_desync_gadget(Ent8FastRng& rng, bool unreachable_sp) {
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

} // namespace ent8_vm
