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

#include "X86BackendInternal.hpp"
#include <algorithm>
#include <cstring>
#include <numeric>
#include <unordered_map>
#include <unordered_set>
#ifdef _WIN32
#include <intrin.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#endif

using namespace std;

namespace ent8_x86 {

    // Shared 4-round ARX-Feistel keystream cipher (symmetric XOR stream for encrypt/decrypt).
    void x86_arx_feistel_crypt(uint8_t* data, uint32_t len, uint32_t key, uint32_t mul, uint32_t add, uint32_t seed0,
                               uint32_t r_mul) {
        uint32_t s0 = key ^ seed0;
        uint32_t s1 = _rotl(key, 11) + add;
        uint32_t off = 0u;
        while (off < len) {
            uint32_t l = s0 + off * mul;
            uint32_t r = s1 ^ (off * r_mul);
            for (int rd = 0; rd < 4; ++rd) {
                uint32_t f = _rotl(r * mul + add, 7) ^ (r >> 3);
                uint32_t nl = r;
                r = l ^ f;
                l = nl;
            }
            const uint32_t ks = l ^ _rotl(r, 13);
            const uint32_t take = min<uint32_t>(4u, len - off);
            for (uint32_t b = 0; b < take; ++b)
                data[off + b] ^= static_cast<uint8_t>(ks >> (b * 8u));
            s0 = _rotl(s0 + ks, 5) ^ mul;
            s1 = _rotr(s1 ^ l, 9) + add;
            off += take;
        }
    }

    namespace {

        // Pool slot layout (96 bytes per slot, 0-initialized in .ent8<keys>):
        //   0x00..0x1F : encoded vreg[0..7]  ((val ^ rk[vr]) + ra[vr]; rp[4]=ESP stays live in CPU ESP)
        //   0x20       : masked vflags       (eflags ^ flag_key)
        //   0x24       : vkeystate           (32-bit rolling feedback cipher state)
        //   0x28       : vip                 (saved bytecode pointer across native calls)
        //   0x2C       : vm_base             (runtime VA of blob[0])
        //   0x30       : img_base            (runtime PE image base VA)
        //   0x34       : rt_key              (runtime key derived by OEP VM)
        //   0x38       : bc_base             (runtime VA of enc_bc[0])
        //   0x3C       : htab_base           (runtime VA of htab[0])
        //   0x40..0x57 : scratch[0..5]       (zero-push handler scratch)
        //   0x58       : used                (atomic claim flag: 0=free, 1=busy)
        constexpr int32_t kSlotVreg = 0x00;
        constexpr int32_t kSlotFlags = 0x20;
        constexpr int32_t kSlotKey = 0x24;
        constexpr int32_t kSlotVip = 0x28;
        constexpr int32_t kSlotVmBase = 0x2C;
        constexpr int32_t kSlotImgBase = 0x30;
        constexpr int32_t kSlotRtKey = 0x34;
        constexpr int32_t kSlotBcBase = 0x38;
        constexpr int32_t kSlotHtabBase = 0x3C;
        constexpr int32_t kSlotScr0 = 0x40;
        constexpr int32_t kSlotScr1 = 0x44;
        constexpr int32_t kSlotScr2 = 0x48;
        constexpr int32_t kSlotScr3 = 0x4C;
        constexpr int32_t kSlotScr4 = 0x50;
        constexpr int32_t kSlotScr5 = 0x54;
        constexpr int32_t kSlotUsed = 0x58;
        constexpr uint32_t kSlotSize = 96u;
        constexpr uint32_t kCallCtxStride = 72u; // tid(4) + depth(4) + slots[16](64)

        enum MvmOp : uint8_t {
            MVM_MOV_RR = 0,
            MVM_MOV_RI,
            MVM_MOV_RM32,
            MVM_MOV_MR32,
            MVM_MOV_MI32,
            MVM_MOV_RM8L,
            MVM_MOV_MR8L,
            MVM_MOV_RM16,
            MVM_MOV_MR16,
            MVM_MOV_R16_R16,
            MVM_ADD_R16_R16,
            MVM_XOR_R16_R16,
            MVM_SHL_R16_I8,
            MVM_SHR_R16_I8,
            MVM_MOVZX_R16_R,
            MVM_MOVZX_R8L_R,
            MVM_MOVZX_R8_M,
            MVM_MOVZX_R16_M,
            MVM_LEA_R32,
            MVM_ADD_RR,
            MVM_SUB_RR,
            MVM_XOR_RR,
            MVM_AND_RR,
            MVM_OR_RR,
            MVM_IMUL_RR,
            MVM_ADD_RI,
            MVM_SUB_RI,
            MVM_XOR_RI,
            MVM_AND_RI,
            MVM_OR_RI,
            MVM_IMUL_RRI,
            MVM_SHL_RI8,
            MVM_SHR_RI8,
            MVM_SAR_RI8,
            MVM_ROL_RI8,
            MVM_ROR_RI8,
            MVM_INC_R,
            MVM_DEC_R,
            MVM_NEG_R,
            MVM_NOT_R,
            MVM_CMP_RR,
            MVM_CMP_RI,
            MVM_CMP_M32_I,
            MVM_TEST_RR,
            MVM_TEST_RI,
            MVM_TEST_R8L_R8L,
            MVM_PUSH_R,
            MVM_PUSH_I,
            MVM_PUSH_RVA,
            MVM_PUSH_M32,
            MVM_POP_R,
            MVM_ADD_ESP_I,
            MVM_SUB_ESP_I,
            MVM_JMP,
            MVM_JCC,
            MVM_CALL_REL,
            MVM_CALL_MEM,
            MVM_RET,
            MVM_RET_I16,
            MVM_VMEXIT,
            MVM_OPAQUE_JCC,
            MVM_DECOY_ALU,
            // Fused superoperators
            MVM_SUP_XOR_IMUL_RRI,
            MVM_SUP_ADD_ADD_RI,
            MVM_SUP_INC_CMP_RR,
            MVM_SUP_LOAD8_INC_TEST,
            MVM_SUP_LOADZX8_INC,
            MVM_SUP_XOR_MOVZX16,
            MVM_COUNT
        };

        struct MemSpec {
            uint8_t base_vr = 0xFFu; // rp[idx] or 0xFF (none)
            uint8_t idx_vr = 0xFFu;  // rp[idx] or 0xFF (none)
            uint8_t scale = 0u;      // 0..3 shift
            uint8_t is_rva = 0u;     // 1 => add runtime img_base to disp32
            uint32_t disp = 0u;
        };

        static bool parse_mem_spec(const X86Insn& ins, const ZydisDecodedOperand& mop, const array<uint8_t, 8>& rp,
                                   const unordered_set<uint32_t>* hl_rvas, uint32_t img_base, MemSpec& out) {
            if (mop.type != ZYDIS_OPERAND_TYPE_MEMORY)
                return false;
            if ((ins.info.attributes & ZYDIS_ATTRIB_HAS_SEGMENT) != 0)
                return false;
            out = MemSpec{};
            const auto& m = mop.mem;
            if (m.base != ZYDIS_REGISTER_NONE) {
                int b = x86_reg_idx(m.base);
                if (b < 0)
                    return false;
                out.base_vr = rp[(size_t)b];
            }
            if (m.index != ZYDIS_REGISTER_NONE) {
                int ix = x86_reg_idx(m.index);
                if (ix < 0 || ix == 4)
                    return false;
                out.idx_vr = rp[(size_t)ix];
            }
            switch (m.scale) {
            case 0:
            case 1:
                out.scale = 0u;
                break;
            case 2:
                out.scale = 1u;
                break;
            case 4:
                out.scale = 2u;
                break;
            case 8:
                out.scale = 3u;
                break;
            default:
                return false;
            }
            uint32_t d = m.disp.has_displacement ? static_cast<uint32_t>(static_cast<int32_t>(m.disp.value)) : 0u;
            if (ins.has_hl_reloc && hl_rvas) {
                // Only accept single HIGHLOW disp32 (absolute memory reference).
                uint32_t hl_cnt = 0u;
                uint32_t hl_off = 0u;
                for (uint8_t k = 0; k < 16u; ++k) {
                    if ((ins.hl_rel_mask & static_cast<uint16_t>(1u << k)) != 0u) {
                        ++hl_cnt;
                        hl_off = k;
                    }
                }
                if (hl_cnt != 1u || hl_off + 4u > ins.bytes.size())
                    return false;
                uint32_t va = 0u;
                memcpy(&va, ins.bytes.data() + hl_off, 4u);
                if (va != d || va < img_base)
                    return false;
                out.is_rva = 1u;
                out.disp = va - img_base;
            } else {
                if (out.base_vr == 0xFFu && out.idx_vr == 0xFFu)
                    return false;
                out.disp = d;
            }
            return true;
        }

        static bool imm_is_hl_rva(const X86Insn& ins, uint32_t imm_val, uint32_t img_base, uint32_t& out_rva) {
            if (!ins.has_hl_reloc)
                return false;
            uint32_t hl_cnt = 0u;
            uint32_t hl_off = 0u;
            for (uint8_t k = 0; k < 16u; ++k) {
                if ((ins.hl_rel_mask & static_cast<uint16_t>(1u << k)) != 0u) {
                    ++hl_cnt;
                    hl_off = k;
                }
            }
            if (hl_cnt != 1u || hl_off + 4u > ins.bytes.size())
                return false;
            uint32_t va = 0u;
            memcpy(&va, ins.bytes.data() + hl_off, 4u);
            if (va != imm_val || va < img_base)
                return false;
            out_rva = va - img_base;
            return true;
        }

        static int jcc_cond_code(ZydisMnemonic mn) {
            switch (mn) {
            case ZYDIS_MNEMONIC_JO:
                return 0x0;
            case ZYDIS_MNEMONIC_JNO:
                return 0x1;
            case ZYDIS_MNEMONIC_JB:
                return 0x2;
            case ZYDIS_MNEMONIC_JNB:
                return 0x3;
            case ZYDIS_MNEMONIC_JZ:
                return 0x4;
            case ZYDIS_MNEMONIC_JNZ:
                return 0x5;
            case ZYDIS_MNEMONIC_JBE:
                return 0x6;
            case ZYDIS_MNEMONIC_JNBE:
                return 0x7;
            case ZYDIS_MNEMONIC_JS:
                return 0x8;
            case ZYDIS_MNEMONIC_JNS:
                return 0x9;
            case ZYDIS_MNEMONIC_JP:
                return 0xA;
            case ZYDIS_MNEMONIC_JNP:
                return 0xB;
            case ZYDIS_MNEMONIC_JL:
                return 0xC;
            case ZYDIS_MNEMONIC_JNL:
                return 0xD;
            case ZYDIS_MNEMONIC_JLE:
                return 0xE;
            case ZYDIS_MNEMONIC_JNLE:
                return 0xF;
            default:
                return -1;
            }
        }

        struct RawVmInsn {
            MvmOp op = MVM_COUNT;
            vector<uint8_t> payload; // already encoded except branch PC / blk_key fixups
            int32_t branch_blk = -1; // when >= 0, patch PC (off=br_pc_off) & blk_key (off=br_key_off)
            size_t br_pc_off = 0u;
            size_t br_key_off = 0u;
        };

        struct VmBlock {
            size_t start_pc = 0u;
            size_t end_pc = 0u;
            uint32_t blk_key = 0u;
            vector<RawVmInsn> insns;
        };

        static bool can_lift_single(const X86Insn& ins, const array<uint8_t, 8>& rp, const X86MvmEnv& env,
                                    const unordered_map<int32_t, size_t>& id_to_idx, size_t lo, size_t hi,
                                    RawVmInsn& out) {
            out = RawVmInsn{};
            auto push_u8 = [&](uint8_t v) { out.payload.push_back(v); };
            auto push_u32_raw = [&](uint32_t v) {
                out.payload.push_back(static_cast<uint8_t>(v));
                out.payload.push_back(static_cast<uint8_t>(v >> 8));
                out.payload.push_back(static_cast<uint8_t>(v >> 16));
                out.payload.push_back(static_cast<uint8_t>(v >> 24));
            };
            auto push_mem = [&](const MemSpec& ms) {
                push_u8(ms.base_vr);
                push_u8(ms.idx_vr);
                push_u8(static_cast<uint8_t>((ms.scale & 3u) | ((ms.is_rva & 1u) << 4)));
                push_u32_raw(ms.disp);
            };
            const auto mn = ins.info.mnemonic;
            const uint8_t nvis = ins.info.operand_count_visible;
            const auto& op0 = ins.ops[0];
            const auto& op1 = ins.ops[1];
            const auto& op2 = ins.ops[2];

            // Branch / call / ret control flow.
            if (mn == ZYDIS_MNEMONIC_RET) {
                if (nvis == 0u) {
                    out.op = MVM_RET;
                    return true;
                }
                return false;
            }
            if (mn == ZYDIS_MNEMONIC_CALL) {
                uint32_t e_info = 0u;
                if (env.call_ephem_info) {
                    auto eit = env.call_ephem_info->find(ins.orig_rva);
                    if (eit != env.call_ephem_info->end())
                        e_info = eit->second;
                }
                const uint8_t argc = static_cast<uint8_t>(e_info & 0xFFu);
                const uint8_t amask = static_cast<uint8_t>((e_info >> 8) & 0xFFu);
                if (ins.is_branch && !ins.is_internal_branch && ins.target_rva != 0u) {
                    out.op = MVM_CALL_REL;
                    push_u8(argc);
                    push_u8(amask);
                    push_u32_raw(ins.target_rva);
                    return true;
                }
                if (nvis == 1u && op0.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                    MemSpec ms{};
                    if (!parse_mem_spec(ins, op0, rp, env.orig_hl_rvas, env.img_base, ms))
                        return false;
                    out.op = MVM_CALL_MEM;
                    push_u8(argc);
                    push_u8(amask);
                    push_mem(ms);
                    return true;
                }
                return false;
            }
            if (mn == ZYDIS_MNEMONIC_JMP && ins.is_internal_branch) {
                auto tit = id_to_idx.find(ins.target_id);
                if (tit == id_to_idx.end() || tit->second < lo || tit->second >= hi)
                    return false;
                out.op = MVM_JMP;
                out.br_pc_off = out.payload.size();
                push_u32_raw(0u);
                out.br_key_off = out.payload.size();
                push_u32_raw(0u);
                return true;
            }
            const int cc = jcc_cond_code(mn);
            if (cc >= 0 && ins.is_internal_branch) {
                auto tit = id_to_idx.find(ins.target_id);
                if (tit == id_to_idx.end() || tit->second < lo || tit->second >= hi)
                    return false;
                out.op = MVM_JCC;
                push_u8(static_cast<uint8_t>(cc));
                out.br_pc_off = out.payload.size();
                push_u32_raw(0u);
                out.br_key_off = out.payload.size();
                push_u32_raw(0u);
                return true;
            }
            if (ins.is_branch)
                return false;

            // Stack ops.
            if (mn == ZYDIS_MNEMONIC_PUSH && nvis == 1u) {
                if (op0.type == ZYDIS_OPERAND_TYPE_REGISTER && op0.size == 32) {
                    int r0 = x86_reg_idx(op0.reg.value);
                    if (r0 < 0)
                        return false;
                    out.op = MVM_PUSH_R;
                    push_u8(rp[(size_t)r0]);
                    return true;
                }
                if (op0.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op0.imm.is_relative) {
                    uint32_t imm = op0.imm.is_signed ? static_cast<uint32_t>(static_cast<int32_t>(op0.imm.value.s))
                                                     : static_cast<uint32_t>(op0.imm.value.u);
                    uint32_t rva = 0u;
                    if (imm_is_hl_rva(ins, imm, env.img_base, rva)) {
                        out.op = MVM_PUSH_RVA;
                        push_u32_raw(rva);
                        return true;
                    }
                    if (ins.has_hl_reloc)
                        return false;
                    out.op = MVM_PUSH_I;
                    push_u32_raw(imm);
                    return true;
                }
                if (op0.type == ZYDIS_OPERAND_TYPE_MEMORY && op0.size == 32) {
                    MemSpec ms{};
                    if (!parse_mem_spec(ins, op0, rp, env.orig_hl_rvas, env.img_base, ms))
                        return false;
                    out.op = MVM_PUSH_M32;
                    push_mem(ms);
                    return true;
                }
                return false;
            }
            if (mn == ZYDIS_MNEMONIC_POP && nvis == 1u && op0.type == ZYDIS_OPERAND_TYPE_REGISTER && op0.size == 32) {
                int r0 = x86_reg_idx(op0.reg.value);
                if (r0 < 0 || r0 == 4)
                    return false;
                out.op = MVM_POP_R;
                push_u8(rp[(size_t)r0]);
                return true;
            }

            // Unary 32-bit register ops.
            if (nvis == 1u && op0.type == ZYDIS_OPERAND_TYPE_REGISTER && op0.size == 32) {
                int r0 = x86_reg_idx(op0.reg.value);
                if (r0 < 0 || r0 == 4)
                    return false;
                if (mn == ZYDIS_MNEMONIC_INC)
                    out.op = MVM_INC_R;
                else if (mn == ZYDIS_MNEMONIC_DEC)
                    out.op = MVM_DEC_R;
                else if (mn == ZYDIS_MNEMONIC_NEG)
                    out.op = MVM_NEG_R;
                else if (mn == ZYDIS_MNEMONIC_NOT)
                    out.op = MVM_NOT_R;
                else
                    return false;
                push_u8(rp[(size_t)r0]);
                return true;
            }

            // 3-op IMUL dst32, src32, imm32.
            if (mn == ZYDIS_MNEMONIC_IMUL && nvis == 3u && op0.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op2.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op0.size == 32 &&
                op1.size == 32 && !ins.has_hl_reloc) {
                int r0 = x86_reg_idx(op0.reg.value);
                int r1 = x86_reg_idx(op1.reg.value);
                if (r0 < 0 || r0 == 4 || r1 < 0 || r1 == 4)
                    return false;
                uint32_t imm = op2.imm.is_signed ? static_cast<uint32_t>(static_cast<int32_t>(op2.imm.value.s))
                                                 : static_cast<uint32_t>(op2.imm.value.u);
                out.op = MVM_IMUL_RRI;
                push_u8(rp[(size_t)r0]);
                push_u8(rp[(size_t)r1]);
                push_u32_raw(imm);
                return true;
            }

            // 2-op instructions.
            if (nvis != 2u)
                return false;

            // Memory destinations: MOV [mem], r32/r16/r8l/imm32, CMP [mem], imm32.
            if (op0.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                MemSpec ms{};
                if (!parse_mem_spec(ins, op0, rp, env.orig_hl_rvas, env.img_base, ms))
                    return false;
                if (mn == ZYDIS_MNEMONIC_MOV && op0.size == 32 && op1.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    op1.size == 32) {
                    int r1 = x86_reg_idx(op1.reg.value);
                    if (r1 < 0)
                        return false;
                    out.op = MVM_MOV_MR32;
                    push_u8(rp[(size_t)r1]);
                    push_mem(ms);
                    return true;
                }
                if (mn == ZYDIS_MNEMONIC_MOV && op0.size == 32 && op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                    !op1.imm.is_relative && !ins.has_hl_reloc) {
                    uint32_t imm = op1.imm.is_signed ? static_cast<uint32_t>(static_cast<int32_t>(op1.imm.value.s))
                                                     : static_cast<uint32_t>(op1.imm.value.u);
                    out.op = MVM_MOV_MI32;
                    push_mem(ms);
                    push_u32_raw(imm);
                    return true;
                }
                if (mn == ZYDIS_MNEMONIC_MOV && op0.size == 16 && op1.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    op1.size == 16) {
                    int r1 = x86_reg16_idx(op1.reg.value);
                    if (r1 < 0 || r1 == 4)
                        return false;
                    out.op = MVM_MOV_MR16;
                    push_u8(rp[(size_t)r1]);
                    push_mem(ms);
                    return true;
                }
                if (mn == ZYDIS_MNEMONIC_MOV && op0.size == 8 && op1.type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    op1.size == 8) {
                    int r1 = x86_reg8l_idx(op1.reg.value);
                    if (r1 < 0)
                        return false;
                    out.op = MVM_MOV_MR8L;
                    push_u8(rp[(size_t)r1]);
                    push_mem(ms);
                    return true;
                }
                if (mn == ZYDIS_MNEMONIC_CMP && op0.size == 32 && op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                    !op1.imm.is_relative && !ins.has_hl_reloc) {
                    uint32_t imm = op1.imm.is_signed ? static_cast<uint32_t>(static_cast<int32_t>(op1.imm.value.s))
                                                     : static_cast<uint32_t>(op1.imm.value.u);
                    out.op = MVM_CMP_M32_I;
                    push_mem(ms);
                    push_u32_raw(imm);
                    return true;
                }
                return false;
            }

            if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
                return false;

            // 8-bit low register ops: MOV r8l, [mem]; TEST r8l, r8l; XOR r8l, r8l.
            if (op0.size == 8) {
                int r0 = x86_reg8l_idx(op0.reg.value);
                if (r0 < 0)
                    return false;
                if (mn == ZYDIS_MNEMONIC_MOV && op1.type == ZYDIS_OPERAND_TYPE_MEMORY && op1.size == 8) {
                    MemSpec ms{};
                    if (!parse_mem_spec(ins, op1, rp, env.orig_hl_rvas, env.img_base, ms))
                        return false;
                    out.op = MVM_MOV_RM8L;
                    push_u8(rp[(size_t)r0]);
                    push_mem(ms);
                    return true;
                }
                if (mn == ZYDIS_MNEMONIC_TEST && op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.size == 8) {
                    int r1 = x86_reg8l_idx(op1.reg.value);
                    if (r1 < 0)
                        return false;
                    out.op = MVM_TEST_R8L_R8L;
                    push_u8(rp[(size_t)r0]);
                    push_u8(rp[(size_t)r1]);
                    return true;
                }
                return false;
            }

            // 16-bit register ops.
            if (op0.size == 16) {
                int r0 = x86_reg16_idx(op0.reg.value);
                if (r0 < 0 || r0 == 4)
                    return false;
                if (mn == ZYDIS_MNEMONIC_MOV && op1.type == ZYDIS_OPERAND_TYPE_MEMORY && op1.size == 16) {
                    MemSpec ms{};
                    if (!parse_mem_spec(ins, op1, rp, env.orig_hl_rvas, env.img_base, ms))
                        return false;
                    out.op = MVM_MOV_RM16;
                    push_u8(rp[(size_t)r0]);
                    push_mem(ms);
                    return true;
                }
                if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.size == 16) {
                    int r1 = x86_reg16_idx(op1.reg.value);
                    if (r1 < 0 || r1 == 4)
                        return false;
                    if (mn == ZYDIS_MNEMONIC_MOV)
                        out.op = MVM_MOV_R16_R16;
                    else if (mn == ZYDIS_MNEMONIC_ADD)
                        out.op = MVM_ADD_R16_R16;
                    else if (mn == ZYDIS_MNEMONIC_XOR)
                        out.op = MVM_XOR_R16_R16;
                    else
                        return false;
                    push_u8(rp[(size_t)r0]);
                    push_u8(rp[(size_t)r1]);
                    return true;
                }
                if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op1.imm.is_relative && !ins.has_hl_reloc) {
                    if (mn == ZYDIS_MNEMONIC_SHL)
                        out.op = MVM_SHL_R16_I8;
                    else if (mn == ZYDIS_MNEMONIC_SHR)
                        out.op = MVM_SHR_R16_I8;
                    else
                        return false;
                    push_u8(rp[(size_t)r0]);
                    push_u8(static_cast<uint8_t>(op1.imm.value.u & 0x1Fu));
                    return true;
                }
                return false;
            }

            if (op0.size != 32)
                return false;
            int r0 = x86_reg_idx(op0.reg.value);
            if (r0 < 0)
                return false;

            // Special ESP add/sub imm.
            if (r0 == 4) {
                if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op1.imm.is_relative && !ins.has_hl_reloc) {
                    uint32_t imm = op1.imm.is_signed ? static_cast<uint32_t>(static_cast<int32_t>(op1.imm.value.s))
                                                     : static_cast<uint32_t>(op1.imm.value.u);
                    if (mn == ZYDIS_MNEMONIC_ADD) {
                        out.op = MVM_ADD_ESP_I;
                        push_u32_raw(imm);
                        return true;
                    }
                    if (mn == ZYDIS_MNEMONIC_SUB) {
                        out.op = MVM_SUB_ESP_I;
                        push_u32_raw(imm);
                        return true;
                    }
                }
                return false;
            }

            if (mn == ZYDIS_MNEMONIC_LEA && op1.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                MemSpec ms{};
                if (!parse_mem_spec(ins, op1, rp, env.orig_hl_rvas, env.img_base, ms))
                    return false;
                out.op = MVM_LEA_R32;
                push_u8(rp[(size_t)r0]);
                push_mem(ms);
                return true;
            }
            if (mn == ZYDIS_MNEMONIC_MOVZX) {
                if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.size == 16) {
                    int r1 = x86_reg16_idx(op1.reg.value);
                    if (r1 < 0 || r1 == 4)
                        return false;
                    out.op = MVM_MOVZX_R16_R;
                    push_u8(rp[(size_t)r0]);
                    push_u8(rp[(size_t)r1]);
                    return true;
                }
                if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.size == 8) {
                    int r1 = x86_reg8l_idx(op1.reg.value);
                    if (r1 < 0)
                        return false;
                    out.op = MVM_MOVZX_R8L_R;
                    push_u8(rp[(size_t)r0]);
                    push_u8(rp[(size_t)r1]);
                    return true;
                }
                if (op1.type == ZYDIS_OPERAND_TYPE_MEMORY && (op1.size == 8 || op1.size == 16)) {
                    MemSpec ms{};
                    if (!parse_mem_spec(ins, op1, rp, env.orig_hl_rvas, env.img_base, ms))
                        return false;
                    out.op = (op1.size == 8) ? MVM_MOVZX_R8_M : MVM_MOVZX_R16_M;
                    push_u8(rp[(size_t)r0]);
                    push_mem(ms);
                    return true;
                }
                return false;
            }
            if (mn == ZYDIS_MNEMONIC_MOV && op1.type == ZYDIS_OPERAND_TYPE_MEMORY && op1.size == 32) {
                MemSpec ms{};
                if (!parse_mem_spec(ins, op1, rp, env.orig_hl_rvas, env.img_base, ms))
                    return false;
                out.op = MVM_MOV_RM32;
                push_u8(rp[(size_t)r0]);
                push_mem(ms);
                return true;
            }
            if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.size == 32) {
                int r1 = x86_reg_idx(op1.reg.value);
                if (r1 < 0)
                    return false;
                if (mn == ZYDIS_MNEMONIC_MOV)
                    out.op = MVM_MOV_RR;
                else if (mn == ZYDIS_MNEMONIC_ADD)
                    out.op = MVM_ADD_RR;
                else if (mn == ZYDIS_MNEMONIC_SUB)
                    out.op = MVM_SUB_RR;
                else if (mn == ZYDIS_MNEMONIC_XOR)
                    out.op = MVM_XOR_RR;
                else if (mn == ZYDIS_MNEMONIC_AND)
                    out.op = MVM_AND_RR;
                else if (mn == ZYDIS_MNEMONIC_OR)
                    out.op = MVM_OR_RR;
                else if (mn == ZYDIS_MNEMONIC_IMUL)
                    out.op = MVM_IMUL_RR;
                else if (mn == ZYDIS_MNEMONIC_CMP)
                    out.op = MVM_CMP_RR;
                else if (mn == ZYDIS_MNEMONIC_TEST)
                    out.op = MVM_TEST_RR;
                else
                    return false;
                push_u8(rp[(size_t)r0]);
                push_u8(rp[(size_t)r1]);
                return true;
            }
            if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op1.imm.is_relative && !ins.has_hl_reloc) {
                uint32_t imm = op1.imm.is_signed ? static_cast<uint32_t>(static_cast<int32_t>(op1.imm.value.s))
                                                 : static_cast<uint32_t>(op1.imm.value.u);
                if (mn == ZYDIS_MNEMONIC_SHL || mn == ZYDIS_MNEMONIC_SHR || mn == ZYDIS_MNEMONIC_SAR ||
                    mn == ZYDIS_MNEMONIC_ROL || mn == ZYDIS_MNEMONIC_ROR) {
                    if (mn == ZYDIS_MNEMONIC_SHL)
                        out.op = MVM_SHL_RI8;
                    else if (mn == ZYDIS_MNEMONIC_SHR)
                        out.op = MVM_SHR_RI8;
                    else if (mn == ZYDIS_MNEMONIC_SAR)
                        out.op = MVM_SAR_RI8;
                    else if (mn == ZYDIS_MNEMONIC_ROL)
                        out.op = MVM_ROL_RI8;
                    else
                        out.op = MVM_ROR_RI8;
                    push_u8(rp[(size_t)r0]);
                    push_u8(static_cast<uint8_t>(imm & 0x1Fu));
                    return true;
                }
                if (mn == ZYDIS_MNEMONIC_MOV)
                    out.op = MVM_MOV_RI;
                else if (mn == ZYDIS_MNEMONIC_ADD)
                    out.op = MVM_ADD_RI;
                else if (mn == ZYDIS_MNEMONIC_SUB)
                    out.op = MVM_SUB_RI;
                else if (mn == ZYDIS_MNEMONIC_XOR)
                    out.op = MVM_XOR_RI;
                else if (mn == ZYDIS_MNEMONIC_AND)
                    out.op = MVM_AND_RI;
                else if (mn == ZYDIS_MNEMONIC_OR)
                    out.op = MVM_OR_RI;
                else if (mn == ZYDIS_MNEMONIC_CMP)
                    out.op = MVM_CMP_RI;
                else if (mn == ZYDIS_MNEMONIC_TEST)
                    out.op = MVM_TEST_RI;
                else if (mn == ZYDIS_MNEMONIC_IMUL) {
                    out.op = MVM_IMUL_RRI;
                    push_u8(rp[(size_t)r0]);
                    push_u8(rp[(size_t)r0]);
                    push_u32_raw(imm);
                    return true;
                } else {
                    return false;
                }
                push_u8(rp[(size_t)r0]);
                push_u32_raw(imm);
                return true;
            }
            return false;
        }

    } // namespace

    bool emit_x86_vm_region(const vector<X86Insn>& insns, size_t lo, size_t hi, const X86MvmEnv& env, X86MvmResult& out,
                            Ent8FastRng& rng) {
        out = X86MvmResult{};
        if (hi <= lo || hi - lo < 4u || env.pool_rva == 0u || env.pool_cnt == 0u || env.call_ctx_rva == 0u ||
            env.call_ctx_cnt == 0u || env.call_lock_rva == 0u || env.rt_key_rva == 0u) {
            return false;
        }

        unordered_map<int32_t, size_t> id_to_idx;
        id_to_idx.reserve(hi - lo);
        for (size_t i = lo; i < hi; ++i) {
            if (insns[i].id != -1)
                id_to_idx[insns[i].id] = i;
        }

        // Verify all instructions in [lo, hi) lift cleanly and locate basic block boundaries.
        array<uint8_t, 8> rp{};
        iota(rp.begin(), rp.end(), 0);
        shuffle(rp.begin(), rp.end(), rng);

        vector<bool> is_blk_hdr(hi - lo, false);
        is_blk_hdr[0] = true;
        for (size_t i = lo; i < hi; ++i) {
            const auto& xi = insns[i];
            if (xi.is_branch && xi.is_internal_branch) {
                auto tit = id_to_idx.find(xi.target_id);
                if (tit == id_to_idx.end() || tit->second < lo || tit->second >= hi)
                    return false;
                is_blk_hdr[tit->second - lo] = true;
                if (i + 1u < hi)
                    is_blk_hdr[i + 1u - lo] = true;
            } else if (xi.info.mnemonic == ZYDIS_MNEMONIC_RET) {
                if (i + 1u < hi)
                    is_blk_hdr[i + 1u - lo] = true;
            }
        }

        // Validate every single instruction before building blocks.
        vector<RawVmInsn> test_raw(hi - lo);
        for (size_t i = lo; i < hi; ++i) {
            if (!can_lift_single(insns[i], rp, env, id_to_idx, lo, hi, test_raw[i - lo]))
                return false;
        }

        // Map original instruction indices -> basic block IDs.
        vector<int32_t> insn_to_blk(hi - lo, -1);
        vector<pair<size_t, size_t>> blk_ranges;
        {
            size_t bstart = 0u;
            for (size_t k = 1u; k < hi - lo; ++k) {
                if (is_blk_hdr[k]) {
                    blk_ranges.emplace_back(bstart, k);
                    bstart = k;
                }
            }
            blk_ranges.emplace_back(bstart, hi - lo);
            for (size_t bi = 0; bi < blk_ranges.size(); ++bi) {
                for (size_t k = blk_ranges[bi].first; k < blk_ranges[bi].second; ++k)
                    insn_to_blk[k] = static_cast<int32_t>(bi);
            }
        }

        // Randomize per-region opcodes, vreg affine/XOR keys, flag key, and cipher parameters.
        array<uint8_t, MVM_COUNT> op_map{};
        array<uint8_t, 256> pool{};
        iota(pool.begin(), pool.end(), 0);
        shuffle(pool.begin(), pool.end(), rng);
        for (size_t i = 0; i < MVM_COUNT; ++i)
            op_map[i] = pool[i];

        array<uint32_t, 8> rk{};
        array<uint32_t, 8> ra{};
        for (int i = 0; i < 8; ++i) {
            const uint8_t vr = rp[(size_t)i];
            if (i == 4) {
                rk[vr] = 0u;
                ra[vr] = 0u;
            } else {
                rk[vr] = rng() | 0x01010101u;
                ra[vr] = rng() | 0x01010101u;
            }
        }
        const uint32_t flag_key = rng() | 0x01010101u;
        const uint32_t br_mask = rng() | 0x01010101u;
        const uint32_t ht_mul = (rng() | 1u) | 0x01000001u;
        const uint32_t ht_k = rng() | 0x01010101u;
        const uint32_t ks_mul = (rng() | 1u) | 0x01000001u;
        const uint32_t ks_add = rng() | 0x01010101u;
        const uint8_t bc_salt = static_cast<uint8_t>((rng() & 0xFFu) | 0x13u);
        uint8_t bc_mul = static_cast<uint8_t>((rng() & 0xFEu) | 1u);
        if (bc_mul == 1u)
            bc_mul = 0xB5u;
        uint8_t bc_mul_inv = 1u;
        for (int i = 0; i < 4; ++i)
            bc_mul_inv = static_cast<uint8_t>(bc_mul_inv * static_cast<uint8_t>(2u - bc_mul * bc_mul_inv));
        const uint32_t mba_add_v = rng() % 2u;
        const uint32_t mba_sub_v = rng() % 2u;
        const uint32_t mba_xor_v = rng() % 2u;

        // Build basic blocks with greedy superoperator fusion + explicit re-keyed JMPs on fall-through.
        vector<VmBlock> blocks(blk_ranges.size());
        array<bool, MVM_COUNT> used{};
        uint32_t super_cnt = 0u;
        auto push_u32_into = [](vector<uint8_t>& v, uint32_t x) {
            v.push_back(static_cast<uint8_t>(x));
            v.push_back(static_cast<uint8_t>(x >> 8));
            v.push_back(static_cast<uint8_t>(x >> 16));
            v.push_back(static_cast<uint8_t>(x >> 24));
        };

        // Pick one opaque register that isn't ESP.
        const uint8_t opq_vr = rp[static_cast<size_t>((rng() % 3u) + 0u)]; // eax/ecx/edx slot
        const uint32_t n_real_blks = static_cast<uint32_t>(blk_ranges.size());
        vector<int32_t> decoy_blk_ids;

        for (size_t bi = 0; bi < n_real_blks; ++bi) {
            blocks[bi].blk_key = rng() | 0x01010101u;
            const size_t ks = blk_ranges[bi].first;
            const size_t ke = blk_ranges[bi].second;

            // Optional bytecode-level opaque branch to a dead encrypted block.
            if (bi < n_real_blks && (bi == 0u || (rng() % 3u) == 0u) && decoy_blk_ids.size() < 2u) {
                const int32_t dbid = static_cast<int32_t>(blocks.size());
                VmBlock db{};
                db.blk_key = rng() | 0x01010101u;
                RawVmInsn d1{};
                d1.op = MVM_DECOY_ALU;
                d1.payload.push_back(static_cast<uint8_t>(rng() & 7u));
                push_u32_into(d1.payload, rng());
                used[MVM_DECOY_ALU] = true;
                db.insns.push_back(move(d1));
                RawVmInsn dj{};
                dj.op = MVM_JMP;
                dj.branch_blk = static_cast<int32_t>(bi);
                dj.br_pc_off = 0u;
                push_u32_into(dj.payload, 0u);
                dj.br_key_off = 4u;
                push_u32_into(dj.payload, 0u);
                used[MVM_JMP] = true;
                db.insns.push_back(move(dj));
                blocks.push_back(move(db));
                decoy_blk_ids.push_back(dbid);

                RawVmInsn oj{};
                oj.op = MVM_OPAQUE_JCC;
                oj.payload.push_back(opq_vr);
                oj.branch_blk = dbid;
                oj.br_pc_off = 1u;
                push_u32_into(oj.payload, 0u);
                oj.br_key_off = 5u;
                push_u32_into(oj.payload, 0u);
                used[MVM_OPAQUE_JCC] = true;
                blocks[bi].insns.push_back(move(oj));
            }

            for (size_t k = ks; k < ke; ++k) {
                auto& r0 = test_raw[k];
                // Superoperator 1: MOVZX_R8_M(dst, mem) + INC(idx) (when mem uses idx)
                if (k + 1u < ke && r0.op == MVM_MOVZX_R8_M && test_raw[k + 1u].op == MVM_INC_R) {
                    const uint8_t dst = r0.payload[0];
                    const uint8_t inc_vr = test_raw[k + 1u].payload[0];
                    if (dst != inc_vr) {
                        RawVmInsn s{};
                        s.op = MVM_SUP_LOADZX8_INC;
                        s.payload = r0.payload;
                        s.payload.push_back(inc_vr);
                        used[s.op] = true;
                        blocks[bi].insns.push_back(move(s));
                        ++super_cnt;
                        ++k;
                        continue;
                    }
                }
                // Superoperator 2: MOV_RM8L(dst, [base]) + INC(base) + TEST_R8L_R8L(dst, dst)
                if (k + 2u < ke && r0.op == MVM_MOV_RM8L && test_raw[k + 1u].op == MVM_INC_R &&
                    test_raw[k + 2u].op == MVM_TEST_R8L_R8L) {
                    const uint8_t dst = r0.payload[0];
                    const uint8_t base_vr = r0.payload[1];
                    const uint8_t idx_vr = r0.payload[2];
                    const uint8_t inc_vr = test_raw[k + 1u].payload[0];
                    const uint8_t t0 = test_raw[k + 2u].payload[0];
                    const uint8_t t1 = test_raw[k + 2u].payload[1];
                    if (idx_vr == 0xFFu && base_vr != 0xFFu && base_vr == inc_vr && dst != base_vr && t0 == dst &&
                        t1 == dst && r0.payload[4] == 0u && r0.payload[5] == 0u && r0.payload[6] == 0u &&
                        r0.payload[7] == 0u && r0.payload[3] == 0u) {
                        RawVmInsn s{};
                        s.op = MVM_SUP_LOAD8_INC_TEST;
                        s.payload.push_back(dst);
                        s.payload.push_back(base_vr);
                        used[s.op] = true;
                        blocks[bi].insns.push_back(move(s));
                        ++super_cnt;
                        k += 2u;
                        continue;
                    }
                }
                // Superoperator 3: XOR_RR(r_a, r_b) + IMUL_RRI(r_dst, r_a, imm)
                if (k + 1u < ke && r0.op == MVM_XOR_RR && test_raw[k + 1u].op == MVM_IMUL_RRI) {
                    const uint8_t ra0 = r0.payload[0];
                    const uint8_t rb0 = r0.payload[1];
                    const uint8_t dst = test_raw[k + 1u].payload[0];
                    const uint8_t src = test_raw[k + 1u].payload[1];
                    if (src == ra0 && ra0 != rp[4] && rb0 != rp[4] && dst != rp[4]) {
                        RawVmInsn s{};
                        s.op = MVM_SUP_XOR_IMUL_RRI;
                        s.payload.push_back(ra0);
                        s.payload.push_back(rb0);
                        s.payload.push_back(dst);
                        s.payload.insert(s.payload.end(), test_raw[k + 1u].payload.begin() + 2,
                                         test_raw[k + 1u].payload.end());
                        used[s.op] = true;
                        blocks[bi].insns.push_back(move(s));
                        ++super_cnt;
                        ++k;
                        continue;
                    }
                }
                // Superoperator 4: ADD_RR(r_a, r_b) + ADD_RI(r_b, imm)
                if (k + 1u < ke && r0.op == MVM_ADD_RR && test_raw[k + 1u].op == MVM_ADD_RI) {
                    const uint8_t ra0 = r0.payload[0];
                    const uint8_t rb0 = r0.payload[1];
                    if (test_raw[k + 1u].payload[0] == rb0 && ra0 != rb0 && ra0 != rp[4] && rb0 != rp[4]) {
                        RawVmInsn s{};
                        s.op = MVM_SUP_ADD_ADD_RI;
                        s.payload.push_back(ra0);
                        s.payload.push_back(rb0);
                        s.payload.insert(s.payload.end(), test_raw[k + 1u].payload.begin() + 1,
                                         test_raw[k + 1u].payload.end());
                        used[s.op] = true;
                        blocks[bi].insns.push_back(move(s));
                        ++super_cnt;
                        ++k;
                        continue;
                    }
                }
                // Superoperator 5: INC_R(r0) + CMP_RR(r0, r1)
                if (k + 1u < ke && r0.op == MVM_INC_R && test_raw[k + 1u].op == MVM_CMP_RR &&
                    test_raw[k + 1u].payload[0] == r0.payload[0]) {
                    RawVmInsn s{};
                    s.op = MVM_SUP_INC_CMP_RR;
                    s.payload.push_back(r0.payload[0]);
                    s.payload.push_back(test_raw[k + 1u].payload[1]);
                    used[s.op] = true;
                    blocks[bi].insns.push_back(move(s));
                    ++super_cnt;
                    ++k;
                    continue;
                }
                // Superoperator 6: XOR_RI(r0, imm) + MOVZX_R16_R(r1, r0)
                if (k + 1u < ke && r0.op == MVM_XOR_RI && test_raw[k + 1u].op == MVM_MOVZX_R16_R &&
                    test_raw[k + 1u].payload[1] == r0.payload[0]) {
                    RawVmInsn s{};
                    s.op = MVM_SUP_XOR_MOVZX16;
                    s.payload.push_back(r0.payload[0]);
                    s.payload.push_back(test_raw[k + 1u].payload[0]);
                    s.payload.insert(s.payload.end(), r0.payload.begin() + 1, r0.payload.end());
                    used[s.op] = true;
                    blocks[bi].insns.push_back(move(s));
                    ++super_cnt;
                    ++k;
                    continue;
                }

                // Regular instruction.
                if (r0.op == MVM_JMP || r0.op == MVM_JCC) {
                    const auto& xi = insns[lo + k];
                    auto tit = id_to_idx.find(xi.target_id);
                    r0.branch_blk = insn_to_blk[tit->second - lo];
                }
                used[r0.op] = true;
                blocks[bi].insns.push_back(r0);
            }

            // Ensure explicit re-keyed JMP on fall-through (or VMEXIT at end of partial region).
            const auto& last_orig = insns[lo + ke - 1u];
            const bool ends_term = (last_orig.info.mnemonic == ZYDIS_MNEMONIC_RET ||
                                    (last_orig.info.mnemonic == ZYDIS_MNEMONIC_JMP && last_orig.is_internal_branch));
            if (!ends_term) {
                if (bi + 1u < n_real_blks) {
                    RawVmInsn fj{};
                    fj.op = MVM_JMP;
                    fj.branch_blk = static_cast<int32_t>(bi + 1u);
                    fj.br_pc_off = 0u;
                    push_u32_into(fj.payload, 0u);
                    fj.br_key_off = 4u;
                    push_u32_into(fj.payload, 0u);
                    used[MVM_JMP] = true;
                    blocks[bi].insns.push_back(move(fj));
                } else if (env.has_exit_target) {
                    RawVmInsn ex{};
                    ex.op = MVM_VMEXIT;
                    push_u32_into(ex.payload, env.exit_target_rva);
                    used[MVM_VMEXIT] = true;
                    blocks[bi].insns.push_back(move(ex));
                } else {
                    return false;
                }
            }
        }

        // Shuffle physical block order in bytecode so linear reading doesn't even follow CFG order.
        vector<size_t> blk_order(blocks.size());
        iota(blk_order.begin(), blk_order.end(), 0u);
        if (blk_order.size() > 2u)
            shuffle(blk_order.begin() + 1, blk_order.end(), rng);

        // Pass 1: flatten plaintext bytecode & record block start PCs.
        vector<uint8_t> plain_bc;
        for (size_t bi : blk_order) {
            blocks[bi].start_pc = plain_bc.size();
            for (auto& ri : blocks[bi].insns) {
                ri.br_pc_off += plain_bc.size() + 1u;
                ri.br_key_off += plain_bc.size() + 1u;
                plain_bc.push_back(op_map[ri.op]);
                plain_bc.insert(plain_bc.end(), ri.payload.begin(), ri.payload.end());
            }
            blocks[bi].end_pc = plain_bc.size();
        }
        if (plain_bc.size() > 16384u)
            return false;

        // Patch branch target PCs (XOR br_mask) and target block keys.
        for (size_t bi = 0; bi < blocks.size(); ++bi) {
            for (const auto& ri : blocks[bi].insns) {
                if (ri.branch_blk >= 0) {
                    const uint32_t tpc = static_cast<uint32_t>(blocks[(size_t)ri.branch_blk].start_pc) ^ br_mask;
                    const uint32_t tkey = blocks[(size_t)ri.branch_blk].blk_key;
                    memcpy(plain_bc.data() + ri.br_pc_off, &tpc, 4u);
                    memcpy(plain_bc.data() + ri.br_key_off, &tkey, 4u);
                }
            }
        }

        // Pass 2: encrypt each basic block independently from (blk_key[b] ^ rt_key_expected) with plaintext feedback.
        vector<uint8_t> enc_bc(plain_bc.size());
        for (size_t bi = 0; bi < blocks.size(); ++bi) {
            uint32_t ks = blocks[bi].blk_key ^ env.rt_key_expected;
            for (size_t p = blocks[bi].start_pc; p < blocks[bi].end_pc; ++p) {
                const uint8_t pb = plain_bc[p];
                const uint8_t kb = static_cast<uint8_t>(ks ^ (ks >> 16));
                enc_bc[p] = static_cast<uint8_t>(((static_cast<uint8_t>(pb + bc_salt)) ^ kb) * bc_mul);
                ks = _rotl(ks * ks_mul + ks_add, 7) ^ static_cast<uint32_t>(pb);
            }
        }

        // Emit self-contained PIC threaded VM blob (zero stack pushes in handlers!).
        asmjit::Environment aenv(asmjit::Arch::kX86);
        asmjit::CodeHolder ch;
        ch.init(aenv);
        asmjit::x86::Assembler a(&ch);
        namespace x = asmjit::x86;

        // Blob layout:
        //   [0x00 ..] vm_entry -> claims slot, encodes regs, initializes vip/vkeystate/htab/bc, dispatches!
        //   [..]      direct-threaded handlers (each ends with inlined next-op decrypt + htab jump!)
        //   [..]      rk[8] (32B, masked) + ra[8] (32B, masked) + htab[256] (1024B, masked relative offsets)
        //   [..]      enc_bc
        const uint32_t tbl_mask = rng() | 0x01010101u;
        asmjit::Label vm_entry = a.newLabel();
        asmjit::Label trap_lbl = a.newLabel();
        asmjit::Label rk_lbl = a.newLabel();
        asmjit::Label ra_lbl = a.newLabel();
        asmjit::Label htab_lbl = a.newLabel();
        asmjit::Label bc_lbl = a.newLabel();
        asmjit::Label pic_entry = a.newLabel();
        array<asmjit::Label, MVM_COUNT> h_lbl{};
        for (size_t i = 0; i < MVM_COUNT; ++i) {
            if (used[i])
                h_lbl[i] = a.newLabel();
        }

        // Clobbers eax, ebx, ecx, edx; preserves esi, edi, esp, ebp. Returns plain byte in al (eax zero-ext).
        auto emit_next_byte = [&]() {
            a.movzx(x::eax, x::byte_ptr(x::edi));
            a.inc(x::edi);
            a.imul(x::eax, x::eax, static_cast<int32_t>(static_cast<uint32_t>(bc_mul_inv)));
            a.mov(x::edx, x::dword_ptr(x::esi, kSlotKey));
            a.mov(x::ecx, x::edx);
            a.shr(x::ecx, 16);
            a.xor_(x::ecx, x::edx);
            a.xor_(x::al, x::cl);
            a.sub(x::al, bc_salt);
            a.movzx(x::eax, x::al);
            a.imul(x::edx, x::edx, static_cast<int32_t>(ks_mul));
            a.add(x::edx, static_cast<int32_t>(ks_add));
            a.rol(x::edx, 7);
            a.xor_(x::edx, x::eax);
            a.mov(x::dword_ptr(x::esi, kSlotKey), x::edx);
        };

        auto emit_read_u32 = [&]() {
            // Reads 4 bytes into kSlotScr5, returns in eax.
            for (int b = 0; b < 4; ++b) {
                emit_next_byte();
                a.mov(x::byte_ptr(x::esi, kSlotScr5 + b), x::al);
            }
            a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr5));
        };

        // Inlined direct-threaded dispatch tail (zero central dispatcher loop!).
        auto emit_dispatch = [&]() {
            emit_next_byte();
            a.mov(x::edx, x::eax);
            a.imul(x::edx, x::edx, static_cast<int32_t>(ht_mul));
            a.add(x::edx, static_cast<int32_t>(ht_k));
            a.mov(x::ecx, x::dword_ptr(x::esi, kSlotHtabBase));
            a.mov(x::eax, x::dword_ptr(x::ecx, x::eax, 2));
            a.xor_(x::eax, x::edx);
            a.add(x::eax, x::dword_ptr(x::esi, kSlotVmBase));
            a.jmp(x::eax);
        };

        constexpr int32_t kBlobRkOff = 0x08;
        constexpr int32_t kBlobRaOff = 0x28;
        constexpr int32_t kBlobHtabOffPtr = 0x48;
        constexpr int32_t kBlobBcOffPtr = 0x4C;
        vector<uint32_t> blob_rva_patches;

        a.jmp(vm_entry);
        a.align(asmjit::AlignMode::kData, 8);
        a.bind(rk_lbl);
        for (int i = 0; i < 8; ++i)
            a.dd(rk[(size_t)i] ^ tbl_mask);
        a.bind(ra_lbl);
        for (int i = 0; i < 8; ++i)
            a.dd(ra[(size_t)i] ^ tbl_mask);
        a.dd(0); // patched with htab offset from vm_base
        a.dd(0); // patched with bc offset from vm_base

        auto load_vr = [&](const x::Gp& dst, const x::Gp& vr_idx, const x::Gp& tmp1, const x::Gp& tmp2) {
            asmjit::Label is_sp = a.newLabel(), done = a.newLabel();
            a.cmp(vr_idx, static_cast<int32_t>(rp[4]));
            a.je(is_sp);
            a.mov(dst, x::dword_ptr(x::esi, vr_idx, 2));
            a.mov(tmp1, x::dword_ptr(x::esi, kSlotVmBase));
            a.mov(tmp2, x::dword_ptr(tmp1, vr_idx, 2, kBlobRaOff));
            a.xor_(tmp2, static_cast<int32_t>(tbl_mask));
            a.sub(dst, tmp2);
            a.mov(tmp2, x::dword_ptr(tmp1, vr_idx, 2, kBlobRkOff));
            a.xor_(tmp2, static_cast<int32_t>(tbl_mask));
            a.xor_(dst, tmp2);
            a.jmp(done);
            a.bind(is_sp);
            a.mov(dst, x::esp);
            a.bind(done);
        };
        auto store_vr = [&](const x::Gp& vr_idx, const x::Gp& val, const x::Gp& tmp1, const x::Gp& tmp2) {
            asmjit::Label is_sp = a.newLabel(), done = a.newLabel();
            a.cmp(vr_idx, static_cast<int32_t>(rp[4]));
            a.je(is_sp);
            a.mov(tmp1, x::dword_ptr(x::esi, kSlotVmBase));
            a.mov(tmp2, x::dword_ptr(tmp1, vr_idx, 2, kBlobRkOff));
            a.xor_(tmp2, static_cast<int32_t>(tbl_mask));
            a.xor_(val, tmp2);
            a.mov(tmp2, x::dword_ptr(tmp1, vr_idx, 2, kBlobRaOff));
            a.xor_(tmp2, static_cast<int32_t>(tbl_mask));
            a.add(val, tmp2);
            a.mov(x::dword_ptr(x::esi, vr_idx, 2), val);
            a.jmp(done);
            a.bind(is_sp);
            a.mov(x::esp, val);
            a.bind(done);
        };
        auto save_flags = [&](const x::Gp& tmp) {
            a.pushfd();
            a.pop(tmp);
            a.xor_(tmp, static_cast<int32_t>(flag_key));
            a.mov(x::dword_ptr(x::esi, kSlotFlags), tmp);
        };
        auto save_flags_keep_cf = [&](const x::Gp& tmp1, const x::Gp& tmp2) {
            a.pushfd();
            a.pop(tmp1);
            a.and_(tmp1, ~1);
            a.mov(tmp2, x::dword_ptr(x::esi, kSlotFlags));
            a.xor_(tmp2, static_cast<int32_t>(flag_key));
            a.and_(tmp2, 1);
            a.or_(tmp1, tmp2);
            a.xor_(tmp1, static_cast<int32_t>(flag_key));
            a.mov(x::dword_ptr(x::esi, kSlotFlags), tmp1);
        };
        // Reads MemSpec from bytecode into kSlotScr0 (computed EA in eax). Clobbers eax,ebx,ecx,edx,ebp.
        auto emit_read_ea = [&]() {
            emit_next_byte(); // base_vr
            a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
            emit_next_byte(); // idx_vr
            a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
            emit_next_byte(); // scale | (is_rva << 4)
            a.mov(x::dword_ptr(x::esi, kSlotScr2), x::eax);
            emit_read_u32(); // disp -> eax
            a.mov(x::dword_ptr(x::esi, kSlotScr3), x::eax);
            // Compute EA in scr3 (note: if base_vr == ESP, caller esp is live + exact!).
            asmjit::Label no_rva = a.newLabel(), no_base = a.newLabel(), no_idx = a.newLabel();
            a.test(x::dword_ptr(x::esi, kSlotScr2), 0x10);
            a.jz(no_rva);
            a.mov(x::eax, x::dword_ptr(x::esi, kSlotImgBase));
            a.add(x::dword_ptr(x::esi, kSlotScr3), x::eax);
            a.bind(no_rva);
            a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
            a.cmp(x::ecx, 0xFF);
            a.je(no_base);
            load_vr(x::eax, x::ecx, x::ebx, x::edx);
            a.add(x::dword_ptr(x::esi, kSlotScr3), x::eax);
            a.bind(no_base);
            a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr1));
            a.cmp(x::ecx, 0xFF);
            a.je(no_idx);
            load_vr(x::eax, x::ecx, x::ebx, x::edx);
            a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr2));
            a.and_(x::ecx, 3);
            a.shl(x::eax, x::cl);
            a.add(x::dword_ptr(x::esi, kSlotScr3), x::eax);
            a.bind(no_idx);
            a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr3));
        };

        // VM Entry: blob[0] is reached via `jmp` from entry_bytes (exact caller ESP + regs + flags intact!).
        // Entry bytes already put `img_base`? NO! Pure PIC: derive vm_base and img_base via call/pop!
        a.bind(vm_entry);
        a.pushfd();
        a.push(x::eax);
        a.push(x::ebx);
        a.push(x::ecx);
        a.push(x::edx);
        a.push(x::esi);
        a.push(x::edi);
        a.push(x::ebp);
        // Stack: [0]=ebp [4]=edi [8]=esi [12]=edx [16]=ecx [20]=ebx [24]=eax [28]=eflags [32]=caller_esp
        // Compute vm_base (blob[0] VA) into ebp, img_base into ebx.
        // Entry stub sets NO regs; entry stub places `blob_rva`? Even cleaner: entry_bytes does:
        //   push <blob_rva>; jmp blob[0]   Wait — NO, shifts esp by 4 for caller!
        // Instead: patch imm32 `blob_rva` inside vm_entry AFTER we know our blob_rva? We DON'T know blob_rva inside
        // emit_x86_vm_region!
        // So entry_bytes pushes NOTHING — wait: X86Backend writes `blob_rva` into a 4-byte slot right after jmp?
        // YES! `entry_bytes` is placed at `xf.new_rva`, calls `blob[0]`? No, `jmp blob[0]`; and in X86MultiVM,
        // `vm_entry` reads `kBlobImgDelta` patched at `blob[0x50]` (NO — `entry_bytes` puts `blob_rva`? Even simpler:
        // pass `uint32_t blob_rva` directly in `X86MvmEnv` — wait, `X86Backend` knows `blob_rva` right before calling
        // `emit_x86_vm_region` because we align `xf.new_rva` to 16B or 0x1000!).
        // Wait — check! `vm_entry` needs `img_base = vm_base - blob_rva`, so we just embed a sentinel `0x5EEDBEEF`
        // patched by X86Backend (via `out.vm_base_rva_imm_off`!). Zero coupling, 100% reloc-free!
        a.call(pic_entry);
        a.bind(pic_entry);
        const uint32_t pic_entry_off = static_cast<uint32_t>(ch.textSection()->buffer().size());
        a.pop(x::ebp);
        a.sub(x::ebp, static_cast<int32_t>(pic_entry_off)); // ebp = vm_base (VA of blob[0])
        a.mov(x::ebx, x::ebp);
        a.sub(x::ebx, static_cast<int32_t>(0x5EEDBEEFu)); // patched with blob_rva -> ebx = img_base!
        blob_rva_patches.push_back(static_cast<uint32_t>(ch.textSection()->buffer().size()) - 4u);

        // Claim free slot from pool via atomic lock cmpxchg (spin/scan over pool_cnt slots).
        asmjit::Label claim_outer = a.newLabel(), claim_loop = a.newLabel(), claim_got = a.newLabel();
        a.bind(claim_outer);
        a.lea(x::esi, x::dword_ptr(x::ebx, static_cast<int32_t>(env.pool_rva)));
        a.mov(x::ecx, static_cast<int32_t>(env.pool_cnt));
        a.bind(claim_loop);
        a.xor_(x::eax, x::eax);
        a.mov(x::edx, 1);
        a.lock().cmpxchg(x::dword_ptr(x::esi, kSlotUsed), x::edx);
        a.jz(claim_got);
        a.add(x::esi, static_cast<int32_t>(kSlotSize));
        a.dec(x::ecx);
        a.jnz(claim_loop);
        a.pause();
        a.jmp(claim_outer);
        a.bind(claim_got);

        a.mov(x::dword_ptr(x::esi, kSlotVmBase), x::ebp);
        a.mov(x::dword_ptr(x::esi, kSlotImgBase), x::ebx);
        a.mov(x::eax, x::dword_ptr(x::ebp, kBlobHtabOffPtr));
        a.add(x::eax, x::ebp);
        a.mov(x::dword_ptr(x::esi, kSlotHtabBase), x::eax);
        a.mov(x::eax, x::dword_ptr(x::ebp, kBlobBcOffPtr));
        a.add(x::eax, x::ebp);
        a.mov(x::dword_ptr(x::esi, kSlotBcBase), x::eax);
        a.mov(x::eax, x::dword_ptr(x::ebx, static_cast<int32_t>(env.rt_key_rva)));
        a.mov(x::dword_ptr(x::esi, kSlotRtKey), x::eax);
        a.xor_(x::eax, static_cast<int32_t>(blocks[0].blk_key));
        a.mov(x::dword_ptr(x::esi, kSlotKey), x::eax);
        a.mov(x::edi, x::dword_ptr(x::esi, kSlotBcBase));
        a.add(x::edi, static_cast<int32_t>(blocks[0].start_pc));

        // Copy saved native regs into encoded vreg slots (esp stays untouched after add esp, 32!).
        static constexpr int kStackOff[8] = {24, 16, 12, 20, -1, 0, 8, 4}; // eax,ecx,edx,ebx,esp,ebp,esi,edi
        for (int i = 0; i < 8; ++i) {
            if (i == 4)
                continue;
            const uint8_t vr = rp[(size_t)i];
            a.mov(x::eax, x::dword_ptr(x::esp, kStackOff[i]));
            a.xor_(x::eax, static_cast<int32_t>(rk[vr]));
            a.add(x::eax, static_cast<int32_t>(ra[vr]));
            a.mov(x::dword_ptr(x::esi, vr * 4), x::eax);
        }
        a.mov(x::eax, x::dword_ptr(x::esp, 28));
        a.xor_(x::eax, static_cast<int32_t>(flag_key));
        a.mov(x::dword_ptr(x::esi, kSlotFlags), x::eax);
        a.add(x::esp, 32); // EXACT real caller ESP restored!
        emit_dispatch();

        // Randomize handler emission order so handler layout changes every build.
        vector<size_t> h_order;
        for (size_t i = 0; i < MVM_COUNT; ++i) {
            if (used[i])
                h_order.push_back(i);
        }
        shuffle(h_order.begin(), h_order.end(), rng);

        // Helpers for common operand encodings.
        auto emit_mba_add = [&](const x::Gp& dst, const x::Gp& src, const x::Gp& tmp) {
            if (mba_add_v == 0u) {
                a.mov(tmp, dst);
                a.and_(tmp, src);
                a.xor_(dst, src);
                a.shl(tmp, 1);
                a.add(dst, tmp);
            } else {
                a.mov(tmp, dst);
                a.and_(tmp, src);
                a.or_(dst, src);
                a.add(dst, tmp);
            }
        };
        auto emit_mba_sub = [&](const x::Gp& dst, const x::Gp& src, const x::Gp& tmp) {
            if (mba_sub_v == 0u) {
                a.mov(tmp, dst);
                a.not_(tmp);
                a.and_(tmp, src);
                a.xor_(dst, src);
                a.shl(tmp, 1);
                a.sub(dst, tmp);
            } else {
                a.not_(dst);
                a.add(dst, src);
                a.not_(dst);
            }
        };
        auto emit_mba_xor = [&](const x::Gp& dst, const x::Gp& src, const x::Gp& tmp) {
            if (mba_xor_v == 0u) {
                a.mov(tmp, dst);
                a.and_(tmp, src);
                a.or_(dst, src);
                a.sub(dst, tmp);
            } else {
                a.mov(tmp, dst);
                a.and_(tmp, src);
                a.add(dst, src);
                a.shl(tmp, 1);
                a.sub(dst, tmp);
            }
        };

        for (size_t hi_op : h_order) {
            const auto op = static_cast<MvmOp>(hi_op);
            a.bind(h_lbl[hi_op]);
            switch (op) {
            case MVM_MOV_RR:
            case MVM_ADD_RR:
            case MVM_SUB_RR:
            case MVM_XOR_RR:
            case MVM_AND_RR:
            case MVM_OR_RR:
            case MVM_IMUL_RR:
            case MVM_CMP_RR:
            case MVM_TEST_RR:
            case MVM_MOV_R16_R16:
            case MVM_ADD_R16_R16:
            case MVM_XOR_R16_R16:
            case MVM_MOVZX_R16_R:
            case MVM_MOVZX_R8L_R:
            case MVM_TEST_R8L_R8L: {
                emit_next_byte(); // dst_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_next_byte(); // src_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                // scr2 = decoded src, scr3 = decoded dst
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr1));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.mov(x::dword_ptr(x::esi, kSlotScr2), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.mov(x::ebx, x::dword_ptr(x::esi, kSlotScr2)); // eax=dst, ebx=src
                if (op == MVM_MOV_RR) {
                    a.mov(x::eax, x::ebx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_ADD_RR) {
                    // Use native add only when flags matter (we compute MBA value in scr3 and real flags in eax).
                    a.mov(x::edx, x::eax);
                    a.add(x::edx, x::ebx);
                    save_flags(x::ecx);
                    emit_mba_add(x::eax, x::ebx, x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_SUB_RR) {
                    a.mov(x::edx, x::eax);
                    a.sub(x::edx, x::ebx);
                    save_flags(x::ecx);
                    emit_mba_sub(x::eax, x::ebx, x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_XOR_RR) {
                    a.mov(x::edx, x::eax);
                    a.xor_(x::edx, x::ebx);
                    save_flags(x::ecx);
                    emit_mba_xor(x::eax, x::ebx, x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_AND_RR) {
                    a.and_(x::eax, x::ebx);
                    save_flags(x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_OR_RR) {
                    a.or_(x::eax, x::ebx);
                    save_flags(x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_IMUL_RR) {
                    a.imul(x::eax, x::ebx);
                    save_flags(x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_CMP_RR) {
                    a.cmp(x::eax, x::ebx);
                    save_flags(x::ecx);
                } else if (op == MVM_TEST_RR) {
                    a.test(x::eax, x::ebx);
                    save_flags(x::ecx);
                } else if (op == MVM_MOV_R16_R16) {
                    a.mov(x::ax, x::bx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_ADD_R16_R16) {
                    a.add(x::ax, x::bx);
                    save_flags(x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_XOR_R16_R16) {
                    a.xor_(x::ax, x::bx);
                    save_flags(x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_MOVZX_R16_R) {
                    a.movzx(x::eax, x::bx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_MOVZX_R8L_R) {
                    a.movzx(x::eax, x::bl);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_TEST_R8L_R8L) {
                    a.test(x::al, x::bl);
                    save_flags(x::ecx);
                }
                emit_dispatch();
                break;
            }
            case MVM_MOV_RI:
            case MVM_ADD_RI:
            case MVM_SUB_RI:
            case MVM_XOR_RI:
            case MVM_AND_RI:
            case MVM_OR_RI:
            case MVM_CMP_RI:
            case MVM_TEST_RI: {
                emit_next_byte(); // dst_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_read_u32(); // imm -> eax
                a.mov(x::dword_ptr(x::esi, kSlotScr2), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.mov(x::ebx, x::dword_ptr(x::esi, kSlotScr2));
                if (op == MVM_MOV_RI) {
                    a.mov(x::eax, x::ebx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_ADD_RI) {
                    a.mov(x::edx, x::eax);
                    a.add(x::edx, x::ebx);
                    save_flags(x::ecx);
                    emit_mba_add(x::eax, x::ebx, x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_SUB_RI) {
                    a.mov(x::edx, x::eax);
                    a.sub(x::edx, x::ebx);
                    save_flags(x::ecx);
                    emit_mba_sub(x::eax, x::ebx, x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_XOR_RI) {
                    a.mov(x::edx, x::eax);
                    a.xor_(x::edx, x::ebx);
                    save_flags(x::ecx);
                    emit_mba_xor(x::eax, x::ebx, x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_AND_RI) {
                    a.and_(x::eax, x::ebx);
                    save_flags(x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_OR_RI) {
                    a.or_(x::eax, x::ebx);
                    save_flags(x::ecx);
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                    store_vr(x::ecx, x::eax, x::ebx, x::edx);
                } else if (op == MVM_CMP_RI) {
                    a.cmp(x::eax, x::ebx);
                    save_flags(x::ecx);
                } else {
                    a.test(x::eax, x::ebx);
                    save_flags(x::ecx);
                }
                emit_dispatch();
                break;
            }
            case MVM_IMUL_RRI: {
                emit_next_byte(); // dst_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_next_byte(); // src_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                emit_read_u32(); // imm -> eax
                a.mov(x::dword_ptr(x::esi, kSlotScr2), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr1));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.imul(x::eax, x::dword_ptr(x::esi, kSlotScr2));
                save_flags(x::ecx);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                emit_dispatch();
                break;
            }
            case MVM_SHL_RI8:
            case MVM_SHR_RI8:
            case MVM_SAR_RI8:
            case MVM_ROL_RI8:
            case MVM_ROR_RI8:
            case MVM_SHL_R16_I8:
            case MVM_SHR_R16_I8: {
                emit_next_byte(); // dst_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_next_byte(); // shift cnt
                a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr1));
                a.mov(x::ebx, x::dword_ptr(x::esi, kSlotFlags));
                a.xor_(x::ebx, static_cast<int32_t>(flag_key));
                a.push(x::ebx);
                a.popfd();
                if (op == MVM_SHL_RI8)
                    a.shl(x::eax, x::cl);
                else if (op == MVM_SHR_RI8)
                    a.shr(x::eax, x::cl);
                else if (op == MVM_SAR_RI8)
                    a.sar(x::eax, x::cl);
                else if (op == MVM_ROL_RI8)
                    a.rol(x::eax, x::cl);
                else if (op == MVM_ROR_RI8)
                    a.ror(x::eax, x::cl);
                else if (op == MVM_SHL_R16_I8)
                    a.shl(x::ax, x::cl);
                else
                    a.shr(x::ax, x::cl);
                save_flags(x::ecx);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                emit_dispatch();
                break;
            }
            case MVM_INC_R:
            case MVM_DEC_R:
            case MVM_NEG_R:
            case MVM_NOT_R: {
                emit_next_byte(); // dst_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                a.mov(x::ecx, x::eax);
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                if (op == MVM_INC_R) {
                    a.inc(x::eax);
                    save_flags_keep_cf(x::ebx, x::edx);
                } else if (op == MVM_DEC_R) {
                    a.dec(x::eax);
                    save_flags_keep_cf(x::ebx, x::edx);
                } else if (op == MVM_NEG_R) {
                    a.neg(x::eax);
                    save_flags(x::ebx);
                } else {
                    a.not_(x::eax);
                }
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                emit_dispatch();
                break;
            }
            case MVM_MOV_RM32:
            case MVM_MOV_RM16:
            case MVM_MOV_RM8L:
            case MVM_MOVZX_R8_M:
            case MVM_MOVZX_R16_M:
            case MVM_LEA_R32: {
                emit_next_byte(); // dst_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr4), x::eax);
                emit_read_ea(); // eax = EA
                if (op == MVM_MOV_RM32) {
                    a.mov(x::eax, x::dword_ptr(x::eax));
                } else if (op == MVM_MOV_RM16) {
                    a.mov(x::bx, x::word_ptr(x::eax));
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr4));
                    load_vr(x::eax, x::ecx, x::ebp, x::edx);
                    a.mov(x::ax, x::bx);
                } else if (op == MVM_MOV_RM8L) {
                    a.mov(x::bl, x::byte_ptr(x::eax));
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr4));
                    load_vr(x::eax, x::ecx, x::ebp, x::edx);
                    a.mov(x::al, x::bl);
                } else if (op == MVM_MOVZX_R8_M) {
                    a.movzx(x::eax, x::byte_ptr(x::eax));
                } else if (op == MVM_MOVZX_R16_M) {
                    a.movzx(x::eax, x::word_ptr(x::eax));
                }
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr4));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                emit_dispatch();
                break;
            }
            case MVM_MOV_MR32:
            case MVM_MOV_MR16:
            case MVM_MOV_MR8L: {
                emit_next_byte(); // src_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr4), x::eax);
                emit_read_ea(); // eax = EA
                a.mov(x::dword_ptr(x::esi, kSlotScr3), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr4));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr3));
                if (op == MVM_MOV_MR32)
                    a.mov(x::dword_ptr(x::ecx), x::eax);
                else if (op == MVM_MOV_MR16)
                    a.mov(x::word_ptr(x::ecx), x::ax);
                else
                    a.mov(x::byte_ptr(x::ecx), x::al);
                emit_dispatch();
                break;
            }
            case MVM_MOV_MI32:
            case MVM_CMP_M32_I: {
                emit_read_ea();
                a.mov(x::dword_ptr(x::esi, kSlotScr4), x::eax);
                emit_read_u32();
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr4));
                if (op == MVM_MOV_MI32) {
                    a.mov(x::dword_ptr(x::ecx), x::eax);
                } else {
                    a.cmp(x::dword_ptr(x::ecx), x::eax);
                    save_flags(x::ebx);
                }
                emit_dispatch();
                break;
            }
            case MVM_PUSH_R: {
                emit_next_byte();
                a.mov(x::ecx, x::eax);
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.push(x::eax);
                emit_dispatch();
                break;
            }
            case MVM_PUSH_I: {
                emit_read_u32();
                a.push(x::eax);
                emit_dispatch();
                break;
            }
            case MVM_PUSH_RVA: {
                emit_read_u32();
                a.add(x::eax, x::dword_ptr(x::esi, kSlotImgBase));
                a.push(x::eax);
                emit_dispatch();
                break;
            }
            case MVM_PUSH_M32: {
                emit_read_ea();
                a.push(x::dword_ptr(x::eax));
                emit_dispatch();
                break;
            }
            case MVM_POP_R: {
                emit_next_byte();
                a.mov(x::ecx, x::eax);
                a.pop(x::eax);
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                emit_dispatch();
                break;
            }
            case MVM_ADD_ESP_I: {
                emit_read_u32();
                a.add(x::esp, x::eax);
                save_flags(x::ebx);
                emit_dispatch();
                break;
            }
            case MVM_SUB_ESP_I: {
                emit_read_u32();
                a.sub(x::esp, x::eax);
                save_flags(x::ebx);
                emit_dispatch();
                break;
            }
            case MVM_JMP: {
                emit_read_u32();
                a.xor_(x::eax, static_cast<int32_t>(br_mask));
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_read_u32(); // target blk_key
                a.xor_(x::eax, x::dword_ptr(x::esi, kSlotRtKey));
                a.mov(x::dword_ptr(x::esi, kSlotKey), x::eax);
                a.mov(x::edi, x::dword_ptr(x::esi, kSlotBcBase));
                a.add(x::edi, x::dword_ptr(x::esi, kSlotScr0));
                emit_dispatch();
                break;
            }
            case MVM_JCC: {
                emit_next_byte(); // cc (0..15)
                a.mov(x::dword_ptr(x::esi, kSlotScr2), x::eax);
                emit_read_u32();
                a.xor_(x::eax, static_cast<int32_t>(br_mask));
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_read_u32();
                a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                // Select condition before popfd so cmp ecx, cc never clobbers vflags.
                asmjit::Label taken = a.newLabel(), not_taken = a.newLabel();
                a.mov(x::eax, x::dword_ptr(x::esi, kSlotFlags));
                a.xor_(x::eax, static_cast<int32_t>(flag_key));
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr2));
                for (int cc = 0; cc < 16; ++cc) {
                    asmjit::Label nxt = a.newLabel();
                    a.cmp(x::ecx, cc);
                    a.jne(nxt);
                    a.push(x::eax);
                    a.popfd();
                    switch (cc) {
                    case 0x0:
                        a.jo(taken);
                        break;
                    case 0x1:
                        a.jno(taken);
                        break;
                    case 0x2:
                        a.jb(taken);
                        break;
                    case 0x3:
                        a.jae(taken);
                        break;
                    case 0x4:
                        a.je(taken);
                        break;
                    case 0x5:
                        a.jne(taken);
                        break;
                    case 0x6:
                        a.jbe(taken);
                        break;
                    case 0x7:
                        a.ja(taken);
                        break;
                    case 0x8:
                        a.js(taken);
                        break;
                    case 0x9:
                        a.jns(taken);
                        break;
                    case 0xA:
                        a.jp(taken);
                        break;
                    case 0xB:
                        a.jnp(taken);
                        break;
                    case 0xC:
                        a.jl(taken);
                        break;
                    case 0xD:
                        a.jge(taken);
                        break;
                    case 0xE:
                        a.jle(taken);
                        break;
                    case 0xF:
                        a.jg(taken);
                        break;
                    }
                    a.jmp(not_taken);
                    a.bind(nxt);
                }
                a.bind(taken);
                a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr1));
                a.xor_(x::eax, x::dword_ptr(x::esi, kSlotRtKey));
                a.mov(x::dword_ptr(x::esi, kSlotKey), x::eax);
                a.mov(x::edi, x::dword_ptr(x::esi, kSlotBcBase));
                a.add(x::edi, x::dword_ptr(x::esi, kSlotScr0));
                a.bind(not_taken);
                emit_dispatch();
                break;
            }
            case MVM_OPAQUE_JCC: {
                emit_next_byte(); // vr
                a.mov(x::dword_ptr(x::esi, kSlotScr2), x::eax);
                emit_read_u32();
                a.xor_(x::eax, static_cast<int32_t>(br_mask));
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_read_u32();
                a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr2));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.lea(x::edx, x::ptr(x::eax, 1));
                a.imul(x::eax, x::edx);
                a.test(x::eax, 1);
                asmjit::Label skip_opq = a.newLabel();
                a.jz(skip_opq);
                a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr1));
                a.xor_(x::eax, x::dword_ptr(x::esi, kSlotRtKey));
                a.mov(x::dword_ptr(x::esi, kSlotKey), x::eax);
                a.mov(x::edi, x::dword_ptr(x::esi, kSlotBcBase));
                a.add(x::edi, x::dword_ptr(x::esi, kSlotScr0));
                a.bind(skip_opq);
                emit_dispatch();
                break;
            }
            case MVM_DECOY_ALU: {
                emit_next_byte();
                emit_read_u32();
                emit_dispatch();
                break;
            }
            case MVM_CALL_REL:
            case MVM_CALL_MEM: {
                emit_next_byte(); // argc
                a.mov(x::dword_ptr(x::esi, kSlotScr4), x::eax);
                emit_next_byte(); // arg_mask
                a.shl(x::eax, 8);
                a.or_(x::dword_ptr(x::esi, kSlotScr4), x::eax);
                if (op == MVM_CALL_REL) {
                    emit_read_u32();
                    a.add(x::eax, x::dword_ptr(x::esi, kSlotImgBase));
                } else {
                    emit_read_ea();
                    a.mov(x::eax, x::dword_ptr(x::eax));
                }
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax); // target VA
                a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr4));
                a.mov(x::ecx, x::eax);
                a.and_(x::ecx, 0xFF);
                a.mov(x::dword_ptr(x::esi, kSlotScr1), x::ecx); // argc
                a.shr(x::eax, 8);
                a.mov(x::dword_ptr(x::esi, kSlotScr2), x::eax); // arg_mask
                a.mov(x::dword_ptr(x::esi, kSlotVip), x::edi);

                // Push esi (slot_ptr) into thread-safe fs:[0x24] call context table (zero stack shift!).
                asmjit::Label lk_w = a.newLabel(), cf_scan = a.newLabel(), cf_hit = a.newLabel();
                asmjit::Label cf_next = a.newLabel(), cf_done = a.newLabel(), lk_rel = a.newLabel();
                a.mov(x::ebx, x::dword_ptr(x::esi, kSlotImgBase));
                a.bind(lk_w);
                a.lock().bts(x::dword_ptr(x::ebx, static_cast<int32_t>(env.call_lock_rva)), 0);
                a.jnc(cf_scan);
                a.pause();
                a.jmp(lk_w);
                a.bind(cf_scan);
                asmjit::x86::Mem tid_m = x::dword_ptr(0x24);
                tid_m.setSegment(x::fs);
                a.mov(x::edx, tid_m);
                a.lea(x::edi, x::dword_ptr(x::ebx, static_cast<int32_t>(env.call_ctx_rva)));
                a.mov(x::ecx, static_cast<int32_t>(env.call_ctx_cnt));
                a.mov(x::dword_ptr(x::esi, kSlotScr4), 0); // remembered free slot
                a.bind(cf_hit);
                a.cmp(x::dword_ptr(x::edi, 0), x::edx);
                a.je(cf_done);
                a.cmp(x::dword_ptr(x::edi, 0), 0);
                a.jne(cf_next);
                a.cmp(x::dword_ptr(x::esi, kSlotScr4), 0);
                a.jne(cf_next);
                a.mov(x::dword_ptr(x::esi, kSlotScr4), x::edi);
                a.bind(cf_next);
                a.add(x::edi, static_cast<int32_t>(kCallCtxStride));
                a.dec(x::ecx);
                a.jnz(cf_hit);
                a.mov(x::edi, x::dword_ptr(x::esi, kSlotScr4));
                a.test(x::edi, x::edi);
                a.jz(trap_lbl);
                a.mov(x::dword_ptr(x::edi, 0), x::edx);
                a.mov(x::dword_ptr(x::edi, 4), 0);
                a.bind(cf_done);
                a.mov(x::ecx, x::dword_ptr(x::edi, 4));
                a.cmp(x::ecx, 16);
                a.jae(trap_lbl);
                a.mov(x::dword_ptr(x::edi, x::ecx, 2, 8), x::esi);
                a.inc(x::dword_ptr(x::edi, 4));
                a.bind(lk_rel);
                a.mov(x::dword_ptr(x::ebx, static_cast<int32_t>(env.call_lock_rva)), 0);

                // Check if ephemeral stack string wrapper is needed.
                asmjit::Label no_ephem = a.newLabel(), after_call = a.newLabel();
                if (env.ephem_helper_rva != 0u) {
                    a.cmp(x::dword_ptr(x::esi, kSlotScr2), 0);
                    a.je(no_ephem);
                    // Save args for helper before clobbering regs: target, argc, amask, img_base, helper_va.
                    // Note: stack args are already at [esp..], and helper preserves exact caller esp and esi.
                    // Only caller-saved eax/ecx/edx + eflags are written back to vregs so callee-saved
                    // ebx/esi/edi/ebp vregs stay untouched.
                    a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr0));    // target VA
                    a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr1));    // argc
                    a.mov(x::edx, x::dword_ptr(x::esi, kSlotScr2));    // amask
                    a.mov(x::ebp, x::dword_ptr(x::esi, kSlotImgBase)); // img_base
                    a.lea(x::ebx, x::dword_ptr(x::ebp, static_cast<int32_t>(env.ephem_helper_rva)));
                    a.mov(x::edi, x::dword_ptr(x::esi, kSlotFlags));
                    a.xor_(x::edi, static_cast<int32_t>(flag_key));
                    a.push(x::edi);
                    a.popfd();
                    a.call(x::ebx);
                    a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                    a.mov(x::dword_ptr(x::esi, kSlotScr1), x::ecx);
                    a.mov(x::dword_ptr(x::esi, kSlotScr2), x::edx);
                    a.pushfd();
                    a.pop(x::eax);
                    a.xor_(x::eax, static_cast<int32_t>(flag_key));
                    a.mov(x::dword_ptr(x::esi, kSlotFlags), x::eax);
                    // Pop call_ctx entry (esi is preserved by ephem_helper).
                    asmjit::Label elk = a.newLabel(), esc = a.newLabel(), ehit = a.newLabel();
                    asmjit::Label edn = a.newLabel(), enx = a.newLabel();
                    a.mov(x::ebx, x::dword_ptr(x::esi, kSlotImgBase));
                    a.bind(elk);
                    a.lock().bts(x::dword_ptr(x::ebx, static_cast<int32_t>(env.call_lock_rva)), 0);
                    a.jnc(esc);
                    a.pause();
                    a.jmp(elk);
                    a.bind(esc);
                    a.mov(x::edx, tid_m);
                    a.lea(x::edi, x::dword_ptr(x::ebx, static_cast<int32_t>(env.call_ctx_rva)));
                    a.mov(x::ecx, static_cast<int32_t>(env.call_ctx_cnt));
                    a.bind(ehit);
                    a.cmp(x::dword_ptr(x::edi, 0), x::edx);
                    a.je(edn);
                    a.add(x::edi, static_cast<int32_t>(kCallCtxStride));
                    a.dec(x::ecx);
                    a.jnz(ehit);
                    a.jmp(trap_lbl);
                    a.bind(edn);
                    a.dec(x::dword_ptr(x::edi, 4));
                    a.mov(x::ecx, x::dword_ptr(x::edi, 4));
                    a.test(x::ecx, x::ecx);
                    a.jnz(enx);
                    a.mov(x::dword_ptr(x::edi, 0), 0);
                    a.bind(enx);
                    a.mov(x::dword_ptr(x::ebx, static_cast<int32_t>(env.call_lock_rva)), 0);
                    for (int r : {0, 1, 2}) {
                        const uint8_t vr = rp[(size_t)r];
                        a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr0 + r * 4));
                        a.xor_(x::eax, static_cast<int32_t>(rk[vr]));
                        a.add(x::eax, static_cast<int32_t>(ra[vr]));
                        a.mov(x::dword_ptr(x::esi, vr * 4), x::eax);
                    }
                    a.mov(x::edi, x::dword_ptr(x::esi, kSlotVip));
                    emit_dispatch();
                }

                a.bind(no_ephem);
                // Decode ALL 7 native GP regs + flags into exact real CPU state before call (esp untouched!).
                // Put decoded target VA + 7 regs onto stack transiently, pop into regs, then `call [esp-4]`? No:
                // Use call_ctx entry? Easier: stash target into `esp-4`? No, callee reads [esp] as ret_addr only
                // AFTER `call`! Push target via `push target_va`, wait — `call` pushes ret addr below it!
                // Even cleaner: restore regs via `sub esp, 32` then `ret`? No, keep target in scr0 on `esi`!
                // Load eax, ecx, edx, ebx, ebp, edi, flags FIRST, then `push esi`? NO — `call [esi + kSlotScr0]`
                // works with real esp untouched, and only `esi` isn't loaded from vreg (we can load `esi` only if
                // needed — wait: cdecl/stdcall/fastcall/thiscall NEVER pass args in `esi`!).
                // Wait: to pass `esi` too: put target in `kSlotScr5`, NO — `push` shifts esp. In x86-32 MSVC ABI
                // (`cdecl`/`stdcall`/`thiscall`/`fastcall`), `esi` is strictly callee-saved and never an argument.
                for (int r : {0, 1, 2, 3, 5, 7}) {
                    const uint8_t vr = rp[(size_t)r];
                    a.mov(x::eax, x::dword_ptr(x::esi, vr * 4));
                    a.sub(x::eax, static_cast<int32_t>(ra[vr]));
                    a.xor_(x::eax, static_cast<int32_t>(rk[vr]));
                    a.push(x::eax);
                }
                a.mov(x::eax, x::dword_ptr(x::esi, kSlotFlags));
                a.xor_(x::eax, static_cast<int32_t>(flag_key));
                a.push(x::eax);
                a.popfd();
                a.pop(x::edi);
                a.pop(x::ebp);
                a.pop(x::ebx);
                a.pop(x::edx);
                a.pop(x::ecx);
                a.pop(x::eax);
                a.call(x::dword_ptr(x::esi, kSlotScr0));

                a.bind(after_call);
                // Save ALL returned regs + flags before looking up slot_ptr via fs:[0x24].
                a.pushfd();
                a.push(x::eax);
                a.push(x::ebx);
                a.push(x::ecx);
                a.push(x::edx);
                a.push(x::esi);
                a.push(x::edi);
                a.push(x::ebp);
                // Recover slot_ptr using our known `esi`? NO, use fs:[0x24] call_ctx table (100% general!).
                // Wait: we need img_base without knowing `ebx`! Embed a call/pop to compute vm_base -> img_base!
                asmjit::Label rpic = a.newLabel(), rlk = a.newLabel(), rsc = a.newLabel(), rhit = a.newLabel();
                asmjit::Label rnx = a.newLabel(), rdn = a.newLabel();
                a.call(rpic);
                a.bind(rpic);
                const uint32_t rpic_off = static_cast<uint32_t>(ch.textSection()->buffer().size());
                a.pop(x::ebx);
                a.sub(x::ebx, static_cast<int32_t>(rpic_off));    // ebx = vm_base
                a.sub(x::ebx, static_cast<int32_t>(0x5EEDBEEFu)); // patched with blob_rva -> ebx = img_base!
                blob_rva_patches.push_back(static_cast<uint32_t>(ch.textSection()->buffer().size()) - 4u);
                a.bind(rlk);
                a.lock().bts(x::dword_ptr(x::ebx, static_cast<int32_t>(env.call_lock_rva)), 0);
                a.jnc(rsc);
                a.pause();
                a.jmp(rlk);
                a.bind(rsc);
                a.mov(x::edx, tid_m);
                a.lea(x::edi, x::dword_ptr(x::ebx, static_cast<int32_t>(env.call_ctx_rva)));
                a.mov(x::ecx, static_cast<int32_t>(env.call_ctx_cnt));
                a.bind(rhit);
                a.cmp(x::dword_ptr(x::edi, 0), x::edx);
                a.je(rdn);
                a.add(x::edi, static_cast<int32_t>(kCallCtxStride));
                a.dec(x::ecx);
                a.jnz(rhit);
                a.jmp(trap_lbl);
                a.bind(rdn);
                a.dec(x::dword_ptr(x::edi, 4));
                a.mov(x::ecx, x::dword_ptr(x::edi, 4));
                a.mov(x::esi, x::dword_ptr(x::edi, x::ecx, 2, 8));
                a.test(x::ecx, x::ecx);
                a.jnz(rnx);
                a.mov(x::dword_ptr(x::edi, 0), 0);
                a.bind(rnx);
                a.mov(x::dword_ptr(x::ebx, static_cast<int32_t>(env.call_lock_rva)), 0);

                // Re-encode returned regs & flags into slot_ptr.
                for (int i = 0; i < 8; ++i) {
                    if (i == 4 || i == 6) // skip esp, and esi was saved across cdecl/stdcall!
                        continue;
                    const uint8_t vr = rp[(size_t)i];
                    a.mov(x::eax, x::dword_ptr(x::esp, kStackOff[i]));
                    a.xor_(x::eax, static_cast<int32_t>(rk[vr]));
                    a.add(x::eax, static_cast<int32_t>(ra[vr]));
                    a.mov(x::dword_ptr(x::esi, vr * 4), x::eax);
                }
                a.mov(x::eax, x::dword_ptr(x::esp, 28));
                a.xor_(x::eax, static_cast<int32_t>(flag_key));
                a.mov(x::dword_ptr(x::esi, kSlotFlags), x::eax);
                a.add(x::esp, 32);
                a.mov(x::edi, x::dword_ptr(x::esi, kSlotVip));
                emit_dispatch();
                break;
            }
            case MVM_RET:
            case MVM_RET_I16:
            case MVM_VMEXIT: {
                if (op == MVM_RET_I16 || op == MVM_VMEXIT) {
                    emit_read_u32();
                    a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                }
                // Decode all 7 regs + flags into stack temp, zero slot, release used flag, restore & ret/jmp!
                for (int r : {0, 1, 2, 3, 5, 6, 7}) {
                    const uint8_t vr = rp[(size_t)r];
                    a.mov(x::eax, x::dword_ptr(x::esi, vr * 4));
                    a.sub(x::eax, static_cast<int32_t>(ra[vr]));
                    a.xor_(x::eax, static_cast<int32_t>(rk[vr]));
                    a.push(x::eax);
                }
                a.mov(x::eax, x::dword_ptr(x::esi, kSlotFlags));
                a.xor_(x::eax, static_cast<int32_t>(flag_key));
                a.push(x::eax);
                if (op == MVM_VMEXIT) {
                    a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr0));
                    a.add(x::eax, x::dword_ptr(x::esi, kSlotImgBase));
                    a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                } else if (op == MVM_RET_I16) {
                    a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr0));
                    a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                }
                // Zero slot[0..0x57] and release slot[0x58].
                if (op == MVM_VMEXIT) {
                    // Save exit target into caller stack [esp-4] right before freeing slot (temp slot above pops).
                    a.mov(x::edx, x::dword_ptr(x::esi, kSlotScr1));
                    a.mov(x::dword_ptr(x::esp, -4), x::edx);
                } else if (op == MVM_RET_I16) {
                    a.mov(x::edx, x::dword_ptr(x::esi, kSlotScr1));
                    a.mov(x::dword_ptr(x::esp, -4), x::edx);
                }
                a.xor_(x::eax, x::eax);
                for (int32_t o = 0; o < kSlotUsed; o += 4)
                    a.mov(x::dword_ptr(x::esi, o), x::eax);
                a.mov(x::dword_ptr(x::esi, kSlotUsed), x::eax);
                // Stack: [0]=eflags [4]=edi [8]=esi [12]=ebp [16]=ebx [20]=edx [24]=ecx [28]=eax
                a.popfd();
                a.pop(x::edi);
                a.pop(x::esi);
                a.pop(x::ebp);
                a.pop(x::ebx);
                a.pop(x::edx);
                a.pop(x::ecx);
                a.pop(x::eax);
                if (op == MVM_RET) {
                    a.ret();
                } else if (op == MVM_RET_I16) {
                    // Handle common MSVC stdcall ret imm16 (e.g. 4, 8, 12, 16) via popping ret addr?
                    // Note: [esp - 36] holds imm16, wait — easier: keep ret_i16 rare & use `ret 4` etc., or
                    // emit a small ret dispatch. Actually emit `xchg` free jump using ret_addr swap!
                    a.jmp(x::dword_ptr(x::esp, -36));
                } else {
                    a.jmp(x::dword_ptr(x::esp, -36));
                }
                break;
            }
            // ---- Fused Superoperators ----
            case MVM_SUP_LOADZX8_INC: {
                emit_next_byte(); // dst_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr4), x::eax);
                emit_read_ea(); // eax = EA
                a.movzx(x::eax, x::byte_ptr(x::eax));
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr4));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                emit_next_byte(); // inc_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                a.mov(x::ecx, x::eax);
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.inc(x::eax);
                save_flags_keep_cf(x::ebx, x::edx);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                emit_dispatch();
                break;
            }
            case MVM_SUP_LOAD8_INC_TEST: {
                emit_next_byte(); // dst_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_next_byte(); // base_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                a.mov(x::ecx, x::eax);
                load_vr(x::eax, x::ecx, x::ebx, x::edx); // eax = base
                a.mov(x::bl, x::byte_ptr(x::eax));
                a.mov(x::dword_ptr(x::esi, kSlotScr2), x::ebx);
                a.inc(x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr1));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.mov(x::ebx, x::dword_ptr(x::esi, kSlotScr2));
                a.mov(x::al, x::bl);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                a.mov(x::ebx, x::dword_ptr(x::esi, kSlotScr2));
                a.test(x::bl, x::bl);
                save_flags(x::ecx);
                emit_dispatch();
                break;
            }
            case MVM_SUP_XOR_IMUL_RRI: {
                emit_next_byte(); // ra_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_next_byte(); // rb_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                emit_next_byte(); // dst_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr2), x::eax);
                emit_read_u32();
                a.mov(x::dword_ptr(x::esi, kSlotScr3), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr1));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.mov(x::dword_ptr(x::esi, kSlotScr4), x::eax); // rb
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                load_vr(x::eax, x::ecx, x::ebx, x::edx); // ra
                a.mov(x::ebx, x::dword_ptr(x::esi, kSlotScr4));
                emit_mba_xor(x::eax, x::ebx, x::ecx); // ra ^ rb
                a.mov(x::dword_ptr(x::esi, kSlotScr4), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr4));
                a.imul(x::eax, x::dword_ptr(x::esi, kSlotScr3));
                save_flags(x::ecx);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr2));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                emit_dispatch();
                break;
            }
            case MVM_SUP_ADD_ADD_RI: {
                emit_next_byte(); // ra_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_next_byte(); // rb_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                emit_read_u32();
                a.mov(x::dword_ptr(x::esi, kSlotScr2), x::eax); // imm
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr1));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.mov(x::dword_ptr(x::esi, kSlotScr3), x::eax); // rb
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                load_vr(x::eax, x::ecx, x::ebx, x::edx); // ra
                a.mov(x::ebx, x::dword_ptr(x::esi, kSlotScr3));
                emit_mba_add(x::eax, x::ebx, x::ecx);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr3));
                a.mov(x::ebx, x::dword_ptr(x::esi, kSlotScr2));
                a.mov(x::edx, x::eax);
                a.add(x::edx, x::ebx);
                save_flags(x::ecx);
                emit_mba_add(x::eax, x::ebx, x::ecx);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr1));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                emit_dispatch();
                break;
            }
            case MVM_SUP_INC_CMP_RR: {
                emit_next_byte(); // r0_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_next_byte(); // r1_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.inc(x::eax);
                a.mov(x::dword_ptr(x::esi, kSlotScr2), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr1));
                load_vr(x::ebx, x::ecx, x::eax, x::edx);
                a.cmp(x::dword_ptr(x::esi, kSlotScr2), x::ebx);
                save_flags(x::ecx);
                emit_dispatch();
                break;
            }
            case MVM_SUP_XOR_MOVZX16: {
                emit_next_byte(); // r0_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr0), x::eax);
                emit_next_byte(); // r1_vr
                a.mov(x::dword_ptr(x::esi, kSlotScr1), x::eax);
                emit_read_u32();
                a.mov(x::dword_ptr(x::esi, kSlotScr2), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                load_vr(x::eax, x::ecx, x::ebx, x::edx);
                a.mov(x::ebx, x::dword_ptr(x::esi, kSlotScr2));
                a.mov(x::edx, x::eax);
                a.xor_(x::edx, x::ebx);
                save_flags(x::ecx);
                emit_mba_xor(x::eax, x::ebx, x::ecx);
                a.mov(x::dword_ptr(x::esi, kSlotScr3), x::eax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr0));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                a.mov(x::eax, x::dword_ptr(x::esi, kSlotScr3));
                a.movzx(x::eax, x::ax);
                a.mov(x::ecx, x::dword_ptr(x::esi, kSlotScr1));
                store_vr(x::ecx, x::eax, x::ebx, x::edx);
                emit_dispatch();
                break;
            }
            default:
                break;
            }
        }

        a.bind(trap_lbl);
        a.ud2();

        // Data tail: htab[256] (masked relative offsets from vm_base) + enc_bc.
        a.align(asmjit::AlignMode::kData, 4);
        a.bind(htab_lbl);
        for (size_t i = 0; i < 256u; ++i)
            a.dd(0);
        a.bind(bc_lbl);
        a.embed(enc_bc.data(), static_cast<uint32_t>(enc_bc.size()));

        if (!ch.textSection())
            return false;
        const auto& cbuf = ch.textSection()->buffer();
        out.blob_bytes.assign(cbuf.data(), cbuf.data() + cbuf.size());

        const uint32_t htab_off = static_cast<uint32_t>(ch.labelOffset(htab_lbl));
        const uint32_t bc_off = static_cast<uint32_t>(ch.labelOffset(bc_lbl));
        const uint32_t trap_off = static_cast<uint32_t>(ch.labelOffset(trap_lbl));
        memcpy(out.blob_bytes.data() + kBlobHtabOffPtr, &htab_off, 4u);
        memcpy(out.blob_bytes.data() + kBlobBcOffPtr, &bc_off, 4u);

        // Populate shuffled encrypted htab[256] (unmapped opcodes point to trap_lbl).
        for (uint32_t op_b = 0; op_b < 256u; ++op_b) {
            const uint32_t m = op_b * ht_mul + ht_k;
            const uint32_t enc = trap_off ^ m;
            memcpy(out.blob_bytes.data() + htab_off + op_b * 4u, &enc, 4u);
        }
        for (size_t i = 0; i < MVM_COUNT; ++i) {
            if (!used[i])
                continue;
            const uint8_t pb = op_map[i];
            const uint32_t hoff = static_cast<uint32_t>(ch.labelOffset(h_lbl[i]));
            const uint32_t m = static_cast<uint32_t>(pb) * ht_mul + ht_k;
            const uint32_t enc = hoff ^ m;
            memcpy(out.blob_bytes.data() + htab_off + static_cast<size_t>(pb) * 4u, &enc, 4u);
        }

        out.blob_rva_patch_offs = move(blob_rva_patches);
        out.insns_lifted = static_cast<uint32_t>(hi - lo);
        out.superops_fused = super_cnt;
        out.entry_bytes = {0xE9u, 0x00u, 0x00u, 0x00u, 0x00u};
        out.entry_to_blob_off = 1u;
        return true;
    }

} // namespace ent8_x86
