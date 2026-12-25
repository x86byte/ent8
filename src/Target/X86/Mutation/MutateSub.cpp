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

using namespace std;

static bool next_is_jcc(const vector<Ent8Engine::CodeInsn>& instrs, vector<Ent8Engine::CodeInsn>::const_iterator it) {
    ++it;
    for (int steps = 0; it != instrs.end() && steps < 12; ++it, ++steps) {
        auto m = it->decoded->info.mnemonic;
        if (m == ZYDIS_MNEMONIC_CMP || m == ZYDIS_MNEMONIC_TEST || m == ZYDIS_MNEMONIC_ADD || m == ZYDIS_MNEMONIC_SUB ||
            m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_AND || m == ZYDIS_MNEMONIC_OR || m == ZYDIS_MNEMONIC_CALL ||
            m == ZYDIS_MNEMONIC_RET)
            return false;
        if (m == ZYDIS_MNEMONIC_NOP || m == ZYDIS_MNEMONIC_MOV || m == ZYDIS_MNEMONIC_MOVZX ||
            m == ZYDIS_MNEMONIC_MOVSX || m == ZYDIS_MNEMONIC_MOVSXD || m == ZYDIS_MNEMONIC_LEA ||
            m == ZYDIS_MNEMONIC_PUSH || m == ZYDIS_MNEMONIC_POP)
            continue;
        return true;
    }
    return true;
}

static bool splice_replacement(Ent8Engine* self, vector<Ent8Engine::CodeUnit>::iterator& func,
                               vector<Ent8Engine::CodeInsn>::iterator& ins, asmjit::CodeHolder& ch) {
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = self->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;

    int saved_op = ins->op_id;
    int saved_bid = ins->block_id;
    for (auto& ji : jit)
        ji.block_id = saved_bid;
    jit.front().op_id = saved_op;

    size_t idx = (size_t)(ins - func->instructions.begin());
    size_t jsz = jit.size();
    func->instructions.erase(func->instructions.begin() + idx);
    ins = func->instructions.insert(func->instructions.begin() + idx, make_move_iterator(jit.begin()),
                                    make_move_iterator(jit.end()));
    ins += (ptrdiff_t)jsz - 1;
    return true;
}

bool Ent8Engine::mangle_sub(vector<CodeUnit>::iterator& func, vector<CodeInsn>::iterator& ins) {
    if (ins->is_first_instruction || ins->has_reloc || next_is_jcc(func->instructions, ins))
        return false;
    const auto& op0 = ins->decoded->operands[0];
    const auto& op1 = ins->decoded->operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || (op0.size != 32 && op0.size != 64))
        return false;

    auto base0 = resolve_reg(op0.reg.value);
    if (!base0.isValid() || base0.id() == x86::rsp.id())
        return false;

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);

    if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.size == op0.size) {
        auto base1 = resolve_reg(op1.reg.value);
        if (!base1.isValid() || base1.id() == x86::rsp.id() || base0.id() == base1.id())
            return false;
        const uint32_t v = ent8_rand32() % 3u;
        if (v == 0u) {
            if (op0.size == 64) {
                a.not_(base0.r64());
                a.add(base0.r64(), base1.r64());
                a.not_(base0.r64());
            } else {
                a.not_(base0.r32());
                a.add(base0.r32(), base1.r32());
                a.not_(base0.r32());
            }
        } else if (v == 1u) {
            if (op0.size == 64) {
                a.push(base1.r64());
                a.neg(base1.r64());
                a.add(base0.r64(), base1.r64());
                a.pop(base1.r64());
            } else {
                a.push(base1.r64());
                a.neg(base1.r32());
                a.add(base0.r32(), base1.r32());
                a.pop(base1.r64());
            }
        } else {
            if (op0.size == 64) {
                a.push(base1.r64());
                a.not_(base1.r64());
                a.add(base0.r64(), base1.r64());
                a.add(base0.r64(), 1);
                a.pop(base1.r64());
            } else {
                a.push(base1.r64());
                a.not_(base1.r32());
                a.add(base0.r32(), base1.r32());
                a.add(base0.r32(), 1);
                a.pop(base1.r64());
            }
        }

        return splice_replacement(this, func, ins, ch);
    }

    if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        int64_t imm = op1.imm.is_signed ? op1.imm.value.s : (int64_t)op1.imm.value.u;
        if (imm <= INT32_MIN / 4 || imm >= INT32_MAX / 4)
            return false;
        const uint32_t v = ent8_rand32() % 3u;
        int32_t k = (int32_t)((ent8_rand32() % 0x0FFFFFFFu) + 1u);
        if (op0.size == 64) {
            if (v == 0u) {
                a.add(base0.r64(), k);
                a.add(base0.r64(), -(int32_t)imm - k);
            } else if (v == 1u) {
                a.sub(base0.r64(), k);
                a.sub(base0.r64(), (int32_t)imm - k);
            } else {
                int32_t k2 = (int32_t)((ent8_rand32() % 0x0FFFFFFFu) + 1u);
                a.not_(base0.r64());
                a.add(base0.r64(), k2);
                a.add(base0.r64(), (int32_t)imm - k2);
                a.not_(base0.r64());
            }
        } else {
            if (v == 0u) {
                a.add(base0.r32(), k);
                a.add(base0.r32(), -(int32_t)imm - k);
            } else if (v == 1u) {
                a.sub(base0.r32(), k);
                a.sub(base0.r32(), (int32_t)imm - k);
            } else {
                int32_t k2 = (int32_t)((ent8_rand32() % 0x0FFFFFFFu) + 1u);
                a.not_(base0.r32());
                a.add(base0.r32(), k2);
                a.add(base0.r32(), (int32_t)imm - k2);
                a.not_(base0.r32());
            }
        }

        return splice_replacement(this, func, ins, ch);
    }

    return false;
}

bool Ent8Engine::mangle_neg(vector<CodeUnit>::iterator& func, vector<CodeInsn>::iterator& ins) {
    if (ins->is_first_instruction || next_is_jcc(func->instructions, ins))
        return false;
    const auto& op0 = ins->decoded->operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || (op0.size != 32 && op0.size != 64))
        return false;
    auto base0 = resolve_reg(op0.reg.value);
    if (!base0.isValid() || base0.id() == x86::rsp.id())
        return false;

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    const uint32_t v = ent8_rand32() % 3u;
    if (op0.size == 64) {
        if (v == 0u) {
            a.not_(base0.r64());
            a.add(base0.r64(), 1);
        } else if (v == 1u) {
            a.sub(base0.r64(), 1);
            a.not_(base0.r64());
        } else {
            a.xor_(base0.r64(), -1);
            a.sub(base0.r64(), -1);
        }
    } else {
        if (v == 0u) {
            a.not_(base0.r32());
            a.add(base0.r32(), 1);
        } else if (v == 1u) {
            a.sub(base0.r32(), 1);
            a.not_(base0.r32());
        } else {
            a.xor_(base0.r32(), -1);
            a.sub(base0.r32(), -1);
        }
    }

    return splice_replacement(this, func, ins, ch);
}

bool Ent8Engine::mangle_not(vector<CodeUnit>::iterator& func, vector<CodeInsn>::iterator& ins) {
    if (ins->is_first_instruction)
        return false;
    const auto& op0 = ins->decoded->operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || (op0.size != 32 && op0.size != 64))
        return false;
    auto base0 = resolve_reg(op0.reg.value);
    if (!base0.isValid() || base0.id() == x86::rsp.id())
        return false;

    int32_t k1 = (int32_t)ent8_rand32();
    int32_t k2 = (int32_t)ent8_rand32();
    const bool keep_flags = next_is_jcc(func->instructions, ins);
    if (keep_flags && config_.profile != ProtectionProfile::Max) {
        const FuncAnalysis* fa = get_active_fa(func->unit_id);
        if (fa && ins->block_id >= 0 && (size_t)ins->block_id < fa->blocks.size() &&
            fa->blocks[ins->block_id].loop_depth > 0)
            return false;
    }
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    PolyFrameState pf;
    if (keep_flags)
        pf = emit_poly_frame_save(a, {});
    if ((ent8_rand32() & 1u) == 0u) {
        if (op0.size == 64) {
            a.xor_(base0.r64(), k1);
            a.xor_(base0.r64(), ~k1);
        } else {
            a.xor_(base0.r32(), k1);
            a.xor_(base0.r32(), ~k1);
        }
    } else {
        int32_t k3 = k1 ^ k2 ^ -1;
        if (op0.size == 64) {
            a.xor_(base0.r64(), k1);
            a.xor_(base0.r64(), k2);
            a.xor_(base0.r64(), k3);
        } else {
            a.xor_(base0.r32(), k1);
            a.xor_(base0.r32(), k2);
            a.xor_(base0.r32(), k3);
        }
    }

    if (keep_flags)
        emit_poly_frame_restore(a, pf);
    return splice_replacement(this, func, ins, ch);
}

bool Ent8Engine::mangle_incdec(vector<CodeUnit>::iterator& func, vector<CodeInsn>::iterator& ins) {
    if (ins->is_first_instruction || next_is_jcc(func->instructions, ins))
        return false;
    const auto& op0 = ins->decoded->operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || (op0.size != 32 && op0.size != 64))
        return false;
    auto base0 = resolve_reg(op0.reg.value);
    if (!base0.isValid() || base0.id() == x86::rsp.id())
        return false;

    bool is_inc = (ins->decoded->info.mnemonic == ZYDIS_MNEMONIC_INC);
    int32_t target = is_inc ? 1 : -1;
    int32_t k = (int32_t)(ent8_rand32() % 4095u + 17u);
    int32_t rest = target - k;

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    const uint32_t v = ent8_rand32() % 3u;
    if (op0.size == 64) {
        if (v == 0u) {
            a.add(base0.r64(), k);
            a.add(base0.r64(), rest);
        } else if (v == 1u) {
            a.sub(base0.r64(), k);
            a.add(base0.r64(), target + k);
        } else {
            a.not_(base0.r64());
            a.sub(base0.r64(), target);
            a.not_(base0.r64());
        }
    } else {
        if (v == 0u) {
            a.add(base0.r32(), k);
            a.add(base0.r32(), rest);
        } else if (v == 1u) {
            a.sub(base0.r32(), k);
            a.add(base0.r32(), target + k);
        } else {
            a.not_(base0.r32());
            a.sub(base0.r32(), target);
            a.not_(base0.r32());
        }
    }

    return splice_replacement(this, func, ins, ch);
}
