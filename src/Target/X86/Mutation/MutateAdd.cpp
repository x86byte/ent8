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

bool Ent8Engine::mangle_add(vector<Ent8Engine::CodeUnit>::iterator& function,
                            vector<Ent8Engine::CodeInsn>::iterator& instruction) {
    if (instruction->is_first_instruction || instruction->has_reloc)
        return false;
    if (!flags_dead_from(function->instructions, next(instruction), 12, true, false))
        return false;

    const auto& op0 = instruction->decoded->operands[0];
    const auto& op1 = instruction->decoded->operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;

    auto first = resolve_reg(op0.reg.value);
    if (!first.isValid() || first.id() == x86::rsp.id())
        return false;

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);

    if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op0.size == op1.size && (op0.size == 32 || op0.size == 64)) {
        auto second = resolve_reg(op1.reg.value);
        if (!second.isValid() || second.id() == x86::rsp.id() || first.id() == second.id())
            return false;
        const uint32_t v = ent8_rand32() % 3u;
        if (v == 0u) {
            if (op0.size == 64) {
                a.push(second.r64());
                a.neg(second.r64());
                a.sub(first.r64(), second.r64());
                a.pop(second.r64());
            } else {
                a.push(second.r64());
                a.neg(second.r32());
                a.sub(first.r32(), second.r32());
                a.pop(second.r64());
            }
        } else if (v == 1u) {
            if (op0.size == 64) {
                a.not_(first.r64());
                a.sub(first.r64(), second.r64());
                a.not_(first.r64());
            } else {
                a.not_(first.r32());
                a.sub(first.r32(), second.r32());
                a.not_(first.r32());
            }
        } else {
            if (op0.size == 64)
                a.lea(first.r64(), x86::ptr(first.r64(), second.r64()));
            else
                a.lea(first.r32(), x86::ptr(first.r64(), second.r64()));
        }
    } else if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && (op0.size == 32 || op0.size == 64)) {
        int64_t imm = op1.imm.is_signed ? op1.imm.value.s : (int64_t)op1.imm.value.u;
        if (imm < INT32_MIN / 4 || imm > INT32_MAX / 4)
            return false;
        const uint32_t v = ent8_rand32() % 4u;
        int32_t k = (int32_t)((ent8_rand32() % 0x0FFFFFFFu) + 0x135u);
        int32_t rest = (int32_t)imm - k;
        if (op0.size == 64) {
            if (v == 0u) {
                a.add(first.r64(), k);
                a.sub(first.r64(), -rest);
            } else if (v == 1u) {
                a.sub(first.r64(), -k);
                a.add(first.r64(), rest);
            } else if (v == 2u) {
                int32_t k2 = (int32_t)((ent8_rand32() % 0x0FFFFFFFu) + 0x135u);
                a.not_(first.r64());
                a.sub(first.r64(), k2);
                a.sub(first.r64(), (int32_t)imm - k2);
                a.not_(first.r64());
            } else {
                int32_t k2 = (int32_t)((ent8_rand32() % 0x0FFFFFFFu) + 0x135u);
                a.add(first.r64(), k);
                a.sub(first.r64(), -k2);
                a.add(first.r64(), (int32_t)imm - k - k2);
            }
        } else {
            if (v == 0u) {
                a.add(first.r32(), k);
                a.sub(first.r32(), -rest);
            } else if (v == 1u) {
                a.sub(first.r32(), -k);
                a.add(first.r32(), rest);
            } else if (v == 2u) {
                int32_t k2 = (int32_t)((ent8_rand32() % 0x0FFFFFFFu) + 0x135u);
                a.not_(first.r32());
                a.sub(first.r32(), k2);
                a.sub(first.r32(), (int32_t)imm - k2);
                a.not_(first.r32());
            } else {
                int32_t k2 = (int32_t)((ent8_rand32() % 0x0FFFFFFFu) + 0x135u);
                a.add(first.r32(), k);
                a.sub(first.r32(), -k2);
                a.add(first.r32(), (int32_t)imm - k - k2);
            }
        }
    } else {
        return false;
    }

    const uint8_t* sb = ch.textSection()->buffer().data();
    size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;

    int saved_op_id = instruction->op_id;
    int orig_bid = instruction->block_id;
    for (auto& ji : jit)
        ji.block_id = orig_bid;
    jit.front().op_id = saved_op_id;

    size_t jsz = jit.size();
    size_t idx = (size_t)(instruction - function->instructions.begin());
    function->instructions.erase(function->instructions.begin() + idx);
    instruction = function->instructions.insert(function->instructions.begin() + idx, make_move_iterator(jit.begin()),
                                                make_move_iterator(jit.end()));
    instruction += (ptrdiff_t)jsz - 1;
    return true;
}
