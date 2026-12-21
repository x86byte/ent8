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

#include "ent8/Core/ent8_engine.hpp"
#include "ent8/Analysis/semantic_bridge.hpp"

using namespace std;

bool obfuscator::interleave_instructions(vector<obfuscator::function_t>::iterator& func_iter,
                                         vector<obfuscator::instruction_t>::iterator& instr_iter) {
    if (instr_iter->zyinstr->info.mnemonic != ZYDIS_MNEMONIC_MOV)
        return false;
    if (instr_iter->zyinstr->info.operand_count < 2)
        return false;
    const auto& op0 = instr_iter->zyinstr->operands[0];
    const auto& op1 = instr_iter->zyinstr->operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    if (op1.type != ZYDIS_OPERAND_TYPE_REGISTER && op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
        return false;
    ZydisRegister dst = op0.reg.value;
    auto asmdst = resolve_reg(dst);
    if (!asmdst.isValid() || !asmdst.isGpq() || asmdst.id() == x86::rsp.id())
        return false;
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    // Preserve RFLAGS and exact register value via randomized bijective round-trips.
    PolyFrameState pf = emit_poly_frame_save(a, {asmdst});
    const int32_t k1 = (int32_t)((ent8_rand32() & 0x3FFFFEu) + 1u);
    const int32_t k2 = (int32_t)((ent8_rand32() & 0x3FFFFEu) + 3u);
    const uint8_t rot = (uint8_t)(1u + (ent8_rand32() % 63u));
    switch (ent8_rand32() % 5u) {
    case 0u:
        a.xor_(asmdst, (int64_t)k1);
        a.add(asmdst, (int64_t)k2);
        a.sub(asmdst, (int64_t)k2);
        a.xor_(asmdst, (int64_t)k1);
        break;
    case 1u:
        a.rol(asmdst, rot);
        a.not_(asmdst);
        a.ror(asmdst, rot);
        a.not_(asmdst);
        break;
    case 2u:
        a.bswap(asmdst);
        a.xor_(asmdst, (int64_t)k1);
        a.xor_(asmdst, (int64_t)k1);
        a.bswap(asmdst);
        break;
    case 3u:
        a.lea(asmdst, x86::ptr(asmdst, k1));
        a.xor_(asmdst, (int64_t)k2);
        a.xor_(asmdst, (int64_t)k2);
        a.lea(asmdst, x86::ptr(asmdst, -k1));
        break;
    default:
        a.neg(asmdst);
        a.add(asmdst, (int64_t)k1);
        a.sub(asmdst, (int64_t)k1);
        a.neg(asmdst);
        break;
    }
    emit_poly_frame_restore(a, pf);
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}