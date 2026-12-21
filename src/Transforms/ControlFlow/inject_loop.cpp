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

bool obfuscator::obfuscate_loop_instr(vector<obfuscator::function_t>::iterator& func,
                                      vector<obfuscator::instruction_t>::iterator& instruction, const InstrInfo& info) {
    if (!info.is_loop_body)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rl = info.live_in.first64(true);
    if (rl == ZYDIS_REGISTER_NONE)
        return false;
    auto asmrd1 = resolve_reg(rd1);
    auto asmrl = resolve_reg(rl);
    if (!asmrd1.isValid() || !asmrl.isValid())
        return false;
    if (!asmrd1.isGpq() || !asmrl.isGpq())
        return false;
    int depth = max(1, info.loop_depth);
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    PolyFrameState pf = emit_poly_frame_save(a, {asmrd1});
    const uint32_t mode = ent8_rand32() % 4u;
    if (mode == 0u) {
        int32_t stride = (int32_t)((ent8_rand32() % 16u + 1u) * (uint32_t)depth);
        uint8_t mix = (uint8_t)((7 * depth) % 62 + 1);
        a.mov(asmrd1, asmrl);
        a.add(asmrd1, (int64_t)stride);
        a.ror(asmrd1, mix);
    } else if (mode == 1u) {
        int32_t k1 = (int32_t)(ent8_rand32() % 0x3FFF00u + (uint32_t)(depth * 0x13));
        a.mov(asmrd1, asmrl);
        a.xor_(asmrd1, (int64_t)k1);
        a.add(asmrd1, asmrl);
        a.add(asmrd1, asmrd1);
    } else if (mode == 2u) {
        int32_t m = (int32_t)((ent8_rand32() & 0x3FFFFEu) | (uint32_t)(depth * 2 + 1));
        int32_t c = (int32_t)(ent8_rand32() % 0x3FFFFFu + 1u);
        uint8_t sh = (uint8_t)(1u + (ent8_rand32() % 15u));
        a.mov(asmrd1, asmrl);
        a.imul(asmrd1, asmrd1, m);
        a.add(asmrd1, (int64_t)c);
        a.shr(asmrd1, sh);
        a.xor_(asmrd1, asmrl);
    } else {
        int32_t k1 = (int32_t)(ent8_rand32() % 0x3FFFFFu + 5u);
        uint8_t r1 = (uint8_t)(1u + (ent8_rand32() % 61u));
        a.mov(asmrd1, asmrl);
        a.neg(asmrd1);
        a.add(asmrd1, (int64_t)k1);
        a.rol(asmrd1, r1);
        a.bswap(asmrd1);
    }
    emit_poly_frame_restore(a, pf);
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instruction->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instruction =
        func->instructions.insert(instruction, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instruction += (ptrdiff_t)jsz;
    return true;
}