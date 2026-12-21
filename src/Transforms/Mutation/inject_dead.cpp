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

bool obfuscator::inject_dead_code(vector<obfuscator::function_t>::iterator& func,
                                  vector<obfuscator::instruction_t>::iterator& instruction, const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = (dead_list.size() >= 2) ? dead_list[1] : dead_list[0];
    ZydisRegister rl = info.live_in.first64(true);
    if (rl == ZYDIS_REGISTER_NONE)
        return false;
    auto asmrd1 = resolve_reg(rd1);
    auto asmrd2 = resolve_reg(rd2);
    auto asmrl = resolve_reg(rl);
    if (!asmrd1.isValid() || !asmrd2.isValid() || !asmrl.isValid())
        return false;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asmrl.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0x3FFFFFu + 1u);
    int32_t k2 = (int32_t)(ent8_rand32() % 0x3FFFFFu + 1u);
    int32_t odd_m = (int32_t)((ent8_rand32() & 0x3FFFFEu) | 0x10001u);
    uint8_t rot = (uint8_t)(ent8_rand32() % 62u + 1u);
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    PolyFrameState pf = (rd1 != rd2) ? emit_poly_frame_save(a, {asmrd1, asmrd2}) : emit_poly_frame_save(a, {asmrd1});
    switch (ent8_rand32() % 4u) {
    case 0u:
        a.mov(asmrd1, asmrl);
        a.add(asmrd1, (int64_t)k1);
        a.ror(asmrd1, rot);
        a.xor_(asmrd1, (int64_t)k2);
        a.add(asmrd1, asmrl);
        if (rd1 != rd2) {
            a.mov(asmrd2, asmrd1);
            a.xor_(asmrd2, asmrl);
        }
        break;
    case 1u:
        a.mov(asmrd1, asmrl);
        a.imul(asmrd1, asmrd1, odd_m);
        a.add(asmrd1, (int64_t)k1);
        a.xor_(asmrd1, asmrl);
        if (rd1 != rd2) {
            a.mov(asmrd2, asmrd1);
            a.rol(asmrd2, rot);
            a.sub(asmrd2, (int64_t)k2);
        }
        break;
    case 2u:
        a.mov(asmrd1, asmrl);
        a.add(asmrd1, (int64_t)k1);
        a.test(asmrd1, asmrd1);
        if (rd1 != rd2) {
            a.mov(asmrd2, asmrl);
            a.xor_(asmrd2, (int64_t)k2);
            a.cmovs(asmrd1, asmrd2);
            a.cmovns(asmrd2, asmrd1);
        } else {
            a.bswap(asmrd1);
            a.xor_(asmrd1, (int64_t)k2);
        }
        break;
    default:
        if (rd1 != rd2) {
            a.mov(asmrd1, asmrl);
            a.xor_(asmrd1, (int64_t)k1);
            a.mov(asmrd2, asmrd1);
            a.rol(asmrd2, rot);
            a.add(asmrd2, (int64_t)k2);
            a.xor_(asmrd1, asmrd2);
        } else {
            a.mov(asmrd1, asmrl);
            a.bswap(asmrd1);
            a.add(asmrd1, (int64_t)k1);
            a.ror(asmrd1, rot);
            a.xor_(asmrd1, asmrl);
        }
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
    int bid = instruction->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instruction =
        func->instructions.insert(instruction, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instruction += (ptrdiff_t)jsz;
    return true;
}