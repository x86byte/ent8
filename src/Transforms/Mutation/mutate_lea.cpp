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

using namespace asmjit;
using namespace std;

bool obfuscator::mangle_lea(vector<obfuscator::function_t>::iterator& function,
                            vector<obfuscator::instruction_t>::iterator& instruction) {
    if (!instruction->has_relative || instruction->isjmpcall || instruction->relative.size != 32)
        return false;
    if (instruction->zyinstr->operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    auto x86_reg = resolve_reg(instruction->zyinstr->operands[0].reg.value);
    if (!x86_reg.isValid() || !x86_reg.isGpq() || x86_reg.id() == x86::rsp.id())
        return false;

    auto rand_k = [](uint32_t max_v) -> int32_t {
        return (int32_t)(0x10000u + (ent8_rand32() % (max_v - 0x10000u + 1u)));
    };

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    int64_t delta = 0;
    const uint32_t mode = ent8_rand32() % 4u;
    if (mode == 0u) {
        int32_t k1 = rand_k(0x07FFFFFFu);
        if ((ent8_rand32() & 1u) == 0u) {
            delta = (int64_t)k1;
            a.lea(x86_reg, x86::ptr(x86_reg, -k1));
        } else {
            delta = -(int64_t)k1;
            a.lea(x86_reg, x86::ptr(x86_reg, k1));
        }
    } else if (mode == 1u) {
        int32_t k1 = rand_k(0x03FFFFFFu);
        int32_t k2 = rand_k(0x03FFFFFFu);
        if ((ent8_rand32() & 1u) == 0u) {
            delta = (int64_t)k1 + (int64_t)k2;
            a.lea(x86_reg, x86::ptr(x86_reg, -k1));
            a.lea(x86_reg, x86::ptr(x86_reg, -k2));
        } else {
            delta = -((int64_t)k1 + (int64_t)k2);
            a.lea(x86_reg, x86::ptr(x86_reg, k1));
            a.lea(x86_reg, x86::ptr(x86_reg, k2));
        }
    } else if (mode == 2u) {
        int32_t k1 = rand_k(0x07FFFFFFu);
        int32_t k2 = rand_k(0x07FFFFFFu);
        if (k1 == k2)
            k2 += 0x1357;
        delta = (int64_t)k1 - (int64_t)k2;
        a.lea(x86_reg, x86::ptr(x86_reg, k2));
        a.lea(x86_reg, x86::ptr(x86_reg, -k1));
    } else {
        int32_t k1 = rand_k(0x03FFFFFFu);
        int32_t k2 = rand_k(0x03FFFFFFu);
        int32_t k3 = rand_k(0x03FFFFFFu);
        if ((ent8_rand32() & 1u) == 0u) {
            delta = (int64_t)k1 - (int64_t)k2 + (int64_t)k3;
            a.lea(x86_reg, x86::ptr(x86_reg, -k1));
            a.lea(x86_reg, x86::ptr(x86_reg, k2));
            a.lea(x86_reg, x86::ptr(x86_reg, -k3));
        } else {
            delta = -(int64_t)k1 + (int64_t)k2 - (int64_t)k3;
            a.lea(x86_reg, x86::ptr(x86_reg, k1));
            a.lea(x86_reg, x86::ptr(x86_reg, -k2));
            a.lea(x86_reg, x86::ptr(x86_reg, k3));
        }
    }

    const uint8_t* sb = ch.textSection()->buffer().data();
    size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jitinstructions = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jitinstructions.empty())
        return false;

    int bid = instruction->block_id;
    instruction->location_of_data = (uint64_t)((int64_t)instruction->location_of_data + delta);
    for (auto& jit : jitinstructions)
        jit.block_id = bid;
    size_t cnt = jitinstructions.size();
    instruction = function->instructions.insert(instruction + 1, make_move_iterator(jitinstructions.begin()),
                                                make_move_iterator(jitinstructions.end()));
    instruction += (ptrdiff_t)cnt - 1;
    return true;
}
