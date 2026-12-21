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

using namespace std;

bool obfuscator::obfuscate_ff(vector<obfuscator::function_t>::iterator& function,
                              vector<obfuscator::instruction_t>::iterator& instruction) {
    instruction_t conditional_jmp{};
    conditional_jmp.load(function->func_id, {0xEB});
    conditional_jmp.isjmpcall = false;
    conditional_jmp.has_relative = false;
    instruction = function->instructions.insert(instruction, conditional_jmp);
    instruction++;
    return true;
}

bool obfuscator::add_junk(vector<obfuscator::function_t>::iterator& function,
                          vector<obfuscator::instruction_t>::iterator& instruction) {
    return true;
}
