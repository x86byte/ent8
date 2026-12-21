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

// ABI- and unwind-safe register operand randomization:
// Rewrites eligible 32/64-bit register-register ALU/CMP/TEST operations
//   <op> dst, src
// into
//   push alt64 ; mov alt, src ; <op> dst, alt ; pop alt64
// preserving exact hardware RFLAGS (PUSH/MOV/POP do not modify RFLAGS),
// preserving RSP outside the sequence, and restoring alt64 unconditionally.
bool obfuscator::randomize_register_usage(vector<obfuscator::function_t>::iterator& func_iter, const FuncAnalysis* fa) {
    (void)fa;
    static const x86::Gp alt_pool[] = {x86::r10, x86::r11, x86::r9, x86::r8, x86::rcx, x86::rdx, x86::rax};

    const uint64_t fn_va_start =
        (!func_iter->instructions.empty()) ? func_iter->instructions.front().runtime_address : 0;
    int replacements = 0;

    for (size_t idx = 0; idx < func_iter->instructions.size(); ++idx) {
        auto& ins = func_iter->instructions[idx];
        if (ins.runtime_address == 0 || ins.is_first_instruction || ins.has_relative || ins.isjmpcall)
            continue;
        if (func_iter->prolog_size > 0 && fn_va_start > 0 &&
            (ins.runtime_address - fn_va_start) < func_iter->prolog_size)
            continue;
        if (!OBF_GATE(6))
            continue;

        auto mn = ins.zyinstr->info.mnemonic;
        if (mn != ZYDIS_MNEMONIC_ADD && mn != ZYDIS_MNEMONIC_SUB && mn != ZYDIS_MNEMONIC_XOR &&
            mn != ZYDIS_MNEMONIC_AND && mn != ZYDIS_MNEMONIC_OR && mn != ZYDIS_MNEMONIC_CMP &&
            mn != ZYDIS_MNEMONIC_TEST)
            continue;

        if (ins.zyinstr->info.operand_count_visible != 2)
            continue;
        const auto& op0 = ins.zyinstr->operands[0];
        const auto& op1 = ins.zyinstr->operands[1];
        if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op1.type != ZYDIS_OPERAND_TYPE_REGISTER)
            continue;
        if (op0.size != op1.size || (op0.size != 32 && op0.size != 64))
            continue;

        auto dst = resolve_reg(op0.reg.value);
        auto src = resolve_reg(op1.reg.value);
        if (!dst.isValid() || !src.isValid())
            continue;
        if (dst.id() == x86::rsp.id() || src.id() == x86::rsp.id() || dst.id() == src.id())
            continue;

        x86::Gp alt64;
        x86::Gp alt64_2;
        int start_pick = (int)(ent8_rand32() % 7u);
        for (int k = 0; k < 7; ++k) {
            const auto& cand = alt_pool[(start_pick + k) % 7];
            if (cand.id() != dst.id() && cand.id() != src.id()) {
                if (!alt64.isValid())
                    alt64 = cand;
                else if (!alt64_2.isValid() && cand.id() != alt64.id()) {
                    alt64_2 = cand;
                    break;
                }
            }
        }
        if (!alt64.isValid())
            continue;

        bool is64 = (op0.size == 64);
        x86::Gp d_reg = is64 ? static_cast<x86::Gp>(dst.r64()) : static_cast<x86::Gp>(dst.r32());
        x86::Gp s_reg = is64 ? static_cast<x86::Gp>(src.r64()) : static_cast<x86::Gp>(src.r32());
        x86::Gp a_reg = is64 ? static_cast<x86::Gp>(alt64.r64()) : static_cast<x86::Gp>(alt64.r32());
        x86::Gp op_src = a_reg;

        auto& ch = acquire_code_holder();
        x86::Assembler a(&ch);
        const uint32_t vmode = alt64_2.isValid() ? (ent8_rand32() % 3u) : (ent8_rand32() % 2u);
        if (vmode == 0u) {
            a.push(alt64);
            a.mov(a_reg, s_reg);
        } else if (vmode == 1u) {
            a.lea(x86::rsp, x86::ptr(x86::rsp, -8));
            a.mov(x86::ptr(x86::rsp), alt64);
            a.mov(a_reg, s_reg);
        } else {
            x86::Gp a2_reg = is64 ? static_cast<x86::Gp>(alt64_2.r64()) : static_cast<x86::Gp>(alt64_2.r32());
            a.push(alt64);
            a.push(alt64_2);
            a.mov(a_reg, s_reg);
            a.mov(a2_reg, a_reg);
            op_src = a2_reg;
        }
        switch (mn) {
        case ZYDIS_MNEMONIC_ADD:
            a.add(d_reg, op_src);
            break;
        case ZYDIS_MNEMONIC_SUB:
            a.sub(d_reg, op_src);
            break;
        case ZYDIS_MNEMONIC_XOR:
            a.xor_(d_reg, op_src);
            break;
        case ZYDIS_MNEMONIC_AND:
            a.and_(d_reg, op_src);
            break;
        case ZYDIS_MNEMONIC_OR:
            a.or_(d_reg, op_src);
            break;
        case ZYDIS_MNEMONIC_CMP:
            a.cmp(d_reg, op_src);
            break;
        case ZYDIS_MNEMONIC_TEST:
            a.test(d_reg, op_src);
            break;
        default:
            break;
        }
        if (vmode == 0u) {
            a.pop(alt64);
        } else if (vmode == 1u) {
            a.mov(alt64, x86::ptr(x86::rsp));
            a.lea(x86::rsp, x86::ptr(x86::rsp, 8));
        } else {
            a.pop(alt64_2);
            a.pop(alt64);
        }

        size_t sz = ch.textSection()->buffer().size();
        if (sz == 0)
            continue;
        auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
        if (jit.empty())
            continue;

        int orig_id = ins.inst_id;
        int orig_bid = ins.block_id;
        for (auto& ji : jit)
            ji.block_id = orig_bid;
        jit.front().inst_id = orig_id;

        func_iter->instructions.erase(func_iter->instructions.begin() + idx);
        func_iter->instructions.insert(func_iter->instructions.begin() + idx, make_move_iterator(jit.begin()),
                                       make_move_iterator(jit.end()));
        idx += jit.size() - 1;
        ++replacements;
    }

    return replacements > 0;
}
