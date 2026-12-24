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
#include "ent8/Analysis/SemanticBridge.hpp"
#include <unordered_set>

using namespace std;

namespace {

    bool emit_flag_safe_loop_noise(x86::Assembler& a, const x86::Gp& rd, const x86::Gp& rl, int depth) {
        if (!rd.isValid() || !rd.isGpq() || rd.id() == x86::rsp.id())
            return false;
        const bool have_rl = rl.isValid() && rl.isGpq() && rl.id() != x86::rsp.id() && rl.id() != rd.id();
        const int32_t c1 = static_cast<int32_t>((ent8_rand32() & 0x3FFF0u) + static_cast<uint32_t>(depth * 17 + 3));
        const int32_t c2 = static_cast<int32_t>((ent8_rand32() & 0x7FFF0u) + static_cast<uint32_t>(depth * 29 + 7));
        const uint8_t shift = static_cast<uint8_t>(1u + (ent8_rand32() % 3u));
        const uint32_t pattern = ent8_rand32() % (have_rl ? 4u : 2u);

        // Only MOV/LEA/BSWAP are emitted here so RFLAGS stays untouched without pushfq/popfq stalls.
        a.push(rd);
        if (pattern == 0u) {
            const int32_t seed = static_cast<int32_t>(ent8_rand32() | 1u);
            a.mov(rd, seed);
            a.lea(rd, x86::qword_ptr(rd, rd, 1, c1));
            a.bswap(rd);
        } else if (pattern == 1u) {
            const int32_t seed = static_cast<int32_t>((ent8_rand32() & 0x0FFFFFFFu) | 0x101u);
            a.mov(rd, seed);
            a.lea(rd, x86::qword_ptr(rd, rd, shift, c1));
            a.lea(rd, x86::qword_ptr(rd, c2));
        } else if (pattern == 2u) {
            a.mov(rd, rl);
            a.lea(rd, x86::qword_ptr(rd, rl, shift, c1));
            a.bswap(rd);
        } else {
            a.lea(rd, x86::qword_ptr(rl, rl, shift, c1));
            a.lea(rd, x86::qword_ptr(rd, rl, 0, c2));
            a.bswap(rd);
        }
        a.pop(rd);
        return true;
    }

} // namespace

bool obfuscator::obfuscate_loop_instr(vector<obfuscator::function_t>::iterator& func,
                                      vector<obfuscator::instruction_t>::iterator& instruction, const InstrInfo& info) {
    if (!info.is_loop_body)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rl = info.live_in.first64(true);
    auto asmrd1 = resolve_reg(rd1);
    auto asmrl = (rl != ZYDIS_REGISTER_NONE) ? resolve_reg(rl) : x86::Gp();
    if (!asmrd1.isValid() || !asmrd1.isGpq() || asmrd1.id() == x86::rsp.id())
        return false;
    const int depth = max(1, info.loop_depth);
    const bool fast_inner = (depth >= 2) || (config_.profile != ProtectionProfile::Max);

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    if (fast_inner || !asmrl.isValid() || !asmrl.isGpq()) {
        if (!emit_flag_safe_loop_noise(a, asmrd1, asmrl, depth))
            return false;
    } else {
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
    }

    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    const int bid = instruction->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    const size_t jsz = jit.size();
    instruction =
        func->instructions.insert(instruction, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instruction += (ptrdiff_t)jsz;
    return true;
}

int obfuscator::obfuscate_loop_preheaders(vector<function_t>::iterator& func, const FuncAnalysis& fa, uint64_t buf_base,
                                          uint64_t fn_va_start, bool is_kernel, bool allow_tamper, int& out_opaque,
                                          int& out_integrity, int& out_anti_patch) {
    if (!fa.profile.has_loops)
        return 0;

    unordered_set<int> preheaders;
    for (const auto& bb : fa.blocks) {
        if (!bb.is_loop_header)
            continue;
        for (int pred : bb.preds) {
            if (pred < 0 || static_cast<size_t>(pred) >= fa.blocks.size())
                continue;
            if (fa.blocks[static_cast<size_t>(pred)].loop_depth < bb.loop_depth) {
                preheaders.insert(pred);
                if (preheaders.size() >= 8u)
                    break;
            }
        }
        if (preheaders.size() >= 8u)
            break;
    }
    if (preheaders.empty())
        return 0;

    unordered_set<int> done_blocks;
    int hoisted = 0;
    bool placed_guard = false;

    for (auto ins = func->instructions.begin(); ins != func->instructions.end(); ++ins) {
        if (ins->runtime_address == 0)
            continue;
        if (func->prolog_size > 0 && (ins->runtime_address - fn_va_start) < func->prolog_size)
            continue;
        const auto mnem = ins->zyinstr->info.mnemonic;
        if (mnem == ZYDIS_MNEMONIC_CALL || mnem == ZYDIS_MNEMONIC_JMP || mnem == ZYDIS_MNEMONIC_RET ||
            mnem == ZYDIS_MNEMONIC_PUSH || mnem == ZYDIS_MNEMONIC_POP || mnem == ZYDIS_MNEMONIC_LEAVE ||
            mnem == ZYDIS_MNEMONIC_ENTER) {
            continue;
        }
        const InstrInfo* ii = fa.get(ins->runtime_address - buf_base);
        if (!ii || ii->block_id < 0 || static_cast<size_t>(ii->block_id) >= fa.blocks.size())
            continue;
        if (preheaders.count(ii->block_id) == 0 || done_blocks.count(ii->block_id) != 0)
            continue;
        if (ii->rva == fa.blocks[static_cast<size_t>(ii->block_id)].start_rva)
            continue;

        bool changed = false;
        if (!is_kernel && allow_tamper && !placed_guard) {
            if ((ent8_rand32() & 1u) == 0u) {
                if (inject_code_integrity_check(func, ins, *ii)) {
                    ++out_integrity;
                    placed_guard = true;
                    changed = true;
                } else if (insert_anti_patch_trap(func, ins, *ii)) {
                    ++out_anti_patch;
                    placed_guard = true;
                    changed = true;
                }
            } else {
                if (insert_anti_patch_trap(func, ins, *ii)) {
                    ++out_anti_patch;
                    placed_guard = true;
                    changed = true;
                } else if (inject_code_integrity_check(func, ins, *ii)) {
                    ++out_integrity;
                    placed_guard = true;
                    changed = true;
                }
            }
        }
        if (!changed && !ii->dead_in.empty() && insert_opaque_predicate(func, ins, *ii)) {
            ++out_opaque;
            changed = true;
        }
        if (!changed && !ii->dead_in.empty()) {
            auto dead_list = ii->dead_in.all64(true);
            if (!dead_list.empty()) {
                auto rd = resolve_reg(dead_list[0]);
                ZydisRegister rl_id = ii->live_in.first64(true);
                auto rl = (rl_id != ZYDIS_REGISTER_NONE) ? resolve_reg(rl_id) : x86::Gp();
                auto& ch = acquire_code_holder();
                x86::Assembler a(&ch);
                if (emit_flag_safe_loop_noise(a, rd, rl, max(1, ii->loop_depth))) {
                    const uint8_t* sb = ch.textSection()->buffer().data();
                    const size_t ssz = ch.textSection()->buffer().size();
                    if (ssz > 0) {
                        auto jit = this->disassemble_blob(sb, static_cast<uint32_t>(ssz));
                        if (!jit.empty()) {
                            const int bid = ins->block_id;
                            for (auto& ji : jit)
                                ji.block_id = bid;
                            const size_t jsz = jit.size();
                            ins = func->instructions.insert(ins, make_move_iterator(jit.begin()),
                                                            make_move_iterator(jit.end()));
                            ins += static_cast<ptrdiff_t>(jsz);
                            changed = true;
                        }
                    }
                }
            }
        }
        if (changed) {
            done_blocks.insert(ii->block_id);
            ++hoisted;
            if (done_blocks.size() >= preheaders.size())
                break;
        }
    }
    return hoisted;
}
