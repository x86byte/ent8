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

static vector<ZydisRegister> get_function_dead_registers(vector<obfuscator::function_t>::iterator& func_iter,
                                                         bool skip_rsp = true) {
    vector<ZydisRegister> result;
    RegSet used_regs;
    for (auto& instr : func_iter->instructions) {
        auto& zy = *instr.zyinstr;
        for (size_t i = 0; i < zy.info.operand_count; ++i) {
            auto& op = zy.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                used_regs.add(op.reg.value);
            }
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                if (op.mem.base != ZYDIS_REGISTER_NONE)
                    used_regs.add(op.mem.base);
                if (op.mem.index != ZYDIS_REGISTER_NONE)
                    used_regs.add(op.mem.index);
            }
        }
    }
    if (skip_rsp) {
        used_regs.add(ZYDIS_REGISTER_RSP);
    }
    static const ZydisRegister volatile_regs[] = {ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX,
                                                  ZYDIS_REGISTER_R8,  ZYDIS_REGISTER_R9,  ZYDIS_REGISTER_R10,
                                                  ZYDIS_REGISTER_R11};
    for (auto reg : volatile_regs) {
        if (!used_regs.contains(reg)) {
            result.push_back(reg);
        }
    }
    static const ZydisRegister callee_saved[] = {ZYDIS_REGISTER_RBX, ZYDIS_REGISTER_RDI, ZYDIS_REGISTER_RSI,
                                                 ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13,
                                                 ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15};
    for (auto reg : callee_saved) {
        if (!used_regs.contains(reg)) {
            result.push_back(reg);
        }
    }
    return result;
}

bool obfuscator::polymorphic_instruction(vector<obfuscator::function_t>::iterator& func_iter,
                                         vector<obfuscator::instruction_t>::iterator& instr_iter) {
    static const ZydisRegister regs[] = {ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_R8,
                                         ZYDIS_REGISTER_R9,  ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11};
    int count = 1 + (int)(ent8_rand32() % 2u);
    for (int n = 0; n < count; n++) {
        ZydisRegister rd = regs[ent8_rand32() % 7u];
        auto asmrd = resolve_reg(rd);
        if (!asmrd.isValid())
            continue;
        if (!asmrd.isGpq())
            continue;
        uint64_t magic = ent8_rand64();
        uint64_t mask = ent8_rand64();
        uint8_t rot = (uint8_t)(1u + (ent8_rand32() % 61u));
        int32_t m_odd = (int32_t)((ent8_rand32() & 0x3FFFFEu) | 0x10001u);
        auto& ch = acquire_code_holder();
        x86::Assembler a(&ch);
        PolyFrameState pf = emit_poly_frame_save(a, {asmrd});
        switch (ent8_rand32() % 3u) {
        case 0u:
            a.mov(asmrd, (int64_t)magic);
            a.xor_(asmrd, (int64_t)(magic ^ mask));
            a.ror(asmrd, rot);
            a.not_(asmrd);
            a.add(asmrd, (int64_t)((int32_t)mask));
            break;
        case 1u:
            a.mov(asmrd, (int64_t)magic);
            a.imul(asmrd, asmrd, m_odd);
            a.bswap(asmrd);
            a.xor_(asmrd, (int64_t)mask);
            break;
        default:
            a.mov(asmrd, (int64_t)mask);
            a.add(asmrd, (int64_t)((int32_t)(magic & 0x3FFFFFu)));
            a.rol(asmrd, rot);
            a.neg(asmrd);
            a.xor_(asmrd, (int64_t)(magic & 0x7FFFFFFFu));
            break;
        }
        emit_poly_frame_restore(a, pf);
        size_t sz = ch.textSection()->buffer().size();
        if (sz == 0 || sz > 160)
            continue;
        auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
        if (jit.empty())
            continue;
        int bid = instr_iter->block_id;
        for (auto& ji : jit)
            ji.block_id = bid;
        size_t jsz = jit.size();
        instr_iter =
            func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
        instr_iter += (ptrdiff_t)jsz;
    }
    return true;
}

bool obfuscator::inject_garbage_junk(vector<obfuscator::function_t>::iterator& func_iter,
                                     vector<obfuscator::instruction_t>::iterator& instr_iter, const InstrInfo& info) {
    if (instr_iter->isjmpcall)
        return false;
    if (instr_iter->zyinstr->info.mnemonic == ZYDIS_MNEMONIC_RET)
        return false;
    static const ZydisRegister safe_regs[] = {ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_R10,
                                              ZYDIS_REGISTER_R11};
    int count = 1 + (int)(ent8_rand32() % 2u);
    for (int n = 0; n < count; n++) {
        ZydisRegister rd = safe_regs[ent8_rand32() % 4u];
        auto asmrd = resolve_reg(rd);
        if (!asmrd.isValid())
            continue;
        if (!asmrd.isGpq())
            continue;
        uint64_t val1 = ent8_rand64();
        int32_t k = (int32_t)((ent8_rand32() & 0x3FFFFEu) + 1u);
        uint8_t rot = (uint8_t)(1u + (ent8_rand32() % 61u));
        auto& ch = acquire_code_holder();
        x86::Assembler a(&ch);
        PolyFrameState pf = emit_poly_frame_save(a, {asmrd});
        switch (ent8_rand32() % 3u) {
        case 0u:
            a.mov(asmrd, (int64_t)val1);
            a.rol(asmrd, rot);
            a.xor_(asmrd, (int64_t)k);
            a.neg(asmrd);
            break;
        case 1u:
            a.mov(asmrd, (int64_t)val1);
            a.bswap(asmrd);
            a.add(asmrd, (int64_t)k);
            a.xor_(asmrd, (int64_t)(k ^ 0x5A3C));
            break;
        default:
            a.mov(asmrd, (int64_t)val1);
            a.imul(asmrd, asmrd, (int32_t)(k | 1));
            a.shr(asmrd, (uint8_t)(1u + (rot % 15u)));
            a.not_(asmrd);
            break;
        }
        emit_poly_frame_restore(a, pf);
        size_t sz = ch.textSection()->buffer().size();
        if (sz == 0 || sz > 120)
            continue;
        auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
        if (jit.empty())
            continue;
        int bid = instr_iter->block_id;
        for (auto& ji : jit)
            ji.block_id = bid;
        size_t jsz = jit.size();
        instr_iter =
            func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
        instr_iter += (ptrdiff_t)jsz;
    }
    return true;
}

bool obfuscator::inject_fake_call_graph(vector<obfuscator::function_t>::iterator& func_iter) {
    auto& instrs = func_iter->instructions;
    if (instrs.size() < 4)
        return false;
    auto last_m = instrs.back().zyinstr->info.mnemonic;
    if (last_m != ZYDIS_MNEMONIC_RET && last_m != ZYDIS_MNEMONIC_JMP && last_m != ZYDIS_MNEMONIC_UD2 &&
        last_m != ZYDIS_MNEMONIC_INT3)
        return false;
    if ((ent8_rand32() % 3u) != 0u)
        return false;
    auto dead_list = get_function_dead_registers(func_iter);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[ent8_rand32() % (uint32_t)dead_list.size()];
    auto asmrd = resolve_reg(rd);
    if (!asmrd.isValid())
        asmrd = resolve_reg(ZYDIS_REGISTER_RAX);
    if (!asmrd.isValid())
        return false;
    if (!asmrd.isGpq())
        return false;
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    auto label_skip = a.newLabel();
    auto label_fake = a.newLabel();
    PolyFrameState pf = emit_poly_frame_save(a, {asmrd});
    a.jmp(label_skip);
    a.call(label_fake);
    a.bind(label_fake);
    a.pop(asmrd);
    a.push(asmrd);
    a.ret();
    a.bind(label_skip);
    emit_poly_frame_restore(a, pf);
    a.ud2();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    int tail_bid = instrs.back().block_id;
    for (auto& inst : jit) {
        inst.block_id = tail_bid;
        if (inst.zyinstr->info.mnemonic == ZYDIS_MNEMONIC_CALL) {
            inst.has_relative = false;
            inst.isjmpcall = false;
            int32_t mag = (int32_t)(0x40u + (ent8_rand32() % 0x3FF00u));
            uint32_t rel = (uint32_t)((ent8_rand32() & 1u) ? mag : -mag);
            inst.raw_bytes[1] = (uint8_t)(rel & 0xFFu);
            inst.raw_bytes[2] = (uint8_t)((rel >> 8) & 0xFFu);
            inst.raw_bytes[3] = (uint8_t)((rel >> 16) & 0xFFu);
            inst.raw_bytes[4] = (uint8_t)((rel >> 24) & 0xFFu);
        } else {
            inst.has_relative = false;
            inst.isjmpcall = false;
        }
    }
    instrs.insert(instrs.end(), make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    return true;
}

bool obfuscator::inject_register_confusion(vector<obfuscator::function_t>::iterator& func_iter,
                                           vector<obfuscator::instruction_t>::iterator& instr_iter,
                                           const InstrInfo& info) {
    static const ZydisRegister safe_regs[] = {ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX,
                                              ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9};
    uint32_t pick0 = ent8_rand32() % 5u;
    ZydisRegister rd = safe_regs[pick0];
    ZydisRegister rs = safe_regs[ent8_rand32() % 5u];
    if (rd == rs)
        rs = safe_regs[(pick0 + 1u) % 5u];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    uint64_t imm = ent8_rand64();
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    PolyFrameState pf = emit_poly_frame_save(a, {asmrd, asms});
    a.mov(asmrd, (int64_t)imm);
    a.mov(asms, asmrd);
    a.xor_(asms, (int64_t)imm);
    a.not_(asmrd);
    a.mov(asms, asmrd);
    emit_poly_frame_restore(a, pf);
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0 || sz > 120)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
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

bool obfuscator::inject_fake_control_flow(vector<obfuscator::function_t>::iterator& func_iter,
                                          vector<obfuscator::instruction_t>::iterator& instr_iter,
                                          const InstrInfo& info) {
    static const ZydisRegister safe_regs[] = {ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX,
                                              ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9};
    uint32_t pick0 = ent8_rand32() % 5u;
    ZydisRegister rd = safe_regs[pick0];
    ZydisRegister rs = safe_regs[ent8_rand32() % 5u];
    if (rd == rs)
        rs = safe_regs[(pick0 + 1u) % 5u];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    uint64_t imm1 = ent8_rand64();
    uint64_t imm2 = ent8_rand64();
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    PolyFrameState pf = emit_poly_frame_save(a, {asmrd, asms});
    a.mov(asmrd, (int64_t)imm1);
    a.mov(asms, (int64_t)imm2);
    a.cmp(asmrd, asms);
    a.cmovne(asmrd, asms);
    a.cmove(asms, asmrd);
    emit_poly_frame_restore(a, pf);
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0 || sz > 120)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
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