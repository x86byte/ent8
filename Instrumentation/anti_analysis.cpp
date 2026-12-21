#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"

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
                if (op.mem.base != ZYDIS_REGISTER_NONE) used_regs.add(op.mem.base);
                if (op.mem.index != ZYDIS_REGISTER_NONE) used_regs.add(op.mem.index);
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
        if (!asmrd.isValid()) continue;
        if (!asmrd.isGpq()) continue;
        uint64_t magic = ent8_rand64();
        uint64_t mask = ent8_rand64();
        auto& ch = acquire_code_holder();
        x86::Assembler a(&ch);
        PolyFrameState pf = emit_poly_frame_save(a, {asmrd});
        a.mov(asmrd, (int64_t)magic);
        a.xor_(asmrd, (int64_t)(magic ^ mask));
        a.not_(asmrd);
        a.add(asmrd, (int64_t)1);
        a.xor_(asmrd, asmrd);
        a.add(asmrd, (int64_t)2);
        a.sub(asmrd, (int64_t)1);
        emit_poly_frame_restore(a, pf);
        size_t sz = ch.textSection()->buffer().size();
        if (sz == 0 || sz > 160) continue;
        auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
        if (jit.empty()) continue;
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
    if (instr_iter->isjmpcall) return false;
    if (instr_iter->zyinstr->info.mnemonic == ZYDIS_MNEMONIC_RET) return false;
    static const ZydisRegister safe_regs[] = {ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_R10,
                                              ZYDIS_REGISTER_R11};
    int count = 1 + (int)(ent8_rand32() % 2u);
    for (int n = 0; n < count; n++) {
        ZydisRegister rd = safe_regs[ent8_rand32() % 4u];
        auto asmrd = resolve_reg(rd);
        if (!asmrd.isValid()) continue;
        if (!asmrd.isGpq()) continue;
        uint64_t val1 = ent8_rand64();
        auto& ch = acquire_code_holder();
        x86::Assembler a(&ch);
        PolyFrameState pf = emit_poly_frame_save(a, {asmrd});
        a.mov(asmrd, (int64_t)val1);
        a.add(asmrd, (int64_t)1);
        a.not_(asmrd);
        a.sub(asmrd, (int64_t)1);
        emit_poly_frame_restore(a, pf);
        size_t sz = ch.textSection()->buffer().size();
        if (sz == 0 || sz > 120) continue;
        auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
        if (jit.empty()) continue;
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
    if (instrs.size() < 4) return false;
    auto last_m = instrs.back().zyinstr->info.mnemonic;
    if (last_m != ZYDIS_MNEMONIC_RET && last_m != ZYDIS_MNEMONIC_JMP && last_m != ZYDIS_MNEMONIC_UD2 &&
        last_m != ZYDIS_MNEMONIC_INT3)
        return false;
    if ((ent8_rand32() % 3u) != 0u) return false;
    auto dead_list = get_function_dead_registers(func_iter);
    if (dead_list.empty()) return false;
    ZydisRegister rd = dead_list[ent8_rand32() % (uint32_t)dead_list.size()];
    auto asmrd = resolve_reg(rd);
    if (!asmrd.isValid()) asmrd = resolve_reg(ZYDIS_REGISTER_RAX);
    if (!asmrd.isValid()) return false;
    if (!asmrd.isGpq()) return false;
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
    if (sz == 0) return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty()) return false;
    int tail_bid = instrs.back().block_id;
    static const uint32_t fake_targets[] = {
        0x41414141, 0x42424242, 0x43434343, 0x44444444, 0x50000000, 0x60000000, 0x70000000, 0x7FFF0000,
    };
    for (auto& inst : jit) {
        inst.block_id = tail_bid;
        if (inst.zyinstr->info.mnemonic == ZYDIS_MNEMONIC_CALL) {
            inst.has_relative = false;
            inst.isjmpcall = false;
            uint32_t fake = fake_targets[ent8_rand32() % 8u];
            inst.raw_bytes[1] = (uint8_t)(fake & 0xFF);
            inst.raw_bytes[2] = (uint8_t)((fake >> 8) & 0xFF);
            inst.raw_bytes[3] = (uint8_t)((fake >> 16) & 0xFF);
            inst.raw_bytes[4] = (uint8_t)((fake >> 24) & 0xFF);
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
    if (rd == rs) rs = safe_regs[(pick0 + 1u) % 5u];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid()) return false;
    if (!asmrd.isGpq() || !asms.isGpq()) return false;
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
    if (sz == 0 || sz > 120) return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty()) return false;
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
    if (rd == rs) rs = safe_regs[(pick0 + 1u) % 5u];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid()) return false;
    if (!asmrd.isGpq() || !asms.isGpq()) return false;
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
    if (sz == 0 || sz > 120) return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty()) return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}