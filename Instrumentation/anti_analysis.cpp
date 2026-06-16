#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
static std::vector<ZydisRegister> get_function_dead_registers(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    bool skip_rsp = true)
{
    std::vector<ZydisRegister> result;
    RegSet used_regs;
    for (auto& instr : func_iter->instructions) {
        auto& zy = instr.zyinstr;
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
    static const ZydisRegister volatile_regs[] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX,
        ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9, ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11
    };
    for (auto reg : volatile_regs) {
        if (!used_regs.contains(reg)) {
            result.push_back(reg);
        }
    }
    static const ZydisRegister callee_saved[] = {
        ZYDIS_REGISTER_RBX, ZYDIS_REGISTER_RDI, ZYDIS_REGISTER_RSI,
        ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13,
        ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15
    };
    for (auto reg : callee_saved) {
        if (!used_regs.contains(reg)) {
            result.push_back(reg);
        }
    }
    return result;
}
bool obfuscator::polymorphic_instruction(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    static const ZydisRegister regs[] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX,
        ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9, ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11
    };
    int count = 1 + rand() % 2;
    for (int n = 0; n < count; n++) {
        ZydisRegister rd = regs[rand() % 7];
        auto rd_it = lookupmap.find(rd);
        if (rd_it == lookupmap.end()) continue;
        auto asmrd = rd_it->second;
        if (!asmrd.isGpq()) continue;
        uint64_t magic = ((uint64_t)rand() << 32) | rand();
        assm.pushfq();
        assm.push(asmrd);
        assm.mov(asmrd, (int64_t)magic);
        assm.xor_(asmrd, (int64_t)(magic ^ 0xA5A5A5A5A5A5A5A5ULL));
        assm.not_(asmrd);
        assm.add(asmrd, (int64_t)1);
        assm.xor_(asmrd, asmrd);
        assm.add(asmrd, (int64_t)2);
        assm.sub(asmrd, (int64_t)1);
        assm.pop(asmrd);
        assm.popfq();
        uint32_t sz = (uint32_t)code.codeSize();
        if (sz == 0 || sz > 100) {
            code.reset();
            code.init(rt.environment());
            code.attach(&assm);
            continue;
        }
        void* fn = nullptr;
        asmjit::Error err = rt.add(&fn, &code);
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        if (err != asmjit::kErrorOk || !fn) continue;
        auto jit = disassemble_blob((void*)fn, sz);
        if (jit.empty()) continue;
        instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
        instr_iter += (int)jit.size();
    }
    return true;
}
bool obfuscator::inject_garbage_junk(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (instr_iter->isjmpcall) return false;
    if (instr_iter->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_RET) return false;
    static const ZydisRegister safe_regs[] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11
    };
    int count = 1 + rand() % 2;
    for (int n = 0; n < count; n++) {
        ZydisRegister rd = safe_regs[rand() % 4];
        auto rd_it = lookupmap.find(rd);
        if (rd_it == lookupmap.end()) continue;
        auto asmrd = rd_it->second;
        if (!asmrd.isGpq()) continue;
        uint64_t val1 = ((uint64_t)rand() << 32) | rand();
        assm.pushfq();
        assm.push(asmrd);
        assm.mov(asmrd, (int64_t)val1);
        assm.add(asmrd, (int64_t)1);
        assm.not_(asmrd);
        assm.sub(asmrd, (int64_t)1);
        assm.pop(asmrd);
        assm.popfq();
        uint32_t sz = (uint32_t)code.codeSize();
        if (sz == 0 || sz > 60) {
            code.reset();
            code.init(rt.environment());
            code.attach(&assm);
            continue;
        }
        void* fn = nullptr;
        asmjit::Error err = rt.add(&fn, &code);
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        if (err != asmjit::kErrorOk || !fn) continue;
        auto jit = disassemble_blob((void*)fn, sz);
        if (jit.empty()) continue;
        instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
        instr_iter += (int)jit.size();
    }
    return true;
}
bool obfuscator::inject_fake_call_graph(
    std::vector<obfuscator::function_t>::iterator& func_iter)
{
    auto& instrs = func_iter->instructions;
    if (instrs.empty()) return false;
    if (instrs.size() < 4) return false;
    if (rand() % 3 != 0) return false;
    auto dead_list = get_function_dead_registers(func_iter);
    if (dead_list.empty()) return false;
    ZydisRegister rd = dead_list[rand() % (int)dead_list.size()];
    auto rd_it = lookupmap.find(rd);
    if (rd_it == lookupmap.end()) rd_it = lookupmap.find(ZYDIS_REGISTER_RAX);
    if (rd_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    if (!asmrd.isGpq()) return false;
    auto label_skip = assm.newLabel();
    auto label_fake = assm.newLabel();
    assm.pushfq();
    assm.push(asmrd);
    assm.jmp(label_skip);
    assm.call(label_fake);
    assm.bind(label_fake);
    assm.pop(asmrd);
    assm.push(asmrd);
    assm.ret();
    assm.bind(label_skip);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0) {
        code.reset(); code.init(rt.environment()); code.attach(&assm);
        return false;
    }
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset(); code.init(rt.environment()); code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = disassemble_blob((void*)fn, sz);
    if (jit.empty()) return false;
    static const uint32_t fake_targets[] = {
        0x41414141, 0x42424242, 0x43434343, 0x44444444,
        0x50000000, 0x60000000, 0x70000000, 0x7FFF0000,
    };
    for (auto& inst : jit) {
        if (inst.zyinstr.info.mnemonic == ZYDIS_MNEMONIC_CALL) {
            inst.has_relative = false;
            inst.isjmpcall = false;
            uint32_t fake = fake_targets[rand() % 8];
            inst.raw_bytes[1] = (uint8_t)(fake & 0xFF);
            inst.raw_bytes[2] = (uint8_t)((fake >> 8) & 0xFF);
            inst.raw_bytes[3] = (uint8_t)((fake >> 16) & 0xFF);
            inst.raw_bytes[4] = (uint8_t)((fake >> 24) & 0xFF);
        } else {
            inst.has_relative = false;
            inst.isjmpcall = false;
        }
    }
    instrs.insert(instrs.end(), jit.begin(), jit.end());
    return true;
}
bool obfuscator::timing_obfuscation(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    const InstrInfo& ii)
{
    if (func_iter->instructions.empty()) return false;
    if (func_iter->instructions.size() < 4) return false;
    if (rand() % 3 != 0) return false;
    auto dead_list = get_function_dead_registers(func_iter);
    ZydisRegister rd = dead_list.empty() ? ZYDIS_REGISTER_RAX : dead_list[0];
    auto rd_it = lookupmap.find(rd);
    if (rd_it == lookupmap.end()) rd_it = lookupmap.find(ZYDIS_REGISTER_RAX);
    if (rd_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    if (!asmrd.isGpq()) return false;
    auto label_skip = assm.newLabel();
    assm.pushfq();
    assm.push(asmrd);
    assm.rdtsc();
    assm.and_(asmrd, 0xFFFF);
    assm.test(asmrd, asmrd);
    assm.jz(label_skip);
    assm.mov(asmrd, 0);
    assm.bind(label_skip);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0) {
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        return false;
    }
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = disassemble_blob((void*)fn, sz);
    if (jit.empty()) return false;
    auto insert_iter = func_iter->instructions.begin();
    insert_iter = func_iter->instructions.insert(insert_iter, jit.begin(), jit.end());
    return true;
}
bool obfuscator::inject_anti_sandbox(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 4 != 0) return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) {
        dead_list = get_function_dead_registers(func_iter);
    }
    if (dead_list.empty()) return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list.size() > 1 ? dead_list[1] : dead_list[0];
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end()) rd_it = lookupmap.find(ZYDIS_REGISTER_RAX);
    if (rs_it == lookupmap.end()) rs_it = lookupmap.find(ZYDIS_REGISTER_RCX);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    auto asms = rs_it->second;
    if (!asmrd.isGpq() || !asms.isGpq()) return false;
    auto label_normal = assm.newLabel();
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.rdtsc();
    assm.mov(asmrd, asms);
    assm.test(asmrd, asmrd);
    assm.jz(label_normal);
    assm.bind(label_normal);
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0) {
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        return false;
    }
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = disassemble_blob((void*)fn, sz);
    if (jit.empty()) return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::inject_hardware_bp_detect(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 4 != 0) return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) {
        dead_list = get_function_dead_registers(func_iter);
    }
    if (dead_list.empty()) return false;
    ZydisRegister rd = dead_list[0];
    auto rd_it = lookupmap.find(rd);
    if (rd_it == lookupmap.end()) rd_it = lookupmap.find(ZYDIS_REGISTER_RAX);
    if (rd_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    if (!asmrd.isGpq()) return false;
    auto label_bp = assm.newLabel();
    auto label_exit = assm.newLabel();
    assm.pushfq();
    assm.push(asmrd);
    assm.pushfq();
    assm.pop(asmrd);
    assm.test(asmrd, asmrd);
    assm.jnz(label_bp);
    assm.mov(asmrd, 0);
    assm.jmp(label_exit);
    assm.bind(label_bp);
    assm.mov(asmrd, 1);
    assm.bind(label_exit);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0) {
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        return false;
    }
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = disassemble_blob((void*)fn, sz);
    if (jit.empty()) return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::inject_trace_check(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 4 != 0) return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) {
        dead_list = get_function_dead_registers(func_iter);
    }
    if (dead_list.empty()) return false;
    ZydisRegister rd = dead_list[0];
    auto rd_it = lookupmap.find(rd);
    if (rd_it == lookupmap.end()) rd_it = lookupmap.find(ZYDIS_REGISTER_RAX);
    if (rd_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    if (!asmrd.isGpq()) return false;
    uint64_t secret = ((uint64_t)rand() << 32) | rand();
    auto label_check = assm.newLabel();
    assm.pushfq();
    assm.push(asmrd);
    assm.mov(asmrd, (int64_t)secret);
    assm.xor_(asmrd, (int64_t)0xDEADC0DE);
    assm.not_(asmrd);
    assm.add(asmrd, (int64_t)0x12345678);
    assm.test(asmrd, asmrd);
    assm.jz(label_check);
    assm.mov(asmrd, 0);
    assm.bind(label_check);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0) {
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        return false;
    }
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = disassemble_blob((void*)fn, sz);
    if (jit.empty()) return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::inject_stack_pivot_detection(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 6 != 0) return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) {
        dead_list = get_function_dead_registers(func_iter);
    }
    if (dead_list.empty()) return false;
    ZydisRegister rd = dead_list[0];
    auto rd_it = lookupmap.find(rd);
    if (rd_it == lookupmap.end()) rd_it = lookupmap.find(ZYDIS_REGISTER_RAX);
    if (rd_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    if (!asmrd.isGpq()) return false;
    auto label_bad = assm.newLabel();
    auto label_exit = assm.newLabel();
    assm.pushfq();
    assm.push(asmrd);
    assm.mov(asmrd, asmjit::x86::rsp);
    assm.sub(asmrd, 0x1000);
    assm.cmp(asmrd, asmjit::x86::rsp);
    assm.ja(label_bad);
    assm.mov(asmrd, asmjit::x86::rsp);
    assm.add(asmrd, 0x100000);
    assm.cmp(asmrd, asmjit::x86::rsp);
    assm.jb(label_bad);
    assm.jmp(label_exit);
    assm.bind(label_bad);
    assm.mov(asmrd, 0);
    assm.bind(label_exit);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0) {
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        return false;
    }
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = disassemble_blob((void*)fn, sz);
    if (jit.empty()) return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::defeat_rle(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    const InstrInfo& ii)
{
    if (func_iter->instructions.empty()) return false;
    if (func_iter->instructions.size() < 4) return false;
    if (rand() % 3 != 0) return false;
    auto dead_list = get_function_dead_registers(func_iter);
    ZydisRegister rd = dead_list.empty() ? ZYDIS_REGISTER_RAX : dead_list[0];
    ZydisRegister rs = dead_list.size() > 1 ? dead_list[1] : ZYDIS_REGISTER_RCX;
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end()) rd_it = lookupmap.find(ZYDIS_REGISTER_RAX);
    if (rs_it == lookupmap.end()) rs_it = lookupmap.find(ZYDIS_REGISTER_RCX);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    auto asms = rs_it->second;
    if (!asmrd.isGpq() || !asms.isGpq()) return false;
    uint64_t load1 = 0x11111111AAAA0000ULL + (rand() % 0x1000);
    uint64_t load2 = 0x22222222BBBB0000ULL + (rand() % 0x1000);
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.mov(asmrd, (int64_t)load1);
    assm.mov(asms, (int64_t)load2);
    assm.add(asmrd, asms);
    assm.sub(asmrd, (int64_t)load2);
    assm.xor_(asmrd, (int64_t)load1);
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0) {
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        return false;
    }
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = disassemble_blob((void*)fn, sz);
    if (jit.empty()) return false;
    auto insert_iter = func_iter->instructions.begin();
    insert_iter = func_iter->instructions.insert(insert_iter, jit.begin(), jit.end());
    return true;
}
bool obfuscator::defeat_constant_propagation(
    std::vector<obfuscator::function_t>::iterator& func_iter)
{
    if (func_iter->instructions.empty()) return false;
    if (func_iter->instructions.size() < 4) return false;
    if (rand() % 3 != 0) return false;
    auto dead_list = get_function_dead_registers(func_iter);
    ZydisRegister rd = dead_list.empty() ? ZYDIS_REGISTER_RAX : dead_list[0];
    ZydisRegister rs = dead_list.size() > 1 ? dead_list[1] : ZYDIS_REGISTER_RCX;
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end()) rd_it = lookupmap.find(ZYDIS_REGISTER_RAX);
    if (rs_it == lookupmap.end()) rs_it = lookupmap.find(ZYDIS_REGISTER_RCX);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    auto asms = rs_it->second;
    if (!asmrd.isGpq() || !asms.isGpq()) return false;
    uint64_t c1 = ((uint64_t)rand() << 32) | rand();
    uint64_t c2 = ((uint64_t)rand() << 32) | rand();
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.mov(asmrd, (int64_t)c1);
    assm.mov(asms, (int64_t)c2);
    assm.add(asmrd, asms);
    assm.sub(asmrd, (int64_t)c2);
    assm.xor_(asmrd, (int64_t)c1);
    assm.mov(asms, asmrd);
    assm.xor_(asms, (int64_t)(c1 ^ c2));
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0) {
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        return false;
    }
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = disassemble_blob((void*)fn, sz);
    if (jit.empty()) return false;
    auto insert_iter = func_iter->instructions.begin();
    insert_iter = func_iter->instructions.insert(insert_iter, jit.begin(), jit.end());
    return true;
}
bool obfuscator::inject_register_confusion(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    static const ZydisRegister safe_regs[] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX,
        ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9
    };
    ZydisRegister rd = safe_regs[rand() % 5];
    ZydisRegister rs = safe_regs[rand() % 5];
    if (rd == rs) rs = safe_regs[(rand() + 1) % 5];
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    auto asms = rs_it->second;
    if (!asmrd.isGpq() || !asms.isGpq()) return false;
    uint64_t imm = ((uint64_t)rand() << 32) | rand();
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.mov(asmrd, (int64_t)imm);
    assm.mov(asms, asmrd);
    assm.xor_(asms, (int64_t)imm);
    assm.not_(asmrd);
    assm.mov(asms, asmrd);
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0 || sz > 60) {
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        return false;
    }
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = disassemble_blob((void*)fn, sz);
    if (jit.empty()) return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::inject_fake_control_flow(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    static const ZydisRegister safe_regs[] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX,
        ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9
    };
    ZydisRegister rd = safe_regs[rand() % 5];
    ZydisRegister rs = safe_regs[rand() % 5];
    if (rd == rs) rs = safe_regs[(rand() + 1) % 5];
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    auto asms = rs_it->second;
    if (!asmrd.isGpq() || !asms.isGpq()) return false;
    uint64_t imm1 = ((uint64_t)rand() << 32) | rand();
    uint64_t imm2 = ((uint64_t)rand() << 32) | rand();
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.mov(asmrd, (int64_t)imm1);
    assm.mov(asms, (int64_t)imm2);
    assm.cmp(asmrd, asms);
    assm.cmovne(asmrd, asms);
    assm.cmove(asms, asmrd);
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0 || sz > 60) {
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        return false;
    }
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = disassemble_blob((void*)fn, sz);
    if (jit.empty()) return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::inject_instruction_skip_detection(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 6 != 0) return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) {
        dead_list = get_function_dead_registers(func_iter);
    }
    if (dead_list.empty()) return false;
    ZydisRegister rd = dead_list[0];
    auto rd_it = lookupmap.find(rd);
    if (rd_it == lookupmap.end()) rd_it = lookupmap.find(ZYDIS_REGISTER_RAX);
    if (rd_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    if (!asmrd.isGpq()) return false;
    uint64_t cookie = ((uint64_t)rand() << 32) | rand();
    assm.pushfq();
    assm.push(asmrd);
    assm.mov(asmrd, (int64_t)cookie);
    assm.not_(asmrd);
    assm.add(asmrd, (int64_t)cookie);
    assm.xor_(asmrd, (int64_t)0xBADCAFELL);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0) {
        code.reset();
        code.init(rt.environment());
        code.attach(&assm);
        return false;
    }
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = disassemble_blob((void*)fn, sz);
    if (jit.empty()) return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
