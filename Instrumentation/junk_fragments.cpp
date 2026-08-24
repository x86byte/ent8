#include "../Core/ent8_engine.hpp"
static vector<ZydisRegister> get_function_dead_registers(
    vector<obfuscator::function_t>::iterator& func_iter,
    bool skip_rsp = true)
{
    vector<ZydisRegister> result;
    RegSet used_regs;
    for (auto& instr : func_iter->instructions) {
        auto& zy = instr.zyinstr;
        for (size_t i = 0; i < zy.info.operand_count; ++i) {
            auto& op = zy.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                used_regs.add(op.reg.value);
            }
        }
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
#include "../Materialization/semantic_bridge.hpp"
using namespace std;
bool obfuscator::inject_code_integrity_check(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 20 != 0)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE) rs = dead_list.size()
        > 1 ? dead_list[1] : dead_list[0];
    if (rs == ZYDIS_REGISTER_NONE)
        return false;
    if (rd == rs) {
        auto all = info.live_in.all64(true);
        for (auto r : all) {
            if (r != rd) { rs = r; break; }
        }
        if (rs == rd)
            return false;
    }
    if (rd == rs)
        return false;
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end())
        return false;
    auto asmrd = rd_it->second;
    auto asms = rs_it->second;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    uint32_t magic = (uint32_t)(rand() ^ (rd * 0x9E3779B9));
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.mov(asmrd, asms);
    assm.xor_(asmrd, (int64_t)magic);
    assm.mov(asms, asmrd);
    assm.xor_(asms, (int64_t)magic ^ 0x12345678);
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::insert_timing_check(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 30 != 0)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    auto rd_it = lookupmap.find(rd);
    if (rd_it == lookupmap.end())
        return false;
    auto asmrd = rd_it->second;
    if (!asmrd.isGpq())
        return false;
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE) rs = dead_list.size()
        > 1 ? dead_list[1] : dead_list[0];
    if (rs == ZYDIS_REGISTER_NONE)
        return false;
    auto rs_it = lookupmap.find(rs);
    if (rs_it == lookupmap.end())
        return false;
    auto asms = rs_it->second;
    if (!asms.isGpq())
        return false;
    uint32_t magic = (uint32_t)(rand() ^ (rd * 0x9E3779B9));
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.mov(asmrd, asms);
    assm.xor_(asmrd, (int64_t)magic);
    assm.mov(asms, asmrd);
    assm.xor_(asms, (int64_t)magic ^ 0x12345678);
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::insert_stack_canary(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 25 != 0)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    auto rd_it = lookupmap.find(rd);
    if (rd_it == lookupmap.end())
        return false;
    auto asmrd = rd_it->second;
    if (!asmrd.isGpq())
        return false;
    int32_t canary = (int32_t)(rand() ^ 0xDEADBEEF);
    assm.pushfq();
    assm.push(asmrd);
    assm.mov(asmrd, (int64_t)canary);
    assm.xor_(asmrd, (int64_t)canary);
    assm.add(asmrd, (int64_t)canary);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::insert_control_flow_guard(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 35 != 0)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = dead_list[1];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE) rs = dead_list.size()
        > 2 ? dead_list[2] : dead_list[0];
    if (rs == ZYDIS_REGISTER_NONE)
        return false;
    auto rd1_it = lookupmap.find(rd1);
    auto rd2_it = lookupmap.find(rd2);
    auto rs_it = lookupmap.find(rs);
    if (rd1_it == lookupmap.end() || rd2_it == lookupmap.end() || rs_it == lookupmap.end())
        return false;
    auto asmrd1 = rd1_it->second;
    auto asmrd2 = rd2_it->second;
    auto asms = rs_it->second;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(rand() % 0xFFFF + 1);
    int32_t k2 = (int32_t)(rand() % 0xFFFF + 1);
    assm.pushfq();
    assm.push(asmrd1);
    assm.push(asmrd2);
    assm.mov(asmrd1, asms);
    assm.mov(asmrd2, asms);
    assm.add(asmrd1, (int64_t)k1);
    assm.sub(asmrd2, (int64_t)k2);
    assm.xor_(asmrd1, asmrd2);
    assm.pop(asmrd2);
    assm.pop(asmrd1);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::insert_anti_patch_trap(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 40 != 0)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    auto rd_it = lookupmap.find(rd);
    if (rd_it == lookupmap.end())
        return false;
    auto asmrd = rd_it->second;
    if (!asmrd.isGpq())
        return false;
    uint32_t trap_val = (uint32_t)(rand() | 0x80000000);
    assm.pushfq();
    assm.push(asmrd);
    assm.mov(asmrd, (int64_t)trap_val);
    assm.test(asmrd, asmrd);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0 || sz > 100) {
        code.reset();
        code.init(rt.environment());
        code.attach(&this->assm);
        return false;
    }
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::insert_data_corruption_trap(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 45 != 0)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    auto rd_it = lookupmap.find(rd);
    if (rd_it == lookupmap.end())
        return false;
    auto asmrd = rd_it->second;
    if (!asmrd.isGpq())
        return false;
    uint64_t corrupt_val = ((uint64_t)rand() << 32) | rand();
    assm.pushfq();
    assm.push(asmrd);
    assm.mov(asmrd, (int64_t)corrupt_val);
    assm.not_(asmrd);
    assm.inc(asmrd);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::insert_dead_code_anti_analysis(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if (rand() % 15 != 0)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = dead_list[1];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE) rs = dead_list.size()
        > 2 ? dead_list[2] : dead_list[0];
    if (rs == ZYDIS_REGISTER_NONE)
        return false;
    auto rd1_it = lookupmap.find(rd1);
    auto rd2_it = lookupmap.find(rd2);
    auto rs_it = lookupmap.find(rs);
    if (rd1_it == lookupmap.end() || rd2_it == lookupmap.end() || rs_it == lookupmap.end())
        return false;
    auto asmrd1 = rd1_it->second;
    auto asmrd2 = rd2_it->second;
    auto asms = rs_it->second;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(rand() % 0x3FFFFF + 1);
    int32_t k2 = (int32_t)(rand() % 0x3FFFFF + 1);
    uint8_t rot = (uint8_t)(rand() % 62 + 1);
    assm.pushfq();
    assm.push(asmrd1);
    assm.push(asmrd2);
    assm.mov(asmrd1, asms);
    assm.mov(asmrd2, asms);
    assm.add(asmrd1, (int64_t)k1);
    assm.ror(asmrd1, rot);
    assm.xor_(asmrd1, (int64_t)k2);
    assm.add(asmrd2, (int64_t)k2);
    assm.rol(asmrd2, rot);
    assm.xor_(asmrd2, (int64_t)k1);
    assm.pop(asmrd2);
    assm.pop(asmrd1);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::insert_branch_predictor_poison(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) {
        dead_list = get_function_dead_registers(func_iter);
    }
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = dead_list.size() > 1 ? dead_list[1] : dead_list[0];
    ZydisRegister rs = dead_list.size() > 2 ? dead_list[2] : dead_list[0];
    auto rd1_it = lookupmap.find(rd1);
    auto rd2_it = lookupmap.find(rd2);
    auto rs_it = lookupmap.find(rs);
    if (rd1_it == lookupmap.end() || rd2_it == lookupmap.end() || rs_it == lookupmap.end())
        return false;
    auto asmrd1 = rd1_it->second;
    auto asmrd2 = rd2_it->second;
    auto asms = rs_it->second;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(rand() % 0xFFFF + 1);
    int32_t k2 = (int32_t)(rand() % 0xFFFF + 1);
    assm.pushfq();
    assm.push(asmrd1);
    assm.push(asmrd2);
    assm.mov(asmrd1, asms);
    assm.mov(asmrd2, asms);
    assm.add(asmrd1, (int64_t)k1);
    assm.sub(asmrd2, (int64_t)k2);
    assm.xor_(asmrd1, asmrd2);
    assm.xor_(asmrd2, (int64_t)k1);
    assm.pop(asmrd2);
    assm.pop(asmrd1);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    if (sz == 0 || sz > 200) {
        code.reset();
        code.init(rt.environment());
        code.attach(&this->assm);
        return false;
    }
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}