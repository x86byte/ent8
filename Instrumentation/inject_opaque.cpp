#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
bool obfuscator::insert_polynomial_opaque(
    std::vector<obfuscator::function_t>::iterator& func,
    std::vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty() || dead_list.size() < 2) return false;
    auto live_list = info.live_in.all64(true);
    if (live_list.empty()) return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    ZydisRegister rl = live_list[0];
    if (rd == rs) rs = dead_list.size() > 1 ? dead_list[1] : rd;
    if (rd == rl || rs == rl) {
        for (auto r : live_list) {
            if (r != rd && r != rs) { rl = r; break; }
        }
    }
    if (rd == rl || rs == rl) return false;
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    auto rl_it = lookupmap.find(rl);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end() || rl_it == lookupmap.end())
        return false;
    if (!rd_it->second.isGpq() || !rs_it->second.isGpq() || !rl_it->second.isGpq())
        return false;
    int64_t k1 = (int64_t)(rand() % 0xFFFF + 1);
    int64_t k2 = (int64_t)(rand() % 0xFFFF + 1);
    assm.pushfq();
    assm.push(rd_it->second);
    assm.push(rs_it->second);
    assm.mov(rd_it->second, k1);
    assm.mov(rs_it->second, k2);
    assm.imul(rd_it->second, rd_it->second);
    assm.imul(rs_it->second, rs_it->second);
    assm.sub(rd_it->second, rs_it->second);
    assm.mov(rs_it->second, k1);
    assm.mov(rl_it->second, k2);
    assm.imul(rs_it->second, rs_it->second);
    assm.imul(rl_it->second, rl_it->second);
    assm.sub(rs_it->second, rl_it->second);
    assm.cmp(rd_it->second, rs_it->second);
    assm.pop(rs_it->second);
    assm.pop(rd_it->second);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    asmjit::Error err = this->rt.add(&fn, &code);
    code.reset();
    code.init(this->rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty()) return false;
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_xor_chain_opaque(
    std::vector<obfuscator::function_t>::iterator& func,
    std::vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty() || dead_list.size() < 3) return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    ZydisRegister rt = dead_list[2];
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    auto rt_it = lookupmap.find(rt);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end() || rt_it == lookupmap.end())
        return false;
    if (!rd_it->second.isGpq() || !rs_it->second.isGpq() || !rt_it->second.isGpq())
        return false;
    uint64_t k1 = ((uint64_t)rand() << 32) | rand();
    uint64_t k2 = ((uint64_t)rand() << 32) | rand();
    uint64_t k3 = ((uint64_t)rand() << 32) | rand();
    assm.pushfq();
    assm.push(rd_it->second);
    assm.push(rs_it->second);
    assm.push(rt_it->second);
    assm.mov(rd_it->second, (int64_t)k1);
    assm.mov(rs_it->second, (int64_t)k2);
    assm.mov(rt_it->second, (int64_t)k3);
    assm.xor_(rd_it->second, rs_it->second);
    assm.xor_(rd_it->second, rt_it->second);
    assm.xor_(rd_it->second, (int64_t)(k1 ^ k2 ^ k3));
    assm.test(rd_it->second, rd_it->second);
    assm.cmp(rd_it->second, 0);
    assm.pop(rt_it->second);
    assm.pop(rs_it->second);
    assm.pop(rd_it->second);
    assm.popfq();
    uint32_t sz = (int32_t)code.codeSize();
    void* fn = nullptr;
    asmjit::Error err = this->rt.add(&fn, &code);
    code.reset();
    code.init(this->rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty()) return false;
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_division_opaque(
    std::vector<obfuscator::function_t>::iterator& func,
    std::vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty() || dead_list.size() < 2) return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end())
        return false;
    if (!rd_it->second.isGpq() || !rs_it->second.isGpq())
        return false;
    int32_t k1 = (int32_t)(rand() % 0xFFFE + 2);
    assm.pushfq();
    assm.push(rd_it->second);
    assm.push(rs_it->second);
    assm.mov(rd_it->second, (int64_t)k1);
    assm.mov(rs_it->second, (int64_t)(k1 * k1));
    assm.test(rs_it->second, rs_it->second);
    assm.jz(assm.newLabel());
    assm.idiv(rs_it->second, rd_it->second);
    assm.add(rd_it->second, rd_it->second);
    assm.bind(assm.newLabel());
    assm.pop(rs_it->second);
    assm.pop(rd_it->second);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    asmjit::Error err = this->rt.add(&fn, &code);
    code.reset();
    code.init(this->rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty()) return false;
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_rotate_opaque(
    std::vector<obfuscator::function_t>::iterator& func,
    std::vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty() || dead_list.size() < 2) return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end())
        return false;
    if (!rd_it->second.isGpq() || !rs_it->second.isGpq())
        return false;
    uint8_t rot1 = (uint8_t)(rand() % 32 + 1);
    uint8_t rot2 = (uint8_t)(rand() % 32 + 1);
    assm.pushfq();
    assm.push(rd_it->second);
    assm.push(rs_it->second);
    assm.mov(rd_it->second, (int64_t)0x123456789ABCDEF0);
    assm.mov(rs_it->second, (int64_t)0xFEDCBA9876543210);
    assm.ror(rd_it->second, rot1);
    assm.rol(rs_it->second, rot2);
    assm.xor_(rd_it->second, rs_it->second);
    assm.ror(rd_it->second, rot1);
    assm.rol(rs_it->second, rot2);
    assm.cmp(rd_it->second, rs_it->second);
    assm.pop(rs_it->second);
    assm.pop(rd_it->second);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    asmjit::Error err = this->rt.add(&fn, &code);
    code.reset();
    code.init(this->rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty()) return false;
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_advanced_opaque(
    std::vector<obfuscator::function_t>::iterator& func,
    std::vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    int choice = rand() % 3;
    switch (choice) {
        case 0: return insert_polynomial_opaque(func, instruction, info);
        case 1: return insert_xor_chain_opaque(func, instruction, info);
        case 2: return insert_rotate_opaque(func, instruction, info);
    }
    return false;
}
bool obfuscator::insert_opaque_predicate(
    std::vector<obfuscator::function_t>::iterator& func,
    std::vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE) rs = dead_list.size() > 1 ? dead_list[1] : dead_list[0];
    if (rs == ZYDIS_REGISTER_NONE) return false;
    if (rd == rs) {
        for (auto r : info.live_in.all64(true)) {
            if (r != rd) { rs = r; break; }
        }
        if (rs == rd) return false;
    }
    if (rd == rs) return false;
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    auto asms = rs_it->second;
    if (!asmrd.isGpq() || !asms.isGpq()) return false;
    int32_t magic1 = (int32_t)(rand() % 0x3FFFFF + 1);
    int32_t magic2 = (int32_t)(rand() % 0x3FFFFF + 1);
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.mov(asmrd, (int64_t)magic1);
    assm.mov(asms, (int64_t)magic2);
    assm.add(asmrd, asms);
    assm.sub(asmrd, asms);
    assm.cmp(asmrd, (int64_t)magic1);
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    asmjit::Error err = this->rt.add(&fn, &code);
    code.reset();
    code.init(this->rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty()) return false;
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
