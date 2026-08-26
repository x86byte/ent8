#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
using namespace std;
bool obfuscator::insert_polynomial_opaque(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.size() < 3)
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    ZydisRegister rl = dead_list[2];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    auto asmrl = resolve_reg(rl);
    if (!asmrd.isValid() || !asms.isValid() || !asmrl.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq() || !asmrl.isGpq())
        return false;
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    int64_t k1 = (int64_t)(rand() % 0xFFFF + 1);
    int64_t k2 = (int64_t)(rand() % 0xFFFF + 1);
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.push(asmrl);
    assm.mov(asmrd, k1);
    assm.mov(asms, k2);
    assm.imul(asmrd, asmrd);
    assm.imul(asms, asms);
    assm.sub(asmrd, asms);
    assm.mov(asms, k1);
    assm.mov(asmrl, k2);
    assm.imul(asms, asms);
    assm.imul(asmrl, asmrl);
    assm.sub(asms, asmrl);
    assm.cmp(asmrd, asms);
    assm.pop(asmrl);
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    asmjit::Error err = this->rt.add(&fn, &code);
    code.reset();
    code.init(this->rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_xor_chain_opaque(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty() || dead_list.size() < 3)
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    ZydisRegister rt = dead_list[2];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    auto asmrt = resolve_reg(rt);
    if (!asmrd.isValid() || !asms.isValid() || !asmrt.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq() || !asmrt.isGpq())
        return false;
    uint64_t k1 = ((uint64_t)rand() << 32) | rand();
    uint64_t k2 = ((uint64_t)rand() << 32) | rand();
    uint64_t k3 = ((uint64_t)rand() << 32) | rand();
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.push(asmrt);
    assm.mov(asmrd, (int64_t)k1);
    assm.mov(asms, (int64_t)k2);
    assm.mov(asmrt, (int64_t)k3);
    assm.xor_(asmrd, asms);
    assm.xor_(asmrd, asmrt);
    assm.xor_(asmrd, (int64_t)(k1 ^ k2 ^ k3));
    assm.test(asmrd, asmrd);
    assm.cmp(asmrd, 0);
    assm.pop(asmrt);
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (int32_t)code.codeSize();
    void* fn = nullptr;
    asmjit::Error err = this->rt.add(&fn, &code);
    code.reset();
    code.init(this->rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_division_opaque(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty() || dead_list.size() < 2)
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(rand() % 0xFFFE + 2);
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.mov(asmrd, (int64_t)k1);
    assm.mov(asms, (int64_t)(k1 * k1));
    assm.test(asms, asms);
    assm.jz(assm.newLabel());
    assm.idiv(asms, asmrd);
    assm.add(asmrd, asmrd);
    assm.bind(assm.newLabel());
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    asmjit::Error err = this->rt.add(&fn, &code);
    code.reset();
    code.init(this->rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_rotate_opaque(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty() || dead_list.size() < 2)
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    uint8_t rot1 = (uint8_t)(rand() % 32 + 1);
    uint8_t rot2 = (uint8_t)(rand() % 32 + 1);
    assm.pushfq();
    assm.push(asmrd);
    assm.push(asms);
    assm.mov(asmrd, (int64_t)0x123456789ABCDEF0);
    assm.mov(asms, (int64_t)0xFEDCBA9876543210);
    assm.ror(asmrd, rot1);
    assm.rol(asms, rot2);
    assm.xor_(asmrd, asms);
    assm.ror(asmrd, rot1);
    assm.rol(asms, rot2);
    assm.cmp(asmrd, asms);
    assm.pop(asms);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    asmjit::Error err = this->rt.add(&fn, &code);
    code.reset();
    code.init(this->rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_advanced_opaque(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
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
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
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
        for (auto r : info.live_in.all64(true)) {
            if (r != rd) { rs = r; break; }
        }
        if (rs == rd)
            return false;
    }
    if (rd == rs)
        return false;
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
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
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}