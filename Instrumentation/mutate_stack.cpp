#include "../Core/ent8_engine.hpp"
using namespace std;

bool obfuscator::mangle_push(
        vector<function_t>::iterator& func,
        vector<instruction_t>::iterator& ins)
{
    if (ins->runtime_address == 0)
        return true;
    if (ins->is_first_instruction)
        return true;
    const auto& op0 = ins->zyinstr.operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return true;
    if (op0.size != 64)
        return true;
    ZydisRegister r64 = ZydisRegisterGetLargestEnclosing(
                            ZYDIS_MACHINE_MODE_LONG_64, op0.reg.value);
    if (r64 == ZYDIS_REGISTER_RSP)
        return true;
    auto it0 = lookupmap.find(r64);
    if (it0 == lookupmap.end())
        return true;
    auto r = it0->second;
    if (!r.isGpq())
        return true;
    assm.sub(x86::rsp, 8);
    assm.mov(x86::ptr(x86::rsp), r);
    JIT_FLUSH(func, ins);
    return true;
}
bool obfuscator::mangle_pop(
        vector<function_t>::iterator& func,
        vector<instruction_t>::iterator& ins)
{
    if (ins->runtime_address == 0)
        return true;
    if (ins->is_first_instruction)
        return true;
    const auto& op0 = ins->zyinstr.operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return true;
    if (op0.size != 64)
        return true;
    ZydisRegister r64 = ZydisRegisterGetLargestEnclosing(
                            ZYDIS_MACHINE_MODE_LONG_64, op0.reg.value);
    if (r64 == ZYDIS_REGISTER_RSP)
        return true;
    auto it0 = lookupmap.find(r64);
    if (it0 == lookupmap.end())
        return true;
    auto r = it0->second;
    if (!r.isGpq())
        return true;
    assm.mov(r, x86::ptr(x86::rsp));
    assm.add(x86::rsp, 8);
    JIT_FLUSH(func, ins);
    return true;
}