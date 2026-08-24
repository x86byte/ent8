#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
using namespace std;
bool obfuscator::interleave_instructions(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    if (instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_MOV)
        return false;
    if (instr_iter->zyinstr.info.operand_count < 2)
        return false;
    const auto& op0 = instr_iter->zyinstr.operands[0];
    const auto& op1 = instr_iter->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    if (op1.type != ZYDIS_OPERAND_TYPE_REGISTER && 
        op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
    ZydisRegister dst = op0.reg.value;
    auto dst_it = lookupmap.find(dst);
    if (dst_it == lookupmap.end())
        return false;
    auto asmdst = dst_it->second;
    if (!asmdst.isGpq())
        return false;
    int32_t magic = (int32_t)(rand() % 0x10000);
    assm.push(asmdst);
    assm.pop(asmdst);
    assm.mov(asmdst, asmdst);
    assm.add(asmdst, (int32_t)0);
    assm.sub(asmdst, (int32_t)0);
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