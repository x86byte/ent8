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
    auto r = resolve_reg(r64);
    if (!r.isValid())
        return true;
    if (!r.isGpq())
        return true;
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    // Use LEA to adjust RSP without clobbering RFLAGS (PUSH never modifies flags).
    a.lea(x86::rsp, x86::ptr(x86::rsp, -8));
    a.mov(x86::ptr(x86::rsp), r);
    size_t _sz = ch.textSection()->buffer().size();
    if (_sz == 0) return true;
    auto _jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)_sz);
    if (_jit.empty()) return true;
    int _orig = ins->inst_id;
    ins = func->instructions.erase(ins);
    if (ins != func->instructions.begin()) --ins;
    else {
        _jit.front().inst_id = _orig;
        for (int _k=(int)_jit.size()-1;_k>=0;--_k)
            ins = func->instructions.insert(ins, _jit[_k]);
        ins += (int)_jit.size()-1;
        return true;
    }
    _jit.front().inst_id = _orig;
    for (auto& _ji : _jit)
        ins = func->instructions.insert(ins + 1, _ji);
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
    auto r = resolve_reg(r64);
    if (!r.isValid())
        return true;
    if (!r.isGpq())
        return true;
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    // Use LEA to adjust RSP without clobbering RFLAGS (POP never modifies flags).
    a.mov(r, x86::ptr(x86::rsp));
    a.lea(x86::rsp, x86::ptr(x86::rsp, 8));
    size_t _sz = ch.textSection()->buffer().size();
    if (_sz == 0) return true;
    auto _jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)_sz);
    if (_jit.empty()) return true;
    int _orig = ins->inst_id;
    ins = func->instructions.erase(ins);
    if (ins != func->instructions.begin()) --ins;
    else {
        _jit.front().inst_id = _orig;
        for (int _k=(int)_jit.size()-1;_k>=0;--_k)
            ins = func->instructions.insert(ins, _jit[_k]);
        ins += (int)_jit.size()-1;
        return true;
    }
    _jit.front().inst_id = _orig;
    for (auto& _ji : _jit)
        ins = func->instructions.insert(ins + 1, _ji);
    return true;
}