#include "../Core/ent8_engine.hpp"
using namespace std;
static bool next_is_jcc(
    const vector<obfuscator::instruction_t>& instrs,
    vector<obfuscator::instruction_t>::const_iterator it)
{
    ++it;
    while (it != instrs.end()) {
        auto m = it->zyinstr.info.mnemonic;
        if (m == ZYDIS_MNEMONIC_NOP) { ++it; continue; }
        if (m >= ZYDIS_MNEMONIC_JB  && m <= ZYDIS_MNEMONIC_JZ)
            return true;
        if (m == ZYDIS_MNEMONIC_JCXZ || m == ZYDIS_MNEMONIC_JECXZ ||
            m == ZYDIS_MNEMONIC_JRCXZ) return true;
        return false;
    }
    return false;
}

bool obfuscator::mangle_xor(
        vector<function_t>::iterator& func,
        vector<instruction_t>::iterator& ins)
{
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE || op0.size != 32) return true;
    auto r0 = resolve_reg(op0.reg.value).r32();
    if (!r0.isValid())
        return true;
    if (r0 == x86::esp)
        return true;
    uint32_t imm = (uint32_t)op1.imm.value.u;
    uint32_t K   = (uint32_t)rand();
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.xor_(r0, (int32_t)K);
    a.xor_(r0, (int32_t)(K ^ imm));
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
bool obfuscator::mangle_and(
        vector<function_t>::iterator& func,
        vector<instruction_t>::iterator& ins)
{
    if (next_is_jcc(func->instructions, ins))
        return true;
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE || op0.size != 32) return true;
    auto r0 = resolve_reg(op0.reg.value).r32();
    if (!r0.isValid())
        return true;
    if (r0 == x86::esp)
        return true;
    uint32_t imm   = (uint32_t)op1.imm.value.u;
    uint32_t extra = (uint32_t)rand() & ~imm;
    uint32_t mask1 = imm | extra;
    if (mask1 == imm)
        return true;
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.and_(r0, (int32_t)mask1);
    a.and_(r0, (int32_t)imm);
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
bool obfuscator::mangle_or(
        vector<function_t>::iterator& func,
        vector<instruction_t>::iterator& ins)
{
    if (next_is_jcc(func->instructions, ins))
        return true;
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE || op0.size != 32) return true;
    auto r0 = resolve_reg(op0.reg.value).r32();
    if (!r0.isValid())
        return true;
    if (r0 == x86::esp)
        return true;
    uint32_t imm = (uint32_t)op1.imm.value.u;
    if (imm == 0)
        return true;
    uint32_t rand_mask = (uint32_t)rand();
    uint32_t A = imm &  rand_mask;
    uint32_t B = imm & ~rand_mask;
    if (A == 0 || B == 0) {
        A = imm & 0xFFFF0000u;
        B = imm & 0x0000FFFFu;
        if (A == 0 || B == 0)
            return true;
    }
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.or_(r0, (int32_t)A);
    a.or_(r0, (int32_t)B);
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