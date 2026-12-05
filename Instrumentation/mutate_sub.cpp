#include "../Core/ent8_engine.hpp"
using namespace std;
static bool next_is_jcc(
    const vector<obfuscator::instruction_t>& instrs,
    vector<obfuscator::instruction_t>::const_iterator it)
{
    ++it;
    for (int steps = 0; it != instrs.end() && steps < 12; ++it, ++steps) {
        auto m = it->zyinstr.info.mnemonic;
        if (m == ZYDIS_MNEMONIC_CMP || m == ZYDIS_MNEMONIC_TEST ||
            m == ZYDIS_MNEMONIC_ADD || m == ZYDIS_MNEMONIC_SUB ||
            m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_AND ||
            m == ZYDIS_MNEMONIC_OR  || m == ZYDIS_MNEMONIC_CALL ||
            m == ZYDIS_MNEMONIC_RET)
            return false;
        if (m == ZYDIS_MNEMONIC_NOP || m == ZYDIS_MNEMONIC_MOV ||
            m == ZYDIS_MNEMONIC_MOVZX || m == ZYDIS_MNEMONIC_MOVSX ||
            m == ZYDIS_MNEMONIC_MOVSXD || m == ZYDIS_MNEMONIC_LEA ||
            m == ZYDIS_MNEMONIC_PUSH || m == ZYDIS_MNEMONIC_POP)
            continue;
        return true;
    }
    return true;
}

bool obfuscator::mangle_sub(
        vector<function_t>::iterator& func,
        vector<instruction_t>::iterator& ins)
{
    if (next_is_jcc(func->instructions, ins))
        return true;
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type == ZYDIS_OPERAND_TYPE_REGISTER &&
        op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op0.size == 32)
    {
        auto r0 = resolve_reg(op0.reg.value).r32();
        auto r1 = resolve_reg(op1.reg.value).r32();
        if (!r0.isValid() || !r1.isValid())
            return true;
        if (r0 == r1 || r0 == x86::esp || r1 == x86::esp)
            return true;
        asmjit::CodeHolder ch; ch.init(rt.environment());
        x86::Assembler a(&ch);
        a.not_(r0);
        a.add(r0, r1);
        a.not_(r0);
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
    if (op0.type == ZYDIS_OPERAND_TYPE_REGISTER &&
        op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op0.size == 32)
    {
        auto r0 = resolve_reg(op0.reg.value).r32();
        if (!r0.isValid())
            return true;
        if (r0 == x86::esp)
            return true;
        uint32_t imm     = (uint32_t)op1.imm.value.u;
        uint32_t neg_imm = (uint32_t)(-(int32_t)imm);
        uint32_t K       = (uint32_t)(rand() % 0x3FFFFFFF + 1);
        uint32_t rest    = neg_imm - K;
        asmjit::CodeHolder ch; ch.init(rt.environment());
        x86::Assembler a(&ch);
        a.add(r0, (int32_t)K);
        a.add(r0, (int32_t)rest);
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
    return true;
}
bool obfuscator::mangle_neg(
        vector<function_t>::iterator& func,
        vector<instruction_t>::iterator& ins)
{
    if (next_is_jcc(func->instructions, ins))
        return true;
    const auto& op0 = ins->zyinstr.operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op0.size != 32)
        return true;
    auto r0 = resolve_reg(op0.reg.value).r32();
    if (!r0.isValid())
        return true;
    if (r0 == x86::esp)
        return true;
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.not_(r0);
    a.add(r0, 1);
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
bool obfuscator::mangle_not(
        vector<function_t>::iterator& func,
        vector<instruction_t>::iterator& ins)
{
    if (next_is_jcc(func->instructions, ins))
        return true;
    const auto& op0 = ins->zyinstr.operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op0.size != 32)
        return true;
    auto r0 = resolve_reg(op0.reg.value).r32();
    if (!r0.isValid())
        return true;
    if (r0 == x86::esp)
        return true;
    uint32_t K = (uint32_t)rand();
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.pushfq();
    a.xor_(r0, (int32_t)K);
    a.xor_(r0, (int32_t)(K ^ 0xFFFFFFFFu));
    a.popfq();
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
bool obfuscator::mangle_incdec(
        vector<function_t>::iterator& func,
        vector<instruction_t>::iterator& ins)
{
    if (next_is_jcc(func->instructions, ins))
        return true;
    const auto& op0 = ins->zyinstr.operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op0.size != 32)
        return true;
    auto r0 = resolve_reg(op0.reg.value).r32();
    if (!r0.isValid())
        return true;
    if (r0 == x86::esp)
        return true;
    bool    is_inc = (ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_INC);
    int32_t target = is_inc ? 1 : -1;
    int32_t K      = (int32_t)(rand() % 127 + 1);
    int32_t rest   = target - K;
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.add(r0, K);
    a.add(r0, rest);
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