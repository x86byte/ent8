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
#define JIT_FLUSH(func, ins)                                                \
    do {                                                                    \
        uint32_t _sz  = (uint32_t)code.codeSize();                         \
        void*    _fn  = nullptr;                                            \
        auto     _err = rt.add(&_fn, &code);                               \
        code.reset();                                                       \
        code.init(rt.environment());                                        \
        code.attach(&this->assm);                                           \
        if (_err != asmjit::kErrorOk || !_fn) return true;                 \
        auto _jit = this->disassemble_blob((uint8_t*)_fn, _sz);            \
        rt.release(_fn);                                                    \
        if (_jit.empty()) return true;                                      \
        int _orig = (ins)->inst_id;                                         \
        (ins) = (func)->instructions.erase(ins);                           \
        if ((ins) != (func)->instructions.begin()) (ins) -= 1;              \
        else {                                                              \
            _jit.front().inst_id = _orig;                                   \
            for (int _k=(int)_jit.size()-1;_k>=0;--_k)                      \
                (ins)=(func)->instructions.insert((ins),_jit[_k]);          \
            (ins)+=(int)_jit.size()-1;                                      \
            break;                                                           \
        }                                                                   \
        _jit.front().inst_id = _orig;                                       \
        for (auto& _ji : _jit)                                              \
            (ins) = (func)->instructions.insert((ins) + 1, _ji);           \
    } while(0)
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
        auto it0 = lookupmap.find(op0.reg.value);
        auto it1 = lookupmap.find(op1.reg.value);
        if (it0 == lookupmap.end() || it1 == lookupmap.end())
            return true;
        auto r0 = it0->second.r32(), r1 = it1->second.r32();
        if (r0 == r1 || r0 == x86::esp || r1 == x86::esp)
            return true;
        assm.not_(r0);
        assm.add(r0, r1);
        assm.not_(r0);
        JIT_FLUSH(func, ins);
        return true;
    }
    if (op0.type == ZYDIS_OPERAND_TYPE_REGISTER &&
        op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op0.size == 32)
    {
        auto it0 = lookupmap.find(op0.reg.value);
        if (it0 == lookupmap.end())
            return true;
        auto r0 = it0->second.r32();
        if (r0 == x86::esp)
            return true;
        uint32_t imm     = (uint32_t)op1.imm.value.u;
        uint32_t neg_imm = (uint32_t)(-(int32_t)imm);
        uint32_t K       = (uint32_t)(rand() % 0x3FFFFFFF + 1);
        uint32_t rest    = neg_imm - K;
        assm.add(r0, (int32_t)K);
        assm.add(r0, (int32_t)rest);
        JIT_FLUSH(func, ins);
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
    auto it0 = lookupmap.find(op0.reg.value);
    if (it0 == lookupmap.end())
        return true;
    auto r0 = it0->second.r32();
    if (r0 == x86::esp)
        return true;
    assm.not_(r0);
    assm.add(r0, 1);
    JIT_FLUSH(func, ins);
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
    auto it0 = lookupmap.find(op0.reg.value);
    if (it0 == lookupmap.end())
        return true;
    auto r0 = it0->second.r32();
    if (r0 == x86::esp)
        return true;
    uint32_t K = (uint32_t)rand();
    assm.xor_(r0, (int32_t)K);
    assm.xor_(r0, (int32_t)(K ^ 0xFFFFFFFFu));
    JIT_FLUSH(func, ins);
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
    auto it0 = lookupmap.find(op0.reg.value);
    if (it0 == lookupmap.end())
        return true;
    auto r0 = it0->second.r32();
    if (r0 == x86::esp)
        return true;
    bool    is_inc = (ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_INC);
    int32_t target = is_inc ? 1 : -1;
    int32_t K      = (int32_t)(rand() % 127 + 1);
    int32_t rest   = target - K;
    assm.add(r0, K);
    assm.add(r0, rest);
    JIT_FLUSH(func, ins);
    return true;
}