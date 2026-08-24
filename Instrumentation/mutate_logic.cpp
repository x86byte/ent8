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
		auto _jit = this->disassemble_blob(_fn, _sz);                       \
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
bool obfuscator::mangle_xor(
        vector<function_t>::iterator& func,
        vector<instruction_t>::iterator& ins)
{
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE || op0.size != 32) return true;
    auto it0 = lookupmap.find(op0.reg.value);
    if (it0 == lookupmap.end())
        return true;
    auto r0 = it0->second.r32();
    if (r0 == x86::esp)
        return true;
    uint32_t imm = (uint32_t)op1.imm.value.u;
    uint32_t K   = (uint32_t)rand();
    assm.xor_(r0, (int32_t)K);
    assm.xor_(r0, (int32_t)(K ^ imm));
    JIT_FLUSH(func, ins);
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
    auto it0 = lookupmap.find(op0.reg.value);
    if (it0 == lookupmap.end())
        return true;
    auto r0 = it0->second.r32();
    if (r0 == x86::esp)
        return true;
    uint32_t imm   = (uint32_t)op1.imm.value.u;
    uint32_t extra = (uint32_t)rand() & ~imm;
    uint32_t mask1 = imm | extra;
    if (mask1 == imm)
        return true;
    assm.and_(r0, (int32_t)mask1);
    assm.and_(r0, (int32_t)imm);
    JIT_FLUSH(func, ins);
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
    auto it0 = lookupmap.find(op0.reg.value);
    if (it0 == lookupmap.end())
        return true;
    auto r0 = it0->second.r32();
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
    assm.or_(r0, (int32_t)A);
    assm.or_(r0, (int32_t)B);
    JIT_FLUSH(func, ins);
    return true;
}