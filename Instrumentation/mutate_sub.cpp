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

static bool splice_replacement(
    obfuscator* self,
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& ins,
    asmjit::CodeHolder& ch)
{
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = self->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;

    int orig_id  = ins->inst_id;
    int orig_bid = ins->block_id;
    for (auto& ji : jit)
        ji.block_id = orig_bid;
    jit.front().inst_id = orig_id;

    size_t idx = (size_t)(ins - func->instructions.begin());
    func->instructions.erase(func->instructions.begin() + idx);
    ins = func->instructions.insert(func->instructions.begin() + idx, jit.begin(), jit.end());
    ins += (int)jit.size() - 1;
    return true;
}

bool obfuscator::mangle_sub(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || ins->has_relative || next_is_jcc(func->instructions, ins))
        return false;
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || (op0.size != 32 && op0.size != 64))
        return false;

    auto base0 = resolve_reg(op0.reg.value);
    if (!base0.isValid() || base0.id() == x86::rsp.id())
        return false;

    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    x86::Assembler a(&ch);

    if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.size == op0.size) {
        auto base1 = resolve_reg(op1.reg.value);
        if (!base1.isValid() || base1.id() == x86::rsp.id() || base0.id() == base1.id())
            return false;
        // Identity: x - y == ~(~x + y)
        if (op0.size == 64) {
            a.not_(base0.r64());
            a.add(base0.r64(), base1.r64());
            a.not_(base0.r64());
        } else {
            a.not_(base0.r32());
            a.add(base0.r32(), base1.r32());
            a.not_(base0.r32());
        }
        return splice_replacement(this, func, ins, ch);
    }

    if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        int64_t imm = op1.imm.is_signed ? op1.imm.value.s : (int64_t)op1.imm.value.u;
        if (imm <= INT32_MIN / 2 || imm >= INT32_MAX / 2)
            return false;
        int32_t neg_imm = -(int32_t)imm;
        int32_t k       = (int32_t)((rand() % 0x1FFFFFFFu) + 1u);
        int32_t rest    = neg_imm - k;
        if (op0.size == 64) {
            a.add(base0.r64(), k);
            a.add(base0.r64(), rest);
        } else {
            a.add(base0.r32(), k);
            a.add(base0.r32(), rest);
        }
        return splice_replacement(this, func, ins, ch);
    }

    return false;
}

bool obfuscator::mangle_neg(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || next_is_jcc(func->instructions, ins))
        return false;
    const auto& op0 = ins->zyinstr.operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || (op0.size != 32 && op0.size != 64))
        return false;
    auto base0 = resolve_reg(op0.reg.value);
    if (!base0.isValid() || base0.id() == x86::rsp.id())
        return false;

    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    x86::Assembler a(&ch);
    if (op0.size == 64) {
        a.not_(base0.r64());
        a.add(base0.r64(), 1);
    } else {
        a.not_(base0.r32());
        a.add(base0.r32(), 1);
    }
    return splice_replacement(this, func, ins, ch);
}

bool obfuscator::mangle_not(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction)
        return false;
    const auto& op0 = ins->zyinstr.operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || (op0.size != 32 && op0.size != 64))
        return false;
    auto base0 = resolve_reg(op0.reg.value);
    if (!base0.isValid() || base0.id() == x86::rsp.id())
        return false;

    int32_t k = (int32_t)(((uint32_t)rand() << 16) ^ (uint32_t)rand());
    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.pushfq();
    if (op0.size == 64) {
        a.xor_(base0.r64(), k);
        a.xor_(base0.r64(), ~k);
    } else {
        a.xor_(base0.r32(), k);
        a.xor_(base0.r32(), ~k);
    }
    a.popfq();
    return splice_replacement(this, func, ins, ch);
}

bool obfuscator::mangle_incdec(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || next_is_jcc(func->instructions, ins))
        return false;
    const auto& op0 = ins->zyinstr.operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || (op0.size != 32 && op0.size != 64))
        return false;
    auto base0 = resolve_reg(op0.reg.value);
    if (!base0.isValid() || base0.id() == x86::rsp.id())
        return false;

    bool    is_inc = (ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_INC);
    int32_t target = is_inc ? 1 : -1;
    int32_t k      = (int32_t)(rand() % 4095 + 17);
    int32_t rest   = target - k;

    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    x86::Assembler a(&ch);
    if (op0.size == 64) {
        a.add(base0.r64(), k);
        a.add(base0.r64(), rest);
    } else {
        a.add(base0.r32(), k);
        a.add(base0.r32(), rest);
    }
    return splice_replacement(this, func, ins, ch);
}
