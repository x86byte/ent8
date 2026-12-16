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

static bool splice_logic_replacement(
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

bool obfuscator::mangle_xor(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || ins->has_relative)
        return false;
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
        (op0.size != 32 && op0.size != 64))
        return false;

    auto base0 = resolve_reg(op0.reg.value);
    if (!base0.isValid() || base0.id() == x86::rsp.id())
        return false;

    int64_t imm64 = op1.imm.is_signed ? op1.imm.value.s : (int64_t)op1.imm.value.u;
    if (op0.size == 64 && (imm64 < INT32_MIN || imm64 > INT32_MAX))
        return false;

    int32_t imm = (int32_t)imm64;
    int32_t k   = (int32_t)(((uint32_t)rand() << 16) ^ (uint32_t)rand());

    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    x86::Assembler a(&ch);
    if (op0.size == 64) {
        a.xor_(base0.r64(), k);
        a.xor_(base0.r64(), k ^ imm);
    } else {
        a.xor_(base0.r32(), k);
        a.xor_(base0.r32(), k ^ imm);
    }
    return splice_logic_replacement(this, func, ins, ch);
}

bool obfuscator::mangle_and(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || ins->has_relative || next_is_jcc(func->instructions, ins))
        return false;
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
        op0.size != 32)
        return false;

    auto r0 = resolve_reg(op0.reg.value).r32();
    if (!r0.isValid() || r0.id() == x86::rsp.id())
        return false;

    uint32_t imm   = (uint32_t)op1.imm.value.u;
    uint32_t extra = (((uint32_t)rand() << 16) ^ (uint32_t)rand()) & ~imm;
    uint32_t mask1 = imm | extra;
    if (mask1 == imm)
        return false;

    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.and_(r0, (int32_t)mask1);
    a.and_(r0, (int32_t)imm);
    return splice_logic_replacement(this, func, ins, ch);
}

bool obfuscator::mangle_or(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || ins->has_relative || next_is_jcc(func->instructions, ins))
        return false;
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
        op0.size != 32)
        return false;

    auto r0 = resolve_reg(op0.reg.value).r32();
    if (!r0.isValid() || r0.id() == x86::rsp.id())
        return false;

    uint32_t imm = (uint32_t)op1.imm.value.u;
    if (imm == 0)
        return false;

    uint32_t rand_mask = (((uint32_t)rand() << 16) ^ (uint32_t)rand());
    uint32_t m1 = imm &  rand_mask;
    uint32_t m2 = imm & ~rand_mask;
    if (m1 == 0 || m2 == 0) {
        uint32_t low_bit = imm & (0u - imm);
        m1 = low_bit;
        m2 = imm ^ low_bit;
        if (m1 == 0 || m2 == 0)
            return false;
    }

    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.or_(r0, (int32_t)m1);
    a.or_(r0, (int32_t)m2);
    return splice_logic_replacement(this, func, ins, ch);
}
