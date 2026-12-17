#include "../Core/ent8_engine.hpp"
using namespace std;

static bool flags_may_be_read_after(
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

bool obfuscator::mangle_add(
    vector<obfuscator::function_t>::iterator& function,
    vector<obfuscator::instruction_t>::iterator& instruction)
{
    if (instruction->is_first_instruction || instruction->has_relative)
        return false;
    if (flags_may_be_read_after(function->instructions, instruction))
        return false;

    const auto& op0 = instruction->zyinstr.operands[0];
    const auto& op1 = instruction->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;

    auto first = resolve_reg(op0.reg.value);
    if (!first.isValid() || first.id() == x86::rsp.id())
        return false;

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);

    if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op0.size == op1.size &&
        (op0.size == 32 || op0.size == 64))
    {
        auto second = resolve_reg(op1.reg.value);
        if (!second.isValid() || second.id() == x86::rsp.id() || first.id() == second.id())
            return false;
        if (op0.size == 64) {
            a.push(second.r64());
            a.neg(second.r64());
            a.sub(first.r64(), second.r64());
            a.pop(second.r64());
        } else {
            a.push(second.r64());
            a.neg(second.r32());
            a.sub(first.r32(), second.r32());
            a.pop(second.r64());
        }
    } else if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && (op0.size == 32 || op0.size == 64)) {
        int64_t imm = op1.imm.is_signed ? op1.imm.value.s : (int64_t)op1.imm.value.u;
        if (imm < INT32_MIN / 2 || imm > INT32_MAX / 2)
            return false;
        int32_t k = (int32_t)((ent8_rand32() % 0x1FFFFFFFu) + 0x135u);
        int32_t rest = (int32_t)imm - k;
        if (op0.size == 64) {
            a.add(first.r64(), k);
            a.sub(first.r64(), -rest);
        } else {
            a.add(first.r32(), k);
            a.sub(first.r32(), -rest);
        }
    } else {
        return false;
    }

    const uint8_t* sb = ch.textSection()->buffer().data();
    size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;

    int orig_id  = instruction->inst_id;
    int orig_bid = instruction->block_id;
    for (auto& ji : jit)
        ji.block_id = orig_bid;
    jit.front().inst_id = orig_id;

    size_t jsz = jit.size();
    size_t idx = (size_t)(instruction - function->instructions.begin());
    function->instructions.erase(function->instructions.begin() + idx);
    instruction = function->instructions.insert(
        function->instructions.begin() + idx,
        make_move_iterator(jit.begin()),
        make_move_iterator(jit.end()));
    instruction += (ptrdiff_t)jsz - 1;
    return true;
}
