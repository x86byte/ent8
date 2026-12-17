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
    auto asmdst = resolve_reg(dst);
    if (!asmdst.isValid() || !asmdst.isGpq() || asmdst.id() == x86::rsp.id())
        return false;
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    // Preserve RFLAGS: MOV never modifies flags and often sits between CMP/TEST and Jcc.
    a.pushfq();
    a.push(asmdst);
    a.pop(asmdst);
    a.mov(asmdst, asmdst);
    a.add(asmdst, (int32_t)0);
    a.sub(asmdst, (int32_t)0);
    a.popfq();
    const uint8_t* sb  = ch.textSection()->buffer().data();
    const size_t   ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter = func_iter->instructions.insert(
        instr_iter,
        make_move_iterator(jit.begin()),
        make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}