#include "../Core/ent8_engine.hpp"
using namespace std;

bool obfuscator::mangle_push(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->runtime_address == 0 || ins->is_first_instruction)
        return false;
    const auto& op0 = ins->zyinstr.operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op0.size != 64)
        return false;
    ZydisRegister r64 = ZydisRegisterGetLargestEnclosing(
                            ZYDIS_MACHINE_MODE_LONG_64, op0.reg.value);
    if (r64 == ZYDIS_REGISTER_RSP)
        return false;
    auto r = resolve_reg(r64);
    if (!r.isValid() || !r.isGpq())
        return false;

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    // Use LEA to adjust RSP without clobbering RFLAGS (PUSH never modifies flags).
    a.lea(x86::rsp, x86::ptr(x86::rsp, -8));
    a.mov(x86::ptr(x86::rsp), r);
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;

    int orig_id  = ins->inst_id;
    int orig_bid = ins->block_id;
    for (auto& ji : jit)
        ji.block_id = orig_bid;
    jit.front().inst_id = orig_id;

    size_t jsz = jit.size();
    size_t idx = (size_t)(ins - func->instructions.begin());
    func->instructions.erase(func->instructions.begin() + idx);
    ins = func->instructions.insert(
        func->instructions.begin() + idx,
        make_move_iterator(jit.begin()),
        make_move_iterator(jit.end()));
    ins += (ptrdiff_t)jsz - 1;
    return true;
}

bool obfuscator::mangle_pop(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->runtime_address == 0 || ins->is_first_instruction)
        return false;
    const auto& op0 = ins->zyinstr.operands[0];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op0.size != 64)
        return false;
    ZydisRegister r64 = ZydisRegisterGetLargestEnclosing(
                            ZYDIS_MACHINE_MODE_LONG_64, op0.reg.value);
    if (r64 == ZYDIS_REGISTER_RSP)
        return false;
    auto r = resolve_reg(r64);
    if (!r.isValid() || !r.isGpq())
        return false;

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    // Use LEA to adjust RSP without clobbering RFLAGS (POP never modifies flags).
    a.mov(r, x86::ptr(x86::rsp));
    a.lea(x86::rsp, x86::ptr(x86::rsp, 8));
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;

    int orig_id  = ins->inst_id;
    int orig_bid = ins->block_id;
    for (auto& ji : jit)
        ji.block_id = orig_bid;
    jit.front().inst_id = orig_id;

    size_t jsz = jit.size();
    size_t idx = (size_t)(ins - func->instructions.begin());
    func->instructions.erase(func->instructions.begin() + idx);
    ins = func->instructions.insert(
        func->instructions.begin() + idx,
        make_move_iterator(jit.begin()),
        make_move_iterator(jit.end()));
    ins += (ptrdiff_t)jsz - 1;
    return true;
}
