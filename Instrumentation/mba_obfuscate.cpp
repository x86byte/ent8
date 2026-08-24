#include "../Core/ent8_engine.hpp"
using namespace std;
static x86::Gp pick_scratch(const x86::Gp& rd, const x86::Gp& rs) {
    static const x86::Gp pool[] = {x86::rax, x86::rcx, x86::rbx, x86::rdx, x86::r8, x86::r9, x86::r10, x86::r11};
    for (auto& reg : pool)
        if (reg != rd && reg != rs)
            return reg;
    return x86::rax;
}
bool obfuscator::mba_mutate_add(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    if (op0.size < 32)
        return false;
    auto it0 = lookupmap.find(op0.reg.value);
    auto it1 = lookupmap.find(op1.reg.value);
    if (it0 == lookupmap.end() || it1 == lookupmap.end())
        return false;
    auto rd = it0->second;
    auto rs = it1->second;
    if (rd == x86::rsp || rs == x86::rsp)
        return false;
    if (rd.size() != rs.size())
        return false;
    auto scratch = pick_scratch(rd, rs);
    if (scratch == rd || scratch == rs)
        return false;
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    assm.push(scratch);
    assm.mov(scratch, rd);
    assm.xor_(scratch, rs);
    assm.and_(rd, rs);
    assm.add(rd, rd);
    assm.add(rd, scratch);
    assm.pop(scratch);
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn)
        return true;
    auto jit = this->disassemble_blob(fn, code.codeSize());
    if (jit.empty())
        return true;
    int orig_id = ins->inst_id;
    ins = func->instructions.erase(ins);
    if (ins != func->instructions.begin())
        --ins;
    jit.front().inst_id = orig_id;
    for (auto& ji : jit)
        ins = func->instructions.insert(ins + 1, ji);
    return true;
}
bool obfuscator::mba_mutate_sub(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    if (op0.size < 32)
        return false;
    auto it0 = lookupmap.find(op0.reg.value);
    auto it1 = lookupmap.find(op1.reg.value);
    if (it0 == lookupmap.end() || it1 == lookupmap.end())
        return false;
    auto rd = it0->second;
    auto rs = it1->second;
    if (rd == x86::rsp || rs == x86::rsp)
        return false;
    if (rd.size() != rs.size())
        return false;
    auto scratch = pick_scratch(rd, rs);
    if (scratch == rd || scratch == rs)
        return false;
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    assm.push(scratch);
    assm.mov(scratch, rd);
    assm.xor_(scratch, rs);
    assm.not_(rd);
    assm.and_(rd, rs);
    assm.add(rd, rd);
    assm.sub(scratch, rd);
    assm.mov(rd, scratch);
    assm.pop(scratch);
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn)
        return true;
    auto jit = this->disassemble_blob(fn, code.codeSize());
    if (jit.empty())
        return true;
    int orig_id = ins->inst_id;
    ins = func->instructions.erase(ins);
    if (ins != func->instructions.begin())
        --ins;
    jit.front().inst_id = orig_id;
    for (auto& ji : jit)
        ins = func->instructions.insert(ins + 1, ji);
    return true;
}
bool obfuscator::mba_mutate_xor(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    if (op0.size < 32)
        return false;
    auto it0 = lookupmap.find(op0.reg.value);
    auto it1 = lookupmap.find(op1.reg.value);
    if (it0 == lookupmap.end() || it1 == lookupmap.end())
        return false;
    auto rd = it0->second;
    auto rs = it1->second;
    if (rd == x86::rsp || rs == x86::rsp)
        return false;
    if (rd.size() != rs.size())
        return false;
    auto scratch = pick_scratch(rd, rs);
    if (scratch == rd || scratch == rs)
        return false;
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    assm.push(scratch);
    assm.mov(scratch, rd);
    assm.or_(scratch, rs);
    assm.and_(rd, rs);
    assm.sub(scratch, rd);
    assm.mov(rd, scratch);
    assm.pop(scratch);
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn)
        return true;
    auto jit = this->disassemble_blob(fn, code.codeSize());
    if (jit.empty())
        return true;
    int orig_id = ins->inst_id;
    ins = func->instructions.erase(ins);
    if (ins != func->instructions.begin())
        --ins;
    jit.front().inst_id = orig_id;
    for (auto& ji : jit)
        ins = func->instructions.insert(ins + 1, ji);
    return true;
}
bool obfuscator::mba_mutate_and(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    if (op0.size < 32)
        return false;
    auto it0 = lookupmap.find(op0.reg.value);
    auto it1 = lookupmap.find(op1.reg.value);
    if (it0 == lookupmap.end() || it1 == lookupmap.end())
        return false;
    auto rd = it0->second;
    auto rs = it1->second;
    if (rd == x86::rsp || rs == x86::rsp)
        return false;
    if (rd.size() != rs.size())
        return false;
    auto scratch = pick_scratch(rd, rs);
    if (scratch == rd || scratch == rs)
        return false;
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    assm.push(scratch);
    assm.mov(scratch, rd);
    assm.add(scratch, rs);
    assm.or_(rd, rs);
    assm.sub(scratch, rd);
    assm.mov(rd, scratch);
    assm.pop(scratch);
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn)
        return true;
    auto jit = this->disassemble_blob(fn, code.codeSize());
    if (jit.empty())
        return true;
    int orig_id = ins->inst_id;
    ins = func->instructions.erase(ins);
    if (ins != func->instructions.begin())
        --ins;
    jit.front().inst_id = orig_id;
    for (auto& ji : jit)
        ins = func->instructions.insert(ins + 1, ji);
    return true;
}
bool obfuscator::mba_mutate_or(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    const auto& op0 = ins->zyinstr.operands[0];
    const auto& op1 = ins->zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    if (op0.size < 32)
        return false;
    auto it0 = lookupmap.find(op0.reg.value);
    auto it1 = lookupmap.find(op1.reg.value);
    if (it0 == lookupmap.end() || it1 == lookupmap.end())
        return false;
    auto rd = it0->second;
    auto rs = it1->second;
    if (rd == x86::rsp || rs == x86::rsp)
        return false;
    if (rd.size() != rs.size())
        return false;
    auto scratch = pick_scratch(rd, rs);
    if (scratch == rd || scratch == rs)
        return false;
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    assm.push(scratch);
    assm.mov(scratch, rd);
    assm.xor_(scratch, rs);
    assm.and_(rd, rs);
    assm.add(scratch, rd);
    assm.mov(rd, scratch);
    assm.pop(scratch);
    void* fn = nullptr;
    asmjit::Error err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (err != asmjit::kErrorOk || !fn)
        return true;
    auto jit = this->disassemble_blob(fn, code.codeSize());
    if (jit.empty())
        return true;
    int orig_id = ins->inst_id;
    ins = func->instructions.erase(ins);
    if (ins != func->instructions.begin())
        --ins;
    jit.front().inst_id = orig_id;
    for (auto& ji : jit)
        ins = func->instructions.insert(ins + 1, ji);
    return true;
}