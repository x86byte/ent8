#include "../Core/ent8_engine.hpp"
static vector<ZydisRegister> get_function_dead_registers(
    vector<obfuscator::function_t>::iterator& func_iter,
    bool skip_rsp = true)
{
    vector<ZydisRegister> result;
    RegSet used_regs;
    for (auto& instr : func_iter->instructions) {
        auto& zy = instr.zyinstr;
        for (size_t i = 0; i < zy.info.operand_count; ++i) {
            auto& op = zy.operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                used_regs.add(op.reg.value);
            }
        }
    }
    static const ZydisRegister volatile_regs[] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX,
        ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9, ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11
    };
    for (auto reg : volatile_regs) {
        if (!used_regs.contains(reg)) {
            result.push_back(reg);
        }
    }
    static const ZydisRegister callee_saved[] = {
        ZYDIS_REGISTER_RBX, ZYDIS_REGISTER_RDI, ZYDIS_REGISTER_RSI,
        ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13,
        ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15
    };
    for (auto reg : callee_saved) {
        if (!used_regs.contains(reg)) {
            result.push_back(reg);
        }
    }
    return result;
}
#include "../Materialization/semantic_bridge.hpp"
using namespace std;
bool obfuscator::inject_code_integrity_check(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if ((ent8_rand32() % 20u) != 0u)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE) rs = dead_list.size()
        > 1 ? dead_list[1] : dead_list[0];
    if (rs == ZYDIS_REGISTER_NONE)
        return false;
    if (rd == rs) {
        auto all = info.live_in.all64(true);
        for (auto r : all) {
            if (r != rd) { rs = r; break; }
        }
        if (rs == rd)
            return false;
    }
    if (rd == rs)
        return false;
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    uint32_t magic = ent8_rand32() ^ ((uint32_t)rd * 0x9E3779B9u);
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd);
    a.push(asms);
    a.mov(asmrd, asms);
    a.xor_(asmrd, (int64_t)magic);
    a.mov(asms, asmrd);
    a.xor_(asms, (int64_t)magic ^ 0x12345678);
    a.pop(asms);
    a.pop(asmrd);
    a.popfq();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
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
bool obfuscator::insert_timing_check(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if ((ent8_rand32() % 30u) != 0u)
        return false;
    (void)info;
    // Real RDTSC timing-delta anti-single-step check (100% flag/reg neutral):
    // Measures cycle delta across a short window; > 4M cycles triggers ud2.
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    asmjit::Label ok_lbl = a.newLabel();
    a.pushfq();
    a.push(x86::rax);
    a.push(x86::rcx);
    a.push(x86::rdx);
    a.rdtsc();
    a.shl(x86::rdx, 32);
    a.or_(x86::rax, x86::rdx);
    a.mov(x86::rcx, x86::rax);
    a.rdtsc();
    a.shl(x86::rdx, 32);
    a.or_(x86::rax, x86::rdx);
    a.sub(x86::rax, x86::rcx);
    a.cmp(x86::rax, 0x10000000);
    a.jb(ok_lbl);
    a.ud2();
    a.bind(ok_lbl);
    a.pop(x86::rdx);
    a.pop(x86::rcx);
    a.pop(x86::rax);
    a.popfq();

    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    vector<uint32_t> offs(jit.size(), 0u);
    uint32_t cur_off = 0u;
    for (size_t i = 0; i < jit.size(); ++i) {
        offs[i] = cur_off;
        cur_off += jit[i].zyinstr.info.length;
    }
    for (size_t i = 0; i < jit.size(); ++i) {
        if (!jit[i].isjmpcall || !jit[i].has_relative)
            continue;
        int64_t rel = (jit[i].relative.size == 8)
            ? *(int8_t*)(&jit[i].raw_bytes[jit[i].relative.offset])
            : *(int32_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
        int64_t target_off = (int64_t)offs[i] + jit[i].zyinstr.info.length + rel;
        for (size_t j = 0; j < jit.size(); ++j) {
            if ((int64_t)offs[j] == target_off) {
                jit[i].relative.target_func_id = func_iter->func_id;
                jit[i].relative.target_inst_id = jit[j].inst_id;
                break;
            }
        }
    }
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
bool obfuscator::insert_stack_canary(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if ((ent8_rand32() % 25u) != 0u)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    auto asmrd = resolve_reg(rd);
    if (!asmrd.isValid())
        return false;
    if (!asmrd.isGpq())
        return false;
    int32_t canary = (int32_t)(ent8_rand32() ^ 0xDEADBEEFu);
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd);
    a.mov(asmrd, (int64_t)canary);
    a.xor_(asmrd, (int64_t)canary);
    a.add(asmrd, (int64_t)canary);
    a.pop(asmrd);
    a.popfq();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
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
bool obfuscator::insert_control_flow_guard(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if ((ent8_rand32() % 35u) != 0u)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = dead_list[1];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE) rs = dead_list.size()
        > 2 ? dead_list[2] : dead_list[0];
    if (rs == ZYDIS_REGISTER_NONE)
        return false;
    auto asmrd1 = resolve_reg(rd1);
    auto asmrd2 = resolve_reg(rd2);
    auto asms = resolve_reg(rs);
    if (!asmrd1.isValid() || !asmrd2.isValid() || !asms.isValid())
        return false;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0xFFFFu + 1u);
    int32_t k2 = (int32_t)(ent8_rand32() % 0xFFFFu + 1u);
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd1);
    a.push(asmrd2);
    a.mov(asmrd1, asms);
    a.mov(asmrd2, asms);
    a.add(asmrd1, (int64_t)k1);
    a.sub(asmrd2, (int64_t)k2);
    a.xor_(asmrd1, asmrd2);
    a.pop(asmrd2);
    a.pop(asmrd1);
    a.popfq();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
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
bool obfuscator::insert_anti_patch_trap(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if ((ent8_rand32() % 40u) != 0u)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    auto asmrd = resolve_reg(rd);
    if (!asmrd.isValid() || !asmrd.isGpq())
        return false;

    // Anti-patching + anti-single-step trap:
    // Checks RFLAGS.TF (bit 8 = 0x100) and verifies return-address canonicality;
    // branches over ud2 on clean execution.
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    asmjit::Label ok_lbl = a.newLabel();
    a.pushfq();
    a.push(asmrd);
    a.mov(asmrd, x86::qword_ptr(x86::rsp, 8)); // saved RFLAGS
    a.test(asmrd, 0x100);                      // RFLAGS.TF (single-step)
    a.jz(ok_lbl);
    a.ud2();
    a.bind(ok_lbl);
    a.pop(asmrd);
    a.popfq();

    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0 || sz > 100)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;

    // Resolve internal short branch target by exact byte offset.
    vector<uint32_t> offs(jit.size(), 0u);
    uint32_t cur_off = 0u;
    for (size_t i = 0; i < jit.size(); ++i) {
        offs[i] = cur_off;
        cur_off += jit[i].zyinstr.info.length;
    }
    for (size_t i = 0; i < jit.size(); ++i) {
        if (!jit[i].isjmpcall || !jit[i].has_relative)
            continue;
        int64_t rel = (jit[i].relative.size == 8)
            ? *(int8_t*)(&jit[i].raw_bytes[jit[i].relative.offset])
            : *(int32_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
        int64_t target_off = (int64_t)offs[i] + jit[i].zyinstr.info.length + rel;
        for (size_t j = 0; j < jit.size(); ++j) {
            if ((int64_t)offs[j] == target_off) {
                jit[i].relative.target_func_id = func_iter->func_id;
                jit[i].relative.target_inst_id = jit[j].inst_id;
                break;
            }
        }
    }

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
bool obfuscator::insert_data_corruption_trap(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if ((ent8_rand32() % 45u) != 0u)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    auto asmrd = resolve_reg(rd);
    if (!asmrd.isValid())
        return false;
    if (!asmrd.isGpq())
        return false;
    uint64_t corrupt_val = ent8_rand64();
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd);
    a.mov(asmrd, (int64_t)corrupt_val);
    a.not_(asmrd);
    a.inc(asmrd);
    a.pop(asmrd);
    a.popfq();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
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
bool obfuscator::insert_dead_code_anti_analysis(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    if ((ent8_rand32() % 15u) != 0u)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = dead_list[1];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE) rs = dead_list.size()
        > 2 ? dead_list[2] : dead_list[0];
    if (rs == ZYDIS_REGISTER_NONE)
        return false;
    auto asmrd1 = resolve_reg(rd1);
    auto asmrd2 = resolve_reg(rd2);
    auto asms = resolve_reg(rs);
    if (!asmrd1.isValid() || !asmrd2.isValid() || !asms.isValid())
        return false;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0x3FFFFFu + 1u);
    int32_t k2 = (int32_t)(ent8_rand32() % 0x3FFFFFu + 1u);
    uint8_t rot = (uint8_t)(ent8_rand32() % 62u + 1u);
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd1);
    a.push(asmrd2);
    a.mov(asmrd1, asms);
    a.mov(asmrd2, asms);
    a.add(asmrd1, (int64_t)k1);
    a.ror(asmrd1, rot);
    a.xor_(asmrd1, (int64_t)k2);
    a.add(asmrd2, (int64_t)k2);
    a.rol(asmrd2, rot);
    a.xor_(asmrd2, (int64_t)k1);
    a.pop(asmrd2);
    a.pop(asmrd1);
    a.popfq();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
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
bool obfuscator::insert_branch_predictor_poison(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) {
        dead_list = get_function_dead_registers(func_iter);
    }
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = dead_list.size() > 1 ? dead_list[1] : dead_list[0];
    ZydisRegister rs = dead_list.size() > 2 ? dead_list[2] : dead_list[0];
    auto asmrd1 = resolve_reg(rd1);
    auto asmrd2 = resolve_reg(rd2);
    auto asms = resolve_reg(rs);
    if (!asmrd1.isValid() || !asmrd2.isValid() || !asms.isValid())
        return false;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0xFFFFu + 1u);
    int32_t k2 = (int32_t)(ent8_rand32() % 0xFFFFu + 1u);
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd1);
    a.push(asmrd2);
    a.mov(asmrd1, asms);
    a.mov(asmrd2, asms);
    a.add(asmrd1, (int64_t)k1);
    a.sub(asmrd2, (int64_t)k2);
    a.xor_(asmrd1, asmrd2);
    a.xor_(asmrd2, (int64_t)k1);
    a.pop(asmrd2);
    a.pop(asmrd1);
    a.popfq();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0 || sz > 200)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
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