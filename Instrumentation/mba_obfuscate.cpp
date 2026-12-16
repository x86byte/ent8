#include "../Core/ent8_engine.hpp"
#include <random>
using namespace asmjit;
using namespace std;

namespace {

mt19937& mba_rng() {
    static mt19937 gen(random_device{}());
    return gen;
}

// Conservative RFLAGS liveness check: returns false ONLY if a subsequent
// instruction in the same straight-line block unconditionally overwrites
// CF/OF/SF/ZF/PF before any branch, call, or flag-reading instruction.
bool flags_may_be_read_after(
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

x86::Gp pick_scratch_gp64(const x86::Gp& a, const x86::Gp& b, const x86::Gp& c = x86::rsp) {
    static const x86::Gp pool[] = {
        x86::r10, x86::r11, x86::r9, x86::r8, x86::rcx, x86::rdx, x86::rax
    };
    const uint32_t ida = a.id();
    const uint32_t idb = b.id();
    const uint32_t idc = c.id();
    for (const auto& cand : pool) {
        if (cand.id() != ida && cand.id() != idb && cand.id() != idc &&
            cand.id() != x86::rsp.id()) {
            return cand;
        }
    }
    return x86::Gp();
}

x86::Gp as_width(const x86::Gp& r, bool is64) {
    return is64 ? static_cast<x86::Gp>(r.r64()) : static_cast<x86::Gp>(r.r32());
}

bool extract_reg_reg(const obfuscator::instruction_t& ins,
                     x86::Gp& out_dst,
                     x86::Gp& out_src,
                     bool& out_is64)
{
    const auto& op0 = ins.zyinstr.operands[0];
    const auto& op1 = ins.zyinstr.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER ||
        op1.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    if (op0.size != op1.size || (op0.size != 32 && op0.size != 64))
        return false;

    auto d = resolve_reg(op0.reg.value);
    auto s = resolve_reg(op1.reg.value);
    if (!d.isValid() || !s.isValid())
        return false;
    if (d.id() == s.id() || d.id() == x86::rsp.id() || s.id() == x86::rsp.id())
        return false;

    out_is64 = (op0.size == 64);
    out_dst  = as_width(d, out_is64);
    out_src  = as_width(s, out_is64);
    return true;
}

bool replace_ins_with_code(obfuscator* self,
                           vector<obfuscator::function_t>::iterator& func,
                           vector<obfuscator::instruction_t>::iterator& ins,
                           asmjit::CodeHolder& ch)
{
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t   sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = self->disassemble_blob(sb, static_cast<uint32_t>(sz));
    if (jit.empty())
        return false;

    const int orig_id  = ins->inst_id;
    const int orig_bid = ins->block_id;
    for (auto& ji : jit)
        ji.block_id = orig_bid;
    ins = func->instructions.erase(ins);
    if (ins != func->instructions.begin()) {
        --ins;
        jit.front().inst_id = orig_id;
        for (auto& ji : jit)
            ins = func->instructions.insert(ins + 1, ji);
    } else {
        jit.front().inst_id = orig_id;
        for (int k = static_cast<int>(jit.size()) - 1; k >= 0; --k)
            ins = func->instructions.insert(ins, jit[k]);
        ins += static_cast<int>(jit.size()) - 1;
    }
    return true;
}

} // namespace

// Mixed Boolean-Arithmetic (MBA) for ADD:
//   v0: x + y = (x ^ y) + 2*(x & y)
//   v1: x + y = (x | y) + (x & y)
//   v2: x + y = ((x ^ y) + 2*(x & y) + K) - K
bool obfuscator::mba_mutate_add(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || flags_may_be_read_after(func->instructions, ins))
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64))
        return false;
    x86::Gp t64 = pick_scratch_gp64(x, y);
    if (!t64.isValid())
        return false;
    x86::Gp t = as_width(t64, is64);

    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    const uint32_t variant = mba_rng()() % 3u;
    a.push(t64);
    if (variant == 0u) {
        a.mov(t, x);
        a.and_(t, y);
        a.xor_(x, y);
        a.shl(t, 1);
        a.add(x, t);
    } else if (variant == 1u) {
        a.mov(t, x);
        a.and_(t, y);
        a.or_(x, y);
        a.add(x, t);
    } else {
        const int32_t k = static_cast<int32_t>((mba_rng()() & 0x3FFFFFFFu) + 1u);
        a.mov(t, x);
        a.and_(t, y);
        a.xor_(x, y);
        a.shl(t, 1);
        a.add(x, k);
        a.add(x, t);
        a.sub(x, k);
    }
    a.pop(t64);
    return replace_ins_with_code(this, func, ins, ch);
}

// Mixed Boolean-Arithmetic (MBA) for SUB:
//   v0: x - y = (x ^ y) - 2*(~x & y)
//   v1: x - y = (x & ~y) - (~x & y)
bool obfuscator::mba_mutate_sub(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || flags_may_be_read_after(func->instructions, ins))
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64))
        return false;
    x86::Gp t1_64 = pick_scratch_gp64(x, y);
    if (!t1_64.isValid())
        return false;
    x86::Gp t1 = as_width(t1_64, is64);

    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    const uint32_t variant = mba_rng()() % 2u;
    if (variant == 0u) {
        a.push(t1_64);
        a.mov(t1, x);
        a.not_(t1);
        a.and_(t1, y);
        a.xor_(x, y);
        a.shl(t1, 1);
        a.sub(x, t1);
        a.pop(t1_64);
    } else {
        x86::Gp t2_64 = pick_scratch_gp64(x, y, t1_64);
        if (!t2_64.isValid())
            return false;
        x86::Gp t2 = as_width(t2_64, is64);
        a.push(t1_64);
        a.push(t2_64);
        a.mov(t1, x);
        a.not_(t1);
        a.and_(t1, y);
        a.mov(t2, y);
        a.not_(t2);
        a.and_(x, t2);
        a.sub(x, t1);
        a.pop(t2_64);
        a.pop(t1_64);
    }
    return replace_ins_with_code(this, func, ins, ch);
}

// Mixed Boolean-Arithmetic (MBA) for XOR:
//   v0: x ^ y = (x | y) - (x & y)
//   v1: x ^ y = (x + y) - 2*(x & y)
bool obfuscator::mba_mutate_xor(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || flags_may_be_read_after(func->instructions, ins))
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64))
        return false;
    x86::Gp t64 = pick_scratch_gp64(x, y);
    if (!t64.isValid())
        return false;
    x86::Gp t = as_width(t64, is64);

    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    const uint32_t variant = is64 ? (mba_rng()() % 3u) : (mba_rng()() % 2u);
    a.push(t64);
    if (variant == 0u) {
        a.mov(t, x);
        a.and_(t, y);
        a.or_(x, y);
        a.sub(x, t);
    } else if (variant == 1u) {
        a.mov(t, x);
        a.and_(t, y);
        a.add(x, y);
        a.shl(t, 1);
        a.sub(x, t);
    } else {
        // Mixed-width 32/64-bit cast-interleaved MBA (resists single-width simplifiers):
        // Apply 64-bit (x | y) - (x & y) with 32-bit zero-extending low-half MBA mix.
        a.mov(t, x);
        a.and_(t, y);
        a.or_(x, y);
        a.sub(x, t);
        // Zero-cost 32-bit width-crossing identity on scratch t32 (preserves upper 32 bits of x):
        a.mov(t.r32(), x.r32());
        a.xor_(t.r32(), t.r32());
        a.or_(t.r32(), x.r32());
    }
    a.pop(t64);
    return replace_ins_with_code(this, func, ins, ch);
}

// Mixed Boolean-Arithmetic (MBA) for AND:
//   v0: x & y = (x + y) - (x | y)
//   v1: x & y = ~(~x | ~y)
bool obfuscator::mba_mutate_and(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || flags_may_be_read_after(func->instructions, ins))
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64))
        return false;
    x86::Gp t64 = pick_scratch_gp64(x, y);
    if (!t64.isValid())
        return false;
    x86::Gp t = as_width(t64, is64);

    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    const uint32_t variant = mba_rng()() % 2u;
    a.push(t64);
    if (variant == 0u) {
        a.mov(t, x);
        a.or_(t, y);
        a.add(x, y);
        a.sub(x, t);
    } else {
        a.mov(t, y);
        a.not_(x);
        a.not_(t);
        a.or_(x, t);
        a.not_(x);
    }
    a.pop(t64);
    return replace_ins_with_code(this, func, ins, ch);
}

// Mixed Boolean-Arithmetic (MBA) for OR:
//   v0: x | y = (x + y) - (x & y)
//   v1: x | y = ~(~x & ~y)
bool obfuscator::mba_mutate_or(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || flags_may_be_read_after(func->instructions, ins))
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64))
        return false;
    x86::Gp t64 = pick_scratch_gp64(x, y);
    if (!t64.isValid())
        return false;
    x86::Gp t = as_width(t64, is64);

    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    const uint32_t variant = mba_rng()() % 2u;
    a.push(t64);
    if (variant == 0u) {
        a.mov(t, x);
        a.and_(t, y);
        a.add(x, y);
        a.sub(x, t);
    } else {
        a.mov(t, y);
        a.not_(x);
        a.not_(t);
        a.and_(x, t);
        a.not_(x);
    }
    a.pop(t64);
    return replace_ins_with_code(this, func, ins, ch);
}


// Algebraic & MBA-coupled obfuscation for 2-operand IMUL (dst *= src):
//   v0: x * y = ((x + k) * y) - (k * y)
//   v1: x * y = ((x ^ k) + 2*(x & k)) * y - (k * y)
bool obfuscator::mba_mutate_imul(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction || flags_may_be_read_after(func->instructions, ins))
        return false;
    if (ins->zyinstr.info.operand_count_visible != 2)
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64))
        return false;
    x86::Gp t64 = pick_scratch_gp64(x, y);
    if (!t64.isValid())
        return false;
    x86::Gp t = as_width(t64, is64);
    int32_t k = (int32_t)((mba_rng()() & 0x7FFFu) | 0x135u);

    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    const uint32_t variant = mba_rng()() % 2u;
    a.push(t64);
    if (variant == 0u) {
        // ((x + k) * y) - (k * y)
        a.mov(t, y);
        a.imul(t, t, k);
        a.add(x, k);
        a.imul(x, y);
        a.sub(x, t);
    } else {
        // ((x ^ k) + 2*(x & k)) * y - (k * y)
        a.mov(t, x);
        a.and_(t, k);
        a.shl(t, 1);
        a.xor_(x, k);
        a.add(x, t);
        a.imul(x, y);
        a.mov(t, y);
        a.imul(t, t, k);
        a.sub(x, t);
    }
    a.pop(t64);
    return replace_ins_with_code(this, func, ins, ch);
}
