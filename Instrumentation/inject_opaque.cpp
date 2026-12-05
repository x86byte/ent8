#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
using namespace std;
bool obfuscator::insert_polynomial_opaque(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.size() < 3)
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    ZydisRegister rl = dead_list[2];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    auto asmrl = resolve_reg(rl);
    if (!asmrd.isValid() || !asms.isValid() || !asmrl.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq() || !asmrl.isGpq())
        return false;

    // Input-dependent number-theoretic opaque predicates seeded from runtime RSP
    // (cannot be constant-folded by IDA/Ghidra/Binary Ninja):
    //   v0: x*(x + 1) is always even -> ((x*(x+1)) & 1) == 0
    //   v1: (2k+1)^2 - 1 is always divisible by 8 -> (((x|1)^2 - 1) & 7) == 0
    //   v2: Collberg-Thomborson quadratic non-residue mod 8:
    //       (7*x^2 - 1 - y^2) & 7 != 0 for ALL runtime integers x, y
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    asmjit::Label ok_lbl = a.newLabel();
    const uint32_t variant = (uint32_t)rand() % 3u;

    a.pushfq();
    a.push(asmrd);
    a.push(asms);
    a.push(asmrl);
    if (variant == 0u) {
        a.mov(asmrd, x86::rsp);
        a.lea(asms, x86::ptr(asmrd, 1));
        a.imul(asmrd, asms);
        a.test(asmrd, 1);
        a.jz(ok_lbl);
        a.ud2();
    } else if (variant == 1u) {
        a.mov(asmrd, x86::rsp);
        a.or_(asmrd, 1);
        a.imul(asmrd, asmrd);
        a.sub(asmrd, 1);
        a.test(asmrd, 7);
        a.jz(ok_lbl);
        a.ud2();
    } else {
        a.mov(asmrd, x86::rsp);
        a.mov(asms, asmrd);
        a.shr(asms, 3);
        a.imul(asmrd, asmrd);
        a.imul(asmrd, asmrd, 7);
        a.sub(asmrd, 1);
        a.imul(asms, asms);
        a.sub(asmrd, asms);
        a.test(asmrd, 7);
        a.jnz(ok_lbl);
        a.ud2();
    }
    a.bind(ok_lbl);
    a.pop(asmrl);
    a.pop(asms);
    a.pop(asmrd);
    a.popfq();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    // Resolve internal short branches inside the blob by exact byte offset so
    // CFF, branch widening, and block shuffling preserve exact targets.
    {
        vector<uint32_t> offs(jit.size(), 0u);
        uint32_t cur_off = 0u;
        for (size_t i = 0; i < jit.size(); ++i) {
            offs[i] = cur_off;
            cur_off += jit[i].zyinstr.info.length;
        }
        for (size_t i = 0; i < jit.size(); ++i) {
            if (!jit[i].isjmpcall || !jit[i].has_relative)
                continue;
            int64_t rel = 0;
            if (jit[i].relative.size == 8)
                rel = *(int8_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
            else if (jit[i].relative.size == 32)
                rel = *(int32_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
            int64_t target_off = (int64_t)offs[i] + jit[i].zyinstr.info.length + rel;
            for (size_t j = 0; j < jit.size(); ++j) {
                if ((int64_t)offs[j] == target_off) {
                    jit[i].relative.target_func_id = func->func_id;
                    jit[i].relative.target_inst_id = jit[j].inst_id;
                    break;
                }
            }
        }
    }
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_xor_chain_opaque(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty() || dead_list.size() < 3)
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    ZydisRegister rtt = dead_list[2];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    auto asmrt = resolve_reg(rtt);
    if (!asmrd.isValid() || !asms.isValid() || !asmrt.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq() || !asmrt.isGpq())
        return false;
    uint64_t k1 = ((uint64_t)rand() << 32) | rand();
    uint64_t k2 = ((uint64_t)rand() << 32) | rand();
    uint64_t k3 = ((uint64_t)rand() << 32) | rand();
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd);
    a.push(asms);
    a.push(asmrt);
    a.mov(asmrd, (int64_t)k1);
    a.mov(asms, (int64_t)k2);
    a.mov(asmrt, (int64_t)k3);
    a.xor_(asmrd, asms);
    a.xor_(asmrd, asmrt);
    a.xor_(asmrd, (int64_t)(k1 ^ k2 ^ k3));
    a.test(asmrd, asmrd);
    a.cmp(asmrd, 0);
    a.pop(asmrt);
    a.pop(asms);
    a.pop(asmrd);
    a.popfq();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    // Resolve internal short branches inside the blob by exact byte offset so
    // CFF, branch widening, and block shuffling preserve exact targets.
    {
        vector<uint32_t> offs(jit.size(), 0u);
        uint32_t cur_off = 0u;
        for (size_t i = 0; i < jit.size(); ++i) {
            offs[i] = cur_off;
            cur_off += jit[i].zyinstr.info.length;
        }
        for (size_t i = 0; i < jit.size(); ++i) {
            if (!jit[i].isjmpcall || !jit[i].has_relative)
                continue;
            int64_t rel = 0;
            if (jit[i].relative.size == 8)
                rel = *(int8_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
            else if (jit[i].relative.size == 32)
                rel = *(int32_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
            int64_t target_off = (int64_t)offs[i] + jit[i].zyinstr.info.length + rel;
            for (size_t j = 0; j < jit.size(); ++j) {
                if ((int64_t)offs[j] == target_off) {
                    jit[i].relative.target_func_id = func->func_id;
                    jit[i].relative.target_inst_id = jit[j].inst_id;
                    break;
                }
            }
        }
    }
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_division_opaque(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty() || dead_list.size() < 2)
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(rand() % 0xFFFE + 2);
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    auto lab = a.newLabel();
    a.pushfq();
    a.push(asmrd);
    a.push(asms);
    a.mov(asmrd, (int64_t)k1);
    a.mov(asms, (int64_t)(k1 * k1));
    a.test(asms, asms);
    a.jz(lab);
    a.idiv(asms, asmrd);
    a.add(asmrd, asmrd);
    a.bind(lab);
    a.pop(asms);
    a.pop(asmrd);
    a.popfq();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    // Resolve internal short branches inside the blob by exact byte offset so
    // CFF, branch widening, and block shuffling preserve exact targets.
    {
        vector<uint32_t> offs(jit.size(), 0u);
        uint32_t cur_off = 0u;
        for (size_t i = 0; i < jit.size(); ++i) {
            offs[i] = cur_off;
            cur_off += jit[i].zyinstr.info.length;
        }
        for (size_t i = 0; i < jit.size(); ++i) {
            if (!jit[i].isjmpcall || !jit[i].has_relative)
                continue;
            int64_t rel = 0;
            if (jit[i].relative.size == 8)
                rel = *(int8_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
            else if (jit[i].relative.size == 32)
                rel = *(int32_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
            int64_t target_off = (int64_t)offs[i] + jit[i].zyinstr.info.length + rel;
            for (size_t j = 0; j < jit.size(); ++j) {
                if ((int64_t)offs[j] == target_off) {
                    jit[i].relative.target_func_id = func->func_id;
                    jit[i].relative.target_inst_id = jit[j].inst_id;
                    break;
                }
            }
        }
    }
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_rotate_opaque(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty() || dead_list.size() < 2)
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    uint8_t rot1 = (uint8_t)(rand() % 32 + 1);
    uint8_t rot2 = (uint8_t)(rand() % 32 + 1);
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd);
    a.push(asms);
    a.mov(asmrd, (int64_t)0x123456789ABCDEF0);
    a.mov(asms, (int64_t)0xFEDCBA9876543210);
    a.ror(asmrd, rot1);
    a.rol(asms, rot2);
    a.xor_(asmrd, asms);
    a.ror(asmrd, rot1);
    a.rol(asms, rot2);
    a.cmp(asmrd, asms);
    a.pop(asms);
    a.pop(asmrd);
    a.popfq();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    // Resolve internal short branches inside the blob by exact byte offset so
    // CFF, branch widening, and block shuffling preserve exact targets.
    {
        vector<uint32_t> offs(jit.size(), 0u);
        uint32_t cur_off = 0u;
        for (size_t i = 0; i < jit.size(); ++i) {
            offs[i] = cur_off;
            cur_off += jit[i].zyinstr.info.length;
        }
        for (size_t i = 0; i < jit.size(); ++i) {
            if (!jit[i].isjmpcall || !jit[i].has_relative)
                continue;
            int64_t rel = 0;
            if (jit[i].relative.size == 8)
                rel = *(int8_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
            else if (jit[i].relative.size == 32)
                rel = *(int32_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
            int64_t target_off = (int64_t)offs[i] + jit[i].zyinstr.info.length + rel;
            for (size_t j = 0; j < jit.size(); ++j) {
                if ((int64_t)offs[j] == target_off) {
                    jit[i].relative.target_func_id = func->func_id;
                    jit[i].relative.target_inst_id = jit[j].inst_id;
                    break;
                }
            }
        }
    }
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}
bool obfuscator::insert_advanced_opaque(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    int choice = rand() % 3;
    switch (choice) {
        case 0: return insert_polynomial_opaque(func, instruction, info);
        case 1: return insert_xor_chain_opaque(func, instruction, info);
        case 2: return insert_rotate_opaque(func, instruction, info);
    }
    return false;
}
bool obfuscator::insert_opaque_predicate(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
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
        for (auto r : info.live_in.all64(true)) {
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
    int32_t magic1 = (int32_t)(rand() % 0x3FFFFF + 1);
    int32_t magic2 = (int32_t)(rand() % 0x3FFFFF + 1);
    asmjit::CodeHolder ch; ch.init(rt.environment());
    x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd);
    a.push(asms);
    a.mov(asmrd, (int64_t)magic1);
    a.mov(asms, (int64_t)magic2);
    a.add(asmrd, asms);
    a.sub(asmrd, asms);
    a.cmp(asmrd, (int64_t)magic1);
    a.pop(asms);
    a.pop(asmrd);
    a.popfq();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    // Resolve internal short branches inside the blob by exact byte offset so
    // CFF, branch widening, and block shuffling preserve exact targets.
    {
        vector<uint32_t> offs(jit.size(), 0u);
        uint32_t cur_off = 0u;
        for (size_t i = 0; i < jit.size(); ++i) {
            offs[i] = cur_off;
            cur_off += jit[i].zyinstr.info.length;
        }
        for (size_t i = 0; i < jit.size(); ++i) {
            if (!jit[i].isjmpcall || !jit[i].has_relative)
                continue;
            int64_t rel = 0;
            if (jit[i].relative.size == 8)
                rel = *(int8_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
            else if (jit[i].relative.size == 32)
                rel = *(int32_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
            int64_t target_off = (int64_t)offs[i] + jit[i].zyinstr.info.length + rel;
            for (size_t j = 0; j < jit.size(); ++j) {
                if ((int64_t)offs[j] == target_off) {
                    jit[i].relative.target_func_id = func->func_id;
                    jit[i].relative.target_inst_id = jit[j].inst_id;
                    break;
                }
            }
        }
    }
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}