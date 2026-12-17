#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
using namespace std;
bool obfuscator::obfuscate_loop_instr(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    if (!info.is_loop_body)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rl  = info.live_in.first64(true);
    if (rl == ZYDIS_REGISTER_NONE)
        return false;
    auto asmrd1 = resolve_reg(rd1);
    auto asmrl  = resolve_reg(rl);
    if (!asmrd1.isValid() || !asmrl.isValid())
        return false;
    if (!asmrd1.isGpq() || !asmrl.isGpq())
        return false;
    int depth = max(1, info.loop_depth);
    bool use_fake_induction = (info.rva / 4) % 2 == 0;
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd1);
    if (use_fake_induction) {
        int32_t stride = (int32_t)((ent8_rand32() % 16u + 1u) * (uint32_t)depth);
        uint8_t mix    = (uint8_t)(7 * depth % 62 + 1);
        a.mov(asmrd1, asmrl);
        a.add(asmrd1, (int64_t)stride);
        a.ror(asmrd1, mix);
    } else {
        int32_t k1 = (int32_t)(ent8_rand32() % 0x3FFF00u + (uint32_t)(depth * 0x13));
        a.mov (asmrd1, asmrl);
        a.xor_(asmrd1, (int64_t)k1);
        a.add (asmrd1, asmrl);
        a.add (asmrd1, asmrd1);
    }
    a.pop (asmrd1);
    a.popfq();
    const uint8_t* sb  = ch.textSection()->buffer().data();
    const size_t   ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instruction->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instruction = func->instructions.insert(
        instruction,
        make_move_iterator(jit.begin()),
        make_move_iterator(jit.end()));
    instruction += (ptrdiff_t)jsz;
    return true;
}