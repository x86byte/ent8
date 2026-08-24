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
    auto rd1_it = lookupmap.find(rd1);
    auto rl_it  = lookupmap.find(rl);
    if (rd1_it == lookupmap.end() || rl_it == lookupmap.end())
        return false;
    auto asmrd1 = rd1_it->second;
    auto asmrl  = rl_it->second;
    if (!asmrd1.isGpq() || !asmrl.isGpq())
        return false;
    int depth = max(1, info.loop_depth);
    bool use_fake_induction = (info.rva / 4) % 2 == 0;
    assm.pushfq();
    assm.push(asmrd1);
    if (use_fake_induction) {
        int32_t stride = (int32_t)((rand() % 16 + 1) * depth);
        uint8_t mix    = (uint8_t)(7 * depth % 62 + 1);
        assm.mov(asmrd1, asmrl);
        assm.add(asmrd1, (int64_t)stride);
        assm.ror(asmrd1, mix);
    } else {
        int32_t k1 = (int32_t)(rand() % 0x3FFF00 + depth * 0x13);
        assm.mov (asmrd1, asmrl);
        assm.xor_(asmrd1, (int64_t)k1);
        assm.add (asmrd1, asmrl);
        assm.add (asmrd1, asmrd1);
    }
    assm.pop (asmrd1);
    assm.popfq();
    uint32_t sz  = (uint32_t)code.codeSize();
    void*    fn  = nullptr;
    auto     err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn)
        return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty())
        return false;
    instruction = func->instructions.insert(instruction, jit.begin(), jit.end());
    instruction += (int)jit.size();
    return true;
}