#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
using namespace std;
bool obfuscator::inject_dead_code(
    vector<obfuscator::function_t>::iterator& func,
    vector<obfuscator::instruction_t>::iterator& instruction,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = (dead_list.size() >= 2) ? dead_list[1] : dead_list[0];
    ZydisRegister rl  = info.live_in.first64(true);
    if (rl == ZYDIS_REGISTER_NONE)
        return false;
    auto rd1_it = lookupmap.find(rd1);
    auto rd2_it = lookupmap.find(rd2);
    auto rl_it  = lookupmap.find(rl);
    if (rd1_it == lookupmap.end() || rd2_it == lookupmap.end() || rl_it == lookupmap.end())
        return false;
    auto asmrd1 = rd1_it->second;
    auto asmrd2 = rd2_it->second;
    auto asmrl  = rl_it->second;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asmrl.isGpq())
        return false;
    int32_t k1  = (int32_t)(rand() % 0x3FFFFF + 1);
    int32_t k2  = (int32_t)(rand() % 0x3FFFFF + 1);
    uint8_t rot = (uint8_t)(rand() % 62 + 1);
    assm.pushfq();
    assm.push(asmrd1);
    assm.mov (asmrd1, asmrl);
    assm.add (asmrd1, (int64_t)k1);
    assm.ror (asmrd1, rot);
    assm.xor_(asmrd1, (int64_t)k2);
    assm.add (asmrd1, asmrl);
    if (rd1 != rd2) {
        assm.push(asmrd2);
        assm.mov (asmrd2, asmrd1);
        assm.xor_(asmrd2, asmrl);
        assm.pop (asmrd2);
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