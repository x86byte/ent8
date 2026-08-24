#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
using namespace std;
bool obfuscator::randomize_register_usage(
    vector<obfuscator::function_t>::iterator& func_iter,
    const FuncAnalysis* fa)
{
    if (!fa || fa->blocks.empty())
        return false;
    const ZydisRegister nonvolatile[] = {
        ZYDIS_REGISTER_RBX,
        ZYDIS_REGISTER_RDI,
        ZYDIS_REGISTER_RSI,
        ZYDIS_REGISTER_R12,
        ZYDIS_REGISTER_R13,
        ZYDIS_REGISTER_R14,
        ZYDIS_REGISTER_R15,
        ZYDIS_REGISTER_RBP
    };
    const ZydisRegister alternates[] = {
        ZYDIS_REGISTER_RBX,
        ZYDIS_REGISTER_RDI,
        ZYDIS_REGISTER_RSI,
        ZYDIS_REGISTER_R12,
        ZYDIS_REGISTER_R13,
        ZYDIS_REGISTER_R14,
        ZYDIS_REGISTER_R15
    };
    map<ZydisRegister, ZydisRegister> reg_map;
    for (size_t i = 0; i < sizeof(nonvolatile)/sizeof(nonvolatile[0]); i++) {
        const ZydisRegister from = nonvolatile[i];
        const ZydisRegister to = alternates[rand() % (sizeof(alternates)/sizeof(alternates[0]))];
        if (from != to)
            reg_map[from] = to;
    }
    if (reg_map.empty())
        return false;
    map<ZydisRegister, x86::Gp> asm_map;
    for (auto& pair : reg_map) {
        auto from_it = lookupmap.find(pair.first);
        auto to_it = lookupmap.find(pair.second);
        if (from_it != lookupmap.end() && to_it != lookupmap.end()) {
            if (from_it->second.isGpq() && to_it->second.isGpq()) {
                asm_map[pair.first] = to_it->second;
            }
        }
    }
    if (asm_map.empty())
        return false;
    int replacements = 0;
    for (auto& ins : func_iter->instructions) {
        for (auto& op : ins.zyinstr.operands) {
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                ZydisRegister reg = op.reg.value;
                auto it = asm_map.find(reg);
                if (it != asm_map.end()) {
                    op.reg.value = it->first;
                    replacements++;
                }
            }
        }
    }
    return replacements > 0;
}