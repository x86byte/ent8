#include "crypto_detect.hpp"
#include "../Utils/ent8_Macros.hpp"
#include <cstdio>
#include <cstring>
using namespace std;
namespace ent8 {
static const uint64_t kCryptoConstants[] = {
    0x01000000,0x02000000,0x04000000,0x08000000,
    0x10000000,0x20000000,0x40000000,0x80000000,
    0x1b000000,0x36000000,
    0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
    0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19,
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,
    0x9e3779b9, 0x6c62272e, 0x9b2c8a3e,
    0xdeadbeef, 0xcafebabe, 0xbadf00d,
    0x61707865,0x3320646e,0x79622d32,0x6b206574,
    0xEDB88320, 0x04C11DB7,
};
bool ConstantFinder::is_crypto_constant(uint64_t val) {
    uint64_t v32 = val & 0xFFFFFFFF;
    for (auto c : kCryptoConstants)
        if (val == c || v32 == c)
            return true;
    return false;
}
ConstClass ConstantFinder::classify(uint64_t val, ZydisMnemonic mnemonic,
                                     VA image_base, uint32_t image_size) {
    if (image_base && image_size) {
        if (val >= image_base && val < image_base + image_size)
            return ConstClass::ADDRESS;
        if (val >= 0x140000000ULL && (val <= 0x7FFFFFFFFFFFULL) && (val & 0xFFF) == 0)
            return ConstClass::ADDRESS;
    }
    if (val <= 0xFF)
        return ConstClass::SMALL;
    if (is_crypto_constant(val))
        return ConstClass::CRYPTO;
    switch (mnemonic) {
    case ZYDIS_MNEMONIC_XOR:
    case ZYDIS_MNEMONIC_AND:
    case ZYDIS_MNEMONIC_OR:
    case ZYDIS_MNEMONIC_ROL:
    case ZYDIS_MNEMONIC_ROR:
    case ZYDIS_MNEMONIC_SHL:
    case ZYDIS_MNEMONIC_SHR:
    case ZYDIS_MNEMONIC_SAR:
        if (val > 0xFF)
            return ConstClass::CRYPTO;
        return ConstClass::SMALL;
    case ZYDIS_MNEMONIC_IMUL:
    case ZYDIS_MNEMONIC_MUL:
    case ZYDIS_MNEMONIC_ADD:
    case ZYDIS_MNEMONIC_SUB:
        return ConstClass::ARITHMETIC;
    default:
        break;
    }
    if (val > 0xFFFF)
        return ConstClass::ARITHMETIC;
    return ConstClass::UNKNOWN;
}
int ConstantFinder::score(ConstClass cls, uint64_t val) {
    switch (cls) {
    case ConstClass::CRYPTO:      return 100;
    case ConstClass::ARITHMETIC:  return  60 + (val > 0xFFFF ? 20 : 0);
    case ConstClass::SMALL:       return  10;
    case ConstClass::ADDRESS:     return  -1;
    default:                      return  20;
    }
}
vector<ConstantCandidate>
ConstantFinder::find(const Function& fn, const SsaFunction& ssa,
                     VA image_base, uint32_t image_size) {
    vector<ConstantCandidate> result;
    if (ssa.skipped)
        return result;
    for (uint32_t bid = 0; bid < (uint32_t)ssa.blocks.size(); ++bid) {
        auto& sb  = ssa.blocks[bid];
        auto& bb  = fn.blocks[bid];
        for (size_t ii = 0; ii < sb.insns.size() && ii < bb.instrs.size(); ++ii) {
            auto& si  = sb.insns[ii];
            auto& ins = bb.instrs[ii];
            if (!si.original)
                continue;
            static thread_local ZydisDecoder tl_dec = [](){
                ZydisDecoder d;
                ZydisDecoderInit(&d, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
                return d;
            }();
            static thread_local ZydisDecodedInstruction tl_ins;
            static thread_local ZydisDecodedOperand tl_ops[ZYDIS_MAX_OPERAND_COUNT];
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(
                    &tl_dec, ins.bytes, ins.length, &tl_ins, tl_ops)))
                continue;
            uint8_t nops = min(tl_ins.operand_count_visible,
                                    (uint8_t)ZYDIS_MAX_OPERAND_COUNT_VISIBLE);
            for (uint8_t oi = 0; oi < nops; ++oi) {
                auto& op = tl_ops[oi];
                if (op.type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
                    continue;
                if (op.imm.is_relative)
                    continue;
                uint64_t val = op.imm.is_signed
                    ? static_cast<uint64_t>(op.imm.value.s)
                    : op.imm.value.u;
                ConstClass cls = classify(val, tl_ins.mnemonic, image_base, image_size);
                int pri = score(cls, val);
                if (pri <= 0)
                    continue;
                ConstantCandidate cc;
                cc.def_va    = ins.va;
                cc.value     = val;
                cc.cls       = cls;
                cc.priority  = pri;
                cc.bit_width = op.size;
                if (!si.ssa_defs.empty())
                    cc.ssa_def = si.ssa_defs[0];
                result.push_back(cc);
            }
        }
    }
    sort(result.begin(), result.end(),
              [](const ConstantCandidate& a, const ConstantCandidate& b){
                  return a.priority > b.priority;
              });
    return result;
}
unordered_map<RVA, vector<ConstantCandidate>>
ConstantFinder::find_all(const vector<unique_ptr<Function>>& funcs,
                          const vector<unique_ptr<SsaFunction>>& ssas,
                          VA image_base, uint32_t image_size) {
    unordered_map<RVA, vector<ConstantCandidate>> result;
    size_t n = min(funcs.size(), ssas.size());
    for (size_t i = 0; i < n; ++i) {
        if (!funcs[i] || !ssas[i])
            continue;
        auto cands = find(*funcs[i], *ssas[i], image_base, image_size);
        if (!cands.empty())
            result[funcs[i]->rva_start] = move(cands);
    }
    return result;
}
void ConstantFinder::dump(const vector<ConstantCandidate>& cands,
                           const string& func_name) {
    if (cands.empty())
        return;
    println("  Constants in %s (%zu candidates):",
                func_name.c_str(), cands.size());
    size_t show = min(cands.size(), size_t(8));
    for (size_t i = 0; i < show; ++i) {
        auto& c = cands[i];
        println("    [%2d] VA=%016llX  val=0x%016llX  %u-bit  %-12s  pri=%d",
                    (int)i, (unsigned long long)c.def_va,
                    (unsigned long long)c.value,
                    c.bit_width,
                    const_class_name(c.cls), c.priority);
    }
}
}