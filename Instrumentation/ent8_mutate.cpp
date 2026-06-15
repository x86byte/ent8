#include "../Core/obfuscation_profile.hpp"
#include <asmjit/x86.h>
#include <random>
namespace ent8 {
bool Ent8Obfuscator::pass_mov(ObfFunc* f, std::vector<ObfInstr>::iterator& it) {
    auto& ins = *it;
    if (ins.zy.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    if (ins.zy.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
    auto ri = regmap_.find(ins.zy.operands[0].reg.value);
    if (ri == regmap_.end()) return false;
    auto reg = ri->second;
    int bits = ins.zy.info.raw.imm->size;
    if (bits == 8  && reg.size() != 1) return false;
    if (bits == 16 && reg.size() != 2) return false;
    if (bits == 32 && reg.size() != 4) return false;
    if (bits == 64 && reg.size() != 8) return false;
    std::random_device rd;
    std::default_random_engine generator(rd());
    uint32_t X, A, R;
    switch (bits) {
    case 8: {
        X = rand() % 255 + 1;
        A = rand() % 255 + 1;
        R = rand() % 255 + 1;
        uint8_t* vp = ins.bytes.data() + ins.zy.info.raw.imm->offset;
        *vp = static_cast<uint8_t>(obf_rotl<uint8_t>(*vp ^ (uint8_t)X, (int)R) + (uint8_t)A);
        break;
    }
    case 16: {
        std::uniform_int_distribution<uint16_t> d(INT16_MAX / 2, INT16_MAX);
        X = d(generator); A = d(generator); R = d(generator);
        uint16_t* vp = reinterpret_cast<uint16_t*>(ins.bytes.data() + ins.zy.info.raw.imm->offset);
        *vp = static_cast<uint16_t>(obf_rotl<uint16_t>(*vp ^ (uint16_t)X, (int)R) + (uint16_t)A);
        break;
    }
    case 32: {
        std::uniform_int_distribution<uint32_t> d(UINT32_MAX / 2, UINT32_MAX);
        X = d(generator); A = d(generator); R = d(generator);
        uint32_t* vp = reinterpret_cast<uint32_t*>(ins.bytes.data() + ins.zy.info.raw.imm->offset);
        *vp = obf_rotl<uint32_t>(*vp ^ X, (int)R) + A;
        break;
    }
    case 64: {
        std::uniform_int_distribution<uint32_t> d(INT32_MAX / 2, INT32_MAX);
        X = d(generator); A = d(generator); R = d(generator);
        uint64_t* vp = reinterpret_cast<uint64_t*>(ins.bytes.data() + ins.zy.info.raw.imm->offset);
        *vp = obf_rotl<uint64_t>(*vp ^ (uint64_t)X, (int)R) + (uint64_t)A;
        break;
    }
    default: return false;
    }
    asm_.pushfq();
    asm_.sub(reg, A);
    asm_.ror(reg, static_cast<uint8_t>(R));
    asm_.xor_(reg, X);
    asm_.popfq();
    void* fn = nullptr;
    rt_.add(&fn, &code_);
    auto jit = from_jit(reinterpret_cast<uint8_t*>(fn),
                        static_cast<uint32_t>(code_.codeSize()));
    it = f->instrs.insert(it + 1, jit.begin(), jit.end());
    it = it + ((ptrdiff_t)jit.size() - 1);
    code_.reset();
    code_.init(rt_.environment());
    code_.attach(&asm_);
    return true;
}
bool Ent8Obfuscator::pass_add(ObfFunc* f, std::vector<ObfInstr>::iterator& it) {
    auto& ins = *it;
    if (ins.zy.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return true;
    if (ins.zy.operands[1].type != ZYDIS_OPERAND_TYPE_REGISTER) return true;
    if (ins.zy.operands[0].size < 32) return true;
    auto ri0 = regmap_.find(ins.zy.operands[0].reg.value);
    auto ri1 = regmap_.find(ins.zy.operands[1].reg.value);
    if (ri0 == regmap_.end() || ri1 == regmap_.end()) return true;
    auto first  = ri0->second;
    auto second = ri1->second;
    if (first == second)               return true;
    if (first  == x86::rsp)            return true;
    if (second == x86::rsp)            return true;
    if (first.size() != second.size()) return true;
    asm_.push(second);
    asm_.neg(second);
    asm_.sub(first, second);
    asm_.pop(second);
    void* fn = nullptr;
    rt_.add(&fn, &code_);
    auto jit = from_jit(reinterpret_cast<uint8_t*>(fn),
                        static_cast<uint32_t>(code_.codeSize()));
    int orig_id = it->id;
    it = f->instrs.erase(it);
    if (!jit.empty()) jit[0].id = orig_id;
    for (auto& ji : jit)
        it = f->instrs.insert(it + 1, ji);
    code_.reset();
    code_.init(rt_.environment());
    code_.attach(&asm_);
    return true;
}
bool Ent8Obfuscator::pass_lea(ObfFunc* f, std::vector<ObfInstr>::iterator& it) {
    auto& ins = *it;
    if (ins.zy.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return true;
    auto ri = regmap_.find(ins.zy.operands[0].reg.value);
    if (ri == regmap_.end()) return true;
    std::random_device rd;
    std::default_random_engine generator(rd());
    std::uniform_int_distribution<uint32_t> d(INT32_MAX / 2, INT32_MAX);
    uint32_t rand_add = d(generator);
    asm_.lea(ri->second, x86::ptr(ri->second, -static_cast<int32_t>(rand_add)));
    void* fn = nullptr;
    rt_.add(&fn, &code_);
    auto jit = from_jit(reinterpret_cast<uint8_t*>(fn),
                        static_cast<uint32_t>(code_.codeSize()));
    for (auto& ji : jit)
        it = f->instrs.insert(it + 1, ji);
    code_.reset();
    code_.init(rt_.environment());
    code_.attach(&asm_);
    return true;
}
}
