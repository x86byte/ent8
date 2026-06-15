#include "../Core/obfuscation_profile.hpp"
namespace ent8 {
bool Ent8Obfuscator::pass_iat(ObfFunc* f, std::vector<ObfInstr>::iterator& it) {
    auto& ins = *it;
    if (!ins.is_jmpcall || ins.rel.target_id != -1) return false;
    if (ins.zy.info.mnemonic != ZYDIS_MNEMONIC_CALL) return false;
    if (ins.bytes.size() < 5 || ins.bytes[0] != 0xE8) return false;
    int32_t old_disp = *reinterpret_cast<int32_t*>(ins.bytes.data() + 1);
    uint64_t target = ins.runtime_addr + ins.bytes.size() + (int64_t)old_disp;
    ObfInstr mov_rax;
    mov_rax.load(f->id, {0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00});
    *reinterpret_cast<uint64_t*>(&mov_rax.bytes[2]) = target;
    mov_rax.is_jmpcall = false;
    mov_rax.has_rel = false;
    mov_rax.id = ins.id;
    ObfInstr call_rax;
    call_rax.load(f->id, {0xFF, 0xD0});
    call_rax.is_jmpcall = true;
    call_rax.has_rel = false;
    call_rax.rel.target_id = -1;
    it = f->instrs.erase(it);
    it = f->instrs.insert(it, call_rax);
    it = f->instrs.insert(it, mov_rax);
    it = it + 1;
    return true;
}
bool Ent8Obfuscator::pass_antidis_ff(ObfFunc* f,
                                      std::vector<ObfInstr>::iterator& it) {
    auto& ins = *it;
    if (ins.bytes.empty() || ins.bytes[0] != 0xFF) return false;
    ObfInstr dummy;
    dummy.load(f->id, {0x74, 0x00});
    dummy.is_jmpcall = false;
    dummy.has_rel = false;
    it = f->instrs.insert(it, dummy);
    ++it;
    return true;
}
bool Ent8Obfuscator::pass_junk(ObfFunc* f,
                                std::vector<ObfInstr>::iterator& it) {
    static const uint8_t jdb[][4] = {
        {0x48, 0x89, 0xC0},
        {0x48, 0x89, 0xDB},
        {0x48, 0x89, 0xC9},
        {0x48, 0x89, 0xD2},
        {0x48, 0x89, 0xF6},
        {0x48, 0x89, 0xFF},
    };
    ObfInstr junk;
    junk.load(f->id, {jdb[rand() % 6], jdb[rand() % 6]});
    junk.is_jmpcall = false;
    junk.has_rel = false;
    it = f->instrs.insert(it, junk);
    ++it;
    return true;
}
}
