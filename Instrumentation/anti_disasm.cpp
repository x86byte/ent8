#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
#include <cstdlib>
#include <cstring>
#include <algorithm>
static int inject_blob(
    int fid,
    std::vector<obfuscator::instruction_t>& instrs,
    std::vector<obfuscator::instruction_t>::iterator& it,
    const std::vector<uint8_t>& blob)
{
    if (blob.empty()) return 0;
    std::vector<obfuscator::instruction_t> recs;
    uint32_t off = 0;
    ZydisDisassembledInstruction zy{};
    while (off < (uint32_t)blob.size() &&
           ZYAN_SUCCESS(ZydisDisassembleIntel(
               ZYDIS_MACHINE_MODE_LONG_64,
               (ZyanU64)(blob.data() + off),
               blob.data() + off,
               blob.size() - off, &zy))) {
        obfuscator::instruction_t ni{};
        std::vector<uint8_t> raw(blob.data() + off,
                                  blob.data() + off + zy.info.length);
        ni.load(fid, raw);
        ni.has_relative = false;
        ni.isjmpcall    = false;
        recs.push_back(ni);
        off += zy.info.length;
    }
    if (recs.empty()) return 0;
    int cnt = (int)recs.size();
    it = instrs.insert(it, recs.begin(), recs.end());
    it += cnt;
    return cnt;
}
static std::vector<uint8_t> nop_multibyte() {
    static const std::vector<uint8_t> forms[] = {
        { 0x0F,0x1F,0x44,0x00,0x00 },
        { 0x66,0x0F,0x1F,0x44,0x00,0x00 },
        { 0x0F,0x1F,0x80,0x00,0x00,0x00,0x00 },
        { 0x0F,0x1F,0x84,0x00,0x00,0x00,0x00,0x00 },
        { 0x66,0x0F,0x1F,0x84,0x00,0x00,0x00,0x00,0x00 },
    };
    return forms[rand() % 5];
}
static std::vector<uint8_t> nop_seg_prefix() {
    static const std::vector<uint8_t> forms[] = {
        { 0x2E, 0x0F,0x1F,0x00 },
        { 0x3E, 0x0F,0x1F,0x40,0x00 },
        { 0x36, 0x0F,0x1F,0x00 },
        { 0x2E, 0x66,0x0F,0x1F,0x44,0x00,0x00 },
        { 0x3E, 0x0F,0x1F,0x80,0x00,0x00,0x00,0x00 },
    };
    return forms[rand() % 5];
}
static std::vector<uint8_t> nop_rex_selfmov() {
    static const std::vector<uint8_t> forms[] = {
        { 0x48,0x89,0xC0 },
        { 0x48,0x89,0xDB },
        { 0x48,0x89,0xD2 },
        { 0x48,0x89,0xC9 },
        { 0x48,0x89,0xF6 },
        { 0x48,0x89,0xFF },
        { 0x4D,0x89,0xC0 },
        { 0x4D,0x89,0xC9 },
        { 0x4D,0x89,0xD2 },
        { 0x4D,0x89,0xDB },
    };
    return forms[rand() % 10];
}
static std::vector<uint8_t> nop_rex_w() {
    int count = 1 + rand() % 3;
    std::vector<uint8_t> out;
    for (int i = 0; i < count; i++) { out.push_back(0x48); out.push_back(0x90); }
    return out;
}
static std::vector<uint8_t> pick_nop() {
    switch (rand() % 4) {
    case 0: return nop_multibyte();
    case 1: return nop_seg_prefix();
    case 2: return nop_rex_selfmov();
    case 3: return nop_rex_w();
    default: return { 0x90 };
    }
}
static std::vector<uint8_t> jmp_trap1() {
    static const uint8_t traps[] = { 0xCC, 0xF1 };
    return { 0xEB, 0x01, traps[rand() % 2] };
}
static std::vector<uint8_t> jmp_ud2() {
    return { 0xEB, 0x02, 0x0F, 0x0B };
}
static std::vector<uint8_t> jmp_infloop() {
    return { 0xEB, 0x02, 0xEB, 0xFE };
}
static std::vector<uint8_t> jmp_fake_ret() {
    return { 0xEB, 0x03, 0xC2, 0x00, 0x00 };
}
static std::vector<uint8_t> jmp_dead_cond_pair() {
    return { 0xEB, 0x04, 0x74, 0x02, 0x75, 0x00 };
}
static std::vector<uint8_t> jmp_fake_call() {
    return { 0xEB, 0x05, 0xE8, 0x00, 0x00, 0x00, 0x00 };
}
static std::vector<uint8_t> jmp_fake_iat() {
    return { 0xEB, 0x06, 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
}
static std::vector<uint8_t> jmp_chain() {
    return { 0xEB, 0x03, 0xEB, 0xFE, 0xCC, 0x90 };
}
static std::vector<uint8_t> jmp_dead_jz() {
    return { 0xEB, 0x03, 0x74, 0x01, 0x90 };
}
static std::vector<uint8_t> pick_jmp() {
    switch (rand() % 8) {
    case 0: return jmp_trap1();
    case 1: return jmp_ud2();
    case 2: return jmp_infloop();
    case 3: return jmp_fake_ret();
    case 4: return jmp_dead_cond_pair();
    case 5: return jmp_fake_call();
    case 6: return jmp_fake_iat();
    case 7: return jmp_chain();
    default: return jmp_trap1();
    }
}
static bool safe_to_inject(
    const std::vector<obfuscator::instruction_t>::iterator& it)
{
    if (it->isjmpcall) return false;
    auto mn = it->zyinstr.info.mnemonic;
    if (mn == ZYDIS_MNEMONIC_RET)   return false;
    if (mn == ZYDIS_MNEMONIC_PUSH)  return false;
    if (mn == ZYDIS_MNEMONIC_POP)   return false;
    if (mn == ZYDIS_MNEMONIC_LEAVE) return false;
    return true;
}
bool obfuscator::mangle_ff(
    std::vector<obfuscator::function_t>::iterator& func,
    std::vector<obfuscator::instruction_t>::iterator& instruction)
{
    if (!safe_to_inject(instruction)) return false;
    inject_blob(func->func_id, func->instructions, instruction, pick_jmp());
    return true;
}
bool obfuscator::splice_junk(
    std::vector<obfuscator::function_t>::iterator& func,
    std::vector<obfuscator::instruction_t>::iterator& instruction)
{
    if (!safe_to_inject(instruction)) return false;
    auto blob = (rand() % 2 == 0) ? pick_nop() : pick_jmp();
    inject_blob(func->func_id, func->instructions, instruction, blob);
    return true;
}
bool obfuscator::widen_cf_noise(
    std::vector<obfuscator::function_t>::iterator& func,
    std::vector<obfuscator::instruction_t>::iterator& instruction)
{
    if (!safe_to_inject(instruction)) return false;
    inject_blob(func->func_id, func->instructions, instruction, pick_jmp());
    if (rand() % 3 == 0)
        inject_blob(func->func_id, func->instructions, instruction, pick_nop());
    return true;
}
