#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
#include <cstdlib>
#include <cstring>
#include <algorithm>
static int reg64_idx(ZydisRegister r) {
    switch (r) {
    case ZYDIS_REGISTER_RAX: return 0; case ZYDIS_REGISTER_RCX: return 1;
    case ZYDIS_REGISTER_RDX: return 2; case ZYDIS_REGISTER_RBX: return 3;
    case ZYDIS_REGISTER_RSP: return 4; case ZYDIS_REGISTER_RBP: return 5;
    case ZYDIS_REGISTER_RSI: return 6; case ZYDIS_REGISTER_RDI: return 7;
    case ZYDIS_REGISTER_R8:  return 8; case ZYDIS_REGISTER_R9:  return 9;
    case ZYDIS_REGISTER_R10: return 10;case ZYDIS_REGISTER_R11: return 11;
    case ZYDIS_REGISTER_R12: return 12;case ZYDIS_REGISTER_R13: return 13;
    case ZYDIS_REGISTER_R14: return 14;case ZYDIS_REGISTER_R15: return 15;
    default: return -1;
    }
}
static ZydisRegister pick_dead64(const InstrInfo& info) {
    auto v = info.dead_in.all64(true);
    if (v.empty()) return ZYDIS_REGISTER_NONE;
    return v[rand() % v.size()];
}
static std::vector<uint8_t> push64(ZydisRegister r) {
    int i = reg64_idx(r); if (i < 0) return {};
    if (i < 8) return { (uint8_t)(0x50 + i) };
    return { 0x41, (uint8_t)(0x50 + i - 8) };
}
static std::vector<uint8_t> pop64(ZydisRegister r) {
    int i = reg64_idx(r); if (i < 0) return {};
    if (i < 8) return { (uint8_t)(0x58 + i) };
    return { 0x41, (uint8_t)(0x58 + i - 8) };
}
static std::vector<uint8_t> xor64_self(ZydisRegister r) {
    int i = reg64_idx(r); if (i < 0) return {};
    bool ext = i >= 8;
    return { (uint8_t)(ext ? 0x4D : 0x48), 0x33,
             (uint8_t)(0xC0 | ((i&7)<<3) | (i&7)) };
}
static void app(std::vector<uint8_t>& d, const std::vector<uint8_t>& s) {
    d.insert(d.end(), s.begin(), s.end());
}
static void appb(std::vector<uint8_t>& d, std::initializer_list<uint8_t> b) {
    d.insert(d.end(), b);
}
static std::vector<uint8_t> nops(int n) {
    return std::vector<uint8_t>(n, 0x90);
}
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
static std::vector<uint8_t> call_pop_thunk(ZydisRegister rd) {
    int ri = reg64_idx(rd);
    if (ri < 0) ri = 10;
    bool ext     = ri >= 8;
    uint32_t disp = (uint32_t)(rand() % 0x3000 + 0x100);
    std::vector<uint8_t> b;
    appb(b, { 0x9C });
    app(b, push64(rd));
    appb(b, { 0xE8, 0x00, 0x00, 0x00, 0x00 });
    if (ri < 8) appb(b, { (uint8_t)(0x58 + ri) });
    else        appb(b, { 0x41, (uint8_t)(0x58 + ri - 8) });
    uint8_t rex_l = ext ? 0x4D : 0x48;
    uint8_t mr_l  = (uint8_t)(0x80 | ((ri&7)<<3) | (ri&7));
    if ((ri&7) == 4) {
        appb(b, { rex_l, 0x8D, mr_l, 0x24,
                  (uint8_t)disp,(uint8_t)(disp>>8),
                  (uint8_t)(disp>>16),(uint8_t)(disp>>24) });
    } else {
        appb(b, { rex_l, 0x8D, mr_l,
                  (uint8_t)disp,(uint8_t)(disp>>8),
                  (uint8_t)(disp>>16),(uint8_t)(disp>>24) });
    }
    appb(b, { 0x90 });
    app(b, pop64(rd));
    appb(b, { 0x9D });
    return b;
}
static std::vector<uint8_t> sp_oscillate() {
    static const ZydisRegister v[] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX,
        ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_R10
    };
    int ai = rand() % 4, bi = (ai + 1 + rand() % 3) % 4;
    ZydisRegister ra = v[ai], rb = v[bi];
    std::vector<uint8_t> b;
    app(b, push64(ra));
    app(b, push64(rb));
    app(b, push64(ra));
    app(b, push64(rb));
    app(b, pop64(rb));
    app(b, pop64(ra));
    app(b, pop64(rb));
    app(b, pop64(ra));
    return b;
}
static std::vector<uint8_t> fake_frame() {
    std::vector<uint8_t> b;
    appb(b, { 0x50 });
    appb(b, { 0x51 });
    appb(b, { 0x48,0x83,0xEC,0x28 });
    appb(b, { 0x48,0x89,0x44,0x24,0x20 });
    appb(b, { 0x48,0x89,0x4C,0x24,0x28 });
    appb(b, { 0x48,0x83,0xC4,0x28 });
    appb(b, { 0x59 });
    appb(b, { 0x58 });
    return b;
}
static std::vector<uint8_t> fake_prologue() {
    std::vector<uint8_t> island;
    appb(island, { 0x55 });
    appb(island, { 0x48,0x89,0xE5 });
    appb(island, { 0x48,0x83,0xEC,0x20 });
    appb(island, { 0x48,0x83,0xC4,0x20 });
    appb(island, { 0x5D });
    appb(island, { 0xC3 });
    std::vector<uint8_t> b;
    appb(b, { 0xEB, (uint8_t)island.size() });
    app(b, island);
    return b;
}
static std::vector<uint8_t> fake_seh() {
    uint32_t handler = 0x004010F0 + (rand() % 0x1000);
    std::vector<uint8_t> b;
    appb(b, { 0x68,
              (uint8_t)handler,       (uint8_t)(handler>>8),
              (uint8_t)(handler>>16), (uint8_t)(handler>>24) });
    appb(b, { 0x68, 0xFF,0xFF,0xFF,0xFF });
    appb(b, { 0x50, 0x51 });
    appb(b, { 0x59, 0x58 });
    appb(b, { 0x58 });
    appb(b, { 0x58 });
    return b;
}
static std::vector<uint8_t> fake_alloca() {
    uint32_t sz = (uint32_t)((rand() % 12 + 2) * 16);
    std::vector<uint8_t> b;
    appb(b, { 0x50 });
    appb(b, { 0x48,0x81,0xEC,
              (uint8_t)sz,(uint8_t)(sz>>8),
              (uint8_t)(sz>>16),(uint8_t)(sz>>24) });
    appb(b, { 0x48,0x83,0xE4,0xF0 });
    appb(b, { 0x48,0x81,0xC4,
              (uint8_t)sz,(uint8_t)(sz>>8),
              (uint8_t)(sz>>16),(uint8_t)(sz>>24) });
    appb(b, { 0x58 });
    appb(b, { 0x50, 0x58 });
    return b;
}
static std::vector<uint8_t> flag_spaghetti(ZydisRegister rd) {
    auto xr = xor64_self(rd);
    if (xr.empty()) return {};
    int n1 = 2 + rand() % 3;
    int n2 = 2 + rand() % 3;
    int n3 = 2 + rand() % 3;
    std::vector<uint8_t> b;
    appb(b, { 0x9C });
    app(b, xr);
    appb(b, { 0x74, (uint8_t)n1 });
    app(b, nops(n1));
    appb(b, { 0x75, (uint8_t)n2 });
    app(b, nops(n2));
    appb(b, { 0x74, (uint8_t)n3 });
    app(b, nops(n3));
    appb(b, { 0x9D });
    return b;
}
static std::vector<uint8_t> fake_zero_loop() {
    int blen = 4 + rand() % 8;
    std::vector<uint8_t> b;
    appb(b, { 0x51 });
    appb(b, { 0x33,0xC9 });
    appb(b, { 0x85,0xC9 });
    appb(b, { 0x74, (uint8_t)blen });
    app(b, nops(blen));
    appb(b, { 0x59 });
    return b;
}
static std::vector<uint8_t> xor_jz_raw(ZydisRegister rd) {
    auto xr = xor64_self(rd);
    if (xr.empty()) return {};
    int n = 3 + rand() % 5;
    std::vector<uint8_t> b;
    appb(b, { 0x9C });
    app(b, xr);
    appb(b, { 0x74, (uint8_t)n });
    app(b, nops(n));
    appb(b, { 0x9D });
    return b;
}
static std::vector<uint8_t> pick_technique(const InstrInfo* iinfo) {
    ZydisRegister rd = ZYDIS_REGISTER_NONE;
    if (iinfo) rd = pick_dead64(*iinfo);
    bool have_rd = (rd != ZYDIS_REGISTER_NONE);
    int sel = rand() % 9;
    if (!have_rd && (sel == 0 || sel == 6 || sel == 8))
        sel = 1 + rand() % 5;
    switch (sel) {
    case 0: return call_pop_thunk(rd);
    case 1: return sp_oscillate();
    case 2: return fake_frame();
    case 3: return fake_prologue();
    case 4: return fake_seh();
    case 5: return fake_alloca();
    case 6: return flag_spaghetti(rd);
    case 7: return fake_zero_loop();
    case 8: return xor_jz_raw(rd);
    default: return sp_oscillate();
    }
}
void obfuscator::antidecompile_high_intensity(
    std::vector<obfuscator::function_t>::iterator& func,
    const FuncAnalysis* fa)
{
    if (!fa) return;
    int n = (int)func->instructions.size();
    for (int i = n - 1; i >= 0; i--) {
        auto it = func->instructions.begin() + i;
        if (it->runtime_address == 0) continue;
        if (it->isjmpcall) continue;
        if (it->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_RET) continue;
        if (it->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_PUSH) continue;
        if (it->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_POP)  continue;
        if (rand() % 4 != 0) continue;
        const InstrInfo* iinfo = fa->get(it->runtime_address);
        auto blob = pick_technique(iinfo);
        if (!blob.empty())
            inject_blob(func->func_id, func->instructions, it, blob);
    }
}
