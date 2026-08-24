#include "mem_map.hpp"
#include "../Utils/ent8_Macros.hpp"
#include <algorithm>
#include <cstdio>
using namespace std;
namespace ent8 {
SsaVal GlobalMemMap::ssa_val_before(const SsaBlock& sb, size_t insn_idx, Reg r) {
    for (int i = (int)insn_idx - 1; i >= 0; --i)
        for (auto& def : sb.insns[i].ssa_defs)
            if (def.reg == r)
                return def;
    for (auto& phi : sb.phis)
        if (phi.dest.reg == r)
            return phi.dest;
    return { r, 0 };
}
void GlobalMemMap::analyze_func(
        const Function& fn, const SsaFunction& ssa,
        VA image_base, uint32_t image_size,
        FuncMemProfile& out) {
    static thread_local ZydisDecoder tl_dec = [](){
        ZydisDecoder d;
        ZydisDecoderInit(&d, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        return d;
    }();
    static thread_local ZydisDecodedInstruction tl_ins;
    static thread_local ZydisDecodedOperand     tl_ops[ZYDIS_MAX_OPERAND_COUNT];
    for (uint32_t bid = 0; bid < (uint32_t)fn.blocks.size(); ++bid) {
        auto& bb = fn.blocks[bid];
        const SsaBlock* sb = nullptr;
        if (!ssa.skipped && bid < ssa.blocks.size())
            sb = &ssa.blocks[bid];
        for (size_t ii = 0; ii < bb.instrs.size(); ++ii) {
            auto& ins = bb.instrs[ii];
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(
                    &tl_dec, ins.bytes, ins.length, &tl_ins, tl_ops)))
                continue;
            uint8_t nops = min<uint8_t>(tl_ins.operand_count_visible,
                                              ZYDIS_MAX_OPERAND_COUNT_VISIBLE);
            for (uint8_t oi = 0; oi < nops; ++oi) {
                auto& op = tl_ops[oi];
                if (op.type != ZYDIS_OPERAND_TYPE_MEMORY)
                    continue;
                MemRef ref;
                ref.insn_va    = ins.va;
                ref.func_rva   = fn.rva_start;
                ref.size_bytes = static_cast<uint16_t>(op.size / 8);
                if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) &&
                    (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE))
                    ref.access = MemAccess::ReadWrite;
                else if (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
                    ref.access = MemAccess::Write;
                else
                    ref.access = MemAccess::Read;
                auto conv = [](ZydisRegister zr) -> Reg {
                    ZydisRegister p = ZydisRegisterGetLargestEnclosing(
                        ZYDIS_MACHINE_MODE_LONG_64, zr);
                    switch (p) {
                    case ZYDIS_REGISTER_RAX: return Reg::RAX;
                    case ZYDIS_REGISTER_RCX: return Reg::RCX;
                    case ZYDIS_REGISTER_RDX: return Reg::RDX;
                    case ZYDIS_REGISTER_RBX: return Reg::RBX;
                    case ZYDIS_REGISTER_RSP: return Reg::RSP;
                    case ZYDIS_REGISTER_RBP: return Reg::RBP;
                    case ZYDIS_REGISTER_RSI: return Reg::RSI;
                    case ZYDIS_REGISTER_RDI: return Reg::RDI;
                    case ZYDIS_REGISTER_R8:  return Reg::R8;
                    case ZYDIS_REGISTER_R9:  return Reg::R9;
                    case ZYDIS_REGISTER_R10: return Reg::R10;
                    case ZYDIS_REGISTER_R11: return Reg::R11;
                    case ZYDIS_REGISTER_R12: return Reg::R12;
                    case ZYDIS_REGISTER_R13: return Reg::R13;
                    case ZYDIS_REGISTER_R14: return Reg::R14;
                    case ZYDIS_REGISTER_R15: return Reg::R15;
                    default:                 return Reg::INVALID;
                    }
                };
                ref.base  = conv(op.mem.base);
                ref.index = conv(op.mem.index);
                ref.scale = op.mem.scale ? op.mem.scale : 1;
                ref.disp  = op.mem.disp.has_displacement ? op.mem.disp.value : 0;
                if (op.mem.base == ZYDIS_REGISTER_RIP) {
                    ref.is_rip_rel  = true;
                    ref.rip_target  = ins.va + ins.length
                                    + static_cast<VA>(ref.disp);
                    ref.base        = Reg::INVALID;
                    bool in_image = image_base && image_size
                        && ref.rip_target >= image_base
                        && ref.rip_target < image_base + image_size;
                    if (in_image)
                        out.rip_targets.push_back(ref.rip_target);
                }
                if (sb) {
                    if (ref.base  != Reg::INVALID)
                        ref.base_ssaval  = ssa_val_before(*sb, ii, ref.base);
                    if (ref.index != Reg::INVALID)
                        ref.index_ssaval = ssa_val_before(*sb, ii, ref.index);
                }
                out.refs.push_back(move(ref));
            }
        }
    }
    sort(out.rip_targets.begin(), out.rip_targets.end());
    out.rip_targets.erase(unique(out.rip_targets.begin(),
                                      out.rip_targets.end()),
                           out.rip_targets.end());
    out.global_regions.clear();
    for (VA t : out.rip_targets) {
        if (!out.global_regions.empty() &&
            t <= out.global_regions.back().end + 64) {
            out.global_regions.back().end = t + 8;
        } else {
            out.global_regions.push_back({ t, t + 8 });
        }
    }
}
GlobalMemMap GlobalMemMap::build(
        const vector<unique_ptr<Function>>& funcs,
        const vector<unique_ptr<SsaFunction>>& ssas,
        VA image_base, uint32_t image_size) {
    GlobalMemMap mm;
    size_t n = min(funcs.size(), ssas.size());
    for (size_t i = 0; i < n; ++i) {
        if (!funcs[i] || funcs[i]->too_large)
            continue;
        if (!ssas[i])
            continue;
        FuncMemProfile prof;
        prof.func_rva = funcs[i]->rva_start;
        analyze_func(*funcs[i], *ssas[i], image_base, image_size, prof);
        mm.profiles_.emplace(funcs[i]->rva_start, move(prof));
    }
    for (auto& [rva, prof] : mm.profiles_)
        for (VA t : prof.rip_targets)
            mm.all_rip_targets_.push_back(t);
    sort(mm.all_rip_targets_.begin(), mm.all_rip_targets_.end());
    mm.all_rip_targets_.erase(
        unique(mm.all_rip_targets_.begin(), mm.all_rip_targets_.end()),
        mm.all_rip_targets_.end());
    return mm;
}
bool GlobalMemMap::touches(VA va, size_t size) const {
    VA end = va + size;
    auto it = lower_bound(all_rip_targets_.begin(),
                                all_rip_targets_.end(), va);
    return it != all_rip_targets_.end() && *it < end;
}
const FuncMemProfile* GlobalMemMap::profile(RVA rva) const {
    auto it = profiles_.find(rva);
    return it != profiles_.end() ? &it->second : nullptr;
}
VA GlobalMemMap::suggest_capsule_placement(VA image_base, uint32_t image_size,
                                            size_t cap_size) const {
    if (all_rip_targets_.empty())
        return image_base + image_size / 2;
    VA cursor = image_base;
    for (VA t : all_rip_targets_) {
        if (t > cursor + cap_size)
            return cursor;
        cursor = t + 64;
    }
    VA candidate = all_rip_targets_.back() + 128;
    if (candidate + cap_size < image_base + image_size)
        return candidate;
    return 0;
}
void GlobalMemMap::dump_top(size_t n) const {
    println("=== GLOBAL MEMORY MAP ===");
    println("  %zu unique RIP-relative targets across %zu functions",
                all_rip_targets_.size(), profiles_.size());
    vector<pair<size_t,RVA>> ranked;
    for (auto& [rva, p] : profiles_)
        ranked.push_back({p.rip_targets.size(), rva});
    sort(ranked.rbegin(), ranked.rend());
    println("  Top %zu functions by global access count:", min(n, ranked.size()));
    for (size_t i = 0; i < min(n, ranked.size()); ++i) {
        auto& [cnt, rva] = ranked[i];
        println("    RVA=%08X  rip_accesses=%zu", rva, cnt);
    }
}
}