#include "callsites.hpp"
#include <cstdio>
using namespace std;
namespace ent8 {
SsaVal CallSiteAnalyzer::cur_ver_at(const SsaBlock& sb, size_t insn_idx, Reg r) {
    for (int i = (int)insn_idx - 1; i >= 0; --i) {
        for (auto& def : sb.insns[i].ssa_defs)
            if (def.reg == r)
                return def;
    }
    for (auto& phi : sb.phis)
        if (phi.dest.reg == r)
            return phi.dest;
    return { r, 0 };
}
static pair<bool, pair<SsaVal, VA>>
find_return_use(const Function& fn, const SsaFunction& ssa,
                uint32_t block_id, size_t call_insn_idx) {
    auto search_block = [&](uint32_t bid, size_t start_insn) 
            -> pair<bool, pair<SsaVal, VA>> {
        if (bid >= ssa.blocks.size()) return {false, {}};
        auto& sb = ssa.blocks[bid];
        for (size_t i = start_insn; i < sb.insns.size(); ++i) {
            for (auto& u : sb.insns[i].ssa_uses) {
                if (u.reg == Reg::RAX && u.version > 0) {
                    VA va = sb.insns[i].original ? sb.insns[i].original->va : 0;
                    return {true, {u, va}};
                }
            }
        }
        return {false, {}};
    };
    auto res = search_block(block_id, call_insn_idx + 1);
    if (res.first)
        return res;
    if (block_id < fn.blocks.size()) {
        for (uint32_t succ : fn.blocks[block_id].succs) {
            auto r2 = search_block(succ, 0);
            if (r2.first)
                return r2;
        }
    }
    return {false, {}};
}
vector<CallSiteAnalysis>
CallSiteAnalyzer::analyze(const Function& fn, const SsaFunction& ssa,
                           const CallGraph& cg) {
    vector<CallSiteAnalysis> result;
    auto* cg_node = cg.node(fn.rva_start);
    if (!cg_node || ssa.skipped)
        return result;
    unordered_map<VA, pair<uint32_t,size_t>> va_map;
    for (uint32_t bid = 0; bid < (uint32_t)ssa.blocks.size(); ++bid) {
        auto& sb = ssa.blocks[bid];
        for (size_t ii = 0; ii < sb.insns.size(); ++ii) {
            if (sb.insns[ii].original)
                va_map[sb.insns[ii].original->va] = {bid, ii};
        }
    }
    for (auto& cs : cg_node->call_sites) {
        auto it = va_map.find(cs.call_va);
        if (it == va_map.end())
            continue;
        auto [bid, iidx] = it->second;
        auto& sb = ssa.blocks[bid];
        CallSiteAnalysis csa;
        csa.site     = cs;
        csa.block_id = bid;
        csa.insn_idx = iidx;
        auto& bb = fn.blocks[bid];
        for (int ai = 0; ai < 4; ++ai) {
            Reg r = kArgRegs[ai];
            SsaVal sv = cur_ver_at(sb, iidx, r);
            bool live  = bb.live_in.count(r) || sv.version > 0;
            csa.arg_live[ai]   = live;
            csa.arg_ssaval[ai] = sv;
        }
        auto [found, rv] = find_return_use(fn, ssa, bid, iidx);
        csa.return_val_used = found;
        if (found) {
            csa.return_ssaval = rv.first;
            csa.first_use_va  = rv.second;
        }
        result.push_back(move(csa));
    }
    return result;
}
unordered_map<VA, CallSiteAnalysis>
CallSiteAnalyzer::analyze_all(
        const vector<unique_ptr<Function>>& funcs,
        const vector<unique_ptr<SsaFunction>>& ssas,
        const CallGraph& cg) {
    unordered_map<VA, CallSiteAnalysis> result;
    size_t n = min(funcs.size(), ssas.size());
    for (size_t i = 0; i < n; ++i) {
        if (!funcs[i] || !ssas[i])
            continue;
        auto sites = analyze(*funcs[i], *ssas[i], cg);
        for (auto& csa : sites)
            result[csa.site.call_va] = move(csa);
    }
    return result;
}
}