#include "ssa_form.hpp"
#include <cstdio>
#include <algorithm>
#include <queue>
#include <numeric>
#include <stack>
#include "../Utils/ent8_Macros.hpp"
using namespace std;
namespace ent8 {
static constexpr uint32_t kMaxBlocks = 2000;
unique_ptr<SsaFunction> SsaBuilder::build(const Function& fn) {
    auto ssa      = make_unique<SsaFunction>();
    ssa->original = &fn;
    if (fn.blocks.empty())
        return ssa;
    uint32_t n = static_cast<uint32_t>(fn.blocks.size());
    if (n > kMaxBlocks) {
        ssa->skipped = true;
        return ssa;
    }
    idom_.assign(n, UINT32_MAX);
    df_.assign(n, {});
    phi_map_.clear();
    compute_liveness(fn);
    compute_dominators_cooper(fn);
    compute_dom_frontier(fn);
    ssa->blocks.resize(n);
    for (uint32_t i = 0; i < n; ++i) ssa->blocks[i].id = i;
    insert_phis(fn, *ssa);
    rename_iterative(fn, *ssa);
    return ssa;
}
void SsaBuilder::compute_liveness(const Function& fn) {
    uint32_t n = static_cast<uint32_t>(fn.blocks.size());
    using RegSet = array<bool, kRegCount>;
    auto empty_rs = []() { RegSet r{}; r.fill(false); return r; };
    vector<RegSet> ue(n, empty_rs()), kill(n, empty_rs());
    for (uint32_t bid = 0; bid < n; ++bid) {
        for (auto& ins : fn.blocks[bid].instrs) {
            for (Reg r : ins.uses) {
                size_t ri = static_cast<size_t>(r);
                if (ri < kRegCount && !kill[bid][ri])
                    ue[bid][ri] = true;
            }
            for (Reg r : ins.defs) {
                size_t ri = static_cast<size_t>(r);
                if (ri < kRegCount)
                    kill[bid][ri] = true;
            }
        }
    }
    auto& mb = const_cast<vector<BasicBlock>&>(fn.blocks);
    for (uint32_t bid = 0; bid < n; ++bid) {
        mb[bid].live_in.clear();
        mb[bid].live_out.clear();
        for (size_t ri = 0; ri < kRegCount; ++ri)
            if (ue[bid][ri])
                mb[bid].live_in.insert(static_cast<Reg>(ri));
    }
    bool changed = true;
    while (changed) {
        changed = false;
        for (int bid = static_cast<int>(n) - 1; bid >= 0; --bid) {
            auto& bb = mb[bid];
            RegSet new_out{}; new_out.fill(false);
            for (uint32_t s : bb.succs)
                for (size_t ri = 0; ri < kRegCount; ++ri)
                    if (mb[s].live_in.count(static_cast<Reg>(ri)))
                        new_out[ri] = true;
            RegSet new_in = ue[bid];
            for (size_t ri = 0; ri < kRegCount; ++ri)
                if (new_out[ri] && !kill[bid][ri])
                    new_in[ri] = true;
            for (size_t ri = 0; ri < kRegCount; ++ri) {
                Reg r = static_cast<Reg>(ri);
                bool had_out = bb.live_out.count(r) != 0;
                bool had_in  = bb.live_in.count(r)  != 0;
                if (new_out[ri] != had_out || new_in[ri] != had_in) {
                    changed = true;
                    if (new_out[ri])
                        bb.live_out.insert(r); else bb.live_out.erase(r);
                    if (new_in[ri])
                        bb.live_in.insert(r);  else bb.live_in.erase(r);
                }
            }
        }
    }
}
void SsaBuilder::compute_dominators_cooper(const Function& fn) {
    uint32_t n     = static_cast<uint32_t>(fn.blocks.size());
    uint32_t entry = fn.entry_block;
    vector<uint32_t> rpo;
    rpo.reserve(n);
    {
        vector<bool> vis(n, false);
        vector<pair<uint32_t,size_t>> stk;
        stk.push_back({entry, 0});
        vis[entry] = true;
        while (!stk.empty()) {
            auto& [b, si] = stk.back();
            if (si < fn.blocks[b].succs.size()) {
                uint32_t s = fn.blocks[b].succs[si++];
                if (s < n && !vis[s]) { vis[s] = true; stk.push_back({s, 0}); }
            } else {
                rpo.push_back(b);
                stk.pop_back();
            }
        }
        for (uint32_t i = 0; i < n; ++i)
            if (!vis[i])
                rpo.push_back(i);
        reverse(rpo.begin(), rpo.end());
    }
    vector<uint32_t> rpo_num(n, n);
    for (uint32_t i = 0; i < (uint32_t)rpo.size(); ++i)
        rpo_num[rpo[i]] = i;
    vector<uint32_t> idom_rpo(n, UINT32_MAX);
    idom_rpo[rpo_num[entry]] = rpo_num[entry];
    auto intersect = [&](uint32_t b1, uint32_t b2) -> uint32_t {
        while (b1 != b2) {
            while (b1 > b2) { b1 = idom_rpo[b1]; if (b1 == UINT32_MAX) return UINT32_MAX; }
            while (b2 > b1) { b2 = idom_rpo[b2]; if (b2 == UINT32_MAX) return UINT32_MAX; }
        }
        return b1;
    };
    bool changed = true;
    while (changed) {
        changed = false;
        for (uint32_t i = 0; i < (uint32_t)rpo.size(); ++i) {
            uint32_t b = rpo[i];
            if (b == entry)
                continue;
            uint32_t new_idom = UINT32_MAX;
            for (uint32_t pred : fn.blocks[b].preds) {
                uint32_t p = rpo_num[pred];
                if (idom_rpo[p] == UINT32_MAX)
                    continue;
                if (new_idom == UINT32_MAX) {
                    new_idom = p;
                } else {
                    new_idom = intersect(new_idom, p);
                }
            }
            if (new_idom == UINT32_MAX)
                new_idom = rpo_num[entry];
            if (idom_rpo[i] != new_idom) {
                idom_rpo[i] = new_idom;
                changed = true;
            }
        }
    }
    idom_.resize(n);
    for (uint32_t i = 0; i < (uint32_t)rpo.size(); ++i) {
        uint32_t b  = rpo[i];
        uint32_t id = idom_rpo[i];
        if (b == entry || id == UINT32_MAX)
            idom_[b] = UINT32_MAX;
        else
            idom_[b] = (id < (uint32_t)rpo.size()) ? rpo[id] : UINT32_MAX;
    }
}
void SsaBuilder::compute_dom_frontier(const Function& fn) {
    uint32_t n = static_cast<uint32_t>(fn.blocks.size());
    for (uint32_t i = 0; i < n; ++i) df_[i].clear();
    for (uint32_t bid = 0; bid < n; ++bid) {
        if (fn.blocks[bid].preds.size() < 2)
            continue;
        for (uint32_t pred : fn.blocks[bid].preds) {
            uint32_t runner = pred;
            while (runner != idom_[bid] && runner != UINT32_MAX) {
                df_[runner].insert(bid);
                runner = idom_[runner];
            }
        }
    }
}
vector<uint32_t> SsaBuilder::dom_children(uint32_t b) const {
    vector<uint32_t> ch;
    for (uint32_t i = 0; i < static_cast<uint32_t>(idom_.size()); ++i)
        if (idom_[i] == b && i != b)
            ch.push_back(i);
    return ch;
}
void SsaBuilder::insert_phis(const Function& fn, SsaFunction& ssa) {
    uint32_t n = static_cast<uint32_t>(fn.blocks.size());
    for (uint8_t ri = 0; ri < static_cast<uint8_t>(Reg::COUNT); ++ri) {
        Reg r = static_cast<Reg>(ri);
        queue<uint32_t> wl;
        set<uint32_t>   has_def;
        for (uint32_t bid = 0; bid < n; ++bid)
            for (auto& ins : fn.blocks[bid].instrs)
                for (Reg d : ins.defs)
                    if (d == r && !has_def.count(bid)) {
                        has_def.insert(bid); wl.push(bid); break;
                    }
        set<uint32_t> phi_placed;
        while (!wl.empty()) {
            uint32_t b = wl.front(); wl.pop();
            for (uint32_t y : df_[b]) {
                if (phi_placed.count(y))
                    continue;
                if (!fn.blocks[y].live_in.count(r))
                    continue;
                phi_placed.insert(y);
                PhiNode phi;
                phi.variable = r;
                phi.dest     = { r, 0 };
                for (uint32_t pred : fn.blocks[y].preds) {
                    phi.pred_blocks.push_back(pred);
                    phi.operands.push_back({ r, 0 });
                }
                phi_map_[y][ri] = move(phi);
                if (!has_def.count(y)) { has_def.insert(y); wl.push(y); }
            }
        }
    }
}
uint32_t SsaBuilder::push_new_def(Reg r, SsaFunction& ssa,
                                   array<vector<uint32_t>, kRegCount>& stacks,
                                   array<uint32_t, kRegCount>& counters) {
    size_t   ri = static_cast<size_t>(r);
    uint32_t v  = ++counters[ri];
    stacks[ri].push_back(v);
    if (v > ssa.max_version[ri])
        ssa.max_version[ri] = v;
    ssa.all_defs.push_back({ r, v });
    return v;
}
void SsaBuilder::rename_iterative(const Function& fn, SsaFunction& ssa) {
    if (fn.blocks.empty())
        return;
    uint32_t n = static_cast<uint32_t>(fn.blocks.size());
    vector<vector<uint32_t>> dtree(n);
    for (uint32_t i = 0; i < n; ++i)
        if (idom_[i] != UINT32_MAX && idom_[i] != i)
            dtree[idom_[i]].push_back(i);
    array<vector<uint32_t>, kRegCount> stacks;
    array<uint32_t, kRegCount>              counters;
    counters.fill(0);
    for (size_t ri = 0; ri < kRegCount; ++ri) stacks[ri].push_back(0);
    auto cur_ver = [&](Reg r) -> uint32_t {
        auto& s = stacks[static_cast<size_t>(r)];
        return s.empty() ? 0 : s.back();
    };
    auto process_block = [&](uint32_t bid) -> array<int, kRegCount> {
        auto& bb    = fn.blocks[bid];
        auto& ssabb = ssa.blocks[bid];
        array<int, kRegCount> pushes{};
        pushes.fill(0);
        auto push_def = [&](Reg r) -> uint32_t {
            uint32_t v = push_new_def(r, ssa, stacks, counters);
            pushes[static_cast<size_t>(r)]++;
            return v;
        };
        ssabb.phis.clear();
        if (auto it = phi_map_.find(bid); it != phi_map_.end()) {
            for (auto& [ri, proto] : it->second) {
                PhiNode phi      = proto;
                phi.dest.version = push_def(phi.variable);
                ssabb.phis.push_back(move(phi));
            }
        }
        ssabb.insns.resize(bb.instrs.size());
        for (size_t i = 0; i < bb.instrs.size(); ++i) {
            auto& ins   = bb.instrs[i];
            auto& si    = ssabb.insns[i];
            si.original = &ins;
            si.ssa_uses.clear();
            for (Reg r : ins.uses) {
                if (r == Reg::INVALID)
                    continue;
                si.ssa_uses.push_back({ r, cur_ver(r) });
            }
            si.ssa_defs.clear();
            for (Reg r : ins.defs) {
                if (r == Reg::INVALID)
                    continue;
                si.ssa_defs.push_back({ r, push_def(r) });
            }
        }
        for (uint32_t succ_id : bb.succs) {
            if (auto it = phi_map_.find(succ_id); it != phi_map_.end()) {
                for (auto& [ri, proto] : it->second) {
                    (void)proto;
                    for (auto& phi : ssa.blocks[succ_id].phis) {
                        if (static_cast<uint8_t>(phi.variable) != ri)
                            continue;
                        for (size_t slot = 0; slot < phi.pred_blocks.size(); ++slot)
                            if (phi.pred_blocks[slot] == bid)
                                phi.operands[slot] = { phi.variable, cur_ver(phi.variable) };
                    }
                }
            }
        }
        return pushes;
    };
    struct WorkItem {
        uint32_t bid;
        array<int, kRegCount> pushes;
        size_t   next_child;
    };
    vector<WorkItem> wstk;
    wstk.reserve(256);
    {
        auto pushes = process_block(fn.entry_block);
        wstk.push_back({ fn.entry_block, pushes, 0 });
    }
    while (!wstk.empty()) {
        auto& top = wstk.back();
        if (top.next_child < dtree[top.bid].size()) {
            uint32_t child = dtree[top.bid][top.next_child++];
            auto pushes    = process_block(child);
            wstk.push_back({ child, pushes, 0 });
        } else {
            for (size_t ri = 0; ri < kRegCount; ++ri)
                for (int k = 0; k < top.pushes[ri]; ++k)
                    if (!stacks[ri].empty())
                        stacks[ri].pop_back();
            wstk.pop_back();
        }
    }
}
void SsaFunction::dump() const {
    if (skipped) {
        println("=== SSA: %s  " MSG_SKIPPED " — too many blocks] ===",
                    original ? original->name.c_str() : "<null>");
        return;
    }
    println("=== SSA: %s ===",
                original ? original->name.c_str() : "<null>");
    for (auto& sb : blocks) {
        println("  BB#%u:", sb.id);
        for (auto& phi : sb.phis) {
            printf("    %s = phi(", phi.dest.str().c_str());
            for (size_t i = 0; i < phi.operands.size(); ++i)
                printf("%s[BB#%u]%s",
                    phi.operands[i].str().c_str(), phi.pred_blocks[i],
                    i+1<phi.operands.size()?", ":"");
            println(")");
        }
        for (auto& si : sb.insns) {
            if (!si.original)
                continue;
            if (!si.ssa_defs.empty()) {
                printf("    [");
                for (size_t i = 0; i < si.ssa_defs.size(); ++i)
                    printf("%s%s", si.ssa_defs[i].str().c_str(),
                                i+1<si.ssa_defs.size()?",":"");
                printf("] = ");
            } else {
                printf("             ");
            }
            printf("ins @%016llX", (unsigned long long)si.original->va);
            if (!si.ssa_uses.empty()) {
                printf("  uses(");
                for (size_t i = 0; i < si.ssa_uses.size(); ++i)
                    printf("%s%s", si.ssa_uses[i].str().c_str(),
                                i+1<si.ssa_uses.size()?",":"");
                printf(")");
            }
            println("");
        }
    }
    size_t total_phis = 0;
    for (auto& sb : blocks) total_phis += sb.phis.size();
    println("  " MSG_SSA " blocks=%zu  phis=%zu  defs=%zu",
                blocks.size(), total_phis, all_defs.size());
}
}