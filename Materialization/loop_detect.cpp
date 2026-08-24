#include "loop_detect.hpp"
#include "../Utils/ent8_Macros.hpp"
#include <algorithm>
#include <cstdio>
#include <numeric>
#include <queue>
using namespace std;
namespace ent8 {
vector<uint32_t> LoopAnalyzer::compute_idom(const Function& fn) {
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
                rpo.push_back(b); stk.pop_back();
            }
        }
        for (uint32_t i = 0; i < n; ++i) if (!vis[i]) rpo.push_back(i);
        reverse(rpo.begin(), rpo.end());
    }
    vector<uint32_t> rpo_num(n, n);
    for (uint32_t i = 0; i < (uint32_t)rpo.size(); ++i) rpo_num[rpo[i]] = i;
    vector<uint32_t> idom_rpo(n, UINT32_MAX);
    idom_rpo[rpo_num[entry]] = rpo_num[entry];
    auto intersect = [&](uint32_t b1, uint32_t b2) -> uint32_t {
        while (b1 != b2) {
            while (b1 > b2) { if (idom_rpo[b1]==UINT32_MAX) return UINT32_MAX; b1 = idom_rpo[b1]; }
            while (b2 > b1) { if (idom_rpo[b2]==UINT32_MAX) return UINT32_MAX; b2 = idom_rpo[b2]; }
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
                new_idom = (new_idom == UINT32_MAX) ? p : intersect(new_idom, p);
            }
            if (new_idom == UINT32_MAX)
                new_idom = rpo_num[entry];
            if (idom_rpo[i] != new_idom) { idom_rpo[i] = new_idom; changed = true; }
        }
    }
    vector<uint32_t> idom(n, UINT32_MAX);
    for (uint32_t i = 0; i < (uint32_t)rpo.size(); ++i) {
        uint32_t b  = rpo[i];
        uint32_t id = idom_rpo[i];
        idom[b] = (b == entry || id == UINT32_MAX) ? UINT32_MAX
                  : ((id < (uint32_t)rpo.size()) ? rpo[id] : UINT32_MAX);
    }
    return idom;
}
static bool dominates(uint32_t dominator, uint32_t node,
                      const vector<uint32_t>& idom) {
    if (dominator == node)
        return true;
    uint32_t cur = node;
    while (cur != UINT32_MAX) {
        cur = idom[cur];
        if (cur == dominator)
            return true;
    }
    return false;
}
vector<uint32_t> LoopAnalyzer::collect_body(const Function& fn,
                                                   uint32_t header,
                                                   uint32_t tail) {
    vector<uint32_t> body = {header};
    unordered_set<uint32_t> in_body = {header};
    queue<uint32_t> wl;
    if (tail != header) { wl.push(tail); in_body.insert(tail); body.push_back(tail); }
    while (!wl.empty()) {
        uint32_t cur = wl.front(); wl.pop();
        if (cur >= fn.blocks.size())
            continue;
        for (uint32_t pred : fn.blocks[cur].preds) {
            if (!in_body.count(pred)) {
                in_body.insert(pred);
                body.push_back(pred);
                if (pred != header)
                    wl.push(pred);
            }
        }
    }
    return body;
}
vector<NaturalLoop> LoopAnalyzer::find_loops(const Function& fn) {
    if (fn.blocks.empty()) return {};
    auto idom = compute_idom(fn);
    vector<NaturalLoop> loops;
    for (uint32_t bid = 0; bid < (uint32_t)fn.blocks.size(); ++bid) {
        for (uint32_t succ : fn.blocks[bid].succs) {
            if (dominates(succ, bid, idom)) {
                BackEdge be { bid, succ };
                NaturalLoop* existing = nullptr;
                for (auto& lp : loops)
                    if (lp.header == succ) { existing = &lp; break; }
                if (existing) {
                    existing->back_edges.push_back(be);
                    auto extra = collect_body(fn, succ, bid);
                    for (uint32_t b : extra)
                        if (!existing->contains(b))
                            existing->body.push_back(b);
                } else {
                    NaturalLoop lp;
                    lp.header = succ;
                    lp.back_edges.push_back(be);
                    lp.body = collect_body(fn, succ, bid);
                    loops.push_back(move(lp));
                }
            }
        }
    }
    for (auto& a : loops) {
        for (auto& b : loops) {
            if (&a == &b)
                continue;
            if (b.contains(a.header) && a.header != b.header)
                a.depth = max(a.depth, b.depth + 1);
        }
    }
    sort(loops.begin(), loops.end(),
              [](const NaturalLoop& a, const NaturalLoop& b){ return a.depth < b.depth; });
    return loops;
}
vector<InductionVar> LoopAnalyzer::find_induction_vars(
        const NaturalLoop& loop, const Function& fn, const SsaFunction& ssa) {
    vector<InductionVar> result;
    if (loop.header >= ssa.blocks.size())
        return result;
    auto& header_sb = ssa.blocks[loop.header];
    for (auto& phi : header_sb.phis) {
        if (phi.pred_blocks.size() != 2)
            continue;
        int back_slot = -1;
        for (size_t s = 0; s < phi.pred_blocks.size(); ++s) {
            if (loop.contains(phi.pred_blocks[s]) &&
                phi.pred_blocks[s] != loop.header)
                back_slot = (int)s;
        }
        if (back_slot < 0)
            continue;
        SsaVal loop_val = phi.operands[back_slot];
        bool found_step = false;
        int64_t step = 0;
        for (uint32_t bid : loop.body) {
            if (bid >= ssa.blocks.size())
                continue;
            for (auto& si : ssa.blocks[bid].insns) {
                bool defs_it = false;
                for (auto& def : si.ssa_defs)
                    if (def == loop_val) { defs_it = true; break; }
                if (!defs_it)
                    continue;
                if (!si.original)
                    continue;
                static thread_local ZydisDecoder tl_dec = [](){
                    ZydisDecoder d;
                    ZydisDecoderInit(&d, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
                    return d;
                }();
                static thread_local ZydisDecodedInstruction tl_ins;
                static thread_local ZydisDecodedOperand tl_ops[ZYDIS_MAX_OPERAND_COUNT];
                auto& ins = *si.original;
                if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(
                        &tl_dec, ins.bytes, ins.length, &tl_ins, tl_ops)))
                    continue;
                if (tl_ins.mnemonic == ZYDIS_MNEMONIC_ADD ||
                    tl_ins.mnemonic == ZYDIS_MNEMONIC_SUB) {
                    uint8_t nops = min(tl_ins.operand_count_visible,
                                           (uint8_t)ZYDIS_MAX_OPERAND_COUNT_VISIBLE);
                    for (uint8_t oi = 0; oi < nops; ++oi) {
                        if (tl_ops[oi].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                            !tl_ops[oi].imm.is_relative) {
                            step = tl_ops[oi].imm.is_signed
                                 ? tl_ops[oi].imm.value.s
                                 : (int64_t)tl_ops[oi].imm.value.u;
                            if (tl_ins.mnemonic == ZYDIS_MNEMONIC_SUB)
                                step = -step;
                            found_step = true;
                            break;
                        }
                    }
                }
                if (found_step)
                    break;
            }
            if (found_step)
                break;
        }
        InductionVar iv;
        iv.reg        = phi.variable;
        iv.phi_def    = phi.dest;
        iv.step_def   = loop_val;
        iv.step       = step;
        iv.is_simple  = found_step;
        result.push_back(iv);
    }
    return result;
}
vector<NaturalLoop>
LoopAnalyzer::analyze(const Function& fn, const SsaFunction& ssa) {
    auto loops = find_loops(fn);
    if (!ssa.skipped) {
        for (auto& lp : loops)
            lp.induction_vars = find_induction_vars(lp, fn, ssa);
    }
    return loops;
}
void LoopAnalyzer::dump(const vector<NaturalLoop>& loops,
                         const string& func_name) {
    if (loops.empty())
        return;
    println("  Loops in %s (%zu):", func_name.c_str(), loops.size());
    for (auto& lp : loops) {
        printf("    header=BB#%u  depth=%d  body=%zu blocks  back_edges=%zu",
                    lp.header, lp.depth, lp.body.size(), lp.back_edges.size());
        if (!lp.induction_vars.empty()) {
            printf("  induction_vars=%zu [", lp.induction_vars.size());
            for (auto& iv : lp.induction_vars) {
                if (iv.is_simple)
                    printf("%s+%lld ", RegName(iv.reg), (long long)iv.step);
                else
                    printf("%s(unknown) ", RegName(iv.reg));
            }
            printf("]");
        }
        println("");
    }
}
}