#include "callgraph.hpp"
#include "../Utils/ent8_Macros.hpp"
#include <algorithm>
#include <queue>
#include <cstdio>
#include <cassert>
using namespace std;
namespace ent8 {
CallGraph CallGraph::build(const vector<unique_ptr<Function>>& funcs,
                           VA image_base) {
    CallGraph cg;
    for (auto& fn : funcs) {
        if (!fn)
            continue;
        CallNode nd;
        nd.rva  = fn->rva_start;
        nd.name = fn->name;
        cg.nodes_.emplace(fn->rva_start, move(nd));
    }
    cg.build_edges(funcs, image_base);
    cg.compute_sccs();
    cg.compute_topo();
    sort(cg.all_sites_.begin(), cg.all_sites_.end(),
              [](const CallSite& a, const CallSite& b){ return a.call_va < b.call_va; });
    return cg;
}
void CallGraph::build_edges(const vector<unique_ptr<Function>>& funcs,
                             VA image_base) {
    for (auto& fn : funcs) {
        if (!fn || fn->too_large)
            continue;
        RVA caller_rva = fn->rva_start;
        for (auto& bb : fn->blocks) {
            for (auto& ins : bb.instrs) {
                if (!ins.is_call())
                    continue;
                CallSite cs;
                cs.call_va    = ins.va;
                cs.caller_rva = caller_rva;
                cs.is_direct  = !ins.targets.empty();
                if (cs.is_direct) {
                    VA callee_va = ins.targets[0];
                    if (callee_va >= image_base) {
                        cs.callee_rva = static_cast<RVA>(callee_va - image_base);
                    }
                }
                if (cs.callee_rva && nodes_.count(cs.callee_rva)) {
                    auto& caller_node = nodes_.at(caller_rva);
                    if (find(caller_node.callees.begin(),
                                  caller_node.callees.end(),
                                  cs.callee_rva) == caller_node.callees.end())
                        caller_node.callees.push_back(cs.callee_rva);
                    auto& callee_node = nodes_.at(cs.callee_rva);
                    if (find(callee_node.callers.begin(),
                                  callee_node.callers.end(),
                                  caller_rva) == callee_node.callers.end())
                        callee_node.callers.push_back(caller_rva);
                }
                nodes_.at(caller_rva).call_sites.push_back(cs);
                all_sites_.push_back(cs);
            }
        }
    }
}
bool CallGraph::cg_has(RVA rva) const {
    return nodes_.count(rva) != 0;
}
void CallGraph::compute_sccs() {
    int32_t index_counter = 0;
    unordered_map<RVA,int32_t> index_map, lowlink_map;
    unordered_map<RVA,bool>    on_stack_map;
    vector<RVA>                stk;
    vector<RVA> all_rvas;
    all_rvas.reserve(nodes_.size());
    for (auto& [rva, _] : nodes_) all_rvas.push_back(rva);
    for (RVA r : all_rvas) {
        if (!index_map.count(r))
            tarjan_dfs(r, index_counter, index_map, lowlink_map, on_stack_map, stk);
    }
}
void CallGraph::tarjan_dfs(RVA start, int32_t& cnt,
                            unordered_map<RVA,int32_t>& index,
                            unordered_map<RVA,int32_t>& lowlink,
                            unordered_map<RVA,bool>&    on_stack,
                            vector<RVA>&                stk) {
    struct Frame {
        RVA    v;
        size_t ci;
    };
    vector<Frame> work;
    work.push_back({start, 0});
    index[start]    = cnt;
    lowlink[start]  = cnt++;
    on_stack[start] = true;
    stk.push_back(start);
    while (!work.empty()) {
        auto& [v, ci] = work.back();
        auto& nd = nodes_.at(v);
        if (ci < nd.callees.size()) {
            RVA w = nd.callees[ci++];
            if (!nodes_.count(w))
                continue;
            if (!index.count(w)) {
                index[w]    = cnt;
                lowlink[w]  = cnt++;
                on_stack[w] = true;
                stk.push_back(w);
                work.push_back({w, 0});
            } else if (on_stack.count(w) && on_stack[w]) {
                lowlink[v] = min(lowlink[v], index[w]);
            }
        } else {
            work.pop_back();
            if (!work.empty()) {
                RVA parent = work.back().v;
                lowlink[parent] = min(lowlink[parent], lowlink[v]);
            }
            if (lowlink[v] == index[v]) {
                SccGroup sg;
                sg.id = static_cast<int32_t>(sccs_.size());
                while (true) {
                    RVA w = stk.back(); stk.pop_back();
                    on_stack[w] = false;
                    nodes_.at(w).scc_id = sg.id;
                    nodes_.at(w).in_scc = true;
                    sg.members.push_back(w);
                    if (w == v)
                        break;
                }
                bool self_loop = false;
                if (sg.members.size() == 1) {
                    auto& nv = nodes_.at(sg.members[0]);
                    for (RVA c : nv.callees) if (c == sg.members[0]) self_loop = true;
                }
                for (RVA m : sg.members)
                    nodes_.at(m).in_scc = (sg.members.size() > 1 || self_loop);
                sccs_.push_back(move(sg));
            }
        }
    }
}
void CallGraph::compute_topo() {
    size_t nscc = sccs_.size();
    vector<int>                   in_deg(nscc, 0);
    vector<unordered_set<int32_t>> scc_edges(nscc);
    for (auto& [rva, nd] : nodes_) {
        for (RVA callee_rva : nd.callees) {
            auto it = nodes_.find(callee_rva);
            if (it == nodes_.end())
                continue;
            int32_t from = nd.scc_id;
            int32_t to   = it->second.scc_id;
            if (from != to && !scc_edges[from].count(to)) {
                scc_edges[from].insert(to);
                ++in_deg[to];
            }
        }
    }
    queue<int32_t> q;
    for (int32_t i = 0; i < (int32_t)nscc; ++i)
        if (in_deg[i] == 0)
            q.push(i);
    vector<int32_t> scc_order;
    scc_order.reserve(nscc);
    while (!q.empty()) {
        int32_t cur = q.front(); q.pop();
        scc_order.push_back(cur);
        for (int32_t nxt : scc_edges[cur])
            if (--in_deg[nxt] == 0)
                q.push(nxt);
    }
    for (int32_t i = 0; i < (int32_t)nscc; ++i)
        if (find(scc_order.begin(), scc_order.end(), i) == scc_order.end())
            scc_order.push_back(i);
    topo_.reserve(nodes_.size());
    for (int32_t sid : scc_order)
        for (RVA r : sccs_[sid].members)
            topo_.push_back(r);
}
const CallNode* CallGraph::node(RVA rva) const {
    auto it = nodes_.find(rva);
    return it != nodes_.end() ? &it->second : nullptr;
}
CallNode* CallGraph::node(RVA rva) {
    auto it = nodes_.find(rva);
    return it != nodes_.end() ? &it->second : nullptr;
}
void CallGraph::dump() const {
    println("=== CALL GRAPH (%zu functions, %zu SCCs, %zu call sites) ===",
                nodes_.size(), sccs_.size(), all_sites_.size());
    for (auto& sg : sccs_) {
        if (!sg.is_recursive())
            continue;
        printf("  SCC#%d (recursive, %zu members):", sg.id, sg.members.size());
        for (RVA r : sg.members) {
            auto it = nodes_.find(r);
            printf(" %s", it != nodes_.end() ? it->second.name.c_str() : "?");
        }
        println("");
    }
    println("\n  Topological order (root → leaf):");
    size_t show = min(topo_.size(), size_t(20));
    for (size_t i = 0; i < show; ++i) {
        auto it = nodes_.find(topo_[i]);
        if (it == nodes_.end())
            continue;
        println("    [%3zu] %s  (%zu callees, %zu callers)",
                    i, it->second.name.c_str(),
                    it->second.callees.size(), it->second.callers.size());
    }
    if (topo_.size() > show)
        println("    ... and %zu more", topo_.size() - show);
}
}