#pragma once
#include "cfg_builder.hpp"
#include <unordered_set>
using namespace std;
namespace ent8 {
struct CallSite {
    VA       call_va    = 0;
    RVA      caller_rva = 0;
    RVA      callee_rva = 0;
    bool     is_direct  = false;
};
struct CallNode {
    RVA      rva         = 0;
    string name;
    vector<RVA>       callees;
    vector<RVA>       callers;
    vector<CallSite>  call_sites;
    int32_t  scc_id      = -1;
    bool     in_scc      = false;
};
struct SccGroup {
    int32_t           id = 0;
    vector<RVA>  members;
    bool              is_recursive() const { return members.size() > 1; }
};
class CallGraph {
public:
    static CallGraph build(const vector<unique_ptr<Function>>& funcs,
                           VA image_base);
    const CallNode* node(RVA rva) const;
          CallNode* node(RVA rva);
    const unordered_map<RVA, CallNode>& nodes() const { return nodes_; }
    const vector<RVA>& topo_order() const { return topo_; }
    const vector<SccGroup>& sccs() const { return sccs_; }
    const vector<CallSite>& call_sites() const { return all_sites_; }
    void dump() const;
private:
    CallGraph() = default;
    void build_edges(const vector<unique_ptr<Function>>& funcs,
                     VA image_base);
    void compute_sccs();
    void compute_topo();
    bool cg_has(RVA rva) const;
    void tarjan_dfs(RVA v, int32_t& index_counter,
                    unordered_map<RVA,int32_t>& index,
                    unordered_map<RVA,int32_t>& lowlink,
                    unordered_map<RVA,bool>&    on_stack,
                    vector<RVA>&                stk);
    unordered_map<RVA, CallNode> nodes_;
    vector<SccGroup>             sccs_;
    vector<RVA>                  topo_;
    vector<CallSite>             all_sites_;
};
}
