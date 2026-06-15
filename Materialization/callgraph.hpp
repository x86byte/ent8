#pragma once
#include "cfg_builder.hpp"
#include <unordered_set>
namespace ent8 {
struct CallSite {
    VA       call_va    = 0;
    RVA      caller_rva = 0;
    RVA      callee_rva = 0;
    bool     is_direct  = false;
};
struct CallNode {
    RVA      rva         = 0;
    std::string name;
    std::vector<RVA>       callees;
    std::vector<RVA>       callers;
    std::vector<CallSite>  call_sites;
    int32_t  scc_id      = -1;
    bool     in_scc      = false;
};
struct SccGroup {
    int32_t           id = 0;
    std::vector<RVA>  members;
    bool              is_recursive() const { return members.size() > 1; }
};
class CallGraph {
public:
    static CallGraph build(const std::vector<std::unique_ptr<Function>>& funcs,
                           VA image_base);
    const CallNode* node(RVA rva) const;
          CallNode* node(RVA rva);
    const std::unordered_map<RVA, CallNode>& nodes() const { return nodes_; }
    const std::vector<RVA>& topo_order() const { return topo_; }
    const std::vector<SccGroup>& sccs() const { return sccs_; }
    const std::vector<CallSite>& call_sites() const { return all_sites_; }
    void dump() const;
private:
    CallGraph() = default;
    void build_edges(const std::vector<std::unique_ptr<Function>>& funcs,
                     VA image_base);
    void compute_sccs();
    void compute_topo();
    bool cg_has(RVA rva) const;
    void tarjan_dfs(RVA v, int32_t& index_counter,
                    std::unordered_map<RVA,int32_t>& index,
                    std::unordered_map<RVA,int32_t>& lowlink,
                    std::unordered_map<RVA,bool>&    on_stack,
                    std::vector<RVA>&                stk);
    std::unordered_map<RVA, CallNode> nodes_;
    std::vector<SccGroup>             sccs_;
    std::vector<RVA>                  topo_;
    std::vector<CallSite>             all_sites_;
};
}
