#pragma once
#include "cfg_builder.hpp"
#include <array>
using namespace std;
namespace ent8 {
struct PhiNode {
    Reg    variable = Reg::INVALID;
    SsaVal dest     = {};
    vector<uint32_t> pred_blocks;
    vector<SsaVal>   operands;
};
struct SsaInstruction {
    const Instruction* original = nullptr;
    vector<SsaVal> ssa_defs;
    vector<SsaVal> ssa_uses;
    VA va() const { return original ? original->va : 0; }
};
struct SsaBlock {
    uint32_t id = 0;
    vector<PhiNode>        phis;
    vector<SsaInstruction> insns;
};
struct SsaFunction {
    const Function* original = nullptr;
    vector<SsaBlock>           blocks;
    array<uint32_t, kRegCount> max_version = {};
    vector<SsaVal>             all_defs;
    bool skipped = false;
    void dump() const;
};
class SsaBuilder {
public:
    SsaBuilder() = default;
    unique_ptr<SsaFunction> build(const Function& fn);
private:
    void compute_liveness(const Function& fn);
    void compute_dominators_cooper(const Function& fn);
    void compute_dom_frontier(const Function& fn);
    vector<uint32_t> dom_children(uint32_t b) const;
    void insert_phis(const Function& fn, SsaFunction& ssa);
    void rename_iterative(const Function& fn, SsaFunction& ssa);
    uint32_t push_new_def(Reg r, SsaFunction& ssa,
                          array<vector<uint32_t>, kRegCount>& stacks,
                          array<uint32_t, kRegCount>& counters);
    vector<uint32_t>           idom_;
    vector<set<uint32_t>> df_;
    unordered_map<uint32_t,
        unordered_map<uint8_t, PhiNode>> phi_map_;
};
}
