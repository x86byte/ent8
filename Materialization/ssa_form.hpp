#pragma once
#include "cfg_builder.hpp"
#include <array>
namespace ent8 {
struct PhiNode {
    Reg    variable = Reg::INVALID;
    SsaVal dest     = {};
    std::vector<uint32_t> pred_blocks;
    std::vector<SsaVal>   operands;
};
struct SsaInstruction {
    const Instruction* original = nullptr;
    std::vector<SsaVal> ssa_defs;
    std::vector<SsaVal> ssa_uses;
    VA va() const { return original ? original->va : 0; }
};
struct SsaBlock {
    uint32_t id = 0;
    std::vector<PhiNode>        phis;
    std::vector<SsaInstruction> insns;
};
struct SsaFunction {
    const Function* original = nullptr;
    std::vector<SsaBlock>           blocks;
    std::array<uint32_t, kRegCount> max_version = {};
    std::vector<SsaVal>             all_defs;
    bool skipped = false;
    void dump() const;
};
class SsaBuilder {
public:
    SsaBuilder() = default;
    std::unique_ptr<SsaFunction> build(const Function& fn);
private:
    void compute_liveness(const Function& fn);
    void compute_dominators_cooper(const Function& fn);
    void compute_dom_frontier(const Function& fn);
    std::vector<uint32_t> dom_children(uint32_t b) const;
    void insert_phis(const Function& fn, SsaFunction& ssa);
    void rename_iterative(const Function& fn, SsaFunction& ssa);
    uint32_t push_new_def(Reg r, SsaFunction& ssa,
                          std::array<std::vector<uint32_t>, kRegCount>& stacks,
                          std::array<uint32_t, kRegCount>& counters);
    std::vector<uint32_t>           idom_;
    std::vector<std::set<uint32_t>> df_;
    std::unordered_map<uint32_t,
        std::unordered_map<uint8_t, PhiNode>> phi_map_;
};
}
