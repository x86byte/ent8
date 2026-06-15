#pragma once
#include "ssa_form.hpp"
namespace ent8 {
struct BackEdge {
    uint32_t tail;
    uint32_t header;
};
struct InductionVar {
    Reg      reg      = Reg::INVALID;
    SsaVal   phi_def  = {};
    SsaVal   step_def = {};
    int64_t  step     = 0;
    bool     is_simple = false;
};
struct NaturalLoop {
    uint32_t                  header = 0;
    std::vector<uint32_t>     body;
    std::vector<BackEdge>     back_edges;
    std::vector<InductionVar> induction_vars;
    int depth = 0;
    bool contains(uint32_t bid) const {
        for (uint32_t b : body) if (b == bid) return true;
        return false;
    }
};
class LoopAnalyzer {
public:
    static std::vector<NaturalLoop>
        analyze(const Function& fn, const SsaFunction& ssa);
    static std::vector<NaturalLoop>
        find_loops(const Function& fn);
    static void dump(const std::vector<NaturalLoop>& loops,
                     const std::string& func_name);
private:
    static std::vector<uint32_t> compute_idom(const Function& fn);
    static std::vector<uint32_t> collect_body(const Function& fn,
                                               uint32_t header, uint32_t tail);
    static std::vector<InductionVar> find_induction_vars(
        const NaturalLoop& loop, const Function& fn, const SsaFunction& ssa);
};
}
