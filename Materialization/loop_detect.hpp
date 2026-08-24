#pragma once
#include "ssa_form.hpp"
using namespace std;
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
    vector<uint32_t>     body;
    vector<BackEdge>     back_edges;
    vector<InductionVar> induction_vars;
    int depth = 0;
    bool contains(uint32_t bid) const {
        for (uint32_t b : body) if (b == bid) return true;
        return false;
    }
};
class LoopAnalyzer {
public:
    static vector<NaturalLoop>
        analyze(const Function& fn, const SsaFunction& ssa);
    static vector<NaturalLoop>
        find_loops(const Function& fn);
    static void dump(const vector<NaturalLoop>& loops,
                     const string& func_name);
private:
    static vector<uint32_t> compute_idom(const Function& fn);
    static vector<uint32_t> collect_body(const Function& fn,
                                               uint32_t header, uint32_t tail);
    static vector<InductionVar> find_induction_vars(
        const NaturalLoop& loop, const Function& fn, const SsaFunction& ssa);
};
}
