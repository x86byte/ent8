#pragma once
#include "ssa_form.hpp"
#include "callgraph.hpp"
namespace ent8 {
static constexpr Reg kArgRegs[4] = { Reg::RCX, Reg::RDX, Reg::R8, Reg::R9 };
static constexpr Reg kReturnReg  = Reg::RAX;
struct CallSiteAnalysis {
    CallSite  site;
    bool      arg_live[4]  = {};
    SsaVal    arg_ssaval[4] = {};
    uint32_t  block_id    = 0;
    size_t    insn_idx    = 0;
    bool      return_val_used = false;
    SsaVal    return_ssaval   = {};
    VA        first_use_va    = 0;
};
class CallSiteAnalyzer {
public:
    static std::vector<CallSiteAnalysis>
        analyze(const Function& fn, const SsaFunction& ssa,
                const CallGraph& cg);
    static std::unordered_map<VA, CallSiteAnalysis>
        analyze_all(const std::vector<std::unique_ptr<Function>>& funcs,
                    const std::vector<std::unique_ptr<SsaFunction>>& ssas,
                    const CallGraph& cg);
private:
    static SsaVal cur_ver_at(const SsaBlock& sb, size_t insn_idx, Reg r);
};
}
