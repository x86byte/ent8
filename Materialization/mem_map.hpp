#pragma once
#include "ssa_form.hpp"
using namespace std;
namespace ent8 {
enum class MemAccess : uint8_t { Read, Write, ReadWrite };
struct MemRef {
    VA       insn_va    = 0;
    RVA      func_rva   = 0;
    Reg      base       = Reg::INVALID;
    Reg      index      = Reg::INVALID;
    uint8_t  scale      = 1;
    int64_t  disp       = 0;
    uint16_t size_bytes = 0;
    bool     is_rip_rel = false;
    VA       rip_target = 0;
    MemAccess  access   = MemAccess::Read;
    SsaVal   base_ssaval  = {};
    SsaVal   index_ssaval = {};
};
struct FuncMemProfile {
    RVA                  func_rva = 0;
    vector<MemRef>  refs;
    vector<VA>      rip_targets;
    struct Region { VA begin; VA end; };
    vector<Region>  global_regions;
};
class GlobalMemMap {
public:
    static GlobalMemMap build(
        const vector<unique_ptr<Function>>& funcs,
        const vector<unique_ptr<SsaFunction>>& ssas,
        VA image_base, uint32_t image_size);
    bool touches(VA va, size_t size) const;
    const vector<VA>& all_rip_targets() const { return all_rip_targets_; }
    const unordered_map<RVA, FuncMemProfile>& profiles() const { return profiles_; }
    const FuncMemProfile* profile(RVA rva) const;
    VA suggest_capsule_placement(VA image_base, uint32_t image_size,
                                  size_t size) const;
    void dump_top(size_t n = 10) const;
private:
    GlobalMemMap() = default;
    static void analyze_func(
        const Function& fn, const SsaFunction& ssa,
        VA image_base, uint32_t image_size,
        FuncMemProfile& out);
    static SsaVal ssa_val_before(const SsaBlock& sb, size_t insn_idx, Reg r);
    unordered_map<RVA, FuncMemProfile> profiles_;
    vector<VA>                          all_rip_targets_;
};
}
