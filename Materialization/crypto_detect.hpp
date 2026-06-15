#pragma once
#include "ssa_form.hpp"
namespace ent8 {
enum class ConstClass : uint8_t {
    ADDRESS,
    CRYPTO,
    ARITHMETIC,
    SMALL,
    UNKNOWN
};
inline const char* const_class_name(ConstClass c) {
    switch (c) {
        case ConstClass::ADDRESS:    return "ADDRESS";
        case ConstClass::CRYPTO:     return "CRYPTO";
        case ConstClass::ARITHMETIC: return "ARITHMETIC";
        case ConstClass::SMALL:      return "SMALL";
        default:                     return "UNKNOWN";
    }
}
struct ConstantCandidate {
    VA        def_va    = 0;
    uint64_t  value     = 0;
    SsaVal    ssa_def   = {};
    ConstClass cls      = ConstClass::UNKNOWN;
    int       priority  = 0;
    uint8_t   bit_width = 64;
};
class ConstantFinder {
public:
    static std::vector<ConstantCandidate>
        find(const Function& fn, const SsaFunction& ssa,
             VA image_base, uint32_t image_size);
    static std::unordered_map<RVA, std::vector<ConstantCandidate>>
        find_all(const std::vector<std::unique_ptr<Function>>& funcs,
                 const std::vector<std::unique_ptr<SsaFunction>>& ssas,
                 VA image_base, uint32_t image_size);
    static void dump(const std::vector<ConstantCandidate>& cands,
                     const std::string& func_name);
private:
    static ConstClass classify(uint64_t val, ZydisMnemonic mnemonic,
                                VA image_base, uint32_t image_size);
    static int score(ConstClass cls, uint64_t val);
    static bool is_crypto_constant(uint64_t val);
};
}
