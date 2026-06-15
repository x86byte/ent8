#include "ent8_pe.hpp"
#include "ent8_cfg.hpp"
#include "ent8_ssa.hpp"
#include "ent8_callgraph.hpp"
#include "ent8_callsites.hpp"
#include "ent8_constants.hpp"
#include "ent8_loops.hpp"
#include "ent8_memmap.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <chrono>
#include <string>
#include <vector>
#include <numeric>
#include <algorithm>
using namespace ent8;
struct Options {
    std::string pe_path;
    bool headers    = false;
    bool sections   = false;
    bool exports    = false;
    bool imports    = false;
    bool pdata      = false;
    bool dump_cfg   = false;
    bool dump_ssa   = false;
    bool dump_cg    = false;
    bool dump_loops = false;
    bool dump_consts= false;
    bool dump_memmap= false;
    uint32_t func_rva  = 0;
    size_t   max_funcs = SIZE_MAX;
};
static void print_help(const char* prog) {
    std::printf(
        "Usage: %s <pe_file> [options]\n\n"
        "  --headers        Print PE headers\n"
        "  --sections       Print section table\n"
        "  --exports        Print export directory\n"
        "  --imports        Print import directory\n"
        "  --pdata          Print exception directory\n"
        "  --cfg            Print CFG disassembly\n"
        "  --ssa            Print SSA form\n"
        "  --callgraph      Print inter-procedural call graph\n"
        "  --loops          Print loop analysis\n"
        "  --constants      Print constant candidates\n"
        "  --memmap         Print global memory access map\n"
        "  --func <hex_rva> Analyse single function\n"
        "  --max-funcs <n>  Limit to first N functions\n"
        "  --help           This message\n",
        prog);
}
static Options parse_args(int argc, char* argv[]) {
    Options o;
    if (argc < 2) { print_help(argv[0]); std::exit(1); }
    o.pe_path = argv[1];
    if (o.pe_path == "--help" || o.pe_path == "-h") { print_help(argv[0]); std::exit(0); }
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if      (a == "--headers")    o.headers     = true;
        else if (a == "--sections")   o.sections    = true;
        else if (a == "--exports")    o.exports     = true;
        else if (a == "--imports")    o.imports     = true;
        else if (a == "--pdata")      o.pdata       = true;
        else if (a == "--cfg")        o.dump_cfg    = true;
        else if (a == "--ssa")        o.dump_ssa    = true;
        else if (a == "--callgraph")  o.dump_cg     = true;
        else if (a == "--loops")      o.dump_loops  = true;
        else if (a == "--constants")  o.dump_consts = true;
        else if (a == "--memmap")     o.dump_memmap = true;
        else if ((a == "--func" || a == "--func-rva") && i+1 < argc)
            o.func_rva = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 16));
        else if (a == "--max-funcs" && i+1 < argc)
            o.max_funcs = static_cast<size_t>(std::strtoul(argv[++i], nullptr, 10));
        else if (a == "--help" || a == "-h") { print_help(argv[0]); std::exit(0); }
        else std::fprintf(stderr, "Warning: unknown option '%s'\n", argv[i]);
    }
    return o;
}
struct Timer {
    using Clock = std::chrono::high_resolution_clock;
    Clock::time_point t0 = Clock::now();
    double ms() const {
        return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
    }
    void reset() { t0 = Clock::now(); }
};
int main(int argc, char* argv[]) {
    auto opts = parse_args(argc, argv);
    std::printf("Loading: %s\n", opts.pe_path.c_str());
    std::unique_ptr<PeImage> pe;
    {
        Timer t;
        try { pe = PeImage::from_file(opts.pe_path); }
        catch (const std::exception& ex) {
            std::fprintf(stderr, "ERROR: %s\n", ex.what());
            return 1;
        }
        std::printf("  Loaded %.1f KB in %.2f ms\n",
                    pe->raw_size() / 1024.0, t.ms());
    }
    if (opts.headers)  pe->dump_headers();
    if (opts.sections) pe->dump_sections();
    if (opts.exports)  pe->dump_exports();
    if (opts.imports)  pe->dump_imports();
    if (opts.pdata)    pe->dump_pdata();
    std::printf("\nImage summary:\n");
    std::printf("  ImageBase:    0x%016llX\n", (unsigned long long)pe->image_base());
    std::printf("  EntryPoint:   RVA 0x%08X\n",  pe->entry_point());
    std::printf("  Sections:     %zu\n",           pe->sections().size());
    std::printf("  Exports:      %zu\n",           pe->exports().size());
    std::printf("  Imports:      %zu\n",           pe->imports().size());
    std::printf("  .pdata funcs: %zu\n",           pe->pdata().size());
    CfgBuilder cfg_builder(*pe);
    SsaBuilder ssa_builder;
    if (opts.func_rva != 0) {
        std::printf("\n--- Single function: RVA 0x%08X ---\n", opts.func_rva);
        RVA end_rva = 0;
        for (auto& pd : pe->pdata())
            if (pd.begin_rva == opts.func_rva) { end_rva = pd.end_rva; break; }
        Timer t;
        auto fn = cfg_builder.build(opts.func_rva, end_rva);
        std::printf("CFG: %.3f ms  blocks=%zu  instrs=%zu  name=%s\n",
                    t.ms(), fn->blocks.size(), fn->total_instructions(),
                    fn->name.c_str());
        if (opts.dump_cfg)
            fn->dump(cfg_builder.decoder(), cfg_builder.formatter(), true);
        t.reset();
        auto ssa = ssa_builder.build(*fn);
        size_t np = 0;
        for (auto& sb : ssa->blocks) np += sb.phis.size();
        std::printf("SSA: %.3f ms  phis=%zu  defs=%zu%s\n",
                    t.ms(), np, ssa->all_defs.size(),
                    ssa->skipped ? "  [SKIPPED]" : "");
        if (opts.dump_ssa) ssa->dump();
        if (opts.dump_loops) {
            auto loops = LoopAnalyzer::analyze(*fn, *ssa);
            LoopAnalyzer::dump(loops, fn->name);
        }
        if (opts.dump_consts) {
            auto cands = ConstantFinder::find(*fn, *ssa,
                                              pe->image_base(), pe->size_of_image());
            ConstantFinder::dump(cands, fn->name);
        }
        return 0;
    }
    std::printf("\n--- Full binary analysis ---\n");
    Timer t_total;
    Timer t;
    auto functions = cfg_builder.build_all(false);
    std::printf("CFG:       %zu functions  %.2f ms\n", functions.size(), t.ms());
    size_t limit = std::min(functions.size(), opts.max_funcs);
    t.reset();
    std::vector<std::unique_ptr<SsaFunction>> ssas;
    ssas.reserve(limit);
    size_t total_blocks=0, total_instrs=0, total_phis=0, total_defs=0;
    size_t funcs_w_loops=0, funcs_skipped=0, funcs_toobig=0;
    for (size_t fi = 0; fi < limit; ++fi) {
        auto& fn = *functions[fi];
        if (fn.too_large) {
            ++funcs_toobig;
            ssas.push_back(std::make_unique<SsaFunction>());
            continue;
        }
        total_blocks += fn.blocks.size();
        total_instrs += fn.total_instructions();
        for (auto& bb : fn.blocks)
            for (uint32_t s : bb.succs)
                if (s <= bb.id) { ++funcs_w_loops; break; }
        if (opts.dump_cfg)
            fn.dump(cfg_builder.decoder(), cfg_builder.formatter(), true);
        auto ssa = ssa_builder.build(fn);
        if (ssa->skipped) ++funcs_skipped;
        else {
            for (auto& sb : ssa->blocks) total_phis += sb.phis.size();
            total_defs += ssa->all_defs.size();
        }
        if (opts.dump_ssa) ssa->dump();
        ssas.push_back(std::move(ssa));
    }
    std::printf("SSA:       %.2f ms\n", t.ms());
    t.reset();
    auto cg = CallGraph::build(functions, pe->image_base());
    size_t n_recursive = 0;
    for (auto& s : cg.sccs()) if (s.is_recursive()) ++n_recursive;
    std::printf("CallGraph: %zu nodes  %zu call-sites  %zu recursive SCCs  %.2f ms\n",
                cg.nodes().size(), cg.call_sites().size(), n_recursive, t.ms());
    if (opts.dump_cg) cg.dump();
    t.reset();
    auto cs_map = CallSiteAnalyzer::analyze_all(functions, ssas, cg);
    std::printf("CallSites: %zu analyzed  %.2f ms\n", cs_map.size(), t.ms());
    t.reset();
    size_t total_loops=0, total_indvars=0;
    for (size_t fi = 0; fi < limit && fi < ssas.size(); ++fi) {
        auto& fn = *functions[fi];
        if (fn.too_large || fn.blocks.empty()) continue;
        auto loops = LoopAnalyzer::analyze(fn, *ssas[fi]);
        total_loops  += loops.size();
        for (auto& lp : loops) total_indvars += lp.induction_vars.size();
        if (opts.dump_loops) LoopAnalyzer::dump(loops, fn.name);
    }
    std::printf("Loops:     %zu loops  %zu induction vars  %.2f ms\n",
                total_loops, total_indvars, t.ms());
    t.reset();
    auto const_map = ConstantFinder::find_all(functions, ssas,
                                               pe->image_base(), pe->size_of_image());
    size_t total_cands = 0;
    for (auto& [rva, cv] : const_map) total_cands += cv.size();
    std::printf("Constants: %zu candidates in %zu functions  %.2f ms\n",
                total_cands, const_map.size(), t.ms());
    if (opts.dump_consts)
        for (size_t fi = 0; fi < limit; ++fi) {
            auto it = const_map.find(functions[fi]->rva_start);
            if (it != const_map.end())
                ConstantFinder::dump(it->second, functions[fi]->name);
        }
    t.reset();
    auto memmap = GlobalMemMap::build(functions, ssas,
                                      pe->image_base(), pe->size_of_image());
    VA cap_hint = memmap.suggest_capsule_placement(
        pe->image_base(), pe->size_of_image(), 32 * 32);
    std::printf("MemMap:    %zu RIP-targets  capsule_hint=0x%016llX  %.2f ms\n",
                memmap.all_rip_targets().size(),
                (unsigned long long)cap_hint, t.ms());
    if (opts.dump_memmap) memmap.dump_top(15);
    std::printf("\n=== Statistics ===\n");
    std::printf("  Functions analysed:   %zu\n",   limit);
    std::printf("  CFG skipped (>32KB):  %zu\n",   funcs_toobig);
    std::printf("  SSA skipped (>2k bb): %zu\n",   funcs_skipped);
    std::printf("  Basic blocks:         %zu  (avg %.1f/fn)\n",
                total_blocks, limit ? (double)total_blocks/limit : 0.0);
    std::printf("  Instructions:         %zu  (avg %.1f/fn)\n",
                total_instrs, limit ? (double)total_instrs/limit : 0.0);
    std::printf("  Functions with loops: %zu  (%.1f%%)\n",
                funcs_w_loops, limit ? funcs_w_loops*100.0/limit : 0.0);
    std::printf("  Natural loops:        %zu\n",   total_loops);
    std::printf("  Induction variables:  %zu\n",   total_indvars);
    std::printf("  SSA phi nodes:        %zu\n",   total_phis);
    std::printf("  SSA definitions:      %zu\n",   total_defs);
    std::printf("  Capsule candidates:   %zu\n",   total_cands);
    std::printf("  Call sites:           %zu\n",   cs_map.size());
    std::printf("  Recursive SCCs:       %zu\n",   n_recursive);
    std::printf("  Total wall time:      %.2f ms\n", t_total.ms());
    std::vector<size_t> idx(limit);
    std::iota(idx.begin(), idx.end(), 0);
    std::partial_sort(idx.begin(), idx.begin() + std::min(limit, size_t(5)), idx.end(),
        [&](size_t a, size_t b){
            return functions[a]->total_instructions() > functions[b]->total_instructions();
        });
    std::printf("\nTop 5 largest functions:\n");
    for (size_t k = 0; k < std::min(limit, size_t(5)); ++k) {
        auto& fn = *functions[idx[k]];
        size_t nc = 0;
        if (auto* nd = cg.node(fn.rva_start)) nc = nd->callees.size();
        auto it = const_map.find(fn.rva_start);
        size_t nconst = it != const_map.end() ? it->second.size() : 0;
        std::printf("  %-38s  RVA=%08X  blocks=%4zu  instrs=%5zu"
                    "  callees=%zu  consts=%zu\n",
                    fn.name.c_str(), fn.rva_start,
                    fn.blocks.size(), fn.total_instructions(),
                    nc, nconst);
    }
    return 0;
}
