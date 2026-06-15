#pragma once
#include "../PE/pe_parser.hpp"
#include "../PE/win_defs.hpp"
#include <Zydis/Zydis.h>
#include <cstdarg>
#include <cstdio>
static inline void dbg_log(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
}
#include "../Utils/pdb_parser.hpp"
#include "../Materialization/semantic_bridge.hpp"
#include "../Instrumentation/bb_driver.hpp"
#include <map>
#include <set>
#include <string>
#include <algorithm>
#include <unordered_map>
#include <vector>
#include <asmjit/asmjit.h>
using namespace asmjit;
class obfuscator {
public:
    struct instruction_t {
        int inst_id = 0;
        int func_id = 0;
        bool is_first_instruction = false;
        std::vector<uint8_t> raw_bytes;
        uint64_t runtime_address = 0;
        uint64_t relocated_address = 0;
        ZydisDisassembledInstruction zyinstr = {};
        bool has_relative = false;
        bool isjmpcall = false;
        struct {
            int target_inst_id = -1;
            int target_func_id = -1;
            uint32_t offset = 0;
            uint32_t size = 0;
        } relative;
        uint64_t location_of_data = 0;
        void load_relative_info();
        void load(int funcid, std::vector<uint8_t> raw_data);
        void load(int funcid, ZydisDisassembledInstruction zyinstruction, uint64_t runtime_address);
        void reload();
        void print();
        void parse_reloc_field();
        bool operator==(const instruction_t& other) const {
            return inst_id == other.inst_id && func_id == other.func_id && 
                   runtime_address == other.runtime_address;
        }
    };
    struct function_t {
        int func_id = 0;
        std::string name;
        std::vector<instruction_t> instructions;
        std::map<int, uint64_t> inst_id_index;
        uint32_t offset = 0;
        uint32_t size = 0;
        function_t() = default;
        function_t(int func_id, std::string name, uint32_t offset, uint32_t size) 
            : func_id(func_id), name(name), offset(offset), size(size) {}
        bool ctfflattening = true;
        bool movobf = true;
        bool mutateobf = true;
        bool leaobf = true;
        bool antidisassembly = true;
        bool has_jumptables = false;
        bool is_virtualized = false;
    };
    struct va_record_t {
        int func_id;
        int instr_slot;
    };
    explicit obfuscator(PeFile* pe);
    void register_function_table(std::vector<pdbparser::sym_func> syms);
    void run(PIMAGE_SECTION_HEADER sec_code, PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_stub, bool patch_ep);
    uint32_t get_added_size();
    std::vector<instruction_t> disassemble_blob(void* fn, uint32_t len);
    std::vector<instruction_t> disassemble_blob(uint8_t* buf, uint32_t len);
    bool resolve_va_to_instr(uint64_t va, instruction_t** out_instr, function_t** out_func);
    bool query_instr_by_id(int fid, int iid, instruction_t* out);
    static int instruction_id;
    static int function_iterator;
    static std::unordered_map<ZydisRegister, x86::Gp> lookupmap;
private:
    PeFile* pe;
    std::vector<function_t> functions;
    std::map<uint64_t, va_record_t> va_map;
    std::map<int, FuncAnalysis> func_analyses;
    JitRuntime rt;
    CodeHolder code;
    x86::Assembler assm;
    uint32_t total_size_used = 0;
    void inject_entry_trampoline(PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_stub);
    void mark_dispatch_tables();
    bool index_reloc_refs();
    void assign_vmoffsets(PIMAGE_SECTION_HEADER sec);
    bool widen_short_branches(function_t* fn);
    bool fixup_all_branches();
    bool patch_vmcode(PIMAGE_SECTION_HEADER sec);
    void emit_trampolines(PIMAGE_SECTION_HEADER sec);
    void emit_textx_pdata(PIMAGE_SECTION_HEADER sec_code, PIMAGE_SECTION_HEADER sec_pdata);
    void run_semantic_scan();
    void remove_jumptables();
    bool analyze_functions();
    void relocate(PIMAGE_SECTION_HEADER sec);
    bool apply_relocations(PIMAGE_SECTION_HEADER sec);
    void compile(PIMAGE_SECTION_HEADER sec);
    void add_custom_entry(PIMAGE_SECTION_HEADER sec);
    bool flatten_control_flow(std::vector<function_t>::iterator& func_iter);
    bool obfuscate_iat_call(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool mangle_lea(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool mangle_ff(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool add_junk(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool mangle_mov(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool mangle_add(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool mangle_sub(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool mangle_push(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool mangle_pop(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool mangle_xor(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool mangle_and(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
     bool mangle_or(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
     bool mba_mutate_xor(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& ins);
     bool mba_mutate_and(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& ins);
     bool mba_mutate_or(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& ins);
     bool mba_mutate_add(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& ins);
     bool mba_mutate_sub(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& ins);
     bool inject_dead_code(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& instruction, const InstrInfo& ii);
    bool obfuscate_loop_instr(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& instruction, const InstrInfo& ii);
    bool insert_opaque_predicate(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& instruction, const InstrInfo& ii);
    bool insert_advanced_opaque(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& instruction, const InstrInfo& ii);
    bool insert_polynomial_opaque(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& instruction, const InstrInfo& ii);
    bool insert_xor_chain_opaque(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& instruction, const InstrInfo& ii);
    bool insert_division_opaque(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& instruction, const InstrInfo& ii);
    bool insert_rotate_opaque(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& instruction, const InstrInfo& ii);
    bool randomize_register_usage(std::vector<function_t>::iterator& func_iter, const FuncAnalysis* fa = nullptr);
    bool shuffle_basic_blocks(std::vector<function_t>::iterator& func_iter, const FuncAnalysis* fa = nullptr);
    bool interleave_instructions(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool inject_anti_debug(std::vector<function_t>::iterator& func_iter);
    bool inject_anti_debug(std::vector<function_t>::iterator& func_iter, const InstrInfo& info);
    void antidecompile_high_intensity(std::vector<function_t>::iterator& func, const FuncAnalysis* fa = nullptr);
    bool widen_cf_noise(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& instruction);
    bool splice_junk(std::vector<function_t>::iterator& func, std::vector<instruction_t>::iterator& instruction);
    bool transform_to_cmov(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool insert_fake_induction(std::vector<function_t>::iterator& func_iter, const InstrInfo& ii);
    bool scatter_gather_obfuscate(std::vector<instruction_t>::iterator& instr_iter);
    bool indirect_branch_obfuscate(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool obfuscate_immediate_constants(std::vector<instruction_t>::iterator& instr_iter);
    bool insert_spurious_seh(std::vector<function_t>::iterator& func_iter);
    bool compute_jump_target(std::vector<instruction_t>::iterator& instr_iter);
    bool bit_test_branch_transform(std::vector<instruction_t>::iterator& instr_iter);
    bool complex_arithmetic_transform(std::vector<instruction_t>::iterator& instr_iter);
    bool obfuscate_division(std::vector<instruction_t>::iterator& instr_iter);
    bool obfuscate_multiplication(std::vector<instruction_t>::iterator& instr_iter);
    bool obfuscate_shift(std::vector<instruction_t>::iterator& instr_iter);
    bool overlap_instructions(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool indirect_call_transform(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool inject_fake_control_dependence(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& ii);
    bool manipulate_register_pressure(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& ii);
    bool insert_memory_fence(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool inject_fake_dependency(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool insert_self_modify_pattern(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool polymorphic_instruction(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
     bool inject_fake_call_graph(std::vector<function_t>::iterator& func_iter);
     bool timing_obfuscation(std::vector<function_t>::iterator& func_iter, const InstrInfo& ii);
     bool defeat_rle(std::vector<function_t>::iterator& func_iter, const InstrInfo& ii);
     bool defeat_constant_propagation(std::vector<function_t>::iterator& func_iter);
     bool mangle_neg(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
     bool mangle_incdec(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool inject_code_integrity_check(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool insert_timing_check(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool insert_stack_canary(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool insert_control_flow_guard(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool insert_anti_patch_trap(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool insert_import_monitor(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool insert_data_corruption_trap(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool insert_dead_code_anti_analysis(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool insert_branch_predictor_poison(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool obfuscate_ff(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
    bool mangle_not(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter);
     FuncBlockView build_block_view(int func_id);
     bool inject_anti_sandbox(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
     bool inject_hardware_bp_detect(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
     bool inject_trace_check(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
     bool inject_control_flow_confusion(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
     bool inject_opaque_predicate(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
     bool inject_stack_pivot_detection(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool inject_instruction_skip_detection(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool inject_garbage_junk(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool inject_register_confusion(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool inject_fake_control_flow(std::vector<function_t>::iterator& func_iter, std::vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    struct string_entry_t {
        uint32_t rva;
        uint32_t length;
        uint8_t* original_data;
    };
    std::vector<string_entry_t> string_entries;
    bool obfuscate_strings(PIMAGE_SECTION_HEADER sec_stub);
    bool inject_string_decryption_stub(PIMAGE_SECTION_HEADER sec_stub);
    bool inject_string_decryption_stub_simple(PIMAGE_SECTION_HEADER sec_stub);
    uint64_t custom_decrypt(uint64_t data, uint64_t key);
     std::vector<instruction_t> from_jit(uint8_t* code, uint32_t size);
     bool find_instr_at(uint64_t addr, instruction_t** oi, function_t** of);
};
