#pragma once
#include "../Materialization/ent8_types.hpp"
#include "../Materialization/semantic_types.hpp"
#include "../PE/ent8_pe.hpp"
#include <Zydis/Zydis.h>
#include <set>
namespace ent8 {
Reg zydis_reg_to_ent8(ZydisRegister zr);
struct Instruction {
    VA      va      = 0;
    uint8_t bytes[15] = {};
    uint8_t length  = 0;
    ZydisMnemonic            mnemonic  = ZYDIS_MNEMONIC_INVALID;
    ZydisInstructionCategory category  = ZYDIS_CATEGORY_INVALID;
    uint8_t                  operand_count_visible = 0;
    std::vector<Reg> defs;
    std::vector<Reg> uses;
    std::vector<VA>  targets;
    bool is_call() const { return mnemonic == ZYDIS_MNEMONIC_CALL; }
    bool is_ret()  const { return mnemonic == ZYDIS_MNEMONIC_RET;  }
    bool is_jmp()  const { return category == ZYDIS_CATEGORY_UNCOND_BR; }
    bool is_jcc()  const { return category == ZYDIS_CATEGORY_COND_BR;   }
    bool is_terminator() const { return is_jmp() || is_ret(); }
    std::string to_string(const ZydisDecoder& dec,
                          const ZydisFormatter& fmt) const;
};
enum class BlockKind : uint8_t {
    Normal,
    ConditionalBranch,
    UnconditionalBranch,
    Call,
    IndirectBranch,
    Ret,
    Invalid,
};
struct BasicBlock {
    uint32_t id       = 0;
    VA       va_start = 0;
    VA       va_end   = 0;
    std::vector<Instruction> instrs;
    std::vector<uint32_t>    succs;
    std::vector<uint32_t>    preds;
    BlockKind                kind = BlockKind::Invalid;
    std::set<Reg> live_in;
    std::set<Reg> live_out;
    size_t size_bytes() const { return static_cast<size_t>(va_end - va_start); }
    bool   empty()      const { return instrs.empty(); }
};
struct Function {
    RVA         rva_start = 0;
    RVA         rva_end   = 0;
    VA          va_start  = 0;
    std::string name;
    std::vector<BasicBlock>    blocks;
    uint32_t                   entry_block = 0;
    const PdataEntry*          pdata_entry = nullptr;
    bool too_large = false;
    std::unordered_map<VA, uint32_t> va_to_block;
    uint32_t find_block(VA va) const {
        auto it = va_to_block.find(va);
        return it != va_to_block.end() ? it->second : UINT32_MAX;
    }
    size_t total_instructions() const {
        size_t n = 0;
        for (auto& b : blocks) n += b.instrs.size();
        return n;
    }
    void dump(const ZydisDecoder& dec,
              const ZydisFormatter& fmt,
              bool with_instrs = true) const;
};
class CfgBuilder {
public:
    explicit CfgBuilder(const PeImage& pe);
    std::unique_ptr<Function> build(RVA func_rva,
                                    RVA end_rva   = 0,
                                    size_t max_bytes = 512 * 1024) const;
    std::vector<std::unique_ptr<Function>> build_all(bool verbose = false) const;
    const ZydisDecoder&   decoder()   const { return dec_; }
    const ZydisFormatter& formatter() const { return fmt_; }
private:
    bool decode_one(const uint8_t* data, size_t total, size_t& offset,
                    VA base_va,
                    ZydisDecodedInstruction& ins_out,
                    ZydisDecodedOperand*     ops_out,
                    Instruction&             result) const;
    void compute_def_use(Instruction& ins,
                         const ZydisDecodedInstruction& raw,
                         const ZydisDecodedOperand*     ops) const;
    void build_cfg(Function& fn, std::vector<Instruction>& insns) const;
    std::optional<VA> resolve_branch_target(
        VA insn_va, size_t insn_len,
        const ZydisDecodedOperand* ops, uint8_t op_count) const;
    const PeImage& pe_;
    ZydisDecoder   dec_;
    ZydisFormatter fmt_;
    std::unordered_map<RVA, std::string> export_names_;
};
}
