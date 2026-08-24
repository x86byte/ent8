#include "cfg_builder.hpp"
#include <algorithm>
#include <queue>
#include <cstdio>
#include <cstring>
#include "../Utils/ent8_Macros.hpp"
using namespace std;
namespace ent8 {
Reg zydis_reg_to_ent8(ZydisRegister zr) {
    ZydisRegister p = ZydisRegisterGetLargestEnclosing(
                          ZYDIS_MACHINE_MODE_LONG_64, zr);
    switch (p) {
        case ZYDIS_REGISTER_RAX:    return Reg::RAX;
        case ZYDIS_REGISTER_RCX:    return Reg::RCX;
        case ZYDIS_REGISTER_RDX:    return Reg::RDX;
        case ZYDIS_REGISTER_RBX:    return Reg::RBX;
        case ZYDIS_REGISTER_RSP:    return Reg::RSP;
        case ZYDIS_REGISTER_RBP:    return Reg::RBP;
        case ZYDIS_REGISTER_RSI:    return Reg::RSI;
        case ZYDIS_REGISTER_RDI:    return Reg::RDI;
        case ZYDIS_REGISTER_R8:     return Reg::R8;
        case ZYDIS_REGISTER_R9:     return Reg::R9;
        case ZYDIS_REGISTER_R10:    return Reg::R10;
        case ZYDIS_REGISTER_R11:    return Reg::R11;
        case ZYDIS_REGISTER_R12:    return Reg::R12;
        case ZYDIS_REGISTER_R13:    return Reg::R13;
        case ZYDIS_REGISTER_R14:    return Reg::R14;
        case ZYDIS_REGISTER_R15:    return Reg::R15;
        case ZYDIS_REGISTER_RFLAGS: return Reg::RFLAGS;
        default:                    return Reg::INVALID;
    }
}
string Instruction::to_string(const ZydisDecoder& dec,
                                   const ZydisFormatter& fmt) const {
    if (!length)
        return "<empty>";
    auto ins = make_unique<ZydisDecodedInstruction>();
    auto ops = make_unique<ZydisDecodedOperand[]>(ZYDIS_MAX_OPERAND_COUNT);
    memset(ins.get(), 0, sizeof(*ins));
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(
            &dec, bytes, length, ins.get(), ops.get())))
        return "<decode error>";
    char buf[256] = {};
    ZydisFormatterFormatInstruction(
        &fmt, ins.get(), ops.get(), ins->operand_count_visible,
        buf, sizeof(buf), (ZyanU64)va, nullptr);
    return buf;
}
CfgBuilder::CfgBuilder(const PeImage& pe) : pe_(pe) {
    ZydisDecoderInit(&dec_, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatterInit(&fmt_, ZYDIS_FORMATTER_STYLE_INTEL);
    ZydisFormatterSetProperty(&fmt_, ZYDIS_FORMATTER_PROP_FORCE_SEGMENT,  ZYAN_FALSE);
    ZydisFormatterSetProperty(&fmt_, ZYDIS_FORMATTER_PROP_FORCE_SIZE,     ZYAN_FALSE);
    ZydisFormatterSetProperty(&fmt_,
        ZYDIS_FORMATTER_PROP_ADDR_PADDING_ABSOLUTE, ZYDIS_PADDING_DISABLED);
    for (auto& ex : pe_.exports())
        if (!ex.name.empty() && !ex.is_forwarded && ex.rva)
            export_names_[ex.rva] = ex.name;
}
optional<VA> CfgBuilder::resolve_branch_target(
        VA insn_va, size_t insn_len,
        const ZydisDecodedOperand* ops, uint8_t op_count) const {
    for (uint8_t i = 0; i < op_count; ++i) {
        const auto& op = ops[i];
        if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
            VA target = insn_va + insn_len
                        + static_cast<VA>(static_cast<int64_t>(op.imm.value.s));
            return target;
        }
    }
    return nullopt;
}
void CfgBuilder::compute_def_use(Instruction& ins,
                                  const ZydisDecodedInstruction& raw,
                                  const ZydisDecodedOperand*     ops) const {
    bool defs_arr[static_cast<size_t>(Reg::COUNT)] = {};
    bool uses_arr[static_cast<size_t>(Reg::COUNT)] = {};
    auto mark_def = [&](ZydisRegister zr) {
        Reg r = zydis_reg_to_ent8(zr);
        if (r != Reg::INVALID)
            defs_arr[static_cast<size_t>(r)] = true;
    };
    auto mark_use = [&](ZydisRegister zr) {
        Reg r = zydis_reg_to_ent8(zr);
        if (r != Reg::INVALID)
            uses_arr[static_cast<size_t>(r)] = true;
    };
    uint8_t nops = min<uint8_t>(raw.operand_count_visible,
                                     ZYDIS_MAX_OPERAND_COUNT_VISIBLE);
    for (uint8_t i = 0; i < nops; ++i) {
        const auto& op = ops[i];
        switch (op.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER:
            if (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ)
                mark_use(op.reg.value);
            if (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
                mark_def(op.reg.value);
            break;
        case ZYDIS_OPERAND_TYPE_MEMORY:
            if (op.mem.base  != ZYDIS_REGISTER_NONE)
                mark_use(op.mem.base);
            if (op.mem.index != ZYDIS_REGISTER_NONE)
                mark_use(op.mem.index);
            if (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ)
                uses_arr[static_cast<size_t>(Reg::MEM)] = true;
            if (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
                defs_arr[static_cast<size_t>(Reg::MEM)] = true;
            break;
        default: break;
        }
    }
    if (raw.cpu_flags) {
        ZyanU32 any_write =
            raw.cpu_flags->modified  |
            raw.cpu_flags->set_0     |
            raw.cpu_flags->set_1     |
            raw.cpu_flags->undefined;
        if (any_write)
            defs_arr[static_cast<size_t>(Reg::RFLAGS)] = true;
        if (raw.cpu_flags->tested)
            uses_arr[static_cast<size_t>(Reg::RFLAGS)] = true;
    }
    ins.defs.clear();
    ins.uses.clear();
    for (size_t ri = 0; ri < static_cast<size_t>(Reg::COUNT); ++ri) {
        if (defs_arr[ri])
            ins.defs.push_back(static_cast<Reg>(ri));
        if (uses_arr[ri])
            ins.uses.push_back(static_cast<Reg>(ri));
    }
}
bool CfgBuilder::decode_one(const uint8_t* data, size_t total,
                             size_t& offset, VA base_va,
                             ZydisDecodedInstruction& ins_out,
                             ZydisDecodedOperand*     ops_out,
                             Instruction&             result) const {
    if (offset >= total)
        return false;
    memset(&ins_out, 0, sizeof(ins_out));
    ZyanStatus st = ZydisDecoderDecodeFull(
        &dec_, data + offset, total - offset, &ins_out, ops_out);
    if (!ZYAN_SUCCESS(st))
        return false;
    uint8_t len = static_cast<uint8_t>(ins_out.length);
    if (len == 0 || len > 15)
        return false;
    result.va     = base_va + offset;
    result.length = len;
    memcpy(result.bytes, data + offset, len);
    result.mnemonic              = ins_out.mnemonic;
    result.category              = ins_out.meta.category;
    result.operand_count_visible = min<uint8_t>(
        ins_out.operand_count_visible, ZYDIS_MAX_OPERAND_COUNT_VISIBLE);
    compute_def_use(result, ins_out, ops_out);
    result.targets.clear();
    bool is_branch =
        (ins_out.meta.category == ZYDIS_CATEGORY_UNCOND_BR) ||
        (ins_out.meta.category == ZYDIS_CATEGORY_COND_BR)   ||
        (ins_out.mnemonic      == ZYDIS_MNEMONIC_CALL);
    if (is_branch) {
        auto tgt = resolve_branch_target(
            result.va, len, ops_out, result.operand_count_visible);
        if (tgt)
            result.targets.push_back(*tgt);
        if (ins_out.meta.category == ZYDIS_CATEGORY_COND_BR)
            result.targets.push_back(result.va + len);
    }
    offset += len;
    return true;
}
void CfgBuilder::build_cfg(Function& fn,
                            vector<Instruction>& insns) const {
    if (insns.empty())
        return;
    VA func_va = insns.front().va;
    (void)func_va;
    unordered_map<VA, size_t> va_to_idx;
    va_to_idx.reserve(insns.size());
    for (size_t i = 0; i < insns.size(); ++i)
        va_to_idx[insns[i].va] = i;
    unordered_set<VA> leaders;
    leaders.reserve(insns.size() * 2);
    leaders.insert(insns.front().va);
    for (auto& ins : insns) {
        for (VA t : ins.targets) leaders.insert(t);
        if (ins.is_jcc() || ins.is_call() || ins.is_jmp() || ins.is_ret())
            leaders.insert(ins.va + ins.length);
    }
    fn.blocks.clear();
    fn.va_to_block.clear();
    size_t idx = 0;
    while (idx < insns.size()) {
        VA here = insns[idx].va;
        if (idx != 0 && !leaders.count(here)) { ++idx; continue; }
        BasicBlock bb;
        bb.id       = static_cast<uint32_t>(fn.blocks.size());
        bb.va_start = here;
        size_t start = idx;
        for (; idx < insns.size(); ++idx) {
            VA cur = insns[idx].va;
            if (idx != start && leaders.count(cur))
                break;
            bb.instrs.push_back(move(insns[idx]));
            bool term = bb.instrs.back().is_terminator()
                     || bb.instrs.back().is_jcc();
            if (term) { ++idx; break; }
        }
        if (bb.instrs.empty())
            continue;
        bb.va_end = bb.instrs.back().va + bb.instrs.back().length;
        const auto& last = bb.instrs.back();
        if (last.is_ret())
            bb.kind = BlockKind::Ret;
        else if (last.is_jcc())  bb.kind = BlockKind::ConditionalBranch;
        else if (last.is_jmp()) {
            bool indirect = last.targets.empty();
            bb.kind = indirect ? BlockKind::IndirectBranch
                               : BlockKind::UnconditionalBranch;
        }
        else if (last.is_call()) bb.kind = BlockKind::Call;
        else                     bb.kind = BlockKind::Normal;
        fn.va_to_block[bb.va_start] = bb.id;
        fn.blocks.push_back(move(bb));
    }
    for (auto& bb : fn.blocks) {
        if (bb.instrs.empty())
            continue;
        const auto& last = bb.instrs.back();
        auto add_edge = [&](VA tva) {
            uint32_t tid = fn.find_block(tva);
            if (tid == UINT32_MAX)
                return;
            if (find(bb.succs.begin(), bb.succs.end(), tid) == bb.succs.end())
                bb.succs.push_back(tid);
            auto& tbb = fn.blocks[tid];
            if (find(tbb.preds.begin(), tbb.preds.end(), bb.id) == tbb.preds.end())
                tbb.preds.push_back(bb.id);
        };
        switch (bb.kind) {
        case BlockKind::Ret:
        case BlockKind::IndirectBranch:
            break;
        case BlockKind::UnconditionalBranch:
            if (!last.targets.empty())
                add_edge(last.targets[0]);
            break;
        case BlockKind::ConditionalBranch:
            for (VA t : last.targets) add_edge(t);
            break;
        case BlockKind::Call:
        case BlockKind::Normal:
            add_edge(bb.va_end);
            break;
        default: break;
        }
    }
}
unique_ptr<Function> CfgBuilder::build(RVA func_rva, RVA end_rva,
                                             size_t max_bytes) const {
    auto fn       = make_unique<Function>();
    fn->rva_start = func_rva;
    fn->va_start  = pe_.rva_to_va(func_rva);
    if (auto it = export_names_.find(func_rva); it != export_names_.end())
        fn->name = it->second;
    else
        fn->name = fmt("sub_%08X", func_rva);
    static constexpr size_t kMaxFuncBytes    = 32 * 1024;
    static constexpr size_t kMaxInstructions = 30000;
    if (end_rva && end_rva > func_rva &&
        (end_rva - func_rva) > kMaxFuncBytes) {
        fn->rva_end   = end_rva;
        fn->too_large = true;
        return fn;
    }
    size_t scan = min(max_bytes, kMaxFuncBytes);
    if (end_rva && end_rva > func_rva)
        scan = min(scan, static_cast<size_t>(end_rva - func_rva));
    span<const uint8_t> raw;
    try { raw = pe_.bytes_at_rva(func_rva, scan); }
    catch (...) { return fn; }
    VA func_va = fn->va_start;
    auto zins = make_unique<ZydisDecodedInstruction>();
    auto zops = make_unique<ZydisDecodedOperand[]>(ZYDIS_MAX_OPERAND_COUNT);
    unordered_map<VA, Instruction> decoded_map;
    decoded_map.reserve(min(scan / 4, size_t(40000)));
    queue<VA>         wl;
    unordered_set<VA> visited;
    visited.reserve(min(scan / 4, size_t(40000)));
    wl.push(func_va);
    while (!wl.empty() && decoded_map.size() < kMaxInstructions) {
        VA cur = wl.front(); wl.pop();
        if (visited.count(cur))
            continue;
        if (cur < func_va || cur >= func_va + raw.size())
            continue;
        size_t offset = static_cast<size_t>(cur - func_va);
        while (offset < raw.size() && decoded_map.size() < kMaxInstructions) {
            VA here = func_va + offset;
            if (visited.count(here))
                break;
            visited.insert(here);
            Instruction ins;
            if (!decode_one(raw.data(), raw.size(), offset,
                            func_va, *zins, zops.get(), ins)) {
                if (offset < raw.size())
                    ++offset;
                break;
            }
            for (VA t : ins.targets)
                if (!visited.count(t))
                    wl.push(t);
            bool term = ins.is_terminator();
            decoded_map.emplace(here, move(ins));
            if (term)
                break;
        }
    }
    vector<Instruction> all_insns;
    all_insns.reserve(decoded_map.size());
    for (auto& [va_, ins_] : decoded_map)
        all_insns.push_back(move(ins_));
    decoded_map.clear();
    sort(all_insns.begin(), all_insns.end(),
              [](const Instruction& a, const Instruction& b){
                  return a.va < b.va;
              });
    if (!end_rva && !all_insns.empty())
        fn->rva_end = static_cast<RVA>(
            (all_insns.back().va + all_insns.back().length) - pe_.image_base());
    else
        fn->rva_end = end_rva;
    build_cfg(*fn, all_insns);
    return fn;
}
vector<unique_ptr<Function>> CfgBuilder::build_all(bool verbose) const {
    vector<unique_ptr<Function>> result;
    auto& pdata = pe_.pdata();
    result.reserve(pdata.size());
    unordered_set<RVA> covered;
    size_t done = 0, total = pdata.size();
    for (auto& pd : pdata) {
        if (verbose && done % 100 == 0)
            printf("  " MSG_CFG "%zu / %zu  RVA=%08X\r", done, total, pd.begin_rva);
        fprintf(stderr, "  build RVA=%08X  size=%u\n", pd.begin_rva, pd.size());
        try {
            auto fn = build(pd.begin_rva, pd.end_rva);
            fn->pdata_entry = &pd;
            covered.insert(pd.begin_rva);
            result.push_back(move(fn));
        } catch (const exception& ex) {
            fprintf(stderr, "  " MSG_SKIPPED " (exception): %s\n", ex.what());
        } catch (...) {
            fprintf(stderr, "  " MSG_SKIPPED " (unknown exception)\n");
        }
        ++done;
    }
    if (verbose)
        println("");
    RVA ep = pe_.entry_point();
    if (ep && !covered.count(ep))
        result.push_back(build(ep));
    return result;
}
void Function::dump(const ZydisDecoder& dec,
                    const ZydisFormatter& fmt,
                    bool with_instrs) const {
    static const char* kKind[] = {
        "NORMAL","JCC","JMP","CALL","JMP_IND","RET","INVALID"
    };
    println("Function: %-40s  RVA=[%08X..%08X)  blocks=%zu  instrs=%zu",
        name.c_str(), rva_start, rva_end, blocks.size(), total_instructions());
    if (!with_instrs)
        return;
    for (auto& bb : blocks) {
        int ki = static_cast<int>(bb.kind);
        if (ki > 6)
            ki = 6;
        printf("  BB#%u [%016llX..%016llX) %-8s preds={",
            bb.id, (unsigned long long)bb.va_start,
            (unsigned long long)bb.va_end, kKind[ki]);
        for (size_t i = 0; i < bb.preds.size(); ++i)
            printf("%s%u", i?",":"", bb.preds[i]);
        printf("} succs={");
        for (size_t i = 0; i < bb.succs.size(); ++i)
            printf("%s%u", i?",":"", bb.succs[i]);
        println("}");
        for (auto& ins : bb.instrs) {
            string dis = ins.to_string(dec, fmt);
            printf("    %016llX  %-40s",
                (unsigned long long)ins.va, dis.c_str());
            if (!ins.defs.empty()) {
                printf("  def:{");
                for (size_t i = 0; i < ins.defs.size(); ++i)
                    printf("%s%s", i?",":"", RegName(ins.defs[i]));
                printf("}");
            }
            if (!ins.uses.empty()) {
                printf("  use:{");
                for (size_t i = 0; i < ins.uses.size(); ++i)
                    printf("%s%s", i?",":"", RegName(ins.uses[i]));
                printf("}");
            }
        println("");
        }
    }
}
}