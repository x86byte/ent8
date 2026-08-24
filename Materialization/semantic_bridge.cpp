#include "semantic_bridge.hpp"
#include <algorithm>
#include <functional>
#include <cassert>
using namespace std;
int RegSet::reg_to_idx(ZydisRegister r) {
    ZydisRegister r64 = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
    switch (r64) {
        case ZYDIS_REGISTER_RAX: return 0;
        case ZYDIS_REGISTER_RCX: return 1;
        case ZYDIS_REGISTER_RDX: return 2;
        case ZYDIS_REGISTER_RBX: return 3;
        case ZYDIS_REGISTER_RSP: return 4;
        case ZYDIS_REGISTER_RBP: return 5;
        case ZYDIS_REGISTER_RSI: return 6;
        case ZYDIS_REGISTER_RDI: return 7;
        case ZYDIS_REGISTER_R8:  return 8;
        case ZYDIS_REGISTER_R9:  return 9;
        case ZYDIS_REGISTER_R10: return 10;
        case ZYDIS_REGISTER_R11: return 11;
        case ZYDIS_REGISTER_R12: return 12;
        case ZYDIS_REGISTER_R13: return 13;
        case ZYDIS_REGISTER_R14: return 14;
        case ZYDIS_REGISTER_R15: return 15;
        default:                 return -1;
    }
}
ZydisRegister RegSet::idx_to_reg64(int idx) {
    static const ZydisRegister tbl[16] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_RBX,
        ZYDIS_REGISTER_RSP, ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_RSI, ZYDIS_REGISTER_RDI,
        ZYDIS_REGISTER_R8,  ZYDIS_REGISTER_R9,  ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11,
        ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13, ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15
    };
    return (idx >= 0 && idx < 16) ? tbl[idx] : ZYDIS_REGISTER_NONE;
}
ZydisRegister RegSet::first64(bool skip_rsp) const {
    for (int i = 0; i < 16; i++) {
        if (!(bits >> i & 1))
            continue;
        if (skip_rsp && i == 4)
            continue;
        return idx_to_reg64(i);
    }
    return ZYDIS_REGISTER_NONE;
}
vector<ZydisRegister> RegSet::all64(bool skip_rsp) const {
    vector<ZydisRegister> out;
    for (int i = 0; i < 16; i++) {
        if (!(bits >> i & 1))
            continue;
        if (skip_rsp && i == 4)
            continue;
        out.push_back(idx_to_reg64(i));
    }
    return out;
}
static const unordered_set<uint64_t> CRYPTO_CONSTS = {
    0x6a09e667ULL, 0xbb67ae85ULL, 0x3c6ef372ULL, 0xa54ff53aULL,
    0x510e527fULL, 0x9b05688cULL, 0x1f83d9abULL, 0x5be0cd19ULL,
    0x67452301ULL, 0xefcdab89ULL, 0x98badcfeULL, 0x10325476ULL, 0xc3d2e1f0ULL,
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
    0x5a827999ULL, 0x6ed9eba1ULL, 0x8f1bbcdcULL, 0xca62c1d6ULL,
    0xEDB88320ULL, 0x04C11DB7ULL, 0x1EDC6F41ULL,
    0x9e3779b9ULL, 0x9e3779b97f4a7c15ULL, 0x61c88647ULL,
    0x811c9dc5ULL, 0x01000193ULL, 0xcbf29ce484222325ULL, 0x00000100000001b3ULL,
    5381ULL, 0x1505ULL,
    0x243F6A88ULL, 0x85A308D3ULL, 0x13198A2EULL, 0x03707344ULL,
    0xff51afd7ed558ccdULL, 0xc4ceb9fe1a85ec53ULL,
    0x2127599bf4325c37ULL, 0xbf58476d1ce4e5b9ULL,
    0x9e3779b9ULL, 0x61C88647ULL,
    0xdeadbeefULL, 0xcafebabeULL, 0xDEADC0DEULL, 0x1337C0DEULL,
};
static bool is_crypto_const(uint64_t v) {
    return CRYPTO_CONSTS.count(v) > 0
        || CRYPTO_CONSTS.count(v & 0xFFFFFFFFULL) > 0;
}
static bool is_unconditional_jmp(ZydisMnemonic m) {
    return m == ZYDIS_MNEMONIC_JMP;
}
static bool is_conditional_branch(ZydisMnemonic m) {
    switch (m) {
    case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_JB:   case ZYDIS_MNEMONIC_JBE:
    case ZYDIS_MNEMONIC_JCXZ: case ZYDIS_MNEMONIC_JECXZ:case ZYDIS_MNEMONIC_JKNZD:
    case ZYDIS_MNEMONIC_JKZD: case ZYDIS_MNEMONIC_JL:   case ZYDIS_MNEMONIC_JLE:
    case ZYDIS_MNEMONIC_JNB:  case ZYDIS_MNEMONIC_JNL:  case ZYDIS_MNEMONIC_JNLE:
    case ZYDIS_MNEMONIC_JNO:  case ZYDIS_MNEMONIC_JNP:  case ZYDIS_MNEMONIC_JNS:
    case ZYDIS_MNEMONIC_JNZ:  case ZYDIS_MNEMONIC_JO:   case ZYDIS_MNEMONIC_JP:
    case ZYDIS_MNEMONIC_JRCXZ:case ZYDIS_MNEMONIC_JS:   case ZYDIS_MNEMONIC_JZ:
        return true;
    default: return false;
    }
}
static bool is_branch(ZydisMnemonic m) {
    return is_unconditional_jmp(m) || is_conditional_branch(m);
}
static bool is_ret(ZydisMnemonic m) {
    return m == ZYDIS_MNEMONIC_RET
        || m == ZYDIS_MNEMONIC_IRET
        || m == ZYDIS_MNEMONIC_IRETD
        || m == ZYDIS_MNEMONIC_IRETQ;
}
static void compute_use_def(const ZydisDecodedInstruction& instr,
                             const ZydisDecodedOperand* ops,
                             RegSet& use_out, RegSet& def_out)
{
    for (ZyanU8 i = 0; i < instr.operand_count; i++) {
        const auto& op = ops[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            bool reads  = (op.actions & ZYDIS_OPERAND_ACTION_READ)      ||
                          (op.actions & ZYDIS_OPERAND_ACTION_CONDREAD);
            bool writes = (op.actions & ZYDIS_OPERAND_ACTION_WRITE)     ||
                          (op.actions & ZYDIS_OPERAND_ACTION_CONDWRITE);
            if (reads && !def_out.contains(op.reg.value))
                use_out.add(op.reg.value);
            if (writes)
                def_out.add(op.reg.value);
        }
        else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            ZydisRegister base = op.mem.base, idx = op.mem.index;
            if (base != ZYDIS_REGISTER_NONE && base != ZYDIS_REGISTER_RIP)
                if (!def_out.contains(base))
                    use_out.add(base);
            if (idx != ZYDIS_REGISTER_NONE)
                if (!def_out.contains(idx))
                    use_out.add(idx);
        }
    }
}
static constexpr uint32_t ALL_GPR_MASK = 0xFFFFu;
FuncAnalysis analyze_function_ent8(const uint8_t* code, size_t size, uint64_t base_rva)
{
    FuncAnalysis result;
    result.base_rva  = base_rva;
    result.func_size = size;
    if (!code || size < 4) {
        result.error = "function too small";
        return result;
    }
    ZydisDecoder dec;
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
        result.error = "decoder init failed";
        return result;
    }
    struct RawInstr {
        uint64_t rva;
        ZydisDecodedInstruction info;
        ZydisDecodedOperand     ops[ZYDIS_MAX_OPERAND_COUNT];
        size_t  length;
    };
    vector<RawInstr> raw;
    unordered_map<uint64_t, int> rva_to_raw_idx;
    {
        size_t offset = 0;
        while (offset < size) {
            ZydisDecoderContext ctx;
            RawInstr ri{};
            ri.rva = base_rva + offset;
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, &ctx,
                    code + offset, size - offset, &ri.info)))
                break;
            ZydisDecoderDecodeOperands(&dec, &ctx, &ri.info,
                    ri.ops, ri.info.operand_count);
            ri.length = ri.info.length;
            rva_to_raw_idx[ri.rva] = (int)raw.size();
            raw.push_back(ri);
            offset += ri.length;
        }
    }
    if (raw.empty()) { result.error = "no instructions decoded"; return result; }
    result.total_instrs = (int)raw.size();
    unordered_set<uint64_t> leaders;
    leaders.insert(base_rva);
    for (auto& ri : raw) {
        if (!is_branch(ri.info.mnemonic) && !is_ret(ri.info.mnemonic))
            continue;
        if (ri.info.operand_count > 0 &&
            ri.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
            ri.ops[0].imm.is_relative)
        {
            ZyanU64 target = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ri.info, &ri.ops[0], ri.rva, &target))) {
                if (target >= base_rva && target < base_rva + size)
                    leaders.insert(target);
            }
        }
        uint64_t fall = ri.rva + ri.length;
        if (fall < base_rva + size) {
            if (is_conditional_branch(ri.info.mnemonic))
                leaders.insert(fall);
            else if (is_unconditional_jmp(ri.info.mnemonic))
                leaders.insert(fall);
        }
    }
    unordered_map<uint64_t, int> leader_to_block_id;
    {
        vector<uint64_t> sorted_leaders(leaders.begin(), leaders.end());
        sort(sorted_leaders.begin(), sorted_leaders.end());
        for (size_t li = 0; li < sorted_leaders.size(); li++) {
            uint64_t ldr = sorted_leaders[li];
            auto it = rva_to_raw_idx.find(ldr);
            if (it == rva_to_raw_idx.end())
                continue;
            BBInfo bb;
            bb.id = (int)result.blocks.size();
            bb.start_rva = ldr;
            leader_to_block_id[ldr] = bb.id;
            uint64_t next_leader = (li + 1 < sorted_leaders.size())
                                 ? sorted_leaders[li + 1]
                                 : (base_rva + size);
            for (int ri = it->second; ri < (int)raw.size(); ri++) {
                auto& r = raw[ri];
                if (r.rva >= next_leader)
                    break;
                bb.instr_rvas.push_back(r.rva);
                bb.end_rva = r.rva + r.length;
            }
            if (!bb.instr_rvas.empty())
                result.blocks.push_back(bb);
        }
    }
    if (result.blocks.empty()) { result.error = "no blocks"; return result; }
    for (auto& bb : result.blocks) {
        if (bb.instr_rvas.empty())
            continue;
        uint64_t last_rva = bb.instr_rvas.back();
        auto it = rva_to_raw_idx.find(last_rva);
        if (it == rva_to_raw_idx.end())
            continue;
        const RawInstr& last = raw[it->second];
        if (is_ret(last.info.mnemonic)) {
        } else if (is_branch(last.info.mnemonic)) {
            if (last.info.operand_count > 0 &&
                last.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                last.ops[0].imm.is_relative)
            {
                ZyanU64 target = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&last.info, &last.ops[0], last.rva, &target))) {
                    auto bit = leader_to_block_id.find(target);
                    if (bit != leader_to_block_id.end())
                        bb.succs.push_back(bit->second);
                }
            }
            if (is_conditional_branch(last.info.mnemonic)) {
                uint64_t fall = last.rva + last.length;
                auto bit = leader_to_block_id.find(fall);
                if (bit != leader_to_block_id.end())
                    bb.succs.push_back(bit->second);
            }
        } else {
            uint64_t fall = last.rva + last.length;
            auto bit = leader_to_block_id.find(fall);
            if (bit != leader_to_block_id.end())
                bb.succs.push_back(bit->second);
        }
    }
    for (auto& bb : result.blocks)
        for (int s : bb.succs)
            result.blocks[s].preds.push_back(bb.id);
    for (auto& bb : result.blocks) {
        for (uint64_t rva : bb.instr_rvas) {
            auto idx = rva_to_raw_idx.find(rva);
            if (idx == rva_to_raw_idx.end())
                continue;
            const auto& ri = raw[idx->second];
            RegSet u, d;
            compute_use_def(ri.info, ri.ops, u, d);
            RegSet upward = u; upward.subtractWith(bb.def_set);
            bb.use_set.unionWith(upward);
            bb.def_set.unionWith(d);
        }
    }
    bool changed = true;
    int  iters   = 0;
    while (changed && iters++ < 200) {
        changed = false;
        for (int i = (int)result.blocks.size() - 1; i >= 0; i--) {
            auto& bb = result.blocks[i];
            RegSet new_live_out;
            for (int s : bb.succs)
                new_live_out.unionWith(result.blocks[s].live_in);
            RegSet new_live_in = bb.use_set;
            RegSet live_minus_def = new_live_out;
            live_minus_def.subtractWith(bb.def_set);
            new_live_in.unionWith(live_minus_def);
            if (new_live_in != bb.live_in || new_live_out != bb.live_out) {
                bb.live_in  = new_live_in;
                bb.live_out = new_live_out;
                changed = true;
            }
        }
    }
    if (!result.blocks.empty()) {
        vector<int> color(result.blocks.size(), 0);
        vector<pair<int,int>> back_edges;
        function<void(int)> dfs = [&](int id) {
            color[id] = 1;
            for (int s : result.blocks[id].succs) {
                if (s < 0 || s >= (int)result.blocks.size())
                    continue;
                if (color[s] == 0)
                    dfs(s);
                else if (color[s] == 1) back_edges.push_back({id, s});
            }
            color[id] = 2;
        };
        dfs(0);
        for (auto [tail, header] : back_edges) {
            result.blocks[header].is_loop_header = true;
            result.loop_count++;
            unordered_set<int> body;
            function<void(int)> find_body = [&](int id) {
                if (body.count(id) || id == header)
                    return;
                body.insert(id);
                for (int p : result.blocks[id].preds) find_body(p);
            };
            find_body(tail);
            body.insert(header);
            for (int bid : body) {
                result.blocks[bid].is_loop_body = true;
                result.blocks[bid].loop_depth++;
            }
        }
    }
    for (auto& bb : result.blocks) {
        bool first_of_block = true;
        RegSet live = bb.live_out;
        vector<pair<uint64_t, InstrInfo*>> instr_ptrs;
        for (uint64_t rva : bb.instr_rvas) {
            auto& info = result.instr_map[rva];
            info.rva      = rva;
            info.block_id = bb.id;
            info.is_loop_body    = bb.is_loop_body;
            info.is_loop_header  = bb.is_loop_header;
            info.loop_depth      = bb.loop_depth;
            instr_ptrs.push_back({rva, &info});
        }
        if (bb.preds.size() >= 2 && !instr_ptrs.empty()) {
            instr_ptrs.front().second->is_merge_point = true;
            result.merge_count++;
        }
        live = bb.live_out;
        for (int i = (int)instr_ptrs.size() - 1; i >= 0; i--) {
            uint64_t rva = instr_ptrs[i].first;
            InstrInfo* info = instr_ptrs[i].second;
            auto ri_it = rva_to_raw_idx.find(rva);
            if (ri_it == rva_to_raw_idx.end())
                continue;
            const RawInstr& ri = raw[ri_it->second];
            RegSet u, d;
            compute_use_def(ri.info, ri.ops, u, d);
            info->use_set = u;
            info->def_set = d;
            info->live_out = live;
            RegSet lb = u;
            RegSet la_minus_d = live;
            la_minus_d.subtractWith(d);
            lb.unionWith(la_minus_d);
            info->live_in = lb;
            info->dead_in.bits = (~lb.bits) & ALL_GPR_MASK & ~(1u << 4 );
            live = lb;
            for (ZyanU8 oi = 0; oi < ri.info.operand_count; oi++) {
                if (ri.ops[oi].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    uint64_t v = ri.ops[oi].imm.value.u;
                    if (is_crypto_const(v)) {
                        info->is_crypto_const = true;
                        result.crypto_count++;
                        break;
                    }
                }
            }
        }
    }
    auto& p = result.profile;
    p.is_crypto_func    = (result.crypto_count >= 3);
    p.has_loops         = (result.loop_count > 0);
    p.has_merge_points  = (result.merge_count > 0);
    p.complexity        = ((float)result.total_instrs + 5.f * result.loop_count) / 10.f;
    p.intensity = 5;
    if (p.is_crypto_func)
        p.intensity += 2;
    if (p.has_loops)
        p.intensity += 1;
    if (result.total_instrs > 200)
        p.intensity -= 1;
    p.intensity = max(1, min(10, p.intensity));
    p.do_opaque_pred      = (p.has_merge_points && p.intensity >= 4);
    p.do_dead_inject      = true;
    p.do_loop_bogus       = (p.has_loops && p.intensity >= 6);
    p.do_mov_extra_rounds = p.is_crypto_func;
    p.dead_inject_prob = max(3, 12 - p.intensity);
    p.loop_bogus_prob  = max(4, 16 - p.intensity);
    result.valid = true;
    return result;
}