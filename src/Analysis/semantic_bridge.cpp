/* ###
 * IP: ent8
 * Copyright (c) 2026 x86byte
 *
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * You may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.gnu.org/licenses/agpl-3.0.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "ent8/Analysis/semantic_bridge.hpp"
#include <algorithm>
#include <functional>

using namespace std;

int RegSet::reg_to_idx(ZydisRegister r) {
    ZydisRegister r64 = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
    switch (r64) {
    case ZYDIS_REGISTER_RAX:
        return 0;
    case ZYDIS_REGISTER_RCX:
        return 1;
    case ZYDIS_REGISTER_RDX:
        return 2;
    case ZYDIS_REGISTER_RBX:
        return 3;
    case ZYDIS_REGISTER_RSP:
        return 4;
    case ZYDIS_REGISTER_RBP:
        return 5;
    case ZYDIS_REGISTER_RSI:
        return 6;
    case ZYDIS_REGISTER_RDI:
        return 7;
    case ZYDIS_REGISTER_R8:
        return 8;
    case ZYDIS_REGISTER_R9:
        return 9;
    case ZYDIS_REGISTER_R10:
        return 10;
    case ZYDIS_REGISTER_R11:
        return 11;
    case ZYDIS_REGISTER_R12:
        return 12;
    case ZYDIS_REGISTER_R13:
        return 13;
    case ZYDIS_REGISTER_R14:
        return 14;
    case ZYDIS_REGISTER_R15:
        return 15;
    default:
        return -1;
    }
}

ZydisRegister RegSet::idx_to_reg64(int idx) {
    static const ZydisRegister tbl[16] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_RBX,
        ZYDIS_REGISTER_RSP, ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_RSI, ZYDIS_REGISTER_RDI,
        ZYDIS_REGISTER_R8,  ZYDIS_REGISTER_R9,  ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11,
        ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13, ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15};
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
    0x6a09e667ULL,
    0xbb67ae85ULL,
    0x3c6ef372ULL,
    0xa54ff53aULL,
    0x510e527fULL,
    0x9b05688cULL,
    0x1f83d9abULL,
    0x5be0cd19ULL,
    0x67452301ULL,
    0xefcdab89ULL,
    0x98badcfeULL,
    0x10325476ULL,
    0xc3d2e1f0ULL,
    0x6a09e667f3bcc908ULL,
    0xbb67ae8584caa73bULL,
    0x5a827999ULL,
    0x6ed9eba1ULL,
    0x8f1bbcdcULL,
    0xca62c1d6ULL,
    0xEDB88320ULL,
    0x04C11DB7ULL,
    0x1EDC6F41ULL,
    0x9e3779b9ULL,
    0x9e3779b97f4a7c15ULL,
    0x61c88647ULL,
    0x811c9dc5ULL,
    0x01000193ULL,
    0xcbf29ce484222325ULL,
    0x00000100000001b3ULL,
    5381ULL,
    0x1505ULL,
    0x243F6A88ULL,
    0x85A308D3ULL,
    0x13198A2EULL,
    0x03707344ULL,
    0xff51afd7ed558ccdULL,
    0xc4ceb9fe1a85ec53ULL,
    0x2127599bf4325c37ULL,
    0xbf58476d1ce4e5b9ULL,
    0x9e3779b9ULL,
    0x61C88647ULL,
    0xdeadbeefULL,
    0xcafebabeULL,
    0xDEADC0DEULL,
    0x1337C0DEULL,
};

static bool is_crypto_const(uint64_t v) {
    return CRYPTO_CONSTS.count(v) > 0 || CRYPTO_CONSTS.count(v & 0xFFFFFFFFULL) > 0;
}

static bool is_unconditional_jmp(ZydisMnemonic m) {
    return m == ZYDIS_MNEMONIC_JMP;
}

static bool is_conditional_branch(ZydisMnemonic m) {
    switch (m) {
    case ZYDIS_MNEMONIC_JNBE:
    case ZYDIS_MNEMONIC_JB:
    case ZYDIS_MNEMONIC_JBE:
    case ZYDIS_MNEMONIC_JCXZ:
    case ZYDIS_MNEMONIC_JECXZ:
    case ZYDIS_MNEMONIC_JKNZD:
    case ZYDIS_MNEMONIC_JKZD:
    case ZYDIS_MNEMONIC_JL:
    case ZYDIS_MNEMONIC_JLE:
    case ZYDIS_MNEMONIC_JNB:
    case ZYDIS_MNEMONIC_JNL:
    case ZYDIS_MNEMONIC_JNLE:
    case ZYDIS_MNEMONIC_JNO:
    case ZYDIS_MNEMONIC_JNP:
    case ZYDIS_MNEMONIC_JNS:
    case ZYDIS_MNEMONIC_JNZ:
    case ZYDIS_MNEMONIC_JO:
    case ZYDIS_MNEMONIC_JP:
    case ZYDIS_MNEMONIC_JRCXZ:
    case ZYDIS_MNEMONIC_JS:
    case ZYDIS_MNEMONIC_JZ:
        return true;
    default:
        return false;
    }
}

static bool is_branch(ZydisMnemonic m) {
    return is_unconditional_jmp(m) || is_conditional_branch(m);
}

static bool is_ret(ZydisMnemonic m) {
    return m == ZYDIS_MNEMONIC_RET || m == ZYDIS_MNEMONIC_IRET || m == ZYDIS_MNEMONIC_IRETD ||
           m == ZYDIS_MNEMONIC_IRETQ;
}

static void compute_use_def(const ZydisDecodedInstruction& instr, const ZydisDecodedOperand* ops, RegSet& use_out,
                            RegSet& def_out) {
    for (ZyanU8 i = 0; i < instr.operand_count; i++) {
        const auto& op = ops[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            bool reads = (op.actions & ZYDIS_OPERAND_ACTION_READ) || (op.actions & ZYDIS_OPERAND_ACTION_CONDREAD);
            bool writes = (op.actions & ZYDIS_OPERAND_ACTION_WRITE) || (op.actions & ZYDIS_OPERAND_ACTION_CONDWRITE);
            if (reads && !def_out.contains(op.reg.value))
                use_out.add(op.reg.value);
            if (writes)
                def_out.add(op.reg.value);
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) {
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

static inline const ZydisDecoder* get_tl_decoder() {
    thread_local ZydisDecoder tl_dec{};
    thread_local bool tl_init = false;
    if (!tl_init) {
        if (!ZYAN_SUCCESS(ZydisDecoderInit(&tl_dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
            return nullptr;
        tl_init = true;
    }
    return &tl_dec;
}

FuncAnalysis analyze_function_ent8(const uint8_t* code, size_t size, uint64_t base_rva) {
    FuncAnalysis result;
    result.base_rva = base_rva;
    result.func_size = size;
    if (!code || size < 4) {
        result.error = "function too small";
        return result;
    }
    const ZydisDecoder* dec = get_tl_decoder();
    if (!dec) {
        result.error = "decoder init failed";
        return result;
    }

    struct RawInstr {
        uint64_t rva;
        ZydisDecodedInstruction info;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
        size_t length;
    };

    vector<RawInstr> raw;
    raw.reserve(min<size_t>(size / 3u + 8u, 8192u));
    {
        size_t offset = 0;
        while (offset < size) {
            ZydisDecoderContext ctx;
            RawInstr ri{};
            ri.rva = base_rva + offset;
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(dec, &ctx, code + offset, size - offset, &ri.info)))
                break;
            if (ri.info.operand_count > 0) {
                ZydisDecoderDecodeOperands(dec, &ctx, &ri.info, ri.ops, ri.info.operand_count);
            }
            ri.length = ri.info.length;
            raw.push_back(ri);
            offset += ri.length;
        }
    }
    if (raw.empty()) {
        result.error = "no instructions decoded";
        return result;
    }
    result.total_instrs = (int)raw.size();

    auto find_raw_idx = [&](uint64_t rva) -> int {
        auto it = lower_bound(raw.begin(), raw.end(), rva, [](const RawInstr& r, uint64_t v) { return r.rva < v; });
        return (it != raw.end() && it->rva == rva) ? (int)(it - raw.begin()) : -1;
    };

    vector<uint64_t> sorted_leaders;
    sorted_leaders.reserve(min<size_t>(raw.size() / 2u + 8u, 2048u));
    sorted_leaders.push_back(base_rva);
    for (const auto& ri : raw) {
        if (!is_branch(ri.info.mnemonic) && !is_ret(ri.info.mnemonic))
            continue;
        if (ri.info.operand_count > 0 && ri.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ri.ops[0].imm.is_relative) {
            ZyanU64 target = 0;
            if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ri.info, &ri.ops[0], ri.rva, &target))) {
                if (target >= base_rva && target < base_rva + size)
                    sorted_leaders.push_back(target);
            }
        }
        uint64_t fall = ri.rva + ri.length;
        if (fall < base_rva + size &&
            (is_conditional_branch(ri.info.mnemonic) || is_unconditional_jmp(ri.info.mnemonic))) {
            sorted_leaders.push_back(fall);
        }
    }
    sort(sorted_leaders.begin(), sorted_leaders.end());
    sorted_leaders.erase(unique(sorted_leaders.begin(), sorted_leaders.end()), sorted_leaders.end());

    result.blocks.reserve(sorted_leaders.size());
    for (size_t li = 0; li < sorted_leaders.size(); li++) {
        uint64_t ldr = sorted_leaders[li];
        int raw_idx = find_raw_idx(ldr);
        if (raw_idx < 0)
            continue;
        BBInfo bb;
        bb.id = (int)result.blocks.size();
        bb.start_rva = ldr;
        uint64_t next_leader = (li + 1 < sorted_leaders.size()) ? sorted_leaders[li + 1] : (base_rva + size);
        for (int ri = raw_idx; ri < (int)raw.size(); ri++) {
            const auto& r = raw[ri];
            if (r.rva >= next_leader)
                break;
            bb.instr_rvas.push_back(r.rva);
            bb.end_rva = r.rva + r.length;
        }
        if (!bb.instr_rvas.empty())
            result.blocks.push_back(move(bb));
    }
    if (result.blocks.empty()) {
        result.error = "no blocks";
        return result;
    }

    auto find_block_by_rva = [&](uint64_t rva) -> int {
        auto it = lower_bound(result.blocks.begin(), result.blocks.end(), rva,
                              [](const BBInfo& b, uint64_t v) { return b.start_rva < v; });
        return (it != result.blocks.end() && it->start_rva == rva) ? it->id : -1;
    };

    for (auto& bb : result.blocks) {
        if (bb.instr_rvas.empty())
            continue;
        int last_idx = find_raw_idx(bb.instr_rvas.back());
        if (last_idx < 0)
            continue;
        const RawInstr& last = raw[last_idx];
        if (is_ret(last.info.mnemonic)) {
        } else if (is_branch(last.info.mnemonic)) {
            if (last.info.operand_count > 0 && last.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                last.ops[0].imm.is_relative) {
                ZyanU64 target = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&last.info, &last.ops[0], last.rva, &target))) {
                    int bid = find_block_by_rva(target);
                    if (bid >= 0)
                        bb.succs.push_back(bid);
                }
            }
            if (is_conditional_branch(last.info.mnemonic)) {
                int bid = find_block_by_rva(last.rva + last.length);
                if (bid >= 0)
                    bb.succs.push_back(bid);
            }
        } else {
            int bid = find_block_by_rva(last.rva + last.length);
            if (bid >= 0)
                bb.succs.push_back(bid);
        }
    }
    for (auto& bb : result.blocks)
        for (int s : bb.succs)
            result.blocks[s].preds.push_back(bb.id);

    size_t raw_cursor = 0;
    for (auto& bb : result.blocks) {
        for (uint64_t rva : bb.instr_rvas) {
            while (raw_cursor < raw.size() && raw[raw_cursor].rva < rva)
                ++raw_cursor;
            if (raw_cursor >= raw.size() || raw[raw_cursor].rva != rva) {
                int fallback = find_raw_idx(rva);
                if (fallback < 0)
                    continue;
                const auto& ri = raw[fallback];
                RegSet u, d;
                compute_use_def(ri.info, ri.ops, u, d);
                RegSet upward = u;
                upward.subtractWith(bb.def_set);
                bb.use_set.unionWith(upward);
                bb.def_set.unionWith(d);
            } else {
                const auto& ri = raw[raw_cursor];
                RegSet u, d;
                compute_use_def(ri.info, ri.ops, u, d);
                RegSet upward = u;
                upward.subtractWith(bb.def_set);
                bb.use_set.unionWith(upward);
                bb.def_set.unionWith(d);
            }
        }
    }
    bool changed = true;
    int iters = 0;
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
                bb.live_in = new_live_in;
                bb.live_out = new_live_out;
                changed = true;
            }
        }
    }
    if (!result.blocks.empty()) {
        const size_t n_bb = result.blocks.size();
        vector<uint8_t> color(n_bb, 0);
        vector<pair<int, int>> back_edges;

        struct Frame {
            int id;
            size_t edge_i;
        };

        vector<Frame> stk;
        stk.reserve(min<size_t>(n_bb, 256u));
        color[0] = 1;
        stk.push_back({0, 0});
        while (!stk.empty()) {
            Frame& top = stk.back();
            const auto& succs = result.blocks[top.id].succs;
            if (top.edge_i < succs.size()) {
                int s = succs[top.edge_i++];
                if (s < 0 || (size_t)s >= n_bb)
                    continue;
                if (color[s] == 0) {
                    color[s] = 1;
                    stk.push_back({s, 0});
                } else if (color[s] == 1) {
                    back_edges.push_back({top.id, s});
                }
            } else {
                color[top.id] = 2;
                stk.pop_back();
            }
        }

        vector<uint32_t> seen_stamp(n_bb, 0);
        uint32_t stamp = 0;
        vector<int> body_stack;
        body_stack.reserve(64);
        for (auto [tail, header] : back_edges) {
            result.blocks[header].is_loop_header = true;
            result.loop_count++;
            ++stamp;
            if (stamp == 0) {
                fill(seen_stamp.begin(), seen_stamp.end(), 0);
                stamp = 1;
            }
            seen_stamp[header] = stamp;
            result.blocks[header].is_loop_body = true;
            result.blocks[header].loop_depth++;
            if (tail != header && seen_stamp[tail] != stamp) {
                seen_stamp[tail] = stamp;
                body_stack.push_back(tail);
            }
            while (!body_stack.empty()) {
                int cur = body_stack.back();
                body_stack.pop_back();
                result.blocks[cur].is_loop_body = true;
                result.blocks[cur].loop_depth++;
                for (int p : result.blocks[cur].preds) {
                    if (p >= 0 && (size_t)p < n_bb && seen_stamp[p] != stamp) {
                        seen_stamp[p] = stamp;
                        body_stack.push_back(p);
                    }
                }
            }
        }
    }

    result.instrs.reserve(raw.size());
    size_t raw_pos = 0;
    for (auto& bb : result.blocks) {
        const size_t base_idx = result.instrs.size();
        for (uint64_t rva : bb.instr_rvas) {
            InstrInfo info{};
            info.rva = rva;
            info.block_id = bb.id;
            info.is_loop_body = bb.is_loop_body;
            info.is_loop_header = bb.is_loop_header;
            info.loop_depth = bb.loop_depth;
            result.instrs.push_back(info);
        }
        const size_t cnt = result.instrs.size() - base_idx;
        if (bb.preds.size() >= 2 && cnt > 0) {
            result.instrs[base_idx].is_merge_point = true;
            result.merge_count++;
        }
        while (raw_pos < raw.size() && !bb.instr_rvas.empty() && raw[raw_pos].rva < bb.instr_rvas.front())
            ++raw_pos;
        RegSet live = bb.live_out;
        for (int i = (int)cnt - 1; i >= 0; i--) {
            InstrInfo* info = &result.instrs[base_idx + (size_t)i];
            const size_t ridx_hint = raw_pos + (size_t)i;
            int ridx =
                (ridx_hint < raw.size() && raw[ridx_hint].rva == info->rva) ? (int)ridx_hint : find_raw_idx(info->rva);
            if (ridx < 0)
                continue;
            const RawInstr& ri = raw[ridx];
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
            info->dead_in.bits = (~lb.bits) & ALL_GPR_MASK & ~(1u << 4);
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
        raw_pos += cnt;
    }
    auto& p = result.profile;
    p.is_crypto_func = (result.crypto_count >= 3);
    p.has_loops = (result.loop_count > 0);
    p.has_merge_points = (result.merge_count > 0);
    p.complexity = ((float)result.total_instrs + 5.f * result.loop_count) / 10.f;
    p.intensity = 5;
    if (p.is_crypto_func)
        p.intensity += 2;
    if (p.has_loops)
        p.intensity += 1;
    if (result.total_instrs > 200)
        p.intensity -= 1;
    p.intensity = max(1, min(10, p.intensity));
    p.do_opaque_pred = (p.has_merge_points && p.intensity >= 4);
    p.do_dead_inject = true;
    p.do_loop_bogus = (p.has_loops && p.intensity >= 6);
    p.do_mov_extra_rounds = p.is_crypto_func;
    p.dead_inject_prob = max(3, 12 - p.intensity);
    p.loop_bogus_prob = max(4, 16 - p.intensity);
    result.valid = true;
    return result;
}