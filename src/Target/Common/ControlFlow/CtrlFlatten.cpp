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

#include "ent8/Analysis/BasicBlockDriver.hpp"
#include "ent8/Core/Ent8Engine.hpp"
#include <algorithm>
#include <unordered_set>

using namespace std;

namespace {

    bool is_cond_branch(const ZydisDecodedInstruction& info) {
        const auto m = info.mnemonic;
        return (m >= ZYDIS_MNEMONIC_JB && m <= ZYDIS_MNEMONIC_JLE) ||
               (m >= ZYDIS_MNEMONIC_JNB && m <= ZYDIS_MNEMONIC_JZ);
    }

    uint32_t rot_left32(uint32_t v, uint8_t shift) {
        return (v << shift) | (v >> (32u - shift));
    }

    uint32_t inv_odd32(uint32_t odd_val) {
        uint32_t x = 1u;
        for (int round = 0; round < 5; ++round)
            x *= (2u - odd_val * x);
        return x;
    }

    void append_u32_le(vector<uint8_t>& out, uint32_t val) {
        out.push_back(static_cast<uint8_t>(val));
        out.push_back(static_cast<uint8_t>(val >> 8));
        out.push_back(static_cast<uint8_t>(val >> 16));
        out.push_back(static_cast<uint8_t>(val >> 24));
    }

    vector<uint8_t> emit_push_idx(int reg) {
        return (reg < 8) ? vector<uint8_t>{static_cast<uint8_t>(0x50 + reg)}
                         : vector<uint8_t>{0x41, static_cast<uint8_t>(0x50 + (reg - 8))};
    }

    vector<uint8_t> emit_pop_idx(int reg) {
        return (reg < 8) ? vector<uint8_t>{static_cast<uint8_t>(0x58 + reg)}
                         : vector<uint8_t>{0x41, static_cast<uint8_t>(0x58 + (reg - 8))};
    }

    vector<uint8_t> emit_alu32_imm(int reg, uint8_t modrm_base, uint32_t imm) {
        vector<uint8_t> bytes;
        bytes.reserve(7);
        if (reg >= 8)
            bytes.push_back(0x41);
        bytes.push_back(0x81);
        bytes.push_back(static_cast<uint8_t>(modrm_base + (reg & 7)));
        append_u32_le(bytes, imm);
        return bytes;
    }

    vector<uint8_t> emit_mov32_imm(int reg, uint32_t imm) {
        vector<uint8_t> bytes;
        bytes.reserve(6);
        if (reg >= 8)
            bytes.push_back(0x41);
        bytes.push_back(static_cast<uint8_t>(0xB8 + (reg & 7)));
        append_u32_le(bytes, imm);
        return bytes;
    }

    vector<uint8_t> emit_imul32_self(int reg, uint32_t factor) {
        vector<uint8_t> bytes;
        bytes.reserve(7);
        if (reg >= 8)
            bytes.push_back(0x45);
        bytes.push_back(0x69);
        bytes.push_back(static_cast<uint8_t>(0xC0 | ((reg & 7) << 3) | (reg & 7)));
        append_u32_le(bytes, factor);
        return bytes;
    }

    vector<uint8_t> emit_ror32_imm(int reg, uint8_t shift) {
        vector<uint8_t> bytes;
        bytes.reserve(4);
        if (reg >= 8)
            bytes.push_back(0x41);
        bytes.push_back(0xC1);
        bytes.push_back(static_cast<uint8_t>(0xC8 + (reg & 7)));
        bytes.push_back(shift);
        return bytes;
    }

    struct CfgNode {
        int node_id = -1;
        size_t first_idx = 0;
        size_t last_idx = 0;
        int entry_op = -1;
        int exit_op = -1;
        int fallthrough_node = -1;
        int branch_node = -1;
    };

    struct SwitchArm {
        uint32_t token = 0;
        int dest_op = -1;
        int decoy_idx = -1;
    };

    struct StateCipher {
        uint8_t mode = 0;
        uint8_t rot = 1;
        uint32_t k0 = 0;
        uint32_t k1 = 0;
        uint32_t mul = 1;
        uint32_t mul_inv = 1;

        static StateCipher generate(Ent8FastRng& rng) {
            StateCipher c{};
            c.mode = static_cast<uint8_t>(rng() & 1u);
            c.k0 = rng();
            if (c.k0 == 0u)
                c.k0 = 0xA5C35A3Cu;
            c.k1 = rng();
            if (c.k1 == 0u)
                c.k1 = 0x3C5AA5C3u;
            c.mul = rng() | 1u;
            if (c.mul == 1u)
                c.mul = 0x9E3779B1u;
            c.mul_inv = inv_odd32(c.mul);
            c.rot = static_cast<uint8_t>(1u + (rng() % 31u));
            return c;
        }

        uint32_t encode(uint32_t token) const {
            if (mode == 0u)
                return ((rot_left32(token, rot) ^ k0) * mul) ^ k1;
            return rot_left32(((token * mul) ^ k0) + k1, rot);
        }
    };

} // namespace

bool Ent8Engine::flatten_control_flow(vector<Ent8Engine::CodeUnit>::iterator& unit) {
    constexpr size_t kMaxFlatInsns = 600u;
    constexpr size_t kMaxFlatNodes = 128u;
    const size_t orig_count = unit->instructions.size();
    if (orig_count > kMaxFlatInsns)
        return false;

    vector<CfgNode> nodes;
    int next_node_id = 0;
    const FuncBlockView view = build_block_view(unit->unit_id);

    if (view.valid && view.blocks.size() >= 2u && view.blocks.size() <= kMaxFlatNodes) {
        vector<const ObfBlock*> sorted_blocks;
        sorted_blocks.reserve(view.blocks.size());
        for (const auto& blk : view.blocks) {
            if (blk.first_slot >= 0 && static_cast<size_t>(blk.first_slot) < orig_count)
                sorted_blocks.push_back(&blk);
        }
        sort(sorted_blocks.begin(), sorted_blocks.end(),
             [](const ObfBlock* lhs, const ObfBlock* rhs) { return lhs->first_slot < rhs->first_slot; });

        nodes.reserve(sorted_blocks.size());
        for (const auto* blk : sorted_blocks) {
            const size_t lo = static_cast<size_t>(blk->first_slot);
            const size_t hi = min<size_t>(static_cast<size_t>(blk->last_slot), orig_count - 1u);
            if (lo > hi)
                continue;
            nodes.push_back(
                {next_node_id++, lo, hi, unit->instructions[lo].op_id, unit->instructions[hi].op_id, -1, -1});
        }
    }

    if (nodes.size() < 2u) {
        if (view.valid && view.blocks.size() > kMaxFlatNodes)
            return false;
        nodes.clear();
        next_node_id = 0;

        unordered_set<int> leaders;
        for (const auto& ins : unit->instructions) {
            const bool short_uncond =
                (ins.decoded->info.mnemonic == ZYDIS_MNEMONIC_JMP && ins.decoded->info.raw.imm->size == 8);
            if ((is_cond_branch(ins.decoded->info) || short_uncond) && ins.relative.target_unit_id == unit->unit_id)
                leaders.insert(ins.relative.target_op_id);
        }

        size_t span_begin = 0;
        for (size_t pos = 0; pos < orig_count; ++pos) {
            const auto& cur = unit->instructions[pos];
            const bool at_end = (pos + 1u == orig_count);
            const bool next_is_leader = !at_end && leaders.count(unit->instructions[pos + 1u].op_id) != 0u;
            const bool splits_after = cur.decoded->info.mnemonic == ZYDIS_MNEMONIC_RET ||
                                      (cur.is_ctrl_xfer && cur.decoded->info.mnemonic != ZYDIS_MNEMONIC_CALL);
            if (at_end || next_is_leader || splits_after) {
                nodes.push_back(
                    {next_node_id++, span_begin, pos, unit->instructions[span_begin].op_id, cur.op_id, -1, -1});
                span_begin = pos + 1u;
            }
        }
    }

    if (nodes.size() < 2u || nodes.size() > kMaxFlatNodes)
        return false;

    for (auto& node : nodes) {
        node.fallthrough_node = node.node_id + 1;
        const auto& term = unit->instructions[node.last_idx];
        if (!term.is_ctrl_xfer || !is_cond_branch(term.decoded->info))
            continue;
        for (const auto& cand : nodes) {
            if (cand.entry_op == term.relative.target_op_id) {
                node.branch_node = cand.node_id;
                break;
            }
        }
    }

    int state_reg = 0;
    if (view.valid) {
        const ZydisRegister dead = view.most_dead_reg(true);
        if (dead != ZYDIS_REGISTER_NONE) {
            const int idx = RegSet::reg_to_idx(dead);
            if (idx > 0 && idx != 4)
                state_reg = idx;
        }
    }

    Ent8FastRng rng{};
    const StateCipher cipher = StateCipher::generate(rng);

    unordered_set<uint32_t> seen_tokens;
    auto fresh_token = [&]() -> uint32_t {
        uint32_t tok = 0u;
        do {
            tok = rng();
        } while (tok == 0u || !seen_tokens.insert(tok).second);
        return tok;
    };

    vector<uint32_t> node_tokens(nodes.size(), 0u);
    for (size_t i = 0; i < nodes.size(); ++i)
        node_tokens[i] = fresh_token();

    // Preserve the original entry op_id on the dispatcher prologue so external branches stay valid.
    const int orig_entry_op = unit->instructions[0].op_id;
    const int moved_first_op = alloc_op_id();
    unit->instructions[0].op_id = moved_first_op;
    unit->instructions[0].is_first_instruction = false;
    nodes[0].entry_op = moved_first_op;
    if (nodes[0].first_idx == nodes[0].last_idx)
        nodes[0].exit_op = moved_first_op;

    vector<SwitchArm> arms;
    arms.reserve(nodes.size() + 4u);
    for (const auto& node : nodes)
        arms.push_back({node_tokens[node.node_id], (node.node_id == 0) ? moved_first_op : node.entry_op, -1});

    const size_t decoy_arms = min<size_t>(4u, max<size_t>(2u, nodes.size() / 2u));
    int fake_count = 0;
    for (size_t i = 0; i < decoy_arms; ++i) {
        const uint32_t fake_tok = fresh_token();
        if ((i & 1u) == 0u) {
            arms.push_back({fake_tok, -1, fake_count++});
        } else {
            const auto& alias = nodes[rng() % nodes.size()];
            arms.push_back({fake_tok, (alias.node_id == 0) ? moved_first_op : alias.entry_op, -1});
        }
    }
    shuffle(arms.begin(), arms.end(), rng);

    const int head_bid = (unit->instructions[0].block_id >= 0) ? unit->instructions[0].block_id : 0;
    vector<CodeInsn> rebuilt;
    rebuilt.reserve(orig_count + arms.size() * 5u + static_cast<size_t>(fake_count) * 7u + nodes.size() * 8u + 16u);

    auto emit_raw = [&](vector<uint8_t> code, int bid, int pinned_op = -1) -> int {
        CodeInsn ins{};
        ins.load(unit->unit_id, move(code));
        if (pinned_op != -1)
            ins.op_id = pinned_op;
        ins.block_id = bid;
        ins.is_first_instruction = false;
        const int id = ins.op_id;
        rebuilt.push_back(move(ins));
        return id;
    };

    auto emit_rel_jmp = [&](int bid, int target_op) {
        CodeInsn jmp{};
        jmp.load(unit->unit_id, {0xE9, 0x00, 0x00, 0x00, 0x00});
        jmp.block_id = bid;
        jmp.relative.target_unit_id = unit->unit_id;
        jmp.relative.target_op_id = target_op;
        rebuilt.push_back(move(jmp));
    };

    emit_raw(emit_push_idx(state_reg), head_bid, orig_entry_op);
    emit_raw({0x66, 0x9C}, head_bid);
    emit_raw(emit_mov32_imm(state_reg, cipher.encode(node_tokens[0])), head_bid);

    static const pair<uint8_t, uint8_t> kOpaquePairs[] = {{0x74, 0x75}, {0x72, 0x73}, {0x70, 0x71}, {0x78, 0x79}};
    const auto [op_a, op_b] = kOpaquePairs[rng() % 4u];
    CodeInsn gate{};
    gate.load(unit->unit_id, {0x90});
    gate.block_id = head_bid;
    gate.bytes = {op_a, 0x04, op_b, 0x02, 0x48, 0xB8};
    gate.decoded->info.length = 6;
    gate.decoded->info.mnemonic = ZYDIS_MNEMONIC_NOP;
    gate.orig_va = 0;
    gate.has_reloc = false;
    gate.is_ctrl_xfer = false;
    gate.relative.target_op_id = -1;
    const int dispatch_op = gate.op_id;
    rebuilt.push_back(move(gate));

    if (cipher.mode == 0u) {
        emit_raw(emit_alu32_imm(state_reg, 0xF0u, cipher.k1), head_bid);
        emit_raw(emit_imul32_self(state_reg, cipher.mul_inv), head_bid);
        emit_raw(emit_alu32_imm(state_reg, 0xF0u, cipher.k0), head_bid);
        emit_raw(emit_ror32_imm(state_reg, cipher.rot), head_bid);
    } else {
        emit_raw(emit_ror32_imm(state_reg, cipher.rot), head_bid);
        emit_raw(emit_alu32_imm(state_reg, 0xE8u, cipher.k1), head_bid);
        emit_raw(emit_alu32_imm(state_reg, 0xF0u, cipher.k0), head_bid);
        emit_raw(emit_imul32_self(state_reg, cipher.mul_inv), head_bid);
    }

    const size_t table_begin = rebuilt.size();
    const uint8_t skip_len = static_cast<uint8_t>(2 + ((state_reg < 8) ? 1 : 2) + 5);
    for (const auto& arm : arms) {
        emit_raw(emit_alu32_imm(state_reg, 0xF8u, arm.token), head_bid);
        emit_raw({0x75, skip_len}, head_bid);
        emit_raw({0x66, 0x9D}, head_bid);
        emit_raw(emit_pop_idx(state_reg), head_bid);
        emit_rel_jmp(head_bid, arm.dest_op);
    }
    const size_t table_end = rebuilt.size();
    emit_raw({0x0F, 0x0B}, head_bid);

    // Dead-branch decoy blocks keep decompiler CFGs noisy without ever executing.
    vector<int> decoy_ops;
    decoy_ops.reserve(static_cast<size_t>(fake_count));
    for (int di = 0; di < fake_count; ++di) {
        const uint32_t mul_d = rng() | 1u;
        const uint32_t key_d = rng();
        const uint8_t rot_d = static_cast<uint8_t>(1u + (rng() % 31u));
        const uint32_t bogus_next = node_tokens[rng() % nodes.size()];
        const int entry_id = emit_raw(emit_push_idx(state_reg), head_bid);
        emit_raw({0x66, 0x9C}, head_bid);
        if ((di & 1) == 0) {
            emit_raw(emit_alu32_imm(state_reg, 0xF0u, key_d), head_bid);
            emit_raw(emit_imul32_self(state_reg, mul_d), head_bid);
            emit_raw(emit_ror32_imm(state_reg, rot_d), head_bid);
        } else {
            emit_raw(emit_alu32_imm(state_reg, 0xC0u, key_d), head_bid);
            emit_raw(emit_ror32_imm(state_reg, rot_d), head_bid);
            emit_raw(emit_imul32_self(state_reg, mul_d), head_bid);
        }
        emit_raw(emit_mov32_imm(state_reg, cipher.encode(bogus_next)), head_bid);
        emit_rel_jmp(head_bid, dispatch_op);
        decoy_ops.push_back(entry_id);
    }

    size_t arm_idx = 0u;
    for (size_t idx = table_begin; idx < table_end; ++idx) {
        const auto mnem = rebuilt[idx].decoded->info.mnemonic;
        if (mnem == ZYDIS_MNEMONIC_JNZ) {
            rebuilt[idx].relative.target_unit_id = unit->unit_id;
            rebuilt[idx].relative.target_op_id = rebuilt[idx + 4u].op_id;
        } else if (mnem == ZYDIS_MNEMONIC_JMP && arm_idx < arms.size()) {
            const int d_idx = arms[arm_idx++].decoy_idx;
            if (d_idx >= 0 && static_cast<size_t>(d_idx) < decoy_ops.size()) {
                rebuilt[idx].relative.target_unit_id = unit->unit_id;
                rebuilt[idx].relative.target_op_id = decoy_ops[static_cast<size_t>(d_idx)];
            }
        }
    }

    auto emit_state_hop = [&](int bid, uint32_t next_tok) -> int {
        const int hop_op = emit_raw(emit_push_idx(state_reg), bid);
        emit_raw({0x66, 0x9C}, bid);
        emit_raw(emit_mov32_imm(state_reg, cipher.encode(next_tok)), bid);
        emit_rel_jmp(bid, dispatch_op);
        return hop_op;
    };

    for (const auto& node : nodes) {
        for (size_t idx = node.first_idx; idx <= node.last_idx; ++idx)
            rebuilt.push_back(move(unit->instructions[idx]));

        auto& last_ins = rebuilt.back();
        const auto last_mn = last_ins.decoded->info.mnemonic;
        if (last_mn == ZYDIS_MNEMONIC_RET || last_mn == ZYDIS_MNEMONIC_JMP || last_mn == ZYDIS_MNEMONIC_UD2 ||
            last_mn == ZYDIS_MNEMONIC_INT3)
            continue;
        if (node.fallthrough_node < 0 || static_cast<size_t>(node.fallthrough_node) >= nodes.size())
            continue;

        const int tail_bid = last_ins.block_id;
        if (is_cond_branch(last_ins.decoded->info) && node.branch_node >= 0 &&
            static_cast<size_t>(node.branch_node) < nodes.size()) {
            const size_t jcc_pos = rebuilt.size() - 1u;
            emit_state_hop(tail_bid, node_tokens[static_cast<size_t>(node.fallthrough_node)]);
            const int taken_op = emit_state_hop(tail_bid, node_tokens[static_cast<size_t>(node.branch_node)]);
            rebuilt[jcc_pos].relative.target_unit_id = unit->unit_id;
            rebuilt[jcc_pos].relative.target_op_id = taken_op;
        } else {
            emit_state_hop(tail_bid, node_tokens[static_cast<size_t>(node.fallthrough_node)]);
        }
    }

    unit->instructions = move(rebuilt);
    unit->is_flattened = true;
    return true;
}
