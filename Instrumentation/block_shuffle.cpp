#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
#include <random>
#include <algorithm>
using namespace std;

static bool never_falls_through(const obfuscator::instruction_t& ins) {
    auto m = ins.zyinstr.info.mnemonic;
    return m == ZYDIS_MNEMONIC_JMP || m == ZYDIS_MNEMONIC_RET ||
           m == ZYDIS_MNEMONIC_UD2 || m == ZYDIS_MNEMONIC_INT3;
}

// Emits an unreachable overlapping-opcode dead barrier placed ONLY after an
// unconditional JMP/RET/UD2 at the end of a shuffled chain, breaking linear
// sweep and function-boundary heuristics between chains.
static obfuscator::instruction_t make_inter_chain_barrier(int fid, int bid, mt19937& rng) {
    static const vector<uint8_t> barriers[] = {
        { 0x0F, 0x0B, 0x48, 0xB8 },                         // ud2 + rogue mov rax, imm64
        { 0xCC, 0xE8, 0x11, 0x22, 0x33, 0x00, 0x48, 0x81 }, // int3 + fake call + rogue prefix
        { 0x0F, 0x0B, 0x81, 0xEC, 0x88, 0x13, 0x00, 0x00, 0x0F, 0x85 }, // ud2 + fake sub esp + rogue jnz
        { 0xCC, 0x5D, 0xC3, 0xFF, 0x25 },                   // int3 + fake pop rbp; ret + rogue jmp [rip+]
    };
    const auto& blob = barriers[rng() % 4];
    obfuscator::instruction_t ni{};
    ni.load(fid, { 0x90 });
    ni.block_id                = bid;
    ni.raw_bytes               = blob;
    ni.zyinstr.info.length     = (ZyanU8)blob.size();
    ni.zyinstr.info.mnemonic   = ZYDIS_MNEMONIC_NOP;
    ni.runtime_address         = 0;
    ni.has_relative            = false;
    ni.isjmpcall               = false;
    ni.relative.target_inst_id = -1;
    return ni;
}

bool obfuscator::shuffle_basic_blocks(
    vector<obfuscator::function_t>::iterator& func_iter,
    const FuncAnalysis* fa)
{
    if (!fa || fa->blocks.size() < 3 || func_iter->instructions.empty())
        return false;

    const uint64_t buf_base = (uint64_t)pe->buffer()->data();
    const int n_blocks      = (int)fa->blocks.size();

    // Verify all instructions map cleanly to contiguous per-block runs using
    // preserved instruction_t::block_id tags so mutated block heads are never split.
    vector<int> instr_block(func_iter->instructions.size(), -1);
    int last_bid = 0;
    for (size_t i = 0; i < func_iter->instructions.size(); ++i) {
        const auto& ins = func_iter->instructions[i];
        int bid = ins.block_id;
        if (bid < 0 && ins.runtime_address > 0) {
            const InstrInfo* ii = fa->get(ins.runtime_address - buf_base);
            if (ii && ii->block_id >= 0 && ii->block_id < n_blocks)
                bid = ii->block_id;
        }
        if (bid < 0 || bid >= n_blocks)
            bid = last_bid;
        instr_block[i] = bid;
        last_bid = bid;
    }

    // Ensure each block_id appears as at most one contiguous span in the instruction
    // vector; if any earlier transform interleaved block spans, abort safely.
    {
        vector<bool> finished_block(n_blocks, false);
        int prev_b = instr_block[0];
        for (size_t i = 1; i < instr_block.size(); ++i) {
            int cur_b = instr_block[i];
            if (cur_b != prev_b) {
                if (finished_block[cur_b])
                    return false;
                finished_block[prev_b] = true;
                prev_b = cur_b;
            }
        }
    }

    vector<vector<instruction_t>> block_instrs(n_blocks);
    vector<int> last_slot_of_block(n_blocks, -1);
    for (size_t i = 0; i < func_iter->instructions.size(); ++i) {
        int bid = instr_block[i];
        last_slot_of_block[bid] = (int)i;
    }

    vector<int> fallthrough(n_blocks, -1);
    for (int bid = 0; bid < n_blocks; ++bid) {
        int lslot = last_slot_of_block[bid];
        if (lslot < 0)
            continue;
        const auto& actual_last = func_iter->instructions[lslot];
        if (never_falls_through(actual_last))
            continue;
        if (lslot + 1 < (int)func_iter->instructions.size()) {
            int next_bid = instr_block[lslot + 1];
            if (next_bid != bid)
                fallthrough[bid] = next_bid;
        }
    }

    for (size_t i = 0; i < func_iter->instructions.size(); ++i) {
        int bid = instr_block[i];
        block_instrs[bid].push_back(move(func_iter->instructions[i]));
    }

    vector<bool> is_ft_succ(n_blocks, false);
    for (int bid = 0; bid < n_blocks; ++bid) {
        if (fallthrough[bid] >= 0)
            is_ft_succ[fallthrough[bid]] = true;
    }

    vector<vector<int>> chains;
    vector<bool> placed(n_blocks, false);

    auto build_chain = [&](int start) -> vector<int> {
        vector<int> chain;
        int cur = start;
        while (cur >= 0 && !placed[cur]) {
            chain.push_back(cur);
            placed[cur] = true;
            cur = fallthrough[cur];
        }
        return chain;
    };

    // Keep the entry block's chain at offset 0 of the relocated function.
    int entry_bid = instr_block[0];
    chains.push_back(build_chain(entry_bid));

    mt19937 rng(random_device{}());

    vector<int> roots;
    for (int bid = 0; bid < n_blocks; ++bid) {
        if (!placed[bid] && !is_ft_succ[bid] && !block_instrs[bid].empty())
            roots.push_back(bid);
    }
    shuffle(roots.begin(), roots.end(), rng);
    for (int root : roots) {
        if (!placed[root])
            chains.push_back(build_chain(root));
    }

    vector<int> leftover;
    for (int bid = 0; bid < n_blocks; ++bid) {
        if (!placed[bid] && !block_instrs[bid].empty())
            leftover.push_back(bid);
    }
    shuffle(leftover.begin(), leftover.end(), rng);
    for (int bid : leftover) {
        if (!placed[bid])
            chains.push_back(build_chain(bid));
    }

    // If any non-final chain's tail block does not end in an unconditional transfer
    // (e.g. a trailing noreturn CALL block), pin that chain at the very end so it
    // can never fall into an unrelated basic block.
    int pinned_tail_idx = -1;
    for (size_t ci = 1; ci < chains.size(); ++ci) {
        int tail_bid = chains[ci].back();
        if (!block_instrs[tail_bid].empty() &&
            !never_falls_through(block_instrs[tail_bid].back()))
        {
            if (pinned_tail_idx != -1)
                return false;
            pinned_tail_idx = (int)ci;
        }
    }
    if (pinned_tail_idx != -1 && pinned_tail_idx != (int)chains.size() - 1) {
        swap(chains[pinned_tail_idx], chains.back());
        pinned_tail_idx = (int)chains.size() - 1;
    }

    size_t shuf_end = (pinned_tail_idx != -1) ? (chains.size() - 1) : chains.size();
    if (shuf_end > 2)
        shuffle(chains.begin() + 1, chains.begin() + shuf_end, rng);

    vector<instruction_t> new_instrs;
    new_instrs.reserve(func_iter->instructions.size() + chains.size());
    for (size_t ci = 0; ci < chains.size(); ++ci) {
        int tail_bid = chains[ci].back();
        for (int bid : chains[ci]) {
            for (auto& ins : block_instrs[bid])
                new_instrs.push_back(move(ins));
        }
        if (ci + 1 < chains.size() && !new_instrs.empty() &&
            never_falls_through(new_instrs.back()))
        {
            new_instrs.push_back(make_inter_chain_barrier(func_iter->func_id, tail_bid, rng));
        }
    }
    func_iter->instructions = move(new_instrs);

    func_iter->inst_id_index.clear();
    for (size_t i = 0; i < func_iter->instructions.size(); ++i)
        func_iter->inst_id_index[func_iter->instructions[i].inst_id] = i;

    return chains.size() > 1;
}
