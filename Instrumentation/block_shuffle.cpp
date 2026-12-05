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
static obfuscator::instruction_t make_inter_chain_barrier(int fid, mt19937& rng) {
    static const vector<uint8_t> barriers[] = {
        { 0x0F, 0x0B, 0x48, 0xB8 },                         // ud2 + rogue mov rax, imm64
        { 0xCC, 0xE8, 0x11, 0x22, 0x33, 0x00, 0x48, 0x81 }, // int3 + fake call + rogue prefix
        { 0x48, 0x81, 0xEC, 0x88, 0x13, 0x00, 0x00, 0x0F, 0x85 }, // fake sub rsp + rogue jnz
        { 0x5D, 0xC3, 0xFF, 0x25 },                         // fake pop rbp; ret + rogue jmp [rip+]
    };
    const auto& blob = barriers[rng() % 4];
    obfuscator::instruction_t ni{};
    ni.load(fid, { 0x90 });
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
    if (!fa || fa->blocks.size() < 3)
        return false;

    const uint64_t buf_base = (uint64_t)pe->buffer()->data();

    vector<int> instr_block(func_iter->instructions.size(), -1);
    int last_bid = 0;
    for (size_t i = 0; i < func_iter->instructions.size(); i++) {
        auto& ins = func_iter->instructions[i];
        if (ins.runtime_address > 0) {
            uint64_t rva = ins.runtime_address - buf_base;
            const InstrInfo* ii = fa->get(rva);
            if (ii && ii->block_id >= 0 && ii->block_id < (int)fa->blocks.size()) {
                instr_block[i] = ii->block_id;
                last_bid = ii->block_id;
            } else {
                instr_block[i] = last_bid;
            }
        } else {
            instr_block[i] = last_bid;
        }
    }

    vector<int> fallthrough(fa->blocks.size(), -1);
    for (size_t bid = 0; bid < fa->blocks.size(); bid++) {
        int last_real_idx = -1;
        for (int i = (int)func_iter->instructions.size() - 1; i >= 0; i--) {
            if (instr_block[i] == (int)bid && func_iter->instructions[i].runtime_address > 0) {
                last_real_idx = i; break;
            }
        }
        if (last_real_idx < 0)
            continue;
        auto& last = func_iter->instructions[last_real_idx];
        if (never_falls_through(last))
            continue;
        for (size_t i = last_real_idx + 1; i < func_iter->instructions.size(); i++) {
            if (func_iter->instructions[i].runtime_address > 0) {
                fallthrough[bid] = instr_block[i];
                break;
            }
        }
    }

    vector<vector<instruction_t>> block_instrs(fa->blocks.size());
    for (size_t i = 0; i < func_iter->instructions.size(); i++) {
        int bid = instr_block[i];
        if (bid >= 0 && bid < (int)block_instrs.size()) {
            block_instrs[bid].push_back(move(func_iter->instructions[i]));
        }
    }

    vector<bool> is_ft_succ(fa->blocks.size(), false);
    for (size_t bid = 0; bid < fa->blocks.size(); bid++) {
        if (fallthrough[bid] >= 0)
            is_ft_succ[fallthrough[bid]] = true;
    }

    vector<vector<int>> chains;
    vector<bool> placed(fa->blocks.size(), false);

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

    if (!placed[0]) {
        chains.push_back(build_chain(0));
    }

    mt19937 rng(random_device{}());

    vector<int> roots;
    for (size_t bid = 1; bid < fa->blocks.size(); bid++) {
        if (!placed[bid] && !is_ft_succ[bid])
            roots.push_back((int)bid);
    }
    shuffle(roots.begin(), roots.end(), rng);
    for (int root : roots) {
        if (!placed[root])
            chains.push_back(build_chain(root));
    }

    vector<int> leftover;
    for (size_t bid = 1; bid < fa->blocks.size(); bid++) {
        if (!placed[bid])
            leftover.push_back((int)bid);
    }
    shuffle(leftover.begin(), leftover.end(), rng);
    for (int bid : leftover) {
        chains.push_back({bid});
    }

    // Shuffle all non-entry chains together for maximum layout entropy per build.
    if (chains.size() > 2) {
        shuffle(chains.begin() + 1, chains.end(), rng);
    }

    vector<instruction_t> new_instrs;
    new_instrs.reserve(func_iter->instructions.size() + chains.size());
    for (size_t ci = 0; ci < chains.size(); ++ci) {
        for (int bid : chains[ci]) {
            for (auto& ins : block_instrs[bid]) {
                new_instrs.push_back(move(ins));
            }
        }
        if (ci + 1 < chains.size() && !new_instrs.empty() &&
            never_falls_through(new_instrs.back()))
        {
            new_instrs.push_back(make_inter_chain_barrier(func_iter->func_id, rng));
        }
    }
    func_iter->instructions = move(new_instrs);

    func_iter->inst_id_index.clear();
    for (size_t i = 0; i < func_iter->instructions.size(); i++) {
        func_iter->inst_id_index[func_iter->instructions[i].inst_id] = i;
    }

    return true;
}
