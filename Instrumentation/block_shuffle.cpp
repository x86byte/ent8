#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"

static bool never_falls_through(const obfuscator::instruction_t& ins) {
    auto m = ins.zyinstr.info.mnemonic;
    return m == ZYDIS_MNEMONIC_JMP || m == ZYDIS_MNEMONIC_RET;
}

bool obfuscator::shuffle_basic_blocks(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    const FuncAnalysis* fa)
{
    if (!fa || fa->blocks.size() < 3) return false;

    const uint64_t buf_base = (uint64_t)pe->buffer()->data();

    std::vector<int> instr_block(func_iter->instructions.size(), -1);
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

    std::vector<int> fallthrough(fa->blocks.size(), -1);
    for (size_t bid = 0; bid < fa->blocks.size(); bid++) {
        int last_real_idx = -1;
        for (int i = (int)func_iter->instructions.size() - 1; i >= 0; i--) {
            if (instr_block[i] == (int)bid && func_iter->instructions[i].runtime_address > 0) {
                last_real_idx = i; break;
            }
        }
        if (last_real_idx < 0) continue;
        auto& last = func_iter->instructions[last_real_idx];
        if (never_falls_through(last)) continue;
        for (size_t i = last_real_idx + 1; i < func_iter->instructions.size(); i++) {
            if (func_iter->instructions[i].runtime_address > 0) {
                fallthrough[bid] = instr_block[i];
                break;
            }
        }
    }

    std::vector<std::vector<instruction_t>> block_instrs(fa->blocks.size());
    for (size_t i = 0; i < func_iter->instructions.size(); i++) {
        int bid = instr_block[i];
        if (bid >= 0 && bid < (int)block_instrs.size()) {
            block_instrs[bid].push_back(std::move(func_iter->instructions[i]));
        }
    }

    std::vector<bool> is_ft_succ(fa->blocks.size(), false);
    for (size_t bid = 0; bid < fa->blocks.size(); bid++) {
        if (fallthrough[bid] >= 0) is_ft_succ[fallthrough[bid]] = true;
    }

    std::vector<std::vector<int>> chains;
    std::vector<bool> placed(fa->blocks.size(), false);

    auto build_chain = [&](int start) -> std::vector<int> {
        std::vector<int> chain;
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

    std::vector<int> roots;
    for (size_t bid = 1; bid < fa->blocks.size(); bid++) {
        if (!placed[bid] && !is_ft_succ[bid]) roots.push_back((int)bid);
    }

    while (!roots.empty()) {
        int ri = rand() % (int)roots.size();
        int root = roots[ri];
        roots.erase(roots.begin() + ri);
        chains.push_back(build_chain(root));
    }

    std::vector<int> leftover;
    for (size_t bid = 1; bid < fa->blocks.size(); bid++) {
        if (!placed[bid]) leftover.push_back((int)bid);
    }
    while (!leftover.empty()) {
        int li = rand() % (int)leftover.size();
        int bid = leftover[li];
        leftover.erase(leftover.begin() + li);
        chains.push_back({bid});
    }

    std::vector<int> order;
    order.reserve(fa->blocks.size());
    for (auto& chain : chains) {
        for (int bid : chain) order.push_back(bid);
    }

    std::vector<instruction_t> new_instrs;
    new_instrs.reserve(func_iter->instructions.size());
    for (int bid : order) {
        for (auto& ins : block_instrs[bid]) {
            new_instrs.push_back(std::move(ins));
        }
    }
    func_iter->instructions = std::move(new_instrs);

    func_iter->inst_id_index.clear();
    for (size_t i = 0; i < func_iter->instructions.size(); i++) {
        func_iter->inst_id_index[func_iter->instructions[i].inst_id] = i;
    }

    return true;
}
