#include "../Core/ent8_engine.hpp"
#include "bb_driver.hpp"
#include <random>
#include <algorithm>
#include <unordered_set>
using namespace std;
static bool is_jmp_conditional(ZydisDecodedInstruction instr) {
    auto m = instr.mnemonic;
    return (m >= ZYDIS_MNEMONIC_JB  && m <= ZYDIS_MNEMONIC_JLE) ||
           (m >= ZYDIS_MNEMONIC_JNB && m <= ZYDIS_MNEMONIC_JZ);
}
static vector<uint8_t> enc_push(int i) {
    if (i < 8) return { (uint8_t)(0x50 + i) };
    return { 0x41, (uint8_t)(0x50 + i - 8) };
}
static vector<uint8_t> enc_pop(int i) {
    if (i < 8) return { (uint8_t)(0x58 + i) };
    return { 0x41, (uint8_t)(0x58 + i - 8) };
}
static vector<uint8_t> enc_mov32(int i, uint32_t v) {
    vector<uint8_t> o;
    if (i >= 8)
        o.push_back(0x41);
    o.push_back((uint8_t)(0xB8 + (i & 7)));
    o.push_back(v); o.push_back(v>>8); o.push_back(v>>16); o.push_back(v>>24);
    return o;
}
static vector<uint8_t> enc_cmp32(int i, uint32_t v) {
    vector<uint8_t> o;
    if (i >= 8)
        o.push_back(0x41);
    o.push_back(0x81);
    o.push_back((uint8_t)(0xF8 + (i & 7)));
    o.push_back(v); o.push_back(v>>8); o.push_back(v>>16); o.push_back(v>>24);
    return o;
}
static vector<uint8_t> enc_xor32(int i, uint32_t v) {
    vector<uint8_t> o;
    if (i >= 8)
        o.push_back(0x41);
    o.push_back(0x81);
    o.push_back((uint8_t)(0xF0 + (i & 7)));
    o.push_back(v); o.push_back(v>>8); o.push_back(v>>16); o.push_back(v>>24);
    return o;
}
bool obfuscator::flatten_control_flow(
        vector<obfuscator::function_t>::iterator& func)
{
    struct block_t {
        int block_id;
        vector<obfuscator::instruction_t> instructions;
        int next_block;
        int dst_block = -1;
    };
    vector<block_t> blocks;
    int block_iterator = 0;
    FuncBlockView view = build_block_view(func->func_id);
    if (view.valid && view.blocks.size() >= 2) {
        vector<const ObfBlock*> ordered;
        ordered.reserve(view.blocks.size());
        for (const auto& ob : view.blocks)
            if (ob.first_slot >= 0 && ob.first_slot < (int)func->instructions.size())
                ordered.push_back(&ob);
        sort(ordered.begin(), ordered.end(),
                  [](const ObfBlock* a, const ObfBlock* b){
                      return a->first_slot < b->first_slot; });
        for (const auto* ob : ordered) {
            block_t blk;
            blk.block_id = block_iterator++;
            for (int s = ob->first_slot;
                 s <= ob->last_slot && s < (int)func->instructions.size(); ++s)
                blk.instructions.push_back(func->instructions[s]);
            if (!blk.instructions.empty())
                blocks.push_back(move(blk));
        }
    }
    if (blocks.size() < 2) {
        blocks.clear();
        block_iterator = 0;
        vector<int> block_starts;
        for (auto ins = func->instructions.begin();
             ins != func->instructions.end(); ins++)
        {
            if (is_jmp_conditional(ins->zyinstr.info) ||
                (ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JMP &&
                 ins->zyinstr.info.raw.imm->size == 8))
            {
                if (ins->relative.target_func_id == func->func_id)
                    block_starts.push_back(ins->relative.target_inst_id);
            }
        }
        block_t block;
        for (auto ins = func->instructions.begin();
             ins != func->instructions.end(); ins++)
        {
            block.instructions.push_back(*ins);
            auto next = ins + 1;
            if (next != func->instructions.end()) {
                if (find(block_starts.begin(), block_starts.end(),
                              next->inst_id) != block_starts.end())
                {
                    block.block_id = block_iterator++;
                    blocks.push_back(block);
                    block.instructions.clear();
                    continue;
                }
            } else {
                block.block_id = block_iterator++;
                blocks.push_back(block);
                block.instructions.clear();
                continue;
            }
            if (ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_RET ||
                (ins->isjmpcall &&
                 ins->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_CALL))
            {
                block.block_id = block_iterator++;
                blocks.push_back(block);
                block.instructions.clear();
            }
        }
    }
    if (blocks.size() < 2)
        return false;
    for (auto cur = blocks.begin(); cur != blocks.end(); cur++) {
        auto& last = cur->instructions.back();
        cur->next_block = cur->block_id + 1;
        if (last.isjmpcall && is_jmp_conditional(last.zyinstr.info)) {
            for (auto cur2 = blocks.begin(); cur2 != blocks.end(); cur2++) {
                if (cur2->instructions.front().inst_id ==
                    last.relative.target_inst_id)
                {
                    cur->dst_block = cur2->block_id;
                    break;
                }
            }
        }
    }
    int disp_idx = 0;
    if (view.valid) {
        ZydisRegister dr = view.most_dead_reg(true);
        if (dr != ZYDIS_REGISTER_NONE) {
            int idx = RegSet::reg_to_idx(dr);
            if (idx > 0 && idx != 4)
                disp_idx = idx;
        }
    }
    mt19937 rng(random_device{}());
    // Assign each basic block a unique non-zero 32-bit opaque state token and
    // mask all state transitions with a per-function XOR key so sequential
    // 0, 1, 2... dispatcher constants never appear in the binary.
    uint32_t state_mask = rng();
    if (state_mask == 0u) state_mask = 0xA5C35A3Cu;
    vector<uint32_t> state_tokens(blocks.size(), 0u);
    {
        unordered_set<uint32_t> used_tokens;
        for (size_t bi = 0; bi < blocks.size(); ++bi) {
            uint32_t tok = 0u;
            do { tok = rng(); } while (tok == 0u || !used_tokens.insert(tok).second);
            state_tokens[bi] = tok;
        }
    }
    shuffle(blocks.begin(), blocks.end(), rng);
    int first_inst_id = func->instructions.begin()->inst_id;
    int new_id        = this->instruction_id++;
    func->instructions.begin()->inst_id              = new_id;
    func->instructions.begin()->is_first_instruction = false;
    instruction_t push_disp{};
    push_disp.load(func->func_id, enc_push(disp_idx));
    push_disp.inst_id              = first_inst_id;
    push_disp.is_first_instruction = false;
    auto it = func->instructions.insert(func->instructions.begin(), push_disp);
    instruction_t push_f{};
    push_f.load(func->func_id, { 0x66, 0x9C });
    it = func->instructions.insert(it + 1, push_f);
    instruction_t mov_disp_0{};
    mov_disp_0.load(func->func_id, enc_mov32(disp_idx, state_tokens[0] ^ state_mask));
    it = func->instructions.insert(it + 1, mov_disp_0);
    // Dispatcher entry point: unmask the incoming state token
    instruction_t xor_mask{};
    xor_mask.load(func->func_id, enc_xor32(disp_idx, state_mask));
    const int dispatcher_entry_id = xor_mask.inst_id;
    it = func->instructions.insert(it + 1, xor_mask);
    for (auto cur = blocks.begin(); cur != blocks.end(); cur++) {
        instruction_t cmp_disp{};
        cmp_disp.load(func->func_id, enc_cmp32(disp_idx, state_tokens[cur->block_id]));
        uint8_t jne_ofs = 2 + (disp_idx < 8 ? 1 : 2) + 5;
        instruction_t jne{};
        jne.load(func->func_id, { 0x75, jne_ofs });
        instruction_t pop_f{};
        pop_f.load(func->func_id, { 0x66, 0x9D });
        instruction_t pop_disp{};
        pop_disp.load(func->func_id, enc_pop(disp_idx));
        instruction_t jmp{};
        jmp.load(func->func_id, { 0xE9, 0x00, 0x00, 0x00, 0x00 });
        jmp.relative.target_func_id = func->func_id;
        jmp.relative.target_inst_id = cur->block_id == 0
                                      ? new_id
                                      : cur->instructions.front().inst_id;
        it = func->instructions.insert(it + 1,
                                       { cmp_disp, jne, pop_f, pop_disp, jmp });
        it = it + 4;
    }
    for (auto inst = func->instructions.begin(); inst != it + 1; inst++) {
        if (inst->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JNZ) {
            auto dst = inst + 4;
            inst->relative.target_func_id = func->func_id;
            inst->relative.target_inst_id = dst->inst_id;
        }
    }
    for (auto cur = blocks.begin(); cur != blocks.end(); cur++) {
        const int last_id = (cur->block_id == 0 && cur->instructions.size() == 1)
                            ? new_id
                            : cur->instructions.back().inst_id;
        auto last_instruction = find_if(
                func->instructions.begin(), func->instructions.end(),
                [&](const obfuscator::instruction_t& x){
                    return x.inst_id == last_id; });
        if (last_instruction == func->instructions.end())
            continue;
        auto last_mnem = last_instruction->zyinstr.info.mnemonic;
        if (last_mnem == ZYDIS_MNEMONIC_RET || last_mnem == ZYDIS_MNEMONIC_JMP ||
            last_mnem == ZYDIS_MNEMONIC_UD2 || last_mnem == ZYDIS_MNEMONIC_INT3)
            continue;
        auto next_block = find_if(blocks.begin(), blocks.end(),
                                       [&](const block_t b){ return b.block_id == cur->next_block; });
        if (next_block == blocks.end())
            continue;
        if (is_jmp_conditional(last_instruction->zyinstr.info) &&
            cur->dst_block != -1)
        {
            auto dst_block = find_if(blocks.begin(), blocks.end(),
                                          [&](const block_t b){ return b.block_id == cur->dst_block; });
            {
                instruction_t pr{}; pr.load(func->func_id, enc_push(disp_idx));
                instruction_t pf{}; pf.load(func->func_id, { 0x66, 0x9C });
                instruction_t mv{}; mv.load(func->func_id,
                                            enc_mov32(disp_idx, state_tokens[next_block->block_id] ^ state_mask));
                instruction_t jm{}; jm.load(func->func_id,
                                            { 0xE9, 0x00, 0x00, 0x00, 0x00 });
                jm.relative.target_func_id = func->func_id;
                jm.relative.target_inst_id = dispatcher_entry_id;
                last_instruction = func->instructions.insert(
                        last_instruction + 1, { pr, pf, mv, jm });
                last_instruction = last_instruction + 3;
            }
            {
                instruction_t pr{}; pr.load(func->func_id, enc_push(disp_idx));
                instruction_t pf{}; pf.load(func->func_id, { 0x66, 0x9C });
                instruction_t mv{}; mv.load(func->func_id,
                                            enc_mov32(disp_idx, state_tokens[dst_block->block_id] ^ state_mask));
                instruction_t jm{}; jm.load(func->func_id,
                                            { 0xE9, 0x00, 0x00, 0x00, 0x00 });
                jm.relative.target_func_id = func->func_id;
                jm.relative.target_inst_id = dispatcher_entry_id;
                last_instruction = func->instructions.insert(
                        last_instruction + 1, { pr, pf, mv, jm });
                last_instruction = last_instruction + 3;
            }
            last_instruction = last_instruction - 8;
            last_instruction->relative.target_inst_id =
                    (last_instruction + 5)->inst_id;
        } else {
            instruction_t pr{}; pr.load(func->func_id, enc_push(disp_idx));
            instruction_t pf{}; pf.load(func->func_id, { 0x66, 0x9C });
            instruction_t mv{}; mv.load(func->func_id,
                                        enc_mov32(disp_idx, state_tokens[next_block->block_id] ^ state_mask));
            instruction_t jm{}; jm.load(func->func_id,
                                        { 0xE9, 0x00, 0x00, 0x00, 0x00 });
            jm.relative.target_func_id = func->func_id;
            jm.relative.target_inst_id = dispatcher_entry_id;
            auto iit = func->instructions.insert(
                    last_instruction + 1, { pr, pf, mv, jm });
            iit = iit + 3;
        }
    }
    return true;
}