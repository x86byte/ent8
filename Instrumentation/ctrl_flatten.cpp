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

static uint32_t rotl32(uint32_t x, uint8_t r) {
    return (x << r) | (x >> (32u - r));
}

// Exact multiplicative inverse modulo 2^32 for odd m via Newton-Raphson.
static uint32_t modinv32(uint32_t m) {
    uint32_t inv = 1u;
    for (int i = 0; i < 5; ++i)
        inv *= (2u - m * inv);
    return inv;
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
    o.push_back((uint8_t)(v));
    o.push_back((uint8_t)(v >> 8));
    o.push_back((uint8_t)(v >> 16));
    o.push_back((uint8_t)(v >> 24));
    return o;
}
static vector<uint8_t> enc_cmp32(int i, uint32_t v) {
    vector<uint8_t> o;
    if (i >= 8)
        o.push_back(0x41);
    o.push_back(0x81);
    o.push_back((uint8_t)(0xF8 + (i & 7)));
    o.push_back((uint8_t)(v));
    o.push_back((uint8_t)(v >> 8));
    o.push_back((uint8_t)(v >> 16));
    o.push_back((uint8_t)(v >> 24));
    return o;
}
static vector<uint8_t> enc_xor32(int i, uint32_t v) {
    vector<uint8_t> o;
    if (i >= 8)
        o.push_back(0x41);
    o.push_back(0x81);
    o.push_back((uint8_t)(0xF0 + (i & 7)));
    o.push_back((uint8_t)(v));
    o.push_back((uint8_t)(v >> 8));
    o.push_back((uint8_t)(v >> 16));
    o.push_back((uint8_t)(v >> 24));
    return o;
}
static vector<uint8_t> enc_imul32(int i, uint32_t v) {
    vector<uint8_t> o;
    if (i >= 8)
        o.push_back(0x45); // REX.R | REX.B (32-bit)
    o.push_back(0x69);
    o.push_back((uint8_t)(0xC0 | ((i & 7) << 3) | (i & 7)));
    o.push_back((uint8_t)(v));
    o.push_back((uint8_t)(v >> 8));
    o.push_back((uint8_t)(v >> 16));
    o.push_back((uint8_t)(v >> 24));
    return o;
}
static vector<uint8_t> enc_ror32(int i, uint8_t r) {
    vector<uint8_t> o;
    if (i >= 8)
        o.push_back(0x41);
    o.push_back(0xC1);
    o.push_back((uint8_t)(0xC8 + (i & 7)));
    o.push_back(r);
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

    // Per-function 4-stage bijective ARX + odd-multiply state cipher:
    //   encode(tok) = ((rotl32(tok, rot) ^ k1) * mul) ^ k2
    //   decode(s)   = ror32(((s ^ k2) * mul_inv) ^ k1, rot)
    mt19937 rng(random_device{}());
    uint32_t k1  = rng(); if (k1 == 0u) k1 = 0xA5C35A3Cu;
    uint32_t k2  = rng(); if (k2 == 0u) k2 = 0x3C5AA5C3u;
    uint32_t mul = rng() | 1u;
    if (mul == 1u) mul = 0x9E3779B1u;
    uint32_t mul_inv = modinv32(mul);
    uint8_t  rot = (uint8_t)(1u + (rng() % 31u));

    auto encode_state = [&](uint32_t tok) -> uint32_t {
        return ((rotl32(tok, rot) ^ k1) * mul) ^ k2;
    };

    vector<uint32_t> state_tokens(blocks.size(), 0u);
    unordered_set<uint32_t> used_tokens;
    for (size_t bi = 0; bi < blocks.size(); ++bi) {
        uint32_t tok = 0u;
        do { tok = rng(); } while (tok == 0u || !used_tokens.insert(tok).second);
        state_tokens[bi] = tok;
    }

    int first_inst_id = func->instructions.begin()->inst_id;
    int new_id        = this->instruction_id++;
    func->instructions.begin()->inst_id              = new_id;
    func->instructions.begin()->is_first_instruction = false;

    // Build dispatcher entries: all real blocks + 2..4 bogus decoy cases
    // whose tokens are never produced at runtime. Half of the decoys route
    // into synthetic fake basic blocks that execute realistic ALU/state work
    // and loop back to the dispatcher, polluting decompiler CFGs.
    struct disp_entry_t {
        uint32_t token;
        int      target_inst_id;
        int      fake_block_idx = -1;
    };
    vector<disp_entry_t> disp_entries;
    disp_entries.reserve(blocks.size() + 4);
    for (const auto& blk : blocks) {
        int tid = (blk.block_id == 0) ? new_id : blk.instructions.front().inst_id;
        disp_entries.push_back({ state_tokens[blk.block_id], tid, -1 });
    }
    size_t num_decoys = min<size_t>(4, max<size_t>(2, blocks.size() / 2));
    int fake_blocks_needed = 0;
    for (size_t di = 0; di < num_decoys; ++di) {
        uint32_t fake_tok = 0u;
        do { fake_tok = rng(); } while (fake_tok == 0u || !used_tokens.insert(fake_tok).second);
        if ((di & 1u) == 0u) {
            disp_entries.push_back({ fake_tok, -1, fake_blocks_needed++ });
        } else {
            const auto& target_blk = blocks[rng() % blocks.size()];
            int tid = (target_blk.block_id == 0) ? new_id : target_blk.instructions.front().inst_id;
            disp_entries.push_back({ fake_tok, tid, -1 });
        }
    }
    shuffle(disp_entries.begin(), disp_entries.end(), rng);

    const int entry_bid = func->instructions.front().block_id >= 0
                        ? func->instructions.front().block_id : 0;

    instruction_t push_disp{};
    push_disp.load(func->func_id, enc_push(disp_idx));
    push_disp.inst_id              = first_inst_id;
    push_disp.block_id             = entry_bid;
    push_disp.is_first_instruction = false;
    auto it = func->instructions.insert(func->instructions.begin(), push_disp);
    instruction_t push_f{};
    push_f.load(func->func_id, { 0x66, 0x9C });
    push_f.block_id = entry_bid;
    it = func->instructions.insert(it + 1, push_f);
    instruction_t mov_disp_0{};
    mov_disp_0.load(func->func_id, enc_mov32(disp_idx, encode_state(state_tokens[0])));
    mov_disp_0.block_id = entry_bid;
    it = func->instructions.insert(it + 1, mov_disp_0);

    // Dispatcher entry: atomic complementary-Jcc overlapping anti-disasm gadget
    // followed by the 4-stage inverse state cipher (XOR -> IMUL -> XOR -> ROR).
    static const pair<uint8_t, uint8_t> kPairs[] = {
        { 0x74, 0x75 }, { 0x72, 0x73 }, { 0x70, 0x71 }, { 0x78, 0x79 }
    };
    auto [jc1, jc2] = kPairs[rng() % 4];
    instruction_t disp_desync{};
    disp_desync.load(func->func_id, { 0x90 });
    disp_desync.block_id                = entry_bid;
    disp_desync.raw_bytes               = { jc1, 0x04, jc2, 0x02, 0x48, 0xB8 };
    disp_desync.zyinstr.info.length     = 6;
    disp_desync.zyinstr.info.mnemonic   = ZYDIS_MNEMONIC_NOP;
    disp_desync.runtime_address         = 0;
    disp_desync.has_relative            = false;
    disp_desync.isjmpcall               = false;
    disp_desync.relative.target_inst_id = -1;
    const int dispatcher_entry_id = disp_desync.inst_id;
    it = func->instructions.insert(it + 1, disp_desync);

    instruction_t dec_xor2{};  dec_xor2.load(func->func_id, enc_xor32(disp_idx, k2));   dec_xor2.block_id = entry_bid;
    instruction_t dec_imul{};  dec_imul.load(func->func_id, enc_imul32(disp_idx, mul_inv)); dec_imul.block_id = entry_bid;
    instruction_t dec_xor1{};  dec_xor1.load(func->func_id, enc_xor32(disp_idx, k1));   dec_xor1.block_id = entry_bid;
    instruction_t dec_ror{};   dec_ror.load(func->func_id, enc_ror32(disp_idx, rot));   dec_ror.block_id  = entry_bid;
    it = func->instructions.insert(it + 1, { dec_xor2, dec_imul, dec_xor1, dec_ror });
    it = it + 3;

    const size_t cases_start_idx = (size_t)(it - func->instructions.begin()) + 1;
    for (const auto& entry : disp_entries) {
        instruction_t cmp_disp{};
        cmp_disp.load(func->func_id, enc_cmp32(disp_idx, entry.token));
        cmp_disp.block_id = entry_bid;
        uint8_t jne_ofs = (uint8_t)(2 + (disp_idx < 8 ? 1 : 2) + 5);
        instruction_t jne{};
        jne.load(func->func_id, { 0x75, jne_ofs });
        jne.block_id = entry_bid;
        instruction_t pop_f{};
        pop_f.load(func->func_id, { 0x66, 0x9D });
        pop_f.block_id = entry_bid;
        instruction_t pop_disp{};
        pop_disp.load(func->func_id, enc_pop(disp_idx));
        pop_disp.block_id = entry_bid;
        instruction_t jmp{};
        jmp.load(func->func_id, { 0xE9, 0x00, 0x00, 0x00, 0x00 });
        jmp.block_id                = entry_bid;
        jmp.relative.target_func_id = func->func_id;
        jmp.relative.target_inst_id = entry.target_inst_id;
        it = func->instructions.insert(it + 1,
                                       { cmp_disp, jne, pop_f, pop_disp, jmp });
        it = it + 4;
    }
    // Trap sentinel after the last dispatcher case so no JNZ ever falls through.
    instruction_t disp_trap{};
    disp_trap.load(func->func_id, { 0x0F, 0x0B });
    disp_trap.block_id = entry_bid;
    it = func->instructions.insert(it + 1, disp_trap);
    const size_t cases_end_idx = (size_t)(it - func->instructions.begin());

    // Emit realistic synthetic fake basic blocks right after the trap sentinel
    // and wire decoy dispatcher cases to jump into them. Never executed at runtime.
    vector<int> fake_block_entry_ids;
    fake_block_entry_ids.reserve(fake_blocks_needed);
    for (int fi = 0; fi < fake_blocks_needed; ++fi) {
        uint32_t c1 = rng() | 1u;
        uint32_t c2 = rng();
        uint8_t  r1 = (uint8_t)(1u + (rng() % 31u));
        uint32_t next_fake_tok = state_tokens[rng() % blocks.size()];
        instruction_t f0{}; f0.load(func->func_id, enc_push(disp_idx));  f0.block_id = entry_bid;
        instruction_t f1{}; f1.load(func->func_id, { 0x66, 0x9C });      f1.block_id = entry_bid;
        instruction_t f2{}; f2.load(func->func_id, enc_xor32(disp_idx, c2));  f2.block_id = entry_bid;
        instruction_t f3{}; f3.load(func->func_id, enc_imul32(disp_idx, c1)); f3.block_id = entry_bid;
        instruction_t f4{}; f4.load(func->func_id, enc_ror32(disp_idx, r1));  f4.block_id = entry_bid;
        instruction_t f5{}; f5.load(func->func_id, enc_mov32(disp_idx, encode_state(next_fake_tok))); f5.block_id = entry_bid;
        instruction_t f6{}; f6.load(func->func_id, { 0xE9, 0x00, 0x00, 0x00, 0x00 });
        f6.block_id                = entry_bid;
        f6.relative.target_func_id = func->func_id;
        f6.relative.target_inst_id = dispatcher_entry_id;
        fake_block_entry_ids.push_back(f0.inst_id);
        it = func->instructions.insert(it + 1, { f0, f1, f2, f3, f4, f5, f6 });
        it = it + 6;
    }

    // Patch dispatcher JNZs and wire decoy cases that target synthetic fake blocks.
    size_t entry_cursor = 0;
    for (size_t idx = cases_start_idx; idx < cases_end_idx; ++idx) {
        auto mn = func->instructions[idx].zyinstr.info.mnemonic;
        if (mn == ZYDIS_MNEMONIC_JNZ) {
            func->instructions[idx].relative.target_func_id = func->func_id;
            func->instructions[idx].relative.target_inst_id = func->instructions[idx + 4].inst_id;
        } else if (mn == ZYDIS_MNEMONIC_JMP && entry_cursor < disp_entries.size()) {
            int fbi = disp_entries[entry_cursor].fake_block_idx;
            if (fbi >= 0 && fbi < (int)fake_block_entry_ids.size()) {
                func->instructions[idx].relative.target_func_id = func->func_id;
                func->instructions[idx].relative.target_inst_id = fake_block_entry_ids[fbi];
            }
            ++entry_cursor;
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
                                       [&](const block_t& b){ return b.block_id == cur->next_block; });
        if (next_block == blocks.end())
            continue;
        const int cur_bid = last_instruction->block_id;
        if (is_jmp_conditional(last_instruction->zyinstr.info) &&
            cur->dst_block != -1)
        {
            auto dst_block = find_if(blocks.begin(), blocks.end(),
                                          [&](const block_t& b){ return b.block_id == cur->dst_block; });
            {
                instruction_t pr{}; pr.load(func->func_id, enc_push(disp_idx)); pr.block_id = cur_bid;
                instruction_t pf{}; pf.load(func->func_id, { 0x66, 0x9C });     pf.block_id = cur_bid;
                instruction_t mv{}; mv.load(func->func_id,
                                            enc_mov32(disp_idx, encode_state(state_tokens[next_block->block_id])));
                mv.block_id = cur_bid;
                instruction_t jm{}; jm.load(func->func_id,
                                            { 0xE9, 0x00, 0x00, 0x00, 0x00 });
                jm.block_id                = cur_bid;
                jm.relative.target_func_id = func->func_id;
                jm.relative.target_inst_id = dispatcher_entry_id;
                last_instruction = func->instructions.insert(
                        last_instruction + 1, { pr, pf, mv, jm });
                last_instruction = last_instruction + 3;
            }
            {
                instruction_t pr{}; pr.load(func->func_id, enc_push(disp_idx)); pr.block_id = cur_bid;
                instruction_t pf{}; pf.load(func->func_id, { 0x66, 0x9C });     pf.block_id = cur_bid;
                instruction_t mv{}; mv.load(func->func_id,
                                            enc_mov32(disp_idx, encode_state(state_tokens[dst_block->block_id])));
                mv.block_id = cur_bid;
                instruction_t jm{}; jm.load(func->func_id,
                                            { 0xE9, 0x00, 0x00, 0x00, 0x00 });
                jm.block_id                = cur_bid;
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
            instruction_t pr{}; pr.load(func->func_id, enc_push(disp_idx)); pr.block_id = cur_bid;
            instruction_t pf{}; pf.load(func->func_id, { 0x66, 0x9C });     pf.block_id = cur_bid;
            instruction_t mv{}; mv.load(func->func_id,
                                        enc_mov32(disp_idx, encode_state(state_tokens[next_block->block_id])));
            mv.block_id = cur_bid;
            instruction_t jm{}; jm.load(func->func_id,
                                        { 0xE9, 0x00, 0x00, 0x00, 0x00 });
            jm.block_id                = cur_bid;
            jm.relative.target_func_id = func->func_id;
            jm.relative.target_inst_id = dispatcher_entry_id;
            auto iit = func->instructions.insert(
                    last_instruction + 1, { pr, pf, mv, jm });
            iit = iit + 3;
        }
    }
    func->is_flattened = true;
    return true;
}
