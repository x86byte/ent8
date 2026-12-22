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

#include "ent8/Core/Ent8Engine.hpp"
#include "ent8/Analysis/BasicBlockDriver.hpp"
#include <random>
#include <algorithm>
#include <unordered_set>

using namespace std;

static bool is_jmp_conditional(ZydisDecodedInstruction instr) {
    auto m = instr.mnemonic;
    return (m >= ZYDIS_MNEMONIC_JB && m <= ZYDIS_MNEMONIC_JLE) || (m >= ZYDIS_MNEMONIC_JNB && m <= ZYDIS_MNEMONIC_JZ);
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
    if (i < 8)
        return {(uint8_t)(0x50 + i)};
    return {0x41, (uint8_t)(0x50 + i - 8)};
}

static vector<uint8_t> enc_pop(int i) {
    if (i < 8)
        return {(uint8_t)(0x58 + i)};
    return {0x41, (uint8_t)(0x58 + i - 8)};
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

static vector<uint8_t> enc_add32(int i, uint32_t v) {
    vector<uint8_t> o;
    if (i >= 8)
        o.push_back(0x41);
    o.push_back(0x81);
    o.push_back((uint8_t)(0xC0 + (i & 7)));
    o.push_back((uint8_t)(v));
    o.push_back((uint8_t)(v >> 8));
    o.push_back((uint8_t)(v >> 16));
    o.push_back((uint8_t)(v >> 24));
    return o;
}

static vector<uint8_t> enc_sub32(int i, uint32_t v) {
    vector<uint8_t> o;
    if (i >= 8)
        o.push_back(0x41);
    o.push_back(0x81);
    o.push_back((uint8_t)(0xE8 + (i & 7)));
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

bool obfuscator::flatten_control_flow(vector<obfuscator::function_t>::iterator& func) {
    if (func->instructions.size() > 600u)
        return false;

    struct block_t {
        int block_id = -1;
        size_t start_slot = 0;
        size_t end_slot = 0;
        int first_inst_id = -1;
        int last_inst_id = -1;
        int next_block = -1;
        int dst_block = -1;
    };

    const size_t n_orig = func->instructions.size();
    vector<block_t> blocks;
    int block_iterator = 0;
    FuncBlockView view = build_block_view(func->func_id);
    if (view.valid && view.blocks.size() >= 2 && view.blocks.size() <= 128) {
        vector<const ObfBlock*> ordered;
        ordered.reserve(view.blocks.size());
        for (const auto& ob : view.blocks)
            if (ob.first_slot >= 0 && ob.first_slot < (int)n_orig)
                ordered.push_back(&ob);
        sort(ordered.begin(), ordered.end(),
             [](const ObfBlock* a, const ObfBlock* b) { return a->first_slot < b->first_slot; });
        blocks.reserve(ordered.size());
        for (const auto* ob : ordered) {
            size_t lo = (size_t)ob->first_slot;
            size_t hi = min<size_t>((size_t)ob->last_slot, n_orig - 1);
            if (lo > hi)
                continue;
            block_t blk{};
            blk.block_id = block_iterator++;
            blk.start_slot = lo;
            blk.end_slot = hi;
            blk.first_inst_id = func->instructions[lo].inst_id;
            blk.last_inst_id = func->instructions[hi].inst_id;
            blocks.push_back(blk);
        }
    }
    if (blocks.size() < 2) {
        if (view.valid && view.blocks.size() > 128)
            return false;
        blocks.clear();
        block_iterator = 0;
        vector<int> block_starts;
        for (const auto& ins : func->instructions) {
            if (is_jmp_conditional(ins.zyinstr->info) ||
                (ins.zyinstr->info.mnemonic == ZYDIS_MNEMONIC_JMP && ins.zyinstr->info.raw.imm->size == 8)) {
                if (ins.relative.target_func_id == func->func_id)
                    block_starts.push_back(ins.relative.target_inst_id);
            }
        }
        size_t cur_start = 0;
        for (size_t si = 0; si < n_orig; ++si) {
            const auto& ins = func->instructions[si];
            bool split = false;
            if (si + 1 < n_orig) {
                if (find(block_starts.begin(), block_starts.end(), func->instructions[si + 1].inst_id) !=
                    block_starts.end()) {
                    split = true;
                } else if (ins.zyinstr->info.mnemonic == ZYDIS_MNEMONIC_RET ||
                           (ins.isjmpcall && ins.zyinstr->info.mnemonic != ZYDIS_MNEMONIC_CALL)) {
                    split = true;
                }
            } else {
                split = true;
            }
            if (split) {
                block_t blk{};
                blk.block_id = block_iterator++;
                blk.start_slot = cur_start;
                blk.end_slot = si;
                blk.first_inst_id = func->instructions[cur_start].inst_id;
                blk.last_inst_id = func->instructions[si].inst_id;
                blocks.push_back(blk);
                cur_start = si + 1;
            }
        }
    }
    if (blocks.size() < 2 || blocks.size() > 128)
        return false;
    for (auto cur = blocks.begin(); cur != blocks.end(); ++cur) {
        const auto& last = func->instructions[cur->end_slot];
        cur->next_block = cur->block_id + 1;
        if (last.isjmpcall && is_jmp_conditional(last.zyinstr->info)) {
            for (auto cur2 = blocks.begin(); cur2 != blocks.end(); ++cur2) {
                if (cur2->first_inst_id == last.relative.target_inst_id) {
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

    // Per-function randomized 4-stage bijective ARX + odd-multiply state cipher:
    //   mode 0: encode(tok) = ((rotl32(tok, rot) ^ k1) * mul) ^ k2
    //           decode(s)   = ror32(((s ^ k2) * mul_inv) ^ k1, rot)
    //   mode 1: encode(tok) = rotl32(((tok * mul) ^ k1) + k2, rot)
    //           decode(s)   = ((ror32(s, rot) - k2) ^ k1) * mul_inv
    Ent8FastRng rng{};
    const uint8_t cipher_mode = (uint8_t)(rng() & 1u);
    uint32_t k1 = rng();
    if (k1 == 0u)
        k1 = 0xA5C35A3Cu;
    uint32_t k2 = rng();
    if (k2 == 0u)
        k2 = 0x3C5AA5C3u;
    uint32_t mul = rng() | 1u;
    if (mul == 1u)
        mul = 0x9E3779B1u;
    uint32_t mul_inv = modinv32(mul);
    uint8_t rot = (uint8_t)(1u + (rng() % 31u));

    auto encode_state = [&](uint32_t tok) -> uint32_t {
        if (cipher_mode == 0u)
            return ((rotl32(tok, rot) ^ k1) * mul) ^ k2;
        return rotl32(((tok * mul) ^ k1) + k2, rot);
    };

    vector<uint32_t> state_tokens(blocks.size(), 0u);
    unordered_set<uint32_t> used_tokens;
    for (size_t bi = 0; bi < blocks.size(); ++bi) {
        uint32_t tok = 0u;
        do {
            tok = rng();
        } while (tok == 0u || !used_tokens.insert(tok).second);
        state_tokens[bi] = tok;
    }

    int first_inst_id = func->instructions[0].inst_id;
    int new_id = alloc_inst_id();
    func->instructions[0].inst_id = new_id;
    func->instructions[0].is_first_instruction = false;
    blocks[0].first_inst_id = new_id;
    if (blocks[0].start_slot == blocks[0].end_slot)
        blocks[0].last_inst_id = new_id;

    // Build dispatcher entries: all real blocks + 2..4 bogus decoy cases
    // whose tokens are never produced at runtime. Half of the decoys route
    // into synthetic fake basic blocks that execute realistic ALU/state work
    // and loop back to the dispatcher, polluting decompiler CFGs.
    struct disp_entry_t {
        uint32_t token;
        int target_inst_id;
        int fake_block_idx = -1;
    };

    vector<disp_entry_t> disp_entries;
    disp_entries.reserve(blocks.size() + 4);
    for (const auto& blk : blocks) {
        int tid = (blk.block_id == 0) ? new_id : blk.first_inst_id;
        disp_entries.push_back({state_tokens[blk.block_id], tid, -1});
    }
    size_t num_decoys = min<size_t>(4, max<size_t>(2, blocks.size() / 2));
    int fake_blocks_needed = 0;
    for (size_t di = 0; di < num_decoys; ++di) {
        uint32_t fake_tok = 0u;
        do {
            fake_tok = rng();
        } while (fake_tok == 0u || !used_tokens.insert(fake_tok).second);
        if ((di & 1u) == 0u) {
            disp_entries.push_back({fake_tok, -1, fake_blocks_needed++});
        } else {
            const auto& target_blk = blocks[rng() % blocks.size()];
            int tid = (target_blk.block_id == 0) ? new_id : target_blk.first_inst_id;
            disp_entries.push_back({fake_tok, tid, -1});
        }
    }
    shuffle(disp_entries.begin(), disp_entries.end(), rng);

    const int entry_bid = func->instructions[0].block_id >= 0 ? func->instructions[0].block_id : 0;

    vector<obfuscator::instruction_t> out;
    out.reserve(n_orig + disp_entries.size() * 5u + (size_t)fake_blocks_needed * 7u + blocks.size() * 8u + 16u);

    auto push_ins = [&](vector<uint8_t> bytes, int bid, int forced_id = -1) -> int {
        instruction_t ins{};
        ins.load(func->func_id, move(bytes));
        if (forced_id != -1)
            ins.inst_id = forced_id;
        ins.block_id = bid;
        ins.is_first_instruction = false;
        int id = ins.inst_id;
        out.push_back(move(ins));
        return id;
    };

    push_ins(enc_push(disp_idx), entry_bid, first_inst_id);
    push_ins({0x66, 0x9C}, entry_bid);
    push_ins(enc_mov32(disp_idx, encode_state(state_tokens[0])), entry_bid);

    // Dispatcher entry: atomic complementary-Jcc overlapping anti-disasm gadget
    // followed by the 4-stage inverse state cipher (XOR -> IMUL -> XOR -> ROR).
    static const pair<uint8_t, uint8_t> kPairs[] = {{0x74, 0x75}, {0x72, 0x73}, {0x70, 0x71}, {0x78, 0x79}};
    auto [jc1, jc2] = kPairs[rng() % 4];
    instruction_t disp_desync{};
    disp_desync.load(func->func_id, {0x90});
    disp_desync.block_id = entry_bid;
    disp_desync.raw_bytes = {jc1, 0x04, jc2, 0x02, 0x48, 0xB8};
    disp_desync.zyinstr->info.length = 6;
    disp_desync.zyinstr->info.mnemonic = ZYDIS_MNEMONIC_NOP;
    disp_desync.runtime_address = 0;
    disp_desync.has_relative = false;
    disp_desync.isjmpcall = false;
    disp_desync.relative.target_inst_id = -1;
    const int dispatcher_entry_id = disp_desync.inst_id;
    out.push_back(move(disp_desync));

    if (cipher_mode == 0u) {
        push_ins(enc_xor32(disp_idx, k2), entry_bid);
        push_ins(enc_imul32(disp_idx, mul_inv), entry_bid);
        push_ins(enc_xor32(disp_idx, k1), entry_bid);
        push_ins(enc_ror32(disp_idx, rot), entry_bid);
    } else {
        push_ins(enc_ror32(disp_idx, rot), entry_bid);
        push_ins(enc_sub32(disp_idx, k2), entry_bid);
        push_ins(enc_xor32(disp_idx, k1), entry_bid);
        push_ins(enc_imul32(disp_idx, mul_inv), entry_bid);
    }

    const size_t cases_start_idx = out.size();
    for (const auto& entry : disp_entries) {
        push_ins(enc_cmp32(disp_idx, entry.token), entry_bid);
        uint8_t jne_ofs = (uint8_t)(2 + (disp_idx < 8 ? 1 : 2) + 5);
        push_ins({0x75, jne_ofs}, entry_bid);
        push_ins({0x66, 0x9D}, entry_bid);
        push_ins(enc_pop(disp_idx), entry_bid);
        instruction_t jmp{};
        jmp.load(func->func_id, {0xE9, 0x00, 0x00, 0x00, 0x00});
        jmp.block_id = entry_bid;
        jmp.relative.target_func_id = func->func_id;
        jmp.relative.target_inst_id = entry.target_inst_id;
        out.push_back(move(jmp));
    }
    const size_t cases_end_idx = out.size();
    push_ins({0x0F, 0x0B}, entry_bid);

    // Emit realistic synthetic fake basic blocks right after the trap sentinel
    // and wire decoy dispatcher cases to jump into them. Never executed at runtime.
    vector<int> fake_block_entry_ids;
    fake_block_entry_ids.reserve(fake_blocks_needed);
    for (int fi = 0; fi < fake_blocks_needed; ++fi) {
        uint32_t c1 = rng() | 1u;
        uint32_t c2 = rng();
        uint8_t r1 = (uint8_t)(1u + (rng() % 31u));
        uint32_t next_fake_tok = state_tokens[rng() % blocks.size()];
        int f0_id = push_ins(enc_push(disp_idx), entry_bid);
        push_ins({0x66, 0x9C}, entry_bid);
        if ((fi & 1) == 0) {
            push_ins(enc_xor32(disp_idx, c2), entry_bid);
            push_ins(enc_imul32(disp_idx, c1), entry_bid);
            push_ins(enc_ror32(disp_idx, r1), entry_bid);
        } else {
            push_ins(enc_add32(disp_idx, c2), entry_bid);
            push_ins(enc_ror32(disp_idx, r1), entry_bid);
            push_ins(enc_imul32(disp_idx, c1), entry_bid);
        }
        push_ins(enc_mov32(disp_idx, encode_state(next_fake_tok)), entry_bid);
        instruction_t f6{};
        f6.load(func->func_id, {0xE9, 0x00, 0x00, 0x00, 0x00});
        f6.block_id = entry_bid;
        f6.relative.target_func_id = func->func_id;
        f6.relative.target_inst_id = dispatcher_entry_id;
        fake_block_entry_ids.push_back(f0_id);
        out.push_back(move(f6));
    }

    // Patch dispatcher JNZs and wire decoy cases that target synthetic fake blocks.
    size_t entry_cursor = 0;
    for (size_t idx = cases_start_idx; idx < cases_end_idx; ++idx) {
        auto mn = out[idx].zyinstr->info.mnemonic;
        if (mn == ZYDIS_MNEMONIC_JNZ) {
            out[idx].relative.target_func_id = func->func_id;
            out[idx].relative.target_inst_id = out[idx + 4].inst_id;
        } else if (mn == ZYDIS_MNEMONIC_JMP && entry_cursor < disp_entries.size()) {
            int fbi = disp_entries[entry_cursor].fake_block_idx;
            if (fbi >= 0 && fbi < (int)fake_block_entry_ids.size()) {
                out[idx].relative.target_func_id = func->func_id;
                out[idx].relative.target_inst_id = fake_block_entry_ids[fbi];
            }
            ++entry_cursor;
        }
    }

    auto emit_transition = [&](int bid, uint32_t tok) -> int {
        int pid = push_ins(enc_push(disp_idx), bid);
        push_ins({0x66, 0x9C}, bid);
        push_ins(enc_mov32(disp_idx, encode_state(tok)), bid);
        instruction_t jm{};
        jm.load(func->func_id, {0xE9, 0x00, 0x00, 0x00, 0x00});
        jm.block_id = bid;
        jm.relative.target_func_id = func->func_id;
        jm.relative.target_inst_id = dispatcher_entry_id;
        out.push_back(move(jm));
        return pid;
    };

    for (const auto& cur : blocks) {
        for (size_t s = cur.start_slot; s <= cur.end_slot; ++s)
            out.push_back(move(func->instructions[s]));

        auto& last_ins = out.back();
        auto last_mnem = last_ins.zyinstr->info.mnemonic;
        if (last_mnem == ZYDIS_MNEMONIC_RET || last_mnem == ZYDIS_MNEMONIC_JMP || last_mnem == ZYDIS_MNEMONIC_UD2 ||
            last_mnem == ZYDIS_MNEMONIC_INT3)
            continue;

        if (cur.next_block < 0 || cur.next_block >= (int)blocks.size())
            continue;

        const int cur_bid = last_ins.block_id;
        if (is_jmp_conditional(last_ins.zyinstr->info) && cur.dst_block >= 0 && cur.dst_block < (int)blocks.size()) {
            const size_t jcc_idx = out.size() - 1;
            emit_transition(cur_bid, state_tokens[cur.next_block]);
            int dst_pr_id = emit_transition(cur_bid, state_tokens[cur.dst_block]);
            out[jcc_idx].relative.target_func_id = func->func_id;
            out[jcc_idx].relative.target_inst_id = dst_pr_id;
        } else {
            emit_transition(cur_bid, state_tokens[cur.next_block]);
        }
    }

    func->instructions = move(out);
    func->is_flattened = true;
    return true;
}
