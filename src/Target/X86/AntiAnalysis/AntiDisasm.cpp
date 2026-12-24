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
#include "ent8/Analysis/SemanticBridge.hpp"
#include <algorithm>

using namespace std;

// Emits an atomic raw machine-code gadget as a single instruction_t without
// re-disassembling it through Zydis, preserving intentional overlapping rogue
// opcode prefixes at the tail of complementary-Jcc desync gadgets.
static int inject_raw_gadget(int fid, vector<obfuscator::instruction_t>& instrs,
                             vector<obfuscator::instruction_t>::iterator& it, const vector<uint8_t>& blob) {
    if (blob.empty() || blob.size() > 64)
        return 0;
    obfuscator::instruction_t ni{};
    ni.load(fid, {0x90}); // allocates inst_id and initializes Zydis fields safely
    ni.block_id = it->block_id;
    ni.raw_bytes = blob;
    ni.zyinstr->info.length = (ZyanU8)blob.size();
    ni.zyinstr->info.mnemonic = ZYDIS_MNEMONIC_NOP;
    ni.runtime_address = 0;
    ni.has_relative = false;
    ni.isjmpcall = false;
    ni.relative.target_inst_id = -1;
    it = instrs.insert(it, move(ni));
    it += 1;
    return 1;
}

static int inject_blob(int fid, vector<obfuscator::instruction_t>& instrs,
                       vector<obfuscator::instruction_t>::iterator& it, const vector<uint8_t>& blob) {
    if (blob.empty())
        return 0;
    vector<obfuscator::instruction_t> recs;
    uint32_t off = 0;
    obfuscator::DecodedInsn zy{};
    while (off < (uint32_t)blob.size() &&
           obfuscator::fast_decode(blob.data() + off, blob.size() - off, (uint64_t)(blob.data() + off), zy)) {
        obfuscator::instruction_t ni{};
        ni.load(fid, blob.data() + off, zy.info.length);
        ni.block_id = it->block_id;
        ni.has_relative = false;
        ni.isjmpcall = false;
        recs.push_back(move(ni));
        off += zy.info.length;
    }
    if (recs.empty())
        return 0;
    int cnt = (int)recs.size();
    it = instrs.insert(it, make_move_iterator(recs.begin()), make_move_iterator(recs.end()));
    it += cnt;
    return cnt;
}

static pair<uint8_t, uint8_t> pick_jcc_pair() {
    static const pair<uint8_t, uint8_t> pairs[] = {
        {0x74, 0x75}, // jz  / jnz
        {0x72, 0x73}, // jb  / jnb
        {0x70, 0x71}, // jo  / jno
        {0x78, 0x79}, // js  / jns
        {0x7A, 0x7B}, // jp  / jnp
        {0x7C, 0x7D}, // jl  / jge
        {0x7E, 0x7F}, // jle / jg
    };
    return pairs[ent8_rand32() % 7u];
}

// 1. Complementary Jcc overlapping-instruction desync:
//    jcc +(2+L); jncc +L; <rogue opcode prefix>
//    100% flag/reg/RSP neutral; defeats recursive-descent disassemblers
//    by exposing a statically-reachable rogue prefix that swallows real code.
static vector<uint8_t> gadget_jcc_overlap() {
    static const vector<uint8_t> rogues[] = {
        {0xE8},             // call rel32 (swallows 4 bytes)
        {0xE9},             // jmp  rel32 (terminates block)
        {0x68},             // push imm32 (corrupts decompiler SP analysis)
        {0x48, 0xB8},       // mov rax, imm64 (swallows 8 bytes)
        {0x0F, 0x84},       // near jz rel32 (spawns bogus CFG edge)
        {0x0F, 0x85},       // near jnz rel32 (spawns bogus CFG edge)
        {0xFF, 0x25},       // indirect jmp [rip+disp32] (fake IAT thunk)
        {0xFF, 0x15},       // indirect call [rip+disp32] (fake API call)
        {0x81, 0xEC},       // sub esp, imm32 (corrupts frame tracking)
        {0x48, 0x83, 0xEC}, // sub rsp, imm8 (corrupts stack tracking)
        {0x48, 0x89},       // mov [mem], reg (swallows ModRM/disp)
        {0xC2, 0x10},       // ret 0x10 (fake function epilogue)
    };
    auto [c1, c2] = pick_jcc_pair();
    const auto& r = rogues[ent8_rand32() % ARRAY_SIZE(rogues)];
    uint8_t L = (uint8_t)r.size();
    vector<uint8_t> out;
    out.reserve(4u + r.size());
    out.push_back(c1);
    out.push_back(static_cast<uint8_t>(2 + L));
    out.push_back(c2);
    out.push_back(L);
    for (uint8_t b : r)
        out.push_back(b);
    return out;
}

// 2. Dual-stage nested complementary-Jcc overlapping pyramid:
//    Spawns two bogus CFG fall-through blocks and desynchronizes both the
//    internal transition and the real instruction stream that follows.
static vector<uint8_t> gadget_nested_pyramid() {
    static const uint8_t s1_tbl[][2] = {{0xE8, 0x00}, {0x0F, 0x84}, {0xFF, 0x15}, {0x68, 0xCC},
                                        {0x48, 0x89}, {0x0F, 0x82}, {0xE9, 0x01}};
    static const uint8_t s2_tbl[][2] = {{0x48, 0xB8}, {0x81, 0xEC}, {0x0F, 0x85}, {0xFF, 0x25},
                                        {0x48, 0x8B}, {0x0F, 0x83}, {0xC2, 0x08}};
    auto [c1, nc1] = pick_jcc_pair();
    auto [c2, nc2] = pick_jcc_pair();
    const auto& s1 = s1_tbl[ent8_rand32() % ARRAY_SIZE(s1_tbl)];
    const auto& s2 = s2_tbl[ent8_rand32() % ARRAY_SIZE(s2_tbl)];
    return {c1, 0x04, nc1, 0x02, s1[0], s1[1], c2, 0x04, nc2, 0x02, s2[0], s2[1]};
}

// 3. Mid-instruction overlapping jump:
//    Complementary Jcc lands on an embedded `eb 02` inside a fake `mov rax, imm64`
//    operand, then jumps over a trailing near-branch rogue prefix.
static vector<uint8_t> gadget_mid_insn_overlap() {
    static const uint8_t lead_tbl[][2] = {{0x48, 0xB8}, {0x48, 0xB9}, {0x49, 0xBA}, {0x49, 0xBB}};
    static const uint8_t tail_tbl[][2] = {{0x0F, 0x85}, {0x0F, 0x84}, {0xFF, 0x25}, {0xFF, 0x15}};
    auto [c1, nc1] = pick_jcc_pair();
    const auto& lead = lead_tbl[ent8_rand32() % ARRAY_SIZE(lead_tbl)];
    const auto& tail = tail_tbl[ent8_rand32() % ARRAY_SIZE(tail_tbl)];
    return {
        c1,      0x04,   nc1, 0x02, lead[0], lead[1], // fake mov reg64, imm64 prefix
        0xEB,    0x02,                                // real jump target (offset 6 -> offset 10)
        tail[0], tail[1]                              // trailing rogue branch/call prefix
    };
}

// 4. Fake stack-frame corruption trap (triggers sp-analysis failure in decompilers):
//    Complementary Jcc jumps over an unreachable stack-imbalance / epilogue sequence
//    followed by a rogue opcode byte.
static vector<uint8_t> gadget_fake_stack_corrupt() {
    auto [c1, nc1] = pick_jcc_pair();
    if ((ent8_rand32() & 1u) == 0u) {
        // Unreachable: sub rsp, 0x3F18 ; db 0xE8
        return {c1, 0x0A, nc1, 0x08, 0x48, 0x81, 0xEC, 0x18, 0x3F, 0x00, 0x00, 0xE8};
    }
    // Unreachable: add rsp, 0x48 ; pop rbp ; ret ; db 0x68
    return {c1, 0x09, nc1, 0x07, 0x48, 0x83, 0xC4, 0x48, 0x5D, 0xC3, 0x68};
}

// 5. Fake call / fake IAT-thunk desync:
//    Complementary Jcc jumps over a bogus call rel32 + rogue mov rax, imm64 prefix.
static vector<uint8_t> gadget_fake_call_desync() {
    auto [c1, nc1] = pick_jcc_pair();
    uint32_t rv = ent8_rand32();
    uint8_t b0 = (uint8_t)(0x10u + (rv & 0x7Fu));
    uint8_t b1 = (uint8_t)((rv >> 8) & 0xFFu);
    uint8_t b2 = (uint8_t)((rv >> 16) & 0xFFu);
    uint8_t b3 = (uint8_t)(((rv >> 24) & 1u) ? 0x00u : 0xFFu);
    return {c1, 0x09, nc1, 0x07, 0xE8, b0, b1, b2, b3, 0x48, 0xB8};
}

// 6. Decompiler frame-pointer & stack-alignment breaker:
//    Complementary Jcc jumps over an unreachable frame-teardown + bogus stack
//    adjustment + rogue 0x48 0xB8 prefix, triggering sp-analysis failure.
static vector<uint8_t> gadget_decompiler_sp_break() {
    auto [c1, nc1] = pick_jcc_pair();
    return {
        c1,   0x0D, nc1,  0x0B, 0x48, 0x89, 0xEC, // mov rsp, rbp
        0x5D,                                     // pop rbp
        0x48, 0x83, 0xEC, 0x78,                   // sub rsp, 0x78
        0xC3,                                     // ret
        0x48, 0xB8                                // rogue movabs rax, imm64 prefix
    };
}

static vector<uint8_t> pick_aggressive_gadget() {
    switch (ent8_rand32() % 6u) {
    case 0:
        return gadget_jcc_overlap();
    case 1:
        return gadget_nested_pyramid();
    case 2:
        return gadget_mid_insn_overlap();
    case 3:
        return gadget_fake_stack_corrupt();
    case 4:
        return gadget_fake_call_desync();
    case 5:
        return gadget_decompiler_sp_break();
    default:
        return gadget_jcc_overlap();
    }
}

static vector<uint8_t> nop_multibyte() {
    static const vector<uint8_t> forms[] = {
        {0x0F, 0x1F, 0x44, 0x00, 0x00},
        {0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00},
        {0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00},
        {0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00},
        {0x66, 0x0F, 0x1F, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00},
    };
    return forms[ent8_rand32() % 5u];
}

static vector<uint8_t> nop_seg_prefix() {
    static const vector<uint8_t> forms[] = {
        {0x2E, 0x0F, 0x1F, 0x00},
        {0x3E, 0x0F, 0x1F, 0x40, 0x00},
        {0x36, 0x0F, 0x1F, 0x00},
        {0x2E, 0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00},
        {0x3E, 0x0F, 0x1F, 0x80, 0x00, 0x00, 0x00, 0x00},
    };
    return forms[ent8_rand32() % 5u];
}

static vector<uint8_t> nop_rex_selfmov() {
    static const vector<uint8_t> forms[] = {
        {0x48, 0x89, 0xC0}, {0x48, 0x89, 0xDB}, {0x48, 0x89, 0xD2}, {0x48, 0x89, 0xC9}, {0x48, 0x89, 0xF6},
        {0x48, 0x89, 0xFF}, {0x4D, 0x89, 0xC0}, {0x4D, 0x89, 0xC9}, {0x4D, 0x89, 0xD2}, {0x4D, 0x89, 0xDB},
    };
    return forms[ent8_rand32() % 10u];
}

static vector<uint8_t> pick_nop() {
    switch (ent8_rand32() % 3u) {
    case 0:
        return nop_multibyte();
    case 1:
        return nop_seg_prefix();
    case 2:
        return nop_rex_selfmov();
    default:
        return {0x90};
    }
}

static bool safe_to_inject(const vector<obfuscator::instruction_t>::iterator& it) {
    if (it->isjmpcall)
        return false;
    auto mn = it->zyinstr->info.mnemonic;
    if (mn == ZYDIS_MNEMONIC_RET)
        return false;
    if (mn == ZYDIS_MNEMONIC_PUSH)
        return false;
    if (mn == ZYDIS_MNEMONIC_POP)
        return false;
    if (mn == ZYDIS_MNEMONIC_LEAVE)
        return false;
    return true;
}

bool obfuscator::mangle_ff(vector<obfuscator::function_t>::iterator& func,
                           vector<obfuscator::instruction_t>::iterator& instruction) {
    if (!safe_to_inject(instruction))
        return false;
    inject_raw_gadget(func->func_id, func->instructions, instruction, pick_aggressive_gadget());
    return true;
}

bool obfuscator::splice_junk(vector<obfuscator::function_t>::iterator& func,
                             vector<obfuscator::instruction_t>::iterator& instruction) {
    if (!safe_to_inject(instruction))
        return false;
    if ((ent8_rand32() % 3u) != 0u)
        inject_raw_gadget(func->func_id, func->instructions, instruction, pick_aggressive_gadget());
    else
        inject_blob(func->func_id, func->instructions, instruction, pick_nop());
    return true;
}

bool obfuscator::widen_cf_noise(vector<obfuscator::function_t>::iterator& func,
                                vector<obfuscator::instruction_t>::iterator& instruction) {
    if (!safe_to_inject(instruction))
        return false;
    inject_raw_gadget(func->func_id, func->instructions, instruction, pick_aggressive_gadget());
    if ((ent8_rand32() % 3u) == 0u)
        inject_blob(func->func_id, func->instructions, instruction, pick_nop());
    return true;
}
