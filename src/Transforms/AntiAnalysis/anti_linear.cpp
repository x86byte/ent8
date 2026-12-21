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

#include "ent8/Core/ent8_engine.hpp"

using namespace std;

// Emits an atomic self-contained machine-code sequence as a single
// instruction_t so block shuffling and compaction never split a jump or
// return-adjustment trampoline away from its trailing dead-byte island.
static int emit_raw_linear_gadget(int fid, vector<obfuscator::instruction_t>& instrs,
                                  vector<obfuscator::instruction_t>::iterator& it, const vector<uint8_t>& blob) {
    if (blob.empty() || blob.size() > 32u) return 0;
    obfuscator::instruction_t ni{};
    ni.load(fid, {0x90});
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

static bool safe_for_linear_inject(const vector<obfuscator::instruction_t>::iterator& it) {
    if (it->isjmpcall || it->raw_bytes.empty()) return false;
    const auto mn = it->zyinstr->info.mnemonic;
    if (mn == ZYDIS_MNEMONIC_RET || mn == ZYDIS_MNEMONIC_CALL || mn == ZYDIS_MNEMONIC_JMP ||
        mn == ZYDIS_MNEMONIC_PUSH || mn == ZYDIS_MNEMONIC_POP || mn == ZYDIS_MNEMONIC_LEAVE ||
        mn == ZYDIS_MNEMONIC_ENTER) {
        return false;
    }
    return true;
}

static void append_call_ret_skip_prefix(vector<uint8_t>& out, uint8_t delta) {
    // call $+5 (5B) ; pushfq (1B) ; add/sub qword [rsp+8], +/-delta (6B) ; popfq (1B) ; ret (1B)
    // Net GPR/RFLAGS/RSP effect = 0; jumps cleanly to offset 5 + delta without EB or Jcc.
    out.push_back(0xE8);
    out.push_back(0x00);
    out.push_back(0x00);
    out.push_back(0x00);
    out.push_back(0x00);
    out.push_back(0x9C);
    if ((ent8_rand32() & 1u) == 0u) {
        out.push_back(0x48);
        out.push_back(0x83);
        out.push_back(0x44);
        out.push_back(0x24);
        out.push_back(0x08);
        out.push_back(delta);
    } else {
        out.push_back(0x48);
        out.push_back(0x83);
        out.push_back(0x6C);
        out.push_back(0x24);
        out.push_back(0x08);
        out.push_back((uint8_t)(0u - delta));
    }
    out.push_back(0x9D);
    out.push_back(0xC3);
}

// T1. Return-address-rewriting skip over rogue bytes (zero EB, zero Jcc).
//     Defeats linear sweep, naive recursive descent, and ret-boundary splitting.
static vector<uint8_t> gadget_linear_call_ret_skip() {
    static const vector<uint8_t> tails[] = {
        {0x48, 0xB8},                   // movabs rax, imm64
        {0x49, 0xBB},                   // movabs r11, imm64
        {0x0F, 0x84},                   // je rel32
        {0xFF, 0x15},                   // call [rip+disp32]
        {0xFF, 0x25},                   // jmp  [rip+disp32]
        {0xC7, 0x05},                   // mov dword [rip+disp32], imm32
        {0x62, 0xF1, 0x7C, 0x48},       // EVEX prefix collision
        {0xC4, 0xE2, 0x79},             // 3-byte VEX prefix collision
        {0xF0, 0x0F, 0x85},             // LOCK + jne rel32
        {0xCC, 0x48, 0x81, 0xEC},       // int3 + sub esp, imm32
    };
    const auto& t = tails[ent8_rand32() % ARRAY_SIZE(tails)];
    const uint8_t L = (uint8_t)t.size();
    vector<uint8_t> out;
    out.reserve(14u + L);
    append_call_ret_skip_prefix(out, (uint8_t)(9u + L));
    out.insert(out.end(), t.begin(), t.end());
    return out;
}

// T2. Return-address-rewriting jump landing mid-instruction inside a fake movabs
//     immediate whose embedded bytes execute `EB 02` over a trailing rogue prefix.
static vector<uint8_t> gadget_linear_call_ret_mid_overlap() {
    static const uint8_t leads[][2] = {{0x48, 0xB8}, {0x48, 0xB9}, {0x49, 0xBA}, {0x49, 0xBB}};
    static const uint8_t tails[][2] = {{0x0F, 0x84}, {0x0F, 0x85}, {0xFF, 0x15}, {0xFF, 0x25}};
    const auto& lead = leads[ent8_rand32() % ARRAY_SIZE(leads)];
    const auto& tail = tails[ent8_rand32() % ARRAY_SIZE(tails)];
    vector<uint8_t> out;
    out.reserve(20u);
    append_call_ret_skip_prefix(out, 11u); // lands at offset 16 (5 + 11)
    out.push_back(lead[0]);
    out.push_back(lead[1]);
    out.push_back(0xEB); // offset 16 -> jumps to offset 20
    out.push_back(0x02);
    out.push_back(tail[0]);
    out.push_back(tail[1]);
    return out;
}

// T3. Truncated VEX2 / VEX3 / EVEX and max-length redundant prefix collision islands.
static vector<uint8_t> gadget_linear_vex_evex_collision() {
    static const vector<uint8_t> forms[] = {
        {0xC5, 0xF8},                                           // truncated 2-byte VEX
        {0xC4, 0xE2, 0x79},                                     // truncated 3-byte VEX
        {0xC4, 0xE3, 0x7D, 0x0F},                               // 3-byte VEX + imm8 tail
        {0x62, 0xF1, 0x7C, 0x48},                               // truncated 4-byte EVEX
        {0x62, 0xF2, 0x7D, 0x48, 0x25},                         // EVEX + opcode tail
        {0x66, 0x67, 0xF0, 0xF2, 0xF3, 0x48, 0x0F, 0x38, 0xF0}, // prefix-soup length trap
    };
    const auto& f = forms[ent8_rand32() % ARRAY_SIZE(forms)];
    vector<uint8_t> out = {0xEB, (uint8_t)f.size()};
    out.insert(out.end(), f.begin(), f.end());
    return out;
}

// T4. Fake 0xFF indirect-branch / scaled jump-table / RIP-relative call islands.
static vector<uint8_t> gadget_linear_indirect_table_trap() {
    static const vector<uint8_t> forms[] = {
        {0xFF, 0x15},                         // call [rip+disp32]
        {0xFF, 0x25},                         // jmp  [rip+disp32]
        {0x48, 0xFF, 0x15},                   // REX.W call [rip+disp32]
        {0xFF, 0x14, 0x25},                   // call [abs32]
        {0xFF, 0x24, 0x25},                   // jmp  [abs32]
        {0xFF, 0x24, 0xC5},                   // jmp [rax*8 + disp32] (fake switch)
        {0xFF, 0x24, 0xCD},                   // jmp [rcx*8 + disp32] (fake switch)
        {0xCC, 0xFF, 0x15},                   // int3 + call [rip+disp32]
    };
    const auto& f = forms[ent8_rand32() % ARRAY_SIZE(forms)];
    vector<uint8_t> out = {0xEB, (uint8_t)f.size()};
    out.insert(out.end(), f.begin(), f.end());
    return out;
}

// T5. Three-stage cascading overlapping EB labyrinth (16 bytes total).
//     Runtime: 0 -> 6 -> 12 -> 16. Linear sweep cascades across 3 nested greedy traps.
static vector<uint8_t> gadget_linear_3stage_labyrinth() {
    static const uint8_t lead1_tbl[][2] = {{0x48, 0xB8}, {0x48, 0xB9}, {0x49, 0xBA}, {0x49, 0xBB}};
    static const uint8_t mid1_tbl[][2] = {{0x0F, 0x84}, {0x0F, 0x85}, {0xFF, 0x15}, {0xFF, 0x25}};
    static const uint8_t lead2_tbl[][2] = {{0x48, 0xBE}, {0x48, 0xBF}, {0x49, 0xBC}, {0x49, 0xBD}};
    static const uint8_t mid2_tbl[][2] = {{0x66, 0xE8}, {0xC4, 0xE2}, {0x0F, 0x82}, {0x67, 0x48}};
    static const uint8_t tail_tbl[][2] = {{0x48, 0xB8}, {0x49, 0xBB}, {0x0F, 0x84}, {0xFF, 0x25}};
    const auto& l1 = lead1_tbl[ent8_rand32() % ARRAY_SIZE(lead1_tbl)];
    const auto& m1 = mid1_tbl[ent8_rand32() % ARRAY_SIZE(mid1_tbl)];
    const auto& l2 = lead2_tbl[ent8_rand32() % ARRAY_SIZE(lead2_tbl)];
    const auto& m2 = mid2_tbl[ent8_rand32() % ARRAY_SIZE(mid2_tbl)];
    const auto& t = tail_tbl[ent8_rand32() % ARRAY_SIZE(tail_tbl)];
    return {0xEB, 0x04, l1[0], l1[1], m1[0], m1[1], 0xEB, 0x04, l2[0], l2[1], m2[0], m2[1], 0xEB, 0x02, t[0], t[1]};
}

// T6. Fake noreturn / fatal-trap block terminator + trailing greedy opcode prefix.
static vector<uint8_t> gadget_linear_noreturn_boundary() {
    static const vector<uint8_t> forms[] = {
        {0x0F, 0x0B, 0x48, 0xB8},                   // ud2 + movabs rax
        {0xCD, 0x29, 0x0F, 0x84},                   // int 29h (__fastfail) + je rel32
        {0xC3, 0xCC, 0xCC, 0x48, 0xB8},             // ret + int3 pad + movabs rax
        {0x5D, 0xC3, 0xCC, 0x0F, 0x84},             // pop rbp; ret + int3 + je rel32
        {0x48, 0x83, 0xC4, 0x28, 0xC3, 0xE8},       // fake epilogue + call rel32
        {0x0F, 0x0B, 0xCC, 0xFF, 0x25},             // ud2 + int3 + jmp [rip+disp32]
    };
    const auto& f = forms[ent8_rand32() % ARRAY_SIZE(forms)];
    vector<uint8_t> out = {0xEB, (uint8_t)f.size()};
    out.insert(out.end(), f.begin(), f.end());
    return out;
}

// T7. Short skip over optional filler + greedy incomplete opcode prefix.
static vector<uint8_t> gadget_linear_greedy_skip() {
    static const vector<uint8_t> fillers[] = {
        {}, {0x90}, {0xCC}, {0xC3}, {0x5D, 0xC3}, {0x66, 0x90}, {0xF4},
    };
    static const vector<uint8_t> tails[] = {
        {0x48, 0xB8}, {0x48, 0xB9}, {0x49, 0xBA}, {0x49, 0xBB},       {0x48, 0xBE},
        {0x48, 0xBF}, {0xE8},       {0xE9},       {0x0F, 0x84},       {0x0F, 0x85},
        {0x0F, 0x82}, {0x68},       {0x81, 0xEC}, {0x48, 0x81, 0xC4}, {0xC7, 0x05},
    };
    const auto& f = fillers[ent8_rand32() % ARRAY_SIZE(fillers)];
    const auto& t = tails[ent8_rand32() % ARRAY_SIZE(tails)];
    const uint8_t skip = (uint8_t)(f.size() + t.size());
    vector<uint8_t> out;
    out.reserve(2u + skip);
    out.push_back(0xEB);
    out.push_back(skip);
    out.insert(out.end(), f.begin(), f.end());
    out.insert(out.end(), t.begin(), t.end());
    return out;
}

// T8. Invalid LOCK / 16-bit / multi-byte SIMD prefix collision.
static vector<uint8_t> gadget_linear_prefix_collision() {
    static const vector<uint8_t> forms[] = {
        {0xF0, 0x0F, 0x84},
        {0xF0, 0x0F, 0x85},
        {0x66, 0xE8},
        {0x66, 0xE9},
        {0x67, 0x48, 0xB8},
        {0x66, 0x0F, 0x3A, 0x0F},
        {0xF3, 0x0F, 0x38, 0xF0},
    };
    const auto& f = forms[ent8_rand32() % ARRAY_SIZE(forms)];
    vector<uint8_t> out = {0xEB, (uint8_t)f.size()};
    out.insert(out.end(), f.begin(), f.end());
    return out;
}

bool obfuscator::obfuscate_ff(vector<obfuscator::function_t>::iterator& function,
                              vector<obfuscator::instruction_t>::iterator& instruction, bool allow_ret_tramp) {
    if (!safe_for_linear_inject(instruction)) return false;
    vector<uint8_t> blob;
    const uint32_t roll = ent8_rand32() % (allow_ret_tramp ? 8u : 6u);
    switch (roll) {
    case 0:
        blob = gadget_linear_greedy_skip();
        break;
    case 1:
        blob = gadget_linear_indirect_table_trap();
        break;
    case 2:
        blob = gadget_linear_3stage_labyrinth();
        break;
    case 3:
        blob = gadget_linear_prefix_collision();
        break;
    case 4:
        blob = gadget_linear_noreturn_boundary();
        break;
    case 5:
        blob = gadget_linear_vex_evex_collision();
        break;
    case 6:
        blob = gadget_linear_call_ret_skip();
        break;
    default:
        blob = gadget_linear_call_ret_mid_overlap();
        break;
    }
    return emit_raw_linear_gadget(function->func_id, function->instructions, instruction, blob) > 0;
}

// 64-bit LEA identity encodings: lea r64, [r64 + 0] (disp8, disp32, or SIB form).
static vector<uint8_t> junk_lea_zero_disp() {
    static const uint8_t regs[] = {0, 1, 2, 3, 6, 7};
    const uint8_t r = regs[ent8_rand32() % ARRAY_SIZE(regs)];
    const uint8_t rex = (ent8_rand32() & 1u) ? 0x4Du : 0x48u;
    const uint32_t form = ent8_rand32() % 3u;
    if (form == 0u) return {rex, 0x8D, (uint8_t)(0x40u | (r << 3) | r), 0x00};
    if (form == 1u) return {rex, 0x8D, (uint8_t)(0x44u | (r << 3)), (uint8_t)(0x20u | r), 0x00};
    return {rex, 0x8D, (uint8_t)(0x80u | (r << 3) | r), 0x00, 0x00, 0x00, 0x00};
}

// 64-bit self XCHG: xchg r64, r64 (REX.W avoids 32-bit zero-extension; zero flags).
static vector<uint8_t> junk_xchg_self64() {
    static const uint8_t regs[] = {0, 1, 2, 3, 6, 7};
    const uint8_t r = regs[ent8_rand32() % ARRAY_SIZE(regs)];
    const uint8_t rex = (ent8_rand32() & 1u) ? 0x4Du : 0x48u;
    return {rex, 0x87, (uint8_t)(0xC0u | (r << 3) | r)};
}

// 64-bit self CMOVcc: cmovcc r64, r64 (zero flags, preserves full 64-bit reg).
static vector<uint8_t> junk_cmov_self64() {
    static const uint8_t regs[] = {0, 1, 2, 3, 6, 7};
    const uint8_t r = regs[ent8_rand32() % ARRAY_SIZE(regs)];
    const uint8_t rex = (ent8_rand32() & 1u) ? 0x4Du : 0x48u;
    const uint8_t cc = (uint8_t)(0x40u + (ent8_rand32() % 16u));
    return {rex, 0x0F, cc, (uint8_t)(0xC0u | (r << 3) | r)};
}

// 64-bit involutive pair: bswap r64 ; bswap r64 (zero flags, zero net reg delta).
static vector<uint8_t> junk_bswap_pair64() {
    static const uint8_t regs[] = {0, 1, 2, 3, 6, 7};
    const uint8_t r = regs[ent8_rand32() % ARRAY_SIZE(regs)];
    const uint8_t rex = (ent8_rand32() & 1u) ? 0x49u : 0x48u;
    const uint8_t op = (uint8_t)(0xC8u + r);
    return {rex, 0x0F, op, rex, 0x0F, op};
}

// 64-bit involutive pair: not r64 ; not r64 (zero flags, zero net reg delta).
static vector<uint8_t> junk_not_pair64() {
    static const uint8_t regs[] = {0, 1, 2, 3, 6, 7};
    const uint8_t r = regs[ent8_rand32() % ARRAY_SIZE(regs)];
    const uint8_t rex = (ent8_rand32() & 1u) ? 0x49u : 0x48u;
    const uint8_t mrm = (uint8_t)(0xD0u + r);
    return {rex, 0xF7, mrm, rex, 0xF7, mrm};
}

// Unexecuted data-in-code island skipped via EB rel8 containing x64-invalid,
// privileged, or truncated VEX/EVEX bytes to poison opcode/lifter histograms.
static vector<uint8_t> junk_dead_data_island() {
    static const uint8_t dead_pool[] = {
        0x06, 0x07, 0x1E, 0x1F, 0xCE, 0xD6, 0xF4, 0xFA, 0xFB, 0xCC, 0xEC, 0xEE, 0xC4, 0xC5, 0x62,
    };
    const uint8_t n = (uint8_t)(3u + (ent8_rand32() % 6u));
    vector<uint8_t> out;
    out.reserve(2u + n);
    out.push_back(0xEB);
    out.push_back(n);
    for (uint8_t i = 0; i < n; ++i) {
        out.push_back(dead_pool[ent8_rand32() % ARRAY_SIZE(dead_pool)]);
    }
    return out;
}

bool obfuscator::add_junk(vector<obfuscator::function_t>::iterator& function,
                          vector<obfuscator::instruction_t>::iterator& instruction) {
    if (!safe_for_linear_inject(instruction)) return false;
    vector<uint8_t> blob;
    switch (ent8_rand32() % 6u) {
    case 0:
        blob = junk_lea_zero_disp();
        break;
    case 1:
        blob = junk_xchg_self64();
        break;
    case 2:
        blob = junk_cmov_self64();
        break;
    case 3:
        blob = junk_bswap_pair64();
        break;
    case 4:
        blob = junk_not_pair64();
        break;
    default:
        blob = junk_dead_data_island();
        break;
    }
    return emit_raw_linear_gadget(function->func_id, function->instructions, instruction, blob) > 0;
}
