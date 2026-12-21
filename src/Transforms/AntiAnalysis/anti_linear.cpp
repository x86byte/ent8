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
// instruction_t so block shuffling and compaction never split a short jump
// away from its trailing dead-byte island or rogue opcode prefix.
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

// 1. Short skip over an optional decoy filler + greedy incomplete opcode prefix.
//    CPU jumps cleanly past the island; linear-sweep decoders fall into the
//    trailing prefix and swallow 1-8 bytes of the real instruction that follows.
static vector<uint8_t> gadget_linear_greedy_skip() {
    static const vector<uint8_t> fillers[] = {
        {},
        {0x90},
        {0xCC},
        {0xC3},
        {0x5D, 0xC3},
        {0x66, 0x90},
        {0xF4},
    };
    static const vector<uint8_t> tails[] = {
        {0x48, 0xB8},       // movabs rax, imm64
        {0x48, 0xB9},       // movabs rcx, imm64
        {0x49, 0xBA},       // movabs r10, imm64
        {0x49, 0xBB},       // movabs r11, imm64
        {0x48, 0xBE},       // movabs rsi, imm64
        {0x48, 0xBF},       // movabs rdi, imm64
        {0xE8},             // call rel32
        {0xE9},             // jmp rel32
        {0x0F, 0x84},       // je rel32
        {0x0F, 0x85},       // jne rel32
        {0x0F, 0x82},       // jb rel32
        {0x68},             // push imm32
        {0x81, 0xEC},       // sub esp, imm32
        {0x48, 0x81, 0xC4}, // add rsp, imm32
        {0xC7, 0x05},       // mov dword [rip+disp32], imm32
    };
    const auto& f = fillers[ent8_rand32() % (sizeof(fillers) / sizeof(fillers[0]))];
    const auto& t = tails[ent8_rand32() % (sizeof(tails) / sizeof(tails[0]))];
    const uint8_t skip = (uint8_t)(f.size() + t.size());
    vector<uint8_t> out;
    out.reserve(2u + skip);
    out.push_back(0xEB);
    out.push_back(skip);
    out.insert(out.end(), f.begin(), f.end());
    out.insert(out.end(), t.begin(), t.end());
    return out;
}

// 2. Fake 0xFF indirect-call/jmp ModRM island with truncated displacement.
static vector<uint8_t> gadget_linear_ff_trap() {
    static const vector<uint8_t> forms[] = {
        {0xFF, 0x15},             // call [rip+disp32]
        {0xFF, 0x25},             // jmp  [rip+disp32]
        {0x48, 0xFF, 0x15},       // REX.W call [rip+disp32]
        {0xFF, 0x14, 0x25},       // call [abs32]
        {0xFF, 0x24, 0x25},       // jmp  [abs32]
        {0xCC, 0xFF, 0x15},       // int3 + call [rip+disp32]
        {0x90, 0xFF, 0x25},       // nop + jmp [rip+disp32]
    };
    const auto& f = forms[ent8_rand32() % (sizeof(forms) / sizeof(forms[0]))];
    vector<uint8_t> out = {0xEB, (uint8_t)f.size()};
    out.insert(out.end(), f.begin(), f.end());
    return out;
}

// 3. Cascading dual-jump overlapping immediate chain (10 bytes):
//    0: jmp +4 ; 2: <movabs prefix> <near-branch prefix> ; 6: jmp +2 ; 8: <tail prefix>
//    Runtime path executes 0 -> 6 -> 10; linear sweep consumes offset 6..11 inside movabs.
static vector<uint8_t> gadget_linear_cascade() {
    static const uint8_t lead_tbl[][2] = {
        {0x48, 0xB8}, {0x48, 0xB9}, {0x48, 0xBA}, {0x48, 0xBB}, {0x49, 0xBA}, {0x49, 0xBB},
    };
    static const uint8_t mid_tbl[][2] = {
        {0x0F, 0x84}, {0x0F, 0x85}, {0xFF, 0x15}, {0xFF, 0x25},
    };
    static const uint8_t tail_tbl[][2] = {
        {0x48, 0xB8}, {0x49, 0xBB}, {0x0F, 0x84}, {0xFF, 0x25},
    };
    const auto& lead = lead_tbl[ent8_rand32() % (sizeof(lead_tbl) / sizeof(lead_tbl[0]))];
    const auto& mid = mid_tbl[ent8_rand32() % (sizeof(mid_tbl) / sizeof(mid_tbl[0]))];
    const auto& tail = tail_tbl[ent8_rand32() % (sizeof(tail_tbl) / sizeof(tail_tbl[0]))];
    return {0xEB, 0x04, lead[0], lead[1], mid[0], mid[1], 0xEB, 0x02, tail[0], tail[1]};
}

// 4. Invalid LOCK / 16-bit / multi-byte SIMD prefix collision.
static vector<uint8_t> gadget_linear_prefix_collision() {
    static const vector<uint8_t> forms[] = {
        {0xF0, 0x0F, 0x84},       // LOCK + je rel32
        {0xF0, 0x0F, 0x85},       // LOCK + jne rel32
        {0x66, 0xE8},             // 16-bit call rel16
        {0x66, 0xE9},             // 16-bit jmp rel16
        {0x67, 0x48, 0xB8},       // addr-size + REX.W movabs rax
        {0x66, 0x0F, 0x3A, 0x0F}, // palignr (consumes ModRM + disp + imm8)
        {0xF3, 0x0F, 0x38, 0xF0}, // crc32 prefix (consumes ModRM + disp)
    };
    const auto& f = forms[ent8_rand32() % (sizeof(forms) / sizeof(forms[0]))];
    vector<uint8_t> out = {0xEB, (uint8_t)f.size()};
    out.insert(out.end(), f.begin(), f.end());
    return out;
}

// 5. Fake function boundary / epilogue + trailing greedy opcode prefix.
static vector<uint8_t> gadget_linear_fake_boundary() {
    static const vector<uint8_t> forms[] = {
        {0xC3, 0xCC, 0xCC, 0x48, 0xB8},
        {0x5D, 0xC3, 0xCC, 0x0F, 0x84},
        {0x48, 0x83, 0xC4, 0x28, 0xC3, 0xE8},
        {0xCC, 0xCC, 0xFF, 0x25},
    };
    const auto& f = forms[ent8_rand32() % (sizeof(forms) / sizeof(forms[0]))];
    vector<uint8_t> out = {0xEB, (uint8_t)f.size()};
    out.insert(out.end(), f.begin(), f.end());
    return out;
}

bool obfuscator::obfuscate_ff(vector<obfuscator::function_t>::iterator& function,
                              vector<obfuscator::instruction_t>::iterator& instruction) {
    if (!safe_for_linear_inject(instruction)) return false;
    vector<uint8_t> blob;
    switch (ent8_rand32() % 5u) {
    case 0:
        blob = gadget_linear_greedy_skip();
        break;
    case 1:
        blob = gadget_linear_ff_trap();
        break;
    case 2:
        blob = gadget_linear_cascade();
        break;
    case 3:
        blob = gadget_linear_prefix_collision();
        break;
    default:
        blob = gadget_linear_fake_boundary();
        break;
    }
    return emit_raw_linear_gadget(function->func_id, function->instructions, instruction, blob) > 0;
}

// 64-bit LEA identity encodings: lea r64, [r64 + 0] (zero flags, zero reg delta, zero mem).
static vector<uint8_t> junk_lea_zero_disp() {
    static const uint8_t regs[] = {0, 1, 2, 3, 6, 7}; // rax, rcx, rdx, rbx, rsi, rdi (or r8..r11, r14, r15)
    const uint8_t r = regs[ent8_rand32() % (sizeof(regs) / sizeof(regs[0]))];
    const uint8_t rex = (ent8_rand32() & 1u) ? 0x4Du : 0x48u;
    if ((ent8_rand32() & 1u) == 0u) {
        return {rex, 0x8D, (uint8_t)(0x40u | (r << 3) | r), 0x00};
    }
    return {rex, 0x8D, (uint8_t)(0x80u | (r << 3) | r), 0x00, 0x00, 0x00, 0x00};
}

// 64-bit self XCHG encodings: xchg r64, r64 (REX.W avoids 32-bit zero-extension; zero flags).
static vector<uint8_t> junk_xchg_self64() {
    static const uint8_t regs[] = {0, 1, 2, 3, 6, 7};
    const uint8_t r = regs[ent8_rand32() % (sizeof(regs) / sizeof(regs[0]))];
    const uint8_t rex = (ent8_rand32() & 1u) ? 0x4Du : 0x48u;
    return {rex, 0x87, (uint8_t)(0xC0u | (r << 3) | r)};
}

// 64-bit self CMOVcc encodings: cmovcc r64, r64 (zero flags, preserves full 64-bit reg).
static vector<uint8_t> junk_cmov_self64() {
    static const uint8_t regs[] = {0, 1, 2, 3, 6, 7};
    const uint8_t r = regs[ent8_rand32() % (sizeof(regs) / sizeof(regs[0]))];
    const uint8_t rex = (ent8_rand32() & 1u) ? 0x4Du : 0x48u;
    const uint8_t cc = (uint8_t)(0x40u + (ent8_rand32() % 16u));
    return {rex, 0x0F, cc, (uint8_t)(0xC0u | (r << 3) | r)};
}

// Unexecuted data-in-code island skipped via EB rel8, containing invalid x64-mode
// or privileged opcode bytes to pollute linear-sweep opcode histograms.
static vector<uint8_t> junk_dead_data_island() {
    static const uint8_t dead_pool[] = {
        0x06, // invalid push es (64-bit)
        0x07, // invalid pop es (64-bit)
        0x1E, // invalid push ds (64-bit)
        0x1F, // invalid pop ds (64-bit)
        0xCE, // invalid into (64-bit)
        0xD6, // undocumented salc
        0xF4, // hlt
        0xFA, // cli
        0xFB, // sti
        0xCC, // int3
        0xEC, // in al, dx
        0xEE, // out dx, al
    };
    const uint8_t n = (uint8_t)(3u + (ent8_rand32() % 5u));
    vector<uint8_t> out;
    out.reserve(2u + n);
    out.push_back(0xEB);
    out.push_back(n);
    for (uint8_t i = 0; i < n; ++i) {
        out.push_back(dead_pool[ent8_rand32() % (sizeof(dead_pool) / sizeof(dead_pool[0]))]);
    }
    return out;
}

bool obfuscator::add_junk(vector<obfuscator::function_t>::iterator& function,
                          vector<obfuscator::instruction_t>::iterator& instruction) {
    if (!safe_for_linear_inject(instruction)) return false;
    vector<uint8_t> blob;
    switch (ent8_rand32() % 4u) {
    case 0:
        blob = junk_lea_zero_disp();
        break;
    case 1:
        blob = junk_xchg_self64();
        break;
    case 2:
        blob = junk_cmov_self64();
        break;
    default:
        blob = junk_dead_data_island();
        break;
    }
    return emit_raw_linear_gadget(function->func_id, function->instructions, instruction, blob) > 0;
}
