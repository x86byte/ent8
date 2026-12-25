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

using namespace std;

static void resolve_internal_branches(vector<obfuscator::instruction_t>& jit, int func_id) {
    vector<uint32_t> offs(jit.size(), 0u);
    uint32_t cur_off = 0u;
    for (size_t i = 0; i < jit.size(); ++i) {
        offs[i] = cur_off;
        cur_off += jit[i].zyinstr->info.length;
    }
    for (size_t i = 0; i < jit.size(); ++i) {
        if (!jit[i].isjmpcall || !jit[i].has_relative)
            continue;
        int64_t rel = 0;
        if (jit[i].relative.size == 8)
            rel = *(int8_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
        else if (jit[i].relative.size == 32)
            rel = *(int32_t*)(&jit[i].raw_bytes[jit[i].relative.offset]);
        int64_t target_off = (int64_t)offs[i] + jit[i].zyinstr->info.length + rel;
        for (size_t j = 0; j < jit.size(); ++j) {
            if ((int64_t)offs[j] == target_off) {
                jit[i].relative.target_func_id = func_id;
                jit[i].relative.target_inst_id = jit[j].inst_id;
                break;
            }
        }
    }
}

static bool opaque_flags_dead(const vector<obfuscator::instruction_t>& instrs,
                              vector<obfuscator::instruction_t>::const_iterator it) {
    if (it == instrs.end() || !it->zyinstr)
        return false;
    const int bid = it->block_id;
    for (int steps = 0; it != instrs.end() && steps < 8; ++it, ++steps) {
        if (!it->zyinstr || it->block_id != bid)
            return false;
        const auto m = it->zyinstr->info.mnemonic;
        if (m == ZYDIS_MNEMONIC_CMP || m == ZYDIS_MNEMONIC_TEST || m == ZYDIS_MNEMONIC_ADD || m == ZYDIS_MNEMONIC_SUB ||
            m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_AND || m == ZYDIS_MNEMONIC_OR)
            return true;
        if (m == ZYDIS_MNEMONIC_NOP || m == ZYDIS_MNEMONIC_MOV || m == ZYDIS_MNEMONIC_MOVZX ||
            m == ZYDIS_MNEMONIC_MOVSX || m == ZYDIS_MNEMONIC_MOVSXD || m == ZYDIS_MNEMONIC_LEA ||
            m == ZYDIS_MNEMONIC_PUSH || m == ZYDIS_MNEMONIC_POP)
            continue;
        return false;
    }
    return false;
}

static uint32_t modinv32_op(uint32_t m) {
    uint32_t inv = 1u;
    for (int i = 0; i < 5; ++i)
        inv *= (2u - m * inv);
    return inv;
}

bool obfuscator::insert_polynomial_opaque(vector<obfuscator::function_t>::iterator& func,
                                          vector<obfuscator::instruction_t>::iterator& instruction,
                                          const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.size() < 3)
        return false;
    auto asmrd = resolve_reg(dead_list[0]);
    auto asms = resolve_reg(dead_list[1]);
    auto asmrl = resolve_reg(dead_list[2]);
    if (!asmrd.isValid() || !asms.isValid() || !asmrl.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq() || !asmrl.isGpq())
        return false;

    // 6 runtime RSP-seeded number-theoretic and bitwise invariants (non-foldable):
    //   v0: (x*(x+1)) & 1 == 0                      (consecutive product parity)
    //   v1: (((x|1)^2 - 1) & 7) == 0                (odd square mod 8)
    //   v2: ((7*x^2 - 1) - y^2) & 7 != 0            (Collberg-Thomborson QNR mod 8)
    //   v3: (x^2 & 2) == 0                          (square mod 4 in {0,1}, never 2 or 3)
    //   v4: ((x^2 + y^2) & 3) != 3                  (sum of two squares never 3 mod 4)
    //   v5: ((x | y) - (x ^ y) - (x & y)) == 0      (64-bit bitwise-arithmetic identity)
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    asmjit::Label ok_lbl = a.newLabel();
    const uint32_t variant = ent8_rand32() % 6u;

    PolyFrameState pf =
        emit_poly_frame_save(a, {asmrd, asms, asmrl}, !opaque_flags_dead(func->instructions, instruction));
    if (variant == 0u) {
        a.mov(asmrd, x86::rsp);
        a.lea(asms, x86::ptr(asmrd, 1));
        a.imul(asmrd, asms);
        a.test(asmrd, 1);
        a.jz(ok_lbl);
        a.ud2();
    } else if (variant == 1u) {
        a.mov(asmrd, x86::rsp);
        a.or_(asmrd, 1);
        a.imul(asmrd, asmrd);
        a.sub(asmrd, 1);
        a.test(asmrd, 7);
        a.jz(ok_lbl);
        a.ud2();
    } else if (variant == 2u) {
        a.mov(asmrd, x86::rsp);
        a.mov(asms, asmrd);
        a.shr(asms, 3);
        a.imul(asmrd, asmrd);
        a.imul(asmrd, asmrd, 7);
        a.sub(asmrd, 1);
        a.imul(asms, asms);
        a.sub(asmrd, asms);
        a.test(asmrd, 7);
        a.jnz(ok_lbl);
        a.ud2();
    } else if (variant == 3u) {
        a.mov(asmrd, x86::rsp);
        a.ror(asmrd, (uint8_t)(1u + (ent8_rand32() % 15u)));
        a.imul(asmrd, asmrd);
        a.test(asmrd, 2);
        a.jz(ok_lbl);
        a.ud2();
    } else if (variant == 4u) {
        a.mov(asmrd, x86::rsp);
        a.mov(asms, asmrd);
        a.shr(asms, (uint8_t)(2u + (ent8_rand32() % 12u)));
        a.imul(asmrd, asmrd);
        a.imul(asms, asms);
        a.add(asmrd, asms);
        a.and_(asmrd, 3);
        a.cmp(asmrd, 3);
        a.jne(ok_lbl);
        a.ud2();
    } else {
        uint32_t k = ent8_rand32() | 0x5A3C1235u;
        a.mov(asmrd, x86::rsp);
        a.mov(asms, asmrd);
        a.ror(asms, (uint8_t)(3u + (ent8_rand32() % 23u)));
        a.xor_(asms, (int32_t)k);
        // asmrl = (x | y) - (x ^ y) - (x & y) == 0
        a.mov(asmrl, asmrd);
        a.or_(asmrl, asms);
        a.xor_(asmrd, asms);
        a.sub(asmrl, asmrd);
        // recover x = (x^y)^y, then x & y
        a.xor_(asmrd, asms);
        a.and_(asmrd, asms);
        a.sub(asmrl, asmrd);
        a.test(asmrl, asmrl);
        a.jz(ok_lbl);
        a.ud2();
    }
    a.bind(ok_lbl);
    emit_poly_frame_restore(a, pf);

    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    int bid = instruction->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    resolve_internal_branches(jit, func->func_id);
    size_t jsz = jit.size();
    instruction =
        func->instructions.insert(instruction, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instruction += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::insert_xor_chain_opaque(vector<obfuscator::function_t>::iterator& func,
                                         vector<obfuscator::instruction_t>::iterator& instruction,
                                         const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.size() < 3)
        return false;
    auto asmrd = resolve_reg(dead_list[0]);
    auto asms = resolve_reg(dead_list[1]);
    auto asmrt = resolve_reg(dead_list[2]);
    if (!asmrd.isValid() || !asms.isValid() || !asmrt.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq() || !asmrt.isGpq())
        return false;
    uint32_t k1 = ent8_rand32();
    uint32_t k2 = ent8_rand32();
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    asmjit::Label ok_lbl = a.newLabel();
    PolyFrameState pf =
        emit_poly_frame_save(a, {asmrd, asms, asmrt}, !opaque_flags_dead(func->instructions, instruction));
    // Runtime RSP-seeded canceling XOR/ADD chain with real conditional branch
    a.mov(asmrd, x86::rsp);
    a.mov(asms, asmrd);
    a.mov(asmrt, (int32_t)k1);
    a.xor_(asmrd, asmrt);
    a.add(asmrd, (int32_t)k2);
    a.sub(asmrd, (int32_t)k2);
    a.xor_(asmrd, asmrt);
    a.cmp(asmrd, asms);
    a.je(ok_lbl);
    a.ud2();
    a.bind(ok_lbl);
    emit_poly_frame_restore(a, pf);
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    int bid = instruction->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    resolve_internal_branches(jit, func->func_id);
    size_t jsz = jit.size();
    instruction =
        func->instructions.insert(instruction, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instruction += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::insert_division_opaque(vector<obfuscator::function_t>::iterator& func,
                                        vector<obfuscator::instruction_t>::iterator& instruction,
                                        const InstrInfo& info) {
    (void)info;
    // Save RAX, RDX, RCX, and RFLAGS explicitly because x86 IDIV always uses
    // EDX:EAX (or RDX:RAX) implicitly and overwrites both quotient and remainder.
    int32_t k1 = (int32_t)((ent8_rand32() % 0x3FFBu) + 3u);
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    asmjit::Label ok_lbl = a.newLabel();
    PolyFrameState pf =
        emit_poly_frame_save(a, {x86::rax, x86::rdx, x86::rcx}, !opaque_flags_dead(func->instructions, instruction));
    a.mov(x86::eax, x86::esp);
    a.and_(x86::eax, 0xFFFF);
    a.add(x86::eax, 1);
    a.mov(x86::ecx, k1);
    a.imul(x86::eax, x86::ecx);
    a.xor_(x86::edx, x86::edx);
    a.idiv(x86::ecx);
    a.test(x86::edx, x86::edx);
    a.jz(ok_lbl);
    a.ud2();
    a.bind(ok_lbl);
    emit_poly_frame_restore(a, pf);
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    int bid = instruction->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    resolve_internal_branches(jit, func->func_id);
    size_t jsz = jit.size();
    instruction =
        func->instructions.insert(instruction, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instruction += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::insert_rotate_opaque(vector<obfuscator::function_t>::iterator& func,
                                      vector<obfuscator::instruction_t>::iterator& instruction, const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.size() < 2)
        return false;
    auto asmrd = resolve_reg(dead_list[0]);
    auto asms = resolve_reg(dead_list[1]);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    uint8_t rot1 = (uint8_t)(1u + (ent8_rand32() % 31u));
    uint32_t k = ent8_rand32() | 1u;
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    asmjit::Label ok_lbl = a.newLabel();
    PolyFrameState pf = emit_poly_frame_save(a, {asmrd, asms}, !opaque_flags_dead(func->instructions, instruction));
    // Runtime RSP-seeded mirrored rotate + XOR bijection
    a.mov(asmrd, x86::rsp);
    a.mov(asms, asmrd);
    a.ror(asmrd, rot1);
    a.xor_(asmrd, (int32_t)k);
    a.xor_(asmrd, (int32_t)k);
    a.rol(asmrd, rot1);
    a.cmp(asmrd, asms);
    a.je(ok_lbl);
    a.ud2();
    a.bind(ok_lbl);
    emit_poly_frame_restore(a, pf);
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    int bid = instruction->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    resolve_internal_branches(jit, func->func_id);
    size_t jsz = jit.size();
    instruction =
        func->instructions.insert(instruction, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instruction += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::insert_advanced_opaque(vector<obfuscator::function_t>::iterator& func,
                                        vector<obfuscator::instruction_t>::iterator& instruction,
                                        const InstrInfo& info) {
    int choice = (int)(ent8_rand32() % 4u);
    switch (choice) {
    case 0:
    case 1:
        return insert_polynomial_opaque(func, instruction, info);
    case 2:
        return insert_xor_chain_opaque(func, instruction, info);
    case 3:
        return insert_rotate_opaque(func, instruction, info);
    }
    return false;
}

bool obfuscator::insert_opaque_predicate(vector<obfuscator::function_t>::iterator& func,
                                         vector<obfuscator::instruction_t>::iterator& instruction,
                                         const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.size() < 2)
        return false;
    auto asmrd = resolve_reg(dead_list[0]);
    auto asms = resolve_reg(dead_list[1]);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    uint32_t m = ent8_rand32() | 1u;
    if (m == 1u)
        m = 0x9E3779B1u;
    uint32_t m_inv = modinv32_op(m);
    uint32_t c = ent8_rand32();
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    asmjit::Label ok_lbl = a.newLabel();
    PolyFrameState pf = emit_poly_frame_save(a, {asmrd, asms}, !opaque_flags_dead(func->instructions, instruction));
    // Runtime RSP-seeded 32-bit modular-inverse affine round-trip predicate
    a.mov(asmrd.r32(), x86::esp);
    a.mov(asms.r32(), asmrd.r32());
    a.imul(asmrd.r32(), asmrd.r32(), (int32_t)m);
    a.add(asmrd.r32(), (int32_t)c);
    a.sub(asmrd.r32(), (int32_t)c);
    a.imul(asmrd.r32(), asmrd.r32(), (int32_t)m_inv);
    a.cmp(asmrd.r32(), asms.r32());
    a.je(ok_lbl);
    a.ud2();
    a.bind(ok_lbl);
    emit_poly_frame_restore(a, pf);
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0)
        return false;
    auto jit = this->disassemble_blob(ch.textSection()->buffer().data(), (uint32_t)sz);
    if (jit.empty())
        return false;
    int bid = instruction->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    resolve_internal_branches(jit, func->func_id);
    size_t jsz = jit.size();
    instruction =
        func->instructions.insert(instruction, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instruction += (ptrdiff_t)jsz;
    return true;
}
