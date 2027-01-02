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

using namespace asmjit;
using namespace std;

namespace {

    inline uint32_t mba_rng() {
        return ent8_rand32();
    }

    inline uint64_t mba_modinv64(uint64_t a) {
        uint64_t inv = a;
        for (int i = 0; i < 6; ++i)
            inv *= 2ULL - a * inv;
        return inv;
    }

    inline uint32_t mba_modinv32(uint32_t a) {
        uint32_t inv = a;
        for (int i = 0; i < 5; ++i)
            inv *= 2u - a * inv;
        return inv;
    }

    // 2-stage invertible SPN bijection mod 2^w:
    //   f(v)   = ((v * m1 + b1) ^ k) * m2
    //   f^-1(z) = ((z * m2_inv) ^ k - b1) * m1_inv
    // Breaks linear-only MBA simplifiers because XOR sits between two odd multiplications.
    inline void emit_spn_wrap(x86::Assembler& a, const x86::Gp& dst, const x86::Gp& t, bool is64) {
        const uint32_t b1 = (mba_rng() & 0x3FFFFFFFu) | 0x13579u;
        const uint32_t k = (mba_rng() & 0x7FFFFFFFu) | 0x2468Au;
        if (is64) {
            const uint64_t m1 = ((uint64_t)mba_rng() << 32) | ((mba_rng() | 1u) & 0xFFFFFFFFu);
            const uint64_t m2 = ((uint64_t)mba_rng() << 32) | ((mba_rng() | 1u) & 0xFFFFFFFFu);
            const uint64_t m1i = mba_modinv64(m1);
            const uint64_t m2i = mba_modinv64(m2);
            a.mov(t, static_cast<int64_t>(m1));
            a.imul(dst, t);
            a.add(dst, static_cast<int32_t>(b1));
            a.xor_(dst, static_cast<int32_t>(k));
            a.mov(t, static_cast<int64_t>(m2));
            a.imul(dst, t);
            // Exact inverse
            a.mov(t, static_cast<int64_t>(m2i));
            a.imul(dst, t);
            a.xor_(dst, static_cast<int32_t>(k));
            a.sub(dst, static_cast<int32_t>(b1));
            a.mov(t, static_cast<int64_t>(m1i));
            a.imul(dst, t);
        } else {
            const uint32_t m1 = (mba_rng() | 1u);
            const uint32_t m2 = (mba_rng() | 1u);
            const uint32_t m1i = mba_modinv32(m1);
            const uint32_t m2i = mba_modinv32(m2);
            a.imul(dst, dst, static_cast<int32_t>(m1));
            a.add(dst, static_cast<int32_t>(b1));
            a.xor_(dst, static_cast<int32_t>(k));
            a.imul(dst, dst, static_cast<int32_t>(m2));
            // Exact inverse
            a.imul(dst, dst, static_cast<int32_t>(m2i));
            a.xor_(dst, static_cast<int32_t>(k));
            a.sub(dst, static_cast<int32_t>(b1));
            a.imul(dst, dst, static_cast<int32_t>(m1i));
        }
    }

    // 3-stage rotate-SPN bijection mod 2^w (no adjacent self-canceling pairs):
    //   f(v)    = (rol(v * m1 + b1, r) ^ k) * m2
    //   f^-1(z) = (ror((z * m2_inv) ^ k, r) - b1) * m1_inv
    inline void emit_rot_spn_wrap(x86::Assembler& a, const x86::Gp& dst, const x86::Gp& t, bool is64) {
        const uint32_t b1 = (mba_rng() & 0x3FFFFFFFu) | 0x05A5Au;
        const uint32_t k = (mba_rng() & 0x7FFFFFFFu) | 0x3C3C3u;
        const uint8_t r = static_cast<uint8_t>((mba_rng() % (is64 ? 31u : 15u)) + 1u);
        if (is64) {
            const uint64_t m1 = ((uint64_t)mba_rng() << 32) | ((mba_rng() | 1u) & 0xFFFFFFFFu);
            const uint64_t m2 = ((uint64_t)mba_rng() << 32) | ((mba_rng() | 1u) & 0xFFFFFFFFu);
            const uint64_t m1i = mba_modinv64(m1);
            const uint64_t m2i = mba_modinv64(m2);
            a.mov(t, static_cast<int64_t>(m1));
            a.imul(dst, t);
            a.add(dst, static_cast<int32_t>(b1));
            a.rol(dst, r);
            a.xor_(dst, static_cast<int32_t>(k));
            a.mov(t, static_cast<int64_t>(m2));
            a.imul(dst, t);
            a.mov(t, static_cast<int64_t>(m2i));
            a.imul(dst, t);
            a.xor_(dst, static_cast<int32_t>(k));
            a.ror(dst, r);
            a.sub(dst, static_cast<int32_t>(b1));
            a.mov(t, static_cast<int64_t>(m1i));
            a.imul(dst, t);
        } else {
            const uint32_t m1 = (mba_rng() | 1u);
            const uint32_t m2 = (mba_rng() | 1u);
            const uint32_t m1i = mba_modinv32(m1);
            const uint32_t m2i = mba_modinv32(m2);
            a.imul(dst, dst, static_cast<int32_t>(m1));
            a.add(dst, static_cast<int32_t>(b1));
            a.rol(dst, r);
            a.xor_(dst, static_cast<int32_t>(k));
            a.imul(dst, dst, static_cast<int32_t>(m2));
            a.imul(dst, dst, static_cast<int32_t>(m2i));
            a.xor_(dst, static_cast<int32_t>(k));
            a.ror(dst, r);
            a.sub(dst, static_cast<int32_t>(b1));
            a.imul(dst, dst, static_cast<int32_t>(m1i));
        }
    }

    // Wrap `dst` in an exact invertible linear bijection mod 2^w with no adjacent canceling pair:
    //   f(v)    = (v + b) * m
    //   f^-1(z) = (z * m_inv) - b
    inline void emit_affine_wrap(x86::Assembler& a, const x86::Gp& dst, const x86::Gp& t, bool is64) {
        const uint32_t b = (mba_rng() & 0x3FFFFFFFu) | 0x10101u;
        if (is64) {
            const uint64_t m = ((uint64_t)mba_rng() << 32) | ((mba_rng() | 1u) & 0xFFFFFFFFu);
            const uint64_t minv = mba_modinv64(m);
            a.add(dst, static_cast<int32_t>(b));
            a.mov(t, static_cast<int64_t>(m));
            a.imul(dst, t);
            a.mov(t, static_cast<int64_t>(minv));
            a.imul(dst, t);
            a.sub(dst, static_cast<int32_t>(b));
        } else {
            const uint32_t m = (mba_rng() | 1u);
            const uint32_t minv = mba_modinv32(m);
            a.add(dst, static_cast<int32_t>(b));
            a.imul(dst, dst, static_cast<int32_t>(m));
            a.imul(dst, dst, static_cast<int32_t>(minv));
            a.sub(dst, static_cast<int32_t>(b));
        }
    }

    x86::Gp pick_scratch_gp64(const x86::Gp& a, const x86::Gp& b, const x86::Gp& c = x86::rsp) {
        static const x86::Gp pool[] = {x86::r10, x86::r11, x86::r9, x86::r8, x86::rcx, x86::rdx, x86::rax};
        const uint32_t ida = a.id();
        const uint32_t idb = b.id();
        const uint32_t idc = c.id();
        for (const auto& cand : pool) {
            if (cand.id() != ida && cand.id() != idb && cand.id() != idc && cand.id() != x86::rsp.id()) {
                return cand;
            }
        }
        return x86::Gp();
    }

    x86::Gp as_width(const x86::Gp& r, bool is64) {
        return is64 ? static_cast<x86::Gp>(r.r64()) : static_cast<x86::Gp>(r.r32());
    }

    bool extract_reg_reg(const Ent8Engine::CodeInsn& ins, x86::Gp& out_dst, x86::Gp& out_src, bool& out_is64) {
        const auto& op0 = ins.decoded->operands[0];
        const auto& op1 = ins.decoded->operands[1];
        if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op1.type != ZYDIS_OPERAND_TYPE_REGISTER)
            return false;
        if (op0.size != op1.size || (op0.size != 32 && op0.size != 64))
            return false;

        auto d = resolve_reg(op0.reg.value);
        auto s = resolve_reg(op1.reg.value);
        if (!d.isValid() || !s.isValid())
            return false;
        if (d.id() == s.id() || d.id() == x86::rsp.id() || s.id() == x86::rsp.id())
            return false;

        out_is64 = (op0.size == 64);
        out_dst = as_width(d, out_is64);
        out_src = as_width(s, out_is64);
        return true;
    }

    bool replace_ins_with_code(Ent8Engine* self, vector<Ent8Engine::CodeUnit>::iterator& func,
                               vector<Ent8Engine::CodeInsn>::iterator& ins, asmjit::CodeHolder& ch) {
        const uint8_t* sb = ch.textSection()->buffer().data();
        const size_t sz = ch.textSection()->buffer().size();
        if (sz == 0)
            return false;
        auto jit = self->disassemble_blob(sb, static_cast<uint32_t>(sz));
        if (jit.empty())
            return false;

        const size_t idx = (size_t)(ins - func->instructions.begin());
        const int saved_op = ins->op_id;
        const int saved_bid = ins->block_id;
        for (auto& ji : jit)
            ji.block_id = saved_bid;
        jit.front().op_id = saved_op;

        const size_t count = jit.size();
        func->instructions.erase(func->instructions.begin() + (ptrdiff_t)idx);
        ins = func->instructions.insert(func->instructions.begin() + (ptrdiff_t)idx, make_move_iterator(jit.begin()),
                                        make_move_iterator(jit.end()));
        ins += (ptrdiff_t)count - 1;
        return true;
    }

    // Emit an invertible 32/64-bit immediate decode sequence into scratch register `t` (no plaintext imm).
    inline void emit_encoded_imm(x86::Assembler& a, const x86::Gp& t, int64_t imm64, bool is64) {
        const uint32_t scheme = mba_rng() % 3u;
        if (!is64) {
            const uint32_t plain = static_cast<uint32_t>(imm64);
            if (scheme == 0u) {
                uint32_t mul = mba_rng() | 1u;
                if (mul == 1u)
                    mul = 0x9E3779B1u;
                const uint32_t inv = mba_modinv32(mul);
                const uint32_t add_k = mba_rng() | 1u;
                const uint32_t enc = plain * mul + add_k;
                a.mov(t, static_cast<int32_t>(enc));
                a.sub(t, static_cast<int32_t>(add_k));
                a.imul(t, t, static_cast<int32_t>(inv));
            } else if (scheme == 1u) {
                const uint32_t k = mba_rng() | 0x01010101u;
                const uint32_t b = mba_rng() | 1u;
                const uint8_t r = static_cast<uint8_t>(1u + (mba_rng() % 31u));
                const uint32_t x = plain ^ k;
                const uint32_t ror_v = (x >> r) | (x << (32u - r));
                const uint32_t enc = ror_v + b;
                a.mov(t, static_cast<int32_t>(enc));
                a.sub(t, static_cast<int32_t>(b));
                a.rol(t, r);
                a.xor_(t, static_cast<int32_t>(k));
            } else {
                const uint32_t k = mba_rng() | 0x01010101u;
                const uint32_t b = mba_rng() | 1u;
                const uint32_t enc = (~(plain + b)) ^ k;
                a.mov(t, static_cast<int32_t>(enc));
                a.xor_(t, static_cast<int32_t>(k));
                a.not_(t);
                a.sub(t, static_cast<int32_t>(b));
            }
        } else {
            const uint64_t plain = static_cast<uint64_t>(imm64);
            const uint64_t m = ((uint64_t)mba_rng() << 32) | (mba_rng() | 1u);
            const uint64_t inv = mba_modinv64(m);
            const uint64_t k = ((uint64_t)mba_rng() << 32) | (mba_rng() | 1u);
            const int32_t b32 = static_cast<int32_t>(mba_rng() | 1u);
            const uint64_t enc = (plain ^ k) * m + static_cast<uint64_t>(static_cast<int64_t>(b32));
            a.mov(t, static_cast<int64_t>(enc));
            a.sub(t, b32);
            a.push(x86::rax);
            a.mov(x86::rax, static_cast<int64_t>(inv));
            a.imul(t, x86::rax);
            a.mov(x86::rax, static_cast<int64_t>(k));
            a.xor_(t, x86::rax);
            a.pop(x86::rax);
        }
    }

} // namespace

// Mixed Boolean-Arithmetic (MBA) for ADD:
//   v0: x + y = (x ^ y) + 2*(x & y)
//   v1: x + y = (x | y) + (x & y)
//   v2: x + y = ((x ^ y) + 2*(x & y) + K) - K
bool Ent8Engine::mba_mutate_add(vector<CodeUnit>::iterator& func, vector<CodeInsn>::iterator& ins) {
    if (ins->is_first_instruction || !flags_dead_from(func->instructions, next(ins), 12, true, false))
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64)) {
        const auto& op0 = ins->decoded->operands[0];
        const auto& op1 = ins->decoded->operands[1];
        if (ins->has_reloc || op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
            (op0.size != 32 && op0.size != 64))
            return false;
        auto d = resolve_reg(op0.reg.value);
        if (!d.isValid() || d.id() == x86::rsp.id())
            return false;
        is64 = (op0.size == 64);
        x = as_width(d, is64);
        const int64_t imm64 = op1.imm.is_signed ? op1.imm.value.s : static_cast<int64_t>(op1.imm.value.u);
        x86::Gp t64 = pick_scratch_gp64(x, x, is64 ? x86::rax : x86::rsp);
        if (!t64.isValid())
            return false;
        x86::Gp k64 = pick_scratch_gp64(x, t64, is64 ? x86::rax : x86::rsp);
        if (!k64.isValid())
            return false;
        x86::Gp t = as_width(t64, is64);
        x86::Gp k = as_width(k64, is64);
        auto& ch = acquire_code_holder();
        x86::Assembler a(&ch);
        a.push(t64);
        a.push(k64);
        emit_encoded_imm(a, k, imm64, is64);
        a.mov(t, x);
        a.and_(t, k);
        a.xor_(x, k);
        a.shl(t, 1);
        a.add(x, t);
        if (config_.profile == ProtectionProfile::Max && (mba_rng() & 1u) == 0u)
            emit_affine_wrap(a, x, t, is64);
        a.pop(k64);
        a.pop(t64);
        return replace_ins_with_code(this, func, ins, ch);
    }
    x86::Gp t64 = pick_scratch_gp64(x, y);
    if (!t64.isValid())
        return false;
    x86::Gp t = as_width(t64, is64);

    const FuncAnalysis* fa = get_active_fa(func->unit_id);
    const bool fast_loop = (config_.profile != ProtectionProfile::Max) && fa && ins->block_id >= 0 &&
                           (size_t)ins->block_id < fa->blocks.size() && fa->blocks[ins->block_id].loop_depth > 0;
    static const uint32_t kFastAdd[4] = {0u, 1u, 2u, 4u};
    const uint32_t variant = fast_loop ? kFastAdd[mba_rng() % 4u] : (mba_rng() % 6u);
    x86::Gp u64;
    if (variant == 4u) {
        u64 = pick_scratch_gp64(x, y, t64);
        if (!u64.isValid())
            return false;
    }
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    a.push(t64);
    if (variant == 0u) {
        a.mov(t, x);
        a.and_(t, y);
        a.xor_(x, y);
        a.shl(t, 1);
        a.add(x, t);
    } else if (variant == 1u) {
        a.mov(t, x);
        a.and_(t, y);
        a.or_(x, y);
        a.add(x, t);
    } else if (variant == 2u) {
        const int32_t k = static_cast<int32_t>((mba_rng() & 0x3FFFFFFFu) + 1u);
        a.mov(t, x);
        a.and_(t, y);
        a.xor_(x, y);
        a.shl(t, 1);
        a.add(x, k);
        a.add(x, t);
        a.sub(x, k);
    } else if (variant == 3u) {
        // Affine-wrapped linear MBA: ((x | y) + (x & y)) * m * m_inv mod 2^w
        a.mov(t, x);
        a.and_(t, y);
        a.or_(x, y);
        a.add(x, t);
        emit_affine_wrap(a, x, t, is64);
    } else if (variant == 4u) {
        // Nested complement identity: x + y = (x ^ ~y) - 2*(~x & ~y) - 1
        // a 32-bit not on y would discard its upper half.
        x86::Gp u = as_width(u64, is64);
        a.push(u64);
        a.mov(u, y);
        a.not_(u);
        a.mov(t, x);
        a.not_(t);
        a.and_(t, u);
        a.xor_(x, u);
        a.shl(t, 1);
        a.sub(x, t);
        a.sub(x, 1);
        a.pop(u64);
    } else {
        // Unique 2-stage SPN-wrapped MBA ADD: SPN((x | y) + (x & y))
        a.mov(t, x);
        a.and_(t, y);
        a.or_(x, y);
        a.add(x, t);
        emit_spn_wrap(a, x, t, is64);
    }
    a.pop(t64);
    return replace_ins_with_code(this, func, ins, ch);
}

// Mixed Boolean-Arithmetic (MBA) for SUB:
//   v0: x - y = (x ^ y) - 2*(~x & y)
//   v1: x - y = (x & ~y) - (~x & y)
bool Ent8Engine::mba_mutate_sub(vector<CodeUnit>::iterator& func, vector<CodeInsn>::iterator& ins) {
    if (ins->is_first_instruction || !flags_dead_from(func->instructions, next(ins), 12, true, false))
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64))
        return false;
    x86::Gp t1_64 = pick_scratch_gp64(x, y);
    if (!t1_64.isValid())
        return false;
    x86::Gp t1 = as_width(t1_64, is64);

    const FuncAnalysis* fa = get_active_fa(func->unit_id);
    const bool fast_loop = (config_.profile != ProtectionProfile::Max) && fa && ins->block_id >= 0 &&
                           (size_t)ins->block_id < fa->blocks.size() && fa->blocks[ins->block_id].loop_depth > 0;
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    const uint32_t variant = fast_loop ? (mba_rng() % 2u) : (mba_rng() % 3u);
    if (variant == 0u) {
        a.push(t1_64);
        a.mov(t1, x);
        a.not_(t1);
        a.and_(t1, y);
        a.xor_(x, y);
        a.shl(t1, 1);
        a.sub(x, t1);
        a.pop(t1_64);
    } else if (variant == 1u) {
        x86::Gp t2_64 = pick_scratch_gp64(x, y, t1_64);
        if (!t2_64.isValid())
            return false;
        x86::Gp t2 = as_width(t2_64, is64);
        a.push(t1_64);
        a.push(t2_64);
        a.mov(t1, x);
        a.not_(t1);
        a.and_(t1, y);
        a.mov(t2, y);
        a.not_(t2);
        a.and_(x, t2);
        a.sub(x, t1);
        a.pop(t2_64);
        a.pop(t1_64);
    } else {
        // Complement duality: x - y = ~(~x + y), wrapped in 2-stage SPN bijection
        a.push(t1_64);
        a.not_(x);
        a.add(x, y);
        a.not_(x);
        emit_spn_wrap(a, x, t1, is64);
        a.pop(t1_64);
    }
    return replace_ins_with_code(this, func, ins, ch);
}

// Mixed Boolean-Arithmetic (MBA) for XOR:
//   v0: x ^ y = (x | y) - (x & y)
//   v1: x ^ y = (x + y) - 2*(x & y)
bool Ent8Engine::mba_mutate_xor(vector<CodeUnit>::iterator& func, vector<CodeInsn>::iterator& ins) {
    if (ins->is_first_instruction || !flags_dead_from(func->instructions, next(ins), 12, true, false))
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64)) {
        const auto& op0 = ins->decoded->operands[0];
        const auto& op1 = ins->decoded->operands[1];
        if (ins->has_reloc || op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE ||
            (op0.size != 32 && op0.size != 64))
            return false;
        auto d = resolve_reg(op0.reg.value);
        if (!d.isValid() || d.id() == x86::rsp.id())
            return false;
        is64 = (op0.size == 64);
        x = as_width(d, is64);
        const int64_t imm64 = op1.imm.is_signed ? op1.imm.value.s : static_cast<int64_t>(op1.imm.value.u);
        x86::Gp t64 = pick_scratch_gp64(x, x, is64 ? x86::rax : x86::rsp);
        if (!t64.isValid())
            return false;
        x86::Gp k64 = pick_scratch_gp64(x, t64, is64 ? x86::rax : x86::rsp);
        if (!k64.isValid())
            return false;
        x86::Gp t = as_width(t64, is64);
        x86::Gp k = as_width(k64, is64);
        auto& ch = acquire_code_holder();
        x86::Assembler a(&ch);
        a.push(t64);
        a.push(k64);
        emit_encoded_imm(a, k, imm64, is64);
        a.mov(t, x);
        a.and_(t, k);
        a.or_(x, k);
        a.sub(x, t);
        if (config_.profile == ProtectionProfile::Max && (mba_rng() & 1u) == 0u)
            emit_rot_spn_wrap(a, x, t, is64);
        a.pop(k64);
        a.pop(t64);
        return replace_ins_with_code(this, func, ins, ch);
    }
    x86::Gp t64 = pick_scratch_gp64(x, y);
    if (!t64.isValid())
        return false;
    x86::Gp t = as_width(t64, is64);

    const FuncAnalysis* fa = get_active_fa(func->unit_id);
    const bool fast_loop = (config_.profile != ProtectionProfile::Max) && fa && ins->block_id >= 0 &&
                           (size_t)ins->block_id < fa->blocks.size() && fa->blocks[ins->block_id].loop_depth > 0;
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    static const uint32_t kFastXor64[3] = {0u, 1u, 4u};
    const uint32_t variant = fast_loop ? (is64 ? kFastXor64[mba_rng() % 3u] : (mba_rng() % 2u))
                                       : (is64 ? (mba_rng() % 5u) : (mba_rng() % 4u));
    a.push(t64);
    if (variant == 0u) {
        a.mov(t, x);
        a.and_(t, y);
        a.or_(x, y);
        a.sub(x, t);
    } else if (variant == 1u) {
        a.mov(t, x);
        a.and_(t, y);
        a.add(x, y);
        a.shl(t, 1);
        a.sub(x, t);
    } else if (variant == 2u) {
        // Affine-wrapped MBA XOR: (((x | y) - (x & y)) * m + b - b) * m_inv
        a.mov(t, x);
        a.and_(t, y);
        a.or_(x, y);
        a.sub(x, t);
        emit_affine_wrap(a, x, t, is64);
    } else if (variant == 3u) {
        // 3-term linear MBA XOR wrapped in SPN: SPN(2*(x | y) - (x + y))
        a.mov(t, x);
        a.or_(t, y);
        a.shl(t, 1);
        a.add(x, y);
        a.sub(t, x);
        a.mov(x, t);
        emit_spn_wrap(a, x, t, is64);
    } else {
        // Rotate-SPN wrapped MBA XOR (eliminates dead scratch-only sequence).
        a.mov(t, x);
        a.and_(t, y);
        a.or_(x, y);
        a.sub(x, t);
        emit_rot_spn_wrap(a, x, t, is64);
    }
    a.pop(t64);
    return replace_ins_with_code(this, func, ins, ch);
}

// Mixed Boolean-Arithmetic (MBA) for AND:
//   v0: x & y = (x + y) - (x | y)
//   v1: x & y = ~(~x | ~y)
bool Ent8Engine::mba_mutate_and(vector<CodeUnit>::iterator& func, vector<CodeInsn>::iterator& ins) {
    if (ins->is_first_instruction || !flags_dead_from(func->instructions, next(ins), 12, true, false))
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64))
        return false;
    x86::Gp t64 = pick_scratch_gp64(x, y);
    if (!t64.isValid())
        return false;
    x86::Gp t = as_width(t64, is64);

    const FuncAnalysis* fa = get_active_fa(func->unit_id);
    const bool fast_loop = (config_.profile != ProtectionProfile::Max) && fa && ins->block_id >= 0 &&
                           (size_t)ins->block_id < fa->blocks.size() && fa->blocks[ins->block_id].loop_depth > 0;
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    const uint32_t variant = fast_loop ? (mba_rng() % 2u) : (mba_rng() % 3u);
    a.push(t64);
    if (variant == 0u) {
        a.mov(t, x);
        a.or_(t, y);
        a.add(x, y);
        a.sub(x, t);
    } else if (variant == 1u) {
        a.mov(t, y);
        a.not_(x);
        a.not_(t);
        a.or_(x, t);
        a.not_(x);
    } else {
        // Borrow-free identity: x & y = (~x | y) - (~x)
        a.not_(x);
        a.mov(t, x);
        a.or_(x, y);
        a.sub(x, t);
        emit_affine_wrap(a, x, t, is64);
    }
    a.pop(t64);
    return replace_ins_with_code(this, func, ins, ch);
}

// Mixed Boolean-Arithmetic (MBA) for OR:
//   v0: x | y = (x + y) - (x & y)
//   v1: x | y = ~(~x & ~y)
bool Ent8Engine::mba_mutate_or(vector<CodeUnit>::iterator& func, vector<CodeInsn>::iterator& ins) {
    if (ins->is_first_instruction || !flags_dead_from(func->instructions, next(ins), 12, true, false))
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64))
        return false;
    x86::Gp t64 = pick_scratch_gp64(x, y);
    if (!t64.isValid())
        return false;
    x86::Gp t = as_width(t64, is64);

    const FuncAnalysis* fa = get_active_fa(func->unit_id);
    const bool fast_loop = (config_.profile != ProtectionProfile::Max) && fa && ins->block_id >= 0 &&
                           (size_t)ins->block_id < fa->blocks.size() && fa->blocks[ins->block_id].loop_depth > 0;
    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    const uint32_t variant = fast_loop ? (mba_rng() % 2u) : (mba_rng() % 3u);
    a.push(t64);
    if (variant == 0u) {
        a.mov(t, x);
        a.and_(t, y);
        a.add(x, y);
        a.sub(x, t);
    } else if (variant == 1u) {
        a.mov(t, y);
        a.not_(x);
        a.not_(t);
        a.and_(x, t);
        a.not_(x);
    } else {
        // Carry-free disjoint identity: x | y = (x & ~y) + y
        a.mov(t, y);
        a.not_(t);
        a.and_(x, t);
        a.add(x, y);
        emit_affine_wrap(a, x, t, is64);
    }
    a.pop(t64);
    return replace_ins_with_code(this, func, ins, ch);
}

// Algebraic & MBA-coupled obfuscation for 2-operand IMUL (dst *= src) and 3-operand/2-operand IMUL with immediate:
//   2-op reg-reg: x * y = ((x + k) * y) - (k * y)  or  ((x ^ k) + 2*(x & k)) * y - (k * y)
//   3-op/2-op imm: encode imm into scratch register via invertible affine/rot/complement bijection, then imul dst, t.
bool Ent8Engine::mba_mutate_imul(vector<CodeUnit>::iterator& func, vector<CodeInsn>::iterator& ins) {
    if (ins->is_first_instruction || ins->has_reloc)
        return false;
    const uint8_t nvis = ins->decoded->info.operand_count_visible;
    const auto& op0 = ins->decoded->operands[0];
    const auto& op1 = ins->decoded->operands[1];
    const auto& op2 = ins->decoded->operands[2];

    // 3-operand IMUL dst, src, imm (and 2-operand IMUL dst, imm which Zydis reports as 2 or 3 visible operands).
    if ((nvis == 3 && op0.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.type == ZYDIS_OPERAND_TYPE_REGISTER &&
         op2.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) ||
        (nvis == 2 && op0.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE)) {
        if (op0.size != 32 && op0.size != 64)
            return false;
        const bool is64 = (op0.size == 64);
        const auto d_base = resolve_reg(op0.reg.value);
        const auto s_base = (nvis == 3) ? resolve_reg(op1.reg.value) : d_base;
        if (!d_base.isValid() || !s_base.isValid() || d_base.id() == x86::rsp.id() || s_base.id() == x86::rsp.id())
            return false;
        const auto& imm_op = (nvis == 3) ? op2 : op1;
        const int64_t imm64 = imm_op.imm.is_signed ? imm_op.imm.value.s : static_cast<int64_t>(imm_op.imm.value.u);
        x86::Gp t64 = pick_scratch_gp64(d_base, s_base, is64 ? x86::rax : x86::rsp);
        if (!t64.isValid())
            return false;
        const x86::Gp d = as_width(d_base, is64);
        const x86::Gp s = as_width(s_base, is64);
        const x86::Gp t = as_width(t64, is64);
        auto& ch = acquire_code_holder();
        x86::Assembler a(&ch);
        a.push(t64);
        emit_encoded_imm(a, t, imm64, is64);
        if (d.id() != s.id())
            a.mov(d, s);
        a.imul(d, t);
        a.pop(t64);
        return replace_ins_with_code(this, func, ins, ch);
    }

    if (!flags_dead_from(func->instructions, next(ins), 12, true, false))
        return false;
    if (nvis != 2)
        return false;
    x86::Gp x, y;
    bool is64 = false;
    if (!extract_reg_reg(*ins, x, y, is64))
        return false;
    x86::Gp t64 = pick_scratch_gp64(x, y);
    if (!t64.isValid())
        return false;
    x86::Gp t = as_width(t64, is64);
    int32_t k = (int32_t)((mba_rng() & 0x7FFFu) | 0x135u);

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    const uint32_t variant = mba_rng() % 2u;
    a.push(t64);
    if (variant == 0u) {
        // ((x + k) * y) - (k * y)
        a.mov(t, y);
        a.imul(t, t, k);
        a.add(x, k);
        a.imul(x, y);
        a.sub(x, t);
    } else {
        // ((x ^ k) + 2*(x & k)) * y - (k * y)
        a.mov(t, x);
        a.and_(t, k);
        a.shl(t, 1);
        a.xor_(x, k);
        a.add(x, t);
        a.imul(x, y);
        a.mov(t, y);
        a.imul(t, t, k);
        a.sub(x, t);
    }
    a.pop(t64);
    return replace_ins_with_code(this, func, ins, ch);
}
