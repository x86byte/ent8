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

using namespace std;

namespace {

    uint32_t invert_odd_u32(uint32_t odd_mul) {
        uint32_t inv = 1u;
        for (int step = 0; step < 5; ++step)
            inv *= 2u - odd_mul * inv;
        return inv;
    }

    uint64_t ror_bits(uint64_t val, uint8_t shift, uint32_t width) {
        const uint64_t mask = (width == 64u) ? ~0ULL : ((1ULL << width) - 1ULL);
        val &= mask;
        const uint32_t s = shift % width;
        if (s == 0u)
            return val;
        return ((val >> s) | (val << (width - s))) & mask;
    }

    bool reg_matches_imm_width(const x86::Gp& dst, int imm_bits) {
        if (imm_bits == 8)
            return dst.isGpb();
        if (imm_bits == 16)
            return dst.isGpw();
        if (imm_bits == 32)
            return dst.isGpd();
        if (imm_bits == 64)
            return dst.isGpq();
        return false;
    }

    uint64_t read_imm_le(const uint8_t* ptr, int width) {
        uint64_t out = 0;
        memcpy(&out, ptr, static_cast<size_t>(width / 8));
        return out;
    }

    void write_imm_le(uint8_t* ptr, int width, uint64_t val) {
        memcpy(ptr, &val, static_cast<size_t>(width / 8));
    }

    void synthesize_imm_decoder(x86::Assembler& emit, const x86::Gp& dst, uint8_t* imm_slot, int width) {
        const uint64_t plain = read_imm_le(imm_slot, width);
        const uint64_t mask = (width == 64) ? ~0ULL : ((1ULL << width) - 1ULL);
        const uint32_t scheme = ent8_rand32() % 4u;

        // 64-bit ALU immediate operands sign-extend imm32 to 64 bits.
        auto pick_bias_xor = [&](uint64_t& bias_out, uint64_t& key_out, int64_t& bias_imm, int64_t& key_imm) {
            if (width == 64) {
                int32_t b32 = static_cast<int32_t>(ent8_rand32() | 1u);
                int32_t k32 = static_cast<int32_t>(ent8_rand32());
                if (k32 == 0)
                    k32 = static_cast<int32_t>(0x9E3779B9u);
                bias_imm = b32;
                key_imm = k32;
                bias_out = static_cast<uint64_t>(bias_imm);
                key_out = static_cast<uint64_t>(key_imm);
            } else {
                uint64_t b = (ent8_rand64() | 1ULL) & mask;
                uint64_t k = ent8_rand64() & mask;
                if (k == 0ULL)
                    k = 0x9E3779B9u & mask;
                bias_out = b;
                key_out = k;
                bias_imm = static_cast<int64_t>(b);
                key_imm = static_cast<int64_t>(k);
            }
        };

        uint64_t bias = 0, key = 0;
        int64_t bias_imm = 0, key_imm = 0;
        pick_bias_xor(bias, key, bias_imm, key_imm);

        uint64_t encoded = plain;
        if (scheme == 0u) {
            encoded = ((plain + bias) ^ key) & mask;
            emit.xor_(dst, key_imm);
            emit.sub(dst, bias_imm);
        } else if (scheme == 1u) {
            const uint8_t rot = static_cast<uint8_t>(1u + (ent8_rand32() % static_cast<uint32_t>(width - 1)));
            encoded = (ror_bits(plain ^ key, rot, static_cast<uint32_t>(width)) + bias) & mask;
            emit.sub(dst, bias_imm);
            emit.rol(dst, rot);
            emit.xor_(dst, key_imm);
        } else if (scheme == 2u) {
            encoded = ((~(plain + bias)) ^ key) & mask;
            emit.xor_(dst, key_imm);
            emit.not_(dst);
            emit.sub(dst, bias_imm);
        } else if (width == 32) {
            uint32_t mul = ent8_rand32() | 1u;
            if (mul == 1u)
                mul = 0x9E3779B1u;
            const uint32_t inv = invert_odd_u32(mul);
            const uint32_t add_k = ent8_rand32() | 1u;
            encoded = static_cast<uint32_t>(static_cast<uint32_t>(plain) * mul + add_k);
            emit.sub(dst, static_cast<int32_t>(add_k));
            emit.imul(dst.r32(), dst.r32(), static_cast<int32_t>(inv));
        } else {
            encoded = ((plain ^ key) - bias) & mask;
            emit.add(dst, bias_imm);
            emit.xor_(dst, key_imm);
        }

        write_imm_le(imm_slot, width, encoded);
    }

} // namespace

bool Ent8Engine::mangle_mov(vector<Ent8Engine::CodeUnit>::iterator& unit,
                            vector<Ent8Engine::CodeInsn>::iterator& insn) {
    const auto& op0 = insn->decoded->operands[0];
    const auto& op1 = insn->decoded->operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER || op1.type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
        return false;

    const x86::Gp target_reg = resolve_reg(op0.reg.value);
    if (!target_reg.isValid() || target_reg.id() == x86::rsp.id())
        return false;

    const int imm_width = insn->decoded->info.raw.imm->size;
    if (!reg_matches_imm_width(target_reg, imm_width))
        return false;

    const bool preserve_flags = !flags_dead_from(unit->instructions, next(insn), 12, true, false);
    if (preserve_flags && config_.profile != ProtectionProfile::Max) {
        const FuncAnalysis* fa = get_active_fa(unit->unit_id);
        if (fa && insn->block_id >= 0 && static_cast<size_t>(insn->block_id) < fa->blocks.size() &&
            fa->blocks[insn->block_id].loop_depth > 0)
            return false;
    }

    auto& holder = acquire_code_holder();
    x86::Assembler emit(&holder);
    PolyFrameState flags_frame;
    if (preserve_flags)
        flags_frame = emit_poly_frame_save(emit, {});

    uint8_t* imm_slot = &insn->bytes.data()[insn->decoded->info.raw.imm->offset];
    synthesize_imm_decoder(emit, target_reg, imm_slot, imm_width);

    if (preserve_flags)
        emit_poly_frame_restore(emit, flags_frame);

    const auto& text_buf = holder.textSection()->buffer();
    if (text_buf.empty())
        return false;
    auto tail = this->disassemble_blob(text_buf.data(), static_cast<uint32_t>(text_buf.size()));
    if (tail.empty())
        return false;

    const int bid = insn->block_id;
    for (auto& decoded_ins : tail)
        decoded_ins.block_id = bid;
    const size_t tail_count = tail.size();
    insn = unit->instructions.insert(insn + 1, make_move_iterator(tail.begin()), make_move_iterator(tail.end()));
    insn += static_cast<ptrdiff_t>(tail_count) - 1;
    return true;
}
