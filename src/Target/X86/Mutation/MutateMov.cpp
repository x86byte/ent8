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

static bool mov_flags_may_be_live(const vector<obfuscator::instruction_t>& instrs,
                                  vector<obfuscator::instruction_t>::const_iterator it) {
    ++it;
    for (int steps = 0; it != instrs.end() && steps < 12; ++it, ++steps) {
        auto m = it->zyinstr->info.mnemonic;
        if (m == ZYDIS_MNEMONIC_CMP || m == ZYDIS_MNEMONIC_TEST || m == ZYDIS_MNEMONIC_ADD || m == ZYDIS_MNEMONIC_SUB ||
            m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_AND || m == ZYDIS_MNEMONIC_OR || m == ZYDIS_MNEMONIC_CALL ||
            m == ZYDIS_MNEMONIC_RET)
            return false;
        if (m == ZYDIS_MNEMONIC_NOP || m == ZYDIS_MNEMONIC_MOV || m == ZYDIS_MNEMONIC_MOVZX ||
            m == ZYDIS_MNEMONIC_MOVSX || m == ZYDIS_MNEMONIC_MOVSXD || m == ZYDIS_MNEMONIC_LEA ||
            m == ZYDIS_MNEMONIC_PUSH || m == ZYDIS_MNEMONIC_POP)
            continue;
        return true;
    }

    return true;
}

bool obfuscator::mangle_mov(vector<obfuscator::function_t>::iterator& function,
                            vector<obfuscator::instruction_t>::iterator& instruction) {
    if (instruction->zyinstr->operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        instruction->zyinstr->operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        auto x86_reg = resolve_reg(instruction->zyinstr->operands[0].reg.value);
        if (x86_reg.isValid() && x86_reg.id() != x86::rsp.id()) {
            int bit_of_value = instruction->zyinstr->info.raw.imm->size;
            auto usingregister = x86_reg;
            if (bit_of_value == 8 && !usingregister.isGpb())
                return false;
            if (bit_of_value == 16 && !usingregister.isGpw())
                return false;
            if (bit_of_value == 32 && !usingregister.isGpd())
                return false;
            if (bit_of_value == 64 && !usingregister.isGpq())
                return false;

            const size_t imm_off = instruction->zyinstr->info.raw.imm->offset;
            uint8_t* imm_ptr = &instruction->raw_bytes.data()[imm_off];
            const bool keep_flags = mov_flags_may_be_live(function->instructions, instruction);
            if (keep_flags && config_.profile != ProtectionProfile::Max) {
                const FuncAnalysis* fa = get_active_fa(function->func_id);
                if (fa && instruction->block_id >= 0 && (size_t)instruction->block_id < fa->blocks.size() &&
                    fa->blocks[instruction->block_id].loop_depth > 0)
                    return false;
            }
            auto& ch = acquire_code_holder();
            asmjit::x86::Assembler a(&ch);
            PolyFrameState pf;
            if (keep_flags)
                pf = emit_poly_frame_save(a, {});

            switch (bit_of_value) {
            case 8: {
                uint8_t orig = *imm_ptr;
                uint8_t c = (uint8_t)(ent8_rand32() % 255u + 1u);
                uint8_t m = (uint8_t)(ent8_rand32() % 255u + 1u);
                if (!m)
                    m = 0x5Du;
                if ((ent8_rand32() & 1u) == 0u) {
                    *reinterpret_cast<uint8_t*>(imm_ptr) = static_cast<uint8_t>((uint8_t)(orig + c) ^ m);
                    a.xor_(usingregister, m);
                    a.sub(usingregister, c);
                } else {
                    uint8_t s = (uint8_t)(1u + (ent8_rand32() % 7u));
                    uint8_t x = (uint8_t)(orig ^ m);
                    uint8_t r = (uint8_t)((x >> s) | (x << (8u - s)));
                    *reinterpret_cast<uint8_t*>(imm_ptr) = static_cast<uint8_t>(r + c);
                    a.sub(usingregister, c);
                    a.rol(usingregister, s);
                    a.xor_(usingregister, m);
                }

                break;
            }
            case 16: {
                uint16_t orig = *reinterpret_cast<uint16_t*>(imm_ptr);
                uint16_t c = (uint16_t)(ent8_rand32() & 0xFFFFu);
                uint16_t m = (uint16_t)(ent8_rand32() & 0xFFFFu);
                if (!m)
                    m = 0x4B1Du;
                if ((ent8_rand32() & 1u) == 0u) {
                    *reinterpret_cast<uint16_t*>(imm_ptr) = static_cast<uint16_t>((uint16_t)(orig + c) ^ m);
                    a.xor_(usingregister, m);
                    a.sub(usingregister, c);
                } else {
                    uint8_t s = (uint8_t)(1u + (ent8_rand32() % 15u));
                    uint16_t x = (uint16_t)(orig ^ m);
                    uint16_t r = (uint16_t)((x >> s) | (x << (16u - s)));
                    *reinterpret_cast<uint16_t*>(imm_ptr) = static_cast<uint16_t>(r + c);
                    a.sub(usingregister, c);
                    a.rol(usingregister, s);
                    a.xor_(usingregister, m);
                }

                break;
            }
            case 32: {
                uint32_t orig = *reinterpret_cast<uint32_t*>(imm_ptr);
                uint32_t variant = ent8_rand32() % 3u;
                if (variant == 0u) {
                    uint32_t c = ent8_rand32();
                    uint32_t m = ent8_rand32();
                    if (!m)
                        m = 0x9E3779B9u;
                    if (!c)
                        c = 0x85EBCA6Bu;
                    *reinterpret_cast<uint32_t*>(imm_ptr) = (uint32_t)((orig + c) ^ m);
                    a.xor_(usingregister, m);
                    a.sub(usingregister, c);
                } else if (variant == 1u) {
                    uint32_t a_mul = ent8_rand32() | 1u;
                    if (a_mul == 1u)
                        a_mul = 0x9E3779B1u;
                    uint32_t a_inv = 1u;
                    for (int k = 0; k < 5; ++k)
                        a_inv *= 2u - a_mul * a_inv;
                    uint32_t b_add = ent8_rand32() | 1u;
                    *reinterpret_cast<uint32_t*>(imm_ptr) = (uint32_t)(orig * a_mul + b_add);
                    a.sub(usingregister, b_add);
                    a.imul(usingregister.r32(), usingregister.r32(), (int32_t)a_inv);
                } else {
                    uint32_t m = ent8_rand32() | 1u;
                    uint32_t c = ent8_rand32() | 1u;
                    uint8_t s = (uint8_t)((ent8_rand32() % 31u) + 1u);
                    uint32_t x = orig ^ m;
                    uint32_t r = (x >> s) | (x << (32u - s));
                    *reinterpret_cast<uint32_t*>(imm_ptr) = (uint32_t)(r + c);
                    a.sub(usingregister, c);
                    a.rol(usingregister.r32(), s);
                    a.xor_(usingregister, m);
                }

                break;
            }
            case 64: {
                int32_t c32 = (int32_t)(ent8_rand32() | 1u);
                int32_t m32 = (int32_t)ent8_rand32();
                if (!m32)
                    m32 = 0x9E3779B9;
                if (!c32)
                    c32 = 0x85EBCA6B;
                int64_t c = c32, m = m32; // sign-extended like `sub/xor r64, imm32`
                uint64_t orig = *reinterpret_cast<uint64_t*>(imm_ptr);
                uint32_t variant = ent8_rand32() % 3u;
                if (variant == 0u) {
                    *reinterpret_cast<uint64_t*>(imm_ptr) =
                        (uint64_t)((orig + (uint64_t)(int64_t)c) ^ (uint64_t)(int64_t)m);
                    a.xor_(usingregister, m);
                    a.sub(usingregister, c);
                } else if (variant == 1u) {
                    *reinterpret_cast<uint64_t*>(imm_ptr) =
                        (uint64_t)((orig ^ (uint64_t)(int64_t)m) + (uint64_t)(int64_t)c);
                    a.sub(usingregister, c);
                    a.xor_(usingregister, m);
                } else {
                    uint8_t s = (uint8_t)(1u + (ent8_rand32() % 63u));
                    uint64_t v = (orig + (uint64_t)(int64_t)c) ^ (uint64_t)(int64_t)m;
                    *reinterpret_cast<uint64_t*>(imm_ptr) = (v >> s) | (v << (64u - s));
                    a.rol(usingregister, s);
                    a.xor_(usingregister, m);
                    a.sub(usingregister, c);
                }

                break;
            }
            }

            if (keep_flags)
                emit_poly_frame_restore(a, pf);

            /* Emit the decode stub into pooled asmjit buffer, then decode
               it into instruction records via Zydis for splicing. */
            const uint8_t* sb = ch.textSection()->buffer().data();
            const size_t ssz = ch.textSection()->buffer().size();
            if (ssz == 0)
                return false;
            auto encode_stub = this->disassemble_blob(sb, (uint32_t)ssz);
            if (encode_stub.empty())
                return false;
            int bid = instruction->block_id;
            for (auto& ji : encode_stub)
                ji.block_id = bid;
            size_t esz = encode_stub.size();
            instruction = function->instructions.insert(instruction + 1, make_move_iterator(encode_stub.begin()),
                                                        make_move_iterator(encode_stub.end()));
            instruction = instruction + (ptrdiff_t)esz - 1;
            return true;
        }
    }
    return false;
}
