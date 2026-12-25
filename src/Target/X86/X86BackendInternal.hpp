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

#pragma once

#include "ent8/Core/Ent8Engine.hpp"
#include <Zydis/Zydis.h>
#include <array>
#include <cstdint>
#include <string>
#include <vector>

using namespace std;

namespace ent8_x86 {

    struct X86Insn {
        uint32_t orig_rva = 0;
        uint32_t new_off = 0;
        int32_t id = -1;
        int32_t target_id = -1;
        uint32_t target_rva = 0;
        uint8_t rel_off = 0;
        uint8_t rel_size = 0;
        bool is_branch = false;
        bool is_internal_branch = false;
        bool has_hl_reloc = false;
        uint16_t hl_rel_mask = 0;
        vector<uint8_t> bytes;
        ZydisDecodedInstruction info{};
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};
    };

    struct X86Func {
        string name;
        uint32_t offset = 0;
        uint32_t size = 0;
        uint32_t orig_rva = 0;
        uint32_t new_rva = 0;
        uint32_t new_size = 0;
        bool skip = false;
        vector<X86Insn> insns;
    };

    enum X86VmOp : uint8_t {
        X86VM_MOV_RR = 0,
        X86VM_MOV_RI,
        X86VM_ADD_RR,
        X86VM_SUB_RR,
        X86VM_XOR_RR,
        X86VM_AND_RR,
        X86VM_OR_RR,
        X86VM_ADD_RI,
        X86VM_SUB_RI,
        X86VM_XOR_RI,
        X86VM_AND_RI,
        X86VM_OR_RI,
        X86VM_CMP_RI,
        X86VM_TEST_RI,
        X86VM_IMUL_RR,
        X86VM_IMUL_RRI,
        X86VM_SHL_RI8,
        X86VM_SHR_RI8,
        X86VM_SAR_RI8,
        X86VM_ROL_RI8,
        X86VM_ROR_RI8,
        X86VM_MOV16_RR,
        X86VM_ADD16_RR,
        X86VM_XOR16_RR,
        X86VM_SHL16_RI8,
        X86VM_SHR16_RI8,
        X86VM_MOVZX_R8_R,
        X86VM_MOVZX_R16_R,
        X86VM_MOVZX_R8_M,
        X86VM_LEA_R32,
        X86VM_INC_R,
        X86VM_DEC_R,
        X86VM_NEG_R,
        X86VM_NOT_R,
        X86VM_CMP_RR,
        X86VM_TEST_RR,
        X86VM_NOP_JUNK,
        X86VM_KEY_RATCHET,
        X86VM_HALT,
        X86VM_COUNT
    };

    struct X86VmImmBlind {
        uint32_t k = 0u;
        uint32_t mul = 1u;
        uint32_t mul_inv = 1u;
        uint32_t add = 0u;

        uint32_t encode(uint32_t v) const { return ((v ^ k) * mul) + add; }
    };

    uint32_t x86_fnv1a_span(const uint8_t* p, size_t n, uint32_t basis, uint32_t prime, uint8_t rot);
    uint32_t x86_fnv1a_cstr(const char* s, uint32_t basis, uint32_t prime, uint8_t rot);
    bool x86_is_printable(uint8_t c);
    bool x86_is_sensitive_api(const string& nm);
    bool x86_is_hideable_dll(const string& dll_name);
    uint16_t x86_expand_jcc_opcode(ZydisMnemonic mn);
    int x86_reg_idx(ZydisRegister r);
    int x86_reg16_idx(ZydisRegister r);
    int x86_reg8l_idx(ZydisRegister r);
    asmjit::x86::Gp x86_gp32(int idx);
    bool x86_encode_vm_insn(const X86Insn& ins, const array<uint8_t, X86VM_COUNT>& op_map, const array<uint8_t, 8>& rp,
                            const X86VmImmBlind& blind, vector<uint8_t>& bc, array<bool, X86VM_COUNT>& used);
    bool emit_x86_vm_sequence(const vector<X86Insn>& insns, size_t lo, size_t hi, vector<uint8_t>& out_bytes,
                              Ent8FastRng& rng);

} // namespace ent8_x86
