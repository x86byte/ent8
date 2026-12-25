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

#include "X86BackendInternal.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <numeric>
#ifdef _WIN32
#include <intrin.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#endif

using namespace std;

namespace ent8_x86 {

    uint32_t x86_fnv1a_span(const uint8_t* p, size_t n, uint32_t basis, uint32_t prime, uint8_t rot) {
        uint32_t h = basis;
        for (size_t i = 0; i < n; ++i) {
            h ^= (uint32_t)p[i];
            h *= prime;
            h = _rotl(h, rot);
        }
        return h;
    }

    uint32_t x86_fnv1a_cstr(const char* s, uint32_t basis, uint32_t prime, uint8_t rot) {
        uint32_t h = basis;
        while (*s) {
            h ^= (uint32_t)(uint8_t)*s++;
            h *= prime;
            h = _rotl(h, rot);
        }
        return h;
    }

    bool x86_is_printable(uint8_t c) {
        return (c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t';
    }

    bool x86_is_sensitive_api(const string& nm) {
        static const char* const kApis[] = {
            "LoadLibraryA",
            "LoadLibraryW",
            "LoadLibraryExA",
            "LoadLibraryExW",
            "GetProcAddress",
            "VirtualAlloc",
            "VirtualAllocEx",
            "VirtualProtect",
            "VirtualProtectEx",
            "VirtualFree",
            "CreateThread",
            "CreateRemoteThread",
            "OpenProcess",
            "ReadProcessMemory",
            "WriteProcessMemory",
            "GetModuleHandleA",
            "GetModuleHandleW",
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "GetTickCount",
            "QueryPerformanceCounter",
            "CreateFileA",
            "CreateFileW",
            "CreateProcessA",
            "CreateProcessW",
            "GetCommandLineA",
            "GetCommandLineW",
            "GetEnvironmentVariableA",
            "GetEnvironmentVariableW",
            "TerminateProcess",
            "ExitProcess",
            "NtProtectVirtualMemory",
            "NtQueryInformationProcess",
            "NtAllocateVirtualMemory",
            "OutputDebugStringA",
            "OutputDebugStringW",
            "lstrlenA",
            "lstrcmpA",
            "lstrcmpiA",
        };
        for (const char* a : kApis) {
            if (nm == a)
                return true;
        }
        return false;
    }

    bool x86_is_hideable_dll(const string& dll_name) {
        string low;
        low.reserve(dll_name.size());
        for (char c : dll_name)
            low.push_back((char)tolower((unsigned char)c));
        return low == "kernel32.dll" || low == "kernelbase.dll" || low == "ntdll.dll" ||
               low.rfind("api-ms-win-core-", 0) == 0;
    }

    uint16_t x86_expand_jcc_opcode(ZydisMnemonic mn) {
        switch (mn) {
        case ZYDIS_MNEMONIC_JO:
            return 0x800Fu;
        case ZYDIS_MNEMONIC_JNO:
            return 0x810Fu;
        case ZYDIS_MNEMONIC_JB:
            return 0x820Fu;
        case ZYDIS_MNEMONIC_JNB:
            return 0x830Fu;
        case ZYDIS_MNEMONIC_JZ:
            return 0x840Fu;
        case ZYDIS_MNEMONIC_JNZ:
            return 0x850Fu;
        case ZYDIS_MNEMONIC_JBE:
            return 0x860Fu;
        case ZYDIS_MNEMONIC_JNBE:
            return 0x870Fu;
        case ZYDIS_MNEMONIC_JS:
            return 0x880Fu;
        case ZYDIS_MNEMONIC_JNS:
            return 0x890Fu;
        case ZYDIS_MNEMONIC_JP:
            return 0x8A0Fu;
        case ZYDIS_MNEMONIC_JNP:
            return 0x8B0Fu;
        case ZYDIS_MNEMONIC_JL:
            return 0x8C0Fu;
        case ZYDIS_MNEMONIC_JNL:
            return 0x8D0Fu;
        case ZYDIS_MNEMONIC_JLE:
            return 0x8E0Fu;
        case ZYDIS_MNEMONIC_JNLE:
            return 0x8F0Fu;
        default:
            return 0u;
        }
    }

    int x86_reg_idx(ZydisRegister r) {
        switch (r) {
        case ZYDIS_REGISTER_EAX:
            return 0;
        case ZYDIS_REGISTER_ECX:
            return 1;
        case ZYDIS_REGISTER_EDX:
            return 2;
        case ZYDIS_REGISTER_EBX:
            return 3;
        case ZYDIS_REGISTER_ESP:
            return 4;
        case ZYDIS_REGISTER_EBP:
            return 5;
        case ZYDIS_REGISTER_ESI:
            return 6;
        case ZYDIS_REGISTER_EDI:
            return 7;
        default:
            return -1;
        }
    }

    int x86_reg16_idx(ZydisRegister r) {
        switch (r) {
        case ZYDIS_REGISTER_AX:
            return 0;
        case ZYDIS_REGISTER_CX:
            return 1;
        case ZYDIS_REGISTER_DX:
            return 2;
        case ZYDIS_REGISTER_BX:
            return 3;
        case ZYDIS_REGISTER_SP:
            return 4;
        case ZYDIS_REGISTER_BP:
            return 5;
        case ZYDIS_REGISTER_SI:
            return 6;
        case ZYDIS_REGISTER_DI:
            return 7;
        default:
            return -1;
        }
    }

    int x86_reg8l_idx(ZydisRegister r) {
        switch (r) {
        case ZYDIS_REGISTER_AL:
            return 0;
        case ZYDIS_REGISTER_CL:
            return 1;
        case ZYDIS_REGISTER_DL:
            return 2;
        case ZYDIS_REGISTER_BL:
            return 3;
        default:
            return -1;
        }
    }

    asmjit::x86::Gp x86_gp32(int idx) {
        static constexpr asmjit::x86::Gp kRegs[8] = {asmjit::x86::eax, asmjit::x86::ecx, asmjit::x86::edx,
                                                     asmjit::x86::ebx, asmjit::x86::esp, asmjit::x86::ebp,
                                                     asmjit::x86::esi, asmjit::x86::edi};
        return kRegs[idx & 7];
    }

    static bool x86_encode_mem_spec(const ZydisDecodedOperand& mem_op, const array<uint8_t, 8>& rp, uint8_t& base_vr,
                                    uint8_t& idx_vr, uint8_t& scale_shift, uint32_t& disp32) {
        if (mem_op.type != ZYDIS_OPERAND_TYPE_MEMORY)
            return false;
        const auto& m = mem_op.mem;
        if (m.base != ZYDIS_REGISTER_NONE) {
            const int b = x86_reg_idx(m.base);
            if (b < 0 || b == 4)
                return false;
            base_vr = rp[(size_t)b];
        } else {
            base_vr = 0xFFu;
        }
        if (m.index != ZYDIS_REGISTER_NONE) {
            const int ix = x86_reg_idx(m.index);
            if (ix < 0 || ix == 4)
                return false;
            idx_vr = rp[(size_t)ix];
        } else {
            idx_vr = 0xFFu;
        }
        if (base_vr == 0xFFu && idx_vr == 0xFFu)
            return false;
        switch (m.scale) {
        case 0:
        case 1:
            scale_shift = 0u;
            break;
        case 2:
            scale_shift = 1u;
            break;
        case 4:
            scale_shift = 2u;
            break;
        case 8:
            scale_shift = 3u;
            break;
        default:
            return false;
        }
        disp32 = m.disp.has_displacement ? (uint32_t)(int32_t)m.disp.value : 0u;
        return true;
    }

    bool x86_encode_vm_insn(const X86Insn& ins, const array<uint8_t, X86VM_COUNT>& op_map, const array<uint8_t, 8>& rp,
                            const X86VmImmBlind& blind, vector<uint8_t>& bc, array<bool, X86VM_COUNT>& used) {
        if (ins.is_branch || ins.has_hl_reloc)
            return false;
        auto push32 = [&](uint32_t v) {
            uint32_t e = blind.encode(v);
            bc.push_back((uint8_t)e);
            bc.push_back((uint8_t)(e >> 8));
            bc.push_back((uint8_t)(e >> 16));
            bc.push_back((uint8_t)(e >> 24));
        };
        auto emit_op = [&](X86VmOp op) {
            bc.push_back(op_map[op]);
            used[op] = true;
        };
        const auto mn = ins.info.mnemonic;
        const auto& op0 = ins.ops[0];
        const auto& op1 = ins.ops[1];
        const auto& op2 = ins.ops[2];
        const bool has_seg_ovr = (ins.info.attributes & ZYDIS_ATTRIB_HAS_SEGMENT) != 0;

        if (ins.info.operand_count_visible == 1 && op0.type == ZYDIS_OPERAND_TYPE_REGISTER && op0.size == 32) {
            int r0 = x86_reg_idx(op0.reg.value);
            if (r0 < 0 || r0 == 4)
                return false;
            if (mn == ZYDIS_MNEMONIC_INC)
                emit_op(X86VM_INC_R);
            else if (mn == ZYDIS_MNEMONIC_DEC)
                emit_op(X86VM_DEC_R);
            else if (mn == ZYDIS_MNEMONIC_NEG)
                emit_op(X86VM_NEG_R);
            else if (mn == ZYDIS_MNEMONIC_NOT)
                emit_op(X86VM_NOT_R);
            else
                return false;
            bc.push_back(rp[(size_t)r0]);
            return true;
        }
        // 3-operand IMUL dst32, src32, imm32 (also covers 2-op imul dst, imm32 in Zydis).
        if (mn == ZYDIS_MNEMONIC_IMUL && ins.info.operand_count_visible == 3 &&
            op0.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.type == ZYDIS_OPERAND_TYPE_REGISTER &&
            op2.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op0.size == 32 && op1.size == 32) {
            const int r0 = x86_reg_idx(op0.reg.value);
            const int r1 = x86_reg_idx(op1.reg.value);
            if (r0 < 0 || r0 == 4 || r1 < 0 || r1 == 4)
                return false;
            const uint32_t imm = op2.imm.is_signed ? (uint32_t)(int32_t)op2.imm.value.s : (uint32_t)op2.imm.value.u;
            emit_op(X86VM_IMUL_RRI);
            bc.push_back(rp[(size_t)r0]);
            bc.push_back(rp[(size_t)r1]);
            push32(imm);
            return true;
        }
        if (ins.info.operand_count_visible == 2 && op0.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            // 16-bit ALU/shift/mov ops (low 16 bits of 32-bit vreg slot).
            if (op0.size == 16) {
                const int r0 = x86_reg16_idx(op0.reg.value);
                if (r0 < 0 || r0 == 4)
                    return false;
                if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.size == 16) {
                    const int r1 = x86_reg16_idx(op1.reg.value);
                    if (r1 < 0 || r1 == 4)
                        return false;
                    if (mn == ZYDIS_MNEMONIC_MOV)
                        emit_op(X86VM_MOV16_RR);
                    else if (mn == ZYDIS_MNEMONIC_ADD)
                        emit_op(X86VM_ADD16_RR);
                    else if (mn == ZYDIS_MNEMONIC_XOR)
                        emit_op(X86VM_XOR16_RR);
                    else
                        return false;
                    bc.push_back(rp[(size_t)r0]);
                    bc.push_back(rp[(size_t)r1]);
                    return true;
                }
                if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op1.imm.is_relative) {
                    if (mn == ZYDIS_MNEMONIC_SHL)
                        emit_op(X86VM_SHL16_RI8);
                    else if (mn == ZYDIS_MNEMONIC_SHR)
                        emit_op(X86VM_SHR16_RI8);
                    else
                        return false;
                    bc.push_back(rp[(size_t)r0]);
                    bc.push_back((uint8_t)(op1.imm.value.u & 0x1Fu));
                    return true;
                }
                return false;
            }
            if (op0.size != 32)
                return false;
            int r0 = x86_reg_idx(op0.reg.value);
            if (r0 < 0 || r0 == 4)
                return false;
            if (mn == ZYDIS_MNEMONIC_MOVZX) {
                if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.size == 16) {
                    const int r1 = x86_reg16_idx(op1.reg.value);
                    if (r1 < 0 || r1 == 4)
                        return false;
                    emit_op(X86VM_MOVZX_R16_R);
                    bc.push_back(rp[(size_t)r0]);
                    bc.push_back(rp[(size_t)r1]);
                    return true;
                }
                if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.size == 8) {
                    const int r1 = x86_reg8l_idx(op1.reg.value);
                    if (r1 < 0)
                        return false;
                    emit_op(X86VM_MOVZX_R8_R);
                    bc.push_back(rp[(size_t)r0]);
                    bc.push_back(rp[(size_t)r1]);
                    return true;
                }
                if (op1.type == ZYDIS_OPERAND_TYPE_MEMORY && op1.size == 8 && !has_seg_ovr) {
                    uint8_t base_vr = 0xFFu, idx_vr = 0xFFu, sc = 0u;
                    uint32_t disp = 0u;
                    if (!x86_encode_mem_spec(op1, rp, base_vr, idx_vr, sc, disp))
                        return false;
                    emit_op(X86VM_MOVZX_R8_M);
                    bc.push_back(rp[(size_t)r0]);
                    bc.push_back(base_vr);
                    bc.push_back(idx_vr);
                    bc.push_back(sc);
                    push32(disp);
                    return true;
                }
                return false;
            }
            if (mn == ZYDIS_MNEMONIC_LEA && op1.type == ZYDIS_OPERAND_TYPE_MEMORY && !has_seg_ovr) {
                uint8_t base_vr = 0xFFu, idx_vr = 0xFFu, sc = 0u;
                uint32_t disp = 0u;
                if (!x86_encode_mem_spec(op1, rp, base_vr, idx_vr, sc, disp))
                    return false;
                emit_op(X86VM_LEA_R32);
                bc.push_back(rp[(size_t)r0]);
                bc.push_back(base_vr);
                bc.push_back(idx_vr);
                bc.push_back(sc);
                push32(disp);
                return true;
            }
            if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER && op1.size == 32) {
                int r1 = x86_reg_idx(op1.reg.value);
                if (r1 < 0 || r1 == 4)
                    return false;
                if (mn == ZYDIS_MNEMONIC_MOV)
                    emit_op(X86VM_MOV_RR);
                else if (mn == ZYDIS_MNEMONIC_ADD)
                    emit_op(X86VM_ADD_RR);
                else if (mn == ZYDIS_MNEMONIC_SUB)
                    emit_op(X86VM_SUB_RR);
                else if (mn == ZYDIS_MNEMONIC_XOR)
                    emit_op(X86VM_XOR_RR);
                else if (mn == ZYDIS_MNEMONIC_AND)
                    emit_op(X86VM_AND_RR);
                else if (mn == ZYDIS_MNEMONIC_OR)
                    emit_op(X86VM_OR_RR);
                else if (mn == ZYDIS_MNEMONIC_IMUL)
                    emit_op(X86VM_IMUL_RR);
                else if (mn == ZYDIS_MNEMONIC_CMP)
                    emit_op(X86VM_CMP_RR);
                else if (mn == ZYDIS_MNEMONIC_TEST)
                    emit_op(X86VM_TEST_RR);
                else
                    return false;
                bc.push_back(rp[(size_t)r0]);
                bc.push_back(rp[(size_t)r1]);
                return true;
            }
            if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !op1.imm.is_relative) {
                uint32_t imm = op1.imm.is_signed ? (uint32_t)(int32_t)op1.imm.value.s : (uint32_t)op1.imm.value.u;
                if (mn == ZYDIS_MNEMONIC_SHL || mn == ZYDIS_MNEMONIC_SHR || mn == ZYDIS_MNEMONIC_SAR ||
                    mn == ZYDIS_MNEMONIC_ROL || mn == ZYDIS_MNEMONIC_ROR) {
                    if (mn == ZYDIS_MNEMONIC_SHL)
                        emit_op(X86VM_SHL_RI8);
                    else if (mn == ZYDIS_MNEMONIC_SHR)
                        emit_op(X86VM_SHR_RI8);
                    else if (mn == ZYDIS_MNEMONIC_SAR)
                        emit_op(X86VM_SAR_RI8);
                    else if (mn == ZYDIS_MNEMONIC_ROL)
                        emit_op(X86VM_ROL_RI8);
                    else
                        emit_op(X86VM_ROR_RI8);
                    bc.push_back(rp[(size_t)r0]);
                    bc.push_back((uint8_t)(imm & 0x1Fu));
                    return true;
                }
                if (mn == ZYDIS_MNEMONIC_MOV)
                    emit_op(X86VM_MOV_RI);
                else if (mn == ZYDIS_MNEMONIC_ADD)
                    emit_op(X86VM_ADD_RI);
                else if (mn == ZYDIS_MNEMONIC_SUB)
                    emit_op(X86VM_SUB_RI);
                else if (mn == ZYDIS_MNEMONIC_XOR)
                    emit_op(X86VM_XOR_RI);
                else if (mn == ZYDIS_MNEMONIC_AND)
                    emit_op(X86VM_AND_RI);
                else if (mn == ZYDIS_MNEMONIC_OR)
                    emit_op(X86VM_OR_RI);
                else if (mn == ZYDIS_MNEMONIC_CMP)
                    emit_op(X86VM_CMP_RI);
                else if (mn == ZYDIS_MNEMONIC_TEST)
                    emit_op(X86VM_TEST_RI);
                else if (mn == ZYDIS_MNEMONIC_IMUL) {
                    emit_op(X86VM_IMUL_RRI);
                    bc.push_back(rp[(size_t)r0]);
                    bc.push_back(rp[(size_t)r0]);
                    push32(imm);
                    return true;
                } else
                    return false;
                bc.push_back(rp[(size_t)r0]);
                push32(imm);
                return true;
            }
        }
        return false;
    }

    bool emit_x86_vm_sequence(const vector<X86Insn>& insns, size_t lo, size_t hi, vector<uint8_t>& out_bytes,
                              Ent8FastRng& rng) {
        asmjit::Environment env(asmjit::Arch::kX86);
        array<uint8_t, X86VM_COUNT> op_map{};
        array<uint8_t, 256> pool{};
        iota(pool.begin(), pool.end(), 0);
        shuffle(pool.begin(), pool.end(), rng);
        for (size_t i = 0; i < X86VM_COUNT; ++i)
            op_map[i] = pool[i];

        array<uint8_t, 8> rp{};
        iota(rp.begin(), rp.end(), 0);
        shuffle(rp.begin(), rp.end(), rng);

        X86VmImmBlind blind{};
        blind.k = rng() | 0x01010101u;
        blind.mul = rng() | 1u;
        if (blind.mul == 1u)
            blind.mul = 0x9E3779B1u;
        blind.mul_inv = 1u;
        for (int i = 0; i < 5; ++i)
            blind.mul_inv *= 2u - blind.mul * blind.mul_inv;
        blind.add = rng() | 0x01010101u;

        const uint8_t key0 = (uint8_t)((rng() & 0xFFu) | 1u);
        const uint8_t salt = (uint8_t)((rng() & 0xFFu) | 0x13u);
        uint8_t mul = (uint8_t)((rng() & 0xFEu) | 1u);
        if (mul == 1u)
            mul = 0xB5u;
        uint8_t mul_inv = 1u;
        for (int i = 0; i < 4; ++i)
            mul_inv = (uint8_t)(mul_inv * (uint8_t)(2u - mul * mul_inv));
        const uint8_t rot_r = (uint8_t)(1u + (rng() % 7u));
        const uint8_t step_xor = (uint8_t)(((rng() & 0xFEu) | 1u) ^ 0x5Au);
        const uint8_t disp_mask = (uint8_t)((rng() & 0xFEu) | 1u);

        array<bool, X86VM_COUNT> used{};
        vector<uint8_t> plain_bc;
        vector<pair<size_t, uint8_t>> ratchets;
        for (size_t i = lo; i < hi; ++i) {
            if (!x86_encode_vm_insn(insns[i], op_map, rp, blind, plain_bc, used))
                return false;
            if ((rng() % 4u) == 0u) {
                uint8_t d = (uint8_t)((rng() & 0xFEu) | 1u);
                plain_bc.push_back(op_map[X86VM_KEY_RATCHET]);
                plain_bc.push_back(d);
                used[X86VM_KEY_RATCHET] = true;
                ratchets.push_back({plain_bc.size() - 1u, d});
            } else if ((rng() % 5u) == 0u) {
                plain_bc.push_back(op_map[X86VM_NOP_JUNK]);
                plain_bc.push_back((uint8_t)(rng() & 0xFFu));
                used[X86VM_NOP_JUNK] = true;
            }
        }
        plain_bc.push_back(op_map[X86VM_HALT]);
        if (plain_bc.size() > 480u)
            return false;

        vector<uint8_t> enc_bc(plain_bc.size());
        uint8_t key = key0;
        size_t rpos = 0;
        for (size_t i = 0; i < plain_bc.size(); ++i) {
            uint8_t v = (uint8_t)(((uint8_t)(plain_bc[i] + salt)) ^ key);
            enc_bc[i] = (uint8_t)(v * mul);
            key = (uint8_t)(((key << rot_r) | (key >> (8u - rot_r))) ^ step_xor);
            if (rpos < ratchets.size() && ratchets[rpos].first == i) {
                uint8_t d = ratchets[rpos].second;
                key = (uint8_t)(((uint8_t)(key + d)) ^ 0x3Du);
                ++rpos;
            }
        }

        asmjit::CodeHolder ch;
        ch.init(env);
        asmjit::x86::Assembler a(&ch);
        namespace x = asmjit::x86;

        // Frame at esp (esi = frame): [0..31] = 8 vregs, [32] = vflags, [36] = vkeystate.
        a.lea(x::esp, x::ptr(x::esp, -40));
        for (int i = 0; i < 8; ++i) {
            if (i == 4)
                continue;
            a.mov(x::dword_ptr(x::esp, (int)rp[(size_t)i] * 4), x86_gp32(i));
        }
        a.pushfd();
        a.pop(x::dword_ptr(x::esp, 32));
        a.lea(x::eax, x::ptr(x::esp, 40));
        a.mov(x::dword_ptr(x::esp, (int)rp[4] * 4), x::eax);
        a.mov(x::esi, x::esp);

        asmjit::Label after_bc = a.newLabel();
        a.call(after_bc);
        a.embed(enc_bc.data(), (uint32_t)enc_bc.size());
        a.bind(after_bc);
        a.pop(x::edi); // edi = VIP
        a.mov(x::dword_ptr(x::esi, 36), (uint32_t)key0);

        auto next_byte = [&]() {
            a.push(x::edx);
            a.movzx(x::eax, x::byte_ptr(x::edi));
            a.inc(x::edi);
            a.imul(x::eax, x::eax, (int32_t)(uint32_t)mul_inv);
            a.mov(x::edx, x::dword_ptr(x::esi, 36));
            a.xor_(x::al, x::dl);
            a.sub(x::al, salt);
            a.rol(x::dl, rot_r);
            a.xor_(x::dl, step_xor);
            a.mov(x::dword_ptr(x::esi, 36), x::edx);
            a.pop(x::edx);
        };
        auto read_imm32 = [&]() {
            a.sub(x::esp, 4);
            for (int b = 0; b < 4; ++b) {
                next_byte();
                a.mov(x::byte_ptr(x::esp, b), x::al);
            }
            a.pop(x::eax);
            a.sub(x::eax, (int32_t)blind.add);
            a.imul(x::eax, x::eax, (int32_t)blind.mul_inv);
            a.xor_(x::eax, (int32_t)blind.k);
        };
        auto save_vflags = [&]() {
            a.pushfd();
            a.pop(x::dword_ptr(x::esi, 32));
        };

        asmjit::Label loop_lbl = a.newLabel();
        asmjit::Label done_lbl = a.newLabel();
        asmjit::Label trap_lbl = a.newLabel();
        array<asmjit::Label, X86VM_COUNT> h_lbl{};
        for (size_t i = 0; i < X86VM_COUNT - 1; ++i) {
            if (used[i])
                h_lbl[i] = a.newLabel();
        }

        a.bind(loop_lbl);
        next_byte();
        a.xor_(x::al, disp_mask);
        a.cmp(x::al, (uint8_t)(op_map[X86VM_HALT] ^ disp_mask));
        a.je(done_lbl);
        for (size_t i = 0; i < X86VM_COUNT - 1; ++i) {
            if (!used[i])
                continue;
            a.cmp(x::al, (uint8_t)(op_map[i] ^ disp_mask));
            a.je(h_lbl[i]);
        }
        a.bind(trap_lbl);
        a.ud2();

        auto decode_rr = [&]() {
            next_byte();
            a.movzx(x::ecx, x::al);
            next_byte();
            a.movzx(x::edx, x::al);
            a.mov(x::eax, x::dword_ptr(x::esi, x::edx, 2));
        };

        auto emit_alu_rr = [&](X86VmOp op) {
            if (!used[op])
                return;
            a.bind(h_lbl[op]);
            decode_rr();
            if (op == X86VM_MOV_RR) {
                a.mov(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
            } else if (op == X86VM_ADD_RR) {
                a.add(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_SUB_RR) {
                a.sub(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_XOR_RR) {
                a.xor_(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_AND_RR) {
                a.and_(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_OR_RR) {
                a.or_(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_IMUL_RR) {
                a.imul(x::eax, x::dword_ptr(x::esi, x::ecx, 2));
                a.mov(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_CMP_RR) {
                a.cmp(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_TEST_RR) {
                a.test(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_MOV16_RR) {
                a.mov(x::word_ptr(x::esi, x::ecx, 2), x::ax);
            } else if (op == X86VM_ADD16_RR) {
                a.add(x::word_ptr(x::esi, x::ecx, 2), x::ax);
                save_vflags();
            } else if (op == X86VM_XOR16_RR) {
                a.xor_(x::word_ptr(x::esi, x::ecx, 2), x::ax);
                save_vflags();
            } else if (op == X86VM_MOVZX_R16_R) {
                a.movzx(x::eax, x::ax);
                a.mov(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
            } else if (op == X86VM_MOVZX_R8_R) {
                a.movzx(x::eax, x::al);
                a.mov(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
            }
            a.jmp(loop_lbl);
        };
        emit_alu_rr(X86VM_MOV_RR);
        emit_alu_rr(X86VM_ADD_RR);
        emit_alu_rr(X86VM_SUB_RR);
        emit_alu_rr(X86VM_XOR_RR);
        emit_alu_rr(X86VM_AND_RR);
        emit_alu_rr(X86VM_OR_RR);
        emit_alu_rr(X86VM_IMUL_RR);
        emit_alu_rr(X86VM_CMP_RR);
        emit_alu_rr(X86VM_TEST_RR);
        emit_alu_rr(X86VM_MOV16_RR);
        emit_alu_rr(X86VM_ADD16_RR);
        emit_alu_rr(X86VM_XOR16_RR);
        emit_alu_rr(X86VM_MOVZX_R16_R);
        emit_alu_rr(X86VM_MOVZX_R8_R);

        auto emit_alu_ri = [&](X86VmOp op) {
            if (!used[op])
                return;
            a.bind(h_lbl[op]);
            next_byte();
            a.movzx(x::ecx, x::al);
            a.push(x::ecx);
            read_imm32();
            a.pop(x::ecx);
            if (op == X86VM_MOV_RI) {
                a.mov(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
            } else if (op == X86VM_ADD_RI) {
                a.add(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_SUB_RI) {
                a.sub(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_XOR_RI) {
                a.xor_(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_AND_RI) {
                a.and_(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_OR_RI) {
                a.or_(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_CMP_RI) {
                a.cmp(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_TEST_RI) {
                a.test(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            }
            a.jmp(loop_lbl);
        };
        emit_alu_ri(X86VM_MOV_RI);
        emit_alu_ri(X86VM_ADD_RI);
        emit_alu_ri(X86VM_SUB_RI);
        emit_alu_ri(X86VM_XOR_RI);
        emit_alu_ri(X86VM_AND_RI);
        emit_alu_ri(X86VM_OR_RI);
        emit_alu_ri(X86VM_CMP_RI);
        emit_alu_ri(X86VM_TEST_RI);

        if (used[X86VM_IMUL_RRI]) {
            a.bind(h_lbl[X86VM_IMUL_RRI]);
            next_byte();
            a.movzx(x::ebx, x::al);
            next_byte();
            a.movzx(x::ecx, x::al);
            a.push(x::ebx);
            a.push(x::ecx);
            read_imm32();
            a.pop(x::ecx);
            a.pop(x::ebx);
            a.imul(x::eax, x::dword_ptr(x::esi, x::ecx, 2));
            a.mov(x::dword_ptr(x::esi, x::ebx, 2), x::eax);
            save_vflags();
            a.jmp(loop_lbl);
        }

        auto emit_shift_ri8 = [&](X86VmOp op) {
            if (!used[op])
                return;
            a.bind(h_lbl[op]);
            next_byte();
            a.movzx(x::ebx, x::al);
            next_byte();
            a.movzx(x::ecx, x::al);
            a.push(x::dword_ptr(x::esi, 32));
            a.popfd();
            if (op == X86VM_SHL_RI8)
                a.shl(x::dword_ptr(x::esi, x::ebx, 2), x::cl);
            else if (op == X86VM_SHR_RI8)
                a.shr(x::dword_ptr(x::esi, x::ebx, 2), x::cl);
            else if (op == X86VM_SAR_RI8)
                a.sar(x::dword_ptr(x::esi, x::ebx, 2), x::cl);
            else if (op == X86VM_ROL_RI8)
                a.rol(x::dword_ptr(x::esi, x::ebx, 2), x::cl);
            else if (op == X86VM_ROR_RI8)
                a.ror(x::dword_ptr(x::esi, x::ebx, 2), x::cl);
            else if (op == X86VM_SHL16_RI8)
                a.shl(x::word_ptr(x::esi, x::ebx, 2), x::cl);
            else if (op == X86VM_SHR16_RI8)
                a.shr(x::word_ptr(x::esi, x::ebx, 2), x::cl);
            save_vflags();
            a.jmp(loop_lbl);
        };
        emit_shift_ri8(X86VM_SHL_RI8);
        emit_shift_ri8(X86VM_SHR_RI8);
        emit_shift_ri8(X86VM_SAR_RI8);
        emit_shift_ri8(X86VM_ROL_RI8);
        emit_shift_ri8(X86VM_ROR_RI8);
        emit_shift_ri8(X86VM_SHL16_RI8);
        emit_shift_ri8(X86VM_SHR16_RI8);

        auto emit_ea_op = [&](X86VmOp op) {
            if (!used[op])
                return;
            asmjit::Label no_base = a.newLabel(), no_idx = a.newLabel();
            a.bind(h_lbl[op]);
            next_byte(); // dst_vr
            a.push(x::eax);
            next_byte(); // base_vr
            a.push(x::eax);
            next_byte(); // idx_vr
            a.push(x::eax);
            next_byte(); // scale_shift
            a.push(x::eax);
            read_imm32();  // disp32 -> eax
            a.pop(x::ecx); // scale_shift
            a.pop(x::edx); // idx_vr
            a.pop(x::ebx); // base_vr
            a.cmp(x::bl, static_cast<uint8_t>(0xFFu));
            a.je(no_base);
            a.movzx(x::ebx, x::bl);
            a.add(x::eax, x::dword_ptr(x::esi, x::ebx, 2));
            a.bind(no_base);
            a.cmp(x::dl, static_cast<uint8_t>(0xFFu));
            a.je(no_idx);
            a.movzx(x::edx, x::dl);
            a.mov(x::edx, x::dword_ptr(x::esi, x::edx, 2));
            a.shl(x::edx, x::cl);
            a.add(x::eax, x::edx);
            a.bind(no_idx);
            a.pop(x::ecx); // dst_vr
            a.movzx(x::ecx, x::cl);
            if (op == X86VM_MOVZX_R8_M)
                a.movzx(x::eax, x::byte_ptr(x::eax));
            a.mov(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
            a.jmp(loop_lbl);
        };
        emit_ea_op(X86VM_MOVZX_R8_M);
        emit_ea_op(X86VM_LEA_R32);

        auto emit_un = [&](X86VmOp op) {
            if (!used[op])
                return;
            a.bind(h_lbl[op]);
            next_byte();
            a.movzx(x::ecx, x::al);
            if (op == X86VM_INC_R)
                a.inc(x::dword_ptr(x::esi, x::ecx, 2));
            else if (op == X86VM_DEC_R)
                a.dec(x::dword_ptr(x::esi, x::ecx, 2));
            else if (op == X86VM_NEG_R)
                a.neg(x::dword_ptr(x::esi, x::ecx, 2));
            else if (op == X86VM_NOT_R)
                a.not_(x::dword_ptr(x::esi, x::ecx, 2));
            if (op == X86VM_INC_R || op == X86VM_DEC_R) {
                // INC/DEC preserve CF; keep prior vflags.CF (bit 0) instead of clobbering it with decoder CF.
                a.pushfd();
                a.pop(x::eax);
                a.and_(x::eax, ~1);
                a.mov(x::edx, x::dword_ptr(x::esi, 32));
                a.and_(x::edx, 1);
                a.or_(x::eax, x::edx);
                a.mov(x::dword_ptr(x::esi, 32), x::eax);
            } else if (op != X86VM_NOT_R) {
                save_vflags();
            }
            a.jmp(loop_lbl);
        };
        emit_un(X86VM_INC_R);
        emit_un(X86VM_DEC_R);
        emit_un(X86VM_NEG_R);
        emit_un(X86VM_NOT_R);

        if (used[X86VM_NOP_JUNK]) {
            a.bind(h_lbl[X86VM_NOP_JUNK]);
            next_byte();
            a.jmp(loop_lbl);
        }
        if (used[X86VM_KEY_RATCHET]) {
            a.bind(h_lbl[X86VM_KEY_RATCHET]);
            next_byte();
            a.mov(x::edx, x::dword_ptr(x::esi, 36));
            a.add(x::dl, x::al);
            a.xor_(x::dl, 0x3Du);
            a.mov(x::dword_ptr(x::esi, 36), x::edx);
            a.jmp(loop_lbl);
        }

        a.bind(done_lbl);
        a.mov(x::eax, x::dword_ptr(x::esi, 32));
        a.mov(x::dword_ptr(x::esi, 32), 0);
        a.mov(x::dword_ptr(x::esi, 36), 0);
        a.push(x::eax);
        a.popfd();
        for (int i = 0; i < 8; ++i) {
            if (i == 4)
                continue;
            const int off = (int)rp[(size_t)i] * 4;
            if (i == 6)
                continue; // restore esi last
            a.mov(x86_gp32(i), x::dword_ptr(x::esi, off));
            a.mov(x::dword_ptr(x::esi, off), 0);
        }
        a.mov(x::dword_ptr(x::esi, (int)rp[4] * 4), 0);
        a.push(x::dword_ptr(x::esi, (int)rp[6] * 4));
        a.mov(x::dword_ptr(x::esi, (int)rp[6] * 4), 0);
        a.pop(x::esi);
        a.lea(x::esp, x::ptr(x::esp, 40));

        const auto& buf = ch.textSection()->buffer();
        out_bytes.assign(buf.data(), buf.data() + buf.size());
        return !out_bytes.empty();
    }

} // namespace ent8_x86
