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
#include "ent8/Core/OepVm.hpp"
#include "ent8/Support/Ent8Macros.hpp"
#include <Zydis/Zydis.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#ifdef _WIN32
#include <intrin.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#endif
#include <map>
#include <numeric>
#include <set>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#ifdef _WIN32
#include <Windows.h>
#endif

using namespace std;

namespace {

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
        uint16_t hl_rel_mask = 0; // bit k set if byte offset k starts a HIGHLOW reloc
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

    static uint32_t x86_fnv1a_span(const uint8_t* p, size_t n, uint32_t basis, uint32_t prime, uint8_t rot) {
        uint32_t h = basis;
        for (size_t i = 0; i < n; ++i) {
            h ^= (uint32_t)p[i];
            h *= prime;
            h = _rotl(h, rot);
        }
        return h;
    }

    static uint32_t x86_fnv1a_cstr(const char* s, uint32_t basis, uint32_t prime, uint8_t rot) {
        uint32_t h = basis;
        while (*s) {
            h ^= (uint32_t)(uint8_t)*s++;
            h *= prime;
            h = _rotl(h, rot);
        }
        return h;
    }

    static bool x86_is_printable(uint8_t c) {
        return (c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t';
    }

    static bool x86_is_sensitive_api(const string& nm) {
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

    static bool x86_is_hideable_dll(const string& dll_name) {
        string low;
        low.reserve(dll_name.size());
        for (char c : dll_name)
            low.push_back((char)tolower((unsigned char)c));
        return low == "kernel32.dll" || low == "kernelbase.dll" || low == "ntdll.dll" ||
               low.rfind("api-ms-win-core-", 0) == 0;
    }

    static uint16_t x86_expand_jcc_opcode(ZydisMnemonic mn) {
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

    static int x86_reg_idx(ZydisRegister r) {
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

    static asmjit::x86::Gp x86_gp32(int idx) {
        static constexpr asmjit::x86::Gp kRegs[8] = {asmjit::x86::eax, asmjit::x86::ecx, asmjit::x86::edx,
                                                     asmjit::x86::ebx, asmjit::x86::esp, asmjit::x86::ebp,
                                                     asmjit::x86::esi, asmjit::x86::edi};
        return kRegs[idx & 7];
    }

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

    static bool x86_encode_vm_insn(const X86Insn& ins, const array<uint8_t, X86VM_COUNT>& op_map,
                                   const array<uint8_t, 8>& rp, uint32_t imm_k, vector<uint8_t>& bc,
                                   array<bool, X86VM_COUNT>& used) {
        if (ins.is_branch || ins.has_hl_reloc)
            return false;
        auto push32 = [&](uint32_t v) {
            uint32_t e = v ^ imm_k;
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
        if (ins.info.operand_count_visible == 1 && op0.type == ZYDIS_OPERAND_TYPE_REGISTER) {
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
        if (ins.info.operand_count_visible == 2 && op0.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int r0 = x86_reg_idx(op0.reg.value);
            if (r0 < 0 || r0 == 4)
                return false;
            if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER) {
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
                if (mn == ZYDIS_MNEMONIC_MOV)
                    emit_op(X86VM_MOV_RI);
                else if (mn == ZYDIS_MNEMONIC_ADD)
                    emit_op(X86VM_ADD_RI);
                else if (mn == ZYDIS_MNEMONIC_SUB)
                    emit_op(X86VM_SUB_RI);
                else if (mn == ZYDIS_MNEMONIC_XOR)
                    emit_op(X86VM_XOR_RI);
                else
                    return false;
                bc.push_back(rp[(size_t)r0]);
                push32(imm);
                return true;
            }
        }
        return false;
    }

    static bool emit_x86_vm_sequence(const vector<X86Insn>& insns, size_t lo, size_t hi, vector<uint8_t>& out_bytes,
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

        const uint32_t imm_k = rng() | 0x01010101u;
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
            if (!x86_encode_vm_insn(insns[i], op_map, rp, imm_k, plain_bc, used))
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
        if (plain_bc.size() > 240u)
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
            a.xor_(x::eax, (int32_t)imm_k);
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
            } else if (op == X86VM_CMP_RR) {
                a.cmp(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            } else if (op == X86VM_TEST_RR) {
                a.test(x::dword_ptr(x::esi, x::ecx, 2), x::eax);
                save_vflags();
            }
            a.jmp(loop_lbl);
        };
        emit_alu_rr(X86VM_MOV_RR);
        emit_alu_rr(X86VM_ADD_RR);
        emit_alu_rr(X86VM_SUB_RR);
        emit_alu_rr(X86VM_XOR_RR);
        emit_alu_rr(X86VM_AND_RR);
        emit_alu_rr(X86VM_OR_RR);
        emit_alu_rr(X86VM_CMP_RR);
        emit_alu_rr(X86VM_TEST_RR);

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
            }
            a.jmp(loop_lbl);
        };
        emit_alu_ri(X86VM_MOV_RI);
        emit_alu_ri(X86VM_ADD_RI);
        emit_alu_ri(X86VM_SUB_RI);
        emit_alu_ri(X86VM_XOR_RI);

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
            if (op != X86VM_NOT_R)
                save_vflags();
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

} // namespace

void obfuscator::run_x86(PIMAGE_SECTION_HEADER sec_code, PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_stub,
                         bool patch_ep) {
    auto* opt = pe->opt_hdr32();
    uint8_t* buf = pe->buffer()->data();
    const uint32_t buf_sz = (uint32_t)pe->buffer()->size();
    const uint32_t img_base32 = opt->ImageBase;

    auto* sec_text = pe->section(".text");
    if (!sec_text || !sec_code || !sec_keys || !sec_stub)
        throw runtime_error("x86: missing required PE32 sections");
    const uint32_t txt_start = sec_text->VirtualAddress;
    const uint32_t txt_end =
        min<uint32_t>(buf_sz, txt_start + max(sec_text->Misc.VirtualSize, sec_text->SizeOfRawData));

    // Per-build randomized keyed hash parameters for seal + hidden IAT resolver.
    seal_hash_basis_ = ent8_rand32() | 0x01010101u;
    seal_hash_prime_ = (ent8_rand32() | 1u) | 0x01000001u;
    if (seal_hash_prime_ == 0x01000193u)
        seal_hash_prime_ ^= 0x02040810u;
    seal_hash_rot_ = (uint8_t)(1u + (ent8_rand32() % 15u));
    seal_mask_mul_ = (ent8_rand32() | 1u) | 0x01000001u;
    ndata_seal_rva_ = sec_keys->VirtualAddress + PE_NDATA_SEAL_OFFSET;

    // 1. Parse original PE32 base relocations (IMAGE_REL_BASED_HIGHLOW).
    unordered_set<uint32_t> orig_hl_rvas;
    unordered_set<uint32_t> hl_ptr_targets;
    vector<uint32_t> kept_hl_rvas;
    const auto rel_dir = pe->data_dir(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    const bool has_relocs = (rel_dir.VirtualAddress && rel_dir.Size >= sizeof(IMAGE_BASE_RELOCATION) &&
                             (uint64_t)rel_dir.VirtualAddress + rel_dir.Size <= buf_sz);
    if (has_relocs) {
        uint32_t pos = 0;
        while ((uint64_t)pos + sizeof(IMAGE_BASE_RELOCATION) <= rel_dir.Size) {
            const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(buf + rel_dir.VirtualAddress + pos);
            if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || (uint64_t)pos + blk->SizeOfBlock > rel_dir.Size)
                break;
            uint32_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
            const auto* ents = reinterpret_cast<const uint16_t*>(blk + 1);
            for (uint32_t i = 0; i < cnt; ++i) {
                uint16_t typ = ents[i] >> 12;
                if (typ != IMAGE_REL_BASED_HIGHLOW)
                    continue;
                uint32_t rva = blk->VirtualAddress + (ents[i] & 0x0FFFu);
                if ((uint64_t)rva + 4u > buf_sz)
                    continue;
                orig_hl_rvas.insert(rva);
                uint32_t va = 0;
                memcpy(&va, buf + rva, sizeof(va));
                if (va >= img_base32 && (va - img_base32) < buf_sz)
                    hl_ptr_targets.insert(va - img_base32);
            }
            pos += blk->SizeOfBlock;
        }
    }

    // 2. Disassemble functions with Zydis LEGACY_32 and relocate eligible ones into sec_code.
    ZydisDecoder dec{};
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32)))
        throw runtime_error("x86: failed to initialize Zydis 32-bit decoder");

    vector<X86Func> xfuncs;
    xfuncs.reserve(functions.size());
    int next_id = 1;
    for (const auto& f : functions) {
        if (f.size < 5u || (uint64_t)txt_start + f.offset + f.size > txt_end)
            continue;
        X86Func xf{};
        xf.name = f.name;
        xf.offset = f.offset;
        xf.size = f.size;
        xf.orig_rva = txt_start + f.offset;

        // Disallow moving functions with interior HIGHLOW code pointers (e.g. switch tables).
        for (uint32_t tgt : hl_ptr_targets) {
            if (tgt > xf.orig_rva && tgt < xf.orig_rva + xf.size) {
                xf.skip = true;
                break;
            }
        }
        if (xf.skip) {
            xfuncs.push_back(move(xf));
            continue;
        }

        uint32_t cur = 0;
        unordered_map<uint32_t, int32_t> rva_to_id;
        while (cur < xf.size) {
            X86Insn xi{};
            xi.orig_rva = xf.orig_rva + cur;
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, buf + xi.orig_rva, xf.size - cur, &xi.info, xi.ops)) ||
                xi.info.length == 0) {
                xf.skip = true;
                break;
            }
            xi.bytes.assign(buf + xi.orig_rva, buf + xi.orig_rva + xi.info.length);
            xi.id = next_id++;
            rva_to_id[xi.orig_rva] = xi.id;

            const auto mn = xi.info.mnemonic;
            // Skip indirect jumps (jump tables), loop/jcxz, and int3 padding functions.
            if (mn == ZYDIS_MNEMONIC_JMP && xi.info.operand_count >= 1 &&
                xi.ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                xf.skip = true;
                break;
            }
            if (mn == ZYDIS_MNEMONIC_LOOP || mn == ZYDIS_MNEMONIC_LOOPE || mn == ZYDIS_MNEMONIC_LOOPNE ||
                mn == ZYDIS_MNEMONIC_JCXZ || mn == ZYDIS_MNEMONIC_JECXZ || mn == ZYDIS_MNEMONIC_INT3) {
                xf.skip = true;
                break;
            }
            if ((xi.info.attributes & ZYDIS_ATTRIB_IS_RELATIVE) != 0) {
                ZydisInstructionSegments segs{};
                ZydisGetInstructionSegments(&xi.info, &segs);
                for (uint8_t o = 0; o < xi.info.operand_count; ++o) {
                    if (xi.ops[o].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && xi.ops[o].imm.is_relative) {
                        xi.is_branch = true;
                        xi.rel_off = xi.info.raw.imm->offset;
                        xi.rel_size = xi.info.raw.imm->size;
                        const int64_t tgt = (int64_t)xi.orig_rva + xi.info.length + xi.ops[o].imm.value.s;
                        if (tgt < 0 || tgt >= (int64_t)buf_sz) {
                            xf.skip = true;
                            break;
                        }
                        xi.target_rva = (uint32_t)tgt;
                        break;
                    }
                }
                if (xf.skip)
                    break;
            }
            for (uint8_t k = 0; k + 4u <= xi.info.length && k < 16u; ++k) {
                if (orig_hl_rvas.count(xi.orig_rva + k)) {
                    xi.has_hl_reloc = true;
                    xi.hl_rel_mask |= (uint16_t)(1u << k);
                }
            }
            cur += xi.info.length;
            xf.insns.push_back(move(xi));
        }

        if (!xf.skip && !xf.insns.empty()) {
            for (auto& xi : xf.insns) {
                if (!xi.is_branch)
                    continue;
                if (xi.target_rva >= xf.orig_rva && xi.target_rva < xf.orig_rva + xf.size) {
                    auto tit = rva_to_id.find(xi.target_rva);
                    if (tit == rva_to_id.end()) {
                        xf.skip = true;
                        break;
                    }
                    xi.is_internal_branch = true;
                    xi.target_id = tit->second;
                }
            }
        }
        xfuncs.push_back(move(xf));
    }

    // Disqualify any function whose interior bytes are targeted by another function's branch.
    unordered_set<uint32_t> all_ext_targets;
    for (const auto& xf : xfuncs) {
        if (xf.skip)
            continue;
        for (const auto& xi : xf.insns) {
            if (xi.is_branch && !xi.is_internal_branch)
                all_ext_targets.insert(xi.target_rva);
        }
    }
    for (auto& xf : xfuncs) {
        if (xf.skip)
            continue;
        for (uint32_t t : all_ext_targets) {
            if (t > xf.orig_rva && t < xf.orig_rva + xf.size) {
                xf.skip = true;
                break;
            }
        }
    }

    // 3. Apply x86-32 obfuscation passes (mutation, opaque predicates, anti-disasm, compact VM).
    Ent8FastRng rng{};
    uint32_t moved_hl_count = 0;
    unordered_set<uint32_t> replaced_hl_rvas;
    vector<uint32_t> new_hl_rvas;
    uint32_t textx_used = 0;
    uint32_t stat_vm = 0, stat_mut = 0, stat_op = 0, stat_desync = 0, stat_fns = 0;
    uint32_t stat_loop_obf = 0, stat_loop_hoist = 0;
    const uint32_t code_limit = min<uint32_t>(sec_code->SizeOfRawData, buf_sz - sec_code->VirtualAddress);

    uint32_t x86_tramp_off = 0u, x86_tramp_rva = 0u, x86_tramp_pages_sz = 0u, x86_tramp_cnt = 0u;
    uint32_t x86_tramp_key = 0u, x86_tramp_mul = 0u, x86_tramp_add = 0u;
    vector<uint32_t> x86_tramp_dsts;
    vector<uint32_t> x86_tramp_imm_rvas;
    unordered_map<size_t, uint32_t> x86_fn_to_slot;
    if (patch_ep && pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE && pe->entry_rva() != 0u) {
        vector<size_t> indir_idx;
        indir_idx.reserve(xfuncs.size());
        for (size_t fi = 0; fi < xfuncs.size(); ++fi) {
            if (!xfuncs[fi].skip && !xfuncs[fi].insns.empty() && xfuncs[fi].size >= 5u)
                indir_idx.push_back(fi);
        }
        const uint32_t needed = static_cast<uint32_t>(indir_idx.size() * sizeof(uint32_t));
        const uint32_t pages_sz = (needed + 0xFFFu) & ~0xFFFu;
        if (!indir_idx.empty() && sec_keys->SizeOfRawData > pages_sz + PE_NDATA_TABLES_OFFSET + 8192u &&
            static_cast<uint64_t>(sec_keys->VirtualAddress) + sec_keys->SizeOfRawData <= buf_sz) {
            x86_tramp_off = (sec_keys->SizeOfRawData - pages_sz) & ~0xFFFu;
            x86_tramp_rva = sec_keys->VirtualAddress + x86_tramp_off;
            x86_tramp_pages_sz = pages_sz;
            x86_tramp_cnt = static_cast<uint32_t>(indir_idx.size());
            x86_tramp_key = ent8_rand32() | 0x01010101u;
            x86_tramp_mul = (ent8_rand32() | 1u) | 0x01000001u;
            x86_tramp_add = ent8_rand32() | 0x01010101u;
            x86_tramp_dsts.assign(x86_tramp_cnt, 0u);
            memset(buf + x86_tramp_rva, 0, pages_sz);
            vector<uint32_t> perm(x86_tramp_cnt);
            for (uint32_t i = 0; i < x86_tramp_cnt; ++i)
                perm[i] = i;
            for (uint32_t i = x86_tramp_cnt; i > 1u; --i) {
                const uint32_t j = ent8_rand32() % i;
                swap(perm[i - 1u], perm[j]);
            }
            x86_fn_to_slot.reserve(indir_idx.size());
            for (size_t i = 0; i < indir_idx.size(); ++i)
                x86_fn_to_slot[indir_idx[i]] = perm[i];
        }
    }

    for (size_t fi = 0; fi < xfuncs.size(); ++fi) {
        auto& xf = xfuncs[fi];
        if (xf.skip || xf.insns.empty())
            continue;

        // Collect internal branch targets so we never split a target instruction mid-sequence.
        unordered_set<int32_t> br_targets;
        unordered_map<int32_t, size_t> id_to_idx;
        id_to_idx.reserve(xf.insns.size());
        for (size_t idx = 0; idx < xf.insns.size(); ++idx) {
            const auto& xi = xf.insns[idx];
            if (xi.id != -1)
                id_to_idx[xi.id] = idx;
            if (xi.is_internal_branch && xi.target_id != -1)
                br_targets.insert(xi.target_id);
        }

        // Detect back-edge loops for tiered flag-safe loop noise and O(1) preheader hoisting.
        const bool do_loops = !config_.skip_hot_loops && config_.profile != ProtectionProfile::Light;
        const bool max_loops = (config_.profile == ProtectionProfile::Max);
        vector<bool> in_loop(xf.insns.size(), false);
        unordered_set<size_t> loop_preheaders;
        if (do_loops) {
            for (size_t idx = 0; idx < xf.insns.size(); ++idx) {
                const auto& bi = xf.insns[idx];
                if (!bi.is_internal_branch || bi.target_id == -1)
                    continue;
                auto tit = id_to_idx.find(bi.target_id);
                if (tit == id_to_idx.end() || tit->second > idx)
                    continue;
                const size_t hdr = tit->second;
                for (size_t k = hdr; k <= idx; ++k)
                    in_loop[k] = true;
                if (hdr > 1u && loop_preheaders.size() < 8u) {
                    const size_t pre = hdr - 1u;
                    if (!in_loop[pre] && !xf.insns[pre].is_branch && br_targets.count(xf.insns[pre].id) == 0u)
                        loop_preheaders.insert(pre);
                }
            }
        }

        vector<X86Insn> out_insns;
        out_insns.reserve(xf.insns.size() * 2u);
        size_t vm_sites = 0;
        size_t loop_sites = 0;
        const size_t loop_cap = max_loops ? 32u : 16u;

        for (size_t i = 0; i < xf.insns.size(); ++i) {
            const auto& xi = xf.insns[i];
            const bool is_tgt = (i == 0 || br_targets.count(xi.id) != 0);

            // Hoist one flag/register-neutral check into each loop preheader outside the hot path.
            if (do_loops && !is_tgt && !in_loop[i] && !xi.is_branch && loop_preheaders.count(i) != 0u) {
                asmjit::Environment env(asmjit::Arch::kX86);
                asmjit::CodeHolder ch;
                ch.init(env);
                asmjit::x86::Assembler a(&ch);
                asmjit::Label ok_l = a.newLabel();
                a.pushfd();
                a.push(asmjit::x86::eax);
                a.push(asmjit::x86::edx);
                a.lea(asmjit::x86::edx, asmjit::x86::ptr(asmjit::x86::eax, 1));
                a.imul(asmjit::x86::eax, asmjit::x86::edx);
                a.test(asmjit::x86::eax, 1);
                a.jz(ok_l);
                a.ud2();
                a.bind(ok_l);
                a.pop(asmjit::x86::edx);
                a.pop(asmjit::x86::eax);
                a.popfd();
                X86Insn hi_op{};
                const auto& hb = ch.textSection()->buffer();
                hi_op.bytes.assign(hb.data(), hb.data() + hb.size());
                out_insns.push_back(move(hi_op));
                ++stat_loop_hoist;
                ++stat_op;
            }

            // Emit compact flag-preserving loop noise without pushfd/popfd microcode stalls.
            if (do_loops && in_loop[i] && !is_tgt && !xi.is_branch && !xi.has_hl_reloc && loop_sites < loop_cap &&
                (rng() % (max_loops ? 2u : 3u)) == 0u) {
                static const int kSafeRegs[7] = {0, 1, 2, 3, 5, 6, 7};
                const auto r = x86_gp32(kSafeRegs[rng() % 7u]);
                asmjit::Environment env(asmjit::Arch::kX86);
                asmjit::CodeHolder ch;
                ch.init(env);
                asmjit::x86::Assembler a(&ch);
                const uint32_t k_add = static_cast<int32_t>(rng() | 1u);
                const uint32_t pat = rng() % 3u;
                a.push(r);
                if (pat == 0u) {
                    a.lea(r, asmjit::x86::ptr(r, static_cast<int32_t>(k_add)));
                    a.bswap(r);
                } else if (pat == 1u) {
                    a.not_(r);
                    a.lea(r, asmjit::x86::ptr(r, r, 0, static_cast<int32_t>(k_add)));
                } else {
                    a.bswap(r);
                    a.lea(r, asmjit::x86::ptr(r, r, 2, static_cast<int32_t>(k_add)));
                }
                if (max_loops)
                    a.bswap(r);
                a.pop(r);
                X86Insn li{};
                const auto& lb = ch.textSection()->buffer();
                li.bytes.assign(lb.data(), lb.data() + lb.size());
                out_insns.push_back(move(li));
                ++stat_loop_obf;
                ++loop_sites;
            }

            // Try compact x86-32 VM lifting on straight-line 2..8 instruction sequences.
            if (!is_tgt && vm_sites < 4u && i + 1u < xf.insns.size() && (rng() % 8u) == 0u) {
                size_t hi = i;
                while (hi < xf.insns.size() && (hi - i) < 8u) {
                    if (hi > i && br_targets.count(xf.insns[hi].id))
                        break;
                    if (xf.insns[hi].is_branch || xf.insns[hi].has_hl_reloc)
                        break;
                    array<bool, X86VM_COUNT> pu{};
                    array<uint8_t, X86VM_COUNT> pm{};
                    array<uint8_t, 8> pr = {0, 1, 2, 3, 4, 5, 6, 7};
                    vector<uint8_t> pbc;
                    if (!x86_encode_vm_insn(xf.insns[hi], pm, pr, 0, pbc, pu))
                        break;
                    ++hi;
                }
                if (hi - i >= 2u) {
                    vector<uint8_t> vm_bytes;
                    if (emit_x86_vm_sequence(xf.insns, i, hi, vm_bytes, rng)) {
                        X86Insn vi{};
                        vi.bytes = move(vm_bytes);
                        vi.id = xi.id;
                        out_insns.push_back(move(vi));
                        ++stat_vm;
                        ++vm_sites;
                        i = hi - 1u;
                        continue;
                    }
                }
            }

            // Anti-disasm overlapping desync gadget before non-target instructions.
            if (!is_tgt && !xi.is_branch && (rng() % 10u) == 0u) {
                static const uint8_t kPairs[4][2] = {{0x74, 0x75}, {0x72, 0x73}, {0x7A, 0x7B}, {0x70, 0x71}};
                static const uint8_t kRogues[4][2] = {{0xE8, 0x01}, {0xE9, 0x02}, {0xFF, 0x25}, {0x0F, 0x84}};
                const auto& p = kPairs[rng() % 4u];
                const auto& r = kRogues[rng() % 4u];
                X86Insn gi{};
                gi.bytes = {p[0], 0x04, p[1], 0x02, r[0], r[1]};
                out_insns.push_back(move(gi));
                ++stat_desync;
            }

            // Flag/register-neutral x86-32 quadratic opaque predicate.
            if (!is_tgt && !xi.is_branch && (rng() % 14u) == 0u) {
                asmjit::Environment env(asmjit::Arch::kX86);
                asmjit::CodeHolder ch;
                ch.init(env);
                asmjit::x86::Assembler a(&ch);
                asmjit::Label ok_l = a.newLabel();
                a.pushfd();
                a.push(asmjit::x86::eax);
                a.push(asmjit::x86::edx);
                a.lea(asmjit::x86::edx, asmjit::x86::ptr(asmjit::x86::eax, 1));
                a.imul(asmjit::x86::eax, asmjit::x86::edx);
                a.test(asmjit::x86::eax, 1);
                a.jz(ok_l);
                a.ud2();
                a.bind(ok_l);
                a.pop(asmjit::x86::edx);
                a.pop(asmjit::x86::eax);
                a.popfd();
                X86Insn oi{};
                const auto& ob = ch.textSection()->buffer();
                oi.bytes.assign(ob.data(), ob.data() + ob.size());
                out_insns.push_back(move(oi));
                ++stat_op;
            }

            // Inline post-init x86 anti-debug (PEB.BeingDebugged, NtGlobalFlag, pushfd TF).
            if (!is_tgt && !xi.is_branch && pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE && (rng() % 24u) == 0u) {
                asmjit::Environment env(asmjit::Arch::kX86);
                asmjit::CodeHolder ch;
                ch.init(env);
                asmjit::x86::Assembler a(&ch);
                asmjit::Label ok_l = a.newLabel(), bad_l = a.newLabel();
                asmjit::x86::Mem peb_m = asmjit::x86::dword_ptr(0x30);
                peb_m.setSegment(asmjit::x86::fs);
                a.pushfd();
                a.push(asmjit::x86::eax);
                a.mov(asmjit::x86::eax, peb_m);
                a.cmp(asmjit::x86::byte_ptr(asmjit::x86::eax, 2), 0);
                a.jne(bad_l);
                a.test(asmjit::x86::dword_ptr(asmjit::x86::eax, 0x68), 0x70);
                a.jnz(bad_l);
                a.pushfd();
                a.pop(asmjit::x86::eax);
                a.test(asmjit::x86::eax, 0x100);
                a.jz(ok_l);
                a.bind(bad_l);
                a.ud2();
                a.bind(ok_l);
                a.pop(asmjit::x86::eax);
                a.popfd();
                X86Insn ai{};
                const auto& ab = ch.textSection()->buffer();
                ai.bytes.assign(ab.data(), ab.data() + ab.size());
                out_insns.push_back(move(ai));
            }

            // Flag-neutral MOV r32, imm32 mutation via imm split + LEA.
            if (!xi.is_branch && !xi.has_hl_reloc && xi.info.mnemonic == ZYDIS_MNEMONIC_MOV &&
                xi.info.operand_count_visible == 2 && xi.ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                xi.ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && !xi.ops[1].imm.is_relative && (rng() % 2u) == 0u) {
                int r0 = x86_reg_idx(xi.ops[0].reg.value);
                if (r0 >= 0 && r0 != 4) {
                    uint32_t imm = (uint32_t)xi.ops[1].imm.value.u;
                    uint32_t delta = rng() | 1u;
                    uint32_t base_imm = imm - delta;
                    asmjit::Environment env(asmjit::Arch::kX86);
                    asmjit::CodeHolder ch;
                    ch.init(env);
                    asmjit::x86::Assembler a(&ch);
                    a.mov(x86_gp32(r0), base_imm);
                    a.lea(x86_gp32(r0), asmjit::x86::ptr(x86_gp32(r0), (int32_t)delta));
                    X86Insn mi = xi;
                    const auto& mb = ch.textSection()->buffer();
                    mi.bytes.assign(mb.data(), mb.data() + mb.size());
                    out_insns.push_back(move(mi));
                    ++stat_mut;
                    continue;
                }
            }

            // Widen short rel8 branches to rel32 so relocation distance is never limited.
            if (xi.is_branch && xi.rel_size == 8u) {
                X86Insn wi = xi;
                if (xi.info.mnemonic == ZYDIS_MNEMONIC_JMP) {
                    wi.bytes = {0xE9, 0, 0, 0, 0};
                    wi.rel_off = 1;
                    wi.rel_size = 32;
                    out_insns.push_back(move(wi));
                    continue;
                }
                uint16_t jcc_op = x86_expand_jcc_opcode(xi.info.mnemonic);
                if (jcc_op != 0u) {
                    wi.bytes = {(uint8_t)(jcc_op & 0xFFu), (uint8_t)(jcc_op >> 8), 0, 0, 0, 0};
                    wi.rel_off = 2;
                    wi.rel_size = 32;
                    out_insns.push_back(move(wi));
                    continue;
                }
            }
            out_insns.push_back(xi);
        }

        // Compute function layout in sec_code.
        uint32_t fn_bytes = 0;
        unordered_map<int32_t, uint32_t> id_to_off;
        for (auto& oi : out_insns) {
            oi.new_off = fn_bytes;
            if (oi.id != -1)
                id_to_off[oi.id] = fn_bytes;
            fn_bytes += (uint32_t)oi.bytes.size();
        }
        if ((uint64_t)textx_used + fn_bytes > code_limit) {
            xf.skip = true;
            continue;
        }
        xf.new_rva = sec_code->VirtualAddress + textx_used;
        xf.new_size = fn_bytes;

        for (auto& oi : out_insns) {
            const uint32_t ins_rva = xf.new_rva + oi.new_off;
            if (oi.is_branch && oi.rel_size == 32u && (uint32_t)oi.rel_off + 4u <= oi.bytes.size()) {
                uint32_t tgt_rva = oi.target_rva;
                if (oi.is_internal_branch) {
                    auto it = id_to_off.find(oi.target_id);
                    if (it != id_to_off.end())
                        tgt_rva = xf.new_rva + it->second;
                }
                int32_t disp = (int32_t)(tgt_rva - (ins_rva + (uint32_t)oi.bytes.size()));
                memcpy(oi.bytes.data() + oi.rel_off, &disp, sizeof(disp));
            }
            memcpy(buf + ins_rva, oi.bytes.data(), oi.bytes.size());
            if (oi.has_hl_reloc) {
                for (uint8_t k = 0; k < 16u; ++k) {
                    if ((oi.hl_rel_mask & (uint16_t)(1u << k)) == 0u)
                        continue;
                    const uint32_t old_r = oi.orig_rva + k;
                    const uint32_t new_r = ins_rva + k;
                    if (orig_hl_rvas.count(old_r)) {
                        replaced_hl_rvas.insert(old_r);
                        new_hl_rvas.push_back(new_r);
                        ++moved_hl_count;
                    }
                }
            }
        }
        textx_used += fn_bytes;

        // Patch original function entry with diversified indirect FF 25 trampoline to .ent80 slot.
        // For 5-byte functions, route E9 rel32 to a shuffled indirect FF 25 bounce thunk in sec_code.
        auto slot_it = x86_fn_to_slot.find(fi);
        if (slot_it != x86_fn_to_slot.end() && x86_tramp_rva != 0u && xf.size == 5u) {
            const uint32_t sidx = slot_it->second;
            const uint32_t slot_rva = x86_tramp_rva + sidx * static_cast<uint32_t>(sizeof(uint32_t));
            const uint32_t slot_va = static_cast<uint32_t>(pe->image_base() + slot_rva);
            const uint32_t b_off = (textx_used + 15u) & ~15u;
            const uint32_t pfx_len = ent8_rand32() % 3u;
            const uint32_t thunk_sz = pfx_len + 6u;
            if (b_off + thunk_sz <= code_limit && (uint64_t)sec_code->VirtualAddress + b_off + thunk_sz <= buf_sz) {
                const uint32_t brva = sec_code->VirtualAddress + b_off;
                x86_tramp_dsts[sidx] = xf.new_rva;
                if (pfx_len == 1u) {
                    buf[brva] = 0x90u;
                } else if (pfx_len == 2u) {
                    buf[brva] = 0x66u;
                    buf[brva + 1u] = 0x90u;
                }
                buf[brva + pfx_len + 0u] = 0xFFu;
                buf[brva + pfx_len + 1u] = 0x25u;
                memcpy(buf + brva + pfx_len + 2u, &slot_va, sizeof(slot_va));
                const uint32_t imm_rva = brva + pfx_len + 2u;
                x86_tramp_imm_rvas.push_back(imm_rva);
                new_hl_rvas.push_back(imm_rva);
                textx_used = b_off + thunk_sz;
                int32_t disp = (int32_t)(brva - (xf.orig_rva + 5u));
                buf[xf.orig_rva] = 0xE9u;
                memcpy(buf + xf.orig_rva + 1u, &disp, sizeof(disp));
            } else {
                int32_t disp = (int32_t)(xf.new_rva - (xf.orig_rva + 5u));
                buf[xf.orig_rva] = 0xE9u;
                memcpy(buf + xf.orig_rva + 1u, &disp, sizeof(disp));
            }
        } else if (slot_it != x86_fn_to_slot.end() && x86_tramp_rva != 0u && xf.size >= 6u) {
            const uint32_t sidx = slot_it->second;
            const uint32_t slot_rva = x86_tramp_rva + sidx * static_cast<uint32_t>(sizeof(uint32_t));
            const uint32_t slot_va = static_cast<uint32_t>(pe->image_base() + slot_rva);
            x86_tramp_dsts[sidx] = xf.new_rva;
            auto write_x86_ff25 = [&](uint32_t at_rva) {
                buf[at_rva + 0u] = 0xFFu;
                buf[at_rva + 1u] = 0x25u;
                memcpy(buf + at_rva + 2u, &slot_va, sizeof(slot_va));
                const uint32_t imm_rva = at_rva + 2u;
                x86_tramp_imm_rvas.push_back(imm_rva);
                new_hl_rvas.push_back(imm_rva);
            };
            const uint32_t form = ent8_rand32() % 4u;
            uint32_t end_off = 6u;
            if (form == 1u && xf.size >= 14u) {
                const uint32_t skip = 2u + (ent8_rand32() % 5u);
                const uint32_t jmp_off = 2u + skip;
                buf[xf.orig_rva + 0u] = 0xEBu;
                buf[xf.orig_rva + 1u] = static_cast<uint8_t>(skip);
                for (uint32_t k = 0; k < skip; ++k)
                    buf[xf.orig_rva + 2u + k] = (k & 1u) ? 0x90u : 0xCCu;
                write_x86_ff25(xf.orig_rva + jmp_off);
                end_off = jmp_off + 6u;
            } else if (form == 2u && xf.size >= 12u) {
                static const uint8_t kNops[][6] = {
                    {3, 0x0F, 0x1F, 0x00, 0x00, 0x00},
                    {4, 0x0F, 0x1F, 0x40, 0x00, 0x00},
                    {5, 0x0F, 0x1F, 0x44, 0x00, 0x00},
                };
                const auto& np = kNops[ent8_rand32() % 3u];
                for (uint32_t k = 0; k < np[0]; ++k)
                    buf[xf.orig_rva + k] = np[1u + k];
                write_x86_ff25(xf.orig_rva + np[0]);
                end_off = static_cast<uint32_t>(np[0]) + 6u;
            } else if (form == 3u && xf.size >= 8u) {
                static const uint8_t kIdMovs[][2] = {
                    {0x8B, 0xC0}, // mov eax, eax
                    {0x8B, 0xC9}, // mov ecx, ecx
                    {0x8B, 0xD2}, // mov edx, edx
                };
                const auto& mv = kIdMovs[ent8_rand32() % 3u];
                memcpy(buf + xf.orig_rva, mv, 2u);
                write_x86_ff25(xf.orig_rva + 2u);
                end_off = 8u;
            } else if (xf.size >= 8u && (ent8_rand32() & 1u) != 0u) {
                buf[xf.orig_rva + 0u] = 0x66u;
                buf[xf.orig_rva + 1u] = 0x90u;
                write_x86_ff25(xf.orig_rva + 2u);
                end_off = 8u;
            } else {
                write_x86_ff25(xf.orig_rva);
                end_off = 6u;
            }
            if (xf.size > end_off && !pe->pdb_hint().empty())
                memset(buf + xf.orig_rva + end_off, 0xCC, xf.size - end_off);
        } else if (xf.size >= 5u) {
            const uint32_t dform = ent8_rand32() % 4u;
            uint32_t pfx = 0u;
            if (dform == 1u && xf.size >= 9u) {
                const uint32_t max_skip = min<uint32_t>(5u, xf.size - 7u);
                const uint32_t skip = (max_skip > 2u) ? (2u + (ent8_rand32() % (max_skip - 1u))) : 2u;
                buf[xf.orig_rva + 0u] = 0xEBu;
                buf[xf.orig_rva + 1u] = static_cast<uint8_t>(skip);
                for (uint32_t k = 0; k < skip; ++k)
                    buf[xf.orig_rva + 2u + k] = (k & 1u) ? 0x90u : 0xCCu;
                pfx = 2u + skip;
            } else if (dform == 2u && xf.size >= 8u) {
                buf[xf.orig_rva + 0u] = 0x0Fu;
                buf[xf.orig_rva + 1u] = 0x1Fu;
                buf[xf.orig_rva + 2u] = 0x00u;
                pfx = 3u;
            } else if (dform == 3u && xf.size >= 7u) {
                buf[xf.orig_rva + 0u] = 0x66u;
                buf[xf.orig_rva + 1u] = 0x90u;
                pfx = 2u;
            } else if (xf.size >= 6u && (ent8_rand32() & 1u) != 0u) {
                buf[xf.orig_rva + 0u] = 0x90u;
                pfx = 1u;
            }
            const uint32_t end_off = pfx + 5u;
            if (xf.size > end_off && !pe->pdb_hint().empty())
                memset(buf + xf.orig_rva + end_off, 0xCC, xf.size - end_off);
            int32_t disp = (int32_t)(xf.new_rva - (xf.orig_rva + pfx + 5u));
            buf[xf.orig_rva + pfx] = 0xE9u;
            memcpy(buf + xf.orig_rva + pfx + 1u, &disp, sizeof(disp));
        }
        ++stat_fns;
    }
    total_size_used = textx_used;

    // 4. Rebuild PE32 .reloc table in sec_stub[4096..] if any HIGHLOW entries moved into .textx.
    if (has_relocs && !new_hl_rvas.empty()) {
        for (uint32_t rva : orig_hl_rvas) {
            if (!replaced_hl_rvas.count(rva))
                kept_hl_rvas.push_back(rva);
        }
        for (uint32_t rva : new_hl_rvas)
            kept_hl_rvas.push_back(rva);
        sort(kept_hl_rvas.begin(), kept_hl_rvas.end());
        kept_hl_rvas.erase(unique(kept_hl_rvas.begin(), kept_hl_rvas.end()), kept_hl_rvas.end());

        constexpr uint32_t kRelocOutOff = 8192u;
        vector<uint8_t> reloc_blob;
        size_t idx = 0;
        while (idx < kept_hl_rvas.size()) {
            const uint32_t page = kept_hl_rvas[idx] & ~0xFFFu;
            vector<uint16_t> ents;
            while (idx < kept_hl_rvas.size() && (kept_hl_rvas[idx] & ~0xFFFu) == page) {
                ents.push_back((uint16_t)((IMAGE_REL_BASED_HIGHLOW << 12) | (kept_hl_rvas[idx] & 0x0FFFu)));
                ++idx;
            }
            if ((ents.size() & 1u) != 0u)
                ents.push_back(0u);
            IMAGE_BASE_RELOCATION hdr{};
            hdr.VirtualAddress = page;
            hdr.SizeOfBlock = (uint32_t)(sizeof(hdr) + ents.size() * sizeof(uint16_t));
            const size_t base = reloc_blob.size();
            reloc_blob.resize(base + hdr.SizeOfBlock);
            memcpy(reloc_blob.data() + base, &hdr, sizeof(hdr));
            memcpy(reloc_blob.data() + base + sizeof(hdr), ents.data(), ents.size() * sizeof(uint16_t));
        }
        if (kRelocOutOff + reloc_blob.size() <= sec_stub->SizeOfRawData &&
            (uint64_t)sec_stub->VirtualAddress + kRelocOutOff + reloc_blob.size() <= buf_sz) {
            const uint32_t new_rel_rva = sec_stub->VirtualAddress + kRelocOutOff;
            memcpy(buf + new_rel_rva, reloc_blob.data(), reloc_blob.size());
            pe->set_data_dir(IMAGE_DIRECTORY_ENTRY_BASERELOC, new_rel_rva, (uint32_t)reloc_blob.size());
        }
    }

    // 5. Flatten raw section offsets to match VirtualAddress layout.
    auto* sh = pe->first_section();
    const int nsec = pe->section_count();
    for (int i = 0; i < nsec; ++i)
        sh[i].PointerToRawData = (sh[i].SizeOfRawData > 0) ? sh[i].VirtualAddress : 0u;
    {
        uint32_t min_va = UINT32_MAX;
        for (int i = 0; i < nsec; ++i) {
            if (sh[i].SizeOfRawData > 0 && sh[i].VirtualAddress < min_va)
                min_va = sh[i].VirtualAddress;
        }
        if (min_va != UINT32_MAX && min_va > pe->size_of_headers())
            pe->set_size_of_headers(min_va);
    }

    // 6. Wipe PE32 debug directory payloads & entries.
    if (pe->num_data_dirs() > IMAGE_DIRECTORY_ENTRY_DEBUG) {
        const auto dbg_dir = pe->data_dir(IMAGE_DIRECTORY_ENTRY_DEBUG);
        if (dbg_dir.VirtualAddress && dbg_dir.Size >= sizeof(IMAGE_DEBUG_DIRECTORY) &&
            (uint64_t)dbg_dir.VirtualAddress + dbg_dir.Size <= buf_sz) {
            const size_t cnt = dbg_dir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
            auto* dirs = reinterpret_cast<IMAGE_DEBUG_DIRECTORY*>(buf + dbg_dir.VirtualAddress);
            for (size_t i = 0; i < cnt; ++i) {
                if (dirs[i].Type == IMAGE_DEBUG_TYPE_CODEVIEW || dirs[i].Type == 13u || dirs[i].Type == 14u ||
                    dirs[i].Type == 16u) {
                    if (dirs[i].AddressOfRawData && dirs[i].SizeOfData &&
                        (uint64_t)dirs[i].AddressOfRawData + dirs[i].SizeOfData <= buf_sz) {
                        memset(buf + dirs[i].AddressOfRawData, 0, dirs[i].SizeOfData);
                    }
                    memset(&dirs[i], 0, sizeof(IMAGE_DEBUG_DIRECTORY));
                }
            }
            pe->set_data_dir(IMAGE_DIRECTORY_ENTRY_DEBUG, 0u, 0u);
        }
    }

    if (!patch_ep)
        return;

    const uint32_t orig_ep = pe->entry_rva();
    if (orig_ep == 0)
        return;

    // 7. Hide sensitive imports in x86 IMAGE_THUNK_DATA32 IAT.
    struct HiddenIatEntry {
        uint32_t iat_rva;
        uint32_t fnv_hash;
    };

    vector<HiddenIatEntry> hidden_iats;
    vector<pair<uint32_t, uint32_t>> ro_restore_ranges;
    auto mark_rw = [&](PIMAGE_SECTION_HEADER s) {
        if (!s || (s->Characteristics & IMAGE_SCN_MEM_WRITE) != 0u)
            return;
        if ((s->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0u) {
            uint32_t sz = s->Misc.VirtualSize ? s->Misc.VirtualSize : s->SizeOfRawData;
            if (s->VirtualAddress && sz) {
                bool dup = false;
                for (const auto& r : ro_restore_ranges) {
                    if (r.first == s->VirtualAddress)
                        dup = true;
                }
                if (!dup)
                    ro_restore_ranges.emplace_back(s->VirtualAddress, sz);
            }
        }
        s->Characteristics |= IMAGE_SCN_MEM_WRITE;
    };

    const auto imp_dir = pe->data_dir(IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (imp_dir.VirtualAddress && pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
        const uint64_t imp_end =
            imp_dir.Size ? min<uint64_t>(buf_sz, (uint64_t)imp_dir.VirtualAddress + imp_dir.Size) : buf_sz;
        for (uint64_t doff = imp_dir.VirtualAddress; doff + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= imp_end;
             doff += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(buf + doff);
            if (!desc->Name && !desc->FirstThunk)
                break;
            if (desc->Name >= buf_sz)
                continue;
            const string dll_nm = reinterpret_cast<const char*>(buf + desc->Name);
            if (!x86_is_hideable_dll(dll_nm))
                continue;
            uint32_t ilt_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            uint32_t iat_rva = desc->FirstThunk;
            uint32_t dummy_ilt = 0;
            uint32_t kept = 0;
            vector<uint32_t> hide_indices;
            for (uint32_t idx = 0;; ++idx) {
                uint64_t ie = (uint64_t)ilt_rva + (uint64_t)idx * 4u;
                uint64_t ae = (uint64_t)iat_rva + (uint64_t)idx * 4u;
                if (ie + 4u > buf_sz || ae + 4u > buf_sz)
                    break;
                uint32_t th = 0;
                memcpy(&th, buf + ie, sizeof(th));
                if (!th)
                    break;
                if (th & IMAGE_ORDINAL_FLAG32) {
                    ++kept;
                    continue;
                }
                uint32_t nm_rva = (th & 0x7FFFFFFFu) + 2u;
                if (nm_rva >= buf_sz)
                    continue;
                const string fn_nm = reinterpret_cast<const char*>(buf + nm_rva);
                if (x86_is_sensitive_api(fn_nm)) {
                    hide_indices.push_back(idx);
                } else {
                    if (!dummy_ilt)
                        dummy_ilt = th;
                    ++kept;
                }
            }
            if (kept == 0 || !dummy_ilt)
                continue;
            for (uint32_t idx : hide_indices) {
                uint32_t ie = ilt_rva + idx * 4u;
                uint32_t ae = iat_rva + idx * 4u;
                uint32_t th = 0;
                memcpy(&th, buf + ie, sizeof(th));
                const uint32_t nm_rva = (th & 0x7FFFFFFFu) + 2u;
                const char* fn_nm = reinterpret_cast<const char*>(buf + nm_rva);
                const uint32_t h = x86_fnv1a_cstr(fn_nm, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
                hidden_iats.push_back({ae, h});
                memcpy(buf + ie, &dummy_ilt, sizeof(dummy_ilt));
                memcpy(buf + ae, &dummy_ilt, sizeof(dummy_ilt));
                if (auto* s = pe->section_at_rva(ae))
                    mark_rw(s);
            }
        }
    }

    // 8. Encrypt .rdata ASCII strings referenced by HIGHLOW pointers (all 5 cipher modes).
    lazy_str_rot_ = (uint8_t)(5u + (ent8_rand32() % 11u));
    lazy_str_mul_ = (ent8_rand32() | 1u) | 0x01000001u;
    lazy_aff_mul_ = (uint8_t)((ent8_rand32() & 0xFEu) | 1u);
    if (lazy_aff_mul_ == 1u)
        lazy_aff_mul_ = 0xB5u;
    lazy_aff_inv_ = 1u;
    for (int ni = 0; ni < 4; ++ni)
        lazy_aff_inv_ = (uint8_t)(lazy_aff_inv_ * (uint8_t)(2u - lazy_aff_mul_ * lazy_aff_inv_));

    struct EncStrEntry {
        uint32_t rva;
        uint32_t len_mode;
        uint32_t key0;
        uint32_t key1;
    };

    vector<EncStrEntry> enc_strings;
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
        if (auto* sec_rdata = pe->section(".rdata")) {
            const uint32_t rd_s = sec_rdata->VirtualAddress;
            const uint32_t rd_e =
                min<uint32_t>(buf_sz, rd_s + min(sec_rdata->Misc.VirtualSize, sec_rdata->SizeOfRawData));
            vector<pair<uint32_t, uint32_t>> excl;
            for (uint32_t di = 0; di < pe->num_data_dirs() && di < 16u; ++di) {
                const auto dd = pe->data_dir(di);
                if (dd.VirtualAddress && dd.Size && dd.VirtualAddress < buf_sz)
                    excl.push_back({dd.VirtualAddress, min<uint32_t>(buf_sz, dd.VirtualAddress + dd.Size)});
            }
            for (uint32_t r : orig_hl_rvas)
                excl.push_back({r, min<uint32_t>(buf_sz, r + 4u)});
            auto bad_span = [&](uint32_t s, uint32_t e) {
                for (const auto& iv : excl) {
                    if (s < iv.second && e > iv.first)
                        return true;
                }
                return false;
            };
            unordered_set<uint32_t> seen;
            vector<pair<uint32_t, uint32_t>> chosen;
            const uint32_t x86_keys_limit = (x86_tramp_off > 0u) ? x86_tramp_off : sec_keys->SizeOfRawData;
            const uint32_t max_caps =
                (x86_keys_limit > PE_NDATA_TABLES_OFFSET + (uint32_t)hidden_iats.size() * 8u)
                    ? ((x86_keys_limit - PE_NDATA_TABLES_OFFSET - (uint32_t)hidden_iats.size() * 8u) / 16u)
                    : 0u;
            for (uint32_t rva : hl_ptr_targets) {
                if (enc_strings.size() >= max_caps)
                    break;
                if (rva < rd_s || rva >= rd_e || !seen.insert(rva).second)
                    continue;
                uint32_t len = 0;
                int alpha = 0;
                while (rva + len < rd_e && len < 256u) {
                    uint8_t c = buf[rva + len];
                    if (!c)
                        break;
                    if (!x86_is_printable(c)) {
                        len = 0;
                        break;
                    }
                    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                        ++alpha;
                    ++len;
                }
                if (len < 6u || alpha < 2 || rva + len >= rd_e || buf[rva + len] != 0u)
                    continue;
                const uint32_t blen = len + 1u;
                if (bad_span(rva, rva + blen))
                    continue;
                bool clash = false;
                for (const auto& sp : chosen) {
                    if (rva < sp.second && (rva + blen) > sp.first) {
                        clash = true;
                        break;
                    }
                }
                if (clash)
                    continue;
                chosen.push_back({rva, rva + blen});
                const uint8_t cmode = (uint8_t)(enc_strings.size() % 5u);
                const uint32_t k0 = ent8_rand32() | 0x01010101u;
                const uint32_t k1 = ent8_rand32() | 0x02040811u;
                vector<uint8_t> tmp(blen);
                memcpy(tmp.data(), buf + rva, blen);
                encrypt_str_bytes(buf + rva, tmp.data(), blen, cmode, k0, k1);
                enc_strings.push_back({rva, (blen & 0x00FFFFFFu) | ((uint32_t)cmode << 24), k0, k1});
            }
            // Encrypt .rdata UTF-16LE wide strings referenced by HIGHLOW pointers (all 5 cipher modes).
            for (uint32_t rva : hl_ptr_targets) {
                if (enc_strings.size() >= max_caps)
                    break;
                if (rva < rd_s || rva >= rd_e || (rva & 1u) != 0u || seen.count(rva))
                    continue;
                uint32_t wlen = 0;
                int walpha = 0;
                while (rva + (wlen + 1u) * 2u <= rd_e && wlen < 128u) {
                    const uint8_t lo = buf[rva + wlen * 2u];
                    const uint8_t hi = buf[rva + wlen * 2u + 1u];
                    if (lo == 0u && hi == 0u)
                        break;
                    if (hi != 0u || !x86_is_printable(lo)) {
                        wlen = 0u;
                        break;
                    }
                    if ((lo >= 'A' && lo <= 'Z') || (lo >= 'a' && lo <= 'z'))
                        ++walpha;
                    ++wlen;
                }
                if (wlen < 5u || walpha < 2 || rva + (wlen + 1u) * 2u > rd_e)
                    continue;
                if (buf[rva + wlen * 2u] != 0u || buf[rva + wlen * 2u + 1u] != 0u)
                    continue;
                const uint32_t blen = (wlen + 1u) * 2u;
                if (bad_span(rva, rva + blen))
                    continue;
                bool clash = false;
                for (const auto& sp : chosen) {
                    if (rva < sp.second && (rva + blen) > sp.first) {
                        clash = true;
                        break;
                    }
                }
                if (clash)
                    continue;
                seen.insert(rva);
                chosen.push_back({rva, rva + blen});
                const uint8_t cmode = static_cast<uint8_t>(enc_strings.size() % 5u);
                const uint32_t k0 = ent8_rand32() | 0x01010101u;
                const uint32_t k1 = ent8_rand32() | 0x02040811u;
                vector<uint8_t> tmp(blen);
                memcpy(tmp.data(), buf + rva, blen);
                encrypt_str_bytes(buf + rva, tmp.data(), blen, cmode, k0, k1);
                enc_strings.push_back({rva, (blen & 0x00FFFFFFu) | (static_cast<uint32_t>(cmode) << 24), k0, k1});
            }
            if (!enc_strings.empty())
                mark_rw(sec_rdata);
        }
    }

    // 9. Populate scattered .ndata key & OEP VM shares (zero plaintext EP/keys).
    const uint32_t ndata_rva = sec_keys->VirtualAddress;
    for (uint32_t d = 0; d < 256u; d += 4u) {
        uint32_t junk = ent8_rand32() ^ (d * 0x9E3779B9u);
        memcpy(buf + ndata_rva + d, &junk, sizeof(junk));
    }
    const auto x86_oep_slots = ent8::oep::pick_scattered_slots();
    const array<uint32_t, 4> x86_key_shares = {ent8_rand32() | 0x01010101u, ent8_rand32() | 0x02040811u,
                                               ent8_rand32() | 0x10204081u, ent8_rand32() | 0x80402011u};
    for (size_t i = 0; i < 4; ++i)
        memcpy(buf + ndata_rva + x86_oep_slots.key_offs[i], &x86_key_shares[i], 4);

    asmjit::JitRuntime x86_oep_rt;
    ent8::oep::Plan x86_oep_vm{};
    x86_oep_vm.init_random();
    const bool x86_is_dll = (pe->file_hdr()->Characteristics & IMAGE_FILE_DLL) != 0;
    auto x86_oep_eng = x86_oep_vm.emit_x86(x86_oep_rt, x86_oep_slots, pe->subsystem() == IMAGE_SUBSYSTEM_NATIVE,
                                           !x86_is_dll, true, cookie_ok_);
    const uint32_t x86_vm_code_sz = x86_oep_eng.code_sz();
    const uint32_t x86_vm_htab_sz = 256u * 4u;
    const uint32_t x86_vm_sbox_sz = 512u;
    const uint32_t x86_bc_sz = x86_oep_vm.bytecode_size();
    const uint32_t x86_code_off = (total_size_used + 15u) & ~15u;
    const uint32_t x86_htab_off = (x86_code_off + x86_vm_code_sz + 15u) & ~15u;
    const uint32_t x86_sbox_off = (x86_htab_off + x86_vm_htab_sz + 15u) & ~15u;
    const uint32_t x86_bc_off = (x86_sbox_off + x86_vm_sbox_sz + 15u) & ~15u;
    const uint32_t x86_end_off = x86_bc_off + x86_bc_sz;
    if (x86_end_off > sec_code->SizeOfRawData ||
        static_cast<uint64_t>(sec_code->VirtualAddress) + x86_end_off > buf_sz) {
        throw runtime_error("x86: no space for OEP VM engine");
    }
    const uint32_t x86_code_rva = sec_code->VirtualAddress + x86_code_off;
    const uint32_t x86_htab_rva = sec_code->VirtualAddress + x86_htab_off;
    const uint32_t x86_sbox_rva = sec_code->VirtualAddress + x86_sbox_off;
    const uint32_t x86_bc_rva = sec_code->VirtualAddress + x86_bc_off;
    memcpy(buf + x86_code_rva, x86_oep_eng.code.data(), x86_oep_eng.code.size());
    total_size_used = x86_end_off;

    memset(buf + ndata_seal_rva_, 0, PE_NDATA_TABLES_OFFSET - PE_NDATA_SEAL_OFFSET);
    const uint32_t tbl_k1 = ent8_rand32() | 0x01010101u;
    const uint32_t tbl_mul = (ent8_rand32() | 1u) | 0x01000001u;
    uint32_t nd_off = PE_NDATA_TABLES_OFFSET;
    const uint32_t x86_nd_limit = (x86_tramp_off > 0u) ? x86_tramp_off : sec_keys->SizeOfRawData;
    uint32_t iat_tbl_rva = 0, iat_cnt = (uint32_t)hidden_iats.size();
    uint32_t str_tbl_rva = 0, str_cnt = (uint32_t)enc_strings.size();
    if (iat_cnt > 0 && nd_off + iat_cnt * 8u <= x86_nd_limit) {
        iat_tbl_rva = ndata_rva + nd_off;
        for (uint32_t i = 0; i < iat_cnt; ++i) {
            uint32_t m = (tbl_k1 ^ (i * tbl_mul));
            HiddenIatEntry e{hidden_iats[i].iat_rva ^ m, hidden_iats[i].fnv_hash ^ m};
            memcpy(buf + iat_tbl_rva + i * 8u, &e, 8u);
        }
        nd_off += iat_cnt * 8u;
    } else {
        iat_cnt = 0;
    }
    if (str_cnt > 0 && nd_off + str_cnt * 16u <= x86_nd_limit) {
        str_tbl_rva = ndata_rva + nd_off;
        for (uint32_t i = 0; i < str_cnt; ++i) {
            uint32_t m = (tbl_k1 ^ (i * tbl_mul));
            EncStrEntry e{enc_strings[i].rva ^ m, enc_strings[i].len_mode ^ m, enc_strings[i].key0 ^ m,
                          enc_strings[i].key1 ^ m};
            memcpy(buf + str_tbl_rva + i * 16u, &e, 16u);
        }
        nd_off += str_cnt * 16u;
    } else {
        str_cnt = 0;
    }

    // Break verbatim TimeDateStamp correlation, rename .00cfg to .ent83+ watermark, and keep .reloc mapped.
    const char* x86_cfg_name = ".00cfg";
    char x86_cfg_buf[16]{};
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
        pe->file_hdr()->TimeDateStamp = (ent8_rand32() | 1u);
        if (auto* cfg_s = pe->section(".00cfg")) {
            bool renamed = false;
            for (int attempt = 0; attempt < 64; ++attempt) {
                snprintf(x86_cfg_buf, sizeof(x86_cfg_buf), ".ent8%u", ent8_rand32() % 10u);
                if (!pe->section(x86_cfg_buf)) {
                    memset(cfg_s->Name, 0, sizeof(cfg_s->Name));
                    memcpy(cfg_s->Name, x86_cfg_buf, strlen(x86_cfg_buf));
                    x86_cfg_name = x86_cfg_buf;
                    renamed = true;
                    break;
                }
            }
            if (!renamed) {
                for (int ci = 0; ci < 100; ++ci) {
                    snprintf(x86_cfg_buf, sizeof(x86_cfg_buf), ".ent8%d", ci);
                    if (!pe->section(x86_cfg_buf)) {
                        memset(cfg_s->Name, 0, sizeof(cfg_s->Name));
                        memcpy(cfg_s->Name, x86_cfg_buf, strlen(x86_cfg_buf));
                        x86_cfg_name = x86_cfg_buf;
                        break;
                    }
                }
            }
        }
        if (auto* rel_s = pe->section(".reloc"))
            rel_s->Characteristics &= ~IMAGE_SCN_MEM_DISCARDABLE;

        // Embed visible ent8 ownership signature in the DOS stub [0x40..e_lfanew); covered by x86_dos_hash ->
        // x86_tramp_key_obf / x86_win_mix key derivation so editing or removing any byte breaks runtime execution.
        const uint32_t sig_lfanew = static_cast<uint32_t>(pe->dos()->e_lfanew);
        static constexpr char kEnt8DosSig[] = "Protected by ent8 - x86byte";
        if (sig_lfanew >= 0x80u && sig_lfanew < PE_HEADER_CAP && sig_lfanew <= buf_sz) {
            memset(buf + 0x40u, 0, sig_lfanew - 0x40u);
            memcpy(buf + 0x40u, kEnt8DosSig, sizeof(kEnt8DosSig));
        }
    }

    // Pre-compute x86 full DOS header + immutable NT/OptionalHeader32 + DataDirs + section table digest
    // BEFORE emitting the stub so the stub can verify them at load time.
    const uint32_t x86_dos_lfanew = static_cast<uint32_t>(pe->dos()->e_lfanew);
    uint32_t x86_dos_hash = seal_hash_basis_;
    auto x86_mix32 = [&](uint32_t& h, uint32_t v) {
        h ^= v;
        h *= seal_hash_prime_;
        h = _rotl(h, seal_hash_rot_);
    };
    if (x86_dos_lfanew >= 4u && x86_dos_lfanew < PE_HEADER_CAP && x86_dos_lfanew <= buf_sz) {
        x86_dos_hash = x86_fnv1a_span(buf, x86_dos_lfanew, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    }
    if (x86_dos_lfanew + 0x78u <= buf_sz) {
        uint32_t dw = 0;
        for (uint32_t no = 0x04u; no + 4u <= 0x78u; no += 4u) {
            if (no == 0x28u || no == 0x34u || no == 0x50u || no == 0x58u)
                continue;
            memcpy(&dw, buf + x86_dos_lfanew + no, 4u);
            x86_mix32(x86_dos_hash, dw);
        }
        const uint32_t ndd = pe->num_data_dirs();
        for (uint32_t di = 0u; di < 16u; ++di) {
            if (di == IMAGE_DIRECTORY_ENTRY_SECURITY)
                continue;
            if (di < ndd) {
                const auto dd = pe->data_dir(di);
                x86_mix32(x86_dos_hash, dd.VirtualAddress);
                x86_mix32(x86_dos_hash, dd.Size);
            } else {
                x86_mix32(x86_dos_hash, 0u);
                x86_mix32(x86_dos_hash, 0u);
            }
        }
        auto* sh0 = pe->first_section();
        const int nsec0 = min(pe->section_count(), 96);
        for (int si = 0; si < nsec0; ++si) {
            uint32_t n0 = 0, n1 = 0;
            memcpy(&n0, sh0[si].Name, 4);
            memcpy(&n1, sh0[si].Name + 4, 4);
            x86_mix32(x86_dos_hash, n0);
            x86_mix32(x86_dos_hash, n1);
            if (si + 1 < nsec0) {
                x86_mix32(x86_dos_hash, sh0[si].Misc.VirtualSize);
                x86_mix32(x86_dos_hash, sh0[si].SizeOfRawData);
            }
            x86_mix32(x86_dos_hash, sh0[si].VirtualAddress);
            x86_mix32(x86_dos_hash, sh0[si].PointerToRawData);
            x86_mix32(x86_dos_hash, sh0[si].PointerToRelocations);
            x86_mix32(x86_dos_hash, sh0[si].PointerToLinenumbers);
            x86_mix32(x86_dos_hash, static_cast<uint32_t>(sh0[si].NumberOfRelocations) |
                                        (static_cast<uint32_t>(sh0[si].NumberOfLinenumbers) << 16));
            x86_mix32(x86_dos_hash, sh0[si].Characteristics);
        }
    }
    const uint32_t x86_hdr_pad_start = x86_dos_lfanew + 24u + pe->file_hdr()->SizeOfOptionalHeader +
                                       static_cast<uint32_t>(pe->section_count()) * sizeof(IMAGE_SECTION_HEADER);
    const uint32_t x86_hdr_pad_end = min<uint32_t>(buf_sz, pe->size_of_headers());
    const uint32_t x86_hdr_pad_len = (x86_hdr_pad_end > x86_hdr_pad_start) ? (x86_hdr_pad_end - x86_hdr_pad_start) : 0u;
    const uint32_t x86_hdr_pad_fnv = (x86_hdr_pad_len > 0u)
                                         ? x86_fnv1a_span(buf + x86_hdr_pad_start, x86_hdr_pad_len, seal_hash_basis_,
                                                          seal_hash_prime_, seal_hash_rot_)
                                         : 0u;
    uint32_t x86_tramp_fnv = seal_hash_basis_;
    uint32_t x86_tramp_key_obf = 0u;
    if (x86_tramp_rva != 0u && x86_tramp_cnt > 0u) {
        x86_tramp_key_obf = x86_tramp_key ^ x86_dos_hash;
        for (uint32_t ti = 0; ti < x86_tramp_cnt; ++ti) {
            const uint32_t m = _rotl((x86_tramp_key ^ (ti * x86_tramp_mul)) + x86_tramp_add, 11);
            const uint32_t enc = x86_tramp_dsts[ti] ^ m;
            memcpy(buf + x86_tramp_rva + ti * 4u, &enc, 4u);
            x86_mix32(x86_tramp_fnv, enc);
        }
        ro_restore_ranges.emplace_back(x86_tramp_rva, x86_tramp_pages_sz);
    }
    vector<pair<uint32_t, uint32_t>> x86_relocs;
    for (uint32_t rr : orig_hl_rvas)
        x86_relocs.emplace_back(rr, rr + 4u);
    for (uint32_t tr : x86_tramp_imm_rvas)
        x86_relocs.emplace_back(tr, tr + 4u);
    sort(x86_relocs.begin(), x86_relocs.end());
    auto x86_add_reloc_free_win = [&](Ent8SealHeader& sh, uint32_t start, uint32_t end, uint32_t max_len,
                                      uint32_t flags) {
        if (sh.win_count >= 4u || end <= start + 32u || end > buf_sz)
            return;
        uint32_t cur = start;
        while (cur + 32u < end && sh.win_count < 4u) {
            auto it = upper_bound(x86_relocs.begin(), x86_relocs.end(), cur,
                                  [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
            if (it != x86_relocs.begin() && (it - 1)->second > cur) {
                cur = (it - 1)->second;
                continue;
            }
            const uint32_t seg_end = (it != x86_relocs.end() && it->first < end) ? it->first : end;
            if (seg_end >= cur + 32u) {
                const uint32_t len = min<uint32_t>(seg_end - cur, max_len);
                bool overlap = false;
                for (uint32_t w = 0; w < sh.win_count; ++w) {
                    if (cur < sh.windows[w].rva + sh.windows[w].len && (cur + len) > sh.windows[w].rva)
                        overlap = true;
                }
                if (!overlap) {
                    auto& dst = sh.windows[sh.win_count++];
                    dst.rva = cur;
                    dst.len = len;
                    dst.masked_fnv = 0u;
                    dst.flags = flags;
                    return;
                }
            }
            cur = (seg_end < end) ? seg_end : end;
        }
    };
    Ent8SealHeader hdr{};
    hdr.session_salt = ent8_rand32() | 1u;
    if (auto* txt_s = pe->section(".text")) {
        const uint32_t ts = txt_s->VirtualAddress;
        const uint32_t te = min<uint32_t>(buf_sz, ts + min(txt_s->Misc.VirtualSize, txt_s->SizeOfRawData));
        if (te > ts + 64u) {
            const uint32_t tspan = te - ts;
            x86_add_reloc_free_win(hdr, ts, te, 4096u, 1u);
            x86_add_reloc_free_win(hdr, ts + tspan / 2u, te, 4096u, 2u);
            if (tspan > 4096u)
                x86_add_reloc_free_win(hdr, te - 4096u, te, 4096u, 3u);
        }
    }
    if (auto* rd_s = pe->section(".rdata")) {
        const uint32_t rs = rd_s->VirtualAddress;
        const uint32_t re = min<uint32_t>(buf_sz, rs + min(rd_s->Misc.VirtualSize, rd_s->SizeOfRawData));
        for (uint32_t di :
             {static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IAT), static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IMPORT),
              static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_TLS)}) {
            if (pe->num_data_dirs() > di) {
                const auto dd = pe->data_dir(di);
                if (dd.VirtualAddress && dd.Size)
                    x86_relocs.emplace_back(dd.VirtualAddress, min<uint32_t>(buf_sz, dd.VirtualAddress + dd.Size));
            }
        }
        sort(x86_relocs.begin(), x86_relocs.end());
        if (re > rs + 64u)
            x86_add_reloc_free_win(hdr, rs, re, 4096u, 4u);
    }
    for (uint32_t w = 0; w < hdr.win_count; ++w) {
        const uint32_t wfnv = x86_fnv1a_span(buf + hdr.windows[w].rva, hdr.windows[w].len, seal_hash_basis_,
                                             seal_hash_prime_, seal_hash_rot_);
        hdr.windows[w].masked_fnv = wfnv ^ hdr.session_salt;
    }
    hdr.sealed_hdr_hash = x86_dos_hash ^ hdr.session_salt;

    // 10. Emit pure PIC x86-32 polymorphic entry stub (zero relocations needed!).
    const uint32_t kPreInitCookiePoison = cookie_poison_;
    const uint32_t x86_stub_off = (4u + (ent8_rand32() % 124u)) * 16u;
    const uint32_t stub_rva = sec_stub->VirtualAddress + x86_stub_off;
    for (uint32_t p = 0; p < x86_stub_off;) {
        const uint32_t rem = x86_stub_off - p;
        if ((ent8_rand32() & 1u) && rem >= 2u) {
            buf[sec_stub->VirtualAddress + p] = 0x66;
            buf[sec_stub->VirtualAddress + p + 1u] = 0x90;
            p += 2u;
        } else {
            buf[sec_stub->VirtualAddress + p] = (ent8_rand32() & 1u) ? 0xCCu : 0x90u;
            ++p;
        }
    }
    const uint32_t x86_pre_stub_fnv = x86_fnv1a_span(buf + sec_stub->VirtualAddress, x86_stub_off, seal_hash_basis_,
                                                     seal_hash_prime_, seal_hash_rot_);
    const uint32_t x86_gap_off = ndata_rva + PE_NDATA_EXT_SEAL_OFF;
    const uint32_t x86_gap_len = PE_NDATA_TABLES_OFFSET - PE_NDATA_EXT_SEAL_OFF;
    const uint32_t x86_gap_fnv =
        x86_fnv1a_span(buf + x86_gap_off, x86_gap_len, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    const uint32_t x86_tbl_chk_len =
        (x86_nd_limit > PE_NDATA_TABLES_OFFSET) ? (x86_nd_limit - PE_NDATA_TABLES_OFFSET) : 0u;
    const uint32_t x86_tbl_chk_fnv = (x86_tbl_chk_len > 0u)
                                         ? x86_fnv1a_span(buf + ndata_rva + PE_NDATA_TABLES_OFFSET, x86_tbl_chk_len,
                                                          seal_hash_basis_, seal_hash_prime_, seal_hash_rot_)
                                         : 0u;
    uint32_t x86_e80_tail_off = 0u, x86_e80_tail_len = 0u, x86_e80_tail_fnv = 0u;
    if (x86_tramp_off > 0u) {
        const uint32_t after_tramp = x86_tramp_off + x86_tramp_cnt * 4u;
        if (sec_keys->SizeOfRawData > after_tramp &&
            static_cast<uint64_t>(ndata_rva) + sec_keys->SizeOfRawData <= buf_sz) {
            x86_e80_tail_off = after_tramp;
            x86_e80_tail_len = sec_keys->SizeOfRawData - after_tramp;
            x86_e80_tail_fnv = x86_fnv1a_span(buf + ndata_rva + x86_e80_tail_off, x86_e80_tail_len, seal_hash_basis_,
                                              seal_hash_prime_, seal_hash_rot_);
        }
    }
    const uint32_t x86_e81_tail_len = (sec_stub->SizeOfRawData > 8192u) ? (sec_stub->SizeOfRawData - 8192u) : 0u;
    const uint32_t x86_e81_tail_fnv =
        (x86_e81_tail_len > 0u && static_cast<uint64_t>(sec_stub->VirtualAddress) + sec_stub->SizeOfRawData <= buf_sz)
            ? x86_fnv1a_span(buf + sec_stub->VirtualAddress + 8192u, x86_e81_tail_len, seal_hash_basis_,
                             seal_hash_prime_, seal_hash_rot_)
            : 0u;

    // Build full reloc/table-free immutable section manifest verified once inside init_go before string decryption.
    struct X86RdSpan {
        uint32_t rva;
        uint32_t len;
    };

    vector<pair<uint32_t, uint32_t>> x86_rd_excl;
    for (uint32_t rr : orig_hl_rvas)
        x86_rd_excl.emplace_back(rr, rr + 4u);
    for (uint32_t tr : x86_tramp_imm_rvas)
        x86_rd_excl.emplace_back(tr, tr + 4u);
    auto x86_push_excl = [&](uint32_t s, uint32_t sz) {
        if (s == 0u || sz == 0u)
            return;
        const uint32_t e = min<uint32_t>(buf_sz, s + sz);
        if (e > s)
            x86_rd_excl.emplace_back(s, e);
    };
    for (uint32_t di :
         {static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_IAT), static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT),
          static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_TLS),
          static_cast<uint32_t>(IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT)}) {
        if (pe->num_data_dirs() > di) {
            const auto dd = pe->data_dir(di);
            x86_push_excl(dd.VirtualAddress, dd.Size);
        }
    }
    if (pe->num_data_dirs() > IMAGE_DIRECTORY_ENTRY_IMPORT) {
        const auto imp_dd = pe->data_dir(IMAGE_DIRECTORY_ENTRY_IMPORT);
        if (imp_dd.VirtualAddress != 0u) {
            const uint32_t iend = imp_dd.Size ? min<uint32_t>(buf_sz, imp_dd.VirtualAddress + imp_dd.Size) : buf_sz;
            for (uint32_t off = imp_dd.VirtualAddress; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= iend;
                 off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
                const auto* dsc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(buf + off);
                if (!dsc->Name && !dsc->FirstThunk)
                    break;
                if (dsc->FirstThunk && dsc->FirstThunk < buf_sz) {
                    uint32_t n = 0;
                    while (static_cast<uint64_t>(dsc->FirstThunk) + (static_cast<uint64_t>(n) + 1u) * 4u <= buf_sz) {
                        uint32_t tv = 0;
                        memcpy(&tv, buf + dsc->FirstThunk + n * 4u, 4u);
                        ++n;
                        if (tv == 0u)
                            break;
                    }
                    x86_push_excl(dsc->FirstThunk, n * 4u);
                }
            }
        }
    }
    if (pe->num_data_dirs() > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
        const auto lc_dd = pe->data_dir(IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG);
        if (lc_dd.VirtualAddress != 0u && lc_dd.Size >= 0x40u &&
            static_cast<uint64_t>(lc_dd.VirtualAddress) + 0x40u <= buf_sz) {
            uint32_t sc_va = 0u;
            memcpy(&sc_va, buf + lc_dd.VirtualAddress + 0x3Cu, 4u);
            const uint32_t img_base32 = pe->opt_hdr32()->ImageBase;
            if (sc_va >= img_base32 && (sc_va - img_base32) + 8u <= buf_sz)
                x86_push_excl(sc_va - img_base32, 8u);
        }
    }
    sort(x86_rd_excl.begin(), x86_rd_excl.end());

    vector<X86RdSpan> x86_rd_spans;
    vector<const char*> x86_ro_secs = {".rdata", ".pdata", ".xdata", ".idata", ".tls", x86_cfg_name, ".reloc"};
    if (!x86_is_dll && pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE)
        x86_ro_secs.push_back(".data");
    for (const char* snm : x86_ro_secs) {
        if (auto* rd_s = pe->section(snm)) {
            if ((rd_s->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) != 0u || rd_s->VirtualAddress >= buf_sz)
                continue;
            const uint32_t rs = rd_s->VirtualAddress;
            const uint32_t re = min<uint32_t>(buf_sz, rs + rd_s->SizeOfRawData);
            uint32_t cur = rs;
            while (cur < re && x86_rd_spans.size() < 8192u) {
                auto it = upper_bound(x86_rd_excl.begin(), x86_rd_excl.end(), cur,
                                      [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
                if (it != x86_rd_excl.begin() && (it - 1)->second > cur) {
                    cur = (it - 1)->second;
                    continue;
                }
                const uint32_t seg_end = (it != x86_rd_excl.end() && it->first < re) ? it->first : re;
                if (seg_end > cur) {
                    if (!x86_rd_spans.empty() && x86_rd_spans.back().rva + x86_rd_spans.back().len == cur)
                        x86_rd_spans.back().len += (seg_end - cur);
                    else
                        x86_rd_spans.push_back({cur, seg_end - cur});
                }
                cur = (seg_end < re) ? seg_end : re;
            }
        }
    }
    uint32_t x86_rd_rva = 0u, x86_rd_cnt = 0u, x86_rd_meta = seal_hash_basis_, x86_rd_fnv = seal_hash_basis_;
    if (!x86_rd_spans.empty()) {
        const uint32_t rm_off = (total_size_used + 15u) & ~15u;
        const uint32_t rm_bytes = static_cast<uint32_t>(x86_rd_spans.size() * sizeof(X86RdSpan));
        if (rm_off + rm_bytes <= sec_code->SizeOfRawData &&
            static_cast<uint64_t>(sec_code->VirtualAddress) + rm_off + rm_bytes <= buf_sz) {
            x86_rd_rva = sec_code->VirtualAddress + rm_off;
            x86_rd_cnt = static_cast<uint32_t>(x86_rd_spans.size());
            memcpy(buf + x86_rd_rva, x86_rd_spans.data(), rm_bytes);
            total_size_used = rm_off + rm_bytes;
            for (const auto& sp : x86_rd_spans) {
                x86_mix32(x86_rd_meta, sp.rva);
                x86_mix32(x86_rd_meta, sp.len);
                const uint8_t* p = buf + sp.rva;
                uint32_t rem = sp.len;
                while (rem >= 4u) {
                    uint32_t dw = 0;
                    memcpy(&dw, p, 4);
                    x86_mix32(x86_rd_fnv, dw);
                    p += 4;
                    rem -= 4u;
                }
                while (rem > 0u) {
                    x86_mix32(x86_rd_fnv, static_cast<uint32_t>(*p++));
                    --rem;
                }
            }
        }
    }
    asmjit::Environment env(asmjit::Arch::kX86);
    asmjit::CodeHolder ch;
    ch.init(env);
    asmjit::x86::Assembler a(&ch);
    namespace x = asmjit::x86;

    // Save caller flags and registers; slot [esp+28]=orig_eax, reserve 4 bytes for OEP return target.
    a.push(0);
    a.pushfd();
    a.pushad();

    asmjit::Label pic_l = a.newLabel();
    a.call(pic_l);
    a.bind(pic_l);
    const uint32_t pic_off = (uint32_t)ch.textSection()->buffer().size();
    a.pop(x::ebp);
    a.sub(x::ebp, (int32_t)(stub_rva + pic_off)); // ebp = runtime image_base

    asmjit::Label nt_find_lbl = a.newLabel();
    // Anti-debug via fs:[0x30] PEB.BeingDebugged (+0x02), NtGlobalFlag (+0x68),
    // NtQueryInformationProcess (7, 0x1E, 0x1F), NtGetContextThread(-2) DR0..DR3, and inline-hook checks.
    asmjit::Label dbg_ok = a.newLabel();
    asmjit::Label bad_trap = a.newLabel();
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
        asmjit::x86::Mem peb_m = x::dword_ptr(0x30);
        peb_m.setSegment(x::fs);
        a.mov(x::eax, peb_m);
        a.cmp(x::byte_ptr(x::eax, 2), 0);
        a.jne(bad_trap);
        a.mov(x::eax, x::dword_ptr(x::eax, 0x68));
        a.test(x::eax, 0x70);
        a.jnz(bad_trap);

        auto x86_hook_chk = [&](const x::Gp& fn_reg) {
            a.cmp(x::byte_ptr(fn_reg), static_cast<int8_t>(0xCC));
            a.je(bad_trap);
            a.cmp(x::byte_ptr(fn_reg), static_cast<int8_t>(0xE9));
            a.je(bad_trap);
            a.cmp(x::byte_ptr(fn_reg), static_cast<int8_t>(0xEB));
            a.je(bad_trap);
            a.cmp(x::word_ptr(fn_reg), static_cast<int16_t>(0x25FF));
            a.je(bad_trap);
        };
        const uint32_t h_nqip =
            x86_fnv1a_cstr("NtQueryInformationProcess", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        const uint32_t h_ngct =
            x86_fnv1a_cstr("NtGetContextThread", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);

        a.push(x::ebp);
        a.mov(x::ecx, static_cast<int32_t>(h_nqip));
        a.call(nt_find_lbl);
        a.pop(x::ebp);
        a.test(x::eax, x::eax);
        a.jz(bad_trap);
        x86_hook_chk(x::eax);
        a.mov(x::esi, x::eax);
        a.sub(x::esp, 8); // [esp]=out_val

        // Class 7: ProcessDebugPort (0 expected)
        a.mov(x::dword_ptr(x::esp), 0);
        a.lea(x::edx, x::dword_ptr(x::esp));
        a.push(0);
        a.push(4);
        a.push(x::edx);
        a.push(7);
        a.push(-1);
        a.call(x::esi);
        a.test(x::eax, x::eax);
        a.jnz(bad_trap);
        a.cmp(x::dword_ptr(x::esp), 0);
        a.jne(bad_trap);

        // Class 0x1E: ProcessDebugObjectHandle (STATUS_PORT_NOT_SET expected)
        asmjit::Label dgo_ok = a.newLabel();
        a.mov(x::dword_ptr(x::esp), 0);
        a.lea(x::edx, x::dword_ptr(x::esp));
        a.push(0);
        a.push(4);
        a.push(x::edx);
        a.push(0x1E);
        a.push(-1);
        a.call(x::esi);
        a.cmp(x::eax, static_cast<int32_t>(0xC0000353u));
        a.je(dgo_ok);
        a.test(x::eax, x::eax);
        a.jnz(bad_trap);
        a.cmp(x::dword_ptr(x::esp), 0);
        a.jne(bad_trap);
        a.bind(dgo_ok);

        // Class 0x1F: ProcessDebugFlags (non-zero expected)
        a.mov(x::dword_ptr(x::esp), 0);
        a.lea(x::edx, x::dword_ptr(x::esp));
        a.push(0);
        a.push(4);
        a.push(x::edx);
        a.push(0x1F);
        a.push(-1);
        a.call(x::esi);
        a.test(x::eax, x::eax);
        a.jnz(bad_trap);
        a.cmp(x::dword_ptr(x::esp), 0);
        a.je(bad_trap);
        a.add(x::esp, 8);

        // NtGetContextThread(-2, &ctx32) DR0..DR3 check (CONTEXT_i386 | CONTEXT_DEBUG_REGISTERS = 0x10010).
        a.push(x::ebp);
        a.mov(x::ecx, static_cast<int32_t>(h_ngct));
        a.call(nt_find_lbl);
        a.pop(x::ebp);
        a.test(x::eax, x::eax);
        a.jz(bad_trap);
        x86_hook_chk(x::eax);
        a.sub(x::esp, 0x2D0);
        a.mov(x::dword_ptr(x::esp, 0x00), 0x00010010);
        a.xor_(x::edx, x::edx);
        a.mov(x::dword_ptr(x::esp, 0x04), x::edx);
        a.mov(x::dword_ptr(x::esp, 0x08), x::edx);
        a.mov(x::dword_ptr(x::esp, 0x0C), x::edx);
        a.mov(x::dword_ptr(x::esp, 0x10), x::edx);
        a.mov(x::edx, x::esp);
        a.push(x::edx);
        a.push(-2);
        a.call(x::eax);
        a.test(x::eax, x::eax);
        a.jnz(bad_trap);
        a.mov(x::eax, x::dword_ptr(x::esp, 0x04));
        a.or_(x::eax, x::dword_ptr(x::esp, 0x08));
        a.or_(x::eax, x::dword_ptr(x::esp, 0x0C));
        a.or_(x::eax, x::dword_ptr(x::esp, 0x10));
        a.add(x::esp, 0x2D0);
        a.test(x::eax, x::eax);
        a.jz(dbg_ok);
        a.bind(bad_trap);
        a.ud2();
        a.bind(dbg_ok);
    }

    // Atomic 0 -> 2 -> 1 init guard (safe for EXE/DLL re-entry; rejects corrupt states & bounds spin).
    asmjit::Label init_wait = a.newLabel(), init_go = a.newLabel(), init_skip = a.newLabel();
    asmjit::Label init_bad = a.newLabel();
    asmjit::Label resolver_lbl = a.newLabel();
    asmjit::Label x86_tf_slow_lbl = a.newLabel();
    asmjit::Label x86_span_chk_lbl = a.newLabel();
    size_t x86_sg_rva_end = 0, x86_sg_len_end = 0, x86_sg_fnv_end = 0;
    size_t x86_ct_rva_end = 0, x86_ct_len_end = 0, x86_ct_fnv_end = 0;
    a.lea(x::edi, x::dword_ptr(x::ebp, (int32_t)(ndata_rva + PE_NDATA_INIT_FLAG_OFF)));
    a.mov(x::edx, 0x00200000);
    a.bind(init_wait);
    a.xor_(x::eax, x::eax);
    a.mov(x::ecx, 2);
    a.lock().cmpxchg(x::dword_ptr(x::edi), x::ecx);
    a.jz(init_go);
    a.cmp(x::eax, 1);
    a.je(init_skip);
    a.cmp(x::eax, 2);
    a.jne(init_bad);
    a.dec(x::edx);
    a.jz(init_bad);
    a.pause();
    a.jmp(init_wait);
    a.bind(init_bad);
    a.ud2();
    a.bind(init_go);

    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
        asmjit::Label tf_skip = a.newLabel(), tf_tsc_ok = a.newLabel(), tf_bad = a.newLabel();
        a.jmp(tf_skip);
        a.bind(x86_tf_slow_lbl);
        a.push(x::eax);
        a.push(x::ecx);
        a.push(x::edx);
        a.pushfd();
        a.mov(x::eax, x::dword_ptr(x::esp));
        a.test(x::eax, 0x100);
        a.jnz(tf_bad);
        a.rdtsc();
        a.sub(x::eax, x::dword_ptr(x::esp, 20));
        a.sbb(x::edx, x::dword_ptr(x::esp, 24));
        a.jb(tf_tsc_ok);
        a.test(x::edx, x::edx);
        a.jnz(tf_bad);
        a.cmp(x::eax, 0x40000000);
        a.jae(tf_bad);
        a.bind(tf_tsc_ok);
        a.popfd();
        a.pop(x::edx);
        a.pop(x::ecx);
        a.pop(x::eax);
        a.ret();
        a.bind(tf_bad);
        a.ud2();
        a.bind(tf_skip);
    }
    auto x86_loop_t0_begin = [&]() {
        if (pe->subsystem() == IMAGE_SUBSYSTEM_NATIVE)
            return;
        a.sub(x::esp, 8);
        a.push(x::eax);
        a.push(x::edx);
        a.rdtsc();
        a.mov(x::dword_ptr(x::esp, 8), x::eax);
        a.mov(x::dword_ptr(x::esp, 12), x::edx);
        a.pop(x::edx);
        a.pop(x::eax);
    };
    auto x86_loop_t0_end = [&]() {
        if (pe->subsystem() == IMAGE_SUBSYSTEM_NATIVE)
            return;
        a.lea(x::esp, x::dword_ptr(x::esp, 8));
    };
    auto x86_emit_tf_trap = [&](const x::Gp& ctr32, uint32_t mask) {
        if (pe->subsystem() == IMAGE_SUBSYSTEM_NATIVE)
            return;
        asmjit::Label tf_ok = a.newLabel();
        a.test(ctr32, static_cast<int32_t>(mask));
        a.jnz(tf_ok);
        a.call(x86_tf_slow_lbl);
        a.bind(tf_ok);
    };

    // Enforce strike==0 and poisoned pre-init tamper cookie before running one-time init.
    {
        asmjit::Label pi_ok = a.newLabel(), pi_bad = a.newLabel();
        a.cmp(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + PE_NDATA_STRIKE_OFF)), 0);
        a.jne(pi_bad);
        a.mov(x::eax,
              x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, tamper_cookie))));
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(cookie_ok_ ^ kPreInitCookiePoison));
        a.je(pi_ok);
        a.bind(pi_bad);
        a.ud2();
        a.bind(pi_ok);
    }

    // Shared compact span integrity helper (esi=rva, ecx=len, eax=expected_fnv^salt; ebp=image_base).
    {
        asmjit::Label sc_skip = a.newLabel(), sc_lp = a.newLabel(), sc_ret = a.newLabel();
        a.jmp(sc_skip);
        a.bind(x86_span_chk_lbl);
        a.test(x::ecx, x::ecx);
        a.jz(sc_ret);
        a.push(x::eax);
        a.add(x::esi, x::ebp);
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        x86_loop_t0_begin();
        a.bind(sc_lp);
        x86_emit_tf_trap(x::ecx, 0x3FFu);
        a.movzx(x::edx, x::byte_ptr(x::esi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::esi);
        a.dec(x::ecx);
        a.jnz(sc_lp);
        x86_loop_t0_end();
        if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
            a.pushfd();
            a.pop(x::edx);
            a.and_(x::edx, 0x100);
            a.xor_(x::eax, x::edx);
        }
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.pop(x::edx);
        a.cmp(x::eax, x::edx);
        a.je(sc_ret);
        a.ud2();
        a.bind(sc_ret);
        a.ret();
        a.bind(sc_skip);
    }
    auto x86_emit_span_check = [&](uint32_t rva, uint32_t len, uint32_t fnv) {
        if (len == 0u)
            return;
        a.mov(x::esi, static_cast<int32_t>(rva));
        a.mov(x::ecx, static_cast<int32_t>(len));
        a.mov(x::eax, static_cast<int32_t>(fnv ^ hdr.session_salt));
        a.call(x86_span_chk_lbl);
    };
    if (x86_hdr_pad_len > 0u)
        x86_emit_span_check(x86_hdr_pad_start, x86_hdr_pad_len, x86_hdr_pad_fnv);
    x86_emit_span_check(sec_stub->VirtualAddress, x86_stub_off, x86_pre_stub_fnv);
    x86_emit_span_check(x86_gap_off, x86_gap_len, x86_gap_fnv);
    if (x86_tbl_chk_len > 0u)
        x86_emit_span_check(ndata_rva + PE_NDATA_TABLES_OFFSET, x86_tbl_chk_len, x86_tbl_chk_fnv);
    if (x86_e80_tail_len > 0u)
        x86_emit_span_check(ndata_rva + x86_e80_tail_off, x86_e80_tail_len, x86_e80_tail_fnv);
    if (x86_e81_tail_len > 0u)
        x86_emit_span_check(sec_stub->VirtualAddress + 8192u, x86_e81_tail_len, x86_e81_tail_fnv);
    // Patched after stub emission to seal [x86_stub_off + sb.size(), 8192).
    a.mov(x::esi, 0x11223344);
    x86_sg_rva_end = ch.textSection()->buffer().size();
    a.mov(x::ecx, 0x22334455);
    x86_sg_len_end = ch.textSection()->buffer().size();
    a.mov(x::eax, 0x33445566);
    x86_sg_fnv_end = ch.textSection()->buffer().size();
    a.call(x86_span_chk_lbl);
    // Patched after stub emission to seal .ent82 tail [total_size_used, sec_code->SizeOfRawData).
    a.mov(x::esi, 0x11223344);
    x86_ct_rva_end = ch.textSection()->buffer().size();
    a.mov(x::ecx, 0x22334455);
    x86_ct_len_end = ch.textSection()->buffer().size();
    a.mov(x::eax, 0x33445566);
    x86_ct_fnv_end = ch.textSection()->buffer().size();
    a.call(x86_span_chk_lbl);

    // Verify full reloc/table-free .rdata manifest once before string decryption.
    if (x86_rd_cnt > 0u && x86_rd_rva != 0u) {
        asmjit::Label rm_lp = a.newLabel(), rm_dw = a.newLabel(), rm_bc = a.newLabel();
        asmjit::Label rm_bl = a.newLabel(), rm_nx = a.newLabel(), rm_dn = a.newLabel();
        asmjit::Label rm_bad = a.newLabel(), rm_ok = a.newLabel();
        a.push(x::ebp);
        a.push(static_cast<int32_t>(x86_rd_cnt)); // [esp+8]
        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_rd_rva)));
        a.push(static_cast<int32_t>(seal_hash_basis_)); // meta [esp+4]
        a.push(static_cast<int32_t>(seal_hash_basis_)); // fnv  [esp+0]
        a.bind(rm_lp);
        a.cmp(x::dword_ptr(x::esp, 8), 0);
        a.je(rm_dn);
        a.mov(x::eax, x::dword_ptr(x::esi, 0));
        a.mov(x::ecx, x::dword_ptr(x::esi, 4));
        a.add(x::esi, 8);
        a.mov(x::edx, x::dword_ptr(x::esp, 4));
        a.xor_(x::edx, x::eax);
        a.imul(x::edx, x::edx, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::edx, seal_hash_rot_);
        a.xor_(x::edx, x::ecx);
        a.imul(x::edx, x::edx, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::edx, seal_hash_rot_);
        a.mov(x::dword_ptr(x::esp, 4), x::edx);
        a.mov(x::edi, x::dword_ptr(x::esp, 12));
        a.add(x::edi, x::eax);
        a.mov(x::eax, x::dword_ptr(x::esp, 0));
        x86_loop_t0_begin();
        a.bind(rm_dw);
        a.cmp(x::ecx, 4);
        a.jb(rm_bc);
        x86_emit_tf_trap(x::edi, 0x3FCu);
        a.xor_(x::eax, x::dword_ptr(x::edi));
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.add(x::edi, 4);
        a.sub(x::ecx, 4);
        a.jmp(rm_dw);
        a.bind(rm_bc);
        x86_loop_t0_end();
        a.test(x::ecx, x::ecx);
        a.jz(rm_nx);
        a.bind(rm_bl);
        a.movzx(x::edx, x::byte_ptr(x::edi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::edi);
        a.dec(x::ecx);
        a.jnz(rm_bl);
        a.bind(rm_nx);
        a.mov(x::dword_ptr(x::esp, 0), x::eax);
        a.dec(x::dword_ptr(x::esp, 8));
        a.jmp(rm_lp);
        a.bind(rm_dn);
        a.pop(x::eax); // fnv
        a.pop(x::edx); // meta
        a.add(x::esp, 4);
        a.pop(x::ebp);
        a.xor_(x::edx,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::edx, static_cast<int32_t>(x86_rd_meta ^ hdr.session_salt));
        a.jne(rm_bad);
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(x86_rd_fnv ^ hdr.session_salt));
        a.je(rm_ok);
        a.bind(rm_bad);
        a.ud2();
        a.bind(rm_ok);
    }

    // Verify and decrypt indirect trampoline slot table before exposing pointers.
    if (x86_tramp_rva != 0u && x86_tramp_cnt > 0u) {
        asmjit::Label xt_h = a.newLabel(), xt_ok = a.newLabel(), xt_d = a.newLabel();
        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_tramp_rva)));
        a.mov(x::ecx, static_cast<int32_t>(x86_tramp_cnt));
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        x86_loop_t0_begin();
        a.bind(xt_h);
        x86_emit_tf_trap(x::ecx, 0xFFu);
        a.xor_(x::eax, x::dword_ptr(x::esi));
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.add(x::esi, 4);
        a.dec(x::ecx);
        a.jnz(xt_h);
        x86_loop_t0_end();
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(x86_tramp_fnv ^ hdr.session_salt));
        a.je(xt_ok);
        a.ud2();
        a.bind(xt_ok);

        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_tramp_rva)));
        a.mov(x::ebx,
              x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, sealed_hdr_hash))));
        a.xor_(x::ebx,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.xor_(x::ebx, static_cast<int32_t>(x86_tramp_key_obf));
        a.xor_(x::edi, x::edi);
        a.bind(xt_d);
        a.imul(x::eax, x::edi, static_cast<int32_t>(x86_tramp_mul));
        a.xor_(x::eax, x::ebx);
        a.add(x::eax, static_cast<int32_t>(x86_tramp_add));
        a.rol(x::eax, 11);
        a.xor_(x::eax, x::dword_ptr(x::esi));
        a.add(x::eax, x::ebp);
        a.mov(x::dword_ptr(x::esi), x::eax);
        a.add(x::esi, 4);
        a.inc(x::edi);
        a.cmp(x::edi, static_cast<int32_t>(x86_tramp_cnt));
        a.jb(xt_d);
    }

    // Verify encrypted .ndata descriptor tables once before decryption/wiping.
    {
        const uint32_t tbl_chk_len =
            min<uint32_t>(x86_nd_limit - PE_NDATA_TABLES_OFFSET, max<uint32_t>(nd_off - PE_NDATA_TABLES_OFFSET, 64u));
        const uint32_t tbl_chk_fnv = x86_fnv1a_span(buf + ndata_rva + PE_NDATA_TABLES_OFFSET, tbl_chk_len,
                                                    seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        asmjit::Label tb_l = a.newLabel(), tb_ok = a.newLabel();
        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + PE_NDATA_TABLES_OFFSET)));
        a.mov(x::ecx, static_cast<int32_t>(tbl_chk_len));
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        a.bind(tb_l);
        a.movzx(x::edx, x::byte_ptr(x::esi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::esi);
        a.dec(x::ecx);
        a.jnz(tb_l);
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(tbl_chk_fnv ^ hdr.session_salt));
        a.je(tb_ok);
        a.ud2();
        a.bind(tb_ok);
    }

    // Verify pre-decrypt .rdata window(s) once before eager string decryption.
    for (uint32_t w = 0; w < hdr.win_count; ++w) {
        if (hdr.windows[w].flags != 4u)
            continue;
        asmjit::Label rdh_l = a.newLabel(), rdh_ok = a.newLabel();
        const int32_t woff = static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, windows) + w * 16u);
        a.mov(x::esi, x::dword_ptr(x::ebp, woff));
        a.add(x::esi, x::ebp);
        a.mov(x::ecx, x::dword_ptr(x::ebp, woff + 4));
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        a.bind(rdh_l);
        a.movzx(x::edx, x::byte_ptr(x::esi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::esi);
        a.dec(x::ecx);
        a.jnz(rdh_l);
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, x::dword_ptr(x::ebp, woff + 8));
        a.je(rdh_ok);
        a.ud2();
        a.bind(rdh_ok);
    }

    // Decrypt eager .rdata strings (all 5 cipher modes).
    if (str_cnt > 0) {
        asmjit::Label sloop = a.newLabel(), snext = a.newLabel();
        asmjit::Label m0 = a.newLabel(), m1 = a.newLabel(), m1_l = a.newLabel(), m1_r = a.newLabel();
        asmjit::Label m2 = a.newLabel(), m2_l = a.newLabel();
        asmjit::Label m3 = a.newLabel(), m3_l = a.newLabel();
        asmjit::Label m4 = a.newLabel(), m4_l = a.newLabel(), m4_r = a.newLabel();
        a.push(x::ebp); // save image_base at [esp]
        a.xor_(x::ebx, x::ebx);
        a.bind(sloop);
        a.mov(x::ebp, x::dword_ptr(x::esp));
        a.imul(x::eax, x::ebx, (int32_t)tbl_mul);
        a.xor_(x::eax, (int32_t)tbl_k1);
        a.mov(x::esi, x::ebx);
        a.shl(x::esi, 4);
        a.add(x::esi, x::ebp);
        a.add(x::esi, (int32_t)str_tbl_rva);
        a.mov(x::edi, x::dword_ptr(x::esi, 0));
        a.xor_(x::edi, x::eax);
        a.add(x::edi, x::ebp); // dst ptr in .rdata
        a.mov(x::edx, x::dword_ptr(x::esi, 4));
        a.xor_(x::edx, x::eax);
        a.mov(x::ecx, x::dword_ptr(x::esi, 8));
        a.xor_(x::ecx, x::eax);
        a.mov(x::esi, x::dword_ptr(x::esi, 12));
        a.xor_(x::esi, x::eax);
        // Save [k1, k0, mode, len, idx] on stack
        a.push(x::ebx);
        a.push(x::esi); // k1
        a.push(x::ecx); // k0
        a.mov(x::eax, x::edx);
        a.shr(x::eax, 24);
        a.and_(x::edx, 0x00FFFFFF);
        a.push(x::edx); // len
        // Stack: [len][k0][k1][idx][image_base]
        a.cmp(x::eax, 1);
        a.je(m1);
        a.cmp(x::eax, 2);
        a.je(m2);
        a.cmp(x::eax, 3);
        a.je(m3);
        a.cmp(x::eax, 4);
        a.je(m4);

        // Mode 0
        a.xor_(x::ebx, x::ebx);
        a.bind(m0);
        a.cmp(x::ebx, x::dword_ptr(x::esp, 0));
        a.jae(snext);
        a.imul(x::eax, x::ebx, (int32_t)0x9E3779B1u);
        a.add(x::eax, x::dword_ptr(x::esp, 4));
        a.xor_(x::eax, x::dword_ptr(x::esp, 8));
        a.rol(x::eax, lazy_str_rot_);
        a.imul(x::eax, x::eax, (int32_t)lazy_str_mul_);
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 16);
        a.xor_(x::eax, x::ecx);
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 8);
        a.xor_(x::eax, x::ecx);
        a.xor_(x::byte_ptr(x::edi, x::ebx), x::al);
        a.inc(x::ebx);
        a.jmp(m0);

        // Mode 1 (3-round XTEA)
        a.bind(m1);
        a.xor_(x::ebx, x::ebx);
        a.bind(m1_l);
        a.cmp(x::ebx, x::dword_ptr(x::esp, 0));
        a.jae(snext);
        a.imul(x::eax, x::ebx, (int32_t)0x85EBCA6Bu);
        a.xor_(x::eax, x::dword_ptr(x::esp, 4)); // v0
        a.imul(x::ecx, x::ebx, (int32_t)0xC2B2AE35u);
        a.add(x::ecx, x::dword_ptr(x::esp, 8)); // v1
        a.push(x::ebx);
        a.push(x::edi);
        a.mov(x::ebp, (int32_t)0x9E3779B9u); // sum
        a.mov(x::esi, 3);
        a.bind(m1_r);
        a.mov(x::edx, x::ecx);
        a.shl(x::edx, 4);
        a.mov(x::ebx, x::ecx);
        a.shr(x::ebx, 5);
        a.xor_(x::edx, x::ebx);
        a.add(x::edx, x::ecx);
        a.mov(x::ebx, x::ebp);
        a.add(x::ebx, x::dword_ptr(x::esp, 12)); // k0
        a.xor_(x::edx, x::ebx);
        a.add(x::eax, x::edx);
        a.add(x::ebp, (int32_t)0x9E3779B9u);
        a.mov(x::edx, x::eax);
        a.shl(x::edx, 4);
        a.mov(x::ebx, x::eax);
        a.shr(x::ebx, 5);
        a.xor_(x::edx, x::ebx);
        a.add(x::edx, x::eax);
        a.mov(x::ebx, x::ebp);
        a.add(x::ebx, x::dword_ptr(x::esp, 16)); // k1
        a.xor_(x::edx, x::ebx);
        a.add(x::ecx, x::edx);
        a.dec(x::esi);
        a.jnz(m1_r);
        a.pop(x::edi);
        a.pop(x::ebx);
        a.mov(x::edx, x::eax);
        a.shr(x::edx, 16);
        a.xor_(x::eax, x::ecx);
        a.xor_(x::eax, x::edx);
        a.xor_(x::byte_ptr(x::edi, x::ebx), x::al);
        a.inc(x::ebx);
        a.jmp(m1_l);

        // Mode 2 (affine)
        a.bind(m2);
        a.xor_(x::ebx, x::ebx);
        a.bind(m2_l);
        a.cmp(x::ebx, x::dword_ptr(x::esp, 0));
        a.jae(snext);
        a.imul(x::eax, x::ebx, (int32_t)0x27D4EB2Du);
        a.add(x::eax, x::dword_ptr(x::esp, 4));
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 16);
        a.xor_(x::ecx, x::eax);
        a.imul(x::eax, x::ebx, (int32_t)0x165667B1u);
        a.xor_(x::eax, x::dword_ptr(x::esp, 8));
        a.mov(x::edx, x::eax);
        a.shr(x::edx, 13);
        a.xor_(x::edx, x::eax);
        a.movzx(x::eax, x::byte_ptr(x::edi, x::ebx));
        a.imul(x::eax, x::eax, (int32_t)(uint32_t)lazy_aff_inv_);
        a.sub(x::al, x::cl);
        a.xor_(x::al, x::dl);
        a.mov(x::byte_ptr(x::edi, x::ebx), x::al);
        a.inc(x::ebx);
        a.jmp(m2_l);

        // Mode 3 (ARX feedback ratchet)
        a.bind(m3);
        a.mov(x::ebp, x::dword_ptr(x::esp, 8));
        a.rol(x::ebp, 13);
        a.xor_(x::ebp, x::dword_ptr(x::esp, 4));
        a.xor_(x::ebx, x::ebx);
        a.bind(m3_l);
        a.cmp(x::ebx, x::dword_ptr(x::esp, 0));
        a.jae(snext);
        a.mov(x::eax, x::ebp);
        a.add(x::eax, x::ebx);
        a.add(x::eax, (int32_t)0x85EBCA6Bu);
        a.rol(x::eax, 7);
        a.imul(x::eax, x::eax, (int32_t)0xC2B2AE35u);
        a.mov(x::ecx, x::eax);
        a.shr(x::ecx, 16);
        a.xor_(x::ecx, x::eax);
        a.mov(x::edx, x::ebp);
        a.shr(x::edx, 8);
        a.movzx(x::eax, x::byte_ptr(x::edi, x::ebx));
        a.push(x::eax);
        a.xor_(x::al, x::dl);
        a.sub(x::al, x::cl);
        a.mov(x::byte_ptr(x::edi, x::ebx), x::al);
        a.pop(x::eax);
        a.xor_(x::ebp, x::eax);
        a.rol(x::ebp, 5);
        a.add(x::ebp, x::dword_ptr(x::esp, 8));
        a.inc(x::ebx);
        a.jmp(m3_l);

        // Mode 4 (4-round ARX Feistel sponge)
        a.bind(m4);
        a.mov(x::ebp, x::dword_ptr(x::esp, 4));
        a.xor_(x::ebp, (int32_t)0xA5A55A5Au); // s0
        a.mov(x::esi, x::dword_ptr(x::esp, 8));
        a.add(x::esi, (int32_t)0x3C6EF372u); // s1
        a.xor_(x::ebx, x::ebx);
        a.bind(m4_l);
        a.cmp(x::ebx, x::dword_ptr(x::esp, 0));
        a.jae(snext);
        a.push(x::ebp);
        a.push(x::esi);
        a.push(x::ebx);
        a.push(x::edi);
        // t0 = ebp + j*0x9E3779B1, t1 = esi ^ j*0x85EBCA6B
        a.imul(x::edx, x::ebx, (int32_t)0x9E3779B1u);
        a.add(x::edx, x::ebp);
        a.imul(x::ebp, x::ebx, (int32_t)0x85EBCA6Bu);
        a.xor_(x::ebp, x::esi);
        a.mov(x::ecx, 4);
        a.bind(m4_r);
        a.mov(x::eax, x::ebp);
        a.rol(x::eax, 7);
        a.imul(x::eax, x::eax, (int32_t)0xC2B2AE35u);
        a.add(x::eax, x::ebp);
        a.xor_(x::edx, x::eax);
        a.xchg(x::edx, x::ebp);
        a.dec(x::ecx);
        a.jnz(m4_r);
        a.mov(x::eax, x::edx);
        a.shr(x::eax, 16);
        a.xor_(x::eax, x::edx);
        a.mov(x::ecx, x::ebp);
        a.shr(x::ecx, 8);
        a.xor_(x::eax, x::ecx);
        a.pop(x::edi);
        a.pop(x::ebx);
        a.movzx(x::ecx, x::byte_ptr(x::edi, x::ebx));
        a.push(x::ecx);
        a.imul(x::ecx, x::ecx, (int32_t)(uint32_t)lazy_aff_inv_);
        a.xor_(x::cl, x::al);
        a.mov(x::byte_ptr(x::edi, x::ebx), x::cl);
        a.pop(x::eax);
        a.pop(x::esi);
        a.pop(x::ebp);
        a.rol(x::ebp, 9);
        a.add(x::ebp, x::eax);
        a.imul(x::eax, x::ebp, (int32_t)0x27D4EB2Du);
        a.ror(x::esi, 7);
        a.xor_(x::esi, x::eax);
        a.inc(x::ebx);
        a.jmp(m4_l);

        a.bind(snext);
        a.add(x::esp, 12); // pop len, k0, k1
        a.pop(x::ebx);
        a.inc(x::ebx);
        a.cmp(x::ebx, str_cnt);
        a.jb(sloop);
        a.pop(x::ebp);
    }

    // Resolve hidden IAT entries via PEB export hash walk.
    if (iat_cnt > 0) {
        asmjit::Label iloop = a.newLabel(), iskip = a.newLabel();
        a.xor_(x::ebx, x::ebx);
        a.bind(iloop);
        a.imul(x::eax, x::ebx, (int32_t)tbl_mul);
        a.xor_(x::eax, (int32_t)tbl_k1);
        a.lea(x::esi, x::dword_ptr(x::ebp, x::ebx, 3, (int32_t)iat_tbl_rva));
        a.mov(x::edi, x::dword_ptr(x::esi, 0));
        a.xor_(x::edi, x::eax);
        a.mov(x::ecx, x::dword_ptr(x::esi, 4));
        a.xor_(x::ecx, x::eax);
        a.push(x::ebp);
        a.push(x::ebx);
        a.push(x::edi);
        a.call(resolver_lbl);
        a.pop(x::edi);
        a.pop(x::ebx);
        a.pop(x::ebp);
        a.test(x::eax, x::eax);
        a.jz(iskip);
        a.mov(x::dword_ptr(x::ebp, x::edi), x::eax);
        a.bind(iskip);
        a.inc(x::ebx);
        a.cmp(x::ebx, iat_cnt);
        a.jb(iloop);
    }

    // Erase string descriptor & hidden-IAT tables from .ndata post-init.
    if (str_cnt > 0 && str_tbl_rva != 0) {
        a.lea(x::edi, x::dword_ptr(x::ebp, (int32_t)str_tbl_rva));
        a.mov(x::ecx, (int32_t)(str_cnt * 16u));
        a.xor_(x::eax, x::eax);
        a.cld();
        a.rep().stosb();
    }
    if (iat_cnt > 0 && iat_tbl_rva != 0) {
        a.lea(x::edi, x::dword_ptr(x::ebp, (int32_t)iat_tbl_rva));
        a.mov(x::ecx, (int32_t)(iat_cnt * 8u));
        a.xor_(x::eax, x::eax);
        a.cld();
        a.rep().stosb();
    }

    // Restore PAGE_READONLY on originally read-only non-exec sections via ntdll!NtProtectVirtualMemory (stdcall).
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE && !ro_restore_ranges.empty()) {
        const uint32_t h_nt_prot =
            x86_fnv1a_cstr("NtProtectVirtualMemory", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        asmjit::Label skip_prot = a.newLabel();
        a.mov(x::ecx, (int32_t)h_nt_prot);
        a.push(x::ebp);
        a.call(nt_find_lbl);
        a.pop(x::ebp);
        a.test(x::eax, x::eax);
        a.jz(skip_prot);
        a.mov(x::esi, x::eax);
        a.sub(x::esp, 12); // [0]=base, [4]=size, [8]=old_prot
        for (const auto& rr : ro_restore_ranges) {
            a.lea(x::eax, x::dword_ptr(x::ebp, (int32_t)rr.first));
            a.mov(x::dword_ptr(x::esp, 0), x::eax);
            a.mov(x::dword_ptr(x::esp, 4), (int32_t)rr.second);
            a.lea(x::eax, x::dword_ptr(x::esp, 8));
            a.lea(x::ecx, x::dword_ptr(x::esp, 4));
            a.lea(x::edx, x::dword_ptr(x::esp, 0));
            a.push(x::eax); // OldAccessProtection
            a.push(2);      // PAGE_READONLY
            a.push(x::ecx); // NumberOfBytesToProtect
            a.push(x::edx); // BaseAddress
            a.push(-1);     // ProcessHandle
            a.call(x::esi);
        }
        a.add(x::esp, 12);
        a.bind(skip_prot);
    }

    // Arm tamper cookie only after all one-time init checks & decryption succeed.
    a.mov(x::eax, static_cast<int32_t>(cookie_ok_));
    a.xor_(x::eax,
           x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
    a.mov(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, tamper_cookie))),
          x::eax);
    a.mov(x::dword_ptr(x::ebp, (int32_t)(ndata_rva + PE_NDATA_INIT_FLAG_OFF)), 1);
    a.bind(init_skip);
    // Reject forged init_flag=1 with disarmed/corrupted cookie or non-zero strike count.
    {
        asmjit::Label ask_ok = a.newLabel(), ask_bad = a.newLabel();
        a.cmp(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + PE_NDATA_INIT_FLAG_OFF)), 1);
        a.jne(ask_bad);
        a.cmp(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + PE_NDATA_STRIKE_OFF)), 0);
        a.jne(ask_bad);
        a.mov(x::eax,
              x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, tamper_cookie))));
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(cookie_ok_));
        a.je(ask_ok);
        a.bind(ask_bad);
        a.ud2();
        a.bind(ask_ok);
    }

    // Self-integrity check over stub code emitted before this point.
    const size_t hash_end_off = ch.textSection()->buffer().size();
    asmjit::Label hash_l = a.newLabel(), hash_ok = a.newLabel();
    a.lea(x::esi, x::dword_ptr(x::ebp, (int32_t)stub_rva));
    a.mov(x::ecx, (int32_t)hash_end_off);
    a.mov(x::eax, (int32_t)seal_hash_basis_);
    x86_loop_t0_begin();
    a.bind(hash_l);
    x86_emit_tf_trap(x::ecx, 0x3FFu);
    a.movzx(x::edx, x::byte_ptr(x::esi));
    a.xor_(x::eax, x::edx);
    a.imul(x::eax, x::eax, (int32_t)seal_hash_prime_);
    a.rol(x::eax, seal_hash_rot_);
    a.inc(x::esi);
    a.dec(x::ecx);
    a.jnz(hash_l);
    x86_loop_t0_end();
    a.xor_(x::eax, x::dword_ptr(x::ebp, (int32_t)(ndata_seal_rva_ + offsetof(Ent8SealHeader, sealed_stub_fnv))));
    a.cmp(x::eax, (int32_t)seal_mask_mul_);
    a.je(hash_ok);
    a.ud2();
    a.bind(hash_ok);

    // Pin Ent8SealHeader stub metadata and .ndata descriptor tables.
    {
        asmjit::Label sm_ok = a.newLabel();
        a.cmp(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, stub_rva))),
              static_cast<int32_t>(stub_rva));
        a.jne(sm_ok);
        a.cmp(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, stub_len))),
              static_cast<int32_t>(hash_end_off));
        asmjit::Label sm_pass = a.newLabel();
        a.je(sm_pass);
        a.bind(sm_ok);
        a.ud2();
        a.bind(sm_pass);
    }

    // Build full reloc-free .text and .textx manifest so patching ANY trampoline or relocated code byte is caught on
    // x86.
    struct X86SpanEntry {
        uint32_t rva;
        uint32_t len;
    };

    vector<pair<uint32_t, uint32_t>> x86_all_relocs = x86_relocs;
    for (uint32_t nr : new_hl_rvas)
        x86_all_relocs.emplace_back(nr, nr + 4u);
    sort(x86_all_relocs.begin(), x86_all_relocs.end());

    vector<X86SpanEntry> x86_spans;
    auto x86_append_spans = [&](uint32_t start, uint32_t end) {
        uint32_t cur = start;
        while (cur < end && x86_spans.size() < 65536u) {
            auto it = upper_bound(x86_all_relocs.begin(), x86_all_relocs.end(), cur,
                                  [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
            if (it != x86_all_relocs.begin() && (it - 1)->second > cur) {
                cur = (it - 1)->second;
                continue;
            }
            const uint32_t seg_end = (it != x86_all_relocs.end() && it->first < end) ? it->first : end;
            if (seg_end > cur) {
                if (!x86_spans.empty() && x86_spans.back().rva + x86_spans.back().len == cur)
                    x86_spans.back().len += (seg_end - cur);
                else
                    x86_spans.push_back({cur, seg_end - cur});
            }
            cur = (seg_end < end) ? seg_end : end;
        }
    };
    if (auto* txt_s = pe->section(".text")) {
        const uint32_t ts = txt_s->VirtualAddress;
        const uint32_t te = min<uint32_t>(buf_sz, ts + txt_s->SizeOfRawData);
        x86_append_spans(ts, te);
    }
    if (sec_code && x86_code_off >= 32u) {
        const uint32_t cs = sec_code->VirtualAddress;
        const uint32_t ce = min<uint32_t>(buf_sz, cs + x86_code_off);
        x86_append_spans(cs, ce);
    }
    uint32_t x86_mf_rva = 0u, x86_mf_cnt = 0u, x86_mf_meta = seal_hash_basis_, x86_mf_fnv = seal_hash_basis_;
    if (!x86_spans.empty()) {
        const uint32_t m_off = (total_size_used + 15u) & ~15u;
        const uint32_t m_bytes = static_cast<uint32_t>(x86_spans.size() * sizeof(X86SpanEntry));
        if (m_off + m_bytes <= sec_code->SizeOfRawData &&
            static_cast<uint64_t>(sec_code->VirtualAddress) + m_off + m_bytes <= buf_sz) {
            x86_mf_rva = sec_code->VirtualAddress + m_off;
            x86_mf_cnt = static_cast<uint32_t>(x86_spans.size());
            memcpy(buf + x86_mf_rva, x86_spans.data(), m_bytes);
            total_size_used = m_off + m_bytes;
            for (const auto& sp : x86_spans) {
                x86_mix32(x86_mf_meta, sp.rva);
                x86_mix32(x86_mf_meta, sp.len);
                const uint8_t* p = buf + sp.rva;
                uint32_t rem = sp.len;
                while (rem >= 4u) {
                    uint32_t dw = 0;
                    memcpy(&dw, p, 4);
                    x86_mix32(x86_mf_fnv, dw);
                    p += 4;
                    rem -= 4u;
                }
                while (rem > 0u) {
                    x86_mix32(x86_mf_fnv, static_cast<uint32_t>(*p++));
                    --rem;
                }
            }
        }
    }

    // Verify full DOS header + immutable NT/OptionalHeader32 + section table digest against sealed_hdr_hash.
    if (x86_dos_lfanew >= 4u && x86_dos_lfanew < PE_HEADER_CAP && x86_dos_lfanew <= buf_sz) {
        asmjit::Label dh_l = a.newLabel(), dh_ok = a.newLabel();
        a.mov(x::esi, x::ebp);
        a.mov(x::ecx, static_cast<int32_t>(x86_dos_lfanew));
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        a.bind(dh_l);
        a.movzx(x::edx, x::byte_ptr(x::esi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::esi);
        a.dec(x::ecx);
        a.jnz(dh_l);
        if (x86_dos_lfanew + 0x78u <= buf_sz) {
            asmjit::Label nt_lp = a.newLabel(), nt_sk = a.newLabel(), nt_dn = a.newLabel();
            a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_dos_lfanew)));
            a.mov(x::ecx, 0x04);
            a.bind(nt_lp);
            a.cmp(x::ecx, 0x78);
            a.jae(nt_dn);
            a.cmp(x::ecx, 0x28);
            a.je(nt_sk);
            a.cmp(x::ecx, 0x34);
            a.je(nt_sk);
            a.cmp(x::ecx, 0x50);
            a.je(nt_sk);
            a.cmp(x::ecx, 0x58);
            a.je(nt_sk);
            a.xor_(x::eax, x::dword_ptr(x::esi, x::ecx));
            a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x::eax, seal_hash_rot_);
            a.bind(nt_sk);
            a.add(x::ecx, 4);
            a.jmp(nt_lp);
            a.bind(nt_dn);

            {
                asmjit::Label dd_lp = a.newLabel(), dd_z = a.newLabel(), dd_nx = a.newLabel();
                a.xor_(x::ecx, x::ecx);
                a.bind(dd_lp);
                a.cmp(x::ecx, IMAGE_DIRECTORY_ENTRY_SECURITY);
                a.je(dd_nx);
                a.xor_(x::edx, x::edx);
                a.xor_(x::edi, x::edi);
                a.cmp(x::ecx, x::dword_ptr(x::esi, 0x74));
                a.jae(dd_z);
                a.mov(x::edx, x::dword_ptr(x::esi, x::ecx, 3, 0x78));
                a.mov(x::edi, x::dword_ptr(x::esi, x::ecx, 3, 0x7C));
                a.bind(dd_z);
                a.xor_(x::eax, x::edx);
                a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
                a.rol(x::eax, seal_hash_rot_);
                a.xor_(x::eax, x::edi);
                a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
                a.rol(x::eax, seal_hash_rot_);
                a.bind(dd_nx);
                a.inc(x::ecx);
                a.cmp(x::ecx, 16);
                a.jb(dd_lp);
            }

            asmjit::Label s_lp = a.newLabel(), s_dn = a.newLabel();
            a.movzx(x::ecx, x::word_ptr(x::esi, 0x06)); // NumberOfSections
            a.cmp(x::ecx, 96);
            asmjit::Label nc_ok = a.newLabel();
            a.jbe(nc_ok);
            a.mov(x::ecx, 96);
            a.bind(nc_ok);
            a.movzx(x::edx, x::word_ptr(x::esi, 0x14)); // SizeOfOptionalHeader
            a.lea(x::esi, x::dword_ptr(x::esi, x::edx, 0, 0x18));
            a.bind(s_lp);
            a.test(x::ecx, x::ecx);
            a.jz(s_dn);
            for (int32_t foff : {0, 4}) {
                a.xor_(x::eax, x::dword_ptr(x::esi, foff));
                a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
                a.rol(x::eax, seal_hash_rot_);
            }
            {
                asmjit::Label s_sk = a.newLabel();
                a.cmp(x::ecx, 1);
                a.je(s_sk);
                for (int32_t foff : {8, 16}) {
                    a.xor_(x::eax, x::dword_ptr(x::esi, foff));
                    a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
                    a.rol(x::eax, seal_hash_rot_);
                }
                a.bind(s_sk);
            }
            for (int32_t foff : {12, 20, 24, 28, 32, 36}) {
                a.xor_(x::eax, x::dword_ptr(x::esi, foff));
                a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
                a.rol(x::eax, seal_hash_rot_);
            }
            a.add(x::esi, 40);
            a.dec(x::ecx);
            a.jmp(s_lp);
            a.bind(s_dn);
        }
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax,
              x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, sealed_hdr_hash))));
        a.je(dh_ok);
        a.ud2();
        a.bind(dh_ok);
    }

    // Verify full reloc-free .text span manifest (DWORD+tail digest).
    if (x86_mf_cnt > 0u && x86_mf_rva != 0u) {
        asmjit::Label m_lp = a.newLabel(), m_dw = a.newLabel(), m_bc = a.newLabel();
        asmjit::Label m_bl = a.newLabel(), m_nx = a.newLabel(), m_dn = a.newLabel(), m_ok = a.newLabel();
        asmjit::Label m_bad = a.newLabel();
        a.push(x::ebp);
        a.push(static_cast<int32_t>(x86_mf_cnt));       // [esp+8]
        a.push(static_cast<int32_t>(seal_hash_basis_)); // [esp+4] meta
        a.push(static_cast<int32_t>(seal_hash_basis_)); // [esp+0] data fnv
        a.lea(x::esi, x::dword_ptr(x::ebp, static_cast<int32_t>(x86_mf_rva)));
        a.bind(m_lp);
        a.cmp(x::dword_ptr(x::esp, 8), 0);
        a.je(m_dn);
        a.mov(x::eax, x::dword_ptr(x::esi, 0));
        a.mov(x::ecx, x::dword_ptr(x::esi, 4));
        a.add(x::esi, 8);
        a.mov(x::edx, x::dword_ptr(x::esp, 4));
        a.xor_(x::edx, x::eax);
        a.imul(x::edx, x::edx, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::edx, seal_hash_rot_);
        a.xor_(x::edx, x::ecx);
        a.imul(x::edx, x::edx, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::edx, seal_hash_rot_);
        a.mov(x::dword_ptr(x::esp, 4), x::edx);
        a.mov(x::edi, x::dword_ptr(x::esp, 12)); // img_base
        a.add(x::edi, x::eax);
        a.mov(x::eax, x::dword_ptr(x::esp, 0)); // data fnv
        x86_loop_t0_begin();
        a.bind(m_dw);
        a.cmp(x::ecx, 4);
        a.jb(m_bc);
        x86_emit_tf_trap(x::edi, 0x3FCu);
        a.xor_(x::eax, x::dword_ptr(x::edi));
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.add(x::edi, 4);
        a.sub(x::ecx, 4);
        a.jmp(m_dw);
        a.bind(m_bc);
        x86_loop_t0_end();
        a.test(x::ecx, x::ecx);
        a.jz(m_nx);
        a.bind(m_bl);
        a.movzx(x::edx, x::byte_ptr(x::edi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::edi);
        a.dec(x::ecx);
        a.jnz(m_bl);
        a.bind(m_nx);
        a.mov(x::dword_ptr(x::esp, 0), x::eax);
        a.dec(x::dword_ptr(x::esp, 8));
        a.jmp(m_lp);
        a.bind(m_dn);
        a.pop(x::eax); // data fnv
        a.pop(x::edx); // meta
        a.add(x::esp, 4);
        a.pop(x::ebp);
        a.xor_(x::edx,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::edx, static_cast<int32_t>(x86_mf_meta ^ hdr.session_salt));
        a.jne(m_bad);
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, static_cast<int32_t>(x86_mf_fnv ^ hdr.session_salt));
        a.je(m_ok);
        a.bind(m_bad);
        a.ud2();
        a.bind(m_ok);
    }

    // Fold sealed .text windows + DOS hash into win_mix (accumulated into [esp-4] via esi -> edi).
    uint32_t x86_win_mix = x86_dos_hash ^ seal_hash_basis_;
    for (uint32_t w = 0; w < hdr.win_count; ++w) {
        if (hdr.windows[w].flags == 4u)
            continue;
        const uint32_t wfnv = x86_fnv1a_span(buf + hdr.windows[w].rva, hdr.windows[w].len, seal_hash_basis_,
                                             seal_hash_prime_, seal_hash_rot_);
        x86_win_mix ^= wfnv;
        x86_win_mix = _rotl(x86_win_mix * seal_hash_prime_, seal_hash_rot_);
    }

    // Verify sealed x86 .text windows always (pre-decrypt .rdata checked below only when init_flag==0).
    a.push(x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, sealed_hdr_hash))));
    a.pop(x::edi);
    a.xor_(x::edi,
           x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
    a.xor_(x::edi, static_cast<int32_t>(seal_hash_basis_));
    for (uint32_t w = 0; w < hdr.win_count; ++w) {
        if (hdr.windows[w].flags == 4u)
            continue;
        asmjit::Label wh_l = a.newLabel(), wh_ok = a.newLabel();
        const int32_t woff = static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, windows) + w * 16u);
        a.mov(x::esi, x::dword_ptr(x::ebp, woff));
        a.add(x::esi, x::ebp);
        a.mov(x::ecx, x::dword_ptr(x::ebp, woff + 4));
        a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
        x86_loop_t0_begin();
        a.bind(wh_l);
        x86_emit_tf_trap(x::ecx, 0x3FFu);
        a.movzx(x::edx, x::byte_ptr(x::esi));
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::esi);
        a.dec(x::ecx);
        a.jnz(wh_l);
        x86_loop_t0_end();
        a.xor_(x::edi, x::eax);
        a.imul(x::edi, x::edi, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::edi, seal_hash_rot_);
        a.xor_(x::eax,
               x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
        a.cmp(x::eax, x::dword_ptr(x::ebp, woff + 8));
        a.je(wh_ok);
        a.ud2();
        a.bind(wh_ok);
    }

    const uint32_t x86_vm_enc_mul = ent8_rand32() | 1u;
    const uint32_t x86_vm_enc_add = ent8_rand32() | 1u;
    const uint32_t x86_vm_ks_mul = (ent8_rand32() | 1u) | 0x01000001u;
    const uint32_t x86_vm_ks_add = ent8_rand32() | 1u;
    const uint32_t x86_vm_alloc_sz = (x86_vm_code_sz + 0xFFFu) & ~0xFFFu;
    const uint32_t x86_h_nt_alloc =
        x86_fnv1a_cstr("NtAllocateVirtualMemory", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    const uint32_t x86_h_nt_prot_vm =
        x86_fnv1a_cstr("NtProtectVirtualMemory", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    const uint32_t x86_h_nt_free =
        x86_fnv1a_cstr("NtFreeVirtualMemory", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);

    // Invoke 32-bit table-driven OEP VM engine in .textx.
    {
        a.push(x::ebp); // save image_base

        // Re-hash stub[0..hash_end_off) into esi (without disturbing edi=win_mix, ebp=image_base).
        asmjit::Label sh2_l = a.newLabel();
        a.lea(x::ebx, x::dword_ptr(x::ebp, static_cast<int32_t>(stub_rva)));
        a.mov(x::ecx, static_cast<int32_t>(hash_end_off));
        a.mov(x::esi, static_cast<int32_t>(seal_hash_basis_));
        a.bind(sh2_l);
        a.movzx(x::edx, x::byte_ptr(x::ebx));
        a.xor_(x::esi, x::edx);
        a.imul(x::esi, x::esi, static_cast<int32_t>(seal_hash_prime_));
        a.rol(x::esi, seal_hash_rot_);
        a.inc(x::ebx);
        a.dec(x::ecx);
        a.jnz(sh2_l);

        // Compute branchless anti-debug bad_delta -> [esp-4] via push.
        a.xor_(x::eax, x::eax);
        if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
            asmjit::x86::Mem peb_m = x::dword_ptr(0x30);
            peb_m.setSegment(x::fs);
            a.mov(x::ecx, peb_m);
            a.movzx(x::edx, x::byte_ptr(x::ecx, 2));
            a.or_(x::eax, x::edx);
            a.mov(x::edx, x::dword_ptr(x::ecx, 0x68));
            a.and_(x::edx, 0x70);
            a.or_(x::eax, x::edx);
        }
        a.push(x::eax); // bad_delta temporarily at [esp]

        // Unmask x86_code_rva via non-invertible 3-round ARX PRF(win_mix, tail_fnv, key_sh0).
        a.mov(x::eax, x::edi);
        a.xor_(x::eax, static_cast<int32_t>(x86_oep_vm.code_mix_k0));
        a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + x86_oep_slots.key_offs[0])));
        a.mov(x::ecx, x::edi);
        a.rol(x::ecx, x86_oep_vm.code_mix_rot);
        a.add(x::ecx, static_cast<int32_t>(x86_oep_vm.code_mix_k1));
        for (int r = 0; r < 3; ++r) {
            a.xor_(x::eax, x::ecx);
            a.imul(x::eax, x::eax, static_cast<int32_t>(x86_oep_vm.sp_mul));
            a.rol(x::eax, x86_oep_vm.sp_rot);
            a.add(x::eax, static_cast<int32_t>(x86_oep_vm.code_mix_k2));
            a.add(x::ecx, x::eax);
            a.imul(x::ecx, x::ecx, static_cast<int32_t>(x86_oep_vm.ks_mul));
            a.ror(x::ecx, x86_oep_vm.ks_rot);
            a.xor_(x::ecx, x::esi);
        }
        a.rol(x::ecx, 13);
        a.xor_(x::eax, x::ecx);
        a.xor_(x::eax, static_cast<int32_t>(x86_oep_vm.ptr_mask));
        a.xor_(x::eax, x::dword_ptr(x::ebp, static_cast<int32_t>(ndata_rva + x86_oep_slots.vm_code_off)));
        a.add(x::eax, x::ebp); // eax = vm_code VA

        if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
            asmjit::Label x86_vm_bad = a.newLabel(), x86_dec_lp = a.newLabel(), vmh32_l = a.newLabel();
            a.pop(x::edx); // bad_delta
            a.pop(x::ebp); // image_base
            a.sub(x::esp, 0x38);
            a.mov(x::dword_ptr(x::esp, 0x18), x::edi); // win_mix
            a.mov(x::dword_ptr(x::esp, 0x1C), x::esi); // tail_fnv
            a.mov(x::dword_ptr(x::esp, 0x20), x::edx); // bad_delta
            a.mov(x::dword_ptr(x::esp, 0x24), x::ebp); // image_base
            a.mov(x::dword_ptr(x::esp, 0x28), x::eax); // vm_enc_src

            auto x86_resolve_to = [&](uint32_t h_val, int32_t off) {
                a.mov(x::ecx, static_cast<int32_t>(h_val));
                a.call(nt_find_lbl);
                a.test(x::eax, x::eax);
                a.jz(x86_vm_bad);
                a.mov(x::dword_ptr(x::esp, off), x::eax);
            };
            x86_resolve_to(x86_h_nt_alloc, 0x0C);
            x86_resolve_to(x86_h_nt_prot_vm, 0x10);
            x86_resolve_to(x86_h_nt_free, 0x14);

            // Allocate PAGE_READWRITE region for OepVm.
            a.mov(x::dword_ptr(x::esp, 0x00), 0);
            a.mov(x::dword_ptr(x::esp, 0x04), static_cast<int32_t>(x86_vm_alloc_sz));
            a.lea(x::ecx, x::dword_ptr(x::esp, 0x04));
            a.lea(x::edx, x::dword_ptr(x::esp, 0x00));
            a.push(0x04);   // PAGE_READWRITE
            a.push(0x3000); // MEM_COMMIT | MEM_RESERVE
            a.push(x::ecx); // &RegionSize
            a.push(0);      // ZeroBits
            a.push(x::edx); // &BaseAddress
            a.push(-1);     // NtCurrentProcess
            a.call(x::dword_ptr(x::esp, 0x0C + 24));
            a.test(x::eax, x::eax);
            a.jnz(x86_vm_bad);

            // Decrypt OepVm into newly allocated RW buffer.
            a.mov(x::edi, x::dword_ptr(x::esp, 0x00));
            a.mov(x::esi, x::dword_ptr(x::esp, 0x28));
            a.mov(x::ebp, x::dword_ptr(x::esp, 0x24));
            a.mov(x::ebx, x::dword_ptr(x::esp, 0x18));
            a.xor_(x::ebx, x::dword_ptr(x::esp, 0x1C));
            a.imul(x::ebx, x::ebx, static_cast<int32_t>(x86_vm_enc_mul));
            a.xor_(x::ebx, x::dword_ptr(
                               x::ebp, static_cast<int32_t>(ndata_seal_rva_ + offsetof(Ent8SealHeader, session_salt))));
            a.xor_(x::ebx, static_cast<int32_t>(x86_vm_enc_add));
            a.xor_(x::edx, x::edx);
            a.bind(x86_dec_lp);
            a.imul(x::ebx, x::ebx, static_cast<int32_t>(x86_vm_ks_mul));
            a.add(x::ebx, static_cast<int32_t>(x86_vm_ks_add));
            a.rol(x::ebx, 7);
            a.mov(x::al, x::byte_ptr(x::esi, x::edx));
            a.xor_(x::al, x::bl);
            a.mov(x::byte_ptr(x::edi, x::edx), x::al);
            a.inc(x::edx);
            a.cmp(x::edx, static_cast<int32_t>(x86_vm_code_sz));
            a.jb(x86_dec_lp);

            // Hash decrypted VM engine code [0..x86_vm_code_sz) into [esp+0x2C].
            a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
            a.xor_(x::edx, x::edx);
            a.bind(vmh32_l);
            a.movzx(x::ecx, x::byte_ptr(x::edi, x::edx));
            a.xor_(x::eax, x::ecx);
            a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x::eax, seal_hash_rot_);
            a.inc(x::edx);
            a.cmp(x::edx, static_cast<int32_t>(x86_vm_code_sz));
            a.jb(vmh32_l);
            a.mov(x::dword_ptr(x::esp, 0x2C), x::eax);

            // Flip RW -> RX (zero RWX).
            a.mov(x::ebx, x::dword_ptr(x::esp, 0x00));
            a.mov(x::dword_ptr(x::esp, 0x04), static_cast<int32_t>(x86_vm_alloc_sz));
            a.lea(x::eax, x::dword_ptr(x::esp, 0x08));
            a.lea(x::ecx, x::dword_ptr(x::esp, 0x04));
            a.lea(x::edx, x::dword_ptr(x::esp, 0x00));
            a.push(x::eax);
            a.push(0x20); // PAGE_EXECUTE_READ
            a.push(x::ecx);
            a.push(x::edx);
            a.push(-1);
            a.call(x::dword_ptr(x::esp, 0x10 + 20));
            a.test(x::eax, x::eax);
            a.jnz(x86_vm_bad);

            // Compute ephemeral return blinding mask -> [esp+0x30].
            a.mov(x::eax, x::dword_ptr(x::esp, 0x18));
            a.xor_(x::eax, x::dword_ptr(x::esp, 0x1C));
            a.xor_(x::eax, static_cast<int32_t>(x86_oep_vm.ret_blind_k0));
            a.imul(x::eax, x::eax, static_cast<int32_t>(x86_oep_vm.sp_mul));
            a.rol(x::eax, x86_oep_vm.ret_blind_rot);
            a.mov(x::ecx, x::dword_ptr(x::esp, 0x2C));
            a.add(x::ecx, static_cast<int32_t>(x86_oep_vm.ret_blind_k1));
            a.xor_(x::eax, x::ecx);
            a.mov(x::dword_ptr(x::esp, 0x30), x::eax);

            // Invoke decrypted OepVm via cdecl.
            a.push(static_cast<int32_t>(ndata_rva));
            a.push(x::dword_ptr(x::esp, 0x20 + 4));
            a.push(x86_is_dll ? 0 : 2);
            a.push(x::dword_ptr(x::esp, 0x2C + 12));
            a.push(x::dword_ptr(x::esp, 0x1C + 16));
            a.push(x::dword_ptr(x::esp, 0x18 + 20));
            a.push(x::dword_ptr(x::esp, 0x24 + 24));
            a.call(x::ebx);
            a.add(x::esp, 28);
            a.mov(x::dword_ptr(x::esp, 0x34), x::eax);

            // Flip RX -> RW, wipe decrypted buffer, and release.
            a.mov(x::dword_ptr(x::esp, 0x00), x::ebx);
            a.mov(x::dword_ptr(x::esp, 0x04), static_cast<int32_t>(x86_vm_alloc_sz));
            a.lea(x::eax, x::dword_ptr(x::esp, 0x08));
            a.lea(x::ecx, x::dword_ptr(x::esp, 0x04));
            a.lea(x::edx, x::dword_ptr(x::esp, 0x00));
            a.push(x::eax);
            a.push(0x04); // PAGE_READWRITE
            a.push(x::ecx);
            a.push(x::edx);
            a.push(-1);
            a.call(x::dword_ptr(x::esp, 0x10 + 20));
            a.cld();
            a.mov(x::edi, x::ebx);
            a.mov(x::ecx, static_cast<int32_t>(x86_vm_code_sz));
            a.xor_(x::eax, x::eax);
            a.rep().stosb();
            a.mov(x::dword_ptr(x::esp, 0x00), x::ebx);
            a.mov(x::dword_ptr(x::esp, 0x08), 0);
            a.lea(x::ecx, x::dword_ptr(x::esp, 0x08));
            a.lea(x::edx, x::dword_ptr(x::esp, 0x00));
            a.push(0x8000); // MEM_RELEASE
            a.push(x::ecx);
            a.push(x::edx);
            a.push(-1);
            a.call(x::dword_ptr(x::esp, 0x14 + 16));

            a.mov(x::eax, x::dword_ptr(x::esp, 0x34));
            a.mov(x::edx, x::dword_ptr(x::esp, 0x30));
            a.mov(x::ebp, x::dword_ptr(x::esp, 0x24));
            a.add(x::esp, 0x38);
            asmjit::Label x86_vm_ok = a.newLabel();
            a.jmp(x86_vm_ok);
            a.bind(x86_vm_bad);
            a.ud2();
            a.bind(x86_vm_ok);
        } else {
            a.push(x::eax); // save vm_code VA at [esp], bad_delta at [esp+4], img_base at [esp+8]

            // Hash entire VM engine code [0..x86_vm_code_sz) into ebx.
            asmjit::Label vmh32_l = a.newLabel();
            a.mov(x::ebx, x::eax);
            a.mov(x::ecx, static_cast<int32_t>(x86_vm_code_sz));
            a.mov(x::eax, static_cast<int32_t>(seal_hash_basis_));
            a.bind(vmh32_l);
            a.movzx(x::edx, x::byte_ptr(x::ebx));
            a.xor_(x::eax, x::edx);
            a.imul(x::eax, x::eax, static_cast<int32_t>(seal_hash_prime_));
            a.rol(x::eax, seal_hash_rot_);
            a.inc(x::ebx);
            a.dec(x::ecx);
            a.jnz(vmh32_l);

            a.mov(x::ebx, x::eax);
            a.pop(x::ecx);
            a.pop(x::edx);

            a.mov(x::eax, x::edi);
            a.xor_(x::eax, x::esi);
            a.xor_(x::eax, static_cast<int32_t>(x86_oep_vm.ret_blind_k0));
            a.imul(x::eax, x::eax, static_cast<int32_t>(x86_oep_vm.sp_mul));
            a.rol(x::eax, x86_oep_vm.ret_blind_rot);
            a.push(x::ecx);
            a.mov(x::ecx, x::ebx);
            a.add(x::ecx, static_cast<int32_t>(x86_oep_vm.ret_blind_k1));
            a.xor_(x::eax, x::ecx);
            a.pop(x::ecx);
            a.push(x::eax);

            a.push(static_cast<int32_t>(ndata_rva));
            a.push(x::edx);
            a.push(x86_is_dll ? 0 : 2);
            a.push(x::ebx);
            a.push(x::esi);
            a.push(x::edi);
            a.push(x::ebp);
            a.call(x::ecx);
            a.add(x::esp, 28);
            a.pop(x::edx);
            a.pop(x::ebp);
        }
        asmjit::Label vm32_ok = a.newLabel();
        a.cmp(x::eax, x::edx);
        a.jne(vm32_ok);
        a.ud2();
        a.bind(vm32_ok);
        a.xor_(x::eax, x::edx);
        a.xor_(x::edx, x::edx);
        a.add(x::eax, x::ebp);
        if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
            asmjit::Label x86_t_ok = a.newLabel();
            a.cmp(x::byte_ptr(x::eax), static_cast<int8_t>(0xCC));
            a.jne(x86_t_ok);
            a.ud2();
            a.bind(x86_t_ok);
        }
        a.mov(x::dword_ptr(x::esp, 36), x::eax);
        a.popad();
        a.popfd();
        a.ret();
    }
    const uint32_t x86_xfer_end_off = static_cast<uint32_t>(ch.textSection()->buffer().size());

    // Shared x86-32 PEB export resolver: ecx = keyed API hash; edx = 1 (ntdll only) or 0 (k32/kbase/ntdll).
    auto emit_x86_resolver = [&](asmjit::Label lbl, bool ntdll_only) {
        a.bind(lbl);
        a.push(x::ebx);
        a.push(x::esi);
        a.push(x::edi);
        a.push(x::ebp);
        a.push(x::ecx); // target api hash at [esp]
        asmjit::x86::Mem peb_m = x::dword_ptr(0x30);
        peb_m.setSegment(x::fs);
        a.mov(x::eax, peb_m);
        a.mov(x::eax, x::dword_ptr(x::eax, 0x0C)); // PEB.Ldr
        a.lea(x::edi, x::dword_ptr(x::eax, 0x14)); // &InMemoryOrderModuleList head
        a.mov(x::ebx, x::dword_ptr(x::edi));       // Flink
        a.push(x::edi);                            // head at [esp], hash at [esp+4]

        const uint32_t h_nt = x86_fnv1a_cstr("ntdll.dll", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        const uint32_t h_k32 = x86_fnv1a_cstr("kernel32.dll", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
        const uint32_t h_kb = x86_fnv1a_cstr("kernelbase.dll", seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);

        asmjit::Label m_loop = a.newLabel(), m_next = a.newLabel(), m_ok = a.newLabel(), m_nf = a.newLabel();
        asmjit::Label nm_l = a.newLabel(), nm_d = a.newLabel();
        asmjit::Label ex_l = a.newLabel(), ex_hl = a.newLabel(), ex_hd = a.newLabel(), ex_ok = a.newLabel();
        asmjit::Label ex_next_pop = a.newLabel();

        a.bind(m_loop);
        a.cmp(x::ebx, x::dword_ptr(x::esp));
        a.je(m_nf);
        a.mov(x::esi, x::dword_ptr(x::ebx, 0x28)); // BaseDllName.Buffer
        a.movzx(x::ecx, x::word_ptr(x::ebx, 0x24));
        a.test(x::esi, x::esi);
        a.jz(m_next);
        a.shr(x::ecx, 1);
        a.test(x::ecx, x::ecx);
        a.jz(m_next);
        a.mov(x::eax, (int32_t)seal_hash_basis_);
        a.bind(nm_l);
        a.movzx(x::edx, x::word_ptr(x::esi));
        a.cmp(x::edx, 'A');
        asmjit::Label no_lc = a.newLabel();
        a.jb(no_lc);
        a.cmp(x::edx, 'Z');
        a.ja(no_lc);
        a.add(x::edx, 32);
        a.bind(no_lc);
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, (int32_t)seal_hash_prime_);
        a.rol(x::eax, seal_hash_rot_);
        a.add(x::esi, 2);
        a.dec(x::ecx);
        a.jnz(nm_l);
        a.bind(nm_d);
        a.cmp(x::eax, (int32_t)h_nt);
        a.je(m_ok);
        if (!ntdll_only) {
            a.cmp(x::eax, (int32_t)h_k32);
            a.je(m_ok);
            a.cmp(x::eax, (int32_t)h_kb);
            a.je(m_ok);
        }
        a.jmp(m_next);

        a.bind(m_ok);
        a.mov(x::ebp, x::dword_ptr(x::ebx, 0x10)); // DllBase
        a.test(x::ebp, x::ebp);
        a.jz(m_next);
        a.mov(x::edx, x::dword_ptr(x::ebp, 0x3C)); // e_lfanew
        a.add(x::edx, x::ebp);                     // IMAGE_NT_HEADERS32
        a.mov(x::eax, x::dword_ptr(x::edx, 0x78)); // ExportDir RVA
        a.mov(x::ecx, x::dword_ptr(x::edx, 0x7C)); // ExportDir Size
        a.test(x::eax, x::eax);
        a.jz(m_next);
        a.push(x::ecx); // [esp]=exp_sz, [esp+4]=exp_rva, [esp+8]=head, [esp+12]=target_hash
        a.push(x::eax);
        a.add(x::eax, x::ebp);
        a.mov(x::esi, x::eax);                     // IMAGE_EXPORT_DIRECTORY
        a.mov(x::ecx, x::dword_ptr(x::esi, 0x18)); // NumberOfNames
        a.bind(ex_l);
        a.test(x::ecx, x::ecx);
        a.jz(ex_next_pop);
        a.dec(x::ecx);
        a.push(x::ecx);
        a.mov(x::edi, x::dword_ptr(x::esi, 0x20)); // AddressOfNames
        a.add(x::edi, x::ebp);
        a.mov(x::edi, x::dword_ptr(x::edi, x::ecx, 2));
        a.add(x::edi, x::ebp);
        a.mov(x::eax, (int32_t)seal_hash_basis_);
        a.bind(ex_hl);
        a.movzx(x::edx, x::byte_ptr(x::edi));
        a.test(x::edx, x::edx);
        a.jz(ex_hd);
        a.xor_(x::eax, x::edx);
        a.imul(x::eax, x::eax, (int32_t)seal_hash_prime_);
        a.rol(x::eax, seal_hash_rot_);
        a.inc(x::edi);
        a.jmp(ex_hl);
        a.bind(ex_hd);
        a.pop(x::ecx);
        a.cmp(x::eax, x::dword_ptr(x::esp, 12));
        a.jne(ex_l);
        a.mov(x::edi, x::dword_ptr(x::esi, 0x24)); // AddressOfNameOrdinals
        a.add(x::edi, x::ebp);
        a.movzx(x::ecx, x::word_ptr(x::edi, x::ecx, 1));
        a.mov(x::edi, x::dword_ptr(x::esi, 0x1C)); // AddressOfFunctions
        a.add(x::edi, x::ebp);
        a.mov(x::eax, x::dword_ptr(x::edi, x::ecx, 2));
        // Skip forwarder string RVAs inside [exp_rva, exp_rva + exp_sz)
        a.mov(x::edx, x::dword_ptr(x::esp, 0));
        a.mov(x::edi, x::dword_ptr(x::esp, 4));
        a.add(x::edi, x::edx);
        a.cmp(x::eax, x::edx);
        a.jb(ex_ok);
        a.cmp(x::eax, x::edi);
        a.jb(ex_next_pop);
        a.bind(ex_ok);
        a.add(x::esp, 16); // exp_rva, exp_sz, head, target_hash
        a.add(x::eax, x::ebp);
        a.pop(x::ebp);
        a.pop(x::edi);
        a.pop(x::esi);
        a.pop(x::ebx);
        a.ret();

        a.bind(ex_next_pop);
        a.add(x::esp, 8);
        a.bind(m_next);
        a.mov(x::ebx, x::dword_ptr(x::ebx));
        a.jmp(m_loop);

        a.bind(m_nf);
        a.add(x::esp, 8); // head, target_hash
        a.pop(x::ebp);
        a.pop(x::edi);
        a.pop(x::esi);
        a.pop(x::ebx);
        a.xor_(x::eax, x::eax);
        a.ret();
    };

    emit_x86_resolver(nt_find_lbl, true);
    emit_x86_resolver(resolver_lbl, false);

    const auto& sb = ch.textSection()->buffer();
    if ((uint64_t)x86_stub_off + sb.size() > 8192u || (uint64_t)stub_rva + sb.size() > buf_sz)
        throw runtime_error("x86: entry stub exceeded 8192 bytes");
    memcpy(buf + stub_rva, sb.data(), sb.size());
    {
        const uint32_t stub_end = x86_stub_off + static_cast<uint32_t>(sb.size());
        const uint32_t sg_rva = sec_stub->VirtualAddress + stub_end;
        const uint32_t sg_len = (stub_end < 8192u) ? (8192u - stub_end) : 0u;
        const uint32_t sg_fnv =
            (sg_len > 0u) ? (x86_fnv1a_span(buf + sg_rva, sg_len, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_) ^
                             hdr.session_salt)
                          : 0u;
        if (x86_sg_rva_end >= 4 && x86_sg_rva_end <= sb.size())
            memcpy(buf + stub_rva + x86_sg_rva_end - 4, &sg_rva, 4);
        if (x86_sg_len_end >= 4 && x86_sg_len_end <= sb.size())
            memcpy(buf + stub_rva + x86_sg_len_end - 4, &sg_len, 4);
        if (x86_sg_fnv_end >= 4 && x86_sg_fnv_end <= sb.size())
            memcpy(buf + stub_rva + x86_sg_fnv_end - 4, &sg_fnv, 4);

        const uint32_t sec_align = max<uint32_t>(pe->section_alignment(), 1u);
        const uint32_t trimmed_code = (total_size_used + sec_align - 1u) & ~(sec_align - 1u);
        const uint32_t ct_rva = sec_code->VirtualAddress + total_size_used;
        const uint32_t ct_len = (trimmed_code > total_size_used && trimmed_code <= sec_code->SizeOfRawData &&
                                 static_cast<uint64_t>(sec_code->VirtualAddress) + trimmed_code <= buf_sz)
                                    ? (trimmed_code - total_size_used)
                                    : 0u;
        const uint32_t ct_fnv =
            (ct_len > 0u) ? (x86_fnv1a_span(buf + ct_rva, ct_len, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_) ^
                             hdr.session_salt)
                          : 0u;
        if (x86_ct_rva_end >= 4 && x86_ct_rva_end <= sb.size())
            memcpy(buf + stub_rva + x86_ct_rva_end - 4, &ct_rva, 4);
        if (x86_ct_len_end >= 4 && x86_ct_len_end <= sb.size())
            memcpy(buf + stub_rva + x86_ct_len_end - 4, &ct_len, 4);
        if (x86_ct_fnv_end >= 4 && x86_ct_fnv_end <= sb.size())
            memcpy(buf + stub_rva + x86_ct_fnv_end - 4, &ct_fnv, 4);
    }

    // Patch stub epilogue/transfer tail & target prologue integrity checks into x86 OepVm before hashing it.
    const uint32_t x86_epi_len = (x86_xfer_end_off > hash_end_off) ? (x86_xfer_end_off - (uint32_t)hash_end_off) : 0u;
    const uint32_t x86_epi_rva = stub_rva + (uint32_t)hash_end_off;
    const uint32_t x86_epi_fnv =
        (x86_epi_len > 0u) ? x86_oep_vm.hash_span_vm(buf + stub_rva + hash_end_off, x86_epi_len) : 0u;
    uint32_t x86_prolog_len = 0u, x86_prolog_fnv = 0u;
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE && (uint64_t)orig_ep + 8u <= buf_sz) {
        bool hits_r = false;
        for (const auto& rr : x86_all_relocs) {
            if (rr.first < orig_ep + 8u && rr.second > orig_ep) {
                hits_r = true;
                break;
            }
        }
        if (!hits_r) {
            x86_prolog_len = 8u;
            x86_prolog_fnv = x86_oep_vm.hash_span_vm(buf + orig_ep, x86_prolog_len);
        }
    }
    ent8::oep::Plan::patch_integrity_checks(x86_oep_eng, x86_epi_rva, x86_epi_len, x86_epi_fnv, x86_prolog_len,
                                            x86_prolog_fnv);
    ent8::oep::Plan::patch_decoy_fnv(x86_oep_eng, x86_oep_vm.hash_decoy_ndata(buf + ndata_rva, x86_oep_slots, true));

    hdr.stub_rva = stub_rva;
    hdr.stub_len = (uint32_t)hash_end_off;
    const uint32_t real_hash =
        x86_fnv1a_span(buf + stub_rva, hash_end_off, seal_hash_basis_, seal_hash_prime_, seal_hash_rot_);
    const uint32_t real_vm_hash = x86_fnv1a_span(x86_oep_eng.code.data(), x86_oep_eng.code.size(), seal_hash_basis_,
                                                 seal_hash_prime_, seal_hash_rot_);
    if (pe->subsystem() != IMAGE_SUBSYSTEM_NATIVE) {
        uint32_t ek = ((x86_win_mix ^ real_hash) * x86_vm_enc_mul) ^ hdr.session_salt ^ x86_vm_enc_add;
        vector<uint8_t> enc_vm = x86_oep_eng.code;
        for (size_t i = 0; i < enc_vm.size(); ++i) {
            ek = _rotl(ek * x86_vm_ks_mul + x86_vm_ks_add, 7);
            enc_vm[i] ^= static_cast<uint8_t>(ek);
        }
        memcpy(buf + x86_code_rva, enc_vm.data(), enc_vm.size());
    } else {
        memcpy(buf + x86_code_rva, x86_oep_eng.code.data(), x86_oep_eng.code.size());
    }
    uint32_t x86_state[8]{};
    x86_oep_vm.derive_state(x86_win_mix, real_hash, real_vm_hash, x86_key_shares, 0u, x86_state);
    const auto x86_htab = x86_oep_vm.emit_encrypted_htab(x86_oep_eng.raw_handler_offs, x86_state);
    const auto x86_sbox = x86_oep_vm.emit_encrypted_sbox(x86_state);
    const auto x86_bc = x86_oep_vm.emit_bytecode(x86_state);
    if (x86_htab.size() != x86_vm_htab_sz || x86_sbox.size() != x86_vm_sbox_sz || x86_bc.size() != x86_bc_sz)
        throw runtime_error("x86: OEP VM blob size mismatch");
    memcpy(buf + x86_htab_rva, x86_htab.data(), x86_htab.size());
    memcpy(buf + x86_sbox_rva, x86_sbox.data(), x86_sbox.size());
    memcpy(buf + x86_bc_rva, x86_bc.data(), x86_bc.size());

    const uint32_t x86_masked_code =
        x86_code_rva ^ x86_oep_vm.compute_code_mask(x86_win_mix, real_hash, x86_key_shares[0]);
    const uint32_t x86_masked_htab = x86_htab_rva ^ x86_oep_vm.ptr_mask ^ x86_state[2];
    const uint32_t x86_masked_sbox = x86_sbox_rva ^ x86_oep_vm.ptr_mask ^ x86_state[3];
    const uint32_t x86_masked_bc = x86_bc_rva ^ x86_oep_vm.ptr_mask ^ x86_state[4];
    const uint32_t x86_masked_cnt = x86_oep_vm.bytecode_count() ^ x86_oep_vm.ptr_mask ^ x86_state[5];
    memcpy(buf + ndata_rva + x86_oep_slots.vm_code_off, &x86_masked_code, 4);
    memcpy(buf + ndata_rva + x86_oep_slots.vm_htab_off, &x86_masked_htab, 4);
    memcpy(buf + ndata_rva + x86_oep_slots.vm_sbox_off, &x86_masked_sbox, 4);
    memcpy(buf + ndata_rva + x86_oep_slots.vm_bc_off, &x86_masked_bc, 4);
    memcpy(buf + ndata_rva + x86_oep_slots.vm_bc_cnt_off, &x86_masked_cnt, 4);

    const auto [x86_acc_sh, x86_aux_sh] = x86_oep_vm.encode_target(orig_ep, x86_state, 0u);
    uint32_t x86_check = 0u;
    if (!x86_oep_vm.run_ref(x86_bc, x86_sbox, x86_acc_sh, x86_aux_sh, x86_state, 0u, x86_check) || x86_check != orig_ep)
        throw runtime_error("x86: OEP VM reference check failed");
    for (size_t i = 0; i < 4; ++i) {
        memcpy(buf + ndata_rva + x86_oep_slots.ep_acc_offs[i], &x86_acc_sh[i], 4);
        memcpy(buf + ndata_rva + x86_oep_slots.ep_aux_offs[i], &x86_aux_sh[i], 4);
    }
    hdr.sealed_stub_fnv = real_hash ^ seal_mask_mul_;
    hdr.tamper_cookie = (cookie_ok_ ^ kPreInitCookiePoison) ^ hdr.session_salt;
    memcpy(buf + ndata_seal_rva_, &hdr, sizeof(hdr));

    pe->set_entry_rva(stub_rva);
    last_enc_strings = str_cnt;
    last_hidden_imports = iat_cnt;
    summary_.fns_total = static_cast<uint32_t>(functions.size());
    summary_.fns_protected = stat_fns;
    summary_.fns_virtualized = stat_vm;
    summary_.fns_skipped = (functions.size() > stat_fns) ? static_cast<uint32_t>(functions.size() - stat_fns) : 0u;
    summary_.loops_obfuscated = stat_loop_obf;
    summary_.loop_hoisted = stat_loop_hoist;
    summary_.enc_strings = str_cnt;
    summary_.lazy_strings = 0u;
    summary_.ephemeral_strings = 0u;
    summary_.hidden_imports = iat_cnt;
    summary_.seal_windows = hdr.win_count;
    summary_.cfg_cleared = (pe && !pe->has_cfg());
    dbg_log("[dbg] x86 summary: fns=%u vm=%u mut=%u opaque=%u desync=%u loops=%u hoist=%u hl_moved=%u enc_str=%u "
            "hidden_iat=%u stub=%zu\n",
            stat_fns, stat_vm, stat_mut, stat_op, stat_desync, stat_loop_obf, stat_loop_hoist, moved_hl_count, str_cnt,
            iat_cnt, sb.size());
}
