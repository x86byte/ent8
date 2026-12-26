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
#include "ent8/Support/Ent8Macros.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <tuple>
#ifdef _WIN32
#include <intrin.h>
#endif
#include <unordered_map>
#include <unordered_set>
#include <vector>
#ifdef _WIN32
#include <Windows.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#endif

using namespace std;

namespace {

    struct LazyStrDesc {
        uint32_t m_rva;
        uint32_t m_len_mode;
        uint32_t m_key0;
        uint32_t m_key1;
        uint32_t slot_off;
        uint32_t state;
    };

    static_assert(sizeof(LazyStrDesc) == 24u, "LazyStrDesc layout must match emitted helper");

    static string to_lower_ascii(const char* s) {
        string out;
        if (!s)
            return out;
        while (*s) {
            out.push_back((char)tolower((unsigned char)*s));
            ++s;
        }
        return out;
    }

    static bool is_unwind_eh_skip_sym(const string& n) {
        static const char* const kPrefixes[] = {
            "panic_unwind::",
            "panic_abort::",
            "gimli::",
            "addr2line::",
            "rustc_demangle::",
            "rust_eh_personality",
            "rust_begin_unwind",
            "__rust_start_panic",
            "__rust_drop_panic",
            "__rust_foreign_exception",
            "_ZN12panic_unwind",
            "_ZN11panic_abort",
            "_ZN5gimli",
            "_ZN9addr2line",
            "_ZN14rustc_demangle",
            "__C_specific_handler",
            "__CxxFrameHandler",
            "__GSHandlerCheck",
            "_CxxThrowException",
            "_Unwind_",
            "RtlVirtualUnwind",
            "RtlUnwindEx",
        };
        for (const char* p : kPrefixes) {
            if (n.find(p) != string::npos)
                return true;
        }
        return false;
    }

    static bool is_lazy_printable_ascii(uint8_t c) {
        return (c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t';
    }

    static int classify_lazy_str_priority(const uint8_t* buf, uint32_t rva, uint32_t blen) {
        const char* p = reinterpret_cast<const char*>(buf + rva);
        if (blen >= 7u && memcmp(p, "/rustc/", 7u) == 0)
            return 1;
        if (blen >= 8u && memcmp(p, "library\\", 8u) == 0)
            return 1;
        for (uint32_t k = 0; k + 6u <= blen; ++k) {
            if (memcmp(p + k, ".rs", 3u) == 0 || memcmp(p + k, "cargo\\", 6u) == 0)
                return 1;
        }
        return 0;
    }

    // Strict parser for rustc format_args v2 packed template bytecode in .rdata.
    // Returns exact template length including the trailing 0x00 terminator, or 0 on unrecognized opcodes.
    static uint32_t match_rust_fmt_template(const uint8_t* buf, uint32_t srva, uint32_t limit) {
        if (srva + 6u > limit)
            return 0u;
        const uint8_t l0 = buf[srva];
        if (l0 < 5u || l0 > 120u || srva + 1u + l0 >= limit)
            return 0u;
        if (l0 >= 3u && memcmp(buf + srva + 1u, ".?A", 3u) == 0)
            return 0u;
        int alpha = 0;
        for (uint32_t k = 0; k < l0; ++k) {
            const uint8_t c = buf[srva + 1u + k];
            if (!is_lazy_printable_ascii(c))
                return 0u;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                ++alpha;
        }
        if (alpha < 3 || buf[srva + 1u + l0] < 0xC0u)
            return 0u;

        uint32_t pos = srva;
        while (pos < limit && (pos - srva) < 256u) {
            const uint8_t tag = buf[pos++];
            if (tag == 0u) {
                const uint32_t tlen = pos - srva;
                return (tlen >= 8u && tlen <= 256u) ? tlen : 0u;
            }
            if (tag < 0x80u) {
                if (pos + tag > limit)
                    return 0u;
                for (uint32_t k = 0; k < tag; ++k) {
                    if (!is_lazy_printable_ascii(buf[pos + k]))
                        return 0u;
                }
                pos += tag;
            } else if (tag >= 0xC0u && tag <= 0xDFu && (tag & 0x0Cu) == 0u) {
                const uint32_t extra = ((tag & 1u) ? 4u : 0u) + ((tag & 2u) ? 2u : 0u) + ((tag & 0x10u) ? 1u : 0u);
                if (pos + extra > limit)
                    return 0u;
                pos += extra;
            } else {
                return 0u;
            }
        }
        return 0u;
    }

    static bool is_ephemeral_safe_api(const string& lower_name) {
        static const char* const kSafeApis[] = {
            "puts",
            "fputs",
            "fputws",
            "wputs",
            "_putws",
            "strlen",
            "wcslen",
            "memcmp",
            "outputdebugstringa",
            "outputdebugstringw",
            "loadlibrarya",
            "loadlibraryw",
            "getmodulehandlea",
            "getmodulehandlew",
            "lstrlena",
            "lstrlenw",
            "printf",
            "wprintf",
            "fprintf",
            "sprintf",
            "swprintf",
            "snprintf",
            "_snprintf",
            "vprintf",
            "vsnprintf",
            "_vsnprintf",
            "_vfprintf_l",
            "_vprintf_l",
            "__stdio_common_vfprintf",
            "__stdio_common_vswprintf",
            "__stdio_common_vsprintf",
            "__stdio_common_vfwprintf",
            "__stdio_common_vsnprintf_s",
            "strcmp",
            "strncmp",
            "_stricmp",
            "stricmp",
            "wcscmp",
            "wcsncmp",
            "_wcsicmp",
            "lstrcmpa",
            "lstrcmpw",
            "lstrcmpia",
            "lstrcmpiw",
            "messageboxa",
            "messageboxw",
            "createfilea",
            "createfilew",
            "getprocaddress",
            "regopenkeyexa",
            "regopenkeyexw",
            "deletefilea",
            "deletefilew",
            "getfileattributesa",
            "getfileattributesw",
            "setconsoletitlea",
            "setconsoletitlew",
            "getenv",
            "atoi",
            "atof",
            "strtol",
            "strtoul",
        };
        for (const char* api : kSafeApis) {
            if (lower_name == api)
                return true;
        }
        return false;
    }

    static int gpr64_idx(ZydisRegister r) {
        switch (r) {
        case ZYDIS_REGISTER_RAX:
        case ZYDIS_REGISTER_EAX:
        case ZYDIS_REGISTER_AX:
        case ZYDIS_REGISTER_AL:
        case ZYDIS_REGISTER_AH:
            return 0;
        case ZYDIS_REGISTER_RCX:
        case ZYDIS_REGISTER_ECX:
        case ZYDIS_REGISTER_CX:
        case ZYDIS_REGISTER_CL:
        case ZYDIS_REGISTER_CH:
            return 1;
        case ZYDIS_REGISTER_RDX:
        case ZYDIS_REGISTER_EDX:
        case ZYDIS_REGISTER_DX:
        case ZYDIS_REGISTER_DL:
        case ZYDIS_REGISTER_DH:
            return 2;
        case ZYDIS_REGISTER_RBX:
        case ZYDIS_REGISTER_EBX:
        case ZYDIS_REGISTER_BX:
        case ZYDIS_REGISTER_BL:
        case ZYDIS_REGISTER_BH:
            return 3;
        case ZYDIS_REGISTER_RSP:
        case ZYDIS_REGISTER_ESP:
        case ZYDIS_REGISTER_SP:
        case ZYDIS_REGISTER_SPL:
            return 4;
        case ZYDIS_REGISTER_RBP:
        case ZYDIS_REGISTER_EBP:
        case ZYDIS_REGISTER_BP:
        case ZYDIS_REGISTER_BPL:
            return 5;
        case ZYDIS_REGISTER_RSI:
        case ZYDIS_REGISTER_ESI:
        case ZYDIS_REGISTER_SI:
        case ZYDIS_REGISTER_SIL:
            return 6;
        case ZYDIS_REGISTER_RDI:
        case ZYDIS_REGISTER_EDI:
        case ZYDIS_REGISTER_DI:
        case ZYDIS_REGISTER_DIL:
            return 7;
        case ZYDIS_REGISTER_R8:
        case ZYDIS_REGISTER_R8D:
        case ZYDIS_REGISTER_R8W:
        case ZYDIS_REGISTER_R8B:
            return 8;
        case ZYDIS_REGISTER_R9:
        case ZYDIS_REGISTER_R9D:
        case ZYDIS_REGISTER_R9W:
        case ZYDIS_REGISTER_R9B:
            return 9;
        case ZYDIS_REGISTER_R10:
        case ZYDIS_REGISTER_R10D:
        case ZYDIS_REGISTER_R10W:
        case ZYDIS_REGISTER_R10B:
            return 10;
        case ZYDIS_REGISTER_R11:
        case ZYDIS_REGISTER_R11D:
        case ZYDIS_REGISTER_R11W:
        case ZYDIS_REGISTER_R11B:
            return 11;
        case ZYDIS_REGISTER_R12:
        case ZYDIS_REGISTER_R12D:
        case ZYDIS_REGISTER_R12W:
        case ZYDIS_REGISTER_R12B:
            return 12;
        case ZYDIS_REGISTER_R13:
        case ZYDIS_REGISTER_R13D:
        case ZYDIS_REGISTER_R13W:
        case ZYDIS_REGISTER_R13B:
            return 13;
        case ZYDIS_REGISTER_R14:
        case ZYDIS_REGISTER_R14D:
        case ZYDIS_REGISTER_R14W:
        case ZYDIS_REGISTER_R14B:
            return 14;
        case ZYDIS_REGISTER_R15:
        case ZYDIS_REGISTER_R15D:
        case ZYDIS_REGISTER_R15W:
        case ZYDIS_REGISTER_R15B:
            return 15;
        default:
            return -1;
        }
    }

    static int arg_reg_idx_from_zydis(ZydisRegister r) {
        if (r == ZYDIS_REGISTER_RCX)
            return 0;
        if (r == ZYDIS_REGISTER_RDX)
            return 1;
        if (r == ZYDIS_REGISTER_R8)
            return 2;
        if (r == ZYDIS_REGISTER_R9)
            return 3;
        return -1;
    }

    static int arg_gpr_idx(uint8_t arg_idx) {
        static const int kMap[4] = {1, 2, 8, 9};
        return kMap[arg_idx & 3u];
    }

    static ZydisRegister arg_zydis_reg(uint8_t arg_idx) {
        static const ZydisRegister kMap[4] = {ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_R8,
                                              ZYDIS_REGISTER_R9};
        return kMap[arg_idx & 3u];
    }

    static asmjit::x86::Gp arg_asmjit_reg(uint8_t arg_idx) {
        static const asmjit::x86::Gp kMap[4] = {asmjit::x86::rcx, asmjit::x86::rdx, asmjit::x86::r8, asmjit::x86::r9};
        return kMap[arg_idx & 3u];
    }

    static bool insn_touches_arg_reg(const Ent8Engine::DecodedInsn* z, uint8_t arg_idx) {
        if (!z)
            return true;
        const int want = arg_gpr_idx(arg_idx);
        for (uint8_t i = 0; i < z->info.operand_count; ++i) {
            const auto& op = z->operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && gpr64_idx(op.reg.value) == want)
                return true;
            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                (gpr64_idx(op.mem.base) == want || gpr64_idx(op.mem.index) == want))
                return true;
        }
        return false;
    }

    static bool insn_writes_stack_arg_slot(const Ent8Engine::DecodedInsn* z) {
        if (!z)
            return true;
        for (uint8_t i = 0; i < z->info.operand_count; ++i) {
            const auto& op = z->operands[i];
            if (op.type != ZYDIS_OPERAND_TYPE_MEMORY)
                continue;
            if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) == 0)
                continue;
            if (op.mem.base == ZYDIS_REGISTER_RSP) {
                if (op.mem.index != ZYDIS_REGISTER_NONE || op.mem.disp.value >= 0x20)
                    return true;
            }
        }
        return false;
    }

    // Conservative static escape analysis for direct CALL rel32 targets: returns true only when
    // the argument pointer never escapes to heap/globals/return-value/unknown-callees (depth <= 2)
    // and the callee never reads caller stack arguments at [rsp + >=0x28].
    static bool is_callee_arg_non_escaping(const uint8_t* buf, uint32_t txt_start, uint32_t txt_end,
                                           const unordered_map<uint32_t, string>& iat_name_map, uint32_t root_rva,
                                           uint8_t arg_idx, int depth, int& budget) {
        if (depth > 2 || root_rva < txt_start || root_rva >= txt_end || budget <= 0)
            return false;
        constexpr uint32_t kCallerSavedMask =
            (1u << 0) | (1u << 1) | (1u << 2) | (1u << 8) | (1u << 9) | (1u << 10) | (1u << 11);
        constexpr uint32_t kArgRegsMask = (1u << 1) | (1u << 2) | (1u << 8) | (1u << 9);

        struct State {
            uint32_t rva;
            uint32_t taint;
            uint8_t shadow; // bits 0..3 correspond to [entry_rsp + 0x08, 0x10, 0x18, 0x20]
            int32_t sp_delta;
        };

        auto shadow_bit_for = [](int64_t rel_entry_rsp) -> int {
            if (rel_entry_rsp == 0x08)
                return 0;
            if (rel_entry_rsp == 0x10)
                return 1;
            if (rel_entry_rsp == 0x18)
                return 2;
            if (rel_entry_rsp == 0x20)
                return 3;
            return -1;
        };

        vector<State> work;
        work.push_back({root_rva, 1u << arg_gpr_idx(arg_idx), 0u, 0});
        unordered_map<uint64_t, int32_t> seen_sp;
        while (!work.empty()) {
            State st = work.back();
            work.pop_back();
            if (--budget <= 0)
                return false;
            if (st.rva < txt_start || st.rva >= txt_end)
                return false;
            const uint64_t key = ((uint64_t)st.rva << 20) | ((uint64_t)(st.taint & 0xFFFFu) << 4) | (st.shadow & 0xFu);
            auto sit = seen_sp.find(key);
            if (sit != seen_sp.end()) {
                if (sit->second != st.sp_delta)
                    return false;
                continue;
            }
            seen_sp[key] = st.sp_delta;

            Ent8Engine::DecodedInsn d{};
            if (!Ent8Engine::fast_decode(buf + st.rva, txt_end - st.rva, (uint64_t)buf + st.rva, d) ||
                d.info.length == 0)
                return false;

            const auto mn = d.info.mnemonic;
            const uint32_t next_rva = st.rva + d.info.length;

            // Reject reads of caller stack arguments ([entry_rsp + >=0x28]), RBP-based stack arg reads,
            // and any RSP aliasing (e.g. mov rbp, rsp; lea rbp, [rsp+...]).
            for (uint8_t oi = 0; oi < d.info.operand_count; ++oi) {
                const auto& op = d.operands[oi];
                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RSP) {
                    const int64_t rel = (int64_t)op.mem.disp.value - (int64_t)st.sp_delta;
                    if (rel >= 0x28 ||
                        (op.mem.index != ZYDIS_REGISTER_NONE && (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ)))
                        return false;
                }
                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RBP &&
                    op.mem.disp.value >= 0x30) {
                    return false;
                }
                if (mn != ZYDIS_MNEMONIC_PUSH && mn != ZYDIS_MNEMONIC_POP && mn != ZYDIS_MNEMONIC_CALL &&
                    mn != ZYDIS_MNEMONIC_RET && mn != ZYDIS_MNEMONIC_SUB && mn != ZYDIS_MNEMONIC_ADD) {
                    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && op.reg.value == ZYDIS_REGISTER_RSP &&
                        (op.actions & (ZYDIS_OPERAND_ACTION_MASK_READ | ZYDIS_OPERAND_ACTION_MASK_WRITE)) != 0)
                        return false;
                    if (mn == ZYDIS_MNEMONIC_LEA && op.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                        (op.mem.base == ZYDIS_REGISTER_RSP || op.mem.index == ZYDIS_REGISTER_RSP))
                        return false;
                }
            }

            // Reject smuggling a tainted GPR into SIMD/vector/x87 state or memory via string ops.
            if (st.taint != 0u) {
                if (mn == ZYDIS_MNEMONIC_STOSB || mn == ZYDIS_MNEMONIC_STOSW || mn == ZYDIS_MNEMONIC_STOSD ||
                    mn == ZYDIS_MNEMONIC_STOSQ || mn == ZYDIS_MNEMONIC_MOVSB || mn == ZYDIS_MNEMONIC_MOVSW ||
                    mn == ZYDIS_MNEMONIC_MOVSD || mn == ZYDIS_MNEMONIC_MOVSQ) {
                    if (st.taint & ((1u << 0) | (1u << 6) | (1u << 7)))
                        return false;
                }
                bool has_tainted_op = false;
                bool has_non_gpr_op = false;
                for (uint8_t oi = 0; oi < d.info.operand_count; ++oi) {
                    const auto& op = d.operands[oi];
                    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        const int g = gpr64_idx(op.reg.value);
                        if (g >= 0 && (st.taint & (1u << g)) != 0u)
                            has_tainted_op = true;
                        else if (g < 0 && op.reg.value != ZYDIS_REGISTER_RFLAGS && op.reg.value != ZYDIS_REGISTER_RIP &&
                                 op.reg.value != ZYDIS_REGISTER_EFLAGS)
                            has_non_gpr_op = true;
                    }
                }
                if (has_tainted_op && has_non_gpr_op)
                    return false;
            }

            if (mn == ZYDIS_MNEMONIC_RET || mn == ZYDIS_MNEMONIC_IRET || mn == ZYDIS_MNEMONIC_IRETD ||
                mn == ZYDIS_MNEMONIC_IRETQ) {
                if ((st.taint & 1u) != 0u) // returning tainted pointer in RAX
                    return false;
                continue;
            }
            if (mn == ZYDIS_MNEMONIC_INT || mn == ZYDIS_MNEMONIC_INT3 || mn == ZYDIS_MNEMONIC_SYSCALL ||
                mn == ZYDIS_MNEMONIC_SYSENTER) {
                if (st.taint != 0u || st.shadow != 0u)
                    return false;
                continue;
            }
            if (mn == ZYDIS_MNEMONIC_PUSH) {
                if (d.info.operand_count >= 1 && d.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    int g = gpr64_idx(d.operands[0].reg.value);
                    if (g >= 0 && (st.taint & (1u << g)) != 0u)
                        return false;
                }
                work.push_back({next_rva, st.taint, st.shadow, st.sp_delta + 8});
                continue;
            }
            if (mn == ZYDIS_MNEMONIC_POP) {
                if (d.info.operand_count >= 1 && d.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    int g = gpr64_idx(d.operands[0].reg.value);
                    if (g >= 0)
                        st.taint &= ~(1u << g);
                }
                work.push_back({next_rva, st.taint, st.shadow, st.sp_delta - 8});
                continue;
            }
            if (mn == ZYDIS_MNEMONIC_CALL) {
                const uint32_t arg_taint = st.taint & kArgRegsMask;
                if (d.info.operand_count >= 1 && d.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                    d.operands[0].imm.is_relative) {
                    const int64_t tgt64 = (int64_t)next_rva + d.operands[0].imm.value.s;
                    if (tgt64 < (int64_t)txt_start || tgt64 >= (int64_t)txt_end)
                        return false;
                    if (arg_taint != 0u) {
                        for (uint8_t ai = 0; ai < 4u; ++ai) {
                            if ((arg_taint & (1u << arg_gpr_idx(ai))) != 0u) {
                                if (!is_callee_arg_non_escaping(buf, txt_start, txt_end, iat_name_map, (uint32_t)tgt64,
                                                                ai, depth + 1, budget))
                                    return false;
                            }
                        }
                    }
                    work.push_back({next_rva, st.taint & ~kCallerSavedMask, st.shadow, st.sp_delta});
                    continue;
                }
                if (d.info.operand_count >= 1 && d.operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                    d.operands[0].mem.base == ZYDIS_REGISTER_RIP) {
                    const int64_t iat64 = (int64_t)next_rva + d.operands[0].mem.disp.value;
                    if (arg_taint != 0u && (iat64 <= 0 || !iat_name_map.count((uint32_t)iat64)))
                        return false;
                    work.push_back({next_rva, st.taint & ~kCallerSavedMask, st.shadow, st.sp_delta});
                    continue;
                }
                if (st.taint != 0u || st.shadow != 0u)
                    return false;
                work.push_back({next_rva, st.taint & ~kCallerSavedMask, st.shadow, st.sp_delta});
                continue;
            }
            if (mn == ZYDIS_MNEMONIC_JMP) {
                if (d.info.operand_count >= 1 && d.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                    d.operands[0].imm.is_relative) {
                    const int64_t tgt64 = (int64_t)next_rva + d.operands[0].imm.value.s;
                    if (tgt64 < (int64_t)txt_start || tgt64 >= (int64_t)txt_end)
                        return false;
                    work.push_back({(uint32_t)tgt64, st.taint, st.shadow, st.sp_delta});
                    continue;
                }
                if (d.info.operand_count >= 1 && d.operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                    d.operands[0].mem.base == ZYDIS_REGISTER_RIP) {
                    const int64_t iat64 = (int64_t)next_rva + d.operands[0].mem.disp.value;
                    if ((st.taint & kArgRegsMask) != 0u && (iat64 <= 0 || !iat_name_map.count((uint32_t)iat64)))
                        return false;
                    continue;
                }
                if (st.taint != 0u || st.shadow != 0u)
                    return false;
                continue;
            }
            if (d.info.meta.category == ZYDIS_CATEGORY_COND_BR) {
                if (d.info.operand_count >= 1 && d.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                    d.operands[0].imm.is_relative) {
                    const int64_t tgt64 = (int64_t)next_rva + d.operands[0].imm.value.s;
                    if (tgt64 >= (int64_t)txt_start && tgt64 < (int64_t)txt_end)
                        work.push_back({(uint32_t)tgt64, st.taint, st.shadow, st.sp_delta});
                    else
                        return false;
                }
                work.push_back({next_rva, st.taint, st.shadow, st.sp_delta});
                continue;
            }

            // Track frame size adjustments on RSP; reject non-immediate RSP mutations.
            if (mn == ZYDIS_MNEMONIC_SUB || mn == ZYDIS_MNEMONIC_ADD) {
                if (d.info.operand_count >= 2 && d.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    d.operands[0].reg.value == ZYDIS_REGISTER_RSP) {
                    if (d.operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
                        return false;
                    const int64_t imm = d.operands[1].imm.value.s;
                    const int32_t ns =
                        (mn == ZYDIS_MNEMONIC_SUB) ? (int32_t)(st.sp_delta + imm) : (int32_t)(st.sp_delta - imm);
                    if (ns < -0x10000 || ns > 0x10000)
                        return false;
                    work.push_back({next_rva, st.taint, st.shadow, ns});
                    continue;
                }
                if (d.info.operand_count >= 2 && d.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    d.operands[1].reg.value == ZYDIS_REGISTER_RSP)
                    return false;
            }

            // Update taint for MOV, LEA, ADD/SUB imm, and conservative stores.
            uint32_t nt = st.taint;
            uint8_t nsh = st.shadow;
            if (mn == ZYDIS_MNEMONIC_MOV && d.info.operand_count >= 2) {
                const auto& dst = d.operands[0];
                const auto& src = d.operands[1];
                if (dst.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const int dg = gpr64_idx(dst.reg.value);
                    if (dg >= 0) {
                        nt &= ~(1u << dg);
                        if (src.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                            const int sg = gpr64_idx(src.reg.value);
                            if (sg >= 0 && (st.taint & (1u << sg)) != 0u)
                                nt |= (1u << dg);
                        } else if (src.type == ZYDIS_OPERAND_TYPE_MEMORY && src.mem.base == ZYDIS_REGISTER_RSP &&
                                   src.mem.index == ZYDIS_REGISTER_NONE) {
                            const int sb = shadow_bit_for((int64_t)src.mem.disp.value - (int64_t)st.sp_delta);
                            if (sb >= 0 && (st.shadow & (1u << sb)) != 0u)
                                nt |= (1u << dg);
                        }
                    }
                } else if (dst.type == ZYDIS_OPERAND_TYPE_MEMORY && src.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const int sg = gpr64_idx(src.reg.value);
                    const bool src_tainted = (sg >= 0) && ((st.taint & (1u << sg)) != 0u);
                    if (dst.mem.base == ZYDIS_REGISTER_RSP && dst.mem.index == ZYDIS_REGISTER_NONE) {
                        const int sb = shadow_bit_for((int64_t)dst.mem.disp.value - (int64_t)st.sp_delta);
                        if (sb >= 0) {
                            if (src_tainted)
                                nsh |= (uint8_t)(1u << sb);
                            else
                                nsh &= (uint8_t)~(1u << sb);
                        } else if (src_tainted) {
                            return false;
                        }
                    } else if (src_tainted) {
                        return false;
                    }
                }
            } else if (mn == ZYDIS_MNEMONIC_LEA && d.info.operand_count >= 2 &&
                       d.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       d.operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                const int dg = gpr64_idx(d.operands[0].reg.value);
                if (dg >= 0) {
                    const int bg = gpr64_idx(d.operands[1].mem.base);
                    const int ig = gpr64_idx(d.operands[1].mem.index);
                    const bool t = ((bg >= 0) && ((st.taint & (1u << bg)) != 0u)) ||
                                   ((ig >= 0) && ((st.taint & (1u << ig)) != 0u));
                    if (t)
                        nt |= (1u << dg);
                    else
                        nt &= ~(1u << dg);
                }
            } else if ((mn == ZYDIS_MNEMONIC_ADD || mn == ZYDIS_MNEMONIC_SUB) && d.info.operand_count >= 2 &&
                       d.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                       d.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                // Pointer arithmetic preserves taint.
            } else if (mn >= ZYDIS_MNEMONIC_CMOVB && mn <= ZYDIS_MNEMONIC_CMOVZ && d.info.operand_count >= 2 &&
                       d.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                const int dg = gpr64_idx(d.operands[0].reg.value);
                if (dg >= 0) {
                    if (d.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        const int sg = gpr64_idx(d.operands[1].reg.value);
                        if (sg >= 0 && (st.taint & (1u << sg)) != 0u)
                            nt |= (1u << dg);
                    } else if (d.operands[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                               d.operands[1].mem.base == ZYDIS_REGISTER_RSP &&
                               d.operands[1].mem.index == ZYDIS_REGISTER_NONE) {
                        const int sb = shadow_bit_for((int64_t)d.operands[1].mem.disp.value - (int64_t)st.sp_delta);
                        if (sb >= 0 && (st.shadow & (1u << sb)) != 0u)
                            nt |= (1u << dg);
                    }
                }
            } else if (mn == ZYDIS_MNEMONIC_XCHG && d.info.operand_count >= 2) {
                if (d.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    d.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const int g0 = gpr64_idx(d.operands[0].reg.value);
                    const int g1 = gpr64_idx(d.operands[1].reg.value);
                    if (g0 >= 0 && g1 >= 0) {
                        const bool t0 = (st.taint & (1u << g0)) != 0u;
                        const bool t1 = (st.taint & (1u << g1)) != 0u;
                        nt &= ~((1u << g0) | (1u << g1));
                        if (t0)
                            nt |= (1u << g1);
                        if (t1)
                            nt |= (1u << g0);
                    }
                } else {
                    for (uint8_t oi = 0; oi < d.info.operand_count; ++oi) {
                        if (d.operands[oi].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                            const int g = gpr64_idx(d.operands[oi].reg.value);
                            if (g >= 0 && (st.taint & (1u << g)) != 0u)
                                return false;
                        }
                    }
                }
            } else {
                // Reject any store of a tainted GPR value (e.g. CMPXCHG/MOVS/STOS/XADD to memory).
                bool mem_written = false;
                bool src_reg_tainted = false;
                for (uint8_t oi = 0; oi < d.info.operand_count; ++oi) {
                    const auto& op = d.operands[oi];
                    if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0)
                        mem_written = true;
                    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && (op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0) {
                        const int sg = gpr64_idx(op.reg.value);
                        if (sg >= 0 && (st.taint & (1u << sg)) != 0u)
                            src_reg_tainted = true;
                    }
                    if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0) {
                        const int dg = gpr64_idx(op.reg.value);
                        if (dg >= 0)
                            nt &= ~(1u << dg);
                    }
                }
                if (mem_written && src_reg_tainted)
                    return false;
            }
            work.push_back({next_rva, nt, nsh, st.sp_delta});
        }
        return true;
    }

} // namespace

void Ent8Engine::encrypt_str_bytes(uint8_t* dst, const uint8_t* src, uint32_t len, uint8_t mode, uint32_t key0,
                                   uint32_t key1) const {
    if (mode == 0u) {
        for (uint32_t j = 0; j < len; ++j) {
            uint32_t st = (key0 + (j * cipher_c_.m0)) ^ key1;
            st = _rotl(st, lazy_str_rot_) * lazy_str_mul_;
            st ^= (st >> 16);
            st ^= (st >> 8);
            dst[j] = (uint8_t)(src[j] ^ (uint8_t)st);
        }
    } else if (mode == 1u) {
        for (uint32_t j = 0; j < len; ++j) {
            uint32_t v0 = key0 ^ (j * cipher_c_.m1);
            uint32_t v1 = key1 + (j * cipher_c_.m2);
            uint32_t sum = cipher_c_.m3;
            for (int r = 0; r < 3; ++r) {
                v0 += ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + key0));
                sum += cipher_c_.m3;
                v1 += ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + key1));
            }
            uint32_t fold = v0 ^ v1 ^ (v0 >> 16);
            dst[j] = (uint8_t)(src[j] ^ (uint8_t)fold);
        }
    } else if (mode == 2u) {
        for (uint32_t j = 0; j < len; ++j) {
            uint32_t mix0 = key0 + (j * cipher_c_.m4);
            uint32_t mix1 = key1 ^ (j * cipher_c_.m5);
            uint8_t k_add = (uint8_t)(mix0 ^ (mix0 >> 16));
            uint8_t k_xor = (uint8_t)(mix1 ^ (mix1 >> 13));
            uint8_t p = src[j];
            dst[j] = (uint8_t)(((uint8_t)((p ^ k_xor) + k_add)) * lazy_aff_mul_);
        }
    } else if (mode == 3u) {
        uint32_t state = key0 ^ _rotl(key1, 13);
        for (uint32_t j = 0; j < len; ++j) {
            uint32_t mix = state + cipher_c_.m6 + j;
            mix = _rotl(mix, 7) * cipher_c_.m2;
            uint8_t ks = (uint8_t)(mix ^ (mix >> 16));
            uint8_t s8 = (uint8_t)(state >> 8);
            uint8_t p = src[j];
            uint8_t c = (uint8_t)(((uint8_t)(p + ks)) ^ s8);
            dst[j] = c;
            uint32_t sc = state ^ (uint32_t)c;
            state = _rotl(sc, 5) + key1;
        }
    } else {
        uint32_t s0 = key0 ^ cipher_c_.f0;
        uint32_t s1 = key1 + cipher_c_.f1;
        for (uint32_t j = 0; j < len; ++j) {
            uint32_t t0 = s0 + (j * cipher_c_.m0);
            uint32_t t1 = s1 ^ (j * cipher_c_.m1);
            for (int r = 0; r < 4; ++r) {
                uint32_t f = _rotl(t1, 7) * cipher_c_.m7;
                uint32_t nxt = t0 ^ (f + t1);
                t0 = t1;
                t1 = nxt;
            }
            uint8_t ks = (uint8_t)(t0 ^ (t0 >> 16) ^ (t1 >> 8));
            uint8_t p = src[j];
            uint8_t c = (uint8_t)(((uint8_t)(p ^ ks)) * lazy_aff_mul_);
            dst[j] = c;
            s0 = _rotl(s0, 9) + (uint32_t)c;
            s1 = _rotr(s1, 7) ^ (s0 * cipher_c_.m4);
        }
    }
}

void Ent8Engine::decrypt_str_bytes(uint8_t* dst, const uint8_t* src, uint32_t len, uint8_t mode, uint32_t key0,
                                   uint32_t key1) const {
    if (mode == 0u) {
        for (uint32_t j = 0; j < len; ++j) {
            uint32_t st = (key0 + (j * cipher_c_.m0)) ^ key1;
            st = _rotl(st, lazy_str_rot_) * lazy_str_mul_;
            st ^= (st >> 16);
            st ^= (st >> 8);
            dst[j] = (uint8_t)(src[j] ^ (uint8_t)st);
        }
    } else if (mode == 1u) {
        for (uint32_t j = 0; j < len; ++j) {
            uint32_t v0 = key0 ^ (j * cipher_c_.m1);
            uint32_t v1 = key1 + (j * cipher_c_.m2);
            uint32_t sum = cipher_c_.m3;
            for (int r = 0; r < 3; ++r) {
                v0 += ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + key0));
                sum += cipher_c_.m3;
                v1 += ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + key1));
            }
            uint32_t fold = v0 ^ v1 ^ (v0 >> 16);
            dst[j] = (uint8_t)(src[j] ^ (uint8_t)fold);
        }
    } else if (mode == 2u) {
        for (uint32_t j = 0; j < len; ++j) {
            uint32_t mix0 = key0 + (j * cipher_c_.m4);
            uint32_t mix1 = key1 ^ (j * cipher_c_.m5);
            uint8_t k_add = (uint8_t)(mix0 ^ (mix0 >> 16));
            uint8_t k_xor = (uint8_t)(mix1 ^ (mix1 >> 13));
            uint8_t c = src[j];
            dst[j] = (uint8_t)(((uint8_t)((uint8_t)(c * lazy_aff_inv_) - k_add)) ^ k_xor);
        }
    } else if (mode == 3u) {
        uint32_t state = key0 ^ _rotl(key1, 13);
        for (uint32_t j = 0; j < len; ++j) {
            uint32_t mix = state + cipher_c_.m6 + j;
            mix = _rotl(mix, 7) * cipher_c_.m2;
            uint8_t ks = (uint8_t)(mix ^ (mix >> 16));
            uint8_t s8 = (uint8_t)(state >> 8);
            uint8_t c = src[j];
            dst[j] = (uint8_t)((uint8_t)(c ^ s8) - ks);
            uint32_t sc = state ^ (uint32_t)c;
            state = _rotl(sc, 5) + key1;
        }
    } else {
        uint32_t s0 = key0 ^ cipher_c_.f0;
        uint32_t s1 = key1 + cipher_c_.f1;
        for (uint32_t j = 0; j < len; ++j) {
            uint32_t t0 = s0 + (j * cipher_c_.m0);
            uint32_t t1 = s1 ^ (j * cipher_c_.m1);
            for (int r = 0; r < 4; ++r) {
                uint32_t f = _rotl(t1, 7) * cipher_c_.m7;
                uint32_t nxt = t0 ^ (f + t1);
                t0 = t1;
                t1 = nxt;
            }
            uint8_t ks = (uint8_t)(t0 ^ (t0 >> 16) ^ (t1 >> 8));
            uint8_t c = src[j];
            dst[j] = (uint8_t)(((uint8_t)(c * lazy_aff_inv_)) ^ ks);
            s0 = _rotl(s0, 9) + (uint32_t)c;
            s1 = _rotr(s1, 7) ^ (s0 * cipher_c_.m4);
        }
    }
}

void Ent8Engine::prepare_lazy_strings(PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_code,
                                      uint32_t& textx_consumed, const vector<size_t>& work_indices) {
    lazy_strings_.clear();
    lazy_sites_.clear();
    lazy_site_by_lea_rva_.clear();
    lazy_str_spans_.clear();
    lazy_by_rva_.clear();
    lazy_rewritten_rvas_.clear();
    lazy_pool_start_ = 0;
    lazy_desc_end_ = 0;
    lazy_slot_start_ = 0;
    lazy_helper_rva_ = 0;
    lazy_eph_helper_rva_ = 0;
    last_lazy_strings = 0;
    last_ephemeral_strings = 0;

    if (!pe || !sec_keys || !sec_code || pe->arch() != PeArch::X64)
        return;
    auto* opt = &pe->nt()->OptionalHeader;
    if (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE)
        return;
    auto* sec_rdata = pe->section(".rdata");
    auto* sec_text = pe->section(".text");
    if (!sec_rdata || !sec_text)
        return;

    uint8_t* buf = pe->buffer()->data();
    const uint32_t buf_sz = (uint32_t)pe->buffer()->size();
    const uint32_t rd_start = (sec_rdata->VirtualAddress < buf_sz) ? sec_rdata->VirtualAddress : 0u;
    const uint32_t rd_span =
        (sec_rdata->VirtualAddress < buf_sz) ? min(sec_rdata->Misc.VirtualSize, sec_rdata->SizeOfRawData) : 0u;
    const uint32_t rd_end =
        (sec_rdata->VirtualAddress < buf_sz) ? (uint32_t)min<uint64_t>(buf_sz, (uint64_t)rd_start + rd_span) : 0u;
    const uint32_t txt_start = (sec_text->VirtualAddress < buf_sz) ? sec_text->VirtualAddress : 0u;
    const uint32_t txt_span =
        (sec_text->VirtualAddress < buf_sz) ? min(sec_text->Misc.VirtualSize, sec_text->SizeOfRawData) : 0u;
    const uint32_t txt_end =
        (sec_text->VirtualAddress < buf_sz) ? (uint32_t)min<uint64_t>(buf_sz, (uint64_t)txt_start + txt_span) : 0u;
    if (rd_end <= rd_start || txt_end <= txt_start)
        return;

    // Generate shared cipher parameters for both lazy helpers and eager stub decryption.
    lazy_str_rot_ = (uint8_t)(5u + (ent8_rand32() % 11u));
    lazy_str_mul_ = (ent8_rand32() | 1u) | 0x01000001u;
    lazy_aff_mul_ = (uint8_t)((ent8_rand32() & 0xFEu) | 1u);
    if (lazy_aff_mul_ == 1u)
        lazy_aff_mul_ = 0xB5u;
    lazy_aff_inv_ = 1u;
    for (int ni = 0; ni < 4; ++ni)
        lazy_aff_inv_ = (uint8_t)(lazy_aff_inv_ * (uint8_t)(2u - lazy_aff_mul_ * lazy_aff_inv_));
    lazy_tbl_mul_ = (ent8_rand32() | 1u) | 0x01000001u;
    lazy_tbl_key_ = (ent8_rand32() | 0x01010101u);

    const uint32_t max_pool = (sec_keys->SizeOfRawData > PE_NDATA_TABLES_OFFSET + 8192u)
                                  ? (sec_keys->SizeOfRawData - PE_NDATA_TABLES_OFFSET - 8192u)
                                  : 0u;
    const uint32_t desired_pool = max<uint32_t>(
        16384u, min<uint32_t>(49152u, static_cast<uint32_t>(min<size_t>(cached_str_cands.size(), 1024u) * 64u)));
    const uint32_t kLazyPoolReserve = min<uint32_t>(desired_pool, max_pool);
    if (kLazyPoolReserve < 4096u || sec_keys->SizeOfRawData <= PE_NDATA_TABLES_OFFSET + kLazyPoolReserve + 4096u)
        return;
    const uint32_t pool_off = sec_keys->SizeOfRawData - kLazyPoolReserve;
    const uint32_t pool_rva = sec_keys->VirtualAddress + pool_off;
    const uint32_t pool_end_rva = sec_keys->VirtualAddress + sec_keys->SizeOfRawData;
    if ((uint64_t)pool_end_rva > buf_sz)
        return;

    // Build protected interval list in .rdata (directories, unwind info, reloc slots).
    vector<pair<uint32_t, uint32_t>> excluded;
    for (uint32_t di = 0; di < opt->NumberOfRvaAndSizes && di < 16u; ++di) {
        uint32_t dva = opt->DataDirectory[di].VirtualAddress;
        uint32_t dsz = opt->DataDirectory[di].Size;
        if (dva && dsz && (uint64_t)dva < buf_sz)
            excluded.push_back({dva, (uint32_t)min<uint64_t>(buf_sz, (uint64_t)dva + dsz)});
    }
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        uint32_t p_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
        uint32_t p_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        if (p_rva && p_sz && (uint64_t)p_rva + p_sz <= buf_sz) {
            uint32_t np = p_sz / 12u;
            for (uint32_t pi = 0; pi < np; ++pi) {
                const auto* pe_ent = reinterpret_cast<const uint32_t*>(buf + p_rva + (size_t)pi * 12u);
                uint32_t uw = pe_ent[2] & ~1u;
                if (uw >= rd_start && (uint64_t)uw + 4u <= rd_end) {
                    uint8_t uflags = buf[uw] >> 3;
                    uint8_t ucodes = buf[uw + 2];
                    uint32_t usz = 4u + ((uint32_t)((ucodes + 1u) & ~1u) * 2u);
                    if (uflags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER | UNW_FLAG_CHAININFO))
                        usz += 64u;
                    excluded.push_back({uw, (uint32_t)min<uint64_t>(rd_end, (uint64_t)uw + usz)});
                }
            }
        }
    }

    unordered_set<uint32_t> data_ptr_targets;
    const uint64_t img_base = opt->ImageBase;
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
        uint32_t rel_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        uint32_t rel_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
        if (rel_rva && rel_sz && (uint64_t)rel_rva + rel_sz <= buf_sz) {
            uint32_t pos = 0;
            while ((uint64_t)pos + sizeof(IMAGE_BASE_RELOCATION) <= rel_sz) {
                const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(buf + rel_rva + pos);
                if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || (uint64_t)pos + blk->SizeOfBlock > rel_sz)
                    break;
                uint32_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                const auto* ents = reinterpret_cast<const uint16_t*>(blk + 1);
                for (uint32_t ei = 0; ei < cnt; ++ei) {
                    uint16_t typ = ents[ei] >> 12;
                    uint64_t tr64 = (uint64_t)blk->VirtualAddress + (ents[ei] & 0x0FFFu);
                    if (tr64 + 8ULL > buf_sz)
                        continue;
                    uint32_t tr = (uint32_t)tr64;
                    if (typ == IMAGE_REL_BASED_DIR64) {
                        excluded.push_back({tr, tr + 8u});
                        uint64_t ptr_va = 0;
                        memcpy(&ptr_va, buf + tr, sizeof(ptr_va));
                        if (ptr_va >= img_base + rd_start && ptr_va < img_base + rd_end)
                            data_ptr_targets.insert((uint32_t)(ptr_va - img_base));
                    } else if (typ != IMAGE_REL_BASED_ABSOLUTE) {
                        excluded.push_back({tr, tr + 4u});
                    }
                }
                pos += blk->SizeOfBlock;
            }
        }
    }

    sort(excluded.begin(), excluded.end());
    vector<pair<uint32_t, uint32_t>> merged_excl;
    for (const auto& iv : excluded) {
        if (merged_excl.empty() || iv.first > merged_excl.back().second)
            merged_excl.push_back(iv);
        else if (iv.second > merged_excl.back().second)
            merged_excl.back().second = iv.second;
    }
    auto overlaps_excluded = [&](uint32_t s, uint32_t e) -> bool {
        auto it = upper_bound(merged_excl.begin(), merged_excl.end(), s,
                              [](uint32_t val, const pair<uint32_t, uint32_t>& iv) { return val < iv.first; });
        if (it != merged_excl.end() && it->first < e)
            return true;
        if (it != merged_excl.begin() && (it - 1)->second > s)
            return true;
        return false;
    };

    // Map IAT slot RVAs to lowercase import names for Tier 1 ephemeral call-scoped matching.
    unordered_map<uint32_t, string> iat_name_map;
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT &&
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0) {
        const uint32_t imp_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        const uint32_t imp_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
        const uint64_t imp_end = imp_sz ? min<uint64_t>(buf_sz, (uint64_t)imp_rva + imp_sz) : buf_sz;
        for (uint64_t doff = imp_rva; doff + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= imp_end;
             doff += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(buf + doff);
            if (!desc->Name && !desc->FirstThunk)
                break;
            uint32_t ilt_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            uint32_t iat_rva = desc->FirstThunk;
            if (!ilt_rva || !iat_rva)
                continue;
            for (uint32_t idx = 0;; ++idx) {
                uint64_t ilt_e = (uint64_t)ilt_rva + (uint64_t)idx * 8u;
                uint64_t iat_e = (uint64_t)iat_rva + (uint64_t)idx * 8u;
                if (ilt_e + 8u > buf_sz || iat_e + 8u > buf_sz)
                    break;
                uint64_t thunk = 0;
                memcpy(&thunk, buf + ilt_e, sizeof(thunk));
                if (thunk == 0)
                    break;
                if (thunk & IMAGE_ORDINAL_FLAG64)
                    continue;
                uint32_t name_rva = (uint32_t)(thunk & 0x7FFFFFFFULL) + 2u;
                if (name_rva < buf_sz) {
                    const char* nm = reinterpret_cast<const char*>(buf + name_rva);
                    if (strnlen(nm, buf_sz - name_rva) < buf_sz - name_rva) {
                        string low = to_lower_ascii(nm);
                        if (is_ephemeral_safe_api(low))
                            iat_name_map[(uint32_t)iat_e] = move(low);
                    }
                }
            }
        }
    }

    // Collect candidate strings: NUL-terminated ASCII, boundary-delimited un-NUL-terminated slices
    // (Rust &str literals), and rustc format_args v2 packed templates (6..256 bytes).
    struct EhLeaSite {
        uint32_t lea_rva = 0;
        ZydisRegister dst_reg = ZYDIS_REGISTER_NONE;
    };

    struct CandInfo {
        uint32_t rva = 0;
        uint32_t blen = 0;
        int priority = 0; // 0 = app string, 1 = compiler/stdlib path
        vector<LazyStrSite> sites;
        vector<EhLeaSite> eh_sites;
        bool bad = false;
        bool all_ephemeral = true;
    };

    // Build .rdata boundary index (excluded spans, DIR64 targets, cached starts, .text LEA targets).
    // Keep a separate fmt_bounds without cached_str_cands so interior rva+1 fmt sub-entries never cut
    // rustc format_args v2 templates short during Pass 2/Pass 3 parsing.
    vector<uint32_t> rd_bounds;
    vector<uint32_t> fmt_bounds;
    rd_bounds.reserve(merged_excl.size() * 2u + data_ptr_targets.size() + cached_str_cands.size() + 256u);
    fmt_bounds.reserve(merged_excl.size() * 2u + data_ptr_targets.size() + 256u);
    rd_bounds.push_back(rd_end);
    fmt_bounds.push_back(rd_end);
    for (const auto& iv : merged_excl) {
        if (iv.first >= rd_start && iv.first <= rd_end) {
            rd_bounds.push_back(iv.first);
            fmt_bounds.push_back(iv.first);
        }
        if (iv.second >= rd_start && iv.second <= rd_end) {
            rd_bounds.push_back(iv.second);
            fmt_bounds.push_back(iv.second);
        }
    }
    for (const auto& sc : cached_str_cands) {
        if (sc.rva >= rd_start && sc.rva < rd_end)
            rd_bounds.push_back(sc.rva);
    }
    for (uint32_t ptr_rva : data_ptr_targets) {
        rd_bounds.push_back(ptr_rva);
        fmt_bounds.push_back(ptr_rva);
    }
    vector<uint32_t> lea_rd_targets;
    for (uint32_t pos = txt_start + 2u; pos + 4u <= txt_end; ++pos) {
        if (buf[pos - 2u] != 0x8Du || (buf[pos - 1u] & 0xC7u) != 0x05u)
            continue;
        int32_t disp = 0;
        memcpy(&disp, buf + pos, sizeof(disp));
        const int64_t trva64 = (int64_t)(pos + 4u) + (int64_t)disp;
        if (trva64 >= (int64_t)rd_start && trva64 < (int64_t)rd_end) {
            const uint32_t trva = (uint32_t)trva64;
            lea_rd_targets.push_back(trva);
            rd_bounds.push_back(trva);
            fmt_bounds.push_back(trva);
        }
    }
    sort(rd_bounds.begin(), rd_bounds.end());
    rd_bounds.erase(unique(rd_bounds.begin(), rd_bounds.end()), rd_bounds.end());
    sort(fmt_bounds.begin(), fmt_bounds.end());
    fmt_bounds.erase(unique(fmt_bounds.begin(), fmt_bounds.end()), fmt_bounds.end());
    sort(lea_rd_targets.begin(), lea_rd_targets.end());
    lea_rd_targets.erase(unique(lea_rd_targets.begin(), lea_rd_targets.end()), lea_rd_targets.end());

    vector<str_cand_t> sorted_cands = cached_str_cands;
    stable_sort(sorted_cands.begin(), sorted_cands.end(), [](const str_cand_t& a, const str_cand_t& b) {
        if (a.priority != b.priority)
            return a.priority < b.priority;
        if (a.blen != b.blen)
            return a.blen > b.blen;
        return a.rva < b.rva;
    });

    vector<CandInfo> elig;
    vector<pair<uint32_t, uint32_t>> elig_spans;
    auto has_elig_clash = [&](uint32_t s, uint32_t e) -> bool {
        for (const auto& sp : elig_spans) {
            if (s < sp.second && e > sp.first)
                return true;
        }
        return false;
    };

    // Pass 1: NUL-terminated printable ASCII strings (priority 0, 6..256 bytes).
    for (const auto& sc : sorted_cands) {
        if (sc.priority != 0 || sc.blen < 6u || sc.blen > 256u)
            continue;
        if (sc.rva < rd_start || (uint64_t)sc.rva + sc.blen > rd_end)
            continue;
        if (buf[sc.rva + sc.blen - 1u] != 0u)
            continue;
        if (overlaps_excluded(sc.rva, sc.rva + sc.blen))
            continue;
        bool ok = true;
        for (uint32_t k = 0; k + 1u < sc.blen; ++k) {
            if (!is_lazy_printable_ascii(buf[sc.rva + k])) {
                ok = false;
                break;
            }
        }
        if (!ok || has_elig_clash(sc.rva, sc.rva + sc.blen))
            continue;
        elig_spans.push_back({sc.rva, sc.rva + sc.blen});
        CandInfo ci{};
        ci.rva = sc.rva;
        ci.blen = sc.blen;
        ci.priority = classify_lazy_str_priority(buf, sc.rva, sc.blen);
        elig.push_back(move(ci));
    }

    // Pass 2: Un-NUL-terminated boundary-delimited ASCII slices referenced by .text LEA [rip+disp32]
    // (skipping addresses that parse as rustc format_args v2 templates so Pass 3 captures the full template).
    for (uint32_t srva : lea_rd_targets) {
        if (srva + 5u > rd_end)
            continue;
        if (srva + 3u <= rd_end && memcmp(buf + srva, ".?A", 3u) == 0)
            continue;
        auto bit = upper_bound(rd_bounds.begin(), rd_bounds.end(), srva);
        const uint32_t next_b = (bit != rd_bounds.end()) ? *bit : rd_end;
        const uint32_t limit = min<uint32_t>(min<uint32_t>(next_b, rd_end), srva + 256u);
        auto fbit = upper_bound(fmt_bounds.begin(), fmt_bounds.end(), srva);
        const uint32_t fmt_next_b = (fbit != fmt_bounds.end()) ? *fbit : rd_end;
        if (match_rust_fmt_template(buf, srva, min<uint32_t>(fmt_next_b, rd_end)) > 0u)
            continue;
        if (!is_lazy_printable_ascii(buf[srva]))
            continue;
        uint32_t slen = 0u;
        int alpha_cnt = 0;
        while (srva + slen < limit) {
            const uint8_t c = buf[srva + slen];
            if (!is_lazy_printable_ascii(c))
                break;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                ++alpha_cnt;
            ++slen;
        }
        // Require a real .rdata boundary (or exact non-ASCII end for short 5-byte uppercase/alpha tokens).
        const bool clean_end =
            (srva + slen == next_b) || (srva + slen == rd_end) ||
            (slen == 5u && alpha_cnt == 5 && srva + slen < rd_end && !is_lazy_printable_ascii(buf[srva + slen]));
        if (!clean_end || slen < 5u || alpha_cnt < 4 || (uint32_t)alpha_cnt * 2u < slen)
            continue;
        if (overlaps_excluded(srva, srva + slen) || has_elig_clash(srva, srva + slen))
            continue;
        elig_spans.push_back({srva, srva + slen});
        CandInfo ci{};
        ci.rva = srva;
        ci.blen = slen;
        ci.priority = classify_lazy_str_priority(buf, srva, slen);
        elig.push_back(move(ci));
    }

    // Pass 3: rustc format_args v2 packed bytecode templates referenced by .text LEA [rip+disp32].
    for (uint32_t srva : lea_rd_targets) {
        auto bit = upper_bound(fmt_bounds.begin(), fmt_bounds.end(), srva);
        const uint32_t next_b = (bit != fmt_bounds.end()) ? *bit : rd_end;
        const uint32_t tlen = match_rust_fmt_template(buf, srva, min<uint32_t>(next_b, rd_end));
        if (tlen < 8u || tlen > 256u)
            continue;
        if (overlaps_excluded(srva, srva + tlen) || has_elig_clash(srva, srva + tlen))
            continue;
        elig_spans.push_back({srva, srva + tlen});
        CandInfo ci{};
        ci.rva = srva;
        ci.blen = tlen;
        ci.priority = classify_lazy_str_priority(buf, srva + 1u, tlen - 1u);
        elig.push_back(move(ci));
    }
    if (elig.empty())
        return;

    sort(elig.begin(), elig.end(), [](const CandInfo& a, const CandInfo& b) { return a.rva < b.rva; });
    auto find_elig = [&](uint32_t target_rva) -> int {
        auto it =
            upper_bound(elig.begin(), elig.end(), target_rva, [](uint32_t v, const CandInfo& c) { return v < c.rva; });
        if (it == elig.begin())
            return -1;
        --it;
        if (target_rva >= it->rva && target_rva < it->rva + it->blen)
            return (int)(it - elig.begin());
        return -1;
    };

    // Disqualify any string targeted by a DIR64 relocation pointer anywhere in the image.
    for (uint32_t ptr_rva : data_ptr_targets) {
        int ei = find_elig(ptr_rva);
        if (ei >= 0)
            elig[(size_t)ei].bad = true;
    }

    // Track which functions will actually be obfuscated/relocated.
    unordered_set<size_t> active_work(work_indices.begin(), work_indices.end());
    const uint64_t fb = (uint64_t)buf;
    unordered_set<uint32_t> accounted_disp32_rvas;

    // Inspect decoded instructions in every function to find all references to eligible strings.
    for (size_t fi = 0; fi < functions.size(); ++fi) {
        const auto& fn = functions[fi];
        if (fn.pre_insns.empty())
            continue;
        const bool is_active = active_work.count(fi) != 0 && !fn.has_pass(CodeUnit::kSkipUnsafe);

        vector<DecodedInsn> decoded;
        vector<uint32_t> rvas;
        vector<int32_t> iids;
        unordered_set<int32_t> fn_branch_targets;
        if (is_active) {
            decoded.reserve(fn.pre_insns.size());
            rvas.reserve(fn.pre_insns.size());
            iids.reserve(fn.pre_insns.size());
        }

        for (const auto& pi : fn.pre_insns) {
            const uint32_t irva = txt_start + fn.offset + pi.off_in_fn;
            if ((pi.flags & 2u) != 0 && (pi.flags & 4u) == 0 && pi.rel_size == 32u) {
                const uint32_t trva = (uint32_t)(pi.data_target_va - fb);
                const int ei = find_elig(trva);
                if (ei >= 0) {
                    accounted_disp32_rvas.insert(irva + pi.rel_off);
                    if (!is_active || trva != elig[(size_t)ei].rva) {
                        elig[(size_t)ei].bad = true;
                    }
                }
            }
            if ((pi.flags & 8u) != 0 && (pi.flags & 4u) != 0)
                fn_branch_targets.insert(pi.tgt.target_op_id);
        }
        if (!is_active)
            continue;

        // Decode active function instructions once to verify LEA-only usage and detect Tier 1 pairs.
        bool fn_has_hit = false;
        for (const auto& pi : fn.pre_insns) {
            if ((pi.flags & 2u) != 0 && (pi.flags & 4u) == 0 && pi.rel_size == 32u) {
                const uint32_t trva = (uint32_t)(pi.data_target_va - fb);
                if (find_elig(trva) >= 0) {
                    fn_has_hit = true;
                    break;
                }
            }
        }
        if (!fn_has_hit)
            continue;

        for (const auto& pi : fn.pre_insns) {
            const uint32_t irva = txt_start + fn.offset + pi.off_in_fn;
            DecodedInsn d{};
            if (!fast_decode(buf + irva, pi.len, fb + irva, d)) {
                decoded.push_back(DecodedInsn{});
            } else {
                decoded.push_back(d);
            }
            rvas.push_back(irva);
            iids.push_back(pi.op_id);
        }

        for (size_t i = 0; i < fn.pre_insns.size(); ++i) {
            const auto& pi = fn.pre_insns[i];
            if ((pi.flags & 2u) == 0 || (pi.flags & 4u) != 0 || pi.rel_size != 32u)
                continue;
            const uint32_t trva = (uint32_t)(pi.data_target_va - fb);
            const int ei = find_elig(trva);
            if (ei < 0 || elig[(size_t)ei].bad)
                continue;

            const auto& d = decoded[i];
            if (d.info.mnemonic != ZYDIS_MNEMONIC_LEA || d.info.operand_count < 2 ||
                d.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER || d.operands[1].type != ZYDIS_OPERAND_TYPE_MEMORY ||
                d.operands[1].mem.base != ZYDIS_REGISTER_RIP) {
                elig[(size_t)ei].bad = true;
                continue;
            }
            const auto reg = d.operands[0].reg.value;
            if (reg < ZYDIS_REGISTER_RAX || reg > ZYDIS_REGISTER_R15 || reg == ZYDIS_REGISTER_RSP) {
                elig[(size_t)ei].bad = true;
                continue;
            }
            // Reject duplicate LEA site in same pass.
            if (lazy_site_by_lea_rva_.count(rvas[i]))
                continue;

            LazyStrSite st{};
            st.lea_rva = rvas[i];
            st.str_rva = elig[(size_t)ei].rva;
            st.blen = elig[(size_t)ei].blen;

            // Check tight Tier 1 ephemeral pattern: LEA arg_reg, [str]; (0..4 non-branch/non-arg insns); CALL [iat] or
            // verified direct CALL rel32.
            const int arg_idx = arg_reg_idx_from_zydis(reg);
            if (arg_idx >= 0) {
                bool stack_arg_hazard = false;
                const size_t scan_lo = (i >= 48u ? i - 48u : 0u);
                for (size_t pk = i; pk > scan_lo;) {
                    --pk;
                    DecodedInsn dpk{};
                    if (!fast_decode(buf + rvas[pk], fn.pre_insns[pk].len, fb + rvas[pk], dpk)) {
                        stack_arg_hazard = true;
                        break;
                    }
                    if (dpk.info.meta.category == ZYDIS_CATEGORY_CALL || dpk.info.meta.category == ZYDIS_CATEGORY_RET)
                        break;
                    if (insn_writes_stack_arg_slot(&dpk)) {
                        stack_arg_hazard = true;
                        break;
                    }
                }
                if (!stack_arg_hazard) {
                    for (size_t j = i + 1u; j < fn.pre_insns.size() && j <= i + 5u; ++j) {
                        if (fn_branch_targets.count(iids[j]))
                            break;
                        const auto& dj = decoded[j];
                        const auto& pj = fn.pre_insns[j];
                        if (insn_writes_stack_arg_slot(&dj))
                            break;
                        if (dj.info.mnemonic == ZYDIS_MNEMONIC_CALL || dj.info.mnemonic == ZYDIS_MNEMONIC_JMP) {
                            if ((pj.flags & 2u) != 0 && pj.rel_size == 32u && dj.info.operand_count >= 1 &&
                                dj.operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                                dj.operands[0].mem.base == ZYDIS_REGISTER_RIP) {
                                const int64_t iat_rva64 =
                                    (int64_t)rvas[j] + (int64_t)dj.info.length + dj.operands[0].mem.disp.value;
                                if (iat_rva64 > 0 && iat_rva64 < (int64_t)buf_sz &&
                                    iat_name_map.count((uint32_t)iat_rva64)) {
                                    st.ephemeral = true;
                                    st.call_rva = rvas[j];
                                    st.iat_rva = (uint32_t)iat_rva64;
                                    st.arg_reg_idx = (uint8_t)arg_idx;
                                }
                            } else if (dj.info.operand_count >= 1 &&
                                       dj.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                                       dj.operands[0].imm.is_relative) {
                                const int64_t tgt_rva64 =
                                    (int64_t)rvas[j] + (int64_t)dj.info.length + dj.operands[0].imm.value.s;
                                if (tgt_rva64 >= (int64_t)txt_start && tgt_rva64 < (int64_t)txt_end) {
                                    int budget = 256;
                                    if (is_callee_arg_non_escaping(buf, txt_start, txt_end, iat_name_map,
                                                                   (uint32_t)tgt_rva64, (uint8_t)arg_idx, 0, budget)) {
                                        st.ephemeral = true;
                                        st.call_rva = rvas[j];
                                        st.direct_call_rva = (uint32_t)tgt_rva64;
                                        st.arg_reg_idx = (uint8_t)arg_idx;
                                    }
                                }
                            }
                            break;
                        }
                        if ((pj.flags & 4u) != 0 || dj.info.meta.category == ZYDIS_CATEGORY_COND_BR ||
                            dj.info.meta.category == ZYDIS_CATEGORY_UNCOND_BR ||
                            dj.info.meta.category == ZYDIS_CATEGORY_CALL ||
                            dj.info.meta.category == ZYDIS_CATEGORY_RET ||
                            insn_touches_arg_reg(&dj, (uint8_t)arg_idx)) {
                            break;
                        }
                    }
                }
            }
            if (!st.ephemeral)
                elig[(size_t)ei].all_ephemeral = false;
            elig[(size_t)ei].sites.push_back(st);
        }
    }

    // Scan skipped FH4/SEH/Rust-EH functions from .pdata for safe out-of-line LEA string-site rewriting.
    // Unwind tables, stack frames, and EH state boundaries remain completely unmodified.
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        vector<pair<uint32_t, uint32_t>> active_spans;
        active_spans.reserve(work_indices.size());
        for (size_t fi : work_indices) {
            const auto& fn = functions[fi];
            if (!fn.has_pass(CodeUnit::kSkipUnsafe) && !fn.pre_insns.empty())
                active_spans.push_back({txt_start + fn.offset, txt_start + fn.offset + fn.size});
        }
        sort(active_spans.begin(), active_spans.end());

        vector<pair<uint32_t, uint32_t>> unwind_sym_spans;
        for (const auto& fn : functions) {
            if (is_unwind_eh_skip_sym(fn.name))
                unwind_sym_spans.push_back({txt_start + fn.offset, txt_start + fn.offset + fn.size});
        }
        sort(unwind_sym_spans.begin(), unwind_sym_spans.end());

        auto overlaps_any = [](const vector<pair<uint32_t, uint32_t>>& spans, uint32_t s, uint32_t e) -> bool {
            auto it = upper_bound(spans.begin(), spans.end(), s,
                                  [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
            if (it != spans.end() && it->first < e)
                return true;
            if (it != spans.begin() && (it - 1)->second > s)
                return true;
            return false;
        };

        const uint32_t p_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
        const uint32_t p_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        if (p_rva && p_sz && (uint64_t)p_rva + p_sz <= buf_sz) {
            const uint32_t np = p_sz / 12u;
            for (uint32_t pi = 0; pi < np; ++pi) {
                const auto* pe_ent = reinterpret_cast<const uint32_t*>(buf + p_rva + (size_t)pi * 12u);
                const uint32_t b_rva = pe_ent[0];
                const uint32_t e_rva = pe_ent[1];
                const uint32_t uw = pe_ent[2];
                if (b_rva < txt_start || e_rva <= b_rva || e_rva > txt_end || (e_rva - b_rva) > 32768u)
                    continue;
                if (uw == 0u || (uw & 1u) != 0u || (uint64_t)uw + 4u > buf_sz)
                    continue;
                const uint8_t uflags = buf[uw] >> 3;
                if ((uflags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) == 0u || (uflags & UNW_FLAG_CHAININFO) != 0u)
                    continue;
                const uint8_t prolog_sz = buf[uw + 1u];
                if (overlaps_any(active_spans, b_rva, e_rva) || overlaps_any(unwind_sym_spans, b_rva, e_rva))
                    continue;

                // Strictly decode [b_rva, e_rva) byte-for-byte; abort if any data table or invalid decode is hit.
                unordered_set<uint32_t> inst_starts;
                vector<uint32_t> int_targets;
                vector<tuple<uint32_t, int, ZydisRegister, uint32_t>> cand_leas;
                vector<int> bad_eidx;
                bool fn_ok = true;
                uint32_t pos = b_rva;
                while (pos < e_rva) {
                    DecodedInsn d{};
                    if (!fast_decode(buf + pos, e_rva - pos, fb + pos, d) || d.info.length == 0 ||
                        pos + d.info.length > e_rva) {
                        fn_ok = false;
                        break;
                    }
                    inst_starts.insert(pos);
                    const uint32_t next_pos = pos + d.info.length;
                    const auto mn = d.info.mnemonic;
                    if (mn == ZYDIS_MNEMONIC_JMP && d.info.operand_count >= 1 &&
                        d.operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                        d.operands[0].mem.index != ZYDIS_REGISTER_NONE) {
                        fn_ok = false;
                        break;
                    }
                    if ((d.info.meta.category == ZYDIS_CATEGORY_COND_BR ||
                         d.info.meta.category == ZYDIS_CATEGORY_UNCOND_BR) &&
                        d.info.operand_count >= 1 && d.operands[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                        d.operands[0].imm.is_relative) {
                        const int64_t tgt64 = (int64_t)next_pos + d.operands[0].imm.value.s;
                        if (tgt64 >= (int64_t)b_rva && tgt64 < (int64_t)e_rva)
                            int_targets.push_back((uint32_t)tgt64);
                    }
                    if (d.info.raw.disp.size == 32 && d.info.raw.disp.offset > 0) {
                        const uint32_t disp_rva = pos + d.info.raw.disp.offset;
                        for (uint8_t oi = 0; oi < d.info.operand_count; ++oi) {
                            const auto& op = d.operands[oi];
                            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RIP) {
                                const int64_t trva64 = (int64_t)next_pos + op.mem.disp.value;
                                if (trva64 >= (int64_t)rd_start && trva64 < (int64_t)rd_end) {
                                    const int ei = find_elig((uint32_t)trva64);
                                    if (ei >= 0) {
                                        const bool exact_lea = (mn == ZYDIS_MNEMONIC_LEA && d.info.length == 7 &&
                                                                pos >= b_rva + prolog_sz && d.info.operand_count >= 2 &&
                                                                d.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                                                                d.operands[0].reg.value >= ZYDIS_REGISTER_RAX &&
                                                                d.operands[0].reg.value <= ZYDIS_REGISTER_R15 &&
                                                                d.operands[0].reg.value != ZYDIS_REGISTER_RSP &&
                                                                (uint32_t)trva64 == elig[(size_t)ei].rva);
                                        if (exact_lea) {
                                            cand_leas.emplace_back(pos, ei, d.operands[0].reg.value, disp_rva);
                                        } else {
                                            bad_eidx.push_back(ei);
                                        }
                                    }
                                }
                                break;
                            }
                        }
                    }
                    pos = next_pos;
                }
                if (!fn_ok || pos != e_rva)
                    continue;
                bool tgt_ok = true;
                for (uint32_t t : int_targets) {
                    if (!inst_starts.count(t)) {
                        tgt_ok = false;
                        break;
                    }
                }
                if (!tgt_ok)
                    continue;
                for (int ei : bad_eidx)
                    elig[(size_t)ei].bad = true;
                for (const auto& [lrva, ei, dreg, drva] : cand_leas) {
                    if (elig[(size_t)ei].bad)
                        continue;
                    accounted_disp32_rvas.insert(drva);
                    elig[(size_t)ei].all_ephemeral = false;
                    elig[(size_t)ei].eh_sites.push_back({lrva, dreg});
                }
            }
        }
    }

    // Byte-level soundness scan over entire .text section so unanalyzed functions never see ciphertext.
    // On x64, RIP-relative addressing requires ModRM (mod == 00 && rm == 101), i.e., (modrm & 0xC7) == 0x05.
    // Also catch MSVC ImageBase-indexed accesses such as [r14 + idx + disp32] where disp32 is a .rdata RVA.
    bool has_imgbase_ref = false;
    for (uint32_t pos = txt_start + 1u; pos + 4u <= txt_end; ++pos) {
        if ((buf[pos - 1u] & 0xC7u) != 0x05u)
            continue;
        int32_t disp = 0;
        memcpy(&disp, buf + pos, sizeof(disp));
        int64_t trva64 = (int64_t)(pos + 4u) + (int64_t)disp;
        if (trva64 == 0) {
            has_imgbase_ref = true;
            continue;
        }
        if (trva64 < (int64_t)rd_start || trva64 >= (int64_t)rd_end)
            continue;
        int ei = find_elig((uint32_t)trva64);
        if (ei >= 0 && !elig[(size_t)ei].bad) {
            if (!accounted_disp32_rvas.count(pos))
                elig[(size_t)ei].bad = true;
        }
    }
    if (has_imgbase_ref) {
        // Conservatively disqualify any candidate whose RVA appears as a disp32 in [base(+idx)+disp32]
        // (ModRM mod == 10, or SIB mod == 00 && base == 5).
        for (uint32_t pos = txt_start + 1u; pos + 4u <= txt_end; ++pos) {
            const uint8_t modrm = buf[pos - 1u];
            uint32_t disp_off = 0u;
            if ((modrm & 0xC0u) == 0x80u) {
                disp_off = ((modrm & 0x07u) == 0x04u) ? (pos + 1u) : pos;
            } else if ((modrm & 0xC7u) == 0x04u && (buf[pos] & 0x07u) == 0x05u) {
                disp_off = pos + 1u;
            } else {
                continue;
            }
            if (disp_off + 4u > txt_end)
                continue;
            uint32_t raw_disp = 0u;
            memcpy(&raw_disp, buf + disp_off, sizeof(raw_disp));
            if (raw_disp < rd_start || raw_disp >= rd_end)
                continue;
            int ei = find_elig(raw_disp);
            if (ei >= 0 && !elig[(size_t)ei].bad)
                elig[(size_t)ei].bad = true;
        }
    }

    // Allocate masked descriptors and Tier 2 RW cache slots inside .ndata[pool_off .. SizeOfRawData).
    // Layout: descriptors grow upward from pool_off; Tier 2 plaintext cache slots grow downward from end.
    // Fill unused pool space and uninitialized slots with PRNG decoy bytes (no zero-filled cave).
    uint32_t desc_cur = pool_off;
    uint32_t slot_cur = sec_keys->SizeOfRawData;
    for (uint32_t off = 0; off + 4u <= kLazyPoolReserve; off += 4u) {
        const uint32_t rv = ent8_rand32() ^ (off * cipher_c_.m0);
        memcpy(buf + pool_rva + off, &rv, sizeof(rv));
    }
    for (uint32_t off = (kLazyPoolReserve & ~3u); off < kLazyPoolReserve; ++off)
        buf[pool_rva + off] = static_cast<uint8_t>(ent8_rand32());

    vector<size_t> alloc_order;
    alloc_order.reserve(elig.size());
    for (size_t ei = 0; ei < elig.size(); ++ei) {
        if (!elig[ei].bad && (!elig[ei].sites.empty() || !elig[ei].eh_sites.empty()))
            alloc_order.push_back(ei);
    }
    stable_sort(alloc_order.begin(), alloc_order.end(), [&](size_t a, size_t b) {
        if (elig[a].priority != elig[b].priority)
            return elig[a].priority < elig[b].priority;
        return elig[a].rva < elig[b].rva;
    });

    const uint32_t max_eh_thunks = min<uint32_t>(512u, (min<uint32_t>(65536u, sec_code->SizeOfRawData / 8u)) / 64u);
    uint32_t eh_thunks_used = 0u;

    struct PendingEhPatch {
        uint32_t lea_rva = 0;
        uint32_t desc_rva = 0;
        uint32_t thunk_off = 0;
        uint32_t lea_desc_off = 0;
        uint32_t call_hlp_off = 0;
        ZydisRegister dst_reg = ZYDIS_REGISTER_NONE;
    };

    vector<PendingEhPatch> pending_eh_patches;

    for (size_t ei : alloc_order) {
        auto& ci = elig[ei];
        if (!ci.eh_sites.empty()) {
            if (eh_thunks_used + (uint32_t)ci.eh_sites.size() > max_eh_thunks)
                continue;
            ci.all_ephemeral = false;
        }
        const uint32_t desc_needed = (uint32_t)sizeof(LazyStrDesc);
        const uint32_t slot_needed = ci.all_ephemeral ? 0u : ((ci.blen + 7u) & ~7u);
        if (desc_cur + desc_needed + slot_needed > slot_cur)
            continue;
        if (ci.all_ephemeral) {
            // Ensure no other non-ephemeral site uses this string.
        }
        const uint32_t desc_off = desc_cur;
        desc_cur += desc_needed;
        uint32_t slot_off = 0u;
        if (!ci.all_ephemeral) {
            slot_cur -= slot_needed;
            slot_off = slot_cur;
        }
        const uint32_t desc_rva = sec_keys->VirtualAddress + desc_off;

        const uint8_t mode = (uint8_t)(lazy_strings_.size() % 5u);
        const uint32_t key0 = ent8_rand32() | 0x01010101u;
        const uint32_t key1 = ent8_rand32() | 0x02040811u;

        // Encrypt .rdata bytes in place; .rdata stays ciphertext forever for lazy strings.
        vector<uint8_t> tmp(ci.blen);
        memcpy(tmp.data(), buf + ci.rva, ci.blen);
        encrypt_str_bytes(buf + ci.rva, tmp.data(), ci.blen, mode, key0, key1);

        const uint32_t mask = (desc_rva * lazy_tbl_mul_) ^ lazy_tbl_key_;
        LazyStrDesc d{};
        d.m_rva = ci.rva ^ mask;
        d.m_len_mode = ((ci.blen & 0x00FFFFFFu) | ((uint32_t)mode << 24)) ^ mask;
        d.m_key0 = key0 ^ mask;
        d.m_key1 = key1 ^ mask;
        d.slot_off = slot_off;
        d.state = 0u;
        memcpy(buf + desc_rva, &d, sizeof(d));

        LazyStrMeta meta{};
        meta.rva = ci.rva;
        meta.blen = ci.blen;
        meta.mode = mode;
        meta.key0 = key0;
        meta.key1 = key1;
        meta.desc_rva = desc_rva;
        meta.slot_off = slot_off;
        meta.ephemeral = ci.all_ephemeral;
        const size_t midx = lazy_strings_.size();
        lazy_by_rva_[ci.rva] = midx;
        lazy_strings_.push_back(meta);
        lazy_str_spans_.push_back({ci.rva, ci.rva + ci.blen});

        for (auto st : ci.sites) {
            // Never dispatch lazy_eph_helper on a mixed Tier 1/Tier 2 descriptor because lazy_helper
            // wipes the descriptor keys once the Tier 2 slot is populated (state -> 1).
            if (!ci.all_ephemeral)
                st.ephemeral = false;
            st.desc_rva = desc_rva;
            const size_t sidx = lazy_sites_.size();
            lazy_site_by_lea_rva_[st.lea_rva] = sidx;
            lazy_sites_.push_back(st);
        }
        for (const auto& es : ci.eh_sites) {
            PendingEhPatch p{};
            p.lea_rva = es.lea_rva;
            p.desc_rva = desc_rva;
            p.dst_reg = es.dst_reg;
            pending_eh_patches.push_back(p);
            ++eh_thunks_used;
        }
        if (ci.all_ephemeral)
            ++last_ephemeral_strings;
        ++last_lazy_strings;
    }

    if (lazy_strings_.empty())
        return;
    lazy_pool_start_ = pool_off;
    lazy_desc_end_ = desc_cur;
    lazy_slot_start_ = slot_cur;

    // Emit shared PIC lazy decryptors right at the start of sec_code (.textx).
    const uint32_t helper_base_rva = sec_code->VirtualAddress + textx_consumed;
    const uint32_t ndata_rva = sec_keys->VirtualAddress;

    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    asmjit::x86::Assembler a(&ch);

    asmjit::Label decrypt_core = a.newLabel();
    asmjit::Label eph_entry = a.newLabel();
    asmjit::Label ready_fast = a.newLabel();
    asmjit::Label spin_wait = a.newLabel();
    asmjit::Label do_decrypt = a.newLabel();

    // ---- lazy_helper(rcx = &LazyStrDesc) -> rax = slot_ptr ----
    // Offset 0: lea r11, [rip - (helper_base_rva + 7)]
    {
        const int32_t disp = -(int32_t)(helper_base_rva + 7u);
        uint8_t pic_lea[7] = {
            0x4C, 0x8D, 0x1D, (uint8_t)disp, (uint8_t)(disp >> 8), (uint8_t)(disp >> 16), (uint8_t)(disp >> 24)};
        a.embed(pic_lea, sizeof(pic_lea));
    }
    a.push(x86::rbx);
    a.push(x86::rsi);
    a.push(x86::rdi);
    a.push(x86::r12);
    a.push(x86::r13);
    a.push(x86::r14);
    a.push(x86::r15);

    a.mov(x86::r15, x86::rcx); // save desc ptr
    a.bind(spin_wait);
    a.mov(x86::eax, x86::dword_ptr(x86::r15, 20));
    a.cmp(x86::eax, 1);
    a.je(ready_fast);
    a.xor_(x86::eax, x86::eax);
    a.mov(x86::ecx, 2);
    a.lock().cmpxchg(x86::dword_ptr(x86::r15, 20), x86::ecx);
    a.jz(do_decrypt);
    a.cmp(x86::eax, 1);
    a.je(ready_fast);
    a.pause();
    a.jmp(spin_wait);

    a.bind(do_decrypt);
    // Compute mask = ((uint32_t)(r15 - r11) * lazy_tbl_mul_) ^ lazy_tbl_key_
    a.mov(x86::eax, x86::r15d);
    a.sub(x86::eax, x86::r11d);
    a.imul(x86::eax, x86::eax, (int32_t)lazy_tbl_mul_);
    a.xor_(x86::eax, (int32_t)lazy_tbl_key_);

    a.mov(x86::esi, x86::dword_ptr(x86::r15, 0));
    a.xor_(x86::esi, x86::eax);
    a.add(x86::rsi, x86::r11); // src ciphertext ptr in .rdata

    a.mov(x86::edx, x86::dword_ptr(x86::r15, 4));
    a.xor_(x86::edx, x86::eax);
    a.mov(x86::ecx, x86::edx);
    a.shr(x86::ecx, 24);
    a.and_(x86::edx, 0x00FFFFFF);

    a.mov(x86::ebx, x86::dword_ptr(x86::r15, 8));
    a.xor_(x86::ebx, x86::eax);
    a.mov(x86::r9d, x86::dword_ptr(x86::r15, 12));
    a.xor_(x86::r9d, x86::eax);

    a.mov(x86::edi, x86::dword_ptr(x86::r15, 16));
    a.add(x86::rdi, x86::r11);
    a.lea(x86::rdi, x86::qword_ptr(x86::rdi, (int32_t)ndata_rva)); // dst slot ptr
    a.push(x86::r15);
    a.push(x86::rdi);
    a.call(decrypt_core);
    a.pop(x86::rax);
    a.pop(x86::r15);

    // Wipe descriptor key fields immediately once decrypted to the cache slot.
    a.xor_(x86::ecx, x86::ecx);
    a.mov(x86::dword_ptr(x86::r15, 0), x86::ecx);
    a.mov(x86::dword_ptr(x86::r15, 4), x86::ecx);
    a.mov(x86::dword_ptr(x86::r15, 8), x86::ecx);
    a.mov(x86::dword_ptr(x86::r15, 12), x86::ecx);
    a.mov(x86::dword_ptr(x86::r15, 20), 1);

    a.pop(x86::r15);
    a.pop(x86::r14);
    a.pop(x86::r13);
    a.pop(x86::r12);
    a.pop(x86::rdi);
    a.pop(x86::rsi);
    a.pop(x86::rbx);
    a.ret();

    a.bind(ready_fast);
    a.mov(x86::eax, x86::dword_ptr(x86::r15, 16));
    a.add(x86::rax, x86::r11);
    a.lea(x86::rax, x86::qword_ptr(x86::rax, (int32_t)ndata_rva));
    a.pop(x86::r15);
    a.pop(x86::r14);
    a.pop(x86::r13);
    a.pop(x86::r12);
    a.pop(x86::rdi);
    a.pop(x86::rsi);
    a.pop(x86::rbx);
    a.ret();

    // ---- lazy_eph_helper(rcx = &LazyStrDesc, rdx = stack_buf) -> rax = stack_buf ----
    const uint32_t eph_off = (uint32_t)ch.textSection()->buffer().size();
    a.bind(eph_entry);
    {
        const int32_t disp = -(int32_t)(helper_base_rva + eph_off + 7u);
        uint8_t pic_lea[7] = {
            0x4C, 0x8D, 0x1D, (uint8_t)disp, (uint8_t)(disp >> 8), (uint8_t)(disp >> 16), (uint8_t)(disp >> 24)};
        a.embed(pic_lea, sizeof(pic_lea));
    }
    a.push(x86::rbx);
    a.push(x86::rsi);
    a.push(x86::rdi);
    a.push(x86::r12);
    a.push(x86::r13);
    a.push(x86::r14);
    a.push(x86::r15);

    a.mov(x86::r15, x86::rcx); // desc ptr
    a.mov(x86::rdi, x86::rdx); // ephemeral stack buffer
    asmjit::Label eph_bail = a.newLabel();
    a.cmp(x86::dword_ptr(x86::r15, 20), 0);
    a.jne(eph_bail);
    a.mov(x86::eax, x86::r15d);
    a.sub(x86::eax, x86::r11d);
    a.imul(x86::eax, x86::eax, (int32_t)lazy_tbl_mul_);
    a.xor_(x86::eax, (int32_t)lazy_tbl_key_);

    a.mov(x86::esi, x86::dword_ptr(x86::r15, 0));
    a.xor_(x86::esi, x86::eax);
    a.add(x86::rsi, x86::r11);

    a.mov(x86::edx, x86::dword_ptr(x86::r15, 4));
    a.xor_(x86::edx, x86::eax);
    a.mov(x86::ecx, x86::edx);
    a.shr(x86::ecx, 24);
    a.and_(x86::edx, 0x00FFFFFF);

    a.mov(x86::ebx, x86::dword_ptr(x86::r15, 8));
    a.xor_(x86::ebx, x86::eax);
    a.mov(x86::r9d, x86::dword_ptr(x86::r15, 12));
    a.xor_(x86::r9d, x86::eax);

    a.push(x86::r15);
    a.push(x86::rdi);
    a.call(decrypt_core);
    a.pop(x86::rax);
    a.pop(x86::r15);
    asmjit::Label eph_done = a.newLabel();
    a.jmp(eph_done);
    a.bind(eph_bail);
    a.mov(x86::byte_ptr(x86::rdi), 0);
    a.mov(x86::rax, x86::rdi);
    a.bind(eph_done);
    a.pop(x86::r15);
    a.pop(x86::r14);
    a.pop(x86::r13);
    a.pop(x86::r12);
    a.pop(x86::rdi);
    a.pop(x86::rsi);
    a.pop(x86::rbx);
    a.ret();

    // ---- decrypt_core(rsi=src, rdi=dst, edx=len, ecx=mode, ebx=key0, r9d=key1) ----
    a.bind(decrypt_core);
    {
        asmjit::Label m0_loop = a.newLabel();
        asmjit::Label m1_entry = a.newLabel(), m1_loop = a.newLabel(), m1_rnd = a.newLabel();
        asmjit::Label m2_entry = a.newLabel(), m2_loop = a.newLabel();
        asmjit::Label m3_entry = a.newLabel(), m3_loop = a.newLabel();
        asmjit::Label m4_entry = a.newLabel(), m4_loop = a.newLabel(), m4_rnd = a.newLabel();
        asmjit::Label done = a.newLabel();

        a.cmp(x86::ecx, 0xFF);
        asmjit::Label raw_copy = a.newLabel();
        a.je(raw_copy);
        a.cmp(x86::ecx, 1);
        a.je(m1_entry);
        a.cmp(x86::ecx, 2);
        a.je(m2_entry);
        a.cmp(x86::ecx, 3);
        a.je(m3_entry);
        a.cmp(x86::ecx, 4);
        a.je(m4_entry);

        // Mode 0
        a.xor_(x86::r8d, x86::r8d);
        a.bind(m0_loop);
        a.cmp(x86::r8d, x86::edx);
        a.jae(done);
        a.imul(x86::eax, x86::r8d, (int32_t)cipher_c_.m0);
        a.add(x86::eax, x86::ebx);
        a.xor_(x86::eax, x86::r9d);
        a.rol(x86::eax, lazy_str_rot_);
        a.imul(x86::eax, x86::eax, (int32_t)lazy_str_mul_);
        a.mov(x86::ecx, x86::eax);
        a.shr(x86::ecx, 16);
        a.xor_(x86::eax, x86::ecx);
        a.mov(x86::ecx, x86::eax);
        a.shr(x86::ecx, 8);
        a.xor_(x86::eax, x86::ecx);
        a.xor_(x86::al, x86::byte_ptr(x86::rsi, x86::r8));
        a.mov(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
        a.inc(x86::r8d);
        a.jmp(m0_loop);

        // Mode 1
        a.bind(m1_entry);
        a.xor_(x86::r8d, x86::r8d);
        a.bind(m1_loop);
        a.cmp(x86::r8d, x86::edx);
        a.jae(done);
        a.imul(x86::eax, x86::r8d, (int32_t)cipher_c_.m1);
        a.xor_(x86::eax, x86::ebx);
        a.imul(x86::ecx, x86::r8d, (int32_t)cipher_c_.m2);
        a.add(x86::ecx, x86::r9d);
        a.mov(x86::r12d, (int32_t)cipher_c_.m3);
        a.mov(x86::r15d, 3);
        a.bind(m1_rnd);
        a.mov(x86::r13d, x86::ecx);
        a.shl(x86::r13d, 4);
        a.mov(x86::r14d, x86::ecx);
        a.shr(x86::r14d, 5);
        a.xor_(x86::r13d, x86::r14d);
        a.add(x86::r13d, x86::ecx);
        a.mov(x86::r14d, x86::r12d);
        a.add(x86::r14d, x86::ebx);
        a.xor_(x86::r13d, x86::r14d);
        a.add(x86::eax, x86::r13d);
        a.add(x86::r12d, (int32_t)cipher_c_.m3);
        a.mov(x86::r13d, x86::eax);
        a.shl(x86::r13d, 4);
        a.mov(x86::r14d, x86::eax);
        a.shr(x86::r14d, 5);
        a.xor_(x86::r13d, x86::r14d);
        a.add(x86::r13d, x86::eax);
        a.mov(x86::r14d, x86::r12d);
        a.add(x86::r14d, x86::r9d);
        a.xor_(x86::r13d, x86::r14d);
        a.add(x86::ecx, x86::r13d);
        a.dec(x86::r15d);
        a.jnz(m1_rnd);
        a.mov(x86::r13d, x86::eax);
        a.shr(x86::r13d, 16);
        a.xor_(x86::eax, x86::ecx);
        a.xor_(x86::eax, x86::r13d);
        a.xor_(x86::al, x86::byte_ptr(x86::rsi, x86::r8));
        a.mov(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
        a.inc(x86::r8d);
        a.jmp(m1_loop);

        // Mode 2
        a.bind(m2_entry);
        a.xor_(x86::r8d, x86::r8d);
        a.bind(m2_loop);
        a.cmp(x86::r8d, x86::edx);
        a.jae(done);
        a.imul(x86::eax, x86::r8d, (int32_t)cipher_c_.m4);
        a.add(x86::eax, x86::ebx);
        a.mov(x86::ecx, x86::eax);
        a.shr(x86::ecx, 16);
        a.xor_(x86::ecx, x86::eax);
        a.imul(x86::eax, x86::r8d, (int32_t)cipher_c_.m5);
        a.xor_(x86::eax, x86::r9d);
        a.mov(x86::r13d, x86::eax);
        a.shr(x86::r13d, 13);
        a.xor_(x86::r13d, x86::eax);
        a.movzx(x86::eax, x86::byte_ptr(x86::rsi, x86::r8));
        a.imul(x86::eax, x86::eax, (int32_t)(uint32_t)lazy_aff_inv_);
        a.sub(x86::al, x86::cl);
        a.xor_(x86::al, x86::r13b);
        a.mov(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
        a.inc(x86::r8d);
        a.jmp(m2_loop);

        // Mode 3
        a.bind(m3_entry);
        a.mov(x86::r12d, x86::r9d);
        a.rol(x86::r12d, 13);
        a.xor_(x86::r12d, x86::ebx);
        a.xor_(x86::r8d, x86::r8d);
        a.bind(m3_loop);
        a.cmp(x86::r8d, x86::edx);
        a.jae(done);
        a.mov(x86::eax, x86::r12d);
        a.add(x86::eax, x86::r8d);
        a.add(x86::eax, (int32_t)cipher_c_.m6);
        a.rol(x86::eax, 7);
        a.imul(x86::eax, x86::eax, (int32_t)cipher_c_.m2);
        a.mov(x86::ecx, x86::eax);
        a.shr(x86::ecx, 16);
        a.xor_(x86::ecx, x86::eax);
        a.mov(x86::r13d, x86::r12d);
        a.shr(x86::r13d, 8);
        a.movzx(x86::eax, x86::byte_ptr(x86::rsi, x86::r8));
        a.mov(x86::r14d, x86::eax);
        a.xor_(x86::al, x86::r13b);
        a.sub(x86::al, x86::cl);
        a.mov(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
        a.xor_(x86::r12d, x86::r14d);
        a.rol(x86::r12d, 5);
        a.add(x86::r12d, x86::r9d);
        a.inc(x86::r8d);
        a.jmp(m3_loop);

        // Mode 4
        a.bind(m4_entry);
        a.mov(x86::r12d, x86::ebx);
        a.xor_(x86::r12d, (int32_t)cipher_c_.f0);
        a.mov(x86::r13d, x86::r9d);
        a.add(x86::r13d, (int32_t)cipher_c_.f1);
        a.xor_(x86::r8d, x86::r8d);
        a.bind(m4_loop);
        a.cmp(x86::r8d, x86::edx);
        a.jae(done);
        a.imul(x86::r14d, x86::r8d, (int32_t)cipher_c_.m0);
        a.add(x86::r14d, x86::r12d);
        a.imul(x86::r15d, x86::r8d, (int32_t)cipher_c_.m1);
        a.xor_(x86::r15d, x86::r13d);
        a.mov(x86::ecx, 4);
        a.bind(m4_rnd);
        a.mov(x86::eax, x86::r15d);
        a.rol(x86::eax, 7);
        a.imul(x86::eax, x86::eax, (int32_t)cipher_c_.m7);
        a.add(x86::eax, x86::r15d);
        a.xor_(x86::r14d, x86::eax);
        a.xchg(x86::r14d, x86::r15d);
        a.dec(x86::ecx);
        a.jnz(m4_rnd);
        a.mov(x86::eax, x86::r14d);
        a.shr(x86::eax, 16);
        a.xor_(x86::eax, x86::r14d);
        a.mov(x86::ecx, x86::r15d);
        a.shr(x86::ecx, 8);
        a.xor_(x86::eax, x86::ecx);
        a.movzx(x86::ecx, x86::byte_ptr(x86::rsi, x86::r8));
        a.push(x86::rcx);
        a.imul(x86::ecx, x86::ecx, (int32_t)(uint32_t)lazy_aff_inv_);
        a.xor_(x86::cl, x86::al);
        a.mov(x86::byte_ptr(x86::rdi, x86::r8), x86::cl);
        a.pop(x86::rax);
        a.rol(x86::r12d, 9);
        a.add(x86::r12d, x86::eax);
        a.imul(x86::eax, x86::r12d, (int32_t)cipher_c_.m4);
        a.ror(x86::r13d, 7);
        a.xor_(x86::r13d, x86::eax);
        a.inc(x86::r8d);
        a.jmp(m4_loop);

        a.bind(raw_copy);
        a.mov(x86::ecx, x86::edx);
        a.cld();
        a.rep().movsb();

        a.bind(done);
        a.ret();
    }

    // Emit out-of-line Tier 2 thunks for skipped FH4/EH LEA sites (stack-aligned, preserves all GPRs & RFLAGS).
    static const x86::Gp kEhSaveRegs[10] = {x86::rax, x86::rcx, x86::rdx, x86::rbx, x86::rsi,
                                            x86::rdi, x86::r8,  x86::r9,  x86::r10, x86::r11};
    for (auto& ep : pending_eh_patches) {
        const x86::Gp dst_gp = resolve_reg(ep.dst_reg);
        if (!dst_gp.isValid() || !dst_gp.isGpq() || dst_gp.id() == x86::rsp.id())
            continue;
        int saved_slot = -1;
        for (int k = 0; k < 10; ++k) {
            if (dst_gp.id() == kEhSaveRegs[k].id()) {
                saved_slot = 9 - k;
                break;
            }
        }
        ep.thunk_off = (uint32_t)ch.textSection()->buffer().size();
        a.pushfq();
        for (int k = 0; k < 10; ++k)
            a.push(kEhSaveRegs[k]);
        a.push(x86::rbp);
        a.mov(x86::rbp, x86::rsp);
        a.and_(x86::rsp, -16);
        a.sub(x86::rsp, 0x20);
        ep.lea_desc_off = (uint32_t)ch.textSection()->buffer().size();
        {
            const uint8_t lea_ph[7] = {0x48, 0x8D, 0x0D, 0, 0, 0, 0};
            a.embed(lea_ph, sizeof(lea_ph));
        }
        ep.call_hlp_off = (uint32_t)ch.textSection()->buffer().size();
        {
            const uint8_t call_ph[5] = {0xE8, 0, 0, 0, 0};
            a.embed(call_ph, sizeof(call_ph));
        }
        a.mov(x86::rsp, x86::rbp);
        a.pop(x86::rbp);
        if (saved_slot >= 0) {
            a.mov(x86::qword_ptr(x86::rsp, saved_slot * 8), x86::rax);
        } else {
            a.mov(dst_gp, x86::rax);
        }
        for (int k = 9; k >= 0; --k)
            a.pop(kEhSaveRegs[k]);
        a.popfq();
        a.ret();
    }

    const uint8_t* hbytes = ch.textSection()->buffer().data();
    const size_t hsz = ch.textSection()->buffer().size();
    const uint32_t aligned_hsz = (uint32_t)((hsz + 15u) & ~15ull);
    if ((uint64_t)textx_consumed + aligned_hsz > sec_code->SizeOfRawData ||
        (uint64_t)helper_base_rva + aligned_hsz > buf_sz) {
        // Restore .rdata bytes if code section has no room for the runtime helpers.
        for (const auto& m : lazy_strings_) {
            vector<uint8_t> tmp(m.blen);
            decrypt_str_bytes(tmp.data(), buf + m.rva, m.blen, m.mode, m.key0, m.key1);
            memcpy(buf + m.rva, tmp.data(), m.blen);
        }
        lazy_strings_.clear();
        lazy_sites_.clear();
        lazy_site_by_lea_rva_.clear();
        lazy_str_spans_.clear();
        lazy_by_rva_.clear();
        lazy_pool_start_ = 0;
        lazy_desc_end_ = 0;
        lazy_slot_start_ = 0;
        last_lazy_strings = 0;
        last_ephemeral_strings = 0;
        return;
    }
    memcpy(buf + helper_base_rva, hbytes, hsz);
    lazy_helper_rva_ = helper_base_rva;
    lazy_eph_helper_rva_ = helper_base_rva + eph_off;
    textx_consumed += aligned_hsz;

    // Patch EH thunk RIP-relative displacements and replace each 7-byte LEA in .text with E8 rel32; 90; 90.
    for (const auto& ep : pending_eh_patches) {
        if (ep.call_hlp_off == 0u)
            continue;
        const uint32_t thunk_rva = helper_base_rva + ep.thunk_off;
        const int64_t desc_disp64 = (int64_t)ep.desc_rva - (int64_t)(helper_base_rva + ep.lea_desc_off + 7u);
        const int64_t hlp_disp64 = (int64_t)lazy_helper_rva_ - (int64_t)(helper_base_rva + ep.call_hlp_off + 5u);
        const int64_t call_disp64 = (int64_t)thunk_rva - (int64_t)(ep.lea_rva + 5u);
        if (desc_disp64 < INT32_MIN || desc_disp64 > INT32_MAX || hlp_disp64 < INT32_MIN || hlp_disp64 > INT32_MAX ||
            call_disp64 < INT32_MIN || call_disp64 > INT32_MAX)
            continue;
        const int32_t desc_disp = (int32_t)desc_disp64;
        const int32_t hlp_disp = (int32_t)hlp_disp64;
        const int32_t call_disp = (int32_t)call_disp64;
        memcpy(buf + helper_base_rva + ep.lea_desc_off + 3u, &desc_disp, sizeof(desc_disp));
        memcpy(buf + helper_base_rva + ep.call_hlp_off + 1u, &hlp_disp, sizeof(hlp_disp));
        uint8_t patch[7] = {0xE8,
                            (uint8_t)call_disp,
                            (uint8_t)(call_disp >> 8),
                            (uint8_t)(call_disp >> 16),
                            (uint8_t)(call_disp >> 24),
                            0x90,
                            0x90};
        memcpy(buf + ep.lea_rva, patch, sizeof(patch));
    }

    dbg_log("[dbg] prepare_lazy_strings: %u lazy (%u ephemeral call-scoped, %zu EH sites), helper_sz=%zu @ 0x%08X\n",
            last_lazy_strings, last_ephemeral_strings, pending_eh_patches.size(), hsz, lazy_helper_rva_);
}

bool Ent8Engine::rewrite_lazy_strings_in_func(vector<CodeUnit>::iterator& func) {
    if (lazy_helper_rva_ == 0 || lazy_site_by_lea_rva_.empty())
        return false;
    uint8_t* const buf = pe->buffer()->data();
    const uint64_t fb = (uint64_t)buf;
    bool changed = false;

    unordered_set<int> branch_targets;
    for (const auto& ins : func->instructions) {
        if (ins.has_reloc && ins.relative.target_op_id != -1)
            branch_targets.insert(ins.relative.target_op_id);
    }

    auto make_rel_insn = [&](int fid, int bid, const uint8_t* raw, size_t len, uint8_t rel_off, uint64_t target_va,
                             ZydisMnemonic mn) -> CodeInsn {
        CodeInsn ni{};
        ni.load(fid, raw, len);
        ni.block_id = bid;
        ni.orig_va = 0; // invisible to mutation/VM passes
        ni.has_reloc = true;
        ni.is_ctrl_xfer = false; // direct disp32 relocation via data_target_va
        ni.relative.offset = rel_off;
        ni.relative.size = 32;
        ni.relative.target_op_id = -1;
        ni.relative.target_unit_id = -1;
        ni.data_target_va = target_va;
        ni.decoded->info.length = (ZyanU8)len;
        ni.decoded->info.mnemonic = mn;
        return ni;
    };

    auto make_plain_insn = [&](int fid, int bid, initializer_list<uint8_t> bytes) -> CodeInsn {
        CodeInsn ni{};
        ni.load(fid, bytes);
        ni.block_id = bid;
        ni.orig_va = 0;
        ni.has_reloc = false;
        ni.is_ctrl_xfer = false;
        ni.data_target_va = 0;
        return ni;
    };

    for (size_t i = 0; i < func->instructions.size(); ++i) {
        const auto& ins = func->instructions[i];
        if (ins.orig_va == 0)
            continue;
        const uint32_t irva = (uint32_t)(ins.orig_va - fb);
        auto sit = lazy_site_by_lea_rva_.find(irva);
        if (sit == lazy_site_by_lea_rva_.end())
            continue;
        const LazyStrSite st = lazy_sites_[sit->second];
        if (!ins.decoded || ins.decoded->info.mnemonic != ZYDIS_MNEMONIC_LEA || ins.decoded->info.operand_count < 1 ||
            ins.decoded->operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER)
            continue;

        const auto dst_reg = ins.decoded->operands[0].reg.value;
        const int bid = ins.block_id;
        const int preserved_id = ins.op_id;

        // Check Tier 1 ephemeral rewrite: LEA arg_reg, [str] ... CALL [iat_rva] or verified direct CALL rel32.
        if (st.ephemeral && st.call_rva != 0 && dst_reg == arg_zydis_reg(st.arg_reg_idx)) {
            bool stack_arg_hazard = false;
            const size_t scan_lo = (i >= 48u ? i - 48u : 0u);
            for (size_t pk = i; pk > scan_lo;) {
                --pk;
                if (func->instructions[pk].orig_va == 0)
                    continue;
                const auto* zpk = func->instructions[pk].decoded;
                if (!zpk) {
                    stack_arg_hazard = true;
                    break;
                }
                if (zpk->info.meta.category == ZYDIS_CATEGORY_CALL || zpk->info.meta.category == ZYDIS_CATEGORY_RET)
                    break;
                if (insn_writes_stack_arg_slot(zpk)) {
                    stack_arg_hazard = true;
                    break;
                }
            }
            size_t call_idx = SIZE_MAX;
            if (!stack_arg_hazard) {
                for (size_t j = i + 1u; j < func->instructions.size() && j <= i + 6u; ++j) {
                    if (func->instructions[j].block_id != bid)
                        break;
                    if (func->instructions[j].orig_va == fb + st.call_rva) {
                        call_idx = j;
                        break;
                    }
                    if (branch_targets.count(func->instructions[j].op_id))
                        break;
                    if (func->instructions[j].orig_va != 0 &&
                        (insn_touches_arg_reg(func->instructions[j].decoded, st.arg_reg_idx) ||
                         insn_writes_stack_arg_slot(func->instructions[j].decoded)))
                        break;
                }
            }
            if (call_idx != SIZE_MAX) {
                const int call_id = func->instructions[call_idx].op_id;
                const bool is_tail_jmp = func->instructions[call_idx].decoded &&
                                         func->instructions[call_idx].decoded->info.mnemonic == ZYDIS_MNEMONIC_JMP;
                const uint32_t aligned_buf = (st.blen + 15u) & ~15u;
                const uint32_t frame_sz = 0x50u + aligned_buf;

                asmjit::CodeHolder ch;
                ch.init(rt.environment());
                asmjit::x86::Assembler a(&ch);
                a.push(x86::rbx);
                a.mov(x86::rbx, x86::rsp);
                a.and_(x86::rsp, -16);
                a.sub(x86::rsp, (int32_t)frame_sz);
                a.mov(x86::qword_ptr(x86::rsp, 0x20), x86::rcx);
                a.mov(x86::qword_ptr(x86::rsp, 0x28), x86::rdx);
                a.mov(x86::qword_ptr(x86::rsp, 0x30), x86::r8);
                a.mov(x86::qword_ptr(x86::rsp, 0x38), x86::r9);
                a.mov(x86::qword_ptr(x86::rsp, 0x40), x86::rax);
                const size_t lea_desc_off = ch.textSection()->buffer().size();
                a.lea(x86::rcx, x86::qword_ptr(x86::rip, 0));
                a.lea(x86::rdx, x86::qword_ptr(x86::rsp, 0x50));
                const size_t call_eph_off = ch.textSection()->buffer().size();
                a.call(x86::qword_ptr(x86::rip, 0)); // placeholder patched to E8 rel32 below
                a.mov(x86::rcx, x86::qword_ptr(x86::rsp, 0x20));
                a.mov(x86::rdx, x86::qword_ptr(x86::rsp, 0x28));
                a.mov(x86::r8, x86::qword_ptr(x86::rsp, 0x30));
                a.mov(x86::r9, x86::qword_ptr(x86::rsp, 0x38));
                a.mov(x86::rax, x86::qword_ptr(x86::rsp, 0x40));
                a.lea(arg_asmjit_reg(st.arg_reg_idx), x86::qword_ptr(x86::rsp, 0x50));
                const size_t call_tgt_off = ch.textSection()->buffer().size();
                a.call(x86::qword_ptr(x86::rip, 0)); // patched to IAT FF15 or direct E8 rel32 below
                a.push(x86::rax);
                a.push(x86::rdx);
                a.push(x86::rdi);
                a.push(x86::rcx);
                a.cld();
                a.lea(x86::rdi, x86::qword_ptr(x86::rsp, 0x70));
                a.mov(x86::ecx, (int32_t)st.blen);
                a.xor_(x86::eax, x86::eax);
                a.rep().stosb();
                a.pop(x86::rcx);
                a.pop(x86::rdi);
                a.pop(x86::rdx);
                a.pop(x86::rax);
                a.mov(x86::rsp, x86::rbx);
                a.pop(x86::rbx);
                if (is_tail_jmp)
                    a.ret();

                const uint8_t* raw = ch.textSection()->buffer().data();
                const size_t rsz = ch.textSection()->buffer().size();
                vector<CodeInsn> thunk;
                size_t cur = 0;
                while (cur < rsz) {
                    if (cur == lea_desc_off) {
                        uint8_t b[7] = {0x48, 0x8D, 0x0D, 0, 0, 0, 0};
                        thunk.push_back(
                            make_rel_insn(func->unit_id, bid, b, 7, 3, fb + st.desc_rva, ZYDIS_MNEMONIC_LEA));
                        cur += 7;
                    } else if (cur == call_eph_off) {
                        uint8_t b[5] = {0xE8, 0, 0, 0, 0};
                        thunk.push_back(
                            make_rel_insn(func->unit_id, bid, b, 5, 1, fb + lazy_eph_helper_rva_, ZYDIS_MNEMONIC_CALL));
                        cur += 6; // skip the 6-byte placeholder call [rip+0]
                    } else if (cur == call_tgt_off) {
                        if (st.direct_call_rva != 0u) {
                            uint8_t b[5] = {0xE8, 0, 0, 0, 0};
                            thunk.push_back(make_rel_insn(func->unit_id, bid, b, 5, 1, fb + st.direct_call_rva,
                                                          ZYDIS_MNEMONIC_CALL));
                        } else {
                            uint8_t b[6] = {0xFF, 0x15, 0, 0, 0, 0};
                            thunk.push_back(
                                make_rel_insn(func->unit_id, bid, b, 6, 2, fb + st.iat_rva, ZYDIS_MNEMONIC_CALL));
                        }
                        cur += 6;
                    } else {
                        DecodedInsn d{};
                        if (!fast_decode(raw + cur, rsz - cur, 0, d) || d.info.length == 0)
                            break;
                        CodeInsn ni{};
                        ni.load(func->unit_id, raw + cur, d.info.length);
                        ni.block_id = bid;
                        ni.orig_va = 0;
                        thunk.push_back(move(ni));
                        cur += d.info.length;
                    }
                }
                if (cur == rsz && !thunk.empty()) {
                    // Replace LEA with NOP preserving its op_id (for branch targets).
                    CodeInsn nop_ins = make_plain_insn(func->unit_id, bid, {0x90});
                    nop_ins.op_id = preserved_id;
                    func->instructions[i] = move(nop_ins);

                    thunk.front().op_id = call_id;
                    func->instructions.erase(func->instructions.begin() + (ptrdiff_t)call_idx);
                    func->instructions.insert(func->instructions.begin() + (ptrdiff_t)call_idx,
                                              make_move_iterator(thunk.begin()), make_move_iterator(thunk.end()));
                    {
                        lock_guard<mutex> lk(lazy_mtx_);
                        lazy_rewritten_rvas_.insert(st.lea_rva);
                    }
                    changed = true;
                    continue;
                }
            }
            // If Tier 1 couldn't be tightly paired after CFF and the string has no Tier 2 cache slot, roll back!
            lock_guard<mutex> lk(lazy_mtx_);
            auto mit = lazy_by_rva_.find(st.str_rva);
            if (mit != lazy_by_rva_.end() && lazy_strings_[mit->second].slot_off == 0u) {
                auto& m = lazy_strings_[mit->second];
                if (!m.rolled_back) {
                    vector<uint8_t> plain(m.blen);
                    decrypt_str_bytes(plain.data(), buf + m.rva, m.blen, m.mode, m.key0, m.key1);
                    memcpy(buf + m.rva, plain.data(), m.blen);
                    m.rolled_back = true;
                    const uint32_t mask = (m.desc_rva * lazy_tbl_mul_) ^ lazy_tbl_key_;
                    LazyStrDesc d{};
                    d.m_rva = m.rva ^ mask;
                    d.m_len_mode = ((m.blen & 0x00FFFFFFu) | (0xFFu << 24)) ^ mask;
                    d.slot_off = m.slot_off;
                    memcpy(buf + m.desc_rva, &d, sizeof(d));
                }
                continue;
            }
        }

        // Tier 2 rewrite: LEA dst64, [rip + disp32] -> preserve flags/regs, call lazy_helper(&desc), move rax -> dst64.
        const x86::Gp dst_gp = resolve_reg(dst_reg);
        if (!dst_gp.isValid() || !dst_gp.isGpq() || dst_gp.id() == x86::rsp.id())
            continue;

        static const x86::Gp kSaveRegs[10] = {x86::rax, x86::rcx, x86::rdx, x86::rbx, x86::rsi,
                                              x86::rdi, x86::r8,  x86::r9,  x86::r10, x86::r11};
        int saved_slot = -1;
        for (int k = 0; k < 10; ++k) {
            if (dst_gp.id() == kSaveRegs[k].id()) {
                saved_slot = 9 - k; // offset in qwords from rsp after all 10 pushes
                break;
            }
        }

        auto& ch = acquire_code_holder();
        asmjit::x86::Assembler a(&ch);
        a.pushfq();
        for (int k = 0; k < 10; ++k)
            a.push(kSaveRegs[k]);
        const size_t lea_desc_off = ch.textSection()->buffer().size();
        a.lea(x86::rcx, x86::qword_ptr(x86::rip, 0));
        const size_t call_hlp_off = ch.textSection()->buffer().size();
        a.call(x86::qword_ptr(x86::rip, 0)); // placeholder patched to E8 rel32
        if (saved_slot >= 0) {
            a.mov(x86::qword_ptr(x86::rsp, saved_slot * 8), x86::rax);
        } else {
            a.mov(dst_gp, x86::rax);
        }
        for (int k = 9; k >= 0; --k)
            a.pop(kSaveRegs[k]);
        a.popfq();

        const uint8_t* raw = ch.textSection()->buffer().data();
        const size_t rsz = ch.textSection()->buffer().size();
        vector<CodeInsn> thunk;
        size_t cur = 0;
        while (cur < rsz) {
            if (cur == lea_desc_off) {
                uint8_t b[7] = {0x48, 0x8D, 0x0D, 0, 0, 0, 0};
                thunk.push_back(make_rel_insn(func->unit_id, bid, b, 7, 3, fb + st.desc_rva, ZYDIS_MNEMONIC_LEA));
                cur += 7;
            } else if (cur == call_hlp_off) {
                uint8_t b[5] = {0xE8, 0, 0, 0, 0};
                thunk.push_back(make_rel_insn(func->unit_id, bid, b, 5, 1, fb + lazy_helper_rva_, ZYDIS_MNEMONIC_CALL));
                cur += 6;
            } else {
                DecodedInsn d{};
                if (!fast_decode(raw + cur, rsz - cur, 0, d) || d.info.length == 0)
                    break;
                CodeInsn ni{};
                ni.load(func->unit_id, raw + cur, d.info.length);
                ni.block_id = bid;
                ni.orig_va = 0;
                thunk.push_back(move(ni));
                cur += d.info.length;
            }
        }
        if (cur == rsz && !thunk.empty()) {
            thunk.front().op_id = preserved_id;
            const size_t tlen = thunk.size();
            func->instructions.erase(func->instructions.begin() + (ptrdiff_t)i);
            func->instructions.insert(func->instructions.begin() + (ptrdiff_t)i, make_move_iterator(thunk.begin()),
                                      make_move_iterator(thunk.end()));
            {
                lock_guard<mutex> lk(lazy_mtx_);
                lazy_rewritten_rvas_.insert(st.lea_rva);
            }
            changed = true;
            i += tlen - 1u;
        }
    }
    return changed;
}

void Ent8Engine::rollback_lazy_strings_for_func(const CodeUnit& fn) {
    if (lazy_strings_.empty() || !pe)
        return;
    uint8_t* buf = pe->buffer()->data();
    auto* sec_text = pe->section(".text");
    if (!sec_text)
        return;
    const uint32_t fn_start = sec_text->VirtualAddress + fn.offset;
    const uint32_t fn_end = fn_start + fn.size;
    lock_guard<mutex> lk(lazy_mtx_);
    for (const auto& st : lazy_sites_) {
        if (st.lea_rva >= fn_start && st.lea_rva < fn_end) {
            auto mit = lazy_by_rva_.find(st.str_rva);
            if (mit != lazy_by_rva_.end() && !lazy_strings_[mit->second].rolled_back) {
                auto& m = lazy_strings_[mit->second];
                vector<uint8_t> plain(m.blen);
                decrypt_str_bytes(plain.data(), buf + m.rva, m.blen, m.mode, m.key0, m.key1);
                memcpy(buf + m.rva, plain.data(), m.blen);
                m.rolled_back = true;
                if (m.desc_rva != 0 && m.desc_rva + sizeof(LazyStrDesc) <= pe->buffer()->size()) {
                    const uint32_t mask = (m.desc_rva * lazy_tbl_mul_) ^ lazy_tbl_key_;
                    LazyStrDesc d{};
                    d.m_rva = m.rva ^ mask;
                    d.m_len_mode = ((m.blen & 0x00FFFFFFu) | (0xFFu << 24)) ^ mask;
                    d.slot_off = m.slot_off;
                    memcpy(buf + m.desc_rva, &d, sizeof(d));
                }
            }
        }
    }
}
