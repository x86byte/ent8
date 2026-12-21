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
#include "ent8/Support/ent8_Macros.hpp"
#include "ent8/Analysis/semantic_bridge.hpp"
#include <bit>
#include <set>
#include <chrono>
#include <algorithm>
#include <random>
#include <string>
#include <intrin.h>
#include <Windows.h>
#include <eh.h>

using namespace std;

atomic<int> obfuscator::instruction_id{0};
int obfuscator::function_iterator = 0;

static inline const ZydisDecoder* get_tl_engine_decoder() {
    thread_local ZydisDecoder tl_dec{};
    thread_local bool tl_ok = false;
    if (!tl_ok) {
        if (!ZYAN_SUCCESS(ZydisDecoderInit(&tl_dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
            throw runtime_error("decoder init failed");
        tl_ok = true;
    }
    return &tl_dec;
}

static thread_local const FuncAnalysis* g_tl_active_fa = nullptr;
static thread_local int g_tl_active_fa_fid = -1;

obfuscator::obfuscator(PeFile* pe) : pe(pe) {
    (void)get_tl_engine_decoder();
    seal_hash_basis_ = ent8_rand32() | 0x01010101u;
    if (seal_hash_basis_ == 0x811C9DC5u)
        seal_hash_basis_ ^= 0x9E3779B9u;
    seal_hash_prime_ = (ent8_rand32() | 0x01000001u);
    if (seal_hash_prime_ == 0x01000193u)
        seal_hash_prime_ ^= 0x02040810u;
    seal_mask_mul_ = (ent8_rand32() | 0x01000001u);
    seal_hash_rot_ = (uint8_t)(1u + (ent8_rand32() % 29u));
}

uint32_t obfuscator::keyed_hash_span(const uint8_t* p, size_t n) const {
    uint32_t h = seal_hash_basis_;
    for (size_t i = 0; i < n; ++i) {
        h ^= p[i];
        h *= seal_hash_prime_;
        h = _rotl(h, seal_hash_rot_);
    }

    return h;
}

uint32_t obfuscator::keyed_hash_cstr(const char* s) const {
    uint32_t h = seal_hash_basis_;
    for (; *s; ++s) {
        h ^= (uint8_t)*s;
        h *= seal_hash_prime_;
        h = _rotl(h, seal_hash_rot_);
    }

    return h;
}

void obfuscator::keyed_mix32(uint32_t& h, uint32_t v) const {
    h ^= v;
    h *= seal_hash_prime_;
    h = _rotl(h, seal_hash_rot_);
}

uint32_t obfuscator::seal_domain_mask(uint32_t salt, uint32_t domain) const {
    uint32_t m = salt ^ domain;
    m *= seal_mask_mul_;
    return _rotl(m, seal_hash_rot_);
}

int obfuscator::alloc_inst_id() {
    thread_local int tl_next = 0;
    thread_local int tl_end = 0;
    if (tl_next >= tl_end) {
        tl_next = instruction_id.fetch_add(1024, memory_order_relaxed);
        tl_end = tl_next + 1024;
    }
    return tl_next++;
}

struct DecodedArena {
    static constexpr size_t kSlabCap = 1024u;
    vector<unique_ptr<obfuscator::DecodedInsn[]>> slabs;
    size_t slab_idx = 0;
    size_t slot_idx = 0;

    obfuscator::DecodedInsn* alloc() {
        if (slab_idx >= slabs.size())
            slabs.push_back(make_unique<obfuscator::DecodedInsn[]>(kSlabCap));
        auto* p = &slabs[slab_idx][slot_idx++];
        if (slot_idx == kSlabCap) {
            ++slab_idx;
            slot_idx = 0;
        }
        return p;
    }

    void reset() {
        slab_idx = 0;
        slot_idx = 0;
        if (slabs.size() > 1u)
            slabs.resize(1u);
    }
};

static thread_local DecodedArena g_tl_decoded_arena;

obfuscator::DecodedInsn* obfuscator::alloc_decoded() {
    return g_tl_decoded_arena.alloc();
}

void obfuscator::reset_decoded_arena() {
    g_tl_decoded_arena.reset();
}

void obfuscator::set_active_fa(const FuncAnalysis* fa, int fid) {
    g_tl_active_fa = fa;
    g_tl_active_fa_fid = fid;
}

const FuncAnalysis* obfuscator::get_active_fa(int fid) const {
    return (g_tl_active_fa && g_tl_active_fa_fid == fid) ? g_tl_active_fa : nullptr;
}

asmjit::CodeHolder& obfuscator::acquire_code_holder() {
    thread_local asmjit::CodeHolder tl_ch;
    bool hard_reset = false;
    if (tl_ch.isInitialized() && tl_ch.sectionCount() > 0 && tl_ch.textSection())
        hard_reset = (tl_ch.textSection()->buffer().capacity() > 262144u);
    tl_ch.reset(hard_reset ? asmjit::ResetPolicy::kHard : asmjit::ResetPolicy::kSoft);
    tl_ch.init(rt.environment());
    return tl_ch;
}

bool obfuscator::fast_decode(const uint8_t* ptr, size_t len, uint64_t /*va*/, DecodedInsn& out) {
    return ZYAN_SUCCESS(ZydisDecoderDecodeFull(get_tl_engine_decoder(), ptr, len, &out.info, out.operands));
}

static inline bool fast_decode_insn(const uint8_t* ptr, size_t len, uint64_t va, obfuscator::DecodedInsn& out) {
    return obfuscator::fast_decode(ptr, len, va, out);
}

size_t obfuscator::find_func_idx(int fid) const {
    if (functions.empty())
        return 0u;
    const int64_t delta = (int64_t)fid - (int64_t)functions[0].func_id;
    if (delta >= 0 && (size_t)delta < functions.size() && functions[(size_t)delta].func_id == fid)
        return (size_t)delta;
    auto it = lower_bound(functions.begin(), functions.end(), fid,
                          [](const function_t& fn, int id) { return fn.func_id < id; });
    if (it != functions.end() && it->func_id == fid)
        return (size_t)(it - functions.begin());
    return functions.size();
}

int32_t obfuscator::lookup_fast_slot(const function_t& fn, int iid) {
    auto it = lower_bound(fn.fast_inst_lut.begin(), fn.fast_inst_lut.end(), iid,
                          [](const pair<int32_t, uint32_t>& kv, int id) { return kv.first < id; });
    if (it != fn.fast_inst_lut.end() && it->first == iid)
        return (int32_t)it->second;
    return -1;
}

void obfuscator::register_function_table(vector<PdbReader::FuncInfo> syms) {
    auto* sec = pe->section(".text");
    if (!sec)
        throw runtime_error("no .text section");
    uint8_t* buf = pe->buffer()->data();
    const uint64_t fb = (uint64_t)buf;
    const uint64_t image_base = fb;
    auto* opt = &pe->nt()->OptionalHeader;
    auto* sec_rdata = (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) ? pe->section(".rdata") : nullptr;
    const uint32_t buf_sz = (uint32_t)pe->buffer()->size();
    if ((uint64_t)sec->VirtualAddress >= buf_sz)
        throw runtime_error("register_function_table: .text outside image buffer");
    const uint64_t sec_va_end =
        min<uint64_t>(buf_sz, (uint64_t)sec->VirtualAddress + max(sec->Misc.VirtualSize, sec->SizeOfRawData));
    const uint32_t rd_start = (sec_rdata && sec_rdata->VirtualAddress < buf_sz) ? sec_rdata->VirtualAddress : 0u;
    const uint32_t rd_span = (sec_rdata && sec_rdata->VirtualAddress < buf_sz)
                                 ? min(sec_rdata->Misc.VirtualSize, sec_rdata->SizeOfRawData)
                                 : 0u;
    const uint32_t rd_end = (sec_rdata && sec_rdata->VirtualAddress < buf_sz)
                                ? (uint32_t)min<uint64_t>(buf_sz, (uint64_t)rd_start + rd_span)
                                : 0u;

    auto is_printable_ascii = [](uint8_t c) -> bool {
        return (c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t';
    };
    auto classify_priority = [&](uint32_t rva, uint32_t blen) -> int {
        const char* p = reinterpret_cast<const char*>(buf + rva);
        if (blen >= 7 && (memcmp(p, "/rustc/", 7) == 0 || memcmp(p, "library\\", 8) == 0))
            return 1;
        for (uint32_t k = 0; k + 3 <= blen; ++k) {
            if (memcmp(p + k, ".rs", 3) == 0)
                return 1;
            if (k + 6 <= blen && memcmp(p + k, "cargo\\", 6) == 0)
                return 1;
            if (k + 6 <= blen && (memcmp(p + k, "core::", 6) == 0 || memcmp(p + k, "std::", 5) == 0))
                return 1;
            if (k + 7 <= blen && memcmp(p + k, "alloc::", 7) == 0)
                return 1;
        }
        return 0;
    };
    unordered_set<uint32_t> seen_str_starts;

    auto process_decoded_fn = [&](function_t& fn, const vector<instruction_t>& tmp) {
        if (tmp.empty()) {
            fn.has_jumptables = true;
            return;
        }
        fn.first_runtime_va = tmp.front().runtime_address;
        fn.first_inst_id = tmp.front().inst_id;
        const auto last_m = tmp.back().zyinstr->info.mnemonic;
        fn.ends_terminating = last_m == ZYDIS_MNEMONIC_RET || last_m == ZYDIS_MNEMONIC_JMP ||
                              last_m == ZYDIS_MNEMONIC_IRET || last_m == ZYDIS_MNEMONIC_UD2 ||
                              last_m == ZYDIS_MNEMONIC_HLT;

        if (sec_rdata && rd_end > rd_start && cached_str_cands.size() < 12288u) {
            for (size_t ii = 0; ii < tmp.size() && cached_str_cands.size() < 12288u; ++ii) {
                const auto& ins = tmp[ii];
                const auto mn = ins.zyinstr->info.mnemonic;
                const bool is_str_load =
                    (mn == ZYDIS_MNEMONIC_LEA || mn == ZYDIS_MNEMONIC_MOVUPS || mn == ZYDIS_MNEMONIC_MOVDQU ||
                     mn == ZYDIS_MNEMONIC_MOVAPS || mn == ZYDIS_MNEMONIC_MOVDQA || mn == ZYDIS_MNEMONIC_VMOVDQU ||
                     mn == ZYDIS_MNEMONIC_VMOVUPS || mn == ZYDIS_MNEMONIC_VMOVAPS || mn == ZYDIS_MNEMONIC_MOVQ);
                if (!is_str_load)
                    continue;
                if (ins.zyinstr->info.operand_count < 2 || ins.zyinstr->operands[1].type != ZYDIS_OPERAND_TYPE_MEMORY)
                    continue;
                if (ins.zyinstr->operands[1].mem.base != ZYDIS_REGISTER_RIP)
                    continue;
                if (ins.runtime_address == 0)
                    continue;
                int64_t trva = (int64_t)(ins.runtime_address - fb) + ins.zyinstr->info.length +
                               ins.zyinstr->operands[1].mem.disp.value;
                if (trva < (int64_t)rd_start || trva >= (int64_t)rd_end)
                    continue;
                uint32_t rva = (uint32_t)trva;
                if (seen_str_starts.count(rva))
                    continue;
                if (rva + 4 < rd_end && memcmp(buf + rva, ".?A", 3) == 0)
                    continue;

                uint32_t slen = 0;
                bool ascii_ok = true;
                int alpha_cnt = 0;
                while (rva + slen < rd_end && slen < 512u) {
                    uint8_t c = buf[rva + slen];
                    if (c == 0)
                        break;
                    if (!is_printable_ascii(c)) {
                        ascii_ok = false;
                        break;
                    }
                    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                        ++alpha_cnt;
                    ++slen;
                }
                const bool null_term = (rva + slen < rd_end && buf[rva + slen] == 0);
                if (ascii_ok && null_term && (slen >= 6 || (slen >= 4 && alpha_cnt >= 2))) {
                    seen_str_starts.insert(rva);
                    cached_str_cands.push_back({rva, slen + 1, classify_priority(rva, slen)});
                    continue;
                }
                // Catch non-null-terminated concatenated printable runs (e.g., Rust &str slices and SIMD inline copies)
                if (slen >= 8u && alpha_cnt >= 4) {
                    seen_str_starts.insert(rva);
                    cached_str_cands.push_back({rva, slen, classify_priority(rva, slen)});
                    continue;
                }

                // Rust core::fmt::Arguments packed bytecode template: [lenByte][ASCII][0x00|>=0x80]...
                if (rva + 5 <= rd_end && buf[rva] >= 3u && buf[rva] <= 120u) {
                    const uint32_t L0 = buf[rva];
                    if (rva + 1u + L0 < rd_end && (buf[rva + 1u + L0] == 0u || (buf[rva + 1u + L0] & 0x80u) != 0u)) {
                        bool f_ok = true;
                        int f_alpha = 0;
                        for (uint32_t k = 0; k < L0; ++k) {
                            uint8_t c = buf[rva + 1u + k];
                            if (!is_printable_ascii(c)) {
                                f_ok = false;
                                break;
                            }
                            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                                ++f_alpha;
                        }
                        if (f_ok && f_alpha >= 2 && !(L0 >= 3 && memcmp(buf + rva + 1u, ".?A", 3) == 0)) {
                            const int tpl_prio = classify_priority(rva + 1u, L0);
                            if (seen_str_starts.insert(rva + 1u).second)
                                cached_str_cands.push_back({rva + 1u, L0, tpl_prio});

                            const uint32_t tpl_end = min(rd_end, rva + 512u);
                            uint32_t p = rva + 1u + L0;
                            while (p + 4u < tpl_end && cached_str_cands.size() < 12288u) {
                                const uint8_t prev_b = buf[p];
                                const uint8_t lk = buf[p + 1u];
                                if ((prev_b == 0u || prev_b >= 0xC0u) && lk >= 3u && lk <= 120u &&
                                    p + 2u + lk < tpl_end && (buf[p + 2u + lk] == 0u || buf[p + 2u + lk] >= 0xC0u)) {
                                    bool seg_ok = true;
                                    int seg_alpha = 0;
                                    for (uint32_t k = 0; k < lk; ++k) {
                                        uint8_t c = buf[p + 2u + k];
                                        if (!is_printable_ascii(c)) {
                                            seg_ok = false;
                                            break;
                                        }
                                        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                                            ++seg_alpha;
                                    }
                                    if (seg_ok && seg_alpha >= 1 && seen_str_starts.insert(p + 2u).second) {
                                        cached_str_cands.push_back({p + 2u, lk, tpl_prio});
                                        p += 2u + lk;
                                        continue;
                                    }
                                }
                                if (p + 1u < tpl_end && buf[p] == 0u && buf[p + 1u] == 0u && prev_b == 0u)
                                    break;
                                ++p;
                            }
                            continue;
                        }
                    }
                }

                if ((rva & 1u) == 0u && rva + 14 <= rd_end) {
                    uint32_t wlen = 0;
                    bool wide_ok = true;
                    while (rva + (wlen + 1) * 2 <= rd_end && wlen <= 110) {
                        uint8_t lo = buf[rva + wlen * 2];
                        uint8_t hi = buf[rva + wlen * 2 + 1];
                        if (lo == 0 && hi == 0)
                            break;
                        if (hi != 0 || !is_printable_ascii(lo)) {
                            wide_ok = false;
                            break;
                        }
                        ++wlen;
                    }
                    uint32_t wbytes = (wlen + 1) * 2;
                    if (wide_ok && wlen >= 4 && wlen <= 110 && rva + wbytes <= rd_end && buf[rva + wlen * 2] == 0 &&
                        buf[rva + wlen * 2 + 1] == 0) {
                        seen_str_starts.insert(rva);
                        cached_str_cands.push_back({rva, wbytes, 0});
                        continue;
                    }
                }
                size_t w_lo = (ii > 4) ? (ii - 4) : 0;
                size_t w_hi = min(tmp.size(), ii + 6);
                for (size_t wi = w_lo; wi < w_hi; ++wi) {
                    if (wi == ii)
                        continue;
                    const auto& adj = tmp[wi];
                    if (adj.zyinstr->info.mnemonic != ZYDIS_MNEMONIC_MOV)
                        continue;
                    if (adj.zyinstr->operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
                        adj.zyinstr->operands[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
                        continue;
                    uint64_t ilen = adj.zyinstr->operands[1].imm.value.u;
                    if (ilen < 4 || ilen > 220 || rva + ilen > rd_end)
                        continue;
                    bool slice_ok = true;
                    int s_alpha = 0;
                    for (uint32_t k = 0; k < (uint32_t)ilen; ++k) {
                        uint8_t c = buf[rva + k];
                        if (!is_printable_ascii(c)) {
                            slice_ok = false;
                            break;
                        }
                        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                            ++s_alpha;
                    }
                    if (slice_ok && s_alpha >= 2) {
                        seen_str_starts.insert(rva);
                        cached_str_cands.push_back({rva, (uint32_t)ilen, classify_priority(rva, (uint32_t)ilen)});
                        break;
                    }
                }
            }
        }

        const uint64_t fn_va_start = fb + sec->VirtualAddress + fn.offset;
        fn.pre_insns.reserve(tmp.size());
        for (const auto& ins : tmp) {
            va_table.push_back({(uint32_t)(ins.runtime_address - fb), fn.func_id, ins.inst_id,
                                ins.is_first_instruction ? (uint8_t)1u : (uint8_t)0u});

            if (ins.zyinstr->info.mnemonic == ZYDIS_MNEMONIC_JMP && ins.zyinstr->info.operand_count_visible >= 1) {
                const auto& op0 = ins.zyinstr->operands[0];
                if (op0.type == ZYDIS_OPERAND_TYPE_REGISTER ||
                    (op0.type == ZYDIS_OPERAND_TYPE_MEMORY && op0.mem.base != ZYDIS_REGISTER_RIP)) {
                    fn.has_jumptables = true;
                }
            }
            if (ins.has_relative && !ins.isjmpcall && ins.relative.size == 32 &&
                ins.relative.offset + 4 <= ins.raw_bytes.size()) {
                uint64_t ea = ins.runtime_address +
                              (uint64_t)(int64_t)*(const int32_t*)(&ins.raw_bytes[ins.relative.offset]) +
                              ins.zyinstr->info.length;
                if (ea == image_base)
                    fn.has_jumptables = true;
            }

            pre_insn_t pi{};
            pi.off_in_fn = (uint32_t)(ins.runtime_address - fn_va_start);
            pi.inst_id = ins.inst_id;
            pi.len = ins.zyinstr->info.length;
            pi.rel_off = (uint8_t)ins.relative.offset;
            pi.rel_size = (uint8_t)ins.relative.size;
            pi.flags = (ins.is_first_instruction ? 1u : 0u) | (ins.has_relative ? 2u : 0u) | (ins.isjmpcall ? 4u : 0u);
            if (ins.has_relative) {
                if (ins.isjmpcall) {
                    ZyanU64 abs = 0;
                    if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&ins.zyinstr->info, &ins.zyinstr->operands[0],
                                                              ins.runtime_address, &abs))) {
                        pi.location_of_data = abs;
                    }
                } else {
                    uint64_t ea = ins.runtime_address + ins.zyinstr->info.length;
                    switch (ins.relative.size) {
                    case 8:
                        ea += (int64_t)*(const int8_t*)(&ins.raw_bytes[ins.relative.offset]);
                        break;
                    case 16:
                        ea += (int64_t)*(const int16_t*)(&ins.raw_bytes[ins.relative.offset]);
                        break;
                    case 32:
                        ea += (int64_t)*(const int32_t*)(&ins.raw_bytes[ins.relative.offset]);
                        break;
                    }
                    pi.location_of_data = ea;
                }
            }
            fn.pre_insns.push_back(pi);
        }
        if (fn.has_jumptables)
            vector<pre_insn_t>().swap(fn.pre_insns);
    };

    sort(syms.begin(), syms.end(), [](const PdbReader::FuncInfo& a, const PdbReader::FuncInfo& b) {
        if (a.offset != b.offset)
            return a.offset < b.offset;
        return a.code_size > b.code_size;
    });

    functions.reserve(syms.size() + 2u);
    va_table.reserve(syms.size() * 24u);
    vector<instruction_t> tmp_insns;
    tmp_insns.reserve(256);

    uint32_t prev_sym_off = 0;
    bool has_prev_sym = false;
    for (auto& sym : syms) {
        if (sym.code_size < 5)
            continue;
        if (has_prev_sym && sym.offset == prev_sym_off)
            continue;
        if ((uint64_t)sec->VirtualAddress + sym.offset + sym.code_size > sec_va_end)
            continue;
        prev_sym_off = sym.offset;
        has_prev_sym = true;
        const uint8_t* fn_base = buf + sec->VirtualAddress + sym.offset;
        function_t fn(function_iterator++, sym.name, sym.offset, sym.code_size);
        reset_decoded_arena();
        tmp_insns.clear();
        DecodedInsn* z = alloc_decoded();
        uint32_t cursor = 0;
        bool first = true;
        while (cursor < sym.code_size &&
               fast_decode_insn(fn_base + cursor, sym.code_size - cursor, (uint64_t)(fn_base + cursor), *z)) {
            instruction_t ins;
            ins.runtime_address = (uint64_t)(fn_base + cursor);
            ins.is_first_instruction = first;
            first = false;
            ins.load_owned(fn.func_id, z, ins.runtime_address);
            tmp_insns.push_back(move(ins));
            cursor += tmp_insns.back().zyinstr->info.length;
            if (cursor < sym.code_size)
                z = alloc_decoded();
        }
        process_decoded_fn(fn, tmp_insns);
        functions.push_back(move(fn));
    }
    const size_t n_sym_fns = functions.size();
    vector<PdbReader::FuncInfo>().swap(syms);

    const uint32_t ep_rva = pe->nt()->OptionalHeader.AddressOfEntryPoint;
    if ((uint64_t)ep_rva >= sec->VirtualAddress && (uint64_t)ep_rva < sec_va_end) {
        const uint32_t ep_off = ep_rva - sec->VirtualAddress;
        auto ep_it = lower_bound(functions.begin(), functions.begin() + (ptrdiff_t)n_sym_fns, ep_off,
                                 [](const function_t& f, uint32_t off) { return f.offset < off; });
        if (ep_it == functions.begin() + (ptrdiff_t)n_sym_fns || ep_it->offset != ep_off) {
            const uint8_t* fn_base = buf + sec->VirtualAddress + ep_off;
            const uint32_t max_len = (uint32_t)min<uint64_t>(0x400ULL, sec_va_end - ep_rva);
            function_t fn(function_iterator++, "__entrypoint_fallback", ep_off, max_len);
            fn.ctfflattening = true;
            fn.movobf = true;
            fn.mutateobf = false;
            fn.leaobf = true;
            fn.antidisassembly = true;
            reset_decoded_arena();
            tmp_insns.clear();
            DecodedInsn* z = alloc_decoded();
            uint32_t cursor = 0;
            bool first = true;
            while (cursor < max_len &&
                   fast_decode_insn(fn_base + cursor, max_len - cursor, (uint64_t)(fn_base + cursor), *z)) {
                instruction_t ins;
                ins.runtime_address = (uint64_t)(fn_base + cursor);
                ins.is_first_instruction = first;
                first = false;
                ins.load_owned(fn.func_id, z, ins.runtime_address);
                const auto m = ins.zyinstr->info.mnemonic;
                tmp_insns.push_back(move(ins));
                cursor += tmp_insns.back().zyinstr->info.length;
                if (m == ZYDIS_MNEMONIC_RET || m == ZYDIS_MNEMONIC_JMP)
                    break;
                if (cursor < max_len)
                    z = alloc_decoded();
            }
            if (!tmp_insns.empty()) {
                fn.size = cursor;
                process_decoded_fn(fn, tmp_insns);
                functions.push_back(move(fn));
                dbg_log(MSG_EP_FALL "injected synthetic EP function at RVA 0x%08X (%u bytes, %zu instrs)\n", ep_rva,
                        cursor, functions.back().pre_insns.size());
            }
        }
    }

    sort(va_table.begin(), va_table.end(), [](const va_entry_t& a, const va_entry_t& b) { return a.rva < b.rva; });

    // PDB / .pdata can split a single physical routine into multiple chained
    // unwind regions that fall through into one another without a terminator.
    // Keep every member of such a chain in place so stack layout stays exact.
    {
        auto sym_end = functions.begin() + (ptrdiff_t)n_sym_fns;
        for (size_t i = 0; i < functions.size(); ++i) {
            function_t& fn = functions[i];
            if (fn.first_runtime_va == 0 || fn.ends_terminating)
                continue;
            const uint32_t next_off = fn.offset + fn.size;
            size_t next_idx = functions.size();
            auto it = lower_bound(functions.begin(), sym_end, next_off,
                                  [](const function_t& f, uint32_t off) { return f.offset < off; });
            if (it != sym_end && it->offset == next_off) {
                next_idx = (size_t)(it - functions.begin());
            } else if (functions.size() > n_sym_fns && functions.back().offset == next_off) {
                next_idx = functions.size() - 1u;
            }
            if (next_idx >= functions.size() || next_idx == i)
                continue;
            fn.has_jumptables = true;
            vector<pre_insn_t>().swap(fn.pre_insns);
            functions[next_idx].has_jumptables = true;
            vector<pre_insn_t>().swap(functions[next_idx].pre_insns);
            dbg_log("[dbg] chained-region fall-through: off=0x%X -> 0x%X (both kept in place)\n", fn.offset, next_off);
        }
    }

    for (size_t fi = 0; fi < functions.size(); ++fi) {
        const string& n = functions[fi].name;
        if (n.find("core::fmt") != string::npos || n.find("core::ops::") != string::npos ||
            n.find("core::option::") != string::npos || n.find("core::result::") != string::npos ||
            n.find("alloc::vec::") != string::npos || n.find("alloc::string::") != string::npos ||
            n.find("$LT") != string::npos || n.find("std::rt::") != string::npos ||
            n.find("std::panicking::") != string::npos || n.find("flt2dec") != string::npos) {
            is_rust = true;
        }
    }
    if (!is_rust) {
        if (auto* rd = pe->section(".rdata")) {
            const uint8_t* rbase = pe->buffer()->data() + rd->VirtualAddress;
            const size_t rlen = min<size_t>(rd->Misc.VirtualSize, pe->buffer()->size() - rd->VirtualAddress);
            static const char* const kRustMarkers[] = {"rust_eh_personality", "/rustc/", "core\\src\\panicking",
                                                       "library\\std\\src\\"};
            for (const char* mk : kRustMarkers) {
                const size_t mlen = strlen(mk);
                if (rlen >= mlen && search(rbase, rbase + rlen, reinterpret_cast<const uint8_t*>(mk),
                                           reinterpret_cast<const uint8_t*>(mk) + mlen) != rbase + rlen) {
                    is_rust = true;
                    break;
                }
            }
        }
    }
}

void obfuscator::rebuild_fast_lookup(function_t& fn) {
    const size_t n = fn.instructions.size();
    fn.fast_inst_lut.resize(n);
    for (size_t i = 0; i < n; ++i)
        fn.fast_inst_lut[i] = {fn.instructions[i].inst_id, (uint32_t)i};
    sort(fn.fast_inst_lut.begin(), fn.fast_inst_lut.end(),
         [](const pair<int32_t, uint32_t>& a, const pair<int32_t, uint32_t>& b) { return a.first < b.first; });
}

void obfuscator::inject_entry_trampoline(PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_stub) {
    uint8_t* buf = pe->buffer()->data();
    auto* nt = pe->nt();
    auto* opt = &nt->OptionalHeader;
    auto* fh = pe->file_hdr();

    const uint32_t orig_ep = opt->AddressOfEntryPoint;
    if (orig_ep == 0) {
        dbg_log("[dbg] AddressOfEntryPoint is 0 (/NOENTRY image) — skipping entry trampoline\n");
        return;
    }

    /* ---- Multi-layer coupled key schedule + polymorphic entry cipher (3 modes) -- */
    const uint32_t k1 = _rotl(opt->SizeOfStackCommit, 7) ^ ent8_rand32();
    const uint32_t k2 = (opt->SizeOfCode + opt->CheckSum) ^ ent8_rand32();
    const uint32_t k3 = _rotl(opt->SizeOfHeaders, 3) ^ ent8_rand32();
    uint32_t sa = ((fh->TimeDateStamp + ent8_rand32()) & 0x1Eu) + 1u;
    if (sa >= 32u)
        sa = 7u;
    const uint8_t ep_mode = (uint8_t)(ent8_rand32() % 3u);
    uint32_t ep_mul = (ent8_rand32() | 1u) | 0x01000001u;
    uint32_t ep_inv = 1u;
    for (int ni = 0; ni < 5; ++ni)
        ep_inv *= (2u - ep_mul * ep_inv);

    uint32_t enc = 0u;
    if (ep_mode == 0u) {
        const uint32_t t1 = _rotl(orig_ep ^ k3, sa) + k1;
        const uint32_t t2 = t1 ^ k2;
        enc = (t2 + k1) ^ k2;
    } else if (ep_mode == 1u) {
        enc = _rotl((orig_ep * ep_mul) + k1, sa) ^ k2;
    } else {
        enc = ((_rotr(orig_ep + k2, sa) ^ k1) * ep_mul) + k3;
    }

    const uint64_t buf_sz64 = pe->buffer()->size();
    /* ---- Randomized ciphertext slot in [16..224] inside .ndata ---- */
    if (!sec_keys || !sec_stub || (uint64_t)sec_keys->VirtualAddress + PE_NDATA_TABLES_OFFSET > buf_sz64 ||
        sec_keys->SizeOfRawData < PE_NDATA_TABLES_OFFSET)
        throw runtime_error("inject_entry_trampoline: .ndata buffer out of bounds");
    uint32_t hidden_off = 16u + ((ent8_rand32() % 52u) * 4u);
    const uint32_t ndata_rva = sec_keys->VirtualAddress;
    const uint32_t hidden_off_rva = ndata_rva + hidden_off;

    for (uint32_t d_off = 0; d_off < 256u; d_off += 4u) {
        uint32_t dj = ent8_rand32() ^ (d_off * 0x9E3779B9u);
        memcpy(buf + ndata_rva + d_off, &dj, sizeof(dj));
    }
    memcpy(buf + hidden_off_rva, &enc, sizeof(enc));

    // ---- 1. Hide sensitive KERNEL32.dll imports in .idata ----
    struct HiddenIatEntry {
        uint32_t iat_rva;
        uint32_t fnv_hash;
    };

    vector<HiddenIatEntry> hidden_iats;
    vector<pair<uint32_t, uint32_t>> ro_restore_ranges;
    auto mark_section_rw_for_init = [&](PIMAGE_SECTION_HEADER sec_hdr) {
        if (!sec_hdr)
            return;
        if ((sec_hdr->Characteristics & IMAGE_SCN_MEM_WRITE) == 0u) {
            if ((sec_hdr->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0u) {
                const uint32_t rva = sec_hdr->VirtualAddress;
                const uint32_t sz = sec_hdr->Misc.VirtualSize ? sec_hdr->Misc.VirtualSize : sec_hdr->SizeOfRawData;
                if (rva && sz) {
                    bool seen = false;
                    for (const auto& r : ro_restore_ranges) {
                        if (r.first == rva) {
                            seen = true;
                            break;
                        }
                    }
                    if (!seen)
                        ro_restore_ranges.emplace_back(rva, sz);
                }
            }
            sec_hdr->Characteristics |= IMAGE_SCN_MEM_WRITE;
        }
    };
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT &&
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0) {
        const uint32_t imp_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        const uint32_t imp_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
        const uint64_t imp_end = (imp_sz > 0) ? min<uint64_t>(buf_sz64, (uint64_t)imp_rva + imp_sz) : buf_sz64;
        for (uint64_t doff = imp_rva; doff + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= imp_end;
             doff += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(buf + doff);
            if (desc->Name == 0 && desc->FirstThunk == 0)
                break;
            if (desc->Name == 0 || desc->Name >= buf_sz64)
                continue;
            const char* dll_name = reinterpret_cast<const char*>(buf + desc->Name);
            const size_t dll_max = (size_t)(buf_sz64 - desc->Name);
            if (strnlen(dll_name, dll_max) == dll_max)
                continue;
            const bool is_target_dll =
                (_stricmp(dll_name, "KERNEL32.dll") == 0) || (_stricmp(dll_name, "KERNELBASE.dll") == 0) ||
                (_stricmp(dll_name, "ntdll.dll") == 0) || (_strnicmp(dll_name, "api-ms-win-core-", 16) == 0);
            if (!is_target_dll)
                continue;
            uint32_t ilt_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            uint32_t iat_rva = desc->FirstThunk;
            if (!ilt_rva || !iat_rva || (uint64_t)ilt_rva >= buf_sz64 || (uint64_t)iat_rva >= buf_sz64)
                continue;
            auto* ilt = reinterpret_cast<uint64_t*>(buf + ilt_rva);
            const size_t max_thunks = min<size_t>((size_t)((buf_sz64 - ilt_rva) / sizeof(uint64_t)),
                                                  (size_t)((buf_sz64 - iat_rva) / sizeof(uint64_t)));
            static const char* const kSensitiveApis[] = {"IsDebuggerPresent",
                                                         "CheckRemoteDebuggerPresent",
                                                         "GetProcAddress",
                                                         "LoadLibraryA",
                                                         "LoadLibraryW",
                                                         "LoadLibraryExA",
                                                         "LoadLibraryExW",
                                                         "VirtualProtect",
                                                         "VirtualAlloc",
                                                         "VirtualFree",
                                                         "OutputDebugStringA",
                                                         "OutputDebugStringW",
                                                         "GetModuleHandleA",
                                                         "GetModuleHandleW",
                                                         "GetModuleFileNameA",
                                                         "GetModuleFileNameW",
                                                         "CreateFileA",
                                                         "CreateFileW",
                                                         "ReadFile",
                                                         "WriteFile",
                                                         "CloseHandle",
                                                         "GetCommandLineA",
                                                         "GetCommandLineW",
                                                         "GetEnvironmentVariableA",
                                                         "GetEnvironmentVariableW",
                                                         "QueryPerformanceCounter",
                                                         "GetTickCount64",
                                                         "GetTickCount",
                                                         "GetCurrentProcessId",
                                                         "GetCurrentThreadId",
                                                         "GetCurrentProcess",
                                                         "GetSystemInfo",
                                                         "GetSystemTimeAsFileTime",
                                                         "IsProcessorFeaturePresent",
                                                         "MultiByteToWideChar",
                                                         "WideCharToMultiByte",
                                                         "GetStdHandle",
                                                         "GetFileType",
                                                         "GetModuleHandleExW",
                                                         "GetModuleHandleExA",
                                                         "GetProcessHeap",
                                                         "SetLastError",
                                                         "GetEnvironmentStringsW",
                                                         "FreeEnvironmentStringsW",
                                                         "GetConsoleMode",
                                                         "GetConsoleOutputCP",
                                                         "GetACP",
                                                         "GetCPInfo",
                                                         "Sleep",
                                                         "TerminateProcess"};
            auto is_sensitive = [&](const char* name) -> bool {
                for (const char* s : kSensitiveApis) {
                    if (strcmp(name, s) == 0)
                        return true;
                }
                return false;
            };
            uint64_t dummy_ilt = 0;
            uint64_t fallback_dummy_ilt = 0;
            for (size_t i = 0; i < max_thunks && ilt[i] != 0; ++i) {
                if (ilt[i] & IMAGE_ORDINAL_FLAG64)
                    continue;
                uint64_t ibn_rva = ilt[i] & 0x7FFFFFFFULL;
                if (ibn_rva + 3ULL > buf_sz64)
                    continue;
                const char* fn = reinterpret_cast<const char*>(buf + ibn_rva + 2);
                const size_t fn_max = (size_t)(buf_sz64 - (ibn_rva + 2));
                if (strnlen(fn, fn_max) == fn_max)
                    continue;
                if (!is_sensitive(fn) && fallback_dummy_ilt == 0)
                    fallback_dummy_ilt = ilt[i];
                if (strcmp(fn, "GetCurrentProcessId") == 0 || strcmp(fn, "GetLastError") == 0 ||
                    strcmp(fn, "QueryPerformanceCounter") == 0 || strcmp(fn, "GetTickCount64") == 0) {
                    dummy_ilt = ilt[i];
                    break;
                }
            }
            if (dummy_ilt == 0)
                dummy_ilt = fallback_dummy_ilt;
            if (dummy_ilt == 0)
                continue;
            for (size_t i = 0; i < max_thunks && ilt[i] != 0 && hidden_iats.size() < 96; ++i) {
                if (ilt[i] & IMAGE_ORDINAL_FLAG64)
                    continue;
                if (ilt[i] == dummy_ilt)
                    continue;
                uint64_t ibn_rva = ilt[i] & 0x7FFFFFFFULL;
                if (ibn_rva + 3ULL > buf_sz64)
                    continue;
                char* fn = reinterpret_cast<char*>(buf + ibn_rva + 2);
                const size_t fn_max = (size_t)(buf_sz64 - (ibn_rva + 2));
                const size_t fn_len = strnlen(fn, fn_max);
                if (fn_len == fn_max)
                    continue;
                bool match = false;
                for (const char* s : kSensitiveApis) {
                    if (strcmp(fn, s) == 0) {
                        match = true;
                        break;
                    }
                }
                if (!match)
                    continue;
                uint32_t h = keyed_hash_cstr(fn);
                uint32_t slot_rva = iat_rva + (uint32_t)(i * sizeof(uint64_t));
                hidden_iats.push_back({slot_rva, h});
                memset(buf + ibn_rva, 0, 2 + fn_len);
                ilt[i] = dummy_ilt;
                if (auto* sec_hdr = pe->section_at_rva(slot_rva)) {
                    mark_section_rw_for_init(sec_hdr);
                }
            }
        }
    }
    last_hidden_imports = (uint32_t)hidden_iats.size();

    // ---- 2. Multi-cipher polymorphic .rdata string encryption (ASCII, UTF-16LE, Rust &str) ----
    uint8_t str_rot = (uint8_t)(5 + (ent8_rand32() % 11));
    uint32_t str_mul = (ent8_rand32() | 1u) | 0x01000001u;
    uint8_t aff_mul = (uint8_t)((ent8_rand32() & 0xFEu) | 1u);
    if (aff_mul == 1u)
        aff_mul = 0xB5u;
    uint8_t aff_inv = 1u;
    for (int ni = 0; ni < 4; ++ni)
        aff_inv = (uint8_t)(aff_inv * (uint8_t)(2u - aff_mul * aff_inv));

    struct EncStrEntry {
        uint32_t rva;
        uint32_t len_mode; // [23:0] = byte_len, [31:24] = cipher_mode (0..4)
        uint32_t key0;
        uint32_t key1;
    };

    vector<EncStrEntry> enc_strings;

    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
        if (auto* sec_rdata = pe->section(".rdata")) {
            const uint32_t buf_sz = (uint32_t)pe->buffer()->size();
            const uint32_t rd_start = (sec_rdata->VirtualAddress < buf_sz) ? sec_rdata->VirtualAddress : 0u;
            const uint32_t rd_span =
                (sec_rdata->VirtualAddress < buf_sz) ? min(sec_rdata->Misc.VirtualSize, sec_rdata->SizeOfRawData) : 0u;
            const uint32_t rd_end = (sec_rdata->VirtualAddress < buf_sz)
                                        ? (uint32_t)min<uint64_t>(buf_sz, (uint64_t)rd_start + rd_span)
                                        : 0u;
            const uint64_t fb = (uint64_t)pe->buffer()->data();
            const uint64_t img_base = opt->ImageBase;

            // Build protected interval list in .rdata so PE directories, .xdata unwind tables,
            // and .reloc pointer slots are never modified by string encryption.
            vector<pair<uint32_t, uint32_t>> excluded;
            for (uint32_t di = 0; di < opt->NumberOfRvaAndSizes && di < 16; ++di) {
                uint32_t dva = opt->DataDirectory[di].VirtualAddress;
                uint32_t dsz = opt->DataDirectory[di].Size;
                if (dva && dsz && (uint64_t)dva < buf_sz) {
                    uint32_t dend = (uint32_t)min<uint64_t>(buf_sz, (uint64_t)dva + dsz);
                    excluded.push_back({dva, dend});
                }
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

            unordered_set<uint32_t> reloc_dir64_rvas;
            if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
                uint32_t rel_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
                uint32_t rel_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
                if (rel_rva && rel_sz && (uint64_t)rel_rva + rel_sz <= buf_sz) {
                    uint32_t pos = 0;
                    while ((uint64_t)pos + sizeof(IMAGE_BASE_RELOCATION) <= rel_sz) {
                        const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(buf + rel_rva + pos);
                        if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
                            (uint64_t)pos + blk->SizeOfBlock > rel_sz)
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
                                reloc_dir64_rvas.insert(tr);
                                excluded.push_back({tr, tr + 8u});
                            } else if (typ != IMAGE_REL_BASED_ABSOLUTE) {
                                excluded.push_back({tr, tr + 4u});
                            }
                        }
                        pos += blk->SizeOfBlock;
                    }
                }
            }

            // Merge and sort protected intervals for O(log N) overlap queries.
            sort(excluded.begin(), excluded.end());
            vector<pair<uint32_t, uint32_t>> merged_excl;
            merged_excl.reserve(excluded.size());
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
                if (it != merged_excl.begin()) {
                    const auto& prev = *(it - 1);
                    if (prev.second > s)
                        return true;
                }
                return false;
            };

            auto is_printable_ascii = [](uint8_t c) -> bool {
                return (c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t';
            };

            struct RawStrCand {
                uint32_t rva;
                uint32_t blen;
                int priority; // 0 = high (app string), 1 = low (compiler panic path)
            };

            vector<RawStrCand> candidates;
            unordered_set<uint32_t> seen_starts;
            seen_starts.reserve(cached_str_cands.size() * 2u + 256u);

            auto classify_priority = [&](uint32_t rva, uint32_t blen) -> int {
                const char* p = reinterpret_cast<const char*>(buf + rva);
                if (blen >= 7 && (memcmp(p, "/rustc/", 7) == 0 || memcmp(p, "library\\", 8) == 0))
                    return 1;
                for (uint32_t k = 0; k + 6 <= blen; ++k) {
                    if (memcmp(p + k, ".rs", 3) == 0 || memcmp(p + k, "cargo\\", 6) == 0)
                        return 1;
                }
                return 0;
            };

            // Source A: Use pre-scanned LEA [rip + disp32] .rdata string candidates collected prior to compaction
            for (const auto& sc : cached_str_cands) {
                if (!seen_starts.insert(sc.rva).second)
                    continue;
                if (!overlaps_excluded(sc.rva, sc.rva + sc.blen))
                    candidates.push_back({sc.rva, sc.blen, sc.priority});
            }

            // Source B: Rust indirect (ptr, len) slices & static fmt::Arguments templates in .rdata
            for (uint32_t drva = rd_start; drva + 16u <= rd_end; drva += 8u) {
                if (!reloc_dir64_rvas.count(drva))
                    continue;
                uint64_t ptr_va = *reinterpret_cast<const uint64_t*>(buf + drva);
                if (ptr_va < img_base + rd_start || ptr_va >= img_base + rd_end)
                    continue;
                uint32_t srva = (uint32_t)(ptr_va - img_base);

                if (!reloc_dir64_rvas.count(drva + 8u)) {
                    uint64_t slen64 = *reinterpret_cast<const uint64_t*>(buf + drva + 8u);
                    if (slen64 >= 4 && slen64 <= 220) {
                        uint32_t slen = (uint32_t)slen64;
                        if (srva + slen <= rd_end && !(srva + 4 < rd_end && memcmp(buf + srva, ".?A", 3) == 0) &&
                            seen_starts.insert(srva).second) {
                            bool slice_ok = true;
                            int alpha_cnt = 0;
                            for (uint32_t k = 0; k < slen; ++k) {
                                uint8_t c = buf[srva + k];
                                if (!is_printable_ascii(c)) {
                                    slice_ok = false;
                                    break;
                                }
                                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                                    ++alpha_cnt;
                            }
                            if (slice_ok && alpha_cnt >= 2 && !overlaps_excluded(srva, srva + slen))
                                candidates.push_back({srva, slen, classify_priority(srva, slen)});
                        }
                    }
                }

                // Indirect static fmt::Arguments packed bytecode template: [L0][ASCII...][0x00 | >=0xC0]
                if (srva + 7u <= rd_end && buf[srva] >= 5u && buf[srva] <= 120u) {
                    const uint32_t L0 = buf[srva];
                    if (srva + 1u + L0 < rd_end && (buf[srva + 1u + L0] == 0u || buf[srva + 1u + L0] >= 0xC0u) &&
                        !(L0 >= 3 && memcmp(buf + srva + 1u, ".?A", 3) == 0)) {
                        bool f_ok = true;
                        int f_alpha = 0;
                        for (uint32_t k = 0; k < L0; ++k) {
                            uint8_t c = buf[srva + 1u + k];
                            if (!is_printable_ascii(c)) {
                                f_ok = false;
                                break;
                            }
                            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                                ++f_alpha;
                        }
                        if (f_ok && f_alpha >= 3 && !overlaps_excluded(srva + 1u, srva + 1u + L0) &&
                            seen_starts.insert(srva + 1u).second) {
                            candidates.push_back({srva + 1u, L0, classify_priority(srva + 1u, L0)});
                        }
                    }
                }

                // Indirect .rdata const wchar_t* UTF-16LE string pointer tables
                if ((srva & 1u) == 0u && srva + 10u <= rd_end && !seen_starts.count(srva)) {
                    uint32_t wlen = 0;
                    int walpha = 0;
                    bool wok = true;
                    while (srva + (wlen + 1u) * 2u <= rd_end && wlen <= 110u) {
                        uint8_t lo = buf[srva + wlen * 2u];
                        uint8_t hi = buf[srva + wlen * 2u + 1u];
                        if (lo == 0u && hi == 0u)
                            break;
                        if (hi != 0u || !is_printable_ascii(lo)) {
                            wok = false;
                            break;
                        }
                        if ((lo >= 'A' && lo <= 'Z') || (lo >= 'a' && lo <= 'z'))
                            ++walpha;
                        ++wlen;
                    }
                    uint32_t wbytes = (wlen + 1u) * 2u;
                    if (wok && wlen >= 4u && wlen <= 110u && walpha >= 2 && srva + wbytes <= rd_end &&
                        buf[srva + wlen * 2u] == 0u && buf[srva + wlen * 2u + 1u] == 0u &&
                        !overlaps_excluded(srva, srva + wbytes) && seen_starts.insert(srva).second) {
                        candidates.push_back({srva, wbytes, 0});
                    }
                }
            }

            // Source C: Inline [uint32 len][ASCII] literals in .rdata (e.g. merged Rust panic! messages)
            for (uint32_t drva = (rd_start + 3u) & ~3u; drva + 12u <= rd_end; drva += 4u) {
                uint32_t ilen = *reinterpret_cast<const uint32_t*>(buf + drva);
                if (ilen < 8u || ilen > 120u || drva + 4u + ilen > rd_end)
                    continue;
                uint32_t srva = drva + 4u;
                if (seen_starts.count(srva))
                    continue;
                if (srva + 4u <= rd_end && memcmp(buf + srva, ".?A", 3) == 0)
                    continue;
                bool ok = true;
                int alpha_cnt = 0;
                int space_cnt = 0;
                for (uint32_t k = 0; k < ilen; ++k) {
                    uint8_t c = buf[srva + k];
                    if (!is_printable_ascii(c)) {
                        ok = false;
                        break;
                    }
                    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
                        ++alpha_cnt;
                    else if (c == ' ')
                        ++space_cnt;
                }
                if (ok && alpha_cnt >= 6 && space_cnt >= 1 && !overlaps_excluded(srva, srva + ilen) &&
                    seen_starts.insert(srva).second) {
                    candidates.push_back({srva, ilen, classify_priority(srva, ilen)});
                }
            }

            stable_sort(candidates.begin(), candidates.end(), [](const RawStrCand& a, const RawStrCand& b) {
                if (a.priority != b.priority)
                    return a.priority < b.priority;
                if (a.blen != b.blen)
                    return a.blen > b.blen;
                return a.rva < b.rva;
            });

            const uint32_t iat_tbl_bytes = (uint32_t)hidden_iats.size() * (uint32_t)sizeof(HiddenIatEntry);
            const uint32_t max_str_cap = (sec_keys->SizeOfRawData > PE_NDATA_TABLES_OFFSET + iat_tbl_bytes)
                                             ? ((sec_keys->SizeOfRawData - PE_NDATA_TABLES_OFFSET - iat_tbl_bytes) /
                                                (uint32_t)sizeof(EncStrEntry))
                                             : 0u;

            vector<pair<uint32_t, uint32_t>> chosen_spans;
            for (const auto& cand : candidates) {
                if (enc_strings.size() >= max_str_cap)
                    break;
                bool clash = false;
                for (const auto& sp : chosen_spans) {
                    if (cand.rva < sp.second && (cand.rva + cand.blen) > sp.first) {
                        clash = true;
                        break;
                    }
                }
                if (clash)
                    continue;
                chosen_spans.push_back({cand.rva, cand.rva + cand.blen});

                uint8_t cmode = (uint8_t)(enc_strings.size() % 5u);
                uint32_t skey0 = (ent8_rand32() | 0x01010101u);
                uint32_t skey1 = (ent8_rand32() | 0x02040811u);

                if (cmode == 0u) {
                    // Mode 0: Dual-key ARX + odd-multiply stream cipher
                    for (uint32_t j = 0; j < cand.blen; ++j) {
                        uint32_t st = (skey0 + (j * 0x9E3779B1u)) ^ skey1;
                        st = ((st << str_rot) | (st >> (32 - str_rot))) * str_mul;
                        st ^= (st >> 16);
                        st ^= (st >> 8);
                        buf[cand.rva + j] ^= (uint8_t)st;
                    }
                } else if (cmode == 1u) {
                    // Mode 1: 3-round XTEA Feistel block-keystream cipher
                    for (uint32_t j = 0; j < cand.blen; ++j) {
                        uint32_t v0 = skey0 ^ (j * 0x85EBCA6Bu);
                        uint32_t v1 = skey1 + (j * 0xC2B2AE35u);
                        uint32_t sum = 0x9E3779B9u;
                        for (int r = 0; r < 3; ++r) {
                            v0 += ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + skey0));
                            sum += 0x9E3779B9u;
                            v1 += ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + skey1));
                        }
                        uint32_t fold = v0 ^ v1 ^ (v0 >> 16);
                        buf[cand.rva + j] ^= (uint8_t)fold;
                    }
                } else if (cmode == 2u) {
                    // Mode 2: Non-XOR modular-inverse multiplicative affine byte cipher
                    for (uint32_t j = 0; j < cand.blen; ++j) {
                        uint32_t mix0 = skey0 + (j * 0x27D4EB2Du);
                        uint32_t mix1 = skey1 ^ (j * 0x165667B1u);
                        uint8_t k_add = (uint8_t)(mix0 ^ (mix0 >> 16));
                        uint8_t k_xor = (uint8_t)(mix1 ^ (mix1 >> 13));
                        uint8_t p = buf[cand.rva + j];
                        buf[cand.rva + j] = (uint8_t)(((uint8_t)((p ^ k_xor) + k_add)) * aff_mul);
                    }
                } else if (cmode == 3u) {
                    // Mode 3: Stateful ciphertext-feedback ARX ratchet cipher
                    uint32_t state = skey0 ^ ((skey1 << 13) | (skey1 >> 19));
                    for (uint32_t j = 0; j < cand.blen; ++j) {
                        uint32_t mix = state + 0x85EBCA6Bu + j;
                        mix = ((mix << 7) | (mix >> 25)) * 0xC2B2AE35u;
                        uint8_t ks = (uint8_t)(mix ^ (mix >> 16));
                        uint8_t s8 = (uint8_t)(state >> 8);
                        uint8_t p = buf[cand.rva + j];
                        uint8_t c = (uint8_t)(((uint8_t)(p + ks)) ^ s8);
                        buf[cand.rva + j] = c;
                        uint32_t sc = state ^ (uint32_t)c;
                        state = ((sc << 5) | (sc >> 27)) + skey1;
                    }
                } else {
                    // Mode 4: 4-round ARX Feistel sponge with ciphertext feedback & affine layer
                    uint32_t s0 = skey0 ^ 0xA5A55A5Au;
                    uint32_t s1 = skey1 + 0x3C6EF372u;
                    for (uint32_t j = 0; j < cand.blen; ++j) {
                        uint32_t t0 = s0 + (j * 0x9E3779B1u);
                        uint32_t t1 = s1 ^ (j * 0x85EBCA6Bu);
                        for (int r = 0; r < 4; ++r) {
                            uint32_t f = ((t1 << 7) | (t1 >> 25)) * 0xC2B2AE35u;
                            uint32_t nxt = t0 ^ (f + t1);
                            t0 = t1;
                            t1 = nxt;
                        }
                        uint8_t ks = (uint8_t)(t0 ^ (t0 >> 16) ^ (t1 >> 8));
                        uint8_t p = buf[cand.rva + j];
                        uint8_t c = (uint8_t)(((uint8_t)(p ^ ks)) * aff_mul);
                        buf[cand.rva + j] = c;
                        s0 = ((s0 << 9) | (s0 >> 23)) + (uint32_t)c;
                        s1 = ((s1 >> 7) | (s1 << 25)) ^ (s0 * 0x27D4EB2Du);
                    }
                }

                uint32_t packed_len = (cand.blen & 0x00FFFFFFu) | ((uint32_t)cmode << 24);
                enc_strings.push_back({cand.rva, packed_len, skey0, skey1});
            }

            if (!enc_strings.empty())
                mark_section_rw_for_init(sec_rdata);
        }
    }
    last_enc_strings = (uint32_t)enc_strings.size();

    // ---- 2b. Compute PE Structural Hash & Immutable Sealed Code Windows ----
    const uint32_t stub_rva = sec_stub->VirtualAddress;
    const uint32_t stub_base = stub_rva + 5u;
    const uint32_t ndata_seal_rva = ndata_rva + PE_NDATA_SEAL_OFFSET;
    constexpr uint32_t kPreInitCookiePoison = 0x5A3C96C3u;
    pe->set_entry_rva(stub_rva);

    auto fnv1a_span = [&](const uint8_t* p, size_t n) -> uint32_t { return keyed_hash_span(p, n); };
    auto mix32_hdr = [&](uint32_t& h, uint32_t v) { keyed_mix32(h, v); };

    uint32_t real_hdr_hash = seal_hash_basis_;
    mix32_hdr(real_hdr_hash, (uint32_t)fh->NumberOfSections);
    mix32_hdr(real_hdr_hash, opt->AddressOfEntryPoint);
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_IMPORT) {
        mix32_hdr(real_hdr_hash, opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        mix32_hdr(real_hdr_hash, opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size);
    } else {
        mix32_hdr(real_hdr_hash, 0u);
        mix32_hdr(real_hdr_hash, 0u);
    }
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        mix32_hdr(real_hdr_hash, opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress);
        mix32_hdr(real_hdr_hash, opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size);
    } else {
        mix32_hdr(real_hdr_hash, 0u);
        mix32_hdr(real_hdr_hash, 0u);
    }
    {
        auto* sh0 = IMAGE_FIRST_SECTION(nt);
        const WORD nsec0 = min<WORD>(fh->NumberOfSections, 96);
        for (WORD si = 0; si < nsec0; ++si) {
            uint32_t n0 = 0, n1 = 0;
            memcpy(&n0, sh0[si].Name, 4);
            memcpy(&n1, sh0[si].Name + 4, 4);
            mix32_hdr(real_hdr_hash, n0);
            mix32_hdr(real_hdr_hash, n1);
            mix32_hdr(real_hdr_hash, sh0[si].VirtualAddress);
            mix32_hdr(real_hdr_hash, sh0[si].Characteristics);
        }
    }

    vector<pair<uint32_t, uint32_t>> active_relocs;
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
        const uint32_t rel_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
        const uint32_t rel_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
        if (rel_rva && rel_sz && (uint64_t)rel_rva + rel_sz <= buf_sz64) {
            uint32_t pos = 0;
            while ((uint64_t)pos + sizeof(IMAGE_BASE_RELOCATION) <= rel_sz) {
                const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(buf + rel_rva + pos);
                if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || (uint64_t)pos + blk->SizeOfBlock > rel_sz)
                    break;
                const uint32_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                const auto* ents = reinterpret_cast<const uint16_t*>(blk + 1);
                for (uint32_t ei = 0; ei < cnt; ++ei) {
                    const uint16_t typ = ents[ei] >> 12;
                    if (typ == IMAGE_REL_BASED_ABSOLUTE)
                        continue;
                    const uint32_t tr = blk->VirtualAddress + (ents[ei] & 0x0FFFu);
                    active_relocs.emplace_back(tr, tr + (typ == IMAGE_REL_BASED_DIR64 ? 8u : 4u));
                }
                pos += blk->SizeOfBlock;
            }
            sort(active_relocs.begin(), active_relocs.end());
        }
    }
    auto clip_reloc_end = [&](uint32_t start, uint32_t cand_end) -> uint32_t {
        if (cand_end <= start)
            return start;
        auto it = upper_bound(active_relocs.begin(), active_relocs.end(), start,
                              [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
        if (it != active_relocs.begin() && (it - 1)->second > start)
            return start;
        if (it != active_relocs.end() && it->first < cand_end)
            cand_end = it->first;
        return (cand_end > start) ? cand_end : start;
    };

    Ent8SealHeader seal_hdr{};
    seal_hdr.session_salt = (ent8_rand32() | 0x01010101u);

    auto add_seal_window = [&](uint32_t rva, uint32_t len, uint32_t flags) {
        if (seal_hdr.win_count >= 4u || rva == 0u || len < 16u || (uint64_t)rva + len > buf_sz64)
            return;
        for (uint32_t w = 0; w < seal_hdr.win_count; ++w) {
            if (rva < seal_hdr.windows[w].rva + seal_hdr.windows[w].len && (rva + len) > seal_hdr.windows[w].rva)
                return;
        }
        auto& dst = seal_hdr.windows[seal_hdr.win_count++];
        dst.rva = rva;
        dst.len = len;
        dst.masked_fnv = 0u;
        dst.flags = flags;
    };

    auto* sec_textx = sec_code_;
    if (sec_textx && total_size_used >= 64u) {
        const uint32_t max_w0 = (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE) ? (256u * 1024u) : (4u * 1024u * 1024u);
        const uint32_t raw_end = (uint32_t)min<uint64_t>(buf_sz64, (uint64_t)sec_textx->VirtualAddress +
                                                                       min<uint32_t>(total_size_used, max_w0));
        const uint32_t safe_end = clip_reloc_end(sec_textx->VirtualAddress, raw_end);
        if (safe_end > sec_textx->VirtualAddress + 32u)
            add_seal_window(sec_textx->VirtualAddress, safe_end - sec_textx->VirtualAddress, 1u);
    }
    if (auto* txt_s = pe->section(".text")) {
        if ((txt_s->Characteristics & IMAGE_SCN_MEM_DISCARDABLE) == 0u && txt_s->VirtualAddress < buf_sz64) {
            vector<size_t> w_cands;
            w_cands.reserve(min<size_t>(functions.size(), 512u));
            for (size_t fi = 0; fi < functions.size(); ++fi) {
                const auto& fn = functions[fi];
                if (fn.has_jumptables || fn.reloc_base_va == 0 || fn.size < 24u)
                    continue;
                const uint32_t wrva = txt_s->VirtualAddress + fn.offset;
                if (wrva < buf_sz64 && (buf[wrva] == 0xE9 || buf[wrva] == 0xEB))
                    w_cands.push_back(fi);
            }
            sort(w_cands.begin(), w_cands.end(),
                 [&](size_t a, size_t b) { return functions[a].size > functions[b].size; });
            for (size_t fi : w_cands) {
                if (seal_hdr.win_count >= 4u)
                    break;
                const auto& fn = functions[fi];
                const uint32_t w_rva = txt_s->VirtualAddress + fn.offset;
                const uint32_t w_lim =
                    (uint32_t)min<uint64_t>(buf_sz64, (uint64_t)w_rva + min<uint32_t>(fn.size, 4096u));
                const uint32_t w_end = clip_reloc_end(w_rva, w_lim);
                if (w_end > w_rva + 16u)
                    add_seal_window(w_rva, w_end - w_rva, 2u);
            }
        }
    }

    uint32_t win_meta_digest = seal_hash_basis_;
    for (uint32_t wi = 0; wi < seal_hdr.win_count; ++wi) {
        mix32_hdr(win_meta_digest, seal_hdr.windows[wi].rva);
        mix32_hdr(win_meta_digest, seal_hdr.windows[wi].len);
        mix32_hdr(win_meta_digest, seal_hdr.windows[wi].flags);
    }

    uint32_t real_win_mix = seal_hash_basis_ ^ real_hdr_hash;
    mix32_hdr(real_win_mix, win_meta_digest);
    for (uint32_t w = 0; w < seal_hdr.win_count; ++w) {
        const uint32_t w_fnv = fnv1a_span(buf + seal_hdr.windows[w].rva, seal_hdr.windows[w].len);
        seal_hdr.windows[w].masked_fnv = w_fnv ^ seal_domain_mask(seal_hdr.session_salt, kSealDomWin + w);
        mix32_hdr(real_win_mix, w_fnv);
    }

    // ---- 3. Polymorphic .ndata descriptor table encryption (3 selectable modes) ----
    uint8_t tbl_mode = (uint8_t)(ent8_rand32() % 3u);
    uint32_t tbl_key = (ent8_rand32() | 0x01010101u);
    const uint32_t tbl_key_obf = tbl_key ^ real_win_mix;
    uint8_t tbl_rot = (uint8_t)(7 + (ent8_rand32() % 11));
    uint32_t tbl_mul = (ent8_rand32() | 1u) | 0x01000001u;
    uint32_t tbl_inv = 1u;
    for (int ni = 0; ni < 5; ++ni)
        tbl_inv *= (2u - tbl_mul * tbl_inv);

    auto compute_tbl_mask = [&](uint32_t idx) -> uint32_t {
        if (tbl_mode == 1u) {
            uint32_t h = tbl_key + idx * 0x85EBCA6Bu;
            h ^= (h >> 16);
            h *= 0x85EBCA6Bu;
            h ^= (h >> 13);
            h *= tbl_mul;
            h ^= (h >> 16);
            return h;
        }
        if (tbl_mode == 2u) {
            uint32_t h = (tbl_key ^ (idx * 0x27D4EB2Du)) + 0x165667B1u;
            h = ((h >> 11) | (h << 21)) ^ tbl_mul;
            h *= 0xC2B2AE35u;
            return h ^ (h >> 15);
        }
        uint32_t m = tbl_key ^ (idx * 0x9E3779B1u);
        return ((m << tbl_rot) | (m >> (32 - tbl_rot))) * tbl_mul;
    };

    auto enc_tbl_word = [&](uint32_t w, uint32_t m) -> uint32_t {
        if (tbl_mode == 2u)
            return (w ^ m) * tbl_mul;
        return w ^ m;
    };

    uint32_t iat_tbl_rva = 0, iat_cnt = (uint32_t)hidden_iats.size();
    uint32_t str_tbl_rva = 0, str_cnt = (uint32_t)enc_strings.size();
    memset(buf + ndata_seal_rva, 0, PE_NDATA_TABLES_OFFSET - PE_NDATA_SEAL_OFFSET);
    uint32_t nd_off = PE_NDATA_TABLES_OFFSET;
    if (iat_cnt > 0 && nd_off + iat_cnt * sizeof(HiddenIatEntry) <= sec_keys->SizeOfRawData) {
        iat_tbl_rva = ndata_rva + nd_off;
        for (uint32_t idx = 0; idx < iat_cnt; ++idx) {
            HiddenIatEntry e = hidden_iats[idx];
            uint32_t m = compute_tbl_mask(idx);
            e.iat_rva = enc_tbl_word(e.iat_rva, m);
            e.fnv_hash = enc_tbl_word(e.fnv_hash, m);
            memcpy(buf + iat_tbl_rva + idx * sizeof(HiddenIatEntry), &e, sizeof(e));
        }
        nd_off += (uint32_t)(iat_cnt * sizeof(HiddenIatEntry));
    } else {
        iat_cnt = 0;
    }
    if (str_cnt > 0 && nd_off + str_cnt * sizeof(EncStrEntry) <= sec_keys->SizeOfRawData) {
        str_tbl_rva = ndata_rva + nd_off;
        for (uint32_t idx = 0; idx < str_cnt; ++idx) {
            EncStrEntry e = enc_strings[idx];
            uint32_t m = compute_tbl_mask(idx);
            e.rva = enc_tbl_word(e.rva, m);
            e.len_mode = enc_tbl_word(e.len_mode, m);
            e.key0 = enc_tbl_word(e.key0, m);
            e.key1 = enc_tbl_word(e.key1, m);
            memcpy(buf + str_tbl_rva + idx * sizeof(EncStrEntry), &e, sizeof(e));
        }
        nd_off += (uint32_t)(str_cnt * sizeof(EncStrEntry));
    } else {
        str_cnt = 0;
    }

    /* ---- Locate pre-OEP TLS callback slot if IMAGE_DIRECTORY_ENTRY_TLS has active callbacks ---- */
    bool has_tls = false;
    uint32_t cb_arr_rva = 0u;
    uint32_t cb0_rva = 0u;
    uint32_t tls_thunk_rva = 0u;
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS &&
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0) {
        const uint32_t tls_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
        if ((uint64_t)tls_rva + sizeof(IMAGE_TLS_DIRECTORY64) <= buf_sz64) {
            uint64_t cb_arr_va = 0;
            memcpy(&cb_arr_va, buf + tls_rva + offsetof(IMAGE_TLS_DIRECTORY64, AddressOfCallBacks), sizeof(cb_arr_va));
            if (cb_arr_va >= opt->ImageBase && (cb_arr_va - opt->ImageBase) + sizeof(uint64_t) <= buf_sz64) {
                const uint32_t arr_rva = (uint32_t)(cb_arr_va - opt->ImageBase);
                uint64_t cb0_va = 0;
                memcpy(&cb0_va, buf + arr_rva, sizeof(cb0_va));
                if (cb0_va > opt->ImageBase && (cb0_va - opt->ImageBase) < buf_sz64) {
                    has_tls = true;
                    cb_arr_rva = arr_rva;
                    cb0_rva = (uint32_t)(cb0_va - opt->ImageBase);
                }
            }
        }
    }

    /* ---- Polymorphic key-chained decryptor & integrity verifier (.rsdata) ---- */
    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    asmjit::x86::Assembler a(&ch);
    if (!stub_prologue_bytes_.empty()) {
        a.embed(stub_prologue_bytes_.data(), (uint32_t)stub_prologue_bytes_.size());
        if (stub_prologue_mode_ == 2u) {
            a.pop(x86::r11);
            a.sub(x86::r11, (int32_t)stub_base);
        } else if (stub_prologue_mode_ == 3u) {
            a.lea(x86::r11, x86::qword_ptr(x86::r11, -(int32_t)stub_base));
        }
    } else {
        a.embed("\xE8\x00\x00\x00\x00", 5);  // call $+5
        a.pop(x86::r11);                     // r11 = image_base + stub_base
        a.sub(x86::r11, (int32_t)stub_base); // r11 = image_base
    }

    // Save all entry caller registers (DLL hinstDLL/fdwReason/lpvReserved, SYS DriverObject/RegistryPath)
    a.push(x86::rcx);
    a.push(x86::rdx);
    a.push(x86::r8);
    a.push(x86::r9);
    a.push(x86::rbx);
    a.push(x86::rbp);
    a.push(x86::rsi);
    a.push(x86::rdi);
    a.push(x86::r12);
    a.push(x86::r13);
    a.push(x86::r14);
    a.push(x86::r15);

    if (has_tls) {
        a.push(0); // mode = 0 (OEP path)
        asmjit::Label common_body = a.newLabel();
        a.jmp(common_body);

        const uint32_t tls_off = ch.textSection() ? (uint32_t)ch.textSection()->buffer().size() : 0u;
        tls_thunk_rva = stub_rva + tls_off;
        const uint32_t tls_base = tls_thunk_rva + 5u;
        a.embed("\xE8\x00\x00\x00\x00", 5);
        a.pop(x86::r11);
        a.sub(x86::r11, (int32_t)tls_base);

        asmjit::Label tls_slow = a.newLabel(), tls_bad = a.newLabel(), tls_fast_ok = a.newLabel();
        a.lea(x86::r10, x86::qword_ptr(x86::r11, (int32_t)ndata_seal_rva));
        a.cmp(x86::dword_ptr(x86::r10, (int32_t)(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
        a.jne(tls_slow);
        a.cmp(x86::dword_ptr(x86::r10, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)), 0);
        a.jne(tls_bad);
        a.mov(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)));
        a.xor_(x86::eax, x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.cmp(x86::eax, (int32_t)ENT8_TAMPER_COOKIE_OK);
        a.je(tls_fast_ok);
        a.bind(tls_bad);
        a.mov(x86::dword_ptr(x86::r10, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.lock().inc(x86::dword_ptr(x86::r10, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
        a.ud2();
        a.bind(tls_fast_ok);
        a.lea(x86::rax, x86::qword_ptr(x86::r11, (int32_t)cb0_rva));
        a.jmp(x86::rax);

        a.bind(tls_slow);
        a.push(x86::rcx);
        a.push(x86::rdx);
        a.push(x86::r8);
        a.push(x86::r9);
        a.push(x86::rbx);
        a.push(x86::rbp);
        a.push(x86::rsi);
        a.push(x86::rdi);
        a.push(x86::r12);
        a.push(x86::r13);
        a.push(x86::r14);
        a.push(x86::r15);
        a.push(1); // mode = 1 (TLS pre-OEP init -> jump to cb0_rva)
        a.bind(common_body);
    }

    asmjit::Label nt_find = a.newLabel();
    const bool has_nt_find = (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE);
    if (has_nt_find) {
        asmjit::Label dbg_ok = a.newLabel();
        asmjit::x86::Mem peb_mem = x86::qword_ptr(0x60);
        peb_mem.setSegment(x86::gs);
        a.mov(x86::r10, peb_mem);
        a.movzx(x86::r10d, x86::byte_ptr(x86::r10, 2));
        a.test(x86::r10d, x86::r10d);
        a.jz(dbg_ok);
        a.ud2();
        a.bind(dbg_ok);

        asmjit::Label ngf_ok = a.newLabel();
        a.mov(x86::r10, peb_mem);
        a.mov(x86::r10d, x86::dword_ptr(x86::r10, 0xBC));
        a.and_(x86::r10d, 0x70);
        a.jz(ngf_ok);
        a.ud2();
        a.bind(ngf_ok);

        asmjit::Label bp_ok = a.newLabel();
        a.cmp(x86::byte_ptr(x86::r11, (int32_t)orig_ep), (int8_t)0xCC);
        a.jne(bp_ok);
        a.ud2();
        a.bind(bp_ok);

        // Runtime ntdll ProcessDebugPort (class 7) & Hardware Breakpoint (Dr0..Dr3) check
        const uint32_t h_nt_qip = keyed_hash_cstr("NtQueryInformationProcess");
        const uint32_t h_nt_gct = keyed_hash_cstr("NtGetContextThread");
        const int32_t off_cflags = (int32_t)offsetof(CONTEXT, ContextFlags);
        const int32_t off_dr0 = (int32_t)offsetof(CONTEXT, Dr0);
        const int32_t off_dr1 = (int32_t)offsetof(CONTEXT, Dr1);
        const int32_t off_dr2 = (int32_t)offsetof(CONTEXT, Dr2);
        const int32_t off_dr3 = (int32_t)offsetof(CONTEXT, Dr3);

        // Helper inline walker over PEB -> Ldr -> InMemoryOrderModuleList matching ntdll.dll by hash
        const uint32_t h_ntdll = keyed_hash_cstr("ntdll.dll");
        asmjit::Label nt_after = a.newLabel();
        a.jmp(nt_after);
        a.bind(nt_find);
        {
            asmjit::Label mod_loop = a.newLabel(), mod_hl = a.newLabel(), mod_lc = a.newLabel();
            asmjit::Label mod_next = a.newLabel(), mod_found = a.newLabel(), mod_nf = a.newLabel();
            asmjit::Label nl = a.newLabel(), nf = a.newLabel(), hl = a.newLabel(), hd = a.newLabel();
            a.push(x86::rbx);
            a.push(x86::r12);
            a.mov(x86::r12d, x86::ecx);
            asmjit::x86::Mem peb_nt = x86::qword_ptr(0x60);
            peb_nt.setSegment(x86::gs);
            a.mov(x86::rax, peb_nt);
            a.mov(x86::rax, x86::qword_ptr(x86::rax, 0x18)); // Ldr
            a.lea(x86::rdx, x86::qword_ptr(x86::rax, 0x20)); // &InMemoryOrderModuleList head
            a.mov(x86::rbx, x86::qword_ptr(x86::rdx));       // first entry
            a.mov(x86::r11d, 64);
            a.bind(mod_loop);
            a.cmp(x86::rbx, x86::rdx);
            a.je(mod_nf);
            a.test(x86::r11d, x86::r11d);
            a.jz(mod_nf);
            a.dec(x86::r11d);
            a.movzx(x86::ecx, x86::word_ptr(x86::rbx, 0x48)); // BaseDllName.Length (bytes)
            a.shr(x86::ecx, 1);
            a.test(x86::ecx, x86::ecx);
            a.jz(mod_next);
            a.mov(x86::r10, x86::qword_ptr(x86::rbx, 0x50)); // BaseDllName.Buffer
            a.test(x86::r10, x86::r10);
            a.jz(mod_next);
            a.mov(x86::eax, (int32_t)seal_hash_basis_);
            a.bind(mod_hl);
            a.movzx(x86::esi, x86::word_ptr(x86::r10));
            a.cmp(x86::esi, 'A');
            a.jb(mod_lc);
            a.cmp(x86::esi, 'Z');
            a.ja(mod_lc);
            a.or_(x86::esi, 0x20);
            a.bind(mod_lc);
            a.xor_(x86::eax, x86::esi);
            a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
            a.rol(x86::eax, seal_hash_rot_);
            a.add(x86::r10, 2);
            a.dec(x86::ecx);
            a.jnz(mod_hl);
            a.cmp(x86::eax, (int32_t)h_ntdll);
            a.je(mod_found);
            a.bind(mod_next);
            a.mov(x86::rbx, x86::qword_ptr(x86::rbx));
            a.jmp(mod_loop);
            a.bind(mod_nf);
            a.pop(x86::r12);
            a.pop(x86::rbx);
            a.xor_(x86::eax, x86::eax);
            a.ret();
            a.bind(mod_found);
            a.mov(x86::r8, x86::qword_ptr(x86::rbx, 0x20)); // DllBase
            a.mov(x86::ecx, x86::r12d);
            a.pop(x86::r12);
            a.pop(x86::rbx);
            a.test(x86::r8, x86::r8);
            a.jz(nf);
            a.mov(x86::edx, x86::dword_ptr(x86::r8, 0x3C));
            a.add(x86::rdx, x86::r8);
            a.mov(x86::edx, x86::dword_ptr(x86::rdx, 0x88));
            a.test(x86::edx, x86::edx);
            a.jz(nf);
            a.add(x86::rdx, x86::r8);
            a.mov(x86::r9d, x86::dword_ptr(x86::rdx, 0x18));
            a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x20));
            a.add(x86::r10, x86::r8);
            a.bind(nl);
            a.test(x86::r9d, x86::r9d);
            a.jz(nf);
            a.dec(x86::r9d);
            a.mov(x86::r11d, x86::dword_ptr(x86::r10, x86::r9, 2));
            a.add(x86::r11, x86::r8);
            a.mov(x86::eax, (int32_t)seal_hash_basis_);
            a.bind(hl);
            a.movzx(x86::esi, x86::byte_ptr(x86::r11));
            a.test(x86::esi, x86::esi);
            a.jz(hd);
            a.xor_(x86::eax, x86::esi);
            a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
            a.rol(x86::eax, seal_hash_rot_);
            a.inc(x86::r11);
            a.jmp(hl);
            a.bind(hd);
            a.cmp(x86::eax, x86::ecx);
            a.jne(nl);
            a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x24));
            a.add(x86::r10, x86::r8);
            a.movzx(x86::r9d, x86::word_ptr(x86::r10, x86::r9, 1));
            a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x1C));
            a.add(x86::r10, x86::r8);
            a.mov(x86::eax, x86::dword_ptr(x86::r10, x86::r9, 2));
            a.add(x86::rax, x86::r8);
            a.ret();
            a.bind(nf);
            a.xor_(x86::eax, x86::eax);
            a.ret();
        }
        a.bind(nt_after);

        // Save r11 (image_base) & rsp in rbx (callee-saved across syscall)
        a.push(x86::r11);
        a.mov(x86::rbx, x86::rsp);
        a.and_(x86::rsp, -16);
        a.sub(x86::rsp, 0x540);

        // 1) ProcessDebugPort (7), ProcessDebugObjectHandle (0x1E), ProcessDebugFlags (0x1F)
        //    via NtQueryInformationProcess with fail-closed lookup/status and inline-hook checks.
        asmjit::Label nt_bad = a.newLabel(), nt_checks_done = a.newLabel();
        auto emit_inline_hook_check = [&](const x86::Gp& fn_reg) {
            a.cmp(x86::byte_ptr(fn_reg), (int8_t)0xCC);
            a.je(nt_bad);
            a.cmp(x86::byte_ptr(fn_reg), (int8_t)0xE9);
            a.je(nt_bad);
            a.cmp(x86::byte_ptr(fn_reg), (int8_t)0xEB);
            a.je(nt_bad);
            a.cmp(x86::word_ptr(fn_reg), (int16_t)0x25FF);
            a.je(nt_bad);
        };
        {
            a.mov(x86::ecx, (int32_t)h_nt_qip);
            a.call(nt_find);
            a.test(x86::rax, x86::rax);
            a.jz(nt_bad);
            emit_inline_hook_check(x86::rax);
            a.mov(x86::qword_ptr(x86::rsp, 0x38), x86::rax);

            // 1a) ProcessDebugPort (class 7)
            a.mov(x86::qword_ptr(x86::rsp, 0x30), 0);
            a.mov(x86::qword_ptr(x86::rsp, 0x20), 0);
            a.mov(x86::r9d, 8);
            a.lea(x86::r8, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::edx, 7);
            a.mov(x86::rcx, -1);
            a.call(x86::rax);
            a.test(x86::eax, x86::eax);
            a.jnz(nt_bad);
            a.cmp(x86::qword_ptr(x86::rsp, 0x30), 0);
            a.jne(nt_bad);

            // 1b) ProcessDebugObjectHandle (class 0x1E): clean process yields STATUS_PORT_NOT_SET (0xC0000353)
            asmjit::Label dgo_clean = a.newLabel();
            a.mov(x86::rax, x86::qword_ptr(x86::rsp, 0x38));
            a.mov(x86::qword_ptr(x86::rsp, 0x30), 0);
            a.mov(x86::qword_ptr(x86::rsp, 0x20), 0);
            a.mov(x86::r9d, 8);
            a.lea(x86::r8, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::edx, 0x1E);
            a.mov(x86::rcx, -1);
            a.call(x86::rax);
            a.cmp(x86::eax, (int32_t)0xC0000353u);
            a.je(dgo_clean);
            a.test(x86::eax, x86::eax);
            a.jnz(nt_bad);
            a.cmp(x86::qword_ptr(x86::rsp, 0x30), 0);
            a.jne(nt_bad);
            a.bind(dgo_clean);

            // 1c) ProcessDebugFlags (class 0x1F): 0 indicates debugger present
            a.mov(x86::rax, x86::qword_ptr(x86::rsp, 0x38));
            a.mov(x86::qword_ptr(x86::rsp, 0x30), 0);
            a.mov(x86::qword_ptr(x86::rsp, 0x20), 0);
            a.mov(x86::r9d, 4);
            a.lea(x86::r8, x86::qword_ptr(x86::rsp, 0x30));
            a.mov(x86::edx, 0x1F);
            a.mov(x86::rcx, -1);
            a.call(x86::rax);
            a.test(x86::eax, x86::eax);
            a.jnz(nt_bad);
            a.cmp(x86::dword_ptr(x86::rsp, 0x30), 0);
            a.je(nt_bad);
        }

        // 2) Hardware Debug Registers (Dr0..Dr3) check via NtGetContextThread(-2, &ctx)
        {
            a.mov(x86::ecx, (int32_t)h_nt_gct);
            a.call(nt_find);
            a.test(x86::rax, x86::rax);
            a.jz(nt_bad);
            emit_inline_hook_check(x86::rax);
            a.lea(x86::rdi, x86::qword_ptr(x86::rsp, 0x40)); // 16-aligned CONTEXT buffer
            a.mov(x86::dword_ptr(x86::rdi, off_cflags), (int32_t)CONTEXT_DEBUG_REGISTERS);
            a.xor_(x86::edx, x86::edx);
            a.mov(x86::qword_ptr(x86::rdi, off_dr0), x86::rdx);
            a.mov(x86::qword_ptr(x86::rdi, off_dr1), x86::rdx);
            a.mov(x86::qword_ptr(x86::rdi, off_dr2), x86::rdx);
            a.mov(x86::qword_ptr(x86::rdi, off_dr3), x86::rdx);
            a.mov(x86::rdx, x86::rdi); // arg2: &ctx
            a.mov(x86::rcx, -2);       // arg1: NtCurrentThread()
            a.call(x86::rax);
            a.test(x86::eax, x86::eax);
            a.jnz(nt_bad);
            a.lea(x86::rdi, x86::qword_ptr(x86::rsp, 0x40));
            a.mov(x86::rax, x86::qword_ptr(x86::rdi, off_dr0));
            a.or_(x86::rax, x86::qword_ptr(x86::rdi, off_dr1));
            a.or_(x86::rax, x86::qword_ptr(x86::rdi, off_dr2));
            a.or_(x86::rax, x86::qword_ptr(x86::rdi, off_dr3));
            a.test(x86::rax, x86::rax);
            a.jnz(nt_bad);
            a.jmp(nt_checks_done);
            a.bind(nt_bad);
            a.ud2();
            a.bind(nt_checks_done);
        }

        a.mov(x86::rsp, x86::rbx);
        a.pop(x86::r11);
    }

    // Verify initial strike==0 and valid pre-init or armed seal cookie before computing hdr_hash (r12d)
    a.lea(x86::r15, x86::qword_ptr(x86::r11, (int32_t)ndata_seal_rva));
    {
        asmjit::Label pre_ok = a.newLabel(), pre_bad = a.newLabel();
        a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)), 0);
        a.jne(pre_bad);
        a.mov(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)));
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.cmp(x86::eax, (int32_t)(ENT8_TAMPER_COOKIE_OK ^ kPreInitCookiePoison));
        a.je(pre_ok);
        a.cmp(x86::eax, (int32_t)ENT8_TAMPER_COOKIE_OK);
        a.je(pre_ok);
        a.bind(pre_bad);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.lock().inc(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
        a.ud2();
        a.bind(pre_ok);
    }
    // Compute live PE structural digest (hdr_hash -> r12d) matching compile-time real_hdr_hash
    {
        asmjit::Label d1_done = a.newLabel(), d3_done = a.newLabel(), sec_lp = a.newLabel();
        auto mix_r32 = [&](const x86::Gp& r32) {
            a.xor_(x86::eax, r32);
            a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
            a.rol(x86::eax, seal_hash_rot_);
        };
        a.mov(x86::edx, x86::dword_ptr(x86::r11, 0x3C));
        a.lea(x86::rsi, x86::qword_ptr(x86::r11, x86::rdx));
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        a.movzx(x86::edx, x86::word_ptr(x86::rsi, 0x06));
        a.mov(x86::r14d, x86::edx);
        mix_r32(x86::edx);

        a.mov(x86::edx, x86::dword_ptr(x86::rsi, 0x28));
        mix_r32(x86::edx);

        a.xor_(x86::edx, x86::edx);
        a.xor_(x86::ecx, x86::ecx);
        a.cmp(x86::dword_ptr(x86::rsi, 0x84), 2);
        a.jb(d1_done);
        a.mov(x86::edx, x86::dword_ptr(x86::rsi, 0x90));
        a.mov(x86::ecx, x86::dword_ptr(x86::rsi, 0x94));
        a.bind(d1_done);
        mix_r32(x86::edx);
        mix_r32(x86::ecx);

        a.xor_(x86::edx, x86::edx);
        a.xor_(x86::ecx, x86::ecx);
        a.cmp(x86::dword_ptr(x86::rsi, 0x84), 4);
        a.jb(d3_done);
        a.mov(x86::edx, x86::dword_ptr(x86::rsi, 0xA0));
        a.mov(x86::ecx, x86::dword_ptr(x86::rsi, 0xA4));
        a.bind(d3_done);
        mix_r32(x86::edx);
        mix_r32(x86::ecx);

        a.movzx(x86::ecx, x86::word_ptr(x86::rsi, 0x14));
        a.lea(x86::rcx, x86::qword_ptr(x86::rsi, x86::rcx, 0, 0x18));
        a.bind(sec_lp);
        a.test(x86::r14d, x86::r14d);
        asmjit::Label sec_done = a.newLabel();
        a.jz(sec_done);
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 0));
        mix_r32(x86::edx);
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 4));
        mix_r32(x86::edx);
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 12));
        mix_r32(x86::edx);
        a.mov(x86::edx, x86::dword_ptr(x86::rcx, 36));
        mix_r32(x86::edx);
        a.add(x86::rcx, 40);
        a.dec(x86::r14d);
        a.jmp(sec_lp);
        a.bind(sec_done);

        a.mov(x86::r12d, x86::eax);
        a.mov(x86::edx, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.xor_(x86::edx, (int32_t)kSealDomHdr);
        a.imul(x86::edx, x86::edx, (int32_t)seal_mask_mul_);
        a.rol(x86::edx, seal_hash_rot_);
        a.xor_(x86::eax, x86::edx);
        asmjit::Label hdr_match = a.newLabel();
        a.cmp(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, sealed_hdr_hash)));
        a.je(hdr_match);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.bind(hdr_match);
        a.xor_(x86::r12d, (int32_t)seal_hash_basis_);
    }

    // Fold sealed code windows into runtime win_mix (r12d)
    {
        asmjit::Label wc_ok = a.newLabel(), w_lp = a.newLabel(), b_lp = a.newLabel();
        asmjit::Label w_len_ok = a.newLabel(), w_match = a.newLabel(), w_done = a.newLabel();
        asmjit::Label ck_ok = a.newLabel();

        a.mov(x86::r13d, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, win_count)));
        a.cmp(x86::r13d, (int32_t)seal_hdr.win_count);
        a.je(wc_ok);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.ud2();
        a.bind(wc_ok);

        // Pin immutable window layout (rva, len, flags) inside .rsdata and fold into win_mix
        {
            asmjit::Label wm_lp = a.newLabel(), wm_done = a.newLabel(), wm_ok = a.newLabel();
            a.mov(x86::eax, (int32_t)seal_hash_basis_);
            a.xor_(x86::ebx, x86::ebx);
            a.bind(wm_lp);
            a.cmp(x86::ebx, x86::r13d);
            a.jae(wm_done);
            a.mov(x86::r14, x86::rbx);
            a.shl(x86::r14, 4);
            for (int32_t foff : {0, 4, 12}) {
                a.xor_(x86::eax,
                       x86::dword_ptr(x86::r15, x86::r14, 0, (int32_t)offsetof(Ent8SealHeader, windows) + foff));
                a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
                a.rol(x86::eax, seal_hash_rot_);
            }

            a.inc(x86::ebx);
            a.jmp(wm_lp);
            a.bind(wm_done);
            a.cmp(x86::eax, (int32_t)win_meta_digest);
            a.je(wm_ok);
            a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
            a.lock().inc(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
            a.ud2();
            a.bind(wm_ok);
            a.xor_(x86::r12d, x86::eax);
            a.imul(x86::r12d, x86::r12d, (int32_t)seal_hash_prime_);
            a.rol(x86::r12d, seal_hash_rot_);
        }

        a.xor_(x86::ebx, x86::ebx);
        a.bind(w_lp);
        a.cmp(x86::ebx, x86::r13d);
        a.jae(w_done);
        a.mov(x86::r14, x86::rbx);
        a.shl(x86::r14, 4);
        a.mov(x86::esi, x86::dword_ptr(x86::r15, x86::r14, 0, (int32_t)offsetof(Ent8SealHeader, windows)));
        a.lea(x86::rdi, x86::qword_ptr(x86::r11, x86::rsi));
        a.mov(x86::ecx, x86::dword_ptr(x86::r15, x86::r14, 0, (int32_t)offsetof(Ent8SealHeader, windows) + 4));
        a.cmp(x86::ecx, 16);
        a.jae(w_len_ok);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.ud2();
        a.bind(w_len_ok);

        a.lea(x86::r14, x86::qword_ptr(x86::rdi, x86::rcx));
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        a.bind(b_lp);
        a.movzx(x86::edx, x86::byte_ptr(x86::rdi));
        a.xor_(x86::eax, x86::edx);
        a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        a.rol(x86::eax, seal_hash_rot_);
        a.inc(x86::rdi);
        a.cmp(x86::rdi, x86::r14);
        a.jb(b_lp);

        a.mov(x86::r14, x86::rbx);
        a.shl(x86::r14, 4);
        a.mov(x86::edx, x86::dword_ptr(x86::r15, x86::r14, 0, (int32_t)offsetof(Ent8SealHeader, windows) + 8));
        a.lea(x86::r14d, x86::dword_ptr(x86::rbx, (int32_t)kSealDomWin));
        a.xor_(x86::r14d, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.imul(x86::r14d, x86::r14d, (int32_t)seal_mask_mul_);
        a.rol(x86::r14d, seal_hash_rot_);
        a.xor_(x86::edx, x86::r14d);
        a.cmp(x86::eax, x86::edx);
        a.je(w_match);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.bind(w_match);

        a.xor_(x86::r12d, x86::eax);
        a.imul(x86::r12d, x86::r12d, (int32_t)seal_hash_prime_);
        a.rol(x86::r12d, seal_hash_rot_);
        a.inc(x86::ebx);
        a.jmp(w_lp);
        a.bind(w_done);

        asmjit::Label ck_bad = a.newLabel();
        a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)), 0);
        a.jne(ck_bad);
        a.mov(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)));
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.cmp(x86::eax, (int32_t)(ENT8_TAMPER_COOKIE_OK ^ kPreInitCookiePoison));
        a.je(ck_ok);
        a.cmp(x86::eax, (int32_t)ENT8_TAMPER_COOKIE_OK);
        a.je(ck_ok);
        a.bind(ck_bad);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.lock().inc(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
        a.xor_(x86::r12d, (int32_t)0xBAD5EC01u);
        a.bind(ck_ok);
    }

    // Derive runtime descriptor table key ebp = tbl_key_obf ^ win_mix
    a.mov(x86::ebp, (int32_t)tbl_key_obf);
    a.xor_(x86::ebp, x86::r12d);

    auto emit_tbl_mask = [&](const x86::Gp& idx_reg32) {
        if (tbl_mode == 1u) {
            a.imul(x86::eax, idx_reg32, (int32_t)0x85EBCA6Bu);
            a.add(x86::eax, x86::ebp);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::eax, x86::ecx);
            a.imul(x86::eax, x86::eax, (int32_t)0x85EBCA6Bu);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 13);
            a.xor_(x86::eax, x86::ecx);
            a.imul(x86::eax, x86::eax, (int32_t)tbl_mul);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::eax, x86::ecx);
        } else if (tbl_mode == 2u) {
            a.imul(x86::eax, idx_reg32, (int32_t)0x27D4EB2Du);
            a.xor_(x86::eax, x86::ebp);
            a.add(x86::eax, (int32_t)0x165667B1u);
            a.ror(x86::eax, 11);
            a.xor_(x86::eax, (int32_t)tbl_mul);
            a.imul(x86::eax, x86::eax, (int32_t)0xC2B2AE35u);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 15);
            a.xor_(x86::eax, x86::ecx);
        } else {
            a.imul(x86::eax, idx_reg32, (int32_t)0x9E3779B1u);
            a.xor_(x86::eax, x86::ebp);
            a.rol(x86::eax, tbl_rot);
            a.imul(x86::eax, x86::eax, (int32_t)tbl_mul);
        }
    };

    auto emit_dec_tbl_word = [&](const x86::Gp& dst32, int32_t disp) {
        a.mov(dst32, x86::dword_ptr(x86::rsi, disp));
        if (tbl_mode == 2u)
            a.imul(dst32, dst32, (int32_t)tbl_inv);
        a.xor_(dst32, x86::eax);
    };

    asmjit::Label resolver_lbl = a.newLabel();
    {
        a.push(x86::r12);

        // Atomic 0 -> 2 -> 1 init guard prevents repeat-attach double decryption and gates cookie arming
        asmjit::Label init_wait = a.newLabel(), init_skip = a.newLabel(), init_go = a.newLabel();
        asmjit::Label arm_ok = a.newLabel(), post_ok = a.newLabel();
        a.lea(x86::r14, x86::qword_ptr(x86::r11, (int32_t)(ndata_rva + PE_NDATA_INIT_FLAG_OFF)));
        a.bind(init_wait);
        a.xor_(x86::eax, x86::eax);
        a.mov(x86::ecx, 2);
        a.lock().cmpxchg(x86::dword_ptr(x86::r14), x86::ecx);
        a.jz(init_go);
        a.cmp(x86::eax, 1);
        a.je(init_skip);
        a.pause();
        a.jmp(init_wait);
        a.bind(init_go);

        if (str_cnt > 0) {
            a.lea(x86::rsi, x86::qword_ptr(x86::r11, (int32_t)str_tbl_rva));
            a.xor_(x86::r10d, x86::r10d);

            asmjit::Label sloop = a.newLabel();
            asmjit::Label snext = a.newLabel();
            asmjit::Label m0_loop = a.newLabel();
            asmjit::Label m1_entry = a.newLabel(), m1_loop = a.newLabel(), m1_rnd = a.newLabel();
            asmjit::Label m2_entry = a.newLabel(), m2_loop = a.newLabel();
            asmjit::Label m3_entry = a.newLabel(), m3_loop = a.newLabel();
            asmjit::Label m4_entry = a.newLabel(), m4_loop = a.newLabel(), m4_rnd = a.newLabel();

            a.bind(sloop);
            emit_tbl_mask(x86::r10d);
            emit_dec_tbl_word(x86::edi, 0);
            a.add(x86::rdi, x86::r11);
            emit_dec_tbl_word(x86::edx, 4);
            emit_dec_tbl_word(x86::ebx, 8);
            emit_dec_tbl_word(x86::r9d, 12);

            a.mov(x86::ecx, x86::edx);
            a.shr(x86::ecx, 24);
            a.and_(x86::edx, 0x00FFFFFF);

            a.cmp(x86::ecx, 1);
            a.je(m1_entry);
            a.cmp(x86::ecx, 2);
            a.je(m2_entry);
            a.cmp(x86::ecx, 3);
            a.je(m3_entry);
            a.cmp(x86::ecx, 4);
            a.je(m4_entry);

            // Cipher Mode 0: Dual-key ARX + odd-multiply stream decrypt
            a.xor_(x86::r8d, x86::r8d);
            a.bind(m0_loop);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.imul(x86::eax, x86::r8d, (int32_t)0x9E3779B1u);
            a.add(x86::eax, x86::ebx);
            a.xor_(x86::eax, x86::r9d);
            a.rol(x86::eax, str_rot);
            a.imul(x86::eax, x86::eax, (int32_t)str_mul);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::eax, x86::ecx);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 8);
            a.xor_(x86::eax, x86::ecx);
            a.xor_(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
            a.inc(x86::r8d);
            a.jmp(m0_loop);

            // Cipher Mode 1: 3-round XTEA Feistel keystream decrypt
            a.bind(m1_entry);
            a.xor_(x86::r8d, x86::r8d);
            a.bind(m1_loop);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.imul(x86::eax, x86::r8d, (int32_t)0x85EBCA6Bu);
            a.xor_(x86::eax, x86::ebx);
            a.imul(x86::ecx, x86::r8d, (int32_t)0xC2B2AE35u);
            a.add(x86::ecx, x86::r9d);
            a.mov(x86::r12d, (int32_t)0x9E3779B9u);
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
            a.add(x86::r12d, (int32_t)0x9E3779B9u);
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
            a.xor_(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
            a.inc(x86::r8d);
            a.jmp(m1_loop);

            // Cipher Mode 2: Non-XOR modular-inverse multiplicative affine byte decrypt
            a.bind(m2_entry);
            a.xor_(x86::r8d, x86::r8d);
            a.bind(m2_loop);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.imul(x86::eax, x86::r8d, (int32_t)0x27D4EB2Du);
            a.add(x86::eax, x86::ebx);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::ecx, x86::eax);
            a.imul(x86::eax, x86::r8d, (int32_t)0x165667B1u);
            a.xor_(x86::eax, x86::r9d);
            a.mov(x86::r13d, x86::eax);
            a.shr(x86::r13d, 13);
            a.xor_(x86::r13d, x86::eax);
            a.movzx(x86::eax, x86::byte_ptr(x86::rdi, x86::r8));
            a.imul(x86::eax, x86::eax, (int32_t)(uint32_t)aff_inv);
            a.sub(x86::al, x86::cl);
            a.xor_(x86::al, x86::r13b);
            a.mov(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
            a.inc(x86::r8d);
            a.jmp(m2_loop);

            // Cipher Mode 3: Stateful ciphertext-feedback ARX ratchet decrypt
            a.bind(m3_entry);
            a.mov(x86::r12d, x86::r9d);
            a.rol(x86::r12d, 13);
            a.xor_(x86::r12d, x86::ebx);
            a.xor_(x86::r8d, x86::r8d);
            a.bind(m3_loop);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.mov(x86::eax, x86::r12d);
            a.add(x86::eax, x86::r8d);
            a.add(x86::eax, (int32_t)0x85EBCA6Bu);
            a.rol(x86::eax, 7);
            a.imul(x86::eax, x86::eax, (int32_t)0xC2B2AE35u);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::ecx, x86::eax);
            a.mov(x86::r13d, x86::r12d);
            a.shr(x86::r13d, 8);
            a.movzx(x86::eax, x86::byte_ptr(x86::rdi, x86::r8));
            a.mov(x86::r14d, x86::eax);
            a.xor_(x86::al, x86::r13b);
            a.sub(x86::al, x86::cl);
            a.mov(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
            a.xor_(x86::r12d, x86::r14d);
            a.rol(x86::r12d, 5);
            a.add(x86::r12d, x86::r9d);
            a.inc(x86::r8d);
            a.jmp(m3_loop);

            // Cipher Mode 4: 4-round ARX Feistel sponge with ciphertext feedback & affine layer
            a.bind(m4_entry);
            a.mov(x86::r12d, x86::ebx);
            a.xor_(x86::r12d, (int32_t)0xA5A55A5Au);
            a.mov(x86::r13d, x86::r9d);
            a.add(x86::r13d, (int32_t)0x3C6EF372u);
            a.xor_(x86::r8d, x86::r8d);
            a.bind(m4_loop);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.imul(x86::r14d, x86::r8d, (int32_t)0x9E3779B1u);
            a.add(x86::r14d, x86::r12d);
            a.imul(x86::r15d, x86::r8d, (int32_t)0x85EBCA6Bu);
            a.xor_(x86::r15d, x86::r13d);
            a.mov(x86::ecx, 4);
            a.bind(m4_rnd);
            a.mov(x86::eax, x86::r15d);
            a.rol(x86::eax, 7);
            a.imul(x86::eax, x86::eax, (int32_t)0xC2B2AE35u);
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
            a.movzx(x86::ecx, x86::byte_ptr(x86::rdi, x86::r8));
            a.push(x86::rcx);
            a.imul(x86::ecx, x86::ecx, (int32_t)(uint32_t)aff_inv);
            a.xor_(x86::cl, x86::al);
            a.mov(x86::byte_ptr(x86::rdi, x86::r8), x86::cl);
            a.pop(x86::rax);
            a.rol(x86::r12d, 9);
            a.add(x86::r12d, x86::eax);
            a.imul(x86::eax, x86::r12d, (int32_t)0x27D4EB2Du);
            a.ror(x86::r13d, 7);
            a.xor_(x86::r13d, x86::eax);
            a.inc(x86::r8d);
            a.jmp(m4_loop);

            a.bind(snext);
            a.add(x86::rsi, 16);
            a.inc(x86::r10d);
            a.cmp(x86::r10d, str_cnt);
            a.jb(sloop);
        }

        if (iat_cnt > 0) {
            a.lea(x86::rsi, x86::qword_ptr(x86::r11, (int32_t)iat_tbl_rva));
            a.xor_(x86::ebx, x86::ebx);
            asmjit::Label iloop = a.newLabel();
            a.bind(iloop);
            emit_tbl_mask(x86::ebx);
            emit_dec_tbl_word(x86::edi, 0);
            emit_dec_tbl_word(x86::ecx, 4);
            a.push(x86::rsi);
            a.push(x86::rdi);
            a.push(x86::rbx);
            a.push(x86::r11);
            a.call(resolver_lbl);
            a.pop(x86::r11);
            a.pop(x86::rbx);
            a.pop(x86::rdi);
            a.pop(x86::rsi);
            a.test(x86::rax, x86::rax);
            asmjit::Label iskip = a.newLabel();
            a.jz(iskip);
            a.mov(x86::qword_ptr(x86::r11, x86::rdi), x86::rax);
            a.bind(iskip);
            a.add(x86::rsi, 8);
            a.inc(x86::ebx);
            a.cmp(x86::ebx, iat_cnt);
            a.jb(iloop);
        }

        // Erase decrypted string descriptor keys and hidden-IAT hash table from .ndata post-init
        // so post-OEP memory dumps cannot recover per-string keys, RVAs, or API hashes.
        if (str_cnt > 0 && str_tbl_rva != 0) {
            a.lea(x86::rdi, x86::qword_ptr(x86::r11, (int32_t)str_tbl_rva));
            a.mov(x86::ecx, (int32_t)(str_cnt * 16u));
            a.xor_(x86::eax, x86::eax);
            a.rep().stosb();
        }
        if (iat_cnt > 0 && iat_tbl_rva != 0) {
            a.lea(x86::rdi, x86::qword_ptr(x86::r11, (int32_t)iat_tbl_rva));
            a.mov(x86::ecx, (int32_t)(iat_cnt * 8u));
            a.xor_(x86::eax, x86::eax);
            a.rep().stosb();
        }

        if (has_nt_find && !ro_restore_ranges.empty()) {
            const uint32_t h_nt_prot = keyed_hash_cstr("NtProtectVirtualMemory");
            asmjit::Label skip_prot = a.newLabel();
            a.push(x86::r11);
            a.push(x86::rbx);
            a.mov(x86::rbx, x86::rsp);
            a.and_(x86::rsp, -16);
            a.sub(x86::rsp, 0x48);
            a.mov(x86::ecx, (int32_t)h_nt_prot);
            a.call(nt_find);
            a.test(x86::rax, x86::rax);
            a.jz(skip_prot);
            a.mov(x86::r15, x86::rax);
            for (const auto& rr : ro_restore_ranges) {
                a.mov(x86::r11, x86::qword_ptr(x86::rbx, 8));
                a.lea(x86::rax, x86::qword_ptr(x86::r11, (int32_t)rr.first));
                a.mov(x86::qword_ptr(x86::rsp, 0x28), x86::rax);
                a.mov(x86::qword_ptr(x86::rsp, 0x30), (int64_t)rr.second);
                a.lea(x86::rax, x86::qword_ptr(x86::rsp, 0x38));
                a.mov(x86::qword_ptr(x86::rsp, 0x20), x86::rax);
                a.mov(x86::r9d, 2); // PAGE_READONLY
                a.lea(x86::r8, x86::qword_ptr(x86::rsp, 0x30));
                a.lea(x86::rdx, x86::qword_ptr(x86::rsp, 0x28));
                a.mov(x86::rcx, -1);
                a.call(x86::r15);
            }
            a.bind(skip_prot);
            a.mov(x86::rsp, x86::rbx);
            a.pop(x86::rbx);
            a.pop(x86::r11);
        }

        asmjit::Label arm_bad = a.newLabel();
        a.lea(x86::r15, x86::qword_ptr(x86::r11, (int32_t)ndata_seal_rva));
        a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)), 0);
        a.jne(arm_bad);
        a.mov(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)));
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.cmp(x86::eax, (int32_t)(ENT8_TAMPER_COOKIE_OK ^ kPreInitCookiePoison));
        a.je(arm_ok);
        a.bind(arm_bad);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), 0);
        a.lock().inc(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)));
        a.ud2();
        a.bind(arm_ok);
        a.mov(x86::eax, (int32_t)ENT8_TAMPER_COOKIE_OK);
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.mov(x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)), x86::eax);
        a.mov(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);

        a.bind(init_skip);
        a.pop(x86::r12);
        a.lea(x86::r15, x86::qword_ptr(x86::r11, (int32_t)ndata_seal_rva));
        a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_INIT_FLAG_OFF - PE_NDATA_SEAL_OFFSET)), 1);
        a.jne(arm_bad);
        a.cmp(x86::dword_ptr(x86::r15, (int32_t)(PE_NDATA_STRIKE_OFF - PE_NDATA_SEAL_OFFSET)), 0);
        a.jne(arm_bad);
        a.mov(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, tamper_cookie)));
        a.xor_(x86::eax, x86::dword_ptr(x86::r15, (int32_t)offsetof(Ent8SealHeader, session_salt)));
        a.cmp(x86::eax, (int32_t)ENT8_TAMPER_COOKIE_OK);
        a.je(post_ok);
        a.jmp(arm_bad);
        a.bind(post_ok);
    }

    // Key-chained self-verification over all stub code emitted before this point
    const uint32_t tail_hash_off = ch.textSection() ? (uint32_t)ch.textSection()->buffer().size() : 0u;
    {
        asmjit::Label th_loop = a.newLabel();
        a.mov(x86::ebx, (int32_t)seal_hash_basis_);
        a.lea(x86::rsi, x86::qword_ptr(x86::r11, (int32_t)stub_rva));
        a.xor_(x86::edx, x86::edx);
        a.bind(th_loop);
        a.movzx(x86::eax, x86::byte_ptr(x86::rsi, x86::rdx));
        a.xor_(x86::ebx, x86::eax);
        a.imul(x86::ebx, x86::ebx, (int32_t)seal_hash_prime_);
        a.rol(x86::ebx, seal_hash_rot_);
        a.inc(x86::edx);
        a.cmp(x86::edx, (int32_t)tail_hash_off);
        a.jb(th_loop);
    }

    a.mov(x86::eax, x86::dword_ptr(x86::r11, (int32_t)hidden_off_rva));
    a.xor_(x86::eax, x86::r12d);
    a.xor_(x86::eax, x86::ebx);
    if (ep_mode == 0u) {
        a.xor_(x86::eax, (int32_t)k2);
        a.sub(x86::eax, (int32_t)k1);
        a.xor_(x86::eax, (int32_t)k2);
        a.sub(x86::eax, (int32_t)k1);
        a.ror(x86::eax, (uint8_t)sa);
        a.xor_(x86::eax, (int32_t)k3);
    } else if (ep_mode == 1u) {
        a.xor_(x86::eax, (int32_t)k2);
        a.ror(x86::eax, (uint8_t)sa);
        a.sub(x86::eax, (int32_t)k1);
        a.imul(x86::eax, x86::eax, (int32_t)ep_inv);
    } else {
        a.sub(x86::eax, (int32_t)k3);
        a.imul(x86::eax, x86::eax, (int32_t)ep_inv);
        a.xor_(x86::eax, (int32_t)k1);
        a.rol(x86::eax, (uint8_t)sa);
        a.sub(x86::eax, (int32_t)k2);
    }
    {
        asmjit::Label ok_ = a.newLabel();
        a.test(x86::eax, x86::eax);
        a.jnz(ok_);
        a.ud2();
        a.bind(ok_);
    }

    if (has_tls) {
        asmjit::Label target_is_ep = a.newLabel();
        a.pop(x86::rcx);
        a.test(x86::ecx, x86::ecx);
        a.jz(target_is_ep);
        a.xor_(x86::eax, (int32_t)(orig_ep ^ cb0_rva));
        a.bind(target_is_ep);
    }

    // Restore caller entry registers and transfer to recovered OEP (or TLS callback)
    a.pop(x86::r15);
    a.pop(x86::r14);
    a.pop(x86::r13);
    a.pop(x86::r12);
    a.pop(x86::rdi);
    a.pop(x86::rsi);
    a.pop(x86::rbp);
    a.pop(x86::rbx);
    a.pop(x86::r9);
    a.pop(x86::r8);
    a.pop(x86::rdx);
    a.pop(x86::rcx);

    a.add(x86::rax, x86::r11); // rax = image_base + ep
    a.jmp(x86::rax);
    if (iat_cnt > 0) {
        const uint32_t h_k32 = keyed_hash_cstr("kernel32.dll");
        const uint32_t h_kb = keyed_hash_cstr("kernelbase.dll");
        const uint32_t h_nt = keyed_hash_cstr("ntdll.dll");
        a.bind(resolver_lbl);
        a.push(x86::rbx);
        a.push(x86::r12);
        a.push(x86::r13);
        a.push(x86::r14);
        a.mov(x86::r12d, x86::ecx); // target export hash

        asmjit::x86::Mem peb_m = x86::qword_ptr(0x60);
        peb_m.setSegment(x86::gs);
        a.mov(x86::rax, peb_m);
        a.mov(x86::rax, x86::qword_ptr(x86::rax, 0x18)); // Ldr
        a.lea(x86::r14, x86::qword_ptr(x86::rax, 0x20)); // &InMemoryOrderModuleList head
        a.mov(x86::rbx, x86::qword_ptr(x86::r14));       // first entry
        a.mov(x86::r13d, 64);                            // module cap

        asmjit::Label m_loop = a.newLabel(), m_hl = a.newLabel(), m_lc = a.newLabel();
        asmjit::Label m_match = a.newLabel(), m_next = a.newLabel(), not_found = a.newLabel();
        asmjit::Label loop_n = a.newLabel(), hash_l = a.newLabel(), hash_done = a.newLabel();

        a.bind(m_loop);
        a.cmp(x86::rbx, x86::r14);
        a.je(not_found);
        a.test(x86::r13d, x86::r13d);
        a.jz(not_found);
        a.dec(x86::r13d);

        a.movzx(x86::ecx, x86::word_ptr(x86::rbx, 0x48)); // BaseDllName.Length (bytes)
        a.shr(x86::ecx, 1);
        a.test(x86::ecx, x86::ecx);
        a.jz(m_next);
        a.mov(x86::r10, x86::qword_ptr(x86::rbx, 0x50)); // BaseDllName.Buffer
        a.test(x86::r10, x86::r10);
        a.jz(m_next);
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        a.bind(m_hl);
        a.movzx(x86::esi, x86::word_ptr(x86::r10));
        a.cmp(x86::esi, 'A');
        a.jb(m_lc);
        a.cmp(x86::esi, 'Z');
        a.ja(m_lc);
        a.or_(x86::esi, 0x20);
        a.bind(m_lc);
        a.xor_(x86::eax, x86::esi);
        a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        a.rol(x86::eax, seal_hash_rot_);
        a.add(x86::r10, 2);
        a.dec(x86::ecx);
        a.jnz(m_hl);

        a.cmp(x86::eax, (int32_t)h_k32);
        a.je(m_match);
        a.cmp(x86::eax, (int32_t)h_kb);
        a.je(m_match);
        a.cmp(x86::eax, (int32_t)h_nt);
        a.je(m_match);
        a.jmp(m_next);

        a.bind(m_match);
        a.mov(x86::r8, x86::qword_ptr(x86::rbx, 0x20)); // DllBase
        a.test(x86::r8, x86::r8);
        a.jz(m_next);
        a.mov(x86::edx, x86::dword_ptr(x86::r8, 0x3C));
        a.add(x86::rdx, x86::r8);
        a.mov(x86::ecx, x86::dword_ptr(x86::rdx, 0x8C)); // Export directory size
        a.mov(x86::edx, x86::dword_ptr(x86::rdx, 0x88)); // Export directory RVA
        a.test(x86::edx, x86::edx);
        a.jz(m_next);
        a.push(x86::rdx); // [rsp+8] = exp_rva
        a.push(x86::rcx); // [rsp+0] = exp_sz
        a.add(x86::rdx, x86::r8);
        a.mov(x86::r9d, x86::dword_ptr(x86::rdx, 0x18));
        a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x20));
        a.add(x86::r10, x86::r8);
        a.bind(loop_n);
        a.test(x86::r9d, x86::r9d);
        asmjit::Label m_next_pop = a.newLabel();
        a.jz(m_next_pop);
        a.dec(x86::r9d);
        a.mov(x86::r11d, x86::dword_ptr(x86::r10, x86::r9, 2));
        a.add(x86::r11, x86::r8);
        a.mov(x86::eax, (int32_t)seal_hash_basis_);
        a.bind(hash_l);
        a.movzx(x86::esi, x86::byte_ptr(x86::r11));
        a.test(x86::esi, x86::esi);
        a.jz(hash_done);
        a.xor_(x86::eax, x86::esi);
        a.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        a.rol(x86::eax, seal_hash_rot_);
        a.inc(x86::r11);
        a.jmp(hash_l);
        a.bind(hash_done);
        a.cmp(x86::eax, x86::r12d);
        a.jne(loop_n);
        a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x24));
        a.add(x86::r10, x86::r8);
        a.movzx(x86::r9d, x86::word_ptr(x86::r10, x86::r9, 1));
        a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x1C));
        a.add(x86::r10, x86::r8);
        a.mov(x86::eax, x86::dword_ptr(x86::r10, x86::r9, 2));
        // Skip forwarder string RVAs inside [exp_rva, exp_rva + exp_sz)
        a.mov(x86::r10d, x86::dword_ptr(x86::rsp, 8)); // exp_rva
        a.mov(x86::r11d, x86::dword_ptr(x86::rsp, 0)); // exp_sz
        a.add(x86::r11d, x86::r10d);                   // exp_end
        a.cmp(x86::eax, x86::r10d);
        asmjit::Label direct_ok = a.newLabel();
        a.jb(direct_ok);
        a.cmp(x86::eax, x86::r11d);
        a.jb(m_next_pop);
        a.bind(direct_ok);
        a.add(x86::rsp, 16);
        a.add(x86::rax, x86::r8);
        a.pop(x86::r14);
        a.pop(x86::r13);
        a.pop(x86::r12);
        a.pop(x86::rbx);
        a.ret();

        a.bind(m_next_pop);
        a.add(x86::rsp, 16);
        a.bind(m_next);
        a.mov(x86::rbx, x86::qword_ptr(x86::rbx));
        a.jmp(m_loop);

        a.bind(not_found);
        a.pop(x86::r14);
        a.pop(x86::r13);
        a.pop(x86::r12);
        a.pop(x86::rbx);
        a.xor_(x86::eax, x86::eax);
        a.ret();
    }

    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz > 4096u || (uint64_t)stub_rva + ssz > buf_sz64 || ssz > sec_stub->SizeOfRawData)
        throw runtime_error("Entry stub exceeded reserved stub region");
    memcpy(buf + stub_rva, sb, ssz);
    if (has_tls && tls_thunk_rva != 0 && (uint64_t)cb_arr_rva + sizeof(uint64_t) <= buf_sz64) {
        const uint64_t patched_cb0 = opt->ImageBase + (uint64_t)tls_thunk_rva;
        memcpy(buf + cb_arr_rva, &patched_cb0, sizeof(patched_cb0));
    }

    // Seal key-chained OEP ciphertext with real_win_mix ^ real_tail_fnv
    const uint32_t real_tail_fnv = fnv1a_span(sb, tail_hash_off);
    const uint32_t final_enc = enc ^ real_win_mix ^ real_tail_fnv;
    memcpy(buf + hidden_off_rva, &final_enc, sizeof(final_enc));

    // Populate Ent8SealHeader in .ndata for cross-function runtime tamper checks
    const uint32_t full_stub_fnv = fnv1a_span(sb, ssz);
    const uint32_t head_fnv = fnv1a_span(sb, min<size_t>(ssz, 128u));
    seal_hdr.stub_rva = stub_rva;
    seal_hdr.stub_len = (uint32_t)ssz;
    seal_hdr.sealed_stub_fnv = full_stub_fnv ^ seal_domain_mask(seal_hdr.session_salt, kSealDomStub);
    seal_hdr.tamper_cookie = (ENT8_TAMPER_COOKIE_OK ^ kPreInitCookiePoison) ^ seal_hdr.session_salt;
    seal_hdr.sealed_head_fnv = head_fnv ^ seal_domain_mask(seal_hdr.session_salt, kSealDomHead);
    seal_hdr.sealed_hdr_hash = real_hdr_hash ^ seal_domain_mask(seal_hdr.session_salt, kSealDomHdr);
    memcpy(buf + ndata_seal_rva, &seal_hdr, sizeof(seal_hdr));

    dbg_log("[dbg] layered entry: hidden_off=%u stub_size=%zu stub_fnv=0x%08X windows=%u hdr=0x%08X\n", hidden_off, ssz,
            full_stub_fnv, seal_hdr.win_count, real_hdr_hash);

    // Emit position-independent PEB + Export Table FNV-1a API resolver into .rsdata
    // (after the entry stub, before kNullUnwindOffset=4096) so runtime checks can resolve
    // kernel32/ntdll APIs dynamically without static .idata entries.
    const uint32_t resolver_rva = stub_rva + (uint32_t)((ssz + 15) & ~15ull);
    const uint64_t stub_limit =
        min<uint64_t>(buf_sz64, (uint64_t)sec_stub->VirtualAddress + min<uint32_t>(4096u, sec_stub->SizeOfRawData));
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && (uint64_t)resolver_rva + 128u <= stub_limit) {
        asmjit::CodeHolder rch;
        rch.init(rt.environment());
        asmjit::x86::Assembler ra(&rch);
        // uint64_t ent8_resolve_api(uint32_t fnv_hash_in_ecx)
        // Walks PEB -> Ldr -> InMemoryOrderModuleList -> 3rd entry (kernel32.dll) -> ExportDir
        asmjit::x86::Mem peb_m = x86::qword_ptr(0x60);
        peb_m.setSegment(x86::gs);
        ra.mov(x86::rax, peb_m);
        ra.mov(x86::rax, x86::qword_ptr(x86::rax, 0x18));  // Ldr
        ra.mov(x86::rax, x86::qword_ptr(x86::rax, 0x20));  // InMemoryOrderModuleList.Flink (exe)
        ra.mov(x86::rax, x86::qword_ptr(x86::rax));        // ntdll.dll
        ra.mov(x86::rax, x86::qword_ptr(x86::rax));        // kernel32.dll
        ra.mov(x86::r8, x86::qword_ptr(x86::rax, 0x20));   // DllBase
        ra.mov(x86::edx, x86::dword_ptr(x86::r8, 0x3C));   // e_lfanew
        ra.add(x86::rdx, x86::r8);                         // IMAGE_NT_HEADERS64
        ra.mov(x86::edx, x86::dword_ptr(x86::rdx, 0x88));  // ExportDir RVA
        ra.add(x86::rdx, x86::r8);                         // IMAGE_EXPORT_DIRECTORY
        ra.mov(x86::r9d, x86::dword_ptr(x86::rdx, 0x18));  // NumberOfNames
        ra.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x20)); // AddressOfNames RVA
        ra.add(x86::r10, x86::r8);
        asmjit::Label loop_n = ra.newLabel(), not_found = ra.newLabel(), hash_l = ra.newLabel(),
                      hash_done = ra.newLabel();
        ra.bind(loop_n);
        ra.test(x86::r9d, x86::r9d);
        ra.jz(not_found);
        ra.dec(x86::r9d);
        ra.mov(x86::r11d, x86::dword_ptr(x86::r10, x86::r9, 2));
        ra.add(x86::r11, x86::r8); // name ptr
        ra.mov(x86::eax, (int32_t)seal_hash_basis_);
        ra.bind(hash_l);
        ra.movzx(x86::esi, x86::byte_ptr(x86::r11));
        ra.test(x86::esi, x86::esi);
        ra.jz(hash_done);
        ra.xor_(x86::eax, x86::esi);
        ra.imul(x86::eax, x86::eax, (int32_t)seal_hash_prime_);
        ra.rol(x86::eax, seal_hash_rot_);
        ra.inc(x86::r11);
        ra.jmp(hash_l);
        ra.bind(hash_done);
        ra.cmp(x86::eax, x86::ecx);
        ra.jne(loop_n);
        ra.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x24)); // AddressOfNameOrdinals
        ra.add(x86::r10, x86::r8);
        ra.movzx(x86::r9d, x86::word_ptr(x86::r10, x86::r9, 1));
        ra.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x1C)); // AddressOfFunctions
        ra.add(x86::r10, x86::r8);
        ra.mov(x86::eax, x86::dword_ptr(x86::r10, x86::r9, 2));
        ra.add(x86::rax, x86::r8);
        ra.ret();
        ra.bind(not_found);
        ra.xor_(x86::eax, x86::eax);
        ra.ret();
        const uint8_t* rb = rch.textSection()->buffer().data();
        const size_t rsz = rch.textSection()->buffer().size();
        if (resolver_rva + rsz <= stub_limit) {
            memcpy(buf + resolver_rva, rb, rsz);
            if (hidden_off + 12 <= sec_keys->SizeOfRawData) {
                memcpy(buf + ndata_rva + hidden_off + 8, &resolver_rva, sizeof(resolver_rva));
            }
        }
    }
    vector<str_cand_t>().swap(cached_str_cands);
}

static bool is_unwind_runtime_symbol(const string& n) {
    static const char* const kUnwindPrefixes[] = {"panic_unwind::",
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
                                                  "RtlUnwindEx"};
    for (const char* p : kUnwindPrefixes) {
        if (n.find(p) != string::npos)
            return true;
    }
    return false;
}

void obfuscator::mark_dispatch_tables() {
    auto* txt = pe->section(".text");
    auto* opt = &pe->nt()->OptionalHeader;
    const uint32_t buf_size = (uint32_t)pe->buffer()->size();

    struct RawPdataSpan {
        uint32_t begin_rva;
        uint32_t end_rva;
        uint8_t flags;
        uint8_t prolog_size;
    };

    vector<RawPdataSpan> pdata_spans;
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        const uint32_t pdata_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
        const uint32_t pdata_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        if (pdata_rva && pdata_sz && (uint64_t)pdata_rva < buf_size) {
            const uint32_t max_bytes = min<uint32_t>(pdata_sz, buf_size - pdata_rva);
            const uint32_t n = max_bytes / 12u;
            pdata_spans.reserve(n);
            for (uint32_t i = 0; i < n; ++i) {
                const uint64_t ent_off = (uint64_t)pdata_rva + (uint64_t)i * 12u;
                if (ent_off + 12u > buf_size)
                    break;
                auto* e = reinterpret_cast<const uint32_t*>(pe->buffer()->data() + ent_off);
                uint32_t begin_rva = e[0];
                uint32_t end_rva = e[1];
                uint32_t unwind_rva = e[2] & ~1u;
                if (begin_rva == 0 || end_rva <= begin_rva)
                    continue;
                uint8_t flags = 0;
                uint8_t prolog = 0;
                if (unwind_rva != 0 && (uint64_t)unwind_rva + 4u <= buf_size) {
                    flags = pe->buffer()->data()[unwind_rva] >> 3;
                    prolog = pe->buffer()->data()[unwind_rva + 1];
                } else {
                    flags = UNW_FLAG_CHAININFO;
                }
                pdata_spans.push_back({begin_rva, end_rva, flags, prolog});
            }
            sort(pdata_spans.begin(), pdata_spans.end(),
                 [](const RawPdataSpan& a, const RawPdataSpan& b) { return a.begin_rva < b.begin_rva; });
        }
    }

    for (auto& fn : functions) {
        if (is_unwind_runtime_symbol(fn.name)) {
            fn.has_jumptables = true;
            vector<pre_insn_t>().swap(fn.pre_insns);
            continue;
        }
        if (txt && !pdata_spans.empty()) {
            const uint64_t fn_rva64 = (uint64_t)txt->VirtualAddress + fn.offset;
            const uint64_t fn_end64 = fn_rva64 + fn.size;
            if (fn_rva64 > 0xFFFFFFFFULL || fn_end64 > 0xFFFFFFFFULL) {
                fn.has_jumptables = true;
                vector<pre_insn_t>().swap(fn.pre_insns);
                continue;
            }
            const uint32_t fn_rva = (uint32_t)fn_rva64;
            const uint32_t fn_end = (uint32_t)fn_end64;
            auto it = lower_bound(pdata_spans.begin(), pdata_spans.end(), fn_rva,
                                  [](const RawPdataSpan& s, uint32_t rva) { return s.end_rva <= rva; });
            int overlap_cnt = 0;
            bool unsafe_unwind = false;
            for (; it != pdata_spans.end() && it->begin_rva < fn_end; ++it) {
                ++overlap_cnt;
                // Functions with SEH/C++/Rust LSDA exception handlers or chained
                // UNWIND_INFO encode RVA-relative try/state ranges inside .text.
                if (it->flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER | UNW_FLAG_CHAININFO)) {
                    unsafe_unwind = true;
                    break;
                }
                if (it->begin_rva != fn_rva) {
                    unsafe_unwind = true;
                    break;
                }
                fn.prolog_size = it->prolog_size;
            }
            if (unsafe_unwind || overlap_cnt > 1) {
                fn.has_jumptables = true;
                vector<pre_insn_t>().swap(fn.pre_insns);
                continue;
            }
        }
        if (fn.has_jumptables)
            vector<pre_insn_t>().swap(fn.pre_insns);
    }
}

bool obfuscator::index_reloc_refs() {
    mark_dispatch_tables();

    auto* txt = pe->section(".text");
    const uint64_t fb = (uint64_t)pe->buffer()->data();
    const uint64_t buf_sz64 = pe->buffer()->size();
    const uint64_t text_begin = txt ? (fb + txt->VirtualAddress) : 0ULL;
    const uint64_t text_end =
        txt ? (fb + min<uint64_t>(buf_sz64, (uint64_t)txt->VirtualAddress + txt->Misc.VirtualSize)) : 0ULL;

    // Pass A: detect functions with unresolved in-section branches (e.g. jump
    // tables, mid-instruction offsets, or unmapped helpers in .text) so their
    // original .text body stays intact and reachable.
    for (auto& fn : functions) {
        if (fn.has_jumptables)
            continue;
        for (const auto& pi : fn.pre_insns) {
            if ((pi.flags & 6u) != 6u)
                continue;
            if ((pi.flags & 8u) != 0 || pi.location_of_data == 0)
                continue;
            bool in_va_table = false;
            if (pi.location_of_data >= fb && (pi.location_of_data - fb) < buf_sz64) {
                const uint32_t tgt_rva = (uint32_t)(pi.location_of_data - fb);
                auto it = lower_bound(va_table.begin(), va_table.end(), tgt_rva,
                                      [](const va_entry_t& e, uint32_t r) { return e.rva < r; });
                in_va_table = (it != va_table.end() && it->rva == tgt_rva);
            }
            if (!in_va_table) {
                if (txt && pi.location_of_data >= text_begin && pi.location_of_data < text_end) {
                    fn.has_jumptables = true;
                    vector<pre_insn_t>().swap(fn.pre_insns);
                    break;
                }
            }
        }
    }

    // Pass B: bind resolvable branch/call targets in pre_insns and track
    // cross-function target instruction IDs.
    cross_target_iids.clear();
    for (auto& fn : functions) {
        if (fn.has_jumptables)
            continue;
        bool drop_fn = false;
        for (auto& pi : fn.pre_insns) {
            if ((pi.flags & 6u) != 6u || (pi.flags & 8u) != 0 || pi.location_of_data == 0) {
                if ((pi.flags & 6u) == 6u && pi.rel_size == 8) {
                    drop_fn = true;
                    break;
                }
                continue;
            }
            if (pi.location_of_data < fb || (pi.location_of_data - fb) >= buf_sz64) {
                if (pi.rel_size == 8) {
                    drop_fn = true;
                    break;
                }
                continue;
            }
            const uint32_t tgt_rva = (uint32_t)(pi.location_of_data - fb);
            auto it = lower_bound(va_table.begin(), va_table.end(), tgt_rva,
                                  [](const va_entry_t& e, uint32_t r) { return e.rva < r; });
            if (it == va_table.end() || it->rva != tgt_rva) {
                if (pi.rel_size == 8) {
                    drop_fn = true;
                    break;
                }
                continue;
            }
            auto fit = find_func_idx(it->func_id);
            if (fit >= functions.size() || functions[fit].has_jumptables) {
                if (pi.rel_size == 8) {
                    drop_fn = true;
                    break;
                }
                continue;
            }
            pi.flags |= 8u;
            pi.tgt.target_func_id = it->func_id;
            pi.tgt.target_inst_id = it->inst_id;
            if (it->func_id != fn.func_id)
                cross_target_iids.push_back(it->inst_id);
        }
        if (drop_fn) {
            fn.has_jumptables = true;
            vector<pre_insn_t>().swap(fn.pre_insns);
        }
    }

    sort(cross_target_iids.begin(), cross_target_iids.end());
    cross_target_iids.erase(unique(cross_target_iids.begin(), cross_target_iids.end()), cross_target_iids.end());
    cross_target_iids.shrink_to_fit();
    vector<va_entry_t>().swap(va_table);
    return true;
}

bool obfuscator::rehydrate_function(function_t& fn) {
    if (fn.has_jumptables || fn.pre_insns.empty())
        return false;
    auto* txt = pe->section(".text");
    if (!txt)
        return false;
    const uint8_t* buf = pe->buffer()->data();
    const uint64_t buf_size = pe->buffer()->size();
    const uint64_t fn_rva = (uint64_t)txt->VirtualAddress + fn.offset;
    if (fn_rva >= buf_size) {
        vector<pre_insn_t>().swap(fn.pre_insns);
        return false;
    }
    const uint8_t* fn_base = buf + fn_rva;

    fn.instructions.clear();
    fn.instructions.reserve(min<size_t>(fn.pre_insns.size() * 3u + 32u, fn.pre_insns.size() + 4096u));
    for (const auto& pi : fn.pre_insns) {
        if (pi.len == 0 || fn_rva + pi.off_in_fn + pi.len > buf_size) {
            vector<instruction_t>().swap(fn.instructions);
            vector<pre_insn_t>().swap(fn.pre_insns);
            return false;
        }
        const uint8_t* ptr = fn_base + pi.off_in_fn;
        const uint64_t va = (uint64_t)ptr;
        instruction_t ins{};
        ins.inst_id = pi.inst_id;
        ins.func_id = fn.func_id;
        ins.block_id = -1;
        ins.is_first_instruction = (pi.flags & 1u) != 0;
        ins.runtime_address = va;
        ins.relocated_address = 0;
        ins.zyinstr = alloc_decoded();
        if (!fast_decode_insn(ptr, pi.len, va, *ins.zyinstr)) {
            vector<instruction_t>().swap(fn.instructions);
            vector<pre_insn_t>().swap(fn.pre_insns);
            return false;
        }
        ins.raw_bytes.assign(ptr, ptr + pi.len);
        ins.has_relative = (pi.flags & 2u) != 0;
        ins.isjmpcall = (pi.flags & 4u) != 0;
        ins.relative.offset = pi.rel_off;
        ins.relative.size = pi.rel_size;
        if (pi.flags & 8u) {
            ins.relative.target_func_id = pi.tgt.target_func_id;
            ins.relative.target_inst_id = pi.tgt.target_inst_id;
            ins.location_of_data = 0;
        } else {
            ins.relative.target_func_id = -1;
            ins.relative.target_inst_id = -1;
            ins.location_of_data = pi.location_of_data;
        }
        fn.instructions.push_back(move(ins));
    }
    vector<pre_insn_t>().swap(fn.pre_insns);
    return !fn.instructions.empty();
}

void obfuscator::compact_function(function_t& fn, vector<pair<int, cross_target_t>>& local_cross) {
    if (fn.fast_inst_lut.size() != fn.instructions.size())
        rebuild_fast_lookup(fn);
    const size_t n = fn.instructions.size();
    vector<uint32_t> slot_off(n, 0u);
    uint32_t total_bytes = 0u;
    for (size_t i = 0; i < n; ++i) {
        slot_off[i] = total_bytes;
        const auto& ins = fn.instructions[i];
        total_bytes += (uint32_t)ins.zyinstr->info.length;
        if (!cross_target_iids.empty() &&
            binary_search(cross_target_iids.begin(), cross_target_iids.end(), ins.inst_id)) {
            local_cross.push_back({ins.inst_id, {fn.func_id, slot_off[i], ins.is_first_instruction}});
        }
    }

    fn.compacted_code.assign(total_bytes, 0x90);
    fn.compacted_relocs.clear();
    for (size_t i = 0; i < n; ++i) {
        const auto& ins = fn.instructions[i];
        const uint32_t len = (uint32_t)ins.zyinstr->info.length;
        if (len == 0)
            continue;
        const size_t copy_len = min<size_t>(len, ins.raw_bytes.size());
        if (copy_len > 0)
            memcpy(fn.compacted_code.data() + slot_off[i], ins.raw_bytes.data(), copy_len);

        if (ins.runtime_address == 0 && ins.relative.target_inst_id == -1)
            continue;
        if (!ins.has_relative)
            continue;

        compact_reloc_t cr{};
        cr.code_off = slot_off[i];
        cr.len = (uint8_t)len;
        cr.rel_off = (uint8_t)ins.relative.offset;
        cr.rel_size = (uint8_t)ins.relative.size;
        const uint32_t disp_bytes = cr.rel_size / 8u;
        if (disp_bytes == 0 || static_cast<uint64_t>(cr.code_off) + cr.rel_off + disp_bytes > total_bytes)
            continue;
        cr.flags = ins.isjmpcall ? 1u : 0u;

        if (!ins.isjmpcall) {
            cr.addr = ins.location_of_data;
        } else if (ins.relative.target_inst_id == -1) {
            cr.addr = ins.runtime_address;
        } else if (ins.relative.target_func_id == fn.func_id) {
            const int32_t slot = lookup_fast_slot(fn, ins.relative.target_inst_id);
            if (slot < 0 || (size_t)slot >= n || fn.instructions[(size_t)slot].inst_id != ins.relative.target_inst_id) {
                continue;
            }
            cr.tgt_byte_off = slot_off[(size_t)slot];
            cr.flags |= 2u | 8u;
            if (fn.instructions[(size_t)slot].is_first_instruction)
                cr.flags |= 4u;
        } else {
            cr.flags |= 8u;
            cr.ext.func_id = ins.relative.target_func_id;
            cr.ext.inst_id = ins.relative.target_inst_id;
        }
        fn.compacted_relocs.push_back(cr);
    }

    if (fn.compacted_relocs.capacity() > fn.compacted_relocs.size() + 32u)
        fn.compacted_relocs.shrink_to_fit();
    fn.compacted_size = total_bytes;
    vector<instruction_t>().swap(fn.instructions);
    vector<pair<int32_t, uint32_t>>().swap(fn.fast_inst_lut);
}

void obfuscator::assign_vmoffsets(PIMAGE_SECTION_HEADER sec) {
    uint8_t* vm_base = pe->buffer()->data();
    const uint64_t buf_sz = pe->buffer()->size();
    const uint32_t sec_limit =
        (sec->VirtualAddress < buf_sz) ? (uint32_t)min<uint64_t>(sec->SizeOfRawData, buf_sz - sec->VirtualAddress) : 0u;
    uint32_t consumed = 0;
    int n_overflow = 0;
    for (auto& fn : functions) {
        if (fn.has_jumptables || fn.compacted_size == 0)
            continue;
        if (fn.reloc_base_va != 0) {
            uint32_t fn_end_off =
                (uint32_t)(fn.reloc_base_va - (uint64_t)(vm_base + sec->VirtualAddress)) + fn.compacted_size;
            if (fn_end_off > consumed)
                consumed = fn_end_off;
            continue;
        }
        uint32_t fn_bytes = fn.compacted_size;
        if ((uint64_t)consumed + fn_bytes > sec_limit) {
            println(MSG_WARN "assign_vmoffsets: section full (%u/%u bytes), "
                             "skipping '%s' (%u bytes)",
                    consumed, sec_limit, fn.name.c_str(), fn_bytes);
            fn.has_jumptables = true;
            fn.compacted_size = 0;
            fn.reloc_base_va = 0;
            vector<uint8_t>().swap(fn.compacted_code);
            vector<compact_reloc_t>().swap(fn.compacted_relocs);
            ++n_overflow;
            continue;
        }
        fn.reloc_base_va = (uint64_t)vm_base + sec->VirtualAddress + consumed;
        if (!fn.compacted_code.empty()) {
            memcpy((void*)fn.reloc_base_va, fn.compacted_code.data(), fn.compacted_code.size());
            vector<uint8_t>().swap(fn.compacted_code);
        }
        consumed += fn_bytes;
    }
    total_size_used = consumed;
    dbg_log("[dbg] assign_vmoffsets: %u / %u bytes used in .textx (%d overflow-skipped)\n", consumed, sec_limit,
            n_overflow);
}

static uint16_t expand_cc_opcode(ZydisMnemonic mn) {
    if (mn == ZYDIS_MNEMONIC_JMP)
        return 0xE990;
    int idx = (int)mn - (int)ZYDIS_MNEMONIC_JB;
    if (idx < 0 || idx > 21)
        return 0;
    static const uint8_t cc[] = {2,  6,  0xFF, 0xFF, 0xFF, 0xFF, 12, 14, 0xFF, 3, 7,
                                 13, 15, 1,    11,   9,    5,    0,  10, 0xFF, 8, 4};
    if (cc[idx] == 0xFF)
        return 0;
    return (uint16_t)((0x80 + cc[idx]) << 8 | 0x0F);
}

bool obfuscator::widen_short_branches(function_t* fn) {
    // Fast single-pass widening: every non-jcxz rel8 branch inside or leaving
    // a relocated function must become rel32 (patch_vmcode overwrites final rel32).
    // Only recompute linear relocated_address if a rare J*CXZ instruction exists.
    bool has_jcxz = false;
    for (const auto& ins : fn->instructions) {
        const auto mn = ins.zyinstr->info.mnemonic;
        if (mn == ZYDIS_MNEMONIC_JRCXZ || mn == ZYDIS_MNEMONIC_JCXZ || mn == ZYDIS_MNEMONIC_JECXZ) {
            has_jcxz = true;
            break;
        }
    }

    if (!has_jcxz) {
        for (auto& ins : fn->instructions) {
            if (!ins.isjmpcall || ins.relative.target_inst_id == -1 || ins.relative.size != 8)
                continue;
            if (ins.relative.target_func_id == fn->func_id) {
                const int32_t slot = lookup_fast_slot(*fn, ins.relative.target_inst_id);
                if (slot < 0 || (size_t)slot >= fn->instructions.size())
                    continue;
            } else {
                const size_t fidx = find_func_idx(ins.relative.target_func_id);
                if (fidx >= functions.size() || functions[fidx].has_jumptables)
                    continue;
            }
            if (ins.zyinstr->info.mnemonic == ZYDIS_MNEMONIC_JMP) {
                ins.raw_bytes = {0xE9, 0, 0, 0, 0};
                ins.reload();
            } else {
                uint16_t op = expand_cc_opcode(ins.zyinstr->info.mnemonic);
                if (!op) {
                    println(MSG_WARN "widen: cannot expand %s in '%s' — skipped",
                            ZydisMnemonicGetString(ins.zyinstr->info.mnemonic), fn->name.c_str());
                    continue;
                }
                ins.raw_bytes.resize(6);
                *(uint16_t*)(ins.raw_bytes.data()) = op;
                *(int32_t*)(&ins.raw_bytes[2]) = 0;
                ins.reload();
            }
        }
        return true;
    }

    static constexpr int kMaxPasses = WIDEN_MAX_PASSES;
    for (int pass = 0; pass < kMaxPasses; ++pass) {
        uint64_t tmp_off = 0;
        for (auto& ins : fn->instructions) {
            ins.relocated_address = 0x10000000ULL + tmp_off;
            tmp_off += ins.zyinstr->info.length;
        }
        bool any_widened = false;
        for (auto it = fn->instructions.begin(); it != fn->instructions.end(); ++it) {
            if (!it->isjmpcall || it->relative.target_inst_id == -1)
                continue;
            if (it->relative.size != 8)
                continue;
            int64_t dist = 0;
            bool is_jcxz = (it->zyinstr->info.mnemonic == ZYDIS_MNEMONIC_JRCXZ ||
                            it->zyinstr->info.mnemonic == ZYDIS_MNEMONIC_JCXZ ||
                            it->zyinstr->info.mnemonic == ZYDIS_MNEMONIC_JECXZ);
            bool must_widen = true;
            if (it->relative.target_func_id == fn->func_id) {
                const int32_t slot = lookup_fast_slot(*fn, it->relative.target_inst_id);
                if (slot < 0 || (size_t)slot >= fn->instructions.size())
                    continue;
                const auto& tgt = fn->instructions[(size_t)slot];
                dist =
                    (int64_t)tgt.relocated_address - (int64_t)it->relocated_address - (int64_t)it->zyinstr->info.length;
                if (is_jcxz && dist >= -128 && dist <= 127)
                    must_widen = false;
            } else {
                const size_t fidx = find_func_idx(it->relative.target_func_id);
                if (fidx >= functions.size() || functions[fidx].has_jumptables)
                    continue;
            }
            if (!must_widen)
                continue;
            if (it->zyinstr->info.mnemonic == ZYDIS_MNEMONIC_JMP) {
                it->raw_bytes = {0xE9, 0, 0, 0, 0};
                *(int32_t*)(&it->raw_bytes[1]) = (int32_t)dist;
                it->reload();
                any_widened = true;
            } else {
                uint16_t op = expand_cc_opcode(it->zyinstr->info.mnemonic);
                if (!op) {
                    if (!is_jcxz) {
                        println(MSG_WARN "widen: cannot expand %s in '%s' dist=%lld — skipped",
                                ZydisMnemonicGetString(it->zyinstr->info.mnemonic), fn->name.c_str(), (long long)dist);
                        continue;
                    }
                    vector<uint8_t> short_bytes;
                    uint32_t orig_len = it->zyinstr->info.length;
                    for (uint32_t p = 0; p + 2 < orig_len; ++p)
                        short_bytes.push_back(it->raw_bytes[p]);
                    short_bytes.push_back(0xE3);
                    short_bytes.push_back(0x02);
                    size_t idx = distance(fn->instructions.begin(), it);
                    int tgt_iid = it->relative.target_inst_id;
                    int tgt_fid = it->relative.target_func_id;
                    int fid = it->func_id;
                    int orig_iid = it->inst_id;
                    instruction_t ins_short, ins_skip, ins_long;
                    ins_short.load(fid, short_bytes);
                    ins_short.inst_id = orig_iid;
                    ins_short.has_relative = false;
                    ins_short.isjmpcall = false;
                    ins_skip.load(fid, {0xEB, 0x05});
                    ins_skip.has_relative = false;
                    ins_skip.isjmpcall = false;
                    ins_long.load(fid, {0xE9, 0x00, 0x00, 0x00, 0x00});
                    ins_long.has_relative = true;
                    ins_long.isjmpcall = true;
                    ins_long.relative.target_inst_id = tgt_iid;
                    ins_long.relative.target_func_id = tgt_fid;
                    ins_long.relative.offset = 1;
                    ins_long.relative.size = 32;
                    fn->instructions.erase(fn->instructions.begin() + (ptrdiff_t)idx);
                    instruction_t repl[3] = {move(ins_short), move(ins_skip), move(ins_long)};
                    fn->instructions.insert(fn->instructions.begin() + (ptrdiff_t)idx, make_move_iterator(begin(repl)),
                                            make_move_iterator(end(repl)));
                    rebuild_fast_lookup(*fn);
                    it = fn->instructions.begin() + (ptrdiff_t)idx + 2;
                    any_widened = true;
                    continue;
                }
                it->raw_bytes.resize(6);
                *(uint16_t*)(it->raw_bytes.data()) = op;
                *(int32_t*)(&it->raw_bytes[2]) = (int32_t)dist;
                it->reload();
                any_widened = true;
            }
        }
        if (!any_widened)
            return true;
    }
    println(MSG_WARN "widen: pass limit (%d) reached in '%s' — proceeding anyway", kMaxPasses, fn->name.c_str());
    return true;
}

bool obfuscator::fixup_all_branches() {
    return true;
}

bool obfuscator::patch_vmcode(PIMAGE_SECTION_HEADER sec) {
    assign_vmoffsets(sec);
    sort(cross_target_offs.begin(), cross_target_offs.end(),
         [](const pair<int32_t, cross_target_t>& a, const pair<int32_t, cross_target_t>& b) {
             return a.first < b.first;
         });
    auto write_disp_mem = [](uint8_t* ptr, uint32_t width, int64_t disp) -> bool {
        switch (width) {
        case 8:
            *(int8_t*)ptr = (int8_t)disp;
            return true;
        case 16:
            *(int16_t*)ptr = (int16_t)disp;
            return true;
        case 32:
            *(int32_t*)ptr = (int32_t)disp;
            return true;
        default:
            return false;
        }
    };
    uint8_t* const buf = pe->buffer()->data();
    const uint64_t buf_sz64 = pe->buffer()->size();
    const uint64_t sec_rva64 = sec->VirtualAddress;
    if (sec_rva64 >= buf_sz64)
        return false;
    const uint64_t sec_start = (uint64_t)buf + sec_rva64;
    const uint64_t sec_end = sec_start + min<uint64_t>(sec->SizeOfRawData, buf_sz64 - sec_rva64);
    int patch_fn_idx = 0;
    for (auto& fn : functions) {
        if (fn.has_jumptables || fn.reloc_base_va == 0 || fn.compacted_size == 0)
            continue;
        if (fn.reloc_base_va < sec_start || fn.reloc_base_va + fn.compacted_size > sec_end)
            continue;
        if (patch_fn_idx % 200 == 0) {
            dbg_log("[dbg] patch_vmcode: fn %d '%s' (%u bytes)\n", patch_fn_idx, fn.name.c_str(), fn.compacted_size);
        }
        ++patch_fn_idx;

        uint8_t* const dst = (uint8_t*)fn.reloc_base_va;
        if (!fn.compacted_code.empty()) {
            memcpy(dst, fn.compacted_code.data(), fn.compacted_code.size());
            vector<uint8_t>().swap(fn.compacted_code);
        }

        for (const auto& cr : fn.compacted_relocs) {
            const uint32_t disp_bytes = cr.rel_size / 8u;
            if (disp_bytes == 0 || (uint64_t)cr.code_off + cr.rel_off + disp_bytes > fn.compacted_size)
                continue;
            const uint64_t ins_va = fn.reloc_base_va + cr.code_off;
            uint8_t* const disp_ptr = dst + cr.code_off + cr.rel_off;
            const bool isjmpcall = (cr.flags & 1u) != 0;
            const bool has_tid = (cr.flags & 8u) != 0;
            int64_t new_disp = 0;

            if (isjmpcall) {
                if (!has_tid) {
                    uint64_t orig_ea = cr.addr + cr.len;
                    switch (cr.rel_size) {
                    case 8:
                        orig_ea += (int64_t)*(const int8_t*)disp_ptr;
                        break;
                    case 16:
                        orig_ea += (int64_t)*(const int16_t*)disp_ptr;
                        break;
                    case 32:
                        orig_ea += (int64_t)*(const int32_t*)disp_ptr;
                        break;
                    default:
                        continue;
                    }
                    new_disp = (int64_t)(orig_ea - ins_va - cr.len);
                } else {
                    uint64_t tgt_va = 0;
                    bool tgt_is_first = false;
                    if ((cr.flags & 2u) != 0) {
                        tgt_is_first = (cr.flags & 4u) != 0;
                        tgt_va = (cr.rel_size == 32 && tgt_is_first) ? fn.first_runtime_va
                                                                     : (fn.reloc_base_va + cr.tgt_byte_off);
                    } else {
                        auto cit = lower_bound(
                            cross_target_offs.begin(), cross_target_offs.end(), cr.ext.inst_id,
                            [](const pair<int32_t, cross_target_t>& kv, int32_t id) { return kv.first < id; });
                        if (cit != cross_target_offs.end() && cit->first == cr.ext.inst_id) {
                            const size_t tfi = find_func_idx(cit->second.func_id);
                            if (tfi >= functions.size())
                                continue;
                            const auto& tfn = functions[tfi];
                            tgt_is_first = cit->second.is_first;
                            if (cr.rel_size == 32 && tgt_is_first) {
                                tgt_va = tfn.first_runtime_va;
                            } else if (!tfn.has_jumptables && tfn.reloc_base_va != 0) {
                                tgt_va = tfn.reloc_base_va + cit->second.byte_off;
                            } else {
                                continue;
                            }
                        } else {
                            const size_t tfi = find_func_idx(cr.ext.func_id);
                            if (tfi >= functions.size())
                                continue;
                            const auto& tfn = functions[tfi];
                            if (cr.rel_size == 32 && cr.ext.inst_id == tfn.first_inst_id && tfn.first_runtime_va != 0) {
                                tgt_is_first = true;
                                tgt_va = tfn.first_runtime_va;
                            } else {
                                continue;
                            }
                        }
                    }
                    new_disp = (int64_t)(tgt_va - ins_va - cr.len);
                    if (cr.rel_size == 32 && !tgt_is_first) {
                        uint64_t computed_target = ins_va + cr.len + new_disp;
                        if (computed_target < sec_start || computed_target >= sec_end) {
                            println(MSG_PATCH_VM "fn '%s': BAD DISP for non-first tgt: "
                                                 "ins_ra=0x%llX new_disp=%lld computed_target=0x%llX "
                                                 "tgt_ra=0x%llX (fid=%d tid=%d)",
                                    fn.name.c_str(), (unsigned long long)ins_va, (long long)new_disp,
                                    (unsigned long long)computed_target, (unsigned long long)tgt_va, cr.ext.func_id,
                                    cr.ext.inst_id);
                            fflush(stdout);
                        }
                    }
                }
            } else {
                new_disp = (int64_t)(cr.addr - ins_va - cr.len);
            }

            write_disp_mem(disp_ptr, cr.rel_size, new_disp);
        }

        vector<uint8_t>().swap(fn.compacted_code);
        vector<compact_reloc_t>().swap(fn.compacted_relocs);
    }
    vector<int32_t>().swap(cross_target_iids);
    vector<pair<int32_t, cross_target_t>>().swap(cross_target_offs);
    return true;
}

void obfuscator::emit_trampolines(PIMAGE_SECTION_HEADER sec) {
    auto* nt_hdr = pe->nt();
    auto* sh = IMAGE_FIRST_SECTION(nt_hdr);
    int nsec = pe->section_count();
    for (int i = 0; i < nsec; ++i) {
        if (sh[i].SizeOfRawData > 0)
            sh[i].PointerToRawData = sh[i].VirtualAddress;
        else
            sh[i].PointerToRawData = 0;
    }
    {
        uint32_t min_sec_va = UINT32_MAX;
        for (int i = 0; i < nsec; ++i)
            if (sh[i].SizeOfRawData > 0 && sh[i].VirtualAddress < min_sec_va)
                min_sec_va = sh[i].VirtualAddress;
        if (min_sec_va != UINT32_MAX && min_sec_va < nt_hdr->OptionalHeader.SizeOfHeaders) {
            dbg_log("[dbg] Reducing SizeOfHeaders: 0x%08X → 0x%08X\n", nt_hdr->OptionalHeader.SizeOfHeaders,
                    min_sec_va);
            nt_hdr->OptionalHeader.SizeOfHeaders = min_sec_va;
        }
    }
    {
        auto* fh = pe->file_hdr();
        auto* opt = &nt_hdr->OptionalHeader;
        fh->Characteristics &= ~(uint16_t)0x1000u;
        // Preserve DYNAMIC_BASE (0x0040) and HIGH_ENTROPY_VA (0x0020) for full ASLR
        // on both EXEs and DLLs; clear FORCE_INTEGRITY / NX_COMPAT-conflicts / NO_SEH.
        constexpr uint16_t kClearDll = 0x0080u | 0x4000u | 0x0200u;
        opt->DllCharacteristics &= ~kClearDll;
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_SECURITY) {
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 0;
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = 0;
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT) {
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].VirtualAddress = 0;
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].Size = 0;
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG) {
            const uint32_t dbg_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress;
            const uint32_t dbg_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size;
            auto* buf = pe->buffer()->data();
            const uint64_t bsz = pe->buffer()->size();
            const uint64_t hdr_floor = opt->SizeOfHeaders;
            auto overlaps_other_dir = [&](uint64_t start, uint64_t end) -> bool {
                for (DWORD di = 0; di < opt->NumberOfRvaAndSizes && di < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++di) {
                    if (di == IMAGE_DIRECTORY_ENTRY_DEBUG || di == IMAGE_DIRECTORY_ENTRY_SECURITY)
                        continue;
                    const uint64_t dva = opt->DataDirectory[di].VirtualAddress;
                    const uint64_t dsz = opt->DataDirectory[di].Size;
                    if (!dva || !dsz)
                        continue;
                    const uint64_t dend = dva + dsz;
                    if (start < dend && end > dva)
                        return true;
                }
                return false;
            };
            uint64_t wiped_bytes = 0;
            if (dbg_rva && dbg_sz >= sizeof(IMAGE_DEBUG_DIRECTORY) && (uint64_t)dbg_rva >= hdr_floor &&
                (uint64_t)dbg_rva + dbg_sz <= bsz) {
                const size_t cnt = dbg_sz / sizeof(IMAGE_DEBUG_DIRECTORY);
                auto* dirs = reinterpret_cast<IMAGE_DEBUG_DIRECTORY*>(buf + dbg_rva);
                for (size_t i = 0; i < cnt; ++i) {
                    const uint64_t p_rva = dirs[i].AddressOfRawData;
                    const uint64_t p_sz = dirs[i].SizeOfData;
                    if (p_rva && p_sz && p_rva >= hdr_floor && p_rva + p_sz <= bsz &&
                        !overlaps_other_dir(p_rva, p_rva + p_sz)) {
                        memset(buf + p_rva, 0, (size_t)p_sz);
                        wiped_bytes += p_sz;
                    }
                }
                if (!overlaps_other_dir(dbg_rva, (uint64_t)dbg_rva + dbg_sz)) {
                    memset(buf + dbg_rva, 0, dbg_sz);
                    wiped_bytes += dbg_sz;
                }
            }
            if (wiped_bytes > 0)
                dbg_log("[dbg] Wiped debug directory and payload bytes: %llu\n", (unsigned long long)wiped_bytes);
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0;
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = 0;
        }
        vector<pair<uint32_t, uint32_t>> zeroed_lc_ranges;
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
            uint32_t lc_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
            uint32_t lc_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
            auto* buf = pe->buffer()->data();
            uint32_t bsz = (uint32_t)pe->buffer()->size();
            if (lc_rva && lc_sz >= 4 && (uint64_t)lc_rva + lc_sz <= bsz) {
                uint32_t struct_sz = *reinterpret_cast<const uint32_t*>(buf + lc_rva);
                uint32_t eff_sz = min(lc_sz, struct_sz ? struct_sz : lc_sz);
                // Preserve SecurityCookie (0x58) so CRT/system cookie checks & relocs remain intact;
                // zero CFG, XFG, RFG, EHContinuation, SEHandler, and DVRT fields cleanly.
                auto zero_u64 = [&](size_t off) {
                    if (off + 8 <= eff_sz && (uint64_t)lc_rva + off + 8 <= bsz) {
                        *reinterpret_cast<uint64_t*>(buf + lc_rva + off) = 0;
                        zeroed_lc_ranges.emplace_back(lc_rva + (uint32_t)off, lc_rva + (uint32_t)off + 8u);
                    }
                };
                auto zero_u32 = [&](size_t off) {
                    if (off + 4 <= eff_sz && (uint64_t)lc_rva + off + 4 <= bsz) {
                        *reinterpret_cast<uint32_t*>(buf + lc_rva + off) = 0;
                        zeroed_lc_ranges.emplace_back(lc_rva + (uint32_t)off, lc_rva + (uint32_t)off + 4u);
                    }
                };
                auto zero_u16 = [&](size_t off) {
                    if (off + 2 <= eff_sz && (uint64_t)lc_rva + off + 2 <= bsz)
                        *reinterpret_cast<uint16_t*>(buf + lc_rva + off) = 0;
                };
                using LC64 = IMAGE_LOAD_CONFIG_DIRECTORY64;
                zero_u64(offsetof(LC64, SEHandlerTable));
                zero_u64(offsetof(LC64, SEHandlerCount));
                zero_u64(offsetof(LC64, GuardCFCheckFunctionPointer));
                zero_u64(offsetof(LC64, GuardCFDispatchFunctionPointer));
                zero_u64(offsetof(LC64, GuardCFFunctionTable));
                zero_u64(offsetof(LC64, GuardCFFunctionCount));
                zero_u32(offsetof(LC64, GuardFlags));
                zero_u64(offsetof(LC64, GuardAddressTakenIatEntryTable));
                zero_u64(offsetof(LC64, GuardAddressTakenIatEntryCount));
                zero_u64(offsetof(LC64, GuardLongJumpTargetTable));
                zero_u64(offsetof(LC64, GuardLongJumpTargetCount));
                zero_u64(offsetof(LC64, DynamicValueRelocTable));
                zero_u64(offsetof(LC64, CHPEMetadataPointer));
                zero_u64(offsetof(LC64, GuardRFFailureRoutine));
                zero_u64(offsetof(LC64, GuardRFFailureRoutineFunctionPointer));
                zero_u32(offsetof(LC64, DynamicValueRelocTableOffset));
                zero_u16(offsetof(LC64, DynamicValueRelocTableSection));
                zero_u64(offsetof(LC64, GuardRFVerifyStackPointerFunctionPointer));
                zero_u32(offsetof(LC64, HotPatchTableOffset));
                zero_u64(offsetof(LC64, GuardEHContinuationTable));
                zero_u64(offsetof(LC64, GuardEHContinuationCount));
                zero_u64(offsetof(LC64, GuardXFGCheckFunctionPointer));
                zero_u64(offsetof(LC64, GuardXFGDispatchFunctionPointer));
                zero_u64(offsetof(LC64, GuardXFGTableDispatchFunctionPointer));
                zero_u64(offsetof(LC64, CastGuardOsDeterminedFailureMode));
                zero_u64(offsetof(LC64, GuardMemcpyFunctionPointer));
                dbg_log("[dbg] LoadConfig CFG/XFG/EH/DVRT fields zeroed (SecurityCookie preserved)\n");
            }
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
            // Keep .reloc live for ASLR on both EXEs and DLLs, neutralizing entries
            // pointing into relocated/poisoned .text function bodies or zeroed LoadConfig slots.
            auto* txt_sec = pe->section(".text");
            uint32_t rel_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
            uint32_t rel_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
            auto* buf = pe->buffer()->data();
            uint32_t bsz = (uint32_t)pe->buffer()->size();
            if (txt_sec && rel_rva && rel_sz && (uint64_t)rel_rva + rel_sz <= bsz) {
                vector<pair<uint32_t, uint32_t>> poisoned = zeroed_lc_ranges;
                for (const auto& fn : functions) {
                    if (fn.has_jumptables || fn.offset == (uint32_t)-1 || fn.compacted_size == 0 ||
                        fn.reloc_base_va == 0)
                        continue;
                    uint64_t s64 = (uint64_t)txt_sec->VirtualAddress + fn.offset;
                    uint64_t e64 = s64 + fn.size;
                    if (e64 <= bsz)
                        poisoned.emplace_back((uint32_t)s64, (uint32_t)e64);
                }
                sort(poisoned.begin(), poisoned.end());
                vector<pair<uint32_t, uint32_t>> merged_poison;
                merged_poison.reserve(poisoned.size());
                for (const auto& iv : poisoned) {
                    if (merged_poison.empty() || iv.first > merged_poison.back().second)
                        merged_poison.push_back(iv);
                    else if (iv.second > merged_poison.back().second)
                        merged_poison.back().second = iv.second;
                }
                uint32_t pos = 0;
                int neutralized = 0;
                while (pos + sizeof(IMAGE_BASE_RELOCATION) <= rel_sz) {
                    auto* blk = reinterpret_cast<IMAGE_BASE_RELOCATION*>(buf + rel_rva + pos);
                    if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || pos + blk->SizeOfBlock > rel_sz)
                        break;
                    uint32_t count = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                    auto* entries = reinterpret_cast<uint16_t*>(blk + 1);
                    for (uint32_t ei = 0; ei < count; ++ei) {
                        uint16_t val = entries[ei];
                        uint16_t typ = val >> 12;
                        if (typ == IMAGE_REL_BASED_ABSOLUTE)
                            continue;
                        uint32_t rva = blk->VirtualAddress + (val & 0x0FFFu);
                        auto it =
                            upper_bound(merged_poison.begin(), merged_poison.end(), rva,
                                        [](uint32_t v, const pair<uint32_t, uint32_t>& p) { return v < p.first; });
                        if (it != merged_poison.begin()) {
                            const auto& prev = *(it - 1);
                            if (rva >= prev.first && rva < prev.second) {
                                entries[ei] = 0; // IMAGE_REL_BASED_ABSOLUTE (no-op)
                                ++neutralized;
                            }
                        }
                    }
                    pos += blk->SizeOfBlock;
                }
                dbg_log("[dbg] ASLR .reloc preserved (%d poisoned .text/LoadConfig entries neutralized)\n",
                        neutralized);
            }
        }
        dbg_log("[dbg] PE headers sanitized:\n");
        dbg_log("       FileHeader.Characteristics now: 0x%04X (IMAGE_FILE_SYSTEM cleared)\n", fh->Characteristics);
        dbg_log("       DllCharacteristics now:         0x%04X (GUARD_CF cleared, ASLR preserved)\n",
                opt->DllCharacteristics);
        dbg_log("       SizeOfHeaders:                  0x%08X\n", opt->SizeOfHeaders);
    }
    auto* txt = pe->section(".text");
    if (!txt) {
        println(MSG_ERR_FATAL "emit_trampolines: .text section not found!");
        return;
    }
    auto* base = pe->buffer()->data();
    uint32_t buf_size = (uint32_t)pe->buffer()->size();
    int n_written = 0;
    int n_skipped = 0;
    for (const auto& fn : functions) {
        if (fn.has_jumptables || fn.offset == (uint32_t)-1)
            continue;
        if (fn.compacted_size == 0 || fn.reloc_base_va == 0) {
            ++n_skipped;
            continue;
        }
        uint64_t first_reloc = fn.reloc_base_va;
        if (first_reloc < (uint64_t)base) {
            println(MSG_WARN "emit_trampolines: '%s' invalid relocated_address — skipped", fn.name.c_str());
            ++n_skipped;
            continue;
        }
        const uint64_t src_rva64 = (uint64_t)txt->VirtualAddress + fn.offset;
        const uint64_t dst_rva64 = first_reloc - (uint64_t)base;
        if (src_rva64 + 5ULL > buf_size) {
            println(MSG_WARN "emit_trampolines: '%s' src_rva=0x%llX out of buffer — skipped", fn.name.c_str(),
                    (unsigned long long)src_rva64);
            ++n_skipped;
            continue;
        }
        if (dst_rva64 >= buf_size) {
            println(MSG_WARN "emit_trampolines: '%s' dst_rva=0x%llX out of buffer — skipped", fn.name.c_str(),
                    (unsigned long long)dst_rva64);
            ++n_skipped;
            continue;
        }
        uint32_t src_rva = (uint32_t)src_rva64;
        uint32_t dst_rva = (uint32_t)dst_rva64;
        uint32_t poison_end = (uint32_t)min<uint64_t>(buf_size, src_rva64 + fn.size);

        static const uint8_t kDecoyFrags[][4] = {
            {4, 0x48, 0x83, 0xEC}, // sub rsp, imm8 (partial + imm)
            {3, 0x48, 0x89, 0xC8}, // mov rax, rcx
            {3, 0x48, 0x85, 0xC0}, // test rax, rax
            {2, 0x31, 0xC0, 0x00}, // xor eax, eax
            {3, 0x48, 0x89, 0xD8}, // mov rax, rbx
            {1, 0x53, 0x00, 0x00}, // push rbx
            {1, 0x5B, 0x00, 0x00}, // pop rbx
            {1, 0x90, 0x00, 0x00}, // nop
            {3, 0x44, 0x89, 0xC0}, // mov eax, r8d
            {1, 0xC3, 0x00, 0x00}, // ret
            {1, 0xCC, 0x00, 0x00}, // int3
        };
        auto fill_code_decoys = [&](uint32_t from, uint32_t to) {
            uint32_t pos = from;
            while (pos < to) {
                const uint32_t rem = to - pos;
                const auto& f = kDecoyFrags[ent8_rand32() % ARRAY_SIZE(kDecoyFrags)];
                if (f[0] == 4u && rem >= 4u) {
                    base[pos + 0] = f[1];
                    base[pos + 1] = f[2];
                    base[pos + 2] = f[3];
                    base[pos + 3] = (uint8_t)(0x20u + (ent8_rand32() & 0x38u));
                    pos += 4u;
                } else if (f[0] <= 3u && f[0] <= rem) {
                    for (uint32_t k = 0; k < f[0]; ++k)
                        base[pos + k] = f[k + 1];
                    pos += f[0];
                } else {
                    base[pos++] = (ent8_rand32() & 1u) ? 0x90u : 0xCCu;
                }
            }
        };

        const bool use_skip_wrap = (fn.size >= 16u && (uint64_t)src_rva + 16ULL <= buf_size && (ent8_rand32() & 1u));
        if (use_skip_wrap) {
            const uint32_t skip = 2u + (ent8_rand32() % 5u);
            const uint32_t jmp_off = 2u + skip;
            const int32_t disp = (int32_t)((int64_t)dst_rva - (int64_t)(src_rva + jmp_off + 5u));
            base[src_rva] = 0xEB;
            base[src_rva + 1u] = (uint8_t)skip;
            fill_code_decoys(src_rva + 2u, src_rva + jmp_off);
            base[src_rva + jmp_off] = 0xE9;
            *(int32_t*)(base + src_rva + jmp_off + 1u) = disp;
            fill_code_decoys(src_rva + jmp_off + 5u, poison_end);
        } else {
            const int32_t disp = (int32_t)((int64_t)dst_rva - (int64_t)(src_rva + 5u));
            fill_code_decoys(src_rva + 5u, poison_end);
            base[src_rva] = 0xE9;
            *(int32_t*)(base + src_rva + 1u) = disp;
        }

        ++n_written;
    }
    dbg_log("[dbg] emit_trampolines: %d trampolines written, %d skipped\n", n_written, n_skipped);
}

void obfuscator::emit_textx_pdata(PIMAGE_SECTION_HEADER sec_code, PIMAGE_SECTION_HEADER sec_stub) {
    auto* buf = pe->buffer()->data();
    auto* nt = pe->nt();
    auto* opt = &nt->OptionalHeader;
    uint32_t buf_size = (uint32_t)pe->buffer()->size();
    if (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE) {
        dbg_log("[dbg] emit_textx_pdata: skipped (NATIVE subsystem — kernel image)\n");
        return;
    }
    unordered_map<uint32_t, uint32_t> orig_unwind;
    auto* txt = pe->section(".text");
    if (txt && opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        uint32_t old_pdata_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
        uint32_t old_pdata_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        if (old_pdata_rva && old_pdata_sz && (uint64_t)old_pdata_rva < buf_size) {
            uint32_t n = min<uint32_t>(old_pdata_sz, buf_size - old_pdata_rva) / 12u;
            for (uint32_t i = 0; i < n; ++i) {
                const uint64_t ent_off = (uint64_t)old_pdata_rva + (uint64_t)i * 12u;
                if (ent_off + 12ULL > buf_size)
                    break;
                auto* e = reinterpret_cast<uint32_t*>(buf + ent_off);
                orig_unwind[e[0]] = e[2];
            }
        }
    }
    dbg_log("[dbg] emit_textx_pdata: loaded %zu original .pdata entries\n", orig_unwind.size());
    // Reserve the first 4096 bytes of .rsdata for the polymorphic entry decryptor
    // stub and multi-DLL PEB export resolver so UNWIND_INFO and .pdata never collide.
    constexpr uint32_t kNullUnwindOffset = 4096u;
    constexpr uint32_t kPdataOffset = 4104u;
    const uint64_t null_unwind_rva64 = (uint64_t)sec_stub->VirtualAddress + kNullUnwindOffset;
    if (kNullUnwindOffset + 4u > sec_stub->SizeOfRawData || null_unwind_rva64 + 4ULL > buf_size) {
        println(MSG_WARN "emit_textx_pdata: no space for null UNWIND_INFO — skipped");
        return;
    }
    uint32_t null_unwind_rva = (uint32_t)null_unwind_rva64;
    buf[null_unwind_rva + 0] = 0x01;
    buf[null_unwind_rva + 1] = 0x00;
    buf[null_unwind_rva + 2] = 0x00;
    buf[null_unwind_rva + 3] = 0x00;

    struct PdataEntry {
        uint32_t begin_rva, end_rva, unwind_rva;
    };

    vector<PdataEntry> entries;
    entries.reserve(functions.size() + 4096);
    {
        uint32_t old_rva = 0, old_sz = 0;
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            old_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
            old_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        }
        uint32_t orig_count = 0;
        if (old_rva && old_sz && (uint64_t)old_rva < buf_size) {
            uint32_t n = min<uint32_t>(old_sz, buf_size - old_rva) / 12u;
            for (uint32_t i = 0; i < n; ++i) {
                const uint64_t ent_off = (uint64_t)old_rva + (uint64_t)i * 12u;
                if (ent_off + 12ULL > buf_size)
                    break;
                auto* e = reinterpret_cast<uint32_t*>(buf + ent_off);
                if (e[0] == 0)
                    continue;
                entries.push_back({e[0], e[1], e[2]});
                ++orig_count;
            }
        }
        dbg_log("[dbg] emit_textx_pdata: copied %u original .text entries\n", orig_count);
    }
    uint32_t textx_count = 0;
    for (const auto& fn : functions) {
        if (fn.has_jumptables || fn.compacted_size == 0 || fn.reloc_base_va == 0)
            continue;
        uint32_t begin_rva = (uint32_t)(fn.reloc_base_va - (uint64_t)buf);
        uint32_t end_rva = begin_rva + fn.compacted_size;
        if (begin_rva < sec_code->VirtualAddress || end_rva > sec_code->VirtualAddress + sec_code->SizeOfRawData)
            continue;
        uint32_t unwind_rva = null_unwind_rva;
        if (txt) {
            auto uit = orig_unwind.find(txt->VirtualAddress + fn.offset);
            if (uit != orig_unwind.end() && uit->second != 0)
                unwind_rva = uit->second;
        }
        entries.push_back({begin_rva, end_rva, unwind_rva});
        ++textx_count;
    }
    dbg_log("[dbg] emit_textx_pdata: added %u .textx entries (NULL UNWIND_INFO)\n", textx_count);
    // Emit standalone realistic decoy x64 functions at the tail of .textx and
    // register valid .pdata RUNTIME_FUNCTION entries so static disassemblers
    // (IDA/Ghidra/Binary Ninja) discover convincing cross-calling decoy bodies.
    {
        Ent8FastRng decoy_rng{};
        uint32_t cursor = (total_size_used + 15u) & ~15u;
        uint32_t sec_limit = sec_code->SizeOfRawData;
        vector<uint32_t> decoy_rvas;
        constexpr int kNumDecoys = 24;
        int emitted_decoys = 0;
        for (int di = 0; di < kNumDecoys; ++di) {
            auto& ch = acquire_code_holder();
            x86::Assembler a(&ch);
            asmjit::Label loop_lbl = a.newLabel();
            asmjit::Label alt_lbl = a.newLabel();
            asmjit::Label done_lbl = a.newLabel();

            uint32_t k1 = decoy_rng() | 1u;
            uint32_t k2 = decoy_rng();
            uint8_t r1 = (uint8_t)(1u + (decoy_rng() % 31u));
            uint32_t iters = 8u + (decoy_rng() % 25u);

            a.push(x86::rbp);
            a.mov(x86::rbp, x86::rsp);
            a.sub(x86::rsp, 0x30);
            a.mov(x86::rax, x86::rcx);
            a.xor_(x86::rax, (int32_t)k2);
            a.mov(x86::r10d, (int32_t)iters);
            a.bind(loop_lbl);
            a.test(x86::r10d, x86::r10d);
            a.jz(done_lbl);
            a.mov(x86::r11, x86::rax);
            a.ror(x86::r11, r1);
            a.imul(x86::eax, x86::eax, (int32_t)k1);
            a.test(x86::r10d, 1);
            a.jz(alt_lbl);
            a.xor_(x86::rax, x86::r11);
            a.add(x86::rax, x86::rdx);
            a.jmp(done_lbl);
            a.bind(alt_lbl);
            a.sub(x86::rax, x86::r11);
            a.xor_(x86::rax, (int32_t)(k1 ^ k2));
            a.dec(x86::r10d);
            a.jnz(loop_lbl);
            a.bind(done_lbl);
            if (!decoy_rvas.empty() && (di % 3 == 2)) {
                // Emit a real relative CALL to an earlier decoy function
                uint32_t cur_rva = sec_code->VirtualAddress + cursor;
                uint32_t call_off = (uint32_t)ch.textSection()->buffer().size();
                uint32_t tgt_rva = decoy_rvas[decoy_rng() % decoy_rvas.size()];
                int32_t rel32 = (int32_t)(tgt_rva - (cur_rva + call_off + 5u));
                uint8_t call_ins[5] = {0xE8, 0, 0, 0, 0};
                memcpy(call_ins + 1, &rel32, 4);
                a.embed(call_ins, 5);
            }
            a.add(x86::rsp, 0x30);
            a.pop(x86::rbp);
            a.ret();

            if (!ch.textSection())
                break;
            const auto& cbuf = ch.textSection()->buffer();
            uint32_t fsz = (uint32_t)cbuf.size();
            if (fsz == 0 || static_cast<uint64_t>(cursor) + fsz > sec_limit)
                break;
            const uint64_t begin_rva64 = static_cast<uint64_t>(sec_code->VirtualAddress) + cursor;
            const uint64_t end_rva64 = begin_rva64 + fsz;
            if (end_rva64 > buf_size)
                break;
            uint32_t begin_rva = (uint32_t)begin_rva64;
            uint32_t end_rva = (uint32_t)end_rva64;
            memcpy(buf + begin_rva, cbuf.data(), fsz);
            entries.push_back({begin_rva, end_rva, null_unwind_rva});
            decoy_rvas.push_back(begin_rva);
            cursor = (cursor + fsz + 15u) & ~15u;
            ++emitted_decoys;
        }
        if (cursor > total_size_used)
            total_size_used = cursor;
        dbg_log("[dbg] emit_textx_pdata: emitted %d standalone decoy functions\n", emitted_decoys);
    }
    sort(entries.begin(), entries.end(),
         [](const PdataEntry& a, const PdataEntry& b) { return a.begin_rva < b.begin_rva; });
    const uint64_t pdata_rva64 = (uint64_t)sec_stub->VirtualAddress + kPdataOffset;
    const uint64_t stub_raw_avail =
        (sec_stub->SizeOfRawData > kPdataOffset) ? (sec_stub->SizeOfRawData - kPdataOffset) : 0ULL;
    const uint64_t buf_avail = (pdata_rva64 < buf_size) ? (buf_size - pdata_rva64) : 0ULL;
    uint32_t max_cap = (uint32_t)(min(stub_raw_avail, buf_avail) / 12ULL);
    if (max_cap == 0) {
        println(MSG_WARN "emit_textx_pdata: no space in .rsdata — skipped");
        return;
    }
    uint32_t pdata_rva = (uint32_t)pdata_rva64;
    uint32_t count = 0;
    for (const auto& e : entries) {
        if (count >= max_cap) {
            println(MSG_WARN "emit_textx_pdata: capacity exhausted at %u — increase .rsdata", count);
            break;
        }
        auto* p = reinterpret_cast<uint32_t*>(buf + pdata_rva + count * 12);
        p[0] = e.begin_rva;
        p[1] = e.end_rva;
        p[2] = e.unwind_rva;
        ++count;
    }
    if (count == 0) {
        println(MSG_WARN "emit_textx_pdata: no entries written");
        return;
    }
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = pdata_rva;
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size = count * 12;
    }
    dbg_log("[dbg] emit_textx_pdata: wrote %u merged entries (null_unwind=0x%08X "
            "pdata=0x%08X cap=%u)\n",
            count, null_unwind_rva, pdata_rva, max_cap);
}

void obfuscator::run_semantic_scan() {
    auto* sec = pe->section(".text");
    if (!sec)
        return;
    const uint8_t* txt_base = pe->buffer()->data() + sec->VirtualAddress;
    int n_ok = 0, n_crypto = 0, n_skip = 0, n_cfg_large = 0;
    int total_bbs = 0;
    int total_instrs = 0;
    int total_loops = 0;
    int total_merges = 0;
    int total_phi_nodes = 0;
    int total_ssa_defs = 0;
    int total_consts = 0;
    int total_callsites = 0;
    int fns_with_loops = 0;

    struct FnStat {
        string name;
        uint64_t rva = 0;
        int blocks = 0;
        int instrs = 0;
        int callees = 0;
        int consts = 0;
    };

    vector<FnStat> fn_stats;
    fn_stats.reserve(6);
    auto t_start = chrono::high_resolution_clock::now();
    for (auto& fn : functions) {
        if (fn.size > FN_SIZE_SKIP_THRESHOLD) {
            ++n_skip;
            ++n_cfg_large;
            continue;
        }
        if (fn.has_jumptables || fn.size < 8) {
            ++n_skip;
            continue;
        }
        uint64_t base_rva = (uint64_t)sec->VirtualAddress + fn.offset;
        auto fa = analyze_function_ent8(txt_base + fn.offset, fn.size, base_rva);
        if (!fa.valid) {
            ++n_skip;
            continue;
        }
        if ((int)fa.blocks.size() > BB_COUNT_SKIP_THRESHOLD) {
            ++n_skip;
            continue;
        }
        if (fa.profile.is_crypto_func) {
            fn.movobf = true;
            fn.antidisassembly = true;
            ++n_crypto;
        }
        if (fa.profile.intensity >= 8 && fa.merge_count > 0)
            fn.antidisassembly = true;
        int nb = (int)fa.blocks.size();
        total_bbs += nb;
        total_instrs += fa.total_instrs;
        total_loops += fa.loop_count;
        total_consts += fa.crypto_count;
        total_ssa_defs += fa.total_instrs;
        if (fa.loop_count > 0)
            ++fns_with_loops;
        for (auto& bb : fa.blocks) {
            if ((int)bb.preds.size() >= 2) {
                ++total_merges;
                total_phi_nodes += (int)__popcnt(bb.live_in.bits);
            }
        }
        int callees = 0;
        for (const auto& pi : fn.pre_insns) {
            DecodedInsn z{};
            if (fast_decode_insn(txt_base + fn.offset + pi.off_in_fn, pi.len, base_rva + pi.off_in_fn, z) &&
                z.info.mnemonic == ZYDIS_MNEMONIC_CALL) {
                ++callees;
            }
        }
        total_callsites += callees;
        if (fn_stats.size() < 5u || nb > fn_stats.back().blocks) {
            fn_stats.push_back(
                {fn.name, (uint64_t)sec->VirtualAddress + fn.offset, nb, fa.total_instrs, callees, fa.crypto_count});
            sort(fn_stats.begin(), fn_stats.end(),
                 [](const FnStat& a, const FnStat& b) { return a.blocks > b.blocks; });
            if (fn_stats.size() > 5u)
                fn_stats.pop_back();
        }
        ++n_ok;
    }
    auto t_end = chrono::high_resolution_clock::now();
    double ms = chrono::duration<double, milli>(t_end - t_start).count();
    println("\n=== Statistics ===");
    println("  Functions analysed:     %d", n_ok);
    println("  CFG skipped (>32K):     %d", n_cfg_large);
    println("  SSA skipped (>2k bb):   %d", n_skip - n_cfg_large);
    if (n_ok > 0) {
        println("  Basic blocks:           %-6d (avg %.1f/fn)", total_bbs, (double)total_bbs / n_ok);
        println("  Instructions:           %-6d (avg %.1f/fn)", total_instrs, (double)total_instrs / n_ok);
    }
    println("  Functions with loops:   %d (%.1f%%)", fns_with_loops, n_ok ? 100.0 * fns_with_loops / n_ok : 0.0);
    println("  Natural loops:          %d", total_loops);
    println("  SSA phi nodes:          %d", total_phi_nodes);
    println("  SSA definitions:        %d", total_ssa_defs);
    println("  Crypto constants:       %d", total_consts);
    println("  Crypto functions:       %d", n_crypto);
    println("  Call sites:             %d", total_callsites);
    println("  Total wall time:        %.2f ms\n", ms);
    println("Top 5 largest functions:");
    for (int i = 0; i < min(5, (int)fn_stats.size()); ++i) {
        auto& fs = fn_stats[i];
        println("  %-38s  RVA=%08llX  blocks=%-4d  instrs=%-5d  callees=%-3d  consts=%d", fs.name.c_str(),
                (unsigned long long)fs.rva, fs.blocks, fs.instrs, fs.callees, fs.consts);
    }
    println("");
}

void obfuscator::run(PIMAGE_SECTION_HEADER sec_code, PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_stub,
                     bool patch_ep) {
    _set_se_translator([](unsigned int code, EXCEPTION_POINTERS* ep) {
        uintptr_t mod_base = (uintptr_t)GetModuleHandleW(nullptr);
        uintptr_t fault_ip = (ep && ep->ExceptionRecord) ? (uintptr_t)ep->ExceptionRecord->ExceptionAddress : 0;
        uintptr_t rel_ip = (fault_ip >= mod_base) ? (fault_ip - mod_base) : fault_ip;
        char buf[128];
        snprintf(buf, sizeof(buf), "SEH exception (0x%08X @ +0x%llX)", code, (unsigned long long)rel_ip);
        throw runtime_error(buf);
    });
    if (!index_reloc_refs())
        throw runtime_error("couldn't index relative references");
    ndata_seal_rva_ = sec_keys ? (sec_keys->VirtualAddress + PE_NDATA_SEAL_OFFSET) : 0u;
    sec_code_ = sec_code;
    stub_prologue_mode_ = (uint8_t)(ent8_rand32() % 4u);
    stub_prologue_bytes_.clear();
    if (sec_stub) {
        const uint32_t stub_rva0 = sec_stub->VirtualAddress;
        if (stub_prologue_mode_ == 0u) {
            const int32_t disp = -(int32_t)(stub_rva0 + 7u);
            stub_prologue_bytes_ = {
                0x4C, 0x8D, 0x1D, (uint8_t)disp, (uint8_t)(disp >> 8), (uint8_t)(disp >> 16), (uint8_t)(disp >> 24)};
        } else if (stub_prologue_mode_ == 1u) {
            static const vector<uint8_t> pads[] = {
                {0x66, 0x90},       {0x0F, 0x1F, 0x00}, {0x0F, 0x1F, 0x40, 0x00},
                {0x48, 0x87, 0xDB}, {0x4D, 0x87, 0xE4}, {0x48, 0x8D, 0x3F},
            };
            const auto& p = pads[ent8_rand32() % ARRAY_SIZE(pads)];
            stub_prologue_bytes_.insert(stub_prologue_bytes_.end(), p.begin(), p.end());
            const int32_t disp = -(int32_t)(stub_rva0 + (uint32_t)p.size() + 7u);
            stub_prologue_bytes_.push_back(0x4C);
            stub_prologue_bytes_.push_back(0x8D);
            stub_prologue_bytes_.push_back(0x1D);
            stub_prologue_bytes_.push_back((uint8_t)disp);
            stub_prologue_bytes_.push_back((uint8_t)(disp >> 8));
            stub_prologue_bytes_.push_back((uint8_t)(disp >> 16));
            stub_prologue_bytes_.push_back((uint8_t)(disp >> 24));
        } else if (stub_prologue_mode_ == 2u) {
            const uint8_t k = (uint8_t)(1u + (ent8_rand32() % 6u));
            stub_prologue_bytes_.push_back(0xE8);
            stub_prologue_bytes_.push_back(k);
            stub_prologue_bytes_.push_back(0x00);
            stub_prologue_bytes_.push_back(0x00);
            stub_prologue_bytes_.push_back(0x00);
            for (uint8_t i = 0; i < k; ++i)
                stub_prologue_bytes_.push_back((uint8_t)(ent8_rand32() & 0xFFu));
        } else {
            stub_prologue_bytes_ = {0xE8, 0x00, 0x00, 0x00, 0x00, 0x41, 0x5B};
        }
    }
    auto* opt = &pe->nt()->OptionalHeader;
    const bool is_kernel = (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE);
    const size_t cff_instr_limit = is_kernel ? 400u : 600u;
    const size_t cff_block_limit = is_kernel ? 96u : 128u;
    const int progress_interval = PROGRESS_LOG_INTERVAL;
    if (is_kernel) {
        dbg_log("[dbg] Kernel binary detected (NATIVE subsystem)\n");
    } else {
        dbg_log("[dbg] Userland binary detected\n");
    }
    dbg_log("[dbg] CFF guard: max %zu instrs, %zu blocks\n", cff_instr_limit, cff_block_limit);
    run_semantic_scan();
    auto* text_sec = pe->section(".text");
    const uint8_t* txt_base = text_sec ? (pe->buffer()->data() + text_sec->VirtualAddress) : nullptr;
    const size_t textx_cap = sec_code ? (size_t)sec_code->SizeOfRawData : 0u;
    const uint32_t original_ep_rva = pe->nt()->OptionalHeader.AddressOfEntryPoint;
    const bool ep_in_text = text_sec && original_ep_rva >= text_sec->VirtualAddress &&
                            original_ep_rva < text_sec->VirtualAddress + text_sec->Misc.VirtualSize;
    const uint32_t ep_text_off = ep_in_text ? (original_ep_rva - text_sec->VirtualAddress) : 0;
    bool ep_focus_announced = false;
    bool ep_function_found = false;

    struct FnWorkStats {
        int cff = 0, opaque = 0, dead = 0, fake_dep = 0, fake_cg = 0, fake_ctrl = 0;
        int reg_pressure = 0, loop_obf = 0, data_corrupt = 0, dead_aa = 0;
        int mov = 0, add = 0, sub = 0, neg = 0, not_ = 0, incdec = 0;
        int xor_ = 0, and_ = 0, or_ = 0, mba = 0, vm = 0, lea = 0, reg_rand = 0;
        int junk = 0, widen = 0, ff = 0, anti_linear = 0, linear_junk = 0, mem_fence = 0, integrity = 0, timing = 0;
        int canary = 0, cfi = 0, anti_patch = 0, poly = 0, anti_disasm = 0;
        int push_exp = 0, pop_exp = 0, shuffle = 0, junk_splice = 0, interleave = 0;
        int cmov = 0, div_opaque = 0, adv_opaque = 0, branch_poison = 0, fake_ind = 0;

        void add_from(const FnWorkStats& s) {
            cff += s.cff;
            opaque += s.opaque;
            dead += s.dead;
            fake_dep += s.fake_dep;
            fake_cg += s.fake_cg;
            fake_ctrl += s.fake_ctrl;
            reg_pressure += s.reg_pressure;
            loop_obf += s.loop_obf;
            data_corrupt += s.data_corrupt;
            dead_aa += s.dead_aa;
            mov += s.mov;
            add += s.add;
            sub += s.sub;
            neg += s.neg;
            not_ += s.not_;
            incdec += s.incdec;
            xor_ += s.xor_;
            and_ += s.and_;
            or_ += s.or_;
            mba += s.mba;
            vm += s.vm;
            lea += s.lea;
            reg_rand += s.reg_rand;
            junk += s.junk;
            widen += s.widen;
            ff += s.ff;
            anti_linear += s.anti_linear;
            linear_junk += s.linear_junk;
            mem_fence += s.mem_fence;
            integrity += s.integrity;
            timing += s.timing;
            canary += s.canary;
            cfi += s.cfi;
            anti_patch += s.anti_patch;
            poly += s.poly;
            anti_disasm += s.anti_disasm;
            push_exp += s.push_exp;
            pop_exp += s.pop_exp;
            shuffle += s.shuffle;
            junk_splice += s.junk_splice;
            interleave += s.interleave;
            cmov += s.cmov;
            div_opaque += s.div_opaque;
            adv_opaque += s.adv_opaque;
            branch_poison += s.branch_poison;
            fake_ind += s.fake_ind;
        }
    };

    FnWorkStats total_stats{};
    int cnt_fns_done = 0;

    auto is_targeted_vm_fn = [](const string& nm) -> bool {
        if (nm == "main" || nm == "wmain" || nm == "WinMain" || nm == "wWinMain" || nm == "DllMain" ||
            nm.rfind("ent8_vm_", 0) == 0)
            return true;
        if (nm.size() >= 6 && nm.compare(nm.size() - 6, 6, "::main") == 0)
            return true;
        if (nm.find("4main17h") != string::npos)
            return true;
        return false;
    };

    dbg_log("[dbg] obfuscation loop: starting (%zu functions)\n", functions.size());

    vector<size_t> work_indices;
    work_indices.reserve(functions.size());
    for (size_t fi = 0; fi < functions.size(); ++fi) {
        if (!functions[fi].has_jumptables && !functions[fi].pre_insns.empty())
            work_indices.push_back(fi);
    }

    auto fn_priority = [&](size_t fi) -> uint64_t {
        const auto& fn = functions[fi];
        const bool is_ep = ep_in_text && fn.offset <= ep_text_off && ep_text_off < (fn.offset + fn.size);
        const bool is_tgt = is_ep || is_targeted_vm_fn(fn.name);
        return (is_tgt ? (1ULL << 60) : 0ULL) | (uint64_t)fn.pre_insns.size();
    };
    sort(work_indices.begin(), work_indices.end(), [&](size_t a, size_t b) { return fn_priority(a) > fn_priority(b); });

    const size_t total_work = work_indices.size();
    vector<size_t> failed_or_skipped;
    atomic<size_t> next_k{0};
    atomic<uint32_t> approx_consumed{0};
    uint32_t textx_consumed = 0;
    uint8_t* const textx_base =
        (sec_code && pe->buffer()) ? (pe->buffer()->data() + sec_code->VirtualAddress) : nullptr;
    mutex commit_mtx;

    auto worker_main = [&]() {
        _set_se_translator([](unsigned int code, EXCEPTION_POINTERS* ep) {
            uintptr_t mod_base = (uintptr_t)GetModuleHandleW(nullptr);
            uintptr_t fault_ip = (ep && ep->ExceptionRecord) ? (uintptr_t)ep->ExceptionRecord->ExceptionAddress : 0;
            uintptr_t rel_ip = (fault_ip >= mod_base) ? (fault_ip - mod_base) : fault_ip;
            char buf[128];
            snprintf(buf, sizeof(buf), "SEH exception (0x%08X @ +0x%llX)", code, (unsigned long long)rel_ip);
            throw runtime_error(buf);
        });

        vector<pair<int, cross_target_t>> local_cross;
        local_cross.reserve(16);

        while (true) {
            reset_decoded_arena();
            const size_t k = next_k.fetch_add(1u, memory_order_relaxed);
            if (k >= total_work)
                break;

            const size_t fi = work_indices[k];
            auto func = functions.begin() + (ptrdiff_t)fi;

            if (textx_cap > 0 &&
                (uint64_t)approx_consumed.load(memory_order_relaxed) + func->size + 4096u > (textx_cap * 97u) / 100u) {
                vector<pre_insn_t>().swap(func->pre_insns);
                lock_guard<mutex> lk(commit_mtx);
                failed_or_skipped.push_back(fi);
                continue;
            }
            const bool budget_light =
                (textx_cap > 0 && approx_consumed.load(memory_order_relaxed) >= (textx_cap * 88u) / 100u);

            const char* phase = "rehydrate";
            if (!rehydrate_function(*func)) {
                lock_guard<mutex> lk(commit_mtx);
                failed_or_skipped.push_back(fi);
                continue;
            }

            FnWorkStats slot{};
            int& cnt_cff = slot.cff;
            int& cnt_opaque = slot.opaque;
            int& cnt_dead = slot.dead;
            int& cnt_fake_dep = slot.fake_dep;
            int& cnt_fake_call_graph = slot.fake_cg;
            int& cnt_fake_ctrl = slot.fake_ctrl;
            int& cnt_reg_pressure = slot.reg_pressure;
            int& cnt_loop_obf = slot.loop_obf;
            int& cnt_data_corrupt = slot.data_corrupt;
            int& cnt_dead_aa = slot.dead_aa;
            int& cnt_mov = slot.mov;
            int& cnt_add = slot.add;
            int& cnt_sub = slot.sub;
            int& cnt_neg = slot.neg;
            int& cnt_not = slot.not_;
            int& cnt_incdec = slot.incdec;
            int& cnt_xor = slot.xor_;
            int& cnt_and = slot.and_;
            int& cnt_or = slot.or_;
            int& cnt_mba_ops = slot.mba;
            int& cnt_vm_ops = slot.vm;
            int& cnt_lea = slot.lea;
            int& cnt_reg_rand = slot.reg_rand;
            int& cnt_junk = slot.junk;
            int& cnt_widen = slot.widen;
            int& cnt_ff = slot.ff;
            int& cnt_anti_linear = slot.anti_linear;
            int& cnt_linear_junk = slot.linear_junk;
            int& cnt_mem_fence = slot.mem_fence;
            int& cnt_integrity = slot.integrity;
            int& cnt_timing = slot.timing;
            int& cnt_canary = slot.canary;
            int& cnt_cfi = slot.cfi;
            int& cnt_anti_patch = slot.anti_patch;
            int& cnt_poly_inst = slot.poly;
            int& cnt_anti_disasm = slot.anti_disasm;
            int& cnt_push_expand = slot.push_exp;
            int& cnt_pop_expand = slot.pop_exp;
            int& cnt_shuffle = slot.shuffle;
            int& cnt_junk_splice = slot.junk_splice;
            int& cnt_interleave = slot.interleave;
            int& cnt_cmov = slot.cmov;
            int& cnt_division_opaque = slot.div_opaque;
            int& cnt_advanced_opaque = slot.adv_opaque;
            int& cnt_branch_poison = slot.branch_poison;
            int& cnt_fake_ind = slot.fake_ind;

            int ep_block_id = -1, ep_focus_cnt = -1;
            bool ep_found = false;
            bool failed = false;
            string fail_phase, fail_msg;
            local_cross.clear();

            try {
                const uint64_t buf_base = (uint64_t)pe->buffer()->data();
                const uint64_t fn_va_start = text_sec ? (buf_base + text_sec->VirtualAddress + func->offset)
                                                      : func->instructions.front().runtime_address;

                phase = "analysis_lookup";
                FuncAnalysis local_fa;
                const FuncAnalysis* fa = nullptr;
                if (txt_base && text_sec && func->size >= 8 && func->size <= FN_SIZE_SKIP_THRESHOLD) {
                    uint64_t base_rva = (uint64_t)text_sec->VirtualAddress + func->offset;
                    local_fa = analyze_function_ent8(txt_base + func->offset, func->size, base_rva);
                    if (local_fa.valid && (int)local_fa.blocks.size() <= BB_COUNT_SKIP_THRESHOLD) {
                        fa = &local_fa;
                        for (auto& ins : func->instructions) {
                            if (ins.runtime_address >= buf_base) {
                                const InstrInfo* ii = local_fa.get(ins.runtime_address - buf_base);
                                if (ii)
                                    ins.block_id = ii->block_id;
                            }
                        }
                    }
                }
                set_active_fa(fa, func->func_id);

                bool is_ep_function =
                    ep_in_text && func->offset <= ep_text_off && ep_text_off < (func->offset + func->size);
                if (is_ep_function)
                    ep_found = true;

                unordered_set<int> ep_focus_blocks;
                if (is_ep_function && fa) {
                    const InstrInfo* ep_ii = fa->get(original_ep_rva);
                    if (ep_ii) {
                        ep_block_id = ep_ii->block_id;
                        if (ep_block_id >= 0) {
                            ep_focus_blocks.insert(ep_block_id);
                            if (ep_block_id < (int)fa->blocks.size()) {
                                for (int succ : fa->blocks[ep_block_id].succs)
                                    ep_focus_blocks.insert(succ);
                            }
                        }
                        ep_focus_cnt = (int)ep_focus_blocks.size();
                    }
                }

                const bool targeted_fn = is_ep_function || is_targeted_vm_fn(func->name);
                bool complex_fn =
                    (fa && (int)fa->blocks.size() > 60) || (!targeted_fn && func->instructions.size() > 1500u);

                // 1. Control-flow flattening runs first while instruction slots match FuncAnalysis 1:1.
                phase = "cff";
                bool allow_cff = func->ctfflattening && !budget_light && func->instructions.size() < cff_instr_limit &&
                                 (!fa || fa->blocks.size() <= cff_block_limit);
                if (allow_cff) {
                    if (flatten_control_flow(func))
                        ++cnt_cff;
                }

                // 2. Targeted function virtualization for C/C++ and Rust main/entry routines.
                phase = "vm_function";
                if (func->mutateobf && !complex_fn && is_targeted_vm_fn(func->name)) {
                    if (vm_virtualize_function(func))
                        ++cnt_vm_ops;
                }

                // 3. Opaque-predicate prepass (skipping prolog bytes and basic-block entry heads).
                phase = "prepass";
                if (fa && (!budget_light || is_ep_function)) {
                    for (auto ins = func->instructions.begin(); ins != func->instructions.end(); ++ins) {
                        if (ins->runtime_address == 0)
                            continue;
                        if (func->prolog_size > 0 && (ins->runtime_address - fn_va_start) < func->prolog_size)
                            continue;
                        const InstrInfo* ii = fa->get(ins->runtime_address - buf_base);
                        if (!ii || ii->block_id < 0 || ii->block_id >= (int)fa->blocks.size())
                            continue;
                        if (ii->rva == fa->blocks[ii->block_id].start_rva)
                            continue;
                        if (fa->profile.do_opaque_pred && !ii->dead_in.empty()) {
                            const bool ep_focus = is_ep_function && ep_focus_blocks.count(ii->block_id) != 0;
                            if (ep_focus) {
                                if (insert_opaque_predicate(func, ins, *ii))
                                    ++cnt_opaque;
                            } else if (complex_fn ? OBF_GATE(18) : OBF_GATE(3)) {
                                if (insert_opaque_predicate(func, ins, *ii))
                                    ++cnt_opaque;
                            }
                        }
                    }
                }

                // 4. Single-replacement instruction mutation loop (never stacks replacements on one slot).
                phase = "mutation_loop";
                if (!complex_fn) {
                    int fn_vm_sites = 0;
                    const int fn_vm_cap = targeted_fn ? 64 : 6;
                    for (auto ins = func->instructions.begin(); ins != func->instructions.end(); ++ins) {
                        if (ins->runtime_address == 0)
                            continue;
                        if (func->prolog_size > 0 && (ins->runtime_address - fn_va_start) < func->prolog_size)
                            continue;

                        const bool cap_heavy = !targeted_fn && func->instructions.size() > 6000u;
                        const auto mnem = ins->zyinstr->info.mnemonic;
                        const bool fragile_point = mnem == ZYDIS_MNEMONIC_CALL || mnem == ZYDIS_MNEMONIC_JMP ||
                                                   mnem == ZYDIS_MNEMONIC_RET || mnem == ZYDIS_MNEMONIC_PUSH ||
                                                   mnem == ZYDIS_MNEMONIC_POP || mnem == ZYDIS_MNEMONIC_LEAVE ||
                                                   mnem == ZYDIS_MNEMONIC_ENTER;
                        const InstrInfo* ii = fa ? fa->get(ins->runtime_address - buf_base) : nullptr;
                        const bool is_block_head = (ii && ii->block_id >= 0 && ii->block_id < (int)fa->blocks.size() &&
                                                    ii->rva == fa->blocks[ii->block_id].start_rva);

                        // At most one insert-before gadget per original non-head instruction.
                        bool inserted_before = false;
                        if (!budget_light && !cap_heavy && !is_block_head && !fragile_point) {
                            if (!inserted_before && func->antidisassembly && !ins->isjmpcall &&
                                ins->raw_bytes[0] == 0xFF) {
                                if ((ent8_rand32() & 1u) == 0u &&
                                    obfuscate_ff(func, ins, !is_kernel && !pe->cet_compat())) {
                                    ++cnt_anti_linear;
                                    inserted_before = true;
                                } else if (mangle_ff(func, ins)) {
                                    ++cnt_ff;
                                    inserted_before = true;
                                }
                            }
                            if (!inserted_before && func->antidisassembly && OBF_GATE(18) &&
                                obfuscate_ff(func, ins, !is_kernel && !pe->cet_compat())) {
                                ++cnt_anti_linear;
                                inserted_before = true;
                            }
                            if (!inserted_before && func->antidisassembly && OBF_GATE(20) && add_junk(func, ins)) {
                                ++cnt_linear_junk;
                                inserted_before = true;
                            }
                            if (!inserted_before && func->mutateobf && OBF_GATE(14) &&
                                polymorphic_instruction(func, ins)) {
                                ++cnt_poly_inst;
                                inserted_before = true;
                            }
                            if (!inserted_before && func->antidisassembly && OBF_GATE(8) &&
                                insert_memory_fence(func, ins)) {
                                ++cnt_mem_fence;
                                inserted_before = true;
                            }
                            if (!inserted_before && func->antidisassembly && OBF_GATE(7) && splice_junk(func, ins)) {
                                ++cnt_junk_splice;
                                inserted_before = true;
                            }
                            if (!inserted_before && func->antidisassembly && OBF_GATE(14) &&
                                widen_cf_noise(func, ins)) {
                                ++cnt_widen;
                                inserted_before = true;
                            }
                            if (!inserted_before && func->antidisassembly && OBF_GATE(22) &&
                                interleave_instructions(func, ins)) {
                                ++cnt_interleave;
                                inserted_before = true;
                            }
                            if (!inserted_before && func->mutateobf && OBF_GATE(24) && transform_to_cmov(func, ins)) {
                                ++cnt_cmov;
                                inserted_before = true;
                            }
                            if (!inserted_before && fa && ii) {
                                const int fn_tamper_cnt =
                                    slot.integrity + slot.canary + slot.cfi + slot.anti_patch + slot.data_corrupt;
                                const int fn_tamper_cap = is_kernel ? 1 : (targeted_fn ? 4 : 2);
                                const bool allow_tamper = func->antidisassembly && (fn_tamper_cnt < fn_tamper_cap);
                                const bool g_int =
                                    is_kernel ? OBF_GATE(48) : (targeted_fn ? OBF_GATE(8) : OBF_GATE(14));
                                const bool g_can =
                                    is_kernel ? OBF_GATE(56) : (targeted_fn ? OBF_GATE(10) : OBF_GATE(18));
                                const bool g_cfi =
                                    is_kernel ? OBF_GATE(56) : (targeted_fn ? OBF_GATE(10) : OBF_GATE(18));
                                const bool g_pat =
                                    is_kernel ? OBF_GATE(48) : (targeted_fn ? OBF_GATE(8) : OBF_GATE(16));
                                const bool g_cor =
                                    is_kernel ? OBF_GATE(64) : (targeted_fn ? OBF_GATE(12) : OBF_GATE(20));

                                const bool need_fn_guard =
                                    !is_kernel && !budget_light && (fn_tamper_cnt == 0) && !ii->is_loop_body;
                                if (need_fn_guard && allow_tamper) {
                                    if ((ent8_rand32() % 2u) == 0u) {
                                        if (inject_code_integrity_check(func, ins, *ii)) {
                                            ++cnt_integrity;
                                            inserted_before = true;
                                        } else if (insert_anti_patch_trap(func, ins, *ii)) {
                                            ++cnt_anti_patch;
                                            inserted_before = true;
                                        }
                                    } else {
                                        if (insert_anti_patch_trap(func, ins, *ii)) {
                                            ++cnt_anti_patch;
                                            inserted_before = true;
                                        } else if (inject_code_integrity_check(func, ins, *ii)) {
                                            ++cnt_integrity;
                                            inserted_before = true;
                                        }
                                    }
                                }
                                if (!inserted_before && func->antidisassembly && OBF_GATE(8) &&
                                    inject_garbage_junk(func, ins, *ii)) {
                                    ++cnt_junk;
                                    inserted_before = true;
                                } else if (func->antidisassembly && OBF_GATE(8) &&
                                           inject_register_confusion(func, ins, *ii)) {
                                    ++cnt_anti_disasm;
                                    inserted_before = true;
                                } else if (func->antidisassembly && OBF_GATE(8) &&
                                           inject_fake_control_flow(func, ins, *ii)) {
                                    ++cnt_fake_ctrl;
                                    inserted_before = true;
                                } else if (func->mutateobf && OBF_GATE(35) && inject_dead_code(func, ins, *ii)) {
                                    ++cnt_dead;
                                    inserted_before = true;
                                } else if (func->mutateobf && OBF_GATE(25) && obfuscate_loop_instr(func, ins, *ii)) {
                                    ++cnt_loop_obf;
                                    inserted_before = true;
                                } else if (func->mutateobf && OBF_GATE(28) && insert_fake_induction(func, ins, *ii)) {
                                    ++cnt_fake_ind;
                                    inserted_before = true;
                                } else if (allow_tamper && g_int && inject_code_integrity_check(func, ins, *ii)) {
                                    ++cnt_integrity;
                                    inserted_before = true;
                                } else if (func->antidisassembly && OBF_GATE(22) &&
                                           insert_timing_check(func, ins, *ii)) {
                                    ++cnt_timing;
                                    inserted_before = true;
                                } else if (allow_tamper && g_can && insert_stack_canary(func, ins, *ii)) {
                                    ++cnt_canary;
                                    inserted_before = true;
                                } else if (allow_tamper && g_cfi && insert_control_flow_guard(func, ins, *ii)) {
                                    ++cnt_cfi;
                                    inserted_before = true;
                                } else if (allow_tamper && g_pat && insert_anti_patch_trap(func, ins, *ii)) {
                                    ++cnt_anti_patch;
                                    inserted_before = true;
                                } else if (allow_tamper && g_cor && insert_data_corruption_trap(func, ins, *ii)) {
                                    ++cnt_data_corrupt;
                                    inserted_before = true;
                                } else if (func->mutateobf && OBF_GATE(30) && inject_fake_dependency(func, ins, *ii)) {
                                    ++cnt_fake_dep;
                                    inserted_before = true;
                                } else if (func->antidisassembly && OBF_GATE(30) &&
                                           inject_fake_control_dependence(func, ins, *ii)) {
                                    ++cnt_fake_dep;
                                    inserted_before = true;
                                } else if (func->mutateobf && OBF_GATE(35) &&
                                           manipulate_register_pressure(func, ins, *ii)) {
                                    ++cnt_reg_pressure;
                                    inserted_before = true;
                                } else if (func->mutateobf && OBF_GATE(22) &&
                                           insert_dead_code_anti_analysis(func, ins, *ii)) {
                                    ++cnt_dead_aa;
                                    inserted_before = true;
                                } else if (func->mutateobf && OBF_GATE(25) && insert_division_opaque(func, ins, *ii)) {
                                    ++cnt_division_opaque;
                                    inserted_before = true;
                                } else if (func->mutateobf && OBF_GATE(28) && insert_advanced_opaque(func, ins, *ii)) {
                                    ++cnt_advanced_opaque;
                                    inserted_before = true;
                                } else if (func->antidisassembly && OBF_GATE(32) &&
                                           insert_branch_predictor_poison(func, ins, *ii)) {
                                    ++cnt_branch_poison;
                                    inserted_before = true;
                                }
                            }
                        }

                        // At most one instruction-replacement or expansion pass per original instruction.
                        if (!budget_light && func->mutateobf && !func->is_virtualized && fn_vm_sites < fn_vm_cap &&
                            OBF_GATE(12)) {
                            if (vm_virtualize_sequence(func, ins)) {
                                ++cnt_vm_ops;
                                ++fn_vm_sites;
                                continue;
                            }
                        }
                        if (func->mutateobf && mnem == ZYDIS_MNEMONIC_PUSH && OBF_GATE(3)) {
                            if (mangle_push(func, ins)) {
                                ++cnt_push_expand;
                                continue;
                            }
                        }
                        if (func->mutateobf && mnem == ZYDIS_MNEMONIC_POP && OBF_GATE(3)) {
                            if (mangle_pop(func, ins)) {
                                ++cnt_pop_expand;
                                continue;
                            }
                        }
                        if (func->movobf && mnem == ZYDIS_MNEMONIC_MOV && OBF_GATE(2)) {
                            if (mangle_mov(func, ins)) {
                                ++cnt_mov;
                                continue;
                            }
                        }
                        if (func->leaobf && mnem == ZYDIS_MNEMONIC_LEA && OBF_GATE(2)) {
                            if (mangle_lea(func, ins)) {
                                ++cnt_lea;
                                continue;
                            }
                        }
                        if (func->mutateobf && mnem == ZYDIS_MNEMONIC_ADD) {
                            if (ins->zyinstr->operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER && OBF_GATE(2)) {
                                if (mba_mutate_add(func, ins)) {
                                    ++cnt_mba_ops;
                                    continue;
                                }
                            }
                            if (OBF_GATE(2) && mangle_add(func, ins)) {
                                ++cnt_add;
                                continue;
                            }
                        }
                        if (func->mutateobf && mnem == ZYDIS_MNEMONIC_SUB) {
                            if (ins->zyinstr->operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER && OBF_GATE(2)) {
                                if (mba_mutate_sub(func, ins)) {
                                    ++cnt_mba_ops;
                                    continue;
                                }
                            }
                            if (OBF_GATE(2) && mangle_sub(func, ins)) {
                                ++cnt_sub;
                                continue;
                            }
                        }
                        if (func->mutateobf && mnem == ZYDIS_MNEMONIC_XOR) {
                            if (ins->zyinstr->operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER && OBF_GATE(2)) {
                                if (mba_mutate_xor(func, ins)) {
                                    ++cnt_mba_ops;
                                    continue;
                                }
                            }
                            if (OBF_GATE(2) && mangle_xor(func, ins)) {
                                ++cnt_xor;
                                continue;
                            }
                        }
                        if (func->mutateobf && mnem == ZYDIS_MNEMONIC_AND) {
                            if (ins->zyinstr->operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER && OBF_GATE(2)) {
                                if (mba_mutate_and(func, ins)) {
                                    ++cnt_mba_ops;
                                    continue;
                                }
                            }
                            if (OBF_GATE(2) && mangle_and(func, ins)) {
                                ++cnt_and;
                                continue;
                            }
                        }
                        if (func->mutateobf && mnem == ZYDIS_MNEMONIC_OR) {
                            if (ins->zyinstr->operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER && OBF_GATE(2)) {
                                if (mba_mutate_or(func, ins)) {
                                    ++cnt_mba_ops;
                                    continue;
                                }
                            }
                            if (OBF_GATE(2) && mangle_or(func, ins)) {
                                ++cnt_or;
                                continue;
                            }
                        }
                        if (func->mutateobf && mnem == ZYDIS_MNEMONIC_IMUL && OBF_GATE(2)) {
                            if (mba_mutate_imul(func, ins)) {
                                ++cnt_mba_ops;
                                continue;
                            }
                        }
                        if (func->mutateobf && mnem == ZYDIS_MNEMONIC_NEG && OBF_GATE(2)) {
                            if (mangle_neg(func, ins)) {
                                ++cnt_neg;
                                continue;
                            }
                        }
                        if (func->mutateobf && mnem == ZYDIS_MNEMONIC_NOT && OBF_GATE(2)) {
                            if (mangle_not(func, ins)) {
                                ++cnt_not;
                                continue;
                            }
                        }
                        if (func->mutateobf && (mnem == ZYDIS_MNEMONIC_INC || mnem == ZYDIS_MNEMONIC_DEC) &&
                            OBF_GATE(2)) {
                            if (mangle_incdec(func, ins)) {
                                ++cnt_incdec;
                                continue;
                            }
                        }
                    }
                }

                // 5. ABI-safe dead-register operand substitution on remaining untouched instructions.
                phase = "reg_randomize";
                if (func->mutateobf && !complex_fn) {
                    if (randomize_register_usage(func, fa))
                        ++cnt_reg_rand;
                }

                // 6. Unreachable fake call-graph tail island.
                phase = "fake_call_graph";
                if (fa && func->mutateobf && !complex_fn && !budget_light) {
                    if (inject_fake_call_graph(func))
                        ++cnt_fake_call_graph;
                }

                // 7. Reorder basic-block chains inside active_fa lifetime.
                phase = "shuffle";
                if (!func->has_jumptables && func->instructions.size() < 8000) {
                    if (shuffle_basic_blocks(func, fa))
                        ++cnt_shuffle;
                }
                set_active_fa(nullptr, -1);

                // 8. Build intra-function LUT and widen rel8 branches in a single pass.
                phase = "widen_branches";
                {
                    rebuild_fast_lookup(*func);
                    if (!widen_short_branches(&*func))
                        throw runtime_error("widen_short_branches failed");
                }

                // 9. Weaken aligned-memory SIMD instructions to unaligned variants so
                // obfuscation-induced stack-frame deltas cannot fault on 8-mod-16 frames.
                phase = "simd_normalize";
                for (auto& ins : func->instructions) {
                    if (ins.zyinstr->info.encoding != ZYDIS_INSTRUCTION_ENCODING_LEGACY)
                        continue;
                    const auto mn = ins.zyinstr->info.mnemonic;
                    const bool is_simd_align = mn == ZYDIS_MNEMONIC_MOVAPS || mn == ZYDIS_MNEMONIC_MOVAPD ||
                                               mn == ZYDIS_MNEMONIC_MOVDQA || mn == ZYDIS_MNEMONIC_MOVNTPS ||
                                               mn == ZYDIS_MNEMONIC_MOVNTPD || mn == ZYDIS_MNEMONIC_MOVNTDQ;
                    if (!is_simd_align)
                        continue;
                    if (ins.zyinstr->operands[0].type != ZYDIS_OPERAND_TYPE_MEMORY &&
                        ins.zyinstr->operands[1].type != ZYDIS_OPERAND_TYPE_MEMORY)
                        continue;
                    size_t pos = 0;
                    int pos_66 = -1;
                    while (pos + 2 < ins.raw_bytes.size()) {
                        const uint8_t b = ins.raw_bytes[pos];
                        if (b == 0x66) {
                            pos_66 = (int)pos;
                            ++pos;
                        } else if (b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x64 || b == 0x65 ||
                                   b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3 || (b & 0xF0u) == 0x40u) {
                            ++pos;
                        } else {
                            break;
                        }
                    }
                    if (pos + 2 >= ins.raw_bytes.size() || ins.raw_bytes[pos] != 0x0F)
                        continue;
                    const uint8_t op = ins.raw_bytes[pos + 1];
                    bool changed = false;
                    if ((mn == ZYDIS_MNEMONIC_MOVAPS || mn == ZYDIS_MNEMONIC_MOVAPD) && (op == 0x28 || op == 0x29)) {
                        ins.raw_bytes[pos + 1] = (op == 0x28) ? 0x10 : 0x11;
                        changed = true;
                    } else if ((mn == ZYDIS_MNEMONIC_MOVNTPS || mn == ZYDIS_MNEMONIC_MOVNTPD) && op == 0x2B) {
                        ins.raw_bytes[pos + 1] = 0x11;
                        changed = true;
                    } else if (mn == ZYDIS_MNEMONIC_MOVDQA && pos_66 != -1 && (op == 0x6F || op == 0x7F)) {
                        ins.raw_bytes[(size_t)pos_66] = 0xF3;
                        changed = true;
                    } else if (mn == ZYDIS_MNEMONIC_MOVNTDQ && pos_66 != -1 && op == 0xE7) {
                        ins.raw_bytes[(size_t)pos_66] = 0xF3;
                        ins.raw_bytes[pos + 1] = 0x7F;
                        changed = true;
                    }
                    if (changed) {
                        const int saved_bid = ins.block_id;
                        const auto saved_rel = ins.relative;
                        const uint64_t saved_loc = ins.location_of_data;
                        const uint64_t saved_ra = ins.runtime_address;
                        const uint64_t saved_re = ins.relocated_address;
                        const bool saved_first = ins.is_first_instruction;
                        const bool saved_relflag = ins.has_relative;
                        const bool saved_jc = ins.isjmpcall;
                        ins.reload();
                        ins.block_id = saved_bid;
                        ins.relative = saved_rel;
                        ins.location_of_data = saved_loc;
                        ins.runtime_address = saved_ra;
                        ins.relocated_address = saved_re;
                        ins.is_first_instruction = saved_first;
                        ins.has_relative = saved_relflag;
                        ins.isjmpcall = saved_jc;
                    }
                }

                // 10. Serialize finalized machine bytes and free instruction_t memory immediately.
                phase = "compact";
                compact_function(*func, local_cross);
            } catch (const exception& ex) {
                set_active_fa(nullptr, -1);
                vector<pre_insn_t>().swap(func->pre_insns);
                vector<instruction_t>().swap(func->instructions);
                vector<uint8_t>().swap(func->compacted_code);
                vector<compact_reloc_t>().swap(func->compacted_relocs);
                vector<pair<int32_t, uint32_t>>().swap(func->fast_inst_lut);
                func->compacted_size = 0;
                func->reloc_base_va = 0;
                failed = true;
                fail_phase = phase;
                fail_msg = ex.what();
            } catch (...) {
                set_active_fa(nullptr, -1);
                vector<pre_insn_t>().swap(func->pre_insns);
                vector<instruction_t>().swap(func->instructions);
                vector<uint8_t>().swap(func->compacted_code);
                vector<compact_reloc_t>().swap(func->compacted_relocs);
                vector<pair<int32_t, uint32_t>>().swap(func->fast_inst_lut);
                func->compacted_size = 0;
                func->reloc_base_va = 0;
                failed = true;
                fail_phase = phase;
                fail_msg = "unknown";
            }
            {
                lock_guard<mutex> lk(commit_mtx);
                if (!failed && !func->compacted_code.empty() && textx_base &&
                    (uint64_t)textx_consumed + func->compacted_size <= (uint64_t)textx_cap) {
                    uint8_t* dst = textx_base + textx_consumed;
                    memcpy(dst, func->compacted_code.data(), func->compacted_code.size());
                    func->reloc_base_va = (uint64_t)dst;
                    textx_consumed += func->compacted_size;
                    approx_consumed.store(textx_consumed, memory_order_relaxed);

                    for (const auto& kv : local_cross)
                        cross_target_offs.push_back(kv);

                    ++cnt_fns_done;
                    if (cnt_fns_done <= 3 || (cnt_fns_done % progress_interval) == 0) {
                        dbg_log("[dbg] obf progress: fn %d/%zu '%s' (%u bytes)\n", cnt_fns_done, total_work,
                                func->name.c_str(), func->compacted_size);
                    }
                    if (ep_found) {
                        ep_function_found = true;
                        if (!ep_focus_announced && ep_focus_cnt >= 0) {
                            dbg_log(MSG_EP_FOCUS "fn='%s' ep_rva=0x%08X block=%d focus_blocks=%d\n", func->name.c_str(),
                                    original_ep_rva, ep_block_id, ep_focus_cnt);
                            ep_focus_announced = true;
                        }
                    }

                    total_stats.add_from(slot);
                } else {
                    if (!fail_msg.empty()) {
                        dbg_log(MSG_WARN "obfuscation exception in fn '%s' phase=%s: %s\n", func->name.c_str(),
                                fail_phase.c_str(), fail_msg.c_str());
                    }
                    failed_or_skipped.push_back(fi);
                }
                vector<uint8_t>().swap(func->compacted_code);
            }
        }
    };

    const unsigned n_hw = thread::hardware_concurrency();
    const unsigned n_workers =
        (ent8_is_deterministic() || total_work < 16u) ? 1u : min<unsigned>(max<unsigned>(1u, n_hw), 16u);
    dbg_log("[dbg] parallel obfuscation workers=%u (queued=%zu)\n", n_workers, total_work);
    if (n_workers <= 1u) {
        worker_main();
    } else {
        vector<thread> workers;
        workers.reserve(n_workers);
        for (unsigned wi = 0; wi < n_workers; ++wi)
            workers.emplace_back(worker_main);
        for (auto& wt : workers)
            wt.join();
    }
    vector<int32_t>().swap(cross_target_iids);

    for (size_t fi : failed_or_skipped) {
        auto& fn = functions[fi];
        fn.has_jumptables = true;
        fn.compacted_size = 0;
        fn.reloc_base_va = 0;
        vector<pre_insn_t>().swap(fn.pre_insns);
        vector<instruction_t>().swap(fn.instructions);
        vector<uint8_t>().swap(fn.compacted_code);
        vector<compact_reloc_t>().swap(fn.compacted_relocs);
        vector<pair<int32_t, uint32_t>>().swap(fn.fast_inst_lut);
    }
    if (!failed_or_skipped.empty())
        println(MSG_WARN "%zu function(s) failed or were skipped and left unprotected in .text",
                failed_or_skipped.size());
    total_size_used = textx_consumed;

    dbg_log("[dbg] obfuscation loop: completed (%d processed)\n", cnt_fns_done);
    dbg_log(MSG_EP_FOCUS "ep_rva=0x%08X in_text=%d func_found=%d\n", original_ep_rva, ep_in_text ? 1 : 0,
            ep_function_found ? 1 : 0);
    dbg_log("[dbg] shuffle_basic_blocks: %d functions shuffled\n", total_stats.shuffle);

    if (!fixup_all_branches())
        throw runtime_error("couldn't convert relative jmps");

    dbg_log("[dbg] patch_vmcode: starting...\n");
    if (!patch_vmcode(sec_code))
        throw runtime_error("couldn't apply relocs");
    dbg_log("[dbg] patch_vmcode: done. total_size_used=%u\n", total_size_used);
    dbg_log("[dbg] emit_trampolines: starting...\n");
    emit_trampolines(sec_code);
    dbg_log("[dbg] emit_trampolines: done.\n");
    dbg_log("[dbg] emit_textx_pdata: starting...\n");
    emit_textx_pdata(sec_code, sec_stub);
    dbg_log("[dbg] emit_textx_pdata: done.\n");
    if (patch_ep) {
        dbg_log("[dbg] inject_entry_trampoline: starting...\n");
        inject_entry_trampoline(sec_keys, sec_stub);
        dbg_log("[dbg] inject_entry_trampoline: done.\n");
    }
    {
        auto* nt = pe->nt();
        auto* fh = pe->file_hdr();
        auto* opt = &nt->OptionalHeader;
        const int n_secs = pe->section_count();
        dbg_log("[dbg] PE headers:\n");
        dbg_log("       Machine=0x%04X  Subsystem=%u  EP_RVA=0x%08X\n", fh->Machine, opt->Subsystem,
                opt->AddressOfEntryPoint);
        dbg_log("       SizeOfImage=0x%08X  SizeOfHeaders=0x%08X  CheckSum=0x%08X\n", opt->SizeOfImage,
                opt->SizeOfHeaders, opt->CheckSum);
        dbg_log("       SectionAlignment=0x%X  FileAlignment=0x%X\n", opt->SectionAlignment, opt->FileAlignment);
        dbg_log("       Sections (%d):\n", n_secs);
        auto* sh = IMAGE_FIRST_SECTION(nt);
        for (int i = 0; i < n_secs; ++i) {
            char name[9] = {};
            memcpy(name, sh[i].Name, 8);
            dbg_log("         [%d] %-8s  VA=0x%08X  VSize=0x%08X  RawPtr=0x%08X  RawSize=0x%08X  Char=0x%08X\n", i,
                    name, sh[i].VirtualAddress, sh[i].Misc.VirtualSize, sh[i].PointerToRawData, sh[i].SizeOfRawData,
                    sh[i].Characteristics);
        }
    }
    dbg_log("\n=== Obfuscation Summary ===\n");
    dbg_log("  Functions processed:      %d\n", cnt_fns_done);
    dbg_log("  CFF applied:              %d\n", total_stats.cff);
    dbg_log("  Block shuffles:           %d\n", total_stats.shuffle);
    dbg_log("  VM virtualized ops:       %d\n", total_stats.vm);
    dbg_log("  MBA operations:           %d\n", total_stats.mba);
    dbg_log("  MOV manglings:            %d\n", total_stats.mov);
    dbg_log("  LEA manglings:            %d\n", total_stats.lea);
    dbg_log("  ADD manglings:            %d\n", total_stats.add);
    dbg_log("  SUB manglings:            %d\n", total_stats.sub);
    dbg_log("  NEG manglings:            %d\n", total_stats.neg);
    dbg_log("  NOT manglings:            %d\n", total_stats.not_);
    dbg_log("  INC/DEC manglings:        %d\n", total_stats.incdec);
    dbg_log("  XOR manglings:            %d\n", total_stats.xor_);
    dbg_log("  AND manglings:            %d\n", total_stats.and_);
    dbg_log("  OR  manglings:            %d\n", total_stats.or_);
    dbg_log("  PUSH expansions:          %d\n", total_stats.push_exp);
    dbg_log("  POP  expansions:          %d\n", total_stats.pop_exp);
    dbg_log("  Register randomizations:  %d\n", total_stats.reg_rand);
    dbg_log("  Opaque predicates:        %d\n", total_stats.opaque);
    dbg_log("  Division opaque:          %d\n", total_stats.div_opaque);
    dbg_log("  Advanced opaque:          %d\n", total_stats.adv_opaque);
    dbg_log("  Dead injections:          %d\n", total_stats.dead);
    dbg_log("  Fake dependency inj:      %d\n", total_stats.fake_dep);
    dbg_log("  Fake call graph inj:      %d\n", total_stats.fake_cg);
    dbg_log("  Fake ctrl dependence:     %d\n", total_stats.fake_ctrl);
    dbg_log("  Register pressure:        %d\n", total_stats.reg_pressure);
    dbg_log("  Loop obfuscations:        %d\n", total_stats.loop_obf);
    dbg_log("  Fake induction vars:      %d\n", total_stats.fake_ind);
    dbg_log("  Data corruption traps:    %d\n", total_stats.data_corrupt);
    dbg_log("  Dead-code anti-analysis:  %d\n", total_stats.dead_aa);
    dbg_log("  Junk splices:             %d\n", total_stats.junk);
    dbg_log("  Anti-disasm insertions:   %d\n", total_stats.widen);
    dbg_log("  FF manglings:             %d\n", total_stats.ff);
    dbg_log("  Anti-linear desyncs:      %d\n", total_stats.anti_linear);
    dbg_log("  Linear-noise junk:        %d\n", total_stats.linear_junk);
    dbg_log("  Memory fences:            %d\n", total_stats.mem_fence);
    dbg_log("  Code integrity checks:    %d\n", total_stats.integrity);
    dbg_log("  Timing checks:            %d\n", total_stats.timing);
    dbg_log("  Stack canaries:           %d\n", total_stats.canary);
    dbg_log("  Control flow guards:      %d\n", total_stats.cfi);
    dbg_log("  Anti-patch traps:         %d\n", total_stats.anti_patch);
    dbg_log("  Polymorphic instr:        %d\n", total_stats.poly);
    dbg_log("  Anti-disasm tricks:       %d\n", total_stats.anti_disasm);
    dbg_log("  Junk splices (overlap):   %d\n", total_stats.junk_splice);
    dbg_log("  Interleave transforms:    %d\n", total_stats.interleave);
    dbg_log("  CMOV transforms:          %d\n", total_stats.cmov);
    dbg_log("  Branch poison:            %d\n", total_stats.branch_poison);
    dbg_log("  Encrypted strings:        %u\n", last_enc_strings);
    dbg_log("  Hidden IAT imports:       %u\n", last_hidden_imports);

    // Release function/reloc metadata immediately before image writeout.
    vector<function_t>().swap(functions);
    vector<va_entry_t>().swap(va_table);
    vector<int32_t>().swap(cross_target_iids);
    vector<pair<int32_t, cross_target_t>>().swap(cross_target_offs);
    vector<str_cand_t>().swap(cached_str_cands);
}

uint32_t obfuscator::get_added_size() {
    return total_size_used;
}

vector<obfuscator::instruction_t> obfuscator::disassemble_blob(const uint8_t* buf, uint32_t len) {
    vector<instruction_t> out;
    if (len == 0)
        return out;
    out.reserve(len / 3u + 4u);
    uint32_t off = 0;
    DecodedInsn* z = alloc_decoded();
    while (off < len && fast_decode_insn(buf + off, len - off, (uint64_t)(buf + off), *z)) {
        instruction_t ins;
        ins.load_owned(-1, z, (uint64_t)(buf + off));
        out.push_back(move(ins));
        off += out.back().zyinstr->info.length;
        if (off < len)
            z = alloc_decoded();
    }
    return out;
}

static bool is_branch_or_call(ZydisDecodedInstruction instr) {
    auto m = instr.mnemonic;
    return (m >= ZYDIS_MNEMONIC_JB && m <= ZYDIS_MNEMONIC_JLE) || (m >= ZYDIS_MNEMONIC_JNB && m <= ZYDIS_MNEMONIC_JZ) ||
           m == ZYDIS_MNEMONIC_JMP || m == ZYDIS_MNEMONIC_CALL;
}

void obfuscator::instruction_t::parse_reloc_field() {
    if (!zyinstr || !(zyinstr->info.attributes & ZYDIS_ATTRIB_IS_RELATIVE)) {
        has_relative = false;
        relative.offset = 0;
        relative.size = 0;
        return;
    }
    has_relative = true;
    isjmpcall = is_branch_or_call(zyinstr->info);
    ZydisInstructionSegments segs{};
    ZydisGetInstructionSegments(&zyinstr->info, &segs);
    for (uint8_t o = 0; o < zyinstr->info.operand_count; ++o) {
        const auto& op = zyinstr->operands[o];
        if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
            for (uint8_t s = 0; s < segs.count; ++s) {
                if (segs.segments[s].type == ZYDIS_INSTR_SEGMENT_IMMEDIATE) {
                    relative.offset = zyinstr->info.raw.imm->offset;
                    relative.size = zyinstr->info.raw.imm->size;
                    return;
                }
            }
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RIP) {
            for (uint8_t s = 0; s < segs.count; ++s) {
                if (segs.segments[s].type == ZYDIS_INSTR_SEGMENT_DISPLACEMENT) {
                    relative.offset = zyinstr->info.raw.disp.offset;
                    relative.size = zyinstr->info.raw.disp.size;
                    return;
                }
            }
        }
    }
}

void obfuscator::instruction_t::load(int fid, const vector<uint8_t>& data) {
    load(fid, data.data(), data.size());
}

void obfuscator::instruction_t::load(int fid, initializer_list<uint8_t> data) {
    load(fid, data.begin(), data.size());
}

void obfuscator::instruction_t::load(int fid, const uint8_t* ptr, size_t len) {
    inst_id = alloc_inst_id();
    func_id = fid;
    raw_bytes.assign(ptr, len);
    if (!zyinstr)
        zyinstr = alloc_decoded();
    fast_decode_insn(raw_bytes.data(), raw_bytes.size(), (uint64_t)raw_bytes.data(), *zyinstr);
    parse_reloc_field();
}

void obfuscator::instruction_t::load(int fid, const DecodedInsn& z, uint64_t va) {
    inst_id = alloc_inst_id();
    func_id = fid;
    if (!zyinstr)
        zyinstr = alloc_decoded();
    *zyinstr = z;
    raw_bytes.resize(zyinstr->info.length);
    memcpy(raw_bytes.data(), (const void*)va, zyinstr->info.length);
    parse_reloc_field();
}

void obfuscator::instruction_t::load_owned(int fid, DecodedInsn* z, uint64_t va) {
    inst_id = alloc_inst_id();
    func_id = fid;
    zyinstr = z;
    raw_bytes.resize(zyinstr->info.length);
    memcpy(raw_bytes.data(), (const void*)va, zyinstr->info.length);
    parse_reloc_field();
}

void obfuscator::instruction_t::reload() {
    if (!zyinstr)
        zyinstr = alloc_decoded();
    fast_decode_insn(raw_bytes.data(), raw_bytes.size(), (uint64_t)raw_bytes.data(), *zyinstr);
    parse_reloc_field();
}

bool obfuscator::transform_to_cmov(vector<obfuscator::function_t>::iterator& func_iter,
                                   vector<obfuscator::instruction_t>::iterator& instr_iter) {
    auto mn = instr_iter->zyinstr->info.mnemonic;
    if (mn == ZYDIS_MNEMONIC_RET || mn == ZYDIS_MNEMONIC_CALL || mn == ZYDIS_MNEMONIC_JMP || instr_iter->isjmpcall)
        return false;
    if (!OBF_GATE(10))
        return false;
    auto dead_list = RegSet();
    bool instr_uses_r11 = false, instr_uses_r10 = false;
    for (uint32_t i = 0; i < instr_iter->zyinstr->info.operand_count; ++i) {
        auto& op = instr_iter->zyinstr->operands[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            auto big = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, op.reg.value);
            if (big == ZYDIS_REGISTER_R11)
                instr_uses_r11 = true;
            if (big == ZYDIS_REGISTER_R10)
                instr_uses_r10 = true;
        }
    }
    ZydisRegister dest = instr_uses_r11 ? ZYDIS_REGISTER_R10 : ZYDIS_REGISTER_R11;
    auto asm_dest = resolve_reg(dest);
    if (!asm_dest.isValid())
        return false;
    if (!asm_dest.isGpq())
        return false;
    auto& ch = acquire_code_holder();
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asm_dest);
    uint64_t magic = ent8_rand64();
    a.mov(asm_dest, (int64_t)magic);
    switch (ent8_rand32() % 4u) {
    case 0:
        a.cmovz(asm_dest, asm_dest);
        a.cmovnz(asm_dest, asm_dest);
        break;
    case 1:
        a.cmovs(asm_dest, asm_dest);
        a.cmovns(asm_dest, asm_dest);
        break;
    case 2:
        a.cmovc(asm_dest, asm_dest);
        a.cmovnc(asm_dest, asm_dest);
        break;
    case 3:
        a.cmovo(asm_dest, asm_dest);
        a.cmovno(asm_dest, asm_dest);
        break;
    }
    a.pop(asm_dest);
    a.popfq();
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::insert_fake_induction(vector<obfuscator::function_t>::iterator& func_iter,
                                       vector<obfuscator::instruction_t>::iterator& instr_iter, const InstrInfo& info) {
    if (!info.is_loop_body)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    if (rd == rs || rd == ZYDIS_REGISTER_RSP || rs == ZYDIS_REGISTER_RSP || rd == ZYDIS_REGISTER_RBP ||
        rs == ZYDIS_REGISTER_RBP) {
        return false;
    }
    auto asmd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmd.isValid() || !asms.isValid())
        return false;
    if (!asmd.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0x400000u + 1u);
    int32_t stride = (int32_t)((ent8_rand32() % 15u) + 1u);
    uint32_t fake_bound = (ent8_rand32() % 0x100000u) + 64u;
    auto& ch = acquire_code_holder();
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmd);
    a.push(asms);
    a.xor_(asmd, asmd);
    a.mov(asms, asmd);
    a.add(asms, (int64_t)stride);
    a.xor_(asmd, (int64_t)k1);
    a.cmp(asms, (int64_t)fake_bound);
    a.xor_(asmd, (int64_t)k1);
    a.pop(asms);
    a.pop(asmd);
    a.popfq();
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0 || ssz > 128u)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    const int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    const size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::inject_fake_control_dependence(vector<obfuscator::function_t>::iterator& func_iter,
                                                vector<obfuscator::instruction_t>::iterator& instr_iter,
                                                const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE)
        rs = (dead_list.size() > 1) ? dead_list[1] : ZYDIS_REGISTER_NONE;
    if (rs == ZYDIS_REGISTER_NONE || rs == rd)
        return false;
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0x10000u);
    auto& ch = acquire_code_holder();
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd);
    a.mov(asmrd, asms);
    a.add(asmrd, (int64_t)k1);
    a.test(asmrd, asmrd);
    a.pop(asmrd);
    a.popfq();
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::manipulate_register_pressure(vector<obfuscator::function_t>::iterator& func_iter,
                                              vector<obfuscator::instruction_t>::iterator& instr_iter,
                                              const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = dead_list[1];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE)
        return false;
    auto asmrd1 = resolve_reg(rd1);
    auto asmrd2 = resolve_reg(rd2);
    auto asms = resolve_reg(rs);
    if (!asmrd1.isValid() || !asmrd2.isValid() || !asms.isValid())
        return false;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0x10000u);
    auto& ch = acquire_code_holder();
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd1);
    a.push(asmrd2);
    a.mov(asmrd1, asms);
    a.mov(asmrd2, asms);
    a.add(asmrd1, (int64_t)k1);
    a.sub(asmrd2, (int64_t)k1);
    a.xor_(asmrd1, asmrd2);
    a.pop(asmrd2);
    a.pop(asmrd1);
    a.popfq();
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::insert_memory_fence(vector<obfuscator::function_t>::iterator& func_iter,
                                     vector<obfuscator::instruction_t>::iterator& instr_iter) {
    static const uint8_t fence_table[][3] = {{0x0F, 0xAE, 0xF0}, {0x0F, 0xAE, 0xE8}, {0x0F, 0xAE, 0xF8}};
    size_t count = 2u + (size_t)(ent8_rand32() % 2u);
    int bid = instr_iter->block_id;
    vector<instruction_t> batch;
    batch.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const auto& fb = fence_table[ent8_rand32() % 3u];
        instruction_t fence_ins;
        fence_ins.load(func_iter->func_id, fb, 3u);
        fence_ins.block_id = bid;
        fence_ins.runtime_address = 0;
        batch.push_back(move(fence_ins));
    }
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(batch.begin()), make_move_iterator(batch.end()));
    instr_iter += (ptrdiff_t)count;
    return true;
}

bool obfuscator::inject_fake_dependency(vector<obfuscator::function_t>::iterator& func_iter,
                                        vector<obfuscator::instruction_t>::iterator& instr_iter,
                                        const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE)
        rs = (dead_list.size() > 1) ? dead_list[1] : ZYDIS_REGISTER_NONE;
    if (rs == ZYDIS_REGISTER_NONE || rs == rd)
        return false;
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0x400000u);
    int32_t k2 = (int32_t)(ent8_rand32() % 0x400000u);
    auto& ch = acquire_code_holder();
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd);
    a.mov(asmrd, asms);
    a.add(asmrd, (int64_t)k1);
    a.xor_(asmrd, (int64_t)k2);
    a.sub(asmrd, (int64_t)k1);
    a.or_(asmrd, (int64_t)k2);
    a.pop(asmrd);
    a.popfq();
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}