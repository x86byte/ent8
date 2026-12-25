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

#include "ent8/Support/PDBParser.hpp"
#include "ent8/BinaryFormat/WinDefs.hpp"
#ifndef _WIN32
#include <fstream>
#endif
#include <filesystem>
#include <algorithm>
#include <stdexcept>
#include <vector>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <cstring>
#include <PDB.h>
#include <PDB_RawFile.h>
#include <PDB_DBIStream.h>
#include <PDB_ImageSectionStream.h>
#include <PDB_ModuleInfoStream.h>
#include <PDB_ModuleSymbolStream.h>
#include <PDB_PublicSymbolStream.h>
#include <PDB_CoalescedMSFStream.h>
#include <PDB_DBITypes.h>
#include <Zydis/Zydis.h>

using namespace std;

static string find_pdb_path(PeFile* pe) {
    if (!pe->pdb_hint().empty()) {
        const filesystem::path hint = ent8_path_from_utf8(pe->pdb_hint());
        error_code ec;
        if (filesystem::exists(hint, ec) && !ec)
            return pe->pdb_hint();
    }
    filesystem::path ppdb = ent8_path_from_utf8(pe->path());
    ppdb.replace_extension(".pdb");
    error_code ec;
    if (filesystem::exists(ppdb, ec) && !ec)
        return ent8_wide_to_utf8(ppdb.wstring());
    return "";
}

static vector<PdbReader::FuncInfo> enumerate_from_pdata(PeFile* pe) {
    vector<PdbReader::FuncInfo> functions;
    if (pe->is_x86())
        return functions;
    auto* txt = pe->section(".text");
    if (!txt)
        return functions;
    auto* opt = &pe->nt()->OptionalHeader;
    if (opt->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION)
        return functions;
    const uint32_t pdata_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
    const uint32_t pdata_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
    const size_t img_size = pe->buffer()->size();
    if (!pdata_rva || !pdata_sz || static_cast<uint64_t>(pdata_rva) + static_cast<uint64_t>(pdata_sz) > img_size)
        return functions;

    const uint32_t txt_start = txt->VirtualAddress;
    const uint64_t txt_span = max(txt->Misc.VirtualSize, txt->SizeOfRawData);
    const uint64_t txt_end64 = min<uint64_t>(img_size, static_cast<uint64_t>(txt_start) + txt_span);
    const uint32_t n = pdata_sz / 12u;
    functions.reserve(n);
    const uint8_t* raw_pdata = pe->buffer()->data() + pdata_rva;
    for (uint32_t i = 0; i < n; ++i) {
        const auto* e = reinterpret_cast<const uint32_t*>(raw_pdata + static_cast<size_t>(i) * 12u);
        const uint32_t begin_rva = e[0];
        const uint32_t end_rva = e[1];
        if (begin_rva < txt_start || end_rva <= begin_rva || static_cast<uint64_t>(end_rva) > txt_end64)
            continue;
        PdbReader::FuncInfo fn{};
        fn.offset = begin_rva - txt_start;
        fn.code_size = end_rva - begin_rva;
        char name_buf[48];
        snprintf(name_buf, sizeof(name_buf), "sub_%08X", begin_rva);
        fn.name = name_buf;
        functions.push_back(move(fn));
    }
    sort(functions.begin(), functions.end(), [](const PdbReader::FuncInfo& a, const PdbReader::FuncInfo& b) {
        if (a.offset != b.offset)
            return a.offset < b.offset;
        return a.code_size > b.code_size;
    });
    functions.erase(
        unique(functions.begin(), functions.end(),
               [](const PdbReader::FuncInfo& a, const PdbReader::FuncInfo& b) { return a.offset == b.offset; }),
        functions.end());
    return functions;
}

// Merge contiguous handler-free UNW_FLAG_CHAININFO .pdata fragments (e.g. MSVC /O2 shrink-wrapped routines)
// back into their parent function so they are obfuscated instead of skipped as chained fall-throughs.
static size_t merge_handlerless_chained_pdata(PeFile* pe, vector<PdbReader::FuncInfo>& functions) {
    if (pe->is_x86() || functions.empty())
        return 0u;
    auto* txt = pe->section(".text");
    auto* opt = &pe->nt()->OptionalHeader;
    if (!txt || opt->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION)
        return 0u;
    const uint32_t pdata_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
    const uint32_t pdata_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
    const size_t img_size = pe->buffer()->size();
    if (!pdata_rva || !pdata_sz || static_cast<uint64_t>(pdata_rva) + pdata_sz > img_size)
        return 0u;
    const uint8_t* raw = pe->buffer()->data();
    const uint32_t txt_start = txt->VirtualAddress;

    struct PdataNode {
        uint32_t begin_rva = 0u;
        uint32_t end_rva = 0u;
        uint8_t flags = 0u;
        uint32_t chain_begin = 0u;
        uint32_t chain_root = 0u;
    };

    const uint32_t n = pdata_sz / 12u;
    vector<PdataNode> nodes;
    nodes.reserve(n);
    unordered_map<uint32_t, size_t> begin_to_idx;
    for (uint32_t i = 0; i < n; ++i) {
        const auto* e = reinterpret_cast<const uint32_t*>(raw + pdata_rva + static_cast<size_t>(i) * 12u);
        const uint32_t b = e[0];
        const uint32_t en = e[1];
        const uint32_t uw = e[2] & ~1u;
        if (b == 0u || en <= b)
            continue;
        PdataNode nd{};
        nd.begin_rva = b;
        nd.end_rva = en;
        if (uw != 0u && static_cast<uint64_t>(uw) + 4u <= img_size) {
            nd.flags = raw[uw] >> 3;
            if ((nd.flags & UNW_FLAG_CHAININFO) != 0u) {
                const uint8_t cnt = raw[uw + 2u];
                const uint32_t ch_off = uw + 4u + (static_cast<uint32_t>((cnt + 1u) & ~1u) * 2u);
                if (static_cast<uint64_t>(ch_off) + 12u <= img_size)
                    memcpy(&nd.chain_begin, raw + ch_off, 4u);
            }
        } else {
            nd.flags = UNW_FLAG_CHAININFO;
        }
        nodes.push_back(nd);
    }
    sort(nodes.begin(), nodes.end(), [](const PdataNode& a, const PdataNode& b) { return a.begin_rva < b.begin_rva; });
    for (size_t i = 0; i < nodes.size(); ++i)
        begin_to_idx[nodes[i].begin_rva] = i;

    // Resolve transitive UNW_FLAG_CHAININFO chains back to their terminal handler-free root so multi-level
    // shrink-wrapped functions (e.g. A <- B <- C) are never partially merged.
    unordered_map<uint32_t, size_t> chain_ref_cnt;
    unordered_set<uint32_t> bad_chain_targets;
    for (size_t i = 0; i < nodes.size(); ++i) {
        if ((nodes[i].flags & UNW_FLAG_CHAININFO) == 0u)
            continue;
        uint32_t cur_tgt = nodes[i].chain_begin;
        uint32_t resolved_root = 0u;
        bool ok = (nodes[i].flags == UNW_FLAG_CHAININFO && cur_tgt != 0u);
        for (int depth = 0; ok && depth < 32; ++depth) {
            auto pit = begin_to_idx.find(cur_tgt);
            if (pit == begin_to_idx.end()) {
                ok = false;
                break;
            }
            const auto& parent = nodes[pit->second];
            if (parent.flags == 0u) {
                resolved_root = parent.begin_rva;
                break;
            }
            if (parent.flags != UNW_FLAG_CHAININFO || parent.chain_begin == 0u ||
                parent.chain_begin == parent.begin_rva) {
                ok = false;
                break;
            }
            cur_tgt = parent.chain_begin;
        }
        if (ok && resolved_root != 0u) {
            nodes[i].chain_root = resolved_root;
            ++chain_ref_cnt[resolved_root];
        } else {
            if (nodes[i].chain_begin != 0u)
                bad_chain_targets.insert(nodes[i].chain_begin);
            bad_chain_targets.insert(nodes[i].begin_rva);
        }
    }

    unordered_map<uint32_t, size_t> fn_off_to_idx;
    fn_off_to_idx.reserve(functions.size());
    for (size_t i = 0; i < functions.size(); ++i)
        fn_off_to_idx[functions[i].offset] = i;

    vector<bool> drop(functions.size(), false);
    size_t merged_groups = 0u;
    for (size_t i = 0; i < nodes.size(); ++i) {
        const auto& root = nodes[i];
        if (root.flags != 0u || root.begin_rva < txt_start || bad_chain_targets.count(root.begin_rva) != 0u)
            continue;
        auto ref_it = chain_ref_cnt.find(root.begin_rva);
        if (ref_it == chain_ref_cnt.end() || ref_it->second == 0u)
            continue;
        auto fn_it = fn_off_to_idx.find(root.begin_rva - txt_start);
        if (fn_it == fn_off_to_idx.end() || drop[fn_it->second])
            continue;

        uint32_t cur_end = root.end_rva;
        size_t chained_seen = 0u;
        vector<size_t> drop_list;
        bool ok = true;
        for (size_t j = i + 1u; j < nodes.size() && nodes[j].begin_rva == cur_end; ++j) {
            const auto& child = nodes[j];
            if (child.flags != UNW_FLAG_CHAININFO || child.chain_root != root.begin_rva ||
                bad_chain_targets.count(child.begin_rva) != 0u) {
                ok = false;
                break;
            }
            if (child.begin_rva < txt_start) {
                ok = false;
                break;
            }
            auto cit = fn_off_to_idx.find(child.begin_rva - txt_start);
            if (cit != fn_off_to_idx.end())
                drop_list.push_back(cit->second);
            cur_end = child.end_rva;
            ++chained_seen;
            if (chained_seen == ref_it->second)
                break;
        }
        if (!ok || chained_seen != ref_it->second || cur_end <= root.end_rva)
            continue;
        functions[fn_it->second].code_size = cur_end - root.begin_rva;
        for (size_t di : drop_list) {
            if (di != fn_it->second)
                drop[di] = true;
        }
        ++merged_groups;
    }
    if (merged_groups == 0u)
        return 0u;
    vector<PdbReader::FuncInfo> out;
    out.reserve(functions.size());
    for (size_t i = 0; i < functions.size(); ++i) {
        if (!drop[i])
            out.push_back(move(functions[i]));
    }
    functions.swap(out);
    return merged_groups;
}

static size_t discover_pdbless_leaf_functions(PeFile* pe, vector<PdbReader::FuncInfo>& functions) {
    auto* opt = &pe->nt()->OptionalHeader;
    if (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE || functions.empty())
        return 0u;
    auto* txt = pe->section(".text");
    if (!txt)
        return 0u;
    const uint32_t txt_start = txt->VirtualAddress;
    const uint64_t txt_span = min(txt->Misc.VirtualSize, txt->SizeOfRawData);
    const size_t img_size = pe->buffer()->size();
    if (txt_start >= img_size || txt_span == 0u)
        return 0u;
    const uint32_t txt_end = (uint32_t)min<uint64_t>(img_size, (uint64_t)txt_start + txt_span);
    const uint8_t* raw = pe->buffer()->data();

    auto in_existing = [&](uint32_t off) -> bool {
        auto it = upper_bound(functions.begin(), functions.end(), off,
                              [](uint32_t v, const PdbReader::FuncInfo& f) { return v < f.offset; });
        if (it == functions.begin())
            return false;
        --it;
        return off >= it->offset && off < (it->offset + it->code_size);
    };

    ZydisDecoder dec{};
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
        return 0u;
    ZydisDecodedInstruction ins{};
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};

    const uint32_t txt_len = txt_end - txt_start;
    auto follow_e9_thunk = [&](uint32_t off) -> uint32_t {
        uint32_t cur_off = off;
        for (int hop = 0; hop < 2; ++hop) {
            if (cur_off + 5u > txt_len || raw[txt_start + cur_off] != 0xE9u)
                break;
            int32_t rel = 0;
            memcpy(&rel, raw + txt_start + cur_off + 1u, sizeof(rel));
            const int64_t next_off = static_cast<int64_t>(cur_off) + 5 + rel;
            if (next_off < 0 || next_off >= static_cast<int64_t>(txt_len))
                break;
            cur_off = static_cast<uint32_t>(next_off);
        }
        return cur_off;
    };

    vector<uint32_t> cand_offs;
    for (const auto& fn : functions) {
        if (fn.offset >= txt_len || fn.code_size == 0u)
            continue;
        uint32_t cur = fn.offset;
        const uint32_t end = min<uint32_t>(txt_len, fn.offset + fn.code_size);
        while (cur < end) {
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, raw + txt_start + cur, end - cur, &ins, ops)))
                break;
            if ((ins.mnemonic == ZYDIS_MNEMONIC_CALL || ins.mnemonic == ZYDIS_MNEMONIC_JMP) && ins.operand_count >= 1 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[0].imm.is_relative) {
                const int64_t tgt_off = (int64_t)cur + ins.length + ops[0].imm.value.s;
                if (tgt_off >= 0 && tgt_off < (int64_t)txt_len) {
                    const uint32_t to = follow_e9_thunk((uint32_t)tgt_off);
                    if (!in_existing(to)) {
                        const uint8_t prev = (to > 0u) ? raw[txt_start + to - 1u] : 0xCCu;
                        if (((txt_start + to) & 0xFu) == 0u || prev == 0xCCu || prev == 0x90u || prev == 0xC3u)
                            cand_offs.push_back(to);
                    }
                }
            }
            cur += ins.length;
        }
    }
    if (cand_offs.empty())
        return 0u;
    sort(cand_offs.begin(), cand_offs.end());
    cand_offs.erase(unique(cand_offs.begin(), cand_offs.end()), cand_offs.end());

    vector<PdbReader::FuncInfo> discovered;
    for (size_t ci = 0; ci < cand_offs.size(); ++ci) {
        const uint32_t start = cand_offs[ci];
        if (in_existing(start))
            continue;
        uint32_t limit = min<uint32_t>(txt_len, start + 1024u);
        auto nit = upper_bound(functions.begin(), functions.end(), start,
                               [](uint32_t v, const PdbReader::FuncInfo& f) { return v < f.offset; });
        if (nit != functions.end() && nit->offset < limit)
            limit = nit->offset;
        if (ci + 1u < cand_offs.size() && cand_offs[ci + 1u] < limit)
            limit = cand_offs[ci + 1u];
        if (limit <= start + 3u)
            continue;

        uint32_t cur = start;
        uint32_t max_br = start;
        bool ok = false;
        while (cur < limit) {
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, raw + txt_start + cur, limit - cur, &ins, ops)))
                break;
            // Enforce Windows x64 ABI leaf invariant: no calls, no stack frame pushes/pops, no indirect jumps
            if (ins.mnemonic == ZYDIS_MNEMONIC_CALL || ins.mnemonic == ZYDIS_MNEMONIC_PUSH ||
                ins.mnemonic == ZYDIS_MNEMONIC_POP || ins.mnemonic == ZYDIS_MNEMONIC_INT3)
                break;
            const bool is_rip_tail_jmp =
                (ins.mnemonic == ZYDIS_MNEMONIC_JMP && ins.operand_count >= 1 &&
                 ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base == ZYDIS_REGISTER_RIP &&
                 ops[0].mem.index == ZYDIS_REGISTER_NONE);
            if (ins.mnemonic == ZYDIS_MNEMONIC_JMP && ins.operand_count >= 1 &&
                ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE && !is_rip_tail_jmp)
                break;
            if ((ins.mnemonic == ZYDIS_MNEMONIC_JMP || ins.meta.category == ZYDIS_CATEGORY_COND_BR) &&
                ins.operand_count >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[0].imm.is_relative) {
                const int64_t bt = (int64_t)cur + ins.length + ops[0].imm.value.s;
                if (bt < (int64_t)start || bt >= (int64_t)limit)
                    break;
                if ((uint32_t)bt > max_br)
                    max_br = (uint32_t)bt;
            }
            cur += ins.length;
            if (ins.mnemonic == ZYDIS_MNEMONIC_RET || ins.mnemonic == ZYDIS_MNEMONIC_UD2 ||
                ins.mnemonic == ZYDIS_MNEMONIC_JMP) {
                if (cur > max_br) {
                    ok = true;
                    break;
                }
            }
        }
        const uint32_t sz = cur - start;
        if (ok && sz >= 4u && sz <= 1024u) {
            PdbReader::FuncInfo fn{};
            fn.offset = start;
            fn.code_size = sz;
            char name_buf[48];
            snprintf(name_buf, sizeof(name_buf), "leaf_%08X", txt_start + start);
            fn.name = name_buf;
            discovered.push_back(move(fn));
        }
    }
    if (discovered.empty())
        return 0u;
    const size_t added = discovered.size();
    functions.insert(functions.end(), make_move_iterator(discovered.begin()), make_move_iterator(discovered.end()));
    sort(functions.begin(), functions.end(), [](const PdbReader::FuncInfo& a, const PdbReader::FuncInfo& b) {
        if (a.offset != b.offset)
            return a.offset < b.offset;
        return a.code_size > b.code_size;
    });
    return added;
}

static vector<PdbReader::FuncInfo> enumerate_x86_pdbless(PeFile* pe) {
    vector<PdbReader::FuncInfo> functions;
    auto* txt = pe->section(".text");
    if (!txt)
        return functions;
    const size_t img_size = pe->buffer()->size();
    const uint32_t txt_start = txt->VirtualAddress;
    const uint64_t txt_span = min(txt->Misc.VirtualSize, txt->SizeOfRawData);
    if (txt_start >= img_size || txt_span == 0u)
        return functions;
    const uint32_t txt_len = (uint32_t)min<uint64_t>(img_size - txt_start, txt_span);
    const uint8_t* raw = pe->buffer()->data();
    const uint8_t* code = raw + txt_start;

    set<uint32_t> strong_starts;
    set<uint32_t> starts;
    auto add_seed = [&](uint32_t rva, bool strong) {
        if (rva >= txt_start && rva < txt_start + txt_len) {
            const uint32_t off = rva - txt_start;
            starts.insert(off);
            if (strong)
                strong_starts.insert(off);
        }
    };

    add_seed(pe->entry_rva(), true);
    const auto exp_dir = pe->data_dir(IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (exp_dir.VirtualAddress && exp_dir.Size >= sizeof(IMAGE_EXPORT_DIRECTORY) &&
        (uint64_t)exp_dir.VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) <= img_size) {
        const auto* ed = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(raw + exp_dir.VirtualAddress);
        const uint64_t fn_arr = (uint64_t)ed->AddressOfFunctions;
        if (fn_arr && fn_arr + (uint64_t)ed->NumberOfFunctions * 4u <= img_size) {
            const auto* fns = reinterpret_cast<const uint32_t*>(raw + fn_arr);
            for (uint32_t i = 0; i < ed->NumberOfFunctions; ++i) {
                if (fns[i] < exp_dir.VirtualAddress || fns[i] >= exp_dir.VirtualAddress + exp_dir.Size)
                    add_seed(fns[i], true);
            }
        }
    }

    auto is_pad_boundary = [&](uint32_t off) -> bool {
        if (off == 0u)
            return true;
        const uint8_t prev = code[off - 1u];
        if (prev == 0xCCu || prev == 0x90u)
            return true;
        if (off >= 3u && code[off - 3u] == 0x0Fu && code[off - 2u] == 0x1Fu && code[off - 1u] == 0x00u)
            return true;
        if (off >= 4u && code[off - 4u] == 0x0Fu && code[off - 3u] == 0x1Fu && code[off - 2u] == 0x40u &&
            code[off - 1u] == 0x00u)
            return true;
        if (off >= 5u && code[off - 5u] == 0x0Fu && code[off - 4u] == 0x1Fu && code[off - 3u] == 0x44u &&
            code[off - 2u] == 0x00u && code[off - 1u] == 0x00u)
            return true;
        return false;
    };

    // MSVC/Clang/Rust x86 prologue scan including FPO (push ebx/esi/edi, sub esp, SEH).
    for (uint32_t off = 0; off + 5u <= txt_len; ++off) {
        const uint8_t prev = (off > 0u) ? code[off - 1u] : 0xCCu;
        const bool aligned = ((txt_start + off) & 0xFu) == 0u;
        const bool pad_bnd = is_pad_boundary(off);
        const bool boundary = aligned || pad_bnd || prev == 0xC3u;
        if (!boundary)
            continue;
        if (code[off] == 0x55u && code[off + 1u] == 0x8Bu && code[off + 2u] == 0xECu) {
            starts.insert(off);
            if (pad_bnd || off == 0u)
                strong_starts.insert(off);
        } else if (code[off] == 0x8Bu && code[off + 1u] == 0xFFu && code[off + 2u] == 0x55u &&
                   code[off + 3u] == 0x8Bu && code[off + 4u] == 0xECu) {
            starts.insert(off);
            if (pad_bnd || off == 0u)
                strong_starts.insert(off);
        } else if (pad_bnd || (aligned && prev == 0xC3u)) {
            if (code[off] == 0x83u && code[off + 1u] == 0xECu && code[off + 2u] > 0u && code[off + 2u] <= 0x7Fu &&
                (code[off + 2u] & 3u) == 0u) {
                starts.insert(off);
                if (pad_bnd)
                    strong_starts.insert(off);
            } else if (off + 6u <= txt_len && code[off] == 0x81u && code[off + 1u] == 0xECu) {
                uint32_t imm = 0u;
                memcpy(&imm, code + off + 2u, 4u);
                if (imm > 0u && imm < 0x100000u && (imm & 3u) == 0u) {
                    starts.insert(off);
                    if (pad_bnd)
                        strong_starts.insert(off);
                }
            } else if (off + 7u <= txt_len && code[off] == 0x6Au && code[off + 2u] == 0x68u) {
                starts.insert(off);
                if (pad_bnd)
                    strong_starts.insert(off);
            } else if (code[off] == 0x53u || code[off] == 0x56u || code[off] == 0x57u) {
                starts.insert(off);
                if (pad_bnd)
                    strong_starts.insert(off);
            }
        }
    }

    ZydisDecoder dec{};
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32)))
        return functions;
    ZydisDecodedInstruction ins{};
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT]{};

    unordered_map<uint32_t, uint32_t> decoded_ends;
    unordered_set<uint32_t> visited(starts.begin(), starts.end());
    vector<uint32_t> worklist(starts.begin(), starts.end());
    size_t wi = 0;
    while (wi < worklist.size() && starts.size() < 32768u) {
        const uint32_t start = worklist[wi++];
        uint32_t cur = start;
        uint32_t max_br = start;
        bool clean_end = false;
        bool prev_was_call = false;
        vector<uint32_t> local_calls;
        vector<uint32_t> local_tail_jmps;
        const uint32_t limit = min<uint32_t>(txt_len, start + 16384u);
        auto push_tail_jmps = [&]() {
            for (uint32_t to : local_tail_jmps) {
                const bool known_prolog =
                    (to + 3u <= txt_len && code[to] == 0x55u && code[to + 1u] == 0x8Bu && code[to + 2u] == 0xECu) ||
                    (to + 5u <= txt_len && code[to] == 0x8Bu && code[to + 1u] == 0xFFu && code[to + 2u] == 0x55u &&
                     code[to + 3u] == 0x8Bu && code[to + 4u] == 0xECu) ||
                    (to + 7u <= txt_len && code[to] == 0x6Au && code[to + 2u] == 0x68u);
                if (is_pad_boundary(to) || known_prolog) {
                    strong_starts.insert(to);
                    if (visited.insert(to).second) {
                        starts.insert(to);
                        worklist.push_back(to);
                    }
                }
            }
        };
        while (cur < limit) {
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, code + cur, limit - cur, &ins, ops)))
                break;
            if (ins.mnemonic == ZYDIS_MNEMONIC_INT3) {
                if (prev_was_call && cur > start + 4u && strong_starts.count(start) != 0u) {
                    for (uint32_t to : local_calls) {
                        strong_starts.insert(to);
                        if (visited.insert(to).second) {
                            starts.insert(to);
                            worklist.push_back(to);
                        }
                    }
                    push_tail_jmps();
                }
                break;
            }
            prev_was_call = (ins.mnemonic == ZYDIS_MNEMONIC_CALL);
            if (ins.mnemonic == ZYDIS_MNEMONIC_CALL && ins.operand_count >= 1 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[0].imm.is_relative && ops[0].imm.value.s != 0) {
                const int64_t tgt = (int64_t)cur + ins.length + ops[0].imm.value.s;
                if (tgt >= 0 && tgt < (int64_t)txt_len)
                    local_calls.push_back((uint32_t)tgt);
            } else if ((ins.mnemonic == ZYDIS_MNEMONIC_JMP || ins.meta.category == ZYDIS_CATEGORY_COND_BR) &&
                       ins.operand_count >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                       ops[0].imm.is_relative) {
                const int64_t bt = (int64_t)cur + ins.length + ops[0].imm.value.s;
                if (bt >= (int64_t)start && bt < (int64_t)limit) {
                    if ((uint32_t)bt > max_br)
                        max_br = (uint32_t)bt;
                } else if (ins.mnemonic == ZYDIS_MNEMONIC_JMP && bt >= 0 && bt < (int64_t)txt_len) {
                    local_tail_jmps.push_back((uint32_t)bt);
                }
            }
            cur += ins.length;
            if (ins.mnemonic == ZYDIS_MNEMONIC_RET || ins.mnemonic == ZYDIS_MNEMONIC_UD2 ||
                ins.mnemonic == ZYDIS_MNEMONIC_JMP) {
                if (cur > max_br) {
                    clean_end = true;
                    break;
                }
            }
        }
        if (clean_end && cur > start + 4u) {
            decoded_ends[start] = cur;
            for (uint32_t to : local_calls) {
                strong_starts.insert(to);
                if (visited.insert(to).second) {
                    starts.insert(to);
                    worklist.push_back(to);
                }
            }
            if (strong_starts.count(start) != 0u)
                push_tail_jmps();
        }
    }

    // Filter using only confirmed starts (strong starts that decode cleanly) so stray interior hits never drop a
    // valid enclosing function.
    vector<uint32_t> confirmed;
    confirmed.reserve(decoded_ends.size());
    for (uint32_t start : starts) {
        if (decoded_ends.count(start) != 0u)
            confirmed.push_back(start);
    }
    sort(confirmed.begin(), confirmed.end());

    uint32_t prev_end = 0u;
    for (size_t i = 0; i < confirmed.size(); ++i) {
        const uint32_t start = confirmed[i];
        if (start < prev_end)
            continue;
        uint32_t end = decoded_ends[start];
        if (end <= start + 4u)
            continue;
        bool split_by_strong = false;
        for (size_t j = i + 1u; j < confirmed.size() && confirmed[j] < end; ++j) {
            if (strong_starts.count(confirmed[j]) != 0u) {
                split_by_strong = true;
                break;
            }
        }
        if (split_by_strong)
            continue;
        PdbReader::FuncInfo fn{};
        fn.offset = start;
        fn.code_size = end - start;
        char name_buf[48];
        snprintf(name_buf, sizeof(name_buf), "sub_%08X", txt_start + start);
        fn.name = name_buf;
        functions.push_back(move(fn));
        prev_end = end;
    }
    return functions;
}

PdbReader::PdbReader(PeFile* pe) : pe_(pe) {}

bool PdbReader::used_pdb() const {
    return used_pdb_;
}

const string& PdbReader::source_label() const {
    return source_label_;
}

vector<PdbReader::FuncInfo> PdbReader::enumerate_functions() {
    used_pdb_ = false;
    source_label_ = "none";
    auto pdata_fns = enumerate_from_pdata(pe_);
    string pdb_path = find_pdb_path(pe_);
    if (pdb_path.empty()) {
        if (!pdata_fns.empty()) {
            merge_handlerless_chained_pdata(pe_, pdata_fns);
            discover_pdbless_leaf_functions(pe_, pdata_fns);
            source_label_ = ".pdata fallback";
            return pdata_fns;
        }
        if (pe_->is_x86()) {
            auto x86_fns = enumerate_x86_pdbless(pe_);
            if (!x86_fns.empty()) {
                source_label_ = "x86 prologue fallback";
                return x86_fns;
            }
        }
        throw runtime_error("Couldn't find PDB file and no .pdata functions available.");
    }

    // pdata_fns is sorted ascending by offset and deduplicated.

#ifdef _WIN32
    const wstring pdb_wpath = ent8_utf8_to_wide(pdb_path);
    HANDLE hFile = CreateFileW(pdb_wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
        throw runtime_error("Failed to open PDB: " + pdb_path);

    DWORD file_size = GetFileSize(hFile, nullptr);
    if (file_size == INVALID_FILE_SIZE || file_size == 0) {
        CloseHandle(hFile);
        throw runtime_error("Invalid PDB file size: " + pdb_path);
    }

    HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hMap) {
        CloseHandle(hFile);
        throw runtime_error("Failed to create file mapping for PDB");
    }

    const void* mapped_data = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
    if (!mapped_data) {
        CloseHandle(hMap);
        CloseHandle(hFile);
        throw runtime_error("Failed to map PDB file");
    }
#else
    vector<uint8_t> pdb_bytes;
    {
        ifstream fin(ent8_path_from_utf8(pdb_path), ios::binary | ios::ate);
        if (!fin)
            throw runtime_error("Failed to open PDB: " + pdb_path);
        const auto sz = fin.tellg();
        if (sz <= 0)
            throw runtime_error("Invalid PDB file size: " + pdb_path);
        pdb_bytes.resize(static_cast<size_t>(sz));
        fin.seekg(0);
        if (!fin.read(reinterpret_cast<char*>(pdb_bytes.data()), sz))
            throw runtime_error("Failed to read PDB: " + pdb_path);
    }
    const void* mapped_data = pdb_bytes.data();
#endif

    vector<FuncInfo> functions;

    try {
        const PDB::RawFile rawPdbFile(mapped_data);
        const PDB::DBIStream dbiStream = PDB::CreateDBIStream(rawPdbFile);
        const PDB::ImageSectionStream imageSectionStream = dbiStream.CreateImageSectionStream(rawPdbFile);
        const PDB::ModuleInfoStream moduleInfoStream = dbiStream.CreateModuleInfoStream(rawPdbFile);
        const PDB::CoalescedMSFStream symbolRecordStream = dbiStream.CreateSymbolRecordStream(rawPdbFile);

        // Resolve the 1-based section index of .text so symbols belonging to
        // other sections are never treated as .text offsets.
        uint16_t text_section_index = 1u;
        {
            const auto* base = pe_->buffer()->data();
            const size_t img_sz = pe_->buffer()->size();
            auto* fh = pe_->file_hdr();
            auto* sh = pe_->first_section();
            const size_t sh_off = static_cast<size_t>(reinterpret_cast<const uint8_t*>(sh) - base);
            const size_t avail_secs = (sh_off <= img_sz) ? (img_sz - sh_off) / sizeof(IMAGE_SECTION_HEADER) : 0u;
            const size_t n_secs = min<size_t>(fh->NumberOfSections, avail_secs);
            for (size_t s = 0; s < n_secs; ++s) {
                if (strncmp(reinterpret_cast<const char*>(sh[s].Name), ".text", 5) == 0 &&
                    (sh[s].Name[5] == '\0' || sh[s].Name[5] == '$')) {
                    text_section_index = static_cast<uint16_t>(s + 1u);
                    break;
                }
            }
        }

        functions.reserve(max<size_t>(pdata_fns.size(), 4096u));

        {
            const PDB::ArrayView<PDB::ModuleInfoStream::Module> modules = moduleInfoStream.GetModules();

            for (const PDB::ModuleInfoStream::Module& module : modules) {
                if (!module.HasSymbolStream())
                    continue;

                const PDB::ModuleSymbolStream moduleSymbolStream = module.CreateSymbolStream(rawPdbFile);

                moduleSymbolStream.ForEachSymbol([&](const PDB::CodeView::DBI::Record* record) {
                    if (!record)
                        return;
                    const char* name = nullptr;
                    uint16_t segment = 0u;
                    uint32_t offset = 0u;
                    uint32_t size = 0u;

                    auto kind = record->header.kind;
                    if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_LPROC32) {
                        name = record->data.S_LPROC32.name;
                        segment = record->data.S_LPROC32.section;
                        offset = record->data.S_LPROC32.offset;
                        size = record->data.S_LPROC32.codeSize;
                    } else if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_GPROC32) {
                        name = record->data.S_GPROC32.name;
                        segment = record->data.S_GPROC32.section;
                        offset = record->data.S_GPROC32.offset;
                        size = record->data.S_GPROC32.codeSize;
                    } else if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_LPROC32_ID) {
                        name = record->data.S_LPROC32_ID.name;
                        segment = record->data.S_LPROC32_ID.section;
                        offset = record->data.S_LPROC32_ID.offset;
                        size = record->data.S_LPROC32_ID.codeSize;
                    } else if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_GPROC32_ID) {
                        name = record->data.S_GPROC32_ID.name;
                        segment = record->data.S_GPROC32_ID.section;
                        offset = record->data.S_GPROC32_ID.offset;
                        size = record->data.S_GPROC32_ID.codeSize;
                    }

                    if (!name || !name[0] || segment != text_section_index || size == 0u)
                        return;

                    FuncInfo fn{};
                    fn.offset = offset;
                    fn.name = name;
                    fn.code_size = size;
                    functions.push_back(move(fn));
                });
            }
        }

        // Deduplicate module symbols cleanly by offset before merging public/pdata entries.
        stable_sort(functions.begin(), functions.end(),
                    [](const FuncInfo& a, const FuncInfo& b) { return a.offset < b.offset; });
        functions.erase(unique(functions.begin(), functions.end(),
                               [](const FuncInfo& a, const FuncInfo& b) { return a.offset == b.offset; }),
                        functions.end());

        const size_t mod_count = functions.size();

        if (dbiStream.HasValidPublicSymbolStream(rawPdbFile) == PDB::ErrorCode::Success) {
            const PDB::PublicSymbolStream publicStream = dbiStream.CreatePublicSymbolStream(rawPdbFile);
            const PDB::ArrayView<PDB::HashRecord> hashRecords = publicStream.GetRecords();

            for (const PDB::HashRecord& hashRecord : hashRecords) {
                const PDB::CodeView::DBI::Record* record = publicStream.GetRecord(symbolRecordStream, hashRecord);
                if (!record)
                    continue;

                if (record->header.kind != PDB::CodeView::DBI::SymbolRecordKind::S_PUB32)
                    continue;

                if ((PDB_AS_UNDERLYING(record->data.S_PUB32.flags) &
                     PDB_AS_UNDERLYING(PDB::CodeView::DBI::PublicSymbolFlags::Function)) == 0u)
                    continue;

                if (record->data.S_PUB32.section != text_section_index)
                    continue;
                const uint32_t offset = record->data.S_PUB32.offset;
                auto mit = lower_bound(functions.begin(), functions.begin() + static_cast<ptrdiff_t>(mod_count), offset,
                                       [](const FuncInfo& f, uint32_t off) { return f.offset < off; });
                if (mit != functions.begin() + static_cast<ptrdiff_t>(mod_count) && mit->offset == offset)
                    continue;

                FuncInfo fn{};
                fn.offset = offset;
                fn.name = record->data.S_PUB32.name;
                auto pit = lower_bound(pdata_fns.begin(), pdata_fns.end(), offset,
                                       [](const FuncInfo& f, uint32_t off) { return f.offset < off; });
                fn.code_size = (pit != pdata_fns.end() && pit->offset == offset) ? pit->code_size : 0u;
                functions.push_back(move(fn));
            }
        }

        if (functions.size() > mod_count) {
            auto pub_beg = functions.begin() + static_cast<ptrdiff_t>(mod_count);
            stable_sort(pub_beg, functions.end(),
                        [](const FuncInfo& a, const FuncInfo& b) { return a.offset < b.offset; });
            functions.erase(unique(pub_beg, functions.end(),
                                   [](const FuncInfo& a, const FuncInfo& b) { return a.offset == b.offset; }),
                            functions.end());
            inplace_merge(functions.begin(), functions.begin() + static_cast<ptrdiff_t>(mod_count), functions.end(),
                          [](const FuncInfo& a, const FuncInfo& b) { return a.offset < b.offset; });
        }

        // Merge any private .pdata functions not covered by existing PDB symbol ranges
        if (!pdata_fns.empty()) {
            vector<FuncInfo> extra_pdata;
            extra_pdata.reserve(pdata_fns.size());
            for (const auto& pf : pdata_fns) {
                auto it = upper_bound(functions.begin(), functions.end(), pf.offset,
                                      [](uint32_t off, const FuncInfo& f) { return off < f.offset; });
                if (it != functions.begin()) {
                    const auto& prev = *(it - 1);
                    if (prev.offset == pf.offset)
                        continue;
                    if (prev.code_size > 0 &&
                        static_cast<uint64_t>(pf.offset) <
                            static_cast<uint64_t>(prev.offset) + static_cast<uint64_t>(prev.code_size))
                        continue;
                }
                extra_pdata.push_back(pf);
            }
            if (!extra_pdata.empty()) {
                const size_t base_cnt = functions.size();
                functions.insert(functions.end(), make_move_iterator(extra_pdata.begin()),
                                 make_move_iterator(extra_pdata.end()));
                inplace_merge(functions.begin(), functions.begin() + static_cast<ptrdiff_t>(base_cnt), functions.end(),
                              [](const FuncInfo& a, const FuncInfo& b) { return a.offset < b.offset; });
            }
        }

        auto* txt = pe_->section(".text");
        const size_t img_sz = pe_->buffer()->size();
        const uint32_t txt_limit =
            (txt && txt->VirtualAddress < img_sz)
                ? static_cast<uint32_t>(
                      min<uint64_t>(max(txt->Misc.VirtualSize, txt->SizeOfRawData), img_sz - txt->VirtualAddress))
                : 0u;
        const uint8_t* txt_ptr = (txt && txt_limit > 0) ? (pe_->buffer()->data() + txt->VirtualAddress) : nullptr;
        for (size_t i = 0; i < functions.size(); ++i) {
            if (functions[i].offset >= txt_limit) {
                functions[i].code_size = 0;
                continue;
            }
            if (functions[i].code_size == 0) {
                const uint32_t max_end =
                    (i + 1 < functions.size()) ? min(txt_limit, functions[i + 1].offset) : txt_limit;
                if (max_end > functions[i].offset) {
                    uint32_t sz = min<uint32_t>(max_end - functions[i].offset, 65536u);
                    if (txt_ptr && static_cast<uint64_t>(functions[i].offset) + sz <= txt_limit) {
                        while (sz > 5 && (txt_ptr[functions[i].offset + sz - 1] == 0xCC ||
                                          txt_ptr[functions[i].offset + sz - 1] == 0x90))
                            --sz;
                    }
                    functions[i].code_size = sz;
                }
            } else if (i + 1 < functions.size() &&
                       static_cast<uint64_t>(functions[i].offset) + functions[i].code_size > functions[i + 1].offset) {
                functions[i].code_size = functions[i + 1].offset - functions[i].offset;
            } else if (static_cast<uint64_t>(functions[i].offset) + functions[i].code_size > txt_limit) {
                functions[i].code_size = txt_limit - functions[i].offset;
            }
        }
    } catch (...) {
#ifdef _WIN32
        UnmapViewOfFile(mapped_data);
        CloseHandle(hMap);
        CloseHandle(hFile);
#endif
        throw;
    }

#ifdef _WIN32
    UnmapViewOfFile(mapped_data);
    CloseHandle(hMap);
    CloseHandle(hFile);
#endif
    if (!pe_->is_x86() && !functions.empty()) {
        merge_handlerless_chained_pdata(pe_, functions);
        discover_pdbless_leaf_functions(pe_, functions);
    }
    used_pdb_ = true;
    source_label_ = "PDB";
    return functions;
}
