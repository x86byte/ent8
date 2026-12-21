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

#include "ent8/Support/pdb_parser.hpp"
#include <Windows.h>
#include <filesystem>
#include <algorithm>
#include <stdexcept>
#include <vector>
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
    if (!pe->pdb_hint().empty() && filesystem::exists(pe->pdb_hint()))
        return pe->pdb_hint();
    filesystem::path ppdb = pe->path();
    ppdb.replace_extension(".pdb");
    if (filesystem::exists(ppdb.string()))
        return ppdb.string();
    return "";
}

static vector<PdbReader::FuncInfo> enumerate_from_pdata(PeFile* pe) {
    vector<PdbReader::FuncInfo> functions;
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

    vector<uint32_t> cand_offs;
    const uint32_t txt_len = txt_end - txt_start;
    for (const auto& fn : functions) {
        if (fn.offset >= txt_len || fn.code_size == 0u)
            continue;
        uint32_t cur = fn.offset;
        const uint32_t end = min<uint32_t>(txt_len, fn.offset + fn.code_size);
        while (cur < end) {
            if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, raw + txt_start + cur, end - cur, &ins, ops)))
                break;
            if (ins.mnemonic == ZYDIS_MNEMONIC_CALL && ins.operand_count >= 1 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[0].imm.is_relative) {
                const int64_t tgt_off = (int64_t)cur + ins.length + ops[0].imm.value.s;
                if (tgt_off >= 0 && tgt_off < (int64_t)txt_len) {
                    const uint32_t to = (uint32_t)tgt_off;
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
            if (ins.mnemonic == ZYDIS_MNEMONIC_JMP && ins.operand_count >= 1 &&
                ops[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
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
                if (cur >= max_br) {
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

PdbReader::PdbReader(PeFile* pe) : pe_(pe) {}

vector<PdbReader::FuncInfo> PdbReader::enumerate_functions() {
    auto pdata_fns = enumerate_from_pdata(pe_);
    string pdb_path = find_pdb_path(pe_);
    if (pdb_path.empty()) {
        if (!pdata_fns.empty()) {
            discover_pdbless_leaf_functions(pe_, pdata_fns);
            return pdata_fns;
        }
        throw runtime_error("Couldn't find PDB file and no .pdata functions available.");
    }

    // pdata_fns is sorted ascending by offset and deduplicated.

    HANDLE hFile = CreateFileA(pdb_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
        throw runtime_error("Failed to open PDB: " + pdb_path);

    DWORD file_size = GetFileSize(hFile, nullptr);
    if (file_size == INVALID_FILE_SIZE || file_size == 0) {
        CloseHandle(hFile);
        throw runtime_error("Invalid PDB file size: " + pdb_path);
    }

    HANDLE hMap = CreateFileMappingA(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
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
            auto* nt = pe_->nt();
            auto* sh = IMAGE_FIRST_SECTION(nt);
            const size_t sh_off = static_cast<size_t>(reinterpret_cast<const uint8_t*>(sh) - base);
            const size_t avail_secs = (sh_off <= img_sz) ? (img_sz - sh_off) / sizeof(IMAGE_SECTION_HEADER) : 0u;
            const size_t n_secs = min<size_t>(nt->FileHeader.NumberOfSections, avail_secs);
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
                const uint32_t cap_end =
                    static_cast<uint32_t>(min<uint64_t>(txt_limit, static_cast<uint64_t>(functions[i].offset) + 256u));
                uint32_t max_end = (i + 1 < functions.size()) ? min(txt_limit, functions[i + 1].offset) : cap_end;
                if (max_end > functions[i].offset) {
                    uint32_t sz = min<uint32_t>(max_end - functions[i].offset, 256u);
                    if (txt_ptr && static_cast<uint64_t>(functions[i].offset) + sz <= txt_limit) {
                        while (sz > 5 && txt_ptr[functions[i].offset + sz - 1] == 0xCC)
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
        UnmapViewOfFile(mapped_data);
        CloseHandle(hMap);
        CloseHandle(hFile);
        throw;
    }

    UnmapViewOfFile(mapped_data);
    CloseHandle(hMap);
    CloseHandle(hFile);
    return functions;
}
