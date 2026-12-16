#include "pdb_parser.hpp"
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
using namespace std;

struct codeviewInfo_t {
    ULONG CvSignature;
    GUID  Signature;
    ULONG Age;
    char  PdbFileName[ANYSIZE_ARRAY];
};

static string find_pdb_path(PeFile* pe) {
    const auto& dbg_dir = pe->nt()->OptionalHeader
                              .DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
    const uint32_t debug_directory = dbg_dir.VirtualAddress;
    const uint32_t debug_size      = dbg_dir.Size;
    const size_t   img_size        = pe->buffer()->size();
    const size_t   raw_size        = pe->raw_buffer()->size();
    if (debug_directory && debug_size >= sizeof(IMAGE_DEBUG_DIRECTORY) &&
        debug_directory + debug_size <= img_size) {
        const size_t count = debug_size / sizeof(IMAGE_DEBUG_DIRECTORY);
        const auto* dirs = reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(
            pe->buffer()->data() + debug_directory);
        for (size_t i = 0; i < count; ++i) {
            if (dirs[i].Type != IMAGE_DEBUG_TYPE_CODEVIEW)
                continue;
            if (dirs[i].PointerToRawData == 0 ||
                dirs[i].SizeOfData <= offsetof(codeviewInfo_t, PdbFileName) ||
                static_cast<size_t>(dirs[i].PointerToRawData) + dirs[i].SizeOfData > raw_size)
                continue;
            const auto* cv = reinterpret_cast<const codeviewInfo_t*>(
                pe->raw_buffer()->data() + dirs[i].PointerToRawData);
            if (filesystem::exists(cv->PdbFileName))
                return cv->PdbFileName;
        }
    }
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
    const uint32_t pdata_sz  = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
    const size_t   img_size  = pe->buffer()->size();
    if (!pdata_rva || !pdata_sz || pdata_rva + pdata_sz > img_size)
        return functions;

    const uint32_t txt_start = txt->VirtualAddress;
    const uint32_t txt_end   = txt->VirtualAddress + max(txt->Misc.VirtualSize, txt->SizeOfRawData);
    const uint32_t n = pdata_sz / 12u;
    unordered_set<uint32_t> seen_offsets;
    for (uint32_t i = 0; i < n; ++i) {
        const auto* e = reinterpret_cast<const uint32_t*>(pe->buffer()->data() + pdata_rva + i * 12u);
        const uint32_t begin_rva = e[0];
        const uint32_t end_rva   = e[1];
        if (begin_rva < txt_start || end_rva <= begin_rva || end_rva > txt_end)
            continue;
        const uint32_t off = begin_rva - txt_start;
        if (!seen_offsets.insert(off).second)
            continue;
        PdbReader::FuncInfo fn{};
        fn.offset    = off;
        fn.code_size = end_rva - begin_rva;
        char name_buf[48];
        snprintf(name_buf, sizeof(name_buf), "sub_%08X", begin_rva);
        fn.name = name_buf;
        functions.push_back(move(fn));
    }
    sort(functions.begin(), functions.end(),
         [](const PdbReader::FuncInfo& a, const PdbReader::FuncInfo& b) {
             return a.offset < b.offset;
         });
    return functions;
}

PdbReader::PdbReader(PeFile* pe) : pe_(pe) {}

vector<PdbReader::FuncInfo> PdbReader::enumerate_functions() {
    auto pdata_fns = enumerate_from_pdata(pe_);
    string pdb_path = find_pdb_path(pe_);
    if (pdb_path.empty()) {
        if (!pdata_fns.empty()) {
            // printf("  [ent8] No PDB found — recovered %zu functions from PE .pdata\n", pdata_fns.size());
            return pdata_fns;
        }
        throw runtime_error("Couldn't find PDB file and no .pdata functions available.");
    }

    unordered_map<uint32_t, uint32_t> pdata_sizes;
    pdata_sizes.reserve(pdata_fns.size());
    for (const auto& pf : pdata_fns)
        pdata_sizes[pf.offset] = pf.code_size;

    HANDLE hFile = CreateFileA(pdb_path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, 0, nullptr);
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
        const PDB::ImageSectionStream imageSectionStream =
            dbiStream.CreateImageSectionStream(rawPdbFile);
        const PDB::ModuleInfoStream moduleInfoStream =
            dbiStream.CreateModuleInfoStream(rawPdbFile);
        const PDB::CoalescedMSFStream symbolRecordStream =
            dbiStream.CreateSymbolRecordStream(rawPdbFile);

        // Resolve the 1-based section index of .text so symbols belonging to
        // other sections are never treated as .text offsets.
        uint16_t text_section_index = 1u;
        {
            auto* nt = pe_->nt();
            auto* sh = IMAGE_FIRST_SECTION(nt);
            for (uint16_t s = 0; s < nt->FileHeader.NumberOfSections; ++s) {
                if (strncmp(reinterpret_cast<const char*>(sh[s].Name), ".text", 5) == 0 &&
                    (sh[s].Name[5] == '\0' || sh[s].Name[5] == '$')) {
                    text_section_index = static_cast<uint16_t>(s + 1u);
                    break;
                }
            }
        }

        unordered_set<uint32_t> seen_offsets;

        {
            const PDB::ArrayView<PDB::ModuleInfoStream::Module> modules =
                moduleInfoStream.GetModules();

            for (const PDB::ModuleInfoStream::Module& module : modules) {
                if (!module.HasSymbolStream())
                    continue;

                const PDB::ModuleSymbolStream moduleSymbolStream =
                    module.CreateSymbolStream(rawPdbFile);

                moduleSymbolStream.ForEachSymbol(
                    [&](const PDB::CodeView::DBI::Record* record) {
                        const char* name = nullptr;
                        uint16_t segment = 0u;
                        uint32_t offset = 0u;
                        uint32_t size = 0u;

                        auto kind = record->header.kind;
                        if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_LPROC32) {
                            name    = record->data.S_LPROC32.name;
                            segment = record->data.S_LPROC32.section;
                            offset  = record->data.S_LPROC32.offset;
                            size    = record->data.S_LPROC32.codeSize;
                        } else if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_GPROC32) {
                            name    = record->data.S_GPROC32.name;
                            segment = record->data.S_GPROC32.section;
                            offset  = record->data.S_GPROC32.offset;
                            size    = record->data.S_GPROC32.codeSize;
                        } else if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_LPROC32_ID) {
                            name    = record->data.S_LPROC32_ID.name;
                            segment = record->data.S_LPROC32_ID.section;
                            offset  = record->data.S_LPROC32_ID.offset;
                            size    = record->data.S_LPROC32_ID.codeSize;
                        } else if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_GPROC32_ID) {
                            name    = record->data.S_GPROC32_ID.name;
                            segment = record->data.S_GPROC32_ID.section;
                            offset  = record->data.S_GPROC32_ID.offset;
                            size    = record->data.S_GPROC32_ID.codeSize;
                        }

                        if (!name || segment != text_section_index || size == 0u)
                            return;

                        if (seen_offsets.count(offset))
                            return;
                        seen_offsets.emplace(offset);

                        FuncInfo fn{};
                        fn.offset    = offset;
                        fn.name      = name;
                        fn.code_size = size;
                        functions.push_back(fn);
                    });
            }
        }

        if (dbiStream.HasValidPublicSymbolStream(rawPdbFile) == PDB::ErrorCode::Success) {
            const PDB::PublicSymbolStream publicStream =
                dbiStream.CreatePublicSymbolStream(rawPdbFile);
            const PDB::ArrayView<PDB::HashRecord> hashRecords = publicStream.GetRecords();

            for (const PDB::HashRecord& hashRecord : hashRecords) {
                const PDB::CodeView::DBI::Record* record =
                    publicStream.GetRecord(symbolRecordStream, hashRecord);

                if (record->header.kind != PDB::CodeView::DBI::SymbolRecordKind::S_PUB32)
                    continue;

                if ((PDB_AS_UNDERLYING(record->data.S_PUB32.flags) &
                     PDB_AS_UNDERLYING(PDB::CodeView::DBI::PublicSymbolFlags::Function)) == 0u)
                    continue;

                if (record->data.S_PUB32.section != text_section_index)
                    continue;
                uint32_t offset = record->data.S_PUB32.offset;
                if (seen_offsets.count(offset))
                    continue;
                seen_offsets.emplace(offset);

                FuncInfo fn{};
                fn.offset    = offset;
                fn.name      = record->data.S_PUB32.name;
                auto pit     = pdata_sizes.find(offset);
                fn.code_size = (pit != pdata_sizes.end()) ? pit->second : 0u;
                functions.push_back(fn);
            }
        }

        // Merge any private .pdata functions not covered by existing PDB symbol ranges
        if (!pdata_fns.empty()) {
            sort(functions.begin(), functions.end(),
                 [](const FuncInfo& a, const FuncInfo& b) {
                     return a.offset < b.offset;
                 });
            for (const auto& pf : pdata_fns) {
                if (seen_offsets.count(pf.offset))
                    continue;
                // Check if pf.offset already falls inside a known-size PDB function
                auto it = upper_bound(functions.begin(), functions.end(), pf.offset,
                                      [](uint32_t off, const FuncInfo& f) { return off < f.offset; });
                if (it != functions.begin()) {
                    const auto& prev = *(it - 1);
                    if (prev.code_size > 0 && pf.offset < prev.offset + prev.code_size)
                        continue;
                }
                seen_offsets.emplace(pf.offset);
                functions.push_back(pf);
            }
        }

        sort(functions.begin(), functions.end(),
                  [](const FuncInfo& a, const FuncInfo& b) {
                      return a.offset < b.offset;
                  });

        auto* txt = pe_->section(".text");
        const uint32_t txt_limit = txt ? max(txt->Misc.VirtualSize, txt->SizeOfRawData) : 0u;
        const uint8_t* txt_ptr   = txt ? (pe_->buffer()->data() + txt->VirtualAddress) : nullptr;
        for (size_t i = 0; i < functions.size(); ++i) {
            if (functions[i].code_size == 0) {
                uint32_t max_end = (i + 1 < functions.size())
                                 ? functions[i + 1].offset
                                 : min(txt_limit, functions[i].offset + 256u);
                if (max_end > functions[i].offset) {
                    uint32_t sz = min<uint32_t>(max_end - functions[i].offset, 256u);
                    if (txt_ptr && functions[i].offset + sz <= txt_limit) {
                        while (sz > 5 && txt_ptr[functions[i].offset + sz - 1] == 0xCC)
                            --sz;
                    }
                    functions[i].code_size = sz;
                }
            } else if (i + 1 < functions.size() &&
                       functions[i].offset + functions[i].code_size > functions[i + 1].offset) {
                functions[i].code_size = functions[i + 1].offset - functions[i].offset;
            }
        }
    }
    catch (...) {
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
