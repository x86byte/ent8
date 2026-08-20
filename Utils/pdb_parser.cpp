#include "pdb_parser.hpp"
#include <Windows.h>
#include <filesystem>
#include <algorithm>
#include <stdexcept>
#include <vector>
#include <unordered_set>
#include <cstring>
#include "../third_party/raw_pdb/src/PDB.h"
#include "../third_party/raw_pdb/src/PDB_RawFile.h"
#include "../third_party/raw_pdb/src/PDB_DBIStream.h"
#include "../third_party/raw_pdb/src/PDB_ImageSectionStream.h"
#include "../third_party/raw_pdb/src/PDB_ModuleInfoStream.h"
#include "../third_party/raw_pdb/src/PDB_ModuleSymbolStream.h"
#include "../third_party/raw_pdb/src/PDB_PublicSymbolStream.h"
#include "../third_party/raw_pdb/src/PDB_CoalescedMSFStream.h"
#include "../third_party/raw_pdb/src/PDB_DBITypes.h"

struct codeviewInfo_t {
    ULONG CvSignature;
    GUID  Signature;
    ULONG Age;
    char  PdbFileName[ANYSIZE_ARRAY];
};

static std::string find_pdb_path(PeFile* pe) {
    auto debug_directory = pe->nt()->OptionalHeader
                              .DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG]
                              .VirtualAddress;
    if (debug_directory) {
        for (auto* cur = reinterpret_cast<IMAGE_DEBUG_DIRECTORY*>(
                             pe->raw_buffer()->data() + debug_directory);
             cur->SizeOfData; ++cur)
        {
            if (cur->Type != IMAGE_DEBUG_TYPE_CODEVIEW)
                continue;
            auto* cv = reinterpret_cast<codeviewInfo_t*>(
                           pe->raw_buffer()->data() + cur->PointerToRawData);
            if (std::filesystem::exists(cv->PdbFileName))
                return cv->PdbFileName;
        }
    }
    std::filesystem::path ppdb = pe->path();
    ppdb.replace_extension(".pdb");
    if (std::filesystem::exists(ppdb.string()))
        return ppdb.string();
    throw std::runtime_error("Couldn't find PDB file. Tried: " + ppdb.string());
}

PdbReader::PdbReader(PeFile* pe) : pe_(pe) {}

std::vector<PdbReader::FuncInfo> PdbReader::enumerate_functions() {
    std::string pdb_path = find_pdb_path(pe_);

    HANDLE hFile = CreateFileA(pdb_path.c_str(), GENERIC_READ, FILE_SHARE_READ,
                               nullptr, OPEN_EXISTING, 0, nullptr);
    if (hFile == INVALID_HANDLE_VALUE)
        throw std::runtime_error("Failed to open PDB: " + pdb_path);

    DWORD file_size = GetFileSize(hFile, nullptr);
    if (file_size == INVALID_FILE_SIZE || file_size == 0) {
        CloseHandle(hFile);
        throw std::runtime_error("Invalid PDB file size: " + pdb_path);
    }

    HANDLE hMap = CreateFileMappingA(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!hMap) {
        CloseHandle(hFile);
        throw std::runtime_error("Failed to create file mapping for PDB");
    }

    const void* mapped_data = MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
    if (!mapped_data) {
        CloseHandle(hMap);
        CloseHandle(hFile);
        throw std::runtime_error("Failed to map PDB file");
    }

    std::vector<FuncInfo> functions;

    try {
        const PDB::RawFile rawPdbFile(mapped_data);
        const PDB::DBIStream dbiStream = PDB::CreateDBIStream(rawPdbFile);
        const PDB::ImageSectionStream imageSectionStream =
            dbiStream.CreateImageSectionStream(rawPdbFile);
        const PDB::ModuleInfoStream moduleInfoStream =
            dbiStream.CreateModuleInfoStream(rawPdbFile);
        const PDB::CoalescedMSFStream symbolRecordStream =
            dbiStream.CreateSymbolRecordStream(rawPdbFile);

        std::unordered_set<uint32_t> seen_offsets;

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
                        uint32_t offset = 0u;
                        uint32_t size = 0u;

                        auto kind = record->header.kind;
                        if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_LPROC32) {
                            name   = record->data.S_LPROC32.name;
                            offset = record->data.S_LPROC32.offset;
                            size   = record->data.S_LPROC32.codeSize;
                        } else if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_GPROC32) {
                            name   = record->data.S_GPROC32.name;
                            offset = record->data.S_GPROC32.offset;
                            size   = record->data.S_GPROC32.codeSize;
                        } else if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_LPROC32_ID) {
                            name   = record->data.S_LPROC32_ID.name;
                            offset = record->data.S_LPROC32_ID.offset;
                            size   = record->data.S_LPROC32_ID.codeSize;
                        } else if (kind == PDB::CodeView::DBI::SymbolRecordKind::S_GPROC32_ID) {
                            name   = record->data.S_GPROC32_ID.name;
                            offset = record->data.S_GPROC32_ID.offset;
                            size   = record->data.S_GPROC32_ID.codeSize;
                        }

                        if (!name || offset == 0u)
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

                uint32_t offset = record->data.S_PUB32.offset;
                if (offset == 0u)
                    continue;
                if (seen_offsets.count(offset))
                    continue;
                seen_offsets.emplace(offset);

                FuncInfo fn{};
                fn.offset    = offset;
                fn.name      = record->data.S_PUB32.name;
                fn.code_size = 0u;
                functions.push_back(fn);
            }
        }

        std::sort(functions.begin(), functions.end(),
                  [](const FuncInfo& a, const FuncInfo& b) {
                      return a.offset < b.offset;
                  });

        for (size_t i = 0; i + 1 < functions.size(); ++i) {
            if (functions[i].code_size == 0 && functions[i + 1].offset > functions[i].offset)
                functions[i].code_size = functions[i + 1].offset - functions[i].offset;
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
