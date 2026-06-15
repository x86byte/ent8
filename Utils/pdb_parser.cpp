#include <Windows.h>
#define _NO_CVCONST_H 
#include <dbghelp.h>
#include "pdb_parser.hpp"
#include <filesystem>
#include <algorithm>
#include <stdexcept>
#pragma comment(lib, "dbghelp.lib")
pdbparser::pdbparser(PeFile* pe) {
    if (!SymInitialize(GetCurrentProcess(), nullptr, false))
        throw std::runtime_error("SymInitialize failed!");
    std::string binary_path = pe->path();
    auto debug_directory = pe->nt()->OptionalHeader
                              .DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG]
                              .VirtualAddress;
    std::string pdb_path;
    if (!debug_directory) {
        std::filesystem::path ppdb = binary_path;
        ppdb.replace_extension(".pdb");
        pdb_path = ppdb.string();
        if (!std::filesystem::exists(pdb_path))
            throw std::runtime_error(
                "No linked pdb file. Tried: " + pdb_path);
    }
    for (auto* cur = reinterpret_cast<IMAGE_DEBUG_DIRECTORY*>(
                         pe->buffer()->data() + debug_directory);
         cur->SizeOfData; ++cur)
    {
        if (cur->Type != IMAGE_DEBUG_TYPE_CODEVIEW)
            continue;
        auto* cv = reinterpret_cast<codeviewInfo_t*>(
                       pe->raw_buffer()->data() + cur->PointerToRawData);
        pdb_path = cv->PdbFileName;
        if (!std::filesystem::exists(pdb_path)) {
            std::filesystem::path ppdb = binary_path;
            ppdb.replace_extension(".pdb");
            pdb_path = ppdb.string();
            if (!std::filesystem::exists(pdb_path))
                throw std::runtime_error(
                    "Couldn't find linked pdb file. Tried: " + pdb_path);
        }
        this->module_base = reinterpret_cast<uint8_t*>(
            SymLoadModuleEx(GetCurrentProcess(), 0,
                            pdb_path.c_str(), 0,
                            0x10000000,
                            static_cast<uint32_t>(std::filesystem::file_size(pdb_path)),
                            0, 0));
        if (!this->module_base)
            throw std::runtime_error("SymLoadModuleEx failed!");
        return;
    }
    throw std::runtime_error("unexpected error during pdbparser setup");
}
pdbparser::~pdbparser() {
    SymCleanup(GetCurrentProcess());
}
std::vector<pdbparser::sym_func> pdbparser::parse_functions() {
    struct callb_str {
        DWORD64                base;
        std::vector<sym_func>* collector;
    };
    std::vector<sym_func> functions;
    callb_str cb;
    cb.base      = reinterpret_cast<DWORD64>(this->module_base);
    cb.collector = &functions;
    static int iterator = 0;
    const auto collect_callback =
        [](PSYMBOL_INFO psym, ULONG , PVOID user) -> BOOL {
        if (psym->Tag != SymTagFunction) return TRUE;
        callb_str* cb2 = reinterpret_cast<callb_str*>(user);
        sym_func fn{};
        if (!SymGetTypeInfo(GetCurrentProcess(), cb2->base,
                            psym->Index, TI_GET_OFFSET, &fn.offset))
            SymGetTypeInfo(GetCurrentProcess(), cb2->base,
                           psym->Index, TI_GET_ADDRESSOFFSET, &fn.offset);
        auto it = std::find_if(cb2->collector->begin(), cb2->collector->end(),
                               [&](const sym_func& f){ return f.offset == fn.offset; });
        if (it == cb2->collector->end()) {
            fn.id   = iterator++;
            fn.name = psym->Name;
            fn.size = psym->Size;
            cb2->collector->push_back(fn);
        }
        return TRUE;
    };
    if (!SymEnumSymbols(GetCurrentProcess(),
                        reinterpret_cast<DWORD64>(this->module_base),
                        nullptr,
                        (PSYM_ENUMERATESYMBOLS_CALLBACK)collect_callback,
                        &cb))
        throw std::runtime_error("couldn't enum symbols");
    return functions;
}
