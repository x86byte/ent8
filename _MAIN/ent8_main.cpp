#include "../PE/pe_parser.hpp"
#include "../Utils/pdb_parser.hpp"
#include "../Core/ent8_engine.hpp"
#include <fstream>
#include <vector>
#include <filesystem>
#include <cstdio>
#include <cstdlib>
#include <cstdarg>
#include <chrono>
#include <stdexcept>
#include "../Utils/ent8_Macros.hpp"
using namespace std;
namespace fs = filesystem;
FILE* g_logfile = nullptr;
static void log_open(const char* target_path) {
    fs::create_directory("LOGS");
    auto now = chrono::system_clock::now();
    auto time_t = chrono::system_clock::to_time_t(now);
    struct tm tm_buf;
    localtime_s(&tm_buf, &time_t);
    char filename[256];
    fs::path p(target_path);
    snprintf(filename, sizeof(filename), "LOGS/%s_%04d%02d%02d_%02d%02d%02d.log",
             p.stem().string().c_str(),
             tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
             tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);
    g_logfile = fopen(filename, "w");
    if (g_logfile) {
        println(MSG_INFO "Log file: %s", filename);
    }
}
static void log_close() {
    if (g_logfile) {
        fclose(g_logfile);
        g_logfile = nullptr;
    }
}
static void log_printf(const char* fmt, ...) {
    va_list args1, args2;
    va_start(args1, fmt);
    va_copy(args2, args1);
    vprintf(fmt, args1);
    if (g_logfile) {
        vfprintf(g_logfile, fmt, args2);
        fflush(g_logfile);
    }
    va_end(args1);
    va_end(args2);
}
static const char* pe_type_str(PeType t) {
    switch (t) {
        case PeType::EXE: return "EXE";
        case PeType::DLL: return "DLL";
        case PeType::SYS: return "SYS";
        default:          return "UNKNOWN";
    }
}
int main(int argc, char* argv[]) {
    println("=================================================================");
    println("  ent8 - Bin2Bin Windows Software Protection v1.0.0");
    println("");
    println("  Copyright (c) 2026 x86byte");
    println("  License: GNU AGPLv3");
    println("=================================================================\n");
    if (argc < 2) {
        println("Usage: ent8.exe <target.exe|target.dll|target.sys>");
        println("       A matching .pdb must exist alongside the target.\n");
        return 0;
    }
    string binary_path = argv[argc - 1];
    println(MSG_INFO "Target : %s", binary_path.c_str());
    const auto t0 = chrono::high_resolution_clock::now();
    try {
        srand((unsigned)time(nullptr));
        log_open(binary_path.c_str());
        PeFile pe(binary_path);
        println(MSG_INFO "Type   : %s  (EP RVA = 0x%08X)",
               pe_type_str(pe.type()), pe.entry_rva());
        PdbReader pdb(&pe);
        auto functions = pdb.enumerate_functions();
        println(MSG_INFO "PDB    : %d function(s) found\n",
               (int)functions.size());
        uint32_t n_fns     = (uint32_t)functions.size();
        uint32_t rsdata_sz = PE_RSDATA_OVERHEAD + n_fns * PE_RSDATA_ENTRY_SIZE;
        uint32_t rs = PE_RSDATA_INIT;
        while (rs < rsdata_sz) rs <<= 1;
        rsdata_sz = rs;
        println(MSG_INFO ".rsdata size: %u KB  (%u functions × 12 bytes for .pdata)\n",
               rsdata_sz / 1024, n_fns);
        pe.compact_section(
                ".ndata", PE_NDATA_SIZE,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_CNT_INITIALIZED_DATA);
        if (pe.section(".ndata") == nullptr)
            throw runtime_error("Failed to create .ndata section");
        pe.adjacent_section(
                ".rsdata", rsdata_sz,
                IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE,
                pe.section(".ndata"));
        if (pe.section(".rsdata") == nullptr)
            throw runtime_error("Failed to create .rsdata section");
        pe.append_section(
                ".textx", PE_TEXTX_SIZE,
                IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE);
        if (pe.section(".textx") == nullptr)
            throw runtime_error("Failed to create .textx section");
        auto* sec_keys = pe.section(".ndata");
        auto* sec_stub = pe.section(".rsdata");
        auto* sec_code = pe.section(".textx");
        if (sec_keys == nullptr || sec_stub == nullptr || sec_code == nullptr)
            throw runtime_error("One or more required sections are missing");

        if (functions.empty())
            throw runtime_error("No functions available to protect (PDB missing and no .pdata entries)");
        println(MSG_INFO "Sections created:");
        println("    .ndata  RVA=0x%08X  size=%uKB      (compact, key store)",
                sec_keys->VirtualAddress, (unsigned)(PE_NDATA_SIZE / 1024u));
        println("    .rsdata RVA=0x%08X  size=%uKB  (stub + .pdata for %u fns)",
                sec_stub->VirtualAddress, rsdata_sz / 1024, n_fns);
        println("    .textx  RVA=0x%08X  size=64MB      (append, code body)\n",
                sec_code->VirtualAddress);
        obfuscator obf(&pe);
        obf.register_function_table(functions);
        obf.run(sec_code, sec_keys, sec_stub, true);
        auto ext      = filesystem::path(binary_path).extension().string();
        auto stem     = filesystem::path(binary_path).replace_extension().string();
        auto out_path = stem + ".ent8" + ext;
        dbg_log(MSG_DBG "saving output PE to '%s' (obfuscated_size=%u bytes)...\n",
                out_path.c_str(), obf.get_added_size());
        fflush(stdout);
        pe.save(out_path, sec_code, obf.get_added_size());
        dbg_log(MSG_DBG "pe.save() complete.\n"); fflush(stdout);
        {
            ifstream fin(out_path, ios::binary | ios::ate);
            if (!fin.is_open())
                throw runtime_error("Saved output file could not be opened: " + out_path);
            auto fsz = (size_t)fin.tellg();
            if (fsz == 0)
                throw runtime_error("Saved output file is empty: " + out_path);
            fin.seekg(0);
            vector<uint8_t> fbuf(fsz);
            fin.read((char*)fbuf.data(), (streamsize)fsz);
            fin.close();
            if ((size_t)fin.gcount() != fsz)
                throw runtime_error("Saved output file was only partially read: " + out_path);
            auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(fbuf.data());
            if (dos->e_magic == IMAGE_DOS_SIGNATURE && fsz > (size_t)dos->e_lfanew + 4) {
                    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(fbuf.data() + dos->e_lfanew);
                    if (nt->Signature == IMAGE_NT_SIGNATURE) {
                        nt->OptionalHeader.CheckSum = 0;
                        uint64_t acc  = 0;
                        size_t   nw   = fsz / 2;
                        auto*    words = reinterpret_cast<uint16_t*>(fbuf.data());
                        for (size_t i = 0; i < nw; ++i) {
                            acc += words[i];
                            if (acc >> 32)
                                acc = (acc & 0xFFFFFFFF) + 1;
                        }
                        if (fsz & 1) {
                            acc += fbuf[fsz - 1];
                            if (acc >> 32)
                                acc = (acc & 0xFFFFFFFF) + 1;
                        }
                        uint32_t lo  = (uint32_t)(acc & 0xFFFF);
                        uint32_t hi  = (uint32_t)(acc >> 16);
                        uint32_t s16 = lo + hi;
                        s16 = (s16 & 0xFFFF) + (s16 >> 16);
                        uint32_t ck  = s16 + (uint32_t)fsz;
                        nt->OptionalHeader.CheckSum = ck;
                        size_t ck_off = (size_t)dos->e_lfanew
                                      + offsetof(IMAGE_NT_HEADERS64, OptionalHeader)
                                      + offsetof(IMAGE_OPTIONAL_HEADER64, CheckSum);
                        ofstream fout(out_path, ios::binary | ios::in);
                        fout.seekp((streamoff)ck_off);
                        fout.write((char*)&ck, sizeof(ck));
                        fout.close();
                        dbg_log(MSG_DBG "CheckSum patched in file: 0x%08X  (file_size=%zu)\n",
                                ck, fsz);
                    }
                }
        }
        println(MSG_SUCCESS "Output : %s", out_path.c_str());
    }
    catch (const runtime_error& e) {
        println(MSG_ERROR "Error  : %s", e.what());
    }
    const auto t1  = chrono::high_resolution_clock::now();
    const double s = chrono::duration<double>(t1 - t0).count();
    println("\nFinished in %.3f seconds", s);
    log_close();
    return 0;
}
