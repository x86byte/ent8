#include "../PE/pe_parser.hpp"
#include "../Utils/pdb_parser.hpp"
#include "../Core/ent8_engine.hpp"
#include "../Core/obfuscation_profile.hpp"
#include "../PE/ent8_pe.hpp"
#include <fstream>
#include <vector>
#include <filesystem>
#include <cstdio>
#include <cstdlib>
#include <cstdarg>
#include <chrono>
#include <stdexcept>
namespace fs = std::filesystem;
FILE* g_logfile = nullptr;
static void log_open(const char* target_path) {
    fs::create_directory("LOGS");
    auto now = std::chrono::system_clock::now();
    auto time_t = std::chrono::system_clock::to_time_t(now);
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
        printf("[*] Log file: %s\n", filename);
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
    printf("=================================================================\n");
    printf("  ent8  --  semantic-driven PE x64 obfuscator\n");
    printf("=================================================================\n\n");
    unsigned seed_override = 0;
    bool legacy = false;
    for (int i = 1; i < argc - 1; i++) {
        if (strcmp(argv[i], "--legacy") == 0) {
            legacy = true;
        } else {
            seed_override = (unsigned)strtoul(argv[i], nullptr, 10);
        }
    }
    if (argc < 2) {
        printf("Usage: ent8.exe [--legacy] [<seed>] <target.exe|target.dll|target.sys>\n");
        printf("       A matching .pdb must exist alongside the target.\n\n");
        return 0;
    }
    std::string binary_path = argv[argc - 1];
    printf("[*] Target : %s\n", binary_path.c_str());
    if (seed_override) printf("[*] Seed   : %u (override)\n", seed_override);
    const auto t0 = std::chrono::high_resolution_clock::now();
    try {
        if (seed_override) srand(seed_override);
        else srand((unsigned)time(nullptr));
        log_open(binary_path.c_str());
        if (legacy) {
            printf("[*] Legacy pipeline: Ent8Obfuscator\n\n");
            auto pe_img = ent8::PeImage::from_file(binary_path);
            ent8::ObfPeWriter writer(*pe_img);
            const uint32_t code_size = 64'000'000;
            auto* sec = writer.add_section(
                ".textx", code_size,
                IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE);
            ent8::Ent8Obfuscator obf(writer, *pe_img);
            ent8::ObfFuncConfig cfg;
            obf.load_functions(cfg);
            obf.run(sec, true);
            auto ext  = std::filesystem::path(binary_path).extension().string();
            auto stem = std::filesystem::path(binary_path).replace_extension().string();
            auto out  = stem + ".obf" + ext;
            writer.save(out, sec, obf.added_size());
            printf("[+] Output : %s\n", out.c_str());
        } else {
        PeFile pe(binary_path);
        printf("[*] Type   : %s  (EP RVA = 0x%08X)\n",
               pe_type_str(pe.type()), pe.entry_rva());
        pdbparser pdb(&pe);
        auto functions = pdb.parse_functions();
        printf("[*] PDB    : %d function(s) found\n\n",
               (int)functions.size());
        uint32_t n_fns     = (uint32_t)functions.size();
        uint32_t rsdata_sz = 48 + n_fns * 12 + 4096;
        uint32_t rs = 65536;
        while (rs < rsdata_sz) rs <<= 1;
        rsdata_sz = rs;
        printf("[*] .rsdata size: %u KB  (%u functions × 12 bytes for .pdata)\n\n",
               rsdata_sz / 1024, n_fns);
        pe.compact_section(
                ".ndata", 4096,
                IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_INITIALIZED_DATA);
        pe.adjacent_section(
                ".rsdata", rsdata_sz,
                IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE,
                pe.section(".ndata"));
        pe.append_section(
                ".textx", 64'000'000,
                IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE);
        auto* sec_keys = pe.section(".ndata");
        auto* sec_stub = pe.section(".rsdata");
        auto* sec_code = pe.section(".textx");
        printf("[*] Sections created:\n");
        printf("    .ndata  RVA=0x%08X  size=4KB       (compact, key store)\n",
               sec_keys->VirtualAddress);
        printf("    .rsdata RVA=0x%08X  size=%uKB  (stub + .pdata for %u fns)\n",
               sec_stub->VirtualAddress, rsdata_sz / 1024, n_fns);
        printf("    .textx  RVA=0x%08X  size=64MB      (append, code body)\n\n",
               sec_code->VirtualAddress);
        obfuscator obf(&pe);
        obf.register_function_table(functions);
        obf.run(sec_code, sec_keys, sec_stub, true);
        auto ext      = std::filesystem::path(binary_path).extension().string();
        auto stem     = std::filesystem::path(binary_path).replace_extension().string();
        auto out_path = stem + ".obf" + ext;
        dbg_log("[dbg] saving output PE to '%s' (obfuscated_size=%u bytes)...\n",
               out_path.c_str(), obf.get_added_size());
        fflush(stdout);
        pe.save(out_path, sec_code, obf.get_added_size());
        dbg_log("[dbg] pe.save() complete.\n"); fflush(stdout);
        {
            std::ifstream fin(out_path, std::ios::binary | std::ios::ate);
            if (fin.is_open()) {
                auto fsz = (size_t)fin.tellg();
                fin.seekg(0);
                std::vector<uint8_t> fbuf(fsz);
                fin.read((char*)fbuf.data(), (std::streamsize)fsz);
                fin.close();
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
                            if (acc >> 32) acc = (acc & 0xFFFFFFFF) + 1;
                        }
                        if (fsz & 1) {
                            acc += fbuf[fsz - 1];
                            if (acc >> 32) acc = (acc & 0xFFFFFFFF) + 1;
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
                        std::ofstream fout(out_path, std::ios::binary | std::ios::in);
                        fout.seekp((std::streamoff)ck_off);
                        fout.write((char*)&ck, sizeof(ck));
                        fout.close();
                        dbg_log("[dbg] CheckSum patched in file: 0x%08X  (file_size=%zu)\n",
                               ck, fsz);
                    }
                }
            }
        }
        printf("[+] Output : %s\n", out_path.c_str());
        }
    }
    catch (const std::runtime_error& e) {
        printf("[!] Error  : %s\n", e.what());
    }
    const auto t1  = std::chrono::high_resolution_clock::now();
    const double s = std::chrono::duration<double>(t1 - t0).count();
    printf("\nFinished in %.3f seconds\n", s);
    log_close();
    return 0;
}
