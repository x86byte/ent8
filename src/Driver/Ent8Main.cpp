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

#include "ent8/BinaryFormat/PEParser.hpp"
#include "ent8/Support/PDBParser.hpp"
#include "ent8/Core/Ent8Engine.hpp"
#include <algorithm>
#include <fstream>
#include <vector>
#include <filesystem>
#include <cstdio>
#include <cstdlib>
#include <cstdarg>
#include <chrono>
#include <stdexcept>
#ifdef _WIN32
#include <Windows.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#include <fcntl.h>
#include <unistd.h>
#endif
#include "ent8/Support/Ent8Macros.hpp"

using namespace std;
namespace fs = filesystem;

static constexpr const char* kEnt8Version = "1.0.0";

extern FILE* g_logfile;

static void prune_old_logs(const fs::path& dir, size_t keep_count) {
    error_code ec;
    vector<pair<fs::file_time_type, fs::path>> logs;
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
        if (ec || !entry.is_regular_file(ec))
            continue;
        if (entry.path().extension() != ".log")
            continue;
        const auto mtime = entry.last_write_time(ec);
        if (!ec)
            logs.emplace_back(mtime, entry.path());
    }
    if (logs.size() <= keep_count)
        return;
    sort(logs.begin(), logs.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
    for (size_t i = keep_count; i < logs.size(); ++i) {
        ec.clear();
        fs::remove(logs[i].second, ec);
    }
}

static void log_open(const fs::path& target_path) {
    error_code ec;
    fs::create_directory("LOGS", ec);
    if (ec)
        return;
    prune_old_logs("LOGS", 20u);
    auto now = chrono::system_clock::now();
    auto tt = chrono::system_clock::to_time_t(now);
    struct tm tm_buf{};
#ifdef _WIN32
    localtime_s(&tm_buf, &tt);
    wstring stem = target_path.stem().wstring();
    if (stem.empty())
        stem = L"target";
    wchar_t filename[512]{};
    swprintf_s(filename, sizeof(filename) / sizeof(filename[0]), L"LOGS/%.180ls_%04d%02d%02d_%02d%02d%02d.log",
               stem.c_str(), tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday, tm_buf.tm_hour, tm_buf.tm_min,
               tm_buf.tm_sec);
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, filename, L"w") == 0 && fp) {
        g_logfile = fp;
        const string log_utf8 = ent8_wide_to_utf8(filename);
        println(MSG_INFO "Log file: %s", log_utf8.c_str());
    }
#else
    localtime_r(&tt, &tm_buf);
    string stem = target_path.stem().string();
    if (stem.empty())
        stem = "target";
    char filename[512]{};
    snprintf(filename, sizeof(filename), "LOGS/%.180s_%04d%02d%02d_%02d%02d%02d.log", stem.c_str(),
             tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday, tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);
    FILE* fp = fopen(filename, "w");
    if (fp) {
        g_logfile = fp;
        println(MSG_INFO "Log file: %s", filename);
    }
#endif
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

static void print_usage() {
#ifdef _WIN32
    println("Usage: ent8.exe [options] <target.exe|target.dll|target.sys>");
#else
    println("Usage: ent8 [options] <target.exe|target.dll|target.sys>");
#endif
    println("Options:");
#ifdef ENT8_UNIFIED_GUI
    println("  --gui [path]              Launch the graphical interface");
#endif
    println("  -o, --output <path>       Write protected PE to <path>");
    println("  --profile <mode>          Protection profile: light, balanced, max (default: balanced)");
    // Temporarily disabled: --no-pack has an open issue to fix later.
    // println("  --no-pack                 Disable LZ4/ARX code packing and on-disk .text encryption");
    println("  --include-fn <substr>     Include only functions matching substring (repeatable)");
    println("  --exclude-fn <substr>     Exclude functions matching substring (repeatable)");
    println("  -v, --version             Show version and exit");
    println("  -h, --help                Show this help message\n");
}

static string path_to_utf8(const fs::path& p) {
#ifdef _WIN32
    return ent8_wide_to_utf8(p.wstring());
#else
    return p.string();
#endif
}

static bool probe_output_writable(const fs::path& out_path, string& err_out) {
    const fs::path parent = out_path.has_parent_path() ? out_path.parent_path() : fs::path(".");
    error_code ec;
    if (!fs::exists(parent, ec) || ec) {
        err_out = "Output directory does not exist: " + path_to_utf8(parent);
        return false;
    }
    if (!fs::is_directory(parent, ec) || ec) {
        err_out = "Output parent path is not a directory: " + path_to_utf8(parent);
        return false;
    }
    if (fs::exists(out_path, ec) && !ec) {
#ifdef _WIN32
        HANDLE h = CreateFileW(out_path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            err_out = "Output path is not writable: " + ent8_wide_to_utf8(out_path.wstring());
            return false;
        }
        CloseHandle(h);
#else
        if (access(out_path.c_str(), W_OK) != 0) {
            err_out = "Output path is not writable: " + out_path.string();
            return false;
        }
#endif
        return true;
    }
#ifdef _WIN32
    const wstring probe_name =
        out_path.filename().wstring() + L".ent8_probe_" + to_wstring(GetCurrentProcessId()) + L".tmp";
    const fs::path probe_path = parent / probe_name;
    HANDLE h = CreateFileW(probe_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err_out = "Output directory is not writable: " + ent8_wide_to_utf8(parent.wstring());
        return false;
    }
    CloseHandle(h);
#else
    const fs::path probe_path = parent / (out_path.filename().string() + ".ent8_probe_" + to_string(getpid()) + ".tmp");
    const int fd = open(probe_path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        err_out = "Output directory is not writable: " + parent.string();
        return false;
    }
    close(fd);
    unlink(probe_path.c_str());
#endif
    return true;
}

static const char* pe_type_str(PeType t) {
    switch (t) {
    case PeType::EXE:
        return "EXE";
    case PeType::DLL:
        return "DLL";
    case PeType::SYS:
        return "SYS";
    default:
        return "UNKNOWN";
    }
}

static const char* pe_arch_str(PeArch a) {
    switch (a) {
    case PeArch::X64:
        return "x64";
    case PeArch::X86:
        return "x86";
    default:
        return "UNKNOWN";
    }
}

#ifdef _WIN32
int wmain(int argc, wchar_t* argv[]) {
    SetConsoleOutputCP(CP_UTF8);
#elif defined(ENT8_UNIFIED_GUI)
int ent8_cli_main(int argc, char* argv[]) {
#else
int main(int argc, char* argv[]) {
#endif
    println("=================================================================");
    println("  ent8 - Bin2Bin Windows Software Protection v%s", kEnt8Version);
    println("");
    println("  Copyright (c) 2026 x86byte");
    println("  License: GNU AGPLv3");
    println("=================================================================\n");
    if (argc < 2) {
        print_usage();
        return 0;
    }
    string binary_path;
    string output_path_override;
    Ent8Engine::ProtectionConfig prot_cfg{};
    string profile_name = "balanced";
    for (int i = 1; i < argc; ++i) {
#ifdef _WIN32
        const string arg = ent8_wide_to_utf8(argv[i]);
        auto next_arg = [&]() -> string { return ent8_wide_to_utf8(argv[++i]); };
#else
        const string arg = argv[i];
        auto next_arg = [&]() -> string { return argv[++i]; };
#endif
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        }
        if (arg == "-v" || arg == "--version") {
            println("ent8 v%s", kEnt8Version);
            return 0;
        }
        if (arg == "-o" || arg == "--output") {
            if (i + 1 >= argc) {
                println(MSG_ERR_FATAL "Missing path after %s", arg.c_str());
                return 1;
            }
            output_path_override = next_arg();
            continue;
        }
        if (arg == "--profile") {
            if (i + 1 >= argc) {
                println(MSG_ERR_FATAL "Missing mode after --profile");
                return 1;
            }
            profile_name = next_arg();
            if (profile_name == "light") {
                prot_cfg.profile = Ent8Engine::ProtectionProfile::Light;
            } else if (profile_name == "balanced") {
                prot_cfg.profile = Ent8Engine::ProtectionProfile::Balanced;
            } else if (profile_name == "max") {
                prot_cfg.profile = Ent8Engine::ProtectionProfile::Max;
            } else {
                println(MSG_ERR_FATAL "Invalid profile '%s' (expected light, balanced, or max)", profile_name.c_str());
                return 1;
            }
            continue;
        }
        // Temporarily disabled: --no-pack has an open issue to fix later.
        // if (arg == "--no-pack") {
        //     prot_cfg.no_pack = true;
        //     continue;
        // }
        if (arg == "--include-fn") {
            if (i + 1 >= argc) {
                println(MSG_ERR_FATAL "Missing pattern after --include-fn");
                return 1;
            }
            prot_cfg.include_functions.push_back(next_arg());
            continue;
        }
        if (arg == "--exclude-fn") {
            if (i + 1 >= argc) {
                println(MSG_ERR_FATAL "Missing pattern after --exclude-fn");
                return 1;
            }
            prot_cfg.exclude_functions.push_back(next_arg());
            continue;
        }
        if (!arg.empty() && arg[0] == '-') {
            println(MSG_ERR_FATAL "Unknown option: %s", arg.c_str());
            return 1;
        }
        if (!binary_path.empty()) {
            println(MSG_ERR_FATAL "Unexpected extra target argument: %s (already set: %s)", arg.c_str(),
                    binary_path.c_str());
            return 1;
        }
        binary_path = arg;
    }
    if (binary_path.empty()) {
        println(MSG_ERR_FATAL "No target binary specified");
        return 1;
    }
    const auto t0 = chrono::high_resolution_clock::now();
    int exit_code = 0;
    try {
        const fs::path in_fpath = ent8_path_from_utf8(binary_path);
        fs::path out_fpath;
        if (output_path_override.empty()) {
#ifdef _WIN32
            const wstring ext = in_fpath.extension().wstring();
            fs::path stem_path = in_fpath;
            stem_path.replace_extension();
            out_fpath = fs::path(stem_path.wstring() + L".ent8" + ext);
#else
            const string ext = in_fpath.extension().string();
            fs::path stem_path = in_fpath;
            stem_path.replace_extension();
            out_fpath = fs::path(stem_path.string() + ".ent8" + ext);
#endif
        } else {
            out_fpath = ent8_path_from_utf8(output_path_override);
        }
        error_code canon_ec;
        const fs::path in_canon = fs::weakly_canonical(in_fpath, canon_ec);
        const fs::path out_canon = fs::weakly_canonical(out_fpath, canon_ec);
        if (!canon_ec && in_canon == out_canon)
            throw runtime_error("Output path must differ from input path (refusing in-place overwrite)");
        const string out_path = path_to_utf8(out_fpath);

        PeFile pe(binary_path);
        if (pe.arch() != PeArch::X64 && pe.arch() != PeArch::X86)
            throw runtime_error("Only x64 and x86 PE targets are supported");
        if (pe.is_already_protected())
            throw runtime_error("Target binary is already protected by ent8 (refusing double-protection)");

        string write_err;
        if (!probe_output_writable(out_fpath, write_err))
            throw runtime_error(write_err);

        log_open(in_fpath);
        log_printf(MSG_INFO "Target : %s\n", binary_path.c_str());
        log_printf(MSG_INFO "Type   : %s (%s)  (EP RVA = 0x%08X)\n", pe_type_str(pe.type()), pe_arch_str(pe.arch()),
                   pe.entry_rva());
        if (pe.has_authenticode())
            log_printf(MSG_WARN "Input Authenticode signature will be stripped; re-sign the output after protection\n");
        const bool input_had_cfg = pe.has_cfg();
        const bool input_had_cet = pe.cet_compat();

        PdbReader pdb(&pe);
        auto functions = pdb.enumerate_functions();
        pe.release_raw();
        log_printf(MSG_INFO "Functions: %zu found (%s)\n\n", functions.size(), pdb.source_label().c_str());
        const uint64_t n_fns64 = functions.size();
        const uint64_t pdata_mul = pe.is_x86() ? 0u : ((pe.type() == PeType::SYS) ? 1u : 2u);
        const uint64_t orig_reloc_sz =
            pe.is_x86() ? static_cast<uint64_t>(pe.data_dir(IMAGE_DIRECTORY_ENTRY_BASERELOC).Size) : 0u;
        const uint64_t x86_reloc_headroom = pe.is_x86() ? (orig_reloc_sz * 2u + n_fns64 * 8u + 0x10000u) : 0u;
        const uint64_t raw_rs64 = pe.is_x86()
                                      ? (0xC000u + x86_reloc_headroom)
                                      : (PE_RSDATA_OVERHEAD + (n_fns64 * pdata_mul + 64u) * PE_RSDATA_ENTRY_SIZE);
        const uint32_t rsdata_slack = (1u + (ent8_rand32() % 16u)) * 0x1000u;
        const uint64_t rs_base = min<uint64_t>(max<uint64_t>(raw_rs64, 0xC000u), (1u << 29) - rsdata_slack);
        const uint32_t rsdata_sz = PeFile::align_up(static_cast<uint32_t>(rs_base) + rsdata_slack, 0x1000u);
        uint32_t n_fns = static_cast<uint32_t>(min<uint64_t>(n_fns64, 0xFFFFFFFFULL));

        auto* orig_txt = pe.section(".text");
        const uint32_t orig_txt_sz = orig_txt ? max(orig_txt->Misc.VirtualSize, orig_txt->SizeOfRawData) : 0u;
        const uint64_t scaled_textx = static_cast<uint64_t>(orig_txt_sz) * 6u + 2u * 1024u * 1024u;
        uint32_t textx_sz = PeFile::align_up(
            static_cast<uint32_t>(max<uint64_t>(2u * 1024u * 1024u, min<uint64_t>(128u * 1024u * 1024u, scaled_textx))),
            0x10000u);

        const uint64_t tramp_reserve = static_cast<uint64_t>(n_fns64) * (pe.is_x86() ? 4u : 8u) + 0x2000u;
        const uint32_t keys_slack = (1u + (ent8_rand32() % 16u)) * 0x1000u;
        const uint32_t keys_sz = PeFile::align_up(
            PE_NDATA_SIZE + static_cast<uint32_t>(min<uint64_t>(tramp_reserve, 8u * 1024u * 1024u)) + keys_slack,
            0x1000u);

        const uint64_t total_reserve =
            static_cast<uint64_t>(pe.buffer()->size()) + keys_sz + rsdata_sz + textx_sz + 0x10000u;
        if (total_reserve <= 0x7FFFFFFFULL)
            pe.reserve_buffer(static_cast<uint32_t>(total_reserve));

        auto make_unique_sec_name = [&](const vector<string>& taken) -> string {
            auto is_taken = [&](const string& nm) -> bool {
                for (const auto& t : taken) {
                    if (t == nm)
                        return true;
                }
                return pe.section(nm) != nullptr;
            };
            // Always watermark created sections as .ent8<random digit> (fallback to 10..999 if exhausted).
            for (int attempt = 0; attempt < 64; ++attempt) {
                string nm = ".ent8" + to_string(ent8_rand32() % 10u);
                if (!is_taken(nm))
                    return nm;
            }
            for (int idx = 0; idx < 1000; ++idx) {
                string nm = ".ent8" + to_string(idx);
                if (!is_taken(nm))
                    return nm;
            }
            throw runtime_error("Failed to allocate unique section name");
        };

        vector<string> used_sec_names;
        const string keys_name = make_unique_sec_name(used_sec_names);
        used_sec_names.push_back(keys_name);
        const string stub_name = make_unique_sec_name(used_sec_names);
        used_sec_names.push_back(stub_name);
        const string code_name = make_unique_sec_name(used_sec_names);
        used_sec_names.push_back(code_name);

        if (pe.is_x86()) {
            log_printf(MSG_INFO "%s size: %u KB  (x86 stub + runtime tables)\n\n", stub_name.c_str(), rsdata_sz / 1024);
        } else {
            log_printf(MSG_INFO "%s size: %u KB  (%u functions × 12 bytes for .pdata)\n\n", stub_name.c_str(),
                       rsdata_sz / 1024, n_fns);
        }
        pe.compact_section(keys_name, keys_sz,
                           IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_CNT_INITIALIZED_DATA);
        if (pe.section(keys_name) == nullptr)
            throw runtime_error("Failed to create key-store section");
        pe.adjacent_section(stub_name, rsdata_sz, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE,
                            pe.section(keys_name));
        if (pe.section(stub_name) == nullptr)
            throw runtime_error("Failed to create stub section");
        pe.append_section(code_name, textx_sz, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE);
        if (pe.section(code_name) == nullptr)
            throw runtime_error("Failed to create code section");
        auto* sec_keys = pe.section(keys_name);
        auto* sec_stub = pe.section(stub_name);
        auto* sec_code = pe.section(code_name);
        if (sec_keys == nullptr || sec_stub == nullptr || sec_code == nullptr)
            throw runtime_error("One or more required sections are missing");

        if (functions.empty())
            throw runtime_error("No functions available to protect (PDB missing and no .pdata entries)");
        log_printf(MSG_INFO "Sections created:\n");
        log_printf("    %-8s RVA=0x%08X  size=%uKB      (compact, key store)\n", keys_name.c_str(),
                   sec_keys->VirtualAddress, static_cast<unsigned>(keys_sz / 1024u));
        if (pe.is_x86()) {
            log_printf("    %-8s RVA=0x%08X  size=%uKB  (x86 stub)\n", stub_name.c_str(), sec_stub->VirtualAddress,
                       rsdata_sz / 1024);
        } else {
            log_printf("    %-8s RVA=0x%08X  size=%uKB  (stub + .pdata for %u fns)\n", stub_name.c_str(),
                       sec_stub->VirtualAddress, rsdata_sz / 1024, n_fns);
        }
        log_printf("    %-8s RVA=0x%08X  size=%uMB      (append, code body)\n\n", code_name.c_str(),
                   sec_code->VirtualAddress, textx_sz / (1024u * 1024u));
        Ent8Engine obf(&pe);
        obf.set_config(prot_cfg);
        obf.register_function_table(move(functions));
        obf.run(sec_code, sec_keys, sec_stub, true);
        dbg_log(MSG_DBG "saving output PE to '%s' (obfuscated_size=%u bytes, packed_raw=%u bytes)...\n",
                out_path.c_str(), obf.emitted_code_bytes(), obf.packed_code_raw_bytes());
        pe.save(out_path, sec_code, obf.emitted_code_bytes(), obf.packed_code_raw_bytes());
        if (obf.packed_code_raw_bytes() > 0u && obf.emitted_code_bytes() > 0u) {
            const double pct = 100.0 * static_cast<double>(obf.packed_code_raw_bytes()) /
                               static_cast<double>(obf.emitted_code_bytes());
            log_printf(MSG_INFO "Code section packed & encrypted: %u -> %u bytes (%.1f%% of unpacked)\n",
                       obf.emitted_code_bytes(), obf.packed_code_raw_bytes(), pct);
        }
        dbg_log(MSG_DBG "pe.save() complete.\n");
        {
            ifstream fin(out_fpath, ios::binary | ios::ate);
            if (!fin.is_open())
                throw runtime_error("Saved output file could not be opened: " + out_path);
            auto fsz = static_cast<size_t>(fin.tellg());
            if (fsz == 0)
                throw runtime_error("Saved output file is empty: " + out_path);
            fin.seekg(0);
            uint8_t hdr_buf[4096]{};
            const size_t hdr_read = min<size_t>(sizeof(hdr_buf), fsz);
            fin.read(reinterpret_cast<char*>(hdr_buf), static_cast<streamsize>(hdr_read));
            auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hdr_buf);
            if (dos->e_magic == IMAGE_DOS_SIGNATURE &&
                static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) <= hdr_read) {
                auto* nt_sig = reinterpret_cast<DWORD*>(hdr_buf + dos->e_lfanew);
                if (*nt_sig == IMAGE_NT_SIGNATURE) {
                    const size_t ck_off = pe.checksum_offset();
                    fin.seekg(0);
                    vector<uint8_t> chunk(65536);
                    uint64_t acc = 0;
                    size_t file_pos = 0;
                    uint8_t carry_byte = 0;
                    bool has_carry = false;
                    while (file_pos < fsz) {
                        const size_t to_read = min<size_t>(chunk.size(), fsz - file_pos);
                        fin.read(reinterpret_cast<char*>(chunk.data()), static_cast<streamsize>(to_read));
                        const size_t got = static_cast<size_t>(fin.gcount());
                        if (got == 0)
                            break;
                        for (size_t k = 0; k < 4u; ++k) {
                            size_t bpos = ck_off + k;
                            if (bpos >= file_pos && bpos < file_pos + got)
                                chunk[bpos - file_pos] = 0;
                        }
                        size_t idx = 0;
                        if (has_carry) {
                            uint16_t w = static_cast<uint16_t>(carry_byte) | (static_cast<uint16_t>(chunk[0]) << 8);
                            acc += w;
                            if (acc >> 32)
                                acc = (acc & 0xFFFFFFFFULL) + 1ULL;
                            has_carry = false;
                            idx = 1;
                        }
                        for (; idx + 1 < got; idx += 2) {
                            uint16_t w =
                                static_cast<uint16_t>(chunk[idx]) | (static_cast<uint16_t>(chunk[idx + 1]) << 8);
                            acc += w;
                            if (acc >> 32)
                                acc = (acc & 0xFFFFFFFFULL) + 1ULL;
                        }
                        if (idx < got) {
                            carry_byte = chunk[idx];
                            has_carry = true;
                        }
                        file_pos += got;
                    }
                    fin.close();
                    if (file_pos != fsz)
                        throw runtime_error("Saved output file was only partially read: " + out_path);
                    if (has_carry) {
                        acc += carry_byte;
                        if (acc >> 32)
                            acc = (acc & 0xFFFFFFFFULL) + 1ULL;
                    }
                    uint32_t lo = static_cast<uint32_t>(acc & 0xFFFFu);
                    uint32_t hi = static_cast<uint32_t>(acc >> 16);
                    uint32_t s16 = lo + hi;
                    s16 = (s16 & 0xFFFFu) + (s16 >> 16);
                    uint32_t ck = s16 + static_cast<uint32_t>(fsz);
                    if (fsz >= ck_off + sizeof(ck)) {
                        ofstream fout(out_fpath, ios::binary | ios::in);
                        if (!fout.is_open())
                            throw runtime_error("Failed to open output file for checksum update: " + out_path);
                        fout.seekp(static_cast<streamoff>(ck_off));
                        fout.write(reinterpret_cast<char*>(&ck), sizeof(ck));
                        if (!fout.good())
                            throw runtime_error("Failed to write CheckSum to output file: " + out_path);
                        fout.close();
                    }
                    dbg_log(MSG_DBG "CheckSum patched in file: 0x%08X  (file_size=%zu)\n", ck, fsz);
                } else {
                    fin.close();
                }
            } else {
                fin.close();
            }
        }
        const auto& sm = obf.summary();
        log_printf(MSG_INFO "Protection summary:\n");
        log_printf("    Profile   : %s\n", profile_name.c_str());
        if (sm.is_rust)
            log_printf("    Toolchain : Rust\n");
        log_printf("    Functions : %u protected, %u skipped (of %u)\n", sm.fns_protected, sm.fns_skipped,
                   sm.fns_total);
        log_printf("    Loops     : %u obfuscated (%u hoisted)\n", sm.loops_obfuscated, sm.loop_hoisted);
        log_printf("    Strings   : %u eager, %u lazy (%u ephemeral)\n", sm.enc_strings, sm.lazy_strings,
                   sm.ephemeral_strings);
        if (sm.total_imports > 0) {
            log_printf("    Imports   : %u / %u hidden\n", sm.hidden_imports, sm.total_imports);
        } else {
            log_printf("    Imports   : %u hidden\n", sm.hidden_imports);
        }
        if (input_had_cfg && !pe.has_cfg())
            log_printf(MSG_WARN "Control Flow Guard (GUARD_CF) was cleared for relocated code compatibility\n");
        else if (pe.has_cfg())
            log_printf("    CFG       : preserved (GUARD_CF active)\n");
        if (input_had_cet)
            log_printf("    CET       : %s\n", sm.cet_preserved ? "preserved (CET_COMPAT)" : "cleared");
        log_printf(MSG_SUCCESS "Output : %s\n", out_path.c_str());
    } catch (const exception& e) {
        log_printf(MSG_ERROR "Error  : %s\n", e.what());
        exit_code = 1;
    }
    const auto t1 = chrono::high_resolution_clock::now();
    const double s = chrono::duration<double>(t1 - t0).count();
    log_printf("\nFinished in %.3f seconds\n", s);
    log_close();
    return exit_code;
}
