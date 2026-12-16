#include "ent8_engine.hpp"
#include "../Utils/ent8_Macros.hpp"
#include "../Materialization/semantic_bridge.hpp"
#include <iostream>
#include <bit>
#include <set>
#include <chrono>
#include <algorithm>
#include <random>
#include <string>
#include <intrin.h>
#include <eh.h>
using namespace std;
ZydisFormatter zy_formatter;
ZydisDecoder   decoder;
int obfuscator::instruction_id    = 0;
int obfuscator::function_iterator = 0;
obfuscator::obfuscator(PeFile* pe) : pe(pe) {
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder,
                                       ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
        throw runtime_error("decoder init failed");
    if (!ZYAN_SUCCESS(ZydisFormatterInit(&zy_formatter, ZYDIS_FORMATTER_STYLE_INTEL)))
        throw runtime_error("formatter init failed");
}
void obfuscator::register_function_table(vector<PdbReader::FuncInfo> syms) {
    auto* sec = pe->section(".text");
    if (!sec)
        throw runtime_error("no .text section");
    set<uint32_t> seen_rvas;
    for (auto& sym : syms) {
        if (sym.code_size < 5)
            continue;
        if (!seen_rvas.insert(sym.offset).second)
            continue;
        const uint8_t* fn_base =
                pe->buffer()->data() + sec->VirtualAddress + sym.offset;
        function_t fn(function_iterator++, sym.name, sym.offset, sym.code_size);
        ZydisDisassembledInstruction z{};
        uint32_t cursor = 0;
        bool first      = true;
        while (ZYAN_SUCCESS(ZydisDisassembleIntel(
                ZYDIS_MACHINE_MODE_LONG_64,
                (ZyanU64)(fn_base + cursor),
                fn_base + cursor, sym.code_size - cursor, &z)))
        {
            instruction_t ins;
            ins.runtime_address   = (uint64_t)(fn_base + cursor);
            ins.is_first_instruction = first; first = false;
            ins.load(fn.func_id, z, ins.runtime_address);
            int slot = (int)fn.instructions.size();
            fn.inst_id_index[ins.inst_id] = slot;
            va_record_t rec;
            rec.func_id    = fn.func_id;
            rec.instr_slot = slot;
            va_map[ins.runtime_address] = rec;
            fn.instructions.push_back(move(ins));
            cursor += fn.instructions.back().zyinstr.info.length;
        }
        if (fn.instructions.empty())
            fn.has_jumptables = true;
        functions.push_back(move(fn));
    }
    const uint32_t ep_rva = pe->nt()->OptionalHeader.AddressOfEntryPoint;
    if (ep_rva >= sec->VirtualAddress && ep_rva < sec->VirtualAddress + sec->Misc.VirtualSize) {
        const uint32_t ep_off = ep_rva - sec->VirtualAddress;
        if (!seen_rvas.count(ep_off)) {
            const uint8_t* fn_base = pe->buffer()->data() + sec->VirtualAddress + ep_off;
            const uint32_t max_len = min<uint32_t>(0x400, sec->Misc.VirtualSize - ep_off);
            function_t fn(function_iterator++, "__entrypoint_fallback", ep_off, max_len);
            fn.ctfflattening = true;
            fn.movobf = true;
            fn.mutateobf = false;
            fn.leaobf = true;
            fn.antidisassembly = true;
            ZydisDisassembledInstruction z{};
            uint32_t cursor = 0;
            bool first = true;
            while (cursor < max_len && ZYAN_SUCCESS(ZydisDisassembleIntel(
                ZYDIS_MACHINE_MODE_LONG_64,
                (ZyanU64)(fn_base + cursor),
                fn_base + cursor,
                max_len - cursor,
                &z)))
            {
                instruction_t ins;
                ins.runtime_address = (uint64_t)(fn_base + cursor);
                ins.is_first_instruction = first;
                first = false;
                ins.load(fn.func_id, z, ins.runtime_address);
                int slot = (int)fn.instructions.size();
                fn.inst_id_index[ins.inst_id] = slot;
                va_record_t rec;
                rec.func_id = fn.func_id;
                rec.instr_slot = slot;
                va_map[ins.runtime_address] = rec;
                fn.instructions.push_back(move(ins));
                cursor += fn.instructions.back().zyinstr.info.length;
                const auto m = fn.instructions.back().zyinstr.info.mnemonic;
                if (m == ZYDIS_MNEMONIC_RET || m == ZYDIS_MNEMONIC_JMP)
                    break;
            }
            if (!fn.instructions.empty()) {
                fn.size = cursor;
                functions.push_back(move(fn));
                dbg_log(MSG_EP_FALL "injected synthetic EP function at RVA 0x%08X (%u bytes, %zu instrs)\n",
                    ep_rva, cursor, functions.back().instructions.size());
            }
        }
    }
    for (auto& fn : functions) {
        const string& n = fn.name;
        if (n.find("core::fmt") != string::npos ||
            n.find("core::ops::") != string::npos ||
            n.find("core::option::") != string::npos ||
            n.find("core::result::") != string::npos ||
            n.find("alloc::vec::") != string::npos ||
            n.find("alloc::string::") != string::npos ||
            n.find("$LT") != string::npos ||
            n.find("std::rt::") != string::npos ||
            n.find("std::panicking::") != string::npos ||
            n.find("flt2dec") != string::npos) {
            is_rust = true;
            break;
        }
    }
    // if (is_rust)
    //     println("\n  [ent8] Rust binary detected — enabling safe transform mode for complex functions");
}
void obfuscator::inject_entry_trampoline(PIMAGE_SECTION_HEADER sec_keys,
                                         PIMAGE_SECTION_HEADER sec_stub)
{
    uint8_t* buf     = pe->buffer()->data();
    auto*    nt      = pe->nt();
    auto*    opt     = &nt->OptionalHeader;
    auto*    fh      = &nt->FileHeader;

    const uint32_t orig_ep = opt->AddressOfEntryPoint;
    if (orig_ep == 0) {
        dbg_log("[dbg] AddressOfEntryPoint is 0 (/NOENTRY image) — skipping entry trampoline\n");
        return;
    }

    /* ---- Multi-layer coupled key schedule (derived from DISTINCT PE fields) -- */
    const uint32_t k1 = _rotl(opt->SizeOfStackCommit, 7);      // key-schedule seed A
    const uint32_t k2 = opt->SizeOfCode + opt->CheckSum;       // key-schedule seed B (two coupled fields)
    const uint32_t k3 = _rotl(opt->SizeOfHeaders, 3);          // key-schedule seed C
    uint32_t       sa = (fh->TimeDateStamp + 9u) & 0x1Fu;      // per-build rotation (obfuscated from raw stamp)
    if (!sa) sa = 7;

    /* ---- Layered encoding (3 coupled rounds, non-linear cross repetition) ---- */
    const uint32_t t1 = _rotl(orig_ep ^ k3, sa) + k1;          // layer 1: xor->rol->add
    const uint32_t t2 = t1 ^ k2;                               // layer 2: xor
    const uint32_t enc = (t2 + k1) ^ k2;                       // layer 3: add->xor (couples k1,k2)

    /* ---- Ciphertext layout: decoy at the predictable slot, real at hidden off -- */
    uint32_t hidden_off = (fh->SizeOfOptionalHeader % 7u) * 13u; // scrambled, non-obvious offset
    if (hidden_off == 0) hidden_off = 11;

    const uint32_t ndata_rva   = sec_keys->VirtualAddress;
    const uint32_t hidden_off_rva = ndata_rva + hidden_off;

    uint32_t decoy = (uint32_t)rand() | (fh->TimeDateStamp ^ 0x9E3779B9u); // junk for the old slot
    memcpy(buf + ndata_rva, &decoy, sizeof(decoy));
    memcpy(buf + hidden_off_rva, &enc, sizeof(enc));

    // ---- 1. Hide sensitive KERNEL32.dll imports in .idata ----
    struct HiddenIatEntry { uint32_t iat_rva; uint32_t fnv_hash; };
    vector<HiddenIatEntry> hidden_iats;
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE &&
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress != 0) {
        uint32_t imp_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        auto* desc = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(buf + imp_rva);
        for (; desc->Name != 0; ++desc) {
            const char* dll_name = reinterpret_cast<const char*>(buf + desc->Name);
            if (_stricmp(dll_name, "KERNEL32.dll") != 0) continue;
            uint32_t ilt_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
            uint32_t iat_rva = desc->FirstThunk;
            if (!ilt_rva || !iat_rva) continue;
            auto* ilt = reinterpret_cast<uint64_t*>(buf + ilt_rva);
            uint64_t dummy_ilt = 0;
            for (size_t i = 0; ilt[i] != 0; ++i) {
                if (ilt[i] & IMAGE_ORDINAL_FLAG64) continue;
                uint32_t ibn_rva = (uint32_t)ilt[i];
                const char* fn = reinterpret_cast<const char*>(buf + ibn_rva + 2);
                if (strcmp(fn, "GetCurrentProcessId") == 0 || strcmp(fn, "GetLastError") == 0 ||
                    strcmp(fn, "QueryPerformanceCounter") == 0 || strcmp(fn, "GetTickCount64") == 0) {
                    dummy_ilt = ilt[i];
                    break;
                }
            }
            if (dummy_ilt == 0) continue;
            static const char* const kSensitiveApis[] = {
                "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "GetProcAddress",
                "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
                "VirtualProtect", "VirtualAlloc", "VirtualFree",
                "OutputDebugStringA", "OutputDebugStringW",
                "GetModuleHandleA", "GetModuleHandleW",
                "GetModuleFileNameA", "GetModuleFileNameW",
                "CreateFileA", "CreateFileW", "ReadFile", "WriteFile", "CloseHandle",
                "GetCommandLineA", "GetCommandLineW",
                "GetEnvironmentVariableA", "GetEnvironmentVariableW",
                "QueryPerformanceCounter", "GetTickCount64",
                "GetCurrentProcessId", "Sleep", "TerminateProcess"
            };
            for (size_t i = 0; ilt[i] != 0 && hidden_iats.size() < 64; ++i) {
                if (ilt[i] & IMAGE_ORDINAL_FLAG64) continue;
                if (ilt[i] == dummy_ilt) continue;
                uint32_t ibn_rva = (uint32_t)ilt[i];
                char* fn = reinterpret_cast<char*>(buf + ibn_rva + 2);
                bool match = false;
                for (const char* s : kSensitiveApis) {
                    if (strcmp(fn, s) == 0) { match = true; break; }
                }
                if (!match) continue;
                uint32_t h = 0x811C9DC5u;
                for (const char* p = fn; *p; ++p) { h ^= (uint8_t)*p; h *= 0x01000193u; }
                uint32_t slot_rva = iat_rva + (uint32_t)(i * sizeof(uint64_t));
                hidden_iats.push_back({ slot_rva, h });
                size_t fn_len = strlen(fn);
                memset(buf + ibn_rva, 0, 2 + fn_len);
                ilt[i] = dummy_ilt;
                auto* nt_hdr = reinterpret_cast<IMAGE_NT_HEADERS64*>(buf + reinterpret_cast<IMAGE_DOS_HEADER*>(buf)->e_lfanew);
                auto* sec_hdr = IMAGE_FIRST_SECTION(nt_hdr);
                for (WORD si = 0; si < nt_hdr->FileHeader.NumberOfSections; ++si, ++sec_hdr) {
                    if (slot_rva >= sec_hdr->VirtualAddress &&
                        slot_rva < sec_hdr->VirtualAddress + sec_hdr->Misc.VirtualSize) {
                        sec_hdr->Characteristics |= IMAGE_SCN_MEM_WRITE;
                        break;
                    }
                }
            }
        }
    }

    // ---- 2. Encrypt .rdata ASCII strings referenced by LEA [rip + disp32] ----
    uint8_t  str_rot = (uint8_t)(5 + (rand() % 9));
    uint32_t str_mul = (((uint32_t)rand() ^ ((uint32_t)rand() << 16)) | 1u) | 0x01000001u;
    struct EncStrEntry { uint32_t rva; uint32_t len; uint32_t key; };
    vector<EncStrEntry> enc_strings;
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
        if (auto* sec_rdata = pe->section(".rdata")) {
            uint32_t rd_start = sec_rdata->VirtualAddress;
            uint32_t rd_end   = rd_start + sec_rdata->Misc.VirtualSize;
            uint32_t idata_va = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            uint32_t idata_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
            const uint64_t fb = (uint64_t)pe->buffer()->data();
            set<uint32_t> seen_rvas;
            for (const auto& fn : functions) {
                for (const auto& ins : fn.instructions) {
                    if (enc_strings.size() >= 128) break;
                    if (ins.zyinstr.info.mnemonic != ZYDIS_MNEMONIC_LEA) continue;
                    if (ins.zyinstr.operands[1].type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
                    if (ins.zyinstr.operands[1].mem.base != ZYDIS_REGISTER_RIP) continue;
                    if (ins.runtime_address == 0) continue;
                    int64_t trva = (int64_t)(ins.runtime_address - fb) + ins.zyinstr.info.length + ins.zyinstr.operands[1].mem.disp.value;
                    if (trva < (int64_t)rd_start || trva >= (int64_t)rd_end) continue;
                    uint32_t rva = (uint32_t)trva;
                    if (idata_va && rva >= idata_va && rva < idata_va + idata_sz) continue;
                    if (!seen_rvas.insert(rva).second) continue;
                    uint32_t slen = 0;
                    bool ok = true;
                    while (rva + slen < rd_end && slen <= 96) {
                        uint8_t c = buf[rva + slen];
                        if (c == 0) break;
                        if (!((c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t')) { ok = false; break; }
                        ++slen;
                    }
                    if (!ok || slen < 8 || slen > 96 || rva + slen >= rd_end || buf[rva + slen] != 0) continue;
                    uint32_t skey = ((uint32_t)rand() ^ ((uint32_t)rand() << 16)) | 0x01010101u;
                    for (uint32_t j = 0; j <= slen; ++j) {
                        uint32_t st = skey ^ (j * 0x9E3779B1u);
                        st = ((st << str_rot) | (st >> (32 - str_rot))) * str_mul;
                        buf[rva + j] ^= (uint8_t)(st ^ (st >> 16));
                    }
                    enc_strings.push_back({ rva, slen + 1, skey });
                }
            }
            if (!enc_strings.empty())
                sec_rdata->Characteristics |= IMAGE_SCN_MEM_WRITE;
        }
    }

    uint32_t tbl_key = ((uint32_t)rand() ^ ((uint32_t)rand() << 16)) | 0x01010101u;
    uint8_t  tbl_rot = (uint8_t)(7 + (rand() % 11));
    uint32_t tbl_mul = (((uint32_t)rand() ^ ((uint32_t)rand() << 16)) | 1u) | 0x01000001u;
    uint32_t iat_tbl_rva = 0, iat_cnt = (uint32_t)hidden_iats.size();
    uint32_t str_tbl_rva = 0, str_cnt = (uint32_t)enc_strings.size();
    uint32_t nd_off = 256;
    if (iat_cnt > 0 && nd_off + iat_cnt * sizeof(HiddenIatEntry) <= sec_keys->SizeOfRawData) {
        iat_tbl_rva = ndata_rva + nd_off;
        for (uint32_t idx = 0; idx < iat_cnt; ++idx) {
            HiddenIatEntry e = hidden_iats[idx];
            uint32_t m = tbl_key ^ (idx * 0x9E3779B1u);
            m = ((m << tbl_rot) | (m >> (32 - tbl_rot))) * tbl_mul;
            e.iat_rva  ^= m;
            e.fnv_hash ^= m;
            memcpy(buf + iat_tbl_rva + idx * sizeof(HiddenIatEntry), &e, sizeof(e));
        }
        nd_off += (uint32_t)(iat_cnt * sizeof(HiddenIatEntry));
    } else { iat_cnt = 0; }
    if (str_cnt > 0 && nd_off + str_cnt * sizeof(EncStrEntry) <= sec_keys->SizeOfRawData) {
        str_tbl_rva = ndata_rva + nd_off;
        for (uint32_t idx = 0; idx < str_cnt; ++idx) {
            EncStrEntry e = enc_strings[idx];
            uint32_t m = tbl_key ^ (idx * 0x9E3779B1u);
            m = ((m << tbl_rot) | (m >> (32 - tbl_rot))) * tbl_mul;
            e.rva ^= m;
            e.len ^= m;
            e.key ^= m;
            memcpy(buf + str_tbl_rva + idx * sizeof(EncStrEntry), &e, sizeof(e));
        }
        nd_off += (uint32_t)(str_cnt * sizeof(EncStrEntry));
    } else { str_cnt = 0; }

    /* ---- Self-validating layered decryptor stub (asmjit -> raw buffer) ---- */
    const uint32_t stub_rva  = sec_stub->VirtualAddress;
    const uint32_t stub_base = stub_rva + 5;                   // addr after the call+0 (for base derating)

    asmjit::CodeHolder   ch; ch.init(rt.environment());
    asmjit::x86::Assembler a(&ch);
    a.embed("\xE8\x00\x00\x00\x00", 5);   // call $+5
    a.pop(x86::r11);                      // r11 = image_base + stub_base
    a.sub(x86::r11, (int32_t)stub_base);  // r11 = image_base
    asmjit::Label resolver_lbl = a.newLabel();
    if (str_cnt > 0 || iat_cnt > 0) {
        a.push(x86::rcx); a.push(x86::rdx); a.push(x86::r8); a.push(x86::r9);
        a.push(x86::rbx); a.push(x86::rsi); a.push(x86::rdi); a.push(x86::r11);
        if (str_cnt > 0) {
            a.lea(x86::rsi, x86::qword_ptr(x86::r11, (int32_t)str_tbl_rva));
            a.xor_(x86::r10d, x86::r10d);                 // idx = 0
            asmjit::Label sloop = a.newLabel(), sbyte = a.newLabel(), snext = a.newLabel();
            a.bind(sloop);
            a.imul(x86::eax, x86::r10d, 0x9E3779B1u);
            a.xor_(x86::eax, (int32_t)tbl_key);
            a.rol(x86::eax, tbl_rot);
            a.imul(x86::eax, x86::eax, (int32_t)tbl_mul);
            a.mov(x86::edi, x86::dword_ptr(x86::rsi, 0)); // rva
            a.xor_(x86::edi, x86::eax);
            a.add(x86::rdi, x86::r11);
            a.mov(x86::edx, x86::dword_ptr(x86::rsi, 4)); // len
            a.xor_(x86::edx, x86::eax);
            a.mov(x86::ebx, x86::dword_ptr(x86::rsi, 8)); // key
            a.xor_(x86::ebx, x86::eax);
            a.xor_(x86::r8d, x86::r8d);                   // j = 0
            a.bind(sbyte);
            a.cmp(x86::r8d, x86::edx);
            a.jae(snext);
            a.imul(x86::eax, x86::r8d, 0x9E3779B1u);
            a.xor_(x86::eax, x86::ebx);
            a.rol(x86::eax, str_rot);
            a.imul(x86::eax, x86::eax, (int32_t)str_mul);
            a.mov(x86::ecx, x86::eax);
            a.shr(x86::ecx, 16);
            a.xor_(x86::eax, x86::ecx);
            a.xor_(x86::byte_ptr(x86::rdi, x86::r8), x86::al);
            a.inc(x86::r8d);
            a.jmp(sbyte);
            a.bind(snext);
            a.add(x86::rsi, 12);
            a.inc(x86::r10d);
            a.cmp(x86::r10d, str_cnt);
            a.jb(sloop);
        }
        if (iat_cnt > 0) {
            a.lea(x86::rsi, x86::qword_ptr(x86::r11, (int32_t)iat_tbl_rva));
            a.xor_(x86::ebx, x86::ebx);                   // idx = 0
            asmjit::Label iloop = a.newLabel();
            a.bind(iloop);
            a.imul(x86::eax, x86::ebx, 0x9E3779B1u);
            a.xor_(x86::eax, (int32_t)tbl_key);
            a.rol(x86::eax, tbl_rot);
            a.imul(x86::eax, x86::eax, (int32_t)tbl_mul);
            a.mov(x86::edi, x86::dword_ptr(x86::rsi, 0)); // iat_rva
            a.xor_(x86::edi, x86::eax);
            a.mov(x86::ecx, x86::dword_ptr(x86::rsi, 4)); // fnv_hash
            a.xor_(x86::ecx, x86::eax);
            a.push(x86::rsi); a.push(x86::rdi); a.push(x86::rbx); a.push(x86::r11);
            a.call(resolver_lbl);
            a.pop(x86::r11); a.pop(x86::rbx); a.pop(x86::rdi); a.pop(x86::rsi);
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
        a.pop(x86::r11); a.pop(x86::rdi); a.pop(x86::rsi); a.pop(x86::rbx);
        a.pop(x86::r9); a.pop(x86::r8); a.pop(x86::rdx); a.pop(x86::rcx);
    }
    a.mov(x86::eax, x86::dword_ptr(x86::r11, (int32_t)hidden_off_rva)); // eax = enc
    a.xor_(x86::eax, (int32_t)k2);        //  = t2 + k1
    a.sub(x86::eax, (int32_t)k1);         //  = t2
    a.xor_(x86::eax, (int32_t)k2);        //  = t1
    a.sub(x86::eax, (int32_t)k1);         //  = rol(ep ^ k3, sa)
    a.ror(x86::eax, (uint8_t)sa);         //  = ep ^ k3
    a.xor_(x86::eax, (int32_t)k3);        //  = ep
    {
        asmjit::Label ok_ = a.newLabel();
        a.test(x86::eax, x86::eax);
        a.jnz(ok_);                       // self-check: entry RVA is never zero
        a.ud2();                          // decoy trap for wrong-guess tools
        a.bind(ok_);
    }
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE) {
        asmjit::Label dbg_ok = a.newLabel();
        asmjit::x86::Mem peb_mem = x86::qword_ptr(0x60);
        peb_mem.setSegment(x86::gs);
        a.mov(x86::r10, peb_mem);                                    // PEB
        a.movzx(x86::r10d, x86::byte_ptr(x86::r10, 2));            // BeingDebugged
        a.test(x86::r10d, x86::r10d);
        a.jz(dbg_ok);
        a.ud2();
        a.bind(dbg_ok);

        asmjit::Label ngf_ok = a.newLabel();
        a.mov(x86::r10, peb_mem);                                    // PEB
        a.mov(x86::r10d, x86::dword_ptr(x86::r10, 0xBC));            // NtGlobalFlag
        a.and_(x86::r10d, 0x70);
        a.jz(ngf_ok);
        a.ud2();
        a.bind(ngf_ok);
    }
    a.add(x86::rax, x86::r11);            // rax = image_base + ep
    a.jmp(x86::rax);
    if (iat_cnt > 0) {
        a.bind(resolver_lbl);
        asmjit::x86::Mem peb_m = x86::qword_ptr(0x60);
        peb_m.setSegment(x86::gs);
        a.mov(x86::rax, peb_m);
        a.mov(x86::rax, x86::qword_ptr(x86::rax, 0x18));
        a.mov(x86::rax, x86::qword_ptr(x86::rax, 0x20));
        a.mov(x86::rax, x86::qword_ptr(x86::rax));
        a.mov(x86::rax, x86::qword_ptr(x86::rax));
        a.mov(x86::r8,  x86::qword_ptr(x86::rax, 0x20));
        a.mov(x86::edx, x86::dword_ptr(x86::r8,  0x3C));
        a.add(x86::rdx, x86::r8);
        a.mov(x86::edx, x86::dword_ptr(x86::rdx, 0x88));
        a.add(x86::rdx, x86::r8);
        a.mov(x86::r9d, x86::dword_ptr(x86::rdx, 0x18));
        a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x20));
        a.add(x86::r10, x86::r8);
        asmjit::Label loop_n = a.newLabel(), not_found = a.newLabel(), hash_l = a.newLabel(), hash_done = a.newLabel();
        a.bind(loop_n);
        a.test(x86::r9d, x86::r9d);
        a.jz(not_found);
        a.dec(x86::r9d);
        a.mov(x86::r11d, x86::dword_ptr(x86::r10, x86::r9, 2));
        a.add(x86::r11, x86::r8);
        a.mov(x86::eax, 0x811C9DC5u);
        a.bind(hash_l);
        a.movzx(x86::esi, x86::byte_ptr(x86::r11));
        a.test(x86::esi, x86::esi);
        a.jz(hash_done);
        a.xor_(x86::eax, x86::esi);
        a.imul(x86::eax, x86::eax, 0x01000193u);
        a.inc(x86::r11);
        a.jmp(hash_l);
        a.bind(hash_done);
        a.cmp(x86::eax, x86::ecx);
        a.jne(loop_n);
        a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x24));
        a.add(x86::r10, x86::r8);
        a.movzx(x86::r9d, x86::word_ptr(x86::r10, x86::r9, 1));
        a.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x1C));
        a.add(x86::r10, x86::r8);
        a.mov(x86::eax, x86::dword_ptr(x86::r10, x86::r9, 2));
        a.add(x86::rax, x86::r8);
        a.ret();
        a.bind(not_found);
        a.xor_(x86::eax, x86::eax);
        a.ret();
    }

    const uint8_t*  sb = ch.textSection()->buffer().data();
    const size_t    ssz = ch.textSection()->buffer().size();
    memcpy(buf + stub_rva, sb, ssz);

    // Compute 32-bit FNV-1a integrity digest of the emitted .rsdata entry stub
    // so .textx functions can verify the stub has not been patched in memory.
    uint32_t stub_fnv = 0x811C9DC5u;
    for (size_t i = 0; i < ssz; ++i) {
        stub_fnv ^= sb[i];
        stub_fnv *= 0x01000193u;
    }
    if (hidden_off + 8 <= sec_keys->SizeOfRawData) {
        memcpy(buf + ndata_rva + hidden_off + 4, &stub_fnv, sizeof(stub_fnv));
    }

    opt->AddressOfEntryPoint = stub_rva;
    dbg_log("[dbg] layered entry: hidden_off=%u stub_size=%zu stub_fnv=0x%08X\n",
            hidden_off, ssz, stub_fnv);

    // Emit position-independent PEB + Export Table FNV-1a API resolver into .rsdata
    // (after the entry stub, before kNullUnwindOffset=256) so runtime checks can resolve
    // kernel32/ntdll APIs dynamically without static .idata entries.
    const uint32_t resolver_rva = stub_rva + (uint32_t)((ssz + 15) & ~15ull);
    if (resolver_rva + 96 <= sec_stub->VirtualAddress + 1024) {
        asmjit::CodeHolder rch;
        rch.init(rt.environment());
        asmjit::x86::Assembler ra(&rch);
        // uint64_t ent8_resolve_api(uint32_t fnv_hash_in_ecx)
        // Walks PEB -> Ldr -> InMemoryOrderModuleList -> 3rd entry (kernel32.dll) -> ExportDir
        asmjit::x86::Mem peb_m = x86::qword_ptr(0x60);
        peb_m.setSegment(x86::gs);
        ra.mov(x86::rax, peb_m);
        ra.mov(x86::rax, x86::qword_ptr(x86::rax, 0x18)); // Ldr
        ra.mov(x86::rax, x86::qword_ptr(x86::rax, 0x20)); // InMemoryOrderModuleList.Flink (exe)
        ra.mov(x86::rax, x86::qword_ptr(x86::rax));       // ntdll.dll
        ra.mov(x86::rax, x86::qword_ptr(x86::rax));       // kernel32.dll
        ra.mov(x86::r8,  x86::qword_ptr(x86::rax, 0x20)); // DllBase
        ra.mov(x86::edx, x86::dword_ptr(x86::r8,  0x3C)); // e_lfanew
        ra.add(x86::rdx, x86::r8);                        // IMAGE_NT_HEADERS64
        ra.mov(x86::edx, x86::dword_ptr(x86::rdx, 0x88)); // ExportDir RVA
        ra.add(x86::rdx, x86::r8);                        // IMAGE_EXPORT_DIRECTORY
        ra.mov(x86::r9d, x86::dword_ptr(x86::rdx, 0x18)); // NumberOfNames
        ra.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x20));// AddressOfNames RVA
        ra.add(x86::r10, x86::r8);
        asmjit::Label loop_n = ra.newLabel(), not_found = ra.newLabel(), hash_l = ra.newLabel(), hash_done = ra.newLabel();
        ra.bind(loop_n);
        ra.test(x86::r9d, x86::r9d);
        ra.jz(not_found);
        ra.dec(x86::r9d);
        ra.mov(x86::r11d, x86::dword_ptr(x86::r10, x86::r9, 2));
        ra.add(x86::r11, x86::r8);                        // name ptr
        ra.mov(x86::eax, 0x811C9DC5u);                    // FNV-1a basis
        ra.bind(hash_l);
        ra.movzx(x86::esi, x86::byte_ptr(x86::r11));
        ra.test(x86::esi, x86::esi);
        ra.jz(hash_done);
        ra.xor_(x86::eax, x86::esi);
        ra.imul(x86::eax, x86::eax, 0x01000193u);
        ra.inc(x86::r11);
        ra.jmp(hash_l);
        ra.bind(hash_done);
        ra.cmp(x86::eax, x86::ecx);
        ra.jne(loop_n);
        ra.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x24));// AddressOfNameOrdinals
        ra.add(x86::r10, x86::r8);
        ra.movzx(x86::r9d, x86::word_ptr(x86::r10, x86::r9, 1));
        ra.mov(x86::r10d, x86::dword_ptr(x86::rdx, 0x1C));// AddressOfFunctions
        ra.add(x86::r10, x86::r8);
        ra.mov(x86::eax, x86::dword_ptr(x86::r10, x86::r9, 2));
        ra.add(x86::rax, x86::r8);
        ra.ret();
        ra.bind(not_found);
        ra.xor_(x86::eax, x86::eax);
        ra.ret();
        const uint8_t* rb = rch.textSection()->buffer().data();
        const size_t   rsz = rch.textSection()->buffer().size();
        if (resolver_rva + rsz <= sec_stub->VirtualAddress + 1024) {
            memcpy(buf + resolver_rva, rb, rsz);
            if (hidden_off + 12 <= sec_keys->SizeOfRawData) {
                memcpy(buf + ndata_rva + hidden_off + 8, &resolver_rva, sizeof(resolver_rva));
            }
        }
    }
}
bool obfuscator::resolve_va_to_instr(uint64_t va,
                                     instruction_t** out_instr,
                                     function_t**    out_func)
{
    auto it = va_map.find(va);
    if (it == va_map.end())
        return false;
    int target_fid  = it->second.func_id;
    int target_slot = it->second.instr_slot;
    function_t* fp = nullptr;
    for (auto& fn : functions) {
        if (fn.func_id == target_fid) { fp = &fn; break; }
    }
    if (!fp || fp->has_jumptables)
        return false;
    uint64_t target_va = va;
    for (auto& ins : fp->instructions) {
        if (ins.runtime_address == target_va) {
            *out_instr = &ins;
            *out_func  = fp;
            return true;
        }
    }
    if (target_slot >= 0 && target_slot < (int)fp->instructions.size()) {
        *out_instr = &fp->instructions[target_slot];
        *out_func  = fp;
        return true;
    }
    return false;
}
static bool is_rust_stdlib_symbol(const string& n) {
    static const char* const kPrefixes[] = {
        "core::", "alloc::", "std::", "panic_unwind::", "panic_abort::",
        "gimli::", "addr2line::", "hashbrown::", "rustc_demangle::",
        "object::", "miniz_oxide::", "memchr::", "adler2::",
        "__rust_", "rust_eh_personality", "rust_begin_unwind",
        "_ZN4core", "_ZN5alloc", "_ZN3std", "_ZN12panic_unwind",
        "_ZN5gimli", "_ZN9addr2line", "_ZN9hashbrown", "_ZN14rustc_demangle"
    };
    for (const char* p : kPrefixes) {
        if (n.find(p) != string::npos)
            return true;
    }
    return false;
}

void obfuscator::mark_dispatch_tables() {
    const uint64_t image_base = (uint64_t)pe->buffer()->data();
    auto* txt = pe->section(".text");
    auto* opt = &pe->nt()->OptionalHeader;
    const uint32_t buf_size = (uint32_t)pe->buffer()->size();

    // Collect RVAs of functions that have .pdata/.xdata unwind metadata.
    // Our transforms (CFF/push-pop/dead-code/trampolines/relocations) are not
    // unwind-safe and can invalidate original unwind codes. Skip any function
    // that has pdata metadata to preserve SEH/C++ EH/Rust panic unwinding.
    unordered_set<uint32_t> pdata_func_rvas;
    unordered_set<uint32_t> eh_func_rvas;
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        const uint32_t pdata_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
        const uint32_t pdata_sz  = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        if (pdata_rva && pdata_sz) {
            const uint32_t n = pdata_sz / 12u;
            for (uint32_t i = 0; i < n; ++i) {
                if (pdata_rva + i * 12u + 12u > buf_size)
                    break;
                auto* e = reinterpret_cast<const uint32_t*>(pe->buffer()->data() + pdata_rva + i * 12u);
                uint32_t begin_rva  = e[0];
                uint32_t unwind_rva = e[2] & ~1u;
                if (begin_rva == 0)
                    continue;
                pdata_func_rvas.insert(begin_rva);
                if (unwind_rva == 0 || unwind_rva + 4u > buf_size)
                    continue;
                uint8_t flags = pe->buffer()->data()[unwind_rva] >> 3;
                if (flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER))
                    eh_func_rvas.insert(begin_rva);
            }
        }
    }

    const bool has_pdata_dir = (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION &&
                                opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size > 0 &&
                                opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress != 0);
    for (auto& fn : functions) {
        if (is_rust && is_rust_stdlib_symbol(fn.name)) {
            fn.has_jumptables = true;
            continue;
        }
        // Rust binaries rely heavily on unwind metadata/panic tables.
        // Skipping is the only safe default until full unwind rewriting exists.
        if (is_rust) {
            fn.has_jumptables = true;
            continue;
        }
        if (txt) {
            uint32_t fn_rva = txt->VirtualAddress + fn.offset;
            // Any function with unwind metadata is unsafe to relocate/transform.
            if (pdata_func_rvas.count(fn_rva) || eh_func_rvas.count(fn_rva)) {
                fn.has_jumptables = true;
                continue;
            }
            // x64 PE images with pdata expect unwind-correct codegen. Our current
            // transforms/relocation are not unwind-safe for arbitrary functions,
            // so skip all functions in pdata-bearing images to avoid crashes/corruption.
            // (Entry trampoline / import/string hiding still apply.)
            if (has_pdata_dir) {
                fn.has_jumptables = true;
                continue;
            }
        }
        for (const auto& ins : fn.instructions) {
            // Detect LLVM / Rust / Clang / MSVC indirect jump tables:
            //   - jmp reg  (e.g. LLVM lea rbx,[table]; movsxd rdx,[rbx+idx*4]; add rdx,rbx; jmp rdx)
            //   - jmp [base + idx*scale + disp] (any non-RIP-relative memory jmp)
            if (ins.zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JMP &&
                ins.zyinstr.info.operand_count_visible >= 1) {
                const auto& op0 = ins.zyinstr.operands[0];
                if (op0.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    fn.has_jumptables = true;
                    break;
                }
                if (op0.type == ZYDIS_OPERAND_TYPE_MEMORY &&
                    op0.mem.base != ZYDIS_REGISTER_RIP) {
                    fn.has_jumptables = true;
                    break;
                }
            }
            if (!ins.has_relative || ins.isjmpcall || ins.relative.size != 32)
                continue;
            uint64_t ea = ins.runtime_address
                          + (uint64_t)(int64_t)*(int32_t*)
                    (&ins.raw_bytes[ins.relative.offset])
                          + ins.zyinstr.info.length;
            if (ea == image_base) {
                fn.has_jumptables = true;
                break;
            }
        }
    }
}
bool obfuscator::index_reloc_refs() {
    mark_dispatch_tables();
    for (auto& fn : functions) {
        if (fn.has_jumptables)
            continue;
        for (auto& ins : fn.instructions) {
            if (!ins.has_relative)
                continue;
            if (ins.isjmpcall) {
                ZyanU64 abs = 0;
                if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
                        &ins.zyinstr.info, &ins.zyinstr.operands[0],
                        ins.runtime_address, &abs))) {
                    ins.relative.target_inst_id = -1;
                    continue;
                }
                instruction_t* tp{}; function_t* fp{};
                if (!resolve_va_to_instr(abs, &tp, &fp)) {
                    ins.relative.target_inst_id = -1;
                    continue;
                }
                ins.relative.target_inst_id = tp->inst_id;
                ins.relative.target_func_id = fp->func_id;
            } else {
                uint64_t ea = ins.runtime_address + ins.zyinstr.info.length;
                switch (ins.relative.size) {
                    case 8:  ea += (int64_t)*(int8_t *)(&ins.raw_bytes[ins.relative.offset]); break;
                    case 16: ea += (int64_t)*(int16_t*)(&ins.raw_bytes[ins.relative.offset]); break;
                    case 32: ea += (int64_t)*(int32_t*)(&ins.raw_bytes[ins.relative.offset]); break;
                }
                ins.location_of_data = ea;
            }
        }
    }
    return true;
}
void obfuscator::assign_vmoffsets(PIMAGE_SECTION_HEADER sec) {
    uint8_t* vm_base    = pe->buffer()->data();
    uint32_t sec_limit  = sec->SizeOfRawData;
    uint32_t consumed   = 0;
    int      n_overflow = 0;
    for (auto& fn : functions) {
        if (fn.has_jumptables)
            continue;
        uint32_t fn_bytes = 0;
        for (auto& ins : fn.instructions)
            fn_bytes += ins.zyinstr.info.length;
        if (consumed + fn_bytes > sec_limit) {
            println("[warn] assign_vmoffsets: section full (%u/%u bytes), "
                   "skipping '%s' (%u bytes)",
                   consumed, sec_limit, fn.name.c_str(), fn_bytes);
            fn.has_jumptables = true;
            ++n_overflow;
            continue;
        }
        uint32_t fn_start = sec->VirtualAddress + consumed;
        uint32_t byte_off = 0;
        for (auto& ins : fn.instructions) {
            ins.relocated_address = (uint64_t)vm_base + fn_start + byte_off;
            byte_off += ins.zyinstr.info.length;
        }
        consumed += byte_off;
    }
    total_size_used = consumed;
    dbg_log("[dbg] assign_vmoffsets: %u / %u bytes used in .textx (%d overflow-skipped)\n",
           consumed, sec_limit, n_overflow);
}
bool obfuscator::query_instr_by_id(int fid, int iid, instruction_t* out) {
    for (const auto& fn : functions) {
        if (fn.func_id != fid)
            continue;
        for (const auto& ins : fn.instructions) {
            if (ins.inst_id == iid) {
                *out = ins;
                return true;
            }
        }
        return false;
    }
    return false;
}
static uint16_t expand_cc_opcode(ZydisMnemonic mn) {
    if (mn == ZYDIS_MNEMONIC_JMP) return 0xE990;
    int idx = (int)mn - (int)ZYDIS_MNEMONIC_JB;
    if (idx < 0 || idx > 21) return 0;
    static const uint8_t cc[] = {
        2,6, 0xFF,0xFF,0xFF,0xFF, 12,14, 0xFF, 3,7,13,15,1,11,9,5,0,10, 0xFF,8,4
    };
    if (cc[idx] == 0xFF) return 0;
    return (uint16_t)((0x80 + cc[idx]) << 8 | 0x0F);
}
bool obfuscator::widen_short_branches(function_t* fn) {
    static constexpr int kMaxPasses = 8192;
    for (int pass = 0; pass < kMaxPasses; ++pass) {
        bool any_widened = false;
        for (auto it = fn->instructions.begin();
             it != fn->instructions.end(); ++it)
        {
            if (!it->isjmpcall || it->relative.target_inst_id == -1)
                continue;
            if (it->relative.size != 8)
                continue;
            instruction_t tgt{};
            if (!query_instr_by_id(it->relative.target_func_id,
                                   it->relative.target_inst_id, &tgt)) {
                continue;
            }
            int64_t dist = (int64_t)tgt.relocated_address
                         - (int64_t)it->relocated_address
                         - (int64_t)it->zyinstr.info.length;
            // Widen ALL rel8 branches unconditionally so that block reordering
            // (shuffle_basic_blocks) never produces out-of-range rel8.
            bool must_widen = true;
            if (it->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JRCXZ ||
                it->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JCXZ  ||
                it->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JECXZ) {
                if (dist >= -128 && dist <= 127)
                    must_widen = false;
            }
            if (!must_widen)
                continue;
            if (it->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JMP) {
                it->raw_bytes = { 0xE9, 0,0,0,0 };
                *(int32_t*)(&it->raw_bytes[1]) = (int32_t)dist;
                it->reload();
                for (auto jt = it; jt != fn->instructions.end(); ++jt)
                    jt->relocated_address += 3;
                any_widened = true;
            } else {
                uint16_t op = expand_cc_opcode(it->zyinstr.info.mnemonic);
                if (!op) {
                    bool expandable = (it->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JRCXZ ||
                                       it->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JCXZ  ||
                                       it->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JECXZ);
                    if (!expandable) {
                        println("[warn] widen: cannot expand %s in '%s' dist=%lld — skipped",
                               ZydisMnemonicGetString(it->zyinstr.info.mnemonic),
                               fn->name.c_str(), (long long)dist);
                        continue;
                    }
                    vector<uint8_t> short_bytes;
                    uint32_t orig_len = it->zyinstr.info.length;
                    for (uint32_t p = 0; p + 2 < orig_len; ++p)
                        short_bytes.push_back(it->raw_bytes[p]);
                    short_bytes.push_back(0xE3);
                    short_bytes.push_back(0x02);
                    size_t    idx       = distance(fn->instructions.begin(), it);
                    uint64_t  orig_addr = it->relocated_address;
                    int       tgt_iid   = it->relative.target_inst_id;
                    int       tgt_fid   = it->relative.target_func_id;
                    int       fid       = it->func_id;
                    int       orig_iid  = it->inst_id;
                    uint32_t  growth    = (uint32_t)(short_bytes.size() + 2 + 5) - orig_len;
                    instruction_t ins_short, ins_skip, ins_long;
                    ins_short.load(fid, short_bytes);
                    ins_short.inst_id      = orig_iid;
                    ins_short.has_relative = false;
                    ins_short.isjmpcall    = false;
                    ins_skip.load(fid, { 0xEB, 0x05 });
                    ins_skip.has_relative  = false;
                    ins_skip.isjmpcall     = false;
                    ins_long.load(fid, { 0xE9, 0x00, 0x00, 0x00, 0x00 });
                    ins_long.has_relative              = true;
                    ins_long.isjmpcall                 = true;
                    ins_long.relative.target_inst_id   = tgt_iid;
                    ins_long.relative.target_func_id   = tgt_fid;
                    ins_long.relative.offset            = 1;
                    ins_long.relative.size              = 32;
                    fn->instructions.erase(fn->instructions.begin() + (ptrdiff_t)idx);
                    fn->instructions.insert(fn->instructions.begin() + (ptrdiff_t)idx + 0, ins_short);
                    fn->instructions.insert(fn->instructions.begin() + (ptrdiff_t)idx + 1, ins_skip);
                    fn->instructions.insert(fn->instructions.begin() + (ptrdiff_t)idx + 2, ins_long);
                    fn->instructions[idx + 0].relocated_address = orig_addr;
                    fn->instructions[idx + 1].relocated_address = orig_addr + (uint32_t)short_bytes.size();
                    fn->instructions[idx + 2].relocated_address = orig_addr + (uint32_t)short_bytes.size() + 2;
                    for (size_t j = idx + 3; j < fn->instructions.size(); ++j)
                        fn->instructions[j].relocated_address += growth;
                    it = fn->instructions.begin() + (ptrdiff_t)idx;
                    any_widened = true;
                    continue;
                }
                it->raw_bytes.resize(6);
                *(uint16_t*)(it->raw_bytes.data()) = op;
                *(int32_t*)(&it->raw_bytes[2]) = (int32_t)dist;
                it->reload();
                for (auto jt = it; jt != fn->instructions.end(); ++jt)
                    jt->relocated_address += 4;
                any_widened = true;
            }
        }
        if (!any_widened)
            return true;
    }
    println("[warn] widen: pass limit (%d) reached in '%s' — proceeding anyway",
           kMaxPasses, fn->name.c_str());
    return true;
}
bool obfuscator::fixup_all_branches() {
    int skipped = 0;
    for (auto& fn : functions) {
        if (fn.has_jumptables)
            continue;
        if (!widen_short_branches(&fn)) {
            println("[warn] fixup_all_branches: giving up on '%s' — will skip its obfuscation",
                   fn.name.c_str());
            fn.has_jumptables = true;
            ++skipped;
        }
    }
    if (skipped)
        println("[warn] fixup_all_branches: %d function(s) skipped due to branch fixup errors",
               skipped);
    return true;
}
bool obfuscator::patch_vmcode(PIMAGE_SECTION_HEADER sec) {
    assign_vmoffsets(sec);
    auto write_disp = [](vector<uint8_t>& rb, uint32_t off,
                         uint32_t width, int64_t disp) -> bool {
        switch (width) {
            case 8:  *(int8_t* )(&rb[off]) = (int8_t )disp; return true;
            case 16: *(int16_t*)(&rb[off]) = (int16_t)disp; return true;
            case 32: *(int32_t*)(&rb[off]) = (int32_t)disp; return true;
            default: return false;
        }
    };
    int patch_fn_idx = 0;
    for (auto& fn : functions) {
        if (fn.has_jumptables)
            continue;
        if (patch_fn_idx % 200 == 0) {
            dbg_log("[dbg] patch_vmcode: fn %d '%s' (%zu instrs)\n",
                   patch_fn_idx, fn.name.c_str(), fn.instructions.size());
            fflush(stdout);
        }
        ++patch_fn_idx;
        for (auto& ins : fn.instructions) {
            if (ins.zyinstr.info.length == 0 || ins.relocated_address == 0)
                continue;
            if (ins.runtime_address == 0 && ins.relative.target_inst_id == -1) {
                memcpy((void*)ins.relocated_address,
                       ins.raw_bytes.data(), ins.zyinstr.info.length);
                continue;
            }
            if (!ins.has_relative) {
                memcpy((void*)ins.relocated_address,
                       ins.raw_bytes.data(), ins.zyinstr.info.length);
                continue;
            }
            int64_t new_disp = 0;
            if (ins.isjmpcall) {
                if (ins.relative.target_inst_id == -1) {
                    uint64_t orig_ea = ins.runtime_address + ins.zyinstr.info.length;
                    switch (ins.relative.size) {
                        case 8:  orig_ea += (int64_t)*(int8_t* )(&ins.raw_bytes[ins.relative.offset]); break;
                        case 16: orig_ea += (int64_t)*(int16_t*)(&ins.raw_bytes[ins.relative.offset]); break;
                        case 32: orig_ea += (int64_t)*(int32_t*)(&ins.raw_bytes[ins.relative.offset]); break;
                        default: {
                            memcpy((void*)ins.relocated_address,
                                   ins.raw_bytes.data(), ins.zyinstr.info.length);
                            continue;
                        }
                    }
                    new_disp = (int64_t)(orig_ea
                                         - ins.relocated_address
                                         - ins.zyinstr.info.length);
                } else {
                    instruction_t tgt{};
                    if (!query_instr_by_id(ins.relative.target_func_id,
                                           ins.relative.target_inst_id, &tgt)) {
                        memcpy((void*)ins.relocated_address,
                               ins.raw_bytes.data(), ins.zyinstr.info.length);
                        continue;
                    }
                    uint64_t tgt_va;
                    if (ins.relative.size == 32 && tgt.is_first_instruction)
                        tgt_va = tgt.runtime_address;
                    else
                        tgt_va = tgt.relocated_address;
                    new_disp = (int64_t)(tgt_va
                                         - ins.relocated_address
                                         - ins.zyinstr.info.length);
                }
            } else {
                new_disp = (int64_t)(ins.location_of_data
                                     - ins.relocated_address
                                     - ins.zyinstr.info.length);
            }
            if (ins.relative.size == 32 && ins.isjmpcall && ins.relative.target_inst_id != -1) {
                instruction_t chk_tgt{};
                if (query_instr_by_id(ins.relative.target_func_id,
                                      ins.relative.target_inst_id, &chk_tgt)) {
                    if (!chk_tgt.is_first_instruction) {
                        uint64_t computed_target = ins.relocated_address + ins.zyinstr.info.length + new_disp;
                        uint8_t* buf = pe->buffer()->data();
                        uint64_t sec_start = (uint64_t)buf + sec->VirtualAddress;
                        uint64_t sec_end   = sec_start + sec->SizeOfRawData;
                        if (computed_target < sec_start || computed_target >= sec_end) {
                            println("[patch_vmcode] fn '%s': BAD DISP for non-first tgt: "
                                   "ins_ra=0x%llX new_disp=%lld computed_target=0x%llX "
                                   "tgt_ra=0x%llX (fid=%d tid=%d)",
                                   fn.name.c_str(),
                                   (unsigned long long)ins.relocated_address,
                                   (long long)new_disp,
                                   (unsigned long long)computed_target,
                                   (unsigned long long)chk_tgt.relocated_address,
                                   ins.relative.target_func_id, ins.relative.target_inst_id);
                            fflush(stdout);
                        }
                    }
                }
            }
            if (!write_disp(ins.raw_bytes, ins.relative.offset,
                            ins.relative.size, new_disp)) {
                memcpy((void*)ins.relocated_address,
                       ins.raw_bytes.data(), ins.zyinstr.info.length);
                continue;
            }
            memcpy((void*)ins.relocated_address,
                   ins.raw_bytes.data(), ins.zyinstr.info.length);
        }
    }
    return true;
}
void obfuscator::emit_trampolines(PIMAGE_SECTION_HEADER sec) {
    auto* nt_hdr = pe->nt();
    auto* sh     = IMAGE_FIRST_SECTION(nt_hdr);
    int   nsec   = nt_hdr->FileHeader.NumberOfSections;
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
        if (min_sec_va != UINT32_MAX &&
            min_sec_va < nt_hdr->OptionalHeader.SizeOfHeaders)
        {
            dbg_log("[dbg] Reducing SizeOfHeaders: 0x%08X → 0x%08X\n",
                   nt_hdr->OptionalHeader.SizeOfHeaders, min_sec_va);
            nt_hdr->OptionalHeader.SizeOfHeaders = min_sec_va;
        }
    }
    {
        auto* fh  = &nt_hdr->FileHeader;
        auto* opt = &nt_hdr->OptionalHeader;
        fh->Characteristics &= ~(uint16_t)0x1000u;
        // Preserve DYNAMIC_BASE (0x0040) and HIGH_ENTROPY_VA (0x0020) for full ASLR
        // on both EXEs and DLLs; clear FORCE_INTEGRITY / NX_COMPAT-conflicts / NO_SEH.
        constexpr uint16_t kClearDll =
            0x0080u
          | 0x4000u
          | 0x0200u;
        opt->DllCharacteristics &= ~kClearDll;
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_SECURITY) {
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 0;
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size            = 0;
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT) {
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].VirtualAddress = 0;
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].Size            = 0;
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG) {
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0;
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size            = 0;
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
            // Keep .reloc live for ASLR on both EXEs and DLLs, neutralizing only
            // entries pointing into relocated/poisoned .text function bodies.
            auto* txt_sec = pe->section(".text");
            uint32_t rel_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
            uint32_t rel_sz  = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
            auto*    buf     = pe->buffer()->data();
            uint32_t bsz     = (uint32_t)pe->buffer()->size();
            if (txt_sec && rel_rva && rel_sz && rel_rva + rel_sz <= bsz) {
                vector<pair<uint32_t, uint32_t>> poisoned;
                for (const auto& fn : functions) {
                    if (fn.has_jumptables || fn.offset == (uint32_t)-1 || fn.instructions.empty())
                        continue;
                    uint32_t s = txt_sec->VirtualAddress + fn.offset;
                    uint32_t e = s + fn.size;
                    poisoned.emplace_back(s, e);
                }
                uint32_t pos = 0;
                int neutralized = 0;
                while (pos + sizeof(IMAGE_BASE_RELOCATION) <= rel_sz) {
                    auto* blk = reinterpret_cast<IMAGE_BASE_RELOCATION*>(buf + rel_rva + pos);
                    if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
                        pos + blk->SizeOfBlock > rel_sz)
                        break;
                    uint32_t count = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                    auto* entries = reinterpret_cast<uint16_t*>(blk + 1);
                    for (uint32_t ei = 0; ei < count; ++ei) {
                        uint16_t val = entries[ei];
                        uint16_t typ = val >> 12;
                        if (typ == IMAGE_REL_BASED_ABSOLUTE)
                            continue;
                        uint32_t rva = blk->VirtualAddress + (val & 0x0FFFu);
                        for (const auto& pr : poisoned) {
                            if (rva >= pr.first && rva < pr.second) {
                                entries[ei] = 0; // IMAGE_REL_BASED_ABSOLUTE (no-op)
                                ++neutralized;
                                break;
                            }
                        }
                    }
                    pos += blk->SizeOfBlock;
                }
                dbg_log("[dbg] ASLR .reloc preserved (%d poisoned .text entries neutralized)\n",
                        neutralized);
            }
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
            uint32_t lc_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
            uint32_t lc_sz  = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
            auto*    buf    = pe->buffer()->data();
            uint32_t bsz    = (uint32_t)pe->buffer()->size();
            if (lc_rva && lc_rva + lc_sz <= bsz) {
                auto zero_u64 = [&](uint32_t off) {
                    if (lc_rva + off + 8 <= bsz)
                        *reinterpret_cast<uint64_t*>(buf + lc_rva + off) = 0;
                };
                auto zero_u32 = [&](uint32_t off) {
                    if (lc_rva + off + 4 <= bsz)
                        *reinterpret_cast<uint32_t*>(buf + lc_rva + off) = 0;
                };
                zero_u32(0x78);
                zero_u64(0x68);
                zero_u64(0x70);
                zero_u64(0x58);
                zero_u64(0x60);
                zero_u32(0x90);
                zero_u32(0x94);
                zero_u32(0x98);
                zero_u64(0xB0);
                zero_u64(0xB8);
                dbg_log("[dbg] LoadConfig GuardFlags and CFG tables zeroed\n");
            }
        }
        dbg_log("[dbg] PE headers sanitized:\n");
        dbg_log("       FileHeader.Characteristics now: 0x%04X (IMAGE_FILE_SYSTEM cleared)\n",
               fh->Characteristics);
        dbg_log("       DllCharacteristics now:         0x%04X (DYNAMIC_BASE + HIGH_ENTROPY_VA + GUARD_CF cleared)\n",
               opt->DllCharacteristics);
        dbg_log("       SizeOfHeaders:                  0x%08X\n", opt->SizeOfHeaders);
        dbg_log("       .reloc dir zeroed (no relocation pass)\n");
        fflush(stdout);
    }
    auto* txt  = pe->section(".text");
    if (!txt) {
        println("[error] emit_trampolines: .text section not found!");
        return;
    }
    auto*    base       = pe->buffer()->data();
    uint32_t buf_size   = (uint32_t)pe->buffer()->size();
    int      n_written  = 0;
    int      n_skipped  = 0;
    for (const auto& fn : functions) {
        if (fn.has_jumptables || fn.offset == (uint32_t)-1)
            continue;
        if (fn.instructions.empty()) {
            ++n_skipped;
            continue;
        }
        uint64_t first_reloc = fn.instructions.front().relocated_address;
        if (first_reloc == 0) {
            println("[warn] emit_trampolines: '%s' has zero relocated_address — skipped",
                   fn.name.c_str());
            ++n_skipped;
            continue;
        }
        uint32_t src_rva = txt->VirtualAddress + fn.offset;
        uint32_t dst_rva = (uint32_t)(first_reloc - (uint64_t)base);
        if (src_rva + 5 > buf_size) {
            println("[warn] emit_trampolines: '%s' src_rva=0x%08X out of buffer — skipped",
                   fn.name.c_str(), src_rva);
            ++n_skipped;
            continue;
        }
        if (dst_rva >= buf_size) {
            println("[warn] emit_trampolines: '%s' dst_rva=0x%08X out of buffer — skipped",
                   fn.name.c_str(), dst_rva);
            ++n_skipped;
            continue;
        }
        int32_t disp = (int32_t)(dst_rva - src_rva - 5);
        uint32_t poison_end = src_rva + fn.size;
        if (poison_end > buf_size)
            poison_end = buf_size;
        for (uint32_t i = src_rva + 5; i < poison_end; ++i)
            base[i] = (uint8_t)(rand() % 256);
        base[src_rva] = 0xE9;
        *(int32_t*)(base + src_rva + 1) = disp;
        ++n_written;
    }
    dbg_log("[dbg] emit_trampolines: %d trampolines written, %d skipped\n",
           n_written, n_skipped);
}
void obfuscator::emit_textx_pdata(PIMAGE_SECTION_HEADER sec_code,
                                   PIMAGE_SECTION_HEADER sec_stub)
{
    auto*    buf      = pe->buffer()->data();
    auto*    nt       = pe->nt();
    auto*    opt      = &nt->OptionalHeader;
    uint32_t buf_size = (uint32_t)pe->buffer()->size();
    if (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE) {
        dbg_log("[dbg] emit_textx_pdata: skipped (NATIVE subsystem — kernel image)\n");
        return;
    }
    unordered_map<uint32_t, uint32_t> orig_unwind;
    auto* txt = pe->section(".text");
    if (txt &&
        opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        uint32_t old_pdata_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
        uint32_t old_pdata_sz  = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        if (old_pdata_rva && old_pdata_sz) {
            uint32_t n = old_pdata_sz / 12;
            for (uint32_t i = 0; i < n; ++i) {
                if (old_pdata_rva + i * 12 + 12 > buf_size)
                    break;
                auto* e = reinterpret_cast<uint32_t*>(buf + old_pdata_rva + i * 12);
                orig_unwind[e[0]] = e[2];
            }
        }
    }
    dbg_log("[dbg] emit_textx_pdata: loaded %zu original .pdata entries\n",
           orig_unwind.size());
    // Reserve the first 256 bytes of .rsdata for the entry decryptor stub
    // (inject_entry_trampoline writes ~60 bytes at offset 0) so null_unwind_rva
    // and the merged .pdata table never collide with stub code.
    constexpr uint32_t kNullUnwindOffset = 1024u;
    constexpr uint32_t kPdataOffset      = 1032u;
    uint32_t null_unwind_rva = sec_stub->VirtualAddress + kNullUnwindOffset;
    if (null_unwind_rva + 4 > buf_size) {
        println("[warn] emit_textx_pdata: no space for null UNWIND_INFO — skipped");
        return;
    }
    buf[null_unwind_rva + 0] = 0x01;
    buf[null_unwind_rva + 1] = 0x00;
    buf[null_unwind_rva + 2] = 0x00;
    buf[null_unwind_rva + 3] = 0x00;
    struct PdataEntry { uint32_t begin_rva, end_rva, unwind_rva; };
    vector<PdataEntry> entries;
    entries.reserve(functions.size() + 4096);
    {
        uint32_t old_rva = 0, old_sz = 0;
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            old_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
            old_sz  = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        }
        uint32_t orig_count = 0;
        if (old_rva && old_sz) {
            uint32_t n = old_sz / 12;
            for (uint32_t i = 0; i < n; ++i) {
                if (old_rva + i * 12 + 12 > buf_size)
                    break;
                auto* e = reinterpret_cast<uint32_t*>(buf + old_rva + i * 12);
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
        if (fn.has_jumptables || fn.instructions.empty())
            continue;
        uint64_t first_addr = fn.instructions.front().relocated_address;
        const auto& last_i  = fn.instructions.back();
        if (first_addr == 0 || last_i.relocated_address == 0)
            continue;
        if (last_i.zyinstr.info.length == 0)
            continue;
        uint32_t begin_rva = (uint32_t)(first_addr               - (uint64_t)buf);
        uint32_t end_rva   = (uint32_t)(last_i.relocated_address  - (uint64_t)buf)
                           + (uint32_t)last_i.zyinstr.info.length;
        if (begin_rva < sec_code->VirtualAddress ||
            end_rva   > sec_code->VirtualAddress + sec_code->SizeOfRawData) continue;
        uint32_t unwind_rva = null_unwind_rva;
        if (txt) {
            auto uit = orig_unwind.find(txt->VirtualAddress + fn.offset);
            if (uit != orig_unwind.end() && uit->second != 0)
                unwind_rva = uit->second;
        }
        entries.push_back({begin_rva, end_rva, unwind_rva});
        ++textx_count;
    }
    dbg_log("[dbg] emit_textx_pdata: added %u .textx entries (NULL UNWIND_INFO)\n",
           textx_count);
    // Emit standalone realistic decoy x64 functions at the tail of .textx and
    // register valid .pdata RUNTIME_FUNCTION entries so static disassemblers
    // (IDA/Ghidra/Binary Ninja) discover convincing cross-calling decoy bodies.
    {
        mt19937 decoy_rng(random_device{}());
        uint32_t cursor = (total_size_used + 15u) & ~15u;
        uint32_t sec_limit = sec_code->SizeOfRawData;
        vector<uint32_t> decoy_rvas;
        constexpr int kNumDecoys = 24;
        int emitted_decoys = 0;
        for (int di = 0; di < kNumDecoys; ++di) {
            asmjit::CodeHolder ch;
            ch.init(rt.environment());
            x86::Assembler a(&ch);
            asmjit::Label loop_lbl = a.newLabel();
            asmjit::Label alt_lbl  = a.newLabel();
            asmjit::Label done_lbl = a.newLabel();

            uint32_t k1 = decoy_rng() | 1u;
            uint32_t k2 = decoy_rng();
            uint8_t  r1 = (uint8_t)(1u + (decoy_rng() % 31u));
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
                uint32_t cur_rva  = sec_code->VirtualAddress + cursor;
                uint32_t call_off = (uint32_t)ch.textSection()->buffer().size();
                uint32_t tgt_rva  = decoy_rvas[decoy_rng() % decoy_rvas.size()];
                int32_t  rel32    = (int32_t)(tgt_rva - (cur_rva + call_off + 5u));
                uint8_t  call_ins[5] = { 0xE8, 0, 0, 0, 0 };
                memcpy(call_ins + 1, &rel32, 4);
                a.embed(call_ins, 5);
            }
            a.add(x86::rsp, 0x30);
            a.pop(x86::rbp);
            a.ret();

            const auto& cbuf = ch.textSection()->buffer();
            uint32_t fsz = (uint32_t)cbuf.size();
            if (fsz == 0 || cursor + fsz > sec_limit)
                break;
            uint32_t begin_rva = sec_code->VirtualAddress + cursor;
            uint32_t end_rva   = begin_rva + fsz;
            if (end_rva > buf_size)
                break;
            memcpy(buf + begin_rva, cbuf.data(), fsz);
            entries.push_back({ begin_rva, end_rva, null_unwind_rva });
            decoy_rvas.push_back(begin_rva);
            cursor = (cursor + fsz + 15u) & ~15u;
            ++emitted_decoys;
        }
        if (cursor > total_size_used)
            total_size_used = cursor;
        dbg_log("[dbg] emit_textx_pdata: emitted %d standalone decoy functions\n",
                emitted_decoys);
    }
    sort(entries.begin(), entries.end(),
              [](const PdataEntry& a, const PdataEntry& b) {
                  return a.begin_rva < b.begin_rva;
              });
    uint32_t pdata_rva = sec_stub->VirtualAddress + kPdataOffset;
    uint32_t max_cap   = (sec_stub->SizeOfRawData > kPdataOffset)
                       ? (sec_stub->SizeOfRawData - kPdataOffset) / 12 : 0;
    if (max_cap == 0) {
        println("[warn] emit_textx_pdata: no space in .rsdata — skipped");
        return;
    }
    uint32_t count = 0;
    for (const auto& e : entries) {
        if (count >= max_cap) {
            println("[warn] emit_textx_pdata: capacity exhausted at %u — increase .rsdata", count);
            break;
        }
        auto* p = reinterpret_cast<uint32_t*>(buf + pdata_rva + count * 12);
        p[0] = e.begin_rva; p[1] = e.end_rva; p[2] = e.unwind_rva;
        ++count;
    }
    if (count == 0) { println("[warn] emit_textx_pdata: no entries written"); return; }
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = pdata_rva;
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size           = count * 12;
    }
    dbg_log("[dbg] emit_textx_pdata: wrote %u merged entries (null_unwind=0x%08X "
           "pdata=0x%08X cap=%u)\n", count, null_unwind_rva, pdata_rva, max_cap);
    fflush(stdout);
}
void obfuscator::run_semantic_scan() {
    auto* sec = pe->section(".text");
    if (!sec)
        return;
    const uint8_t* txt_base = pe->buffer()->data() + sec->VirtualAddress;
    int n_ok = 0, n_crypto = 0, n_skip = 0, n_cfg_large = 0;
    int total_bbs      = 0;
    int total_instrs   = 0;
    int total_loops    = 0;
    int total_merges   = 0;
    int total_phi_nodes= 0;
    int total_ssa_defs = 0;
    int total_consts   = 0;
    int total_callsites= 0;
    int fns_with_loops = 0;
    struct FnStat {
        string name;
        uint64_t    rva      = 0;
        int         blocks   = 0;
        int         instrs   = 0;
        int         callees  = 0;
        int         consts   = 0;
    };
    vector<FnStat> fn_stats;
    fn_stats.reserve(functions.size());
    auto t_start = chrono::high_resolution_clock::now();
    for (auto& fn : functions) {
        if (fn.size > 32768) { ++n_skip; ++n_cfg_large; continue; }
        if (fn.has_jumptables || fn.size < 8) { ++n_skip; continue; }
        uint64_t base_rva = (uint64_t)sec->VirtualAddress + fn.offset;
        auto fa = analyze_function_ent8(txt_base + fn.offset, fn.size, base_rva);
        if (!fa.valid) { ++n_skip; continue; }
        if ((int)fa.blocks.size() > 2000) { ++n_skip; continue; }
        if (fa.profile.is_crypto_func) {
            fn.movobf          = true;
            fn.antidisassembly = true;
            ++n_crypto;
        }
        if (fa.profile.intensity >= 8 && fa.merge_count > 0)
            fn.antidisassembly = true;
        int nb = (int)fa.blocks.size();
        total_bbs    += nb;
        total_instrs += fa.total_instrs;
        total_loops  += fa.loop_count;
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
        for (auto& ins : fn.instructions)
            if (ins.zyinstr.info.mnemonic == ZYDIS_MNEMONIC_CALL)
                ++callees;
        total_callsites += callees;
        fn_stats.push_back({ fn.name,
                             (uint64_t)sec->VirtualAddress + fn.offset,
                             nb, fa.total_instrs, callees, fa.crypto_count });
        // println("  [ent8] %-40s  intensity=%d  bb=%-4d  loops=%d  merges=%d  consts=%d%s",
        //        fn.name.c_str(),
        //        fa.profile.intensity, nb,
        //        fa.loop_count, fa.merge_count, fa.crypto_count,
        //        fa.profile.is_crypto_func ? "  [CRYPTO]" : "");
        func_analyses[fn.func_id] = move(fa);
        ++n_ok;
    }
    auto t_end   = chrono::high_resolution_clock::now();
    double ms    = chrono::duration<double, milli>(t_end - t_start).count();
    println("\n=== Statistics ===");
    println("  Functions analysed:     %d",   n_ok);
    println("  CFG skipped (>32K):     %d",   n_cfg_large);
    println("  SSA skipped (>2k bb):   %d",   n_skip - n_cfg_large);
    if (n_ok > 0) {
        println("  Basic blocks:           %-6d (avg %.1f/fn)",
               total_bbs,    (double)total_bbs    / n_ok);
        println("  Instructions:           %-6d (avg %.1f/fn)",
               total_instrs, (double)total_instrs / n_ok);
    }
    println("  Functions with loops:   %d (%.1f%%)",
           fns_with_loops, n_ok ? 100.0 * fns_with_loops / n_ok : 0.0);
    println("  Natural loops:          %d",   total_loops);
    println("  SSA phi nodes:          %d",   total_phi_nodes);
    println("  SSA definitions:        %d",   total_ssa_defs);
    println("  Crypto constants:       %d",   total_consts);
    println("  Call sites:             %d",   total_callsites);
    println("  Total wall time:        %.2f ms\n", ms);
    sort(fn_stats.begin(), fn_stats.end(),
              [](const FnStat& a, const FnStat& b){ return a.blocks > b.blocks; });
    println("Top 5 largest functions:");
    for (int i = 0; i < min(5, (int)fn_stats.size()); ++i) {
        auto& fs = fn_stats[i];
        println("  %-38s  RVA=%08llX  blocks=%-4d  instrs=%-5d  callees=%-3d  consts=%d",
               fs.name.c_str(), (unsigned long long)fs.rva,
               fs.blocks, fs.instrs, fs.callees, fs.consts);
    }
    println("");
    // println("[ent8] Analyzed %d / %d functions (%d crypto, %d skipped)",
    //        n_ok, (int)functions.size(), n_crypto, n_skip);
}
void obfuscator::run(PIMAGE_SECTION_HEADER sec_code,
                     PIMAGE_SECTION_HEADER sec_keys,
                     PIMAGE_SECTION_HEADER sec_stub,
                     bool patch_ep) {
    _set_se_translator([](unsigned int code, EXCEPTION_POINTERS*) {
        throw runtime_error("SEH exception (0x" + to_string(code) + ")");
    });
    if (!index_reloc_refs())
        throw runtime_error("couldn't index relative references");
    auto* opt = &pe->nt()->OptionalHeader;
    bool is_kernel = (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE);
    const bool kernel_disable_cff_large = true;
    const size_t kernel_cff_instr_limit = 2000;
    const int progress_interval = 100;
    if (is_kernel) {
        dbg_log("[dbg] Kernel binary detected (NATIVE subsystem)\n");
    } else {
        dbg_log("[dbg] Userland binary detected\n");
    }
    if (is_kernel && kernel_disable_cff_large) {
        dbg_log("[dbg] Kernel CFF guard: skip flatten when instrs >= %zu\n", kernel_cff_instr_limit);
    }
    run_semantic_scan();
    println("OBFUSCATING: %i\n", (int)functions.size());
    auto* text_sec = pe->section(".text");
    const uint32_t original_ep_rva = pe->nt()->OptionalHeader.AddressOfEntryPoint;
    const bool ep_in_text = text_sec &&
        original_ep_rva >= text_sec->VirtualAddress &&
        original_ep_rva <  text_sec->VirtualAddress + text_sec->Misc.VirtualSize;
    const uint32_t ep_text_off = ep_in_text ? (original_ep_rva - text_sec->VirtualAddress) : 0;
    bool ep_focus_announced = false;
    bool ep_function_found = false;
    int cnt_cff         = 0;
     int cnt_opaque      = 0;
     int cnt_dead        = 0;
      int cnt_fake_dep    = 0;
      int cnt_fake_call_graph = 0;
      int cnt_fake_ctrl   = 0;
     int cnt_reg_pressure = 0;
     int cnt_loop_obf    = 0;
      int cnt_data_corrupt = 0;
      int cnt_dead_aa      = 0;
      int cnt_mov         = 0;
     int cnt_add         = 0;
     int cnt_sub         = 0;
     int cnt_neg         = 0;
     int cnt_not         = 0;
     int cnt_incdec      = 0;
     int cnt_xor         = 0;
     int cnt_and         = 0;
     int cnt_or          = 0;
      int cnt_mba_ops     = 0;
      int cnt_vm_ops      = 0;
      int cnt_lea         = 0;
     int cnt_push        = 0;
     int cnt_pop         = 0;
     int cnt_junk        = 0;
     int cnt_widen       = 0;
     int cnt_ff          = 0;
     int cnt_mem_fence   = 0;
     int cnt_integrity   = 0;
     int cnt_timing      = 0;
     int cnt_canary      = 0;
     int cnt_cfi         = 0;
     int cnt_anti_patch  = 0;
     int cnt_poly_inst  = 0;
     int cnt_anti_disasm = 0;
     int cnt_push_expand  = 0;
     int cnt_pop_expand   = 0;
     int cnt_shuffle        = 0;
     int cnt_junk_splice   = 0;
     int cnt_interleave        = 0;
     int cnt_cmov             = 0;
     int cnt_division_opaque  = 0;
     int cnt_advanced_opaque  = 0;
     int cnt_branch_poison    = 0;
     int cnt_spurious_seh     = 0;
int cnt_fns_done    = 0;
    dbg_log("[dbg] obfuscation loop: starting (%zu functions)\n", functions.size());
    for (auto func = functions.begin(); func != functions.end(); ++func) {
        if (func->has_jumptables)
            continue;
        ++cnt_fns_done;
        const char* phase = "init";
        if (cnt_fns_done <= 3 || (cnt_fns_done % progress_interval) == 0) {
            dbg_log("[dbg] obf progress: fn %d/%zu '%s' (%zu instrs)\n",
                cnt_fns_done, functions.size(), func->name.c_str(), func->instructions.size());
            fflush(stdout);
        }
        try {
        fflush(stdout);
        phase = "analysis_lookup";
        const FuncAnalysis* fa = nullptr;
        {
            auto it = func_analyses.find(func->func_id);
            if (it != func_analyses.end())
                fa = &it->second;
        }
        bool is_ep_function = ep_in_text &&
            func->offset <= ep_text_off &&
            ep_text_off < (func->offset + func->size);
        if (is_ep_function)
            ep_function_found = true;
        int ep_block_id = -1;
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
                if (!ep_focus_announced) {
                    dbg_log("[EP-FOCUS] fn='%s' ep_rva=0x%08X block=%d focus_blocks=%d\n",
                        func->name.c_str(), original_ep_rva, ep_block_id, (int)ep_focus_blocks.size());
                    ep_focus_announced = true;
                }
            }
        }
        phase = "prepass";
        bool complex_fn = false;
        if (is_rust && fa) {
            auto it = func_analyses.find(func->func_id);
            if (it != func_analyses.end() && (int)it->second.blocks.size() > 30)
                complex_fn = true;
        }
        if (fa)
        {
            const uint64_t buf_base = (uint64_t)pe->buffer()->data();
            for (auto ins = func->instructions.begin();
                 ins != func->instructions.end(); ++ins)
            {
                if (ins->runtime_address == 0)
                    continue;
                const InstrInfo* ii = fa->get(ins->runtime_address - buf_base);
                if (!ii)
                    continue;
                if (fa && fa->profile.do_opaque_pred && !ii->dead_in.empty()) {
                    const bool ep_focus = is_ep_function && ep_focus_blocks.count(ii->block_id) != 0;
                    if (ep_focus) {
                        if (insert_opaque_predicate(func, ins, *ii))
                            ++cnt_opaque;
                        if (ii->is_merge_point && insert_opaque_predicate(func, ins, *ii))
                            ++cnt_opaque;
                    } else if (complex_fn ? OBF_GATE(20) : OBF_GATE(2)) {
                        if (insert_opaque_predicate(func, ins, *ii))
                            ++cnt_opaque;
                    }
                }
            }
        }
        phase = "cff";
        if (func->ctfflattening) {
            flatten_control_flow(func);
            ++cnt_cff;
        }
        phase = "mutation_loop";
        if (!complex_fn) {
        for (auto ins = func->instructions.begin();
             ins != func->instructions.end(); ++ins)
        {
            if (ins->runtime_address == 0)
                continue;
            bool _mangled = false;
            const auto mnem = ins->zyinstr.info.mnemonic;
            const bool fragile_point =
                mnem == ZYDIS_MNEMONIC_CALL || mnem == ZYDIS_MNEMONIC_JMP ||
                mnem == ZYDIS_MNEMONIC_RET  ||
                mnem == ZYDIS_MNEMONIC_PUSH || mnem == ZYDIS_MNEMONIC_POP  ||
                mnem == ZYDIS_MNEMONIC_LEAVE || mnem == ZYDIS_MNEMONIC_ENTER;
            const uint64_t buf_base = (uint64_t)pe->buffer()->data();
            const InstrInfo* ii = fa ? fa->get(ins->runtime_address - buf_base) : nullptr;
            if (func->mutateobf && OBF_GATE(10))
                if (polymorphic_instruction(func, ins))
                    ++cnt_poly_inst;
            if (func->antidisassembly) {
                if (!ins->isjmpcall && ins->raw_bytes[0] == 0xFF)
                    if (mangle_ff(func, ins))
                        ++cnt_ff;
                if (OBF_GATE(4))
                    if (insert_memory_fence(func, ins))
                        ++cnt_mem_fence;
            }
            if (fa && func->antidisassembly && ii) {
                if ((complex_fn ? OBF_GATE(200) : OBF_GATE(4)) && inject_garbage_junk(func, ins, *ii))
                    ++cnt_junk;
                if ((complex_fn ? OBF_GATE(200) : OBF_GATE(4)) && inject_register_confusion(func, ins, *ii))
                    ++cnt_anti_disasm;
                if ((complex_fn ? OBF_GATE(200) : OBF_GATE(4)) && inject_fake_control_flow(func, ins, *ii))
                    ++cnt_fake_ctrl;
            }
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_PUSH
                && OBF_GATE(3))
                if (mangle_push(func, ins))
                    ++cnt_push_expand;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_POP
                && OBF_GATE(3))
                if (mangle_pop(func, ins))
                    ++cnt_pop_expand;
            if (fa && func->mutateobf && !fragile_point && ii
                && (complex_fn ? OBF_GATE(200) : OBF_GATE(100)))
                if (inject_dead_code(func, ins, *ii))
                    ++cnt_dead;
            if (fa && func->mutateobf && ii
                && (complex_fn ? OBF_GATE(200) : OBF_GATE(50)))
                if (obfuscate_loop_instr(func, ins, *ii))
                    ++cnt_loop_obf;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_MOV
                && OBF_GATE(2))
                if (mangle_mov(func, ins))
                    ++cnt_mov;
            if (func->leaobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_LEA
                && OBF_GATE(2))
                if (mangle_lea(func, ins))
                    ++cnt_lea;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_XOR
                && OBF_GATE(2))
                if (mangle_xor(func, ins))
                    ++cnt_xor;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_AND
                && OBF_GATE(2))
                if (mangle_and(func, ins))
                    ++cnt_and;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_OR
                && OBF_GATE(2))
                if (mangle_or(func, ins))
                    ++cnt_or;
            if (fa && func->antidisassembly && ii
                && (complex_fn ? OBF_GATE(120) : OBF_GATE(12)))
                if (inject_code_integrity_check(func, ins, *ii))
                    ++cnt_integrity;
            if (fa && func->antidisassembly && ii
                && (complex_fn ? OBF_GATE(150) : OBF_GATE(18)))
                if (insert_timing_check(func, ins, *ii))
                    ++cnt_timing;
            if (fa && func->antidisassembly && ii
                && (complex_fn ? OBF_GATE(140) : OBF_GATE(15)))
                if (insert_stack_canary(func, ins, *ii))
                    ++cnt_canary;
            if (fa && func->antidisassembly && ii
                && (complex_fn ? OBF_GATE(150) : OBF_GATE(18)))
                if (insert_control_flow_guard(func, ins, *ii))
                    ++cnt_cfi;
            if (fa && func->antidisassembly && ii
                && (complex_fn ? OBF_GATE(160) : OBF_GATE(20)))
                if (insert_anti_patch_trap(func, ins, *ii))
                    ++cnt_anti_patch;
            if (fa && func->antidisassembly && ii
                && (complex_fn ? OBF_GATE(160) : OBF_GATE(22)))
                if (insert_data_corruption_trap(func, ins, *ii))
                    ++cnt_data_corrupt;

            if (fa && func->mutateobf && ii
                && (complex_fn ? OBF_GATE(200) : OBF_GATE(50)))
                if (inject_fake_dependency(func, ins, *ii))
                    ++cnt_fake_dep;
            if (fa && func->antidisassembly && ii
                && (complex_fn ? OBF_GATE(200) : OBF_GATE(50)))
                if (inject_fake_control_dependence(func, ins, *ii))
                    ++cnt_fake_dep;
            if (func->antidisassembly && OBF_GATE(10))
                if (widen_cf_noise(func, ins))
                    ++cnt_widen;
            if (fa && func->mutateobf && ii
                && (complex_fn ? OBF_GATE(200) : OBF_GATE(60)))
                if (manipulate_register_pressure(func, ins, *ii))
                    ++cnt_reg_pressure;
            if (fa && func->mutateobf && ii
                && (complex_fn ? OBF_GATE(200) : OBF_GATE(20)))
                if (insert_dead_code_anti_analysis(func, ins, *ii))
                    ++cnt_dead_aa;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_ADD
                && ins->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER
                && OBF_GATE(2))
                if (mba_mutate_add(func, ins))
                    ++cnt_mba_ops;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_SUB
                && ins->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER
                && OBF_GATE(2))
                if (mba_mutate_sub(func, ins))
                    ++cnt_mba_ops;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_XOR
                && ins->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER
                && OBF_GATE(2))
                if (mba_mutate_xor(func, ins))
                    ++cnt_mba_ops;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_AND
                && ins->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER
                && OBF_GATE(2))
                if (mba_mutate_and(func, ins))
                    ++cnt_mba_ops;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_OR
                && ins->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER
                && OBF_GATE(2))
                if (mba_mutate_or(func, ins))
                    ++cnt_mba_ops;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_IMUL
                && OBF_GATE(2))
                if (mba_mutate_imul(func, ins))
                    ++cnt_mba_ops;
            if (func->mutateobf && !complex_fn && !func->is_virtualized && OBF_GATE(15))
                if (vm_virtualize_sequence(func, ins))
                    ++cnt_vm_ops;
            // NEW transforms
            if (func->antidisassembly && OBF_GATE(5))
                if (splice_junk(func, ins))
                    ++cnt_junk_splice;
            if (func->antidisassembly && OBF_GATE(20))
                if (interleave_instructions(func, ins))
                    ++cnt_interleave;
            if (func->mutateobf && OBF_GATE(30)) {
                if (transform_to_cmov(func, ins))
                    ++cnt_cmov;
            }
            if (fa && func->mutateobf && ii && (complex_fn ? OBF_GATE(200) : OBF_GATE(30)))
                if (insert_division_opaque(func, ins, *ii))
                    ++cnt_division_opaque;
            if (fa && func->mutateobf && ii && (complex_fn ? OBF_GATE(200) : OBF_GATE(40)))
                if (insert_advanced_opaque(func, ins, *ii))
                    ++cnt_advanced_opaque;
            if (fa && func->antidisassembly && ii && OBF_GATE(50))
                if (insert_branch_predictor_poison(func, ins, *ii))
                    ++cnt_branch_poison;
        }
        }
        if (func->mutateobf && !complex_fn &&
            (func->name == "main" || func->name == "wmain" ||
             func->name == "WinMain" || func->name == "wWinMain" ||
             func->name == "DllMain" || func->name.rfind("ent8_vm_", 0) == 0)) {
            if (vm_virtualize_function(func))
                ++cnt_vm_ops;
        }
        if (fa && func->mutateobf && !complex_fn) {
            if (inject_fake_call_graph(func))
                ++cnt_fake_call_graph;
        }
        } catch (const exception& ex) {
            dbg_log("[warn] obfuscation exception in fn '%s' phase=%s: %s\n",
                func->name.c_str(), phase, ex.what());
            func->has_jumptables = true;
            continue;
        } catch (...) {
            dbg_log("[warn] obfuscation exception in fn '%s' phase=%s: unknown\n",
                func->name.c_str(), phase);
            func->has_jumptables = true;
            continue;
        }
    }
    dbg_log("[dbg] obfuscation loop: completed (%d processed)\n", cnt_fns_done);
    fflush(stdout);
    dbg_log("[EP-FOCUS] ep_rva=0x%08X in_text=%d func_found=%d\n",
        original_ep_rva, ep_in_text ? 1 : 0, ep_function_found ? 1 : 0);
    assign_vmoffsets(sec_code);
    println("\njoined");
    if (!fixup_all_branches())
        throw runtime_error("couldn't convert relative jmps");
    println("\npassed"); fflush(stdout);

    // Block shuffle: reorder basic blocks for output polymorphism
    for (auto func = functions.begin(); func != functions.end(); ++func) {
        if (func->has_jumptables || func->instructions.size() >= 5000)
            continue;
        const FuncAnalysis* fa = nullptr;
        {
            auto it = func_analyses.find(func->func_id);
            if (it != func_analyses.end())
                fa = &it->second;
        }
        if (shuffle_basic_blocks(func, fa))
            ++cnt_shuffle;
    }
    dbg_log("[dbg] shuffle_basic_blocks: %d functions shuffled\n", cnt_shuffle);

    // Post-loop per-function transforms
    for (auto func = functions.begin(); func != functions.end(); ++func) {
        if (func->has_jumptables)
            continue;
        const FuncAnalysis* fa = nullptr;
        {
            auto it = func_analyses.find(func->func_id);
            if (it != func_analyses.end())
                fa = &it->second;
        }

    }

    dbg_log("[dbg] patch_vmcode: starting...\n"); fflush(stdout);
    if (!patch_vmcode(sec_code))
        throw runtime_error("couldn't apply relocs");
    dbg_log("[dbg] patch_vmcode: done. total_size_used=%u\n", total_size_used); fflush(stdout);
    dbg_log("[dbg] emit_trampolines: starting...\n"); fflush(stdout);
    emit_trampolines(sec_code);
    dbg_log("[dbg] emit_trampolines: done.\n"); fflush(stdout);
    dbg_log("[dbg] emit_textx_pdata: starting...\n"); fflush(stdout);
    emit_textx_pdata(sec_code, sec_stub);
    dbg_log("[dbg] emit_textx_pdata: done.\n"); fflush(stdout);
    if (patch_ep) {
        dbg_log("[dbg] inject_entry_trampoline: starting...\n"); fflush(stdout);
        inject_entry_trampoline(sec_keys, sec_stub);
        dbg_log("[dbg] inject_entry_trampoline: done.\n"); fflush(stdout);
    }
    {
        auto* nt  = pe->nt();
        auto* opt = &nt->OptionalHeader;
        dbg_log("[dbg] PE headers:\n");
        dbg_log("       Machine=0x%04X  Subsystem=%u  EP_RVA=0x%08X\n",
               nt->FileHeader.Machine, opt->Subsystem, opt->AddressOfEntryPoint);
        dbg_log("       SizeOfImage=0x%08X  SizeOfHeaders=0x%08X  CheckSum=0x%08X\n",
               opt->SizeOfImage, opt->SizeOfHeaders, opt->CheckSum);
        dbg_log("       SectionAlignment=0x%X  FileAlignment=0x%X\n",
               opt->SectionAlignment, opt->FileAlignment);
        dbg_log("       Sections (%d):\n", nt->FileHeader.NumberOfSections);
        auto* sh = IMAGE_FIRST_SECTION(nt);
        for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            char name[9] = {}; memcpy(name, sh[i].Name, 8);
            dbg_log("         [%d] %-8s  VA=0x%08X  VSize=0x%08X  RawPtr=0x%08X  RawSize=0x%08X  Char=0x%08X\n",
                   i, name,
                   sh[i].VirtualAddress, sh[i].Misc.VirtualSize,
                   sh[i].PointerToRawData, sh[i].SizeOfRawData,
                   sh[i].Characteristics);
        }
    }
    dbg_log("\n=== Obfuscation Summary ===\n");
    dbg_log("  Functions processed:      %d\n",  cnt_fns_done);
    dbg_log("  CFF applied:              %d\n",  cnt_cff);
    dbg_log("  Opaque predicates:        %d\n",  cnt_opaque);
    dbg_log("  Dead injections:          %d\n",  cnt_dead);
    dbg_log("  Fake dependency inj:     %d\n",  cnt_fake_dep);
    dbg_log("  Fake call graph inj:     %d\n",  cnt_fake_call_graph);
     dbg_log("  Fake ctrl dependence:     %d\n",  cnt_fake_ctrl);
     dbg_log("  Register pressure:        %d\n",  cnt_reg_pressure);
     dbg_log("  Loop obfuscations:        %d\n",  cnt_loop_obf);
     dbg_log("  Data corruption traps:    %d\n", cnt_data_corrupt);
     dbg_log("  Dead-code anti-analysis:  %d\n", cnt_dead_aa);
     dbg_log("  XOR manglings:            %d\n",  cnt_xor);
     dbg_log("  AND manglings:            %d\n",  cnt_and);
     dbg_log("  OR  manglings:            %d\n",  cnt_or);
     dbg_log("  MBA operations (safe algebraic wrappers): %d\n", cnt_mba_ops);
     dbg_log("  VM virtualized ops:     %d\n", cnt_vm_ops);
     dbg_log("  PUSH expansions:          %d\n",  cnt_push);
    dbg_log("  POP  expansions:          %d\n",  cnt_pop);
    dbg_log("  Junk splices:             %d\n",  cnt_junk);
    dbg_log("  Anti-disasm insertions:   %d\n",  cnt_widen);
    dbg_log("  FF manglings:            %d\n", cnt_ff);
    dbg_log("  Memory fences:           %d\n", cnt_mem_fence);
    dbg_log("  Code integrity checks:   %d\n", cnt_integrity);
    dbg_log("  Timing checks:           %d\n", cnt_timing);
    dbg_log("  Stack canaries:         %d\n", cnt_canary);
    dbg_log("  Control flow guards:     %d\n", cnt_cfi);
    dbg_log("  Anti-patch traps:       %d\n", cnt_anti_patch);
    dbg_log("  Polymorphic instr:      %d\n", cnt_poly_inst);
    dbg_log("  Anti-disasm tricks:     %d\n", cnt_anti_disasm);
    dbg_log("  PUSH expansions:        %d\n", cnt_push_expand);
    dbg_log("  POP  expansions:        %d\n", cnt_pop_expand);
    dbg_log("  Junk splices (NEW):     %d\n", cnt_junk_splice);
    dbg_log("  Interleave (NEW):       %d\n", cnt_interleave);
    dbg_log("  CMOV transforms:        %d\n", cnt_cmov);
    dbg_log("  Division opaque:        %d\n", cnt_division_opaque);
    dbg_log("  Advanced opaque:        %d\n", cnt_advanced_opaque);
    dbg_log("  Branch poison:          %d\n", cnt_branch_poison);
}
uint32_t obfuscator::get_added_size() { return total_size_used; }
vector<obfuscator::instruction_t>
obfuscator::disassemble_blob(const uint8_t* buf, uint32_t len) {
    vector<instruction_t> out;
    uint32_t off = 0;
    ZydisDisassembledInstruction z{};
    while (ZYAN_SUCCESS(ZydisDisassembleIntel(
            ZYDIS_MACHINE_MODE_LONG_64,
            (ZyanU64)(buf + off), buf + off, len - off, &z)))
    {
        instruction_t ins;
        ins.load(-1, z, (uint64_t)(buf + off));
        out.push_back(move(ins));
        off += out.back().zyinstr.info.length;
    }
    return out;
}
static bool is_branch_or_call(ZydisDecodedInstruction instr) {
    auto m = instr.mnemonic;
    return (m >= ZYDIS_MNEMONIC_JB   && m <= ZYDIS_MNEMONIC_JLE) ||
           (m >= ZYDIS_MNEMONIC_JNB  && m <= ZYDIS_MNEMONIC_JZ)  ||
            m == ZYDIS_MNEMONIC_JMP  || m == ZYDIS_MNEMONIC_CALL;
}
void obfuscator::instruction_t::parse_reloc_field() {
    if (!(zyinstr.info.attributes & ZYDIS_ATTRIB_IS_RELATIVE)) {
        has_relative    = false;
        relative.offset = 0;
        relative.size   = 0;
        return;
    }
    has_relative = true;
    isjmpcall    = is_branch_or_call(zyinstr.info);
    ZydisInstructionSegments segs{};
    ZydisGetInstructionSegments(&zyinstr.info, &segs);
    for (uint8_t o = 0; o < zyinstr.info.operand_count; ++o) {
        const auto& op = zyinstr.operands[o];
        if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
            for (uint8_t s = 0; s < segs.count; ++s) {
                if (segs.segments[s].type == ZYDIS_INSTR_SEGMENT_IMMEDIATE) {
                    relative.offset = zyinstr.info.raw.imm->offset;
                    relative.size   = zyinstr.info.raw.imm->size;
                    return;
                }
            }
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY
            && op.mem.base == ZYDIS_REGISTER_RIP) {
            for (uint8_t s = 0; s < segs.count; ++s) {
                if (segs.segments[s].type == ZYDIS_INSTR_SEGMENT_DISPLACEMENT) {
                    relative.offset = zyinstr.info.raw.disp.offset;
                    relative.size   = zyinstr.info.raw.disp.size;
                    return;
                }
            }
        }
    }
}
void obfuscator::instruction_t::load(int fid, vector<uint8_t> data) {
    inst_id   = instruction_id++;
    func_id   = fid;
    raw_bytes = move(data);
    ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64,
                          (ZyanU64)raw_bytes.data(), raw_bytes.data(), raw_bytes.size(), &zyinstr);
    parse_reloc_field();
}
void obfuscator::instruction_t::load(int fid,
                                     ZydisDisassembledInstruction z,
                                     uint64_t va)
{
    inst_id = instruction_id++;
    func_id = fid;
    zyinstr = z;
    raw_bytes.resize(zyinstr.info.length);
    memcpy(raw_bytes.data(), (const void*)va, zyinstr.info.length);
    parse_reloc_field();
}
void obfuscator::instruction_t::reload() {
    ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64,
                          (ZyanU64)raw_bytes.data(), raw_bytes.data(), raw_bytes.size(), &zyinstr);
    parse_reloc_field();
}
void obfuscator::instruction_t::print() {
    char buf[256];
    ZydisFormatterFormatInstruction(
            &zy_formatter, &zyinstr.info, zyinstr.operands,
            zyinstr.info.operand_count, buf, sizeof(buf), runtime_address, ZYAN_NULL);
    puts(buf);
}

bool obfuscator::transform_to_cmov(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    auto mn = instr_iter->zyinstr.info.mnemonic;
    if (mn == ZYDIS_MNEMONIC_RET || mn == ZYDIS_MNEMONIC_CALL ||
        mn == ZYDIS_MNEMONIC_JMP || instr_iter->isjmpcall) return false;
    if (!OBF_GATE(10))
        return false;
    auto dead_list = RegSet();
    bool instr_uses_r11 = false, instr_uses_r10 = false;
    for (uint32_t i = 0; i < instr_iter->zyinstr.info.operand_count; ++i) {
        auto& op = instr_iter->zyinstr.operands[i];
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
    asmjit::CodeHolder ch; ch.init(rt.environment());
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asm_dest);
    uint64_t magic = ((uint64_t)rand() << 32) | (uint64_t)rand();
    a.mov(asm_dest, (int64_t)magic);
    switch (rand() % 4) {
    case 0: a.cmovz (asm_dest, asm_dest); a.cmovnz(asm_dest, asm_dest); break;
    case 1: a.cmovs (asm_dest, asm_dest); a.cmovns(asm_dest, asm_dest); break;
    case 2: a.cmovc (asm_dest, asm_dest); a.cmovnc(asm_dest, asm_dest); break;
    case 3: a.cmovo (asm_dest, asm_dest); a.cmovno(asm_dest, asm_dest); break;
    }
    a.pop(asm_dest);
    a.popfq();
    const uint8_t* sb  = ch.textSection()->buffer().data();
    const size_t   ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::insert_fake_induction(
    vector<obfuscator::function_t>::iterator& func_iter,
    const InstrInfo& info)
{
    if (!info.is_loop_body)
        return false;
    if (!OBF_GATE(8))
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list.size() > 1 ? dead_list[1] : dead_list[0];
    if (rd == rs)
        return false;
    auto asmd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmd.isValid() || !asms.isValid())
        return false;
    if (!asmd.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(rand() % 0x400000);
    uint32_t fake_bound = (uint32_t)(rand() % 0x1000000 + 1000);
    asmjit::CodeHolder ch; ch.init(rt.environment());
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmd);
    a.push(asms);
    a.xor_(asmd, asmd);
    a.mov(asms, asmd);
    a.inc(asms);
    a.xor_(asmd, (int64_t)k1);
    a.xor_(asmd, (int64_t)k1);
    a.cmp(asms, (int64_t)fake_bound);
    a.pop(asms);
    a.pop(asmd);
    a.popfq();
    const uint8_t* sb  = ch.textSection()->buffer().data();
    const size_t   ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    auto insert_pos = func_iter->instructions.end();
    insert_pos = func_iter->instructions.insert(insert_pos, jit.begin(), jit.end());
    return true;
}
bool obfuscator::inject_fake_control_dependence(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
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
    int32_t k1 = (int32_t)(rand() % 0x10000);
    asmjit::CodeHolder ch; ch.init(rt.environment());
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd);
    a.mov(asmrd, asms);
    a.add(asmrd, (int64_t)k1);
    a.test(asmrd, asmrd);
    a.pop(asmrd);
    a.popfq();
    const uint8_t* sb  = ch.textSection()->buffer().data();
    const size_t   ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::manipulate_register_pressure(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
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
    int32_t k1 = (int32_t)(rand() % 0x10000);
    asmjit::CodeHolder ch; ch.init(rt.environment());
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
    const uint8_t* sb  = ch.textSection()->buffer().data();
    const size_t   ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::insert_memory_fence(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    static const uint8_t fence_table[][3] = {
        { 0x0F, 0xAE, 0xF0 }, { 0x0F, 0xAE, 0xE8 }, { 0x0F, 0xAE, 0xF8 }
    };
    int count = 2 + rand() % 2;
    for (int i = 0; i < count; i++) {
        const auto& fb = fence_table[rand() % 3];
        instruction_t fence_ins;
        fence_ins.load(func_iter->func_id, vector<uint8_t>(fb, fb + 3));
        fence_ins.runtime_address = 0;
        instr_iter = func_iter->instructions.insert(instr_iter, fence_ins);
        ++instr_iter;
    }
    return true;
}
bool obfuscator::inject_fake_dependency(
    vector<obfuscator::function_t>::iterator& func_iter,
    vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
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
    int32_t k1 = (int32_t)(rand() % 0x400000);
    int32_t k2 = (int32_t)(rand() % 0x400000);
    asmjit::CodeHolder ch; ch.init(rt.environment());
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
    const uint8_t* sb  = ch.textSection()->buffer().data();
    const size_t   ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}