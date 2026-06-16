#include "ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
#include <iostream>
#include <bit>
#include <set>
#include <chrono>
#include <algorithm>
#include <string>
#include <intrin.h>
#include <eh.h>
ZydisFormatter formatter;
ZydisDecoder   decoder;
int obfuscator::instruction_id    = 0;
int obfuscator::function_iterator = 0;
obfuscator::obfuscator(PeFile* pe) : pe(pe) {
    if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder,
                                       ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64)))
        throw std::runtime_error("decoder init failed");
    if (!ZYAN_SUCCESS(ZydisFormatterInit(&formatter, ZYDIS_FORMATTER_STYLE_INTEL)))
        throw std::runtime_error("formatter init failed");
}
void obfuscator::register_function_table(std::vector<pdbparser::sym_func> syms) {
    auto* sec = pe->section(".text");
    if (!sec) throw std::runtime_error("no .text section");
    std::set<uint32_t> seen_rvas;
    for (auto& sym : syms) {
        if (!sym.obfuscate)           continue;
        if (sym.size < 5)             continue;
        if (!seen_rvas.insert(sym.offset).second) continue;
        const uint8_t* fn_base =
                pe->buffer()->data() + sec->VirtualAddress + sym.offset;
        function_t fn(function_iterator++, sym.name, sym.offset, sym.size);
        fn.ctfflattening  = sym.ctfflattening;
        fn.movobf         = sym.movobf;
        fn.mutateobf      = sym.mutateobf;
        fn.leaobf         = sym.leaobf;
        fn.antidisassembly= sym.antidisassembly;
        ZydisDisassembledInstruction z{};
        uint32_t cursor = 0;
        bool first      = true;
        while (ZYAN_SUCCESS(ZydisDisassembleIntel(
                ZYDIS_MACHINE_MODE_LONG_64,
                (ZyanU64)(fn_base + cursor),
                fn_base + cursor, sym.size - cursor, &z)))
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
            fn.instructions.push_back(std::move(ins));
            cursor += fn.instructions.back().zyinstr.info.length;
        }
        if (fn.instructions.empty()) fn.has_jumptables = true;
        functions.push_back(std::move(fn));
    }
    const uint32_t ep_rva = pe->nt()->OptionalHeader.AddressOfEntryPoint;
    if (ep_rva >= sec->VirtualAddress && ep_rva < sec->VirtualAddress + sec->Misc.VirtualSize) {
        const uint32_t ep_off = ep_rva - sec->VirtualAddress;
        if (!seen_rvas.count(ep_off)) {
            const uint8_t* fn_base = pe->buffer()->data() + sec->VirtualAddress + ep_off;
            const uint32_t max_len = std::min<uint32_t>(0x400, sec->Misc.VirtualSize - ep_off);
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
                fn.instructions.push_back(std::move(ins));
                cursor += fn.instructions.back().zyinstr.info.length;
                const auto m = fn.instructions.back().zyinstr.info.mnemonic;
                if (m == ZYDIS_MNEMONIC_RET || m == ZYDIS_MNEMONIC_JMP)
                    break;
            }
            if (!fn.instructions.empty()) {
                fn.size = cursor;
                functions.push_back(std::move(fn));
                dbg_log("[EP-FALLBACK] injected synthetic EP function at RVA 0x%08X (%u bytes, %zu instrs)\n",
                    ep_rva, cursor, functions.back().instructions.size());
            }
        }
    }
}
void obfuscator::inject_entry_trampoline(PIMAGE_SECTION_HEADER sec_keys,
                                         PIMAGE_SECTION_HEADER sec_stub)
{
    uint8_t*  buf       = pe->buffer()->data();
    uint32_t  orig_ep   = pe->nt()->OptionalHeader.AddressOfEntryPoint;
    uint32_t  ts        = pe->nt()->FileHeader.TimeDateStamp;
    uint32_t  key       = (uint32_t)pe->nt()->OptionalHeader.SizeOfStackCommit;
    uint32_t enc_ep = _rotl(orig_ep, ts) ^ key;
    memcpy(buf + sec_keys->VirtualAddress, &enc_ep, sizeof(enc_ep));
    uint32_t stub_rva  = sec_stub->VirtualAddress;
    uint32_t ndata_rva = sec_keys->VirtualAddress;
    uint32_t sub_imm   = stub_rva + 5;
    uint8_t  ror_cnt   = (uint8_t)(ts & 0x1F);
    uint8_t  stub[38];
    stub[0]=0xE8; stub[1]=0x00; stub[2]=0x00; stub[3]=0x00; stub[4]=0x00;
    stub[5]=0x41; stub[6]=0x5B;
    stub[7]=0x49; stub[8]=0x81; stub[9]=0xEB;
    memcpy(&stub[10], &sub_imm, 4);
    stub[14]=0x45; stub[15]=0x8B; stub[16]=0x93;
    memcpy(&stub[17], &ndata_rva, 4);
    stub[21]=0x41; stub[22]=0x81; stub[23]=0xF2;
    memcpy(&stub[24], &key, 4);
    stub[28]=0x41; stub[29]=0xC1; stub[30]=0xCA; stub[31]=ror_cnt;
    stub[32]=0x4D; stub[33]=0x03; stub[34]=0xD3;
    stub[35]=0x41; stub[36]=0xFF; stub[37]=0xE2;
    memcpy(buf + stub_rva, stub, sizeof(stub));
    pe->nt()->OptionalHeader.AddressOfEntryPoint = stub_rva;
}
bool obfuscator::resolve_va_to_instr(uint64_t va,
                                     instruction_t** out_instr,
                                     function_t**    out_func)
{
    auto it = va_map.find(va);
    if (it == va_map.end()) return false;
    int target_fid  = it->second.func_id;
    int target_slot = it->second.instr_slot;
    function_t* fp = nullptr;
    for (auto& fn : functions) {
        if (fn.func_id == target_fid) { fp = &fn; break; }
    }
    if (!fp || fp->has_jumptables) return false;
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
void obfuscator::mark_dispatch_tables() {
    const uint64_t image_base = (uint64_t)pe->buffer()->data();
    for (auto& fn : functions) {
        for (const auto& ins : fn.instructions) {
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
        if (fn.has_jumptables) continue;
        for (auto& ins : fn.instructions) {
            if (!ins.has_relative) continue;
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
        if (fn.has_jumptables) continue;
        uint32_t fn_bytes = 0;
        for (auto& ins : fn.instructions)
            fn_bytes += ins.zyinstr.info.length;
        if (consumed + fn_bytes > sec_limit) {
            printf("[warn] assign_vmoffsets: section full (%u/%u bytes), "
                   "skipping '%s' (%u bytes)\n",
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
        if (fn.func_id != fid) continue;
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
    switch (mn) {
        case ZYDIS_MNEMONIC_JNBE:  return 0x870F;
        case ZYDIS_MNEMONIC_JB:    return 0x820F;
        case ZYDIS_MNEMONIC_JBE:   return 0x860F;
        case ZYDIS_MNEMONIC_JL:    return 0x8C0F;
        case ZYDIS_MNEMONIC_JLE:   return 0x8E0F;
        case ZYDIS_MNEMONIC_JNB:   return 0x830F;
        case ZYDIS_MNEMONIC_JNL:   return 0x8D0F;
        case ZYDIS_MNEMONIC_JNLE:  return 0x8F0F;
        case ZYDIS_MNEMONIC_JNO:   return 0x810F;
        case ZYDIS_MNEMONIC_JNP:   return 0x8B0F;
        case ZYDIS_MNEMONIC_JNS:   return 0x890F;
        case ZYDIS_MNEMONIC_JNZ:   return 0x850F;
        case ZYDIS_MNEMONIC_JO:    return 0x800F;
        case ZYDIS_MNEMONIC_JP:    return 0x8A0F;
        case ZYDIS_MNEMONIC_JS:    return 0x880F;
        case ZYDIS_MNEMONIC_JZ:    return 0x840F;
        case ZYDIS_MNEMONIC_JMP:   return 0xE990;
        default:                   return 0;
    }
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
                        printf("[warn] widen: cannot expand %s in '%s' dist=%lld — skipped\n",
                               ZydisMnemonicGetString(it->zyinstr.info.mnemonic),
                               fn->name.c_str(), (long long)dist);
                        continue;
                    }
                    std::vector<uint8_t> short_bytes;
                    uint32_t orig_len = it->zyinstr.info.length;
                    for (uint32_t p = 0; p + 2 < orig_len; ++p)
                        short_bytes.push_back(it->raw_bytes[p]);
                    short_bytes.push_back(0xE3);
                    short_bytes.push_back(0x02);
                    size_t    idx       = std::distance(fn->instructions.begin(), it);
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
    printf("[warn] widen: pass limit (%d) reached in '%s' — proceeding anyway\n",
           kMaxPasses, fn->name.c_str());
    return true;
}
bool obfuscator::fixup_all_branches() {
    int skipped = 0;
    for (auto& fn : functions) {
        if (fn.has_jumptables) continue;
        if (!widen_short_branches(&fn)) {
            printf("[warn] fixup_all_branches: giving up on '%s' — will skip its obfuscation\n",
                   fn.name.c_str());
            fn.has_jumptables = true;
            ++skipped;
        }
    }
    if (skipped)
        printf("[warn] fixup_all_branches: %d function(s) skipped due to branch fixup errors\n",
               skipped);
    return true;
}
bool obfuscator::patch_vmcode(PIMAGE_SECTION_HEADER sec) {
    assign_vmoffsets(sec);
    auto write_disp = [](std::vector<uint8_t>& rb, uint32_t off,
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
        if (fn.has_jumptables) continue;
        if (patch_fn_idx % 200 == 0) {
            dbg_log("[dbg] patch_vmcode: fn %d '%s' (%zu instrs)\n",
                   patch_fn_idx, fn.name.c_str(), fn.instructions.size());
            fflush(stdout);
        }
        ++patch_fn_idx;
        for (auto& ins : fn.instructions) {
            if (ins.zyinstr.info.length == 0 || ins.relocated_address == 0) continue;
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
                            printf("[patch_vmcode] fn '%s': BAD DISP for non-first tgt: "
                                   "ins_ra=0x%llX new_disp=%lld computed_target=0x%llX "
                                   "tgt_ra=0x%llX (fid=%d tid=%d)\n",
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
        constexpr uint16_t kClearDll =
            0x0080u
          | 0x4000u
          | 0x0200u
          | 0x0040u
          | 0x0020u;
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
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress = 0;
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size            = 0;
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
        printf("[error] emit_trampolines: .text section not found!\n");
        return;
    }
    auto*    base       = pe->buffer()->data();
    uint32_t buf_size   = (uint32_t)pe->buffer()->size();
    int      n_written  = 0;
    int      n_skipped  = 0;
    for (const auto& fn : functions) {
        if (fn.has_jumptables || fn.offset == (uint32_t)-1) continue;
        if (fn.instructions.empty()) {
            ++n_skipped;
            continue;
        }
        uint64_t first_reloc = fn.instructions.front().relocated_address;
        if (first_reloc == 0) {
            printf("[warn] emit_trampolines: '%s' has zero relocated_address — skipped\n",
                   fn.name.c_str());
            ++n_skipped;
            continue;
        }
        uint32_t src_rva = txt->VirtualAddress + fn.offset;
        uint32_t dst_rva = (uint32_t)(first_reloc - (uint64_t)base);
        if (src_rva + 5 > buf_size) {
            printf("[warn] emit_trampolines: '%s' src_rva=0x%08X out of buffer — skipped\n",
                   fn.name.c_str(), src_rva);
            ++n_skipped;
            continue;
        }
        if (dst_rva >= buf_size) {
            printf("[warn] emit_trampolines: '%s' dst_rva=0x%08X out of buffer — skipped\n",
                   fn.name.c_str(), dst_rva);
            ++n_skipped;
            continue;
        }
        int32_t disp = (int32_t)(dst_rva - src_rva - 5);
        uint32_t poison_end = src_rva + fn.size;
        if (poison_end > buf_size) poison_end = buf_size;
        for (uint32_t i = src_rva + 5; i < poison_end; ++i)
            base[i] = (uint8_t)(rand() % 255 + 1);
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
    std::unordered_map<uint32_t, uint32_t> orig_unwind;
    auto* txt = pe->section(".text");
    if (txt &&
        opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        uint32_t old_pdata_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
        uint32_t old_pdata_sz  = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        if (old_pdata_rva && old_pdata_sz) {
            uint32_t n = old_pdata_sz / 12;
            for (uint32_t i = 0; i < n; ++i) {
                if (old_pdata_rva + i * 12 + 12 > buf_size) break;
                auto* e = reinterpret_cast<uint32_t*>(buf + old_pdata_rva + i * 12);
                orig_unwind[e[0]] = e[2];
            }
        }
    }
    dbg_log("[dbg] emit_textx_pdata: loaded %zu original .pdata entries\n",
           orig_unwind.size());
    uint32_t null_unwind_rva = sec_stub->VirtualAddress + 40;
    if (null_unwind_rva + 4 > buf_size) {
        printf("[warn] emit_textx_pdata: no space for null UNWIND_INFO — skipped\n");
        return;
    }
    buf[null_unwind_rva + 0] = 0x01;
    buf[null_unwind_rva + 1] = 0x00;
    buf[null_unwind_rva + 2] = 0x00;
    buf[null_unwind_rva + 3] = 0x00;
    struct PdataEntry { uint32_t begin_rva, end_rva, unwind_rva; };
    std::vector<PdataEntry> entries;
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
                if (old_rva + i * 12 + 12 > buf_size) break;
                auto* e = reinterpret_cast<uint32_t*>(buf + old_rva + i * 12);
                if (e[0] == 0) continue;
                entries.push_back({e[0], e[1], e[2]});
                ++orig_count;
            }
        }
        dbg_log("[dbg] emit_textx_pdata: copied %u original .text entries\n", orig_count);
    }
    uint32_t textx_count = 0;
    for (const auto& fn : functions) {
        if (fn.has_jumptables || fn.instructions.empty()) continue;
        uint64_t first_addr = fn.instructions.front().relocated_address;
        const auto& last_i  = fn.instructions.back();
        if (first_addr == 0 || last_i.relocated_address == 0) continue;
        if (last_i.zyinstr.info.length == 0) continue;
        uint32_t begin_rva = (uint32_t)(first_addr               - (uint64_t)buf);
        uint32_t end_rva   = (uint32_t)(last_i.relocated_address  - (uint64_t)buf)
                           + (uint32_t)last_i.zyinstr.info.length;
        if (begin_rva < sec_code->VirtualAddress ||
            end_rva   > sec_code->VirtualAddress + sec_code->SizeOfRawData) continue;
        entries.push_back({begin_rva, end_rva, null_unwind_rva});
        ++textx_count;
    }
    dbg_log("[dbg] emit_textx_pdata: added %u .textx entries (NULL UNWIND_INFO)\n",
           textx_count);
    std::sort(entries.begin(), entries.end(),
              [](const PdataEntry& a, const PdataEntry& b) {
                  return a.begin_rva < b.begin_rva;
              });
    uint32_t pdata_rva = sec_stub->VirtualAddress + 48;
    uint32_t max_cap   = (sec_stub->SizeOfRawData > 48)
                       ? (sec_stub->SizeOfRawData - 48) / 12 : 0;
    if (max_cap == 0) {
        printf("[warn] emit_textx_pdata: no space in .rsdata — skipped\n");
        return;
    }
    uint32_t count = 0;
    for (const auto& e : entries) {
        if (count >= max_cap) {
            printf("[warn] emit_textx_pdata: capacity exhausted at %u — increase .rsdata\n", count);
            break;
        }
        auto* p = reinterpret_cast<uint32_t*>(buf + pdata_rva + count * 12);
        p[0] = e.begin_rva; p[1] = e.end_rva; p[2] = e.unwind_rva;
        ++count;
    }
    if (count == 0) { printf("[warn] emit_textx_pdata: no entries written\n"); return; }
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
    if (!sec) return;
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
        std::string name;
        uint64_t    rva      = 0;
        int         blocks   = 0;
        int         instrs   = 0;
        int         callees  = 0;
        int         consts   = 0;
    };
    std::vector<FnStat> fn_stats;
    fn_stats.reserve(functions.size());
    auto t_start = std::chrono::high_resolution_clock::now();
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
        if (fa.loop_count > 0) ++fns_with_loops;
        for (auto& bb : fa.blocks) {
            if ((int)bb.preds.size() >= 2) {
                ++total_merges;
                total_phi_nodes += (int)__popcnt(bb.live_in.bits);
            }
        }
        int callees = 0;
        for (auto& ins : fn.instructions)
            if (ins.zyinstr.info.mnemonic == ZYDIS_MNEMONIC_CALL) ++callees;
        total_callsites += callees;
        fn_stats.push_back({ fn.name,
                             (uint64_t)sec->VirtualAddress + fn.offset,
                             nb, fa.total_instrs, callees, fa.crypto_count });
        printf("  [ent8] %-40s  intensity=%d  bb=%-4d  loops=%d  merges=%d  consts=%d%s\n",
               fn.name.c_str(),
               fa.profile.intensity, nb,
               fa.loop_count, fa.merge_count, fa.crypto_count,
               fa.profile.is_crypto_func ? "  [CRYPTO]" : "");
        func_analyses[fn.func_id] = std::move(fa);
        ++n_ok;
    }
    auto t_end   = std::chrono::high_resolution_clock::now();
    double ms    = std::chrono::duration<double, std::milli>(t_end - t_start).count();
    printf("\n=== Statistics ===\n");
    printf("  Functions analysed:     %d\n",   n_ok);
    printf("  CFG skipped (>32K):     %d\n",   n_cfg_large);
    printf("  SSA skipped (>2k bb):   %d\n",   n_skip - n_cfg_large);
    if (n_ok > 0) {
        printf("  Basic blocks:           %-6d (avg %.1f/fn)\n",
               total_bbs,    (double)total_bbs    / n_ok);
        printf("  Instructions:           %-6d (avg %.1f/fn)\n",
               total_instrs, (double)total_instrs / n_ok);
    }
    printf("  Functions with loops:   %d (%.1f%%)\n",
           fns_with_loops, n_ok ? 100.0 * fns_with_loops / n_ok : 0.0);
    printf("  Natural loops:          %d\n",   total_loops);
    printf("  SSA phi nodes:          %d\n",   total_phi_nodes);
    printf("  SSA definitions:        %d\n",   total_ssa_defs);
    printf("  Crypto constants:       %d\n",   total_consts);
    printf("  Call sites:             %d\n",   total_callsites);
    printf("  Total wall time:        %.2f ms\n\n", ms);
    std::sort(fn_stats.begin(), fn_stats.end(),
              [](const FnStat& a, const FnStat& b){ return a.blocks > b.blocks; });
    printf("Top 5 largest functions:\n");
    for (int i = 0; i < std::min(5, (int)fn_stats.size()); ++i) {
        auto& fs = fn_stats[i];
        printf("  %-38s  RVA=%08llX  blocks=%-4d  instrs=%-5d  callees=%-3d  consts=%d\n",
               fs.name.c_str(), (unsigned long long)fs.rva,
               fs.blocks, fs.instrs, fs.callees, fs.consts);
    }
    printf("\n");
    printf("[ent8] Analyzed %d / %d functions (%d crypto, %d skipped)\n",
           n_ok, (int)functions.size(), n_crypto, n_skip);
}
void obfuscator::run(PIMAGE_SECTION_HEADER sec_code,
                     PIMAGE_SECTION_HEADER sec_keys,
                     PIMAGE_SECTION_HEADER sec_stub,
                     bool patch_ep) {
    _set_se_translator([](unsigned int code, EXCEPTION_POINTERS*) {
        throw std::runtime_error("SEH exception (0x" + std::to_string(code) + ")");
    });
    if (!index_reloc_refs())
        throw std::runtime_error("couldn't index relative references");
    auto* opt = &pe->nt()->OptionalHeader;
    bool is_kernel = (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE);
    const bool enable_iat_obfuscation = true;
    const bool kernel_disable_cff_large = true;
    const size_t kernel_cff_instr_limit = 2000;
    const int progress_interval = 100;
    if (is_kernel) {
        dbg_log("[dbg] Kernel binary detected (NATIVE subsystem)\n");
    } else {
        dbg_log("[dbg] Userland binary detected\n");
    }
    dbg_log("[dbg] IAT obfuscation: %s\n", enable_iat_obfuscation ? "enabled" : "disabled");
    if (is_kernel && kernel_disable_cff_large) {
        dbg_log("[dbg] Kernel CFF guard: skip flatten when instrs >= %zu\n", kernel_cff_instr_limit);
    }
    run_semantic_scan();
    code.init(rt.environment());
    code.attach(&assm);
    printf("OBFUSCATING: %i\n\n", (int)functions.size());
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
     int cnt_iat         = 0;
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
     int cnt_shuffle     = 0;
int cnt_fns_done    = 0;
    dbg_log("[dbg] obfuscation loop: starting (%zu functions)\n", functions.size());
    for (auto func = functions.begin(); func != functions.end(); ++func) {
        if (func->has_jumptables) continue;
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
            if (it != func_analyses.end()) fa = &it->second;
        }
        bool is_ep_function = ep_in_text &&
            func->offset <= ep_text_off &&
            ep_text_off < (func->offset + func->size);
        if (is_ep_function) ep_function_found = true;
        int ep_block_id = -1;
        std::unordered_set<int> ep_focus_blocks;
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
        if (fa)
        {
            const uint64_t buf_base = (uint64_t)pe->buffer()->data();
            for (auto ins = func->instructions.begin();
                 ins != func->instructions.end(); ++ins)
            {
                if (ins->runtime_address == 0) continue;
                const InstrInfo* ii = fa->get(ins->runtime_address - buf_base);
                if (!ii) continue;
                if (fa && fa->profile.do_opaque_pred && !ii->dead_in.empty()) {
                    const bool ep_focus = is_ep_function && ep_focus_blocks.count(ii->block_id) != 0;
                    if (ep_focus) {
                        if (insert_opaque_predicate(func, ins, *ii)) ++cnt_opaque;
                        if (ii->is_merge_point && insert_opaque_predicate(func, ins, *ii)) ++cnt_opaque;
                    } else if (rand() % 2 == 0) {
                        if (insert_opaque_predicate(func, ins, *ii)) ++cnt_opaque;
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
        for (auto ins = func->instructions.begin();
             ins != func->instructions.end(); ++ins)
        {
            if (ins->runtime_address == 0) continue;
            if (enable_iat_obfuscation && is_kernel && ins->isjmpcall && ins->relative.target_inst_id == -1)
                if (obfuscate_iat_call(func, ins)) ++cnt_iat;
            bool _mangled = false;
            const auto mnem = ins->zyinstr.info.mnemonic;
            const bool fragile_point =
                mnem == ZYDIS_MNEMONIC_CALL || mnem == ZYDIS_MNEMONIC_JMP ||
                mnem == ZYDIS_MNEMONIC_RET  ||
                mnem == ZYDIS_MNEMONIC_PUSH || mnem == ZYDIS_MNEMONIC_POP  ||
                mnem == ZYDIS_MNEMONIC_LEAVE || mnem == ZYDIS_MNEMONIC_ENTER;
            const uint64_t buf_base = (uint64_t)pe->buffer()->data();
            const InstrInfo* ii = fa ? fa->get(ins->runtime_address - buf_base) : nullptr;
            if (func->mutateobf && rand() % 10 == 0)
                if (polymorphic_instruction(func, ins)) ++cnt_poly_inst;
            if (func->antidisassembly) {
                if (!ins->isjmpcall && ins->raw_bytes[0] == 0xFF)
                    if (mangle_ff(func, ins)) ++cnt_ff;
                if (rand() % 4 == 0)
                    if (insert_memory_fence(func, ins)) ++cnt_mem_fence;
            }
            if (fa && func->antidisassembly && ii) {
                if (rand() % 4 == 0 && inject_garbage_junk(func, ins, *ii)) ++cnt_junk;
                if (rand() % 4 == 0 && inject_register_confusion(func, ins, *ii)) ++cnt_anti_disasm;
                if (rand() % 4 == 0 && inject_fake_control_flow(func, ins, *ii)) ++cnt_fake_ctrl;
            }
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_PUSH
                && rand() % 3 == 0)
                if (mangle_push(func, ins)) ++cnt_push_expand;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_POP
                && rand() % 3 == 0)
                if (mangle_pop(func, ins)) ++cnt_pop_expand;
            if (fa && func->mutateobf && !fragile_point && ii
                && rand() % 100 == 0)
                if (inject_dead_code(func, ins, *ii)) ++cnt_dead;
            if (fa && func->mutateobf && ii
                && rand() % 50 == 0)
                if (obfuscate_loop_instr(func, ins, *ii)) ++cnt_loop_obf;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_MOV
                && rand() % 150 == 0)
                if (mangle_mov(func, ins)) ++cnt_mov;
            if (func->leaobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_LEA
                && rand() % 100 == 0)
                if (mangle_lea(func, ins)) ++cnt_lea;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_XOR
                && rand() % 150 == 0)
                if (mangle_xor(func, ins)) ++cnt_xor;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_AND
                && rand() % 150 == 0)
                if (mangle_and(func, ins)) ++cnt_and;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_OR
                && rand() % 150 == 0)
                if (mangle_or(func, ins)) ++cnt_or;
            if (fa && func->antidisassembly && ii
                && rand() % 40 == 0)
                if (inject_code_integrity_check(func, ins, *ii)) ++cnt_integrity;
            if (fa && func->antidisassembly && ii
                && rand() % 60 == 0)
                if (insert_timing_check(func, ins, *ii)) ++cnt_timing;
            if (fa && func->antidisassembly && ii
                && rand() % 50 == 0)
                if (insert_stack_canary(func, ins, *ii)) ++cnt_canary;
            if (fa && func->antidisassembly && ii
                && rand() % 70 == 0)
                if (insert_control_flow_guard(func, ins, *ii)) ++cnt_cfi;
            if (fa && func->antidisassembly && ii
                && rand() % 80 == 0)
                if (insert_anti_patch_trap(func, ins, *ii)) ++cnt_anti_patch;
            if (fa && func->antidisassembly && ii
                && rand() % 90 == 0)
                if (insert_data_corruption_trap(func, ins, *ii)) ++cnt_data_corrupt;
            if (fa && func->mutateobf && ii
                && rand() % 50 == 0)
                if (inject_fake_dependency(func, ins, *ii)) ++cnt_fake_dep;
            if (fa && func->antidisassembly && ii
                && rand() % 50 == 0)
                if (inject_fake_control_dependence(func, ins, *ii)) ++cnt_fake_dep;
            if (func->antidisassembly && rand() % 20 == 0)
                if (widen_cf_noise(func, ins)) ++cnt_widen;
            if (fa && func->mutateobf && ii
                && rand() % 80 == 0)
                if (manipulate_register_pressure(func, ins, *ii)) ++cnt_reg_pressure;
            if (fa && func->mutateobf && ii
                && rand() % 30 == 0)
                if (insert_dead_code_anti_analysis(func, ins, *ii)) ++cnt_dead_aa;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_ADD
                && ins->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER
                && rand() % 100 == 0)
                if (mba_mutate_add(func, ins)) ++cnt_mba_ops;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_SUB
                && ins->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER
                && rand() % 100 == 0)
                if (mba_mutate_sub(func, ins)) ++cnt_mba_ops;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_XOR
                && ins->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER
                && rand() % 150 == 0)
                if (mba_mutate_xor(func, ins)) ++cnt_mba_ops;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_AND
                && ins->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER
                && rand() % 150 == 0)
                if (mba_mutate_and(func, ins)) ++cnt_mba_ops;
            if (func->mutateobf
                && ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_OR
                && ins->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER
                && rand() % 150 == 0)
                if (mba_mutate_or(func, ins)) ++cnt_mba_ops;
        }
        if (fa && func->mutateobf) {
            if (inject_fake_call_graph(func)) ++cnt_fake_call_graph;
            const uint64_t fb = (uint64_t)pe->buffer()->data();
            size_t n_instrs = func->instructions.size();
            for (size_t i = 0; i < n_instrs; ++i) {
                auto& ins2 = func->instructions[i];
                if (ins2.runtime_address == 0) continue;
                const InstrInfo* ii2 = fa->get(ins2.runtime_address - fb);
                if (!ii2) continue;
                if (rand() % 15 == 0 && insert_fake_induction(func, *ii2)) ++cnt_fake_dep;
            }
        }
        } catch (const std::exception& ex) {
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
    printf("\njoined\n");
    if (!fixup_all_branches())
        throw std::runtime_error("couldn't convert relative jmps");
    printf("\npassed\n"); fflush(stdout);

    // Block shuffle: reorder basic blocks for output polymorphism
    for (auto func = functions.begin(); func != functions.end(); ++func) {
        if (func->has_jumptables || func->instructions.size() >= 5000) continue;
        const FuncAnalysis* fa = nullptr;
        {
            auto it = func_analyses.find(func->func_id);
            if (it != func_analyses.end()) fa = &it->second;
        }
        if (shuffle_basic_blocks(func, fa)) ++cnt_shuffle;
    }
    dbg_log("[dbg] shuffle_basic_blocks: %d functions shuffled\n", cnt_shuffle);

    dbg_log("[dbg] patch_vmcode: starting...\n"); fflush(stdout);
    if (!patch_vmcode(sec_code))
        throw std::runtime_error("couldn't apply relocs");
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
     dbg_log("  IAT calls obfuscated:     %d\n",  cnt_iat);
     dbg_log("  XOR manglings:            %d\n",  cnt_xor);
     dbg_log("  AND manglings:            %d\n",  cnt_and);
     dbg_log("  OR  manglings:            %d\n",  cnt_or);
     dbg_log("  MBA operations (safe algebraic wrappers): %d\n", cnt_mba_ops);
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
}
uint32_t obfuscator::get_added_size() { return total_size_used; }
std::vector<obfuscator::instruction_t>
obfuscator::disassemble_blob(uint8_t* buf, uint32_t len) {
    std::vector<instruction_t> out;
    uint32_t off = 0;
    ZydisDisassembledInstruction z{};
    while (ZYAN_SUCCESS(ZydisDisassembleIntel(
            ZYDIS_MACHINE_MODE_LONG_64,
            (ZyanU64)(buf + off), buf + off, len - off, &z)))
    {
        instruction_t ins;
        ins.load(-1, z, (uint64_t)(buf + off));
        out.push_back(std::move(ins));
        off += out.back().zyinstr.info.length;
    }
    return out;
}
std::vector<obfuscator::instruction_t>
obfuscator::disassemble_blob(void* fn, uint32_t len) {
    auto out = disassemble_blob((uint8_t*)fn, len);
    rt.release(fn);
    return out;
}
static bool is_branch_or_call(ZydisDecodedInstruction instr) {
    switch (instr.mnemonic) {
        case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_JB:    case ZYDIS_MNEMONIC_JBE:
        case ZYDIS_MNEMONIC_JCXZ: case ZYDIS_MNEMONIC_JECXZ: case ZYDIS_MNEMONIC_JKNZD:
        case ZYDIS_MNEMONIC_JKZD: case ZYDIS_MNEMONIC_JL:    case ZYDIS_MNEMONIC_JLE:
        case ZYDIS_MNEMONIC_JNB:  case ZYDIS_MNEMONIC_JNL:   case ZYDIS_MNEMONIC_JNLE:
        case ZYDIS_MNEMONIC_JNO:  case ZYDIS_MNEMONIC_JNP:   case ZYDIS_MNEMONIC_JNS:
        case ZYDIS_MNEMONIC_JNZ:  case ZYDIS_MNEMONIC_JO:    case ZYDIS_MNEMONIC_JP:
        case ZYDIS_MNEMONIC_JRCXZ:case ZYDIS_MNEMONIC_JS:    case ZYDIS_MNEMONIC_JZ:
        case ZYDIS_MNEMONIC_JMP:  case ZYDIS_MNEMONIC_CALL:
            return true;
        default:
            return false;
    }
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
void obfuscator::instruction_t::load(int fid, std::vector<uint8_t> data) {
    inst_id   = instruction_id++;
    func_id   = fid;
    raw_bytes = std::move(data);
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
            &formatter, &zyinstr.info, zyinstr.operands,
            zyinstr.info.operand_count, buf, sizeof(buf), runtime_address, ZYAN_NULL);
    puts(buf);
}
std::unordered_map<ZydisRegister_, x86::Gp> obfuscator::lookupmap = {
        {ZYDIS_REGISTER_AL,   x86::al  }, {ZYDIS_REGISTER_CL,   x86::cl  },
        {ZYDIS_REGISTER_DL,   x86::dl  }, {ZYDIS_REGISTER_BL,   x86::bl  },
        {ZYDIS_REGISTER_AH,   x86::ah  }, {ZYDIS_REGISTER_CH,   x86::ch  },
        {ZYDIS_REGISTER_DH,   x86::dh  }, {ZYDIS_REGISTER_BH,   x86::bh  },
        {ZYDIS_REGISTER_SPL,  x86::spl }, {ZYDIS_REGISTER_BPL,  x86::bpl },
        {ZYDIS_REGISTER_SIL,  x86::sil }, {ZYDIS_REGISTER_DIL,  x86::dil },
        {ZYDIS_REGISTER_R8B,  x86::r8b }, {ZYDIS_REGISTER_R9B,  x86::r9b },
        {ZYDIS_REGISTER_R10B, x86::r10b}, {ZYDIS_REGISTER_R11B, x86::r11b},
        {ZYDIS_REGISTER_R12B, x86::r12b}, {ZYDIS_REGISTER_R13B, x86::r13b},
        {ZYDIS_REGISTER_R14B, x86::r14b}, {ZYDIS_REGISTER_R15B, x86::r15b},
        {ZYDIS_REGISTER_AX,   x86::ax  }, {ZYDIS_REGISTER_CX,   x86::cx  },
        {ZYDIS_REGISTER_DX,   x86::dx  }, {ZYDIS_REGISTER_BX,   x86::bx  },
        {ZYDIS_REGISTER_SP,   x86::sp  }, {ZYDIS_REGISTER_BP,   x86::bp  },
        {ZYDIS_REGISTER_SI,   x86::si  }, {ZYDIS_REGISTER_DI,   x86::di  },
        {ZYDIS_REGISTER_R8W,  x86::r8w }, {ZYDIS_REGISTER_R9W,  x86::r9w },
        {ZYDIS_REGISTER_R10W, x86::r10w}, {ZYDIS_REGISTER_R11W, x86::r11w},
        {ZYDIS_REGISTER_R12W, x86::r12w}, {ZYDIS_REGISTER_R13W, x86::r13w},
        {ZYDIS_REGISTER_R14W, x86::r14w}, {ZYDIS_REGISTER_R15W, x86::r15w},
        {ZYDIS_REGISTER_EAX,  x86::eax }, {ZYDIS_REGISTER_ECX,  x86::ecx },
        {ZYDIS_REGISTER_EDX,  x86::edx }, {ZYDIS_REGISTER_EBX,  x86::ebx },
        {ZYDIS_REGISTER_ESP,  x86::esp }, {ZYDIS_REGISTER_EBP,  x86::ebp },
        {ZYDIS_REGISTER_ESI,  x86::esi }, {ZYDIS_REGISTER_EDI,  x86::edi },
        {ZYDIS_REGISTER_R8D,  x86::r8d }, {ZYDIS_REGISTER_R9D,  x86::r9d },
        {ZYDIS_REGISTER_R10D, x86::r10d}, {ZYDIS_REGISTER_R11D, x86::r11d},
        {ZYDIS_REGISTER_R12D, x86::r12d}, {ZYDIS_REGISTER_R13D, x86::r13d},
        {ZYDIS_REGISTER_R14D, x86::r14d}, {ZYDIS_REGISTER_R15D, x86::r15d},
        {ZYDIS_REGISTER_RAX,  x86::rax }, {ZYDIS_REGISTER_RCX,  x86::rcx },
        {ZYDIS_REGISTER_RDX,  x86::rdx }, {ZYDIS_REGISTER_RBX,  x86::rbx },
        {ZYDIS_REGISTER_RSP,  x86::rsp }, {ZYDIS_REGISTER_RBP,  x86::rbp },
        {ZYDIS_REGISTER_RSI,  x86::rsi }, {ZYDIS_REGISTER_RDI,  x86::rdi },
        {ZYDIS_REGISTER_R8,   x86::r8  }, {ZYDIS_REGISTER_R9,   x86::r9  },
        {ZYDIS_REGISTER_R10,  x86::r10 }, {ZYDIS_REGISTER_R11,  x86::r11 },
        {ZYDIS_REGISTER_R12,  x86::r12 }, {ZYDIS_REGISTER_R13,  x86::r13 },
        {ZYDIS_REGISTER_R14,  x86::r14 }, {ZYDIS_REGISTER_R15,  x86::r15 },
};
bool obfuscator::transform_to_cmov(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    auto mn = instr_iter->zyinstr.info.mnemonic;
    if (mn == ZYDIS_MNEMONIC_RET || mn == ZYDIS_MNEMONIC_CALL ||
        mn == ZYDIS_MNEMONIC_JMP || instr_iter->isjmpcall) return false;
    if (rand() % 10 != 0) return false;
    auto dead_list = RegSet();
    bool instr_uses_r11 = false, instr_uses_r10 = false;
    for (uint32_t i = 0; i < instr_iter->zyinstr.info.operand_count; ++i) {
        auto& op = instr_iter->zyinstr.operands[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            auto big = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, op.reg.value);
            if (big == ZYDIS_REGISTER_R11) instr_uses_r11 = true;
            if (big == ZYDIS_REGISTER_R10) instr_uses_r10 = true;
        }
    }
    ZydisRegister dest = instr_uses_r11 ? ZYDIS_REGISTER_R10 : ZYDIS_REGISTER_R11;
    auto dest_it = lookupmap.find(dest);
    if (dest_it == lookupmap.end()) return false;
    auto asm_dest = dest_it->second;
    if (!asm_dest.isGpq()) return false;
    assm.pushfq();
    assm.push(asm_dest);
    uint64_t magic = ((uint64_t)rand() << 32) | (uint64_t)rand();
    assm.mov(asm_dest, (int64_t)magic);
    switch (rand() % 4) {
    case 0: assm.cmovz (asm_dest, asm_dest); assm.cmovnz(asm_dest, asm_dest); break;
    case 1: assm.cmovs (asm_dest, asm_dest); assm.cmovns(asm_dest, asm_dest); break;
    case 2: assm.cmovc (asm_dest, asm_dest); assm.cmovnc(asm_dest, asm_dest); break;
    case 3: assm.cmovo (asm_dest, asm_dest); assm.cmovno(asm_dest, asm_dest); break;
    }
    assm.pop(asm_dest);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty()) return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::insert_fake_induction(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    const InstrInfo& info)
{
    if (!info.is_loop_body) return false;
    if (rand() % 8 != 0) return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.size() < 2) return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list.size() > 1 ? dead_list[1] : dead_list[0];
    if (rd == rs) return false;
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end()) return false;
    auto asmd = rd_it->second;
    auto asms = rs_it->second;
    if (!asmd.isGpq() || !asms.isGpq()) return false;
    int32_t k1 = (int32_t)(rand() % 0x3FFFFF + 1);
    uint32_t fake_bound = (uint32_t)(rand() % 0xFFFFFF + 1000);
    assm.pushfq();
    assm.push(asmd);
    assm.push(asms);
    assm.xor_(asmd, asmd);
    assm.mov(asms, asmd);
    assm.inc(asms);
    assm.xor_(asmd, (int64_t)k1);
    assm.xor_(asmd, (int64_t)k1);
    assm.cmp(asms, (int64_t)fake_bound);
    assm.pop(asms);
    assm.pop(asmd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty()) return false;
    auto insert_pos = func_iter->instructions.end();
    insert_pos = func_iter->instructions.insert(insert_pos, jit.begin(), jit.end());
    return true;
}
bool obfuscator::scatter_gather_obfuscate(
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    if (instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_MOV &&
        instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_LEA)
        return false;
    int mem_op_idx = -1;
    for (int i = 0; i < ZYDIS_MAX_OPERAND_COUNT; i++) {
        if (instr_iter->zyinstr.operands[i].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            mem_op_idx = i;
            break;
        }
    }
    if (mem_op_idx == -1) return false;
    const auto& mem_op = instr_iter->zyinstr.operands[mem_op_idx];
    if (mem_op.mem.base == ZYDIS_REGISTER_NONE) return false;
    if (mem_op.mem.index == ZYDIS_REGISTER_NONE) return false;
    auto base_it = lookupmap.find(mem_op.mem.base);
    auto idx_it = lookupmap.find(mem_op.mem.index);
    if (base_it == lookupmap.end() || idx_it == lookupmap.end()) 
        return false;
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    ZydisRegister tmp_reg = ZYDIS_REGISTER_R11;
    if (tmp_reg == mem_op.mem.base || tmp_reg == mem_op.mem.index)
        tmp_reg = ZYDIS_REGISTER_R10;
    auto base_asm = base_it->second;
    auto idx_asm = idx_it->second;
    assm.xor_(idx_asm, (uint64_t)0xDEADBEEFCAFEBABEULL);
    if (mem_op_idx == 0) {
        auto dest_reg = lookupmap.find(instr_iter->zyinstr.operands[0].reg.value);
        if (dest_reg != lookupmap.end()) {
            assm.mov(dest_reg->second, x86::ptr(base_asm, idx_asm, mem_op.mem.scale));
        }
    } else {
        auto src_reg = lookupmap.find(instr_iter->zyinstr.operands[1].reg.value);
        if (src_reg != lookupmap.end()) {
            assm.mov(src_reg->second, x86::ptr(base_asm, idx_asm, mem_op.mem.scale));
        }
    }
    assm.xor_(idx_asm, (uint64_t)0xDEADBEEFCAFEBABEULL);
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto transformed = disassemble_blob((uint8_t*)fn, code.codeSize());
    if (transformed.empty()) return false;
    int orig_id = instr_iter->inst_id;
    transformed[0].inst_id = orig_id;
    auto func_iter = std::find_if(functions.begin(), functions.end(),
        [instr_iter](const function_t& f) {
            return std::find(f.instructions.begin(), f.instructions.end(), *instr_iter)
                != f.instructions.end();
        });
    if (func_iter == functions.end()) return false;
    instr_iter = func_iter->instructions.erase(instr_iter);
    instr_iter--;
    for (auto& t : transformed) {
        instr_iter = func_iter->instructions.insert(instr_iter + 1, t);
    }
    return true;
}
bool obfuscator::indirect_branch_obfuscate(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    if (!instr_iter->isjmpcall) return false;
    auto mn = instr_iter->zyinstr.info.mnemonic;
    if (mn != ZYDIS_MNEMONIC_JMP && mn != ZYDIS_MNEMONIC_CALL) return false;
    if (mn == ZYDIS_MNEMONIC_JMP) {
        if (instr_iter->relative.target_inst_id == -1) return false;
    } else {
        if (instr_iter->relative.target_inst_id == -1) return false;
    }
    if (rand() % 5 != 0) return false;
    uint64_t current_va = instr_iter->runtime_address;
    if (current_va == 0) return false;
    uint32_t instr_len = instr_iter->zyinstr.info.length;
    int64_t target_off = 0;
    if (instr_iter->relative.offset != 0 && instr_iter->relative.size != 0) {
        uint32_t off = instr_iter->relative.offset;
        uint32_t sz  = instr_iter->relative.size / 8;
        if (off + sz <= instr_iter->raw_bytes.size()) {
            if (sz == 1)      target_off = (int8_t)instr_iter->raw_bytes[off];
            else if (sz == 2) target_off = (int16_t)(instr_iter->raw_bytes[off] | (instr_iter->raw_bytes[off+1] << 8));
            else if (sz == 4) target_off = *(int32_t*)&instr_iter->raw_bytes[off];
            else              return false;
        }
    } else {
        return false;
    }
    uint64_t target_va = current_va + instr_len + target_off;
    int64_t adjust = (int64_t)(target_va - (current_va + instr_len + 5));
    ZydisRegister tmp = ZYDIS_REGISTER_R11;
    auto tmp_it = lookupmap.find(tmp);
    if (tmp_it == lookupmap.end()) return false;
    auto asm_tmp = tmp_it->second;
    assm.call(asmjit::Imm(0));
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    std::vector<uint8_t> preamble;
    preamble.push_back(0xE8); preamble.push_back(0); preamble.push_back(0);
    preamble.push_back(0); preamble.push_back(0);
    preamble.push_back(0x41); preamble.push_back(0x58);
    if (adjust >= 0) {
        preamble.push_back(0x49); preamble.push_back(0x81); preamble.push_back(0xC3);
        preamble.push_back((uint8_t)adjust); preamble.push_back((uint8_t)(adjust>>8));
        preamble.push_back((uint8_t)(adjust>>16)); preamble.push_back((uint8_t)(adjust>>24));
    } else {
        int64_t neg = -adjust;
        preamble.push_back(0x49); preamble.push_back(0x81); preamble.push_back(0xEB);
        preamble.push_back((uint8_t)neg); preamble.push_back((uint8_t)(neg>>8));
        preamble.push_back((uint8_t)(neg>>16)); preamble.push_back((uint8_t)(neg>>24));
    }
    if (mn == ZYDIS_MNEMONIC_JMP) {
        preamble.push_back(0x41); preamble.push_back(0xFF); preamble.push_back(0xE3);
    } else {
        preamble.push_back(0x41); preamble.push_back(0xFF); preamble.push_back(0xD3);
    }
    std::vector<instruction_t> recs;
    uint32_t off = 0;
    ZydisDisassembledInstruction zi{};
    while (off < (uint32_t)preamble.size() &&
           ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64,
               (ZyanU64)(preamble.data() + off),
               preamble.data() + off,
               preamble.size() - off, &zi))) {
        instruction_t ni{};
        ni.load(func_iter->func_id,
                std::vector<uint8_t>(preamble.data() + off,
                                     preamble.data() + off + zi.info.length));
        ni.has_relative = false;
        ni.isjmpcall = false;
        recs.push_back(ni);
        off += zi.info.length;
    }
    if (recs.empty()) return false;
    recs[0].inst_id = instr_iter->inst_id;
    instr_iter = func_iter->instructions.erase(instr_iter);
    if (instr_iter != func_iter->instructions.begin()) instr_iter--;
    for (auto& r : recs) {
        instr_iter = func_iter->instructions.insert(instr_iter + 1, r);
    }
    return true;
}
bool obfuscator::obfuscate_immediate_constants(
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    int imm_idx = -1;
    for (int i = 0; i < (int)instr_iter->zyinstr.info.operand_count; i++) {
        auto& op = instr_iter->zyinstr.operands[i];
        if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.size >= 32) {
            imm_idx = i;
            break;
        }
    }
    if (imm_idx == -1) return false;
    uint64_t orig_imm = instr_iter->zyinstr.operands[imm_idx].imm.value.u;
    if (orig_imm == 0) return false;
    if (rand() % 3 != 0) return false;
    uint64_t xor_key = ((uint64_t)rand() << 32) | (uint64_t)rand();
    uint64_t encrypted = orig_imm ^ xor_key;
    ZydisRegister tmp = ZYDIS_REGISTER_RAX;
    auto tmp_it = lookupmap.find(tmp);
    if (tmp_it == lookupmap.end()) return false;
    auto asm_tmp = tmp_it->second;
    assm.pushfq();
    assm.push(asm_tmp);
    assm.mov(asm_tmp, (int64_t)encrypted);
    assm.xor_(asm_tmp, (int64_t)xor_key);
    assm.not_(asm_tmp);
    assm.not_(asm_tmp);
    assm.pop(asm_tmp);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty()) return false;
    auto next = instr_iter;
    ++next;
    return false;
}
bool obfuscator::insert_spurious_seh(
    std::vector<obfuscator::function_t>::iterator& func_iter)
{
    if (func_iter->instructions.size() < 20) return false;
    int handler_pos = 10 + (rand() % (func_iter->instructions.size() - 20));
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    assm.push(x86::rbp);
    assm.mov(x86::rbp, x86::rsp);
    assm.sub(x86::rsp, 8);
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto setup_instrs = disassemble_blob((uint8_t*)fn, code.codeSize());
    if (setup_instrs.empty()) return false;
    for (auto& inst : setup_instrs) {
        inst.has_relative = false;
        inst.isjmpcall = false;
    }
    auto first = func_iter->instructions.begin();
    for (auto& setup : setup_instrs) {
        first = func_iter->instructions.insert(first + 1, setup);
    }
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    assm.nop();
    assm.mov(x86::rax, x86::ptr(x86::rsp, 8));
    assm.add(x86::rax, 1);
    assm.mov(x86::ptr(x86::rsp, 8), x86::rax);
    assm.ret();
    fn = nullptr;
    err = rt.add(&fn, &code);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto handler_instrs = disassemble_blob((uint8_t*)fn, code.codeSize());
    if (handler_instrs.empty()) return false;
    for (auto& inst : handler_instrs) {
        inst.has_relative = false;
        inst.isjmpcall = false;
    }
    auto handler_it = func_iter->instructions.begin() + handler_pos;
    for (auto& handler : handler_instrs) {
        handler_it = func_iter->instructions.insert(handler_it + 1, handler);
    }
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    assm.mov(x86::rsp, x86::rbp);
    assm.pop(x86::rbp);
    fn = nullptr;
    err = rt.add(&fn, &code);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto cleanup_instrs = disassemble_blob((uint8_t*)fn, code.codeSize());
    if (cleanup_instrs.empty()) return false;
    for (auto& inst : cleanup_instrs) {
        inst.has_relative = false;
        inst.isjmpcall = false;
    }
    int cleanup_pos = std::max(0, (int)func_iter->instructions.size() - 10);
    auto cleanup_it = func_iter->instructions.begin() + cleanup_pos;
    for (auto& cleanup : cleanup_instrs) {
        cleanup_it = func_iter->instructions.insert(cleanup_it + 1, cleanup);
    }
    return true;
}
bool obfuscator::compute_jump_target(
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    if (instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_JMP &&
        instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_CALL)
        return false;
    if (instr_iter->zyinstr.operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
        return false;
    if (instr_iter->zyinstr.operands[0].imm.is_relative == false)
        return false;
    int64_t original_offset = instr_iter->zyinstr.operands[0].imm.value.s;
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    ZydisRegister tmp = ZYDIS_REGISTER_R11;
    auto tmp_asm = lookupmap.find(tmp)->second;
    int64_t base = original_offset & 0xFFFFFF00;
    int64_t adjust = original_offset - base;
    assm.mov(tmp_asm, base);
    assm.add(tmp_asm, adjust);
    if (instr_iter->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JMP) {
        assm.jmp(tmp_asm);
    } else {
        assm.call(tmp_asm);
    }
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto transformed = disassemble_blob((uint8_t*)fn, code.codeSize());
    if (transformed.empty()) return false;
    int orig_id = instr_iter->inst_id;
    transformed[0].inst_id = orig_id;
    function_t* found_func = nullptr;
    std::vector<instruction_t>::iterator found_it;
    for (auto& func : functions) {
        for (auto it = func.instructions.begin(); it != func.instructions.end(); ++it) {
            if (it->inst_id == orig_id) {
                found_func = &func;
                found_it = it;
                break;
            }
        }
        if (found_func) break;
    }
    if (!found_func) return false;
    found_it = found_func->instructions.erase(found_it);
    if (found_it != found_func->instructions.begin())
        found_it--;
    for (auto& t : transformed) {
        found_it = found_func->instructions.insert(found_it + 1, t);
    }
    return true;
}
bool obfuscator::overlap_instructions(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    if (instr_iter->zyinstr.info.length < 3) return false;
    auto mnemonic = instr_iter->zyinstr.info.mnemonic;
    if (mnemonic == ZYDIS_MNEMONIC_JMP || 
        mnemonic == ZYDIS_MNEMONIC_CALL || 
        mnemonic == ZYDIS_MNEMONIC_RET)
        return false;
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    assm.nop();
    assm.nop();
    assm.nop();
    assm.nop();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto overlapped = disassemble_blob((uint8_t*)fn, code.codeSize());
    if (overlapped.empty()) return false;
    for (auto& inst : overlapped) {
        inst.has_relative = false;
        inst.isjmpcall = false;
    }
    int orig_id = instr_iter->inst_id;
    overlapped[0].inst_id = orig_id;
    instr_iter = func_iter->instructions.erase(instr_iter);
    instr_iter--;
    for (auto& ov : overlapped) {
        instr_iter = func_iter->instructions.insert(instr_iter + 1, ov);
    }
    return true;
}
bool obfuscator::indirect_call_transform(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    if (!instr_iter->isjmpcall) return false;
    if (instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_CALL) return false;
    if (instr_iter->relative.target_inst_id == -1) return false;
    return false;
}
bool obfuscator::inject_fake_control_dependence(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE)
        rs = (dead_list.size() > 1) ? dead_list[1] : ZYDIS_REGISTER_NONE;
    if (rs == ZYDIS_REGISTER_NONE || rs == rd) return false;
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    auto asms = rs_it->second;
    if (!asmrd.isGpq() || !asms.isGpq()) return false;
    int32_t k1 = (int32_t)(rand() % 0xFFFF + 1);
    assm.pushfq();
    assm.push(asmrd);
    assm.mov(asmrd, asms);
    assm.add(asmrd, (int64_t)k1);
    assm.test(asmrd, asmrd);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty()) return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::manipulate_register_pressure(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) return false;
    if (dead_list.size() < 2) return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = dead_list[1];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE) return false;
    auto rd1_it = lookupmap.find(rd1);
    auto rd2_it = lookupmap.find(rd2);
    auto rs_it = lookupmap.find(rs);
    if (rd1_it == lookupmap.end() || rd2_it == lookupmap.end() || rs_it == lookupmap.end())
        return false;
    auto asmrd1 = rd1_it->second;
    auto asmrd2 = rd2_it->second;
    auto asms = rs_it->second;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asms.isGpq()) return false;
    int32_t k1 = (int32_t)(rand() % 0xFFFF + 1);
    assm.pushfq();
    assm.push(asmrd1);
    assm.push(asmrd2);
    assm.mov(asmrd1, asms);
    assm.mov(asmrd2, asms);
    assm.add(asmrd1, (int64_t)k1);
    assm.sub(asmrd2, (int64_t)k1);
    assm.xor_(asmrd1, asmrd2);
    assm.pop(asmrd2);
    assm.pop(asmrd1);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty()) return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::insert_memory_fence(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    static const uint8_t fence_table[][3] = {
        { 0x0F, 0xAE, 0xF0 }, { 0x0F, 0xAE, 0xE8 }, { 0x0F, 0xAE, 0xF8 }
    };
    int count = 2 + rand() % 2;
    for (int i = 0; i < count; i++) {
        const auto& fb = fence_table[rand() % 3];
        instruction_t fence_ins;
        fence_ins.load(func_iter->func_id, std::vector<uint8_t>(fb, fb + 3));
        fence_ins.runtime_address = 0;
        instr_iter = func_iter->instructions.insert(instr_iter, fence_ins);
        ++instr_iter;
    }
    return true;
}
bool obfuscator::bit_test_branch_transform(
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    auto mnemonic = instr_iter->zyinstr.info.mnemonic;
    if (mnemonic != ZYDIS_MNEMONIC_JZ && mnemonic != ZYDIS_MNEMONIC_JNZ &&
        mnemonic != ZYDIS_MNEMONIC_JS && mnemonic != ZYDIS_MNEMONIC_JNS)
        return false;
    if (instr_iter->zyinstr.operands[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE)
        return false;
    int64_t jump_offset = instr_iter->zyinstr.operands[0].imm.value.s;
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    int bit_pos = rand() % 64;
    ZydisRegister test_reg = ZYDIS_REGISTER_RAX;
    auto test_it = lookupmap.find(test_reg);
    if (test_it == lookupmap.end()) {
        test_reg = ZYDIS_REGISTER_RDX;
        test_it = lookupmap.find(test_reg);
        if (test_it == lookupmap.end()) return false;
    }
    auto test_asm = test_it->second;
    assm.mov(test_asm, 1ULL << bit_pos);
    assm.bt(test_asm, bit_pos);
    if (mnemonic == ZYDIS_MNEMONIC_JZ) {
        assm.jc(asmjit::Imm(jump_offset));
    } else if (mnemonic == ZYDIS_MNEMONIC_JNZ) {
        assm.jnc(asmjit::Imm(jump_offset));
    } else if (mnemonic == ZYDIS_MNEMONIC_JS) {
        assm.js(asmjit::Imm(jump_offset));
    } else if (mnemonic == ZYDIS_MNEMONIC_JNS) {
        assm.jns(asmjit::Imm(jump_offset));
    } else {
        return false;
    }
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto transformed = disassemble_blob((uint8_t*)fn, code.codeSize());
    if (transformed.empty()) return false;
    int orig_id = instr_iter->inst_id;
    transformed[0].inst_id = orig_id;
    function_t* found_func = nullptr;
    std::vector<instruction_t>::iterator found_it;
    int target_id = instr_iter->inst_id;
    for (auto& func : functions) {
        for (auto it = func.instructions.begin(); it != func.instructions.end(); ++it) {
            if (it->inst_id == target_id) {
                found_func = &func;
                found_it = it;
                break;
            }
        }
        if (found_func) break;
    }
    if (!found_func) return false;
    found_it = found_func->instructions.erase(found_it);
    found_it--;
    for (auto& t : transformed) {
        found_it = found_func->instructions.insert(found_it + 1, t);
    }
    return true;
}
bool obfuscator::inject_fake_dependency(
    std::vector<obfuscator::function_t>::iterator& func_iter,
    std::vector<obfuscator::instruction_t>::iterator& instr_iter,
    const InstrInfo& info)
{
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty()) return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE)
        rs = (dead_list.size() > 1) ? dead_list[1] : ZYDIS_REGISTER_NONE;
    if (rs == ZYDIS_REGISTER_NONE || rs == rd) return false;
    auto rd_it = lookupmap.find(rd);
    auto rs_it = lookupmap.find(rs);
    if (rd_it == lookupmap.end() || rs_it == lookupmap.end()) return false;
    auto asmrd = rd_it->second;
    auto asms = rs_it->second;
    if (!asmrd.isGpq() || !asms.isGpq()) return false;
    int32_t k1 = (int32_t)(rand() % 0x3FFFFF + 1);
    int32_t k2 = (int32_t)(rand() % 0x3FFFFF + 1);
    assm.pushfq();
    assm.push(asmrd);
    assm.mov(asmrd, asms);
    assm.add(asmrd, (int64_t)k1);
    assm.xor_(asmrd, (int64_t)k2);
    assm.sub(asmrd, (int64_t)k1);
    assm.or_(asmrd, (int64_t)k2);
    assm.pop(asmrd);
    assm.popfq();
    uint32_t sz = (uint32_t)code.codeSize();
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    code.reset();
    code.init(rt.environment());
    code.attach(&this->assm);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto jit = this->disassemble_blob((uint8_t*)fn, sz);
    if (jit.empty()) return false;
    instr_iter = func_iter->instructions.insert(instr_iter, jit.begin(), jit.end());
    instr_iter += (int)jit.size();
    return true;
}
bool obfuscator::complex_arithmetic_transform(
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    auto mnemonic = instr_iter->zyinstr.info.mnemonic;
    if (mnemonic != ZYDIS_MNEMONIC_ADD &&
        mnemonic != ZYDIS_MNEMONIC_SUB &&
        mnemonic != ZYDIS_MNEMONIC_XOR)
        return false;
    int imm_idx = -1;
    for (int i = 0; i < ZYDIS_MAX_OPERAND_COUNT; i++) {
        if (instr_iter->zyinstr.operands[i].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            imm_idx = i;
            break;
        }
    }
    if (imm_idx == -1) return false;
    auto& dest_op = instr_iter->zyinstr.operands[0];
    if (dest_op.type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    ZydisRegister dest_reg = dest_op.reg.value;
    int64_t imm_value = instr_iter->zyinstr.operands[imm_idx].imm.value.s;
    auto dest_it = lookupmap.find(dest_reg);
    if (dest_it == lookupmap.end()) return false;
    auto dest_asm = dest_it->second;
    code.reset();
    code.init(rt.environment());
    code.attach(&assm);
    if (mnemonic == ZYDIS_MNEMONIC_ADD) {
        assm.lea(dest_asm, x86::ptr(dest_asm, imm_value));
    }
    else if (mnemonic == ZYDIS_MNEMONIC_XOR) {
        ZydisRegister tmp_reg = ZYDIS_REGISTER_R11;
        auto tmp_it = lookupmap.find(tmp_reg);
        if (tmp_it == lookupmap.end()) {
            tmp_reg = ZYDIS_REGISTER_R10;
            tmp_it = lookupmap.find(tmp_reg);
            if (tmp_it == lookupmap.end()) return false;
        }
        auto tmp_asm = tmp_it->second;
        assm.mov(tmp_asm, imm_value);
        assm.xor_(dest_asm, tmp_asm);
    }
    else if (mnemonic == ZYDIS_MNEMONIC_SUB) {
        assm.add(dest_asm, -imm_value);
    } else {
        return false;
    }
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    if (err != asmjit::kErrorOk || !fn) return false;
    auto transformed = disassemble_blob((uint8_t*)fn, code.codeSize());
    if (transformed.empty()) return false;
    int orig_id = instr_iter->inst_id;
    transformed[0].inst_id = orig_id;
    function_t* found_func = nullptr;
    std::vector<instruction_t>::iterator found_it;
    int target_id = instr_iter->inst_id;
    for (auto& func : functions) {
        for (auto it = func.instructions.begin(); it != func.instructions.end(); ++it) {
            if (it->inst_id == target_id) {
                found_func = &func;
                found_it = it;
                break;
            }
        }
        if (found_func) break;
    }
    if (!found_func) return false;
    found_it = found_func->instructions.erase(found_it);
    found_it--;
    for (auto& t : transformed) {
        found_it = found_func->instructions.insert(found_it + 1, t);
    }
    return true;
}
bool obfuscator::obfuscate_division(
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    if (instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_DIV &&
        instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_IDIV)
        return false;
    return false;
}
bool obfuscator::obfuscate_multiplication(
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    if (instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_MUL &&
        instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_IMUL)
        return false;
    return false;
}
bool obfuscator::obfuscate_shift(
    std::vector<obfuscator::instruction_t>::iterator& instr_iter)
{
    if (instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_SHL &&
        instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_SHR &&
        instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_SAR &&
        instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_ROL &&
        instr_iter->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_ROR)
        return false;
    return false;
}
static int get_register_class(ZydisRegister reg) {
    if (reg >= ZYDIS_REGISTER_RAX && reg <= ZYDIS_REGISTER_R15) return 1;
    if (reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM31) return 2;
    if (reg >= ZYDIS_REGISTER_YMM0 && reg <= ZYDIS_REGISTER_YMM31) return 3;
    if (reg >= ZYDIS_REGISTER_ZMM0 && reg <= ZYDIS_REGISTER_ZMM31) return 4;
    return 0;
}
static bool is_volatile_register(ZydisRegister reg) {
    switch (reg) {
        case ZYDIS_REGISTER_RAX:
        case ZYDIS_REGISTER_RCX:
        case ZYDIS_REGISTER_RDX:
        case ZYDIS_REGISTER_R8:
        case ZYDIS_REGISTER_R9:
        case ZYDIS_REGISTER_R10:
        case ZYDIS_REGISTER_R11:
            return true;
        default:
            return false;
    }
}
static bool is_callee_saved_register(ZydisRegister reg) {
    switch (reg) {
        case ZYDIS_REGISTER_RBX:
        case ZYDIS_REGISTER_RDI:
        case ZYDIS_REGISTER_RSI:
        case ZYDIS_REGISTER_RBP:
        case ZYDIS_REGISTER_R12:
        case ZYDIS_REGISTER_R13:
        case ZYDIS_REGISTER_R14:
        case ZYDIS_REGISTER_R15:
            return true;
        default:
            return false;
    }
}
static ZydisRegister get_alternate_register(ZydisRegister reg, bool prefer_volatile) {
    const ZydisRegister volatile_regs[] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX,
        ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9, ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11
    };
    const ZydisRegister callee_regs[] = {
        ZYDIS_REGISTER_RBX, ZYDIS_REGISTER_RDI, ZYDIS_REGISTER_RSI,
        ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13, ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15
    };
    const ZydisRegister* candidates = prefer_volatile ? volatile_regs : callee_regs;
    int count = prefer_volatile ? 7 : 7;
    for (int i = 0; i < count; i++) {
        if (candidates[i] != reg) return candidates[i];
    }
    return ZYDIS_REGISTER_NONE;
}
uint64_t obfuscator::custom_decrypt(uint64_t data, uint64_t key) {
    uint64_t x = data;
    for (int round = 0; round < 4; round++) {
        x = ~x;
        x ^= (key >> (round * 16)) | (key << (64 - (round * 16)));
        x = _rotl64(x, (int)((key >> (round * 4)) & 0x1F));
        x += key ^ (0xDEADBEEFCAFELL >> round);
        x = _rotr64(x, (int)((key >> (round * 4 + 8)) & 0x1F));
        x ^= (key * (round + 1)) & 0xFFFF;
        x = ~x;
    }
    return x;
}
static bool is_crt_string(const char* str, uint32_t len) {
    if (len < 4) return true;
    if (str[0] == '_' && str[1] == '_') return true;
    if (len > 4 && str[0] == '_' && str[1] == 'M') return true;
    if (strncmp(str, "std::", 5) == 0) return true;
    if (strncmp(str, "std:", 4) == 0) return true;
    if (strncmp(str, "__", 2) == 0) return true;
    if (strncmp(str, "__imp_", 6) == 0) return true;
    if (strncmp(str, "__real_", 7) == 0) return true;
    if (strncmp(str, "_RTL", 4) == 0) return true;
    if (strncmp(str, "RTTI", 4) == 0) return true;
    if (strncmp(str, ".?AV", 4) == 0) return true;
    if (strncmp(str, ".?AU", 4) == 0) return true;
    if (strncmp(str, "??_", 3) == 0) return true;
    if (strncmp(str, "??0", 3) == 0) return true;
    if (strncmp(str, "??1", 3) == 0) return true;
    if (strncmp(str, "?", 1) == 0) return true;
    if (strncmp(str, "__pure_virtual", 14) == 0) return true;
    if (strncmp(str, "__scrt", 6) == 0) return true;
    if (strncmp(str, "__acrt_", 7) == 0) return true;
    if (strncmp(str, "__vcrt_", 7) == 0) return true;
    if (strncmp(str, "__std_", 6) == 0) return true;
    if (strncmp(str, "__crt_", 6) == 0) return true;
    if (strncmp(str, "_init_", 6) == 0) return true;
    if (strncmp(str, "_term_", 6) == 0) return true;
    if (strncmp(str, "IAT", 3) == 0) return true;
    if (strncmp(str, "__libc", 6) == 0) return true;
    if (strncmp(str, "___dyn", 6) == 0) return true;
    if (strncmp(str, "___imp", 6) == 0) return true;
    if (strncmp(str, "_GLOBAL_", 8) == 0) return true;
    if (strncmp(str, "__tmain", 7) == 0) return true;
    if (strncmp(str, "WinMain", 7) == 0) return true;
    if (strncmp(str, "wWinMain", 8) == 0) return true;
    if (strncmp(str, "DllMain", 7) == 0) return true;
    if (strncmp(str, "mainCRTStartup", 14) == 0) return true;
    if (strncmp(str, "WinMainCRTStartup", 16) == 0) return true;
    if (strncmp(str, "DllMainCRTStartup", 17) == 0) return true;
    if (strncmp(str, "__native_", 9) == 0) return true;
    if (strncmp(str, "__提", 3) == 0) return true;
    if (strncmp(str, "__xmm", 5) == 0) return true;
    if (strncmp(str, "_ftol2", 6) == 0) return true;
    if (strncmp(str, "_except", 7) == 0) return true;
    if (strncmp(str, "_EH", 3) == 0) return true;
    if (strncmp(str, "_CT", 3) == 0) return true;
    if (strncmp(str, "__security", 10) == 0) return true;
    if (strncmp(str, "__GSHandler", 11) == 0) return true;
    if (strncmp(str, "___CxxFrameHandler", 17) == 0) return true;
    if (strncmp(str, "___frame_dummy", 14) == 0) return true;
    if (strncmp(str, "__static_initial", 15) == 0) return true;
    return false;
}
static uint8_t custom_encrypt_byte(uint8_t b, uint64_t key, uint32_t pos) {
    uint8_t x = b;
    uint8_t k = (uint8_t)(key & 0xFF);
    x = ~x;
    x = ((x << 3) | (x >> 5));
    x = ~x;
    x ^= k;
    return x;
}
static uint8_t custom_decrypt_byte(uint8_t b, uint64_t key, uint32_t pos) {
    uint8_t x = b;
    uint8_t k = (uint8_t)((key + pos) & 0xFF);
    x ^= k;
    x = ~x;
    x = ((x >> 3) | (x << 5));
    x = ~x;
    return x;
}
bool obfuscator::obfuscate_strings(PIMAGE_SECTION_HEADER sec_stub) {
    uint8_t* buf = pe->buffer()->data();
    uint32_t img_size = pe->nt()->OptionalHeader.SizeOfImage;
    uint32_t ts = pe->nt()->FileHeader.TimeDateStamp;
    uint64_t key = ((uint64_t)ts << 32) | pe->nt()->OptionalHeader.SizeOfStackCommit;
    key ^= 0xCAFEBABEDEADC0DEULL;
    uint32_t idata_rva = 0;
    auto* idata_sec = pe->section(".idata");
    if (idata_sec) {
        idata_rva = idata_sec->VirtualAddress;
    }
    const char* sections_to_scan[] = { ".rdata", ".data" };
    int strings_scanned = 0;
    int strings_encrypted = 0;
    struct candidate_t {
        uint32_t rva;
        uint32_t length;
        uint32_t priority;
    };
    std::vector<candidate_t> candidates;
    for (auto& sec_name : sections_to_scan) {
        auto* sec = pe->section(sec_name);
        if (!sec || sec->SizeOfRawData == 0) continue;
        uint32_t va = sec->VirtualAddress;
        uint32_t size = sec->SizeOfRawData;
        if (va + size > img_size) size = img_size - va;
        uint8_t* sec_data = buf + va;
        uint32_t offset = 0;
        while (offset + 4 < size) {
            if (sec_data[offset] >= 0x20 && sec_data[offset] < 0x7F) {
                uint32_t str_start = offset;
                uint32_t str_len = 0;
                while (offset + str_len < size && sec_data[offset + str_len] >= 0x20 && 
                       sec_data[offset + str_len] < 0x7F && str_len < 256) {
                    str_len++;
                }
                if (str_len >= 8 && str_len <= 128) {
                    uint32_t str_rva = va + str_start;
                    if (idata_rva && str_rva >= idata_rva && str_rva < idata_rva + 0x1000) {
                        offset += str_len;
                        continue;
                    }
                    strings_scanned++;
                    const char* str = (const char*)(sec_data + str_start);
                    bool skip = false;
                    if (str_len >= 4 && str[str_len-4] == '.') {
                        skip = true;
                    }
                    if (str[str_len-1] == 'A' || str[str_len-1] == 'W') {
                        skip = true;
                    }
                    if (!skip) {
                        uint32_t priority = str_len;
                        candidates.push_back({str_rva, str_len, priority});
                    }
                }
                offset += str_len;
            } else {
                offset++;
            }
        }
    }
    std::sort(candidates.begin(), candidates.end(), [](const candidate_t& a, const candidate_t& b) {
        return a.priority > b.priority;
    });
    size_t max_strings = (candidates.size() > 20) ? 20 : candidates.size();
    for (size_t i = 0; i < max_strings; i++) {
        uint32_t rva = candidates[i].rva;
        uint32_t len = candidates[i].length;
        uint8_t* str_data = buf + rva;
        for (uint32_t j = 0; j < len; j++) {
            str_data[j] = custom_encrypt_byte(str_data[j], key, j);
        }
        string_entries.push_back({rva, len, nullptr});
        strings_encrypted++;
    }
    const char* sections_to_fix[] = { ".rdata", ".data" };
    for (auto& sec_name : sections_to_fix) {
        auto* sec = pe->section(sec_name);
        if (sec) {
            sec->Characteristics |= IMAGE_SCN_MEM_WRITE;
        }
    }
    dbg_log("[dbg] obfuscate_strings: scanned %d, encrypted %d string blocks\n", strings_scanned, strings_encrypted);
    return strings_encrypted > 0;
}
bool obfuscator::inject_string_decryption_stub_simple(PIMAGE_SECTION_HEADER sec_stub) {
    if (string_entries.empty()) return true;
    uint32_t ts = pe->nt()->FileHeader.TimeDateStamp;
    uint64_t key = ((uint64_t)ts << 32) | pe->nt()->OptionalHeader.SizeOfStackCommit;
    key ^= 0xCAFEBABEDEADC0DEULL;
    uint32_t stub_rva = sec_stub->VirtualAddress;
    uint32_t key32 = (uint32_t)(key & 0xFFFFFFFF);
    uint64_t image_base = pe->nt()->OptionalHeader.ImageBase;
    uint32_t original_ep = pe->nt()->OptionalHeader.AddressOfEntryPoint;
    JitRuntime rt;
    CodeHolder code;
    code.init(rt.environment());
    x86::Assembler a(&code);
    a.push(x86::rbx);
    a.push(x86::rcx);
    a.push(x86::r12);
    a.push(x86::r13);
    a.push(x86::r14);
    a.push(x86::r15);
    a.mov(x86::rbx, imm(key32));
    a.mov(x86::r15, imm(image_base));
    for (auto& se : string_entries) {
        a.mov(x86::r13, imm(image_base + se.rva));
        a.mov(x86::r14, imm(se.length));
        Label loop_start = a.newLabel();
        Label loop_end = a.newLabel();
        a.bind(loop_start);
        a.cmp(x86::r14, imm(0));
        a.je(loop_end);
        a.mov(x86::r12b, x86::byte_ptr(x86::r13));
        a.mov(x86::r15b, x86::bl);
        a.xor_(x86::r12b, x86::r15b);
        a.not_(x86::r12b);
        a.mov(x86::cl, x86::r12b);
        a.shr(x86::cl, 3);
        a.shl(x86::r12b, 5);
        a.or_(x86::r12b, x86::cl);
        a.not_(x86::r12b);
        a.mov(x86::byte_ptr(x86::r13), x86::r12b);
        a.inc(x86::r13);
        a.dec(x86::r14);
        a.jmp(loop_start);
        a.bind(loop_end);
    }
    a.pop(x86::r15);
    a.pop(x86::r14);
    a.pop(x86::r13);
    a.pop(x86::r12);
    a.pop(x86::rcx);
    a.pop(x86::rbx);
    a.mov(x86::rax, imm(image_base));
    a.add(x86::rax, imm(original_ep));
    a.jmp(x86::rax);
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    if (err != asmjit::kErrorOk || !fn) return false;
    size_t code_size = code.codeSize();
    uint8_t* buf = pe->buffer()->data();
    memcpy(buf + stub_rva, fn, code_size);
    pe->nt()->OptionalHeader.AddressOfEntryPoint = stub_rva;
    dbg_log("[dbg] inject_string_decryption_stub_simple: stub size = %zu bytes\n", code_size);
    return true;
}
bool obfuscator::inject_string_decryption_stub(PIMAGE_SECTION_HEADER sec_stub) {
    if (string_entries.empty()) return true;
    uint32_t ts = pe->nt()->FileHeader.TimeDateStamp;
    uint64_t key = ((uint64_t)ts << 32) | pe->nt()->OptionalHeader.SizeOfStackCommit;
    key ^= 0xCAFEBABEDEADC0DEULL;
    uint32_t stub_rva = sec_stub->VirtualAddress;
    uint32_t ndata_rva = pe->section(".ndata")->VirtualAddress;
    uint32_t sub_imm = stub_rva + 5;
    uint8_t ror_cnt = (uint8_t)(ts & 0x1F);
    uint32_t key32 = (uint32_t)(key & 0xFFFFFFFF);
    JitRuntime rt;
    CodeHolder code;
    code.init(rt.environment());
    x86::Assembler a(&code);
    a.push(x86::rbx);
    a.push(x86::r12);
    a.push(x86::r13);
    a.push(x86::r14);
    a.push(x86::r15);
    a.mov(x86::rbx, imm(key32));
    for (auto& se : string_entries) {
        a.mov(x86::r13, imm(se.rva));
        a.mov(x86::r14, imm(se.length));
        Label loop_start = a.newLabel();
        Label loop_end = a.newLabel();
        a.bind(loop_start);
        a.cmp(x86::r14, imm(0));
        a.je(loop_end);
        a.mov(x86::r12b, x86::byte_ptr(x86::r13));
        a.not_(x86::r12b);
        a.mov(x86::r15b, x86::bl);
        a.shl(x86::r15b, 1);
        a.shl(x86::r15b, 1);
        a.shl(x86::r15b, 1);
        a.not_(x86::r15b);
        a.xor_(x86::r12b, x86::r15b);
        a.mov(x86::byte_ptr(x86::r13), x86::r12b);
        a.inc(x86::r13);
        a.dec(x86::r14);
        a.jmp(loop_start);
        a.bind(loop_end);
    }
    a.call(a.newLabel());
    a.bind(a.newLabel());
    a.pop(x86::r15);
    a.sub(x86::r15, imm(sub_imm));
    a.mov(x86::r12d, x86::dword_ptr(x86::r15, ndata_rva));
    a.xor_(x86::r12d, imm(key32));
    a.ror(x86::r12d, imm(ror_cnt));
    a.mov(x86::eax, x86::r12d);
    a.add(x86::rax, x86::r15);
    a.pop(x86::r15);
    a.pop(x86::r14);
    a.pop(x86::r13);
    a.pop(x86::r12);
    a.pop(x86::rbx);
    a.jmp(x86::rax);
    void* fn = nullptr;
    auto err = rt.add(&fn, &code);
    if (err != asmjit::kErrorOk || !fn) return false;
    size_t code_size = code.codeSize();
    uint8_t* buf = pe->buffer()->data();
    memcpy(buf + stub_rva, fn, code_size);
    pe->nt()->OptionalHeader.AddressOfEntryPoint = stub_rva;
    dbg_log("[dbg] inject_string_decryption_stub: stub size = %zu bytes\n", code_size);
    return true;
}
std::vector<obfuscator::instruction_t> obfuscator::from_jit(uint8_t* code, uint32_t size) {
    std::vector<instruction_t> result;
    if (!code || size == 0) return result;
    uint32_t off = 0;
    ZydisDisassembledInstruction zi = {};
    while (off < size && ZYAN_SUCCESS(ZydisDisassembleIntel(
            ZYDIS_MACHINE_MODE_LONG_64,
            reinterpret_cast<ZyanU64>(code + off), 
            code + off, 
            size - off, 
            &zi))) {
        instruction_t instr;
        instr.inst_id = instruction_id++;
        instr.func_id = -1;
        instr.is_first_instruction = (off == 0);
        instr.runtime_address = reinterpret_cast<uint64_t>(code + off);
        instr.relocated_address = reinterpret_cast<uint64_t>(code + off);
        instr.zyinstr = zi;
        instr.raw_bytes.resize(zi.info.length);
        memcpy(instr.raw_bytes.data(), code + off, zi.info.length);
        result.push_back(std::move(instr));
        off += zi.info.length;
    }
    return result;
}
