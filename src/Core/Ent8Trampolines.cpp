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

#include "ent8/Core/Ent8Engine.hpp"
#include "ent8/Support/Ent8Macros.hpp"
#include <algorithm>
#include <cstring>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#ifdef _WIN32
#include <Windows.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#endif

using namespace std;

void Ent8Engine::emit_trampolines(PIMAGE_SECTION_HEADER sec) {
    auto* nt_hdr = pe->nt();
    auto* sh = IMAGE_FIRST_SECTION(nt_hdr);
    int nsec = pe->section_count();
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
        if (min_sec_va != UINT32_MAX && min_sec_va < nt_hdr->OptionalHeader.SizeOfHeaders) {
            dbg_log("[dbg] Reducing SizeOfHeaders: 0x%08X → 0x%08X\n", nt_hdr->OptionalHeader.SizeOfHeaders,
                    min_sec_va);
            nt_hdr->OptionalHeader.SizeOfHeaders = min_sec_va;
        }
    }
    {
        auto* fh = pe->file_hdr();
        auto* opt = &nt_hdr->OptionalHeader;
        const bool is_usermode_x64 = (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && pe->is_x64());
        bool preserve_cfg = false;
        uint32_t cfg_new_flags = 0u;

        // Preserve CFG on usermode x64 binaries by rebuilding GuardCFFunctionTable to include
        // relocated function entrypoints and lazy decryption helpers alongside original entries.
        if (is_usermode_x64 && (opt->DllCharacteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0 &&
            opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
            const uint32_t lc_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
            const uint32_t lc_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
            auto* buf = pe->buffer()->data();
            const uint64_t bsz = pe->buffer()->size();
            using LC64 = IMAGE_LOAD_CONFIG_DIRECTORY64;
            if (lc_rva && lc_sz >= sizeof(uint32_t) && static_cast<uint64_t>(lc_rva) + lc_sz <= bsz) {
                uint32_t struct_sz = 0;
                memcpy(&struct_sz, buf + lc_rva, sizeof(struct_sz));
                const uint32_t eff_sz = min(lc_sz, struct_sz ? struct_sz : lc_sz);
                if (eff_sz >= offsetof(LC64, GuardFlags) + 4u) {
                    uint64_t chk_ptr = 0, tbl_va = 0, tbl_cnt = 0;
                    uint32_t gflags = 0;
                    memcpy(&chk_ptr, buf + lc_rva + offsetof(LC64, GuardCFCheckFunctionPointer), 8);
                    memcpy(&tbl_va, buf + lc_rva + offsetof(LC64, GuardCFFunctionTable), 8);
                    memcpy(&tbl_cnt, buf + lc_rva + offsetof(LC64, GuardCFFunctionCount), 8);
                    memcpy(&gflags, buf + lc_rva + offsetof(LC64, GuardFlags), 4);
                    const uint32_t extra = (gflags >> 28) & 0x0Fu;
                    const uint32_t stride = 4u + extra;
                    const uint64_t img_base = opt->ImageBase;
                    const uint64_t tbl_rva = (tbl_va >= img_base) ? (tbl_va - img_base) : 0ULL;
                    if (chk_ptr != 0 && tbl_rva != 0 && tbl_cnt > 0 && tbl_cnt < 1000000ULL && stride <= 16u &&
                        tbl_rva + tbl_cnt * stride <= bsz) {
                        vector<pair<uint32_t, uint64_t>> entries;
                        entries.reserve(static_cast<size_t>(tbl_cnt) + functions.size() + 8u);
                        for (uint64_t ei = 0; ei < tbl_cnt; ++ei) {
                            uint32_t erva = 0;
                            memcpy(&erva, buf + tbl_rva + ei * stride, 4);
                            uint64_t meta = 0;
                            if (extra > 0)
                                memcpy(&meta, buf + tbl_rva + ei * stride + 4, min<uint32_t>(extra, 8u));
                            entries.emplace_back(erva, meta);
                        }
                        const uint64_t buf_base = reinterpret_cast<uint64_t>(buf);
                        for (const auto& fn : functions) {
                            if (fn.has_pass(CodeUnit::kSkipUnsafe) || fn.reloc_base_va == 0)
                                continue;
                            uint64_t frva = (fn.reloc_base_va >= buf_base) ? (fn.reloc_base_va - buf_base) : 0ULL;
                            if (frva > 0 && frva < bsz)
                                entries.emplace_back(static_cast<uint32_t>(frva), 0ULL);
                        }
                        if (lazy_helper_rva_ > 0 && lazy_helper_rva_ < bsz)
                            entries.emplace_back(lazy_helper_rva_, 0ULL);
                        if (lazy_eph_helper_rva_ > 0 && lazy_eph_helper_rva_ < bsz)
                            entries.emplace_back(lazy_eph_helper_rva_, 0ULL);
                        if (sec_stub_) {
                            const uint32_t ep_cfg_rva = sec_stub_->VirtualAddress + stub_entry_off_;
                            if (ep_cfg_rva > 0 && ep_cfg_rva < bsz)
                                entries.emplace_back(ep_cfg_rva, 0ULL);
                        }
                        sort(entries.begin(), entries.end(),
                             [](const auto& a, const auto& b) { return a.first < b.first; });
                        vector<pair<uint32_t, uint64_t>> dedup;
                        dedup.reserve(entries.size());
                        for (const auto& e : entries) {
                            if (e.first == 0 || e.first >= bsz)
                                continue;
                            if (dedup.empty() || dedup.back().first != e.first)
                                dedup.push_back(e);
                            else if (dedup.back().second == 0 && e.second != 0)
                                dedup.back().second = e.second;
                        }
                        const uint32_t needed = static_cast<uint32_t>(dedup.size() * stride);
                        const uint32_t align_off = (total_size_used + 15u) & ~15u;
                        const uint32_t oep_reserve = min<uint32_t>(128u * 1024u, sec->SizeOfRawData / 4u);
                        const uint32_t cfg_lim = (sec->SizeOfRawData > oep_reserve) ? (sec->SizeOfRawData - oep_reserve)
                                                                                    : sec->SizeOfRawData;
                        const uint64_t dst_rva64 = static_cast<uint64_t>(sec->VirtualAddress) + align_off;
                        if (needed > 0 && align_off + needed <= cfg_lim && dst_rva64 + needed <= bsz) {
                            vector<uint8_t> cfg_tbl(needed, 0);
                            for (size_t i = 0; i < dedup.size(); ++i) {
                                memcpy(cfg_tbl.data() + i * stride, &dedup[i].first, 4);
                                if (extra > 0)
                                    memcpy(cfg_tbl.data() + i * stride + 4, &dedup[i].second, min<uint32_t>(extra, 8u));
                            }
                            memcpy(buf + dst_rva64, cfg_tbl.data(), needed);
                            total_size_used = align_off + needed;
                            const uint64_t new_tbl_va = img_base + dst_rva64;
                            const uint64_t new_cnt = dedup.size();
                            memcpy(buf + lc_rva + offsetof(LC64, GuardCFFunctionTable), &new_tbl_va, 8);
                            memcpy(buf + lc_rva + offsetof(LC64, GuardCFFunctionCount), &new_cnt, 8);
                            constexpr uint32_t kKeepGuardBits =
                                0x00000100u | 0x00000400u | 0x00000800u | 0x00002000u | 0x00008000u | 0xF0000000u;
                            cfg_new_flags = gflags & kKeepGuardBits;
                            preserve_cfg = true;
                            dbg_log("[dbg] CFG preserved: %llu entries, flags=0x%08X\n",
                                    static_cast<unsigned long long>(new_cnt), cfg_new_flags);
                        }
                    }
                }
            }
        }

        fh->Characteristics &= ~(uint16_t)0x1000u;
        // Preserve DYNAMIC_BASE (0x0040) and HIGH_ENTROPY_VA (0x0020) for full ASLR
        // on both EXEs and DLLs; preserve GUARD_CF (0x4000) when its table was rebuilt.
        const uint16_t kClearDll = preserve_cfg ? static_cast<uint16_t>(0x0080u | 0x0200u)
                                                : static_cast<uint16_t>(0x0080u | 0x4000u | 0x0200u);
        opt->DllCharacteristics &= ~kClearDll;
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_SECURITY) {
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress = 0;
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].Size = 0;
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT) {
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].VirtualAddress = 0;
            opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT].Size = 0;
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG) {
            const uint32_t dbg_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress;
            const uint32_t dbg_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size;
            auto* buf = pe->buffer()->data();
            const uint64_t bsz = pe->buffer()->size();
            const uint64_t hdr_floor = opt->SizeOfHeaders;
            auto overlaps_other_dir = [&](uint64_t start, uint64_t end) -> bool {
                for (DWORD di = 0; di < opt->NumberOfRvaAndSizes && di < IMAGE_NUMBEROF_DIRECTORY_ENTRIES; ++di) {
                    if (di == IMAGE_DIRECTORY_ENTRY_DEBUG || di == IMAGE_DIRECTORY_ENTRY_SECURITY)
                        continue;
                    const uint64_t dva = opt->DataDirectory[di].VirtualAddress;
                    const uint64_t dsz = opt->DataDirectory[di].Size;
                    if (!dva || !dsz)
                        continue;
                    const uint64_t dend = dva + dsz;
                    if (start < dend && end > dva)
                        return true;
                }
                return false;
            };
            uint64_t wiped_bytes = 0;
            uint32_t saved_ex_chars = 0;
            bool had_ex_chars = false;
            if (dbg_rva && dbg_sz >= sizeof(IMAGE_DEBUG_DIRECTORY) && (uint64_t)dbg_rva >= hdr_floor &&
                (uint64_t)dbg_rva + dbg_sz <= bsz) {
                const size_t cnt = dbg_sz / sizeof(IMAGE_DEBUG_DIRECTORY);
                auto* dirs = reinterpret_cast<IMAGE_DEBUG_DIRECTORY*>(buf + dbg_rva);
                for (size_t i = 0; i < cnt; ++i) {
                    const uint64_t p_rva = dirs[i].AddressOfRawData;
                    const uint64_t p_sz = dirs[i].SizeOfData;
                    if (dirs[i].Type == 20u && p_rva && p_sz >= sizeof(uint32_t) && p_rva + sizeof(uint32_t) <= bsz) {
                        memcpy(&saved_ex_chars, buf + p_rva, sizeof(saved_ex_chars));
                        had_ex_chars = true;
                    }
                    if (p_rva && p_sz && p_rva >= hdr_floor && p_rva + p_sz <= bsz &&
                        !overlaps_other_dir(p_rva, p_rva + p_sz)) {
                        memset(buf + p_rva, 0, (size_t)p_sz);
                        wiped_bytes += p_sz;
                    }
                }
                if (!overlaps_other_dir(dbg_rva, (uint64_t)dbg_rva + dbg_sz)) {
                    memset(buf + dbg_rva, 0, dbg_sz);
                    wiped_bytes += dbg_sz;
                }
            }
            if (wiped_bytes > 0)
                dbg_log("[dbg] Wiped debug directory and payload bytes: %llu\n", (unsigned long long)wiped_bytes);
            bool preserved_cet = false;
            if (had_ex_chars && (saved_ex_chars & 0x0001u) != 0u && is_usermode_x64) {
                const uint32_t align_off = (total_size_used + 15u) & ~15u;
                const uint32_t needed = static_cast<uint32_t>(sizeof(IMAGE_DEBUG_DIRECTORY) + sizeof(uint32_t));
                const uint64_t dir_rva64 = static_cast<uint64_t>(sec->VirtualAddress) + align_off;
                if (align_off + needed <= sec->SizeOfRawData && dir_rva64 + needed <= bsz) {
                    const uint32_t val_rva = static_cast<uint32_t>(dir_rva64 + sizeof(IMAGE_DEBUG_DIRECTORY));
                    IMAGE_DEBUG_DIRECTORY ex_dir{};
                    ex_dir.Type = 20u; // IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS
                    ex_dir.SizeOfData = sizeof(uint32_t);
                    ex_dir.AddressOfRawData = val_rva;
                    ex_dir.PointerToRawData = val_rva;
                    memcpy(buf + dir_rva64, &ex_dir, sizeof(ex_dir));
                    memcpy(buf + val_rva, &saved_ex_chars, sizeof(saved_ex_chars));
                    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = static_cast<uint32_t>(dir_rva64);
                    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = sizeof(IMAGE_DEBUG_DIRECTORY);
                    total_size_used = align_off + needed;
                    preserved_cet = true;
                    dbg_log("[dbg] CET_COMPAT preserved via EX_DLLCHARACTERISTICS (0x%08X)\n", saved_ex_chars);
                }
            }
            if (!preserved_cet) {
                opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0;
                opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = 0;
            }
            // Scrub any orphaned CodeView RSDS record left in read-only data sections after DEBUG dir removal.
            uint64_t rsds_wiped = 0;
            auto* sh_all = pe->first_section();
            const int nsec_all = pe->section_count();
            for (int si = 0; si < nsec_all; ++si) {
                const uint32_t ch = sh_all[si].Characteristics;
                if ((ch & IMAGE_SCN_MEM_EXECUTE) != 0u || (ch & IMAGE_SCN_MEM_DISCARDABLE) != 0u)
                    continue;
                if (sh_all[si].VirtualAddress < hdr_floor || sh_all[si].SizeOfRawData < 32u)
                    continue;
                const uint64_t s_begin = sh_all[si].VirtualAddress;
                const uint64_t s_end = min<uint64_t>(bsz, s_begin + sh_all[si].SizeOfRawData);
                for (uint64_t p = s_begin; p + 30u <= s_end; ++p) {
                    if (buf[p] != 'R' || buf[p + 1] != 'S' || buf[p + 2] != 'D' || buf[p + 3] != 'S')
                        continue;
                    uint32_t age = 0;
                    memcpy(&age, buf + p + 20u, sizeof(age));
                    if (age == 0u || age >= 0x01000000u)
                        continue;
                    const uint64_t str_off = p + 24u;
                    const size_t max_len = static_cast<size_t>(min<uint64_t>(260u, s_end - str_off));
                    size_t slen = 0u;
                    bool ok_str = true;
                    while (slen < max_len && buf[str_off + slen] != 0u) {
                        const uint8_t c = buf[str_off + slen];
                        if (c < 0x20u || c > 0x7Eu) {
                            ok_str = false;
                            break;
                        }
                        ++slen;
                    }
                    if (!ok_str || slen < 5u || slen >= max_len)
                        continue;
                    const char* ext = reinterpret_cast<const char*>(buf + str_off + slen - 4u);
                    const bool is_pdb = ((ext[0] == '.') && (ext[1] == 'p' || ext[1] == 'P') &&
                                         (ext[2] == 'd' || ext[2] == 'D') && (ext[3] == 'b' || ext[3] == 'B'));
                    if (!is_pdb)
                        continue;
                    const uint64_t rec_len = 24u + slen + 1u;
                    if (!overlaps_other_dir(p, p + rec_len)) {
                        memset(buf + p, 0, static_cast<size_t>(rec_len));
                        rsds_wiped += rec_len;
                        p += rec_len - 1u;
                    }
                }
            }
            if (rsds_wiped > 0)
                dbg_log("[dbg] Scrubbed orphaned CodeView RSDS bytes: %llu\n", (unsigned long long)rsds_wiped);
            summary_.cet_preserved = preserved_cet;
        }
        summary_.cfg_preserved = preserve_cfg;
        vector<pair<uint32_t, uint32_t>> zeroed_lc_ranges;
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
            uint32_t lc_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
            uint32_t lc_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
            auto* buf = pe->buffer()->data();
            uint32_t bsz = (uint32_t)pe->buffer()->size();
            if (lc_rva && lc_sz >= 4 && (uint64_t)lc_rva + lc_sz <= bsz) {
                uint32_t struct_sz = *reinterpret_cast<const uint32_t*>(buf + lc_rva);
                uint32_t eff_sz = min(lc_sz, struct_sz ? struct_sz : lc_sz);
                // Preserve SecurityCookie (0x58) so CRT/system cookie checks & relocs remain intact;
                // zero CFG, XFG, RFG, EHContinuation, SEHandler, and DVRT fields cleanly.
                auto zero_u64 = [&](size_t off) {
                    if (off + 8 <= eff_sz && (uint64_t)lc_rva + off + 8 <= bsz) {
                        *reinterpret_cast<uint64_t*>(buf + lc_rva + off) = 0;
                        zeroed_lc_ranges.emplace_back(lc_rva + (uint32_t)off, lc_rva + (uint32_t)off + 8u);
                    }
                };
                auto zero_u32 = [&](size_t off) {
                    if (off + 4 <= eff_sz && (uint64_t)lc_rva + off + 4 <= bsz) {
                        *reinterpret_cast<uint32_t*>(buf + lc_rva + off) = 0;
                        zeroed_lc_ranges.emplace_back(lc_rva + (uint32_t)off, lc_rva + (uint32_t)off + 4u);
                    }
                };
                auto zero_u16 = [&](size_t off) {
                    if (off + 2 <= eff_sz && (uint64_t)lc_rva + off + 2 <= bsz)
                        *reinterpret_cast<uint16_t*>(buf + lc_rva + off) = 0;
                };
                using LC64 = IMAGE_LOAD_CONFIG_DIRECTORY64;
                zero_u64(offsetof(LC64, SEHandlerTable));
                zero_u64(offsetof(LC64, SEHandlerCount));
                if (!preserve_cfg) {
                    zero_u64(offsetof(LC64, GuardCFCheckFunctionPointer));
                    zero_u64(offsetof(LC64, GuardCFDispatchFunctionPointer));
                    zero_u64(offsetof(LC64, GuardCFFunctionTable));
                    zero_u64(offsetof(LC64, GuardCFFunctionCount));
                    zero_u32(offsetof(LC64, GuardFlags));
                } else {
                    memcpy(buf + lc_rva + offsetof(LC64, GuardFlags), &cfg_new_flags, 4);
                }
                zero_u64(offsetof(LC64, GuardAddressTakenIatEntryTable));
                zero_u64(offsetof(LC64, GuardAddressTakenIatEntryCount));
                zero_u64(offsetof(LC64, GuardLongJumpTargetTable));
                zero_u64(offsetof(LC64, GuardLongJumpTargetCount));
                zero_u64(offsetof(LC64, DynamicValueRelocTable));
                zero_u64(offsetof(LC64, CHPEMetadataPointer));
                zero_u64(offsetof(LC64, GuardRFFailureRoutine));
                zero_u64(offsetof(LC64, GuardRFFailureRoutineFunctionPointer));
                zero_u32(offsetof(LC64, DynamicValueRelocTableOffset));
                zero_u16(offsetof(LC64, DynamicValueRelocTableSection));
                zero_u64(offsetof(LC64, GuardRFVerifyStackPointerFunctionPointer));
                zero_u32(offsetof(LC64, HotPatchTableOffset));
                zero_u64(offsetof(LC64, GuardEHContinuationTable));
                zero_u64(offsetof(LC64, GuardEHContinuationCount));
                zero_u64(offsetof(LC64, GuardXFGCheckFunctionPointer));
                zero_u64(offsetof(LC64, GuardXFGDispatchFunctionPointer));
                zero_u64(offsetof(LC64, GuardXFGTableDispatchFunctionPointer));
                zero_u64(offsetof(LC64, CastGuardOsDeterminedFailureMode));
                zero_u64(offsetof(LC64, GuardMemcpyFunctionPointer));
                dbg_log("[dbg] LoadConfig CFG/XFG/EH/DVRT fields zeroed (SecurityCookie preserved)\n");
            }
        }
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
            // Keep .reloc live for ASLR on both EXEs and DLLs, neutralizing entries
            // pointing into relocated/poisoned .text function bodies or zeroed LoadConfig slots.
            auto* txt_sec = pe->section(".text");
            uint32_t rel_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
            uint32_t rel_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
            auto* buf = pe->buffer()->data();
            uint32_t bsz = (uint32_t)pe->buffer()->size();
            if (txt_sec && rel_rva && rel_sz && (uint64_t)rel_rva + rel_sz <= bsz) {
                vector<pair<uint32_t, uint32_t>> poisoned = zeroed_lc_ranges;
                for (const auto& fn : functions) {
                    if (fn.has_pass(CodeUnit::kSkipUnsafe) || fn.offset == (uint32_t)-1 || fn.compacted_size == 0 ||
                        fn.reloc_base_va == 0)
                        continue;
                    uint64_t s64 = (uint64_t)txt_sec->VirtualAddress + fn.offset;
                    uint64_t e64 = s64 + fn.size;
                    if (e64 <= bsz)
                        poisoned.emplace_back((uint32_t)s64, (uint32_t)e64);
                }
                sort(poisoned.begin(), poisoned.end());
                vector<pair<uint32_t, uint32_t>> merged_poison;
                merged_poison.reserve(poisoned.size());
                for (const auto& iv : poisoned) {
                    if (merged_poison.empty() || iv.first > merged_poison.back().second)
                        merged_poison.push_back(iv);
                    else if (iv.second > merged_poison.back().second)
                        merged_poison.back().second = iv.second;
                }
                uint32_t pos = 0;
                int neutralized = 0;
                while (pos + sizeof(IMAGE_BASE_RELOCATION) <= rel_sz) {
                    auto* blk = reinterpret_cast<IMAGE_BASE_RELOCATION*>(buf + rel_rva + pos);
                    if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) || pos + blk->SizeOfBlock > rel_sz)
                        break;
                    uint32_t count = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                    auto* entries = reinterpret_cast<uint16_t*>(blk + 1);
                    for (uint32_t ei = 0; ei < count; ++ei) {
                        uint16_t val = entries[ei];
                        uint16_t typ = val >> 12;
                        if (typ == IMAGE_REL_BASED_ABSOLUTE)
                            continue;
                        uint32_t rva = blk->VirtualAddress + (val & 0x0FFFu);
                        auto it =
                            upper_bound(merged_poison.begin(), merged_poison.end(), rva,
                                        [](uint32_t v, const pair<uint32_t, uint32_t>& p) { return v < p.first; });
                        if (it != merged_poison.begin()) {
                            const auto& prev = *(it - 1);
                            if (rva >= prev.first && rva < prev.second) {
                                entries[ei] = 0; // IMAGE_REL_BASED_ABSOLUTE (no-op)
                                ++neutralized;
                            }
                        }
                    }
                    pos += blk->SizeOfBlock;
                }
                dbg_log("[dbg] ASLR .reloc preserved (%d poisoned .text/LoadConfig entries neutralized)\n",
                        neutralized);
            }
        }
        dbg_log("[dbg] PE headers sanitized:\n");
        dbg_log("       FileHeader.Characteristics now: 0x%04X (IMAGE_FILE_SYSTEM cleared)\n", fh->Characteristics);
        dbg_log("       DllCharacteristics now:         0x%04X (GUARD_CF cleared, ASLR preserved)\n",
                opt->DllCharacteristics);
        dbg_log("       SizeOfHeaders:                  0x%08X\n", opt->SizeOfHeaders);
    }
    auto* txt = pe->section(".text");
    if (!txt) {
        println(MSG_ERR_FATAL "emit_trampolines: .text section not found!");
        return;
    }
    auto* base = pe->buffer()->data();
    uint32_t buf_size = (uint32_t)pe->buffer()->size();
    auto* opt_hdr = &pe->nt()->OptionalHeader;
    tramp_table_rva_ = 0;
    tramp_table_off_ = 0;
    tramp_table_pages_sz_ = 0;
    tramp_table_cnt_ = 0;
    tramp_table_dsts_.clear();

    // Reserve a page-aligned encrypted indirect jump table in .ent80 (below lazy pool)
    // so .text trampolines use FF 25 [rip+disp32] instead of plain E9 rel32 links.
    vector<size_t> indir_fn_indices;
    if (sec_keys_ && opt_hdr->Subsystem != IMAGE_SUBSYSTEM_NATIVE && opt_hdr->AddressOfEntryPoint != 0) {
        indir_fn_indices.reserve(functions.size());
        for (size_t fi = 0; fi < functions.size(); ++fi) {
            const auto& fn = functions[fi];
            if (fn.has_pass(CodeUnit::kSkipUnsafe) || fn.offset == (uint32_t)-1 || fn.compacted_size == 0 ||
                fn.reloc_base_va < (uint64_t)base)
                continue;
            const uint64_t src_rva64 = (uint64_t)txt->VirtualAddress + fn.offset;
            if (fn.size >= 5u && src_rva64 + 5ULL <= buf_size)
                indir_fn_indices.push_back(fi);
        }
        const uint32_t tbl_end = (lazy_pool_start_ > 0u) ? lazy_pool_start_ : sec_keys_->SizeOfRawData;
        const uint32_t needed_bytes = static_cast<uint32_t>(indir_fn_indices.size() * sizeof(uint64_t));
        const uint32_t pages_sz = (needed_bytes + 0xFFFu) & ~0xFFFu;
        if (!indir_fn_indices.empty() && tbl_end > pages_sz + PE_NDATA_TABLES_OFFSET + 8192u &&
            (uint64_t)sec_keys_->VirtualAddress + tbl_end <= buf_size) {
            const uint32_t tbl_off = (tbl_end - pages_sz) & ~0xFFFu;
            tramp_table_off_ = tbl_off;
            tramp_table_rva_ = sec_keys_->VirtualAddress + tbl_off;
            tramp_table_pages_sz_ = pages_sz;
            tramp_table_cnt_ = static_cast<uint32_t>(indir_fn_indices.size());
            tramp_table_key_ = ent8_rand32() | 0x01010101u;
            tramp_table_mul_ = (ent8_rand32() | 1u) | 0x01000001u;
            tramp_table_add_ = ent8_rand32() | 0x01010101u;
            tramp_table_dsts_.assign(tramp_table_cnt_, 0u);
            memset(base + tramp_table_rva_, 0, pages_sz);
        } else {
            indir_fn_indices.clear();
        }
    }
    vector<uint32_t> slot_perm(tramp_table_cnt_);
    for (uint32_t i = 0; i < tramp_table_cnt_; ++i)
        slot_perm[i] = i;
    for (uint32_t i = tramp_table_cnt_; i > 1u; --i) {
        const uint32_t j = ent8_rand32() % i;
        swap(slot_perm[i - 1u], slot_perm[j]);
    }
    unordered_map<size_t, uint32_t> fn_to_slot;
    fn_to_slot.reserve(indir_fn_indices.size());
    for (size_t i = 0; i < indir_fn_indices.size(); ++i)
        fn_to_slot[indir_fn_indices[i]] = slot_perm[i];

    // Pre-allocate shuffled indirect FF 25 bounce thunks in sec_code for 5-byte functions
    // so even 5-byte E9 trampolines never link straight to a relocated body on disk.
    unordered_map<size_t, uint32_t> fn5_bounce_rva;
    {
        vector<size_t> f5_list;
        for (size_t fi : indir_fn_indices) {
            if (functions[fi].size == 5u)
                f5_list.push_back(fi);
        }
        for (size_t i = f5_list.size(); i > 1u; --i) {
            const size_t j = ent8_rand32() % i;
            swap(f5_list[i - 1u], f5_list[j]);
        }
        uint32_t bcur = (total_size_used + 15u) & ~15u;
        const uint32_t oep_reserve = sec ? min<uint32_t>(128u * 1024u, sec->SizeOfRawData / 4u) : 0u;
        const uint32_t sec_lim = (sec && sec->SizeOfRawData > oep_reserve) ? (sec->SizeOfRawData - oep_reserve)
                                                                           : (sec ? sec->SizeOfRawData : 0u);
        for (size_t fi : f5_list) {
            const uint32_t sidx = fn_to_slot[fi];
            const uint32_t slot_rva = tramp_table_rva_ + sidx * static_cast<uint32_t>(sizeof(uint64_t));
            const uint32_t pfx_kind = ent8_rand32() % 4u;
            const uint32_t pfx_len = (pfx_kind == 1u) ? 1u : ((pfx_kind == 2u) ? 2u : ((pfx_kind == 3u) ? 3u : 0u));
            const uint32_t thunk_sz = pfx_len + 6u;
            if (!sec || bcur + thunk_sz > sec_lim || (uint64_t)sec->VirtualAddress + bcur + thunk_sz > buf_size)
                break;
            const uint32_t brva = sec->VirtualAddress + bcur;
            const int64_t max_disp = (int64_t)slot_rva - (int64_t)(brva + pfx_len);
            if (max_disp <= -0x7FFF0000LL || max_disp >= 0x7FFF0000LL)
                continue;
            if (pfx_len == 1u) {
                base[brva] = 0x90u;
            } else if (pfx_len == 2u) {
                base[brva] = 0x66u;
                base[brva + 1u] = 0x90u;
            } else if (pfx_len == 3u) {
                base[brva] = 0x0Fu;
                base[brva + 1u] = 0x1Fu;
                base[brva + 2u] = 0x00u;
            }
            const int32_t bdisp = static_cast<int32_t>((int64_t)slot_rva - (int64_t)(brva + pfx_len + 6u));
            base[brva + pfx_len + 0u] = 0xFFu;
            base[brva + pfx_len + 1u] = 0x25u;
            memcpy(base + brva + pfx_len + 2u, &bdisp, 4u);
            fn5_bounce_rva[fi] = brva;
            bcur = (bcur + thunk_sz + 15u) & ~15u;
        }
        if (bcur > total_size_used)
            total_size_used = bcur;
    }

    int n_written = 0;
    int n_skipped = 0;
    int n_indirect = 0;
    for (size_t fi = 0; fi < functions.size(); ++fi) {
        const auto& fn = functions[fi];
        if (fn.has_pass(CodeUnit::kSkipUnsafe) || fn.offset == (uint32_t)-1)
            continue;
        if (fn.compacted_size == 0 || fn.reloc_base_va == 0) {
            ++n_skipped;
            continue;
        }
        uint64_t first_reloc = fn.reloc_base_va;
        if (first_reloc < (uint64_t)base) {
            println(MSG_WARN "emit_trampolines: '%s' invalid reloc_base_va — skipped", fn.name.c_str());
            ++n_skipped;
            continue;
        }
        const uint64_t src_rva64 = (uint64_t)txt->VirtualAddress + fn.offset;
        const uint64_t dst_rva64 = first_reloc - (uint64_t)base;
        if (src_rva64 + 5ULL > buf_size) {
            println(MSG_WARN "emit_trampolines: '%s' src_rva=0x%llX out of buffer — skipped", fn.name.c_str(),
                    (unsigned long long)src_rva64);
            ++n_skipped;
            continue;
        }
        if (dst_rva64 >= buf_size) {
            println(MSG_WARN "emit_trampolines: '%s' dst_rva=0x%llX out of buffer — skipped", fn.name.c_str(),
                    (unsigned long long)dst_rva64);
            ++n_skipped;
            continue;
        }
        uint32_t src_rva = (uint32_t)src_rva64;
        uint32_t dst_rva = (uint32_t)dst_rva64;
        uint32_t poison_end = (uint32_t)min<uint64_t>(buf_size, src_rva64 + fn.size);

        static const uint8_t kDecoyFrags[][4] = {
            {4, 0x48, 0x83, 0xEC}, // sub rsp, imm8 (partial + imm)
            {3, 0x48, 0x89, 0xC8}, // mov rax, rcx
            {3, 0x48, 0x85, 0xC0}, // test rax, rax
            {2, 0x31, 0xC0, 0x00}, // xor eax, eax
            {3, 0x48, 0x89, 0xD8}, // mov rax, rbx
            {1, 0x53, 0x00, 0x00}, // push rbx
            {1, 0x5B, 0x00, 0x00}, // pop rbx
            {1, 0x90, 0x00, 0x00}, // nop
            {3, 0x44, 0x89, 0xC0}, // mov eax, r8d
            {1, 0xC3, 0x00, 0x00}, // ret
            {1, 0xCC, 0x00, 0x00}, // int3
        };
        auto fill_code_decoys = [&](uint32_t from, uint32_t to) {
            uint32_t pos = from;
            while (pos < to) {
                const uint32_t rem = to - pos;
                const auto& f = kDecoyFrags[ent8_rand32() % ARRAY_SIZE(kDecoyFrags)];
                if (f[0] == 4u && rem >= 4u) {
                    base[pos + 0] = f[1];
                    base[pos + 1] = f[2];
                    base[pos + 2] = f[3];
                    base[pos + 3] = (uint8_t)(0x20u + (ent8_rand32() & 0x38u));
                    pos += 4u;
                } else if (f[0] <= 3u && f[0] <= rem) {
                    for (uint32_t k = 0; k < f[0]; ++k)
                        base[pos + k] = f[k + 1];
                    pos += f[0];
                } else {
                    base[pos++] = (ent8_rand32() & 1u) ? 0x90u : 0xCCu;
                }
            }
        };

        auto write_ff25 = [&](uint32_t at_rva, uint32_t slot_rva) {
            const int32_t disp = (int32_t)((int64_t)slot_rva - (int64_t)(at_rva + 6u));
            base[at_rva + 0u] = 0xFF;
            base[at_rva + 1u] = 0x25;
            *(int32_t*)(base + at_rva + 2u) = disp;
        };
        auto slot_it = fn_to_slot.find(fi);
        bool emitted_indir = false;
        if (slot_it != fn_to_slot.end() && tramp_table_rva_ != 0u) {
            const uint32_t sidx = slot_it->second;
            const uint32_t slot_rva = tramp_table_rva_ + sidx * static_cast<uint32_t>(sizeof(uint64_t));
            const int64_t max_disp = (int64_t)slot_rva - (int64_t)src_rva;
            auto b_it = fn5_bounce_rva.find(fi);
            if (b_it != fn5_bounce_rva.end()) {
                tramp_table_dsts_[sidx] = dst_rva;
                const int32_t disp = (int32_t)((int64_t)b_it->second - (int64_t)(src_rva + 5u));
                base[src_rva] = 0xE9u;
                *(int32_t*)(base + src_rva + 1u) = disp;
                emitted_indir = true;
                ++n_indirect;
            } else if (fn.size >= 6u && max_disp > -0x7FFF0000LL && max_disp < 0x7FFF0000LL) {
                tramp_table_dsts_[sidx] = dst_rva;
                const uint32_t form = ent8_rand32() % 4u;
                if (form == 1u && fn.size >= 14u && (uint64_t)src_rva + 14ULL <= buf_size) {
                    const uint32_t skip = 2u + (ent8_rand32() % 5u);
                    const uint32_t jmp_off = 2u + skip;
                    base[src_rva] = 0xEB;
                    base[src_rva + 1u] = (uint8_t)skip;
                    fill_code_decoys(src_rva + 2u, src_rva + jmp_off);
                    write_ff25(src_rva + jmp_off, slot_rva);
                    fill_code_decoys(src_rva + jmp_off + 6u, poison_end);
                } else if (form == 2u && fn.size >= 12u && (uint64_t)src_rva + 12ULL <= buf_size) {
                    static const uint8_t kNops[][6] = {
                        {3, 0x0F, 0x1F, 0x00, 0x00, 0x00},
                        {4, 0x0F, 0x1F, 0x40, 0x00, 0x00},
                        {5, 0x0F, 0x1F, 0x44, 0x00, 0x00},
                    };
                    const auto& np = kNops[ent8_rand32() % ARRAY_SIZE(kNops)];
                    for (uint32_t k = 0; k < np[0]; ++k)
                        base[src_rva + k] = np[1u + k];
                    write_ff25(src_rva + np[0], slot_rva);
                    fill_code_decoys(src_rva + np[0] + 6u, poison_end);
                } else if (form == 3u && fn.size >= 9u && (uint64_t)src_rva + 9ULL <= buf_size) {
                    static const uint8_t kIdMovs[][3] = {
                        {0x48, 0x89, 0xC0}, // mov rax, rax
                        {0x48, 0x89, 0xC9}, // mov rcx, rcx
                        {0x48, 0x89, 0xD2}, // mov rdx, rdx
                    };
                    const auto& mv = kIdMovs[ent8_rand32() % ARRAY_SIZE(kIdMovs)];
                    memcpy(base + src_rva, mv, 3u);
                    write_ff25(src_rva + 3u, slot_rva);
                    fill_code_decoys(src_rva + 9u, poison_end);
                } else if (fn.size >= 8u && (uint64_t)src_rva + 8ULL <= buf_size && (ent8_rand32() & 1u) != 0u) {
                    base[src_rva] = 0x66u;
                    base[src_rva + 1u] = 0x90u;
                    write_ff25(src_rva + 2u, slot_rva);
                    fill_code_decoys(src_rva + 8u, poison_end);
                } else {
                    fill_code_decoys(src_rva + 6u, poison_end);
                    write_ff25(src_rva, slot_rva);
                }
                emitted_indir = true;
                ++n_indirect;
            }
        }
        if (!emitted_indir) {
            const uint32_t dform = ent8_rand32() % 4u;
            if (dform == 1u && fn.size >= 9u && (uint64_t)src_rva + 9ULL <= buf_size) {
                const uint32_t max_skip = min<uint32_t>(5u, fn.size - 7u);
                const uint32_t skip = (max_skip > 2u) ? (2u + (ent8_rand32() % (max_skip - 1u))) : 2u;
                const uint32_t jmp_off = 2u + skip;
                const int32_t disp = (int32_t)((int64_t)dst_rva - (int64_t)(src_rva + jmp_off + 5u));
                base[src_rva] = 0xEB;
                base[src_rva + 1u] = (uint8_t)skip;
                fill_code_decoys(src_rva + 2u, src_rva + jmp_off);
                base[src_rva + jmp_off] = 0xE9;
                *(int32_t*)(base + src_rva + jmp_off + 1u) = disp;
                fill_code_decoys(src_rva + jmp_off + 5u, poison_end);
            } else if (dform == 2u && fn.size >= 8u && (uint64_t)src_rva + 8ULL <= buf_size) {
                static const uint8_t kDnops[][5] = {
                    {3, 0x0F, 0x1F, 0x00, 0x00},
                    {4, 0x0F, 0x1F, 0x40, 0x00},
                    {2, 0x66, 0x90, 0x00, 0x00},
                };
                uint32_t idx = ent8_rand32() % 3u;
                while (fn.size < static_cast<uint32_t>(kDnops[idx][0]) + 5u)
                    idx = 2u;
                const auto& np = kDnops[idx];
                const uint32_t pfx = np[0];
                for (uint32_t k = 0; k < pfx; ++k)
                    base[src_rva + k] = np[1u + k];
                const int32_t disp = (int32_t)((int64_t)dst_rva - (int64_t)(src_rva + pfx + 5u));
                base[src_rva + pfx] = 0xE9;
                *(int32_t*)(base + src_rva + pfx + 1u) = disp;
                fill_code_decoys(src_rva + pfx + 5u, poison_end);
            } else if (dform == 3u && fn.size >= 7u && (uint64_t)src_rva + 7ULL <= buf_size) {
                const uint32_t pfx = (fn.size >= 8u && (ent8_rand32() & 1u) != 0u) ? 2u : 1u;
                if (pfx == 2u) {
                    base[src_rva] = 0x66u;
                    base[src_rva + 1u] = 0x90u;
                } else {
                    base[src_rva] = 0x90u;
                }
                const int32_t disp = (int32_t)((int64_t)dst_rva - (int64_t)(src_rva + pfx + 5u));
                base[src_rva + pfx] = 0xE9;
                *(int32_t*)(base + src_rva + pfx + 1u) = disp;
                fill_code_decoys(src_rva + pfx + 5u, poison_end);
            } else if (fn.size >= 6u && (uint64_t)src_rva + 6ULL <= buf_size && (ent8_rand32() & 1u) != 0u) {
                base[src_rva] = 0x90u;
                const int32_t disp = (int32_t)((int64_t)dst_rva - (int64_t)(src_rva + 6u));
                base[src_rva + 1u] = 0xE9;
                *(int32_t*)(base + src_rva + 2u) = disp;
                fill_code_decoys(src_rva + 6u, poison_end);
            } else {
                const int32_t disp = (int32_t)((int64_t)dst_rva - (int64_t)(src_rva + 5u));
                fill_code_decoys(src_rva + 5u, poison_end);
                base[src_rva] = 0xE9;
                *(int32_t*)(base + src_rva + 1u) = disp;
            }
        }

        ++n_written;
    }
    dbg_log("[dbg] emit_trampolines: %d trampolines written (%d indirect), %d skipped\n", n_written, n_indirect,
            n_skipped);
}

void Ent8Engine::emit_textx_pdata(PIMAGE_SECTION_HEADER sec_code, PIMAGE_SECTION_HEADER sec_stub) {
    auto* buf = pe->buffer()->data();
    auto* nt = pe->nt();
    auto* opt = &nt->OptionalHeader;
    uint32_t buf_size = (uint32_t)pe->buffer()->size();
    if (opt->Subsystem == IMAGE_SUBSYSTEM_NATIVE) {
        dbg_log("[dbg] emit_textx_pdata: skipped (NATIVE subsystem — kernel image)\n");
        return;
    }
    unordered_map<uint32_t, uint32_t> orig_unwind;
    auto* txt = pe->section(".text");
    if (txt && opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        uint32_t old_pdata_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
        uint32_t old_pdata_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        if (old_pdata_rva && old_pdata_sz && (uint64_t)old_pdata_rva < buf_size) {
            uint32_t n = min<uint32_t>(old_pdata_sz, buf_size - old_pdata_rva) / 12u;
            for (uint32_t i = 0; i < n; ++i) {
                const uint64_t ent_off = (uint64_t)old_pdata_rva + (uint64_t)i * 12u;
                if (ent_off + 12ULL > buf_size)
                    break;
                auto* e = reinterpret_cast<uint32_t*>(buf + ent_off);
                orig_unwind[e[0]] = e[2];
            }
        }
    }
    dbg_log("[dbg] emit_textx_pdata: loaded %zu original .pdata entries\n", orig_unwind.size());
    // Reserve the first 16384 bytes of .rsdata for the polymorphic entry decryptor
    // stub, multi-DLL PEB export resolver, and dedicated PackMeta page so UNWIND_INFO and .pdata never collide.
    constexpr uint32_t kNullUnwindOffset = 16384u;
    constexpr uint32_t kPdataOffset = 16392u;
    const uint64_t null_unwind_rva64 = (uint64_t)sec_stub->VirtualAddress + kNullUnwindOffset;
    if (kNullUnwindOffset + 4u > sec_stub->SizeOfRawData || null_unwind_rva64 + 4ULL > buf_size) {
        println(MSG_WARN "emit_textx_pdata: no space for null UNWIND_INFO — skipped");
        return;
    }
    uint32_t null_unwind_rva = (uint32_t)null_unwind_rva64;
    buf[null_unwind_rva + 0] = 0x01;
    buf[null_unwind_rva + 1] = 0x00;
    buf[null_unwind_rva + 2] = 0x00;
    buf[null_unwind_rva + 3] = 0x00;

    struct PdataEntry {
        uint32_t begin_rva, end_rva, unwind_rva;
    };

    vector<pair<uint32_t, uint32_t>> relocated_orig_ranges;
    if (txt) {
        relocated_orig_ranges.reserve(functions.size());
        for (const auto& fn : functions) {
            if (fn.has_pass(CodeUnit::kSkipUnsafe) || fn.compacted_size == 0 || fn.reloc_base_va == 0 ||
                fn.offset == (uint32_t)-1)
                continue;
            relocated_orig_ranges.emplace_back(txt->VirtualAddress + fn.offset,
                                               txt->VirtualAddress + fn.offset + fn.size);
        }
        sort(relocated_orig_ranges.begin(), relocated_orig_ranges.end());
    }
    auto in_relocated_range = [&](uint32_t rva) -> bool {
        auto it = upper_bound(relocated_orig_ranges.begin(), relocated_orig_ranges.end(), rva,
                              [](uint32_t v, const pair<uint32_t, uint32_t>& iv) { return v < iv.first; });
        return it != relocated_orig_ranges.begin() && rva < (it - 1)->second;
    };
    vector<PdataEntry> entries;
    entries.reserve(functions.size() + 4096);
    uint32_t textx_count = 0;
    {
        uint32_t old_rva = 0, old_sz = 0;
        if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            old_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
            old_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
        }
        // Preserve any relocated target referenced by an unrelocated UNW_FLAG_CHAININFO block.
        unordered_set<uint32_t> chained_keep;
        unordered_set<uint32_t> merged_chain_roots;
        if (old_rva && old_sz && (uint64_t)old_rva < buf_size) {
            uint32_t n = min<uint32_t>(old_sz, buf_size - old_rva) / 12u;
            for (uint32_t i = 0; i < n; ++i) {
                const uint64_t ent_off = (uint64_t)old_rva + (uint64_t)i * 12u;
                if (ent_off + 12ULL > buf_size)
                    break;
                auto* e = reinterpret_cast<const uint32_t*>(buf + ent_off);
                if (e[0] == 0)
                    continue;
                uint32_t u_rva = e[2];
                const bool ent_reloc = in_relocated_range(e[0]);
                for (int depth = 0; depth < 32 && u_rva != 0 && (uint64_t)u_rva + 4ULL <= buf_size; ++depth) {
                    const uint8_t flags = buf[u_rva] >> 3;
                    if ((flags & UNW_FLAG_CHAININFO) == 0)
                        break;
                    const uint8_t cnt = buf[u_rva + 2];
                    const uint32_t align_cnt = (cnt + 1u) & ~1u;
                    const uint64_t ch_off = (uint64_t)u_rva + 4ULL + (uint64_t)align_cnt * 2ULL;
                    if (ch_off + 12ULL > buf_size)
                        break;
                    uint32_t cb = 0, cu = 0;
                    memcpy(&cb, buf + ch_off, 4);
                    memcpy(&cu, buf + ch_off + 8, 4);
                    if (ent_reloc)
                        merged_chain_roots.insert(cb);
                    else
                        chained_keep.insert(cb);
                    u_rva = cu;
                }
            }
        }
        uint32_t orig_count = 0;
        uint32_t scrubbed_count = 0;
        if (old_rva && old_sz && (uint64_t)old_rva < buf_size) {
            uint32_t n = min<uint32_t>(old_sz, buf_size - old_rva) / 12u;
            for (uint32_t i = 0; i < n; ++i) {
                const uint64_t ent_off = (uint64_t)old_rva + (uint64_t)i * 12u;
                if (ent_off + 12ULL > buf_size)
                    break;
                auto* e = reinterpret_cast<uint32_t*>(buf + ent_off);
                if (e[0] == 0)
                    continue;
                if (in_relocated_range(e[0]) && !chained_keep.count(e[0])) {
                    ++scrubbed_count;
                    continue;
                }
                entries.push_back({e[0], e[1], e[2]});
                ++orig_count;
            }
        }
        dbg_log("[dbg] emit_textx_pdata: kept %u unrelocated, omitted %u relocated .text entries\n", orig_count,
                scrubbed_count);
        for (const auto& fn : functions) {
            if (fn.has_pass(CodeUnit::kSkipUnsafe) || fn.compacted_size == 0 || fn.reloc_base_va == 0)
                continue;
            uint32_t begin_rva = (uint32_t)(fn.reloc_base_va - (uint64_t)buf);
            uint32_t end_rva = begin_rva + fn.compacted_size;
            if (begin_rva < sec_code->VirtualAddress || end_rva > sec_code->VirtualAddress + sec_code->SizeOfRawData)
                continue;
            uint32_t unwind_rva = null_unwind_rva;
            if (txt) {
                const uint32_t orig_rva = txt->VirtualAddress + fn.offset;
                if (!merged_chain_roots.count(orig_rva)) {
                    auto uit = orig_unwind.find(orig_rva);
                    if (uit != orig_unwind.end() && uit->second != 0)
                        unwind_rva = uit->second;
                }
            }
            entries.push_back({begin_rva, end_rva, unwind_rva});
            ++textx_count;
        }
    }
    dbg_log("[dbg] emit_textx_pdata: added %u .textx entries (NULL UNWIND_INFO)\n", textx_count);
    // Emit standalone realistic decoy x64 functions at the tail of .textx and
    // register valid .pdata RUNTIME_FUNCTION entries so static disassemblers
    // (IDA/Ghidra/Binary Ninja) discover convincing cross-calling decoy bodies.
    {
        Ent8FastRng decoy_rng{};
        uint32_t cursor = (total_size_used + 15u) & ~15u;
        const uint32_t oep_reserve = min<uint32_t>(128u * 1024u, sec_code->SizeOfRawData / 4u);
        uint32_t sec_limit =
            (sec_code->SizeOfRawData > oep_reserve) ? (sec_code->SizeOfRawData - oep_reserve) : sec_code->SizeOfRawData;
        vector<uint32_t> decoy_rvas;
        constexpr int kNumDecoys = 24;
        int emitted_decoys = 0;
        for (int di = 0; di < kNumDecoys; ++di) {
            auto& ch = acquire_code_holder();
            x86::Assembler a(&ch);
            asmjit::Label loop_lbl = a.newLabel();
            asmjit::Label alt_lbl = a.newLabel();
            asmjit::Label done_lbl = a.newLabel();

            uint32_t k1 = decoy_rng() | 1u;
            uint32_t k2 = decoy_rng();
            uint8_t r1 = (uint8_t)(1u + (decoy_rng() % 31u));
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
                uint32_t cur_rva = sec_code->VirtualAddress + cursor;
                uint32_t call_off = (uint32_t)ch.textSection()->buffer().size();
                uint32_t tgt_rva = decoy_rvas[decoy_rng() % decoy_rvas.size()];
                int32_t rel32 = (int32_t)(tgt_rva - (cur_rva + call_off + 5u));
                uint8_t call_ins[5] = {0xE8, 0, 0, 0, 0};
                memcpy(call_ins + 1, &rel32, 4);
                a.embed(call_ins, 5);
            }
            a.add(x86::rsp, 0x30);
            a.pop(x86::rbp);
            a.ret();

            if (!ch.textSection())
                break;
            const auto& cbuf = ch.textSection()->buffer();
            uint32_t fsz = (uint32_t)cbuf.size();
            if (fsz == 0 || static_cast<uint64_t>(cursor) + fsz > sec_limit)
                break;
            const uint64_t begin_rva64 = static_cast<uint64_t>(sec_code->VirtualAddress) + cursor;
            const uint64_t end_rva64 = begin_rva64 + fsz;
            if (end_rva64 > buf_size)
                break;
            uint32_t begin_rva = (uint32_t)begin_rva64;
            uint32_t end_rva = (uint32_t)end_rva64;
            memcpy(buf + begin_rva, cbuf.data(), fsz);
            entries.push_back({begin_rva, end_rva, null_unwind_rva});
            decoy_rvas.push_back(begin_rva);
            cursor = (cursor + fsz + 15u) & ~15u;
            ++emitted_decoys;
        }
        if (cursor > total_size_used)
            total_size_used = cursor;
        dbg_log("[dbg] emit_textx_pdata: emitted %d standalone decoy functions\n", emitted_decoys);
    }
    // Relocate an unrelocated entry-point function (e.g. mainCRTStartup) into sec_code while preserving
    // instruction offsets for UNWIND_INFO, cloning/relocating __C_specific_handler ScopeTable when present,
    // scrubbing original .text bytes and .pdata bounds, and bumping any adjacent predecessor EndAddress.
    if (txt && opt->AddressOfEntryPoint != 0u) {
        const uint32_t orig_ep_rva = opt->AddressOfEntryPoint;
        const uint32_t txt_start = txt->VirtualAddress;
        const uint32_t txt_end =
            (uint32_t)min<uint64_t>(buf_size, (uint64_t)txt_start + max(txt->Misc.VirtualSize, txt->SizeOfRawData));
        if (orig_ep_rva >= txt_start && orig_ep_rva < txt_end && !in_relocated_range(orig_ep_rva)) {
            size_t ep_idx = SIZE_MAX;
            for (size_t ei = 0; ei < entries.size(); ++ei) {
                if (entries[ei].begin_rva == orig_ep_rva) {
                    ep_idx = ei;
                    break;
                }
            }
            if (ep_idx != SIZE_MAX) {
                const uint32_t ep_end = entries[ep_idx].end_rva;
                const uint32_t ep_uw = entries[ep_idx].unwind_rva;
                const uint32_t ep_sz = (ep_end > orig_ep_rva) ? (ep_end - orig_ep_rva) : 0u;
                bool ok = (ep_sz > 0u && ep_sz <= 256u && ep_end <= txt_end);

                // Ensure no other .pdata entry overlaps (orig_ep_rva, ep_end).
                if (ok) {
                    for (size_t ei = 0; ei < entries.size(); ++ei) {
                        if (ei == ep_idx)
                            continue;
                        if (entries[ei].begin_rva > orig_ep_rva && entries[ei].begin_rva < ep_end) {
                            ok = false;
                            break;
                        }
                    }
                }
                // Ensure no DIR64 relocation, TLS callback, analyzed call, or raw .text E8/E9 targets orig_ep_rva.
                if (ok && opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_BASERELOC) {
                    const uint32_t rel_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
                    const uint32_t rel_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
                    const uint64_t img_base = opt->ImageBase;
                    if (rel_rva && rel_sz && (uint64_t)rel_rva + rel_sz <= buf_size) {
                        uint32_t pos = 0;
                        while (ok && (uint64_t)pos + sizeof(IMAGE_BASE_RELOCATION) <= rel_sz) {
                            const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(buf + rel_rva + pos);
                            if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
                                (uint64_t)pos + blk->SizeOfBlock > rel_sz)
                                break;
                            const uint32_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(uint16_t);
                            const auto* ents = reinterpret_cast<const uint16_t*>(blk + 1);
                            for (uint32_t k = 0; k < cnt; ++k) {
                                if ((ents[k] >> 12) == IMAGE_REL_BASED_DIR64) {
                                    const uint64_t slot = (uint64_t)blk->VirtualAddress + (ents[k] & 0x0FFFu);
                                    if (slot + 8ULL <= buf_size) {
                                        uint64_t ptr_va = 0;
                                        memcpy(&ptr_va, buf + slot, sizeof(ptr_va));
                                        if (ptr_va == img_base + orig_ep_rva) {
                                            ok = false;
                                            break;
                                        }
                                    }
                                }
                            }
                            pos += blk->SizeOfBlock;
                        }
                    }
                }
                if (ok) {
                    const uint64_t fb = reinterpret_cast<uint64_t>(buf);
                    for (const auto& fn : functions) {
                        for (const auto& pi : fn.pre_insns) {
                            if ((pi.flags & 2u) != 0 && (pi.flags & 4u) == 0 && pi.data_target_va == fb + orig_ep_rva) {
                                ok = false;
                                break;
                            }
                        }
                        if (!ok)
                            break;
                    }
                }
                if (ok) {
                    for (uint32_t pos = txt_start; pos + 5u <= txt_end; ++pos) {
                        if (pos >= orig_ep_rva && pos < ep_end)
                            continue;
                        if (buf[pos] == 0xE8u || buf[pos] == 0xE9u) {
                            int32_t rel = 0;
                            memcpy(&rel, buf + pos + 1u, sizeof(rel));
                            if ((int64_t)(pos + 5u) + rel == (int64_t)orig_ep_rva) {
                                ok = false;
                                break;
                            }
                        }
                    }
                }
                if (ok && opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_TLS &&
                    opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0u) {
                    const uint32_t tls_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
                    if ((uint64_t)tls_rva + sizeof(IMAGE_TLS_DIRECTORY64) <= buf_size) {
                        uint64_t cb_arr_va = 0;
                        memcpy(&cb_arr_va, buf + tls_rva + offsetof(IMAGE_TLS_DIRECTORY64, AddressOfCallBacks), 8);
                        if (cb_arr_va >= opt->ImageBase && (cb_arr_va - opt->ImageBase) + 8ULL <= buf_size) {
                            uint32_t arr_rva = (uint32_t)(cb_arr_va - opt->ImageBase);
                            for (uint32_t ci = 0; ci < 64u && (uint64_t)arr_rva + (ci + 1u) * 8ULL <= buf_size; ++ci) {
                                uint64_t cb = 0;
                                memcpy(&cb, buf + arr_rva + ci * 8u, 8);
                                if (cb == 0)
                                    break;
                                if (cb == opt->ImageBase + orig_ep_rva) {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                    }
                }

                // Decode instructions and collect exact 32-bit RIP-relative fixup offsets.
                struct EpFixup {
                    uint32_t off;
                    uint64_t target_rva;
                    uint32_t insn_end_off;
                };

                vector<EpFixup> fixups;
                if (ok) {
                    // Reject if any other .pdata entry chains back to orig_ep_rva via UNW_FLAG_CHAININFO.
                    for (size_t ei = 0; ei < entries.size() && ok; ++ei) {
                        if (ei == ep_idx)
                            continue;
                        uint32_t uw = entries[ei].unwind_rva;
                        for (int depth = 0; depth < 8 && uw != 0u && (uint64_t)uw + 4ULL <= buf_size; ++depth) {
                            const uint8_t uflags = buf[uw] >> 3;
                            if ((uflags & UNW_FLAG_CHAININFO) == 0u)
                                break;
                            const uint8_t ucodes = buf[uw + 2];
                            const uint32_t ch_off = uw + 4u + ((uint32_t)((ucodes + 1u) & ~1u) * 2u);
                            if ((uint64_t)ch_off + 12ULL > buf_size)
                                break;
                            uint32_t parent_rf[3] = {};
                            memcpy(parent_rf, buf + ch_off, 12);
                            if (parent_rf[0] == orig_ep_rva) {
                                ok = false;
                                break;
                            }
                            uw = parent_rf[2];
                        }
                    }
                }
                if (ok) {
                    uint32_t off = 0u;
                    bool ends_with_term = false;
                    while (off < ep_sz) {
                        DecodedInsn d{};
                        if (!fast_decode(buf + orig_ep_rva + off, ep_sz - off, orig_ep_rva + off, d) ||
                            d.info.length == 0 || off + d.info.length > ep_sz) {
                            ok = false;
                            break;
                        }
                        const uint32_t next_off = off + d.info.length;
                        if (next_off == ep_sz) {
                            const auto cat = d.info.meta.category;
                            const auto mn = d.info.mnemonic;
                            ends_with_term =
                                (cat == ZYDIS_CATEGORY_RET || cat == ZYDIS_CATEGORY_UNCOND_BR ||
                                 mn == ZYDIS_MNEMONIC_UD2 || mn == ZYDIS_MNEMONIC_INT3 || mn == ZYDIS_MNEMONIC_HLT);
                        }
                        for (uint8_t oi = 0; oi < d.info.operand_count; ++oi) {
                            const auto& op = d.operands[oi];
                            if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RIP) {
                                if (d.info.raw.disp.size != 32 || d.info.raw.disp.offset + 4u > d.info.length) {
                                    ok = false;
                                    break;
                                }
                                int64_t tgt = (int64_t)(orig_ep_rva + next_off) + op.mem.disp.value;
                                if (tgt < 0) {
                                    ok = false;
                                    break;
                                }
                                fixups.push_back({off + d.info.raw.disp.offset, (uint64_t)tgt, next_off});
                            } else if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
                                int64_t tgt = (int64_t)(orig_ep_rva + next_off) + op.imm.value.s;
                                if (d.info.raw.imm[0].size == 32 && d.info.raw.imm[0].offset + 4u <= d.info.length) {
                                    if (tgt < 0) {
                                        ok = false;
                                        break;
                                    }
                                    fixups.push_back({off + d.info.raw.imm[0].offset, (uint64_t)tgt, next_off});
                                } else if (tgt < (int64_t)orig_ep_rva || tgt >= (int64_t)ep_end) {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if (!ok)
                            break;
                        off = next_off;
                    }
                    if (off != ep_sz || !ends_with_term)
                        ok = false;
                }

                // Inspect UNWIND_INFO; clone & relocate __C_specific_handler ScopeTable when present.
                bool clone_uw = false;
                uint32_t uw_clone_sz = 0u;
                uint32_t uw_hdr_sz = 0u;
                uint32_t uw_scnt = 0u;
                if (ok && ep_uw != 0u) {
                    if ((uint64_t)ep_uw + 4ULL > buf_size) {
                        ok = false;
                    } else {
                        const uint8_t uflags = buf[ep_uw] >> 3;
                        const uint8_t ucodes = buf[ep_uw + 2];
                        uw_hdr_sz = 4u + ((uint32_t)((ucodes + 1u) & ~1u) * 2u);
                        if ((uflags & UNW_FLAG_CHAININFO) != 0) {
                            ok = false;
                        } else if ((uflags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) != 0) {
                            if ((uint64_t)ep_uw + uw_hdr_sz + 8ULL > buf_size) {
                                ok = false;
                            } else {
                                memcpy(&uw_scnt, buf + ep_uw + uw_hdr_sz + 4u, 4);
                                uw_clone_sz = uw_hdr_sz + 8u + uw_scnt * 16u;
                                if (uw_scnt == 0u || uw_scnt > 8u || (uint64_t)ep_uw + uw_clone_sz > buf_size) {
                                    ok = false;
                                } else {
                                    for (uint32_t si = 0; si < uw_scnt; ++si) {
                                        uint32_t rec[4] = {};
                                        memcpy(rec, buf + ep_uw + uw_hdr_sz + 8u + si * 16u, 16);
                                        if (rec[0] < orig_ep_rva || rec[1] > ep_end || rec[0] >= rec[1] ||
                                            rec[2] == 0u) {
                                            ok = false;
                                            break;
                                        }
                                    }
                                    if (ok)
                                        clone_uw = true;
                                }
                            }
                        }
                    }
                }

                if (ok) {
                    Ent8FastRng ep_rng{};
                    uint32_t cursor = (total_size_used + 15u) & ~15u;
                    const uint32_t decoy_pad = 16u + (ep_rng() % 49u);
                    const uint32_t new_ep_off = cursor + decoy_pad;
                    const uint32_t uw_off = (new_ep_off + ep_sz + 3u) & ~3u;
                    const uint32_t end_off = clone_uw ? (uw_off + uw_clone_sz) : (new_ep_off + ep_sz);
                    const uint64_t new_ep_rva64 = (uint64_t)sec_code->VirtualAddress + new_ep_off;
                    const uint64_t end_rva64 = (uint64_t)sec_code->VirtualAddress + end_off;
                    if (end_off <= sec_code->SizeOfRawData && end_rva64 <= buf_size) {
                        const uint32_t new_ep_rva = (uint32_t)new_ep_rva64;
                        // Verify all disp32 fixups stay within signed 32-bit range from new_ep_rva.
                        for (const auto& fx : fixups) {
                            int64_t target = (int64_t)fx.target_rva;
                            if (fx.target_rva >= orig_ep_rva && fx.target_rva < ep_end)
                                target = (int64_t)new_ep_rva + (int64_t)(fx.target_rva - orig_ep_rva);
                            const int64_t new_disp = target - (int64_t)(new_ep_rva + fx.insn_end_off);
                            if (new_disp < INT32_MIN || new_disp > INT32_MAX) {
                                ok = false;
                                break;
                            }
                        }
                        if (ok) {
                            // Fill preceding decoy slack.
                            for (uint32_t p = cursor; p < new_ep_off; ++p)
                                buf[sec_code->VirtualAddress + p] = (uint8_t)ep_rng();
                            memcpy(buf + new_ep_rva, buf + orig_ep_rva, ep_sz);
                            for (const auto& fx : fixups) {
                                int64_t target = (int64_t)fx.target_rva;
                                if (fx.target_rva >= orig_ep_rva && fx.target_rva < ep_end)
                                    target = (int64_t)new_ep_rva + (int64_t)(fx.target_rva - orig_ep_rva);
                                const int32_t new_disp = (int32_t)(target - (int64_t)(new_ep_rva + fx.insn_end_off));
                                memcpy(buf + new_ep_rva + fx.off, &new_disp, 4);
                            }

                            uint32_t new_uw_rva = ep_uw;
                            if (clone_uw) {
                                new_uw_rva = sec_code->VirtualAddress + uw_off;
                                memcpy(buf + new_uw_rva, buf + ep_uw, uw_clone_sz);
                                const int64_t delta = (int64_t)new_ep_rva - (int64_t)orig_ep_rva;
                                for (uint32_t si = 0; si < uw_scnt; ++si) {
                                    uint32_t* rec =
                                        reinterpret_cast<uint32_t*>(buf + new_uw_rva + uw_hdr_sz + 8u + si * 16u);
                                    rec[0] = (uint32_t)((int64_t)rec[0] + delta);
                                    rec[1] = (uint32_t)((int64_t)rec[1] + delta);
                                    if (rec[2] >= orig_ep_rva && rec[2] <= ep_end)
                                        rec[2] = (uint32_t)((int64_t)rec[2] + delta);
                                    if (rec[3] >= orig_ep_rva && rec[3] <= ep_end)
                                        rec[3] = (uint32_t)((int64_t)rec[3] + delta);
                                }
                                uint32_t uw_refs = 0u;
                                for (const auto& en : entries) {
                                    if (en.unwind_rva == ep_uw)
                                        ++uw_refs;
                                }
                                if (uw_refs == 1u)
                                    memset(buf + ep_uw, 0, uw_clone_sz);
                            }

                            // Scrub original .text body with random bytes.
                            for (uint32_t p = 0u; p < ep_sz; ++p)
                                buf[orig_ep_rva + p] = (uint8_t)ep_rng();

                            // Replace .pdata entry and bump any predecessor EndAddress matching orig_ep_rva.
                            const uint32_t bump = 1u + (ep_rng() % min<uint32_t>(12u, ep_sz));
                            entries[ep_idx] = {new_ep_rva, new_ep_rva + ep_sz, new_uw_rva};
                            for (size_t ei = 0; ei < entries.size(); ++ei) {
                                if (ei != ep_idx && entries[ei].end_rva == orig_ep_rva)
                                    entries[ei].end_rva = orig_ep_rva + bump;
                            }
                            if (end_off > total_size_used)
                                total_size_used = end_off;
                            pe->set_entry_rva(new_ep_rva);
                            dbg_log("[dbg] emit_textx_pdata: relocated OEP 0x%08X -> 0x%08X (%u bytes, uw=0x%08X, "
                                    "cloned_uw=%d)\n",
                                    orig_ep_rva, new_ep_rva, ep_sz, new_uw_rva, clone_uw ? 1 : 0);
                        }
                    }
                }
            }
        }
    }
    sort(entries.begin(), entries.end(),
         [](const PdataEntry& a, const PdataEntry& b) { return a.begin_rva < b.begin_rva; });
    // Also hide original OEP if a preceding unrelocated .pdata entry ends flush against a normally relocated OEP.
    if (opt->AddressOfEntryPoint != 0u && in_relocated_range(opt->AddressOfEntryPoint)) {
        const uint32_t orig_ep_rva = opt->AddressOfEntryPoint;
        bool ep_present = false;
        for (const auto& en : entries) {
            if (en.begin_rva == orig_ep_rva) {
                ep_present = true;
                break;
            }
        }
        if (!ep_present) {
            for (size_t ei = 0; ei < entries.size(); ++ei) {
                if (entries[ei].end_rva != orig_ep_rva)
                    continue;
                uint32_t max_gap = 12u;
                if (ei + 1u < entries.size() && entries[ei + 1u].begin_rva > orig_ep_rva)
                    max_gap = min<uint32_t>(max_gap, entries[ei + 1u].begin_rva - orig_ep_rva);
                if (max_gap >= 1u) {
                    const uint32_t bump = 1u + (ent8_rand32() % max_gap);
                    entries[ei].end_rva = orig_ep_rva + bump;
                }
            }
        }
    }
    const uint64_t pdata_rva64 = (uint64_t)sec_stub->VirtualAddress + kPdataOffset;
    const uint64_t stub_raw_avail =
        (sec_stub->SizeOfRawData > kPdataOffset) ? (sec_stub->SizeOfRawData - kPdataOffset) : 0ULL;
    const uint64_t buf_avail = (pdata_rva64 < buf_size) ? (buf_size - pdata_rva64) : 0ULL;
    uint32_t max_cap = (uint32_t)(min(stub_raw_avail, buf_avail) / 12ULL);
    if (max_cap == 0) {
        println(MSG_WARN "emit_textx_pdata: no space in .rsdata — skipped");
        return;
    }
    uint32_t pdata_rva = (uint32_t)pdata_rva64;
    uint32_t count = 0;
    for (const auto& e : entries) {
        if (count >= max_cap) {
            println(MSG_WARN "emit_textx_pdata: capacity exhausted at %u — increase .rsdata", count);
            break;
        }
        auto* p = reinterpret_cast<uint32_t*>(buf + pdata_rva + count * 12);
        p[0] = e.begin_rva;
        p[1] = e.end_rva;
        p[2] = e.unwind_rva;
        ++count;
    }
    if (count == 0) {
        println(MSG_WARN "emit_textx_pdata: no entries written");
        return;
    }
    // Scrub the superseded original .pdata section so old Begin/End ranges (including OEP)
    // are no longer exposed on disk once DataDirectory[EXCEPTION] points to sec_stub.
    if (auto* old_ps = pe->section(".pdata")) {
        const uint32_t old_sz = old_ps->SizeOfRawData;
        if (old_sz > 0u && static_cast<uint64_t>(old_ps->VirtualAddress) + old_sz <= buf_size)
            memset(buf + old_ps->VirtualAddress, 0, old_sz);
    }
    if (opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = pdata_rva;
        opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size = count * 12;
    }
    // Keep the rebuilt GuardCFFunctionTable in file-backed sec_stub (after .pdata) so
    // packing/truncating sec_code never pushes the CFG table past SizeOfRawData at load time.
    if (opt->Subsystem != IMAGE_SUBSYSTEM_NATIVE && pe->is_x64() &&
        (opt->DllCharacteristics & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0 &&
        opt->NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG && sec_code && sec_stub) {
        using LC64 = IMAGE_LOAD_CONFIG_DIRECTORY64;
        const uint32_t lc_rva = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].VirtualAddress;
        const uint32_t lc_sz = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG].Size;
        if (lc_rva != 0u && lc_sz >= sizeof(uint32_t) && static_cast<uint64_t>(lc_rva) + lc_sz <= buf_size) {
            uint32_t struct_sz = 0u;
            memcpy(&struct_sz, buf + lc_rva, sizeof(struct_sz));
            const uint32_t eff_sz = min(lc_sz, struct_sz ? struct_sz : lc_sz);
            if (eff_sz >= offsetof(LC64, GuardFlags) + 4u) {
                uint64_t tbl_va = 0u, tbl_cnt = 0u;
                uint32_t gflags = 0u;
                memcpy(&tbl_va, buf + lc_rva + offsetof(LC64, GuardCFFunctionTable), 8u);
                memcpy(&tbl_cnt, buf + lc_rva + offsetof(LC64, GuardCFFunctionCount), 8u);
                memcpy(&gflags, buf + lc_rva + offsetof(LC64, GuardFlags), 4u);
                const uint32_t stride = 4u + ((gflags >> 28) & 0x0Fu);
                const uint64_t img_base = opt->ImageBase;
                const uint64_t tbl_rva = (tbl_va >= img_base) ? (tbl_va - img_base) : 0ULL;
                const uint64_t sc_begin = sec_code->VirtualAddress;
                const uint64_t sc_end = sc_begin + sec_code->SizeOfRawData;
                if (tbl_rva >= sc_begin && tbl_cnt > 0u && tbl_cnt <= buf_size / stride) {
                    const uint64_t tbl_bytes = tbl_cnt * stride;
                    if (tbl_rva + tbl_bytes <= sc_end && tbl_rva + tbl_bytes <= buf_size) {
                        const uint64_t pdata_end =
                            static_cast<uint64_t>(pdata_rva) + static_cast<uint64_t>(count) * 12u;
                        const uint64_t dst_rva64 = (pdata_end + 15ULL) & ~15ULL;
                        const uint64_t stub_end =
                            static_cast<uint64_t>(sec_stub->VirtualAddress) + sec_stub->SizeOfRawData;
                        if (dst_rva64 + tbl_bytes <= stub_end && dst_rva64 + tbl_bytes <= buf_size) {
                            memmove(buf + dst_rva64, buf + tbl_rva, static_cast<size_t>(tbl_bytes));
                            memset(buf + tbl_rva, 0, static_cast<size_t>(tbl_bytes));
                            const uint64_t new_tbl_va = img_base + dst_rva64;
                            memcpy(buf + lc_rva + offsetof(LC64, GuardCFFunctionTable), &new_tbl_va, 8u);
                            dbg_log("[dbg] emit_textx_pdata: moved GuardCFFunctionTable to sec_stub RVA=0x%08X "
                                    "(%llu bytes)\n",
                                    static_cast<uint32_t>(dst_rva64), static_cast<unsigned long long>(tbl_bytes));
                        }
                    }
                }
            }
        }
    }
    dbg_log("[dbg] emit_textx_pdata: wrote %u merged entries (null_unwind=0x%08X "
            "pdata=0x%08X cap=%u)\n",
            count, null_unwind_rva, pdata_rva, max_cap);
}
