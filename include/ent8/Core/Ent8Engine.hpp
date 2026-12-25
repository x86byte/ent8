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

#pragma once
#include "ent8/Support/Ent8Macros.hpp"
#include "ent8/BinaryFormat/PEParser.hpp"
#include "ent8/BinaryFormat/WinDefs.hpp"
#include <Zydis/Zydis.h>
#include <cstdarg>
#include <cstdio>
extern FILE* g_logfile;

static inline void dbg_log(const char* fmt, ...) {
    if (!g_logfile)
        return;
    va_list args;
    va_start(args, fmt);
    vfprintf(g_logfile, fmt, args);
    va_end(args);
}

#include "ent8/Support/PDBParser.hpp"
#include "ent8/Analysis/SemanticBridge.hpp"
#include "ent8/Analysis/BasicBlockDriver.hpp"
#include <map>
#include <set>
#include <string>
#include <algorithm>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <atomic>
#include <cstring>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <thread>
#include <asmjit/asmjit.h>

using namespace std;
using namespace asmjit;

static inline x86::Gp resolve_reg(ZydisRegister zy) {
    static constexpr x86::Gp base64[16] = {x86::rax, x86::rcx, x86::rdx, x86::rbx, x86::rsp, x86::rbp,
                                           x86::rsi, x86::rdi, x86::r8,  x86::r9,  x86::r10, x86::r11,
                                           x86::r12, x86::r13, x86::r14, x86::r15};
    auto enc = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, zy);
    if (enc < ZYDIS_REGISTER_RAX || enc > ZYDIS_REGISTER_R15)
        return x86::Gp();
    int id = (int)enc - (int)ZYDIS_REGISTER_RAX;
    auto base = base64[id];
    if (zy >= ZYDIS_REGISTER_AH && zy <= ZYDIS_REGISTER_BH)
        return base.r8Hi();
    if (zy >= ZYDIS_REGISTER_AL && zy <= ZYDIS_REGISTER_R15B)
        return base.r8Lo();
    if (zy >= ZYDIS_REGISTER_AX && zy <= ZYDIS_REGISTER_R15W)
        return base.r16();
    if (zy >= ZYDIS_REGISTER_EAX && zy <= ZYDIS_REGISTER_R15D)
        return base.r32();
    return base;
}

struct PolyFrameState {
    static constexpr size_t kMaxRegs = 16u;
    bool save_flags = true;
    uint8_t mode = 0;
    uint8_t count = 0;
    int32_t flags_off = 0;
    int32_t frame_bytes = 0;
    uint8_t mid = 0;
    x86::Gp order[kMaxRegs]{};
    int32_t slot_offs[kMaxRegs]{};
};

static inline PolyFrameState emit_poly_frame_save(x86::Assembler& a, initializer_list<x86::Gp> regs,
                                                  bool save_flags = true) {
    PolyFrameState st;
    st.save_flags = save_flags;
    for (const auto& r : regs) {
        if (st.count >= PolyFrameState::kMaxRegs)
            break;
        if (!r.isValid() || !r.isGpq() || r.id() == x86::rsp.id())
            continue;
        bool dup = false;
        for (uint8_t k = 0; k < st.count; ++k) {
            if (st.order[k].id() == r.id()) {
                dup = true;
                break;
            }
        }
        if (!dup)
            st.order[st.count++] = r;
    }

    const uint8_t n = st.count;
    for (uint8_t i = n; i > 1; --i) {
        const uint8_t j = (uint8_t)(ent8_rand32() % (uint32_t)i);
        swap(st.order[i - 1], st.order[j]);
    }

    if (!save_flags) {
        st.mode = 0;
        for (uint8_t i = 0; i < n; ++i)
            a.push(st.order[i]);
        return st;
    }

    if (n == 0) {
        st.mode = 0;
        st.flags_off = 0;
        a.pushfq();
        return st;
    }

    st.mode = (uint8_t)(ent8_rand32() % ((n >= 2) ? 3u : 2u));
    if (st.mode == 0u) {
        for (uint8_t i = 0; i < n; ++i)
            a.push(st.order[i]);
        a.pushfq();
        st.flags_off = 0;
    } else if (st.mode == 1u) {
        st.frame_bytes = (int32_t)((n + 1u) * 8u);
        int32_t slots[PolyFrameState::kMaxRegs + 1u];
        for (uint8_t i = 0; i <= n; ++i)
            slots[i] = (int32_t)(i * 8u);
        for (uint8_t i = (uint8_t)(n + 1u); i > 1; --i) {
            const uint8_t j = (uint8_t)(ent8_rand32() % (uint32_t)i);
            swap(slots[i - 1], slots[j]);
        }

        for (uint8_t i = 0; i < n; ++i)
            st.slot_offs[i] = slots[i];
        st.flags_off = slots[n];
        a.lea(x86::rsp, x86::ptr(x86::rsp, -st.frame_bytes));
        for (uint8_t i = 0; i < n; ++i)
            a.mov(x86::qword_ptr(x86::rsp, st.slot_offs[i]), st.order[i]);
        a.pushfq();
        a.pop(st.order[0]);
        a.mov(x86::qword_ptr(x86::rsp, st.flags_off), st.order[0]);
    } else {
        st.mid = (uint8_t)(1u + (ent8_rand32() % (uint32_t)(n - 1u)));
        for (uint8_t i = 0; i < st.mid; ++i)
            a.push(st.order[i]);
        a.pushfq();
        for (uint8_t i = st.mid; i < n; ++i)
            a.push(st.order[i]);
        st.flags_off = (int32_t)((n - st.mid) * 8u);
    }

    return st;
}

static inline void emit_poly_frame_restore(x86::Assembler& a, const PolyFrameState& st) {
    const uint8_t n = st.count;
    if (!st.save_flags) {
        for (uint8_t i = n; i > 0; --i)
            a.pop(st.order[i - 1]);
        return;
    }
    if (n == 0) {
        a.popfq();
        return;
    }

    if (st.mode == 0u) {
        a.popfq();
        for (uint8_t i = n; i > 0; --i)
            a.pop(st.order[i - 1]);
    } else if (st.mode == 1u) {
        a.push(x86::qword_ptr(x86::rsp, st.flags_off));
        a.popfq();
        for (uint8_t i = n; i > 0; --i)
            a.mov(st.order[i - 1], x86::qword_ptr(x86::rsp, st.slot_offs[i - 1]));
        a.lea(x86::rsp, x86::ptr(x86::rsp, st.frame_bytes));
    } else {
        for (uint8_t i = n; i > st.mid; --i)
            a.pop(st.order[i - 1]);
        a.popfq();
        for (uint8_t i = st.mid; i > 0; --i)
            a.pop(st.order[i - 1]);
    }
}

class obfuscator {
  public:
    struct DecodedInsn {
        ZydisDecodedInstruction info{};
        ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
    };

    struct SmallBytes {
        static constexpr uint32_t kInlineCap = 16u;
        uint32_t sz_ = 0;
        uint32_t cap_ = kInlineCap;

        union Storage {
            uint8_t inline_buf[kInlineCap];
            uint8_t* heap_buf;

            Storage() noexcept : inline_buf{} {}
        } st_;

        SmallBytes() noexcept = default;

        ~SmallBytes() {
            if (cap_ > kInlineCap && st_.heap_buf)
                delete[] st_.heap_buf;
        }

        SmallBytes(const SmallBytes& o) { assign(o.data(), o.sz_); }

        SmallBytes(SmallBytes&& o) noexcept : sz_(o.sz_), cap_(o.cap_) {
            if (cap_ > kInlineCap) {
                st_.heap_buf = o.st_.heap_buf;
                o.st_.heap_buf = nullptr;
                o.cap_ = kInlineCap;
                o.sz_ = 0;
            } else {
                if (sz_)
                    memcpy(st_.inline_buf, o.st_.inline_buf, sz_);
                o.sz_ = 0;
            }
        }

        SmallBytes& operator=(const SmallBytes& o) {
            if (this != &o)
                assign(o.data(), o.sz_);
            return *this;
        }

        SmallBytes& operator=(SmallBytes&& o) noexcept {
            if (this == &o)
                return *this;
            if (cap_ > kInlineCap && st_.heap_buf)
                delete[] st_.heap_buf;
            sz_ = o.sz_;
            cap_ = o.cap_;
            if (cap_ > kInlineCap) {
                st_.heap_buf = o.st_.heap_buf;
                o.st_.heap_buf = nullptr;
                o.cap_ = kInlineCap;
                o.sz_ = 0;
            } else {
                if (sz_)
                    memcpy(st_.inline_buf, o.st_.inline_buf, sz_);
                o.sz_ = 0;
            }
            return *this;
        }

        SmallBytes(const vector<uint8_t>& v) { assign(v.data(), v.size()); }

        SmallBytes(initializer_list<uint8_t> il) { assign(il.begin(), il.size()); }

        SmallBytes& operator=(const vector<uint8_t>& v) {
            assign(v.data(), v.size());
            return *this;
        }

        SmallBytes& operator=(initializer_list<uint8_t> il) {
            assign(il.begin(), il.size());
            return *this;
        }

        void resize(size_t n) {
            if (n <= cap_) {
                if (n > sz_)
                    memset(data() + sz_, 0, n - sz_);
                sz_ = (uint32_t)n;
                return;
            }
            uint8_t* p = new uint8_t[n];
            if (sz_)
                memcpy(p, data(), sz_);
            memset(p + sz_, 0, n - sz_);
            if (cap_ > kInlineCap && st_.heap_buf)
                delete[] st_.heap_buf;
            st_.heap_buf = p;
            cap_ = (uint32_t)n;
            sz_ = (uint32_t)n;
        }

        void assign(const uint8_t* b, size_t n) {
            if (n == 0) {
                sz_ = 0;
                return;
            }
            if (n <= cap_) {
                if (b != data())
                    memmove(data(), b, n);
                sz_ = (uint32_t)n;
                return;
            }
            uint8_t* p = new uint8_t[n];
            memcpy(p, b, n);
            if (cap_ > kInlineCap && st_.heap_buf)
                delete[] st_.heap_buf;
            st_.heap_buf = p;
            cap_ = (uint32_t)n;
            sz_ = (uint32_t)n;
        }

        void assign(const uint8_t* b, const uint8_t* e) { assign(b, (e > b) ? (size_t)(e - b) : 0u); }

        uint8_t* data() noexcept { return (cap_ > kInlineCap) ? st_.heap_buf : st_.inline_buf; }

        const uint8_t* data() const noexcept { return (cap_ > kInlineCap) ? st_.heap_buf : st_.inline_buf; }

        size_t size() const noexcept { return sz_; }

        bool empty() const noexcept { return sz_ == 0; }

        uint8_t& operator[](size_t i) noexcept { return data()[i]; }

        const uint8_t& operator[](size_t i) const noexcept { return data()[i]; }
    };

    struct instruction_t {
        int inst_id = 0;
        int func_id = 0;
        int block_id = -1;
        bool is_first_instruction = false;
        SmallBytes raw_bytes;
        uint64_t runtime_address = 0;
        uint64_t relocated_address = 0;
        DecodedInsn* zyinstr = nullptr;
        bool has_relative = false;
        bool isjmpcall = false;

        struct {
            int target_inst_id = -1;
            int target_func_id = -1;
            uint32_t offset = 0;
            uint32_t size = 0;
        } relative;

        uint64_t location_of_data = 0;
        void load(int funcid, const vector<uint8_t>& raw_data);
        void load(int funcid, initializer_list<uint8_t> raw_data);
        void load(int funcid, const uint8_t* ptr, size_t len);
        void load(int funcid, const DecodedInsn& zyinstruction, uint64_t runtime_address);
        void load_owned(int funcid, DecodedInsn* zyinstruction, uint64_t runtime_address);
        void reload();
        void parse_reloc_field();

        bool operator==(const instruction_t& other) const {
            return inst_id == other.inst_id && func_id == other.func_id && runtime_address == other.runtime_address;
        }
    };

    struct pre_insn_t {
        uint32_t off_in_fn;
        int32_t inst_id;

        union {
            uint64_t location_of_data; // valid when (flags & 8u) == 0

            struct {
                int32_t target_func_id;
                int32_t target_inst_id;
            } tgt; // valid when (flags & 8u) != 0
        };

        uint8_t len;
        uint8_t rel_off;
        uint8_t rel_size;
        uint8_t flags; // bit0=is_first, bit1=has_relative, bit2=isjmpcall, bit3=has_target_id
    };

    struct compact_reloc_t {
        uint32_t code_off;
        uint8_t len;
        uint8_t rel_off;
        uint8_t rel_size;
        uint8_t flags; // bit0=isjmpcall, bit1=intra_resolved, bit2=tgt_is_first, bit3=has_target_id

        union {
            uint64_t addr;         // orig_runtime_address (bit0 && !bit3) or location_of_data (!bit0)
            uint32_t tgt_byte_off; // bit0 && bit1

            struct {
                int32_t func_id;
                int32_t inst_id;
            } ext; // bit0 && !bit1 && bit3
        };
    };

    struct function_t {
        int func_id = 0;
        string name;
        vector<instruction_t> instructions;
        vector<pre_insn_t> pre_insns;
        vector<uint8_t> compacted_code;
        vector<compact_reloc_t> compacted_relocs;
        uint32_t offset = 0;
        uint32_t size = 0;
        uint32_t compacted_size = 0;
        uint64_t first_runtime_va = 0;
        int32_t first_inst_id = -1;
        uint64_t reloc_base_va = 0;
        function_t() = default;

        function_t(int func_id, string name, uint32_t offset, uint32_t size)
            : func_id(func_id), name(name), offset(offset), size(size) {}

        bool ctfflattening = true;
        bool movobf = true;
        bool mutateobf = true;
        bool leaobf = true;
        bool antidisassembly = true;
        bool has_jumptables = false;
        bool is_virtualized = false;
        bool is_flattened = false;
        bool ends_terminating = false;
        uint8_t prolog_size = 0;
        vector<pair<int32_t, uint32_t>> fast_inst_lut;
    };

    struct va_entry_t {
        uint32_t rva;
        int32_t func_id;
        int32_t inst_id;
        uint8_t is_first;
    };

    struct cross_target_t {
        int32_t func_id;
        uint32_t byte_off;
        bool is_first;
    };

    struct str_cand_t {
        uint32_t rva;
        uint32_t blen;
        int priority;
    };

    struct Ent8WindowSeal {
        uint32_t rva;
        uint32_t len;
        uint32_t masked_fnv;
        uint32_t flags;
    };

    struct Ent8SealHeader {
        uint32_t session_salt;
        uint32_t stub_rva;
        uint32_t stub_len;
        uint32_t sealed_stub_fnv;
        uint32_t tamper_cookie;
        uint32_t win_count;
        uint32_t sealed_head_fnv;
        uint32_t sealed_hdr_hash;
        Ent8WindowSeal windows[4];
    };

    enum class ProtectionProfile : uint8_t {
        Light = 0,
        Balanced = 1,
        Max = 2,
    };

    struct ProtectionConfig {
        ProtectionProfile profile = ProtectionProfile::Balanced;
        vector<string> include_functions;
        vector<string> exclude_functions;
    };

    struct ProtectionSummary {
        uint32_t fns_total = 0;
        uint32_t fns_protected = 0;
        uint32_t fns_virtualized = 0;
        uint32_t fns_flattened = 0;
        uint32_t fns_skipped = 0;
        uint32_t loops_obfuscated = 0;
        uint32_t loop_hoisted = 0;
        uint32_t enc_strings = 0;
        uint32_t lazy_strings = 0;
        uint32_t ephemeral_strings = 0;
        uint32_t hidden_imports = 0;
        uint32_t total_imports = 0;
        uint32_t seal_windows = 0;
        bool cfg_preserved = false;
        bool cfg_cleared = false;
        bool cet_preserved = false;
        bool authenticode_stripped = false;
        bool is_rust = false;
    };

    explicit obfuscator(PeFile* pe);
    void register_function_table(vector<PdbReader::FuncInfo> syms);
    void run(PIMAGE_SECTION_HEADER sec_code, PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_stub,
             bool patch_ep);
    void run_x86(PIMAGE_SECTION_HEADER sec_code, PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_stub,
                 bool patch_ep);
    uint32_t get_added_size();

    void set_config(const ProtectionConfig& cfg) { config_ = cfg; }

    const ProtectionConfig& config() const { return config_; }

    const ProtectionSummary& summary() const { return summary_; }

    void test_encrypt_str(uint8_t* dst, const uint8_t* src, uint32_t len, uint8_t mode, uint32_t key0,
                          uint32_t key1) const {
        encrypt_str_bytes(dst, src, len, mode, key0, key1);
    }

    void test_decrypt_str(uint8_t* dst, const uint8_t* src, uint32_t len, uint8_t mode, uint32_t key0,
                          uint32_t key1) const {
        decrypt_str_bytes(dst, src, len, mode, key0, key1);
    }

    vector<instruction_t> disassemble_blob(const uint8_t* buf, uint32_t len);
    static int alloc_inst_id();
    static DecodedInsn* alloc_decoded();
    static void reset_decoded_arena();
    static bool fast_decode(const uint8_t* ptr, size_t len, uint64_t va, DecodedInsn& out);
    static atomic<int> instruction_id;
    static int function_iterator;

  private:
    PeFile* pe;
    vector<function_t> functions;
    vector<va_entry_t> va_table;
    vector<int32_t> cross_target_iids;
    vector<pair<int32_t, cross_target_t>> cross_target_offs;
    vector<str_cand_t> cached_str_cands;
    JitRuntime rt;

    struct LazyStrSite {
        uint32_t lea_rva = 0;
        uint32_t call_rva = 0; // non-zero for Tier 1 ephemeral call-scoped site
        uint32_t str_rva = 0;
        uint32_t desc_rva = 0;
        uint32_t blen = 0;
        bool ephemeral = false;
        uint32_t iat_rva = 0;
        uint32_t direct_call_rva = 0; // non-zero for direct CALL rel32 verified non-escaping
        uint8_t arg_reg_idx = 0;      // 0=rcx, 1=rdx, 2=r8, 3=r9
    };

    struct LazyStrMeta {
        uint32_t rva = 0;
        uint32_t blen = 0;
        uint8_t mode = 0;
        uint32_t key0 = 0;
        uint32_t key1 = 0;
        uint32_t desc_rva = 0;
        uint32_t slot_off = 0;
        bool ephemeral = false;
        bool rolled_back = false;
    };

    uint32_t total_size_used = 0;
    uint32_t last_enc_strings = 0;
    uint32_t last_lazy_strings = 0;
    uint32_t last_ephemeral_strings = 0;
    uint32_t last_hidden_imports = 0;
    ProtectionSummary summary_{};
    ProtectionConfig config_{};
    uint32_t ndata_seal_rva_ = 0;
    uint32_t lazy_pool_start_ = 0;
    uint32_t lazy_desc_end_ = 0;
    uint32_t lazy_slot_start_ = 0;
    uint32_t lazy_helper_rva_ = 0;
    uint32_t lazy_eph_helper_rva_ = 0;
    uint32_t lazy_tbl_mul_ = 0x9E3779B1u;
    uint32_t lazy_tbl_key_ = 0xA5C35A3Cu;
    uint8_t lazy_str_rot_ = 7;
    uint32_t lazy_str_mul_ = 0x01000001u;
    uint8_t lazy_aff_mul_ = 0xB5u;
    uint8_t lazy_aff_inv_ = 0x9Du;
    vector<LazyStrMeta> lazy_strings_;
    unordered_map<uint32_t, size_t> lazy_site_by_lea_rva_;
    vector<LazyStrSite> lazy_sites_;
    vector<pair<uint32_t, uint32_t>> lazy_str_spans_;
    unordered_map<uint32_t, size_t> lazy_by_rva_;
    unordered_set<uint32_t> lazy_rewritten_rvas_;
    mutex lazy_mtx_;
    PIMAGE_SECTION_HEADER sec_code_ = nullptr;
    PIMAGE_SECTION_HEADER sec_keys_ = nullptr;
    uint32_t tramp_table_rva_ = 0;
    uint32_t tramp_table_off_ = 0;
    uint32_t tramp_table_pages_sz_ = 0;
    uint32_t tramp_table_cnt_ = 0;
    uint32_t tramp_table_key_ = 0;
    uint32_t tramp_table_mul_ = 0;
    uint32_t tramp_table_add_ = 0;
    vector<uint32_t> tramp_table_dsts_;
    PIMAGE_SECTION_HEADER sec_stub_ = nullptr;
    uint32_t stub_entry_off_ = 0;
    uint8_t stub_prologue_mode_ = 0;
    vector<uint8_t> stub_prologue_bytes_;
    uint32_t seal_hash_basis_ = 0;
    uint32_t seal_hash_prime_ = 0;
    uint32_t seal_mask_mul_ = 0;
    uint32_t cookie_ok_ = 0;
    uint32_t cookie_poison_ = 0;
    uint8_t seal_hash_rot_ = 7;
    bool is_rust = false;
    vector<uint8_t> fn_hot_;
    static constexpr uint32_t kSealDomStub = 0x11A3u;
    static constexpr uint32_t kSealDomHead = 0x22B7u;
    static constexpr uint32_t kSealDomHdr = 0x33C9u;
    static constexpr uint32_t kSealDomWin = 0x4400u;
    static constexpr uint32_t kSealDomWinMeta = 0x5500u;
    static constexpr uint32_t kSealDomStubRva = ENT8_SEAL_DOM_STUB_RVA;
    static constexpr uint32_t kSealDomStubLen = ENT8_SEAL_DOM_STUB_LEN;
    uint32_t keyed_hash_span(const uint8_t* p, size_t n) const;
    uint32_t keyed_hash_cstr(const char* s) const;
    void keyed_mix32(uint32_t& h, uint32_t v) const;
    uint32_t seal_domain_mask(uint32_t salt, uint32_t domain) const;
    size_t find_func_idx(int fid) const;
    static int32_t lookup_fast_slot(const function_t& fn, int iid);
    void set_active_fa(const FuncAnalysis* fa, int fid);
    const FuncAnalysis* get_active_fa(int fid) const;
    asmjit::CodeHolder& acquire_code_holder();
    void rebuild_fast_lookup(function_t& fn);
    bool rehydrate_function(function_t& fn);
    void compact_function(function_t& fn, vector<pair<int, cross_target_t>>& local_cross);
    void inject_entry_trampoline(PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_stub);
    void prepare_lazy_strings(PIMAGE_SECTION_HEADER sec_keys, PIMAGE_SECTION_HEADER sec_code, uint32_t& textx_consumed,
                              const vector<size_t>& work_indices);
    bool rewrite_lazy_strings_in_func(vector<function_t>::iterator& func);
    void rollback_lazy_strings_for_func(const function_t& fn);
    void encrypt_str_bytes(uint8_t* dst, const uint8_t* src, uint32_t len, uint8_t mode, uint32_t key0,
                           uint32_t key1) const;
    void decrypt_str_bytes(uint8_t* dst, const uint8_t* src, uint32_t len, uint8_t mode, uint32_t key0,
                           uint32_t key1) const;
    void mark_dispatch_tables();
    bool index_reloc_refs();
    void assign_vmoffsets(PIMAGE_SECTION_HEADER sec);
    bool widen_short_branches(function_t* fn);
    bool fixup_all_branches();
    bool patch_vmcode(PIMAGE_SECTION_HEADER sec);
    void emit_trampolines(PIMAGE_SECTION_HEADER sec);
    void emit_textx_pdata(PIMAGE_SECTION_HEADER sec_code, PIMAGE_SECTION_HEADER sec_pdata);
    void run_semantic_scan();
    bool flatten_control_flow(vector<function_t>::iterator& func_iter);
    bool mangle_lea(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool mangle_ff(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool add_junk(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool mangle_mov(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool mangle_add(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool mangle_sub(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool mangle_push(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool mangle_pop(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool mangle_xor(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool mangle_and(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool mangle_or(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool mba_mutate_xor(vector<function_t>::iterator& func, vector<instruction_t>::iterator& ins);
    bool mba_mutate_and(vector<function_t>::iterator& func, vector<instruction_t>::iterator& ins);
    bool mba_mutate_or(vector<function_t>::iterator& func, vector<instruction_t>::iterator& ins);
    bool mba_mutate_add(vector<function_t>::iterator& func, vector<instruction_t>::iterator& ins);
    bool mba_mutate_sub(vector<function_t>::iterator& func, vector<instruction_t>::iterator& ins);
    bool mba_mutate_imul(vector<function_t>::iterator& func, vector<instruction_t>::iterator& ins);
    bool vm_virtualize_sequence(vector<function_t>::iterator& func, vector<instruction_t>::iterator& ins,
                                bool multiblock_only = false);
    bool vm_virtualize_multiblock(vector<function_t>::iterator& func);
    bool vm_virtualize_function(vector<function_t>::iterator& func);
    bool inject_dead_code(vector<function_t>::iterator& func, vector<instruction_t>::iterator& instruction,
                          const InstrInfo& ii);
    bool obfuscate_loop_instr(vector<function_t>::iterator& func, vector<instruction_t>::iterator& instruction,
                              const InstrInfo& ii);
    int obfuscate_loop_preheaders(vector<function_t>::iterator& func, const FuncAnalysis& fa, uint64_t buf_base,
                                  uint64_t fn_va_start, bool is_kernel, bool allow_tamper, int& out_opaque,
                                  int& out_integrity, int& out_anti_patch);
    bool insert_opaque_predicate(vector<function_t>::iterator& func, vector<instruction_t>::iterator& instruction,
                                 const InstrInfo& ii);
    bool insert_advanced_opaque(vector<function_t>::iterator& func, vector<instruction_t>::iterator& instruction,
                                const InstrInfo& ii);
    bool insert_polynomial_opaque(vector<function_t>::iterator& func, vector<instruction_t>::iterator& instruction,
                                  const InstrInfo& ii);
    bool insert_xor_chain_opaque(vector<function_t>::iterator& func, vector<instruction_t>::iterator& instruction,
                                 const InstrInfo& ii);
    bool insert_division_opaque(vector<function_t>::iterator& func, vector<instruction_t>::iterator& instruction,
                                const InstrInfo& ii);
    bool insert_rotate_opaque(vector<function_t>::iterator& func, vector<instruction_t>::iterator& instruction,
                              const InstrInfo& ii);
    bool randomize_register_usage(vector<function_t>::iterator& func_iter, const FuncAnalysis* fa = nullptr);
    bool shuffle_basic_blocks(vector<function_t>::iterator& func_iter, const FuncAnalysis* fa = nullptr);
    bool interleave_instructions(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool widen_cf_noise(vector<function_t>::iterator& func, vector<instruction_t>::iterator& instruction);
    bool splice_junk(vector<function_t>::iterator& func, vector<instruction_t>::iterator& instruction);
    bool transform_to_cmov(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool insert_fake_induction(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter,
                               const InstrInfo& ii);
    bool inject_fake_control_dependence(vector<function_t>::iterator& func_iter,
                                        vector<instruction_t>::iterator& instr_iter, const InstrInfo& ii);
    bool manipulate_register_pressure(vector<function_t>::iterator& func_iter,
                                      vector<instruction_t>::iterator& instr_iter, const InstrInfo& ii);
    bool insert_memory_fence(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool inject_fake_dependency(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter,
                                const InstrInfo& info);
    bool polymorphic_instruction(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool inject_fake_call_graph(vector<function_t>::iterator& func_iter);
    bool mangle_neg(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool mangle_incdec(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    bool inject_code_integrity_check(vector<function_t>::iterator& func_iter,
                                     vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);

    static bool flags_dead_from(const vector<instruction_t>& instrs, vector<instruction_t>::const_iterator it,
                                int max_steps = 8, bool allow_call_ret = false, bool same_block = true) {
        if (it == instrs.end() || !it->zyinstr)
            return false;
        const int bid = it->block_id;
        for (int steps = 0; it != instrs.end() && steps < max_steps; ++it, ++steps) {
            if (!it->zyinstr || (same_block && it->block_id != bid))
                return false;
            const auto m = it->zyinstr->info.mnemonic;
            if (m == ZYDIS_MNEMONIC_CMP || m == ZYDIS_MNEMONIC_TEST || m == ZYDIS_MNEMONIC_ADD ||
                m == ZYDIS_MNEMONIC_SUB || m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_AND ||
                m == ZYDIS_MNEMONIC_OR || (allow_call_ret && (m == ZYDIS_MNEMONIC_CALL || m == ZYDIS_MNEMONIC_RET)))
                return true;
            if (m == ZYDIS_MNEMONIC_NOP || m == ZYDIS_MNEMONIC_MOV || m == ZYDIS_MNEMONIC_MOVZX ||
                m == ZYDIS_MNEMONIC_MOVSX || m == ZYDIS_MNEMONIC_MOVSXD || m == ZYDIS_MNEMONIC_LEA ||
                m == ZYDIS_MNEMONIC_PUSH || m == ZYDIS_MNEMONIC_POP)
                continue;
            return false;
        }
        return false;
    }

    bool insert_timing_check(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter,
                             const InstrInfo& info, bool force = false);
    bool insert_stack_canary(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter,
                             const InstrInfo& info);
    bool insert_control_flow_guard(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter,
                                   const InstrInfo& info);
    bool insert_anti_patch_trap(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter,
                                const InstrInfo& info);
    bool insert_data_corruption_trap(vector<function_t>::iterator& func_iter,
                                     vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool insert_dead_code_anti_analysis(vector<function_t>::iterator& func_iter,
                                        vector<instruction_t>::iterator& instr_iter, const InstrInfo& info,
                                        bool force = false);
    bool insert_branch_predictor_poison(vector<function_t>::iterator& func_iter,
                                        vector<instruction_t>::iterator& instr_iter, const InstrInfo& info);
    bool obfuscate_ff(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter,
                      bool allow_ret_tramp = true);
    bool mangle_not(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter);
    FuncBlockView build_block_view(int func_id);
    bool inject_garbage_junk(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter,
                             const InstrInfo& info);
    bool inject_register_confusion(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter,
                                   const InstrInfo& info);
    bool inject_fake_control_flow(vector<function_t>::iterator& func_iter, vector<instruction_t>::iterator& instr_iter,
                                  const InstrInfo& info);
};
