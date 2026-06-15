#pragma once
#include "../PE/win_defs.hpp"
#include "../PE/ent8_pe.hpp"
#include <Zydis/Zydis.h>
#include <asmjit/x86.h>
#include <bit>
#include <vector>
#include <unordered_map>
#include <map>
#include <string>
#include <memory>
#ifndef IMAGE_FIRST_SECTION
#define IMAGE_FIRST_SECTION(nt)                                                  \
    reinterpret_cast<IMAGE_SECTION_HEADER*>(                                     \
        const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(&(nt)->OptionalHeader)) \
        + (nt)->FileHeader.SizeOfOptionalHeader)
#endif
template<typename T> static T obf_rotr(T v, int n) { return std::rotr(v, n); }
template<typename T> static T obf_rotl(T v, int n) { return std::rotl(v, n); }
namespace ent8 {
using namespace asmjit;
class ObfPeWriter {
public:
    explicit ObfPeWriter(const PeImage& pe);
    IMAGE_SECTION_HEADER* add_section(const char* name, uint32_t sz, uint32_t chars);
    IMAGE_SECTION_HEADER* get_section(const char* name);
    void   save(const std::string& path, IMAGE_SECTION_HEADER* sec, uint32_t used);
    uint8_t*            buf()  { return buf_.data(); }
    IMAGE_NT_HEADERS64* nt();
    IMAGE_DOS_HEADER*   dos()  { return reinterpret_cast<IMAGE_DOS_HEADER*>(buf_.data()); }
    uint32_t            align(uint32_t a, uint32_t al) const;
private:
    std::vector<uint8_t> buf_;
};
struct ObfFuncConfig {
    bool cff       = true;
    bool movobf    = true;
    bool addmut    = true;
    bool leaobf    = true;
    bool antidisas = true;
    bool opaque    = true;
    bool mba       = true;
};
class Ent8Obfuscator {
public:
    struct ObfInstr {
        int      id     = 0;
        int      fid    = 0;
        bool     is_first = false;
        std::vector<uint8_t>         bytes;
        uint64_t runtime_addr  = 0;
        uint64_t relocated_addr = 0;
        ZydisDisassembledInstruction zy = {};
        bool     has_rel    = false;
        bool     is_jmpcall = false;
        struct Rel {
            int      target_id  = -1;
            int      target_fid = -1;
            uint32_t byte_off   = 0;
            uint32_t bit_size   = 0;
        } rel;
        uint64_t data_addr = 0;
        void load(int fid, std::vector<uint8_t> raw);
        void load(int fid, ZydisDisassembledInstruction zy, uint64_t addr);
        void reload();
        void print() const;
    private:
        void load_rel();
    };
    struct ObfFunc {
        int          id   = 0;
        std::string  name;
        uint32_t     rva  = 0;
        uint32_t     size = 0;
        std::vector<ObfInstr> instrs;
        bool         has_jumptables = false;
        ObfFuncConfig cfg;
    };
    Ent8Obfuscator(ObfPeWriter& w, const PeImage& pe);
    void load_functions(const ObfFuncConfig& def = {});
    void run(IMAGE_SECTION_HEADER* sec, bool obf_entry = true);
    uint32_t added_size() const { return total_used_; }
private:
    bool pass_iat       (ObfFunc* f, std::vector<ObfInstr>::iterator& it);
    bool pass_antidis_ff(ObfFunc* f, std::vector<ObfInstr>::iterator& it);
    bool pass_junk      (ObfFunc* f, std::vector<ObfInstr>::iterator& it);
    bool pass_mov       (ObfFunc* f, std::vector<ObfInstr>::iterator& it);
    bool pass_add       (ObfFunc* f, std::vector<ObfInstr>::iterator& it);
    bool pass_lea       (ObfFunc* f, std::vector<ObfInstr>::iterator& it);
    bool pass_cff       (ObfFunc* f);
    bool pass_opaque    (ObfFunc* f, std::vector<ObfInstr>::iterator& it);
    bool pass_mba_block (ObfFunc* f, std::vector<ObfInstr>::iterator& it);
    void resolve_jmps   ();
    void relocate   (IMAGE_SECTION_HEADER* sec);
    bool fix_jmps   (ObfFunc* f);
    bool fix_all_jmps();
    bool apply_relocs(IMAGE_SECTION_HEADER* sec);
    void compile    (IMAGE_SECTION_HEADER* sec);
    void add_custom_entry(IMAGE_SECTION_HEADER* sec);
    void remove_jumptables();
    bool find_instr_at(uint64_t addr, ObfInstr** oi, ObfFunc** of);
    bool find_by_id   (int fid, int iid, ObfInstr* out);
    std::vector<ObfInstr> from_jit(uint8_t* code, uint32_t size);
    ObfPeWriter&   w_;
    const PeImage& pe_;
    JitRuntime    rt_;
    CodeHolder    code_;
    x86::Assembler asm_;
    std::vector<ObfFunc> funcs_;
    struct AddrTrack { int fid; size_t idx; };
    std::map<uint64_t, AddrTrack> addr_map_;
    uint32_t total_used_ = 0;
    uint8_t* buf_base_   = nullptr;
    static int next_id_;
    static int next_fid_;
    static const std::unordered_map<ZydisRegister, x86::Gp> regmap_;
};
}
