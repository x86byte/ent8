#include "obfuscation_profile.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <algorithm>
#include <cassert>
namespace ent8 {
int Ent8Obfuscator::next_id_  = 0;
int Ent8Obfuscator::next_fid_ = 0;
ObfPeWriter::ObfPeWriter(const PeImage& pe) {
    const uint8_t* raw = pe.raw_data();
    size_t         rsz = pe.raw_size();
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw);
    auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw + dos->e_lfanew);
    uint32_t img_sz = nt->OptionalHeader.SizeOfImage;
    buf_.assign(img_sz, 0);
    memcpy(buf_.data(), raw, std::min((size_t)0x1000, rsz));
    auto* sec = const_cast<IMAGE_SECTION_HEADER*>(IMAGE_FIRST_SECTION(nt));
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (!sec[i].PointerToRawData || !sec[i].SizeOfRawData) continue;
        uint32_t copy_sz = std::min<uint32_t>(sec[i].SizeOfRawData,
                           static_cast<uint32_t>(rsz) - sec[i].PointerToRawData);
        if (sec[i].VirtualAddress + copy_sz <= img_sz)
            memcpy(buf_.data() + sec[i].VirtualAddress,
                   raw + sec[i].PointerToRawData, copy_sz);
    }
}
IMAGE_NT_HEADERS64* ObfPeWriter::nt() {
    auto* d = reinterpret_cast<IMAGE_DOS_HEADER*>(buf_.data());
    return reinterpret_cast<IMAGE_NT_HEADERS64*>(buf_.data() + d->e_lfanew);
}
uint32_t ObfPeWriter::align(uint32_t a, uint32_t al) const {
    uint32_t remainder = a % al;
    if (remainder != 0) {
        a += (al - remainder);
    }
    return a;
}
IMAGE_SECTION_HEADER* ObfPeWriter::get_section(const char* name) {
    auto* n = nt();
    if (!n) {
        fprintf(stderr, "[error] get_section: NT header is null (invalid PE file)\n");
        return nullptr;
    }
    auto* s = IMAGE_FIRST_SECTION(n);
    if (!s) {
        fprintf(stderr, "[error] get_section: Cannot get first section\n");
        return nullptr;
    }
    for (int i = 0; i < n->FileHeader.NumberOfSections; ++i) {
        if (_strnicmp(reinterpret_cast<const char*>(s[i].Name), name, 8) == 0)
            return &s[i];
    }
    fprintf(stderr, "[warn] get_section: Section '%s' not found\n", name);
    return nullptr;
}
IMAGE_SECTION_HEADER* ObfPeWriter::add_section(const char* name, uint32_t size, uint32_t chars) {
    auto* n   = nt();
    auto* fh  = &n->FileHeader;
    auto* opt = &n->OptionalHeader;
    auto* st  = IMAGE_FIRST_SECTION(n);
    auto* last = &st[fh->NumberOfSections - 1];
    auto* nsh  = reinterpret_cast<IMAGE_SECTION_HEADER*>(
        reinterpret_cast<uint8_t*>(&last->Characteristics) + 4);
    uint32_t virt_sz = align(size + sizeof(uint32_t) + 1, opt->SectionAlignment);
    uint32_t raw_sz  = align(size + sizeof(uint32_t) + 1, opt->FileAlignment);
    memset(nsh->Name, 0, 8);
    memcpy(nsh->Name, name, std::min<size_t>(strlen(name), 8));
    nsh->Misc.VirtualSize    = virt_sz;
    nsh->VirtualAddress      = align(last->VirtualAddress + last->Misc.VirtualSize, opt->SectionAlignment);
    nsh->SizeOfRawData       = raw_sz;
    nsh->PointerToRawData    = align(last->PointerToRawData + last->SizeOfRawData, opt->FileAlignment);
    nsh->Characteristics     = chars;
    nsh->PointerToRelocations = 0;
    nsh->PointerToLinenumbers = 0;
    nsh->NumberOfRelocations  = 0;
    nsh->NumberOfLinenumbers  = 0;
    fh->NumberOfSections++;
    uint32_t old_sz = opt->SizeOfImage;
    opt->SizeOfImage = align(old_sz + size + sizeof(uint32_t) + 1 + sizeof(IMAGE_SECTION_HEADER),
                              opt->SectionAlignment);
    opt->SizeOfHeaders = align(opt->SizeOfHeaders + sizeof(IMAGE_SECTION_HEADER), opt->FileAlignment);
    std::vector<uint8_t> new_buf(opt->SizeOfImage, 0);
    memcpy(new_buf.data(), buf_.data(), old_sz);
    buf_ = std::move(new_buf);
    return get_section(name);
}
void ObfPeWriter::save(const std::string& path, IMAGE_SECTION_HEADER* sec, uint32_t total_size) {
    uint32_t size = align(total_size, nt()->OptionalHeader.SectionAlignment);
    uint32_t orig = sec->Misc.VirtualSize;
    sec->SizeOfRawData    = size;
    sec->Misc.VirtualSize = size;
    nt()->OptionalHeader.SizeOfImage -= (orig - size);
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) throw std::runtime_error("cannot open output: " + path);
    f.write(reinterpret_cast<const char*>(buf_.data()),
            nt()->OptionalHeader.SizeOfImage);
    if (!f) throw std::runtime_error("write failed: " + path);
}
static ZydisDecoder   g_dec;
static ZydisFormatter g_fmt;
static bool           g_dec_init = false;
static void ensure_dec() {
    if (g_dec_init) return;
    ZydisDecoderInit(&g_dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatterInit(&g_fmt, ZYDIS_FORMATTER_STYLE_INTEL);
    g_dec_init = true;
}
static bool is_jmpcall_mnem(ZydisMnemonic m) {
    switch (m) {
    case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_JB:   case ZYDIS_MNEMONIC_JBE:
    case ZYDIS_MNEMONIC_JCXZ: case ZYDIS_MNEMONIC_JECXZ:case ZYDIS_MNEMONIC_JKNZD:
    case ZYDIS_MNEMONIC_JKZD: case ZYDIS_MNEMONIC_JL:   case ZYDIS_MNEMONIC_JLE:
    case ZYDIS_MNEMONIC_JNB:  case ZYDIS_MNEMONIC_JNL:  case ZYDIS_MNEMONIC_JNLE:
    case ZYDIS_MNEMONIC_JNO:  case ZYDIS_MNEMONIC_JNP:  case ZYDIS_MNEMONIC_JNS:
    case ZYDIS_MNEMONIC_JNZ:  case ZYDIS_MNEMONIC_JO:   case ZYDIS_MNEMONIC_JP:
    case ZYDIS_MNEMONIC_JRCXZ:case ZYDIS_MNEMONIC_JS:   case ZYDIS_MNEMONIC_JZ:
    case ZYDIS_MNEMONIC_JMP:  case ZYDIS_MNEMONIC_CALL:
        return true;
    default: return false;
    }
}
void Ent8Obfuscator::ObfInstr::load_rel() {
    if (!(zy.info.attributes & ZYDIS_ATTRIB_IS_RELATIVE)) {
        rel.byte_off = 0; rel.bit_size = 0;
        has_rel = false; is_jmpcall = false; return;
    }
    has_rel    = true;
    is_jmpcall = is_jmpcall_mnem(zy.info.mnemonic);
    ZydisInstructionSegments segs{};
    ZydisGetInstructionSegments(&zy.info, &segs);
    for (uint8_t oi = 0; oi < zy.info.operand_count; ++oi) {
        auto& op = zy.operands[oi];
        if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
            for (uint8_t si = 0; si < segs.count; ++si)
                if (segs.segments[si].type == ZYDIS_INSTR_SEGMENT_IMMEDIATE) {
                    rel.byte_off = zy.info.raw.imm->offset;
                    rel.bit_size = zy.info.raw.imm->size;
                    return;
                }
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RIP) {
            for (uint8_t si = 0; si < segs.count; ++si)
                if (segs.segments[si].type == ZYDIS_INSTR_SEGMENT_DISPLACEMENT) {
                    rel.byte_off = zy.info.raw.disp.offset;
                    rel.bit_size = zy.info.raw.disp.size;
                    return;
            }
        }
    }
}
void Ent8Obfuscator::ObfInstr::load(int fid, std::vector<uint8_t> raw) {
    ensure_dec();
    id = Ent8Obfuscator::next_id_++;
    this->fid = fid;
    bytes = std::move(raw);
    ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64,
        reinterpret_cast<ZyanU64>(bytes.data()), bytes.data(), bytes.size(), &zy);
    load_rel();
}
void Ent8Obfuscator::ObfInstr::load(int fid, ZydisDisassembledInstruction zi, uint64_t addr) {
    ensure_dec();
    id = Ent8Obfuscator::next_id_++;
    this->fid = fid;
    zy = zi;
    runtime_addr = addr;
    bytes.resize(zy.info.length);
    memcpy(bytes.data(), reinterpret_cast<void*>(addr), zy.info.length);
    load_rel();
}
void Ent8Obfuscator::ObfInstr::reload() {
    ensure_dec();
    ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64,
        reinterpret_cast<ZyanU64>(bytes.data()), bytes.data(), bytes.size(), &zy);
    load_rel();
}
void Ent8Obfuscator::ObfInstr::print() const {
    char buf[256];
    ZydisFormatterFormatInstruction(&g_fmt, &zy.info, zy.operands,
        zy.info.operand_count, buf, sizeof(buf), runtime_addr, nullptr);
    puts(buf);
}
Ent8Obfuscator::Ent8Obfuscator(ObfPeWriter& w, const PeImage& pe)
    : w_(w), pe_(pe), asm_(&code_) {
    ensure_dec();
}
std::vector<Ent8Obfuscator::ObfInstr> Ent8Obfuscator::from_jit(uint8_t* code, uint32_t size) {
    std::vector<ObfInstr> result;
    uint32_t off = 0;
    ZydisDisassembledInstruction zi{};
    while (ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64,
            reinterpret_cast<ZyanU64>(code + off), code + off, size - off, &zi))) {
        ObfInstr ins;
        ins.load(-1, zi, reinterpret_cast<uint64_t>(code + off));
        result.push_back(std::move(ins));
        off += zi.info.length;
    }
    return result;
}
void Ent8Obfuscator::load_functions(const ObfFuncConfig& def) {
    std::vector<uint32_t> visited;
    buf_base_ = w_.buf();
    for (auto& pd : pe_.pdata()) {
        uint32_t rva  = pd.begin_rva;
        uint32_t size = pd.end_rva - pd.begin_rva;
        if (size < 5) continue;
        if (std::find(visited.begin(), visited.end(), rva) != visited.end()) continue;
        if (rva + size > w_.nt()->OptionalHeader.SizeOfImage) continue;
        uint8_t* ptr = buf_base_ + rva;
        ObfFunc fn;
        fn.id   = next_fid_++;
        fn.rva  = rva;
        fn.size = size;
        fn.cfg  = def;
        for (auto& ex : pe_.exports())
            if (ex.rva == rva) { fn.name = ex.name; break; }
        if (fn.name.empty()) {
            char b[16]; snprintf(b, sizeof(b), "sub_%08X", rva);
            fn.name = b;
        }
        ZydisDisassembledInstruction zi{};
        uint32_t off = 0;
        while (ZYAN_SUCCESS(ZydisDisassembleIntel(ZYDIS_MACHINE_MODE_LONG_64,
                reinterpret_cast<ZyanU64>(ptr + off), ptr + off, size - off, &zi))) {
            ObfInstr ins;
            ins.load(fn.id, zi, reinterpret_cast<uint64_t>(ptr + off));
            if (off == 0) ins.is_first = true;
            addr_map_[ins.runtime_addr] = {fn.id, fn.instrs.size()};
            fn.instrs.push_back(std::move(ins));
            off += zi.info.length;
        }
        if (!fn.instrs.empty()) {
            visited.push_back(rva);
            funcs_.push_back(std::move(fn));
            for (auto& ins : funcs_.back().instrs)
                addr_map_[ins.runtime_addr].fid = funcs_.back().id;
        }
    }
    printf("[+] Loaded %zu functions\n", funcs_.size());
}
bool Ent8Obfuscator::find_instr_at(uint64_t addr, ObfInstr** oi, ObfFunc** of) {
    auto it = addr_map_.find(addr);
    if (it == addr_map_.end()) return false;
    auto fi = std::find_if(funcs_.begin(), funcs_.end(),
        [&](const ObfFunc& f){ return f.id == it->second.fid; });
    if (fi == funcs_.end()) return false;
    if (fi->has_jumptables) return false;
    *of = &*fi;
    *oi = &fi->instrs[it->second.idx];
    return true;
}
bool Ent8Obfuscator::find_by_id(int fid, int iid, ObfInstr* out) {
    auto fi = std::find_if(funcs_.begin(), funcs_.end(),
        [&](const ObfFunc& f){ return f.id == fid; });
    if (fi == funcs_.end()) return false;
    auto ii = std::find_if(fi->instrs.begin(), fi->instrs.end(),
        [&](const ObfInstr& i){ return i.id == iid; });
    if (ii == fi->instrs.end()) return false;
    *out = *ii; return true;
}
void Ent8Obfuscator::remove_jumptables() {
    for (auto& f : funcs_) {
        for (auto& ins : f.instrs) {
            if (!ins.has_rel || ins.is_jmpcall || ins.rel.bit_size != 32) continue;
            uint64_t target = ins.runtime_addr
                + *reinterpret_cast<const int32_t*>(ins.bytes.data() + ins.rel.byte_off)
                + ins.zy.info.length;
            if (target == reinterpret_cast<uint64_t>(buf_base_)) {
                f.has_jumptables = true; break;
            }
        }
    }
}
void Ent8Obfuscator::resolve_jmps() {
    for (auto& f : funcs_) {
        if (f.has_jumptables) continue;
        for (auto& ins : f.instrs) {
            if (!ins.has_rel) continue;
            if (ins.is_jmpcall) {
                uint64_t abs = 0;
                if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(
                        &ins.zy.info, &ins.zy.operands[0], ins.runtime_addr, &abs))) {
                    ins.rel.target_id = -1;
                    continue;
                }
                ObfInstr* oi; ObfFunc* of;
                if (!find_instr_at(abs, &oi, &of)) {
                    ins.rel.target_id = -1;
                    continue;
                }
                ins.rel.target_id  = oi->id;
                ins.rel.target_fid = of->id;
            } else {
                uint64_t base = ins.runtime_addr + ins.zy.info.length;
                switch (ins.rel.bit_size) {
                case 8:  ins.data_addr = base + *reinterpret_cast<const int8_t* >(ins.bytes.data()+ins.rel.byte_off); break;
                case 16: ins.data_addr = base + *reinterpret_cast<const int16_t*>(ins.bytes.data()+ins.rel.byte_off); break;
                case 32: ins.data_addr = base + *reinterpret_cast<const int32_t*>(ins.bytes.data()+ins.rel.byte_off); break;
                }
            }
        }
    }
}
void Ent8Obfuscator::relocate(IMAGE_SECTION_HEADER* sec) {
    uint8_t* base = buf_base_ + 0x1000;
    int used = 0;
    for (auto& f : funcs_) {
        if (f.has_jumptables) continue;
        uint32_t dst = sec->VirtualAddress + used;
        int ctr = 0;
        for (auto& ins : f.instrs) {
            ins.relocated_addr = reinterpret_cast<uint64_t>(base) + dst + ctr;
            ctr += ins.zy.info.length;
        }
        used += ctr;
    }
    total_used_ = static_cast<uint32_t>(used) + 0x1000;
}
static uint16_t short_jcc_to_near(ZydisMnemonic m) {
    switch (m) {
    case ZYDIS_MNEMONIC_JNBE: return 0x870F; case ZYDIS_MNEMONIC_JB:   return 0x820F;
    case ZYDIS_MNEMONIC_JBE:  return 0x860F; case ZYDIS_MNEMONIC_JL:   return 0x8C0F;
    case ZYDIS_MNEMONIC_JLE:  return 0x8E0F; case ZYDIS_MNEMONIC_JNB:  return 0x830F;
    case ZYDIS_MNEMONIC_JNL:  return 0x8D0F; case ZYDIS_MNEMONIC_JNLE: return 0x8F0F;
    case ZYDIS_MNEMONIC_JNO:  return 0x810F; case ZYDIS_MNEMONIC_JNP:  return 0x8B0F;
    case ZYDIS_MNEMONIC_JNS:  return 0x890F; case ZYDIS_MNEMONIC_JNZ:  return 0x850F;
    case ZYDIS_MNEMONIC_JO:   return 0x800F; case ZYDIS_MNEMONIC_JP:   return 0x8A0F;
    case ZYDIS_MNEMONIC_JRCXZ:return 0;      case ZYDIS_MNEMONIC_JS:   return 0x880F;
    case ZYDIS_MNEMONIC_JZ:   return 0x840F; case ZYDIS_MNEMONIC_JMP:  return 0xE990;
    default: return 0;
    }
}
bool Ent8Obfuscator::fix_jmps(ObfFunc* f) {
    for (auto it = f->instrs.begin(); it != f->instrs.end(); ++it) {
        if (!it->is_jmpcall || it->rel.target_id == -1) continue;
        ObfInstr tgt;
        if (!find_by_id(it->rel.target_fid, it->rel.target_id, &tgt)) return false;
        switch (it->rel.bit_size) {
        case 8: {
            int32_t dist = static_cast<int32_t>(
                tgt.relocated_addr - it->relocated_addr - it->zy.info.length);
            if (dist < -128 || dist > 127) {
                if (it->zy.info.mnemonic == ZYDIS_MNEMONIC_JMP) {
                    it->bytes.resize(5);
                    it->bytes[0] = 0xE9;
                    *reinterpret_cast<int32_t*>(&it->bytes[1]) = dist;
                    it->reload();
                    for (auto it2 = it; it2 != f->instrs.end(); ++it2)
                        it2->relocated_addr += 3;
                } else {
                    uint16_t op = short_jcc_to_near(it->zy.info.mnemonic);
                    if (!op) return false;
                    it->bytes.resize(6);
                    *reinterpret_cast<uint16_t*>(it->bytes.data()) = op;
                    *reinterpret_cast<int32_t*>(&it->bytes[2]) = dist;
                    it->reload();
                    for (auto it2 = it; it2 != f->instrs.end(); ++it2)
                        it2->relocated_addr += 4;
                }
            }
            break;
        }
        case 32: {
            int64_t dist = static_cast<int64_t>(
                tgt.relocated_addr - it->relocated_addr - it->zy.info.length);
            if (dist > INT32_MAX || dist < INT32_MIN) return false;
            break;
        }
        default: break;
        }
    }
    return true;
}
bool Ent8Obfuscator::fix_all_jmps() {
    for (auto& f : funcs_) {
        if (f.has_jumptables) continue;
        if (!fix_jmps(&f)) return false;
    }
    return true;
}
bool Ent8Obfuscator::apply_relocs(IMAGE_SECTION_HEADER* sec) {
    relocate(sec);
    for (auto& f : funcs_) {
        if (f.has_jumptables) continue;
        for (auto& ins : f.instrs) {
            auto* dst = reinterpret_cast<uint8_t*>(ins.relocated_addr);
            if (!ins.has_rel) {
                memcpy(dst, ins.bytes.data(), ins.zy.info.length);
                continue;
            }
            if (ins.is_jmpcall) {
                if (ins.rel.target_id == -1) {
                    switch (ins.rel.bit_size) {
                    case 8: {
                        uint64_t abs = ins.runtime_addr
                            + *reinterpret_cast<int8_t*>(ins.bytes.data()+ins.rel.byte_off)
                            + ins.zy.info.length;
                        *reinterpret_cast<int8_t*>(ins.bytes.data()+ins.rel.byte_off) =
                            static_cast<int8_t>(abs - ins.relocated_addr - ins.zy.info.length);
                        break;
                    }
                    case 16: {
                        uint64_t abs = ins.runtime_addr
                            + *reinterpret_cast<int16_t*>(ins.bytes.data()+ins.rel.byte_off)
                            + ins.zy.info.length;
                        *reinterpret_cast<int16_t*>(ins.bytes.data()+ins.rel.byte_off) =
                            static_cast<int16_t>(abs - ins.relocated_addr - ins.zy.info.length);
                        break;
                    }
                    case 32: {
                        uint64_t abs = ins.runtime_addr
                            + *reinterpret_cast<int32_t*>(ins.bytes.data()+ins.rel.byte_off)
                            + ins.zy.info.length;
                        *reinterpret_cast<int32_t*>(ins.bytes.data()+ins.rel.byte_off) =
                            static_cast<int32_t>(abs - ins.relocated_addr - ins.zy.info.length);
                        break;
                    }
                    default: return false;
                    }
                    memcpy(dst, ins.bytes.data(), ins.zy.info.length);
                } else {
                    ObfInstr tgt;
                    if (!find_by_id(ins.rel.target_fid, ins.rel.target_id, &tgt)) return false;
                    switch (ins.rel.bit_size) {
                    case 8:
                        *reinterpret_cast<int8_t*>(ins.bytes.data()+ins.rel.byte_off) =
                            static_cast<int8_t>(tgt.relocated_addr - ins.relocated_addr - ins.zy.info.length);
                        break;
                    case 16:
                        *reinterpret_cast<int16_t*>(ins.bytes.data()+ins.rel.byte_off) =
                            static_cast<int16_t>(tgt.relocated_addr - ins.relocated_addr - ins.zy.info.length);
                        break;
                    case 32: {
                        uint64_t target = tgt.is_first ? tgt.runtime_addr : tgt.relocated_addr;
                        *reinterpret_cast<int32_t*>(ins.bytes.data()+ins.rel.byte_off) =
                            static_cast<int32_t>(target - ins.relocated_addr - ins.zy.info.length);
                        break;
                    }
                    default: return false;
                    }
                    memcpy(dst, ins.bytes.data(), ins.zy.info.length);
                }
            } else {
                uint64_t data = ins.data_addr;
                switch (ins.rel.bit_size) {
                case 8:  *reinterpret_cast<int8_t* >(ins.bytes.data()+ins.rel.byte_off) =
                             static_cast<int8_t >(data - ins.relocated_addr - ins.zy.info.length); break;
                case 16: *reinterpret_cast<int16_t*>(ins.bytes.data()+ins.rel.byte_off) =
                             static_cast<int16_t>(data - ins.relocated_addr - ins.zy.info.length); break;
                case 32: *reinterpret_cast<int32_t*>(ins.bytes.data()+ins.rel.byte_off) =
                             static_cast<int32_t>(data - ins.relocated_addr - ins.zy.info.length); break;
                default: return false;
                }
                memcpy(dst, ins.bytes.data(), ins.zy.info.length);
            }
        }
    }
    return true;
}
void Ent8Obfuscator::compile(IMAGE_SECTION_HEADER* sec) {
    auto* n = w_.nt();
    auto* st = IMAGE_FIRST_SECTION(n);
    for (int i = 0; i < n->FileHeader.NumberOfSections; ++i)
        st[i].PointerToRawData = st[i].VirtualAddress;
    uint8_t* base = buf_base_;
    for (auto& f : funcs_) {
        if (f.has_jumptables || f.instrs.empty()) continue;
        auto& fi = f.instrs.front();
        uint32_t src = f.rva;
        uint32_t dst = static_cast<uint32_t>(fi.relocated_addr - reinterpret_cast<uint64_t>(buf_base_));
        uint8_t jmp[5] = { 0xE9, 0,0,0,0 };
        *reinterpret_cast<int32_t*>(&jmp[1]) =
            static_cast<int32_t>(static_cast<int64_t>(dst) - static_cast<int64_t>(src) - 5);
        for (uint32_t i = 0; i < f.size - 5 && src + 5 + i < w_.nt()->OptionalHeader.SizeOfImage; ++i)
            base[src + 5 + i] = static_cast<uint8_t>(rand() % 255 + 1);
        memcpy(base + src, jmp, 5);
    }
}
void Ent8Obfuscator::add_custom_entry(IMAGE_SECTION_HEADER* sec) {
    auto* n = w_.nt();
    uint32_t ep  = n->OptionalHeader.AddressOfEntryPoint;
    uint32_t ts  = n->FileHeader.TimeDateStamp;
    uint32_t ssc = static_cast<uint32_t>(n->OptionalHeader.SizeOfStackCommit & 0xFFFFFFFF);
    uint32_t rot = ((ts & 0x1Fu) + 1) & 0x1Fu;
    uint32_t encoded = std::rotr(ep ^ ssc, static_cast<int>(rot));
    *reinterpret_cast<uint32_t*>(w_.buf() + sec->VirtualAddress) = encoded;
    static const uint8_t kTemplate[] = {
        0x65,0x4C,0x8B,0x14,0x25,0x60,0x00,0x00,0x00,
        0x4D,0x8B,0x52,0x10,
        0x45,0x8B,0x9A, 0x00,0x00,0x00,0x00,
        0x41,0xC1,0xC3, 0x00,
        0x41,0x81,0xF3, 0x00,0x00,0x00,0x00,
        0x4D,0x03,0xD3,
        0x41,0xFF,0xE2,
    };
    uint8_t stub[sizeof(kTemplate)];
    memcpy(stub, kTemplate, sizeof(kTemplate));
    *reinterpret_cast<uint32_t*>(&stub[14]) = sec->VirtualAddress;
    stub[19] = static_cast<uint8_t>(rot);
    *reinterpret_cast<uint32_t*>(&stub[21]) = ssc;
    uint32_t stub_off = sec->VirtualAddress + 4;
    memcpy(w_.buf() + stub_off, stub, sizeof(stub));
    n->OptionalHeader.AddressOfEntryPoint = stub_off;
    uint32_t stub_end = stub_off - sec->VirtualAddress + static_cast<uint32_t>(sizeof(stub)) + 4u;
    total_used_ = std::max(total_used_, stub_end);
}
void Ent8Obfuscator::run(IMAGE_SECTION_HEADER* sec, bool obf_entry) {
    remove_jumptables();
    resolve_jmps();
    code_.init(rt_.environment());
    code_.attach(&asm_);
    for (auto fi = funcs_.begin(); fi != funcs_.end(); ++fi) {
        if (fi->has_jumptables) continue;
        if (fi->cfg.cff)
            pass_cff(&*fi);
        for (auto it = fi->instrs.begin(); it != fi->instrs.end(); ++it) {
            if (it->is_jmpcall && it->rel.target_id == -1)
                pass_iat(&*fi, it);
            if (fi->cfg.antidisas && !it->bytes.empty() && it->bytes[0] == 0xFF)
                pass_antidis_ff(&*fi, it);
            if (fi->cfg.addmut && it->zy.info.mnemonic == ZYDIS_MNEMONIC_ADD)
                pass_add(&*fi, it);
            if (fi->cfg.leaobf && it->zy.info.mnemonic == ZYDIS_MNEMONIC_LEA && it->has_rel)
                pass_lea(&*fi, it);
            if (fi->cfg.movobf && it->zy.info.mnemonic == ZYDIS_MNEMONIC_MOV) {
                int limit = rand() % 3 + 1;
                for (int n = 0; n < limit; n++) {
                    if (!pass_mov(&*fi, it)) break;
                }
            }
            if (fi->cfg.antidisas && (rand() % 20 == 0))
                pass_junk(&*fi, it);
        }
        if (fi->cfg.antidisas) {
            for (auto it = fi->instrs.begin(); it != fi->instrs.end(); ++it) {
                if (it->is_jmpcall && rand() % 4 == 0) {
                    ObfInstr dummy;
                    dummy.load(fi->id, {0xEB, 0xFF});
                    dummy.is_jmpcall = false;
                    dummy.has_rel = false;
                    it = fi->instrs.insert(it, dummy);
                    ++it;
                }
            }
        }
        if (fi->cfg.opaque) {
            for (auto it = fi->instrs.begin(); it != fi->instrs.end(); ++it) {
                if (rand() % 20 == 0)
                    pass_opaque(&*fi, it);
            }
        }
        if (fi->cfg.mba) {
            for (auto it = fi->instrs.begin(); it != fi->instrs.end(); ++it) {
                if (rand() % 30 == 0) {
                    if (!pass_mba_block(&*fi, it)) continue;
                }
            }
        }
    }
    if (!fix_all_jmps())
        throw std::runtime_error("[obf] jmp fixup failed");
    if (!apply_relocs(sec))
        throw std::runtime_error("[obf] apply_relocs failed");
    compile(sec);
    if (obf_entry)
        add_custom_entry(sec);
}
const std::unordered_map<ZydisRegister, x86::Gp> Ent8Obfuscator::regmap_ = {
    {ZYDIS_REGISTER_AL,  x86::al},  {ZYDIS_REGISTER_CL,  x86::cl},
    {ZYDIS_REGISTER_DL,  x86::dl},  {ZYDIS_REGISTER_BL,  x86::bl},
    {ZYDIS_REGISTER_AH,  x86::ah},  {ZYDIS_REGISTER_CH,  x86::ch},
    {ZYDIS_REGISTER_DH,  x86::dh},  {ZYDIS_REGISTER_BH,  x86::bh},
    {ZYDIS_REGISTER_SPL, x86::spl}, {ZYDIS_REGISTER_BPL, x86::bpl},
    {ZYDIS_REGISTER_SIL, x86::sil}, {ZYDIS_REGISTER_DIL, x86::dil},
    {ZYDIS_REGISTER_R8B, x86::r8b}, {ZYDIS_REGISTER_R9B, x86::r9b},
    {ZYDIS_REGISTER_R10B,x86::r10b},{ZYDIS_REGISTER_R11B,x86::r11b},
    {ZYDIS_REGISTER_R12B,x86::r12b},{ZYDIS_REGISTER_R13B,x86::r13b},
    {ZYDIS_REGISTER_R14B,x86::r14b},{ZYDIS_REGISTER_R15B,x86::r15b},
    {ZYDIS_REGISTER_AX,  x86::ax},  {ZYDIS_REGISTER_CX,  x86::cx},
    {ZYDIS_REGISTER_DX,  x86::dx},  {ZYDIS_REGISTER_BX,  x86::bx},
    {ZYDIS_REGISTER_SP,  x86::sp},  {ZYDIS_REGISTER_BP,  x86::bp},
    {ZYDIS_REGISTER_SI,  x86::si},  {ZYDIS_REGISTER_DI,  x86::di},
    {ZYDIS_REGISTER_R8W, x86::r8w}, {ZYDIS_REGISTER_R9W, x86::r9w},
    {ZYDIS_REGISTER_R10W,x86::r10w},{ZYDIS_REGISTER_R11W,x86::r11w},
    {ZYDIS_REGISTER_R12W,x86::r12w},{ZYDIS_REGISTER_R13W,x86::r13w},
    {ZYDIS_REGISTER_R14W,x86::r14w},{ZYDIS_REGISTER_R15W,x86::r15w},
    {ZYDIS_REGISTER_EAX, x86::eax}, {ZYDIS_REGISTER_ECX, x86::ecx},
    {ZYDIS_REGISTER_EDX, x86::edx}, {ZYDIS_REGISTER_EBX, x86::ebx},
    {ZYDIS_REGISTER_ESP, x86::esp}, {ZYDIS_REGISTER_EBP, x86::ebp},
    {ZYDIS_REGISTER_ESI, x86::esi}, {ZYDIS_REGISTER_EDI, x86::edi},
    {ZYDIS_REGISTER_R8D, x86::r8d}, {ZYDIS_REGISTER_R9D, x86::r9d},
    {ZYDIS_REGISTER_R10D,x86::r10d},{ZYDIS_REGISTER_R11D,x86::r11d},
    {ZYDIS_REGISTER_R12D,x86::r12d},{ZYDIS_REGISTER_R13D,x86::r13d},
    {ZYDIS_REGISTER_R14D,x86::r14d},{ZYDIS_REGISTER_R15D,x86::r15d},
    {ZYDIS_REGISTER_RAX, x86::rax}, {ZYDIS_REGISTER_RCX, x86::rcx},
    {ZYDIS_REGISTER_RDX, x86::rdx}, {ZYDIS_REGISTER_RBX, x86::rbx},
    {ZYDIS_REGISTER_RSP, x86::rsp}, {ZYDIS_REGISTER_RBP, x86::rbp},
    {ZYDIS_REGISTER_RSI, x86::rsi}, {ZYDIS_REGISTER_RDI, x86::rdi},
    {ZYDIS_REGISTER_R8,  x86::r8},  {ZYDIS_REGISTER_R9,  x86::r9},
    {ZYDIS_REGISTER_R10, x86::r10}, {ZYDIS_REGISTER_R11, x86::r11},
    {ZYDIS_REGISTER_R12, x86::r12}, {ZYDIS_REGISTER_R13, x86::r13},
    {ZYDIS_REGISTER_R14, x86::r14}, {ZYDIS_REGISTER_R15, x86::r15},
};
}
