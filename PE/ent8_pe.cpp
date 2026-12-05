#include "ent8_pe.hpp"
#include "../Utils/ent8_Macros.hpp"
#include <algorithm>
#include <set>
using namespace std;
namespace ent8 {
unique_ptr<PeImage> PeImage::from_file(const string& path) {
    auto img = unique_ptr<PeImage>(new PeImage());
    img->file_handle_ = CreateFileA(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (img->file_handle_ == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        throw Ent8Error("PeImage: cannot open '" + path + "' (WinError " + to_string(err) + ")");
    }
    LARGE_INTEGER file_size{};
    if (!GetFileSizeEx(img->file_handle_, &file_size)) {
        DWORD err = GetLastError();
        CloseHandle(img->file_handle_);
        img->file_handle_ = INVALID_HANDLE_VALUE;
        throw Ent8Error("PeImage: GetFileSizeEx failed (WinError " + to_string(err) + ")");
    }
    img->map_size_ = static_cast<size_t>(file_size.QuadPart);
    if (img->map_size_ < sizeof(IMAGE_DOS_HEADER))
        throw Ent8Error("PeImage: file too small");
    img->map_handle_ = CreateFileMappingA(
        img->file_handle_,
        nullptr,
        PAGE_READONLY,
        0, 0,
        nullptr);
    if (!img->map_handle_) {
        DWORD err = GetLastError();
        CloseHandle(img->file_handle_);
        img->file_handle_ = INVALID_HANDLE_VALUE;
        throw Ent8Error("PeImage: CreateFileMapping failed (WinError " + to_string(err) + ")");
    }
    img->map_view_ = MapViewOfFile(
        img->map_handle_,
        FILE_MAP_READ,
        0, 0, 0);
    if (!img->map_view_) {
        DWORD err = GetLastError();
        CloseHandle(img->map_handle_);
        img->map_handle_ = nullptr;
        CloseHandle(img->file_handle_);
        img->file_handle_ = INVALID_HANDLE_VALUE;
        throw Ent8Error("PeImage: MapViewOfFile failed (WinError " + to_string(err) + ")");
    }
    img->raw_data_  = static_cast<const uint8_t*>(img->map_view_);
    img->raw_size_  = img->map_size_;
    img->owns_view_ = true;
    img->parse();
    return img;
}
unique_ptr<PeImage> PeImage::from_memory(const void* data, size_t size) {
    auto img = unique_ptr<PeImage>(new PeImage());
    img->raw_data_ = static_cast<const uint8_t*>(data);
    img->raw_size_ = size;
    img->owns_view_ = false;
    img->parse();
    return img;
}
PeImage::~PeImage() {
    if (owns_view_) {
        if (map_view_)
            UnmapViewOfFile(map_view_);
        if (map_handle_)
            CloseHandle(map_handle_);
        if (file_handle_ != INVALID_HANDLE_VALUE)
            CloseHandle(file_handle_);
    }
}
void PeImage::parse() {
    if (raw_size_ < sizeof(IMAGE_DOS_HEADER))
        throw Ent8Error("PeImage: too small for DOS header");
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw_data_);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        throw Ent8Error("PeImage: bad MZ signature");
    if (dos->e_lfanew <= 0 ||
        static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > raw_size_)
        throw Ent8Error("PeImage: e_lfanew out of bounds");
    const uint8_t* nt_raw = raw_data_ + dos->e_lfanew;
    auto sig = *reinterpret_cast<const DWORD*>(nt_raw);
    if (sig != IMAGE_NT_SIGNATURE)
        throw Ent8Error("PeImage: bad PE signature");
    auto* fh       = reinterpret_cast<const IMAGE_FILE_HEADER*>(nt_raw + 4);
    auto* opt_magic= reinterpret_cast<const WORD*>(reinterpret_cast<const uint8_t*>(fh) + sizeof(IMAGE_FILE_HEADER));
    if (*opt_magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        throw Ent8Error("PeImage: not a PE32+ (x64) image - only x64 supported");
    nt64_          = reinterpret_cast<const IMAGE_NT_HEADERS64*>(nt_raw);

    const size_t opt_end = static_cast<size_t>(dos->e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER)
                         + nt64_->FileHeader.SizeOfOptionalHeader;
    const size_t sec_end = opt_end + static_cast<size_t>(nt64_->FileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
    if (opt_end > raw_size_ || sec_end > raw_size_ || sec_end < opt_end)
        throw Ent8Error("PeImage: NT/section headers out of bounds");

    is_pe32plus_   = true;
    is_dll_        = (nt64_->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
    image_base_    = nt64_->OptionalHeader.ImageBase;
    entry_point_   = nt64_->OptionalHeader.AddressOfEntryPoint;
    size_of_image_ = nt64_->OptionalHeader.SizeOfImage;
    parse_sections();
    parse_exports();
    parse_imports();
    parse_pdata();
    parse_relocs();
}
void PeImage::parse_sections() {
    uint16_t num    = nt64_->FileHeader.NumberOfSections;
    size_t opt_sz   = nt64_->FileHeader.SizeOfOptionalHeader;
    auto* sec_tbl   = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        reinterpret_cast<const uint8_t*>(&nt64_->OptionalHeader) + opt_sz);
    sections_.reserve(num);
    for (uint16_t i = 0; i < num; ++i) {
        const auto& s = sec_tbl[i];
        if (reinterpret_cast<const uint8_t*>(&s) + sizeof(IMAGE_SECTION_HEADER)
            > raw_data_ + raw_size_) break;
        SectionInfo si;
        memcpy(si.name, s.Name, 8);
        si.name[8]   = '\0';
        si.rva       = s.VirtualAddress;
        si.virt_size = s.Misc.VirtualSize;
        si.raw_off   = s.PointerToRawData;
        si.raw_size  = s.SizeOfRawData;
        si.chars     = s.Characteristics;
        sections_.push_back(si);
    }
}
Off PeImage::rva_to_offset(RVA r) const {
    for (auto& s : sections_) {
        uint32_t vend = s.rva + max(s.virt_size, s.raw_size);
        if (r >= s.rva && r < vend) {
            Off off = s.raw_off + (r - s.rva);
            if (off < static_cast<Off>(raw_size_))
                return off;
        }
    }
    throw Ent8Error(fmt("PeImage: RVA 0x%08X not mapped to any section", r));
}
RVA PeImage::offset_to_rva(Off o) const {
    for (auto& s : sections_)
        if (o >= s.raw_off && o < s.raw_off + s.raw_size)
            return s.rva + (o - s.raw_off);
    throw Ent8Error(fmt("PeImage: file offset 0x%08X not in any section", o));
}
span<const uint8_t> PeImage::bytes_at_rva(RVA r, size_t hint) const {
    Off off = rva_to_offset(r);
    return bytes_at_offset(off, hint);
}
span<const uint8_t> PeImage::bytes_at_offset(Off o, size_t hint) const {
    if (static_cast<size_t>(o) >= raw_size_) return {};
    size_t avail = raw_size_ - o;
    size_t count = (hint == 0 || hint > avail) ? avail : hint;
    return { raw_data_ + o, count };
}
const SectionInfo* PeImage::section_by_name(string_view name) const {
    for (auto& s : sections_)
        if (name == s.name)
            return &s;
    return nullptr;
}
const SectionInfo* PeImage::section_containing_rva(RVA r) const {
    for (auto& s : sections_)
        if (s.contains_rva(r))
            return &s;
    return nullptr;
}
void PeImage::parse_exports() {
    auto& dir = nt64_->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || !dir.Size)
        return;
    auto* exp = read_at_rva<IMAGE_EXPORT_DIRECTORY>(dir.VirtualAddress);
    if (!exp)
        return;
    uint32_t nfuncs    = exp->NumberOfFunctions;
    uint32_t nnames    = exp->NumberOfNames;
    DWORD    rva_funcs = exp->AddressOfFunctions;
    DWORD    rva_names = exp->AddressOfNames;
    DWORD    rva_ords  = exp->AddressOfNameOrdinals;
    uint16_t base_ord  = static_cast<uint16_t>(exp->Base);
    unordered_map<uint16_t, string> ord_to_name;
    if (rva_names && rva_ords && nnames) {
        try {
            auto nptrs = bytes_at_rva(rva_names, nnames * 4);
            auto otbl  = bytes_at_rva(rva_ords,  nnames * 2);
            auto* np   = reinterpret_cast<const DWORD*>(nptrs.data());
            auto* op   = reinterpret_cast<const uint16_t*>(otbl.data());
            for (uint32_t i = 0; i < nnames; ++i) {
                try {
                    auto nb  = bytes_at_rva(np[i], 256);
                    auto* cs = reinterpret_cast<const char*>(nb.data());
                    ord_to_name[op[i]] = string(cs, ::strnlen(cs, nb.size()));
                } catch (...) {}
            }
        } catch (...) {}
    }
    try {
        auto ftbl = bytes_at_rva(rva_funcs, nfuncs * 4);
        auto* fp  = reinterpret_cast<const DWORD*>(ftbl.data());
        exports_.reserve(nfuncs);
        for (uint32_t i = 0; i < nfuncs; ++i) {
            DWORD func_rva = fp[i];
            if (!func_rva)
                continue;
            ExportEntry e;
            e.ordinal = static_cast<uint16_t>(base_ord + i);
            if (auto it = ord_to_name.find(static_cast<uint16_t>(i)); it != ord_to_name.end())
                e.name = it->second;
            if (func_rva >= dir.VirtualAddress && func_rva < dir.VirtualAddress + dir.Size) {
                e.is_forwarded = true;
                try {
                    auto fb  = bytes_at_rva(func_rva, 256);
                    auto* cs = reinterpret_cast<const char*>(fb.data());
                    e.forwarder_string = string(cs, ::strnlen(cs, fb.size()));
                } catch (...) {}
            } else {
                e.rva = func_rva;
            }
            exports_.push_back(move(e));
        }
    } catch (...) {}
}
void PeImage::parse_imports() {
    auto& dir = nt64_->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || !dir.Size)
        return;
    RVA idt = dir.VirtualAddress;
    for (;;) {
        const IMAGE_IMPORT_DESCRIPTOR* desc = nullptr;
        try { desc = read_at_rva<IMAGE_IMPORT_DESCRIPTOR>(idt); } catch (...) { break; }
        if (!desc || (!desc->Name && !desc->FirstThunk))
            break;
        string mod;
        try {
            auto nb  = bytes_at_rva(desc->Name, 256);
            auto* cs = reinterpret_cast<const char*>(nb.data());
            mod = string(cs, ::strnlen(cs, nb.size()));
        } catch (...) { mod = "<unknown>"; }
        RVA ilt_rva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        RVA iat_rva = desc->FirstThunk;
        for (size_t slot = 0; ; ++slot) {
            const uint64_t* entry = nullptr;
            try { entry = read_at_rva<uint64_t>(ilt_rva + static_cast<RVA>(slot * 8)); } catch (...) { break; }
            if (!entry || !*entry)
                break;
            ImportEntry ie;
            ie.module_name = mod;
            ie.iat_rva     = iat_rva + static_cast<RVA>(slot * 8);
            uint64_t val = *entry;
            if (val & (1ULL << 63)) {
                ie.ordinal = static_cast<uint16_t>(val & 0xFFFF);
            } else {
                DWORD name_rva = static_cast<DWORD>(val & 0x7FFFFFFF);
                try {
                    auto nb  = bytes_at_rva(name_rva + 2, 256);
                    auto* cs = reinterpret_cast<const char*>(nb.data());
                    ie.func_name = string(cs, ::strnlen(cs, nb.size()));
                } catch (...) { ie.func_name = "<bad>"; }
            }
            imports_.push_back(move(ie));
        }
        idt += sizeof(IMAGE_IMPORT_DESCRIPTOR);
    }
}
void PeImage::parse_pdata() {
    auto& dir = nt64_->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!dir.VirtualAddress || !dir.Size)
        return;
    uint32_t count = dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
    try {
        auto sp = bytes_at_rva(dir.VirtualAddress, dir.Size);
        auto* entries = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(sp.data());
        pdata_.reserve(count);
        for (uint32_t i = 0; i < count; ++i) {
            const auto& e = entries[i];
            if (!e.BeginAddress || !e.EndAddress)
                continue;
            pdata_.push_back({ e.BeginAddress, e.EndAddress, e.UnwindData & ~1u });
        }
    } catch (...) {}
    sort(pdata_.begin(), pdata_.end(),
        [](const PdataEntry& a, const PdataEntry& b){ return a.begin_rva < b.begin_rva; });
}
void PeImage::parse_relocs() {
    auto& dir = nt64_->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!dir.VirtualAddress || !dir.Size)
        return;
    RVA cur = dir.VirtualAddress;
    RVA end = cur + dir.Size;
    while (cur < end) {
        const IMAGE_BASE_RELOCATION* blk = nullptr;
        try { blk = read_at_rva<IMAGE_BASE_RELOCATION>(cur); } catch (...) { break; }
        if (!blk || blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION))
            break;
        uint32_t nentries = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
        auto* words = reinterpret_cast<const uint16_t*>(blk + 1);
        for (uint32_t i = 0; i < nentries; ++i) {
            uint16_t w  = words[i];
            uint16_t tp = w >> 12;
            uint16_t of = w & 0x0FFF;
            if (tp != IMAGE_REL_BASED_ABSOLUTE)
                relocs_.push_back({ blk->VirtualAddress + of, tp });
        }
        cur += blk->SizeOfBlock;
    }
}
optional<UnwindInfo> PeImage::parse_unwind_info(const PdataEntry& e) const {
    if (!e.unwind_rva)
        return nullopt;
    try {
        auto sp = bytes_at_rva(e.unwind_rva, 4);
        if (sp.size() < 4)
            return nullopt;
        UnwindInfo ui;
        ui.version_flags    = sp[0];
        ui.prolog_size      = sp[1];
        ui.unwind_count     = sp[2];
        ui.frame_reg        = sp[3];
        ui.has_chained_info = ((sp[0] >> 3) & UNW_FLAG_CHAININFO) != 0;
        return ui;
    } catch (...) { return nullopt; }
}
vector<RVA> PeImage::discover_functions(bool include_heuristic) const {
    set<RVA> funcs;
    for (auto& pd : pdata_) funcs.insert(pd.begin_rva);
    for (auto& ex : exports_)
        if (!ex.is_forwarded && ex.rva)
            funcs.insert(ex.rva);
    if (entry_point_)
        funcs.insert(entry_point_);
    if (include_heuristic) {
        for (auto& sec : sections_) {
            if (!sec.is_exec() || !sec.raw_size)
                continue;
            try {
                auto sp  = bytes_at_offset(sec.raw_off, sec.raw_size);
                auto* d  = sp.data();
                size_t sz = sp.size();
                for (size_t i = 0; i + 4 < sz; ++i) {
                    bool match = false;
                    if (d[i]==0x48 && d[i+1]==0x83 && d[i+2]==0xEC)
                        match = true;
                    else if (d[i]==0x48 && d[i+1]==0x81 && d[i+2]==0xEC)
                        match = true;
                    else if (d[i]==0x55)
                        match = true;
                    else if (d[i]==0x40 && i+1<sz && d[i+1]==0x55)
                        match = true;
                    else if (d[i]==0x53 && i+3<sz && d[i+1]==0x48 && d[i+2]==0x83 && d[i+3]==0xEC)
                        match = true;
                    else if (d[i]==0x48 && i+3<sz && d[i+1]==0x89 && d[i+2]==0x5C && d[i+3]==0x24)
                        match = true;
                    if (match)
                        funcs.insert(sec.rva + static_cast<RVA>(i));
                }
            } catch (...) {}
        }
    }
    return vector<RVA>(funcs.begin(), funcs.end());
}
void PeImage::dump_headers() const {
    println("=== PE HEADERS ===");
    println("  Machine:      0x%04X  (%s)",
        nt64_->FileHeader.Machine,
        nt64_->FileHeader.Machine == IMAGE_FILE_MACHINE_AMD64 ? "AMD64" : "?");
    println("  ImageBase:    0x%016llX",  (unsigned long long)image_base_);
    println("  EntryPoint:   0x%08X  (RVA)", entry_point_);
    println("  SizeOfImage:  0x%08X",        size_of_image_);
    println("  Sections:     %u",             (unsigned)sections_.size());
    println("  Subsystem:    %u",             nt64_->OptionalHeader.Subsystem);
    println("  IsDLL:        %s",              is_dll_ ? "yes" : "no");
}
void PeImage::dump_sections() const {
    println("=== SECTIONS (%zu) ===", sections_.size());
    for (auto& s : sections_) {
        println("  %-8s  RVA=%08X  VSize=%08X  RawOff=%08X  RawSz=%08X  [%c%c%c]",
            s.name, s.rva, s.virt_size, s.raw_off, s.raw_size,
            s.is_exec()  ? 'X' : '-',
            s.is_read()  ? 'R' : '-',
            s.is_write() ? 'W' : '-');
    }
}
void PeImage::dump_exports() const {
    println("=== EXPORTS (%zu) ===", exports_.size());
    for (auto& e : exports_) {
        if (e.is_forwarded)
            println("  [%5u] %-40s -> %s",  e.ordinal, e.name.c_str(), e.forwarder_string.c_str());
        else
            println("  [%5u] %-40s  RVA=%08X", e.ordinal, e.name.c_str(), e.rva);
    }
}
void PeImage::dump_imports() const {
    println("=== IMPORTS (%zu) ===", imports_.size());
    string last;
    for (auto& ie : imports_) {
        if (ie.module_name != last) {
            println("  [%s]", ie.module_name.c_str());
            last = ie.module_name;
        }
        if (!ie.func_name.empty())
            println("    %-40s  IAT_RVA=%08X", ie.func_name.c_str(), ie.iat_rva);
        else
            println("    #%-5u                                    IAT_RVA=%08X",
                        ie.ordinal, ie.iat_rva);
    }
}
void PeImage::dump_pdata() const {
    println("=== .pdata / RUNTIME_FUNCTION (%zu entries) ===", pdata_.size());
    size_t show = min(pdata_.size(), size_t(64));
    for (size_t i = 0; i < show; ++i) {
        auto& p = pdata_[i];
        println("  [%4zu]  Begin=%08X  End=%08X  Size=%5u  UnwindRVA=%08X",
            i, p.begin_rva, p.end_rva, p.size(), p.unwind_rva);
    }
    if (pdata_.size() > show)
        println("  ... and %zu more entries", pdata_.size() - show);
}
}