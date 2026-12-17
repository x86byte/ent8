#include "pe_parser.hpp"
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <algorithm>
#include <cstring>
#include <limits>
using namespace std;
 uint32_t PeFile::align_up(uint32_t val, uint32_t alignment) {
    if (alignment == 0)
        return val;
    const uint32_t rem = val % alignment;
    if (rem == 0)
        return val;
    const uint32_t add = alignment - rem;
    if (val > (numeric_limits<uint32_t>::max)() - add)
        throw runtime_error("PeFile: integer overflow in align_up");
    return val + add;
}
PeFile::PeFile(const string& path) : path_(path) {
    if (!filesystem::exists(path))
        throw runtime_error("PeFile: path does not exist: " + path);
    ifstream fs(path, ios::binary | ios::ate);
    if (!fs)
        throw runtime_error("PeFile: cannot open: " + path);
    const streamoff file_sz = fs.tellg();
    if (file_sz <= 0)
        throw runtime_error("PeFile: empty file: " + path);
    raw_.resize(static_cast<size_t>(file_sz));
    fs.seekg(0, ios::beg);
    if (!fs.read(reinterpret_cast<char*>(raw_.data()), file_sz))
        throw runtime_error("PeFile: read failed: " + path);
    fs.close();
    if (raw_.size() < sizeof(IMAGE_DOS_HEADER))
        throw runtime_error("PeFile: file too small for DOS header");
    auto* dos_raw = reinterpret_cast<PIMAGE_DOS_HEADER>(raw_.data());
    if (dos_raw->e_magic != IMAGE_DOS_SIGNATURE)
        throw runtime_error("PeFile: not a valid PE (bad MZ magic)");
    if (dos_raw->e_lfanew <= 0 ||
        (size_t)dos_raw->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > raw_.size())
        throw runtime_error("PeFile: bad e_lfanew offset");
    auto* nt_raw = reinterpret_cast<PIMAGE_NT_HEADERS64>(
                       raw_.data() + dos_raw->e_lfanew);
    if (nt_raw->Signature != IMAGE_NT_SIGNATURE)
        throw runtime_error("PeFile: not a valid PE (bad NT signature)");
    if (nt_raw->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
        throw runtime_error("PeFile: only AMD64 (x64) binaries are supported");

    const size_t opt_hdr_off = (size_t)dos_raw->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    const size_t opt_hdr_end = opt_hdr_off + nt_raw->FileHeader.SizeOfOptionalHeader;
    if (opt_hdr_end > raw_.size() || opt_hdr_end < opt_hdr_off)
        throw runtime_error("PeFile: optional header out of bounds");
    const size_t sec_table_off = opt_hdr_end;
    const size_t sec_table_bytes = (size_t)nt_raw->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (sec_table_off + sec_table_bytes > raw_.size() || sec_table_off + sec_table_bytes < sec_table_off)
        throw runtime_error("PeFile: section table out of bounds");

    uint32_t image_size = nt_raw->OptionalHeader.SizeOfImage;
    constexpr uint32_t kMaxInputImageSize = 512u * 1024u * 1024u;
    if (image_size == 0 || image_size > kMaxInputImageSize)
        throw runtime_error("PeFile: invalid or oversized SizeOfImage");
    buf_.assign(image_size, 0);
    uint32_t hdr_bytes = nt_raw->OptionalHeader.SizeOfHeaders;
    if (hdr_bytes > raw_.size()) hdr_bytes = (uint32_t)raw_.size();
    if (hdr_bytes > image_size)  hdr_bytes = image_size;
    memcpy(buf_.data(), raw_.data(), hdr_bytes);
    auto* first_sec = IMAGE_FIRST_SECTION(nt_raw);
    for (int i = 0; i < nt_raw->FileHeader.NumberOfSections; ++i) {
        auto& s = first_sec[i];
        if (s.SizeOfRawData == 0 || s.PointerToRawData == 0)
            continue;
        const uint64_t raw_end = (uint64_t)s.PointerToRawData + (uint64_t)s.SizeOfRawData;
        const uint64_t va_end  = (uint64_t)s.VirtualAddress + (uint64_t)s.SizeOfRawData;
        if (raw_end > raw_.size() || va_end > image_size)
            continue;
        if (s.VirtualAddress > image_size)
            continue;
        memcpy(buf_.data() + s.VirtualAddress,
                    raw_.data() + s.PointerToRawData,
                    s.SizeOfRawData);
    }

    // Extract CodeView PDB path before discarding the on-disk raw buffer.
    if (nt_raw->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_DEBUG) {
        const auto& dbg_dir = nt_raw->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
        if (dbg_dir.VirtualAddress && dbg_dir.Size >= sizeof(IMAGE_DEBUG_DIRECTORY) &&
            (size_t)dbg_dir.VirtualAddress + dbg_dir.Size <= buf_.size()) {
            const size_t cnt = dbg_dir.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
            const auto* dirs = reinterpret_cast<const IMAGE_DEBUG_DIRECTORY*>(buf_.data() + dbg_dir.VirtualAddress);
            for (size_t i = 0; i < cnt; ++i) {
                if (dirs[i].Type != IMAGE_DEBUG_TYPE_CODEVIEW || dirs[i].PointerToRawData == 0)
                    continue;
                constexpr size_t kCvPathOff = sizeof(uint32_t) + 16u + sizeof(uint32_t); // CvSignature + Signature(16) + Age
                if (dirs[i].SizeOfData <= kCvPathOff ||
                    (size_t)dirs[i].PointerToRawData + dirs[i].SizeOfData > raw_.size())
                    continue;
                const char* pname = reinterpret_cast<const char*>(
                    raw_.data() + dirs[i].PointerToRawData + kCvPathOff);
                const size_t max_len = dirs[i].SizeOfData - kCvPathOff;
                const size_t slen = strnlen(pname, max_len);
                if (slen > 0) {
                    pdb_hint_.assign(pname, slen);
                    break;
                }
            }
        }
    }

    release_raw();
    detect_arch();
    detect_type();
}
void PeFile::detect_arch() {
    switch (nt()->FileHeader.Machine) {
        case IMAGE_FILE_MACHINE_AMD64: arch_ = PeArch::X64; break;
        case IMAGE_FILE_MACHINE_I386:  arch_ = PeArch::X86; break;
        default:                       arch_ = PeArch::UNKNOWN;
    }
}
void PeFile::detect_type() {
    uint16_t chars = nt()->FileHeader.Characteristics;
    uint16_t sub   = nt()->OptionalHeader.Subsystem;
    if (chars & IMAGE_FILE_DLL) {
        type_ = PeType::DLL;
    } else if ((chars & IMAGE_FILE_SYSTEM) || sub == IMAGE_SUBSYSTEM_NATIVE) {
        type_ = PeType::SYS;
    } else if (chars & IMAGE_FILE_EXECUTABLE_IMAGE) {
        type_ = PeType::EXE;
    } else {
        type_ = PeType::UNKNOWN;
    }
}
vector<uint8_t>* PeFile::buffer()     { return &buf_; }
vector<uint8_t>* PeFile::raw_buffer() { return &raw_; }
void             PeFile::release_raw() { vector<uint8_t>().swap(raw_); }
string           PeFile::path() const { return path_; }
const string&    PeFile::pdb_hint() const { return pdb_hint_; }
void             PeFile::reserve_buffer(uint32_t capacity) {
    if (capacity > buf_.capacity())
        buf_.reserve(capacity);
}
PeType                PeFile::type() const { return type_; }
PeArch                PeFile::arch() const { return arch_; }
PIMAGE_DOS_HEADER PeFile::dos() {
    return reinterpret_cast<PIMAGE_DOS_HEADER>(buf_.data());
}
PIMAGE_NT_HEADERS64 PeFile::nt() {
    return reinterpret_cast<PIMAGE_NT_HEADERS64>(buf_.data() + dos()->e_lfanew);
}
PIMAGE_FILE_HEADER PeFile::file_hdr() {
    return &nt()->FileHeader;
}
PIMAGE_OPTIONAL_HEADER64 PeFile::opt_hdr() {
    return &nt()->OptionalHeader;
}
static int safe_section_count(const vector<uint8_t>& buf, PIMAGE_NT_HEADERS64 nt_hdr) {
    if (!nt_hdr || buf.empty())
        return 0;
    const uint8_t* base  = buf.data();
    const uint8_t* first = reinterpret_cast<const uint8_t*>(IMAGE_FIRST_SECTION(nt_hdr));
    if (first < base || first > base + buf.size())
        return 0;
    const size_t avail = static_cast<size_t>((base + buf.size()) - first) / sizeof(IMAGE_SECTION_HEADER);
    const size_t decl  = nt_hdr->FileHeader.NumberOfSections;
    return static_cast<int>(min(avail, decl));
}
PIMAGE_SECTION_HEADER PeFile::section(const string& name) {
    auto* nt_hdr = nt();
    auto* first  = IMAGE_FIRST_SECTION(nt_hdr);
    const int n  = safe_section_count(buf_, nt_hdr);
    for (int i = 0; i < n; ++i) {
        if (_strnicmp(reinterpret_cast<char*>(first[i].Name),
                      name.c_str(), IMAGE_SIZEOF_SHORT_NAME) == 0)
            return &first[i];
    }
    return nullptr;
}
PIMAGE_SECTION_HEADER PeFile::section_at_rva(uint32_t rva) {
    auto* nt_hdr = nt();
    auto* first  = IMAGE_FIRST_SECTION(nt_hdr);
    const int n  = safe_section_count(buf_, nt_hdr);
    for (int i = 0; i < n; ++i) {
        const uint64_t va  = first[i].VirtualAddress;
        const uint64_t end = va + static_cast<uint64_t>(first[i].Misc.VirtualSize);
        if (static_cast<uint64_t>(rva) >= va && static_cast<uint64_t>(rva) < end)
            return &first[i];
    }
    return nullptr;
}
int PeFile::section_count() {
    return static_cast<int>(nt()->FileHeader.NumberOfSections);
}
struct ExportTables {
    const uint32_t* names     = nullptr;
    const uint16_t* ordinals  = nullptr;
    const uint32_t* funcs     = nullptr;
    uint32_t        num_names = 0;
    uint32_t        num_funcs = 0;
};
static bool parse_export_tables(const vector<uint8_t>& buf,
                                PIMAGE_OPTIONAL_HEADER64 opt,
                                ExportTables& out)
{
    if (!opt || opt->NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT)
        return false;
    const auto& exp_dir = opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir.VirtualAddress == 0 || exp_dir.Size < sizeof(IMAGE_EXPORT_DIRECTORY))
        return false;
    const uint64_t buf_sz = buf.size();
    if (static_cast<uint64_t>(exp_dir.VirtualAddress) + sizeof(IMAGE_EXPORT_DIRECTORY) > buf_sz)
        return false;
    const auto* dir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(
        buf.data() + exp_dir.VirtualAddress);
    if (dir->NumberOfNames == 0 || dir->NumberOfFunctions == 0)
        return false;
    const uint64_t names_end = static_cast<uint64_t>(dir->AddressOfNames) +
                               static_cast<uint64_t>(dir->NumberOfNames) * sizeof(uint32_t);
    const uint64_t ords_end  = static_cast<uint64_t>(dir->AddressOfNameOrdinals) +
                               static_cast<uint64_t>(dir->NumberOfNames) * sizeof(uint16_t);
    const uint64_t funcs_end = static_cast<uint64_t>(dir->AddressOfFunctions) +
                               static_cast<uint64_t>(dir->NumberOfFunctions) * sizeof(uint32_t);
    if (names_end > buf_sz || ords_end > buf_sz || funcs_end > buf_sz)
        return false;
    out.names     = reinterpret_cast<const uint32_t*>(buf.data() + dir->AddressOfNames);
    out.ordinals  = reinterpret_cast<const uint16_t*>(buf.data() + dir->AddressOfNameOrdinals);
    out.funcs     = reinterpret_cast<const uint32_t*>(buf.data() + dir->AddressOfFunctions);
    out.num_names = dir->NumberOfNames;
    out.num_funcs = dir->NumberOfFunctions;
    return true;
}
uint32_t PeFile::find_export(const string& name) {
    ExportTables tbl;
    if (!parse_export_tables(buf_, opt_hdr(), tbl))
        return 0;
    for (uint32_t i = 0; i < tbl.num_names; ++i) {
        const uint32_t name_rva = tbl.names[i];
        if (name_rva >= buf_.size())
            continue;
        const char* export_name = reinterpret_cast<const char*>(buf_.data() + name_rva);
        const size_t max_len    = buf_.size() - name_rva;
        const size_t slen       = strnlen(export_name, max_len);
        if (slen == max_len)
            continue;
        if (name == export_name) {
            const uint16_t ord = tbl.ordinals[i];
            if (ord >= tbl.num_funcs)
                return 0;
            return tbl.funcs[ord];
        }
    }
    return 0;
}
vector<pair<string, uint32_t>> PeFile::exports() {
    vector<pair<string, uint32_t>> out;
    ExportTables tbl;
    if (!parse_export_tables(buf_, opt_hdr(), tbl))
        return out;
    out.reserve(tbl.num_names);
    for (uint32_t i = 0; i < tbl.num_names; ++i) {
        const uint32_t name_rva = tbl.names[i];
        if (name_rva >= buf_.size())
            continue;
        const char* n        = reinterpret_cast<const char*>(buf_.data() + name_rva);
        const size_t max_len = buf_.size() - name_rva;
        const size_t slen    = strnlen(n, max_len);
        if (slen == max_len)
            continue;
        const uint16_t ord = tbl.ordinals[i];
        if (ord >= tbl.num_funcs)
            continue;
        out.push_back({ string(n, slen), tbl.funcs[ord] });
    }
    return out;
}
uint32_t PeFile::entry_rva() {
    return opt_hdr()->AddressOfEntryPoint;
}
void PeFile::set_entry_rva(uint32_t rva) {
    opt_hdr()->AddressOfEntryPoint = rva;
}
static uint32_t checked_u32_add(uint64_t a, uint64_t b) {
    const uint64_t sum = a + b;
    if (sum < a || sum > (numeric_limits<uint32_t>::max)())
        throw runtime_error("PeFile: integer overflow in section layout");
    return static_cast<uint32_t>(sum);
}
void PeFile::grow_buffer(uint32_t new_size) {
    if (new_size <= (uint32_t)buf_.size())
        return;
    buf_.resize(new_size, 0);
    opt_hdr()->SizeOfImage = new_size;
}
PIMAGE_SECTION_HEADER PeFile::push_section_header(
        const string& name,
        uint32_t virt_addr, uint32_t virt_size,
        uint32_t raw_ptr,   uint32_t raw_size,
        uint32_t chars)
{
    if (name.size() > IMAGE_SIZEOF_SHORT_NAME)
        throw runtime_error("PeFile: section name exceeds 8 characters");
    auto* nt_hdr = nt();
    auto* first  = IMAGE_FIRST_SECTION(nt_hdr);
    const int n  = nt_hdr->FileHeader.NumberOfSections;
    if (n < 0 || n >= 96)
        throw runtime_error("PeFile: section count limit exceeded");
    const size_t   first_off = static_cast<size_t>(reinterpret_cast<const uint8_t*>(first) - buf_.data());
    const uint64_t hdr_end64 = static_cast<uint64_t>(first_off) +
                               static_cast<uint64_t>(n + 1) * sizeof(IMAGE_SECTION_HEADER);
    uint64_t min_sec_va = buf_.size();
    for (int i = 0; i < n; ++i) {
        if (first[i].VirtualAddress > 0 && first[i].VirtualAddress < min_sec_va)
            min_sec_va = first[i].VirtualAddress;
    }
    if (hdr_end64 > buf_.size() || hdr_end64 > min_sec_va)
        throw runtime_error("PeFile: insufficient header room for new section");
    auto* hdr = &first[n];
    memset(hdr, 0, sizeof(IMAGE_SECTION_HEADER));
    memcpy(hdr->Name, name.c_str(), name.size());
    hdr->Misc.VirtualSize  = virt_size;
    hdr->VirtualAddress    = virt_addr;
    hdr->SizeOfRawData     = raw_size;
    hdr->PointerToRawData  = raw_ptr;
    hdr->Characteristics   = chars;
    nt_hdr->FileHeader.NumberOfSections++;
    const uint32_t min_hdr = align_up(static_cast<uint32_t>(hdr_end64), nt_hdr->OptionalHeader.FileAlignment);
    if (min_hdr > nt_hdr->OptionalHeader.SizeOfHeaders &&
        static_cast<uint64_t>(min_hdr) <= min_sec_va) {
        nt_hdr->OptionalHeader.SizeOfHeaders = min_hdr;
    }
    return section(name);
}
PIMAGE_SECTION_HEADER PeFile::append_section(
        const string& name, uint32_t size, uint32_t chars)
{
    uint32_t sec_align  = opt_hdr()->SectionAlignment;
    uint32_t file_align = opt_hdr()->FileAlignment;
    int      n          = nt()->FileHeader.NumberOfSections;
    if (n <= 0)
        throw runtime_error("PeFile::append_section: no existing sections");
    auto*    last       = &IMAGE_FIRST_SECTION(nt())[n - 1];
    uint32_t virt_addr  = align_up(checked_u32_add(last->VirtualAddress, last->Misc.VirtualSize), sec_align);
    uint32_t raw_ptr    = align_up(checked_u32_add(last->PointerToRawData, last->SizeOfRawData), file_align);
    uint32_t alloc_size = align_up(size, sec_align);
    uint32_t new_image_size = align_up(checked_u32_add(virt_addr, alloc_size), sec_align);
    grow_buffer(new_image_size);
    return push_section_header(name,
                                virt_addr, alloc_size,
                                raw_ptr,   alloc_size,
                                chars);
}
PIMAGE_SECTION_HEADER PeFile::compact_section(
        const string& name, uint32_t size, uint32_t chars)
{
    const uint32_t MIN_RAW = 512u;
    uint32_t sec_align   = opt_hdr()->SectionAlignment;
    uint32_t file_align  = opt_hdr()->FileAlignment;
    int      n           = nt()->FileHeader.NumberOfSections;
    if (n <= 0)
        throw runtime_error("PeFile::compact_section: no existing sections");
    auto*    last        = &IMAGE_FIRST_SECTION(nt())[n - 1];
    uint32_t virt_addr   = align_up(checked_u32_add(last->VirtualAddress, last->Misc.VirtualSize), sec_align);
    uint32_t raw_granule = max(MIN_RAW, file_align);
    uint32_t raw_ptr     = align_up(checked_u32_add(last->PointerToRawData, last->SizeOfRawData), raw_granule);
    uint32_t raw_size    = align_up(size, MIN_RAW);
    uint32_t virt_size   = size;
    uint32_t new_image_size = align_up(checked_u32_add(virt_addr, align_up(virt_size, sec_align)), sec_align);
    grow_buffer(new_image_size);
    return push_section_header(name,
                                virt_addr, virt_size,
                                raw_ptr,   raw_size,
                                chars);
}
PIMAGE_SECTION_HEADER PeFile::adjacent_section(
        const string& name, uint32_t size, uint32_t chars,
        PIMAGE_SECTION_HEADER sibling)
{
    if (!sibling)
        throw runtime_error("PeFile::adjacent_section: null sibling");
    uint32_t sec_align  = opt_hdr()->SectionAlignment;
    uint32_t file_align = opt_hdr()->FileAlignment;
    int      n          = nt()->FileHeader.NumberOfSections;
    if (n <= 0)
        throw runtime_error("PeFile::adjacent_section: no existing sections");
    auto*    last       = &IMAGE_FIRST_SECTION(nt())[n - 1];
    uint32_t virt_addr  = align_up(checked_u32_add(last->VirtualAddress, last->Misc.VirtualSize), sec_align);
    uint32_t raw_ptr    = checked_u32_add(sibling->PointerToRawData, sibling->SizeOfRawData);
    uint32_t alloc_size = align_up(size, file_align);
    uint32_t new_image_size = align_up(checked_u32_add(virt_addr, alloc_size), sec_align);
    grow_buffer(new_image_size);
    return push_section_header(name,
                                virt_addr, alloc_size,
                                raw_ptr,   alloc_size,
                                chars);
}
void PeFile::save(const string& out_path,
                  PIMAGE_SECTION_HEADER new_section,
                  uint32_t actual_used)
{
    if (!new_section)
        throw runtime_error("PeFile::save: null section header");
    uint32_t sec_align  = opt_hdr()->SectionAlignment;
    uint32_t trimmed    = align_up(actual_used, sec_align);
    uint32_t original   = new_section->Misc.VirtualSize;
    new_section->SizeOfRawData    = trimmed;
    new_section->Misc.VirtualSize = trimmed;
    if (original > trimmed) {
        const uint32_t delta = original - trimmed;
        opt_hdr()->SizeOfImage = (opt_hdr()->SizeOfImage > delta)
                               ? (opt_hdr()->SizeOfImage - delta)
                               : opt_hdr()->SizeOfHeaders;
    }
    if (opt_hdr()->SizeOfImage > buf_.size())
        throw runtime_error("PeFile::save: SizeOfImage exceeds backing image buffer");
    ofstream ofs(out_path, ios::binary | ios::trunc);
    if (!ofs)
        throw runtime_error("PeFile::save: cannot open output: " + out_path);
    vector<char> io_buf(1024u * 1024u);
    ofs.rdbuf()->pubsetbuf(io_buf.data(), (streamsize)io_buf.size());
    if (!ofs.write(reinterpret_cast<char*>(buf_.data()), opt_hdr()->SizeOfImage))
        throw runtime_error("PeFile::save: write failed");
    ofs.close();
}