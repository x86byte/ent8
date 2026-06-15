#include "pe_parser.hpp"
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <algorithm>
#include <cstring>
 uint32_t PeFile::align_up(uint32_t val, uint32_t alignment) {
    if (alignment == 0) return val;
    uint32_t rem = val % alignment;
    return rem ? val + (alignment - rem) : val;
}
PeFile::PeFile(const std::string& path) : path_(path) {
    if (!std::filesystem::exists(path))
        throw std::runtime_error("PeFile: path does not exist: " + path);
    std::ifstream fs(path, std::ios::binary);
    if (!fs)
        throw std::runtime_error("PeFile: cannot open: " + path);
    raw_.assign(std::istreambuf_iterator<char>(fs), {});
    fs.close();
    if (raw_.size() < sizeof(IMAGE_DOS_HEADER))
        throw std::runtime_error("PeFile: file too small for DOS header");
    auto* dos_raw = reinterpret_cast<PIMAGE_DOS_HEADER>(raw_.data());
    if (dos_raw->e_magic != IMAGE_DOS_SIGNATURE)
        throw std::runtime_error("PeFile: not a valid PE (bad MZ magic)");
    if (dos_raw->e_lfanew <= 0 ||
        (size_t)dos_raw->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > raw_.size())
        throw std::runtime_error("PeFile: bad e_lfanew offset");
    auto* nt_raw = reinterpret_cast<PIMAGE_NT_HEADERS64>(
                       raw_.data() + dos_raw->e_lfanew);
    if (nt_raw->Signature != IMAGE_NT_SIGNATURE)
        throw std::runtime_error("PeFile: not a valid PE (bad NT signature)");
    if (nt_raw->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64)
        throw std::runtime_error("PeFile: only AMD64 (x64) binaries are supported");
    uint32_t image_size = nt_raw->OptionalHeader.SizeOfImage;
    if (image_size == 0)
        throw std::runtime_error("PeFile: SizeOfImage is zero");
    buf_.assign(image_size, 0);
    uint32_t hdr_bytes = std::min<uint32_t>(
            nt_raw->OptionalHeader.SizeOfHeaders,
            std::min<uint32_t>(0x1000u, (uint32_t)raw_.size()));
    std::memcpy(buf_.data(), raw_.data(), hdr_bytes);
    auto* first_sec = IMAGE_FIRST_SECTION(nt_raw);
    for (int i = 0; i < nt_raw->FileHeader.NumberOfSections; ++i) {
        auto& s = first_sec[i];
        if (s.SizeOfRawData == 0) continue;
        if (s.PointerToRawData + s.SizeOfRawData > (uint32_t)raw_.size()) continue;
        if (s.VirtualAddress + s.SizeOfRawData > image_size) continue;
        std::memcpy(buf_.data() + s.VirtualAddress,
                    raw_.data() + s.PointerToRawData,
                    s.SizeOfRawData);
    }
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
std::vector<uint8_t>* PeFile::buffer()     { return &buf_; }
std::vector<uint8_t>* PeFile::raw_buffer() { return &raw_; }
std::string           PeFile::path() const { return path_; }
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
PIMAGE_SECTION_HEADER PeFile::section(const std::string& name) {
    auto* first = IMAGE_FIRST_SECTION(nt());
    int   n     = nt()->FileHeader.NumberOfSections;
    for (int i = 0; i < n; ++i) {
        if (_strnicmp(reinterpret_cast<char*>(first[i].Name),
                      name.c_str(), IMAGE_SIZEOF_SHORT_NAME) == 0)
            return &first[i];
    }
    return nullptr;
}
PIMAGE_SECTION_HEADER PeFile::section_at_rva(uint32_t rva) {
    auto* first = IMAGE_FIRST_SECTION(nt());
    int   n     = nt()->FileHeader.NumberOfSections;
    for (int i = 0; i < n; ++i) {
        uint32_t va  = first[i].VirtualAddress;
        uint32_t end = va + first[i].Misc.VirtualSize;
        if (rva >= va && rva < end) return &first[i];
    }
    return nullptr;
}
int PeFile::section_count() {
    return static_cast<int>(nt()->FileHeader.NumberOfSections);
}
uint32_t PeFile::find_export(const std::string& name) {
    auto& exp_dir = opt_hdr()->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir.VirtualAddress == 0 || exp_dir.Size == 0) return 0;
    auto* dir = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(
                    buf_.data() + exp_dir.VirtualAddress);
    auto* names    = reinterpret_cast<uint32_t*>(buf_.data() + dir->AddressOfNames);
    auto* ordinals = reinterpret_cast<uint16_t*>(buf_.data() + dir->AddressOfNameOrdinals);
    auto* funcs    = reinterpret_cast<uint32_t*>(buf_.data() + dir->AddressOfFunctions);
    for (uint32_t i = 0; i < dir->NumberOfNames; ++i) {
        const char* export_name =
            reinterpret_cast<const char*>(buf_.data() + names[i]);
        if (name == export_name) {
            uint16_t ord = ordinals[i];
            return funcs[ord];
        }
    }
    return 0;
}
std::vector<std::pair<std::string, uint32_t>> PeFile::exports() {
    std::vector<std::pair<std::string, uint32_t>> out;
    auto& exp_dir = opt_hdr()->DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir.VirtualAddress == 0) return out;
    auto* dir = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(
                    buf_.data() + exp_dir.VirtualAddress);
    auto* names    = reinterpret_cast<uint32_t*>(buf_.data() + dir->AddressOfNames);
    auto* ordinals = reinterpret_cast<uint16_t*>(buf_.data() + dir->AddressOfNameOrdinals);
    auto* funcs    = reinterpret_cast<uint32_t*>(buf_.data() + dir->AddressOfFunctions);
    for (uint32_t i = 0; i < dir->NumberOfNames; ++i) {
        const char* n = reinterpret_cast<const char*>(buf_.data() + names[i]);
        out.push_back({ std::string(n), funcs[ordinals[i]] });
    }
    return out;
}
uint32_t PeFile::entry_rva() {
    return opt_hdr()->AddressOfEntryPoint;
}
void PeFile::set_entry_rva(uint32_t rva) {
    opt_hdr()->AddressOfEntryPoint = rva;
}
void PeFile::grow_buffer(uint32_t new_size) {
    if (new_size <= (uint32_t)buf_.size()) return;
    buf_.resize(new_size, 0);
    opt_hdr()->SizeOfImage = new_size;
}
PIMAGE_SECTION_HEADER PeFile::push_section_header(
        const std::string& name,
        uint32_t virt_addr, uint32_t virt_size,
        uint32_t raw_ptr,   uint32_t raw_size,
        uint32_t chars)
{
    if (name.size() > IMAGE_SIZEOF_SHORT_NAME)
        throw std::runtime_error("PeFile: section name exceeds 8 characters");
    auto*  first = IMAGE_FIRST_SECTION(nt());
    int    n     = nt()->FileHeader.NumberOfSections;
    auto* hdr = &first[n];
    std::memset(hdr, 0, sizeof(IMAGE_SECTION_HEADER));
    std::memcpy(hdr->Name, name.c_str(), name.size());
    hdr->Misc.VirtualSize  = virt_size;
    hdr->VirtualAddress    = virt_addr;
    hdr->SizeOfRawData     = raw_size;
    hdr->PointerToRawData  = raw_ptr;
    hdr->Characteristics   = chars;
    nt()->FileHeader.NumberOfSections++;
    nt()->OptionalHeader.SizeOfHeaders =
        align_up(nt()->OptionalHeader.SizeOfHeaders + sizeof(IMAGE_SECTION_HEADER),
                 nt()->OptionalHeader.FileAlignment);
    return section(name);
}
PIMAGE_SECTION_HEADER PeFile::append_section(
        const std::string& name, uint32_t size, uint32_t chars)
{
    uint32_t sec_align  = opt_hdr()->SectionAlignment;
    uint32_t file_align = opt_hdr()->FileAlignment;
    int      n          = nt()->FileHeader.NumberOfSections;
    auto*    last       = &IMAGE_FIRST_SECTION(nt())[n - 1];
    uint32_t virt_addr  = align_up(last->VirtualAddress + last->Misc.VirtualSize, sec_align);
    uint32_t raw_ptr    = align_up(last->PointerToRawData + last->SizeOfRawData, file_align);
    uint32_t alloc_size = align_up(size, sec_align);
    uint32_t new_image_size = align_up(virt_addr + alloc_size, sec_align);
    grow_buffer(new_image_size);
    return push_section_header(name,
                                virt_addr, alloc_size,
                                raw_ptr,   alloc_size,
                                chars);
}
PIMAGE_SECTION_HEADER PeFile::compact_section(
        const std::string& name, uint32_t size, uint32_t chars)
{
    const uint32_t MIN_RAW   = 512u;
    uint32_t sec_align  = opt_hdr()->SectionAlignment;
    uint32_t file_align = opt_hdr()->FileAlignment;
    int      n          = nt()->FileHeader.NumberOfSections;
    auto*    last       = &IMAGE_FIRST_SECTION(nt())[n - 1];
    uint32_t virt_addr  = align_up(last->VirtualAddress + last->Misc.VirtualSize, sec_align);
    uint32_t raw_granule = std::max(MIN_RAW, file_align);
    uint32_t raw_ptr     = align_up(last->PointerToRawData + last->SizeOfRawData, raw_granule);
    uint32_t raw_size    = align_up(size, MIN_RAW);
    uint32_t virt_size  = size;
    uint32_t new_image_size = align_up(virt_addr + align_up(virt_size, sec_align), sec_align);
    grow_buffer(new_image_size);
    return push_section_header(name,
                                virt_addr, virt_size,
                                raw_ptr,   raw_size,
                                chars);
}
PIMAGE_SECTION_HEADER PeFile::adjacent_section(
        const std::string& name, uint32_t size, uint32_t chars,
        PIMAGE_SECTION_HEADER sibling)
{
    if (!sibling)
        throw std::runtime_error("PeFile::adjacent_section: null sibling");
    uint32_t sec_align  = opt_hdr()->SectionAlignment;
    uint32_t file_align = opt_hdr()->FileAlignment;
    int      n          = nt()->FileHeader.NumberOfSections;
    auto*    last       = &IMAGE_FIRST_SECTION(nt())[n - 1];
    uint32_t virt_addr  = align_up(last->VirtualAddress + last->Misc.VirtualSize, sec_align);
    uint32_t raw_ptr    = sibling->PointerToRawData + sibling->SizeOfRawData;
    uint32_t alloc_size = align_up(size, file_align);
    uint32_t new_image_size = align_up(virt_addr + alloc_size, sec_align);
    grow_buffer(new_image_size);
    return push_section_header(name,
                                virt_addr, alloc_size,
                                raw_ptr,   alloc_size,
                                chars);
}
void PeFile::save(const std::string& out_path,
                  PIMAGE_SECTION_HEADER new_section,
                  uint32_t actual_used)
{
    uint32_t sec_align  = opt_hdr()->SectionAlignment;
    uint32_t trimmed    = align_up(actual_used, sec_align);
    uint32_t original   = new_section->Misc.VirtualSize;
    new_section->SizeOfRawData    = trimmed;
    new_section->Misc.VirtualSize = trimmed;
    if (original > trimmed)
        opt_hdr()->SizeOfImage -= (original - trimmed);
    std::ofstream ofs(out_path, std::ios::binary | std::ios::trunc);
    if (!ofs)
        throw std::runtime_error("PeFile::save: cannot open output: " + out_path);
    if (!ofs.write(reinterpret_cast<char*>(buf_.data()), opt_hdr()->SizeOfImage))
        throw std::runtime_error("PeFile::save: write failed");
    ofs.close();
}
