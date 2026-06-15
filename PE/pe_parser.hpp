#pragma once
#include <string>
#include <vector>
#include <utility>
#include <cstdint>
#include <Windows.h>
enum class PeType { EXE, DLL, SYS, UNKNOWN };
enum class PeArch { X64, X86, UNKNOWN };
class PeFile {
public:
    explicit PeFile(const std::string& path);
    std::vector<uint8_t>* buffer();
    std::vector<uint8_t>* raw_buffer();
    PIMAGE_DOS_HEADER        dos();
    PIMAGE_NT_HEADERS64      nt();
    PIMAGE_FILE_HEADER       file_hdr();
    PIMAGE_OPTIONAL_HEADER64 opt_hdr();
    PeType      type() const;
    PeArch      arch() const;
    std::string path() const;
    PIMAGE_SECTION_HEADER section(const std::string& name);
    PIMAGE_SECTION_HEADER section_at_rva(uint32_t rva);
    int                   section_count();
    uint32_t find_export(const std::string& name);
    std::vector<std::pair<std::string, uint32_t>> exports();
    uint32_t entry_rva();
    void     set_entry_rva(uint32_t rva);
    PIMAGE_SECTION_HEADER append_section(
            const std::string& name, uint32_t size, uint32_t chars);
    PIMAGE_SECTION_HEADER compact_section(
            const std::string& name, uint32_t size, uint32_t chars);
    PIMAGE_SECTION_HEADER adjacent_section(
            const std::string& name, uint32_t size, uint32_t chars,
            PIMAGE_SECTION_HEADER sibling);
    static uint32_t align_up(uint32_t val, uint32_t align);
    void save(const std::string& out_path,
              PIMAGE_SECTION_HEADER new_section,
              uint32_t actual_used);
private:
    std::string          path_;
    std::vector<uint8_t> buf_;
    std::vector<uint8_t> raw_;
    PeType               type_ = PeType::UNKNOWN;
    PeArch               arch_ = PeArch::UNKNOWN;
    void detect_type();
    void detect_arch();
    void grow_buffer(uint32_t new_size);
    PIMAGE_SECTION_HEADER push_section_header(
            const std::string& name,
            uint32_t virt_addr, uint32_t virt_size,
            uint32_t raw_ptr,   uint32_t raw_size,
            uint32_t chars);
};
