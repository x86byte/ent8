#pragma once
#include "../Materialization/ent8_types.hpp"
#include "../Materialization/semantic_types.hpp"
#include "win_defs.hpp"
#include <memory>
#include <string_view>
#include <span>
#include <optional>
namespace ent8 {
struct SectionInfo {
    char     name[9]   = {};
    RVA      rva       = 0;
    uint32_t virt_size = 0;
    Off      raw_off   = 0;
    uint32_t raw_size  = 0;
    uint32_t chars     = 0;
    bool contains_rva(RVA r) const { return r >= rva && r < rva + virt_size; }
    bool is_code()   const { return (chars & IMAGE_SCN_CNT_CODE)            != 0; }
    bool is_exec()   const { return (chars & IMAGE_SCN_MEM_EXECUTE)         != 0; }
    bool is_read()   const { return (chars & IMAGE_SCN_MEM_READ)            != 0; }
    bool is_write()  const { return (chars & IMAGE_SCN_MEM_WRITE)           != 0; }
    bool is_data()   const { return (chars & IMAGE_SCN_CNT_INITIALIZED_DATA)!= 0; }
};
struct ExportEntry {
    std::string name;
    uint16_t    ordinal = 0;
    RVA         rva     = 0;
    bool        is_forwarded = false;
    std::string forwarder_string;
};
struct ImportEntry {
    std::string module_name;
    std::string func_name;
    uint16_t    ordinal = 0;
    RVA         iat_rva = 0;
};
struct PdataEntry {
    RVA begin_rva  = 0;
    RVA end_rva    = 0;
    RVA unwind_rva = 0;
    uint32_t size() const { return end_rva - begin_rva; }
};
struct UnwindInfo {
    uint8_t version_flags    = 0;
    uint8_t prolog_size      = 0;
    uint8_t unwind_count     = 0;
    uint8_t frame_reg        = 0;
    bool    has_chained_info = false;
};
struct RelocEntry {
    RVA      rva  = 0;
    uint16_t type = 0;
};
class PeImage {
public:
    static std::unique_ptr<PeImage> from_file(const std::string& path);
    static std::unique_ptr<PeImage> from_memory(const void* data, size_t size);
    ~PeImage();
    PeImage(const PeImage&)            = delete;
    PeImage& operator=(const PeImage&) = delete;
    bool     is_pe32plus()   const { return is_pe32plus_;   }
    bool     is_dll()        const { return is_dll_;        }
    VA       image_base()    const { return image_base_;    }
    RVA      entry_point()   const { return entry_point_;   }
    uint32_t size_of_image() const { return size_of_image_; }
    const std::vector<SectionInfo>& sections() const { return sections_; }
    const SectionInfo* section_by_name(std::string_view name) const;
    const SectionInfo* section_containing_rva(RVA r)          const;
    Off  rva_to_offset(RVA r)  const;
    RVA  offset_to_rva(Off o)  const;
    VA   rva_to_va(RVA r)      const { return image_base_ + r; }
    RVA  va_to_rva(VA v)       const { return static_cast<RVA>(v - image_base_); }
    std::span<const uint8_t> bytes_at_rva(RVA r,    size_t hint = 0) const;
    std::span<const uint8_t> bytes_at_offset(Off o, size_t hint = 0) const;
    template<typename T>
    const T* read_at_rva(RVA r) const {
        auto sp = bytes_at_rva(r, sizeof(T));
        if (sp.size() < sizeof(T)) return nullptr;
        return reinterpret_cast<const T*>(sp.data());
    }
    const std::vector<ExportEntry>&  exports()  const { return exports_;  }
    const std::vector<ImportEntry>&  imports()  const { return imports_;  }
    const std::vector<PdataEntry>&   pdata()    const { return pdata_;    }
    const std::vector<RelocEntry>&   relocs()   const { return relocs_;   }
    std::vector<RVA> discover_functions(bool include_heuristic = true) const;
    std::optional<UnwindInfo> parse_unwind_info(const PdataEntry& e) const;
    void dump_headers()  const;
    void dump_sections() const;
    void dump_exports()  const;
    void dump_imports()  const;
    void dump_pdata()    const;
    const uint8_t* raw_data() const { return raw_data_; }
    size_t         raw_size() const { return raw_size_; }
private:
    PeImage() = default;
    void parse();
    void parse_sections();
    void parse_exports();
    void parse_imports();
    void parse_pdata();
    void parse_relocs();
    HANDLE file_handle_  = INVALID_HANDLE_VALUE;
    HANDLE map_handle_   = nullptr;
    void*  map_view_     = nullptr;
    size_t map_size_     = 0;
    bool   owns_view_    = false;
    const uint8_t* raw_data_ = nullptr;
    size_t         raw_size_ = 0;
    bool     is_pe32plus_   = false;
    bool     is_dll_        = false;
    VA       image_base_    = 0;
    RVA      entry_point_   = 0;
    uint32_t size_of_image_ = 0;
    const IMAGE_NT_HEADERS64* nt64_ = nullptr;
    std::vector<SectionInfo> sections_;
    std::vector<ExportEntry> exports_;
    std::vector<ImportEntry> imports_;
    std::vector<PdataEntry>  pdata_;
    std::vector<RelocEntry>  relocs_;
};
}
