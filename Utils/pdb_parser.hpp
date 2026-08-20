#pragma once
#include "../PE/pe_parser.hpp"
#include <cstdint>
#include <string>
#include <vector>

class PdbReader {
public:
    struct FuncInfo {
        uint32_t offset      = 0;
        uint32_t code_size   = 0;
        std::string name;
    };

    explicit PdbReader(PeFile* pe);
    std::vector<FuncInfo> enumerate_functions();

private:
    PeFile* pe_;
};
