#pragma once
#include "ent8/BinaryFormat/pe_parser.hpp"
#include <cstdint>
#include <string>
#include <vector>

using namespace std;

class PdbReader {
  public:
    struct FuncInfo {
        uint32_t offset = 0;
        uint32_t code_size = 0;
        string name;
    };

    explicit PdbReader(PeFile* pe);
    vector<FuncInfo> enumerate_functions();

  private:
    PeFile* pe_;
};
