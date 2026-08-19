#pragma once
#include "../PE/pe_parser.hpp"
#include <string>
#include <vector>
class pdbparser {
private:
    PeFile* pe_;
public:
    struct sym_func {
        int id;
        uint32_t    offset;
        std::string name;
        uint32_t    size;
        bool obfuscate      = true;
        bool ctfflattening  = true;
        bool movobf         = true;
        bool mutateobf      = true;
        bool leaobf         = true;
        bool antidisassembly= true;
    };
    pdbparser(PeFile* pe);
    std::vector<sym_func> parse_functions();
};
