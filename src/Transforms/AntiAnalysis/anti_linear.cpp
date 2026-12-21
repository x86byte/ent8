#include "ent8/Core/ent8_engine.hpp"

using namespace std;

bool obfuscator::obfuscate_ff(vector<obfuscator::function_t>::iterator& function,
                              vector<obfuscator::instruction_t>::iterator& instruction) {
    instruction_t conditional_jmp{};
    conditional_jmp.load(function->func_id, {0xEB});
    conditional_jmp.isjmpcall = false;
    conditional_jmp.has_relative = false;
    instruction = function->instructions.insert(instruction, conditional_jmp);
    instruction++;
    return true;
}

bool obfuscator::add_junk(vector<obfuscator::function_t>::iterator& function,
                          vector<obfuscator::instruction_t>::iterator& instruction) {
    return true;
}
