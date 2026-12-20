#include "../Core/ent8_engine.hpp"
#include <random>

using namespace asmjit;
using namespace std;

bool obfuscator::mangle_lea(vector<obfuscator::function_t>::iterator& function,
                            vector<obfuscator::instruction_t>::iterator& instruction) {
    if (!instruction->has_relative || instruction->isjmpcall || instruction->relative.size != 32) return false;
    if (instruction->zyinstr.operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    auto x86_reg = resolve_reg(instruction->zyinstr.operands[0].reg.value);
    if (!x86_reg.isValid() || !x86_reg.isGpq() || x86_reg.id() == x86::rsp.id()) return false;

    uint32_t rand_add_val = 0x10000u + (ent8_rand32() % (0x0FFFFFFFu - 0x10000u + 1u));

    auto& ch = acquire_code_holder();
    x86::Assembler a(&ch);
    a.lea(x86_reg, x86::ptr(x86_reg, -static_cast<int32_t>(rand_add_val)));
    const uint8_t* sb = ch.textSection()->buffer().data();
    size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0) return false;
    auto jitinstructions = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jitinstructions.empty()) return false;

    int bid = instruction->block_id;
    instruction->location_of_data += rand_add_val;
    for (auto& jit : jitinstructions)
        jit.block_id = bid;
    size_t cnt = jitinstructions.size();
    instruction = function->instructions.insert(instruction + 1, make_move_iterator(jitinstructions.begin()),
                                                make_move_iterator(jitinstructions.end()));
    instruction += (ptrdiff_t)cnt - 1;
    return true;
}
