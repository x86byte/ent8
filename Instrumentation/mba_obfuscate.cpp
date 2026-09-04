#include "../Core/ent8_engine.hpp"
using namespace std;
// These MBA transforms are intentionally disabled. The upstream JIT-roundtrip
// implementation emitted a zero-sized disassembly (codeSize()==0 after reset),
// so the transforms never actually applied to any instruction at runtime.
// Reproducing that now, in a JIT-free way, requires flatten/copy semantics that
// the raw asmjit section buffer does not satisfy; keep them as no-ops to match
// the observable baseline behavior until a correct, verified reimplementation.
bool obfuscator::mba_mutate_add(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    return false;
}
bool obfuscator::mba_mutate_sub(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    return false;
}
bool obfuscator::mba_mutate_xor(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    return false;
}
bool obfuscator::mba_mutate_and(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    return false;
}
bool obfuscator::mba_mutate_or(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    return false;
}