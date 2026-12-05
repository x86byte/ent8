#include "../Core/ent8_engine.hpp"
using namespace std;

static bool flags_may_be_read_after(
    const vector<obfuscator::instruction_t>& instrs,
    vector<obfuscator::instruction_t>::const_iterator it)
{
    ++it;
    for (int steps = 0; it != instrs.end() && steps < 6; ++it, ++steps) {
        auto m = it->zyinstr.info.mnemonic;
        if (m == ZYDIS_MNEMONIC_NOP || m == ZYDIS_MNEMONIC_MOV ||
            m == ZYDIS_MNEMONIC_LEA || m == ZYDIS_MNEMONIC_PUSH ||
            m == ZYDIS_MNEMONIC_POP)
            continue;
        if ((m >= ZYDIS_MNEMONIC_JB && m <= ZYDIS_MNEMONIC_JZ) ||
            (m >= ZYDIS_MNEMONIC_CMOVB && m <= ZYDIS_MNEMONIC_CMOVZ) ||
            (m >= ZYDIS_MNEMONIC_SETB && m <= ZYDIS_MNEMONIC_SETZ) ||
            m == ZYDIS_MNEMONIC_ADC || m == ZYDIS_MNEMONIC_SBB ||
            m == ZYDIS_MNEMONIC_PUSHFQ || m == ZYDIS_MNEMONIC_LAHF)
            return true;
        return false;
    }
    return false;
}

bool obfuscator::mangle_add(vector<obfuscator::function_t>::iterator& function, vector<obfuscator::instruction_t>::iterator& instruction) {
	if (instruction->zyinstr.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && instruction->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
		if (instruction->zyinstr.operands[0].size != 64 || instruction->zyinstr.operands[1].size != 64)
			return true;
		if (flags_may_be_read_after(function->instructions, instruction))
			return true;
		auto first = resolve_reg(instruction->zyinstr.operands[0].reg.value);
		auto second = resolve_reg(instruction->zyinstr.operands[1].reg.value);
		if (!first.isValid() || !second.isValid() || !first.isGpq() || !second.isGpq())
			return true;
		if (first == second)
			return true;
		if (first == x86::rsp || second == x86::rsp)
			return true;
		asmjit::CodeHolder ch; ch.init(rt.environment());
		x86::Assembler a(&ch);
		a.push(second.r64());
		a.neg(second.r64());
		a.sub(first.r64(), second.r64());
		a.pop(second.r64());
		const uint8_t* sb = ch.textSection()->buffer().data();
		size_t ssz = ch.textSection()->buffer().size();
		if (ssz == 0)
			return false;
		auto jitinstructions = this->disassemble_blob(sb, (uint32_t)ssz);
		if (jitinstructions.empty())
			return true;
		int orig_id = instruction->inst_id;
		instruction = function->instructions.erase(instruction);
		if (instruction != function->instructions.begin()) {
			instruction -= 1;
			jitinstructions.at(0).inst_id = orig_id;
			for (auto jit : jitinstructions) {
				instruction = function->instructions.insert(instruction + 1, jit);
			}
		} else {
			jitinstructions.at(0).inst_id = orig_id;
			for (int k = (int)jitinstructions.size() - 1; k >= 0; --k) {
				instruction = function->instructions.insert(instruction, jitinstructions[k]);
			}
			instruction += (int)jitinstructions.size() - 1;
		}
		return true;
	}
	return true;
}