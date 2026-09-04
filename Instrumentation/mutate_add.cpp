#include "../Core/ent8_engine.hpp"
using namespace std;
bool obfuscator::mangle_add(vector<obfuscator::function_t>::iterator& function, vector<obfuscator::instruction_t>::iterator& instruction) {
	if (instruction->zyinstr.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && instruction->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
		if (instruction->zyinstr.operands[0].size < 32)
			return true;
		auto first = resolve_reg(instruction->zyinstr.operands[0].reg.value);
		auto second = resolve_reg(instruction->zyinstr.operands[1].reg.value);
		if (first == second)
			return true;
		if (first == x86::rsp || second == x86::rsp)
			return true;
		if (first.size() != second.size())
			return true;
		asmjit::CodeHolder ch; ch.init(rt.environment());
		x86::Assembler a(&ch);
		a.push(second);
		a.neg(second);
		a.sub(first, second);
		a.pop(second);
		const uint8_t* sb = ch.textSection()->buffer().data();
		size_t ssz = ch.textSection()->buffer().size();
		if (ssz == 0)
			return false;
		auto jitinstructions = this->disassemble_blob(sb, (uint32_t)ssz);
		int orig_id = instruction->inst_id;
		instruction = function->instructions.erase(instruction);
		instruction -= 1;
		jitinstructions.at(0).inst_id = orig_id;
		for (auto jit : jitinstructions) {
			instruction = function->instructions.insert(instruction + 1, jit);
		}
		return true;
	}
	return true;
}