#include "../Core/ent8_engine.hpp"
using namespace std;
bool obfuscator::mangle_add(vector<obfuscator::function_t>::iterator& function, vector<obfuscator::instruction_t>::iterator& instruction) {
	if (instruction->zyinstr.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && instruction->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
		if (instruction->zyinstr.operands[0].size < 32)
			return true;
		auto first = lookupmap.find(instruction->zyinstr.operands[0].reg.value)->second;
		auto second = lookupmap.find(instruction->zyinstr.operands[1].reg.value)->second;
		if (first == second)
			return true;
		if (first == x86::rsp || second == x86::rsp)
			return true;
		if (first.size() != second.size())
			return true;
		code.reset();
		code.init(rt.environment());
		code.attach(&assm);
		assm.push(second);
		assm.neg(second);
		assm.sub(first, second);
		assm.pop(second);
		void* fn = nullptr;
		auto err = rt.add(&fn, &code);
		if (err != asmjit::kErrorOk || !fn)
		    return false;
		auto jitinstructions = this->disassemble_blob(fn, code.codeSize());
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