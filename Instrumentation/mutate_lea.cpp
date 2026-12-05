#include "../Core/ent8_engine.hpp"
#include <random>
using namespace asmjit;
using namespace std;
bool obfuscator::mangle_lea(vector<obfuscator::function_t>::iterator& function, vector<obfuscator::instruction_t>::iterator& instruction) {
	auto x86_reg = resolve_reg(instruction->zyinstr.operands[0].reg.value);
	if (x86_reg.isValid()) {
		switch (instruction->relative.size) {
		case 32:
			random_device rd;
			default_random_engine generator(rd());
			// Keep displacement offset bounded so RIP-relative reloc cannot overflow int32_t
			uniform_int_distribution<uint32_t> distribution(0x10000u, 0x0FFFFFFFu);
			auto rand_add_val = distribution(generator);
			instruction->location_of_data += rand_add_val;
			asmjit::CodeHolder ch; ch.init(rt.environment());
			x86::Assembler a(&ch);
			a.lea(x86_reg, x86::ptr(x86_reg, -static_cast<int32_t>(rand_add_val)));
			const uint8_t* sb = ch.textSection()->buffer().data();
			size_t ssz = ch.textSection()->buffer().size();
			if (ssz == 0) return false;
			auto jitinstructions = this->disassemble_blob(sb, (uint32_t)ssz);
			for (auto jit : jitinstructions) {
				instruction = function->instructions.insert(instruction + 1, jit);
			}
			break;
		}
	}
	return true;
}
