#include "../Core/ent8_engine.hpp"
#include <random>
bool obfuscator::mangle_mov(std::vector<obfuscator::function_t>::iterator& function, std::vector<obfuscator::instruction_t>::iterator& instruction) {
	if (instruction->zyinstr.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && instruction->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
		auto x86_register_map = lookupmap.find(instruction->zyinstr.operands[0].reg.value);
		if (x86_register_map != lookupmap.end()) {
			int bit_of_value = instruction->zyinstr.info.raw.imm->size;
			auto usingregister = x86_register_map->second;
			if (bit_of_value == 8 && !usingregister.isGpb())
				return false;
			if (bit_of_value == 16 && !usingregister.isGpw())
				return false;
			if (bit_of_value == 32 && !usingregister.isGpd())
				return false;
			if (bit_of_value == 64 && !usingregister.isGpq())
				return false;
			std::random_device rd;
			std::default_random_engine generator(rd());
			uint32_t xor_val, add_val, rot_val;
			switch (bit_of_value) {
			case 8: {
				xor_val = rand() % 255 + 1;
				add_val = rand() % 255 + 1;
				rot_val = rand() % 255 + 1;
				*(uint8_t*)(&instruction->raw_bytes.data()[instruction->zyinstr.info.raw.imm->offset]) = static_cast<uint8_t>(_rotl8(*(uint8_t*)(&instruction->raw_bytes.data()[instruction->zyinstr.info.raw.imm->offset]) ^ static_cast<uint8_t>(xor_val), rot_val & 0x1F) + static_cast<uint8_t>(add_val));
				break;
			}
			case 16: {
				std::uniform_int_distribution<uint16_t>distribution(INT16_MAX / 2, INT16_MAX);
				xor_val = distribution(generator);
				add_val = distribution(generator);
				rot_val = distribution(generator);
				*(uint16_t*)(&instruction->raw_bytes.data()[instruction->zyinstr.info.raw.imm->offset]) = static_cast<uint16_t>(_rotl16(*(uint16_t*)(&instruction->raw_bytes.data()[instruction->zyinstr.info.raw.imm->offset]) ^ static_cast<uint16_t>(xor_val), rot_val & 0x1F) + static_cast<uint16_t>(add_val));
				break;
			}
			case 32: {
				std::uniform_int_distribution<uint32_t>distribution(UINT32_MAX / 2, UINT32_MAX);
				xor_val = distribution(generator);
				add_val = distribution(generator);
				rot_val = distribution(generator);
				*(uint32_t*)(&instruction->raw_bytes.data()[instruction->zyinstr.info.raw.imm->offset]) = _rotl(*(uint32_t*)(&instruction->raw_bytes.data()[instruction->zyinstr.info.raw.imm->offset]) ^ xor_val, rot_val & 0x1F) + add_val;
				break;
			}
			case 64: {
				std::uniform_int_distribution<uint32_t>distribution(INT32_MAX / 2, INT32_MAX);
				xor_val = distribution(generator);
				add_val = distribution(generator);
				rot_val = distribution(generator);
				*(uint64_t*)(&instruction->raw_bytes.data()[instruction->zyinstr.info.raw.imm->offset]) = _rotl64(*(uint64_t*)(&instruction->raw_bytes.data()[instruction->zyinstr.info.raw.imm->offset]) ^ static_cast<uint64_t>(xor_val), rot_val & 0x3F) + static_cast<uint64_t>(add_val);
				break;
			}
			}
			assm.pushfq();
			assm.sub(usingregister, add_val);
			assm.ror(usingregister, rot_val);
			assm.xor_(usingregister, xor_val);
			assm.popfq();
			void* fn = nullptr;
			auto err = rt.add(&fn, &code);
			auto jitinstructions = this->disassemble_blob(fn, code.codeSize());
			instruction = function->instructions.insert(instruction + 1, jitinstructions.begin(), jitinstructions.end());
			instruction = instruction + jitinstructions.size() - 1;
			code.reset();
			code.init(rt.environment());
			code.attach(&this->assm);
			return true;
		}
	}
	return false;
}
