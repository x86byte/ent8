#include "../Core/ent8_engine.hpp"
using namespace std;
bool obfuscator::mangle_mov(vector<obfuscator::function_t>::iterator& function, vector<obfuscator::instruction_t>::iterator& instruction) {
	if (instruction->zyinstr.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER && instruction->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
		auto x86_reg = resolve_reg(instruction->zyinstr.operands[0].reg.value);
		if (x86_reg.isValid()) {
			int bit_of_value = instruction->zyinstr.info.raw.imm->size;
			auto usingregister = x86_reg;
			if (bit_of_value == 8 && !usingregister.isGpb())
				return false;
			if (bit_of_value == 16 && !usingregister.isGpw())
				return false;
			if (bit_of_value == 32 && !usingregister.isGpd())
				return false;
			if (bit_of_value == 64 && !usingregister.isGpq())
				return false;

			/* ---- novel affine pairing: enc = (imm + c) ^ m   /   decode: xor m; sub c ----
			   (no rotate, no ~not-inversion, ops in opposite order vs the legacy rotr scheme) */
			const size_t imm_off = instruction->zyinstr.info.raw.imm->offset;
			uint8_t*     imm_ptr = &instruction->raw_bytes.data()[imm_off];
			asmjit::CodeHolder ch; ch.init(rt.environment());
			asmjit::x86::Assembler a(&ch);

			switch (bit_of_value) {
			case 8: {
				uint8_t c = (uint8_t)(rand() % 255 + 1);
				uint8_t m = (uint8_t)(rand() % 255 + 1);
				uint8_t orig = *imm_ptr;
				*reinterpret_cast<uint8_t*>(imm_ptr) = static_cast<uint8_t>((uint8_t)(orig + c) ^ m);
				a.pushfq();
				a.xor_(usingregister, m);
				a.sub(usingregister, c);
				a.popfq();
				break;
			}
			case 16: {
				uint16_t c = (uint16_t)(rand() & 0xFFFF);
				uint16_t m = (uint16_t)(rand() & 0xFFFF);
				if (!m) m = 0x4B1D;
				uint16_t orig = *reinterpret_cast<uint16_t*>(imm_ptr);
				*reinterpret_cast<uint16_t*>(imm_ptr) = static_cast<uint16_t>((uint16_t)(orig + c) ^ m);
				a.pushfq();
				a.xor_(usingregister, m);
				a.sub(usingregister, c);
				a.popfq();
				break;
			}
			case 32: {
				uint32_t c = (uint32_t)rand();
				uint32_t m = ((uint32_t)rand() << 16) ^ (uint32_t)rand();
				if (!m) m = 0x9E3779B9u;
				if (!c) c = 0x85EBCA6Bu;
				uint32_t orig = *reinterpret_cast<uint32_t*>(imm_ptr);
				*reinterpret_cast<uint32_t*>(imm_ptr) = (uint32_t)((orig + c) ^ m);
				a.pushfq();
				a.xor_(usingregister, m);
				a.sub(usingregister, c);
				a.popfq();
				break;
			}
			case 64: {
				int32_t c32 = (int32_t)((uint32_t)rand() + 1);
				int32_t m32 = (int32_t)(((uint32_t)rand() << 16) ^ (uint32_t)rand());
				if (!m32) m32 = 0x9E3779B9;
				if (!c32) c32 = 0x85EBCA6B;
				int64_t c = c32, m = m32;   // sign-extended like `sub/xor r64, imm32`
				uint64_t orig = *reinterpret_cast<uint64_t*>(imm_ptr);
				*reinterpret_cast<uint64_t*>(imm_ptr) = (uint64_t)((orig + (uint64_t)(int64_t)c) ^ (uint64_t)(int64_t)m);
				a.pushfq();
				a.xor_(usingregister, m);
				a.sub(usingregister, c);
				a.popfq();
				break;
			}
			}

			/* Emit the decode stub into a local asmjit buffer (no JIT), then decode
			   it into instruction records via Zydis for splicing. */
			const uint8_t* sb  = ch.textSection()->buffer().data();
			const size_t   ssz = ch.textSection()->buffer().size();
			if (ssz == 0)
				return false;
			auto encode_stub = this->disassemble_blob(sb, (uint32_t)ssz);
			if (encode_stub.empty())
				return false;
			instruction = function->instructions.insert(instruction + 1, encode_stub.begin(), encode_stub.end());
			instruction = instruction + encode_stub.size() - 1;
			return true;
		}
	}
	return false;
}
