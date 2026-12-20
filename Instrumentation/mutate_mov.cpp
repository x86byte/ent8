#include "../Core/ent8_engine.hpp"

using namespace std;

bool obfuscator::mangle_mov(vector<obfuscator::function_t>::iterator& function,
                            vector<obfuscator::instruction_t>::iterator& instruction) {
    if (instruction->zyinstr.operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        instruction->zyinstr.operands[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        auto x86_reg = resolve_reg(instruction->zyinstr.operands[0].reg.value);
        if (x86_reg.isValid() && x86_reg.id() != x86::rsp.id()) {
            int bit_of_value = instruction->zyinstr.info.raw.imm->size;
            auto usingregister = x86_reg;
            if (bit_of_value == 8 && !usingregister.isGpb()) return false;
            if (bit_of_value == 16 && !usingregister.isGpw()) return false;
            if (bit_of_value == 32 && !usingregister.isGpd()) return false;
            if (bit_of_value == 64 && !usingregister.isGpq()) return false;

            /* ---- novel affine pairing: enc = (imm + c) ^ m   /   decode: xor m; sub c ----
               (no rotate, no ~not-inversion, ops in opposite order vs the legacy rotr scheme) */
            const size_t imm_off = instruction->zyinstr.info.raw.imm->offset;
            uint8_t* imm_ptr = &instruction->raw_bytes.data()[imm_off];
            auto& ch = acquire_code_holder();
            asmjit::x86::Assembler a(&ch);

            switch (bit_of_value) {
            case 8: {
                uint8_t c = (uint8_t)(ent8_rand32() % 255u + 1u);
                uint8_t m = (uint8_t)(ent8_rand32() % 255u + 1u);
                uint8_t orig = *imm_ptr;
                *reinterpret_cast<uint8_t*>(imm_ptr) = static_cast<uint8_t>((uint8_t)(orig + c) ^ m);
                a.pushfq();
                a.xor_(usingregister, m);
                a.sub(usingregister, c);
                a.popfq();
                break;
            }
            case 16: {
                uint16_t c = (uint16_t)(ent8_rand32() & 0xFFFFu);
                uint16_t m = (uint16_t)(ent8_rand32() & 0xFFFFu);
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
                uint32_t orig = *reinterpret_cast<uint32_t*>(imm_ptr);
                uint32_t variant = ent8_rand32() % 3u;
                if (variant == 0u) {
                    // Variant 0: Affine XOR-Add: enc = (orig + c) ^ m -> xor m; sub c
                    uint32_t c = ent8_rand32();
                    uint32_t m = ent8_rand32();
                    if (!m) m = 0x9E3779B9u;
                    if (!c) c = 0x85EBCA6Bu;
                    *reinterpret_cast<uint32_t*>(imm_ptr) = (uint32_t)((orig + c) ^ m);
                    a.pushfq();
                    a.xor_(usingregister, m);
                    a.sub(usingregister, c);
                    a.popfq();
                } else if (variant == 1u) {
                    // Variant 1: Modular-inverse multiplicative affine bijection mod 2^32:
                    // enc = orig * a + b (a odd); decode: sub b; imul a_inv
                    uint32_t a_mul = ent8_rand32() | 1u;
                    if (a_mul == 1u) a_mul = 0x9E3779B1u;
                    uint32_t a_inv = 1u;
                    for (int k = 0; k < 5; ++k)
                        a_inv *= 2u - a_mul * a_inv;
                    uint32_t b_add = ent8_rand32() | 1u;
                    *reinterpret_cast<uint32_t*>(imm_ptr) = (uint32_t)(orig * a_mul + b_add);
                    a.pushfq();
                    a.sub(usingregister, b_add);
                    a.imul(usingregister.r32(), usingregister.r32(), (int32_t)a_inv);
                    a.popfq();
                } else {
                    // Variant 2: Rotate-XOR-Add bijection:
                    // enc = rotr32(orig ^ m, s) + c; decode: sub c; rol s; xor m
                    uint32_t m = ent8_rand32() | 1u;
                    uint32_t c = ent8_rand32() | 1u;
                    uint8_t s = (uint8_t)((ent8_rand32() % 31u) + 1u);
                    uint32_t x = orig ^ m;
                    uint32_t r = (x >> s) | (x << (32u - s));
                    *reinterpret_cast<uint32_t*>(imm_ptr) = (uint32_t)(r + c);
                    a.pushfq();
                    a.sub(usingregister, c);
                    a.rol(usingregister.r32(), s);
                    a.xor_(usingregister, m);
                    a.popfq();
                }
                break;
            }
            case 64: {
                int32_t c32 = (int32_t)(ent8_rand32() | 1u);
                int32_t m32 = (int32_t)ent8_rand32();
                if (!m32) m32 = 0x9E3779B9;
                if (!c32) c32 = 0x85EBCA6B;
                int64_t c = c32, m = m32; // sign-extended like `sub/xor r64, imm32`
                uint64_t orig = *reinterpret_cast<uint64_t*>(imm_ptr);
                *reinterpret_cast<uint64_t*>(imm_ptr) =
                    (uint64_t)((orig + (uint64_t)(int64_t)c) ^ (uint64_t)(int64_t)m);
                a.pushfq();
                a.xor_(usingregister, m);
                a.sub(usingregister, c);
                a.popfq();
                break;
            }
            }

            /* Emit the decode stub into pooled asmjit buffer, then decode
               it into instruction records via Zydis for splicing. */
            const uint8_t* sb = ch.textSection()->buffer().data();
            const size_t ssz = ch.textSection()->buffer().size();
            if (ssz == 0) return false;
            auto encode_stub = this->disassemble_blob(sb, (uint32_t)ssz);
            if (encode_stub.empty()) return false;
            int bid = instruction->block_id;
            for (auto& ji : encode_stub)
                ji.block_id = bid;
            size_t esz = encode_stub.size();
            instruction = function->instructions.insert(instruction + 1, make_move_iterator(encode_stub.begin()),
                                                        make_move_iterator(encode_stub.end()));
            instruction = instruction + (ptrdiff_t)esz - 1;
            return true;
        }
    }
    return false;
}
