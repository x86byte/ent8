#include "../Core/obfuscation_profile.hpp"
#include <random>
namespace ent8 {
static void emit_mba_zero(asmjit::x86::Assembler& a, std::mt19937& rng) {
    using namespace asmjit;
    switch (rng() % 3) {
    case 0: {
        uint32_t k1 = (rng() | 1);
        uint32_t k2 = rng();
        uint32_t k3 = rng();
        uint32_t sum = (k1 ^ k2) + k3;
        a.mov(x86::eax, k1);
        a.xor_(x86::eax, k2);
        a.add(x86::eax, k3);
        a.sub(x86::eax, sum);
        break;
    }
    case 1: {
        uint32_t k1 = (rng() | 1);
        uint32_t k2 = rng();
        uint32_t k3 = rng();
        uint32_t k4 = (rng() & 0x7FFFFFFFu) | 1u;
        uint64_t prod = static_cast<uint64_t>((k1 ^ k2) + k3) * static_cast<uint64_t>(k4);
        uint32_t k5 = static_cast<uint32_t>(prod & 0xFFFFFFFFu);
        a.mov(x86::eax, k1);
        a.xor_(x86::eax, k2);
        a.add(x86::eax, k3);
        a.mov(x86::ebx, k4);
        a.imul(x86::eax, x86::ebx);
        a.sub(x86::eax, k5);
        break;
    }
    case 2: {
        uint32_t k1 = (rng() | 1);
        uint32_t k2 = rng();
        uint32_t k3 = rng();
        uint32_t k4 = rng();
        uint32_t pa = k1 ^ k2;
        uint32_t pb = (pa + k3) ^ k4;
        uint64_t prod = static_cast<uint64_t>(pa) * static_cast<uint64_t>(pb);
        uint32_t k5 = static_cast<uint32_t>(prod & 0xFFFFFFFFu);
        a.mov(x86::eax, k1);
        a.xor_(x86::eax, k2);
        a.mov(x86::ecx, x86::eax);
        a.add(x86::ecx, k3);
        a.xor_(x86::ecx, k4);
        a.mov(x86::ebx, x86::ecx);
        a.imul(x86::eax, x86::ebx);
        a.sub(x86::eax, k5);
        break;
    }
    }
}
bool Ent8Obfuscator::pass_mba_block(ObfFunc* f, std::vector<ObfInstr>::iterator& it) {
    auto& orig = *it;
    if (orig.is_jmpcall) return false;
    if (orig.bytes.empty()) return false;
    std::random_device rd;
    std::mt19937 rng(rd());
    code_.reset();
    code_.init(rt_.environment());
    code_.attach(&asm_);
    asm_.push(x86::rax);
    asm_.pushfq();
    emit_mba_zero(asm_, rng);
    asm_.test(x86::eax, x86::eax);
    void* fn = nullptr;
    rt_.add(&fn, &code_);
    auto jit = from_jit(reinterpret_cast<uint8_t*>(fn),
                        static_cast<uint32_t>(code_.codeSize()));
    code_.reset();
    code_.init(rt_.environment());
    code_.attach(&asm_);
    std::vector<ObfInstr> block;
    block.insert(block.end(), jit.begin(), jit.end());
    ObfInstr jnz;
    jnz.load(f->id, {0x75, 0x00});
    jnz.is_jmpcall = false;
    jnz.has_rel = false;
    block.push_back(jnz);
    ObfInstr popf;
    popf.load(f->id, {0x9D});
    block.push_back(popf);
    ObfInstr pop_rax;
    pop_rax.load(f->id, {0x58});
    block.push_back(pop_rax);
    it = f->instrs.insert(it, block.begin(), block.end());
    it += static_cast<ptrdiff_t>(block.size());
    return true;
}
bool Ent8Obfuscator::pass_opaque(ObfFunc* f, std::vector<ObfInstr>::iterator& it) {
    auto& orig = *it;
    if (orig.is_jmpcall) return false;
    if (orig.bytes.empty()) return false;
    std::vector<ObfInstr> block;
    ObfInstr push_rax;
    push_rax.load(f->id, {0x50});
    block.push_back(push_rax);
    ObfInstr pushf;
    pushf.load(f->id, {0x9C});
    block.push_back(pushf);
    ObfInstr xor_eax;
    xor_eax.load(f->id, {0x31, 0xC0});
    block.push_back(xor_eax);
    ObfInstr test_eax;
    test_eax.load(f->id, {0x85, 0xC0});
    block.push_back(test_eax);
    ObfInstr jnz;
    jnz.load(f->id, {0x75, 0x00});
    jnz.is_jmpcall = false;
    jnz.has_rel = false;
    block.push_back(jnz);
    ObfInstr popf;
    popf.load(f->id, {0x9D});
    block.push_back(popf);
    ObfInstr pop_rax;
    pop_rax.load(f->id, {0x58});
    block.push_back(pop_rax);
    it = f->instrs.insert(it, block.begin(), block.end());
    it += static_cast<ptrdiff_t>(block.size());
    return true;
}
}
