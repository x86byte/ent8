#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
#include <random>
using namespace std;

// Custom x64 Register-Based Bytecode Virtual Machine (ent8 VM):
// Translates eligible straight-line 64-bit register ALU/MOV sequences into an
// encrypted bytecode stream executed by an inline position-independent x64 VM
// interpreter over a stack-allocated 16x64-bit virtual register file.
//
// Bytecode format (each byte XOR-encrypted with rolling key):
//   [0x11, dst, src]           VM_MOV_RR
//   [0x12, dst, imm64(8B)]     VM_MOV_RI64
//   [0x21, dst, src]           VM_ADD_RR
//   [0x22, dst, src]           VM_SUB_RR
//   [0x23, dst, src]           VM_XOR_RR
//   [0x24, dst, src]           VM_AND_RR
//   [0x25, dst, src]           VM_OR_RR
//   [0x26, dst, src]           VM_IMUL_RR
//   [0x31, dst, imm32(4B)]     VM_ADD_RI32
//   [0x33, dst, imm32(4B)]     VM_XOR_RI32
//   [0xFF]                     VM_HALT

static int zyreg_to_vm_idx(ZydisRegister r) {
    switch (r) {
        case ZYDIS_REGISTER_RAX: return 0;
        case ZYDIS_REGISTER_RCX: return 1;
        case ZYDIS_REGISTER_RDX: return 2;
        case ZYDIS_REGISTER_RBX: return 3;
        case ZYDIS_REGISTER_RSP: return 4;
        case ZYDIS_REGISTER_RBP: return 5;
        case ZYDIS_REGISTER_RSI: return 6;
        case ZYDIS_REGISTER_RDI: return 7;
        case ZYDIS_REGISTER_R8:  return 8;
        case ZYDIS_REGISTER_R9:  return 9;
        case ZYDIS_REGISTER_R10: return 10;
        case ZYDIS_REGISTER_R11: return 11;
        case ZYDIS_REGISTER_R12: return 12;
        case ZYDIS_REGISTER_R13: return 13;
        case ZYDIS_REGISTER_R14: return 14;
        case ZYDIS_REGISTER_R15: return 15;
        default: return -1;
    }
}

static bool encode_vm_insn(const obfuscator::instruction_t& ins, vector<uint8_t>& bc) {
    if (ins.is_first_instruction || ins.has_relative || ins.isjmpcall)
        return false;
    const auto& zy = ins.zyinstr;
    if (zy.info.operand_count_visible != 2)
        return false;
    const auto& op0 = zy.operands[0];
    const auto& op1 = zy.operands[1];
    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    int dst = zyreg_to_vm_idx(op0.reg.value);
    if (dst < 0 || dst == 4) // never virtualize RSP directly
        return false;

    auto mn = zy.info.mnemonic;
    if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        int src = zyreg_to_vm_idx(op1.reg.value);
        if (src < 0 || src == 4)
            return false;
        uint8_t vop = 0;
        if      (mn == ZYDIS_MNEMONIC_MOV)  vop = 0x11;
        else if (mn == ZYDIS_MNEMONIC_ADD)  vop = 0x21;
        else if (mn == ZYDIS_MNEMONIC_SUB)  vop = 0x22;
        else if (mn == ZYDIS_MNEMONIC_XOR)  vop = 0x23;
        else if (mn == ZYDIS_MNEMONIC_AND)  vop = 0x24;
        else if (mn == ZYDIS_MNEMONIC_OR)   vop = 0x25;
        else if (mn == ZYDIS_MNEMONIC_IMUL) vop = 0x26;
        else return false;
        bc.push_back(vop);
        bc.push_back((uint8_t)dst);
        bc.push_back((uint8_t)src);
        return true;
    }
    if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        int64_t imm = op1.imm.is_signed ? op1.imm.value.s : (int64_t)op1.imm.value.u;
        if (mn == ZYDIS_MNEMONIC_MOV) {
            bc.push_back(0x12);
            bc.push_back((uint8_t)dst);
            uint64_t u = (uint64_t)imm;
            for (int i = 0; i < 8; ++i) bc.push_back((uint8_t)(u >> (i * 8)));
            return true;
        }
        if (imm >= INT32_MIN && imm <= INT32_MAX) {
            uint8_t vop = 0;
            if      (mn == ZYDIS_MNEMONIC_ADD) vop = 0x31;
            else if (mn == ZYDIS_MNEMONIC_XOR) vop = 0x33;
            else return false;
            bc.push_back(vop);
            bc.push_back((uint8_t)dst);
            uint32_t u = (uint32_t)(int32_t)imm;
            for (int i = 0; i < 4; ++i) bc.push_back((uint8_t)(u >> (i * 8)));
            return true;
        }
    }
    return false;
}

bool obfuscator::vm_virtualize_sequence(
    vector<function_t>::iterator& func,
    vector<instruction_t>::iterator& ins)
{
    if (ins->is_first_instruction)
        return false;

    // Collect 2..5 consecutive VM-compatible 64-bit register instructions,
    // ensuring none of the interior instructions (1..count-1) are branch targets.
    vector<uint8_t> plain_bc;
    size_t start_idx = (size_t)(ins - func->instructions.begin());
    size_t count = 0;
    for (size_t k = 0; k < 5 && (start_idx + k) < func->instructions.size(); ++k) {
        if (k > 0) {
            int tid = func->instructions[start_idx + k].inst_id;
            bool is_target = false;
            for (const auto& other : func->instructions) {
                if (other.has_relative && other.relative.target_inst_id == tid) {
                    is_target = true;
                    break;
                }
            }
            if (is_target) break;
        }
        if (!encode_vm_insn(func->instructions[start_idx + k], plain_bc))
            break;
        ++count;
    }
    if (count < 2)
        return false;
    plain_bc.push_back(0xFF); // VM_HALT

    // Encrypt bytecode with a per-instance rolling XOR key.
    mt19937 rng(random_device{}());
    uint8_t key0 = (uint8_t)((rng() & 0xFFu) | 1u);
    uint8_t key = key0;
    vector<uint8_t> enc_bc(plain_bc.size());
    for (size_t i = 0; i < plain_bc.size(); ++i) {
        enc_bc[i] = plain_bc[i] ^ key;
        key = (uint8_t)(((key << 3) | (key >> 5)) ^ 0x5Au);
    }

    // Build inline position-independent x64 VM interpreter via asmjit.
    // Stack frame layout during VM execution:
    //   [rsp + 0x00 .. 0x7F] = vreg[0..15] (16 * 8 = 128 bytes)
    // Scratch host registers used by VM loop (saved in vreg[] on entry,
    // restored on exit):
    //   r12 = bytecode cursor (VIP)
    //   r13d = rolling decrypt key (bl/r13b)
    //   r14 = vreg base (rsp)
    //   rax, rcx, rdx = decoded opcode / dst / src / temp
    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    x86::Assembler a(&ch);

    asmjit::Label bc_label   = a.newLabel();
    asmjit::Label loop_lbl   = a.newLabel();
    asmjit::Label done_lbl   = a.newLabel();
    asmjit::Label op_mov_rr  = a.newLabel();
    asmjit::Label op_mov_ri  = a.newLabel();
    asmjit::Label op_add_rr  = a.newLabel();
    asmjit::Label op_sub_rr  = a.newLabel();
    asmjit::Label op_xor_rr  = a.newLabel();
    asmjit::Label op_and_rr  = a.newLabel();
    asmjit::Label op_or_rr   = a.newLabel();
    asmjit::Label op_imul_rr = a.newLabel();
    asmjit::Label op_add_ri  = a.newLabel();
    asmjit::Label op_xor_ri  = a.newLabel();

    a.pushfq();
    a.sub(x86::rsp, 128);
    // Snapshot all 16 GP registers into vreg[0..15]
    const x86::Gp host_regs[16] = {
        x86::rax, x86::rcx, x86::rdx, x86::rbx,
        x86::rsp, x86::rbp, x86::rsi, x86::rdi,
        x86::r8,  x86::r9,  x86::r10, x86::r11,
        x86::r12, x86::r13, x86::r14, x86::r15
    };
    for (int i = 0; i < 16; ++i) {
        if (i == 4) continue; // skip RSP
        a.mov(x86::qword_ptr(x86::rsp, i * 8), host_regs[i]);
    }

    a.lea(x86::r14, x86::ptr(x86::rsp));
    // Push address of embedded enc_bc onto stack via CALL over enc_bc, then POP into r12.
    asmjit::Label after_bc_init = a.newLabel();
    a.call(after_bc_init);
    const size_t bc_start_off = ch.textSection()->buffer().size();
    a.embed(enc_bc.data(), (uint32_t)enc_bc.size());
    const size_t bc_end_off = ch.textSection()->buffer().size();
    a.bind(after_bc_init);
    a.pop(x86::r12);
    a.mov(x86::r13d, (uint32_t)key0);

    // Helper macro-like lambda: decrypt next byte from [r12] into al, advance r12 & r13b
    auto next_byte = [&]() {
        a.movzx(x86::eax, x86::byte_ptr(x86::r12));
        a.inc(x86::r12);
        a.xor_(x86::al, x86::r13b);
        a.rol(x86::r13b, 3);
        a.xor_(x86::r13b, 0x5A);
    };

    a.bind(loop_lbl);
    next_byte();
    a.cmp(x86::al, 0xFF);
    a.je(done_lbl);
    a.cmp(x86::al, 0x11); a.je(op_mov_rr);
    a.cmp(x86::al, 0x12); a.je(op_mov_ri);
    a.cmp(x86::al, 0x21); a.je(op_add_rr);
    a.cmp(x86::al, 0x22); a.je(op_sub_rr);
    a.cmp(x86::al, 0x23); a.je(op_xor_rr);
    a.cmp(x86::al, 0x24); a.je(op_and_rr);
    a.cmp(x86::al, 0x25); a.je(op_or_rr);
    a.cmp(x86::al, 0x26); a.je(op_imul_rr);
    a.cmp(x86::al, 0x31); a.je(op_add_ri);
    a.cmp(x86::al, 0x33); a.je(op_xor_ri);
    a.ud2();

    auto decode_dst_src = [&]() {
        next_byte();
        a.movzx(x86::ecx, x86::al); // ecx = dst
        next_byte();
        a.movzx(x86::edx, x86::al); // edx = src
        a.mov(x86::rax, x86::qword_ptr(x86::r14, x86::rdx, 3)); // rax = vreg[src]
    };

    a.bind(op_mov_rr);
    decode_dst_src();
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(op_add_rr);
    decode_dst_src();
    a.add(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(op_sub_rr);
    decode_dst_src();
    a.sub(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(op_xor_rr);
    decode_dst_src();
    a.xor_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(op_and_rr);
    decode_dst_src();
    a.and_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(op_or_rr);
    decode_dst_src();
    a.or_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(op_imul_rr);
    decode_dst_src();
    a.imul(x86::rax, x86::qword_ptr(x86::r14, x86::rcx, 3));
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    // VM_MOV_RI64: dst, 8-byte imm64
    a.bind(op_mov_ri);
    next_byte();
    a.movzx(x86::ecx, x86::al);
    a.xor_(x86::edx, x86::edx); // byte counter 0..7
    a.sub(x86::rsp, 8);         // temp imm64 slot at [rsp]
    {
        asmjit::Label b64 = a.newLabel();
        a.bind(b64);
        next_byte();
        a.mov(x86::byte_ptr(x86::rsp, x86::rdx), x86::al);
        a.inc(x86::edx);
        a.cmp(x86::edx, 8);
        a.jb(b64);
    }
    a.pop(x86::rax);
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    // VM_ADD_RI32 / VM_XOR_RI32: dst, 4-byte sign-extended imm32
    auto emit_ri32 = [&](asmjit::Label& lbl, bool is_xor) {
        a.bind(lbl);
        next_byte();
        a.movzx(x86::ecx, x86::al);
        a.xor_(x86::edx, x86::edx);
        a.sub(x86::rsp, 8);
        asmjit::Label b32 = a.newLabel();
        a.bind(b32);
        next_byte();
        a.mov(x86::byte_ptr(x86::rsp, x86::rdx), x86::al);
        a.inc(x86::edx);
        a.cmp(x86::edx, 4);
        a.jb(b32);
        a.movsxd(x86::rax, x86::dword_ptr(x86::rsp));
        a.add(x86::rsp, 8);
        if (is_xor) a.xor_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
        else        a.add(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
        a.jmp(loop_lbl);
    };
    emit_ri32(op_add_ri, false);
    emit_ri32(op_xor_ri, true);

    a.bind(done_lbl);
    for (int i = 0; i < 16; ++i) {
        if (i == 4) continue;
        a.mov(host_regs[i], x86::qword_ptr(x86::rsp, i * 8));
    }
    a.add(x86::rsp, 128);
    a.popfq();

    const uint8_t* bytes = ch.textSection()->buffer().data();
    size_t sz = ch.textSection()->buffer().size();
    if (sz == 0 || bc_end_off > sz)
        return false;

    auto jit1 = this->disassemble_blob(bytes, (uint32_t)bc_start_off);
    auto jit2 = this->disassemble_blob(bytes + bc_end_off, (uint32_t)(sz - bc_end_off));
    if (jit1.empty() || jit2.empty())
        return false;

    obfuscator::instruction_t bc_ins{};
    bc_ins.load(func->func_id, { 0x90 });
    bc_ins.raw_bytes               = enc_bc;
    bc_ins.zyinstr.info.length     = (ZyanU8)enc_bc.size();
    bc_ins.zyinstr.info.mnemonic   = ZYDIS_MNEMONIC_NOP;
    bc_ins.runtime_address         = 0;
    bc_ins.has_relative            = false;
    bc_ins.isjmpcall               = false;
    bc_ins.relative.target_inst_id = -1;

    // Wire CALL at end of jit1 to jump over bc_ins to jit2.front() (pop r12).
    jit1.back().relative.target_func_id = func->func_id;
    jit1.back().relative.target_inst_id = jit2.front().inst_id;

    // Resolve internal branches inside jit2.
    vector<uint32_t> offs(jit2.size(), 0u);
    uint32_t cur_off = 0u;
    for (size_t i = 0; i < jit2.size(); ++i) {
        offs[i] = cur_off;
        cur_off += jit2[i].zyinstr.info.length;
    }
    for (size_t i = 0; i < jit2.size(); ++i) {
        if (!jit2[i].isjmpcall || !jit2[i].has_relative)
            continue;
        int64_t rel = 0;
        if (jit2[i].relative.size == 8)
            rel = *(int8_t*)(&jit2[i].raw_bytes[jit2[i].relative.offset]);
        else if (jit2[i].relative.size == 32)
            rel = *(int32_t*)(&jit2[i].raw_bytes[jit2[i].relative.offset]);
        int64_t target_off = (int64_t)offs[i] + jit2[i].zyinstr.info.length + rel;
        for (size_t j = 0; j < jit2.size(); ++j) {
            if ((int64_t)offs[j] == target_off) {
                jit2[i].relative.target_func_id = func->func_id;
                jit2[i].relative.target_inst_id = jit2[j].inst_id;
                break;
            }
        }
    }

    vector<obfuscator::instruction_t> combined;
    combined.reserve(jit1.size() + 1 + jit2.size());
    combined.insert(combined.end(), jit1.begin(), jit1.end());
    combined.push_back(bc_ins);
    combined.insert(combined.end(), jit2.begin(), jit2.end());

    int preserved_id = func->instructions[start_idx].inst_id;
    combined.front().inst_id = preserved_id;

    func->instructions.erase(func->instructions.begin() + start_idx,
                             func->instructions.begin() + start_idx + count);
    ins = func->instructions.insert(func->instructions.begin() + start_idx,
                                    combined.begin(), combined.end());
    ins += (int)combined.size() - 1;
    return true;
}
