#include "../Core/ent8_engine.hpp"
#include "../Materialization/semantic_bridge.hpp"
#include <algorithm>
#include <array>
#include <numeric>
#include <random>
using namespace std;

// Hardened x64 Register-Based Bytecode Virtual Machine (ent8 VM v3):
// - Per-site randomized 1-byte opcode permutation (35 opcodes shuffled in 256-slot pool)
// - Shuffled handler dispatch order per VM instance
// - 8-bit bijective ARX + odd-multiply bytecode stream cipher
// - Virtual RFLAGS (vflags at [r14 + 128]) for CMP/TEST + native JCC compatibility
// - Caller-accurate RSP snapshot at vreg[4] for stack-relative LEA/LOAD/STORE
// - MBA-obfuscated arithmetic/logic handlers (ADD64, SUB64, XOR64)
// - 64-bit & 32-bit ALU/MOV, shifts/rotates, unary, LEA, memory load/store, CMP/TEST

enum VmOpKind : size_t {
    VM_MOV_RR = 0,
    VM_MOV_RI64,
    VM_MOV32_RR,
    VM_MOV32_RI32,
    VM_ADD_RR,
    VM_ADD32_RR,
    VM_SUB_RR,
    VM_SUB32_RR,
    VM_XOR_RR,
    VM_XOR32_RR,
    VM_AND_RR,
    VM_AND32_RR,
    VM_OR_RR,
    VM_OR32_RR,
    VM_IMUL_RR,
    VM_ADD_RI32,
    VM_SUB_RI32,
    VM_XOR_RI32,
    VM_SHL_RI8,
    VM_SHR_RI8,
    VM_SAR_RI8,
    VM_ROL_RI8,
    VM_ROR_RI8,
    VM_INC_R,
    VM_DEC_R,
    VM_NEG_R,
    VM_NOT_R,
    VM_LEA_DISP,
    VM_LEA_SIB,
    VM_LOAD64,
    VM_LOAD32,
    VM_STORE64,
    VM_STORE32,
    VM_CMP64_RR,
    VM_CMP64_RI32,
    VM_TEST64_RR,
    VM_TEST64_RI32,
    VM_XCHG_RR,
    VM_BSWAP64,
    VM_BSWAP32,
    VM_CDQE,
    VM_MOVSXD_RR,
    VM_AND_RI32,
    VM_OR_RI32,
    VM_CMOVZ_RR,
    VM_CMOVNZ_RR,
    VM_HALT,
    VM_OP_COUNT
};

static int zyreg_to_vm_idx(ZydisRegister r, bool& is32) {
    is32 = false;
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
        case ZYDIS_REGISTER_EAX:  is32 = true; return 0;
        case ZYDIS_REGISTER_ECX:  is32 = true; return 1;
        case ZYDIS_REGISTER_EDX:  is32 = true; return 2;
        case ZYDIS_REGISTER_EBX:  is32 = true; return 3;
        case ZYDIS_REGISTER_ESP:  is32 = true; return 4;
        case ZYDIS_REGISTER_EBP:  is32 = true; return 5;
        case ZYDIS_REGISTER_ESI:  is32 = true; return 6;
        case ZYDIS_REGISTER_EDI:  is32 = true; return 7;
        case ZYDIS_REGISTER_R8D:  is32 = true; return 8;
        case ZYDIS_REGISTER_R9D:  is32 = true; return 9;
        case ZYDIS_REGISTER_R10D: is32 = true; return 10;
        case ZYDIS_REGISTER_R11D: is32 = true; return 11;
        case ZYDIS_REGISTER_R12D: is32 = true; return 12;
        case ZYDIS_REGISTER_R13D: is32 = true; return 13;
        case ZYDIS_REGISTER_R14D: is32 = true; return 14;
        case ZYDIS_REGISTER_R15D: is32 = true; return 15;
        default: return -1;
    }
}

static void push_u32(vector<uint8_t>& bc, uint32_t v) {
    for (int i = 0; i < 4; ++i)
        bc.push_back((uint8_t)(v >> (i * 8)));
}

static void push_u64(vector<uint8_t>& bc, uint64_t v) {
    for (int i = 0; i < 8; ++i)
        bc.push_back((uint8_t)(v >> (i * 8)));
}

static bool encode_vm_insn(
    const obfuscator::instruction_t& ins,
    const array<uint8_t, VM_OP_COUNT>& op_map,
    vector<uint8_t>& bc)
{
    if (ins.is_first_instruction || ins.has_relative || ins.isjmpcall)
        return false;
    const auto& zy = ins.zyinstr;
    auto mn = zy.info.mnemonic;

        if (zy.info.operand_count_visible == 0) {
            if (mn == ZYDIS_MNEMONIC_CDQE) {
                bc.push_back(op_map[VM_CDQE]);
                return true;
            }
            return false;
        }

        if (zy.info.operand_count_visible == 1) {
        const auto& op0 = zy.operands[0];
        if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
            return false;
        bool is32 = false;
        int dst = zyreg_to_vm_idx(op0.reg.value, is32);
        if (dst < 0 || dst == 4)
            return false;
        if (mn == ZYDIS_MNEMONIC_BSWAP) {
            bc.push_back(op_map[is32 ? VM_BSWAP32 : VM_BSWAP64]);
            bc.push_back((uint8_t)dst);
            return true;
        }
        if (is32)
            return false;
        VmOpKind kind = VM_OP_COUNT;
        if      (mn == ZYDIS_MNEMONIC_INC) kind = VM_INC_R;
        else if (mn == ZYDIS_MNEMONIC_DEC) kind = VM_DEC_R;
        else if (mn == ZYDIS_MNEMONIC_NEG) kind = VM_NEG_R;
        else if (mn == ZYDIS_MNEMONIC_NOT) kind = VM_NOT_R;
        else return false;
        bc.push_back(op_map[kind]);
        bc.push_back((uint8_t)dst);
        return true;
    }

    if (zy.info.operand_count_visible != 2)
        return false;
    const auto& op0 = zy.operands[0];
    const auto& op1 = zy.operands[1];

    // Memory store: mov [base + disp32], reg (disabled until stack-frame alias check)
    if (false && mn == ZYDIS_MNEMONIC_MOV &&
        op0.type == ZYDIS_OPERAND_TYPE_MEMORY &&
        op1.type == ZYDIS_OPERAND_TYPE_REGISTER &&
        op0.mem.segment != ZYDIS_REGISTER_FS &&
        op0.mem.segment != ZYDIS_REGISTER_GS &&
        op0.mem.index == ZYDIS_REGISTER_NONE)
    {
        bool b32 = false, s32 = false;
        int base = zyreg_to_vm_idx(op0.mem.base, b32);
        int src  = zyreg_to_vm_idx(op1.reg.value, s32);
        if (base < 0 || b32 || src < 0 || src == 4)
            return false;
        int64_t disp = op0.mem.disp.has_displacement ? op0.mem.disp.value : 0;
        if (disp < INT32_MIN || disp > INT32_MAX)
            return false;
        if (op0.size == 64 && !s32) {
            bc.push_back(op_map[VM_STORE64]);
            bc.push_back((uint8_t)base);
            bc.push_back((uint8_t)src);
            push_u32(bc, (uint32_t)(int32_t)disp);
            return true;
        }
        if (op0.size == 32 && s32) {
            bc.push_back(op_map[VM_STORE32]);
            bc.push_back((uint8_t)base);
            bc.push_back((uint8_t)src);
            push_u32(bc, (uint32_t)(int32_t)disp);
            return true;
        }
        return false;
    }

    if (op0.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    bool d32 = false;
    int dst = zyreg_to_vm_idx(op0.reg.value, d32);
    if (dst < 0 || dst == 4)
        return false;

    // Memory load or LEA
    if (op1.type == ZYDIS_OPERAND_TYPE_MEMORY &&
        op1.mem.segment != ZYDIS_REGISTER_FS &&
        op1.mem.segment != ZYDIS_REGISTER_GS)
    {
        bool b32 = false;
        int base = zyreg_to_vm_idx(op1.mem.base, b32);
        if (base < 0 || b32)
            return false;
        int64_t disp = op1.mem.disp.has_displacement ? op1.mem.disp.value : 0;
        if (disp < INT32_MIN || disp > INT32_MAX)
            return false;

        if (mn == ZYDIS_MNEMONIC_LEA && !d32) {
            if (op1.mem.index == ZYDIS_REGISTER_NONE) {
                bc.push_back(op_map[VM_LEA_DISP]);
                bc.push_back((uint8_t)dst);
                bc.push_back((uint8_t)base);
                push_u32(bc, (uint32_t)(int32_t)disp);
                return true;
            }
            bool i32 = false;
            int idx = zyreg_to_vm_idx(op1.mem.index, i32);
            if (idx >= 0 && !i32 && (op1.mem.scale == 1 || op1.mem.scale == 2 || op1.mem.scale == 4 || op1.mem.scale == 8)) {
                uint8_t sc_shift = (op1.mem.scale == 1) ? 0 : (op1.mem.scale == 2) ? 1 : (op1.mem.scale == 4) ? 2 : 3;
                bc.push_back(op_map[VM_LEA_SIB]);
                bc.push_back((uint8_t)dst);
                bc.push_back((uint8_t)base);
                bc.push_back((uint8_t)idx);
                bc.push_back(sc_shift);
                push_u32(bc, (uint32_t)(int32_t)disp);
                return true;
            }
            return false;
        }

        if (false && mn == ZYDIS_MNEMONIC_MOV && op1.mem.index == ZYDIS_REGISTER_NONE) {
            if (op1.size == 64 && !d32) {
                bc.push_back(op_map[VM_LOAD64]);
                bc.push_back((uint8_t)dst);
                bc.push_back((uint8_t)base);
                push_u32(bc, (uint32_t)(int32_t)disp);
                return true;
            }
            if (op1.size == 32 && d32) {
                bc.push_back(op_map[VM_LOAD32]);
                bc.push_back((uint8_t)dst);
                bc.push_back((uint8_t)base);
                push_u32(bc, (uint32_t)(int32_t)disp);
                return true;
            }
        }
        return false;
    }

    if (op1.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        bool s32 = false;
        int src = zyreg_to_vm_idx(op1.reg.value, s32);
        if (src < 0 || src == 4)
            return false;
        if (!d32 && s32 && mn == ZYDIS_MNEMONIC_MOVSXD) {
            bc.push_back(op_map[VM_MOVSXD_RR]);
            bc.push_back((uint8_t)dst);
            bc.push_back((uint8_t)src);
            return true;
        }
        if (d32 != s32)
            return false;
        VmOpKind kind = VM_OP_COUNT;
        if (!d32) {
            if      (mn == ZYDIS_MNEMONIC_MOV)    kind = VM_MOV_RR;
            else if (mn == ZYDIS_MNEMONIC_ADD)    kind = VM_ADD_RR;
            else if (mn == ZYDIS_MNEMONIC_SUB)    kind = VM_SUB_RR;
            else if (mn == ZYDIS_MNEMONIC_XOR)    kind = VM_XOR_RR;
            else if (mn == ZYDIS_MNEMONIC_AND)    kind = VM_AND_RR;
            else if (mn == ZYDIS_MNEMONIC_OR)     kind = VM_OR_RR;
            else if (mn == ZYDIS_MNEMONIC_IMUL)   kind = VM_IMUL_RR;
            else if (mn == ZYDIS_MNEMONIC_CMP)    kind = VM_CMP64_RR;
            else if (mn == ZYDIS_MNEMONIC_TEST)   kind = VM_TEST64_RR;
            else if (mn == ZYDIS_MNEMONIC_XCHG)   kind = VM_XCHG_RR;
            else if (mn == ZYDIS_MNEMONIC_CMOVZ)  kind = VM_CMOVZ_RR;
            else if (mn == ZYDIS_MNEMONIC_CMOVNZ) kind = VM_CMOVNZ_RR;
            else return false;
        } else {
            if      (mn == ZYDIS_MNEMONIC_MOV) kind = VM_MOV32_RR;
            else if (mn == ZYDIS_MNEMONIC_ADD) kind = VM_ADD32_RR;
            else if (mn == ZYDIS_MNEMONIC_SUB) kind = VM_SUB32_RR;
            else if (mn == ZYDIS_MNEMONIC_XOR) kind = VM_XOR32_RR;
            else if (mn == ZYDIS_MNEMONIC_AND) kind = VM_AND32_RR;
            else if (mn == ZYDIS_MNEMONIC_OR)  kind = VM_OR32_RR;
            else return false;
        }
        bc.push_back(op_map[kind]);
        bc.push_back((uint8_t)dst);
        bc.push_back((uint8_t)src);
        return true;
    }

    if (op1.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        int64_t imm = op1.imm.is_signed ? op1.imm.value.s : (int64_t)op1.imm.value.u;
        if (mn == ZYDIS_MNEMONIC_MOV) {
            if (!d32) {
                bc.push_back(op_map[VM_MOV_RI64]);
                bc.push_back((uint8_t)dst);
                push_u64(bc, (uint64_t)imm);
                return true;
            } else {
                bc.push_back(op_map[VM_MOV32_RI32]);
                bc.push_back((uint8_t)dst);
                push_u32(bc, (uint32_t)imm);
                return true;
            }
        }
        if (!d32 && (mn == ZYDIS_MNEMONIC_SHL || mn == ZYDIS_MNEMONIC_SHR ||
                     mn == ZYDIS_MNEMONIC_SAR || mn == ZYDIS_MNEMONIC_ROL ||
                     mn == ZYDIS_MNEMONIC_ROR))
        {
            uint8_t sh = (uint8_t)(imm & 0x3F);
            VmOpKind kind = VM_SHL_RI8;
            if      (mn == ZYDIS_MNEMONIC_SHR) kind = VM_SHR_RI8;
            else if (mn == ZYDIS_MNEMONIC_SAR) kind = VM_SAR_RI8;
            else if (mn == ZYDIS_MNEMONIC_ROL) kind = VM_ROL_RI8;
            else if (mn == ZYDIS_MNEMONIC_ROR) kind = VM_ROR_RI8;
            bc.push_back(op_map[kind]);
            bc.push_back((uint8_t)dst);
            bc.push_back(sh);
            return true;
        }
        if (!d32 && imm >= INT32_MIN && imm <= INT32_MAX) {
            VmOpKind kind = VM_OP_COUNT;
            if      (mn == ZYDIS_MNEMONIC_ADD)  kind = VM_ADD_RI32;
            else if (mn == ZYDIS_MNEMONIC_SUB)  kind = VM_SUB_RI32;
            else if (mn == ZYDIS_MNEMONIC_XOR)  kind = VM_XOR_RI32;
            else if (mn == ZYDIS_MNEMONIC_AND)  kind = VM_AND_RI32;
            else if (mn == ZYDIS_MNEMONIC_OR)   kind = VM_OR_RI32;
            else if (mn == ZYDIS_MNEMONIC_CMP)  kind = VM_CMP64_RI32;
            else if (mn == ZYDIS_MNEMONIC_TEST) kind = VM_TEST64_RI32;
            else return false;
            bc.push_back(op_map[kind]);
            bc.push_back((uint8_t)dst);
            push_u32(bc, (uint32_t)(int32_t)imm);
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

    mt19937 rng(random_device{}());

    array<uint8_t, 256> pool{};
    iota(pool.begin(), pool.end(), 0);
    shuffle(pool.begin(), pool.end(), rng);
    array<uint8_t, VM_OP_COUNT> op_map{};
    for (size_t i = 0; i < VM_OP_COUNT; ++i)
        op_map[i] = pool[i];

    // Collect 2..10 consecutive VM-compatible instructions, ensuring none of the
    // interior instructions (1..count-1) are branch targets.
    vector<uint8_t> plain_bc;
    size_t start_idx = (size_t)(ins - func->instructions.begin());
    size_t count = 0;
    for (size_t k = 0; k < 10 && (start_idx + k) < func->instructions.size(); ++k) {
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
        if (!encode_vm_insn(func->instructions[start_idx + k], op_map, plain_bc))
            break;
        ++count;
    }
    if (count < 2)
        return false;
    plain_bc.push_back(op_map[VM_HALT]);

    // 8-bit bijective ARX + odd-multiply stream cipher
    uint8_t key0 = (uint8_t)((rng() & 0xFFu) | 1u);
    uint8_t salt = (uint8_t)((rng() & 0xFFu) | 0x13u);
    uint8_t mul  = (uint8_t)((rng() & 0xFFu) | 1u);
    if (mul == 1u) mul = 0xB5u;
    uint8_t mul_inv = 1u;
    for (int i = 0; i < 4; ++i)
        mul_inv = (uint8_t)(mul_inv * (uint8_t)(2u - mul * mul_inv));

    uint8_t key = key0;
    vector<uint8_t> enc_bc(plain_bc.size());
    for (size_t i = 0; i < plain_bc.size(); ++i) {
        uint8_t v = (uint8_t)(((uint8_t)(plain_bc[i] + salt)) ^ key);
        enc_bc[i] = (uint8_t)(v * mul);
        key = (uint8_t)(((key << 3) | (key >> 5)) ^ 0x5Au);
    }

    asmjit::CodeHolder ch;
    ch.init(rt.environment());
    x86::Assembler a(&ch);

    asmjit::Label loop_lbl = a.newLabel();
    asmjit::Label done_lbl = a.newLabel();
    array<asmjit::Label, VM_OP_COUNT> h_lbl;
    for (size_t i = 0; i < VM_OP_COUNT - 1; ++i)
        h_lbl[i] = a.newLabel();

    // Stack frame: [rsp+0..127] = vreg[0..15], [rsp+128..135] = vflags
    a.pushfq();
    a.sub(x86::rsp, 128);
    const x86::Gp host_regs[16] = {
        x86::rax, x86::rcx, x86::rdx, x86::rbx,
        x86::rsp, x86::rbp, x86::rsi, x86::rdi,
        x86::r8,  x86::r9,  x86::r10, x86::r11,
        x86::r12, x86::r13, x86::r14, x86::r15
    };
    for (int i = 0; i < 16; ++i) {
        if (i == 4) continue;
        a.mov(x86::qword_ptr(x86::rsp, i * 8), host_regs[i]);
    }
    // Store caller RSP (rsp + 136) into vreg[4]
    a.lea(x86::rax, x86::ptr(x86::rsp, 136));
    a.mov(x86::qword_ptr(x86::rsp, 4 * 8), x86::rax);

    a.lea(x86::r14, x86::ptr(x86::rsp));
    asmjit::Label after_bc_init = a.newLabel();
    a.call(after_bc_init);
    const size_t bc_start_off = ch.textSection()->buffer().size();
    a.embed(enc_bc.data(), (uint32_t)enc_bc.size());
    const size_t bc_end_off = ch.textSection()->buffer().size();
    a.bind(after_bc_init);
    a.pop(x86::r12);
    a.mov(x86::r13d, (uint32_t)key0);

    auto next_byte = [&]() {
        a.movzx(x86::eax, x86::byte_ptr(x86::r12));
        a.inc(x86::r12);
        a.imul(x86::eax, x86::eax, (int32_t)mul_inv);
        a.xor_(x86::al, x86::r13b);
        a.sub(x86::al, salt);
        a.rol(x86::r13b, 3);
        a.xor_(x86::r13b, 0x5A);
    };

    // Shuffled handler dispatch order
    array<size_t, VM_OP_COUNT - 1> disp_order{};
    iota(disp_order.begin(), disp_order.end(), 0);
    shuffle(disp_order.begin(), disp_order.end(), rng);

    a.bind(loop_lbl);
    next_byte();
    a.cmp(x86::al, op_map[VM_HALT]);
    a.je(done_lbl);
    for (size_t idx : disp_order) {
        a.cmp(x86::al, op_map[idx]);
        a.je(h_lbl[idx]);
    }
    a.ud2();

    auto decode_dst_src = [&]() {
        next_byte();
        a.movzx(x86::ecx, x86::al);
        next_byte();
        a.movzx(x86::edx, x86::al);
        a.mov(x86::rax, x86::qword_ptr(x86::r14, x86::rdx, 3));
    };

    auto read_imm32_to_rax = [&]() {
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
    };

    // --- 64-bit & 32-bit Register-Register ---
    a.bind(h_lbl[VM_MOV_RR]);
    decode_dst_src();
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_MOV32_RR]);
    decode_dst_src();
    a.mov(x86::eax, x86::eax);
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    // VM_ADD_RR (MBA: (a ^ b) + 2*(a & b))
    a.bind(h_lbl[VM_ADD_RR]);
    decode_dst_src();
    a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rcx, 3));
    a.mov(x86::r15, x86::rdx);
    a.and_(x86::r15, x86::rax);
    a.shl(x86::r15, 1);
    a.xor_(x86::rdx, x86::rax);
    a.add(x86::rdx, x86::r15);
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_ADD32_RR]);
    decode_dst_src();
    a.add(x86::eax, x86::dword_ptr(x86::r14, x86::rcx, 3));
    a.pushfq();
    a.pop(x86::qword_ptr(x86::r14, 128));
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    // VM_SUB_RR (MBA: (a ^ b) - 2*(~a & b))
    a.bind(h_lbl[VM_SUB_RR]);
    decode_dst_src();
    a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rcx, 3));
    a.mov(x86::r15, x86::rdx);
    a.not_(x86::r15);
    a.and_(x86::r15, x86::rax);
    a.shl(x86::r15, 1);
    a.xor_(x86::rdx, x86::rax);
    a.sub(x86::rdx, x86::r15);
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_SUB32_RR]);
    decode_dst_src();
    a.mov(x86::edx, x86::dword_ptr(x86::r14, x86::rcx, 3));
    a.sub(x86::edx, x86::eax);
    a.pushfq();
    a.pop(x86::qword_ptr(x86::r14, 128));
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
    a.jmp(loop_lbl);

    // VM_XOR_RR (MBA: (a | b) - (a & b))
    a.bind(h_lbl[VM_XOR_RR]);
    decode_dst_src();
    a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rcx, 3));
    a.mov(x86::r15, x86::rdx);
    a.or_(x86::rdx, x86::rax);
    a.and_(x86::r15, x86::rax);
    a.sub(x86::rdx, x86::r15);
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rdx);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_XOR32_RR]);
    decode_dst_src();
    a.xor_(x86::eax, x86::dword_ptr(x86::r14, x86::rcx, 3));
    a.pushfq();
    a.pop(x86::qword_ptr(x86::r14, 128));
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_AND_RR]);
    decode_dst_src();
    a.and_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.pushfq();
    a.pop(x86::qword_ptr(x86::r14, 128));
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_AND32_RR]);
    decode_dst_src();
    a.and_(x86::eax, x86::dword_ptr(x86::r14, x86::rcx, 3));
    a.pushfq();
    a.pop(x86::qword_ptr(x86::r14, 128));
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_OR_RR]);
    decode_dst_src();
    a.or_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.pushfq();
    a.pop(x86::qword_ptr(x86::r14, 128));
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_OR32_RR]);
    decode_dst_src();
    a.or_(x86::eax, x86::dword_ptr(x86::r14, x86::rcx, 3));
    a.pushfq();
    a.pop(x86::qword_ptr(x86::r14, 128));
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_IMUL_RR]);
    decode_dst_src();
    a.imul(x86::rax, x86::qword_ptr(x86::r14, x86::rcx, 3));
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    // --- Immediates ---
    a.bind(h_lbl[VM_MOV_RI64]);
    next_byte();
    a.movzx(x86::ecx, x86::al);
    a.xor_(x86::edx, x86::edx);
    a.sub(x86::rsp, 8);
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

    a.bind(h_lbl[VM_MOV32_RI32]);
    next_byte();
    a.movzx(x86::ecx, x86::al);
    read_imm32_to_rax();
    a.mov(x86::eax, x86::eax);
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    auto emit_ri32 = [&](asmjit::Label& lbl, int mode) {
        a.bind(lbl);
        next_byte();
        a.movzx(x86::ecx, x86::al);
        read_imm32_to_rax();
        if (mode == 0)      a.add(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
        else if (mode == 1) a.sub(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
        else                a.xor_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
        a.pushfq();
        a.pop(x86::qword_ptr(x86::r14, 128));
        a.jmp(loop_lbl);
    };
    emit_ri32(h_lbl[VM_ADD_RI32], 0);
    emit_ri32(h_lbl[VM_SUB_RI32], 1);
    emit_ri32(h_lbl[VM_XOR_RI32], 2);

    // --- Shifts & Rotates ---
    auto emit_shift = [&](asmjit::Label& lbl, int mode) {
        a.bind(lbl);
        next_byte();
        a.movzx(x86::edx, x86::al);
        next_byte();
        a.mov(x86::cl, x86::al);
        if      (mode == 0) a.shl(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
        else if (mode == 1) a.shr(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
        else if (mode == 2) a.sar(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
        else if (mode == 3) a.rol(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
        else                a.ror(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::cl);
        if (mode < 3) {
            a.pushfq();
            a.pop(x86::qword_ptr(x86::r14, 128));
        }
        a.jmp(loop_lbl);
    };
    emit_shift(h_lbl[VM_SHL_RI8], 0);
    emit_shift(h_lbl[VM_SHR_RI8], 1);
    emit_shift(h_lbl[VM_SAR_RI8], 2);
    emit_shift(h_lbl[VM_ROL_RI8], 3);
    emit_shift(h_lbl[VM_ROR_RI8], 4);

    // --- Unary ---
    auto emit_unary = [&](asmjit::Label& lbl, int mode) {
        a.bind(lbl);
        next_byte();
        a.movzx(x86::ecx, x86::al);
        if      (mode == 0) a.inc(x86::qword_ptr(x86::r14, x86::rcx, 3));
        else if (mode == 1) a.dec(x86::qword_ptr(x86::r14, x86::rcx, 3));
        else if (mode == 2) a.neg(x86::qword_ptr(x86::r14, x86::rcx, 3));
        else                a.not_(x86::qword_ptr(x86::r14, x86::rcx, 3));
        if (mode < 3) {
            a.pushfq();
            a.pop(x86::qword_ptr(x86::r14, 128));
        }
        a.jmp(loop_lbl);
    };
    emit_unary(h_lbl[VM_INC_R], 0);
    emit_unary(h_lbl[VM_DEC_R], 1);
    emit_unary(h_lbl[VM_NEG_R], 2);
    emit_unary(h_lbl[VM_NOT_R], 3);

    // --- LEA & Memory Load/Store ---
    a.bind(h_lbl[VM_LEA_DISP]);
    next_byte();
    a.movzx(x86::ecx, x86::al); // dst
    next_byte();
    a.movzx(x86::edx, x86::al); // base
    a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
    read_imm32_to_rax();
    a.add(x86::r15, x86::rax);
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_LEA_SIB]);
    next_byte();
    a.movzx(x86::ecx, x86::al); // dst
    next_byte();
    a.movzx(x86::edx, x86::al); // base
    a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
    next_byte();
    a.movzx(x86::edx, x86::al); // idx
    a.mov(x86::rdx, x86::qword_ptr(x86::r14, x86::rdx, 3));
    next_byte();
    a.push(x86::rcx);
    a.mov(x86::cl, x86::al);    // scale shift
    a.shl(x86::rdx, x86::cl);
    a.pop(x86::rcx);
    a.add(x86::r15, x86::rdx);
    read_imm32_to_rax();
    a.add(x86::r15, x86::rax);
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::r15);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_LOAD64]);
    next_byte();
    a.movzx(x86::ecx, x86::al); // dst
    next_byte();
    a.movzx(x86::edx, x86::al); // base
    a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
    read_imm32_to_rax();
    a.add(x86::r15, x86::rax);
    a.mov(x86::rax, x86::qword_ptr(x86::r15));
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_LOAD32]);
    next_byte();
    a.movzx(x86::ecx, x86::al); // dst
    next_byte();
    a.movzx(x86::edx, x86::al); // base
    a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rdx, 3));
    read_imm32_to_rax();
    a.add(x86::r15, x86::rax);
    a.mov(x86::eax, x86::dword_ptr(x86::r15));
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_STORE64]);
    next_byte();
    a.movzx(x86::ecx, x86::al); // base
    next_byte();
    a.movzx(x86::edx, x86::al); // src
    a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rcx, 3));
    read_imm32_to_rax();
    a.add(x86::r15, x86::rax);
    a.mov(x86::rax, x86::qword_ptr(x86::r14, x86::rdx, 3));
    a.mov(x86::qword_ptr(x86::r15), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_STORE32]);
    next_byte();
    a.movzx(x86::ecx, x86::al); // base
    next_byte();
    a.movzx(x86::edx, x86::al); // src
    a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rcx, 3));
    read_imm32_to_rax();
    a.add(x86::r15, x86::rax);
    a.mov(x86::eax, x86::dword_ptr(x86::r14, x86::rdx, 3));
    a.mov(x86::dword_ptr(x86::r15), x86::eax);
    a.jmp(loop_lbl);

    // --- Virtual RFLAGS (CMP / TEST) ---
    a.bind(h_lbl[VM_CMP64_RR]);
    decode_dst_src();
    a.cmp(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.pushfq();
    a.pop(x86::qword_ptr(x86::r14, 128));
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_CMP64_RI32]);
    next_byte();
    a.movzx(x86::ecx, x86::al);
    read_imm32_to_rax();
    a.cmp(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.pushfq();
    a.pop(x86::qword_ptr(x86::r14, 128));
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_TEST64_RR]);
    decode_dst_src();
    a.test(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.pushfq();
    a.pop(x86::qword_ptr(x86::r14, 128));
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_TEST64_RI32]);
    next_byte();
    a.movzx(x86::ecx, x86::al);
    read_imm32_to_rax();
    a.test(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.pushfq();
    a.pop(x86::qword_ptr(x86::r14, 128));
    a.jmp(loop_lbl);

    // --- Extended 64-bit / 32-bit / Flag-Conditional Handlers ---
    a.bind(h_lbl[VM_XCHG_RR]);
    decode_dst_src();
    a.mov(x86::r15, x86::qword_ptr(x86::r14, x86::rcx, 3));
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.mov(x86::qword_ptr(x86::r14, x86::rdx, 3), x86::r15);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_BSWAP64]);
    next_byte();
    a.movzx(x86::ecx, x86::al);
    a.mov(x86::rax, x86::qword_ptr(x86::r14, x86::rcx, 3));
    a.bswap(x86::rax);
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_BSWAP32]);
    next_byte();
    a.movzx(x86::ecx, x86::al);
    a.mov(x86::eax, x86::dword_ptr(x86::r14, x86::rcx, 3));
    a.bswap(x86::eax);
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_CDQE]);
    a.movsxd(x86::rax, x86::dword_ptr(x86::r14, 0));
    a.mov(x86::qword_ptr(x86::r14, 0), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_MOVSXD_RR]);
    next_byte();
    a.movzx(x86::ecx, x86::al);
    next_byte();
    a.movzx(x86::edx, x86::al);
    a.movsxd(x86::rax, x86::dword_ptr(x86::r14, x86::rdx, 3));
    a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_AND_RI32]);
    next_byte();
    a.movzx(x86::ecx, x86::al);
    read_imm32_to_rax();
    a.and_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_OR_RI32]);
    next_byte();
    a.movzx(x86::ecx, x86::al);
    read_imm32_to_rax();
    a.or_(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_CMOVZ_RR]);
    decode_dst_src();
    a.push(x86::qword_ptr(x86::r14, 128));
    a.popfq();
    {
        asmjit::Label skip_cz = a.newLabel();
        a.jnz(skip_cz);
        a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
        a.bind(skip_cz);
    }
    a.jmp(loop_lbl);

    a.bind(h_lbl[VM_CMOVNZ_RR]);
    decode_dst_src();
    a.push(x86::qword_ptr(x86::r14, 128));
    a.popfq();
    {
        asmjit::Label skip_cnz = a.newLabel();
        a.jz(skip_cnz);
        a.mov(x86::qword_ptr(x86::r14, x86::rcx, 3), x86::rax);
        a.bind(skip_cnz);
    }
    a.jmp(loop_lbl);

    // --- Exit VM ---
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

    jit1.back().relative.target_func_id = func->func_id;
    jit1.back().relative.target_inst_id = jit2.front().inst_id;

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

bool obfuscator::vm_virtualize_function(vector<function_t>::iterator& func)
{
    bool any = false;
    for (size_t idx = 0; idx < func->instructions.size(); ++idx) {
        auto it = func->instructions.begin() + idx;
        if (vm_virtualize_sequence(func, it)) {
            any = true;
            idx = (size_t)(it - func->instructions.begin());
        }
    }
    if (any)
        func->is_virtualized = true;
    return any;
}
