#include "../Core/obfuscation_profile.hpp"
#include <random>
#include <algorithm>
namespace ent8 {
static bool is_jmp_conditional(ZydisMnemonic m) {
    switch (m) {
    case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_JB:   case ZYDIS_MNEMONIC_JBE:
    case ZYDIS_MNEMONIC_JCXZ: case ZYDIS_MNEMONIC_JECXZ:case ZYDIS_MNEMONIC_JKNZD:
    case ZYDIS_MNEMONIC_JKZD: case ZYDIS_MNEMONIC_JL:   case ZYDIS_MNEMONIC_JLE:
    case ZYDIS_MNEMONIC_JNB:  case ZYDIS_MNEMONIC_JNL:  case ZYDIS_MNEMONIC_JNLE:
    case ZYDIS_MNEMONIC_JNO:  case ZYDIS_MNEMONIC_JNP:  case ZYDIS_MNEMONIC_JNS:
    case ZYDIS_MNEMONIC_JNZ:  case ZYDIS_MNEMONIC_JO:   case ZYDIS_MNEMONIC_JP:
    case ZYDIS_MNEMONIC_JRCXZ:case ZYDIS_MNEMONIC_JS:   case ZYDIS_MNEMONIC_JZ:
        return true;
    default: return false;
    }
}
static Ent8Obfuscator::ObfInstr make_instr(int func_id, std::vector<uint8_t> raw) {
    Ent8Obfuscator::ObfInstr ins;
    ins.load(func_id, std::move(raw));
    return ins;
}
bool Ent8Obfuscator::pass_cff(ObfFunc* func) {
    struct block_t {
        int block_id;
        std::vector<ObfInstr> instructions;
        int next_block;
        int dst_block = -1;
    };
    std::vector<block_t> blocks;
    std::vector<int>     block_starts;
    block_t              block;
    int                  block_iterator = 0;
    for (auto instruction = func->instrs.begin(); instruction != func->instrs.end(); ++instruction) {
        if (is_jmp_conditional(instruction->zy.info.mnemonic) ||
            (instruction->zy.info.mnemonic == ZYDIS_MNEMONIC_JMP &&
             instruction->zy.info.raw.imm->size == 8)) {
            if (instruction->rel.target_fid == func->id) {
                block_starts.push_back(instruction->rel.target_id);
            }
        }
    }
    for (auto instruction = func->instrs.begin(); instruction != func->instrs.end(); ++instruction) {
        block.instructions.push_back(*instruction);
        auto next_instruction = instruction + 1;
        if (next_instruction != func->instrs.end()) {
            if (std::find(block_starts.begin(), block_starts.end(),
                          next_instruction->id) != block_starts.end()) {
                block.block_id = block_iterator++;
                blocks.push_back(block);
                block.instructions.clear();
                continue;
            }
        } else {
            block.block_id = block_iterator++;
            blocks.push_back(block);
            block.instructions.clear();
            continue;
        }
        if (instruction->zy.info.mnemonic == ZYDIS_MNEMONIC_RET ||
            (instruction->is_jmpcall && instruction->zy.info.mnemonic != ZYDIS_MNEMONIC_CALL)) {
            block.block_id = block_iterator++;
            blocks.push_back(block);
            block.instructions.clear();
        }
    }
    for (auto current_block = blocks.begin(); current_block != blocks.end(); ++current_block) {
        auto last_instruction = current_block->instructions.end() - 1;
        current_block->next_block = current_block->block_id + 1;
        if (last_instruction->is_jmpcall &&
            is_jmp_conditional(last_instruction->zy.info.mnemonic)) {
            for (auto current_block2 = blocks.begin(); current_block2 != blocks.end(); ++current_block2) {
                auto first_instruction = current_block2->instructions.begin();
                if (first_instruction->id == last_instruction->rel.target_id) {
                    current_block->dst_block = current_block2->block_id;
                    break;
                }
            }
        }
    }
    int first_inst_id = func->instrs.front().id;
    int new_id        = next_id_++;
    func->instrs.front().id    = new_id;
    func->instrs.front().is_first = false;
    auto rng = std::default_random_engine{};
    std::shuffle(blocks.begin(), blocks.end(), rng);
    ObfInstr push_rax = make_instr(func->id, {0x50});
    push_rax.id = first_inst_id;
    push_rax.is_first = false;
    auto it = func->instrs.insert(func->instrs.begin(), push_rax);
    ObfInstr push_f = make_instr(func->id, {0x66, 0x9C});
    it = func->instrs.insert(it + 1, push_f);
    ObfInstr mov_eax_0 = make_instr(func->id, {0xB8, 0x00, 0x00, 0x00, 0x00});
    it = func->instrs.insert(it + 1, mov_eax_0);
    for (auto current_block = blocks.begin(); current_block != blocks.end(); ++current_block) {
        ObfInstr cmp_eax = make_instr(func->id, {0x3D, 0x00, 0x00, 0x00, 0x00});
        *reinterpret_cast<uint32_t*>(&cmp_eax.bytes[1]) = static_cast<uint32_t>(current_block->block_id);
        ObfInstr jne     = make_instr(func->id, {0x75, 0x08});
        ObfInstr pop_f   = make_instr(func->id, {0x66, 0x9D});
        ObfInstr pop_rax = make_instr(func->id, {0x58});
        ObfInstr jmp = make_instr(func->id, {0xE9, 0x00, 0x00, 0x00, 0x00});
        jmp.rel.target_id  = (current_block->block_id == 0)
                              ? new_id
                              : current_block->instructions.begin()->id;
        jmp.rel.target_fid = func->id;
        jmp.rel.byte_off   = 1;
        jmp.rel.bit_size   = 32;
        jmp.has_rel        = true;
        jmp.is_jmpcall     = true;
        it = func->instrs.insert(it + 1, {cmp_eax, jne, pop_f, pop_rax, jmp});
        it = it + 4;
    }
    for (auto current_block = blocks.begin(); current_block != blocks.end() - 1; ++current_block) {
        auto last_instruction = std::find_if(
            func->instrs.begin(), func->instrs.end(),
            [&](const ObfInstr& ins) {
                return ins.id == (current_block->instructions.end() - 1)->id;
            });
        auto next_block = std::find_if(blocks.begin(), blocks.end(),
            [&](const block_t& b) { return b.block_id == current_block->next_block; });
        if (next_block == blocks.end()) continue;
        if (is_jmp_conditional(last_instruction->zy.info.mnemonic) &&
            current_block->dst_block != -1) {
            auto dst_block = std::find_if(blocks.begin(), blocks.end(),
                [&](const block_t& b) { return b.block_id == current_block->dst_block; });
            {
                ObfInstr pr = make_instr(func->id, {0x50});
                ObfInstr pf = make_instr(func->id, {0x66, 0x9C});
                ObfInstr mv = make_instr(func->id, {0xB8, 0x00, 0x00, 0x00, 0x00});
                *reinterpret_cast<uint32_t*>(&mv.bytes[1]) = static_cast<uint32_t>(next_block->block_id);
                ObfInstr jd = make_instr(func->id, {0xE9, 0x00, 0x00, 0x00, 0x00});
                jd.rel.target_fid = func->id;
                jd.rel.target_id  = func->instrs[3].id;
                jd.rel.byte_off   = 1; jd.rel.bit_size = 32;
                jd.has_rel = true; jd.is_jmpcall = true;
                last_instruction = func->instrs.insert(last_instruction + 1, {pr, pf, mv, jd});
                last_instruction = last_instruction + 3;
            }
            {
                ObfInstr pr = make_instr(func->id, {0x50});
                ObfInstr pf = make_instr(func->id, {0x66, 0x9C});
                ObfInstr mv = make_instr(func->id, {0xB8, 0x00, 0x00, 0x00, 0x00});
                *reinterpret_cast<uint32_t*>(&mv.bytes[1]) = static_cast<uint32_t>(dst_block->block_id);
                ObfInstr jd = make_instr(func->id, {0xE9, 0x00, 0x00, 0x00, 0x00});
                jd.rel.target_fid = func->id;
                jd.rel.target_id  = func->instrs[3].id;
                jd.rel.byte_off   = 1; jd.rel.bit_size = 32;
                jd.has_rel = true; jd.is_jmpcall = true;
                last_instruction = func->instrs.insert(last_instruction + 1, {pr, pf, mv, jd});
                last_instruction = last_instruction + 3;
            }
            last_instruction = last_instruction - 8;
            last_instruction->rel.target_id  = (last_instruction + 5)->id;
            last_instruction->rel.target_fid = func->id;
        } else {
            ObfInstr pr = make_instr(func->id, {0x50});
            ObfInstr pf = make_instr(func->id, {0x66, 0x9C});
            ObfInstr mv = make_instr(func->id, {0xB8, 0x00, 0x00, 0x00, 0x00});
            *reinterpret_cast<uint32_t*>(&mv.bytes[1]) = static_cast<uint32_t>(next_block->block_id);
            ObfInstr jd = make_instr(func->id, {0xE9, 0x00, 0x00, 0x00, 0x00});
            jd.rel.target_fid = func->id;
            jd.rel.target_id  = func->instrs[3].id;
            jd.rel.byte_off   = 1; jd.rel.bit_size = 32;
            jd.has_rel = true; jd.is_jmpcall = true;
            auto ins_it = func->instrs.insert(last_instruction + 1, {pr, pf, mv, jd});
            ins_it = ins_it + 3;
            (void)ins_it;
        }
    }
    return true;
}
}
