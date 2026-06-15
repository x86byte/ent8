#include "../Core/ent8_engine.hpp"
#include "bb_driver.hpp"
#include <random>
#include <algorithm>
static bool is_jmp_conditional(ZydisDecodedInstruction instr) {
    switch (instr.mnemonic) {
        case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_JB:    case ZYDIS_MNEMONIC_JBE:
        case ZYDIS_MNEMONIC_JCXZ: case ZYDIS_MNEMONIC_JECXZ: case ZYDIS_MNEMONIC_JKNZD:
        case ZYDIS_MNEMONIC_JKZD: case ZYDIS_MNEMONIC_JL:    case ZYDIS_MNEMONIC_JLE:
        case ZYDIS_MNEMONIC_JNB:  case ZYDIS_MNEMONIC_JNL:   case ZYDIS_MNEMONIC_JNLE:
        case ZYDIS_MNEMONIC_JNO:  case ZYDIS_MNEMONIC_JNP:   case ZYDIS_MNEMONIC_JNS:
        case ZYDIS_MNEMONIC_JNZ:  case ZYDIS_MNEMONIC_JO:    case ZYDIS_MNEMONIC_JP:
        case ZYDIS_MNEMONIC_JRCXZ:case ZYDIS_MNEMONIC_JS:    case ZYDIS_MNEMONIC_JZ:
            return true;
        default: return false;
    }
}
static std::vector<uint8_t> enc_push(int i) {
    if (i < 8) return { (uint8_t)(0x50 + i) };
    return { 0x41, (uint8_t)(0x50 + i - 8) };
}
static std::vector<uint8_t> enc_pop(int i) {
    if (i < 8) return { (uint8_t)(0x58 + i) };
    return { 0x41, (uint8_t)(0x58 + i - 8) };
}
static std::vector<uint8_t> enc_mov32(int i, uint32_t v) {
    std::vector<uint8_t> o;
    if (i >= 8) o.push_back(0x41);
    o.push_back((uint8_t)(0xB8 + (i & 7)));
    o.push_back(v); o.push_back(v>>8); o.push_back(v>>16); o.push_back(v>>24);
    return o;
}
static std::vector<uint8_t> enc_cmp32(int i, uint32_t v) {
    std::vector<uint8_t> o;
    if (i >= 8) o.push_back(0x41);
    o.push_back(0x81);
    o.push_back((uint8_t)(0xF8 + (i & 7)));
    o.push_back(v); o.push_back(v>>8); o.push_back(v>>16); o.push_back(v>>24);
    return o;
}
bool obfuscator::flatten_control_flow(
        std::vector<obfuscator::function_t>::iterator& func)
{
    struct block_t {
        int block_id;
        std::vector<obfuscator::instruction_t> instructions;
        int next_block;
        int dst_block = -1;
    };
    std::vector<block_t> blocks;
    int block_iterator = 0;
    FuncBlockView view = build_block_view(func->func_id);
    if (view.valid && view.blocks.size() >= 2) {
        std::vector<const ObfBlock*> ordered;
        ordered.reserve(view.blocks.size());
        for (const auto& ob : view.blocks)
            if (ob.first_slot >= 0 && ob.first_slot < (int)func->instructions.size())
                ordered.push_back(&ob);
        std::sort(ordered.begin(), ordered.end(),
                  [](const ObfBlock* a, const ObfBlock* b){
                      return a->first_slot < b->first_slot; });
        for (const auto* ob : ordered) {
            block_t blk;
            blk.block_id = block_iterator++;
            for (int s = ob->first_slot;
                 s <= ob->last_slot && s < (int)func->instructions.size(); ++s)
                blk.instructions.push_back(func->instructions[s]);
            if (!blk.instructions.empty())
                blocks.push_back(std::move(blk));
        }
    }
    if (blocks.size() < 2) {
        blocks.clear();
        block_iterator = 0;
        std::vector<int> block_starts;
        for (auto ins = func->instructions.begin();
             ins != func->instructions.end(); ins++)
        {
            if (is_jmp_conditional(ins->zyinstr.info) ||
                (ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JMP &&
                 ins->zyinstr.info.raw.imm->size == 8))
            {
                if (ins->relative.target_func_id == func->func_id)
                    block_starts.push_back(ins->relative.target_inst_id);
            }
        }
        block_t block;
        for (auto ins = func->instructions.begin();
             ins != func->instructions.end(); ins++)
        {
            block.instructions.push_back(*ins);
            auto next = ins + 1;
            if (next != func->instructions.end()) {
                if (std::find(block_starts.begin(), block_starts.end(),
                              next->inst_id) != block_starts.end())
                {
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
            if (ins->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_RET ||
                (ins->isjmpcall &&
                 ins->zyinstr.info.mnemonic != ZYDIS_MNEMONIC_CALL))
            {
                block.block_id = block_iterator++;
                blocks.push_back(block);
                block.instructions.clear();
            }
        }
    }
    if (blocks.size() < 2) return false;
    for (auto cur = blocks.begin(); cur != blocks.end(); cur++) {
        auto& last = cur->instructions.back();
        cur->next_block = cur->block_id + 1;
        if (last.isjmpcall && is_jmp_conditional(last.zyinstr.info)) {
            for (auto cur2 = blocks.begin(); cur2 != blocks.end(); cur2++) {
                if (cur2->instructions.front().inst_id ==
                    last.relative.target_inst_id)
                {
                    cur->dst_block = cur2->block_id;
                    break;
                }
            }
        }
    }
    int disp_idx = 0;
    if (view.valid) {
        ZydisRegister dr = view.most_dead_reg(true);
        if (dr != ZYDIS_REGISTER_NONE) {
            int idx = RegSet::reg_to_idx(dr);
            if (idx > 0 && idx != 4) disp_idx = idx;
        }
    }
    auto rng = std::default_random_engine{};
    std::shuffle(blocks.begin(), blocks.end(), rng);
    int first_inst_id = func->instructions.begin()->inst_id;
    int new_id        = this->instruction_id++;
    func->instructions.begin()->inst_id              = new_id;
    func->instructions.begin()->is_first_instruction = false;
    instruction_t push_disp{};
    push_disp.load(func->func_id, enc_push(disp_idx));
    push_disp.inst_id              = first_inst_id;
    push_disp.is_first_instruction = false;
    auto it = func->instructions.insert(func->instructions.begin(), push_disp);
    instruction_t push_f{};
    push_f.load(func->func_id, { 0x66, 0x9C });
    it = func->instructions.insert(it + 1, push_f);
    instruction_t mov_disp_0{};
    mov_disp_0.load(func->func_id, enc_mov32(disp_idx, 0));
    it = func->instructions.insert(it + 1, mov_disp_0);
    for (auto cur = blocks.begin(); cur != blocks.end(); cur++) {
        instruction_t cmp_disp{};
        cmp_disp.load(func->func_id, enc_cmp32(disp_idx, cur->block_id));
        uint8_t jne_ofs = 2 + (disp_idx < 8 ? 1 : 2) + 5;
        instruction_t jne{};
        jne.load(func->func_id, { 0x75, jne_ofs });
        instruction_t pop_f{};
        pop_f.load(func->func_id, { 0x66, 0x9D });
        instruction_t pop_disp{};
        pop_disp.load(func->func_id, enc_pop(disp_idx));
        instruction_t jmp{};
        jmp.load(func->func_id, { 0xE9, 0x00, 0x00, 0x00, 0x00 });
        jmp.relative.target_func_id = func->func_id;
        jmp.relative.target_inst_id = cur->block_id == 0
                                      ? new_id
                                      : cur->instructions.front().inst_id;
        it = func->instructions.insert(it + 1,
                                       { cmp_disp, jne, pop_f, pop_disp, jmp });
        it = it + 4;
    }
    for (auto inst = func->instructions.begin(); inst != it + 1; inst++) {
        if (inst->zyinstr.info.mnemonic == ZYDIS_MNEMONIC_JNZ) {
            auto dst = inst + 4;
            inst->relative.target_func_id = func->func_id;
            inst->relative.target_inst_id = dst->inst_id;
        }
    }
    for (auto cur = blocks.begin(); cur != blocks.end() - 1; cur++) {
        auto last_instruction = std::find_if(
                func->instructions.begin(), func->instructions.end(),
                [&](obfuscator::instruction_t x){
                    return x.inst_id == (cur->instructions.end()-1)->inst_id; });
        auto next_block = std::find_if(blocks.begin(), blocks.end(),
                                       [&](const block_t b){ return b.block_id == cur->next_block; });
        if (next_block == blocks.end()) continue;
        if (is_jmp_conditional(last_instruction->zyinstr.info) &&
            cur->dst_block != -1)
        {
            auto dst_block = std::find_if(blocks.begin(), blocks.end(),
                                          [&](const block_t b){ return b.block_id == cur->dst_block; });
            {
                instruction_t pr{}; pr.load(func->func_id, enc_push(disp_idx));
                instruction_t pf{}; pf.load(func->func_id, { 0x66, 0x9C });
                instruction_t mv{}; mv.load(func->func_id,
                                            enc_mov32(disp_idx, next_block->block_id));
                instruction_t jm{}; jm.load(func->func_id,
                                            { 0xE9, 0x00, 0x00, 0x00, 0x00 });
                jm.relative.target_func_id = func->func_id;
                jm.relative.target_inst_id =
                        (func->instructions.begin() + 3)->inst_id;
                last_instruction = func->instructions.insert(
                        last_instruction + 1, { pr, pf, mv, jm });
                last_instruction = last_instruction + 3;
            }
            {
                instruction_t pr{}; pr.load(func->func_id, enc_push(disp_idx));
                instruction_t pf{}; pf.load(func->func_id, { 0x66, 0x9C });
                instruction_t mv{}; mv.load(func->func_id,
                                            enc_mov32(disp_idx, dst_block->block_id));
                instruction_t jm{}; jm.load(func->func_id,
                                            { 0xE9, 0x00, 0x00, 0x00, 0x00 });
                jm.relative.target_func_id = func->func_id;
                jm.relative.target_inst_id =
                        (func->instructions.begin() + 3)->inst_id;
                last_instruction = func->instructions.insert(
                        last_instruction + 1, { pr, pf, mv, jm });
                last_instruction = last_instruction + 3;
            }
            last_instruction = last_instruction - 8;
            last_instruction->relative.target_inst_id =
                    (last_instruction + 5)->inst_id;
        } else {
            instruction_t pr{}; pr.load(func->func_id, enc_push(disp_idx));
            instruction_t pf{}; pf.load(func->func_id, { 0x66, 0x9C });
            instruction_t mv{}; mv.load(func->func_id,
                                        enc_mov32(disp_idx, next_block->block_id));
            instruction_t jm{}; jm.load(func->func_id,
                                        { 0xE9, 0x00, 0x00, 0x00, 0x00 });
            jm.relative.target_func_id = func->func_id;
            jm.relative.target_inst_id =
                    (func->instructions.begin() + 3)->inst_id;
            auto iit = func->instructions.insert(
                    last_instruction + 1, { pr, pf, mv, jm });
            iit = iit + 3;
        }
    }
    return true;
}
