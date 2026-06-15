#include "../Core/ent8_engine.hpp"
#include <algorithm>
bool obfuscator::obfuscate_iat_call(
        std::vector<obfuscator::function_t>::iterator& func,
        std::vector<obfuscator::instruction_t>::iterator& instruction)
{
    const auto& raw = instruction->raw_bytes;
    if (raw.empty()) return false;
    int      fid        = func->func_id;
    int      orig_id    = instruction->inst_id;
    uint64_t iat_slot_va = 0;
    auto* buf = pe->buffer()->data();
    uint32_t bufsz = (uint32_t)pe->buffer()->size();
    auto make = [&](std::vector<uint8_t> bytes) {
        instruction_t i{};
        i.load(fid, bytes);
        i.relative.target_inst_id = -1;
        return i;
    };
    auto make_rip = [&](std::vector<uint8_t> bytes, uint64_t target_va) {
        instruction_t i{};
        i.load(fid, bytes);
        i.location_of_data = target_va;
        i.relative.target_inst_id = -1;
        return i;
    };
    if (raw[0] == 0xE8 && raw.size() >= 5 && instruction->isjmpcall
        && instruction->relative.target_inst_id == -1
        && instruction->runtime_address != 0)
    {
        int32_t rel = *(int32_t*)(&raw[1]);
        uint64_t tgt = instruction->runtime_address + 5 + (int64_t)rel;
        uint32_t tgt_rva = (uint32_t)(tgt - (uint64_t)buf);
        if (tgt_rva + 6 > bufsz) return false;
        if (buf[tgt_rva] == 0xFF && buf[tgt_rva + 1] == 0x25) {
            int32_t stub_disp = *(int32_t*)(buf + tgt_rva + 2);
            iat_slot_va = tgt + 6 + (int64_t)stub_disp;
        }
        else if (buf[tgt_rva] == 0x48 && (buf[tgt_rva + 1] == 0x8B || buf[tgt_rva + 1] == 0xA1)) {
            iat_slot_va = tgt;
        }
        else {
            uint32_t ptr_rva = tgt_rva;
            if (ptr_rva + 8 <= bufsz) {
                uint64_t possible_iat = *(uint64_t*)(buf + ptr_rva);
                if (possible_iat != 0) {
                    iat_slot_va = possible_iat;
                }
            }
        }
        if (iat_slot_va == 0) return false;
        uint32_t slot_rva = (uint32_t)(iat_slot_va - (uint64_t)buf);
        if (slot_rva + 8 > bufsz) return false;
        std::vector<instruction_t> seq;
        if (rand() % 2 == 0) {
            auto mov = make_rip({0x4C, 0x8B, 0x15, 0x00,0x00,0x00,0x00}, iat_slot_va);
            auto call = make({0x41, 0xFF, 0xD2});
            mov.inst_id = orig_id;
            seq = {mov, call};
        } else {
            auto lea = make_rip({0x4C, 0x8D, 0x1D, 0x00,0x00,0x00,0x00}, iat_slot_va);
            auto deref = make({0x4D, 0x8B, 0x1B});
            auto call = make({0x41, 0xFF, 0xD3});
            lea.inst_id = orig_id;
            seq = {lea, deref, call};
        }
        instruction = func->instructions.erase(instruction);
        for (auto& ins : seq) {
            instruction = func->instructions.insert(instruction, ins);
            ++instruction;
        }
        instruction -= 1;
        return true;
    }
    if (raw.size() >= 6 && raw[0] == 0xFF && raw[1] == 0x15
        && instruction->relative.size == 32
        && instruction->relative.target_inst_id == -1)
    {
        iat_slot_va = instruction->runtime_address
                      + (uint64_t)((int32_t)(*(uint32_t*)(&raw[instruction->relative.offset])))
                      + instruction->zyinstr.info.length;
        std::vector<instruction_t> seq;
        if (rand() % 2 == 0) {
            auto mov = make_rip({0x4C, 0x8B, 0x15, 0x00,0x00,0x00,0x00}, iat_slot_va);
            auto call = make({0x41, 0xFF, 0xD2});
            mov.inst_id = orig_id;
            seq = {mov, call};
        } else {
            auto lea = make_rip({0x4C, 0x8D, 0x1D, 0x00,0x00,0x00,0x00}, iat_slot_va);
            auto deref = make({0x4D, 0x8B, 0x1B});
            auto call = make({0x41, 0xFF, 0xD3});
            lea.inst_id = orig_id;
            seq = {lea, deref, call};
        }
        instruction = func->instructions.erase(instruction);
        for (auto& ins : seq) {
            instruction = func->instructions.insert(instruction, ins);
            ++instruction;
        }
        instruction -= 1;
        return true;
    }
    return false;
}
