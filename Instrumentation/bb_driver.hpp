#pragma once
#pragma once
#include "../Materialization/semantic_bridge.hpp"
#include <vector>
#include <unordered_map>
using namespace std;
struct ObfBlock {
    int  bb_id          = -1;
    bool is_merge       = false;
    bool is_loop_header = false;
    bool is_loop_body   = false;
    int  loop_depth     = 0;
    RegSet live_in;
    RegSet live_out;
    RegSet dead_at_entry;
    int first_slot = -1;
    int last_slot  = -1;
    vector<int> succs;
    vector<int> preds;
};
struct FuncBlockView {
    bool valid = false;
    vector<ObfBlock>       blocks;
    unordered_map<int,int> id_to_idx;
    vector<int>            slot_to_bb;
    const ObfBlock* find(int bb_id) const {
        auto it = id_to_idx.find(bb_id);
        return (it == id_to_idx.end()) ? nullptr : &blocks[it->second];
    }
    const ObfBlock* find_by_slot(int s) const {
        if (s >= 0 && s < (int)slot_to_bb.size()) {
            int bid = slot_to_bb[s];
            if (bid >= 0)
                return find(bid);
        }
        return nullptr;
    }
    ZydisRegister dead_entry_reg(bool skip_rsp = true) const {
        if (blocks.empty())
            return ZYDIS_REGISTER_NONE;
        for (const auto& b : blocks)
            if (b.preds.empty())
                return b.dead_at_entry.first64(skip_rsp);
        return blocks[0].dead_at_entry.first64(skip_rsp);
    }
    ZydisRegister most_dead_reg(bool skip_rsp = true) const {
        if (blocks.empty())
            return ZYDIS_REGISTER_NONE;
        uint32_t counts[16] = {};
        for (const auto& b : blocks)
            for (int i = 0; i < 16; ++i)
                if ((b.dead_at_entry.bits >> i) & 1)
                    ++counts[i];
        int best = -1; uint32_t best_count = 0;
        for (int i = 0; i < 16; ++i) {
            if (skip_rsp && i == 4)
                continue;
            if (counts[i] > best_count) { best_count = counts[i]; best = i; }
        }
        return (best >= 0) ? RegSet::idx_to_reg64(best) : ZYDIS_REGISTER_NONE;
    }
};