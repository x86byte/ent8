/* ###
 * IP: ent8
 * Copyright (c) 2026 x86byte
 *
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * You may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.gnu.org/licenses/agpl-3.0.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "ent8/Core/Ent8Engine.hpp"
#include "ent8/Analysis/BasicBlockDriver.hpp"
#include <algorithm>

using namespace std;

FuncBlockView Ent8Engine::build_block_view(int unit_id) {
    FuncBlockView view;
    const CodeUnit* fn_ptr = nullptr;
    size_t fidx = find_func_idx(unit_id);
    if (fidx < functions.size())
        fn_ptr = &functions[fidx];
    if (!fn_ptr || fn_ptr->has_pass(CodeUnit::kSkipUnsafe))
        return view;
    const CodeUnit& fn = *fn_ptr;
    const int n = (int)fn.instructions.size();
    if (n == 0)
        return view;
    const FuncAnalysis* fa_ptr = get_active_fa(unit_id);
    if (!fa_ptr)
        return view;
    const FuncAnalysis& fa = *fa_ptr;
    if (!fa.valid || fa.blocks.empty())
        return view;
    const uint64_t buf_base = (uint64_t)pe->buffer()->data();
    unordered_map<uint64_t, int> ra_to_slot;
    ra_to_slot.reserve(n);
    for (int s = 0; s < n; ++s)
        ra_to_slot[fn.instructions[s].orig_va] = s;
    vector<pair<uint64_t, int>> sorted_starts;
    sorted_starts.reserve(fa.blocks.size());
    for (const auto& bb : fa.blocks) {
        uint64_t va = buf_base + bb.start_rva;
        if (ra_to_slot.count(va))
            sorted_starts.push_back({va, bb.id});
    }
    if (sorted_starts.empty())
        return view;
    sort(sorted_starts.begin(), sorted_starts.end());
    unordered_map<int, const BBInfo*> bbid_to_info;
    for (const auto& bb : fa.blocks)
        bbid_to_info[bb.id] = &bb;
    static constexpr uint32_t ALL_GPR_NO_RSP = 0xFFEFu;
    view.blocks.reserve(sorted_starts.size());
    view.slot_to_bb.assign(n, -1);
    for (int i = 0; i < (int)sorted_starts.size(); ++i) {
        auto [va, bid] = sorted_starts[i];
        int first_slot = ra_to_slot.at(va);
        int last_slot;
        if (i + 1 < (int)sorted_starts.size()) {
            int next_first = ra_to_slot.at(sorted_starts[i + 1].first);
            last_slot = next_first - 1;
        } else {
            last_slot = n - 1;
        }
        if (last_slot < first_slot)
            last_slot = first_slot;
        const BBInfo* bb = bbid_to_info.count(bid) ? bbid_to_info.at(bid) : nullptr;
        RegSet live_in, live_out, dead_entry;
        if (bb) {
            live_in = bb->live_in;
            live_out = bb->live_out;
        }
        dead_entry.bits = ALL_GPR_NO_RSP & ~live_in.bits;
        ObfBlock ob;
        ob.bb_id = bid;
        ob.is_merge = bb ? (bb->preds.size() >= 2) : false;
        ob.is_loop_header = bb ? bb->is_loop_header : false;
        ob.is_loop_body = bb ? bb->is_loop_body : false;
        ob.loop_depth = bb ? bb->loop_depth : 0;
        ob.live_in = live_in;
        ob.live_out = live_out;
        ob.dead_at_entry = dead_entry;
        ob.succs = bb ? bb->succs : vector<int>{};
        ob.preds = bb ? bb->preds : vector<int>{};
        ob.first_slot = first_slot;
        ob.last_slot = last_slot;
        for (int s = first_slot; s <= last_slot; ++s)
            view.slot_to_bb[s] = bid;
        view.id_to_idx[bid] = (int)view.blocks.size();
        view.blocks.push_back(move(ob));
    }
    view.valid = !view.blocks.empty();
    return view;
}