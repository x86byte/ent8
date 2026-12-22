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

#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <Zydis/Zydis.h>

using namespace std;

struct RegSet {
    uint32_t bits = 0;
    static int reg_to_idx(ZydisRegister r);
    static ZydisRegister idx_to_reg64(int idx);

    void add(ZydisRegister r) {
        int i = reg_to_idx(r);
        if (i >= 0)
            bits |= (1u << i);
    }

    void remove(ZydisRegister r) {
        int i = reg_to_idx(r);
        if (i >= 0)
            bits &= ~(1u << i);
    }

    bool contains(ZydisRegister r) const {
        int i = reg_to_idx(r);
        return i >= 0 && (bits >> i & 1);
    }

    bool empty() const { return bits == 0; }

    void unionWith(const RegSet& o) { bits |= o.bits; }

    void subtractWith(const RegSet& o) { bits &= ~o.bits; }

    bool operator==(const RegSet& o) const { return bits == o.bits; }

    bool operator!=(const RegSet& o) const { return bits != o.bits; }

    ZydisRegister first64(bool skip_rsp = true) const;
    vector<ZydisRegister> all64(bool skip_rsp = true) const;
};

struct InstrInfo {
    uint64_t rva = 0;
    RegSet use_set;
    RegSet def_set;
    RegSet live_in;
    RegSet live_out;
    RegSet dead_in;
    bool is_merge_point = false;
    bool is_loop_body = false;
    bool is_loop_header = false;
    int loop_depth = 0;
    bool is_crypto_const = false;
    int block_id = -1;
};

struct BBInfo {
    int id = -1;
    uint64_t start_rva = 0;
    uint64_t end_rva = 0;
    vector<int> succs;
    vector<int> preds;
    bool is_loop_header = false;
    bool is_loop_body = false;
    int loop_depth = 0;
    RegSet use_set;
    RegSet def_set;
    RegSet live_in;
    RegSet live_out;
    vector<uint64_t> instr_rvas;
};

struct ObfProfile {
    int intensity = 5;
    bool is_crypto_func = false;
    bool has_loops = false;
    bool has_merge_points = false;
    float complexity = 0.f;
    bool do_opaque_pred = true;
    bool do_dead_inject = true;
    bool do_loop_bogus = false;
    bool do_mov_extra_rounds = false;
    int opaque_every_n_merges = 3;
    int dead_inject_prob = 500;
    int loop_bogus_prob = 500;
};

struct FuncAnalysis {
    bool valid = false;
    string error;
    uint64_t base_rva = 0;
    size_t func_size = 0;
    vector<BBInfo> blocks;
    vector<InstrInfo> instrs;
    ObfProfile profile;
    int crypto_count = 0;
    int loop_count = 0;
    int merge_count = 0;
    int total_instrs = 0;

    const InstrInfo* get(uint64_t rva) const {
        auto it = lower_bound(instrs.begin(), instrs.end(), rva,
                              [](const InstrInfo& info, uint64_t v) { return info.rva < v; });
        return (it != instrs.end() && it->rva == rva) ? &(*it) : nullptr;
    }
};

FuncAnalysis analyze_function_ent8(const uint8_t* code, size_t size, uint64_t base_rva);
