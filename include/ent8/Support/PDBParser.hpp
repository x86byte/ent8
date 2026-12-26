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
#include "ent8/BinaryFormat/PEParser.hpp"
#include <cstdint>
#include <string>
#include <vector>

using namespace std;

class PdbReader {
  public:
    struct FuncInfo {
        uint32_t offset = 0;
        uint32_t code_size = 0;
        string name;
    };

    struct EhFrameFde {
        uint32_t begin_rva = 0;
        uint32_t end_rva = 0;
        bool has_lsda = false;
        bool has_personality = false;
    };

    static bool parse_eh_frame(PeFile* pe, vector<EhFrameFde>& out_fdes, bool& out_has_dwarf_eh);

    explicit PdbReader(PeFile* pe);
    vector<FuncInfo> enumerate_functions();
    bool used_pdb() const;
    const string& source_label() const;

  private:
    PeFile* pe_;
    bool used_pdb_ = false;
    string source_label_ = "none";
};
