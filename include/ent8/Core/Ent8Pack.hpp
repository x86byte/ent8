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

#include <cstddef>
#include <cstdint>
#include <vector>

using namespace std;

namespace ent8::pack {

    // Raw LZ4 block compression (no frame header).
    // Returns true and writes compressed bytes to |out| only if output is strictly smaller than |src_len|.
    bool lz4_compress_block(const uint8_t* src, size_t src_len, vector<uint8_t>& out);

    // Bounds-checked raw LZ4 block decompression for verification and unit tests.
    bool lz4_decompress_block(const uint8_t* src, size_t src_len, uint8_t* dst, size_t dst_cap, size_t& out_len);

    // Symmetric 32-bit word ARX+odd-multiplier stream cipher (with 0..3 byte tail).
    void stream_xor_arx(uint8_t* data, size_t len, uint32_t seed, uint32_t ks_mul, uint32_t ks_add, uint8_t ks_rot);

} // namespace ent8::pack
