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

#include "ent8/Core/Ent8Pack.hpp"
#include <cstring>
#include <limits>

using namespace std;

namespace ent8::pack {

    namespace {

        constexpr size_t kMinMatch = 4u;
        constexpr size_t kMaxDistance = 65535u;
        constexpr size_t kLastLiterals = 5u;
        constexpr size_t kMFLimit = 12u;
        constexpr size_t kHashLog = 14u;
        constexpr size_t kHashSize = 1u << kHashLog;
        constexpr uint32_t kHashPrime = 2654435761u;

        uint32_t read_u32_le(const uint8_t* p) {
            uint32_t v = 0u;
            memcpy(&v, p, sizeof(v));
            return v;
        }

        void write_u32_le(uint8_t* p, uint32_t v) {
            memcpy(p, &v, sizeof(v));
        }

        uint32_t hash_u32(uint32_t v) {
            return (v * kHashPrime) >> (32u - static_cast<uint32_t>(kHashLog));
        }

        uint32_t rotl32(uint32_t x, uint8_t r) {
            return (r == 0u) ? x : ((x << r) | (x >> (32u - r)));
        }

        void emit_ext_len(vector<uint8_t>& out, size_t extra) {
            while (extra >= 255u) {
                out.push_back(0xFFu);
                extra -= 255u;
            }
            out.push_back(static_cast<uint8_t>(extra));
        }

        void emit_literals_tail(vector<uint8_t>& out, const uint8_t* anchor, size_t lit_len) {
            const uint8_t token = (lit_len >= 15u) ? 0xF0u : static_cast<uint8_t>(lit_len << 4u);
            out.push_back(token);
            if (lit_len >= 15u)
                emit_ext_len(out, lit_len - 15u);
            out.insert(out.end(), anchor, anchor + lit_len);
        }

    } // namespace

    bool lz4_compress_block(const uint8_t* src, size_t src_len, vector<uint8_t>& out) {
        out.clear();
        if (!src || src_len == 0u || src_len > static_cast<size_t>((numeric_limits<uint32_t>::max)()))
            return false;
        if (src_len <= kMFLimit)
            return false;

        out.reserve(src_len);
        vector<uint32_t> table(kHashSize, 0u);

        const size_t limit = src_len - kMFLimit;
        const size_t match_end = src_len - kLastLiterals;
        size_t anchor = 0u;
        size_t pos = 0u;

        // Seed slot 0 so stored index 0 unambiguously means "unset" on the first probe.
        table[hash_u32(read_u32_le(src))] = 0u;
        pos = 1u;

        while (pos <= limit) {
            size_t ref = 0u;
            size_t step = 1u;
            size_t miss_budget = 64u;
            bool matched = false;

            while (pos <= limit) {
                const uint32_t cur_seq = read_u32_le(src + pos);
                const uint32_t h = hash_u32(cur_seq);
                const uint32_t cand = table[h];
                table[h] = static_cast<uint32_t>(pos);

                if (cand < pos && (pos - cand) <= kMaxDistance && (cand != 0u || pos <= kMaxDistance) &&
                    read_u32_le(src + cand) == cur_seq) {
                    ref = cand;
                    matched = true;
                    break;
                }

                const size_t adv = step;
                if (++miss_budget >= 64u + 64u) {
                    step = 1u + ((miss_budget - 64u) >> 6u);
                }
                if (pos + adv > limit)
                    break;
                pos += adv;
            }

            if (!matched)
                break;

            while (pos > anchor && ref > 0u && src[pos - 1u] == src[ref - 1u]) {
                --pos;
                --ref;
            }

            const size_t lit_len = pos - anchor;
            const size_t dist = pos - ref;
            if (dist == 0u || dist > kMaxDistance) {
                ++pos;
                continue;
            }

            size_t match_len = kMinMatch;
            while (pos + match_len < match_end && src[ref + match_len] == src[pos + match_len])
                ++match_len;

            const size_t m_extra_base = match_len - kMinMatch;
            const uint8_t lit_nib = (lit_len >= 15u) ? 15u : static_cast<uint8_t>(lit_len);
            const uint8_t mat_nib = (m_extra_base >= 15u) ? 15u : static_cast<uint8_t>(m_extra_base);
            out.push_back(static_cast<uint8_t>((lit_nib << 4u) | mat_nib));
            if (lit_len >= 15u)
                emit_ext_len(out, lit_len - 15u);
            if (lit_len > 0u)
                out.insert(out.end(), src + anchor, src + pos);

            out.push_back(static_cast<uint8_t>(dist & 0xFFu));
            out.push_back(static_cast<uint8_t>((dist >> 8u) & 0xFFu));
            if (m_extra_base >= 15u)
                emit_ext_len(out, m_extra_base - 15u);

            pos += match_len;
            anchor = pos;
            if (out.size() >= src_len) {
                out.clear();
                return false;
            }
            if (pos <= limit && pos >= 2u) {
                table[hash_u32(read_u32_le(src + pos - 2u))] = static_cast<uint32_t>(pos - 2u);
            }
        }

        const size_t tail_lits = src_len - anchor;
        emit_literals_tail(out, src + anchor, tail_lits);
        if (out.size() >= src_len) {
            out.clear();
            return false;
        }
        return true;
    }

    bool lz4_decompress_block(const uint8_t* src, size_t src_len, uint8_t* dst, size_t dst_cap, size_t& out_len) {
        out_len = 0u;
        if (!src || !dst || src_len == 0u)
            return false;

        size_t sp = 0u;
        size_t dp = 0u;
        while (sp < src_len) {
            const uint8_t token = src[sp++];
            size_t lit_len = static_cast<size_t>(token >> 4u);
            if (lit_len == 15u) {
                for (;;) {
                    if (sp >= src_len)
                        return false;
                    const uint8_t b = src[sp++];
                    if (lit_len > (numeric_limits<size_t>::max)() - b)
                        return false;
                    lit_len += b;
                    if (b != 255u)
                        break;
                }
            }
            if (lit_len > src_len - sp || lit_len > dst_cap - dp)
                return false;
            if (lit_len > 0u) {
                memcpy(dst + dp, src + sp, lit_len);
                sp += lit_len;
                dp += lit_len;
            }
            if (sp == src_len)
                break;

            if (src_len - sp < 2u)
                return false;
            const size_t dist = static_cast<size_t>(src[sp]) | (static_cast<size_t>(src[sp + 1u]) << 8u);
            sp += 2u;
            if (dist == 0u || dist > dp)
                return false;

            size_t match_len = static_cast<size_t>(token & 0x0Fu);
            if (match_len == 15u) {
                for (;;) {
                    if (sp >= src_len)
                        return false;
                    const uint8_t b = src[sp++];
                    if (match_len > (numeric_limits<size_t>::max)() - b)
                        return false;
                    match_len += b;
                    if (b != 255u)
                        break;
                }
            }
            if (match_len > (numeric_limits<size_t>::max)() - kMinMatch)
                return false;
            match_len += kMinMatch;
            if (match_len > dst_cap - dp)
                return false;

            size_t mp = dp - dist;
            for (size_t i = 0u; i < match_len; ++i)
                dst[dp++] = dst[mp++];
        }

        out_len = dp;
        return true;
    }

    void stream_xor_arx(uint8_t* data, size_t len, uint32_t seed, uint32_t ks_mul, uint32_t ks_add, uint8_t ks_rot) {
        if (!data || len == 0u)
            return;
        uint32_t st = seed;
        size_t pos = 0u;
        while (pos + 4u <= len) {
            st = rotl32(st * ks_mul + ks_add, ks_rot);
            write_u32_le(data + pos, read_u32_le(data + pos) ^ st);
            pos += 4u;
        }
        if (pos < len) {
            st = rotl32(st * ks_mul + ks_add, ks_rot);
            uint32_t shift = 0u;
            while (pos < len) {
                data[pos++] ^= static_cast<uint8_t>(st >> shift);
                shift += 8u;
            }
        }
    }

} // namespace ent8::pack
