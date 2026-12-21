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

// =====================================================================
//  ent8_Macros.hpp — centralised macros for the entire project
// =====================================================================

// ── Logging prefixes ────────────────────────────────────────────────
//  Usage: printf(MACRO "message %d\n", value);
#define MSG_INFO "[*] "
#define MSG_SUCCESS "[+] "
#define MSG_ERROR "[!] "
#define MSG_WARN "[warn] "
#define MSG_ERR_FATAL "[error] "
#define MSG_DBG "[dbg] "
#define MSG_ENT8 "[ent8] "
#define MSG_EP_FOCUS "[EP-FOCUS] "
#define MSG_EP_FALL "[EP-FALLBACK] "
#define MSG_PATCH_VM "[patch_vmcode] "
#define MSG_CFG "[CFG] "
#define MSG_SSA "[SSA] "
#define MSG_CRYPTO "  [CRYPTO]"
#define MSG_SKIPPED "[SKIPPED] "

// ── println (printf + newline) ─────────────────────────────────────
#define println(fmt, ...) printf(fmt "\n", ##__VA_ARGS__)

// ── Combined status macros (prefix + common one-liners) ─────────────
#define LOG_INFO(fmt, ...) printf(MSG_INFO fmt, ##__VA_ARGS__)
#define LOG_SUCCESS(fmt, ...) printf(MSG_SUCCESS fmt, ##__VA_ARGS__)
#define LOG_WARN(fmt, ...) printf(MSG_WARN fmt, ##__VA_ARGS__)
#define LOG_ERROR(fmt, ...) printf(MSG_ERROR fmt, ##__VA_ARGS__)
#define LOG_FATAL(fmt, ...) fprintf(stderr, MSG_ERR_FATAL fmt, ##__VA_ARGS__)
#define LOG_DBG(fmt, ...) ((void)0)

#include <stdint.h>
#include <intrin.h>

static inline uint64_t ent8_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

static inline uint64_t ent8_rand64() {
    static volatile long long g_seed_seq = 0;
    thread_local uint64_t s = 0;
    if (s == 0) {
        long long seq = _InterlockedIncrement64(&g_seed_seq);
        uint64_t seed =
            __rdtsc() ^ ((uint64_t)(uintptr_t)&s * 0xD6E8FEB86659FD93ULL) ^ ((uint64_t)seq * 0x9E3779B97F4A7C15ULL);
        s = ent8_splitmix64(seed);
        if (s == 0) s = 0x9E3779B97F4A7C15ULL;
    }
    s ^= s >> 12;
    s ^= s << 25;
    s ^= s >> 27;
    return s * 0x2545F4914F6CDD1DULL;
}

static inline uint32_t ent8_rand32() {
    return (uint32_t)(ent8_rand64() >> 32);
}

struct Ent8FastRng {
    using result_type = uint32_t;

    static constexpr uint32_t min() { return 0u; }

    static constexpr uint32_t max() { return 0xFFFFFFFFu; }

    uint32_t operator()() const { return ent8_rand32(); }
};

// ── Obfuscation probability gates ──────────────────────────────────
//  OBF_GATE(n) → true with 1/n probability   (thread-local fast PRNG)
#define OBF_GATE(n) ((ent8_rand32() % (uint32_t)(n)) == 0u)

// ── CFG / SSA skip thresholds ──────────────────────────────────────
#define CFG_MAX_FUNC_BYTES (32u * 1024) // 32 KB
#define CFG_MAX_INSTRUCTIONS 30000
#define SSA_MAX_BLOCKS 2000
#define WIDEN_MAX_PASSES 8192
#define FN_SIZE_SKIP_THRESHOLD 32768 // skip functions larger than this
#define BB_COUNT_SKIP_THRESHOLD 2000 // skip CFGs with more blocks

// ── PE layout constants ────────────────────────────────────────────
#define PE_HEADER_CAP 0x1000u             // default header size cap
#define PE_MIN_RAW_SIZE 512u              // minimum raw section size
#define PE_TEXTX_SIZE 64'000'000u         // .textx section (64 MB)
#define PE_NDATA_SIZE 65536u              // .ndata key, seal & descriptor store (64 KB)
#define PE_NDATA_SEAL_OFFSET 256u         // Ent8SealHeader base offset in .ndata
#define PE_NDATA_INIT_FLAG_OFF 352u       // atomic init state (0=uninit, 2=busy, 1=done)
#define PE_NDATA_STRIKE_OFF 356u          // tamper strike counter
#define PE_NDATA_CHK_CTR_OFF 360u         // periodic full-code check counter
#define PE_NDATA_TABLES_OFFSET 384u       // hidden IAT + encrypted string tables
#define ENT8_TAMPER_COOKIE_OK 0x45384F4Bu // clean seal cookie ('E8OK')
#define PE_RSDATA_INIT 65536u             // .rsdata initial size (64 KB)
#define PE_RSDATA_ENTRY_SIZE 12u          // bytes per .pdata entry
#define PE_RSDATA_OVERHEAD (64u + 8192u)  // entry stub + resolver + UNWIND_INFO margin

// ── DllCharacteristics flags (for clearing during sanitisation) ─────
#define DLLCHAR_CLEAR (0x0080u | 0x4000u | 0x0200u | 0x0040u | 0x0020u)
//   HIGH_ENTROPY_VA  |  (reserved)   | DYNAMIC_BASE  | FORCE_INTEGRITY | NX_COMPAT

// ── Unwind flags ───────────────────────────────────────────────────
#ifndef UNW_FLAG_NHANDLER
#define UNW_FLAG_NHANDLER 0x0
#endif
#ifndef UNW_FLAG_EHANDLER
#define UNW_FLAG_EHANDLER 0x1
#endif
#ifndef UNW_FLAG_UHANDLER
#define UNW_FLAG_UHANDLER 0x2
#endif
#ifndef UNW_FLAG_CHAININFO
#define UNW_FLAG_CHAININFO 0x4
#endif

// ── Progress reporting ─────────────────────────────────────────────
#define PROGRESS_LOG_INTERVAL 100

// ── Misc helpers ───────────────────────────────────────────────────
#define SAFE_DELETE(p)                                                                                                 \
    do {                                                                                                               \
        if (p) {                                                                                                       \
            delete (p);                                                                                                \
            (p) = nullptr;                                                                                             \
        }                                                                                                              \
    } while (0)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
