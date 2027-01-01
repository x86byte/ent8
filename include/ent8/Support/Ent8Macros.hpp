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
//  Ent8Macros.hpp — centralised macros for the entire project
// =====================================================================

// ── Logging prefixes ────────────────────────────────────────────────
//  Usage: printf(MACRO "message %d\n", value);
#define MSG_INFO "[*] "
#define MSG_SUCCESS "[+] "
#define MSG_ERROR "[!] "
#define MSG_WARN "[warn] "
#define MSG_ERR_FATAL "[error] "
#define MSG_DBG "[dbg] "
#define MSG_EP_FOCUS "[EP-FOCUS] "
#define MSG_EP_FALL "[EP-FALLBACK] "
#define MSG_PATCH_VM "[patch_vmcode] "

// ── println (printf + newline) ─────────────────────────────────────
#define println(fmt, ...) printf(fmt "\n", ##__VA_ARGS__)

#include <stdint.h>
#ifdef _WIN32
#include <intrin.h>
#include <Windows.h>
#include <bcrypt.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>
#endif

static inline uint64_t ent8_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
}

inline volatile long long g_ent8_global_seed = 0;
inline volatile long long g_ent8_seed_seq = 0;
inline volatile long long g_ent8_seed_epoch = 0;

static inline void ent8_set_global_seed(uint64_t seed) {
    if (seed == 0)
        seed = 0x9E3779B97F4A7C15ULL;
    _InterlockedExchange64(&g_ent8_global_seed, (long long)seed);
    _InterlockedExchange64(&g_ent8_seed_seq, 0);
    _InterlockedIncrement64(&g_ent8_seed_epoch);
}

static inline bool ent8_is_deterministic() {
    return g_ent8_global_seed != 0;
}

static inline uint64_t ent8_os_seed64() {
    uint64_t v = 0;
#ifdef _WIN32
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&v), sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0 &&
        v != 0)
        return v;
#else
    if (getrandom(&v, sizeof(v), 0) == static_cast<ssize_t>(sizeof(v)) && v != 0)
        return v;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        const ssize_t n = read(fd, &v, sizeof(v));
        close(fd);
        if (n == static_cast<ssize_t>(sizeof(v)) && v != 0)
            return v;
    }
#endif
    return __rdtsc() ^ (static_cast<uint64_t>(reinterpret_cast<uintptr_t>(&v)) * 0xD6E8FEB86659FD93ULL);
}

static inline uint64_t ent8_rand64() {
    thread_local uint64_t s = 0;
    thread_local uint64_t seen_epoch = 0;
    const uint64_t epoch = (uint64_t)_InterlockedCompareExchange64(&g_ent8_seed_epoch, 0, 0);
    if (s == 0 || seen_epoch != epoch) {
        seen_epoch = epoch;
        const long long seq = _InterlockedIncrement64(&g_ent8_seed_seq);
        const uint64_t fixed = (uint64_t)_InterlockedCompareExchange64(&g_ent8_global_seed, 0, 0);
        uint64_t seed = fixed ? (fixed ^ ((uint64_t)seq * 0x9E3779B97F4A7C15ULL))
                              : (ent8_os_seed64() ^ ((uint64_t)seq * 0x9E3779B97F4A7C15ULL));
        s = ent8_splitmix64(seed);
        if (s == 0)
            s = 0x9E3779B97F4A7C15ULL;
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

// ── Analysis / widening skip thresholds ────────────────────────────
#define WIDEN_MAX_PASSES 8192
#define FN_SIZE_SKIP_THRESHOLD 32768 // skip functions larger than this
#define BB_COUNT_SKIP_THRESHOLD 2000 // skip CFGs with more blocks

// ── PE layout constants ────────────────────────────────────────────
#define PE_HEADER_CAP 0x1000u             // default header size cap
#define PE_MIN_RAW_SIZE 512u              // minimum raw section size
#define PE_NDATA_SIZE 65536u              // .ndata key, seal & descriptor store (64 KB)
#define PE_NDATA_SEAL_OFFSET 256u         // Ent8SealHeader base offset in .ndata
#define PE_NDATA_INIT_FLAG_OFF 352u       // atomic init state (0=uninit, 2=busy, 1=done)
#define PE_NDATA_STRIKE_OFF 356u          // tamper strike counter
#define PE_NDATA_CHK_CTR_OFF 360u         // periodic full-code check counter
#define PE_NDATA_PACK_FLAG_OFF 364u       // atomic unpack state (0=packed, 2=busy, 1=ready)
#define PE_NDATA_EXT_SEAL_OFF 368u        // extended seal table (count + meta + 12 windows)
#define ENT8_EXT_SEAL_MAX_WINS 12u        // extra windows (.rdata, .textx tail, .text spans)
#define PE_NDATA_POST_HDR_HASH_OFF 568u   // masked header hash after runtime anti-dump scrub
#define PE_NDATA_ANTIDUMP_FLAG_OFF 572u   // 1 after selective PE header scrubbing completes
#define PE_NDATA_TABLES_OFFSET 576u       // hidden IAT + encrypted string tables
#define ENT8_TAMPER_COOKIE_OK 0x45384F4Bu // clean seal cookie ('E8OK')
#define ENT8_SEAL_DOM_STUB_RVA 0x55E1u    // domain mask for Ent8SealHeader::stub_rva
#define ENT8_SEAL_DOM_STUB_LEN 0x66F3u    // domain mask for Ent8SealHeader::stub_len
#define PE_RSDATA_INIT 65536u             // .rsdata initial size (64 KB)
#define PE_RSDATA_ENTRY_SIZE 12u          // bytes per .pdata entry
#define PE_RSDATA_OVERHEAD (64u + 16384u) // entry stub + resolver + PackMeta page + UNWIND_INFO margin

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
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
