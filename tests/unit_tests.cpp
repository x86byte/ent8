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

#include "ent8/BinaryFormat/PEParser.hpp"
#include "ent8/Core/Ent8Engine.hpp"
#include "ent8/Support/Ent8Macros.hpp"
#include "ent8/Support/PDBParser.hpp"
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <vector>

using namespace std;

static int g_failures = 0;

static void check(bool cond, const char* msg) {
    if (!cond) {
        fprintf(stderr, "[FAIL] %s\n", msg);
        ++g_failures;
    }
}

static uint32_t modinv32(uint32_t a) {
    uint32_t x = a;
    for (int i = 0; i < 5; ++i)
        x *= 2u - a * x;
    return x;
}

static uint64_t modinv64(uint64_t a) {
    uint64_t x = a;
    for (int i = 0; i < 6; ++i)
        x *= 2ULL - a * x;
    return x;
}

static uint8_t modinv8(uint8_t a) {
    uint8_t x = 1u;
    for (int i = 0; i < 4; ++i)
        x = (uint8_t)(x * (uint8_t)(2u - a * x));
    return x;
}

static uint32_t rotl32(uint32_t x, uint32_t r) {
    return (r == 0u) ? x : ((x << r) | (x >> (32u - r)));
}

static uint32_t rotr32(uint32_t x, uint32_t r) {
    return (r == 0u) ? x : ((x >> r) | (x << (32u - r)));
}

static void test_modinv_identities() {
    ent8_set_global_seed(0xA1B2C3D4ULL);
    for (int i = 0; i < 256; ++i) {
        const uint8_t a = (uint8_t)((i * 2) | 1);
        check((uint8_t)(a * modinv8(a)) == 1u, "modinv8 identity");
    }
    for (int i = 0; i < 10000; ++i) {
        const uint32_t a32 = ent8_rand32() | 1u;
        check(a32 * modinv32(a32) == 1u, "modinv32 identity");
        const uint64_t a64 = ent8_rand64() | 1ULL;
        check(a64 * modinv64(a64) == 1ULL, "modinv64 identity");
    }
}

static void test_string_ciphers() {
    ent8_set_global_seed(0xC0FFEE123456789BULL);
    const uint32_t lengths[] = {0u, 1u, 7u, 15u, 16u, 31u, 64u, 128u, 512u};
    for (uint8_t cmode = 0u; cmode < 5u; ++cmode) {
        for (uint32_t len : lengths) {
            const uint8_t str_rot = (uint8_t)(5u + (ent8_rand32() % 11u));
            const uint32_t str_mul = (ent8_rand32() | 1u) | 0x01000001u;
            uint8_t aff_mul = (uint8_t)((ent8_rand32() & 0xFEu) | 1u);
            if (aff_mul == 1u)
                aff_mul = 0xB5u;
            const uint8_t aff_inv = modinv8(aff_mul);
            const uint32_t skey0 = ent8_rand32() | 0x01010101u;
            const uint32_t skey1 = ent8_rand32() | 0x02040811u;

            vector<uint8_t> orig(len);
            for (uint32_t j = 0; j < len; ++j)
                orig[j] = (uint8_t)(ent8_rand32() & 0xFFu);
            vector<uint8_t> buf = orig;

            if (cmode == 0u) {
                for (uint32_t j = 0; j < len; ++j) {
                    uint32_t st = (skey0 + (j * 0x9E3779B1u)) ^ skey1;
                    st = rotl32(st, str_rot) * str_mul;
                    st ^= (st >> 16);
                    st ^= (st >> 8);
                    buf[j] ^= (uint8_t)st;
                }
                for (uint32_t j = 0; j < len; ++j) {
                    uint32_t st = (skey0 + (j * 0x9E3779B1u)) ^ skey1;
                    st = rotl32(st, str_rot) * str_mul;
                    st ^= (st >> 16);
                    st ^= (st >> 8);
                    buf[j] ^= (uint8_t)st;
                }
            } else if (cmode == 1u) {
                for (int pass = 0; pass < 2; ++pass) {
                    for (uint32_t j = 0; j < len; ++j) {
                        uint32_t v0 = skey0 ^ (j * 0x85EBCA6Bu);
                        uint32_t v1 = skey1 + (j * 0xC2B2AE35u);
                        uint32_t sum = 0x9E3779B9u;
                        for (int r = 0; r < 3; ++r) {
                            v0 += ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (sum + skey0));
                            sum += 0x9E3779B9u;
                            v1 += ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (sum + skey1));
                        }
                        uint32_t fold = v0 ^ v1 ^ (v0 >> 16);
                        buf[j] ^= (uint8_t)fold;
                    }
                }
            } else if (cmode == 2u) {
                for (uint32_t j = 0; j < len; ++j) {
                    uint32_t mix0 = skey0 + (j * 0x27D4EB2Du);
                    uint32_t mix1 = skey1 ^ (j * 0x165667B1u);
                    uint8_t k_add = (uint8_t)(mix0 ^ (mix0 >> 16));
                    uint8_t k_xor = (uint8_t)(mix1 ^ (mix1 >> 13));
                    buf[j] = (uint8_t)(((uint8_t)((buf[j] ^ k_xor) + k_add)) * aff_mul);
                }
                for (uint32_t j = 0; j < len; ++j) {
                    uint32_t mix0 = skey0 + (j * 0x27D4EB2Du);
                    uint32_t mix1 = skey1 ^ (j * 0x165667B1u);
                    uint8_t k_add = (uint8_t)(mix0 ^ (mix0 >> 16));
                    uint8_t k_xor = (uint8_t)(mix1 ^ (mix1 >> 13));
                    buf[j] = (uint8_t)(((uint8_t)(buf[j] * aff_inv) - k_add) ^ k_xor);
                }
            } else if (cmode == 3u) {
                uint32_t state = skey0 ^ rotl32(skey1, 13u);
                for (uint32_t j = 0; j < len; ++j) {
                    uint32_t mix = rotl32(state + 0x85EBCA6Bu + j, 7u) * 0xC2B2AE35u;
                    uint8_t ks = (uint8_t)(mix ^ (mix >> 16));
                    uint8_t s8 = (uint8_t)(state >> 8);
                    uint8_t c = (uint8_t)(((uint8_t)(buf[j] + ks)) ^ s8);
                    buf[j] = c;
                    state = rotl32(state ^ (uint32_t)c, 5u) + skey1;
                }
                state = skey0 ^ rotl32(skey1, 13u);
                for (uint32_t j = 0; j < len; ++j) {
                    uint32_t mix = rotl32(state + 0x85EBCA6Bu + j, 7u) * 0xC2B2AE35u;
                    uint8_t ks = (uint8_t)(mix ^ (mix >> 16));
                    uint8_t s8 = (uint8_t)(state >> 8);
                    uint8_t c = buf[j];
                    buf[j] = (uint8_t)((uint8_t)(c ^ s8) - ks);
                    state = rotl32(state ^ (uint32_t)c, 5u) + skey1;
                }
            } else {
                uint32_t s0 = skey0 ^ 0xA5A55A5Au;
                uint32_t s1 = skey1 + 0x3C6EF372u;
                for (uint32_t j = 0; j < len; ++j) {
                    uint32_t t0 = s0 + (j * 0x9E3779B1u);
                    uint32_t t1 = s1 ^ (j * 0x85EBCA6Bu);
                    for (int r = 0; r < 4; ++r) {
                        uint32_t f = rotl32(t1, 7u) * 0xC2B2AE35u;
                        uint32_t nxt = t0 ^ (f + t1);
                        t0 = t1;
                        t1 = nxt;
                    }
                    uint8_t ks = (uint8_t)((t0 ^ (t0 >> 16)) ^ (t1 >> 8));
                    uint8_t c = (uint8_t)(((uint8_t)(buf[j] ^ ks)) * aff_mul);
                    buf[j] = c;
                    s0 = rotl32(s0, 9u) + (uint32_t)c;
                    s1 = rotr32(s1, 7u) ^ (s0 * 0x27D4EB2Du);
                }
                s0 = skey0 ^ 0xA5A55A5Au;
                s1 = skey1 + 0x3C6EF372u;
                for (uint32_t j = 0; j < len; ++j) {
                    uint32_t t0 = s0 + (j * 0x9E3779B1u);
                    uint32_t t1 = s1 ^ (j * 0x85EBCA6Bu);
                    for (int r = 0; r < 4; ++r) {
                        uint32_t f = rotl32(t1, 7u) * 0xC2B2AE35u;
                        uint32_t nxt = t0 ^ (f + t1);
                        t0 = t1;
                        t1 = nxt;
                    }
                    uint8_t ks = (uint8_t)((t0 ^ (t0 >> 16)) ^ (t1 >> 8));
                    uint8_t c = buf[j];
                    buf[j] = (uint8_t)(((uint8_t)(c * aff_inv)) ^ ks);
                    s0 = rotl32(s0, 9u) + (uint32_t)c;
                    s1 = rotr32(s1, 7u) ^ (s0 * 0x27D4EB2Du);
                }
            }
            check(buf == orig, "string cipher round-trip");
        }
    }
}

static void test_mba_identities() {
    ent8_set_global_seed(0x55AA55AA11223344ULL);
    const uint64_t edges[] = {
        0ULL,
        1ULL,
        2ULL,
        0x5555555555555555ULL,
        0xAAAAAAAAAAAAAAAAULL,
        (uint64_t)numeric_limits<int64_t>::max(),
        (uint64_t)numeric_limits<int64_t>::min(),
        numeric_limits<uint64_t>::max(),
    };
    auto check_pair = [&](uint64_t x, uint64_t y) {
        check(((x ^ y) + 2ULL * (x & y)) == (x + y), "MBA add xor+and");
        check(((x | y) + (x & y)) == (x + y), "MBA add or+and");
        check(((x ^ y) - 2ULL * (~x & y)) == (x - y), "MBA sub xor+notand");
        check(((x | y) - (x & y)) == (x ^ y), "MBA xor or-and");
        check(((x + y) - (x & y)) == (x | y), "MBA or add-and");
        check(((x + y) - (x | y)) == (x & y), "MBA and add-or");
        check((~x + 1ULL) == (0ULL - x), "MBA neg");
        check((0ULL - x - 1ULL) == (~x), "MBA not");
    };
    for (uint64_t x : edges) {
        for (uint64_t y : edges)
            check_pair(x, y);
    }
    for (int i = 0; i < 10000; ++i)
        check_pair(ent8_rand64(), ent8_rand64());
}

static void test_dispatch_bijection() {
    ent8_set_global_seed(0xDEADBEEF42424242ULL);
    for (uint32_t trial = 0; trial < 32u; ++trial) {
        const uint8_t mask = (uint8_t)((ent8_rand32() & 0xFEu) | 1u);
        uint8_t mul = (uint8_t)((ent8_rand32() & 0xFEu) | 1u);
        if (mul == 1u)
            mul = 0xB3u;
        const uint8_t rot = (uint8_t)(1u + (ent8_rand32() % 7u));
        const uint8_t mask2 = (uint8_t)((ent8_rand32() & 0xFEu) | 1u);
        array<bool, 256> seen{};
        for (int b = 0; b < 256; ++b) {
            uint8_t x = (uint8_t)((uint8_t)b ^ mask);
            x = (uint8_t)(x * mul);
            x = (uint8_t)((x << rot) | (x >> (8u - rot)));
            x = (uint8_t)(x ^ mask2);
            check(!seen[x], "dispatch hash bijection");
            seen[x] = true;
        }
    }
}

static void test_deterministic_rng() {
    ent8_set_global_seed(0x123456789ABCDEF0ULL);
    check(ent8_is_deterministic(), "deterministic flag enabled");
    const uint64_t s1 = ent8_splitmix64(0x123456789ABCDEF0ULL);
    const uint64_t s2 = ent8_splitmix64(0x123456789ABCDEF1ULL);
    check(s1 != s2 && s1 != 0ULL && s2 != 0ULL, "splitmix64 avalanche");
}

static void test_pe_parser_validation() {
    check(PeFile::align_up(0u, 16u) == 0u, "align_up zero");
    check(PeFile::align_up(1u, 16u) == 16u, "align_up round up");
    check(PeFile::align_up(32u, 16u) == 32u, "align_up exact");
    bool threw = false;
    try {
        (void)PeFile::align_up(0xFFFFFFF8u, 16u);
    } catch (const runtime_error&) {
        threw = true;
    }
    check(threw, "align_up overflow throws");

    const filesystem::path tmp_dir = filesystem::temp_directory_path() / ent8_path_from_utf8("ent8_unit_test_tmp");
    error_code ec;
    filesystem::create_directories(tmp_dir, ec);

    // Missing file
    threw = false;
    try {
#ifdef _WIN32
        PeFile pe(ent8_wide_to_utf8((tmp_dir / ent8_path_from_utf8("does_not_exist.exe")).wstring()));
#else
        PeFile pe((tmp_dir / ent8_path_from_utf8("does_not_exist.exe")).string());
#endif
    } catch (const runtime_error&) {
        threw = true;
    }
    check(threw, "PeFile throws on missing path");

    // Empty file with Unicode path
    const string empty_utf8 = "empty_\xE3\x83\x86\xE3\x82\xB9\xE3\x83\x88.exe";
    const filesystem::path empty_path = tmp_dir / ent8_path_from_utf8(empty_utf8);
    {
        ofstream ofs(empty_path, ios::binary | ios::trunc);
    }
    threw = false;
    try {
#ifdef _WIN32
        PeFile pe(ent8_wide_to_utf8(empty_path.wstring()));
#else
        PeFile pe(empty_path.string());
#endif
    } catch (const runtime_error& e) {
        threw = (string(e.what()).find("empty file") != string::npos);
    }
    check(threw, "PeFile throws empty-file error on Unicode path");

    // Invalid MZ magic with Unicode path
    const string bad_utf8 = "bad_\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E.exe";
    const filesystem::path bad_path = tmp_dir / ent8_path_from_utf8(bad_utf8);
    {
        ofstream ofs(bad_path, ios::binary | ios::trunc);
        vector<uint8_t> junk(128, 0x41u);
        ofs.write(reinterpret_cast<const char*>(junk.data()), static_cast<streamsize>(junk.size()));
    }
    threw = false;
    try {
#ifdef _WIN32
        PeFile pe(ent8_wide_to_utf8(bad_path.wstring()));
#else
        PeFile pe(bad_path.string());
#endif
    } catch (const runtime_error& e) {
        threw = (string(e.what()).find("bad MZ magic") != string::npos);
    }
    check(threw, "PeFile rejects non-PE with Unicode path");

    // UTF-8 <-> UTF-16/wide round-trip
    const string sample_utf8 =
        "C:\\\xE3\x83\x86\xE3\x82\xB9\xE3\x83\x88\\ent8_\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E_app.exe";
    check(ent8_wide_to_utf8(ent8_utf8_to_wide(sample_utf8)) == sample_utf8, "UTF-8/UTF-16 round-trip");

    filesystem::remove_all(tmp_dir, ec);
}

static void test_malformed_pe_and_pdb() {
    error_code ec;
    const filesystem::path tmp_dir = filesystem::temp_directory_path() / "ent8_malformed_test";
    filesystem::remove_all(tmp_dir, ec);
    filesystem::create_directories(tmp_dir, ec);

    auto expect_pe_reject = [&](const string& name, const vector<uint8_t>& bytes) {
        const filesystem::path p = tmp_dir / name;
        {
            ofstream ofs(p, ios::binary | ios::trunc);
            ofs.write(reinterpret_cast<const char*>(bytes.data()), static_cast<streamsize>(bytes.size()));
        }
        bool threw = false;
        try {
            PeFile pe(p.string());
            (void)pe;
        } catch (const exception&) {
            threw = true;
        }
        check(threw, ("PeFile rejects malformed input: " + name).c_str());
    };

    // Truncated DOS header (< 64 bytes)
    expect_pe_reject("trunc_dos.exe", vector<uint8_t>{'M', 'Z', 0x90, 0x00});

    // Huge e_lfanew pointing past EOF
    {
        vector<uint8_t> b(0x100, 0);
        b[0] = 'M';
        b[1] = 'Z';
        const uint32_t bad_lf = 0x7FFFF000u;
        memcpy(b.data() + 0x3C, &bad_lf, 4);
        expect_pe_reject("oob_lfanew.exe", b);
    }

    // Valid MZ + PE signature, unsupported/corrupt optional header magic
    {
        vector<uint8_t> b(0x200, 0);
        b[0] = 'M';
        b[1] = 'Z';
        const uint32_t lf = 0x80u;
        memcpy(b.data() + 0x3C, &lf, 4);
        memcpy(b.data() + lf, "PE\0\0", 4);
        const uint16_t nsec = 1u;
        const uint16_t opt_sz = 0xF0u;
        const uint16_t bad_magic = 0x1234u;
        memcpy(b.data() + lf + 6, &nsec, 2);
        memcpy(b.data() + lf + 20, &opt_sz, 2);
        memcpy(b.data() + lf + 24, &bad_magic, 2);
        expect_pe_reject("bad_opt_magic.exe", b);
    }

    // Truncated section table (claims 64 sections inside a 512-byte file)
    {
        vector<uint8_t> b(0x200, 0);
        b[0] = 'M';
        b[1] = 'Z';
        const uint32_t lf = 0x80u;
        memcpy(b.data() + 0x3C, &lf, 4);
        memcpy(b.data() + lf, "PE\0\0", 4);
        const uint16_t mach = 0x8664u;
        const uint16_t nsec = 64u;
        const uint16_t opt_sz = 0xF0u;
        const uint16_t magic = 0x20Bu;
        memcpy(b.data() + lf + 4, &mach, 2);
        memcpy(b.data() + lf + 6, &nsec, 2);
        memcpy(b.data() + lf + 20, &opt_sz, 2);
        memcpy(b.data() + lf + 24, &magic, 2);
        expect_pe_reject("trunc_sec_table.exe", b);
    }

    // Valid minimal PE32+ paired with corrupt PDB file: PdbReader must not crash.
    {
        vector<uint8_t> b(0x400, 0);
        b[0] = 'M';
        b[1] = 'Z';
        const uint32_t lf = 0x80u;
        memcpy(b.data() + 0x3C, &lf, 4);
        memcpy(b.data() + lf, "PE\0\0", 4);
        const uint16_t mach = 0x8664u;
        const uint16_t nsec = 1u;
        const uint16_t opt_sz = 0xF0u;
        const uint16_t magic = 0x20Bu;
        const uint32_t sz_img = 0x1000u;
        const uint32_t sz_hdr = 0x200u;
        const uint32_t num_rva = 16u;
        memcpy(b.data() + lf + 4, &mach, 2);
        memcpy(b.data() + lf + 6, &nsec, 2);
        memcpy(b.data() + lf + 20, &opt_sz, 2);
        memcpy(b.data() + lf + 24, &magic, 2);
        memcpy(b.data() + lf + 24 + 56, &sz_img, 4);
        memcpy(b.data() + lf + 24 + 60, &sz_hdr, 4);
        memcpy(b.data() + lf + 24 + 108, &num_rva, 4);
        // Debug dir pointing to bogus CodeView RSDS referencing corrupt PDB.
        const uint32_t dbg_rva = 0x200u;
        const uint32_t dbg_sz = 28u;
        memcpy(b.data() + lf + 24 + 112 + 6 * 8, &dbg_rva, 4);
        memcpy(b.data() + lf + 24 + 112 + 6 * 8 + 4, &dbg_sz, 4);
        const uint32_t sec_off = lf + 24 + opt_sz;
        memcpy(b.data() + sec_off, ".text\0\0\0", 8);
        const uint32_t vsz = 0x200u, va = 0x200u, rsz = 0x200u, rptr = 0x200u, chars = 0x60000020u;
        memcpy(b.data() + sec_off + 8, &vsz, 4);
        memcpy(b.data() + sec_off + 12, &va, 4);
        memcpy(b.data() + sec_off + 16, &rsz, 4);
        memcpy(b.data() + sec_off + 20, &rptr, 4);
        memcpy(b.data() + sec_off + 36, &chars, 4);
        const uint32_t cv_type = 2u, cv_sz = 40u, cv_rva = 0x240u;
        memcpy(b.data() + 0x200 + 12, &cv_type, 4);
        memcpy(b.data() + 0x200 + 16, &cv_sz, 4);
        memcpy(b.data() + 0x200 + 20, &cv_rva, 4);
        memcpy(b.data() + 0x240, "RSDS", 4);
        const filesystem::path pdb_p = tmp_dir / "corrupt.pdb";
        const string pdb_str = pdb_p.string();
        if (pdb_str.size() < 200u) {
            memcpy(b.data() + 0x240 + 24, pdb_str.c_str(), min<size_t>(pdb_str.size(), 120u));
            {
                ofstream pofs(pdb_p, ios::binary | ios::trunc);
                vector<uint8_t> junk(256, 0xFFu);
                pofs.write(reinterpret_cast<const char*>(junk.data()), static_cast<streamsize>(junk.size()));
            }
            const filesystem::path exe_p = tmp_dir / "min_corrupt_pdb.exe";
            {
                ofstream eofs(exe_p, ios::binary | ios::trunc);
                eofs.write(reinterpret_cast<const char*>(b.data()), static_cast<streamsize>(b.size()));
            }
            try {
                PeFile pe(exe_p.string());
                PdbReader pdb(&pe);
                auto fns = pdb.enumerate_functions();
                check(!pdb.used_pdb() && fns.empty(), "PdbReader safely ignores corrupt PDB");
            } catch (const exception&) {
                check(true, "PeFile/PdbReader safely rejected synthetic minimal PE");
            }
        }
    }

    filesystem::remove_all(tmp_dir, ec);
}

static void test_real_obfuscator_ciphers() {
    ent8_set_global_seed(0xABCDEF0123456789ULL);
    obfuscator obf(nullptr);
    const uint32_t lengths[] = {1u, 7u, 16u, 33u, 128u};
    for (uint8_t mode = 0; mode < 5u; ++mode) {
        for (uint32_t len : lengths) {
            vector<uint8_t> src(len), enc(len), dec(len);
            for (uint32_t i = 0; i < len; ++i)
                src[i] = static_cast<uint8_t>(ent8_rand32() & 0xFFu);
            const uint32_t k0 = ent8_rand32() | 0x01010101u;
            const uint32_t k1 = ent8_rand32() | 0x02040811u;
            obf.test_encrypt_str(enc.data(), src.data(), len, mode, k0, k1);
            obf.test_decrypt_str(dec.data(), enc.data(), len, mode, k0, k1);
            check(dec == src, "real obfuscator encrypt/decrypt round-trip");
            if (len >= 4u)
                check(enc != src, "real obfuscator cipher alters plaintext");
        }
    }
}

int main() {
    test_modinv_identities();
    test_string_ciphers();
    test_mba_identities();
    test_dispatch_bijection();
    test_deterministic_rng();
    test_pe_parser_validation();
    test_malformed_pe_and_pdb();
    test_real_obfuscator_ciphers();
    if (g_failures != 0) {
        fprintf(stderr, "ent8_tests FAILED (%d failure(s))\n", g_failures);
        return 1;
    }
    printf("ent8_tests PASSED (all differential + integration checks OK)\n");
    return 0;
}
