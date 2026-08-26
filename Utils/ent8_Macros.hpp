#pragma once

// =====================================================================
//  ent8_Macros.hpp — centralised macros for the entire project
// =====================================================================

// ── Logging prefixes ────────────────────────────────────────────────
//  Usage: printf(MACRO "message %d\n", value);
#define MSG_INFO       "[*] "
#define MSG_SUCCESS    "[+] "
#define MSG_ERROR      "[!] "
#define MSG_WARN       "[warn] "
#define MSG_ERR_FATAL  "[error] "
#define MSG_DBG        "[dbg] "
#define MSG_ENT8       "[ent8] "
#define MSG_EP_FOCUS   "[EP-FOCUS] "
#define MSG_EP_FALL    "[EP-FALLBACK] "
#define MSG_PATCH_VM   "[patch_vmcode] "
#define MSG_CFG        "[CFG] "
#define MSG_SSA        "[SSA] "
#define MSG_CRYPTO     "  [CRYPTO]"
#define MSG_SKIPPED    "[SKIPPED] "

// ── println (printf + newline) ─────────────────────────────────────
#define println(fmt, ...)        printf(fmt "\n", ##__VA_ARGS__)

// ── Combined status macros (prefix + common one-liners) ─────────────
#define LOG_INFO(fmt, ...)       printf(MSG_INFO fmt, ##__VA_ARGS__)
#define LOG_SUCCESS(fmt, ...)    printf(MSG_SUCCESS fmt, ##__VA_ARGS__)
#define LOG_WARN(fmt, ...)       printf(MSG_WARN fmt, ##__VA_ARGS__)
#define LOG_ERROR(fmt, ...)      printf(MSG_ERROR fmt, ##__VA_ARGS__)
#define LOG_FATAL(fmt, ...)      fprintf(stderr, MSG_ERR_FATAL fmt, ##__VA_ARGS__)
#define LOG_DBG(fmt, ...)        dbg_log(MSG_DBG fmt, ##__VA_ARGS__)

// ── Obfuscation probability gates ──────────────────────────────────
//  OBF_GATE(n) → true with 1/n probability   (rand() % n == 0)
#define OBF_GATE(n)              ((rand() % (n)) == 0)

// ── CFG / SSA skip thresholds ──────────────────────────────────────
#define CFG_MAX_FUNC_BYTES       (32u * 1024)    // 32 KB
#define CFG_MAX_INSTRUCTIONS     30000
#define SSA_MAX_BLOCKS           2000
#define WIDEN_MAX_PASSES         8192
#define FN_SIZE_SKIP_THRESHOLD   32768           // skip functions larger than this
#define BB_COUNT_SKIP_THRESHOLD  2000            // skip CFGs with more blocks

// ── PE layout constants ────────────────────────────────────────────
#define PE_HEADER_CAP            0x1000u         // default header size cap
#define PE_MIN_RAW_SIZE          512u            // minimum raw section size
#define PE_TEXTX_SIZE            64'000'000u     // .textx section (64 MB)
#define PE_NDATA_SIZE            4096u           // .ndata key store
#define PE_RSDATA_INIT           65536u          // .rsdata initial size (64 KB)
#define PE_RSDATA_ENTRY_SIZE     12u             // bytes per .pdata entry
#define PE_RSDATA_OVERHEAD       (48u + 4096u)   // UNWIND_INFO + margin

// ── DllCharacteristics flags (for clearing during sanitisation) ─────
#define DLLCHAR_CLEAR            (0x0080u | 0x4000u | 0x0200u | 0x0040u | 0x0020u)
//   HIGH_ENTROPY_VA  |  (reserved)   | DYNAMIC_BASE  | FORCE_INTEGRITY | NX_COMPAT

// ── Unwind flags ───────────────────────────────────────────────────
#ifndef UNW_FLAG_NHANDLER
#define UNW_FLAG_NHANDLER        0x0
#endif
#ifndef UNW_FLAG_EHANDLER
#define UNW_FLAG_EHANDLER        0x1
#endif
#ifndef UNW_FLAG_UHANDLER
#define UNW_FLAG_UHANDLER        0x2
#endif
#ifndef UNW_FLAG_CHAININFO
#define UNW_FLAG_CHAININFO       0x4
#endif

// ── Progress reporting ─────────────────────────────────────────────
#define PROGRESS_LOG_INTERVAL    100

// ── Misc helpers ───────────────────────────────────────────────────
#define SAFE_DELETE(p)           do { if(p) { delete (p); (p) = nullptr; } } while(0)
#define ARRAY_SIZE(a)            (sizeof(a) / sizeof((a)[0]))

// ── JIT_FLUSH — unified macro (was duplicated in mutate_sub/logic/stack) ───
//  Uses disassemble_blob(void*) which internally calls rt.release(fn).
//  Do NOT add an explicit rt.release() here — the overload handles it.
#define JIT_FLUSH(func, ins)                                                \
    do {                                                                    \
        uint32_t _sz  = (uint32_t)code.codeSize();                         \
        void*    _fn  = nullptr;                                            \
        auto     _err = rt.add(&_fn, &code);                               \
        code.reset();                                                       \
        code.init(rt.environment());                                        \
        code.attach(&this->assm);                                           \
        if (_err != asmjit::kErrorOk || !_fn) return true;                 \
        auto _jit = this->disassemble_blob(_fn, _sz);                      \
        if (_jit.empty()) return true;                                      \
        int _orig = (ins)->inst_id;                                         \
        (ins) = (func)->instructions.erase(ins);                           \
        if ((ins) != (func)->instructions.begin()) (ins) -= 1;              \
        else {                                                              \
            _jit.front().inst_id = _orig;                                   \
            for (int _k=(int)_jit.size()-1;_k>=0;--_k)                      \
                (ins)=(func)->instructions.insert((ins),_jit[_k]);          \
            (ins)+=(int)_jit.size()-1;                                      \
            break;                                                          \
        }                                                                   \
        _jit.front().inst_id = _orig;                                       \
        for (auto& _ji : _jit)                                              \
            (ins) = (func)->instructions.insert((ins) + 1, _ji);           \
    } while(0)
