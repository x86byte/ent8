#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>

using namespace std;

namespace ent8 {
using VA = uint64_t;
using RVA = uint32_t;
using Off = uint32_t;
using U64 = uint64_t;
using U32 = uint32_t;
using U16 = uint16_t;
using U8 = uint8_t;
using S64 = int64_t;
using S32 = int32_t;
enum class Reg : uint8_t {
    INVALID = 0,
    RAX,
    RCX,
    RDX,
    RBX,
    RSP,
    RBP,
    RSI,
    RDI,
    R8,
    R9,
    R10,
    R11,
    R12,
    R13,
    R14,
    R15,
    RIP,
    EAX,
    ECX,
    EDX,
    EBX,
    ESP,
    EBP,
    ESI,
    EDI,
    R8D,
    R9D,
    R10D,
    R11D,
    R12D,
    R13D,
    R14D,
    R15D,
    AX,
    CX,
    DX,
    BX,
    SP,
    BP,
    SI,
    DI,
    R8W,
    R9W,
    R10W,
    R11W,
    R12W,
    R13W,
    R14W,
    R15W,
    AL,
    CL,
    DL,
    BL,
    SPL,
    BPL,
    SIL,
    DIL,
    R8B,
    R9B,
    R10B,
    R11B,
    R12B,
    R13B,
    R14B,
    R15B,
    RFLAGS,
    MEM,
    COUNT
};
enum class Mnemonic {
    INVALID,
    MOV,
    LEA,
    ADD,
    SUB,
    XOR,
    AND,
    OR,
    PUSH,
    POP,
    CMP,
    TEST,
    JMP,
    JE,
    JNE,
    JL,
    JLE,
    JG,
    JGE,
    JB,
    JBE,
    JA,
    JAE,
    CALL,
    RET,
    NOP,
};
enum class InstrCategory {
    OTHER,
    MOVE,
    ARITHMETIC,
    LOGICAL,
    BRANCH,
    CALL,
    LOAD,
    STORE,
};
} // namespace ent8
