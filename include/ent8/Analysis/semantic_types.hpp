#pragma once
#include "ent8/Analysis/ent8_types.hpp"
#include <cstdint>
#include <cstddef>
#include <cassert>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <map>
#include <set>
#include <optional>
#include <algorithm>
#include <functional>
#include <memory>
#include <span>
#include <stdexcept>
#include <cstdio>
#include <cstring>

using namespace std;

namespace ent8 {
using VA = uint64_t;
using RVA = uint32_t;
using Off = uint32_t;
static constexpr VA kInvalidVA = ~VA(0);
static constexpr RVA kInvalidRVA = ~RVA(0);
static constexpr size_t kRegCount = static_cast<size_t>(Reg::COUNT);

inline const char* RegName(Reg r) {
    static const char* kNames[] = {"rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi",    "rdi", "r8",       "r9",
                                   "r10", "r11", "r12", "r13", "r14", "r15", "rflags", "mem", "<invalid>"};
    auto i = static_cast<size_t>(r);
    return (i < size(kNames)) ? kNames[i] : "?";
}

struct SsaVal {
    Reg reg = Reg::INVALID;
    uint32_t version = 0;
    bool operator==(const SsaVal& o) const = default;

    bool operator<(const SsaVal& o) const {
        if (reg != o.reg) return reg < o.reg;
        return version < o.version;
    }

    string str() const { return string(RegName(reg)) + "_v" + to_string(version); }
};

template <typename... Args> string fmt(const char* format, Args&&... args) {
    char buf[512];
    snprintf(buf, sizeof(buf), format, forward<Args>(args)...);
    return buf;
}

struct Ent8Error : runtime_error {
    explicit Ent8Error(const string& msg) : runtime_error(msg) {}
};
} // namespace ent8