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

#include "ent8/Core/Ent8Engine.hpp"
#include "ent8/Support/Ent8Macros.hpp"
#include <algorithm>
#include <cstring>
#include <vector>
#ifdef _WIN32
#include <Windows.h>
#else
#include "ent8/BinaryFormat/WinDefs.hpp"
#endif

using namespace std;

uint32_t obfuscator::get_added_size() {
    return total_size_used;
}

vector<obfuscator::instruction_t> obfuscator::disassemble_blob(const uint8_t* buf, uint32_t len) {
    vector<instruction_t> out;
    if (len == 0)
        return out;
    out.reserve(len / 3u + 4u);
    uint32_t off = 0;
    DecodedInsn* z = alloc_decoded();
    while (off < len && obfuscator::fast_decode(buf + off, len - off, (uint64_t)(buf + off), *z)) {
        instruction_t ins;
        ins.load_owned(-1, z, (uint64_t)(buf + off));
        out.push_back(move(ins));
        off += out.back().zyinstr->info.length;
        if (off < len)
            z = alloc_decoded();
    }
    return out;
}

static bool is_branch_or_call(ZydisDecodedInstruction instr) {
    auto m = instr.mnemonic;
    return (m >= ZYDIS_MNEMONIC_JB && m <= ZYDIS_MNEMONIC_JLE) || (m >= ZYDIS_MNEMONIC_JNB && m <= ZYDIS_MNEMONIC_JZ) ||
           m == ZYDIS_MNEMONIC_JMP || m == ZYDIS_MNEMONIC_CALL;
}

void obfuscator::instruction_t::parse_reloc_field() {
    if (!zyinstr || !(zyinstr->info.attributes & ZYDIS_ATTRIB_IS_RELATIVE)) {
        has_relative = false;
        relative.offset = 0;
        relative.size = 0;
        return;
    }
    has_relative = true;
    isjmpcall = is_branch_or_call(zyinstr->info);
    ZydisInstructionSegments segs{};
    ZydisGetInstructionSegments(&zyinstr->info, &segs);
    for (uint8_t o = 0; o < zyinstr->info.operand_count; ++o) {
        const auto& op = zyinstr->operands[o];
        if (op.type == ZYDIS_OPERAND_TYPE_IMMEDIATE && op.imm.is_relative) {
            for (uint8_t s = 0; s < segs.count; ++s) {
                if (segs.segments[s].type == ZYDIS_INSTR_SEGMENT_IMMEDIATE) {
                    relative.offset = zyinstr->info.raw.imm->offset;
                    relative.size = zyinstr->info.raw.imm->size;
                    return;
                }
            }
        }
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RIP) {
            for (uint8_t s = 0; s < segs.count; ++s) {
                if (segs.segments[s].type == ZYDIS_INSTR_SEGMENT_DISPLACEMENT) {
                    relative.offset = zyinstr->info.raw.disp.offset;
                    relative.size = zyinstr->info.raw.disp.size;
                    return;
                }
            }
        }
    }
}

void obfuscator::instruction_t::load(int fid, const vector<uint8_t>& data) {
    load(fid, data.data(), data.size());
}

void obfuscator::instruction_t::load(int fid, initializer_list<uint8_t> data) {
    load(fid, data.begin(), data.size());
}

void obfuscator::instruction_t::load(int fid, const uint8_t* ptr, size_t len) {
    inst_id = alloc_inst_id();
    func_id = fid;
    raw_bytes.assign(ptr, len);
    if (!zyinstr)
        zyinstr = alloc_decoded();
    obfuscator::fast_decode(raw_bytes.data(), raw_bytes.size(), (uint64_t)raw_bytes.data(), *zyinstr);
    parse_reloc_field();
}

void obfuscator::instruction_t::load(int fid, const DecodedInsn& z, uint64_t va) {
    inst_id = alloc_inst_id();
    func_id = fid;
    if (!zyinstr)
        zyinstr = alloc_decoded();
    *zyinstr = z;
    raw_bytes.resize(zyinstr->info.length);
    memcpy(raw_bytes.data(), (const void*)va, zyinstr->info.length);
    parse_reloc_field();
}

void obfuscator::instruction_t::load_owned(int fid, DecodedInsn* z, uint64_t va) {
    inst_id = alloc_inst_id();
    func_id = fid;
    zyinstr = z;
    raw_bytes.resize(zyinstr->info.length);
    memcpy(raw_bytes.data(), (const void*)va, zyinstr->info.length);
    parse_reloc_field();
}

void obfuscator::instruction_t::reload() {
    if (!zyinstr)
        zyinstr = alloc_decoded();
    obfuscator::fast_decode(raw_bytes.data(), raw_bytes.size(), (uint64_t)raw_bytes.data(), *zyinstr);
    parse_reloc_field();
}

bool obfuscator::transform_to_cmov(vector<obfuscator::function_t>::iterator& func_iter,
                                   vector<obfuscator::instruction_t>::iterator& instr_iter) {
    auto mn = instr_iter->zyinstr->info.mnemonic;
    if (mn == ZYDIS_MNEMONIC_RET || mn == ZYDIS_MNEMONIC_CALL || mn == ZYDIS_MNEMONIC_JMP || instr_iter->isjmpcall)
        return false;
    if (!OBF_GATE(10))
        return false;
    bool instr_uses_r11 = false;
    for (uint32_t i = 0; i < instr_iter->zyinstr->info.operand_count; ++i) {
        auto& op = instr_iter->zyinstr->operands[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            auto big = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, op.reg.value);
            if (big == ZYDIS_REGISTER_R11)
                instr_uses_r11 = true;
        }
    }
    ZydisRegister dest = instr_uses_r11 ? ZYDIS_REGISTER_R10 : ZYDIS_REGISTER_R11;
    auto asm_dest = resolve_reg(dest);
    if (!asm_dest.isValid())
        return false;
    if (!asm_dest.isGpq())
        return false;
    auto& ch = acquire_code_holder();
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asm_dest);
    uint64_t magic = ent8_rand64();
    a.mov(asm_dest, (int64_t)magic);
    switch (ent8_rand32() % 4u) {
    case 0:
        a.cmovz(asm_dest, asm_dest);
        a.cmovnz(asm_dest, asm_dest);
        break;
    case 1:
        a.cmovs(asm_dest, asm_dest);
        a.cmovns(asm_dest, asm_dest);
        break;
    case 2:
        a.cmovc(asm_dest, asm_dest);
        a.cmovnc(asm_dest, asm_dest);
        break;
    case 3:
        a.cmovo(asm_dest, asm_dest);
        a.cmovno(asm_dest, asm_dest);
        break;
    }
    a.pop(asm_dest);
    a.popfq();
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::insert_fake_induction(vector<obfuscator::function_t>::iterator& func_iter,
                                       vector<obfuscator::instruction_t>::iterator& instr_iter, const InstrInfo& info) {
    if (!info.is_loop_body)
        return false;
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = dead_list[1];
    if (rd == rs || rd == ZYDIS_REGISTER_RSP || rs == ZYDIS_REGISTER_RSP || rd == ZYDIS_REGISTER_RBP ||
        rs == ZYDIS_REGISTER_RBP) {
        return false;
    }
    auto asmd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmd.isValid() || !asms.isValid())
        return false;
    if (!asmd.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0x400000u + 1u);
    int32_t stride = (int32_t)((ent8_rand32() % 15u) + 1u);
    uint32_t fake_bound = (ent8_rand32() % 0x100000u) + 64u;
    auto& ch = acquire_code_holder();
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmd);
    a.push(asms);
    a.xor_(asmd, asmd);
    a.mov(asms, asmd);
    a.add(asms, (int64_t)stride);
    a.xor_(asmd, (int64_t)k1);
    a.cmp(asms, (int64_t)fake_bound);
    a.xor_(asmd, (int64_t)k1);
    a.pop(asms);
    a.pop(asmd);
    a.popfq();
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0 || ssz > 128u)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    const int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    const size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::inject_fake_control_dependence(vector<obfuscator::function_t>::iterator& func_iter,
                                                vector<obfuscator::instruction_t>::iterator& instr_iter,
                                                const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE)
        rs = (dead_list.size() > 1) ? dead_list[1] : ZYDIS_REGISTER_NONE;
    if (rs == ZYDIS_REGISTER_NONE || rs == rd)
        return false;
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0x10000u);
    auto& ch = acquire_code_holder();
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd);
    a.mov(asmrd, asms);
    a.add(asmrd, (int64_t)k1);
    a.test(asmrd, asmrd);
    a.pop(asmrd);
    a.popfq();
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::manipulate_register_pressure(vector<obfuscator::function_t>::iterator& func_iter,
                                              vector<obfuscator::instruction_t>::iterator& instr_iter,
                                              const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    if (dead_list.size() < 2)
        return false;
    ZydisRegister rd1 = dead_list[0];
    ZydisRegister rd2 = dead_list[1];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE)
        return false;
    auto asmrd1 = resolve_reg(rd1);
    auto asmrd2 = resolve_reg(rd2);
    auto asms = resolve_reg(rs);
    if (!asmrd1.isValid() || !asmrd2.isValid() || !asms.isValid())
        return false;
    if (!asmrd1.isGpq() || !asmrd2.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0x10000u);
    auto& ch = acquire_code_holder();
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd1);
    a.push(asmrd2);
    a.mov(asmrd1, asms);
    a.mov(asmrd2, asms);
    a.add(asmrd1, (int64_t)k1);
    a.sub(asmrd2, (int64_t)k1);
    a.xor_(asmrd1, asmrd2);
    a.pop(asmrd2);
    a.pop(asmrd1);
    a.popfq();
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}

bool obfuscator::insert_memory_fence(vector<obfuscator::function_t>::iterator& func_iter,
                                     vector<obfuscator::instruction_t>::iterator& instr_iter) {
    static const uint8_t fence_table[][3] = {{0x0F, 0xAE, 0xF0}, {0x0F, 0xAE, 0xE8}, {0x0F, 0xAE, 0xF8}};
    const size_t count =
        (config_.profile == ProtectionProfile::Max) ? (1u + static_cast<size_t>(ent8_rand32() % 2u)) : 1u;
    int bid = instr_iter->block_id;
    vector<instruction_t> batch;
    batch.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const auto& fb = fence_table[ent8_rand32() % 3u];
        instruction_t fence_ins;
        fence_ins.load(func_iter->func_id, fb, 3u);
        fence_ins.block_id = bid;
        fence_ins.runtime_address = 0;
        batch.push_back(move(fence_ins));
    }
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(batch.begin()), make_move_iterator(batch.end()));
    instr_iter += (ptrdiff_t)count;
    return true;
}

bool obfuscator::inject_fake_dependency(vector<obfuscator::function_t>::iterator& func_iter,
                                        vector<obfuscator::instruction_t>::iterator& instr_iter,
                                        const InstrInfo& info) {
    auto dead_list = info.dead_in.all64(true);
    if (dead_list.empty())
        return false;
    ZydisRegister rd = dead_list[0];
    ZydisRegister rs = info.live_in.first64(true);
    if (rs == ZYDIS_REGISTER_NONE)
        rs = (dead_list.size() > 1) ? dead_list[1] : ZYDIS_REGISTER_NONE;
    if (rs == ZYDIS_REGISTER_NONE || rs == rd)
        return false;
    auto asmrd = resolve_reg(rd);
    auto asms = resolve_reg(rs);
    if (!asmrd.isValid() || !asms.isValid())
        return false;
    if (!asmrd.isGpq() || !asms.isGpq())
        return false;
    int32_t k1 = (int32_t)(ent8_rand32() % 0x400000u);
    int32_t k2 = (int32_t)(ent8_rand32() % 0x400000u);
    auto& ch = acquire_code_holder();
    asmjit::x86::Assembler a(&ch);
    a.pushfq();
    a.push(asmrd);
    a.mov(asmrd, asms);
    a.add(asmrd, (int64_t)k1);
    a.xor_(asmrd, (int64_t)k2);
    a.sub(asmrd, (int64_t)k1);
    a.or_(asmrd, (int64_t)k2);
    a.pop(asmrd);
    a.popfq();
    const uint8_t* sb = ch.textSection()->buffer().data();
    const size_t ssz = ch.textSection()->buffer().size();
    if (ssz == 0)
        return false;
    auto jit = this->disassemble_blob(sb, (uint32_t)ssz);
    if (jit.empty())
        return false;
    int bid = instr_iter->block_id;
    for (auto& ji : jit)
        ji.block_id = bid;
    size_t jsz = jit.size();
    instr_iter =
        func_iter->instructions.insert(instr_iter, make_move_iterator(jit.begin()), make_move_iterator(jit.end()));
    instr_iter += (ptrdiff_t)jsz;
    return true;
}
