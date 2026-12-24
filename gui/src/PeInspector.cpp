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

#include "PeInspector.hpp"

#include <QByteArray>
#include <QFile>
#include <QFileInfo>
#include <cmath>
#include <cstring>

using namespace std;

namespace {

    template <typename T> bool readVal(const QByteArray& buf, size_t off, T& out) {
        if (off + sizeof(T) > static_cast<size_t>(buf.size()))
            return false;
        memcpy(&out, buf.constData() + off, sizeof(T));
        return true;
    }

    int64_t rvaToOff(const vector<PeSectionInfo>& secs, uint32_t rva) {
        for (const auto& s : secs) {
            const uint64_t span = max<uint64_t>(s.virtualSize, s.rawSize);
            if (rva >= s.virtualAddress && rva < s.virtualAddress + span) {
                const uint32_t delta = rva - s.virtualAddress;
                if (delta < s.rawSize)
                    return static_cast<int64_t>(s.rawOffset) + delta;
                return -1;
            }
        }
        return -1;
    }

    double computeEntropy(const char* data, size_t len) {
        if (len == 0)
            return 0.0;
        uint64_t freq[256]{};
        for (size_t i = 0; i < len; ++i)
            ++freq[static_cast<uint8_t>(data[i])];
        double ent = 0.0;
        const double inv = 1.0 / static_cast<double>(len);
        for (int i = 0; i < 256; ++i) {
            if (freq[i] == 0)
                continue;
            const double p = static_cast<double>(freq[i]) * inv;
            ent -= p * log2(p);
        }
        return ent;
    }

    QString readCString(const QByteArray& buf, int64_t off, size_t maxLen = 260) {
        if (off < 0 || static_cast<size_t>(off) >= static_cast<size_t>(buf.size()))
            return {};
        const size_t avail = min<size_t>(maxLen, static_cast<size_t>(buf.size()) - static_cast<size_t>(off));
        const char* p = buf.constData() + off;
        size_t n = 0;
        while (n < avail && p[n] != '\0')
            ++n;
        return QString::fromLatin1(p, static_cast<int>(n));
    }

    QString subsystemName(uint16_t sub) {
        switch (sub) {
        case 1:
            return "Native (SYS)";
        case 2:
            return "Windows GUI";
        case 3:
            return "Windows Console";
        case 7:
            return "POSIX Console";
        case 10:
            return "EFI Application";
        default:
            return QString("Subsystem %1").arg(sub);
        }
    }

    bool containsAscii(const QByteArray& buf, const char* needle) {
        return buf.indexOf(needle) >= 0;
    }

    bool hasSection(const vector<PeSectionInfo>& secs, const char* name) {
        for (const auto& s : secs) {
            if (s.name == QLatin1String(name))
                return true;
        }
        return false;
    }

    bool checkAlreadyProtected(const QByteArray& buf, const vector<PeSectionInfo>& secs) {
        if (secs.size() < 4)
            return false;
        const auto& k = secs[secs.size() - 3];
        const auto& st = secs[secs.size() - 2];
        const auto& cd = secs[secs.size() - 1];
        constexpr uint32_t kRwData = 0xC0000040u;
        constexpr uint32_t kRxCode = 0x60000020u;
        if (k.characteristics != kRwData || st.characteristics != kRxCode || cd.characteristics != kRxCode)
            return false;
        if (k.rawSize < 65536u)
            return false;
        const size_t sealOff = static_cast<size_t>(k.rawOffset) + 256u;
        uint32_t salt = 0, stubRva = 0, stubLen = 0, cookie = 0, winCnt = 0;
        if (!readVal(buf, sealOff + 0, salt) || !readVal(buf, sealOff + 4, stubRva) ||
            !readVal(buf, sealOff + 8, stubLen) || !readVal(buf, sealOff + 16, cookie) ||
            !readVal(buf, sealOff + 20, winCnt))
            return false;
        uint32_t extWinCnt = 0;
        if (!readVal(buf, static_cast<size_t>(k.rawOffset) + 368u, extWinCnt))
            return false;
        const uint32_t unmasked = cookie ^ salt;
        constexpr uint32_t kClean = 0x45384F4Bu;
        constexpr uint32_t kDisarmed = kClean ^ 0x5A3C96C3u;
        const bool legacyOk = (unmasked == kClean || unmasked == kDisarmed);
        const bool wmOk = (k.name == ".ent80" && st.name == ".ent81" && cd.name == ".ent82");
        uint32_t lf = 0, imgEp = 0;
        const bool epOk =
            readVal(buf, 0x3Cu, lf) && readVal(buf, static_cast<size_t>(lf) + 24u + 16u, imgEp) && (imgEp == stubRva);
        bool winsValid = (epOk && salt != 0u && cookie != 0u && stubLen >= 64u && stubLen <= 8192u && winCnt >= 1u &&
                          winCnt <= 16u && extWinCnt <= 12u);
        if (winsValid) {
            const uint32_t inlineWins = min<uint32_t>(winCnt, 4u);
            for (uint32_t wi = 0; wi < inlineWins; ++wi) {
                const size_t wOff = sealOff + 32u + static_cast<size_t>(wi) * 16u;
                uint32_t wrva = 0, wlen = 0, wflags = 0;
                if (!readVal(buf, wOff + 0u, wrva) || !readVal(buf, wOff + 4u, wlen) ||
                    !readVal(buf, wOff + 12u, wflags) || wrva == 0u || wlen == 0u ||
                    static_cast<uint64_t>(wrva) + wlen > static_cast<uint64_t>(buf.size()) || wflags > 7u) {
                    winsValid = false;
                    break;
                }
            }
        }
        return (legacyOk || winsValid || (wmOk && salt != 0u && cookie != 0u && extWinCnt <= 12u)) &&
               stubRva >= st.virtualAddress && stubRva < st.virtualAddress + 8192u && stubLen > 0 && winCnt > 0 &&
               winCnt <= 16u;
    }

    void detectLanguage(const QByteArray& buf, PeReport& rep) {
        if (rep.isDotNet) {
            rep.detectedLanguage = ".NET / Managed";
            rep.detectionDetail = "CLR descriptor directory present (native PE required)";
            return;
        }
        if (containsAscii(buf, "rust_eh_personality") || containsAscii(buf, "/rustc/") ||
            containsAscii(buf, "core\\src\\panicking") || containsAscii(buf, "panic_unwind") ||
            hasSection(rep.sections, ".rustc")) {
            rep.detectedLanguage = "Rust";
            rep.detectionDetail = "Matched Rust runtime/panic markers";
            return;
        }
        if (containsAscii(buf, "Go buildinf:") || hasSection(rep.sections, ".gopclntab")) {
            rep.detectedLanguage = "Go";
            rep.detectionDetail = "Matched Go buildinfo/pclntab markers";
            return;
        }
        bool hasMingwImport = false;
        bool hasMsvcImport = false;
        for (const QString& dll : rep.importDlls) {
            const QString low = dll.toLower();
            if (low.startsWith("libgcc") || low.startsWith("libstdc++") || low.startsWith("msys-"))
                hasMingwImport = true;
            if (low.startsWith("vcruntime") || low.startsWith("msvcp") || low.startsWith("ucrtbase") ||
                low.startsWith("api-ms-win-crt"))
                hasMsvcImport = true;
        }
        if (hasMingwImport || containsAscii(buf, "__mingw_") || containsAscii(buf, "GCC: (") ||
            hasSection(rep.sections, ".eh_frame")) {
            rep.detectedLanguage = "C/C++ (MinGW / GCC)";
            rep.detectionDetail = "Matched MinGW/GCC runtime or unwind markers";
            return;
        }
        if (rep.isNative) {
            rep.detectedLanguage = "C/C++ (Kernel SYS)";
            rep.detectionDetail = "IMAGE_SUBSYSTEM_NATIVE driver image";
            return;
        }
        if (hasMsvcImport || containsAscii(buf, "__CxxFrameHandler") || containsAscii(buf, "__GSHandlerCheck") ||
            containsAscii(buf, "VCRUNTIME")) {
            rep.detectedLanguage = "C/C++ (MSVC)";
            rep.detectionDetail = "Matched MSVC CRT or SEH/C++ runtime markers";
            return;
        }
        rep.detectedLanguage = "Native PE (Unknown)";
        rep.detectionDetail = "No specific compiler runtime signature matched";
    }

} // namespace

PeReport inspectPeFile(const QString& path) {
    PeReport rep{};
    rep.filePath = path;
    QFileInfo fi(path);
    if (!fi.exists() || !fi.isFile()) {
        rep.error = "File does not exist.";
        return rep;
    }
    rep.fileSize = static_cast<uint64_t>(fi.size());
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        rep.error = "Cannot open file for reading.";
        return rep;
    }
    // Cap scan read to 64 MB for responsiveness on very large binaries.
    const QByteArray buf = f.read(64LL * 1024LL * 1024LL);
    f.close();

    uint16_t mz = 0;
    if (!readVal(buf, 0, mz) || mz != 0x5A4Du) {
        rep.error = "Not a valid MZ/PE executable.";
        return rep;
    }
    uint32_t lf = 0;
    if (!readVal(buf, 0x3C, lf)) {
        rep.error = "Truncated DOS header.";
        return rep;
    }
    uint32_t peSig = 0;
    if (!readVal(buf, lf, peSig) || peSig != 0x00004550u) {
        rep.error = "Invalid PE signature.";
        return rep;
    }
    uint16_t nsec = 0, optSz = 0, chars = 0;
    if (!readVal(buf, lf + 6, nsec) || !readVal(buf, lf + 20, optSz) || !readVal(buf, lf + 22, chars)) {
        rep.error = "Truncated COFF header.";
        return rep;
    }
    const size_t opt = static_cast<size_t>(lf) + 24u;
    uint16_t magic = 0;
    if (!readVal(buf, opt, magic) || (magic != 0x20Bu && magic != 0x10Bu)) {
        rep.error = "Unsupported PE optional header magic.";
        return rep;
    }
    rep.is64 = (magic == 0x20Bu);
    rep.isDll = (chars & 0x2000u) != 0;
    rep.arch = rep.is64 ? "x64" : "x86";

    readVal(buf, opt + 16, rep.entryPointRva);
    if (rep.is64) {
        readVal(buf, opt + 24, rep.imageBase);
    } else {
        uint32_t ib32 = 0;
        readVal(buf, opt + 28, ib32);
        rep.imageBase = ib32;
    }
    readVal(buf, opt + 56, rep.sizeOfImage);
    uint16_t sub = 0, dllChars = 0;
    readVal(buf, opt + 68, sub);
    readVal(buf, opt + 70, dllChars);
    rep.isNative = (sub == 1u);
    rep.subsystem = subsystemName(sub);
    rep.hasCfg = (dllChars & 0x4000u) != 0;
    rep.fileType = rep.isNative ? "SYS" : (rep.isDll ? "DLL" : "EXE");

    const size_t ddBase = rep.is64 ? (opt + 112u) : (opt + 96u);
    uint32_t numRva = 0;
    readVal(buf, rep.is64 ? (opt + 108u) : (opt + 92u), numRva);
    auto readDir = [&](uint32_t idx, uint32_t& rva, uint32_t& sz) {
        rva = 0;
        sz = 0;
        if (idx < numRva) {
            readVal(buf, ddBase + idx * 8u, rva);
            readVal(buf, ddBase + idx * 8u + 4u, sz);
        }
    };

    const size_t secOff = opt + optSz;
    rep.sections.reserve(nsec);
    for (uint16_t i = 0; i < nsec; ++i) {
        const size_t so = secOff + static_cast<size_t>(i) * 40u;
        if (so + 40u > static_cast<size_t>(buf.size()))
            break;
        PeSectionInfo si{};
        si.name = QString::fromLatin1(buf.constData() + so, 8).split(QChar('\0')).first();
        readVal(buf, so + 8, si.virtualSize);
        readVal(buf, so + 12, si.virtualAddress);
        readVal(buf, so + 16, si.rawSize);
        readVal(buf, so + 20, si.rawOffset);
        readVal(buf, so + 36, si.characteristics);
        if (si.rawSize > 0 && static_cast<uint64_t>(si.rawOffset) + si.rawSize <= static_cast<uint64_t>(buf.size())) {
            si.entropy = computeEntropy(buf.constData() + si.rawOffset, min<uint32_t>(si.rawSize, 4u * 1024u * 1024u));
        }
        rep.sections.push_back(si);
    }

    uint32_t rva = 0, sz = 0;
    readDir(4, rva, sz);
    rep.hasSignature = (sz > 0);
    readDir(14, rva, sz);
    rep.isDotNet = (rva != 0 && sz > 0);

    // Debug directory: detect CET (type 20) and CodeView PDB path (type 2).
    readDir(6, rva, sz);
    if (rva != 0 && sz >= 28u && (sz % 28u) == 0) {
        const int64_t dbgOff = rvaToOff(rep.sections, rva);
        if (dbgOff >= 0) {
            for (uint32_t i = 0; i < sz; i += 28u) {
                uint32_t dbgType = 0, dbgSz = 0, dbgRaw = 0;
                readVal(buf, static_cast<size_t>(dbgOff) + i + 12u, dbgType);
                readVal(buf, static_cast<size_t>(dbgOff) + i + 16u, dbgSz);
                readVal(buf, static_cast<size_t>(dbgOff) + i + 24u, dbgRaw);
                if (dbgType == 20u && dbgSz >= 4u) {
                    uint32_t exChars = 0;
                    if (readVal(buf, dbgRaw, exChars) && (exChars & 1u) != 0)
                        rep.hasCet = true;
                } else if (dbgType == 2u && dbgSz >= 25u) {
                    rep.hasCodeView = true;
                    uint32_t cvSig = 0;
                    if (readVal(buf, dbgRaw, cvSig) && cvSig == 0x53445352u) {
                        rep.pdbPath = readCString(buf, static_cast<int64_t>(dbgRaw) + 24, dbgSz - 24u);
                    }
                }
            }
        }
    }
    const QString siblingPdb = fi.absolutePath() + "/" + fi.completeBaseName() + ".pdb";
    rep.siblingPdbFound = QFileInfo::exists(siblingPdb) || (!rep.pdbPath.isEmpty() && QFileInfo::exists(rep.pdbPath));

    // TLS directory: detect active callbacks.
    readDir(9, rva, sz);
    if (rva != 0 && sz >= (rep.is64 ? 40u : 24u)) {
        const int64_t tlsOff = rvaToOff(rep.sections, rva);
        if (tlsOff >= 0) {
            uint64_t cbVa = 0;
            if (rep.is64) {
                readVal(buf, static_cast<size_t>(tlsOff) + 24u, cbVa);
            } else {
                uint32_t cb32 = 0;
                readVal(buf, static_cast<size_t>(tlsOff) + 12u, cb32);
                cbVa = cb32;
            }
            if (cbVa >= rep.imageBase) {
                const uint32_t cbRva = static_cast<uint32_t>(cbVa - rep.imageBase);
                const int64_t cbOff = rvaToOff(rep.sections, cbRva);
                if (cbOff >= 0) {
                    uint64_t cb0 = 0;
                    if (rep.is64)
                        readVal(buf, static_cast<size_t>(cbOff), cb0);
                    else {
                        uint32_t c0 = 0;
                        readVal(buf, static_cast<size_t>(cbOff), c0);
                        cb0 = c0;
                    }
                    rep.hasTlsCallbacks = (cb0 != 0);
                }
            }
        }
    }

    // Imports summary.
    readDir(1, rva, sz);
    if (rva != 0 && sz >= 20u) {
        const int64_t impOff = rvaToOff(rep.sections, rva);
        if (impOff >= 0) {
            for (uint32_t i = 0; i < 512u; ++i) {
                const size_t desc = static_cast<size_t>(impOff) + i * 20u;
                uint32_t oft = 0, nameRva = 0, ft = 0;
                if (!readVal(buf, desc, oft) || !readVal(buf, desc + 12u, nameRva) || !readVal(buf, desc + 16u, ft))
                    break;
                if (oft == 0 && nameRva == 0 && ft == 0)
                    break;
                const QString dllName = readCString(buf, rvaToOff(rep.sections, nameRva), 128);
                if (!dllName.isEmpty())
                    rep.importDlls.push_back(dllName);
                ++rep.importDllCount;
                const uint32_t thunkRva = oft ? oft : ft;
                const int64_t thunkOff = rvaToOff(rep.sections, thunkRva);
                if (thunkOff >= 0) {
                    const size_t step = rep.is64 ? 8u : 4u;
                    for (uint32_t j = 0; j < 4096u; ++j) {
                        uint64_t val = 0;
                        if (rep.is64) {
                            if (!readVal(buf, static_cast<size_t>(thunkOff) + j * step, val))
                                break;
                        } else {
                            uint32_t v32 = 0;
                            if (!readVal(buf, static_cast<size_t>(thunkOff) + j * step, v32))
                                break;
                            val = v32;
                        }
                        if (val == 0)
                            break;
                        ++rep.importSymbolCount;
                    }
                }
            }
        }
    }

    // x64 .pdata function listing (capped at 5000 rows for UI responsiveness).
    if (rep.is64) {
        readDir(3, rva, sz);
        if (rva != 0 && sz >= 12u) {
            const int64_t pdOff = rvaToOff(rep.sections, rva);
            if (pdOff >= 0) {
                const uint32_t total = sz / 12u;
                rep.pdataFunctionCount = total;
                const uint32_t showCap = min<uint32_t>(total, 5000u);
                rep.functions.reserve(showCap);
                for (uint32_t i = 0; i < showCap; ++i) {
                    uint32_t begin = 0, end = 0;
                    if (!readVal(buf, static_cast<size_t>(pdOff) + i * 12u, begin) ||
                        !readVal(buf, static_cast<size_t>(pdOff) + i * 12u + 4u, end))
                        break;
                    if (end <= begin)
                        continue;
                    PeFunctionEntry fn{};
                    fn.rva = begin;
                    fn.size = end - begin;
                    fn.name = QString("sub_%1").arg(begin, 8, 16, QChar('0')).toUpper();
                    rep.functions.push_back(fn);
                }
            }
        }
    }

    rep.alreadyProtected = checkAlreadyProtected(buf, rep.sections);
    detectLanguage(buf, rep);
    rep.valid = true;
    return rep;
}

QStringList verifyProtectedPe(const QString& path) {
    QStringList lines;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        lines << "FAIL: Could not open output file for verification.";
        return lines;
    }
    const QByteArray data = f.readAll();
    f.close();
    const PeReport rep = inspectPeFile(path);
    if (!rep.valid) {
        lines << ("FAIL: Invalid PE output: " + rep.error);
        return lines;
    }
    bool ok = true;
    if (rep.hasCodeView) {
        lines << "FAIL: CodeView debug entry still present.";
        ok = false;
    } else {
        lines << "PASS: No CodeView debug entry (CET metadata preserved if present).";
    }
    if (data.indexOf("RSDS") >= 0 && data.indexOf(".pdb") >= 0) {
        lines << "WARN: Raw RSDS/.pdb pattern detected; inspect output if unexpected.";
    } else {
        lines << "PASS: No RSDS PDB path leak detected.";
    }
    if (rep.alreadyProtected) {
        lines << "PASS: Valid ent8 seal header and protected section layout verified.";
    } else {
        lines << "FAIL: ent8 seal header not recognized.";
        ok = false;
    }
    if (rep.is64 && rep.sections.size() >= 3) {
        const auto* stub = &rep.sections[rep.sections.size() - 2];
        const auto* textx = &rep.sections[rep.sections.size() - 1];
        for (const auto& s : rep.sections) {
            if (s.name == ".ent81")
                stub = &s;
            else if (s.name == ".ent82")
                textx = &s;
        }
        if (stub && textx) {
            const QByteArray sb = data.mid(static_cast<int>(stub->rawOffset), min<int>(8192, stub->rawSize));
            const QByteArray tb =
                data.mid(static_cast<int>(textx->rawOffset), static_cast<int>(min<uint32_t>(textx->rawSize, 4194304u)));
            const QByteArray oldXfer = QByteArray::fromHex("4c01d88038cc0f85020000000f0bffe0");
            const QByteArray oldUnmask = QByteArray::fromHex("4489e069c0");
            const QByteArray oldSig = QByteArray::fromHex("4881ec40030000");
            if (sb.indexOf(oldXfer) >= 0 || sb.indexOf(oldUnmask) >= 0 || tb.indexOf(oldSig) >= 0) {
                lines << "FAIL: Legacy OEP signature found.";
                ok = false;
            } else {
                lines << "PASS: Zero legacy OEP signatures (blinded transfer, ARX mask, randomized VM frame).";
            }
        }
    }
    lines << (ok ? "RESULT: PASS" : "RESULT: FAIL");
    return lines;
}
