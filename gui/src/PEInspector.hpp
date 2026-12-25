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

#include <QString>
#include <QStringList>
#include <cstdint>
#include <vector>

using namespace std;

struct PeSectionInfo {
    QString name;
    uint32_t virtualAddress = 0;
    uint32_t virtualSize = 0;
    uint32_t rawOffset = 0;
    uint32_t rawSize = 0;
    uint32_t characteristics = 0;
    double entropy = 0.0;
};

struct PeFunctionEntry {
    QString name;
    uint32_t rva = 0;
    uint32_t size = 0;
};

struct PeReport {
    bool valid = false;
    QString error;
    QString filePath;
    uint64_t fileSize = 0;
    bool is64 = false;
    bool isDll = false;
    bool isNative = false;
    bool isDotNet = false;
    bool hasCfg = false;
    bool hasCet = false;
    bool hasSignature = false;
    bool hasTlsCallbacks = false;
    bool alreadyProtected = false;
    bool hasCodeView = false;
    bool siblingPdbFound = false;
    uint32_t entryPointRva = 0;
    uint64_t imageBase = 0;
    uint32_t sizeOfImage = 0;
    uint32_t importDllCount = 0;
    uint32_t importSymbolCount = 0;
    uint32_t pdataFunctionCount = 0;
    QString arch;
    QString fileType;
    QString subsystem;
    QString detectedLanguage;
    QString detectionDetail;
    QString pdbPath;
    QStringList importDlls;
    vector<PeSectionInfo> sections;
    vector<PeFunctionEntry> functions;
};

PeReport inspectPeFile(const QString& path);
QStringList verifyProtectedPe(const QString& path);
