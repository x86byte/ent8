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

#include "MainWindow.hpp"
#include "MainWindowInfo.hpp"

#include <QDialog>
#include <QDialogButtonBox>
#include <QMessageBox>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QVBoxLayout>

using namespace std;

namespace {
    const char* kOwnershipNotice = "ent8 Software Protection v1.0.0\n"
                                   "Copyright (c) 2026 x86byte\n\n"
                                   "1. Ownership and Copyright\n"
                                   "x86byte retains exclusive ownership of copyrights, trademarks, and brand\n"
                                   "identity in ent8, while releasing the source code under GNU AGPLv3.\n\n"
                                   "2. Open Source License (GNU AGPLv3)\n"
                                   "You may inspect, modify, and redistribute ent8 under the terms of the GNU\n"
                                   "Affero General Public License v3.0 (https://www.gnu.org/licenses/agpl-3.0.html).\n"
                                   "This notice does not restrict rights granted to you by GNU AGPLv3.\n\n"
                                   "3. Acceptable Use\n"
                                   "Do not use ent8 to conceal malware, viruses, Trojans, keyloggers, or\n"
                                   "software infringing third-party intellectual property rights. Do not remove\n"
                                   "or misrepresent copyright or license notices.\n\n"
                                   "4. Antivirus Detections\n"
                                   "The official ent8 distribution contains no malicious code. Heuristic flags\n"
                                   "on protected executables may occur as false positives.\n\n"
                                   "5. Disclaimer of Warranties and Liability\n"
                                   "ent8 is provided \"AS IS\" without warranty of any kind. The authors are not\n"
                                   "liable for any loss of data, damages, or other loss arising from use or\n"
                                   "misuse of the software.\n";
} // namespace

namespace ent8_ui {

    vector<LayerSpec> buildLayerSpecs(const QString& profile, const PeReport& rep) {
        const bool isLight = (profile == "light");
        const bool isMax = (profile == "max");
        const bool isX86 = (rep.valid && rep.arch == "x86");
        const bool isNative = (rep.valid && rep.isNative);
        const QColor cOn("#6A9955");
        const QColor cOff("#808080");
        const QColor cWarn("#CCA700");

        QString wipeState = "ON";
        QColor wipeColor = cOn;
        QString wipeDetail = "All 25 secret slots wiped after entry";
        if (rep.valid && rep.isDll) {
            wipeState = "KEEP";
            wipeColor = cWarn;
            wipeDetail = "DLL preserves runtime slots for re-entry";
        } else if (rep.valid && rep.hasTlsCallbacks) {
            wipeState = "PART";
            wipeColor = cWarn;
            wipeDetail = "TLS EXE wipes EP shares; keeps runtime state";
        }

        const QString sigState = (rep.valid && rep.hasSignature) ? "STRIP" : "N/A";
        const QColor sigColor = (rep.valid && rep.hasSignature) ? cWarn : cOff;
        const QString sigDetail = (rep.valid && rep.hasSignature)
                                      ? "Target is signed; ent8 removes the invalidated Authenticode signature so you "
                                        "can re-sign after protection."
                                      : "Target has no Authenticode signature. ent8 does not sign binaries.";

        const QString ent8SigState = isNative ? "SKIP" : "ON";
        const QColor ent8SigColor = isNative ? cOff : cOn;
        const QString ent8SigDetail = isNative ? "Native drivers omit DOS-stub signature coupling"
                                               : "Protected by ent8 - x86byte @ DOS stub 0x40 (key-coupled)";

        const QString oepDetail = isX86 ? "3-stage OepVm (PE32), encrypted on disk, blinded return RVA"
                                        : "3-stage OepVm, encrypted on disk, zero-RWX exec, blinded return RVA";
        const QString cetState = isX86 ? "N/A" : "ON";
        const QColor cetColor = isX86 ? cOff : cOn;
        const QString cetDetail = isX86 ? "PE32 x86 target (shadow-stack CET transfer is x64 only)"
                                        : "Randomized indirect register transfer (rax / r10 / r11)";
        const QString strDetail =
            isX86 ? "Eager string encryption (x86)" : "Eager and lazy string encryption with CSPRNG keys";
        const QString mbState = (isLight || isX86) ? (isX86 ? "N/A" : "OFF") : "ON";
        const QColor mbColor = (isLight || isX86) ? cOff : cOn;
        const QString mbDetail =
            isX86 ? "x64 only (x86 uses compact straight-line VM)"
                  : (isLight ? "Disabled in light profile"
                             : (isMax ? "Intra-VM CFG lifting (<400 insns)" : "Intra-VM CFG lifting (<260 insns)"));
        const QString cffState = (isLight || isX86) ? (isX86 ? "N/A" : "OFF") : "ON";
        const QColor cffColor = (isLight || isX86) ? cOff : cOn;
        const QString cffDetail =
            isX86 ? "x64 only"
                  : (isLight ? "Disabled in light profile" : "Control-flow flattening on eligible functions");
        const QString loopDetail = isLight
                                       ? "Disabled in light profile"
                                       : (isX86 ? "Flag-safe x86 loop noise + O(1) preheader hoist"
                                                : (isMax ? "Full ARX/MBA, induction, and VM loop obfuscation"
                                                         : "Tiered flag-safe loop noise + O(1) preheader hoisting"));

        return {
            {"Anti-Tamper", "ON", cOn, "Seals DOS/NT/section headers, .text, .rdata, stub tail, metadata"},
            {"OEP VM", "ON", cOn, oepDetail},
            {"CET Transfer", cetState, cetColor, cetDetail},
            {"Secret Wipe", wipeState, wipeColor, wipeDetail},
            {"Anti-Analysis", "ON", cOn, "Internal PEB, NtGlobalFlag, live RFLAGS.TF, RDTSC checks"},
            {"Trampolines", "ON", cOn, "Shuffled encrypted indirect FF 25 jump tables"},
            {"String Encrypt", "ON", cOn, strDetail},
            {"Import Hiding", "ON", cOn, "Custom resolver hides sensitive IAT entries"},
            {"Multi-Block VM", mbState, mbColor, mbDetail},
            {"Flow Flatten", cffState, cffColor, cffDetail},
            {"Hot Loops", isLight ? "OFF" : "ON", isLight ? cOff : cOn, loopDetail},
            {"Debug Strip", "ON", cOn, "Removes CodeView/PDB path; preserves CET metadata"},
            {"Authenticode", sigState, sigColor, sigDetail},
            {"ent8 Signature", ent8SigState, ent8SigColor, ent8SigDetail},
            {"Sections", "ON", cOn, "Watermarked .ent8<n> section names randomized per build"},
            {"Random / I/O", "ON", cOn, "BCryptGenRandom seed, atomic save, self-overwrite refusal"},
        };
    }

} // namespace ent8_ui

void MainWindow::applyTheme() {
    setStyleSheet(R"(
        * { border-radius: 0px; }
        QMainWindow, QDialog { background: #1E1E1E; color: #D4D4D4; font-family: "Segoe UI", "Tahoma", sans-serif; font-size: 12px; }
        QMenuBar { background: #2D2D30; color: #D4D4D4; border-bottom: 1px solid #3E3E42; padding: 1px 4px; }
        QMenuBar::item { padding: 4px 8px; background: transparent; }
        QMenuBar::item:selected { background: #3E3E42; }
        QMenu { background: #252526; color: #D4D4D4; border: 1px solid #3E3E42; padding: 2px; }
        QMenu::item { padding: 4px 20px 4px 12px; }
        QMenu::item:selected { background: #094771; color: #FFFFFF; }
        QMenu::separator { height: 1px; background: #3E3E42; margin: 3px 4px; }
        QToolBar { background: #2D2D30; border-bottom: 1px solid #3E3E42; spacing: 4px; padding: 3px 6px; }
        QToolBar::separator { width: 1px; background: #3E3E42; margin: 3px 4px; }
        QStatusBar { background: #2D2D30; color: #CCCCCC; border-top: 1px solid #3E3E42; }
        QStatusBar::item { border: none; }
        QLabel#statusMuted { color: #969696; padding-left: 14px; padding-right: 4px; }
        QFrame#welcomeBox { background: #252526; border: 1px solid #45454A; }
        QFrame#welcomeHeader { background: #2D2D30; border-top: 2px solid #007ACC; border-bottom: 1px solid #3E3E42; }
        QFrame#welcomeFooter { background: #2D2D30; border-top: 1px solid #3E3E42; }
        QLabel#welcomeTitle { color: #EEEEEE; font-size: 16px; font-weight: 600; }
        QLabel#welcomeSub { color: #9E9EA3; font-size: 11px; }
        QFrame#sidebar { background: #252526; border-right: 1px solid #3E3E42; }
        QLabel#sideHeader { background: #2D2D30; color: #C2C2C6; font-size: 10px; font-weight: 600; padding: 6px 10px; border-bottom: 1px solid #3E3E42; border-top: 1px solid #3E3E42; }
        QLabel#sideHeaderTop { background: #2D2D30; color: #C2C2C6; font-size: 10px; font-weight: 600; padding: 6px 10px; border-bottom: 1px solid #3E3E42; }
        QLabel#sideFooter { background: #2D2D30; color: #9E9EA3; font-size: 11px; padding: 5px 10px; border-top: 1px solid #3E3E42; }
        QListWidget#navList { background: #252526; border: none; outline: 0; padding: 4px 0px; }
        QListWidget#navList::item { color: #D0D0D4; padding: 8px 14px; border-left: 3px solid transparent; border-bottom: 1px solid #2A2A2D; }
        QListWidget#navList::item:selected { background: #094771; color: #FFFFFF; border-left: 3px solid #007ACC; font-weight: 600; }
        QListWidget#navList::item:hover:!selected { background: #2D3033; color: #FFFFFF; }
        QTreeWidget#sideLayers { background: #252526; border: none; outline: 0; font-size: 11px; padding: 2px 0px; }
        QTreeWidget#sideLayers::item { padding: 4px 6px; border-bottom: 1px solid #2A2A2D; }
        QTreeWidget#sideLayers::item:selected { background: #094771; color: #FFFFFF; }
        QTreeWidget#sideLayers::item:hover:!selected { background: #2A2D2E; }
        QListWidget, QTableWidget, QTreeWidget, QPlainTextEdit {
            background: #1E1E1E; color: #D4D4D4; border: 1px solid #3E3E42;
            gridline-color: #2D2D30; selection-background-color: #094771; selection-color: #FFFFFF;
        }
        QHeaderView::section {
            background: #2D2D30; color: #CCCCCC; border: none; border-bottom: 1px solid #3E3E42;
            border-right: 1px solid #3E3E42; padding: 4px 6px; font-weight: 600; font-size: 11px;
        }
        QLineEdit, QComboBox {
            background: #1A1A1A; color: #D4D4D4; border: 1px solid #3E3E42;
            padding: 4px 6px; selection-background-color: #094771;
        }
        QLineEdit:focus, QComboBox:focus { border-color: #007ACC; }
        QComboBox::drop-down { border-left: 1px solid #3E3E42; width: 18px; background: #2D2D30; }
        QComboBox QAbstractItemView { background: #252526; color: #D4D4D4; border: 1px solid #3E3E42; selection-background-color: #094771; }
        QPushButton {
            background: #333337; color: #E0E0E0; border: 1px solid #4A4A4F;
            padding: 4px 12px;
        }
        QPushButton:hover { background: #3E3E42; border-color: #606066; }
        QPushButton:pressed { background: #094771; border-color: #007ACC; }
        QPushButton:disabled { color: #6E6E6E; background: #252526; border-color: #36363A; }
        QPushButton#primaryBtn { background: #0E639C; border-color: #1177BB; color: #FFFFFF; font-weight: 600; }
        QPushButton#primaryBtn:hover { background: #1177BB; }
        QPushButton#primaryBtn:disabled { background: #2D2D30; border-color: #3E3E42; color: #6E6E6E; }
        QPushButton#dangerBtn { background: #5A1D1D; border-color: #822929; color: #F2DEDE; }
        QPushButton#dangerBtn:hover { background: #742323; }
        QPushButton#dangerBtn:disabled { background: #252526; border-color: #36363A; color: #6E6E6E; }
        QGroupBox {
            border: 1px solid #3E3E42; margin-top: 12px; padding: 10px 8px 8px 8px;
            background: #252526; font-weight: 600; color: #CCCCCC;
        }
        QGroupBox::title { subcontrol-origin: margin; left: 8px; padding: 0 4px; }
        QLabel#statCaption { color: #969696; font-size: 10px; font-weight: 600; }
        QLabel#statValue { color: #EAEAEA; font-size: 12px; font-family: "Consolas", "Courier New", monospace; }
        QLabel#headerBadge { background: #1E1E1E; color: #CCCCCC; border: 1px solid #3E3E42; padding: 3px 8px; font-size: 11px; font-family: "Consolas", "Courier New", monospace; }
        QLabel#warnBanner { background: #3A300D; color: #E2C062; border: 1px solid #6E5A1A; padding: 5px 8px; }
        QPlainTextEdit { background: #1A1A1A; font-family: "Consolas", "Courier New", monospace; font-size: 11px; }
        QProgressBar { background: #1A1A1A; border: 1px solid #3E3E42; height: 14px; text-align: center; color: #EAEAEA; }
        QProgressBar::chunk { background: #0E639C; }
        QDialog#protDlg { background: #252526; border: 1px solid #4A4A4F; }
        QFrame#protHeader { background: #2D2D30; border-bottom: 1px solid #3E3E42; }
        QFrame#protFooter { background: #2D2D30; border-top: 1px solid #3E3E42; }
        QLabel#protTitle { color: #EEEEEE; font-size: 14px; font-weight: 600; }
        QLabel#protStatus { color: #B8B8B8; font-size: 12px; }
        QToolTip { background: #252526; color: #D4D4D4; border: 1px solid #4A4A4F; padding: 3px 5px; }
        QSplitter::handle { background: #3E3E42; }
        QSplitter::handle:horizontal { width: 1px; }
        QSplitter::handle:vertical { height: 1px; }
        QScrollBar:vertical { background: #1E1E1E; width: 12px; border-left: 1px solid #3E3E42; }
        QScrollBar::handle:vertical { background: #424242; min-height: 20px; border: 1px solid #3E3E42; }
        QScrollBar::handle:vertical:hover { background: #4F4F4F; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0px; }
        QScrollBar:horizontal { background: #1E1E1E; height: 12px; border-top: 1px solid #3E3E42; }
        QScrollBar::handle:horizontal { background: #424242; min-width: 20px; border: 1px solid #3E3E42; }
        QScrollBar::handle:horizontal:hover { background: #4F4F4F; }
        QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0px; }
    )");
}

void MainWindow::showAboutDialog() {
    QMessageBox box(this);
    box.setWindowTitle("About ent8");
    box.setIconPixmap(QPixmap(":/ent8.png").scaled(64, 64, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    box.setText("ent8 Software Protection v1.0.0");
    box.setInformativeText("Bin2bin Windows PE x64 x86 protector for C, C++, and Rust binaries (EXE, DLL, SYS).\n\n"
                           "Provides 3-stage OEP virtualization, integrity sealing and anti-tamper, "
                           "CET-safe indirect entry transfer, anti-analysis checks, encrypted jump tables, "
                           "string encryption, and import hiding.\n\n"
                           "Copyright (c) 2026 x86byte\n"
                           "License: GNU Affero General Public License v3.0 (AGPL-3.0)\n"
                           "Source: https://github.com/x86byte/ent8");
    box.exec();
}

void MainWindow::showLicenseDialog() {
    QDialog dlg(this);
    dlg.setWindowTitle("ent8 License & Ownership Notice");
    dlg.resize(620, 440);
    auto* lay = new QVBoxLayout(&dlg);
    auto* txt = new QPlainTextEdit(&dlg);
    txt->setReadOnly(true);
    txt->setPlainText(QString::fromUtf8(kOwnershipNotice));
    auto* btns = new QDialogButtonBox(QDialogButtonBox::Close, &dlg);
    connect(btns, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    lay->addWidget(txt, 1);
    lay->addWidget(btns);
    dlg.exec();
}
