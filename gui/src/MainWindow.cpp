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

#include <QAction>
#include <QComboBox>
#include <QCoreApplication>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMimeData>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTableWidget>
#include <QToolBar>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <QWidget>

using namespace std;

namespace {

    QString fmtBytes(uint64_t bytes) {
        if (bytes >= 1024ULL * 1024ULL)
            return QString("%1 MB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0), 0, 'f', 2);
        if (bytes >= 1024ULL)
            return QString("%1 KB").arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 1);
        return QString("%1 B").arg(bytes);
    }

    QString fmtPerms(uint32_t chars) {
        QString s;
        s += (chars & 0x40000000u) ? 'R' : '-';
        s += (chars & 0x80000000u) ? 'W' : '-';
        s += (chars & 0x20000000u) ? 'X' : '-';
        return s;
    }

    QLabel* makeCardStat(QWidget* parent, const QString& caption, QLabel*& valueOut) {
        auto* lbl = new QLabel(caption, parent);
        lbl->setObjectName("statCaption");
        valueOut = new QLabel("-", parent);
        valueOut->setObjectName("statValue");
        valueOut->setTextInteractionFlags(Qt::TextSelectableByMouse);
        return lbl;
    }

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

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle("ent8 v1.0.0");
    setWindowIcon(QIcon(":/ent8.png"));
    resize(1180, 760);
    setMinimumSize(940, 620);
    setAcceptDrops(true);

    applyTheme();
    buildMenus();
    buildToolbar();

    rootStack_ = new QStackedWidget(this);
    rootStack_->addWidget(buildWelcomePage());
    rootStack_->addWidget(buildWorkspacePage());
    setCentralWidget(rootStack_);

    statusState_ = new QLabel("Ready", this);
    statusMeta_ = new QLabel("No target loaded", this);
    auto* copyLbl = new QLabel("Copyright (c) 2026 x86byte | GNU AGPLv3", this);
    copyLbl->setObjectName("statusMuted");
    statusBar()->addWidget(statusState_);
    statusBar()->addPermanentWidget(statusMeta_);
    statusBar()->addPermanentWidget(copyLbl);

    proc_ = new QProcess(this);
    proc_->setProcessChannelMode(QProcess::MergedChannels);
    connect(proc_, &QProcess::readyReadStandardOutput, this, &MainWindow::handleOutput);
    connect(proc_, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this, &MainWindow::handleFinished);

    refreshRecentFiles();
    setRunning(false);
}

void MainWindow::applyTheme() {
    setStyleSheet(R"(
        QMainWindow, QDialog { background: #101318; color: #E2E6ED; font-family: "Segoe UI", sans-serif; font-size: 13px; }
        QMenuBar { background: #14181F; color: #D5DBE4; border-bottom: 1px solid #232934; padding: 2px 6px; }
        QMenuBar::item:selected { background: #232A36; border-radius: 4px; }
        QMenu { background: #171C24; color: #E2E6ED; border: 1px solid #2A313E; }
        QMenu::item:selected { background: #2563EB; color: #FFFFFF; }
        QToolBar { background: #14181F; border-bottom: 1px solid #232934; spacing: 8px; padding: 6px 10px; }
        QToolButton { background: transparent; color: #D5DBE4; border: 1px solid transparent; border-radius: 5px; padding: 5px 10px; }
        QToolButton:hover { background: #1F2530; border-color: #2E3645; }
        QToolButton:disabled { color: #566070; }
        QStatusBar { background: #14181F; color: #9BA5B4; border-top: 1px solid #232934; padding: 2px 8px; }
        QLabel#statusMuted { color: #677282; padding-left: 16px; }
        QFrame#welcomeCard { background: #161B22; border: 1px solid #262D38; border-radius: 10px; }
        QLabel#welcomeTitle { color: #F1F5F9; font-size: 24px; font-weight: 600; }
        QLabel#welcomeSub { color: #8A95A5; font-size: 13px; }
        QFrame#dropZone { background: #12161C; border: 1px dashed #334054; border-radius: 8px; }
        QLabel#sectionTitle { color: #94A3B8; font-size: 11px; font-weight: 600; letter-spacing: 0.8px; text-transform: uppercase; }
        QListWidget#sidebar { background: #14181F; border: none; border-right: 1px solid #232934; padding: 8px; outline: 0; }
        QListWidget#sidebar::item { color: #A8B2C1; padding: 9px 12px; border-radius: 6px; margin-bottom: 2px; }
        QListWidget#sidebar::item:selected { background: #1D4ED8; color: #FFFFFF; font-weight: 500; }
        QListWidget#sidebar::item:hover:!selected { background: #1D232D; color: #E2E6ED; }
        QListWidget, QTableWidget, QTreeWidget, QPlainTextEdit {
            background: #14181F; color: #DCE2EA; border: 1px solid #252C37; border-radius: 6px;
            gridline-color: #202630; selection-background-color: #1E3A8A; selection-color: #FFFFFF;
        }
        QHeaderView::section {
            background: #1A2029; color: #9BA5B4; border: none; border-bottom: 1px solid #262D38;
            border-right: 1px solid #202630; padding: 6px 8px; font-weight: 600; font-size: 12px;
        }
        QLineEdit, QComboBox {
            background: #11151B; color: #E6EBF2; border: 1px solid #2A3240; border-radius: 5px;
            padding: 6px 9px; selection-background-color: #2563EB;
        }
        QLineEdit:focus, QComboBox:focus { border-color: #3B82F6; }
        QComboBox::drop-down { border: none; width: 22px; }
        QComboBox QAbstractItemView { background: #171C24; color: #E2E6ED; border: 1px solid #2A3240; selection-background-color: #2563EB; }
        QPushButton {
            background: #1F2631; color: #E2E6ED; border: 1px solid #2F3847; border-radius: 5px;
            padding: 6px 14px; font-weight: 500;
        }
        QPushButton:hover { background: #27303E; border-color: #3E495C; }
        QPushButton:disabled { color: #566070; background: #161A21; border-color: #222832; }
        QPushButton#primaryBtn { background: #2563EB; border-color: #3B82F6; color: #FFFFFF; font-weight: 600; }
        QPushButton#primaryBtn:hover { background: #1D4ED8; }
        QPushButton#primaryBtn:disabled { background: #1E293B; border-color: #2A3444; color: #64748B; }
        QPushButton#dangerBtn { background: #7F1D1D; border-color: #991B1B; color: #FEE2E2; }
        QPushButton#dangerBtn:hover { background: #991B1B; }
        QGroupBox {
            border: 1px solid #252C37; border-radius: 8px; margin-top: 10px; padding: 12px 12px 10px 12px;
            background: #161B22; font-weight: 600; color: #CBD5E1;
        }
        QGroupBox::title { subcontrol-origin: margin; left: 12px; padding: 0 6px; }
        QLabel#statCaption { color: #7C8798; font-size: 11px; font-weight: 600; }
        QLabel#statValue { color: #F1F5F9; font-size: 14px; font-weight: 500; }
        QLabel#langBadge { background: #172554; color: #93C5FD; border: 1px solid #1E40AF; border-radius: 5px; padding: 4px 10px; font-weight: 600; }
        QLabel#headerBadge { background: #1B222C; color: #CBD5E1; border: 1px solid #2B3442; border-radius: 5px; padding: 4px 10px; font-size: 12px; }
        QLabel#warnBanner { background: #3B2806; color: #FCD34D; border: 1px solid #854D0E; border-radius: 6px; padding: 7px 10px; }
        QPlainTextEdit { font-family: "Consolas", "Cascadia Mono", monospace; font-size: 12px; }
        QSplitter::handle { background: #232934; }
    )");
}

void MainWindow::buildMenus() {
    auto* fileMenu = menuBar()->addMenu("File");
    auto* actOpen = fileMenu->addAction("Open Binary...");
    actOpen->setShortcut(QKeySequence::Open);
    connect(actOpen, &QAction::triggered, this, &MainWindow::openBinaryDialog);

    auto* actOpenProj = fileMenu->addAction("Open Project...");
    connect(actOpenProj, &QAction::triggered, this, &MainWindow::openProjectDialog);

    actSaveProj_ = fileMenu->addAction("Save Project...");
    actSaveProj_->setShortcut(QKeySequence::Save);
    actSaveProj_->setEnabled(false);
    connect(actSaveProj_, &QAction::triggered, this, &MainWindow::saveProjectDialog);

    fileMenu->addSeparator();
    auto* actExit = fileMenu->addAction("Exit");
    actExit->setShortcut(QKeySequence::Quit);
    connect(actExit, &QAction::triggered, this, &QWidget::close);

    auto* projMenu = menuBar()->addMenu("Project");
    actProtect_ = projMenu->addAction("Protect Binary");
    actProtect_->setShortcut(QKeySequence(Qt::Key_F5));
    connect(actProtect_, &QAction::triggered, this, &MainWindow::startProtection);

    actCancel_ = projMenu->addAction("Cancel");
    connect(actCancel_, &QAction::triggered, this, &MainWindow::cancelProtection);

    projMenu->addSeparator();
    actVerify_ = projMenu->addAction("Verify Protected Output");
    actVerify_->setEnabled(false);
    connect(actVerify_, &QAction::triggered, this, &MainWindow::verifyOutput);

    actOpenOutDir_ = projMenu->addAction("Open Output Folder");
    actOpenOutDir_->setEnabled(false);
    connect(actOpenOutDir_, &QAction::triggered, this, &MainWindow::openOutputFolder);

    auto* helpMenu = menuBar()->addMenu("Help");
    auto* actLic = helpMenu->addAction("License & Ownership Notice");
    connect(actLic, &QAction::triggered, this, &MainWindow::showLicenseDialog);
    auto* actAbout = helpMenu->addAction("About ent8");
    connect(actAbout, &QAction::triggered, this, &MainWindow::showAboutDialog);
}

void MainWindow::buildToolbar() {
    auto* tb = addToolBar("Main");
    tb->setMovable(false);

    auto* btnOpen = new QPushButton("Open Binary", tb);
    connect(btnOpen, &QPushButton::clicked, this, &MainWindow::openBinaryDialog);
    tb->addWidget(btnOpen);

    auto* btnSave = new QPushButton("Save Project", tb);
    connect(btnSave, &QPushButton::clicked, this, &MainWindow::saveProjectDialog);
    tb->addWidget(btnSave);

    tb->addSeparator();

    protectBtn_ = new QPushButton("Protect", tb);
    protectBtn_->setObjectName("primaryBtn");
    protectBtn_->setEnabled(false);
    connect(protectBtn_, &QPushButton::clicked, this, &MainWindow::startProtection);
    tb->addWidget(protectBtn_);

    cancelBtn_ = new QPushButton("Cancel", tb);
    cancelBtn_->setObjectName("dangerBtn");
    cancelBtn_->setEnabled(false);
    connect(cancelBtn_, &QPushButton::clicked, this, &MainWindow::cancelProtection);
    tb->addWidget(cancelBtn_);

    auto* spacer = new QWidget(tb);
    spacer->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    tb->addWidget(spacer);

    headerBadge_ = new QLabel("No target loaded", tb);
    headerBadge_->setObjectName("headerBadge");
    tb->addWidget(headerBadge_);
}

QWidget* MainWindow::buildWelcomePage() {
    auto* page = new QWidget(this);
    auto* outer = new QVBoxLayout(page);
    outer->addStretch(1);

    auto* card = new QFrame(page);
    card->setObjectName("welcomeCard");
    card->setMaximumWidth(720);
    card->setMinimumWidth(620);
    auto* cardLayout = new QVBoxLayout(card);
    cardLayout->setContentsMargins(28, 28, 28, 24);
    cardLayout->setSpacing(18);

    auto* headRow = new QHBoxLayout();
    auto* logoLbl = new QLabel(card);
    logoLbl->setPixmap(QPixmap(":/ent8.png").scaled(72, 72, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    headRow->addWidget(logoLbl);
    headRow->addSpacing(14);
    auto* titleCol = new QVBoxLayout();
    auto* title = new QLabel("ent8 Software Protection", card);
    title->setObjectName("welcomeTitle");
    auto* sub = new QLabel("v1.0.0  |  Bin2Bin PE x64 / x86 Protector  |  Copyright (c) 2026 x86byte", card);
    sub->setObjectName("welcomeSub");
    titleCol->addWidget(title);
    titleCol->addWidget(sub);
    headRow->addLayout(titleCol, 1);
    cardLayout->addLayout(headRow);

    auto* drop = new QFrame(card);
    drop->setObjectName("dropZone");
    auto* dropLayout = new QVBoxLayout(drop);
    dropLayout->setContentsMargins(20, 22, 20, 22);
    auto* dropText = new QLabel("Drop a PE binary (.exe, .dll, .sys) here to inspect and protect", drop);
    dropText->setAlignment(Qt::AlignCenter);
    dropText->setObjectName("welcomeSub");
    auto* dropBtn = new QPushButton("Open Binary...", drop);
    dropBtn->setObjectName("primaryBtn");
    dropBtn->setFixedWidth(180);
    connect(dropBtn, &QPushButton::clicked, this, &MainWindow::openBinaryDialog);
    dropLayout->addWidget(dropText);
    dropLayout->addSpacing(6);
    dropLayout->addWidget(dropBtn, 0, Qt::AlignCenter);
    cardLayout->addWidget(drop);

    auto* body = new QHBoxLayout();
    body->setSpacing(20);

    auto* recentCol = new QVBoxLayout();
    auto* recentTitle = new QLabel("RECENT FILES", card);
    recentTitle->setObjectName("sectionTitle");
    recentList_ = new QListWidget(card);
    recentList_->setMaximumHeight(150);
    connect(recentList_, &QListWidget::itemDoubleClicked, this,
            [this](QListWidgetItem* item) { loadBinary(item->data(Qt::UserRole).toString()); });
    recentCol->addWidget(recentTitle);
    recentCol->addWidget(recentList_);
    body->addLayout(recentCol, 3);

    auto* actionCol = new QVBoxLayout();
    auto* actionTitle = new QLabel("QUICK START", card);
    actionTitle->setObjectName("sectionTitle");
    auto* bProj = new QPushButton("Open Project (.ent8proj)", card);
    auto* bLic = new QPushButton("License & Ownership Notice", card);
    auto* bAbout = new QPushButton("About ent8", card);
    connect(bProj, &QPushButton::clicked, this, &MainWindow::openProjectDialog);
    connect(bLic, &QPushButton::clicked, this, &MainWindow::showLicenseDialog);
    connect(bAbout, &QPushButton::clicked, this, &MainWindow::showAboutDialog);
    actionCol->addWidget(actionTitle);
    actionCol->addWidget(bProj);
    actionCol->addWidget(bLic);
    actionCol->addWidget(bAbout);
    actionCol->addStretch();
    body->addLayout(actionCol, 2);

    cardLayout->addLayout(body);
    outer->addWidget(card, 0, Qt::AlignCenter);
    outer->addStretch(1);
    return page;
}

QWidget* MainWindow::buildWorkspacePage() {
    auto* page = new QWidget(this);
    auto* mainLayout = new QHBoxLayout(page);
    mainLayout->setContentsMargins(0, 0, 0, 0);
    mainLayout->setSpacing(0);

    navList_ = new QListWidget(page);
    navList_->setObjectName("sidebar");
    navList_->setFixedWidth(180);
    navList_->addItem("Overview");
    navList_->addItem("Functions");
    navList_->addItem("Options");
    navList_->addItem("Build Log");
    navList_->setCurrentRow(0);
    mainLayout->addWidget(navList_);

    auto* rightSplit = new QSplitter(Qt::Vertical, page);
    viewStack_ = new QStackedWidget(rightSplit);
    viewStack_->addWidget(buildOverviewView());
    viewStack_->addWidget(buildFunctionsView());
    viewStack_->addWidget(buildOptionsView());
    viewStack_->addWidget(buildLogView());
    rightSplit->addWidget(viewStack_);

    auto* dockWrap = new QWidget(rightSplit);
    auto* dockLayout = new QVBoxLayout(dockWrap);
    dockLayout->setContentsMargins(12, 6, 12, 10);
    dockLayout->setSpacing(4);
    auto* dockHdr = new QHBoxLayout();
    auto* dockTitle = new QLabel("BUILD LOG", dockWrap);
    dockTitle->setObjectName("sectionTitle");
    auto* btnVerify = new QPushButton("Verify Output", dockWrap);
    connect(btnVerify, &QPushButton::clicked, this, &MainWindow::verifyOutput);
    auto* btnOutDir = new QPushButton("Open Output Folder", dockWrap);
    connect(btnOutDir, &QPushButton::clicked, this, &MainWindow::openOutputFolder);
    dockHdr->addWidget(dockTitle);
    dockHdr->addStretch();
    dockHdr->addWidget(btnVerify);
    dockHdr->addWidget(btnOutDir);
    dockLog_ = new QPlainTextEdit(dockWrap);
    dockLog_->setReadOnly(true);
    dockLog_->setMaximumBlockCount(4000);
    dockLayout->addLayout(dockHdr);
    dockLayout->addWidget(dockLog_);
    rightSplit->addWidget(dockWrap);
    rightSplit->setStretchFactor(0, 4);
    rightSplit->setStretchFactor(1, 1);
    rightSplit->setSizes({480, 150});

    connect(navList_, &QListWidget::currentRowChanged, viewStack_, &QStackedWidget::setCurrentIndex);
    mainLayout->addWidget(rightSplit, 1);
    return page;
}

QWidget* MainWindow::buildOverviewView() {
    auto* w = new QWidget(this);
    auto* root = new QVBoxLayout(w);
    root->setContentsMargins(16, 14, 16, 10);
    root->setSpacing(10);

    auto* topCard = new QGroupBox("Target Binary", w);
    auto* topLay = new QVBoxLayout(topCard);
    auto* headRow = new QHBoxLayout();
    auto* textCol = new QVBoxLayout();
    ovName_ = new QLabel("-", topCard);
    ovName_->setStyleSheet("font-size: 18px; font-weight: 600; color: #F8FAFC;");
    ovPath_ = new QLabel("-", topCard);
    ovPath_->setStyleSheet("color: #8A95A5; font-size: 12px;");
    ovPath_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    textCol->addWidget(ovName_);
    textCol->addWidget(ovPath_);
    headRow->addLayout(textCol, 1);

    auto* langCol = new QVBoxLayout();
    ovLang_ = new QLabel("-", topCard);
    ovLang_->setObjectName("langBadge");
    ovLang_->setAlignment(Qt::AlignCenter);
    ovLangDetail_ = new QLabel("", topCard);
    ovLangDetail_->setStyleSheet("color: #7C8798; font-size: 11px;");
    ovLangDetail_->setAlignment(Qt::AlignRight);
    langCol->addWidget(ovLang_, 0, Qt::AlignRight);
    langCol->addWidget(ovLangDetail_);
    headRow->addLayout(langCol);
    topLay->addLayout(headRow);

    auto* grid = new QGridLayout();
    grid->setHorizontalSpacing(22);
    grid->setVerticalSpacing(6);
    grid->addWidget(makeCardStat(topCard, "ARCH / TYPE", ovArchType_), 0, 0);
    grid->addWidget(ovArchType_, 1, 0);
    grid->addWidget(makeCardStat(topCard, "ENTRY POINT RVA", ovEp_), 0, 1);
    grid->addWidget(ovEp_, 1, 1);
    grid->addWidget(makeCardStat(topCard, "FILE / IMAGE SIZE", ovSize_), 0, 2);
    grid->addWidget(ovSize_, 1, 2);
    grid->addWidget(makeCardStat(topCard, "IMPORTS", ovImports_), 0, 3);
    grid->addWidget(ovImports_, 1, 3);
    grid->addWidget(makeCardStat(topCard, "FUNCTIONS (.PDATA)", ovFuncs_), 2, 0);
    grid->addWidget(ovFuncs_, 3, 0);
    grid->addWidget(makeCardStat(topCard, "PDB SYMBOLS", ovPdb_), 2, 1);
    grid->addWidget(ovPdb_, 3, 1);
    grid->addWidget(makeCardStat(topCard, "PE FLAGS", ovFlags_), 2, 2, 1, 2);
    grid->addWidget(ovFlags_, 3, 2, 1, 2);
    topLay->addLayout(grid);

    ovWarn_ = new QLabel("", topCard);
    ovWarn_->setObjectName("warnBanner");
    ovWarn_->setVisible(false);
    topLay->addWidget(ovWarn_);
    root->addWidget(topCard);

    auto* split = new QSplitter(Qt::Horizontal, w);
    auto* secBox = new QGroupBox("Sections", split);
    auto* secLay = new QVBoxLayout(secBox);
    sectionTable_ = new QTableWidget(0, 5, secBox);
    sectionTable_->setHorizontalHeaderLabels({"Name", "VA", "Virtual Size", "Raw Size", "Perms / Entropy"});
    sectionTable_->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    sectionTable_->verticalHeader()->setVisible(false);
    sectionTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    sectionTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    secLay->addWidget(sectionTable_);
    split->addWidget(secBox);

    auto* impBox = new QGroupBox("Imported Modules", split);
    auto* impLay = new QVBoxLayout(impBox);
    importList_ = new QListWidget(impBox);
    impLay->addWidget(importList_);
    split->addWidget(impBox);
    split->setStretchFactor(0, 3);
    split->setStretchFactor(1, 1);
    root->addWidget(split, 1);
    return w;
}

QWidget* MainWindow::buildFunctionsView() {
    auto* w = new QWidget(this);
    auto* root = new QVBoxLayout(w);
    root->setContentsMargins(16, 14, 16, 10);
    root->setSpacing(10);

    auto* bar = new QHBoxLayout();
    fnSearch_ = new QLineEdit(w);
    fnSearch_->setPlaceholderText("Filter functions by name or RVA...");
    connect(fnSearch_, &QLineEdit::textChanged, this, &MainWindow::filterFunctions);
    auto* bInc = new QPushButton("Add to Include", w);
    auto* bExc = new QPushButton("Add to Exclude", w);
    auto* bClr = new QPushButton("Clear Filters", w);
    connect(bInc, &QPushButton::clicked, this, &MainWindow::addSelectedFnToInclude);
    connect(bExc, &QPushButton::clicked, this, &MainWindow::addSelectedFnToExclude);
    connect(bClr, &QPushButton::clicked, this, &MainWindow::clearFunctionFilters);
    fnCount_ = new QLabel("0 functions", w);
    fnCount_->setStyleSheet("color: #8A95A5;");
    bar->addWidget(fnSearch_, 1);
    bar->addWidget(bInc);
    bar->addWidget(bExc);
    bar->addWidget(bClr);
    bar->addWidget(fnCount_);
    root->addLayout(bar);

    fnTable_ = new QTableWidget(0, 3, w);
    fnTable_->setHorizontalHeaderLabels({"Symbol / Fallback Name", "RVA", "Size (Bytes)"});
    fnTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    fnTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    fnTable_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    fnTable_->verticalHeader()->setVisible(false);
    fnTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    fnTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    root->addWidget(fnTable_, 1);
    return w;
}

QWidget* MainWindow::buildOptionsView() {
    auto* w = new QWidget(this);
    auto* root = new QVBoxLayout(w);
    root->setContentsMargins(16, 14, 16, 10);
    root->setSpacing(12);

    auto* cfgBox = new QGroupBox("Protection Configuration", w);
    auto* form = new QFormLayout(cfgBox);
    form->setHorizontalSpacing(18);
    form->setVerticalSpacing(10);

    profileBox_ = new QComboBox(cfgBox);
    profileBox_->addItem("balanced", "balanced");
    profileBox_->addItem("light", "light");
    profileBox_->addItem("max", "max");
    form->addRow("Profile:", profileBox_);

    outputEdit_ = new QLineEdit(cfgBox);
    outputEdit_->setPlaceholderText("Default: <name>.ent8.<ext> next to target");
    auto* outBrowse = new QPushButton("Browse", cfgBox);
    connect(outBrowse, &QPushButton::clicked, this, &MainWindow::browseOutput);
    auto* outRow = new QHBoxLayout();
    outRow->addWidget(outputEdit_);
    outRow->addWidget(outBrowse);
    form->addRow("Output PE:", outRow);

    engineEdit_ = new QLineEdit(defaultEnginePath(), cfgBox);
    auto* engBrowse = new QPushButton("Browse", cfgBox);
    connect(engBrowse, &QPushButton::clicked, this, &MainWindow::browseEngine);
    auto* engRow = new QHBoxLayout();
    engRow->addWidget(engineEdit_);
    engRow->addWidget(engBrowse);
    form->addRow("ent8.exe:", engRow);

    includeEdit_ = new QLineEdit(cfgBox);
    includeEdit_->setPlaceholderText("Optional comma-separated function substrings");
    form->addRow("Include Filter:", includeEdit_);

    excludeEdit_ = new QLineEdit(cfgBox);
    excludeEdit_->setPlaceholderText("Optional comma-separated function substrings");
    form->addRow("Exclude Filter:", excludeEdit_);

    auto* wmLbl = new QLabel(".ent80  /  .ent81  /  .ent82  (randomized slack and entry offset)", cfgBox);
    wmLbl->setStyleSheet("color: #9BA5B4;");
    form->addRow("Sections:", wmLbl);
    root->addWidget(cfgBox);

    auto* hardBox = new QGroupBox("Active Hardening Pipeline", w);
    auto* hLay = new QVBoxLayout(hardBox);
    hardeningTree_ = new QTreeWidget(hardBox);
    hardeningTree_->setHeaderLabels({"Layer", "Status / Detail"});
    hardeningTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    hardeningTree_->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    const pair<const char*, const char*> rows[] = {
        {"OEP Protection", "3-stage OepVm, non-invertible ARX code mask, blinded return RVA"},
        {"Entry Transfer", "Randomized CET-safe indirect register transfer (rax / r10 / r11)"},
        {"Integrity Sealing", "DOS/NT/section headers, .text, .rdata, stub tail, target prologue, 64/64 .ent80"},
        {"Post-OEP Secret Wipe", "All 25 slots wiped on non-TLS EXEs; EP shares wiped on non-DLL TLS EXEs"},
        {"Trampolines", "Shuffled encrypted indirect FF 25 jump tables (zero plain E9)"},
        {"Anti-Analysis", "Internal PEB, NtGlobalFlag, live RFLAGS.TF, and RDTSC checks in both VMs"},
        {"Randomness & I/O", "BCryptGenRandom CSPRNG seeding, atomic temp-file save, self-overwrite refusal"},
    };
    for (const auto& [k, v] : rows) {
        auto* item = new QTreeWidgetItem(hardeningTree_, QStringList{QString::fromLatin1(k), QString::fromLatin1(v)});
        item->setForeground(0, QColor("#E2E6ED"));
        item->setForeground(1, QColor("#9BA5B4"));
    }
    hLay->addWidget(hardeningTree_);
    root->addWidget(hardBox, 1);
    return w;
}

QWidget* MainWindow::buildLogView() {
    auto* w = new QWidget(this);
    auto* root = new QVBoxLayout(w);
    root->setContentsMargins(16, 14, 16, 10);
    root->setSpacing(8);
    auto* bar = new QHBoxLayout();
    auto* title = new QLabel("Full Build & Verification Output", w);
    title->setStyleSheet("font-weight: 600; color: #CBD5E1;");
    auto* btnClear = new QPushButton("Clear", w);
    auto* btnSave = new QPushButton("Save Log...", w);
    connect(btnClear, &QPushButton::clicked, this, [this]() {
        dockLog_->clear();
        fullLog_->clear();
    });
    connect(btnSave, &QPushButton::clicked, this, [this]() {
        const QString p = QFileDialog::getSaveFileName(this, "Save Log", "ent8_build.log", "Log Files (*.log *.txt)");
        if (p.isEmpty())
            return;
        QFile f(p);
        if (f.open(QIODevice::WriteOnly | QIODevice::Truncate))
            f.write(fullLog_->toPlainText().toUtf8());
    });
    bar->addWidget(title);
    bar->addStretch();
    bar->addWidget(btnClear);
    bar->addWidget(btnSave);
    root->addLayout(bar);

    fullLog_ = new QPlainTextEdit(w);
    fullLog_->setReadOnly(true);
    fullLog_->setMaximumBlockCount(10000);
    root->addWidget(fullLog_, 1);
    return w;
}

QString MainWindow::defaultEnginePath() const {
    const QString adjacent = QDir(QCoreApplication::applicationDirPath()).filePath("ent8.exe");
    if (QFileInfo::exists(adjacent))
        return adjacent;
    return "ent8.exe";
}

QString MainWindow::resolveOutputPath() const {
    const QString explicitOut = outputEdit_->text().trimmed();
    if (!explicitOut.isEmpty())
        return explicitOut;
    QFileInfo fi(report_.filePath);
    return fi.absolutePath() + "/" + fi.completeBaseName() + ".ent8." + fi.suffix();
}

void MainWindow::dragEnterEvent(QDragEnterEvent* event) {
    if (event->mimeData()->hasUrls())
        event->acceptProposedAction();
}

void MainWindow::dropEvent(QDropEvent* event) {
    const auto urls = event->mimeData()->urls();
    if (!urls.isEmpty()) {
        const QString path = urls.first().toLocalFile();
        if (path.endsWith(".ent8proj", Qt::CaseInsensitive)) {
            QFile f(path);
            if (f.open(QIODevice::ReadOnly)) {
                const auto obj = QJsonDocument::fromJson(f.readAll()).object();
                const QString tgt = obj.value("target").toString();
                if (!tgt.isEmpty()) {
                    loadBinary(tgt);
                    outputEdit_->setText(obj.value("output").toString());
                    includeEdit_->setText(obj.value("include").toString());
                    excludeEdit_->setText(obj.value("exclude").toString());
                    const int idx = profileBox_->findData(obj.value("profile").toString("balanced"));
                    if (idx >= 0)
                        profileBox_->setCurrentIndex(idx);
                    projectPath_ = path;
                }
            }
        } else {
            loadBinary(path);
        }
    }
}

void MainWindow::openBinaryDialog() {
    const QString path =
        QFileDialog::getOpenFileName(this, "Select Target PE", QString(), "PE Binaries (*.exe *.dll *.sys)");
    if (!path.isEmpty())
        loadBinary(path);
}

void MainWindow::openProjectDialog() {
    const QString path =
        QFileDialog::getOpenFileName(this, "Open ent8 Project", QString(), "ent8 Projects (*.ent8proj *.json)");
    if (path.isEmpty())
        return;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        QMessageBox::warning(this, "ent8", "Failed to open project file.");
        return;
    }
    const auto doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject()) {
        QMessageBox::warning(this, "ent8", "Invalid project JSON file.");
        return;
    }
    const auto obj = doc.object();
    const QString tgt = obj.value("target").toString();
    if (!tgt.isEmpty())
        loadBinary(tgt);
    outputEdit_->setText(obj.value("output").toString());
    engineEdit_->setText(obj.value("engine").toString(defaultEnginePath()));
    includeEdit_->setText(obj.value("include").toString());
    excludeEdit_->setText(obj.value("exclude").toString());
    const int idx = profileBox_->findData(obj.value("profile").toString("balanced"));
    if (idx >= 0)
        profileBox_->setCurrentIndex(idx);
    projectPath_ = path;
    appendLog("Loaded project: " + path);
}

void MainWindow::saveProjectDialog() {
    if (!report_.valid)
        return;
    const QString suggested = projectPath_.isEmpty() ? (report_.filePath + ".ent8proj") : projectPath_;
    const QString path =
        QFileDialog::getSaveFileName(this, "Save ent8 Project", suggested, "ent8 Projects (*.ent8proj)");
    if (path.isEmpty())
        return;
    QJsonObject obj;
    obj.insert("target", report_.filePath);
    obj.insert("output", outputEdit_->text().trimmed());
    obj.insert("engine", engineEdit_->text().trimmed());
    obj.insert("profile", profileBox_->currentData().toString());
    obj.insert("include", includeEdit_->text().trimmed());
    obj.insert("exclude", excludeEdit_->text().trimmed());
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        QMessageBox::warning(this, "ent8", "Failed to save project file.");
        return;
    }
    f.write(QJsonDocument(obj).toJson(QJsonDocument::Indented));
    projectPath_ = path;
    appendLog("Saved project: " + path);
}

void MainWindow::browseOutput() {
    const QString path =
        QFileDialog::getSaveFileName(this, "Select Output PE", resolveOutputPath(), "PE Binaries (*.exe *.dll *.sys)");
    if (!path.isEmpty())
        outputEdit_->setText(path);
}

void MainWindow::browseEngine() {
    const QString path =
        QFileDialog::getOpenFileName(this, "Select ent8.exe", engineEdit_->text(), "Executable (*.exe)");
    if (!path.isEmpty())
        engineEdit_->setText(path);
}

void MainWindow::loadBinary(const QString& path) {
    const PeReport rep = inspectPeFile(path);
    if (!rep.valid) {
        QMessageBox::warning(this, "ent8", "Could not parse PE file:\n" + rep.error);
        return;
    }
    report_ = rep;
    lastProtectedPath_.clear();
    populateReport(rep);
    recordRecentFile(path);
    rootStack_->setCurrentIndex(1);
    navList_->setCurrentRow(0);
    actSaveProj_->setEnabled(true);
    const bool canProtect = !rep.alreadyProtected && !rep.isDotNet;
    protectBtn_->setEnabled(canProtect);
    actProtect_->setEnabled(canProtect);
    actVerify_->setEnabled(rep.alreadyProtected);
    actOpenOutDir_->setEnabled(true);
    if (rep.alreadyProtected)
        lastProtectedPath_ = rep.filePath;
    statusState_->setText(canProtect ? "Ready to protect" : "Inspection only");
    statusMeta_->setText(QString("%1  |  %2  |  %3").arg(rep.arch, rep.fileType, rep.detectedLanguage));
    headerBadge_->setText(QString("%1  |  %2 %3  |  %4")
                              .arg(QFileInfo(rep.filePath).fileName(), rep.arch, rep.fileType, rep.detectedLanguage));
    appendLog(
        QString("Loaded %1 (%2 %3, detected: %4)").arg(rep.filePath, rep.arch, rep.fileType, rep.detectedLanguage));
}

void MainWindow::populateReport(const PeReport& rep) {
    QFileInfo fi(rep.filePath);
    ovName_->setText(fi.fileName());
    ovPath_->setText(rep.filePath);
    ovLang_->setText(rep.detectedLanguage);
    ovLangDetail_->setText(rep.detectionDetail);
    ovArchType_->setText(QString("%1  /  %2  (%3)").arg(rep.arch, rep.fileType, rep.subsystem));
    ovEp_->setText(QString("0x%1").arg(rep.entryPointRva, 8, 16, QChar('0')).toUpper());
    ovSize_->setText(QString("%1  /  %2").arg(fmtBytes(rep.fileSize), fmtBytes(rep.sizeOfImage)));
    ovImports_->setText(QString("%1 DLLs, %2 symbols").arg(rep.importDllCount).arg(rep.importSymbolCount));
    ovFuncs_->setText(rep.pdataFunctionCount > 0 ? QString::number(rep.pdataFunctionCount) : "PDB / x86 fallback");
    ovPdb_->setText(rep.siblingPdbFound ? "Found" : (rep.hasCodeView ? "Referenced (missing)" : "None"));

    QStringList flags;
    if (rep.hasCfg)
        flags << "CFG";
    if (rep.hasCet)
        flags << "CET";
    if (rep.hasTlsCallbacks)
        flags << "TLS";
    if (rep.hasSignature)
        flags << "Signed";
    if (rep.alreadyProtected)
        flags << "Protected (ent8)";
    ovFlags_->setText(flags.isEmpty() ? "None" : flags.join("  |  "));

    QStringList warnings;
    if (rep.alreadyProtected)
        warnings << "This binary is already protected by ent8 (double-protection refused).";
    if (rep.isDotNet)
        warnings << "Managed .NET assemblies are not supported (native x86/x64 PE only).";
    if (rep.hasSignature && !rep.alreadyProtected)
        warnings << "Existing Authenticode signature will be stripped; re-sign the output after protection.";
    if (warnings.isEmpty()) {
        ovWarn_->setVisible(false);
    } else {
        ovWarn_->setText(warnings.join(" "));
        ovWarn_->setVisible(true);
    }

    sectionTable_->setRowCount(static_cast<int>(rep.sections.size()));
    for (int i = 0; i < static_cast<int>(rep.sections.size()); ++i) {
        const auto& s = rep.sections[static_cast<size_t>(i)];
        sectionTable_->setItem(i, 0, new QTableWidgetItem(s.name));
        sectionTable_->setItem(
            i, 1, new QTableWidgetItem(QString("0x%1").arg(s.virtualAddress, 8, 16, QChar('0')).toUpper()));
        sectionTable_->setItem(i, 2, new QTableWidgetItem(fmtBytes(s.virtualSize)));
        sectionTable_->setItem(i, 3, new QTableWidgetItem(fmtBytes(s.rawSize)));
        sectionTable_->setItem(
            i, 4,
            new QTableWidgetItem(QString("%1  |  %2").arg(fmtPerms(s.characteristics)).arg(s.entropy, 0, 'f', 2)));
    }

    importList_->clear();
    importList_->addItems(rep.importDlls);

    fnTable_->setRowCount(static_cast<int>(rep.functions.size()));
    for (int i = 0; i < static_cast<int>(rep.functions.size()); ++i) {
        const auto& fn = rep.functions[static_cast<size_t>(i)];
        fnTable_->setItem(i, 0, new QTableWidgetItem(fn.name));
        fnTable_->setItem(i, 1, new QTableWidgetItem(QString("0x%1").arg(fn.rva, 8, 16, QChar('0')).toUpper()));
        fnTable_->setItem(i, 2, new QTableWidgetItem(QString::number(fn.size)));
    }
    fnCount_->setText(rep.pdataFunctionCount > rep.functions.size()
                          ? QString("Showing %1 of %2 functions").arg(rep.functions.size()).arg(rep.pdataFunctionCount)
                          : QString("%1 functions").arg(rep.functions.size()));
}

void MainWindow::filterFunctions(const QString& text) {
    const QString q = text.trimmed().toLower();
    int shown = 0;
    for (int r = 0; r < fnTable_->rowCount(); ++r) {
        const bool match = q.isEmpty() || fnTable_->item(r, 0)->text().toLower().contains(q) ||
                           fnTable_->item(r, 1)->text().toLower().contains(q);
        fnTable_->setRowHidden(r, !match);
        if (match)
            ++shown;
    }
    fnCount_->setText(QString("%1 shown").arg(shown));
}

void MainWindow::addSelectedFnToInclude() {
    const auto rows = fnTable_->selectionModel()->selectedRows();
    if (rows.isEmpty())
        return;
    QStringList cur = includeEdit_->text().split(',', Qt::SkipEmptyParts);
    for (auto& s : cur)
        s = s.trimmed();
    for (const auto& idx : rows) {
        const QString nm = fnTable_->item(idx.row(), 0)->text();
        if (!cur.contains(nm))
            cur << nm;
    }
    includeEdit_->setText(cur.join(", "));
    appendLog("Updated include filter.");
}

void MainWindow::addSelectedFnToExclude() {
    const auto rows = fnTable_->selectionModel()->selectedRows();
    if (rows.isEmpty())
        return;
    QStringList cur = excludeEdit_->text().split(',', Qt::SkipEmptyParts);
    for (auto& s : cur)
        s = s.trimmed();
    for (const auto& idx : rows) {
        const QString nm = fnTable_->item(idx.row(), 0)->text();
        if (!cur.contains(nm))
            cur << nm;
    }
    excludeEdit_->setText(cur.join(", "));
    appendLog("Updated exclude filter.");
}

void MainWindow::clearFunctionFilters() {
    includeEdit_->clear();
    excludeEdit_->clear();
    appendLog("Cleared function filters.");
}

void MainWindow::refreshRecentFiles() {
    QSettings st;
    const QStringList recent = st.value("recentFiles").toStringList();
    recentList_->clear();
    for (const QString& p : recent) {
        if (!QFileInfo::exists(p))
            continue;
        auto* item = new QListWidgetItem(QFileInfo(p).fileName() + "   (" + p + ")", recentList_);
        item->setData(Qt::UserRole, p);
    }
}

void MainWindow::recordRecentFile(const QString& path) {
    QSettings st;
    QStringList recent = st.value("recentFiles").toStringList();
    recent.removeAll(path);
    recent.prepend(path);
    while (recent.size() > 8)
        recent.removeLast();
    st.setValue("recentFiles", recent);
    refreshRecentFiles();
}

void MainWindow::setRunning(bool running) {
    const bool canProtect = report_.valid && !report_.alreadyProtected && !report_.isDotNet;
    protectBtn_->setEnabled(!running && canProtect);
    actProtect_->setEnabled(!running && canProtect);
    cancelBtn_->setEnabled(running);
    actCancel_->setEnabled(running);
}

void MainWindow::appendLog(const QString& text) {
    if (dockLog_)
        dockLog_->appendPlainText(text);
    if (fullLog_)
        fullLog_->appendPlainText(text);
}

void MainWindow::startProtection() {
    if (!report_.valid || report_.alreadyProtected || report_.isDotNet)
        return;
    const QString engine = engineEdit_->text().trimmed();
    if (engine.isEmpty() || (engine != "ent8.exe" && !QFileInfo::exists(engine))) {
        QMessageBox::warning(this, "ent8", "Locate ent8.exe in Options before protecting.");
        navList_->setCurrentRow(2);
        return;
    }

    const QString outPath = resolveOutputPath();
    if (QFileInfo(outPath).canonicalFilePath().compare(QFileInfo(report_.filePath).canonicalFilePath(),
                                                       Qt::CaseInsensitive) == 0 &&
        !QFileInfo(outPath).canonicalFilePath().isEmpty()) {
        QMessageBox::warning(this, "ent8", "Output path must differ from input path.");
        return;
    }

    QStringList args;
    args << "--profile" << profileBox_->currentData().toString();
    args << "-o" << outPath;
    for (const QString& item : includeEdit_->text().split(',', Qt::SkipEmptyParts)) {
        const QString t = item.trimmed();
        if (!t.isEmpty())
            args << "--include-fn" << t;
    }
    for (const QString& item : excludeEdit_->text().split(',', Qt::SkipEmptyParts)) {
        const QString t = item.trimmed();
        if (!t.isEmpty())
            args << "--exclude-fn" << t;
    }
    args << report_.filePath;

    dockLog_->clear();
    fullLog_->clear();
    partialLine_.clear();
    lastProtectedPath_ = outPath;
    appendLog("Executing: " + engine + " " + args.join(' '));
    statusState_->setText("Protecting...");
    runTimer_.start();
    setRunning(true);
    proc_->setWorkingDirectory(QFileInfo(report_.filePath).absolutePath());
    proc_->start(engine, args);
}

void MainWindow::cancelProtection() {
    if (proc_->state() != QProcess::NotRunning)
        proc_->kill();
}

void MainWindow::handleOutput() {
    partialLine_ += QString::fromUtf8(proc_->readAllStandardOutput());
    partialLine_.replace("\r\n", "\n");
    int nl = partialLine_.lastIndexOf('\n');
    if (nl >= 0) {
        const QString chunk = partialLine_.left(nl);
        partialLine_.remove(0, nl + 1);
        appendLog(chunk);
    }
}

void MainWindow::handleFinished(int exitCode, QProcess::ExitStatus status) {
    if (!partialLine_.isEmpty()) {
        appendLog(partialLine_);
        partialLine_.clear();
    }
    setRunning(false);
    const double secs = static_cast<double>(runTimer_.elapsed()) / 1000.0;
    if (status == QProcess::CrashExit) {
        statusState_->setText("Terminated");
        appendLog("Process terminated abnormally.");
        return;
    }
    if (exitCode == 0 && QFileInfo::exists(lastProtectedPath_)) {
        statusState_->setText(QString("Protected in %1s").arg(secs, 0, 'f', 2));
        actVerify_->setEnabled(true);
        actOpenOutDir_->setEnabled(true);
        appendLog(QString("Completed successfully in %1s -> %2").arg(secs, 0, 'f', 2).arg(lastProtectedPath_));
        verifyOutput();
    } else {
        statusState_->setText(QString("Failed (exit %1)").arg(exitCode));
        appendLog(QString("Protection failed with exit code %1.").arg(exitCode));
    }
}

void MainWindow::verifyOutput() {
    if (lastProtectedPath_.isEmpty() || !QFileInfo::exists(lastProtectedPath_)) {
        appendLog("No protected output file available to verify.");
        return;
    }
    appendLog("--- Static Hardening Verification ---");
    for (const QString& line : verifyProtectedPe(lastProtectedPath_))
        appendLog(line);
}

void MainWindow::openOutputFolder() {
    const QString target = lastProtectedPath_.isEmpty() ? report_.filePath : lastProtectedPath_;
    if (target.isEmpty())
        return;
    QDesktopServices::openUrl(QUrl::fromLocalFile(QFileInfo(target).absolutePath()));
}

void MainWindow::showAboutDialog() {
    QMessageBox box(this);
    box.setWindowTitle("About ent8");
    box.setIconPixmap(QPixmap(":/ent8.png").scaled(64, 64, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    box.setText("ent8 Software Protection v1.0.0");
    box.setInformativeText("Bin2Bin Windows PE x64 / x86 Protection\n"
                           "Copyright (c) 2026 x86byte\n"
                           "Licensed under GNU Affero General Public License v3.0 (AGPL-3.0).");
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
