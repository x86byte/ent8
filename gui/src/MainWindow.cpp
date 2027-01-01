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
#include <QAction>
#include <QColor>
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
#include <QGraphicsBlurEffect>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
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
#include <QProgressBar>
#include <QPushButton>
#include <QSettings>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStackedWidget>
#include <QStatusBar>
#include <QTableWidget>
#include <QTimer>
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

} // namespace

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle("ent8 Software Protection");
    setWindowIcon(QIcon(":/ent8.png"));
    resize(1220, 760);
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
    connect(proc_, &QProcess::errorOccurred, this, [this](QProcess::ProcessError err) {
        if (cancelRequested_ || !runTickTimer_->isActive())
            return;
        runTickTimer_->stop();
        setRunning(false);
        const double secs = static_cast<double>(runTimer_.elapsed()) / 1000.0;
        const QString msg = QString("Failed to launch/run protection engine (%1, error %2).")
                                .arg(proc_->errorString())
                                .arg(static_cast<int>(err));
        statusState_->setText("Launch failed");
        appendLog(msg);
        updateProtectDialogDone(false, false, secs, msg);
    });

    runTickTimer_ = new QTimer(this);
    runTickTimer_->setInterval(100);
    connect(runTickTimer_, &QTimer::timeout, this, [this]() {
        if (!protDlg_ || !protDlg_->isVisible() || proc_->state() == QProcess::NotRunning)
            return;
        const double secs = static_cast<double>(runTimer_.elapsed()) / 1000.0;
        statusState_->setText(QString("Protecting... (%1s)").arg(secs, 0, 'f', 1));
    });

    refreshRecentFiles();
    refreshAppliedLayers();
    setRunning(false);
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
    auto* actLic = helpMenu->addAction("License && Ownership Notice");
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

    auto* profLbl = new QLabel(" Profile:", tb);
    profLbl->setStyleSheet("color: #CCCCCC;");
    tb->addWidget(profLbl);
    tbProfileBox_ = new QComboBox(tb);
    tbProfileBox_->addItem("balanced", "balanced");
    tbProfileBox_->addItem("light", "light");
    tbProfileBox_->addItem("max", "max");
    tbProfileBox_->setFixedWidth(100);
    connect(tbProfileBox_, qOverload<int>(&QComboBox::currentIndexChanged), this, &MainWindow::syncProfileFromToolbar);
    tb->addWidget(tbProfileBox_);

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

    auto* box = new QFrame(page);
    box->setObjectName("welcomeBox");
    box->setFixedWidth(640);
    auto* boxLay = new QVBoxLayout(box);
    boxLay->setContentsMargins(0, 0, 0, 0);
    boxLay->setSpacing(0);

    auto* hdr = new QFrame(box);
    hdr->setObjectName("welcomeHeader");
    auto* hdrLay = new QHBoxLayout(hdr);
    hdrLay->setContentsMargins(16, 12, 16, 12);
    auto* logoLbl = new QLabel(hdr);
    logoLbl->setPixmap(QPixmap(":/ent8.png").scaled(44, 44, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    hdrLay->addWidget(logoLbl);
    hdrLay->addSpacing(10);
    auto* titleCol = new QVBoxLayout();
    titleCol->setSpacing(2);
    auto* title = new QLabel("ent8 Software Protection", hdr);
    title->setObjectName("welcomeTitle");
    auto* sub = new QLabel("Windows PE x64 / x86 Protector  |  Copyright (c) 2026 x86byte", hdr);
    sub->setObjectName("welcomeSub");
    titleCol->addWidget(title);
    titleCol->addWidget(sub);
    hdrLay->addLayout(titleCol, 1);
    boxLay->addWidget(hdr);

    auto* body = new QHBoxLayout();
    body->setContentsMargins(16, 14, 16, 14);
    body->setSpacing(16);

    auto* recentCol = new QVBoxLayout();
    recentCol->setSpacing(6);
    auto* recentTitle = new QLabel("Recent Files", box);
    recentTitle->setStyleSheet("color: #CCCCCC; font-weight: 600;");
    recentList_ = new QListWidget(box);
    recentList_->setFixedHeight(175);
    connect(recentList_, &QListWidget::itemDoubleClicked, this,
            [this](QListWidgetItem* item) { loadBinary(item->data(Qt::UserRole).toString()); });
    recentCol->addWidget(recentTitle);
    recentCol->addWidget(recentList_);
    body->addLayout(recentCol, 3);

    auto* actionCol = new QVBoxLayout();
    actionCol->setSpacing(6);
    auto* actionTitle = new QLabel("Actions", box);
    actionTitle->setStyleSheet("color: #CCCCCC; font-weight: 600;");
    auto* bOpen = new QPushButton("Open Binary...", box);
    bOpen->setObjectName("primaryBtn");
    auto* bProj = new QPushButton("Open Project...", box);
    auto* bLic = new QPushButton("License && Notice", box);
    auto* bAbout = new QPushButton("About ent8", box);
    connect(bOpen, &QPushButton::clicked, this, &MainWindow::openBinaryDialog);
    connect(bProj, &QPushButton::clicked, this, &MainWindow::openProjectDialog);
    connect(bLic, &QPushButton::clicked, this, &MainWindow::showLicenseDialog);
    connect(bAbout, &QPushButton::clicked, this, &MainWindow::showAboutDialog);
    actionCol->addWidget(actionTitle);
    actionCol->addWidget(bOpen);
    actionCol->addWidget(bProj);
    actionCol->addWidget(bLic);
    actionCol->addWidget(bAbout);
    actionCol->addStretch();
    body->addLayout(actionCol, 2);

    boxLay->addLayout(body);

    auto* footer = new QFrame(box);
    footer->setObjectName("welcomeFooter");
    auto* footLay = new QHBoxLayout(footer);
    footLay->setContentsMargins(16, 7, 16, 7);
    auto* footLbl = new QLabel(
        "Drag and drop a PE file (.exe, .dll, .sys) or project (.ent8proj) anywhere in this window.", footer);
    footLbl->setObjectName("welcomeSub");
    footLay->addWidget(footLbl);
    boxLay->addWidget(footer);

    outer->addWidget(box, 0, Qt::AlignCenter);
    outer->addStretch(1);
    return page;
}

QWidget* MainWindow::buildWorkspacePage() {
    auto* page = new QWidget(this);
    auto* mainLayout = new QHBoxLayout(page);
    mainLayout->setContentsMargins(0, 0, 0, 0);
    mainLayout->setSpacing(0);

    // Classic left sidebar: navigation + live protection layers summary
    auto* sidebar = new QFrame(page);
    sidebar->setObjectName("sidebar");
    sidebar->setFixedWidth(232);
    auto* sideLay = new QVBoxLayout(sidebar);
    sideLay->setContentsMargins(0, 0, 0, 0);
    sideLay->setSpacing(0);

    auto* navHdr = new QLabel("PROJECT", sidebar);
    navHdr->setObjectName("sideHeaderTop");
    sideLay->addWidget(navHdr);

    navList_ = new QListWidget(sidebar);
    navList_->setObjectName("navList");
    navList_->setUniformItemSizes(true);
    navList_->setSpacing(2);
    navList_->setVerticalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    navList_->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    for (const char* label : {"Overview", "Functions", "Options", "Build Log"}) {
        auto* item = new QListWidgetItem(label, navList_);
        item->setSizeHint(QSize(0, 36));
    }
    navList_->setFixedHeight(4 * 36 + 3 * 2 + 12);
    navList_->setCurrentRow(0);
    sideLay->addWidget(navList_);
    sideLay->addSpacing(8);

    auto* layerHdr = new QLabel("APPLIED LAYERS", sidebar);
    layerHdr->setObjectName("sideHeader");
    sideLay->addWidget(layerHdr);

    sideLayers_ = new QTreeWidget(sidebar);
    sideLayers_->setObjectName("sideLayers");
    sideLayers_->setHeaderHidden(true);
    sideLayers_->setRootIsDecorated(false);
    sideLayers_->setUniformRowHeights(true);
    sideLayers_->setColumnCount(2);
    sideLayers_->header()->setStretchLastSection(false);
    sideLayers_->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    sideLayers_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    connect(sideLayers_, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item) {
        if (!item)
            return;
        navList_->setCurrentRow(2);
        const QString key = item->text(0);
        for (int i = 0; i < hardeningTree_->topLevelItemCount(); ++i) {
            auto* row = hardeningTree_->topLevelItem(i);
            if (row->text(0) == key) {
                hardeningTree_->setCurrentItem(row);
                hardeningTree_->scrollToItem(row);
                break;
            }
        }
    });
    sideLay->addWidget(sideLayers_, 1);

    sideProfileLbl_ = new QLabel("Profile: balanced", sidebar);
    sideProfileLbl_->setObjectName("sideFooter");
    sideLay->addWidget(sideProfileLbl_);

    mainLayout->addWidget(sidebar);

    auto* rightSplit = new QSplitter(Qt::Vertical, page);
    viewStack_ = new QStackedWidget(rightSplit);
    viewStack_->addWidget(buildOverviewView());
    viewStack_->addWidget(buildFunctionsView());
    viewStack_->addWidget(buildOptionsView());
    viewStack_->addWidget(buildLogView());
    rightSplit->addWidget(viewStack_);

    auto* dockWrap = new QWidget(rightSplit);
    auto* dockLayout = new QVBoxLayout(dockWrap);
    dockLayout->setContentsMargins(8, 4, 8, 6);
    dockLayout->setSpacing(4);
    auto* dockHdr = new QHBoxLayout();
    auto* dockTitle = new QLabel("BUILD LOG", dockWrap);
    dockTitle->setStyleSheet("color: #BBBBBB; font-size: 10px; font-weight: 600;");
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
    rightSplit->setSizes({490, 145});

    connect(navList_, &QListWidget::currentRowChanged, viewStack_, &QStackedWidget::setCurrentIndex);
    mainLayout->addWidget(rightSplit, 1);
    return page;
}

QWidget* MainWindow::buildOverviewView() {
    auto* w = new QWidget(this);
    auto* root = new QVBoxLayout(w);
    root->setContentsMargins(10, 8, 10, 8);
    root->setSpacing(8);

    auto* topCard = new QGroupBox("Target Summary", w);
    auto* topLay = new QVBoxLayout(topCard);
    topLay->setSpacing(8);
    auto* headRow = new QHBoxLayout();
    auto* textCol = new QVBoxLayout();
    textCol->setSpacing(2);
    ovName_ = new QLabel("-", topCard);
    ovName_->setStyleSheet("font-size: 15px; font-weight: 600; color: #EAEAEA;");
    ovPath_ = new QLabel("-", topCard);
    ovPath_->setStyleSheet("color: #969696; font-size: 11px; font-family: \"Consolas\", monospace;");
    ovPath_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    textCol->addWidget(ovName_);
    textCol->addWidget(ovPath_);
    headRow->addLayout(textCol, 1);
    topLay->addLayout(headRow);

    auto* grid = new QGridLayout();
    grid->setHorizontalSpacing(18);
    grid->setVerticalSpacing(3);
    grid->addWidget(makeCardStat(topCard, "ARCH / TYPE", ovArchType_), 0, 0);
    grid->addWidget(ovArchType_, 1, 0);
    grid->addWidget(makeCardStat(topCard, "TOOLCHAIN", ovLang_), 0, 1);
    grid->addWidget(ovLang_, 1, 1);
    grid->addWidget(makeCardStat(topCard, "ENTRY POINT RVA", ovEp_), 0, 2);
    grid->addWidget(ovEp_, 1, 2);
    grid->addWidget(makeCardStat(topCard, "FILE / IMAGE SIZE", ovSize_), 0, 3);
    grid->addWidget(ovSize_, 1, 3);
    grid->addWidget(makeCardStat(topCard, "FUNCTIONS (.PDATA)", ovFuncs_), 2, 0);
    grid->addWidget(ovFuncs_, 3, 0);
    grid->addWidget(makeCardStat(topCard, "IMPORTS", ovImports_), 2, 1);
    grid->addWidget(ovImports_, 3, 1);
    grid->addWidget(makeCardStat(topCard, "PDB SYMBOLS", ovPdb_), 2, 2);
    grid->addWidget(ovPdb_, 3, 2);
    grid->addWidget(makeCardStat(topCard, "PE FLAGS", ovFlags_), 2, 3);
    grid->addWidget(ovFlags_, 3, 3);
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
    sectionTable_->verticalHeader()->setDefaultSectionSize(22);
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
    root->setContentsMargins(10, 8, 10, 8);
    root->setSpacing(6);

    auto* bar = new QHBoxLayout();
    fnSearch_ = new QLineEdit(w);
    fnSearch_->setPlaceholderText("Filter functions by name or RVA...");
    connect(fnSearch_, &QLineEdit::textChanged, this, &MainWindow::filterFunctions);
    auto* bInc = new QPushButton("Include", w);
    auto* bExc = new QPushButton("Exclude", w);
    auto* bClr = new QPushButton("Clear Filters", w);
    connect(bInc, &QPushButton::clicked, this, &MainWindow::addSelectedFnToInclude);
    connect(bExc, &QPushButton::clicked, this, &MainWindow::addSelectedFnToExclude);
    connect(bClr, &QPushButton::clicked, this, &MainWindow::clearFunctionFilters);
    fnCount_ = new QLabel("0 functions", w);
    fnCount_->setStyleSheet("color: #969696;");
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
    fnTable_->verticalHeader()->setDefaultSectionSize(22);
    fnTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    fnTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
    root->addWidget(fnTable_, 1);
    return w;
}

QWidget* MainWindow::buildOptionsView() {
    auto* w = new QWidget(this);
    auto* root = new QVBoxLayout(w);
    root->setContentsMargins(10, 8, 10, 8);
    root->setSpacing(8);

    auto* cfgBox = new QGroupBox("Protection Settings", w);
    auto* form = new QFormLayout(cfgBox);
    form->setHorizontalSpacing(14);
    form->setVerticalSpacing(6);

    profileBox_ = new QComboBox(cfgBox);
    profileBox_->addItem("balanced", "balanced");
    profileBox_->addItem("light", "light");
    profileBox_->addItem("max", "max");
    connect(profileBox_, qOverload<int>(&QComboBox::currentIndexChanged), this, &MainWindow::syncProfileFromOptions);
    form->addRow("Profile:", profileBox_);

    outputEdit_ = new QLineEdit(cfgBox);
    outputEdit_->setPlaceholderText("Default: <name>.ent8.<ext> next to target");
    auto* outBrowse = new QPushButton("Browse...", cfgBox);
    connect(outBrowse, &QPushButton::clicked, this, &MainWindow::browseOutput);
    auto* outRow = new QHBoxLayout();
    outRow->setSpacing(4);
    outRow->addWidget(outputEdit_);
    outRow->addWidget(outBrowse);
    form->addRow("Output PE:", outRow);

    engineEdit_ = new QLineEdit(defaultEnginePath(), cfgBox);
    auto* engBrowse = new QPushButton("Browse...", cfgBox);
    connect(engBrowse, &QPushButton::clicked, this, &MainWindow::browseEngine);
    auto* engRow = new QHBoxLayout();
    engRow->setSpacing(4);
    engRow->addWidget(engineEdit_);
    engRow->addWidget(engBrowse);
#ifdef _WIN32
    form->addRow("ent8.exe:", engRow);
#else
    form->addRow("ent8:", engRow);
#endif

    includeEdit_ = new QLineEdit(cfgBox);
    includeEdit_->setPlaceholderText("Optional comma-separated function substrings");
    form->addRow("Include Filter:", includeEdit_);

    excludeEdit_ = new QLineEdit(cfgBox);
    excludeEdit_->setPlaceholderText("Optional comma-separated function substrings");
    form->addRow("Exclude Filter:", excludeEdit_);

    auto* wmLbl = new QLabel("Watermarked .ent8<n> section names randomized per build", cfgBox);
    wmLbl->setStyleSheet("color: #969696; font-family: \"Consolas\", monospace;");
    form->addRow("Sections:", wmLbl);
    root->addWidget(cfgBox);

    auto* hardBox = new QGroupBox("Active Protection Pipeline", w);
    auto* hLay = new QVBoxLayout(hardBox);
    hardeningTree_ = new QTreeWidget(hardBox);
    hardeningTree_->setHeaderLabels({"Layer", "State", "Detail"});
    hardeningTree_->setRootIsDecorated(false);
    hardeningTree_->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    hardeningTree_->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    hardeningTree_->header()->setSectionResizeMode(2, QHeaderView::Stretch);
    hLay->addWidget(hardeningTree_);
    root->addWidget(hardBox, 1);
    return w;
}

QWidget* MainWindow::buildLogView() {
    auto* w = new QWidget(this);
    auto* root = new QVBoxLayout(w);
    root->setContentsMargins(10, 8, 10, 8);
    root->setSpacing(6);
    auto* bar = new QHBoxLayout();
    auto* title = new QLabel("Build & Verification Output", w);
    title->setStyleSheet("font-weight: 600; color: #CCCCCC;");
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

void MainWindow::syncProfileFromToolbar(int index) {
    if (!profileBox_ || index < 0)
        return;
    {
        QSignalBlocker block(profileBox_);
        profileBox_->setCurrentIndex(index);
    }
    refreshAppliedLayers();
}

void MainWindow::syncProfileFromOptions(int index) {
    if (!tbProfileBox_ || index < 0)
        return;
    {
        QSignalBlocker block(tbProfileBox_);
        tbProfileBox_->setCurrentIndex(index);
    }
    refreshAppliedLayers();
}

void MainWindow::refreshAppliedLayers() {
    const QString profile = profileBox_ ? profileBox_->currentData().toString() : "balanced";
    const auto specs = ent8_ui::buildLayerSpecs(profile, report_);

    if (sideProfileLbl_)
        sideProfileLbl_->setText("Profile: " + profile);

    if (sideLayers_) {
        sideLayers_->clear();
        for (const auto& s : specs) {
            auto* item = new QTreeWidgetItem(sideLayers_, QStringList{s.name, "[" + s.state + "]"});
            item->setForeground(0, QColor("#CCCCCC"));
            item->setForeground(1, s.stateColor);
            item->setTextAlignment(1, Qt::AlignRight | Qt::AlignVCenter);
            item->setToolTip(0, s.detail);
            item->setToolTip(1, s.detail);
        }
    }

    if (hardeningTree_) {
        hardeningTree_->clear();
        for (const auto& s : specs) {
            auto* item = new QTreeWidgetItem(hardeningTree_, QStringList{s.name, s.state, s.detail});
            item->setForeground(0, QColor("#EAEAEA"));
            item->setForeground(1, s.stateColor);
            item->setForeground(2, QColor("#A8A8A8"));
        }
    }
}

QString MainWindow::defaultEnginePath() const {
#ifdef ENT8_UNIFIED_GUI
    return QCoreApplication::applicationFilePath();
#elif defined(_WIN32)
    const QString adjacent = QDir(QCoreApplication::applicationDirPath()).filePath("ent8.exe");
    if (QFileInfo::exists(adjacent))
        return adjacent;
    return "ent8.exe";
#else
    const QString adjacent = QDir(QCoreApplication::applicationDirPath()).filePath("ent8");
    if (QFileInfo::exists(adjacent))
        return adjacent;
    return "ent8";
#endif
}

QString MainWindow::resolveOutputPath() const {
    const QString explicitOut = outputEdit_->text().trimmed();
    if (!explicitOut.isEmpty())
        return QDir::current().absoluteFilePath(explicitOut);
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
#ifdef _WIN32
    const QString path =
        QFileDialog::getOpenFileName(this, "Select ent8.exe", engineEdit_->text(), "Executable (*.exe)");
#else
    const QString path = QFileDialog::getOpenFileName(this, "Select ent8", engineEdit_->text(), "All Files (*)");
#endif
    if (!path.isEmpty())
        engineEdit_->setText(path);
}

void MainWindow::loadBinary(const QString& path) {
    const PeReport rep = inspectPeFile(QDir::current().absoluteFilePath(path));
    if (!rep.valid) {
        QMessageBox::warning(this, "ent8", "Could not parse PE file:\n" + rep.error);
        return;
    }
    report_ = rep;
    lastProtectedPath_.clear();
    if (outputEdit_) {
        outputEdit_->clear();
        QFileInfo fi(rep.filePath);
        const QString defOut =
            QDir::toNativeSeparators(fi.absolutePath() + "/" + fi.completeBaseName() + ".ent8." + fi.suffix());
        outputEdit_->setPlaceholderText(defOut);
    }
    populateReport(rep);
    refreshAppliedLayers();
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
    ovLang_->setToolTip(rep.detectionDetail);
    ovArchType_->setText(QString("%1 / %2 (%3)").arg(rep.arch, rep.fileType, rep.subsystem));
    ovEp_->setText(QString("0x%1").arg(rep.entryPointRva, 8, 16, QChar('0')).toUpper());
    ovSize_->setText(QString("%1 / %2").arg(fmtBytes(rep.fileSize), fmtBytes(rep.sizeOfImage)));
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
    ovFlags_->setText(flags.isEmpty() ? "None" : flags.join(" | "));

    QStringList warnings;
    if (rep.alreadyProtected)
        warnings << "Already protected by ent8 (double-protection refused).";
    if (rep.isDotNet)
        warnings << "Managed .NET assemblies are not supported (native x86/x64 PE only).";
    if (rep.hasSignature && !rep.alreadyProtected)
        warnings << "Authenticode signature will be stripped; re-sign the output after protection.";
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

void MainWindow::openProtectDialog(const QString& targetName, const QString& outPath) {
    if (protDlg_) {
        protDlg_->deleteLater();
        protDlg_ = nullptr;
    }

    auto* blur = new QGraphicsBlurEffect(rootStack_);
    blur->setBlurRadius(6.0);
    rootStack_->setGraphicsEffect(blur);

    protDlg_ = new QDialog(this, Qt::Dialog | Qt::FramelessWindowHint);
    protDlg_->setObjectName("protDlg");
    protDlg_->setModal(true);
    protDlg_->setFixedWidth(540);
    connect(protDlg_, &QDialog::finished, this, [this]() {
        rootStack_->setGraphicsEffect(nullptr);
        if (protDlg_) {
            protDlg_->deleteLater();
            protDlg_ = nullptr;
        }
        protTitle_ = nullptr;
        protStatus_ = nullptr;
        protSavedLbl_ = nullptr;
        protPathEdit_ = nullptr;
        protBar_ = nullptr;
        protOpenDirBtn_ = nullptr;
        protViewLogBtn_ = nullptr;
        protCloseBtn_ = nullptr;
        protCancelBtn_ = nullptr;
    });

    auto* root = new QVBoxLayout(protDlg_);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(0);

    auto* hdr = new QFrame(protDlg_);
    hdr->setObjectName("protHeader");
    auto* hdrLay = new QHBoxLayout(hdr);
    hdrLay->setContentsMargins(14, 10, 14, 10);
    protTitle_ = new QLabel("Protecting " + targetName + "...", hdr);
    protTitle_->setObjectName("protTitle");
    hdrLay->addWidget(protTitle_);
    root->addWidget(hdr);

    auto* body = new QVBoxLayout();
    body->setContentsMargins(14, 14, 14, 14);
    body->setSpacing(10);

    protStatus_ = new QLabel("Running ent8 engine. Please wait...", protDlg_);
    protStatus_->setObjectName("protStatus");
    protStatus_->setWordWrap(true);
    body->addWidget(protStatus_);

    protBar_ = new QProgressBar(protDlg_);
    protBar_->setTextVisible(false);
    protBar_->setRange(0, 0);
    protBar_->setFixedHeight(12);
    body->addWidget(protBar_);

    protSavedLbl_ = new QLabel("Output file (same folder as original):", protDlg_);
    protSavedLbl_->setStyleSheet("color: #969696; font-size: 11px; font-weight: 600;");
    body->addWidget(protSavedLbl_);

    protPathEdit_ = new QLineEdit(QDir::toNativeSeparators(outPath), protDlg_);
    protPathEdit_->setReadOnly(true);
    protPathEdit_->setStyleSheet("font-family: \"Consolas\", monospace; font-size: 11px;");
    protPathEdit_->setCursorPosition(0);
    body->addWidget(protPathEdit_);
    root->addLayout(body);

    auto* ftr = new QFrame(protDlg_);
    ftr->setObjectName("protFooter");
    auto* ftrLay = new QHBoxLayout(ftr);
    ftrLay->setContentsMargins(14, 9, 14, 9);
    ftrLay->setSpacing(6);

    protOpenDirBtn_ = new QPushButton("Open Output Folder", ftr);
    protOpenDirBtn_->setVisible(false);
    connect(protOpenDirBtn_, &QPushButton::clicked, this, &MainWindow::openOutputFolder);

    protViewLogBtn_ = new QPushButton("View Log", ftr);
    protViewLogBtn_->setVisible(false);
    connect(protViewLogBtn_, &QPushButton::clicked, this, [this]() {
        navList_->setCurrentRow(3);
        if (protDlg_)
            protDlg_->accept();
    });

    protCancelBtn_ = new QPushButton("Cancel", ftr);
    protCancelBtn_->setObjectName("dangerBtn");
    connect(protCancelBtn_, &QPushButton::clicked, this, &MainWindow::cancelProtection);

    protCloseBtn_ = new QPushButton("Close", ftr);
    protCloseBtn_->setObjectName("primaryBtn");
    protCloseBtn_->setVisible(false);
    connect(protCloseBtn_, &QPushButton::clicked, protDlg_, &QDialog::accept);

    ftrLay->addWidget(protOpenDirBtn_);
    ftrLay->addWidget(protViewLogBtn_);
    ftrLay->addStretch();
    ftrLay->addWidget(protCancelBtn_);
    ftrLay->addWidget(protCloseBtn_);
    root->addWidget(ftr);

    protDlg_->adjustSize();
    const QRect parentRect = frameGeometry();
    protDlg_->move(parentRect.center() - QPoint(protDlg_->width() / 2, protDlg_->height() / 2));
    protDlg_->show();
}

void MainWindow::updateProtectDialogDone(bool ok, bool cancelled, double secs, const QString& summary) {
    if (!protDlg_)
        return;
    if (ok) {
        protTitle_->setText("Protection Complete");
        protBar_->setRange(0, 100);
        protBar_->setValue(100);
        protBar_->setStyleSheet("QProgressBar { background: #1A1A1A; border: 1px solid #3E3E42; height: 12px; } "
                                "QProgressBar::chunk { background: #6A9955; }");
        protSavedLbl_->setText("Saved to:");
        protSavedLbl_->setStyleSheet("color: #6A9955; font-size: 11px; font-weight: 600;");
        protStatus_->setText(summary);
        protOpenDirBtn_->setVisible(true);
    } else if (cancelled) {
        protTitle_->setText("Protection Cancelled");
        protBar_->setRange(0, 100);
        protBar_->setValue(0);
        protStatus_->setText(QString("Cancelled after %1s.").arg(secs, 0, 'f', 2));
    } else {
        protTitle_->setText("Protection Failed");
        protBar_->setRange(0, 100);
        protBar_->setValue(100);
        protBar_->setStyleSheet("QProgressBar { background: #1A1A1A; border: 1px solid #3E3E42; height: 12px; } "
                                "QProgressBar::chunk { background: #822929; }");
        protSavedLbl_->setText("Expected output path:");
        protStatus_->setText(summary);
    }
    protViewLogBtn_->setVisible(true);
    protCancelBtn_->setVisible(false);
    protCloseBtn_->setVisible(true);
    protCloseBtn_->setFocus();
}

void MainWindow::startProtection() {
    if (!report_.valid || report_.alreadyProtected || report_.isDotNet)
        return;
    const QString engine = engineEdit_->text().trimmed();
    const QString enginePath = QFileInfo::exists(engine) ? QDir::current().absoluteFilePath(engine) : engine;
    const QString inputPath = QDir::current().absoluteFilePath(report_.filePath);
#ifdef _WIN32
    const bool engineMissing = engine.isEmpty() || (engine != "ent8.exe" && !QFileInfo::exists(enginePath));
    if (engineMissing) {
        QMessageBox::warning(this, "ent8", "Locate ent8.exe in Options before protecting.");
        navList_->setCurrentRow(2);
        return;
    }
#else
    const bool engineMissing = engine.isEmpty() || (engine != "ent8" && !QFileInfo::exists(enginePath));
    if (engineMissing) {
        QMessageBox::warning(this, "ent8", "Locate ent8 in Options before protecting.");
        navList_->setCurrentRow(2);
        return;
    }
#endif

    const QString outPath = resolveOutputPath();
    if (QFileInfo(outPath).canonicalFilePath().compare(QFileInfo(inputPath).canonicalFilePath(),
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
    args << inputPath;

    dockLog_->clear();
    fullLog_->clear();
    partialLine_.clear();
    cancelRequested_ = false;
    lastProtectedPath_ = outPath;
    appendLog("Executing: " + enginePath + " " + args.join(' '));
    statusState_->setText("Protecting...");
    runTimer_.start();
    runTickTimer_->start();
    setRunning(true);
    openProtectDialog(QFileInfo(inputPath).fileName(), outPath);
    proc_->setWorkingDirectory(QFileInfo(inputPath).absolutePath());
    proc_->start(enginePath, args);
}

void MainWindow::cancelProtection() {
    if (proc_->state() != QProcess::NotRunning) {
        cancelRequested_ = true;
        proc_->kill();
    }
}

void MainWindow::handleOutput() {
    partialLine_ += QString::fromUtf8(proc_->readAllStandardOutput());
    partialLine_.replace("\r\n", "\n");
    int nl = partialLine_.lastIndexOf('\n');
    if (nl >= 0) {
        const QString chunk = partialLine_.left(nl);
        partialLine_.remove(0, nl + 1);
        appendLog(chunk);
        if (protStatus_ && proc_->state() != QProcess::NotRunning) {
            const QStringList lines = chunk.split('\n', Qt::SkipEmptyParts);
            for (int i = lines.size() - 1; i >= 0; --i) {
                const QString trimmed = lines[i].trimmed();
                if (!trimmed.isEmpty() && !trimmed.startsWith('=')) {
                    protStatus_->setText(trimmed);
                    break;
                }
            }
        }
    }
}

void MainWindow::handleFinished(int exitCode, QProcess::ExitStatus status) {
    runTickTimer_->stop();
    if (!partialLine_.isEmpty()) {
        appendLog(partialLine_);
        partialLine_.clear();
    }
    setRunning(false);
    const double secs = static_cast<double>(runTimer_.elapsed()) / 1000.0;
    const QString nativeOut = QDir::toNativeSeparators(lastProtectedPath_);
    if (cancelRequested_) {
        statusState_->setText("Cancelled");
        appendLog("Protection cancelled by user.");
        updateProtectDialogDone(false, true, secs, "");
        return;
    }
    if (status == QProcess::CrashExit) {
        statusState_->setText("Terminated");
        appendLog("Process terminated abnormally.");
        updateProtectDialogDone(false, false, secs, "Process terminated abnormally. Check Build Log for details.");
        return;
    }
    if (exitCode == 0 && QFileInfo::exists(lastProtectedPath_)) {
        statusState_->setText(QString("Saved: %1 (%2s)").arg(nativeOut).arg(secs, 0, 'f', 2));
        actVerify_->setEnabled(true);
        actOpenOutDir_->setEnabled(true);
        appendLog(QString("Completed successfully in %1s -> %2").arg(secs, 0, 'f', 2).arg(nativeOut));
        const QStringList checks = verifyProtectedPe(lastProtectedPath_);
        appendLog("--- Static Hardening Verification ---");
        for (const QString& line : checks)
            appendLog(line);
        const bool verified = checks.contains("RESULT: PASS");
        const uint64_t outBytes = static_cast<uint64_t>(QFileInfo(lastProtectedPath_).size());
        const QString summary = QString("Completed in %1s  |  Size: %2  |  Verification: %3")
                                    .arg(secs, 0, 'f', 2)
                                    .arg(fmtBytes(outBytes), verified ? "PASS" : "CHECK LOG");
        updateProtectDialogDone(true, false, secs, summary);
    } else {
        statusState_->setText(QString("Failed (exit %1)").arg(exitCode));
        appendLog(QString("Protection failed with exit code %1.").arg(exitCode));
        updateProtectDialogDone(false, false, secs,
                                QString("ent8 exited with code %1. Check Build Log for details.").arg(exitCode));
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
