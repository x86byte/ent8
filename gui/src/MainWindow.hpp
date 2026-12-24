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

#include "PeInspector.hpp"

#include <QElapsedTimer>
#include <QMainWindow>
#include <QProcess>

class QAction;
class QComboBox;
class QDialog;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QStackedWidget;
class QTableWidget;
class QTimer;
class QTreeWidget;
class QWidget;

class MainWindow : public QMainWindow {
    Q_OBJECT

  public:
    explicit MainWindow(QWidget* parent = nullptr);
    void loadBinary(const QString& path);

  protected:
    void dragEnterEvent(QDragEnterEvent* event) override;
    void dropEvent(QDropEvent* event) override;

  private slots:
    void openBinaryDialog();
    void openProjectDialog();
    void saveProjectDialog();
    void browseOutput();
    void browseEngine();
    void startProtection();
    void cancelProtection();
    void verifyOutput();
    void openOutputFolder();
    void handleOutput();
    void handleFinished(int exitCode, QProcess::ExitStatus status);
    void filterFunctions(const QString& text);
    void addSelectedFnToInclude();
    void addSelectedFnToExclude();
    void clearFunctionFilters();
    void syncProfileFromToolbar(int index);
    void syncProfileFromOptions(int index);
    void refreshAppliedLayers();
    void showAboutDialog();
    void showLicenseDialog();

  private:
    void applyTheme();
    void buildMenus();
    void buildToolbar();
    QWidget* buildWelcomePage();
    QWidget* buildWorkspacePage();
    QWidget* buildOverviewView();
    QWidget* buildFunctionsView();
    QWidget* buildOptionsView();
    QWidget* buildLogView();
    void populateReport(const PeReport& rep);
    void refreshRecentFiles();
    void recordRecentFile(const QString& path);
    void setRunning(bool running);
    void appendLog(const QString& text);
    void openProtectDialog(const QString& targetName, const QString& outPath);
    void updateProtectDialogDone(bool ok, bool cancelled, double secs, const QString& summary);
    QString resolveOutputPath() const;
    QString defaultEnginePath() const;

    PeReport report_{};
    QString projectPath_;
    QString lastProtectedPath_;
    QString partialLine_;
    QElapsedTimer runTimer_;
    QTimer* runTickTimer_ = nullptr;
    bool cancelRequested_ = false;

    QStackedWidget* rootStack_ = nullptr;
    QListWidget* recentList_ = nullptr;
    QListWidget* navList_ = nullptr;
    QTreeWidget* sideLayers_ = nullptr;
    QLabel* sideProfileLbl_ = nullptr;
    QStackedWidget* viewStack_ = nullptr;

    QComboBox* tbProfileBox_ = nullptr;
    QLabel* headerBadge_ = nullptr;
    QLabel* statusState_ = nullptr;
    QLabel* statusMeta_ = nullptr;

    QAction* actProtect_ = nullptr;
    QAction* actCancel_ = nullptr;
    QAction* actVerify_ = nullptr;
    QAction* actSaveProj_ = nullptr;
    QAction* actOpenOutDir_ = nullptr;

    // Overview widgets
    QLabel* ovName_ = nullptr;
    QLabel* ovPath_ = nullptr;
    QLabel* ovLang_ = nullptr;
    QLabel* ovLangDetail_ = nullptr;
    QLabel* ovArchType_ = nullptr;
    QLabel* ovEp_ = nullptr;
    QLabel* ovSize_ = nullptr;
    QLabel* ovImports_ = nullptr;
    QLabel* ovFuncs_ = nullptr;
    QLabel* ovPdb_ = nullptr;
    QLabel* ovFlags_ = nullptr;
    QLabel* ovWarn_ = nullptr;
    QTableWidget* sectionTable_ = nullptr;
    QListWidget* importList_ = nullptr;

    // Functions widgets
    QLineEdit* fnSearch_ = nullptr;
    QLabel* fnCount_ = nullptr;
    QTableWidget* fnTable_ = nullptr;

    // Options widgets
    QComboBox* profileBox_ = nullptr;
    QLineEdit* outputEdit_ = nullptr;
    QLineEdit* engineEdit_ = nullptr;
    QLineEdit* includeEdit_ = nullptr;
    QLineEdit* excludeEdit_ = nullptr;
    QTreeWidget* hardeningTree_ = nullptr;

    // Log widgets
    QPlainTextEdit* dockLog_ = nullptr;
    QPlainTextEdit* fullLog_ = nullptr;

    QPushButton* protectBtn_ = nullptr;
    QPushButton* cancelBtn_ = nullptr;
    QProcess* proc_ = nullptr;

    // Modal protection progress/result dialog
    QDialog* protDlg_ = nullptr;
    QLabel* protTitle_ = nullptr;
    QLabel* protStatus_ = nullptr;
    QLabel* protSavedLbl_ = nullptr;
    QLineEdit* protPathEdit_ = nullptr;
    QProgressBar* protBar_ = nullptr;
    QPushButton* protOpenDirBtn_ = nullptr;
    QPushButton* protViewLogBtn_ = nullptr;
    QPushButton* protCloseBtn_ = nullptr;
    QPushButton* protCancelBtn_ = nullptr;
};
