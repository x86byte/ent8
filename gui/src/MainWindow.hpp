/* ###
 * IP: ent8
 * Copyright (c) 2026 x86byte
 *
 * Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
 * You may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <QMainWindow>
#include <QProcess>

class QComboBox;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;

class MainWindow : public QMainWindow {
    Q_OBJECT

  public:
    explicit MainWindow(QWidget* parent = nullptr);

  private slots:
    void browseTarget();
    void browseOutput();
    void browseEngine();
    void startProtection();
    void cancelProtection();
    void handleOutput();
    void handleFinished(int exitCode, QProcess::ExitStatus status);

  private:
    void setRunning(bool running);
    QString defaultEnginePath() const;

    QLineEdit* targetEdit_ = nullptr;
    QLineEdit* outputEdit_ = nullptr;
    QLineEdit* engineEdit_ = nullptr;
    QComboBox* profileBox_ = nullptr;
    QLineEdit* includeEdit_ = nullptr;
    QLineEdit* excludeEdit_ = nullptr;
    QPushButton* protectBtn_ = nullptr;
    QPushButton* cancelBtn_ = nullptr;
    QPlainTextEdit* logView_ = nullptr;
    QProcess* proc_ = nullptr;
};
