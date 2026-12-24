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

#include "MainWindow.hpp"

#include <QComboBox>
#include <QCoreApplication>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWidget>

using namespace std;

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    setWindowTitle("ent8");
    resize(760, 520);

    auto* central = new QWidget(this);
    auto* root = new QVBoxLayout(central);
    auto* form = new QFormLayout();

    targetEdit_ = new QLineEdit(central);
    auto* targetBrowse = new QPushButton("Browse", central);
    auto* targetRow = new QHBoxLayout();
    targetRow->addWidget(targetEdit_);
    targetRow->addWidget(targetBrowse);
    form->addRow("Target PE:", targetRow);

    outputEdit_ = new QLineEdit(central);
    outputEdit_->setPlaceholderText("Optional (defaults to <name>.ent8.<ext>)");
    auto* outputBrowse = new QPushButton("Browse", central);
    auto* outputRow = new QHBoxLayout();
    outputRow->addWidget(outputEdit_);
    outputRow->addWidget(outputBrowse);
    form->addRow("Output PE:", outputRow);

    engineEdit_ = new QLineEdit(defaultEnginePath(), central);
    auto* engineBrowse = new QPushButton("Browse", central);
    auto* engineRow = new QHBoxLayout();
    engineRow->addWidget(engineEdit_);
    engineRow->addWidget(engineBrowse);
    form->addRow("ent8.exe:", engineRow);

    profileBox_ = new QComboBox(central);
    profileBox_->addItem("balanced");
    profileBox_->addItem("light");
    profileBox_->addItem("max");
    form->addRow("Profile:", profileBox_);

    includeEdit_ = new QLineEdit(central);
    includeEdit_->setPlaceholderText("Optional comma-separated function substrings");
    form->addRow("Include:", includeEdit_);

    excludeEdit_ = new QLineEdit(central);
    excludeEdit_->setPlaceholderText("Optional comma-separated function substrings");
    form->addRow("Exclude:", excludeEdit_);

    root->addLayout(form);

    auto* buttons = new QHBoxLayout();
    protectBtn_ = new QPushButton("Protect", central);
    cancelBtn_ = new QPushButton("Cancel", central);
    cancelBtn_->setEnabled(false);
    buttons->addStretch();
    buttons->addWidget(protectBtn_);
    buttons->addWidget(cancelBtn_);
    root->addLayout(buttons);

    logView_ = new QPlainTextEdit(central);
    logView_->setReadOnly(true);
    root->addWidget(logView_, 1);

    setCentralWidget(central);

    proc_ = new QProcess(this);
    proc_->setProcessChannelMode(QProcess::MergedChannels);

    connect(targetBrowse, &QPushButton::clicked, this, &MainWindow::browseTarget);
    connect(outputBrowse, &QPushButton::clicked, this, &MainWindow::browseOutput);
    connect(engineBrowse, &QPushButton::clicked, this, &MainWindow::browseEngine);
    connect(protectBtn_, &QPushButton::clicked, this, &MainWindow::startProtection);
    connect(cancelBtn_, &QPushButton::clicked, this, &MainWindow::cancelProtection);
    connect(proc_, &QProcess::readyReadStandardOutput, this, &MainWindow::handleOutput);
    connect(proc_, qOverload<int, QProcess::ExitStatus>(&QProcess::finished), this, &MainWindow::handleFinished);
}

QString MainWindow::defaultEnginePath() const {
    const QString adjacent = QDir(QCoreApplication::applicationDirPath()).filePath("ent8.exe");
    if (QFileInfo::exists(adjacent))
        return adjacent;
    return "ent8.exe";
}

void MainWindow::browseTarget() {
    const QString path =
        QFileDialog::getOpenFileName(this, "Select Target PE", QString(), "PE Binaries (*.exe *.dll *.sys)");
    if (!path.isEmpty())
        targetEdit_->setText(path);
}

void MainWindow::browseOutput() {
    const QString path =
        QFileDialog::getSaveFileName(this, "Select Output PE", QString(), "PE Binaries (*.exe *.dll *.sys)");
    if (!path.isEmpty())
        outputEdit_->setText(path);
}

void MainWindow::browseEngine() {
    const QString path = QFileDialog::getOpenFileName(this, "Select ent8.exe", QString(), "Executable (*.exe)");
    if (!path.isEmpty())
        engineEdit_->setText(path);
}

void MainWindow::setRunning(bool running) {
    protectBtn_->setEnabled(!running);
    cancelBtn_->setEnabled(running);
}

void MainWindow::startProtection() {
    const QString target = targetEdit_->text().trimmed();
    const QString engine = engineEdit_->text().trimmed();
    if (target.isEmpty()) {
        QMessageBox::warning(this, "ent8", "Select a target PE file first.");
        return;
    }
    if (engine.isEmpty()) {
        QMessageBox::warning(this, "ent8", "Select ent8.exe first.");
        return;
    }

    QStringList args;
    args << "--profile" << profileBox_->currentText();

    const QString output = outputEdit_->text().trimmed();
    if (!output.isEmpty())
        args << "-o" << output;

    for (const QString& item : includeEdit_->text().split(',', Qt::SkipEmptyParts)) {
        const QString trimmed = item.trimmed();
        if (!trimmed.isEmpty())
            args << "--include-fn" << trimmed;
    }
    for (const QString& item : excludeEdit_->text().split(',', Qt::SkipEmptyParts)) {
        const QString trimmed = item.trimmed();
        if (!trimmed.isEmpty())
            args << "--exclude-fn" << trimmed;
    }
    args << target;

    logView_->clear();
    logView_->appendPlainText("Running: " + engine + " " + args.join(' '));
    setRunning(true);
    proc_->setWorkingDirectory(QFileInfo(target).absolutePath());
    proc_->start(engine, args);
}

void MainWindow::cancelProtection() {
    if (proc_->state() != QProcess::NotRunning)
        proc_->kill();
}

void MainWindow::handleOutput() {
    logView_->appendPlainText(QString::fromUtf8(proc_->readAllStandardOutput()).trimmed());
}

void MainWindow::handleFinished(int exitCode, QProcess::ExitStatus status) {
    setRunning(false);
    if (status == QProcess::CrashExit) {
        logView_->appendPlainText("Process terminated abnormally.");
    } else {
        logView_->appendPlainText(QString("Finished with exit code %1.").arg(exitCode));
    }
}
