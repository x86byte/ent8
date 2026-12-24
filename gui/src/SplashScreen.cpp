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

#include "SplashScreen.hpp"

#include <QGuiApplication>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QScreen>
#include <algorithm>

using namespace std;

namespace {
    constexpr int kSplashW = 560;
    constexpr int kSplashH = 264;
    constexpr int kDurationMs = 1800;

    QString phaseLabel(int pct) {
        if (pct < 30)
            return "Initializing analyzer...";
        if (pct < 65)
            return "Loading protection engine...";
        if (pct < 90)
            return "Checking runtime modules...";
        return "Ready";
    }
} // namespace

SplashScreen::SplashScreen(QWidget* parent)
    : QWidget(parent, Qt::SplashScreen | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint) {
    setAttribute(Qt::WA_DeleteOnClose, false);
    setFixedSize(kSplashW, kSplashH);
    logo_ = QPixmap(":/ent8.png");

    if (const QScreen* scr = QGuiApplication::primaryScreen()) {
        const QRect avail = scr->availableGeometry();
        move(avail.x() + (avail.width() - width()) / 2, avail.y() + (avail.height() - height()) / 2);
    }

    timer_.setInterval(16);
    connect(&timer_, &QTimer::timeout, this, &SplashScreen::onTick);
    elapsed_.start();
    timer_.start();
}

void SplashScreen::onTick() {
    if (dismissed_)
        return;
    const qint64 ms = elapsed_.elapsed();
    progress_ = static_cast<int>(min<qint64>(100, (ms * 100) / kDurationMs));
    update();
    if (ms >= kDurationMs)
        dismiss();
}

void SplashScreen::dismiss() {
    if (dismissed_)
        return;
    dismissed_ = true;
    timer_.stop();
    hide();
    emit finished();
}

void SplashScreen::mousePressEvent(QMouseEvent* event) {
    event->accept();
    dismiss();
}

void SplashScreen::keyPressEvent(QKeyEvent* event) {
    if (event->key() == Qt::Key_Escape || event->key() == Qt::Key_Return || event->key() == Qt::Key_Enter ||
        event->key() == Qt::Key_Space) {
        event->accept();
        dismiss();
        return;
    }
    QWidget::keyPressEvent(event);
}

void SplashScreen::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, false);
    p.setRenderHint(QPainter::SmoothPixmapTransform, true);
    p.setRenderHint(QPainter::TextAntialiasing, true);

    const int w = width();
    const int h = height();
    const int footerTop = h - 92;

    // Outer frame and classic flat panels (0px radius).
    p.fillRect(0, 0, w, h, QColor("#252526"));
    p.fillRect(1, 1, w - 2, 3, QColor("#007ACC"));
    p.fillRect(1, footerTop, w - 2, 1, QColor("#3E3E42"));
    p.fillRect(1, footerTop + 1, w - 2, h - footerTop - 2, QColor("#2D2D30"));
    p.setPen(QColor("#4A4A4F"));
    p.drawRect(0, 0, w - 1, h - 1);

    // Framed ent8 emblem on the left.
    const QRect logoBox(28, 28, 118, 118);
    p.fillRect(logoBox, QColor("#1E1E1E"));
    p.setPen(QColor("#3E3E42"));
    p.drawRect(logoBox);
    if (!logo_.isNull()) {
        const QPixmap scaled = logo_.scaled(96, 96, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        const int lx = logoBox.x() + (logoBox.width() - scaled.width()) / 2;
        const int ly = logoBox.y() + (logoBox.height() - scaled.height()) / 2;
        p.drawPixmap(lx, ly, scaled);
    }

    // Title, hairline divider, subtitle, and concise brutal description.
    const int tx = 170;
    const int tw = w - tx - 28;
    QFont titleFont("Segoe UI", 17, QFont::Bold);
    titleFont.setStyleHint(QFont::SansSerif);
    p.setFont(titleFont);
    p.setPen(QColor("#EEEEEE"));
    p.drawText(QRect(tx, 34, tw, 32), Qt::AlignLeft | Qt::AlignVCenter, "ent8 Software Protection");

    p.fillRect(tx, 70, tw, 1, QColor("#3E3E42"));

    QFont subFont("Segoe UI", 10, QFont::DemiBold);
    subFont.setStyleHint(QFont::SansSerif);
    p.setFont(subFont);
    p.setPen(QColor("#0E94E2"));
    p.drawText(QRect(tx, 82, tw, 20), Qt::AlignLeft | Qt::AlignVCenter, "Bin2Bin Software Protection");

    QFont bodyFont("Segoe UI", 10);
    bodyFont.setStyleHint(QFont::SansSerif);
    p.setFont(bodyFont);
    p.setPen(QColor("#B8B8B8"));
    p.drawText(QRect(tx, 108, tw, 40), Qt::AlignLeft | Qt::AlignTop | Qt::TextWordWrap,
               "Code virtualization, control-flow obfuscation,\nand anti-tamper protection for Windows PE.");

    // Footer status line, percentage, flat progress bar, and copyright.
    QFont monoFont("Consolas", 9);
    monoFont.setStyleHint(QFont::Monospace);
    p.setFont(monoFont);
    p.setPen(QColor("#CCCCCC"));
    p.drawText(QRect(28, footerTop + 12, w - 120, 18), Qt::AlignLeft | Qt::AlignVCenter, phaseLabel(progress_));
    p.setPen(QColor("#96969B"));
    p.drawText(QRect(w - 92, footerTop + 12, 64, 18), Qt::AlignRight | Qt::AlignVCenter, QString("%1%").arg(progress_));

    const QRect barRect(28, footerTop + 36, w - 56, 10);
    p.fillRect(barRect, QColor("#181818"));
    p.setPen(QColor("#3E3E42"));
    p.drawRect(barRect);
    const int innerW = ((barRect.width() - 2) * progress_) / 100;
    if (innerW > 0)
        p.fillRect(barRect.x() + 1, barRect.y() + 1, innerW, barRect.height() - 1, QColor("#0E639C"));

    QFont copyFont("Segoe UI", 9);
    copyFont.setStyleHint(QFont::SansSerif);
    p.setFont(copyFont);
    p.setPen(QColor("#A5A5AA"));
    p.drawText(QRect(28, h - 30, 220, 18), Qt::AlignLeft | Qt::AlignVCenter, "Copyright (c) 2026 x86byte");
    p.setPen(QColor("#828287"));
    p.drawText(QRect(w - 340, h - 30, 312, 18), Qt::AlignRight | Qt::AlignVCenter,
               "Licensed under GNU AGPLv3  |  github.com/x86byte/ent8");
}
