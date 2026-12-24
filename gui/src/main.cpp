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
#include "SplashScreen.hpp"

#include <QApplication>
#include <QIcon>
#include <cstring>

using namespace std;

#ifdef ENT8_UNIFIED_GUI
int ent8_cli_main(int argc, char* argv[]);
#endif

int main(int argc, char* argv[]) {
    const char* initial_file = nullptr;
#ifdef ENT8_UNIFIED_GUI
    if (argc >= 2) {
        if (strcmp(argv[1], "--gui") != 0)
            return ent8_cli_main(argc, argv);
        if (argc >= 3)
            initial_file = argv[2];
    }
    int gui_argc = 1;
    char* gui_argv[] = {argv[0], nullptr};
    QApplication app(gui_argc, gui_argv);
#else
    if (argc >= 2)
        initial_file = argv[1];
    QApplication app(argc, argv);
#endif
    app.setApplicationName("ent8");
    app.setApplicationVersion("1.0.0");
    app.setOrganizationName("x86byte");
    app.setWindowIcon(QIcon(":/ent8.png"));

    MainWindow win;
    const QString initPath = initial_file ? QString::fromLocal8Bit(initial_file) : QString();
    auto* splash = new SplashScreen();
    QObject::connect(splash, &SplashScreen::finished, &win, [&win, splash, initPath]() {
        win.show();
        if (!initPath.isEmpty())
            win.loadBinary(initPath);
        splash->deleteLater();
    });
    splash->show();
    return app.exec();
}
