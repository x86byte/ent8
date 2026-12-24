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

#include <QApplication>
#include <QIcon>

using namespace std;

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    app.setApplicationName("ent8");
    app.setApplicationVersion("1.0.0");
    app.setOrganizationName("x86byte");
    app.setWindowIcon(QIcon(":/ent8.png"));

    MainWindow win;
    win.show();
    if (argc >= 2)
        win.loadBinary(QString::fromLocal8Bit(argv[1]));
    return app.exec();
}
