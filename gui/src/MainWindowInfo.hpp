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

#include "PEInspector.hpp"
#include <QColor>
#include <QString>
#include <vector>

using namespace std;

namespace ent8_ui {

    struct LayerSpec {
        QString name;
        QString state;
        QColor stateColor;
        QString detail;
    };

    vector<LayerSpec> buildLayerSpecs(const QString& profile, const PeReport& rep);

} // namespace ent8_ui
