#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <map>
#include <optional>
#include <queue>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace taskmgr {

    using namespace std;

    enum class Priority : uint8_t {
        Low = 1,
        Medium = 2,
        High = 3,
        Critical = 4,
    };

    enum class Status : uint8_t {
        Todo = 0,
        InProgress = 1,
        Blocked = 2,
        Done = 3,
        Archived = 4,
    };

    static const char* priority_name(Priority p) {
        switch (p) {
        case Priority::Low:
            return "LOW";
        case Priority::Medium:
            return "MED";
        case Priority::High:
            return "HIGH";
        case Priority::Critical:
            return "CRIT";
        }
        return "UNK";
    }

    static const char* status_name(Status s) {
        switch (s) {
        case Status::Todo:
            return "TODO";
        case Status::InProgress:
            return "IN_PROGRESS";
        case Status::Blocked:
            return "BLOCKED";
        case Status::Done:
            return "DONE";
        case Status::Archived:
            return "ARCHIVED";
        }
        return "UNK";
    }

    static uint32_t crc32_compute(const void* data, size_t len) {
        const auto* bytes = static_cast<const uint8_t*>(data);
        uint32_t crc = 0xFFFFFFFFu;
        for (size_t i = 0; i < len; ++i) {
            crc ^= bytes[i];
            for (int bit = 0; bit < 8; ++bit) {
                uint32_t mask = -(crc & 1u);
                crc = (crc >> 1) ^ (0xEDB88320u & mask);
            }
        }
        return ~crc;
    }

    static uint64_t fnv1a_64(string_view s) {
        uint64_t h = 14695981039346656037ULL;
        for (unsigned char c : s) {
            h ^= c;
            h *= 1099511628211ULL;
        }
        return h;
    }

    struct Task {
        uint32_t id = 0;
        string project;
        string title;
        string assignee;
        Priority priority = Priority::Medium;
        Status status = Status::Todo;
        uint32_t estimate_mins = 30;
        uint32_t spent_mins = 0;
        uint64_t due_day = 0;
        vector<string> tags;
        vector<uint32_t> depends_on;
    };

    struct HistoryEntry {
        enum class Kind : uint8_t { Create, UpdateStatus, UpdatePriority, AddTime, Delete };
        Kind kind = Kind::Create;
        uint32_t task_id = 0;
        Status prev_status = Status::Todo;
        Status next_status = Status::Todo;
        Priority prev_priority = Priority::Medium;
        Priority next_priority = Priority::Medium;
        uint32_t prev_spent = 0;
        uint32_t next_spent = 0;
        optional<Task> snapshot;
    };

    struct ProjectStats {
        string project;
        size_t total = 0;
        size_t done = 0;
        size_t blocked = 0;
        uint64_t total_estimate = 0;
        uint64_t total_spent = 0;
        double completion_pct = 0.0;
        double burn_ratio = 0.0;
    };

    struct FilterQuery {
        optional<string> project;
        optional<Status> status;
        optional<Priority> min_priority;
        optional<string> tag;
        optional<string> text_contains;
        optional<uint64_t> due_before;
    };

    class TaskEngine {
      public:
        uint32_t create_task(string project, string title, string assignee, Priority priority, uint32_t estimate_mins,
                             uint64_t due_day, vector<string> tags = {}) {
            if (project.empty() || title.empty()) {
                throw invalid_argument("project and title must be non-empty");
            }
            Task t;
            t.id = next_id_++;
            t.project = move(project);
            t.title = move(title);
            t.assignee = move(assignee);
            t.priority = priority;
            t.status = Status::Todo;
            t.estimate_mins = estimate_mins;
            t.spent_mins = 0;
            t.due_day = due_day;
            sort(tags.begin(), tags.end());
            tags.erase(unique(tags.begin(), tags.end()), tags.end());
            t.tags = move(tags);

            uint32_t id = t.id;
            tasks_.emplace(id, move(t));

            HistoryEntry h;
            h.kind = HistoryEntry::Kind::Create;
            h.task_id = id;
            undo_stack_.push_back(move(h));
            redo_stack_.clear();
            return id;
        }

        bool add_dependency(uint32_t task_id, uint32_t dep_id) {
            if (task_id == dep_id)
                return false;
            auto it_t = tasks_.find(task_id);
            auto it_d = tasks_.find(dep_id);
            if (it_t == tasks_.end() || it_d == tasks_.end())
                return false;

            auto& deps = it_t->second.depends_on;
            if (find(deps.begin(), deps.end(), dep_id) != deps.end())
                return true;
            deps.push_back(dep_id);

            if (has_cycle()) {
                deps.pop_back();
                return false;
            }
            return true;
        }

        void set_status(uint32_t task_id, Status next_status) {
            auto it = tasks_.find(task_id);
            if (it == tasks_.end())
                throw out_of_range("unknown task id");
            if (next_status == Status::Done) {
                for (uint32_t dep : it->second.depends_on) {
                    auto dit = tasks_.find(dep);
                    if (dit != tasks_.end() && dit->second.status != Status::Done) {
                        throw runtime_error("cannot complete task with unfinished dependency");
                    }
                }
            }
            HistoryEntry h;
            h.kind = HistoryEntry::Kind::UpdateStatus;
            h.task_id = task_id;
            h.prev_status = it->second.status;
            h.next_status = next_status;
            it->second.status = next_status;
            undo_stack_.push_back(move(h));
            redo_stack_.clear();
        }

        void set_priority(uint32_t task_id, Priority next_priority) {
            auto it = tasks_.find(task_id);
            if (it == tasks_.end())
                throw out_of_range("unknown task id");
            HistoryEntry h;
            h.kind = HistoryEntry::Kind::UpdatePriority;
            h.task_id = task_id;
            h.prev_priority = it->second.priority;
            h.next_priority = next_priority;
            it->second.priority = next_priority;
            undo_stack_.push_back(move(h));
            redo_stack_.clear();
        }

        void log_time(uint32_t task_id, uint32_t mins) {
            auto it = tasks_.find(task_id);
            if (it == tasks_.end())
                throw out_of_range("unknown task id");
            HistoryEntry h;
            h.kind = HistoryEntry::Kind::AddTime;
            h.task_id = task_id;
            h.prev_spent = it->second.spent_mins;
            it->second.spent_mins += mins;
            h.next_spent = it->second.spent_mins;
            undo_stack_.push_back(move(h));
            redo_stack_.clear();
        }

        bool delete_task(uint32_t task_id) {
            auto it = tasks_.find(task_id);
            if (it == tasks_.end())
                return false;
            HistoryEntry h;
            h.kind = HistoryEntry::Kind::Delete;
            h.task_id = task_id;
            h.snapshot = it->second;
            tasks_.erase(it);
            undo_stack_.push_back(move(h));
            redo_stack_.clear();
            return true;
        }

        bool undo() {
            if (undo_stack_.empty())
                return false;
            HistoryEntry h = move(undo_stack_.back());
            undo_stack_.pop_back();
            switch (h.kind) {
            case HistoryEntry::Kind::Create: {
                auto it = tasks_.find(h.task_id);
                if (it != tasks_.end()) {
                    h.snapshot = it->second;
                    tasks_.erase(it);
                }
                break;
            }
            case HistoryEntry::Kind::UpdateStatus:
                if (auto it = tasks_.find(h.task_id); it != tasks_.end())
                    it->second.status = h.prev_status;
                break;
            case HistoryEntry::Kind::UpdatePriority:
                if (auto it = tasks_.find(h.task_id); it != tasks_.end())
                    it->second.priority = h.prev_priority;
                break;
            case HistoryEntry::Kind::AddTime:
                if (auto it = tasks_.find(h.task_id); it != tasks_.end())
                    it->second.spent_mins = h.prev_spent;
                break;
            case HistoryEntry::Kind::Delete:
                if (h.snapshot.has_value())
                    tasks_.emplace(h.task_id, *h.snapshot);
                break;
            }
            redo_stack_.push_back(move(h));
            return true;
        }

        bool redo() {
            if (redo_stack_.empty())
                return false;
            HistoryEntry h = move(redo_stack_.back());
            redo_stack_.pop_back();
            switch (h.kind) {
            case HistoryEntry::Kind::Create:
                if (h.snapshot.has_value())
                    tasks_.emplace(h.task_id, *h.snapshot);
                break;
            case HistoryEntry::Kind::UpdateStatus:
                if (auto it = tasks_.find(h.task_id); it != tasks_.end())
                    it->second.status = h.next_status;
                break;
            case HistoryEntry::Kind::UpdatePriority:
                if (auto it = tasks_.find(h.task_id); it != tasks_.end())
                    it->second.priority = h.next_priority;
                break;
            case HistoryEntry::Kind::AddTime:
                if (auto it = tasks_.find(h.task_id); it != tasks_.end())
                    it->second.spent_mins = h.next_spent;
                break;
            case HistoryEntry::Kind::Delete:
                tasks_.erase(h.task_id);
                break;
            }
            undo_stack_.push_back(move(h));
            return true;
        }

        bool has_cycle() const {
            unordered_map<uint32_t, uint8_t> color;
            function<bool(uint32_t)> dfs = [&](uint32_t u) -> bool {
                color[u] = 1;
                auto it = tasks_.find(u);
                if (it != tasks_.end()) {
                    for (uint32_t dep : it->second.depends_on) {
                        if (tasks_.find(dep) == tasks_.end())
                            continue;
                        uint8_t c = color[dep];
                        if (c == 1)
                            return true;
                        if (c == 0 && dfs(dep))
                            return true;
                    }
                }
                color[u] = 2;
                return false;
            };
            for (const auto& [id, _] : tasks_) {
                if (color[id] == 0 && dfs(id))
                    return true;
            }
            return false;
        }

        vector<uint32_t> execution_order() const {
            unordered_map<uint32_t, int> indeg;
            unordered_map<uint32_t, vector<uint32_t>> adj;
            for (const auto& [id, t] : tasks_) {
                indeg[id] = 0;
            }
            for (const auto& [id, t] : tasks_) {
                for (uint32_t dep : t.depends_on) {
                    if (tasks_.find(dep) != tasks_.end()) {
                        adj[dep].push_back(id);
                        indeg[id]++;
                    }
                }
            }
            auto cmp = [&](uint32_t a, uint32_t b) {
                const Task& ta = tasks_.at(a);
                const Task& tb = tasks_.at(b);
                if (ta.priority != tb.priority)
                    return static_cast<uint8_t>(ta.priority) < static_cast<uint8_t>(tb.priority);
                if (ta.due_day != tb.due_day)
                    return ta.due_day > tb.due_day;
                return a > b;
            };
            priority_queue<uint32_t, vector<uint32_t>, decltype(cmp)> pq(cmp);
            for (const auto& [id, deg] : indeg) {
                if (deg == 0)
                    pq.push(id);
            }
            vector<uint32_t> order;
            order.reserve(tasks_.size());
            while (!pq.empty()) {
                uint32_t u = pq.top();
                pq.pop();
                order.push_back(u);
                for (uint32_t v : adj[u]) {
                    if (--indeg[v] == 0)
                        pq.push(v);
                }
            }
            return order;
        }

        vector<uint32_t> query(const FilterQuery& q) const {
            vector<uint32_t> out;
            for (const auto& [id, t] : tasks_) {
                if (q.project && t.project != *q.project)
                    continue;
                if (q.status && t.status != *q.status)
                    continue;
                if (q.min_priority && static_cast<uint8_t>(t.priority) < static_cast<uint8_t>(*q.min_priority))
                    continue;
                if (q.due_before && t.due_day >= *q.due_before)
                    continue;
                if (q.tag && find(t.tags.begin(), t.tags.end(), *q.tag) == t.tags.end())
                    continue;
                if (q.text_contains && t.title.find(*q.text_contains) == string::npos &&
                    t.assignee.find(*q.text_contains) == string::npos)
                    continue;
                out.push_back(id);
            }
            sort(out.begin(), out.end());
            return out;
        }

        vector<ProjectStats> compute_stats() const {
            map<string, ProjectStats> by_proj;
            for (const auto& [id, t] : tasks_) {
                auto& st = by_proj[t.project];
                st.project = t.project;
                st.total++;
                if (t.status == Status::Done)
                    st.done++;
                if (t.status == Status::Blocked)
                    st.blocked++;
                st.total_estimate += t.estimate_mins;
                st.total_spent += t.spent_mins;
            }
            vector<ProjectStats> out;
            for (auto& [_, st] : by_proj) {
                st.completion_pct =
                    st.total ? (100.0 * static_cast<double>(st.done) / static_cast<double>(st.total)) : 0.0;
                st.burn_ratio = st.total_estimate
                                    ? (static_cast<double>(st.total_spent) / static_cast<double>(st.total_estimate))
                                    : 0.0;
                out.push_back(move(st));
            }
            return out;
        }

        string serialize() const {
            vector<uint32_t> ids;
            ids.reserve(tasks_.size());
            for (const auto& [id, _] : tasks_)
                ids.push_back(id);
            sort(ids.begin(), ids.end());

            ostringstream os;
            os << "TASKMGR_V1|" << ids.size() << "\n";
            for (uint32_t id : ids) {
                const Task& t = tasks_.at(id);
                os << t.id << "|" << t.project << "|" << t.title << "|" << t.assignee << "|"
                   << static_cast<int>(t.priority) << "|" << static_cast<int>(t.status) << "|" << t.estimate_mins << "|"
                   << t.spent_mins << "|" << t.due_day << "|";
                for (size_t i = 0; i < t.tags.size(); ++i) {
                    if (i)
                        os << ",";
                    os << t.tags[i];
                }
                os << "|";
                for (size_t i = 0; i < t.depends_on.size(); ++i) {
                    if (i)
                        os << ",";
                    os << t.depends_on[i];
                }
                os << "\n";
            }
            return os.str();
        }

        static TaskEngine deserialize(const string& text) {
            TaskEngine eng;
            istringstream is(text);
            string line;
            if (!getline(is, line) || line.rfind("TASKMGR_V1|", 0) != 0) {
                throw runtime_error("invalid taskmgr header");
            }
            uint32_t max_id = 0;
            while (getline(is, line)) {
                if (line.empty())
                    continue;
                vector<string> parts;
                size_t start = 0;
                while (true) {
                    size_t p = line.find('|', start);
                    if (p == string::npos) {
                        parts.push_back(line.substr(start));
                        break;
                    }
                    parts.push_back(line.substr(start, p - start));
                    start = p + 1;
                }
                if (parts.size() != 11)
                    throw runtime_error("corrupt task record");
                Task t;
                t.id = static_cast<uint32_t>(stoul(parts[0]));
                t.project = parts[1];
                t.title = parts[2];
                t.assignee = parts[3];
                t.priority = static_cast<Priority>(stoi(parts[4]));
                t.status = static_cast<Status>(stoi(parts[5]));
                t.estimate_mins = static_cast<uint32_t>(stoul(parts[6]));
                t.spent_mins = static_cast<uint32_t>(stoul(parts[7]));
                t.due_day = stoull(parts[8]);
                if (!parts[9].empty()) {
                    size_t s = 0;
                    while (true) {
                        size_t c = parts[9].find(',', s);
                        if (c == string::npos) {
                            t.tags.push_back(parts[9].substr(s));
                            break;
                        }
                        t.tags.push_back(parts[9].substr(s, c - s));
                        s = c + 1;
                    }
                }
                if (!parts[10].empty()) {
                    size_t s = 0;
                    while (true) {
                        size_t c = parts[10].find(',', s);
                        if (c == string::npos) {
                            t.depends_on.push_back(static_cast<uint32_t>(stoul(parts[10].substr(s))));
                            break;
                        }
                        t.depends_on.push_back(static_cast<uint32_t>(stoul(parts[10].substr(s, c - s))));
                        s = c + 1;
                    }
                }
                if (t.id > max_id)
                    max_id = t.id;
                eng.tasks_.emplace(t.id, move(t));
            }
            eng.next_id_ = max_id + 1;
            return eng;
        }

        size_t count() const { return tasks_.size(); }

        const Task& get(uint32_t id) const { return tasks_.at(id); }

      private:
        uint32_t next_id_ = 1;
        unordered_map<uint32_t, Task> tasks_;
        vector<HistoryEntry> undo_stack_;
        vector<HistoryEntry> redo_stack_;
    };

    static uint64_t run_workload(int rounds) {
        uint64_t digest = 0;
        const array<string, 4> projects = {"kernel", "crypto", "ui", "infra"};
        const array<string, 5> owners = {"alice", "bob", "carol", "dave", "erin"};
        const array<string, 4> tag_pool = {"security", "perf", "bug", "release"};

        for (int r = 0; r < rounds; ++r) {
            TaskEngine eng;
            vector<uint32_t> ids;
            ids.reserve(120);

            for (int i = 0; i < 120; ++i) {
                Priority p = static_cast<Priority>((i % 4) + 1);
                vector<string> tags = {tag_pool[i % 4], tag_pool[(i + 1) % 4]};
                uint32_t id = eng.create_task(projects[i % 4], "task_" + to_string(r) + "_" + to_string(i),
                                              owners[i % 5], p, static_cast<uint32_t>(15 + (i % 8) * 15),
                                              static_cast<uint64_t>(100 + (i % 30)), move(tags));
                ids.push_back(id);
            }

            // Build DAG dependencies + verify cycle rejection
            int added_deps = 0, rejected_cycles = 0;
            for (size_t i = 4; i < ids.size(); i += 3) {
                if (eng.add_dependency(ids[i], ids[i - 4]))
                    ++added_deps;
            }
            if (!eng.add_dependency(ids[0], ids[ids.size() - 1])) {
                // Try explicit 2-node cycle
                if (eng.add_dependency(ids[0], ids[4])) { /* unlikely */
                }
            }
            if (!eng.add_dependency(ids[0], ids[0]))
                ++rejected_cycles;
            if (!eng.add_dependency(ids[4], ids[8]))
                ++rejected_cycles; // wait: 8 depends on 4 -> cycle!

            // Exercise exception path: completing task with unfinished dep must throw
            int caught_dep_err = 0;
            try {
                eng.set_status(ids[4], Status::Done);
            } catch (const runtime_error&) {
                ++caught_dep_err;
            }

            // Execute tasks in topological order
            auto order = eng.execution_order();
            if (order.size() != ids.size())
                throw runtime_error("topo sort mismatch");

            for (size_t i = 0; i < order.size(); ++i) {
                uint32_t id = order[i];
                eng.log_time(id, static_cast<uint32_t>(10 + (i % 7) * 5));
                if (i % 5 == 0) {
                    eng.set_status(id, Status::Blocked);
                } else if (i % 2 == 0) {
                    bool deps_done = true;
                    for (uint32_t dep : eng.get(id).depends_on) {
                        if (eng.get(dep).status != Status::Done) {
                            deps_done = false;
                            break;
                        }
                    }
                    eng.set_status(id, deps_done ? Status::Done : Status::InProgress);
                } else {
                    eng.set_status(id, Status::InProgress);
                }
            }

            // Undo / redo verification
            eng.set_priority(ids[10], Priority::Critical);
            eng.undo();
            eng.redo();
            eng.delete_task(ids.back());
            eng.undo();
            if (eng.count() != 120)
                throw runtime_error("undo delete failed");

            // Query filtering
            FilterQuery q;
            q.project = "crypto";
            q.min_priority = Priority::High;
            q.tag = "security";
            auto hits = eng.query(q);

            // Stats + serialization round-trip + CRC32
            auto stats = eng.compute_stats();
            double avg_pct = 0.0;
            for (const auto& s : stats)
                avg_pct += s.completion_pct + s.burn_ratio;

            string wire = eng.serialize();
            TaskEngine restored = TaskEngine::deserialize(wire);
            string wire2 = restored.serialize();
            if (wire != wire2)
                throw runtime_error("serialization round-trip mismatch");

            uint32_t c32 = crc32_compute(wire.data(), wire.size());
            uint64_t f64 = fnv1a_64(wire);
            digest ^= (f64 ^ (static_cast<uint64_t>(c32) << 32) ^
                       static_cast<uint64_t>(hits.size() * 131 + added_deps * 17 + rejected_cycles + caught_dep_err) ^
                       static_cast<uint64_t>(llround(avg_pct * 1000.0)));
        }
        return digest;
    }

} // namespace taskmgr

int main() {
    try {
        uint64_t d = taskmgr::run_workload(12);
        printf("cpp_taskmgr ok digest=%016llx\n", static_cast<unsigned long long>(d));
        return 0;
    } catch (const std::exception& e) {
        fprintf(stderr, "cpp_taskmgr error: %s\n", e.what());
        return 1;
    }
}
