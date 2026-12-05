use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, HashMap};
use std::fmt;
use std::panic;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Priority {
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Todo = 0,
    InProgress = 1,
    Blocked = 2,
    Done = 3,
    Archived = 4,
}

impl Priority {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Priority::Low),
            2 => Some(Priority::Medium),
            3 => Some(Priority::High),
            4 => Some(Priority::Critical),
            _ => None,
        }
    }
}

impl Status {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Status::Todo),
            1 => Some(Status::InProgress),
            2 => Some(Status::Blocked),
            3 => Some(Status::Done),
            4 => Some(Status::Archived),
            _ => None,
        }
    }
}

impl fmt::Display for Priority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Priority::Low => "LOW",
            Priority::Medium => "MED",
            Priority::High => "HIGH",
            Priority::Critical => "CRIT",
        };
        write!(f, "{}", s)
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Status::Todo => "TODO",
            Status::InProgress => "IN_PROGRESS",
            Status::Blocked => "BLOCKED",
            Status::Done => "DONE",
            Status::Archived => "ARCHIVED",
        };
        write!(f, "{}", s)
    }
}

#[inline(never)]
fn crc32_compute(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[inline(never)]
fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h: u64 = 14695981039346656037;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    h
}

#[derive(Debug, Clone)]
struct Task {
    id: u32,
    project: String,
    title: String,
    assignee: String,
    priority: Priority,
    status: Status,
    estimate_mins: u32,
    spent_mins: u32,
    due_day: u64,
    tags: Vec<String>,
    depends_on: Vec<u32>,
}

#[derive(Debug, Clone)]
enum HistoryOp {
    Create { id: u32, snapshot: Option<Task> },
    UpdateStatus { id: u32, prev: Status, next: Status },
    UpdatePriority { id: u32, prev: Priority, next: Priority },
    AddTime { id: u32, prev: u32, next: u32 },
    Delete { id: u32, snapshot: Task },
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct ProjectStats {
    project: String,
    total: usize,
    done: usize,
    blocked: usize,
    total_estimate: u64,
    total_spent: u64,
    completion_pct: f64,
    burn_ratio: f64,
}

#[derive(Default)]
struct FilterQuery {
    project: Option<String>,
    status: Option<Status>,
    min_priority: Option<Priority>,
    tag: Option<String>,
    text_contains: Option<String>,
    due_before: Option<u64>,
}

#[derive(Eq, PartialEq)]
struct QueueItem {
    priority: Priority,
    due_day: u64,
    id: u32,
}

impl Ord for QueueItem {
    fn cmp(&self, other: &Self) -> Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.due_day.cmp(&self.due_day))
            .then_with(|| other.id.cmp(&self.id))
    }
}

impl PartialOrd for QueueItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct TaskEngine {
    next_id: u32,
    tasks: HashMap<u32, Task>,
    undo_stack: Vec<HistoryOp>,
    redo_stack: Vec<HistoryOp>,
}

impl TaskEngine {
    fn new() -> Self {
        Self {
            next_id: 1,
            tasks: HashMap::new(),
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
        }
    }

    #[inline(never)]
    fn create_task(
        &mut self,
        project: String,
        title: String,
        assignee: String,
        priority: Priority,
        estimate_mins: u32,
        due_day: u64,
        mut tags: Vec<String>,
    ) -> Result<u32, String> {
        if project.is_empty() || title.is_empty() {
            return Err("project and title must be non-empty".to_string());
        }
        tags.sort();
        tags.dedup();
        let id = self.next_id;
        self.next_id += 1;
        let t = Task {
            id,
            project,
            title,
            assignee,
            priority,
            status: Status::Todo,
            estimate_mins,
            spent_mins: 0,
            due_day,
            tags,
            depends_on: Vec::new(),
        };
        self.tasks.insert(id, t);
        self.undo_stack.push(HistoryOp::Create { id, snapshot: None });
        self.redo_stack.clear();
        Ok(id)
    }

    #[inline(never)]
    fn add_dependency(&mut self, task_id: u32, dep_id: u32) -> bool {
        if task_id == dep_id || !self.tasks.contains_key(&task_id) || !self.tasks.contains_key(&dep_id) {
            return false;
        }
        let deps = &mut self.tasks.get_mut(&task_id).unwrap().depends_on;
        if deps.contains(&dep_id) {
            return true;
        }
        deps.push(dep_id);
        if self.has_cycle() {
            self.tasks.get_mut(&task_id).unwrap().depends_on.pop();
            return false;
        }
        true
    }

    #[inline(never)]
    fn set_status(&mut self, task_id: u32, next: Status) -> Result<(), String> {
        let deps = self
            .tasks
            .get(&task_id)
            .ok_or_else(|| "unknown task id".to_string())?
            .depends_on
            .clone();
        if next == Status::Done {
            for dep in deps {
                if let Some(dt) = self.tasks.get(&dep) {
                    if dt.status != Status::Done {
                        return Err("cannot complete task with unfinished dependency".to_string());
                    }
                }
            }
        }
        let t = self.tasks.get_mut(&task_id).unwrap();
        let prev = t.status;
        t.status = next;
        self.undo_stack.push(HistoryOp::UpdateStatus { id: task_id, prev, next });
        self.redo_stack.clear();
        Ok(())
    }

    #[inline(never)]
    fn set_priority(&mut self, task_id: u32, next: Priority) -> Result<(), String> {
        let t = self
            .tasks
            .get_mut(&task_id)
            .ok_or_else(|| "unknown task id".to_string())?;
        let prev = t.priority;
        t.priority = next;
        self.undo_stack.push(HistoryOp::UpdatePriority { id: task_id, prev, next });
        self.redo_stack.clear();
        Ok(())
    }

    #[inline(never)]
    fn log_time(&mut self, task_id: u32, mins: u32) -> Result<(), String> {
        let t = self
            .tasks
            .get_mut(&task_id)
            .ok_or_else(|| "unknown task id".to_string())?;
        let prev = t.spent_mins;
        t.spent_mins += mins;
        let next = t.spent_mins;
        self.undo_stack.push(HistoryOp::AddTime { id: task_id, prev, next });
        self.redo_stack.clear();
        Ok(())
    }

    #[inline(never)]
    fn delete_task(&mut self, task_id: u32) -> bool {
        if let Some(snapshot) = self.tasks.remove(&task_id) {
            self.undo_stack.push(HistoryOp::Delete { id: task_id, snapshot });
            self.redo_stack.clear();
            true
        } else {
            false
        }
    }

    #[inline(never)]
    fn undo(&mut self) -> bool {
        let Some(mut op) = self.undo_stack.pop() else {
            return false;
        };
        match &mut op {
            HistoryOp::Create { id, snapshot } => {
                *snapshot = self.tasks.remove(id);
            }
            HistoryOp::UpdateStatus { id, prev, .. } => {
                if let Some(t) = self.tasks.get_mut(id) {
                    t.status = *prev;
                }
            }
            HistoryOp::UpdatePriority { id, prev, .. } => {
                if let Some(t) = self.tasks.get_mut(id) {
                    t.priority = *prev;
                }
            }
            HistoryOp::AddTime { id, prev, .. } => {
                if let Some(t) = self.tasks.get_mut(id) {
                    t.spent_mins = *prev;
                }
            }
            HistoryOp::Delete { id, snapshot } => {
                self.tasks.insert(*id, snapshot.clone());
            }
        }
        self.redo_stack.push(op);
        true
    }

    #[inline(never)]
    fn redo(&mut self) -> bool {
        let Some(op) = self.redo_stack.pop() else {
            return false;
        };
        match &op {
            HistoryOp::Create { id, snapshot } => {
                if let Some(t) = snapshot {
                    self.tasks.insert(*id, t.clone());
                }
            }
            HistoryOp::UpdateStatus { id, next, .. } => {
                if let Some(t) = self.tasks.get_mut(id) {
                    t.status = *next;
                }
            }
            HistoryOp::UpdatePriority { id, next, .. } => {
                if let Some(t) = self.tasks.get_mut(id) {
                    t.priority = *next;
                }
            }
            HistoryOp::AddTime { id, next, .. } => {
                if let Some(t) = self.tasks.get_mut(id) {
                    t.spent_mins = *next;
                }
            }
            HistoryOp::Delete { id, .. } => {
                self.tasks.remove(id);
            }
        }
        self.undo_stack.push(op);
        true
    }

    fn dfs_cycle(&self, u: u32, color: &mut HashMap<u32, u8>) -> bool {
        color.insert(u, 1);
        if let Some(t) = self.tasks.get(&u) {
            for &dep in &t.depends_on {
                if !self.tasks.contains_key(&dep) {
                    continue;
                }
                let c = *color.get(&dep).unwrap_or(&0);
                if c == 1 || (c == 0 && self.dfs_cycle(dep, color)) {
                    return true;
                }
            }
        }
        color.insert(u, 2);
        false
    }

    #[inline(never)]
    fn has_cycle(&self) -> bool {
        let mut color: HashMap<u32, u8> = HashMap::new();
        for &id in self.tasks.keys() {
            if *color.get(&id).unwrap_or(&0) == 0 && self.dfs_cycle(id, &mut color) {
                return true;
            }
        }
        false
    }

    #[inline(never)]
    fn execution_order(&self) -> Vec<u32> {
        let mut indeg: HashMap<u32, usize> = HashMap::new();
        let mut adj: HashMap<u32, Vec<u32>> = HashMap::new();
        for &id in self.tasks.keys() {
            indeg.insert(id, 0);
        }
        for (&id, t) in &self.tasks {
            for &dep in &t.depends_on {
                if self.tasks.contains_key(&dep) {
                    adj.entry(dep).or_default().push(id);
                    *indeg.get_mut(&id).unwrap() += 1;
                }
            }
        }
        let mut pq: BinaryHeap<QueueItem> = BinaryHeap::new();
        for (&id, &deg) in &indeg {
            if deg == 0 {
                let t = &self.tasks[&id];
                pq.push(QueueItem {
                    priority: t.priority,
                    due_day: t.due_day,
                    id,
                });
            }
        }
        let mut order = Vec::with_capacity(self.tasks.len());
        while let Some(item) = pq.pop() {
            order.push(item.id);
            if let Some(nexts) = adj.get(&item.id) {
                for &v in nexts {
                    let d = indeg.get_mut(&v).unwrap();
                    *d -= 1;
                    if *d == 0 {
                        let t = &self.tasks[&v];
                        pq.push(QueueItem {
                            priority: t.priority,
                            due_day: t.due_day,
                            id: v,
                        });
                    }
                }
            }
        }
        order
    }

    #[inline(never)]
    fn query(&self, q: &FilterQuery) -> Vec<u32> {
        let mut out = Vec::new();
        for (&id, t) in &self.tasks {
            if let Some(ref p) = q.project {
                if &t.project != p { continue; }
            }
            if let Some(s) = q.status {
                if t.status != s { continue; }
            }
            if let Some(mp) = q.min_priority {
                if t.priority < mp { continue; }
            }
            if let Some(db) = q.due_before {
                if t.due_day >= db { continue; }
            }
            if let Some(ref tag) = q.tag {
                if !t.tags.contains(tag) { continue; }
            }
            if let Some(ref txt) = q.text_contains {
                if !t.title.contains(txt.as_str()) && !t.assignee.contains(txt.as_str()) {
                    continue;
                }
            }
            out.push(id);
        }
        out.sort();
        out
    }

    #[inline(never)]
    fn compute_stats(&self) -> Vec<ProjectStats> {
        let mut by_proj: BTreeMap<String, ProjectStats> = BTreeMap::new();
        for t in self.tasks.values() {
            let st = by_proj.entry(t.project.clone()).or_insert_with(|| ProjectStats {
                project: t.project.clone(),
                total: 0,
                done: 0,
                blocked: 0,
                total_estimate: 0,
                total_spent: 0,
                completion_pct: 0.0,
                burn_ratio: 0.0,
            });
            st.total += 1;
            if t.status == Status::Done { st.done += 1; }
            if t.status == Status::Blocked { st.blocked += 1; }
            st.total_estimate += t.estimate_mins as u64;
            st.total_spent += t.spent_mins as u64;
        }
        let mut out = Vec::with_capacity(by_proj.len());
        for (_, mut st) in by_proj {
            st.completion_pct = if st.total > 0 { 100.0 * (st.done as f64) / (st.total as f64) } else { 0.0 };
            st.burn_ratio = if st.total_estimate > 0 { (st.total_spent as f64) / (st.total_estimate as f64) } else { 0.0 };
            out.push(st);
        }
        out
    }

    #[inline(never)]
    fn serialize(&self) -> String {
        let mut ids: Vec<u32> = self.tasks.keys().copied().collect();
        ids.sort();
        let mut out = format!("TASKMGR_V1|{}\n", ids.len());
        for id in ids {
            let t = &self.tasks[&id];
            let tags = t.tags.join(",");
            let deps: Vec<String> = t.depends_on.iter().map(|d| d.to_string()).collect();
            out.push_str(&format!(
                "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
                t.id, t.project, t.title, t.assignee,
                t.priority as u8, t.status as u8,
                t.estimate_mins, t.spent_mins, t.due_day,
                tags, deps.join(",")
            ));
        }
        out
    }

    #[inline(never)]
    fn deserialize(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        let header = lines.next().ok_or_else(|| "empty input".to_string())?;
        if !header.starts_with("TASKMGR_V1|") {
            return Err("invalid taskmgr header".to_string());
        }
        let mut eng = TaskEngine::new();
        let mut max_id = 0u32;
        for line in lines {
            if line.is_empty() { continue; }
            let parts: Vec<&str> = line.split('|').collect();
            if parts.len() != 11 {
                return Err("corrupt task record".to_string());
            }
            let id: u32 = parts[0].parse().map_err(|_| "bad id")?;
            let priority = Priority::from_u8(parts[4].parse().map_err(|_| "bad prio")?)
                .ok_or_else(|| "invalid prio".to_string())?;
            let status = Status::from_u8(parts[5].parse().map_err(|_| "bad status")?)
                .ok_or_else(|| "invalid status".to_string())?;
            let estimate_mins: u32 = parts[6].parse().map_err(|_| "bad est")?;
            let spent_mins: u32 = parts[7].parse().map_err(|_| "bad spent")?;
            let due_day: u64 = parts[8].parse().map_err(|_| "bad due")?;
            let tags: Vec<String> = if parts[9].is_empty() {
                Vec::new()
            } else {
                parts[9].split(',').map(|s| s.to_string()).collect()
            };
            let depends_on: Vec<u32> = if parts[10].is_empty() {
                Vec::new()
            } else {
                let mut dv = Vec::new();
                for s in parts[10].split(',') {
                    dv.push(s.parse().map_err(|_| "bad dep")?);
                }
                dv
            };
            if id > max_id { max_id = id; }
            eng.tasks.insert(id, Task {
                id,
                project: parts[1].to_string(),
                title: parts[2].to_string(),
                assignee: parts[3].to_string(),
                priority,
                status,
                estimate_mins,
                spent_mins,
                due_day,
                tags,
                depends_on,
            });
        }
        eng.next_id = max_id + 1;
        Ok(eng)
    }
}

#[inline(never)]
fn run_workload(rounds: usize) -> Result<(u64, f64), String> {
    let mut digest: u64 = 0;
    let mut last_avg: f64 = 0.0;
    let projects = ["kernel", "crypto", "ui", "infra"];
    let owners = ["alice", "bob", "carol", "dave", "erin"];
    let tag_pool = ["security", "perf", "bug", "release"];

    for r in 0..rounds {
        let mut eng = TaskEngine::new();
        let mut ids = Vec::with_capacity(120);
        for i in 0..120usize {
            let p = Priority::from_u8(((i % 4) + 1) as u8).unwrap();
            let tags = vec![tag_pool[i % 4].to_string(), tag_pool[(i + 1) % 4].to_string()];
            let id = eng.create_task(
                projects[i % 4].to_string(),
                format!("task_{}_{}", r, i),
                owners[i % 5].to_string(),
                p,
                (15 + (i % 8) * 15) as u32,
                (100 + (i % 30)) as u64,
                tags,
            )?;
            ids.push(id);
        }

        let mut added_deps = 0usize;
        let mut rejected_cycles = 0usize;
        let mut idx = 4usize;
        while idx < ids.len() {
            if eng.add_dependency(ids[idx], ids[idx - 4]) {
                added_deps += 1;
            }
            idx += 3;
        }
        if !eng.add_dependency(ids[0], ids[0]) { rejected_cycles += 1; }
        if !eng.add_dependency(ids[4], ids[8]) { rejected_cycles += 1; }

        let mut caught_dep_err = 0usize;
        if eng.set_status(ids[4], Status::Done).is_err() {
            caught_dep_err += 1;
        }

        let order = eng.execution_order();
        if order.len() != ids.len() {
            return Err("topo sort mismatch".to_string());
        }
        for (i, &id) in order.iter().enumerate() {
            eng.log_time(id, (10 + (i % 7) * 5) as u32)?;
            if i % 5 == 0 {
                eng.set_status(id, Status::Blocked)?;
            } else if i % 2 == 0 {
                let deps_done = eng.tasks[&id]
                    .depends_on
                    .iter()
                    .all(|d| eng.tasks.get(d).map(|t| t.status == Status::Done).unwrap_or(true));
                eng.set_status(id, if deps_done { Status::Done } else { Status::InProgress })?;
            } else {
                eng.set_status(id, Status::InProgress)?;
            }
        }

        eng.set_priority(ids[10], Priority::Critical)?;
        eng.undo();
        eng.redo();
        eng.delete_task(*ids.last().unwrap());
        eng.undo();
        if eng.tasks.len() != 120 {
            return Err("undo delete failed".to_string());
        }

        let q = FilterQuery {
            project: Some("crypto".to_string()),
            min_priority: Some(Priority::High),
            tag: Some("security".to_string()),
            ..Default::default()
        };
        let hits = eng.query(&q);

        let stats = eng.compute_stats();
        let mut avg_pct = 0.0f64;
        for s in &stats {
            avg_pct += s.completion_pct + s.burn_ratio;
        }
        last_avg = avg_pct;

        let wire = eng.serialize();
        let restored = TaskEngine::deserialize(&wire)?;
        let wire2 = restored.serialize();
        if wire != wire2 {
            return Err("serialization round-trip mismatch".to_string());
        }

        let c32 = crc32_compute(wire.as_bytes());
        let f64_h = fnv1a_64(wire.as_bytes());
        digest ^= f64_h
            ^ ((c32 as u64) << 32)
            ^ ((hits.len() * 131 + added_deps * 17 + rejected_cycles + caught_dep_err) as u64)
            ^ ((avg_pct * 1000.0).round() as i64 as u64);
    }
    Ok((digest, last_avg))
}

fn main() {
    let unwind_ok = panic::catch_unwind(|| {
        panic!("verified unwind test");
    })
    .is_err();

    match run_workload(12) {
        Ok((digest, avg)) => {
            println!("rust_taskmgr ok digest={:016x} avg={:.4} unwind={}", digest, avg, unwind_ok);
        }
        Err(e) => {
            eprintln!("rust_taskmgr error: {}", e);
            std::process::exit(1);
        }
    }
}
