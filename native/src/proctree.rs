//! Process tree from Windows Security 4688/4689 (process created/exited)
//! and Sysmon 1/5 (ProcessCreate/ProcessTerminate).
//!
//! The tree is a reading aid, not ground truth: a missing parent is reported as
//! an orphan with a reason instead of being guessed, and PID reuse is resolved
//! by time (a parent must have started before its child). When the host has no
//! 4688 events at all, `available` is false and the note says so — an empty tree
//! must not be mistaken for "nothing ran".

use std::collections::HashMap;

use rmcp::schemars;
use schemars::JsonSchema;
use serde::Serialize;

use crate::model::Event;
use crate::sanitize;

/// Nodes are capped so one noisy host cannot turn the tree into a stall.
pub const MAX_NODES: usize = 500;

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ProcessNode {
    /// Stable index inside this tree; edges point at it.
    pub id: usize,
    pub pid: String,
    pub parent_pid: String,
    pub process: String,
    pub command_line: String,
    pub user: String,
    pub start_ts: Option<i64>,
    pub start_time: String,
    pub end_ts: Option<i64>,
    pub end_time: String,
    pub record_id: String,
    /// Sysmon ProcessGuid when present; empty for Security 4688 nodes.
    pub process_guid: String,
    /// Sysmon ParentProcessGuid when present.
    pub parent_guid: String,
    /// `root`, `attached` or `orphan`.
    pub parent_status: String,
    /// Why the parent is missing, or what made this node a root.
    pub parent_note: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ProcessEdge {
    pub parent: usize,
    pub child: usize,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct ProcessTree {
    /// False when the log has no process-creation events from either source.
    pub available: bool,
    pub note: String,
    pub nodes: Vec<ProcessNode>,
    pub edges: Vec<ProcessEdge>,
    pub truncated: bool,
}

fn field(event: &Event, key: &str) -> String {
    event.data_get(key).unwrap_or("").trim().to_string()
}

fn parent_pid_of(event: &Event) -> String {
    let creator = field(event, "ProcessId");
    if !creator.is_empty() {
        return creator;
    }
    field(event, "ParentProcessId")
}

fn user_of(event: &Event) -> String {
    let primary = field(event, "SubjectUserName");
    if !primary.is_empty() {
        return primary;
    }
    field(event, "CreatorSubjectUserName")
}

fn is_sysmon(event: &Event) -> bool {
    // Event IDs 1 and 5 are not globally unique; only the Sysmon channel /
    // provider makes them ProcessCreate/ProcessTerminate.
    event.channel.to_ascii_lowercase().contains("sysmon")
        || event.source.to_ascii_lowercase().contains("sysmon")
}

fn is_creation(event: &Event) -> bool {
    event.event_id == 4688 || (event.event_id == 1 && is_sysmon(event))
}

fn is_exit(event: &Event) -> bool {
    event.event_id == 4689 || (event.event_id == 5 && is_sysmon(event))
}

#[cfg(test)]
fn fmt_time(ts: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp(ts, 0)
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

/// Builds the tree from one evidence's events, in chronological order.
pub fn build(events: &[Event]) -> ProcessTree {
    let total = events.iter().filter(|e| is_creation(e)).count();
    if total == 0 {
        return ProcessTree {
            available: false,
            note: "No process-creation events (Security 4688 or Sysmon 1). Process auditing may be disabled and Sysmon may not be installed, so an empty tree does not mean nothing ran.".to_string(),
            nodes: Vec::new(),
            edges: Vec::new(),
            truncated: false,
        };
    }

    let mut nodes: Vec<ProcessNode> = Vec::new();
    for event in events.iter().filter(|e| is_creation(e)) {
        let sysmon = is_sysmon(event);
        // Security 4688: NewProcessId/NewProcessName, creator in ProcessId.
        // Sysmon 1: ProcessId/Image, creator in ParentProcessId, plus GUIDs.
        let pid = if sysmon {
            field(event, "ProcessId")
        } else {
            field(event, "NewProcessId")
        };
        if pid.is_empty() {
            continue;
        }
        let parent_pid = if sysmon {
            field(event, "ParentProcessId")
        } else {
            parent_pid_of(event)
        };
        let process = if sysmon {
            field(event, "Image")
        } else {
            field(event, "NewProcessName")
        };
        let user = if sysmon {
            field(event, "User")
        } else {
            user_of(event)
        };
        nodes.push(ProcessNode {
            id: 0,
            pid: sanitize::clean(&pid),
            parent_pid: sanitize::clean(&parent_pid),
            process: sanitize::clean(&process),
            command_line: sanitize::clean(&field(event, "CommandLine")),
            user: sanitize::clean(&user),
            process_guid: sanitize::clean(&field(event, "ProcessGuid")),
            parent_guid: sanitize::clean(&field(event, "ParentProcessGuid")),
            start_ts: event.ts,
            start_time: event.time.clone(),
            end_ts: None,
            end_time: String::new(),
            record_id: event.record_id.clone(),
            parent_status: String::new(),
            parent_note: String::new(),
        });
        if nodes.len() >= MAX_NODES {
            break;
        }
    }

    // Chronological order, then record order for ties: a parent must be older
    // than its child for the edge to be believable.
    nodes.sort_by(|a, b| {
        (a.start_ts.is_none(), a.start_ts.unwrap_or(0))
            .cmp(&(b.start_ts.is_none(), b.start_ts.unwrap_or(0)))
            .then_with(|| a.record_id.cmp(&b.record_id))
    });
    for (i, node) in nodes.iter_mut().enumerate() {
        node.id = i;
    }

    // 4689 exits, matched to the first exit at or after the node's start.
    let mut exits: HashMap<String, Vec<(i64, String)>> = HashMap::new();
    for event in events.iter().filter(|e| is_exit(e)) {
        let Some(ts) = event.ts else { continue };
        // Sysmon 5 carries ProcessGuid: key by GUID so a reused PID cannot
        // inherit another instance's exit. Security 4689 keys by PID.
        let guid = field(event, "ProcessGuid");
        let key = if !guid.is_empty() {
            format!("guid:{guid}")
        } else {
            field(event, "ProcessId")
        };
        if key.is_empty() {
            continue;
        }
        exits.entry(key).or_default().push((ts, event.time.clone()));
    }
    for v in exits.values_mut() {
        v.sort_by_key(|(ts, _)| *ts);
    }
    for node in &mut nodes {
        let guid_key = format!("guid:{}", node.process_guid);
        let Some(candidates) = exits
            .get(&guid_key)
            .or_else(|| exits.get(&node.pid))
        else {
            continue;
        };
        let start = node.start_ts.unwrap_or(i64::MIN);
        if let Some((ts, time)) = candidates.iter().find(|(ts, _)| *ts >= start) {
            node.end_ts = Some(*ts);
            node.end_time = time.clone();
        }
    }

    // Parent resolution: latest candidate that started strictly earlier.
    let mut edges = Vec::new();
    for i in 0..nodes.len() {
        // Sysmon GUIDs identify process instances exactly, so they win over
        // PID matching (which PID reuse can fool).
        if !nodes[i].parent_guid.is_empty() {
            if let Some(parent) = nodes
                .iter()
                .position(|n| n.process_guid == nodes[i].parent_guid)
            {
                if parent != i {
                    nodes[i].parent_status = "attached".to_string();
                    edges.push(ProcessEdge { parent, child: i });
                    continue;
                }
            }
        }
        let parent_pid = nodes[i].parent_pid.clone();
        if parent_pid.is_empty() || parent_pid == "0" || parent_pid == "0x0" {
            nodes[i].parent_status = "root".to_string();
            nodes[i].parent_note = "No creator process recorded.".to_string();
            continue;
        }
        let child_start = nodes[i].start_ts;
        let mut best: Option<usize> = None;
        for (j, candidate) in nodes.iter().enumerate() {
            if j == i || candidate.pid != parent_pid {
                continue;
            }
            // Timestamps are second-resolution, so a parent created in the
            // same second as its child is common at boot; record order
            // (nodes are sorted chronologically, then by record) breaks
            // the tie instead of orphaning the child.
            let older = match (candidate.start_ts, child_start) {
                (Some(p), Some(c)) => p < c || (p == c && j < i),
                _ => j < i,
            };
            if !older {
                continue;
            }
            let better = match best {
                None => true,
                Some(current) => {
                    nodes[current].start_ts.unwrap_or(i64::MIN)
                        <= candidate.start_ts.unwrap_or(i64::MIN)
                }
            };
            if better {
                best = Some(j);
            }
        }
        match best {
            Some(parent) => {
                nodes[i].parent_status = "attached".to_string();
                edges.push(ProcessEdge { parent, child: i });
            }
            None => {
                nodes[i].parent_status = "orphan".to_string();
                nodes[i].parent_note = format!(
                    "Parent PID {parent_pid} is not in this log, or the process using it started after this child (PID reuse)."
                );
            }
        }
    }

    ProcessTree {
        available: true,
        note: format!("{} process-creation events.", total),
        nodes,
        edges,
        truncated: total > MAX_NODES,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::model::Level;

    use super::*;

    fn ev(record: &str, id: u32, ts: i64, data: &[(&str, &str)]) -> Event {
        let data: Vec<(Arc<str>, String)> = data
            .iter()
            .map(|(k, v)| (Arc::from(*k), (*v).to_string()))
            .collect();
        Event {
            record_id: record.to_string(),
            event_id: id,
            level: Level::Information,
            time: fmt_time(ts),
            ts: Some(ts),
            source: Arc::from("Microsoft-Windows-Security-Auditing"),
            channel: Arc::from("Security"),
            computer: Arc::from("PC01"),
            task: Arc::from(""),
            message: String::new(),
            data: data.into_boxed_slice(),
            notable: false,
            search_hay: "".into(),
            user_hay: "".into(),
            ip_hay: "".into(),
            chunk: 0,
            rec_no: 0,
        }
    }

    fn created(record: &str, ts: i64, pid: &str, ppid: &str, name: &str) -> Event {
        ev(
            record,
            4688,
            ts,
            &[
                ("NewProcessId", pid),
                // Real 4688: creator PID is `ProcessId`, parent name is
                // `ParentProcessName`. There is no `ParentProcessId`.
                ("ProcessId", ppid),
                ("ParentProcessName", "C:\\Windows\\System32\\services.exe"),
                ("NewProcessName", name),
                ("CommandLine", "cmd"),
                ("SubjectUserName", "alice"),
            ],
        )
    }

    #[test]
    fn a_missing_audit_policy_is_reported_not_invented() {
        let tree = build(&[ev("1", 4624, 10, &[("TargetUserName", "alice")])]);
        assert!(!tree.available);
        assert!(tree.nodes.is_empty());
        assert!(tree.note.contains("4688"));
    }

    #[test]
    fn children_attach_to_an_older_parent() {
        let events = vec![
            created("1", 100, "400", "0", "services.exe"),
            created("2", 110, "500", "400", "cmd.exe"),
            ev("3", 4689, 120, &[("ProcessId", "500")]),
        ];
        let tree = build(&events);
        assert!(tree.available);
        assert_eq!(tree.nodes.len(), 2);
        assert_eq!(tree.edges.len(), 1);
        assert_eq!(tree.nodes[tree.edges[0].parent].pid, "400");
        assert_eq!(tree.nodes[tree.edges[0].child].pid, "500");
        assert_eq!(tree.nodes[1].parent_status, "attached");
        assert_eq!(tree.nodes[1].end_ts, Some(120));
    }

    #[test]
    fn a_reused_pid_does_not_become_the_parent() {
        // A PID 700 process starts after the child that names it as parent.
        let events = vec![
            created("1", 100, "600", "700", "cmd.exe"),
            created("2", 200, "700", "0", "svchost.exe"),
        ];
        let tree = build(&events);
        let child = tree.nodes.iter().find(|n| n.pid == "600").unwrap();
        assert_eq!(child.parent_status, "orphan");
        assert!(child.parent_note.contains("PID reuse"));
        assert!(tree.edges.is_empty());
    }

    #[test]
    fn a_parent_created_in_the_same_second_still_attaches() {
        // Second-resolution timestamps: boot chains share a second, and
        // record order is the evidence of who came first.
        let events = vec![
            created("1", 100, "400", "0", "wininit.exe"),
            created("2", 100, "500", "400", "services.exe"),
        ];
        let tree = build(&events);
        assert_eq!(tree.edges.len(), 1);
        assert_eq!(tree.nodes[1].parent_status, "attached");
    }

    #[test]
    fn parent_process_id_is_a_fallback_when_process_id_is_absent() {
        // Sysmon-style naming in a normalised export still attaches.
        let events = vec![
            created("1", 100, "400", "0", "services.exe"),
            ev(
                "2",
                4688,
                110,
                &[
                    ("NewProcessId", "500"),
                    ("ParentProcessId", "400"),
                    ("NewProcessName", "cmd.exe"),
                ],
            ),
        ];
        let tree = build(&events);
        assert_eq!(tree.edges.len(), 1);
        assert_eq!(tree.nodes[tree.edges[0].parent].pid, "400");
    }

    #[test]
    fn missing_parent_is_an_orphan_with_a_reason() {
        let tree = build(&[created("1", 100, "600", "999", "cmd.exe")]);
        assert_eq!(tree.nodes[0].parent_status, "orphan");
        assert!(tree.nodes[0].parent_note.contains("999"));
    }

    fn sysmon_ev(record: &str, id: u32, ts: i64, data: &[(&str, &str)]) -> Event {
        let mut e = ev(record, id, ts, data);
        e.source = Arc::from("Microsoft-Windows-Sysmon");
        e.channel = Arc::from("Microsoft-Windows-Sysmon/Operational");
        e
    }

    #[test]
    fn sysmon_1_and_5_build_a_guid_linked_tree() {
        let events = vec![
            sysmon_ev("1", 1, 100, &[
                ("ProcessId", "400"), ("ParentProcessId", "4"),
                ("Image", "C:\\Windows\\System32\\services.exe"),
                ("CommandLine", "services"), ("User", "NT AUTHORITY\\SYSTEM"),
                ("ProcessGuid", "{AAAA}"), ("ParentProcessGuid", "{ROOT}"),
            ]),
            sysmon_ev("2", 1, 110, &[
                ("ProcessId", "500"), ("ParentProcessId", "400"),
                ("Image", "C:\\Windows\\System32\\cmd.exe"),
                ("CommandLine", "cmd /c whoami"), ("User", "PC01\\alice"),
                ("ProcessGuid", "{BBBB}"), ("ParentProcessGuid", "{AAAA}"),
            ]),
            sysmon_ev("3", 5, 120, &[("ProcessId", "500"), ("ProcessGuid", "{BBBB}")]),
        ];
        let tree = build(&events);
        assert!(tree.available);
        assert_eq!(tree.nodes.len(), 2);
        assert_eq!(tree.edges.len(), 1);
        let child = tree.nodes.iter().find(|n| n.pid == "500").unwrap();
        assert_eq!(child.parent_status, "attached");
        assert_eq!(child.end_ts, Some(120));
        assert!(child.process.ends_with("cmd.exe"));
    }

    #[test]
    fn event_1_outside_sysmon_is_not_process_creation() {
        // ID 1 in another channel must not invent a tree.
        let tree = build(&[ev("1", 1, 100, &[("ProcessId", "500"), ("Image", "x.exe")])]);
        assert!(!tree.available);
        assert!(tree.nodes.is_empty());
    }
}
