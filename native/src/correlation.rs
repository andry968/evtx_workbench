//! Case correlation: candidate relationships between records that live in
//! **different** evidence files.
//!
//! This is a join, not an inference engine. For each shared key (user, IP, host,
//! logon id, process) records are grouped by value, ordered by time, and linked
//! to their nearest partner inside `window_seconds` when that partner came from
//! another evidence file. Every link carries the key, the value, the delta and
//! `hypothesis: true` — the analyst decides whether the relationship means
//! anything. Nothing here can say "A caused B".

use std::collections::{HashMap, HashSet};

use rmcp::schemars;
use schemars::JsonSchema;
use serde::Serialize;

use crate::model::Event;
use crate::sanitize;

pub const MAX_LINKS: usize = 200;
pub const DEFAULT_WINDOW_SECONDS: i64 = 300;
pub const MAX_WINDOW_SECONDS: i64 = 86_400;
pub const DEFAULT_KEYS: [&str; 5] = ["user", "ip", "computer", "logon_id", "process"];

/// The fields one event contributes to correlation. Kept separate from `Event`
/// so the join can be unit-tested with plain data.
#[derive(Debug, Clone)]
pub struct Record {
    pub session_id: String,
    pub label: String,
    pub record_id: String,
    pub ts: Option<i64>,
    pub time: String,
    pub event_id: u32,
    pub computer: String,
    pub user: String,
    pub ip: String,
    pub logon_id: String,
    pub process: String,
}

impl Record {
    pub fn from_event(session_id: &str, label: &str, event: &Event) -> Record {
        let user = event
            .data_get("TargetUserName")
            .filter(|v| !v.trim().is_empty())
            .or_else(|| event.data_get("SubjectUserName"))
            .unwrap_or("");
        Record {
            session_id: session_id.to_string(),
            label: label.to_string(),
            record_id: event.record_id.clone(),
            ts: event.ts,
            time: event.time.clone(),
            event_id: event.event_id,
            computer: sanitize::clean(&event.computer),
            user: sanitize::clean(user),
            ip: sanitize::clean(event.data_get("IpAddress").unwrap_or("")),
            logon_id: sanitize::clean(event.data_get("TargetLogonId").unwrap_or("")),
            process: sanitize::clean(event.data_get("NewProcessName").unwrap_or("")),
        }
    }

    pub fn value(&self, key: &str) -> String {
        match key {
            "user" => self.user.clone(),
            "ip" => self.ip.clone(),
            "host" | "computer" => self.computer.clone(),
            "logon_id" => self.logon_id.clone(),
            "process" => self.process.clone(),
            "event_id" => self.event_id.to_string(),
            _ => String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Endpoint {
    pub session_id: String,
    pub label: String,
    pub record_id: String,
    pub ts: Option<i64>,
    pub time: String,
    pub event_id: u32,
    pub computer: String,
    pub user: String,
    pub ip: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct LinkKey {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct Link {
    pub from: Endpoint,
    pub to: Endpoint,
    pub key: LinkKey,
    pub delta_seconds: i64,
    pub reason: String,
    /// Always true. The link is a candidate, not a proven cause.
    pub hypothesis: bool,
}

fn endpoint(record: &Record) -> Endpoint {
    Endpoint {
        session_id: record.session_id.clone(),
        label: record.label.clone(),
        record_id: record.record_id.clone(),
        ts: record.ts,
        time: record.time.clone(),
        event_id: record.event_id,
        computer: record.computer.clone(),
        user: record.user.clone(),
        ip: record.ip.clone(),
    }
}

/// Links records from different evidence that share `keys` values inside the
/// window. Same-evidence pairs are skipped: the case workspace already shows
/// those, and the point of the view is the cross-file story.
pub fn correlate(records: &[Record], window_seconds: i64, keys: &[String]) -> Vec<Link> {
    let window = window_seconds.clamp(1, MAX_WINDOW_SECONDS);
    let keys: Vec<String> = if keys.is_empty() {
        DEFAULT_KEYS.iter().map(|k| (*k).to_string()).collect()
    } else {
        keys.iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect()
    };

    let mut links: Vec<Link> = Vec::new();
    let mut seen: HashSet<(usize, usize, String)> = HashSet::new();

    for key in &keys {
        let mut groups: HashMap<String, (String, Vec<usize>)> = HashMap::new();
        for (i, record) in records.iter().enumerate() {
            if record.ts.is_none() {
                continue;
            }
            let value = record.value(key);
            let trimmed = value.trim();
            if trimmed.is_empty() || trimmed == "-" {
                continue;
            }
            groups
                .entry(trimmed.to_lowercase())
                .or_insert_with(|| (trimmed.to_string(), Vec::new()))
                .1
                .push(i);
        }

        for (value, mut idxs) in groups.into_values() {
            if idxs.len() < 2 {
                continue;
            }
            idxs.sort_by_key(|&i| (records[i].ts.unwrap_or(0), i));
            for (position, &a) in idxs.iter().enumerate() {
                for &b in idxs.iter().skip(position + 1) {
                    let (ta, tb) = (
                        records[a].ts.unwrap_or(0),
                        records[b].ts.unwrap_or(0),
                    );
                    if tb - ta > window {
                        break;
                    }
                    if records[a].session_id == records[b].session_id {
                        continue;
                    }
                    if !seen.insert((a, b, key.clone())) {
                        continue;
                    }
                    let delta = tb - ta;
                    links.push(Link {
                        from: endpoint(&records[a]),
                        to: endpoint(&records[b]),
                        key: LinkKey {
                            name: key.clone(),
                            value: value.clone(),
                        },
                        delta_seconds: delta,
                        reason: format!(
                            "{key}={value} in both evidence, Δ={delta}s"
                        ),
                        hypothesis: true,
                    });
                    if links.len() >= MAX_LINKS {
                        break;
                    }
                    // Nearest cross-evidence partner for this record is enough;
                    // chaining every pair turns a busy account into a wall.
                    break;
                }
                if links.len() >= MAX_LINKS {
                    break;
                }
            }
            if links.len() >= MAX_LINKS {
                break;
            }
        }
    }

    links.sort_by(|a, b| {
        (a.from.ts.is_none(), a.from.ts.unwrap_or(0))
            .cmp(&(b.from.ts.is_none(), b.from.ts.unwrap_or(0)))
            .then_with(|| a.to.record_id.cmp(&b.to.record_id))
    });
    links.truncate(MAX_LINKS);
    links
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Host, IP and logon id are unique per evidence by default, so a test that
    /// wants only the user key to join has to get exactly one link.
    fn record(session: &str, record_id: &str, ts: i64, user: &str) -> Record {
        Record {
            session_id: session.to_string(),
            label: session.to_string(),
            record_id: record_id.to_string(),
            ts: Some(ts),
            time: format!("t{ts}"),
            event_id: 4624,
            computer: format!("PC-{session}"),
            user: user.to_string(),
            ip: format!("10.0.0.{}", if session == "A" { 1 } else { 2 }),
            logon_id: format!("0x{session}"),
            process: format!("C:\\{session}.exe"),
        }
    }

    #[test]
    fn a_shared_user_inside_the_window_links_across_evidence() {
        let records = vec![
            record("A", "1", 100, "svc_backup"),
            record("B", "2", 138, "svc_backup"),
        ];
        let links = correlate(&records, 300, &[]);
        assert_eq!(links.len(), 1);
        let link = &links[0];
        assert_eq!(link.key.name, "user");
        assert_eq!(link.key.value, "svc_backup");
        assert_eq!(link.delta_seconds, 38);
        assert!(link.hypothesis);
        assert!(link.reason.contains("user=svc_backup"));
        assert_eq!(link.from.session_id, "A");
        assert_eq!(link.to.session_id, "B");
    }

    #[test]
    fn the_window_and_the_evidence_boundary_are_enforced() {
        let far = vec![
            record("A", "1", 100, "svc_backup"),
            record("B", "2", 500, "svc_backup"),
        ];
        assert!(correlate(&far, 300, &[]).is_empty());

        let same_file = vec![
            record("A", "1", 100, "svc_backup"),
            record("A", "2", 110, "svc_backup"),
        ];
        assert!(correlate(&same_file, 300, &[]).is_empty());
    }

    #[test]
    fn empty_values_never_join() {
        let records = vec![record("A", "1", 100, ""), record("B", "2", 110, "")];
        assert!(correlate(&records, 300, &[]).is_empty());
    }

    #[test]
    fn a_requested_key_set_is_honoured() {
        let records = vec![
            record("A", "1", 100, "svc_backup"),
            record("B", "2", 110, "svc_backup"),
        ];
        assert!(correlate(&records, 300, &["process".to_string()]).is_empty());
        assert_eq!(correlate(&records, 300, &["event_id".to_string()]).len(), 1);
    }
}
