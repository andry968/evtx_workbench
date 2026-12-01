//! Notebook entries: star, tags and note on one record of one evidence file.
//!
//! Annotations live in the case manifest and are written by the analyst, but
//! the manifest is untrusted input once import exists (M4) and a note may have
//! been pasted from a log. Every field is therefore cleaned with the same
//! sanitizer the MCP layer uses, and bounded in length.

use crate::case::{clip, Annotation, MAX_LABEL};
use crate::sanitize;
pub const MAX_TAGS: usize = 16;
pub const MAX_NOTE: usize = 4_000;

/// Cleans one annotation in place and drops tags that end up empty.
pub fn normalize(annotation: &mut Annotation) {
    annotation.note = clip(&sanitize::clean(&annotation.note), MAX_NOTE);
    annotation.tags = annotation
        .tags
        .iter()
        .map(|tag| clip(&sanitize::clean(tag.trim()), MAX_LABEL))
        .filter(|tag| !tag.is_empty())
        .take(MAX_TAGS)
        .collect();
}

/// Cleans the whole list and bounds it. Entries without a session id or with a
/// zero record id are dropped: they cannot address a record.
pub fn normalize_all(annotations: &mut Vec<Annotation>, max: usize) {
    annotations.retain(|a| !a.session_id.trim().is_empty() && a.record_id > 0);
    annotations.truncate(max);
    for annotation in annotations.iter_mut() {
        normalize(annotation);
    }
}

/// True when the annotation no longer carries anything worth storing.
pub fn is_empty(annotation: &Annotation) -> bool {
    !annotation.starred && annotation.tags.is_empty() && annotation.note.is_empty()
}

/// Inserts or replaces the annotation for one record. Returns `true` when the
/// list changed.
pub fn upsert(annotations: &mut Vec<Annotation>, next: Annotation) -> bool {
    if let Some(existing) = annotations
        .iter_mut()
        .find(|a| a.session_id == next.session_id && a.record_id == next.record_id)
    {
        if *existing == next {
            return false;
        }
        *existing = next;
        return true;
    }
    if is_empty(&next) {
        return false;
    }
    annotations.push(next);
    true
}

/// Removes the annotation for one record. Returns `true` when one was removed.
pub fn remove(annotations: &mut Vec<Annotation>, session_id: &str, record_id: u64) -> bool {
    let before = annotations.len();
    annotations.retain(|a| !(a.session_id == session_id && a.record_id == record_id));
    annotations.len() != before
}

#[cfg(test)]
mod tests {
    use super::*;

    fn note(record_id: u64, text: &str) -> Annotation {
        Annotation {
            session_id: "s1".to_string(),
            record_id,
            starred: false,
            tags: Vec::new(),
            note: text.to_string(),
        }
    }

    #[test]
    fn upsert_replaces_and_skips_no_ops() {
        let mut list = Vec::new();
        assert!(upsert(&mut list, note(1, "first")));
        assert_eq!(list.len(), 1);
        assert!(
            !upsert(&mut list, note(1, "first")),
            "identical write is a no-op"
        );
        assert!(upsert(&mut list, note(1, "second")));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].note, "second");
    }

    #[test]
    fn empty_annotation_is_not_stored() {
        let mut list = Vec::new();
        assert!(!upsert(&mut list, note(2, "")));
        assert!(list.is_empty());
    }

    #[test]
    fn control_characters_and_ansi_are_stripped() {
        let mut a = note(3, "line\u{1b}[31mred\u{0}");
        a.tags = vec!["  lateral\u{200b}movement ".to_string(), "   ".to_string()];
        normalize(&mut a);
        assert_eq!(a.note, "linered");
        assert_eq!(a.tags, vec!["lateralmovement".to_string()]);
    }

    #[test]
    fn remove_reports_whether_anything_went() {
        let mut list = vec![note(4, "x")];
        assert!(remove(&mut list, "s1", 4));
        assert!(!remove(&mut list, "s1", 4));
    }

    #[test]
    fn entries_that_cannot_address_a_record_are_dropped() {
        let mut list = vec![
            Annotation {
                session_id: "".to_string(),
                record_id: 9,
                ..Default::default()
            },
            note(0, "zero record id"),
            note(7, "keep"),
        ];
        normalize_all(&mut list, 10);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].record_id, 7);
    }
}
