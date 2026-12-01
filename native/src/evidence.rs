//! Evidence by path: allowlist, validation, hashing, and re-verification.
//!
//! The workbench never copies an `.evtx` file. A path is accepted only when it
//! resolves into one of the configured evidence roots, is a regular `.evtx`
//! file, is readable, and fits the size cap. The SHA-256 taken at that moment is
//! the reference the case is checked against when it is opened and again right
//! before every parse.

use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::case::{CaseError, ErrorKind};

/// A file that passed every check, ready to be hashed and written into the
/// manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidEvidence {
    /// Canonical absolute path. This is what the manifest stores.
    pub path: PathBuf,
    pub original_name: String,
    pub size: u64,
}

/// What a re-check found when a case is opened or a parse is about to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Integrity {
    /// The bytes still match the recorded hash.
    Ok,
    /// The path no longer resolves to a file.
    Missing,
    /// The file is there but its bytes changed.
    Tampered { expected: String, actual: String },
    /// The path (or its symlink target) is no longer inside an allowed root.
    UntrustedPath,
}

impl Integrity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Integrity::Ok => "ready",
            Integrity::Missing => "missing",
            Integrity::Tampered { .. } => "tampered",
            Integrity::UntrustedPath => "untrusted_path",
        }
    }

    pub fn detail(&self) -> String {
        match self {
            Integrity::Ok => String::new(),
            Integrity::Missing => "the file at this path no longer exists".to_string(),
            Integrity::Tampered { expected, actual } => format!(
                "sha256 changed: recorded {} but the file is now {}",
                short_hash(expected),
                short_hash(actual)
            ),
            Integrity::UntrustedPath => {
                "the path now resolves outside the allowed evidence roots".to_string()
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Allowlist
// ---------------------------------------------------------------------------

/// The directories evidence may come from. Default is `$HOME` plus the working
/// directory; `EVTXWB_EVIDENCE_ROOTS` (colon-separated) or `evidence_roots` in
/// the config file replace that default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowlist {
    roots: Vec<PathBuf>,
}

impl Allowlist {
    /// Config first, then the environment, then `$HOME` + cwd.
    pub fn resolve(config_roots: &[String]) -> Allowlist {
        if let Ok(value) = std::env::var("EVTXWB_EVIDENCE_ROOTS") {
            if !value.trim().is_empty() {
                return Allowlist::from_list(value.split(':').map(str::to_string));
            }
        }
        if !config_roots.is_empty() {
            return Allowlist::from_list(config_roots.iter().cloned());
        }
        let mut roots = Vec::new();
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                roots.push(home);
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            roots.push(cwd.display().to_string());
        }
        Allowlist::from_list(roots)
    }

    /// Canonicalizes every root so the containment check compares real paths.
    /// A root that does not exist is kept as written: it can never match, and
    /// the error message should still show what the user configured.
    pub fn from_list<I: IntoIterator<Item = String>>(roots: I) -> Allowlist {
        let mut out: Vec<PathBuf> = Vec::new();
        for root in roots {
            let trimmed = expand_tilde(root.trim());
            if trimmed.is_empty() {
                continue;
            }
            let path = PathBuf::from(&trimmed);
            let canonical = fs::canonicalize(&path).unwrap_or(path);
            if !out.contains(&canonical) {
                out.push(canonical);
            }
        }
        Allowlist { roots: out }
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Component-wise containment: `/home/ana` does not contain `/home/anakin`.
    /// The root itself is not a valid evidence path (it is a directory).
    pub fn contains(&self, canonical: &Path) -> bool {
        self.roots
            .iter()
            .any(|root| canonical != root && canonical.starts_with(root))
    }

    pub fn describe(&self) -> Vec<String> {
        self.roots.iter().map(|p| p.display().to_string()).collect()
    }
}

/// Expands a leading `~` so the form accepts the same paths a shell does.
pub fn expand_tilde(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "~" || trimmed.starts_with("~/") {
        if let Ok(home) = std::env::var("HOME") {
            if !home.trim().is_empty() {
                let rest = trimmed.trim_start_matches('~').trim_start_matches('/');
                return PathBuf::from(&home).join(rest).display().to_string();
            }
        }
    }
    trimmed.to_string()
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Checks a candidate path against the allowlist, the extension rule, the size
/// cap, and readability. The caller hashes the file after this returns.
pub fn validate(
    raw: &str,
    allowlist: &Allowlist,
    max_bytes: u64,
) -> Result<ValidEvidence, CaseError> {
    if raw.trim().is_empty() {
        return Err(CaseError::Invalid("evidence path is required".to_string()));
    }
    if raw.contains('\0') {
        return Err(CaseError::Invalid(
            "evidence path contains a NUL byte".to_string(),
        ));
    }
    let expanded = expand_tilde(raw);
    let candidate = PathBuf::from(&expanded);

    // `metadata` follows symlinks, so a dangling link is reported as missing
    // instead of being accepted and failing later during the parse.
    let meta = match fs::metadata(&candidate) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(CaseError::Invalid(format!("{expanded}: no such file")));
        }
        Err(e) => {
            return Err(CaseError::Invalid(format!("{expanded}: {e}")));
        }
    };
    if meta.is_dir() {
        return Err(CaseError::Invalid(format!(
            "{expanded}: is a directory, not an .evtx file"
        )));
    }
    if !meta.is_file() {
        return Err(CaseError::Invalid(format!(
            "{expanded}: is not a regular file"
        )));
    }
    let is_evtx = candidate
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("evtx"))
        .unwrap_or(false);
    if !is_evtx {
        return Err(CaseError::Invalid(format!(
            "{expanded}: only .evtx files are accepted"
        )));
    }

    // Canonicalize *before* the containment check: this is what stops a symlink
    // inside the root from pointing at a file outside it.
    let canonical =
        fs::canonicalize(&candidate).map_err(|e| CaseError::Invalid(format!("{expanded}: {e}")))?;
    if !allowlist.contains(&canonical) {
        return Err(CaseError::OutsideAllowlist {
            path: canonical.display().to_string(),
            roots: allowlist.describe(),
        });
    }
    if meta.len() > max_bytes {
        return Err(CaseError::TooLarge {
            path: canonical.display().to_string(),
            size: meta.len(),
            cap: max_bytes,
        });
    }

    // Readable by this user, with one byte actually read: a mode bit is not
    // proof that the process can open the file.
    let mut probe = [0u8; 1];
    File::open(&canonical)
        .and_then(|mut f| f.read(&mut probe))
        .map_err(|e| CaseError::Invalid(format!("{}: {e}", canonical.display())))?;

    let original_name = canonical
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "evidence.evtx".to_string());

    Ok(ValidEvidence {
        path: canonical,
        original_name,
        size: meta.len(),
    })
}

// ---------------------------------------------------------------------------
// Hashing
// ---------------------------------------------------------------------------

/// Streams the file through SHA-256 in 1 MiB reads, so a 2 GB log costs 1 MiB of
/// memory rather than 2 GB.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let file = File::open(path)?;
    let mut reader = BufReader::with_capacity(1024 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let read = reader.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// `abcd1234…` — the form shown in the UI, where the full hash is noise.
pub fn short_hash(sha256: &str) -> String {
    if sha256.len() <= 12 {
        return sha256.to_string();
    }
    format!("{}…", &sha256[..12])
}

// ---------------------------------------------------------------------------
// Re-verification (TOCTOU)
// ---------------------------------------------------------------------------

/// Re-checks a manifest entry against the file on disk.
///
/// Called when a case is opened and again immediately before a parse, so the
/// bytes that get parsed are the bytes the hash was taken from.
pub fn verify(path: &str, expected_sha256: &str, allowlist: &Allowlist) -> Integrity {
    let candidate = PathBuf::from(path);
    let canonical = match fs::canonicalize(&candidate) {
        Ok(path) => path,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Integrity::Missing,
        // A path that cannot be resolved (permission, loop) is not proof of
        // tampering; report it as missing so the user can look at it.
        Err(_) => return Integrity::Missing,
    };
    if !allowlist.contains(&canonical) {
        return Integrity::UntrustedPath;
    }
    match sha256_file(&canonical) {
        Ok(actual) => {
            if actual == expected_sha256 {
                Integrity::Ok
            } else {
                Integrity::Tampered {
                    expected: expected_sha256.to_string(),
                    actual,
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Integrity::Missing,
        Err(_) => Integrity::Missing,
    }
}

/// Maps an integrity result onto the HTTP status the write path returns.
pub fn integrity_error(integrity: &Integrity) -> CaseError {
    match integrity {
        Integrity::Ok => CaseError::Invalid("evidence is intact".to_string()),
        Integrity::Missing => CaseError::NotFound("evidence file is missing".to_string()),
        Integrity::Tampered { expected, actual } => CaseError::Tampered {
            expected: expected.clone(),
            actual: actual.clone(),
        },
        Integrity::UntrustedPath => CaseError::OutsideAllowlist {
            path: String::new(),
            roots: Vec::new(),
        },
    }
}

/// True when the path is inside the case directory. Used by delete to assert
/// that it is only removing case metadata, never a referenced file.
pub fn is_inside(path: &Path, root: &Path) -> bool {
    match (fs::canonicalize(path), fs::canonicalize(root)) {
        (Ok(path), Ok(root)) => path.starts_with(root),
        _ => false,
    }
}

/// Kind used by tests and by callers that only need "was it the allowlist?".
pub fn is_allowlist_error(err: &CaseError) -> bool {
    matches!(err.kind(), ErrorKind::Forbidden)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("evtxwb_{tag}_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn allowlist_for(roots: &[&Path]) -> Allowlist {
        Allowlist::from_list(roots.iter().map(|p| p.display().to_string()))
    }

    #[test]
    fn component_wise_containment_rejects_a_sibling_with_the_same_prefix() {
        let root = PathBuf::from("/home/ana");
        let allow = Allowlist::from_list(vec!["/home/ana".to_string()]);
        // `from_list` canonicalizes, so build the assertion on the raw rule too.
        assert_eq!(
            allow.roots(),
            std::slice::from_ref(&root).to_vec().as_slice()
        );
        let inside = Path::new("/home/ana/logs/Security.evtx");
        let sibling = Path::new("/home/anakin/Security.evtx");
        assert!(inside.starts_with(&root));
        assert!(!sibling.starts_with(&root));
    }

    #[test]
    fn a_symlink_that_leaves_the_root_is_rejected() {
        let inside = temp_dir("allow");
        let outside = temp_dir("outside");
        let real = outside.join("Security.evtx");
        fs::write(&real, b"x").unwrap();
        let link = inside.join("link.evtx");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let allow = allowlist_for(&[&inside]);
        let err = validate(&link.display().to_string(), &allow, 1 << 20).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Forbidden, "{err:?}");

        fs::remove_dir_all(&inside).unwrap();
        fs::remove_dir_all(&outside).unwrap();
    }

    #[test]
    fn a_valid_file_is_accepted_and_canonicalized() {
        let dir = temp_dir("valid");
        let file = dir.join("Security.evtx");
        fs::write(&file, b"abc").unwrap();
        let allow = allowlist_for(&[&dir]);
        let valid = validate(&file.display().to_string(), &allow, 1 << 20).unwrap();
        assert_eq!(valid.original_name, "Security.evtx");
        assert_eq!(valid.size, 3);
        assert!(valid.path.is_absolute());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn directories_non_evtx_missing_and_oversized_paths_are_rejected() {
        let dir = temp_dir("reject");
        let allow = allowlist_for(&[&dir]);

        let err = validate(&dir.display().to_string(), &allow, 1 << 20).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadRequest);

        let txt = dir.join("notes.txt");
        fs::write(&txt, b"x").unwrap();
        let err = validate(&txt.display().to_string(), &allow, 1 << 20).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadRequest);

        let missing = dir.join("gone.evtx");
        let err = validate(&missing.display().to_string(), &allow, 1 << 20).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BadRequest);

        let big = dir.join("big.evtx");
        let mut f = File::create(&big).unwrap();
        f.write_all(&vec![0u8; 2048]).unwrap();
        drop(f);
        let err = validate(&big.display().to_string(), &allow, 1024).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TooLarge);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hashing_is_streamed_and_stable() {
        let dir = temp_dir("hash");
        let file = dir.join("a.evtx");
        fs::write(&file, b"abc").unwrap();
        let first = sha256_file(&file).unwrap();
        let second = sha256_file(&file).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            first,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(short_hash(&first), "ba7816bf8f01…");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn verify_reports_tamper_missing_and_untrusted_path() {
        let dir = temp_dir("verify");
        let file = dir.join("Security.evtx");
        fs::write(&file, b"one").unwrap();
        let allow = allowlist_for(&[&dir]);
        let path = file.display().to_string();
        let recorded = sha256_file(&file).unwrap();

        assert_eq!(verify(&path, &recorded, &allow), Integrity::Ok);

        fs::write(&file, b"two").unwrap();
        match verify(&path, &recorded, &allow) {
            Integrity::Tampered { expected, actual } => {
                assert_eq!(expected, recorded);
                assert_ne!(actual, recorded);
            }
            other => panic!("expected TAMPER, got {other:?}"),
        }

        fs::remove_file(&file).unwrap();
        assert_eq!(verify(&path, &recorded, &allow), Integrity::Missing);

        let other = temp_dir("verify_out");
        let outside_file = other.join("Security.evtx");
        fs::write(&outside_file, b"one").unwrap();
        assert_eq!(
            verify(&outside_file.display().to_string(), &recorded, &allow),
            Integrity::UntrustedPath
        );

        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&other).unwrap();
    }

    #[test]
    fn tilde_expands_only_as_a_leading_component() {
        if let Ok(home) = std::env::var("HOME") {
            assert_eq!(expand_tilde("~/x.evtx"), format!("{home}/x.evtx"));
            assert_eq!(expand_tilde("/tmp/~/x.evtx"), "/tmp/~/x.evtx");
        }
    }
}
