use crate::models::{AuditLevel, AuditLogEntry};
use chrono::Utc;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub fn audit_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join("logs").join("audit.jsonl")
}

/// Constructs a timestamped [`AuditLogEntry`] with a fresh UUID v4 identifier.
pub fn make_audit_entry(
    level: AuditLevel,
    module: &str,
    action: &str,
    details: impl Into<String>,
    dry_run: bool,
    simulated: bool,
) -> AuditLogEntry {
    AuditLogEntry {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now().to_rfc3339(),
        level,
        module: module.to_string(),
        action: action.to_string(),
        details: details.into(),
        dry_run,
        simulated,
    }
}

/// Appends an [`AuditLogEntry`] as a single JSON line to `<data_dir>/logs/audit.jsonl`.
pub fn append_audit_log(data_dir: &Path, entry: &AuditLogEntry) -> Result<(), String> {
    let path = audit_log_path(data_dir);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create logs directory `{}`: {e}", parent.display()))?;
    }

    let serialized = serde_json::to_string(entry)
        .map_err(|e| format!("Failed to serialize audit log entry: {e}"))?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("Failed to open audit log `{}`: {e}", path.display()))?;

    writeln!(file, "{serialized}")
        .map_err(|e| format!("Failed to write audit log `{}`: {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("Failed to flush audit log `{}`: {e}", path.display()))?;

    Ok(())
}

/// Reads up to `limit` entries from `<data_dir>/logs/audit.jsonl`, ordered newest-first.
pub fn read_audit_logs(data_dir: &Path, limit: usize) -> Vec<AuditLogEntry> {
    if limit == 0 {
        return Vec::new();
    }
    let path = audit_log_path(data_dir);
    let Ok(file) = File::open(&path) else {
        return Vec::new();
    };

    let reader = BufReader::new(file);
    let mut entries = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<AuditLogEntry>(trimmed) {
            entries.push(parsed);
        }
    }

    entries.reverse();
    entries.truncate(limit);
    entries
}
