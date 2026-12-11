use crate::models::SkippedFileInfo;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const REGISTRY_PREFIXES: &[&str] = &[
    "hklm:",
    "hkcu:",
    "hkcr:",
    "hku:",
    "hkcc:",
    "hkey_local_machine",
    "hkey_current_user",
    "hkey_classes_root",
    "hkey_users",
    "hkey_current_config",
];

/// File names and directory names that hold sensitive user/browser state and MUST
/// never be analyzed for deletion or deleted by the junk cleaner.
const PROTECTED_ARTIFACT_NAMES: &[&str] = &[
    "cookies",
    "cookies-journal",
    "cookies.sqlite",
    "cookies.sqlite-wal",
    "cookies.sqlite-shm",
    "login data",
    "login data-journal",
    "login data for account",
    "login data for account-journal",
    "logins.json",
    "logins-backup.json",
    "key3.db",
    "key4.db",
    "cert8.db",
    "cert9.db",
    "history",
    "history-journal",
    "places.sqlite",
    "places.sqlite-wal",
    "places.sqlite-shm",
    "favicons.sqlite",
    "web data",
    "web data-journal",
    "bookmarks",
    "bookmarks.bak",
    "sessions",
    "session store",
    "sessionstore.jsonlz4",
    "sessionstore-backups",
    "recovery.jsonlz4",
    "current session",
    "current tabs",
    "last session",
    "last tabs",
    "preferences",
    "secure preferences",
    "local state",
    "extension cookies",
    "local storage",
    "session storage",
    "indexeddb",
    "passwords",
    "credentials",
    "ntuser.dat",
    "ntuser.dat.log1",
    "ntuser.dat.log2",
];

/// Cache directory names allowed under browser profile roots (`User Data\*`, `Profiles\*`).
const ALLOWED_BROWSER_CACHE_COMPONENTS: &[&str] = &[
    "cache",
    "cache2",
    "cache_data",
    "code cache",
    "gpucache",
    "startupcache",
    "entries",
    "shadercache",
    "grshadercache",
    "cachestorage",
];

/// Resolves catalog path patterns (e.g., `%TEMP%`, `%LOCALAPPDATA%\Mozilla\Firefox\Profiles\*\cache2`)
/// on Windows, returning a safe empty list on non-Windows hosts so Linux/macOS environments
/// never touch host directories unintentionally.
pub fn resolve_target_paths(patterns: &[String]) -> Vec<PathBuf> {
    if !cfg!(target_os = "windows") {
        return Vec::new();
    }
    let env_map = collect_windows_env_map();
    resolve_target_paths_with_env(patterns, &env_map)
}

/// Resolves environment-variable path templates and wildcard browser profile patterns using
/// an explicit environment variable map (case-insensitive variable names).
///
/// Cross-platform and deterministic, enabling full unit testing on non-Windows hosts.
pub fn resolve_target_paths_with_env(
    patterns: &[String],
    env_map: &HashMap<String, String>,
) -> Vec<PathBuf> {
    let normalized_env: HashMap<String, String> = env_map
        .iter()
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .filter(|(_, v)| !v.is_empty())
        .collect();

    let mut resolved = Vec::new();
    let mut seen = HashSet::new();

    for pattern in patterns {
        let trimmed = pattern.trim();
        if trimmed.is_empty() || is_registry_like(trimmed) {
            continue;
        }
        let Some(expanded) = expand_env_vars(trimmed, &normalized_env) else {
            continue;
        };
        if is_registry_like(&expanded) {
            continue;
        }
        for path in expand_glob_path(&expanded) {
            if is_safe_cleaner_path(&path) && seen.insert(path.clone()) {
                resolved.push(path);
            }
        }
    }

    resolved
}

fn collect_windows_env_map() -> HashMap<String, String> {
    let mut map: HashMap<String, String> = std::env::vars()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect();

    if !map.contains_key("temp") {
        if let Some(tmp) = map.get("tmp").cloned() {
            map.insert("temp".to_string(), tmp);
        }
    }
    if !map.contains_key("windir") {
        if let Some(sr) = map.get("systemroot").cloned() {
            map.insert("windir".to_string(), sr);
        } else {
            map.insert("windir".to_string(), "C:\\Windows".to_string());
        }
    }
    if !map.contains_key("systemroot") {
        if let Some(wd) = map.get("windir").cloned() {
            map.insert("systemroot".to_string(), wd);
        }
    }
    if !map.contains_key("programdata") {
        map.insert("programdata".to_string(), "C:\\ProgramData".to_string());
    }
    if !map.contains_key("programfiles(x86)") {
        map.insert(
            "programfiles(x86)".to_string(),
            "C:\\Program Files (x86)".to_string(),
        );
    }
    if let Some(profile) = map.get("userprofile").cloned() {
        map.entry("localappdata".to_string())
            .or_insert_with(|| format!("{profile}\\AppData\\Local"));
        map.entry("appdata".to_string())
            .or_insert_with(|| format!("{profile}\\AppData\\Roaming"));
    }

    map
}

/// Expands `%VAR%` placeholders using `normalized_env` (lowercase keys).
/// Returns `None` if any placeholder is missing, empty, or malformed.
pub fn expand_env_vars(pattern: &str, normalized_env: &HashMap<String, String>) -> Option<String> {
    let mut result = String::with_capacity(pattern.len());
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if chars[i] == '%' {
            let mut end = i + 1;
            while end < chars.len() && chars[end] != '%' {
                end += 1;
            }
            if end >= chars.len() {
                // Unclosed `%`
                return None;
            }
            let var_name: String = chars[i + 1..end].iter().collect();
            let key = var_name.trim().to_ascii_lowercase();
            if key.is_empty() {
                return None;
            }
            let value = normalized_env.get(&key)?;
            if value.trim().is_empty() {
                return None;
            }
            result.push_str(value.trim_end_matches(['\\', '/']));
            i = end + 1;
        } else {
            result.push(chars[i]);
            i += 1;
        }
    }

    let trimmed = result.trim();
    if trimmed.is_empty() || trimmed.contains('%') {
        return None;
    }
    Some(trimmed.to_string())
}

fn is_registry_like(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    REGISTRY_PREFIXES.iter().any(|p| lower.starts_with(p))
}

/// Returns `true` if `path` or any component represents a protected browser/user artifact
/// (cookies, passwords, Login Data, History, places.sqlite, sessions, registry hives, or
/// a bare browser profile root without a cache subfolder).
pub fn is_protected_artifact(path: &Path) -> bool {
    let raw_lower = path.to_string_lossy().to_ascii_lowercase();
    if REGISTRY_PREFIXES
        .iter()
        .any(|p| raw_lower.starts_with(p) || raw_lower.contains(&format!("\\{p}")))
    {
        return true;
    }

    let components: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();

    for comp in &components {
        if PROTECTED_ARTIFACT_NAMES.contains(&comp.as_str()) {
            return true;
        }
        // Protect SQLite sidecars / variations for sensitive DBs
        if comp.starts_with("cookies.")
            || comp.starts_with("cookies-")
            || comp.starts_with("login data")
            || comp.starts_with("places.sqlite")
            || comp.starts_with("web data")
            || comp.starts_with("history.")
            || comp.starts_with("history-")
            || comp.starts_with("sessionstore")
        {
            return true;
        }
    }

    false
}

/// Checks both `is_protected_artifact` and that any path inside a browser profile directory
/// (`User Data` or `Firefox\Profiles`) explicitly targets a cache directory rather than a
/// whole profile folder.
pub fn is_safe_cleaner_path(path: &Path) -> bool {
    if is_protected_artifact(path) {
        return false;
    }

    let components: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();

    // Never allow root or shallow system directories (e.g. `C:\`, `/`, `C:\Windows`, `C:\Users\Alice`)
    let non_root_count = components
        .iter()
        .filter(|c| *c != "/" && *c != "\\" && !c.ends_with(':'))
        .count();
    if non_root_count < 2 {
        return false;
    }

    // If path traverses Chromium `User Data` or Firefox `Profiles`, require an explicit
    // cache-related subdirectory segment after the profile name.
    for (idx, comp) in components.iter().enumerate() {
        let is_browser_profiles_root = comp == "user data"
            || (comp == "profiles"
                && idx > 0
                && components[idx - 1].contains("firefox"));

        if is_browser_profiles_root {
            // Expected layout: ... / (User Data | Profiles) / <profile_name> / <cache_dir> / ...
            let after_profile = components.get(idx + 2..).unwrap_or(&[]);
            if after_profile.is_empty() {
                return false;
            }
            let has_cache_segment = after_profile
                .iter()
                .any(|seg| ALLOWED_BROWSER_CACHE_COMPONENTS.contains(&seg.as_str()));
            if !has_cache_segment {
                return false;
            }
        }
    }

    true
}

fn expand_glob_path(expanded: &str) -> Vec<PathBuf> {
    // Reject UNC paths (`\\server\share`) and path traversal (`..`)
    if expanded.starts_with("\\\\") {
        return Vec::new();
    }

    let bytes = expanded.as_bytes();
    let (root, rest): (PathBuf, &str) =
        if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/') {
            let drive = expanded[..2].to_string();
            (PathBuf::from(format!("{drive}\\")), &expanded[3..])
        } else if expanded.starts_with('/') {
            (PathBuf::from("/"), &expanded[1..])
        } else {
            // Require absolute path after env expansion
            return Vec::new();
        };

    let segments: Vec<&str> = rest
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();

    if segments.is_empty() || segments.contains(&"..") {
        return Vec::new();
    }

    let mut frontier = vec![root];

    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        let has_wildcard = seg.contains('*') || seg.contains('?');
        let mut next_frontier = Vec::new();
        let mut seen = HashSet::new();

        for base in &frontier {
            if has_wildcard {
                let Ok(entries) = fs::read_dir(base) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    if ft.is_symlink() {
                        continue;
                    }
                    if !is_last && !ft.is_dir() {
                        continue;
                    }
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if !wildcard_match(seg, &name_str) {
                        continue;
                    }
                    let candidate = entry.path();
                    if is_protected_artifact(&candidate) {
                        continue;
                    }
                    if seen.insert(candidate.clone()) {
                        next_frontier.push(candidate);
                    }
                }
            } else {
                let candidate = base.join(seg);
                let Ok(meta) = fs::symlink_metadata(&candidate) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                if !is_last && !meta.is_dir() {
                    continue;
                }
                if is_protected_artifact(&candidate) {
                    continue;
                }
                if seen.insert(candidate.clone()) {
                    next_frontier.push(candidate);
                }
            }
        }

        frontier = next_frontier;
        if frontier.is_empty() {
            break;
        }
    }

    frontier
}

/// Case-insensitive glob matcher supporting `*` and `?` without regex overhead.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let txt: Vec<char> = text.to_ascii_lowercase().chars().collect();

    let (mut p_idx, mut t_idx) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while t_idx < txt.len() {
        if p_idx < pat.len() && (pat[p_idx] == '?' || pat[p_idx] == txt[t_idx]) {
            p_idx += 1;
            t_idx += 1;
        } else if p_idx < pat.len() && pat[p_idx] == '*' {
            star_idx = Some(p_idx);
            match_idx = t_idx;
            p_idx += 1;
        } else if let Some(s_idx) = star_idx {
            p_idx = s_idx + 1;
            match_idx += 1;
            t_idx = match_idx;
        } else {
            return false;
        }
    }

    while p_idx < pat.len() && pat[p_idx] == '*' {
        p_idx += 1;
    }

    p_idx == pat.len()
}

/// Recursively inspects `path` (directory or resolved file pattern) and returns
/// `(file_count, total_bytes, warnings)`.
/// Never follows symlinks and skips any protected user/browser artifacts.
pub fn analyze_directory(path: &Path) -> (u64, u64, Vec<String>) {
    let mut warnings = Vec::new();
    let Ok(root_meta) = fs::symlink_metadata(path) else {
        return (0, 0, warnings);
    };
    if root_meta.file_type().is_symlink() {
        warnings.push(format!("Skipped symlink target: {}", path.display()));
        return (0, 0, warnings);
    }
    if is_protected_artifact(path) {
        warnings.push(format!("Preserved protected path: {}", path.display()));
        return (0, 0, warnings);
    }

    if root_meta.is_file() {
        return (1, root_meta.len(), warnings);
    }

    let mut file_count = 0u64;
    let mut total_bytes = 0u64;

    for entry_res in WalkDir::new(path).follow_links(false) {
        match entry_res {
            Ok(entry) => {
                if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                    continue;
                }
                if is_protected_artifact(entry.path()) {
                    continue;
                }
                match entry.metadata() {
                    Ok(meta) => {
                        file_count += 1;
                        total_bytes = total_bytes.saturating_add(meta.len());
                    }
                    Err(e) => {
                        warnings.push(format!("Cannot stat `{}`: {e}", entry.path().display()));
                    }
                }
            }
            Err(e) => {
                warnings.push(format!("Cannot access `{}`: {e}", path.display()));
            }
        }
    }

    (file_count, total_bytes, warnings)
}

/// Cleans contents inside `path` (preserving `path` itself when it is a directory),
/// skipping locked/in-use files and protected artifacts cleanly instead of aborting.
/// Returns `(deleted_files_count, reclaimed_bytes, skipped_files)`.
pub fn clean_directory_contents(
    path: &Path,
    target_id: &str,
    dry_run: bool,
) -> (u64, u64, Vec<SkippedFileInfo>) {
    let mut skipped = Vec::new();

    let Ok(root_meta) = fs::symlink_metadata(path) else {
        return (0, 0, skipped);
    };
    if root_meta.file_type().is_symlink() {
        skipped.push(SkippedFileInfo {
            path: path.to_string_lossy().into_owned(),
            reason: "Skipped symbolic link for safety".to_string(),
            target_id: target_id.to_string(),
        });
        return (0, 0, skipped);
    }
    if is_protected_artifact(path) {
        skipped.push(SkippedFileInfo {
            path: path.to_string_lossy().into_owned(),
            reason: "Preserved protected user/browser data".to_string(),
            target_id: target_id.to_string(),
        });
        return (0, 0, skipped);
    }

    if root_meta.is_file() {
        let len = root_meta.len();
        if dry_run {
            return (1, len, skipped);
        }
        return match fs::remove_file(path) {
            Ok(()) => (1, len, skipped),
            Err(e) => {
                skipped.push(SkippedFileInfo {
                    path: path.to_string_lossy().into_owned(),
                    reason: e.to_string(),
                    target_id: target_id.to_string(),
                });
                (0, 0, skipped)
            }
        };
    }

    let mut deleted_count = 0u64;
    let mut reclaimed_bytes = 0u64;

    for entry_res in WalkDir::new(path).follow_links(false).contents_first(true) {
        match entry_res {
            Ok(entry) => {
                let entry_path = entry.path();
                // Preserve the target root directory itself
                if entry_path == path {
                    continue;
                }
                if entry.file_type().is_symlink() {
                    skipped.push(SkippedFileInfo {
                        path: entry_path.to_string_lossy().into_owned(),
                        reason: "Skipped symbolic link".to_string(),
                        target_id: target_id.to_string(),
                    });
                    continue;
                }
                if entry.file_type().is_file() {
                    if is_protected_artifact(entry_path) {
                        skipped.push(SkippedFileInfo {
                            path: entry_path.to_string_lossy().into_owned(),
                            reason: "Preserved protected user/browser data".to_string(),
                            target_id: target_id.to_string(),
                        });
                        continue;
                    }
                    let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    if dry_run {
                        deleted_count += 1;
                        reclaimed_bytes = reclaimed_bytes.saturating_add(size);
                    } else {
                        match fs::remove_file(entry_path) {
                            Ok(()) => {
                                deleted_count += 1;
                                reclaimed_bytes = reclaimed_bytes.saturating_add(size);
                            }
                            Err(e) => {
                                skipped.push(SkippedFileInfo {
                                    path: entry_path.to_string_lossy().into_owned(),
                                    reason: e.to_string(),
                                    target_id: target_id.to_string(),
                                });
                            }
                        }
                    }
                } else if entry.file_type().is_dir() && !dry_run {
                    // Best-effort removal of now-empty child directories inside cache root.
                    // Locked files leave their parent subdir intact without erroring.
                    let _ = fs::remove_dir(entry_path);
                }
            }
            Err(e) => {
                let err_path = e
                    .path()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| path.to_string_lossy().into_owned());
                skipped.push(SkippedFileInfo {
                    path: err_path,
                    reason: e.to_string(),
                    target_id: target_id.to_string(),
                });
            }
        }
    }

    (deleted_count, reclaimed_bytes, skipped)
}
