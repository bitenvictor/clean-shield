pub mod targets;

use crate::catalog::{Catalogs, CleanerSpecialAction, CleanerTargetEntry};
use crate::models::{
    CleanerAnalysisReport, CleanerCleanRequest, CleanerCleanResult, CleanerScanItem, CleanerTier,
    SkippedFileInfo,
};
use crate::platform::CommandRunner;
use crate::safety::restore_point;
use chrono::Utc;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;
use uuid::Uuid;

const RECYCLE_BIN_QUERY_PS: &str = "$rb = (New-Object -ComObject Shell.Application).NameSpace(0x0a).Items(); $count = @($rb).Count; $bytes = ($rb | Measure-Object -Property Size -Sum).Sum; if ($null -eq $bytes) { $bytes = 0 }; [PSCustomObject]@{count=$count; bytes=[int64]$bytes} | ConvertTo-Json -Compress";
const RECYCLE_BIN_CLEAR_PS: &str = "Clear-RecycleBin -Force -ErrorAction SilentlyContinue";

#[derive(Deserialize)]
struct RecycleBinMeasure {
    count: Option<u64>,
    bytes: Option<u64>,
}

fn entry_requires_elevation(entry: &CleanerTargetEntry) -> bool {
    if matches!(
        entry.special_action,
        CleanerSpecialAction::WindowsUpdate | CleanerSpecialAction::Dism
    ) {
        return true;
    }
    entry.paths.iter().any(|p| {
        let upper = p.to_ascii_uppercase();
        upper.contains("%WINDIR%")
            || upper.contains("%SYSTEMROOT%")
            || upper.contains("%PROGRAMDATA%")
            || upper.contains("%PROGRAMFILES%")
            || upper.contains("%PROGRAMFILES(X86)%")
    })
}

fn query_recycle_bin_stats(runner: &dyn CommandRunner) -> (u64, u64, Vec<String>) {
    match runner.run_program(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", RECYCLE_BIN_QUERY_PS],
        &[],
    ) {
        Ok(out) if out.exit_code == 0 => {
            let trimmed = out.stdout.trim();
            if trimmed.is_empty() {
                return (0, 0, Vec::new());
            }
            match serde_json::from_str::<RecycleBinMeasure>(trimmed) {
                Ok(parsed) => (
                    parsed.count.unwrap_or(0),
                    parsed.bytes.unwrap_or(0),
                    Vec::new(),
                ),
                Err(_) => (0, 0, Vec::new()),
            }
        }
        Ok(out) => {
            let msg = out.stderr.trim();
            if msg.is_empty() {
                (0, 0, Vec::new())
            } else {
                (0, 0, vec![msg.to_string()])
            }
        }
        Err(err) => (0, 0, vec![err]),
    }
}

/// Scans all `cleaner_targets` from `Catalogs::global()` and estimates reclaimable space.
/// Marks `Default` targets `selected_by_default: true` and `Advanced` targets `selected_by_default: false`.
pub fn analyze_junk(runner: &dyn CommandRunner) -> CleanerAnalysisReport {
    let started = Instant::now();
    let catalogs = Catalogs::global();
    let simulated = !runner.is_windows();

    let mut items = Vec::with_capacity(catalogs.cleaner_targets.len());
    let mut default_reclaimable_bytes = 0u64;
    let mut advanced_reclaimable_bytes = 0u64;
    let mut total_file_count = 0u64;

    for entry in &catalogs.cleaner_targets {
        let mut resolved_paths = Vec::new();
        let mut file_count = 0u64;
        let mut total_bytes = 0u64;
        let mut warnings = Vec::new();
        let accessible;

        if runner.is_windows() {
            if entry.special_action == CleanerSpecialAction::RecycleBin {
                resolved_paths.push("$Recycle.Bin".to_string());
                let (cnt, bytes, w) = query_recycle_bin_stats(runner);
                file_count = cnt;
                total_bytes = bytes;
                warnings.extend(w);
                accessible = true;
            } else {
                let paths = targets::resolve_target_paths(&entry.paths);
                accessible =
                    !paths.is_empty() || entry.special_action == CleanerSpecialAction::Dism;
                for p in paths {
                    resolved_paths.push(p.to_string_lossy().into_owned());
                    let (c, b, mut w) = targets::analyze_directory(&p);
                    file_count = file_count.saturating_add(c);
                    total_bytes = total_bytes.saturating_add(b);
                    warnings.append(&mut w);
                }
            }
        } else {
            accessible = false;
        }

        match entry.tier {
            CleanerTier::Default => {
                default_reclaimable_bytes = default_reclaimable_bytes.saturating_add(total_bytes);
            }
            CleanerTier::Advanced => {
                advanced_reclaimable_bytes = advanced_reclaimable_bytes.saturating_add(total_bytes);
            }
        }
        total_file_count = total_file_count.saturating_add(file_count);

        items.push(CleanerScanItem {
            id: entry.id.clone(),
            name_pt: entry.name_pt.clone(),
            name_en: entry.name_en.clone(),
            description_pt: entry.description_pt.clone(),
            description_en: entry.description_en.clone(),
            tier: entry.tier,
            category: entry.category.clone(),
            special_action: entry.special_action.as_str().to_string(),
            preserves_note_pt: entry.preserves_note_pt.clone(),
            preserves_note_en: entry.preserves_note_en.clone(),
            resolved_paths,
            file_count,
            total_bytes,
            selected_by_default: entry.tier == CleanerTier::Default,
            requires_elevation: entry_requires_elevation(entry),
            accessible,
            warnings,
        });
    }

    CleanerAnalysisReport {
        scan_id: Uuid::new_v4().to_string(),
        analyzed_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        simulated,
        items,
        total_reclaimable_bytes: default_reclaimable_bytes
            .saturating_add(advanced_reclaimable_bytes),
        default_reclaimable_bytes,
        advanced_reclaimable_bytes,
        total_file_count,
    }
}

/// Deterministic analysis helper accepting custom targets and explicit resolved path overrides,
/// suitable for both specialized scans and cross-platform unit tests.
pub fn analyze_custom_targets(
    targets_list: &[CleanerTargetEntry],
    resolved_overrides: &HashMap<String, Vec<PathBuf>>,
    simulated: bool,
) -> CleanerAnalysisReport {
    let started = Instant::now();
    let mut items = Vec::with_capacity(targets_list.len());
    let mut default_reclaimable_bytes = 0u64;
    let mut advanced_reclaimable_bytes = 0u64;
    let mut total_file_count = 0u64;

    for entry in targets_list {
        let paths: Vec<PathBuf> = match resolved_overrides.get(&entry.id) {
            Some(overridden) => overridden
                .iter()
                .filter(|p| !targets::is_protected_artifact(p))
                .cloned()
                .collect(),
            None if !simulated => targets::resolve_target_paths(&entry.paths),
            None => Vec::new(),
        };

        let mut resolved_paths = Vec::with_capacity(paths.len());
        let mut file_count = 0u64;
        let mut total_bytes = 0u64;
        let mut warnings = Vec::new();
        let accessible = !paths.is_empty();

        for p in paths {
            resolved_paths.push(p.to_string_lossy().into_owned());
            let (c, b, mut w) = targets::analyze_directory(&p);
            file_count = file_count.saturating_add(c);
            total_bytes = total_bytes.saturating_add(b);
            warnings.append(&mut w);
        }

        match entry.tier {
            CleanerTier::Default => {
                default_reclaimable_bytes = default_reclaimable_bytes.saturating_add(total_bytes);
            }
            CleanerTier::Advanced => {
                advanced_reclaimable_bytes = advanced_reclaimable_bytes.saturating_add(total_bytes);
            }
        }
        total_file_count = total_file_count.saturating_add(file_count);

        items.push(CleanerScanItem {
            id: entry.id.clone(),
            name_pt: entry.name_pt.clone(),
            name_en: entry.name_en.clone(),
            description_pt: entry.description_pt.clone(),
            description_en: entry.description_en.clone(),
            tier: entry.tier,
            category: entry.category.clone(),
            special_action: entry.special_action.as_str().to_string(),
            preserves_note_pt: entry.preserves_note_pt.clone(),
            preserves_note_en: entry.preserves_note_en.clone(),
            resolved_paths,
            file_count,
            total_bytes,
            selected_by_default: entry.tier == CleanerTier::Default,
            requires_elevation: entry_requires_elevation(entry),
            accessible,
            warnings,
        });
    }

    CleanerAnalysisReport {
        scan_id: Uuid::new_v4().to_string(),
        analyzed_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        simulated,
        items,
        total_reclaimable_bytes: default_reclaimable_bytes
            .saturating_add(advanced_reclaimable_bytes),
        default_reclaimable_bytes,
        advanced_reclaimable_bytes,
        total_file_count,
    }
}

/// Cleans selected junk targets from `Catalogs::global()`.
/// Respects `request.dry_run`, creates a restore point when requested, and safely handles
/// special actions (`WindowsUpdate`, `RecycleBin`, `Dism`) on Windows or simulates on non-Windows.
pub fn clean_junk(request: &CleanerCleanRequest, runner: &dyn CommandRunner) -> CleanerCleanResult {
    let catalogs = Catalogs::global();
    clean_junk_with_overrides(request, &catalogs.cleaner_targets, &HashMap::new(), runner)
}

/// Executes junk cleanup against a specified target list and optional resolved path overrides.
pub fn clean_junk_with_overrides(
    request: &CleanerCleanRequest,
    targets_list: &[CleanerTargetEntry],
    resolved_overrides: &HashMap<String, Vec<PathBuf>>,
    runner: &dyn CommandRunner,
) -> CleanerCleanResult {
    let started = Instant::now();
    let simulated = !runner.is_windows();

    let restore_point_result = if request.create_restore_point {
        Some(restore_point::create_restore_point(
            "CleanShield Pre-Cleanup Checkpoint",
            runner,
            request.dry_run,
        ))
    } else {
        None
    };

    let mut target_map: HashMap<&str, &CleanerTargetEntry> = HashMap::new();
    for entry in targets_list {
        target_map.insert(entry.id.as_str(), entry);
    }

    let mut cleaned_target_ids = Vec::new();
    let mut deleted_files_count = 0u64;
    let mut reclaimed_bytes = 0u64;
    let mut skipped_files: Vec<SkippedFileInfo> = Vec::new();
    let mut errors = Vec::new();
    let mut seen_ids = HashSet::new();

    for target_id in &request.target_ids {
        if !seen_ids.insert(target_id.clone()) {
            continue;
        }
        let Some(entry) = target_map.get(target_id.as_str()).copied() else {
            errors.push(format!("Unknown cleaner target `{target_id}`"));
            continue;
        };

        let paths: Vec<PathBuf> = match resolved_overrides.get(&entry.id) {
            Some(overridden) => overridden.clone(),
            None if runner.is_windows() => targets::resolve_target_paths(&entry.paths),
            None => Vec::new(),
        };

        match entry.special_action {
            CleanerSpecialAction::None => {
                for p in paths {
                    let (cnt, bytes, mut skipped) =
                        targets::clean_directory_contents(&p, &entry.id, request.dry_run);
                    deleted_files_count = deleted_files_count.saturating_add(cnt);
                    reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
                    skipped_files.append(&mut skipped);
                }
                cleaned_target_ids.push(entry.id.clone());
            }
            CleanerSpecialAction::WindowsUpdate => {
                let mut stop_ok_or_ignored = true;
                if runner.is_windows() && !request.dry_run {
                    match runner.run_program("sc", &["stop", "wuauserv"], &[]) {
                        Ok(out) if out.exit_code == 0 || out.exit_code == 1062 => {}
                        Ok(out) => {
                            let detail = out.stderr.trim();
                            if !detail.is_empty() {
                                errors.push(format!("sc stop wuauserv warning: {detail}"));
                            }
                            stop_ok_or_ignored = true;
                        }
                        Err(err) => {
                            errors.push(format!("Failed to stop wuauserv: {err}"));
                            stop_ok_or_ignored = false;
                        }
                    }
                }

                if stop_ok_or_ignored {
                    for p in paths {
                        let (cnt, bytes, mut skipped) =
                            targets::clean_directory_contents(&p, &entry.id, request.dry_run);
                        deleted_files_count = deleted_files_count.saturating_add(cnt);
                        reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
                        skipped_files.append(&mut skipped);
                    }
                }

                // Always restart wuauserv when we attempted a Windows real clean,
                // even if cleanup encountered locked files.
                if runner.is_windows() && !request.dry_run {
                    match runner.run_program("sc", &["start", "wuauserv"], &[]) {
                        Ok(out) if out.exit_code == 0 || out.exit_code == 1056 => {}
                        Ok(out) => {
                            let detail = if out.stderr.trim().is_empty() {
                                format!("exit code {}", out.exit_code)
                            } else {
                                out.stderr.trim().to_string()
                            };
                            errors.push(format!("Failed to restart wuauserv: {detail}"));
                        }
                        Err(err) => {
                            errors.push(format!("Failed to restart wuauserv: {err}"));
                        }
                    }
                }

                cleaned_target_ids.push(entry.id.clone());
            }
            CleanerSpecialAction::RecycleBin => {
                if runner.is_windows() && !request.dry_run {
                    match runner.run_program(
                        "powershell.exe",
                        &["-NoProfile", "-NonInteractive", "-Command", RECYCLE_BIN_CLEAR_PS],
                        &[],
                    ) {
                        Ok(out) if out.exit_code == 0 => {
                            cleaned_target_ids.push(entry.id.clone());
                        }
                        Ok(out) => {
                            let detail = if out.stderr.trim().is_empty() {
                                format!("exit code {}", out.exit_code)
                            } else {
                                out.stderr.trim().to_string()
                            };
                            errors.push(format!("Recycle Bin cleanup failed: {detail}"));
                        }
                        Err(err) => {
                            errors.push(format!("Recycle Bin cleanup failed: {err}"));
                        }
                    }
                } else {
                    cleaned_target_ids.push(entry.id.clone());
                }
            }
            CleanerSpecialAction::Dism => {
                // Only executes because `entry.id` is explicitly in `request.target_ids`.
                for p in paths {
                    let (cnt, bytes, mut skipped) =
                        targets::clean_directory_contents(&p, &entry.id, request.dry_run);
                    deleted_files_count = deleted_files_count.saturating_add(cnt);
                    reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
                    skipped_files.append(&mut skipped);
                }

                if runner.is_windows() && !request.dry_run {
                    match runner.run_program(
                        "dism.exe",
                        &["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                        &[],
                    ) {
                        Ok(out) if out.exit_code == 0 => {
                            cleaned_target_ids.push(entry.id.clone());
                        }
                        Ok(out) => {
                            let detail = if out.stderr.trim().is_empty() {
                                format!("exit code {}", out.exit_code)
                            } else {
                                out.stderr.trim().to_string()
                            };
                            errors.push(format!("DISM cleanup failed: {detail}"));
                        }
                        Err(err) => {
                            errors.push(format!("DISM cleanup failed: {err}"));
                        }
                    }
                } else {
                    cleaned_target_ids.push(entry.id.clone());
                }
            }
        }
    }

    CleanerCleanResult {
        clean_id: Uuid::new_v4().to_string(),
        completed_at: Utc::now().to_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        dry_run: request.dry_run,
        simulated,
        cleaned_target_ids,
        deleted_files_count,
        reclaimed_bytes,
        skipped_files,
        errors,
        snapshot_id: None,
        restore_point_result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::CleanerTier;
    use crate::platform::{CommandOutput, MockCommandRunner, RecordedCommand};
    use std::fs;
    use std::sync::Mutex;

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
            fs::create_dir_all(&path).expect("create temp dir");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                // Restore directory permissions in case a test made a subdir read-only
                if let Ok(entries) = fs::read_dir(&self.path) {
                    for e in entries.flatten() {
                        let p = e.path();
                        if p.is_dir() {
                            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o755));
                        }
                    }
                }
            }
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn make_entry(
        id: &str,
        tier: CleanerTier,
        special_action: CleanerSpecialAction,
        paths: Vec<&str>,
    ) -> CleanerTargetEntry {
        CleanerTargetEntry {
            id: id.to_string(),
            name_pt: id.to_string(),
            name_en: id.to_string(),
            description_pt: id.to_string(),
            description_en: id.to_string(),
            tier,
            category: "Test".to_string(),
            paths: paths.into_iter().map(ToString::to_string).collect(),
            special_action,
            preserves_note_pt: "Preserves".to_string(),
            preserves_note_en: "Preserves".to_string(),
        }
    }

    #[test]
    fn analyze_directory_and_custom_targets_count_bytes_accurately() {
        let dir = TempDirGuard::new("cs_analyze");
        let temp_root = dir.path.join("temp");
        let sub = temp_root.join("nested");
        let adv_root = dir.path.join("npm_cache");
        fs::create_dir_all(&sub).unwrap();
        fs::create_dir_all(&adv_root).unwrap();

        fs::write(temp_root.join("a.tmp"), vec![b'x'; 120]).unwrap();
        fs::write(sub.join("b.tmp"), vec![b'y'; 380]).unwrap();
        fs::write(adv_root.join("pkg.tgz"), vec![b'z'; 1024]).unwrap();

        let (cnt, bytes, warns) = targets::analyze_directory(&temp_root);
        assert_eq!(cnt, 2);
        assert_eq!(bytes, 500);
        assert!(warns.is_empty());

        let entries = vec![
            make_entry("user_temp", CleanerTier::Default, CleanerSpecialAction::None, vec![]),
            make_entry("npm_cache", CleanerTier::Advanced, CleanerSpecialAction::None, vec![]),
        ];
        let mut overrides = HashMap::new();
        overrides.insert("user_temp".to_string(), vec![temp_root]);
        overrides.insert("npm_cache".to_string(), vec![adv_root]);

        let report = analyze_custom_targets(&entries, &overrides, true);
        assert!(report.simulated);
        assert_eq!(report.total_file_count, 3);
        assert_eq!(report.default_reclaimable_bytes, 500);
        assert_eq!(report.advanced_reclaimable_bytes, 1024);
        assert_eq!(report.total_reclaimable_bytes, 1524);
        assert!(report.items[0].selected_by_default);
        assert!(!report.items[1].selected_by_default);
    }

    #[test]
    fn wildcard_browser_profile_expansion_targets_only_caches_and_preserves_sensitive_files() {
        let dir = TempDirGuard::new("cs_browser_glob");
        let local_app = dir.path.join("AppData").join("Local");

        // Chrome multi-profile layout
        let chrome_p1 = local_app.join("Google/Chrome/User Data/Profile 1");
        let chrome_p1_cache = chrome_p1.join("Cache/Cache_Data");
        let chrome_def_cache = local_app.join("Google/Chrome/User Data/Default/Cache/Cache_Data");
        fs::create_dir_all(&chrome_p1_cache).unwrap();
        fs::create_dir_all(&chrome_def_cache).unwrap();

        // Sensitive sibling files in Profile 1 (must NEVER be touched!)
        let cookies_file = chrome_p1.join("Cookies");
        let login_data_file = chrome_p1.join("Login Data");
        let history_file = chrome_p1.join("History");
        fs::write(&cookies_file, b"session-cookie-secret").unwrap();
        fs::write(&login_data_file, b"saved-password-db").unwrap();
        fs::write(&history_file, b"browsing-history").unwrap();

        // Cache files in both profiles
        fs::write(chrome_p1_cache.join("f_0001"), vec![1u8; 256]).unwrap();
        fs::write(chrome_def_cache.join("f_0002"), vec![2u8; 512]).unwrap();

        // Firefox multi-profile layout
        let ff_profile = local_app.join("Mozilla/Firefox/Profiles/abc123.default-release");
        let ff_entries = ff_profile.join("cache2/entries");
        let places_file = ff_profile.join("places.sqlite");
        fs::create_dir_all(&ff_entries).unwrap();
        fs::write(&places_file, b"firefox-history-bookmarks").unwrap();
        fs::write(ff_entries.join("entry_1"), vec![3u8; 300]).unwrap();

        let mut env_map = HashMap::new();
        env_map.insert(
            "LOCALAPPDATA".to_string(),
            local_app.to_string_lossy().into_owned(),
        );

        let patterns = vec![
            "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\*\\Cache\\Cache_Data".to_string(),
            "%LOCALAPPDATA%\\Mozilla\\Firefox\\Profiles\\*\\cache2\\entries".to_string(),
            // Dangerous patterns that MUST be blocked by safety guards:
            "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\*\\Cookies".to_string(),
            "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\*\\Login Data".to_string(),
            "%LOCALAPPDATA%\\Mozilla\\Firefox\\Profiles\\*\\places.sqlite".to_string(),
            "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\*".to_string(),
            "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
        ];

        let resolved = targets::resolve_target_paths_with_env(&patterns, &env_map);
        assert_eq!(resolved.len(), 3);
        assert!(resolved.contains(&chrome_p1_cache));
        assert!(resolved.contains(&chrome_def_cache));
        assert!(resolved.contains(&ff_entries));

        // Clean those resolved cache dirs
        let entries = vec![
            make_entry("chrome_cache", CleanerTier::Default, CleanerSpecialAction::None, vec![]),
            make_entry("firefox_cache", CleanerTier::Default, CleanerSpecialAction::None, vec![]),
        ];
        let mut overrides = HashMap::new();
        overrides.insert("chrome_cache".to_string(), vec![chrome_p1_cache.clone(), chrome_def_cache.clone()]);
        overrides.insert("firefox_cache".to_string(), vec![ff_entries.clone()]);

        let req = CleanerCleanRequest {
            target_ids: vec!["chrome_cache".to_string(), "firefox_cache".to_string()],
            dry_run: false,
            create_restore_point: false,
        };
        let mock = MockCommandRunner::new(false);
        let result = clean_junk_with_overrides(&req, &entries, &overrides, &mock);

        assert_eq!(result.deleted_files_count, 3);
        assert_eq!(result.reclaimed_bytes, 256 + 512 + 300);
        // Cache folders themselves still exist, empty of cache files
        assert!(chrome_p1_cache.is_dir());
        assert!(chrome_def_cache.is_dir());
        assert!(ff_entries.is_dir());
        assert!(!chrome_p1_cache.join("f_0001").exists());
        assert!(!ff_entries.join("entry_1").exists());
        // Sibling sensitive files are 100% intact
        assert_eq!(fs::read(&cookies_file).unwrap(), b"session-cookie-secret");
        assert_eq!(fs::read(&login_data_file).unwrap(), b"saved-password-db");
        assert_eq!(fs::read(&history_file).unwrap(), b"browsing-history");
        assert_eq!(fs::read(&places_file).unwrap(), b"firefox-history-bookmarks");
    }

    #[test]
    fn dry_run_deletes_zero_files_while_reporting_exact_bytes() {
        let dir = TempDirGuard::new("cs_dryrun");
        let cache = dir.path.join("Cache");
        fs::create_dir_all(&cache).unwrap();
        let file1 = cache.join("blob1.bin");
        let file2 = cache.join("blob2.bin");
        fs::write(&file1, vec![7u8; 400]).unwrap();
        fs::write(&file2, vec![8u8; 600]).unwrap();

        let entries = vec![make_entry(
            "user_temp",
            CleanerTier::Default,
            CleanerSpecialAction::None,
            vec![],
        )];
        let mut overrides = HashMap::new();
        overrides.insert("user_temp".to_string(), vec![cache.clone()]);

        let req = CleanerCleanRequest {
            target_ids: vec!["user_temp".to_string()],
            dry_run: true,
            create_restore_point: true,
        };
        let mock = MockCommandRunner::new(true);
        let res = clean_junk_with_overrides(&req, &entries, &overrides, &mock);

        assert!(res.dry_run);
        assert_eq!(res.deleted_files_count, 2);
        assert_eq!(res.reclaimed_bytes, 1000);
        assert!(res.restore_point_result.unwrap().simulated);
        assert!(mock.recorded_calls().is_empty());
        assert!(file1.exists());
        assert!(file2.exists());
    }

    #[test]
    fn windows_update_executes_stop_clean_start_in_exact_order_even_with_locked_files() {
        struct OrderCheckingRunner {
            watched_file: PathBuf,
            events: Mutex<Vec<String>>,
            calls: Mutex<Vec<RecordedCommand>>,
        }

        impl CommandRunner for OrderCheckingRunner {
            fn run_program(
                &self,
                program: &str,
                args: &[&str],
                env_vars: &[(&str, &str)],
            ) -> Result<CommandOutput, String> {
                let cmd_str = format!("{program} {}", args.join(" "));
                let file_exists_now = self.watched_file.exists();
                self.events.lock().unwrap().push(format!(
                    "{cmd_str} [watched_exists={file_exists_now}]"
                ));
                self.calls.lock().unwrap().push(RecordedCommand {
                    program: program.to_string(),
                    args: args.iter().map(|s| (*s).to_string()).collect(),
                    env_vars: env_vars
                        .iter()
                        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                        .collect(),
                });
                Ok(CommandOutput::ok(""))
            }

            fn is_windows(&self) -> bool {
                true
            }
        }

        let dir = TempDirGuard::new("cs_wu");
        let wu_download = dir.path.join("SoftwareDistribution").join("Download");
        let locked_subdir = wu_download.join("locked_sub");
        fs::create_dir_all(&locked_subdir).unwrap();

        let cleanable_file = wu_download.join("kb5001.cab");
        fs::write(&cleanable_file, vec![9u8; 777]).unwrap();

        // Simulate a locked file inside locked_subdir if running non-root on Unix
        let locked_file = locked_subdir.join("in_use.tmp");
        fs::write(&locked_file, vec![5u8; 100]).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&locked_subdir, fs::Permissions::from_mode(0o555));
        }

        let entries = vec![make_entry(
            "windows_update_cache",
            CleanerTier::Default,
            CleanerSpecialAction::WindowsUpdate,
            vec![],
        )];
        let mut overrides = HashMap::new();
        overrides.insert("windows_update_cache".to_string(), vec![wu_download.clone()]);

        let runner = OrderCheckingRunner {
            watched_file: cleanable_file.clone(),
            events: Mutex::new(Vec::new()),
            calls: Mutex::new(Vec::new()),
        };

        let req = CleanerCleanRequest {
            target_ids: vec!["windows_update_cache".to_string()],
            dry_run: false,
            create_restore_point: false,
        };
        let res = clean_junk_with_overrides(&req, &entries, &overrides, &runner);

        // Verify call order: `sc stop wuauserv` while file exists -> clean -> `sc start wuauserv` after file deleted
        let events = runner.events.lock().unwrap().clone();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0], "sc stop wuauserv [watched_exists=true]");
        assert_eq!(events[1], "sc start wuauserv [watched_exists=false]");
        assert!(!cleanable_file.exists());
        assert!(wu_download.is_dir());
        assert!(res.deleted_files_count >= 1);
        assert!(res.reclaimed_bytes >= 777);
    }

    #[test]
    fn dism_and_recycle_bin_only_run_when_explicitly_selected_on_windows() {
        let dir = TempDirGuard::new("cs_special");
        let dism_temp = dir.path.join("WinSxS_Temp");
        fs::create_dir_all(&dism_temp).unwrap();

        let entries = vec![
            make_entry(
                "user_temp",
                CleanerTier::Default,
                CleanerSpecialAction::None,
                vec![],
            ),
            make_entry(
                "recycle_bin",
                CleanerTier::Default,
                CleanerSpecialAction::RecycleBin,
                vec![],
            ),
            make_entry(
                "dism_winsxs",
                CleanerTier::Advanced,
                CleanerSpecialAction::Dism,
                vec![],
            ),
        ];
        let mut overrides = HashMap::new();
        overrides.insert("dism_winsxs".to_string(), vec![dism_temp]);

        // Only user_temp selected -> neither RecycleBin nor DISM runs
        let mock = MockCommandRunner::new(true);
        let req_only_temp = CleanerCleanRequest {
            target_ids: vec!["user_temp".to_string()],
            dry_run: false,
            create_restore_point: false,
        };
        clean_junk_with_overrides(&req_only_temp, &entries, &overrides, &mock);
        assert!(mock.recorded_calls().is_empty());

        // When dism_winsxs and recycle_bin are selected on Windows (!dry_run), both run
        let req_special = CleanerCleanRequest {
            target_ids: vec!["recycle_bin".to_string(), "dism_winsxs".to_string()],
            dry_run: false,
            create_restore_point: false,
        };
        clean_junk_with_overrides(&req_special, &entries, &overrides, &mock);
        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].program, "powershell.exe");
        assert!(calls[0].args.join(" ").contains("Clear-RecycleBin"));
        assert_eq!(calls[1].program, "dism.exe");
        assert_eq!(
            calls[1].args,
            vec!["/Online", "/Cleanup-Image", "/StartComponentCleanup"]
        );
    }

    #[test]
    fn analyze_junk_on_non_windows_returns_all_catalog_targets_simulated() {
        let mock = MockCommandRunner::new(false);
        let report = analyze_junk(&mock);
        assert!(report.simulated);
        assert!(report.items.len() >= 20);
        let default_count = report.items.iter().filter(|i| i.selected_by_default).count();
        let adv_count = report.items.iter().filter(|i| !i.selected_by_default).count();
        assert!(default_count >= 10);
        assert!(adv_count >= 5);
        assert!(mock.recorded_calls().is_empty());
    }

    #[test]
    fn env_var_expansion_supports_all_windows_vars_and_file_globs() {
        let dir = TempDirGuard::new("cs_envvars");
        let temp_d = dir.path.join("Temp");
        let local_d = dir.path.join("AppData/Local");
        let explorer_d = local_d.join("Microsoft/Windows/Explorer");
        let roaming_d = dir.path.join("AppData/Roaming");
        let windir_d = dir.path.join("Windows");
        let win_temp = windir_d.join("Temp");
        let progdata_d = dir.path.join("ProgramData");
        let wer_d = progdata_d.join("Microsoft/Windows/WER/ReportQueue");
        let user_d = dir.path.join("UserHome");
        let user_cache = user_d.join("cache_dir");

        for d in [&temp_d, &explorer_d, &roaming_d, &win_temp, &wer_d, &user_cache] {
            fs::create_dir_all(d).unwrap();
        }
        let thumb1 = explorer_d.join("thumbcache_256.db");
        let thumb2 = explorer_d.join("thumbcache_1024.db");
        let other = explorer_d.join("desktop.ini");
        fs::write(&thumb1, b"thumb1").unwrap();
        fs::write(&thumb2, b"thumb2").unwrap();
        fs::write(&other, b"keep").unwrap();

        let mut env_map = HashMap::new();
        env_map.insert("TEMP".into(), temp_d.to_string_lossy().into_owned());
        env_map.insert("LOCALAPPDATA".into(), local_d.to_string_lossy().into_owned());
        env_map.insert("APPDATA".into(), roaming_d.to_string_lossy().into_owned());
        env_map.insert("WINDIR".into(), windir_d.to_string_lossy().into_owned());
        env_map.insert("PROGRAMDATA".into(), progdata_d.to_string_lossy().into_owned());
        env_map.insert("USERPROFILE".into(), user_d.to_string_lossy().into_owned());

        let patterns = vec![
            "%TEMP%".to_string(),
            "%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer\\thumbcache_*.db".to_string(),
            "%APPDATA%".to_string(),
            "%WINDIR%\\Temp".to_string(),
            "%PROGRAMDATA%\\Microsoft\\Windows\\WER\\ReportQueue".to_string(),
            "%USERPROFILE%\\cache_dir".to_string(),
            "%UNSET_VAR%\\something".to_string(),
        ];

        let resolved = targets::resolve_target_paths_with_env(&patterns, &env_map);
        assert!(resolved.contains(&temp_d));
        assert!(resolved.contains(&thumb1));
        assert!(resolved.contains(&thumb2));
        assert!(!resolved.contains(&other));
        assert!(resolved.contains(&roaming_d));
        assert!(resolved.contains(&win_temp));
        assert!(resolved.contains(&wer_d));
        assert!(resolved.contains(&user_cache));
        assert_eq!(resolved.len(), 7);
    }
}
