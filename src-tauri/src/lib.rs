use chrono::Utc;
use cleanshield_core::cleaner;
use cleanshield_core::debloat;
use cleanshield_core::malware;
use cleanshield_core::models::{
    AppSettings, AuditLevel, AuditLogEntry, CleanerAnalysisReport, CleanerCleanRequest,
    CleanerCleanResult, DebloatActionResult, DebloatApplyRequest, DebloatInventory,
    DebloatProfile, ExportReportRequest, ExportReportResult, MalwareScanReport,
    MalwareScanRequest, PersistenceItem, QuarantineActionResult, QuarantineItem,
    QuickScanApplyRequest, QuickScanApplyResult, QuickScanPreview, RestorePointResult,
    RiskLevel, RollbackResult, RollbackSnapshot, StartupItem, SystemMetrics, ThreatFinding,
    UwpAction, UwpActionSelection, VirusTotalResult,
};
use cleanshield_core::platform::{is_simulation_environment, CommandRunner, SystemCommandRunner};
use cleanshield_core::safety;
use cleanshield_core::system;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;
use tauri::State;

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_id(prefix: &str) -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{}-{seq}", Utc::now().format("%Y%m%d%H%M%S%3f"))
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub settings: Mutex<AppSettings>,
    pub latest_persistence_items: Mutex<Vec<PersistenceItem>>,
    pub latest_findings: Mutex<Vec<ThreatFinding>>,
    pub latest_startup_items: Mutex<Vec<StartupItem>>,
}

impl AppState {
    pub fn new(data_dir: PathBuf) -> Self {
        let initial_settings = load_or_init_settings(&data_dir);
        Self {
            data_dir,
            settings: Mutex::new(initial_settings),
            latest_persistence_items: Mutex::new(Vec::new()),
            latest_findings: Mutex::new(Vec::new()),
            latest_startup_items: Mutex::new(Vec::new()),
        }
    }
}

fn settings_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("settings.json")
}

fn load_or_init_settings(data_dir: &Path) -> AppSettings {
    let path = settings_file_path(data_dir);
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<AppSettings>(&raw) {
            return parsed;
        }
    }
    let defaults = AppSettings::default();
    let _ = persist_settings(data_dir, &defaults);
    defaults
}

fn persist_settings(data_dir: &Path, settings: &AppSettings) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| {
        format!(
            "Failed to create application data directory `{}`: {e}",
            data_dir.display()
        )
    })?;
    let path = settings_file_path(data_dir);
    let json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("Failed to serialize settings: {e}"))?;
    fs::write(&path, json)
        .map_err(|e| format!("Failed to write `{}`: {e}", path.display()))?;
    Ok(())
}

fn resolve_quarantine_dir(settings: &AppSettings) -> PathBuf {
    settings
        .quarantine_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(malware::quarantine::default_quarantine_dir)
}

fn log_audit(
    data_dir: &Path,
    level: AuditLevel,
    module: &str,
    action: &str,
    details: impl Into<String>,
    dry_run: bool,
    simulated: bool,
) {
    let entry = safety::logger::make_audit_entry(level, module, action, details, dry_run, simulated);
    let _ = safety::logger::append_audit_log(data_dir, &entry);
}

fn current_settings_snapshot(state: &AppState) -> AppSettings {
    state
        .settings
        .lock()
        .expect("settings mutex poisoned")
        .clone()
}

fn get_settings_impl(state: &AppState) -> Result<AppSettings, String> {
    let path = settings_file_path(&state.data_dir);
    if path.exists() {
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<AppSettings>(&raw) {
                let mut guard = state.settings.lock().expect("settings mutex poisoned");
                *guard = parsed.clone();
                return Ok(parsed);
            }
        }
    }
    let current = current_settings_snapshot(state);
    persist_settings(&state.data_dir, &current)?;
    Ok(current)
}

fn save_settings_impl(state: &AppState, settings: AppSettings) -> Result<AppSettings, String> {
    persist_settings(&state.data_dir, &settings)?;
    {
        let mut guard = state.settings.lock().expect("settings mutex poisoned");
        *guard = settings.clone();
    }
    log_audit(
        &state.data_dir,
        AuditLevel::Info,
        "settings",
        "save_settings",
        format!(
            "Saved settings (lang={}, theme={}, dryRun={}, autoRestorePoint={})",
            settings.language, settings.theme, settings.dry_run, settings.auto_restore_point
        ),
        settings.dry_run,
        is_simulation_environment(),
    );
    Ok(settings)
}

fn run_malware_scan_core(
    data_dir: &Path,
    settings: &AppSettings,
    request: MalwareScanRequest,
    runner: &dyn CommandRunner,
) -> MalwareScanReport {
    let mut effective_req = request;
    let effective_dry_run = settings.dry_run || effective_req.dry_run.unwrap_or(false);
    effective_req.dry_run = Some(effective_dry_run);

    let report = malware::run_malware_scan(&effective_req, runner);

    log_audit(
        data_dir,
        if report.findings.is_empty() {
            AuditLevel::Success
        } else {
            AuditLevel::Warning
        },
        "malware",
        "run_malware_scan",
        format!(
            "Scanned {} file(s) across {} path(s); {} finding(s) ({} critical, {} high)",
            report.scanned_files,
            report.scanned_paths.len(),
            report.findings.len(),
            report.critical_count,
            report.high_count
        ),
        effective_dry_run,
        report.simulated,
    );

    report
}

fn cache_scan_outputs(
    state: &AppState,
    persistence_items: Vec<PersistenceItem>,
    findings: Vec<ThreatFinding>,
) {
    {
        let mut guard = state
            .latest_persistence_items
            .lock()
            .expect("persistence cache mutex poisoned");
        *guard = persistence_items;
    }
    {
        let mut guard = state
            .latest_findings
            .lock()
            .expect("findings cache mutex poisoned");
        *guard = findings;
    }
}

fn quarantine_finding_with_cache(
    q_dir: &Path,
    finding: &ThreatFinding,
    persistence_cache: &[PersistenceItem],
    runner: &dyn CommandRunner,
    dry_run: bool,
) -> QuarantineActionResult {
    if let Some(ref pid) = finding.persistence_item_id {
        let matched = persistence_cache.iter().find(|p| &p.id == pid);
        malware::quarantine::quarantine_persistence_entry(q_dir, finding, matched, runner, dry_run)
    } else {
        malware::quarantine::quarantine_file(q_dir, finding, dry_run)
    }
}

fn quarantine_item_core(
    data_dir: &Path,
    settings: &AppSettings,
    finding: &ThreatFinding,
    persistence_cache: &[PersistenceItem],
    runner: &dyn CommandRunner,
) -> QuarantineActionResult {
    let q_dir = resolve_quarantine_dir(settings);
    let result =
        quarantine_finding_with_cache(&q_dir, finding, persistence_cache, runner, settings.dry_run);

    log_audit(
        data_dir,
        if result.success {
            AuditLevel::Success
        } else {
            AuditLevel::Error
        },
        "quarantine",
        "quarantine_item",
        &result.message,
        settings.dry_run,
        result.simulated,
    );

    result
}

fn list_quarantine_impl(state: &AppState) -> Vec<QuarantineItem> {
    let settings = current_settings_snapshot(state);
    let q_dir = resolve_quarantine_dir(&settings);
    malware::quarantine::list_quarantine_items(&q_dir)
}

fn restore_quarantine_item_core(
    data_dir: &Path,
    settings: &AppSettings,
    item_id: &str,
    runner: &dyn CommandRunner,
) -> QuarantineActionResult {
    let q_dir = resolve_quarantine_dir(settings);
    let result =
        malware::quarantine::restore_quarantine_item(&q_dir, item_id, runner, settings.dry_run);

    log_audit(
        data_dir,
        if result.success {
            AuditLevel::Info
        } else {
            AuditLevel::Error
        },
        "quarantine",
        "restore_quarantine_item",
        &result.message,
        settings.dry_run,
        result.simulated,
    );

    result
}

fn delete_quarantine_item_core(
    data_dir: &Path,
    settings: &AppSettings,
    item_id: &str,
) -> QuarantineActionResult {
    let q_dir = resolve_quarantine_dir(settings);
    let result = malware::quarantine::delete_quarantine_item_permanently(
        &q_dir,
        item_id,
        settings.dry_run,
    );

    log_audit(
        data_dir,
        if result.success {
            AuditLevel::Warning
        } else {
            AuditLevel::Error
        },
        "quarantine",
        "delete_quarantine_item",
        &result.message,
        settings.dry_run,
        result.simulated,
    );

    result
}

fn clean_junk_core(
    data_dir: &Path,
    settings: &AppSettings,
    request: CleanerCleanRequest,
    runner: &dyn CommandRunner,
) -> CleanerCleanResult {
    let mut effective_req = request;
    effective_req.dry_run = effective_req.dry_run || settings.dry_run;

    let result = cleaner::clean_junk(&effective_req, runner);

    log_audit(
        data_dir,
        if result.errors.is_empty() {
            AuditLevel::Success
        } else {
            AuditLevel::Warning
        },
        "cleaner",
        "clean_junk",
        format!(
            "Cleaned {} target(s): {} file(s), {} bytes reclaimed ({} skipped)",
            result.cleaned_target_ids.len(),
            result.deleted_files_count,
            result.reclaimed_bytes,
            result.skipped_files.len()
        ),
        result.dry_run,
        result.simulated,
    );

    result
}

fn apply_debloat_core(
    data_dir: &Path,
    settings: &AppSettings,
    request: DebloatApplyRequest,
    runner: &dyn CommandRunner,
) -> DebloatActionResult {
    let mut effective_req = request;
    effective_req.dry_run = effective_req.dry_run || settings.dry_run;

    let restore_point_result = if effective_req.create_restore_point {
        Some(safety::restore_point::create_restore_point(
            "CleanShield Pre-Debloat Checkpoint",
            runner,
            effective_req.dry_run,
        ))
    } else {
        None
    };

    let mut result = debloat::apply_debloat(&effective_req, runner);
    result.restore_point_result = restore_point_result;

    if !effective_req.dry_run && !result.applied_changes.is_empty() {
        let profile_label = match effective_req.profile {
            Some(DebloatProfile::Conservative) => "Conservative",
            Some(DebloatProfile::Recommended) => "Recommended",
            Some(DebloatProfile::Aggressive) => "Aggressive",
            None => "Custom",
        };
        let snapshot = RollbackSnapshot {
            id: next_id("snap"),
            created_at: Utc::now().to_rfc3339(),
            label: format!("Debloat ({profile_label})"),
            operation_type: "debloat".to_string(),
            changes: result.applied_changes.clone(),
            restored: false,
            restored_at: None,
            simulated: result.simulated,
        };
        match safety::snapshot::save_snapshot(data_dir, &snapshot) {
            Ok(()) => result.snapshot_id = Some(snapshot.id),
            Err(err) => result
                .errors
                .push(format!("Failed to save rollback snapshot: {err}")),
        }
    }

    log_audit(
        data_dir,
        if result.errors.is_empty() {
            AuditLevel::Success
        } else {
            AuditLevel::Warning
        },
        "debloat",
        "apply_debloat",
        format!(
            "Applied {} optimization(s), skipped {} protected component(s)",
            result.applied_count,
            result.skipped_protected.len()
        ),
        result.dry_run,
        result.simulated,
    );

    result
}

fn toggle_startup_item_core(
    data_dir: &Path,
    settings: &AppSettings,
    cached_items: Vec<StartupItem>,
    item_id: &str,
    enabled: bool,
    runner: &dyn CommandRunner,
) -> Result<(StartupItem, Vec<StartupItem>), String> {
    let mut items = cached_items;
    if !items.iter().any(|i| i.id == item_id) {
        items = debloat::startup::list_startup_items(runner);
    }

    let (updated, change) =
        debloat::startup::toggle_startup_item(item_id, &items, enabled, runner, settings.dry_run)?;

    if !settings.dry_run {
        for entry in &mut items {
            if entry.id == updated.id {
                *entry = updated.clone();
            }
        }
        let snapshot = RollbackSnapshot {
            id: next_id("snap"),
            created_at: Utc::now().to_rfc3339(),
            label: format!("Startup item: {}", updated.name),
            operation_type: "startup".to_string(),
            changes: vec![change.clone()],
            restored: false,
            restored_at: None,
            simulated: !runner.is_windows(),
        };
        safety::snapshot::save_snapshot(data_dir, &snapshot)?;
    }

    log_audit(
        data_dir,
        AuditLevel::Info,
        "debloat",
        "toggle_startup_item",
        format!(
            "{} startup item `{}` ({} -> {})",
            if enabled { "Enabled" } else { "Disabled" },
            updated.name,
            change.previous_state,
            change.new_state
        ),
        settings.dry_run,
        !runner.is_windows() || settings.dry_run,
    );

    Ok((updated, items))
}

fn create_restore_point_core(
    data_dir: &Path,
    settings: &AppSettings,
    description: &str,
    runner: &dyn CommandRunner,
) -> RestorePointResult {
    let result = safety::restore_point::create_restore_point(description, runner, settings.dry_run);

    log_audit(
        data_dir,
        if result.success {
            AuditLevel::Success
        } else {
            AuditLevel::Error
        },
        "safety",
        "create_restore_point",
        &result.message,
        settings.dry_run,
        result.simulated,
    );

    result
}

fn restore_snapshot_core(
    data_dir: &Path,
    settings: &AppSettings,
    snapshot_id: &str,
    runner: &dyn CommandRunner,
) -> RollbackResult {
    let result =
        safety::snapshot::restore_snapshot(data_dir, snapshot_id, runner, settings.dry_run);

    log_audit(
        data_dir,
        if result.success {
            AuditLevel::Success
        } else {
            AuditLevel::Error
        },
        "safety",
        "restore_snapshot",
        &result.message,
        settings.dry_run,
        result.simulated,
    );

    result
}

fn export_report_core(
    data_dir: &Path,
    settings: &AppSettings,
    request: ExportReportRequest,
) -> ExportReportResult {
    let logs = if request.include_audit_logs {
        safety::logger::read_audit_logs(data_dir, 200)
    } else {
        Vec::new()
    };

    let result = safety::report::export_report(data_dir, &request, &logs);

    log_audit(
        data_dir,
        if result.success {
            AuditLevel::Info
        } else {
            AuditLevel::Error
        },
        "reports",
        "export_report",
        &result.message,
        settings.dry_run,
        is_simulation_environment(),
    );

    result
}

fn run_quick_scan_preview_core(
    data_dir: &Path,
    settings: &AppSettings,
    runner: &dyn CommandRunner,
) -> (
    QuickScanPreview,
    Vec<PersistenceItem>,
    Vec<ThreatFinding>,
    Vec<StartupItem>,
) {
    let timer = Instant::now();
    let system_metrics = system::collect_system_metrics();
    let malware_report = malware::run_malware_scan(
        &MalwareScanRequest {
            dry_run: Some(settings.dry_run),
            ..Default::default()
        },
        runner,
    );
    let cleaner_report = cleaner::analyze_junk(runner);
    let inventory = debloat::get_debloat_inventory(runner);

    let persistence_items = malware_report.persistence_items.clone();
    let findings = malware_report.findings.clone();
    let startup_items = inventory.startup_items.clone();

    let recommended_bloatware: Vec<_> = inventory
        .uwp_apps
        .into_iter()
        .filter(|app| {
            !app.is_protected
                && app.installed
                && app.risk_level != RiskLevel::Protected
                && app
                    .recommended_profile
                    .map(|p| p != DebloatProfile::Aggressive)
                    .unwrap_or(false)
        })
        .collect();

    let recommended_services: Vec<_> = inventory
        .services
        .into_iter()
        .filter(|svc| {
            svc.risk_level != RiskLevel::Protected
                && svc.profile != DebloatProfile::Aggressive
                && svc.startup_type != svc.recommended_startup_type
        })
        .collect();

    let recommended_tasks: Vec<_> = inventory
        .telemetry_tasks
        .into_iter()
        .filter(|task| {
            task.risk_level != RiskLevel::Protected
                && task.profile != DebloatProfile::Aggressive
                && task.enabled
        })
        .collect();

    let estimated_ram_recovery_mb: u32 = recommended_bloatware
        .iter()
        .map(|app| app.estimated_ram_mb)
        .sum();
    let estimated_disk_recovery_bytes = cleaner_report.default_reclaimable_bytes;
    let threat_count = malware_report.findings.len();
    let simulated = !runner.is_windows() || settings.dry_run;

    let preview = QuickScanPreview {
        preview_id: next_id("qscan"),
        scanned_at: Utc::now().to_rfc3339(),
        duration_ms: timer.elapsed().as_millis() as u64,
        simulated,
        system_metrics,
        malware_report,
        cleaner_report,
        recommended_bloatware,
        recommended_services,
        recommended_tasks,
        estimated_ram_recovery_mb,
        estimated_disk_recovery_bytes,
        threat_count,
    };

    log_audit(
        data_dir,
        AuditLevel::Info,
        "quick_scan",
        "run_quick_scan_preview",
        format!(
            "Quick Scan preview: {} threat(s), {} bytes disk reclaimable, {} MB estimated RAM savings",
            preview.threat_count,
            preview.estimated_disk_recovery_bytes,
            preview.estimated_ram_recovery_mb
        ),
        settings.dry_run,
        preview.simulated,
    );

    (preview, persistence_items, findings, startup_items)
}

fn apply_quick_scan_core(
    data_dir: &Path,
    settings: &AppSettings,
    cached_findings: &[ThreatFinding],
    cached_persistence: &[PersistenceItem],
    request: QuickScanApplyRequest,
    runner: &dyn CommandRunner,
) -> QuickScanApplyResult {
    let dry_run = request.dry_run || settings.dry_run;
    let simulated = !runner.is_windows() || dry_run;
    let mut errors: Vec<String> = Vec::new();

    // 1. Optional single restore point at the beginning (never duplicated per sub-step)
    let restore_point_result = if request.create_restore_point {
        let rp = safety::restore_point::create_restore_point(
            "CleanShield Quick Scan Checkpoint",
            runner,
            dry_run,
        );
        if !rp.success {
            errors.push(rp.message.clone());
        }
        Some(rp)
    } else {
        None
    };

    // 2. Quarantine selected findings using cached ThreatFinding + PersistenceItem metadata
    let q_dir = resolve_quarantine_dir(settings);
    let mut quarantine_results = Vec::new();
    for finding_id in &request.quarantine_finding_ids {
        if let Some(finding) = cached_findings.iter().find(|f| &f.id == finding_id) {
            let res = quarantine_finding_with_cache(
                &q_dir,
                finding,
                cached_persistence,
                runner,
                dry_run,
            );
            if !res.success {
                errors.push(res.message.clone());
            }
            quarantine_results.push(res);
        } else {
            errors.push(format!(
                "Finding `{finding_id}` is no longer in scan cache; re-run scan before quarantining."
            ));
        }
    }

    // 3. Clean selected junk targets without creating a duplicate restore point
    let clean_result = if !request.clean_target_ids.is_empty() {
        let res = cleaner::clean_junk(
            &CleanerCleanRequest {
                target_ids: request.clean_target_ids.clone(),
                dry_run,
                create_restore_point: false,
            },
            runner,
        );
        errors.extend(res.errors.clone());
        Some(res)
    } else {
        None
    };

    // 4. Apply recommended debloat & save snapshot when !dry_run
    let has_explicit_debloat = !request.uwp_package_names.is_empty()
        || !request.disable_service_names.is_empty()
        || !request.disable_task_paths.is_empty();

    let mut snapshot_id: Option<String> = None;
    let debloat_result = if has_explicit_debloat || request.debloat_profile.is_some() {
        let debloat_req = DebloatApplyRequest {
            // Respect explicit selections when provided; only expand profile when lists are empty.
            profile: if has_explicit_debloat {
                None
            } else {
                request.debloat_profile
            },
            uwp_actions: request
                .uwp_package_names
                .iter()
                .map(|pkg| UwpActionSelection {
                    package_name: pkg.clone(),
                    action: UwpAction::Uninstall,
                })
                .collect(),
            disable_service_names: request.disable_service_names.clone(),
            disable_task_paths: request.disable_task_paths.clone(),
            disable_startup_ids: Vec::new(),
            create_restore_point: false,
            dry_run,
        };
        let mut res = debloat::apply_debloat(&debloat_req, runner);
        errors.extend(res.errors.clone());

        if !dry_run && !res.applied_changes.is_empty() {
            let snapshot = RollbackSnapshot {
                id: next_id("snap"),
                created_at: Utc::now().to_rfc3339(),
                label: "Quick Scan Optimization".to_string(),
                operation_type: "quick_scan".to_string(),
                changes: res.applied_changes.clone(),
                restored: false,
                restored_at: None,
                simulated: res.simulated,
            };
            match safety::snapshot::save_snapshot(data_dir, &snapshot) {
                Ok(()) => {
                    res.snapshot_id = Some(snapshot.id.clone());
                    snapshot_id = Some(snapshot.id);
                }
                Err(err) => {
                    errors.push(format!("Failed to save Quick Scan snapshot: {err}"));
                }
            }
        }
        Some(res)
    } else {
        None
    };

    log_audit(
        data_dir,
        if errors.is_empty() {
            AuditLevel::Success
        } else {
            AuditLevel::Warning
        },
        "quick_scan",
        "apply_quick_scan",
        format!(
            "Applied Quick Scan ({} quarantined, {} cleaner targets, {} debloat changes)",
            quarantine_results.iter().filter(|r| r.success).count(),
            clean_result
                .as_ref()
                .map(|c| c.cleaned_target_ids.len())
                .unwrap_or(0),
            debloat_result.as_ref().map(|d| d.applied_count).unwrap_or(0)
        ),
        dry_run,
        simulated,
    );

    QuickScanApplyResult {
        apply_id: next_id("qapply"),
        completed_at: Utc::now().to_rfc3339(),
        dry_run,
        simulated,
        restore_point_result,
        quarantine_results,
        clean_result,
        debloat_result,
        snapshot_id,
        errors,
    }
}

// ============================================================================
// Tauri v2 Commands (21 handlers matching src/services/tauriApi.ts 1:1)
// ============================================================================

#[tauri::command]
async fn get_system_metrics() -> Result<SystemMetrics, String> {
    tokio::task::spawn_blocking(system::collect_system_metrics)
        .await
        .map_err(|e| format!("Failed to collect system metrics: {e}"))
}

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    get_settings_impl(&state)
}

#[tauri::command]
fn save_settings(state: State<'_, AppState>, settings: AppSettings) -> Result<AppSettings, String> {
    save_settings_impl(&state, settings)
}

#[tauri::command]
async fn run_malware_scan(
    state: State<'_, AppState>,
    request: MalwareScanRequest,
) -> Result<MalwareScanReport, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();

    let report = tokio::task::spawn_blocking(move || {
        let runner = SystemCommandRunner::new();
        run_malware_scan_core(&data_dir, &settings, request, &runner)
    })
    .await
    .map_err(|e| format!("Malware scan task failed: {e}"))?;

    cache_scan_outputs(
        &state,
        report.persistence_items.clone(),
        report.findings.clone(),
    );

    Ok(report)
}

#[tauri::command]
async fn lookup_virustotal(
    state: State<'_, AppState>,
    sha256: String,
) -> Result<VirusTotalResult, String> {
    let api_key = current_settings_snapshot(&state).virus_total_api_key;
    Ok(malware::virustotal::lookup_virustotal_hash(&sha256, api_key.as_deref()).await)
}

#[tauri::command]
async fn quarantine_item(
    state: State<'_, AppState>,
    finding: ThreatFinding,
) -> Result<QuarantineActionResult, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();
    let persistence_cache = state
        .latest_persistence_items
        .lock()
        .expect("persistence cache mutex poisoned")
        .clone();

    tokio::task::spawn_blocking(move || {
        let runner = SystemCommandRunner::new();
        quarantine_item_core(&data_dir, &settings, &finding, &persistence_cache, &runner)
    })
    .await
    .map_err(|e| format!("Quarantine task failed: {e}"))
}

#[tauri::command]
fn list_quarantine(state: State<'_, AppState>) -> Result<Vec<QuarantineItem>, String> {
    Ok(list_quarantine_impl(&state))
}

#[tauri::command]
async fn restore_quarantine_item(
    state: State<'_, AppState>,
    item_id: String,
) -> Result<QuarantineActionResult, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();

    tokio::task::spawn_blocking(move || {
        let runner = SystemCommandRunner::new();
        restore_quarantine_item_core(&data_dir, &settings, &item_id, &runner)
    })
    .await
    .map_err(|e| format!("Restore quarantine task failed: {e}"))
}

#[tauri::command]
async fn delete_quarantine_item(
    state: State<'_, AppState>,
    item_id: String,
) -> Result<QuarantineActionResult, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();

    tokio::task::spawn_blocking(move || delete_quarantine_item_core(&data_dir, &settings, &item_id))
        .await
        .map_err(|e| format!("Delete quarantine task failed: {e}"))
}

#[tauri::command]
async fn analyze_junk() -> Result<CleanerAnalysisReport, String> {
    tokio::task::spawn_blocking(|| {
        let runner = SystemCommandRunner::new();
        cleaner::analyze_junk(&runner)
    })
    .await
    .map_err(|e| format!("Cleaner analysis task failed: {e}"))
}

#[tauri::command]
async fn clean_junk(
    state: State<'_, AppState>,
    request: CleanerCleanRequest,
) -> Result<CleanerCleanResult, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();

    tokio::task::spawn_blocking(move || {
        let runner = SystemCommandRunner::new();
        clean_junk_core(&data_dir, &settings, request, &runner)
    })
    .await
    .map_err(|e| format!("Cleaner execution task failed: {e}"))
}

#[tauri::command]
async fn get_debloat_inventory(state: State<'_, AppState>) -> Result<DebloatInventory, String> {
    let inventory = tokio::task::spawn_blocking(|| {
        let runner = SystemCommandRunner::new();
        debloat::get_debloat_inventory(&runner)
    })
    .await
    .map_err(|e| format!("Debloat inventory task failed: {e}"))?;

    {
        let mut guard = state
            .latest_startup_items
            .lock()
            .expect("startup cache mutex poisoned");
        *guard = inventory.startup_items.clone();
    }

    Ok(inventory)
}

#[tauri::command]
async fn apply_debloat(
    state: State<'_, AppState>,
    request: DebloatApplyRequest,
) -> Result<DebloatActionResult, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();

    tokio::task::spawn_blocking(move || {
        let runner = SystemCommandRunner::new();
        apply_debloat_core(&data_dir, &settings, request, &runner)
    })
    .await
    .map_err(|e| format!("Debloat apply task failed: {e}"))
}

#[tauri::command]
async fn toggle_startup_item(
    state: State<'_, AppState>,
    item_id: String,
    enabled: bool,
) -> Result<StartupItem, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();
    let cached_items = state
        .latest_startup_items
        .lock()
        .expect("startup cache mutex poisoned")
        .clone();
    let dry_run = settings.dry_run;

    let (updated, updated_items) = tokio::task::spawn_blocking(move || {
        let runner = SystemCommandRunner::new();
        toggle_startup_item_core(&data_dir, &settings, cached_items, &item_id, enabled, &runner)
    })
    .await
    .map_err(|e| format!("Startup toggle task failed: {e}"))??;

    if !dry_run {
        let mut guard = state
            .latest_startup_items
            .lock()
            .expect("startup cache mutex poisoned");
        *guard = updated_items;
    }

    Ok(updated)
}

#[tauri::command]
async fn create_restore_point(
    state: State<'_, AppState>,
    description: String,
) -> Result<RestorePointResult, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();

    tokio::task::spawn_blocking(move || {
        let runner = SystemCommandRunner::new();
        create_restore_point_core(&data_dir, &settings, &description, &runner)
    })
    .await
    .map_err(|e| format!("Create restore point task failed: {e}"))
}

#[tauri::command]
fn list_snapshots(state: State<'_, AppState>) -> Result<Vec<RollbackSnapshot>, String> {
    Ok(safety::snapshot::list_snapshots(&state.data_dir))
}

#[tauri::command]
async fn restore_snapshot(
    state: State<'_, AppState>,
    snapshot_id: String,
) -> Result<RollbackResult, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();

    tokio::task::spawn_blocking(move || {
        let runner = SystemCommandRunner::new();
        restore_snapshot_core(&data_dir, &settings, &snapshot_id, &runner)
    })
    .await
    .map_err(|e| format!("Restore snapshot task failed: {e}"))
}

#[tauri::command]
fn get_audit_logs(
    state: State<'_, AppState>,
    limit: Option<usize>,
) -> Result<Vec<AuditLogEntry>, String> {
    Ok(safety::logger::read_audit_logs(
        &state.data_dir,
        limit.unwrap_or(200),
    ))
}

#[tauri::command]
async fn export_report(
    state: State<'_, AppState>,
    request: ExportReportRequest,
) -> Result<ExportReportResult, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();

    tokio::task::spawn_blocking(move || export_report_core(&data_dir, &settings, request))
        .await
        .map_err(|e| format!("Export report task failed: {e}"))
}

#[tauri::command]
async fn run_quick_scan_preview(state: State<'_, AppState>) -> Result<QuickScanPreview, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();

    let (preview, persistence_items, findings, startup_items) =
        tokio::task::spawn_blocking(move || {
            let runner = SystemCommandRunner::new();
            run_quick_scan_preview_core(&data_dir, &settings, &runner)
        })
        .await
        .map_err(|e| format!("Quick scan preview task failed: {e}"))?;

    cache_scan_outputs(&state, persistence_items, findings);
    {
        let mut guard = state
            .latest_startup_items
            .lock()
            .expect("startup cache mutex poisoned");
        *guard = startup_items;
    }

    Ok(preview)
}

#[tauri::command]
async fn apply_quick_scan(
    state: State<'_, AppState>,
    request: QuickScanApplyRequest,
) -> Result<QuickScanApplyResult, String> {
    let settings = current_settings_snapshot(&state);
    let data_dir = state.data_dir.clone();
    let cached_findings = state
        .latest_findings
        .lock()
        .expect("findings cache mutex poisoned")
        .clone();
    let cached_persistence = state
        .latest_persistence_items
        .lock()
        .expect("persistence cache mutex poisoned")
        .clone();

    tokio::task::spawn_blocking(move || {
        let runner = SystemCommandRunner::new();
        apply_quick_scan_core(
            &data_dir,
            &settings,
            &cached_findings,
            &cached_persistence,
            request,
            &runner,
        )
    })
    .await
    .map_err(|e| format!("Quick scan apply task failed: {e}"))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = AppState::new(safety::default_data_dir());

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            get_system_metrics,
            get_settings,
            save_settings,
            run_malware_scan,
            lookup_virustotal,
            quarantine_item,
            list_quarantine,
            restore_quarantine_item,
            delete_quarantine_item,
            analyze_junk,
            clean_junk,
            get_debloat_inventory,
            apply_debloat,
            toggle_startup_item,
            create_restore_point,
            list_snapshots,
            restore_snapshot,
            get_audit_logs,
            export_report,
            run_quick_scan_preview,
            apply_quick_scan,
        ])
        .run(tauri::generate_context!())
        .expect("error while running CleanShield");
}

#[cfg(test)]
mod tests {
    use super::*;
    use cleanshield_core::models::{
        ExportReportFormat, SignatureStatus, ThreatSeverity, ThreatSource,
    };
    use cleanshield_core::platform::MockCommandRunner;

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "cleanshield-tauri-test-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn settings_persistence_and_audit_log_roundtrip() {
        let dir = TempDirGuard::new("settings");
        let state = AppState::new(dir.path.clone());

        let initial = get_settings_impl(&state).expect("get default settings");
        assert_eq!(initial, AppSettings::default());
        assert!(settings_file_path(&dir.path).exists());

        let updated = AppSettings {
            language: "en".to_string(),
            theme: "light".to_string(),
            dry_run: true,
            virus_total_api_key: Some("test-vt-key".to_string()),
            auto_restore_point: false,
            quarantine_dir: Some(dir.path.join("vault").to_string_lossy().into_owned()),
        };
        let saved = save_settings_impl(&state, updated.clone()).expect("save settings");
        assert_eq!(saved, updated);

        let reloaded_state = AppState::new(dir.path.clone());
        assert_eq!(get_settings_impl(&reloaded_state).unwrap(), updated);

        let logs = safety::logger::read_audit_logs(&dir.path, 10);
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0].action, "save_settings");
        assert!(logs[0].dry_run);
    }

    #[test]
    fn malware_scan_caches_persistence_and_quarantines_file_and_persistence() {
        let dir = TempDirGuard::new("malware");
        let scan_dir = dir.path.join("scan-target");
        let vault_dir = dir.path.join("quarantine");
        fs::create_dir_all(&scan_dir).unwrap();

        let eicar_path = scan_dir.join("eicar.com");
        fs::write(
            &eicar_path,
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        )
        .unwrap();

        let state = AppState::new(dir.path.clone());
        let settings = save_settings_impl(
            &state,
            AppSettings {
                quarantine_dir: Some(vault_dir.to_string_lossy().into_owned()),
                ..AppSettings::default()
            },
        )
        .unwrap();

        let runner = MockCommandRunner::new(false);
        let report = run_malware_scan_core(
            &state.data_dir,
            &settings,
            MalwareScanRequest {
                custom_paths: vec![scan_dir.to_string_lossy().into_owned()],
                include_defender: false,
                include_persistence: true,
                include_heuristics: true,
                include_hash_iocs: true,
                max_file_size_mb: Some(10),
                dry_run: None,
            },
            &runner,
        );
        cache_scan_outputs(
            &state,
            report.persistence_items.clone(),
            report.findings.clone(),
        );
        assert!(report.critical_count >= 1);
        assert!(!state.latest_findings.lock().unwrap().is_empty());

        let file_finding = report
            .findings
            .iter()
            .find(|f| f.file_path.as_deref() == Some(eicar_path.to_str().unwrap()))
            .cloned()
            .expect("EICAR finding should exist");

        let p_cache = state.latest_persistence_items.lock().unwrap().clone();
        let q_res =
            quarantine_item_core(&state.data_dir, &settings, &file_finding, &p_cache, &runner);
        assert!(q_res.success);
        assert!(!eicar_path.exists());
        assert_eq!(list_quarantine_impl(&state).len(), 1);

        let restored =
            restore_quarantine_item_core(&state.data_dir, &settings, &q_res.item_id, &runner);
        assert!(restored.success);
        assert!(eicar_path.exists());
        assert!(list_quarantine_impl(&state).is_empty());

        let pers_item = PersistenceItem {
            id: "pers-test-1".to_string(),
            name: "BadRunKey".to_string(),
            location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            kind: "registry_run".to_string(),
            command: "powershell -enc AAAA".to_string(),
            executable_path: None,
            publisher: None,
            signature_status: SignatureStatus::Unsigned,
            sha256: None,
            suspicious: true,
            suspicion_reasons: vec!["Encoded command".to_string()],
            enabled: true,
        };
        let p_cache = vec![pers_item];
        let pers_finding = ThreatFinding {
            id: "find-pers-1".to_string(),
            title: "BadRunKey".to_string(),
            description: "Suspicious Run key".to_string(),
            severity: ThreatSeverity::High,
            source: ThreatSource::Persistence,
            file_path: None,
            sha256: None,
            process_name: None,
            pid: None,
            signature_status: Some(SignatureStatus::Unsigned),
            rule_id: None,
            recommended_action: "quarantine".to_string(),
            detected_at: Utc::now().to_rfc3339(),
            quarantinable: true,
            persistence_item_id: Some("pers-test-1".to_string()),
            metadata: None,
        };

        let pq_res =
            quarantine_item_core(&state.data_dir, &settings, &pers_finding, &p_cache, &runner);
        assert!(pq_res.success);
        assert_eq!(list_quarantine_impl(&state).len(), 1);

        let del_res = delete_quarantine_item_core(&state.data_dir, &settings, &pq_res.item_id);
        assert!(del_res.success);
        assert!(list_quarantine_impl(&state).is_empty());
    }

    #[test]
    fn settings_dry_run_overrides_clean_junk_and_debloat() {
        let dir = TempDirGuard::new("dryrun");
        let state = AppState::new(dir.path.clone());
        let settings = save_settings_impl(
            &state,
            AppSettings {
                dry_run: true,
                ..AppSettings::default()
            },
        )
        .unwrap();

        let runner = MockCommandRunner::new(true);
        let clean_res = clean_junk_core(
            &state.data_dir,
            &settings,
            CleanerCleanRequest {
                target_ids: vec!["user_temp".to_string()],
                dry_run: false,
                create_restore_point: true,
            },
            &runner,
        );
        assert!(clean_res.dry_run);
        assert!(runner.recorded_calls().is_empty());

        let debloat_res = apply_debloat_core(
            &state.data_dir,
            &settings,
            DebloatApplyRequest {
                profile: Some(DebloatProfile::Conservative),
                uwp_actions: vec![UwpActionSelection {
                    package_name: "Microsoft.WindowsStore".to_string(),
                    action: UwpAction::Uninstall,
                }],
                disable_service_names: vec![],
                disable_task_paths: vec![],
                disable_startup_ids: vec![],
                create_restore_point: true,
                dry_run: false,
            },
            &runner,
        );
        assert!(debloat_res.dry_run);
        assert!(debloat_res.snapshot_id.is_none());
        assert!(debloat_res
            .skipped_protected
            .iter()
            .any(|p| p == "Microsoft.WindowsStore"));
        assert!(safety::snapshot::list_snapshots(&dir.path).is_empty());
    }

    #[test]
    fn debloat_startup_snapshot_rollback_and_report_export_work_end_to_end() {
        let dir = TempDirGuard::new("debloat-e2e");
        let state = AppState::new(dir.path.clone());
        let settings = get_settings_impl(&state).unwrap();
        let runner = MockCommandRunner::new(false);

        let inv = debloat::get_debloat_inventory(&runner);
        assert!(!inv.startup_items.is_empty());

        let toggle_target = inv
            .startup_items
            .iter()
            .find(|s| !s.is_protected)
            .expect("non-protected simulation startup item")
            .clone();

        let (toggled, _updated_list) = toggle_startup_item_core(
            &state.data_dir,
            &settings,
            inv.startup_items.clone(),
            &toggle_target.id,
            !toggle_target.enabled,
            &runner,
        )
        .expect("toggle startup item");
        assert_eq!(toggled.enabled, !toggle_target.enabled);

        let debloat_res = apply_debloat_core(
            &state.data_dir,
            &settings,
            DebloatApplyRequest {
                profile: Some(DebloatProfile::Conservative),
                uwp_actions: vec![],
                disable_service_names: vec![],
                disable_task_paths: vec![],
                disable_startup_ids: vec![],
                create_restore_point: true,
                dry_run: false,
            },
            &runner,
        );
        assert!(debloat_res.applied_count > 0);
        let snap_id = debloat_res.snapshot_id.expect("snapshot saved");

        let snapshots = safety::snapshot::list_snapshots(&dir.path);
        assert!(snapshots.len() >= 2);
        assert!(snapshots.iter().any(|s| s.id == snap_id));

        let rb_res = restore_snapshot_core(&state.data_dir, &settings, &snap_id, &runner);
        assert!(rb_res.success);
        assert!(rb_res.reverted_count > 0);

        let rp_res =
            create_restore_point_core(&state.data_dir, &settings, "Manual Checkpoint", &runner);
        assert!(rp_res.success);

        let report_out = dir.path.join("report.html");
        let exp_res = export_report_core(
            &state.data_dir,
            &settings,
            ExportReportRequest {
                format: ExportReportFormat::Html,
                output_path: Some(report_out.to_string_lossy().into_owned()),
                language: "pt-BR".to_string(),
                include_malware: true,
                include_cleaner: true,
                include_debloat: true,
                include_audit_logs: true,
                malware_report: None,
                cleaner_report: None,
                debloat_inventory: None,
            },
        );
        assert!(exp_res.success);
        assert!(report_out.exists());
    }

    #[test]
    fn quick_scan_preview_excludes_protected_and_aggressive_and_applies_cleanly() {
        let dir = TempDirGuard::new("qscan");
        let state = AppState::new(dir.path.clone());
        let settings = get_settings_impl(&state).unwrap();
        let runner = MockCommandRunner::new(false);

        let (preview, pers, findings, _startup) =
            run_quick_scan_preview_core(&state.data_dir, &settings, &runner);
        assert!(preview
            .recommended_bloatware
            .iter()
            .all(|a| !a.is_protected
                && a.risk_level != RiskLevel::Protected
                && a.recommended_profile != Some(DebloatProfile::Aggressive)));
        assert!(preview
            .recommended_services
            .iter()
            .all(|s| s.profile != DebloatProfile::Aggressive));
        assert!(preview
            .recommended_tasks
            .iter()
            .all(|t| t.profile != DebloatProfile::Aggressive));

        let apply_res = apply_quick_scan_core(
            &state.data_dir,
            &settings,
            &findings,
            &pers,
            QuickScanApplyRequest {
                clean_target_ids: vec!["user_temp".to_string()],
                quarantine_finding_ids: vec![],
                debloat_profile: Some(DebloatProfile::Recommended),
                uwp_package_names: preview
                    .recommended_bloatware
                    .first()
                    .map(|a| vec![a.package_name.clone()])
                    .unwrap_or_default(),
                disable_service_names: vec!["DiagTrack".to_string()],
                disable_task_paths: vec![],
                create_restore_point: true,
                dry_run: false,
            },
            &runner,
        );
        assert!(apply_res.errors.is_empty());
        assert!(apply_res.restore_point_result.is_some());
        assert!(apply_res.clean_result.is_some());
        assert!(apply_res.debloat_result.is_some());
        assert!(apply_res.snapshot_id.is_some());
        assert_eq!(apply_res.clean_result.unwrap().restore_point_result, None);
    }
}
