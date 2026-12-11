use crate::models::{RollbackChange, RollbackChangeKind, RollbackResult, RollbackSnapshot};
use crate::platform::{validate_safe_identifier, CommandRunner};
use chrono::{DateTime, Utc};
use std::fs;
use std::path::{Path, PathBuf};

const SET_SERVICE_SCRIPT: &str =
    "Set-Service -Name $env:CS_SVC_NAME -StartupType $env:CS_SVC_START -ErrorAction Stop";

const ENABLE_TASK_SCRIPT: &str =
    "$p = $env:CS_TASK_PATH; $idx = $p.LastIndexOf('\\'); if ($idx -ge 0) { $tp = $p.Substring(0, $idx + 1); $tn = $p.Substring($idx + 1) } else { $tp = '\\'; $tn = $p }; Enable-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction Stop | Out-Null";

const DISABLE_TASK_SCRIPT: &str =
    "$p = $env:CS_TASK_PATH; $idx = $p.LastIndexOf('\\'); if ($idx -ge 0) { $tp = $p.Substring(0, $idx + 1); $tn = $p.Substring($idx + 1) } else { $tp = '\\'; $tn = $p }; Disable-ScheduledTask -TaskPath $tp -TaskName $tn -ErrorAction Stop | Out-Null";

const REMOVE_REG_PROP_SCRIPT: &str =
    "Remove-ItemProperty -Path $env:CS_REG_PATH -Name $env:CS_REG_NAME -ErrorAction SilentlyContinue";

const SET_REG_PROP_SCRIPT: &str =
    "if (-not (Test-Path $env:CS_REG_PATH)) { New-Item -Path $env:CS_REG_PATH -Force | Out-Null }; Set-ItemProperty -Path $env:CS_REG_PATH -Name $env:CS_REG_NAME -Value $env:CS_REG_VALUE -Type $env:CS_REG_TYPE -ErrorAction Stop";

const STARTUP_APPROVED_SCRIPT: &str =
    "if (-not (Test-Path $env:CS_STARTUP_PATH)) { New-Item -Path $env:CS_STARTUP_PATH -Force | Out-Null }; $bytes = if ($env:CS_STARTUP_ENABLED -eq '1') { [byte[]](2,0,0,0,0,0,0,0,0,0,0,0) } else { [byte[]](3,0,0,0,0,0,0,0,0,0,0,0) }; Set-ItemProperty -Path $env:CS_STARTUP_PATH -Name $env:CS_STARTUP_NAME -Value $bytes -Type Binary -ErrorAction Stop";

const UWP_BACKGROUND_RESTORE_SCRIPT: &str =
    "$base = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications'; if (Test-Path $base) { Get-ChildItem -Path $base -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -eq $env:CS_PKG_NAME -or $_.PSChildName -like ($env:CS_PKG_NAME + '_*') } | ForEach-Object { Set-ItemProperty -Path $_.PSPath -Name 'Disabled' -Value ([int]$env:CS_BG_DISABLED) -Type DWord -ErrorAction SilentlyContinue; Set-ItemProperty -Path $_.PSPath -Name 'DisabledByUser' -Value ([int]$env:CS_BG_DISABLED) -Type DWord -ErrorAction SilentlyContinue; Set-ItemProperty -Path $_.PSPath -Name 'GlobalUserDisabled' -Value ([int]$env:CS_BG_DISABLED) -Type DWord -ErrorAction SilentlyContinue } }";

pub fn snapshots_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("snapshots")
}

fn validate_snapshot_file_id(id: &str) -> Result<(), String> {
    validate_safe_identifier(id)?;
    if id.contains('\\') || id.contains('/') || id.contains("..") {
        return Err("Snapshot ID must not contain path separators or traversal segments".to_string());
    }
    Ok(())
}

fn snapshot_file_path(data_dir: &Path, id: &str) -> Result<PathBuf, String> {
    validate_snapshot_file_id(id)?;
    Ok(snapshots_dir(data_dir).join(format!("{id}.json")))
}

/// Persists a [`RollbackSnapshot`] to `<data_dir>/snapshots/<id>.json`.
pub fn save_snapshot(data_dir: &Path, snapshot: &RollbackSnapshot) -> Result<(), String> {
    let path = snapshot_file_path(data_dir, &snapshot.id)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create snapshots directory `{}`: {e}",
                parent.display()
            )
        })?;
    }

    let json = serde_json::to_string_pretty(snapshot)
        .map_err(|e| format!("Failed to serialize snapshot `{}`: {e}", snapshot.id))?;

    fs::write(&path, json)
        .map_err(|e| format!("Failed to write snapshot `{}`: {e}", path.display()))?;
    Ok(())
}

/// Lists all saved [`RollbackSnapshot`] entries under `<data_dir>/snapshots/`, sorted newest-first.
pub fn list_snapshots(data_dir: &Path) -> Vec<RollbackSnapshot> {
    let dir = snapshots_dir(data_dir);
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };

    let mut snapshots = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        if let Ok(snap) = serde_json::from_str::<RollbackSnapshot>(&content) {
            snapshots.push(snap);
        }
    }

    snapshots.sort_by(|a, b| {
        let ta = DateTime::parse_from_rfc3339(&a.created_at).ok();
        let tb = DateTime::parse_from_rfc3339(&b.created_at).ok();
        match (tb, ta) {
            (Some(b_dt), Some(a_dt)) => b_dt
                .cmp(&a_dt)
                .then_with(|| b.id.cmp(&a.id)),
            _ => b
                .created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id)),
        }
    });

    snapshots
}

/// Restores all reversible changes recorded inside `<data_dir>/snapshots/<snapshot_id>.json`.
/// Validates every target identifier via `validate_safe_identifier` before running any command.
pub fn restore_snapshot(
    data_dir: &Path,
    snapshot_id: &str,
    runner: &dyn CommandRunner,
    dry_run: bool,
) -> RollbackResult {
    let now = Utc::now().to_rfc3339();
    let simulated = !runner.is_windows();

    let path = match snapshot_file_path(data_dir, snapshot_id) {
        Ok(p) => p,
        Err(err) => {
            return RollbackResult {
                snapshot_id: snapshot_id.to_string(),
                success: false,
                restored_at: now,
                reverted_count: 0,
                failed_changes: vec![err.clone()],
                message: format!("Invalid snapshot ID: {err}"),
                simulated,
            };
        }
    };

    let Ok(raw) = fs::read_to_string(&path) else {
        return RollbackResult {
            snapshot_id: snapshot_id.to_string(),
            success: false,
            restored_at: now,
            reverted_count: 0,
            failed_changes: vec![format!("Snapshot `{snapshot_id}` not found")],
            message: format!("Snapshot `{snapshot_id}` not found"),
            simulated,
        };
    };

    let mut snapshot: RollbackSnapshot = match serde_json::from_str(&raw) {
        Ok(s) => s,
        Err(err) => {
            return RollbackResult {
                snapshot_id: snapshot_id.to_string(),
                success: false,
                restored_at: now,
                reverted_count: 0,
                failed_changes: vec![format!("Failed to parse snapshot `{snapshot_id}`: {err}")],
                message: format!("Failed to parse snapshot `{snapshot_id}`"),
                simulated,
            };
        }
    };

    let mut reverted_count = 0usize;
    let mut failed_changes = Vec::new();
    let mut manual_hints = Vec::new();

    for change in snapshot.changes.iter().rev() {
        match revert_single_change(change, runner, dry_run) {
            Ok(RevertOutcome::Reverted) => {
                reverted_count += 1;
            }
            Ok(RevertOutcome::ManualHint(hint)) => {
                manual_hints.push(hint);
            }
            Err(err) => {
                failed_changes.push(format!("{}: {err}", change.target));
            }
        }
    }

    let success = failed_changes.is_empty();
    if success && !dry_run {
        snapshot.restored = true;
        snapshot.restored_at = Some(now.clone());
        if let Err(err) = save_snapshot(data_dir, &snapshot) {
            failed_changes.push(format!("Failed to update snapshot metadata: {err}"));
        }
    }

    let final_success = failed_changes.is_empty();
    let mut parts = Vec::new();
    if dry_run {
        parts.push(format!(
            "Dry-run: would revert {reverted_count} change(s) from `{}`.",
            snapshot.label
        ));
    } else if simulated {
        parts.push(format!(
            "Simulated mode: marked {reverted_count} change(s) reverted from `{}`.",
            snapshot.label
        ));
    } else {
        parts.push(format!(
            "Reverted {reverted_count} change(s) from `{}`.",
            snapshot.label
        ));
    }

    if !manual_hints.is_empty() {
        parts.push(format!("Manual reinstall hint(s): {}", manual_hints.join("; ")));
    }
    if !failed_changes.is_empty() {
        parts.push(format!("Failures: {}", failed_changes.join("; ")));
    }

    RollbackResult {
        snapshot_id: snapshot.id,
        success: final_success,
        restored_at: now,
        reverted_count,
        failed_changes,
        message: parts.join(" "),
        simulated,
    }
}

enum RevertOutcome {
    Reverted,
    ManualHint(String),
}

fn revert_single_change(
    change: &RollbackChange,
    runner: &dyn CommandRunner,
    dry_run: bool,
) -> Result<RevertOutcome, String> {
    match change.kind {
        RollbackChangeKind::ServiceStartup => {
            validate_safe_identifier(&change.target)?;
            if change.target.contains('\\') || change.target.contains('/') {
                return Err("Service name must not contain path separators".to_string());
            }
            let startup_type = normalize_service_startup(&change.previous_state)?;
            if !dry_run && runner.is_windows() {
                run_ps_checked(
                    runner,
                    SET_SERVICE_SCRIPT,
                    &[
                        ("CS_SVC_NAME", &change.target),
                        ("CS_SVC_START", startup_type),
                    ],
                )?;
            }
            Ok(RevertOutcome::Reverted)
        }
        RollbackChangeKind::ScheduledTask => {
            validate_safe_identifier(&change.target)?;
            let should_enable = parse_task_enabled(&change.previous_state)?;
            if !dry_run && runner.is_windows() {
                let script = if should_enable {
                    ENABLE_TASK_SCRIPT
                } else {
                    DISABLE_TASK_SCRIPT
                };
                run_ps_checked(runner, script, &[("CS_TASK_PATH", &change.target)])?;
            }
            Ok(RevertOutcome::Reverted)
        }
        RollbackChangeKind::RegistryValue => {
            let (reg_path, value_name) = parse_registry_target(&change.target)?;
            let prev_trimmed = change.previous_state.trim();
            if prev_trimmed.eq_ignore_ascii_case("__absent__")
                || prev_trimmed.eq_ignore_ascii_case("absent")
                || prev_trimmed.eq_ignore_ascii_case("none")
                || prev_trimmed.eq_ignore_ascii_case("deleted")
            {
                if !dry_run && runner.is_windows() {
                    run_ps_checked(
                        runner,
                        REMOVE_REG_PROP_SCRIPT,
                        &[("CS_REG_PATH", &reg_path), ("CS_REG_NAME", &value_name)],
                    )?;
                }
            } else {
                let (reg_type, reg_val) = parse_registry_previous_value(prev_trimmed);
                if !dry_run && runner.is_windows() {
                    run_ps_checked(
                        runner,
                        SET_REG_PROP_SCRIPT,
                        &[
                            ("CS_REG_PATH", &reg_path),
                            ("CS_REG_NAME", &value_name),
                            ("CS_REG_VALUE", &reg_val),
                            ("CS_REG_TYPE", reg_type),
                        ],
                    )?;
                }
            }
            Ok(RevertOutcome::Reverted)
        }
        RollbackChangeKind::StartupItem => {
            validate_safe_identifier(&change.target)?;
            let (approved_path, item_name) =
                resolve_startup_approved_location(&change.target, change.revert_command_hint.as_deref())?;
            let was_enabled = parse_bool_enabled(&change.previous_state)?;
            if !dry_run && runner.is_windows() {
                let flag = if was_enabled { "1" } else { "0" };
                run_ps_checked(
                    runner,
                    STARTUP_APPROVED_SCRIPT,
                    &[
                        ("CS_STARTUP_PATH", &approved_path),
                        ("CS_STARTUP_NAME", &item_name),
                        ("CS_STARTUP_ENABLED", flag),
                    ],
                )?;
            }
            Ok(RevertOutcome::Reverted)
        }
        RollbackChangeKind::UwpApp => {
            validate_safe_identifier(&change.target)?;
            if change.target.contains('\\') || change.target.contains('/') {
                return Err("Package name must not contain path separators".to_string());
            }
            let is_uninstall = change.new_state.eq_ignore_ascii_case("removed")
                || change.new_state.eq_ignore_ascii_case("uninstalled")
                || !change.reversible;

            if is_uninstall {
                let hint = change
                    .revert_command_hint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.to_ascii_lowercase().contains("winget"))
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("winget install {}", change.target));
                return Ok(RevertOutcome::ManualHint(format!(
                    "{}: {hint}",
                    change.display_name
                )));
            }

            let bg_disabled = if change.previous_state.eq_ignore_ascii_case("backgroundDisabled")
                || change.previous_state.eq_ignore_ascii_case("disabled")
            {
                "1"
            } else {
                "0"
            };
            if !dry_run && runner.is_windows() {
                run_ps_checked(
                    runner,
                    UWP_BACKGROUND_RESTORE_SCRIPT,
                    &[
                        ("CS_PKG_NAME", &change.target),
                        ("CS_BG_DISABLED", bg_disabled),
                    ],
                )?;
            }
            Ok(RevertOutcome::Reverted)
        }
        RollbackChangeKind::Other => {
            validate_safe_identifier(&change.target)?;
            let hint = change
                .revert_command_hint
                .clone()
                .unwrap_or_else(|| format!("Manual review required for {}", change.display_name));
            Ok(RevertOutcome::ManualHint(hint))
        }
    }
}

fn run_ps_checked(
    runner: &dyn CommandRunner,
    script: &str,
    env_vars: &[(&str, &str)],
) -> Result<(), String> {
    let output = runner.run_program(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        env_vars,
    )?;
    if output.exit_code != 0 {
        let msg = if !output.stderr.trim().is_empty() {
            output.stderr.trim().to_string()
        } else {
            format!("PowerShell exited with code {}", output.exit_code)
        };
        return Err(msg);
    }
    Ok(())
}

fn normalize_service_startup(state: &str) -> Result<&'static str, String> {
    match state.trim().to_ascii_lowercase().as_str() {
        "automatic" | "auto" => Ok("Automatic"),
        "manual" | "demand" => Ok("Manual"),
        "disabled" => Ok("Disabled"),
        "automaticdelayedstart" | "automatic (delayed start)" | "delayed" => {
            Ok("AutomaticDelayedStart")
        }
        other => Err(format!("Unsupported service startup type `{other}`")),
    }
}

fn parse_task_enabled(state: &str) -> Result<bool, String> {
    match state.trim().to_ascii_lowercase().as_str() {
        "enabled" | "ready" | "running" | "true" => Ok(true),
        "disabled" | "false" => Ok(false),
        other => Err(format!("Unsupported scheduled task previous state `{other}`")),
    }
}

fn parse_bool_enabled(state: &str) -> Result<bool, String> {
    match state.trim().to_ascii_lowercase().as_str() {
        "enabled" | "true" | "1" => Ok(true),
        "disabled" | "false" | "0" => Ok(false),
        other => Err(format!("Unsupported startup previous state `{other}`")),
    }
}

fn parse_registry_target(target: &str) -> Result<(String, String), String> {
    let trimmed = target.trim();
    let (hive_ps, rest) = if let Some(r) = trimmed
        .strip_prefix("HKCU:\\")
        .or_else(|| trimmed.strip_prefix("hkcu:\\"))
        .or_else(|| trimmed.strip_prefix("HKCU\\"))
        .or_else(|| trimmed.strip_prefix("hkcu\\"))
    {
        ("HKCU:\\", r)
    } else if let Some(r) = trimmed
        .strip_prefix("HKLM:\\")
        .or_else(|| trimmed.strip_prefix("hklm:\\"))
        .or_else(|| trimmed.strip_prefix("HKLM\\"))
        .or_else(|| trimmed.strip_prefix("hklm\\"))
    {
        ("HKLM:\\", r)
    } else {
        return Err("Registry rollback target must start with HKCU\\ or HKLM\\".to_string());
    };

    let (subpath, value_name) = if let Some((p, v)) = rest.split_once('|') {
        (p, v)
    } else if let Some((p, v)) = rest.rsplit_once('\\') {
        (p, v)
    } else {
        return Err("Registry rollback target must include both key path and value name".to_string());
    };

    validate_safe_identifier(subpath)?;
    validate_safe_identifier(value_name)?;
    if value_name.contains('\\') || value_name.contains('/') {
        return Err("Registry value name must not contain path separators".to_string());
    }

    Ok((format!("{hive_ps}{subpath}"), value_name.to_string()))
}

fn parse_registry_previous_value(raw: &str) -> (&'static str, String) {
    let lower = raw.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("dword:") {
        return ("DWord", rest.trim().to_string());
    }
    if let Some(rest) = lower.strip_prefix("qword:") {
        return ("QWord", rest.trim().to_string());
    }
    if let Some(rest) = raw.strip_prefix("string:").or_else(|| raw.strip_prefix("STRING:")) {
        return ("String", rest.to_string());
    }
    if let Some(rest) = raw
        .strip_prefix("expandstring:")
        .or_else(|| raw.strip_prefix("EXPANDSTRING:"))
    {
        return ("ExpandString", rest.to_string());
    }
    if raw.chars().all(|c| c.is_ascii_digit()) && !raw.is_empty() {
        return ("DWord", raw.to_string());
    }
    ("String", raw.to_string())
}

fn resolve_startup_approved_location(
    target: &str,
    hint: Option<&str>,
) -> Result<(String, String), String> {
    let lower_target = target.to_ascii_lowercase();
    let lower_hint = hint.unwrap_or("").to_ascii_lowercase();

    let use_hklm = lower_target.contains("hklm") || lower_hint.contains("hklm");
    let is_startup_folder =
        lower_target.contains("startupfolder") || lower_hint.contains("startupfolder");
    let is_run_32 = lower_target.contains("run32") || lower_hint.contains("run32");
    let is_run_once = lower_target.contains("\\runonce\\") || lower_hint.contains("\\runonce");

    let hive = if use_hklm { "HKLM:" } else { "HKCU:" };
    let subkey = if is_startup_folder {
        "StartupFolder"
    } else if is_run_32 {
        "Run32"
    } else if is_run_once {
        "RunOnce"
    } else {
        "Run"
    };

    let item_name = target
        .rsplit('\\')
        .next()
        .unwrap_or(target)
        .trim()
        .to_string();
    validate_safe_identifier(&item_name)?;

    Ok((
        format!("{hive}\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\{subkey}"),
        item_name,
    ))
}
