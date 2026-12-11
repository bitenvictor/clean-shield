use crate::catalog::{Catalogs, ServiceTelemetryEntry, ServiceTelemetryKind};
use crate::debloat::appx::app_matches_profile;
use crate::models::{
    DebloatProfile, RollbackChange, RollbackChangeKind, ServiceItem, TelemetryTaskItem, UwpAppInfo,
};
use crate::platform::{validate_safe_identifier, CommandRunner};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

const PS_LIST_SERVICES_CMD: &str = "Get-Service -ErrorAction SilentlyContinue | Select-Object Name, @{N='Status';E={$_.Status.ToString()}}, @{N='StartType';E={$_.StartType.ToString()}} | ConvertTo-Json -Compress";

const PS_LIST_TASKS_CMD: &str = "Get-ScheduledTask -ErrorAction SilentlyContinue | Select-Object TaskPath, TaskName, @{N='State';E={$_.State.ToString()}} | ConvertTo-Json -Compress";

const PS_SET_SERVICE_CMD: &str = "Set-Service -Name $env:CS_SVC_NAME -StartupType $env:CS_SVC_STARTUP -ErrorAction Stop; if ($env:CS_SVC_STARTUP -eq 'Disabled') { Stop-Service -Name $env:CS_SVC_NAME -Force -ErrorAction SilentlyContinue }";

const PS_DISABLE_TASK_CMD: &str = "$full = $env:CS_TASK_FULL_PATH; $idx = $full.LastIndexOf('\\'); $tPath = if ($idx -ge 0) { $full.Substring(0, $idx + 1) } else { '\\' }; $tName = if ($idx -ge 0) { $full.Substring($idx + 1) } else { $full }; Disable-ScheduledTask -TaskPath $tPath -TaskName $tName -ErrorAction Stop | Out-Null";

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StrOrNum {
    Str(String),
    Num(i64),
}

impl StrOrNum {
    fn into_string_lowercase(self) -> String {
        match self {
            Self::Str(s) => s.trim().to_ascii_lowercase(),
            Self::Num(n) => n.to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawServiceEntry {
    #[serde(alias = "Name", alias = "name", default)]
    name: String,
    #[serde(alias = "Status", alias = "status", default)]
    status: Option<StrOrNum>,
    #[serde(alias = "StartType", alias = "startType", alias = "StartMode", default)]
    start_type: Option<StrOrNum>,
}

#[derive(Debug, Deserialize)]
struct RawTaskEntry {
    #[serde(alias = "TaskPath", alias = "taskPath", default)]
    task_path: String,
    #[serde(alias = "TaskName", alias = "taskName", default)]
    task_name: Option<String>,
    #[serde(alias = "State", alias = "state", default)]
    state: Option<StrOrNum>,
    #[serde(alias = "Enabled", alias = "enabled", default)]
    enabled: Option<bool>,
}

fn normalize_service_status(raw: Option<StrOrNum>) -> String {
    let val = raw.map(StrOrNum::into_string_lowercase).unwrap_or_default();
    match val.as_str() {
        "running" | "4" => "running".to_string(),
        "stopped" | "1" => "stopped".to_string(),
        "paused" | "7" => "paused".to_string(),
        "startpending" | "2" => "startPending".to_string(),
        "stoppending" | "3" => "stopPending".to_string(),
        "" => "unknown".to_string(),
        other => other.to_string(),
    }
}

fn normalize_startup_type(raw: Option<StrOrNum>) -> String {
    let val = raw.map(StrOrNum::into_string_lowercase).unwrap_or_default();
    match val.as_str() {
        "automatic" | "auto" | "automaticdelayedstart" | "2" => "automatic".to_string(),
        "manual" | "demand" | "3" => "manual".to_string(),
        "disabled" | "4" => "disabled".to_string(),
        "boot" | "0" => "boot".to_string(),
        "system" | "1" => "system".to_string(),
        "" => "unknown".to_string(),
        other => other.to_string(),
    }
}

fn normalize_task_state(raw: Option<StrOrNum>, enabled_opt: Option<bool>) -> (bool, String) {
    if let Some(s) = raw {
        let lower = s.into_string_lowercase();
        return match lower.as_str() {
            "disabled" | "1" => (false, "disabled".to_string()),
            "ready" | "3" => (true, "ready".to_string()),
            "running" | "4" => (true, "running".to_string()),
            "queued" | "2" => (true, "queued".to_string()),
            "" => {
                let en = enabled_opt.unwrap_or(false);
                (en, if en { "ready" } else { "disabled" }.to_string())
            }
            other => {
                let en = enabled_opt.unwrap_or(other != "disabled");
                (en, other.to_string())
            }
        };
    }
    let en = enabled_opt.unwrap_or(true);
    (en, if en { "ready" } else { "disabled" }.to_string())
}

fn capitalize_startup(startup: &str) -> &'static str {
    match startup.trim().to_ascii_lowercase().as_str() {
        "automatic" | "auto" => "Automatic",
        "disabled" => "Disabled",
        "manual" => "Manual",
        _ => "Manual",
    }
}

fn combine_task_path(task_path: &str, task_name: Option<&str>) -> String {
    let p = task_path.trim();
    match task_name.map(str::trim).filter(|n| !n.is_empty()) {
        Some(name) => {
            if p.ends_with('\\') {
                format!("{p}{name}")
            } else if p.is_empty() {
                format!("\\{name}")
            } else if p.ends_with(name) {
                p.to_string()
            } else {
                format!("{p}\\{name}")
            }
        }
        None => p.to_string(),
    }
}

fn split_task_path(full_path: &str) -> (&str, &str) {
    if let Some(idx) = full_path.rfind('\\') {
        (&full_path[..=idx], &full_path[idx + 1..])
    } else {
        ("\\", full_path)
    }
}

fn catalog_services() -> Vec<&'static ServiceTelemetryEntry> {
    Catalogs::global()
        .services_telemetry
        .iter()
        .filter(|e| e.kind == ServiceTelemetryKind::Service)
        .collect()
}

fn catalog_tasks() -> Vec<&'static ServiceTelemetryEntry> {
    Catalogs::global()
        .services_telemetry
        .iter()
        .filter(|e| e.kind == ServiceTelemetryKind::Task)
        .collect()
}

/// Parses `Get-Service ... | ConvertTo-Json -Compress` output and merges it with
/// the curated `Service` entries from `services_telemetry.json`.
pub fn parse_services_json(json_str: &str) -> Result<Vec<ServiceItem>, String> {
    let trimmed = json_str.trim();
    let mut live_map: HashMap<String, (String, String)> = HashMap::new();

    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("null") {
        let raw_entries: Vec<RawServiceEntry> = if trimmed.starts_with('[') {
            serde_json::from_str(trimmed)
                .map_err(|e| format!("Failed to parse Get-Service JSON array: {e}"))?
        } else if trimmed.starts_with('{') {
            let single: RawServiceEntry = serde_json::from_str(trimmed)
                .map_err(|e| format!("Failed to parse Get-Service JSON object: {e}"))?;
            vec![single]
        } else {
            return Err("Unexpected Get-Service JSON payload (expected object or array)".to_string());
        };

        for raw in raw_entries {
            let key = raw.name.trim().to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            let status = normalize_service_status(raw.status);
            let startup = normalize_startup_type(raw.start_type);
            live_map.insert(key, (status, startup));
        }
    }

    let items = catalog_services()
        .into_iter()
        .map(|entry| {
            let key = entry.name.to_ascii_lowercase();
            if let Some((status, startup_type)) = live_map.get(&key) {
                ServiceItem {
                    id: entry.id.clone(),
                    name: entry.name.clone(),
                    display_name: entry.display_name.clone(),
                    status: status.clone(),
                    startup_type: startup_type.clone(),
                    recommended_startup_type: entry.recommended_startup_type.clone(),
                    profile: entry.profile,
                    risk_level: entry.risk_level,
                    description_pt: entry.description_pt.clone(),
                    description_en: entry.description_en.clone(),
                    exists: true,
                }
            } else {
                ServiceItem {
                    id: entry.id.clone(),
                    name: entry.name.clone(),
                    display_name: entry.display_name.clone(),
                    status: "unknown".to_string(),
                    startup_type: "unknown".to_string(),
                    recommended_startup_type: entry.recommended_startup_type.clone(),
                    profile: entry.profile,
                    risk_level: entry.risk_level,
                    description_pt: entry.description_pt.clone(),
                    description_en: entry.description_en.clone(),
                    exists: false,
                }
            }
        })
        .collect();

    Ok(items)
}

/// Parses `Get-ScheduledTask ... | ConvertTo-Json -Compress` output and merges it
/// with curated `Task` entries from `services_telemetry.json`.
pub fn parse_telemetry_tasks_json(json_str: &str) -> Result<Vec<TelemetryTaskItem>, String> {
    let trimmed = json_str.trim();
    let mut live_map: HashMap<String, (bool, String)> = HashMap::new();

    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("null") {
        let raw_entries: Vec<RawTaskEntry> = if trimmed.starts_with('[') {
            serde_json::from_str(trimmed)
                .map_err(|e| format!("Failed to parse Get-ScheduledTask JSON array: {e}"))?
        } else if trimmed.starts_with('{') {
            let single: RawTaskEntry = serde_json::from_str(trimmed)
                .map_err(|e| format!("Failed to parse Get-ScheduledTask JSON object: {e}"))?;
            vec![single]
        } else {
            return Err(
                "Unexpected Get-ScheduledTask JSON payload (expected object or array)".to_string(),
            );
        };

        for raw in raw_entries {
            let full_path = combine_task_path(&raw.task_path, raw.task_name.as_deref());
            let key = full_path.to_ascii_lowercase();
            if key.is_empty() {
                continue;
            }
            let (enabled, state) = normalize_task_state(raw.state, raw.enabled);
            live_map.insert(key, (enabled, state));
        }
    }

    let items = catalog_tasks()
        .into_iter()
        .map(|entry| {
            let key = entry.name.to_ascii_lowercase();
            if let Some((enabled, state)) = live_map.get(&key) {
                TelemetryTaskItem {
                    id: entry.id.clone(),
                    task_path: entry.name.clone(),
                    display_name: entry.display_name.clone(),
                    enabled: *enabled,
                    state: state.clone(),
                    profile: entry.profile,
                    risk_level: entry.risk_level,
                    description_pt: entry.description_pt.clone(),
                    description_en: entry.description_en.clone(),
                }
            } else {
                TelemetryTaskItem {
                    id: entry.id.clone(),
                    task_path: entry.name.clone(),
                    display_name: entry.display_name.clone(),
                    enabled: false,
                    state: "unknown".to_string(),
                    profile: entry.profile,
                    risk_level: entry.risk_level,
                    description_pt: entry.description_pt.clone(),
                    description_en: entry.description_en.clone(),
                }
            }
        })
        .collect();

    Ok(items)
}

fn build_simulation_services() -> Vec<ServiceItem> {
    catalog_services()
        .into_iter()
        .map(|entry| {
            let (status, startup_type) = match entry.name.as_str() {
                "DiagTrack" | "MapsBroker" | "WerSvc" | "WMPNetworkSvc" | "SysMain" => {
                    ("running".to_string(), "automatic".to_string())
                }
                "dmwappushservice" => ("running".to_string(), "manual".to_string()),
                _ if entry.recommended_startup_type.eq_ignore_ascii_case("manual") => {
                    ("stopped".to_string(), "automatic".to_string())
                }
                _ => ("stopped".to_string(), "manual".to_string()),
            };
            ServiceItem {
                id: entry.id.clone(),
                name: entry.name.clone(),
                display_name: entry.display_name.clone(),
                status,
                startup_type,
                recommended_startup_type: entry.recommended_startup_type.clone(),
                profile: entry.profile,
                risk_level: entry.risk_level,
                description_pt: entry.description_pt.clone(),
                description_en: entry.description_en.clone(),
                exists: true,
            }
        })
        .collect()
}

fn build_simulation_tasks() -> Vec<TelemetryTaskItem> {
    catalog_tasks()
        .into_iter()
        .map(|entry| TelemetryTaskItem {
            id: entry.id.clone(),
            task_path: entry.name.clone(),
            display_name: entry.display_name.clone(),
            enabled: true,
            state: "ready".to_string(),
            profile: entry.profile,
            risk_level: entry.risk_level,
            description_pt: entry.description_pt.clone(),
            description_en: entry.description_en.clone(),
        })
        .collect()
}

/// Lists curated Windows services merged with live `Get-Service` state on Windows,
/// or simulation preview entries on non-Windows hosts.
pub fn list_services(runner: &dyn CommandRunner) -> Vec<ServiceItem> {
    if !runner.is_windows() {
        return build_simulation_services();
    }

    match runner.run_program(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", PS_LIST_SERVICES_CMD],
        &[],
    ) {
        Ok(out) if out.exit_code == 0 => {
            parse_services_json(&out.stdout).unwrap_or_else(|_| parse_services_json("").unwrap())
        }
        _ => parse_services_json("").unwrap_or_default(),
    }
}

/// Lists curated telemetry scheduled tasks merged with live `Get-ScheduledTask` state
/// on Windows, or simulation preview entries on non-Windows hosts.
pub fn list_telemetry_tasks(runner: &dyn CommandRunner) -> Vec<TelemetryTaskItem> {
    if !runner.is_windows() {
        return build_simulation_tasks();
    }

    match runner.run_program(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", PS_LIST_TASKS_CMD],
        &[],
    ) {
        Ok(out) if out.exit_code == 0 => parse_telemetry_tasks_json(&out.stdout)
            .unwrap_or_else(|_| parse_telemetry_tasks_json("").unwrap()),
        _ => parse_telemetry_tasks_json("").unwrap_or_default(),
    }
}

/// Selects matching `(service_names, task_paths, uwp_package_names)` for `profile`
/// using `profile.includes(...)`.
pub fn select_items_for_profile(
    profile: DebloatProfile,
    services: &[ServiceItem],
    tasks: &[TelemetryTaskItem],
    apps: &[UwpAppInfo],
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let selected_services = services
        .iter()
        .filter(|s| {
            s.exists
                && profile.includes(s.profile)
                && !s
                    .startup_type
                    .eq_ignore_ascii_case(&s.recommended_startup_type)
        })
        .map(|s| s.name.clone())
        .collect();

    let selected_tasks = tasks
        .iter()
        .filter(|t| t.enabled && profile.includes(t.profile))
        .map(|t| t.task_path.clone())
        .collect();

    let selected_apps = apps
        .iter()
        .filter(|a| app_matches_profile(a, profile))
        .map(|a| a.package_name.clone())
        .collect();

    (selected_services, selected_tasks, selected_apps)
}

/// Applies startup-type optimizations ONLY to services present in the curated
/// `services_telemetry.json` catalog, validating names and passing values via `env_vars`.
pub fn apply_service_changes(
    service_names: &[String],
    current_services: &[ServiceItem],
    runner: &dyn CommandRunner,
    dry_run: bool,
) -> (Vec<RollbackChange>, Vec<String>) {
    let curated = catalog_services();
    let mut changes = Vec::new();
    let mut errors = Vec::new();
    let mut seen = HashSet::new();

    for raw_name in service_names {
        let trimmed = raw_name.trim();
        let dedup_key = trimmed.to_ascii_lowercase();
        if !seen.insert(dedup_key) {
            continue;
        }

        if let Err(err) = validate_safe_identifier(trimmed) {
            errors.push(format!("Invalid service name '{}': {}", raw_name, err));
            continue;
        }

        let Some(entry) = curated
            .iter()
            .copied()
            .find(|e| e.name.eq_ignore_ascii_case(trimmed))
        else {
            errors.push(format!(
                "Service '{}' is not in the curated optimization catalog and was rejected for safety",
                trimmed
            ));
            continue;
        };

        let previous_state = current_services
            .iter()
            .find(|s| s.name.eq_ignore_ascii_case(&entry.name))
            .map(|s| s.startup_type.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_string());

        let target_startup_ps = capitalize_startup(&entry.recommended_startup_type);

        if !dry_run && runner.is_windows() {
            match runner.run_program(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", PS_SET_SERVICE_CMD],
                &[
                    ("CS_SVC_NAME", entry.name.as_str()),
                    ("CS_SVC_STARTUP", target_startup_ps),
                ],
            ) {
                Ok(out) if out.exit_code == 0 => {}
                Ok(out) => {
                    errors.push(format!(
                        "Failed to update service '{}': {}",
                        entry.name,
                        out.stderr.trim()
                    ));
                    continue;
                }
                Err(err) => {
                    errors.push(format!(
                        "Failed to execute service update for '{}': {}",
                        entry.name, err
                    ));
                    continue;
                }
            }
        }

        let revert_startup_ps = capitalize_startup(&previous_state);
        changes.push(RollbackChange {
            id: format!("chg-{}", Uuid::new_v4()),
            kind: RollbackChangeKind::ServiceStartup,
            target: entry.name.clone(),
            display_name: entry.display_name.clone(),
            previous_state,
            new_state: entry.recommended_startup_type.to_ascii_lowercase(),
            revert_command_hint: Some(format!(
                "Set-Service -Name '{}' -StartupType {}",
                entry.name, revert_startup_ps
            )),
            reversible: true,
        });
    }

    (changes, errors)
}

/// Disables curated telemetry scheduled tasks via `Disable-ScheduledTask` using `env_vars`,
/// validating task paths and rejecting arbitrary non-catalog tasks.
pub fn apply_task_changes(
    task_paths: &[String],
    current_tasks: &[TelemetryTaskItem],
    runner: &dyn CommandRunner,
    dry_run: bool,
) -> (Vec<RollbackChange>, Vec<String>) {
    let curated = catalog_tasks();
    let mut changes = Vec::new();
    let mut errors = Vec::new();
    let mut seen = HashSet::new();

    for raw_path in task_paths {
        let trimmed = raw_path.trim();
        let dedup_key = trimmed.to_ascii_lowercase();
        if !seen.insert(dedup_key) {
            continue;
        }

        if let Err(err) = validate_safe_identifier(trimmed) {
            errors.push(format!("Invalid scheduled task path '{}': {}", raw_path, err));
            continue;
        }

        let Some(entry) = curated
            .iter()
            .copied()
            .find(|e| e.name.eq_ignore_ascii_case(trimmed))
        else {
            errors.push(format!(
                "Scheduled task '{}' is not in the curated telemetry catalog and was rejected for safety",
                trimmed
            ));
            continue;
        };

        let previous_state = current_tasks
            .iter()
            .find(|t| t.task_path.eq_ignore_ascii_case(&entry.name))
            .map(|t| {
                if t.state.eq_ignore_ascii_case("unknown") {
                    "unknown".to_string()
                } else if t.enabled {
                    "enabled".to_string()
                } else {
                    "disabled".to_string()
                }
            })
            .unwrap_or_else(|| "unknown".to_string());

        if !dry_run && runner.is_windows() {
            match runner.run_program(
                "powershell.exe",
                &["-NoProfile", "-NonInteractive", "-Command", PS_DISABLE_TASK_CMD],
                &[("CS_TASK_FULL_PATH", entry.name.as_str())],
            ) {
                Ok(out) if out.exit_code == 0 => {}
                Ok(out) => {
                    errors.push(format!(
                        "Failed to disable scheduled task '{}': {}",
                        entry.name,
                        out.stderr.trim()
                    ));
                    continue;
                }
                Err(err) => {
                    errors.push(format!(
                        "Failed to execute task disable for '{}': {}",
                        entry.name, err
                    ));
                    continue;
                }
            }
        }

        let (folder, name) = split_task_path(&entry.name);
        changes.push(RollbackChange {
            id: format!("chg-{}", Uuid::new_v4()),
            kind: RollbackChangeKind::ScheduledTask,
            target: entry.name.clone(),
            display_name: entry.display_name.clone(),
            previous_state,
            new_state: "disabled".to_string(),
            revert_command_hint: Some(format!(
                "Enable-ScheduledTask -TaskPath '{}' -TaskName '{}'",
                folder, name
            )),
            reversible: true,
        });
    }

    (changes, errors)
}
