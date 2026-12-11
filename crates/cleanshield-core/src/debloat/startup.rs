use crate::models::{RollbackChange, RollbackChangeKind, SignatureStatus, StartupItem};
use crate::platform::{validate_safe_identifier, CommandRunner};
use serde::Deserialize;
use uuid::Uuid;

const HKCU_APPROVED_RUN: &str =
    "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
const HKLM_APPROVED_RUN: &str =
    "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run";
const HKLM_APPROVED_RUN32: &str =
    "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run32";
const HKCU_APPROVED_FOLDER: &str =
    "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder";
const HKLM_APPROVED_FOLDER: &str =
    "HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder";

const PS_LIST_STARTUP_CMD: &str = r#"
$items = @();
function Get-ExeFromCmd($cmd) {
  if ([string]::IsNullOrWhiteSpace($cmd)) { return $null }
  $expanded = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
  if ($expanded.StartsWith('"')) {
    $end = $expanded.IndexOf('"', 1)
    if ($end -gt 1) { return $expanded.Substring(1, $end - 1) }
  }
  $exeIdx = $expanded.ToLowerInvariant().IndexOf('.exe')
  if ($exeIdx -ge 0) { return $expanded.Substring(0, $exeIdx + 4) }
  return ($expanded -split '\s+')[0]
}
function Get-SigInfo($exe) {
  if ([string]::IsNullOrWhiteSpace($exe) -or -not (Test-Path -LiteralPath $exe)) {
    return @{ Status = 'Unknown'; Publisher = $null }
  }
  $pub = $null
  try { $pub = (Get-Item -LiteralPath $exe).VersionInfo.CompanyName } catch {}
  try {
    $sig = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction SilentlyContinue
    if ($sig) {
      if ([string]::IsNullOrWhiteSpace($pub) -and $sig.SignerCertificate) {
        $pub = $sig.SignerCertificate.Subject
      }
      return @{ Status = $sig.Status.ToString(); Publisher = $pub }
    }
  } catch {}
  return @{ Status = 'Unknown'; Publisher = $pub }
}
function Is-ApprovedEnabled($approvedKey, $name) {
  if (-not (Test-Path -LiteralPath $approvedKey)) { return $true }
  try {
    $props = Get-ItemProperty -LiteralPath $approvedKey -ErrorAction SilentlyContinue
    if ($null -ne $props -and $null -ne $props.$name) {
      $bytes = [byte[]]$props.$name
      if ($bytes.Length -gt 0 -and (($bytes[0] -band 1) -eq 1)) { return $false }
    }
  } catch {}
  return $true
}
$regSources = @(
  @{ Run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'; Loc = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Run'; Approved = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' },
  @{ Run = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; Loc = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Run'; Approved = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run' },
  @{ Run = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Loc = 'HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Approved = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32' }
);
foreach ($src in $regSources) {
  if (Test-Path -LiteralPath $src.Run) {
    $key = Get-Item -LiteralPath $src.Run -ErrorAction SilentlyContinue
    if ($key) {
      foreach ($name in $key.GetValueNames()) {
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        $cmd = [string]$key.GetValue($name)
        $exe = Get-ExeFromCmd $cmd
        $sig = Get-SigInfo $exe
        $en = Is-ApprovedEnabled $src.Approved $name
        $items += [PSCustomObject]@{
          Name = $name
          Command = $cmd
          Location = $src.Loc
          Publisher = $sig.Publisher
          Enabled = $en
          ImpactEstimate = 'medium'
          SignatureStatus = $sig.Status
        }
      }
    }
  }
}
$folderSources = @(
  @{ Path = [Environment]::GetFolderPath('Startup'); Loc = 'StartupFolder (User)'; Approved = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder' },
  @{ Path = [Environment]::GetFolderPath('CommonStartup'); Loc = 'StartupFolder (Common)'; Approved = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder' }
);
foreach ($fsrc in $folderSources) {
  if (-not [string]::IsNullOrWhiteSpace($fsrc.Path) -and (Test-Path -LiteralPath $fsrc.Path)) {
    Get-ChildItem -LiteralPath $fsrc.Path -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
      $en = Is-ApprovedEnabled $fsrc.Approved $_.Name
      $sig = Get-SigInfo $_.FullName
      $items += [PSCustomObject]@{
        Name = $_.Name
        Command = $_.FullName
        Location = $fsrc.Loc
        Publisher = $sig.Publisher
        Enabled = $en
        ImpactEstimate = 'low'
        SignatureStatus = $sig.Status
      }
    }
  }
}
$items | ConvertTo-Json -Compress
"#;

const PS_TOGGLE_STARTUP_CMD: &str = "if (-not (Test-Path -LiteralPath $env:CS_STARTUP_PATH)) { New-Item -Path $env:CS_STARTUP_PATH -Force | Out-Null }; $bytes = if ($env:CS_STARTUP_ENABLED -eq '1') { [byte[]](0x02,0,0,0,0,0,0,0,0,0,0,0) } else { [byte[]](0x03,0,0,0,0,0,0,0,0,0,0,0) }; Set-ItemProperty -LiteralPath $env:CS_STARTUP_PATH -Name $env:CS_STARTUP_NAME -Value $bytes -Type Binary -Force";

#[derive(Debug, Deserialize)]
struct RawStartupItem {
    #[serde(alias = "Id", alias = "id", default)]
    id: Option<String>,
    #[serde(alias = "Name", alias = "name", default)]
    name: String,
    #[serde(alias = "Command", alias = "command", default)]
    command: String,
    #[serde(alias = "Location", alias = "location", default)]
    location: String,
    #[serde(alias = "Publisher", alias = "publisher", default)]
    publisher: Option<String>,
    #[serde(alias = "Enabled", alias = "enabled", default = "default_true")]
    enabled: bool,
    #[serde(alias = "ImpactEstimate", alias = "impactEstimate", default)]
    impact_estimate: Option<String>,
    #[serde(alias = "SignatureStatus", alias = "signatureStatus", default)]
    signature_status: Option<String>,
    #[serde(alias = "IsProtected", alias = "isProtected", default)]
    is_protected: Option<bool>,
}

fn default_true() -> bool {
    true
}

/// Returns `true` for critical security startup entries (`SecurityHealth`,
/// `Windows Security`, `Windows Defender`, etc.) that must never be disabled.
pub fn is_protected_startup_item(name: &str, command: &str) -> bool {
    let name_lower = name.trim().to_ascii_lowercase();
    let cmd_lower = command.trim().to_ascii_lowercase();

    matches!(
        name_lower.as_str(),
        "securityhealth"
            | "windows security"
            | "windowssecurity"
            | "windows defender"
            | "windowsdefender"
            | "msascuil"
            | "windows defender notification icon"
    ) || cmd_lower.contains("securityhealthsystray.exe")
        || cmd_lower.contains("msascuil.exe")
}

fn parse_signature_status(raw: Option<&str>) -> SignatureStatus {
    match raw
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default()
        .as_str()
    {
        "signedvalid" | "valid" => SignatureStatus::SignedValid,
        "signedinvalid" | "hashmismatch" | "notttrusted" | "nottrusted" | "unknownerror" => {
            SignatureStatus::SignedInvalid
        }
        "unsigned" | "notsigned" => SignatureStatus::Unsigned,
        _ => SignatureStatus::Unknown,
    }
}

fn sanitize_slug(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_dash = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}

fn make_startup_id(location: &str, name: &str) -> String {
    let scope = if location.to_ascii_lowercase().contains("hklm")
        || location.to_ascii_lowercase().contains("common")
    {
        "hklm"
    } else if location.to_ascii_lowercase().contains("startupfolder") {
        "folder"
    } else {
        "hkcu"
    };
    let slug = sanitize_slug(name);
    if slug.is_empty() {
        format!("st-{scope}-item")
    } else {
        format!("st-{scope}-{slug}")
    }
}

fn infer_impact(name: &str, command: &str, raw_impact: Option<&str>) -> String {
    if let Some(val) = raw_impact {
        let lower = val.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "low" | "medium" | "high") {
            return lower;
        }
    }
    let combined = format!("{name} {command}").to_ascii_lowercase();
    if combined.contains("steam")
        || combined.contains("discord")
        || combined.contains("spotify")
        || combined.contains("teams")
        || combined.contains("epicgames")
        || combined.contains("adobe")
    {
        "high".to_string()
    } else if combined.contains("securityhealth") || combined.contains("systray") {
        "low".to_string()
    } else {
        "medium".to_string()
    }
}

pub fn approved_registry_path_for_location(location: &str) -> &'static str {
    let lower = location.to_ascii_lowercase();
    if lower.contains("hklm") && lower.contains("wow6432node") {
        HKLM_APPROVED_RUN32
    } else if lower.contains("hklm") && (lower.contains("startupfolder") || lower.contains("common"))
    {
        HKLM_APPROVED_FOLDER
    } else if lower.contains("hklm") {
        HKLM_APPROVED_RUN
    } else if lower.contains("startupfolder") || lower.contains("startup") && !lower.contains("run")
    {
        HKCU_APPROVED_FOLDER
    } else {
        HKCU_APPROVED_RUN
    }
}

/// Parses PowerShell JSON output from startup inspection into `Vec<StartupItem>`.
pub fn parse_startup_json(json_str: &str) -> Result<Vec<StartupItem>, String> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return Ok(Vec::new());
    }

    let raw_items: Vec<RawStartupItem> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed)
            .map_err(|e| format!("Failed to parse startup JSON array: {e}"))?
    } else if trimmed.starts_with('{') {
        let single: RawStartupItem = serde_json::from_str(trimmed)
            .map_err(|e| format!("Failed to parse startup JSON object: {e}"))?;
        vec![single]
    } else {
        return Err("Unexpected startup JSON payload (expected object or array)".to_string());
    };

    let mut items = Vec::with_capacity(raw_items.len());
    for raw in raw_items {
        let name = raw.name.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let location = if raw.location.trim().is_empty() {
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string()
        } else {
            raw.location.trim().to_string()
        };
        let command = raw.command.trim().to_string();
        let id = raw
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| make_startup_id(&location, &name));
        let publisher = raw.publisher.and_then(|p| {
            let t = p.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        });
        let is_protected =
            raw.is_protected.unwrap_or(false) || is_protected_startup_item(&name, &command);
        let impact_estimate = infer_impact(&name, &command, raw.impact_estimate.as_deref());
        let signature_status = parse_signature_status(raw.signature_status.as_deref());

        items.push(StartupItem {
            id,
            name,
            command,
            location,
            publisher,
            enabled: raw.enabled,
            impact_estimate,
            signature_status,
            is_protected,
        });
    }

    Ok(items)
}

fn build_simulation_startup_items() -> Vec<StartupItem> {
    vec![
        StartupItem {
            id: "st-steam".to_string(),
            name: "Steam".to_string(),
            command: "\"C:\\Program Files (x86)\\Steam\\steam.exe\" -silent".to_string(),
            location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            publisher: Some("Valve Corporation".to_string()),
            enabled: true,
            impact_estimate: "high".to_string(),
            signature_status: SignatureStatus::SignedValid,
            is_protected: false,
        },
        StartupItem {
            id: "st-discord".to_string(),
            name: "Discord".to_string(),
            command: "\"C:\\Users\\User\\AppData\\Local\\Discord\\Update.exe\" --processStart Discord.exe".to_string(),
            location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            publisher: Some("Discord Inc.".to_string()),
            enabled: true,
            impact_estimate: "high".to_string(),
            signature_status: SignatureStatus::SignedValid,
            is_protected: false,
        },
        StartupItem {
            id: "st-onedrive".to_string(),
            name: "OneDrive".to_string(),
            command: "\"C:\\Users\\User\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background".to_string(),
            location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            publisher: Some("Microsoft Corporation".to_string()),
            enabled: true,
            impact_estimate: "medium".to_string(),
            signature_status: SignatureStatus::SignedValid,
            is_protected: false,
        },
        StartupItem {
            id: "st-securityhealth".to_string(),
            name: "SecurityHealth".to_string(),
            command: "%windir%\\system32\\SecurityHealthSystray.exe".to_string(),
            location: "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            publisher: Some("Microsoft Corporation".to_string()),
            enabled: true,
            impact_estimate: "low".to_string(),
            signature_status: SignatureStatus::SignedValid,
            is_protected: true,
        },
    ]
}

/// Lists Windows startup items (`Run`, `StartupApproved\Run`, Startup folders)
/// on Windows, or returns realistic simulation entries on non-Windows hosts.
pub fn list_startup_items(runner: &dyn CommandRunner) -> Vec<StartupItem> {
    if !runner.is_windows() {
        return build_simulation_startup_items();
    }

    match runner.run_program(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", PS_LIST_STARTUP_CMD],
        &[],
    ) {
        Ok(out) if out.exit_code == 0 => parse_startup_json(&out.stdout).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Non-destructively toggles a startup item via `StartupApproved\Run` using
/// `env_vars` (`CS_STARTUP_NAME`, `CS_STARTUP_PATH`). Never deletes Run keys,
/// and strictly rejects protected security items.
pub fn toggle_startup_item(
    item_id: &str,
    items: &[StartupItem],
    enabled: bool,
    runner: &dyn CommandRunner,
    dry_run: bool,
) -> Result<(StartupItem, RollbackChange), String> {
    let item = items
        .iter()
        .find(|i| i.id == item_id)
        .ok_or_else(|| format!("Startup item '{}' not found", item_id))?;

    if item.is_protected || is_protected_startup_item(&item.name, &item.command) {
        return Err(format!(
            "Protected startup item '{}' cannot be modified",
            item.name
        ));
    }

    validate_safe_identifier(&item.name)?;

    let approved_path = approved_registry_path_for_location(&item.location);
    let previous_state = if item.enabled {
        "enabled".to_string()
    } else {
        "disabled".to_string()
    };
    let new_state = if enabled {
        "enabled".to_string()
    } else {
        "disabled".to_string()
    };

    if !dry_run && runner.is_windows() {
        let enabled_flag = if enabled { "1" } else { "0" };
        let output = runner.run_program(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", PS_TOGGLE_STARTUP_CMD],
            &[
                ("CS_STARTUP_NAME", item.name.as_str()),
                ("CS_STARTUP_PATH", approved_path),
                ("CS_STARTUP_ENABLED", enabled_flag),
            ],
        )?;
        if output.exit_code != 0 {
            return Err(format!(
                "Failed to toggle startup item '{}': {}",
                item.name,
                output.stderr.trim()
            ));
        }
    }

    let mut updated = item.clone();
    updated.enabled = enabled;

    let change = RollbackChange {
        id: format!("chg-{}", Uuid::new_v4()),
        kind: RollbackChangeKind::StartupItem,
        target: item.name.clone(),
        display_name: item.name.clone(),
        previous_state,
        new_state,
        revert_command_hint: Some(format!(
            "Update '{}' in '{}' back to {}",
            item.name,
            approved_path,
            if item.enabled { "enabled" } else { "disabled" }
        )),
        reversible: true,
    };

    Ok((updated, change))
}
