use crate::catalog::{BloatwareAppEntry, Catalogs, ProtectedAppEntry};
use crate::models::{
    DebloatProfile, RiskLevel, RollbackChange, RollbackChangeKind, UwpAction, UwpActionSelection,
    UwpAppInfo,
};
use crate::platform::{validate_safe_identifier, CommandRunner};
use serde::Deserialize;
use std::collections::HashSet;
use uuid::Uuid;

/// Hard-coded protected critical Windows package patterns.
/// Kept in addition to `Catalogs::global().is_protected_package` as defense-in-depth.
pub const HARDCODED_PROTECTED_PATTERNS: &[&str] = &[
    "Microsoft.WindowsStore",
    "Microsoft.SecHealthUI",
    "Microsoft.WindowsDefender",
    "Microsoft.DesktopAppInstaller",
    "Microsoft.EdgeWebView",
    "Microsoft.WebView2",
    "Microsoft.Windows.ShellExperienceHost",
    "Microsoft.Windows.StartMenuExperienceHost",
    "Microsoft.VCLibs",
    "Microsoft.UI.Xaml",
    "Microsoft.NET.Native",
    "Microsoft.StorePurchaseApp",
    "Microsoft.AAD.BrokerPlugin",
    "Microsoft.AccountsControl",
    "Microsoft.Windows.Search",
    "Microsoft.WindowsAppRuntime",
];

const PS_LIST_APPX_CMD: &str = "Get-AppxPackage | Select-Object Name, PackageFullName, PackageFamilyName, Publisher, Version, NonRemovable | ConvertTo-Json -Compress";

const PS_LIST_BG_DISABLED_CMD: &str = "$base = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications'; if (Test-Path $base) { Get-ChildItem -Path $base -ErrorAction SilentlyContinue | ForEach-Object { $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue; if ($p -and ($p.Disabled -eq 1 -or $p.DisabledByUser -eq 1)) { $_.PSChildName } } | ConvertTo-Json -Compress }";

const PS_DISABLE_BG_CMD: &str = "$target = $env:CS_PKG_NAME; $pkg = Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $target -or $_.PackageFullName -eq $target -or $_.PackageFamilyName -eq $target } | Select-Object -First 1; $keyName = if ($pkg -and $pkg.PackageFamilyName) { $pkg.PackageFamilyName } else { $target }; $path = \"HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications\\$keyName\"; New-Item -Path $path -Force | Out-Null; New-ItemProperty -Path $path -Name 'GlobalUserDisabled' -Value 1 -PropertyType DWord -Force | Out-Null; New-ItemProperty -Path $path -Name 'Disabled' -Value 1 -PropertyType DWord -Force | Out-Null; New-ItemProperty -Path $path -Name 'DisabledByUser' -Value 1 -PropertyType DWord -Force | Out-Null";

const PS_UNINSTALL_APPX_CMD: &str = "$target = $env:CS_PKG_NAME; $pkgs = Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $target -or $_.PackageFullName -eq $target -or $_.PackageFamilyName -eq $target }; if (-not $pkgs) { $pkgs = Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq $target -or $_.PackageFullName -eq $target -or $_.PackageFamilyName -eq $target } }; foreach ($p in $pkgs) { try { Remove-AppxPackage -Package $p.PackageFullName -AllUsers -ErrorAction Stop } catch { Remove-AppxPackage -Package $p.PackageFullName -ErrorAction Stop } }; Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq $target -or $_.PackageName -eq $target } | ForEach-Object { Remove-AppxProvisionedPackage -Online -PackageName $_.PackageName -ErrorAction SilentlyContinue | Out-Null }";

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum FlexibleVersion {
    String(String),
    Object {
        #[serde(alias = "Major", default)]
        major: u64,
        #[serde(alias = "Minor", default)]
        minor: u64,
        #[serde(alias = "Build", default)]
        build: u64,
        #[serde(alias = "Revision", default)]
        revision: u64,
    },
}

impl FlexibleVersion {
    fn as_opt_string(&self) -> Option<String> {
        match self {
            Self::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            Self::Object {
                major,
                minor,
                build,
                revision,
            } => Some(format!("{major}.{minor}.{build}.{revision}")),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawAppxPackage {
    #[serde(alias = "Name", alias = "name", default)]
    name: String,
    #[serde(alias = "PackageFullName", alias = "packageFullName", default)]
    package_full_name: Option<String>,
    #[serde(alias = "PackageFamilyName", alias = "packageFamilyName", default)]
    package_family_name: Option<String>,
    #[serde(alias = "Publisher", alias = "publisher", default)]
    publisher: Option<String>,
    #[serde(alias = "Version", alias = "version", default)]
    version: Option<FlexibleVersion>,
    #[serde(alias = "NonRemovable", alias = "nonRemovable", default)]
    non_removable: Option<bool>,
}

fn pattern_matches(pkg_lower: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if pat.ends_with('*') {
        let prefix = pat.trim_end_matches('*');
        return pkg_lower.starts_with(prefix);
    }
    if pkg_lower == pat {
        return true;
    }
    if pkg_lower.starts_with(&format!("{pat}.")) || pkg_lower.starts_with(&format!("{pat}_")) {
        return true;
    }
    if pat == "microsoft.edgewebview" && pkg_lower.starts_with("microsoft.edgewebview") {
        return true;
    }
    false
}

/// Checks only the hard-coded critical Windows protection guard.
pub fn is_hardcoded_protected_package(package_name: &str) -> bool {
    let pkg = package_name.trim().to_ascii_lowercase();
    if pkg.is_empty() {
        return false;
    }
    HARDCODED_PROTECTED_PATTERNS
        .iter()
        .any(|pat| pattern_matches(&pkg, pat))
}

/// Returns `true` if `package_name` matches EITHER the hard-coded critical guard
/// OR `Catalogs::global().is_protected_package`.
pub fn is_protected_package(package_name: &str) -> bool {
    let trimmed = package_name.trim();
    if trimmed.is_empty() {
        return false;
    }
    is_hardcoded_protected_package(trimmed) || Catalogs::global().is_protected_package(trimmed)
}

fn clean_opt_str(val: Option<String>) -> Option<String> {
    val.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn humanize_package_name(package_name: &str) -> String {
    let trimmed = package_name.trim();
    if let Some(rest) = trimmed.strip_prefix("Microsoft.Windows.") {
        return rest.to_string();
    }
    if let Some(rest) = trimmed.strip_prefix("Microsoft.") {
        return rest.to_string();
    }
    trimmed.to_string()
}

fn build_protected_uwp_info(
    raw: &RawAppxPackage,
    catalog_match: Option<&ProtectedAppEntry>,
    bg_disabled: bool,
) -> UwpAppInfo {
    let pkg_name = raw.name.trim().to_string();
    let (id, reason_pt, reason_en) = if let Some(entry) = catalog_match {
        (
            entry.id.clone(),
            entry.reason_pt.clone(),
            entry.reason_en.clone(),
        )
    } else {
        (
            format!("prot-{}", pkg_name.to_ascii_lowercase().replace('.', "-")),
            "Componente crítico protegido do Windows; não pode ser removido ou modificado."
                .to_string(),
            "Protected critical Windows component; cannot be removed or modified.".to_string(),
        )
    };

    UwpAppInfo {
        id,
        package_name: pkg_name.clone(),
        package_full_name: clean_opt_str(raw.package_full_name.clone()),
        display_name: humanize_package_name(&pkg_name),
        publisher: clean_opt_str(raw.publisher.clone()),
        version: raw.version.as_ref().and_then(FlexibleVersion::as_opt_string),
        category: "System Core".to_string(),
        risk_level: RiskLevel::Protected,
        recommended_profile: None,
        is_protected: true,
        protected_reason_pt: Some(reason_pt.clone()),
        protected_reason_en: Some(reason_en.clone()),
        description_pt: reason_pt,
        description_en: reason_en,
        estimated_ram_mb: 0,
        installed: true,
        background_disabled: bg_disabled,
        winget_id: None,
    }
}

fn build_bloatware_uwp_info(
    raw: &RawAppxPackage,
    entry: &BloatwareAppEntry,
    bg_disabled: bool,
    version: Option<String>,
) -> UwpAppInfo {
    UwpAppInfo {
        id: entry.id.clone(),
        package_name: raw.name.trim().to_string(),
        package_full_name: clean_opt_str(raw.package_full_name.clone()),
        display_name: entry.display_name.clone(),
        publisher: clean_opt_str(raw.publisher.clone()),
        version,
        category: entry.category.clone(),
        risk_level: entry.risk_level,
        recommended_profile: Some(entry.default_profile),
        is_protected: false,
        protected_reason_pt: None,
        protected_reason_en: None,
        description_pt: entry.description_pt.clone(),
        description_en: entry.description_en.clone(),
        estimated_ram_mb: entry.estimated_ram_mb,
        installed: true,
        background_disabled: bg_disabled,
        winget_id: entry.winget_id.clone(),
    }
}

fn parse_raw_appx_list(json_str: &str) -> Result<Vec<RawAppxPackage>, String> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<RawAppxPackage>>(trimmed)
            .map_err(|e| format!("Failed to parse AppxPackage JSON array: {e}"))
    } else if trimmed.starts_with('{') {
        let single = serde_json::from_str::<RawAppxPackage>(trimmed)
            .map_err(|e| format!("Failed to parse AppxPackage JSON object: {e}"))?;
        Ok(vec![single])
    } else {
        Err("Unexpected AppxPackage JSON payload (expected object or array)".to_string())
    }
}

fn parse_bg_disabled_keys(json_str: &str) -> HashSet<String> {
    let mut keys = HashSet::new();
    let trimmed = json_str.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return keys;
    }

    if let Ok(arr) = serde_json::from_str::<Vec<String>>(trimmed) {
        for item in arr {
            let k = item.trim().to_ascii_lowercase();
            if !k.is_empty() {
                keys.insert(k);
            }
        }
        return keys;
    }

    if let Ok(single) = serde_json::from_str::<String>(trimmed) {
        let k = single.trim().to_ascii_lowercase();
        if !k.is_empty() {
            keys.insert(k);
        }
        return keys;
    }

    for line in trimmed.lines() {
        let k = line.trim().trim_matches('"').to_ascii_lowercase();
        if !k.is_empty() {
            keys.insert(k);
        }
    }
    keys
}

/// Parses `Get-AppxPackage ... | ConvertTo-Json -Compress` output and merges
/// installed packages against `protected_apps.json`, the hard-coded guard, and
/// `bloatware_apps.json`.
pub fn parse_appx_json(json_str: &str) -> Result<Vec<UwpAppInfo>, String> {
    parse_appx_json_with_background(json_str, &HashSet::new())
}

fn parse_appx_json_with_background(
    json_str: &str,
    disabled_bg_keys: &HashSet<String>,
) -> Result<Vec<UwpAppInfo>, String> {
    let raw_list = parse_raw_appx_list(json_str)?;
    let catalogs = Catalogs::global();
    let mut apps = Vec::with_capacity(raw_list.len());

    for raw in raw_list {
        let pkg_name = raw.name.trim();
        if pkg_name.is_empty() {
            continue;
        }

        let family_lower = raw
            .package_family_name
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let full_lower = raw
            .package_full_name
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let name_lower = pkg_name.to_ascii_lowercase();

        let bg_disabled = (!family_lower.is_empty() && disabled_bg_keys.contains(&family_lower))
            || (!full_lower.is_empty() && disabled_bg_keys.contains(&full_lower))
            || disabled_bg_keys.contains(&name_lower);

        let version = raw.version.as_ref().and_then(FlexibleVersion::as_opt_string);

        if is_protected_package(pkg_name)
            || raw
                .package_full_name
                .as_deref()
                .map(is_protected_package)
                .unwrap_or(false)
        {
            let prot_match = catalogs
                .find_protected_match(pkg_name)
                .or_else(|| raw.package_full_name.as_deref().and_then(|f| catalogs.find_protected_match(f)));
            apps.push(build_protected_uwp_info(&raw, prot_match, bg_disabled));
        } else if let Some(bloat_entry) = catalogs.find_bloatware_match(pkg_name) {
            apps.push(build_bloatware_uwp_info(
                &raw,
                bloat_entry,
                bg_disabled,
                version,
            ));
        } else if raw.non_removable.unwrap_or(false) {
            apps.push(UwpAppInfo {
                id: format!("prot-{}", name_lower.replace('.', "-")),
                package_name: pkg_name.to_string(),
                package_full_name: clean_opt_str(raw.package_full_name.clone()),
                display_name: humanize_package_name(pkg_name),
                publisher: clean_opt_str(raw.publisher.clone()),
                version,
                category: "System Core".to_string(),
                risk_level: RiskLevel::Protected,
                recommended_profile: None,
                is_protected: true,
                protected_reason_pt: Some(
                    "Pacote marcado como NonRemovable pelo Windows.".to_string(),
                ),
                protected_reason_en: Some(
                    "System package marked NonRemovable by Windows.".to_string(),
                ),
                description_pt: "Componente protegido do sistema (NonRemovable).".to_string(),
                description_en: "Protected Windows system package (NonRemovable).".to_string(),
                estimated_ram_mb: 0,
                installed: true,
                background_disabled: bg_disabled,
                winget_id: None,
            });
        } else {
            apps.push(UwpAppInfo {
                id: format!("uwp-{}", name_lower.replace('.', "-")),
                package_name: pkg_name.to_string(),
                package_full_name: clean_opt_str(raw.package_full_name.clone()),
                display_name: humanize_package_name(pkg_name),
                publisher: clean_opt_str(raw.publisher.clone()),
                version,
                category: "Installed Apps".to_string(),
                risk_level: RiskLevel::Moderate,
                recommended_profile: None,
                is_protected: false,
                protected_reason_pt: None,
                protected_reason_en: None,
                description_pt: "Aplicativo da Microsoft Store instalado no sistema.".to_string(),
                description_en: "Installed Microsoft Store application.".to_string(),
                estimated_ram_mb: 0,
                installed: true,
                background_disabled: bg_disabled,
                winget_id: None,
            });
        }
    }

    Ok(apps)
}

fn build_simulation_uwp_apps() -> Vec<UwpAppInfo> {
    let catalogs = Catalogs::global();
    let mut apps = Vec::with_capacity(
        catalogs.protected_apps.len() + catalogs.bloatware_apps.len(),
    );

    for prot in &catalogs.protected_apps {
        apps.push(UwpAppInfo {
            id: prot.id.clone(),
            package_name: prot.package_pattern.clone(),
            package_full_name: Some(format!(
                "{}_1.0.0.0_x64__8wekyb3d8bbwe",
                prot.package_pattern
            )),
            display_name: humanize_package_name(&prot.package_pattern),
            publisher: Some("Microsoft Corporation".to_string()),
            version: Some("1.0.0.0".to_string()),
            category: "System Core".to_string(),
            risk_level: RiskLevel::Protected,
            recommended_profile: None,
            is_protected: true,
            protected_reason_pt: Some(prot.reason_pt.clone()),
            protected_reason_en: Some(prot.reason_en.clone()),
            description_pt: prot.reason_pt.clone(),
            description_en: prot.reason_en.clone(),
            estimated_ram_mb: 0,
            installed: true,
            background_disabled: false,
            winget_id: None,
        });
    }

    for bloat in &catalogs.bloatware_apps {
        apps.push(UwpAppInfo {
            id: bloat.id.clone(),
            package_name: bloat.package_pattern.clone(),
            package_full_name: Some(format!(
                "{}_1.0.0.0_x64__8wekyb3d8bbwe",
                bloat.package_pattern
            )),
            display_name: bloat.display_name.clone(),
            publisher: Some(if bloat.package_pattern.starts_with("Clipchamp") {
                "Clipchamp".to_string()
            } else {
                "Microsoft Corporation".to_string()
            }),
            version: Some("1.0.0.0".to_string()),
            category: bloat.category.clone(),
            risk_level: bloat.risk_level,
            recommended_profile: Some(bloat.default_profile),
            is_protected: false,
            protected_reason_pt: None,
            protected_reason_en: None,
            description_pt: bloat.description_pt.clone(),
            description_en: bloat.description_en.clone(),
            estimated_ram_mb: bloat.estimated_ram_mb,
            installed: true,
            background_disabled: false,
            winget_id: bloat.winget_id.clone(),
        });
    }

    apps
}

/// Lists UWP/Appx packages on Windows (via PowerShell + registry) or returns
/// curated simulation entries on non-Windows hosts.
pub fn list_uwp_apps(runner: &dyn CommandRunner) -> Vec<UwpAppInfo> {
    if !runner.is_windows() {
        return build_simulation_uwp_apps();
    }

    let bg_keys = match runner.run_program(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", PS_LIST_BG_DISABLED_CMD],
        &[],
    ) {
        Ok(out) if out.exit_code == 0 => parse_bg_disabled_keys(&out.stdout),
        _ => HashSet::new(),
    };

    match runner.run_program(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", PS_LIST_APPX_CMD],
        &[],
    ) {
        Ok(out) if out.exit_code == 0 => {
            parse_appx_json_with_background(&out.stdout, &bg_keys).unwrap_or_default()
        }
        _ => Vec::new(),
    }
}

/// Applies a UWP action (`DisableBackground` or `Uninstall`) to a package.
/// Always validates identifier safety and strictly blocks protected packages.
pub fn apply_uwp_action(
    selection: &UwpActionSelection,
    app_meta: Option<&UwpAppInfo>,
    runner: &dyn CommandRunner,
    dry_run: bool,
) -> Result<RollbackChange, String> {
    validate_safe_identifier(&selection.package_name)?;

    if is_protected_package(&selection.package_name)
        || app_meta.map(|m| m.is_protected).unwrap_or(false)
    {
        return Err(format!(
            "Protected Windows component '{}' cannot be modified",
            selection.package_name
        ));
    }

    let catalog_match = Catalogs::global().find_bloatware_match(&selection.package_name);
    let display_name = app_meta
        .map(|m| m.display_name.clone())
        .or_else(|| catalog_match.map(|b| b.display_name.clone()))
        .unwrap_or_else(|| selection.package_name.clone());

    match selection.action {
        UwpAction::DisableBackground => {
            let previous_state = if app_meta.map(|m| m.background_disabled).unwrap_or(false) {
                "backgroundDisabled".to_string()
            } else {
                "backgroundEnabled".to_string()
            };

            if !dry_run && runner.is_windows() {
                let output = runner.run_program(
                    "powershell.exe",
                    &["-NoProfile", "-NonInteractive", "-Command", PS_DISABLE_BG_CMD],
                    &[("CS_PKG_NAME", selection.package_name.as_str())],
                )?;
                if output.exit_code != 0 {
                    return Err(format!(
                        "Failed to disable background execution for '{}': {}",
                        selection.package_name,
                        output.stderr.trim()
                    ));
                }
            }

            Ok(RollbackChange {
                id: format!("chg-{}", Uuid::new_v4()),
                kind: RollbackChangeKind::UwpApp,
                target: selection.package_name.clone(),
                display_name,
                previous_state,
                new_state: "backgroundDisabled".to_string(),
                revert_command_hint: Some(format!(
                    "Re-enable background execution for '{}' in HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications",
                    selection.package_name
                )),
                reversible: true,
            })
        }
        UwpAction::Uninstall => {
            let winget_id = app_meta
                .and_then(|m| m.winget_id.clone())
                .or_else(|| catalog_match.and_then(|b| b.winget_id.clone()));

            let revert_hint = winget_id.map(|id| format!("winget install {id}"));

            let previous_state = if app_meta.map(|m| m.installed).unwrap_or(true) {
                "installed".to_string()
            } else {
                "removed".to_string()
            };

            if !dry_run && runner.is_windows() {
                let output = runner.run_program(
                    "powershell.exe",
                    &["-NoProfile", "-NonInteractive", "-Command", PS_UNINSTALL_APPX_CMD],
                    &[("CS_PKG_NAME", selection.package_name.as_str())],
                )?;
                if output.exit_code != 0 {
                    return Err(format!(
                        "Failed to uninstall UWP package '{}': {}",
                        selection.package_name,
                        output.stderr.trim()
                    ));
                }
            }

            Ok(RollbackChange {
                id: format!("chg-{}", Uuid::new_v4()),
                kind: RollbackChangeKind::UwpApp,
                target: selection.package_name.clone(),
                display_name,
                previous_state,
                new_state: "removed".to_string(),
                revert_command_hint: revert_hint,
                reversible: false,
            })
        }
    }
}

/// Helper used by `services::select_items_for_profile` and tests to check whether
/// a `UwpAppInfo` matches a `DebloatProfile`.
pub(crate) fn app_matches_profile(app: &UwpAppInfo, profile: DebloatProfile) -> bool {
    app.installed
        && !app.is_protected
        && !is_protected_package(&app.package_name)
        && app
            .recommended_profile
            .map(|p| profile.includes(p))
            .unwrap_or(false)
}
