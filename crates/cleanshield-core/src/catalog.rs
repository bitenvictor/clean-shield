use crate::models::{CleanerTier, DebloatProfile, RiskLevel, ThreatSeverity};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

const PROTECTED_APPS_JSON: &str = include_str!("../../../catalogs/protected_apps.json");
const BLOATWARE_APPS_JSON: &str = include_str!("../../../catalogs/bloatware_apps.json");
const SERVICES_TELEMETRY_JSON: &str = include_str!("../../../catalogs/services_telemetry.json");
const CLEANER_TARGETS_JSON: &str = include_str!("../../../catalogs/cleaner_targets.json");
const IOC_RULES_OBF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ioc_rules.obf.bin"));
const IOC_XOR_KEY: &[u8; 32] = b"CleanShield-IoC-Mask-v0.1.1-Key!";

#[cfg(test)]
pub(crate) fn raw_obfuscated_ioc_bytes() -> &'static [u8] {
    IOC_RULES_OBF
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtectedAppEntry {
    pub id: String,
    pub package_pattern: String,
    pub reason_pt: String,
    pub reason_en: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BloatwareAppEntry {
    pub id: String,
    pub package_pattern: String,
    pub display_name: String,
    pub category: String,
    pub risk_level: RiskLevel,
    pub default_profile: DebloatProfile,
    pub description_pt: String,
    pub description_en: String,
    pub estimated_ram_mb: u32,
    pub winget_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ServiceTelemetryKind {
    Service,
    Task,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceTelemetryEntry {
    pub id: String,
    pub kind: ServiceTelemetryKind,
    pub name: String,
    pub display_name: String,
    pub profile: DebloatProfile,
    pub risk_level: RiskLevel,
    pub recommended_startup_type: String,
    pub description_pt: String,
    pub description_en: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanerSpecialAction {
    None,
    WindowsUpdate,
    RecycleBin,
    Dism,
}

impl CleanerSpecialAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::WindowsUpdate => "windows_update",
            Self::RecycleBin => "recycle_bin",
            Self::Dism => "dism",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanerTargetEntry {
    pub id: String,
    pub name_pt: String,
    pub name_en: String,
    pub description_pt: String,
    pub description_en: String,
    pub tier: CleanerTier,
    pub category: String,
    pub paths: Vec<String>,
    pub special_action: CleanerSpecialAction,
    pub preserves_note_pt: String,
    pub preserves_note_en: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IocHashEntry {
    pub sha256: String,
    pub name: String,
    pub family: String,
    pub severity: ThreatSeverity,
    pub description_pt: String,
    pub description_en: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum IocHeuristicMatchType {
    Regex,
    Substring,
    PathRegex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IocHeuristicRule {
    pub id: String,
    pub name: String,
    pub match_type: IocHeuristicMatchType,
    pub pattern: String,
    pub case_insensitive: bool,
    pub severity: ThreatSeverity,
    pub category: String,
    pub description_pt: String,
    pub description_en: String,
    pub target_scopes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IocCatalog {
    pub hashes: Vec<IocHashEntry>,
    pub heuristics: Vec<IocHeuristicRule>,
}

#[derive(Debug, Clone)]
pub struct Catalogs {
    pub protected_apps: Vec<ProtectedAppEntry>,
    pub bloatware_apps: Vec<BloatwareAppEntry>,
    pub services_telemetry: Vec<ServiceTelemetryEntry>,
    pub cleaner_targets: Vec<CleanerTargetEntry>,
    pub ioc_rules: IocCatalog,
}

static EMBEDDED_CATALOGS: OnceLock<Catalogs> = OnceLock::new();

impl Catalogs {
    pub fn load() -> Result<Self, String> {
        Ok(Self {
            protected_apps: load_protected_apps()?,
            bloatware_apps: load_bloatware_apps()?,
            services_telemetry: load_services_telemetry()?,
            cleaner_targets: load_cleaner_targets()?,
            ioc_rules: load_ioc_rules()?,
        })
    }

    pub fn global() -> &'static Self {
        EMBEDDED_CATALOGS.get_or_init(|| {
            Self::load().expect("embedded CleanShield JSON catalogs must be valid")
        })
    }

    pub fn find_protected_match(&self, package_name: &str) -> Option<&ProtectedAppEntry> {
        let pkg = package_name.trim().to_ascii_lowercase();
        if pkg.is_empty() {
            return None;
        }
        self.protected_apps
            .iter()
            .find(|entry| pattern_matches_package(&pkg, &entry.package_pattern))
    }

    pub fn is_protected_package(&self, package_name: &str) -> bool {
        self.find_protected_match(package_name).is_some()
    }

    pub fn find_bloatware_match(&self, package_name: &str) -> Option<&BloatwareAppEntry> {
        let pkg = package_name.trim().to_ascii_lowercase();
        if pkg.is_empty() {
            return None;
        }
        self.bloatware_apps
            .iter()
            .find(|entry| pattern_matches_package(&pkg, &entry.package_pattern))
    }
}

fn pattern_matches_package(pkg_lower: &str, pattern: &str) -> bool {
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
    // Microsoft.EdgeWebView matches Microsoft.EdgeWebView2 variants as well
    if pat == "microsoft.edgewebview" && pkg_lower.starts_with("microsoft.edgewebview") {
        return true;
    }
    false
}

pub fn load_protected_apps() -> Result<Vec<ProtectedAppEntry>, String> {
    serde_json::from_str(PROTECTED_APPS_JSON)
        .map_err(|e| format!("Failed to parse protected_apps.json: {e}"))
}

pub fn load_bloatware_apps() -> Result<Vec<BloatwareAppEntry>, String> {
    serde_json::from_str(BLOATWARE_APPS_JSON)
        .map_err(|e| format!("Failed to parse bloatware_apps.json: {e}"))
}

pub fn load_services_telemetry() -> Result<Vec<ServiceTelemetryEntry>, String> {
    serde_json::from_str(SERVICES_TELEMETRY_JSON)
        .map_err(|e| format!("Failed to parse services_telemetry.json: {e}"))
}

pub fn load_cleaner_targets() -> Result<Vec<CleanerTargetEntry>, String> {
    serde_json::from_str(CLEANER_TARGETS_JSON)
        .map_err(|e| format!("Failed to parse cleaner_targets.json: {e}"))
}

pub fn load_ioc_rules() -> Result<IocCatalog, String> {
    let decoded: Vec<u8> = IOC_RULES_OBF
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ IOC_XOR_KEY[i % IOC_XOR_KEY.len()])
        .collect();
    serde_json::from_slice(&decoded).map_err(|e| format!("Failed to parse obfuscated ioc_rules: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::RegexBuilder;

    #[test]
    fn obfuscated_ioc_blob_contains_no_plaintext_signatures() {
        let raw_lower = String::from_utf8_lossy(raw_obfuscated_ioc_bytes()).to_ascii_lowercase();
        assert!(!raw_lower.contains("mimikatz"));
        assert!(!raw_lower.contains("xmrig"));
        assert!(!raw_lower.contains("stratum+tcp"));
        assert!(!raw_lower.contains("sekurlsa"));
        assert!(!raw_lower.contains("eicar-standard"));
        let decoded = load_ioc_rules().expect("obfuscated ioc rules should decode cleanly");
        assert!(decoded.heuristics.len() >= 10);
    }

    #[test]
    fn all_embedded_catalogs_parse_cleanly() {
        let catalogs = Catalogs::load().expect("catalogs should parse cleanly");
        assert!(catalogs.protected_apps.len() >= 20);
        assert!(catalogs.bloatware_apps.len() >= 25);
        assert!(catalogs.services_telemetry.len() >= 18);
        assert!(catalogs.cleaner_targets.len() >= 20);
        assert!(!catalogs.ioc_rules.hashes.is_empty());
        assert!(catalogs.ioc_rules.heuristics.len() >= 10);
    }

    #[test]
    fn critical_system_packages_are_protected_and_cortana_is_not() {
        let catalogs = Catalogs::global();

        assert!(catalogs.is_protected_package("Microsoft.WindowsStore"));
        assert!(catalogs.is_protected_package("Microsoft.WindowsStore_22409.1401.6.0_x64__8wekyb3d8bbwe"));
        assert!(catalogs.is_protected_package("Microsoft.SecHealthUI"));
        assert!(catalogs.is_protected_package("Microsoft.EdgeWebView"));
        assert!(catalogs.is_protected_package("Microsoft.EdgeWebView2"));
        assert!(catalogs.is_protected_package("Microsoft.DesktopAppInstaller"));
        assert!(catalogs.is_protected_package("Microsoft.VCLibs.140.00"));
        assert!(catalogs.is_protected_package("Microsoft.UI.Xaml.2.8"));
        assert!(catalogs.is_protected_package("Microsoft.NET.Native.Framework.2.2"));

        // Cortana must NOT be protected
        assert!(!catalogs.is_protected_package("Microsoft.549981C3F5F10"));
        assert!(!catalogs.is_protected_package("Microsoft.Windows.Cortana"));

        // No bloatware app should accidentally collide with protected rules
        for bloat in &catalogs.bloatware_apps {
            assert!(
                !catalogs.is_protected_package(&bloat.package_pattern),
                "Bloatware `{}` unexpectedly matched protected list!",
                bloat.package_pattern
            );
        }
    }

    #[test]
    fn ioc_rules_contain_eicar_and_valid_regexes() {
        let catalogs = Catalogs::global();
        let eicar_sha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        assert!(catalogs
            .ioc_rules
            .hashes
            .iter()
            .any(|h| h.sha256.eq_ignore_ascii_case(eicar_sha)));

        for rule in &catalogs.ioc_rules.heuristics {
            if matches!(
                rule.match_type,
                IocHeuristicMatchType::Regex | IocHeuristicMatchType::PathRegex
            ) {
                let built = RegexBuilder::new(&rule.pattern)
                    .case_insensitive(rule.case_insensitive)
                    .build();
                assert!(
                    built.is_ok(),
                    "Heuristic rule `{}` failed regex compilation: {:?}",
                    rule.id,
                    built.err()
                );
            }
        }
    }
}
