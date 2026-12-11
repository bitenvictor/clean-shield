use serde::{Deserialize, Serialize};

fn default_true() -> bool {
    true
}

// ============================================================================
// System & Telemetry DTOs
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemInfo {
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub architecture: String,
    pub cpu_brand: String,
    pub cpu_cores: usize,
    pub is_elevated: bool,
    pub is_simulation: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskInfo {
    pub name: String,
    pub mount_point: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub usage_percent: f64,
    pub is_removable: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessMemoryInfo {
    pub pid: u32,
    pub name: String,
    pub memory_bytes: u64,
    pub cpu_usage_percent: f32,
    pub exe_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemMetrics {
    pub collected_at: String,
    pub total_memory_bytes: u64,
    pub used_memory_bytes: u64,
    pub free_memory_bytes: u64,
    pub memory_usage_percent: f64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub cpu_usage_percent: f32,
    pub uptime_seconds: u64,
    pub process_count: usize,
    pub disks: Vec<DiskInfo>,
    pub top_memory_processes: Vec<ProcessMemoryInfo>,
    pub system_info: SystemInfo,
}

// ============================================================================
// Settings DTO
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub language: String,
    pub theme: String,
    pub dry_run: bool,
    pub virus_total_api_key: Option<String>,
    pub auto_restore_point: bool,
    pub quarantine_dir: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            language: "pt-BR".to_string(),
            theme: "dark".to_string(),
            dry_run: false,
            virus_total_api_key: None,
            auto_restore_point: true,
            quarantine_dir: None,
        }
    }
}

// ============================================================================
// Malware, Persistence & Quarantine DTOs
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ThreatSeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ThreatSource {
    Defender,
    Persistence,
    Heuristic,
    HashIoc,
    VirusTotal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SignatureStatus {
    SignedValid,
    SignedInvalid,
    Unsigned,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MalwareScanRequest {
    #[serde(default)]
    pub custom_paths: Vec<String>,
    #[serde(default = "default_true")]
    pub include_defender: bool,
    #[serde(default = "default_true")]
    pub include_persistence: bool,
    #[serde(default = "default_true")]
    pub include_heuristics: bool,
    #[serde(default = "default_true")]
    pub include_hash_iocs: bool,
    pub max_file_size_mb: Option<u64>,
    pub dry_run: Option<bool>,
}

impl Default for MalwareScanRequest {
    fn default() -> Self {
        Self {
            custom_paths: Vec::new(),
            include_defender: true,
            include_persistence: true,
            include_heuristics: true,
            include_hash_iocs: true,
            max_file_size_mb: Some(50),
            dry_run: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistenceItem {
    pub id: String,
    pub name: String,
    pub location: String,
    pub kind: String,
    pub command: String,
    pub executable_path: Option<String>,
    pub publisher: Option<String>,
    pub signature_status: SignatureStatus,
    pub sha256: Option<String>,
    pub suspicious: bool,
    pub suspicion_reasons: Vec<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatFinding {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: ThreatSeverity,
    pub source: ThreatSource,
    pub file_path: Option<String>,
    pub sha256: Option<String>,
    pub process_name: Option<String>,
    pub pid: Option<u32>,
    pub signature_status: Option<SignatureStatus>,
    pub rule_id: Option<String>,
    pub recommended_action: String,
    pub detected_at: String,
    pub quarantinable: bool,
    pub persistence_item_id: Option<String>,
    pub metadata: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MalwareScanReport {
    pub scan_id: String,
    pub started_at: String,
    pub completed_at: String,
    pub duration_ms: u64,
    pub simulated: bool,
    pub scanned_files: u64,
    pub scanned_paths: Vec<String>,
    pub defender_available: bool,
    pub defender_status_message: Option<String>,
    pub findings: Vec<ThreatFinding>,
    pub persistence_items: Vec<PersistenceItem>,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VirusTotalResult {
    pub sha256: String,
    pub found: bool,
    pub malicious_count: u32,
    pub suspicious_count: u32,
    pub harmless_count: u32,
    pub undetected_count: u32,
    pub total_engines: u32,
    pub popular_threat_label: Option<String>,
    pub permalink: String,
    pub last_analysis_date: Option<String>,
    pub simulated: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum QuarantineItemType {
    File,
    Persistence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineItem {
    pub id: String,
    pub item_type: QuarantineItemType,
    pub name: String,
    pub original_path: String,
    pub quarantine_path: String,
    pub sha256: Option<String>,
    pub size_bytes: u64,
    pub severity: ThreatSeverity,
    pub reason: String,
    pub source: ThreatSource,
    pub quarantined_at: String,
    pub original_location_meta: Option<String>,
    pub restorable: bool,
    pub simulated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuarantineActionResult {
    pub success: bool,
    pub item_id: String,
    pub action: String,
    pub message: String,
    pub item: Option<QuarantineItem>,
    pub simulated: bool,
}

// ============================================================================
// Cleaner DTOs
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CleanerTier {
    Default,
    Advanced,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanerScanItem {
    pub id: String,
    pub name_pt: String,
    pub name_en: String,
    pub description_pt: String,
    pub description_en: String,
    pub tier: CleanerTier,
    pub category: String,
    pub special_action: String,
    pub preserves_note_pt: String,
    pub preserves_note_en: String,
    pub resolved_paths: Vec<String>,
    pub file_count: u64,
    pub total_bytes: u64,
    pub selected_by_default: bool,
    pub requires_elevation: bool,
    pub accessible: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanerAnalysisReport {
    pub scan_id: String,
    pub analyzed_at: String,
    pub duration_ms: u64,
    pub simulated: bool,
    pub items: Vec<CleanerScanItem>,
    pub total_reclaimable_bytes: u64,
    pub default_reclaimable_bytes: u64,
    pub advanced_reclaimable_bytes: u64,
    pub total_file_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanerCleanRequest {
    #[serde(default)]
    pub target_ids: Vec<String>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default = "default_true")]
    pub create_restore_point: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedFileInfo {
    pub path: String,
    pub reason: String,
    pub target_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CleanerCleanResult {
    pub clean_id: String,
    pub completed_at: String,
    pub duration_ms: u64,
    pub dry_run: bool,
    pub simulated: bool,
    pub cleaned_target_ids: Vec<String>,
    pub deleted_files_count: u64,
    pub reclaimed_bytes: u64,
    pub skipped_files: Vec<SkippedFileInfo>,
    pub errors: Vec<String>,
    pub snapshot_id: Option<String>,
    pub restore_point_result: Option<RestorePointResult>,
}

// ============================================================================
// Debloat, Startup, Services & Telemetry DTOs
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RiskLevel {
    Safe,
    Moderate,
    Advanced,
    Protected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DebloatProfile {
    Conservative,
    Recommended,
    Aggressive,
}

impl DebloatProfile {
    /// Returns true if an item tagged with `item_profile` should be included
    /// when applying `self` profile.
    pub fn includes(self, item_profile: DebloatProfile) -> bool {
        item_profile <= self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum UwpAction {
    DisableBackground,
    Uninstall,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UwpAppInfo {
    pub id: String,
    pub package_name: String,
    pub package_full_name: Option<String>,
    pub display_name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub category: String,
    pub risk_level: RiskLevel,
    pub recommended_profile: Option<DebloatProfile>,
    pub is_protected: bool,
    pub protected_reason_pt: Option<String>,
    pub protected_reason_en: Option<String>,
    pub description_pt: String,
    pub description_en: String,
    pub estimated_ram_mb: u32,
    pub installed: bool,
    pub background_disabled: bool,
    pub winget_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupItem {
    pub id: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub publisher: Option<String>,
    pub enabled: bool,
    pub impact_estimate: String,
    pub signature_status: SignatureStatus,
    pub is_protected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceItem {
    pub id: String,
    pub name: String,
    pub display_name: String,
    pub status: String,
    pub startup_type: String,
    pub recommended_startup_type: String,
    pub profile: DebloatProfile,
    pub risk_level: RiskLevel,
    pub description_pt: String,
    pub description_en: String,
    pub exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryTaskItem {
    pub id: String,
    pub task_path: String,
    pub display_name: String,
    pub enabled: bool,
    pub state: String,
    pub profile: DebloatProfile,
    pub risk_level: RiskLevel,
    pub description_pt: String,
    pub description_en: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DebloatInventory {
    pub collected_at: String,
    pub simulated: bool,
    pub uwp_apps: Vec<UwpAppInfo>,
    pub startup_items: Vec<StartupItem>,
    pub services: Vec<ServiceItem>,
    pub telemetry_tasks: Vec<TelemetryTaskItem>,
    pub estimated_potential_ram_savings_mb: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UwpActionSelection {
    pub package_name: String,
    pub action: UwpAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DebloatApplyRequest {
    pub profile: Option<DebloatProfile>,
    #[serde(default)]
    pub uwp_actions: Vec<UwpActionSelection>,
    #[serde(default)]
    pub disable_service_names: Vec<String>,
    #[serde(default)]
    pub disable_task_paths: Vec<String>,
    #[serde(default)]
    pub disable_startup_ids: Vec<String>,
    #[serde(default = "default_true")]
    pub create_restore_point: bool,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DebloatActionResult {
    pub action_id: String,
    pub completed_at: String,
    pub dry_run: bool,
    pub simulated: bool,
    pub applied_count: usize,
    pub skipped_protected: Vec<String>,
    pub errors: Vec<String>,
    pub snapshot_id: Option<String>,
    pub restore_point_result: Option<RestorePointResult>,
    pub applied_changes: Vec<RollbackChange>,
}

// ============================================================================
// Safety, Rollback, Audit, Reports & QuickScan DTOs
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestorePointResult {
    pub success: bool,
    pub description: String,
    pub sequence_number: Option<u32>,
    pub created_at: String,
    pub simulated: bool,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RollbackChangeKind {
    ServiceStartup,
    ScheduledTask,
    RegistryValue,
    StartupItem,
    UwpApp,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackChange {
    pub id: String,
    pub kind: RollbackChangeKind,
    pub target: String,
    pub display_name: String,
    pub previous_state: String,
    pub new_state: String,
    pub revert_command_hint: Option<String>,
    pub reversible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackSnapshot {
    pub id: String,
    pub created_at: String,
    pub label: String,
    pub operation_type: String,
    pub changes: Vec<RollbackChange>,
    pub restored: bool,
    pub restored_at: Option<String>,
    pub simulated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackResult {
    pub snapshot_id: String,
    pub success: bool,
    pub restored_at: String,
    pub reverted_count: usize,
    pub failed_changes: Vec<String>,
    pub message: String,
    pub simulated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AuditLevel {
    Info,
    Warning,
    Success,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogEntry {
    pub id: String,
    pub timestamp: String,
    pub level: AuditLevel,
    pub module: String,
    pub action: String,
    pub details: String,
    pub dry_run: bool,
    pub simulated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ExportReportFormat {
    Html,
    Json,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReportRequest {
    pub format: ExportReportFormat,
    pub output_path: Option<String>,
    pub language: String,
    #[serde(default = "default_true")]
    pub include_malware: bool,
    #[serde(default = "default_true")]
    pub include_cleaner: bool,
    #[serde(default = "default_true")]
    pub include_debloat: bool,
    #[serde(default = "default_true")]
    pub include_audit_logs: bool,
    pub malware_report: Option<MalwareScanReport>,
    pub cleaner_report: Option<CleanerAnalysisReport>,
    pub debloat_inventory: Option<DebloatInventory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReportResult {
    pub success: bool,
    pub format: ExportReportFormat,
    pub file_path: String,
    pub size_bytes: u64,
    pub exported_at: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickScanPreview {
    pub preview_id: String,
    pub scanned_at: String,
    pub duration_ms: u64,
    pub simulated: bool,
    pub system_metrics: SystemMetrics,
    pub malware_report: MalwareScanReport,
    pub cleaner_report: CleanerAnalysisReport,
    pub recommended_bloatware: Vec<UwpAppInfo>,
    pub recommended_services: Vec<ServiceItem>,
    pub recommended_tasks: Vec<TelemetryTaskItem>,
    pub estimated_ram_recovery_mb: u32,
    pub estimated_disk_recovery_bytes: u64,
    pub threat_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickScanApplyRequest {
    #[serde(default)]
    pub clean_target_ids: Vec<String>,
    #[serde(default)]
    pub quarantine_finding_ids: Vec<String>,
    pub debloat_profile: Option<DebloatProfile>,
    #[serde(default)]
    pub uwp_package_names: Vec<String>,
    #[serde(default)]
    pub disable_service_names: Vec<String>,
    #[serde(default)]
    pub disable_task_paths: Vec<String>,
    #[serde(default = "default_true")]
    pub create_restore_point: bool,
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickScanApplyResult {
    pub apply_id: String,
    pub completed_at: String,
    pub dry_run: bool,
    pub simulated: bool,
    pub restore_point_result: Option<RestorePointResult>,
    pub quarantine_results: Vec<QuarantineActionResult>,
    pub clean_result: Option<CleanerCleanResult>,
    pub debloat_result: Option<DebloatActionResult>,
    pub snapshot_id: Option<String>,
    pub errors: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camel_case_serialization_matches_ts_contract() {
        let settings = AppSettings::default();
        let json = serde_json::to_string(&settings).expect("serialize settings");
        assert!(json.contains("\"dryRun\":false"));
        assert!(json.contains("\"autoRestorePoint\":true"));
        assert!(json.contains("\"virusTotalApiKey\":null"));
        assert!(json.contains("\"quarantineDir\":null"));
        assert!(json.contains("\"language\":\"pt-BR\""));
        assert!(json.contains("\"theme\":\"dark\""));

        assert_eq!(
            serde_json::to_string(&ThreatSeverity::Critical).unwrap(),
            "\"critical\""
        );
        assert_eq!(
            serde_json::to_string(&ThreatSource::HashIoc).unwrap(),
            "\"hashIoc\""
        );
        assert_eq!(
            serde_json::to_string(&SignatureStatus::SignedValid).unwrap(),
            "\"signedValid\""
        );
        assert_eq!(
            serde_json::to_string(&UwpAction::DisableBackground).unwrap(),
            "\"disableBackground\""
        );
        assert_eq!(
            serde_json::to_string(&RiskLevel::Protected).unwrap(),
            "\"protected\""
        );
    }

    #[test]
    fn debloat_profile_ordering_works() {
        assert!(DebloatProfile::Recommended.includes(DebloatProfile::Conservative));
        assert!(DebloatProfile::Recommended.includes(DebloatProfile::Recommended));
        assert!(!DebloatProfile::Recommended.includes(DebloatProfile::Aggressive));
        assert!(DebloatProfile::Aggressive.includes(DebloatProfile::Aggressive));
    }
}
