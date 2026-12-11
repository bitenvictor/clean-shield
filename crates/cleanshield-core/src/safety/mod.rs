pub mod logger;
pub mod report;
pub mod restore_point;
pub mod snapshot;

use std::path::PathBuf;

/// Returns the default local CleanShield application data directory
/// (`%LOCALAPPDATA%\CleanShield` on Windows, `~/.local/share/CleanShield` on Linux).
pub fn default_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("CleanShield")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        AuditLevel, CleanerAnalysisReport, CleanerScanItem, CleanerTier, ExportReportFormat,
        ExportReportRequest, MalwareScanReport, RollbackChange, RollbackChangeKind,
        RollbackSnapshot, ThreatFinding, ThreatSeverity, ThreatSource,
    };
    use crate::platform::MockCommandRunner;
    use std::fs;
    use uuid::Uuid;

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
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn restore_point_passes_description_via_env_var_and_respects_dry_run() {
        let mock_win = MockCommandRunner::new(true);

        // dry_run = true must NOT execute PowerShell
        let dry = restore_point::create_restore_point("Before Clean; calc.exe", &mock_win, true);
        assert!(dry.success);
        assert!(dry.simulated);
        assert!(mock_win.recorded_calls().is_empty());

        // Non-Windows runner must NOT execute PowerShell
        let mock_linux = MockCommandRunner::new(false);
        let sim = restore_point::create_restore_point("Before Clean", &mock_linux, false);
        assert!(sim.success);
        assert!(sim.simulated);
        assert!(mock_linux.recorded_calls().is_empty());

        // Windows + !dry_run passes description exclusively via CS_RP_DESC env var
        let desc = "Pre-Cleanup \"Quoted\" $(calc.exe)";
        let real = restore_point::create_restore_point(desc, &mock_win, false);
        assert!(real.success);
        let calls = mock_win.recorded_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].program, "powershell.exe");
        let joined_args = calls[0].args.join(" ");
        assert!(joined_args.contains("Checkpoint-Computer"));
        assert!(joined_args.contains("$env:CS_RP_DESC"));
        assert!(!joined_args.contains("Quoted"));
        assert!(!joined_args.contains("calc.exe"));
        assert!(calls[0]
            .env_vars
            .iter()
            .any(|(k, v)| k == "CS_RP_DESC" && v == desc));
    }

    #[test]
    fn snapshot_save_list_and_restore_roundtrip_with_mock_runner() {
        let dir = TempDirGuard::new("cs_snap");
        let older = RollbackSnapshot {
            id: "snap-old".to_string(),
            created_at: "2026-12-10T10:00:00Z".to_string(),
            label: "Older snapshot".to_string(),
            operation_type: "debloat".to_string(),
            changes: vec![],
            restored: false,
            restored_at: None,
            simulated: false,
        };
        let newer = RollbackSnapshot {
            id: "snap-new".to_string(),
            created_at: "2026-12-11T12:00:00Z".to_string(),
            label: "Telemetry & App Debloat".to_string(),
            operation_type: "debloat".to_string(),
            changes: vec![
                RollbackChange {
                    id: "chg-svc".to_string(),
                    kind: RollbackChangeKind::ServiceStartup,
                    target: "DiagTrack".to_string(),
                    display_name: "Connected User Experiences and Telemetry".to_string(),
                    previous_state: "Automatic".to_string(),
                    new_state: "Disabled".to_string(),
                    revert_command_hint: Some("Set-Service -Name 'DiagTrack' -StartupType Automatic".to_string()),
                    reversible: true,
                },
                RollbackChange {
                    id: "chg-task".to_string(),
                    kind: RollbackChangeKind::ScheduledTask,
                    target: "\\Microsoft\\Windows\\Application Experience\\Microsoft Compatibility Appraiser".to_string(),
                    display_name: "Microsoft Compatibility Appraiser".to_string(),
                    previous_state: "enabled".to_string(),
                    new_state: "disabled".to_string(),
                    revert_command_hint: None,
                    reversible: true,
                },
                RollbackChange {
                    id: "chg-startup".to_string(),
                    kind: RollbackChangeKind::StartupItem,
                    target: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Discord".to_string(),
                    display_name: "Discord".to_string(),
                    previous_state: "enabled".to_string(),
                    new_state: "disabled".to_string(),
                    revert_command_hint: None,
                    reversible: true,
                },
                RollbackChange {
                    id: "chg-reg".to_string(),
                    kind: RollbackChangeKind::RegistryValue,
                    target: "HKCU\\Software\\CleanShield\\TelemetryOptOut".to_string(),
                    display_name: "TelemetryOptOut".to_string(),
                    previous_state: "dword:1".to_string(),
                    new_state: "0".to_string(),
                    revert_command_hint: None,
                    reversible: true,
                },
                RollbackChange {
                    id: "chg-uwp-bg".to_string(),
                    kind: RollbackChangeKind::UwpApp,
                    target: "Microsoft.BingWeather".to_string(),
                    display_name: "MSN Weather".to_string(),
                    previous_state: "installed".to_string(),
                    new_state: "backgroundDisabled".to_string(),
                    revert_command_hint: None,
                    reversible: true,
                },
                RollbackChange {
                    id: "chg-uwp-uninstall".to_string(),
                    kind: RollbackChangeKind::UwpApp,
                    target: "Clipchamp.Clipchamp".to_string(),
                    display_name: "Clipchamp".to_string(),
                    previous_state: "installed".to_string(),
                    new_state: "removed".to_string(),
                    revert_command_hint: Some("winget install Clipchamp.Clipchamp".to_string()),
                    reversible: false,
                },
            ],
            restored: false,
            restored_at: None,
            simulated: false,
        };

        snapshot::save_snapshot(&dir.path, &older).expect("save older snapshot");
        snapshot::save_snapshot(&dir.path, &newer).expect("save newer snapshot");

        let listed = snapshot::list_snapshots(&dir.path);
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, "snap-new");
        assert_eq!(listed[1].id, "snap-old");

        // Dry run should NOT invoke commands or mark restored
        let mock = MockCommandRunner::new(true);
        let dry_res = snapshot::restore_snapshot(&dir.path, "snap-new", &mock, true);
        assert!(dry_res.success);
        assert_eq!(dry_res.reverted_count, 5);
        assert!(dry_res.message.contains("winget install Clipchamp.Clipchamp"));
        assert!(mock.recorded_calls().is_empty());
        assert!(!snapshot::list_snapshots(&dir.path)[0].restored);

        // Real Windows mocked restore invokes Set-Service, Enable-ScheduledTask, StartupApproved, Set-ItemProperty, BackgroundAccessApplications
        let res = snapshot::restore_snapshot(&dir.path, "snap-new", &mock, false);
        assert!(res.success);
        assert_eq!(res.reverted_count, 5);
        assert!(res.failed_changes.is_empty());
        assert!(res.message.contains("winget install Clipchamp.Clipchamp"));

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 5);
        assert!(calls.iter().any(|c| {
            c.args.join(" ").contains("Set-Service")
                && c.env_vars.iter().any(|(k, v)| k == "CS_SVC_NAME" && v == "DiagTrack")
                && c.env_vars.iter().any(|(k, v)| k == "CS_SVC_START" && v == "Automatic")
        }));
        assert!(calls.iter().any(|c| {
            c.args.join(" ").contains("Enable-ScheduledTask")
                && c.env_vars.iter().any(|(k, v)| k == "CS_TASK_PATH" && v.contains("Microsoft Compatibility Appraiser"))
        }));
        assert!(calls.iter().any(|c| {
            c.args.join(" ").contains("CS_STARTUP_PATH")
                && c.env_vars.iter().any(|(k, v)| k == "CS_STARTUP_PATH" && v.contains("StartupApproved\\Run"))
                && c.env_vars.iter().any(|(k, v)| k == "CS_STARTUP_NAME" && v == "Discord")
                && c.env_vars.iter().any(|(k, v)| k == "CS_STARTUP_ENABLED" && v == "1")
        }));
        assert!(calls.iter().any(|c| {
            c.args.join(" ").contains("CS_REG_PATH")
                && c.env_vars.iter().any(|(k, v)| k == "CS_REG_PATH" && v == "HKCU:\\Software\\CleanShield")
                && c.env_vars.iter().any(|(k, v)| k == "CS_REG_NAME" && v == "TelemetryOptOut")
                && c.env_vars.iter().any(|(k, v)| k == "CS_REG_VALUE" && v == "1")
                && c.env_vars.iter().any(|(k, v)| k == "CS_REG_TYPE" && v == "DWord")
        }));
        assert!(calls.iter().any(|c| {
            c.args.join(" ").contains("BackgroundAccessApplications")
                && c.env_vars.iter().any(|(k, v)| k == "CS_PKG_NAME" && v == "Microsoft.BingWeather")
        }));

        // Snapshot persisted as restored
        let updated = snapshot::list_snapshots(&dir.path);
        assert!(updated[0].restored);
        assert!(updated[0].restored_at.is_some());
    }

    #[test]
    fn snapshot_restore_rejects_unsafe_identifier_injection() {
        let dir = TempDirGuard::new("cs_snap_inj");
        let malicious = RollbackSnapshot {
            id: "snap-inj".to_string(),
            created_at: "2026-12-11T12:00:00Z".to_string(),
            label: "Bad snapshot".to_string(),
            operation_type: "debloat".to_string(),
            changes: vec![RollbackChange {
                id: "chg-bad".to_string(),
                kind: RollbackChangeKind::ServiceStartup,
                target: "DiagTrack; calc.exe".to_string(),
                display_name: "Bad".to_string(),
                previous_state: "Automatic".to_string(),
                new_state: "Disabled".to_string(),
                revert_command_hint: None,
                reversible: true,
            }],
            restored: false,
            restored_at: None,
            simulated: false,
        };
        snapshot::save_snapshot(&dir.path, &malicious).unwrap();

        let mock = MockCommandRunner::new(true);
        let res = snapshot::restore_snapshot(&dir.path, "snap-inj", &mock, false);
        assert!(!res.success);
        assert_eq!(res.reverted_count, 0);
        assert_eq!(res.failed_changes.len(), 1);
        assert!(mock.recorded_calls().is_empty());
    }

    #[test]
    fn audit_logger_appends_and_reads_newest_first() {
        let dir = TempDirGuard::new("cs_audit");
        let e1 = logger::make_audit_entry(
            AuditLevel::Info,
            "cleaner",
            "analyze_junk",
            "First entry",
            false,
            true,
        );
        let e2 = logger::make_audit_entry(
            AuditLevel::Success,
            "cleaner",
            "clean_junk",
            "Second entry",
            false,
            true,
        );
        let e3 = logger::make_audit_entry(
            AuditLevel::Warning,
            "safety",
            "restore_snapshot",
            "Third entry",
            true,
            true,
        );

        logger::append_audit_log(&dir.path, &e1).unwrap();
        logger::append_audit_log(&dir.path, &e2).unwrap();
        logger::append_audit_log(&dir.path, &e3).unwrap();

        let latest_two = logger::read_audit_logs(&dir.path, 2);
        assert_eq!(latest_two.len(), 2);
        assert_eq!(latest_two[0].details, "Third entry");
        assert_eq!(latest_two[1].details, "Second entry");

        let all = logger::read_audit_logs(&dir.path, 50);
        assert_eq!(all.len(), 3);
        assert_eq!(all[2].details, "First entry");
    }

    #[test]
    fn export_report_html_escapes_xss_and_supports_ptbr_en_and_json() {
        let dir = TempDirGuard::new("cs_report");
        let xss_payload = "<script>alert('xss')</script>\"&'";

        let malware_report = MalwareScanReport {
            scan_id: "scan-1".to_string(),
            started_at: "2026-12-11T12:00:00Z".to_string(),
            completed_at: "2026-12-11T12:00:05Z".to_string(),
            duration_ms: 5000,
            simulated: true,
            scanned_files: 10,
            scanned_paths: vec![xss_payload.to_string()],
            defender_available: false,
            defender_status_message: None,
            findings: vec![ThreatFinding {
                id: "find-xss".to_string(),
                title: format!("Evil {xss_payload}"),
                description: format!("Desc {xss_payload}"),
                severity: ThreatSeverity::Critical,
                source: ThreatSource::Heuristic,
                file_path: Some(format!("C:\\Temp\\{xss_payload}.exe")),
                sha256: None,
                process_name: None,
                pid: None,
                signature_status: None,
                rule_id: None,
                recommended_action: "quarantine".to_string(),
                detected_at: "2026-12-11T12:00:02Z".to_string(),
                quarantinable: true,
                persistence_item_id: None,
                metadata: None,
            }],
            persistence_items: vec![],
            critical_count: 1,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            warnings: vec![],
        };

        let cleaner_report = CleanerAnalysisReport {
            scan_id: "clean-1".to_string(),
            analyzed_at: "2026-12-11T12:01:00Z".to_string(),
            duration_ms: 120,
            simulated: true,
            items: vec![CleanerScanItem {
                id: "user_temp".to_string(),
                name_pt: "Temp Usuário".to_string(),
                name_en: "User Temp".to_string(),
                description_pt: "Desc PT".to_string(),
                description_en: "Desc EN".to_string(),
                tier: CleanerTier::Default,
                category: "System Temp".to_string(),
                special_action: "none".to_string(),
                preserves_note_pt: "Preserva".to_string(),
                preserves_note_en: "Preserves".to_string(),
                resolved_paths: vec![format!("C:\\Users\\{xss_payload}\\Temp")],
                file_count: 3,
                total_bytes: 2048,
                selected_by_default: true,
                requires_elevation: false,
                accessible: true,
                warnings: vec![],
            }],
            total_reclaimable_bytes: 2048,
            default_reclaimable_bytes: 2048,
            advanced_reclaimable_bytes: 0,
            total_file_count: 3,
        };

        let logs = vec![logger::make_audit_entry(
            AuditLevel::Warning,
            "malware",
            "scan",
            format!("Observed {xss_payload}"),
            false,
            true,
        )];

        // PT-BR HTML
        let pt_req = ExportReportRequest {
            format: ExportReportFormat::Html,
            output_path: None,
            language: "pt-BR".to_string(),
            include_malware: true,
            include_cleaner: true,
            include_debloat: false,
            include_audit_logs: true,
            malware_report: Some(malware_report.clone()),
            cleaner_report: Some(cleaner_report.clone()),
            debloat_inventory: None,
        };
        let pt_res = report::export_report(&dir.path, &pt_req, &logs);
        assert!(pt_res.success);
        assert!(pt_res.size_bytes > 0);
        let pt_html = fs::read_to_string(&pt_res.file_path).unwrap();
        assert!(pt_html.contains("Relatório de Segurança e Otimização — CleanShield"));
        assert!(pt_html.contains("Verificação de Malware e Persistência"));
        assert!(pt_html.contains("Registros de Auditoria"));
        assert!(!pt_html.contains("<script>"));
        assert!(pt_html.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;&quot;&amp;&#39;"));

        // EN HTML to custom path
        let en_path = dir.path.join("custom").join("report-en.html");
        let en_req = ExportReportRequest {
            format: ExportReportFormat::Html,
            output_path: Some(en_path.to_string_lossy().into_owned()),
            language: "en".to_string(),
            include_malware: true,
            include_cleaner: true,
            include_debloat: false,
            include_audit_logs: true,
            malware_report: Some(malware_report.clone()),
            cleaner_report: Some(cleaner_report.clone()),
            debloat_inventory: None,
        };
        let en_res = report::export_report(&dir.path, &en_req, &logs);
        assert!(en_res.success);
        let en_html = fs::read_to_string(&en_path).unwrap();
        assert!(en_html.contains("CleanShield Security &amp; Optimization Report"));
        assert!(en_html.contains("Malware &amp; Persistence Scan"));
        assert!(en_html.contains("Audit Trail Logs"));
        assert!(!en_html.contains("<script>"));

        // JSON export
        let json_path = dir.path.join("report.json");
        let json_req = ExportReportRequest {
            format: ExportReportFormat::Json,
            output_path: Some(json_path.to_string_lossy().into_owned()),
            language: "en".to_string(),
            include_malware: true,
            include_cleaner: true,
            include_debloat: false,
            include_audit_logs: true,
            malware_report: Some(malware_report),
            cleaner_report: Some(cleaner_report),
            debloat_inventory: None,
        };
        let json_res = report::export_report(&dir.path, &json_req, &logs);
        assert!(json_res.success);
        let raw_json = fs::read_to_string(&json_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(parsed["summary"]["threatCount"], 1);
        assert_eq!(parsed["summary"]["reclaimableBytes"], 2048);
        assert_eq!(parsed["summary"]["auditLogCount"], 1);
    }
}
