pub mod appx;
pub mod services;
pub mod startup;

use crate::models::{
    DebloatActionResult, DebloatApplyRequest, DebloatInventory, UwpAction, UwpActionSelection,
};
use crate::platform::{validate_safe_identifier, CommandRunner};
use chrono::Utc;
use std::collections::HashSet;
use uuid::Uuid;

/// Collects the complete Debloat, Startup, Services, and Telemetry Tasks inventory.
/// On non-Windows hosts (`!runner.is_windows()`), returns realistic simulation data.
pub fn get_debloat_inventory(runner: &dyn CommandRunner) -> DebloatInventory {
    let uwp_apps = appx::list_uwp_apps(runner);
    let startup_items = startup::list_startup_items(runner);
    let services = services::list_services(runner);
    let telemetry_tasks = services::list_telemetry_tasks(runner);

    let estimated_potential_ram_savings_mb = uwp_apps
        .iter()
        .filter(|app| !app.is_protected && app.installed)
        .map(|app| app.estimated_ram_mb)
        .sum();

    DebloatInventory {
        collected_at: Utc::now().to_rfc3339(),
        simulated: !runner.is_windows(),
        uwp_apps,
        startup_items,
        services,
        telemetry_tasks,
        estimated_potential_ram_savings_mb,
    }
}

/// Applies requested debloat, startup, service, and telemetry task optimizations.
/// Expands `request.profile` if provided alongside explicit selections, strictly
/// blocks protected packages/startup entries (recording them in `skipped_protected`),
/// and respects `request.dry_run` without executing mutating commands.
pub fn apply_debloat(
    request: &DebloatApplyRequest,
    runner: &dyn CommandRunner,
) -> DebloatActionResult {
    let need_uwp = request.profile.is_some() || !request.uwp_actions.is_empty();
    let need_services = request.profile.is_some() || !request.disable_service_names.is_empty();
    let need_tasks = request.profile.is_some() || !request.disable_task_paths.is_empty();
    let need_startup = !request.disable_startup_ids.is_empty();

    let uwp_apps = if need_uwp {
        appx::list_uwp_apps(runner)
    } else {
        Vec::new()
    };
    let current_services = if need_services {
        services::list_services(runner)
    } else {
        Vec::new()
    };
    let current_tasks = if need_tasks {
        services::list_telemetry_tasks(runner)
    } else {
        Vec::new()
    };
    let current_startup = if need_startup {
        startup::list_startup_items(runner)
    } else {
        Vec::new()
    };

    let mut merged_uwp_actions: Vec<UwpActionSelection> = Vec::new();
    let mut seen_uwp: HashSet<String> = HashSet::new();
    for sel in &request.uwp_actions {
        let key = sel.package_name.trim().to_ascii_lowercase();
        if seen_uwp.insert(key) {
            merged_uwp_actions.push(sel.clone());
        }
    }

    let mut merged_service_names: Vec<String> = request.disable_service_names.clone();
    let mut merged_task_paths: Vec<String> = request.disable_task_paths.clone();

    if let Some(profile) = request.profile {
        let (prof_services, prof_tasks, prof_apps) = services::select_items_for_profile(
            profile,
            &current_services,
            &current_tasks,
            &uwp_apps,
        );
        merged_service_names.extend(prof_services);
        merged_task_paths.extend(prof_tasks);
        for pkg_name in prof_apps {
            let key = pkg_name.trim().to_ascii_lowercase();
            if seen_uwp.insert(key) {
                merged_uwp_actions.push(UwpActionSelection {
                    package_name: pkg_name,
                    action: UwpAction::Uninstall,
                });
            }
        }
    }

    let mut applied_changes = Vec::new();
    let mut skipped_protected = Vec::new();
    let mut skipped_seen: HashSet<String> = HashSet::new();
    let mut errors = Vec::new();

    for sel in &merged_uwp_actions {
        let app_meta = uwp_apps.iter().find(|app| {
            app.package_name.eq_ignore_ascii_case(&sel.package_name)
                || app
                    .package_full_name
                    .as_deref()
                    .map(|f| f.eq_ignore_ascii_case(&sel.package_name))
                    .unwrap_or(false)
        });

        match appx::apply_uwp_action(sel, app_meta, runner, request.dry_run) {
            Ok(change) => applied_changes.push(change),
            Err(err) => {
                let is_safe_ident = validate_safe_identifier(&sel.package_name).is_ok();
                let is_protected = appx::is_protected_package(&sel.package_name)
                    || app_meta.map(|m| m.is_protected).unwrap_or(false);
                if is_safe_ident && is_protected {
                    let key = sel.package_name.to_ascii_lowercase();
                    if skipped_seen.insert(key) {
                        skipped_protected.push(sel.package_name.clone());
                    }
                } else {
                    errors.push(err);
                }
            }
        }
    }

    for startup_id in &request.disable_startup_ids {
        let item_opt = current_startup.iter().find(|i| i.id == *startup_id);
        match startup::toggle_startup_item(
            startup_id,
            &current_startup,
            false,
            runner,
            request.dry_run,
        ) {
            Ok((_, change)) => applied_changes.push(change),
            Err(err) => {
                let is_protected = item_opt
                    .map(|i| i.is_protected || startup::is_protected_startup_item(&i.name, &i.command))
                    .unwrap_or(false);
                if is_protected {
                    if let Some(item) = item_opt {
                        let key = item.name.to_ascii_lowercase();
                        if skipped_seen.insert(key) {
                            skipped_protected.push(item.name.clone());
                        }
                    }
                } else {
                    errors.push(err);
                }
            }
        }
    }

    let (svc_changes, svc_errors) = services::apply_service_changes(
        &merged_service_names,
        &current_services,
        runner,
        request.dry_run,
    );
    applied_changes.extend(svc_changes);
    errors.extend(svc_errors);

    let (task_changes, task_errors) = services::apply_task_changes(
        &merged_task_paths,
        &current_tasks,
        runner,
        request.dry_run,
    );
    applied_changes.extend(task_changes);
    errors.extend(task_errors);

    DebloatActionResult {
        action_id: format!("debloat-{}", Uuid::new_v4()),
        completed_at: Utc::now().to_rfc3339(),
        dry_run: request.dry_run,
        simulated: !runner.is_windows(),
        applied_count: applied_changes.len(),
        skipped_protected,
        errors,
        snapshot_id: None,
        restore_point_result: None,
        applied_changes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DebloatProfile, RollbackChangeKind, SignatureStatus, StartupItem, UwpAction};
    use crate::platform::{CommandOutput, MockCommandRunner};

    const SAMPLE_APPX_JSON: &str = r#"[
        {
            "Name": "Microsoft.WindowsStore",
            "PackageFullName": "Microsoft.WindowsStore_22409.1401.6.0_x64__8wekyb3d8bbwe",
            "PackageFamilyName": "Microsoft.WindowsStore_8wekyb3d8bbwe",
            "Publisher": "CN=Microsoft Corporation",
            "Version": "22409.1401.6.0",
            "NonRemovable": true
        },
        {
            "Name": "Microsoft.BingNews",
            "PackageFullName": "Microsoft.BingNews_4.55.62231.0_x64__8wekyb3d8bbwe",
            "PackageFamilyName": "Microsoft.BingNews_8wekyb3d8bbwe",
            "Publisher": "CN=Microsoft Corporation",
            "Version": "4.55.62231.0",
            "NonRemovable": false
        },
        {
            "Name": "Microsoft.Copilot",
            "PackageFullName": "Microsoft.Copilot_1.24112.132.0_x64__8wekyb3d8bbwe",
            "PackageFamilyName": "Microsoft.Copilot_8wekyb3d8bbwe",
            "Publisher": "CN=Microsoft Corporation",
            "Version": "1.24112.132.0",
            "NonRemovable": false
        },
        {
            "Name": "Microsoft.XboxApp",
            "PackageFullName": "Microsoft.XboxApp_48.104.4001.0_x64__8wekyb3d8bbwe",
            "PackageFamilyName": "Microsoft.XboxApp_8wekyb3d8bbwe",
            "Publisher": "CN=Microsoft Corporation",
            "Version": "48.104.4001.0",
            "NonRemovable": false
        }
    ]"#;

    const SAMPLE_SERVICES_JSON: &str = r#"[
        {"Name": "DiagTrack", "Status": "Running", "StartType": "Automatic"},
        {"Name": "dmwappushservice", "Status": "Stopped", "StartType": "Manual"},
        {"Name": "WerSvc", "Status": "Running", "StartType": "Automatic"},
        {"Name": "SysMain", "Status": "Running", "StartType": "Automatic"},
        {"Name": "Fax", "Status": "Stopped", "StartType": "Disabled"}
    ]"#;

    const SAMPLE_TASKS_JSON: &str = r#"[
        {"TaskPath": "\\Microsoft\\Windows\\Application Experience\\", "TaskName": "Microsoft Compatibility Appraiser", "State": "Ready"},
        {"TaskPath": "\\Microsoft\\Windows\\Feedback\\Siuf\\", "TaskName": "DmClient", "State": "Ready"}
    ]"#;

    const SAMPLE_STARTUP_JSON: &str = r#"[
        {
            "Name": "Discord",
            "Command": "\"C:\\Users\\Victor\\AppData\\Local\\Discord\\Update.exe\" --processStart Discord.exe",
            "Location": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Publisher": "Discord Inc.",
            "Enabled": true,
            "SignatureStatus": "Valid"
        },
        {
            "Name": "SecurityHealth",
            "Command": "%windir%\\system32\\SecurityHealthSystray.exe",
            "Location": "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Publisher": "Microsoft Corporation",
            "Enabled": true,
            "SignatureStatus": "Valid"
        }
    ]"#;

    fn setup_mock_windows_runner() -> MockCommandRunner {
        let runner = MockCommandRunner::new(true);
        runner.push_rule(
            "powershell",
            "Get-AppxPackage",
            Ok(CommandOutput::ok(SAMPLE_APPX_JSON)),
        );
        runner.push_rule(
            "powershell",
            "BackgroundAccessApplications",
            Ok(CommandOutput::ok(r#"["Microsoft.Copilot_8wekyb3d8bbwe"]"#)),
        );
        runner.push_rule(
            "powershell",
            "Get-Service",
            Ok(CommandOutput::ok(SAMPLE_SERVICES_JSON)),
        );
        runner.push_rule(
            "powershell",
            "Get-ScheduledTask",
            Ok(CommandOutput::ok(SAMPLE_TASKS_JSON)),
        );
        runner.push_rule(
            "powershell",
            "StartupApproved",
            Ok(CommandOutput::ok(SAMPLE_STARTUP_JSON)),
        );
        runner
    }

    #[test]
    fn hard_rejection_of_protected_components_direct_and_via_apply_debloat() {
        let protected_cases = [
            "Microsoft.WindowsStore",
            "Microsoft.SecHealthUI",
            "Microsoft.DesktopAppInstaller",
            "Microsoft.EdgeWebView",
            "Microsoft.VCLibs.140.00",
            "Microsoft.Windows.ShellExperienceHost",
            "Microsoft.WindowsDefender",
            "Microsoft.WebView2",
            "Microsoft.Windows.StartMenuExperienceHost",
            "Microsoft.UI.Xaml.2.8",
            "Microsoft.NET.Native.Framework.2.2",
            "Microsoft.StorePurchaseApp",
            "Microsoft.AAD.BrokerPlugin",
            "Microsoft.AccountsControl",
            "Microsoft.Windows.Search",
            "Microsoft.WindowsAppRuntime.1.5",
            "Microsoft.WindowsStore_22409.1401.6.0_x64__8wekyb3d8bbwe",
        ];

        let runner = MockCommandRunner::new(true);

        for pkg in &protected_cases {
            assert!(
                appx::is_protected_package(pkg),
                "expected `{pkg}` to be protected"
            );

            for action in [UwpAction::Uninstall, UwpAction::DisableBackground] {
                let sel = UwpActionSelection {
                    package_name: (*pkg).to_string(),
                    action,
                };
                let res = appx::apply_uwp_action(&sel, None, &runner, false);
                assert!(
                    res.is_err(),
                    "expected protected component `{pkg}` ({action:?}) to be rejected"
                );
                let err = res.unwrap_err();
                assert!(
                    err.contains("Protected Windows component"),
                    "unexpected error for `{pkg}`: {err}"
                );
            }
        }

        // Verify zero commands were invoked on MockCommandRunner during direct rejections
        assert!(
            runner.recorded_calls().is_empty(),
            "protected rejection must never invoke external commands"
        );

        // Cortana must NOT be protected
        assert!(!appx::is_protected_package("Microsoft.549981C3F5F10"));
        assert!(!appx::is_protected_package("Microsoft.Windows.Cortana"));

        // Now verify via apply_debloat recording all 6 required packages in skipped_protected
        let six_required = [
            "Microsoft.WindowsStore",
            "Microsoft.SecHealthUI",
            "Microsoft.DesktopAppInstaller",
            "Microsoft.EdgeWebView",
            "Microsoft.VCLibs.140.00",
            "Microsoft.Windows.ShellExperienceHost",
        ];

        let runner2 = setup_mock_windows_runner();
        let req = DebloatApplyRequest {
            profile: None,
            uwp_actions: six_required
                .iter()
                .map(|p| UwpActionSelection {
                    package_name: (*p).to_string(),
                    action: UwpAction::Uninstall,
                })
                .collect(),
            disable_service_names: vec![],
            disable_task_paths: vec![],
            disable_startup_ids: vec![],
            create_restore_point: false,
            dry_run: false,
        };

        let result = apply_debloat(&req, &runner2);
        assert_eq!(result.applied_count, 0);
        assert!(result.applied_changes.is_empty());
        assert!(result.errors.is_empty());
        assert_eq!(result.skipped_protected.len(), six_required.len());
        for pkg in &six_required {
            assert!(
                result.skipped_protected.contains(&(*pkg).to_string()),
                "skipped_protected missing `{pkg}`: {:?}",
                result.skipped_protected
            );
        }

        // Ensure no Remove-AppxPackage mutation command ran
        let mutating_calls: Vec<_> = runner2
            .recorded_calls()
            .into_iter()
            .filter(|c| {
                let joined = c.args.join(" ");
                joined.contains("Remove-AppxPackage")
                    || joined.contains("Remove-AppxProvisionedPackage")
            })
            .collect();
        assert!(mutating_calls.is_empty());
    }

    #[test]
    fn injection_strings_and_non_catalog_targets_are_rejected() {
        let runner = MockCommandRunner::new(true);

        // UWP injection string rejected by validate_safe_identifier
        let sel = UwpActionSelection {
            package_name: "Microsoft.BingNews; calc.exe".to_string(),
            action: UwpAction::Uninstall,
        };
        let err = appx::apply_uwp_action(&sel, None, &runner, false).unwrap_err();
        assert!(err.contains("disallowed character"));

        // Also via apply_debloat -> goes to errors, NOT skipped_protected
        let req = DebloatApplyRequest {
            profile: None,
            uwp_actions: vec![sel],
            disable_service_names: vec![
                "DiagTrack; calc.exe".to_string(),
                "WinDefend".to_string(), // critical service not in curated catalog
            ],
            disable_task_paths: vec![
                "\\Microsoft\\Task && calc.exe".to_string(),
                "\\Microsoft\\Windows\\Defender\\Windows Defender Scheduled Scan".to_string(),
            ],
            disable_startup_ids: vec![],
            create_restore_point: false,
            dry_run: false,
        };
        let res = apply_debloat(&req, &runner);
        assert_eq!(res.applied_count, 0);
        assert!(res.skipped_protected.is_empty());
        assert_eq!(res.errors.len(), 5);
        assert!(res.errors[0].contains("disallowed character"));

        // Verify zero mutating calls
        let mutating_calls: Vec<_> = runner
            .recorded_calls()
            .into_iter()
            .filter(|c| {
                let joined = c.args.join(" ");
                joined.contains("Remove-AppxPackage")
                    || joined.contains("Set-Service")
                    || joined.contains("Disable-ScheduledTask")
            })
            .collect();
        assert!(mutating_calls.is_empty());
    }

    #[test]
    fn profile_filtering_is_strictly_nested_conservative_recommended_aggressive() {
        let apps = appx::parse_appx_json(SAMPLE_APPX_JSON).unwrap();
        let svcs = services::parse_services_json(SAMPLE_SERVICES_JSON).unwrap();
        let tasks = services::parse_telemetry_tasks_json(SAMPLE_TASKS_JSON).unwrap();

        let (c_svcs, c_tasks, c_apps) =
            services::select_items_for_profile(DebloatProfile::Conservative, &svcs, &tasks, &apps);
        let (r_svcs, r_tasks, r_apps) =
            services::select_items_for_profile(DebloatProfile::Recommended, &svcs, &tasks, &apps);
        let (a_svcs, a_tasks, a_apps) =
            services::select_items_for_profile(DebloatProfile::Aggressive, &svcs, &tasks, &apps);

        // Conservative: DiagTrack + dmwappushservice, Appraiser task, BingNews (NOT Copilot, NOT WerSvc, NOT SysMain, NOT XboxApp)
        assert!(c_svcs.contains(&"DiagTrack".to_string()));
        assert!(!c_svcs.contains(&"WerSvc".to_string()));
        assert!(!c_svcs.contains(&"SysMain".to_string()));
        assert!(!c_svcs.contains(&"Fax".to_string())); // already Disabled
        assert!(c_tasks.contains(
            &"\\Microsoft\\Windows\\Application Experience\\Microsoft Compatibility Appraiser"
                .to_string()
        ));
        assert!(!c_tasks.contains(&"\\Microsoft\\Windows\\Feedback\\Siuf\\DmClient".to_string()));
        assert!(c_apps.contains(&"Microsoft.BingNews".to_string()));
        assert!(!c_apps.contains(&"Microsoft.Copilot".to_string()));
        assert!(!c_apps.contains(&"Microsoft.XboxApp".to_string()));

        // Recommended includes all Conservative + Recommended (WerSvc, DmClient, Copilot), NOT SysMain / XboxApp
        for item in &c_svcs {
            assert!(r_svcs.contains(item));
        }
        for item in &c_tasks {
            assert!(r_tasks.contains(item));
        }
        for item in &c_apps {
            assert!(r_apps.contains(item));
        }
        assert!(r_svcs.contains(&"WerSvc".to_string()));
        assert!(!r_svcs.contains(&"SysMain".to_string()));
        assert!(r_tasks.contains(&"\\Microsoft\\Windows\\Feedback\\Siuf\\DmClient".to_string()));
        assert!(r_apps.contains(&"Microsoft.Copilot".to_string()));
        assert!(!r_apps.contains(&"Microsoft.XboxApp".to_string()));

        // Aggressive includes all Recommended + SysMain + XboxApp, NEVER WindowsStore
        for item in &r_svcs {
            assert!(a_svcs.contains(item));
        }
        for item in &r_tasks {
            assert!(a_tasks.contains(item));
        }
        for item in &r_apps {
            assert!(a_apps.contains(item));
        }
        assert!(a_svcs.contains(&"SysMain".to_string()));
        assert!(a_apps.contains(&"Microsoft.XboxApp".to_string()));
        assert!(!a_apps.contains(&"Microsoft.WindowsStore".to_string()));
    }

    #[test]
    fn dry_run_invokes_zero_mutating_commands_while_reporting_planned_changes() {
        let runner = setup_mock_windows_runner();

        let req = DebloatApplyRequest {
            profile: Some(DebloatProfile::Recommended),
            uwp_actions: vec![UwpActionSelection {
                package_name: "Microsoft.BingNews".to_string(),
                action: UwpAction::DisableBackground,
            }],
            disable_service_names: vec![],
            disable_task_paths: vec![],
            disable_startup_ids: vec!["st-hkcu-discord".to_string()],
            create_restore_point: true,
            dry_run: true,
        };

        let result = apply_debloat(&req, &runner);
        assert!(result.dry_run);
        assert!(!result.simulated);
        assert!(result.errors.is_empty());
        assert!(result.applied_count >= 5);

        // Explicitly check NO mutating PowerShell commands were called!
        for call in runner.recorded_calls() {
            let cmd = call.args.join(" ");
            assert!(
                !cmd.contains("Remove-AppxPackage")
                    && !cmd.contains("Remove-AppxProvisionedPackage")
                    && !cmd.contains("Set-Service")
                    && !cmd.contains("Stop-Service")
                    && !cmd.contains("Disable-ScheduledTask")
                    && !cmd.contains("Set-ItemProperty")
                    && !cmd.contains("New-ItemProperty"),
                "dry_run unexpectedly executed mutating command: {cmd}"
            );
        }

        // Direct module functions with dry_run = true must invoke literally 0 commands
        let clean_runner = MockCommandRunner::new(true);
        let _ = appx::apply_uwp_action(
            &UwpActionSelection {
                package_name: "Microsoft.BingNews".to_string(),
                action: UwpAction::Uninstall,
            },
            None,
            &clean_runner,
            true,
        )
        .unwrap();
        let _ = services::apply_service_changes(
            &["DiagTrack".to_string()],
            &[],
            &clean_runner,
            true,
        );
        let _ = services::apply_task_changes(
            &["\\Microsoft\\Windows\\Application Experience\\Microsoft Compatibility Appraiser".to_string()],
            &[],
            &clean_runner,
            true,
        );
        let startup_items = startup::parse_startup_json(SAMPLE_STARTUP_JSON).unwrap();
        let _ = startup::toggle_startup_item(
            &startup_items[0].id,
            &startup_items,
            false,
            &clean_runner,
            true,
        )
        .unwrap();
        assert!(clean_runner.recorded_calls().is_empty());
    }

    #[test]
    fn mocked_windows_apply_debloat_captures_previous_state_and_passes_env_vars() {
        let runner = setup_mock_windows_runner();

        let req = DebloatApplyRequest {
            profile: None,
            uwp_actions: vec![
                UwpActionSelection {
                    package_name: "Microsoft.BingNews".to_string(),
                    action: UwpAction::Uninstall,
                },
                UwpActionSelection {
                    package_name: "Microsoft.Copilot".to_string(),
                    action: UwpAction::DisableBackground,
                },
                UwpActionSelection {
                    package_name: "Microsoft.WindowsStore".to_string(),
                    action: UwpAction::Uninstall,
                },
            ],
            disable_service_names: vec!["DiagTrack".to_string(), "dmwappushservice".to_string()],
            disable_task_paths: vec![
                "\\Microsoft\\Windows\\Application Experience\\Microsoft Compatibility Appraiser"
                    .to_string(),
            ],
            disable_startup_ids: vec!["st-hkcu-discord".to_string()],
            create_restore_point: false,
            dry_run: false,
        };

        let result = apply_debloat(&req, &runner);
        assert!(!result.dry_run);
        assert!(!result.simulated);
        assert!(result.errors.is_empty(), "unexpected errors: {:?}", result.errors);
        assert_eq!(result.skipped_protected, vec!["Microsoft.WindowsStore"]);
        assert_eq!(result.applied_count, 6);

        // Verify RollbackChange previous_state values
        let bing_chg = result
            .applied_changes
            .iter()
            .find(|c| c.target == "Microsoft.BingNews")
            .unwrap();
        assert_eq!(bing_chg.kind, RollbackChangeKind::UwpApp);
        assert_eq!(bing_chg.previous_state, "installed");
        assert_eq!(bing_chg.new_state, "removed");
        assert!(!bing_chg.reversible);
        assert_eq!(
            bing_chg.revert_command_hint.as_deref(),
            Some("winget install 9WZDNCRFHVFW")
        );

        let copilot_chg = result
            .applied_changes
            .iter()
            .find(|c| c.target == "Microsoft.Copilot")
            .unwrap();
        assert_eq!(copilot_chg.kind, RollbackChangeKind::UwpApp);
        assert_eq!(copilot_chg.previous_state, "backgroundDisabled");
        assert_eq!(copilot_chg.new_state, "backgroundDisabled");
        assert!(copilot_chg.reversible);

        let diag_chg = result
            .applied_changes
            .iter()
            .find(|c| c.target == "DiagTrack")
            .unwrap();
        assert_eq!(diag_chg.kind, RollbackChangeKind::ServiceStartup);
        assert_eq!(diag_chg.previous_state, "automatic");
        assert_eq!(diag_chg.new_state, "disabled");
        assert!(diag_chg.reversible);

        let dmw_chg = result
            .applied_changes
            .iter()
            .find(|c| c.target == "dmwappushservice")
            .unwrap();
        assert_eq!(dmw_chg.previous_state, "manual");
        assert_eq!(dmw_chg.new_state, "disabled");

        let task_chg = result
            .applied_changes
            .iter()
            .find(|c| c.kind == RollbackChangeKind::ScheduledTask)
            .unwrap();
        assert_eq!(task_chg.previous_state, "enabled");
        assert_eq!(task_chg.new_state, "disabled");
        assert!(task_chg.reversible);

        let startup_chg = result
            .applied_changes
            .iter()
            .find(|c| c.kind == RollbackChangeKind::StartupItem)
            .unwrap();
        assert_eq!(startup_chg.target, "Discord");
        assert_eq!(startup_chg.previous_state, "enabled");
        assert_eq!(startup_chg.new_state, "disabled");
        assert!(startup_chg.reversible);

        // Verify env_vars were used for all mutating calls
        let calls = runner.recorded_calls();
        assert!(calls.iter().any(|c| {
            c.args.join(" ").contains("Remove-AppxPackage")
                && c.env_vars
                    .contains(&("CS_PKG_NAME".to_string(), "Microsoft.BingNews".to_string()))
        }));
        assert!(calls.iter().any(|c| {
            c.args.join(" ").contains("BackgroundAccessApplications")
                && c.args.join(" ").contains("GlobalUserDisabled")
                && c.env_vars
                    .contains(&("CS_PKG_NAME".to_string(), "Microsoft.Copilot".to_string()))
        }));
        assert!(calls.iter().any(|c| {
            c.args.join(" ").contains("Set-Service")
                && c.env_vars
                    .contains(&("CS_SVC_NAME".to_string(), "DiagTrack".to_string()))
                && c.env_vars
                    .contains(&("CS_SVC_STARTUP".to_string(), "Disabled".to_string()))
        }));
        assert!(calls.iter().any(|c| {
            c.args.join(" ").contains("Disable-ScheduledTask")
                && c.env_vars.contains(&(
                    "CS_TASK_FULL_PATH".to_string(),
                    "\\Microsoft\\Windows\\Application Experience\\Microsoft Compatibility Appraiser"
                        .to_string()
                ))
        }));
        assert!(calls.iter().any(|c| {
            c.args.join(" ").contains("Set-ItemProperty")
                && c.env_vars
                    .contains(&("CS_STARTUP_NAME".to_string(), "Discord".to_string()))
                && c.env_vars.contains(&(
                    "CS_STARTUP_PATH".to_string(),
                    "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run".to_string()
                ))
        }));
    }

    #[test]
    fn startup_protection_and_powershell_single_object_json_parsing() {
        let single_app = r#"{
            "Name": "Microsoft.549981C3F5F10",
            "PackageFullName": "Microsoft.549981C3F5F10_4.2308.1005.0_x64__8wekyb3d8bbwe",
            "Version": {"Major": 4, "Minor": 2308, "Build": 1005, "Revision": 0},
            "NonRemovable": false
        }"#;
        let parsed_apps = appx::parse_appx_json(single_app).unwrap();
        assert_eq!(parsed_apps.len(), 1);
        assert_eq!(parsed_apps[0].display_name, "Cortana");
        assert_eq!(parsed_apps[0].version.as_deref(), Some("4.2308.1005.0"));
        assert!(!parsed_apps[0].is_protected);

        let single_svc = r#"{"Name": "DiagTrack", "Status": 4, "StartType": 2}"#;
        let parsed_svcs = services::parse_services_json(single_svc).unwrap();
        let diag = parsed_svcs.iter().find(|s| s.name == "DiagTrack").unwrap();
        assert!(diag.exists);
        assert_eq!(diag.status, "running");
        assert_eq!(diag.startup_type, "automatic");

        let single_task = r#"{"TaskPath": "\\Microsoft\\Windows\\Autochk\\", "TaskName": "Proxy", "State": 3}"#;
        let parsed_tasks = services::parse_telemetry_tasks_json(single_task).unwrap();
        let proxy = parsed_tasks
            .iter()
            .find(|t| t.task_path == "\\Microsoft\\Windows\\Autochk\\Proxy")
            .unwrap();
        assert!(proxy.enabled);
        assert_eq!(proxy.state, "ready");

        // Startup protection rejects SecurityHealth and Windows Security
        let mut items = startup::parse_startup_json(SAMPLE_STARTUP_JSON).unwrap();
        assert_eq!(items.len(), 2);
        assert!(!items[0].is_protected);
        assert!(items[1].is_protected);
        assert_eq!(items[1].signature_status, SignatureStatus::SignedValid);

        items.push(StartupItem {
            id: "st-winsec".to_string(),
            name: "Windows Security".to_string(),
            command: "C:\\Windows\\System32\\SecurityHealthHost.exe".to_string(),
            location: "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
            publisher: Some("Microsoft Corporation".to_string()),
            enabled: true,
            impact_estimate: "low".to_string(),
            signature_status: SignatureStatus::SignedValid,
            is_protected: false, // even if caller left false, name guard protects it
        });

        let runner = MockCommandRunner::new(true);
        let err1 = startup::toggle_startup_item(&items[1].id, &items, false, &runner, false)
            .unwrap_err();
        assert!(err1.contains("Protected startup item"));
        let err2 = startup::toggle_startup_item("st-winsec", &items, false, &runner, false)
            .unwrap_err();
        assert!(err2.contains("Protected startup item"));
        assert!(runner.recorded_calls().is_empty());
    }

    #[test]
    fn non_windows_simulation_inventory_populates_preview_cleanly() {
        let sim_runner = MockCommandRunner::new(false);
        let inv = get_debloat_inventory(&sim_runner);

        assert!(inv.simulated);
        assert!(!inv.uwp_apps.is_empty());
        assert!(!inv.startup_items.is_empty());
        assert!(!inv.services.is_empty());
        assert!(!inv.telemetry_tasks.is_empty());
        assert!(inv.estimated_potential_ram_savings_mb > 0);
        assert!(inv.uwp_apps.iter().any(|a| a.is_protected));
        assert!(inv.uwp_apps.iter().any(|a| !a.is_protected));
        assert!(inv.startup_items.iter().any(|s| s.is_protected));
        assert!(sim_runner.recorded_calls().is_empty());
    }
}
