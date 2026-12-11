use crate::models::RestorePointResult;
use crate::platform::CommandRunner;
use chrono::Utc;

const RESTORE_POINT_SCRIPT: &str = "Enable-ComputerRestore -Drive ($env:SystemDrive + '\\') -ErrorAction SilentlyContinue; Checkpoint-Computer -Description $env:CS_RP_DESC -RestorePointType MODIFY_SETTINGS";

fn sanitize_description(description: &str) -> String {
    let cleaned: String = description
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "CleanShield System Checkpoint".to_string();
    }
    trimmed.chars().take(240).collect()
}

/// Creates a Windows System Restore Point when running on Windows and not in dry-run mode.
/// On non-Windows hosts or when `dry_run` is true, safely returns a simulated result without
/// invoking destructive system commands.
pub fn create_restore_point(
    description: &str,
    runner: &dyn CommandRunner,
    dry_run: bool,
) -> RestorePointResult {
    let safe_desc = sanitize_description(description);
    let now = Utc::now().to_rfc3339();

    if dry_run {
        return RestorePointResult {
            success: true,
            description: safe_desc,
            sequence_number: None,
            created_at: now,
            simulated: true,
            message: "Dry-run mode: skipped Windows System Restore Point creation.".to_string(),
        };
    }

    if !runner.is_windows() {
        return RestorePointResult {
            success: true,
            description: safe_desc,
            sequence_number: None,
            created_at: now,
            simulated: true,
            message: "Simulated mode (non-Windows host): System Restore Point creation skipped."
                .to_string(),
        };
    }

    match runner.run_program(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", RESTORE_POINT_SCRIPT],
        &[("CS_RP_DESC", &safe_desc)],
    ) {
        Ok(output) if output.exit_code == 0 => RestorePointResult {
            success: true,
            description: safe_desc,
            sequence_number: None,
            created_at: now,
            simulated: output.simulated,
            message: if output.simulated {
                "Simulated Windows System Restore Point created.".to_string()
            } else {
                "Windows System Restore Point created successfully.".to_string()
            },
        },
        Ok(output) => {
            let detail = if !output.stderr.trim().is_empty() {
                output.stderr.trim().to_string()
            } else if !output.stdout.trim().is_empty() {
                output.stdout.trim().to_string()
            } else {
                format!("Checkpoint-Computer exited with code {}", output.exit_code)
            };
            RestorePointResult {
                success: false,
                description: safe_desc,
                sequence_number: None,
                created_at: now,
                simulated: output.simulated,
                message: format!("Failed to create Windows System Restore Point: {detail}"),
            }
        }
        Err(err) => RestorePointResult {
            success: false,
            description: safe_desc,
            sequence_number: None,
            created_at: now,
            simulated: false,
            message: format!("Failed to invoke PowerShell for System Restore Point: {err}"),
        },
    }
}
