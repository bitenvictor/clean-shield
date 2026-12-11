use crate::models::{DiskInfo, ProcessMemoryInfo, SystemInfo, SystemMetrics};
use crate::platform::{is_elevated, is_simulation_environment};
use chrono::Utc;
use sysinfo::{Disks, ProcessesToUpdate, System};

const DEFAULT_TOP_PROCESSES: usize = 10;

pub fn collect_system_metrics() -> SystemMetrics {
    let mut sys = System::new_all();
    sys.refresh_memory();
    sys.refresh_cpu_usage();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let total_memory_bytes = sys.total_memory();
    let used_memory_bytes = sys.used_memory();
    let free_memory_bytes = sys.available_memory().max(sys.free_memory());
    let memory_usage_percent = if total_memory_bytes > 0 {
        ((used_memory_bytes as f64 / total_memory_bytes as f64) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };

    let swap_total_bytes = sys.total_swap();
    let swap_used_bytes = sys.used_swap();
    let cpu_usage_percent = sys.global_cpu_usage().clamp(0.0, 100.0);
    let uptime_seconds = System::uptime();

    let disks_list = Disks::new_with_refreshed_list();
    let disks: Vec<DiskInfo> = disks_list
        .iter()
        .map(|d| {
            let total = d.total_space();
            let available = d.available_space();
            let used = total.saturating_sub(available);
            let usage_percent = if total > 0 {
                ((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
            } else {
                0.0
            };
            DiskInfo {
                name: d.name().to_string_lossy().into_owned(),
                mount_point: d.mount_point().to_string_lossy().into_owned(),
                file_system: d.file_system().to_string_lossy().into_owned(),
                total_bytes: total,
                available_bytes: available,
                used_bytes: used,
                usage_percent,
                is_removable: d.is_removable(),
            }
        })
        .collect();

    let processes = sys.processes();
    let process_count = processes.len();

    let mut top_processes: Vec<ProcessMemoryInfo> = processes
        .iter()
        .map(|(pid, proc_info)| ProcessMemoryInfo {
            pid: pid.as_u32(),
            name: proc_info.name().to_string_lossy().into_owned(),
            memory_bytes: proc_info.memory(),
            cpu_usage_percent: proc_info.cpu_usage(),
            exe_path: proc_info
                .exe()
                .map(|p| p.to_string_lossy().into_owned()),
        })
        .collect();

    top_processes.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes));
    top_processes.truncate(DEFAULT_TOP_PROCESSES);

    let cpu_brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Unknown CPU".to_string());

    let system_info = SystemInfo {
        hostname: System::host_name().unwrap_or_else(|| "unknown".to_string()),
        os_name: System::name().unwrap_or_else(|| std::env::consts::OS.to_string()),
        os_version: System::os_version().unwrap_or_else(|| "unknown".to_string()),
        kernel_version: System::kernel_version().unwrap_or_else(|| "unknown".to_string()),
        architecture: System::cpu_arch(),
        cpu_brand,
        cpu_cores: sys.cpus().len(),
        is_elevated: is_elevated(),
        is_simulation: is_simulation_environment(),
    };

    SystemMetrics {
        collected_at: Utc::now().to_rfc3339(),
        total_memory_bytes,
        used_memory_bytes,
        free_memory_bytes,
        memory_usage_percent,
        swap_total_bytes,
        swap_used_bytes,
        cpu_usage_percent,
        uptime_seconds,
        process_count,
        disks,
        top_memory_processes: top_processes,
        system_info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_valid_system_metrics() {
        let metrics = collect_system_metrics();
        assert!(metrics.total_memory_bytes > 0);
        assert!(metrics.memory_usage_percent >= 0.0 && metrics.memory_usage_percent <= 100.0);
        assert!(!metrics.system_info.os_name.is_empty());
        assert!(!metrics.system_info.architecture.is_empty());
        assert!(metrics.top_memory_processes.len() <= DEFAULT_TOP_PROCESSES);
        assert_eq!(
            metrics.system_info.is_simulation,
            !cfg!(target_os = "windows")
        );

        for window in metrics.top_memory_processes.windows(2) {
            assert!(window[0].memory_bytes >= window[1].memory_bytes);
        }
    }
}
