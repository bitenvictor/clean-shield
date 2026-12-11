use crate::models::{
    AuditLevel, AuditLogEntry, CleanerAnalysisReport, DebloatInventory, ExportReportFormat,
    ExportReportRequest, ExportReportResult, MalwareScanReport, ThreatSeverity,
};
use chrono::Utc;
use serde::Serialize;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

/// Escapes HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS
/// when embedding dynamic paths, process names, commands, or log entries into HTML reports.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonReportSummary {
    threat_count: usize,
    critical_threats: usize,
    high_threats: usize,
    reclaimable_bytes: u64,
    cleaner_files: u64,
    uwp_apps_count: usize,
    services_count: usize,
    telemetry_tasks_count: usize,
    audit_log_count: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonReportPayload<'a> {
    generated_at: String,
    language: &'a str,
    summary: JsonReportSummary,
    malware_report: Option<&'a MalwareScanReport>,
    cleaner_report: Option<&'a CleanerAnalysisReport>,
    debloat_inventory: Option<&'a DebloatInventory>,
    audit_logs: Option<&'a [AuditLogEntry]>,
}

/// Exports a security and optimization report in self-contained dark-themed HTML (PT-BR or EN)
/// or pretty-printed JSON to `request.output_path` (or `<data_dir>/reports/CleanShield-Report-<timestamp>.{html,json}`).
pub fn export_report(
    data_dir: &Path,
    request: &ExportReportRequest,
    audit_logs: &[AuditLogEntry],
) -> ExportReportResult {
    let now = Utc::now();
    let exported_at = now.to_rfc3339();
    let ext = match request.format {
        ExportReportFormat::Html => "html",
        ExportReportFormat::Json => "json",
    };

    let target_path: PathBuf = match request
        .output_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(custom) => PathBuf::from(custom),
        None => data_dir
            .join("reports")
            .join(format!("CleanShield-Report-{}.{}", now.format("%Y%m%d-%H%M%S"), ext)),
    };

    if let Some(parent) = target_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Err(err) = fs::create_dir_all(parent) {
            return ExportReportResult {
                success: false,
                format: request.format,
                file_path: target_path.to_string_lossy().into_owned(),
                size_bytes: 0,
                exported_at,
                message: format!(
                    "Failed to create report directory `{}`: {err}",
                    parent.display()
                ),
            };
        }
    }

    let content_res = match request.format {
        ExportReportFormat::Json => build_json_report(request, audit_logs, &exported_at),
        ExportReportFormat::Html => Ok(build_html_report(request, audit_logs, &exported_at)),
    };

    let content = match content_res {
        Ok(c) => c,
        Err(err) => {
            return ExportReportResult {
                success: false,
                format: request.format,
                file_path: target_path.to_string_lossy().into_owned(),
                size_bytes: 0,
                exported_at,
                message: err,
            };
        }
    };

    let size_bytes = content.len() as u64;
    if let Err(err) = fs::write(&target_path, content.as_bytes()) {
        return ExportReportResult {
            success: false,
            format: request.format,
            file_path: target_path.to_string_lossy().into_owned(),
            size_bytes: 0,
            exported_at,
            message: format!("Failed to write report `{}`: {err}", target_path.display()),
        };
    }

    let path_str = target_path.to_string_lossy().into_owned();
    let is_pt = request.language.to_ascii_lowercase().starts_with("pt");
    let message = if is_pt {
        format!("Relatório exportado com sucesso em {path_str}")
    } else {
        format!("Report exported successfully to {path_str}")
    };

    ExportReportResult {
        success: true,
        format: request.format,
        file_path: path_str,
        size_bytes,
        exported_at,
        message,
    }
}

fn build_json_report(
    request: &ExportReportRequest,
    audit_logs: &[AuditLogEntry],
    generated_at: &str,
) -> Result<String, String> {
    let malware = if request.include_malware {
        request.malware_report.as_ref()
    } else {
        None
    };
    let cleaner = if request.include_cleaner {
        request.cleaner_report.as_ref()
    } else {
        None
    };
    let debloat = if request.include_debloat {
        request.debloat_inventory.as_ref()
    } else {
        None
    };
    let logs = if request.include_audit_logs {
        Some(audit_logs)
    } else {
        None
    };

    let payload = JsonReportPayload {
        generated_at: generated_at.to_string(),
        language: &request.language,
        summary: JsonReportSummary {
            threat_count: malware.map(|m| m.findings.len()).unwrap_or(0),
            critical_threats: malware.map(|m| m.critical_count).unwrap_or(0),
            high_threats: malware.map(|m| m.high_count).unwrap_or(0),
            reclaimable_bytes: cleaner.map(|c| c.total_reclaimable_bytes).unwrap_or(0),
            cleaner_files: cleaner.map(|c| c.total_file_count).unwrap_or(0),
            uwp_apps_count: debloat.map(|d| d.uwp_apps.len()).unwrap_or(0),
            services_count: debloat.map(|d| d.services.len()).unwrap_or(0),
            telemetry_tasks_count: debloat.map(|d| d.telemetry_tasks.len()).unwrap_or(0),
            audit_log_count: logs.map(|l| l.len()).unwrap_or(0),
        },
        malware_report: malware,
        cleaner_report: cleaner,
        debloat_inventory: debloat,
        audit_logs: logs,
    };

    serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("Failed to serialize JSON report: {e}"))
}

struct Labels {
    lang_attr: &'static str,
    title: &'static str,
    subtitle: &'static str,
    generated_at: &'static str,
    exec_summary: &'static str,
    threats_card: &'static str,
    reclaimable_card: &'static str,
    debloat_card: &'static str,
    audit_card: &'static str,
    malware_section: &'static str,
    cleaner_section: &'static str,
    debloat_section: &'static str,
    audit_section: &'static str,
    no_malware_data: &'static str,
    no_findings: &'static str,
    no_cleaner_data: &'static str,
    no_debloat_data: &'static str,
    no_audit_data: &'static str,
    severity: &'static str,
    source: &'static str,
    finding: &'static str,
    path_or_target: &'static str,
    category: &'static str,
    tier: &'static str,
    files: &'static str,
    size: &'static str,
    paths: &'static str,
    timestamp: &'static str,
    level: &'static str,
    module: &'static str,
    action: &'static str,
    details: &'static str,
    uwp_apps: &'static str,
    services: &'static str,
    telemetry_tasks: &'static str,
    startup_items: &'static str,
    status: &'static str,
    profile: &'static str,
    protected_badge: &'static str,
    simulated_badge: &'static str,
    dry_run_badge: &'static str,
}

fn labels_for(language: &str) -> Labels {
    if language.to_ascii_lowercase().starts_with("pt") {
        Labels {
            lang_attr: "pt-BR",
            title: "Relatório de Segurança e Otimização — CleanShield",
            subtitle: "Diagnóstico consolidado de malware, limpeza de arquivos, debloat e auditoria",
            generated_at: "Gerado em",
            exec_summary: "Resumo Executivo",
            threats_card: "Ameaças Detectadas",
            reclaimable_card: "Espaço Recuperável",
            debloat_card: "Itens de Debloat / Serviços",
            audit_card: "Eventos de Auditoria",
            malware_section: "Verificação de Malware e Persistência",
            cleaner_section: "Análise de Arquivos Temporários e Cache",
            debloat_section: "Inventário de Debloat, Inicialização e Telemetria",
            audit_section: "Registros de Auditoria",
            no_malware_data: "Nenhum relatório de malware fornecido para esta exportação.",
            no_findings: "Nenhuma ameaça detectada nesta verificação.",
            no_cleaner_data: "Nenhum relatório de limpeza fornecido para esta exportação.",
            no_debloat_data: "Nenhum inventário de debloat fornecido para esta exportação.",
            no_audit_data: "Nenhum registro de auditoria disponível.",
            severity: "Severidade",
            source: "Origem",
            finding: "Detecção",
            path_or_target: "Caminho / Alvo",
            category: "Categoria",
            tier: "Nível",
            files: "Arquivos",
            size: "Tamanho",
            paths: "Caminhos Resolvidos",
            timestamp: "Data/Hora",
            level: "Nível",
            module: "Módulo",
            action: "Ação",
            details: "Detalhes",
            uwp_apps: "Aplicativos UWP",
            services: "Serviços Opcionais",
            telemetry_tasks: "Tarefas de Telemetria",
            startup_items: "Itens de Inicialização",
            status: "Estado",
            profile: "Perfil",
            protected_badge: "Protegido",
            simulated_badge: "Simulado",
            dry_run_badge: "Dry-Run",
        }
    } else {
        Labels {
            lang_attr: "en",
            title: "CleanShield Security & Optimization Report",
            subtitle: "Consolidated diagnostics for malware, junk cleanup, debloat, and audit trail",
            generated_at: "Generated at",
            exec_summary: "Executive Summary",
            threats_card: "Detected Threats",
            reclaimable_card: "Reclaimable Space",
            debloat_card: "Debloat / Services Items",
            audit_card: "Audit Events",
            malware_section: "Malware & Persistence Scan",
            cleaner_section: "Junk & Cache Analysis",
            debloat_section: "Debloat, Startup & Telemetry Inventory",
            audit_section: "Audit Trail Logs",
            no_malware_data: "No malware scan report was included in this export.",
            no_findings: "No threats were detected in this scan.",
            no_cleaner_data: "No junk cleaner analysis was included in this export.",
            no_debloat_data: "No debloat inventory was included in this export.",
            no_audit_data: "No audit log entries recorded.",
            severity: "Severity",
            source: "Source",
            finding: "Finding",
            path_or_target: "Path / Target",
            category: "Category",
            tier: "Tier",
            files: "Files",
            size: "Size",
            paths: "Resolved Paths",
            timestamp: "Timestamp",
            level: "Level",
            module: "Module",
            action: "Action",
            details: "Details",
            uwp_apps: "UWP Applications",
            services: "Optional Services",
            telemetry_tasks: "Telemetry Scheduled Tasks",
            startup_items: "Startup Items",
            status: "Status",
            profile: "Profile",
            protected_badge: "Protected",
            simulated_badge: "Simulated",
            dry_run_badge: "Dry-Run",
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn severity_badge_class(sev: ThreatSeverity) -> &'static str {
    match sev {
        ThreatSeverity::Critical => "badge-critical",
        ThreatSeverity::High => "badge-high",
        ThreatSeverity::Medium => "badge-medium",
        ThreatSeverity::Low => "badge-low",
    }
}

fn audit_badge_class(level: AuditLevel) -> &'static str {
    match level {
        AuditLevel::Error => "badge-critical",
        AuditLevel::Warning => "badge-medium",
        AuditLevel::Success => "badge-success",
        AuditLevel::Info => "badge-info",
    }
}

fn build_html_report(
    request: &ExportReportRequest,
    audit_logs: &[AuditLogEntry],
    generated_at: &str,
) -> String {
    let is_pt = request.language.to_ascii_lowercase().starts_with("pt");
    let l = labels_for(&request.language);

    let threat_count = request
        .malware_report
        .as_ref()
        .filter(|_| request.include_malware)
        .map(|m| m.findings.len())
        .unwrap_or(0);
    let reclaimable_bytes = request
        .cleaner_report
        .as_ref()
        .filter(|_| request.include_cleaner)
        .map(|c| c.total_reclaimable_bytes)
        .unwrap_or(0);
    let debloat_total = request
        .debloat_inventory
        .as_ref()
        .filter(|_| request.include_debloat)
        .map(|d| d.uwp_apps.len() + d.services.len() + d.telemetry_tasks.len() + d.startup_items.len())
        .unwrap_or(0);
    let audit_total = if request.include_audit_logs {
        audit_logs.len()
    } else {
        0
    };

    let mut html = String::with_capacity(8192);
    let _ = write!(
        html,
        r#"<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title}</title>
<style>
  :root {{
    --bg: #0a0f1c;
    --surface: #111827;
    --surface-alt: #162033;
    --border: #24324a;
    --text: #e5e7eb;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --success: #10b981;
    --warning: #f59e0b;
    --danger: #ef4444;
    --critical: #dc2626;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 24px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  header {{
    background: linear-gradient(135deg, #0f172a 0%, #162033 100%);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 24px 28px;
    margin-bottom: 24px;
  }}
  h1 {{ margin: 0 0 6px; font-size: 1.55rem; color: #f8fafc; }}
  .subtitle {{ margin: 0; color: var(--muted); font-size: 0.95rem; }}
  .meta {{ margin-top: 12px; font-size: 0.85rem; color: var(--accent); }}
  .grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
  }}
  .card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px 20px;
  }}
  .card-label {{ font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
  .card-value {{ margin-top: 6px; font-size: 1.6rem; font-weight: 700; color: #f8fafc; }}
  section {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 22px;
    margin-bottom: 20px;
  }}
  h2 {{ margin: 0 0 14px; font-size: 1.18rem; color: #f8fafc; border-bottom: 1px solid var(--border); padding-bottom: 10px; }}
  h3 {{ margin: 18px 0 10px; font-size: 1rem; color: var(--accent); }}
  .empty {{ color: var(--muted); font-style: italic; margin: 6px 0; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; background: var(--surface-alt); }}
  tr:hover td {{ background: rgba(56, 189, 248, 0.04); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; color: #cbd5e1; word-break: break-all; }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.74rem;
    font-weight: 600;
    text-transform: uppercase;
  }}
  .badge-critical {{ background: rgba(220, 38, 38, 0.2); color: #fca5a5; border: 1px solid rgba(220, 38, 38, 0.45); }}
  .badge-high {{ background: rgba(239, 68, 68, 0.18); color: #fdba74; border: 1px solid rgba(239, 68, 68, 0.4); }}
  .badge-medium {{ background: rgba(245, 158, 11, 0.18); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.4); }}
  .badge-low, .badge-info {{ background: rgba(56, 189, 248, 0.16); color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.35); }}
  .badge-success {{ background: rgba(16, 185, 129, 0.18); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.4); }}
  @media print {{
    body {{ background: #ffffff; color: #111827; padding: 0; }}
    header, .card, section {{ background: #ffffff; border-color: #cbd5e1; }}
    h1, h2, .card-value {{ color: #111827; }}
    code {{ color: #334155; }}
  }}
</style>
</head>
<body>
<div class="container">
<header>
  <h1>{title}</h1>
  <p class="subtitle">{subtitle}</p>
  <div class="meta">{generated_label}: <code>{generated_at}</code></div>
</header>

<div class="grid" aria-label="{exec_summary}">
  <div class="card"><div class="card-label">{threats_card}</div><div class="card-value">{threat_count}</div></div>
  <div class="card"><div class="card-label">{reclaimable_card}</div><div class="card-value">{reclaimable_str}</div></div>
  <div class="card"><div class="card-label">{debloat_card}</div><div class="card-value">{debloat_total}</div></div>
  <div class="card"><div class="card-label">{audit_card}</div><div class="card-value">{audit_total}</div></div>
</div>
"#,
        lang = l.lang_attr,
        title = escape_html(l.title),
        subtitle = escape_html(l.subtitle),
        generated_label = escape_html(l.generated_at),
        generated_at = escape_html(generated_at),
        exec_summary = escape_html(l.exec_summary),
        threats_card = escape_html(l.threats_card),
        reclaimable_card = escape_html(l.reclaimable_card),
        reclaimable_str = escape_html(&format_bytes(reclaimable_bytes)),
        debloat_card = escape_html(l.debloat_card),
        audit_card = escape_html(l.audit_card),
    );

    if request.include_malware {
        let _ = writeln!(html, "<section><h2>{}</h2>", escape_html(l.malware_section));
        match &request.malware_report {
            None => {
                let _ = writeln!(html, "<p class=\"empty\">{}</p>", escape_html(l.no_malware_data));
            }
            Some(report) => {
                if report.findings.is_empty() {
                    let _ = writeln!(html, "<p class=\"empty\">{}</p>", escape_html(l.no_findings));
                } else {
                    let _ = writeln!(
                        html,
                        "<div class=\"table-wrap\"><table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
                        escape_html(l.severity),
                        escape_html(l.source),
                        escape_html(l.finding),
                        escape_html(l.path_or_target)
                    );
                    for f in &report.findings {
                        let target = f
                            .file_path
                            .as_deref()
                            .or(f.process_name.as_deref())
                            .unwrap_or("-");
                        let _ = writeln!(
                            html,
                            "<tr><td><span class=\"badge {}\">{:?}</span></td><td>{:?}</td><td><strong>{}</strong><br/>{}</td><td><code>{}</code></td></tr>",
                            severity_badge_class(f.severity),
                            f.severity,
                            f.source,
                            escape_html(&f.title),
                            escape_html(&f.description),
                            escape_html(target),
                        );
                    }
                    let _ = writeln!(html, "</tbody></table></div>");
                }
            }
        }
        let _ = writeln!(html, "</section>");
    }

    if request.include_cleaner {
        let _ = writeln!(html, "<section><h2>{}</h2>", escape_html(l.cleaner_section));
        match &request.cleaner_report {
            None => {
                let _ = writeln!(html, "<p class=\"empty\">{}</p>", escape_html(l.no_cleaner_data));
            }
            Some(report) => {
                let _ = writeln!(
                    html,
                    "<div class=\"table-wrap\"><table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
                    escape_html(l.category),
                    escape_html(l.tier),
                    escape_html(l.finding),
                    escape_html(l.files),
                    escape_html(l.size),
                    escape_html(l.paths)
                );
                for item in &report.items {
                    let item_name = if is_pt { &item.name_pt } else { &item.name_en };
                    let item_desc = if is_pt {
                        &item.description_pt
                    } else {
                        &item.description_en
                    };
                    let joined_paths = if item.resolved_paths.is_empty() {
                        "-".to_string()
                    } else {
                        item.resolved_paths.join("; ")
                    };
                    let _ = writeln!(
                        html,
                        "<tr><td>{}</td><td>{:?}</td><td><strong>{}</strong><br/>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                        escape_html(&item.category),
                        item.tier,
                        escape_html(item_name),
                        escape_html(item_desc),
                        item.file_count,
                        escape_html(&format_bytes(item.total_bytes)),
                        escape_html(&joined_paths),
                    );
                }
                let _ = writeln!(html, "</tbody></table></div>");
            }
        }
        let _ = writeln!(html, "</section>");
    }

    if request.include_debloat {
        let _ = writeln!(html, "<section><h2>{}</h2>", escape_html(l.debloat_section));
        match &request.debloat_inventory {
            None => {
                let _ = writeln!(html, "<p class=\"empty\">{}</p>", escape_html(l.no_debloat_data));
            }
            Some(inv) => {
                if !inv.uwp_apps.is_empty() {
                    let _ = writeln!(
                        html,
                        "<h3>{}</h3><div class=\"table-wrap\"><table><thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
                        escape_html(l.uwp_apps),
                        escape_html(l.finding),
                        escape_html(l.path_or_target),
                        escape_html(l.status)
                    );
                    for app in &inv.uwp_apps {
                        let status_badge = if app.is_protected {
                            format!("<span class=\"badge badge-info\">{}</span>", escape_html(l.protected_badge))
                        } else if !app.installed {
                            "Removed".to_string()
                        } else if app.background_disabled {
                            "Background Disabled".to_string()
                        } else {
                            "Installed".to_string()
                        };
                        let _ = writeln!(
                            html,
                            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                            escape_html(&app.display_name),
                            escape_html(&app.package_name),
                            status_badge,
                        );
                    }
                    let _ = writeln!(html, "</tbody></table></div>");
                }

                if !inv.services.is_empty() {
                    let _ = writeln!(
                        html,
                        "<h3>{}</h3><div class=\"table-wrap\"><table><thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
                        escape_html(l.services),
                        escape_html(l.path_or_target),
                        escape_html(l.profile),
                        escape_html(l.status)
                    );
                    for svc in &inv.services {
                        let _ = writeln!(
                            html,
                            "<tr><td><strong>{}</strong> (<code>{}</code>)</td><td>{:?}</td><td>{} ({})</td></tr>",
                            escape_html(&svc.display_name),
                            escape_html(&svc.name),
                            svc.profile,
                            escape_html(&svc.startup_type),
                            escape_html(&svc.status),
                        );
                    }
                    let _ = writeln!(html, "</tbody></table></div>");
                }

                if !inv.telemetry_tasks.is_empty() {
                    let _ = writeln!(
                        html,
                        "<h3>{}</h3><div class=\"table-wrap\"><table><thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
                        escape_html(l.telemetry_tasks),
                        escape_html(l.path_or_target),
                        escape_html(l.profile),
                        escape_html(l.status)
                    );
                    for task in &inv.telemetry_tasks {
                        let _ = writeln!(
                            html,
                            "<tr><td><strong>{}</strong><br/><code>{}</code></td><td>{:?}</td><td>{}</td></tr>",
                            escape_html(&task.display_name),
                            escape_html(&task.task_path),
                            task.profile,
                            escape_html(&task.state),
                        );
                    }
                    let _ = writeln!(html, "</tbody></table></div>");
                }

                if !inv.startup_items.is_empty() {
                    let _ = writeln!(
                        html,
                        "<h3>{}</h3><div class=\"table-wrap\"><table><thead><tr><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
                        escape_html(l.startup_items),
                        escape_html(l.finding),
                        escape_html(l.path_or_target),
                        escape_html(l.status)
                    );
                    for item in &inv.startup_items {
                        let _ = writeln!(
                            html,
                            "<tr><td>{}</td><td><code>{}</code><br/><small>{}</small></td><td>{}</td></tr>",
                            escape_html(&item.name),
                            escape_html(&item.command),
                            escape_html(&item.location),
                            if item.enabled { "Enabled" } else { "Disabled" },
                        );
                    }
                    let _ = writeln!(html, "</tbody></table></div>");
                }
            }
        }
        let _ = writeln!(html, "</section>");
    }

    if request.include_audit_logs {
        let _ = writeln!(html, "<section><h2>{}</h2>", escape_html(l.audit_section));
        if audit_logs.is_empty() {
            let _ = writeln!(html, "<p class=\"empty\">{}</p>", escape_html(l.no_audit_data));
        } else {
            let _ = writeln!(
                html,
                "<div class=\"table-wrap\"><table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
                escape_html(l.timestamp),
                escape_html(l.level),
                escape_html(l.module),
                escape_html(l.action),
                escape_html(l.details)
            );
            for entry in audit_logs {
                let mut flags = String::new();
                if entry.dry_run {
                    let _ = write!(
                        flags,
                        " <span class=\"badge badge-info\">{}</span>",
                        escape_html(l.dry_run_badge)
                    );
                }
                if entry.simulated {
                    let _ = write!(
                        flags,
                        " <span class=\"badge badge-medium\">{}</span>",
                        escape_html(l.simulated_badge)
                    );
                }
                let _ = writeln!(
                    html,
                    "<tr><td><code>{}</code></td><td><span class=\"badge {}\">{:?}</span></td><td>{}</td><td><code>{}</code>{}</td><td>{}</td></tr>",
                    escape_html(&entry.timestamp),
                    audit_badge_class(entry.level),
                    entry.level,
                    escape_html(&entry.module),
                    escape_html(&entry.action),
                    flags,
                    escape_html(&entry.details),
                );
            }
            let _ = writeln!(html, "</tbody></table></div>");
        }
        let _ = writeln!(html, "</section>");
    }

    html.push_str("</div>\n</body>\n</html>\n");
    html
}
