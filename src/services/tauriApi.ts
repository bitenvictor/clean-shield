import { invoke } from "@tauri-apps/api/core";
import type {
  AppSettings,
  AuditLogEntry,
  CleanerAnalysisReport,
  CleanerCleanRequest,
  CleanerCleanResult,
  CleanerScanItem,
  DebloatActionResult,
  DebloatApplyRequest,
  DebloatInventory,
  ExportReportRequest,
  ExportReportResult,
  MalwareScanReport,
  MalwareScanRequest,
  PersistenceItem,
  QuarantineActionResult,
  QuarantineItem,
  QuickScanApplyRequest,
  QuickScanApplyResult,
  QuickScanPreview,
  RestorePointResult,
  RollbackChange,
  RollbackResult,
  RollbackSnapshot,
  ServiceItem,
  StartupItem,
  SystemMetrics,
  TelemetryTaskItem,
  ThreatFinding,
  UwpAppInfo,
  VirusTotalResult,
} from "../types/api";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

const SETTINGS_STORAGE_KEY = "cleanshield.settings.v1";

function nowIso(): string {
  return new Date().toISOString();
}

function makeId(prefix: string): string {
  return `${prefix}-${Math.random().toString(36).slice(2, 10)}`;
}

// ============================================================================
// Stateful Browser Fallback Mocks (used only when running outside Tauri)
// ============================================================================

let mockSettings: AppSettings = loadStoredSettings();

function loadStoredSettings(): AppSettings {
  const defaults: AppSettings = {
    language: "pt-BR",
    theme: "dark",
    dryRun: false,
    virusTotalApiKey: null,
    autoRestorePoint: true,
    quarantineDir: null,
  };
  if (typeof window === "undefined" || !window.localStorage) {
    return defaults;
  }
  try {
    const raw = window.localStorage.getItem(SETTINGS_STORAGE_KEY);
    if (!raw) return defaults;
    return { ...defaults, ...JSON.parse(raw) };
  } catch {
    return defaults;
  }
}

let mockQuarantine: QuarantineItem[] = [
  {
    id: "q-demo-1",
    itemType: "file",
    name: "invoice_scan.pdf.exe",
    originalPath: "C:\\Users\\Victor\\Downloads\\invoice_scan.pdf.exe",
    quarantinePath: "C:\\ProgramData\\CleanShield\\Quarantine\\q-demo-1.quar",
    sha256: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
    sizeBytes: 245760,
    severity: "critical",
    reason: "EICAR / Suspicious double extension executable in Downloads",
    source: "hashIoc",
    quarantinedAt: "2026-12-10T18:22:00.000Z",
    originalLocationMeta: null,
    restorable: true,
    simulated: true,
  },
];

let mockPersistenceItems: PersistenceItem[] = [
  {
    id: "pers-1",
    name: "OneDrive",
    location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    kind: "registry_run",
    command: "\"C:\\Users\\Victor\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe\" /background",
    executablePath: "C:\\Users\\Victor\\AppData\\Local\\Microsoft\\OneDrive\\OneDrive.exe",
    publisher: "Microsoft Corporation",
    signatureStatus: "signedValid",
    sha256: "9b1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef",
    suspicious: false,
    suspicionReasons: [],
    enabled: true,
  },
  {
    id: "pers-2",
    name: "SysHealthUpdater",
    location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    kind: "registry_run",
    command: "powershell.exe -WindowStyle Hidden -ExecutionPolicy Bypass -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
    executablePath: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    publisher: null,
    signatureStatus: "unsigned",
    sha256: null,
    suspicious: true,
    suspicionReasons: [
      "Hidden PowerShell with -enc Base64 payload in HKCU Run key",
      "Unsigned startup command referencing System32 interpreter",
    ],
    enabled: true,
  },
  {
    id: "pers-3",
    name: "TempTelemetryHelper",
    location: "C:\\Users\\Victor\\AppData\\Local\\Temp\\updater_helper.bat",
    kind: "scheduled_task",
    command: "cmd.exe /c %TEMP%\\updater_helper.bat",
    executablePath: "C:\\Users\\Victor\\AppData\\Local\\Temp\\updater_helper.bat",
    publisher: null,
    signatureStatus: "unsigned",
    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    suspicious: true,
    suspicionReasons: ["Scheduled task executes script from %TEMP%"],
    enabled: true,
  },
];

let mockFindings: ThreatFinding[] = [
  {
    id: "find-1",
    title: "Hidden PowerShell EncodedCommand Persistence",
    description:
      "Startup entry `SysHealthUpdater` launches PowerShell with `-WindowStyle Hidden` and Base64 `-enc` payload.",
    severity: "critical",
    source: "persistence",
    filePath: null,
    sha256: null,
    processName: "powershell.exe",
    pid: null,
    signatureStatus: "unsigned",
    ruleId: "heur-ps-encoded-command",
    recommendedAction: "quarantine",
    detectedAt: nowIso(),
    quarantinable: true,
    persistenceItemId: "pers-2",
    metadata: { location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
  },
  {
    id: "find-2",
    title: "Temp Folder Script Persistence (TempTelemetryHelper)",
    description:
      "Scheduled task executes a script inside `%TEMP%`, a common persistence technique.",
    severity: "high",
    source: "heuristic",
    filePath: "C:\\Users\\Victor\\AppData\\Local\\Temp\\updater_helper.bat",
    sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    processName: null,
    pid: null,
    signatureStatus: "unsigned",
    ruleId: "heur-suspicious-temp-exec",
    recommendedAction: "quarantine",
    detectedAt: nowIso(),
    quarantinable: true,
    persistenceItemId: "pers-3",
    metadata: null,
  },
];

let mockCleanerItems: CleanerScanItem[] = [
  {
    id: "user_temp",
    namePt: "Arquivos Temporários do Usuário",
    nameEn: "User Temporary Files",
    descriptionPt: "Arquivos temporários criados por aplicativos no perfil do usuário.",
    descriptionEn: "Temporary files created by applications under the user profile.",
    tier: "default",
    category: "System Temp",
    specialAction: "none",
    preservesNotePt: "Arquivos em uso são ignorados com segurança.",
    preservesNoteEn: "Files currently locked by running apps are skipped.",
    resolvedPaths: ["C:\\Users\\Victor\\AppData\\Local\\Temp"],
    fileCount: 1284,
    totalBytes: 684_500_000,
    selectedByDefault: true,
    requiresElevation: false,
    accessible: true,
    warnings: [],
  },
  {
    id: "windows_update_cache",
    namePt: "Cache de Downloads do Windows Update",
    nameEn: "Windows Update Download Cache",
    descriptionPt: "Pacotes antigos já baixados em SoftwareDistribution\\Download.",
    descriptionEn: "Old downloaded packages in SoftwareDistribution\\Download.",
    tier: "default",
    category: "Windows Servicing",
    specialAction: "windows_update",
    preservesNotePt: "Preserva histórico de atualizações instaladas.",
    preservesNoteEn: "Preserves installed Windows Update history.",
    resolvedPaths: ["C:\\Windows\\SoftwareDistribution\\Download"],
    fileCount: 342,
    totalBytes: 1_940_000_000,
    selectedByDefault: true,
    requiresElevation: true,
    accessible: true,
    warnings: [],
  },
  {
    id: "chrome_cache",
    namePt: "Cache do Google Chrome",
    nameEn: "Google Chrome Cache",
    descriptionPt: "Cache de navegação, imagens e scripts temporários do Chrome.",
    descriptionEn: "Temporary web cache and GPU cache for Google Chrome.",
    tier: "default",
    category: "Browser Caches",
    specialAction: "none",
    preservesNotePt: "Preserva senhas, cookies, sessões e favoritos.",
    preservesNoteEn: "Preserves passwords, cookies, active sessions, and bookmarks.",
    resolvedPaths: ["C:\\Users\\Victor\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache"],
    fileCount: 4120,
    totalBytes: 512_000_000,
    selectedByDefault: true,
    requiresElevation: false,
    accessible: true,
    warnings: [],
  },
  {
    id: "edge_cache",
    namePt: "Cache do Microsoft Edge",
    nameEn: "Microsoft Edge Cache",
    descriptionPt: "Cache web e Code Cache do Microsoft Edge.",
    descriptionEn: "Web cache and Code Cache for Microsoft Edge.",
    tier: "default",
    category: "Browser Caches",
    specialAction: "none",
    preservesNotePt: "Preserva senhas, cookies, sessões e favoritos.",
    preservesNoteEn: "Preserves passwords, cookies, sessions, and bookmarks.",
    resolvedPaths: ["C:\\Users\\Victor\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Cache"],
    fileCount: 1930,
    totalBytes: 318_000_000,
    selectedByDefault: true,
    requiresElevation: false,
    accessible: true,
    warnings: [],
  },
  {
    id: "recycle_bin",
    namePt: "Lixeira do Windows",
    nameEn: "Windows Recycle Bin",
    descriptionPt: "Arquivos excluídos aguardando esvaziamento.",
    descriptionEn: "Deleted files waiting inside the Recycle Bin.",
    tier: "default",
    category: "System Temp",
    specialAction: "recycle_bin",
    preservesNotePt: "Remove apenas arquivos já enviados à Lixeira.",
    preservesNoteEn: "Only deletes files already moved to the Recycle Bin.",
    resolvedPaths: ["$Recycle.Bin"],
    fileCount: 47,
    totalBytes: 420_000_000,
    selectedByDefault: true,
    requiresElevation: false,
    accessible: true,
    warnings: [],
  },
  {
    id: "dism_winsxs",
    namePt: "Limpeza de Componentes do Windows (DISM WinSxS)",
    nameEn: "Windows Component Store Cleanup (DISM WinSxS)",
    descriptionPt: "Remove versões antigas substituídas de componentes via DISM.",
    descriptionEn: "Removes superseded Windows component backups via DISM.",
    tier: "advanced",
    category: "Advanced OS Servicing",
    specialAction: "dism",
    preservesNotePt: "Mantém componentes ativos; operação pode demorar alguns minutos.",
    preservesNoteEn: "Keeps active OS components; operation may take a few minutes.",
    resolvedPaths: ["C:\\Windows\\WinSxS\\Temp"],
    fileCount: 890,
    totalBytes: 2_350_000_000,
    selectedByDefault: false,
    requiresElevation: true,
    accessible: true,
    warnings: [],
  },
  {
    id: "npm_cache",
    namePt: "Cache de Pacotes npm",
    nameEn: "npm Package Cache",
    descriptionPt: "Tarballs em cache global do Node/npm.",
    descriptionEn: "Global Node/npm cached tarballs.",
    tier: "advanced",
    category: "Developer Caches",
    specialAction: "none",
    preservesNotePt: "Preserva node_modules dos seus projetos.",
    preservesNoteEn: "Preserves project node_modules directories.",
    resolvedPaths: ["C:\\Users\\Victor\\AppData\\Local\\npm-cache"],
    fileCount: 2450,
    totalBytes: 790_000_000,
    selectedByDefault: false,
    requiresElevation: false,
    accessible: true,
    warnings: [],
  },
];

let mockUwpApps: UwpAppInfo[] = [
  {
    id: "prot-windows-store",
    packageName: "Microsoft.WindowsStore",
    packageFullName: "Microsoft.WindowsStore_22409.1401.6.0_x64__8wekyb3d8bbwe",
    displayName: "Microsoft Store",
    publisher: "Microsoft Corporation",
    version: "22409.1401.6.0",
    category: "System Core",
    riskLevel: "protected",
    recommendedProfile: null,
    isProtected: true,
    protectedReasonPt: "Loja oficial do Windows; essencial para atualizar apps do sistema.",
    protectedReasonEn: "Official Microsoft Store; required to update core system apps.",
    descriptionPt: "Componente protegido da Microsoft Store.",
    descriptionEn: "Protected Microsoft Store core component.",
    estimatedRamMb: 0,
    installed: true,
    backgroundDisabled: false,
    wingetId: null,
  },
  {
    id: "prot-sechealth-ui",
    packageName: "Microsoft.SecHealthUI",
    packageFullName: "Microsoft.SecHealthUI_1000.25992.0.9000_x64__8wekyb3d8bbwe",
    displayName: "Windows Security (Defender UI)",
    publisher: "Microsoft Corporation",
    version: "1000.25992.0.9000",
    category: "Security",
    riskLevel: "protected",
    recommendedProfile: null,
    isProtected: true,
    protectedReasonPt: "Interface da Segurança do Windows (Defender). Nunca deve ser removida.",
    protectedReasonEn: "Windows Security (Defender) UI host. Critical security component.",
    descriptionPt: "Interface protegida do Windows Defender.",
    descriptionEn: "Protected Windows Defender Security UI.",
    estimatedRamMb: 0,
    installed: true,
    backgroundDisabled: false,
    wingetId: null,
  },
  {
    id: "bloat-copilot",
    packageName: "Microsoft.Copilot",
    packageFullName: "Microsoft.Copilot_1.24112.132.0_x64__8wekyb3d8bbwe",
    displayName: "Microsoft Copilot",
    publisher: "Microsoft Corporation",
    version: "1.24112.132.0",
    category: "Assistant & AI",
    riskLevel: "safe",
    recommendedProfile: "recommended",
    isProtected: false,
    protectedReasonPt: null,
    protectedReasonEn: null,
    descriptionPt: "Aplicativo web Copilot que mantém processo WebView residente em RAM.",
    descriptionEn: "Microsoft Copilot PWA keeping a background WebView process in RAM.",
    estimatedRamMb: 160,
    installed: true,
    backgroundDisabled: false,
    wingetId: "9NHT9RB2F4HD",
  },
  {
    id: "bloat-clipchamp",
    packageName: "Clipchamp.Clipchamp",
    packageFullName: "Clipchamp.Clipchamp_3.1.11920.0_neutral__yxz26nhyzhsrt",
    displayName: "Microsoft Clipchamp",
    publisher: "Microsoft Corporation",
    version: "3.1.11920.0",
    category: "Media",
    riskLevel: "safe",
    recommendedProfile: "recommended",
    isProtected: false,
    protectedReasonPt: null,
    protectedReasonEn: null,
    descriptionPt: "Editor de vídeo pré-instalado com anúncios e recursos pagos.",
    descriptionEn: "Preinstalled video editor with upsells and cloud prompts.",
    estimatedRamMb: 140,
    installed: true,
    backgroundDisabled: false,
    wingetId: "Clipchamp.Clipchamp",
  },
  {
    id: "bloat-cortana",
    packageName: "Microsoft.549981C3F5F10",
    packageFullName: "Microsoft.549981C3F5F10_4.2308.1005.0_x64__8wekyb3d8bbwe",
    displayName: "Cortana",
    publisher: "Microsoft Corporation",
    version: "4.2308.1005.0",
    category: "Assistant & AI",
    riskLevel: "safe",
    recommendedProfile: "conservative",
    isProtected: false,
    protectedReasonPt: null,
    protectedReasonEn: null,
    descriptionPt: "Assistente legada Cortana (descontinuada); segura para remoção.",
    descriptionEn: "Deprecated Cortana app; safe to uninstall cleanly.",
    estimatedRamMb: 110,
    installed: true,
    backgroundDisabled: false,
    wingetId: "9NFFX4SZZ23L",
  },
  {
    id: "bloat-bing-news",
    packageName: "Microsoft.BingNews",
    packageFullName: "Microsoft.BingNews_4.55.62231.0_x64__8wekyb3d8bbwe",
    displayName: "Microsoft News",
    publisher: "Microsoft Corporation",
    version: "4.55.62231.0",
    category: "Bing & Feeds",
    riskLevel: "safe",
    recommendedProfile: "conservative",
    isProtected: false,
    protectedReasonPt: null,
    protectedReasonEn: null,
    descriptionPt: "Feed de notícias MSN com notificações e sincronização em segundo plano.",
    descriptionEn: "MSN news feed app with background sync and notifications.",
    estimatedRamMb: 85,
    installed: true,
    backgroundDisabled: false,
    wingetId: "9WZDNCRFHVFW",
  },
];

let mockStartupItems: StartupItem[] = [
  {
    id: "st-steam",
    name: "Steam",
    command: "\"C:\\Program Files (x86)\\Steam\\steam.exe\" -silent",
    location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    publisher: "Valve Corporation",
    enabled: true,
    impactEstimate: "high",
    signatureStatus: "signedValid",
    isProtected: false,
  },
  {
    id: "st-discord",
    name: "Discord",
    command: "\"C:\\Users\\Victor\\AppData\\Local\\Discord\\Update.exe\" --processStart Discord.exe",
    location: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    publisher: "Discord Inc.",
    enabled: true,
    impactEstimate: "high",
    signatureStatus: "signedValid",
    isProtected: false,
  },
  {
    id: "st-securityhealth",
    name: "SecurityHealth",
    command: "%windir%\\system32\\SecurityHealthSystray.exe",
    location: "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    publisher: "Microsoft Corporation",
    enabled: true,
    impactEstimate: "low",
    signatureStatus: "signedValid",
    isProtected: true,
  },
];

let mockServices: ServiceItem[] = [
  {
    id: "svc-diagtrack",
    name: "DiagTrack",
    displayName: "Connected User Experiences and Telemetry",
    status: "running",
    startupType: "automatic",
    recommendedStartupType: "disabled",
    profile: "conservative",
    riskLevel: "safe",
    descriptionPt: "Serviço principal de coleta e envio de telemetria do Windows.",
    descriptionEn: "Primary Windows diagnostic telemetry collection service.",
    exists: true,
  },
  {
    id: "svc-dmwappush",
    name: "dmwappushservice",
    displayName: "Device Management WAP Push",
    status: "running",
    startupType: "manual",
    recommendedStartupType: "disabled",
    profile: "conservative",
    riskLevel: "safe",
    descriptionPt: "Serviço auxiliar de push MDM e telemetria.",
    descriptionEn: "Auxiliary WAP push routing service paired with telemetry.",
    exists: true,
  },
  {
    id: "svc-sysmain",
    name: "SysMain",
    displayName: "SysMain (Superfetch)",
    status: "running",
    startupType: "automatic",
    recommendedStartupType: "disabled",
    profile: "aggressive",
    riskLevel: "advanced",
    descriptionPt: "Pré-carrega apps na RAM; opcionalmente desativável em SSDs.",
    descriptionEn: "Preloads apps into RAM; optionally disabled on fast SSDs.",
    exists: true,
  },
];

let mockTasks: TelemetryTaskItem[] = [
  {
    id: "task-compat-appraiser",
    taskPath: "\\Microsoft\\Windows\\Application Experience\\Microsoft Compatibility Appraiser",
    displayName: "Microsoft Compatibility Appraiser",
    enabled: true,
    state: "ready",
    profile: "conservative",
    riskLevel: "safe",
    descriptionPt: "Analisa aplicativos instalados e envia telemetria de compatibilidade.",
    descriptionEn: "Scans installed apps and uploads compatibility telemetry.",
  },
  {
    id: "task-ceip-consolidator",
    taskPath: "\\Microsoft\\Windows\\Customer Experience Improvement Program\\Consolidator",
    displayName: "CEIP Consolidator",
    enabled: true,
    state: "ready",
    profile: "conservative",
    riskLevel: "safe",
    descriptionPt: "Agrupa e envia dados do programa CEIP.",
    descriptionEn: "Aggregates and uploads CEIP telemetry data.",
  },
];

let mockSnapshots: RollbackSnapshot[] = [
  {
    id: "snap-initial",
    createdAt: "2026-12-10T18:15:00.000Z",
    label: "Telemetry hardening (Conservative)",
    operationType: "debloat",
    changes: [
      {
        id: "chg-1",
        kind: "serviceStartup",
        target: "RetailDemo",
        displayName: "Retail Demo Service",
        previousState: "manual",
        newState: "disabled",
        revertCommandHint: "Set-Service -Name 'RetailDemo' -StartupType Manual",
        reversible: true,
      },
    ],
    restored: false,
    restoredAt: null,
    simulated: true,
  },
];

let mockAuditLogs: AuditLogEntry[] = [
  {
    id: "log-1",
    timestamp: "2026-12-10T18:15:00.000Z",
    level: "info",
    module: "system",
    action: "Session initialized",
    details: "CleanShield running in web preview simulation mode.",
    dryRun: false,
    simulated: true,
  },
];

function appendMockAudit(
  level: AuditLogEntry["level"],
  module: string,
  action: string,
  details: string,
  dryRun = false
): void {
  mockAuditLogs.unshift({
    id: makeId("log"),
    timestamp: nowIso(),
    level,
    module,
    action,
    details,
    dryRun,
    simulated: true,
  });
}

function buildMockSystemMetrics(): SystemMetrics {
  return {
    collectedAt: nowIso(),
    totalMemoryBytes: 17_179_869_184,
    usedMemoryBytes: 9_878_424_780,
    freeMemoryBytes: 7_301_444_404,
    memoryUsagePercent: 57.5,
    swapTotalBytes: 4_294_967_296,
    swapUsedBytes: 512_000_000,
    cpuUsagePercent: 18.4,
    uptimeSeconds: 14_820,
    processCount: 168,
    disks: [
      {
        name: "NVMe SSD (C:)",
        mountPoint: "C:\\",
        fileSystem: "NTFS",
        totalBytes: 512_110_190_592,
        availableBytes: 198_420_115_456,
        usedBytes: 313_690_075_136,
        usagePercent: 61.3,
        isRemovable: false,
      },
    ],
    topMemoryProcesses: [
      {
        pid: 12480,
        name: "chrome.exe",
        memoryBytes: 1_450_000_000,
        cpuUsagePercent: 4.2,
        exePath: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
      },
      {
        pid: 4120,
        name: "Code.exe",
        memoryBytes: 980_000_000,
        cpuUsagePercent: 2.8,
        exePath: "C:\\Users\\Victor\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe",
      },
      {
        pid: 9320,
        name: "Discord.exe",
        memoryBytes: 512_000_000,
        cpuUsagePercent: 1.5,
        exePath: "C:\\Users\\Victor\\AppData\\Local\\Discord\\app-1.0.9175\\Discord.exe",
      },
      {
        pid: 2216,
        name: "MsMpEng.exe",
        memoryBytes: 295_000_000,
        cpuUsagePercent: 0.8,
        exePath: "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe",
      },
    ],
    systemInfo: {
      hostname: "DESKTOP-CLEANSHIELD",
      osName: "Windows 11 Pro (Preview Mock)",
      osVersion: "24H2 (26100)",
      kernelVersion: "10.0.26100",
      architecture: "x86_64",
      cpuBrand: "AMD Ryzen 7 7800X3D",
      cpuCores: 16,
      isElevated: true,
      isSimulation: true,
    },
  };
}

// ============================================================================
// Public Typed Tauri API Wrappers
// ============================================================================

export async function getSystemMetrics(): Promise<SystemMetrics> {
  if (isTauriRuntime()) {
    return invoke<SystemMetrics>("get_system_metrics");
  }
  return buildMockSystemMetrics();
}

export async function getSettings(): Promise<AppSettings> {
  if (isTauriRuntime()) {
    return invoke<AppSettings>("get_settings");
  }
  return { ...mockSettings };
}

export async function saveSettings(settings: AppSettings): Promise<AppSettings> {
  if (isTauriRuntime()) {
    return invoke<AppSettings>("save_settings", { settings });
  }
  mockSettings = { ...settings };
  if (typeof window !== "undefined" && window.localStorage) {
    window.localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(mockSettings));
  }
  appendMockAudit("info", "settings", "save_settings", "Updated application settings");
  return { ...mockSettings };
}

export async function runMalwareScan(
  request: Partial<MalwareScanRequest> = {}
): Promise<MalwareScanReport> {
  const normalized: MalwareScanRequest = {
    customPaths: request.customPaths ?? [],
    includeDefender: request.includeDefender ?? true,
    includePersistence: request.includePersistence ?? true,
    includeHeuristics: request.includeHeuristics ?? true,
    includeHashIocs: request.includeHashIocs ?? true,
    maxFileSizeMb: request.maxFileSizeMb ?? 50,
    dryRun: request.dryRun ?? null,
  };
  if (isTauriRuntime()) {
    return invoke<MalwareScanReport>("run_malware_scan", { request: normalized });
  }
  const now = nowIso();
  const findings = mockFindings.filter(
    (f) =>
      (normalized.includePersistence || f.source !== "persistence") &&
      (normalized.includeHeuristics || f.source !== "heuristic")
  );
  appendMockAudit(
    findings.length > 0 ? "warning" : "success",
    "malware",
    "run_malware_scan",
    `Preview scan finished with ${findings.length} finding(s)`
  );
  return {
    scanId: makeId("scan"),
    startedAt: now,
    completedAt: now,
    durationMs: 420,
    simulated: true,
    scannedFiles: 1240,
    scannedPaths:
      normalized.customPaths.length > 0
        ? normalized.customPaths
        : ["%TEMP%", "%APPDATA%", "%USERPROFILE%\\Downloads"],
    defenderAvailable: true,
    defenderStatusMessage: "Simulated Defender check (browser preview mode)",
    findings,
    persistenceItems: mockPersistenceItems,
    criticalCount: findings.filter((f) => f.severity === "critical").length,
    highCount: findings.filter((f) => f.severity === "high").length,
    mediumCount: findings.filter((f) => f.severity === "medium").length,
    lowCount: findings.filter((f) => f.severity === "low").length,
    warnings: [],
  };
}

export async function lookupVirusTotal(sha256: string): Promise<VirusTotalResult> {
  if (isTauriRuntime()) {
    return invoke<VirusTotalResult>("lookup_virustotal", { sha256 });
  }
  const cleanHash = sha256.trim().toLowerCase();
  const isEicar =
    cleanHash === "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
  return {
    sha256: cleanHash,
    found: true,
    maliciousCount: isEicar ? 62 : 0,
    suspiciousCount: isEicar ? 2 : 0,
    harmlessCount: isEicar ? 4 : 68,
    undetectedCount: isEicar ? 4 : 2,
    totalEngines: 72,
    popularThreatLabel: isEicar ? "EICAR-Test-File" : null,
    permalink: `https://www.virustotal.com/gui/file/${cleanHash}`,
    lastAnalysisDate: nowIso(),
    simulated: true,
    error: mockSettings.virusTotalApiKey
      ? null
      : "No API key configured (simulated preview response)",
  };
}

export async function quarantineItem(
  finding: ThreatFinding
): Promise<QuarantineActionResult> {
  if (isTauriRuntime()) {
    return invoke<QuarantineActionResult>("quarantine_item", { finding });
  }
  const item: QuarantineItem = {
    id: makeId("q"),
    itemType: finding.persistenceItemId ? "persistence" : "file",
    name: finding.title,
    originalPath: finding.filePath ?? finding.processName ?? finding.id,
    quarantinePath: `C:\\ProgramData\\CleanShield\\Quarantine\\${finding.id}.quar`,
    sha256: finding.sha256,
    sizeBytes: 128_000,
    severity: finding.severity,
    reason: finding.description,
    source: finding.source,
    quarantinedAt: nowIso(),
    originalLocationMeta: finding.persistenceItemId,
    restorable: true,
    simulated: true,
  };
  mockQuarantine = [item, ...mockQuarantine];
  mockFindings = mockFindings.filter((f) => f.id !== finding.id);
  appendMockAudit("success", "quarantine", "quarantine_item", `Quarantined ${item.name}`);
  return {
    success: true,
    itemId: item.id,
    action: "quarantine",
    message: `Quarantined ${item.name} (preview mode)`,
    item,
    simulated: true,
  };
}

export async function listQuarantine(): Promise<QuarantineItem[]> {
  if (isTauriRuntime()) {
    return invoke<QuarantineItem[]>("list_quarantine");
  }
  return [...mockQuarantine];
}

export async function restoreQuarantineItem(
  itemId: string
): Promise<QuarantineActionResult> {
  if (isTauriRuntime()) {
    return invoke<QuarantineActionResult>("restore_quarantine_item", { itemId });
  }
  const item = mockQuarantine.find((i) => i.id === itemId) ?? null;
  mockQuarantine = mockQuarantine.filter((i) => i.id !== itemId);
  appendMockAudit("info", "quarantine", "restore_quarantine_item", `Restored ${itemId}`);
  return {
    success: Boolean(item),
    itemId,
    action: "restore",
    message: item ? `Restored ${item.name}` : "Item not found",
    item,
    simulated: true,
  };
}

export async function deleteQuarantineItem(
  itemId: string
): Promise<QuarantineActionResult> {
  if (isTauriRuntime()) {
    return invoke<QuarantineActionResult>("delete_quarantine_item", { itemId });
  }
  const item = mockQuarantine.find((i) => i.id === itemId) ?? null;
  mockQuarantine = mockQuarantine.filter((i) => i.id !== itemId);
  appendMockAudit("warning", "quarantine", "delete_quarantine_item", `Deleted ${itemId}`);
  return {
    success: Boolean(item),
    itemId,
    action: "delete",
    message: item ? `Permanently deleted ${item.name}` : "Item not found",
    item,
    simulated: true,
  };
}

export async function analyzeJunk(): Promise<CleanerAnalysisReport> {
  if (isTauriRuntime()) {
    return invoke<CleanerAnalysisReport>("analyze_junk");
  }
  const defaultReclaimableBytes = mockCleanerItems
    .filter((i) => i.tier === "default")
    .reduce((acc, i) => acc + i.totalBytes, 0);
  const advancedReclaimableBytes = mockCleanerItems
    .filter((i) => i.tier === "advanced")
    .reduce((acc, i) => acc + i.totalBytes, 0);
  return {
    scanId: makeId("clean-scan"),
    analyzedAt: nowIso(),
    durationMs: 280,
    simulated: true,
    items: mockCleanerItems.map((i) => ({ ...i })),
    totalReclaimableBytes: defaultReclaimableBytes + advancedReclaimableBytes,
    defaultReclaimableBytes,
    advancedReclaimableBytes,
    totalFileCount: mockCleanerItems.reduce((acc, i) => acc + i.fileCount, 0),
  };
}

export async function cleanJunk(
  request: CleanerCleanRequest
): Promise<CleanerCleanResult> {
  if (isTauriRuntime()) {
    return invoke<CleanerCleanResult>("clean_junk", { request });
  }
  let reclaimedBytes = 0;
  let deletedFilesCount = 0;
  for (const target of mockCleanerItems) {
    if (request.targetIds.includes(target.id)) {
      reclaimedBytes += target.totalBytes;
      deletedFilesCount += target.fileCount;
      if (!request.dryRun) {
        target.totalBytes = 0;
        target.fileCount = 0;
      }
    }
  }
  appendMockAudit(
    "success",
    "cleaner",
    "clean_junk",
    `Cleaned ${request.targetIds.length} targets (${reclaimedBytes} bytes)`,
    request.dryRun
  );
  return {
    cleanId: makeId("clean"),
    completedAt: nowIso(),
    durationMs: 520,
    dryRun: request.dryRun,
    simulated: true,
    cleanedTargetIds: [...request.targetIds],
    deletedFilesCount,
    reclaimedBytes,
    skippedFiles: [],
    errors: [],
    snapshotId: null,
    restorePointResult: request.createRestorePoint
      ? {
          success: true,
          description: "CleanShield Pre-Cleanup Checkpoint",
          sequenceNumber: 101,
          createdAt: nowIso(),
          simulated: true,
          message: "Simulated restore point created",
        }
      : null,
  };
}

export async function getDebloatInventory(): Promise<DebloatInventory> {
  if (isTauriRuntime()) {
    return invoke<DebloatInventory>("get_debloat_inventory");
  }
  const ramSavings = mockUwpApps
    .filter((a) => !a.isProtected && a.installed)
    .reduce((acc, a) => acc + a.estimatedRamMb, 0);
  return {
    collectedAt: nowIso(),
    simulated: true,
    uwpApps: mockUwpApps.map((a) => ({ ...a })),
    startupItems: mockStartupItems.map((s) => ({ ...s })),
    services: mockServices.map((s) => ({ ...s })),
    telemetryTasks: mockTasks.map((t) => ({ ...t })),
    estimatedPotentialRamSavingsMb: ramSavings,
  };
}

export async function applyDebloat(
  request: DebloatApplyRequest
): Promise<DebloatActionResult> {
  if (isTauriRuntime()) {
    return invoke<DebloatActionResult>("apply_debloat", { request });
  }
  const skippedProtected: string[] = [];
  const appliedChanges: RollbackChange[] = [];

  for (const sel of request.uwpActions) {
    const app = mockUwpApps.find((a) => a.packageName === sel.packageName);
    if (!app) continue;
    if (app.isProtected) {
      skippedProtected.push(app.packageName);
      continue;
    }
    appliedChanges.push({
      id: makeId("chg"),
      kind: "uwpApp",
      target: app.packageName,
      displayName: app.displayName,
      previousState: app.installed ? "installed" : "removed",
      newState: sel.action === "uninstall" ? "removed" : "backgroundDisabled",
      revertCommandHint: app.wingetId ? `winget install ${app.wingetId}` : null,
      reversible: sel.action === "disableBackground",
    });
    if (!request.dryRun) {
      if (sel.action === "uninstall") {
        app.installed = false;
      } else {
        app.backgroundDisabled = true;
      }
    }
  }

  for (const svcName of request.disableServiceNames) {
    const svc = mockServices.find((s) => s.name === svcName);
    if (!svc) continue;
    appliedChanges.push({
      id: makeId("chg"),
      kind: "serviceStartup",
      target: svc.name,
      displayName: svc.displayName,
      previousState: svc.startupType,
      newState: svc.recommendedStartupType,
      revertCommandHint: `Set-Service -Name '${svc.name}' -StartupType ${svc.startupType}`,
      reversible: true,
    });
    if (!request.dryRun) {
      svc.startupType = svc.recommendedStartupType;
      if (svc.recommendedStartupType === "disabled") {
        svc.status = "stopped";
      }
    }
  }

  for (const taskPath of request.disableTaskPaths) {
    const task = mockTasks.find((t) => t.taskPath === taskPath);
    if (!task) continue;
    appliedChanges.push({
      id: makeId("chg"),
      kind: "scheduledTask",
      target: task.taskPath,
      displayName: task.displayName,
      previousState: task.enabled ? "enabled" : "disabled",
      newState: "disabled",
      revertCommandHint: null,
      reversible: true,
    });
    if (!request.dryRun) {
      task.enabled = false;
      task.state = "disabled";
    }
  }

  let snapshotId: string | null = null;
  if (!request.dryRun && appliedChanges.length > 0) {
    snapshotId = makeId("snap");
    mockSnapshots.unshift({
      id: snapshotId,
      createdAt: nowIso(),
      label: `Debloat (${request.profile ?? "custom"})`,
      operationType: "debloat",
      changes: appliedChanges,
      restored: false,
      restoredAt: null,
      simulated: true,
    });
  }

  appendMockAudit(
    "success",
    "debloat",
    "apply_debloat",
    `Applied ${appliedChanges.length} change(s); skipped ${skippedProtected.length} protected`,
    request.dryRun
  );

  return {
    actionId: makeId("debloat"),
    completedAt: nowIso(),
    dryRun: request.dryRun,
    simulated: true,
    appliedCount: appliedChanges.length,
    skippedProtected,
    errors: [],
    snapshotId,
    restorePointResult: request.createRestorePoint
      ? {
          success: true,
          description: "CleanShield Pre-Debloat Checkpoint",
          sequenceNumber: 102,
          createdAt: nowIso(),
          simulated: true,
          message: "Simulated restore point created",
        }
      : null,
    appliedChanges,
  };
}

export async function toggleStartupItem(
  itemId: string,
  enabled: boolean
): Promise<StartupItem> {
  if (isTauriRuntime()) {
    return invoke<StartupItem>("toggle_startup_item", { itemId, enabled });
  }
  const item = mockStartupItems.find((s) => s.id === itemId);
  if (!item) {
    throw new Error(`Startup item ${itemId} not found`);
  }
  if (!item.isProtected) {
    item.enabled = enabled;
  }
  appendMockAudit(
    "info",
    "debloat",
    "toggle_startup_item",
    `${enabled ? "Enabled" : "Disabled"} startup item ${item.name}`
  );
  return { ...item };
}

export async function createRestorePoint(
  description = "CleanShield Manual Checkpoint"
): Promise<RestorePointResult> {
  if (isTauriRuntime()) {
    return invoke<RestorePointResult>("create_restore_point", { description });
  }
  appendMockAudit("success", "safety", "create_restore_point", description);
  return {
    success: true,
    description,
    sequenceNumber: Math.floor(Math.random() * 900) + 100,
    createdAt: nowIso(),
    simulated: true,
    message: "Simulated Windows System Restore Point created.",
  };
}

export async function listSnapshots(): Promise<RollbackSnapshot[]> {
  if (isTauriRuntime()) {
    return invoke<RollbackSnapshot[]>("list_snapshots");
  }
  return mockSnapshots.map((s) => ({ ...s, changes: [...s.changes] }));
}

export async function restoreSnapshot(snapshotId: string): Promise<RollbackResult> {
  if (isTauriRuntime()) {
    return invoke<RollbackResult>("restore_snapshot", { snapshotId });
  }
  const snap = mockSnapshots.find((s) => s.id === snapshotId);
  if (!snap) {
    return {
      snapshotId,
      success: false,
      restoredAt: nowIso(),
      revertedCount: 0,
      failedChanges: ["Snapshot not found"],
      message: "Snapshot not found",
      simulated: true,
    };
  }
  snap.restored = true;
  snap.restoredAt = nowIso();
  appendMockAudit("success", "safety", "restore_snapshot", `Restored snapshot ${snap.label}`);
  return {
    snapshotId,
    success: true,
    restoredAt: snap.restoredAt,
    revertedCount: snap.changes.length,
    failedChanges: [],
    message: `Reverted ${snap.changes.length} change(s) from ${snap.label}`,
    simulated: true,
  };
}

export async function getAuditLogs(limit = 200): Promise<AuditLogEntry[]> {
  if (isTauriRuntime()) {
    return invoke<AuditLogEntry[]>("get_audit_logs", { limit });
  }
  return mockAuditLogs.slice(0, limit);
}

export async function exportReport(
  request: ExportReportRequest
): Promise<ExportReportResult> {
  if (isTauriRuntime()) {
    return invoke<ExportReportResult>("export_report", { request });
  }
  const filePath =
    request.outputPath ??
    `CleanShield-Report-${new Date().toISOString().slice(0, 10)}.${request.format}`;
  appendMockAudit("info", "reports", "export_report", `Exported ${request.format.toUpperCase()} report`);
  return {
    success: true,
    format: request.format,
    filePath,
    sizeBytes: 18_420,
    exportedAt: nowIso(),
    message: `Simulated export completed: ${filePath}`,
  };
}

export async function runQuickScanPreview(): Promise<QuickScanPreview> {
  if (isTauriRuntime()) {
    return invoke<QuickScanPreview>("run_quick_scan_preview");
  }
  const [systemMetrics, malwareReport, cleanerReport, inventory] = await Promise.all([
    getSystemMetrics(),
    runMalwareScan(),
    analyzeJunk(),
    getDebloatInventory(),
  ]);
  const recommendedBloatware = inventory.uwpApps.filter(
    (a) => !a.isProtected && a.installed && a.recommendedProfile !== "aggressive"
  );
  const recommendedServices = inventory.services.filter(
    (s) => s.profile !== "aggressive" && s.startupType !== s.recommendedStartupType
  );
  const recommendedTasks = inventory.telemetryTasks.filter(
    (t) => t.profile !== "aggressive" && t.enabled
  );

  return {
    previewId: makeId("qscan"),
    scannedAt: nowIso(),
    durationMs: 650,
    simulated: true,
    systemMetrics,
    malwareReport,
    cleanerReport,
    recommendedBloatware,
    recommendedServices,
    recommendedTasks,
    estimatedRamRecoveryMb: recommendedBloatware.reduce((a, b) => a + b.estimatedRamMb, 0),
    estimatedDiskRecoveryBytes: cleanerReport.defaultReclaimableBytes,
    threatCount: malwareReport.findings.length,
  };
}

export async function applyQuickScan(
  request: QuickScanApplyRequest
): Promise<QuickScanApplyResult> {
  if (isTauriRuntime()) {
    return invoke<QuickScanApplyResult>("apply_quick_scan", { request });
  }
  const cleanResult =
    request.cleanTargetIds.length > 0
      ? await cleanJunk({
          targetIds: request.cleanTargetIds,
          dryRun: request.dryRun,
          createRestorePoint: false,
        })
      : null;

  const debloatResult =
    request.uwpPackageNames.length > 0 ||
    request.disableServiceNames.length > 0 ||
    request.disableTaskPaths.length > 0
      ? await applyDebloat({
          profile: request.debloatProfile,
          uwpActions: request.uwpPackageNames.map((packageName) => ({
            packageName,
            action: "uninstall",
          })),
          disableServiceNames: request.disableServiceNames,
          disableTaskPaths: request.disableTaskPaths,
          disableStartupIds: [],
          createRestorePoint: false,
          dryRun: request.dryRun,
        })
      : null;

  const quarantineResults: QuarantineActionResult[] = [];
  for (const findingId of request.quarantineFindingIds) {
    const finding = mockFindings.find((f) => f.id === findingId);
    if (finding) {
      quarantineResults.push(await quarantineItem(finding));
    }
  }

  return {
    applyId: makeId("qapply"),
    completedAt: nowIso(),
    dryRun: request.dryRun,
    simulated: true,
    restorePointResult: request.createRestorePoint
      ? {
          success: true,
          description: "CleanShield Quick Scan Checkpoint",
          sequenceNumber: 105,
          createdAt: nowIso(),
          simulated: true,
          message: "Simulated restore point created",
        }
      : null,
    quarantineResults,
    cleanResult,
    debloatResult,
    snapshotId: debloatResult?.snapshotId ?? null,
    errors: [],
  };
}
