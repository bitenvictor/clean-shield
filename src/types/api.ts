export type LanguageCode = "pt-BR" | "en";
export type ThemeMode = "dark" | "light";

export interface SystemInfo {
  hostname: string;
  osName: string;
  osVersion: string;
  kernelVersion: string;
  architecture: string;
  cpuBrand: string;
  cpuCores: number;
  isElevated: boolean;
  isSimulation: boolean;
}

export interface DiskInfo {
  name: string;
  mountPoint: string;
  fileSystem: string;
  totalBytes: number;
  availableBytes: number;
  usedBytes: number;
  usagePercent: number;
  isRemovable: boolean;
}

export interface ProcessMemoryInfo {
  pid: number;
  name: string;
  memoryBytes: number;
  cpuUsagePercent: number;
  exePath: string | null;
}

export interface SystemMetrics {
  collectedAt: string;
  totalMemoryBytes: number;
  usedMemoryBytes: number;
  freeMemoryBytes: number;
  memoryUsagePercent: number;
  swapTotalBytes: number;
  swapUsedBytes: number;
  cpuUsagePercent: number;
  uptimeSeconds: number;
  processCount: number;
  disks: DiskInfo[];
  topMemoryProcesses: ProcessMemoryInfo[];
  systemInfo: SystemInfo;
}

export interface AppSettings {
  language: LanguageCode;
  theme: ThemeMode;
  dryRun: boolean;
  virusTotalApiKey: string | null;
  autoRestorePoint: boolean;
  quarantineDir: string | null;
}

export type ThreatSeverity = "low" | "medium" | "high" | "critical";
export type ThreatSource =
  | "defender"
  | "persistence"
  | "heuristic"
  | "hashIoc"
  | "virusTotal";
export type SignatureStatus =
  | "signedValid"
  | "signedInvalid"
  | "unsigned"
  | "unknown";

export interface MalwareScanRequest {
  customPaths: string[];
  includeDefender: boolean;
  includePersistence: boolean;
  includeHeuristics: boolean;
  includeHashIocs: boolean;
  maxFileSizeMb: number | null;
  dryRun: boolean | null;
}

export interface PersistenceItem {
  id: string;
  name: string;
  location: string;
  kind: string;
  command: string;
  executablePath: string | null;
  publisher: string | null;
  signatureStatus: SignatureStatus;
  sha256: string | null;
  suspicious: boolean;
  suspicionReasons: string[];
  enabled: boolean;
}

export interface ThreatFinding {
  id: string;
  title: string;
  description: string;
  severity: ThreatSeverity;
  source: ThreatSource;
  filePath: string | null;
  sha256: string | null;
  processName: string | null;
  pid: number | null;
  signatureStatus: SignatureStatus | null;
  ruleId: string | null;
  recommendedAction: string;
  detectedAt: string;
  quarantinable: boolean;
  persistenceItemId: string | null;
  metadata: Record<string, unknown> | null;
}

export interface MalwareScanReport {
  scanId: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  simulated: boolean;
  scannedFiles: number;
  scannedPaths: string[];
  defenderAvailable: boolean;
  defenderStatusMessage: string | null;
  findings: ThreatFinding[];
  persistenceItems: PersistenceItem[];
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  warnings: string[];
}

export interface VirusTotalResult {
  sha256: string;
  found: boolean;
  maliciousCount: number;
  suspiciousCount: number;
  harmlessCount: number;
  undetectedCount: number;
  totalEngines: number;
  popularThreatLabel: string | null;
  permalink: string;
  lastAnalysisDate: string | null;
  simulated: boolean;
  error: string | null;
}

export type QuarantineItemType = "file" | "persistence";

export interface QuarantineItem {
  id: string;
  itemType: QuarantineItemType;
  name: string;
  originalPath: string;
  quarantinePath: string;
  sha256: string | null;
  sizeBytes: number;
  severity: ThreatSeverity;
  reason: string;
  source: ThreatSource;
  quarantinedAt: string;
  originalLocationMeta: string | null;
  restorable: boolean;
  simulated: boolean;
}

export interface QuarantineActionResult {
  success: boolean;
  itemId: string;
  action: string;
  message: string;
  item: QuarantineItem | null;
  simulated: boolean;
}

export type CleanerTier = "default" | "advanced";

export interface CleanerScanItem {
  id: string;
  namePt: string;
  nameEn: string;
  descriptionPt: string;
  descriptionEn: string;
  tier: CleanerTier;
  category: string;
  specialAction: string;
  preservesNotePt: string;
  preservesNoteEn: string;
  resolvedPaths: string[];
  fileCount: number;
  totalBytes: number;
  selectedByDefault: boolean;
  requiresElevation: boolean;
  accessible: boolean;
  warnings: string[];
}

export interface CleanerAnalysisReport {
  scanId: string;
  analyzedAt: string;
  durationMs: number;
  simulated: boolean;
  items: CleanerScanItem[];
  totalReclaimableBytes: number;
  defaultReclaimableBytes: number;
  advancedReclaimableBytes: number;
  totalFileCount: number;
}

export interface CleanerCleanRequest {
  targetIds: string[];
  dryRun: boolean;
  createRestorePoint: boolean;
}

export interface SkippedFileInfo {
  path: string;
  reason: string;
  targetId: string;
}

export interface CleanerCleanResult {
  cleanId: string;
  completedAt: string;
  durationMs: number;
  dryRun: boolean;
  simulated: boolean;
  cleanedTargetIds: string[];
  deletedFilesCount: number;
  reclaimedBytes: number;
  skippedFiles: SkippedFileInfo[];
  errors: string[];
  snapshotId: string | null;
  restorePointResult: RestorePointResult | null;
}

export type RiskLevel = "safe" | "moderate" | "advanced" | "protected";
export type DebloatProfile = "conservative" | "recommended" | "aggressive";
export type UwpAction = "disableBackground" | "uninstall";

export interface UwpAppInfo {
  id: string;
  packageName: string;
  packageFullName: string | null;
  displayName: string;
  publisher: string | null;
  version: string | null;
  category: string;
  riskLevel: RiskLevel;
  recommendedProfile: DebloatProfile | null;
  isProtected: boolean;
  protectedReasonPt: string | null;
  protectedReasonEn: string | null;
  descriptionPt: string;
  descriptionEn: string;
  estimatedRamMb: number;
  installed: boolean;
  backgroundDisabled: boolean;
  wingetId: string | null;
}

export interface StartupItem {
  id: string;
  name: string;
  command: string;
  location: string;
  publisher: string | null;
  enabled: boolean;
  impactEstimate: string;
  signatureStatus: SignatureStatus;
  isProtected: boolean;
}

export interface ServiceItem {
  id: string;
  name: string;
  displayName: string;
  status: string;
  startupType: string;
  recommendedStartupType: string;
  profile: DebloatProfile;
  riskLevel: RiskLevel;
  descriptionPt: string;
  descriptionEn: string;
  exists: boolean;
}

export interface TelemetryTaskItem {
  id: string;
  taskPath: string;
  displayName: string;
  enabled: boolean;
  state: string;
  profile: DebloatProfile;
  riskLevel: RiskLevel;
  descriptionPt: string;
  descriptionEn: string;
}

export interface DebloatInventory {
  collectedAt: string;
  simulated: boolean;
  uwpApps: UwpAppInfo[];
  startupItems: StartupItem[];
  services: ServiceItem[];
  telemetryTasks: TelemetryTaskItem[];
  estimatedPotentialRamSavingsMb: number;
}

export interface UwpActionSelection {
  packageName: string;
  action: UwpAction;
}

export interface DebloatApplyRequest {
  profile: DebloatProfile | null;
  uwpActions: UwpActionSelection[];
  disableServiceNames: string[];
  disableTaskPaths: string[];
  disableStartupIds: string[];
  createRestorePoint: boolean;
  dryRun: boolean;
}

export interface DebloatActionResult {
  actionId: string;
  completedAt: string;
  dryRun: boolean;
  simulated: boolean;
  appliedCount: number;
  skippedProtected: string[];
  errors: string[];
  snapshotId: string | null;
  restorePointResult: RestorePointResult | null;
  appliedChanges: RollbackChange[];
}

export interface RestorePointResult {
  success: boolean;
  description: string;
  sequenceNumber: number | null;
  createdAt: string;
  simulated: boolean;
  message: string;
}

export type RollbackChangeKind =
  | "serviceStartup"
  | "scheduledTask"
  | "registryValue"
  | "startupItem"
  | "uwpApp"
  | "other";

export interface RollbackChange {
  id: string;
  kind: RollbackChangeKind;
  target: string;
  displayName: string;
  previousState: string;
  newState: string;
  revertCommandHint: string | null;
  reversible: boolean;
}

export interface RollbackSnapshot {
  id: string;
  createdAt: string;
  label: string;
  operationType: string;
  changes: RollbackChange[];
  restored: boolean;
  restoredAt: string | null;
  simulated: boolean;
}

export interface RollbackResult {
  snapshotId: string;
  success: boolean;
  restoredAt: string;
  revertedCount: number;
  failedChanges: string[];
  message: string;
  simulated: boolean;
}

export type AuditLevel = "info" | "warning" | "success" | "error";

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  level: AuditLevel;
  module: string;
  action: string;
  details: string;
  dryRun: boolean;
  simulated: boolean;
}

export type ExportReportFormat = "html" | "json";

export interface ExportReportRequest {
  format: ExportReportFormat;
  outputPath: string | null;
  language: LanguageCode;
  includeMalware: boolean;
  includeCleaner: boolean;
  includeDebloat: boolean;
  includeAuditLogs: boolean;
  malwareReport: MalwareScanReport | null;
  cleanerReport: CleanerAnalysisReport | null;
  debloatInventory: DebloatInventory | null;
}

export interface ExportReportResult {
  success: boolean;
  format: ExportReportFormat;
  filePath: string;
  sizeBytes: number;
  exportedAt: string;
  message: string;
}

export interface QuickScanPreview {
  previewId: string;
  scannedAt: string;
  durationMs: number;
  simulated: boolean;
  systemMetrics: SystemMetrics;
  malwareReport: MalwareScanReport;
  cleanerReport: CleanerAnalysisReport;
  recommendedBloatware: UwpAppInfo[];
  recommendedServices: ServiceItem[];
  recommendedTasks: TelemetryTaskItem[];
  estimatedRamRecoveryMb: number;
  estimatedDiskRecoveryBytes: number;
  threatCount: number;
}

export interface QuickScanApplyRequest {
  cleanTargetIds: string[];
  quarantineFindingIds: string[];
  debloatProfile: DebloatProfile | null;
  uwpPackageNames: string[];
  disableServiceNames: string[];
  disableTaskPaths: string[];
  createRestorePoint: boolean;
  dryRun: boolean;
}

export interface QuickScanApplyResult {
  applyId: string;
  completedAt: string;
  dryRun: boolean;
  simulated: boolean;
  restorePointResult: RestorePointResult | null;
  quarantineResults: QuarantineActionResult[];
  cleanResult: CleanerCleanResult | null;
  debloatResult: DebloatActionResult | null;
  snapshotId: string | null;
  errors: string[];
}
