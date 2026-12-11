# CleanShield — Segurança, Limpeza e Otimização para Windows

> **Português (Brasil)** · [English Summary](#english-summary)

**CleanShield** é um utilitário desktop nativo para **Windows 10/11** construído em **Tauri v2 + Rust + React/TypeScript**, focado em segurança local, limpeza segura de arquivos temporários e desbloating reversível com proteção rigorosa contra remoção acidental de componentes críticos do sistema.

---

## Arquitetura do Projeto

```text
+-----------------------------------------------------------------------+
|                Frontend Desktop (React 18 + TS + Tailwind v4)         |
|  Dashboard · Quick Scan · Malware · Quarentena · Cleaner · Debloat    |
|  Inicialização & Telemetria · Rollback & Auditoria · Configurações    |
+-----------------------------------+-----------------------------------+
                                    | Tauri v2 IPC (src/services/tauriApi.ts)
                                    v
+-----------------------------------------------------------------------+
|                   Tauri v2 Shell (src-tauri/src/lib.rs)               |
|  21 comandos #[tauri::command] · AppState · UAC requireAdministrator   |
+-----------------------------------+-----------------------------------+
                                    |
                                    v
+-----------------------------------------------------------------------+
|                    Core Engine (crates/cleanshield-core)              |
|  - malware/   : Defender, Persistência, Heurística/SHA-256, VT, Cofre |
|  - cleaner/   : Análise em 2 fases, limpeza segura, DISM/WU/Lixeira   |
|  - debloat/   : Appx/UWP com bloqueio protegido, Startup, Telemetria  |
|  - safety/    : Pontos de Restauração, Snapshots, Audit JSONL, HTML   |
|  - catalogs/  : Listas JSON embutidas no binário (include_str!)       |
+-----------------------------------------------------------------------+
```

---

## Os 3 Módulos Principais

1. **Segurança, Malware, Persistência & Quarentena (`malware/`)**
   - Integração com **Windows Defender** (`Update-MpSignature`, `Start-MpScan`, `Get-MpThreatDetection` e fallback `MpCmdRun.exe`).
   - Auditoria de **Persistência** em chaves `Run`/`RunOnce` (`HKCU`/`HKLM`), pastas de inicialização, Tarefas Agendadas não-Microsoft e Serviços de terceiros, com verificação de assinatura `Get-AuthenticodeSignature`.
   - Varredura paralela local (`walkdir` + `rayon` + `sha2`) com **regras heurísticas** (PowerShell `-enc`/`IEX`/`DownloadString`, extensões duplas como `.pdf.exe`, `mshta`, `certutil -decode`, mineradores) e **IoCs SHA-256** (incluindo EICAR).
   - Consulta opcional sob demanda ao **VirusTotal v3** (`/api/v3/files/{sha256}`).
   - **Cofre de Quarentena Reversível**: armazena arquivos isolados em `<uuid>.csq` (cabeçalho `CSQ1` + bytes mascarados com XOR para impedir execução) + `<uuid>.qmeta.json`, validando SHA-256 antes da restauração.

2. **Limpeza Inteligente de Disco (`cleaner/`)**
   - Fluxo obrigatório em **2 fases**: **Analisar Espaço Recuperável** antes de limpar.
   - Separação clara entre **Limpeza Segura (Padrão)** (`%TEMP%`, `C:\Windows\Temp`, cache do Windows Update, Otimização de Entrega, WER, thumbnails, DirectX, Lixeira, caches de Chrome/Edge/Firefox/Brave/Opera) e **Avançado (Opt-in)** (`DISM WinSxS`, Discord, Steam, Spotify, `npm`, `pip`, `nuget`).
   - Preserva senhas, cookies, sessões ativas, histórico e documentos; arquivos bloqueados em uso são ignorados com segurança.

3. **Debloat, Inicialização & Telemetria (`debloat/`)**
   - Perfis graduais (**Conservador**, **Recomendado**, **Agressivo**) para remoção ou restrição em 2º plano de bloatware pré-instalado (com indicação de reinstalação via `winget`).
   - Gerenciamento não-destrutivo de itens de inicialização via `StartupApproved\Run` (sem apagar chaves originais) e otimização de serviços/tarefas de telemetria catalogados (`DiagTrack`, `dmwappushservice`, CEIP, etc.).

---

## Salvaguardas e Segurança Integrada

- **Lista Protegida Hardcoded + Catálogo (`protected_apps.json`)**: bloqueia qualquer alteração em `Microsoft.WindowsStore`, `Microsoft.SecHealthUI`, `Microsoft.WindowsDefender`, `Microsoft.DesktopAppInstaller`, `Microsoft.EdgeWebView`, `WebView2`, `ShellExperienceHost`, `StartMenuExperienceHost`, `VCLibs`, `UI.Xaml`, `NET.Native` e entradas de segurança na inicialização (`SecurityHealth`).
- **Prevenção contra Command Injection**: validação estrita via `validate_safe_identifier` e passagem de parâmetros externos exclusivamente por variáveis de ambiente (`env_vars`), nunca por interpolação direta em scripts PowerShell.
- **Modo Dry-Run Global & Simulação Cross-Platform**: permite pré-visualizar todas as ações sem alterar arquivos ou registro; fora do Windows (ex.: Linux dev/CI), operações de sistema executam em simulação segura.
- **Pontos de Restauração & Rollback em 1 Clique**: criação automática/manual de Pontos de Restauração do Windows (`Checkpoint-Computer`), snapshots JSON em `<LocalAppData>\CleanShield\snapshots\`, trilha de auditoria append-only (`logs/audit.jsonl`) e exportação de relatórios técnicos em **HTML** e **JSON**.
- **Manifesto UAC Windows (`requireAdministrator`)**: `src-tauri/windows-app-manifest.xml` embutido via `tauri-build` v2.

---

## Como Baixar os Instaladores Windows (`.exe` / `.msi`) via GitHub Actions

O projeto possui pipelines automáticas em `.github/workflows/ci.yml` e `.github/workflows/release-windows.yml` rodando em `windows-latest`:

1. **Via GitHub Releases (tags `v*`)**:
   - Acesse a aba **Releases** do repositório no GitHub e baixe o instalador **NSIS (`.exe`)**, **MSI (`.msi`)** ou o binário portátil **`cleanshield.exe`**.
2. **Via Artifacts de Execução Manual (`workflow_dispatch`)**:
   - No GitHub, abra **Actions → Release Windows → Run workflow**.
   - Ao final do job `Build & Release CleanShield (Windows)`, baixe o pacote `cleanshield-windows-<ref>` na seção **Artifacts**.

---

## Desenvolvimento Local e Build

### Pré-requisitos
- **Node.js 22+** e **npm**
- **Rust (stable)** + Cargo
- **Windows 10/11** para build final `.exe`/`.msi` (Visual Studio Build Tools + WebView2) ou **Linux** com dependências Tauri (`libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev`)

### Comandos

```bash
# Instalar dependências do frontend
npm install

# Rodar interface web em modo preview (porta 1420)
npm run dev

# Executar app desktop Tauri completo em desenvolvimento
npx tauri dev

# Verificação de tipos, testes frontend e build de produção do frontend
npx tsc --noEmit
npm test
npm run build

# Testes e verificação do workspace Rust (core + shell Tauri)
cargo test --workspace
cargo check --workspace

# Gerar instaladores Windows (NSIS .exe e MSI .msi)
npx tauri build
```

---

## English Summary

**CleanShield** is a native Windows 10/11 desktop security, disk cleanup, and reversible debloat utility built with **Tauri v2**, **Rust** (`crates/cleanshield-core`), and **React 18 + TypeScript + Tailwind CSS v4**.

- **Architecture**: React/TS UI (`src/`) communicates via Tauri v2 IPC with 21 `#[tauri::command]` handlers (`src-tauri/src/lib.rs`) backed by `cleanshield-core` (`malware`, `cleaner`, `debloat`, `safety`, `catalog`, `platform`, `system`) and embedded JSON catalogs (`catalogs/`).
- **3 Core Modules**:
  1. **Malware, Persistence & Quarantine**: Windows Defender integration, Run/Task/Service persistence audit with Authenticode signature checks, parallel SHA-256 IoC + heuristic scanner, optional VirusTotal v3 lookups, and reversible `CSQ1` XOR-neutralized quarantine vault.
  2. **Smart System Cleaner**: 2-phase Analyze-then-Clean workflow separating safe default targets from opt-in advanced caches (`DISM WinSxS`, dev/app caches) while preserving cookies, logins, and passwords.
  3. **Debloat, Startup & Telemetry**: Profile-based UWP optimization (`Conservative`, `Recommended`, `Aggressive`), non-destructive `StartupApproved` toggles, and curated telemetry service/task hardening.
- **Safety Safeguards**: Hardcoded + catalog protected component blocklists (`Microsoft.WindowsStore`, `SecHealthUI`, `EdgeWebView`, `VCLibs`, etc.), `validate_safe_identifier` + `env_vars`-only PowerShell invocation, Global Dry-Run mode, Windows System Restore Points, 1-click JSON rollback snapshots, append-only `audit.jsonl`, HTML/JSON report export, and Windows UAC `requireAdministrator` manifest.
- **Windows Releases & Local Build**: Download NSIS `.exe`, `.msi`, and `cleanshield.exe` from GitHub Releases or **Actions → Release Windows** artifacts, or run `npm test`, `cargo test --workspace`, `npx tauri dev`, and `npx tauri build` locally.

---

Licença: [MIT](LICENSE) © 2026 Victor Bitencourt
