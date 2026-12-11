use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::process::Command;
use std::sync::Mutex;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub simulated: bool,
}

impl CommandOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
            simulated: false,
        }
    }

    pub fn err(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            exit_code,
            stdout: String::new(),
            stderr: stderr.into(),
            simulated: false,
        }
    }

    pub fn simulated(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: 0,
            stdout: stdout.into(),
            stderr: String::new(),
            simulated: true,
        }
    }
}

pub trait CommandRunner: Send + Sync {
    fn run_program(
        &self,
        program: &str,
        args: &[&str],
        env_vars: &[(&str, &str)],
    ) -> Result<CommandOutput, String>;

    fn is_windows(&self) -> bool;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCommandRunner;

impl SystemCommandRunner {
    pub fn new() -> Self {
        Self
    }
}

impl CommandRunner for SystemCommandRunner {
    fn run_program(
        &self,
        program: &str,
        args: &[&str],
        env_vars: &[(&str, &str)],
    ) -> Result<CommandOutput, String> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        for (k, v) in env_vars {
            cmd.env(k, v);
        }

        #[cfg(windows)]
        {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let output = cmd
            .output()
            .map_err(|e| format!("Failed to execute `{program}`: {e}"))?;

        Ok(CommandOutput {
            exit_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            simulated: false,
        })
    }

    fn is_windows(&self) -> bool {
        cfg!(target_os = "windows")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedCommand {
    pub program: String,
    pub args: Vec<String>,
    pub env_vars: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
struct MockRule {
    program_contains: String,
    args_contains: String,
    response: Result<CommandOutput, String>,
}

/// Thread-safe mock command runner for unit testing Windows/system integrations
/// across platforms.
///
/// Lookup precedence on `run_program`:
/// 1. Matching `when` rules (searched newest-first so tests can override rules).
/// 2. FIFO queued responses pushed via `enqueue_response`.
/// 3. Fallback `default_response` (defaults to exit_code 0, empty stdout, `simulated: true`).
#[derive(Debug)]
pub struct MockCommandRunner {
    windows: bool,
    rules: Mutex<Vec<MockRule>>,
    queue: Mutex<VecDeque<Result<CommandOutput, String>>>,
    default_response: Mutex<Result<CommandOutput, String>>,
    calls: Mutex<Vec<RecordedCommand>>,
}

impl MockCommandRunner {
    pub fn new(is_windows: bool) -> Self {
        Self {
            windows: is_windows,
            rules: Mutex::new(Vec::new()),
            queue: Mutex::new(VecDeque::new()),
            default_response: Mutex::new(Ok(CommandOutput {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                simulated: true,
            })),
            calls: Mutex::new(Vec::new()),
        }
    }

    pub fn push_rule(
        &self,
        program_contains: impl Into<String>,
        args_contains: impl Into<String>,
        response: Result<CommandOutput, String>,
    ) {
        let mut rules = self.rules.lock().expect("mock rules lock");
        rules.push(MockRule {
            program_contains: program_contains.into(),
            args_contains: args_contains.into(),
            response,
        });
    }

    pub fn enqueue_response(&self, response: Result<CommandOutput, String>) {
        let mut queue = self.queue.lock().expect("mock queue lock");
        queue.push_back(response);
    }

    pub fn set_default_response(&self, response: Result<CommandOutput, String>) {
        let mut default_resp = self.default_response.lock().expect("mock default lock");
        *default_resp = response;
    }

    pub fn recorded_calls(&self) -> Vec<RecordedCommand> {
        self.calls.lock().expect("mock calls lock").clone()
    }

    pub fn clear_calls(&self) {
        self.calls.lock().expect("mock calls lock").clear();
    }
}

impl CommandRunner for MockCommandRunner {
    fn run_program(
        &self,
        program: &str,
        args: &[&str],
        env_vars: &[(&str, &str)],
    ) -> Result<CommandOutput, String> {
        {
            let mut calls = self.calls.lock().expect("mock calls lock");
            calls.push(RecordedCommand {
                program: program.to_string(),
                args: args.iter().map(|s| (*s).to_string()).collect(),
                env_vars: env_vars
                    .iter()
                    .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                    .collect(),
            });
        }

        let joined_args = args.join(" ");
        {
            let rules = self.rules.lock().expect("mock rules lock");
            for rule in rules.iter().rev() {
                let prog_ok = rule.program_contains.is_empty()
                    || program
                        .to_ascii_lowercase()
                        .contains(&rule.program_contains.to_ascii_lowercase());
                let args_ok = rule.args_contains.is_empty()
                    || joined_args
                        .to_ascii_lowercase()
                        .contains(&rule.args_contains.to_ascii_lowercase());
                if prog_ok && args_ok {
                    return rule.response.clone();
                }
            }
        }

        {
            let mut queue = self.queue.lock().expect("mock queue lock");
            if let Some(next) = queue.pop_front() {
                return next;
            }
        }

        self.default_response
            .lock()
            .expect("mock default lock")
            .clone()
    }

    fn is_windows(&self) -> bool {
        self.windows
    }
}

/// Validates that an external identifier (service name, UWP package name,
/// scheduled task path, startup item name) is non-empty, <= 256 chars,
/// and contains only `[A-Za-z0-9._\-\\ ]`.
pub fn validate_safe_identifier(s: &str) -> Result<(), String> {
    if s.is_empty() || s.trim().is_empty() {
        return Err("Identifier must not be empty".to_string());
    }
    if s.len() > 256 {
        return Err("Identifier exceeds maximum length of 256 characters".to_string());
    }
    for ch in s.chars() {
        let allowed = ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '\\' | ' ');
        if !allowed {
            return Err(format!(
                "Identifier contains disallowed character `{ch}` (allowed: [A-Za-z0-9._-\\\\ ])"
            ));
        }
    }
    Ok(())
}

/// Returns true if the current process is running with elevated privileges
/// (Administrator on Windows, root EUID 0 on Unix).
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        let runner = SystemCommandRunner::new();
        if let Ok(out) = runner.run_program("whoami", &["/groups"], &[]) {
            return out.exit_code == 0
                && (out.stdout.contains("S-1-16-12288") || out.stdout.contains("S-1-16-16384"));
        }
        false
    }

    #[cfg(unix)]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let parts: Vec<&str> = rest.split_whitespace().collect();
                    if parts.get(1) == Some(&"0") {
                        return true;
                    }
                    return false;
                }
            }
        }
        std::env::var("EUID").map(|v| v == "0").unwrap_or(false)
    }

    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

/// Returns true when running on non-Windows hosts (e.g. Linux CI/dev),
/// where Windows-specific mutations run in safe simulation mode.
pub fn is_simulation_environment() -> bool {
    !cfg!(target_os = "windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_safe_identifier_accepts_valid_and_rejects_injection() {
        assert!(validate_safe_identifier("DiagTrack").is_ok());
        assert!(validate_safe_identifier("Microsoft.WindowsStore").is_ok());
        assert!(validate_safe_identifier(
            "\\Microsoft\\Windows\\Application Experience\\Microsoft Compatibility Appraiser"
        )
        .is_ok());
        assert!(validate_safe_identifier("App_1-beta.2").is_ok());

        assert!(validate_safe_identifier("").is_err());
        assert!(validate_safe_identifier("   ").is_err());
        assert!(validate_safe_identifier(&"a".repeat(257)).is_err());
        assert!(validate_safe_identifier("DiagTrack; calc.exe").is_err());
        assert!(validate_safe_identifier("$(whoami)").is_err());
        assert!(validate_safe_identifier("foo|bar").is_err());
        assert!(validate_safe_identifier("foo&bar").is_err());
        assert!(validate_safe_identifier("foo\nbar").is_err());
        assert!(validate_safe_identifier("foo\"bar").is_err());
    }

    #[test]
    fn mock_command_runner_records_and_matches_rules() {
        let mock = MockCommandRunner::new(true);
        mock.push_rule("sc", "query DiagTrack", Ok(CommandOutput::ok("STATE: RUNNING")));
        mock.enqueue_response(Ok(CommandOutput::ok("queued-response")));

        let out1 = mock
            .run_program("sc.exe", &["query", "DiagTrack"], &[("FOO", "BAR")])
            .unwrap();
        assert_eq!(out1.stdout, "STATE: RUNNING");

        let out2 = mock.run_program("powershell", &["-Command", "1"], &[]).unwrap();
        assert_eq!(out2.stdout, "queued-response");

        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].program, "sc.exe");
        assert_eq!(calls[0].args, vec!["query", "DiagTrack"]);
        assert_eq!(calls[0].env_vars, vec![("FOO".into(), "BAR".into())]);
    }

    #[test]
    fn simulation_environment_flag_matches_target_os() {
        assert_eq!(is_simulation_environment(), !cfg!(target_os = "windows"));
    }
}
