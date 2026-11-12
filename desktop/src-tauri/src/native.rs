//! Native execution bridge for the desktop harness.
//!
//! The MCP server covers tool-backed analysis; these commands cover the parts
//! of the harness that must touch the host directly:
//!
//! - `run_python_code` executes an AI-generated verification script and returns
//!   its real stdout/stderr/exit code.
//! - `triage_target` runs `scripts/misc/triage_target.py`, which performs real
//!   static inspection (PE/APK/ELF/URL/container directory) and prints JSON.
//! - `read_kb_doc` reads a knowledge-base document under `kb/`.
//! - `save_analysis_report` persists the report and script under `reports/` and
//!   `exports/`.
//!
//! Commands are blocking (child process / file I/O), so the async wrappers move
//! them onto Tauri's blocking pool. No command invents data: failures come back
//! as errors or explicit `error` fields.

use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{json, Value};

const MAX_CODE_BYTES: usize = 512 * 1024;
const MAX_SCRIPT_BYTES: usize = 1024 * 1024;
const MAX_SUMMARY_BYTES: usize = 256 * 1024;
const MAX_KB_BYTES: usize = 512 * 1024;

fn repo_root() -> Result<PathBuf, String> {
    crate::mcp::discover_repo_root()
}

fn python_candidates() -> Vec<&'static str> {
    if let Ok(explicit) = std::env::var("REVERSELAB_PYTHON") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            // Leaked once per process; the command is long-lived enough that this
            // is preferable to threading a String through every call.
            return vec![Box::leak(trimmed.to_string().into_boxed_str())];
        }
    }
    #[cfg(windows)]
    {
        vec!["python", "py", "python3"]
    }
    #[cfg(not(windows))]
    {
        vec!["python3", "python"]
    }
}

fn build_python(candidate: &str) -> Command {
    if candidate == "py" {
        let mut cmd = Command::new("py");
        cmd.arg("-3");
        cmd
    } else {
        Command::new(candidate)
    }
}

fn find_python() -> Result<String, String> {
    for candidate in python_candidates() {
        let mut probe = build_python(candidate);
        probe
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            probe.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        if probe.status().map(|s| s.success()).unwrap_or(false) {
            return Ok(candidate.to_string());
        }
    }
    Err("Python interpreter not found (set REVERSELAB_PYTHON to override)".to_string())
}

fn read_all(mut stream: impl Read) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    buf
}

fn kill_tree(child: &mut Child) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let pid = child.id().to_string();
        let mut cmd = Command::new("taskkill");
        cmd.args(["/PID", &pid, "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000);
        let _ = cmd.status();
    }
    let _ = child.kill();
}

struct RunResult {
    success: bool,
    stdout: String,
    stderr: String,
    exit_code: Option<i32>,
    execution_time_ms: u128,
    timed_out: bool,
}

fn run_command(mut cmd: Command, timeout: Duration) -> Result<RunResult, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    let stdout = child.stdout.take().ok_or("stdout pipe unavailable")?;
    let stderr = child.stderr.take().ok_or("stderr pipe unavailable")?;
    let out_thread = thread::spawn(move || read_all(stdout));
    let err_thread = thread::spawn(move || read_all(stderr));

    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if start.elapsed() >= timeout {
                    kill_tree(&mut child);
                    let _ = child.wait();
                    timed_out = true;
                    break None;
                }
                thread::sleep(Duration::from_millis(40));
            }
            Err(e) => return Err(format!("wait failed: {e}")),
        }
    };

    let stdout = String::from_utf8_lossy(&out_thread.join().unwrap_or_default()).to_string();
    let stderr = String::from_utf8_lossy(&err_thread.join().unwrap_or_default()).to_string();
    Ok(RunResult {
        success: !timed_out && status.map(|s| s.success()).unwrap_or(false),
        stdout,
        stderr,
        exit_code: status.and_then(|s| s.code()),
        execution_time_ms: start.elapsed().as_millis(),
        timed_out,
    })
}

fn run_python(args: &[String], timeout_secs: u64) -> Result<RunResult, String> {
    let python = find_python()?;
    let mut cmd = build_python(&python);
    cmd.args(args);
    if let Ok(root) = repo_root() {
        cmd.current_dir(&root);
        cmd.env("PYTHONPATH", &root);
    }
    run_command(cmd, Duration::from_secs(timeout_secs))
}

fn clamp_timeout(requested: Option<u64>) -> u64 {
    requested.unwrap_or(120).clamp(1, 600)
}

/// Execute a Python verification script and return its real result.
#[tauri::command]
pub async fn run_python_code(code: String, timeout_secs: Option<u64>) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        if code.len() > MAX_CODE_BYTES {
            return Err(format!(
                "script too large: {} bytes (limit {MAX_CODE_BYTES})",
                code.len()
            ));
        }
        let root = repo_root()?;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let script_path = std::env::temp_dir().join(format!(
            "reverselab_harness_{}_{}.py",
            std::process::id(),
            stamp
        ));
        fs::write(&script_path, code.as_bytes())
            .map_err(|e| format!("cannot write temporary script: {e}"))?;

        let args = vec![script_path.to_string_lossy().to_string()];
        let result = run_python(&args, clamp_timeout(timeout_secs));
        let _ = fs::remove_file(&script_path);
        let result = result?;

        Ok(json!({
            "success": result.success,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "exit_code": result.exit_code,
            "execution_time_ms": result.execution_time_ms,
            "timed_out": result.timed_out,
            "cwd": root.to_string_lossy(),
        }))
    })
    .await
    .map_err(|e| format!("run_python_code task failed: {e}"))?
}

/// Run the repo's live triage engine against a file, directory or URL.
#[tauri::command]
pub async fn triage_target(target: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = repo_root()?;
        let script = root.join("scripts").join("misc").join("triage_target.py");
        if !script.is_file() {
            return Err(format!(
                "triage script missing: {}",
                script.to_string_lossy()
            ));
        }
        let args = vec![script.to_string_lossy().to_string(), target.clone()];
        let result = run_python(&args, 120)?;
        if result.timed_out {
            return Err(format!(
                "triage timed out after {} ms",
                result.execution_time_ms
            ));
        }
        match serde_json::from_str::<Value>(&result.stdout) {
            Ok(value) => Ok(value),
            Err(e) => Err(format!(
                "triage returned invalid JSON: {e}; stderr: {}",
                result.stderr.chars().take(500).collect::<String>()
            )),
        }
    })
    .await
    .map_err(|e| format!("triage_target task failed: {e}"))?
}

fn safe_join(root: &Path, relative: &str) -> Result<PathBuf, String> {
    let normalized = relative.replace('\\', "/");
    let rel = Path::new(&normalized);
    if rel.is_absolute() {
        return Err("absolute paths are not accepted here".to_string());
    }
    for component in rel.components() {
        if matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err("path traversal is not accepted".to_string());
        }
    }
    Ok(root.join(rel))
}

/// Read a knowledge-base document. Only paths under `kb/` are accepted.
#[tauri::command]
pub async fn read_kb_doc(path: String) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = repo_root()?;
        let relative = path.replace('\\', "/");
        let relative = relative.trim_start_matches('/');
        if !relative.starts_with("kb/") {
            return Err("only kb/ documents can be read".to_string());
        }
        let joined = safe_join(&root, relative)?;
        let canonical = joined
            .canonicalize()
            .map_err(|e| format!("document not found: {e}"))?;
        let kb_root = root
            .join("kb")
            .canonicalize()
            .map_err(|e| format!("kb root unavailable: {e}"))?;
        if !canonical.starts_with(&kb_root) {
            return Err("path escapes the kb directory".to_string());
        }
        let metadata = fs::metadata(&canonical).map_err(|e| e.to_string())?;
        if !metadata.is_file() {
            return Err("not a regular file".to_string());
        }
        if metadata.len() as usize > MAX_KB_BYTES {
            return Err(format!("document too large: {} bytes", metadata.len()));
        }
        let content =
            fs::read_to_string(&canonical).map_err(|e| format!("cannot read document: {e}"))?;
        Ok(json!({
            "path": relative,
            "content": content,
            "length": content.len(),
        }))
    })
    .await
    .map_err(|e| format!("read_kb_doc task failed: {e}"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveReportArgs {
    target: String,
    summary: String,
    #[serde(default)]
    script: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    flag: Option<String>,
    #[serde(default)]
    execution_output: Option<Value>,
}

fn sanitize_stem(target: &str) -> String {
    let name = Path::new(target)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("target");
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let cleaned: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cleaned = cleaned.trim_matches('_');
    if cleaned.is_empty() {
        "target".to_string()
    } else {
        cleaned.chars().take(80).collect()
    }
}

fn relative_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| path.to_string_lossy().to_string())
}

/// Persist the analysis report and verification script. Paths are confined to
/// the repository's `reports/` and `exports/` directories.
#[tauri::command]
pub async fn save_analysis_report(payload: SaveReportArgs) -> Result<Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = repo_root()?;
        if payload.summary.len() > MAX_SUMMARY_BYTES {
            return Err(format!(
                "summary too large: {} bytes (limit {MAX_SUMMARY_BYTES})",
                payload.summary.len()
            ));
        }
        if let Some(script) = &payload.script {
            if script.len() > MAX_SCRIPT_BYTES {
                return Err(format!(
                    "script too large: {} bytes (limit {MAX_SCRIPT_BYTES})",
                    script.len()
                ));
            }
        }

        let stem = sanitize_stem(&payload.target);
        let reports_dir = root.join("reports");
        let exports_dir = root.join("exports");
        fs::create_dir_all(&reports_dir).map_err(|e| format!("cannot create reports/: {e}"))?;
        fs::create_dir_all(&exports_dir).map_err(|e| format!("cannot create exports/: {e}"))?;

        let report_path = reports_dir.join(format!("{stem}_analysis.md"));
        let script_path = exports_dir.join(format!("{stem}_forensics.py"));

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut report = String::new();
        report.push_str(&format!("# Analysis Report: {}\n\n", payload.target));
        report.push_str(&format!("- Generated (unix): {stamp}\n"));
        report.push_str(&format!("- Target: `{}`\n", payload.target));
        if let Some(key) = payload.key.as_deref().filter(|v| !v.trim().is_empty()) {
            report.push_str(&format!("- Key: `{key}`\n"));
        }
        if let Some(flag) = payload.flag.as_deref().filter(|v| !v.trim().is_empty()) {
            report.push_str(&format!("- Flag: `{flag}`\n"));
        }
        report.push_str("\n## Summary\n\n");
        report.push_str(&payload.summary);
        if let Some(exec) = &payload.execution_output {
            report.push_str("\n\n## Verification Run\n\n```json\n");
            report
                .push_str(&serde_json::to_string_pretty(exec).unwrap_or_else(|_| "{}".to_string()));
            report.push_str("\n```\n");
        }
        if let Some(script) = payload.script.as_deref().filter(|v| !v.trim().is_empty()) {
            report.push_str("\n\n## Verification Script\n\n```python\n");
            report.push_str(script);
            report.push_str("\n```\n");
            fs::write(&script_path, script).map_err(|e| format!("cannot write script: {e}"))?;
        }
        fs::write(&report_path, report).map_err(|e| format!("cannot write report: {e}"))?;

        Ok(json!({
            "status": "saved",
            "report_path": relative_display(&root, &report_path),
            "script_path": if payload.script.is_some() {
                Value::String(relative_display(&root, &script_path))
            } else {
                Value::Null
            },
        }))
    })
    .await
    .map_err(|e| format!("save_analysis_report task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_stem_keeps_a_safe_basename() {
        assert_eq!(sanitize_stem("samples/demo/FeiQ.exe"), "FeiQ");
        assert_eq!(sanitize_stem("C:/tmp/a b?.dll"), "a_b");
        assert_eq!(sanitize_stem(""), "target");
    }

    #[test]
    fn safe_join_rejects_traversal_and_absolute_paths() {
        let root = Path::new("C:/repo");
        assert!(safe_join(root, "kb/doc.md").is_ok());
        assert!(safe_join(root, "../secret").is_err());
        assert!(safe_join(root, "C:/Windows/win.ini").is_err());
    }

    #[test]
    fn timeout_is_clamped() {
        assert_eq!(clamp_timeout(None), 120);
        assert_eq!(clamp_timeout(Some(0)), 1);
        assert_eq!(clamp_timeout(Some(9999)), 600);
    }

    #[test]
    fn python_execution_returns_real_output() {
        if find_python().is_err() {
            return; // the host has no Python; the command reports that at runtime
        }
        let args = vec!["-c".to_string(), "print('reverselab-ok')".to_string()];
        let result = run_python(&args, 30).expect("python should start");
        assert!(result.success, "stderr: {}", result.stderr);
        assert!(result.stdout.contains("reverselab-ok"));
    }
}
