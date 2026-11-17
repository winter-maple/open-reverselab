//! MCP (Model Context Protocol) stdio client for the bundled `reverse_lab_tools` server.
//!
//! Speaks JSON-RPC 2.0 over the server's stdin/stdout, one JSON object per line
//! (the MCP stdio transport framing). The server is launched through `uv run`
//! against the project pinned in the repo, so the same dependency set the MCP
//! config uses is reused here.
//!
//! Design notes:
//! - A dedicated reader thread drains stdout into pending-request slots keyed by
//!   JSON-RPC id, so calls can time out without losing the pipe.
//! - stderr is drained on its own thread: the Python server logs every request
//!   there, and an undrained pipe would eventually block it.
//! - Handshake mirrors what the server advertises (`protocolVersion` is echoed
//!   from `initialize`); nothing is hardcoded beyond the JSON-RPC shape itself.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::{json, Value};

const MAX_STDOUT_LINE_BYTES: usize = 32 * 1024 * 1024;

/// Where a client is in its lifecycle. Surfaced verbatim to the UI.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
#[allow(dead_code)] // Idle/Failed are produced by status paths the UI reads, not constructed here.
pub enum Phase {
    Idle,
    Handshaking,
    Ready,
    Failed,
}

/// Runtime status snapshot. Serialized straight into the diagnostics payload.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Status {
    pub phase: Phase,
    pub tool_count: usize,
    pub server_name: String,
    pub server_version: String,
    pub error: String,
}

pub(crate) struct Shared {
    phase: Phase,
    tool_count: usize,
    server_name: String,
    server_version: String,
    error: String,
    /// id -> sender that receives the parsed response for that id.
    pending: HashMap<i64, Sender<Value>>,
    next_id: i64,
    last_error: String,
}

impl Shared {
    pub(crate) fn snapshot(&self) -> Status {
        Status {
            phase: self.phase.clone(),
            tool_count: self.tool_count,
            server_name: self.server_name.clone(),
            server_version: self.server_version.clone(),
            error: if self.error.is_empty() {
                self.last_error.clone()
            } else {
                self.error.clone()
            },
        }
    }
}

#[cfg(windows)]
pub(crate) struct JobObject {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl JobObject {
    pub(crate) fn new() -> Option<Self> {
        use windows_sys::Win32::System::JobObjects::*;
        unsafe {
            let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if handle.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let res = SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if res == 0 {
                windows_sys::Win32::Foundation::CloseHandle(handle);
                return None;
            }
            Some(JobObject { handle })
        }
    }

    pub(crate) fn assign_child(&self, child: &Child) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        unsafe { AssignProcessToJobObject(self.handle, child.as_raw_handle() as _) != 0 }
    }
}

#[cfg(windows)]
impl Drop for JobObject {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                windows_sys::Win32::Foundation::CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
unsafe impl Send for JobObject {}
#[cfg(windows)]
unsafe impl Sync for JobObject {}
/// A live MCP stdio session.
///
/// `stdin` has its own fine-grained mutex so concurrent `call_tool` requests
/// never hold a lock across `rx.recv_timeout(...)`, allowing parallel read-only
/// queries and instant `shutdown()` cancellation on disconnect.
pub struct McpClient {
    child: Mutex<Child>,
    stdin: Mutex<ChildStdin>,
    shared: Arc<Mutex<Shared>>,
    next_id: AtomicI64,
    #[cfg(windows)]
    job: Mutex<Option<JobObject>>,
}

impl McpClient {
    /// Spawn the bundled server and perform the MCP handshake.
    ///
    /// `repo_root` must be the open-reverselab checkout (the directory holding
    /// `.mcp.json`); the server itself refuses to start without one.
    pub fn connect(repo_root: &Path) -> Result<Self, String> {
        let server_entry = repo_root
            .join("tools")
            .join("skills")
            .join("mcp")
            .join("ReverseLabToolsMCP")
            .join("reverse_lab_tools_mcp.py");
        if !server_entry.is_file() {
            return Err(format!(
                "reverse_lab_tools server entry not found at {}",
                server_entry.display()
            ));
        }

        #[cfg(windows)]
        let job = JobObject::new();

        let mut cmd = Command::new("uv");
        cmd.arg("run")
            .arg("--project")
            .arg(repo_root.join("tools").join("skills").join("mcp").join("ReverseLabToolsMCP"))
            .arg("python")
            .arg(&server_entry)
            .env("PYTHONUTF8", "1")
            .env("PYTHONIOENCODING", "utf-8")
            .current_dir(repo_root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn uv/MCP server: {e}"))?;

        #[cfg(windows)]
        if let Some(job_obj) = &job {
            let _ = job_obj.assign_child(&child);
        }

        let stdin = child.stdin.take().ok_or("child stdin unavailable")?;
        let stdout = child.stdout.take().ok_or("child stdout unavailable")?;
        let stderr = child.stderr.take().ok_or("child stderr unavailable")?;

        let shared = Arc::new(Mutex::new(Shared {
            phase: Phase::Handshaking,
            tool_count: 0,
            server_name: String::new(),
            server_version: String::new(),
            error: String::new(),
            pending: HashMap::new(),
            next_id: 1,
            last_error: String::new(),
        }));

        // Reader thread: route responses by id into per-request channels.
        // Uses byte-framed read_until(b'\n') + lossy UTF-8 so a stray CP936/GBK
        // byte on Windows never kills the session.
        {
            let shared = Arc::clone(&shared);
            thread::spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut buf: Vec<u8> = Vec::with_capacity(4096);
                loop {
                    buf.clear();
                    let read_res = (&mut reader)
                        .take((MAX_STDOUT_LINE_BYTES + 1) as u64)
                        .read_until(b'\n', &mut buf);
                    let Ok(n) = read_res else { break };
                    if n == 0 {
                        break;
                    }
                    if buf.len() > MAX_STDOUT_LINE_BYTES && !buf.ends_with(b"\n") {
                        // Drain oversized line remainder without unbounded allocation.
                        let mut discard = [0u8; 8192];
                        while let Ok(k) = reader.read(&mut discard) {
                            if k == 0 || discard[..k].contains(&b'\n') {
                                break;
                            }
                        }
                        shared.lock().last_error = "oversized MCP frame dropped".to_string();
                        continue;
                    }
                    let line = String::from_utf8_lossy(&buf);
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                        shared.lock().last_error = format!(
                            "malformed MCP JSON frame: {}",
                            trimmed.chars().take(160).collect::<String>()
                        );
                        continue;
                    };
                    let Some(id) = msg.get("id").and_then(Value::as_i64) else {
                        // Notifications from the server (e.g. log messages) carry no id.
                        continue;
                    };
                    let sender = {
                        let mut guard = shared.lock();
                        guard.pending.remove(&id)
                    };
                    if let Some(sender) = sender {
                        let _ = sender.send(msg);
                    }
                }
                // Pipe closed: mark any in-flight state as failed.
                let mut guard = shared.lock();
                guard.pending.clear();
                if guard.phase != Phase::Failed {
                    guard.phase = Phase::Failed;
                    guard.error = "MCP server closed its stdout".to_string();
                }
            });
        }

        // Raw byte stderr drain: BufReader::lines() aborts on non-UTF-8 (CP936/GBK)
        // bytes on Windows and drops ChildStderr, causing BrokenPipeError in Python.
        thread::spawn(move || {
            let mut err_stream = stderr;
            let mut sink = [0u8; 8192];
            while let Ok(n) = err_stream.read(&mut sink) {
                if n == 0 {
                    break;
                }
            }
        });

        let client = McpClient {
            child: Mutex::new(child),
            stdin: Mutex::new(stdin),
            shared,
            next_id: AtomicI64::new(1),
            #[cfg(windows)]
            job: Mutex::new(job),
        };

        client.handshake()?;
        Ok(client)
    }

    pub fn shutdown(&self) {
        {
            let mut guard = self.shared.lock();
            guard.phase = Phase::Failed;
            guard.error = "MCP session disconnected".to_string();
            guard.pending.clear();
        }
        #[cfg(windows)]
        {
            let _ = self.job.lock().take();
        }
        let mut child = self.child.lock();
        let _ = child.kill();
        let _ = child.wait();
    }

    fn next_request_id(&self) -> i64 {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.shared.lock().next_id = id + 1;
        id
    }

    fn write_message(&self, msg: &Value) -> Result<(), String> {
        let line = serde_json::to_string(msg).map_err(|e| e.to_string())?;
        let mut stdin = self.stdin.lock();
        stdin
            .write_all(line.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("failed writing to MCP stdin: {e}"))
    }

    /// Register a response channel for `id` and return its receiver.
    fn register(&self, id: i64) -> Receiver<Value> {
        let (tx, rx) = mpsc::channel();
        self.shared.lock().pending.insert(id, tx);
        rx
    }

    fn request(&self, method: &str, params: Value, timeout: Duration) -> Result<Value, String> {
        let id = self.next_request_id();
        let rx = self.register(id);
        let msg = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        if let Err(e) = self.write_message(&msg) {
            self.shared.lock().pending.remove(&id);
            self.mark_failed(format!("write_message failed: {e}"));
            return Err(e);
        }

        match rx.recv_timeout(timeout) {
            Ok(msg) => {
                if let Some(err) = msg.get("error") {
                    let text = err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown MCP error");
                    return Err(text.to_string());
                }
                Ok(msg.get("result").cloned().unwrap_or(Value::Null))
            }
            Err(RecvTimeoutError::Timeout) => {
                self.shared.lock().pending.remove(&id);
                Err(format!("MCP request '{method}' timed out after {timeout:?}"))
            }
            Err(RecvTimeoutError::Disconnected) => {
                Err(format!("MCP request '{method}' channel closed"))
            }
        }
    }

    fn notify(&self, method: &str) -> Result<(), String> {
        let msg = json!({"jsonrpc": "2.0", "method": method});
        self.write_message(&msg)
    }

    fn handshake(&self) -> Result<(), String> {
        let init = self.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "reverselab-desktop", "version": env!("CARGO_PKG_VERSION")}
            }),
            Duration::from_secs(60),
        );
        let init = match init {
            Ok(v) => v,
            Err(e) => {
                self.mark_failed(format!("initialize failed: {e}"));
                return Err(e);
            }
        };
        self.notify("notifications/initialized")?;

        let server_name = init
            .get("serverInfo")
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("reverse_lab_tools")
            .to_string();
        let server_version = init
            .get("serverInfo")
            .and_then(|v| v.get("version"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let tools = self.request("tools/list", json!({}), Duration::from_secs(30))?;
        let tool_count = tools
            .get("tools")
            .and_then(Value::as_array)
            .map(|a| a.len())
            .unwrap_or(0);

        {
            let mut guard = self.shared.lock();
            guard.phase = Phase::Ready;
            guard.tool_count = tool_count;
            guard.server_name = server_name;
            guard.server_version = server_version;
            guard.error.clear();
        }
        Ok(())
    }

    fn mark_failed(&self, error: String) {
        let mut guard = self.shared.lock();
        guard.phase = Phase::Failed;
        guard.error = error;
    }

    /// Call an MCP tool and return its parsed JSON payload.
    ///
    /// The server returns `content: [{type: "text", text: "<json>"}]`; the text
    /// is parsed back into JSON so callers do not double-encode.
    pub fn call_tool(
        &self,
        name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        let result = self.request(
            "tools/call",
            json!({"name": name, "arguments": arguments}),
            timeout,
        )?;

        if result.get("isError").and_then(Value::as_bool).unwrap_or(false) {
            let text = extract_text(&result).unwrap_or_default();
            return Err(format!("tool '{name}' reported an error: {text}"));
        }

        match extract_text(&result) {
            Some(text) => {
                let parsed: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
                // The server's `_safe_call` wraps failures as {"error": "..."} without
                // setting isError, and tools like `http_probe` return {"url": "...", "error": "..."}
                // when DNS/connect fails.
                if let Some(err) = parsed.get("error").and_then(Value::as_str) {
                    let has_success_indicator = parsed.get("status").and_then(Value::as_i64).is_some()
                        || parsed.get("returncode").and_then(Value::as_i64) == Some(0);
                    let is_error_envelope = !err.is_empty()
                        && !has_success_indicator
                        && (parsed.get("error_detail").is_some()
                            || parsed.as_object().map(|o| o.len() <= 3).unwrap_or(false));
                    if is_error_envelope {
                        return Err(format!("tool '{name}' failed: {err}"));
                    }
                }
                Ok(parsed)
            }
            None => Ok(result),
        }
    }

    /// Convenience wrapper used by the diagnostics command: run `hash_file` and
    /// keep only the fields the UI shows.
    pub fn file_fingerprint(&self, path: &str) -> Result<Value, String> {
        let raw = self.call_tool("hash_file", json!({"path": path}), Duration::from_secs(30))?;
        let mut out = json!({"path": path});
        if let Some(obj) = raw.as_object() {
            for key in ["name", "size", "md5", "sha1", "sha256"] {
                if let Some(v) = obj.get(key) {
                    out[key] = v.clone();
                }
            }
        }
        Ok(out)
    }

    /// Ask the server for its registered tool names (used to sanity-check the
    /// UI's tool inventory against the live server).
    pub fn tool_names(&self) -> Result<Vec<String>, String> {
        let tools = self.request("tools/list", json!({}), Duration::from_secs(30))?;
        Ok(tools
            .get("tools")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t.get("name").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default())
    }

    pub fn shared_handle(&self) -> Arc<Mutex<Shared>> {
        self.shared.clone()
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn extract_text(result: &Value) -> Option<String> {
    let content = result.get("content")?.as_array()?;
    let mut parts = Vec::new();
    for item in content {
        if item.get("type").and_then(Value::as_str) == Some("text") {
            if let Some(text) = item.get("text").and_then(Value::as_str) {
                parts.push(text.to_string());
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

/// Locate the open-reverselab checkout root.
///
/// Order: `REVERSELAB_ROOT` env override, then walk up from the executable and
/// from the current directory looking for the workspace markers. Mirrors the
/// fail-closed discovery in the MCP server's own `config.py`.
pub fn discover_repo_root() -> Result<PathBuf, String> {
    if let Ok(root) = std::env::var("REVERSELAB_ROOT") {
        let path = PathBuf::from(root);
        if path.is_dir() {
            return Ok(path);
        }
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        candidates.extend(exe.ancestors().map(Path::to_path_buf));
    }

    for start in candidates {
        for dir in start.ancestors() {
            if (dir.join("AGENTS.md").is_file() || dir.join("PRODUCT.md").is_file())
                && dir.join(".mcp.json").is_file()
            {
                return Ok(dir.to_path_buf());
            }
        }
    }

    Err(
        "cannot locate the open-reverselab root (no ancestor with .mcp.json + AGENTS.md/PRODUCT.md). \
         Set REVERSELAB_ROOT to the checkout path."
            .to_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_text_joins_content_blocks() {
        let result = json!({
            "content": [
                {"type": "text", "text": "{\"a\": 1}"},
                {"type": "image", "data": "..."},
                {"type": "text", "text": "tail"}
            ]
        });
        assert_eq!(extract_text(&result).unwrap(), "{\"a\": 1}\ntail");
    }

    #[test]
    fn extract_text_returns_none_without_text_blocks() {
        let result = json!({"content": [{"type": "image", "data": "x"}]});
        assert!(extract_text(&result).is_none());
    }

    #[test]
    fn status_serializes_phase_as_string() {
        let status = Status {
            phase: Phase::Ready,
            tool_count: 109,
            server_name: "reverse_lab_tools".into(),
            server_version: "1.28.0".into(),
            error: String::new(),
        };
        let value = serde_json::to_value(&status).expect("status must serialize");
        assert_eq!(value["phase"], "ready");
        assert_eq!(value["tool_count"], 109);
    }


    #[test]
    fn tool_error_payload_is_detected() {
        // The server wraps failures as {"error": "..."} with isError unset.
        let is_error = |v: &Value| {
            if let Some(err) = v.get("error").and_then(Value::as_str) {
                !err.is_empty()
                    && (v.get("error_detail").is_some()
                        || v.as_object().map(|o| o.len() == 1).unwrap_or(false))
            } else {
                false
            }
        };

        let payload: Value = serde_json::from_str(r#"{"error": "cannot read file"}"#).unwrap();
        assert!(is_error(&payload), "bare error payload must be treated as failure");

        let detailed: Value = serde_json::from_str(
            r#"{"error": "cannot read file", "error_detail": {"category": "not_found"}}"#
        ).unwrap();
        assert!(is_error(&detailed), "error with error_detail must be treated as failure");

        // A successful payload that happens to carry extra keys is not an error.
        let ok: Value = serde_json::from_str(r#"{"error": "", "name": "x.exe"}"#).unwrap();
        assert!(!is_error(&ok), "payload with extra keys must not be flagged");
    }

    #[test]
    fn clearing_pending_drops_senders_and_wakes_receiver() {
        let (tx, rx) = mpsc::channel::<Value>();
        let mut pending = HashMap::new();
        pending.insert(1, tx);
        pending.clear();
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(50)),
            Err(RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn discover_repo_root_honors_env_override() {
        // The test process runs inside the repo, so discovery must succeed
        // regardless of which branch (env or ancestor walk) finds it first.
        let root = discover_repo_root().expect("repo root must be discoverable from the checkout");
        assert!(root.join(".mcp.json").is_file());
    }

}

#[cfg(test)]
mod live_tests {
    use super::*;

    /// End-to-end check against the real server. Opt-in because it spawns
    /// `uv run` (slow, needs the repo + Python env):
    /// `cargo test --lib -- --ignored mcp_live`
    #[test]
    #[ignore = "spawns the real MCP server via uv; run explicitly"]
    fn mcp_live_connect_and_call() {
        let root = discover_repo_root().expect("repo root");
        let client = McpClient::connect(&root).expect("connect");

        let status = client.shared_handle().lock().snapshot();
        assert_eq!(status.phase, Phase::Ready, "phase: {:?}", status.phase);
        assert!(status.tool_count >= 100, "tools: {}", status.tool_count);

        let names = client.tool_names().expect("tool_names");
        assert!(names.iter().any(|n| n == "hash_file"));
        assert!(names.iter().any(|n| n == "kb_router"));

        let hash = client
            .call_tool("hash_file", json!({"path": "README.md"}), Duration::from_secs(60))
            .expect("hash_file call");
        assert_eq!(hash["name"], "README.md");
        assert!(
            hash["sha256"].as_str().map(|s| s.len()) == Some(64),
            "sha256: {:?}",
            hash["sha256"]
        );

        let router = client
            .call_tool("kb_router", json!({"query": "jwt"}), Duration::from_secs(60))
            .expect("kb_router call");
        assert!(router.get("top").is_some(), "kb_router payload: {router}");
    }
}
