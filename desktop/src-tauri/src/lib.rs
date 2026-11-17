//! Tauri backend for the ReverseLab desktop harness.
//!
//! The frontend talks to the bundled `reverse_lab_tools` MCP server through the
//! commands below. The MCP session is a long-lived child process held in
//! `McpState`; every command that touches it runs on the blocking pool so the
//! UI thread never stalls on the server's I/O.

mod mcp;
mod native;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Value};
use tauri::State;

/// Shared backend state. `client` is `None` until `mcp_connect` succeeds.
struct McpState {
    connect_lock: Mutex<()>,
    client: Mutex<Option<Arc<mcp::McpClient>>>,
    shared: Mutex<Option<Arc<Mutex<mcp::Shared>>>>,
    repo_root: Mutex<Option<PathBuf>>,
    last_error: Mutex<String>,
}

impl McpState {
    fn new() -> Self {
        McpState {
            connect_lock: Mutex::new(()),
            client: Mutex::new(None),
            shared: Mutex::new(None),
            repo_root: Mutex::new(None),
            last_error: Mutex::new(String::new()),
        }
    }
}

/// Status payload shared by `mcp_status` and `mcp_connect`.
fn status_payload(state: &McpState) -> Value {
    let repo_root = state
        .repo_root
        .lock()
        .as_ref()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let shared = state.shared.lock().clone();
    match shared {
        Some(s) => {
            let status = s.lock().snapshot();
            json!({
                "connected": status.phase == mcp::Phase::Ready,
                "phase": status.phase,
                "tool_count": status.tool_count,
                "server_name": status.server_name,
                "server_version": status.server_version,
                "error": status.error,
                "repo_root": repo_root,
            })
        }
        None => json!({
            "connected": false,
            "phase": "idle",
            "tool_count": 0,
            "server_name": "",
            "server_version": "",
            "error": state.last_error.lock().clone(),
            "repo_root": repo_root,
        }),
    }
}

/// Return the current MCP connection status without touching the server.
#[tauri::command]
fn mcp_status(state: State<'_, Arc<McpState>>) -> Value {
    status_payload(&state)
}

/// Locate the open-reverselab checkout without spawning the server.
#[tauri::command]
fn mcp_repo_root() -> Value {
    match mcp::discover_repo_root() {
        Ok(root) => json!({"ok": true, "repo_root": root.to_string_lossy()}),
        Err(e) => json!({"ok": false, "error": e}),
    }
}

/// Spawn the MCP server and complete the handshake. Idempotent: an existing
/// healthy session is reused.
#[tauri::command]
async fn mcp_connect(state: State<'_, Arc<McpState>>) -> Result<Value, String> {
    let st = state.inner().clone();

    // Fast path: already connected and healthy.
    let is_ready = st
        .shared
        .lock()
        .as_ref()
        .map(|s| s.lock().snapshot().phase == mcp::Phase::Ready)
        .unwrap_or(false);
    if is_ready {
        return Ok(status_payload(&st));
    }

    tauri::async_runtime::spawn_blocking(move || {
        ensure_connected(&st)?;
        Ok(status_payload(&st))
    })
    .await
    .map_err(|e| format!("mcp_connect task failed: {e}"))?
}

/// Drop the MCP session (kills the child process immediately even if a tool call is blocked).
#[tauri::command]
async fn mcp_disconnect(state: State<'_, Arc<McpState>>) -> Result<Value, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _conn_guard = st.connect_lock.lock();
        if let Some(client) = st.client.lock().take() {
            client.shutdown();
        }
        *st.shared.lock() = None;
        Ok(status_payload(&st))
    })
    .await
    .map_err(|e| format!("mcp_disconnect task failed: {e}"))?
}

#[derive(Debug, Deserialize)]
struct ToolCallArgs {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

/// Invoke an MCP tool. Connects on demand so callers never have to sequence
/// `mcp_connect` first, and releases `st.client` lock immediately so concurrent
/// calls multiplex over JSON-RPC IDs without head-of-line blocking.
#[tauri::command]
async fn mcp_call_tool(
    state: State<'_, Arc<McpState>>,
    name: String,
    arguments: Option<Value>,
    timeout_secs: Option<u64>,
) -> Result<Value, String> {
    let st = state.inner().clone();
    let call = ToolCallArgs {
        name,
        arguments,
        timeout_secs,
    };

    tauri::async_runtime::spawn_blocking(move || {
        ensure_connected(&st)?;
        let timeout = Duration::from_secs(call.timeout_secs.unwrap_or(120));
        let client = st.client.lock().clone().ok_or("MCP client unavailable")?;
        client.call_tool(&call.name, call.arguments.unwrap_or_else(|| json!({})), timeout)
    })
    .await
    .map_err(|e| format!("mcp_call_tool task failed: {e}"))?
}

/// Hash a file through the MCP server. Used by the diagnostics panel so the
/// sample check reflects real data instead of a hardcoded string.
#[tauri::command]
async fn mcp_file_fingerprint(
    state: State<'_, Arc<McpState>>,
    path: String,
) -> Result<Value, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        ensure_connected(&st)?;
        let client = st.client.lock().clone().ok_or("MCP client unavailable")?;
        client.file_fingerprint(&path)
    })
    .await
    .map_err(|e| format!("mcp_file_fingerprint task failed: {e}"))?
}

/// List tool names registered on the live server.
#[tauri::command]
async fn mcp_tool_names(state: State<'_, Arc<McpState>>) -> Result<Vec<String>, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        ensure_connected(&st)?;
        let client = st.client.lock().clone().ok_or("MCP client unavailable")?;
        client.tool_names()
    })
    .await
    .map_err(|e| format!("mcp_tool_names task failed: {e}"))?
}

/// Connect if there is no ready session. Runs inside the blocking pool.
fn ensure_connected(st: &Arc<McpState>) -> Result<(), String> {
    let _conn_guard = st.connect_lock.lock();
    let is_ready = st
        .shared
        .lock()
        .as_ref()
        .map(|s| s.lock().snapshot().phase == mcp::Phase::Ready)
        .unwrap_or(false);
    if is_ready {
        return Ok(());
    }
    let root = mcp::discover_repo_root()?;
    *st.repo_root.lock() = Some(root.clone());
    if let Some(old) = st.client.lock().take() {
        old.shutdown();
    }
    *st.shared.lock() = None;
    match mcp::McpClient::connect(&root) {
        Ok(client) => {
            let client = Arc::new(client);
            *st.shared.lock() = Some(client.shared_handle());
            *st.client.lock() = Some(client);
            st.last_error.lock().clear();
            Ok(())
        }
        Err(e) => {
            *st.last_error.lock() = e.clone();
            Err(e)
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(Arc::new(McpState::new()))
        .invoke_handler(tauri::generate_handler![
            mcp_status,
            mcp_repo_root,
            mcp_connect,
            mcp_disconnect,
            mcp_call_tool,
            mcp_file_fingerprint,
            mcp_tool_names,
            native::run_python_code,
            native::triage_target,
            native::read_kb_doc,
            native::save_analysis_report,
            native::stage_external_sample,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
