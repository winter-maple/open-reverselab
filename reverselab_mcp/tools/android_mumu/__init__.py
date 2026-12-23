"""android_mumu —— MuMu/Android 设备工具族（门面）。

2026-10-24 由约 3060 行的单文件 android_mumu.py 拆为按主题的 9 个子模块；
本门面再导出全部名字，`from reverselab_mcp.tools import android_mumu` 的
既有用法（含 `android_mumu._app_output_path` 这类内部 helper 直用）不变。

**monkeypatch 请打在定义处子模块上**（如 `_exec._adb`、`_frida_runtime._host_frida_json`）：
门面上的名字是转口副本，patch 门面不影响子模块内部的同名解析。
"""

from typing import TYPE_CHECKING, Any

from ... import config as _config
from ...config import (  # noqa: F401
    ANDROID_EXPORTS_DIR,
    IS_WINDOWS,
    MUMU_DEFAULT_SERIAL,
    REVERSE_ROOT,
)

from ._mumu_cli import (  # noqa: F401
    _mumu_cli,
    _mumu_cli_available,
    _mumu_vmindex,
)
from ._serial import (  # noqa: F401
    _candidate_serials,
    _is_default_mumu_serial,
    _mumu_info,
    _serial,
    _tcp_open,
)
from ._exec import (  # noqa: F401
    _ROOT_SU_DIALECTS,
    _ROOT_SU_DIALECTS_ORDER,
    _adb,
    _is_su_dialect_error,
    _online_adb_serials,
    _root_shell_candidates,
    _sh_quote,
    _shell,
    _shell_stdout,
    _su_cmd,
    android_adb_connect,
    android_adb_devices,
    android_mumu_instance_info,
)
from ._paths import (  # noqa: F401
    _OUTPUT_CLIP_CHARS,
    _android_output_path,
    _app_output_dir,
    _app_output_path,
    _clip_output,
    _find_existing_app_output_dir,
    _package_output_dir,
)
from ._transfer import (  # noqa: F401
    _archive_remote_dir,
    _build_runtime_diff,
    _list_remote_tree,
    _package_private_dirs,
    _pull_via_mumu_shell,
    _push_via_mumu_shell,
    _remote_dir_exists,
    _remote_path_exists,
    _snapshot_package_subdirs,
    android_pull_file,
    android_push_file,
)
from ._frida_templates import (  # noqa: F401
    FRIDA_TEMPLATE_LIBRARY,
    _FRIDA_PRELUDE_MARKER,
    _frida_bridge_prelude,
    _frida_export_helper_js,
    android_frida_render_template,
    android_frida_template_library,
)
from ._frida_runtime import (  # noqa: F401
    DEFAULT_FRIDA_VERSION,
    _INSTALL_JOBS,
    _INSTALL_JOBS_LOCK,
    _INSTALL_JOB_HISTORY,
    _activity_pid_candidates,
    _android_frida_ensure_server_adb,
    _android_frida_ensure_server_blocking,
    _frida_binary,
    _frida_message_event_summary,
    _host_frida_json,
    _job_snapshot,
    _select_frida_target_process,
    android_frida_ensure_server,
    android_frida_install_status,
    android_frida_processes,
    android_frida_run_script,
    android_frida_status,
)
from ._apps import (  # noqa: F401
    _focused_logcat_lines,
    android_capture_screenshot,
    android_clear_logcat,
    android_current_activity,
    android_device_info,
    android_force_stop,
    android_install_apk,
    android_list_packages,
    android_logcat_dump,
    android_package_info,
    android_package_paths,
    android_pull_package_apk,
    android_start_package,
    android_uninstall_package,
)
from ._recipes import (  # noqa: F401
    ANDROID_CRYPTO_UNPACK_TEMPLATES,
    android_app_baseline,
    android_crypto_unpack_recipe,
    android_http_observation_recipe,
    android_package_fs_recipe,
    android_pull_artifact_recipe,
    android_runtime_file_watch_recipe,
)

if TYPE_CHECKING:
    from pathlib import Path

    ADB_EXE: Path
    HOST_PYTHON_EXE: Path
    MUMU_CLI_EXE: Path


def __getattr__(name: str) -> Any:
    if name in ("ADB_EXE", "HOST_PYTHON_EXE", "MUMU_CLI_EXE"):
        return getattr(_config, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
