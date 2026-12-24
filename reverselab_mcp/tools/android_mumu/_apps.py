"""设备状态/包管理/取证类公开工具（安装、卸载、截图、dumpsys、logcat 等）。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ...audit import append_audit, audit_log_path
from ...config import ANDROID_EXPORTS_DIR
from ...errors import ToolError
from ...paths import anchor_path, ensure_child_path, ensure_under, is_root_itself, resolve_file
from ...registry import _tool
from ...effects import (
    MUTATES_DEVICE,
    READS_DEVICE_TO_ARTIFACT,
    READS_WITH_PROCESS,
    WRITES_ARTIFACT_WITH_PROCESS,
    WRITES_DEVICE_ADDITIVELY,
)
from ...profiles import ANDROID_CORE, ANDROID_FULL_ONLY
from ...schemas import AndroidDeviceInfoResult, AndroidListPackagesResult
from ...utils import contains, slug
from ._exec import _adb, _sh_quote, _shell
from ._mumu_cli import _mumu_cli, _mumu_vmindex
from ._paths import _android_output_path, _package_output_dir
from ._serial import _is_default_mumu_serial, _serial
from ._transfer import _pull_via_mumu_shell, _validate_package_name


def _focused_logcat_lines(log_path: Path, package_name: str, limit: int = 200) -> dict[str, Any]:
    keywords = [
        package_name.lower(),
        "okhttp",
        "retrofit",
        "webview",
        "chromium",
        "ssl",
        "tls",
        "http",
        "https",
        "alipay",
        "wechat",
        "pay",
        "payment",
    ]
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    matched = []
    for line in lines:
        lowered = line.lower()
        if any(keyword in lowered for keyword in keywords):
            matched.append(line)
            if len(matched) >= max(1, limit):
                break
    return {
        "keywords": keywords,
        "matched_lines": matched,
        "matched_count": len(matched),
        "log_path": str(log_path),
    }


@_tool(effects=READS_WITH_PROCESS, profiles=ANDROID_FULL_ONLY)
def android_device_info(serial: str = "") -> AndroidDeviceInfoResult:
    """读取 Android 设备的 model/sdk/abi/fingerprint/root 状态。"""
    target = _serial(serial)
    props = {
        "ro.product.model": "",
        "ro.product.manufacturer": "",
        "ro.product.device": "",
        "ro.build.version.release": "",
        "ro.build.version.sdk": "",
        "ro.product.cpu.abi": "",
        "ro.product.cpu.abilist": "",
        "ro.build.fingerprint": "",
        "ro.build.hv.platform": "",
    }
    bulk_stdout = _shell("getprop", serial=target, timeout=20).get("stdout", "")
    parsed_bulk = False
    for line in bulk_stdout.splitlines():
        line = line.strip()
        if line.startswith("[") and "]: [" in line and line.endswith("]"):
            parsed_bulk = True
            k, v = line[1:-1].split("]: [", 1)
            if k in props:
                props[k] = v.strip()
    if not parsed_bulk:
        for key in list(props):
            props[key] = _shell(f"getprop {key}", serial=target, timeout=20)["stdout"].strip()
    shell_id = _shell("id", serial=target, timeout=20)
    root_id: dict[str, Any]
    try:
        root_id = _shell("id", serial=target, as_root=True, timeout=20)
    except ToolError:
        root_id = {"stdout": "", "stderr": "", "returncode": 1}
    root_stdout = str(root_id.get("stdout", ""))
    return {
        "serial": target,
        "properties": props,
        "shell_id": str(shell_id.get("stdout", "")).strip(),
        "root_id": root_stdout.strip(),
        "root_available": "uid=0(root)" in root_stdout,
    }


@_tool(effects=READS_WITH_PROCESS, profiles=ANDROID_FULL_ONLY)
def android_list_packages(serial: str = "", query: str = "", limit: int = 200) -> AndroidListPackagesResult:
    """列出 Android 包名，可按 query 过滤。"""
    if isinstance(limit, bool):
        raise ToolError("limit must be an integer")
    target = _serial(serial)
    output = _shell("pm list packages", serial=target, timeout=30)
    packages = []
    for line in output["stdout"].splitlines():
        line = line.strip()
        if not line.startswith("package:"):
            continue
        package_name = line.split(":", 1)[1]
        if contains(package_name, query):
            packages.append(package_name)
        if len(packages) >= max(0, limit):
            break
    return {
        "serial": target,
        "query": query,
        "packages": packages,
        "packages_returned": len(packages),
    }


@_tool(effects=MUTATES_DEVICE, profiles=ANDROID_FULL_ONLY)
def android_install_apk(apk_path: str, serial: str = "", reinstall: bool = True, grant_permissions: bool = False) -> dict[str, Any]:
    """通过 adb install 把 APK 装进 MuMu/Android 设备。

装的是**设备上**的包，不是本地文件 —— 会覆盖同包名的既有安装（reinstall=True 时），
该包在设备上的数据随之丢失。grant_permissions=True 会把 manifest 声明的运行时权限
一次性授予，跳过系统弹窗。不改动本地 APK 文件。失败时 adb 的原始输出在 stdout/stderr 里。"""
    source = resolve_file(apk_path)
    target = _serial(serial)
    try:
        args = ["install"]
        if reinstall:
            args.append("-r")
        if grant_permissions:
            args.append("-g")
        args.append(str(source))
        code, stdout, stderr = _adb(args, serial=target, timeout=300, check=True)
    except Exception:
        if not _is_default_mumu_serial(serial):
            raise
        code, stdout, stderr = _mumu_cli(["control", "--vmindex", _mumu_vmindex(), "app", "install", "--path", str(source)], timeout=300, check=True)
    audit_record = append_audit(
        {
            "action": "android_install_apk",
            "status": "ok",
            "serial": target,
            "apk_path": str(source),
            "reinstall": reinstall,
            "grant_permissions": grant_permissions,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "apk_path": str(source),
        "reinstall": reinstall,
        "grant_permissions": grant_permissions,
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects=MUTATES_DEVICE, profiles=ANDROID_FULL_ONLY)
def android_uninstall_package(package_name: str, serial: str = "", keep_data: bool = False) -> dict[str, Any]:
    """卸载 Android 包。

从**设备上**移除该包。keep_data=False（默认）连同应用数据一起删除，设备上无法恢复；
keep_data=True 保留 /data/data/<pkg> 下的数据。包不存在时 adb 报错并原样返回。
只影响指定的 serial，不触碰其他设备。"""
    pkg = _validate_package_name(package_name)
    target = _serial(serial)
    try:
        args = ["uninstall"]
        if keep_data:
            args.append("-k")
        args.append(pkg)
        code, stdout, stderr = _adb(args, serial=target, timeout=120, check=True)
    except Exception:
        if not _is_default_mumu_serial(serial):
            raise
        code, stdout, stderr = _mumu_cli(["control", "--vmindex", _mumu_vmindex(), "app", "uninstall", "--package", pkg], timeout=120, check=True)
    audit_record = append_audit(
        {
            "action": "android_uninstall_package",
            "status": "ok",
            "serial": target,
            "package_name": pkg,
            "keep_data": keep_data,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "package_name": pkg,
        "keep_data": keep_data,
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
        "audit_log": str(audit_log_path()),
    }


@_tool(
    effects={'writes_to_device': True, 'launches_process': True, 'idempotent': False},
    profiles=ANDROID_FULL_ONLY,
)
def android_start_package(package_name: str, activity: str = "", serial: str = "") -> dict[str, Any]:
    """启动 Android app；未指定 activity 时走 monkey 启动默认入口。"""
    pkg = _validate_package_name(package_name)
    target = _serial(serial)
    try:
        if activity.strip():
            output = _shell(
                f"am start -n {_sh_quote(f'{pkg}/{activity.strip()}')}",
                serial=target,
                timeout=60,
            )
        else:
            output = _shell(f"monkey -p {_sh_quote(pkg)} -c android.intent.category.LAUNCHER 1", serial=target, timeout=60)
    except Exception:
        if activity.strip() or not _is_default_mumu_serial(serial):
            raise
        code, stdout, stderr = _mumu_cli(["control", "--vmindex", _mumu_vmindex(), "app", "launch", "--package", pkg], timeout=60, check=True)
        output = {"command": f"launch {pkg}", "as_root": True, "returncode": code, "stdout": stdout, "stderr": stderr}
    audit_record = append_audit(
        {
            "action": "android_start_package",
            "status": "ok",
            "serial": target,
            "package_name": pkg,
            "activity": activity.strip(),
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "package_name": pkg,
        "activity": activity.strip(),
        **output,
        "audit_log": str(audit_log_path()),
    }


@_tool(effects=MUTATES_DEVICE, profiles=ANDROID_FULL_ONLY)
def android_force_stop(package_name: str, serial: str = "") -> dict[str, Any]:
    """强制停止 Android app。

等价于 `am force-stop`：终止该包的所有进程，等同于用户在设置里点"强行停止"。
未保存的应用内状态丢失；不会卸载、不清数据、不影响其他包。
包未在运行时静默成功（幂等）。"""
    pkg = _validate_package_name(package_name)
    target = _serial(serial)
    try:
        output = _shell(f"am force-stop {_sh_quote(pkg)}", serial=target, timeout=30)
    except Exception:
        if not _is_default_mumu_serial(serial):
            raise
        code, stdout, stderr = _mumu_cli(["control", "--vmindex", _mumu_vmindex(), "app", "close", "--package", pkg], timeout=30, check=True)
        output = {"command": f"close {pkg}", "as_root": True, "returncode": code, "stdout": stdout, "stderr": stderr}
    audit_record = append_audit(
        {
            "action": "android_force_stop",
            "status": "ok",
            "serial": target,
            "package_name": pkg,
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "package_name": pkg,
        **output,
        "audit_log": str(audit_log_path()),
    }


@_tool(
    audit=True,
    effects={**WRITES_ARTIFACT_WITH_PROCESS, 'writes_to_device': True, 'destroys_device_state': True},
    profiles=ANDROID_CORE,
)
def android_logcat_dump(serial: str = "", output_path: str = "", clear_before: bool = False, max_lines: int = 2000) -> dict[str, Any]:
    """导出当前设备 logcat 到 exports\\android。"""
    if isinstance(max_lines, bool):
        raise ToolError("max_lines must be an integer")
    target = _serial(serial)
    if clear_before:
        try:
            _adb(["logcat", "-c"], serial=target, timeout=30, check=True)
        except Exception:
            if not _is_default_mumu_serial(serial):
                raise
            _shell("logcat -c", serial=target, as_root=True, timeout=30)

    try:
        code, stdout, stderr = _adb(["logcat", "-d"], serial=target, timeout=60, check=True)
    except Exception:
        if not _is_default_mumu_serial(serial):
            raise
        shell_result = _shell("logcat -d", serial=target, as_root=True, timeout=60)
        code = shell_result["returncode"]
        stdout = shell_result["stdout"]
        stderr = shell_result["stderr"]
    lines = stdout.splitlines()
    selected = lines[-max(0, max_lines):] if max_lines > 0 else lines
    destination = _android_output_path(output_path, "mumu-logcat", ".txt")
    destination.write_text("\n".join(selected), encoding="utf-8", errors="replace")
    return {
        "serial": target,
        "output_path": str(destination),
        "returncode": code,
        "stderr": stderr,
        "lines_written": len(selected),
        "lines_total": len(lines),
    }


@_tool(audit=True, effects=MUTATES_DEVICE, profiles=ANDROID_FULL_ONLY)
def android_clear_logcat(serial: str = "") -> dict[str, Any]:
    """清空当前设备 logcat 缓冲区。

`adb logcat -c`。清掉的是**整个设备**的环形缓冲区，不只是本工具的会话 ——
其他工具/进程此前写入的日志一并丢失，无法恢复。清空后立刻开始记录才能拿到完整启动日志；
若要先清再复现，用 android_logcat_dump 的 clear_before=True 一步完成。"""
    target = _serial(serial)
    try:
        code, stdout, stderr = _adb(["logcat", "-c"], serial=target, timeout=30, check=True)
    except Exception:
        if not _is_default_mumu_serial(serial):
            raise
        shell_result = _shell("logcat -c", serial=target, as_root=True, timeout=30)
        code = shell_result["returncode"]
        stdout = shell_result["stdout"]
        stderr = shell_result["stderr"]
    return {
        "serial": target,
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
        "cleared": True,
    }


@_tool(effects=READS_WITH_PROCESS, profiles=ANDROID_FULL_ONLY)
def android_current_activity(serial: str = "") -> dict[str, Any]:
    """读取当前前台 Activity。"""
    target = _serial(serial)
    output = _shell("dumpsys activity top | grep -E 'ACTIVITY|ResumedActivity|mResumedActivity|topResumedActivity' || true", serial=target, timeout=60)
    lines = [line.strip() for line in output["stdout"].splitlines() if line.strip()]
    package_name = ""
    activity_name = ""
    pattern = re.compile(r"([A-Za-z0-9._$]+)/([A-Za-z0-9._$/]+)")
    for line in lines:
        match = pattern.search(line)
        if match:
            package_name = match.group(1)
            activity_name = match.group(2)
            break
    return {
        "serial": target,
        "package_name": package_name,
        "activity_name": activity_name,
        "matched": bool(package_name),
        "lines": lines[:10],
    }


@_tool(effects=READS_WITH_PROCESS, profiles=ANDROID_FULL_ONLY)
def android_package_paths(package_name: str, serial: str = "") -> dict[str, Any]:
    """读取包对应的 base.apk / split APK 路径。"""
    pkg = _validate_package_name(package_name)
    target = _serial(serial)
    output = _shell(f"pm path {_sh_quote(pkg)}", serial=target, timeout=30)
    paths = []
    for line in output["stdout"].splitlines():
        line = line.strip()
        if line.startswith("package:"):
            paths.append(line.split(":", 1)[1])
    return {
        "serial": target,
        "package_name": pkg,
        "paths": paths,
        "paths_returned": len(paths),
    }


@_tool(effects=READS_DEVICE_TO_ARTIFACT, profiles=ANDROID_CORE)
def android_pull_package_apk(package_name: str, serial: str = "") -> dict[str, Any]:
    """把设备上的包 APK 拉回 exports\\android\\packages。"""
    pkg = _validate_package_name(package_name)
    paths_result = android_package_paths(pkg, serial)
    target = _serial(serial)
    pulled = []
    output_dir = _package_output_dir(pkg)
    used_names: set[str] = set()
    for index, remote_path in enumerate(paths_result["paths"]):
        safe_name = slug(Path(remote_path).name or f"split_{index}.apk")
        if safe_name in used_names:
            safe_name = f"{index}_{safe_name}"
        used_names.add(safe_name)
        destination = ensure_child_path(output_dir, safe_name, label="pulled apk")
        try:
            code, stdout, stderr = _adb(["pull", remote_path, str(destination)], serial=target, timeout=300, check=True)
        except Exception:
            if not _is_default_mumu_serial(serial):
                raise
            _pull_via_mumu_shell(remote_path, destination, timeout=600)
            code, stdout, stderr = 0, "", ""
        pulled.append(
            {
                "remote_path": remote_path,
                "destination_path": str(destination),
                "returncode": code,
                "stdout": stdout,
                "stderr": stderr,
            }
        )
    audit_record = append_audit(
        {
            "action": "android_pull_package_apk",
            "status": "ok",
            "serial": target,
            "package_name": package_name.strip(),
            "pulled_count": len(pulled),
        }
    )
    return {
        "operation_id": audit_record["operation_id"],
        "serial": target,
        "package_name": package_name.strip(),
        "output_dir": str(output_dir),
        "pulled": pulled,
        "pulled_count": len(pulled),
        "audit_log": str(audit_log_path()),
    }


@_tool(audit=True, effects=WRITES_DEVICE_ADDITIVELY, profiles=ANDROID_FULL_ONLY)
def android_capture_screenshot(serial: str = "", output_path: str = "") -> dict[str, Any]:
    """抓取当前设备屏幕截图。"""
    target = _serial(serial)
    remote_path = "/sdcard/Download/reverselab-screenshot.png"
    _shell(f"screencap -p {_sh_quote(remote_path)}", serial=target, timeout=60)
    if output_path.strip():
        destination = ensure_under(anchor_path(output_path), [ANDROID_EXPORTS_DIR], "android screenshot output")
        if is_root_itself(destination, [ANDROID_EXPORTS_DIR]):
            raise ToolError(f"refusing to write android screenshot to exports root itself: {destination}")
        destination.parent.mkdir(parents=True, exist_ok=True)
    else:
        destination = _android_output_path("", "mumu-screenshot", ".png")
    try:
        try:
            code, stdout, stderr = _adb(["pull", remote_path, str(destination)], serial=target, timeout=120, check=True)
        except Exception:
            if not _is_default_mumu_serial(serial):
                raise
            _pull_via_mumu_shell(remote_path, destination, timeout=180)
            code, stdout, stderr = 0, "", ""
    finally:
        try:
            _shell(f"rm -f {_sh_quote(remote_path)}", serial=target, timeout=20)
        except Exception:
            pass
    return {
        "serial": target,
        "remote_path": remote_path,
        "output_path": str(destination),
        "returncode": code,
        "stdout": stdout,
        "stderr": stderr,
    }


@_tool(audit=True, effects=WRITES_ARTIFACT_WITH_PROCESS, profiles=ANDROID_FULL_ONLY)
def android_package_info(package_name: str, serial: str = "", output_path: str = "") -> dict[str, Any]:
    """导出 dumpsys package 结果，便于分析权限、组件和安装状态。"""
    pkg = _validate_package_name(package_name)
    target = _serial(serial)
    output = _shell(f"dumpsys package {_sh_quote(pkg)}", serial=target, timeout=90)
    destination = _android_output_path(output_path, f"package-info-{slug(pkg)}", ".txt")
    destination.write_text(output["stdout"], encoding="utf-8", errors="replace")
    return {
        "serial": target,
        "package_name": pkg,
        "output_path": str(destination),
        "chars_written": len(output["stdout"]),
    }
