"""Frida JS 模板库与 prelude/导出 shim（自包含，无设备交互）。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

import json
from typing import Any

from ...errors import ToolError
from ...registry import _tool
from ...effects import READ_ONLY
from ...profiles import ANDROID_CORE


from ._frida_template_catalog import FRIDA_TEMPLATE_LIBRARY

_FRIDA_PRELUDE_MARKER = "__rlFindExport"


def _frida_export_helper_js() -> str:
    """Version-tolerant export lookup.

    Frida 17 removed `Module.findExportByName` / `Module.getExportByName` /
    `Module.findBaseAddress` in favour of `Module.findGlobalExportByName` and
    `Process.findModuleByName`. Templates run against both API generations.
    """
    return (
        "function __rlFindExport(moduleName, exportName) {\n"
        "  if (typeof Module.findGlobalExportByName === 'function') {\n"
        "    if (moduleName) {\n"
        "      var mod = (typeof Process.findModuleByName === 'function')\n"
        "        ? Process.findModuleByName(moduleName) : null;\n"
        "      if (!mod) return null;\n"
        "      if (typeof mod.findExportByName === 'function') return mod.findExportByName(exportName);\n"
        "      var exp = mod.enumerateExports().filter(function (e) { return e.name === exportName; })[0];\n"
        "      return exp ? exp.address : null;\n"
        "    }\n"
        "    return Module.findGlobalExportByName(exportName);\n"
        "  }\n"
        "  return Module.findExportByName(moduleName, exportName);\n"
        "}\n"
        "function __rlReadUtf8(ptr, maxLen) {\n"
        "  if (!ptr || ptr.isNull()) return '';\n"
        "  if (typeof ptr.readUtf8String === 'function') {\n"
        "    return maxLen !== undefined ? (ptr.readUtf8String(maxLen) || '') : (ptr.readUtf8String() || '');\n"
        "  }\n"
        "  return maxLen !== undefined ? (Memory.readUtf8String(ptr, maxLen) || '') : (Memory.readUtf8String(ptr) || '');\n"
        "}\n"
    )


def _frida_bridge_prelude() -> str:
    """Lazy `Java`/`ObjC` globals for Frida 17+.

    Frida 17 unbundled the runtime bridges; a plain `session.create_script()`
    no longer exposes `Java`. The host answers `frida:load-bridge` with the
    bridge source, which we evaluate and bind to a global — the same mechanism
    frida-tools uses for the REPL.
    """
    return (
        "function __rlBridge(name) {\n"
        "  var cached = null;\n"
        "  Object.defineProperty(globalThis, name, {\n"
        "    enumerable: true,\n"
        "    configurable: true,\n"
        "    get: function () {\n"
        "      if (cached !== null) return cached;\n"
        "      send({ type: 'frida:load-bridge', name: name });\n"
        "      recv('frida:bridge-loaded', function (msg) {\n"
        "        if (msg.error || !msg.source) {\n"
        "          cached = undefined;\n"
        "          return;\n"
        "        }\n"
        "        cached = Script.evaluate('/frida/bridges/' + msg.filename,\n"
        "          '(function () { ' + msg.source + '\\n'\n"
        "          + \"Object.defineProperty(globalThis, '\" + name + \"', { value: bridge });\" + '\\n'\n"
        "          + 'return bridge; })();');\n"
        "      }).wait();\n"
        "      return cached;\n"
        "    },\n"
        "  });\n"
        "}\n"
        "if (typeof Java === 'undefined') { __rlBridge('Java'); }\n"
        "if (typeof ObjC === 'undefined') { __rlBridge('ObjC'); }\n"
    )



@_tool(effects=READ_ONLY, profiles=ANDROID_CORE)
def android_frida_template_library() -> dict[str, Any]:
    """列出可直接复用的 Frida JS 模板。"""
    templates = []
    for template_id, item in sorted(FRIDA_TEMPLATE_LIBRARY.items()):
        templates.append(
            {
                "template_id": template_id,
                "title": item["title"],
                "description": item["description"],
                "placeholders": list(item["placeholders"]),
            }
        )
    return {
        "templates": templates,
        "template_count": len(templates),
    }


@_tool(effects=READ_ONLY, profiles=ANDROID_CORE)
def android_frida_render_template(template_id: str, substitutions_json: str = "") -> dict[str, Any]:
    """渲染 Frida 模板为可直接运行的 JS 源码。"""
    normalized = template_id.strip()
    if normalized not in FRIDA_TEMPLATE_LIBRARY:
        known = ", ".join(sorted(FRIDA_TEMPLATE_LIBRARY))
        raise ToolError(f"unknown template_id: {template_id}; known template ids: {known}")
    template = FRIDA_TEMPLATE_LIBRARY[normalized]
    substitutions: dict[str, str] = {}
    if substitutions_json.strip():
        try:
            parsed = json.loads(substitutions_json)
        except json.JSONDecodeError as exc:
            raise ToolError("substitutions_json must be valid JSON object") from exc
        if not isinstance(parsed, dict):
            raise ToolError("substitutions_json must decode to an object")
        substitutions = {str(key): str(value) for key, value in parsed.items()}
    missing = [key for key in template["placeholders"] if key not in substitutions]
    if missing:
        raise ToolError(f"missing placeholders for template {normalized}: {', '.join(missing)}")
    script = str(template["script"])
    for key, value in substitutions.items():
        escaped_js = json.dumps(value)[1:-1]
        script = script.replace("{" + key + "}", escaped_js)
    return {
        "template_id": normalized,
        "title": template["title"],
        "description": template["description"],
        "placeholders": list(template["placeholders"]),
        # Rendered output is self-contained: the bridge loader (Frida 17+) and
        # the export-lookup shim are prepended so the script also runs outside
        # android_frida_run_script (frida CLI, host Python API).
        "script_source": _frida_bridge_prelude() + _frida_export_helper_js() + script,
    }
