"""IDAPython batch exporter for the ReverseLab summary contract.

Invoked by IDA with -A -S; imports the input into an isolated per-run database
and does not start a debugger or execute the analyzed program.
"""

from __future__ import annotations

import json
import os
import time
import traceback
import uuid
from pathlib import Path
from typing import Any


MAX_XREF_RETURN = 32
MAX_XREF_SCAN = 256


def _temp_output_path(output: Path, run_id: str = "") -> Path:
    safe_run = "".join(ch for ch in str(run_id) if ch.isalnum() or ch in ("-", "_"))[:32]
    suffix = (
        f"{safe_run}.{os.getpid()}.{uuid.uuid4().hex[:8]}"
        if safe_run
        else f"{os.getpid()}.{uuid.uuid4().hex[:8]}"
    )
    return output.with_name(f"{output.name}.{suffix}.tmp")


def export(options: dict[str, Any]) -> dict[str, Any]:
    import ida_auto  # type: ignore[import-not-found]
    import ida_bytes  # type: ignore[import-not-found]
    import ida_funcs  # type: ignore[import-not-found]
    import ida_ida  # type: ignore[import-not-found]
    import ida_kernwin  # type: ignore[import-not-found]
    import ida_lines  # type: ignore[import-not-found]
    import ida_loader  # type: ignore[import-not-found]
    import ida_nalt  # type: ignore[import-not-found]
    import ida_segment  # type: ignore[import-not-found]
    import idautils  # type: ignore[import-not-found]
    import idc  # type: ignore[import-not-found]

    deadline = time.monotonic() + max(1, int(options.get("analysis_timeout_seconds", 600)))

    def check_deadline() -> None:
        if time.monotonic() > deadline:
            raise TimeoutError("IDA export exceeded analysis_timeout_seconds")

    if not ida_auto.auto_wait():
        raise RuntimeError("IDA auto-analysis was cancelled")
    check_deadline()
    hx = None
    try:
        import ida_hexrays  # type: ignore[import-not-found]

        if ida_hexrays.init_hexrays_plugin():
            hx = ida_hexrays
    except (ImportError, RuntimeError):
        pass

    def addr(ea: int) -> str:
        return hex(int(ea))

    def function_ref(ea: int) -> dict[str, str] | None:
        fn = ida_funcs.get_func(ea)
        return {"name": ida_funcs.get_func_name(fn.start_ea), "entry": addr(fn.start_ea)} if fn else None

    xref_scan_limit = max(MAX_XREF_RETURN, int(options.get("xref_scan_limit", MAX_XREF_SCAN)))

    def xrefs(ea: int) -> tuple[list[dict[str, str]], int]:
        result: list[dict[str, str]] = []
        count = 0
        for x in idautils.XrefsTo(ea, 0):
            if count >= xref_scan_limit:
                break
            if count % 64 == 0:
                check_deadline()
            count += 1
            if len(result) < MAX_XREF_RETURN:
                fn = function_ref(x.frm) or {}
                result.append(
                    {
                        "from": addr(x.frm),
                        "type": str(x.type),
                        "function": fn.get("name", ""),
                        "function_entry": fn.get("entry", ""),
                    }
                )
        return result, count

    imports: dict[int, dict[str, Any]] = {}
    for module in range(ida_nalt.get_import_module_qty()):
        check_deadline()
        namespace = ida_nalt.get_import_module_name(module) or ""

        def capture(ea: int, name: str | None, ordinal: int, namespace: str = namespace) -> bool:
            check_deadline()
            refs, total = xrefs(ea)
            imports[int(ea)] = {
                "name": name or f"ordinal_{ordinal}",
                "address": addr(ea),
                "namespace": namespace,
                "reference_count": total,
                "xrefs": refs,
            }
            return True

        ida_nalt.enum_import_names(module, capture)

    strings: dict[int, dict[str, Any]] = {}
    string_limit = max(0, int(options["string_limit"]))
    items = idautils.Strings()
    items.setup(strtypes=[ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16])
    for item in items:
        check_deadline()
        strings[int(item.ea)] = {
            "address": addr(item.ea),
            "length": int(item.length),
            "value": str(item),
        }

    exported_strings: list[dict[str, Any]] = []
    for str_ea, entry in list(strings.items())[:string_limit]:
        check_deadline()
        refs, total = xrefs(str_ea)
        exported_entry = dict(entry)
        exported_entry["reference_count"] = total
        exported_entry["xrefs"] = refs
        exported_strings.append(exported_entry)

    starts = list(idautils.Functions())
    functions: list[dict[str, Any]] = []
    for ea in starts[: options["function_limit"]]:
        check_deadline()
        fn = ida_funcs.get_func(ea)
        if fn is None:
            continue
        callers: dict[str, dict[str, str]] = {}
        callees: dict[int, dict[str, str]] = {}
        import_refs: dict[int, dict[str, Any]] = {}
        string_refs: dict[int, dict[str, Any]] = {}
        caller_scanned = 0
        for x in idautils.XrefsTo(ea, 0):
            if len(callers) >= MAX_XREF_RETURN or caller_scanned >= xref_scan_limit:
                break
            if caller_scanned % 64 == 0:
                check_deadline()
            caller_scanned += 1
            caller = function_ref(x.frm) if x.iscode else None
            if caller:
                callers[caller["entry"]] = caller
        for insn in idautils.FuncItems(ea):
            if not ida_bytes.is_code(ida_bytes.get_flags(insn)):
                continue
            for x in idautils.XrefsFrom(insn, 0):
                dest = int(x.to)
                if dest in imports and len(import_refs) < 64:
                    import_refs[dest] = {k: v for k, v in imports[dest].items() if k != "xrefs"}
                    import_refs[dest].update({"from": addr(insn), "type": str(x.type)})
                if dest in strings and len(string_refs) < 64:
                    string_refs[dest] = {k: v for k, v in strings[dest].items() if k != "xrefs"}
                    string_refs[dest].update({"from": addr(insn), "type": str(x.type)})
                other = ida_funcs.get_func(dest) if x.iscode else None
                if other and other.start_ea == dest and other.start_ea != ea and len(callees) < 32:
                    ref = function_ref(dest)
                    if ref:
                        callees[dest] = ref
        segment = ida_segment.getseg(ea)
        is_thunk = bool(fn.flags & ida_funcs.FUNC_THUNK)
        is_external = bool(segment and segment.type == ida_segment.SEG_XTRN)
        if is_thunk or is_external:
            decompile: dict[str, Any] = {
                "status": "skipped",
                "preview": "",
                "reason": "external_or_thunk",
            }
        elif hx:
            try:
                cfunc = hx.decompile(ea)
                if cfunc is None:
                    raise RuntimeError("Hex-Rays returned no pseudocode")
                code = ida_lines.tag_remove(str(cfunc))
                decompile = {"status": "ok", "preview": code[:5000], "truncated": len(code) > 5000}
            except Exception as exc:
                decompile = {"status": "error", "preview": "", "error": str(exc)}
        else:
            decompile = {
                "status": "unavailable",
                "preview": "",
                "error": "Hex-Rays decompiler is unavailable for this processor",
            }
        functions.append(
            {
                "name": ida_funcs.get_func_name(ea),
                "entry": addr(ea),
                "body_size": sum(end - start for start, end in idautils.Chunks(ea)),
                "parameter_count": None,
                "calling_convention": "",
                "signature": idc.get_type(ea) or "",
                "thunk": is_thunk,
                "external": is_external,
                "callers": list(callers.values()),
                "callees": list(callees.values()),
                "import_refs": list(import_refs.values()),
                "string_refs": list(string_refs.values()),
                "decompile": decompile,
            }
        )

    blocks: list[dict[str, Any]] = []
    for ea in idautils.Segments():
        seg = ida_segment.getseg(ea)
        if seg is None:
            continue
        blocks.append(
            {
                "name": ida_segment.get_segm_name(seg),
                "start": addr(seg.start_ea),
                "end": addr(seg.end_ea - 1),
                "size": int(seg.end_ea - seg.start_ea),
                "read": bool(seg.perm & ida_segment.SEGPERM_READ),
                "write": bool(seg.perm & ida_segment.SEGPERM_WRITE),
                "execute": bool(seg.perm & ida_segment.SEGPERM_EXEC),
                "initialized": bool(ida_bytes.is_loaded(seg.start_ea)),
            }
        )

    result: dict[str, Any] = {
        "export_schema": "reverselab-ida-summary-v1",
        "backend": "ida",
        "run_id": options["run_id"],
        "target_sha256": options["sha256"],
        "analysis_complete": True,
        "ida_version": ida_kernwin.get_kernel_version(),
        "hexrays_available": hx is not None,
        "program": {
            "name": Path(options["target"]).name,
            "executable_path": options["target"],
            "sha256": options["sha256"],
            "format": ida_loader.get_file_type_name(),
            "language": ida_ida.inf_get_procname(),
            "bits": 64 if ida_ida.inf_is_64bit() else 32 if ida_ida.inf_is_32bit_exactly() else 16,
            "compiler_spec": "",
            "image_base": addr(ida_nalt.get_imagebase()),
            "min_address": addr(ida_ida.inf_get_min_ea()),
            "max_address": addr(ida_ida.inf_get_max_ea() - 1),
        },
        "memory_blocks": blocks,
        "functions_total": len(starts),
        "functions": functions,
        "functions_returned": len(functions),
        "imports_total": len(imports),
        "imports": list(imports.values())[: options["import_limit"]],
        "strings_total": len(strings),
        "strings": exported_strings,
    }
    result["imports_returned"] = len(result["imports"])
    result["strings_returned"] = len(result["strings"])
    return result


def main() -> None:
    import ida_pro  # type: ignore[import-not-found]
    import idc  # type: ignore[import-not-found]

    output: Path | None = None
    try:
        options = json.loads(Path(idc.ARGV[1]).read_text(encoding="utf-8"))
        output = Path(options["output"])
        result = export(options)
        result["summary_sha256"] = options["sha256"]
        result["target_sha256"] = options["sha256"]
        result["run_id"] = options["run_id"]
        output.parent.mkdir(parents=True, exist_ok=True)
        temporary = _temp_output_path(output, str(options.get("run_id", "")))
        try:
            temporary.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(temporary, output)
        except Exception:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        print("ReverseLab IDA summary written: " + str(output))
        ida_pro.qexit(0)
    except Exception as exc:
        traceback.print_exc()
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.with_suffix(".error.json").write_text(
                json.dumps({"error": str(exc)}, ensure_ascii=False),
                encoding="utf-8",
            )
        ida_pro.qexit(1)


if __name__ == "__main__":
    main()
