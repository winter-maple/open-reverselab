"""Frida script template renderer for Windows PE crypto/unpack plans."""

from __future__ import annotations

import json


def render_windows_crypto_unpack_frida(apis: list[str], script_name: str) -> str:
    """Render the Windows crypto/unpack Frida hook script for `apis`."""
    api_json = json.dumps(apis)
    return f"""// ReverseLab Windows crypto/unpack Frida probe
// Attach with: frida -f <sample.exe> -l {script_name} --no-pause
const apis = {api_json};
function readUtf16(ptr) {{
  try {{
    if (!ptr || ptr.isNull()) return "";
    return typeof ptr.readUtf16String === "function" ? (ptr.readUtf16String() || "") : (Memory.readUtf16String(ptr) || "");
  }} catch (e) {{ return "<utf16?>"; }}
}}
function readUtf8(ptr) {{
  try {{
    if (!ptr || ptr.isNull()) return "";
    return typeof ptr.readUtf8String === "function" ? (ptr.readUtf8String() || "") : (Memory.readUtf8String(ptr) || "");
  }} catch (e) {{ return "<utf8?>"; }}
}}
function findExportCompat(moduleName, exportName) {{
  if (typeof Process.findModuleByName === "function" && typeof Module.findGlobalExportByName === "function") {{
    const mod = Process.findModuleByName(moduleName);
    if (!mod) return null;
    if (typeof mod.findExportByName === "function") return mod.findExportByName(exportName);
    const hit = mod.enumerateExports().find((e) => e.name === exportName);
    return hit ? hit.address : null;
  }}
  return Module.findExportByName(moduleName, exportName);
}}
function hookAny(api) {{
  const modules = ["kernel32.dll", "kernelbase.dll", "advapi32.dll", "bcrypt.dll", "ncrypt.dll", "ntdll.dll"];
  let addr = null;
  let moduleName = "";
  for (const m of modules) {{
    addr = findExportCompat(m, api);
    if (addr) {{ moduleName = m; break; }}
  }}
  if (!addr) return;
  Interceptor.attach(addr, {{
    onEnter(args) {{
      this.api = api;
      this.args = [];
      for (let i = 0; i < 10; i++) this.args.push(args[i]);
      const event = {{event: "api_enter", api, module: moduleName, a0: String(args[0]), a1: String(args[1]), a2: String(args[2]), a3: String(args[3])}};
      if (api.indexOf("LoadLibraryW") >= 0) event.path = readUtf16(args[0]);
      if (api.indexOf("LoadLibraryA") >= 0) event.path = readUtf8(args[0]);
      if (api.indexOf("GetProcAddress") >= 0) {{
        event.proc = (!args[1] || args[1].isNull()) ? "" : (args[1].compare(ptr(0x10000)) < 0 ? ("#" + args[1].toInt32()) : readUtf8(args[1]));
      }}
      if (api === "BCryptOpenAlgorithmProvider") event.algorithm = readUtf16(args[1]);
      send(event);
      try {{
        if ((api === "CryptDecrypt" || api === "CryptEncrypt") && args[4] && !args[4].isNull()) {{
          const lenPtr = args[5];
          const inLen = lenPtr.isNull() ? 0 : lenPtr.readU32();
          const dumpLen = Math.min(inLen, 4096);
          if (dumpLen > 0) send({{event: "api_buffer", api, buffer_role: "crypto_input", buffer: String(args[4]), size: inLen, dumped: dumpLen}}, args[4].readByteArray(dumpLen));
        }}
        if ((api === "BCryptDecrypt" || api === "BCryptEncrypt") && args[1] && !args[1].isNull()) {{
          const inLen = args[2].toInt32 ? args[2].toInt32() : 0;
          const dumpLen = Math.min(inLen, 4096);
          if (dumpLen > 0) send({{event: "api_buffer", api, buffer_role: "crypto_input", buffer: String(args[1]), size: inLen, dumped: dumpLen}}, args[1].readByteArray(dumpLen));
        }}
        if ((api === "BCryptDecrypt" || api === "BCryptEncrypt") && args[4] && !args[4].isNull()) {{
          const ivLen = args[5].toInt32 ? args[5].toInt32() : 0;
          const dumpLen = Math.min(ivLen, 4096);
          if (dumpLen > 0) send({{event: "api_buffer", api, buffer_role: "crypto_iv", buffer: String(args[4]), size: ivLen, dumped: dumpLen}}, args[4].readByteArray(dumpLen));
        }}
        if ((api === "NCryptDecrypt" || api === "NCryptEncrypt") && args[1] && !args[1].isNull()) {{
          const inLen = args[2].toInt32 ? args[2].toInt32() : 0;
          const dumpLen = Math.min(inLen, 4096);
          if (dumpLen > 0) send({{event: "api_buffer", api, buffer_role: "crypto_input", buffer: String(args[1]), size: inLen, dumped: dumpLen}}, args[1].readByteArray(dumpLen));
        }}
        if (api === "CryptImportKey" && args[1] && !args[1].isNull()) {{
          const keyLen = args[2].toInt32 ? args[2].toInt32() : 0;
          const dumpLen = Math.min(keyLen, 4096);
          if (dumpLen > 0) send({{event: "api_buffer", api, buffer_role: "crypto_key_blob", buffer: String(args[1]), size: keyLen, dumped: dumpLen}}, args[1].readByteArray(dumpLen));
        }}
        if (api === "BCryptImportKey" && args[5] && !args[5].isNull()) {{
          const blobLen = args[6].toInt32 ? args[6].toInt32() : 0;
          const dumpLen = Math.min(blobLen, 4096);
          if (dumpLen > 0) send({{event: "api_buffer", api, buffer_role: "crypto_key_blob", buffer: String(args[5]), size: blobLen, dumped: dumpLen}}, args[5].readByteArray(dumpLen));
        }}
        if (api === "BCryptGenerateSymmetricKey" && args[4] && !args[4].isNull()) {{
          const keyLen = args[5].toInt32 ? args[5].toInt32() : 0;
          const dumpLen = Math.min(keyLen, 4096);
          if (dumpLen > 0) send({{event: "api_buffer", api, buffer_role: "crypto_key", buffer: String(args[4]), size: keyLen, dumped: dumpLen}}, args[4].readByteArray(dumpLen));
        }}
      }} catch (e) {{
        send({{event: "api_buffer_error", api, error: String(e)}});
      }}
    }},
    onLeave(retval) {{
      const leaveEvent = {{event: "api_leave", api: this.api, retval: String(retval)}};
      if ((api === "CryptDecrypt" || api === "CryptEncrypt") && this.args[4] && !this.args[4].isNull()) {{
        try {{
          const lenPtr = this.args[5];
          const outLen = lenPtr.isNull() ? 0 : lenPtr.readU32();
          const dumpLen = Math.min(outLen, 4096);
          if (dumpLen > 0) {{
            const bytes = this.args[4].readByteArray(dumpLen);
            send(Object.assign(leaveEvent, {{buffer_role: "crypto_output", buffer: String(this.args[4]), size: outLen, dumped: dumpLen}}), bytes);
            return;
          }}
        }} catch (e) {{ leaveEvent.dump_error = String(e); }}
      }}
      if ((api === "BCryptDecrypt" || api === "BCryptEncrypt") && this.args[6] && !this.args[6].isNull()) {{
        try {{
          const outLen = this.args[8] && !this.args[8].isNull() ? this.args[8].readU32() : (this.args[7].toInt32 ? this.args[7].toInt32() : 0);
          const dumpLen = Math.min(outLen, 4096);
          if (dumpLen > 0) {{
            const bytes = this.args[6].readByteArray(dumpLen);
            send(Object.assign(leaveEvent, {{buffer_role: "crypto_output", buffer: String(this.args[6]), size: outLen, dumped: dumpLen}}), bytes);
            return;
          }}
        }} catch (e) {{ leaveEvent.dump_error = String(e); }}
      }}
      if ((api === "NCryptDecrypt" || api === "NCryptEncrypt") && this.args[4] && !this.args[4].isNull()) {{
        try {{
          const outLen = this.args[6] && !this.args[6].isNull() ? this.args[6].readU32() : (this.args[5].toInt32 ? this.args[5].toInt32() : 0);
          const dumpLen = Math.min(outLen, 4096);
          if (dumpLen > 0) {{
            const bytes = this.args[4].readByteArray(dumpLen);
            send(Object.assign(leaveEvent, {{buffer_role: "crypto_output", buffer: String(this.args[4]), size: outLen, dumped: dumpLen}}), bytes);
            return;
          }}
        }} catch (e) {{ leaveEvent.dump_error = String(e); }}
      }}
      if ((api === "VirtualProtect" || api === "VirtualProtectEx")) {{
        try {{
          if (api === "VirtualProtectEx") {{
            const hProc = this.args[0];
            const isSelf = hProc && (hProc.equals(ptr(-1)) || hProc.toInt32() === -1);
            if (!isSelf) {{
              send(Object.assign(leaveEvent, {{remote_process: String(hProc), note: "remote process; skipped local readByteArray"}}));
              return;
            }}
          }}
          const base = api === "VirtualProtectEx" ? this.args[1] : this.args[0];
          const sizeArg = api === "VirtualProtectEx" ? this.args[2] : this.args[1];
          const regionSize = sizeArg.toInt32 ? sizeArg.toInt32() : 0;
          const dumpLen = Math.min(regionSize, 8192);
          if (base && !base.isNull() && dumpLen > 0) {{
            const bytes = base.readByteArray(dumpLen);
            send(Object.assign(leaveEvent, {{buffer_role: "rx_region_preview", base: String(base), size: regionSize, dumped: dumpLen}}), bytes);
            return;
          }}
        }} catch (e) {{ leaveEvent.dump_error = String(e); }}
      }}
      send(leaveEvent);
    }}
  }});
  send({{event: "hooked", api, module: moduleName, address: String(addr)}});
}}
for (const api of apis) hookAny(api);
"""
