"""Frida JS 模板库与 prelude/导出 shim（自包含，无设备交互）。

2026-10-24 由单文件 android_mumu.py 按主题拆出；门面见 __init__.py。
"""

from __future__ import annotations

import json
from typing import Any

from ...errors import ToolError
from ...registry import _tool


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


FRIDA_TEMPLATE_LIBRARY: dict[str, dict[str, Any]] = {
    "java_runtime_exec": {
        "title": "Hook Runtime.exec",
        "description": "记录 Java 层 Runtime.exec 调用参数。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'Runtime.exec', error: 'Java unavailable'});
} else { Java.perform(function () {
  var Runtime = Java.use('java.lang.Runtime');
  Runtime.exec.overloads.forEach(function (overload) {
    overload.implementation = function () {
      var args = [];
      for (var i = 0; i < arguments.length; i++) {
        try {
          args.push(String(arguments[i]));
        } catch (e) {
          args.push('<unprintable>');
        }
      }
      send({event: 'Runtime.exec', overload: overload.toString(), args: args});
      return overload.apply(this, arguments);
    };
  });
}); }""",
    },
    "java_system_loadlibrary": {
        "title": "Hook System.loadLibrary",
        "description": "记录 Java 层 System.loadLibrary / System.load。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'System.loadLibrary', error: 'Java unavailable'});
} else { Java.perform(function () {
  var System = Java.use('java.lang.System');
  var loadLibrary = System.loadLibrary.overload('java.lang.String');
  loadLibrary.implementation = function (name) {
    send({event: 'System.loadLibrary', name: String(name)});
    return loadLibrary.call(this, name);
  };
  var load = System.load.overload('java.lang.String');
  load.implementation = function (path) {
    send({event: 'System.load', path: String(path)});
    return load.call(this, path);
  };
}); }""",
    },
    "java_system_loadlibrary_verbose": {
        "title": "Hook Runtime.loadLibrary0/load0",
        "description": "更深一层记录 Runtime.loadLibrary0 / Runtime.load0 调用和调用者。", 
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'Runtime.loadLibrary0', error: 'Java unavailable'});
} else { Java.perform(function () {
  var Runtime = Java.use('java.lang.Runtime');
  var Throwable = Java.use('java.lang.Throwable');
  function stackTrace() {
    try {
      return Throwable.$new().getStackTrace().toString();
    } catch (e) {
      return '<stack unavailable>';
    }
  }
  if (Runtime.loadLibrary0) {
    Runtime.loadLibrary0.overloads.forEach(function (overload) {
      overload.implementation = function () {
        var args = [];
        for (var i = 0; i < arguments.length; i++) {
          try {
            args.push(String(arguments[i]));
          } catch (e) {
            args.push('<unprintable>');
          }
        }
        send({event: 'Runtime.loadLibrary0', overload: overload.toString(), args: args, stack: stackTrace()});
        return overload.apply(this, arguments);
      };
    });
  }
  if (Runtime.load0) {
    Runtime.load0.overloads.forEach(function (overload) {
      overload.implementation = function () {
        var args = [];
        for (var i = 0; i < arguments.length; i++) {
          try {
            args.push(String(arguments[i]));
          } catch (e) {
            args.push('<unprintable>');
          }
        }
        send({event: 'Runtime.load0', overload: overload.toString(), args: args, stack: stackTrace()});
        return overload.apply(this, arguments);
      };
    });
  }
}); }""",
    },
    "crypto_cipher": {
        "title": "Hook Cipher.doFinal",
        "description": "记录 javax.crypto.Cipher.doFinal 算法、输入和输出 buffer。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'Cipher.doFinal', error: 'Java unavailable'});
} else { Java.perform(function () {
  var Cipher = Java.use('javax.crypto.Cipher');
  function safeAlgorithm(obj) {
    try { return String(obj.getAlgorithm()); } catch (e) { return ''; }
  }
  function firstByteArray(args) {
    for (var i = 0; i < args.length; i++) {
      try {
        if (args[i] && args[i].length !== undefined) return args[i];
      } catch (e) {}
    }
    return null;
  }
  function byteArrayData(bytes, maxLen, offset, requestedLen) {
    try {
      if (!bytes) return null;
      var start = Math.max(0, offset || 0);
      var available = Math.max(0, bytes.length - start);
      var wanted = requestedLen === undefined || requestedLen === null ? available : Math.max(0, requestedLen);
      var n = Math.min(available, wanted, maxLen);
      var p = Memory.alloc(n);
      for (var i = 0; i < n; i++) p.add(i).writeS8(bytes[start + i]);
      return p.readByteArray(n);
    } catch (e) {
      send({event: 'byteArrayData.error', error: String(e)});
      return null;
    }
  }
  function inputWindow(args) {
    var bytes = firstByteArray(args);
    var offset = 0;
    var length = bytes ? bytes.length : 0;
    try {
      if (bytes && args.length >= 3 && args[0] === bytes && typeof args[1] === 'number' && typeof args[2] === 'number') {
        offset = args[1];
        length = args[2];
      }
    } catch (e) {}
    return {bytes: bytes, offset: offset, length: length};
  }
  Cipher.doFinal.overloads.forEach(function (overload) {
    overload.implementation = function () {
      var input = inputWindow(arguments);
      var inputDump = byteArrayData(input.bytes, 4096, input.offset, input.length);
      if (input.bytes && inputDump) {
        send({
          event: 'Cipher.doFinal.input',
          cipher_algorithm: safeAlgorithm(this),
          overload: overload.toString(),
          buffer_role: 'crypto_input',
          size: input.length,
          offset: input.offset,
          dumped: Math.min(input.length, 4096)
        }, inputDump);
      }
      var out = overload.apply(this, arguments);
      send({
        event: 'Cipher.doFinal',
        cipher_algorithm: safeAlgorithm(this),
        overload: overload.toString(),
        input_arg_count: arguments.length,
        output_length: out && out.length !== undefined ? out.length : out
      });
      if (out && out.length !== undefined) {
        var outDump = byteArrayData(out, 4096, 0, out.length);
        send({
          event: 'Cipher.doFinal.output',
          cipher_algorithm: safeAlgorithm(this),
          overload: overload.toString(),
          buffer_role: 'crypto_output',
          size: out.length,
          dumped: Math.min(out.length, 4096)
        }, outDump);
      }
      return out;
    };
  });
}); }""",
    },
    "crypto_key_iv": {
        "title": "Hook SecretKeySpec / IvParameterSpec",
        "description": "记录 Java crypto key、algorithm、IV 构造证据，适合还原 AES/DES/RC4 参数。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'crypto_key_iv', error: 'Java unavailable'});
} else { Java.perform(function () {
  function hexPreview(bytes, maxLen) {
    try {
      if (!bytes) return '';
      var out = [];
      var n = Math.min(bytes.length, maxLen);
      for (var i = 0; i < n; i++) {
        var b = bytes[i];
        if (b < 0) b += 256;
        out.push(('0' + b.toString(16)).slice(-2));
      }
      return out.join('');
    } catch (e) {
      return '<hex unavailable>';
    }
  }
  function byteArrayData(bytes, maxLen, offset, requestedLen) {
    try {
      if (!bytes) return null;
      var start = Math.max(0, offset || 0);
      var available = Math.max(0, bytes.length - start);
      var wanted = requestedLen === undefined || requestedLen === null ? available : Math.max(0, requestedLen);
      var n = Math.min(available, wanted, maxLen);
      var p = Memory.alloc(n);
      for (var i = 0; i < n; i++) p.add(i).writeS8(bytes[start + i]);
      return p.readByteArray(n);
    } catch (e) {
      send({event: 'byteArrayData.error', error: String(e)});
      return null;
    }
  }
  var SecretKeySpec = Java.use('javax.crypto.spec.SecretKeySpec');
  SecretKeySpec.$init.overloads.forEach(function (overload) {
    overload.implementation = function () {
      var alg = arguments.length > 1 ? String(arguments[arguments.length - 1]) : '';
      var key = arguments.length > 0 ? arguments[0] : null;
      var offset = arguments.length >= 4 && typeof arguments[1] === 'number' && typeof arguments[2] === 'number' ? arguments[1] : 0;
      var keyLen = arguments.length >= 4 && typeof arguments[1] === 'number' && typeof arguments[2] === 'number' ? arguments[2] : (key ? key.length : 0);
      var keyDump = byteArrayData(key, 4096, offset, keyLen);
      send({event: 'SecretKeySpec.init', overload: overload.toString(), algorithm: alg, key_len: keyLen, key_offset: offset, key_hex_preview: hexPreview(key, 64)});
      if (key && keyDump) {
        send({event: 'SecretKeySpec.key', algorithm: alg, buffer_role: 'crypto_key', size: keyLen, offset: offset, dumped: Math.min(keyLen, 4096)}, keyDump);
      }
      return overload.apply(this, arguments);
    };
  });
  var IvParameterSpec = Java.use('javax.crypto.spec.IvParameterSpec');
  IvParameterSpec.$init.overloads.forEach(function (overload) {
    overload.implementation = function () {
      var iv = arguments.length > 0 ? arguments[0] : null;
      var offset = arguments.length >= 3 && typeof arguments[1] === 'number' && typeof arguments[2] === 'number' ? arguments[1] : 0;
      var ivLen = arguments.length >= 3 && typeof arguments[1] === 'number' && typeof arguments[2] === 'number' ? arguments[2] : (iv ? iv.length : 0);
      var ivDump = byteArrayData(iv, 4096, offset, ivLen);
      send({event: 'IvParameterSpec.init', overload: overload.toString(), iv_len: ivLen, iv_offset: offset, iv_hex_preview: hexPreview(iv, 64)});
      if (iv && ivDump) {
        send({event: 'IvParameterSpec.iv', buffer_role: 'crypto_iv', size: ivLen, offset: offset, dumped: Math.min(ivLen, 4096)}, ivDump);
      }
      return overload.apply(this, arguments);
    };
  });
}); }""",
    },
    "crypto_digest_mac": {
        "title": "Hook MessageDigest / Mac",
        "description": "记录 hash/HMAC update/digest/doFinal 长度和算法。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'crypto_digest_mac', error: 'Java unavailable'});
} else { Java.perform(function () {
  function safeAlg(obj) {
    try { return String(obj.getAlgorithm()); } catch (e) { return ''; }
  }
  function byteArrayData(bytes, maxLen, offset, requestedLen) {
    try {
      if (!bytes) return null;
      var start = Math.max(0, offset || 0);
      var available = Math.max(0, bytes.length - start);
      var wanted = requestedLen === undefined || requestedLen === null ? available : Math.max(0, requestedLen);
      var n = Math.min(available, wanted, maxLen);
      var p = Memory.alloc(n);
      for (var i = 0; i < n; i++) p.add(i).writeS8(bytes[start + i]);
      return p.readByteArray(n);
    } catch (e) {
      send({event: 'byteArrayData.error', error: String(e)});
      return null;
    }
  }
  function byteArgWindow(args) {
    var bytes = null;
    for (var i = 0; i < args.length; i++) {
      try {
        if (args[i] && args[i].length !== undefined) {
          bytes = args[i];
          break;
        }
      } catch (e) {}
    }
    var offset = 0;
    var length = bytes ? bytes.length : 0;
    try {
      if (bytes && args.length >= 3 && args[0] === bytes && typeof args[1] === 'number' && typeof args[2] === 'number') {
        offset = args[1];
        length = args[2];
      }
    } catch (e) {}
    return {bytes: bytes, offset: offset, length: length};
  }
  var MessageDigest = Java.use('java.security.MessageDigest');
  MessageDigest.update.overloads.forEach(function (overload) {
    overload.implementation = function () {
      send({event: 'MessageDigest.update', algorithm: safeAlg(this), overload: overload.toString(), arg_count: arguments.length});
      var input = byteArgWindow(arguments);
      var inputDump = byteArrayData(input.bytes, 4096, input.offset, input.length);
      if (input.bytes && inputDump) {
        send({event: 'MessageDigest.update.input', algorithm: safeAlg(this), buffer_role: 'digest_input', size: input.length, offset: input.offset, dumped: Math.min(input.length, 4096)}, inputDump);
      }
      return overload.apply(this, arguments);
    };
  });
  MessageDigest.digest.overloads.forEach(function (overload) {
    overload.implementation = function () {
      var out = overload.apply(this, arguments);
      send({event: 'MessageDigest.digest', algorithm: safeAlg(this), overload: overload.toString(), output_len: out ? out.length : 0});
      if (out) {
        send({event: 'MessageDigest.digest.output', algorithm: safeAlg(this), buffer_role: 'digest_output', size: out.length, dumped: Math.min(out.length, 4096)}, byteArrayData(out, 4096, 0, out.length));
      }
      return out;
    };
  });
  var Mac = Java.use('javax.crypto.Mac');
  Mac.init.overloads.forEach(function (overload) {
    overload.implementation = function () {
      send({event: 'Mac.init', algorithm: safeAlg(this), overload: overload.toString(), arg_count: arguments.length});
      return overload.apply(this, arguments);
    };
  });
  Mac.doFinal.overloads.forEach(function (overload) {
    overload.implementation = function () {
      var input = byteArgWindow(arguments);
      var inputDump = byteArrayData(input.bytes, 4096, input.offset, input.length);
      if (input.bytes && inputDump) {
        send({event: 'Mac.doFinal.input', algorithm: safeAlg(this), overload: overload.toString(), buffer_role: 'mac_input', size: input.length, offset: input.offset, dumped: Math.min(input.length, 4096)}, inputDump);
      }
      var out = overload.apply(this, arguments);
      send({event: 'Mac.doFinal', algorithm: safeAlg(this), overload: overload.toString(), output_len: out ? out.length : 0});
      if (out) {
        send({event: 'Mac.doFinal.output', algorithm: safeAlg(this), overload: overload.toString(), buffer_role: 'mac_output', size: out.length, dumped: Math.min(out.length, 4096)}, byteArrayData(out, 4096, 0, out.length));
      }
      return out;
    };
  });
}); }""",
    },
    "java_classloader_dex": {
        "title": "Hook DexClassLoader / PathClassLoader",
        "description": "记录动态 dex/apk/jar 加载路径，适合 Android 壳和插件化定位。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'ClassLoader.dex', error: 'Java unavailable'});
} else { Java.perform(function () {
  function hookInit(className) {
    try {
      var Cls = Java.use(className);
      Cls.$init.overloads.forEach(function (overload) {
        overload.implementation = function () {
          var args = [];
          for (var i = 0; i < arguments.length; i++) {
            try { args.push(String(arguments[i])); } catch (e) { args.push('<unprintable>'); }
          }
          send({event: className + '.$init', overload: overload.toString(), args: args});
          return overload.apply(this, arguments);
        };
      });
    } catch (e) {
      send({event: className + '.$init', error: String(e)});
    }
  }
  hookInit('dalvik.system.DexClassLoader');
  hookInit('dalvik.system.PathClassLoader');
  hookInit('dalvik.system.InMemoryDexClassLoader');
}); }""",
    },
    "webview_navigation": {
        "title": "Hook WebView 导航与 JS 执行",
        "description": "记录 WebView.loadUrl / postUrl / loadData / evaluateJavascript。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'WebView.loadUrl', error: 'Java unavailable'});
} else { Java.perform(function () {
  var WebView = Java.use('android.webkit.WebView');
  function safeString(value) {
    try {
      return String(value);
    } catch (e) {
      return '<unprintable>';
    }
  }
  WebView.loadUrl.overloads.forEach(function (overload) {
    overload.implementation = function () {
      var args = [];
      for (var i = 0; i < arguments.length; i++) {
        args.push(safeString(arguments[i]));
      }
      send({event: 'WebView.loadUrl', overload: overload.toString(), args: args});
      return overload.apply(this, arguments);
    };
  });
  if (WebView.postUrl) {
    var postUrl = WebView.postUrl.overload('java.lang.String', '[B');
    postUrl.implementation = function (url, data) {
      send({event: 'WebView.postUrl', url: safeString(url), post_length: data ? data.length : 0});
      return postUrl.call(this, url, data);
    };
  }
  if (WebView.loadData) {
    var loadData = WebView.loadData.overload('java.lang.String', 'java.lang.String', 'java.lang.String');
    loadData.implementation = function (data, mimeType, encoding) {
      send({event: 'WebView.loadData', mime_type: safeString(mimeType), encoding: safeString(encoding), data_preview: safeString(data).slice(0, 200)});
      return loadData.call(this, data, mimeType, encoding);
    };
  }
  if (WebView.loadDataWithBaseURL) {
    var loadDataWithBaseURL = WebView.loadDataWithBaseURL.overload('java.lang.String', 'java.lang.String', 'java.lang.String', 'java.lang.String', 'java.lang.String');
    loadDataWithBaseURL.implementation = function (baseUrl, data, mimeType, encoding, historyUrl) {
      send({event: 'WebView.loadDataWithBaseURL', base_url: safeString(baseUrl), mime_type: safeString(mimeType), encoding: safeString(encoding), history_url: safeString(historyUrl), data_preview: safeString(data).slice(0, 200)});
      return loadDataWithBaseURL.call(this, baseUrl, data, mimeType, encoding, historyUrl);
    };
  }
  if (WebView.evaluateJavascript) {
    var evaluateJavascript = WebView.evaluateJavascript.overload('java.lang.String', 'android.webkit.ValueCallback');
    evaluateJavascript.implementation = function (script, callback) {
      send({event: 'WebView.evaluateJavascript', script_preview: safeString(script).slice(0, 200)});
      return evaluateJavascript.call(this, script, callback);
    };
  }
}); }""",
    },
    "webview_js_bridge": {
        "title": "Hook addJavascriptInterface",
        "description": "记录 WebView 暴露给 JS 的 bridge 对象和名称。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'WebView.addJavascriptInterface', error: 'Java unavailable'});
} else { Java.perform(function () {
  var WebView = Java.use('android.webkit.WebView');
  var addJavascriptInterface = WebView.addJavascriptInterface.overload('java.lang.Object', 'java.lang.String');
  addJavascriptInterface.implementation = function (obj, name) {
    var className = '<unknown>';
    try {
      className = obj.getClass().getName().toString();
    } catch (e) {}
    send({event: 'WebView.addJavascriptInterface', name: String(name), class_name: className});
    return addJavascriptInterface.call(this, obj, name);
  };
}); }""",
    },
    "okhttp_newcall": {
        "title": "Hook OkHttpClient.newCall",
        "description": "记录 OkHttp 请求方法、URL 和头部。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'OkHttpClient.newCall', error: 'Java unavailable'});
} else { Java.perform(function () {
  var OkHttpClient = Java.use('okhttp3.OkHttpClient');
  var newCall = OkHttpClient.newCall.overload('okhttp3.Request');
  newCall.implementation = function (request) {
    var headers = {};
    try {
      var names = request.headers().names().toArray();
      for (var i = 0; i < names.length; i++) {
        var key = String(names[i]);
        headers[key] = String(request.header(key));
      }
    } catch (e) {}
    send({
      event: 'OkHttpClient.newCall',
      method: String(request.method()),
      url: String(request.url().toString()),
      headers: headers
    });
    return newCall.call(this, request);
  };
}); }""",
    },
    "okhttp_response": {
        "title": "Hook OkHttp 响应",
        "description": "记录 OkHttp RealCall.execute / enqueue 的响应码与 URL。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'OkHttp.execute', error: 'Java unavailable'});
} else { Java.perform(function () {
  var RealCall = Java.use('okhttp3.internal.connection.RealCall');
  if (RealCall.execute) {
    var execute = RealCall.execute.overload();
    execute.implementation = function () {
      var response = execute.call(this);
      try {
        send({
          event: 'OkHttp.execute',
          code: response.code(),
          message: String(response.message()),
          url: String(response.request().url().toString())
        });
      } catch (e) {
        send({event: 'OkHttp.execute', error: String(e)});
      }
      return response;
    };
  }
  if (RealCall.enqueue) {
    var enqueue = RealCall.enqueue.overload('okhttp3.Callback');
    enqueue.implementation = function (callback) {
      try {
        send({event: 'OkHttp.enqueue', url: String(this.request().url().toString())});
      } catch (e) {
        send({event: 'OkHttp.enqueue', error: String(e)});
      }
      return enqueue.call(this, callback);
    };
  }
}); }""",
    },
    "sharedpreferences_editor": {
        "title": "Hook SharedPreferences 写入",
        "description": "记录 SharedPreferences.Editor 的 put/apply/commit 行为。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'SharedPreferences.Editor', error: 'Java unavailable'});
} else { Java.perform(function () {
  var EditorImpl = Java.use('android.app.SharedPreferencesImpl$EditorImpl');
  function wrap(name) {
    if (!EditorImpl[name]) {
      return;
    }
    EditorImpl[name].overloads.forEach(function (overload) {
      overload.implementation = function () {
        var args = [];
        for (var i = 0; i < arguments.length; i++) {
          try {
            args.push(String(arguments[i]));
          } catch (e) {
            args.push('<unprintable>');
          }
        }
        send({event: 'SharedPreferences.' + name, overload: overload.toString(), args: args});
        return overload.apply(this, arguments);
      };
    });
  }
  ['putString', 'putBoolean', 'putInt', 'putLong', 'putFloat', 'putStringSet', 'remove', 'clear', 'apply', 'commit'].forEach(wrap);
}); }""",
    },
    "sharedpreferences_reads": {
        "title": "Hook SharedPreferences 读取",
        "description": "记录 SharedPreferencesImpl.getString/getBoolean/getInt/getLong 调用。",
        "placeholders": [],
        "script": """if (typeof Java === 'undefined' || !Java.available) {
  send({event: 'SharedPreferences.read', error: 'Java unavailable'});
} else { Java.perform(function () {
  var Prefs = Java.use('android.app.SharedPreferencesImpl');
  ['getString', 'getBoolean', 'getInt', 'getLong', 'contains'].forEach(function (name) {
    if (!Prefs[name]) {
      return;
    }
    Prefs[name].overloads.forEach(function (overload) {
      overload.implementation = function () {
        var result = overload.apply(this, arguments);
        var args = [];
        for (var i = 0; i < arguments.length; i++) {
          try {
            args.push(String(arguments[i]));
          } catch (e) {
            args.push('<unprintable>');
          }
        }
        send({event: 'SharedPreferences.' + name, overload: overload.toString(), args: args, result: String(result)});
        return result;
      };
    });
  });
}); }""",
    },
    "native_module_load_hook": {
        "title": "Observe native module loads",
        "description": "先检查已加载模块，再观察 android_dlopen_ext/dlopen；只记录模块身份与运行时基址。",
        "placeholders": ["library_name"],
        "script": """var targetLibrary = "{library_name}";
var seenModuleBases = {};

function basename(value) {
  var text = String(value || '');
  var parts = text.split('/');
  return parts.length ? parts[parts.length - 1] : text;
}
function matchesTarget(module) {
  if (!targetLibrary) return false;
  var wanted = basename(targetLibrary);
  return module.name === targetLibrary || module.name === wanted ||
    String(module.path || '').indexOf(targetLibrary) >= 0;
}
function emitModule(source, requestedPath, module) {
  if (!module) return;
  var base = String(module.base);
  if (seenModuleBases[base]) return;
  seenModuleBases[base] = true;
  send({
    event: 'native_module.loaded', source: source,
    requested_path: requestedPath || '', module_name: module.name,
    module_path: String(module.path || ''), module_base: base,
    module_size: module.size
  });
}
function findLoaded(requestedPath) {
  var wanted = basename(requestedPath || targetLibrary);
  var modules = Process.enumerateModules();
  for (var i = 0; i < modules.length; i++) {
    var module = modules[i];
    if (module.name === wanted || String(module.path || '').indexOf(requestedPath || targetLibrary) >= 0) return module;
  }
  return null;
}
Process.enumerateModules().forEach(function (module) {
  if (matchesTarget(module)) emitModule('already_loaded', targetLibrary, module);
});
['android_dlopen_ext', 'dlopen'].forEach(function (loaderName) {
  var address = __rlFindExport(null, loaderName);
  if (!address) {
    send({event: 'native_module.loader_unavailable', loader: loaderName});
    return;
  }
  Interceptor.attach(address, {
    onEnter: function (args) {
      this.requestedPath = '';
      try { this.requestedPath = __rlReadUtf8(args[0]); } catch (e) {}
    },
    onLeave: function (retval) {
      if (!this.requestedPath || (!targetLibrary && !this.requestedPath)) return;
      if (targetLibrary && this.requestedPath.indexOf(targetLibrary) < 0 && basename(this.requestedPath) !== basename(targetLibrary)) return;
      if (retval.isNull()) {
        send({event: 'native_module.load_failed', source: loaderName, requested_path: this.requestedPath});
        return;
      }
      var module = findLoaded(this.requestedPath);
      if (module) emitModule(loaderName, this.requestedPath, module);
      else send({event: 'native_module.unresolved', source: loaderName, requested_path: this.requestedPath, loader_handle: String(retval)});
    }
  });
  send({event: 'native_module.loader_hooked', loader: loaderName, address: String(address)});
});""",
    },
    "native_dlopen": {
        "title": "Hook android_dlopen_ext",
        "description": "记录 so 加载行为。",
        "placeholders": [],
        "script": """var addr = __rlFindExport(null, 'android_dlopen_ext') || __rlFindExport(null, 'dlopen');
if (addr) {
  Interceptor.attach(addr, {
    onEnter: function (args) {
      try { this.path = __rlReadUtf8(args[0]); } catch (e) { this.path = ''; }
    },
    onLeave: function (retval) {
      send({event: 'dlopen', path: this.path, retval: retval.toString()});
    }
  });
} else {
  send({event: 'dlopen', error: 'export not found'});
}""",
    },
    "native_memory_map": {
        "title": "Hook mmap/mprotect",
        "description": "记录 native 内存映射和权限变化，适合定位 unpack 后可执行内存。",
        "placeholders": [],
        "script": """function hookExport(name) {
  var addr = __rlFindExport(null, name);
  if (!addr) {
    send({event: name, error: 'export not found'});
    return;
  }
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this.args0 = args[0]; this.args1 = args[1]; this.args2 = args[2];
      send({event: name + '.enter', a0: String(args[0]), a1: String(args[1]), a2: String(args[2]), a3: String(args[3])});
    },
    onLeave: function (retval) {
      send({event: name + '.leave', retval: String(retval), a0: String(this.args0), a1: String(this.args1), a2: String(this.args2)});
    }
  });
}
['mmap', 'mmap64', 'mprotect', 'munmap'].forEach(hookExport);""",
    },
    "native_register_natives": {
        "title": "Hook RegisterNatives",
        "description": "记录 JNI native 方法注册，适合壳 stub 交接和 native 算法入口定位。",
        "placeholders": [],
        "script": """function findRegisterNatives() {
  var candidates = [];
  Process.enumerateModules().forEach(function (m) {
    if (m.name.indexOf('libart') < 0) return;
    try {
      m.enumerateSymbols().forEach(function (s) {
        if (s.name.indexOf('RegisterNatives') >= 0 && s.name.indexOf('CheckJNI') < 0) {
          candidates.push(s.address);
        }
      });
    } catch (e) {}
  });
  return candidates.length ? candidates[0] : null;
}
function safeCString(address) {
  try {
    if (address.isNull()) return {value: '', truncated: false};
    var value = typeof address.readUtf8String === 'function' ? (address.readUtf8String(256) || '') : (Memory.readUtf8String(address, 256) || '');
    return {value: value, truncated: value.length >= 256};
  } catch (e) { return {value: '', truncated: false, error: String(e)}; }
}
function declaringClass(clazz) {
  try {
    if (typeof Java !== 'undefined' && Java.available) {
      var env = Java.vm.tryGetEnv();
      if (env) return String(env.getClassName(clazz));
    }
  } catch (e) {}
  return '<unresolved>';
}
function moduleEvidence(address) {
  try {
    var module = Process.findModuleByAddress(address);
    if (!module) return {module_resolved: false};
    return {
      module_resolved: true, module_name: module.name,
      module_path: String(module.path || ''), module_base: String(module.base),
      module_size: module.size, module_arch: Process.arch,
      function_rva: String(address.sub(module.base)),
      function_in_module_range: address.compare(module.base) >= 0 && address.compare(module.base.add(module.size)) < 0
    };
  } catch (e) { return {module_resolved: false, module_error: String(e)}; }
}
var rn = findRegisterNatives();
if (rn) {
  Interceptor.attach(rn, {
    onEnter: function (args) {
      this.methods = args[2];
      this.count = Math.max(0, args[3].toInt32());
      send({event: 'RegisterNatives.enter', env: String(args[0]), clazz: String(args[1]), methods: String(this.methods), count: this.count});
      var cappedCount = Math.min(this.count, 64);
      if (this.count > cappedCount) send({event: 'RegisterNatives.truncated', declared_count: this.count, decoded_count: cappedCount});
      for (var i = 0; i < cappedCount; i++) {
        try {
          var item = this.methods.add(i * Process.pointerSize * 3);
          var nameInfo = safeCString(item.readPointer());
          var signatureInfo = safeCString(item.add(Process.pointerSize).readPointer());
          var nativeAddress = item.add(Process.pointerSize * 2).readPointer();
          var evidence = moduleEvidence(nativeAddress);
          send({event: 'RegisterNatives.method', method_index: i, declared_count: this.count,
            declaring_class: declaringClass(args[1]),
            method_name: nameInfo.value || '<unresolved>', jni_signature: signatureInfo.value || '<unresolved>',
            strings_truncated: Boolean(nameInfo.truncated || signatureInfo.truncated),
            native_address: String(nativeAddress), evidence: evidence});
        } catch (e) {
          send({event: 'RegisterNatives.method_error', method_index: i, declared_count: this.count, error: String(e)});
        }
      }
    },
    onLeave: function (retval) {
      send({event: 'RegisterNatives.leave', retval: String(retval)});
    }
  });
  send({event: 'RegisterNatives.hooked', address: String(rn)});
} else {
  send({event: 'RegisterNatives', error: 'symbol not found'});
}""",
    },
    "native_export_log": {
        "title": "Hook 指定 native export",
        "description": "Hook 指定 so 导出函数，适合先验证是否被调用。",
        "placeholders": ["library_name", "export_name"],
        "script": """var libraryName = "{library_name}";
var exportName = "{export_name}";
var addr = __rlFindExport(libraryName, exportName);
if (addr) {
  Interceptor.attach(addr, {
    onEnter: function (args) {
      send({event: 'native_export_enter', library: libraryName, export: exportName, address: addr.toString()});
    },
    onLeave: function (retval) {
      send({event: 'native_export_leave', library: libraryName, export: exportName, retval: retval.toString()});
    }
  });
} else {
  send({event: 'native_export', error: 'export not found', library: libraryName, export: exportName});
}""",
    },
}


@_tool()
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


@_tool()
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
