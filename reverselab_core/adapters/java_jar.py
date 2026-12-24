"""Zero-dependency pure-Python Java bytecode (.class) and archive (.jar/.war/.ear) static analyzer.

Parses JVMS §4 `.class` constant pools, class/super/interface/field/method metadata,
`SourceFile` attributes, dangerous API/sink references, high-signal string constants,
and JAR/WAR/EAR/Spring-Boot Fat JAR manifests, embedded dependencies, JNI native libraries,
Java Agent declarations, signing artifacts, and obfuscation indicators without executing
any target bytecode.
"""

from __future__ import annotations

import hashlib
import re
import struct
import zipfile
from pathlib import Path
from typing import Any

from .._binary import JAVA_CLASS_MAGIC, is_java_class_magic, sha256_bytes, u16_be, u32_be

_MAX_FILE_BYTES = 128 * 1024 * 1024
_MAX_CLASS_BYTES = 16 * 1024 * 1024
_MAX_MANIFEST_BYTES = 512 * 1024
_MAX_ZIP_ENTRIES = 25_000
_MAX_CLASSES_PARSED = 400
_MAX_TOTAL_CLASS_BYTES = 32 * 1024 * 1024
_MAX_FIELDS_PER_CLASS = 2000
_MAX_METHODS_PER_CLASS = 2000
_MAX_ATTRS = 512
_MAX_UTF8_STORE_LEN = 4096
_MAX_INTERESTING_STRINGS = 150
_MAX_EMBEDDED_JARS = 300
_MAX_SAMPLE_CLASSES = 120
_MAX_SINK_HITS = 200

_JAVA_VERSION_MAP: dict[int, str] = {
    45: "1.1",
    46: "1.2",
    47: "1.3",
    48: "1.4",
    49: "5",
    50: "6",
    51: "7",
    52: "8",
    53: "9",
    54: "10",
    55: "11",
    56: "12",
    57: "13",
    58: "14",
    59: "15",
    60: "16",
    61: "17",
    62: "18",
    63: "19",
    64: "20",
    65: "21",
    66: "22",
    67: "23",
    68: "24",
    69: "25",
}

_CLASS_ACCESS_FLAGS: tuple[tuple[int, str], ...] = (
    (0x0001, "public"),
    (0x0010, "final"),
    (0x0020, "super"),
    (0x0200, "interface"),
    (0x0400, "abstract"),
    (0x1000, "synthetic"),
    (0x2000, "annotation"),
    (0x4000, "enum"),
    (0x8000, "module"),
)

_METHOD_ACCESS_FLAGS: tuple[tuple[int, str], ...] = (
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0020, "synchronized"),
    (0x0100, "native"),
    (0x0400, "abstract"),
)

# (category, owner_prefix_or_exact, method_name_or_empty_for_any_class_ref, label)
_SINK_RULES: tuple[tuple[str, str, str, str], ...] = (
    ("command_execution", "java/lang/Runtime", "exec", "Runtime.exec"),
    ("command_execution", "java/lang/ProcessBuilder", "start", "ProcessBuilder.start"),
    ("command_execution", "java/lang/ProcessBuilder", "<init>", "ProcessBuilder.<init>"),
    ("deserialization", "java/io/ObjectInputStream", "readObject", "ObjectInputStream.readObject"),
    ("deserialization", "java/io/ObjectInputStream", "readUnshared", "ObjectInputStream.readUnshared"),
    ("deserialization", "java/beans/XMLDecoder", "readObject", "XMLDecoder.readObject"),
    ("deserialization", "com/alibaba/fastjson/JSON", "parse", "Fastjson.parse"),
    ("deserialization", "com/alibaba/fastjson/JSON", "parseObject", "Fastjson.parseObject"),
    ("deserialization", "org/yaml/snakeyaml/Yaml", "load", "SnakeYAML.load"),
    ("deserialization", "com/thoughtworks/xstream/XStream", "fromXML", "XStream.fromXML"),
    ("jndi_lookup", "javax/naming/InitialContext", "lookup", "InitialContext.lookup"),
    ("jndi_lookup", "javax/naming/Context", "lookup", "Context.lookup"),
    ("jndi_lookup", "javax/naming/directory/InitialDirContext", "lookup", "InitialDirContext.lookup"),
    ("dynamic_code_loading", "java/lang/ClassLoader", "defineClass", "ClassLoader.defineClass"),
    ("dynamic_code_loading", "java/net/URLClassLoader", "<init>", "URLClassLoader.<init>"),
    ("dynamic_code_loading", "java/net/URLClassLoader", "newInstance", "URLClassLoader.newInstance"),
    ("dynamic_code_loading", "javax/script/ScriptEngine", "eval", "ScriptEngine.eval"),
    ("dynamic_code_loading", "javax/script/ScriptEngineManager", "getEngineByName", "ScriptEngineManager.getEngineByName"),
    ("dynamic_code_loading", "java/lang/reflect/Method", "invoke", "Method.invoke"),
    ("dynamic_code_loading", "java/lang/Class", "forName", "Class.forName"),
    ("dynamic_code_loading", "java/lang/instrument/Instrumentation", "addTransformer", "Instrumentation.addTransformer"),
    ("native_bridge", "java/lang/System", "load", "System.load"),
    ("native_bridge", "java/lang/System", "loadLibrary", "System.loadLibrary"),
    ("native_bridge", "java/lang/Runtime", "load", "Runtime.load"),
    ("native_bridge", "java/lang/Runtime", "loadLibrary", "Runtime.loadLibrary"),
    ("crypto", "javax/crypto/Cipher", "getInstance", "Cipher.getInstance"),
    ("crypto", "javax/crypto/Cipher", "doFinal", "Cipher.doFinal"),
    ("crypto", "javax/crypto/spec/SecretKeySpec", "<init>", "SecretKeySpec.<init>"),
    ("crypto", "javax/crypto/Mac", "getInstance", "Mac.getInstance"),
    ("crypto", "java/security/MessageDigest", "getInstance", "MessageDigest.getInstance"),
    ("crypto", "java/security/Signature", "getInstance", "Signature.getInstance"),
    ("network", "java/net/URL", "openConnection", "URL.openConnection"),
    ("network", "java/net/HttpURLConnection", "connect", "HttpURLConnection.connect"),
    ("network", "java/net/Socket", "<init>", "Socket.<init>"),
    ("network", "java/net/ServerSocket", "<init>", "ServerSocket.<init>"),
    ("network", "java/net/http/HttpClient", "send", "HttpClient.send"),
    ("network", "okhttp3/OkHttpClient", "newCall", "OkHttpClient.newCall"),
)

_SINK_EXACT_MAP: dict[tuple[str, str], tuple[str, str]] = {
    (owner, method): (category, label)
    for category, owner, method, label in _SINK_RULES
}

_NOTABLE_DEP_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("log4j-core", re.compile(r"^log4j-core(?:-(.+))?\.jar$", re.IGNORECASE), "logging/JNDI-audit"),
    ("fastjson", re.compile(r"^fastjson(?:2)?(?:-(.+))?\.jar$", re.IGNORECASE), "json-deserialization"),
    ("jackson-databind", re.compile(r"^jackson-databind(?:-(.+))?\.jar$", re.IGNORECASE), "json-deserialization"),
    ("commons-collections", re.compile(r"^commons-collections(?:4)?(?:-(.+))?\.jar$", re.IGNORECASE), "deserialization-gadget"),
    ("snakeyaml", re.compile(r"^snakeyaml(?:-(.+))?\.jar$", re.IGNORECASE), "yaml-deserialization"),
    ("shiro-core", re.compile(r"^shiro-core(?:-(.+))?\.jar$", re.IGNORECASE), "auth-crypto-deserialization"),
    ("xstream", re.compile(r"^xstream(?:-(.+))?\.jar$", re.IGNORECASE), "xml-deserialization"),
    ("spring-core", re.compile(r"^spring-core(?:-(.+))?\.jar$", re.IGNORECASE), "spring-framework"),
    ("spring-webmvc", re.compile(r"^spring-webmvc(?:-(.+))?\.jar$", re.IGNORECASE), "spring-web"),
    ("spring-boot", re.compile(r"^spring-boot(?:-(.+))?\.jar$", re.IGNORECASE), "spring-boot"),
    ("struts2-core", re.compile(r"^struts2-core(?:-(.+))?\.jar$", re.IGNORECASE), "ognl-web-framework"),
    ("ognl", re.compile(r"^ognl(?:-(.+))?\.jar$", re.IGNORECASE), "expression-injection"),
    ("h2", re.compile(r"^h2(?:-(.+))?\.jar$", re.IGNORECASE), "embedded-jdbc"),
    ("bcprov", re.compile(r"^bcprov-[^.]+(?:-(.+))?\.jar$", re.IGNORECASE), "crypto-provider"),
    ("netty", re.compile(r"^netty-(?:all|handler|codec-http)(?:-(.+))?\.jar$", re.IGNORECASE), "network-runtime"),
    ("freemarker", re.compile(r"^freemarker(?:-(.+))?\.jar$", re.IGNORECASE), "template-engine"),
)

_INTERESTING_STRING_RE = re.compile(
    r"(?:https?|wss?|ftp|ldap|ldaps|rmi|iiop|jdbc):[^\s\"'<>]{3,}"
    r"|(?:AES|DES|DESede|RSA|Blowfish|ChaCha20)/(?:CBC|ECB|GCM|CTR|CFB|OFB)/[A-Za-z0-9_-]+"
    r"|Hmac(?:MD5|SHA1|SHA256|SHA384|SHA512)"
    r"|-----BEGIN [A-Z0-9 ]+-----"
    r"|/bin/(?:sh|bash)|cmd\.exe|powershell(?:\.exe)?"
    r"|(?:SELECT|INSERT|UPDATE|DELETE)\s+.{1,80}\s+(?:FROM|INTO|SET)\s+"
    r"|(?:secret|apikey|api_key|token|password|private_key|license)[_\-]?[A-Za-z0-9]*\s*[:=]",
    re.IGNORECASE,
)

_AUTH_REDACT_RE = re.compile(
    r"(Authorization\s*:\s*(?:Bearer|Basic|Token)\s+)[^\s\"']+",
    re.IGNORECASE,
)

_NATIVE_LIB_EXTS: tuple[str, ...] = (".so", ".dll", ".dylib", ".jnilib")
_SIG_EXTS: tuple[str, ...] = (".rsa", ".dsa", ".ec")


def _is_signed_jar(signature_files: list[str]) -> bool:
    has_sf = False
    has_block = False
    for fname in signature_files:
        low = fname.lower()
        if low.endswith(".sf"):
            has_sf = True
        elif low.endswith(_SIG_EXTS):
            has_block = True
    return has_sf and has_block
_JAR_VERSION_RE = re.compile(r"^(.+?)-(\d+(?:\.\d+)*(?:[._-][A-Za-z0-9._-]+)?)\.jar$", re.IGNORECASE)
_OBF_SIMPLE_NAME_RE = re.compile(r"^(?:[a-zA-Z]{1,2}|[Il1O0]{3,}|[a-z]\d{1,2})$")


def _java_version_label(major: int) -> str:
    if major in _JAVA_VERSION_MAP:
        return _JAVA_VERSION_MAP[major]
    if major > 69:
        return str(major - 44)
    return f"major-{major}"


def _decode_flags(bits: int, table: tuple[tuple[int, str], ...]) -> list[str]:
    return [name for mask, name in table if bits & mask]


def _sanitize_interesting_string(raw: str) -> str:
    cleaned = _AUTH_REDACT_RE.sub(r"\1[REDACTED]", raw.strip())
    if len(cleaned) > 220:
        return cleaned[:220] + "..."
    return cleaned


def _empty_result(name: str, data: bytes) -> dict[str, Any]:
    return {
        "is_java": False,
        "format": "unknown",
        "name": name,
        "file_size": len(data),
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest().upper(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest().upper(),
        "sha256": sha256_bytes(data),
        "unknowns": [],
    }


def _read_zip_member_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> tuple[bytes, bool]:
    """Read at most `max_bytes` from a ZIP entry without trusting header file_size."""
    with zf.open(info, "r") as stream:
        blob = stream.read(max_bytes + 1)
    if len(blob) > max_bytes:
        return blob[:max_bytes], True
    return blob, False


def _parse_manifest_text(text: str) -> dict[str, str]:
    """Parse JAR `META-INF/MANIFEST.MF` main section, unfolding 72-byte continuation lines."""
    unfolded: list[str] = []
    for raw_line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw_line == "":
            if unfolded:
                break  # end of main attributes section
            continue
        if raw_line.startswith(" ") and unfolded:
            unfolded[-1] += raw_line[1:]
        else:
            unfolded.append(raw_line)

    attrs: dict[str, str] = {}
    for line in unfolded:
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        clean_key = key.strip()
        if clean_key:
            attrs[clean_key] = val.strip()
    return attrs


def inspect_java_class_bytes(data: bytes, name: str = "") -> dict[str, Any]:
    """Statically parse one Java `.class` file according to JVMS §4 without execution."""
    size = len(data)
    if not is_java_class_magic(data):
        return {
            "is_class": False,
            "name": name,
            "file_size": size,
            "sha256": sha256_bytes(data),
        }

    minor = u16_be(data, 4)
    major = u16_be(data, 6)
    cp_count = u16_be(data, 8)

    pos = 10
    truncated = False

    # Constant pool storage: index -> (tag, payload)
    utf8_pool: dict[int, str] = {}
    class_refs: dict[int, int] = {}
    string_refs: list[int] = []
    name_and_type: dict[int, tuple[int, int]] = {}
    member_refs: list[tuple[int, int, int]] = []  # (tag, class_idx, nat_idx)

    idx = 1
    while idx < cp_count:
        if pos >= size:
            truncated = True
            break
        tag = data[pos]
        pos += 1

        if tag == 1:  # CONSTANT_Utf8
            if pos + 2 > size:
                truncated = True
                break
            length = u16_be(data, pos)
            pos += 2
            if pos + length > size:
                truncated = True
                break
            raw_slice = data[pos : pos + min(length, _MAX_UTF8_STORE_LEN)]
            utf8_pool[idx] = raw_slice.decode("utf-8", errors="replace")
            pos += length
            idx += 1
        elif tag in (3, 4):  # Integer / Float
            if pos + 4 > size:
                truncated = True
                break
            pos += 4
            idx += 1
        elif tag in (5, 6):  # Long / Double (occupy 2 constant pool slots!)
            if pos + 8 > size:
                truncated = True
                break
            pos += 8
            idx += 2
        elif tag == 7:  # Class
            if pos + 2 > size:
                truncated = True
                break
            class_refs[idx] = u16_be(data, pos)
            pos += 2
            idx += 1
        elif tag == 8:  # String
            if pos + 2 > size:
                truncated = True
                break
            string_refs.append(u16_be(data, pos))
            pos += 2
            idx += 1
        elif tag in (9, 10, 11):  # Fieldref, Methodref, InterfaceMethodref
            if pos + 4 > size:
                truncated = True
                break
            c_idx = u16_be(data, pos)
            nat_idx = u16_be(data, pos + 2)
            member_refs.append((tag, c_idx, nat_idx))
            pos += 4
            idx += 1
        elif tag == 12:  # NameAndType
            if pos + 4 > size:
                truncated = True
                break
            n_idx = u16_be(data, pos)
            d_idx = u16_be(data, pos + 2)
            name_and_type[idx] = (n_idx, d_idx)
            pos += 4
            idx += 1
        elif tag == 15:  # MethodHandle
            if pos + 3 > size:
                truncated = True
                break
            pos += 3
            idx += 1
        elif tag in (16, 19, 20):  # MethodType, Module, Package
            if pos + 2 > size:
                truncated = True
                break
            pos += 2
            idx += 1
        elif tag in (17, 18):  # Dynamic, InvokeDynamic
            if pos + 4 > size:
                truncated = True
                break
            pos += 4
            idx += 1
        else:
            truncated = True
            break

    def _resolve_class(c_idx: int) -> str:
        name_idx = class_refs.get(c_idx, 0)
        return utf8_pool.get(name_idx, "")

    access_flags = 0
    this_class = ""
    super_class = ""
    interfaces: list[str] = []
    field_count = 0
    fields: list[dict[str, str]] = []
    method_count = 0
    methods: list[dict[str, Any]] = []
    has_main_method = False
    has_native_methods = False
    source_file = ""

    if not truncated and pos + 8 <= size:
        access_flags = u16_be(data, pos)
        this_idx = u16_be(data, pos + 2)
        super_idx = u16_be(data, pos + 4)
        iface_count = u16_be(data, pos + 6)
        pos += 8
        this_class = _resolve_class(this_idx)
        super_class = _resolve_class(super_idx)

        if pos + iface_count * 2 <= size:
            for _ in range(min(iface_count, 256)):
                interfaces.append(_resolve_class(u16_be(data, pos)))
                pos += 2
            if iface_count > 256:
                pos += (iface_count - 256) * 2
        else:
            truncated = True

    def _skip_attributes(cur: int) -> tuple[int, bool, str]:
        if cur + 2 > size:
            return cur, True, ""
        attr_count = u16_be(data, cur)
        cur += 2
        found_source = ""
        for _ in range(min(attr_count, _MAX_ATTRS)):
            if cur + 6 > size:
                return cur, True, found_source
            attr_name_idx = u16_be(data, cur)
            attr_len = u32_be(data, cur + 2)
            cur += 6
            if cur + attr_len > size:
                return cur, True, found_source
            if not found_source and attr_len == 2 and utf8_pool.get(attr_name_idx) == "SourceFile":
                found_source = utf8_pool.get(u16_be(data, cur), "")
            cur += attr_len
        if attr_count > _MAX_ATTRS:
            return cur, True, found_source
        return cur, False, found_source

    if not truncated and pos + 2 <= size:
        field_count = u16_be(data, pos)
        pos += 2
        for _ in range(min(field_count, _MAX_FIELDS_PER_CLASS)):
            if pos + 6 > size:
                truncated = True
                break
            f_name = utf8_pool.get(u16_be(data, pos + 2), "")
            f_desc = utf8_pool.get(u16_be(data, pos + 4), "")
            pos += 6
            pos, attr_trunc, _ = _skip_attributes(pos)
            if attr_trunc:
                truncated = True
                break
            if len(fields) < 100:
                fields.append({"name": f_name, "descriptor": f_desc})
        if field_count > _MAX_FIELDS_PER_CLASS:
            truncated = True

    if not truncated and pos + 2 <= size:
        method_count = u16_be(data, pos)
        pos += 2
        for _ in range(min(method_count, _MAX_METHODS_PER_CLASS)):
            if pos + 6 > size:
                truncated = True
                break
            m_flags = u16_be(data, pos)
            m_name = utf8_pool.get(u16_be(data, pos + 2), "")
            m_desc = utf8_pool.get(u16_be(data, pos + 4), "")
            pos += 6
            pos, attr_trunc, _ = _skip_attributes(pos)
            if attr_trunc:
                truncated = True
                break
            if m_flags & 0x0100:
                has_native_methods = True
            if (
                m_name == "main"
                and m_desc == "([Ljava/lang/String;)V"
                and (m_flags & 0x0009) == 0x0009
            ):
                has_main_method = True
            if len(methods) < 120:
                methods.append(
                    {
                        "name": m_name,
                        "descriptor": m_desc,
                        "flags": _decode_flags(m_flags, _METHOD_ACCESS_FLAGS),
                    }
                )
        if method_count > _MAX_METHODS_PER_CLASS:
            truncated = True

    if not truncated and pos + 2 <= size:
        pos, attr_trunc, found_src = _skip_attributes(pos)
        if found_src:
            source_file = found_src
        if attr_trunc:
            truncated = True

    # Extract referenced API sinks from constant pool Methodref / InterfaceMethodref
    sinks: list[dict[str, str]] = []
    seen_sinks: set[tuple[str, str]] = set()
    referenced_classes: set[str] = set()
    for c_idx in class_refs:
        cname = _resolve_class(c_idx)
        if cname:
            referenced_classes.add(cname)

    for tag, c_idx, nat_idx in member_refs:
        if tag not in (10, 11):
            continue
        owner = _resolve_class(c_idx)
        n_idx, _d_idx = name_and_type.get(nat_idx, (0, 0))
        m_name = utf8_pool.get(n_idx, "")
        hit = _SINK_EXACT_MAP.get((owner, m_name))
        if hit:
            category, label = hit
            key = (category, label)
            if key not in seen_sinks:
                seen_sinks.add(key)
                sinks.append(
                    {
                        "category": category,
                        "api": label,
                        "owner": owner,
                        "method": m_name,
                        "class": this_class or name,
                    }
                )

    # Extract high-signal constant strings
    interesting_strings: list[str] = []
    seen_str: set[str] = set()
    for s_idx in string_refs:
        val = utf8_pool.get(s_idx, "")
        if not val or len(val) < 4:
            continue
        if _INTERESTING_STRING_RE.search(val):
            sanitized = _sanitize_interesting_string(val)
            if sanitized not in seen_str:
                seen_str.add(sanitized)
                interesting_strings.append(sanitized)
                if len(interesting_strings) >= 40:
                    break

    return {
        "is_class": True,
        "name": name,
        "file_size": size,
        "minor_version": minor,
        "major_version": major,
        "java_version": _java_version_label(major),
        "constant_pool_count": cp_count,
        "access_flags": _decode_flags(access_flags, _CLASS_ACCESS_FLAGS),
        "this_class": this_class,
        "super_class": super_class,
        "interfaces": [i for i in interfaces if i],
        "source_file": source_file,
        "field_count": field_count,
        "method_count": method_count,
        "has_main_method": has_main_method,
        "has_native_methods": has_native_methods,
        "fields": fields,
        "methods": methods,
        "referenced_class_count": len(referenced_classes),
        "sinks": sinks,
        "interesting_strings": interesting_strings,
        "truncated": truncated,
    }


def _class_priority(
    zip_name: str,
    *,
    entry_exact: set[str] | None = None,
    entry_packages: tuple[str, ...] = (),
) -> tuple[int, str]:
    """Prioritize manifest entry classes and user application classes over vendor packages."""
    lower = zip_name.lower()
    stripped = zip_name
    for prefix in ("BOOT-INF/classes/", "WEB-INF/classes/"):
        if stripped.startswith(prefix):
            stripped = stripped[len(prefix) :]
            break
    if entry_exact and stripped in entry_exact:
        return (-2, zip_name)
    if entry_packages and any(stripped.startswith(pkg) for pkg in entry_packages):
        return (-1, zip_name)
    if lower.startswith(("boot-inf/classes/", "web-inf/classes/")):
        return (0, zip_name)
    if lower.startswith(
        (
            "org/springframework/",
            "com/google/",
            "org/apache/",
            "io/netty/",
            "kotlin/",
            "scala/",
            "javax/",
            "jakarta/",
            "com/sun/",
            "org/slf4j/",
            "ch/qos/",
        )
    ):
        return (2, zip_name)
    return (1, zip_name)


def _detect_notable_dependency(jar_basename: str) -> dict[str, str] | None:
    for dep_name, pat, risk_tag in _NOTABLE_DEP_PATTERNS:
        m = pat.match(jar_basename)
        if m:
            ver = (m.group(1) or "").strip()
            return {"name": dep_name, "version": ver, "file": jar_basename, "tag": risk_tag}
    return None


def _build_unknowns(
    *,
    fmt: str,
    embedded_jar_count: int,
    has_dynamic_loading: bool,
    is_java_agent: bool,
    obfuscation_indicators: list[str],
    native_libs: list[str],
    truncated: bool,
) -> list[dict[str, str]]:
    unknowns: list[dict[str, str]] = [
        {
            "scope": "java_decompilation",
            "detail": "Zero-dependency analyzer inspects JVMS constant pools and structure only; method-body control flow requires CFR/Vineflower/JADX.",
        }
    ]
    if embedded_jar_count > 0:
        unknowns.append(
            {
                "scope": "java_embedded_jars",
                "detail": f"{embedded_jar_count} nested dependency JAR(s) present (e.g. BOOT-INF/lib or WEB-INF/lib); nested library bytecode is not recursively decompiled.",
            }
        )
    if has_dynamic_loading or is_java_agent:
        unknowns.append(
            {
                "scope": "java_dynamic_loading",
                "detail": "Dynamic class loading, reflection/script evaluation, or Java Agent instrumentation markers detected; runtime-loaded bytecode may not appear statically.",
            }
        )
    if obfuscation_indicators:
        unknowns.append(
            {
                "scope": "java_obfuscation",
                "detail": f"Obfuscation markers detected ({', '.join(obfuscation_indicators[:3])}); encrypted strings or renamed symbols require deobfuscation or dynamic agent tracing.",
            }
        )
    if native_libs:
        unknowns.append(
            {
                "scope": "java_native_code",
                "detail": f"{len(native_libs)} bundled JNI native library file(s) detected; inspect with ELF/PE/Mach-O adapters.",
            }
        )
    if truncated:
        unknowns.append(
            {
                "scope": "java_truncated",
                "detail": f"Bounded static limits were reached while scanning {fmt}; some entries or classes were skipped.",
            }
        )
    return unknowns


def _inspect_single_class_file(target: Path, data: bytes) -> dict[str, Any]:
    parsed = inspect_java_class_bytes(data, name=target.name)
    if not parsed.get("is_class"):
        return _empty_result(target.name, data)

    sinks = parsed.get("sinks") or []
    sink_categories = sorted({str(s["category"]) for s in sinks})
    has_dyn = "dynamic_code_loading" in sink_categories
    unknowns = _build_unknowns(
        fmt="class",
        embedded_jar_count=0,
        has_dynamic_loading=has_dyn,
        is_java_agent=False,
        obfuscation_indicators=[],
        native_libs=[],
        truncated=bool(parsed.get("truncated")),
    )
    return {
        "is_java": True,
        "format": "class",
        "name": target.name,
        "file_size": len(data),
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest().upper(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest().upper(),
        "sha256": sha256_bytes(data),
        "java_versions": [parsed["java_version"]],
        "max_major_version": parsed["major_version"],
        "manifest": {},
        "main_class": parsed["this_class"] if parsed.get("has_main_method") else "",
        "start_class": "",
        "spring_boot_version": "",
        "is_spring_boot": False,
        "is_java_agent": False,
        "signed": False,
        "signature_files": [],
        "entry_count": 1,
        "class_count": 1,
        "classes_parsed": 1,
        "main_classes": [parsed["this_class"]] if parsed.get("has_main_method") and parsed.get("this_class") else [],
        "native_method_classes": [parsed["this_class"]] if parsed.get("has_native_methods") and parsed.get("this_class") else [],
        "sample_classes": [
            {
                "class_name": parsed["this_class"],
                "super_class": parsed["super_class"],
                "java_version": parsed["java_version"],
                "source_file": parsed["source_file"],
                "method_count": parsed["method_count"],
                "has_main": parsed["has_main_method"],
                "has_native": parsed["has_native_methods"],
            }
        ],
        "class_detail": parsed,
        "embedded_jar_count": 0,
        "embedded_jars": [],
        "notable_dependencies": [],
        "native_libs": [],
        "sinks": sinks,
        "sink_categories": sink_categories,
        "interesting_strings": parsed.get("interesting_strings") or [],
        "obfuscation_indicators": [],
        "truncated": bool(parsed.get("truncated")),
        "unknowns": unknowns,
    }


def inspect_java_archive(path: str | Path) -> dict[str, Any]:
    """Inspect a `.class`, `.jar`, `.war`, or `.ear` file using pure Python stdlib."""
    target = Path(path).expanduser().resolve()
    if not target.is_file():
        raise FileNotFoundError(f"target file does not exist: {target}")

    file_size = target.stat().st_size
    with target.open("rb") as fh:
        head = fh.read(min(file_size, 1024))

    # Standalone .class file
    if is_java_class_magic(head):
        with target.open("rb") as fh:
            data = fh.read(min(file_size, _MAX_CLASS_BYTES))
        return _inspect_single_class_file(target, data)

    # Compute file hashes via bounded streaming read (or full hash for normal jars)
    md5_h = hashlib.md5(usedforsecurity=False)
    sha1_h = hashlib.sha1(usedforsecurity=False)
    sha256_h = hashlib.sha256()
    with target.open("rb") as fh:
        remaining = _MAX_FILE_BYTES
        while remaining > 0:
            chunk = fh.read(min(1024 * 1024, remaining))
            if not chunk:
                break
            md5_h.update(chunk)
            sha1_h.update(chunk)
            sha256_h.update(chunk)
            remaining -= len(chunk)

    if not head.startswith(b"PK\x03\x04"):
        return {
            "is_java": False,
            "format": "unknown",
            "name": target.name,
            "file_size": file_size,
            "md5": md5_h.hexdigest().upper(),
            "sha1": sha1_h.hexdigest().upper(),
            "sha256": sha256_h.hexdigest(),
            "unknowns": [],
        }

    try:
        zf_ctx = zipfile.ZipFile(target, "r")
    except (zipfile.BadZipFile, OSError, struct.error) as exc:
        raise ValueError(f"invalid Java archive ZIP container: {exc}") from exc

    with zf_ctx as zf:
        infos = zf.infolist()
        truncated = len(infos) > _MAX_ZIP_ENTRIES
        bounded_infos = infos[:_MAX_ZIP_ENTRIES]
        info_by_name = {info.filename: info for info in bounded_infos}

        class_entries: list[str] = []
        embedded_jars: list[dict[str, str]] = []
        notable_deps: list[dict[str, str]] = []
        seen_notable: set[tuple[str, str]] = set()
        native_libs: list[str] = []
        signature_files: list[str] = []
        has_boot_inf = False
        has_web_inf = False
        has_manifest = "META-INF/MANIFEST.MF" in info_by_name

        for info in bounded_infos:
            fname = info.filename
            if fname.endswith("/"):
                if fname.startswith("BOOT-INF/"):
                    has_boot_inf = True
                elif fname.startswith("WEB-INF/"):
                    has_web_inf = True
                continue
            lower = fname.lower()
            if lower.startswith("boot-inf/"):
                has_boot_inf = True
            elif lower.startswith("web-inf/"):
                has_web_inf = True

            if lower.endswith(".class"):
                class_entries.append(fname)
            elif lower.endswith(".jar"):
                base = Path(fname).name
                if len(embedded_jars) < _MAX_EMBEDDED_JARS:
                    m_ver = _JAR_VERSION_RE.match(base)
                    embedded_jars.append(
                        {
                            "path": fname,
                            "name": m_ver.group(1) if m_ver else Path(base).stem,
                            "version": m_ver.group(2) if m_ver else "",
                        }
                    )
                notable = _detect_notable_dependency(base)
                if notable:
                    key = (notable["name"], notable["file"])
                    if key not in seen_notable:
                        seen_notable.add(key)
                        notable_deps.append(notable)
            elif lower.endswith(_NATIVE_LIB_EXTS):
                if len(native_libs) < 100:
                    native_libs.append(fname)
            elif lower.startswith("meta-inf/") and (lower.endswith(".sf") or lower.endswith(_SIG_EXTS)):
                signature_files.append(fname)

        # Reject plain ZIPs that have no JVM markers at all
        suffix = target.suffix.lower()
        if not (has_manifest or class_entries or has_boot_inf or has_web_inf or suffix in {".jar", ".war", ".ear"}):
            return {
                "is_java": False,
                "format": "unknown",
                "name": target.name,
                "file_size": file_size,
                "md5": md5_h.hexdigest().upper(),
                "sha1": sha1_h.hexdigest().upper(),
                "sha256": sha256_h.hexdigest(),
                "unknowns": [],
            }

        manifest: dict[str, str] = {}
        if has_manifest:
            try:
                raw_mf, mf_trunc = _read_zip_member_bounded(zf, info_by_name["META-INF/MANIFEST.MF"], _MAX_MANIFEST_BYTES)
                if mf_trunc:
                    truncated = True
                manifest = _parse_manifest_text(raw_mf.decode("utf-8", errors="replace"))
            except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
                truncated = True

        main_class = manifest.get("Main-Class", "")
        start_class = manifest.get("Start-Class", "")
        spring_boot_version = manifest.get("Spring-Boot-Version", "")
        premain_class = manifest.get("Premain-Class", "")
        agent_class = manifest.get("Agent-Class", "")
        is_spring_boot = bool(has_boot_inf or spring_boot_version or start_class)
        is_java_agent = bool(premain_class or agent_class)

        if suffix == ".ear":
            fmt = "ear"
        elif suffix == ".war" or (has_web_inf and not is_spring_boot):
            fmt = "war"
        elif is_spring_boot:
            fmt = "spring_boot_jar"
        else:
            fmt = "jar"

        # Parse prioritized subset of .class entries under strict byte/count bounds
        entry_exact: set[str] = set()
        entry_pkgs_list: list[str] = []
        for raw_entry in (start_class, main_class, premain_class, agent_class):
            clean_entry = raw_entry.strip().replace(".", "/")
            if not clean_entry:
                continue
            entry_exact.add(f"{clean_entry}.class")
            if "/" in clean_entry:
                pkg_prefix = clean_entry.rsplit("/", 1)[0] + "/"
                if pkg_prefix not in entry_pkgs_list:
                    entry_pkgs_list.append(pkg_prefix)
        entry_packages = tuple(entry_pkgs_list)

        ordered_classes = sorted(
            class_entries,
            key=lambda n: _class_priority(n, entry_exact=entry_exact, entry_packages=entry_packages),
        )
        if len(ordered_classes) > _MAX_CLASSES_PARSED:
            truncated = True

        sample_classes: list[dict[str, Any]] = []
        main_classes: list[str] = []
        native_method_classes: list[str] = []
        java_versions: set[str] = set()
        max_major = 0
        all_sinks: list[dict[str, str]] = []
        seen_sink_keys: set[tuple[str, str, str]] = set()
        all_strings: list[str] = []
        seen_strings: set[str] = set()
        classes_parsed = 0
        total_class_bytes = 0
        short_name_count = 0
        user_class_count = 0

        for cname in ordered_classes[:_MAX_CLASSES_PARSED]:
            if total_class_bytes >= _MAX_TOTAL_CLASS_BYTES:
                truncated = True
                break
            info = info_by_name[cname]
            budget = min(_MAX_CLASS_BYTES, _MAX_TOTAL_CLASS_BYTES - total_class_bytes)
            try:
                raw_cls, cls_trunc = _read_zip_member_bounded(zf, info, budget)
            except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
                truncated = True
                continue
            total_class_bytes += len(raw_cls)
            if cls_trunc:
                truncated = True

            parsed = inspect_java_class_bytes(raw_cls, name=cname)
            if not parsed.get("is_class"):
                continue
            classes_parsed += 1
            java_versions.add(str(parsed["java_version"]))
            if int(parsed["major_version"]) > max_major:
                max_major = int(parsed["major_version"])

            cls_name = str(parsed.get("this_class") or cname[:-6])
            simple_name = cls_name.rsplit("/", 1)[-1].split("$", 1)[0]
            if not cname.lower().startswith(("org/springframework/", "org/apache/", "com/google/")):
                user_class_count += 1
                if _OBF_SIMPLE_NAME_RE.match(simple_name):
                    short_name_count += 1

            if parsed.get("has_main_method") and cls_name and cls_name not in main_classes:
                main_classes.append(cls_name)
            if parsed.get("has_native_methods") and cls_name and cls_name not in native_method_classes:
                native_method_classes.append(cls_name)

            if len(sample_classes) < _MAX_SAMPLE_CLASSES:
                sample_classes.append(
                    {
                        "class_name": cls_name,
                        "super_class": parsed.get("super_class", ""),
                        "java_version": parsed["java_version"],
                        "source_file": parsed.get("source_file", ""),
                        "method_count": parsed.get("method_count", 0),
                        "has_main": bool(parsed.get("has_main_method")),
                        "has_native": bool(parsed.get("has_native_methods")),
                    }
                )

            for sink in parsed.get("sinks") or []:
                skey = (sink["category"], sink["api"], sink["class"])
                if skey not in seen_sink_keys and len(all_sinks) < _MAX_SINK_HITS:
                    seen_sink_keys.add(skey)
                    all_sinks.append(sink)

            for s in parsed.get("interesting_strings") or []:
                if s not in seen_strings and len(all_strings) < _MAX_INTERESTING_STRINGS:
                    seen_strings.add(s)
                    all_strings.append(s)

        obfuscation_indicators: list[str] = []
        if user_class_count >= 4 and (short_name_count / user_class_count) >= 0.45:
            obfuscation_indicators.append(
                f"high_short_class_name_ratio({short_name_count}/{user_class_count})"
            )
        lower_names = " ".join(info.filename.lower() for info in bounded_infos[:2000])
        for marker, label in (
            ("allatori", "Allatori"),
            ("zelix", "Zelix KlassMaster"),
            ("stringer", "Stringer"),
            ("proguard", "ProGuard"),
        ):
            if marker in lower_names:
                obfuscation_indicators.append(label)

        sink_categories = sorted({s["category"] for s in all_sinks})
        signed = _is_signed_jar(signature_files)
        embedded_jar_count = sum(1 for info in bounded_infos if info.filename.lower().endswith(".jar"))

        unknowns = _build_unknowns(
            fmt=fmt,
            embedded_jar_count=embedded_jar_count,
            has_dynamic_loading="dynamic_code_loading" in sink_categories,
            is_java_agent=is_java_agent,
            obfuscation_indicators=obfuscation_indicators,
            native_libs=native_libs,
            truncated=truncated,
        )

        return {
            "is_java": True,
            "format": fmt,
            "name": target.name,
            "file_size": file_size,
            "md5": md5_h.hexdigest().upper(),
            "sha1": sha1_h.hexdigest().upper(),
            "sha256": sha256_h.hexdigest(),
            "java_versions": sorted(java_versions),
            "max_major_version": max_major,
            "manifest": manifest,
            "main_class": main_class,
            "start_class": start_class,
            "spring_boot_version": spring_boot_version,
            "is_spring_boot": is_spring_boot,
            "is_java_agent": is_java_agent,
            "signed": signed,
            "signature_files": sorted(signature_files),
            "entry_count": len(infos),
            "class_count": len(class_entries),
            "classes_parsed": classes_parsed,
            "main_classes": main_classes,
            "native_method_classes": native_method_classes,
            "sample_classes": sample_classes,
            "embedded_jar_count": embedded_jar_count,
            "embedded_jars": embedded_jars,
            "notable_dependencies": notable_deps,
            "native_libs": native_libs,
            "sinks": all_sinks,
            "sink_categories": sink_categories,
            "interesting_strings": all_strings,
            "obfuscation_indicators": obfuscation_indicators,
            "truncated": truncated,
            "unknowns": unknowns,
        }


__all__ = [
    "JAVA_CLASS_MAGIC",
    "inspect_java_archive",
    "inspect_java_class_bytes",
    "is_java_class_magic",
]
