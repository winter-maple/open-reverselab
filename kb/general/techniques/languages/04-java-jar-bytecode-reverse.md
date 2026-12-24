---
id: "general/languages/04-java-jar-bytecode-reverse"
title: "Java 字节码与 JAR/WAR/Spring Boot 归档静态逆向"
title_en: "Java Bytecode and JAR/WAR/Spring Boot Archive Static Reversing"
summary: >
  在不执行目标字节码的前提下静态拆解独立 .class 文件（JVMS 常量池/方法/SourceFile）与
  JAR/WAR/EAR/Spring Boot Fat JAR 归档：提取入口类、Java Agent、依赖坐标、危险 API
  调用面（命令执行/反序列化/JNDI/动态类加载/加密/JNI）与混淆特征，衔接 CFR/Vineflower
  反编译与动态分析闭环。
summary_en: >
  Statically inspect standalone .class files (JVMS constant pool, methods, SourceFile) and
  JAR/WAR/EAR/Spring Boot archives without executing target bytecode: recover entry points,
  Java Agent hooks, dependency coordinates, high-risk API sinks (RCE, deserialization,
  JNDI, dynamic class loading, crypto, JNI), and obfuscation markers.
board: "general"
category: "languages"
signals:
  - "java"
  - "jar"
  - "war"
  - "ear"
  - "jvm"
  - "class"
  - "bytecode"
  - "spring boot"
  - "boot-inf"
  - "web-inf"
  - "premain-class"
  - "java agent"
  - "cfr"
  - "fernflower"
  - "vineflower"
  - "cafebabe"
  - "Java 逆向"
  - "JAR 反编译"
  - "字节码分析"
keywords:
  - "JVMS constant pool"
  - "Spring Boot Fat JAR"
  - "META-INF/MANIFEST.MF"
  - "Premain-Class Java Agent"
  - "ObjectInputStream readObject"
  - "InitialContext lookup"
  - "ClassLoader defineClass"
  - "CFR Vineflower decompiler"
mcp_tools:
  - "inspect_java_archive"
  - "hash_file"
  - "inspect_analysis_view"
  - "re_autopilot_run"
  - "case_attach_evidence"
difficulty: "intermediate"
tags: ["java", "jar", "jvm", "bytecode", "spring-boot", "static-analysis"]
language: "zh-CN"
last_updated: "2026-12-25"
related_articles: []
---
# Java 字节码与 JAR/WAR/Spring Boot 归档静态逆向

## 场景

拿到一个独立的 `.class` 字节码文件，或 `.jar` / `.war` / `.ear` / Spring Boot Fat JAR（例如企业内部中间件、Java Agent 破解补丁、恶意投递 JAR、CTF Java 逆向或反序列化靶机制品）。需要在**不启动 JVM、不触发静态代码块（`<clinit>`）**的前提下，快速定位入口类、JDK 编译版本、Java Agent 插桩配置、高风险依赖坐标与危险 API 调用面。

## 输入信号

| 信号 | 指向 |
|---|---|
| 文件头 `0xCAFEBABE` 且偏移 6–7 的 `major_version >= 45` | 独立 Java `.class` 字节码（注意与 `nfat_arch <= 32` 的 Mach-O Universal Fat 区分） |
| ZIP 内含 `BOOT-INF/classes/`、`BOOT-INF/lib/` 或 `Spring-Boot-Version` | Spring Boot Fat JAR，真实业务入口在 `Start-Class` |
| ZIP 内含 `WEB-INF/web.xml` 与 `WEB-INF/lib/*.jar` | Java Web WAR 归档 |
| `META-INF/MANIFEST.MF` 含 `Premain-Class` 或 `Agent-Class` | Java Agent（`-javaagent` 字节码插桩/内存马/Hook 载体） |
| 常量池 `Methodref` 引用 `Runtime.exec` / `ProcessBuilder.start` / `ObjectInputStream.readObject` / `InitialContext.lookup` | 命令执行、反序列化或 JNDI 注入高危调用面 |
| 常量池引用 `ClassLoader.defineClass` / `URLClassLoader` / `ScriptEngine.eval` / `Instrumentation.addTransformer` | 动态字节码加载、脚本执行或运行时类改写 |
| 归档含 `.so` / `.dll` / `.dylib` 且类方法含 `native` 标志 | JNI 原生桥接，需联动 ELF/PE/Mach-O 逆向 |

## 1. 零依赖安全静态初筛

直接使用 `open-reverselab inspect`、自治闭环 `open-reverselab auto` 或 MCP 工具 `inspect_java_archive`，全程纯 Python 解析 JVMS §4 常量池与 ZIP 容器，不加载也不执行任何目标字节码：

```bash
# CLI 一键静态初筛（.class / .jar / .war / .ear / Spring Boot Fat JAR）
open-reverselab inspect samples/general/service.jar --json

# 纳入通用二进制自治逆向闭环，自动匹配 KB 攻击网并落盘 Case 报告
open-reverselab auto samples/general/service.jar --case java-jar-audit
```

在 Python 脚本中也可以直接调用零依赖适配器对单个 `.class` 或整个归档做批量排查：

```python
from pathlib import Path
from reverselab_core.adapters.java_jar import inspect_java_archive

report = inspect_java_archive(Path("samples/general/service.jar"))
print("format:", report["format"], "versions:", report["java_versions"])
print("entry:", report["start_class"] or report["main_class"])
print("java_agent:", report["is_java_agent"])
print("sink_categories:", report["sink_categories"])
for sink in report["sinks"][:10]:
    print(f"  [{sink['category']}] {sink['class']} -> {sink['api']}")
for dep in report["notable_dependencies"]:
    print(f"  dep: {dep['name']} {dep['version']} ({dep['tag']})")
```

## 2. 常量池定向定位与反编译深入

当零依赖初筛定位出高危 `sinks`、目标 `Start-Class` 或 `Premain-Class` 后，再按需对具体类执行反编译与字节码核对，避免把数百个第三方依赖 JAR 一次性反编译撑爆上下文：

```bash
# 1. 使用 JDK 自带 javap 反汇编单个关键类的完整字节码与常量池
javap -v -p -c -cp samples/general/service.jar com.example.auth.LicenseVerifier

# 2. 使用 CFR / Vineflower 仅反编译业务包（优先 BOOT-INF/classes）
java -jar tools/common/cfr.jar samples/general/service.jar --outputdir exports/general/java-src

# 3. 遇到 Spring Boot Fat JAR 时，先解压 BOOT-INF/classes 再定向反编译
python -c "import zipfile, pathlib; z=zipfile.ZipFile('samples/general/service.jar'); [z.extract(n, 'exports/general/boot_classes') for n in z.namelist() if n.startswith('BOOT-INF/classes/')]"
```

处理混淆或 Java Agent 样本时的常见分叉：

- **短类名混淆（ProGuard / Allatori / ZKM / Stringer）**：先以 `inspect_java_archive` 返回的 `sinks`（`Cipher.getInstance`、`Method.invoke`、`ClassLoader.defineClass`）和 `interesting_strings` 为锚点反查调用类，而非按类名盲翻。
- **Java Agent（`Premain-Class` / `Agent-Class`）**：重点检查 `premain(String, Instrumentation)` 与 `ClassFileTransformer.transform(...)`，常用于 ASM/Javassist 运行时改写授权校验或注入 Servlet/Filter 内存马。
- **JNI 原生库**：提取归档内 `.so` / `.dll` / `.dylib`，转交 `triage_elf` / `triage_pe` / `triage_macho` 或 `static_headless_analyze` 分析 `Java_*` 与 `JNI_OnLoad`。

## 3. 攻击链 / 工作流

```text
拿到 .class / .jar / .war / .ear 目标
  → hash_file 记录原始样本哈希
  → inspect_java_archive / open-reverselab inspect
      ├─ 检查 format (spring_boot_jar / war / jar / class) 与 Start-Class / Main-Class
      ├─ 检查 is_java_agent (Premain-Class / Agent-Class) → 审计 ClassFileTransformer
      ├─ 检查 notable_dependencies (log4j / fastjson / shiro / snakeyaml / commons-collections) → 联动 CVE 与 gadget 链
      ├─ 检查 sinks (command_execution / deserialization / jndi_lookup / dynamic_code_loading / crypto)
      │     └─ 定向 javap -c / CFR / Vineflower 反编译命中的业务类
      └─ 检出 native_libs (.so/.dll/.dylib) → 提取并交由原生二进制适配器分析
  → inspect_analysis_view(source_ref=evidence_id, facet='sinks') 分页审查
  → case_attach_evidence 固定证据 ID 与未解 unknowns（如嵌套依赖与动态类加载）
```

## 4. 证据与验证闭环

**观察到的**：

- 样本 SHA-256、归档格式（`class` / `jar` / `war` / `ear` / `spring_boot_jar`）与编译 JDK 主版本
- `META-INF/MANIFEST.MF` 关键项（`Main-Class`、`Start-Class`、`Spring-Boot-Version`、`Premain-Class`、`Agent-Class`）
- 常量池解析出的危险调用列表（`class -> owner.method`）、高信号常量字符串、签名文件及嵌套依赖版本坐标
- `evidence_id` 与伴随 `unknowns`

**推断的**（需进一步验证）：

- 仅凭常量池存在 `ObjectInputStream.readObject` 或 `Runtime.exec` 推断可利用漏洞（必须结合反编译控制流确认输入是否外部可控）
- 嵌套在 `BOOT-INF/lib/` 或 `WEB-INF/lib/` 中的第三方依赖坐标仅表明打包存在，需确认实际可达调用路径

**验证标准**：

- 常量池命中的每个高危 sink 都能在 `javap -c` 或 CFR/Vineflower 反编译源码中找到精确方法偏移与调用点
- 对加密/签名或协议逻辑给出可独立运行的复现脚本，并与真实样本输入输出比对一致

## 5. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 记录样本哈希 | `hash_file` | 固定原始 `.class`/`.jar`/`.war` 完整性 |
| 零依赖静态初筛 | `inspect_java_archive` | 解析 JVMS 常量池、Manifest、危险 API 调用、依赖坐标与混淆特征并写账本 |
| 分面分页审查 | `inspect_analysis_view` | 传入 `evidence_id` 切片查看 `sinks` / `sample_classes` / `embedded_jars` / `notable_dependencies` |
| 通用自治闭环 | `re_autopilot_run` | 自动识别 JVM 制品、挖掘高危信号、路由多板块 KB 并生成溯源报告 |
| 证据与未知项落账 | `case_attach_evidence` | 绑定 `evidence_id` 并追踪未反编译方法体或动态加载类等 `unknowns` |
