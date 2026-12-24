# MCP 工具元数据层

> `reverse_lab_tools` 的元数据设计：效应表、输出 schema、接线图、错误投影、
> 验证门禁。面向改这块代码的人（含 AI Agent）。

**背景**：这个 MCP server 的 138 个工具原本只广告 `inputSchema`。宿主 agent
拿到工具后无从判断副作用、返回结构、上下游、错误含义。2026-10 参照
`morluto/rea` 的契约层设计补了这层元数据，并经过两轮独立审查加固。

**核心原则**：元数据是给 agent 做决策用的，所以**声明与事实不符比缺失更危险**。
所有机制都遵循同一模式 —— 缺条目直接失败，不兜底。

---

## 目录

| 模块 | 职责 |
|---|---|
| `reverselab_mcp/registry.py` | 注册落账唯一入口：FastMCP 实例化、profile 过滤、`_safe_call` 包装 |
| `reverselab_mcp/profiles.py` | profile 预设常量 + `load_inline_profiles()`（从各工具 `@_tool(profiles=...)` AST 汇总 `TOOL_PROFILES`）+ 精简分层与别名归一化 |
| `reverselab_mcp/effects.py` | 效应预设常量 + `load_inline_effects()`（从各工具 `@_tool(effects=...)` AST 汇总 `EFFECTS`）+ MCP 注解派生 + AST 扫描器 |
| `reverselab_mcp/contracts/metadata.py` | 统一只读元数据门面（聚合 `effects`、`annotations`、`profiles`、`consumes`/`produces` 接线边） |
| `reverselab_mcp/schemas.py` | 高频工具的返回结构（TypedDict） |
| `reverselab_mcp/artifact_edges.py` | 工具接线图 + `mcp_tool_graph()` |
| `reverselab_mcp/error_projection.py` | 错误分类 + 修复建议 |
| `reverselab_mcp/input_guard.py` | 参数校验失败的结构化处理 |
| `scripts/misc/gen_mcp_tool_catalog.py` | `mcps/` 快照生成器 |
| `scripts/misc/lab_metadata_check.py` | 端到端元数据验证 |

---

## 1. 效应表与注解派生

**问题**：宿主 agent 靠 MCP 注解判断哪些工具可以自动批、哪些要人工确认。
原本没有任何工具向客户端声明这一点。

**做法**：每个工具在 `EFFECTS` 里声明一次副作用，四个注解机械派生：

```python
annotation_flags("android_uninstall_package")
# {'readOnlyHint': False, 'destructiveHint': True,
#  'idempotentHint': False, 'openWorldHint': True}
```

派生规则：

| 注解 | 规则 |
|---|---|
| `readOnlyHint` | 所有效应标志全 False |
| `destructiveHint` | `may_discard_data` \| `executes_foreign_code` \| `destroys_device_state` |
| `idempotentHint` | `idempotent` |
| `openWorldHint` | `launches_process` \| `accesses_network` |

**关键设计：`destructiveHint` 用 `destroys_device_state` 而不是 `writes_to_device`。**
MCP 对 destructive 的定义是「可能**非增量**地改变环境」—— 截图在设备上新增一个
png 是增量的，卸载应用清数据不是。这个区分来自第二轮审查：只读取证工具
（`adb pull`）被误标成 destructive，每次取证都要二次确认。

设备效应拆三个标志：

```
writes_to_device        在设备上新增文件/状态，纯增量
destroys_device_state   可能破坏调用方无法恢复的状态（隐含 writes_to_device）
（都不标）               设备侧只读 —— adb pull 从设备读、往主机写
```

**缺条目直接崩**：`annotations_for()` 查不到工具名时 `KeyError`，服务器起不来。
注解是 agent 的决策依据，缺失比报错更危险。

### 注册入口

**2026-10-24 并源**：`@_tool()` 直接挂在 `reverselab_mcp/tools/*.py` 的实现
函数上（`from ..registry import _tool`）—— 签名、docstring、返回 TypedDict
就是广告契约，单源维护。入口脚本不再有手写转发 wrapper，双源漂移从结构上
消除。

**2026-12 单一事实来源收口**：全部 138 个工具的 `effects=` 与 `profiles=` 直接内联声明在各自 `@_tool(...)` 装饰器上；`effects.EFFECTS` 与 `profiles.TOOL_PROFILES` 改为由 `load_inline_effects()` / `load_inline_profiles()` 从 AST 机械汇总导出，新增或修改工具只需改 1 个文件：

```python
@_tool(effects=READ_ONLY, profiles=COMMON)                  # 函数名即工具名
def hash_file(path: str) -> HashFileResult: ...

@_tool(audit=True, effects=WRITES_ARTIFACT_WITH_PROCESS, profiles=PE_ONLY)
def triage_pe(path: str, write_markdown: bool = False) -> TriagePeResult: ...

@_tool("public_name", effects=READ_ONLY, profiles=COMMON)   # 显式工具名
def internal_helper() -> dict: ...
```

两条设计约束：

- **装饰器返回原函数** —— FastMCP 拿到的是 registry 统一包的 `_safe_call`
  包装（错误投影 + 响应裁剪 + 审计），但模块级名字保持裸实现，模块内互调
  （recipe → android_install_apk 等）不经错误投影。
- **registry 不在 import 期拉起 FastMCP** —— 装饰时只做纯记录，
  `build_mcp()` 在 server 入口实例化。mcp SDK 只装在 uv 项目环境，测试走
  系统 Python 也要能 import 各 tools 模块（与 `annotations_for` /
  `input_guard` 的延迟导入同一套约定）。

工具名是公开 API 契约，函数名是实现细节。所有 AST 扫描器统一用
`effects.tool_name_from_ast()` 解析装饰器、经 `effects.registered_tool_defs()`
拿全量清单 —— 否则两者不一致时各扫描器会各解析各的，静默错位。

---

## 2. 输出 schema

**问题**：所有工具原本标 `-> dict[str, Any]`，FastMCP 只能广告出
`{"type": "object", "additionalProperties": true}` —— 对调用方零信息量。

**做法**：高频工具用 `TypedDict` 声明真实返回结构，FastMCP 据此广告
`outputSchema`。

### 两个必须避开的坑

```python
# 正确
class HashFileResult(TypedDict):
    path: NotRequired[str | None]
    sha256: NotRequired[str | None]
    error: NotRequired[str | None]
    error_detail: NotRequired[dict[str, Any] | None]
```

**坑 1 —— 不能加 `from __future__ import annotations`。**
PEP 563 把注解变成字符串，`TypedDict` 的 `__required_keys__` 会把所有字段算成
必填，`NotRequired` 静默失效 → 每次调用报 `Output validation error`。

**坑 2 —— 不能用 `total=False`。**
mcp 1.28.0 的 `_create_model_from_typeddict` 对可选字段设 `default=None`，
但生成的 JSON schema 只写 `{"type": "string"}` —— 模型与 schema 不一致，
同样每次调用都失败。

正确写法是 `NotRequired[T | None]`，会生成
`{"anyOf": [{"type": "string"}, {"type": "null"}], "default": null}`。

### error_detail 必须声明

```python
def test_every_tool_schema_declares_error_detail():
    """没声明的话，错误投影会被 Pydantic 按 schema 裁掉。"""
```

这条不是理论风险 —— 加完 output schema 后实测发现 `hash_file` 的
`error_detail` 静默消失了，只有没声明 schema 的工具才带。

嵌套条目类型（`PatternMatchItem` / `SampleItem` / `GhidraSummaryItem`）不参与
错误路径，不需要 `error` / `error_detail`。

---

## 3. 接线图

**问题**：路径链本身是通的（producer 返回路径，consumer 接受路径），但两边描述
都不提对方。agent 只能靠字段名猜 `json_path` 和 `ioc_json_path` 是不是一回事。

**做法**：声明每条边，随 `tools/list` 以 `_meta` 字段送到客户端。

```json
"_meta": {"x-artifact-edges": {
  "consumes": [{"key": "summary_path", "from": "ghidra_headless_analyze"}],
  "produces": [{"key": "json_path", "to": "refine_ioc_sources",
                "param": "ioc_json_path", "format": "..."}]
}}
```

**注意字段名是 `_meta`（带下划线）** —— 这是 MCP 的序列化别名。测试里读
`meta` 会拿到 `None`。

`mcp_tool_graph()` 工具返回全图或单个工具的相关边，省得逐个读 `_meta`。

### 格式契约

四类结构化产物声明了显式 `export_schema` 版本与 `format` / `accepted_formats` 契约（均兼容缺失字段的 `"legacy"`，并对未知未来 schema **fail-closed 拒绝**）：

| 产物类型 | Producer 写入的 `export_schema` | Consumer 接受集 | 门禁位置 |
|---|---|---|---|
| 静态分析摘要 | `reverselab-ghidra-summary-v2` / `reverselab-ida-summary-v1` | `SUMMARY_ACCEPTED_FORMATS` | `ghidra_summary.load_summary()` |
| IOC 产物 | `reverselab-ioc-v1` / `reverselab-ioc-refined-v1` | `IOC_ACCEPTED_FORMATS` | `refine_ioc_sources()` / `yara_stub._load_ioc_data()` / `sigma_stub._load_ioc_data()` |
| 工作流总控 Manifest | `reverselab-workup-manifest-v1` | `WORKUP_MANIFEST_ACCEPTED_FORMATS` | `workflow._autopilot._load_manifest()` |
| Frida 加解密结果 | `reverselab-frida-crypto-v1` | `FRIDA_CRYPTO_ACCEPTED_FORMATS` | `unpack_intake._common._load_json()` |

```python
ArtifactEdge(
    "extract_iocs_from_summary", "json_path",
    "refine_ioc_sources", "ioc_json_path",
    format=IOC_SCHEMA_V1,
    accepted_formats=IOC_ACCEPTED_FORMATS,
)
```

`validate_metadata_consistency()` 与 `tests/mcp_server/test_mcp_artifact_edges.py` 强制校验每条声明 `format` 的边必须满足 `edge.format in edge.accepted_formats`（`incompatible_edge_formats == []`）；测试同时校验 Java 导出器源码里的 `export_schema` 字面量与接线图一致，防止文档与实现漂移。

---

## 4. 错误投影

**问题**：`{"error": "file does not exist: ..."}` 这种裸字符串，agent 拿到后
只能瞎试 —— 它不知道这是「路径写错」还是「样本还没入库」还是「工具没装」。

**做法**：八个分类 + 可执行建议。

```json
{"error": "file does not exist: samples/x.exe",
 "error_detail": {
   "category": "invalid_input",
   "message": "file does not exist: samples/x.exe",
   "remediation": "文件不存在。用 list_samples 列 samples/ 下的样本，
                   或 import_sample 先入库。"}}
```

分类：`invalid_input` / `out_of_bounds` / `missing_dependency` /
`unsupported_target` / `unavailable` / `conflict` / `execution_failure` /
`internal_error`。

**判定用异常类型 + 消息前缀，不做全文模糊匹配** —— 避免「合法路径里含
`not found`」这类误判。

**`error` 保持字符串**：现有实现把它当字符串用（`android_mumu` 的作业状态回传、
`python_re_tools` 的探测结果），测试也在断言子串包含。`error_detail` 是并列字段。

---

## 5. 参数校验失败

**问题**（写验证脚本时发现的）：agent 最常犯的错是参数名写错
（`file_path` 而不是 `path`）、类型传错、漏必填。这类错误发生在 FastMCP 的
Pydantic 校验层，**走不到 `_safe_call`** —— 拿到的是 Pydantic 原始报错：

```
Error executing tool hash_file: 1 validation error for hash_fileArguments
path
  Field required [type=missing, input_value={'file_path': 'x'}, ...]
```

恰恰是最需要修复建议的错误，反而完全没有。

**做法**：校验发生在 `Tool.run()` 内部、wrapper 函数之前，只有覆盖
`ToolManager.call_tool` 能拦到。子类化它，只接管校验失败（其余异常继续抛给
`_safe_call`），转成与其他错误一致的 `{error, error_detail}` 并以**正常响应**
返回。

```
缺少必填参数: path。你传了 ['file_path']；检查参数名是否与工具声明一致。
用 tools/list 查该工具的 inputSchema 确认参数名与类型。
```

**参数名误用给提示但不静默纠正** —— 静默把 `file_path` 当 `path` 用会让 agent
学不到正确名字。

**工厂函数而非直接定义类**：mcp SDK 只在 uv 项目环境里，测试走系统 Python，
父类解析延迟到 `make_structured_error_tool_manager()` 调用时。

---

## 6. 大响应处理

客户端默认 30s 超时后不再读 stdio；服务端此时若还在写几百 KB 的响应，会阻塞在
管道 write 上，之后**所有**调用一起超时。

上限 60000 字符。超限时三条路径都会把**完整响应**落到
`exports/misc/spill/`，结果里带 `complete_response_path` —— 截断只影响 agent
上下文，磁盘数据不丢。

`workspace_read_text(path, offset=N)` 配合响应里的 `next_offset` 分段续读。

`SPILL_KEEP = 50`，超出按 mtime 淘汰。**淘汰是有损的** —— agent 正持有的引用
可能被删，这是刻意取舍：spill 是恢复手段不是存档。

---

## 7. 验证门禁

### 单元测试（`tests/mcp_server/test_mcp_*.py`）

| 文件 | 守什么 |
|---|---|
| `test_mcp_tool_effects.py` | 效应表键集合、注解派生、描述措辞扫描 |
| `test_mcp_effects_match_implementation.py` | 声明的效应 vs 实际调用的能力 |
| `test_mcp_tool_profiles.py` | 声明式 `TOOL_PROFILES` 键集合与 profile 别名一致性 |
| `test_mcp_output_schemas.py` | 逐工具校验 schema 字段真实存在 |
| `test_mcp_artifact_edges.py` | 每条边两端存在、producer 真产出该键 |
| `test_mcp_path_join_boundaries.py` | 路径拼接必须净化或校验 |
| `test_mcp_audit_coverage.py` | 落盘工具审计装饰器与审计日志契约 |
| `test_mcp_input_guard.py` | 参数校验失败的分类与提示 |
| `test_mcp_response_limits.py` | 截断、溢出落盘、容量上限 |

### 端到端验证（`scripts/misc/lab_metadata_check.py`）

单元测试抓不到的三类缺陷：

1. **声明了但被裁剪** —— output schema 让 Pydantic 裁 `structuredContent`
2. **声明了但没生效** —— 序列化别名（`_meta` vs `meta`）让它在传输中丢掉
3. **快照漂移** —— `mcps/` 与当前代码对不上

拉起真实 server 走 stdio 握手。动态探针**只调只读工具**（效应表里为空 dict 的），
只传非法参数 —— 检查脚本不能有副作用。

**写这个脚本时踩到的坑**：一次性灌 10 个 tool call 再收响应，只有前 5 个能出来
（server 写管道时我们没在读，缓冲写满后响应被丢）。改用 `Popen` + 读线程边写边读。
**如果不修，脚本会把自己的 bug 报成工具的问题。**

### Git Hooks：`pre-commit` 与 `pre-push`（`scripts/misc/install_git_hooks.py`）

`install_git_hooks.py` 同时安装两道本地 Git hook（`--check` 可检查状态、`--remove` 卸载）：

```sh
# pre-commit（每次提交，快速 fail-closed）
Gate 1  public_release_check.py --staged     每次都跑，~0.2s
Gate 2  lab_metadata_check.py               只在动了 MCP / core / config 文件时跑，~2.5s

# pre-push（推送前跑完整 CI 门禁，通过 scripts/misc/prepush_check.py）
Full CI public_release_check / lab_healthcheck / kb_doc_audit / sync_kb_index_signals
        / seo_audit / check_doc_counts / check_dead_links / lab_metadata_check
        / pytest / VitePress site build (+ verify-links)
```

条件触发而非每次提交都跑全量门禁：无关提交没必要为 `pre-push` 的完整 CI 集合（含站点构建）付成本，而且拖慢会让人习惯性 `--no-verify`，反而让门禁失效。

---

## 8. 改这块代码时的检查清单

**加工具**：
1. 在 tools 模块的实现函数上挂 `@_tool()`（落盘产物加 `audit=True`）——
   签名 / docstring / 返回类型即广告契约，不写转发 wrapper
2. `effects.py` 的 `EFFECTS` 加条目 —— 否则服务器起不来
3. `profiles.py` 的 `TOOL_PROFILES` 加所属 profile 集合 —— 否则启动/校验失败
4. 描述里若出现「运行/安装/启动」等词，必须声明对应效应或在
   `EXECUTION_WORDING_EXCEPTIONS` 写明理由
5. 有产物且会被下游消费 → `artifact_edges.py` 加边
6. 高频工具 → `schemas.py` 加 TypedDict（含 `error` 与 `error_detail`）
7. 跑 `python scripts/misc/gen_mcp_tool_catalog.py` 重新生成快照

**改返回结构**：同步改 `schemas.py`；`test_schema_keys_exist_in_owning_tool_only`
会校验字段真的被那个工具产出。

**改路径拼接**：走 `slug()` 或 `ensure_under()` / `ensure_child_path()`；
`test_mcp_path_join_boundaries.py` 会扫。已知局限写在那个文件头部。

**加标记集条目**（如新的 `WRITE_CALLS` 项）：带点的限定名必须能被
`_call_names` 提取出来 —— `test_qualified_markers_are_actually_producible`
守这条。曾经有一批限定名永远匹配不上，门禁静默失效。

---

## 9. 已知局限

1. **效应表内容靠人工判断** —— 填表依据是工具名 + 描述 + 抽样读实现。
   `test_mcp_effects_match_implementation.py` 做静态交叉校验，但基于调用名匹配，
   查不出变量间接调用、深度超过 3 层的链。
2. **接线图不校验语义** —— 只校验键存在与参数存在，校验不了「这个 summary 是
   APK 分析产出的而下游期望 PE 的」。
3. **路径扫描器是函数级不是数据流级** —— 局部变量穿透、函数级放行、
   只拦 `BinOp(Div)`。详见 `tests/mcp_server/test_mcp_path_join_boundaries.py` 头部。
4. **非结构化路径边无格式版本** —— 静态摘要、IOC JSON、battleplan manifest 与 Frida 加解密结果四类结构化 JSON 均已具备 `export_schema` 版本契约与 fail-closed 消费校验；其余纯文本笔记、调试脚本与原始 HTTP 请求仍按普通路径传递。
5. **第三方 MCP server 无接线图** —— github/gmail/git 等是外部 server。
6. **`spill` 淘汰是有损的** —— 见 §6。
7. **`mcp_tool_graph()` 返回静态接线声明**（47 个接线节点 / 98 条边，支持按 `tool` 或 `profile` / `"active"` 过滤）—— 不反映目标主机上外部二进制的运行时可用性。

---

## 附：设计来源

参照 `morluto/rea`（TypeScript）的契约层设计，但**代码独立实现，无依赖**：

| REA | lab |
|---|---|
| `ToolContract`（zod） | `effects.py`（Python dict） |
| `annotationsFromEffects()` | `annotation_flags()` |
| `toolEffects.test.ts` 措辞扫描 | `test_mcp_tool_effects.py` |
| `catalogIdentity.ts` | `gen_mcp_tool_catalog.py` |
| `AnalysisErrorProjection` | `error_projection.py` |

**已落地的轻量化 Evidence 账本与保留边界**：仓库现已通过 `reverselab_mcp/evidence_ledger.py`
实现了**内容哈希 `evidence_id`**（`ev_<operation>_<sha256[:16]>`，按内容去重并落盘至 `exports/evidence/`，
支持 `inspect_analysis_view` 分页切片读取 Go/Electron 等大型分析产物，避免大 JSON 撑爆上下文）。
仍**有意未借的**是面向外部合规交付的重型审计模型（`confidence × authority` 评分体系与强制
`limitations[]` 声明）；audit log 的「只记路径不记内容」依然是刻意的隐私边界。
