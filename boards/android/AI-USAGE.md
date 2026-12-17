# Android AI Usage

分析 Android 应用时的 AI 工作约定。

## 默认工具路径

- apktool: `tools/android/apktool/apktool.jar`
- jadx: `tools/android/jadx/`
- uber-apk-signer: `tools/android/uber-apk-signer/uber-apk-signer.jar`
- frida-server: 通过 MCP `android_frida_ensure_server` 部署
- AVD 启动（本机带窗口路径会因缺 `opengl32sw.dll` 崩溃，用无窗口 + SwiftShader）：
  `emulator -avd reverselab -no-window -no-boot-anim -gpu swiftshader_indirect`
  数据分区跨实例保留，frida-server 二进制通常不用重推。
- frida-tools: 桌面端通过 `pip install frida-tools` 安装，版本须与目标端 frida-server 兼容
- 静态分析后端（Native SO）：通过 `static_headless_analyze` 默认走 **IDA-first + Ghidra fallback**（优先探测 `REVERSELAB_IDA_EXE` / `IDA_HOME` / PATH 中的 `idat`/`ida`，未安装或执行失败时自动回落 `ghidra_headless_analyze` 并产出同构摘要；详见 `docs/static-analysis-backends.md`）
- Ghidra + 兼容 Java：免费跨平台自动回落后端，需可运行 `analyzeHeadless`（无 IDA 许可时自动接管）

### frida 版本约束

frida 的 host client 与 device server 必须 **major.minor 相同**，否则握手直接失败（`frida-server` 17.9.8 配 client 17.17.0 不可用）。部署前先确认两端版本：

```powershell
python -c "import frida; print(frida.__version__)"              # host
adb -s <serial> shell /data/local/tmp/frida-server --version    # device
```

版本不一致时用 `android_frida_ensure_server(version="<host 版本>")` 或 `install_frida_server.ps1 -Version <host 版本>` 重新部署；脚本会在版本不匹配时发出 warning。大文件（>10MB）推送在 emulator 上会导致 adbd 断连，脚本已改为分块推送 + sha256 校验。

部署行为（2026-10 起）：

- **幂等**：设备端二进制 sha256 与本地缓存一致时跳过推送；一致且服务端已在跑时直接返回，实测 40.5s → 9.1s。要强制整份重推用 `force=True`（脚本侧 `-Force`）。
- **异步**：部署在后台线程执行。`wait_seconds`（默认 25s）内完成就直接返回结果，否则返回 `job_id`，用 `android_frida_install_status(job_id=...)` 轮询 —— 避免撞上 MCP 客户端 30s 超时导致调用方看不到结果。
- **所有 adb 调用都带超时**：传输掉线时不再无限挂住（旧实现会把 MCP 服务器一起拖死，只能杀进程恢复）。
- AVD/真机由 adb server 直接托管，`android_adb_connect` 会直接返回 `already_connected`，不再走 `adb connect`（那条路对 `emulator-5554` 会白等 20s 并塞入 offline 垃圾 transport）。

### Frida 17 API 变化

Frida 17 有两处破坏性变更，MCP 已内置兼容层：

1. **bridge 不再打包进 agent**。`session.create_script("Java.perform(...)")` 会抛 `ReferenceError: 'Java' is not defined`。`android_frida_run_script` 现在注入 lazy bridge loader，agent 通过 `frida:load-bridge` 消息向 host 请求 bridge 源码；bridge 文件从 `frida_tools/bridges/` 读取（回退到 `tools/android/mobile/frida/bridges/`）。
2. **`Module.findExportByName` 等被移除**。替换为 `Module.findGlobalExportByName` / `Process.findModuleByName`。模板通过 `__rlFindExport()` 兼容层调用，两代 API 都能跑。

`android_frida_render_template` 返回的 `script_source` 是自包含的（已带 bridge loader + export shim），可直接丢给 `frida` CLI 或 host Python API 运行。

## 分析流程

1. 先用 apktool 解包 APK
2. 用 jadx 打开 DEX 反编译
3. 关注 AndroidManifest.xml、入口 Activity、native 库
4. Native SO 优先用 `static_headless_analyze`（默认 IDA-first、自动回落 Ghidra）生成同构摘要，再用 Frida 运行时证据验证
5. Frida 动态 hook 时脚本保存到 `scripts/android/`
6. 重打包产物放入 `patches/android/apk-builds/`

## MCP 工具链（AI 可自动调用）

分析 Android APK 时，优先用 MCP 工具自动完成设备连接、基线收集、动态插桩等步骤。

> **Profile 归属**：
> - `android`（50 个工具，日常精简主力）：包含 `core` 底座 + MuMu/ADB 连接 + 6 个高层 recipe + 完整 Frida 运行时（含 `android_frida_ensure_server` 与异步轮询 `android_frida_install_status`）+ Native SO 静态分析（`static_headless_analyze` / `ida_headless_analyze` / `ghidra_headless_analyze` / `ghidra_summary_*`）与加密后处理；
> - `android-full`（71 个工具）：在 `android` 基础上补齐底层原始 ADB 原子命令（包管理 `android_install_apk` / `android_list_packages` 等、`android_push_file` / `android_pull_file` / `android_capture_screenshot`）与二进制补丁工具（`patch_bytes` / `patch_pattern` / `copy_sample_to_patches` / `rizin_write_bytes` 等）；
> - `ops`（30 个工具）：工作区写删、样本库运维、Python 逆向库安装与 GUI 工具箱。按需使用 `python scripts/misc/switch_mcp_profile.py --profile <android|android-full|ops|all>` 切换。

### 设备与连接

| MCP 工具 | Profile | 作用 |
|---|---|---|
| `android_mumu_instance_info` | `android` | 读取 MuMu 当前实例状态和 adb 可达性（MuMu 未安装时返回空 `mumu_info`，不影响 adb 路径） |
| `android_adb_connect` | `android` | 连接 MuMu/Android ADB 端点 |
| `android_adb_devices` | `android` | 列出当前 adb devices |
| `android_device_info` | `android-full` | 读取设备 model/sdk/abi/fingerprint/root 状态 |

设备可以是 MuMu 实例、真机、或 AOSP/Google APIs AVD。serial 解析顺序：显式传入 → `mumu-cli` 上报的 `adb_port` → `MUMU_SERIAL`（默认 `127.0.0.1:16384`）→ `127.0.0.1:5555`。用 AVD 时先 `adb connect 127.0.0.1:5555` 注册 transport，工具即可自动选中；MuMu 未安装时所有走 `mumu-cli` 的降级路径会自动跳过，不会中断 adb 流程。

root 获取按设备能力自动降级：优先 `adb root`（emulator/userdebug 镜像），否则探测 `su` 方言（toybox `su -c` / AOSP `su 0 sh -c` / `su root -c`），命中结果按 serial 缓存。

### 本地 AVD 参考配置

```powershell
# rootable 镜像（google_apis，非 playstore）
sdkmanager "system-images;android-35;google_apis;x86_64"
avdmanager create avd -n reverselab -k "system-images;android-35;google_apis;x86_64" -d pixel_6
emulator -avd reverselab -no-snapshot-load -no-window -gpu swiftshader_indirect
adb connect 127.0.0.1:5555     # 注册 transport，MCP 才能自动解析 serial
adb root                        # adbd 提权，后续 shell 直通 root
```


### 包管理（`android-full`）

| MCP 工具 | 作用 |
|---|---|
| `android_list_packages` | 列出设备上安装的包名，可按 query 过滤 |
| `android_install_apk` | 安装 APK 到设备 |
| `android_uninstall_package` | 卸载包 |
| `android_start_package` | 启动 app |
| `android_force_stop` | 强制停止 app |
| `android_current_activity` | 读取当前前台 Activity |
| `android_package_paths` | 读取包对应的 base.apk / split APK 路径 |
| `android_package_info` | 导出 dumpsys package，分析权限、组件、安装状态 |

### 信息收集

| MCP 工具 | Profile | 作用 |
|---|---|---|
| `android_app_baseline` | `android` | **一键基线**：安装/启动 + Activity + APK 路径 + package info + logcat + Frida 进程列表 |
| `android_pull_artifact_recipe` | `android` | 按包名回拉 APK + 截图 + package info + logcat，写出 manifest |
| `android_pull_package_apk` | `android` | 从设备拉取 APK → `exports/android/packages/` |
| `android_logcat_dump` | `android` | logcat 导出（`android_clear_logcat` 属 `android-full`） |
| `android_capture_screenshot` | `android-full` | 抓取当前屏幕截图 |
| `android_push_file` / `android_pull_file` | `android-full` | 文件推送到设备 / 从设备拉取 |

### 文件系统取证

| MCP 工具 | 作用 |
|---|---|
| `android_package_fs_recipe` | 列私有目录结构 + 回拉 shared_prefs/databases/files |
| `android_runtime_file_watch_recipe` | 运行前后快照对比，输出文件变化差异清单 |

### Frida 动态插桩

| MCP 工具 | 作用 |
|---|---|
| `android_frida_ensure_server` | 部署并启动 frida-server（后台作业；超时返回 `job_id`） |
| `android_frida_install_status` | 查询部署作业状态；`ensure_server` 返回 job_id 时用它轮询 |
| `android_frida_status` | 检查 frida-server + 桌面端 Frida 连接状态 |
| `android_frida_processes` | 枚举设备进程 |
| `android_frida_template_library` | 列出可复用 Frida JS 模板 |
| `android_frida_render_template` | 渲染模板为可直接运行的 JS 源码 |
| `android_frida_run_script` | 对指定进程/包运行 Frida JS，收集 send() 消息 |

### 运行时观察

| MCP 工具 | 作用 |
|---|---|
| `android_http_observation_recipe` | HTTP/WebView/OkHttp 运行时观察（Frida + logcat） |
| `android_crypto_unpack_recipe` | **解密/去壳**：Frida 抓 Cipher/key/iv/hash/dex loader/dlopen/mmap/RegisterNatives |

### 后处理

| MCP 工具 | 作用 |
|---|---|
| `parse_android_crypto_unpack_result` | 解析 Frida JSON，提取 key/iv、crypto op、动态 dex、native loader 证据 |
| `solve_crypto_from_evidence` | 从 key/IV/input/output 自动尝试常见解密/hash/HMAC |
| `make_crypto_replay_scaffold` | 从 Frida crypto 证据生成 Python 复现脚本 |
| `postprocess_frida_crypto_result` | 一键 parse → solve → replay scaffold → buffer extract/carve |
| `extract_frida_buffers` | 从 Frida JSON data_hex 落盘二进制 buffer |
| `carve_payloads_from_dump` | 从 dump/decrypted buffer 自动 carve PE/DEX → `samples/unpacked/` |

### Native SO 静态分析（`android`）

| MCP 工具 | 作用 |
|---|---|
| `static_backend_status` | 查看本机 IDA Pro / Ghidra 静态后端可用状态 |
| `static_headless_analyze` | **推荐入口**：IDA-first + Ghidra fallback 无头分析 `.so`，导出同构 JSON 摘要 |
| `ida_headless_analyze` / `ghidra_headless_analyze` | 直接调用指定静态分析后端 |
| `ghidra_summary_*` | 查询 IDA / Ghidra 同构摘要（函数列表、单函数反编译、导入表、字符串、调用焦点） |

### APK Patch（`android-full`）

| MCP 工具 | 作用 |
|---|---|
| `patch_bytes` / `patch_pattern` | 按 offset/pattern 打补丁（自动复制到 patches 目录） |
| `copy_sample_to_patches` | 复制样本到 patches 并记 audit log |

### 知识库

APK 逆向知识库位于 `kb/apk-reverse/`，8 个分类 24 篇技术文件。先调用 `kb_router(board="apk-reverse")` 按信号定位文章，再使用对应 MCP 工具，并将运行时证据保存到 `exports/android/`、分析笔记保存到 `notes/android/`。详见 `kb/apk-reverse/README.md`。
