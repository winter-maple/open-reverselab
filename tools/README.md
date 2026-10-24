# Tools Index

工具按平台和用途分目录存放。**本仓库不包含工具二进制文件**，每个工具需按对应 README 的说明下载安装。

## 目录结构

| 目录 | 用途 |
|---|---|
| `android/` | Android 逆向工具 (apktool, jadx, uber-apk-signer) |
| `windows/` | Windows 逆向工具 (Cutter, PE-bear, DiE, HxD, Procmon) |
| `ctf-website/` | Web CTF 工具 (Burp, sqlmap, nmap, dirsearch 等) |
| `common/` | 跨平台工具 (Ghidra, Maven) |
| `bin/` | 工具启动脚本/快捷方式 |
| `skills/` | MCP 技能和 Agent 配置 |
| `proxy_pool/` | 代理池配置 |
| `proxy-pipeline/` | 代理管道配置 |

## 安装说明

每个子目录下都有 `README.md` 说明对应工具的下载地址和安装步骤。部分工具需要 Java/Python 环境。

## 二进制存放位置（仓库外）

`tools/` 各目录只跟踪 `README.md` 等说明文件，**实体二进制不入仓库**：clone 后按各子目录 README 的说明下载安装到对应位置即可。

Windows 上如需把大体积工具放到仓库之外（例如独立的工具/数据盘），可用 NTFS junction 把 `tools/` 下的工具目录挂回仓库路径，封装器、PATH、MCP 配置均无需改动：

```powershell
python scripts/misc/setup_junctions.py --check    # 校验 junction（仓库骨架 + 本地合成的 data 条目）
python scripts/misc/setup_junctions.py --create   # 重建缺失 junction
```

- 工具/数据存储根通过环境变量 `REVERSELAB_TOOLS_ROOT`、`REVERSELAB_DATA_ROOT` 指定（或命令行 `--tools-root` / `--data-root`）
- 仓库只跟踪骨架清单 `scripts/misc/junctions_manifest.tools.json`（仅工具目录名）；data 目录条目在运行时按约定本地合成，不入库
- 细节见 `scripts/misc/README.md` 的「Junction 清单的隐私边界」
