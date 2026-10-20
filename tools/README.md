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

## 本机：二进制存放位置（2026-10-20 起）

仓库只跟踪各工具目录下的 `README.md` 等说明文件；**实体二进制全部放在仓库外**：

```
E:\dev-tools\re-tools\        ← 实体（约 6.8 G）
├── android\                  apktool / baksmali / jadx / mobile / frida-arm64 / uber-apk-signer
├── common\                   ghidra_12.1.2_PUBLIC / go / radare2 / flatter / Il2CppDumper / maven / downloads
├── ctf-website\              burp / exploitdb / sqlmap / dirsearch / jwt_tool / tplmap / wordlists(seclists)
└── windows\                  x64dbg / Cutter / die / HxD / nmap / PE-bear / ProcessMonitor / procdump / reclass / scylla / upx
```

`tools\` 下对应 34 个目录是 **NTFS junction**，指向上述目标。因此：

- 所有封装器（`tools\bin\*.bat`）、PATH、MCP 配置、`scan-re-tools.ps1` 的路径**无需任何改动**
- `git status` 不受影响（junction 对 git 透明）
- 删除本仓库不会带走二进制；反之移动二进制只需重建 junction

核对 junction：

```powershell
Get-ChildItem 'E:\open-reverselab\tools' -Recurse -Force -Directory |
  Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } |
  ForEach-Object { '{0} -> {1}' -f $_.FullName, $_.Target }
```

> 注意：`tools\skills\`、`tools\bin\` 与 `tools\*.md` 仍是仓库内真实文件（git 跟踪），没有 junction。
> 遍历 `tools/` 时若工具跟随链接，会进入 `E:\dev-tools`；用 `-NoRecurse` 或按需处理。
