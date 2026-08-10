# jadx (installed binary — skeleton only)

本目录由 `scripts/misc/install_tools.ps1`（或手动解压 `../jadx.zip`）填充，不随仓库提交。

用法：

```powershell
tools\jadx\bin\jadx -d <outdir> <app.apk>
```

- 安装脚本：`scripts/misc/install_tools.ps1`
- 归档缓存：`tools/common/downloads/`（已 gitignore）
- 卸载/重装：删除本目录与 `../jadx.zip` 后重跑安装脚本
