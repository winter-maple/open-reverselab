---
id: "general/firmware/01-firmware-extraction-analysis"
title: "固件提取与文件系统分析"
title_en: "Firmware Extraction and Filesystem Analysis"
summary: >
  从固件镜像到可读文件系统的完整路径：识别镜像格式（raw / trx / FIT / uImage / UBI），
  用 binwalk 与 unblob 提取，处理 squashfs / jffs2 / yaffs2 / cramfs 的挂载与解包，
  解析 U-Boot 环境变量与设备树，最后落到 rootfs 里的凭据、配置、二进制与服务。
  含加密分区与签名固件的判定与受限说明。
summary_en: >
  The full path from a firmware image to a readable filesystem: identify the container
  format (raw / trx / FIT / uImage / UBI), extract with binwalk and unblob, mount or
  unpack squashfs / jffs2 / yaffs2 / cramfs, parse U-Boot environment and device tree,
  then land on credentials, configs, binaries and services inside the rootfs. Covers
  encrypted partitions and signed firmware up to the point where they block analysis.
board: "general"
category: "firmware"
signals:
  - "firmware"
  - "固件"
  - "binwalk"
  - "unblob"
  - "uboot"
  - "u-boot"
  - "spl"
  - "bootloader"
  - "squashfs"
  - "jffs2"
  - "yaffs"
  - "cramfs"
  - "initramfs"
  - "device tree"
  - "dtb"
  - "mtd"
  - "ubi"
  - "fit image"
  - "uImage"
  - "trx"
  - "firmware extraction"
  - "rootfs"
  - "secure boot"
keywords:
  - "firmware analysis"
  - "binwalk -Me"
  - "unblob"
  - "squashfs unsquashfs"
  - "ubifs ubiattach"
  - "U-Boot environment"
  - "device tree decompile"
  - "dtc dtb"
  - "secure boot bypass"
  - "encrypted firmware"
  - "IoT rootfs"
mcp_tools:
  - "die_scan"
  - "hash_file"
  - "rizin_strings"
  - "ghidra_headless_analyze"
  - "workspace_write_text"
  - "kb_router"
difficulty: "intermediate"
tags: ["firmware", "extraction", "squashfs", "uboot", "device-tree", "iot", "secure-boot"]
language: "zh-CN"
last_updated: "2026-10-18"
related_articles: []
---
# 固件提取与文件系统分析

## 场景

拿到一个固件镜像（路由器、摄像头、NAS、IoT 设备、嵌入式工控），需要回答：里面有哪些服务、用什么凭据、有没有硬编码密钥、启动链是否可篡改。

固件分析的本质是**逐层剥容器**：镜像 → 分区 → 文件系统 → 文件 → 二进制。每一层都可能被加密或签名，遇到就停在该层，记录边界，不要假装能往下走。

## 输入信号

| 信号 | 说明 |
|---|---|
| `file` 输出 `data` / `u-boot legacy uImage` / `FIT image` | 容器格式已知 |
| `binwalk` 扫出多个 `squashfs` / `jffs2` 签名 | 多分区镜像 |
| 镜像开头有 `hsqs` / `sqsh` | squashfs（小端/大端） |
| `UBI#` 魔数 | UBI 卷管理，需 `ubiattach` |
| `D00DFEED` 或 `d00dfeed` | 设备树 FDT |
| 提取后 rootfs 全是随机字节 | 分区加密，停在判定阶段 |
| 镜像末尾有 RSA/ECDSA 签名块 | 签名校验，可能阻断改固件 |

## 1. 容器识别

```bash
file firmware.bin
binwalk firmware.bin

# unblob 对嵌套容器和截断镜像更稳，输出结构化 JSON
unblob -e extracted firmware.bin
```

`binwalk` 与 `unblob` 的差异值得记住：

| | binwalk | unblob |
|---|---|---|
| 嵌套提取 | `-Me` 递归，但常因偏移错误中断 | 有格式感知的 chunk 边界 |
| 截断/重叠 | 容易误判 | 输出 unknown chunk 而不假装成功 |
| 输出 | 文本 | JSON + 提取目录 |

两个都跑，结果不一致时以 unblob 的分块为准，再用 binwalk 的签名扫描交叉验证。

### 常见容器格式

```bash
# U-Boot legacy uImage：64 字节头 + payload
binwalk -e --dd='.*' firmware.bin
# 头部可读：magic/header crc/time/size/load/entry/os/arch/type/comp

# FIT image（uImage 的现代替代，内含设备树）
dumpimage -l fit.itb          # 列出子镜像
dumpimage -T flat_dt -p 0 -o kernel.bin fit.itb

# TRX（Broadcom 常见）
# 头部 28 字节：magic 'HDR0' + len + crc32 + flags + offsets
xxd -l 32 firmware.bin

# Android boot image（嵌入式设备也常见）
unpackbootimg -i boot.img -o boot_out/
```

## 2. 文件系统

### squashfs（只读，最常见）

```bash
# 小端
unsquashfs -d rootfs rootfs.sqsh
# 大端（MIPS 设备常见）
unsquashfs -be -d rootfs rootfs.sqsh
# 列出内容不提取
unsquashfs -l rootfs.sqsh | head -50
```

### jffs2 / yaffs2（NOR/NAND 原始转储）

```bash
# jffs2
jefferson -d out rootfs.jffs2
# 或
modprobe mtdram total_size=65536 erase_size=256
modprobe mtdblock
dd if=rootfs.jffs2 of=/dev/mtdblock0
mount -t jffs2 /dev/mtdblock0 /mnt

# yaffs2
unyaffs rootfs.yaffs2 out/
```

### cramfs

```bash
cramfsck -x out rootfs.cramfs
```

### UBI / UBIFS（NAND 卷管理）

```bash
# 需要 mtd-utils
ubinfo -a ubi.img
ubiattach -m 0 -d 0 -p /dev/mtd0
ubimkvol /dev/ubi0 -N rootfs -s 100MiB   # 仅创建场景
mount -t ubifs ubi0:rootfs /mnt
# 或离线解包
ubireader_extract_images ubi.img
ubireader_extract_files ubi.img
```

### initramfs

```bash
# 可能是 gzip/xz/zstd 压缩的 cpio
binwalk -e initramfs.bin
cd _initramfs.bin.extracted
zcat ../initramfs.bin | cpio -idmv
```

## 3. 启动链

### U-Boot 环境变量

环境变量常含启动命令、串口波特率、甚至明文凭据。

```bash
# 从固件里找
strings -n 8 firmware.bin | grep -E "bootcmd|bootargs|baudrate|ipaddr|serverip"

# 从设备上读（有串口/U-Boot shell 时）
printenv
# 环境块结构：4 字节 CRC + 数据，CRC 用 crc32(0, data, len)
```

U-Boot 环境块的位置由 `CONFIG_ENV_OFFSET` 决定，常见于 flash 的固定偏移。找到后可以用 `fw_setenv`/`fw_printenv` 解析。

### 设备树（DTB）

```bash
# 反编译
dtc -I dtb -O dts -o board.dts board.dtb

# 关注点
grep -E "model|compatible|memory|serial|ethernet|gpio|spi|i2c" board.dts
```

设备树里能读到：SoC 型号、串口寄存器地址、GPIO 分配、以太网 PHY、SPI Flash 型号。这些直接决定硬件层怎么接。

### 分区表

```bash
# 从 mtd 设备
cat /proc/mtd
# 从固件里找
strings firmware.bin | grep -E "mtdparts|rootfs|kernel|bootloader"
# 常见 bootargs 形式
# mtdparts=spi0.0:256k(u-boot),64k(u-boot-env),4m(kernel),-(rootfs)
```

## 4. rootfs 里找什么

```bash
ROOT=rootfs

# 凭据与配置
grep -rIl "password\|passwd\|secret\|api_key\|token" $ROOT/etc 2>/dev/null
cat $ROOT/etc/passwd $ROOT/etc/shadow 2>/dev/null
find $ROOT -name "*.conf" -o -name "*.cfg" -o -name "*.ini" | head -30

# 硬编码密钥
grep -rIn "BEGIN.*PRIVATE KEY" $ROOT 2>/dev/null
grep -rIn "AKIA[0-9A-Z]\{16\}" $ROOT 2>/dev/null

# 启动服务与脚本
cat $ROOT/etc/inittab $ROOT/etc/init.d/* 2>/dev/null | head -60
find $ROOT/etc -name "rc*.d" -o -name "systemd" -type d

# 网络后门 / 远程管理
grep -rIn "telnetd\|dropbear\|nc -l\|/dev/tcp" $ROOT 2>/dev/null

# 自研二进制
find $ROOT/usr/sbin $ROOT/usr/bin $ROOT/bin -type f -exec file {} \; | grep ELF
```

拿到自研二进制后转 [`pe-reverse`](../../../pe-reverse/README.md) 的静态分析路径，或直接 `ghidra_headless_analyze`。

## 5. 加密与签名

### 加密分区

**观察到的**：提取后熵接近 8，无文件系统签名。

```bash
# 熵检测
binwalk -E firmware.bin
# 或
ent extracted/partition.bin
```

**处理**：不要猜。先找密钥来源：

- 同镜像里的明文密钥（`grep` 常见算法名与密钥长度）
- 启动脚本里传给 `cryptsetup` / `dm-crypt` 的参数
- U-Boot 环境变量里的 `cryptkey`
- 硬件安全芯片（ATECC、TPM）—— 需要硬件层，见 `hardware` 路径（待补） 路径

### 签名固件

**观察到的**：镜像尾部有 RSA/ECDSA 签名块，或启动日志有 `Verified boot failed`。

**边界**：

- 签名只校验**完整性**时，改文件系统后重算哈希可能通过（如果签名覆盖的是分区表而非内容）
- 签名覆盖内容且公钥烧在 OTP/fuse 里 —— **不可绕**，除非有硬件漏洞（glitching、voltage fault）
- 部分设备用「先签名后加密」，改任何字节都会失败

不要写「签名可绕过」这种结论，除非你真的验证过。多数 IoT 设备的 secure boot 是有效的。

## 6. 攻击链 / 工作流

```text
固件镜像
  → file + binwalk + unblob 识别容器
  → 解容器（uImage / FIT / TRX / raw）
  → 分区表（mtdparts / 固件内偏移）
  → 文件系统（squashfs / jffs2 / ubifs / cramfs）
  → 挂载或解包
      ├─ 加密？ → 找密钥来源 → 有则解密，无则记录边界
      └─ 明文 → rootfs 分析
  → 凭据 / 配置 / 服务 / 自研二进制
  → 二进制转 pe-reverse 静态分析
  → U-Boot / 设备树 → 硬件接口（UART / JTAG）
  → 报告：能做什么、不能做什么
```

## 7. 证据与验证闭环

**观察到的**：

- `file` / `binwalk` / `unblob` 的原始输出
- 各分区的偏移、大小、文件系统类型
- `unsquashfs -l` 的文件清单
- `grep` 命中的配置行与上下文
- 二进制的 SHA-256 与 `die_scan` 结果

**推断的**（标注待验证）：

- 「这个分区是加密的」—— 需要熵值 + 无文件系统签名 + 启动日志佐证
- 「这个服务有后门」—— 字符串命中不等于服务启用，要看 init 脚本
- 「secure boot 可绕」—— 未验证前不要写

**未覆盖的**：

- 硬件层（JTAG / chip-off / glitching）—— 见 `hardware` 路径
- 运行时行为（需实机或 QEMU 模拟）
- 厂商私有签名算法（未逆向签名验证逻辑前无法判断强度）
- 加密分区的密钥提取（取决于密钥存放位置，可能不可行）

## 8. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 镜像类型识别 | `die_scan` | 判断容器/压缩/加密 |
| 完整性记录 | `hash_file` | 原始镜像与提取产物 |
| 提取后字符串扫描 | `rizin_strings` | 快速找凭据/路径/URL |
| 自研二进制静态分析 | `ghidra_headless_analyze` | 转 pe-reverse 路径 |
| 证据落盘 | `workspace_write_text` | 分区表、环境变量、grep 结果 |
| 知识库路由 | `kb_router` | `board="general"`，信号 `firmware` / `binwalk` |

## 9. 常见误判

| 误判 | 实际 |
|---|---|
| binwalk 提取出目录就认为完成 | `-Me` 常在嵌套层失败，unblob 的 chunk 边界更可信 |
| 熵高就是加密 | 压缩（xz/zstd）同样熵高，看有无文件系统魔数 |
| `strings` 找到密码就是凭据 | 可能是文档、注释或已废弃配置 |
| squashfs 默认小端 | MIPS 大端设备需要 `-be` |
| 改了 rootfs 就能刷回去 | 签名/CRC 校验可能拒绝；先确认校验范围 |
| UBI 镜像能直接挂载 | 需要 `ubiattach` 到 mtd 设备，或 `ubireader` 离线解 |
