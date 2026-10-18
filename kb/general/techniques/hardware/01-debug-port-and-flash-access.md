---
id: "general/hardware/01-debug-port-and-flash-access"
title: "硬件调试口定位与 Flash 读取"
title_en: "Locating Debug Ports and Reading Flash"
summary: >
  从一块未知 PCB 到拿到固件：识别 UART/JTAG/SWD 调试口、确定引脚定义与波特率、
  用 openocd 连接、读取 SPI/NOR/NAND Flash、以及 chip-off 与 fault injection 的
  适用边界。核心是先用无创手段（UART 日志）确认信息量，再决定是否动硬件。
summary_en: >
  From an unknown PCB to a firmware image: identify UART/JTAG/SWD debug ports,
  determine pinout and baud rate, connect with openocd, read SPI/NOR/NAND flash,
  and understand when chip-off or fault injection is warranted. The discipline is
  to start non-invasively (UART logs) and only escalate when the yield justifies it.
board: "general"
category: "hardware"
signals:
  - "jtag"
  - "swd"
  - "uart"
  - "spi"
  - "i2c"
  - "gpio"
  - "openocd"
  - "logic analyzer"
  - "salae"
  - "flashrom"
  - "chipoff"
  - "glitching"
  - "fault injection"
  - "power analysis"
  - "em probe"
  - "pcb"
  - "schematics"
  - "debug port"
  - "test pad"
  - "boot log"
keywords:
  - "UART pinout"
  - "JTAG enumeration"
  - "SWD connect"
  - "openocd target"
  - "flashrom read"
  - "SPI flash SOIC clip"
  - "NAND chip-off"
  - "voltage glitching"
  - "secure boot bypass"
  - "logic analyzer decode"
mcp_tools:
  - "die_scan"
  - "hash_file"
  - "workspace_write_text"
  - "kb_router"
difficulty: "advanced"
tags: ["hardware", "uart", "jtag", "swd", "flash", "openocd", "glitching", "iot"]
language: "zh-CN"
last_updated: "2026-10-18"
related_articles: []
---
# 硬件调试口定位与 Flash 读取

## 场景

手上有一块设备（路由器、摄像头、NAS、工控板、车机），固件拿不到，或者拿到的是加密的。目标是拿到可分析的固件，或者拿到一个能交互的 shell。

**先明确代价**：硬件操作不可逆程度高于软件。焊接、chip-off、glitching 都可能永久损坏设备。**先用无创手段把信息榨干，再决定动不动烙铁**。

## 输入信号

| 信号 | 指向 |
|---|---|
| PCB 上有 4 个一排的过孔/焊盘 | UART（VCC/GND/TX/RX） |
| 10/14/20 pin 排针 | JTAG（ARM 常见 20 pin，MIPS 常见 14 pin） |
| 2 个焊盘 + 丝印 `SWDIO`/`SWCLK` | SWD |
| 上电后某组引脚有周期性电平跳变 | 串口输出 |
| 板上 8 脚 SOIC 芯片丝印 `25Q...` | SPI NOR Flash |
| 丝印 `29F...` / `MT29F...` | NAND Flash |
| 芯片表面被磨掉/灌胶 | 厂商刻意防调试，价值高 |

## 1. 先找 UART（成本最低，收益最高）

UART 常能直接给 boot log、U-Boot shell、甚至 root shell。优先级高于 JTAG。

### 找引脚

```text
1. 目视：4-5 个一组的过孔/焊盘，间距 2.54mm 或 1.27mm
2. 万用表通断档：
   - GND：与屏蔽罩/电源负极导通
   - VCC：3.3V 或 1.8V（上电后测，注意不要短路）
   - TX/RX：剩下两个，上电瞬间 TX 有跳变
3. 逻辑分析仪（更稳）：
   - 夹住候选引脚，上电
   - 有周期性数据突发的是 TX
```

```bash
# Saleae / sigrok 抓 UART
sigrok-cli -d saleae-logic16 --channels 0-3 --config samplerate=1m \
  --time 5s -o capture.sr
# 解码
sigrok-cli -i capture.sr -P uart:baudrate=115200:rx=D0 -A uart
```

### 常见波特率

```text
115200（最常见）
57600
38400
9600（老设备）
```

不确定时逐个试。也可以自动检测：

```bash
# 用 logic analyzer 测最短脉冲宽度反推
# 115200 -> 位宽约 8.68us
# 57600  -> 17.36us
# 9600   -> 104.2us
```

### 连接

```text
USB-TTL（3.3V 电平！不要用 5V，可能烧 SoC）
  GND -> GND
  RX  -> 设备 TX
  TX  -> 设备 RX
  VCC 不接（设备自己供电）
```

```bash
# Linux
screen /dev/ttyUSB0 115200
# 或
picocom -b 115200 /dev/ttyUSB0
# Windows
putty -serial COM3 -sercfg 115200,8,n,1
```

**关键时机**：上电瞬间就要连着，boot log 只输出一次。

### UART 能拿到什么

| 结果 | 下一步 |
|---|---|
| 只有 boot log，无输入 | 记录分区表、内核版本、启动参数 → 转 JTAG 或 flash 读取 |
| U-Boot 提示符（`hit any key to stop autoboot`） | 抢中断 → `printenv` → 可能直接 `tftpboot` / `md` 读内存 |
| 登录提示 | 试默认凭据 / 从固件里找密码 |
| 直接 root shell | 完成，转固件提取 |

U-Boot 中断后常用命令：

```text
printenv                  # 环境变量，常含分区与启动参数
md.b 0x80000000 0x100     # 读内存
sf probe 0; sf read 0x80000000 0 0x1000000   # 读 SPI flash 到内存
tftpboot 0x80000000 firmware.bin             # 通过网络加载
```

## 2. JTAG / SWD

UART 不给 shell 时才需要。

### 识别接口

```text
ARM 20-pin JTAG：标准排针，引脚定义固定
ARM 10-pin Cortex：小排针
MIPS EJTAG：14-pin，引脚定义与 ARM 不同
SWD：2 线（SWDIO + SWCLK）+ GND + 可选 SWO
```

### 找引脚（无丝印时）

```bash
# JTAGulator / 类似工具自动扫描
# 手动：用万用表找 GND，再找上拉/下拉模式
```

JTAG 引脚特征：

- TCK/TMS/TDI 通常有上拉
- TDO 通常无上拉
- TRST 可能悬空

### 连接 openocd

```bash
# 以 STM32 为例
openocd -f interface/ftdi/ft232h-module-swd.cfg \
        -f target/stm32f1x.cfg

# 通用 ARM
openocd -f interface/jlink.cfg -f target/armv7m.cfg

# 连接后
telnet localhost 4444
> halt
> flash banks
> dump_image firmware.bin 0x08000000 0x100000
```

**常见失败**：

| 现象 | 原因 |
|---|---|
| `Error: JTAG scan chain interrogation failed` | 引脚接错 / 目标未上电 / 时钟太快 |
| 能识别 IDCODE 但 halt 失败 | 目标在跑，需要先 `reset halt` |
| 读出的 flash 全 0xFF | 读保护（RDP/CRP）启用 |
| 读保护启用 | 需要 glitching 或已知的 RDP 绕过，见第 5 节 |

### SWD

```bash
openocd -f interface/cmsis-dap.cfg -f target/nrf52.cfg
```

SWD 比 JTAG 少线，但同样受读保护限制。

## 3. SPI / NOR Flash 直接读取

不需要 CPU 配合，只要 Flash 芯片可访问。

### 板上读取（SOIC 夹）

```bash
# 用 SOIC-8 测试夹 + CH341A / Bus Pirate / FT2232H
flashrom -p ch341a_spi -r firmware.bin

# 验证
flashrom -p ch341a_spi -v firmware.bin
```

**注意**：

- 板上读取时 CPU 可能同时在访问 Flash → 数据不一致。**先让设备处于复位/断电状态**（但要给 Flash 供电）
- 部分板子需要断开 CPU 的 CS 线
- 读两次比对哈希，不一致说明有竞争

```bash
flashrom -p ch341a_spi -r dump1.bin
flashrom -p ch341a_spi -r dump2.bin
sha256sum dump1.bin dump2.bin
```

### 离线读取（拆焊）

板上读取失败或数据不一致时，拆下芯片用编程器读。这是不可逆操作，先确认板子不值得保留。

### 识别芯片

```bash
# 丝印查 datasheet
# 25Q128 -> 128Mbit = 16MB SPI NOR
# 25Q64  -> 8MB
# W25Q32 -> 4MB

# flashrom 探测
flashrom -p ch341a_spi
```

## 4. NAND Flash

NAND 需要处理坏块和 ECC，比 NOR 复杂。

```bash
# 板上读取（有 U-Boot 时）
nand dump 0x0 0x8000000 nand.bin

# 离线：chip-off + NAND 编程器（如 Dediprog、Xeltek）
# 读取后需要 ECC 校正和坏块管理

# 解析
binwalk nand.bin
# 或
nanddump -f nand.bin /dev/mtd0
```

**NAND 的坑**：

- 原始 dump 含 OOB（out-of-band）区域，需要 `--ommit-bad` 或手动剥离
- 不同厂商的 ECC 布局不同，直接 `binwalk` 可能找不到文件系统
- UBI 镜像需要 `ubireader` 或 `ubiattach`

## 5. Fault Injection / Glitching

**这是最后手段**，成本高、成功率不确定、可能永久损坏设备。

### 适用场景

- Secure boot 校验无法通过软件绕过
- Flash 读保护（RDP/CRP）启用
- 需要提取芯片内的密钥

### 电压毛刺（Voltage Glitching）

```text
原理：在校验指令执行的瞬间拉低核心电压，让 CPU 跳过校验分支
工具：ChipWhisperer、自定义 MOSFET 电路、Raspberry Pi Pico
关键：毛刺的时序（相对时钟周期）和宽度
```

```python
# ChipWhisperer 简化流程
import chipwhisperer as cw

scope = cw.scope()
target = cw.target(scope)
scope.glitch.clk_src = "clkgen"
scope.glitch.output = "glitch_only"
scope.glitch.width = 10      # 毛刺宽度（% 时钟周期）
scope.glitch.offset = 40     # 相对触发点的偏移

# 扫描 offset x width 的二维空间，找成功点
for offset in range(0, 100):
    for width in range(1, 50):
        scope.glitch.offset = offset
        scope.glitch.width = width
        scope.arm()
        target.go()
        if target.is_done():
            print(f"hit: offset={offset} width={width}")
```

**现实**：扫描可能要几万次，每次几十毫秒到几秒。不是「跑个脚本就出来」。

### 电磁毛刺（EMFI）

用线圈在芯片表面产生瞬时电磁脉冲，比电压毛刺更局部化，但也更贵（ChipShouter、Proxmark 改装）。

### 边界

- 需要目标设备可反复重启（不能是一次性设备）
- 需要知道校验发生在哪个时间点（通常靠 UART log 或触发信号）
- 成功率低，且可能损坏芯片
- **没有明确收益前不要做** —— 很多设备的 secure boot 是有效的

## 6. 攻击链 / 工作流

```text
拿到 PCB
  → 目视找调试口（UART 排针 / JTAG 排针 / 测试点）
  → 万用表 + 逻辑分析仪确认引脚
  → UART 接入（无创）
      ├─ 有 shell       → 完成
      ├─ 有 U-Boot      → 中断 → 读环境变量 → dump flash
      └─ 只有 boot log  → 记录分区/版本，继续
  → 板上读 SPI Flash（SOIC 夹，半无创）
      ├─ 成功          → 固件到手
      └─ 读保护        → 继续
  → JTAG/SWD
      ├─ 可 halt       → dump 内存 / flash
      └─ 读保护        → 继续
  → chip-off（不可逆）
  → glitching（最后手段，需评估收益）
  → 固件转 firmware 分析路径
```

## 7. 证据与验证闭环

**观察到的**：

- PCB 照片与调试口位置标注
- 万用表测量记录（电压、通断）
- 逻辑分析仪抓到的原始波形与解码结果
- UART boot log 全文
- `flashrom -v` 校验结果、两次 dump 的 SHA-256
- openocd 的 IDCODE 与 target 输出

**推断的**（标注待验证）：

- 「这是 UART」—— 需要抓到有效数据才算确认，仅凭 4 个焊盘不够
- 「这是 JTAG」—— 需要 IDCODE 读取成功
- 「读保护启用」—— 需要排除接线/供电问题

**未覆盖的**：

- 芯片内部的密钥提取（除非有已知攻击）
- 固件的后续分析 —— 转 `firmware` 路径
- 侧信道功耗分析（DPA/CPA）的完整流程 —— 需要大量样本和统计工具
- 板级原理图逆向（多层的 PCB 需要 X-ray）

## 8. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 固件镜像识别 | `die_scan` | dump 出来后判断容器/压缩 |
| 完整性记录 | `hash_file` | 原始 dump 与多次读取比对 |
| 证据落盘 | `workspace_write_text` | 引脚测量、boot log、openocd 输出 |
| 知识库路由 | `kb_router` | `board="general"`，信号 `uart` / `jtag` / `flashrom` |

## 9. 常见误判

| 误判 | 实际 |
|---|---|
| 看到 4 个焊盘就是 UART | 可能是 I2C、电源测试点或 LED |
| UART 用 5V 电平 | 多数 SoC 是 3.3V 或 1.8V，接错会烧 |
| 板上读 Flash 一次就够 | CPU 可能同时在访问，必须读两次比对 |
| 读到全 0xFF 是芯片坏了 | 大概率是读保护 |
| JTAG 读保护可以软件绕过 | 多数情况下不能，需要 glitching |
| glitching 跑个脚本就成功 | 需要二维参数扫描，可能几万次，且可能损坏设备 |
| secure boot 一定能绕 | 多数设备的 secure boot 是有效的，别预设结论 |
