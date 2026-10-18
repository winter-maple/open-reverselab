---
id: "general/radio/01-wireless-protocol-capture-decode"
title: "无线协议抓包与解码：BLE / Sub-GHz / LoRa / NFC"
title_en: "Wireless Protocol Capture and Decode: BLE, Sub-GHz, LoRa and NFC"
summary: >
  从一段未知无线信号到可读协议字段：频段与调制识别、硬件选型（SDR / BLE 适配器 /
  Proxmark）、抓包与解调、以及 BLE / Sub-GHz / LoRa / NFC 四类协议的实战路径。
  强调「先确认频段与调制，再谈解码」—— 直接上工具盲抓是最常见的浪费。
summary_en: >
  From an unknown wireless signal to readable protocol fields: band and modulation
  identification, hardware selection (SDR / BLE adapter / Proxmark), capture and
  demodulation, and practical paths for BLE, Sub-GHz, LoRa and NFC. The discipline
  is to confirm band and modulation before attempting decode — blind tool-first
  capture is the most common waste of time.
board: "general"
category: "radio"
signals:
  - "ble"
  - "bluetooth"
  - "zigbee"
  - "lora"
  - "lorawan"
  - "nfc"
  - "rfid"
  - "sdr"
  - "hackrf"
  - "rtl-sdr"
  - "gnuradio"
  - "gps"
  - "wifi"
  - "802.11"
  - "subghz"
  - "fsk"
  - "ask"
  - "ook"
  - "gfsk"
  - "meshtastic"
  - "wireless"
  - "rf capture"
keywords:
  - "SDR capture"
  - "RTL-SDR"
  - "HackRF"
  - "BLE advertising"
  - "GATT enumeration"
  - "Sub-GHz replay"
  - "LoRa decode"
  - "NFC mifare"
  - "Proxmark3"
  - "GNU Radio flowgraph"
  - "IQ recording"
  - "signal identification"
mcp_tools:
  - "workspace_write_text"
  - "kb_router"
difficulty: "advanced"
tags: ["radio", "sdr", "ble", "sub-ghz", "lora", "nfc", "rf"]
language: "zh-CN"
last_updated: "2026-10-18"
related_articles: []
---
# 无线协议抓包与解码：BLE / Sub-GHz / LoRa / NFC

## 场景

目标设备通过无线通信（门禁、遥控器、传感器、车钥匙、穿戴设备、工业遥测）。需要回答：它用什么协议、报文里有什么、能否重放或伪造。

**先确认频段和调制，再谈解码**。最常见的浪费是拿 RTL-SDR 盲扫一圈、录一堆 IQ 文件，然后不知道该看什么。

## 输入信号

| 信号 | 指向 |
|---|---|
| 设备标称 2.4GHz、有配对按钮 | BLE / ZigBee / 私有 2.4G |
| 遥控器、门禁、车库门、433/315MHz 天线 | Sub-GHz（ASK/OOK 为主） |
| 远距离（数公里）、低功耗传感器 | LoRa / LoRaWAN |
| 刷卡、贴一贴、13.56MHz | NFC / RFID |
| 设备有 SMA 天线口 | 可直接接 SDR |
| 芯片丝印 `nRF52` / `CC254x` | BLE SoC |
| 芯片丝印 `SX127x` / `SX126x` | LoRa 收发器 |
| 芯片丝印 `PN532` / `RC522` | NFC 前端 |

## 1. 先定频段与调制

### 常见频段

| 频段 | 典型用途 | 调制 |
|---|---|---|
| 125 kHz | 低频 RFID（门禁卡） | ASK |
| 13.56 MHz | NFC / Mifare / 公交卡 | ASK / load modulation |
| 315 / 433.92 / 868 / 915 MHz | 遥控器、传感器、智能家居 | ASK/OOK、FSK |
| 2.4 GHz | BLE、ZigBee、WiFi、私有 2.4G | GFSK、OQPSK、OFDM |
| 470 / 868 / 915 MHz | LoRa | CSS（chirp spread spectrum） |
| 1.575 GHz | GPS | BPSK |

### 用 SDR 确认

```bash
# 看频谱：先扫宽范围找能量
rtl_power -f 300M:1G:100k -g 40 -i 1 -e 30 scan.csv
# 或用 gqrx / SDR# 目视

# 找到中心频率后录 IQ
rtl_sdr -f 433920000 -s 2048000 -n 20480000 capture.iq
# HackRF（支持发射）
hackrf_transfer -r capture.iq -f 433920000 -s 2000000 -n 20000000
```

```python
# 用 numpy 看 IQ 的瞬时频率，区分 ASK 与 FSK
import numpy as np
iq = np.fromfile("capture.iq", dtype=np.complex64)
phase = np.unwrap(np.angle(iq))
inst_freq = np.diff(phase) / (2 * np.pi)

# ASK：幅度在 0 和某值之间跳变，频率恒定
# FSK：幅度恒定，频率在两个值之间跳变
print("amplitude std:", np.std(np.abs(iq)))
print("freq std:", np.std(inst_freq))
```

判据：

- 幅度跳变 + 频率稳定 → ASK/OOK
- 幅度稳定 + 频率两值跳变 → FSK（2-FSK）
- 频率连续扫变 → chirp（LoRa）

## 2. Sub-GHz（433/315/868/915）

最常见也最容易出成果。多数是 ASK/OOK，用便宜硬件就能解。

### 硬件

```text
RTL-SDR（只收）        —— 入门，带宽窄但够用
HackRF / LimeSDR       —— 收发，可重放
Flipper Zero           —— 集成 Sub-GHz，适合快速验证
Yard Stick One         —— 专用 Sub-GHz 收发
```

### 抓包与解码

```bash
# 用 rtl_433 自动识别常见协议（最省事）
rtl_433 -f 433.92M -F json

# 输出示例
# {"model":"Generic-Remote","id":12345,"cmd":1,"rssi":-12.3}
```

`rtl_433` 内置几百种协议解码器，先跑它。命中了就直接拿到字段。

没命中时用 Universal Radio Hacker（URH）：

```text
1. 录制 IQ
2. URH 自动检测调制（ASK/FSK）
3. 手动标注 preamble / sync / payload
4. 导出比特流，反推字段边界
```

### 重放

```bash
# HackRF 重放
hackrf_transfer -t capture.iq -f 433920000 -s 2000000 -a 1 -x 40
```

**边界**：

- 固定码（dip switch 遥控器）可直接重放
- 滚动码（KeeLoq 等）重放会失败 —— 需要破解算法或做中继
- 部分设备有重放窗口检测（时间戳/计数器）

## 3. BLE

### 抓包

```bash
# 用 Ubertooth / nRF Sniffer / 内置蓝牙适配器
# Linux + BlueZ
sudo hcitool lescan
sudo btmon &

# nRF Sniffer（Wireshark 插件）
# 在 Wireshark 里选 nRF Sniffer 接口，看 advertising / data 通道
```

### 枚举 GATT

```python
# 用 bleak（跨平台）
import asyncio
from bleak import BleakScanner, BleakClient

async def main():
    devices = await BleakScanner.discover()
    for d in devices:
        print(d.address, d.name)

    async with BleakClient(devices[0].address) as client:
        for svc in client.services:
            print("service:", svc.uuid)
            for ch in svc.characteristics:
                print("  char:", ch.uuid, ch.properties)

asyncio.run(main())
```

```bash
# gatttool（老工具，仍可用）
gatttool -b AA:BB:CC:DD:EE:FF -I
> connect
> primary
> characteristics
> char-read-hnd 0x0016
```

### 常见攻击面

| 面 | 表现 |
|---|---|
| 未配对可写特征 | 直接 `char-write-req` 控制设备 |
| 静态配对码 | `000000` / `123456` |
| Just Works 配对 | 无 MITM 保护，可中继 |
| 明文通信 | 抓包直接读 |
| 固件更新特征无签名 | 可推恶意固件 |

### 边界

- BLE 加密后需要配对密钥才能解密，抓包只能看元数据
- 部分设备用 LE Secure Connections，中继难度高
- iOS/Android 的 BLE 栈有额外限制，抓包建议用专用硬件

## 4. LoRa / LoRaWAN

### 抓包

```bash
# 需要 LoRa 专用硬件（SX127x / SX126x + 固件）
# 或用 HackRF + gr-lora（成本高、效果一般）

# gr-lora_sdr 解码
# GNU Radio 里加载 LoRa RX flowgraph，设置 SF / BW / CR
```

参数必须匹配，否则解不出来：

```text
SF  (spreading factor)  7-12
BW  (bandwidth)         125 / 250 / 500 kHz
CR  (coding rate)       4/5 - 4/8
sync word               0x12（公网）/ 私有值
```

### LoRaWAN 结构

```text
PHYPayload = MHDR(1) | MACPayload | MIC(4)

MACPayload = FHDR | FPort(0-1) | FRMPayload

FHDR = DevAddr(4) | FCtrl(1) | FCnt(2) | FOpts(0-15)
```

### 边界

- LoRaWAN 用 AES-128 加密（AppSKey / NwkSKey），没有密钥只能看元数据
- DevAddr 和 FCnt 是明文，可做流量分析
- 密钥可能硬编码在固件里 —— 转 firmware 路径
- 私有 LoRa（非 LoRaWAN）可能完全明文

## 5. NFC / RFID

### 硬件

```text
Proxmark3        —— 最全能，读写/嗅探/模拟
ACR122U          —— 便宜，读 Mifare
PN532            —— 模块，适合集成
Flipper Zero     —— 便携，支持多种卡
```

### 低频（125 kHz）

```bash
# Proxmark3
proxmark3 /dev/ttyACM0
> lf search          # 自动识别
> lf read            # 读原始数据
> lf sim             # 模拟
```

### 高频（13.56 MHz）

```bash
> hf search          # 识别卡类型
> hf mf autopwn      # Mifare Classic 密钥恢复（需要已知漏洞/弱密钥）
> hf mf dump         # dump 卡片
> hf mf restore      # 写回空白卡
```

### 常见卡类型

| 卡 | 安全性 |
|---|---|
| Mifare Classic 1K/4K | Crypto1 已被破解，可恢复密钥 |
| Mifare DESFire | AES/DES，需要密钥 |
| Mifare Ultralight | 无加密，可读可写 |
| EM4100（低频） | 固定 ID，可直接复制 |
| HID Prox（低频） | 固定 ID，可复制 |

### 边界

- 加密卡（DESFire EV2/EV3、CPU 卡）没有密钥无法读取内容
- 部分系统有卡片计数器/防克隆检测
- 复制门禁卡涉及物理访问权限，确认授权范围

## 6. 攻击链 / 工作流

```text
未知无线设备
  → 查芯片丝印 / 天线 / 标称频段
  → SDR 扫频确认中心频率与调制
      ├─ ASK/OOK  → rtl_433 / URH → 字段反推 → 重放
      ├─ FSK      → URH → 比特流 → 协议逆向
      ├─ GFSK 2.4G→ BLE / 私有 2.4G → 对应工具
      └─ chirp    → LoRa → 参数匹配 → 解码
  → 拿到报文
      ├─ 明文     → 字段分析 → 重放/伪造
      └─ 加密     → 找密钥（固件 / 配对过程 / 已知漏洞）
  → 固件里找密钥 → 转 firmware 路径
```

## 7. 证据与验证闭环

**观察到的**：

- 频谱截图与中心频率
- IQ 录制文件（附采样率、中心频率、增益）
- `rtl_433 -F json` 的原始输出
- BLE 的 advertising / GATT 枚举结果
- NFC 的 `hf search` / `lf search` 输出
- 重放成功/失败的对比（目标设备实际响应）

**推断的**（标注待验证）：

- 「这是 FSK」—— 需要瞬时频率图佐证，不能只看频谱
- 「这是滚动码」—— 需要两次抓包比对，看码字是否变化
- 「重放成功」—— 需要目标设备实际执行动作，不能只看信号发出

**未覆盖的**：

- 加密协议的解密（无密钥时只能看元数据）
- 物理层攻击（干扰、压制）
- 蜂窝网络（LTE/5G）—— 需要专用设备与授权
- 蓝牙的配对过程中间人（需要特定硬件与时机）

## 8. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| 证据落盘 | `workspace_write_text` | 频谱、IQ 参数、解码结果、重放记录 |
| 知识库路由 | `kb_router` | `board="general"`，信号 `ble` / `lora` / `subghz` |
| 固件里的密钥 | 转 `firmware` 路径 | 见 [`firmware`](../firmware/01-firmware-extraction-analysis.md) |

## 9. 常见误判

| 误判 | 实际 |
|---|---|
| 拿 SDR 盲扫就能抓到 | 不知道频段和调制时，录到的多半是噪声 |
| 频谱上有能量就是目标信号 | 可能是 WiFi、蓝牙、微波炉干扰 |
| 重放成功 = 协议无防护 | 可能只是该设备没有重放检测，不代表同类设备也没有 |
| BLE 能连上就能控制 | 很多特征需要配对+加密后才能写 |
| LoRa 抓不到是硬件不行 | 多半是 SF/BW/CR/sync word 不匹配 |
| Mifare 都能克隆 | Classic 可以，DESFire/CPU 卡不行 |
| 抓到密文就能解 | 没有密钥就是解不了，别把「抓到」当成「解开」 |
