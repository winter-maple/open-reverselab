---
id: "general/protocol/03-mqtt-analysis"
title: "MQTT 协议分析与 broker 探测"
title_en: "MQTT Protocol Analysis and Broker Probing"
summary: >
  MQTT 的报文结构、连接与会话语义、以及从抓包到 broker 枚举的分析路径：
  识别 CONNECT/CONNACK、匿名访问判定、topic 通配符枚举、保留消息与遗嘱消息的
  利用面、以及 TLS 与认证配置的常见错误。
summary_en: >
  MQTT packet structure, connection and session semantics, and the analysis path
  from capture to broker enumeration: identifying CONNECT/CONNACK, determining
  anonymous access, wildcard topic enumeration, retained and will message attack
  surface, and common TLS/authentication misconfigurations.
board: "general"
category: "protocol"
signals:
  - "mqtt"
  - "mqtts"
  - "mosquitto"
  - "emqx"
  - "hivemq"
  - "broker"
  - "publish subscribe"
  - "topic wildcard"
  - "retained message"
  - "will message"
  - "qos"
  - "mqtt packet"
keywords:
  - "MQTT"
  - "CONNECT"
  - "CONNACK"
  - "SUBSCRIBE"
  - "PUBLISH"
  - "mosquitto_sub"
  - "MQTT broker enumeration"
  - "topic wildcard"
  - "retained message"
  - "anonymous MQTT"
mcp_tools:
  - "http_probe"
  - "workspace_write_text"
  - "kb_router"
difficulty: "intermediate"
tags: ["mqtt", "protocol", "iot", "broker", "pubsub"]
language: "zh-CN"
last_updated: "2026-10-18"
related_articles: []
---
# MQTT 协议分析与 broker 探测

## 场景

目标是一个 IoT 系统、智能家居、工业遥测或车联网服务。设备与服务端之间走 MQTT。要回答：broker 在哪、能不能匿名连、topic 结构是什么、能读到或写入什么。

**MQTT 的核心风险不是协议本身，而是部署配置**：匿名访问、无 ACL、明文传输、topic 无隔离。协议设计上是合理的。

## 输入信号

| 信号 | 指向 |
|---|---|
| 1883 端口开放 | MQTT 明文 |
| 8883 端口开放 | MQTT over TLS |
| 8083 / 8084 | MQTT over WebSocket（明文/TLS） |
| 抓包里有 `\x10` 开头的 TCP 载荷 | CONNECT 报文 |
| 设备配置里有 `mqtt://` / `mqtts://` | 明确使用 MQTT |
| 响应里有 `MQTT` 字符串 | broker 指纹（少见，多数不回显） |

## 1. 报文结构

```text
固定头：1 字节（类型 + flags） + 剩余长度（变长编码，1-4 字节）
可变头：按类型不同
载荷：按类型不同
```

### 类型码（高 4 位）

| 值 | 类型 | 方向 |
|---|---|---|
| 1 | CONNECT | client → broker |
| 2 | CONNACK | broker → client |
| 3 | PUBLISH | 双向 |
| 4 | PUBACK | 双向 |
| 5 | PUBREC | 双向 |
| 6 | PUBREL | 双向 |
| 7 | PUBCOMP | 双向 |
| 8 | SUBSCRIBE | client → broker |
| 9 | SUBACK | broker → client |
| 10 | UNSUBSCRIBE | client → broker |
| 11 | UNSUBACK | broker → client |
| 12 | PINGREQ | client → broker |
| 13 | PINGRESP | broker → client |
| 14 | DISCONNECT | client → broker |
| 15 | AUTH（v5） | 双向 |

**判据**：TCP 载荷首字节 `0x10` = CONNECT。这是最可靠的识别方式。

### CONNECT 报文

```text
固定头：0x10 + 剩余长度
可变头：
  协议名长度(2) + "MQTT"（或 "MQIsdp" for 3.1）
  协议级别(1)：4 = v3.1.1，5 = v5
  连接标志(1)：bit1 clean session，bit2 will，bit6 password，bit7 username
  保持连接(2)
载荷：
  client id
  [will topic, will message]（若 will 标志置位）
  [username]
  [password]
```

```python
# 最小 CONNECT 解析
def parse_connect(data: bytes):
    i = 0
    ptype = data[i] >> 4
    i += 1
    # 剩余长度（变长编码）
    mult, rem = 1, 0
    while True:
        b = data[i]; i += 1
        rem += (b & 0x7F) * mult
        if not (b & 0x80): break
        mult *= 128
    proto_len = int.from_bytes(data[i:i+2], "big"); i += 2
    proto = data[i:i+proto_len].decode(); i += proto_len
    level = data[i]; i += 1
    flags = data[i]; i += 1
    keepalive = int.from_bytes(data[i:i+2], "big"); i += 2
    return {
        "type": ptype, "protocol": proto, "level": level,
        "clean_session": bool(flags & 0x02),
        "will": bool(flags & 0x04),
        "username": bool(flags & 0x80),
        "password": bool(flags & 0x40),
        "keepalive": keepalive,
    }
```

## 2. 连接与匿名访问判定

### 用 mosquitto 客户端

```bash
# 匿名连接测试
mosquitto_sub -h target -p 1883 -t '#' -v -C 10 -W 5

# 参数说明
#   -t '#'   订阅所有 topic（通配符）
#   -v       显示 topic 名
#   -C 10    收 10 条后退出
#   -W 5     5 秒超时
```

### 判据

| CONNACK 返回码 | 含义 |
|---|---|
| 0 | 连接成功（匿名或凭据有效） |
| 1 | 协议版本不支持 |
| 2 | client id 被拒 |
| 3 | 服务不可用 |
| 4 | 用户名或密码错误 |
| 5 | 未授权 |

v5 的 reason code 更细，但 0 仍然代表成功。

**只有 `mosquitto_sub` 能收到消息**才算匿名可读；仅仅 TCP 能连不算。

### 枚举 broker 类型

```bash
# 部分 broker 的 HTTP 端口会暴露信息
curl -s http://target:8083/ | head
curl -s http://target:18083/ | head   # EMQX dashboard 默认端口

# EMQX dashboard
# http://target:18083  → 默认 admin/public

# HiveMQ
# 8080 端口有控制中心
```

## 3. Topic 枚举

### 通配符

```text
+  单层通配（一个层级）
#  多层通配（必须放最后）
```

```bash
# 订阅所有
mosquitto_sub -h target -t '#' -v

# 只看第一层
mosquitto_sub -h target -t '+' -v

# 已知前缀时
mosquitto_sub -h target -t 'devices/+/status' -v
```

### 从流量里提取 topic

```bash
# 有 pcap 时
tshark -r capture.pcap -Y mqtt -T fields -e mqtt.topic | sort -u
```

### 常见 topic 结构

```text
devices/<device_id>/status
devices/<device_id>/command
sensors/<site>/<sensor>/telemetry
$SYS/broker/...          # broker 自身统计（部分 broker 开放）
```

`$SYS/#` 值得单独试 —— 它常暴露连接数、消息速率、版本。

## 4. 保留消息与遗嘱消息

### 保留消息（Retained）

broker 会保存每个 topic 的最后一条 retained 消息，新订阅者立即收到。

```bash
# 订阅时加 -v 看是否是 retained（mosquitto_sub 不直接标，但首条立即返回通常是）
mosquitto_sub -h target -t '#' -v -C 1 -W 2
```

**风险**：retained 消息可能含历史状态（最后一次开门记录、最后一次温度、设备配置），即使设备已经离线。

### 遗嘱消息（Will）

客户端异常断开时，broker 代为发布。CONNECT 时报文里带 will topic/message。

```text
利用面：
- will topic 可指向其他设备的 command topic
- will message 内容由客户端控制
```

**判据**：需要能构造 CONNECT 并异常断开，观察目标 topic 是否收到消息。

### 写入验证

```bash
# 发布一条消息
mosquitto_pub -h target -t 'devices/test/command' -m '{"cmd":"status"}'

# 观察是否有设备响应（订阅响应 topic）
mosquitto_sub -h target -t 'devices/+/response' -v
```

**边界**：能发布不等于能控制设备 —— 需要设备真的订阅了该 topic 并执行。

## 5. TLS 与认证

### 检查是否强制 TLS

```bash
# 明文端口能连 → 未强制
mosquitto_sub -h target -p 1883 -t '#' -C 1 -W 3

# TLS 端口
mosquitto_sub -h target -p 8883 --cafile ca.pem -t '#' -C 1 -W 3
```

### 常见配置错误

| 错误 | 表现 |
|---|---|
| 允许匿名 | CONNACK 返回 0，无凭据 |
| 无 ACL | 任意 topic 可读写 |
| 默认凭据 | `admin/public`、`mosquitto/mosquitto` |
| 证书不校验 | 客户端 `--insecure` 能连 |
| 明文与 TLS 并存 | 1883 未关闭 |

```bash
# 证书校验测试
openssl s_client -connect target:8883 -showcerts </dev/null 2>/dev/null | \
  openssl x509 -noout -subject -issuer -dates
```

## 6. 攻击链 / 工作流

```text
发现
  → 端口扫描 1883 / 8883 / 8083 / 8084
  → 首字节 0x10 确认 MQTT
  → mosquitto_sub 匿名测试
      ├─ CONNACK 0 → 匿名可连
      └─ CONNACK 4/5 → 需要凭据（从固件/配置里找）

枚举
  → '#' 订阅全部 topic
  → '$SYS/#' 看 broker 统计
  → 从 pcap / 固件里提取 topic 结构

验证
  → retained 消息 → 历史状态
  → publish 到 command topic → 观察设备响应
  → will 消息 → 异常断开测试

记录
  → 能读到什么、能写入什么、写入后设备是否响应
```

## 7. 证据与验证闭环

**观察到的**：

- 端口扫描结果与 banner
- CONNECT/CONNACK 的原始字节与解析结果
- `mosquitto_sub` 收到的 topic 与 payload
- retained 消息的完整内容
- publish 后设备响应的证据

**推断的**（标注待验证）：

- 「匿名可访问」—— 必须有 CONNACK 0 + 实际收到消息
- 「能控制设备」—— 必须有设备对 publish 的响应
- 「topic 结构是 `devices/<id>/...`」—— 需要多个样本佐证

**未覆盖的**：

- 桥接（broker 之间的 bridge）拓扑
- 集群模式的节点间通信
- 客户端证书（mTLS）的绕过
- 应用层 payload 的语义（需要结合设备固件）

## 8. MCP 工具映射

| 分析动作 | MCP 工具 | 说明 |
|---|---|---|
| broker HTTP 指纹 | `http_probe` | 8083 / 18083 等管理端口 |
| 证据落盘 | `workspace_write_text` | 报文解析、topic 清单、消息内容 |
| 知识库路由 | `kb_router` | `board="general"`，信号 `mqtt` |
| 固件里的凭据 | 转 `firmware` 路径 | 见 [`firmware`](../firmware/01-firmware-extraction-analysis.md) |

## 9. 常见误判

| 误判 | 实际 |
|---|---|
| 1883 端口开放就是 MQTT | 也可能是其他协议，要看首字节 `0x10` |
| TCP 能连就是匿名可访问 | 必须 CONNACK 返回 0 且收到消息 |
| 能 publish 就能控制设备 | 设备必须订阅了该 topic 并执行 |
| `#` 订阅不到消息就是没有 topic | 可能有 ACL 限制，或 topic 需要认证后可见 |
| retained 消息是实时数据 | 可能是几天前的最后状态 |
| MQTT 有加密就安全 | TLS 只保护传输，ACL 缺失仍可越权读写 |
