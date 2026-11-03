# ExaPoolMCP

Exa 多账号 key 轮换 MCP 代理。对外暴露与 Exa 托管 MCP 同名同参的
`web_search_exa` / `web_fetch_exa`，另加一个 `exa_pool_status` 查看各 key 用量。

## 行为

- `strategy` 控制选 key 的方式：
  - `roundrobin`（默认）：在未冷却的 key 里选 **最久未用** 的一个，用量均摊
  - `priority`：按 `keys` 的书写顺序，前面的 key 冷却或失效后才用后面的
- `401` 该 key 停用 1h；`429` 冷却 60s；`402/403` 冷却 300s；网络错误冷却 15s
- 冷却阈值均可用环境变量覆盖，见下表
- 每次调用把 `costDollars` 记进 `usage.jsonl`，余额可直接对账
- 多个 agent 各自拉起进程时，通过文件锁共享同一份状态

## 搜索档位

`web_search_exa` 的 `search_type` 参数直通 Exa 的 `type`，默认 `auto`：

| 值 | 单价 | 场景 |
|---|---|---|
| `lite` / `instant` | $4/1k | 关键词式检索、已知站点 |
| `auto` / `fast` | $7/1k | 默认，通用 |
| `deep` / `deep-lite` | $12/1k | 难找的信息 |
| `deep-reasoning` | $15/1k | 多步推理检索 |

非法值直接返回 ERROR，不会发出请求。每次返回末尾回显 `type=`（请求档位）、
`resolved=`（Exa 实际采用档位）和本次 `cost`。

## 配置

密钥目录默认 `~/.config/exa-pool`，可用 `EXA_POOL_HOME` 覆盖：

```json
{
  "strategy": "priority",
  "keys": [
    "key-account-a",
    "key-account-b"
  ]
}
```

`strategy` 省略时为 `roundrobin`。`priority` 下把想先用完的账号放前面。

`keys.json` 每次调用都会重新读取，改完不用重启 server。

| 环境变量 | 默认 | 含义 |
|---|---|---|
| `EXA_POOL_HOME` | `~/.config/exa-pool` | 密钥与状态目录 |
| `EXA_POOL_COOLDOWN_429` | 60 | 429 冷却秒数 |
| `EXA_POOL_COOLDOWN_QUOTA` | 300 | 402/403 冷却秒数 |
| `EXA_POOL_COOLDOWN_NETWORK` | 15 | 网络错误冷却秒数 |
| `EXA_POOL_INVALID_401` | 3600 | 401 停用秒数 |
| `EXA_POOL_TIMEOUT` | 60 | HTTP 超时秒数 |

## 运行

```bash
# 校验配置
uv run --project tools/skills/mcp/ExaPoolMCP python tools/skills/mcp/ExaPoolMCP/exa_pool_mcp.py --check

# 直接打一次 search + fetch（不经过 MCP）
uv run --project tools/skills/mcp/ExaPoolMCP python tools/skills/mcp/ExaPoolMCP/exa_pool_mcp.py --self-test

# 查看各 key 用量与冷却
uv run --project tools/skills/mcp/ExaPoolMCP python tools/skills/mcp/ExaPoolMCP/exa_pool_mcp.py --status

# 作为 stdio MCP server
uv run --project tools/skills/mcp/ExaPoolMCP python tools/skills/mcp/ExaPoolMCP/exa_pool_mcp.py
```

## 在 magpie 里接入

资源库 → 添加服务器 → 运行方式「命令」：

- 名称：`exa-pool`
- 命令：`uv`
- 参数：`run --project E:\open-reverselab\tools\skills\mcp\ExaPoolMCP python E:\open-reverselab\tools\skills\mcp\ExaPoolMCP\exa_pool_mcp.py`

接入后把原来的 `exa`（托管 MCP）从这些 agent 上关掉，否则会出现两套同名工具。

## 注意

- 轮换多个账号分摊免费额度、规避限流通常违反 Exa 服务条款；仅建议用于自有付费账号的故障转移与用量分摊
- `keys.json` 含明文密钥，不要提交到仓库
