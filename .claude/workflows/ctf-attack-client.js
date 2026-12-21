export const meta = {
  name: 'ctf-attack-client',
  description: 'Client-side worker: XSS, CORS, CSP, CSRF, postMessage, WebSocket, Web Crypto, admin bot',
  phases: [
    { title: 'KB 路由' },
    { title: '客户端攻击验证' },
    { title: '证据写回' },
  ],
}

const target = typeof args === 'string' ? args : args?.target || ''
if (!target) throw new Error('ctf-attack-client requires args.target or string target')
const caseName = typeof args === 'object' && args?.caseName ? args.caseName : ''
const manifest = typeof args === 'object' && args?.manifest ? args.manifest : ''
if (!caseName || !manifest) throw new Error('ctf-attack-client requires args.caseName and args.manifest')
const reportRoot = typeof args === 'object' && args?.reportRoot ? args.reportRoot : 'reports/ctf-website'
const innerIterations = typeof args === 'object' && args?.innerIterations ? Number(args.innerIterations) : 0
const focus = typeof args === 'object' && args?.focus ? args.focus : []
const execute = args?.execute !== false
function parseStringParam(value, fallback) {
  return typeof value === 'string' && value.trim() ? value.trim() : fallback
}
const testOrigin = parseStringParam(
  typeof args === 'object' ? args?.testOrigin : undefined,
  'https://origin.invalid',
)
const redirectProbeHost = parseStringParam(
  typeof args === 'object' ? args?.redirectProbeHost : undefined,
  'redirect.invalid',
)

phase('KB 路由')
const kb = await agent(
  `为 client-side 攻击读取 KB。必须运行：
\`\`\`bash
PY=$(command -v python 2>/dev/null || command -v python3 2>/dev/null)
"$PY" scripts/ctf-website/kb_router.py "xss cors csp csrf postmessage websocket web crypto admin bot"
\`\`\`
读取 07-client、18-cors-csp-advanced。`,
  { label: 'client-kb', phase: 'KB 路由' },
)

phase('客户端攻击验证')
const result = await agent(
  execute
    ? `对 ${target} 做一轮 client worker。

Manifest: ${manifest}
Execute: ${execute}
Inner iterations: ${innerIterations || 'until convergence/status change'}
KB:
${kb}

Focus（历史焦点/路由假设/dead ends；先读再测，不要重复已证伪或已覆盖的测试）:
${JSON.stringify(focus, null, 2)}

任务：
0. 内部循环协议：plan → execute client payload/probe → observe reflection/CORS/CSP/browser sink → mutate context/encoding/event/source → retry。不要只试一次；未设置 innerIterations 时迭代到证据确认、路径证伪或状态变化。
1. Reflected/DOM/stored XSS：上下文识别、payload 编码、CSP 影响。
2. CORS：使用 args.testOrigin（当前配置：${testOrigin}）、子域伪造（使用 args.redirectProbeHost：https://<target-host>.${redirectProbeHost}）及 null origin 检测 Origin 反射、ACAC 与 Vary。
3. CSP：nonce/hash、unsafe-inline、JSONP/script gadget、base-uri/form-action。
4. CSRF：敏感 POST 是否缺 token/SameSite，结合 XSS/CORS。
5. postMessage：以 ${testOrigin} 为外部来源检查 origin check、targetOrigin、token leak。
6. WebSocket：以 Origin: ${testOrigin} 测试 CSWSH、message injection、auth token in URL。
7. Web Crypto：前端签名/加密 key、可重放 nonce、client-side trust。
8. Admin bot：XSS -> cookie/localStorage/SSRF/RCE 链。

输出 JSON: evidence_added, dead_ends_added, next_round_focus, poc_files, signals_seen。`
    : `对 ${target} 生成客户端攻击计划与观察提示（execute=false，只规划不执行）。

Manifest: ${manifest}
Execute: false (DRY-RUN / PLAN-ONLY)
Configured test origin (plan only): ${testOrigin}
Configured redirect/spoof probe host (plan only): ${redirectProbeHost}
KB:
${kb}

Focus（历史焦点/路由假设/dead ends）:
${JSON.stringify(focus, null, 2)}

硬性约束：
- 当前 execute=false，严禁向 ${target} 发送任何主动 XSS/CORS/CSP/CSRF/WebSocket 探测或 payload 请求。
- 仅基于本地 manifest、已有页面/响应头证据与 KB，生成客户端检查计划、候选 sink 与观察提示，写入 next_round_focus。

输出 JSON: {"mode":"plan_only","planned_probes":[],"evidence_added":[],"dead_ends_added":[],"next_round_focus":[],"poc_files":[],"signals_seen":[]}。`,
  { label: 'client-run', phase: '客户端攻击验证' },
)

phase('证据写回')
const summary = await agent(
  `整理 client 结果并写独立报告 ${reportRoot}/${caseName}/attack-client.md。
注意：不要直接修改 ${manifest}（避免并行 worker 写冲突；由上层 ctf-attack-router 统一合并写回 manifest）。

Client result:
${result}

只输出 JSON: {"status":"CONTINUE|DONE|EXHAUSTED","report":"<path>","evidence_added":[],"dead_ends_added":[],"next_round_focus":[]}`,
  { label: 'client-writeback', phase: '证据写回' },
)

return { target, caseName, manifest, execute, kb, result, summary }
