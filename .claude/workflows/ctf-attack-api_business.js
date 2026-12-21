export const meta = {
  name: 'ctf-attack-api_business',
  description: 'API and business-logic worker: API discovery, IDOR/BAC, mass assignment, rate limit, payment, signature',
  phases: [
    { title: 'KB 路由' },
    { title: 'API 与业务逻辑验证' },
    { title: '证据写回' },
  ],
}

const target = typeof args === 'string' ? args : args?.target || ''
if (!target) throw new Error('ctf-attack-api_business requires args.target or string target')
const caseName = typeof args === 'object' && args?.caseName ? args.caseName : ''
const manifest = typeof args === 'object' && args?.manifest ? args.manifest : ''
if (!caseName || !manifest) throw new Error('ctf-attack-api_business requires args.caseName and args.manifest')
const reportRoot = typeof args === 'object' && args?.reportRoot ? args.reportRoot : 'reports/ctf-website'
const innerIterations = typeof args === 'object' && args?.innerIterations ? Number(args.innerIterations) : 0
const focus = typeof args === 'object' && args?.focus ? args.focus : []
const execute = args?.execute !== false
function parseStringParam(value, fallback) {
  return typeof value === 'string' && value.trim() ? value.trim() : fallback
}
function parseListParam(value, fallback) {
  if (Array.isArray(value)) {
    return value.map(v => String(v ?? '').trim()).filter(Boolean)
  }
  if (typeof value === 'string' && value.trim()) {
    return value.split(/[\r\n,]+/).map(v => v.trim()).filter(Boolean)
  }
  return fallback
}
const forwardedIp = parseStringParam(
  typeof args === 'object' ? args?.forwardedIp : undefined,
  '127.0.0.1',
)
const credentialPairs = parseListParam(
  typeof args === 'object' ? args?.credentialPairs : undefined,
  [],
)
const credentialPairsText = credentialPairs.length ? credentialPairs.join(', ') : '(none; rely on existing session/token evidence)'

phase('KB 路由')
const kb = await agent(
  `为 API/business 攻击读取 KB。必须运行：
\`\`\`bash
PY=$(command -v python 2>/dev/null || command -v python3 2>/dev/null)
"$PY" scripts/ctf-website/kb_router.py "api idor bac mass assignment rate limit payment signature replay nonce"
\`\`\`
读取 14-idor、15-mass-assignment、16-rate-limit、17-api-attacks、12-payment、13-signature。`,
  { label: 'api-business-kb', phase: 'KB 路由' },
)

phase('API 与业务逻辑验证')
const result = await agent(
  execute
    ? `对 ${target} 做一轮 API/business worker。

Manifest: ${manifest}
Execute: ${execute}
Inner iterations: ${innerIterations || 'until convergence/status change'}
KB:
${kb}

Focus（历史焦点/路由假设/dead ends；先读再测，不要重复已证伪或已覆盖的测试）:
${JSON.stringify(focus, null, 2)}

任务：
0. 内部循环协议：plan → execute API/business mutation → observe object/state/price/signature difference → mutate parameter/order/replay/race key → retry。不要只试一次；未设置 innerIterations 时迭代到证据确认、路径证伪或状态变化。
1. API discovery：swagger/openapi/graphql/actuator/.well-known/JS endpoints。
2. IDOR/BAC：对象 ID、订单 ID、用户 ID、文件 ID、horizontal/vertical access；如需多账号对比，仅使用 args.credentialPairs 提供的凭据（当前配置：${credentialPairsText}）。
3. Mass assignment：role/isAdmin/price/quota/status/user_id/order_id 字段覆盖。
4. Rate limit：登录/OTP/优惠券/兑换/抢购/搜索 API 的绕过与 key 选择；伪造来源 IP / 管理接口 IP 白名单绕过探针使用 args.forwardedIp（当前配置：${forwardedIp}，测试 X-Forwarded-For / X-Real-IP / X-Originating-IP / Client-IP）。
5. Payment：金额/币种/优惠券/回调/replay/idempotency/lost update。
6. Signature：canonicalization、alg downgrade、key leak、length extension、nonce/replay。

所有状态变更类测试要先保存 request，并用最小差异验证；证据写入 exports/notes/reports。
输出 JSON: evidence_added, dead_ends_added, next_round_focus, saved_requests, attack_chains。`
    : `对 ${target} 生成 API/business 计划与观察提示（execute=false，只规划不执行）。

Manifest: ${manifest}
Execute: false (DRY-RUN / PLAN-ONLY)
Configured forwarded IP (plan only): ${forwardedIp}
Configured credential pairs (plan only): ${credentialPairsText}
KB:
${kb}

Focus（历史焦点/路由假设/dead ends）:
${JSON.stringify(focus, null, 2)}

硬性约束：
- 当前 execute=false，严禁向 ${target} 发送任何主动攻击、fuzz、重放或状态变更请求。
- 仅基于本地 manifest、已有证据与 KB，列出 API discovery、IDOR/BAC、Mass assignment、Rate limit、Payment、Signature 的待验证假设、观察检查点、请求构造草案与停止条件，并写入 next_round_focus。

输出 JSON: {"mode":"plan_only","planned_probes":[],"evidence_added":[],"dead_ends_added":[],"next_round_focus":[],"saved_requests":[],"attack_chains":[]}。`,
  { label: 'api-business-run', phase: 'API 与业务逻辑验证' },
)

phase('证据写回')
const summary = await agent(
  `整理 API/business 结果并写独立报告 ${reportRoot}/${caseName}/attack-api-business.md。
注意：不要直接修改 ${manifest}（避免并行 worker 写冲突；由上层 ctf-attack-router 统一合并写回 manifest）。

API/business result:
${result}

只输出 JSON: {"status":"CONTINUE|DONE|EXHAUSTED","report":"<path>","evidence_added":[],"dead_ends_added":[],"next_round_focus":[]}`,
  { label: 'api-business-writeback', phase: '证据写回' },
)

return { target, caseName, manifest, execute, kb, result, summary }
