export const meta = {
  name: 'ctf-attack-auth',
  description: 'Auth worker: JWT, OAuth/OIDC, SAML, Host Header, LDAP, session/cookie trust boundaries',
  phases: [
    { title: 'KB 路由' },
    { title: '认证攻击验证' },
    { title: '证据写回' },
  ],
}

const target = typeof args === 'string' ? args : args?.target || ''
if (!target) throw new Error('ctf-attack-auth requires args.target or string target')
const caseName = typeof args === 'object' && args?.caseName ? args.caseName : ''
const manifest = typeof args === 'object' && args?.manifest ? args.manifest : ''
if (!caseName || !manifest) throw new Error('ctf-attack-auth requires args.caseName and args.manifest')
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
const credentialPairs = parseListParam(
  typeof args === 'object' ? args?.credentialPairs : undefined,
  ['admin/admin', 'admin/123456', 'test/test', 'guest/guest'],
)
const redirectProbeHost = parseStringParam(
  typeof args === 'object' ? args?.redirectProbeHost : undefined,
  'redirect.invalid',
)
const forwardedIp = parseStringParam(
  typeof args === 'object' ? args?.forwardedIp : undefined,
  '127.0.0.1',
)
const credentialPairsText = credentialPairs.length ? credentialPairs.join(', ') : '(none)'

phase('KB 路由')
const kb = await agent(
  `为 auth 攻击读取 KB。必须运行：
\`\`\`bash
PY=$(command -v python 2>/dev/null || command -v python3 2>/dev/null)
"$PY" scripts/ctf-website/kb_router.py "jwt oauth saml host header ldap session cookie"
\`\`\`
读取 JWT 子库、OAuth/OIDC、SAML、Host Header、LDAP、session/cookie 技术文件。`,
  { label: 'auth-kb', phase: 'KB 路由' },
)

phase('认证攻击验证')
const result = await agent(
  execute
    ? `对 ${target} 做一轮认证攻击 worker。

Manifest: ${manifest}
Execute: ${execute}
Inner iterations: ${innerIterations || 'until convergence/status change'}
KB:
${kb}

Focus（历史焦点/路由假设/dead ends；先读再测，不要重复已证伪或已覆盖的测试）:
${JSON.stringify(focus, null, 2)}

任务：
0. 内部循环协议：plan → execute auth/session variant → observe response/cookie/token → mutate claim/header/redirect/session → retry。不要只试一次；未设置 innerIterations 时迭代到证据确认、路径证伪或状态变化。
1. 登录/SSO/OAuth/OIDC/SAML 端点枚举：/.well-known/openid-configuration、/oauth/authorize、/cas/login、/saml；弱口令/默认凭据验证仅使用 args.credentialPairs（当前配置：${credentialPairsText}），禁止无边界爆破。
2. JWT：alg none/confusion、kid/jku/x5u、弱密钥、claim 缺失、过长 exp、replay。
3. OAuth/OIDC：redirect_uri、state/nonce、PKCE、client_secret 泄露、open redirect chain；外部跳转探针使用 args.redirectProbeHost（当前配置：${redirectProbeHost}，如 https://${redirectProbeHost}）。
4. SAML：XML wrapping、签名验证、NameID/attribute 注入。
5. Host Header 与 IP 信任边界：password reset poisoning、X-Forwarded-Host（探针主机：${redirectProbeHost}）、vhost confusion，以及 X-Forwarded-For / X-Real-IP / X-Originating-IP / Client-IP（使用 args.forwardedIp，当前配置：${forwardedIp}）。
6. Session/cookie：HttpOnly/Secure/SameSite、Domain/Path、session fixation、logout replay。

不等待人工；需要凭据的路径记录到 next_round_focus 或 dead_ends，然后切换到可自动验证路径。
输出 JSON: evidence_added, dead_ends_added, next_round_focus, signals_seen。`
    : `对 ${target} 生成认证攻击计划与观察提示（execute=false，只规划不执行）。

Manifest: ${manifest}
Execute: false (DRY-RUN / PLAN-ONLY)
Configured credential pairs (plan only): ${credentialPairsText}
Configured redirect/Host probe host (plan only): ${redirectProbeHost}
Configured forwarded IP (plan only): ${forwardedIp}
KB:
${kb}

Focus（历史焦点/路由假设/dead ends）:
${JSON.stringify(focus, null, 2)}

硬性约束：
- 当前 execute=false，严禁向 ${target} 发送任何主动登录、JWT/OAuth/SAML 探测或认证爆破请求。
- 仅基于本地 manifest、已有证据与 KB，列出认证端点、JWT/OAuth/OIDC/SAML/Host Header/Session 检查计划与观察提示，写入 next_round_focus。

输出 JSON: {"mode":"plan_only","planned_probes":[],"evidence_added":[],"dead_ends_added":[],"next_round_focus":[],"signals_seen":[]}。`,
  { label: 'auth-run', phase: '认证攻击验证' },
)

phase('证据写回')
const summary = await agent(
  `整理 auth 结果并写独立报告 ${reportRoot}/${caseName}/attack-auth.md。
注意：不要直接修改 ${manifest}（避免并行 worker 写冲突；由上层 ctf-attack-router 统一合并写回 manifest）。

Auth result:
${result}

只输出 JSON: {"status":"CONTINUE|DONE|EXHAUSTED","report":"<path>","evidence_added":[],"dead_ends_added":[],"next_round_focus":[]}`,
  { label: 'auth-writeback', phase: '证据写回' },
)

return { target, caseName, manifest, execute, kb, result, summary }
