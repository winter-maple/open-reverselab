export const meta = {
  name: 'ctf-attack-cve_cloud_dos',
  description: 'CVE/cloud/supply/DoS/database worker: fingerprint-to-CVE, cloud metadata, CI/CD, Kubernetes, DoS, database chains',
  phases: [
    { title: 'KB 路由' },
    { title: 'CVE/Cloud/DoS/Database 验证' },
    { title: '证据写回' },
  ],
}

const target = typeof args === 'string' ? args : args?.target || ''
if (!target) throw new Error('ctf-attack-cve_cloud_dos requires args.target or string target')
const caseName = typeof args === 'object' && args?.caseName ? args.caseName : ''
const manifest = typeof args === 'object' && args?.manifest ? args.manifest : ''
if (!caseName || !manifest) throw new Error('ctf-attack-cve_cloud_dos requires args.caseName and args.manifest')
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
const ssrfProbeTargets = parseListParam(
  typeof args === 'object' ? args?.ssrfProbeTargets : undefined,
  [
    'http://127.0.0.1/',
    'http://localhost/',
    'http://169.254.169.254/',
  ],
)
const forwardedIp = parseStringParam(
  typeof args === 'object' ? args?.forwardedIp : undefined,
  '127.0.0.1',
)
const ssrfProbeTargetsText = ssrfProbeTargets.length ? ssrfProbeTargets.join(', ') : '(none)'

phase('KB 路由')
const kb = await agent(
  `为 CVE/cloud/supply/DoS/database 攻击读取 KB。必须运行：
\`\`\`bash
PY=$(command -v python 2>/dev/null || command -v python3 2>/dev/null)
"$PY" scripts/ctf-website/kb_router.py "cve cloud kubernetes lambda ci cd dependency confusion dos database backup config"
\`\`\`
读取 09-cve、10-cloud、11-supply-chain、22-dos、24-database。`,
  { label: 'cve-cloud-dos-kb', phase: 'KB 路由' },
)

phase('CVE/Cloud/DoS/Database 验证')
const result = await agent(
  execute
    ? `对 ${target} 做一轮 CVE/cloud/DoS/database worker。

Manifest: ${manifest}
Execute: ${execute}
Inner iterations: ${innerIterations || 'until convergence/status change'}
KB:
${kb}

Focus（历史焦点/路由假设/dead ends；先读再测，不要重复已证伪或已覆盖的测试）:
${JSON.stringify(focus, null, 2)}

任务：
0. 内部循环协议：plan → execute fingerprint/CVE/cloud/DoS/database probe → observe version/status/timing/config evidence → mutate CVE candidate/path/payload → retry。不要只试一次；未设置 innerIterations 时迭代到证据确认、路径证伪或状态变化。
1. 如果 fingerprints.json 存在，运行 fingerprint_cve_pipeline.py，生成 CVE graph/chain。
2. 对 CVE 候选做非破坏验证：版本证据、路径证据、PoC 响应差异；遇管理面板/actuator 403 时使用 args.forwardedIp（当前配置：${forwardedIp}）测试 X-Forwarded-For / X-Real-IP / Client-IP 白名单绕过。
3. Cloud：SSRF metadata、AWS/Aliyun/Tencent metadata（探针目标使用 args.ssrfProbeTargets，当前配置：${ssrfProbeTargetsText}）、K8s service account、Lambda/env、CI/CD secrets。
4. Supply chain：package name、CI workflow injection、dependency confusion 信号。
5. DoS：按 workflow 参数执行应用层/协议/资源耗尽验证，记录可利用条件和防护缺口。
6. Database：SQLi 深入、NoSQLi、配置泄露、备份/log 泄露、发卡/卡密/数据清洗链。

输出 JSON: evidence_added, dead_ends_added, next_round_focus, cve_candidates, attack_chains。`
    : `对 ${target} 生成 CVE/cloud/DoS/database 计划与观察提示（execute=false，只规划不执行）。

Manifest: ${manifest}
Execute: false (DRY-RUN / PLAN-ONLY)
Configured SSRF/cloud probe targets (plan only): ${ssrfProbeTargetsText}
Configured forwarded IP (plan only): ${forwardedIp}
KB:
${kb}

Focus（历史焦点/路由假设/dead ends）:
${JSON.stringify(focus, null, 2)}

硬性约束：
- 当前 execute=false，严禁向 ${target} 发送任何主动 CVE PoC、云元数据、DoS 或数据库探测请求（可仅读取本地 fingerprints.json 与缓存）。
- 仅基于本地 manifest、已有指纹证据与 KB，列出待验证 CVE 候选、Cloud/Supply-chain/DoS/Database 检查计划与观察提示，写入 next_round_focus。

输出 JSON: {"mode":"plan_only","planned_probes":[],"evidence_added":[],"dead_ends_added":[],"next_round_focus":[],"cve_candidates":[],"attack_chains":[]}。`,
  { label: 'cve-cloud-dos-run', phase: 'CVE/Cloud/DoS/Database 验证' },
)

phase('证据写回')
const summary = await agent(
  `整理 CVE/cloud/DoS/database 结果并写独立报告 ${reportRoot}/${caseName}/attack-cve-cloud-dos.md。
注意：不要直接修改 ${manifest}（避免并行 worker 写冲突；由上层 ctf-attack-router 统一合并写回 manifest）。

CVE/cloud/DoS/database result:
${result}

只输出 JSON: {"status":"CONTINUE|DONE|EXHAUSTED","report":"<path>","evidence_added":[],"dead_ends_added":[],"next_round_focus":[]}`,
  { label: 'cve-cloud-dos-writeback', phase: '证据写回' },
)

return { target, caseName, manifest, execute, kb, result, summary }
