export const meta = {
  name: 'ctf-attack-router',
  description: 'Route Web CTF signals/focus items to concrete attack workflows and run selected workers in parallel',
  phases: [
    { title: '攻击信号路由' },
    { title: '并行攻击 worker' },
    { title: '路由汇总' },
  ],
}

// args: { target, caseName, manifest, signals?, focus?, maxWorkflows?, innerIterations?, workerIds?, reportRoot?, testOrigin?, redirectProbeHost?, ssrfProbeTargets?, credentialPairs?, forwardedIp?, execute? }
const target = typeof args === 'string' ? args : args?.target || ''
if (!target) {
  throw new Error('ctf-attack-router requires args.target or string target')
}
const caseName = typeof args === 'object' && args?.caseName ? args.caseName : ''
const manifest = typeof args === 'object' && args?.manifest ? args.manifest : ''
if (!caseName || !manifest) {
  throw new Error('ctf-attack-router requires args.caseName and args.manifest')
}
function toNonNegInt(value, fallback = 0) {
  const n = Number(value)
  return Number.isFinite(n) && n > 0 ? Math.trunc(n) : fallback
}

const BUILTIN_WORKER_IDS = [
  'recon',
  'auth',
  'injection',
  'file_ssrf',
  'client',
  'api_business',
  'cve_cloud_dos',
]
const BUILTIN_WORKER_SET = new Set(BUILTIN_WORKER_IDS)

const signals = typeof args === 'object' && args?.signals ? args.signals : []
const focus = typeof args === 'object' && args?.focus ? args.focus : []
const maxWorkflows = typeof args === 'object' && args?.maxWorkflows !== undefined ? toNonNegInt(args.maxWorkflows, 0) : 0
const innerIterations = typeof args === 'object' && args?.innerIterations !== undefined ? toNonNegInt(args.innerIterations, 0) : 0
const rawWorkerIds = typeof args === 'object' && args?.workerIds !== undefined ? args.workerIds : []
const normalizedWorkerIds = Array.isArray(rawWorkerIds)
  ? [...new Set(rawWorkerIds.map(id => String(id || '').trim().toLowerCase()).filter(id => BUILTIN_WORKER_SET.has(id)))]
  : []
if (Array.isArray(rawWorkerIds) && rawWorkerIds.length > 0 && normalizedWorkerIds.length === 0) {
  throw new Error(`ctf-attack-router received no recognized built-in workerIds (allowed: ${BUILTIN_WORKER_IDS.join(', ')})`)
}
const reportRoot = typeof args === 'object' && args?.reportRoot ? args.reportRoot : 'reports/ctf-website'
const testOrigin = typeof args === 'object' && args?.testOrigin ? args.testOrigin : undefined
const redirectProbeHost = typeof args === 'object' && args?.redirectProbeHost ? args.redirectProbeHost : undefined
const ssrfProbeTargets = typeof args === 'object' && args?.ssrfProbeTargets ? args.ssrfProbeTargets : undefined
const credentialPairs = typeof args === 'object' && args?.credentialPairs ? args.credentialPairs : undefined
const forwardedIp = typeof args === 'object' && args?.forwardedIp ? args.forwardedIp : undefined
const execute = !(typeof args === 'object' && args?.execute === false)
const allowedWorkerIds = normalizedWorkerIds.length ? normalizedWorkerIds : BUILTIN_WORKER_IDS

phase('攻击信号路由')

const routePlan = await agent(
  `你是 Web CTF 攻击 workflow 路由器。根据 manifest、signals、focus 选择本轮要跑的攻击 worker。

## Target
${target}

## Case / Manifest
- Case: ${caseName}
- Manifest: ${manifest}

## Signals
${JSON.stringify(signals, null, 2)}

## Focus
${JSON.stringify(focus, null, 2)}

## 可选 worker

${allowedWorkerIds.map(id => `- ${id}`).join('\n')}

## 路由输出契约

对每条路线都说明：触发信号/证据、选择的 worker、预计能验证的假设、预期证据类型，以及不选择相近 worker 的理由。将历史 dead ends 视为已知负面证据；只有新输入、新端点或新上下文能改变结论时才重开。优先覆盖高价值且证据充分的路线，同时为尚未覆盖的主要攻击面说明 deferred_reason。

输出 JSON，严格遵循以下结构：

{
  "routes": [
    {
      "worker": "recon",
      "trigger": "具体信号或证据引用",
      "hypothesis": "待验证假设",
      "expected_evidence": "成功时应观察到什么",
      "priority": 1,
      "reason": "为什么本轮值得执行"
    }
  ],
  "deferred": [
    { "worker": "auth", "reason": "本轮暂缓原因" }
  ],
  "kb_signals": ["sqli", "jwt"]
}

仅使用允许列表中的 worker id；routes 按 priority 从高到低排列；不要仅因 worker 可用就选择它。每条 route 的 trigger 必须能追溯到输入中的信号或历史证据。`,
  { label: 'attack-router', phase: '攻击信号路由' },
)

phase('并行攻击 worker')

function parseRoutePlan(rawPlan) {
  if (rawPlan && typeof rawPlan === 'object') return rawPlan
  const text = String(rawPlan || '').trim()
  if (!text) return null
  const candidates = []
  const seen = new Set()
  const add = (value) => {
    const trimmed = String(value || '').trim()
    if (trimmed && !seen.has(trimmed)) {
      seen.add(trimmed)
      candidates.push(trimmed)
    }
  }
  add(text.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/i, '').trim())
  const fencedJson = []
  const fencedOther = []
  const fenceRe = /```(json)?\s*([\s\S]*?)```/gi
  let fenceMatch
  while ((fenceMatch = fenceRe.exec(text)) !== null) {
    if (fenceMatch[1]) fencedJson.push(fenceMatch[2])
    else fencedOther.push(fenceMatch[2])
  }
  for (const block of [...fencedJson, ...fencedOther]) add(block)
  const topLevel = []
  const nested = []
  const openStack = []
  let inString = false
  let escaped = false
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i]
    if (inString) {
      if (escaped) escaped = false
      else if (ch === '\\') escaped = true
      else if (ch === '"') inString = false
      continue
    }
    if (ch === '"') {
      if (openStack.length > 0) inString = true
      continue
    }
    if (ch === '{') {
      openStack.push(i)
    } else if (ch === '}' && openStack.length > 0) {
      const startIdx = openStack.pop()
      const slice = text.slice(startIdx, i + 1)
      if (openStack.length === 0) topLevel.push(slice)
      else nested.push(slice)
    }
  }
  for (const block of topLevel) add(block)
  for (let i = nested.length - 1; i >= 0; i -= 1) add(nested[i])
  for (const candidate of candidates) {
    try {
      const parsed = JSON.parse(candidate)
      if (parsed && typeof parsed === 'object' && Array.isArray(parsed.routes)) return parsed
    } catch {
      // Try the next balanced JSON candidate.
    }
  }
  return null
}

const parsedRoutePlan = parseRoutePlan(routePlan)
if (!parsedRoutePlan) {
  throw new Error('ctf-attack-router received an invalid route plan; refusing to substitute an unrelated default route')
}

const priorityRank = entry => {
  const value = Number(entry.priority)
  return Number.isFinite(value) && value > 0 ? value : Number.POSITIVE_INFINITY
}
const routeEntries = parsedRoutePlan.routes
  .map((entry, index) => typeof entry === 'string'
    ? { worker: String(entry).trim().toLowerCase(), priority: index + 1, trigger: '', hypothesis: '', expected_evidence: '', reason: '' }
    : entry && typeof entry === 'object'
      ? { ...entry, worker: String(entry.worker || '').trim().toLowerCase() }
      : null)
  .filter(entry => entry && entry.worker)
  .sort((a, b) => priorityRank(a) - priorityRank(b))
const selected = [...new Set(routeEntries.map(entry => entry.worker))]
const filtered = selected.filter(route => allowedWorkerIds.includes(route))
const unknownWorkers = selected.filter(route => !allowedWorkerIds.includes(route))
if (filtered.length === 0 && selected.length > 0) {
  throw new Error(`ctf-attack-router selected no allowed workers (unknown: ${unknownWorkers.join(', ') || 'none'})`)
}
const routeCandidates = filtered
const routes = maxWorkflows > 0 ? routeCandidates.slice(0, maxWorkflows) : routeCandidates
const routeDetails = routes
  .map(route => routeEntries.find(entry => entry.worker === route))
  .filter(Boolean)
const workers = routes.map(route => async () => {
  try {
    const output = await workflow(`ctf-attack-${route}`, {
      target,
      caseName,
      manifest,
      signals,
      focus: [...focus, { route: routeDetails.find(entry => entry.worker === route) }],
      reportRoot,
      testOrigin,
      redirectProbeHost,
      ssrfProbeTargets,
      credentialPairs,
      forwardedIp,
      innerIterations,
      execute,
    })
    return { worker: route, ok: true, output }
  } catch (error) {
    return {
      worker: route,
      ok: false,
      error: String((error && error.message) || error),
    }
  }
})

const workerResults = workers.length ? await parallel(workers) : []

phase('路由汇总')

const summary = await agent(
  `汇总本轮攻击 worker 输出并写回 manifest。

## Route plan
${JSON.stringify(parsedRoutePlan, null, 2)}

## Executed routes
${JSON.stringify(routeDetails, null, 2)}

## Worker results
${JSON.stringify(workerResults, null, 2)}

## 写回要求

1. 读取 ${manifest}。
2. 将每个 worker 的 evidence 合并到 \`evidence[]\`；worker 的 findings 条目连同 evidence_status/confidence/source/reproduction/limitations 一并写入，observed/reproduced 级发现不得因不是 confirmed 而丢弃。
3. 将失败但有价值的路径合并到 \`dead_ends[]\`，保留 reopen_reason 字段。
4. 将下一轮建议合并到 \`next_round_focus[]\`，每条保留 trigger/expected_evidence/priority/stop_condition。
5. 如果本轮未执行任何 worker（routes 为空），把 Route plan 的 deferred 条目转成 next_round_focus，并返回 CONTINUE。
6. 若个别 worker 失败（\`ok: false\`），将其 \`error\` 记录到报告与 \`next_round_focus\`，不丢弃其他成功 worker 的证据。
7. 写 \`${reportRoot}/${caseName}/attack-router-round-<timestamp>.md\`。

## 输出 JSON

{
  "status": "CONTINUE|DONE|EXHAUSTED",
  "evidence_added": [],
  "dead_ends_added": [],
  "next_round_focus": [],
  "report": "<path>"
}`,
  { label: 'attack-router-summary', phase: '路由汇总' },
)

return {
  target,
  caseName,
  manifest,
  routePlan,
  routes,
  workerResults,
  summary,
}
