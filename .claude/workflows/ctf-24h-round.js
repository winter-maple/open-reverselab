export const meta = {
  name: 'ctf-24h-round',
  description: 'Web CTF 24h loop 的单轮有状态 workflow：初始化/读取 manifest → 执行一轮推进 → 写 checkpoint → 返回 CONTINUE/DONE/EXHAUSTED',
  phases: [
    { title: '阶段一：读取 checkpoint' },
    { title: '阶段二：单轮自动推进' },
    { title: '阶段三：Agent 攻击网推进' },
    { title: '阶段四：写回与停止判断' },
  ],
}

// ================================================================
// args 规范：
//   string             → target URL/domain
//   object.target      → 目标 URL/domain
//   object.caseName    → case 名；默认从 target 生成
//   object.manifest    → ai_manifest.json 路径；有则优先使用
//   object.caseRoot    → case 根目录，默认 cases
//   object.reportRoot  → report 根目录，默认 reports/ctf-website
//   object.maxActions  → 可选数量参数；不传/0 表示全部
//   object.maxWorkflows → 可选数量参数；不传/0 表示全部
//   object.innerIterations → 可选；每个 attack worker 内部迭代次数，不传表示迭代到收敛/状态变化
//   object.workerIds   → 可选攻击 worker allowlist
//   object.testOrigin  → 可选；CORS/客户端探测用 Origin
//   object.redirectProbeHost → 可选；Open Redirect / OAuth / Host 探测主机
//   object.ssrfProbeTargets → 可选；SSRF / 云元数据探测目标列表
//   object.credentialPairs → 可选；授权测试凭据对列表
//   object.forwardedIp → 可选；X-Forwarded-For / X-Real-IP 探测 IP
//   object.execute     → 是否执行 allowlist 动作，默认 true
//   object.stopOnExhausted → 全路径耗尽时停止，默认 true
// ================================================================

function slugify(value) {
  const slug = String(value ?? '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/[^a-zA-Z0-9._-]+/g, '-')
    .replace(/\.{2,}/g, '-')
    .replace(/^[.-]+|[.-]+$/g, '')
    .toLowerCase()
    .slice(0, 80)
    .replace(/^[.-]+|[.-]+$/g, '')
  if (!slug || slug === '.' || slug === '..') {
    return 'target'
  }
  return slug
}

function normalizeRelativeRoot(value, fallback, label) {
  const input = String(value || fallback)
  if (/[\x00-\x1f\x7f`]/.test(input)) {
    throw new Error(`ctf-24h-round received unsafe ${label}: ${value}`)
  }
  const raw = input
    .trim()
    .replace(/\\/g, '/')
    .replace(/\/+$/, '')
  if (!raw || raw.startsWith('/') || /^[A-Za-z]:/.test(raw)) {
    throw new Error(`ctf-24h-round received unsafe ${label}: ${value}`)
  }
  const parts = raw.split('/').filter(Boolean)
  if (parts.length === 0 || parts.some((p) => p === '.' || p === '..')) {
    throw new Error(`ctf-24h-round received unsafe ${label}: ${value}`)
  }
  return parts.join('/')
}

function validateSafeManifestPath(manifestPath, rootParts) {
  const input = String(manifestPath ?? '')
  if (/[\x00-\x1f\x7f`]/.test(input)) {
    return null
  }
  const raw = input.trim().replace(/\\/g, '/')
  if (!raw || raw.startsWith('/') || /^[A-Za-z]:/.test(raw)) {
    return null
  }
  const parts = raw.split('/').filter(Boolean)
  if (parts.length < rootParts.length + 2 || parts.some((p) => p === '.' || p === '..')) {
    return null
  }
  if (parts[parts.length - 1] !== 'ai_manifest.json') {
    return null
  }
  for (let i = 0; i < rootParts.length; i += 1) {
    if (parts[i] !== rootParts[i]) {
      return null
    }
  }
  return parts.join('/')
}

function resolveSafeManifest(candidate, fallbackManifest, allowedRoot) {
  const normRoot = normalizeRelativeRoot(allowedRoot, 'cases', 'caseRoot')
  const rootParts = normRoot.split('/').filter(Boolean)
  const safeFallback = validateSafeManifestPath(fallbackManifest, rootParts)
  if (!safeFallback) {
    throw new Error(
      `ctf-24h-round received unsafe manifest path outside ${normRoot}: ${fallbackManifest}`,
    )
  }
  const safeCandidate = validateSafeManifestPath(candidate, rootParts)
  return safeCandidate || safeFallback
}

const rawTarget = typeof args === 'string' ? args : args?.target || ''
if (!rawTarget) {
  throw new Error('ctf-24h-round requires args.target or string target')
}
const target = rawTarget
const safeTarget = slugify(target)
const caseRoot = normalizeRelativeRoot(typeof args === 'object' ? args?.caseRoot : '', 'cases', 'caseRoot')
const reportRoot = normalizeRelativeRoot(typeof args === 'object' ? args?.reportRoot : '', 'reports/ctf-website', 'reportRoot')
const caseName = typeof args === 'object' && args?.caseName ? slugify(args.caseName) : safeTarget
const caseDir = `${caseRoot}/${caseName}`
const rawManifest =
  typeof args === 'object' && args?.manifest
    ? args.manifest
    : `${caseDir}/ai_manifest.json`
const manifest = resolveSafeManifest(rawManifest, rawManifest, caseRoot)
function toNonNegInt(value) {
  const n = Number(value)
  return Number.isFinite(n) && n > 0 ? Math.trunc(n) : 0
}
function shellQuote(value) {
  return "'" + String(value ?? '').replace(/'/g, "'\\''") + "'"
}
const maxActions = typeof args === 'object' && args?.maxActions ? toNonNegInt(args.maxActions) : 0
const maxWorkflows = typeof args === 'object' && args?.maxWorkflows ? toNonNegInt(args.maxWorkflows) : 0
const innerIterations = typeof args === 'object' && args?.innerIterations ? toNonNegInt(args.innerIterations) : 0
const workerIds = typeof args === 'object' && args?.workerIds ? args.workerIds : []
const testOrigin = typeof args === 'object' && args?.testOrigin ? args.testOrigin : undefined
const redirectProbeHost = typeof args === 'object' && args?.redirectProbeHost ? args.redirectProbeHost : undefined
const ssrfProbeTargets = typeof args === 'object' && args?.ssrfProbeTargets ? args.ssrfProbeTargets : undefined
const credentialPairs = typeof args === 'object' && args?.credentialPairs ? args.credentialPairs : undefined
const forwardedIp = typeof args === 'object' && args?.forwardedIp ? args.forwardedIp : undefined
const execute = !(typeof args === 'object' && args?.execute === false)
const stopOnExhausted = !(typeof args === 'object' && args?.stopOnExhausted === false)

phase('阶段一：读取 checkpoint')

const checkpoint = await agent(
  `你是 Claude Code /loop 中的一轮 Web CTF controller。当前目标不是一次性跑完 24 小时，而是完成一个有界 round，写 checkpoint，然后返回明确状态。全流程无人值守，不等待人工审批；平台权限/审批由 Claude Code 或 Codex 启动参数负责。

## 输入

- Target: ${target}
- Case name: ${caseName}
- Manifest path: ${manifest}
- Case root: ${caseRoot}
- Report root: ${reportRoot}
- Max actions: ${maxActions || 'all'}
- Max attack workflows: ${maxWorkflows || 'all'}
- Inner iterations per attack worker: ${innerIterations || 'until convergence/status change'}
- Execute allowlist actions: ${execute}

## 必读

1. 读取 \`AI-USAGE.md\`
2. 读取 \`boards/ctf-website/AI-USAGE.md\`
3. 读取 \`kb/ctf-website/techniques/attack-network.md\`

## 初始化 / 恢复

如果 \`${manifest}\` 不存在：

\`\`\`bash
PY=$(command -v python 2>/dev/null || command -v python3 2>/dev/null)
"$PY" scripts/ctf-website/ctf_intake.py ${shellQuote(caseName)} --url ${shellQuote(target)} --root . --case-dir ${shellQuote(caseDir)} --case-name ${shellQuote(caseName)}
\`\`\`

该命令确保 manifest 固定为 \`${manifest}\`。如果 \`${caseRoot}/\` 下已存在对应旧 case 的 \`ai_manifest.json\`，在输出 JSON 的 manifest 字段返回该相对路径（不得跳出 \`${caseRoot}/\`）。

如果 manifest 已存在，先读取它的 \`loop_status\`、\`autopilot.last_round_id\`、\`next_actions\`、\`next_round_focus\`、\`evidence\`、\`dead_ends\`，不要从头开始。

## 输出

返回 JSON，不要 Markdown：

{
  "manifest": "<实际 manifest 路径>",
  "case": "<case>",
  "checkpoint_loaded": true,
  "loop_status": "<CONTINUE|DONE|EXHAUSTED 如果已有>",
  "last_round_id": "<如果有>",
  "known_next_actions": [],
  "known_next_round_focus": [],
  "known_dead_ends": []
}`,
  { label: 'checkpoint', phase: '阶段一：读取 checkpoint' },
)

function parseCheckpointJson(raw) {
  if (raw && typeof raw === 'object') return raw
  const text = String(raw || '').trim()
  if (!text) return {}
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
  const checkpointKeys = [
    'manifest',
    'case',
    'checkpoint_loaded',
    'loop_status',
    'last_round_id',
    'known_next_actions',
    'known_next_round_focus',
    'known_dead_ends',
  ]
  let firstObj = null
  for (const candidate of candidates) {
    try {
      const parsed = JSON.parse(candidate)
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        if (checkpointKeys.some((k) => k in parsed)) return parsed
        if (!firstObj) firstObj = parsed
      }
    } catch {
      // ignore
    }
  }
  return firstObj || {}
}

function extractLoopStatus(rawStatus) {
  const value = rawStatus && typeof rawStatus === 'object' ? rawStatus.status : rawStatus
  return String(value || '').trim().toUpperCase()
}

const VALID_LOOP_STATUSES = new Set(['CONTINUE', 'DONE', 'EXHAUSTED'])

function sanitizeCheckpointMeta(meta, safeManifest, safeCaseName) {
  const obj = meta && typeof meta === 'object' ? meta : {}
  const loopStatus = extractLoopStatus(obj.loop_status)
  return {
    manifest: safeManifest,
    case: safeCaseName,
    checkpoint_loaded: Boolean(obj.checkpoint_loaded),
    loop_status: VALID_LOOP_STATUSES.has(loopStatus) ? loopStatus : '',
    last_round_id: typeof obj.last_round_id === 'string' ? obj.last_round_id : '',
    known_next_actions: Array.isArray(obj.known_next_actions) ? obj.known_next_actions : [],
    known_next_round_focus: Array.isArray(obj.known_next_round_focus) ? obj.known_next_round_focus : [],
    known_dead_ends: Array.isArray(obj.known_dead_ends) ? obj.known_dead_ends : [],
  }
}

const checkpointMeta = parseCheckpointJson(checkpoint)
const priorLoopStatus = extractLoopStatus(checkpointMeta?.loop_status)
const effectiveManifest = resolveSafeManifest(checkpointMeta?.manifest, manifest, caseRoot)
const sanitizedCheckpointMeta = sanitizeCheckpointMeta(checkpointMeta, effectiveManifest, caseName)
if (priorLoopStatus === 'DONE' || (priorLoopStatus === 'EXHAUSTED' && stopOnExhausted)) {
  const shortCircuitFinal = [
    `STATUS: ${priorLoopStatus}`,
    `MANIFEST: ${effectiveManifest}`,
    `CASE: ${caseName}`,
    `ROUND_REPORT: (short-circuited)`,
    `REASON: manifest loop_status is already ${priorLoopStatus}`,
    `NEXT: `,
  ].join('\n')
  return {
    target,
    caseName,
    manifest: effectiveManifest,
    checkpoint: sanitizedCheckpointMeta,
    autopilot: null,
    attackRound: null,
    final: shortCircuitFinal,
  }
}

phase('阶段二：单轮自动推进')

const autopilot = await agent(
  `基于上一阶段 checkpoint，执行一轮确定性 autopilot。不要开启无限循环；只跑一轮。

## 优先命令

\`\`\`bash
PY=$(command -v python 2>/dev/null || command -v python3 2>/dev/null)
"$PY" scripts/ctf-website/ctf_autopilot.py ${shellQuote(effectiveManifest)} --max-actions ${maxActions}${execute ? ' --execute' : ''}
\`\`\`

固定使用已校验的 manifest 路径 \`${effectiveManifest}\`，禁止替换为其他路径。

## 要求

1. 命令失败时读取错误，修正依赖或参数问题后重试一次（不得改写 manifest 路径）。
2. 不要把真实请求/响应输出到最终回答；原始证据写入 \`exports/ctf-website/${caseName}/\`。
3. 总结本轮 autopilot 的 executed/planned/agent_required/error 动作。

## 输出

返回 JSON，不要 Markdown：

{
  "manifest": "${effectiveManifest}",
  "executed": [],
  "planned": [],
  "agent_required": [],
  "errors": []
}`,
  { label: 'autopilot-round', phase: '阶段二：单轮自动推进' },
)

phase('阶段三：Agent 攻击网推进')

let attackRound
try {
  attackRound = await workflow('ctf-attack-router', {
    target,
    caseName,
    manifest: effectiveManifest,
    signals: [autopilot],
    focus: [sanitizedCheckpointMeta, autopilot],
    maxWorkflows,
    innerIterations,
    workerIds,
    caseRoot,
    reportRoot,
    testOrigin,
    redirectProbeHost,
    ssrfProbeTargets,
    credentialPairs,
    forwardedIp,
    execute,
  })
} catch (error) {
  // 路由失败只降级本轮，不终止无人值守循环；错误由阶段四写入 manifest 并返回 CONTINUE。
  attackRound = {
    target,
    caseName,
    manifest: effectiveManifest,
    error: String((error && error.message) || error),
    routes: [],
    workerResults: [],
  }
}

phase('阶段四：写回与停止判断')

const final = await agent(
  `整合本轮结果并写回 manifest/notes。必须只输出一个明确 loop 状态。不要把“等待人工确认/人工审批”作为状态；无人值守执行失败时，记录证据并切换路径。

## 输入

Validated manifest: ${effectiveManifest}

Checkpoint (sanitized):
${JSON.stringify(sanitizedCheckpointMeta, null, 2)}

Autopilot:
${autopilot}

Attack round:
${JSON.stringify(attackRound, null, 2)}

## 写回要求

1. 严格读取并写回已校验的 manifest：\`${effectiveManifest}\`（禁止替换为其他路径）。
2. 合并前规范化并去重 evidence、dead_ends 和 next_round_focus；同一 claim/endpoint/parameter 的既有记录若无新证据，不重复添加或重复安排。
3. 新发现必须记录稳定 finding_id（由 target、类别、endpoint、parameter、claim 规范化生成），以及 evidence_status（hypothesis/observed/reproduced/confirmed/rejected）、confidence、evidence_refs、reproduction 和 limitations。明确区分直接观察与推断。
4. 每个 next_round_focus 必须包含 trigger、预期证据、优先级和停止条件；合并时移除本轮已被覆盖或证伪的旧 focus 条目；已有 dead_end 只有在输入或上下文发生变化时才能重开，并记录 reopen_reason。
5. 在 case 或 reports 目录写一份本轮摘要，例如 \`${reportRoot}/${caseName}/loop-round-<timestamp>.md\`。
6. 写回后严格使用上方已校验的 manifest 路径运行程序化状态判定（禁止替换路径）：
   \`\`\`bash
   PY=$(command -v python 2>/dev/null || command -v python3 2>/dev/null)
   "$PY" scripts/ctf-website/ctf_loop_status.py ${shellQuote(effectiveManifest)} --write
   \`\`\`
7. 如果 Attack round 含 \`error\` 字段（路由计划无效或全部 worker 失败），把错误写入 manifest 的 errors[]（不存在则创建）和本轮报告；路由失败不得静默丢弃，也不得据此返回 DONE 或 EXHAUSTED（除非已有证据证明目标不可达）。
8. 输出状态：
   - DONE：已拿到 flag / 已生成完整复现报告。
   - EXHAUSTED：全路径耗尽、目标长期不可达或关键依赖缺失且无替代路径。
   - CONTINUE：仍有 next_round_focus 或 pending hypotheses。
9. stopOnExhausted 当前为 ${stopOnExhausted}；如果 false，即使路径暂时耗尽也生成新的 recon/fingerprint/route-discovery 焦点并返回 CONTINUE。

## 最终输出格式

只输出以下格式，不要额外解释：

STATUS: CONTINUE|DONE|EXHAUSTED
MANIFEST: ${effectiveManifest}
CASE: ${caseName}
ROUND_REPORT: <path>
REASON: <one-line reason>
NEXT: <one-line next focus or empty>`,
  { label: 'loop-status', phase: '阶段四：写回与停止判断' },
)

return {
  target,
  caseName,
  manifest: effectiveManifest,
  checkpoint: sanitizedCheckpointMeta,
  autopilot,
  attackRound,
  final,
}
