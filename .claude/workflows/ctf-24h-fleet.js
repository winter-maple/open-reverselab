export const meta = {
  name: 'ctf-24h-fleet',
  description: 'Multi-target Web CTF 24h loop orchestrator: normalize targets, shard into batches, run ctf-24h-round for each target, synthesize fleet status',
  phases: [
    { title: '阶段一：目标归一化' },
    { title: '阶段二：批量并行 round' },
    { title: '阶段三：fleet 汇总与下一轮调度' },
  ],
}

// ================================================================
// args 规范：
//   string              → 单个 target，或逗号/空白/换行分隔的多个 targets
//   object.target       → 单个 target
//   object.targets      → target 数组或分隔字符串
//   object.fleetName    → fleet 名称；未传时从 targets hash/slug 生成
//   object.caseRoot     → case 根目录，默认 cases
//   object.casePrefix   → case 前缀；默认 fleetName
//   object.reportRoot   → report 根目录，默认 reports/ctf-website
//   object.batchSize    → 可选；每轮并行目标数，不传/0 表示全部并行
//   object.maxActions   → 可选数量参数；不传/0 表示全部
//   object.maxWorkflows → 可选数量参数；不传/0 表示全部
//   object.innerIterations → 可选；每个攻击 worker 内部迭代次数，不传表示迭代到收敛/状态变化
//   object.workerIds    → 每个 target 允许的 worker 列表
//   object.testOrigin   → 可选；CORS/客户端探测用 Origin
//   object.redirectProbeHost → 可选；Open Redirect / OAuth / Host 探测主机
//   object.ssrfProbeTargets → 可选；SSRF / 云元数据探测目标列表
//   object.credentialPairs → 可选；授权测试凭据对列表
//   object.forwardedIp  → 可选；X-Forwarded-For / X-Real-IP 探测 IP
//   object.execute      → 是否执行 allowlist 动作，默认 true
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
    throw new Error(`ctf-24h-fleet received unsafe ${label}: ${value}`)
  }
  const raw = input
    .trim()
    .replace(/\\/g, '/')
    .replace(/\/+$/, '')
  if (!raw || raw.startsWith('/') || /^[A-Za-z]:/.test(raw)) {
    throw new Error(`ctf-24h-fleet received unsafe ${label}: ${value}`)
  }
  const parts = raw.split('/').filter(Boolean)
  if (parts.length === 0 || parts.some(p => p === '.' || p === '..')) {
    throw new Error(`ctf-24h-fleet received unsafe ${label}: ${value}`)
  }
  return parts.join('/')
}

function normalizeTargets(input) {
  if (Array.isArray(input)) return input.map(String).map(x => x.trim()).filter(Boolean)
  return String(input || '')
    .split(/[\s,]+/)
    .map(x => x.trim())
    .filter(Boolean)
}

const rawTargets =
  typeof args === 'string'
    ? args
    : args?.targets || args?.target || ''
const targets = [...new Set(normalizeTargets(rawTargets))]
if (targets.length === 0) {
  throw new Error('ctf-24h-fleet requires args.targets, args.target, or string targets')
}
const derivedFleetName = targets.length === 1 ? `fleet-${slugify(targets[0])}` : `fleet-${targets.length}-targets`
const fleetName = typeof args === 'object' && args?.fleetName ? slugify(args.fleetName) : derivedFleetName
const caseRoot = normalizeRelativeRoot(typeof args === 'object' ? args?.caseRoot : '', 'cases', 'caseRoot')
const casePrefix = typeof args === 'object' && args?.casePrefix ? slugify(args.casePrefix) : fleetName
const reportRoot = normalizeRelativeRoot(typeof args === 'object' ? args?.reportRoot : '', 'reports/ctf-website', 'reportRoot')
function toNonNegInt(value, fallback = 0) {
  const n = Number(value)
  return Number.isFinite(n) && n > 0 ? Math.trunc(n) : fallback
}

const batchSize = typeof args === 'object' && args?.batchSize ? toNonNegInt(args.batchSize, 0) : 0
const maxActions = typeof args === 'object' && args?.maxActions ? toNonNegInt(args.maxActions, 0) : 0
const maxWorkflows = typeof args === 'object' && args?.maxWorkflows ? toNonNegInt(args.maxWorkflows, 0) : 0
const innerIterations = typeof args === 'object' && args?.innerIterations ? toNonNegInt(args.innerIterations, 0) : 0
const workerIds = typeof args === 'object' && args?.workerIds ? args.workerIds : []
const testOrigin = typeof args === 'object' && args?.testOrigin ? args.testOrigin : undefined
const redirectProbeHost = typeof args === 'object' && args?.redirectProbeHost ? args.redirectProbeHost : undefined
const ssrfProbeTargets = typeof args === 'object' && args?.ssrfProbeTargets ? args.ssrfProbeTargets : undefined
const credentialPairs = typeof args === 'object' && args?.credentialPairs ? args.credentialPairs : undefined
const forwardedIp = typeof args === 'object' && args?.forwardedIp ? args.forwardedIp : undefined
const execute = !(typeof args === 'object' && args?.execute === false)

phase('阶段一：目标归一化')

const targetPlan = await agent(
  `你是 Web CTF fleet controller。当前 workflow 负责多个/单个网站的同轮调度，不直接攻击。

## Fleet

- Fleet name: ${fleetName}
- Case root: ${caseRoot}
- Case prefix: ${casePrefix}
- Report root: ${reportRoot}
- Batch size: ${batchSize || 'all targets'}
- Max actions per target: ${maxActions || 'all'}
- Max attack workflows per target: ${maxWorkflows || 'all'}
- Inner iterations per attack worker: ${innerIterations || 'until convergence/status change'}
- Worker allowlist: ${JSON.stringify(workerIds)}
- Execute allowlist actions: ${execute}

## Targets

${targets.map((target, index) => `${index + 1}. ${target}`).join('\n') || '(empty)'}

## 任务

1. 为每个 target 生成稳定 caseName：\`${casePrefix}-<target-slug>\`。
2. 所有 case 必须落在 \`${caseRoot}/<caseName>\`。
3. 标记明显重复、格式异常或空目标。
4. 输出 JSON：

{
  "fleet": "${fleetName}",
  "batch_size": ${batchSize},
  "targets": [
    {"target": "<target>", "caseName": "${casePrefix}-<target-slug>", "enabled": true, "reason": ""}
  ]
}`,
  { label: 'fleet-plan', phase: '阶段一：目标归一化' },
)

phase('阶段二：批量并行 round')

function dedupeCaseNames(items) {
  const used = new Set()
  return items.map(item => {
    const base = slugify(item.caseName || `${casePrefix}-${slugify(item.target)}`)
    let candidate = base
    let seq = 2
    while (used.has(candidate)) {
      const suffix = `-${seq}`
      const prefix = base.slice(0, Math.max(1, 80 - suffix.length)).replace(/[.-]+$/, '') || 'target'
      candidate = `${prefix}${suffix}`
      seq += 1
    }
    used.add(candidate)
    return { ...item, caseName: candidate }
  })
}

function parsePlannedTargets(rawPlan, defaultTargets) {
  const allowedTargets = new Set(
    (Array.isArray(defaultTargets) ? defaultTargets : [])
      .map(t => String(t || '').trim())
      .filter(Boolean),
  )
  const fallbackList = dedupeCaseNames([...allowedTargets].map(target => ({
    target,
    caseName: `${casePrefix}-${slugify(target)}`,
  })))
  const text = typeof rawPlan === 'string' ? rawPlan.trim() : JSON.stringify(rawPlan || '')
  const candidates = []
  const seenCandidates = new Set()
  const addCandidate = (value) => {
    const trimmed = String(value || '').trim()
    if (trimmed && !seenCandidates.has(trimmed)) {
      seenCandidates.add(trimmed)
      candidates.push(trimmed)
    }
  }
  const stripped = text.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/i, '').trim()
  addCandidate(stripped)
  const fencedJson = []
  const fencedOther = []
  const fenceRe = /```(json)?\s*([\s\S]*?)```/gi
  let fenceMatch
  while ((fenceMatch = fenceRe.exec(text)) !== null) {
    if (fenceMatch[1]) fencedJson.push(fenceMatch[2])
    else fencedOther.push(fenceMatch[2])
  }
  for (const block of [...fencedJson, ...fencedOther]) addCandidate(block)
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
  for (const block of topLevel) addCandidate(block)
  for (let i = nested.length - 1; i >= 0; i -= 1) addCandidate(nested[i])
  for (const candidate of candidates) {
    try {
      const parsed = JSON.parse(candidate)
      if (Array.isArray(parsed?.targets) && parsed.targets.length > 0) {
        // 严格白名单校验：禁止 LLM 漂移引入不在初始 targets 内的未授权目标
        const inScope = parsed.targets.filter(
          item => item && allowedTargets.has(String(item.target || '').trim()),
        )
        if (inScope.length > 0) {
          const seen = new Set()
          const valid = []
          for (const item of inScope) {
            if (item.enabled === false) continue
            const target = String(item.target).trim()
            if (seen.has(target)) continue
            seen.add(target)
            valid.push({
              target,
              caseName: slugify(item.caseName || `${casePrefix}-${slugify(target)}`),
            })
          }
          return dedupeCaseNames(valid)
        }
      }
    } catch {
      // fall back to deterministic list when LLM response is not strict JSON
    }
  }
  return fallbackList
}

function extractTargetStatus(outcome) {
  if (!outcome || outcome.ok === false || outcome.error) return 'ERROR'
  const finalText = typeof outcome === 'string'
    ? outcome
    : String(outcome?.output?.final ?? outcome?.final ?? '')
  const match = /^\s*STATUS:\s*(CONTINUE|DONE|EXHAUSTED)\b/im.exec(finalText)
  if (match) return match[1].toUpperCase()
  return 'CONTINUE'
}

function computeFleetStatus(outcomes) {
  const list = Array.isArray(outcomes) ? outcomes : []
  if (list.length === 0) {
    return { status: 'EXHAUSTED', counts: { CONTINUE: 0, DONE: 0, EXHAUSTED: 0, ERROR: 0 } }
  }
  const counts = { CONTINUE: 0, DONE: 0, EXHAUSTED: 0, ERROR: 0 }
  for (const entry of list) {
    const st = String(entry?.status || extractTargetStatus(entry)).toUpperCase()
    if (st in counts) {
      counts[st] += 1
    } else {
      counts.CONTINUE += 1
    }
  }
  if (counts.CONTINUE > 0) {
    return { status: 'CONTINUE', counts }
  }
  // 没有任何目标处于 CONTINUE 时必须终止，防止 DONE + EXHAUSTED 混合终止态死循环
  if (counts.DONE > 0) {
    return { status: 'DONE', counts }
  }
  return { status: 'EXHAUSTED', counts }
}

const enabledTargets = parsePlannedTargets(targetPlan, targets)

const batches = []
const effectiveBatchSize = Math.max(1, batchSize || enabledTargets.length)
for (let i = 0; i < enabledTargets.length; i += effectiveBatchSize) {
  batches.push(enabledTargets.slice(i, i + effectiveBatchSize))
}

const batchResults = []
const allOutcomes = []
for (const [batchIndex, batch] of batches.entries()) {
  phase(`阶段二：批量并行 round ${batchIndex + 1}/${batches.length}`)
  const results = await parallel(
    batch.map(item => async () => {
      try {
        const output = await workflow('ctf-24h-round', {
          target: item.target,
          caseName: item.caseName,
          manifest: `${caseRoot}/${item.caseName}/ai_manifest.json`,
          caseRoot,
          reportRoot,
          maxActions,
          maxWorkflows,
          innerIterations,
          workerIds,
          testOrigin,
          redirectProbeHost,
          ssrfProbeTargets,
          credentialPairs,
          forwardedIp,
          execute,
          stopOnExhausted: true,
        })
        return {
          target: item.target,
          caseName: item.caseName,
          ok: true,
          status: extractTargetStatus({ ok: true, output }),
          output,
        }
      } catch (error) {
        return {
          target: item.target,
          caseName: item.caseName,
          ok: false,
          status: 'ERROR',
          error: String((error && error.message) || error),
        }
      }
    }),
  )
  allOutcomes.push(...results)
  batchResults.push({ batch: batchIndex + 1, targets: batch, results })
}

const fleetSummary = computeFleetStatus(allOutcomes)

phase('阶段三：fleet 汇总与下一轮调度')

const final = await agent(
  `你是 fleet 汇总器。根据所有 target round 输出，生成 fleet-level 状态。

## Target plan

${targetPlan}

## Computed fleet status

${JSON.stringify(fleetSummary, null, 2)}

## Batch results

${JSON.stringify(batchResults, null, 2)}

## 判定

- 如果仍有任意目标处于 CONTINUE，输出 CONTINUE。
- 当没有任何目标处于 CONTINUE（即所有目标均为 DONE / EXHAUSTED / ERROR 混合或单一终止态）时，fleet 必须终止，禁止返回 CONTINUE 无限空转：
  - 只要有任意目标为 DONE，整体输出 DONE，并在报告中逐项记录各目标 DONE / EXHAUSTED / ERROR 摘要。
  - 如果全部目标均为 EXHAUSTED 或失败（无 DONE 且无 CONTINUE），输出 EXHAUSTED。
- 最终 STATUS 必须与上方程序化判定 \`${fleetSummary.status}\` 一致。

## 写回

在 \`${reportRoot}/${fleetName}/fleet-round-<timestamp>.md\` 写 fleet 汇总：

- 每个 target 的 STATUS / MANIFEST / NEXT（含单目标失败 error 摘要）
- 哪些目标下一轮继续
- 哪些目标已 DONE/EXHAUSTED/ERROR
- fleet 级下一轮 batch 建议

## 最终输出格式

只输出：

STATUS: ${fleetSummary.status}
FLEET: ${fleetName}
TARGETS: ${enabledTargets.length}
REPORT: <path>
NEXT: <one-line next batch focus>`,
  { label: 'fleet-status', phase: '阶段三：fleet 汇总与下一轮调度' },
)

return {
  fleetName,
  targets: enabledTargets,
  batchSize,
  maxActions,
  maxWorkflows,
  innerIterations,
  caseRoot,
  casePrefix,
  reportRoot,
  workerIds,
  execute,
  fleetSummary,
  batchResults,
  final,
}
