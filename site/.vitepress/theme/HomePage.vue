<script setup lang="ts">
import { ref, computed, onBeforeUnmount } from 'vue'
import { useData, withBase } from 'vitepress'
import boards from '../boards.json'
import mcpTools from '../mcp-tools.json'
import mcpServerTools from '../mcp-server-tools.json'

interface Board {
  name: string
  zh: string
  hue: string
  blurb: string
  articles: number
  categories: number
}

interface McpTool {
  id: string
  name: string
  launch_mode: string
  ai_callable: boolean
  notes: string
}

interface McpGroup {
  board: string
  tools: McpTool[]
}

const { lang } = useData()
const isEn = computed(() => lang.value.startsWith('en'))

const boardList = boards as Record<string, Board>
const boardKeys = Object.keys(boardList)

const mcpGroups = mcpTools as McpGroup[]
const mcpBoardNames: Record<string, Record<string, string>> = {
  'ctf-website': { zh: 'CTF / Web 攻防', en: 'CTF / Web' },
  android: { zh: 'Android 逆向', en: 'Android Reversing' },
  windows: { zh: 'Windows / PE 二进制', en: 'Windows / PE' },
  common: { zh: '通用逆向工具链', en: 'Core Toolchain' },
  misc: { zh: '自动化脚本工具', en: 'Automation Scripts' },
}

const enBlurbs: Record<string, string> = {
  'ctf-website': 'JWT / SQLi / SSRF / XSS / CORS / OAuth / CVE / payment exploits — verified closed-loop attack graph.',
  'apk-reverse': 'DEX / Native / IL2CPP / Frida hooks / unpacking / crypto cracking — memory to disassembled code.',
  'pe-reverse': 'Ghidra / x64dbg / triage / IOC / YARA / patching / evasion — full binary reverse lifecycle.',
  general: 'Cryptography / protocol reversing / kernel exploitation / game cheats / firmware / SDR / AI security.',
  windows: 'Windows platform specifics: config injection / persistence / component hijacking / Native Messaging.',
}

const boardSignals: Record<string, { zh: string; en: string }> = {
  'ctf-website': { zh: '入口信号: JWT / SQLi / SSRF / CVE → 脚本打点 → 闭环验证', en: 'Signals: JWT / SQLi / SSRF / CVE → Payloads → Evidence Loop' },
  'apk-reverse': { zh: '入口信号: 加密壳 / Native / JNI → Frida Hook → 内存脱壳', en: 'Signals: Packers / Native / JNI → Frida Hook → Memory Unpack' },
  'pe-reverse': { zh: '入口信号: 异常熵值 / 反调试 → Ghidra静态 → x64dbg验证', en: 'Signals: High Entropy / Anti-Debug → Ghidra → Dynamic Breakpoints' },
  'general': { zh: '入口信号: 未知协议 / 自定义PRNG → 逆向测试桩 → 重放破解', en: 'Signals: Custom Protocols / PRNG → Test Scaffold → Crypto Replay' },
  'windows': { zh: '入口信号: 配置注入 / 持久化 / 组件劫持 / Native Messaging → Procmon → 证据闭环', en: 'Signals: Config Injection / Persistence / Hijack / Native Messaging → Procmon → Evidence' },
}

const totalArticles = Object.values(boardList).reduce((s, b) => s + b.articles, 0)
const totalTools = mcpGroups.reduce((s, g) => s + g.tools.length, 0)
const totalMcpServerTools = (mcpServerTools as unknown[]).length
const totalBoards = boardKeys.length

const activeMcpTab = ref<string>('all')
const mcpSearchQuery = ref<string>('')
const copiedCommand = ref<string | null>(null)
const activeTerminalTab = ref<'win' | 'unix' | 'agent'>('win')

const filteredMcpGroups = computed(() => {
  return mcpGroups
    .filter(g => activeMcpTab.value === 'all' || g.board === activeMcpTab.value)
    .map(g => ({
      ...g,
      tools: g.tools.filter(t => {
        const q = mcpSearchQuery.value.trim().toLowerCase()
        if (!q) return true
        return t.id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q)
      })
    }))
    .filter(g => g.tools.length > 0)
})

const selectedTool = ref<McpTool | null>(mcpGroups[0]?.tools[0] || null)
const copyAnnouncement = ref<string>('')
let announceRafId: number | null = null
let announceTimerId: ReturnType<typeof setTimeout> | null = null
let copiedResetTimerId: ReturnType<typeof setTimeout> | null = null

const clearCopyTimers = () => {
  if (announceRafId !== null && typeof cancelAnimationFrame === 'function') {
    cancelAnimationFrame(announceRafId)
    announceRafId = null
  }
  if (announceTimerId !== null) {
    clearTimeout(announceTimerId)
    announceTimerId = null
  }
  if (copiedResetTimerId !== null) {
    clearTimeout(copiedResetTimerId)
    copiedResetTimerId = null
  }
}

onBeforeUnmount(clearCopyTimers)

const scheduleCopyAnnouncement = (message: string) => {
  if (announceRafId !== null && typeof cancelAnimationFrame === 'function') {
    cancelAnimationFrame(announceRafId)
    announceRafId = null
  }
  if (announceTimerId !== null) {
    clearTimeout(announceTimerId)
    announceTimerId = null
  }
  copyAnnouncement.value = ''
  const commit = () => {
    announceTimerId = setTimeout(() => {
      announceTimerId = null
      copyAnnouncement.value = message
    }, 30)
  }
  if (typeof requestAnimationFrame === 'function') {
    announceRafId = requestAnimationFrame(() => {
      announceRafId = null
      commit()
    })
  } else {
    commit()
  }
}

const selectTool = (tool: McpTool) => {
  selectedTool.value = tool
}

const mcpTabOrder = computed(() => ['all', ...mcpGroups.map((g) => g.board)])
const terminalTabOrder: Array<'win' | 'unix' | 'agent'> = ['win', 'unix', 'agent']

const onMcpTabKeydown = (event: KeyboardEvent) => {
  const order = mcpTabOrder.value
  const idx = order.indexOf(activeMcpTab.value)
  if (idx === -1) return
  let next = idx
  if (event.key === 'ArrowRight') next = (idx + 1) % order.length
  else if (event.key === 'ArrowLeft') next = (idx - 1 + order.length) % order.length
  else if (event.key === 'Home') next = 0
  else if (event.key === 'End') next = order.length - 1
  else return
  event.preventDefault()
  activeMcpTab.value = order[next]
  const el = document.getElementById(`rl-mcp-tab-${order[next]}`)
  el?.focus()
}

const onTerminalTabKeydown = (event: KeyboardEvent) => {
  const idx = terminalTabOrder.indexOf(activeTerminalTab.value)
  if (idx === -1) return
  let next = idx
  if (event.key === 'ArrowRight') next = (idx + 1) % terminalTabOrder.length
  else if (event.key === 'ArrowLeft') next = (idx - 1 + terminalTabOrder.length) % terminalTabOrder.length
  else if (event.key === 'Home') next = 0
  else if (event.key === 'End') next = terminalTabOrder.length - 1
  else return
  event.preventDefault()
  activeTerminalTab.value = terminalTabOrder[next]
  const el = document.getElementById(`rl-term-tab-${terminalTabOrder[next]}`)
  el?.focus()
}

const copyToClipboard = async (text: string, id: string) => {
  let ok = false
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      ok = true
    }
  } catch {
    ok = false
  }
  if (!ok && typeof document !== 'undefined') {
    try {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.setAttribute('readonly', '')
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      ok = document.execCommand('copy')
      document.body.removeChild(ta)
    } catch {
      ok = false
    }
  }
  if (copiedResetTimerId !== null) {
    clearTimeout(copiedResetTimerId)
    copiedResetTimerId = null
  }
  if (ok) {
    copiedCommand.value = id
    scheduleCopyAnnouncement(
      isEn.value ? 'Command snippet copied to clipboard.' : '命令片段已复制到剪贴板。'
    )
    copiedResetTimerId = setTimeout(() => {
      copiedResetTimerId = null
      if (copiedCommand.value === id) {
        copiedCommand.value = null
      }
    }, 2000)
  } else {
    copiedCommand.value = null
    scheduleCopyAnnouncement(
      isEn.value ? 'Copy failed — select the snippet manually.' : '复制失败，请手动选中命令片段复制。'
    )
  }
}

const t = computed(() => ({
  kicker: 'REVERSELAB · GPL-3.0',
  title: isEn.value ? 'AI-Native Reverse Engineering & MCP Lab' : '开源逆向工程实验环境与自动化套件',
  tagline: isEn.value
    ? `An executable reverse-engineering lab with ${totalArticles} articles, ${totalMcpServerTools} reverse_lab_tools MCP tools, and ${totalTools} managed external tools across ${totalBoards} attack networks — from entry signals to verified evidence.`
    : `面向研究员与 AI Agent 的可执行逆向实验室：${totalArticles} 篇实战知识库、${totalMcpServerTools} 个 reverse_lab_tools MCP 工具与 ${totalTools} 个受管外部工具，覆盖 ${totalBoards} 大攻击网，从入口信号到证据闭环每步皆可执行。`,
  enterKb: isEn.value ? 'Explore Knowledge Base' : '进入实战知识库',
  mcpExplorer: isEn.value ? 'Browse MCP Tools' : '查看 MCP 工具目录',
  viewGitHub: isEn.value ? 'GitHub Repository' : 'GitHub 源码仓',
  boardsTitle: isEn.value ? `${totalBoards} Attack Networks & Analysis Boards` : `${totalBoards} 大攻击网与实战板块`,
  boardsDesc: isEn.value
    ? 'Each board forms an end-to-end attack graph: entry signals → payload execution → branch analysis → evidence validation.'
    : '每个板块构成一条完整的闭环攻击网：入口信号识别 → 自动化脚本打点 → 路径分支研判 → 证据链闭环。',
  articleUnit: isEn.value ? 'Articles' : '篇手册',
  categoryUnit: isEn.value ? 'Categories' : '类技术',
  flatBoardLabel: isEn.value ? 'Focused Topics' : '专项平铺',
  enterBoard: isEn.value ? 'Enter Board →' : '进入板块 →',
  mcpTitle: isEn.value ? 'Managed Tool Registry & Agent Router' : '受管外部工具矩阵与 Agent 路由',
  mcpDesc: isEn.value
    ? `${totalTools} external tools managed via tools/ai-tool-registry.json (invoked through scripts/misc/ai_tool.py). For the full searchable ${totalMcpServerTools}-tool reverse_lab_tools MCP directory, open the MCP Tools page.`
    : `通过 tools/ai-tool-registry.json 统一管理的 ${totalTools} 个外部工具（经 scripts/misc/ai_tool.py 路由调用）；完整的 ${totalMcpServerTools} 个 reverse_lab_tools MCP 工具目录支持按 profile 与效应过滤，详见 MCP 工具目录页。`,
  mcpSearchPlaceholder: isEn.value ? 'Filter tools by name or id...' : '过滤工具名称或标识符...',
  allTabs: isEn.value ? 'All Boards' : '全板块',
  toolInspectorTitle: isEn.value ? 'CLI Router / Tool Inspector' : 'CLI 路由与工具详情',
  startTitle: isEn.value ? 'Quickstart & Environment Setup' : '环境初始化与快速上手',
  startDesc: isEn.value
    ? 'Bootstrap your local workbench in seconds. All dependencies follow strictly audited offline recipes.'
    : '数秒完成本地实验环境初始化。工具链支持离线解包与自动化检测。',
  copyText: isEn.value ? 'Copy Snippet' : '复制命令',
  copiedText: isEn.value ? 'Copied!' : '已复制!',
  noMatchingTools: isEn.value ? 'No tools match your current filter.' : '未找到匹配当前过滤条件的工具。',
  clearFilter: isEn.value ? 'Reset filter' : '清空过滤',
  lblToolId: isEn.value ? 'TOOL ID:' : '工具 ID:',
  lblName: isEn.value ? 'NAME:' : '名称:',
  lblCallable: isEn.value ? 'CALLABLE:' : 'AI 调用:',
  lblExecMode: isEn.value ? 'EXEC MODE:' : '执行模式:',
  lblNotes: isEn.value ? 'NOTES:' : '说明:',
  callableYes: isEn.value ? 'YES (ai_tool.py ready)' : '支持（可通过 ai_tool.py 调用）',
  callableNo: isEn.value ? 'NO (manual / probe only)' : '仅探测 / 手动启动',
  cliInvocationLabel: isEn.value ? 'CLI Router Invocation (ai_tool.py):' : 'CLI 路由调用示例 (ai_tool.py):',
}))

const kbPath = (b: string) => withBase(`${isEn.value ? '/en' : ''}/kb/${b}/README`)
const mcpToolsPagePath = computed(() => withBase(isEn.value ? '/en/mcp-tools' : '/mcp-tools'))
const mcpBoardName = (board: string) => mcpBoardNames[board]?.[isEn.value ? 'en' : 'zh'] ?? board
const blurbOf = (slug: string, b: Board) => (isEn.value ? enBlurbs[slug] ?? b.blurb : b.blurb)
const signalOf = (b: string) => (isEn.value ? boardSignals[b]?.en ?? '' : boardSignals[b]?.zh ?? '')

const cliInvocationFor = (tool: McpTool): string => {
  if (tool.ai_callable) {
    return `python scripts/misc/ai_tool.py run ${tool.id} -- --help`
  }
  if (tool.launch_mode === 'gui') {
    return `# GUI tool (no-popup policy by default)\npython scripts/misc/ai_tool.py run ${tool.id} --allow-gui`
  }
  return `# Inspect entry in tools/ai-tool-registry.json\npython scripts/misc/ai_tool.py find ${tool.id}`
}

const winCommands = computed(() =>
  isEn.value
    ? `git clone https://github.com/winter-maple/open-reverselab.git
cd open-reverselab
.\\scripts\\misc\\bootstrap.ps1
.\\scripts\\misc\\install_tools.ps1 -CTF      # Install Web CTF toolchain
.\\scripts\\misc\\install_tools.ps1 -Android  # Install APK reversing toolchain
.\\scripts\\misc\\install_tools.ps1 -Windows  # Install PE analysis toolchain`
    : `git clone https://github.com/winter-maple/open-reverselab.git
cd open-reverselab
.\\scripts\\misc\\bootstrap.ps1
.\\scripts\\misc\\install_tools.ps1 -CTF      # 安装 Web CTF 工具链
.\\scripts\\misc\\install_tools.ps1 -Android  # 安装 APK 逆向工具链
.\\scripts\\misc\\install_tools.ps1 -Windows  # 安装 PE 分析工具链`
)

const unixCommands = `git clone https://github.com/winter-maple/open-reverselab.git
cd open-reverselab
bash ./scripts/misc/bootstrap.sh
python3 ./scripts/misc/lab_healthcheck.py`

const agentCommands = computed(() =>
  isEn.value
    ? `# 1. Zero-dependency walkthrough (runs 5 synthetic analysis chains in an isolated sandbox)
python scripts/misc/demo_walkthrough.py
# 2. Point project-local Codex instructions at CODEX.md (safe, keeps existing approval policy)
python scripts/misc/configure_codex_model_instructions.py
# 3. Verify the reverse_lab_tools MCP server end-to-end
uv run --project tools/skills/mcp/ReverseLabToolsMCP python scripts/misc/mcp_smoke_check.py`
    : `# 1. 零依赖体验（在隔离沙箱中跑通 5 条实战分析链路）
python scripts/misc/demo_walkthrough.py
# 2. 绑定项目级 Codex 指令到 CODEX.md（安全接入，不修改审批与沙箱策略）
python scripts/misc/configure_codex_model_instructions.py
# 3. 端到端验证 reverse_lab_tools MCP 服务
uv run --project tools/skills/mcp/ReverseLabToolsMCP python scripts/misc/mcp_smoke_check.py`
)
</script>

<template>
  <div class="rl-bench">
    <!-- Hero Section -->
    <section class="rl-hero">
      <div class="rl-hero-meta">
        <span class="rl-hero-kicker">
          <span class="rl-kicker-dot" aria-hidden="true"></span>
          {{ t.kicker }}
        </span>
      </div>
      <h1 class="rl-hero-title">{{ t.title }}</h1>
      <p class="rl-hero-tagline">{{ t.tagline }}</p>

      <div class="rl-hero-actions">
        <a class="rl-btn rl-btn-primary" :href="kbPath('ctf-website')">
          <span>{{ t.enterKb }}</span>
          <span class="rl-btn-badge">{{ totalArticles }}</span>
        </a>
        <a class="rl-btn rl-btn-secondary" :href="mcpToolsPagePath">
          <span>{{ t.mcpExplorer }}</span>
          <span class="rl-btn-badge rl-badge-accent">{{ totalMcpServerTools }}</span>
        </a>
        <a class="rl-btn rl-btn-ghost" href="https://github.com/winter-maple/open-reverselab" target="_blank" rel="noopener">
          <svg class="rl-icon" aria-hidden="true" viewBox="0 0 16 16" width="16" height="16" fill="currentColor">
            <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.013 8.013 0 0016 8c0-4.42-3.58-8-8-8z"/>
          </svg>
          <span>{{ t.viewGitHub }}</span>
        </a>
      </div>
    </section>

    <!-- Boards Matrix -->
    <section class="rl-section" aria-labelledby="boards-title">
      <div class="rl-section-header">
        <div>
          <h2 id="boards-title" class="rl-section-title">{{ t.boardsTitle }}</h2>
          <p class="rl-section-desc">{{ t.boardsDesc }}</p>
        </div>
      </div>

      <div class="rl-board-matrix">
        <a
          v-for="(b, idx) in boardKeys"
          :key="b"
          class="rl-board-cell"
          :href="kbPath(b)"
          :style="{ '--bd-hue': boardList[b].hue }"
        >
          <div class="rl-cell-top">
            <span class="rl-board-id">#0{{ idx + 1 }}</span>
            <span class="rl-board-chip">
              {{ boardList[b].name }}
            </span>
            <span class="rl-cell-enter">{{ t.enterBoard }}</span>
          </div>

          <h3 class="rl-cell-title">
            {{ boardList[b].name }}
            <span v-if="!isEn" class="rl-cell-zh">{{ boardList[b].zh }}</span>
          </h3>

          <p class="rl-cell-blurb">{{ blurbOf(b, boardList[b]) }}</p>

          <div class="rl-cell-signal">
            <svg class="rl-signal-icon" aria-hidden="true" viewBox="0 0 16 16" width="12" height="12" fill="currentColor">
              <path d="M1 8a.5.5 0 0 1 .5-.5h2a.5.5 0 0 1 .4.2l1.6 2.133 3.2-6.4a.5.5 0 0 1 .867-.04l2.4 4 1.533-1.84a.5.5 0 0 1 .767.64l-2 2.4a.5.5 0 0 1-.787.027L9.2 5.253 6.333 11a.5.5 0 0 1-.887.027L3.6 8.5H1.5A.5.5 0 0 1 1 8z"/>
            </svg>
            <span>{{ signalOf(b) }}</span>
          </div>

          <div class="rl-cell-footer">
            <div class="rl-cell-metric">
              <strong>{{ boardList[b].articles }}</strong> {{ t.articleUnit }}
            </div>
            <div v-if="boardList[b].categories > 0" class="rl-cell-metric">
              <strong>{{ boardList[b].categories }}</strong> {{ t.categoryUnit }}
            </div>
            <div v-else class="rl-cell-metric">
              {{ t.flatBoardLabel }}
            </div>
          </div>
        </a>
      </div>
    </section>

    <!-- MCP Tool Matrix & Inspector -->
    <section id="mcp-ecosystem" class="rl-section" aria-labelledby="mcp-title">
      <div class="rl-section-header">
        <div>
          <h2 id="mcp-title" class="rl-section-title">{{ t.mcpTitle }}</h2>
          <p class="rl-section-desc">{{ t.mcpDesc }}</p>
        </div>
      </div>

      <!-- Controls: Tabs + Filter -->
      <div class="rl-mcp-controls">
        <div class="rl-tabs" role="tablist" :aria-label="t.mcpTitle" @keydown="onMcpTabKeydown">
          <button
            id="rl-mcp-tab-all"
            type="button"
            class="rl-tab-btn"
            role="tab"
            aria-controls="rl-mcp-panel"
            :tabindex="activeMcpTab === 'all' ? 0 : -1"
            :aria-selected="activeMcpTab === 'all'"
            :class="{ active: activeMcpTab === 'all' }"
            @click="activeMcpTab = 'all'"
          >
            {{ t.allTabs }}
          </button>
          <button
            v-for="g in mcpGroups"
            :id="`rl-mcp-tab-${g.board}`"
            :key="g.board"
            type="button"
            class="rl-tab-btn"
            role="tab"
            aria-controls="rl-mcp-panel"
            :tabindex="activeMcpTab === g.board ? 0 : -1"
            :aria-selected="activeMcpTab === g.board"
            :class="{ active: activeMcpTab === g.board }"
            @click="activeMcpTab = g.board"
          >
            {{ mcpBoardName(g.board) }}
          </button>
        </div>

        <div class="rl-search-box">
          <input
            v-model="mcpSearchQuery"
            type="text"
            class="rl-search-input"
            :aria-label="t.mcpSearchPlaceholder"
            :placeholder="t.mcpSearchPlaceholder"
          />
        </div>
      </div>

      <!-- Split Layout: Tool Catalog + Inspector -->
      <div
        id="rl-mcp-panel"
        class="rl-mcp-workbench"
        role="tabpanel"
        :aria-labelledby="`rl-mcp-tab-${activeMcpTab}`"
      >
        <div class="rl-mcp-catalog">
          <div v-if="filteredMcpGroups.length === 0" class="rl-empty-state">
            <p>{{ t.noMatchingTools }}</p>
            <button type="button" class="rl-tab-btn" @click="mcpSearchQuery = ''; activeMcpTab = 'all'">
              {{ t.clearFilter }}
            </button>
          </div>
          <div v-for="g in filteredMcpGroups" :key="g.board" class="rl-mcp-group-block">
            <div class="rl-group-badge">{{ mcpBoardName(g.board) }} ({{ g.tools.length }})</div>
            <div class="rl-tools-wrap">
              <button
                v-for="tool in g.tools"
                :key="tool.id"
                type="button"
                class="rl-tool-pill"
                :aria-pressed="selectedTool?.id === tool.id"
                :class="{ active: selectedTool?.id === tool.id }"
                @click="selectTool(tool)"
              >
                <span class="rl-tool-mark" :class="{ 'ai-ready': tool.ai_callable }" aria-hidden="true">{{ tool.ai_callable ? '✓' : '·' }}</span>
                <span class="rl-sr-only">{{ tool.ai_callable ? (isEn ? 'AI callable' : '支持 AI 调用') : (isEn ? 'Manual' : '手动') }}</span>
                <span class="rl-tool-name">{{ tool.id }}</span>
                <span class="rl-tool-mode">{{ tool.launch_mode }}</span>
              </button>
            </div>
          </div>
        </div>

        <!-- Tool Detail / CLI Router Inspector -->
        <div class="rl-mcp-inspector">
          <div class="rl-inspector-header">
            <span class="rl-inspector-title">{{ t.toolInspectorTitle }}</span>
            <span v-if="selectedTool" class="rl-status-pill">● REGISTRY</span>
          </div>

          <div v-if="selectedTool" class="rl-inspector-body">
            <div class="rl-inspector-row">
              <span class="lbl">{{ t.lblToolId }}</span>
              <code class="val">{{ selectedTool.id }}</code>
            </div>
            <div class="rl-inspector-row">
              <span class="lbl">{{ t.lblName }}</span>
              <span class="val">{{ selectedTool.name }}</span>
            </div>
            <div class="rl-inspector-row">
              <span class="lbl">{{ t.lblCallable }}</span>
              <span class="val">{{ selectedTool.ai_callable ? t.callableYes : t.callableNo }}</span>
            </div>
            <div class="rl-inspector-row">
              <span class="lbl">{{ t.lblExecMode }}</span>
              <span class="val">{{ selectedTool.launch_mode.toUpperCase() }}</span>
            </div>
            <div v-if="selectedTool.notes" class="rl-inspector-row">
              <span class="lbl">{{ t.lblNotes }}</span>
              <span class="val">{{ selectedTool.notes }}</span>
            </div>
            <div class="rl-inspector-code">
              <div class="rl-code-label">{{ t.cliInvocationLabel }}</div>
              <pre><code>{{ cliInvocationFor(selectedTool) }}</code></pre>
            </div>
            <div class="rl-inspector-row" style="margin-top: 12px; margin-bottom: 0;">
              <a :href="mcpToolsPagePath" class="rl-cell-enter" style="margin-left: 0;">
                {{ isEn ? `View full directory & ${totalMcpServerTools} MCP tools →` : `查看完整目录与 ${totalMcpServerTools} 个 MCP 工具 →` }}
              </a>
            </div>
          </div>
        </div>
      </div>
    </section>

    <!-- Terminal Quickstart Station -->
    <section class="rl-section" aria-labelledby="start-title">
      <div class="rl-section-header">
        <div>
          <h2 id="start-title" class="rl-section-title">{{ t.startTitle }}</h2>
          <p class="rl-section-desc">{{ t.startDesc }}</p>
        </div>
      </div>

      <div class="rl-terminal-card">
        <div class="rl-terminal-header">
          <div class="rl-terminal-buttons" role="tablist" :aria-label="t.startTitle" @keydown="onTerminalTabKeydown">
            <button
              id="rl-term-tab-win"
              type="button"
              class="rl-term-tab"
              role="tab"
              aria-controls="rl-term-panel"
              :tabindex="activeTerminalTab === 'win' ? 0 : -1"
              :aria-selected="activeTerminalTab === 'win'"
              :class="{ active: activeTerminalTab === 'win' }"
              @click="activeTerminalTab = 'win'"
            >
              PowerShell (Windows)
            </button>
            <button
              id="rl-term-tab-unix"
              type="button"
              class="rl-term-tab"
              role="tab"
              aria-controls="rl-term-panel"
              :tabindex="activeTerminalTab === 'unix' ? 0 : -1"
              :aria-selected="activeTerminalTab === 'unix'"
              :class="{ active: activeTerminalTab === 'unix' }"
              @click="activeTerminalTab = 'unix'"
            >
              Bash (macOS / Linux)
            </button>
            <button
              id="rl-term-tab-agent"
              type="button"
              class="rl-term-tab"
              role="tab"
              aria-controls="rl-term-panel"
              :tabindex="activeTerminalTab === 'agent' ? 0 : -1"
              :aria-selected="activeTerminalTab === 'agent'"
              :class="{ active: activeTerminalTab === 'agent' }"
              @click="activeTerminalTab = 'agent'"
            >
              AI Agent (Codex / Claude)
            </button>
          </div>

          <button
            type="button"
            class="rl-copy-btn"
            @click="copyToClipboard(
              activeTerminalTab === 'win' ? winCommands : activeTerminalTab === 'unix' ? unixCommands : agentCommands,
              activeTerminalTab
            )"
          >
            {{ copiedCommand === activeTerminalTab ? t.copiedText : t.copyText }}
          </button>
        </div>

        <div
          id="rl-term-panel"
          class="rl-terminal-body"
          role="tabpanel"
          :aria-labelledby="`rl-term-tab-${activeTerminalTab}`"
        >
          <pre v-if="activeTerminalTab === 'win'"><code>{{ winCommands }}</code></pre>
          <pre v-else-if="activeTerminalTab === 'unix'"><code>{{ unixCommands }}</code></pre>
          <pre v-else><code>{{ agentCommands }}</code></pre>
        </div>
        <span class="rl-sr-only" role="status" aria-live="polite" aria-atomic="true">{{ copyAnnouncement }}</span>
      </div>
    </section>
  </div>
</template>

<style scoped>
.rl-bench {
  max-width: 1160px;
  margin: 0 auto;
  padding: 0 24px 80px;
}

/* Hero Section */
.rl-hero {
  padding: 40px 0 44px;
  text-align: left;
}
.rl-hero-meta {
  margin-bottom: 16px;
}
.rl-hero-kicker {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-family: var(--rl-font-mono);
  font-size: 12px;
  font-weight: 600;
  color: var(--rl-accent);
  letter-spacing: 0.04em;
  background: var(--rl-accent-soft);
  padding: 4px 10px;
  border-radius: 4px;
  border: 1px solid color-mix(in oklch, var(--rl-accent) 25%, transparent);
}
.rl-kicker-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--rl-accent);
}
.rl-hero-title {
  font-family: var(--rl-font-display);
  font-size: clamp(2.25rem, 5vw, 3.5rem);
  font-weight: 700;
  letter-spacing: -0.02em;
  line-height: 1.12;
  margin: 0 0 18px;
  color: var(--rl-ink);
  text-wrap: balance;
}
.rl-hero-tagline {
  max-width: 72ch;
  font-size: 1.0625rem;
  line-height: 1.7;
  color: var(--rl-ink-soft);
  margin-bottom: 28px;
  text-wrap: pretty;
}
.rl-hero-actions {
  display: flex;
  gap: 12px;
  flex-wrap: wrap;
}
.rl-btn {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 10px 20px;
  border-radius: 8px;
  font-weight: 600;
  font-size: 14px;
  text-decoration: none !important;
  transition: all 160ms ease-out;
}
.rl-btn-primary {
  background: var(--rl-primary);
  color: var(--rl-on-primary) !important;
  border: 1px solid var(--rl-primary);
}
.rl-btn-primary:hover {
  background: var(--rl-primary-2);
  transform: translateY(-1px);
}
.rl-btn-secondary {
  background: var(--rl-surface);
  color: var(--rl-ink) !important;
  border: 1px solid var(--rl-line);
}
.rl-btn-secondary:hover {
  border-color: var(--rl-primary);
  color: var(--rl-primary) !important;
}
.rl-btn-ghost {
  border: 1px solid var(--rl-line);
  color: var(--rl-muted) !important;
  background: transparent;
}
.rl-btn-ghost:hover {
  border-color: var(--rl-ink-soft);
  color: var(--rl-ink) !important;
}
.rl-btn-badge {
  background: color-mix(in oklch, var(--rl-on-primary) 18%, transparent);
  color: var(--rl-on-primary);
  padding: 1px 6px;
  border-radius: 4px;
  font-size: 12px;
  font-family: var(--rl-font-mono);
}
.rl-badge-accent {
  background: var(--rl-accent-soft);
  color: var(--rl-accent);
}

/* Section Common */
.rl-section {
  padding: 56px 0 24px;
  border-top: 1px solid var(--rl-line);
}
.rl-section-header {
  margin-bottom: 28px;
}
.rl-section-title {
  font-family: var(--rl-font-display);
  font-size: 1.75rem;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--rl-ink);
  margin: 0 0 8px;
}
.rl-section-desc {
  font-size: 1rem;
  color: var(--rl-ink-soft);
  margin: 0;
}

/* Boards Matrix — DESIGN.md OKLCH board hues, 1px border only, minmax(280px, 1fr) */
.rl-board-matrix {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 20px;
}
.rl-board-cell {
  display: flex;
  flex-direction: column;
  background: var(--rl-bg);
  border: 1px solid var(--rl-line);
  border-radius: 10px;
  padding: 24px;
  text-decoration: none !important;
  transition: border-color 180ms ease-out, background-color 180ms ease-out;
  position: relative;
}
.rl-board-cell:hover {
  border-color: oklch(0.48 0.13 var(--bd-hue, 278));
  background: var(--rl-surface);
}
.rl-cell-top {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: 16px;
}
.rl-board-id {
  font-family: var(--rl-font-mono);
  font-size: 12px;
  font-weight: 600;
  color: var(--rl-muted);
  font-variant-numeric: tabular-nums;
}
.rl-board-chip {
  font-family: var(--rl-font-mono);
  font-size: 12px;
  font-weight: 600;
  color: oklch(0.38 0.12 var(--bd-hue, 278));
  background: oklch(0.96 0.022 var(--bd-hue, 278));
  border: 1px solid oklch(0.88 0.042 var(--bd-hue, 278));
  padding: 2px 8px;
  border-radius: 4px;
}
:global(.dark) .rl-board-chip {
  color: oklch(0.82 0.11 var(--bd-hue, 278));
  background: oklch(0.24 0.038 var(--bd-hue, 278));
  border-color: oklch(0.36 0.055 var(--bd-hue, 278));
}
.rl-cell-enter {
  margin-left: auto;
  font-size: 13px;
  font-weight: 600;
  color: var(--rl-primary);
  opacity: 0.8;
}
.rl-board-cell:hover .rl-cell-enter {
  opacity: 1;
  transform: translateX(2px);
}
.rl-cell-title {
  font-family: var(--rl-font-display);
  font-size: 1.25rem;
  font-weight: 700;
  color: var(--rl-ink);
  margin: 0 0 10px;
}
.rl-cell-zh {
  font-size: 0.95rem;
  font-weight: 500;
  color: var(--rl-muted);
  margin-left: 6px;
}
.rl-cell-blurb {
  font-size: 14px;
  line-height: 1.6;
  color: var(--rl-ink-soft);
  margin: 0 0 16px;
  flex-grow: 1;
}
.rl-cell-signal {
  display: flex;
  align-items: flex-start;
  gap: 8px;
  background: var(--rl-surface-2);
  border: 1px solid var(--rl-line);
  padding: 8px 12px;
  border-radius: 6px;
  font-size: 12px;
  font-family: var(--rl-font-mono);
  color: var(--rl-ink-soft);
  margin-bottom: 16px;
  line-height: 1.4;
}
.rl-signal-icon {
  margin-top: 2px;
  flex-shrink: 0;
  color: oklch(0.46 0.13 var(--bd-hue, 278));
}
:global(.dark) .rl-signal-icon {
  color: oklch(0.76 0.12 var(--bd-hue, 278));
}
.rl-cell-footer {
  display: flex;
  gap: 16px;
  padding-top: 12px;
  border-top: 1px solid var(--rl-line);
  font-size: 13px;
  color: var(--rl-muted);
}
.rl-cell-metric strong {
  color: var(--rl-ink);
  font-family: var(--rl-font-mono);
}

/* MCP Matrix Controls */
.rl-mcp-controls {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 16px;
  margin-bottom: 20px;
}
.rl-tabs {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
}
.rl-tab-btn {
  background: var(--rl-surface);
  border: 1px solid var(--rl-line);
  color: var(--rl-ink-soft);
  padding: 6px 14px;
  border-radius: 6px;
  font-size: 13px;
  font-weight: 500;
  cursor: pointer;
  transition: all 140ms ease;
}
.rl-tab-btn:hover {
  color: var(--rl-ink);
  border-color: var(--rl-muted);
}
.rl-tab-btn.active {
  background: var(--rl-primary);
  border-color: var(--rl-primary);
  color: var(--rl-on-primary);
}
.rl-search-input {
  background: var(--rl-surface);
  border: 1px solid var(--rl-line);
  border-radius: 6px;
  padding: 6px 12px;
  font-size: 13px;
  color: var(--rl-ink);
  width: 240px;
}
.rl-search-input:focus {
  border-color: var(--rl-primary);
}
.rl-empty-state {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 10px;
  padding: 36px 16px;
  color: var(--rl-muted);
  font-size: 13px;
}
.rl-sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  padding: 0;
  margin: -1px;
  overflow: hidden;
  clip: rect(0, 0, 0, 0);
  white-space: nowrap;
  border: 0;
}

/* MCP Workbench Split */
.rl-mcp-workbench {
  display: grid;
  grid-template-columns: 1fr 380px;
  gap: 20px;
}
@media (max-width: 960px) {
  .rl-mcp-workbench {
    grid-template-columns: 1fr;
  }
}
.rl-mcp-catalog {
  background: var(--rl-surface);
  border: 1px solid var(--rl-line);
  border-radius: 8px;
  padding: 20px;
  max-height: 480px;
  overflow-y: auto;
}
.rl-mcp-group-block {
  margin-bottom: 20px;
}
.rl-mcp-group-block:last-child {
  margin-bottom: 0;
}
.rl-group-badge {
  font-family: var(--rl-font-mono);
  font-size: 12px;
  font-weight: 600;
  color: var(--rl-muted);
  text-transform: uppercase;
  margin-bottom: 10px;
}
.rl-tools-wrap {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}
.rl-tool-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  background: var(--rl-bg);
  border: 1px solid var(--rl-line);
  border-radius: 6px;
  padding: 5px 10px;
  font-family: var(--rl-font-mono);
  font-size: 12px;
  color: var(--rl-ink);
  cursor: pointer;
  transition: all 120ms ease;
}
.rl-tool-pill:hover {
  border-color: var(--rl-primary);
}
.rl-tool-pill.active {
  border-color: var(--rl-primary);
  background: var(--rl-primary-soft);
  color: var(--rl-primary);
  font-weight: 600;
}
.rl-tool-mark {
  font-size: 11px;
  font-weight: 700;
  line-height: 1;
  color: var(--rl-muted);
}
.rl-tool-mark.ai-ready {
  color: var(--rl-ok);
}
.rl-tool-mode {
  font-size: 10px;
  background: var(--rl-surface-2);
  padding: 1px 4px;
  border-radius: 3px;
  color: var(--rl-muted);
}

/* Inspector */
.rl-mcp-inspector {
  background: var(--rl-surface);
  border: 1px solid var(--rl-line);
  border-radius: 8px;
  padding: 20px;
  display: flex;
  flex-direction: column;
}
.rl-inspector-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  border-bottom: 1px solid var(--rl-line);
  padding-bottom: 12px;
  margin-bottom: 16px;
}
.rl-inspector-title {
  font-family: var(--rl-font-mono);
  font-size: 12px;
  font-weight: 600;
  color: var(--rl-ink);
}
.rl-status-pill {
  font-family: var(--rl-font-mono);
  font-size: 11px;
  color: var(--rl-ok);
  font-weight: 600;
}
.rl-inspector-row {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  font-size: 13px;
  margin-bottom: 10px;
}
.rl-inspector-row .lbl {
  font-family: var(--rl-font-mono);
  font-size: 11px;
  color: var(--rl-muted);
  flex-shrink: 0;
}
.rl-inspector-row .val {
  font-weight: 500;
  color: var(--rl-ink);
  text-align: right;
  word-break: break-word;
}
.rl-inspector-code {
  margin-top: 14px;
}
.rl-code-label {
  font-family: var(--rl-font-mono);
  font-size: 11px;
  color: var(--rl-muted);
  margin-bottom: 6px;
}
.rl-inspector-code pre {
  background: var(--rl-code-bg);
  color: #f1f5f9;
  padding: 12px;
  border-radius: 6px;
  font-size: 12px;
  margin: 0;
  overflow-x: auto;
}

/* Terminal Card */
.rl-terminal-card {
  background: var(--rl-code-bg);
  border: 1px solid var(--rl-line);
  border-radius: 10px;
  overflow: hidden;
}
.rl-terminal-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: safe center;
  gap: 8px 12px;
  background: oklch(0.200 0.020 280);
  padding: 8px 16px;
  border-bottom: 1px solid oklch(0.260 0.020 280);
}
.rl-terminal-buttons {
  display: flex;
  flex-wrap: wrap;
  gap: 6px 8px;
  min-inline-size: 0;
  flex: 1 1 auto;
}
.rl-term-tab {
  background: transparent;
  border: none;
  color: #94a3b8;
  font-family: var(--rl-font-mono);
  font-size: 12px;
  padding: 6px 12px;
  border-radius: 4px;
  cursor: pointer;
  white-space: nowrap;
  transition: all 140ms ease;
}
.rl-term-tab:hover {
  color: #f8fafc;
}
.rl-term-tab.active {
  background: oklch(0.300 0.030 280);
  color: #f8fafc;
  font-weight: 600;
}
.rl-copy-btn {
  flex-shrink: 0;
  margin-inline-start: auto;
  white-space: nowrap;
  background: oklch(0.280 0.030 280);
  border: 1px solid oklch(0.380 0.040 280);
  color: #e2e8f0;
  font-family: var(--rl-font-mono);
  font-size: 12px;
  padding: 4px 10px;
  border-radius: 4px;
  cursor: pointer;
  transition: all 140ms ease;
}
.rl-copy-btn:hover {
  background: var(--rl-primary);
  color: var(--rl-on-primary);
}
.rl-terminal-body {
  padding: 20px;
}
.rl-terminal-body pre {
  margin: 0;
  color: #e2e8f0;
  font-family: var(--rl-font-mono);
  font-size: 13.5px;
  line-height: 1.6;
  overflow-x: auto;
}
</style>
