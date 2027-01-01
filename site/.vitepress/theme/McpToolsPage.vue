<script setup lang="ts">
import { ref, computed } from 'vue'
import { useData } from 'vitepress'
import mcpTools from '../mcp-tools.json'
import mcpServerTools from '../mcp-server-tools.json'
import mcpToolGraph from '../mcp-tool-graph.json'
import McpToolGraph from './McpToolGraph.vue'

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

interface McpServerTool {
  name: string
  module: string
  summary: string
  profiles: string[]
  read_only: boolean
  destructive: boolean
  open_world: boolean
  has_schema: boolean
  edges_in: number
  edges_out: number
}

const { lang } = useData()
const isEn = computed(() => lang.value.startsWith('en'))

const groups = mcpTools as McpGroup[]
const serverTools = mcpServerTools as McpServerTool[]
const graphEdgeCount = (mcpToolGraph as { edges: unknown[] }).edges.length

const activeSection = ref<'mcp' | 'graph' | 'registry'>('mcp')
const activeProfile = ref<string>('all')
const activeSafety = ref<'all' | 'readonly' | 'mutating' | 'destructive'>('all')
const searchQuery = ref<string>('')
const selectedGraphNode = ref<string>('')

const sectionTabOrder: Array<'mcp' | 'graph' | 'registry'> = ['mcp', 'graph', 'registry']
const profileOrder = ['all', 'core', 'ctf', 'ops', 'pe', 'general', 'android', 'pe-full', 'android-full']
const pruningProfileCount = profileOrder.length - 1

const onSectionTabKeydown = (event: KeyboardEvent) => {
  const idx = sectionTabOrder.indexOf(activeSection.value)
  if (idx === -1) return
  let next = idx
  if (event.key === 'ArrowRight') next = (idx + 1) % sectionTabOrder.length
  else if (event.key === 'ArrowLeft') next = (idx - 1 + sectionTabOrder.length) % sectionTabOrder.length
  else if (event.key === 'Home') next = 0
  else if (event.key === 'End') next = sectionTabOrder.length - 1
  else return
  event.preventDefault()
  activeSection.value = sectionTabOrder[next]
  const el = document.getElementById(`rl-tools-tab-${sectionTabOrder[next]}`)
  el?.focus()
  el?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
}

const openInGraph = (toolName: string) => {
  selectedGraphNode.value = toolName
  activeSection.value = 'graph'
}

const boardNames: Record<string, Record<string, string>> = {
  'ctf-website': { zh: 'CTF / Web', en: 'CTF / Web' },
  android: { zh: 'Android', en: 'Android' },
  windows: { zh: 'Windows / PE', en: 'Windows / PE' },
  common: { zh: '通用', en: 'Common' },
  misc: { zh: '脚本工具', en: 'Scripts' },
}

const totalRegistry = groups.reduce((s, g) => s + g.tools.length, 0)
const aiCallable = groups.reduce((s, g) => s + g.tools.filter((t) => t.ai_callable).length, 0)
const totalServerTools = serverTools.length

const profileCounts = computed(() => {
  const counts: Record<string, number> = { all: totalServerTools }
  for (const p of profileOrder.slice(1)) {
    counts[p] = serverTools.filter((t) => t.profiles.includes(p)).length
  }
  return counts
})

const filteredServerTools = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return serverTools.filter((tool) => {
    if (activeProfile.value !== 'all' && !tool.profiles.includes(activeProfile.value)) return false
    if (activeSafety.value === 'readonly' && !tool.read_only) return false
    if (activeSafety.value === 'mutating' && (tool.read_only || tool.destructive)) return false
    if (activeSafety.value === 'destructive' && !tool.destructive) return false
    if (!q) return true
    return (
      tool.name.toLowerCase().includes(q) ||
      tool.module.toLowerCase().includes(q) ||
      tool.summary.toLowerCase().includes(q)
    )
  })
})

const groupedServerTools = computed(() => {
  const map = new Map<string, McpServerTool[]>()
  for (const tool of filteredServerTools.value) {
    const list = map.get(tool.module) ?? []
    list.push(tool)
    map.set(tool.module, list)
  }
  return Array.from(map.entries()).map(([module, tools]) => ({ module, tools }))
})

const filteredRegistryGroups = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  if (!q) return groups
  return groups
    .map((g) => ({
      ...g,
      tools: g.tools.filter(
        (t) =>
          t.id.toLowerCase().includes(q) ||
          t.name.toLowerCase().includes(q) ||
          t.notes.toLowerCase().includes(q)
      ),
    }))
    .filter((g) => g.tools.length > 0)
})

const safetyBadge = (tool: McpServerTool) => {
  if (tool.destructive) {
    return {
      cls: 'is-danger',
      symbol: '✗',
      label: isEn.value ? 'Destructive' : '破坏性',
    }
  }
  if (tool.read_only) {
    return {
      cls: 'is-ok',
      symbol: '✓',
      label: isEn.value ? 'Read-only' : '只读',
    }
  }
  return {
    cls: 'is-warn',
    symbol: '!',
    label: isEn.value ? 'Writes' : '写入',
  }
}

const t = computed(() => ({
  title: isEn.value ? 'MCP & Toolchain Directory' : 'MCP 工具目录',
  tabMcp: isEn.value
    ? `reverse_lab_tools MCP (${totalServerTools})`
    : `reverse_lab_tools MCP（${totalServerTools}）`,
  tabGraph: isEn.value
    ? `Interactive Tool Graph (${graphEdgeCount})`
    : `交互式工具接线图（${graphEdgeCount}）`,
  tabRegistry: isEn.value
    ? `Managed External Registry (${totalRegistry})`
    : `受管外部工具注册表（${totalRegistry}）`,
  searchPlaceholder: isEn.value
    ? 'Filter by tool name, module, or description...'
    : '按工具名、模块或说明过滤...',
  profileLabel: isEn.value ? 'Profile:' : 'Profile:',
  safetyAll: isEn.value ? 'All effects' : '全部效应',
  safetyRead: isEn.value ? '✓ Read-only' : '✓ 只读',
  safetyWrite: isEn.value ? '! Writes' : '! 写入',
  safetyDestruct: isEn.value ? '✗ Destructive' : '✗ 破坏性',
  manual: isEn.value ? 'Manual' : '手动',
  network: isEn.value ? 'Network' : '联网',
  schema: 'outputSchema',
  edges: isEn.value ? 'edges' : '接线',
  noMatch: isEn.value ? 'No matching tools found.' : '未找到匹配的工具。',
  reset: isEn.value ? 'Reset filters' : '重置过滤',
  showing: isEn.value
    ? `Showing ${filteredServerTools.value.length} of ${totalServerTools} MCP tools`
    : `当前显示 ${filteredServerTools.value.length} / ${totalServerTools} 个 MCP 工具`,
}))

const boardName = (board: string) => boardNames[board]?.[isEn.value ? 'en' : 'zh'] ?? board

const resetFilters = () => {
  searchQuery.value = ''
  activeProfile.value = 'all'
  activeSafety.value = 'all'
}
</script>

<template>
  <div class="rl-tools">
    <header class="rl-tools-hero">
      <h1>{{ t.title }}</h1>
      <p v-if="isEn">
        The <code>reverse_lab_tools</code> MCP server exposes <strong>{{ totalServerTools }}</strong>
        callable tools across {{ pruningProfileCount }} pruning profiles (plus <code>all</code>; verified by
        <code>mcp_smoke_check.py</code> &amp; <code>lab_metadata_check.py</code>), paired with
        <strong>{{ totalRegistry }}</strong> managed external tools ({{ aiCallable }} AI-callable) in
        <code>tools/ai-tool-registry.json</code>.
      </p>
      <p v-else>
        <code>reverse_lab_tools</code> MCP 服务器共注册 <strong>{{ totalServerTools }}</strong> 个
        可调用工具，支持按 {{ pruningProfileCount }} 套裁剪 profile 与 <code>all</code> 视图筛选（由
        <code>mcp_smoke_check.py</code> 与 <code>lab_metadata_check.py</code> 验证）；配套
        <strong>{{ totalRegistry }}</strong> 个受管外部工具（其中 {{ aiCallable }} 个支持 AI 路由调用，配置见
        <code>tools/ai-tool-registry.json</code>）。
      </p>
    </header>

    <div class="rl-section-switch" role="tablist" :aria-label="t.title" @keydown="onSectionTabKeydown">
      <button
        id="rl-tools-tab-mcp"
        type="button"
        role="tab"
        class="rl-switch-btn"
        :tabindex="activeSection === 'mcp' ? 0 : -1"
        :aria-selected="activeSection === 'mcp'"
        @click="activeSection = 'mcp'"
      >
        {{ t.tabMcp }}
      </button>
      <button
        id="rl-tools-tab-graph"
        type="button"
        role="tab"
        class="rl-switch-btn"
        :tabindex="activeSection === 'graph' ? 0 : -1"
        :aria-selected="activeSection === 'graph'"
        @click="activeSection = 'graph'"
      >
        {{ t.tabGraph }}
      </button>
      <button
        id="rl-tools-tab-registry"
        type="button"
        role="tab"
        class="rl-switch-btn"
        :tabindex="activeSection === 'registry' ? 0 : -1"
        :aria-selected="activeSection === 'registry'"
        @click="activeSection = 'registry'"
      >
        {{ t.tabRegistry }}
      </button>
    </div>

    <div class="rl-filter-bar">
      <input
        v-model="searchQuery"
        type="search"
        class="rl-search-input"
        :aria-label="t.searchPlaceholder"
        :placeholder="t.searchPlaceholder"
      />
      <div v-if="activeSection === 'mcp'" class="rl-safety-group">
        <button
          v-for="item in [
            { id: 'all', label: t.safetyAll },
            { id: 'readonly', label: t.safetyRead },
            { id: 'mutating', label: t.safetyWrite },
            { id: 'destructive', label: t.safetyDestruct },
          ]"
          :key="item.id"
          type="button"
          class="rl-chip-btn"
          :aria-pressed="activeSafety === item.id"
          :class="{ active: activeSafety === item.id }"
          @click="activeSafety = item.id as any"
        >
          {{ item.label }}
        </button>
      </div>
    </div>

    <div
      v-if="activeSection === 'mcp'"
      id="rl-tools-panel-mcp"
      role="tabpanel"
      aria-labelledby="rl-tools-tab-mcp"
    >
      <div class="rl-profile-bar">
        <span class="rl-profile-lbl">{{ t.profileLabel }}</span>
        <button
          v-for="p in profileOrder"
          :key="p"
          type="button"
          class="rl-chip-btn"
          :aria-pressed="activeProfile === p"
          :class="{ active: activeProfile === p }"
          @click="activeProfile = p"
        >
          {{ p }} <span class="rl-chip-num">{{ profileCounts[p] }}</span>
        </button>
        <span class="rl-showing">{{ t.showing }}</span>
      </div>

      <div v-if="groupedServerTools.length === 0" class="rl-empty">
        <p>{{ t.noMatch }}</p>
        <button type="button" class="rl-chip-btn" @click="resetFilters">{{ t.reset }}</button>
      </div>

      <section v-for="g in groupedServerTools" :key="g.module" class="rl-tools-group">
        <h2>
          <code>{{ g.module }}</code>
          <span class="rl-count">{{ g.tools.length }}</span>
        </h2>
        <div class="rl-tools-grid">
          <div v-for="tool in g.tools" :key="tool.name" class="rl-tool-card">
            <div class="rl-tool-head">
              <code>{{ tool.name }}</code>
              <span class="rl-status-badge" :class="safetyBadge(tool).cls">
                <span aria-hidden="true">{{ safetyBadge(tool).symbol }}</span>
                {{ safetyBadge(tool).label }}
              </span>
            </div>
            <p v-if="tool.summary" class="rl-tool-summary">{{ tool.summary }}</p>
            <div class="rl-tool-meta">
              <span v-for="p in tool.profiles" :key="p" class="rl-meta-tag">{{ p }}</span>
              <span v-if="tool.open_world" class="rl-meta-tag is-accent">{{ t.network }}</span>
              <span v-if="tool.has_schema" class="rl-meta-tag is-primary">{{ t.schema }}</span>
              <button
                v-if="tool.edges_in + tool.edges_out > 0"
                type="button"
                class="rl-meta-tag rl-meta-link"
                @click="openInGraph(tool.name)"
              >
                {{ tool.edges_in + tool.edges_out }} {{ t.edges }} ↗
              </button>
            </div>
          </div>
        </div>
      </section>
    </div>

    <div
      v-else-if="activeSection === 'graph'"
      id="rl-tools-panel-graph"
      role="tabpanel"
      aria-labelledby="rl-tools-tab-graph"
    >
      <div class="rl-profile-bar">
        <span class="rl-profile-lbl">{{ t.profileLabel }}</span>
        <button
          v-for="p in profileOrder"
          :key="p"
          type="button"
          class="rl-chip-btn"
          :aria-pressed="activeProfile === p"
          :class="{ active: activeProfile === p }"
          @click="activeProfile = p"
        >
          {{ p }} <span class="rl-chip-num">{{ profileCounts[p] }}</span>
        </button>
      </div>
      <McpToolGraph
        v-model:selected-node-id="selectedGraphNode"
        :active-profile="activeProfile"
        :search-query="searchQuery"
      />
    </div>

    <div
      v-else
      id="rl-tools-panel-registry"
      role="tabpanel"
      aria-labelledby="rl-tools-tab-registry"
    >
      <div v-if="filteredRegistryGroups.length === 0" class="rl-empty">
        <p>{{ t.noMatch }}</p>
        <button type="button" class="rl-chip-btn" @click="resetFilters">{{ t.reset }}</button>
      </div>

      <section v-for="g in filteredRegistryGroups" :key="g.board" class="rl-tools-group">
        <h2>{{ boardName(g.board) }}<span class="rl-count">{{ g.tools.length }}</span></h2>
        <div class="rl-tools-grid">
          <div v-for="tool in g.tools" :key="tool.id" class="rl-tool-card">
            <div class="rl-tool-head">
              <code>{{ tool.id }}</code>
              <span class="rl-status-badge" :class="tool.ai_callable ? 'is-ok' : 'is-muted'">
                <span aria-hidden="true">{{ tool.ai_callable ? '✓' : '·' }}</span>
                {{ tool.ai_callable ? 'AI' : t.manual }}
              </span>
            </div>
            <div class="rl-tool-name">{{ tool.name }}</div>
            <div class="rl-tool-mode">{{ tool.launch_mode }}</div>
            <p v-if="tool.notes" class="rl-tool-summary">{{ tool.notes }}</p>
          </div>
        </div>
      </section>
    </div>
  </div>
</template>

<style scoped>
.rl-tools {
  max-width: 1120px;
  margin: 0 auto;
  padding: 32px 24px 64px;
}
.rl-tools-hero h1 {
  font-family: var(--rl-font-display);
  font-size: clamp(1.75rem, 3.5vw, 2.25rem);
  letter-spacing: -0.02em;
  margin: 0 0 10px;
}
.rl-tools-hero p {
  color: var(--rl-ink-soft);
  max-width: 72ch;
  line-height: 1.7;
  margin: 0 0 24px;
}
.rl-section-switch {
  display: flex;
  flex-wrap: nowrap;
  overflow-x: auto;
  scroll-snap-type: inline proximity;
  gap: 8px;
  border-bottom: 1px solid var(--rl-line);
  padding-bottom: 12px;
  margin-bottom: 16px;
}
.rl-switch-btn {
  position: relative;
  flex: none;
  scroll-snap-align: start;
  background: var(--rl-bg);
  border: 1px solid var(--rl-line);
  border-radius: 8px;
  padding: 8px 16px;
  font-size: 13.5px;
  font-weight: 600;
  color: var(--rl-ink-soft);
  cursor: pointer;
  transition: border-color 150ms ease-out, color 150ms ease-out, background-color 150ms ease-out;
}
.rl-switch-btn:hover {
  border-color: var(--rl-primary);
  color: var(--rl-primary);
}
.rl-switch-btn:focus-visible {
  outline: 2px solid var(--rl-primary);
  outline-offset: 2px;
}
.rl-switch-btn[aria-selected="true"] {
  background: var(--rl-primary-soft);
  border-color: var(--rl-primary);
  color: var(--rl-primary);
}
.rl-switch-btn[aria-selected="true"]::after {
  content: "";
  position: absolute;
  inset: auto 10px -13px;
  border-block-end: 3px solid var(--rl-primary);
}
.rl-filter-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.rl-search-input {
  background: var(--rl-surface);
  border: 1px solid var(--rl-line);
  border-radius: 6px;
  padding: 7px 12px;
  font-size: 13px;
  color: var(--rl-ink);
  min-width: 260px;
  flex: 1 1 280px;
  max-width: 420px;
}
.rl-search-input:focus {
  border-color: var(--rl-primary);
}
.rl-safety-group,
.rl-profile-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.rl-profile-bar {
  margin-bottom: 8px;
}
.rl-profile-lbl {
  font-family: var(--rl-font-mono);
  font-size: 12px;
  color: var(--rl-muted);
  margin-right: 4px;
}
.rl-showing {
  margin-left: auto;
  font-family: var(--rl-font-mono);
  font-size: 12px;
  color: var(--rl-muted);
  font-variant-numeric: tabular-nums;
}
.rl-chip-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  background: var(--rl-surface);
  border: 1px solid var(--rl-line);
  border-radius: 6px;
  padding: 4px 10px;
  font-family: var(--rl-font-mono);
  font-size: 12px;
  color: var(--rl-ink-soft);
  cursor: pointer;
  transition: border-color 150ms ease-out, color 150ms ease-out, background-color 150ms ease-out;
}
.rl-chip-btn:hover {
  border-color: var(--rl-primary);
  color: var(--rl-primary);
}
.rl-chip-btn.active {
  background: var(--rl-primary-soft);
  border-color: var(--rl-primary);
  color: var(--rl-primary);
  font-weight: 600;
}
.rl-chip-num {
  color: var(--rl-muted);
  font-variant-numeric: tabular-nums;
}
.rl-chip-btn.active .rl-chip-num {
  color: var(--rl-primary);
}
.rl-empty {
  text-align: center;
  padding: 40px 16px;
  color: var(--rl-muted);
}
.rl-tools-group {
  margin-top: 28px;
}
.rl-tools-group h2 {
  font-family: var(--rl-font-display);
  font-size: 1.1rem;
  font-weight: 600;
  display: flex;
  align-items: center;
  gap: 10px;
  margin: 0 0 12px;
  padding-bottom: 8px;
  border-bottom: 1px solid var(--rl-line);
}
.rl-count {
  font-family: var(--rl-font-mono);
  font-size: 0.78rem;
  color: var(--rl-muted);
  background: var(--rl-surface);
  border: 1px solid var(--rl-line);
  border-radius: 999px;
  padding: 1px 9px;
  font-variant-numeric: tabular-nums;
}
.rl-tools-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 12px;
}
.rl-tool-card {
  border: 1px solid var(--rl-line);
  border-radius: 10px;
  padding: 14px 16px;
  background: var(--rl-bg);
  display: flex;
  flex-direction: column;
}
.rl-tool-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
}
.rl-tool-head code {
  font-family: var(--rl-font-mono);
  font-size: 12.5px;
  color: var(--rl-primary);
  overflow-wrap: anywhere;
}
.rl-status-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-family: var(--rl-font-mono);
  font-size: 11px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 4px;
  white-space: nowrap;
}
.rl-status-badge.is-ok {
  background: var(--vp-c-green-soft);
  color: var(--rl-ok);
}
.rl-status-badge.is-warn {
  background: var(--rl-accent-soft);
  color: var(--rl-accent);
}
.rl-status-badge.is-danger {
  background: var(--vp-c-red-soft);
  color: var(--rl-danger);
}
.rl-status-badge.is-muted {
  background: var(--rl-surface-2);
  color: var(--rl-muted);
}
.rl-tool-name {
  font-size: 13.5px;
  font-weight: 600;
  color: var(--rl-ink);
  margin-top: 8px;
}
.rl-tool-mode {
  font-family: var(--rl-font-mono);
  font-size: 11.5px;
  color: var(--rl-muted);
  margin-top: 2px;
}
.rl-tool-summary {
  font-size: 12.5px;
  color: var(--rl-ink-soft);
  line-height: 1.6;
  margin: 8px 0 0;
  flex-grow: 1;
}
.rl-tool-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-top: 10px;
  padding-top: 8px;
  border-top: 1px solid var(--rl-line);
}
.rl-meta-tag {
  font-family: var(--rl-font-mono);
  font-size: 10.5px;
  padding: 1px 6px;
  border-radius: 4px;
  background: var(--rl-surface);
  color: var(--rl-muted);
}
.rl-meta-tag.is-primary {
  background: var(--rl-primary-soft);
  color: var(--rl-primary);
}
.rl-meta-tag.is-accent {
  background: var(--rl-accent-soft);
  color: var(--rl-accent);
}
.rl-meta-link {
  border: 1px solid var(--rl-line);
  cursor: pointer;
  color: var(--rl-primary);
}
.rl-meta-link:hover {
  border-color: var(--rl-primary);
  background: var(--rl-primary-soft);
}
.rl-meta-link:focus-visible {
  outline: 2px solid var(--rl-primary);
  outline-offset: 2px;
}
@media (prefers-reduced-motion: reduce) {
  .rl-switch-btn,
  .rl-chip-btn {
    transition: none;
  }
}
</style>
