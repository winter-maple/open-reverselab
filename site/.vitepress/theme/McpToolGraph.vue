<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useData } from 'vitepress'
import mcpToolGraph from '../mcp-tool-graph.json'

interface GraphStage {
  id: string
  label_zh: string
  label_en: string
}

interface GraphNode {
  id: string
  module: string
  stage: string
  summary: string
  profiles: string[]
  read_only: boolean
  destructive: boolean
  open_world: boolean
  edges_in: number
  edges_out: number
}

interface GraphEdge {
  from: string
  from_key: string
  to: string
  to_param: string
  format: string
  note: string
}

interface GraphPayload {
  stages: GraphStage[]
  nodes: GraphNode[]
  edges: GraphEdge[]
}

const props = defineProps<{
  activeProfile: string
  searchQuery: string
  selectedNodeId: string
}>()

const emit = defineEmits<{
  (e: 'update:selectedNodeId', value: string): void
}>()

const { lang } = useData()
const isEn = computed(() => lang.value.startsWith('en'))

const graph = mcpToolGraph as GraphPayload
const showEdgeTable = ref(false)

const visibleNodeSet = computed(() => {
  const q = props.searchQuery.trim().toLowerCase()
  const inProfile = new Set(
    graph.nodes
      .filter((n) => props.activeProfile === 'all' || n.profiles.includes(props.activeProfile))
      .map((n) => n.id)
  )
  if (!q) return inProfile
  const matched = new Set(
    graph.nodes
      .filter(
        (n) =>
          inProfile.has(n.id) &&
          (n.id.toLowerCase().includes(q) ||
            n.module.toLowerCase().includes(q) ||
            n.summary.toLowerCase().includes(q))
      )
      .map((n) => n.id)
  )
  // Keep 1-hop neighbors inside the active profile so handoff paths stay visible during search
  const expanded = new Set(matched)
  for (const edge of graph.edges) {
    if (!inProfile.has(edge.from) || !inProfile.has(edge.to)) continue
    if (matched.has(edge.from)) expanded.add(edge.to)
    if (matched.has(edge.to)) expanded.add(edge.from)
  }
  return expanded
})

const visibleNodes = computed(() =>
  graph.nodes.filter((n) => visibleNodeSet.value.has(n.id))
)

const visibleEdges = computed(() =>
  graph.edges.filter(
    (e) => visibleNodeSet.value.has(e.from) && visibleNodeSet.value.has(e.to)
  )
)

const nodeById = computed(() => {
  const map = new Map<string, GraphNode>()
  for (const n of visibleNodes.value) map.set(n.id, n)
  return map
})

watch(
  visibleNodes,
  (nodes) => {
    if (nodes.length === 0) {
      if (props.selectedNodeId) emit('update:selectedNodeId', '')
      return
    }
    if (!props.selectedNodeId || !nodeById.value.has(props.selectedNodeId)) {
      const preferred =
        nodes.find((n) => n.id === 'static_headless_analyze') ??
        nodes.find((n) => n.id === 'triage_apk') ??
        nodes[0]
      emit('update:selectedNodeId', preferred.id)
    }
  },
  { immediate: true }
)

const selectedNode = computed<GraphNode | null>(() =>
  props.selectedNodeId ? nodeById.value.get(props.selectedNodeId) ?? null : null
)

const upstreamEdges = computed(() =>
  props.selectedNodeId
    ? visibleEdges.value.filter((e) => e.to === props.selectedNodeId)
    : []
)

const downstreamEdges = computed(() =>
  props.selectedNodeId
    ? visibleEdges.value.filter((e) => e.from === props.selectedNodeId)
    : []
)

const upstreamIds = computed(() => new Set(upstreamEdges.value.map((e) => e.from)))
const downstreamIds = computed(() => new Set(downstreamEdges.value.map((e) => e.to)))

// Deterministic 4-column layered SVG layout
const COL_W = 248
const COL_GAP = 42
const PAD_X = 24
const PAD_TOP = 54
const NODE_W = 228
const NODE_H = 38
const NODE_GAP = 10

interface PositionedNode {
  node: GraphNode
  x: number
  y: number
}

const layout = computed(() => {
  const columns = graph.stages.map((stage, colIdx) => {
    const colNodes = visibleNodes.value.filter((n) => n.stage === stage.id)
    const x = PAD_X + colIdx * (COL_W + COL_GAP)
    const items: PositionedNode[] = colNodes.map((node, rowIdx) => ({
      node,
      x,
      y: PAD_TOP + rowIdx * (NODE_H + NODE_GAP),
    }))
    return { stage, x, items }
  })

  const posMap = new Map<string, PositionedNode>()
  let maxRows = 1
  for (const col of columns) {
    if (col.items.length > maxRows) maxRows = col.items.length
    for (const item of col.items) posMap.set(item.node.id, item)
  }

  const width = PAD_X * 2 + graph.stages.length * COL_W + (graph.stages.length - 1) * COL_GAP
  const height = Math.max(320, PAD_TOP + maxRows * (NODE_H + NODE_GAP) + 28)

  const paths = visibleEdges.value
    .map((edge, idx) => {
      const src = posMap.get(edge.from)
      const dst = posMap.get(edge.to)
      if (!src || !dst) return null
      const sameCol = src.x === dst.x
      let d: string
      if (sameCol) {
        const xRight = src.x + NODE_W
        const y1 = src.y + NODE_H / 2
        const y2 = dst.y + NODE_H / 2
        const bulge = xRight + 26
        d = `M ${xRight} ${y1} C ${bulge} ${y1}, ${bulge} ${y2}, ${xRight} ${y2}`
      } else {
        const forward = src.x < dst.x
        const x1 = forward ? src.x + NODE_W : src.x
        const x2 = forward ? dst.x : dst.x + NODE_W
        const y1 = src.y + NODE_H / 2
        const y2 = dst.y + NODE_H / 2
        const dx = Math.max(36, Math.abs(x2 - x1) * 0.45)
        const c1x = forward ? x1 + dx : x1 - dx
        const c2x = forward ? x2 - dx : x2 + dx
        d = `M ${x1} ${y1} C ${c1x} ${y1}, ${c2x} ${y2}, ${x2} ${y2}`
      }
      const isSelectedOut = edge.from === props.selectedNodeId
      const isSelectedIn = edge.to === props.selectedNodeId
      return {
        key: `${edge.from}-${edge.to}-${edge.from_key}-${idx}`,
        edge,
        d,
        kind: isSelectedOut ? 'out' : isSelectedIn ? 'in' : 'idle',
      }
    })
    .filter((p): p is NonNullable<typeof p> => p !== null)

  return { columns, posMap, paths, width, height }
})

const selectNode = (id: string) => {
  emit('update:selectedNodeId', id)
}

const stageLabel = (stage: GraphStage) => (isEn.value ? stage.label_en : stage.label_zh)

const nodeStateClass = (id: string) => {
  if (id === props.selectedNodeId) return 'is-selected'
  if (upstreamIds.value.has(id)) return 'is-upstream'
  if (downstreamIds.value.has(id)) return 'is-downstream'
  return props.selectedNodeId ? 'is-dim' : ''
}

const shortLabel = (name: string) => (name.length > 26 ? `${name.slice(0, 25)}…` : name)

const copy = computed(() => ({
  status: isEn.value
    ? `${visibleNodes.value.length} wired tools · ${visibleEdges.value.length} artifact handoff edges (profile: ${props.activeProfile})`
    : `当前可见 ${visibleNodes.value.length} 个已接线工具 · ${visibleEdges.value.length} 条产物传递边（profile: ${props.activeProfile}）`,
  figCaption: isEn.value
    ? 'Layered MCP artifact-edge DAG: select any tool to trace upstream producers (green) and downstream consumers (amber/indigo).'
    : '分层 MCP 工具接线图：点击或键盘选择任意工具，即可高亮其上游输入来源（绿）与下游消费去向（琥珀/靛蓝）。',
  svgTitle: isEn.value
    ? 'Interactive MCP tool artifact wiring diagram'
    : '交互式 MCP 工具产物接线图',
  inspectorTitle: isEn.value ? 'Node Inspector' : '节点接线详情',
  upstream: isEn.value ? 'Consumes from (Upstream)' : '消费上游产物 (consumes)',
  downstream: isEn.value ? 'Produces for (Downstream)' : '流向下游工具 (produces)',
  none: isEn.value ? 'None in active profile' : '当前 profile 下无记录',
  quickSelect: isEn.value ? 'Keyboard Node Directory' : '键盘快速节点索引',
  toggleTableShow: isEn.value ? 'Show accessible edge table' : '展开语义化接线边明细表',
  toggleTableHide: isEn.value ? 'Hide accessible edge table' : '收起语义化接线边明细表',
  tableCaption: isEn.value
    ? 'Visible MCP artifact handoff edges for the active profile'
    : '当前 profile 下全部可见 MCP 产物接线边明细',
  colFrom: isEn.value ? 'Producer' : '上游工具',
  colKey: isEn.value ? 'Output Key' : '输出键',
  colTo: isEn.value ? 'Consumer' : '下游工具',
  colParam: isEn.value ? 'Input Param' : '入参名',
  colFormat: isEn.value ? 'Format' : '格式',
  colNote: isEn.value ? 'Contract Note' : '契约说明',
  empty: isEn.value
    ? 'No wired tools match the current profile and search filter.'
    : '当前 profile 与搜索条件下没有已接线工具。',
}))
</script>

<template>
  <div class="rl-graph-shell">
    <p class="rl-graph-status" aria-live="polite">{{ copy.status }}</p>

    <div v-if="visibleNodes.length === 0" class="rl-graph-empty">
      {{ copy.empty }}
    </div>

    <div v-else class="rl-graph-workspace">
      <figure class="rl-graph-canvas-wrap">
        <div class="rl-graph-scroll">
          <svg
            class="rl-graph-svg"
            role="img"
            :viewBox="`0 0 ${layout.width} ${layout.height}`"
            :style="{ minWidth: `${layout.width}px` }"
          >
            <title>{{ copy.svgTitle }}</title>
            <defs>
              <marker
                id="rl-arrow-idle"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="5"
                markerHeight="5"
                orient="auto-start-reverse"
              >
                <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" class="rl-arrow-fill-idle" />
              </marker>
              <marker
                id="rl-arrow-in"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" class="rl-arrow-fill-in" />
              </marker>
              <marker
                id="rl-arrow-out"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" class="rl-arrow-fill-out" />
              </marker>
            </defs>

            <!-- Stage headers -->
            <g v-for="col in layout.columns" :key="col.stage.id">
              <text :x="col.x" y="24" class="rl-stage-title">
                {{ stageLabel(col.stage) }} ({{ col.items.length }})
              </text>
              <line
                :x1="col.x"
                y1="34"
                :x2="col.x + NODE_W"
                y2="34"
                class="rl-stage-rule"
              />
            </g>

            <!-- Idle edges rendered behind highlighted edges -->
            <g>
              <path
                v-for="item in layout.paths.filter((p) => p.kind === 'idle')"
                :key="item.key"
                :d="item.d"
                class="rl-edge is-idle"
                :class="{ 'is-dim': Boolean(selectedNodeId) }"
                marker-end="url(#rl-arrow-idle)"
              />
            </g>

            <!-- Highlighted edges -->
            <g>
              <path
                v-for="item in layout.paths.filter((p) => p.kind !== 'idle')"
                :key="item.key"
                :d="item.d"
                class="rl-edge"
                :class="item.kind === 'in' ? 'is-in' : 'is-out'"
                :marker-end="item.kind === 'in' ? 'url(#rl-arrow-in)' : 'url(#rl-arrow-out)'"
              />
            </g>

            <!-- Nodes -->
            <g
              v-for="item in layout.columns.flatMap((c) => c.items)"
              :key="item.node.id"
              class="rl-node-group"
              :class="nodeStateClass(item.node.id)"
              @click="selectNode(item.node.id)"
            >
              <rect
                :x="item.x"
                :y="item.y"
                :width="NODE_W"
                :height="NODE_H"
                rx="7"
                class="rl-node-rect"
              />
              <text :x="item.x + 10" :y="item.y + 23" class="rl-node-text">
                {{ shortLabel(item.node.id) }}
              </text>
              <text
                :x="item.x + NODE_W - 8"
                :y="item.y + 23"
                text-anchor="end"
                class="rl-node-deg"
              >
                {{ item.node.edges_in }}→{{ item.node.edges_out }}
              </text>
            </g>
          </svg>
        </div>
        <figcaption class="rl-graph-caption">{{ copy.figCaption }}</figcaption>
      </figure>

      <aside class="rl-graph-inspector" :aria-label="copy.inspectorTitle">
        <div v-if="selectedNode" class="rl-inspector-body">
          <div class="rl-inspector-head">
            <h2 class="rl-inspector-name"><code>{{ selectedNode.id }}</code></h2>
            <span class="rl-inspector-mod">{{ selectedNode.module }}</span>
          </div>
          <p v-if="selectedNode.summary" class="rl-inspector-summary">{{ selectedNode.summary }}</p>
          <div class="rl-inspector-tags">
            <span v-for="p in selectedNode.profiles" :key="p" class="rl-tag">{{ p }}</span>
          </div>

          <section class="rl-io-block">
            <h3 class="rl-io-heading is-in">{{ copy.upstream }} ({{ upstreamEdges.length }})</h3>
            <p v-if="upstreamEdges.length === 0" class="rl-io-empty">{{ copy.none }}</p>
            <ul v-else class="rl-io-list">
              <li v-for="(edge, idx) in upstreamEdges" :key="`${edge.from}-${edge.to_param}-${idx}`">
                <button
                  type="button"
                  class="rl-io-link"
                  @click="selectNode(edge.from)"
                >
                  <code>{{ edge.from }}</code>
                </button>
                <div class="rl-io-contract">
                  <code>{{ edge.from_key }}</code> → <code>{{ edge.to_param }}</code>
                  <span v-if="edge.format" class="rl-io-fmt">{{ edge.format }}</span>
                </div>
                <p v-if="edge.note" class="rl-io-note">{{ edge.note }}</p>
              </li>
            </ul>
          </section>

          <section class="rl-io-block">
            <h3 class="rl-io-heading is-out">{{ copy.downstream }} ({{ downstreamEdges.length }})</h3>
            <p v-if="downstreamEdges.length === 0" class="rl-io-empty">{{ copy.none }}</p>
            <ul v-else class="rl-io-list">
              <li v-for="(edge, idx) in downstreamEdges" :key="`${edge.to}-${edge.from_key}-${idx}`">
                <button
                  type="button"
                  class="rl-io-link"
                  @click="selectNode(edge.to)"
                >
                  <code>{{ edge.to }}</code>
                </button>
                <div class="rl-io-contract">
                  <code>{{ edge.from_key }}</code> → <code>{{ edge.to_param }}</code>
                  <span v-if="edge.format" class="rl-io-fmt">{{ edge.format }}</span>
                </div>
                <p v-if="edge.note" class="rl-io-note">{{ edge.note }}</p>
              </li>
            </ul>
          </section>
        </div>
      </aside>
    </div>

    <!-- Native keyboard-accessible node selector directory -->
    <div v-if="visibleNodes.length > 0" class="rl-node-dir">
      <h2 class="rl-node-dir-title">{{ copy.quickSelect }}</h2>
      <div class="rl-node-dir-grid">
        <button
          v-for="node in visibleNodes"
          :key="node.id"
          type="button"
          class="rl-node-pill"
          :aria-pressed="node.id === selectedNodeId"
          :class="nodeStateClass(node.id)"
          @click="selectNode(node.id)"
        >
          <code>{{ node.id }}</code>
        </button>
      </div>
    </div>

    <!-- Semantic data table alternative (WCAG 1.1.1) -->
    <div v-if="visibleEdges.length > 0" class="rl-table-wrap">
      <button
        type="button"
        class="rl-table-toggle"
        :aria-expanded="showEdgeTable"
        @click="showEdgeTable = !showEdgeTable"
      >
        {{ showEdgeTable ? copy.toggleTableHide : copy.toggleTableShow }} ({{ visibleEdges.length }})
      </button>

      <div v-if="showEdgeTable" class="rl-table-scroll">
        <table class="rl-edge-table">
          <caption>{{ copy.tableCaption }}</caption>
          <thead>
            <tr>
              <th scope="col">{{ copy.colFrom }}</th>
              <th scope="col">{{ copy.colKey }}</th>
              <th scope="col">{{ copy.colTo }}</th>
              <th scope="col">{{ copy.colParam }}</th>
              <th scope="col">{{ copy.colFormat }}</th>
              <th scope="col">{{ copy.colNote }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(edge, idx) in visibleEdges" :key="`${edge.from}-${edge.to}-${idx}`">
              <td><code>{{ edge.from }}</code></td>
              <td><code>{{ edge.from_key }}</code></td>
              <td><code>{{ edge.to }}</code></td>
              <td><code>{{ edge.to_param }}</code></td>
              <td><code>{{ edge.format || '-' }}</code></td>
              <td>{{ edge.note }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>

<style scoped>
.rl-graph-shell {
  container-type: inline-size;
  margin-top: 12px;
}
.rl-graph-status {
  font-family: var(--rl-font-mono);
  font-size: 12px;
  color: var(--rl-muted);
  margin: 0 0 12px;
  font-variant-numeric: tabular-nums;
}
.rl-graph-empty {
  text-align: center;
  padding: 40px 16px;
  color: var(--rl-muted);
  border: 1px solid var(--rl-line);
  border-radius: 10px;
}
.rl-graph-workspace {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 320px;
  gap: 16px;
  align-items: start;
}
@container (max-width: 820px) {
  .rl-graph-workspace {
    grid-template-columns: 1fr;
  }
}
.rl-graph-canvas-wrap {
  margin: 0;
  border: 1px solid var(--rl-line);
  border-radius: 10px;
  background: var(--rl-surface);
  overflow: hidden;
}
.rl-graph-scroll {
  overflow-x: auto;
  padding: 8px;
}
.rl-graph-svg {
  display: block;
  width: 100%;
  height: auto;
}
.rl-graph-caption {
  padding: 10px 14px;
  font-size: 12px;
  color: var(--rl-ink-soft);
  border-top: 1px solid var(--rl-line);
  background: var(--rl-bg);
}
.rl-stage-title {
  fill: var(--rl-ink-soft);
  font-family: var(--rl-font-display);
  font-size: 12px;
  font-weight: 600;
}
.rl-stage-rule {
  stroke: var(--rl-line);
  stroke-width: 1;
}
.rl-edge {
  fill: none;
  stroke-width: 1.4;
  transition: opacity 150ms ease-out, stroke-width 150ms ease-out;
}
.rl-edge.is-idle {
  stroke: var(--rl-muted);
  opacity: 0.35;
}
.rl-edge.is-idle.is-dim {
  opacity: 0.12;
}
.rl-edge.is-in {
  stroke: var(--rl-ok);
  stroke-width: 2.2;
  opacity: 0.95;
}
.rl-edge.is-out {
  stroke: var(--rl-primary);
  stroke-width: 2.2;
  opacity: 0.95;
}
.rl-arrow-fill-idle {
  fill: var(--rl-muted);
}
.rl-arrow-fill-in {
  fill: var(--rl-ok);
}
.rl-arrow-fill-out {
  fill: var(--rl-primary);
}
.rl-node-group {
  cursor: pointer;
  transition: opacity 150ms ease-out;
}
.rl-node-group.is-dim {
  opacity: 0.45;
}
.rl-node-rect {
  fill: var(--rl-bg);
  stroke: var(--rl-line);
  stroke-width: 1.2;
}
.rl-node-group:hover .rl-node-rect {
  stroke: var(--rl-primary);
}
.rl-node-group.is-selected .rl-node-rect {
  fill: var(--rl-primary-soft);
  stroke: var(--rl-primary);
  stroke-width: 2.2;
}
.rl-node-group.is-upstream .rl-node-rect {
  stroke: var(--rl-ok);
  stroke-width: 1.8;
}
.rl-node-group.is-downstream .rl-node-rect {
  stroke: var(--rl-accent);
  stroke-width: 1.8;
}
.rl-node-text {
  fill: var(--rl-ink);
  font-family: var(--rl-font-mono);
  font-size: 11px;
  font-weight: 500;
}
.rl-node-group.is-selected .rl-node-text {
  fill: var(--rl-primary);
  font-weight: 700;
}
.rl-node-deg {
  fill: var(--rl-muted);
  font-family: var(--rl-font-mono);
  font-size: 10px;
}
.rl-graph-inspector {
  border: 1px solid var(--rl-line);
  border-radius: 10px;
  background: var(--rl-bg);
  padding: 14px 16px;
}
.rl-inspector-head {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.rl-inspector-name {
  margin: 0;
  font-size: 14px;
  line-height: 1.4;
}
.rl-inspector-name code {
  font-family: var(--rl-font-mono);
  color: var(--rl-primary);
  overflow-wrap: anywhere;
}
.rl-inspector-mod {
  font-family: var(--rl-font-mono);
  font-size: 11.5px;
  color: var(--rl-muted);
}
.rl-inspector-summary {
  margin: 8px 0 0;
  font-size: 12.5px;
  color: var(--rl-ink-soft);
  line-height: 1.6;
}
.rl-inspector-tags {
  display: flex;
  flex-wrap: wrap;
  gap: 5px;
  margin-top: 10px;
}
.rl-tag {
  font-family: var(--rl-font-mono);
  font-size: 10.5px;
  padding: 1px 6px;
  border-radius: 4px;
  background: var(--rl-surface);
  color: var(--rl-muted);
}
.rl-io-block {
  margin-top: 14px;
  padding-top: 12px;
  border-top: 1px solid var(--rl-line);
}
.rl-io-heading {
  margin: 0 0 8px;
  font-size: 12px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.03em;
}
.rl-io-heading.is-in {
  color: var(--rl-ok);
}
.rl-io-heading.is-out {
  color: var(--rl-primary);
}
.rl-io-empty {
  margin: 0;
  font-size: 12px;
  color: var(--rl-muted);
}
.rl-io-list {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.rl-io-list li {
  padding: 8px 10px;
  border-radius: 6px;
  background: var(--rl-surface);
  border: 1px solid var(--rl-line);
}
.rl-io-link {
  background: transparent;
  border: 0;
  padding: 0;
  min-block-size: 24px;
  cursor: pointer;
  color: var(--rl-primary);
  font-family: var(--rl-font-mono);
  font-size: 12px;
  text-align: left;
  text-decoration: underline;
  text-underline-offset: 2px;
}
.rl-io-link:focus-visible {
  outline: 2px solid var(--rl-primary);
  outline-offset: 2px;
  border-radius: 3px;
}
.rl-io-contract {
  font-family: var(--rl-font-mono);
  font-size: 11px;
  color: var(--rl-ink-soft);
  margin-top: 3px;
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  align-items: center;
}
.rl-io-fmt {
  background: var(--rl-primary-soft);
  color: var(--rl-primary);
  padding: 0 5px;
  border-radius: 3px;
  font-size: 10px;
}
.rl-io-note {
  margin: 4px 0 0;
  font-size: 11.5px;
  color: var(--rl-muted);
  line-height: 1.5;
}
.rl-node-dir {
  margin-top: 18px;
}
.rl-node-dir-title {
  font-family: var(--rl-font-display);
  font-size: 0.92rem;
  font-weight: 600;
  margin: 0 0 10px;
  color: var(--rl-ink-soft);
}
.rl-node-dir-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
}
.rl-node-pill {
  min-block-size: 30px;
  padding: 4px 10px;
  border-radius: 6px;
  border: 1px solid var(--rl-line);
  background: var(--rl-bg);
  color: var(--rl-ink-soft);
  font-family: var(--rl-font-mono);
  font-size: 11.5px;
  cursor: pointer;
  transition: border-color 150ms ease-out, background-color 150ms ease-out;
}
.rl-node-pill:hover {
  border-color: var(--rl-primary);
  color: var(--rl-primary);
}
.rl-node-pill:focus-visible {
  outline: 2px solid var(--rl-primary);
  outline-offset: 2px;
}
.rl-node-pill.is-selected {
  background: var(--rl-primary-soft);
  border-color: var(--rl-primary);
  color: var(--rl-primary);
  font-weight: 700;
}
.rl-node-pill.is-upstream {
  border-color: var(--rl-ok);
  color: var(--rl-ok);
}
.rl-node-pill.is-downstream {
  border-color: var(--rl-accent);
  color: var(--rl-accent);
}
.rl-table-wrap {
  margin-top: 18px;
}
.rl-table-toggle {
  min-block-size: 32px;
  padding: 5px 12px;
  border-radius: 6px;
  border: 1px solid var(--rl-line);
  background: var(--rl-surface);
  color: var(--rl-ink-soft);
  font-family: var(--rl-font-mono);
  font-size: 12px;
  cursor: pointer;
}
.rl-table-toggle:hover {
  border-color: var(--rl-primary);
  color: var(--rl-primary);
}
.rl-table-toggle:focus-visible {
  outline: 2px solid var(--rl-primary);
  outline-offset: 2px;
}
.rl-table-scroll {
  overflow-x: auto;
  margin-top: 10px;
}
.rl-edge-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}
.rl-edge-table caption {
  text-align: left;
  font-size: 12px;
  color: var(--rl-muted);
  padding: 0 0 8px;
}
.rl-edge-table th,
.rl-edge-table td {
  border: 1px solid var(--rl-line);
  padding: 6px 8px;
  text-align: left;
  vertical-align: top;
}
.rl-edge-table th {
  background: var(--rl-surface);
  font-weight: 600;
}
@media (prefers-reduced-motion: reduce) {
  .rl-edge,
  .rl-node-group,
  .rl-node-pill {
    transition: none;
  }
}
</style>
