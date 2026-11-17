import { useMemo, useEffect } from "react";
import {
  ReactFlow,
  Background,
  Controls,
  Node,
  Edge,
  useReactFlow,
  ReactFlowProvider,
  BackgroundVariant,
} from "@xyflow/react";
import { HarnessNode, HarnessNodeData } from "./nodes/HarnessNode";
import { GraphStep } from "../../core";

interface CanvasGraphProps {
  steps: GraphStep[];
  selectedStep: GraphStep | null;
  onSelectStep: (step: GraphStep) => void;
}

const nodeTypes = {
  harnessNode: HarnessNode,
};

const X_GAP = 300;
const Y_GAP = 135;

const AGENT_SLOTS: Record<string, number> = {
  main: 0,
  planner: 0,
  "sub-static": -1,
  "sub-dynamic": 0,
  "sub-ai": 1,
  "sub-exec": 2,
  "sub-ida": -1,
  "sub-frida": 1,
};

function computeStepPositions(steps: GraphStep[]): Record<string, { x: number; y: number }> {
  const stepPositions: Record<string, { x: number; y: number }> = {};
  const occupied = new Set<string>();
  let maxX = 80;

  for (let index = 0; index < steps.length; index++) {
    const step = steps[index];
    const parentPos = step.parentId ? stepPositions[step.parentId] : undefined;
    const isConvergence = step.id.startsWith("join-") || (step.agentId === "main" && index > 0 && parentPos && parentPos.x >= maxX);

    let x = 80;
    if (index === 0 && !parentPos) {
      x = 80;
    } else if (isConvergence) {
      x = maxX + X_GAP;
    } else if (parentPos) {
      x = parentPos.x + X_GAP;
    } else {
      x = maxX + X_GAP;
    }

    const baseSlot = AGENT_SLOTS[step.agentId] ?? 1;
    let slot = baseSlot;
    while (occupied.has(`${x}:${slot}`)) {
      slot += slot >= 0 ? 1 : -1;
    }
    occupied.add(`${x}:${slot}`);

    const y = 200 + slot * Y_GAP;
    stepPositions[step.id] = { x, y };
    if (x > maxX) maxX = x;
  }

  return stepPositions;
}

function FlowInner({ steps, selectedStep, onSelectStep }: CanvasGraphProps) {
  const { setCenter, fitView } = useReactFlow();

  const stepPositions = useMemo(() => computeStepPositions(steps), [steps]);

  const { nodes, edges } = useMemo(() => {
    const nodeList: Node[] = [];
    const edgeList: Edge[] = [];

    steps.forEach((step) => {
      const pos = stepPositions[step.id] ?? { x: 80, y: 200 };

      nodeList.push({
        id: step.id,
        type: "harnessNode",
        position: pos,
        data: {
          step,
          isSelected: selectedStep?.id === step.id,
          onSelect: onSelectStep,
        } as HarnessNodeData,
      });

      if (step.parentId && stepPositions[step.parentId]) {
        edgeList.push({
          id: `e-${step.parentId}-${step.id}`,
          source: step.parentId,
          target: step.id,
          animated: step.status === "running",
          style: {
            stroke: step.status === "running" ? "#71717a" : "#27272a",
            strokeWidth: 1.5,
          },
        });
      }
    });

    return { nodes: nodeList, edges: edgeList };
  }, [steps, stepPositions, selectedStep, onSelectStep]);

  const runningStep = useMemo(() => {
    return steps.find((s) => s.status === "running") || steps[steps.length - 1];
  }, [steps]);

  const activeStepKey = `${steps.length}-${runningStep?.id ?? ""}-${runningStep?.status ?? ""}`;

  useEffect(() => {
    if (steps.length === 0 || !runningStep) return;

    const pos = stepPositions[runningStep.id];
    if (pos) {
      setCenter(pos.x + 130, pos.y + 50, {
        duration: 600,
        zoom: 1.0,
      });
    } else {
      fitView({ padding: 0.25, duration: 500 });
    }
  }, [activeStepKey, steps, runningStep, setCenter, fitView]);

  return (
    <div className="w-full h-full relative">
      {steps.length === 0 && (
        <div className="absolute inset-0 flex items-center justify-center pointer-events-none z-10">
          <div className="text-center space-y-1.5 px-6 py-4 rounded-xl bg-zinc-950/60 border border-zinc-900/80">
            <div className="text-xs font-mono text-zinc-400">
              在下方设置目标路径（如 <span className="text-zinc-200">README.md</span> 或 <span className="text-zinc-200">samples/...</span>）并输入分析指令
            </div>
            <div className="text-[11px] font-mono text-zinc-600">
              或切换到左侧「诊断」探测本机 MCP 与逆向工具链状态
            </div>
          </div>
        </div>
      )}
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        minZoom={0.2}
        maxZoom={2.0}
        panOnDrag={true}
        selectionOnDrag={false}
        panOnScroll={false}
        zoomOnScroll={true}
        nodesDraggable={true}
        elementsSelectable={true}
        proOptions={{ hideAttribution: true }}
      >
        <Background variant={BackgroundVariant.Dots} gap={24} size={1.25} color="#3f3f46" />
        <Controls showInteractive={false} className="!m-4 !mb-44 !border-zinc-800 !bg-[#121215]" />
      </ReactFlow>
    </div>
  );
}

export function CanvasGraph(props: CanvasGraphProps) {
  return (
    <ReactFlowProvider>
      <FlowInner {...props} />
    </ReactFlowProvider>
  );
}
