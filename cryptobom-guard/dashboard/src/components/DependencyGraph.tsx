import React, { useMemo, useState } from "react";
import type { NormalizedFinding, SeverityType } from "../types";

interface DependencyGraphProps {
  findings: NormalizedFinding[];
  onSelectAlgorithm?: (algorithm: string) => void;
}

const SEVERITY_COLORS: Record<SeverityType, string> = {
  CRITICAL: "#ef4444",
  HIGH: "#f97316",
  MEDIUM: "#D4AF37",
  LOW: "#22c55e",
};

const SEVERITY_ORDER: SeverityType[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

export const DependencyGraph: React.FC<DependencyGraphProps> = ({
  findings,
  onSelectAlgorithm,
}) => {
  const [hoveredNode, setHoveredNode] = useState<string | null>(null);

  const { sources, primitives, risks, links, svgHeight } = useMemo(() => {
    const sourceSet = Array.from(new Set(findings.map((f) => f.shortLocation)));
    const primitiveMap = new Map<string, SeverityType>();

    for (const f of findings) {
      const existing = primitiveMap.get(f.algorithm);
      if (
        !existing ||
        SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(existing)
      ) {
        primitiveMap.set(f.algorithm, f.severity);
      }
    }

    const primList = Array.from(primitiveMap.entries()).map(([name, sev]) => ({
      name,
      severity: sev,
    }));

    const activeRisks = SEVERITY_ORDER.filter((r) =>
      primList.some((p) => p.severity === r)
    );

    const maxRows = Math.max(sourceSet.length, primList.length, activeRisks.length, 4);
    const rowHeight = 46;
    const height = Math.max(320, maxRows * rowHeight + 80);

    const distributeY = (index: number, total: number) => {
      const usable = height - 80;
      if (total <= 1) return height / 2;
      return 48 + (index * usable) / (total - 1);
    };

    const srcNodes = sourceSet.map((label, idx) => ({
      id: `src:${label}`,
      label,
      x: 40,
      y: distributeY(idx, sourceSet.length),
    }));

    const primNodes = primList.map((item, idx) => ({
      id: `prim:${item.name}`,
      label: item.name,
      severity: item.severity,
      x: 420,
      y: distributeY(idx, primList.length),
    }));

    const riskNodes = activeRisks.map((sev, idx) => ({
      id: `risk:${sev}`,
      label: sev,
      severity: sev,
      x: 800,
      y: distributeY(idx, activeRisks.length),
    }));

    const edgeSet = new Set<string>();
    const edgeList: Array<{
      id: string;
      fromId: string;
      toId: string;
      x1: number;
      y1: number;
      x2: number;
      y2: number;
      color: string;
    }> = [];

    for (const f of findings) {
      const sNode = srcNodes.find((n) => n.label === f.shortLocation);
      const pNode = primNodes.find((n) => n.label === f.algorithm);
      if (sNode && pNode) {
        const key = `${sNode.id}->${pNode.id}`;
        if (!edgeSet.has(key)) {
          edgeSet.add(key);
          edgeList.push({
            id: key,
            fromId: sNode.id,
            toId: pNode.id,
            x1: sNode.x + 190,
            y1: sNode.y,
            x2: pNode.x,
            y2: pNode.y,
            color: SEVERITY_COLORS[f.severity],
          });
        }
      }
    }

    for (const pNode of primNodes) {
      const rNode = riskNodes.find((r) => r.label === pNode.severity);
      if (rNode) {
        const key = `${pNode.id}->${rNode.id}`;
        edgeList.push({
          id: key,
          fromId: pNode.id,
          toId: rNode.id,
          x1: pNode.x + 220,
          y1: pNode.y,
          x2: rNode.x,
          y2: rNode.y,
          color: SEVERITY_COLORS[pNode.severity],
        });
      }
    }

    return {
      sources: srcNodes,
      primitives: primNodes,
      risks: riskNodes,
      links: edgeList,
      svgHeight: height,
    };
  }, [findings]);

  const isEdgeHighlighted = (fromId: string, toId: string) => {
    if (!hoveredNode) return true;
    return fromId === hoveredNode || toId === hoveredNode;
  };

  return (
    <div className="rounded-xl border border-[#262626] bg-[#141414] p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold text-zinc-100">
            Cryptographic Dependency Graph
          </h2>
          <p className="text-xs text-zinc-400">
            Files &amp; Endpoints &rarr; Cryptographic Primitives &rarr; HNDL Risk Level
            (hover nodes to trace, click a primitive to filter table)
          </p>
        </div>
        <div className="flex items-center gap-4 text-xs text-zinc-400">
          {SEVERITY_ORDER.map((sev) => (
            <span key={sev} className="flex items-center gap-1.5">
              <span
                className="inline-block h-2.5 w-2.5 rounded-full"
                style={{ backgroundColor: SEVERITY_COLORS[sev] }}
              />
              {sev}
            </span>
          ))}
        </div>
      </div>

      <div className="overflow-x-auto">
        <svg
          viewBox={`0 0 980 ${svgHeight}`}
          className="h-auto w-full min-w-[760px]"
          role="img"
          aria-label="Cryptographic Dependency Graph"
        >
          {/* Column headers */}
          <text x="40" y="22" fill="#a1a1aa" fontSize="11" fontWeight="600">
            FILES / SERVICES
          </text>
          <text x="420" y="22" fill="#a1a1aa" fontSize="11" fontWeight="600">
            CRYPTOGRAPHIC PRIMITIVES
          </text>
          <text x="800" y="22" fill="#a1a1aa" fontSize="11" fontWeight="600">
            RISK LEVEL
          </text>

          {/* Curved edges */}
          {links.map((edge) => {
            const active = isEdgeHighlighted(edge.fromId, edge.toId);
            const midX = (edge.x1 + edge.x2) / 2;
            const d = `M ${edge.x1} ${edge.y1} C ${midX} ${edge.y1}, ${midX} ${edge.y2}, ${edge.x2} ${edge.y2}`;
            return (
              <path
                key={edge.id}
                d={d}
                fill="none"
                stroke={edge.color}
                strokeWidth={hoveredNode && active ? 2.4 : 1.5}
                strokeOpacity={active ? 0.72 : 0.12}
              />
            );
          })}

          {/* Source nodes */}
          {sources.map((node) => {
            const dimmed = hoveredNode !== null && hoveredNode !== node.id;
            return (
              <g
                key={node.id}
                transform={`translate(${node.x}, ${node.y - 16})`}
                onMouseEnter={() => setHoveredNode(node.id)}
                onMouseLeave={() => setHoveredNode(null)}
                className="cursor-pointer"
                opacity={dimmed ? 0.45 : 1}
              >
                <rect
                  width="190"
                  height="32"
                  rx="6"
                  fill="#090909"
                  stroke={hoveredNode === node.id ? "#D4AF37" : "#262626"}
                  strokeWidth="1.2"
                />
                <text
                  x="10"
                  y="20"
                  fill="#e4e4e7"
                  fontSize="11"
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                >
                  {node.label.length > 24
                    ? `${node.label.slice(0, 22)}..`
                    : node.label}
                </text>
              </g>
            );
          })}

          {/* Primitive nodes */}
          {primitives.map((node) => {
            const color = SEVERITY_COLORS[node.severity];
            const dimmed = hoveredNode !== null && hoveredNode !== node.id;
            return (
              <g
                key={node.id}
                transform={`translate(${node.x}, ${node.y - 16})`}
                onMouseEnter={() => setHoveredNode(node.id)}
                onMouseLeave={() => setHoveredNode(null)}
                onClick={() => onSelectAlgorithm?.(node.label)}
                className="cursor-pointer"
                opacity={dimmed ? 0.45 : 1}
              >
                <rect
                  width="220"
                  height="32"
                  rx="6"
                  fill="#090909"
                  stroke={hoveredNode === node.id ? "#D4AF37" : color}
                  strokeWidth="1.3"
                />
                <circle cx="14" cy="16" r="4" fill={color} />
                <text
                  x="26"
                  y="20"
                  fill="#f4f4f5"
                  fontSize="11"
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                >
                  {node.label.length > 24
                    ? `${node.label.slice(0, 22)}..`
                    : node.label}
                </text>
              </g>
            );
          })}

          {/* Risk nodes */}
          {risks.map((node) => {
            const color = SEVERITY_COLORS[node.severity];
            const dimmed = hoveredNode !== null && hoveredNode !== node.id;
            return (
              <g
                key={node.id}
                transform={`translate(${node.x}, ${node.y - 16})`}
                onMouseEnter={() => setHoveredNode(node.id)}
                onMouseLeave={() => setHoveredNode(null)}
                className="cursor-pointer"
                opacity={dimmed ? 0.45 : 1}
              >
                <rect
                  width="130"
                  height="32"
                  rx="6"
                  fill="#090909"
                  stroke={color}
                  strokeWidth="1.5"
                />
                <text
                  x="65"
                  y="20"
                  textAnchor="middle"
                  fill={color}
                  fontSize="11"
                  fontWeight="700"
                >
                  {node.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};

