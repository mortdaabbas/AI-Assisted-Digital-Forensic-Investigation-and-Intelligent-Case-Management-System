import { useMemo, useState } from "react";
import { Canvas } from "@react-three/fiber";
import { Html, Line, OrbitControls, Stars } from "@react-three/drei";
import type { GraphLink, GraphNode } from "@/types";
import { engineLabel, humanize } from "@/lib/format";
import { useAppStore } from "@/store/app";
import { cn } from "@/lib/cn";

type Vec3 = [number, number, number];

interface ConstellationProps {
  nodes: GraphNode[];
  links: GraphLink[];
  selectedId: string | null;
  onSelect: (id: string | null) => void;
}

const VERDICT_COLORS: Record<string, string> = {
  MALICIOUS: "#ff6b6b",
  SUSPICIOUS: "#f5b955",
  BENIGN: "#5fe3b0",
};
const ENGINE_COLORS: Record<string, string> = {
  eventlog: "#4ed2e4",
  memory: "#9b8cff",
  cmdline: "#cfa55e",
};

function nodeColor(node: GraphNode): string {
  switch (node.kind) {
    case "case":
      return VERDICT_COLORS[node.verdict || ""] || "#7489a5";
    case "run":
      return ENGINE_COLORS[node.engine || ""] || "#7489a5";
    case "model":
      return node.retired ? "#8f8068" : "#e2c283";
    case "dataset":
      return "#5fe3b0";
    default:
      return "#9fb2cb";
  }
}

function nodeSize(node: GraphNode): number {
  if (node.kind === "case") return 0.36;
  if (node.kind === "model") return node.retired ? 0.28 : 0.4;
  if (node.kind === "dataset") return 0.32;
  return 0.17;
}

function linkColor(kind: string): string {
  if (kind === "scored_by") return "#cfa55e";
  if (kind === "recorded_model_link") return "#f5b955";
  if (kind === "trained_on") return "#5fe3b0";
  if (kind === "uses_dataset") return "#4ed2e4";
  return "#4ed2e4";
}

function linkOpacity(kind: string): number {
  if (kind === "recorded_model_link") return 0.36;
  if (kind === "uses_dataset") return 0.16;
  if (kind === "trained_on") return 0.2;
  return 0.22;
}

function buildPositions(nodes: GraphNode[], links: GraphLink[]): Record<string, Vec3> {
  const positions: Record<string, Vec3> = {};
  const datasets = nodes.filter((node) => node.kind === "dataset");
  const models = nodes.filter((node) => node.kind === "model");
  const cases = nodes.filter((node) => node.kind === "case");
  const runs = nodes.filter((node) => node.kind === "run");

  datasets.forEach((node, index) => {
    const angle = (index / Math.max(datasets.length, 1)) * Math.PI * 2 + 0.5;
    positions[node.id] = [Math.cos(angle) * 2.0, Math.sin(index * 1.7) * 0.5, Math.sin(angle) * 2.0];
  });
  models.forEach((node, index) => {
    const angle = (index / Math.max(models.length, 1)) * Math.PI * 2 + 0.2;
    positions[node.id] = [Math.cos(angle) * 3.9, Math.cos(index * 1.3) * 0.9, Math.sin(angle) * 3.9];
  });

  const caseAngles = new Map<string, number>();
  const caseIndex = new Map<string, number>();
  cases.forEach((node, index) => {
    const angle = (index / Math.max(cases.length, 1)) * Math.PI * 2 + 0.3;
    const radius = 7.1 + (index % 3) * 0.45;
    const pos: Vec3 = [
      Math.cos(angle) * radius,
      Math.sin(index * 0.93) * 1.25,
      Math.sin(angle) * radius * 0.78,
    ];
    positions[node.id] = pos;
    caseAngles.set(node.id, angle);
    caseIndex.set(node.id, 0);
  });

  const runParent = new Map<string, string>();
  for (const link of links) {
    if (link.kind === "has_run" && link.source.startsWith("case:") && link.target.startsWith("run:")) {
      runParent.set(link.target, link.source);
    }
  }

  const totalRuns = Math.max(runs.length, 1);
  runs.forEach((node, index) => {
    const parent = runParent.get(node.id);
    const parentPos = parent ? positions[parent] : undefined;
    if (parentPos && parent) {
      const sibling = caseIndex.get(parent) || 0;
      caseIndex.set(parent, sibling + 1);
      const baseAngle = caseAngles.get(parent) || 0;
      const angle = baseAngle + 0.55 + sibling * 1.15;
      const radius = 1.25 + (sibling % 2) * 0.25;
      positions[node.id] = [
        parentPos[0] + Math.cos(angle) * radius,
        parentPos[1] + (sibling % 2 === 0 ? 0.42 : -0.42),
        parentPos[2] + Math.sin(angle) * radius * 0.8,
      ];
    } else {
      const angle = (index / totalRuns) * Math.PI * 2;
      positions[node.id] = [Math.cos(angle) * 8.8, 0.6, Math.sin(angle) * 7.2];
    }
  });

  for (const node of nodes) {
    if (!positions[node.id]) positions[node.id] = [0, 0, 0];
  }
  return positions;
}

function NodeMesh({
  node,
  position,
  selected,
  hovered,
  onSelect,
  onHover,
}: {
  node: GraphNode;
  position: Vec3;
  selected: boolean;
  hovered: boolean;
  onSelect: (id: string) => void;
  onHover: (id: string | null) => void;
}) {
  const color = nodeColor(node);
  const size = nodeSize(node);
  const active = selected || hovered;
  return (
    <group position={position}>
      <mesh
        scale={active ? 1.45 : 1}
        onClick={(event) => {
          event.stopPropagation();
          onSelect(node.id);
        }}
        onPointerOver={(event) => {
          event.stopPropagation();
          onHover(node.id);
          document.body.style.cursor = "pointer";
        }}
        onPointerOut={(event) => {
          event.stopPropagation();
          onHover(null);
          document.body.style.cursor = "auto";
        }}
      >
        {node.kind === "case" ? (
          <icosahedronGeometry args={[size, 0]} />
        ) : node.kind === "model" ? (
          <octahedronGeometry args={[size, 0]} />
        ) : node.kind === "dataset" ? (
          <boxGeometry args={[size * 1.5, size * 1.5, size * 1.5]} />
        ) : (
          <sphereGeometry args={[size, 16, 16]} />
        )}
        <meshStandardMaterial
          color={color}
          emissive={color}
          emissiveIntensity={active ? 2.1 : 0.85}
          roughness={0.28}
          metalness={0.35}
        />
      </mesh>
      {active && (
        <mesh rotation={[Math.PI / 2, 0, 0]}>
          <torusGeometry args={[size * 2.3, 0.018, 8, 48]} />
          <meshBasicMaterial color={color} transparent opacity={0.7} />
        </mesh>
      )}
      {selected && (
        <Html position={[0, size * 2.7 + 0.2, 0]} center distanceFactor={11} zIndexRange={[20, 0]} style={{ pointerEvents: "none" }}>
          <div className="whitespace-nowrap rounded-lg border border-white/12 bg-ink-950/92 px-2.5 py-1 text-[10px] font-semibold text-mist-100 shadow-xl backdrop-blur">
            {node.label}
            {node.verdict ? <span className="ml-1.5 text-mist-400">· {humanize(node.verdict)}</span> : null}
          </div>
        </Html>
      )}
    </group>
  );
}

function Scene({
  nodes,
  links,
  positions,
  selectedId,
  onSelect,
}: {
  nodes: GraphNode[];
  links: GraphLink[];
  positions: Record<string, Vec3>;
  selectedId: string | null;
  onSelect: (id: string | null) => void;
}) {
  const [hovered, setHovered] = useState<string | null>(null);
  const reducedMotion = useAppStore((state) => state.settings.reducedMotion);
  const ambientMotion = useAppStore((state) => state.settings.ambientMotion);

  const renderedLinks = useMemo(
    () =>
      links
        .filter((link) => positions[link.source] && positions[link.target])
        .map((link, index) => ({ link, index })),
    [links, positions],
  );

  return (
    <>
      <fog attach="fog" args={["#050910", 19, 40]} />
      <ambientLight intensity={0.55} />
      <pointLight position={[6, 10, 8]} intensity={140} color="#7ee4f1" distance={40} />
      <pointLight position={[-9, -6, -7]} intensity={90} color="#cfa55e" distance={40} />
      <Stars radius={55} depth={42} count={1100} factor={2.4} saturation={0} fade speed={ambientMotion && !reducedMotion ? 0.5 : 0} />

      {renderedLinks.map(({ link, index }) => (
        <Line
          key={`${link.source}-${link.target}-${index}`}
          points={[positions[link.source], positions[link.target]]}
          color={linkColor(link.kind)}
          lineWidth={0.7}
          transparent
          opacity={linkOpacity(link.kind)}
        />
      ))}

      {nodes.map((node) => (
        <NodeMesh
          key={node.id}
          node={node}
          position={positions[node.id]}
          selected={selectedId === node.id}
          hovered={hovered === node.id}
          onSelect={(id) => onSelect(selectedId === id ? null : id)}
          onHover={setHovered}
        />
      ))}

      <OrbitControls
        makeDefault
        enablePan={false}
        enableDamping
        dampingFactor={0.08}
        rotateSpeed={0.62}
        zoomSpeed={0.7}
        minDistance={7}
        maxDistance={30}
        autoRotate={ambientMotion && !reducedMotion}
        autoRotateSpeed={0.5}
      />
    </>
  );
}

function Constellation2D({
  nodes,
  links,
  positions,
  selectedId,
  onSelect,
}: {
  nodes: GraphNode[];
  links: GraphLink[];
  positions: Record<string, Vec3>;
  selectedId: string | null;
  onSelect: (id: string | null) => void;
}) {
  const project = (pos: Vec3): [number, number] => [450 + pos[0] * 42, 280 + pos[2] * 30 - pos[1] * 28];
  const selectedNode = nodes.find((node) => node.id === selectedId);
  return (
    <div className="relative h-full w-full">
      <svg viewBox="0 0 900 560" className="h-full w-full" role="img" aria-label="Evidence constellation (2D fallback)">
        <defs>
          <radialGradient id="constellation-2d-bg" cx="50%" cy="50%" r="55%">
            <stop offset="0%" stopColor="#13253b" stopOpacity="0.7" />
            <stop offset="100%" stopColor="#050910" stopOpacity="0" />
          </radialGradient>
        </defs>
        <rect width="900" height="560" fill="url(#constellation-2d-bg)" />
        {links.map((link, index) => {
          const a = positions[link.source];
          const b = positions[link.target];
          if (!a || !b) return null;
          const [x1, y1] = project(a);
          const [x2, y2] = project(b);
          return (
            <line
              key={`${link.source}-${link.target}-${index}`}
              x1={x1}
              y1={y1}
              x2={x2}
              y2={y2}
              stroke={linkColor(link.kind)}
              strokeOpacity={linkOpacity(link.kind)}
              strokeWidth={0.8}
              strokeDasharray={link.kind === "recorded_model_link" ? "5 4" : undefined}
            />
          );
        })}
        {nodes.map((node) => {
          const [cx, cy] = project(positions[node.id]);
          const selected = node.id === selectedId;
          const radius = selected ? 11 : node.kind === "case" ? 7 : node.kind === "run" ? 3.5 : 6;
          return (
            <g
              key={node.id}
              className="cursor-pointer"
              onClick={() => onSelect(selected ? null : node.id)}
            >
              <circle cx={cx} cy={cy} r={radius + 6} fill="transparent" />
              <circle
                cx={cx}
                cy={cy}
                r={radius}
                fill={nodeColor(node)}
                fillOpacity={selected ? 1 : 0.78}
                stroke={selected ? "#ffffff" : "none"}
                strokeWidth={selected ? 1.5 : 0}
              />
              {selected && (
                <text x={cx} y={cy - radius - 8} textAnchor="middle" className="fill-mist-100" fontSize="11" fontWeight="600">
                  {node.label}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <div className="pointer-events-none absolute bottom-3 left-3 rounded-lg border border-white/8 bg-ink-950/80 px-2.5 py-1 text-[10px] text-mist-400">
        2D fallback {selectedNode ? `· ${selectedNode.label}` : "· click a node"}
      </div>
    </div>
  );
}

function supportsWebGL(): boolean {
  try {
    const canvas = document.createElement("canvas");
    return Boolean(canvas.getContext("webgl2") || canvas.getContext("webgl"));
  } catch {
    return false;
  }
}

export default function Constellation({ nodes, links, selectedId, onSelect }: ConstellationProps) {
  const disable3d = useAppStore((state) => state.settings.disable3d);
  const webgl = useMemo(() => supportsWebGL(), []);
  const positions = useMemo(() => buildPositions(nodes, links), [nodes, links]);

  if (disable3d || !webgl) {
    return (
      <Constellation2D
        nodes={nodes}
        links={links}
        positions={positions}
        selectedId={selectedId}
        onSelect={onSelect}
      />
    );
  }

  return (
    <div className={cn("relative h-full w-full")}>
      <Canvas
        dpr={[1, 1.75]}
        camera={{ position: [0, 8.4, 17.5], fov: 44 }}
        gl={{ antialias: true, alpha: true, powerPreference: "high-performance" }}
        onPointerMissed={() => onSelect(null)}
      >
        <Scene
          nodes={nodes}
          links={links}
          positions={positions}
          selectedId={selectedId}
          onSelect={onSelect}
        />
      </Canvas>
    </div>
  );
}

export function nodeKindLabel(kind: string): string {
  return humanize(kind);
}

export function nodeEngineLabel(engine: string | null | undefined): string {
  return engine ? engineLabel(engine) : "—";
}
