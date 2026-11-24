"use client";

import React, { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useTheme } from "next-themes";
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  useNodesState,
  useEdgesState,
  MarkerType,
  type Node,
  type Edge,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Download, Save, Search, Image as ImageIcon } from "lucide-react";
import { ConfidenceBadge } from "@/components/osint/Badges";
import { formatDateTime } from "@/lib/utils";

interface GraphEntity {
  id: string;
  entity_type: string;
  canonical_value: string;
  label: string;
  confidence: string;
  attributes: Record<string, unknown>;
  layout_position?: { x: number; y: number } | null;
  last_seen_at: string;
}

interface GraphRelationship {
  id: string;
  source_entity_id: string;
  target_entity_id: string;
  relationship_type: string;
  source_provider: string;
  evidence_source_id: string | null;
  confidence: string;
  verification_status: string;
  observed_at: string;
  citation_label?: string | null;
  source_url?: string | null;
}

const TYPE_COLORS: Record<string, string> = {
  domain: "#d97706",
  ip: "#b45309",
  asn: "#92400e",
  url: "#059669",
  certificate: "#eab308",
  organization: "#ea580c",
  public_profile: "#ca8a04",
  email: "#16a34a",
  phone: "#a16207",
  file_hash: "#dc2626",
};

function GraphCanvas() {
  const searchParams = useSearchParams();
  const { resolvedTheme } = useTheme();
  const [mounted, setMounted] = useState(false);
  const isDark = mounted && resolvedTheme === "dark";
  const investigationId = searchParams.get("investigationId") ?? "";

  useEffect(() => {
    setMounted(true);
  }, []);

  const [entities, setEntities] = useState<GraphEntity[]>([]);
  const [relationships, setRelationships] = useState<GraphRelationship[]>([]);
  const [typeFilter, setTypeFilter] = useState("all");
  const [searchFilter, setSearchFilter] = useState("");
  const [selectedEntity, setSelectedEntity] = useState<GraphEntity | null>(null);
  const [selectedRel, setSelectedRel] = useState<GraphRelationship | null>(null);
  const [saveBanner, setSaveBanner] = useState<string | null>(null);

  const [nodes, setNodes, onNodesChange] = useNodesState<Node>([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<Edge>([]);

  const loadGraph = useCallback(async () => {
    const qs = investigationId ? `?investigationId=${encodeURIComponent(investigationId)}` : "";
    const res = await fetch(`/api/graph${qs}`);
    if (!res.ok) return;
    const data = await res.json();
    setEntities(data.entities ?? []);
    setRelationships(data.relationships ?? []);
  }, [investigationId]);

  useEffect(() => {
    loadGraph();
  }, [loadGraph]);

  const filteredEntities = useMemo(() => {
    return entities.filter((e) => {
      if (typeFilter !== "all" && e.entity_type !== typeFilter) return false;
      if (
        searchFilter.trim() &&
        !e.canonical_value.toLowerCase().includes(searchFilter.toLowerCase()) &&
        !e.label.toLowerCase().includes(searchFilter.toLowerCase())
      ) {
        return false;
      }
      return true;
    });
  }, [entities, typeFilter, searchFilter]);

  useEffect(() => {
    const visibleIds = new Set(filteredEntities.map((e) => e.id));
    const radius = Math.max(220, filteredEntities.length * 28);

    const rfNodes: Node[] = filteredEntities.map((ent, idx) => {
      const angle = (2 * Math.PI * idx) / Math.max(1, filteredEntities.length);
      const pos = ent.layout_position ?? {
        x: Math.round(420 + radius * Math.cos(angle)),
        y: Math.round(300 + radius * Math.sin(angle)),
      };
      const accent = TYPE_COLORS[ent.entity_type] ?? "#a16207";
      return {
        id: ent.id,
        position: pos,
        data: {
          label: `[${ent.entity_type.toUpperCase()}] ${ent.label}`,
          entity: ent,
        },
        style: {
          background: isDark ? "#231e18" : "#ffffff",
          color: isDark ? "#fef3c7" : "#1c1917",
          border: `2px solid ${accent}`,
          borderRadius: "10px",
          padding: "9px 12px",
          fontSize: "12px",
          fontWeight: 600,
          fontFamily: "JetBrains Mono, monospace",
          boxShadow: isDark
            ? "0 4px 12px rgba(0,0,0,0.35)"
            : "0 4px 12px rgba(180,130,30,0.14)",
          maxWidth: "250px",
        },
      };
    });

    const edgeColor = isDark ? "#fbbf24" : "#d97706";
    const rfEdges: Edge[] = relationships
      .filter((r) => visibleIds.has(r.source_entity_id) && visibleIds.has(r.target_entity_id))
      .map((r) => ({
        id: r.id,
        source: r.source_entity_id,
        target: r.target_entity_id,
        label: `${r.relationship_type} (${r.confidence})`,
        data: { relationship: r },
        markerEnd: { type: MarkerType.ArrowClosed, color: edgeColor },
        style: {
          stroke: r.verification_status === "disputed" ? "#dc2626" : edgeColor,
          strokeWidth: 1.8,
        },
        labelStyle: {
          fill: isDark ? "#fde68a" : "#44403c",
          fontSize: 11,
          fontWeight: 600,
          fontFamily: "monospace",
        },
        labelBgStyle: {
          fill: isDark ? "#1c1917" : "#fffbeb",
          fillOpacity: 0.92,
        },
      }));

    setNodes(rfNodes);
    setEdges(rfEdges);
  }, [filteredEntities, relationships, isDark, setNodes, setEdges]);

  async function handleSaveLayout() {
    const positions = nodes.map((n) => ({
      entityId: n.id,
      x: Math.round(n.position.x),
      y: Math.round(n.position.y),
    }));
    const res = await fetch("/api/graph", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "save_positions", positions }),
    });
    if (res.ok) {
      setSaveBanner("Graph node layout saved to PostgreSQL.");
      setTimeout(() => setSaveBanner(null), 3000);
    }
  }

  async function updateEdgeVerification(status: string) {
    if (!selectedRel) return;
    const res = await fetch("/api/graph", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        action: "update_verification",
        relationshipId: selectedRel.id,
        verificationStatus: status,
      }),
    });
    if (res.ok) {
      setSelectedRel({ ...selectedRel, verification_status: status });
      loadGraph();
    }
  }

  function exportGraphJson() {
    const blob = new Blob(
      [JSON.stringify({ exportedAt: new Date().toISOString(), entities: filteredEntities, relationships }, null, 2)],
      { type: "application/json" }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sentinel-investigation-graph.json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function exportGraphSvgImage() {
    const posMap = new Map(nodes.map((n) => [n.id, n.position]));
    const linesSvg = edges
      .map((e) => {
        const s = posMap.get(e.source);
        const t = posMap.get(e.target);
        if (!s || !t) return "";
        return `<line x1="${s.x + 95}" y1="${s.y + 18}" x2="${t.x + 95}" y2="${t.y + 18}" stroke="#d97706" stroke-width="1.8" />`;
      })
      .join("\n");
    const nodesSvg = nodes
      .map((n) => {
        const label = String(n.data.label).replace(/[<>&"]/g, "");
        return `<g transform="translate(${n.position.x},${n.position.y})"><rect width="200" height="38" rx="8" fill="#ffffff" stroke="#d97706" stroke-width="2" /><text x="10" y="23" fill="#1c1917" font-family="monospace" font-size="11" font-weight="bold">${label.slice(0, 28)}</text></g>`;
      })
      .join("\n");
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="800" viewBox="0 0 1200 800"><rect width="100%" height="100%" fill="#fffdf5"/>${linesSvg}${nodesSvg}</svg>`;
    const blob = new Blob([svg], { type: "image/svg+xml" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "sentinel-investigation-graph.svg";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-foreground">
            Interactive Entity-Relationship Graph
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Provenance-backed entities and relationships. Coincidental handle matches are never
            auto-merged into confirmed human identities.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleSaveLayout}
            className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400 bg-amber-100 px-3.5 py-2 text-xs font-bold text-amber-950 hover:bg-amber-200 dark:border-amber-500/40 dark:bg-amber-500/20 dark:text-amber-200 transition-colors"
          >
            <Save className="h-4 w-4" />
            <span>Save Layout</span>
          </button>
          <button
            type="button"
            onClick={exportGraphJson}
            className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card px-3.5 py-2 text-xs font-semibold text-foreground hover:border-amber-400 transition-colors"
          >
            <Download className="h-4 w-4 text-amber-700 dark:text-amber-300" />
            <span>JSON</span>
          </button>
          <button
            type="button"
            onClick={exportGraphSvgImage}
            className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-card px-3.5 py-2 text-xs font-semibold text-foreground hover:border-amber-400 transition-colors"
          >
            <ImageIcon className="h-4 w-4 text-amber-700 dark:text-amber-300" />
            <span>SVG Image</span>
          </button>
        </div>
      </div>

      {saveBanner && (
        <div className="rounded-xl border border-emerald-300 bg-emerald-50 px-4 py-2.5 text-sm font-medium text-emerald-900 dark:border-emerald-500/40 dark:bg-emerald-500/10 dark:text-emerald-200">
          {saveBanner}
        </div>
      )}

      {/* Search & Filter Bar */}
      <div className="flex flex-wrap items-center gap-3 rounded-2xl border border-border bg-card p-3.5 shadow-sm">
        <select
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
          className="rounded-lg border border-input bg-background px-3.5 py-2 text-sm font-medium text-foreground focus:border-amber-500 focus:outline-none"
        >
          <option value="all">All Entity Types ({entities.length})</option>
          <option value="domain">Domain</option>
          <option value="ip">IP</option>
          <option value="asn">ASN</option>
          <option value="url">URL</option>
          <option value="certificate">Certificate</option>
          <option value="organization">Organization</option>
          <option value="public_profile">Public Profile</option>
          <option value="email">Email</option>
          <option value="file_hash">File Hash</option>
        </select>

        <div className="relative flex-1 min-w-[220px]">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-amber-700 dark:text-amber-400" />
          <input
            type="text"
            value={searchFilter}
            onChange={(e) => setSearchFilter(e.target.value)}
            placeholder="Search graph entities..."
            className="w-full rounded-lg border border-input bg-background pl-9 pr-3.5 py-2 text-sm font-mono text-foreground focus:border-amber-500 focus:outline-none"
          />
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-9 h-[580px] rounded-2xl border border-border bg-amber-50/40 dark:bg-stone-950 overflow-hidden shadow-sm">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeClick={(_, node) => {
              setSelectedRel(null);
              setSelectedEntity(node.data.entity as GraphEntity);
            }}
            onEdgeClick={(_, edge) => {
              setSelectedEntity(null);
              setSelectedRel(edge.data?.relationship as GraphRelationship);
            }}
            fitView
          >
            <Background color={isDark ? "#44403c" : "#e7d3a8"} gap={22} />
            <Controls />
            <MiniMap
              nodeColor="#d97706"
              maskColor={isDark ? "rgba(28,25,23,0.75)" : "rgba(255,251,235,0.78)"}
            />
          </ReactFlow>
        </div>

        {/* Evidence & Verification Inspector Drawer */}
        <div className="lg:col-span-3 rounded-2xl border border-border bg-card p-5 space-y-3.5 text-sm shadow-sm">
          <h2 className="text-xs font-bold uppercase tracking-wider text-amber-900 dark:text-amber-300">
            Provenance & Edge Inspector
          </h2>

          {!selectedEntity && !selectedRel && (
            <p className="text-sm text-muted-foreground leading-relaxed">
              Click any entity node or directed relationship edge to inspect its observation
              timestamp, confidence level, evidence citation, and verification status.
            </p>
          )}

          {selectedEntity && (
            <div className="space-y-3">
              <div className="font-mono text-sm text-amber-800 dark:text-amber-300 font-bold break-all">
                {selectedEntity.canonical_value}
              </div>
              <div className="flex items-center gap-2">
                <span className="uppercase font-mono text-xs font-semibold rounded-md bg-secondary px-2.5 py-0.5">
                  {selectedEntity.entity_type}
                </span>
                <ConfidenceBadge level={selectedEntity.confidence} />
              </div>
              <div className="text-xs font-mono text-muted-foreground">
                Last Seen: {formatDateTime(selectedEntity.last_seen_at)}
              </div>
              <pre className="max-h-60 overflow-auto rounded-lg border border-border bg-background p-3 font-mono text-xs text-foreground/90">
                {JSON.stringify(selectedEntity.attributes, null, 2)}
              </pre>
            </div>
          )}

          {selectedRel && (
            <div className="space-y-3">
              <div className="font-mono font-bold text-amber-800 dark:text-amber-300">
                {selectedRel.relationship_type}
              </div>
              <div className="text-xs">
                <span className="text-muted-foreground">Provider: </span>
                <span className="font-mono font-semibold">{selectedRel.source_provider}</span>
              </div>
              <div className="flex items-center gap-2 text-xs">
                <span className="text-muted-foreground">Confidence:</span>
                <ConfidenceBadge level={selectedRel.confidence} />
              </div>
              <div className="text-xs font-mono text-muted-foreground">
                Observed: {formatDateTime(selectedRel.observed_at)}
              </div>
              {selectedRel.citation_label && (
                <div className="rounded-lg border border-border bg-background p-2.5 text-xs">
                  Citation: {selectedRel.citation_label}
                </div>
              )}
              <div>
                <label className="block text-xs font-semibold mb-1.5">
                  Analyst Verification Status
                </label>
                <select
                  value={selectedRel.verification_status}
                  onChange={(e) => updateEdgeVerification(e.target.value)}
                  className="w-full rounded-lg border border-input bg-background px-3 py-2 text-xs font-medium"
                >
                  <option value="automated">Automated Observation</option>
                  <option value="analyst_verified">Analyst Verified</option>
                  <option value="coincidental_match">Coincidental Match (Non-Attributed)</option>
                  <option value="disputed">Disputed / False Positive</option>
                </select>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export default function InvestigationGraphPage() {
  return (
    <Suspense fallback={<div className="text-sm text-muted-foreground">Loading graph...</div>}>
      <GraphCanvas />
    </Suspense>
  );
}
