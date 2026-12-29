import React, { useEffect, useMemo, useRef, useState } from 'react';
import { AnchorLink, AssetRecord, ExplorationEdge, ExplorationNode } from '../types';

interface DualGraphProps {
  nodes: ExplorationNode[];
  edges: ExplorationEdge[];
  anchors: AnchorLink[];
  assets: AssetRecord[];
  coveragePercent: number;
  killChainCount?: number;
  fullViewport?: boolean;
  onExitFullscreen?: () => void;
}

interface PositionedNode {
  id: string;
  kind: 'asset' | 'node';
  subType: string;
  status: string;
  label: string;
  body: string;
  x: number;
  y: number;
  pearlColor: string;
  inKillChain: boolean;
}

const COL_INDEX: Record<string, number> = {
  asset: 0,
  goal: 1,
  intent: 2,
  fact: 3,
  hint: 3,
  finding: 4
};

function drawRoundedCard(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number
) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

export const DualGraphCanvas: React.FC<DualGraphProps> = ({
  nodes,
  edges,
  anchors,
  assets,
  coveragePercent,
  killChainCount = 0,
  fullViewport,
  onExitFullscreen
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [dims, setDims] = useState({ w: 800, h: 520 });
  const [pan, setPan] = useState({ x: 80, y: 70 });
  const [zoom, setZoom] = useState(1.0);
  const [dragging, setDragging] = useState(false);
  const dragOrigin = useRef({ x: 0, y: 0 });
  const [selected, setSelected] = useState<PositionedNode | null>(null);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const updateSize = () => {
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        setDims({ w: Math.floor(rect.width), h: Math.floor(rect.height) });
      }
    };
    updateSize();
    const ro = new ResizeObserver(updateSize);
    ro.observe(el);
    return () => ro.disconnect();
  }, [fullViewport]);

  const layout = useMemo(() => {
    const anchoredSet = new Set((anchors || []).map((a) => a.asset_id));
    const colRows: Record<number, number> = { 0: 0, 1: 0, 2: 0, 3: 0, 4: 0 };
    const items: PositionedNode[] = [];

    (assets || []).forEach((a) => {
      const row = colRows[0]++;
      const tested = anchoredSet.has(a.id);
      items.push({
        id: a.id,
        kind: 'asset',
        subType: 'Surface Asset',
        status: tested ? 'Verified' : 'Discovered',
        label: a.canonical_value,
        body: `Host: ${a.host}\nPort: ${a.port ?? 'Default'}\nState: ${a.enrichment_status}`,
        x: 130,
        y: 100 + row * 94,
        pearlColor: tested ? '#34D399' : '#CBD5E1',
        inKillChain: false
      });
    });

    (nodes || []).forEach((n) => {
      const col = COL_INDEX[n.node_type] ?? 2;
      const row = colRows[col]++;
      let pearl = '#CBD5E1';
      if (n.node_type === 'goal') pearl = '#FFFFFF';
      if (n.node_type === 'fact') pearl = '#34D399';
      if (n.node_type === 'finding') pearl = '#FB7185';

      items.push({
        id: n.id,
        kind: 'node',
        subType: n.node_type.charAt(0).toUpperCase() + n.node_type.slice(1),
        status: n.status,
        label: n.title,
        body: n.body || 'No extended details recorded.',
        x: 130 + col * 270,
        y: 100 + row * 96,
        pearlColor: pearl,
        inKillChain: killChainCount > 0 && n.node_type === 'finding'
      });
    });

    const byId = new Map<string, PositionedNode>();
    items.forEach((it) => byId.set(it.id, it));
    return { items, byId };
  }, [nodes, assets, anchors, killChainCount]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const dpr = window.devicePixelRatio || 1;
    const width = dims.w;
    const height = dims.h;
    canvas.width = width * dpr;
    canvas.height = height * dpr;

    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const bgGrad = ctx.createRadialGradient(width * 0.5, height * 0.15, 20, width * 0.5, height * 0.5, width * 0.8);
    bgGrad.addColorStop(0, '#0E1118');
    bgGrad.addColorStop(1, '#050609');
    ctx.fillStyle = bgGrad;
    ctx.fillRect(0, 0, width, height);

    ctx.fillStyle = 'rgba(255, 255, 255, 0.06)';
    const dotStep = 28 * zoom;
    for (let dx = pan.x % dotStep; dx < width; dx += dotStep) {
      for (let dy = pan.y % dotStep; dy < height; dy += dotStep) {
        ctx.fillRect(dx, dy, 1.2, 1.2);
      }
    }

    if (layout.items.length === 0) {
      ctx.fillStyle = '#94A3B8';
      ctx.font = '500 13px "Plus Jakarta Sans", sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText(
        'No surface assets or reasoning nodes yet -- create an Assessment or probe a target to populate Topology.',
        width / 2,
        height / 2
      );
      ctx.textAlign = 'start';
      return;
    }

    ctx.save();
    ctx.translate(pan.x, pan.y);
    ctx.scale(zoom, zoom);

    const cardW = 212;
    const cardH = 60;

    ctx.setLineDash([4, 6]);
    ctx.strokeStyle = 'rgba(203, 213, 225, 0.28)';
    ctx.lineWidth = 1.3;
    (anchors || []).forEach((an) => {
      const src = layout.byId.get(an.asset_id);
      const dst = layout.byId.get(an.node_id);
      if (src && dst) {
        const sx = src.x + cardW / 2;
        const dx = dst.x - cardW / 2;
        const midX = (sx + dx) / 2;
        ctx.beginPath();
        ctx.moveTo(sx, src.y);
        ctx.bezierCurveTo(midX, src.y, midX, dst.y, dx, dst.y);
        ctx.stroke();
      }
    });
    ctx.setLineDash([]);

    (edges || []).forEach((e) => {
      const src = layout.byId.get(e.from_node_id);
      const dst = layout.byId.get(e.to_node_id);
      if (!src || !dst) return;
      const sx = src.x + cardW / 2;
      const dx = dst.x - cardW / 2;
      const midX = (sx + dx) / 2;

      ctx.strokeStyle = e.edge_type === 'proves' ? 'rgba(248, 250, 252, 0.78)' : 'rgba(148, 163, 184, 0.4)';
      ctx.lineWidth = e.edge_type === 'proves' ? 1.9 : 1.4;
      ctx.beginPath();
      ctx.moveTo(sx, src.y);
      ctx.bezierCurveTo(midX, src.y, midX, dst.y, dx, dst.y);
      ctx.stroke();
    });

    layout.items.forEach((it) => {
      const left = it.x - cardW / 2;
      const top = it.y - cardH / 2;
      const isSelected = selected?.id === it.id;

      ctx.save();
      ctx.shadowColor = it.inKillChain ? 'rgba(251, 113, 133, 0.35)' : 'rgba(0, 0, 0, 0.6)';
      ctx.shadowBlur = it.inKillChain ? 24 : 18;
      ctx.shadowOffsetY = 6;
      drawRoundedCard(ctx, left, top, cardW, cardH, 14);
      ctx.fillStyle = isSelected ? '#1C2230' : '#11151E';
      ctx.fill();
      ctx.restore();

      drawRoundedCard(ctx, left, top, cardW, cardH, 14);
      ctx.strokeStyle = isSelected
        ? 'rgba(255, 255, 255, 0.65)'
        : it.inKillChain
          ? 'rgba(251, 113, 133, 0.55)'
          : 'rgba(255, 255, 255, 0.14)';
      ctx.lineWidth = isSelected || it.inKillChain ? 1.6 : 1;
      ctx.stroke();

      ctx.beginPath();
      ctx.arc(left + 16, top + 21, 3.5, 0, Math.PI * 2);
      ctx.fillStyle = it.pearlColor;
      ctx.fill();

      ctx.fillStyle = '#94A3B8';
      ctx.font = '500 10.5px "Plus Jakarta Sans", sans-serif';
      ctx.fillText(`${it.subType} · ${it.status}`, left + 26, top + 24.5);

      ctx.fillStyle = '#F8FAFC';
      ctx.font = '600 12px "Plus Jakarta Sans", sans-serif';
      const clipped = it.label.length > 25 ? it.label.slice(0, 24) + '…' : it.label;
      ctx.fillText(clipped, left + 14, top + 44);
    });

    ctx.restore();
  }, [dims, layout, edges, anchors, pan, zoom, selected]);

  const handleMouseDown = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const wx = (e.clientX - rect.left - pan.x) / zoom;
    const wy = (e.clientY - rect.top - pan.y) / zoom;

    const hit = layout.items.find(
      (it) => Math.abs(wx - it.x) <= 106 && Math.abs(wy - it.y) <= 30
    );
    if (hit) {
      setSelected(hit);
      return;
    }
    setDragging(true);
    dragOrigin.current = { x: e.clientX - pan.x, y: e.clientY - pan.y };
  };

  return (
    <div ref={containerRef} className="topology-island">
      <canvas
        ref={canvasRef}
        className="topology-canvas"
        onMouseDown={handleMouseDown}
        onMouseMove={(e) => {
          if (dragging) {
            setPan({ x: e.clientX - dragOrigin.current.x, y: e.clientY - dragOrigin.current.y });
          }
        }}
        onMouseUp={() => setDragging(false)}
        onMouseLeave={() => setDragging(false)}
        onWheel={(e) => {
          e.preventDefault();
          const d = e.deltaY < 0 ? 0.1 : -0.1;
          setZoom((z) => Math.min(2.2, Math.max(0.45, Number((z + d).toFixed(2)))));
        }}
      />

      <div className="topology-pill-bar">
        <span className="pearl pearl-silver" />
        <span className="subtle-text">Coverage {coveragePercent.toFixed(0)}%</span>
        <span className="muted-meta">
          · {assets?.length || 0} Assets · {nodes?.length || 0} Nodes · {killChainCount} Kill-Chains
        </span>
        <button className="btn" onClick={() => { setPan({ x: 80, y: 70 }); setZoom(1.0); }}>
          Recenter
        </button>
        {fullViewport && onExitFullscreen && (
          <button className="btn btn-platinum" onClick={onExitFullscreen}>
            Return to Studio
          </button>
        )}
      </div>

      {selected && (
        <aside className="floating-inspector-sheet">
          <div className="island-header">
            <div>
              <div className="island-title">{selected.subType}</div>
              <div className="island-subtitle">{selected.status}</div>
            </div>
            <button className="btn" onClick={() => setSelected(null)}>Close</button>
          </div>
          <div className="island-scroll">
            <div className="luxe-card">
              <div className="card-heading">{selected.label}</div>
              <div className="muted-meta">{selected.id}</div>
            </div>
            <label className="luxe-label">Recorded Context</label>
            <pre className="code-well">{selected.body}</pre>
          </div>
        </aside>
      )}
    </div>
  );
};
