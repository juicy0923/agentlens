/**
 * Renders an audited network's topology as an accessible SVG diagram and builds
 * the shareable Trust Badge SVG text.
 *
 * All content comes from untrusted network files, so every label is written with
 * textContent and never as HTML markup.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

/** Edge and node colours by kind. */
const KIND_COLOURS = {
  agent: "#38bdf8",
  coded: "#c084fc",
  toolbox: "#93c5fd",
  action: "#a78bfa",
  mcp: "#34d399",
  peer: "#fbbf24",
  unresolved: "#f87171",
};

const EDGE_COLOURS = {
  delegate: "#38bdf8",
  action: "#a78bfa",
  mcp: "#34d399",
  peer: "#fbbf24",
  tool: "#94a3b8",
  unresolved: "#f87171",
};

/** Grade colours for the Trust Badge. */
const GRADE_COLOURS = {
  "A+": "#22c55e",
  A: "#4ade80",
  B: "#a3e635",
  C: "#facc15",
  D: "#fb923c",
  F: "#f87171",
};

export class LensGraph {
  static WIDTH = 960;
  static HEIGHT = 540;
  static NODE_W = 212;
  static NODE_H = 58;

  /**
   * Draw a topology into an SVG element.
   *
   * :param svg: The <svg> element to fill.
   * :param topology: { nodes, edges, cycles }.
   * :param options: { onSelect(node) } optional click handler.
   */
  static render(svg, topology, options = {}) {
    while (svg.firstChild) {
      svg.removeChild(svg.firstChild);
    }
    svg.setAttribute("viewBox", `0 0 ${LensGraph.WIDTH} ${LensGraph.HEIGHT}`);
    svg.setAttribute("role", "img");
    const nodes = Array.isArray(topology && topology.nodes) ? topology.nodes : [];
    const edges = Array.isArray(topology && topology.edges) ? topology.edges : [];
    svg.setAttribute("aria-label", `Agent topology: ${nodes.length} nodes and ${edges.length} connections.`);

    const defs = LensGraph.el("defs");
    for (const [kind, colour] of Object.entries(EDGE_COLOURS)) {
      const marker = LensGraph.el("marker", { id: `lens-arrow-${kind}`, viewBox: "0 0 10 10", refX: "9", refY: "5", markerWidth: "7", markerHeight: "7", orient: "auto-start-reverse" });
      marker.append(LensGraph.el("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: colour }));
      defs.append(marker);
    }
    svg.append(defs);

    if (nodes.length === 0) {
      const text = LensGraph.el("text", { x: 480, y: 270, "text-anchor": "middle", "font-size": "15", fill: "currentColor", opacity: "0.7" });
      text.textContent = "No topology to draw. Audit a network first.";
      svg.append(text);
      return;
    }

    // Layered layout: front agent -> other agents -> external capabilities.
    const front = nodes.filter((node) => node.kind === "agent" && node.role === "front agent");
    const agents = nodes.filter((node) => node.kind === "agent" && node.role !== "front agent");
    const others = nodes.filter((node) => node.kind !== "agent");
    const columns = [front, agents, others];
    const positions = new Map();
    const margin = 36;
    const columnX = [margin, margin + (LensGraph.WIDTH - 2 * margin - LensGraph.NODE_W) / 2, LensGraph.WIDTH - margin - LensGraph.NODE_W];
    columns.forEach((column, columnIndex) => {
      const gap = 16;
      const total = column.length * LensGraph.NODE_H + Math.max(0, column.length - 1) * gap;
      const start = Math.max(14, (LensGraph.HEIGHT - total) / 2);
      column.forEach((node, index) => {
        positions.set(node.id, {
          x: columnX[columnIndex],
          y: start + index * (LensGraph.NODE_H + gap),
          node,
        });
      });
    });

    const cyclePairs = new Set();
    for (const cycle of (topology.cycles || [])) {
      for (let i = 0; i < cycle.length - 1; i++) {
        cyclePairs.add(`${cycle[i]}\u0000${cycle[i + 1]}`);
        cyclePairs.add(`${cycle[i + 1]}\u0000${cycle[i]}`);
      }
    }

    const edgeLayer = LensGraph.el("g", { class: "lens-edges" });
    for (const edge of edges) {
      const from = positions.get(edge.from);
      const to = positions.get(edge.to);
      if (!from || !to) continue;
      const fromName = String(edge.from).replace(/^agent:/, "");
      const toName = String(edge.to).replace(/^agent:/, "");
      const isCycle = cyclePairs.has(`${fromName}\u0000${toName}`);
      const x1 = from.x + LensGraph.NODE_W;
      const y1 = from.y + LensGraph.NODE_H / 2;
      let x2 = to.x;
      let y2 = to.y + LensGraph.NODE_H / 2;
      let d;
      if (x2 <= x1 + 8) {
        // Same column or backward edge: curve below the nodes.
        const lift = 46 + Math.min(90, Math.abs(y2 - y1) / 3);
        d = `M ${x1 - LensGraph.NODE_W / 2} ${from.y + LensGraph.NODE_H} C ${x1 - LensGraph.NODE_W / 2 + 30} ${from.y + LensGraph.NODE_H + lift}, ${x2 + LensGraph.NODE_W / 2 - 30} ${to.y + LensGraph.NODE_H + lift}, ${x2 + LensGraph.NODE_W / 2} ${to.y + LensGraph.NODE_H}`;
      } else {
        const mid = (x1 + x2) / 2;
        d = `M ${x1} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${x2 - 4} ${y2}`;
      }
      const colour = isCycle ? "#f87171" : (EDGE_COLOURS[edge.kind] || "#94a3b8");
      const path = LensGraph.el("path", {
        d,
        fill: "none",
        stroke: colour,
        "stroke-width": isCycle ? "2.2" : "1.7",
        "stroke-dasharray": isCycle ? "6 5" : "",
        "marker-end": `url(#lens-arrow-${EDGE_COLOURS[edge.kind] ? edge.kind : "tool"})`,
        opacity: "0.9",
      });
      const title = LensGraph.el("title");
      title.textContent = `${fromName} → ${toName} (${edge.kind}${isCycle ? ", cycle" : ""})`;
      path.append(title);
      edgeLayer.append(path);
    }
    svg.append(edgeLayer);

    const nodeLayer = LensGraph.el("g", { class: "lens-nodes" });
    for (const node of nodes) {
      const pos = positions.get(node.id);
      if (!pos) continue;
      const colour = KIND_COLOURS[node.kind] || "#94a3b8";
      const group = LensGraph.el("g", {
        class: "lens-node",
        tabindex: "0",
        role: "button",
        "aria-label": `${node.role}: ${node.label}. ${node.description || ""}`,
        transform: `translate(${pos.x}, ${pos.y})`,
      });
      group.style.cursor = "pointer";
      group.append(LensGraph.el("rect", { width: LensGraph.NODE_W, height: LensGraph.NODE_H, rx: "10", fill: "rgba(15, 23, 42, 0.92)", stroke: colour, "stroke-width": node.role === "front agent" ? "2.2" : "1.3" }));
      group.append(LensGraph.el("rect", { width: "5", height: LensGraph.NODE_H - 14, x: "8", y: "7", rx: "2.5", fill: colour }));
      const role = LensGraph.el("text", { x: "20", y: "19", "font-size": "10", "letter-spacing": "0.8", fill: colour, "font-weight": "700" });
      role.textContent = String(node.role || node.kind).toUpperCase();
      const label = LensGraph.el("text", { x: "20", y: "38", "font-size": "13.5", fill: "#f8fafc", "font-weight": "600" });
      label.textContent = String(node.label || "");
      const subtitle = LensGraph.el("text", { x: "20", y: "52", "font-size": "9.5", fill: "#94a3b8" });
      subtitle.textContent = node.tools ? `${node.tools} tool${node.tools === 1 ? "" : "s"}` : String(node.role || "");
      group.append(role, label, subtitle);
      const title = LensGraph.el("title");
      title.textContent = `${node.role}: ${node.label}`;
      group.append(title);
      const select = () => {
        for (const other of nodeLayer.querySelectorAll(".lens-node.selected")) {
          other.classList.remove("selected");
        }
        group.classList.add("selected");
        if (typeof options.onSelect === "function") {
          options.onSelect(node);
        }
      };
      group.addEventListener("click", select);
      group.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          select();
        }
      });
      nodeLayer.append(group);
    }
    svg.append(nodeLayer);
  }

  /**
   * Create one SVG element with attributes.
   *
   * :param name: Element name.
   * :param attributes: Attribute map; empty values are skipped.
   * :return: The element.
   */
  static el(name, attributes = {}) {
    const element = document.createElementNS(SVG_NS, name);
    for (const [key, value] of Object.entries(attributes)) {
      if (value !== "" && value !== null && value !== undefined) {
        element.setAttribute(key, String(value));
      }
    }
    return element;
  }

  /**
   * Escape text for XML/SVG markup.
   *
   * :param value: Raw text.
   * :return: Escaped text.
   */
  static escapeXml(value) {
    return String(value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&apos;");
  }

  /**
   * Build the shareable Trust Badge SVG snippet for an audit result.
   *
   * :param result: The audit result.
   * :return: SVG text.
   */
  static badgeSvg(result) {
    const score = Number.isFinite(result.score) ? result.score : 0;
    const grade = String(result.grade || "F");
    const colour = GRADE_COLOURS[grade] || "#94a3b8";
    const name = LensGraph.escapeXml(String(result.network && result.network.name ? result.network.name : "agent-network").slice(0, 22));
    const label = LensGraph.escapeXml(`AgentLens Trust Score: ${score}/100 (${grade})`);
    return [
      `<svg xmlns="http://www.w3.org/2000/svg" width="270" height="68" viewBox="0 0 270 68" role="img" aria-label="${label}">`,
      `  <rect x="0.5" y="0.5" width="269" height="67" rx="12" fill="#0b1220" stroke="#1e293b"/>`,
      `  <circle cx="34" cy="34" r="21" fill="none" stroke="${colour}" stroke-width="4"/>`,
      `  <text x="34" y="39.5" text-anchor="middle" font-family="system-ui,Segoe UI,sans-serif" font-size="15" font-weight="700" fill="#f8fafc">${grade}</text>`,
      `  <text x="66" y="28" font-family="system-ui,Segoe UI,sans-serif" font-size="10.5" letter-spacing="1.2" fill="#94a3b8">AGENTLENS TRUST</text>`,
      `  <text x="66" y="48" font-family="system-ui,Segoe UI,sans-serif" font-size="16" font-weight="700" fill="${colour}">${score}/100</text>`,
      `  <text x="142" y="48" font-family="system-ui,Segoe UI,sans-serif" font-size="11.5" fill="#cbd5e1">${name}</text>`,
      `</svg>`,
    ].join("\n");
  }
}
