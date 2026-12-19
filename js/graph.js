/**
 * Renders an audited network's topology as an accessible SVG diagram and builds
 * the shareable Trust Badge SVG text.
 *
 * All content comes from untrusted network files, so every label is written with
 * textContent and never as HTML markup.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

/** Edge and node colours by kind: one navy family, with muted red only for
 *  unresolved nodes and call cycles. CSS custom properties switch the palette
 *  between the light and the navy dark theme. */
const KIND_COLOURS = {
  agent: "var(--topo-agent, #132b4f)",
  coded: "var(--topo-coded, #2b5588)",
  toolbox: "var(--topo-toolbox, #4c74a6)",
  action: "var(--topo-action, #1e4477)",
  mcp: "var(--topo-mcp, #3d6494)",
  peer: "var(--topo-peer, #6b8cb5)",
  unresolved: "var(--topo-unresolved, #c0392b)",
};

const EDGE_COLOURS = {
  delegate: "var(--topo-edge-delegate, #132b4f)",
  action: "var(--topo-edge-action, #1e4477)",
  mcp: "var(--topo-edge-mcp, #3d6494)",
  peer: "var(--topo-edge-peer, #6b8cb5)",
  tool: "var(--topo-edge-tool, #a3aebc)",
  unresolved: "var(--topo-edge-unresolved, #c0392b)",
};

const FALLBACK_COLOUR = "var(--topo-edge-tool, #a3aebc)";
const UNRESOLVED_COLOUR = "var(--topo-unresolved, #c0392b)";

/** Trust Badge colours on the navy badge surface (white, muted red for D/F). */
export const BADGE_GRADE_COLOURS = {
  "A+": "#ffffff",
  A: "#ffffff",
  B: "#ffffff",
  C: "#dce7f3",
  D: "#f3b7af",
  F: "#f3b7af",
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
      marker.append(LensGraph.el("path", { d: "M 0 0 L 10 5 L 0 10 z", style: `fill:${colour}` }));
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
      const colour = isCycle ? UNRESOLVED_COLOUR : (EDGE_COLOURS[edge.kind] || FALLBACK_COLOUR);
      const path = LensGraph.el("path", {
        d,
        fill: "none",
        style: `stroke:${colour}`,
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
      const colour = KIND_COLOURS[node.kind] || FALLBACK_COLOUR;
      const group = LensGraph.el("g", {
        class: `lens-node lens-node-${node.kind}`,
        tabindex: "0",
        role: "button",
        "aria-label": `${node.role}: ${node.label}. ${node.description || ""}`,
        transform: `translate(${pos.x}, ${pos.y})`,
      });
      group.style.cursor = "pointer";
      group.append(LensGraph.el("rect", { class: "lens-node-box", width: LensGraph.NODE_W, height: LensGraph.NODE_H, rx: "12", style: `stroke:${colour}`, "stroke-width": node.role === "front agent" ? "2.2" : "1.3" }));
      group.append(LensGraph.el("rect", { class: "lens-node-bar", width: "5", height: LensGraph.NODE_H - 16, x: "9", y: "8", rx: "2.5", style: `fill:${colour}` }));
      const role = LensGraph.el("text", { class: "lens-node-role", x: "22", y: "19", "font-size": "10", "letter-spacing": "0.8", style: `fill:${colour}`, "font-weight": "700" });
      role.textContent = String(node.role || node.kind).toUpperCase();
      const label = LensGraph.el("text", { class: "lens-node-label", x: "22", y: "38", "font-size": "13.5", "font-weight": "600" });
      label.textContent = String(node.label || "");
      const subtitle = LensGraph.el("text", { class: "lens-node-sub", x: "22", y: "52", "font-size": "9.5" });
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
   * ISO date (YYYY-MM-DD) of the newest check in an audit result.
   *
   * :param result: The audit result.
   * :return: Date text, or "unknown".
   */
  static checkDate(result) {
    const scope = result && result.verificationScope ? result.verificationScope : {};
    const peer = scope.peer_call || {};
    const iso = (peer.checked_at || "") || (result && result.auditedAt) || "";
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) {
      return "unknown";
    }
    return date.toISOString().slice(0, 10);
  }

  /**
   * Peer-call phrase for the badge and preview, from the verification scope.
   */
  static peerCallPhrase(result) {
    const scope = result && result.verificationScope ? result.verificationScope : {};
    const peer = scope.peer_call || {};
    const status = peer.status || "not_tested";
    if (status === "verified") return "peer call: verified";
    if (status === "refused") return "peer call: refused";
    if (status === "failed") return "peer call: failed";
    return "peer call: not tested";
  }

  /**
   * Build the shareable Trust Badge SVG snippet for an audit result.
   *
   * The badge carries the check date, warning and unverified counts, and the
   * peer-call state, so it never claims more than the browser verified.
   *
   * :param result: The audit result.
   * :return: SVG text.
   */
  static badgeSvg(result) {
    const score = Number.isFinite(result.score) ? result.score : 0;
    const grade = String(result.grade || "F");
    const colour = BADGE_GRADE_COLOURS[grade] || "#dce7f3";
    const name = LensGraph.escapeXml(String(result.network && result.network.name ? result.network.name : "agent-network").slice(0, 24));
    const checked = LensGraph.checkDate(result);
    const warnings = result.counts && Number.isFinite(result.counts.warn) ? result.counts.warn : 0;
    const unverified = result.counts && Number.isFinite(result.counts.unverified) ? result.counts.unverified : 0;
    const peer = LensGraph.peerCallPhrase(result);
    const label = LensGraph.escapeXml(`AgentLens Trust Score: ${score}/100 (${grade}) · checked ${checked} · warnings: ${warnings} · unverified: ${unverified} · ${peer}`);
    return [
      `<svg xmlns="http://www.w3.org/2000/svg" width="310" height="96" viewBox="0 0 310 96" role="img" aria-label="${label}">`,
      `  <rect x="0.5" y="0.5" width="309" height="95" rx="14" fill="#132b4f" stroke="#0b1e3a"/>`,
      `  <circle cx="36" cy="48" r="22" fill="none" stroke="${colour}" stroke-width="4"/>`,
      `  <text x="36" y="53.5" text-anchor="middle" font-family="system-ui,Segoe UI,sans-serif" font-size="15" font-weight="800" fill="${colour}">${grade}</text>`,
      `  <text x="70" y="24" font-family="system-ui,Segoe UI,sans-serif" font-size="10" font-weight="600" letter-spacing="1.4" fill="#b8cce4">AGENTLENS TRUST</text>`,
      `  <text x="70" y="46" font-family="system-ui,Segoe UI,sans-serif" font-size="16" font-weight="800" fill="#ffffff">${score}/100</text>`,
      `  <text x="146" y="46" font-family="system-ui,Segoe UI,sans-serif" font-size="11.5" fill="#e2eaf4">${name}</text>`,
      `  <text x="70" y="66" font-family="system-ui,sans-serif" font-size="10" fill="#b8cce4">checked ${checked} · warnings: ${warnings} · unverified: ${unverified}</text>`,
      `  <text x="70" y="82" font-family="system-ui,sans-serif" font-size="10" fill="#b8cce4">${peer}</text>`,
      `</svg>`,
    ].join("\n");
  }
}
