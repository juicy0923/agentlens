/**
 * Builds Markdown and JSON audit reports and safe download file names.
 */

export class LensReport {
  /**
   * Slug for file names: ASCII letters, digits and dashes only.
   *
   * :param value: Raw text.
   * :return: Slug.
   */
  static slug(value) {
    const text = String(value || "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
    return text.slice(0, 40) || "network";
  }

  /**
   * A UTC timestamp that is safe in a file name.
   *
   * :param iso: ISO timestamp.
   * :return: Text such as 20261219-0930.
   */
  static stamp(iso) {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) {
      return "report";
    }
    const pad = (value) => String(value).padStart(2, "0");
    return `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}-${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}`;
  }

  /**
   * File name for a report.
   *
   * :param result: The audit result.
   * :param format: "markdown" or "json".
   * :return: File name.
   */
  static filename(result, format) {
    const extension = format === "json" ? "json" : "md";
    const name = LensReport.slug(result.network && result.network.name);
    return `agentlens-report-${name}-${LensReport.stamp(result.auditedAt)}.${extension}`;
  }

  /**
   * One line of untrusted text made safe for Markdown list items.
   *
   * :param value: Raw text.
   * :return: Single-line text with Markdown punctuation escaped.
   */
  static inline(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/\s+/g, " ")
      .trim()
      .replace(/([\\`*_[\]<>|])/g, "\\$1");
  }

  /**
   * One line of untrusted text made safe inside a Markdown code span (no
   * backticks, no sentence breaks).
   *
   * :param value: Raw text, such as a finding path.
   * :return: Single-line text.
   */
  static code(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/\s+/g, " ")
      .trim()
      .replace(/`/g, "'");
  }

  /**
   * Render the Markdown report.
   *
   * :param result: The audit result.
   * :return: Markdown text.
   */
  static markdown(result) {
    const lines = [];
    const network = result.network || {};
    lines.push("# AgentLens Audit Report");
    lines.push("");
    lines.push(`- **Target:** ${LensReport.inline(result.source && result.source.label)}${result.source && result.source.url ? ` (${LensReport.inline(result.source.url)})` : ""}`);
    lines.push(`- **Audited at:** ${result.auditedAt}`);
    lines.push(`- **AgentLens rule set:** ${result.version}`);
    lines.push(`- **Trust & Spec Score:** ${result.score}/100 — grade **${result.grade}**`);
    lines.push(`- **Verdict:** ${LensReport.inline(result.verdict)}`);
    const scope = result.verificationScope || {};
    const manifestScope = scope.manifest || {};
    const networkScope = scope.network || {};
    const peerScope = scope.peer_call || {};
    lines.push(`- **Caller origin:** ${LensReport.inline(result.callerOrigin || "(not recorded)")}`);
    lines.push(`- **Target origin:** ${LensReport.inline(result.targetOrigin || "(not recorded — bundled sample or pasted JSON)")}`);
    lines.push(`- **Checked at:** ${LensReport.inline(result.auditedAt)}`);
    lines.push(`- **Verification scope:** ${LensReport.inline(manifestScope.label || "Manifest · Unverified")} (\`${LensReport.code(manifestScope.path || "n/a")}\`) · ${LensReport.inline(networkScope.label || "Network · Unverified")} (\`${LensReport.code(networkScope.path || "n/a")}\`) · ${LensReport.inline(peerScope.label || "Peer call · Not tested")}`);
    lines.push("");
    lines.push("## Network");
    lines.push("");
    lines.push(`- **Name:** ${LensReport.inline(network.name)}`);
    lines.push(`- **Description:** ${LensReport.inline(network.description || "(none)")}`);
    lines.push(`- **Front agent:** ${LensReport.inline(network.frontAgent || "(not determined)")}`);
    lines.push(`- **Agents:** ${network.agentCount} (${network.llmAgentCount} model agents)`);
    lines.push(`- **Site actions:** ${(network.actions || []).length}`);
    lines.push(`- **MCP servers:** ${(network.mcp || []).length}`);
    lines.push(`- **Peer networks:** ${(network.peers || []).length}`);
    lines.push(`- **External origins:** ${(network.externalOrigins || []).join(", ") || "none"}`);
    lines.push("");
    lines.push("## Findings");
    lines.push("");
    const findings = result.findings || [];
    for (const finding of findings) {
      const mark = finding.status === "fail" ? "FAIL" : finding.status === "warn" ? "WARN" : finding.status === "unverified" ? "UNVERIFIED" : "PASS";
      lines.push(`- **[${mark}] ${LensReport.inline(finding.id)} ${LensReport.inline(finding.title)}** — ${LensReport.inline(finding.detail)}`);
      if (finding.path) {
        lines.push(`  - **Path:** \`${LensReport.code(finding.path)}\``);
      }
      if (finding.nextAction) {
        lines.push(`  - **Next action:** ${LensReport.inline(finding.nextAction)}`);
      }
    }
    if (peerScope.observation || peerScope.status === "verified" || peerScope.status === "failed") {
      lines.push("");
      lines.push(`- **[${peerScope.status === "verified" ? "PASS" : "FAIL"}] PC1 Peer call (${LensReport.inline(peerScope.label || peerScope.status)}):** ${LensReport.inline(peerScope.observation || "")}`);
      if (peerScope.path) {
        lines.push(`  - **Path:** \`${LensReport.code(peerScope.path)}\``);
      }
      if (peerScope.next_action) {
        lines.push(`  - **Next action:** ${LensReport.inline(peerScope.next_action)}`);
      }
    }
    lines.push("");
    lines.push("## Topology");
    lines.push("");
    for (const node of (result.topology && result.topology.nodes) || []) {
      lines.push(`- **${LensReport.inline(node.role)}** \`${LensReport.inline(node.label)}\` — ${LensReport.inline(node.description || "")}`);
    }
    if (result.topology && result.topology.cycles && result.topology.cycles.length) {
      lines.push("");
      lines.push(`- **Cycles:** ${result.topology.cycles.map((cycle) => cycle.map((name) => LensReport.inline(name)).join(" → ")).join(" | ")}`);
    }
    lines.push("");
    lines.push("## Notes");
    lines.push("");
    lines.push("- The static audit reads only the published network data. It cannot see what a publisher's runtime does at run time, and it does not contact the target unless you approved a remote probe.");
    lines.push("- Checks marked UNVERIFIED do not change the score: transport facts such as CORS are only observable by fetching the public URL from another origin.");
    lines.push("- The Peer call line (rule PC1) is separate from the 0–100 static score. It is Verified only when one shared read-only action actually ran on the peer's own origin after you approved it.");
    lines.push("");
    lines.push(`Generated by AgentLens — Open Agentic Web Inspector & Trust Scorer (https://juicy0923.github.io/agentlens/).`);
    return lines.join("\n") + "\n";
  }

  /**
   * Reusable evidence fields for other sites and developers: who asked, what was
   * checked, what the browser could verify, and every rule's path and next action.
   *
   * :param result: The audit result.
   * :return: Plain evidence object with snake_case keys.
   */
  static evidence(result) {
    const scope = result.verificationScope || {};
    const manifest = scope.manifest || {};
    const network = scope.network || {};
    const peer = scope.peer_call || {};
    const checks = (result.checks || []).map((check) => ({
      id: check.id,
      status: check.status,
      category: check.category,
      title: check.title,
      path: check.path || null,
      observation: check.detail,
      next_action: check.nextAction || null,
    }));
    return {
      caller_origin: result.callerOrigin || null,
      target_origin: result.targetOrigin || null,
      checked_at: peer.checked_at || result.auditedAt || null,
      verification_scope: {
        manifest: {
          status: manifest.status || "unverified",
          label: manifest.label || "Manifest · Unverified",
          path: manifest.path || null,
        },
        network: {
          status: network.status || "unverified",
          label: network.label || "Network · Unverified",
          path: network.path || null,
        },
        peer_call: {
          status: peer.status || "not_tested",
          label: peer.label || "Peer call · Not tested",
          rule_id: peer.rule || "PC1",
          action: peer.action || null,
          path: peer.path || null,
          checked_at: peer.checked_at || null,
          observation: peer.observation || null,
          next_action: peer.next_action || null,
        },
      },
      checks,
    };
  }

  /**
   * Render the JSON report.
   *
   * :param result: The audit result.
   * :return: Pretty JSON text.
   */
  static json(result) {
    const evidence = LensReport.evidence(result);
    return JSON.stringify({
      generator: "agentlens",
      generatorUrl: "https://juicy0923.github.io/agentlens/",
      rulesVersion: result.version,
      caller_origin: evidence.caller_origin,
      target_origin: evidence.target_origin,
      checked_at: evidence.checked_at,
      verification_scope: evidence.verification_scope,
      checks: evidence.checks,
      report: result,
    }, null, 2) + "\n";
  }

  /**
   * Render either format.
   *
   * :param result: The audit result.
   * :param format: "markdown" or "json".
   * :return: Report text.
   */
  static render(result, format) {
    return format === "json" ? LensReport.json(result) : LensReport.markdown(result);
  }
}
