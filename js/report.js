/**
 * Builds Markdown and JSON audit reports and safe download file names.
 *
 * Evidence reports never carry credentials: every string and object key that
 * leaves this module goes through `LensReport.sanitize`, which replaces API-key
 * and Bearer-token patterns and sensitive header fields with [REDACTED].
 */

export class LensReport {
  /** Object keys whose values must never leave in a report. */
  static SENSITIVE_KEYS = /^(?:authorization|proxy-authorization|x-api-key|api[-_]?key|x-goog-api-key|access[-_]?token|refresh[-_]?token|id[-_]?token|bearer|secret[-_]?key|client[-_]?secret|password|passwd|cookie|set-cookie)$/i;

  /** Text patterns for keys and auth headers that must never appear in a report. */
  static SECRET_TEXT_PATTERNS = [
    [/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]"],
    [/\b(?:sk-(?:ant-|proj-|or-)?[A-Za-z0-9_-]{12,}|otk_[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g, "[REDACTED_KEY]"],
    [/((?:authorization|proxy-authorization|x-api-key|api[-_]?key|x-goog-api-key|access[-_]?token|refresh[-_]?token)\s*[:=]\s*["']?)([^"'\s,;&]+)/gi, "$1[REDACTED]"],
  ];

  /**
   * Redact secret-looking text (API keys, Bearer tokens, auth headers).
   *
   * :param text: Raw text.
   * :return: Text with secret values replaced by [REDACTED].
   */
  static redactSecrets(text) {
    let out = String(text === null || text === undefined ? "" : text);
    for (const [pattern, replacement] of LensReport.SECRET_TEXT_PATTERNS) {
      out = out.replace(pattern, replacement);
    }
    return out;
  }

  /**
   * Recursively copy a value with secret-looking strings and sensitive keys replaced.
   *
   * :param value: Any JSON-compatible value.
   * :return: A sanitized copy.
   */
  static sanitize(value) {
    if (typeof value === "string") {
      return LensReport.redactSecrets(value);
    }
    if (Array.isArray(value)) {
      return value.map((item) => LensReport.sanitize(item));
    }
    if (value && typeof value === "object") {
      const out = {};
      for (const [key, item] of Object.entries(value)) {
        if (LensReport.SENSITIVE_KEYS.test(key)) {
          out[key] = item === null || item === undefined || item === "" ? item : "[REDACTED]";
        } else {
          out[key] = LensReport.sanitize(item);
        }
      }
      return out;
    }
    return value;
  }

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
    return LensReport.redactSecrets(String(value === null || value === undefined ? "" : value))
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
    return LensReport.redactSecrets(String(value === null || value === undefined ? "" : value))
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
    lines.push(`- **Peer action:** ${LensReport.inline(peerScope.action || "(none)")} · **Execution status:** ${LensReport.inline(peerScope.execution_status || "not_tested")}`);
    if (peerScope.bridge_call && peerScope.bridge_call.label) {
      lines.push(`- **Bridge call:** ${LensReport.inline(peerScope.bridge_call.label)} — the bridge layer only (the approved action answered or did not)`);
    }
    if (peerScope.business_result) {
      const business = peerScope.business_result;
      lines.push(`- **Business result:** ${LensReport.inline(business.label || "Result · Not recorded")}${business.summary ? ` — ${LensReport.inline(business.summary)}` : ""}`);
      if (Array.isArray(business.alternatives) && business.alternatives.length) {
        lines.push(`  - **Alternatives:** ${business.alternatives.map((item) => LensReport.inline(item.label)).join(" · ")}`);
      }
      if (business.next_action) {
        lines.push(`  - **Next action:** ${LensReport.inline(business.next_action)}`);
      }
    }
    if (Array.isArray(peerScope.security_log) && peerScope.security_log.length) {
      lines.push(`  - **Security log:** ${peerScope.security_log.map((entry) => `${LensReport.inline(entry.code)} (${LensReport.inline(entry.action)})`).join(", ")}`);
    }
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
    if (peerScope.observation || peerScope.status === "verified" || peerScope.status === "failed" || peerScope.status === "refused") {
      const peerMark = peerScope.status === "verified" ? "PASS" : peerScope.status === "failed" || peerScope.status === "refused" ? "FAIL" : "INFO";
      lines.push("");
      lines.push(`- **[${peerMark}] PC1 Peer call (${LensReport.inline(peerScope.label || peerScope.status)}):** ${LensReport.inline(peerScope.observation || "")}`);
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
    lines.push("- The Peer call line (rule PC1) is separate from the 0–100 static score. `Bridge call · Verified` means one shared read-only action actually ran on the peer's own origin after you approved it; it never raises the static score.");
    lines.push("- The Business result line is what the returned data means (for example `Plan · Over budget` or `Plan · Ready to lock`). It is kept apart from the bridge call and from the static score.");
    lines.push("- Credentials (API keys, Bearer tokens, auth headers) are never written to this report; secret-looking text is replaced with [REDACTED].");
    lines.push("");
    lines.push(`Generated by AgentLens — Open Agentic Web Inspector & Trust Scorer (https://juicy0923.github.io/agentlens/).`);
    return LensReport.redactSecrets(lines.join("\n") + "\n");
  }

  /**
   * Reusable evidence fields for other sites and developers: who asked, what was
   * checked, what the browser could verify, the peer action's bridge layer and
   * business result, and every rule's path and next action.
   *
   * :param result: The audit result.
   * :return: Plain evidence object with snake_case keys (already sanitized).
   */
  static evidence(result) {
    const scope = result.verificationScope || {};
    const manifest = scope.manifest || {};
    const network = scope.network || {};
    const peer = scope.peer_call || {};
    const executionStatus = peer.execution_status
      || (peer.status === "verified" ? "succeeded" : peer.status === "refused" ? "refused" : peer.status === "failed" ? "failed" : "not_tested");
    const businessResult = peer.business_result || null;
    const bridgeCall = peer.bridge_call || {
      status: executionStatus,
      execution_status: executionStatus,
      label: peer.status === "verified" ? `Bridge call · Verified${peer.action ? ` (${peer.action})` : ""}` : peer.status === "refused" ? `Bridge call · Refused${peer.action ? ` (${peer.action})` : ""}` : peer.status === "failed" ? `Bridge call · Failed${peer.action ? ` (${peer.action})` : ""}` : "Bridge call · Not tested",
      action: peer.action || null,
    };
    const checks = (result.checks || []).map((check) => ({
      id: check.id,
      status: check.status,
      category: check.category,
      title: check.title,
      path: check.path || null,
      observation: check.detail,
      next_action: check.nextAction || null,
    }));
    return LensReport.sanitize({
      caller_origin: result.callerOrigin || null,
      target_origin: result.targetOrigin || null,
      checked_at: peer.checked_at || result.auditedAt || null,
      action: peer.action || null,
      execution_status: executionStatus,
      business_result: businessResult,
      bridge_call: bridgeCall,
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
          execution_status: executionStatus,
          path: peer.path || null,
          checked_at: peer.checked_at || null,
          observation: peer.observation || null,
          bridge_call: bridgeCall,
          business_result: businessResult,
          request_id: peer.request_id || null,
          action_args: peer.action_args || {},
          security_log: Array.isArray(peer.security_log) ? peer.security_log : [],
          next_action: peer.next_action || null,
        },
      },
      checks,
    });
  }

  /**
   * Render the JSON report.
   *
   * :param result: The audit result.
   * :return: Pretty JSON text without secret values.
   */
  static json(result) {
    const evidence = LensReport.evidence(result);
    const payload = {
      generator: "agentlens",
      generatorUrl: "https://juicy0923.github.io/agentlens/",
      rulesVersion: result.version,
      caller_origin: evidence.caller_origin,
      target_origin: evidence.target_origin,
      checked_at: evidence.checked_at,
      action: evidence.action,
      execution_status: evidence.execution_status,
      business_result: evidence.business_result,
      bridge_call: evidence.bridge_call,
      verification_scope: evidence.verification_scope,
      checks: evidence.checks,
      report: result,
    };
    return JSON.stringify(LensReport.sanitize(payload), null, 2) + "\n";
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
