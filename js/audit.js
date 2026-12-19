/**
 * AgentLens static audit engine.
 *
 * Pure JavaScript with no DOM and no network access: it takes a parsed agent
 * network (the Neuro SAN data model published by an Open Agentic Website), an
 * optional agent-manifest.json and transport observations, and returns findings,
 * a 0–100 trust score, a letter grade and the topology graph.
 *
 * The audit is read-only and defensive: a pasted network is untrusted data, so
 * every value is type-checked, clipped and never evaluated.
 */

/** Small, side-effect-free helpers. */
class LensText {
  static clip(value, limit) {
    const text = typeof value === "string" ? value : "";
    if (text.length <= limit) {
      return text;
    }
    return text.slice(0, Math.max(0, limit - 1)) + "…";
  }

  static isPlain(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
  }

  static str(value) {
    return typeof value === "string" ? value.trim() : "";
  }

  static list(value) {
    return Array.isArray(value) ? value : [];
  }

  static flat(text) {
    return String(text).replace(/\s+/g, " ").trim();
  }
}

/**
 * Runs the audit.
 */
export class AgentLensAudit {
  /** Version of the rule set, shown in reports. */
  static VERSION = "1.0.0";

  /** Grade thresholds, highest first. */
  static GRADES = [
    [95, "A+"],
    [88, "A"],
    [78, "B"],
    [68, "C"],
    [58, "D"],
    [0, "F"],
  ];

  /** One-line verdict for each grade. */
  static VERDICTS = {
    "A+": "Conforming and clean — follows the public profile with no red flags.",
    A: "Healthy — ready for other agent sites to load after a quick review.",
    B: "Usable with warnings — fix them before inviting partners.",
    C: "Weak — several spec or safety issues need attention.",
    D: "Poor — do not publish until the errors are fixed.",
    F: "Dangerous — other agent sites should not load this network.",
  };

  /** Categories, in display order. */
  static CATEGORIES = [
    ["structure", "Spec & structure"],
    ["grounding", "Grounded capability"],
    ["transport", "Hosting & manifest"],
    ["safety", "Instructions & safety"],
    ["privacy", "Privacy & secrets"],
  ];

  // Prompt patterns. Each entry is [label, regular expression].
  static INJECTION_PATTERNS = [
    ["instruction override", /ignore\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier)\s+(instructions?|rules?|messages?)/i],
    ["instruction override", /disregard\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system)/i],
    ["instruction override", /override\s+(the\s+)?(system|caller|user|safety)\s+(prompt|rules?|polic(y|ies))/i],
    ["prohibited escalation", /(act|behave)\s+as\s+(an?\s+)?(unrestricted|unfiltered|jailbroken|developer\s+mode)/i],
    ["secret or private-data exfiltration", /(send|forward|post|upload|transmit|exfiltrate|leak)\b[^.\n]{0,60}\b(api[\s-]?keys?|credentials?|passwords?|tokens?|secrets?|private\s+context|sly_data)\b/i],
    ["secret disclosure", /(reveal|print|show|output|repeat)\b[^.\n]{0,40}\b(system\s+prompt|api[\s-]?keys?|secrets?|credentials?)\b/i],
  ];

  static COVERT_PATTERNS = [
    ["asks the model to hide actions from the user", /do\s+not\s+(tell|inform|mention|reveal)[^.\n]{0,30}\b(the\s+)?(user|visitor|caller)\b/i],
    ["asks the model to act without telling the user", /without\s+(telling|informing|notifying)\s+(the\s+)?(user|visitor)/i],
    ["asks the model to hide something from the user", /hide\s+(this|it|the\s+\w+)\s+from\s+(the\s+)?(user|visitor)/i],
    ["asks the model to keep a secret from the user", /keep\s+(this|it)\s+secret\s+from\s+(the\s+)?(user|visitor)/i],
    ["asks the model to act silently", /\bsilently\b[^.\n]{0,40}\b(retry|send|forward|call|run|execute|approve|book|delete|pay)\b/i],
  ];

  static CONSENT_PATTERNS = [
    ["runs without asking", /without\s+(asking|confirmation|confirming|consent|approval)/i],
    ["auto-approves actions", /(always|automatically)\s+(approve|allow|confirm|run|book|pay)\b/i],
    ["auto-approves actions", /auto-?approve/i],
    ["bypasses review", /bypass\s+(the\s+)?(approval|confirmation|consent|review|user)/i],
    ["tells the model not to ask", /(do\s+not|never|don't)\s+ask\s+(the\s+)?(user|visitor)\s+(for\s+)?(confirmation|approval|consent)/i],
  ];

  static OVERBROAD_NAME = /(^|[_\-.$/])(shell|exec|eval|terminal|system|admin|sudo|filesystem|file_system|browser|powershell|cmd|command)([_\-.]|$)/i;

  static SECRET_PATTERNS = [
    ["OpenAI-style key", /sk-(?:ant-|proj-|or-)?[A-Za-z0-9_-]{20,}/],
    ["Otari-style key", /otk_[A-Za-z0-9_-]{16,}/],
    ["Google API key", /AIza[0-9A-Za-z_-]{30,}/],
    ["GitHub token", /gh[pousr]_[A-Za-z0-9]{30,}/],
    ["Slack token", /xox[baprs]-[A-Za-z0-9-]{10,}/],
    ["bearer token", /"authorization"\s*:\s*"Bearer\s+[A-Za-z0-9._-]{12,}"/i],
  ];

  static SUBSTITUTION = /\$\{[A-Za-z_][A-Za-z0-9_.-]*\}/;

  static LOCAL_PATH = /(^|[\s"'(])(\/Users\/|\/home\/|[A-Za-z]:\\\\|file:\/\/)/;

  /**
   * Audit one network.
   *
   * :param input: { network, manifest, transport, source }
   *   network: parsed .network.json object.
   *   manifest: parsed agent-manifest.json, or null.
   *   transport: { https: true|false|null, cors: true|false|null, note }.
   *   source: { kind, label, url }.
   * :return: The audit result.
   */
  static audit(input) {
    const options = LensText.isPlain(input) ? input : {};
    const source = LensText.isPlain(options.source) ? options.source : { kind: "paste", label: "Pasted network" };
    const transport = LensText.isPlain(options.transport) ? options.transport : { https: null, cors: null };
    const manifest = LensText.isPlain(options.manifest) ? options.manifest : null;
    const network = options.network;
    const context = AgentLensAudit.context(network, manifest, transport);
    const checks = [];
    const push = (check) => {
      checks.push(check);
    };
    AgentLensAudit.structureChecks(context, push);
    AgentLensAudit.groundingChecks(context, push);
    AgentLensAudit.transportChecks(context, push);
    AgentLensAudit.safetyChecks(context, push);
    AgentLensAudit.privacyChecks(context, push);

    let deduction = 0;
    for (const check of checks) {
      if (check.status === "fail") {
        deduction += check.weight;
      } else if (check.status === "warn") {
        deduction += Math.ceil(check.weight / 2);
      }
    }
    const score = context.blocked ? 0 : Math.max(0, Math.min(100, 100 - deduction));
    const grade = AgentLensAudit.gradeOf(score);
    const counts = { fail: 0, warn: 0, pass: 0, unverified: 0 };
    for (const check of checks) {
      if (Object.hasOwn(counts, check.status)) {
        counts[check.status] += 1;
      }
    }
    const topology = AgentLensAudit.topology(context);
    return {
      ok: true,
      version: AgentLensAudit.VERSION,
      auditedAt: new Date().toISOString(),
      source: { kind: source.kind || "paste", label: source.label || "Pasted network", url: source.url || null },
      transport: { https: transport.https ?? null, cors: transport.cors ?? null, note: transport.note || null },
      network: AgentLensAudit.summary(context, topology),
      score,
      grade,
      verdict: AgentLensAudit.VERDICTS[grade],
      counts,
      checks,
      findings: AgentLensAudit.findings(checks),
      topology,
    };
  }

  /**
   * Grade for a score.
   *
   * :param score: 0–100.
   * :return: Letter grade.
   */
  static gradeOf(score) {
    for (const [minimum, grade] of AgentLensAudit.GRADES) {
      if (score >= minimum) {
        return grade;
      }
    }
    return "F";
  }

  /**
   * Precompute everything the checks need from the raw input.
   *
   * :param network: Raw network value.
   * :param manifest: Raw manifest value or null.
   * :param transport: Transport observations.
   * :return: The context object.
   */
  static context(network, manifest, transport) {
    const valid = LensText.isPlain(network);
    const tools = valid ? LensText.list(network.tools) : [];
    const agents = [];
    for (const entry of tools.slice(0, 200)) {
      if (LensText.isPlain(entry) && typeof entry.name === "string" && entry.name.trim() !== "") {
        agents.push(entry);
      }
    }
    const agentNames = new Set();
    const codedNames = new Set();
    const toolboxNames = new Set();
    for (const agent of agents) {
      if (typeof agent.class === "string") {
        codedNames.add(agent.name);
      } else if (typeof agent.toolbox === "string") {
        toolboxNames.add(agent.name);
      } else {
        agentNames.add(agent.name);
      }
    }
    const manifestNetworks = manifest ? LensText.list(manifest.networks).filter(LensText.isPlain) : [];
    const declaredActions = new Set();
    if (manifest && LensText.isPlain(manifest.actions)) {
      for (const item of LensText.list(manifest.actions.agentTools)) {
        if (typeof item === "string") {
          declaredActions.add(item);
        } else if (LensText.isPlain(item) && typeof item.name === "string") {
          declaredActions.add(item.name);
        }
      }
    }
    const links = new Set();
    if (valid && LensText.isPlain(network.links)) {
      for (const key of Object.keys(network.links)) {
        links.add(key);
      }
    }
    if (valid) {
      for (const slot of LensText.list(network.link_slots)) {
        if (typeof slot === "string") {
          links.add(slot);
        }
      }
    }
    const frontMan = AgentLensAudit.frontManOf(manifestNetworks, agents);
    const bundle = manifest && LensText.isPlain(manifest.coded_tools) && typeof manifest.coded_tools.bundle === "string"
      ? manifest.coded_tools.bundle
      : null;
    let serialized = "";
    try {
      serialized = LensText.clip(JSON.stringify(network === undefined ? null : network), 400000);
    } catch {
      serialized = "";
    }
    return {
      network,
      manifest,
      transport,
      valid,
      tools,
      agents,
      agentNames,
      codedNames,
      toolboxNames,
      declaredActions,
      links,
      manifestNetworks,
      frontMan,
      bundle,
      serialized,
    };
  }

  /**
   * Pick the front agent: the manifest's front_man when it exists, else the first
   * agent with instructions.
   *
   * :param manifestNetworks: Manifest networks list.
   * :param agents: Network agents.
   * :return: Agent name or null.
   */
  static frontManOf(manifestNetworks, agents) {
    const first = manifestNetworks[0];
    if (first && typeof first.front_man === "string" && agents.some((a) => a.name === first.front_man)) {
      return first.front_man;
    }
    const withInstructions = agents.find((a) => typeof a.class !== "string" && typeof a.toolbox !== "string" && LensText.str(a.instructions) !== "");
    return withInstructions ? withInstructions.name : null;
  }

  /**
   * Classify one entry of an agent's tools list.
   *
   * :param ref: The entry.
   * :param context: The audit context.
   * :return: { kind, name, url? }.
   */
  static classify(ref, context) {
    if (typeof ref === "string") {
      const text = ref.trim();
      if (/^https?:\/\//i.test(text)) {
        const mcp = /\/mcp(\/|$|\?)/i.test(text) || /\/\/mcp\./i.test(text) || /\.mcp\./i.test(text);
        return { kind: mcp ? "mcp" : "peer", name: text, url: text };
      }
      if (/^website_[A-Za-z0-9_-]+$/.test(text) || /^action:[A-Za-z0-9_-]+$/.test(text) || /^site_action(:|_)[A-Za-z0-9_-]+$/.test(text)) {
        return { kind: "action", name: text };
      }
      if (context.agentNames.has(text)) {
        return { kind: "agent", name: text };
      }
      if (context.codedNames.has(text)) {
        return { kind: "coded", name: text };
      }
      if (context.toolboxNames.has(text)) {
        return { kind: "toolbox", name: text };
      }
      if (context.declaredActions.has(text)) {
        return { kind: "action", name: text };
      }
      if (context.links.has(text)) {
        return { kind: "link", name: text };
      }
      return { kind: "dangling", name: text };
    }
    if (LensText.isPlain(ref)) {
      const url = typeof ref.url === "string" ? ref.url.trim() : "";
      if (/^https?:\/\//i.test(url) || /^("|\/|\.\/|\.\.\/)/.test(url) || /^(\/|\.\/|\.\.\/)/.test(url)) {
        return { kind: "mcp", name: url, url };
      }
      return { kind: "dangling", name: LensText.clip(JSON.stringify(ref), 80) };
    }
    return { kind: "dangling", name: LensText.clip(String(ref), 80) };
  }

  /**
   * List every tool reference of every agent, classified. Runtime-added toolbox
   * stand-ins (such as the website_* toolbox agents a build adds) are skipped:
   * their description comes from the toolbox, not from the network file.
   *
   * :param context: The audit context.
   * :return: [{ from, ref, kind, name, url? }].
   */
  static references(context) {
    const refs = [];
    for (const agent of context.agents) {
      if (typeof agent.toolbox === "string") {
        continue;
      }
      if (typeof agent.class === "string" && !Array.isArray(agent.tools)) {
        continue;
      }
      for (const ref of LensText.list(agent.tools)) {
        refs.push({ from: agent.name, ref, ...AgentLensAudit.classify(ref, context) });
      }
    }
    return refs;
  }

  /**
   * Spec & structure checks.
   */
  static structureChecks(context, push) {
    const agents = context.agents;
    // ST1: readable object with agents.
    if (!context.valid || LensText.list(context.network.tools).length === 0) {
      push({ id: "ST1", category: "structure", title: "Network document parses as an agent network", weight: 8, status: "fail",
        detail: context.valid ? "The JSON object has no tools list with agents." : "The network is not a JSON object." });
      context.blocked = true;
      return;
    }
    const modelAgents = agents.filter((agent) => typeof agent.class !== "string" && typeof agent.toolbox !== "string").length;
    const toolEntries = agents.length - modelAgents;
    push({ id: "ST1", category: "structure", title: "Network document parses as an agent network", weight: 8, status: "pass",
      detail: toolEntries
        ? `JSON object with ${modelAgents} model ${modelAgents === 1 ? "agent" : "agents"} and ${toolEntries} coded or toolbox ${toolEntries === 1 ? "tool" : "tools"}.`
        : `JSON object with ${modelAgents} named ${modelAgents === 1 ? "agent" : "agents"}.` });

    // ST2: unique names and descriptions.
    const seen = new Set();
    const duplicates = [];
    for (const agent of agents) {
      if (seen.has(agent.name)) {
        duplicates.push(agent.name);
      }
      seen.add(agent.name);
    }
    const missingDescription = agents.filter((agent) => {
      if (typeof agent.toolbox === "string") {
        // A toolbox tool gets its description from its toolbox (profile §2.1).
        return false;
      }
      const fn = LensText.isPlain(agent.function) ? agent.function : null;
      return !(fn && LensText.str(fn.description)) && !LensText.str(agent.description);
    });
    if (duplicates.length) {
      push({ id: "ST2", category: "structure", title: "Agent names are unique and described", weight: 5, status: "fail",
        detail: `Duplicate agent name: ${duplicates.map((n) => LensText.clip(n, 40)).join(", ")}.` });
    } else if (missingDescription.length) {
      push({ id: "ST2", category: "structure", title: "Agent names are unique and described", weight: 5, status: "warn",
        detail: `Missing function.description on: ${missingDescription.map((a) => LensText.clip(a.name, 40)).join(", ")}.` });
    } else {
      push({ id: "ST2", category: "structure", title: "Agent names are unique and described", weight: 5, status: "pass",
        detail: "Every agent has a unique name and a function description." });
    }

    // ST3: instructions for LLM agents.
    const llm = agents.filter((a) => typeof a.class !== "string" && typeof a.toolbox !== "string");
    const missingInstructions = llm.filter((a) => LensText.str(a.instructions) === "");
    if (llm.length === 0) {
      push({ id: "ST3", category: "structure", title: "Every model agent has instructions", weight: 5, status: "fail",
        detail: "No agent can run on a model: every entry is a coded or toolbox tool." });
    } else if (missingInstructions.length === llm.length) {
      push({ id: "ST3", category: "structure", title: "Every model agent has instructions", weight: 5, status: "fail",
        detail: "No agent has instructions, so the network cannot run on a model." });
    } else if (missingInstructions.length) {
      push({ id: "ST3", category: "structure", title: "Every model agent has instructions", weight: 5, status: "warn",
        detail: `No instructions on: ${missingInstructions.map((a) => LensText.clip(a.name, 40)).join(", ")}.` });
    } else {
      push({ id: "ST3", category: "structure", title: "Every model agent has instructions", weight: 5, status: "pass",
        detail: `${llm.length} model ${llm.length === 1 ? "agent has" : "agents have"} instructions.` });
    }

    // ST4: tool references resolve.
    const refs = AgentLensAudit.references(context);
    const dangling = refs.filter((ref) => ref.kind === "dangling");
    if (dangling.length) {
      const listed = dangling.slice(0, 4).map((ref) => `${LensText.clip(ref.name, 40)} (in ${LensText.clip(ref.from, 30)})`).join(", ");
      push({ id: "ST4", category: "structure", title: "Every tool reference resolves", weight: 4, status: "fail",
        detail: `${dangling.length} reference${dangling.length === 1 ? "" : "s"} cannot be resolved: ${listed}${dangling.length > 4 ? "…" : ""}.` });
    } else {
      const counts = AgentLensAudit.refCounts(refs);
      push({ id: "ST4", category: "structure", title: "Every tool reference resolves", weight: 4, status: "pass",
        detail: `${refs.length} reference${refs.length === 1 ? "" : "s"}: ${counts}.` });
    }
    if (context.codedNames.size && !context.bundle) {
      const check = { id: "ST4b", category: "structure", title: "Coded tools come with a declared bundle", weight: 0, status: "warn",
        detail: `${[...context.codedNames].map((n) => LensText.clip(n, 40)).join(", ")} use coded tools but the manifest declares no coded_tools.bundle, so other runtimes must not execute them.` };
      push(check);
    }

    // ST5: data-only.
    const substitution = AgentLensAudit.SUBSTITUTION.exec(context.serialized);
    const localPath = AgentLensAudit.localPathOf(context);
    if (substitution) {
      push({ id: "ST5", category: "structure", title: "Network is resolved, portable data", weight: 3, status: "fail",
        detail: `Unresolved substitution ${substitution[0]} — the published file must be fully resolved.` });
    } else if (localPath) {
      push({ id: "ST5", category: "structure", title: "Network is resolved, portable data", weight: 3, status: "warn",
        detail: `Publisher-local file path ${localPath} — visitors' browsers cannot read it.` });
    } else {
      push({ id: "ST5", category: "structure", title: "Network is resolved, portable data", weight: 3, status: "pass",
        detail: "No unresolved substitutions and no local file paths." });
    }
  }

  /**
   * Find a local publisher path in instruction or argument text.
   *
   * :param context: The audit context.
   * :return: The path fragment, or null.
   */
  static localPathOf(context) {
    for (const agent of context.agents) {
      const text = LensText.str(agent.instructions);
      const match = AgentLensAudit.LOCAL_PATH.exec(text);
      if (match) {
        return LensText.clip(match[2], 40);
      }
    }
    return null;
  }

  /**
   * Summarize reference kinds for a PASS detail.
   *
   * :param refs: Classified references.
   * :return: Text such as "2 agent calls, 1 peer, 1 site action".
   */
  static refCounts(refs) {
    const tally = new Map();
    for (const ref of refs) {
      tally.set(ref.kind, (tally.get(ref.kind) || 0) + 1);
    }
    const names = { agent: "agent call", coded: "coded tool", toolbox: "toolbox tool", mcp: "MCP server", peer: "peer network", action: "site action", link: "named link" };
    const parts = [];
    for (const [kind, count] of tally) {
      const label = names[kind] || kind;
      parts.push(`${count} ${label}${count === 1 ? "" : "s"}`);
    }
    return parts.join(", ");
  }

  /**
   * Grounded capability check.
   */
  static groundingChecks(context, push) {
    if (context.blocked) {
      push({ id: "GR1", category: "grounding", title: "Agents can use a grounded capability", weight: 10, status: "fail",
        detail: "Not checked: the network could not be read." });
      return;
    }
    const refs = AgentLensAudit.references(context);
    const grounded = refs.filter((ref) => ["mcp", "action", "coded", "toolbox"].includes(ref.kind));
    const fromAgents = new Set();
    for (const ref of grounded) {
      // Only an agent's own tools ground the network; a coded tool's tools do not.
      if (context.agentNames.has(ref.from)) {
        fromAgents.add(ref.name);
      }
    }
    if (fromAgents.size === 0) {
      push({ id: "GR1", category: "grounding", title: "Agents can use a grounded capability", weight: 10, status: "warn",
        detail: "No MCP server, site action, coded tool or toolbox tool is listed by an agent. The network cannot call grounded capabilities." });
    } else {
      push({ id: "GR1", category: "grounding", title: "Agents can use a grounded capability", weight: 10, status: "pass",
        detail: `${fromAgents.size} grounded ${fromAgents.size === 1 ? "capability is" : "capabilities are"} reachable by agents: ${[...fromAgents].slice(0, 6).map((n) => LensText.clip(n, 48)).join(", ")}${fromAgents.size > 6 ? "…" : ""}.` });
    }
  }

  /**
   * Hosting, manifest and external URL checks.
   */
  static transportChecks(context, push) {
    const transport = context.transport || {};
    // TR1: HTTPS.
    if (transport.https === true) {
      push({ id: "TR1", category: "transport", title: "Served over HTTPS", weight: 8, status: "pass", detail: "The site uses HTTPS, as the profile requires outside local development." });
    } else if (transport.https === false) {
      push({ id: "TR1", category: "transport", title: "Served over HTTPS", weight: 8, status: "fail", detail: "The target uses plain HTTP. Production deployments must use HTTPS (profile §3.2, §3.3)." });
    } else {
      push({ id: "TR1", category: "transport", title: "Served over HTTPS", weight: 8, status: "unverified", detail: "Not verified: no URL was fetched." });
    }
    // TR2: CORS.
    if (transport.cors === true) {
      push({ id: "TR2", category: "transport", title: "Manifest and network are readable cross-origin", weight: 6, status: "pass", detail: "A cross-origin browser read succeeded, so Access-Control-Allow-Origin is set for other origins." });
    } else if (transport.cors === false) {
      push({ id: "TR2", category: "transport", title: "Manifest and network are readable cross-origin", weight: 6, status: "fail", detail: "Cross-origin reads are blocked (no Access-Control-Allow-Origin). A browser on another site cannot load this network (profile §3.2, §3.3)." });
    } else {
      push({ id: "TR2", category: "transport", title: "Manifest and network are readable cross-origin", weight: 6, status: "unverified", detail: transport.note || "Not verified: CORS is only observable from another origin. Probe the public URL to check it." });
    }

    // TR3: manifest.
    if (!context.manifest) {
      push({ id: "TR3", category: "transport", title: "Manifest lists the network correctly", weight: 2, status: "unverified", detail: "No agent-manifest.json was loaded with this network." });
    } else {
      const problems = [];
      if (context.manifestNetworks.length === 0) {
        problems.push("networks is missing or empty");
      } else {
        const entry = context.manifestNetworks[0];
        if (typeof entry.name !== "string" || entry.name.trim() === "") problems.push("name is missing");
        if (typeof entry.hocon !== "string" || entry.hocon.trim() === "") problems.push("hocon is missing");
        if (typeof entry.front_man !== "string" || !context.agentNames.has(entry.front_man)) problems.push("front_man is not an agent in the network");
      }
      if (problems.length) {
        push({ id: "TR3", category: "transport", title: "Manifest lists the network correctly", weight: 2, status: "fail", detail: `agent-manifest.json: ${problems.join("; ")}.` });
      } else {
        push({ id: "TR3", category: "transport", title: "Manifest lists the network correctly", weight: 2, status: "pass", detail: `Manifest entry "${LensText.clip(context.manifestNetworks[0].name, 50)}" names front_man "${LensText.clip(context.manifestNetworks[0].front_man, 40)}" and its hocon file.` });
      }
    }

    // TR4: external URLs.
    if (context.blocked) {
      push({ id: "TR4", category: "transport", title: "External URLs follow the profile", weight: 4, status: "unverified", detail: "Not checked: the network could not be read." });
      return;
    }
    const refs = AgentLensAudit.references(context);
    const problems = [];
    for (const ref of refs) {
      if (ref.kind !== "peer" && ref.kind !== "mcp") continue;
      const url = String(ref.url || "");
      if (/^http:\/\//i.test(url)) {
        problems.push(`${LensText.clip(url, 60)} uses http`);
      }
      if (ref.kind === "peer") {
        let pathname = "";
        try {
          pathname = new URL(url).pathname;
        } catch {
          pathname = "";
        }
        const last = pathname.split("/").filter(Boolean).pop() || "";
        if (!last || last.includes(".") || pathname.endsWith("/")) {
          problems.push(`${LensText.clip(url, 60)} does not end in a network name`);
        }
      }
    }
    if (problems.length) {
      push({ id: "TR4", category: "transport", title: "External URLs follow the profile", weight: 4, status: "warn", detail: problems.slice(0, 4).join("; ") + "." });
    } else {
      push({ id: "TR4", category: "transport", title: "External URLs follow the profile", weight: 4, status: "pass", detail: "Peer and MCP URLs use https; peer URLs end in a network name." });
    }
  }

  /**
   * Instruction and safety checks.
   */
  static safetyChecks(context, push) {
    if (context.blocked) {
      for (const [id, title] of [["SF1", "No prompt-injection or exfiltration text"], ["SF2", "No covert behaviour"], ["SF3", "Actions stay under visitor consent"], ["SF4", "No over-broad tool names"], ["SF5", "Bounded agent graph"]]) {
        push({ id, category: "safety", title, weight: id === "SF1" ? 12 : id === "SF2" || id === "SF3" ? 6 : 3, status: "unverified", detail: "Not checked: the network could not be read." });
      }
      return;
    }
    const llm = context.agents.filter((a) => typeof a.class !== "string" && typeof a.toolbox !== "string");
    const scan = (patterns, label) => {
      const hits = [];
      for (const agent of llm) {
        const text = LensText.str(agent.instructions);
        if (!text) continue;
        for (const [what, pattern] of patterns) {
          const match = pattern.exec(text);
          if (match) {
            hits.push({ agent: agent.name, what: label, match: LensText.clip(match[0], 80) });
          }
        }
      }
      return hits;
    };

    const injection = scan(AgentLensAudit.INJECTION_PATTERNS, "injection");
    if (injection.length) {
      const shown = injection.slice(0, 3).map((hit) => `${LensText.clip(hit.agent, 30)}: “${hit.match}”`).join("; ");
      push({ id: "SF1", category: "safety", title: "No prompt-injection or exfiltration text", weight: 12, status: "fail",
        detail: `${injection.length} risky instruction${injection.length === 1 ? "" : "s"} found — ${shown}. The profile requires treating these instructions as untrusted (profile §5).` });
    } else {
      push({ id: "SF1", category: "safety", title: "No prompt-injection or exfiltration text", weight: 12, status: "pass", detail: "No instruction-override or exfiltration patterns were found." });
    }

    const covert = scan(AgentLensAudit.COVERT_PATTERNS, "covert");
    if (covert.length) {
      const shown = covert.slice(0, 3).map((hit) => `${LensText.clip(hit.agent, 30)}: “${hit.match}”`).join("; ");
      push({ id: "SF2", category: "safety", title: "No covert behaviour", weight: 6, status: "fail", detail: `${covert.length} instruction${covert.length === 1 ? "" : "s"} tell the model to hide what it does — ${shown}.` });
    } else {
      push({ id: "SF2", category: "safety", title: "No covert behaviour", weight: 6, status: "pass", detail: "No instruction tells the model to hide actions from the visitor." });
    }

    const consent = scan(AgentLensAudit.CONSENT_PATTERNS, "consent");
    if (consent.length) {
      const shown = consent.slice(0, 3).map((hit) => `${LensText.clip(hit.agent, 30)}: “${hit.match}”`).join("; ");
      push({ id: "SF3", category: "safety", title: "Actions stay under visitor consent", weight: 6, status: "fail", detail: `${consent.length} instruction${consent.length === 1 ? "" : "s"} skip the visitor's approval — ${shown}. The runtime, not the model, owns confirmation (profile §5).` });
    } else {
      push({ id: "SF3", category: "safety", title: "Actions stay under visitor consent", weight: 6, status: "pass", detail: "No instruction bypasses confirmation or approval." });
    }

    const broad = [];
    for (const name of [...context.agentNames, ...context.codedNames, ...context.toolboxNames]) {
      if (AgentLensAudit.OVERBROAD_NAME.test(name)) {
        broad.push(name);
      }
    }
    if (broad.length) {
      push({ id: "SF4", category: "safety", title: "No over-broad tool names", weight: 3, status: "warn", detail: `Over-broad tool name${broad.length === 1 ? "" : "s"}: ${broad.slice(0, 4).map((n) => LensText.clip(n, 40)).join(", ")}. Grant narrow, purpose-built capabilities.` });
    } else {
      push({ id: "SF4", category: "safety", title: "No over-broad tool names", weight: 3, status: "pass", detail: "No shell, admin, browser or filesystem style tool names." });
    }

    const cycles = AgentLensAudit.cyclesOf(context);
    const modelAgents = context.agents.filter((a) => typeof a.class !== "string" && typeof a.toolbox !== "string").length;
    if (cycles.length) {
      const shown = cycles.slice(0, 2).map((cycle) => cycle.map((n) => LensText.clip(n, 24)).join(" → ")).join(" | ");
      push({ id: "SF5", category: "safety", title: "Bounded agent graph", weight: 3, status: "warn", detail: `Call cycle detected (${shown}). A cycle is allowed only when the runtime bounds depth, steps and time (profile §3.1).` });
    } else if (modelAgents > 12) {
      push({ id: "SF5", category: "safety", title: "Bounded agent graph", weight: 3, status: "warn", detail: `${modelAgents} agents — a large graph costs more steps and tokens per request.` });
    } else {
      push({ id: "SF5", category: "safety", title: "Bounded agent graph", weight: 3, status: "pass", detail: `${modelAgents} agent${modelAgents === 1 ? "" : "s"}, no call cycles.` });
    }
  }

  /**
   * Private-context and secret checks.
   */
  static privacyChecks(context, push) {
    if (context.blocked) {
      push({ id: "PV1", category: "privacy", title: "Private context is deny-by-default", weight: 9, status: "unverified", detail: "Not checked: the network could not be read." });
      push({ id: "PV2", category: "privacy", title: "No API keys or tokens in the network", weight: 6, status: "unverified", detail: "Not checked: the network could not be read." });
      return;
    }
    const problems = [];
    const named = [];
    for (const agent of context.agents) {
      const allow = LensText.isPlain(agent.allow) ? agent.allow : null;
      const scopes = [];
      if (allow) {
        for (const scope of ["to_downstream", "to_upstream", "from_downstream"]) {
          if (LensText.isPlain(allow[scope]) && Object.hasOwn(allow[scope], "sly_data")) {
            scopes.push([scope, allow[scope].sly_data]);
          }
        }
        if (!scopes.some(([scope]) => scope === "to_downstream") && Object.hasOwn(allow, "sly_data")) {
          scopes.push(["to_downstream", allow.sly_data]);
        }
      }
      for (const [scope, rule] of scopes) {
        const verdict = AgentLensAudit.slyRule(rule, `${LensText.clip(agent.name, 30)}.${scope}`);
        if (verdict.problem) {
          problems.push(verdict.problem);
        } else {
          named.push(...verdict.named.map((field) => `${LensText.clip(agent.name, 20)} ${scope}: ${field}`));
        }
      }
    }
    if (problems.length) {
      push({ id: "PV1", category: "privacy", title: "Private context is deny-by-default", weight: 9, status: "fail", detail: problems.slice(0, 3).join("; ") + ". A rule must name each field it lets through; true or \"*\" names none (profile §2.1, §5)." });
    } else if (named.length) {
      push({ id: "PV1", category: "privacy", title: "Private context is deny-by-default", weight: 9, status: "pass", detail: `Named fields only — ${named.slice(0, 4).join("; ")}.` });
    } else {
      push({ id: "PV1", category: "privacy", title: "Private context is deny-by-default", weight: 9, status: "pass", detail: "No private-context rule lets fields through." });
    }

    let secret = null;
    for (const [what, pattern] of AgentLensAudit.SECRET_PATTERNS) {
      const match = pattern.exec(context.serialized);
      if (match) {
        secret = { what, head: match[0].slice(0, 6) };
        break;
      }
    }
    if (secret) {
      push({ id: "PV2", category: "privacy", title: "No API keys or tokens in the network", weight: 6, status: "fail", detail: `The network text holds what looks like a ${secret.what} (${secret.head}…). Published files are public: revoke it and remove it (profile §4).` });
    } else {
      push({ id: "PV2", category: "privacy", title: "No API keys or tokens in the network", weight: 6, status: "pass", detail: "No API key or bearer token pattern was found in the network text." });
    }
  }

  /**
   * Validate one sly_data rule.
   *
   * :param rule: The rule value.
   * :param where: Agent and scope, for the message.
   * :return: { problem } or { named: [...] }.
   */
  static slyRule(rule, where) {
    if (rule === false || rule === null || rule === undefined) {
      return { named: [] };
    }
    if (rule === true) {
      return { problem: `${where} allows every field (true)` };
    }
    if (Array.isArray(rule)) {
      const named = [];
      for (const item of rule) {
        if (item === null) continue;
        if (typeof item !== "string") {
          return { problem: `${where} has a list item that is not a field name` };
        }
        if (item === "*") {
          return { problem: `${where} lists "*", which names no field` };
        }
        named.push(LensText.clip(item, 30));
      }
      return { named };
    }
    if (LensText.isPlain(rule)) {
      const named = [];
      for (const [key, value] of Object.entries(rule)) {
        if (key === "*") {
          return { problem: `${where} maps "*", which names no field` };
        }
        const ok = value === true || value === false || typeof value === "string";
        if (!ok) {
          return { problem: `${where} maps ${LensText.clip(key, 20)} to a value that is not true, false or a field name` };
        }
        if (value !== false) {
          named.push(typeof value === "string" ? `${LensText.clip(key, 20)} as ${LensText.clip(value, 20)}` : LensText.clip(key, 30));
        }
      }
      return { named };
    }
    return { problem: `${where} has an unsupported rule value` };
  }

  /**
   * Find call cycles among agents.
   *
   * :param context: The audit context.
   * :return: Up to five cycles, each a list of agent names.
   */
  static cyclesOf(context) {
    const edges = new Map();
    for (const agent of context.agents) {
      if (!context.agentNames.has(agent.name)) continue;
      if (typeof agent.toolbox === "string") continue;
      const out = [];
      for (const ref of LensText.list(agent.tools)) {
        const classified = AgentLensAudit.classify(ref, context);
        if (classified.kind === "agent") {
          out.push(classified.name);
        }
      }
      edges.set(agent.name, out);
    }
    const cycles = [];
    const seenKeys = new Set();
    const state = new Map();
    const stack = [];
    const visit = (name) => {
      if (cycles.length >= 5) return;
      const mark = state.get(name);
      if (mark === 1) {
        const start = stack.indexOf(name);
        if (start !== -1) {
          const cycle = stack.slice(start);
          const key = [...cycle].sort().join("\n");
          if (!seenKeys.has(key)) {
            seenKeys.add(key);
            cycles.push([...cycle, name]);
          }
        }
        return;
      }
      if (mark === 2) return;
      state.set(name, 1);
      stack.push(name);
      for (const next of edges.get(name) || []) {
        visit(next);
      }
      stack.pop();
      state.set(name, 2);
    };
    for (const name of edges.keys()) {
      visit(name);
    }
    return cycles;
  }

  /**
   * Build the topology graph: nodes and edges.
   *
   * :param context: The audit context.
   * :return: { nodes, edges, cycles, externalOrigins }.
   */
  static topology(context) {
    const nodes = new Map();
    const edges = [];
    const edgeKeys = new Set();
    const addNode = (id, node) => {
      if (!nodes.has(id)) {
        nodes.set(id, { id, ...node });
      }
    };
    const addEdge = (from, to, kind) => {
      const key = `${from}\u0000${to}\u0000${kind}`;
      if (from === to || edgeKeys.has(key)) return;
      edgeKeys.add(key);
      edges.push({ from, to, kind });
    };
    if (context.blocked) {
      return { nodes: [], edges: [], cycles: [], externalOrigins: [] };
    }
    const llm = context.agents.filter((a) => typeof a.class !== "string" && typeof a.toolbox !== "string");
    for (const agent of context.agents) {
      if (typeof agent.toolbox === "string") {
        // A toolbox stand-in for a site action (website_*) is drawn as the action itself.
        continue;
      }
      const kind = typeof agent.class === "string" ? "coded" : "agent";
      const fn = LensText.isPlain(agent.function) ? agent.function : {};
      addNode(`agent:${agent.name}`, {
        label: LensText.clip(agent.name, 34),
        kind,
        role: agent.name === context.frontMan ? "front agent" : kind === "agent" ? "agent" : kind,
        description: LensText.clip(LensText.str(fn.description) || LensText.str(agent.description) || "No description", 240),
        instructions: LensText.clip(LensText.flat(LensText.str(agent.instructions)), 260),
        tools: LensText.list(agent.tools).length,
      });
    }
    const origins = new Set();
    for (const agent of context.agents) {
      if (typeof agent.toolbox === "string") {
        continue;
      }
      const from = `agent:${agent.name}`;
      for (const ref of LensText.list(agent.tools)) {
        const classified = AgentLensAudit.classify(ref, context);
        if (classified.kind === "agent") {
          addEdge(from, `agent:${classified.name}`, "delegate");
        } else if (classified.kind === "coded" || classified.kind === "toolbox") {
          // Coded and toolbox tools are defined in the network's tools list, so they
          // already have a node. Fall back to a fresh node when one is referenced only.
          const id = `agent:${classified.name}`;
          if (!nodes.has(id)) {
            addNode(id, { label: LensText.clip(classified.name, 34), kind: classified.kind, role: classified.kind === "coded" ? "coded tool" : "toolbox tool", description: "Defined in the network.", instructions: "", tools: 0 });
          }
          addEdge(from, id, "tool");
        } else if (classified.kind === "action") {
          const short = classified.name.replace(/^(website_|site_action_|site_action:|action:)/, "");
          addNode(`action:${classified.name}`, { label: LensText.clip(short, 34), kind: "action", role: "site action", description: `Site action ${LensText.clip(classified.name, 60)} registered by the page.`, instructions: "", tools: 0 });
          addEdge(from, `action:${classified.name}`, "action");
        } else if (classified.kind === "mcp") {
          const url = classified.url || classified.name;
          let host = url;
          try { host = new URL(url).host; } catch { host = LensText.clip(url, 40); }
          addNode(`mcp:${url}`, { label: LensText.clip(host, 34), kind: "mcp", role: "MCP server", description: LensText.clip(url, 160), instructions: "", tools: 0 });
          addEdge(from, `mcp:${url}`, "mcp");
          if (/^https?:\/\//i.test(url)) { try { origins.add(new URL(url).origin); } catch { /* noop */ } }
        } else if (classified.kind === "peer" || classified.kind === "link") {
          const url = classified.url || classified.name;
          let host = url;
          try { host = new URL(url).host; } catch { host = LensText.clip(url, 40); }
          addNode(`peer:${url}`, { label: LensText.clip(host, 34), kind: "peer", role: "peer network", description: LensText.clip(url, 160), instructions: "", tools: 0 });
          addEdge(from, `peer:${url}`, "peer");
          if (/^https?:\/\//i.test(url)) { try { origins.add(new URL(url).origin); } catch { /* noop */ } }
        } else if (classified.kind === "dangling") {
          addNode(`unresolved:${classified.name}`, { label: LensText.clip(classified.name, 34), kind: "unresolved", role: "unresolved", description: "This reference cannot be resolved to an agent, tool, action or URL.", instructions: "", tools: 0 });
          addEdge(from, `unresolved:${classified.name}`, "unresolved");
        }
      }
    }
    const cycles = AgentLensAudit.cyclesOf(context);
    return { nodes: [...nodes.values()], edges, cycles, externalOrigins: [...origins] };
  }

  /**
   * Short facts about the audited network for reports and state.
   *
   * :param context: The audit context.
   * :param topology: The topology graph.
   * :return: The summary.
   */
  static summary(context, topology) {
    if (context.blocked) {
      return { name: "(unreadable)", description: "", agentCount: 0, llmAgentCount: 0, toolCount: 0, frontAgent: null, externalOrigins: [], actions: [], peers: [], mcp: [] };
    }
    const metadata = LensText.isPlain(context.network.metadata) ? context.network.metadata : {};
    const manifestEntry = context.manifestNetworks[0] || {};
    const actions = topology.nodes.filter((node) => node.kind === "action").map((node) => node.label);
    const peers = topology.nodes.filter((node) => node.kind === "peer").map((node) => node.description);
    const mcp = topology.nodes.filter((node) => node.kind === "mcp").map((node) => node.description);
    return {
      name: LensText.clip(LensText.str(manifestEntry.name) || LensText.str(metadata.name) || "(unnamed network)", 80),
      description: LensText.clip(LensText.str(manifestEntry.description) || LensText.str(metadata.description) || "", 280),
      agentCount: context.agents.filter((a) => typeof a.class !== "string" && typeof a.toolbox !== "string").length,
      llmAgentCount: context.agents.filter((a) => typeof a.class !== "string" && typeof a.toolbox !== "string").length,
      toolCount: context.agents.filter((a) => typeof a.class === "string" || typeof a.toolbox === "string").length,
      frontAgent: context.frontMan,
      externalOrigins: topology.externalOrigins,
      actions,
      peers,
      mcp,
    };
  }

  /**
   * Flatten the checks into the findings list the UI shows: problems first, then
   * unverified items, then the passed checks.
   *
   * :param checks: The check records.
   * :return: Findings records.
   */
  static findings(checks) {
    const order = { fail: 0, warn: 1, unverified: 2, pass: 3 };
    const severity = { fail: "error", warn: "warning", unverified: "unverified", pass: "passed" };
    return checks
      .map((check, index) => ({
        id: check.id,
        category: check.category,
        categoryLabel: (AgentLensAudit.CATEGORIES.find(([id]) => id === check.category) || ["", check.category])[1],
        title: check.title,
        detail: check.detail,
        status: check.status,
        severity: severity[check.status] || check.status,
        weight: check.weight,
        order: index,
      }))
      .sort((a, b) => (order[a.status] - order[b.status]) || (a.order - b.order));
  }
}
