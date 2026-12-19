/**
 * AgentLens page application.
 *
 * App.page is the running inspector. The page's own buttons and the assistant's
 * site actions both call the same methods here, so the dashboard and the agent
 * share one set of rules.
 */
import { AgentLensAudit } from "./audit.js";
import { BADGE_GRADE_COLOURS, LensGraph } from "./graph.js";
import { LensReport } from "./report.js";
import { PeerCall, crossOriginBlockMessage, testPeerCall, urlOrigin } from "./peer-call.js";
import {
  COMPLIANT_SAMPLE,
  DEMO_TARGETS,
  FLAWED_SAMPLE,
  SAMPLE_MANIFEST,
  SAMPLE_MANIFEST_FLAWED,
  SAMPLE_TRANSPORT,
  findTarget,
  peerCallPresetForOrigin,
} from "./samples.js";

/** Headline question and tagline used across the page, state and report. */
export const AGENT_QUESTION = "What would stop me from connecting this peer?";
export const AGENTLENS_TAGLINE = "See what your browser can verify before you connect to an Open Agentic Web peer.";

/** Tiny DOM helper: create an element with text, never HTML. */
function h(doc, tag, attributes = {}, text = null) {
  const element = doc.createElement(tag);
  for (const [key, value] of Object.entries(attributes)) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") element.className = value;
    else if (key === "dataset") Object.assign(element.dataset, value);
    else element.setAttribute(key, String(value));
  }
  if (text !== null && text !== undefined) {
    element.textContent = String(text);
  }
  return element;
}

/** The inspector page and its operations. */
export class LensPage {
  constructor(doc) {
    this.doc = doc;
    this.state = {
      targetId: "agentlens",
      busy: false,
      lastResult: null,
      lastError: null,
      exports: [],
      selectedNode: null,
      lastProbe: null,
      status: "Loading this site's published agent network…",
      statusKind: "info",
    };
  }

  /** Element lookup by id. */
  byId(id) {
    return this.doc.getElementById(id);
  }

  /** Wire the page and run the first audit of this site. */
  async start() {
    this.renderTargets();
    this.wire();
    this.render();
    await this.runSelfAudit();
  }

  /** Attach button listeners. */
  wire() {
    const urlForm = this.byId("url-form");
    if (urlForm) {
      urlForm.addEventListener("submit", (event) => {
        event.preventDefault();
        this.chooseUrl();
      });
    }
    const pasteForm = this.byId("paste-form");
    if (pasteForm) {
      pasteForm.addEventListener("submit", (event) => {
        event.preventDefault();
        this.choosePaste();
      });
    }
    const md = this.byId("export-md");
    if (md) md.addEventListener("click", () => this.chooseExport("markdown"));
    const json = this.byId("export-json");
    if (json) json.addEventListener("click", () => this.chooseExport("json"));
    const copy = this.byId("copy-badge");
    if (copy) copy.addEventListener("click", () => this.copyBadge());
    const peerCall = this.byId("peer-call-button");
    if (peerCall) peerCall.addEventListener("click", () => this.choosePeerCall());
    const theme = this.byId("theme-toggle");
    if (theme) {
      theme.addEventListener("click", () => this.toggleTheme());
    }
    for (const chip of this.doc.querySelectorAll(".query-chip")) {
      chip.addEventListener("click", () => this.prefillChat(chip.dataset.query || chip.textContent));
    }
  }

  /** Apply the saved colour theme, if any (the clean light theme is the default). */
  applySavedTheme() {
    try {
      const saved = this.doc.defaultView.localStorage.getItem("agentlens-theme");
      if (saved === "dark" || saved === "light") {
        this.doc.documentElement.setAttribute("data-theme", saved);
      }
    } catch {
      // Storage may be unavailable; the light default is fine.
    }
  }

  /** Switch between the light and navy-dark dashboard. */
  toggleTheme() {
    const root = this.doc.documentElement;
    const dark = root.getAttribute("data-theme") === "dark";
    root.setAttribute("data-theme", dark ? "light" : "dark");
    try {
      this.doc.defaultView.localStorage.setItem("agentlens-theme", dark ? "light" : "dark");
    } catch {
      // Ignore storage failures.
    }
  }

  /** Set the inspector's status line. */
  setStatus(text, kind = "info") {
    this.state.status = text;
    this.state.statusKind = kind;
    const line = this.byId("status-line");
    if (line) {
      line.textContent = text;
      line.dataset.kind = kind;
    }
  }

  /** Render the built-in target cards. */
  renderTargets() {
    const holder = this.byId("target-cards");
    if (!holder) return;
    while (holder.firstChild) holder.removeChild(holder.firstChild);
    for (const target of DEMO_TARGETS) {
      const card = h(this.doc, "button", {
        type: "button",
        class: `target-card${target.featured ? " target-card-featured" : ""}`,
        dataset: {
          target: target.id,
          relation: target.relationship || "target",
          ...(target.peerCall ? { preset: target.peerCall.action } : {}),
        },
      });
      card.append(
        h(this.doc, "span", { class: "target-badge" }, target.badge),
        h(this.doc, "span", { class: "target-label" }, target.label),
        h(this.doc, "span", { class: "target-desc" }, target.description),
      );
      if (target.peerCall) {
        const argText = Object.entries(target.peerCall.args || {})
          .map(([key, value]) => `${key}: ${value}`)
          .join(" · ");
        card.append(h(this.doc, "span", { class: "target-preset" }, `One click after approval: read-only ${target.peerCall.action} (${argText})`));
      }
      if (target.url) {
        card.append(h(this.doc, "span", { class: "target-url" }, target.url));
      }
      if (target.relationship) {
        card.append(h(this.doc, "span", { class: "target-relation" }, `Origin: ${target.relationship}`));
      }
      card.addEventListener("click", () => {
        this.chooseTarget(target.id);
      });
      holder.append(card);
    }
  }

  /** A visitor picked one of the built-in target cards. */
  async chooseTarget(id) {
    if (this.state.busy) return;
    const target = findTarget(id);
    if (!target) return;
    if (target.kind === "url") {
      const origin = this.originOf(target.url);
      const crossOrigin = origin !== this.originOf(this.doc.baseURI || this.doc.location?.href || "");
      const preset = target.peerCall || null;
      const ok = await this.askConfirm({
        title: "Contact this site?",
        sentence: `AgentLens will make one read-only GET request to this origin for its agent-manifest.json, then the network file the manifest names. Nothing about you is uploaded.${preset ? ` After the audit, a second confirmation asks to call one read-only ${preset.action} action on ${origin}.` : ""} If you decline, 0 requests are sent to ${origin} and nothing is fetched.`,
        details: {
          "Target URL": target.url,
          "Destination origin": origin,
          "Origin relation": crossOrigin ? "cross-origin — CORS is exercised for real" : "same origin as AgentLens — CORS stays Unverified",
          "What is fetched": "agent-manifest.json, then the network file it names",
          ...(preset ? { "Next step": `After the audit, a second confirmation asks to call one read-only ${preset.action} action with the preset sample arguments` } : {}),
          "What is sent": "A plain GET with credentials omitted",
          "If you decline": `0 requests to ${origin}; nothing is fetched`,
        },
        confirm: "Fetch and audit",
        decline: "Don't contact it",
      });
      if (!ok) {
        this.setStatus("Cancelled: 0 requests were sent to " + origin + ". Nothing was fetched.", "info");
        return;
      }
      const probe = await this.probeRemote(target.url);
      if (probe && probe.ok && preset && this.peerCallTarget(this.state.lastResult)) {
        // One-click card: after a successful probe, go straight to the read-only peer-call approval.
        await this.choosePeerCall();
      }
      return;
    }
    if (target.kind === "self") {
      await this.runSelfAudit();
      return;
    }
    this.runBuiltin(id);
  }

  /** The visitor submitted a URL to probe. */
  async chooseUrl() {
    if (this.state.busy) return;
    const input = this.byId("url-input");
    const url = input ? input.value.trim() : "";
    if (!url) {
      this.setStatus("Enter a site URL first, such as https://example.org/ or a network URL.", "error");
      return;
    }
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      this.setStatus("That is not a valid URL. Include https:// at the start.", "error");
      return;
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      this.setStatus("Only http and https URLs can be probed.", "error");
      return;
    }
    const ok = await this.askConfirm({
      title: "Contact this site?",
      sentence: `AgentLens will make one read-only GET request to this origin for its agent-manifest.json, then the network file the manifest names. Nothing about you is uploaded. If you decline, 0 requests are sent to ${parsed.origin} and nothing is fetched.`,
      details: {
        "Target URL": parsed.href,
        "Destination origin": parsed.origin,
        "What is fetched": "agent-manifest.json, then the network file it names",
        "What is sent": "A plain GET with credentials omitted",
        "If you decline": `0 requests to ${parsed.origin}; nothing is fetched`,
      },
      confirm: "Fetch and audit",
      decline: "Don't contact it",
    });
    if (!ok) {
      this.setStatus("Cancelled: 0 requests were sent to " + parsed.origin + ". Nothing was fetched.", "info");
      return;
    }
    await this.probeRemote(parsed.href);
  }

  /** The visitor submitted pasted network JSON. */
  async choosePaste() {
    if (this.state.busy) return;
    const input = this.byId("paste-input");
    const text = input ? input.value : "";
    if (!text.trim()) {
      this.setStatus("Paste a .network.json document first.", "error");
      return;
    }
    this.auditPasted(text);
  }

  /** The visitor asked for an export from the dashboard. */
  async chooseExport(format) {
    if (this.state.busy) return;
    if (!this.state.lastResult) {
      this.setStatus("Audit a network first, then export its report.", "error");
      return;
    }
    const details = this.exportDetails({ format });
    if (details.refusal) {
      this.setStatus(details.refusal, "error");
      return;
    }
    const ok = await this.askConfirm({
      title: "Export this audit report?",
      sentence: "AgentLens will generate the report below and download it to your device. Nothing is uploaded.",
      details,
      confirm: "Generate and download",
      decline: "Don't export",
    });
    if (!ok) {
      this.setStatus("Cancelled: no report was generated.", "info");
      return;
    }
    const receipt = this.exportReport({ format });
    if (receipt.ok) {
      this.setStatus(`Report ready: ${receipt.filename} (${receipt.bytes.toLocaleString()} bytes).`, "ok");
    } else {
      this.setStatus(receipt.reason, "error");
    }
  }

  /** Copy the Trust Badge SVG for the current audit. */
  async copyBadge() {
    if (!this.state.lastResult) {
      this.setStatus("Audit a network first to get a Trust Badge.", "error");
      return;
    }
    const svg = LensGraph.badgeSvg(this.state.lastResult);
    let copied = false;
    try {
      await this.doc.defaultView.navigator.clipboard.writeText(svg);
      copied = true;
    } catch {
      copied = false;
    }
    if (!copied) {
      const area = this.byId("badge-code");
      if (area) {
        area.focus();
        area.select();
        try {
          copied = this.doc.execCommand("copy");
        } catch {
          copied = false;
        }
      }
    }
    this.setStatus(copied ? "Trust Badge SVG copied to the clipboard." : "Could not copy automatically. Select the SVG code and copy it.", copied ? "ok" : "info");
  }

  /** Put a sample query into the assistant's message box. */
  prefillChat(query) {
    const input = this.byId("ns-input");
    if (!input) {
      this.setStatus("The assistant is still loading. Scroll to Ask the Assistant in a moment.", "info");
      return;
    }
    input.value = query;
    input.focus();
    input.scrollIntoView({ behavior: "smooth", block: "center" });
  }

  /** Origin of a URL, or the raw text when it does not parse. */
  originOf(url) {
    try {
      return new URL(url).origin;
    } catch {
      return String(url);
    }
  }

  /**
   * Run the static audit and publish it to the page.
   *
   * :param result: The audit result.
   */
  publish(result) {
    this.state.lastResult = result;
    this.state.lastError = null;
    this.state.lastProbe = null;
    this.state.selectedNode = null;
    const counts = result.counts;
    this.setStatus(
      `Audited ${result.source.label}: ${result.score}/100 (${result.grade}) · ${result.verdict}`,
      counts.fail ? "error" : "ok",
    );
    this.render();
  }

  /** Audit this site's own published manifest and network (same origin). */
  async runSelfAudit() {
    this.state.busy = true;
    this.setStatus("Auditing this site's published agent network…", "info");
    try {
      const base = new URL("./", this.doc.baseURI);
      const approvedOrigin = base.origin;
      const manifestResponse = await fetch(new URL("agent-manifest.json", base), { cache: "no-store", credentials: "omit", redirect: "error" });
      if (!manifestResponse.ok) throw new Error(`agent-manifest.json answered ${manifestResponse.status}`);
      const manifest = await manifestResponse.json();
      const entry = Array.isArray(manifest.networks) ? manifest.networks[0] : null;
      if (!entry || typeof entry.hocon !== "string") throw new Error("The manifest lists no network.");
      const networkUrl = new URL(entry.hocon, base);
      if (networkUrl.origin !== approvedOrigin) {
        throw new Error(crossOriginBlockMessage(approvedOrigin, networkUrl.href));
      }
      const networkResponse = await fetch(networkUrl, { cache: "no-store", credentials: "omit", redirect: "error" });
      if (!networkResponse.ok) throw new Error(`${entry.hocon} answered ${networkResponse.status}`);
      const network = await networkResponse.json();
      const https = this.doc.location.protocol === "https:" ? true : null;
      const result = AgentLensAudit.audit({
        network,
        manifest,
        transport: {
          https,
          cors: null,
          note: this.doc.location.protocol === "https:"
            ? "Same-origin read: CORS was not exercised. Probe this site's public URL from another origin, or a cross-origin peer such as Endpoint Primer, to verify CORS headers."
            : "Served over local HTTP: HTTPS and CORS are not verified.",
        },
        source: {
          kind: "self",
          label: "AgentLens (this site)",
          url: this.doc.location.href,
          manifestUrl: new URL("agent-manifest.json", base).href,
          networkUrl: new URL(entry.hocon, base).href,
          callerOrigin: this.doc.location.origin,
        },
      });
      this.state.targetId = "agentlens";
      this.publish(result);
    } catch (error) {
      this.state.lastError = String(error && error.message ? error.message : error);
      this.setStatus(`Could not audit this site's own files: ${this.state.lastError}`, "error");
      this.render();
    } finally {
      this.state.busy = false;
    }
  }

  /** Audit one of the built-in samples. */
  runBuiltin(id) {
    const friendly = { compliant: "Sample · Compliant network", flawed: "Sample · Flawed network" };
    const result = AgentLensAudit.audit({
      network: id === "flawed" ? FLAWED_SAMPLE : COMPLIANT_SAMPLE,
      manifest: id === "flawed" ? SAMPLE_MANIFEST_FLAWED : SAMPLE_MANIFEST,
      transport: SAMPLE_TRANSPORT[id],
      source: { kind: "builtin", label: friendly[id] || id },
    });
    this.state.targetId = id;
    this.publish(result);
  }

  /** Audit pasted network JSON text. */
  auditPasted(text) {
    let parsed;
    try {
      parsed = JSON.parse(text);
    } catch (error) {
      this.setStatus(`That is not valid JSON: ${String(error.message || error).slice(0, 120)}`, "error");
      return { ok: false, reason: "The pasted text is not valid JSON." };
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      this.setStatus("The pasted JSON must be one network object with a tools list.", "error");
      return { ok: false, reason: "The pasted JSON is not an object." };
    }
    // A manifest can travel with the network as { manifest, network }.
    let network = parsed;
    let manifest = null;
    if (typeof parsed.hocon === "string" && typeof parsed.front_man === "string") {
      manifest = { networks: [parsed] };
      network = {};
    } else if (Object.hasOwn(parsed, "manifest") && Object.hasOwn(parsed, "network")) {
      manifest = typeof parsed.manifest === "object" ? parsed.manifest : null;
      network = parsed.network;
    }
    const result = AgentLensAudit.audit({
      network,
      manifest,
      transport: { https: null, cors: null, note: "Pasted JSON: hosting, HTTPS and CORS were not verified." },
      source: {
        kind: "paste",
        label: "Pasted .network.json",
        callerOrigin: this.doc.location ? this.doc.location.origin : null,
      },
    });
    this.state.targetId = "paste";
    this.publish(result);
    return { ok: true, result };
  }

  /**
   * Work out the manifest and network URLs from a site or network URL.
   *
   * :param rawUrl: The URL the visitor approved.
   * :return: { base, networkName, manifestUrl } or throws.
   */
  resolveTarget(rawUrl) {
    const url = new URL(rawUrl);
    url.hash = "";
    url.search = "";
    const segments = url.pathname.split("/").filter(Boolean);
    let networkName = null;
    let basePath = url.pathname;
    if (url.pathname.endsWith("/")) {
      // A folder URL: the site base itself.
      basePath = url.pathname;
    } else if (segments.length && !segments[segments.length - 1].includes(".")) {
      // A network URL: the last path part is the network name (profile §3.2).
      networkName = decodeURIComponent(segments[segments.length - 1]);
      basePath = "/" + segments.slice(0, -1).join("/") + (segments.length > 1 ? "/" : "");
    } else {
      basePath = basePath.slice(0, basePath.lastIndexOf("/") + 1);
    }
    const base = new URL(basePath, url.origin + "/");
    return { base: base.href, networkName, manifestUrl: new URL("agent-manifest.json", base).href };
  }

  /**
   * Probe a remote site after the visitor approved it: read its manifest and
   * the network file the manifest names, then audit them.
   *
   * :param rawUrl: The approved URL.
   * :return: { ok, result? | reason }.
   */
  async probeRemote(rawUrl) {
    this.state.busy = true;
    let target;
    let approvedOrigin;
    try {
      target = this.resolveTarget(rawUrl);
      approvedOrigin = new URL(rawUrl).origin;
    } catch (error) {
      this.state.busy = false;
      this.setStatus("That URL cannot be parsed.", "error");
      return { ok: false, reason: "That URL cannot be parsed." };
    }
    const origin = approvedOrigin;
    let stage = "manifest";
    let networkUrl = null;
    this.setStatus(`Fetching ${target.manifestUrl} …`, "info");
    try {
      if (urlOrigin(target.manifestUrl) !== approvedOrigin) {
        throw new Error(crossOriginBlockMessage(approvedOrigin, target.manifestUrl));
      }
      let manifestResponse;
      try {
        manifestResponse = await fetch(target.manifestUrl, { mode: "cors", credentials: "omit", cache: "no-store", redirect: "error" });
      } catch (error) {
        throw new Error(`Could not read ${target.manifestUrl}. The target may be offline, it may not send Access-Control-Allow-Origin (CORS), or it redirected to another origin (cross-origin redirects are blocked). You can still paste its .network.json instead.`);
      }
      if (!manifestResponse.ok) {
        throw new Error(`${target.manifestUrl} answered HTTP ${manifestResponse.status}. Check the URL: it must point at the site folder that holds agent-manifest.json, or at a network URL on that site.`);
      }
      let manifest;
      try {
        manifest = await manifestResponse.json();
      } catch {
        throw new Error(`${target.manifestUrl} did not return JSON.`);
      }
      if (typeof manifest !== "object" || manifest === null || !Array.isArray(manifest.networks) || manifest.networks.length === 0) {
        throw new Error(`${target.manifestUrl} is not an agent manifest: it has no networks list.`);
      }
      let entry;
      if (target.networkName) {
        entry = manifest.networks.find((item) => item && item.name === target.networkName);
        if (!entry) {
          const names = manifest.networks.map((item) => item && item.name).filter(Boolean).join(", ");
          throw new Error(`The manifest lists no network named "${target.networkName}". It lists: ${names || "(none)"}.`);
        }
      } else {
        entry = manifest.networks[0];
      }
      if (!entry || typeof entry.hocon !== "string") {
        throw new Error("The manifest entry has no hocon location.");
      }
      networkUrl = new URL(entry.hocon, target.manifestUrl).href;
      stage = "network";
      if (urlOrigin(networkUrl) !== approvedOrigin) {
        throw new Error(crossOriginBlockMessage(approvedOrigin, networkUrl));
      }
      this.setStatus(`Fetching ${networkUrl} …`, "info");
      let networkResponse;
      try {
        networkResponse = await fetch(networkUrl, { mode: "cors", credentials: "omit", cache: "no-store", redirect: "error" });
      } catch {
        throw new Error(`Could not read ${networkUrl}. The target may be offline, the network file may not allow cross-origin reads (CORS), or it redirected to another origin (cross-origin redirects are blocked).`);
      }
      if (!networkResponse.ok) {
        throw new Error(`${networkUrl} answered HTTP ${networkResponse.status}.`);
      }
      let network;
      try {
        network = await networkResponse.json();
      } catch {
        throw new Error(`${networkUrl} did not return JSON. Published networks must be resolved JSON, not HOCON with includes.`);
      }
      const crossOrigin = origin !== this.doc.location.origin;
      const https = new URL(target.manifestUrl).protocol === "https:";
      const result = AgentLensAudit.audit({
        network,
        manifest,
        transport: {
          https,
          cors: crossOrigin ? true : null,
          note: crossOrigin
            ? "Cross-origin read from AgentLens succeeded, so other origins can read it."
            : "Same-origin read: CORS was not exercised by this probe.",
        },
        source: {
          kind: "probe",
          label: `${new URL(target.manifestUrl).host} · ${entry.name || "network"}`,
          url: rawUrl,
          manifestUrl: target.manifestUrl,
          networkUrl,
          callerOrigin: this.doc.location.origin,
        },
      });
      this.state.targetId = "probe";
      this.publish(result);
      this.state.busy = false;
      return { ok: true, result };
    } catch (error) {
      const reason = String(error && error.message ? error.message : error);
      this.state.lastError = reason;
      this.state.lastProbe = this.blockedProbe({ rawUrl, target, origin, networkUrl, stage, reason });
      this.state.lastResult = null;
      this.setStatus(reason, "error");
      this.state.busy = false;
      this.render();
      return { ok: false, reason };
    }
  }

  /**
   * Build the blocked verification-scope record shown when a probe cannot read
   * the target (CORS, HTTP error, offline, invalid manifest).
   */
  blockedProbe({ rawUrl, target, origin, networkUrl, stage, reason }) {
    const manifestStatus = stage === "manifest" ? "blocked" : "readable";
    const networkStatus = "blocked";
    return {
      url: rawUrl,
      origin,
      manifestUrl: target ? target.manifestUrl : null,
      networkUrl: networkUrl || null,
      checkedAt: new Date().toISOString(),
      reason,
      manifest: {
        status: manifestStatus,
        label: AgentLensAudit.scopeLabel("manifest", manifestStatus),
        path: target ? target.manifestUrl : origin,
        note: stage === "manifest" ? "The browser could not read agent-manifest.json from this origin (CORS, HTTP or offline)." : "agent-manifest.json was read; the network file was not.",
      },
      network: {
        status: networkStatus,
        label: AgentLensAudit.scopeLabel("network", networkStatus),
        path: networkUrl || `${origin}/…network.json`,
        note: "The browser could not read the network file from this origin.",
      },
      peerCall: {
        status: "not_tested",
        label: AgentLensAudit.scopeLabel("peer_call", "not_tested"),
      },
      nextAction: "Ask the site owner to send Access-Control-Allow-Origin for agent-manifest.json and the network file, check the URL, or paste the .network.json on this page to audit it locally.",
    };
  }

  /**
   * Readable details for the confirmation dialog of a remote probe.
   *
   * :param args: The probe_remote_target arguments.
   * :return: Details by label, or {refusal}.
   */
  probeDetails(args) {
    const url = typeof args?.url === "string" ? args.url.trim() : "";
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      // Show the value the assistant sent anyway: the visitor decides, and an
      // unusable URL is refused with a clear reason after they confirm.
      return {
        "Target URL": url || "(empty)",
        "Destination origin": "(not a valid http(s) URL — it will be refused)",
        "What is sent": "Nothing unless you approve; an invalid URL sends nothing",
      };
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return {
        "Target URL": parsed.href,
        "Destination origin": "(unsupported scheme — it will be refused)",
        "What is sent": "Nothing unless you approve; an unsupported scheme sends nothing",
      };
    }
    let manifestUrl = "";
    try {
      manifestUrl = this.resolveTarget(parsed.href).manifestUrl;
    } catch {
      manifestUrl = parsed.origin;
    }
    return {
      "Target URL": parsed.href,
      "Destination origin": parsed.origin,
      "Manifest request": manifestUrl,
      "What is sent": "A plain GET, no credentials, nothing about you",
      "If you decline": `0 requests to ${parsed.origin}; nothing is fetched`,
    };
  }

  /**
   * The live cross-origin peer that can be called right now, or null. A same-origin
   * target (this site, its public URL, SplitTrip) is never offered as a peer call.
   *
   * :param result: The current audit result.
   * :return: { origin, callerOrigin, bridgeUrl, agentTools } or null.
   */
  peerCallTarget(result) {
    if (!result || !result.source || result.source.kind !== "probe") {
      return null;
    }
    const origin = result.targetOrigin;
    const callerOrigin = result.callerOrigin;
    if (!origin || !callerOrigin || origin === callerOrigin) {
      return null;
    }
    const manifestActions = result.manifestActions || null;
    if (!manifestActions || !manifestActions.bridgeUrl) {
      return null;
    }
    return {
      origin,
      callerOrigin,
      bridgeUrl: manifestActions.bridgeUrl,
      agentTools: Array.isArray(manifestActions.agentTools) ? manifestActions.agentTools : [],
    };
  }

  /**
   * The preset one-click peer call offered for the current target origin, or
   * null. For example the SplitTrip · Cloudflare Pages card presets quote_plan
   * with the real Tokyo–Osaka sample arguments.
   */
  peerCallPreset(result) {
    if (!result || !result.targetOrigin) return null;
    return peerCallPresetForOrigin(result.targetOrigin);
  }

  /**
   * Merge explicit caller arguments with the target card's preset. Explicit
   * arguments win; missing allowlisted fields come from the preset. A caller
   * that names a different action keeps only its own arguments.
   */
  withPeerCallPreset(result, args = {}) {
    const preset = this.peerCallPreset(result);
    const raw = args && typeof args === "object" ? args : {};
    if (!preset) return raw;
    const explicitAction = typeof raw.action === "string" ? raw.action.trim() : "";
    if (explicitAction && explicitAction !== preset.action) return raw;
    const explicit = PeerCall.pickArgs(raw.args && typeof raw.args === "object" ? raw.args : raw);
    return {
      action: explicitAction || preset.action,
      ...preset.args,
      ...explicit,
    };
  }

  /**
   * Readable details for the confirmation dialog of a peer call, from page state.
   */
  peerCallDetails(args = {}) {
    const result = this.state.lastResult;
    const peer = this.peerCallTarget(result);
    if (!peer) {
      const sameOrigin = Boolean(result && result.targetOrigin && result.callerOrigin && result.targetOrigin === result.callerOrigin);
      return {
        refusal: sameOrigin
          ? "This target is on the same origin as AgentLens, so a cross-origin peer call cannot be verified here. Probe Endpoint Primer (https://endpoint-primer.pages.dev/) or SplitTrip · Cloudflare Pages (https://splittrip-open-agentic.pages.dev/) instead."
          : "No cross-origin peer with an action bridge is loaded. Probe https://endpoint-primer.pages.dev/ first.",
      };
    }
    return this.peerCallDetailsFor(peer, this.withPeerCallPreset(result, args));
  }

  /**
   * Working plan for one peer call: enforce the visitor-approved target origin
   * on the bridge URL and fix the action name the approval dialog shows.
   */
  peerCallPlan(peer, args = {}) {
    const bridgeOrigin = urlOrigin(peer.bridgeUrl);
    if (bridgeOrigin !== peer.origin) {
      return { refusal: crossOriginBlockMessage(peer.origin, peer.bridgeUrl) };
    }
    const tools = Array.isArray(peer.agentTools) ? peer.agentTools : [];
    const wanted = typeof args.action === "string" ? args.action.trim() : "";
    if (wanted && tools.length > 0 && !tools.includes(wanted)) {
      return {
        refusal: `"${wanted}" is not in the peer manifest's actions.agentTools (${tools.join(", ")}).`,
      };
    }
    const candidate = wanted
      || tools.find((name) => name === "list_terms")
      || tools.find((name) => name === "quote_plan")
      || tools[0]
      || "";
    if (!candidate) {
      return { refusal: "The peer manifest lists no actions.agentTools to approve for a read-only peer call." };
    }
    const actionArgs = PeerCall.pickArgs(args);
    const argText = Object.keys(actionArgs).length ? JSON.stringify(actionArgs) : "(none)";
    return {
      action: candidate,
      args: actionArgs,
      details: {
        "Target origin": peer.origin,
        "Caller origin": peer.callerOrigin,
        "Bridge URL": peer.bridgeUrl,
        "Action": `${candidate} — read-only; this exact action name is sent after approval`,
        "Action arguments": argText,
        "What is sent": "One read-only action call in a hidden bridge frame on the peer's origin; nothing about you",
        "If you decline": `0 requests to ${peer.origin}; Peer call stays Not tested`,
      },
    };
  }

  /**
   * Readable details for one peer call.
   */
  peerCallDetailsFor(peer, args = {}) {
    const plan = this.peerCallPlan(peer, args);
    return plan.refusal ? { refusal: plan.refusal } : plan.details;
  }

  /**
   * Page button flow: ask the visitor, then call one read-only peer action.
   * Declining returns before any frame, fetch or network request is made.
   */
  async choosePeerCall(args = {}) {
    if (this.state.busy) {
      return { ok: false, reason: "AgentLens is busy with another request." };
    }
    const result = this.state.lastResult;
    const peer = this.peerCallTarget(result);
    if (!peer) {
      const details = this.peerCallDetails(args);
      const reason = details.refusal || "No cross-origin peer with an action bridge is loaded.";
      this.setStatus(reason, "error");
      return { ok: false, reason };
    }
    const effectiveArgs = this.withPeerCallPreset(result, args);
    const plan = this.peerCallPlan(peer, effectiveArgs);
    if (plan.refusal) {
      this.setStatus(plan.refusal, "error");
      return { ok: false, reason: plan.refusal };
    }
    const ok = await this.askConfirm({
      title: "Call one read-only peer action?",
      sentence: `AgentLens will open the action bridge on ${peer.origin} in a hidden frame and call one shared read-only action. Only that call is sent — nothing about you. If you decline, 0 requests are sent to ${peer.origin}.`,
      details: plan.details,
      confirm: "Call read-only action",
      decline: "Don't call it",
    });
    if (!ok) {
      this.setStatus(`Cancelled: 0 requests were sent to ${peer.origin}. Peer call stays Not tested.`, "info");
      return { ok: false, cancelled: true, requestsSent: 0 };
    }
    return this.performPeerCall(peer, { ...effectiveArgs, action: plan.action }, plan.action, plan.args);
  }

  /**
   * Run the approved peer call, attach its record to the audit result and render.
   * Callers must have obtained the visitor's approval first (the page dialog or
   * the runtime's confirmation dialog for the call_peer_action site action).
   *
   * The record keeps two layers apart: the bridge layer (`Bridge call · …`,
   * execution_status) and the business layer (`Plan · Over budget`, …). A
   * verified bridge call never raises the static score.
   */
  async performPeerCall(peer, args = {}, approvedAction = null, approvedArgs = null) {
    let fixedAction = typeof approvedAction === "string" && approvedAction.trim()
      ? approvedAction.trim()
      : typeof args.action === "string" ? args.action.trim() : "";
    if (!fixedAction) {
      const plan = this.peerCallPlan(peer, args);
      if (plan.refusal) {
        this.state.busy = false;
        this.setStatus(plan.refusal, "error");
        return { ok: false, reason: plan.refusal };
      }
      fixedAction = plan.action;
    }
    const actionArgs = PeerCall.pickArgs(approvedArgs || args.actionArgs || args);
    this.state.busy = true;
    this.setStatus(`Calling one read-only action on ${peer.origin} …`, "info");
    const outcome = await testPeerCall({
      bridgeUrl: peer.bridgeUrl,
      action: fixedAction,
      args: actionArgs,
      callerOrigin: peer.callerOrigin,
      targetOrigin: peer.origin,
      doc: this.doc,
      win: this.doc.defaultView,
    });
    const record = AgentLensAudit.peerCallRecord({ ...outcome, path: peer.bridgeUrl }, this.state.lastResult);
    this.state.lastResult = AgentLensAudit.withPeerCall(this.state.lastResult, record);
    this.state.busy = false;
    if (record.status === "verified") {
      const business = record.business_result || {};
      const extra = business.label && business.status !== "received" ? ` · ${business.label}${business.summary ? ` (${business.summary})` : ""}` : "";
      this.setStatus(`Bridge call verified: ${record.observation}${extra}`, business.status === "over_budget" || business.status === "conflicts" ? "info" : "ok");
    } else if (record.status === "refused") {
      this.setStatus(`Bridge call refused on ${peer.origin}: ${record.observation}`, "error");
    } else {
      this.setStatus(`Peer call failed on ${peer.origin}: ${record.observation}`, "error");
    }
    this.render();
    return { ok: record.status === "verified", peerCall: record };
  }

  /**
   * The call_peer_action site action. The runtime already asked the visitor to
   * confirm before execute() runs; nothing is contacted when they decline.
   */
  async callPeerAction(args = {}) {
    if (this.state.busy) {
      return { ok: false, reason: "AgentLens is busy with another request." };
    }
    const result = this.state.lastResult;
    const peer = this.peerCallTarget(result);
    if (!peer) {
      const details = this.peerCallDetails(args);
      return { ok: false, reason: details.refusal || "No cross-origin peer with an action bridge is loaded. Probe https://endpoint-primer.pages.dev/ first." };
    }
    const effectiveArgs = this.withPeerCallPreset(result, args);
    const plan = this.peerCallPlan(peer, effectiveArgs);
    if (plan.refusal) {
      return { ok: false, reason: plan.refusal };
    }
    const out = await this.performPeerCall(peer, { ...effectiveArgs, action: plan.action }, plan.action, plan.args);
    const summary = this.inspectSummary(this.state.lastResult, "all");
    return {
      ...summary,
      tool: "website_call_peer_action",
      peerCall: out.peerCall,
      calledAction: out.peerCall.action,
      executionStatus: out.peerCall.execution_status,
      bridgeCall: out.peerCall.bridge_call,
      businessResult: out.peerCall.business_result,
      requestsSent: 1,
      note: "The browser asked for approval before the peer call. The read-only call ran on the peer's origin; nothing about the visitor was sent. Report the bridge layer (Bridge call · Verified / Refused / Failed) separately from the business result (for example Plan · Over budget vs Plan · Ready to lock). A verified bridge call never changes the static score.",
    };
  }

  /**
   * Readable details for the confirmation dialog of a report export.
   *
   * :param args: The export_audit_report arguments.
   * :return: Details by label, or {refusal}.
   */
  exportDetails(args) {
    const result = this.state.lastResult;
    if (!result) {
      return { refusal: "There is no audit to export yet. Audit a network first." };
    }
    const format = args && args.format === "json" ? "json" : "markdown";
    const counts = result.counts;
    const details = {
      "Format": format === "json" ? "JSON (.json)" : "Markdown (.md)",
      "Target": result.source.label,
      "Score": `${result.score}/100 (grade ${result.grade})`,
      "Findings": `${counts.fail} errors · ${counts.warn} warnings · ${counts.unverified} unverified`,
      "Writes": "A report file in your browser's downloads. Nothing is uploaded.",
    };
    if (typeof args?.target === "string" && args.target.trim()) {
      details["Requested target"] = args.target.trim().slice(0, 80);
    }
    return details;
  }

  /**
   * Export the current audit report: build it, keep it in this tab and start a
   * download.
   *
   * :param args: { format: "markdown" | "json" }.
   * :return: Receipt {ok, filename, format, bytes, score, grade, target}.
   */
  exportReport(args) {
    const result = this.state.lastResult;
    if (!result) {
      return { ok: false, reason: "There is no audit to export yet. Audit a network first." };
    }
    const format = args && args.format === "json" ? "json" : "markdown";
    const text = LensReport.render(result, format);
    const filename = LensReport.filename(result, format);
    const at = new Date().toISOString();
    this.state.exports.unshift({ filename, format, bytes: text.length, at, text });
    if (this.state.exports.length > 5) {
      this.state.exports.length = 5;
    }
    this.download(filename, text, format === "json" ? "application/json" : "text/markdown");
    this.renderExports();
    return {
      ok: true,
      filename,
      format,
      bytes: text.length,
      score: result.score,
      grade: result.grade,
      target: result.source.label,
      note: "The report was generated in the browser and a download was started. Nothing was uploaded.",
    };
  }

  /** Start a browser download for generated text (browser only). */
  download(filename, text, mime) {
    try {
      const view = this.doc.defaultView;
      const blob = new view.Blob([text], { type: `${mime};charset=utf-8` });
      const href = view.URL.createObjectURL(blob);
      const anchor = this.doc.createElement("a");
      anchor.href = href;
      anchor.download = filename;
      anchor.style.display = "none";
      this.doc.body.append(anchor);
      anchor.click();
      anchor.remove();
      view.setTimeout(() => view.URL.revokeObjectURL(href), 4000);
    } catch (error) {
      // The report is still listed under "Exports" with a Download again button.
      console.warn("Download could not start", error);
    }
  }

  /** Download one of the kept exports again. */
  downloadKept(index) {
    const item = this.state.exports[index];
    if (!item) return;
    this.download(item.filename, item.text, item.format === "json" ? "application/json" : "text/markdown");
    this.setStatus(`Downloading ${item.filename} again.`, "ok");
  }

  // ---------------------------------------------------------------- state for agents

  /**
   * The state the page's read action returns: targets, current audit, findings
   * and exports, as plain JSON.
   *
   * :return: State snapshot.
   */
  getState() {
    const result = this.state.lastResult;
    const counts = result ? result.counts : null;
    const peerTarget = result ? this.peerCallTarget(result) : null;
    return {
      site: "AgentLens — Open Agentic Web Inspector & Trust Scorer",
      tagline: AGENTLENS_TAGLINE,
      leadQuestion: AGENT_QUESTION,
      rulesVersion: AgentLensAudit.VERSION,
      targets: DEMO_TARGETS.map((target) => ({
        id: target.id,
        label: target.label,
        kind: target.kind,
        url: target.url || null,
        relationship: target.relationship || null,
        featured: Boolean(target.featured),
        peerCall: target.peerCall ? { action: target.peerCall.action, args: { ...target.peerCall.args } } : null,
      })),
      currentTarget: result
        ? {
            label: result.source.label,
            kind: result.source.kind,
            url: result.source.url,
            callerOrigin: result.callerOrigin,
            targetOrigin: result.targetOrigin,
          }
        : null,
      lastError: this.state.lastError,
      lastProbe: this.state.lastProbe,
      lastAudit: result
        ? {
            score: result.score,
            grade: result.grade,
            verdict: result.verdict,
            auditedAt: result.auditedAt,
            callerOrigin: result.callerOrigin,
            targetOrigin: result.targetOrigin,
            verificationScope: result.verificationScope,
            peerCall: result.verificationScope ? result.verificationScope.peer_call : null,
            executionStatus: result.verificationScope && result.verificationScope.peer_call ? result.verificationScope.peer_call.execution_status || "not_tested" : "not_tested",
            bridgeCall: result.verificationScope && result.verificationScope.peer_call ? result.verificationScope.peer_call.bridge_call || null : null,
            businessResult: result.verificationScope && result.verificationScope.peer_call ? result.verificationScope.peer_call.business_result || null : null,
            peerCallAvailable: Boolean(peerTarget),
            peerCallPreset: this.peerCallPreset(result),
            peerCallBridge: peerTarget ? { origin: peerTarget.origin, bridgeUrl: peerTarget.bridgeUrl, agentTools: peerTarget.agentTools } : null,
            counts,
            transport: result.transport,
            network: {
              name: result.network.name,
              description: result.network.description,
              frontAgent: result.network.frontAgent,
              agentCount: result.network.agentCount,
              llmAgentCount: result.network.llmAgentCount,
              toolCount: result.network.toolCount,
              actions: result.network.actions,
              mcp: result.network.mcp,
              peers: result.network.peers,
              externalOrigins: result.network.externalOrigins,
            },
            issues: result.findings
              .filter((finding) => finding.status !== "pass")
              .slice(0, 12)
              .map((finding) => ({
                id: finding.id,
                status: finding.status,
                severity: finding.severity,
                category: finding.category,
                title: finding.title,
                path: finding.path,
                observation: finding.observation,
                nextAction: finding.nextAction,
              })),
            passed: result.findings.filter((finding) => finding.status === "pass").map((finding) => `${finding.id} ${finding.title}`),
            topologySummary: {
              nodes: result.topology.nodes.length,
              edges: result.topology.edges.length,
              cycles: result.topology.cycles,
              externalOrigins: result.topology.externalOrigins,
            },
          }
        : null,
      exports: this.state.exports.map((item) => ({ filename: item.filename, format: item.format, bytes: item.bytes, at: item.at })),
      limits: [
        "The audit is static: it reads published network data and the manifest, not what a runtime does while it runs.",
        "The score never speaks before the verification scope: say what the browser verified (Manifest, Network, Peer call) before the score, and never call a network 'Conforming and clean' unless there are 0 errors, 0 warnings, 0 unverified checks and the peer call is Verified.",
        "Remote probing contacts another origin only after the visitor approves, and needs that origin to allow cross-origin reads (CORS). If the visitor declines, 0 requests are sent.",
        "A peer call runs one shared read-only action on the peer's own origin after the visitor approves. If they decline, 0 requests are sent.",
        "A verified bridge call (Bridge call · Verified) is kept apart from the business result (for example Plan · Over budget or Plan · Ready to lock) and never raises the static score. Every bridge message is checked against the approved frame, approved origin and in-flight requestId; a mismatch is ignored or rejected and logged.",
        "Audits and exports live in this browser tab only. There is no server, no account and no history stored.",
        "The assistant's actions never run a probe, a peer call or an export without the visitor's confirmation first.",
      ],
      note: "Call website_get_lens_state again in each turn that needs it: the visitor can also change the target on the page. For a live cross-origin peer, call website_probe_remote_target to load it and website_call_peer_action (after approval) to verify one read-only peer action.",
    };
  }

  // ---------------------------------------------------------------- site actions

  /**
   * The inspect_agent_network action: static audit of pasted JSON, a built-in
   * target, or the current audit.
   *
   * :param args: { targetId?, networkJson?, focus? }.
   * :return: { ok, ... } summary. Never throws for bad visitor input.
   */
  async inspectNetwork(args = {}) {
    const focus = typeof args.focus === "string" ? args.focus : "all";
    const text = typeof args.networkJson === "string" ? args.networkJson.trim() : "";
    const targetId = typeof args.targetId === "string" ? args.targetId.trim() : "";
    if (text) {
      const parsed = this.auditPasted(text);
      if (!parsed.ok) {
        return { ok: false, reason: parsed.reason, currentTarget: this.state.lastResult ? this.state.lastResult.source.label : null };
      }
      return this.inspectSummary(this.state.lastResult, focus);
    }
    if (targetId && targetId !== "current") {
      const target = findTarget(targetId);
      if (!target) {
        return { ok: false, reason: `Unknown target "${targetId.slice(0, 40)}". Open targets: ${DEMO_TARGETS.map((item) => item.id).join(", ")}, or "current".` };
      }
      if (target.kind === "url") {
        return { ok: false, reason: `"${target.label}" is a remote site. Contacting another origin needs the visitor's approval: call website_probe_remote_target with its url, or ask the visitor to paste its .network.json on the page.`, needsApproval: target.url };
      }
      if (target.kind === "self") {
        await this.runSelfAudit();
        return this.state.lastResult ? this.inspectSummary(this.state.lastResult, focus) : { ok: false, reason: this.state.lastError || "Could not audit this site's files." };
      }
      this.runBuiltin(target.id);
      return this.inspectSummary(this.state.lastResult, focus);
    }
    if (!this.state.lastResult) {
      await this.runSelfAudit();
    }
    if (!this.state.lastResult) {
      return { ok: false, reason: this.state.lastError || "No network has been audited yet." };
    }
    return this.inspectSummary(this.state.lastResult, focus);
  }

  /**
   * Shape an audit result into the inspect tool's answer.
   *
   * :param result: Audit result.
   * :param focus: "all" or a category id.
   * :return: Summary object.
   */
  inspectSummary(result, focus) {
    const category = ["structure", "grounding", "transport", "safety", "privacy"].includes(focus) ? focus : null;
    const findings = result.findings
      .filter((finding) => (category ? finding.category === category : true))
      .map((finding) => ({
        id: finding.id,
        status: finding.status,
        category: finding.category,
        severity: finding.severity,
        title: finding.title,
        path: finding.path,
        observation: finding.observation,
        nextAction: finding.nextAction,
      }));
    const peerTarget = this.peerCallTarget(result);
    return {
      ok: true,
      tool: "website_inspect_agent_network",
      source: result.source,
      rulesVersion: result.version,
      auditedAt: result.auditedAt,
      checkedAt: result.auditedAt,
      callerOrigin: result.callerOrigin,
      targetOrigin: result.targetOrigin,
      score: result.score,
      grade: result.grade,
      verdict: result.verdict,
      counts: result.counts,
      verificationScope: result.verificationScope,
      peerCall: result.verificationScope ? result.verificationScope.peer_call : null,
      executionStatus: result.verificationScope && result.verificationScope.peer_call ? result.verificationScope.peer_call.execution_status || "not_tested" : "not_tested",
      bridgeCall: result.verificationScope && result.verificationScope.peer_call ? result.verificationScope.peer_call.bridge_call || null : null,
      businessResult: result.verificationScope && result.verificationScope.peer_call ? result.verificationScope.peer_call.business_result || null : null,
      peerCallAvailable: Boolean(peerTarget),
      peerCallPreset: this.peerCallPreset(result),
      focus: category || "all",
      findings,
      network: result.network,
      topology: {
        nodes: result.topology.nodes.length,
        edges: result.topology.edges.length,
        cycles: result.topology.cycles,
        externalOrigins: result.topology.externalOrigins,
      },
      note: "The page's dashboard and topology diagram were updated to show this audit. Report the verification scope (Manifest, Network, Peer call) and the finding ids with their paths and next actions before the score. Checks marked unverified do not change the score. Do not call a network 'Conforming and clean' unless there are 0 errors, 0 warnings, 0 unverified checks and the peer call is Verified.",
    };
  }

  /**
   * The explain_topology action: nodes, edges, cycles and a plain-language
   * reading of the current audit's graph.
   *
   * :param args: { nodeId? } optional node to focus.
   * :return: { ok, ... } topology explanation.
   */
  explainTopology(args = {}) {
    const result = this.state.lastResult;
    if (!result) {
      return { ok: false, reason: "No audit yet. Inspect a network first so there is a topology to explain." };
    }
    const topology = result.topology;
    const lines = [];
    lines.push(`${result.network.name} has ${topology.nodes.length} nodes and ${topology.edges.length} edges.`);
    if (result.network.frontAgent) {
      lines.push(`The front agent is ${result.network.frontAgent}.`);
    }
    const externally = topology.nodes.filter((node) => ["peer", "mcp"].includes(node.kind));
    if (externally.length) {
      lines.push(`External calls go to: ${externally.map((node) => node.description || node.label).join("; ")}.`);
    } else {
      lines.push("The network calls no external peer or MCP servers.");
    }
    if (topology.cycles.length) {
      lines.push(`Cycles: ${topology.cycles.map((cycle) => cycle.join(" → ")).join(" | ")}.`);
    } else {
      lines.push("No call cycles were found.");
    }
    const focusId = typeof args.nodeId === "string" ? args.nodeId.trim() : "";
    const focus = focusId ? topology.nodes.find((node) => node.id === focusId || node.label === focusId) : null;
    if (focus) {
      this.state.selectedNode = focus;
      this.renderNodeDetail();
      lines.push(`Node ${focus.label} (${focus.role}): ${focus.description || "no description"}`);
    }
    return {
      ok: true,
      target: result.source.label,
      frontAgent: result.network.frontAgent,
      nodes: topology.nodes.map((node) => ({ id: node.id, label: node.label, kind: node.kind, role: node.role, description: node.description, instructions: node.instructions, tools: node.tools })),
      edges: topology.edges,
      cycles: topology.cycles,
      externalOrigins: topology.externalOrigins,
      reading: lines.join(" "),
      note: "The diagram on the page highlights this topology. Click any node to see its details.",
    };
  }

  /**
   * The probe_remote_target action: approved remote probe.
   *
   * :param args: { url }.
   * :return: { ok, result summary } or { ok:false, reason }.
   */
  async probeTarget(args = {}) {
    const url = typeof args.url === "string" ? args.url.trim() : "";
    if (!url) {
      return { ok: false, reason: "Give the full URL of the site or network to probe, such as https://example.org/." };
    }
    const probe = await this.probeRemote(url);
    if (!probe.ok) {
      return { ok: false, reason: probe.reason, target: url };
    }
    const summary = this.inspectSummary(probe.result, "all");
    return { ...summary, probedUrl: url };
  }

  // ---------------------------------------------------------------- confirmation dialogs (page UI)

  /**
   * Ask the visitor to confirm an action from the page's own buttons or forms.
   *
   * :param content: { title, sentence, details, confirm, decline }.
   * :return: Promise<boolean>.
   */
  askConfirm(content) {
    return new Promise((resolve) => this.openDialog(content, resolve));
  }

  /** Open a modal confirmation dialog on the page. */
  openDialog(content, resolve) {
    const dialog = h(this.doc, "dialog", { class: "lens-review", "aria-labelledby": "lens-review-title" });
    const heading = h(this.doc, "h2", { id: "lens-review-title", tabindex: "-1" }, content.title);
    const sentence = h(this.doc, "p", { class: "lens-review-sentence" }, content.sentence);
    dialog.append(heading, sentence);
    const entries = Object.entries(content.details || {});
    if (entries.length) {
      const list = h(this.doc, "dl", { class: "lens-review-details" });
      for (const [label, value] of entries) {
        list.append(h(this.doc, "dt", {}, label), h(this.doc, "dd", {}, value));
      }
      dialog.append(list);
    }
    const confirmButton = h(this.doc, "button", { type: "button", class: "lens-review-confirm" }, content.confirm || "Continue");
    confirmButton.addEventListener("click", () => dialog.close("confirm"));
    const declineButton = h(this.doc, "button", { type: "button", class: "lens-review-decline" }, content.decline || "Cancel");
    declineButton.addEventListener("click", () => dialog.close("decline"));
    dialog.append(confirmButton, declineButton);
    dialog.addEventListener("close", () => {
      dialog.remove();
      resolve(dialog.returnValue === "confirm");
    });
    this.doc.body.append(dialog);
    dialog.showModal();
    heading.focus();
  }

  // ---------------------------------------------------------------- rendering

  /** Render everything from the current state. */
  render() {
    const result = this.state.lastResult;
    const needs = this.doc.querySelectorAll("[data-needs-result]");
    for (const element of needs) {
      element.hidden = !result;
    }
    const empty = this.byId("empty-state");
    if (empty) {
      empty.hidden = Boolean(result);
    }
    const line = this.byId("status-line");
    if (line) {
      line.textContent = this.state.status;
      line.dataset.kind = this.state.statusKind;
    }
    this.renderProbeScope();
    if (!result) {
      return;
    }
    this.renderScore(result);
    this.renderFindings(result);
    this.renderNetwork(result);
    this.renderTopology(result);
    this.renderBadge(result);
    this.renderExports();
  }

  /** Score ring, grade, verdict and counts. */
  renderScore(result) {
    const label = this.byId("target-label");
    if (label) label.textContent = result.source.label;
    const meta = this.byId("target-meta");
    if (meta) {
      const when = result.auditedAt ? new Date(result.auditedAt).toISOString().replace("T", " ").slice(0, 19) + " UTC" : "";
      meta.textContent = `Rule set v${result.version} · ${when}${result.source.url ? " · " + result.source.url : ""}`;
    }
    this.renderScopeBadges(result);
    this.renderPeerCall(result);
    const ring = this.byId("score-ring");
    if (ring) {
      // The ring colour comes from theme-aware CSS classes: navy for good grades, muted red for D/F.
      const gradeKey = { "A+": "aplus", A: "a", B: "b", C: "c", D: "d", F: "f" }[result.grade] || "f";
      ring.setAttribute("viewBox", "0 0 120 120");
      ring.setAttribute("aria-label", `Trust and spec score ${result.score} out of 100, grade ${result.grade}`);
      while (ring.firstChild) ring.removeChild(ring.firstChild);
      const radius = 50;
      const circumference = 2 * Math.PI * radius;
      const dash = (Math.max(0, Math.min(100, result.score)) / 100) * circumference;
      const ns = "http://www.w3.org/2000/svg";
      const mk = (name, attrs) => {
        const el = this.doc.createElementNS(ns, name);
        for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
        return el;
      };
      ring.append(mk("circle", { class: "ring-track", cx: 60, cy: 60, r: radius, fill: "none", "stroke-width": 10 }));
      ring.append(mk("circle", { class: `ring-value grade-${gradeKey}`, cx: 60, cy: 60, r: radius, fill: "none", "stroke-width": 10, "stroke-linecap": "round", "stroke-dasharray": `${dash} ${circumference - dash}`, transform: "rotate(-90 60 60)" }));
      const scoreText = mk("text", { class: "ring-score", x: 60, y: 62, "text-anchor": "middle", "font-size": 31, "font-weight": 800 });
      scoreText.textContent = String(result.score);
      const gradeText = mk("text", { class: `ring-grade grade-${gradeKey}`, x: 60, y: 82, "text-anchor": "middle", "font-size": 12.5, "font-weight": 700, "letter-spacing": 1.2 });
      gradeText.textContent = `GRADE ${result.grade}`;
      ring.append(scoreText, gradeText);
    }
    const grade = this.byId("grade-value");
    if (grade) grade.textContent = result.grade;
    const verdict = this.byId("verdict");
    if (verdict) verdict.textContent = result.verdict;
    const counts = this.byId("counts");
    if (counts) {
      while (counts.firstChild) counts.removeChild(counts.firstChild);
      const plural = (count, one, many) => `${count} ${count === 1 ? one : many}`;
      const items = [
        ["error", result.counts.fail, plural(result.counts.fail, "error", "errors")],
        ["warning", result.counts.warn, plural(result.counts.warn, "warning", "warnings")],
        ["unverified", result.counts.unverified, `${result.counts.unverified} unverified`],
        ["passed", result.counts.pass, `${result.counts.pass} passed`],
      ];
      for (const [kind, count, text] of items) {
        const zero = count === 0 && kind !== "unverified" && kind !== "passed" ? " count-zero" : "";
        counts.append(h(this.doc, "span", { class: `count-chip count-${kind}${zero}` }, text));
      }
    }
    const chips = this.byId("transport-chips");
    if (chips) {
      while (chips.firstChild) chips.removeChild(chips.firstChild);
      const state = (value) => (value === true ? "yes" : value === false ? "no" : "not verified");
      chips.append(
        h(this.doc, "span", { class: "transport-chip", title: result.transport.note || "" }, `HTTPS: ${state(result.transport.https)}`),
        h(this.doc, "span", { class: "transport-chip", title: result.transport.note || "" }, `CORS: ${state(result.transport.cors)}`),
      );
    }
  }

  /**
   * The three verification scope badges above the score ring. They always name
   * what the browser actually verified before the score is read.
   */
  renderScopeBadges(result) {
    const holder = this.byId("scope-badges");
    if (!holder) return;
    while (holder.firstChild) holder.removeChild(holder.firstChild);
    const scope = result.verificationScope || {};
    for (const [kind, item] of [["manifest", scope.manifest], ["network", scope.network], ["peer_call", scope.peer_call]]) {
      if (!item) continue;
      const status = item.status || (kind === "peer_call" ? "not_tested" : "unverified");
      const title = [item.path, item.note].filter(Boolean).join(" — ");
      holder.append(h(this.doc, "span", {
        class: `scope-badge scope-${kind} scope-status-${status}`,
        title,
        dataset: { scope: kind, status },
      }, item.label || AgentLensAudit.scopeLabel(kind, status)));
    }
  }

  /** Peer-call row under the scope badges: button, plain-language note and the separate bridge / business result lines. */
  renderPeerCall(result) {
    const wrap = this.byId("peer-call");
    const button = this.byId("peer-call-button");
    const note = this.byId("peer-call-note");
    if (!wrap) return;
    wrap.hidden = false;
    const peer = this.peerCallTarget(result);
    const scope = result.verificationScope && result.verificationScope.peer_call ? result.verificationScope.peer_call : null;
    const preset = peer ? this.peerCallPreset(result) : null;
    const plan = peer ? this.peerCallPlan(peer, this.withPeerCallPreset(result, {})) : null;
    const refusedPlan = Boolean(plan && plan.refusal);
    if (button) {
      button.hidden = !peer || refusedPlan;
      button.textContent = scope && scope.status === "verified"
        ? "Call a read-only peer action again"
        : preset ? `Call ${preset.action} · one click (read-only)` : "Call one read-only peer action";
    }
    let text = "";
    if (peer) {
      if (refusedPlan) {
        text = `Peer call refused before contact: ${plan.refusal}`;
      } else if (scope && scope.status === "verified") {
        text = `Verified on ${scope.target_origin || peer.origin}: ${scope.observation || ""} (${scope.action || "read-only action"})`;
      } else if (scope && scope.status === "refused") {
        text = `Refused on ${peer.origin}: ${scope.observation || "the peer refused the action"}. Next action: ${scope.next_action || "check the shared actions and callerOrigins"}`;
      } else if (scope && scope.status === "failed") {
        text = `Failed on ${peer.origin}: ${scope.observation || "no answer"}. Next action: ${scope.next_action || "retry or check the peer bridge"}`;
      } else {
        const presetText = preset ? ` One-click preset: read-only ${preset.action} with ${JSON.stringify(preset.args)}.` : "";
        text = `Cross-origin peer loaded (target ${peer.origin} vs caller ${peer.callerOrigin}). Peer call is not tested yet.${presetText} The browser asks before the call; declining sends 0 requests.`;
      }
    } else if (result.source.kind === "probe" && result.targetOrigin && result.callerOrigin && result.targetOrigin === result.callerOrigin) {
      text = "Same-origin target: CORS and a cross-origin peer call are not exercised here. Probe Endpoint Primer (https://endpoint-primer.pages.dev/) or SplitTrip · Cloudflare Pages (https://splittrip-open-agentic.pages.dev/) to test them.";
    } else if (result.source.kind === "probe") {
      text = "This peer publishes no action bridge, so no read-only peer call can be tested.";
    } else if (result.source.kind === "paste") {
      text = "Pasted JSON: a peer call cannot be tested without a live origin.";
    } else if (result.source.kind === "builtin") {
      text = "Bundled sample: no published URL was fetched, so Manifest and Network stay Unverified and the peer call is not tested.";
    } else {
      text = "Same-origin read: CORS and a cross-origin peer call stay Unverified here. Probe Endpoint Primer (https://endpoint-primer.pages.dev/) to test them.";
    }
    if (note) note.textContent = text;
    this.renderPeerLayers(scope);
  }

  /**
   * The two result layers shown after a peer call: the bridge response
   * (`Bridge call · Verified (quote_plan)`) and the business result
   * (`Plan · Over budget` / `Plan · Ready to lock`). They are displayed at the
   * same time and never merged into the static score.
   */
  renderPeerLayers(scope) {
    const holder = this.byId("peer-result");
    const bridgeBadge = this.byId("bridge-call-badge");
    const bridgeDetail = this.byId("bridge-call-detail");
    const businessBadge = this.byId("business-badge");
    const businessDetail = this.byId("business-detail");
    const alternatives = this.byId("peer-alternatives");
    const security = this.byId("peer-security-note");
    const active = Boolean(scope && scope.status && scope.status !== "not_tested" && (scope.bridge_call || scope.business_result));
    if (holder) holder.hidden = !active;
    if (!active) return;
    const execution = scope.execution_status || (scope.status === "verified" ? "succeeded" : scope.status === "refused" ? "refused" : "failed");
    const bridge = scope.bridge_call || { label: `Bridge call · ${scope.status}`, execution_status: execution };
    if (bridgeBadge) {
      bridgeBadge.textContent = bridge.label;
      bridgeBadge.dataset.status = execution;
      bridgeBadge.className = `scope-badge bridge-badge bridge-status-${execution}`;
    }
    if (bridgeDetail) {
      const argKeys = scope.action_args ? Object.keys(scope.action_args) : [];
      const parts = [`execution_status: ${execution}`];
      if (argKeys.length) parts.push(`args: ${JSON.stringify(scope.action_args)}`);
      bridgeDetail.textContent = parts.join(" · ");
    }
    const business = scope.business_result;
    if (businessBadge && business) {
      businessBadge.textContent = business.label || "Result · Not recorded";
      businessBadge.dataset.status = business.status || "received";
      const tone = business.status === "ready_to_lock" ? "ok"
        : business.status === "over_budget" || business.status === "conflicts" ? "warn"
          : business.status === "refused" ? "error" : "info";
      businessBadge.className = `scope-badge business-badge business-tone-${tone}`;
    }
    if (businessDetail) {
      businessDetail.textContent = business ? (business.summary || "") : "No business result was recorded.";
    }
    if (alternatives) {
      const list = business && Array.isArray(business.alternatives) ? business.alternatives : [];
      alternatives.hidden = list.length === 0;
      alternatives.textContent = list.length ? `Alternatives: ${list.map((item) => item.label).join(" · ")}` : "";
    }
    if (security) {
      const log = Array.isArray(scope.security_log) ? scope.security_log : [];
      security.hidden = log.length === 0;
      if (log.length) {
        const codes = [...new Set(log.map((entry) => entry.code))].join(", ");
        security.textContent = `Security log: ${log.length} bridge message${log.length === 1 ? "" : "s"} ignored or rejected (${codes}).`;
      }
    }
  }

  /** Verification scope strip shown when a live probe is Blocked. */
  renderProbeScope() {
    const holder = this.byId("probe-scope");
    if (!holder) return;
    while (holder.firstChild) holder.removeChild(holder.firstChild);
    const probe = this.state.lastProbe;
    if (!probe) {
      holder.hidden = true;
      return;
    }
    holder.hidden = false;
    holder.append(h(this.doc, "h3", {}, `Probe blocked: ${probe.origin}`));
    const badges = h(this.doc, "div", { class: "scope-badges" });
    for (const [kind, item] of [["manifest", probe.manifest], ["network", probe.network], ["peer_call", probe.peerCall]]) {
      if (!item) continue;
      badges.append(h(this.doc, "span", {
        class: `scope-badge scope-${kind} scope-status-${item.status}`,
        title: [item.path, item.note].filter(Boolean).join(" — "),
        dataset: { scope: kind, status: item.status },
      }, item.label));
    }
    holder.append(
      badges,
      h(this.doc, "p", { class: "probe-scope-reason" }, probe.reason || ""),
      h(this.doc, "p", { class: "muted small" }, `Next action: ${probe.nextAction}`),
    );
  }

  /** Findings list with path, observation and one-line next action on every card. */
  renderFindings(result) {
    const list = this.byId("findings-list");
    if (!list) return;
    while (list.firstChild) list.removeChild(list.firstChild);
    for (const finding of result.findings) {
      const item = h(this.doc, "li", { class: `finding finding-${finding.status}` });
      const head = h(this.doc, "div", { class: "finding-head" });
      const mark = { fail: "ERROR", warn: "WARNING", unverified: "UNVERIFIED", pass: "PASS" }[finding.status] || finding.status.toUpperCase();
      head.append(
        h(this.doc, "span", { class: `sev sev-${finding.status}` }, mark),
        h(this.doc, "span", { class: "finding-id" }, finding.id),
        h(this.doc, "span", { class: "finding-title" }, finding.title),
      );
      const evidence = h(this.doc, "dl", { class: "finding-evidence" });
      if (finding.path) {
        const pathValue = h(this.doc, "dd", { class: "finding-path" });
        pathValue.append(h(this.doc, "code", {}, finding.path));
        evidence.append(h(this.doc, "dt", {}, "Path"), pathValue);
      }
      evidence.append(
        h(this.doc, "dt", {}, "Observation"),
        h(this.doc, "dd", { class: "finding-detail" }, finding.observation || finding.detail || ""),
      );
      if (finding.nextAction) {
        evidence.append(h(this.doc, "dt", {}, "Next action"), h(this.doc, "dd", { class: "finding-next" }, finding.nextAction));
      }
      const category = h(this.doc, "span", { class: "finding-cat" }, finding.categoryLabel);
      item.append(head, evidence, category);
      list.append(item);
    }
  }

  /** Network fact grid. */
  renderNetwork(result) {
    const grid = this.byId("network-facts");
    if (!grid) return;
    while (grid.firstChild) grid.removeChild(grid.firstChild);
    const network = result.network;
    const facts = [
      ["Network", network.name],
      ["Description", network.description || "(none)"],
      ["Front agent", network.frontAgent || "(not determined)"],
      ["Agents", `${network.agentCount} model ${network.agentCount === 1 ? "agent" : "agents"}`],
      ["Tools", String(network.toolCount || 0) + " coded or toolbox"],
      ["Site actions", String((network.actions || []).length)],
      ["MCP servers", String((network.mcp || []).length)],
      ["Peer networks", String((network.peers || []).length)],
      ["External origins", (network.externalOrigins || []).join(", ") || "none"],
    ];
    for (const [term, value] of facts) {
      grid.append(h(this.doc, "dt", {}, term), h(this.doc, "dd", {}, value));
    }
  }

  /** Topology diagram and node detail. */
  renderTopology(result) {
    const svg = this.byId("topology-svg");
    if (svg) {
      LensGraph.render(svg, result.topology, {
        onSelect: (node) => {
          this.state.selectedNode = node;
          this.renderNodeDetail();
        },
      });
    }
    const summary = this.byId("topology-summary");
    if (summary) {
      const topology = result.topology;
      const parts = [`${topology.nodes.length} nodes`, `${topology.edges.length} connections`];
      if (topology.externalOrigins.length) parts.push(`external: ${topology.externalOrigins.join(", ")}`);
      parts.push(topology.cycles.length ? `${topology.cycles.length} call cycle${topology.cycles.length === 1 ? "" : "s"} detected` : "no call cycles");
      summary.textContent = parts.join(" · ");
    }
    this.renderNodeDetail();
  }

  /** The selected node's details panel. */
  renderNodeDetail() {
    const panel = this.byId("node-detail");
    if (!panel) return;
    while (panel.firstChild) panel.removeChild(panel.firstChild);
    const node = this.state.selectedNode;
    if (!node) {
      panel.append(h(this.doc, "p", { class: "muted" }, "Select a node in the diagram to see its role, description and instructions."));
      return;
    }
    panel.append(
      h(this.doc, "p", { class: "node-role" }, node.role),
      h(this.doc, "h3", {}, node.label),
      h(this.doc, "p", {}, node.description || "No description."),
    );
    if (node.instructions) {
      panel.append(h(this.doc, "p", { class: "node-instructions" }, `“${node.instructions}”`));
    }
  }

  /** Trust badge preview and SVG source. */
  renderBadge(result) {
    const preview = this.byId("badge-preview");
    if (preview) {
      while (preview.firstChild) preview.removeChild(preview.firstChild);
      const gradeColour = BADGE_GRADE_COLOURS[result.grade] || "#dce7f3";
      const badgeText = h(this.doc, "span", { class: "badge-text" });
      badgeText.append(
        h(this.doc, "span", { class: "badge-score" }, `AgentLens Trust ${result.score}/100`),
        h(this.doc, "span", { class: "badge-meta" }, `checked ${LensGraph.checkDate(result)} · warnings: ${result.counts.warn} · unverified: ${result.counts.unverified} · ${LensGraph.peerCallPhrase(result)}`),
      );
      preview.append(
        h(this.doc, "span", { class: "badge-grade", style: `border-color:${gradeColour};color:${gradeColour}` }, result.grade),
        badgeText,
      );
    }
    const code = this.byId("badge-code");
    if (code) {
      code.value = LensGraph.badgeSvg(result);
    }
  }

  /** Exports kept in this tab. */
  renderExports() {
    const list = this.byId("exports-list");
    if (!list) return;
    while (list.firstChild) list.removeChild(list.firstChild);
    if (this.state.exports.length === 0) {
      list.append(h(this.doc, "li", { class: "muted" }, "No reports exported yet in this tab."));
      return;
    }
    this.state.exports.forEach((item, index) => {
      const li = h(this.doc, "li", { class: "export-item" });
      const button = h(this.doc, "button", { type: "button", class: "link-button" }, `Download again: ${item.filename}`);
      button.addEventListener("click", () => this.downloadKept(index));
      li.append(button, h(this.doc, "span", { class: "muted" }, ` · ${item.bytes.toLocaleString()} bytes · ${item.format}`));
      list.append(li);
    });
  }
}

/** Entry point: starts the page in a browser. */
export class App {
  static page = null;

  static start(doc) {
    const page = new LensPage(doc);
    page.applySavedTheme();
    return page;
  }
}

if (typeof document !== "undefined") {
  App.page = App.start(document);
  if (typeof window !== "undefined") {
    // Exposed for the page's own console checks and tests, like the runtime's window.__nsweb.
    window.__agentlens = App.page;
  }
  App.page.start().catch((error) => {
    console.error("AgentLens start failed", error);
    App.page.setStatus("AgentLens could not finish loading. Reload the page to try again.", "error");
  });
}
