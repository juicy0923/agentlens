/**
 * Read-only peer call verification and bridge-result separation.
 *
 * After the visitor approves, AgentLens opens the audited peer's own action
 * bridge in a hidden frame on the peer's origin and calls one shared read-only
 * action through the runtime's nsdeploy-actions-v1 MessageChannel protocol
 * (the same protocol runtime/action-transport.js serves). The call runs on the
 * peer's origin, returns only public data, and sends nothing about the visitor.
 *
 * Two layers are kept apart on purpose (v3):
 *   1. Bridge response verification (security). Every bridge message is
 *      checked against the approved frame (`event.source`), the approved
 *      origin (`event.origin`) and the in-flight request (`requestId = `).
 *      A mismatch is ignored or rejected at once and written to the security
 *      log — it is never shown as Verified.
 *   2. Business result. A valid bridge response is `Bridge call · Verified`.
 *      What the returned data means (for example SplitTrip `quote_plan`:
 *      `Plan · Over budget` -> `Plan · Ready to lock`) is a separate business
 *      result and never changes the 0–100 static score.
 *
 * The static score and its checks do not change: this only fills the
 * `Peer call` verification badge, the bridge/business result lines and the
 * JSON report's peer-call evidence.
 */

export const PEER_BRIDGE_PROTOCOL = "nsdeploy-actions-v1";

/** The only action arguments AgentLens forwards to a shared read-only action. */
export const PEER_ACTION_ARG_KEYS = ["scenarioId", "transitId", "stayId", "splitMode"];

/** Origin of a URL, or its raw text when it cannot be parsed. */
export function urlOrigin(url) {
  try {
    return new URL(url).origin;
  } catch {
    return String(url);
  }
}

/** Error text when a manifest reference leaves the visitor-approved origin. */
export function crossOriginBlockMessage(approvedOrigin, url) {
  return `Cross-origin redirect/reference blocked: expected ${approvedOrigin}, got ${urlOrigin(url)}`;
}

/** Small text helpers; values come from the peer and are treated as data. */
class PeerText {
  static clip(value, limit = 240) {
    const text = typeof value === "string" ? value : String(value === null || value === undefined ? "" : value);
    const flat = text.replace(/\s+/g, " ").trim();
    return flat.length <= limit ? flat : `${flat.slice(0, Math.max(0, limit - 1))}…`;
  }

  static isPlain(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
  }

  static str(value) {
    return typeof value === "string" ? value.trim() : "";
  }
}

/** An error that remembers whether the peer refused the action or the call failed. */
export class PeerBridgeError extends Error {
  constructor(message, kind = "failed") {
    super(PeerText.clip(message, 240));
    this.name = "PeerBridgeError";
    this.kind = kind === "refused" || kind === "rejected" ? kind : "failed";
  }
}

/**
 * A minimal client for the runtime's action bridge page.
 * It uses an injected document/window so the page can pass the real ones.
 */
export class PeerBridgeClient {
  constructor(url, {
    doc,
    win,
    approvedOrigin = null,
    connectTimeoutMs = 10000,
    requestTimeoutMs = 15000,
    onSecurityEvent = null,
  } = {}) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      throw new Error("The peer bridge URL cannot be parsed.");
    }
    if (approvedOrigin && parsed.origin !== approvedOrigin) {
      throw new Error(crossOriginBlockMessage(approvedOrigin, url));
    }
    this.url = url;
    this.doc = doc;
    this.win = win;
    this.connectTimeoutMs = connectTimeoutMs;
    this.requestTimeoutMs = requestTimeoutMs;
    this.origin = parsed.origin;
    this.approvedOrigin = approvedOrigin || parsed.origin;
    this.port = null;
    this.frame = null;
    this.pending = new Map();
    this.seq = 0;
    this.currentRequestId = null;
    this.securityLog = [];
    this.onSecurityEvent = typeof onSecurityEvent === "function" ? onSecurityEvent : null;
    this.readyReceive = null;
    this.guardReceive = null;
  }

  /**
   * Strict bridge-message verification: source, origin and requestId.
   *
   * The three checks are applied to every window `message` event the client
   * accepts as a bridge message:
   *   - `event.source === frameWindow` (the hidden bridge frame we opened)
   *   - `event.origin === approvedOrigin` (the origin the visitor approved)
   *   - `data.requestId === expectedRequestId` (a response to our in-flight call)
   *
   * :param event: The MessageEvent to check.
   * :param options: { frameWindow, approvedOrigin, expectedRequestId, requireRequestId }.
   * :return: { ok: true } or { ok: false, code, reason }.
   */
  static verifyBridgeMessage(event, {
    frameWindow = null,
    approvedOrigin = null,
    expectedRequestId = null,
    requireRequestId = false,
  } = {}) {
    if (!event || !frameWindow || event.source !== frameWindow) {
      return { ok: false, code: "source_mismatch", reason: "Bridge message source is not the approved bridge frame." };
    }
    if (!approvedOrigin || event.origin !== approvedOrigin) {
      return {
        ok: false,
        code: "origin_mismatch",
        reason: `Bridge message origin ${PeerText.clip(event.origin || "(null)", 80)} is not the approved origin ${PeerText.clip(approvedOrigin || "(none)", 80)}.`,
      };
    }
    const data = event.data;
    const carriesRequestId = data && typeof data === "object" && typeof data.requestId === "string";
    if (requireRequestId || carriesRequestId) {
      const got = carriesRequestId ? data.requestId : null;
      if (!expectedRequestId || !got || got !== expectedRequestId) {
        return {
          ok: false,
          code: "requestId_mismatch",
          reason: `Bridge message requestId ${PeerText.clip(got || "(missing)", 60)} does not match the current requestId ${PeerText.clip(expectedRequestId || "(none)", 60)}.`,
        };
      }
    }
    return { ok: true };
  }

  /** Instance form of verifyBridgeMessage bound to this frame, origin and in-flight request. */
  verifyMessage(event, options = {}) {
    return PeerBridgeClient.verifyBridgeMessage(event, {
      frameWindow: this.frame ? this.frame.contentWindow : null,
      approvedOrigin: this.approvedOrigin,
      expectedRequestId: options.expectedRequestId !== undefined ? options.expectedRequestId : this.currentRequestId,
      requireRequestId: options.requireRequestId === true,
    });
  }

  /**
   * Write one rejected or ignored bridge message to the security log.
   * Only safe fields are kept (code, origin, requestId, reason) — never payload data.
   */
  logSecurity(code, detail, action = "ignored") {
    const entry = {
      at: new Date().toISOString(),
      code: PeerText.clip(code || "unknown", 40),
      detail: PeerText.clip(detail || "", 200),
      action: action === "rejected" ? "rejected" : "ignored",
    };
    this.securityLog.push(entry);
    if (this.securityLog.length > 50) {
      this.securityLog.splice(0, this.securityLog.length - 50);
    }
    if (this.onSecurityEvent) {
      try {
        this.onSecurityEvent(entry);
      } catch {
        // A logging hook must never break the bridge check.
      }
    }
    return entry;
  }

  /**
   * Handle a window `message` event after the handshake: a bridge response
   * posted with window.postMessage (instead of the MessagePort) is accepted
   * only when all three checks pass. A spoof naming our in-flight request is
   * rejected at once (fail closed); anything else is ignored and logged.
   */
  receiveGuardMessage(event) {
    const data = event && event.data;
    if (!data || typeof data !== "object") return;
    const isResponse = data.type === "response" || data.type === "result";
    const claimsBridge = data.protocol === PEER_BRIDGE_PROTOCOL || isResponse || typeof data.requestId === "string";
    if (!claimsBridge) return;
    const verdict = this.verifyMessage(event, { requireRequestId: isResponse || typeof data.requestId === "string" });
    if (!verdict.ok) {
      const namesOurs = Boolean(this.currentRequestId) && typeof data.requestId === "string" && data.requestId === this.currentRequestId;
      this.logSecurity(verdict.code, verdict.reason, namesOurs ? "rejected" : "ignored");
      if (namesOurs) {
        this.rejectCurrent(`Bridge response rejected: ${verdict.reason}`);
      }
      return;
    }
    if (isResponse) {
      const pending = this.pendingByRequestId(data.requestId);
      if (!pending) {
        this.logSecurity("unknown_response", "Bridge response for a request that is no longer pending was ignored.", "ignored");
        return;
      }
      if (data.ok === false) {
        this.settle(pending, false, new PeerBridgeError(PeerText.clip(data.error || "The peer action failed.", 200), "refused"));
      } else {
        this.settle(pending, true, data.value);
      }
    }
  }

  /**
   * Handle one response from the MessagePort the bridge received in connect.
   * The port is bound to the verified frame; when the bridge echoes requestId
   * it must match this request, and an unknown or mismatched response is logged.
   */
  handlePortMessage(data) {
    if (!data || typeof data !== "object") {
      this.logSecurity("malformed_response", "The bridge port sent a non-object response.", "ignored");
      return;
    }
    const pending = this.pending.get(data.id);
    if (!pending) {
      this.logSecurity("unknown_response", "A bridge response with no pending request was ignored.", "ignored");
      return;
    }
    if (data.requestId !== undefined && data.requestId !== pending.requestId) {
      this.logSecurity(
        "requestId_mismatch",
        `Bridge port response requestId ${PeerText.clip(String(data.requestId), 60)} does not match ${PeerText.clip(pending.requestId || "(none)", 60)}.`,
        "rejected",
      );
      this.settle(pending, false, new PeerBridgeError("Bridge response rejected: requestId mismatch.", "rejected"));
      return;
    }
    if (data.ok) {
      this.settle(pending, true, data.value);
    } else {
      this.settle(pending, false, new PeerBridgeError(PeerText.clip(data.error || "The peer action failed.", 200), "refused"));
    }
  }

  /** Pending request waiting for this requestId, or null. */
  pendingByRequestId(requestId) {
    if (!requestId) return null;
    for (const pending of this.pending.values()) {
      if (pending.requestId === requestId) return pending;
    }
    return null;
  }

  /** Reject the in-flight execute request (a spoofed response named it). */
  rejectCurrent(reason) {
    const pending = this.pendingByRequestId(this.currentRequestId);
    if (pending) {
      this.settle(pending, false, new PeerBridgeError(reason, "rejected"));
    }
  }

  /** Finish one pending request and clear the in-flight requestId when it was this one. */
  settle(pending, ok, value) {
    if (!this.pending.has(pending.id)) return;
    this.pending.delete(pending.id);
    this.win.clearTimeout(pending.timer);
    if (this.currentRequestId === pending.requestId) {
      this.currentRequestId = null;
    }
    if (ok) pending.resolve(value);
    else pending.reject(value);
  }

  /**
   * True only for the bridge's readiness message from the exact frame and origin.
   */
  static isReadyMessage(event, source, origin) {
    const data = event && event.data;
    return Boolean(
      event
      && source
      && event.source === source
      && event.origin === origin
      && data
      && data.protocol === PEER_BRIDGE_PROTOCOL
      && data.type === "ready",
    );
  }

  /**
   * Load the bridge page in a hidden frame and wait for its ready message.
   */
  async connect() {
    if (this.port) {
      return;
    }
    const { doc, win } = this;
    const frame = doc.createElement("iframe");
    frame.setAttribute("hidden", "");
    frame.setAttribute("title", "Peer action bridge");
    frame.setAttribute("sandbox", "allow-scripts allow-same-origin");
    frame.src = this.url;
    this.frame = frame;

    const ready = new Promise((resolve, reject) => {
      let settled = false;
      const finish = (error) => {
        if (settled) return;
        settled = true;
        win.clearTimeout(timer);
        win.removeEventListener("message", receive);
        if (this.readyReceive === receive) this.readyReceive = null;
        if (error) reject(error);
        else resolve();
      };
      const receive = (event) => {
        const data = event && event.data;
        if (!data || typeof data !== "object" || data.protocol !== PEER_BRIDGE_PROTOCOL) {
          return;
        }
        const verdict = this.verifyMessage(event);
        if (!verdict.ok) {
          this.logSecurity(verdict.code, verdict.reason, "ignored");
          return;
        }
        if (data.type !== "ready") {
          return;
        }
        const channel = new win.MessageChannel();
        this.port = channel.port1;
        this.port.onmessage = (message) => this.handlePortMessage(message && message.data);
        if (typeof this.port.start === "function") this.port.start();
        frame.contentWindow.postMessage({ protocol: PEER_BRIDGE_PROTOCOL, type: "connect" }, this.origin, [channel.port2]);
        finish(null);
      };
      this.readyReceive = receive;
      const timer = win.setTimeout(() => {
        finish(new Error("The peer's action bridge did not answer (framing blocked, CORS or offline)."));
      }, this.connectTimeoutMs);
      win.addEventListener("message", receive);
    });

    // Keep watching window messages after the handshake: a bridge response sent
    // by window.postMessage must pass all three checks, and a spoofed one is logged.
    this.guardReceive = (event) => this.receiveGuardMessage(event);
    win.addEventListener("message", this.guardReceive);

    doc.body.append(frame);
    try {
      await ready;
    } catch (error) {
      this.dispose();
      throw error;
    }
  }

  /**
   * Ask the bridge for its catalog or execute one action.
   */
  request(type, payload = {}) {
    return new Promise((resolve, reject) => {
      if (!this.port) {
        reject(new Error("The peer action bridge is not connected."));
        return;
      }
      const id = ++this.seq;
      const requestId = typeof payload.requestId === "string" && payload.requestId ? payload.requestId : null;
      const timer = this.win.setTimeout(() => {
        this.pending.delete(id);
        if (this.currentRequestId === requestId) this.currentRequestId = null;
        reject(new Error(`The peer's ${type} request timed out.`));
      }, this.requestTimeoutMs);
      this.pending.set(id, { id, requestId, resolve, reject, timer });
      if (type === "execute" && requestId) {
        this.currentRequestId = requestId;
      }
      this.port.postMessage({ ...payload, id, type });
    });
  }

  /**
   * Remove the hidden frame, close the port, remove listeners and reject
   * anything still waiting.
   */
  dispose() {
    for (const pending of this.pending.values()) {
      this.win.clearTimeout(pending.timer);
      pending.reject(new Error("Peer action bridge closed."));
    }
    this.pending.clear();
    this.currentRequestId = null;
    if (this.readyReceive) {
      this.win.removeEventListener("message", this.readyReceive);
      this.readyReceive = null;
    }
    if (this.guardReceive) {
      this.win.removeEventListener("message", this.guardReceive);
      this.guardReceive = null;
    }
    if (this.port && typeof this.port.close === "function") {
      this.port.close();
    }
    this.port = null;
    if (this.frame) {
      this.frame.remove();
      this.frame = null;
    }
  }
}

/**
 * Summarizes a peer action's public result and separates the bridge response
 * from the business meaning of the returned data.
 */
export class PeerCall {
  static clip(value, limit = 240) {
    return PeerText.clip(value, limit);
  }

  /**
   * Only these four public fields are forwarded as action arguments.
   *
   * :param args: Raw arguments from the site action or the page.
   * :return: Plain object with only allowed, clipped argument values.
   */
  static pickArgs(args) {
    const source = PeerText.isPlain(args)
      ? (PeerText.isPlain(args.args) ? args.args : args)
      : {};
    const out = {};
    for (const key of PEER_ACTION_ARG_KEYS) {
      const value = source[key];
      if (typeof value === "string" && value.trim()) {
        out[key] = PeerText.clip(value.trim(), 120);
      } else if (typeof value === "number" && Number.isFinite(value)) {
        out[key] = value;
      }
    }
    return out;
  }

  /**
   * Describe a returned value without repeating long untrusted text.
   */
  static describeValue(value) {
    if (value === null || value === undefined) return "returned no data";
    if (Array.isArray(value)) {
      return `returned ${value.length} item${value.length === 1 ? "" : "s"}`;
    }
    if (typeof value === "object") {
      if (Array.isArray(value.terms)) {
        const count = value.terms.length;
        const site = typeof value.site === "string" && value.site.trim() ? ` from ${PeerText.clip(value.site, 40)}` : "";
        return `returned ${count} term${count === 1 ? "" : "s"}${site}`;
      }
      if (typeof value.canLock === "boolean") {
        const over = value.overBudget === true ? ", overBudget: true" : "";
        return `returned a plan quote (canLock: ${value.canLock}${over})`;
      }
      if (typeof value.count === "number") {
        return `reported count ${value.count}`;
      }
      if (typeof value.ok === "boolean") {
        return value.ok ? "returned ok: true" : `returned ok: false${typeof value.reason === "string" ? ` (${PeerText.clip(value.reason, 80)})` : ""}`;
      }
      const keys = Object.keys(value).slice(0, 5);
      return keys.length ? `returned ${keys.length} field${keys.length === 1 ? "" : "s"} (${keys.join(", ")})` : "returned an empty object";
    }
    return `returned ${PeerText.clip(String(value), 80)}`;
  }

  /**
   * One line: "<action> returned 12 terms from Endpoint Primer in 180 ms."
   */
  static summarize(action, value, ms) {
    const took = Number.isFinite(ms) ? ` in ${Math.max(0, Math.round(ms))} ms` : "";
    return `${PeerText.clip(action, 60)} ${PeerCall.describeValue(value)}${took}.`;
  }

  /** Label for the bridge layer only (the response itself, not what it means). */
  static bridgeCallLabel(action, executionStatus) {
    const name = action ? ` (${PeerText.clip(action, 60)})` : "";
    if (executionStatus === "succeeded") return `Bridge call · Verified${name}`;
    if (executionStatus === "refused") return `Bridge call · Refused${name}`;
    if (executionStatus === "failed") return `Bridge call · Failed${name}`;
    return "Bridge call · Not tested";
  }

  /** A traveler's over-budget line as safe text, from SplitTrip-style quote shapes. */
  static travelerText(traveler) {
    if (typeof traveler === "string") return PeerText.clip(traveler, 80);
    if (!PeerText.isPlain(traveler)) return "";
    const text = PeerText.str(traveler.text);
    if (text) return PeerText.clip(text, 80);
    const name = PeerText.str(traveler.name) || PeerText.str(traveler.label);
    const over = PeerText.str(traveler.overByLabel);
    if (name && over) return `${PeerText.clip(name, 30)} is ${PeerText.clip(over, 30)} over budget`;
    return "";
  }

  /** Normalize business alternatives to {kind, label, stay_id, split_mode}. */
  static alternativesOf(value) {
    const list = Array.isArray(value && value.alternatives) ? value.alternatives : [];
    const out = [];
    for (const item of list.slice(0, 4)) {
      if (typeof item === "string") {
        out.push({ kind: "alternative", label: PeerText.clip(item, 90), stay_id: null, split_mode: null });
        continue;
      }
      if (!PeerText.isPlain(item)) continue;
      const kind = PeerText.str(item.kind) || PeerText.str(item.id) || "alternative";
      const label = PeerText.str(item.label) || PeerText.clip(`${kind}${PeerText.str(item.saveLabel) ? ` · Save ${item.saveLabel}` : ""}`, 90);
      const nested = PeerText.isPlain(item.args) ? item.args : {};
      const stayId = PeerText.str(item.stayId) || PeerText.str(nested.stayId);
      const splitMode = PeerText.str(item.splitMode) || PeerText.str(nested.splitStrategy);
      out.push({
        kind: PeerText.clip(kind, 30),
        label: PeerText.clip(label, 90),
        stay_id: stayId ? PeerText.clip(stayId, 60) : null,
        split_mode: splitMode ? PeerText.clip(splitMode, 60) : null,
      });
    }
    return out;
  }

  /**
   * Turn a valid bridge result into a business result, kept apart from the
   * bridge verification. SplitTrip-style plan quotes get `Plan · …` labels;
   * other values get `Result · …`.
   *
   * :param action: The read-only action name.
   * :param value: The value the bridge returned (untrusted).
   * :param executionStatus: succeeded | refused | failed | not_tested.
   * :return: { status, label, summary, ... }.
   */
  static businessResult(action, value, executionStatus = "succeeded") {
    if (executionStatus !== "succeeded") {
      return {
        status: "not_evaluated",
        label: `Result · Not evaluated`,
        summary: executionStatus === "refused"
          ? "The peer refused the action, so there is no business result."
          : executionStatus === "failed"
            ? "No valid bridge response, so there is no business result."
            : "No peer action was called, so there is no business result.",
        can_lock: null,
        over_budget: null,
        grand_total: null,
        over_budget_travelers: [],
        alternatives: [],
        next_action: null,
      };
    }
    if (!PeerText.isPlain(value)) {
      return {
        status: "received",
        label: "Result · Received",
        summary: PeerCall.describeValue(value),
        can_lock: null,
        over_budget: null,
        grand_total: null,
        over_budget_travelers: [],
        alternatives: [],
        next_action: null,
      };
    }
    const looksLikePlan = typeof value.canLock === "boolean"
      || typeof value.overBudget === "boolean"
      || (typeof value.scenarioId === "string" && (typeof value.verdict === "string" || typeof value.grandTotalLabel === "string"));
    const reason = PeerText.str(value.reason);
    if (value.ok === false) {
      return {
        status: "refused",
        label: looksLikePlan ? "Plan · Refused" : "Result · Refused",
        summary: PeerText.clip(reason || "The peer action returned ok: false.", 160),
        can_lock: typeof value.canLock === "boolean" ? value.canLock : null,
        over_budget: typeof value.overBudget === "boolean" ? value.overBudget : null,
        grand_total: PeerText.str(value.grandTotalLabel) ? PeerText.clip(value.grandTotalLabel, 40) : null,
        over_budget_travelers: [],
        alternatives: [],
        next_action: "Check the action arguments and call the action again.",
      };
    }
    if (!looksLikePlan) {
      return {
        status: "received",
        label: "Result · Received",
        summary: PeerText.clip(PeerCall.describeValue(value), 160),
        can_lock: null,
        over_budget: null,
        grand_total: null,
        over_budget_travelers: [],
        alternatives: [],
        next_action: null,
      };
    }
    const travelersRaw = Array.isArray(value.overBudgetTravelers)
      ? value.overBudgetTravelers
      : Array.isArray(value.overBudgetRows) ? value.overBudgetRows : [];
    const travelers = travelersRaw.map((item) => PeerCall.travelerText(item)).filter(Boolean).slice(0, 5);
    const alternatives = PeerCall.alternativesOf(value);
    const grandTotal = PeerText.isPlain(value.costs) && PeerText.str(value.costs.grandTotalLabel)
      ? PeerText.clip(value.costs.grandTotalLabel, 40)
      : PeerText.str(value.grandTotalLabel) ? PeerText.clip(value.grandTotalLabel, 40) : null;
    const verdict = PeerText.str(value.verdict);
    const canLock = typeof value.canLock === "boolean" ? value.canLock : null;
    const overBudget = typeof value.overBudget === "boolean" ? value.overBudget : travelers.length > 0;
    if (canLock === true) {
      return {
        status: "ready_to_lock",
        label: "Plan · Ready to lock",
        summary: PeerText.clip(verdict || `canLock: true${grandTotal ? ` · total ${grandTotal}` : ""}`, 160),
        can_lock: true,
        over_budget: overBudget,
        grand_total: grandTotal,
        over_budget_travelers: travelers,
        alternatives,
        next_action: "None — the plan reports canLock: true.",
      };
    }
    if (overBudget) {
      const summary = travelers.length ? travelers.join("; ") : PeerText.clip(verdict || "overBudget: true", 160);
      const fix = alternatives.length
        ? ` Apply one alternative (${alternatives.map((item) => item.label).join(" / ")}) and call the action again to re-check canLock.`
        : " Apply a cheaper plan and call the action again to re-check canLock.";
      return {
        status: "over_budget",
        label: "Plan · Over budget",
        summary: PeerText.clip(summary, 160),
        can_lock: canLock === null ? false : canLock,
        over_budget: true,
        grand_total: grandTotal,
        over_budget_travelers: travelers,
        alternatives,
        next_action: `The bridge call is verified, but the business result is over budget.${fix}`,
      };
    }
    const conflicts = Array.isArray(value.conflicts) ? value.conflicts.length : 0;
    return {
      status: "conflicts",
      label: "Plan · Conflicts",
      summary: PeerText.clip(verdict || (conflicts ? `${conflicts} conflict${conflicts === 1 ? "" : "s"} block locking` : "canLock: false"), 160),
      can_lock: canLock,
      over_budget: false,
      grand_total: grandTotal,
      over_budget_travelers: [],
      alternatives,
      next_action: "Resolve the conflicts and call the action again to re-check canLock.",
    };
  }

  /** Keep a business result to its allowlisted, clipped fields (idempotent). */
  static normalizeBusiness(input) {
    const source = PeerText.isPlain(input) ? input : {};
    const travelers = Array.isArray(source.over_budget_travelers)
      ? source.over_budget_travelers.map((item) => PeerText.clip(item, 80)).filter(Boolean).slice(0, 5)
      : [];
    const alternatives = (Array.isArray(source.alternatives) ? source.alternatives : []).slice(0, 4).map((item) => ({
      kind: PeerText.clip(PeerText.str(item && item.kind) || "alternative", 30),
      label: PeerText.clip(PeerText.str(item && item.label) || "Alternative", 90),
      stay_id: item && PeerText.str(item.stay_id) ? PeerText.clip(item.stay_id, 60) : null,
      split_mode: item && PeerText.str(item.split_mode) ? PeerText.clip(item.split_mode, 60) : null,
    }));
    return {
      status: PeerText.clip(PeerText.str(source.status) || "received", 30),
      label: PeerText.clip(PeerText.str(source.label) || "Result · Received", 60),
      summary: PeerText.clip(PeerText.str(source.summary) || "", 160),
      can_lock: typeof source.can_lock === "boolean" ? source.can_lock : null,
      over_budget: typeof source.over_budget === "boolean" ? source.over_budget : null,
      grand_total: PeerText.str(source.grand_total) ? PeerText.clip(source.grand_total, 40) : null,
      over_budget_travelers: travelers,
      alternatives,
      next_action: PeerText.str(source.next_action) ? PeerText.clip(source.next_action, 200) : null,
    };
  }

  /**
   * Normalize a peer-call outcome into the record stored on the audit result.
   *
   * The record keeps the bridge layer (`execution_status`, `bridge_call`) and
   * the business layer (`business_result`) separate, and never stores the raw
   * value returned by the peer.
   */
  static record(outcome, context = {}) {
    const input = outcome && typeof outcome === "object" ? outcome : {};
    const rawStatus = String(input.status || "not_tested");
    const rawExecution = String(input.execution_status || input.executionStatus || "");
    let executionStatus = ["succeeded", "refused", "failed", "not_tested"].includes(rawExecution) ? rawExecution : "";
    if (!executionStatus) {
      executionStatus = rawStatus === "verified" || rawStatus === "pass" ? "succeeded"
        : rawStatus === "refused" ? "refused"
          : rawStatus === "failed" || rawStatus === "fail" ? "failed"
            : "not_tested";
    }
    const status = executionStatus === "succeeded" ? "verified"
      : executionStatus === "refused" ? "refused"
        : executionStatus === "failed" ? "failed"
          : "not_tested";
    const action = typeof input.action === "string" && input.action.trim() ? PeerText.clip(input.action.trim(), 60) : null;
    const label = status === "verified"
      ? `Peer call · Verified${action ? ` (${action})` : ""}`
      : status === "refused"
        ? `Peer call · Refused${action ? ` (${action})` : ""}`
        : status === "failed" ? "Peer call · Failed" : "Peer call · Not tested";
    const observation = PeerText.clip(
      input.observation || (status === "verified"
        ? `${action || "A read-only action"} ran on the peer.`
        : status === "refused"
          ? "The peer refused the read-only action."
          : status === "failed"
            ? "The peer call did not complete."
            : "No read-only peer action was called in this browser."),
      240,
    );
    const business = PeerText.isPlain(input.business_result)
      ? PeerCall.normalizeBusiness(input.business_result)
      : PeerCall.businessResult(action, input.value, executionStatus);
    const securityLog = (Array.isArray(input.security_log) ? input.security_log : []).slice(-20).map((entry) => ({
      at: typeof (entry && entry.at) === "string" ? entry.at : null,
      code: PeerText.clip((entry && entry.code) || "unknown", 40),
      detail: PeerText.clip((entry && entry.detail) || "", 200),
      action: entry && entry.action === "rejected" ? "rejected" : "ignored",
    }));
    const bridgeCall = {
      status: executionStatus,
      execution_status: executionStatus,
      label: PeerCall.bridgeCallLabel(action, executionStatus),
      action,
    };
    const nextDefault = status === "verified"
      ? (business.status === "over_budget"
        ? business.next_action
        : "None — the read-only peer action ran in your browser.")
      : status === "refused"
        ? "The peer refused this action. Check that it is a read-only action shared with this origin (callerOrigins) before trying another."
        : status === "failed"
          ? "Keep the peer call as failed until the bridge answers; check framing, callerOrigins and the action name."
          : "Call one shared read-only action on this peer to verify the peer call.";
    return {
      status,
      execution_status: executionStatus,
      label,
      rule: "PC1",
      action,
      path: typeof input.path === "string" && input.path.trim()
        ? input.path.trim()
        : typeof context.bridgeUrl === "string" && context.bridgeUrl.trim()
          ? context.bridgeUrl.trim()
          : null,
      checked_at: typeof input.checked_at === "string" ? input.checked_at : new Date().toISOString(),
      observation,
      bridge_call: bridgeCall,
      business_result: business,
      request_id: typeof input.request_id === "string" && input.request_id.trim() ? PeerText.clip(input.request_id, 80) : null,
      action_args: PeerCall.pickArgs(input.action_args || input.args || {}),
      security_log: securityLog,
      next_action: PeerText.clip(input.next_action || input.nextAction || nextDefault, 240),
      target_origin: context.targetOrigin || input.target_origin || input.targetOrigin || null,
      caller_origin: context.callerOrigin || input.caller_origin || input.callerOrigin || null,
    };
  }
}

/**
 * Connect to a peer's action bridge, read its catalog and run one shared
 * read-only action. Never throws: returns a verified/refused/failed outcome.
 *
 * :param options: { bridgeUrl, action?, args?, callerOrigin, targetOrigin, doc, win,
 *   connectTimeoutMs?, requestTimeoutMs?, onSecurityEvent? }
 * :return: The peer-call record from PeerCall.record.
 */
export async function testPeerCall(options) {
  const { bridgeUrl, action, callerOrigin, targetOrigin, doc, win } = options || {};
  const context = { bridgeUrl, callerOrigin, targetOrigin };
  const requestArgs = PeerCall.pickArgs(options && options.args);
  const fixedAction = typeof action === "string" && action.trim() ? action.trim() : null;
  const now = () => (win && win.performance && typeof win.performance.now === "function" ? win.performance.now() : Date.now());
  if (!bridgeUrl || !doc || !win) {
    return PeerCall.record({
      status: "failed",
      execution_status: "failed",
      action: fixedAction,
      args: requestArgs,
      observation: "No bridge URL or browser window is available for the peer call.",
      checked_at: new Date().toISOString(),
    }, context);
  }
  if (!targetOrigin) {
    return PeerCall.record({
      status: "failed",
      execution_status: "failed",
      action: fixedAction,
      args: requestArgs,
      observation: "Peer call failed: No approved target origin was recorded for the peer bridge.",
      checked_at: new Date().toISOString(),
    }, context);
  }
  if (urlOrigin(bridgeUrl) !== targetOrigin) {
    return PeerCall.record({
      status: "failed",
      execution_status: "failed",
      action: fixedAction,
      args: requestArgs,
      observation: `Peer call failed: ${crossOriginBlockMessage(targetOrigin, bridgeUrl)}`,
      checked_at: new Date().toISOString(),
    }, context);
  }
  let client = null;
  let approvedAction = false;
  const started = now();
  try {
    client = new PeerBridgeClient(bridgeUrl, {
      doc,
      win,
      approvedOrigin: targetOrigin,
      connectTimeoutMs: options.connectTimeoutMs,
      requestTimeoutMs: options.requestTimeoutMs,
      onSecurityEvent: options.onSecurityEvent,
    });
    await client.connect();
    const catalog = await client.request("catalog");
    if (!Array.isArray(catalog)) {
      throw new PeerBridgeError("The peer bridge returned an invalid action catalog.", "failed");
    }
    const reads = catalog.filter((entry) => entry && entry.effect === "read" && typeof entry.name === "string" && entry.name);
    if (reads.length === 0) {
      return PeerCall.record({
        status: "refused",
        execution_status: "refused",
        action: fixedAction,
        args: requestArgs,
        observation: "Peer call refused: The peer shares no read-only action with this site (callerOrigins).",
        checked_at: new Date().toISOString(),
        security_log: client.securityLog,
      }, context);
    }
    const chosen = fixedAction
      ? reads.find((entry) => entry.name === fixedAction)
      : (reads.find((entry) => entry.name === "list_terms") || reads.find((entry) => entry.name === "quote_plan") || reads[0]);
    if (!chosen) {
      return PeerCall.record({
        status: "refused",
        execution_status: "refused",
        action: fixedAction,
        args: requestArgs,
        observation: `Peer call refused: The peer does not share a read-only action named "${PeerText.clip(fixedAction || "", 40)}". Shared reads: ${reads.map((entry) => entry.name).slice(0, 6).join(", ")}.`,
        checked_at: new Date().toISOString(),
        security_log: client.securityLog,
      }, context);
    }
    const requestId = `agentlens-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
    approvedAction = true;
    const value = await client.request("execute", { name: chosen.name, args: requestArgs, requestId, slyData: {} });
    if (value === undefined) {
      throw new PeerBridgeError("The peer action returned no result.", "failed");
    }
    const ms = now() - started;
    return PeerCall.record({
      status: "verified",
      execution_status: "succeeded",
      action: chosen.name,
      args: requestArgs,
      request_id: requestId,
      observation: PeerCall.summarize(chosen.name, value, ms),
      value,
      checked_at: new Date().toISOString(),
      security_log: client.securityLog,
    }, context);
  } catch (error) {
    const message = error && error.message ? error.message : String(error);
    const refused = error && error.kind === "refused" && approvedAction;
    const executionStatus = refused ? "refused" : "failed";
    return PeerCall.record({
      status: refused ? "refused" : "failed",
      execution_status: executionStatus,
      action: fixedAction,
      args: requestArgs,
      observation: `${refused ? "Peer call refused" : "Peer call failed"}: ${PeerText.clip(message, 200)}`,
      checked_at: new Date().toISOString(),
      security_log: client ? client.securityLog : [],
    }, context);
  } finally {
    if (client) client.dispose();
  }
}
