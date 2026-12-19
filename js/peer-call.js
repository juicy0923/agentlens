/**
 * Read-only peer call verification.
 *
 * After the visitor approves, AgentLens opens the audited peer's own action
 * bridge in a hidden frame on the peer's origin and calls one shared read-only
 * action through the runtime's nsdeploy-actions-v1 MessageChannel protocol
 * (the same protocol runtime/action-transport.js serves). The call runs on the
 * peer's origin, returns only public data, and sends nothing about the visitor.
 *
 * The static score and its 17 checks do not change: this only fills the
 * `Peer call` verification badge and the JSON report's `peer_call` evidence.
 */

export const PEER_BRIDGE_PROTOCOL = "nsdeploy-actions-v1";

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
}

/**
 * A minimal client for the runtime's action bridge page.
 * It uses an injected document/window so the page can pass the real ones.
 */
export class PeerBridgeClient {
  constructor(url, { doc, win, approvedOrigin = null, connectTimeoutMs = 10000, requestTimeoutMs = 15000 } = {}) {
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
        if (error) reject(error);
        else resolve();
      };
      const receive = (event) => {
        if (!PeerBridgeClient.isReadyMessage(event, frame.contentWindow, this.origin)) {
          return;
        }
        const channel = new win.MessageChannel();
        this.port = channel.port1;
        this.port.onmessage = ({ data }) => {
          const pending = this.pending.get(data && data.id);
          if (!pending) return;
          this.pending.delete(data.id);
          win.clearTimeout(pending.timer);
          if (data.ok) pending.resolve(data.value);
          else pending.reject(new Error(PeerText.clip(data.error || "The peer action failed.", 200)));
        };
        if (typeof this.port.start === "function") this.port.start();
        frame.contentWindow.postMessage({ protocol: PEER_BRIDGE_PROTOCOL, type: "connect" }, this.origin, [channel.port2]);
        finish(null);
      };
      const timer = win.setTimeout(() => {
        finish(new Error("The peer's action bridge did not answer (framing blocked, CORS or offline)."));
      }, this.connectTimeoutMs);
      win.addEventListener("message", receive);
    });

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
      const timer = this.win.setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`The peer's ${type} request timed out.`));
      }, this.requestTimeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.port.postMessage({ ...payload, id, type });
    });
  }

  /**
   * Remove the hidden frame, close the port and reject anything still waiting.
   */
  dispose() {
    for (const pending of this.pending.values()) {
      this.win.clearTimeout(pending.timer);
      pending.reject(new Error("Peer action bridge closed."));
    }
    this.pending.clear();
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
 * Summarizes a peer action's public result in one short, safe line.
 */
export class PeerCall {
  static clip(value, limit = 240) {
    return PeerText.clip(value, limit);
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

  /**
   * Normalize a peer-call outcome into the record stored on the audit result.
   */
  static record(outcome, context = {}) {
    const input = outcome && typeof outcome === "object" ? outcome : {};
    const status = input.status === "verified" ? "verified" : input.status === "failed" ? "failed" : "not_tested";
    const action = typeof input.action === "string" && input.action.trim() ? input.action.trim() : null;
    const label = status === "verified"
      ? `Peer call · Verified${action ? ` (${PeerText.clip(action, 60)})` : ""}`
      : status === "failed" ? "Peer call · Failed" : "Peer call · Not tested";
    const observation = PeerText.clip(
      input.observation || (status === "verified"
        ? `${action || "A read-only action"} ran on the peer.`
        : status === "failed"
          ? "The peer call did not complete."
          : "No read-only peer action was called in this browser."),
      240,
    );
    return {
      status,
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
      next_action: status === "verified"
        ? "None — the read-only peer action ran in your browser."
        : status === "failed"
          ? "Keep the peer call as failed until the bridge answers; check framing, callerOrigins and the action name."
          : "Call one shared read-only action on this peer to verify the peer call.",
      target_origin: context.targetOrigin || input.targetOrigin || null,
      caller_origin: context.callerOrigin || input.callerOrigin || null,
    };
  }
}

/**
 * Connect to a peer's action bridge, read its catalog and run one shared
 * read-only action. Never throws: returns a verified/failed outcome record.
 *
 * :param options: { bridgeUrl, action?, callerOrigin, targetOrigin, doc, win, connectTimeoutMs?, requestTimeoutMs? }
 * :return: { status, action, args, observation, valueExcerpt, path, checked_at, target_origin, caller_origin }
 */
export async function testPeerCall(options) {
  const { bridgeUrl, action, callerOrigin, targetOrigin, doc, win } = options || {};
  const context = { bridgeUrl, callerOrigin, targetOrigin };
  if (!bridgeUrl || !doc || !win) {
    return PeerCall.record({ status: "failed", observation: "No bridge URL or browser window is available for the peer call.", checked_at: new Date().toISOString() }, context);
  }
  const fixedAction = typeof action === "string" && action.trim() ? action.trim() : null;
  if (!targetOrigin) {
    return PeerCall.record({
      status: "failed",
      action: fixedAction,
      observation: "Peer call failed: No approved target origin was recorded for the peer bridge.",
      checked_at: new Date().toISOString(),
    }, context);
  }
  if (urlOrigin(bridgeUrl) !== targetOrigin) {
    return PeerCall.record({
      status: "failed",
      action: fixedAction,
      observation: `Peer call failed: ${crossOriginBlockMessage(targetOrigin, bridgeUrl)}`,
      checked_at: new Date().toISOString(),
    }, context);
  }
  let client = null;
  const now = () => (win.performance && typeof win.performance.now === "function" ? win.performance.now() : Date.now());
  const started = now();
  try {
    client = new PeerBridgeClient(bridgeUrl, {
      doc,
      win,
      approvedOrigin: targetOrigin,
      connectTimeoutMs: options.connectTimeoutMs,
      requestTimeoutMs: options.requestTimeoutMs,
    });
    await client.connect();
    const catalog = await client.request("catalog");
    if (!Array.isArray(catalog)) {
      throw new Error("The peer bridge returned an invalid action catalog.");
    }
    const reads = catalog.filter((entry) => entry && entry.effect === "read" && typeof entry.name === "string" && entry.name);
    if (reads.length === 0) {
      throw new Error("The peer shares no read-only action with this site (callerOrigins).");
    }
    const chosen = fixedAction ? reads.find((entry) => entry.name === fixedAction) : reads[0];
    if (!chosen) {
      throw new Error(`The peer does not share a read-only action named "${PeerText.clip(fixedAction || "", 40)}". Shared reads: ${reads.map((entry) => entry.name).slice(0, 6).join(", ")}.`);
    }
    const requestId = `agentlens-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    const value = await client.request("execute", { name: chosen.name, args: {}, requestId, slyData: {} });
    const ms = now() - started;
    return PeerCall.record({
      status: "verified",
      action: chosen.name,
      observation: PeerCall.summarize(chosen.name, value, ms),
      valueExcerpt: PeerCall.describeValue(value),
      checked_at: new Date().toISOString(),
    }, context);
  } catch (error) {
    const message = error && error.message ? error.message : String(error);
    return PeerCall.record({
      status: "failed",
      action: fixedAction,
      observation: `Peer call failed: ${PeerText.clip(message, 200)}`,
      checked_at: new Date().toISOString(),
    }, context);
  } finally {
    if (client) client.dispose();
  }
}
