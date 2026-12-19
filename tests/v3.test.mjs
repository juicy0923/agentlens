// Node tests for the v3 bridge-response verification, bridge-vs-business
// separation, JSON evidence fields / secret sanitization and refusal paths.
// Run from the site folder:
//   node --test "tests/*.test.mjs"
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { AgentLensAudit } from "../js/audit.js";
import { LensGraph } from "../js/graph.js";
import { LensReport } from "../js/report.js";
import { PeerBridgeClient, PeerCall, testPeerCall } from "../js/peer-call.js";
import { LensPage } from "../js/app.js";

const CALLER = "https://juicy0923.github.io";
const PRIMER_ORIGIN = "https://endpoint-primer.pages.dev";
const PRIMER_URL = "https://endpoint-primer.pages.dev/";
const PRIMER_MANIFEST_URL = "https://endpoint-primer.pages.dev/agent-manifest.json";
const PRIMER_NETWORK_URL = "https://endpoint-primer.pages.dev/endpoint_primer.network.json";
const PRIMER_BRIDGE_URL = "https://endpoint-primer.pages.dev/bridge/action-bridge.html";

// ---------------------------------------------------------------- fake browser

class FakePort {
  constructor() {
    this.onmessage = null;
    this.peer = null;
    this.closed = false;
  }

  postMessage(data) {
    const peer = this.peer;
    queueMicrotask(() => {
      if (!peer.closed && typeof peer.onmessage === "function") {
        peer.onmessage({ data });
      }
    });
  }

  start() {}

  close() {
    this.closed = true;
  }
}

class FakeMessageChannel {
  constructor() {
    this.port1 = new FakePort();
    this.port2 = new FakePort();
    this.port1.peer = this.port2;
    this.port2.peer = this.port1;
  }
}

class FakeWindow {
  constructor() {
    this.listeners = new Set();
    this.timers = new Map();
    this.nextTimer = 1;
    this.MessageChannel = FakeMessageChannel;
    this.performance = { now: () => Date.now() };
  }

  addEventListener(type, fn) {
    if (type === "message") this.listeners.add(fn);
  }

  removeEventListener(type, fn) {
    if (type === "message") this.listeners.delete(fn);
  }

  setTimeout(fn) {
    const id = this.nextTimer++;
    this.timers.set(id, fn);
    return id;
  }

  clearTimeout(id) {
    this.timers.delete(id);
  }

  dispatchMessage(event) {
    for (const fn of [...this.listeners]) fn(event);
  }
}

class FakeElement {
  constructor(tag) {
    this.tagName = String(tag || "div").toUpperCase();
    this.children = [];
    this.dataset = {};
    this.attributes = {};
    this.className = "";
    this.textContent = "";
    this.hidden = false;
  }

  append(...nodes) {
    this.children.push(...nodes);
  }

  removeChild(node) {
    const index = this.children.indexOf(node);
    if (index >= 0) this.children.splice(index, 1);
  }

  setAttribute(key, value) {
    this.attributes[key] = String(value);
  }

  get firstChild() {
    return this.children[0] || null;
  }
}

/** A fake bridge page served on the approved origin behind the hidden iframe. */
function makeBridgeEnv({ origin, bridge }) {
  const win = new FakeWindow();
  const frameWindow = { posted: [] };
  let frame = null;
  const appended = [];
  frameWindow.postMessage = (data, targetOrigin, transfer) => {
    frameWindow.posted.push({ data, targetOrigin, transfer });
    if (data && data.type === "connect" && Array.isArray(transfer) && transfer[0]) {
      bridge.attach(transfer[0], { frameWindow, win, origin });
    }
  };
  const doc = {
    createElement(tag) {
      if (String(tag).toLowerCase() === "iframe") {
        frame = {
          tagName: "IFRAME",
          contentWindow: frameWindow,
          attributes: {},
          src: "",
          removed: false,
          setAttribute(key, value) {
            this.attributes[key] = String(value);
          },
          remove() {
            this.removed = true;
          },
        };
        return frame;
      }
      return new FakeElement(tag);
    },
    body: {
      append(element) {
        appended.push(element);
        if (element === frame && typeof bridge.onFrameAppended === "function") {
          bridge.onFrameAppended({ frameWindow, win, origin });
        }
      },
    },
  };
  return { win, doc, frameWindow, appended, getFrame: () => frame };
}

function readyMessage(overrides = {}) {
  return { protocol: "nsdeploy-actions-v1", type: "ready", ...overrides };
}

/**
 * Build a bridge that answers catalog/execute on the runtime protocol.
 * handlers.execute(data) returns { value } | { error } | { raw: {...} }.
 */
function makeBridge({ reads, execute, onFrameAppended: extraReady } = {}) {
  let port = null;
  let ctx = null;
  return {
    attach(port2, context) {
      port = port2;
      ctx = context;
      port2.onmessage = ({ data }) => {
        if (!data || typeof data !== "object") return;
        if (data.type === "catalog") {
          port2.postMessage({ id: data.id, ok: true, value: reads || [] });
          return;
        }
        if (data.type === "execute") {
          const result = (execute || (() => ({ value: { ok: true } })))(data, { port: port2, win: context.win, frameWindow: context.frameWindow, origin: context.origin });
          if (!result) return;
          if (result.raw) {
            port2.postMessage(result.raw);
          } else if (result.error) {
            port2.postMessage({ id: data.id, ok: false, error: result.error });
          } else {
            port2.postMessage({ id: data.id, ok: true, value: result.value, ...(result.requestId ? { requestId: result.requestId } : {}) });
          }
        }
      };
    },
    onFrameAppended({ frameWindow, win, origin }) {
      // Announce ready from the exact frame and origin unless a test overrides it.
      if (extraReady) {
        extraReady({ frameWindow, win, origin });
        return;
      }
      win.dispatchMessage({ source: frameWindow, origin, data: readyMessage() });
    },
    get port() {
      return port;
    },
    get context() {
      return ctx;
    },
  };
}

const READS = [
  { name: "list_terms", description: "List terms", effect: "read" },
  { name: "quote_plan", description: "Quote a plan", effect: "read" },
];

/** A SplitTrip-style quote_plan response. */
const OVER_BUDGET_QUOTE = {
  ok: true,
  scenarioId: "tokyo-osaka",
  transitId: "nozomi-205",
  stayId: "namba-river-hotel",
  splitMode: "equal",
  grandTotal: 87710,
  grandTotalLabel: "¥87,710",
  overBudget: true,
  canLock: false,
  verdict: "A is ¥1,237 over budget",
  overBudgetTravelers: [
    { travelerId: "a", label: "Traveler A", name: "A", budgetLabel: "¥28,000", totalLabel: "¥29,237", overBy: 1237, overByLabel: "¥1,237", text: "A is ¥1,237 over budget" },
  ],
  perPerson: [
    { name: "A", totalLabel: "¥29,237" },
    { name: "B", totalLabel: "¥29,237" },
    { name: "C", totalLabel: "¥29,236" },
  ],
  alternatives: [
    { id: "switch_stay", kind: "switch_stay", label: "Switch stays · Save ¥14,400", saveLabel: "¥14,400", stayId: "shin-imamiya-inn" },
    { id: "change_split", kind: "change_split", label: "Keep the hotel · Change the split", splitMode: "budget_weighted" },
  ],
};

const READY_QUOTE = {
  ok: true,
  scenarioId: "tokyo-osaka",
  transitId: "nozomi-205",
  stayId: "shin-imamiya-inn",
  splitMode: "equal",
  grandTotal: 73310,
  grandTotalLabel: "¥73,310",
  overBudget: false,
  canLock: true,
  verdict: "Ready to lock: no conflicts",
  overBudgetTravelers: [],
  perPerson: [
    { name: "A", totalLabel: "¥24,437" },
    { name: "B", totalLabel: "¥24,437" },
    { name: "C", totalLabel: "¥24,436" },
  ],
  alternatives: [],
};

/** Test the page's peer-result rendering with a tiny fake DOM. */
function stubPageWithPeerDom() {
  const page = Object.create(LensPage.prototype);
  const elements = {};
  for (const id of [
    "peer-result", "bridge-call-badge", "bridge-call-detail", "business-badge",
    "business-detail", "peer-alternatives", "peer-security-note", "peer-call",
    "peer-call-button", "peer-call-note", "url-input",
  ]) {
    elements[id] = new FakeElement("div");
  }
  elements["url-input"].value = PRIMER_URL;
  page.state = {
    targetId: "agentlens", busy: false, lastResult: null, lastError: null, lastProbe: null,
    exports: [], selectedNode: null, status: "", statusKind: "info",
  };
  page.doc = {
    baseURI: "https://juicy0923.github.io/agentlens/",
    location: { origin: CALLER, href: "https://juicy0923.github.io/agentlens/", protocol: "https:" },
    getElementById: (id) => elements[id] || null,
    createElement: (tag) => new FakeElement(tag),
  };
  page.byId = (id) => elements[id] || null;
  page.setStatus = (text, kind = "info") => { page.state.status = text; page.state.statusKind = kind; };
  return { page, elements };
}

async function readJson(relative) {
  return JSON.parse(await readFile(new URL(relative, import.meta.url), "utf8"));
}

/** Audit the captured Endpoint Primer public files as a live cross-origin probe. */
async function primerResult() {
  const manifest = await readJson("./fixtures/endpoint_primer.manifest.json");
  const network = await readJson("./fixtures/endpoint_primer.network.json");
  return AgentLensAudit.audit({
    network,
    manifest,
    transport: { https: true, cors: true, note: "Cross-origin read from AgentLens succeeded, so other origins can read it." },
    source: {
      kind: "probe",
      label: "endpoint-primer.pages.dev · endpoint_primer",
      url: PRIMER_URL,
      manifestUrl: PRIMER_MANIFEST_URL,
      networkUrl: PRIMER_NETWORK_URL,
      callerOrigin: CALLER,
    },
  });
}

// ---------------------------------------------------------------- 1. bridge message checks

test("verifyBridgeMessage requires event.source, event.origin and requestId to match", () => {
  const frameWindow = {};
  const base = { frameWindow, approvedOrigin: PRIMER_ORIGIN, expectedRequestId: "req-1", requireRequestId: true };
  const good = { source: frameWindow, origin: PRIMER_ORIGIN, data: { requestId: "req-1", ok: true, value: {} } };
  assert.equal(PeerBridgeClient.verifyBridgeMessage(good, base).ok, true);
  assert.equal(PeerBridgeClient.verifyBridgeMessage({ ...good, source: {} }, base).code, "source_mismatch");
  assert.equal(PeerBridgeClient.verifyBridgeMessage({ ...good, origin: "https://evil.example" }, base).code, "origin_mismatch");
  assert.equal(PeerBridgeClient.verifyBridgeMessage({ ...good, data: { ...good.data, requestId: "other" } }, base).code, "requestId_mismatch");
  assert.equal(PeerBridgeClient.verifyBridgeMessage({ ...good, data: { ok: true } }, base).code, "requestId_mismatch");
});

test("ready messages from a wrong source or origin are ignored and written to the security log", async () => {
  const hostileSource = {};
  const bridge = makeBridge({
    reads: READS,
    execute: () => ({ value: { ok: true, site: "Endpoint Primer", terms: [{ id: "a" }, { id: "b" }] } }),
    onFrameAppended({ frameWindow, win, origin }) {
      // Spoofed ready messages first: wrong source, then wrong origin.
      win.dispatchMessage({ source: hostileSource, origin, data: readyMessage() });
      win.dispatchMessage({ source: frameWindow, origin: "https://evil.example", data: readyMessage() });
      // The real readiness message arrives last.
      win.dispatchMessage({ source: frameWindow, origin, data: readyMessage() });
    },
  });
  const env = makeBridgeEnv({ origin: PRIMER_ORIGIN, bridge });
  const outcome = await testPeerCall({
    bridgeUrl: PRIMER_BRIDGE_URL,
    action: "list_terms",
    callerOrigin: CALLER,
    targetOrigin: PRIMER_ORIGIN,
    doc: env.doc,
    win: env.win,
    connectTimeoutMs: 50,
    requestTimeoutMs: 50,
  });
  assert.equal(outcome.status, "verified");
  assert.equal(outcome.bridge_call.label, "Bridge call · Verified (list_terms)");
  const codes = outcome.security_log.map((entry) => entry.code);
  assert.ok(codes.includes("source_mismatch"));
  assert.ok(codes.includes("origin_mismatch"));
  assert.equal(outcome.security_log.find((entry) => entry.code === "source_mismatch").action, "ignored");
  // The handshake never reached a spoofed source or origin.
  assert.equal(env.frameWindow.posted.length, 1);
  assert.equal(env.frameWindow.posted[0].targetOrigin, PRIMER_ORIGIN);
});

test("a spoofed bridge response with a mismatched event.source is rejected and logged (fail closed)", async () => {
  const hostileSource = {};
  const bridge = makeBridge({
    reads: READS,
    execute(data, { win, origin }) {
      // Right requestId, right origin, WRONG source: must be rejected at once.
      win.dispatchMessage({
        source: hostileSource,
        origin,
        data: { type: "response", requestId: data.requestId, ok: true, value: { ok: true, terms: [{ id: "spoof" }] } },
      });
      return null; // never answer for real
    },
  });
  const env = makeBridgeEnv({ origin: PRIMER_ORIGIN, bridge });
  const outcome = await testPeerCall({
    bridgeUrl: PRIMER_BRIDGE_URL,
    action: "list_terms",
    callerOrigin: CALLER,
    targetOrigin: PRIMER_ORIGIN,
    doc: env.doc,
    win: env.win,
    connectTimeoutMs: 50,
    requestTimeoutMs: 50,
  });
  assert.equal(outcome.status, "failed");
  assert.equal(outcome.execution_status, "failed");
  assert.match(outcome.observation, /Bridge response rejected: Bridge message source is not the approved bridge frame/);
  const entry = outcome.security_log.find((item) => item.code === "source_mismatch");
  assert.ok(entry, "source_mismatch must be logged");
  assert.equal(entry.action, "rejected");
  assert.equal(outcome.business_result.status, "not_evaluated");
});

test("a spoofed bridge response with a mismatched event.origin is rejected and logged (fail closed)", async () => {
  const bridge = makeBridge({
    reads: READS,
    execute(data, { win, frameWindow }) {
      win.dispatchMessage({
        source: frameWindow,
        origin: "https://evil.example",
        data: { type: "response", requestId: data.requestId, ok: true, value: { ok: true, terms: [{ id: "spoof" }] } },
      });
      return null;
    },
  });
  const env = makeBridgeEnv({ origin: PRIMER_ORIGIN, bridge });
  const outcome = await testPeerCall({
    bridgeUrl: PRIMER_BRIDGE_URL,
    action: "list_terms",
    callerOrigin: CALLER,
    targetOrigin: PRIMER_ORIGIN,
    doc: env.doc,
    win: env.win,
    connectTimeoutMs: 50,
    requestTimeoutMs: 50,
  });
  assert.equal(outcome.status, "failed");
  assert.match(outcome.observation, /Bridge response rejected: Bridge message origin https:\/\/evil\.example is not the approved origin/);
  const entry = outcome.security_log.find((item) => item.code === "origin_mismatch");
  assert.ok(entry, "origin_mismatch must be logged");
  assert.equal(entry.action, "rejected");
});

test("a bridge response with a mismatched requestId is rejected and logged", async () => {
  // 1) Port response that echoes the wrong requestId -> the request is rejected.
  const portBridge = makeBridge({
    reads: READS,
    execute: () => ({ value: { ok: true, terms: [{ id: "spoof" }] }, requestId: "not-our-request" }),
  });
  const portEnv = makeBridgeEnv({ origin: PRIMER_ORIGIN, bridge: portBridge });
  const portOutcome = await testPeerCall({
    bridgeUrl: PRIMER_BRIDGE_URL,
    action: "list_terms",
    callerOrigin: CALLER,
    targetOrigin: PRIMER_ORIGIN,
    doc: portEnv.doc,
    win: portEnv.win,
    connectTimeoutMs: 50,
    requestTimeoutMs: 50,
  });
  assert.equal(portOutcome.status, "failed");
  assert.match(portOutcome.observation, /requestId mismatch/i);
  const portEntry = portOutcome.security_log.find((item) => item.code === "requestId_mismatch");
  assert.ok(portEntry);
  assert.equal(portEntry.action, "rejected");
  assert.equal(portOutcome.business_result.status, "not_evaluated");

  // 2) Window message with the wrong requestId is ignored; the real response still wins.
  const windowBridge = makeBridge({
    reads: READS,
    execute(data, { win, frameWindow, origin, port }) {
      win.dispatchMessage({
        source: frameWindow,
        origin,
        data: { type: "response", requestId: "some-other-request", ok: true, value: { ok: true, terms: [{ id: "wrong" }] } },
      });
      // The real port response answers the pending request.
      port.postMessage({ id: data.id, ok: true, value: { ok: true, site: "Endpoint Primer", terms: [{ id: "right-1" }, { id: "right-2" }] } });
      return null;
    },
  });
  const windowEnv = makeBridgeEnv({ origin: PRIMER_ORIGIN, bridge: windowBridge });
  const windowOutcome = await testPeerCall({
    bridgeUrl: PRIMER_BRIDGE_URL,
    action: "list_terms",
    callerOrigin: CALLER,
    targetOrigin: PRIMER_ORIGIN,
    doc: windowEnv.doc,
    win: windowEnv.win,
    connectTimeoutMs: 50,
    requestTimeoutMs: 50,
  });
  assert.equal(windowOutcome.status, "verified");
  assert.match(windowOutcome.observation, /returned 2 terms/);
  const windowEntry = windowOutcome.security_log.find((item) => item.code === "requestId_mismatch");
  assert.ok(windowEntry, "requestId_mismatch must be logged");
  assert.equal(windowEntry.action, "ignored");
});

test("a window.postMessage bridge response is accepted only when source, origin and requestId all match", async () => {
  const bridge = makeBridge({
    reads: READS,
    execute(data, { win, frameWindow, origin }) {
      // All three checks pass: the approved frame, approved origin, current requestId.
      win.dispatchMessage({
        source: frameWindow,
        origin,
        data: { type: "response", requestId: data.requestId, ok: true, value: { ok: true, site: "Endpoint Primer", terms: [{ id: "a" }, { id: "b" }, { id: "c" }] } },
      });
      return null; // answered by window message only
    },
  });
  const env = makeBridgeEnv({ origin: PRIMER_ORIGIN, bridge });
  const outcome = await testPeerCall({
    bridgeUrl: PRIMER_BRIDGE_URL,
    action: "list_terms",
    callerOrigin: CALLER,
    targetOrigin: PRIMER_ORIGIN,
    doc: env.doc,
    win: env.win,
    connectTimeoutMs: 50,
    requestTimeoutMs: 50,
  });
  assert.equal(outcome.status, "verified");
  assert.match(outcome.observation, /returned 3 terms/);
  assert.equal(outcome.security_log.length, 0);
});

// ---------------------------------------------------------------- 2. bridge vs business result

test("SplitTrip-style quote_plan: Bridge call · Verified and Plan · Over budget show together, then Plan · Ready to lock", async () => {
  const bridge = makeBridge({
    reads: [{ name: "quote_plan", description: "Quote a plan", effect: "read" }],
    execute(data) {
      assert.equal(data.name, "quote_plan");
      assert.equal(data.requestId.length > 0, true);
      return { value: data.args && data.args.stayId === "shin-imamiya-inn" ? READY_QUOTE : OVER_BUDGET_QUOTE };
    },
  });
  const env = makeBridgeEnv({ origin: PRIMER_ORIGIN, bridge });
  const call = (args) => testPeerCall({
    bridgeUrl: PRIMER_BRIDGE_URL,
    action: "quote_plan",
    args,
    callerOrigin: CALLER,
    targetOrigin: PRIMER_ORIGIN,
    doc: env.doc,
    win: env.win,
    connectTimeoutMs: 50,
    requestTimeoutMs: 50,
  });

  const over = await call({ scenarioId: "tokyo-osaka", transitId: "nozomi-205", stayId: "namba-river-hotel", splitMode: "equal" });
  assert.equal(over.status, "verified");
  assert.equal(over.execution_status, "succeeded");
  assert.equal(over.label, "Peer call · Verified (quote_plan)");
  assert.equal(over.bridge_call.label, "Bridge call · Verified (quote_plan)");
  assert.equal(over.business_result.label, "Plan · Over budget");
  assert.equal(over.business_result.status, "over_budget");
  assert.match(over.business_result.summary, /A is ¥1,237 over budget/);
  assert.equal(over.business_result.can_lock, false);
  assert.equal(over.action_args.stayId, "namba-river-hotel");
  assert.deepEqual(over.business_result.alternatives.map((item) => item.label), [
    "Switch stays · Save ¥14,400",
    "Keep the hotel · Change the split",
  ]);
  assert.equal(over.business_result.alternatives[0].stay_id, "shin-imamiya-inn");
  assert.equal(over.business_result.alternatives[1].split_mode, "budget_weighted");

  // The static score is never raised by a verified bridge call.
  const primer = await primerResult();
  const withOver = AgentLensAudit.withPeerCall(primer, over);
  assert.equal(withOver.score, primer.score);
  assert.equal(withOver.score, 95);
  assert.equal(withOver.verificationScope.peer_call.bridge_call.label, "Bridge call · Verified (quote_plan)");
  assert.equal(withOver.verificationScope.peer_call.business_result.label, "Plan · Over budget");

  const markdownOver = LensReport.markdown(withOver);
  assert.match(markdownOver, /Bridge call · Verified \(quote\\?_plan\)/);
  assert.match(markdownOver, /Plan · Over budget/);
  assert.match(markdownOver, /A is ¥1,237 over budget/);
  const jsonOver = JSON.parse(LensReport.json(withOver));
  assert.equal(jsonOver.action, "quote_plan");
  assert.equal(jsonOver.execution_status, "succeeded");
  assert.equal(jsonOver.business_result.label, "Plan · Over budget");
  assert.equal(jsonOver.business_result.can_lock, false);
  assert.equal(jsonOver.business_result.over_budget, true);
  assert.equal(jsonOver.business_result.summary, "A is ¥1,237 over budget");
  assert.equal(jsonOver.verification_scope.peer_call.action, "quote_plan");
  assert.equal(jsonOver.verification_scope.peer_call.execution_status, "succeeded");
  assert.equal(jsonOver.verification_scope.peer_call.business_result.label, "Plan · Over budget");
  assert.equal(jsonOver.verification_scope.peer_call.bridge_call.label, "Bridge call · Verified (quote_plan)");

  // Re-query with the alternative (switch stays) -> canLock true.
  const ready = await call({ scenarioId: "tokyo-osaka", stayId: "shin-imamiya-inn", splitMode: "equal" });
  assert.equal(ready.status, "verified");
  assert.equal(ready.bridge_call.label, "Bridge call · Verified (quote_plan)");
  assert.equal(ready.business_result.label, "Plan · Ready to lock");
  assert.equal(ready.business_result.status, "ready_to_lock");
  assert.equal(ready.business_result.can_lock, true);
  const withReady = AgentLensAudit.withPeerCall(withOver, ready);
  assert.equal(withReady.score, 95);
  assert.equal(withReady.verificationScope.peer_call.business_result.label, "Plan · Ready to lock");
  const jsonReady = JSON.parse(LensReport.json(withReady));
  assert.equal(jsonReady.business_result.label, "Plan · Ready to lock");
  assert.equal(jsonReady.business_result.can_lock, true);
  assert.match(LensReport.markdown(withReady), /Plan · Ready to lock/);
});

test("the page renders Bridge call · Verified (quote_plan) and Plan · Over budget simultaneously, then Plan · Ready to lock", () => {
  const { page, elements } = stubPageWithPeerDom();
  const makeResult = (business, bridgeLabel) => ({
    score: 95,
    grade: "A+",
    counts: { fail: 0, warn: 1, pass: 15, unverified: 0 },
    verdict: "Readable · 1 warning · 0 unverified · peer call verified.",
    source: { kind: "probe", label: "peer", url: PRIMER_URL },
    callerOrigin: CALLER,
    targetOrigin: PRIMER_ORIGIN,
    manifestActions: { bridgeUrl: PRIMER_BRIDGE_URL, agentTools: ["quote_plan"] },
    verificationScope: {
      manifest: { status: "readable", label: "Manifest · Readable" },
      network: { status: "readable", label: "Network · Readable" },
      peer_call: {
        status: "verified",
        execution_status: "succeeded",
        action: "quote_plan",
        action_args: { scenarioId: "tokyo-osaka", stayId: "namba-river-hotel" },
        observation: "quote_plan returned a plan quote (canLock: false, overBudget: true) in 40 ms.",
        bridge_call: { status: "succeeded", label: bridgeLabel, action: "quote_plan" },
        business_result: business,
        security_log: [],
        target_origin: PRIMER_ORIGIN,
      },
    },
  });

  const overResult = makeResult({
    status: "over_budget",
    label: "Plan · Over budget",
    summary: "A is ¥1,237 over budget",
    alternatives: [{ kind: "switch_stay", label: "Switch stays · Save ¥14,400" }],
  }, "Bridge call · Verified (quote_plan)");
  page.state.lastResult = overResult;
  page.renderPeerCall(overResult);
  assert.equal(elements["peer-result"].hidden, false);
  assert.equal(elements["bridge-call-badge"].textContent, "Bridge call · Verified (quote_plan)");
  assert.equal(elements["business-badge"].textContent, "Plan · Over budget");
  assert.equal(elements["business-detail"].textContent, "A is ¥1,237 over budget");
  assert.match(elements["peer-alternatives"].textContent, /Switch stays · Save ¥14,400/);
  assert.match(elements["bridge-call-detail"].textContent, /execution_status: succeeded/);

  const readyResult = makeResult({
    status: "ready_to_lock",
    label: "Plan · Ready to lock",
    summary: "Ready to lock: no conflicts",
    alternatives: [],
  }, "Bridge call · Verified (quote_plan)");
  page.state.lastResult = readyResult;
  page.renderPeerCall(readyResult);
  assert.equal(elements["bridge-call-badge"].textContent, "Bridge call · Verified (quote_plan)");
  assert.equal(elements["business-badge"].textContent, "Plan · Ready to lock");
  assert.equal(elements["business-detail"].textContent, "Ready to lock: no conflicts");
  assert.equal(elements["peer-alternatives"].hidden, true);
});

test("an action the peer refuses is Bridge call · Refused, not Verified, and has no business result", async () => {
  // The bridge shares only list_terms; quote_plan is refused before execution.
  const bridge = makeBridge({ reads: [{ name: "list_terms", effect: "read" }], execute: () => ({ value: { ok: true } }) });
  const env = makeBridgeEnv({ origin: PRIMER_ORIGIN, bridge });
  const refused = await testPeerCall({
    bridgeUrl: PRIMER_BRIDGE_URL,
    action: "quote_plan",
    callerOrigin: CALLER,
    targetOrigin: PRIMER_ORIGIN,
    doc: env.doc,
    win: env.win,
    connectTimeoutMs: 50,
    requestTimeoutMs: 50,
  });
  assert.equal(refused.status, "refused");
  assert.equal(refused.execution_status, "refused");
  assert.equal(refused.label, "Peer call · Refused (quote_plan)");
  assert.equal(refused.bridge_call.label, "Bridge call · Refused (quote_plan)");
  assert.equal(refused.business_result.status, "not_evaluated");
  assert.match(refused.observation, /does not share a read-only action named "quote_plan"/);

  const primer = await primerResult();
  const result = AgentLensAudit.withPeerCall(primer, refused);
  assert.equal(result.score, 95);
  assert.match(result.verdict, /peer call refused/);
  assert.match(LensGraph.badgeSvg(result), /peer call: refused/);
  const json = JSON.parse(LensReport.json(result));
  assert.equal(json.execution_status, "refused");
  assert.equal(json.verification_scope.peer_call.status, "refused");

  // A bridge-level error on execute (ok: false) is also a refusal, not Verified.
  const errorBridge = makeBridge({ reads: READS, execute: () => ({ error: "Action is not exposed to this caller." }) });
  const errorEnv = makeBridgeEnv({ origin: PRIMER_ORIGIN, bridge: errorBridge });
  const errored = await testPeerCall({
    bridgeUrl: PRIMER_BRIDGE_URL,
    action: "quote_plan",
    callerOrigin: CALLER,
    targetOrigin: PRIMER_ORIGIN,
    doc: errorEnv.doc,
    win: errorEnv.win,
    connectTimeoutMs: 50,
    requestTimeoutMs: 50,
  });
  assert.equal(errored.status, "refused");
  assert.equal(errored.bridge_call.label, "Bridge call · Refused (quote_plan)");
  assert.match(errored.observation, /Action is not exposed to this caller/);
});

// ---------------------------------------------------------------- 3. refusal = 0 requests, GET options

test("declining a probe or a peer call starts from an empty network log and sends 0 requests", async () => {
  const networkLog = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    networkLog.push({ url: String(url), options });
    return { ok: true, status: 200, json: async () => ({}) };
  };
  try {
    const { page } = stubPageWithPeerDom();
    const pageStub = Object.assign(page, {
      askConfirm: async () => false,
      probeRemote: async () => { throw new Error("probeRemote must not run after a refusal"); },
      performPeerCall: async () => { throw new Error("performPeerCall must not run after a refusal"); },
    });
    pageStub.state.lastResult = await primerResult();

    const probe = await pageStub.chooseTarget("endpoint-primer");
    assert.equal(probe, undefined);
    assert.equal(networkLog.length, 0);
    assert.equal(pageStub.state.lastResult.verificationScope.peer_call.status, "not_tested");
    assert.match(pageStub.state.status, /0 requests were sent to https:\/\/endpoint-primer\.pages\.dev/);

    const peer = await pageStub.choosePeerCall({ action: "list_terms" });
    assert.equal(peer.cancelled, true);
    assert.equal(peer.requestsSent, 0);
    assert.equal(networkLog.length, 0);
    assert.equal(pageStub.state.lastResult.verificationScope.peer_call.status, "not_tested");
    assert.match(pageStub.state.status, /0 requests were sent to https:\/\/endpoint-primer\.pages\.dev/);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("every file GET uses credentials: omit and redirect: error (self audit and remote probe)", async () => {
  const networkLog = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    const href = String(url);
    networkLog.push({ url: href, options });
    if (href.endsWith("agent-manifest.json")) {
      if (href.startsWith(PRIMER_ORIGIN)) {
        return { ok: true, status: 200, json: async () => ({ networks: [{ name: "endpoint_primer", hocon: "./endpoint_primer.network.json" }] }) };
      }
      return { ok: true, status: 200, json: async () => JSON.parse(await readFile(new URL("../agent-manifest.json", import.meta.url), "utf8")) };
    }
    if (href.endsWith("endpoint_primer.network.json")) {
      return { ok: true, status: 200, json: async () => readJson("./fixtures/endpoint_primer.network.json") };
    }
    return { ok: true, status: 200, json: async () => JSON.parse(await readFile(new URL("../agentlens.network.json", import.meta.url), "utf8")) };
  };
  try {
    const { page } = stubPageWithPeerDom();
    page.render = () => {};
    await page.runSelfAudit();
    const selfCount = networkLog.length;
    assert.ok(selfCount >= 2);
    const out = await page.probeRemote(PRIMER_URL);
    assert.equal(out.ok, true);
    assert.ok(networkLog.length > selfCount);
    for (const entry of networkLog) {
      assert.equal(entry.options.credentials, "omit", `credentials on ${entry.url}`);
      assert.equal(entry.options.redirect, "error", `redirect on ${entry.url}`);
      assert.equal(entry.options.mode === undefined || entry.options.mode === "cors", true);
    }
    // Only the approved origins were contacted: this site and the approved peer.
    for (const entry of networkLog) {
      const origin = new URL(entry.url).origin;
      assert.ok([CALLER, PRIMER_ORIGIN].includes(origin), `unexpected origin ${origin}`);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("a bridge URL or manifest network URL on another origin shows a refusal reason before any contact", async () => {
  const { page, elements } = stubPageWithPeerDom();
  const primer = await primerResult();
  page.state.lastResult = {
    ...primer,
    manifestActions: { ...primer.manifestActions, bridgeUrl: "https://evil.example/bridge/action-bridge.html" },
  };
  let dialogs = 0;
  let performs = 0;
  page.askConfirm = async () => { dialogs += 1; return true; };
  page.performPeerCall = async () => { performs += 1; return { ok: true }; };
  const expected = "Cross-origin redirect/reference blocked: expected https://endpoint-primer.pages.dev, got https://evil.example";
  page.renderPeerCall(page.state.lastResult);
  assert.match(elements["peer-call-note"].textContent, /Peer call refused before contact: Cross-origin redirect\/reference blocked/);
  assert.equal(elements["peer-call-button"].hidden, true);
  const out = await page.choosePeerCall({ action: "list_terms" });
  assert.equal(out.ok, false);
  assert.equal(out.reason, expected);
  assert.equal(page.state.status, expected);
  assert.equal(dialogs, 0);
  assert.equal(performs, 0);
});

// ---------------------------------------------------------------- 4. JSON evidence & secret redaction

test("JSON evidence never contains API keys or Bearer tokens (0 occurrences)", async () => {
  const secretKey = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";
  const secretBearer = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
  const googleKey = "AIzaSyA1234567890abcdefghijklmnopqrstuv";
  const primer = await primerResult();
  const record = PeerCall.record({
    status: "verified",
    action: "quote_plan",
    observation: `quote_plan returned Authorization: Bearer ${secretBearer} in 12 ms.`,
    business_result: {
      status: "over_budget",
      label: "Plan · Over budget",
      summary: `A is ¥1,237 over budget api_key=${secretKey} Bearer ${secretBearer}`,
      over_budget_travelers: [`A is ¥1,237 over budget x-api-key: ${googleKey}`],
      alternatives: [{ kind: "switch_stay", label: `Switch stays · Save ¥14,400 (${secretKey})` }],
      next_action: "Apply one alternative and call the action again.",
    },
    security_log: [{ code: "origin_mismatch", detail: `authorization: Bearer ${secretBearer} x-api-key=${googleKey}`, action: "rejected" }],
    checked_at: "2026-12-19T11:00:00.000Z",
  }, { bridgeUrl: PRIMER_BRIDGE_URL, callerOrigin: CALLER, targetOrigin: PRIMER_ORIGIN });
  const result = AgentLensAudit.withPeerCall(primer, record);
  const evidence = LensReport.evidence(result);
  const json = LensReport.json(result);
  const markdown = LensReport.markdown(result);

  for (const [name, text] of [["evidence", JSON.stringify(evidence)], ["json", json], ["markdown", markdown]]) {
    assert.equal(text.includes(secretKey), false, `${name} leaked an API key`);
    assert.equal(text.includes(secretBearer), false, `${name} leaked a Bearer token`);
    assert.equal(text.includes(googleKey), false, `${name} leaked a Google key`);
    assert.equal(/Bearer\s+eyJ/.test(text), false, `${name} leaked a Bearer header`);
    assert.match(text, /\[REDACTED/);
  }
  const parsed = JSON.parse(json);
  // The non-secret evidence is still there.
  assert.equal(parsed.action, "quote_plan");
  assert.equal(parsed.execution_status, "succeeded");
  assert.equal(parsed.business_result.label, "Plan · Over budget");
  assert.equal(parsed.verification_scope.peer_call.security_log[0].code, "origin_mismatch");

  // Object keys that name credentials are redacted too.
  const sanitized = LensReport.sanitize({
    authorization: `Bearer ${secretBearer}`,
    headers: { "x-api-key": googleKey, "content-type": "application/json" },
    api_key: secretKey,
    note: "kept",
  });
  assert.equal(sanitized.authorization, "[REDACTED]");
  assert.equal(sanitized.headers["x-api-key"], "[REDACTED]");
  assert.equal(sanitized.headers["content-type"], "application/json");
  assert.equal(sanitized.api_key, "[REDACTED]");
  assert.equal(sanitized.note, "kept");
});

test("PeerCall.record accepts only the four allowlisted action arguments", () => {
  const picked = PeerCall.pickArgs({
    scenarioId: "tokyo-osaka",
    stayId: "shin-imamiya-inn",
    splitMode: "equal",
    transitId: "nozomi-205",
    authorization: "Bearer secret-token-123456789",
    extra: "ignored",
  });
  assert.deepEqual(picked, {
    scenarioId: "tokyo-osaka",
    stayId: "shin-imamiya-inn",
    splitMode: "equal",
    transitId: "nozomi-205",
  });
});
