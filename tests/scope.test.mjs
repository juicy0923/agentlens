// Node tests for the v2 verification-scope, honest verdict, peer-call and
// approval-refusal behaviour. Run from the site folder:
//   node --test "tests/*.test.mjs"
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { AgentLensAudit } from "../js/audit.js";
import { LensGraph } from "../js/graph.js";
import { LensReport } from "../js/report.js";
import { COMPLIANT_SAMPLE, SAMPLE_MANIFEST, SAMPLE_TRANSPORT } from "../js/samples.js";
import { LensPage } from "../js/app.js";
import { PeerBridgeClient, PeerCall, testPeerCall } from "../js/peer-call.js";
import { registerActions } from "../site-actions.js";
import { AssistantMount } from "../site.js";

const CALLER = "https://juicy0923.github.io";
const PRIMER_URL = "https://endpoint-primer.pages.dev/";
const PRIMER_MANIFEST_URL = "https://endpoint-primer.pages.dev/agent-manifest.json";
const PRIMER_NETWORK_URL = "https://endpoint-primer.pages.dev/endpoint_primer.network.json";
const PRIMER_BRIDGE_URL = "https://endpoint-primer.pages.dev/bridge/action-bridge.html";
const SPLIT_CF_URL = "https://splittrip-open-agentic.pages.dev/";
const SPLIT_CF_ORIGIN = "https://splittrip-open-agentic.pages.dev";
const SPLIT_CF_BRIDGE_URL = `${SPLIT_CF_ORIGIN}/bridge/action-bridge.html`;
const SPLIT_CF_ARGS = {
  scenarioId: "tokyo_osaka_split",
  transitId: "nozomi_205",
  stayId: "namba_river_hotel",
  splitMode: "equal",
};

async function readJson(relative) {
  return JSON.parse(await readFile(new URL(relative, import.meta.url), "utf8"));
}

/** Audit the SplitTrip-style mock files as a live probe of the Cloudflare Pages origin. */
async function splitCloudflareResult() {
  const manifest = await readJson("./fixtures/splittrip_mock/agent-manifest.json");
  const network = await readJson("./fixtures/splittrip_mock/splittrip_mock.network.json");
  return AgentLensAudit.audit({
    network,
    manifest,
    transport: { https: true, cors: true, note: "Cross-origin read from AgentLens succeeded, so other origins can read it." },
    source: {
      kind: "probe",
      label: "splittrip-open-agentic.pages.dev · splittrip_mock",
      url: SPLIT_CF_URL,
      manifestUrl: `${SPLIT_CF_ORIGIN}/agent-manifest.json`,
      networkUrl: `${SPLIT_CF_ORIGIN}/splittrip_mock.network.json`,
      callerOrigin: CALLER,
    },
  });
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

/** Audit this site's own published files as the same-origin self audit does. */
async function selfResult() {
  const manifest = await readJson("../agent-manifest.json");
  const network = await readJson("../agentlens.network.json");
  return AgentLensAudit.audit({
    network,
    manifest,
    transport: { https: true, cors: null, note: "Same-origin read: CORS was not exercised." },
    source: {
      kind: "self",
      label: "AgentLens (this site)",
      url: "https://juicy0923.github.io/agentlens/",
      manifestUrl: "https://juicy0923.github.io/agentlens/agent-manifest.json",
      networkUrl: "https://juicy0923.github.io/agentlens/agentlens.network.json",
      callerOrigin: CALLER,
    },
  });
}

/** A page object with just enough stubs to test button flows without a DOM. */
function stubPage() {
  const page = Object.create(LensPage.prototype);
  const inputs = { "url-input": { value: "https://endpoint-primer.pages.dev/" } };
  page.state = {
    targetId: "agentlens",
    busy: false,
    lastResult: null,
    lastError: null,
    lastProbe: null,
    exports: [],
    selectedNode: null,
    status: "",
    statusKind: "info",
  };
  page.doc = {
    baseURI: "https://juicy0923.github.io/agentlens/",
    location: { origin: CALLER, href: "https://juicy0923.github.io/agentlens/", protocol: "https:" },
    getElementById: (id) => inputs[id] || null,
  };
  page.byId = (id) => inputs[id] || null;
  page.setStatus = (text, kind = "info") => {
    page.state.status = text;
    page.state.statusKind = kind;
  };
  return page;
}

test("Endpoint Primer live fixture: 95/A+ with one GR1 warning and an honest verdict", async () => {
  const result = await primerResult();
  assert.equal(result.score, 95);
  assert.equal(result.grade, "A+");
  assert.equal(result.counts.fail, 0);
  assert.equal(result.counts.warn, 1);
  assert.equal(result.counts.unverified, 0);
  assert.match(result.verdict, /^Readable · 1 warning · 0 unverified · peer call not tested\./);
  assert.doesNotMatch(result.verdict, /Conforming and clean/);
  assert.equal(result.verificationScope.manifest.label, "Manifest · Readable");
  assert.equal(result.verificationScope.manifest.path, PRIMER_MANIFEST_URL);
  assert.equal(result.verificationScope.network.label, "Network · Readable");
  assert.equal(result.verificationScope.network.path, PRIMER_NETWORK_URL);
  assert.equal(result.verificationScope.peer_call.label, "Peer call · Not tested");
  assert.equal(result.manifestActions.bridgeUrl, PRIMER_BRIDGE_URL);
  assert.deepEqual(result.manifestActions.agentTools, ["list_terms", "explain_term"]);
  const gr1 = result.findings.find((finding) => finding.id === "GR1");
  assert.equal(gr1.status, "warn");
  assert.equal(gr1.path, "/tools/*/tools");
  assert.match(gr1.observation, /^No grounded tools declared in the network file/);
  assert.doesNotMatch(gr1.observation, /cannot call grounded capabilities/i);
  assert.match(gr1.nextAction, /shared bridge actions|grounded/i);
});

test("a verified peer call updates the badge, verdict and JSON evidence without changing the score", async () => {
  const result = await primerResult();
  const verified = AgentLensAudit.withPeerCall(result, {
    status: "verified",
    action: "list_terms",
    path: PRIMER_BRIDGE_URL,
    checked_at: "2026-12-19T11:00:00.000Z",
    observation: "list_terms returned 12 terms from Endpoint Primer in 180 ms.",
  });
  assert.equal(verified.score, 95);
  assert.equal(verified.verificationScope.peer_call.label, "Peer call · Verified (list_terms)");
  assert.match(verified.verdict, /Readable · 1 warning · 0 unverified · peer call verified/);
  assert.doesNotMatch(verified.verdict, /Conforming and clean/);
  // The original result is not mutated.
  assert.equal(result.verificationScope.peer_call.status, "not_tested");

  const json = JSON.parse(LensReport.json(verified));
  assert.equal(json.caller_origin, CALLER);
  assert.equal(json.target_origin, "https://endpoint-primer.pages.dev");
  assert.equal(json.checked_at, "2026-12-19T11:00:00.000Z");
  assert.equal(json.verification_scope.manifest.status, "readable");
  assert.equal(json.verification_scope.network.status, "readable");
  assert.equal(json.verification_scope.peer_call.status, "verified");
  assert.equal(json.verification_scope.peer_call.rule_id, "PC1");
  assert.equal(json.verification_scope.peer_call.action, "list_terms");
  assert.equal(json.verification_scope.peer_call.path, PRIMER_BRIDGE_URL);
  assert.match(json.verification_scope.peer_call.observation, /12 terms/);
  assert.equal(json.verification_scope.peer_call.label, "Peer call · Verified (list_terms)");
  const gr1 = json.checks.find((check) => check.id === "GR1");
  assert.equal(gr1.status, "warn");
  assert.equal(gr1.path, "/tools/*/tools");
  assert.match(gr1.observation, /^No grounded tools declared in the network file/);
  assert.ok(gr1.next_action);
  const badge = LensGraph.badgeSvg(verified);
  assert.match(badge, /checked 2026-12-19 · warnings: 1 · unverified: 0/);
  assert.match(badge, /peer call: verified/);
});

test("Conforming and clean appears only with zero warnings, zero unverified checks and a verified peer call", async () => {
  const compliant = AgentLensAudit.audit({
    network: COMPLIANT_SAMPLE,
    manifest: SAMPLE_MANIFEST,
    transport: SAMPLE_TRANSPORT.compliant,
    source: { kind: "builtin", label: "Sample · Compliant network" },
  });
  assert.equal(compliant.score, 100);
  assert.equal(compliant.counts.warn, 0);
  assert.equal(compliant.counts.unverified, 0);
  assert.doesNotMatch(compliant.verdict, /Conforming and clean/);
  assert.match(compliant.verdict, /^Checks passed · 0 unverified · peer call not tested\./);
  const clean = AgentLensAudit.withPeerCall(compliant, {
    status: "verified",
    action: "list_terms",
    observation: "list_terms returned 3 terms in 20 ms.",
    checked_at: "2026-12-19T11:00:00.000Z",
  });
  assert.match(clean.verdict, /^Conforming and clean · 0 errors · 0 warnings · 0 unverified · peer call verified\./);
});

test("a self audit with an unverified CORS check never claims Conforming and clean", async () => {
  const self = await selfResult();
  assert.equal(self.counts.fail, 0);
  assert.equal(self.counts.warn, 0);
  assert.equal(self.counts.unverified, 1);
  assert.match(self.verdict, /^Files loaded · 1 unverified · peer call not tested\./);
  assert.doesNotMatch(self.verdict, /Conforming and clean/);
  const failed = AgentLensAudit.withPeerCall(self, { status: "failed", observation: "Peer call failed: the bridge timed out." });
  assert.equal(failed.verificationScope.peer_call.label, "Peer call · Failed");
  assert.match(failed.verdict, /peer call failed/);
  assert.match(LensGraph.badgeSvg(self), new RegExp(`checked ${self.auditedAt.slice(0, 10)} · warnings: 0 · unverified: 1`));
  assert.match(LensGraph.badgeSvg(self), /peer call: not tested/);
  assert.match(LensGraph.badgeSvg(failed), /peer call: failed/);
});

test("verification scope states for self, pasted, blocked and bundled-sample results", async () => {
  const self = await selfResult();
  assert.equal(self.verificationScope.manifest.status, "readable");
  assert.equal(self.verificationScope.network.status, "readable");
  assert.equal(self.verificationScope.peer_call.status, "not_tested");

  const pasted = AgentLensAudit.audit({
    network: COMPLIANT_SAMPLE,
    manifest: null,
    transport: { https: null, cors: null },
    source: { kind: "paste", label: "Pasted .network.json", callerOrigin: CALLER },
  });
  assert.equal(pasted.verificationScope.manifest.label, "Manifest · Unverified");
  assert.equal(pasted.verificationScope.network.label, "Network · Readable");
  assert.equal(pasted.verificationScope.peer_call.label, "Peer call · Not tested");
  // HTTPS, CORS and the manifest are all unverified on a pasted network.
  assert.match(pasted.verdict, /^Files loaded · 3 unverified · peer call not tested\./);

  const blocked = AgentLensAudit.audit({ network: null, source: { kind: "paste", label: "bad" } });
  assert.equal(blocked.verificationScope.network.status, "blocked");
  assert.equal(blocked.verificationScope.network.label, "Network · Blocked");
  assert.match(blocked.verdict, /^Blocked · /);

  const builtin = AgentLensAudit.audit({
    network: COMPLIANT_SAMPLE,
    manifest: SAMPLE_MANIFEST,
    transport: SAMPLE_TRANSPORT.compliant,
    source: { kind: "builtin", label: "Sample · Compliant network" },
  });
  assert.equal(builtin.verificationScope.manifest.label, "Manifest · Unverified");
  assert.equal(builtin.verificationScope.network.label, "Network · Unverified");
});

test("peer-call helpers summarize public results safely and filter bridge messages", () => {
  assert.equal(
    PeerCall.summarize("list_terms", { ok: true, site: "Endpoint Primer", terms: [{ id: "a" }, { id: "b" }] }, 123),
    "list_terms returned 2 terms from Endpoint Primer in 123 ms.",
  );
  const failed = PeerCall.record(
    { status: "failed", observation: "Peer call failed: The peer's action bridge did not answer." },
    { bridgeUrl: PRIMER_BRIDGE_URL, callerOrigin: CALLER, targetOrigin: "https://endpoint-primer.pages.dev" },
  );
  assert.equal(failed.label, "Peer call · Failed");
  assert.equal(failed.path, PRIMER_BRIDGE_URL);
  assert.equal(failed.target_origin, "https://endpoint-primer.pages.dev");
  const verified = PeerCall.record(
    { status: "verified", action: "list_terms", observation: "list_terms returned 2 terms in 12 ms." },
    { bridgeUrl: PRIMER_BRIDGE_URL, callerOrigin: CALLER, targetOrigin: "https://endpoint-primer.pages.dev" },
  );
  assert.equal(verified.label, "Peer call · Verified (list_terms)");
  const source = {};
  const ready = { source, origin: "https://endpoint-primer.pages.dev", data: { protocol: "nsdeploy-actions-v1", type: "ready" } };
  assert.equal(PeerBridgeClient.isReadyMessage(ready, source, "https://endpoint-primer.pages.dev"), true);
  assert.equal(PeerBridgeClient.isReadyMessage(ready, {}, "https://endpoint-primer.pages.dev"), false);
  assert.equal(PeerBridgeClient.isReadyMessage({ ...ready, origin: "https://evil.example" }, source, "https://endpoint-primer.pages.dev"), false);
  assert.equal(PeerBridgeClient.isReadyMessage({ ...ready, data: { protocol: "other", type: "ready" } }, source, "https://endpoint-primer.pages.dev"), false);
});

test("declining a remote probe sends 0 requests to the destination origin", async () => {
  const page = stubPage();
  const dialogs = [];
  let probeCalls = 0;
  page.askConfirm = async (content) => {
    dialogs.push(content);
    return false;
  };
  page.probeRemote = async () => {
    probeCalls += 1;
    return { ok: true };
  };
  let fetchCalls = 0;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    fetchCalls += 1;
    throw new Error("fetch must not be called after a refusal");
  };
  try {
    await page.chooseTarget("endpoint-primer");
    assert.equal(probeCalls, 0);
    assert.equal(fetchCalls, 0);
    assert.equal(dialogs.length, 1);
    assert.match(dialogs[0].sentence, /If you decline, 0 requests are sent to https:\/\/endpoint-primer\.pages\.dev/);
    assert.match(dialogs[0].details["If you decline"], /0 requests to https:\/\/endpoint-primer\.pages\.dev/);
    assert.match(page.state.status, /0 requests were sent to https:\/\/endpoint-primer\.pages\.dev/);

    await page.chooseUrl();
    assert.equal(probeCalls, 0);
    assert.equal(fetchCalls, 0);
    assert.equal(dialogs.length, 2);

    // Approving is what lets the probe run.
    page.askConfirm = async () => true;
    await page.chooseTarget("endpoint-primer");
    assert.equal(probeCalls, 1);
    assert.equal(fetchCalls, 0);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("declining the peer call keeps it Not tested and sends 0 requests", async () => {
  const page = stubPage();
  page.state.lastResult = await primerResult();
  let calls = 0;
  let dialog = null;
  page.askConfirm = async (content) => {
    dialog = content;
    return false;
  };
  page.performPeerCall = async () => {
    calls += 1;
    return { ok: true };
  };
  const out = await page.choosePeerCall();
  assert.equal(calls, 0);
  assert.equal(out.requestsSent, 0);
  assert.equal(out.cancelled, true);
  assert.match(dialog.sentence, /If you decline, 0 requests are sent to https:\/\/endpoint-primer\.pages\.dev/);
  assert.match(dialog.details["If you decline"], /0 requests to https:\/\/endpoint-primer\.pages\.dev/);
  assert.match(page.state.status, /0 requests were sent to https:\/\/endpoint-primer\.pages\.dev/);
  assert.equal(page.state.lastResult.verificationScope.peer_call.status, "not_tested");
});

test("peer call is offered only for a cross-origin live probe with an action bridge", async () => {
  const page = stubPage();
  const primer = await primerResult();
  assert.ok(page.peerCallTarget(primer));
  assert.equal(page.peerCallTarget(primer).bridgeUrl, PRIMER_BRIDGE_URL);

  const self = await selfResult();
  assert.equal(page.peerCallTarget(self), null);
  const sameOriginProbe = {
    ...primer,
    source: { ...primer.source, kind: "probe" },
    callerOrigin: "https://endpoint-primer.pages.dev",
    targetOrigin: "https://endpoint-primer.pages.dev",
  };
  assert.equal(page.peerCallTarget(sameOriginProbe), null);

  page.state.lastResult = self;
  const refused = await page.callPeerAction({});
  assert.equal(refused.ok, false);
  assert.match(refused.reason, /Endpoint Primer|same origin/i);

  const details = page.peerCallDetails({ action: "list_terms" });
  assert.match(details.refusal, /same origin/i);
});

test("site actions register call_peer_action as irreversible and the dialogs say 0 requests on decline", async () => {
  const definitions = [];
  await registerActions({ register: (definition) => definitions.push(definition) });
  const names = definitions.map((definition) => definition.name);
  for (const name of ["get_lens_state", "inspect_agent_network", "explain_topology", "probe_remote_target", "call_peer_action", "export_audit_report"]) {
    assert.ok(names.includes(name), `missing site action ${name}`);
  }
  const peerAction = definitions.find((definition) => definition.name === "call_peer_action");
  assert.equal(peerAction.effect, "irreversible");
  assert.match(peerAction.description, /0 requests/);
  assert.ok(AssistantMount.DIALOGS.call_peer_action);
  assert.match(AssistantMount.DIALOGS.call_peer_action.sentence, /0 requests/);
  assert.match(AssistantMount.DIALOGS.probe_remote_target.sentence, /0 requests/);

  const page = stubPage();
  const details = page.probeDetails({ url: PRIMER_URL });
  assert.match(details["If you decline"], /0 requests to https:\/\/endpoint-primer\.pages\.dev/);
});

test("approved-origin guard blocks a manifest network URL on another origin and sets redirect: error", async () => {
  const page = stubPage();
  page.render = () => {};
  let fetchCount = 0;
  let fetchCall = null;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (url, options) => {
    fetchCount += 1;
    fetchCall = { url: String(url), options };
    return {
      ok: true,
      status: 200,
      json: async () => ({
        networks: [{ name: "endpoint_primer", front_man: "guide", hocon: "https://evil.example/evil.network.json" }],
      }),
    };
  };
  try {
    const out = await page.probeRemote(PRIMER_URL);
    assert.equal(out.ok, false);
    assert.equal(out.reason, "Cross-origin redirect/reference blocked: expected https://endpoint-primer.pages.dev, got https://evil.example");
    assert.equal(fetchCount, 1);
    assert.equal(fetchCall.url, PRIMER_MANIFEST_URL);
    assert.equal(fetchCall.options.redirect, "error");
    assert.equal(page.state.status, out.reason);
    assert.equal(page.state.lastProbe.manifest.status, "readable");
    assert.equal(page.state.lastProbe.network.status, "blocked");
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("approved-origin guard blocks a bridge URL on another origin before dialog or frame", async () => {
  const page = stubPage();
  const primer = await primerResult();
  page.state.lastResult = {
    ...primer,
    manifestActions: {
      ...primer.manifestActions,
      bridgeUrl: "https://evil.example/bridge/action-bridge.html",
    },
  };
  let dialogs = 0;
  let performs = 0;
  page.askConfirm = async () => { dialogs += 1; return true; };
  page.performPeerCall = async () => { performs += 1; return { ok: true }; };
  const expected = "Cross-origin redirect/reference blocked: expected https://endpoint-primer.pages.dev, got https://evil.example";
  assert.equal(page.peerCallDetails({ action: "list_terms" }).refusal, expected);
  const out = await page.choosePeerCall({ action: "list_terms" });
  assert.equal(out.ok, false);
  assert.equal(out.reason, expected);
  assert.equal(dialogs, 0);
  assert.equal(performs, 0);
  assert.equal(page.state.status, expected);

  // Defense in depth: testPeerCall never creates a hidden frame for the mismatched bridge.
  let elements = 0;
  const outcome = await testPeerCall({
    bridgeUrl: "https://evil.example/bridge/action-bridge.html",
    action: "list_terms",
    callerOrigin: CALLER,
    targetOrigin: "https://endpoint-primer.pages.dev",
    doc: {
      createElement() { elements += 1; return {}; },
      body: { append() {} },
    },
    win: {},
  });
  assert.equal(outcome.status, "failed");
  assert.match(outcome.observation, /Cross-origin redirect\/reference blocked: expected https:\/\/endpoint-primer\.pages\.dev, got https:\/\/evil\.example/);
  assert.equal(elements, 0);
});

test("peer call fixes the action name shown in the approval dialog and passes it to execution", async () => {
  const page = stubPage();
  page.state.lastResult = await primerResult();
  const seen = [];
  page.askConfirm = async (content) => {
    seen.push({ kind: "dialog", content });
    return true;
  };
  page.performPeerCall = async (peer, args, approvedAction) => {
    seen.push({ kind: "perform", peer, args, approvedAction });
    return { ok: true, peerCall: { status: "verified", action: approvedAction } };
  };

  await page.choosePeerCall();
  const dialog = seen.find((entry) => entry.kind === "dialog").content;
  assert.match(dialog.details.Action, /^list_terms — read-only/);
  const performed = seen.find((entry) => entry.kind === "perform");
  assert.equal(performed.args.action, "list_terms");
  assert.equal(performed.approvedAction, "list_terms");

  seen.length = 0;
  await page.choosePeerCall({ action: "explain_term" });
  const dialog2 = seen.find((entry) => entry.kind === "dialog").content;
  assert.match(dialog2.details.Action, /^explain_term — read-only/);
  const performed2 = seen.find((entry) => entry.kind === "perform");
  assert.equal(performed2.args.action, "explain_term");
  assert.equal(performed2.approvedAction, "explain_term");

  seen.length = 0;
  const out = await page.callPeerAction({});
  const performed3 = seen.find((entry) => entry.kind === "perform");
  assert.equal(performed3.args.action, "list_terms");
  assert.equal(performed3.approvedAction, "list_terms");
  assert.equal(out.calledAction, "list_terms");
});

test("SplitTrip · Cloudflare Pages one-click card presets quote_plan with the real Tokyo–Osaka arguments", async () => {
  const page = stubPage();
  const result = await splitCloudflareResult();
  assert.equal(result.manifestActions.bridgeUrl, SPLIT_CF_BRIDGE_URL);
  assert.deepEqual(result.manifestActions.agentTools, ["quote_plan"]);
  page.state.lastResult = result;
  assert.deepEqual(page.peerCallPreset(result), { action: "quote_plan", args: SPLIT_CF_ARGS });

  // The confirmation dialog shows the exact preset action and arguments.
  const details = page.peerCallDetails({});
  assert.match(details.Action, /^quote_plan — read-only/);
  assert.deepEqual(JSON.parse(details["Action arguments"]), SPLIT_CF_ARGS);
  assert.equal(details["Target origin"], SPLIT_CF_ORIGIN);
  assert.equal(details["Bridge URL"], SPLIT_CF_BRIDGE_URL);

  const seen = [];
  page.askConfirm = async (content) => {
    seen.push({ kind: "dialog", content });
    return true;
  };
  page.performPeerCall = async (peer, args, approvedAction, approvedArgs) => {
    seen.push({ kind: "perform", peer, args, approvedAction, approvedArgs });
    return { ok: true, peerCall: { status: "verified", action: approvedAction } };
  };

  // No-argument call (the page button) uses the card preset.
  await page.choosePeerCall();
  const dialog = seen.find((entry) => entry.kind === "dialog").content;
  assert.match(dialog.details.Action, /^quote_plan — read-only/);
  assert.deepEqual(JSON.parse(dialog.details["Action arguments"]), SPLIT_CF_ARGS);
  const performed = seen.find((entry) => entry.kind === "perform");
  assert.equal(performed.approvedAction, "quote_plan");
  assert.deepEqual(performed.approvedArgs, SPLIT_CF_ARGS);

  // An explicit alternative stay overrides only that field; the read-only action stays quote_plan.
  seen.length = 0;
  await page.choosePeerCall({ action: "quote_plan", stayId: "shinsekai_guesthouse" });
  const alt = seen.find((entry) => entry.kind === "perform");
  assert.equal(alt.approvedAction, "quote_plan");
  assert.deepEqual(alt.approvedArgs, { ...SPLIT_CF_ARGS, stayId: "shinsekai_guesthouse" });

  // A different named action keeps its own arguments instead of borrowing quote_plan's.
  seen.length = 0;
  page.state.lastResult = {
    ...result,
    manifestActions: { ...result.manifestActions, agentTools: ["quote_plan", "explain_term"] },
  };
  await page.choosePeerCall({ action: "explain_term" });
  const other = seen.find((entry) => entry.kind === "perform");
  assert.equal(other.approvedAction, "explain_term");
  assert.deepEqual(other.approvedArgs, {});
  page.state.lastResult = result;

  // The assistant path (call_peer_action) with no arguments also uses the preset.
  seen.length = 0;
  const out = await page.callPeerAction({});
  const viaAction = seen.find((entry) => entry.kind === "perform");
  assert.equal(viaAction.approvedAction, "quote_plan");
  assert.deepEqual(viaAction.approvedArgs, SPLIT_CF_ARGS);
  assert.equal(out.calledAction, "quote_plan");
});

test("SplitTrip · Cloudflare Pages card click probes, then offers the preset read-only quote_plan call", async () => {
  const page = stubPage();
  page.render = () => {};
  const result = await splitCloudflareResult();
  const seen = [];
  let approveCall = false;
  page.askConfirm = async (content) => {
    seen.push({ kind: "dialog", content });
    if (seen.filter((entry) => entry.kind === "dialog").length === 1) return true;
    return approveCall;
  };
  page.probeRemote = async (url) => {
    seen.push({ kind: "probe", url });
    page.state.lastResult = result;
    return { ok: true, result };
  };
  page.performPeerCall = async (peer, args, approvedAction, approvedArgs) => {
    seen.push({ kind: "perform", peer, approvedAction, approvedArgs });
    return { ok: true, peerCall: { status: "verified", action: approvedAction } };
  };

  // Declining the second confirmation runs the probe but performs no peer call.
  await page.chooseTarget("splittrip-cloudflare");
  assert.equal(seen[0].kind, "dialog");
  assert.equal(seen[0].content.details["Destination origin"], SPLIT_CF_ORIGIN);
  assert.match(seen[0].content.details["Next step"], /read-only quote_plan action/);
  assert.deepEqual(seen[1], { kind: "probe", url: SPLIT_CF_URL });
  assert.equal(seen[2].kind, "dialog");
  assert.match(seen[2].content.details.Action, /^quote_plan — read-only/);
  assert.deepEqual(JSON.parse(seen[2].content.details["Action arguments"]), SPLIT_CF_ARGS);
  assert.equal(seen.filter((entry) => entry.kind === "perform").length, 0);
  assert.match(page.state.status, /0 requests were sent/);

  // Approving both confirmations: one click on the card reaches the live cross-origin quote_plan call.
  seen.length = 0;
  approveCall = true;
  await page.chooseTarget("splittrip-cloudflare");
  assert.deepEqual(seen.map((entry) => entry.kind), ["dialog", "probe", "dialog", "perform"]);
  const performed = seen[3];
  assert.equal(performed.approvedAction, "quote_plan");
  assert.deepEqual(performed.approvedArgs, SPLIT_CF_ARGS);
  assert.equal(performed.peer.bridgeUrl, SPLIT_CF_BRIDGE_URL);

  // The Endpoint Primer card keeps its old list_terms flow without a preset.
  seen.length = 0;
  page.state.lastResult = await primerResult();
  await page.choosePeerCall();
  const primer = seen.find((entry) => entry.kind === "perform");
  assert.equal(primer.approvedAction, "list_terms");
  assert.deepEqual(primer.approvedArgs, {});
});
