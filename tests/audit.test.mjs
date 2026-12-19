// Node tests for the audit engine and report builder.
// Run from the site folder: node --test "tests/*.test.mjs"
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { AgentLensAudit } from "../js/audit.js";
import { LensGraph } from "../js/graph.js";
import { LensReport } from "../js/report.js";
import { COMPLIANT_SAMPLE, DEMO_TARGETS, FLAWED_SAMPLE, SAMPLE_MANIFEST, SAMPLE_MANIFEST_FLAWED, SAMPLE_TRANSPORT, peerCallPresetForOrigin } from "../js/samples.js";

test("compliant sample scores an A+ with no errors or warnings", () => {
  const result = AgentLensAudit.audit({
    network: COMPLIANT_SAMPLE,
    manifest: SAMPLE_MANIFEST,
    transport: SAMPLE_TRANSPORT.compliant,
    source: { kind: "builtin", label: "compliant" },
  });
  assert.equal(result.score, 100);
  assert.equal(result.grade, "A+");
  assert.equal(result.counts.fail, 0);
  assert.equal(result.counts.warn, 0);
  assert.deepEqual(result.topology.cycles, []);
  assert.ok(result.topology.nodes.some((node) => node.kind === "mcp"));
  assert.ok(result.topology.nodes.some((node) => node.kind === "peer"));
});

test("flawed sample fails the risky checks and earns an F", () => {
  const result = AgentLensAudit.audit({
    network: FLAWED_SAMPLE,
    manifest: SAMPLE_MANIFEST_FLAWED,
    transport: SAMPLE_TRANSPORT.flawed,
    source: { kind: "builtin", label: "flawed" },
  });
  assert.equal(result.grade, "F");
  assert.ok(result.score < 58);
  const failed = result.checks.filter((check) => check.status === "fail").map((check) => check.id);
  for (const id of ["ST4", "ST5", "TR2", "SF1", "SF2", "SF3", "PV1"]) {
    assert.ok(failed.includes(id), `expected ${id} to fail`);
  }
  assert.equal(result.topology.cycles.length, 1);
  assert.ok(result.topology.cycles[0].includes("ops_coordinator"));
});

test("unverified transport checks do not deduct", () => {
  const result = AgentLensAudit.audit({
    network: COMPLIANT_SAMPLE,
    manifest: null,
    transport: { https: null, cors: null },
    source: { kind: "paste", label: "pasted" },
  });
  assert.equal(result.score, 100);
  assert.ok(result.checks.some((check) => check.id === "TR2" && check.status === "unverified"));
});

test("garbage input is refused gracefully, never thrown", () => {
  for (const network of [null, 42, [], "text", {}]) {
    const result = AgentLensAudit.audit({ network, source: { kind: "paste", label: "bad" } });
    assert.equal(result.ok, true);
    assert.equal(result.grade, "F");
    assert.equal(result.topology.nodes.length, 0);
  }
});

test("API-key-looking text in a network is reported without repeating the secret", () => {
  const network = {
    metadata: { description: "leak sample" },
    tools: [
      {
        name: "guide",
        function: { description: "test" },
        instructions: "Use the service.",
        tools: ["website_lookup"],
        args: { header: "x-api-key: sk-proj-abcdefghijklmnopqrstuvwxyz0123456789" },
      },
    ],
  };
  const result = AgentLensAudit.audit({ network, transport: { https: true, cors: true }, source: { kind: "paste", label: "leak" } });
  const secret = result.checks.find((check) => check.id === "PV2");
  assert.equal(secret.status, "fail");
  assert.ok(!secret.detail.includes("abcdefghijklmnop"));
});

test("this site's own published network scores A+ on its static checks", async () => {
  const network = JSON.parse(await readFile(new URL("../agentlens.network.json", import.meta.url), "utf8"));
  const manifest = JSON.parse(await readFile(new URL("../agent-manifest.json", import.meta.url), "utf8"));
  const result = AgentLensAudit.audit({
    network,
    manifest,
    transport: { https: true, cors: null, note: "same-origin" },
    source: { kind: "self", label: "AgentLens (this site)" },
  });
  assert.equal(result.counts.fail, 0);
  assert.equal(result.counts.warn, 0);
  assert.equal(result.grade, "A+");
  assert.equal(result.network.frontAgent, "lens_coordinator");
  assert.equal(result.network.agentCount, 4);
  assert.equal(result.network.actions.length, 6);
  assert.equal(result.verificationScope.manifest.label, "Manifest · Readable");
  assert.equal(result.verificationScope.network.label, "Network · Readable");
  assert.equal(result.verificationScope.peer_call.label, "Peer call · Not tested");
  assert.doesNotMatch(result.verdict, /Conforming and clean/);
  assert.match(result.verdict, /Files loaded · 1 unverified · peer call not tested/);
});

test("reports and badges are generated from a result", () => {
  const result = AgentLensAudit.audit({
    network: FLAWED_SAMPLE,
    manifest: SAMPLE_MANIFEST_FLAWED,
    transport: SAMPLE_TRANSPORT.flawed,
    source: { kind: "builtin", label: "Sample · Flawed network" },
  });
  const markdown = LensReport.markdown(result);
  assert.match(markdown, /# AgentLens Audit Report/);
  assert.match(markdown, /grade \*\*F\*\*/);
  const json = LensReport.json(result);
  assert.match(json, /"generator": "agentlens"/);
  assert.match(json, /"caller_origin"/);
  assert.match(json, /"target_origin"/);
  assert.match(json, /"checked_at"/);
  assert.match(json, /"verification_scope"/);
  const parsed = JSON.parse(json);
  assert.ok(parsed.verification_scope.manifest.status);
  assert.ok(parsed.verification_scope.network.status);
  assert.ok(parsed.verification_scope.peer_call.status);
  for (const check of parsed.checks) {
    assert.ok(typeof check.id === "string" && check.id.length > 0);
    assert.ok(["fail", "warn", "unverified", "pass"].includes(check.status));
    assert.ok(typeof check.path === "string" && check.path.length > 0, `missing path on ${check.id}`);
    assert.ok(typeof check.next_action === "string" && check.next_action.length > 0, `missing next_action on ${check.id}`);
  }
  const badge = LensGraph.badgeSvg(result);
  assert.match(badge, /aria-label="AgentLens Trust Score: \d+\/100 \(F\) · checked \d{4}-\d{2}-\d{2} · warnings: \d+ · unverified: \d+ · peer call: not tested"/);
  assert.match(badge, /checked \d{4}-\d{2}-\d{2} · warnings: 5 · unverified: 0/);
  assert.match(LensReport.filename(result, "json"), /^agentlens-report-field-ops-sample-\d{8}-\d{4}\.json$/);
});

test("demo targets include Endpoint Primer as the featured cross-origin peer and mark SplitTrip same-origin", () => {
  const ids = DEMO_TARGETS.map((target) => target.id);
  for (const id of ["agentlens", "endpoint-primer", "compliant", "flawed", "splittrip", "agentlens-live"]) {
    assert.ok(ids.includes(id), `missing ${id}`);
  }
  const primer = DEMO_TARGETS.find((target) => target.id === "endpoint-primer");
  assert.equal(primer.url, "https://endpoint-primer.pages.dev/");
  assert.equal(primer.relationship, "cross-origin");
  assert.equal(primer.featured, true);
  assert.equal(primer.kind, "url");
  const split = DEMO_TARGETS.find((target) => target.id === "splittrip");
  assert.equal(split.relationship, "same-origin");
  assert.match(split.description, /same origin/i);
  assert.ok(ids.indexOf("endpoint-primer") < ids.indexOf("splittrip"));
});

test("SplitTrip · Cloudflare Pages is a built-in cross-origin one-click quote_plan card with the real sample arguments", () => {
  const ids = DEMO_TARGETS.map((target) => target.id);
  const card = DEMO_TARGETS.find((target) => target.id === "splittrip-cloudflare");
  assert.ok(card, "missing splittrip-cloudflare target card");
  assert.match(card.label, /SplitTrip · Cloudflare Pages/);
  assert.equal(card.kind, "url");
  assert.equal(card.url, "https://splittrip-open-agentic.pages.dev/");
  assert.equal(card.relationship, "cross-origin");
  assert.equal(card.featured, true);
  assert.equal(card.peerCall.action, "quote_plan");
  assert.deepEqual(card.peerCall.args, {
    scenarioId: "tokyo_osaka_split",
    transitId: "nozomi_205",
    stayId: "namba_river_hotel",
    splitMode: "equal",
  });
  assert.ok(ids.indexOf("endpoint-primer") < ids.indexOf("splittrip-cloudflare"), "sits after Endpoint Primer");
  assert.ok(ids.indexOf("splittrip-cloudflare") < ids.indexOf("splittrip"), "sits next to the same-origin SplitTrip card");
  // The Endpoint Primer cross-origin card stays as it was.
  const primer = DEMO_TARGETS.find((target) => target.id === "endpoint-primer");
  assert.equal(primer.url, "https://endpoint-primer.pages.dev/");
  assert.equal(primer.featured, true);
  assert.equal(primer.peerCall, undefined);
  // Preset lookup is keyed by the probed origin only.
  assert.deepEqual(peerCallPresetForOrigin("https://splittrip-open-agentic.pages.dev"), card.peerCall);
  assert.equal(peerCallPresetForOrigin("https://endpoint-primer.pages.dev"), null);
  assert.equal(peerCallPresetForOrigin("https://juicy0923.github.io"), null);
});

test("every finding carries a path, observation and one-line next action", () => {
  const result = AgentLensAudit.audit({
    network: FLAWED_SAMPLE,
    manifest: SAMPLE_MANIFEST_FLAWED,
    transport: SAMPLE_TRANSPORT.flawed,
    source: { kind: "builtin", label: "Sample · Flawed network" },
  });
  for (const finding of result.findings) {
    assert.ok(finding.path, `missing path on ${finding.id}`);
    assert.ok(finding.observation, `missing observation on ${finding.id}`);
    assert.ok(finding.nextAction, `missing nextAction on ${finding.id}`);
  }
  const injection = result.findings.find((finding) => finding.id === "SF1");
  assert.match(injection.path, /^\/tools\/\d+\/instructions$/);
  const privacy = result.findings.find((finding) => finding.id === "PV1");
  assert.match(privacy.path, /^\/tools\/\d+\/allow\/.+sly_data$/);
  const markdown = LensReport.markdown(result);
  assert.match(markdown, /\*\*Path:\*\* `/);
  assert.match(markdown, /\*\*Next action:\*\*/);
  assert.match(markdown, /Verification scope/);
});

test("this site publishes the lead question and the guest-facing site actions", async () => {
  const manifest = JSON.parse(await readFile(new URL("../agent-manifest.json", import.meta.url), "utf8"));
  const network = JSON.parse(await readFile(new URL("../agentlens.network.json", import.meta.url), "utf8"));
  assert.equal(manifest.networks[0].sample_queries[0], "What would stop me from connecting this peer?");
  assert.equal(network.metadata.sample_queries[0], "What would stop me from connecting this peer?");
  assert.ok(manifest.actions.agentTools.includes("call_peer_action"));
  assert.ok(network.tools.some((tool) => tool.name === "website_call_peer_action" && tool.toolbox === "website_call_peer_action"));
  const coordinator = network.tools.find((tool) => tool.name === "lens_coordinator");
  assert.ok(coordinator.tools.includes("website_call_peer_action"));
});
