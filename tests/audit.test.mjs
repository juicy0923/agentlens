// Node tests for the audit engine and report builder.
// Run from the site folder: node --test "tests/*.test.mjs"
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { AgentLensAudit } from "../js/audit.js";
import { LensGraph } from "../js/graph.js";
import { LensReport } from "../js/report.js";
import { COMPLIANT_SAMPLE, DEMO_TARGETS, FLAWED_SAMPLE, SAMPLE_MANIFEST, SAMPLE_MANIFEST_FLAWED, SAMPLE_TRANSPORT } from "../js/samples.js";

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
  assert.equal(result.network.actions.length, 5);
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
  assert.match(LensReport.json(result), /"generator": "agentlens"/);
  assert.match(LensGraph.badgeSvg(result), /aria-label="AgentLens Trust Score: \d+\/100 \(F\)"/);
  assert.match(LensReport.filename(result, "json"), /^agentlens-report-field-ops-sample-\d{8}-\d{4}\.json$/);
});

test("demo targets include this site, both samples and the live URLs", () => {
  const ids = DEMO_TARGETS.map((target) => target.id);
  for (const id of ["agentlens", "compliant", "flawed", "splittrip", "agentlens-live"]) {
    assert.ok(ids.includes(id), `missing ${id}`);
  }
});
