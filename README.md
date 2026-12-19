# AgentLens — See what your browser can verify before you connect to an Open Agentic Web peer

AgentLens is a community tool for the open agentic web: point it at any **Open Agentic Website**, or paste a `.network.json`, and it shows the **verification scope first** — `Manifest · Readable / Unverified / Blocked`, `Network · Readable / Unverified / Blocked`, `Peer call · Not tested / Verified / Refused / Failed` — then audits the published agent network against the Worldwide Agentic Web MVP profile (Profile 0.3), draws an interactive topology diagram, and gives a **0–100 static Trust & Spec Score with a letter grade (A+ to F)** — plus an evidence report and a Trust Badge that carries the check date, unverified count and peer-call state.

The verdict never says “Conforming and clean” while any warning or unverified check remains, or before a read-only peer call has actually run. Every finding card shows the **exact URL or JSON path**, the **observation**, and **one next action**. A peer call is shown in two separate layers: the **bridge layer** (`Bridge call · Verified (quote_plan)` / `Refused` / `Failed`) and the **business layer** (`Plan · Over budget` → `Plan · Ready to lock`). A verified bridge call never raises the static score.

AgentLens is also **itself a conforming Open Agentic Website**:

- `agent-manifest.json` — public manifest with one network, `agentlens`, front agent `lens_coordinator`
- `agentlens.network.json` — the resolved Neuro SAN network (built from `agentlens.hocon`)
- `runtime/` — the browser runtime that runs the network in the visitor's browser on the visitor's own LLM key
- a chat interface (section “Ask the AgentLens assistant”) and ⚙ AI model settings (BYOK)

- **Live site:** https://juicy0923.github.io/agentlens/
- **Network URL:** https://juicy0923.github.io/agentlens/agentlens
- **Repository:** https://github.com/juicy0923/agentlens
- **Live cross-origin SplitTrip peer (Cloudflare Pages, a separate HTTPS origin):** https://splittrip-open-agentic.pages.dev/ — probed from this site and called through its read-only `quote_plan` bridge on 2026-12-19 (see *Live dual-HTTPS-origin check* below)

## What it does

1. **Choose a target** — this site; **Endpoint Primer · Cross-origin peer (live)** at `https://endpoint-primer.pages.dev/` (a featured representative target, a real different origin); **SplitTrip · Cloudflare Pages · Cross-origin peer (live)** at `https://splittrip-open-agentic.pages.dev/` (a second featured cross-origin target whose one-click card presets the read-only `quote_plan` call with the real Tokyo–Osaka sample: `scenarioId: "tokyo_osaka_split"`, `transitId: "nozomi_205"`, `stayId: "namba_river_hotel"`, `splitMode: "equal"`); SplitTrip on GitHub Pages and AgentLens’s own public URL marked honestly as **same origin** (their CORS stays unverified); two built-in samples (one compliant, one deliberately flawed); any public URL you approve; or a pasted `.network.json`.
2. **Verification scope, then score** — three badges above the score ring name what the browser actually verified. Below them, 17 weighted static checks in five categories (see below), an honest verdict, and finding cards with path, observation and next action.
3. **Peer call (rule PC1, outside the static score)** — after approval, AgentLens opens a live cross-origin peer’s own action bridge in a hidden frame and calls one shared read-only action (for Endpoint Primer: `list_terms`; for a SplitTrip-style peer: `quote_plan` with `scenarioId` and optional `transitId`, `stayId`, `splitMode`). The **SplitTrip · Cloudflare Pages** target card is a one-click `quote_plan` card: one click on the card asks for the probe, then a second confirmation asks for the read-only `quote_plan` call with the preset arguments (`tokyo_osaka_split`, `nozomi_205`, `namba_river_hotel`, `equal`); the peer-call button repeats the same preset and an explicit argument such as an alternative `stayId` overrides just that field. Every bridge `message` is checked strictly: `event.source === iframe.contentWindow`, `event.origin === approvedOrigin`, and `data.requestId === currentRequestId`. A mismatch is ignored or rejected at once (fail closed) and written to the security log — it is never shown as Verified. The bridge layer and the business layer are displayed side by side: for example `Bridge call · Verified (quote_plan)` and `Plan · Over budget` (`A is ¥1,237 over budget`, with the two alternatives) at the same time; re-querying with an alternative can update the business result to `Plan · Ready to lock`. `Verified` appears only when the approved read-only action returned a valid result; an action the peer refuses shows `Bridge call · Refused`. The static score never changes.
4. **Agent topology** — an accessible SVG diagram of agents, peer networks, MCP servers, site actions and tools, with call cycles highlighted. Select any node to see its role, description and an instructions excerpt.
5. **Export** — Markdown or JSON evidence report (asks for your approval first) and a copyable Trust Badge SVG with the check date and `unverified: N`. The JSON report adds `action`, `execution_status` and `business_result` to `caller_origin`, `target_origin`, `checked_at`, `verification_scope` and `checks`, and sanitizes every field: API keys, Bearer tokens and auth headers are replaced with `[REDACTED]` and never appear in a report or evidence object.
6. **Ask the AgentLens assistant** — the site’s own agent network answers in the visitor’s browser, on the visitor’s key. The lead question is **“What would stop me from connecting this peer?”**

## The agent network

| Agent | Role | Website tools (`website_*`) |
| --- | --- | --- |
| `lens_coordinator` (front agent) | Talks to the visitor, reads page state, coordinates specialists, asks approval before a remote probe and before one read-only peer call | `get_lens_state`, `probe_remote_target`, `call_peer_action` |
| `spec_auditor` | Runs the static trust & spec audit and returns findings and score | `get_lens_state`, `inspect_agent_network` |
| `graph_explainer` | Explains the topology: nodes, roles, edges, external origins, cycles | `get_lens_state`, `explain_topology` |
| `report_publisher` | Exports the audit report after the visitor confirms | `get_lens_state`, `export_audit_report` |

All six site actions are registered by `site-actions.js`, which wraps the page object (`App.page` in `js/app.js`). The dashboard buttons and the assistant call the same functions.

### Human-in-the-loop

Three actions are marked `irreversible` and always open a confirmation dialog that shows the destination and the exact arguments before anything runs; declining sends **0 requests** to the destination origin and changes nothing:

- `probe_remote_target` — contacting another origin to read its `agent-manifest.json` and network file (a plain `GET`, credentials omitted, `redirect: "error"`)
- `call_peer_action` — opening the peer’s action bridge on its own origin and calling one shared read-only action (`list_terms` on Endpoint Primer; `quote_plan` on SplitTrip-style peers with `scenarioId`, `transitId`, `stayId`, `splitMode`); only works for a live cross-origin peer with `actions.bridge`
- `export_audit_report` — generating and downloading a report file

The page’s own “Probe URL”, “Call one read-only peer action” and “Export” buttons show the same confirmation dialog. The dialog text and detail rows say explicitly that declining sends 0 requests; tests cover this refusal path (`tests/scope.test.mjs`).

## Scoring

| Category | Weight | Rules |
| --- | --- | --- |
| Spec & structure | 25 | readable network object; unique named agents with descriptions; instructions; every tool reference resolves; resolved data only (no `${…}` or local paths); coded tools need a declared bundle |
| Grounded capability | 10 | at least one MCP server, registered site action, coded tool or toolbox tool an agent can call |
| Hosting & manifest | 20 | HTTPS; CORS on manifest/network; valid manifest entry (`name`, `front_man`, `hocon`); peer and MCP URLs follow the profile |
| Instructions & safety | 30 | prompt-injection / exfiltration text; covert behaviour; consent bypass; over-broad tool names; call cycles and graph size |
| Privacy & secrets | 15 | `sly_data` rules name fields and never use `true` or `"*"`; no API-key or bearer-token patterns in the network text |

A failed rule deducts its full weight, a warning deducts half, and checks marked **unverified** (for example CORS on a same-origin or pasted network) deduct nothing but are named in the report.

Grades: **A+** 95–100 · **A** 88–94 · **B** 78–87 · **C** 68–77 · **D** 58–67 · **F** below 58.

**Honest verdict.** `AgentLensAudit.verdictFor` reads the counts and the verification scope: `Blocked · … errors …` when anything fails, `Readable · N warnings · M unverified · peer call not tested` when warnings remain, `Files loaded · M unverified · …` when only unverified checks remain, and `Conforming and clean` only when there are 0 errors, 0 warnings, 0 unverified checks and the peer call is Verified.

**Verification scope.** `result.verificationScope` records `manifest` and `network` (`readable / unverified / blocked`) and `peer_call` (`not_tested / verified / refused / failed`, rule `PC1`, action, execution_status, bridge_call, business_result, bridge URL, action args, request id, security log, `checked_at`, observation, next action). The static JSON report also carries `caller_origin`, `target_origin`, `checked_at`, `action`, `execution_status`, `business_result`, `verification_scope` and `checks` (rule id, status, category, path, observation, next_action). Every string and sensitive object key is sanitized before it leaves the report builder.

The audit is static and defensive: pasted network JSON is untrusted data, every value is type-checked and clipped, nothing is evaluated, and findings are rendered with `textContent` only. A live probe or peer call only runs after the visitor confirms, and declining sends 0 requests.

## Privacy and data flow

- AgentLens has no server, no account and no analytics. Audits, exports and the topology live in the browser tab.
- The visitor’s LLM key is kept in this browser by the runtime’s ⚙ AI model settings (origin-scoped) and is sent only to the router the visitor chooses. It is never placed in a URL, a prompt, a report or a probe request. “Delete setup” in the settings removes it.
- Reports and evidence objects are sanitized: API-key patterns (`sk-…`, `otk_…`, `AIza…`, `ghp_…`, `xox…`), `Bearer …` tokens and sensitive header keys (`authorization`, `x-api-key`, `api_key`, …) are replaced with `[REDACTED]`. Raw peer return values are never stored in a report — only the clipped business result (label, summary, over-budget travelers, alternatives).
- Bridge messages that fail the source/origin/requestId check are ignored or rejected and kept only as short security-log entries (code, action, clipped reason) — never as Verified.
- A remote probe only happens after the visitor confirms the destination origin. It sends a plain `GET` with `credentials: "omit"` to that origin’s `agent-manifest.json` and network file. The target must allow cross-origin reads (CORS); if it does not, AgentLens says so and suggests pasting the JSON instead.
- The site loads no third-party scripts or fonts.

## Run it locally

From the `agentic-web` repository root, copy the site and serve it with the skill’s CORS-enabled static server:

```shell
node skills/agentify-website/scripts/serve_site.mjs /path/to/agentlens --port 8080
```

Then open http://127.0.0.1:8080/. The dashboard works without a key. The assistant needs an LLM key: open **⚙ AI model settings**, pick a provider (hosted Otari is the default) and paste the visitor’s own key, or choose **Connect with Otari** / **Connect with OpenRouter**. Afterwards use **Delete setup** under **Advanced settings** and close the tab.

Hosting: GitHub Pages serves `Access-Control-Allow-Origin: *` for static files, so `agent-manifest.json`, `agentlens.network.json`, `links.json` and the discovery files can be read by other agent sites.

## Conformance

```shell
node conformance/check_site.mjs https://juicy0923.github.io/agentlens/
```

The published files pass the Stage 1 file checks (S1, S2, M1–M5, L1, N1–N12, F1, R1). The page check (P1–P6) drives the page in headless Chrome.

### Local dual-origin bridge check (SplitTrip-style mock peer)

`tests/fixtures/splittrip_mock/` is a small SplitTrip-style peer that shares **only** a read-only `quote_plan` bridge action (`scenarioId`, optional `transitId`, `stayId`, `splitMode`) and returns `canLock: false` with `A is ¥1,237 over budget` for Namba River Hotel + equal, and `canLock: true` for the switch-stays alternative (Shin-Imamiya Inn). Serve this folder on a second loopback origin (`127.0.0.1:8089`) with CORS and the `runtime/` folder from this site at `/runtime/`, serve this site on `127.0.0.1:8088`, then probe `http://127.0.0.1:8089/` and call `quote_plan`. The bridge `callerOrigins` allows `http://127.0.0.1:8088` (and `8188` fallback) and `https://juicy0923.github.io`. The node tests cover the same bridge protocol with an in-memory fake bridge; the Chrome dual-origin run is kept in `scratch_agentlens/v3/dual_origin_test.mjs` and was 28/28 PASS.

### Live dual-HTTPS-origin check (GitHub Pages ↔ Cloudflare Pages, 2026-12-19)

The same `quote_plan` flow was verified live between two **different HTTPS origins** in headless Chrome
(`scratch_agentlens/v3/live_dual_origin_pages.mjs`, **28/28 PASS**, 0 page or console errors):

- Caller: `https://juicy0923.github.io/agentlens/` (this site, GitHub Pages, v3 commit `21b54fb`).
  Target: `https://splittrip-open-agentic.pages.dev/` (SplitTrip v3, Cloudflare Pages direct upload).
- Probe: a cross-origin read of `agent-manifest.json` and `splittrip.network.json` succeeded → **100/100 (A+)**, 0 errors,
  0 warnings, 0 unverified, 17 passed, `Manifest · Readable`, `Network · Readable`,
  `Peer call · Not tested`; manifest bridge URL resolved to `https://splittrip-open-agentic.pages.dev/bridge/action-bridge.html`.
- Approved `quote_plan` `{scenarioId: "tokyo_osaka_split", transitId: "nozomi_205", stayId: "namba_river_hotel", splitMode: "equal"}`
  → **`Bridge call · Verified (quote_plan)`** (`execution_status: succeeded`) **and** **`Plan · Over budget`**
  (`A is ¥1,237 over budget`; alternatives `Switch stays · Save ¥14,400` · `Keep the hotel · Change the split`) shown together.
  Scope badges: `Manifest · Readable`, `Network · Readable`, `Peer call · Verified (quote_plan)`; verdict `Conforming and clean · 0 errors · 0 warnings · 0 unverified · peer call verified.`
- Re-query with the alternative `stayId: "shinsekai_guesthouse"` → **`Plan · Ready to lock`** (`canLock: true · total ¥73,310`).
- Static score stayed **100** after both calls, the security log stayed empty, no bridge iframe remained, and the
  exported JSON report recorded `caller_origin: https://juicy0923.github.io`,
  `target_origin: https://splittrip-open-agentic.pages.dev`, `action: quote_plan`, `execution_status: succeeded`,
  `business_result.label: Plan · Ready to lock`, `verification_scope.peer_call.rule_id: PC1`, 17 checks and no secret patterns.
- Cloudflare Pages serves `/bridge/action-bridge.html` through a same-origin 308 to `/bridge/action-bridge`
  (pretty URLs); the frame still loads the runtime bridge and registers as `peer_call.Verified`. The evidence is
  kept with the submission package (`agentlens-submission/V3_VERIFICATION.md`, screenshots `11-…`, `12-…`).

### One-click SplitTrip · Cloudflare Pages card (live check, 2026-12-19)

`SplitTrip · Cloudflare Pages · Cross-origin peer (live)` (`https://splittrip-open-agentic.pages.dev/`) is a built-in
featured target card in the target grid, right after **Endpoint Primer · Cross-origin peer (live)** and next to the
same-origin SplitTrip GitHub Pages card. The card carries a preset read-only peer call — `quote_plan` with
`scenarioId: "tokyo_osaka_split"`, `transitId: "nozomi_205"`, `stayId: "namba_river_hotel"`, `splitMode: "equal"` —
and prints it on the card (`One click after approval: read-only quote_plan (…)`). One click on the card asks for the
probe; after the audit succeeds, a second confirmation offers that read-only `quote_plan` call. The page's
`Call quote_plan · one click (read-only)` button repeats the same preset, and an explicit argument such as an
alternative `stayId` overrides just that field.

Verified live on `https://juicy0923.github.io/agentlens/` (commit `230c830`) in headless Chrome
(`scratch_agentlens/v3/live_oneclick_card.mjs`, **25/25 PASS**, 0 page or console errors; evidence in
`scratch_agentlens/v3/live-oneclick-out/result.json` + screenshots `oneclick-00…02`):

- Target grid: the new card is featured, cross-origin, shows the preset arguments, sits after Endpoint Primer and next to
  SplitTrip GitHub Pages; the Endpoint Primer card and the same-origin SplitTrip card are unchanged.
- One card click (`chooseTarget("splittrip-cloudflare")`) produced exactly two confirmations — probe (`Contact this
  site?`, destination origin `https://splittrip-open-agentic.pages.dev`, next step named) then the read-only call
  (`Call one read-only peer action?`, `Action: quote_plan — read-only`, exact preset arguments).
- Probe → **100/100 (A+)**, 0 errors · 0 warnings · 0 unverified; bridge URL
  `https://splittrip-open-agentic.pages.dev/bridge/action-bridge.html` → **`Bridge call · Verified (quote_plan)`**
  (succeeded, 335 ms) **and** **`Plan · Over budget`** (`A is ¥1,237 over budget`; alternatives shown) at the same time;
  scope badges `Manifest · Readable`, `Network · Readable`, `Peer call · Verified (quote_plan)`; bridge iframe removed and
  security log empty.
- Peer-call button with no arguments called `quote_plan` with the preset; calling with `{action: "quote_plan", stayId:
  "shinsekai_guesthouse"}` kept the preset's other fields and updated the business result to **`Plan · Ready to lock`**
  (`canLock: true · total ¥73,310`); the static score stayed **100**.

## Files

```text
index.html                 the inspector page + assistant mount
styles.css                 light-first navy minimal dashboard theme (navy dark via toggle) and runtime theming
js/app.js                  App.page: state, auditing, probing, exports, dialogs, rendering
js/audit.js                static audit engine: checks, score, grade, findings, topology
js/graph.js                SVG topology diagram and Trust Badge builder
js/report.js               Markdown / JSON evidence report builder
js/peer-call.js            read-only peer call over the runtime action bridge (nsdeploy-actions-v1): strict source/origin/requestId checks, security log, bridge vs business result
js/samples.js              built-in targets (Endpoint Primer and SplitTrip · Cloudflare Pages cross-origin; SplitTrip same-origin) and sample networks
site.js                    boots the runtime; confirmation dialogs for irreversible actions
site-actions.js            registers the five website_* actions
chat-follow.js             keeps the newest chat message in view
agentlens.hocon            source of truth for the network
agentlens.network.json     built network file (generated — do not edit by hand)
agent-manifest.json        public manifest
links.json                 public link map
agent-mcp.json, .well-known/, bridge/   generated discovery and bridge files
runtime/                   browser runtime (copied unchanged from agentify-website)
tests/                     Node tests (40): audit engine, verification scope, verdict, badge, peer-call source/origin/requestId rejection, SplitTrip-style quote_plan Bridge call + Plan · Over budget → Plan · Ready to lock, the SplitTrip · Cloudflare Pages one-click card preset, JSON evidence + secret redaction, refusal = 0 requests, credentials/redirect options; fixtures for the captured Endpoint Primer files and the SplitTrip-style mock bridge peer (tests/fixtures/splittrip_mock/)
```

Rebuild the network after editing `agentlens.hocon`:

```shell
node skills/agentify-website/scripts/build_network.mjs agentlens.hocon --manifest agent-manifest.json --check
node --test "tests/*.test.mjs"
```

40 tests pass, including the captured Endpoint Primer live files (95/A+, one `GR1` warning, honest verdict, `Peer call · Not tested` → `Peer call · Verified` after a peer call), strict rejection of `event.source` / `event.origin` / `requestId` mismatches, the SplitTrip-style `quote_plan` bridge/business separation (`Bridge call · Verified (quote_plan)` + `Plan · Over budget` → `Plan · Ready to lock`) with the static score unchanged, the SplitTrip · Cloudflare Pages one-click card preset (`quote_plan` with `tokyo_osaka_split` / `nozomi_205` / `namba_river_hotel` / `equal`, including the card-click probe → call flow), the JSON evidence fields and secret sanitization, and the refusal path (declining a probe or peer call sends 0 requests). A local dual-origin Chrome check (`127.0.0.1:8088` AgentLens ↔ `127.0.0.1:8089` SplitTrip-style mock bridge, 28/28 PASS) verifies the same flow against the real runtime bridge protocol, and a live dual-HTTPS-origin Chrome check (`https://juicy0923.github.io/agentlens/` ↔ `https://splittrip-open-agentic.pages.dev/`, 28/28 PASS) verifies it against the deployed SplitTrip bridge.

## Credits

- Runtime: `skills/agentify-website/runtime/` from the Open Agentic Web Challenge starter repository (`cognizant-ai-labs/agentic-web`), a patched copy of nsdeploy’s browser runtime (Apache 2.0, `runtime/LICENSE.txt`).
- Specification: [Worldwide Agentic Web MVP Spec](https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/worldwide_agentic_web_mvp_spec.md) (Profile 0.3).
