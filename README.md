# AgentLens — Open Agentic Web Inspector & Trust Scorer

AgentLens is a community tool for the open agentic web: point it at any **Open Agentic Website**, or paste a `.network.json`, and it audits the published agent network against the Worldwide Agentic Web MVP profile (Profile 0.2 / 0.3), draws an interactive topology diagram, and gives a **Trust & Spec Score from 0 to 100 with a letter grade (A+ to F)** — plus a report you can export and a Trust Badge you can share.

AgentLens is also **itself a conforming Open Agentic Website**:

- `agent-manifest.json` — public manifest with one network, `agentlens`, front agent `lens_coordinator`
- `agentlens.network.json` — the resolved Neuro SAN network (built from `agentlens.hocon`)
- `runtime/` — the browser runtime that runs the network in the visitor's browser on the visitor's own LLM key
- a chat interface (section “Ask the AgentLens assistant”) and ⚙ AI model settings (BYOK)

- **Live site:** https://juicy0923.github.io/agentlens/
- **Network URL:** https://juicy0923.github.io/agentlens/agentlens
- **Repository:** https://github.com/juicy0923/agentlens

## What it does

1. **Choose a target** — this site, two built-in samples (one compliant, one deliberately flawed), SplitTrip or AgentLens’s own public URL, any public URL you approve, or a pasted `.network.json`.
2. **Trust & Spec Score** — 17 weighted checks in five categories (see below), a verdict, and a findings list with ERROR / WARNING / UNVERIFIED / PASS marks.
3. **Agent topology** — an accessible SVG diagram of agents, peer networks, MCP servers, site actions and tools, with call cycles highlighted. Select any node to see its role, description and an instructions excerpt.
4. **Export** — Markdown or JSON report (asks for your approval first), and a copyable Trust Badge SVG.
5. **Ask the AgentLens assistant** — the site’s own agent network answers in the visitor’s browser, on the visitor’s key.

## The agent network

| Agent | Role | Website tools (`website_*`) |
| --- | --- | --- |
| `lens_coordinator` (front agent) | Talks to the visitor, reads page state, coordinates specialists, asks approval before a remote probe | `get_lens_state`, `probe_remote_target` |
| `spec_auditor` | Runs the static trust & spec audit and returns findings and score | `get_lens_state`, `inspect_agent_network` |
| `graph_explainer` | Explains the topology: nodes, roles, edges, external origins, cycles | `get_lens_state`, `explain_topology` |
| `report_publisher` | Exports the audit report after the visitor confirms | `get_lens_state`, `export_audit_report` |

All five site actions are registered by `site-actions.js`, which wraps the page object (`App.page` in `js/app.js`). The dashboard buttons and the assistant call the same functions.

### Human-in-the-loop

Two actions are marked `irreversible` and always open a confirmation dialog that shows the destination and the exact arguments before anything runs; declining changes nothing:

- `probe_remote_target` — contacting another origin to read its `agent-manifest.json` and network file (a plain `GET`, credentials omitted)
- `export_audit_report` — generating and downloading a report file

The page’s own “Probe URL” and “Export” buttons show the same confirmation dialog.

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

The audit is static and defensive: pasted network JSON is untrusted data, every value is type-checked and clipped, nothing is evaluated, and findings are rendered with `textContent` only.

## Privacy and data flow

- AgentLens has no server, no account and no analytics. Audits, exports and the topology live in the browser tab.
- The visitor’s LLM key is kept in this browser by the runtime’s ⚙ AI model settings (origin-scoped) and is sent only to the router the visitor chooses. It is never placed in a URL, a prompt, a report or a probe request. “Delete setup” in the settings removes it.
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

## Files

```text
index.html                 the inspector page + assistant mount
styles.css                 light-first navy minimal dashboard theme (navy dark via toggle) and runtime theming
js/app.js                  App.page: state, auditing, probing, exports, dialogs, rendering
js/audit.js                static audit engine: checks, score, grade, findings, topology
js/graph.js                SVG topology diagram and Trust Badge builder
js/report.js               Markdown / JSON report builder
js/samples.js              built-in targets and sample networks
site.js                    boots the runtime; confirmation dialogs for irreversible actions
site-actions.js            registers the five website_* actions
chat-follow.js             keeps the newest chat message in view
agentlens.hocon            source of truth for the network
agentlens.network.json     built network file (generated — do not edit by hand)
agent-manifest.json        public manifest
links.json                 public link map
agent-mcp.json, .well-known/, bridge/   generated discovery and bridge files
runtime/                   browser runtime (copied unchanged from agentify-website)
tests/                     Node tests for the audit engine
```

Rebuild the network after editing `agentlens.hocon`:

```shell
node skills/agentify-website/scripts/build_network.mjs agentlens.hocon --manifest agent-manifest.json --check
node --test "tests/*.test.mjs"
```

## Credits

- Runtime: `skills/agentify-website/runtime/` from the Open Agentic Web Challenge starter repository (`cognizant-ai-labs/agentic-web`), a patched copy of nsdeploy’s browser runtime (Apache 2.0, `runtime/LICENSE.txt`).
- Specification: [Worldwide Agentic Web MVP Spec](https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/worldwide_agentic_web_mvp_spec.md) (Profile 0.3).
