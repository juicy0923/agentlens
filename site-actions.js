// Registers AgentLens's operations with the agent runtime.
// agent-manifest.json loads this module through "actions.module". Only the names in
// "actions.agentTools" become model tools, called website_<name>.
//
// Each action wraps a method of the running inspector page (App.page), so the
// assistant and the dashboard share one set of rules. Operations never throw for
// visitor input: they return {ok:false, reason} instead.
import { App } from "./js/app.js";

/**
 * Describes AgentLens's operations as actions the agents can call.
 */
class SiteActions {
  /**
   * Register every site action with the runtime.
   *
   * :param actions: The runtime registry facade with a register(definition) method.
   */
  static registerActions(actions) {
    actions.register(SiteActions.getStateAction());
    actions.register(SiteActions.inspectNetworkAction());
    actions.register(SiteActions.explainTopologyAction());
    actions.register(SiteActions.probeTargetAction());
    actions.register(SiteActions.peerCallAction());
    actions.register(SiteActions.exportReportAction());
  }

  /**
   * Read: the inspector's current state.
   */
  static getStateAction() {
    return {
      name: "get_lens_state",
      description: "Read AgentLens's current state: the available target ids (including endpoint-primer and splittrip-cloudflare, the live cross-origin peers), the audit currently shown on the page (verification scope for Manifest/Network/Peer call, score, grade, honest verdict, counts, network facts, top findings with path and next action, whether a peer call is available) and reports exported in this tab. Call it before answering anything about the current audit or the targets, and again in each turn that needs it: the visitor can change the target on the page.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: SiteActions.getState,
    };
  }

  static getState() {
    return App.page.getState();
  }

  /**
   * Read: static trust and spec audit of a network.
   */
  static inspectNetworkAction() {
    return {
      name: "inspect_agent_network",
      description: "Run AgentLens's static trust and spec audit on one network and return its verification scope, score (0–100), grade (A+ to F), honest verdict and findings. Give networkJson when the visitor pasted a .network.json document: checks structure, tool references, grounded capability, prompt-injection text, covert or no-consent instructions, over-broad tool names, call cycles, private-context (sly_data) rules and embedded API keys. Or give targetId from website_get_lens_state: \"compliant\" and \"flawed\" are built-in samples, \"agentlens\" re-audits this site, \"current\" reports the audit already on the page. Remote targets (endpoint-primer, splittrip-cloudflare, splittrip, agentlens-live) cannot be inspected here: contact them with website_probe_remote_target after the visitor approves. Each finding returns its rule id, status, verified path, observation and one-line next action. Omit both to report the current audit. Does not contact any other site.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {
          networkJson: {
            type: "string",
            description: "A .network.json document pasted as text. Optional. Leave out to use targetId or the current audit.",
          },
          targetId: {
            type: "string",
            enum: ["current", "agentlens", "compliant", "flawed"],
            description: "Which built-in target to audit, or \"current\" for the audit already on the page. Optional.",
          },
          focus: {
            type: "string",
            enum: ["all", "structure", "grounding", "transport", "safety", "privacy"],
            description: "Return only findings in this category. Optional; default all.",
          },
        },
        additionalProperties: false,
      },
      execute: SiteActions.inspectNetwork,
    };
  }

  static inspectNetwork(args) {
    return App.page.inspectNetwork(args && typeof args === "object" ? args : {});
  }

  /**
   * Read: explain the topology of the current audit.
   */
  static explainTopologyAction() {
    return {
      name: "explain_topology",
      description: "Explain the agent topology of the audit currently on the page: the front agent, every node (agent, peer network, MCP server, site action, coded tool) with its role and description, every edge, call cycles and external origins, plus a short plain-language reading. Optional nodeId selects one node and shows its details on the page. Call website_get_lens_state or website_inspect_agent_network first when the current audit is unknown.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {
          nodeId: {
            type: "string",
            description: "Optional node id or label to focus, such as \"agent:lens_coordinator\" or \"guide\".",
          },
        },
        additionalProperties: false,
      },
      execute: SiteActions.explainTopology,
    };
  }

  static explainTopology(args) {
    return App.page.explainTopology(args && typeof args === "object" ? args : {});
  }

  /**
   * Irreversible: approved remote probe.
   */
  static probeTargetAction() {
    return {
      name: "probe_remote_target",
      description: "Contact another website to inspect its published Open Agentic Web files: fetch its agent-manifest.json, then the network file the manifest names, then audit it and show the result on the page. The browser asks the visitor to confirm the destination origin first; if they decline, nothing is sent. The target must allow cross-origin reads (CORS). Use the visitor's full URL, such as https://example.org/ or a network URL https://example.org/agentlens. Never guess a URL the visitor did not give.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        properties: {
          url: {
            type: "string",
            maxLength: 2048,
            description: "The full http(s) URL of the site folder or network the visitor wants checked, such as https://example.org/ or https://example.org/agentlens.",
          },
        },
        required: ["url"],
        additionalProperties: false,
      },
      execute: SiteActions.probeTarget,
    };
  }

  static probeTarget(args) {
    return App.page.probeTarget(args && typeof args === "object" ? args : {});
  }

  /**
   * Irreversible: one approved read-only peer action on the audited peer's origin.
   */
  static peerCallAction() {
    return {
      name: "call_peer_action",
      description: "After the visitor approves, open the audited cross-origin peer's own action bridge in a hidden frame on the peer's origin and call one shared read-only action (for example Endpoint Primer's list_terms, or SplitTrip's quote_plan with scenarioId and optional transitId, stayId, splitMode; the SplitTrip · Cloudflare Pages target card presets quote_plan with scenarioId tokyo_osaka_split, transitId nozomi_205, stayId namba_river_hotel, splitMode equal, so empty arguments on that target use the preset) to verify the peer call (rule PC1). Only works when the current audit is a live cross-origin probe whose manifest publishes actions.bridge with shared read actions; returns {ok:false, reason} otherwise. The browser asks the visitor to confirm the destination origin and action first; if they decline, 0 requests are sent. Nothing about the visitor is sent. The static score does not change: the result separates the bridge layer (executionStatus, bridgeCall label such as Bridge call · Verified (quote_plan) / Refused / Failed) from the business result (businessResult, for example Plan · Over budget → Plan · Ready to lock); the JSON report records action, execution_status, business_result, origin, URL, checked_at, observation and next action.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        properties: {
          action: {
            type: "string",
            maxLength: 80,
            description: "Optional read-only action name from the peer manifest's actions.agentTools, such as list_terms or quote_plan. Leave out to call list_terms, quote_plan, or the peer bridge's first shared read-only action.",
          },
          scenarioId: {
            type: "string",
            maxLength: 120,
            description: "Optional argument for quote_plan: the scenario id the peer understands (for the deployed SplitTrip, tokyo_osaka_split).",
          },
          transitId: {
            type: "string",
            maxLength: 120,
            description: "Optional argument for quote_plan: a transit option id (for the deployed SplitTrip, nozomi_205).",
          },
          stayId: {
            type: "string",
            maxLength: 120,
            description: "Optional argument for quote_plan: a stay id (for the deployed SplitTrip, namba_river_hotel, or an alternative's stay_id such as shinsekai_guesthouse to re-check a plan after Plan · Over budget).",
          },
          splitMode: {
            type: "string",
            maxLength: 120,
            description: "Optional argument for quote_plan: how shared costs are split (for example equal or budget_weighted).",
          },
        },
        additionalProperties: false,
      },
      execute: SiteActions.callPeerAction,
    };
  }

  static callPeerAction(args) {
    return App.page.callPeerAction(args && typeof args === "object" ? args : {});
  }

  /**
   * Irreversible: export the current audit report.
   */
  static exportReportAction() {
    return {
      name: "export_audit_report",
      description: "Generate the report for the audit currently on the page in Markdown or JSON, keep it in this tab's Exports list and download it to the visitor's device. The browser asks the visitor to confirm before the file is generated; if they decline, nothing is written. Call website_get_lens_state first in the same turn so the report is for the audit the visitor expects. Nothing is uploaded.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        properties: {
          format: {
            type: "string",
            enum: ["markdown", "json"],
            description: "Report format: markdown (.md) or json (.json).",
          },
          target: {
            type: "string",
            description: "Optional short label of the target the visitor asked to export, for the confirmation details.",
          },
        },
        required: ["format"],
        additionalProperties: false,
      },
      execute: SiteActions.exportReport,
    };
  }

  static exportReport(args) {
    return App.page.exportReport(args && typeof args === "object" ? args : {});
  }
}

// The runtime calls the module's registerActions export.
export const registerActions = SiteActions.registerActions;
