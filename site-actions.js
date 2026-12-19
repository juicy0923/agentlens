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
    actions.register(SiteActions.exportReportAction());
  }

  /**
   * Read: the inspector's current state.
   */
  static getStateAction() {
    return {
      name: "get_lens_state",
      description: "Read AgentLens's current state: the available target ids, the audit currently shown on the page (score, grade, verdict, counts, network facts, top findings) and reports exported in this tab. Call it before answering anything about the current audit or the targets, and again in each turn that needs it: the visitor can change the target on the page.",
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
      description: "Run AgentLens's static trust and spec audit on one network and return its score (0–100), grade (A+ to F), verdict and findings. Give networkJson when the visitor pasted a .network.json document: checks structure, tool references, grounded capability, prompt-injection text, covert or no-consent instructions, over-broad tool names, call cycles, private-context (sly_data) rules and embedded API keys. Or give targetId from website_get_lens_state: \"compliant\" and \"flawed\" are built-in samples, \"agentlens\" re-audits this site, \"current\" reports the audit already on the page. Remote targets (splittrip, agentlens-live) cannot be inspected here: contact them with website_probe_remote_target after the visitor approves. Omit both to report the current audit. Does not contact any other site.",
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
