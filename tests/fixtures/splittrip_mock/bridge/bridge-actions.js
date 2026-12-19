// Bridge actions for the SplitTrip-style mock peer used by AgentLens's local
// dual-origin test (127.0.0.1:8088 AgentLens <-> 127.0.0.1:8089 mock peer).
// Only the read-only quote_plan action is shared. No write, lock or payment
// action is exposed here. The numbers mirror SplitTrip's v3 sample cases:
//   - Nozomi 205 + Namba River Hotel + equal: grand total ¥87,710, A is ¥1,237
//     over budget, canLock false; alternatives switch_stay (¥14,400 saving)
//     and change_split.
//   - Switch stays (Shin-Imamiya Inn) or budget-weighted split: ¥73,310,
//     canLock true, no conflicts.

/**
 * Mock SplitTrip bridge actions.
 */
export class BridgeActions {
  /** Caller origins allowed to use this bridge (loopback AgentLens + GitHub Pages). */
  static CALLERS = [
    "http://127.0.0.1:8088",
    "http://localhost:8088",
    "http://127.0.0.1:8188",
    "https://juicy0923.github.io",
  ];

  /**
   * Register the shared read-only quote_plan action.
   *
   * :param actions: The runtime registry facade with a register(definition) method.
   */
  static registerActions(actions) {
    actions.register({
      name: "quote_plan",
      description:
        "Price a sample tokyo-osaka plan without changing anything: returns overBudget, canLock, verdict, grandTotal, grandTotalLabel, overBudgetTravelers, perPerson and alternatives. A personal budget is a hard constraint. Sample fares and stay rates are illustrative only.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["scenarioId"],
        properties: {
          scenarioId: {
            type: "string",
            enum: ["tokyo-osaka"],
            description: "Scenario id from SplitTrip.",
          },
          transitId: {
            type: "string",
            enum: ["nozomi-205"],
            description: "Transit option id.",
          },
          stayId: {
            type: "string",
            enum: ["namba-river-hotel", "shin-imamiya-inn"],
            description: "Stay id.",
          },
          splitMode: {
            type: "string",
            enum: ["equal", "budget_weighted"],
            description: "How the shared stay cost is split.",
          },
        },
      },
      execute: (args) => BridgeActions.quotePlan(args),
    });
  }

  /**
   * Price one sample plan and report the budget result.
   *
   * :param args: { scenarioId, transitId?, stayId?, splitMode? }.
   * :return: SplitTrip-style quote_plan response.
   */
  static quotePlan(args) {
    const input = args && typeof args === "object" ? args : {};
    const scenarioId = input.scenarioId;
    const transitId = input.transitId || "nozomi-205";
    const stayId = input.stayId || "namba-river-hotel";
    const splitMode = input.splitMode || "equal";
    if (scenarioId !== "tokyo-osaka") {
      return { ok: false, reason: `Unknown scenario "${String(scenarioId)}". Use "tokyo-osaka".` };
    }
    const overBudget = stayId === "namba-river-hotel" && splitMode === "equal";
    if (overBudget) {
      return {
        ok: true,
        scenarioId,
        transitId,
        stayId,
        splitMode,
        grandTotal: 87710,
        grandTotalLabel: "¥87,710",
        overBudget: true,
        canLock: false,
        verdict: "A is ¥1,237 over budget",
        overBudgetTravelers: [
          {
            travelerId: "a",
            label: "Traveler A",
            name: "A",
            budgetLabel: "¥28,000",
            totalLabel: "¥29,237",
            overBy: 1237,
            overByLabel: "¥1,237",
            text: "A is ¥1,237 over budget",
          },
        ],
        perPerson: [
          { name: "A", total: 29237, totalLabel: "¥29,237" },
          { name: "B", total: 29237, totalLabel: "¥29,237" },
          { name: "C", total: 29236, totalLabel: "¥29,236" },
        ],
        alternatives: [
          {
            id: "switch_stay",
            kind: "switch_stay",
            label: "Switch stays · Save ¥14,400",
            save: 14400,
            saveLabel: "¥14,400",
            stayId: "shin-imamiya-inn",
            grandTotalLabel: "¥73,310",
          },
          {
            id: "change_split",
            kind: "change_split",
            label: "Keep the hotel · Change the split",
            splitMode: "budget_weighted",
            grandTotalLabel: "¥87,710",
          },
        ],
      };
    }
    const grandTotal = stayId === "shin-imamiya-inn" ? 73310 : 87710;
    const grandTotalLabel = stayId === "shin-imamiya-inn" ? "¥73,310" : "¥87,710";
    return {
      ok: true,
      scenarioId,
      transitId,
      stayId,
      splitMode,
      grandTotal,
      grandTotalLabel,
      overBudget: false,
      canLock: true,
      verdict: "Ready to lock: no conflicts",
      overBudgetTravelers: [],
      perPerson: stayId === "shin-imamiya-inn"
        ? [
            { name: "A", total: 24437, totalLabel: "¥24,437" },
            { name: "B", total: 24437, totalLabel: "¥24,437" },
            { name: "C", total: 24436, totalLabel: "¥24,436" },
          ]
        : [
            { name: "A", total: 23600, totalLabel: "¥23,600" },
            { name: "B", total: 32000, totalLabel: "¥32,000" },
            { name: "C", total: 32110, totalLabel: "¥32,110" },
          ],
      alternatives: [],
    };
  }
}

// The runtime calls the module's registerActions export.
export const registerActions = BridgeActions.registerActions;
