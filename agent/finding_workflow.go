package agent

import (
	"encoding/json"
	"fmt"

	"github.com/wachanga173/wachangasecurity/db"
	actool "wachanga/norma/tool"
)

const findingIDGuidance = "\n\n**Vulnerability ID convention**: finding_id is the independent vulnerability record ID; finding_node_id is the exploration node ID. The id in list_findings / list_task_findings / node_detail / get_task_node_detail remains the exploration node ID; read the independent number from the finding_id in the same return. get_finding_traffic / bind_finding_traffic use the independent finding_id. The old update_finding_report finding_id parameter still passes finding_node_id. Do not use the number from the first line of report_finding for evidence tools, and do not guess other numbers after encountering a numbering error."

// The server supplies the persisted setting. A missing setting/host is off.
// Consulted at assembly and again on writes so an already-running session
// cannot keep binding after the user switches the feature off.
var FindingTrafficBindingEnabled func() bool

func findingTrafficBindingEnabled() bool {
	return FindingTrafficBindingEnabled != nil && FindingTrafficBindingEnabled()
}

// Applied after ToolResolve: user descriptions and prompts remain intact, while
// all actual reporters (including Planner and custom chat agents) see the same
// API contract. Disabled/unbound tools are never reintroduced here.
func findingWorkflowTools(agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if !findingTrafficBindingEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob") {
				continue
			}
			switch tool.Name() {
			case "report_finding", "add_hint", "add_task_hint":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		return out, ""
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = "\nBy default, the report Agent checks and binds traffic before writing the report. The reporter retains verification commands, key outputs, existing real traffic IDs and their purposes in evidence for the report Agent to cross-check against execution records; no need to probe extra packets just for binding. Compatible with explicit immediate binding: traffic_refs or evidence_hint_id can submit verified references, the latter reads the structured reference from the hint specified in this task; if either is invalid, this report fails entirely. TCP/no-packet does not need these optional parameters. Returns finding_id and finding_node_id representing the independent record and exploration node respectively."
		case "add_hint", "add_task_hint":
			note = "\nWhen handing off a confirmed vulnerability, retain the ID, purpose, description and order of verified traffic in the corresponding hint's traffic_refs (single one at top level, batch in the corresponding hints element), and explain in text the specific vulnerability it proves. The caller cannot only hand off text while discarding existing traffic references. Unverified candidates cannot be passed as evidence."
		case "get_finding_traffic", "bind_finding_traffic", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
			note = findingIDGuidance
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = "\n\n**Traffic evidence handoff (optional)**: Automatic binding is completed by the report Agent after vulnerability entry and before writing the report. The reporter should retain verification commands, key outputs, existing real traffic IDs and their purposes in evidence, with intent_id in the task, for the report Agent to trace; no need to probe extra packets just for binding. Auto / Planner reporting on behalf should not discard the executor's existing references. add_hint / add_task_hint can hand off via traffic_refs; explicit immediate binding remains compatible with report_finding's traffic_refs / evidence_hint_id. For TCP or no-packet, register normally, cannot guess IDs, and cannot re-probe just to fill packets."
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "\nWhen the platform conversation has no task context, do not call report_finding directly; hand off to the corresponding existing task via add_task_hint, let the Task Agent register it, and use list_task_findings to check results."
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "\nBefore determining the goal is complete, first complete this report's evidence submission/handoff. Do not end the task or cancel the Worker just because text vulnerabilities have been registered while evidence handoff is not yet complete; no-packet does not require waiting or forced packet capture."
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "\n\n**Automatic traffic association before report (enabled)**: You are responsible for checking and binding traffic for this triggered vulnerability, then writing the report. First obtain the clear finding_id and finding_node_id from report_finding's returned JSON or get_task_node_detail / list_task_findings. Read vulnerability details, execution records of the corresponding intent, and existing evidence lists; prefer real IDs handed off by the reporter. If this verification is HTTP and traffic tools are available, use traffic_search to filter candidates, then use traffic_get to verify each request/response indeed supports this vulnerability; domain names and time are only used for filtering, not proving attribution. Associate confirmed evidence in reproduction order using bind_finding_traffic(finding_id, traffic_refs), choosing baseline / proof / verification / supporting and explaining the purpose. You can only operate on this vulnerability; do not re-create vulnerabilities or re-probe the target. After successful binding, call get_finding_traffic again to get the latest version, read the required body, then pass the actually read version as evidence_version to update_finding_report (its finding_id parameter still uses finding_node_id). Existing bindings do not need to be re-appended. For TCP, not collected, tools unavailable, or no exact match, skip automatic binding and write the report normally based on text/command evidence explaining the reason; do not guess to fill traffic. Binding failure does not claim success; retain existing evidence and explain the reason for not binding in the report."
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += findingIDGuidance
	}
	return out, guidance
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

// HintTrafficSchema is shared by the task-local and cross-task hint tools.
func HintTrafficSchema() map[string]any {
	return map[string]any{"type": "array", "description": "Optional: verified traffic references corresponding to specific vulnerabilities in this hint, preserving order; after handoff report_finding can pass evidence_hint_id to carry these references.", "items": obj(map[string]any{"traffic_id": str("real traffic ID"), "role": str("baseline / proof / verification / supporting"), "note": str("what conclusion this traffic supports")}, "traffic_id")}
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID) // local store only: inherited hints cannot supply evidence
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("evidence_hint_id=%d must be this task's hint node (inherited hints cannot be directly used for binding)", hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}
