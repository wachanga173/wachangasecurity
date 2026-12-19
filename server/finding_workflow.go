package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime"
	"strconv"

	"github.com/wachanga173/wachangasecurity/agent"
	"github.com/wachanga173/wachangasecurity/db"
	"github.com/wachanga173/wachangasecurity/traffic"
	actool "wachanga/norma/tool"
)

func (s *Server) seedFindingWorkflowTools() {
	const hostSearchDescriptionFlag = "finding_workflow_tools_v3_host_search_description"
	if value, _, _ := s.m.pg.GetSetting(hostSearchDescriptionFlag); value != "true" {
		// Only replace the original built-in text. A user-edited description is
		// authoritative and must survive upgrades.
		legacy := "Query target traffic captured by the recording proxy (must specify host, can further filter by URL substring or body keyword). body_contains does full-text search in already captured request/response headers and body, supports any substring and Chinese (at least 3 characters), can be used to find passwords, keys, errors, internal addresses, etc. in responses. Only returns extremely lightweight index (id/method/url/status/resp_len), no response content. Returns only 3 by default, max 10 per page; use page to paginate (page=0 based); to view request/response original of a specific item use traffic_get(id). Use it first to review visited resources and find endpoints, to avoid curl-ing the same URL again."
		if _, err := s.m.pg.Exec(`UPDATE tools SET description=$1,updated_at=now() WHERE key='traffic_search' AND system AND description=$2`, traffic.TrafficSearchDescription, legacy); err != nil {
			// Log and leave the flag unset so the next startup retries; do not
			// return, or a transient error here would also skip the reporter
			// migration below — the two are independent.
			log.Printf("[evidence] upgrade traffic_search description: %v", err)
		} else {
			_ = s.m.pg.SetSetting(hostSearchDescriptionFlag, "true")
		}
	}
	const flag = "finding_workflow_tools_v2_reporter"
	if value, _, _ := s.m.pg.GetSetting(flag); value == "true" {
		return
	}
	for _, key := range []string{"report_finding", "add_hint", "add_task_hint"} {
		row, err := s.m.pg.GetTool(key)
		if err != nil {
			log.Printf("[evidence] load %s: %v", key, err)
			return
		}
		if row == nil || !row.System {
			continue
		}
		var schema map[string]any
		if err := json.Unmarshal(row.Schema, &schema); err != nil {
			log.Printf("[evidence] invalid schema for %s: %v", key, err)
			return
		}
		if schema == nil {
			log.Printf("[evidence] missing object schema for %s", key)
			return
		}
		props := objectProperty(schema, "properties")
		if key == "report_finding" {
			if _, exists := props["evidence_hint_id"]; !exists {
				props["evidence_hint_id"] = map[string]any{"type": "integer", "description": "Optional: hint ID corresponding to this vulnerability in this task; read the traffic_refs saved by that hint and bind together, omit if no hint"}
			}
		} else {
			if _, exists := props["traffic_refs"]; !exists {
				props["traffic_refs"] = agent.HintTrafficSchema()
			}
			hints := objectProperty(props, "hints")
			if _, exists := hints["type"]; !exists {
				hints["type"] = "array"
			}
			items := objectProperty(hints, "items")
			if _, ok := items["type"]; !ok {
				items["type"] = "object"
			}
			itemProps := objectProperty(items, "properties")
			for name, value := range map[string]any{"text": strParam("Hint content"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()} {
				if _, exists := itemProps[name]; !exists {
					itemProps[name] = value
				}
			}
		}
		raw, _ := json.Marshal(schema)
		result, err := s.m.pg.Exec(`UPDATE tools SET schema=$2::jsonb,updated_at=now() WHERE key=$1 AND system AND schema=$3::jsonb`, key, string(raw), string(row.Schema))
		if err != nil {
			log.Printf("[evidence] upgrade %s: %v", key, err)
			return
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return
		} // preserve concurrent user edits
	}
	// Upgrade only the original default binding. Customized lists and enabled
	// flags survive; the one-time flag also preserves future user unbinding.
	readers := `["worker","reporter"]`
	for _, key := range []string{"traffic_search", "traffic_get", "traffic_blob"} {
		if _, err := s.m.pg.Exec(`UPDATE tools SET agents=$2::jsonb WHERE key=$1 AND system AND (agents='["worker"]'::jsonb OR (agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5))`, key, readers); err != nil {
			return
		}
	}
	if _, err := s.m.pg.Exec(`UPDATE tools SET agents=$1::jsonb WHERE key='get_finding_traffic' AND system AND agents @> '["auto","reporter"]'::jsonb AND jsonb_array_length(agents)=2`, `["auto","reporter","worker","planner","mainagent","pentest"]`); err != nil {
		return
	}
	// Replace the previous code default only; preserve customized binding lists.
	if _, err := s.m.pg.Exec(`UPDATE tools SET agents='["reporter"]'::jsonb WHERE key='bind_finding_traffic' AND system AND agents @> '["worker","planner","mainagent","auto","pentest"]'::jsonb AND jsonb_array_length(agents)=5`); err != nil {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{"bind_finding_traffic"}); err != nil {
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

func objectProperty(parent map[string]any, key string) map[string]any {
	value, ok := parent[key].(map[string]any)
	if !ok {
		value = map[string]any{}
		parent[key] = value
	}
	return value
}

func (s *Server) agentFindingTrafficAccess(ctx context.Context, id int64, write bool) error {
	if id <= 0 {
		return errors.New("finding_id must be the independent finding record ID, not the exploration node ID")
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		return err
	}
	if f == nil {
		return fmt.Errorf("%w: finding_id=%d. Evidence tools use the independent finding record ID; read it from the finding_id field of list_task_findings / get_task_node_detail rather than passing id / finding_node_id", db.ErrFindingNotFound, id)
	}
	if ri := agent.RunInfoFrom(ctx); ri.TaskID > 0 {
		task := s.m.ResolveTask(strconv.FormatInt(ri.TaskID, 10))
		if task == nil {
			return errors.New("task does not exist")
		}
		_, inherited, allowed := findingProvenanceInTask(task, f.TaskID)
		if !allowed {
			return errors.New("the current task cannot read this finding")
		}
		if write && inherited {
			return errors.New("traffic evidence of an inherited finding is read-only; please edit it in the source task")
		}
	}
	return nil
}

func (s *Server) toolBindFindingTraffic() actool.CoreTool {
	return wrTool("bind_finding_traffic", "Bind additional verified real HTTP traffic to a registered finding. Use the independent finding record ID for finding_id; do not pass the exploration node ID. All references in the same batch succeed or fail together, and duplicate references do not overwrite existing notes. Binding marks an existing report as pending update; do not re-probe just to capture packets or create duplicate findings.",
		objSchema(map[string]any{"finding_id": strParam("Independent finding record ID, read from the finding_id field of list_task_findings / get_task_node_detail"), "traffic_refs": agent.HintTrafficSchema()}, "finding_id", "traffic_refs"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if !s.m.pg.GetBool(settingAgentTrafficBinding, false) {
				return actool.Errorf("Agent automatic traffic binding is disabled; please enable it in System Settings or bind manually in the UI."), nil
			}
			var args struct {
				FindingID json.RawMessage `json:"finding_id"`
				Refs      []db.TrafficRef `json:"traffic_refs"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			id := parseProfileID(args.FindingID)
			if err := s.agentFindingTrafficAccess(ctx, id, true); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(args.Refs) == 0 {
				return actool.Errorf("binding requires at least one verified traffic_refs entry; no need to call this tool when there is no traffic"), nil
			}
			list, err := s.evidenceStore().Bind(ctx, id, args.Refs)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(trafficSummary(list))
		})
}

// toolDiscoverExternalTools returns all registered external tools (kind=shell)
// and built-in exploit tools with configured root_path, together with resolved
// executable paths and exact shell command prefixes for the current platform.
func (s *Server) toolDiscoverExternalTools() actool.CoreTool {
	return roTool("discover_external_tools", "Discover user-registered external CLI tools (kind=shell) with their root_path, resolved executable_path, and ready-to-use command_prefix for Bash. Note: the 6 built-in exploit tools (nuclei, sqlmap, metasploit, ffuf, gobuster, wapiti) are already available as direct tools and auto-install without needing external-tool registration.",
		objSchema(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			tools, err := s.m.pg.ListCustomTools()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			py := s.pythonInterpreter()
			ptyOK := actool.PTYSupported()
			results := make([]map[string]any, 0)
			for _, t := range tools {
				if t.Kind != "shell" {
					continue
				}
				rootPath, defaultArgs := parseShellToolExec(t.Exec)
				resolved, resErr := actool.ResolveExecutable(t.Key, rootPath, py)
				entry := map[string]any{
					"key":             t.Key,
					"display_name":    t.Key,
					"kind":            t.Kind,
					"description":     t.Description,
					"root_path":       rootPath,
					"executable_path": resolved.ExecutablePath,
					"command_prefix":  resolved.CommandPrefix,
					"interpreter":     resolved.Interpreter,
					"default_args":    defaultArgs,
					"bound_agents":    t.Agents,
					"enabled":         t.Enabled,
					"platform":        runtime.GOOS,
					"pty_supported":   ptyOK,
				}
				if len(resolved.Candidates) > 0 {
					entry["candidates"] = resolved.Candidates
				}
				if resErr != nil {
					entry["resolve_error"] = resErr.Error()
				}
				results = append(results, entry)
			}
			b, _ := json.Marshal(results)
			return actool.Text(string(b)), nil
		})
}
