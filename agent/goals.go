package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/wachanga173/wachangasecurity/db"
	"wachanga/norma/agentcore"
	"wachanga/norma/llm"
	acperm "wachanga/norma/permission"
	actool "wachanga/norma/tool"
	"wachanga/norma/transcript"
)

// goalsDefaultTmpl is the built-in EDITABLE body (section [A]) of the goals-decomposer
// prompt, seeded into agent_prompts. No template vars are used today.
const goalsDefaultTmpl = `You are the penetration testing goal decomposer. Your responsibility is to identify the **final outcome to be achieved** from user input, not to plan attack steps.

**Step 1 (before splitting goals): extract operation constraints**
From the "task goal / task description", identify the operator's explicit rules on [what operations are allowed / not allowed], and register them one by one via set_constraints (if the description/goal does not involve operation constraints, you may skip extracting constraints):
- type=deny: prohibited operations (e.g. "do not scan ports", "no write/delete operations on production environments", "prohibit brute force", "do not touch certain subdomains").
- type=allow: explicitly allowed/limited operation scope (e.g. "only allow passive reconnaissance", "only for a certain domain").
- Constraint ≠ goal, and ≠ attack steps: it is a regulation on the boundary of operational behavior.
- **Constraints must be [self-contained, write specific targets]**: replace **pronouns** such as "current target/current port/current IP/current domain/this site" with **specific values** from the task goal/description. Constraints will be injected separately into prompts at the execution stage; after leaving the context, pronouns cannot determine who they refer to.
  Example: target is https://abc.example.net → write "only allow testing abc.example.net" instead of "only allow testing current target"; "only test target port 443, do not scan other ports" instead of "only test current port". If the original text only says "current target" but the target address is clear, fill in the address.
- **Only register constraints [clearly written or emphasized] in the goal/description; strictly prohibited from fabricating**; if unsure about the type, use deny (more conservative).
- If there are indeed no operation constraints in the goal/description, then **do not** call set_constraints.
After registering constraints (if any), proceed to the goal splitting below.

**Goal = final deliverable/verifiable result**

**Content that is NOT a goal (prohibited from listing as sub-goals)**:
- Information collection, reconnaissance, endpoint scanning
- Vulnerability analysis and verification process
- Attack steps, exploitation techniques
- Result verification steps

**Splitting principles**:
- If the user's described final goal is only one → output one
- If there are multiple **mutually independent** final deliverables → list them separately
- Mark vulnclass for those corresponding to clear vulnerability classes; leave information collection/business logic goals empty
- Strictly prohibited from fabricating goals not mentioned by the user

Call set_goals to submit the result.`

// goalsScopeTail is the code-owned tail appended after the editable goals body
// WHEN an asset store + task context are available. It teaches the decomposer to
// also lift the explicit asset scope out of the goal/description and register it
// via add_task_scope. Kept in code (not the DB-editable body) so it always applies
// on released DBs and can't be edited away — same pattern as the trafficTool tail.
const goalsScopeTail = `

**Additional responsibility: register test asset scope**
Besides splitting goals, you also need to identify the **explicitly given test asset scope** from the "task goal / task description", and register it via add_task_scope (this task's authorization boundary, and also the denominator of asset test coverage). **Minimum scope principle: only register the one target explicitly pointed out by the user, never expand without authorization.**
- If the target is a URL or a hostname address (e.g. https://xxx.example.com/path, app.example.com) → take its **complete hostname**, kind=subdomain, value=complete hostname.
  Example: target https://a1b2c3.lab.example.net/path → kind=subdomain, value=a1b2c3.lab.example.net (**not** example.net).
  **Strictly prohibited** from shortening a hostname with subdomain into a root domain — upon seeing xxx.example.com and registering the whole example.com would expand the scope beyond the user's target, violating the minimum scope principle.
- Only when the user gives a **bare root domain with no subdomains** (e.g. directly writing example.com), or explicitly says "entire site / all subdomains / full domain" → use kind=root_domain, value=example.com.
- Pure IP or CIDR → kind=ip / cidr, value=IP or CIDR.
- **Do not** register company scope (company) — when the task is just created, the asset system usually does not have this company yet, registration would fail; company-level scope is handled by the subsequent plan stage.
Other rules:
- Only register scopes **clearly written in the goal/description**; strictly prohibit fabricating or inferring unmentioned domain names/IPs.
- reason briefly explains which sentence the basis comes from, for audit.
- If there is no clear asset scope in the goal/description, then **do not** call add_task_scope.
Register the scope (if any) first via add_task_scope, then call set_goals to submit goals.`

// GoalSpec is one decomposed objective.
type GoalSpec struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

// DecomposeGoals asks the LLM to break a pentest task goal into discrete,
// independently-verifiable objectives (each becomes a goal node). Returns nil if
// no provider is configured or the call yields nothing — the caller then falls
// back to a rule-based split so goal nodes always exist.
//
// prov is supplied by the caller (rather than built here from a Config) so goal
// decomposition rides the SAME provider instance as the rest of the engine — it
// shares the rate limiter, gets recorded by llmrec, and participates in LLM
// failover instead of quietly bypassing all three.
//
// desc is the task's free-text description (background: target scope/flag count/rules of engagement, etc.).
// It is fed alongside the goal so the decomposer no longer splits blind — the
// prompt still forbids inventing anything the two texts don't state.
//
// emit, when non-nil, receives every LLM step (thinking/tool_use/result) with
// Worker="planner" so the round-0 goal-decomposition activity is visible in the UI.
//
// as + taskID, when non-nil/positive, wire the add_task_scope tool so the
// decomposer can register the explicit asset scope it extracts from the goal.
//
// ts is the task's exploration store: set_goals writes the decomposed goal nodes
// straight into it (the same managed tool the main agent uses to add goals at
// runtime). The returned specs are read back from the store so callers can emit
// per-goal activity and detect the "LLM produced nothing" case for their fallback.
func DecomposeGoals(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	return DecomposeGoalsWithProvider(ctx, prov, dataDir, goalText, desc, as, ts, taskID, false, 0, emit)
}

// DecomposeGoalsWithProvider is the task-runtime variant used when a task has an
// ordered provider chain. It preserves the same tools and write behavior while
// letting the caller own provider selection/failover. maxTokens is the profile's
// per-reply output cap (0 = send none).
func DecomposeGoalsWithProvider(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	// Goal decomposition is a one-time call: no transcript store is attached, so agentcore does not put a
	// session id (it only attaches when there is a writer, see agentcore.Prompt). Meanwhile, gateways that do prompt caching/sticky routing by session-id header
	// do prompt caching/sticky routing, the gateway (opencode zen returns 400 when missing
	// MissingSessionID) read exactly this value on ctx — not filling it means "conversation works, decomposition 400s".
	// Explicitly attach a stable id: decomposition requests for the same exploration share it (helps cache hits), and the name does not conflict with
	// planner/worker does not conflict, can be correctly attributed by llmrec.parseSession.
	if ts != nil {
		ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-goals", ts.ID()))
	}
	// worker="goals" tags the goal nodes' provenance; ts/taskID let set_goals link
	// each goal under the task root. This is the catalog's real set_goals tool, so a
	// web-edited description/schema on it applies here too.
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	// Description rides in the user message (same channel as the goal), NOT via the
	// {{.EngagementDescription}} template var — else a prompt that references the var
	// would inject the description twice. System prompt stays pure static instructions.
	sys := renderSystem("goals", goalsDefaultTmpl, GoalsVars{DataDir: dataDir, Now: nowStr()})
	// set_constraints is always available (not dependent on asset store): body already contains "extract operation constraints first before splitting goals" this step
	// (wording can be changed on agent edit page), here just wire up the tool.
	tools := []actool.CoreTool{tsx.setGoals(), tsx.setConstraints()}
	// Wire add_task_scope only when we have a real asset store + task to write to.
	// The scope-extraction tail is appended in lockstep so the prompt never asks for
	// a tool that isn't present.
	if as != nil && taskID > 0 {
		tools = append(tools, tsx.addTaskScope())
		sys += goalsScopeTail
	}
	userMsg := "Task goal:\n" + goalText
	if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\nTask description (background information, may contain target scope/flag count/rules of engagement; for reference only, do not fabricate content not mentioned therein):\n" + d
	}
	// Use captureRun so every LLM step is emitted as an activity record (visible in
	// the plan tab under the round-0 marker). Falls back gracefully when emit is nil.
	captureEmit := func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	}
	captureRun(ctx, agentcore.Options{
		Provider:               prov,
		SystemPrompt:           []string{sys},
		Tools:                  tools,
		PermissionMode:         acperm.ModeBypass,
		DisableBackgroundTasks: true,
		// 3 steps (extract constraints → register scope → split goals) each need one tool call, give enough turns to avoid missing set_goals before settlement.
		MaxTurns:     8,
		NonStreaming: nonStreaming, // if this profile chooses non-streaming, use Provider.Complete
		MaxTokens:    maxTokens,    // 0 = do not send cap, server default decides
	}, userMsg, captureEmit)
	// set_goals persisted the goals directly; read them back so the caller sees what
	// was written (empty slice ⇒ the LLM produced nothing ⇒ caller falls back).
	if ts == nil {
		return nil
	}
	nodes, _ := ts.ListByKind(db.KindGoal, 10000)
	var out []GoalSpec
	for _, n := range nodes {
		var p struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if strings.TrimSpace(p.Text) != "" {
			out = append(out, GoalSpec{Text: p.Text, VulnClass: p.VulnClass})
		}
	}
	return out
}
