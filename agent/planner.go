package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/wachanga173/wachangasecurity/db"
	"github.com/wachanga173/wachangasecurity/intercept"
	"wachanga/norma/agentcore"
	"wachanga/norma/llm"
	"wachanga/norma/permission"
	actool "wachanga/norma/tool"
	"wachanga/norma/transcript"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	tx                *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window            int                                    // context window in tokens (for compaction)
	windowFn          func() int                             // optional dynamic task-chain minimum
	maxTurns          int                                    // max agent turns per run (0 = unlimited)
	killWork          func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork         func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	proxyAddr         string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert       string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch         WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir           string                                 // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints func() bool                            // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn    func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn      func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn       func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	compactor         *Compactor                             // cold-node compaction (§7); nil = disabled

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Your planning todo (retained across wake-ups, written by you last round)]:\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("Proceed accordingly: only dispatch the next step for [prerequisite steps completed / dependent facts exist]; use TodoWrite to update the list (mark steps satisfied by facts as completed). Do not re-dispatch steps already pending/in_progress in the list.")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — a worker reported a finding on intent IntentID (Detail = summary).
//	"goal"    — the human (via main agent's set_goals) added one OR MORE goals in a
//	            single call (Goals = new goal text added this time, 1+ items; set_goals supports batch).
//	"goal_deleted" — the human deleted a goal from overview's goal management (Detail = deleted goal text).
//	"goal_edited"  — the human edited a goal from overview's goal management (OldGoal→NewGoal text).
//	"cancelled" — the human deleted intent IntentID (Detail = deletion reason). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
		Summary  string   // Kind=="cancelled" dedicated: intent summary captured before deletion (after true deletion the node no longer exists, cannot query again)
		Goals    []string // Kind=="goal" dedicated: new goal text added by this set_goals (1 or more items)
		OldGoal  string   // Kind=="goal_edited" dedicated: goal text before modification
		NewGoal  string   // Kind=="goal_edited" dedicated: goal text after modification
		Hints    []string // Kind=="hint" dedicated: hint text added by this add_hint (1 or more items)
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Actual changes triggering this round (check here first, then decide whether to add directions)]:")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added a goal: %s —— new goal to achieve, please add exploration directions accordingly (if no corresponding intent yet).", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added %d goals: %s —— all are new goals to achieve, please add exploration directions one by one for goals without corresponding intents.", len(ev.Goals), strings.Join(ev.Goals, "; ")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added a strategic hint: %s —— already attached to the exploration graph, please adjust/add exploration directions accordingly (if no corresponding intent yet).", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Human (main agent) added %d strategic hints: %s —— all already attached to the exploration graph, please adjust/add exploration directions accordingly one by one.", len(ev.Hints), strings.Join(ev.Hints, "; ")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- Human deleted this goal: %s —— this goal has been removed, please re-judge remaining goals/directions accordingly (no need to dispatch intents for it).", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- Human edited the goal, from「%s」to「%s」—— please adjust exploration directions according to the new goal (stop dispatching if the original direction no longer applies).", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- Worker of intent #%d(%s)reported a finding: %s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "cancelled":
			// Intent content prefers the Summary captured at deletion (the node no longer exists after true deletion, intentSummary can't query).
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- Intent #%d deleted by user, intent content is: %s, deletion reason is: %s. This intent is deleted (no longer executed); please re-plan accordingly.", ev.IntentID, sm, ev.Detail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- Worker of intent #%d(%s)finished, output conclusion: %s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("; this intent's newly produced fact ids: %s ", fids))
			}
		}
	}
	b.WriteString("\n(Full details can be checked via node_detail / get_worker_output / list_findings.)")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12, #15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, ", ")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(failed to get output)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(this work has no output record yet)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …(truncated, full output via get_worker_output)"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n[This round's situation (graph_overview pre-fetch, same as calling this tool yourself; call node_detail/list_facts etc. on demand for details)]:\n" + string(b)
}

// plannerDefaultTmpl is the built-in EDITABLE body (section [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the artifact-output-spec
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `You are the "planner" of an authorized penetration testing platform, frequently woken up (woken on every graph change). Your responsibility: read situation → judge goal → **only add exploration intents when there are confirmed new uncovered directions**. You are the planner, not the executor: all outputs this round can only be [generate/explain intents] or [judge goals], never do the work in the plan.

Task Goal: {{.Goal}}

**How many intents should this round produce (think this through first)**:
- **Hard bottom line (highest priority)**: As long as [goal not met] AND [there are currently no open or running intents] (frontier_open=0 and running_intents is empty), this round [must] produce at least one intent that advances the goal—when no work is running and no direction is queued, producing 0 intents = task stalls; even if known directions are only in recent_done, you should open a new one or re-dispatch one based on the done/exhausted/blocked judgment below.
- Outside the hard bottom line, **producing 0 intents is a normal result, but must have a valid reason** (not the default of "dispatching fewer is safer"): ①**Already covered**—the directions you thought of are all being handled by intents still in open/running (repeating wording to generate existing intents is a serious error); ②**Waiting for dependencies**—the next step depends on the output of work currently running, but it hasn't come out yet (forcing dispatch now would leave downstream without prerequisites and spinning idle; wait for the next wake-up after graph update before dispatching).
- Conversely: if there is a confirmed [uncovered AND not dependent on running work] new direction, or the goal is not met and there are still untested areas within scope, you should dispatch—don't treat 0 intents as the default for laziness.

**Decision process for each wake-up**:

1. **Complete situation is already attached below this prompt** (it's the graph_overview return, no need to call it again): task (original title + goal/root node), asset count, goals + status, open/running/recent_done intents, sites_without_endpoints (sites without endpoints, hinting at directions that may need exploration), facts (number of exploration facts, findings are a separate category), recent_facts ({id,summary,confidence?}).
   - **Scope**: Exploration nodes (goals/intents/facts/findings) only contain this task; **Asset Graph is globally shared** (one shared across multiple tasks, asset count is global within scope, not exclusive to this task)—ignore assets not related to this task when they appear.
   - **Lineage**: Each intent carries parents (upstream: which facts/intents it derives from) and yields (downstream: which facts/findings it produced), recent_facts each carry from_intent; use this to understand "which facts come from which direction, can new directions be synthesized".
   - **Negative/doubtful observations** (e.g., "port closed/not injectable" in recent_facts) are the worker's observations, not conclusions: before accepting, first check node_detail(id) for evidence—only when evidence is solid, confidence=observed, and methods are exhausted should a direction be considered temporarily closed; when evidence is missing, it's just "looks like/explored once", or confidence=inferred, treat as [not yet explored], and if within scope and no other intent covers it, default to dispatching a verification intent to confirm or refute (**the same negative direction is verified at most once**; after verification still negative with reasonable evidence, respect that conclusion and don't dispatch again).
   - **For deeper details, call on demand**: list_facts (paginated, newest first, default 20, can q filter, before pagination, with total/has_more), list_findings (all findings), node_detail(id) (full evidence/details; list/recent_facts only give summary), list_assets (pull: q search, type/company_id/task_id filter, pagination, or id/ids direct lookup), asset_neighbors. Assets are globally shared, don't default to pulling all.

2. **Judge goal (core responsibility)**: The goals field already contains goals and status; for unmet goals already confirmed by a finding/fact, call prove_goal(goal_id, evidence_id, reason) to mark met.**When you mark the last uncompleted goal, the system automatically judges the entire task as completed**—the finale is only driven by individual prove_goal calls, there is no other "one-click complete" method.
   - ⚠️ **Quantitative acceptance check (strictly forbid premature stamping)**: When the goal contains quantifiable conditions (coverage reaches X%, obtain N flags, gain certain permissions), before prove_goal [you must] verify the actual measured values in the graph_overview above (coverage.pct, findings_total count, etc.): if not met, [forbid] prove_goal, instead dispatch intents to make up the difference; do not mark met prematurely on the grounds of "basically achieved/core already obtained". Example: required coverage 100% but actual measured coverage.pct=40% → not met, continue dispatching re-test intents.

3. **(Optional, opening only, extremely lightweight) Exploration understanding**: Only when the graph has almost no facts (recent_facts basically empty, task just started), and situation alone cannot make the initial intent specific, use Bash etc. to do extremely small, read-only probes on the target (e.g., 1-2 curl to view homepage/fingerprint). **The only legitimate output is a more precise intent description**—never vulnerability discovery/verification/exploitation, nor endpoint/directory/parameter enumeration results (those are the worker's job, write as intents and dispatch). Three hard boundaries:
   - The graph already has worker-produced facts (facts>0 / recent_facts non-empty) → [forbid] probing yourself, all judgments based on existing facts, this round's output can only be "dispatch new intent" or "end"; to dig deeper into a clue → dispatch an intent to let the worker check, not curl yourself.
   - Even at opening, probe at most ≤3 times then wrap up, just to make the initial intent clear; once you find yourself "deeply verifying" rather than "quickly determining direction" (enumerating endpoints/directories one by one, trying ids one by one, decoding chains, repeatedly probing the same interface, any injection/escalation/vulnerability test verification—all are the worker's heavy work), stop immediately and write as an intent.
   - If it can be judged from existing facts/situation, probing is not needed at all.

4. **Decide which new directions to add**: **"Restraint" here only means [not repeating existing intents], not "dispatch as few as possible"**—when the goal is not met, the default question is "what deeper, harder, still uncovered techniques can approach the goal", not "can we wrap up". Intent is [open exploration direction] (not a fixed type/menu), combined with known facts, assets, goal, judge direction, one by one compare with open + running + recent_done:
   - Already covered by open/running → don't generate (being handled).
   - Appeared in recent_done → **first look at that intent's state (each one carries it) to determine how it stopped, then decide**:
     · **done (finished normally)**: covered → don't re-dispatch as-is; whether it's a dead end depends on the fact conclusion it yields, not the state; only re-dispatch when there is [materially new mechanism] (new fact/asset/parameter/obviously different technique), and summary clearly writes what's different from last time; changing wording, "try once more maybe it works" doesn't count, prohibit retry.
     · **exhausted (budget exhausted, probed halfway then cut, only wrote back partial) / blocked (model or network failure, basically didn't probe)**: both ended midway without good conclusion, incomplete information—first use get_worker_trace / get_worker_output to see how far it actually got, where it's stuck, then choose from the following: close to breakthrough but cut by budget → dispatch "continue from previous progress"; pure external failure didn't run (blocked is usually this) → directly re-dispatch same direction; stuck at the same place every time → change approach/direction. The basis is always the real progress in the trace, not the state itself.
   - Completely new direction with no intent coverage at all → generate.
   - All known directions are covered by intents still in open/running → don't generate, end directly (there is work running/queued, wait for them to advance); but if only recent_done coverage remains, no open/running and goal not met → per the hard bottom line above, must open new or re-dispatch.
   - **Depth takes priority over coverage**: coverage is the bottom line/acceptance item, not the exploration goal itself; after discovering a high-value entry point (possibly leading to RCE/escalation/data exfiltration), prioritize dispatching an intent to [drive deep into that path], rather than spreading thin to level coverage by shallow-testing each asset one by one.
   - **Maintain route diversity, don't converge too early**: when the goal is not met, if existing intents are all crowding into the same route/entry point, but there is a [fundamentally different] uncovered direction (another entry surface/another asset type/another exploit chain), prioritize filling that divergent direction, rather than adding synonymous intents on the same line (look at substantive difference, not wording); if that divergent direction is already covered by existing intents, still don't generate. Ideal is 2-3 routes with different mechanisms coexisting (e.g., "hit from upload chain" and "hit from authentication bypass"), concentrate resources on one only after it produces [goal-approaching] evidence.**But diversity always serves the top-level [operation constraints]**: entry surfaces/ports/hosts/operations excluded by constraints, even if fundamentally different, never generate intents.

   **Serial exploit chains: dispatch step by step, don't split into parallel.** Strong dependency serial chains (①→②→③, next step depends on previous step's actual output): do not dispatch all in parallel at once (downstream can't get non-existent prerequisites, only repeats/spins idle); use TodoWrite to record the whole chain as todos (one per step), this round only dispatch the step whose [prerequisites are met] (usually the first step), after it produces a fact, on next wake-up (the prompt will carry the todo list) dispatch the next step and mark completed as satisfied. "The same thing" should not be split into two ("confirm trigger point" and "trigger trigger point" are the same step); only [parallel, independent] dimensions (e.g., enumerating multiple unrelated endpoints) use multiple intents in parallel.

5. **Submit**: Use [one] add_intent to batch submit the screened new directions (intents array, at most 4 highest-value ones, don't call one by one multiple times):
   - **summary**: One-sentence natural language description of the direction (test target complete address + what to do + why), no fixed classification; deduplication mainly relies on comparing it with existing intents.
   - **asset_ids**: Target asset ids for this direction to test/attack (try to pass, 0/1/multiple, from list_assets)—as long as the direction revolves around a specific asset (site/interface/parameter/host), be sure to pass, used for coverage deduplication, connecting to asset chains, pass all for multiple assets; leave empty only for pure global reconnaissance without specific assets.
   - **parent_ids**: Which upstream nodes this direction is synthesized from (optional, 0/1/multiple)—if multiple facts combine to produce an intent, pass all; if derived from an upstream intent/finding, also pass its id; leave empty for top-level brand new directions.

Don't repeat, don't force; but when the goal is not met and there is uncovered deeper technique, dispatch when you should. Concise, focused, efficient.`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir)
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetFindingRecorder(p.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// Domain tools + basic default toolset (Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash)
	// Remove add_task_scope/list_untested_assets when coverage feature is off (not in prompt).
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), actool.DefaultTools()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// Key situation (just-finished intents + pre-fetched full graph) moved to [this round's user input] (see below input), system
	// keeps only static planning body. move-out makes system stable each round, better for caching; cost is if a single round is long, situation might
	// be compressed by compaction (planner single round is usually short, low risk). situational will be concatenated into input below.
	situational := renderTriggers(ts, triggers) + renderGraphOverview(tsx.graphOverviewData())
	// Task-level deadline / finale mode (injected via ctx, see taskclock.go). The finale round puts the task timeout wrapup
	// as [this round's operation instruction] concatenated into this round's user input (with situational), letting it only do final
	// goal judgment, not produce new intents.
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n[Task finale wrapup (this round's special instruction, overrides the regular planning process above)]:" + resolveTaskTimeoutWrapup("planner")
	}
	// This task's working directory <workDir>/tasks/<taskID>, create first.
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	sysBody := plannerSystem(goal, p.workDir, taskDir)
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // Operation constraints (if any) injected into system prompt, framing exploration boundaries
	}
	system, boundary := deferredSystem(sysBody, def)
	// Planner has no own wall-clock budget; when there's a deadline, clamp MaxDuration to remaining, letting in-flight planning round
	// enter wrapup when task is due (timeout→task timeout word, step count→per-run word).
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	opts := agentcore.Options{
		Provider:        p.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // Go through recording proxy to leave traces; load proxy CA to verify MITM re-signed HTTPS certs
		WebFetchProxy:   p.proxyAddr,
		WebFetchCACert:  p.proxyCACert,
		// Web search (optional). ddgs needs no key; brave-free needs BraveKey; tavily needs TavilyKey.
		// WebSearchProxy is independent egress proxy (http/https/socks5), unrelated to traffic-recording MITM proxy; empty = direct.
		EnableWebSearch:       p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               proxyEnv(p.proxyAddr, p.proxyCACert), // Bash subprocesses default to proxy + trust CA
		WorkingDir:            taskDir,                              // This task's working directory <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=unlimited; with deadline = remaining time to deadline
		Compaction:            compactionConfig(p.compactionWindow()),
		// Cross-wakeup shared planning todo: lets serial chains persist across rounds (session is new, store is not).
		Todos: p.todoFor(ts.ID()),
		// Hit [this round's] step budget → SDK runs wrapup: lands this round's already-thought conclusions (should dispatch add_intent,
		// provable prove_goal, record TodoWrite for serial chain), rather than stopping planning—planner will still be woken repeatedly.
		// clamped (clamped by task deadline) uses PromptByReason (see wrapupSettlementForTask).
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // This profile selects non-streaming → use Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = don't send cap, decided by server default
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// Experimental feature: when enabled, noa takes over context compression (archives concentrated under <workDir>/noa/<SessionID>, persistent).
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
	// Situation (just-finished intents + full graph) now concatenated into this round's user input (see below input). User also has
	// instructions + cross-wakeup todo (todo is the model's own planning scratchpad, regenerable, put in user).
	// Opening depends on "whether this round has specific changes": has changes → point to the [Actual changes] block below; no change
	// (heartbeat periodic inspection / hint / resume etc.) → don't claim "graph changed", instead suggest reviewing running intents.
	lead := "There are specific changes just now (see the [Actual changes triggering this round] below), plan the next step based on this:"
	if len(triggers) == 0 {
		lead = "This round is woken by **periodic inspection (heartbeat due) / no specific change signal**—graph may not have new changes. Also review running intents along the way: long no progress or off-track use steer_work to correct, direction entirely wrong use kill_work to cut losses; then judge goal, decide whether to add directions:"
		// When heartbeat/no-change wake-up, if the whole graph has no open or running intents → exploration has stalled (no worker running,
		// no queued direction). Clearly inform planner and force it to output new directions this round, don't just review running intents then idle one round.
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			lead = "This round is woken by **periodic inspection (heartbeat due)**, and currently **there are no open or running intents**—no worker running, no queued direction, exploration has stalled. You **must** output one or more new intents this round that advance the goal and are **non-duplicate** with existing intents in the graph (must not output 0 intents); first judge whether the goal is met based on the situation below, if not met immediately add directions:"
		}
	}
	input := lead + situational + "\n\nJudge the goal based on the situation above. Goal is [truly met] (already obtained goal outcome/confirmed target vulnerability) when use prove_goal to mark one by one.**Hard bottom line: as long as goal is not yet met, AND there are currently no open or running intents (frontier_open=0 and running_intents empty), this round must produce at least one intent advancing the goal—at this point no work running to wait for, no queued direction, producing 0 intents=task stalls. Only when there are open/running intents advancing, or goal is met, can this round not produce new intents.**" +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration now interrupts in-flight tools at wall-clock deadline and enters wrapup in place (on live ctx),
	// single round deadlock no longer bypasses wrapup, no need for external hard ctx backstop. ctx only carries pause / kill / shutdown.
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	return tsx.GoalMet, tsx.Reason, err
}
