package agent

import (
	"strings"

	"wachanga/norma/harness"
)

// Wrap-up (settlement) prompt: when an agent is terminated due to [step exhaustion (MaxTurns)] or
// [timeout (run_seconds/MaxDuration)], the SDK's settlement phase injects this prompt,
// letting the agent first persist identified but not-yet-written-back content, then output one summary,
// avoiding an incomplete ending.
//
// Each agent's wrap-up prompt can be overridden in the backend (stored in agents.wrapup_prompt);
// if empty, the built-in default here is used. Only [prompt body text] is editable;
// which tools are disabled and how many turns the wrap-up gets are code-fixed policies.

// WrapupOverride, if set, returns the stored wrap-up prompt for an agent key and
// whether a non-empty one exists. Wired by the server to the agents table (like
// PromptOverride for system prompts). nil / empty → the built-in default is used.
var WrapupOverride func(agentKey string) (string, bool)

// WrapupMaxTurnsOverride, if set, returns the admin-configured turn budget for the
// wrap-up phase of an agent and whether a positive one exists. Wired to the agents
// table. nil / ≤0 → the built-in per-agent default (wrapupTurnDefaults) is used.
var WrapupMaxTurnsOverride func(agentKey string) (int, bool)

// Built-in default wrap-up prompts, indexed by agent key. Worker reuses the historically hardcoded settleWrapUpPrompt
// (defined in worker.go), planner/mainagent each have one version; unmatched (custom agents) fall through to the generic default.
var wrapupDefaults = map[string]string{
	"worker":    settleWrapUpPrompt,
	"planner":   plannerWrapUpDefault,
	"mainagent": mainAgentWrapUpDefault,
}

// wrapupTurnDefaults: built-in defaults for each agent's wrap-up phase [own] turn budget (overridable by backend >0).
// All give 10 turns to ensure enough steps in wrap-up to persist data. Unmatched fall through to genericWrapupTurns.
var wrapupTurnDefaults = map[string]int{
	"worker":    10,
	"planner":   10,
	"mainagent": 10,
}

const genericWrapupTurns = 10

const plannerWrapUpDefault = "Your steps in this planning round are about to run out — note that only [this round] is ending, the system will still wake you again later as the situation changes to continue planning, this is not task termination, so you don't need to conclude all planning here. Land the conclusions you've figured out this round, don't let this round go to waste, but also [don't force intents just for wrap-up] (0 intents this round is a perfectly normal result): (1) If you've identified [exploration directions that should be dispatched now], submit them in one batch via add_intent (don't hold back what you've thought of); (2) For goals already proven achieved by some discovery/fact, call prove_goal to mark met (don't miss judging); (3) If you identify a serial exploit chain that needs step-by-step execution, record it with TodoWrite so it can be continued on next wake-up. After doing so, end this round directly, no need to output summary text."

const mainAgentWrapUpDefault = "Your steps are about to run out, this interaction will end. Do not initiate new exploration/operations. Please **in a single plain text sentence** summarize current progress, key conclusions, and suggested next steps to the user."

const genericWrapUpDefault = "You are about to be terminated due to budget exhaustion. First write back completed but not-yet-persisted results, then **in a single plain text sentence** summarize what you did and what key conclusions you obtained (this sentence will be displayed as the result of this run)."

// WrapupDefault returns the built-in default wrap-up prompt for an agent key —
// used by the admin UI as the "restore default" value and empty-field placeholder.
func WrapupDefault(agentKey string) string {
	if d, ok := wrapupDefaults[agentKey]; ok {
		return d
	}
	return genericWrapUpDefault
}

// WrapupTurnsDefault returns the built-in wrap-up turn budget for an agent key —
// used by the admin UI as the "0 = default N" hint.
func WrapupTurnsDefault(agentKey string) int {
	if n, ok := wrapupTurnDefaults[agentKey]; ok {
		return n
	}
	return genericWrapupTurns
}

// resolveWrapup returns the effective wrap-up prompt: the DB override (if set and
// non-empty) over the built-in default.
func resolveWrapup(agentKey string) string {
	if WrapupOverride != nil {
		if t, ok := WrapupOverride(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return WrapupDefault(agentKey)
}

// resolveWrapupTurns returns the effective wrap-up turn budget: a positive DB
// override over the built-in per-agent default.
func resolveWrapupTurns(agentKey string) int {
	if WrapupMaxTurnsOverride != nil {
		if v, ok := WrapupMaxTurnsOverride(agentKey); ok && v > 0 {
			return v
		}
	}
	return WrapupTurnsDefault(agentKey)
}

// wrapupSettlement builds the settlement config for an agent's run. Prompt and the
// turn budget are admin-editable per agent; disabled tools are code-owned policy so
// a user can't edit away the "stop probing" guardrail. Resolved fresh each run
// (reads DB live), so edits apply on the next run without a restart.
func wrapupSettlement(agentKey string, disabledTools []string) *harness.Settlement {
	return &harness.Settlement{
		Prompt:        resolveWrapup(agentKey),
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(agentKey),
	}
}

// ---------- Task-level timeout wrap-up words (see docs/task-level-timeout-and-settlement-design.md) ----------
//
// These are [two separate sets] from per-run wrap-up words: per-run says "your budget for this run is used up"; task timeout says
// "the entire task is due, about to end". Semantics are often opposite (especially for planner: per-run says "don't stop, keep planning",
// task timeout says "stop planning at the deadline, make final judgment"). Only configured for worker/planner.

// WrapupTaskTimeoutOverride / …TurnsOverride: DB overrides for task timeout wrap-up words and turns
// (wired to agents.task_timeout_wrapup_prompt / _max_turns, worker/planner only).
var (
	WrapupTaskTimeoutOverride      func(agentKey string) (string, bool)
	WrapupTaskTimeoutTurnsOverride func(agentKey string) (int, bool)
)

var taskTimeoutWrapupDefaults = map[string]string{
	"worker":  workerTaskTimeoutDefault,
	"planner": plannerTaskTimeoutDefault,
}

const workerTaskTimeoutDefault = "**The entire task has reached the timeout limit and is about to end** (not your budget for this run, but the whole exploration is due). This is the last chance: (1) [All] content you've identified but not yet written back must be persisted — new assets insert_assets, exploration conclusions/facts record_fact, confirmed vulnerabilities report_finding; (2) Do not start any new commands/probing; (3) **Finally, in a single plain text sentence** summarize your key conclusions on this intent."

const plannerTaskTimeoutDefault = "**The entire task has reached the timeout limit and is about to end** (not this round, but the entire task terminates). Based on [all] current facts and discoveries, make the final goal judgment: call prove_goal to mark met for goals already proven achieved by evidence (don't miss judging). **Do not generate any new intents** (intents dispatched now won't be executed either). After judging, conclude directly, no need to output summary text."

// TaskTimeoutWrapupDefault returns the built-in default task timeout wrap-up words for an agent (for backend placeholder/restore default).
func TaskTimeoutWrapupDefault(agentKey string) string {
	return taskTimeoutWrapupDefaults[agentKey] // not configured (mainagent/chat) returns empty string
}

// resolveTaskTimeoutWrapup: DB override (non-empty) > built-in default. Empty string means this agent has no task timeout words
// (non-worker/planner), in which case the caller should fall back to per-run words.
func resolveTaskTimeoutWrapup(agentKey string) string {
	if WrapupTaskTimeoutOverride != nil {
		if t, ok := WrapupTaskTimeoutOverride(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return TaskTimeoutWrapupDefault(agentKey)
}

func resolveTaskTimeoutTurns(agentKey string) int {
	if WrapupTaskTimeoutTurnsOverride != nil {
		if v, ok := WrapupTaskTimeoutTurnsOverride(agentKey); ok && v > 0 {
			return v
		}
	}
	return resolveWrapupTurns(agentKey) // default: fall back to per-run turns
}

// wrapupSettlementForTask builds settlement for a worker/planner run that is aware
// of the task deadline. See §5 of the design doc:
//   - clamped=true → this run is squeezed by task deadline: Timeout wrap-up = task deadline reached → task timeout words;
//     MaxTurns wrap-up = steps exhausted first within squeezed window, task still has minutes left → fall back to per-run words.
//   - clamped=false → task still early: both reasons use per-run words (degenerates to wrapupSettlement).
//
// The PromptByReason handed to harness picks based on [actual] reason at wrap-up time; mismatched without build.
func wrapupSettlementForTask(agentKey string, disabledTools []string, clamped bool) *harness.Settlement {
	perRun := resolveWrapup(agentKey)
	st := &harness.Settlement{
		Prompt:        perRun, // fallback (also the value for both reasons when not clamped)
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(agentKey),
	}
	if clamped {
		if tt := resolveTaskTimeoutWrapup(agentKey); tt != "" {
			st.PromptByReason = map[harness.TerminalReason]string{
				harness.ReasonTimeout:  tt,     // task deadline reached
				harness.ReasonMaxTurns: perRun, // steps exhausted first, task still has time left
			}
			st.MaxTurns = resolveTaskTimeoutTurns(agentKey)
		}
	}
	return st
}
