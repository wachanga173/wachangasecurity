package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"wachanga/norma/harness"
)

// runTrace retains the latest tool call so an interrupted run can identify the
// operation that was still in flight.
type runTrace struct {
	startedAt time.Time
	id        string
	name      string
	input     string
	at        time.Time
	pending   bool
}

func (t *runTrace) start(id, name, input string) {
	t.id, t.name, t.input, t.at, t.pending = id, name, input, time.Now(), true
}

func (t *runTrace) done(id string) {
	if id == t.id {
		t.pending = false
	}
}

var reasonHint = map[harness.TerminalReason]string{
	harness.ReasonCompleted:         "The model normally ended this round but left no text summary; facts and assets are based on this round's tool call records",
	harness.ReasonMaxTurns:          "Reached step limit (MaxTurns): SDK has executed settlement and written back facts and assets, intent marked as exhausted for the planner to change direction and continue, not treated as failure",
	harness.ReasonTimeout:           "Reached single-run wall-clock budget (MaxDuration): at timeout, running tools are interrupted and settlement proceeds on the spot, writing back identified facts and assets, intent marked as exhausted",
	harness.ReasonModelError:        "Model or API call failed (network, authentication, rate limiting, provider 5xx, etc.); after retries exhausted, intent marked as blocked — transmission layer failure means this intent basically wasn't truly explored; check its execution process (get_worker_trace) before deciding to re-dispatch or change method",
	harness.ReasonBlockingLimit:     "Context length reached hard limit, request intercepted before sending; narrow intent granularity or compress tool returns",
	harness.ReasonPromptTooLong:     "Prompt too long and context compression retries exhausted, cannot continue execution",
	harness.ReasonImageError:        "Current model does not support multimodal content this round; switch to a vision-capable model or avoid tools returning images",
	harness.ReasonStopHookPrevented: "Stop hook prevented this round from ending, then failed to continue; check if task Guard rules are too strict",
	harness.ReasonHookStopped:       "Tool or hook actively stopped further execution, e.g. out-of-scope target or disabled command; check the interception note in the last tool_result",
	harness.ReasonAbortedStreaming:  "Run cancelled during model output streaming phase",
	harness.ReasonAbortedTools:      "Run cancelled during tool execution phase",
}

// terminalText renders a terminal event with no final text into a compact summary
// and a Markdown detail block.
func terminalText(ctx context.Context, term *harness.Terminal, tr *runTrace) (string, string) {
	reason := term.Reason
	aborted := reason == harness.ReasonAbortedStreaming || reason == harness.ReasonAbortedTools
	// Prompt may return ctx.Err directly without a terminal event. Preserve the
	// cancellation cause instead of falling back to an empty/unknown terminal reason.
	if reason == "" && ctx.Err() != nil {
		aborted = true
	}

	var sum string
	if aborted {
		_, short, _, ok := AbortReason(ctx)
		if !ok {
			short = "failed to get cancellation reason"
		}
		stage := "during execution"
		switch reason {
		case harness.ReasonAbortedStreaming:
			stage = "model output phase"
		case harness.ReasonAbortedTools:
			stage = "tool execution phase"
		}
		sum = "(run interrupted: " + short + "; stopped at " + stage + progressSuffix(term, tr) + ", not completed)"
	} else if reason == harness.ReasonMaxTurns || reason == harness.ReasonTimeout {
		sum = "(reached run budget limit (" + string(reason) + "), settled and wrote back facts" + progressSuffix(term, tr) + "; no text summary this time)"
	} else {
		hint := terminalReasonHint(reason)
		sum = "(no text summary, terminal state " + terminalReasonLabel(reason) + ": " + firstLine(hint, 80) + ")"
	}

	var b strings.Builder
	b.WriteString(sum)
	b.WriteString("\n\n")
	displayReason := terminalReasonLabel(reason)
	fmt.Fprintf(&b, "- **Terminal state**: `%s` - %s\n", displayReason, terminalReasonHint(reason))
	if aborted {
		code, _, why, ok := AbortReason(ctx)
		if ok {
			fmt.Fprintf(&b, "- **Interruption reason** (`%s`): %s\n", code, why)
		} else {
			b.WriteString("- **Interruption reason**: unable to obtain; the canceller may not have attached a named reason via context.WithCancelCause\n")
		}
	}
	if term.Err != nil {
		fmt.Fprintf(&b, "- **Underlying error**: `%v`\n", term.Err)
	}
	if aborted && strings.TrimSpace(term.Text) != "" {
		b.WriteString("- **Partial output generated before cancellation**:\n\n")
		b.WriteString(term.Text)
		b.WriteString("\n\n")
	}
	if term.Turns > 0 {
		fmt.Fprintf(&b, "- **Executed**: %d model rounds\n", term.Turns)
	}
	if !tr.startedAt.IsZero() {
		fmt.Fprintf(&b, "- **Run duration**: %s\n", roundDur(time.Since(tr.startedAt)))
	}
	if u := term.Usage; u.InputTokens+u.OutputTokens+u.CacheReadTokens+u.CacheWriteTokens > 0 {
		fmt.Fprintf(&b, "- **Cumulative tokens**: input %d / output %d / cache read %d / cache write %d\n",
			u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens)
	}
	if tr.name == "" {
		b.WriteString("- **Tool calls**: this run ended without issuing any tool calls\n")
	} else if tr.pending {
		fmt.Fprintf(&b, "- **Tool executing at interruption**: `%s` (ran %s, **no result returned**)\n\n  ```json\n  %s\n  ```\n",
			tr.name, roundDur(time.Since(tr.at)), firstLine(tr.input, 300))
	} else {
		fmt.Fprintf(&b, "- **Last tool before interruption**: `%s` (normally returned)\n", tr.name)
	}
	return sum, b.String()
}

func terminalReasonLabel(reason harness.TerminalReason) string {
	if reason == "" {
		return "context_canceled"
	}
	return string(reason)
}

func terminalReasonHint(reason harness.TerminalReason) string {
	if hint := reasonHint[reason]; hint != "" {
		return hint
	}
	if reason == "" {
		return "The run's context has been cancelled, but the underlying layer did not produce a Terminal event"
	}
	return "Unknown terminal state; harness may have added new TerminalReason, please supplement reasonHint"
}

func progressSuffix(term *harness.Terminal, tr *runTrace) string {
	var parts []string
	if term.Turns > 0 {
		parts = append(parts, fmt.Sprintf("%d rounds", term.Turns))
	}
	if !tr.startedAt.IsZero() {
		parts = append(parts, roundDur(time.Since(tr.startedAt)))
	}
	if len(parts) == 0 {
		return ""
	}
	return ", already ran " + strings.Join(parts, " / ")
}

// roundDur formats a duration into a compact human-readable string, rounded to
// the largest meaningful unit.
func roundDur(d time.Duration) string {
	secs := d.Seconds()
	switch {
	case secs < 1:
		return "<1s"
	case secs < 60:
		return fmt.Sprintf("%.0fs", secs)
	case secs < 3600:
		return fmt.Sprintf("%.0fm", secs/60)
	default:
		return fmt.Sprintf("%.0fh", secs/3600)
	}
}