package agent

import (
	"context"
	"errors"
	"fmt"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", "User paused the task",
		"The user paused the task via the task control interface (POST /api/tasks/{id}/control, action=pause). This Planner/Worker run was actively cancelled; running intents return to frontier(open), and after task resumption they will be reclaimed and re-executed from the start")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "Orchestrator Agent paused the task",
		"The Orchestrator Agent called the pause_task tool to pause this task. This Planner/Worker run was actively cancelled; running intents return to frontier(open), and will be re-executed after resumption")
	AbortTaskDeleted = cause("task_deleted", "Task deleted",
		"The task is being deleted (DELETE /api/tasks/{id}); the deletion barrier has cancelled the task's running Planner, Worker, and Main Agent; results of this run will no longer be used")
	AbortPausedOnReload = cause("paused_on_reload", "Backend restored the task's paused state",
		"On backend startup, the task's paused state was restored from the persisted database state. This run was cancelled; normally there are no running Agents during recovery")
	AbortGoalMet = cause("goal_met", "Planner determined task goal is met",
		"The planner determined the task goal is met and set the task to done, then cancelled running Workers; these intents are marked stopped, not failed")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "Task timeout settle wait time exhausted",
		"After the task reached timeout, the engine waited for running Workers to settle gracefully, but the 90-second drain grace period was still insufficient, so execution was hard-cancelled; intents are marked exhausted, and facts and assets already written during the settle phase are retained")

	// Per-work context.
	AbortKilledByPlanner = cause("killed_by_planner", "Planner terminated this intent",
		"The planner called kill_work to actively terminate this intent, usually indicating the direction went off track or no longer has value; the intent is marked stopped and will not be automatically reclaimed")
	AbortWorkPausedByUser = cause("work_paused_by_user", "User paused this Worker intent",
		"The user paused the running Worker. This call was cancelled, and the intent transitions to paused; already registered intents, facts, findings, and activity records are all retained; after resumption it re-executes from the start")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "User deleted this Worker intent",
		"The user deleted the running Worker. This call was cancelled; after the Worker exits the write area, the server handles the intent according to the user's chosen deletion mode — soft delete marks it as deleted and retains all output, hard delete cascades to remove this intent and its downstream nodes supported only by it")
	AbortWorkFinished = cause("work_finished", "Worker has normally ended and released context",
		"The Worker has normally ended, and the engine releases its context resources in detachWork. This is not a run interruption; if it appears in interruption messages, it indicates a race between cancellation and settle events")
	AbortPausedRaceGuard = cause("paused_race_guard", "Reject new runs during task pause",
		"While the task is paused, the engine rejects issuing new execution contexts to prevent a race between claim and pause from causing Workers to continue starting; claimed intents return to frontier")

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", "User stopped this conversation turn",
		"The user clicked stop, actively aborting this Main Agent or Conversation Agent run. Already generated activity records are retained; you can continue sending the next message")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "Task paused and Main Agent conversation aborted",
		"When the user pauses the task, the running Main Agent conversation is also cancelled synchronously. Already generated activity records are retained; after task resumption, this turn's message will not be automatically replayed")
	AbortChatTurnFinished = cause("chat_turn_finished", "This conversation turn has normally ended and released context",
		"This conversation turn has normally ended, and the server is releasing this turn's context resources. This is not a run interruption; if it appears in interruption messages, it indicates a race between cancellation and settle events")

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", "Backend process is shutting down",
		"The backend process received SIGINT or SIGTERM and is restarting, updating, or shutting down. All running Agents will be cancelled; after restart, residual running intents will be reset to open and re-executed")
	AbortRunHardTimeout = cause("run_hard_timeout", "Single run hard timeout backstop triggered",
		"A single run exceeded the soft wall-clock budget plus extra grace, indicating that a model request or some tool did not return for a long time, preventing normal turn boundary settlement. Please focus on checking the last unreturned tool call before the interruption")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "Upstream context reached deadline",
			"Upstream context reached deadline, but the setter did not attach a named reason via WithTimeoutCause: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "Canceller did not attach a named reason",
			"The upstream context was cancelled, but the canceller did not attach a named reason via context.WithCancelCause; please register a reason in agent/cancelcause.go and connect it to this cancellation point", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
