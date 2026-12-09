# WACHANGA `/btw`

Regular chat, task MainAgent, and the current task's own Workers support independent side questions (btw). Type `/btw <question>` in the main input to submit; an empty `/btw` or the "Side question" button opens the history. Desktop uses a resizable-width side panel; mobile uses a Drawer.

Side answers are generated from the Agent context snapshot at submission time and support streaming display, follow-ups, stop, and clear. Closing the panel, refreshing the page, or disconnecting SSE does not cancel the model request. Stop affects only the current side question; clear cancels side questions and deletes the side-question history while keeping the main context snapshot.

## Implementation boundaries

Reuses Go, norma v0.3.7, Next.js, and the existing Markdown / ResizablePanel / Drawer / AlertDialog components; the norma source was not modified and no dependencies were added for side questions. Planner, Workers inherited from other tasks, and tool-type sub-task upgrades are out of scope for this change.

```mermaid
flowchart LR
    A[Main Agent QueryDeps] --> B[Actual Provider binding]
    B --> C[Immutable structured snapshot]
    B --> D[Main Agent normal tool loop]
    C --> E[(PostgreSQL latest snapshot)]
    E --> F[Snapshot + recent successful side Q&A + question]
    F --> G[SideQuestionService single Provider request]
    G --> H[(Independent side-question history and usage)]
    H --> I[Cumulative answer SSE / side panel]
```

- `capture.go` marks only main-loop requests via `Options.Deps.CallModel / CallModelSync`. The Provider decorator sits inside the concrete model, after the outer routing-pool selection, so it records the actually selected model; compaction and summary requests do not overwrite the snapshot.
- A snapshot is published at request start, on each complete model reply, and at run end state. A half-generated reply still in progress is not published; tool calls stay paired through norma's `MessagesForAPI`, and tool results enter the snapshot on the next main model request or at run end state. A stream abort keeps the last valid boundary.
- The snapshot deep-copies via JSON to preserve structured messages, system prompts, tool definitions, and generation parameters. Model inference holds no snapshot lock or database transaction.
- `SideQuestionService` calls the concrete Provider, generating a side-question summary first when needed; the final answer may retry once after shrinking only when the first context overflow happened before any text/tool output. It creates no agent session and does not touch the tool executor, main transcript, activity stream, or task graph, and does not go through the task model-switch chain. The answer keeps tool definitions for compatibility with the existing structured tool context; summary requests get no tools. Newly returned tool calls have no execution path.
- One running request per parent session, at most four per service process, 120-second timeout each. Side questions use an independent cancel context under the service lifecycle.
- Side-question requests keep a model-profile reference and a non-sensitive identity digest; credentials are fetched from the existing profile at request time. If the profile is deleted, or identity fields such as model, protocol, or address change, run the main Agent first to update the snapshot. Tests do not change the product default model.

## Persistence and recovery

`db/schema.sql` auto-creates `side_question_sessions` and `side_question_requests`. The former stores the parent resource, latest snapshot, run ID, version, and clear generation; the latter stores the question, cumulative answer, status, model, snapshot time, usage, event sequence, and page cursor.

Parent session keys use the conversation ID, or task ID + exploration ID + intent ID. Workers do not use reusable execution-slot names.

Snapshots are merged per parent session and flushed every 250 ms; the database compares `(run_id, version)` to prevent stale versions from overwriting. The selected snapshot is saved again before a side question is submitted. After a successful save, the large in-memory snapshot is released; on failure the pending version is kept. Cumulative answer content is written at most once per 250 ms as stream events arrive; the final state is saved immediately and retried a bounded number of times on database errors.

At service start, leftover `running` requests are marked `interrupted`, keeping the already-persisted partial answer and usage, without automatically replaying the request. The most recently saved context can be used directly for the next question. Old sessions without a snapshot must run the main Agent first; the context is not rebuilt from UI activity records.

Clear increments the clear generation and deletes the requests; conditional updates prevent late callbacks from writing back. Physical parent deletion relies on foreign-key cascade; Worker logical deletion deletes side-question data in the same transaction and rejects later stale snapshots. Task archiving first blocks new requests, waits for the main flow to stop, then cancels and waits for side-question persistence; the archive format is v3 and stays compatible with v1/v2 without side-question tables.

History is fully persisted, paged by ordinal cursor with at most 20 items per page. Model requests replay at most the 20 most recent successful Q&A verbatim, additionally bounded by a token budget; older Q&A are kept in an independent rolling summary. When the main context exceeds the budget, only the old part of the side-question copy is summarized, keeping recent structured tool calls and results. Summaries, preparation progress, and usage all count toward the side question's concurrency, cancellation, and 120-second timeout limits. See [Context budget and open-source references](CONTEXT_BUDGET.md).

## HTTP contract

The following paths act as `{parent}`, reusing existing authentication and resource checks:

- `/api/conversations/{id}`
- `/api/tasks/{id}/chat`
- `/api/tasks/{id}/intents/{iid}`

| Request | Returns and behavior |
| --- | --- |
| `GET {parent}/side-questions?before={ordinal}` | `items` newest first, independent `current` run state, `snapshot` metadata, `next_cursor`; a cursor of 0 means latest page / no next page |
| `POST {parent}/side-questions` | JSON `{ "question": "…", "client_request_id": "UUID" }`; a new request returns 202 with the request object; the same ID and question returns the existing object with 200 |
| `DELETE {parent}/side-questions` | Cancel and clear the current parent session's side questions |
| `GET /api/side-questions/{requestID}/events` | `snapshot` SSE events, `id` is an increasing sequence number, `data` is the full cumulative request object; `cleared` is sent on clear |
| `POST /api/side-questions/{requestID}/cancel` | Explicit cancel; the final state can be read from history or SSE |

Questions are capped at 4000 characters. Missing snapshot, model-profile change, busy same parent session, or idempotency-ID conflict return 409; the global concurrency limit returns 429. Every SSE connection first sends the cumulative state and does not rely on text chunks the client received earlier. The frontend merges by request ID + sequence and discards stale callbacks when switching parent sessions or clearing.

## Validation and references

Automated checks, real-model usage, and known limitations are in [VALIDATION.md](VALIDATION.md).

Independent-request reference [Grok CLI side-question.ts (pinned commit)](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/utils/side-question.ts); execution-isolation reference [OpenCode (pinned commit)](https://github.com/anomalyco/opencode/tree/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b). WACHANGA's context uses norma's structured messages; it does not stitch text together from frontend logs.
