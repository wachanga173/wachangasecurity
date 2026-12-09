# Side-question long conversations and context budget

2026-09-11 fix. The previous implementation treated the request JSON's character count directly as tokens and inherited the main task's 32K output reserve, so HTML, JS, and tool results often caused normal side questions to be rejected too early.

## Open-source implementation cross-check

- [Grok CLI side-question context](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/agent/agent.ts#L739): excerpts snippets from the most recent user/assistant text, a character budget of about 2000, at most 400 characters per snippet. No continuous side-question history is maintained on this path.
- [Grok CLI independent request](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/utils/side-question.ts): independent cancel signal; output cap of 2048 tokens when the model supports it; no tools provided.
- [Grok CLI main-session compaction](https://github.com/superagent-ai/grok-cli/blob/fb97af83f06dca873281d60168430f06c8de6324/src/agent/compaction.ts): estimates tokens, keeps recent content, folds new content into the old summary, and handles cross-round truncation.
- [OpenCode session compaction](https://github.com/anomalyco/opencode/blob/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b/packages/core/src/session/compaction.ts): full-request estimate, output/buffer reserve, recent content plus rolling summary, tool-free summary requests; this implementation defaults to a recent budget of 8000 and a summary output cap of 4096 tokens.
- [OpenCode overflow recovery](https://github.com/anomalyco/opencode/blob/b3f1a96c6dd7adeb28b36dd11add1998fc84d67b/packages/core/src/session/runner/llm.ts): overflow recovery is attempted only when no assistant output has started yet; the recovered call does not re-enter the same overflow-recovery path.

WACHANGA borrows the independent output budget, recent content plus rolling summary, and limited recovery. It keeps norma v0.3.6 structured messages and tool pairing, does not copy Grok's text excerpts, and does not write OpenCode's main-session compaction events into the WACHANGA main transcript.

## Request budget and execution

- Messages reuse norma's per-content-block UTF-8 byte estimate with a 4/3 margin; system prompt, tool schema, and message framing overhead are counted on top. The estimate is not the model's exact token count.
- Side-question output defaults to at most 8192 tokens and never exceeds the output cap already set in the main configuration. The service environment variable `WACHANGA_BTW_MAX_OUTPUT_TOKENS` can set a cap of 256–32768; it does not change the product default model or main-task parameters.
- The input budget is the context window minus the output cap and a safety margin; unknown windows use the platform default of 200K. The safety margin is 5% of the window, minimum 128 and maximum 8192 tokens.
- Successful Q&A are loaded in ascending ordinal order, at most 20 per batch. At most 20 verbatim exchanges are kept, with a token budget of at most 1/4 of the input budget and no more than 16K.
- Excess exchanges are folded into the rolling summary. The summary carries historical sources and context time; a historical assistant answer is not new tool evidence, and on conflict the latest main snapshot wins.
- When the main context is still too long, only the old messages in the side-question copy are summarized, keeping at most 8K tokens of recent content; the cut point never splits a tool call from its result. An oversized single group goes into the summary as a whole.
- Summary input is split into UTF-8-safe chunks based on the actually remaining window, with an output cap of 2048 tokens; empty summaries, truncation, tool calls, or exceeding the summary budget are not cached. A single side question makes at most 12 summary calls, under the same 120-second timeout; hitting the cap fails explicitly instead of looping forever.
- If the model first returns context overflow before producing any text or tool call, one retry after further shrinking is allowed; if the estimated size did not drop, recovery stops immediately. Other model errors and partial streamed output do not trigger this recovery.
- All usage obtained, including summaries, failed attempts, and cancellations, accumulates into the same side-question request. When the provider does not return usage, only zero can be recorded; estimates must not be disguised as actual usage.

## Persistence and UI

`side_question_sessions.memory` stores the old Q&A summary, the covered ordinal, and the main-context summary cached by snapshot identity. `side_question_requests.context_info` stores the preparation phase, the actual number of replayed groups, summary usage, and budget estimates.

The summary is saved only while the original request is still running and the clear generation matches; clearing also clears the cache, and late writes do not restore cleared data. A new snapshot does not reuse the old snapshot's summary. Summary fields are saved with v3 task archives; when restoring an old v3 that lacks the fields, an empty object is filled in, and v1/v2 remain compatible.

POST accepts and returns the request first; preparation and compaction run in the background without holding the admission lock or a database transaction. SSE/history show the preparing, organizing Q&A, compressing copy, and answering phases; a compression failure is saved as the failed final state of that side-question request. The frontend keeps the error and restores the draft of the failed question, without a toast blocking the input box; history polling no longer clears submission errors.

## Validation record

- 19/20/21/50-group replay, retention of old conclusions across 20 groups, summary cache reuse across restart: automated pass.
- Overlong Chinese-language answers and code context, chunked request budget, tool pairing, snapshot unchanged, new-snapshot cache invalidation: automated pass.
- Summary failure/cancel/truncation/oversize/tool-return, clear race, call cap, single overflow recovery and no retry on partial streams: automated pass.
- Independent PostgreSQL pagination, restart, v1/v2/v3 archives, summary cache and budget metadata archive restore, old v3 missing new fields, 20 parent sessions sharing four concurrency slots: pass.
- Go candidate service build, frontend TypeScript check, Biome check on modified components, and Next.js production build in an independent directory: pass.
- Built-in browser with an independent UI fixture, verified at 1280×720 and 390×844: organizing phase, summary-range hint, draft recovery after failure, no toast error notification, no horizontal overflow, no console errors. Temporary fixture removed.
- Read-only replay of existing local Worker snapshots passed the new budget checks; e.g. Worker #3's 293085-character snapshot is no longer falsely rejected by local character counting. No external model call for this item.
- The real-conversation test that would send a private Worker snapshot to Grok was rejected by automated approval review, not executed, and not counted as a pass.
- 2026-09-11 00:37 backend restarted locally as requested by the user, reusing the original database, data directory, and login configuration. The running binary matched the candidate binary SHA-256; `/api/health` on both the backend and the frontend proxy returned healthy.

Validation commands (independent test database only):

```sh
go test -race ./sidequestion ./db ./server -run 'TestSide|TestCheckpoint|TestSnapshot|TestBuildRequest|TestService|TestMainSide|TestTaskArchive' -count=1
go build ./cmd/wachanga
npx tsc --noEmit
npm run build -- --webpack
```

The frontend production build used an independent copy to avoid overwriting the currently previewed `.next`. The candidate service was at `/private/tmp/wachanga-btw-budget-candidate`, copied to `/private/tmp/wachanga-btw-preview/wachanga` and started; the original binary backup is `wachanga.before-context-budget` in the same directory.
