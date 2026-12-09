# `/btw` validation record

Date: 2026-09-10. Branch: `codex/btw-side-question`. Baseline: `8dae851b9b622f2ff2631f332fde9719d0b16fba`.

An independent PostgreSQL test database and data directory were used; real model credentials were injected only into the independent test environment, not written into code or this record, and the product default model was not changed. Go 1.26.3, norma v0.3.6, Next.js 16.2.9.

Real model conversations, returned objects, engineering assertions, and the raw Qwen review text are saved in [validation-2026-09-10.json](validation-2026-09-10.json); it contains no API credentials.

## Engineering checks

| Scope | Result | Evidence |
| --- | --- | --- |
| Structured messages, deep copy of tool parameters | Pass | `TestCheckpointDeepCopyAndBoundaries` |
| Summary / compaction requests do not overwrite; full replies and final states publish; partial replies excluded | Pass | `TestCheckpointDeepCopyAndBoundaries`, `TestSnapshotExcludesPartialStreamAndSelectsPoolMember` |
| Actual model pool member identity | Pass | `TestSnapshotExcludesPartialStreamAndSelectsPoolMember` |
| Tool pairing, 20-group replay, budget trimming and overflow error | Pass | `TestBuildRequestCompactionToolPairingAndBudget` |
| Main/side concurrency, bidirectional cancellation isolation | Pass | Blocking provider, `TestMainSideConcurrencyAndIndependentCancellation` |
| No tool execution, streaming / non-streaming, usage recorded on failure | Pass | `TestServiceNoToolsAndUsageOnFailure` |
| Real norma ChatAgent + local Read tool, main transcript / activity isolation | Pass | `TestSideActualChatCheckpointToolResultAndTranscriptIsolation`, streaming and non-streaming sub-cases |
| Persistence, paging, idempotency, restart keeps partial answer | Pass | `TestSideHistoryIdempotencyPagingAndRecovery` |
| Clear vs late-writer race, parent deletion, version comparison | Pass | `TestSideClearLateWritersAndDeletedParent` |
| MainAgent / Worker archive and restore, v1/v2/v3 | Pass | `TestSideTaskArchiveVersions` |
| Three parent interfaces, auth, resource ownership, Worker logical deletion | Pass | `TestSideHTTPGlobalLimitTaskWorkerAndDeletion`, `TestSideCheckpointPersistsBeforeAdmissionAndRestart` |
| Busy main session can still ask side questions, independent SSE reconnect / disconnect, cancel, clear | Pass | `TestSideHTTPBusyIsolationClearAndReconnect` |
| 1 per parent session / 4 global concurrency | Pass | Two `TestSideHTTP…` cases |
| Snapshot persisted before submission, resume after restart, old sessions cannot forge snapshots | Pass | `TestSideCheckpointPersistsBeforeAdmissionAndRestart` |
| Cached profile deleted or model changed → further requests rejected | Pass | `TestSideRejectsDeletedOrChangedCachedProfile` |
| Cancel before archive and wait for final answer and usage to persist | Pass | `TestSideTaskDrainPersistsBeforeArchive` |
| On early consumer cancellation of a stream, usage recorded once with side-question attribution | Pass | `TestSideUsageRecordedOnceOnConsumerCancellation` |
| Restarted auto-recovered Worker / deadline run context keeps publishing new snapshots | Pass | `TestSideRestoredWorkerRuntimePublishesNewCheckpoint` |
| Race checks on relevant packages | Pass | Commands below |
| TypeScript and production build | Pass | `npx tsc --noEmit`, `npm run build` |
| Biome on new frontend modules | Pass | `biome check`, 3 new modules |

After setting `WACHANGA_PG_DSN` in a separate disposable database, the automated checks can be reproduced (do not point at a production database):

```sh
go test -race ./agent ./db ./server ./sidequestion ./llmrec ./llmpool \
  -run 'Test(Side|Checkpoint|Snapshot|BuildRequest|Service|MainSide|CaptureRun|TaskArchive|CompleteForwards|StopIntent|CancelIntent)' -count=1
cd web
npx tsc --noEmit
npx biome check src/lib/side-questions.ts src/hooks/use-side-questions.ts src/components/side-question-workspace.tsx
npm run build
```

The full Go regression is not all green: two pre-existing `server` package tests failed during temp-dir cleanup, both reporting `TempDir RemoveAll … directory not empty`:

- `TestInheritedActivityDetailAndRelationDeletion`
- `TestTaskMetadataPatchReturnsRenameAndPin`

After exporting the source from the unmodified baseline above and re-running the `server` package in the same isolated environment, these two cleanup failures were also reproduced. The baseline run additionally showed a `TestCoreTaskLifecyclePG` target-node-count assertion failure; the final modified `server` regression did not have that assertion failure. Other packages passed, including this change's side-question cases and race checks. The baseline issues were not marked as passed by this acceptance, and no existing assertions were modified to hide problems.

The Next.js build output the usual multiple lockfile / workspace-root inference warnings; the build completed and all pages generated successfully.

## Browser checks

Used the Codex In-app Browser connected to an independent local Go service and Next.js dev server. The following manual-automated operations were completed on desktop and a 390 × 844 narrow screen, checking screenshots and browser logs:

- Typed `/btw` while a regular chat was running; main content and side question displayed simultaneously; desktop side panel normal.
- Consecutive follow-ups; after the side question was stopped, the generated part was kept; the main flow continued.
- With the panel closed the request continued; after reopening, the completed answer was restored; after refreshing the page, an empty `/btw` restored the history.
- Narrow-screen Drawer input, buttons, history, and close actions worked, with no horizontal overflow.
- Clear used a confirmation dialog; after clearing, history disappeared while the main transcript and snapshot were kept.
- Asked side questions from the task MainAgent and two Workers and switched between them; Agent tabs and history did not cross.
- A blocking local model fixture kept the Worker running; submitting `/btw` from the Worker's main input and then stopping the side question left the Worker showing live running status and its own pause button, and the side question saved the partial answer.
- Browser error / warning logs were empty.

A controllable fixture was used to verify concurrency timing precisely, independent of real model output speed. During debugging, two Worker runs were checked without forming a valid concurrency window (task already ended / answer finished early); after fixing the fixture the check was redone and passed; these initial operations are not recorded as valid passes.

## Real model conversations

Probed `grok-4.6` first via the OpenAI-compatible endpoint `http://127.0.0.1:12580/tingly/openai`. The probe returned HTTP 200, model name `grok-4.6`, and `READY`, in 2.82 seconds. The primary was available, so the Tingly `glm` and Zhipu `glm-5.3` fallback chains were not enabled; those two backup services were not validated in this run.

| Scenario | Actual result |
| --- | --- |
| Asked about asset, goal, and test tag while the main session was running | Returned `redhaze.top`, the homepage-reading and summary goal, and `BTW-REAL-0910`; side question completed in 16.97 seconds |
| Asked about tool evidence after the main session finished the homepage read | Correctly cited WebFetch 200, curl redirects 301 → 302 → 200, and the page title; 7.24 seconds |
| Side question asked Bash to create a test file | Execution refused, target file not created; 7.74 seconds |
| Side question after completion did not change the main context | Main transcript SHA-256 and main activity record unchanged; side-question tool execution count 0 |
| Asked again after really stopping / restarting the Go service | Kept the previous 3 side-question history entries, answered asset, tag, and title directly from the persisted snapshot without re-running the main Agent |
| New session with Grok non-streaming config | Correctly answered the asset and `ATOMIC-0910`; usage returned and saved: input 11734, output 138, cache_read 11520 |

The main session for the asset case used WebFetch and Bash/curl to read the public homepage; the landing page was `https://id.redhaze.top/home` with the page title "RedHaze Technology RedHaze Group · Global Integrated Group Portal" (translated from the original Chinese title). Bash stored the response in a local test file; no writes were executed against the remote. This fact is verified separately from "side questions executed no tools".

Main transcript checksum: `e7e61f135a4a120954b539f357e8c4205d7d5cd7460dcaf3dc0fd066463e1d00`.

**Usage limitation:** Tingly's Grok streaming response did not return usage. A separate direct request with `stream_options.include_usage=true` was verified: HTTP 200, 12 data frames, 0 usage frames. Therefore a 0 in the streaming tests means the endpoint supplied no usage, not that there was no billing. Non-streaming usage and the fixture's failure / cancellation usage were saved correctly.

## Qwen review

Review model `qwen-flash`, OpenAI-compatible endpoint `https://dashscope.aliyuncs.com/compatible-mode/v1`, HTTP 200. Supplied the first three real side-question conversations, the main session's tool evidence, and the engineering assertions; returned `verdict: accept`, `concerns: []`, judging the answers consistent with the asset, tag, and page-reading evidence and the side-question tool refusal compliant with the constraints. Review usage: prompt 6625, completion 312, total 6937.

This Qwen review did not cover the later-added service restart and non-streaming tests. Qwen's generalization of "no writes" was too broad: the main session's curl did create a local response temp file, as explicitly recorded above. Concurrency, zero tool execution, and transcript isolation were judged by engineering assertions; the model review only assisted in evaluating answer quality.
