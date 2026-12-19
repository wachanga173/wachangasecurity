# Changelog

All notable changes to WACHANGA are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.4.8] - 2026-12-19

### Added
- **Zero-Config Managed Auto-Install for Built-in Exploit Tools** — Added `norma/tool/exploit_install.go` and `SetManagedToolsDir` (`<dataDir>/tools/<key>`): built-in exploit tools (`nuclei`, `ffuf`, `gobuster`, `sqlmap`, `wapiti`) now auto-download and install into WACHANGA's managed tools directory on first use or via `action: "install"` / `"update"` (or **Install now** / **Update now** in **System → Tools**), with no `root_path` required from the user.
- **Standard OS Path Discovery** — `ResolveExecutable` checks `<ManagedToolsDir>/<key>`, `PATH`, and common OS install directories (e.g. `C:\metasploit-framework`, `/opt/metasploit-framework`, `~/go/bin`) automatically.
- **Managed Tool Install Endpoint** — Added `POST /api/tools/{key}/install` for one-click install/update from **System → Tools**.

### Fixed
- **Built-in Tools Have No Path Requirement** — Removed the `root_path` / `default_args` input fields from the 6 built-in exploit tools in **System → Tools** and kept External Tools focused on `kind=shell` custom tools.
- **`check_update` / `update_info` When Not Yet Installed** — Added `CheckExploitUpdate` so checking updates for an uninstalled built-in tool reports `installed: false, current_version: "not installed"` and the latest upstream version instead of failing; fixed `SQLMapUpdater` version parsing for 2-part versions (`1.10`) and `MetasploitUpdater` upstream version lookup (`version.rb`).

## [0.4.7] - 2026-12-19

### Fixed
- **Exploit Tool `check_update` / `update_info` Schema Validation** — Removed top-level `required` scan parameters from `nuclei`, `sqlmap`, `metasploit`, `ffuf`, `gobuster`, and `wapiti` so `action: "check_update"` and `"update_info"` no longer fail input validation without dummy targets; bumped `refreshBuiltinToolSchemas` to refresh existing DB schemas automatically.
- **Windows Python Alias Rejection** — Fixed `detectPython()`, `seedPythonInterpreter()`, and `FindPython()` to verify Python executes `--version` and skip broken Windows Store `Microsoft\WindowsApps\python3.exe` aliases, automatically repairing stored broken interpreter paths.
- **Direct Root Path & Update Configuration in UI** — Added `root_path` / `default_args` editing and always-visible version/update check controls inside **System → Tools** for the 6 built-in exploit tools, fixed `CustomToolDialog` wiping `exec` on `kind=shell` edits, and added quick **Configure** buttons to **System → External Tools** cards.

## [0.4.6] - 2026-12-18

### Fixed
- **Self-Update Checksum Manifest (`SHA256SUMS`)** — Fixed [.github/workflows/release.yml](.github/workflows/release.yml) to generate `SHA256SUMS` from inside `artifacts/` without the `artifacts/` path prefix so existing binaries can verify and install updates cleanly.
- **Self-Update Manifest Path Normalization** — Updated `parseSums` in `selfupdate/stage.go` to normalize any directory prefixes via `path.Base`.

## [0.4.5] - 2026-12-18

### Added
- **Executable Discovery (`norma/tool/resolve.go`)** — Added `ResolveExecutable`, `FindPython`, `SetPythonFinder`, and `PTYSupported` to automatically discover exact binaries and scripts (`.exe`, `.bat`, `.cmd`, `.ps1`, `.py`, `.sh`, `bin/`, `Scripts/`, and nested release directories) from a configured `root_path` or system `PATH`.
- **Exploit Tool Execution** — Implemented `execute()` and CLI argument builders (`buildExploitCLIArgs`) for all 6 built-in exploit tools (`nuclei`, `sqlmap`, `metasploit`, `ffuf`, `gobuster`, `wapiti`), resolving paths dynamically from the runtime updater registry or `PATH`.
- **External Tools Deletion Endpoint** — Added `DELETE /api/external-tools/{key}` to unregister external tools or clear `exec.root_path` on built-in exploit tools without removing system rows.

### Changed
- **Exploit Tools Wired into `AllDomainTools()`** — Added the 6 built-in exploit tools to `ToolSet.AllDomainTools()` so `ToolResolve` injects them into `pentest`, `ronin`, `auto`, and custom agents at runtime.
- **Actionable External Tool Hints & Discovery** — `ToolResolve` Bash hints and `discover_external_tools` now surface `root_path`, resolved `executable_path`, exact `command_prefix` (`invoke`), Python interpreter, and `pty_supported` status; `discover_external_tools` is bound by default to `auto`, `pentest`, `ronin`, `worker`, `planner`, and `mainagent`.
- **External Tools Registration** — `POST /api/external-tools` now updates `exec.root_path` and runtime updaters in place for built-in exploit tools and existing `kind=shell` tools instead of failing with `409 Conflict`, and the External Tools UI displays `Root Path` and supports all enabled agents.

### Fixed
- **Windows Interactive Shell Gate** — Gated `ShellSessionTools()` injection on `PTYSupported()` so Windows agents do not receive unsupported `shell_open` PTY tools.
- **Exploit Tool Updaters** — Registered `POST /api/tools/{key}/check-update`, synchronized updater registration across both `system=true` and `system=false` tools on startup, added mutex protection to `exploitUpdaterRegistry`, and fixed `.py`/folder resolution in all 6 `*Updater.GetCurrentVersion` implementations.
- **Test Suite & Scope Normalization Fixes** — Fixed `ParseAutoScopeLine` case-insensitive `"filing"` matching, `Manager.Cleanup()` process wait on Windows, and repaired pre-existing broken tests across `agent`, `db`, `notify`, `server`, and `norma/tool`.

## [0.4.4] - 2026-12-17

### Added
- **Built-in Exploit Tools (6 tools)** — Native exploit tools with auto-update from upstream GitHub releases:
  - **nuclei** — Template-based vulnerability scanner (projectdiscovery/nuclei)
  - **sqlmap** — Automatic SQL injection and database takeover (sqlmapproject/sqlmap)
  - **metasploit** — Penetration testing framework (rapid7/metasploit-framework)
  - **ffuf** — Fast web fuzzer (ffuf/ffuf)
  - **gobuster** — Directory/DNS/VHost busting (OJ/gobuster)
  - **wapiti** — Web application vulnerability scanner (wapiti-scanner/wapiti)
- **Auto-Update Mechanism** — Each exploit tool checks upstream GitHub Releases for updates via `action: "check_update"` and `"update_info"`
- **Auto-Registration on Startup** — Background goroutine registers exploit tool updaters from External Tools registry (root_path from exec JSON) on server startup
- **Wapiti Integration** — Full-featured web vulnerability scanner with modules (sql, xss, xxe, rce, ssrf, etc.), configurable scope, depth, output formats

### Changed
- **Exploit Tools Auto-Bound to Pentest & Ronin** — All 6 exploit tools now default-bound to pentest and ronin agents at seed time
- **Interactive Shell & Web Search Enabled by Default** — Pentest and Ronin agents now default to `interactive_shell=true` and `web_search=true` at seed time
- **Exploit Tools Available to Auto Agent** — Auto agent also receives exploit tools for platform operations

### Fixed
- **Exploit Tool Version Display** — System → Tools page now shows current/latest version, update availability badge, and "Check for updates" button
- **Exploit Tool Updater Registration** — Auto-registers updaters with correct install paths from External Tools registry on startup
- **System Tools Scan Error** — Fixed `scanTool` in `db/tools.go` to scan all 13 columns (was only 9), resolving the SQL scan mismatch that prevented built-in exploit tools (nuclei, sqlmap, metasploit, ffuf, gobuster, wapiti) from appearing in System → Tools page

---

## [0.4.3] - 2026-12-16

### Changed
- **External Tools: Root directory registration** — External tools now accept a root installation directory (e.g., `C:\tools\sqlmap` or `/opt/nuclei`) instead of a specific executable path. The agent discovers the executable at runtime, making registration work regardless of how users organize their tool folders.
- **External Tools: Documentation-first UI** — Removed per-tool "Register" buttons. Each tool now shows an info button (ℹ️) with comprehensive documentation: what it is, how it works, how to install, root path examples, executables included, and typical usage.

### Fixed
- **Windows Self-Update: SmartScreen block** — Strips Mark of the Web (Zone.Identifier alternate data stream) from the swapped binary after update, preventing "application has not made the new version known to be a valid update" errors on Windows.
- **External Tools: Registration error** — Fixed UX where users had to enter a path before clicking a specific tool's register button. Now uses a single "Add Manually" dialog for any tool.

---

## [0.4.2] - 2026-12-16

### Changed
- **External Tools: Manual-only registration (breaking change)** — The automatic scan endpoint has been removed. External tools are now registered manually only, providing a more stable and predictable experience:
  - Removed `GET /api/external-tools/scan` endpoint
  - Removed dynamic PATH-based discovery logic (no more `where.exe`/`which` calls)
  - Removed hardcoded path lists for all 14 common tools
  - UI now shows a curated list of 13 common tools (Metasploit, nmap, sqlmap, etc.) with metadata only
  - Users manually provide the full executable path when registering
  - "Add Manually" dialog is now the primary registration method
  - This eliminates scan failures, false positives, and "page could not load" crashes

### Fixed
- **External Tools page stability**: Robust error handling for manual registration
- **View in Tools button**: Fixed missing Link child causing page crashes

---

## [0.4.1] - 2026-12-16

### External Tools Registry (New UI)
- **System → External Tools** page: scan for installed CLI tools (Metasploit, nmap, sqlmap, nuclei, ffuf, gobuster, hydra, john, hashcat, Burp, ZAP, Python, Bash, PowerShell) and register them with one click.
- Auto-detects common install paths on Windows and Unix.
- Manual registration for custom paths.
- Creates `kind=shell` custom tools that appear as Bash environment hints for agents with Interactive Shell enabled (Ronin, Pentest, Worker, Planner, Main, Auto).
- Agents see registered tools in their Bash description and can launch them via `shell_open`.

---

## [0.4.0] - 2026-12-15

### New Built-in Agents

#### Ronin Agent (Chat-Driven)
- New built-in **Ronin** agent (`key: ronin`) — a masterless offensive operative for solo full-chain pentesting: recon → initial access → privilege escalation → lateral movement → persistence → exfiltration → cleanup.
- Interactive Shell enabled by default (persistent PTY sessions for `msfconsole`, SSH, REPLs).
- Unlimited run duration (`run_seconds: 0`).
- Toolset: asset management (`list_assets`, `insert_assets`), vulnerability reporting (`addFinding`, `list_findings`), company scope (`list_companies`).
- Custom operator doctrine prompt emphasizing depth-over-breadth, adversarial self-check, concrete evidence, and autonomous execution.

#### Pentest Agent (Updated)
- Completely rewritten prompt with detailed playbook covering: injection (SQLi, NoSQL, command, SSTI), auth/session (JWT, OAuth, MFA, session), access control (IDOR/BOLA, method tampering, role confusion), file handling (upload bypass, traversal/LFI, XXE, archive extraction), SSRF, deserialization, race/logic, client-side (XSS, CSP, postMessage), cache/infrastructure, GraphQL.
- Structured bypass ladder, serial chaining on real output, independent verification requirements, incremental recording conventions, and judgment/wrap-up discipline.

### Traffic Capture Viewer (New Page)
- **Global Traffic page** at `/function/traffic` — paginated, sortable table of all captured HTTP exchanges.
- Filters: host picker (with counts), method, status code, URL/body/path search, response size range, sort field/order, page size.
- Row click opens full request/response in dialog (`TrafficEvidenceViewer`).
- Host deletion via dropdown; two-click "Delete ALL traffic" confirmation.
- All filter state persisted in URL query params (shareable/bookmarkable).
- Status badge shows proxy address and capture enabled/disabled state.

### Configuration
- Both new agents default to **no LLM profile binding** — they follow the pool failover chain (active profile → priority-ordered fallbacks) automatically.

---

## [0.3.19] - 2026-12-12

### Notifications — Configurable Channel Types

#### Added

- **Channel type registry in database**: New `notification_channel_types` table stores channel type definitions (kind, label, description, region, default rate limit, secret keys, field definitions). Admin-manageable via **System → Notification Push → Channel Types** API.
- **Dynamic channel registry**: Go-side `notify.BuiltinChannels` map + `RegisterChannel`/`RegisterCustomWebhook` replace hardcoded registry. Built-ins register at startup; custom webhook variants (e.g., Slack, Discord, Teams, Mattermost) reuse the generic webhook implementation and are registered from DB on boot.
- **Admin UI for channel types**: Create/edit/disable channel types without code changes. Each type defines its own form fields (`field_defs` JSONB), credential fields (`secret_keys`), default rate limit, and display metadata.
- **Full internationalization**: All 6 built-in channels (DingTalk, Feishu/Lark, WeCom/WeChat Work, Generic Webhook, Telegram, Email) now use neutral "Global" region and "enterprise chat" descriptions. Removed China-specific marketing language from comments, labels, and fallback data.
- **Frontend driven by API**: Channel dropdown, form fields, and descriptions now load from `/api/notify/channel-types` with fallback to built-in defaults. Default new channel type is "Generic Webhook" (universal).

#### Changed

- **Notification meta endpoint** (`/api/notify/meta`) now returns channel types from DB instead of hardcoded registry.
- **Channel type constants** updated: `Feishu (including Lark)`, `WeCom / WeChat Work` in comments.
- **Default channel for new instances**: `webhook` (universal) instead of `dingtalk`.

#### Fixed

- **Region labels**: All built-in channels default to `Global` region in seed data and fallback definitions.

---

## [0.3.18] - 2026-12-11

### Startup & Windows Setup

#### Fixed

- **First-run crash and stack overflow**: Removed the unintentional infinite recursion in `findPGBin` when a directory lacks both `psql` and `pg_ctl`, and passed `PGDir` directly into `ensureDBRunning` so PostgreSQL initializes and starts before `config.json` is written.
- **Windows `pg_ctl` / `psql` startup hangs**: Redirected `pg_ctl start` output to `pg_ctl.log` instead of an OS pipe (preventing `cmd.Wait()` from hanging on handles inherited by background `postgres.exe`), required `PG_VERSION` via `hasPGData`, added URI/key-value `parseDSNHostPort` and TCP dial fallback in `pgReady`, and passed `-w` + `PGPASSWORD` to `psql`.

#### Added

- **Browser URL prompt on startup**: Binds the HTTP listener upfront and prints `Open WACHANGA in your browser: http://127.0.0.1:<port>` once listening.

### Traffic Recording & Evidence Storage

#### Added

- **Recording MITM proxy (`traffic`)**: Implemented `go-mitmproxy` + SQLite (`exchanges`, `exchange_bodies`) capture, `_ca/mitmproxy-ca-cert.pem` CA generation, dynamic upstream proxy routing, content-addressed `blobs/` spillover for bodies over 1 MiB, filtered pagination, host counts, staged deletion/rollback/recovery, archive export/import, and `traffic_search`/`traffic_get` agent tools.
- **Finding evidence store (`evidence`)**: Implemented `Record`, `Bind`, `Binding`, `WithBinding`, verified `OpenBody`, `StageFindingsExport`, `CopySnapshots`, `WithInstalledSnapshots` with rollback, and `Collect`/`RunGC` cleanup.

### Release, Self-Update & Interception

#### Fixed

- **Release CI & Self-update wiring**: Added static Next.js frontend build (`server/webui/dist`), `-tags embedui`, and `skills/` packaging to `.github/workflows/release.yml`; restored GitHub release coordinates, allowed hosts, and `wachanga-<ver>-<os>-<arch>.zip` asset naming in `selfupdate`.
- **Launcher & docs alignment**: Fixed `./cmd/artex` references in `README.md` and `server/webui_stub.go`, and added local `artex.exe` fallback in `start.bat`.
- **Intercept verdict parsing**: Updated `ParseVerdict` to accept both full-width and ASCII Chinese punctuation as well as the English `JudgeOutputContract` labels.

### Branding

#### Changed

- **Peter Wachanga SVG logo**: Replaced the Artex UI logos and icons (`web/public/logo.svg`, `web/src/app/icon.svg`, sidebar, login, and setup pages) with the Peter Wachanga SVG mark.

## [0.3.17] - 2026-12-09

### Release

#### Fixed

- Re-release of 0.3.16 as 0.3.17: the first `v0.3.16` tag failed in `actions/checkout` because checkout fetched the tag commit by SHA (`+a2e5fe…:refs/tags/v0.3.16`) and GitHub rejected the SHA want. The release workflow now checks out `ref: ${{ github.ref }}` with `fetch-depth: 0`, and tags must be lightweight tags on a commit already pushed to a branch. No functional changes.

## [0.3.16] - 2026-12-08

Continues versioning from the upstream project this repo was cloned from: the previous repo stopped at 0.3.15, so this repo's first release line continues as 0.3.16 instead of restarting at 0.1.

### Release

#### Changed

- **Release workflow now builds every supported OS/arch**: `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`, and `windows/arm64`, each as a trimmed static binary with the tag version injected via `-ldflags -X main.version`, plus `SHA256SUMS`.
- **Local release builder matches CI**: `./build.sh --release` uses the same target matrix and packages zips + `SHA256SUMS`.
- **Build path fixed to the actual main package**: `./cmd/artex` (the binary is still named `wachanga`).

### Localization

#### Changed

- **Full English pass with a strict checker**: `translate_all.py` now fails on any remaining Han character, including Han hidden as `\uXXXX`/`0xXXXX` code-point escapes; it excludes vendored `scope-sentry/` by default and can audit it explicitly with `--include-scope-sentry`.

### Branding

#### Changed

- **Logo refresh**: `assets/logo.svg` updated to the portfolio-derived purple mark used by the web app, as a compact header lockup.

## [0.3.15] - 2026-10-07

### Interception

#### Added

- **New built-in interception rule "Delete-type interface path"**: Previously built-in HTTP destructive rules only matched DELETE **method**, while many applications' delete interfaces use GET/POST, e.g. `curl 'http://t/api/user/delete?id=1'` would actually delete target data. Added a `deny` rule covering `/delete /del /remove /unlink /erase /destroy` (verb must be followed by delimiter; `/delivery`, `/details`, `/delta` won't false-positive). Existing instances get it on upgrade; can be disabled or deleted under **System → Command Interception**.
- **Model fallback approval token consumption viewable separately**: Approval calls previously had no independent metering attribution, cost could only be guessed. Now it's metered separately; under **System → Command Interception** → "Model Fallback Approval" switch, a new usage card adds — call count, input, output, cache read/write five cumulative statistics, plus a mini bar chart of daily consumption for nearly 30 days.

### Vulnerability Push

#### Added

- **Vulnerability discovery supports push to IM**: New **System → Notification Push** page can push scan discoveries to **DingTalk, Feishu/Lark, WeCom/WeChat Work, Generic Webhook, Telegram, Email** six channels. Same type can configure any number of instances, each instance independently sets enable/stop, rate limit, and filter rules.
- **Push timing in real-time and digest modes**: Real-time mode sends each hit immediately; digest mode merges into one message per global cycle (default 30 minutes), header gives new count and severity distribution. To do "high danger real-time, rest digest" just configure two channels separately.
- **Filter rules support four dimensions**: Minimum severity level, limit task/asset scope, vulnerability type keyword inclusion and exclusion (exclusion takes priority), whether to receive disposition status changes (default off). Message carries "View Details" button, target address from global "Callback Address" configuration, leave blank to not show button.
- **Delivery history and manual resend**: List each delivery's status, retry count, failure reason, and channel; filter by channel and status; failed items can be one-click resent (resend clears retry count).
- **Channel credential masked display**: Webhook address, signing key, Bot Token, SMTP password etc. only show masked values with tail hints; submission returns original as-is means "don't modify", clearing input deletes that field.

#### Fixed

> This section is conclusions from a security audit after the initial feature version completed; each item reproduced first, then fixed, then regression test added.

- **Fixed mask bypass via "change target address, keep credentials" (Critical)**: Config merge retained original values for "unmentioned keys" on all keys; so only change address, avoid mentioning credentials, server would send real credentials from library to arbitrary address, completely silently. Now once target address changes, every credential field must explicitly state — give new value, or explicitly leave empty to indicate no longer needed.
- **Fixed markdown channels zero escaping of untrusted content**: Vulnerability title and summary come from model output, asset URL from scan results; constructed title renders as clickable external link in DingTalk / WeCom / Feishu/Lark, image syntax rendered by client fetches and leaks reader IP. Now unified single-line + markdown meta-character escaping, escaping occurs at each channel's render outlet not shared title function.
- **Fixed delivery address SSRF surface**: Previously loopback, intranet and cloud metadata addresses all deliverable, and failure response first 200 bytes flow into `last_error` and delivery history display, constituting a half-blind read primitive. Now defend at **dialing stage**, covers DNS rebinding, refuses cross-host redirection; loopback and link-local addresses require explicit `WACHANGA_NOTIFY_ALLOW_LOCAL=1`, RFC1918 private network still allowed (internal self-built SMTP relay common).
- **Fixed push credential leak via error messages**: DingTalk's `access_token`, WeCom/WeChat Work's `key`, Telegram's bot token all in URL, and on delivery failure complete URL flows into `last_error`, delivery history, server logs, frontend hints four places. Now uniformly desensitized, only preserve `scheme://host` and underlying reason.
- **Fixed digest message truncated then entire batch marked delivered causing silent loss**: Truncated vulnerabilities neither in message nor failure list, delivery history shows success. Now changed to package **whole message**, only mark those loaded into this message, rest return to queue for next send without consuming retry count, message header writes how many more continue in next message.
- **Fixed lowest severity threshold typo causing filter silent failure**: `min_severity` written as `hgih` etc. typo, unknown level order defaults to 0, determination degenerates to always true, user thinks only collect high danger, actually all vulnerabilities poured into group. Now validate values on write path and list optional values.
- **Fixed `rate_per_min = 0` (no rate limit) unreachable**: Write layer silently changed explicit 0 to default value, operator thought rate limit disabled but actually still throttled. Default value moved to interface layer when field absent.
- **Fixed digest channel completely bypassing token bucket**: `rate_per_min` previously had no effect on digest mode. Now claimed count simultaneously subject to current round quota and memory ceiling.
- **Fixed failure disposition judged by whole batch max attempts, letting old deliveries drag new deliveries**: A delivery retried twice would drag all new deliveries in same batch into failed, new vulnerability gets no retry then permanently lost. Now decided per-item.
- **Fixed digest batch snapshot unparseable deliveries silently marked successful**: Such entries skipped during render but counted as successful with whole batch. Now explicitly judge failure and give reason.
- **Fixed single channel per-round delivery count possibly exceeding lease duration**: Multi-instance deployment, expired lease rows re-claimed, duplicated sent and double increment attempts. Now derive per-round limit from lease/single timeout, and assert relation of these constants.
- **Fixed Telegram truncation possibly cutting HTML entities**: Truncation avoided half tags but not `&amp` entity fragments, parser might refuse **entire message**. Now both avoided.
- **Fixed email channel judging temporary SMTP failure as permanent failure**: Greylist `450` etc. 4xx is temporary rejection, should retry later; previously all judged dead, servers with greylisting made every push fail on first attempt. Now distinguish by response code first digit, 4xx retryable, 5xx permanent failure.
- **Fixed submitting nested structure truly writing mask literal into DB**: Like `webhook.headers` object field can only be masked whole or submitted whole, putting mask sentinel inside object stored as real value causing auth silently fail. Such submission now explicitly rejected.

#### Design Notes

- **Vulnerability write transaction only does one blind INSERT**: `notification_events` and vulnerability written in same transaction, commit guarantees both atomic. This INSERT deliberately doesn't read channel table, doesn't run user filter rules, wrapped in `SAVEPOINT` — otherwise a misconfigured filter condition could abort transaction and prevent high-risk vulnerability from being stored.
- **Delivery uses lease acquisition, not long transaction**: `FOR UPDATE SKIP LOCKED` acquisition sets row to `sending` and pushes `next_attempt_at` to future as lease, no DB lock held during delivery; process crash leaving rows re-acquired after lease expires, self-healing and no infinite retry.
- **Rate limiting doesn't consume retry budget**: First calculate round quota via token bucket, then claim that many deliveries. Reverse order would let throttled deliveries white-count one attempt, three attempts budget exhausted by pure waiting then fall into failure.

### Testing Infrastructure

#### Fixed

- **Fixed company ICP ownership case cleanup order causing asset permanent residual**: `defer d.Close()` executes on function return, `t.Cleanup` after, so cleanup statements all fell on closed connection, errors discarded, test assets and companies permanently remained in DB, also caused other asset-count assertion tests to fail. Now close connection also via `t.Cleanup` and register first, let cleanup failures surface.

### Traffic

#### Added

- **Traffic list supports content retrieval, path / status code / length filtering and column sorting**: Filter row supports filtering by **response content** (full-text index), **path**, **status code** (exact value or `2xx` bucket), **response length range** filtering, table headers sortable by time, status code, response length, sort preference stored locally. Two new indexes added, existing instances automatically effective after upgrade; Agent tool query contract unchanged.
- **Traffic list adds "Clear All"**: Deletes all traffic records at once (ignoring current filter), and cleans up index no longer recorded historical host directories, after clear also performs full compaction and hints actual space released. Traffic evidence bound to vulnerabilities exists in independent evidence store, not affected.

#### Fixed

- **Fixed disk space not released after deleting traffic**: Index DB not enabled `auto_vacuum` at creation, file never shrinks; full-text index is `contentless_delete`, `DELETE` only writes tombstone without reclaiming postings — deleting traffic actually makes index larger (measured 6MB body → 16MB index, still 16MB after deleting all). Now new index DB enables `auto_vacuum=incremental`, after each delete background chunked full-text index merge and incremental reclaim, gradually return space to system (same scenario back to 104KB); reclaim releases write lock between blocks, doesn't block traffic recording.
  > Upgrade note: `auto_vacuum` can only be set at DB creation, so **existing instances' index DB remains old mode**, incremental reclaim is no-op on it (startup prints hint). Existing tombstone growth stopped after upgrade, already occupied volume reclaimed once via "Clear All" — that step converts DB to incremental reclaim mode, thereafter daily deletes take effect automatically.

### LLM

#### Fixed

- **Fixed custom session header not taking effect on "one-time LLM call" path**: Goal decomposition (round 0) and cold node compression are one-time calls without transcript store, context has no session id, gateway can't read that header — for endpoints like opencode zen that 400 on missing header, manifests as "round 0 fails, subsequent planner rounds completely normal". Now explicitly attach exploration-stable session id for these two paths, also lets LLM token usage be correctly attributed to corresponding exploration (previously not recorded at all).

### Tools

#### Fixed

- **Fixed MCP and custom tool output truncation not taking effect, large result flooding context**: MCP tool return previously not truncated at all, HTTP custom tool passed empty tool context, always used hardcoded 6000 chars instead of session-configured limit. Both paths now unified through `actool.Capture`: truncate by session `MaxOutputChars` (default 30000 chars), if `ToolOutputDir` configured spill full output to disk, message only keeps head fragment and file pointer.
- **Upgrade norma to v0.4.3**: harness layer uniformly executes `CaptureOnce`, any tool (including future additions) will no longer overflow context due to missing truncation.

### Deployment

#### Fixed

- **Fixed reverse proxy deployment activity stream connection issue**: SSE address previously unconditionally assembled as `${hostname}:8787`, reverse proxy to 443 deployment page loads from `https://domain/` but SSE pointed to unopened 8787 port, manifesting as activity stream repeatedly reconnecting. Now distinguished by `NODE_ENV`: production defaults same-origin, only `next dev` keeps `:8787` to bypass Next.js SSE buffering; `NEXT_PUBLIC_SSE_BASE` override retained. README supplemented reverse proxy deployment instructions.

### Discovery

#### Fixed

- **Fixed "By asset" view asset list overflow without scroll bar**: Outer card only gave `max-height` without determined height, scroll viewport percentage height couldn't resolve, so asset list when many assets either burst card or truncated and unscrollable. Now height upper limit directly set on asset tree native scroll container, adaptive with window height.

### Database

#### Fixed

- **Set connection pool upper limit**: `database/sql` default doesn't limit application's own open connections, pool unconditionally creates new when no idle connections, all the way to PostgreSQL `max_connections` (default 100) before rejection. Now capped at 32, excess queries wait for idle connection, same load manifests as slower rather than error; if `max_connections` lowered need to sync lower.
- **Improve connection reuse**: `MaxIdleConns` default is 2, concurrency over 2 connections used then closed, next request redoes TCP and PostgreSQL auth handshake. Now idle ceiling raised to same as total cap, plus 30 min connection lifetime and 5 min idle eviction, pool can naturally replace long-lived bad connections.

### Contributors

- [@wachanga](https://github.com/<your-org>/wachanga)

## [0.3.14] - 2026-09-24

### Task List

#### Added

- **Task list adds "Vulnerability" column**: Displays Severe / High / Medium / Low counts by severity tier, non-zero tiers colored by severity, at a glance each task's vulnerability scale and distribution.

#### Modified

- **"Description / Goal" two columns narrowed**: Overlong content ellipsized, hover to view full text, reduces long text squeezing list horizontal space.

### Exploration Graph and Planning Status Overview

#### Modified

- **Simplify planning status overview (graph_overview) and set quantity limits for each list**: Recent facts, ended intents, pending intents, cold digest summary and confirmed vulnerability details all changed to "latest window + count fallback", unshown ones queryable on demand; significantly reduces LLM context volume per round, avoids long task context bloat (associated task overview cold zone also throttled).

#### Fixed

- **Eliminate reverse duplicate edges between digest and finding in exploration graph after folding cold nodes**.
