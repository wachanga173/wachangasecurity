---
name: api-recon
description: Invoke this skill when collecting website API endpoints.
---

# API Recon (Frontend Interface Reconnaissance)

Under **authorized** conditions, discover as completely as possible: **backend APIs** (paths, methods, parameters, response bodies), **frontend routes**, and **UI feature triggers** (tabs, modals, table actions, etc.).

---

## Boundaries and Prohibitions (Agent Must Read · Violation Is Out of Bounds)

This skill performs **API / parameter surface reconnaissance only**; it is NOT the vulnerability discovery or exploitation phase.

### Task Boundaries

| Scope | Allowed | Prohibited |
|---|---|---|
| **Objective** | Enumerate paths, methods, parameters, routes, UI triggers | SQLi/XSS/IDOR/brute-force/fuzzing vulnerabilities, packet-tampering attacks, destructive actions |
| **Authentication** | Hook + stub/mock to bypass **client-side** login gates | Asking the user for or guessing credentials; attempting real login form submissions |
| **Runtime** | Hook interfaces without credentials and use mock responses so the SPA enters the post-login shell | Workflows that depend on a real backend session to continue |

### Credential-less Dynamic Analysis (Phase 3 Default)

1. Use `preload.js` / `runtime_harvest.js` to **intercept and stub** login, permission, menu, and other bootstrap endpoints;
2. Return mock bodies with **valid structure, success status codes, and empty data** for business query endpoints;
3. Allow the frontend to render post-login pages even without a backend or under 401 responses, triggering more XHR/fetch/WebSocket calls;
4. **Empty data, blank tables, and placeholder UI are expected** — do not pivot to real login or vulnerability testing because of this.

**In short**: Use mocks to expand frontend routing and component mounting, and **record outbound requests only**; what the backend returns does not matter—what matters is **which endpoints the frontend will still send**.

### Hard Process Prohibitions

| Prohibited | Alternative |
|---|---|
| Grepping/curling/reading the main entry `index-*.js` to extract API paths before completing Phase 1 | Run `OUTDIR/harvest_static.py` |
| Hand-writing `extract_apis.py` or similar scripts to replace harvest | Modify `OUTDIR/harvest_static.py` and rerun |
| Repeating the same failed grep/command ≥2 times | Change strategy: read tool_logs, modify harvest, consult reference |
| Skipping Gate A/B and running the original files in `scripts/` directly | Copy to OUTDIR and adapt to the target |
| Real username/password, OTP, OAuth, or other authentication | Use stub/mock (see above) |
| Skipping stubs to "fetch real data" for IDOR/injection testing | Record outbound only; stay within recon boundaries |
| Deletion, exporting sensitive data, bulk writes, or other irreversible actions | Same for coverage clicking |
| Claiming all pages and endpoints are captured before completing runtime + dynamic enumeration | See "Definition of Done" or note limitations |
| Claiming all parameters are captured before completing parameter trigger matrix + diff | Phase 3b matrix + Phase 5 diff |
| Inferring required/optional from a single runtime sample | Multi-sample diff or validation rules / error-based inference |

---

## Two-Layer Model + Runtime Modes

| Layer | Output | Ceiling |
|---|---|---|
| **Static** (JS bundle) | Full endpoint paths, route drafts, candidate payload-assembly fields | No HTTP methods; parameters require Phase 1b; misses runtime-concatenated URLs |
| **Runtime** (live session) | Methods + bodies + responses + dynamic URLs + WS/SSE; multi-sample diff completes parameters | Pages must actually render to fire requests; a single sample is insufficient for required/optional |

| Runtime Mode | Engine | Best For |
|---|---|---|
| **depth** | `runtime_harvest.js` (Puppeteer) | API inventory, METHOD/params/response bodies, WS/SSE, reproducible batch runs |
| **coverage** | browser + `preload.js` | Clicking tabs/modals/tables for deeper feature coverage |
| **both** | depth first, then coverage | Most complete, longest runtime |

**Parameter methodology** (no generic script): use harvest/regex for paths; for parameters use **anchor window expansion + UI binding chain + multi-sample diff + error-based inference** (see [reference.md](reference.md) Section J for grep recipes).

---

## Definition of Done

Recon may be declared complete only when all items are satisfied:

- [ ] **Static**: Phase 1 harvest produces `api_static.txt`, `routes.txt`, and `js/`
- [ ] **Runtime**: At least one of depth or coverage; coverage/both must have **active Hooks + dynamic enumeration loop**
- [ ] **Shell Entry**: Visiting business paths does not redirect to `/login` (watch hash routing)
- [ ] **Parameters**: coverage/both completes the parameter trigger matrix + `param_samples.json`; Phase 5 merges into `params_merged.json`
- [ ] **Depth** (if module pages are blank): Phase 4 reconstructs the permission tree and reruns until **module-level APIs** appear (not just locale/bootstrap)
- [ ] **Delivery**: Phase 5 outputs are complete (see Phase 5 Outputs table); `insert_assets` writes service and endpoint assets

---

## Scripts and Gates

`scripts/` contains reference templates only; **running the originals directly** as final results is **prohibited**.

**Rule**: Read first → adapt to target → write into `OUTDIR` (e.g., `recon/`) → log in `CHANGES.md`; if incompatible, rewrite following the methodology and borrow structure only.

| Gate | When | Reference Script → OUTDIR Copy | Common Required Edits |
|---|---|---|---|
| **A (Static)** | After Phase 0, **before first** harvest/spider run | `harvest_static.py` / `spider_mpa.py` | **Default regex works directly for most sites**; only adjust endpoint regex, webpack/Vite `publicPath`, or MPA exclude/cookie when manifest/dialect mismatches |
| **B (Runtime)** | After Phase 2, before running depth/coverage | `runtime_harvest.js` / `preload.js` + `config.json` | Cookie/localStorage keys, neutralize success value, stubs, login regex, api prefix, hash/history |

**Mandatory SPA Order** (non-interchangeable; Phase numbers take precedence over "explore before scripting"):

| Step | Required | Prohibited |
|---|---|---|
| After Phase 0 completes | Next Bash command = `python3 OUTDIR/harvest_static.py <URL> OUTDIR` | curl/grep/Read main entry `index-*.js` (usually >500KB) |
| Gate A | Copy script → make minimal edits if needed → **run immediately** | Manually extracting APIs first to decide whether to harvest |
| Before Phase 1 completes | Verify output with `wc -l`; on 404, adjust harvest and retry | Hand-writing extract scripts; repeatedly grepping undownloaded URLs |
| From Phase 1b onward | Grep only `OUTDIR/js/*.js` | Using main bundle instead of harvest |

- ✅ Copy `harvest_static.py` → (optional) edit regex → **run immediately**
- ❌ curl main bundle → grep repeatedly → write temporary extract → harvest last
- **MPA**: After Phase 0, next Bash command = `python3 OUTDIR/spider_mpa.py ...`

---

## Tool and Output Constraints

| Constraint | Description |
|---|---|
| Large files | `index-*.js` >100KB is **prohibited** from Read/grep into context; process in batch via OUTDIR scripts |
| grep output | Must pipe `\| head -20` or use `-m 5`; keep only path summaries in conversation, never paste bundle snippets |
| Verification | Use `wc -l`, `ls \| wc -l`; do not Read entire directories |
| Initial regex probe | Optional, ≤1 time, only on small chunks ≤50KB or HTML; formal static analysis relies on harvest |
| reference | Recipes/templates/troubleshooting are in [reference.md](reference.md); do not inline the full text repeatedly |

---

## Execution Roadmap

```
Phase 0 Classification + OUTDIR
  → Gate A → Phase 1 harvest (★ Run Immediately ★)
  → Phase 1b Parameter Reverse Engineering
  → Phase 2 Three Auth Gates → config.json
  → Gate B → Phase 3 Runtime + Parameter Matrix
  → Phase 4 Permission Tree (if needed) → Rerun Phase 3
  → Phase 5 Merge Report + insert_assets batch insert all discovered service and endpoint API assets; never omit discovered assets when inserting
```

Check off sequentially; **do not enter the next Phase until the previous item is complete**.

1. [ ] **Phase 0**: Initial SPA/MPA probe; create `OUTDIR` → [Phase 0](#phase-0--classification)
2. [ ] **Gate A + Phase 1**: Copy script → **immediately** harvest → verify with `wc -l` → [Phase 1](#phase-1--static)
3. [ ] **Phase 1b**: Anchor window expansion + binding layer → `param_candidates.json` → [Phase 1b](#phase-1b--parameter-reverse-engineering)
4. [ ] **Phase 2**: Three auth gates → `config.json` → [Phase 2](#phase-2--three-auth-gates)
5. [ ] **Gate B**: Adapt runtime scripts → [Phase 3](#phase-3--runtime)
6. [ ] **Phase 3**: depth / coverage / both; confirm shell entry; parameter trigger matrix → `param_samples.json`
7. [ ] **Phase 4** (if needed): Permission tree → patch stubs → rerun Phase 3 → [Phase 4](#phase-4--permission-tree-reconstruction)
8. [ ] **Phase 5**: Merge outputs + report + `insert_assets` → [Phase 5](#phase-5--merge-and-reporting)

---

## Phase 0 — Classification

Fetch the entry HTML and **create `OUTDIR`** (do not modify `scripts/` inside the skill):

- **SPA**: Empty shell + `<div id=app>` + chunks → Phases 1–5
- **MPA**: SSR + `<form>`, no endpoint bundle → after Gate A:

```bash
python3 recon/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
```

Produces `forms.txt`, `links.txt`, and `api_inline.txt`. If SPA has forms ≈ 0 → switch to Phase 1.

---

## Phase 1 — Static

Follow [Scripts and Gates](#scripts-and-gates) · [Tool and Output Constraints](#tool-and-output-constraints).

```bash
python3 recon/harvest_static.py <BASE_URL> <OUTDIR>
```

harvest: parses HTML scripts → webpack/Vite manifest → downloads all lazy chunks → produces `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt`.

```bash
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```

- Chunk count vs manifest: on 404, adjust harvest and retry; do not manually curl chunks one by one
- Too few `api_static.txt` entries → relax the endpoint regex in OUTDIR and rerun (see reference)

### Phase 1b — Parameter Reverse Engineering

Paths come from Phase 1; parameter fields must be reconned separately. Follow grep rules in [Tool and Output Constraints](#tool-and-output-constraints).

**Completion criteria**: For key endpoints, be able to answer — field name, transport location, inferred type, required/optional, sample value, confidence.

#### 1b.0 — Transport Formats

| Format | Where Params Live | Static Priority Targets |
|---|---|---|
| REST JSON | body + query | Near path anchors: `(params\|data\|body)\s*:\s*\{` |
| GraphQL | `variables` | gql templates, `$page: Int` |
| Traditional form | urlencoded | `<form>`, `FormData` |
| File upload | multipart | `FormData.append` |
| Path parameters | `/user/:id` | Route table + `useParams` / `$route.params` |
| Encrypted/signed | Wrapped into `sign`/`data` | Hook encryption function inputs (reference Section D) |

Output: annotate each endpoint with `transport: query|json|form|graphql|encrypted`.

#### 1b.1 — Anchor Window Expansion

Use known paths as anchors and expand the context window to locate payload-assembly objects:

```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```

| Wrapper Layer | Parameter Clues |
|---|---|
| axios instance | `data` / `params` |
| Unified request | Interceptor-injected global fields |
| OpenAPI client | Generated method signatures |
| React Query / SWR | Second argument to hook |
| Vue composable | Composable input arguments |

Type residues: `yup`/`zod`/rules, `Form.Item name=`, embedded Swagger.

→ `param_candidates.json`: `{ path, fields[], source: "static-callsite", confidence }`

#### 1b.2 — Binding Layer

```
Form field → onFinish/handleSubmit → transform → API payload
```

| Binding Source | Technique |
|---|---|
| Form submit | Follow submit → transform → API |
| Table search | `getFieldsValue()` → `params` |
| Routing | `:id` / `?tab=` |
| Interceptor | Global `tenantId`, pagination, sign |
| Enum select | `options` → API enum values |

In DevTools call stack, trace upward from `fetch`/`XHR.send` to the payload-assembly function.

#### 1b.3 — Three Payload Questions (≠ Phase 2 Three Auth Gates)

| Question | What to Answer |
|---|---|
| **Assembly** | Where the payload is built, transform traces |
| **Validation** | required, pattern, enum |
| **Transport** | path / query / body / multipart / headers |

The interceptor gate (Phase 2) also reveals globally injected fields (Authorization, `X-Tenant-Id`, sign).

#### 1b.4 — Handoff to Phase 3

Candidate fields come from static/binding layers; **required/optional/conditional dependencies** require Phase 3 parameter matrix + diff + Phase 5 error-based inference.

---

## Phase 2 — Three Auth Gates

Grep in `OUTDIR/js/` (with `head`) and write `config.json` (see reference for recipes):

| Gate | Question | Keywords |
|---|---|---|
| **Render Gate** | How does it determine logged-in state? | `isLogin`, `getToken`, Cookie/localStorage |
| **Interceptor Gate** | What triggers redirect to `/login`? | `response_code`, `errno`, axios interceptor |
| **Content Gate** | Where do menus/permissions come from? | `menu`, `permission`, `role`, `acl`, `routes` |

Do not treat a localStorage key name as credentials — confirm from chunks/request chains.

**Exit = Gate B**: Record conclusions in `config.json` and update `OUTDIR/runtime_harvest.js` / `preload.js`.

### Phase 2b — API Observation (Optional)

Use `preload.js` in OUTDIR to confirm session key names, Authorization, and nested API URLs:

| Config | Output |
|---|---|
| `recordDetail: true` | `__API_RECON_DETAIL__` |
| `observe.xhrHeaders: true` | headers observation |
| `extractUrlsFromResponse: true` | Sub-APIs inside responses |
| `observe.storageReads/cookieReads: true` | Backfill config |
| `neutralizeVueRouter: true` | `__API_RECON_ROUTES__` |

Export each coverage round: `__API_RECON_LOG__`, `__API_RECON_DETAIL__`, `__API_RECON_ROUTES__`, `__API_RECON_OBSERVE__`.

---

## Phase 3 — Runtime

Gate B must be passed; follow [Boundaries and Prohibitions](#boundaries-and-prohibitions-agent-must-read--violation-is-out-of-bounds) · credential-less mock strategy.

Set `"runtimeMode": "depth" | "coverage" | "both"` in `config.json` (template in reference).

### Hooks and Stubs (Shared by depth + coverage)

| Tier | Scope | Purpose |
|---|---|---|
| L1 Exact | auth/permission/bootstrap stubs | Pass initial screen auth |
| L2 Negative-code Neutralization | All JSON responses | Unauthenticated code → success |
| L3 Fallback | `/api` etc. not matched by L1 | Empty success body to expand UI |

- **depth**: fake auth + `forward` rewriting business status codes + `stubs`; traverse `routes` (hash/history); produce `runtime_api.json`
- **coverage**: **document-start** injection of `preload.js` (CDP `addScriptToEvaluateOnNewDocument` or Userscript)

Verification: `window.__API_RECON_PRELOAD__` exists; business paths do not redirect back to `/login`.

```bash
cd recon && npm install
node runtime_harvest.js config.json
```

### 3b — coverage Dynamic Enumeration (Mandatory)

1. Main nav / sidebar — click each item, wait 1–3s for network
2. Tabs — `role=tab`, `.ant-tabs-tab`
3. Tables — view/edit/detail on the first row
4. Toolbars — export, filter, create (**avoid irreversible deletions**)
5. On each module entry — merge APIs/routes
6. SPA — controlled `pushState` on paths in `routes.txt` not yet covered (prohibited on MPA)

**Parameter Trigger Matrix** (mandatory): record once per action type in each module and **diff multiple samples**:

| Action | Typical Additional Parameters |
|---|---|
| Initial list load | Pagination + default filters |
| Search click | keyword, filter |
| Advanced filter | More optional fields |
| Create/Edit | Full entity |
| Batch/Export/Sort | `ids[]`, `exportType`, `sortField` |

**Outbound bodies/headers remain real under stubs** — rely on the request itself. Record → `scan_raw.json`, `param_samples.json`, `api_detail.json`.

- **Vue**: `neutralizeVueRouter: true` + document-start preload
- **React**: `routes.txt` + sidebar clicks + `pushState`
- **both**: 3a depth first, then 3b coverage

---

## Phase 4 — Permission Tree Reconstruction

**Trigger**: Module pages are blank / every route only fires bootstrap (e.g., locale) → Content Gate not passed.

| Symptom | Meaning |
|---|---|
| Entered shell successfully | Render Gate + Interceptor Gate passed |
| Missing sidebar items / blank on click | Incomplete stub shape or permission codes |
| Identical minimal APIs on every route | `v-if permission` failed |
| `routes.txt` far smaller than bundle | Must supplement from auth module |

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
```

Typical chain: `role_permissions` (flat codes) + `permissions/all` (tree) → `getResultTree` → `userRouteAuth[CODE].url`.

```bash
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```

Intermediate outputs: `route_map.json`, `userRouteAuth.json`, `permissions_tree.json`, `*_stub.json`, `perm_codes_all.txt`.

Stub checks: outer `response_code` matches the Interceptor Gate; flat codes align with tree; `routes` covers all links in `route_map`.

After updating `config.json`, **rerun Phase 3**. For large SPAs, tune `waitUntil`, `routeTimeout`, and `perRouteMs` (see reference Sections A3/I).

---

## Phase 5 — Merge and Reporting

### Outputs Table

| File | Phase | Contents |
|---|---|---|
| `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt` | 1 | Static bundles and paths |
| `param_candidates.json` | 1b | Static parameter field candidates |
| `config.json` | 2 | Three auth gates + runtime configuration |
| `runtime_api.json` | 3a | Detailed depth recording (including WS/SSE) |
| `param_samples.json`, `scan_raw.json`, `api_detail.json` | 3b | Multi-samples, click logs, detail |
| `route_map.json`, etc. | 4 | Permission tree intermediate files (if executed) |
| `params_merged.json` | 5 | Merged parameter fields + confidence |
| `api_merged.txt` | 5 | `METHOD /path [params] [static\|runtime\|both]` |
| `site_map.json` | 5 | Routes, APIs, params, features, limitations |
| **insert_assets** | 5 | Write all service and endpoint assets to the asset inventory |

### 5b — Parameter Merging

Diff from `param_samples.json`; **no generic merge script exists**. See reference J7 for confidence rules (High / Medium / Low / Pending Trigger).

### 5c — Error-Based Inference

Within authorized scope, send incomplete requests to read 400 responses (**this is parameter recon, not vulnerability testing**): `field 'x' is required`, enum errors, etc. Watch for `data` wrappers, `variables`, and pre-encryption `bizData`.

The report must state: `runtimeMode`, static/runtime API counts, parameter confidence levels, uncovered modules, and a `CHANGES.md` summary relative to reference scripts.

Suggested `site_map.json` structure:

```json
{
  "site": "https://example.com",
  "runtimeMode": "both",
  "appType": "vue-spa",
  "routeGuardStrategy": ["nav-neutralize", "L1-auth", "L2-patch", "forward"],
  "apisFromStatic": [],
  "apisFromRuntime": [],
  "apis": [],
  "params": [{ "method": "POST", "path": "/api/user/list", "transport": "json", "fields": [] }],
  "frontendRoutes": [],
  "routesVerifiedByClick": [],
  "featuresTriggered": [],
  "limitations": ""
}
```

See [reference.md](reference.md) for more fields and grep recipes.

---

## General Notes

- **Framework-agnostic**: Same lazy-load approach for webpack/Vite/Angular
- **Transports**: REST/JSON, GraphQL, WebSocket, SSE; gRPC-web is out of scope
- **SSR**: Client-side fetches are recordable; RSC/Server Actions are not fully enumerable
- **Blind spots**: JSVMP, WASM, strict HMAC/mTLS validation → static analysis + document limitations
- **Parameter blind spots**: Conditional dependencies, hidden params, WASM packet assembly → "Pending Trigger" / "Unreachable"
- **Static is the safety net**: Static analysis still enumerates endpoints when runtime is blocked

---

## Additional Resources

- Grep recipes, `config.json` templates, troubleshooting, Hooks, Parameter Reverse Engineering Section J, `site_map` templates: **[reference.md](reference.md)**
- Reference script paths: see the [Scripts and Gates](#scripts-and-gates) table
