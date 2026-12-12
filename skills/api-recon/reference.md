# api-recon — Reference Manual

Grep recipes, `config.json` templates, and troubleshooting. Run all grep commands against the `js/` directory. For single-line bundles, you can run `js-beautify` or `sed 's/}/}\n/g'` first, though raw grep with context windows is usually sufficient.

## Script Notes

All files inside `scripts/` are **reference templates** and must be adapted to the target site before execution. Typical adaptation points:

| Script | Common Adaptation Items |
|---|---|
| `harvest_static.py` | endpoint regex, webpack/Vite manifest parsing, micro-frontend publicPath, retries/concurrency |
| `runtime_harvest.js` | neutralize field names and success values, stub match rules and body structure, route sources, WS recording, `waitUntil`/`routeTimeout`/`proxy` |
| `preload.js` | `loginPathRe`, L1 stubs, `neutralize.fields`, `apiPattern`, whether to enable L3, `recordDetail`, `observe.*`, `neutralizeVueRouter` |
| `spider_mpa.py` | `--exclude` destructive links, cookie, depth/max, same-origin filtering |
| `extract_route_map.py` | `routeMap` / `routeLink` regex, KEY naming pattern |
| `build_perm_tree.py` | `userRouteAuth` parsing, `ROOTS`/`PREFIX_PARENT` hierarchy heuristics, stub outer field names |
| `config.json` | Unified entry point for all target-specific parameters above |

Place adapted files in the task working directory (e.g., `recon/`), and note specific changes relative to the reference scripts in the report.

---

## A. Reverse Engineering the Three Auth Gates

### A1. Render Gate — "How does it determine logged-in state?"

```bash
grep -rhoaE '.{0,40}(isLogin|isAuthenticated|loggedIn|hasLogin|requireAuth)\b.{0,80}' js | head
grep -rhoaE 'function (getUser|getToken|getAuth)[0-9]?\([^)]*\)\{.{0,200}' js | head
grep -rhoaE '(localStorage|sessionStorage)\.getItem\("[^"]+"\)' js | sort -u
grep -rhoaE '(Cookies?|cookie)\.(get|load)\("[^"]+"\)' js | sort -u
grep -rhoaE '\batob\(|JSON\.parse\(|jwt|decode' js | head
```

Trace `isLogin = f(getUser())` → `getUser = decode(storage.read(KEY))` to determine **storage key**, **container** (Cookie vs localStorage), and **encoding**:

| Encoding | config Forging Format |
|---|---|
| Plain string / `"1"` / token | `"value": "anything-truthy"` |
| `JSON.parse(x)` | `"value": "json:{\"id\":1,\"username\":\"admin\"}"` |
| `JSON.parse(atob(x))` | `"value": "b64json:{\"id\":1,\"username\":\"admin\"}"` |
| JWT | Unsigned / `alg:none` JWT, or signed using a key found in the bundle |
| Encrypted (SM2/AES/RSA) | Look for hardcoded keys; if the Render Gate only needs a decodable blob, forge it; otherwise fall back to static |

→ Write into `cookies` / `localStorage`.

### A2. Interceptor Gate — "What triggers redirect to `/login`?"

```bash
grep -rhoaE '.{0,60}(interceptors\.response|axios|request\.use).{0,120}' js | head
grep -rhoaE '.{0,40}(response_code|errcode|errno|\bcode\b|\bret\b|\bstatus\b)\s*[=!]==?\s*[\-0-9]{1,4}.{0,60}' js | head -20
grep -rhoaE '.{0,40}(not logged in|please log in|session expired|unauthorized|auth failed|token.{0,10}invalid).{0,40}' js | head
grep -rhoaE '.{0,30}(location\.href|router\.(push|replace)|navigate)\([^)]*login[^)]*\)' js | head
```

Identify: **field name**, **success value** (usually `0` or `200`), and **failure value triggering redirect**. Verify with a junk session:

```bash
curl -sk -X POST -H 'Cookie: <fakekey>=junk' https://target/api/<protected> -d '{}' -H 'Content-Type: application/json'
```

→ Write into `neutralize.fields` + `neutralize.success`.

### A3. Content Gate — "Where do menus/permissions come from?"

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl|resource|nav)[^"]*"' js | sort -u
grep -rhoaE '.{0,30}(menus|permissions|menuList|routeList|authList|role_permissions)\b.{0,120}' js | head
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|hasPermission|checkAuth' js | head
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head
```

**Two-layer data** (common in enterprise backends):

| API | Typical Payload | Consumer |
|---|---|---|
| `.../role_permissions` | `{ permissions: string[], role_type }` | Route guards, button-level ACL |
| `.../permissions/all` | `tree[{ code, position, children }]` | Sidebar menu rendering |
| `userRouteAuth` in bundle | `{ CODE: { url, name? } }` | code → frontend path |
| `routeMap` in bundle | `{ KEY: { name, link } }` | Alias resolution (webpack `o.DASHBOARD`) |

Read consumer code to verify how `getResultTree(tree, permissions)` filters and which field `v-if` / `hasAuth(code)` checks.

**Manual forge** (small sites): construct permissive payloads → `stubs`.

**Full permission tree reconstruction** (large sites where sidebar/submodules remain blank): see **Section I**.

---

## B. `config.json` Template

```json
{
  "baseUrl": "https://target/",
  "runtimeMode": "both",
  "chromium": "/usr/bin/chromium",

  "cookies": [
    { "name": "auth", "value": "b64json:{\"id\":1,\"username\":\"admin\",\"role\":\"admin\",\"func\":{},\"permissions\":[\"*\"]}" }
  ],
  "localStorage": { "token": "faketoken", "isLogin": "1" },

  "neutralize": {
    "fields": ["response_code", "code", "errno", "ret", "status"],
    "success": 0,
    "flags": { "success": true, "message": "ok" }
  },
  "forward": true,
  "loginUrlPattern": "/login",
  "apiPattern": "/api/|/rest/|/graphql",

  "mockTier": "L1+L2",
  "recordDetail": true,
  "observe": {
    "storageReads": false,
    "cookieReads": false,
    "xhrHeaders": true
  },
  "neutralizeVueRouter": true,
  "stubs": [
    {
      "match": "permissions/all|/menu|role_permissions",
      "body": {
        "response_code": 0, "code": 0,
        "data": {
          "permissions": ["*"],
          "menus": [
            { "name": "dashboard", "path": "/dashboard", "show": true, "children": [] },
            { "name": "alert", "path": "/alert", "show": true, "children": [] }
          ]
        }
      }
    }
  ],

  "explore": {
    "clickTabs": true,
    "clickTables": true,
    "pushStateFallback": true,
    "maxMenuItems": 50
  },

  "routes": ["/dashboard", "/alert", "/asset", "/device", "/report", "/config", "/system"],
  "waitMs": 1500, "perRouteMs": 900, "headless": true,
  "waitUntil": "domcontentloaded",
  "routeTimeout": 12000,
  "proxy": "",

  "captureResponses": true, "recordWs": true, "respMax": 600
}
```

Field reference:
- `runtimeMode`: `depth` (Puppeteer), `coverage` (browser MCP), `both`
- `cookies[].value` prefix: `b64json:` → base64(JSON); `json:` → raw JSON; no prefix → literal string
- `forward: true` forwards real requests and rewrites code fields; `false` stubs completely offline
- `mockTier`: preload tiers enabled in coverage mode, e.g. `L1+L2`, `L1+L2+L3`
- `routes` comes from `routes.txt`; after forging menus, the harness automatically appends `<a href>` links
- `captureResponses` / `recordWs` apply to depth mode only
- `waitUntil`: use `domcontentloaded` for large SPAs to avoid `networkidle2` hangs
- `routeTimeout`: per-route `page.goto` timeout (ms)
- `proxy`: Puppeteer `--proxy-server`; `HTTP_PROXY` / `HTTPS_PROXY` can also be set

### B1. Dual Stub Template (`role_permissions` + `permissions/all`)

```json
"stubs": [
  {
    "match": "role_permissions",
    "body": {
      "response_code": 0,
      "data": {
        "permissions": ["MONITOR", "MONITOR_ALERT", "THREAT", "ASSETS_RISK"],
        "role_type": "SUPER_ADMIN"
      }
    }
  },
  {
    "match": "permissions/all",
    "body": {
      "response_code": 0,
      "data": [
        {
          "code": "MONITOR",
          "position": 1,
          "children": [
            { "code": "MONITOR_ALERT", "position": 1, "children": [] }
          ]
        }
      ]
    }
  }
]
```

Outer field names (`response_code` / `code` / `data`) must match the A2 Interceptor Gate; `permissions` must cover all leaf codes in the tree.

---

## C. coverage Mode: `preload` Configuration

Edit the top `CONFIG` object in `scripts/preload.js`, or replace before injecting via CDP:

```javascript
const CONFIG = {
  loginPathRe: /\/(login|signin)(\/|$|\?)/i,
  mockTier: 'L1+L2',
  forward: true,
  recordDetail: true,
  extractUrlsFromResponse: true,
  neutralizeVueRouter: true,
  observe: { storageReads: false, cookieReads: false, xhrHeaders: true },
  neutralize: { fields: ['response_code', 'code'], success: 0 },
  stubs: [ /* same as config.json stubs */ ],
  apiPattern: /\/(api|apis|v\d+|dev|internal|graphql)\//i,
};
```

Verification: `window.__API_RECON_PRELOAD__ === true` and pathname remains stable.

Export recorded results:

```javascript
JSON.stringify({
  apis: [...window.__API_RECON_LOG__],
  detail: window.__API_RECON_DETAIL__,
  routes: [...(window.__API_RECON_ROUTES__ || [])],
  observe: window.__API_RECON_OBSERVE__,
}, null, 2)
```

---

## D. preload / runtime Hook Capabilities

Built-in browser Hook capabilities and coverage of `preload` (coverage) and `runtime_harvest` (depth):

| Hook Capability | Value for API Discovery | Coverage |
|---|---|---|
| Hook fetch / XHR.open | Record request URL/method | ✅ `recordDetail` + `__API_RECON_LOG__` |
| Hook XHR.setRequestHeader | Discover Authorization and custom headers | ✅ `observe.xhrHeaders` |
| Hook localStorage/cookie reads | Confirm session key names | ⚠️ Optional `observe.storageReads/cookieReads` |
| Vue route extraction | Complete `frontendRoutes` | ✅ `__API_RECON_ROUTES__` (loaded routes) |
| Vue route guard neutralization / login redirect blocking | Expand modules to trigger APIs | ✅ `neutralizeVueRouter` + native navigation neutralization |
| React route extraction | Supplement routes | ⚠️ Static + clicks; no dedicated Hook |
| Page redirect blocking (login path) | Stay on page for analysis | ⚠️ Only blocks login paths to avoid blocking business navigation |
| Hook crypto libraries (CryptoJS/SM, etc.) | Encrypted params → plaintext API body | ❌ Must manually Hook crypto function inputs; record findings in config |
| Anti-debugging bypass | Otherwise runtime records no APIs | ❌ Must handle manually; static still works |

---

## E. Endpoint Extraction Regex (When Static Count Is Too Low)

Relax `extract_endpoints` in `harvest_static.py`, or run manually:

```bash
grep -rhoaE '"/[a-z][A-Za-z0-9_/\-]{3,}"' js | sort -u
grep -rhoaE '/api/[a-zA-Z0-9_./-]+' js | sort -u
```

---

## F. Troubleshooting

| Symptom | Cause → Fix |
|---|---|
| Very few static APIs | Endpoint dialect mismatch → relax regex (Section E) |
| Chunk count ≪ manifest | CSS-only or undeployed chunks; 404s already retried |
| Runtime still shows login page | Wrong Render Gate → re-check A1: key name, container, encoding, domain |
| Entered shell but modules blank | Content Gate → forge menus (A3); `routes` paths may be wrong |
| Only bootstrap/locale per route | Incomplete permission codes → Section I permission tree reconstruction; check dual stubs `role_permissions` + `permissions/all` |
| Sidebar items present but subpages blank | Tree missing intermediate nodes or codes mismatch `userRouteAuth` |
| Every API redirects to login | Interceptor Gate → verify `neutralize`; nested fields need extended walk logic |
| 0 WS frames | Requires user interaction before subscribing; increase `perRouteMs` |
| Empty response bodies | Real responses only appear when `forward: true` |
| Missing Chromium | Install chromium or set `config.chromium` / `CHROMIUM` |
| Still redirects to login despite mocks | Hook injected too late or missing `location.href` setter → document-start + preload |
| All lists empty | L3 empty arrays are normal; continue clicking tabs/settings/details |
| Redux actions mistaken for routes | Filter out internal paths containing get/set/change/clear/toggle/upload |
| Vue still redirects to login | preload not at document-start → fix injection timing; or manually clear guards if `neutralizeVueRouter: false` |
| URLs in responses missing from log | Enable `extractUrlsFromResponse`; or extract manually from `__API_RECON_DETAIL__` |
| Unknown Authorization header name | Enable `observe.xhrHeaders` or inspect request headers in DevTools |
| Runtime extremely slow / timeout | Switch `waitUntil: domcontentloaded`; lower `routeTimeout`; avoid `networkidle2` |
| Proxy connection failed | Check `proxy` / env vars; ensure Puppeteer and curl use the same proxy port |

---

## G. Hardened Targets

When the server validates sessions step by step (unforgeable signed cookies, server-rendered non-stubbable menus), runtime stalls at the shell. Expected behavior:

- **Static analysis is sufficient for endpoint enumeration** — module paths reside in the code
- If authorized, run the same harness with a **real session**: `forward: true`, no neutralize needed, capturing real methods/params/responses

---

## H. Single-Task Checklist

1. Confirm authorized scope
2. **Read** `scripts/harvest_static.py` → adapt to target → run → inspect `api_static.txt`, `routes.txt`
3. **Phase 1b**: path anchor window expansion + binding layer → `param_candidates.json` (Section J)
4. Reverse engineer A1/A2/A3 → write target-specific `config.json`
5. **Read and adapt** `runtime_harvest.js` / `preload.js` before executing
6. `runtimeMode=depth`: `npm install` → run adapted harvest script
7. `runtimeMode=coverage/both`: inject adapted preload at document-start → browser MCP dynamic enumeration + **parameter trigger matrix**
8. Modules not rendering → **Section I permission tree reconstruction** → patch stubs → rerun
9. Multi-sample parameter diff + error-based inference → `params_merged.json`
10. Merge → `site_map.json` + `api_merged.txt`, honestly documenting coverage, gaps, and script changes

---

## I. Permission Tree Reconstruction (Phase 4 Deep Dive)

Use when forging simple `menus: [{ path, show: true }]` does not work and submodules still fail to mount.

### I1. Locate the auth Module

```bash
grep -l 'userRouteAuth' js/*.js
grep -l 'routeMap\|routeLink' js/*.js
grep -rhoaE 'getResultTree|role_permissions|permissions/all' js | head
```

Record: **permission API path**, **response field names**, and **consuming chunk filenames**.

### I2. Extract `routeMap`

```bash
python3 scripts/extract_route_map.py recon/js recon/
# Outputs recon/route_map.json
```

If `[!] no routeMap pattern found`: relax regex in `extract_route_map.py`, or grep manually:

```bash
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head -20
```

### I3. Build Permission Tree + Stubs

```bash
python3 scripts/build_perm_tree.py recon/js recon/ --config recon/config.json
```

Script logic:
1. Parse `userRouteAuth={MONITOR:{url:...},...}` (including webpack aliases like `He=o.DASHBOARD`)
2. Resolve aliases → real paths using `route_map.json`
3. Infer parent by code prefix (`MONITOR_ALERT` → `MONITOR`)
4. Output `permissions_tree.json`, `permissions_all_stub.json`, `role_permissions_stub.json`
5. When `--config` is passed, automatically write `stubs` and expanded `routes` into `config.json`

**Adapt to target** (at the top of the script):
- `DEFAULT_ROOTS`: list of top-level module codes
- `DEFAULT_PREFIX_PARENT`: `PREFIX_` → parent mapping
- `DEFAULT_EXTRA_PARENT`: orphan nodes without prefix relationships

### I4. Verify Stub Consistency

```bash
# permissions count should ≈ userRouteAuth entries
wc -l recon/perm_codes_all.txt
# routes should cover all links in route_map
python3 -c "import json; m=json.load(open('recon/route_map.json')); r=set(json.load(open('recon/config.json'))['routes']); print('missing', [v['link'] for v in m.values() if v['link'] not in r])"
```

### I5. Rerun Runtime and Compare

```bash
node recon/runtime_harvest.js recon/config.json
# Compare runtime_api.json entry counts before/after forge; check if /attack, /asset, etc. now show module APIs
```

| Before Forge | After Forge (Success) |
|---|---|
| Same 3–5 bootstrap calls per route | Different routes trigger different module APIs |
| Only `/api/locale/language` | Module endpoints like `/api/web/...` appear |
| Single-digit routes in `routes.txt` | 80–110+ `routes` from `route_map` |

### I6. If It Still Fails

- **coverage mode**: click sidebar + tabs; permission gating may request only after interaction
- **stub fields**: compare real API responses (curl + real session) with stub nesting
- **Extra guards**: grep `hasPermission|checkRole|func.` and other button-level checks; expand `role_permissions.permissions`
- **Static fallback**: module API paths remain in `api_static.txt` (runtime only adds METHOD/body); keep parameters in `param_candidates.json` + recorded samples

---

## J. Parameter Reverse Engineering (Phase 1b / 5b / 5c)

**Methodology, not a generic script.** Use regex for paths; use anchor window expansion + UI binding chain + multi-sample diff + error-based inference for parameters.

### J1. Anchor Window Expansion — Finding Payload Objects from Paths

```bash
# Anchor on a path known from Phase 1
grep -n '"/api/user/list"' js/*.js
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' js | head
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' js | head
grep -rhoaE '(get|post|put|delete|patch)\([^,]+,\s*\{' js | head
```

### J2. Wrapper Layers and Transport Formats

```bash
# axios / unified request
grep -rhoaE '(axios|request)\.(get|post|put|delete|patch)\(' js | head
grep -rhoaE 'interceptors\.(request|response)' js | head

# GraphQL
grep -rhoaE '(query|mutation)\s+\w+|gql`|graphql\(' js | head
grep -rhoaE '\$[a-zA-Z_]+\s*:\s*(Int|String|Boolean|\[)' js | head

# FormData / multipart
grep -rhoaE 'FormData|\.append\(' js | head

# Path parameters
grep -rhoaE 'path:\s*"/[^"]*:[^"]+"' js | head
grep -rhoaE 'useParams|route\.params|\$route\.params' js | head
```

### J3. Validation Gate — Required / Format / Enum

```bash
grep -rhoaE '(required|message|pattern|enum|validator)\s*:' js | head
grep -rhoaE 'yup\.|zod\.|async-validator|Form\.Item|a-form-item|el-form-item' js | head
grep -rhoaE 'rules\s*:\s*\[|name:\s*["\'][a-zA-Z_]+["\']' js | head
grep -rhoaE 'label.*value|options\s*:\s*\[' js | head
```

### J4. Binding Layer — Form → API

```bash
grep -rhoaE 'onFinish|handleSubmit|getFieldsValue|validateFields' js | head
grep -rhoaE '(pick|omit|transform|dayjs|moment)\(' js | head
```

Runtime supplement: DevTools → Network → Request → **Initiator** (call stack) to trace upward from `fetch`/`send` to the payload-assembly function.

### J5. Encrypted Parameters

```bash
grep -rhoaE 'encrypt|decrypt|sign|CryptoJS|sm2|sm3|sm4|RSA|AES' js | head
```

**Do not guess fields from ciphertext** — Hook encryption function **inputs**, record plaintext payloads before encryption; record conclusions in `config.json` / `param_candidates.json`.

### J6. Parameter Trigger Matrix (Mandatory in Phase 3)

Record once per action in each module and diff request bodies/queries:

| Action | Focus |
|---|---|
| Initial list load | Default pagination values |
| Search | keyword, filters |
| Advanced filter | optional fields |
| Create/Edit | Full entity |
| Batch/Export | `ids[]`, `exportType` |
| Sort/Paginate | `sortField`, `order` |

Output `param_samples.json`: `[{ "path", "method", "action": "search", "body", "query", "headers" }]`

### J7. Confidence Rules

| Confidence | Condition |
|---|---|
| **High** | Static callsite + ≥2 consistent runtime samples |
| **Medium** | Static only, or only 1 runtime sample |
| **Low** | Inferred from response/error without secondary verification |
| **Pending Trigger** | Field known statically, not yet reached via UI/permissions |

### J8. Scenario Quick Recipes

| Scenario | Sequence |
|---|---|
| REST list page | J1 payload object → J6 four diffs → J3 rules |
| Create/Edit form | J3 Form names → J4 submit chain → runtime submit + intentionally leave blank to inspect 400 |
| GraphQL | J2 variables declaration → record variables per operation at runtime |
| Encrypted body | J5 Hook inputs → pre-encryption fields are the real params |

### J9. Mapping to `api-recon` Phases

| api-recon | Parameter recon |
|---|---|
| Phase 1 Static | J1 anchor window expansion |
| Phase 2 A2 Interceptor | Globally injected fields (`tenantId`, `sign`) |
| Phase 3 Runtime | J6 trigger matrix + `param_samples.json` |
| Phase 4 Permission Tree | Different modules have different forms → sufficient permissions unlock all fields |
| Phase 5 Merge | `params_merged.json` + confidence; never decide required from a single sample |

### J10. Troubleshooting

| Symptom | Fix |
|---|---|
| Field name exists statically but never appears at runtime | Mark "Pending Trigger"; complete permission tree / click advanced filter / toggle each select option |
| Different body shapes on the same path | Normal — record separately by `action`, do not force-merge schemas |
| Stub response is fake, want to check params | **Inspect outbound request** body/headers; do not infer from stub responses |
| 400 reports nested field | Check outer wrappers `data`/`bizData`/`variables` |
| GraphQL shows operation name only | Expand `variables` JSON; search statically for `$var: Type` |

---
