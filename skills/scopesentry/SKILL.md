---

## name: scopesentry-mcp
description: Manage the ScopeSentry security scanning platform (projects, tasks, templates, assets, nodes) via the ScopeSentry MCP. Use it when the user mentions ScopeSentry, MCP, API Key, scan tasks, or asset queries.

# ScopeSentry MCP User Guide

For users with a **deployed ScopeSentry instance**. Connect the platform through Cursor (or another MCP client) — no local source code needed.

## 1. Preparation

### 1.1 Confirm the service is reachable

- Default web UI: `http://<host>`
- MCP endpoint: `http://<host>/mcp` (if there is a reverse proxy or frontend proxy in front, use the actual `/mcp` address)

### 1.2 Create an API Key

1. Log in to the ScopeSentry web UI in a browser
2. Go to the **API Key** management page to create a key (or ask an admin to create one via the API)
3. Save the returned `ssk_...` string (**shown only once**)

### 1.3 Configure Cursor MCP

Cursor → Settings → MCP → Add server:

```json
{
  "mcpServers": {
    "scopesentry": {
      "url": "http://<your-host>:8082/mcp",
      "headers": {
        "X-API-Key": "ssk_your-key"
      }
    }
  }
}
```

You can also use: `Authorization: Bearer ssk_your-key`

After configuration, restart MCP or reload Cursor, and confirm the tool list shows `list_projects`, `list_assets`, etc.

---

## 2. Tool Overview


| Tool                   | Purpose                                                    |
| ---------------------- | ---------------------------------------------------------- |
| `list_projects`        | Project tree grouped by tag (including project IDs)        |
| `list_projects_data`   | Paginated project list, searchable by name                 |
| `get_project`          | Project details                                            |
| `create_project`       | Create a project                                           |
| `list_tasks`           | Scan task list                                             |
| `get_task`             | Task details                                               |
| `list_scan_templates`  | Scan template list                                         |
| `get_scan_template`    | Template details                                           |
| `list_plugin_modules`  | Scan pipeline module names                                 |
| `list_plugins`         | Available plugins (with hash and default parameters)       |
| `create_scan_template` | Create a scan template                                     |
| `create_scan_task`     | Create a scan task                                         |
| `list_assets`          | Query various asset types (paginated list)                 |
| `count_assets`         | Count assets (`/api/assets/common/total`)                  |
| `get_asset_detail`     | Asset or finding details                                   |
| `add_asset_tag`        | Add a tag to an asset                                      |
| `list_nodes`           | Scan node list                                             |


Refer to the MCP tool descriptions (schemas) for each tool's parameters; the `search`/`filter` syntax of `list_assets` / `count_assets` is identical. Before querying assets, read the `list_assets` description first.

When you need to know "how many in total", use `count_assets` (the same total-count endpoint as the web pagination) instead of paging through `list_assets` repeatedly just to count.

---

## 3. Common Workflows

### 3.1 Query assets by project

When the user or context **already has a project condition**, prefer passing `filter.project` to narrow the scope and avoid slow responses from too much cross-project data. If there is no explicit project, the project filter is not mandatory.

1. `list_projects` or `list_projects_data` to get the target project's **ObjectID** (`id` / `children[].value`)
2. `list_assets` with `filter.project` (**must be the ID, not the project display name**)

```json
{
  "asset_type": "asset",
  "pageIndex": 1,
  "pageSize": 20,
  "search": "domain=^example.com",
  "filter": {
    "project": ["<project ObjectID>"]
  }
}
```

### 3.2 Create a scan task

1. `list_nodes` to get online node names
2. `list_scan_templates` or `create_scan_template` to get the template **ObjectID**
3. `create_scan_task`: `name` and `node` are required; `template` takes the template ID (not the template name)

**Target source `targetSource` (same as the web UI):**

| targetSource | Description | Required parameters |
| --- | --- | --- |
| `general` | Enter targets directly | `target` |
| `project` | Read targets from a project | `project` (array of project ObjectIDs) |
| `asset` | Search the web asset library | `search`; optional `project`, `filter`, `targetNumber` |
| `RootDomain` | Search the root-domain library | `search`; optional `project`, `filter`, `targetNumber` |
| `subdomain` | Search the subdomain library | `search`; optional `project`, `filter`, `targetNumber` |
| `UrlScan` | Search URL scan results | `search`; optional `project`, `filter`, `targetNumber` |
| `*Source` (e.g. `subdomainSource`) | Created from the asset page's "select/search" | `targetTp=search` uses `search`; `targetTp=select` uses `targetIds` |

**Example — scan root domains directly:**

```json
{
  "name": "example-subdomain-collect",
  "node": ["node-1"],
  "template": "<template ObjectID>",
  "targetSource": "general",
  "target": "example.com\nfoo.com",
  "project": ["<project ObjectID>"]
}
```

**Example — continue scanning from the subdomain library (filter by the previous task name):**

```json
{
  "name": "example-ports-and-findings",
  "node": ["node-1"],
  "template": "<follow-up module template ObjectID>",
  "targetSource": "subdomain",
  "search": "task==\"example-subdomain-collect\"",
  "project": ["<project ObjectID>"]
}
```

### 3.3 Full recon of root domains (recommended two-phase)

When the input is a **root domain** and you want **full recon**, prefer two scans instead of running the whole pipeline at once.

**Why:** distributed tasks are dispatched per **single target**. When a root domain is the target, subdomains found on a node for that root domain also continue through the remaining modules on that same node, which easily causes uneven load, slowness, and errors.

**Best practice:**

1. **Phase 1 — subdomain collection only**
   - `targetSource`: `general`
   - `target`: all root domains (one per line)
   - Template: enable only `SubdomainScan`, `SubdomainSecurity` (subdomain scanning + subdomain takeover)
   - Use `get_task` to wait for the task to finish

2. **Phase 2 — remaining modules**
   - `targetSource`: `subdomain`
   - `search`: `task=="<phase-1 task name>"` (exact task-name match)
   - Optionally narrow with `project`
   - Template: port scanning, asset mapping, vulnerability scanning, etc. (may omit SubdomainScan)
   - Subdomains are dispatched to nodes as independent targets, so parallelism is more efficient

You can also filter the "subdomain" asset page in the web UI by task name and use "create task from subdomains" — same effect.

```mermaid
flowchart LR
  A[Root domain list] --> B[Phase 1: general + SubdomainScan]
  B --> C[Subdomains stored]
  C --> D[Phase 2: subdomain + task==phase-1 task name]
  D --> E[Port/asset/finding modules]
```

### 3.4 Create a scan template

1. `list_plugin_modules` → module name list
2. `list_plugins` (optionally filter by `module`) → each plugin's `hash` and default `parameter`
3. `create_scan_template`: use `modules` to specify "module → array of plugin hashes"

---

## 4. Asset queries (`list_assets` / `count_assets`)

`count_assets` and `list_assets` use the same `asset_type`, `search`, `filter`, and return `{ "total": N }`, corresponding to the web UI's `/api/assets/common/total`.

```json
{
  "asset_type": "subdomain",
  "search": "task==\"some-task-name\"",
  "filter": {"project": ["<project ObjectID>"]}
}
```

**Performance tips (common to `list_assets` / `count_assets`):** when a project condition exists, prefer `filter.project` to narrow the scope; in `search`, use `==` exact match or `^` prefix match on indexed fields (see [4.3](#43-search-expression)) to avoid broad `=` fuzzy matches slowing things down. Without project context, the project filter is not mandatory.

See the table in [4.4](#44-filter-exact-filters) for asset types that support `filter.project`.

### 4.1 Asset types `asset_type`

`asset`, `RootDomain`, `subdomain`, `app`, `mp`, `UrlScan`, `SensitiveResult`, `DirScanResult`, `crawler`, `vulnerability`, `PageMonitoring`, `IPAsset`, `SubdomainTakerResult`

Alias examples: `web`→asset, `vuln`→vulnerability, `ip`→IPAsset, `url`→UrlScan

### 4.2 Parameter reference


| Parameter                | Description                                  |
| ------------------------ | -------------------------------------------- |
| `pageIndex` / `pageSize` | Pagination, defaults 1 / 20                  |
| `search`                 | Search expression (see next section)         |
| `filter`                 | Exact-filter JSON (see next section)         |
| `sort`                   | Only UrlScan, DirScanResult support sorting by `length` |
| `sid`                    | Only SensitiveResult: sensitive rule name    |


`search` and `filter` **can be used together**.

### 4.3 search expression

Custom DSL (**not SQL**):


| Operator | Meaning | Indexed | Example |
| ---- | ---- | ---- | --------------------------- |
| `=`  | fuzzy match (regex) | no index | `domain=example`            |
| `==` | exact match | **indexed** | `port==443`                 |
| `!=` | exclude | — | `port!="80"`                |
| `&&` | and | — | `domain==example.com && port==443` |
| `||` | or | — | `title=admin || body=login` |


**Indexing and operators:** fields such as `domain`, `ip`, `port`, `title` are indexed, but only **`==` exact match** or **prefix match where the value starts with `^`** (e.g. `domain=^example.com`) use the index; **`=` becomes a regex fuzzy match and cannot use the index**, which gets slow with large data volumes.

**Common search fields for all types:** `tag`, `task` (task name), `rootDomain`

**`project` cannot be written inside `search`** (invalid, or errors when combined with `&&`). To filter by project, use `filter.project`.

**Common search fields per type:**


| asset_type           | Fields                                                                                  |
| -------------------- | ----------------------------------------------------------------------------------- |
| asset                | domain, ip, port, service, app, title, statuscode, icon, banner, type, body, header |
| RootDomain           | domain, icp, company                                                                |
| subdomain            | domain, ip, type, value                                                             |
| app                  | name, icp, company, category, description, url, apk                                 |
| mp                   | name, icp, company, category, description, url                                      |
| UrlScan              | url, input, source, resultId, type                                                  |
| SensitiveResult      | url, sname, body, info, md5                                                         |
| DirScanResult        | url, statuscode, redirect, length                                                   |
| vulnerability        | url, vulname, matched, request, response, level                                     |
| crawler              | url, method, body, resultId                                                         |
| PageMonitoring       | url, hash, diff, response                                                           |
| IPAsset              | ip, domain, port, service, webServer, app                                           |
| SubdomainTakerResult | domain, value, type, response                                                       |


**search examples:**

- `domain==www.example.com && port==443` (exact match, indexed)
- `domain=^example.com` (prefix match, indexed)
- `ip==192.168.1.1`
- `task=="some-task-name"`
- `level==high` (vulnerability)
- `statuscode==200` (DirScanResult)

Use `=` for fuzzy containment only when needed, e.g. `title=admin` (not indexed; combine with project or other conditions to narrow the scope).

### 4.4 filter exact filters

JSON object: multiple values under the same key are **OR**ed, different keys are **AND**ed.

**When a project condition exists, prefer `project`:** if the user or context has explicitly identified a project and the asset_type supports `project`, include it to narrow the scope; without project info it is not mandatory.


| filter key   | Meaning | Value notes                                                     |
| ------------ | ------- | -------------------------------------------------------- |
| `project`    | Owning project | **ObjectID**, obtained via `list_projects` / `list_projects_data` |
| `task`       | Source task | **Task name**, from `list_tasks` `name`                         |
| `port`       | Port | e.g. `"443"`                                                |
| `service`    | Service/protocol | e.g. `"https"`                                              |
| `app`        | App fingerprint | e.g. `"Nginx"`                                               |
| `icon`       | Icon hash  |                                                          |
| `statuscode` | HTTP status code | mainly for asset                                               |
| `status`     | Status       | UrlScan/DirScan HTTP codes; finding/sensitive-info handling status                       |
| `level`      | Finding severity     | critical / high / medium / low / info                    |
| `type`       | Type       | e.g. subdomain record type A, CNAME                                         |
| `color`      | Sensitive rule color   | SensitiveResult                                          |
| `sname`      | Sensitive rule name    | SensitiveResult                                          |
| `tags`       | Tags       |                                                          |


**Available filter keys per type:**


| asset_type                            | filter keys                                                      |
| ------------------------------------- | --------------------------------------------------------------- |
| asset                                 | project, port, service, app, icon, statuscode, type, task, tags |
| RootDomain                            | project, tags                                                   |
| subdomain                             | project, type, task, tags                                       |
| app / mp                              | project, tags                                                   |
| UrlScan                               | status, tags                                                    |
| DirScanResult                         | status, tags                                                    |
| SensitiveResult                       | status, color, sname, tags                                      |
| crawler                               | project, task, tags                                             |
| vulnerability                         | project, level, status, task, tags                              |
| PageMonitoring / SubdomainTakerResult | tags                                                            |
| IPAsset                               | project, port, service, app                                     |


**filter example:**

```json
{"project": ["<project ObjectID>"], "port": ["443"]}
```

**Combined query example:**

```json
{
  "asset_type": "asset",
  "search": "domain=^baidu && port==443",
  "filter": {"project": ["<project ObjectID>"]},
  "pageIndex": 1,
  "pageSize": 10
}
```

**Notes:**

- When a project condition exists, include `filter.project` (when supported); without project context it is optional
- Do not put the project's display name in `filter.project`
- Use `==` for known values, `^` for prefixes; avoid overusing `=` fuzzy match on large tables
- UrlScan HTTP status uses `filter.status`; DirScanResult can use `statuscode==200` in search
- SensitiveResult by rule name: use `sname=rule-name` in `search`, or `filter.sname`

### 4.5 Sorting `sort`

Only **UrlScan** and **DirScanResult** support it:

```json
{"length": "ascending"}
```

Other types ignore `sort` and sort by time by default.

---

## 5. Scan template module names

`TargetHandler`, `SubdomainScan`, `SubdomainSecurity`, `PortScanPreparation`, `PortScan`, `PortFingerprint`, `AssetMapping`, `AssetHandle`, `URLScan`, `WebCrawler`, `URLSecurity`, `DirScan`, `VulnerabilityScan`, `PassiveScan`

---

## 6. Troubleshooting


| Symptom        | Action                                                 |
| --------- | -------------------------------------------------- |
| MCP shows no tools   | Check the URL, API Key, and that ScopeSentry is running                    |
| 401 / 403 | Recreate or replace the API Key                                    |
| Asset not found     | Confirm `filter.project` is an ObjectID; do not put project in search |
| Template/task creation failed | `template` must be the template ObjectID; `node` takes online node names            |
| Query slow/hanging   | Add `filter.project` when a project exists; use `==` or `^` prefix on indexed fields in search, use `=` sparingly; reduce `pageSize` |


---
