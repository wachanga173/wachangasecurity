<div align="center">

# WACHANGA

AI Autonomous Penetration Testing System (Go Backend + Next.js Frontend)

**Fortified project cloned from [github.com/Autumn-27/artex](https://github.com/Autumn-27/artex)**

</div>

---

## Architecture

WACHANGA is an **LLM multi-agent driven autonomous penetration testing system**: Go monolithic backend (embedded Next.js frontend) + PostgreSQL, agent capabilities provided by [`norma`](./norma/) SDK (`agentcore` / `tool` / `permission` / `harness` / `memory` / `transcript`). Core is **dual-graph architecture**, plus two autonomy mechanisms around it: **worker inter-process level information exchange** and **planner multi-round shared todo list stable attack chain**.

## Dual Graph Architecture

- **Asset Graph (global shared)**: Cross-task shared asset truth base. Nodes are `root_domain / subdomain / ip / service / app / endpoint`, owned by companies; parent-child relationships and de-dup keys are all calculated by the program; agents only submit raw information.
- **Exploration Graph (per-task independent)**: One task's "thought and push" process. Nodes are `goal / intent / fact / finding / hint`, connected by `spawns / derived_from / yields / proves` edges into lineage chains.

## Architecture

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (go:embed embedded single binary)"]
    UI["Dashboard · Tasks · Assets · Coverage Map · Traffic · Workspace · System Config"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*　JWT Auth　SSE"]
    ENG["engine Scheduling Loop"]
    MGR["Manager Task/Engine/Store Lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals Goal Decomposition + Scope Extraction"]
    PL["planner Rulemaker (sole intent generator)"]
    WK["worker Executor ×N"]
    MA["mainagent Human-in-the-loop"]
    PT["pentest Standalone Pentest Agent"]
    RN["ronin Masterless Operative"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset Graph　assets / companies / task_scope"]
    EGRAPH["Exploration Graph　exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting Subsystems"]
    PROXY["Traffic Recording Proxy　MITM + CA Watermark"]
    GUARD["guard / intercept　Tool Approval Gate"]
    ENR["enrich　DNS / HTTP Async Completion"]
    EXT["MCP · skills · memory · report"]
    EXP["Exploit Tools (nuclei, sqlmap, msf, ffuf, gobuster, wapiti)"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  API --> PT
  API --> RN
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  PT --> DB
  RN --> DB
  WK -->|"Bash / HTTP Full Audit Trail"| PROXY
  WK --> GUARD
  WK --> ENR
  PT -.-> EXP
  RN -.-> EXP
  MA -.-> EXT
  WK -.-> EXT
  GO -.-> EXT
```

## Installation

### Requirements

- PostgreSQL database
- LLM (Anthropic or OpenAI API key, configurable via UI)

### Method 1: Build from Source

```bash
# 1) Frontend static export
cd web && npm ci && npm run build:static && cd ..
# 2) Copy to embedded directory
cp -r web/out server/webui/dist
# 3) Compile (-tags embedui to embed frontend)
CGO_ENABLED=0 go build -tags embedui -o wachanga ./cmd/artex
./start.sh
```

### Method 2: Docker Compose (Manual)

```bash
cd wachanga
cp .env.example .env          # fill POSTGRES_PASSWORD, optional ANTHROPIC_API_KEY
docker compose up -d          # pull wachanga/wachanga image + postgres
# → http://localhost:8787
```

Image includes common tools (ripgrep/curl/vim/npm/nmap…); `./skills` and `./data` are bind-mounted for persistence.

Remote MCP can be selected as `http` (Streamable HTTP) or `sse` (legacy SSE) in system settings. Legacy SSE servers typically use `GET /sse` to establish an event stream, then receive JSON-RPC requests via `/message?sessionId=...` returned by the server; when configuring, fill the URL as `/sse`, and request header as `Authorization=Bearer <token>`.

## Configuration

**Database** (`config.json`, or env var `WACHANGA_PG_DSN` to override):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "wachanga", "password": "yourpass",
    "dbname": "wachanga", "sslmode": "disable"
  }
}
```

**LLM**: `export ANTHROPIC_API_KEY=sk-...` (or `OPENAI_API_KEY`), or fill in UI's "LLM Configuration" page.
Optional: `WACHANGA_LLM_PROVIDER` / `WACHANGA_LLM_MODEL` / `WACHANGA_LLM_BASE_URL` / `WACHANGA_LLM_PROXY`.

**Concurrency**: per-task work agent count configured in "System Settings" (default 3).

**Common parameters**: `./start.sh -addr :8787 -proxy :8788\) (`-addr` for frontend+API, `-proxy` for traffic recording proxy). Start script passes parameters through to `wachanga` as-is.

### Reverse Proxy Deployment (HTTPS / Only Open 443)

Frontend and API/SSE are both served by the same backend port (default `:8787`); real-time activity stream defaults to **same-origin** address, so **no need to configure `NEXT_PUBLIC_SSE_BASE`**, public network only opens 443, keeping 8787 internal.

SSE is a long connection with continuous push; reverse proxy **must disable buffering**, otherwise browser can connect but won't receive events (activity stream keeps spinning). Nginx example:

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;

        # SSE critical: disable buffering, long timeout, HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

> Only set `NEXT_PUBLIC_SSE_BASE` at **build time** if SSE needs to go through a different origin than the page (e.g. independent subdomain) — this variable is baked into the static package at `next build` time, setting it at container runtime has no effect.

## Built-in Exploit Tools (v0.4.4+)

WACHANGA includes **6 native exploit tools** with auto-update from upstream GitHub releases. All tools are **auto-bound to `pentest` and `ronin` agents** at seed time, and available to the `auto` agent.

| Tool | Purpose | Upstream Source | Auto-Update |
|------|---------|-----------------|-------------|
| **nuclei** | Template-based vulnerability scanner | projectdiscovery/nuclei | ✅ GitHub Releases |
| **sqlmap** | Automatic SQL injection & DB takeover | sqlmapproject/sqlmap | ✅ GitHub Releases |
| **metasploit** | Exploitation framework | rapid7/metasploit-framework | ✅ GitHub Releases |
| **ffuf** | Fast web fuzzer | ffuf/ffuf | ✅ GitHub Releases |
| **gobuster** | Directory/DNS/VHost busting | OJ/gobuster | ✅ GitHub Releases |
| **wapiti** | Web application vulnerability scanner | wapiti-scanner/wapiti | ✅ GitHub Releases |

### Exploit Tool Features
- **Auto-Update Mechanism**: Each tool checks upstream GitHub Releases via `action: "check_update"` and `"update_info"`
- **Auto-Registration on Startup**: Background goroutine registers exploit tool updaters from External Tools registry (`root_path` from exec JSON) on server startup
- **Version Display**: System → Tools page shows current/latest version, update availability badge, and "Check for updates" button
- **Auto-Registration of Updaters**: Registers exploit tool updaters with correct install paths from External Tools registry on startup

### Default Agent Configuration (Seed Time)
| Agent | Interactive Shell | Web Search | Exploit Tools Bound |
|-------|-------------------|------------|---------------------|
| **pentest** | ✅ | ✅ | All 6 |
| **ronin** | ✅ | ✅ | All 6 |
| **auto** | ❌ | ❌ | All 6 (platform ops) |
| **mainagent** | ❌ | ❌ | Core tools |
| **planner** | ❌ | ❌ | Core tools |
| **worker** | ❌ | ❌ | Core tools |

### Usage Examples
```bash
# In pentest/ronin conversation:
nuclei action="check_update"          # Check for updates
wapiti url="https://target.com" action="scan"  # Run Wapiti scan
sqlmap url="https://target.com?id=1" action="scan"  # SQLi scan
ffuf url="https://target.com/FUZZ" wordlist="/path/list.txt" action="fuzz"
```

## Development

### Manual Retest

Task details "Retest" tab supports paginated selection of this task's vulnerabilities, viewing historical conclusions and evidence, and manually initiating retest. After startup, keep current tab open, shows spinning icon and "Retesting"; after confirming fix, synchronously update vulnerability status.

Click "Retest" in each row's action area of findings list, or click "Initiate Retest" in vulnerability details' "Vulnerability Retest" area, fill optional fix version/test conditions/limits, system creates independent retest Agent session, keeps current page open. Retest runs showing spinner icon and "Retesting"; click to enter corresponding session when needed to view; after end restores "Retest". Retest does not need to restart original scan task, conclusions are "Still Reproducible" / "Fixed" / "Unable to Confirm", each time's conclusion/evidence/session link saved in vulnerability details.

New backend startup pre-presets editable "Vulnerability Retester" (`retester`) Agent, configurable in Agent Management for prompt, LLM, run budget and tools. Default uses its bound LLM, unbound uses global active configuration. Retest session successfully completes with conclusion "Fixed" → system automatically changes vulnerability disposition to "Fixed"; executing/failed/stopped/other conclusions keep original status. Original evidence and reports always retained. Can also manually select "Fixed" from status dropdown. Same vulnerability being retested reuses existing session; after stop/failure/service restart can re-initiate.

Current version history via vulnerability details and session view, not yet included in vulnerability report export or task archive package, also not automatically associated with traffic package. Demo mode only generates explicitly marked simulation records, does not request real targets.

### Local Run & Test

```bash
./dev.sh    # backend(:8787) + traffic proxy(:8788) + frontend next dev(:5173) → http://localhost:5173
```

- Backend: `go run ./cmd/wachanga` (without `-tags embedui` then frontend not embedded)
- Frontend: `cd web && npm run dev` (`/api` proxied to backend, with hot reload)
- Test: `go test ./...`
- Mock preview (no backend): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## License

This project is licensed under the AGPL-3.0 License - see the [LICENSE](LICENSE) file for details.

---

## Reference

https://github.com/oritera/Cairn