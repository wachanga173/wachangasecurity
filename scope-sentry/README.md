<div align=center>
  <img src="docs/images/favicon.ico"/>
</div>

English | [中文](./README_CN.md)

[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/Autumn-27/ScopeSentry-Scan)

## Introduction
Scope Sentry is a distributed security scanning platform with asset mapping, subdomain enumeration, information leakage detection, vulnerability scanning, directory scanning, subdomain takeover detection, crawler, and page monitoring. Build multiple scan nodes and freely choose nodes to run scanning tasks. When new vulnerabilities emerge, quickly check whether your assets have related components.

Distributed Implementation Reference: [https://mp.weixin.qq.com/s/xfgRxUjljoQ8KzacblktxA](https://mp.weixin.qq.com/s/xfgRxUjljoQ8KzacblktxA)

Server Recommendation: [lightnode](https://www.lightnode.com/?inviteCode=CQ11JU&promoteWay=LINK)

## Discord
[https://discord.gg/GWVwSBBm48](https://discord.gg/GWVwSBBm48)

## Technology Stack
- **Server**: Python - FastAPI
- **Scanner**: Go
- **Frontend**: Vue - vue-element-plus-admin

## Links
- Official Website & Installation Guide: [https://www.scope-sentry.top](https://www.scope-sentry.top/en/)
- GitHub: [https://github.com/Autumn-27/ScopeSentry](https://github.com/Autumn-27/ScopeSentry)
- Scanner Source: [https://github.com/Autumn-27/ScopeSentry-Scan](https://github.com/Autumn-27/ScopeSentry-Scan)
- UI Source: [https://github.com/Autumn-27/ScopeSentry-UI](https://github.com/Autumn-27/ScopeSentry-UI)
- Plugin Market: [https://plugin.scope-sentry.top/en](https://plugin.scope-sentry.top/en)
- Plugin Template: [https://github.com/Autumn-27/ScopeSentry-Plugin-Template](https://github.com/Autumn-27/ScopeSentry-Plugin-Template)

## Quick Start (Docker Compose)

### Prerequisites
- Docker Desktop / Docker Engine + Docker Compose
- Git

### 1. Clone and configure
```bash
git clone https://github.com/Autumn-27/ScopeSentry.git
cd ScopeSentry

# Copy example env and edit passwords
cp .env.example .env
# Edit .env with your secure passwords
```

### 2. Start the stack
```bash
# Primary deployment (recommended)
docker-compose -f single-host-deployment.yml up -d

# Or the fix variant (simpler depends_on)
docker-compose -f single-host-deployment-fix.yml up -d
```

This starts **4 containers**:
| Container | Service | Port | Description |
|-----------|---------|------|-------------|
| `scopesentry-mongodb` | MongoDB 7.x | 27017 | Primary database |
| `scopesentry-redis` | Redis 7.x | 6379 | Cache / task queue |
| `scope-sentry` | FastAPI + Vue | 8082 | Web UI, REST API, **MCP endpoint** |
| `scopesentry-scan` | Go scanner | host network | Distributed scan node |

### 3. Get initial credentials
```bash
docker logs scope-sentry
```
Look for:
```
🔑 Plugin Key: <plugin-key>
🔐 Initial admin password: <password>
```

### 4. Access the Web UI
Open **http://localhost:8082** in your browser.
- Username: `admin`
- Password: from `docker logs` above

---

## Configuration (`.env`)

Create `.env` from `.env.example`:

```bash
# MongoDB
MONGO_INITDB_ROOT_USERNAME=admin
MONGO_INITDB_ROOT_PASSWORD=your_strong_mongo_password

# Redis
REDIS_PASSWORD=your_strong_redis_password
```

**Data persists in `./data/`** (created automatically):
```
./data/
├── mongodb/     # MongoDB data files
├── redis/       # Redis data
├── files/       # Uploaded files
├── images/      # Screenshots, icons
└── uploads/     # User uploads
```

---

## MCP (Model Context Protocol) Endpoint

ScopeSentry exposes an **MCP server** at `/mcp` for programmatic access (used by WACHANGA, Cursor, etc.).

| Property | Value |
|----------|-------|
| **URL** | `http://localhost:8082/mcp` |
| **Protocol** | Streamable HTTP (MCP 2025-06-18) |
| **Auth** | `X-API-Key: ssk_...` **or** `Authorization: Bearer ssk_...` |

### Available MCP Tools
| Tool | Purpose |
|------|---------|
| `list_projects` | Project tree with IDs |
| `list_projects_data` | Paginated project list |
| `get_project` | Project details |
| `create_project` | Create project |
| `list_tasks` | Scan task list |
| `get_task` | Task details |
| `list_scan_templates` | Template list |
| `get_scan_template` | Template details |
| `list_plugin_modules` | Pipeline module names |
| `list_plugins` | Available plugins |
| `create_scan_template` | Create template |
| `create_scan_task` | Create scan task |
| `list_assets` | Query assets (paginated) |
| `count_assets` | Count assets |
| `get_asset_detail` | Asset/finding details |
| `add_asset_tag` | Tag an asset |
| `list_nodes` | Scan node list |

See [skills/scopesentry/SKILL.md](../skills/scopesentry/SKILL.md) for full usage guide.

---

## API Keys

### Format
```
ssk_<40-random-characters>
```
Prefix `ssk_` is fixed (see `internal/services/apikey/apikey.go`).

### Create via Web UI
1. Log in to `http://localhost:8082`
2. Go to **Configuration → API Key**
3. Click **Create**, enter a name (e.g., "wachanga-sync")
4. **Copy the key immediately** — shown only once

### Create via API (after login)
```bash
curl -X POST http://localhost:8082/api/apikey \
  -H "Content-Type: application/json" \
  -H "Cookie: <your-session-cookie>" \
  -d '{"name": "wachanga-sync"}'
```

Response:
```json
{
  "key": "ssk_abcdef1234567890...",
  "prefix": "ssk_abcdef1234...",
  "id": "...",
  "name": "wachanga-sync"
}
```

---

## WACHANGA Integration

Configure WACHANGA to sync assets from ScopeSentry:

```bash
curl -X POST http://localhost:8080/api/sync/scopesentry/datasource \
  -H "Content-Type: application/json" \
  -d '{
    "url": "http://localhost:8082/mcp",
    "api_key": "ssk_your-key-here"
  }'
```

Then sync by project or task:
```bash
# Sync by project
curl -X POST http://localhost:8080/api/sync/scopesentry/sync \
  -H "Content-Type: application/json" \
  -d '{
    "dimension": "project",
    "targets": ["<project-object-id>"],
    "asset_types": ["subdomain", "service", "app"],
    "create_company": true
  }'

# Sync by task
curl -X POST http://localhost:8080/api/sync/scopesentry/sync \
  -H "Content-Type: application/json" \
  -d '{
    "dimension": "task",
    "targets": ["<task-name>"],
    "asset_types": ["subdomain", "service", "app"]
  }'
```

---

## Adding Scan Nodes (Horizontal Scaling)

Add more scan capacity by deploying additional scanner nodes:

```bash
git clone https://github.com/Autumn-27/ScopeSentry-Scan.git
cd ScopeSentry-Scan/build

# Configure .env with MongoDB/Redis connection info
cp .env.example .env
# Edit .env - set unique NodeName

docker-compose -f scan-docker-compose.yml up -d
```

Each node:
- Connects to the **same MongoDB/Redis**
- Registers automatically in the UI
- Can be selected when creating scan tasks

---

## Deployment Variants

| File | Use Case |
|------|----------|
| `single-host-deployment.yml` | **Recommended** — health checks with `condition: service_healthy` |
| `single-host-deployment-fix.yml` | Simpler `depends_on` (no health condition), faster startup |

Both expose the same services. The "fix" variant may start faster but risks race conditions.

---

## Production Hardening

For production deployments:
- [ ] Change all default passwords in `.env`
- [ ] Use strong `MONGO_INITDB_ROOT_PASSWORD` and `REDIS_PASSWORD`
- [ ] Enable TLS/SSL (reverse proxy: nginx, Caddy, Traefik)
- [ ] Restrict MongoDB/Redis ports to Docker network only (remove `ports:` mapping)
- [ ] Set `TIMEZONE` to your locale
- [ ] Configure backup for `./data/mongodb`
- [ ] Monitor disk space (Docker volumes grow)

See [official installation guide](https://www.scope-sentry.top) for detailed production setup.

---

## Troubleshooting

| Issue | Solution |
|-------|----------|
| Containers fail to start | `docker-compose logs <service>` — check MongoDB/Redis health |
| MCP returns 401 | Verify API key format (`ssk_...`) and header (`X-API-Key` or `Authorization: Bearer`) |
| Web UI not loading | Check `docker logs scope-sentry`; ensure port 8082 free |
| Scanner not registering | Verify `NodeName` unique; check MongoDB/Redis connectivity |
| Data not persisting | Ensure `./data/` volumes mounted; check Docker Desktop disk space |

---

## License
AGPL-3.0 with additional terms:
1. Commercial use requires a separate commercial license.
2. Companies, organizations, and for-profit entities must obtain a commercial license before using, distributing, or modifying this software.
3. Individuals and non-profit organizations may use freely under AGPL-3.0.
4. Commercial license inquiries: rainy-autumn@outlook.com

---

## Support
- Discord: [https://discord.gg/GWVwSBBm48](https://discord.gg/GWVwSBBm48)
- Official Site: [https://www.scope-sentry.top](https://www.scope-sentry.top/en/)