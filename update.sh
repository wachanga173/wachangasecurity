#!/usr/bin/env bash
# WACHANGA update script: ① Docker update (pull new image and rebuild)  ② local build update (rebuild binary)
# Matches install.sh: install handles first-time setup, update upgrades to a new version.
# DB migrations do not need to be run manually — wachanga idempotently re-runs schema.sql on every start
# (including ADD COLUMN / CREATE INDEX IF NOT EXISTS), so "restart = migrate". Data (pgdata volume, ./data, ./skills) is unaffected.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a; read -rp "$p${d:+ [$d]}: " a; echo "${a:-$d}"; }

# ── optional: sync repo to latest code (compose/scripts/local build all rely on it for updates) ───────
sync_repo(){
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "not a git working copy, skipping git pull"; return; }
  [ "$(ask 'Pull latest code (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    warn "git pull could not fast-forward (local changes or diverged branches) — handle manually and retry; continuing with current code"
  fi
}

# ── ① Docker update ───────────────────────────────
update_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not detected, please run ./install.sh first"
  [ -f .env ] || die ".env not found, please run ./install.sh to complete first-time deployment"

  # optional: upgrade to a specific version tag (empty keeps WACHANGA_TAG from .env, default latest)
  local tag; tag="$(ask 'Target image tag (enter to keep .env / latest)' '')"
  if [ -n "$tag" ]; then
    if grep -q '^WACHANGA_TAG=' .env; then
      sed -i.bak "s|^WACHANGA_TAG=.*|WACHANGA_TAG=${tag}|" .env && rm -f .env.bak
    else
      printf '\nWACHANGA_TAG=%s\n' "$tag" >> .env
    fi
    ok "WACHANGA_TAG set to ${tag}"
  fi

  # Only touch wachanga: postgres is pinned to 16-alpine and does not need to follow upgrades (pulling it is wasted bandwidth,
  # and major version changes can also introduce compatibility risk). Because wachanga declares depends_on postgres,
  # a targeted `up` starts postgres automatically if it is not running, and leaves it untouched if it already is.
  info "Pulling new image (wachanga only)…"
  docker compose pull wachanga
  info "Rebuilding and starting (wachanga migrates schema automatically on restart)…"
  docker compose up -d wachanga
  ok "Update completed → http://localhost:8787"
  info "View logs: docker compose logs -f wachanga"
  info "Prune old images (optional): docker image prune -f"
}

# ── ② local build update ──────────────────────────────
update_local(){
  command -v go >/dev/null 2>&1 || die "Go not detected (>=1.26): https://go.dev/dl/"
  [ -f config.json ] || warn "config.json not found — if this is first-time setup, use ./install.sh instead"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "Rebuilding frontend static assets…"
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Recompiling embedded single binary…"
    CGO_ENABLED=0 go build -tags embedui -trimpath -o wachanga ./cmd/artex
  else
    warn "npm not detected: compiling the backend **without embedded frontend** (run npm run dev separately for the frontend)"
    CGO_ENABLED=0 go build -o wachanga ./cmd/artex
  fi
  ok "Compilation completed → ./wachanga"
  warn "Restart the running wachanga process for this to take effect (schema is migrated automatically on restart)"
}

echo "=============================="
echo "  WACHANGA update"
echo "  1) Docker update (pull new image and rebuild)"
echo "  2) Local update (rebuild with go)"
echo "=============================="
case "$(ask 'Choose' 1)" in
  1) sync_repo; update_docker ;;
  2) sync_repo; update_local ;;
  *) die "invalid choice" ;;
esac
