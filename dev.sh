#!/usr/bin/env bash
# Dev mode: backend (:8787) + traffic proxy (:8788) and frontend next dev (:5173) all run together.
# The frontend proxies /api to the backend; Ctrl-C exits all of them.
#
# For the single-binary (embedded frontend) mode, see the "Single binary" section in README; it does not use this script.
set -euo pipefail
cd "$(dirname "$0")"

# On exit, stop all child processes in this process group (backend + frontend).
cleanup() { kill 0 2>/dev/null || true; }
trap cleanup EXIT INT TERM

# Backend (plain go run, frontend not embedded); the concurrent worker agent count is configured in "System settings".
go run ./cmd/artex -addr :8787 -proxy 127.0.0.1:8788 &

# Frontend hot reload (Vite/Next dev server, /api proxied to :8787).
( cd web && npm run dev ) &

echo "[dev] backend :8787 / proxy :8788 / frontend http://localhost:5173  (Ctrl-C to exit)"
wait
