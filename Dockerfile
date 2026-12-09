# syntax=docker/dockerfile:1
#
# Runtime image (no compilation inside the image): install common tools and copy in
# the **prebuilt Linux single binary**.
# The binary is cross-compiled by the CI binaries job (pure Go, no QEMU) and placed
# per target architecture in the build context at dist/<TARGETARCH>/wachanga. That
# way multi-arch builds only emulate the apt layer for arm64 instead of emulating
# Next/Go compilation, so they are much faster.
#
# When building the image locally by hand, prepare the binary first:
#   cd web && npm run build:static && cd ..
#   cp -r web/out server/webui/dist
#   CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/wachanga ./cmd/artex
#   docker build -t wachanga:local .
FROM python:3.12-slim-bookworm
ARG TARGETARCH
# Common tools: ripgrep / curl / vim, plus a set of recon staples (adjust as needed).
# Install Node 20.x from NodeSource: bookworm's apt nodejs is 18, and Playwright requires >=20.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# Preinstall Playwright MCP and CLI globally so they do not hit the network via npx at runtime.
# @playwright/mcp: browser MCP is invoked directly as `npx @playwright/mcp` (already installed globally, no -y/@latest needed).
# @playwright/cli: provides playwright-cli; after install, --help also validates the executable.
# Also install playwright (browser management) and use --with-deps to preinstall chromium and its system dependencies,
# so MCP/CLI work on first start inside the container without downloading browsers.
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# Prebuilt binary for the matching architecture (dist/amd64/wachanga or dist/arm64/wachanga)
COPY dist/${TARGETARCH}/wachanga /app/wachanga
# Supervisor start script: after the process exits, decide by exit code whether to start it again; the page's one-click update relies on it to complete the swap.
# It also forwards SIGTERM to wachanga — `docker stop` only sends the signal to PID 1,
# and without forwarding wachanga would never see it, could not shut down gracefully, and would be hard-killed by SIGKILL after 10 seconds.
COPY start.sh /app/start.sh
RUN chmod +x /app/wachanga /app/start.sh
COPY skills/ /app/skills/
# data/ (SQLite + jwt.key) persistence point
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
