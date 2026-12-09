#!/usr/bin/env bash
# WACHANGA cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./build.sh --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   WACHANGA_TARGET_OS=linux             One target OS in single-target mode.
#   WACHANGA_TARGET_ARCH=amd64           One target arch in single-target mode.
#   WACHANGA_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   WACHANGA_BUILD_VERSION=v0.3.3        Version embedded in the binary and archive name.
#   WACHANGA_OUTPUT=/path/to/wachanga       Explicit binary path in single-target mode.
#   WACHANGA_OUTPUT_DIR=dist             Directory for default binary paths.
#   WACHANGA_PACKAGE=1                   Create a zip archive for each target.
#   WACHANGA_PACKAGE_DIR=dist            Directory for release archives.
#   WACHANGA_COMPRESS=off                UPX mode: off, auto, or required.
#   WACHANGA_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   WACHANGA_SKIP_FRONTEND=1             Reuse server/webui/dist (for CI artifact builds).
#   WACHANGA_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   WACHANGA_GOSUMDB=sum.golang.org      Go checksum database.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./build.sh                         Build for current system and architecture
  ./build.sh --target linux/amd64   Build a specified target
  ./build.sh --release               Build and package all supported targets

Options:
  --release              Build Linux, macOS, Windows amd64/arm64 targets and generate zip
  --target OS/ARCH       Set a single target, e.g. windows/amd64
  --upx                  Force UPX binary compression (may affect compatibility with some Linux environments)
  --no-compress          Do not use UPX, only use Go linker trimming and zip compression
  --help                 Show help

Multi-target list can be overridden via WACHANGA_TARGETS, e.g.:
  WACHANGA_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64,windows/arm64"
WACHANGA_RELEASE="${WACHANGA_RELEASE:-0}"
WACHANGA_COMPRESS="${WACHANGA_COMPRESS:-off}"
WACHANGA_PACKAGE="${WACHANGA_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      WACHANGA_RELEASE=1
      WACHANGA_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target requires an OS/ARCH argument"
      target_arg="$2"
      case "$target_arg" in
        */*)
          WACHANGA_TARGET_OS="${target_arg%%/*}"
          WACHANGA_TARGET_ARCH="${target_arg##*/}"
          WACHANGA_TARGETS="$target_arg"
          ;;
        *) die "target must be OS/ARCH, e.g. linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      WACHANGA_COMPRESS=0
      shift
      ;;
    --upx)
      WACHANGA_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1 (use --help for usage)" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "Go not detected (this project requires Go 1.26 or higher)"

WACHANGA_GOSUMDB="${WACHANGA_GOSUMDB:-sum.golang.org}"
if [ -z "${WACHANGA_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    WACHANGA_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    WACHANGA_BUILD_VERSION="dev"
  fi
fi
# Release tags are commonly passed as v0.3.3; keep the binary version consistent.
WACHANGA_BUILD_VERSION="${WACHANGA_BUILD_VERSION#v}"
WACHANGA_OUTPUT_DIR="${WACHANGA_OUTPUT_DIR:-dist}"
WACHANGA_PACKAGE_DIR="${WACHANGA_PACKAGE_DIR:-$WACHANGA_OUTPUT_DIR}"
WACHANGA_UPX_ARGS="${WACHANGA_UPX_ARGS:---best --lzma}"

if [ "${WACHANGA_RELEASE}" = "1" ]; then
  WACHANGA_TARGETS="${WACHANGA_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  WACHANGA_TARGET_OS="${WACHANGA_TARGET_OS:-$(GOSUMDB="$WACHANGA_GOSUMDB" go env GOOS)}"
  WACHANGA_TARGET_ARCH="${WACHANGA_TARGET_ARCH:-$(GOSUMDB="$WACHANGA_GOSUMDB" go env GOARCH)}"
  WACHANGA_TARGETS="${WACHANGA_TARGETS:-${WACHANGA_TARGET_OS}/${WACHANGA_TARGET_ARCH}}"
fi

if [ "${WACHANGA_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d server/webui/dist ] || die "WACHANGA_SKIP_FRONTEND=1 but server/webui/dist does not exist"
else
  command -v npm >/dev/null 2>&1 || die "npm not detected (the frontend static build needs Node.js/npm)"
  command -v rsync >/dev/null 2>&1 || die "rsync not detected"
  info "Building frontend static assets"
  if [ "${WACHANGA_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci)
  fi
  (cd web && npm run build:static)
  info "Syncing frontend assets to server/webui/dist"
  mkdir -p server/webui/dist
  rsync -a --delete web/out/ server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$WACHANGA_COMPRESS" in
    0|off|false|none)
      info "skip UPX: $binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "WACHANGA_COMPRESS must be off, auto or required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$WACHANGA_COMPRESS" = "required" ]; then
      die "WACHANGA_COMPRESS=required but upx not detected"
    fi
    warn "upx not detected, keeping linker-trimmed result: $binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$WACHANGA_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$WACHANGA_COMPRESS" = "required" ]; then
      die "UPX compression failed: $binary"
    fi
    warn "UPX does not support this target format, keeping uncompressed binary: $binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX compression completed: $binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="wachanga-${WACHANGA_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${WACHANGA_PACKAGE_DIR}/${package_name}"
  archive="${WACHANGA_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "packaging requires zip"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  # The supervisor start script is the real entry point: the page's one-click update relies on it to start the process again after exit,
  # otherwise running the wachanga binary directly would never come back after an update. Ship only the matching script per target OS.
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$WACHANGA_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release compressed package: $archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "invalid target: $target (must be OS/ARCH)" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "unsupported OS: $goos (supported: linux, darwin, windows)" ;;
  esac

  binary_name="wachanga"
  [ "$goos" = "windows" ] && binary_name="wachanga.exe"
  if [ -n "${WACHANGA_OUTPUT:-}" ] && [ "$WACHANGA_RELEASE" != "1" ]; then
    output="$WACHANGA_OUTPUT"
  else
    output="${WACHANGA_OUTPUT_DIR}/wachanga-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "Compiling ${goos}/${goarch}, version ${WACHANGA_BUILD_VERSION}"
  GOSUMDB="$WACHANGA_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags embedui \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${WACHANGA_BUILD_VERSION}" \
    -o "$output" \
    ./cmd/artex

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$WACHANGA_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "Compilation completed: $output"
}

write_checksums() {
  [ "$WACHANGA_PACKAGE" = "1" ] || return 0
  checksum_file="$WACHANGA_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$WACHANGA_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$WACHANGA_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "sha256sum or shasum not detected, skipping SHA256SUMS"
    return 0
  fi
  ok "Checksum file: $checksum_file"
}

mkdir -p "$WACHANGA_OUTPUT_DIR"
if [ "$WACHANGA_PACKAGE" = "1" ]; then mkdir -p "$WACHANGA_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$WACHANGA_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "WACHANGA_TARGETS cannot be empty"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$WACHANGA_PACKAGE" = "1" ]; then
  write_checksums
  info "Release packages already generated in: $WACHANGA_PACKAGE_DIR"
fi
