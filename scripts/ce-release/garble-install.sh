#!/usr/bin/env bash
# Installs pinned garble for optional CE builds into <gobin> inside the
# digest-pinned Go builder container, from GARBLE_INSTALL_PROXY (callers pass the host
# module cache, file:///modcache/cache/download). GOSUMDB is off for that offline proxy,
# so the module hash is checked after install instead.
set -Eeuo pipefail
readonly GARBLE_MODULE=mvdan.cc/garble GARBLE_VERSION=v0.18.0
readonly GARBLE_SUM='h1:PWKaJuaU7pN8Wdb8R++L324hjRCYb53HWRAj+/g8aJY='
fail() { printf 'garble install: %s\n' "$1" >&2; exit 1; }
[ "$#" -eq 1 ] && [[ "$1" == /* ]] && [ -n "${GARBLE_INSTALL_PROXY:-}" ] ||
  fail 'usage: GARBLE_INSTALL_PROXY=<proxy> garble-install.sh <absolute gobin>'
mkdir -p -- "$1"
env GOBIN="$1" GOPROXY="${GARBLE_INSTALL_PROXY}" GOSUMDB=off GOFLAGS=-mod=mod GOWORK=off \
  GOOS= GOARCH= CGO_ENABLED=0 go install "${GARBLE_MODULE}@${GARBLE_VERSION}" || fail 'go install failed'
go version -m "$1/garble" | grep -qxF "	mod	${GARBLE_MODULE}	${GARBLE_VERSION}	${GARBLE_SUM}" ||
  fail "installed garble is not ${GARBLE_MODULE}@${GARBLE_VERSION} ${GARBLE_SUM}"
