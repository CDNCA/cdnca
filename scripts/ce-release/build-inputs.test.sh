#!/usr/bin/env bash
# Exercise the release entry point without building binaries or signing anything.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf -- "$t"' EXIT
cd "$t"
mkdir -p repo/scripts/ce-release repo/edge/openresty/native repo/agents/edge-agent/packaging/build inputs
cp "$src"/{build.sh,obfuscation.mjs} repo/scripts/ce-release/
cp "$src/../../edge/openresty/native/Dockerfile" repo/edge/openresty/native/
echo '{"builder":{"image":"unused"}}' >repo/agents/edge-agent/packaging/build/contract.json
for f in nats-server-2.12.15-cdnca.1 NATS-LICENSE openresty; do echo input >"inputs/$f"; done
openssl genpkey -algorithm ed25519 -out inputs/key
openssl pkey -in inputs/key -pubout -out inputs/public.pem
jq -n --rawfile k inputs/public.pem '{version:1,keys:[{key_id:"upstream",public_key_pem:$k}]}' >inputs/official.json
git init -q -b main repo
git -C repo add -- scripts/ce-release/build.sh scripts/ce-release/obfuscation.mjs edge/openresty/native/Dockerfile agents/edge-agent/packaging/build/contract.json
git -C repo -c user.name=test -c user.email=test@example.invalid -c commit.gpgsign=false commit -qm fixture
git -C repo remote add origin "$PWD/repo"
export CE_SIGNER=/usr/bin/false CE_PUBLIC_KEY=$PWD/inputs/public.pem CE_KEY_ID=fixture
export CE_BOOTSTRAP_PUBLIC_KEY=$CE_PUBLIC_KEY CE_BOOTSTRAP_KEY_ID=bootstrap CE_OFFICIAL_RELEASE_KEYS=$PWD/inputs/official.json
export CDNCA_NATS_BUILD_DIR=$PWD/inputs CDNCA_OPENRESTY_ARCHIVE=$PWD/inputs/openresty
export CE_DOWNLOAD_BASE=https://example.invalid/downloads/ce CDNCA_SKIP=runtime,edge,docker CDNCA_VERSION=1.0.68
unset CE_PREVIOUS_RELEASE CE_PREVIOUS_PUBLIC_KEY CE_ROLLBACK_MIN_VERSION CDNCA_REMOTE_REF
export CE_OBFUSCATE=0
echo 'throw new Error("fixture: baseline")' >repo/scripts/native-initial-release-package.mjs
echo 'throw new Error("fixture: chained")' >repo/scripts/native-release-package.mjs
if bash repo/scripts/ce-release/build.sh "$PWD/out" >log 2>&1; then exit 1; fi
grep -q 'fixture: baseline' log
if bash repo/scripts/ce-release/build.sh "$PWD/out" >log 2>&1; then exit 1; fi
grep -q 'fixture: baseline' log
mkdir -p out/install
echo retained >out/install/SHA256SUMS
if CDNCA_VERSION=1.0.69 bash repo/scripts/ce-release/build.sh "$PWD/out" >log 2>&1; then exit 1; fi
grep -q '构建输入已变化' log
grep -qx retained out/install/SHA256SUMS
export CE_PREVIOUS_RELEASE=$PWD/prev
if bash repo/scripts/ce-release/build.sh "$PWD/chain" >log 2>&1; then exit 1; fi
grep -q 'CE_PREVIOUS_PUBLIC_KEY' log
mkdir prev
echo '{}' >prev/release.manifest.json
echo dummy >prev/release.manifest.sig
export CE_PREVIOUS_PUBLIC_KEY=$CE_PUBLIC_KEY
if bash repo/scripts/ce-release/build.sh "$PWD/chain" >log 2>&1; then exit 1; fi
grep -q 'fixture: chained' log
openssl genpkey -algorithm ed25519 | openssl pkey -pubout -out inputs/other.pem
if CE_PREVIOUS_PUBLIC_KEY=$PWD/inputs/other.pem bash repo/scripts/ce-release/build.sh "$PWD/chain" >log 2>&1; then exit 1; fi
grep -q '构建输入已变化' log
if CE_BOOTSTRAP_PUBLIC_KEY=$PWD/inputs/other.pem bash repo/scripts/ce-release/build.sh "$PWD/out" >log 2>&1; then exit 1; fi
grep -q '构建输入已变化' log
grep -qx retained out/install/SHA256SUMS
echo 'PASS baseline, unchanged retry, changed version, missing trust, chained release, rotated trust and bootstrap'
