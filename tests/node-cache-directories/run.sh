#!/bin/sh
# Multiple cache directories (NODE_MULTI_CACHE_DIRECTORY v1, 节点设置 > 存储 >
# 缓存目录) acceptance on a real OpenResty: the agent runtime drives the node
# runtime image in one --rm --network none container with two 1 GiB tmpfs
# mounts (two devices) and checks (cdnca-dynroute-agent-check -suite
# node-cache-directories, nodecachedirs.go):
#   - two directories (256 MiB, 768 MiB) render 2 + 6 zones, each
#     max_size=128m, and the sites' objects land in both, more in the larger;
#   - the status lists each directory; an unset limit is 80% of its disk;
#   - two directories on one device are refused, the previous ones serve;
#   - back to one directory renders the same configuration as before.
#   tests/node-cache-directories/run.sh
#   CDNCA_D13_IMAGE  node runtime image (default cdnca-native-runtime:edge-golden)
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH='' cd -- "${here}/../.." && pwd)
image=${CDNCA_D13_IMAGE:-cdnca-native-runtime:edge-golden}
docker image inspect "${image}" >/dev/null 2>&1 || { echo "BLOCKED: ${image} missing" >&2; exit 69; }
case "$(docker image inspect "${image}" --format '{{.Architecture}}')" in
	arm64|aarch64) go_arch=arm64 ;;
	*) go_arch=amd64 ;;
esac
work=$(mktemp -d /tmp/cdnca-cachedirs.XXXXXX)
trap 'rm -rf "${work}"' EXIT
GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH="${go_arch}" go -C "${repo_root}/agents/edge-agent" build -trimpath \
	-o "${work}/check" ./internal/dynroute/cmd/cdnca-dynroute-agent-check
mkdir -p "${work}/lua"
grep -E '^COPY edge/openresty/[^ ]+ /usr/local/share/cdnca/' "${repo_root}/edge/openresty/native/Dockerfile" |
	while read -r _ source target; do
		mkdir -p "${work}/lua$(dirname "${target#/usr/local/share/cdnca}")"
		cp "${repo_root}/${source}" "${work}/lua${target#/usr/local/share/cdnca}"
	done
chmod -R a+rX "${work}"
docker run --rm --init --network none --tmpfs /run/cdnca:mode=0755 --tmpfs /mnt/cdnca-cache-a:mode=0755,size=1g --tmpfs /mnt/cdnca-cache-b:mode=0755,size=1g -v "${work}:/d13:ro" \
	--entrypoint /d13/check "${image}" -suite node-cache-directories -lua /d13/lua -workers "${WORKERS:-2}"
