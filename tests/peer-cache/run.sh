#!/bin/sh
# 真实 OpenResty 多节点验收：同层节点共享缓存（ADR 0035）。
# 一个临时 docker 网络（固定子网，每个容器一个地址：归属节点校验对端 TCP 源地址），
# 四个角色：源站（统计每个路径的回源次数与来源地址）、节点 A、节点 B（同一站点对象、
# 同一环）、驱动（检查与粗性能）。驱动分三段：main；断开 B 后 fail；接回 B 后 classify。
#   tests/peer-cache/run.sh <image>      （WORKERS=2、PEER_SUBNET=10.239.71 可覆盖）
# 镜像必须显式传入（本分支构建的节点运行时，如 cdnca-native-runtime:edge-golden），不设默认值。
set -eu
image=${1:?usage: run.sh <image>, the native runtime image built from this branch}
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH='' cd -- "${here}/../.." && pwd)
docker image inspect "${image}" >/dev/null 2>&1 || { echo "BLOCKED: ${image} missing" >&2; exit 69; }
case "$(docker image inspect "${image}" --format '{{.Architecture}}')" in
	arm64|aarch64) go_arch=arm64 ;;
	*) go_arch=amd64 ;;
esac
prefix=${PEER_SUBNET:-10.239.71}
workers=${WORKERS:-2}
net=cdnca-peer-$$
work=$(mktemp -d /tmp/cdnca-peer.XXXXXX)
cleanup() {
	docker rm -f "${net}-origin" "${net}-a" "${net}-b" "${net}-driver" >/dev/null 2>&1 || true
	docker network rm "${net}" >/dev/null 2>&1 || true
	rm -rf "${work}"
}
trap cleanup EXIT INT TERM
GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH="${go_arch}" go -C "${repo_root}/agents/edge-agent" build -trimpath \
	-o "${work}/check" ./internal/edgegolden/goldendyn/cmd/cdnca-peer-check
mkdir -p "${work}/lua" "${work}/state"
grep -E '^COPY edge/openresty/[^ ]+ /usr/local/share/cdnca/' "${repo_root}/edge/openresty/native/Dockerfile" |
	while read -r _ source target; do
		mkdir -p "${work}/lua$(dirname "${target#/usr/local/share/cdnca}")"
		cp "${repo_root}/${source}" "${work}/lua${target#/usr/local/share/cdnca}"
	done
chmod -R a+rX "${work}"
chmod 0777 "${work}/state"

a=${prefix}.11
b=${prefix}.12
o=${prefix}.10
d=${prefix}.20
common="-a ${a} -b ${b} -origin ${o} -lua /peer/lua -workers ${workers}"
docker network create --subnet "${prefix}.0/24" "${net}" >/dev/null
docker run -d --init --name "${net}-origin" --network "${net}" --ip "${o}" -v "${work}:/peer:ro" \
	--entrypoint /peer/check "${image}" -role origin ${common} >/dev/null
docker run -d --init --name "${net}-a" --network "${net}" --ip "${a}" -v "${work}:/peer:ro" \
	--entrypoint /peer/check "${image}" -role node -id 0f3a0000-0000-4000-8000-0000000000a1 ${common} >/dev/null
docker run -d --init --name "${net}-b" --network "${net}" --ip "${b}" -v "${work}:/peer:ro" \
	--entrypoint /peer/check "${image}" -role node -id 0f3a0000-0000-4000-8000-0000000000b2 ${common} >/dev/null

total=0
driver() {
	out=$(docker run --rm --init --name "${net}-driver" --network "${net}" --ip "${d}" -v "${work}:/peer:ro" \
		-v "${work}/state:/state" --entrypoint /peer/check "${image}" -role driver -self "${d}" -phase "$1" ${common} 2>&1) || true
	printf '%s\n' "${out}" | grep -v '^failures='
	n=$(printf '%s\n' "${out}" | sed -n 's/^failures=//p' | tail -n 1)
	[ -n "${n}" ] || n=1
	total=$((total + n))
}

echo "== main"
driver main
echo "== fail (B cut off the network)"
docker network disconnect "${net}" "${net}-b"
driver fail
echo "== classify (B back)"
docker network connect --ip "${b}" "${net}" "${net}-b"
driver classify
echo "failures=${total}"
[ "${total}" -eq 0 ]
