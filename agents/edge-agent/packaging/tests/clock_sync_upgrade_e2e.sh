#!/bin/sh
# Real CE 1.0.52 toolset/helper -> new signed toolset/helper in a disposable
# systemd container. No NTP runs and no system time is modified.
set -eu
agent_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd -P)
repo=$(CDPATH='' cd -- "${agent_root}/../.." && pwd -P)
old=c25d5e33ad34ed65ee0b6b7d0cdae60603876754
image=${1:-r136-g10-e2e:ubuntu24}
name=cdnca-clock-upgrade-test-$$
work=$(mktemp -d "${TMPDIR:-/tmp}/cdnca-clock-upgrade.XXXXXX")
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf -- "$work"; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
arch=$(docker version --format '{{.Server.Arch}}')
build() { (cd "$agent_root" && GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -buildvcs=false "$@"); }
build -o "$work/new-helper" ./packaging/helper/cmd/cdnca-edge-agent-helper
git -C "$repo" show "$old:agents/edge-agent/packaging/helper/cmd/cdnca-edge-agent-helper/main.go" >"$work/old-main.go"
build -o "$work/old-helper" "$work/old-main.go"
build -o "$work/bundle" ./packaging/helper/cmd/cdnca-edge-release-bundle
build -o "$work/clockupgradeprobe" ./packaging/tests/clockupgradeprobe
(cd "$repo/tools/ed25519-tool" && GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o "$work/ed25519-tool" .)
for version in 1.0.55 1.0.56; do build -ldflags "-X main.version=$version" -o "$work/fixture-$version" ./packaging/tests/roothelperfixture; done
git -C "$repo" archive "$old" agents/edge-agent/packaging | tar -x -C "$work"
chmod -R a+rX "$work"
docker run -d --rm --name "$name" --privileged --cap-drop SYS_TIME --network none --cgroupns=host \
  --tmpfs /run --tmpfs /run/lock -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -v "$repo:/workspace:ro" -v "$work:/clock-bin:ro" \
  -v /dev/null:/etc/systemd/system/systemd-timesyncd.service:ro \
  -v /dev/null:/etc/systemd/system/systemd-binfmt.service:ro \
  -v /dev/null:/etc/systemd/system/proc-sys-fs-binfmt_misc.automount:ro \
  -v /dev/null:/etc/systemd/system/proc-sys-fs-binfmt_misc.mount:ro "$image" \
  /usr/bin/setpriv --bounding-set=-sys_time --inh-caps=-sys_time --ambient-caps=-sys_time /sbin/init >/dev/null
for unused in $(seq 1 30); do
  state=$(docker exec "$name" systemctl is-system-running 2>/dev/null || true)
  case "$state" in running|degraded) break ;; esac
  sleep 1
done
docker exec "$name" bash /workspace/agents/edge-agent/packaging/tests/clock_sync_upgrade_e2e_inner.sh
