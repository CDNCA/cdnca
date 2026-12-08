#!/bin/bash
set -Eeuo pipefail
repo=/workspace
bin=/clock-bin
work=$(mktemp -d /var/tmp/cdnca-clock-upgrade.XXXXXX)
chmod 0755 "$work"
fail() { echo "clock upgrade e2e: $*" >&2; exit 1; }
command -v jq >/dev/null || fail 'test image needs jq'
python3 - <<'PY'
from pathlib import Path
data=dict(line.split(':',1) for line in Path('/proc/1/status').read_text().splitlines() if ':' in line)
for name in ['CapEff','CapBnd']:
 value=int(data[name].strip(),16); assert not value & (1 << 25), (name,data[name])
print('container PID1 CAP_SYS_TIME absent (effective and bounding)')
PY
cp -a "$bin/agents/edge-agent/packaging" "$work/old"
cp -a "$repo/agents/edge-agent/packaging" "$work/new"
chown -R 0:0 "$work"
openssl genpkey -algorithm ED25519 -out "$work/key"
openssl pkey -in "$work/key" -pubout -out "$work/public"
chmod 0444 "$work/public"
sequence=0
for version in 1.0.55 1.0.56; do
  sequence=$((sequence+1)); release="$work/release-$version"
  mkdir "$release"
  install -m0555 "$bin/fixture-$version" "$release/edge-agent"
  VERSION="$version" RELEASE="$release" PACKAGING="$work/new" HELPER="$bin/new-helper" python3 - <<'PY'
import base64,hashlib,json,os
from pathlib import Path
files=[]
for name in ['lib','install','preflight','rollback','uninstall','upgrade']:
 p=Path(os.environ['PACKAGING'])/'scripts'/(name+'.sh');b=p.read_bytes()
 files.append({'fileName':'packaging/scripts/'+name+'.sh','checksums':[{'algorithm':'SHA256','checksumValue':hashlib.sha256(b).hexdigest()}],
  'annotations':[{'comment':'cdnca.packaging-script/v1 base64:'+base64.b64encode(b).decode()}]})
b=Path(os.environ['HELPER']).read_bytes()
files.append({'fileName':'packaging/bin/cdnca-edge-agent-helper','checksums':[{'algorithm':'SHA256','checksumValue':hashlib.sha256(b).hexdigest()}],
 'annotations':[{'comment':'cdnca.packaging-helper/v1 base64:'+base64.b64encode(b).decode()}]})
r=Path(os.environ['RELEASE']);v=os.environ['VERSION'];agent=(r/'edge-agent').read_bytes()
(r/'edge-agent.spdx.json').write_text(json.dumps({'SPDXID':'SPDXRef-DOCUMENT','creationInfo':{'created':'2026-12-09T00:00:00Z','creators':['Tool: clock-test']},
 'dataLicense':'CC0-1.0','documentNamespace':'https://example.invalid/clock/'+v,'name':'clock-'+v,'spdxVersion':'SPDX-2.3','files':files}))
sbom=(r/'edge-agent.spdx.json').read_bytes()
(r/'edge-agent.provenance.json').write_text(json.dumps({'schema':'cdnca.edge.release-provenance/v1','arch':os.uname().machine.replace('aarch64','arm64').replace('x86_64','amd64'),
 'version':v,'source_repository':'https://example.invalid/clock.git','source_commit':'a'*40,'created':'2026-12-09T00:00:00Z',
 'artifact':{'path':'edge-agent','sha256':hashlib.sha256(agent).hexdigest(),'size':len(agent)},'sbom':{'path':'edge-agent.spdx.json','sha256':hashlib.sha256(sbom).hexdigest()}}))
PY
  "$bin/bundle" prepare --release-dir "$release" --release-sequence "$sequence" --output-dir "$work/prep-$version" >/dev/null
  chmod 0755 "$work/prep-$version"
  openssl pkeyutl -sign -rawin -inkey "$work/key" -in "$work/prep-$version/manifest.signing-data" -out "$work/sig-$version"
  "$bin/bundle" finalize --prepared-dir "$work/prep-$version" --signature "$work/sig-$version" --public-key "$work/public" --download-base-url https://example.invalid/downloads >/dev/null
done
args() { BUNDLE=(--artifact "$work/prep-$1/edge-agent" --sbom "$work/prep-$1/edge-agent.spdx.json" --manifest "$work/prep-$1/manifest" --signature "$work/prep-$1/manifest.sig" --public-key "$work/public"); }
args 1.0.55
"$work/old/scripts/install.sh" --runtime-identity root "${BUNDLE[@]}"
install -m0555 "$bin/old-helper" /usr/libexec/cdnca-edge-agent-helper
for unit in cdnca-edge-agent-helper.service cdnca-edge-agent-helper.socket; do install -m0644 "$work/old/systemd/$unit" "/usr/lib/systemd/system/$unit"; done
systemctl daemon-reload
/usr/libexec/cdnca-edge-agent-helper key-init
systemctl enable --now cdnca-edge-agent-helper.socket >/dev/null
printf '{"fixture":true}\n' >/etc/cdnca-edge-agent/config.json
chmod 0600 /etc/cdnca-edge-agent/config.json
systemctl enable --now cdnca-edge-agent.service >/dev/null
for unused in $(seq 1 30); do systemctl is-active --quiet cdnca-edge-agent.service && break; sleep 1; done
# Start the real old helper through the normal installer receipt probe.
sed -n '/^probe_packaging_helper() {$/,/^PY_PACKAGING_HELPER$/p' "$repo/scripts/install-node.sh" >"$work/probe.sh"
printf '}\n' >>"$work/probe.sh"
. "$work/probe.sh"
ED25519_TOOL=$bin/ed25519-tool
probe_packaging_helper /run/cdnca-edge-agent/helper.sock /etc/cdnca-edge-agent/helper-receipt-public.json 1.0.55 "$work/receipt55.json"
old_pid=$(systemctl show -p MainPID --value cdnca-edge-agent-helper.service)
[ "$old_pid" -gt 0 ] || fail 'old helper did not run'
cmp -s "/proc/$old_pid/exe" "$bin/old-helper" || fail 'old helper source mismatch'
cmp -s /usr/libexec/cdnca-edge-agent/lib.sh "$work/old/scripts/lib.sh" || fail 'not using actual old lib'
# Drive the production helper in its original sandbox; no pre-refresh.
"$bin/clockupgradeprobe" "$work/prep-1.0.56"
cmp -s /usr/libexec/cdnca-edge-agent/lib.sh "$work/new/scripts/lib.sh" || fail 'signed new lib not refreshed'
cmp -s /usr/libexec/cdnca-edge-agent-helper "$bin/new-helper" || fail 'new helper not installed'
# 55's helper observes its replacement inode and exits on the next exchange.
"$bin/clockupgradeprobe" current
for unused in $(seq 1 30); do
  pid=$(systemctl show -p MainPID --value cdnca-edge-agent-helper.service)
  [ "$pid" != "$old_pid" ] && break
  sleep 1
done
"$bin/clockupgradeprobe" current
pid=$(systemctl show -p MainPID --value cdnca-edge-agent-helper.service)
cmp -s "/proc/$pid/exe" "$bin/new-helper" || fail 'new helper did not start'
for unused in $(seq 1 30); do
  journalctl -u cdnca-node-clock-sync.service --no-pager -o cat | grep -Fx CLOCK_SYNC_CONTAINER_HOST_REQUIRED && break
  sleep 1
done
journalctl -u cdnca-node-clock-sync.service --no-pager -o cat | grep -Fx CLOCK_SYNC_CONTAINER_HOST_REQUIRED >/dev/null || fail 'new helper did not submit clock initialization'
systemctl is-active --quiet cdnca-edge-agent.service || fail 'clock initialization affected Agent'
[ "$(readlink /usr/lib/cdnca-edge-agent/current)" = versions/1.0.56 ] || fail 'upgrade current changed'
[ ! -e /etc/systemd/timesyncd.conf.d/60-cdnca-clock.conf ] || fail 'container clock configuration changed'
echo 'CLOCK_SYNC_55_OLD_TOOLSET_TO_NEW_HELPER PASS (container safely skipped; clock untouched)'
