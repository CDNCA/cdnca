# Native node clock recovery uses the host's existing NTP daemon. No HTTP Date
# is used to set time, and the Agent/helper never gains clock or network access.
cdnca_configure_time_sync() {
  python3 - "${1:-}" "${2:-}" <<'PY_CDNCA_TIME_SYNC'
import glob
import fcntl
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time


class Refusal(Exception):
    def __init__(self, code):
        self.code = code


root_arg = sys.argv[1]
root = Path(root_arg or '/')


def refuse(code):
    raise Refusal(code)


def path(name):
    if not name.startswith('/') or '..' in Path(name).parts:
        refuse('CLOCK_SYNC_UNSAFE_PATH')
    return root / name.lstrip('/')


def safe(p, directory=False):
    if p != root:
        safe(p.parent, True)
    if not p.exists() and not p.is_symlink():
        return
    s = p.lstat()
    if stat.S_ISLNK(s.st_mode) or (directory and not stat.S_ISDIR(s.st_mode)) or \
            (not directory and (not stat.S_ISREG(s.st_mode) or s.st_nlink != 1)) or s.st_mode & 0o022:
        refuse('CLOCK_SYNC_UNSAFE_PATH')
    if s.st_uid != (os.getuid() if root_arg else 0):
        refuse('CLOCK_SYNC_UNSAFE_PATH')


def command(args):
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=60,
                          env=dict(os.environ, LC_ALL='C'))


def wait_sync(name):
    if sys.argv[2] != 'wait':
        return
    deadline = time.monotonic() + 150
    previous = None
    if name != 'systemd-timesyncd.service':
        initial = command(['chronyc', '-c', 'tracking']).stdout.split(',')
        previous = initial[3] if len(initial) >= 14 else None
        command(['chronyc', 'burst', '1/2'])
    while time.monotonic() < deadline:
        if name == 'systemd-timesyncd.service':
            status = command(['timedatectl', 'timesync-status']).stdout
            packet = re.search(r'Packet count:\s*(\d+)', status)
            offset = re.search(r'Offset:\s*([+\-]?[0-9.]+)(us|µs|μs|ms|s)?\s*(?:\n|$)', status)
            if not packet:
                # systemd 237 (Ubuntu 18.04) predates timesync-status. Its
                # persistent clock marker is touched only after a sync; require
                # a new touch, never the kernel's stale synchronized flag.
                marker = path('/var/lib/systemd/timesync/clock')
                if marker.is_symlink(): refuse('CLOCK_SYNC_UNSAFE_PATH')
                stamp = marker.stat().st_mtime_ns if marker.exists() else 0
                if previous is None: previous = stamp
                elif stamp and stamp != previous: return
                time.sleep(2)
                continue
            count = int(packet[1])
            if previous is None: previous = count
            if count > previous and offset:
                seconds = abs(float(offset[1])) * {'us': 0.000001, 'µs': 0.000001, 'μs': 0.000001, 'ms': 0.001, 's': 1, None: 1}[offset[2]]
                if (offset[2] is not None or not seconds) and seconds < 1: return
        else:
            tracking = command(['chronyc', '-c', 'tracking']).stdout.strip().split(',')
            if len(tracking) >= 14 and previous is not None and tracking[3] != previous and \
                    tracking[-1] == 'Normal' and abs(float(tracking[4])) < 1:
                return
        time.sleep(2)
    refuse('CLOCK_SYNC_FRESH_SAMPLE_TIMEOUT')


def atomic(p, data, mode):
    safe(p)
    previous_umask = os.umask(0o022)
    try:
        p.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    finally:
        os.umask(previous_umask)
    fd, temporary = tempfile.mkstemp(prefix='.cdnca-clock-', dir=str(p.parent))
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            if p.exists():
                previous = p.stat()
                os.fchown(stream.fileno(), previous.st_uid, previous.st_gid)
            os.fchmod(stream.fileno(), mode)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, str(p))
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def run():
    if not root.is_absolute() or root.is_symlink() or (not root_arg and os.geteuid() != 0):
        refuse('CLOCK_SYNC_UNSAFE_PATH')
    if not path('/run/systemd/system').is_dir():
        refuse('CLOCK_SYNC_MANAGER_UNSUPPORTED')
    if not root_arg and (path('/.dockerenv').exists() or path('/run/.containerenv').exists() or
                         command(['systemd-detect-virt', '--container', '--quiet']).returncode == 0):
        refuse('CLOCK_SYNC_CONTAINER_HOST_REQUIRED')
    units = []
    for name in ['chrony', 'chronyd', 'systemd-timesyncd', 'ntp', 'ntpd', 'ntpsec', 'openntpd']:
        response = command(['systemctl', 'show', name + '.service', '-p', 'Id', '-p', 'LoadState', '-p', 'ActiveState', '-p', 'UnitFileState'])
        data = dict(line.split('=', 1) for line in response.stdout.splitlines() if '=' in line)
        if response.returncode and data.get('LoadState') != 'not-found':
            refuse('CLOCK_SYNC_MANAGER_UNSUPPORTED')
        if data.get('LoadState') not in ('not-found', None):
            data['name'] = data.get('Id', name + '.service')
            if not any(unit['name'] == data['name'] for unit in units):
                units.append(data)
    active = [unit for unit in units if unit.get('ActiveState') in ('active', 'activating')]
    if len(active) > 1:
        refuse('CLOCK_SYNC_MANAGER_CONFLICT')
    choices = active or [unit for unit in units if unit.get('UnitFileState') in ('enabled', 'enabled-runtime')]
    if len(choices) > 1:
        refuse('CLOCK_SYNC_MANAGER_CONFLICT')
    if not choices:
        refuse('CLOCK_SYNC_MANAGER_DISABLED' if units else 'CLOCK_SYNC_MANAGER_UNAVAILABLE')
    unit = choices[0]
    if unit.get('LoadState') == 'masked' or unit.get('UnitFileState') in ('masked', 'masked-runtime'):
        refuse('CLOCK_SYNC_MANAGER_DISABLED')
    name = unit['name']
    if name not in ('chrony.service', 'chronyd.service', 'systemd-timesyncd.service'):
        refuse('CLOCK_SYNC_MANAGER_UNSUPPORTED')
    lock_directory = path('/run/cdnca-clock-sync')
    safe(lock_directory, True)
    lock_directory.mkdir(mode=0o700, exist_ok=True)
    lock_path = lock_directory / 'lock'
    safe(lock_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    lock = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    lock_stat = os.fstat(lock)
    if not stat.S_ISREG(lock_stat.st_mode) or lock_stat.st_nlink != 1 or \
            lock_stat.st_uid != (os.getuid() if root_arg else 0) or stat.S_IMODE(lock_stat.st_mode) != 0o600:
        refuse('CLOCK_SYNC_UNSAFE_PATH')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    originals, changes = {}, {}
    dynamic_sources = False

    def read(p):
        safe(p)
        if p not in originals:
            originals[p] = (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
        return originals[p][0].decode('utf-8')

    if name == 'systemd-timesyncd.service':
        managed = path('/etc/systemd/timesyncd.conf.d/60-cdnca-clock.conf')
        safe(managed)
        if (managed.parent.exists() and managed.parent.stat().st_mode & 0o005 != 0o005) or \
                (managed.parent.parent.exists() and not managed.parent.parent.stat().st_mode & 0o001) or \
                (managed.exists() and not managed.stat().st_mode & 0o004):
            refuse('CLOCK_SYNC_POLICY_CONFLICT')
        content = '[Time]\nPollIntervalMinSec=32\nPollIntervalMaxSec=64\n'
        if managed.exists():
            read(managed)
        changes[managed] = content.encode()
        # Refuse later administrator overrides instead of claiming a policy
        # the daemon will not use. Apply systemd's basename/priority ordering.
        snippets = {}
        for directory in ['/usr/lib/systemd/timesyncd.conf.d', '/usr/local/lib/systemd/timesyncd.conf.d',
                          '/run/systemd/timesyncd.conf.d', '/etc/systemd/timesyncd.conf.d']:
            safe(path(directory), True)
            for p in sorted(path(directory).glob('*.conf')):
                safe(p)
                snippets[p.name] = p
        snippets[managed.name] = managed
        minimum, maximum = 32, 2048
        sources = [path('/etc/systemd/timesyncd.conf')] + [snippets[key] for key in sorted(snippets)]
        for p in sources:
            text = content if p == managed else read(p) if p.exists() else ''
            section = ''
            for line in text.splitlines():
                stripped = line.strip()
                if stripped.startswith('['):
                    section = stripped
                elif section == '[Time]' and not stripped.startswith(('#', ';')) and '=' in stripped:
                    key, value = (part.strip() for part in stripped.split('=', 1))
                    if key in ('PollIntervalMinSec', 'PollIntervalMaxSec'):
                        units = {'': 1, 'us': 0.000001, 'ms': 0.001, 's': 1, 'sec': 1,
                                 'min': 60, 'm': 60, 'h': 3600, 'd': 86400}
                        spans = re.findall(r'([0-9]+(?:\.[0-9]+)?)\s*(us|ms|sec|min|s|m|h|d)?', value)
                        remaining = re.sub(r'[0-9]+(?:\.[0-9]+)?\s*(?:us|ms|sec|min|s|m|h|d)?', '', value)
                        if not spans or remaining.strip():
                            refuse('CLOCK_SYNC_POLICY_CONFLICT')
                        seconds = sum(float(number) * units[suffix] for number, suffix in spans)
                        if key == 'PollIntervalMinSec': minimum = seconds
                        else: maximum = seconds
        if minimum < 16 or minimum >= maximum or maximum > 64:
            refuse('CLOCK_SYNC_POLICY_CONFLICT')
    else:
        configs = [p for p in [path('/etc/chrony/chrony.conf'), path('/etc/chrony.conf')] if p.exists() or p.is_symlink()]
        if len(configs) != 1:
            refuse('CLOCK_SYNC_CONFIG_UNAVAILABLE')
        main = configs[0]
        seen, source_count, step_count = set(), [0], [0]

        def expand(p, depth=0, dynamic=False):
            nonlocal dynamic_sources
            if depth > 8 or len(seen) > 64 or p in seen:
                refuse('CLOCK_SYNC_INCLUDE_UNSUPPORTED')
            seen.add(p)
            text = read(p)
            flattened, rewritten = [], []
            for line in text.splitlines(True):
                try:
                    lexer = shlex.shlex(line, posix=True)
                    lexer.whitespace_split, lexer.commenters = True, '#!;%'
                    words = list(lexer)
                except ValueError: refuse('CLOCK_SYNC_CONFIG_INVALID')
                if not words or words[0].startswith(('!', ';', '%')):
                    flattened.append(line); rewritten.append(line); continue
                kind = words[0]
                if kind in ('include', 'confdir', 'sourcedir'):
                    if len(words) != 2 or not words[1].startswith('/'):
                        refuse('CLOCK_SYNC_INCLUDE_UNSUPPORTED')
                    pattern = path(words[1])
                    if words[1].startswith('/var/run/') and path('/var/run').is_symlink():
                        safe(path('/var'), True)
                        alias = path('/var/run')
                        if alias.lstat().st_uid != (os.getuid() if root_arg else 0) or os.readlink(str(alias)) != '/run':
                            refuse('CLOCK_SYNC_UNSAFE_PATH')
                        pattern = path('/run/' + words[1][len('/var/run/'):])
                    matches = sorted(glob.glob(str(pattern / ('*.sources' if kind == 'sourcedir' else '*.conf')) if kind != 'include' else str(pattern)))
                    generated = dynamic or words[1].startswith(('/run/', '/var/'))
                    dynamic_sources = dynamic_sources or generated
                    if not matches and kind == 'include' and not glob.has_magic(str(pattern)):
                        refuse('CLOCK_SYNC_INCLUDE_UNSUPPORTED')
                    if kind != 'include': safe(pattern, True)
                    for match in matches: flattened.append(expand(Path(match), depth + 1, generated))
                    rewritten.append(line); continue
                if dynamic:
                    # Keep generated sources intact. The persistent makestep
                    # policy still fixes large drift at their configured poll.
                    if kind in ('server', 'pool', 'peer'): source_count[0] += 1
                    flattened.append(line); rewritten.append(line); continue
                if kind in ('local', 'maxchange', 'initstepslew'):
                    refuse('CLOCK_SYNC_POLICY_CONFLICT')
                if kind in ('server', 'pool', 'peer', 'makestep'):
                    # These directives do not require quoting. Reject unusual
                    # syntax rather than rewrite a quoted/commented argument.
                    split = re.search(r'[#!;%]', line)
                    code, comment = (line[:split.start()], line[split.start():]) if split else (line.rstrip('\r\n'), line[len(line.rstrip('\r\n')):])
                    if '"' in code or "'" in code or '\\' in code:
                        refuse('CLOCK_SYNC_CONFIG_INVALID')
                    trailing = code[len(code.rstrip()):]
                    code = code.rstrip()
                    if kind == 'makestep':
                        step_count[0] += 1
                        code = re.sub(r'^(\s*)makestep\s+\S+\s+\S+\s*$', r'\1makestep 30 -1', code)
                        if code.strip() != 'makestep 30 -1': refuse('CLOCK_SYNC_CONFIG_INVALID')
                    else:
                        source_count[0] += 1
                        for option in ('minpoll', 'maxpoll'):
                            if words.count(option) > 1: refuse('CLOCK_SYNC_CONFIG_INVALID')
                        if 'minpoll' in words and int(words[words.index('minpoll') + 1]) > 6:
                            refuse('CLOCK_SYNC_SOURCE_INTERVAL_CONFLICT')
                        if 'maxpoll' in words:
                            value = int(words[words.index('maxpoll') + 1])
                            if value > 6: code = re.sub(r'\bmaxpoll\s+[0-9]+\b', 'maxpoll 6', code)
                        else: code += ' maxpoll 6'
                    line = code + trailing + comment
                flattened.append(line); rewritten.append(line)
            if not dynamic: changes[p] = ''.join(rewritten).encode()
            return ''.join(flattened)

        flattened = expand(main)
        if not source_count[0]: refuse('CLOCK_SYNC_SOURCES_UNAVAILABLE')
        if not step_count[0]:
            changes[main] += (b'' if changes[main].endswith(b'\n') else b'\n') + b'makestep 30 -1\n'
            flattened += '\nmakestep 30 -1\n'
        # Keep the candidate inside chronyd's AppArmor-readable config directory.
        with tempfile.NamedTemporaryFile(prefix='.cdnca-chrony-', suffix='.candidate', dir=str(main.parent), mode='w') as candidate:
            candidate.write(flattened); candidate.flush()
            if command(['chronyd', '-p', '-f', candidate.name]).returncode:
                refuse('CLOCK_SYNC_CONFIG_INVALID')
    changed = {p: data for p, data in changes.items() if p not in originals or data != originals[p][0]}
    if not changed:
        if unit.get('ActiveState') != 'active' and command(['systemctl', 'start', name]).returncode:
            refuse('CLOCK_SYNC_RESTART_FAILED')
        print(('CLOCK_SYNC_CURRENT_DYNAMIC_POLL_UNCHANGED ' if dynamic_sources else 'CLOCK_SYNC_CURRENT ') + name)
        wait_sync(name)
        return
    written = []
    try:
        if any(p.read_bytes() != original[0] for p, original in originals.items()):
            refuse('CLOCK_SYNC_CONFIG_CHANGED')
        for p, data in changed.items():
            atomic(p, data, originals[p][1] if p in originals else 0o644)
            written.append(p)
        if command(['systemctl', 'restart', name]).returncode:
            refuse('CLOCK_SYNC_RESTART_FAILED')
    except Exception:
        for p in reversed(written):
            if p in originals: atomic(p, *originals[p])
            else: p.unlink()
        if written: command(['systemctl', 'restart', name])
        raise
    print(('CLOCK_SYNC_CONFIGURED_DYNAMIC_POLL_UNCHANGED ' if dynamic_sources else 'CLOCK_SYNC_CONFIGURED ') + name)
    wait_sync(name)


try:
    run()
except Refusal as error:
    print(error.code, file=sys.stderr)
    sys.exit(12 if error.code == 'CLOCK_SYNC_MANAGER_UNAVAILABLE' else 1)
except (OSError, ValueError, IndexError, subprocess.SubprocessError):
    print('CLOCK_SYNC_OPERATION_FAILED', file=sys.stderr)
    sys.exit(1)
PY_CDNCA_TIME_SYNC
}

# First install only: provision a daemon only when no known time service exists.
# An installed but disabled/masked daemon and unsupported managers are preserved.
cdnca_prepare_time_sync() {
  if cdnca_configure_time_sync '' wait; then return 0; else cdnca_clock_rc=$?; fi
  [ "$cdnca_clock_rc" -eq 12 ] || return "$cdnca_clock_rc"
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get update -qq || return 1
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq chrony || return 1
    systemctl enable --now chrony.service || return 1
  elif command -v dnf >/dev/null 2>&1; then
    dnf -y -q install chrony || return 1
    systemctl enable --now chronyd.service || return 1
  elif command -v yum >/dev/null 2>&1; then
    yum -y -q install chrony || return 1
    systemctl enable --now chronyd.service || return 1
  else
    printf '%s\n' CLOCK_SYNC_MANAGER_UNAVAILABLE >&2
    return 1
  fi
  cdnca_configure_time_sync '' wait
}
