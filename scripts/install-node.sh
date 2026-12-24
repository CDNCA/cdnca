#!/usr/bin/env bash
# CDNCA edge-agent installer.
# The enrollment token is read from an owner-only file, used once, and removed
# before the long-lived agent service is started.
set -Eeuo pipefail
umask 077

# Legacy native layout path; a fresh install refuses it and never creates it.
readonly LEGACY_INSTALL_ROOT="/usr/local/cdnca-edge-agent"
# The Agent is installed through the signed packaging transaction so the root
# packaging helper can upgrade it in place (versions/<v> + current).
readonly PACKAGE_RELEASE_ROOT="/usr/lib/cdnca-edge-agent"
readonly AGENT_BINARY="${PACKAGE_RELEASE_ROOT}/current/edge-agent"
readonly PACKAGING_LIBEXEC="/usr/libexec/cdnca-edge-agent"
readonly HELPER_BINARY="/usr/libexec/cdnca-edge-agent-helper"
readonly HELPER_SOCKET="/run/cdnca-edge-agent/helper.sock"
readonly HELPER_RECEIPT_PIN="/etc/cdnca-edge-agent/helper-receipt-public.json"
readonly SYSTEMD_PACKAGE_DIR="/usr/lib/systemd/system"
readonly CONFIG_DIR="/etc/cdnca-edge-agent"
readonly IDENTITY_DIR="${CONFIG_DIR}/identity"
readonly TRUST_DIR="${CONFIG_DIR}/trust"
readonly TLS_DIR="${CONFIG_DIR}/tls"
readonly STATE_ROOT="/var/lib/cdnca-edge"
# Inside the Agent unit these resolve through the fixed state bind to
# /var/lib/cdnca-edge-agent-backups/active-state; the host path stays empty.
readonly JOURNAL_DIR="/var/lib/cdnca-edge-agent/gateway-journal"
readonly CERT_RUNTIME_DIR="/var/lib/cdnca-edge-agent/certificates"
readonly NODE_MONITORING_DIR="/var/lib/cdnca-node-monitoring"
readonly CONFIG_FILE="${CONFIG_DIR}/config.json"
readonly SERVICE_NAME="cdnca-edge-agent"
readonly NATIVE_ROOT="/opt/cdnca-node"
# Install record (PJ-E06): written right after the blank host gate, one line
# per completed step; --resume continues only the half install it describes.
readonly INSTALL_STATE_DIR="/var/lib/cdnca-node-install"
readonly INSTALL_STATE_FILE="${INSTALL_STATE_DIR}/state"
readonly INSTALL_STATE_SCHEMA="schema=cdnca.node-install-state/v1"
# A root-only copy of this installer kept with the install record, so
# `check` and --resume work after the copied command removed its temp file.
readonly INSTALLER_COPY="${INSTALL_STATE_DIR}/install-node.sh"
RESUME=false
REINSTALL=false
# Static Ed25519 tool (tools/ed25519-tool); same pin as install-control.sh. All
# Ed25519 verification here and in packaging lib.sh uses it, not host OpenSSL.
readonly CDNCA_ED25519_TOOL_SHA256="82d8412f72b021d894ed14db2daded74b14f4930a167e307b22131ea067d7d17"
readonly CDNCA_CE_PACKAGE_SIGNER_SHA256=""
readonly ED25519_TOOL_INSTALLED="/usr/libexec/cdnca-ed25519"
ED25519_TOOL=""
ED25519_TOOL_INSTALLED_NOW=false

CONTROL_PLANE=""
CONTROL_PLANE_ORIGIN=""
ENROLLMENT_TOKEN=""
ENROLLMENT_TOKEN_STDIN=false
REGISTRATION_KEY=""
REGISTRATION_KEY_STDIN=false
MACHINE_ID_FILE="/etc/machine-id"
PRODUCT_UUID_FILE="/sys/class/dmi/id/product_uuid"
NODE_NAME=""
MASTER_HOST=""
MASTER_PORT=""
GATEWAY_ADDRESS=""
GATEWAY_ENROLLMENT_ADDRESS=""
GATEWAY_SERVER_NAME=""
# grpc (direct) or ws (WebSocket tunnel through a CDN, ADR 0013 §4.2).
GATEWAY_TRANSPORT=""
GATEWAY_TUNNEL_HOST=""
# Management HTTPS host:port whose /agent/v1/ WebSocket tunnel is
# tried when the direct gateway port does not answer (set by gateway_fallback_defaults).
GATEWAY_FALLBACK_TUNNEL_ADDRESS=""
# Extra endpoints tried after the first (ADR 0013 §4.5): address|server_name|transport[|tunnel_host] separated by spaces.
GATEWAY_ENDPOINTS=""
GATEWAY_ENROLLMENT_PORT="19443"
GATEWAY_PORT="19444"
GATEWAY_ROOT_CA_FILE=""
GATEWAY_ROOT_CA_URL=""
GATEWAY_ROOT_CA_FALLBACK_URL=""
CONTROL_PLANE_CA_FILE=""
CONTROL_PLANE_CA_URL=""
CONTROL_PLANE_CA_FALLBACK_URL=""
CONTROL_PLANE_CA_SHA256=""
ARTIFACT_TRUST_FILE=""
ARTIFACT_TRUST_URL=""
ARTIFACT_TRUST_FALLBACK_URL=""
AGENT_URL=""
AGENT_FALLBACK_URL=""
AGENT_SHA256_URL=""
AGENT_SHA256_FALLBACK_URL=""
UPGRADE_TRUST_SHA256=""
UPGRADE_TRUST_URL=""
UPGRADE_TRUST_FALLBACK_URL=""
UPGRADE_INSTALLATION_ID=""
UPGRADE_DOWNLOAD_HOST=""
UPGRADE_DOWNLOAD_PORT=""
UPGRADE_DOWNLOAD_ADDRESSES=""
SKIP_FIREWALL=false
SKIP_SYSCTL_TUNING=false
# Probe only (default): run the external probes the controller asks for and
# answer the probe path; never joins the node market.
EXTERNAL_PROBE=true
# XDP kernel filter: detected at install and at every Agent start
# (native, then generic, else nftables). --disable-xdp keeps nftables only.
DISABLE_XDP=false
SYSCTL_ROOT=${CDNCA_SYSCTL_ROOT-/proc/sys}
SYSCTL_CONF=${CDNCA_SYSCTL_CONF-/etc/sysctl.d/90-cdnca-edge.conf}
# TCP BBR + fq：默认开启并持久化；--no-bbr 关闭。
BBR_ENABLED=true
BBR_SYSCTL_CONF=${CDNCA_BBR_SYSCTL_CONF-/etc/sysctl.d/90-cdnca-bbr.conf}
BBR_MODULES_CONF=${CDNCA_BBR_MODULES_CONF-/etc/modules-load.d/cdnca-bbr.conf}
ASSUME_YES=false
# PJ-E05: seconds to wait, after the Agent is stable, for its first Gateway session.
GATEWAY_SESSION_WAIT_SECONDS=${GATEWAY_SESSION_WAIT_SECONDS:-120}
AGENT_STARTED_AT=''
# Set when the Agent is kept running although the install did not complete.
INSTALL_KEEP=false
# Node public IP sent with the self-registration (control-api uses it when the
# request does not arrive from a public address). Order: --public-ip, a public
# address on a network interface, external echo services (agreeing answers),
# then a prompt on the terminal.
PUBLIC_IP=''
PUBLIC_IP_SOURCES=${CDNCA_PUBLIC_IP_SOURCES-'https://api.ipify.org https://ipv4.icanhazip.com https://ifconfig.me/ip https://4.ipw.cn'}

# >>> BEGIN install-i18n (generated from scripts/lib/install-i18n.sh; do not edit here)
# shellcheck shell=bash
# CDNCA 安装器界面语言（中文 / English），四个安装器共用。
#
# 唯一源文件：install-control.sh、install-node.sh、install-auth.sh、install-site.sh 在
# “BEGIN/END install-i18n” 标记之间逐字嵌入本文件，修改后运行
#   node scripts/sync-install-preflight.mjs
# 语言选择顺序：--lang zh|en（或 --lang=…）> 环境变量 CDNCA_INSTALL_LANG >
# LC_ALL / LC_MESSAGES / LANG（zh* 为中文，其余英文）。未显式指定且在终端交互时，
# install_lang_prompt 第一屏让用户选择。
# 文案写法：msg '中文' 'English'，原样输出对应语言（不追加换行）。未调用
# install_lang_init 时按中文输出，单独抽取函数的测试不受影响。
# 只影响屏幕提示；参数、默认值、安装步骤与日志里的英文技术串都不变。

INSTALL_LANG=${INSTALL_LANG:-}
INSTALL_LANG_AUTO=false
INSTALL_ARGS=()

install_lang_normalise() {
  case "$1" in
    zh | zh[-_]* | cn) printf 'zh' ;;
    en | en[-_]*) printf 'en' ;;
    *) return 1 ;;
  esac
}

# install_lang_init "$@"：确定语言，并把去掉 --lang 后的参数放进 INSTALL_ARGS。
install_lang_init() {
  local arg chosen='' expect=false
  INSTALL_ARGS=()
  for arg in "$@"; do
    if "$expect"; then chosen=$arg expect=false; continue; fi
    case "$arg" in
      --lang) expect=true ;;
      --lang=*) chosen=${arg#--lang=} ;;
      *) INSTALL_ARGS+=("$arg") ;;
    esac
  done
  if "$expect"; then
    printf '%s\n' 'error: missing value for --lang (zh or en)' >&2
    exit 2
  fi
  [ -n "$chosen" ] || chosen=${CDNCA_INSTALL_LANG:-}
  if [ -n "$chosen" ]; then
    INSTALL_LANG=$(install_lang_normalise "$chosen") || {
      printf '%s\n' 'error: --lang / CDNCA_INSTALL_LANG must be zh or en' >&2
      exit 2
    }
    INSTALL_LANG_AUTO=false
    return 0
  fi
  case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in
    zh*) INSTALL_LANG=zh ;;
    *) INSTALL_LANG=en ;;
  esac
  INSTALL_LANG_AUTO=true
}

# 交互安装第一屏：语言是自动判断的、stdin 与 stderr 都是终端时询问一次，回车用自动结果。
install_lang_prompt() {
  "$INSTALL_LANG_AUTO" && [ -t 0 ] && [ -t 2 ] || return 0
  local answer default=1
  [ "$INSTALL_LANG" = en ] && default=2
  printf 'Language / 语言:  1) 中文   2) English  [%s]: ' "$default" >&2
  IFS= read -r answer || answer=''
  case "${answer:-$default}" in
    1 | zh*) INSTALL_LANG=zh ;;
    2 | en*) INSTALL_LANG=en ;;
  esac
  INSTALL_LANG_AUTO=false
}

msg() {
  if [ "${INSTALL_LANG:-zh}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi
}
# <<< END install-i18n
log() { printf '[cdnca-edge] %s\n' "$*"; }
warn() { printf '[cdnca-edge] warning: %s\n' "$*" >&2; }
fail() { printf '[cdnca-edge] error: %s\n' "$*" >&2; exit 1; }
# 安装进度阶段（中文名^英文名|最短秒|最长秒|标记），与 main 里的 progress_stage 一一对应。
PROGRESS_LABEL='[cdnca-edge]'
PROGRESS_ROLE=node
PROGRESS_STAGES=(
  '环境预检并连接管理端^Preflight checks and connect to management|5|90|interactive'
  '安装基础工具^Install base tools|10|150|'
  '获取管理端证书与信任材料^Fetch management certificate and trust material|5|60|'
  '下载并校验节点安装包^Download and verify the node package|20|240|'
  '安装节点运行时^Install the node runtime|20|120|'
  '注册节点并写入配置^Enroll the node and write configuration|5|60|'
  '配置防火墙与内核参数^Configure firewall and kernel parameters|5|60|'
  '启动服务并自检^Start services and self-check|15|100|'
)

usage() {
  cat <<'EOF'
CDNCA edge-agent installer (x86_64; Ubuntu 24.04 official; Ubuntu 26.04/22.04,
Debian 12/13 and Rocky/AlmaLinux/RHEL 9/10 compatible)

Usage: printf '%s\n' KEY | install-node.sh --control-plane URL --registration-key-stdin [options]
       install-node.sh check [--lang zh|en]
                               Read-only contract check of this installed node
                               (services, KillMode, Gateway session, serving,
                               OpenResty, signer trust); exit 1 on any failure
       install-node.sh repair-clock [--lang zh|en]
                               Configure the existing host NTP daemon and wait
                               for a fresh sample; no Gateway or token needed

Required:
  --control-plane URL          Management URL used for downloads and defaults
  (optional) --lang zh|en      Screen language; default from CDNCA_INSTALL_LANG or LANG
  --registration-key-stdin     Read the reusable node registration key (one
                               line) from standard input, never from process
                               arguments; the host registers itself as a
                               pending node and is initialized later
  --enrollment-token-stdin     Read the one-time token from standard input
  --token TOKEN                One-time token from the copied short command
  --enrollment-token TOKEN     Same as --token (visible in process arguments)

Without --upgrade-trust-sha256 the trust pin, gateway endpoints and download
fallback are read from URL/downloads/node-install-defaults over HTTPS.

Connection options:
  --master-host HOST           Management host (used when gateway is omitted)
  --master-port PORT           Management HTTPS port (metadata only)
  --gateway-address HOST:PORT  Gateway mTLS endpoint (default HOST:19444)
  --gateway-enrollment-address HOST:PORT
                               One-time enrollment endpoint (default HOST:19443)
  --gateway-server-name HOST  TLS SNI name (default gateway host)
  --gateway-transport grpc|ws  Direct gRPC (default) or WebSocket tunnel (Gateway behind a CDN)
  --gateway-tunnel-host HOST   Outer SNI/Host of the ws entrance (CDN name; default address host)
  --gateway-root-ca-file FILE  Existing Gateway CA bundle
  --gateway-root-ca-url URL    Download Gateway CA to the protected config dir
  --gateway-root-ca-fallback-url URL
                               Fallback Gateway CA URL
  --control-plane-ca-file FILE Existing CA for the management HTTPS endpoint
  --control-plane-ca-url URL   Management CA URL used for self-signed bootstrap
  --control-plane-ca-fallback-url URL
                               Fallback management CA URL
  --control-plane-ca-sha256 HEX64
                               Required pin when bootstrapping a self-signed HTTPS endpoint
  --artifact-trust-file FILE   Existing edge artifact trust document
  --artifact-trust-url URL     Download edge artifact trust document
  --artifact-trust-fallback-url URL
                               Fallback artifact trust URL
  --agent-url URL              Primary edge-agent archive URL
  --agent-fallback-url URL     Fallback edge-agent archive URL
  --agent-sha256-url URL       Primary SHA256SUMS URL for the archive
  --agent-sha256-fallback-url URL
                               Fallback SHA256SUMS URL for the archive
  --upgrade-trust-sha256 HEX64 Required pin of the management upgrade trust document
  --upgrade-trust-url URL      Upgrade trust document URL
  --upgrade-trust-fallback-url URL
                               Fallback upgrade trust document URL
  --node-name NAME             Node display name (default hostname)
  --public-ip IP               Public IP of this node (default: detected from the
                               network interfaces, then external echo services;
                               asked on the terminal when neither works)
  --skip-firewall              Do not touch the host firewall
  --no-external-probe          Do not take part in external node probing (default:
                               probe only; never joins the node market)
  --skip-sysctl-tuning         Keep kernel parameters as they are (default: raise
                               the edge baseline, never lower a larger value)
  --no-bbr                     Keep the TCP congestion control as it is (default:
                               enable BBR with the fq qdisc and persist it in
                               /etc/sysctl.d/90-cdnca-bbr.conf; an algorithm other
                               than cubic/reno set by the operator is never replaced)
  --disable-xdp                Do not attach the XDP kernel filter (default: use
                               native XDP, else generic XDP, else nftables only)
  --ssh-guard-ignoreip "A B"   fail2ban sshd: addresses/CIDRs never banned (operator egress, platform hosts)
  --no-ssh-guard               Do not install the fail2ban SSH brute-force guard
  --keep-unattended-upgrades   Keep the system's automatic updates (default: disable
                               apt-daily, apt-daily-upgrade and unattended-upgrades;
                               packages stay installed for manual upgrades)
  --resume                     Continue a half-finished install of this host (same
                               command plus --resume); completed steps are skipped
  --reinstall                  Move a drained native host to another controller
                               with its new --registration-key-stdin command.
                               Verify and enroll first, retain the previous
                               installation and roll back if activation fails.
  -y, --yes                    Continue without confirmation when preflight only warns
  -h, --help                   Show this help
EOF
}

need_value() { [ "$#" -ge 2 ] && [ -n "${2:-}" ] || fail "missing value for $1"; }
valid_url() { [[ "$1" =~ ^https://[^/?#@[:space:]]+(/[^[:space:]]*)?$ ]]; }
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]; }
valid_sha256() { [[ "$1" =~ ^[[:xdigit:]]{64}$ ]]; }

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --control-plane) need_value "$@"; CONTROL_PLANE=$2; shift 2 ;;
      --enrollment-token|--token) need_value "$@"; ENROLLMENT_TOKEN=$2; shift 2 ;;
      --enrollment-token-stdin) ENROLLMENT_TOKEN_STDIN=true; shift ;;
      --registration-key-stdin) REGISTRATION_KEY_STDIN=true; shift ;;
      --node-name) need_value "$@"; NODE_NAME=$2; shift 2 ;;
      --public-ip) need_value "$@"; PUBLIC_IP=$2; shift 2 ;;
      --master-host) need_value "$@"; MASTER_HOST=$2; shift 2 ;;
      --master-port) need_value "$@"; MASTER_PORT=$2; shift 2 ;;
      --gateway-address) need_value "$@"; GATEWAY_ADDRESS=$2; shift 2 ;;
      --gateway-enrollment-address) need_value "$@"; GATEWAY_ENROLLMENT_ADDRESS=$2; shift 2 ;;
      --gateway-server-name) need_value "$@"; GATEWAY_SERVER_NAME=$2; shift 2 ;;
      --gateway-transport) need_value "$@"; GATEWAY_TRANSPORT=$2; shift 2 ;;
      --gateway-tunnel-host) need_value "$@"; GATEWAY_TUNNEL_HOST=$2; shift 2 ;;
      --gateway-port) need_value "$@"; GATEWAY_PORT=$2; shift 2 ;;
      --gateway-root-ca-file) need_value "$@"; GATEWAY_ROOT_CA_FILE=$2; shift 2 ;;
      --gateway-root-ca-url) need_value "$@"; GATEWAY_ROOT_CA_URL=$2; shift 2 ;;
      --gateway-root-ca-fallback-url) need_value "$@"; GATEWAY_ROOT_CA_FALLBACK_URL=$2; shift 2 ;;
      --control-plane-ca-file) need_value "$@"; CONTROL_PLANE_CA_FILE=$2; shift 2 ;;
      --control-plane-ca-url) need_value "$@"; CONTROL_PLANE_CA_URL=$2; shift 2 ;;
      --control-plane-ca-fallback-url) need_value "$@"; CONTROL_PLANE_CA_FALLBACK_URL=$2; shift 2 ;;
      --control-plane-ca-sha256) need_value "$@"; CONTROL_PLANE_CA_SHA256=$2; shift 2 ;;
      --artifact-trust-file) need_value "$@"; ARTIFACT_TRUST_FILE=$2; shift 2 ;;
      --artifact-trust-url) need_value "$@"; ARTIFACT_TRUST_URL=$2; shift 2 ;;
      --artifact-trust-fallback-url) need_value "$@"; ARTIFACT_TRUST_FALLBACK_URL=$2; shift 2 ;;
      --agent-url) need_value "$@"; AGENT_URL=$2; shift 2 ;;
      --agent-fallback-url) need_value "$@"; AGENT_FALLBACK_URL=$2; shift 2 ;;
      --agent-sha256-url) need_value "$@"; AGENT_SHA256_URL=$2; shift 2 ;;
      --agent-sha256-fallback-url) need_value "$@"; AGENT_SHA256_FALLBACK_URL=$2; shift 2 ;;
      --upgrade-trust-sha256) need_value "$@"; UPGRADE_TRUST_SHA256=$2; shift 2 ;;
      --upgrade-trust-url) need_value "$@"; UPGRADE_TRUST_URL=$2; shift 2 ;;
      --upgrade-trust-fallback-url) need_value "$@"; UPGRADE_TRUST_FALLBACK_URL=$2; shift 2 ;;
      --skip-firewall) SKIP_FIREWALL=true; shift ;;
      --skip-sysctl-tuning) SKIP_SYSCTL_TUNING=true; shift ;;
      --no-bbr) BBR_ENABLED=false; shift ;;
      --no-external-probe) EXTERNAL_PROBE=false; shift ;;
      --disable-xdp) DISABLE_XDP=true; shift ;;
      --ssh-guard-ignoreip) need_value "$@"; SSH_GUARD_IGNOREIP=$2; shift 2 ;;
      --no-ssh-guard) SSH_GUARD_ENABLED=false; shift ;;
      --keep-unattended-upgrades) KEEP_UNATTENDED_UPGRADES=true; shift ;;
      --resume) RESUME=true; shift ;;
      --reinstall) REINSTALL=true; shift ;;
      -y|--yes) ASSUME_YES=true; shift ;;
      -h|--help) usage; exit 0 ;;
      *) fail "unknown option: $1 (run --help for supported options)" ;;
    esac
  done
  if "$RESUME" && "$REINSTALL"; then fail '--resume and --reinstall cannot be combined'; fi
}

# Resuming a host that already holds its Gateway identity (first run ended
# installed_pending_initialization, RC 3) skips registration, so it needs no
# credential: the same command plus --resume works with an empty stdin.
RESUME_ENROLLED=false
read_enrollment_token() {
  local enrolled=false
  if "$RESUME" && [ -f "${IDENTITY_DIR}/identity.json" ] && [ -z "$ENROLLMENT_TOKEN" ] && ! "$ENROLLMENT_TOKEN_STDIN"; then enrolled=true; fi
  if "$REGISTRATION_KEY_STDIN"; then
    { [ -z "$ENROLLMENT_TOKEN" ] && ! "$ENROLLMENT_TOKEN_STDIN"; } || fail 'choose either --registration-key-stdin or an enrollment token'
    local extra=""
    IFS= read -r REGISTRATION_KEY || true
    if [ -z "$REGISTRATION_KEY" ]; then "$enrolled" && { RESUME_ENROLLED=true; return 0; }; fail 'registration key input is empty'; fi
    if IFS= read -r extra || [ -n "$extra" ]; then fail 'registration key input must contain one line'; fi
    [[ "$REGISTRATION_KEY" =~ ^nrk1\.[0-9a-f]{32}\.[A-Za-z0-9_-]{43}$ ]] ||
      fail "$(msg '节点注册凭据格式无效，请从管理端「节点安装命令」重新复制命令' 'the node registration credential is malformed; copy the command again from "Install node" in the console')"
    return 0
  fi
  if "$ENROLLMENT_TOKEN_STDIN"; then
    [ -z "$ENROLLMENT_TOKEN" ] || fail 'choose only one enrollment token input'
    local extra=""
    IFS= read -r ENROLLMENT_TOKEN || [ -n "$ENROLLMENT_TOKEN" ] || fail 'enrollment token input is empty'
    if IFS= read -r extra || [ -n "$extra" ]; then fail 'enrollment token input must contain one line'; fi
  fi
  if [ -z "$ENROLLMENT_TOKEN" ] && ! "$ENROLLMENT_TOKEN_STDIN"; then
    "$enrolled" && { RESUME_ENROLLED=true; return 0; }
    fail "$(msg '缺少节点注册凭据：用 --registration-key-stdin 从标准输入传入（从管理端「节点安装命令」复制完整命令）' 'no node credential: pass it on standard input with --registration-key-stdin (copy the full command from "Install node" in the console)')"
  fi
  [[ "$ENROLLMENT_TOKEN" =~ ^[A-Za-z0-9._-]+$ ]] && [ "${#ENROLLMENT_TOKEN}" -le 512 ] || fail 'enrollment token input is invalid'
}

# The management console publishes node-install-defaults for the short copied
# command (`... | bash -s -- --control-plane <console> --token <token>`). It is
# read over the same verified HTTPS origin that served this script, only fills
# values the command did not pass, and accepts strictly validated keys.
load_console_defaults() {
  [ -z "$UPGRADE_TRUST_SHA256" ] || return 0
  valid_url "$CONTROL_PLANE" || return 0
  local body key value
  # 首选入口的四个字段先收在这里：命令行显式指定的传输与主控首选入口不同时它们描述的是另一种传输，整体丢弃（D-a）。
  local console_enrollment='' console_address='' console_server='' console_transport=grpc console_tunnel='' dropped=''
  # curl_download adds --control-plane-ca-file for the console origin (a
  # console on a private-CA or temporary self-signed certificate); the origin
  # is otherwise only set later by normalise_defaults.
  CONTROL_PLANE_ORIGIN=${CONTROL_PLANE_ORIGIN:-$(printf '%s' "${CONTROL_PLANE%/}" | sed -E 's#^(https?://[^/]+).*#\1#')}
  # Only the pin was given (--control-plane-ca-sha256 without a CA file: the Docker node image, a hand-typed
  # command): bootstrap the private CA now, against the pin, so these defaults are read over the pinned CA
  # (normalise_defaults sets the same URLs; prepare_control_plane_ca later only re-verifies the file).
  if [ -z "$CONTROL_PLANE_CA_FILE" ] && [ -n "$CONTROL_PLANE_CA_SHA256" ] && [ "${CONTROL_PLANE%%:*}" = https ] &&
    command -v openssl >/dev/null 2>&1; then
    CONTROL_PLANE_CA_URL=${CONTROL_PLANE_CA_URL:-${CONTROL_PLANE}/downloads/gateway-ca.pem}
    CONTROL_PLANE_CA_FALLBACK_URL=${CONTROL_PLANE_CA_FALLBACK_URL:-${CONTROL_PLANE_CA_URL}}
    prepare_control_plane_ca || fail 'management CA bootstrap failed: cannot download the management CA'
  fi
  body=$(curl_download "${CONTROL_PLANE%/}/downloads/node-install-defaults" \
    -fsSL --connect-timeout 10 --max-time 30 --max-filesize 4096) ||
    fail 'cannot read node install defaults from the management console; copy a new install command from the management console'
  while IFS='=' read -r key value; do
    case "$key" in
      upgrade_trust_sha256) valid_sha256 "$value" || fail 'console node install defaults are invalid'
        UPGRADE_TRUST_SHA256=$value ;;
      gateway_enrollment_address|gateway_address)
        [[ "$value" =~ ^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}$ ]] || fail 'console node install defaults are invalid'
        if [ "$key" = gateway_address ]; then console_address=$value; else console_enrollment=$value; fi ;;
      gateway_server_name) [[ "$value" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$ ]] || fail 'console node install defaults are invalid'
        console_server=$value ;;
      gateway_transport) [[ "$value" =~ ^(grpc|ws)$ ]] || fail 'console node install defaults are invalid'
        console_transport=$value ;;
      gateway_tunnel_host) [[ "$value" =~ ^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$ ]] || fail 'console node install defaults are invalid'
        console_tunnel=$value ;;
      # Bracket list in a variable: an inline '\[\]' made bash close the list early and accept ';' etc.
      gateway_endpoints) local endpoints_re='^[]A-Za-z0-9.:[| -]*$'
        # 长度单独判：musl/BSD regex 不接受 {0,2048} 这类超过 255 的重复次数。
        [ "${#value}" -le 2048 ] && [[ "$value" =~ $endpoints_re ]] || fail 'console node install defaults are invalid'
        GATEWAY_ENDPOINTS=${GATEWAY_ENDPOINTS:-$value} ;;
      download_fallback_origin) [[ "$value" =~ ^https://[^/?#@[:space:]]+$ ]] || fail 'console node install defaults are invalid'
        # Signed artifacts may come from the authorization server when the
        # console download fails; signatures and checksums are still verified.
        AGENT_FALLBACK_URL=${AGENT_FALLBACK_URL:-$value/downloads/edge-agent/latest/cdnca-edge-agent.tar.gz}
        AGENT_SHA256_FALLBACK_URL=${AGENT_SHA256_FALLBACK_URL:-$value/downloads/edge-agent/latest/SHA256SUMS}
        ARTIFACT_TRUST_FALLBACK_URL=${ARTIFACT_TRUST_FALLBACK_URL:-$value/downloads/edge-agent/artifacts.json}
        UPGRADE_TRUST_FALLBACK_URL=${UPGRADE_TRUST_FALLBACK_URL:-$value/downloads/edge-agent/upgrade-trust.json} ;;
      ''|'#'*) ;;
      *) fail 'console node install defaults are invalid' ;;
    esac
  done <<<"$body"
  [ -n "$UPGRADE_TRUST_SHA256" ] || fail 'console node install defaults do not carry the upgrade trust pin'
  if [ -n "$GATEWAY_TRANSPORT" ] && [ "$GATEWAY_TRANSPORT" != "$console_transport" ]; then
    # 例：控制台首选 ws 经 443 隧道，命令行要 grpc 直连；拿 :443 和 tunnel host 去拨 grpc 必然失败。
    # 备用入口列表（gateway_endpoints）每条自带传输，照常保留。
    [ -n "$GATEWAY_ENROLLMENT_ADDRESS" ] || [ -z "$console_enrollment" ] || dropped+="${dropped:+、}gateway_enrollment_address"
    [ -n "$GATEWAY_ADDRESS" ] || [ -z "$console_address" ] || dropped+="${dropped:+、}gateway_address"
    [ -n "$GATEWAY_SERVER_NAME" ] || [ -z "$console_server" ] || dropped+="${dropped:+、}gateway_server_name"
    [ -n "$GATEWAY_TUNNEL_HOST" ] || [ -z "$console_tunnel" ] || dropped+="${dropped:+、}gateway_tunnel_host"
    [ -z "$dropped" ] || warn "$(msg "主控默认入口是 ${console_transport}，命令行指定 ${GATEWAY_TRANSPORT}，已忽略主控下发的 ${dropped}（它们属于 ${console_transport} 入口）" \
      "the console default entry is ${console_transport} but the command line asks for ${GATEWAY_TRANSPORT}; ignored the console ${dropped//、/, } (they belong to the ${console_transport} entry)")"
    return 0
  fi
  GATEWAY_ENROLLMENT_ADDRESS=${GATEWAY_ENROLLMENT_ADDRESS:-$console_enrollment}
  GATEWAY_ADDRESS=${GATEWAY_ADDRESS:-$console_address}
  GATEWAY_SERVER_NAME=${GATEWAY_SERVER_NAME:-$console_server}
  GATEWAY_TUNNEL_HOST=${GATEWAY_TUNNEL_HOST:-$console_tunnel}
  # 原来只有主控写了 gateway_transport=ws 才赋值；grpc 主控不写这一行，保持为空由 normalise_defaults 取 grpc。
  [ "$console_transport" != ws ] || GATEWAY_TRANSPORT=${GATEWAY_TRANSPORT:-ws}
}

require_commands() {
  local command
  # nft: the node DDoS protection table and the XDP filter's fallback need
  # nftables; a minimal image without it would run unprotected (PJ-E04).
  for command in curl jq openssl sha256sum systemctl file python3 flock timeout getent groupadd useradd passwd id ip \
    perl setpriv od systemd-sysusers systemd-tmpfiles nft; do
    command -v "$command" >/dev/null 2>&1 || return 1
  done
  # The packaging transaction hashes state trees with Digest::SHA.
  perl -MDigest::SHA -e 1 >/dev/null 2>&1
}

install_dependencies() {
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive progress_run "$(msg 更新软件源 'Update package sources')" apt-get update -qq
    DEBIAN_FRONTEND=noninteractive progress_run "$(msg 安装基础工具 'Install base tools')" apt-get install -y -qq curl jq openssl ca-certificates coreutils file python3 util-linux passwd libc-bin iproute2 perl systemd nftables
    # Ubuntu 18.04 ships setpriv as its own package; later util-linux includes it.
    command -v setpriv >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive progress_run "$(msg '安装 setpriv' 'Install setpriv')" apt-get install -y -qq setpriv
  elif command -v dnf >/dev/null 2>&1; then
    # Minimal EL images ship curl-minimal/coreutils-single; requesting curl or
    # coreutils would conflict, and both already provide the needed commands.
    progress_run "$(msg 安装基础工具 'Install base tools')" dnf -y -q install jq openssl ca-certificates file python3 util-linux passwd shadow-utils hostname iproute \
      perl-interpreter perl-Digest-SHA systemd procps-ng nftables
  elif command -v yum >/dev/null 2>&1; then
    progress_run "$(msg 安装基础工具 'Install base tools')" yum -y -q install jq openssl ca-certificates file python3 util-linux passwd shadow-utils hostname iproute \
      perl-interpreter perl-Digest-SHA systemd procps-ng nftables
  else
    fail 'no supported package manager (apt-get, dnf or yum) was found'
  fi
  # Without nft the node has no DDoS protection: stop here rather than
  # install a node that silently runs without it.
  command -v nft >/dev/null 2>&1 ||
    fail 'nftables (the nft command) could not be installed; the node DDoS protection needs it. Install nftables and run the installer again'
}

normalise_defaults() {
  valid_url "$CONTROL_PLANE" || fail '--control-plane must be an HTTPS URL'
  [ -n "$ENROLLMENT_TOKEN" ] || [ -n "$REGISTRATION_KEY" ] || "$RESUME_ENROLLED" || fail '--registration-key-stdin or --enrollment-token is required'
  [ "$EUID" -eq 0 ] || fail 'run this installer as root'
  CONTROL_PLANE=${CONTROL_PLANE%/}
  CONTROL_PLANE_ORIGIN=$(printf '%s' "$CONTROL_PLANE" | sed -E 's#^(https?://[^/]+).*#\1#')
  [ -n "$CONTROL_PLANE_ORIGIN" ] || fail '--control-plane must include a valid origin'
  NODE_NAME=${NODE_NAME:-$(hostname -s)}
  # PJ-E07: an IPv6 literal authority is [address][:port]; the host keeps no
  # brackets and gets them back wherever a port follows.
  local authority url_host url_port='' gateway_host
  authority=$(printf '%s' "$CONTROL_PLANE" | sed -E 's#^[A-Za-z]+://([^/]+).*#\1#')
  if [[ "$authority" =~ ^\[([0-9A-Fa-f:.]+)\](:([0-9]+))?$ ]]; then
    url_host=${BASH_REMATCH[1]} url_port=${BASH_REMATCH[3]}
  elif [[ "$authority" =~ ^([^:]+)(:([0-9]+))?$ ]]; then
    url_host=${BASH_REMATCH[1]} url_port=${BASH_REMATCH[3]}
  else
    fail "--control-plane host is invalid; an IPv6 address must be bracketed, e.g. https://[${authority}]"
  fi
  MASTER_HOST=${MASTER_HOST:-$url_host}
  MASTER_HOST=${MASTER_HOST#[}; MASTER_HOST=${MASTER_HOST%]}
  MASTER_PORT=${MASTER_PORT:-$url_port}
  MASTER_PORT=${MASTER_PORT:-443}
  gateway_host=$MASTER_HOST
  [[ "$gateway_host" != *:* ]] || gateway_host="[${gateway_host}]"
  valid_port "$MASTER_PORT" || fail '--master-port must be between 1 and 65535'
  valid_port "$GATEWAY_ENROLLMENT_PORT" || fail '--gateway-enrollment-port must be between 1 and 65535'
  valid_port "$GATEWAY_PORT" || fail '--gateway-port must be between 1 and 65535'
  GATEWAY_ENROLLMENT_ADDRESS=${GATEWAY_ENROLLMENT_ADDRESS:-${gateway_host}:${GATEWAY_ENROLLMENT_PORT}}
  GATEWAY_ADDRESS=${GATEWAY_ADDRESS:-${gateway_host}:${GATEWAY_PORT}}
  GATEWAY_SERVER_NAME=${GATEWAY_SERVER_NAME:-${MASTER_HOST}}
  GATEWAY_TRANSPORT=${GATEWAY_TRANSPORT:-grpc}
  [[ "$GATEWAY_TRANSPORT" =~ ^(grpc|ws)$ ]] || fail '--gateway-transport must be grpc or ws'
  [ -z "$GATEWAY_TUNNEL_HOST" ] || [ "$GATEWAY_TRANSPORT" = ws ] || fail '--gateway-tunnel-host requires --gateway-transport ws'
  gateway_fallback_defaults
  ARTIFACT_TRUST_FILE=${ARTIFACT_TRUST_FILE:-${TRUST_DIR}/artifacts.json}
  CONTROL_PLANE_CA_URL=${CONTROL_PLANE_CA_URL:-${CONTROL_PLANE}/downloads/gateway-ca.pem}
  CONTROL_PLANE_CA_FALLBACK_URL=${CONTROL_PLANE_CA_FALLBACK_URL:-${CONTROL_PLANE_CA_URL}}
  AGENT_URL=${AGENT_URL:-${CONTROL_PLANE%/}/downloads/edge-agent/latest/cdnca-edge-agent.tar.gz}
  AGENT_FALLBACK_URL=${AGENT_FALLBACK_URL:-${CONTROL_PLANE%/}/downloads/edge-agent/latest/cdnca-edge-agent.tar.gz}
  AGENT_SHA256_URL=${AGENT_SHA256_URL:-${CONTROL_PLANE%/}/downloads/edge-agent/latest/SHA256SUMS}
  AGENT_SHA256_FALLBACK_URL=${AGENT_SHA256_FALLBACK_URL:-${AGENT_FALLBACK_URL%/*}/SHA256SUMS}
  GATEWAY_ROOT_CA_URL=${GATEWAY_ROOT_CA_URL:-${CONTROL_PLANE%/}/downloads/gateway-ca.pem}
  GATEWAY_ROOT_CA_FALLBACK_URL=${GATEWAY_ROOT_CA_FALLBACK_URL:-${GATEWAY_ROOT_CA_URL}}
  ARTIFACT_TRUST_URL=${ARTIFACT_TRUST_URL:-${CONTROL_PLANE%/}/downloads/edge-agent/artifacts.json}
  ARTIFACT_TRUST_FALLBACK_URL=${ARTIFACT_TRUST_FALLBACK_URL:-${ARTIFACT_TRUST_URL}}
  valid_url "$AGENT_URL" || fail '--agent-url must be an HTTPS URL'
  valid_url "$AGENT_FALLBACK_URL" || fail '--agent-fallback-url must be an HTTPS URL'
  valid_url "$AGENT_SHA256_URL" || fail '--agent-sha256-url must be an HTTPS URL'
  valid_url "$AGENT_SHA256_FALLBACK_URL" || fail '--agent-sha256-fallback-url must be an HTTPS URL'
  valid_url "$GATEWAY_ROOT_CA_URL" || fail '--gateway-root-ca-url must be an HTTPS URL'
  valid_url "$GATEWAY_ROOT_CA_FALLBACK_URL" || fail '--gateway-root-ca-fallback-url must be an HTTPS URL'
  valid_url "$CONTROL_PLANE_CA_URL" || fail '--control-plane-ca-url must be an HTTPS URL'
  valid_url "$CONTROL_PLANE_CA_FALLBACK_URL" || fail '--control-plane-ca-fallback-url must be an HTTPS URL'
  if [ -n "$CONTROL_PLANE_CA_SHA256" ]; then
    valid_sha256 "$CONTROL_PLANE_CA_SHA256" || fail '--control-plane-ca-sha256 must be exactly 64 hexadecimal characters'
    CONTROL_PLANE_CA_SHA256=$(printf '%s' "$CONTROL_PLANE_CA_SHA256" | tr '[:upper:]' '[:lower:]')
  fi
  if [ -n "$CONTROL_PLANE_CA_FILE" ]; then
    [ -f "$CONTROL_PLANE_CA_FILE" ] || fail "control-plane CA file does not exist: $CONTROL_PLANE_CA_FILE"
  fi
  valid_url "$ARTIFACT_TRUST_URL" || fail '--artifact-trust-url must be an HTTPS URL'
  # Without this pin the node could never verify upgrade executions; refuse to
  # install an unupgradable node rather than silently skipping upgrade trust.
  [ -n "$UPGRADE_TRUST_SHA256" ] || fail '--upgrade-trust-sha256 is required; copy a new install command from the management console'
  valid_sha256 "$UPGRADE_TRUST_SHA256" || fail '--upgrade-trust-sha256 must be exactly 64 hexadecimal characters'
  UPGRADE_TRUST_SHA256=$(printf '%s' "$UPGRADE_TRUST_SHA256" | tr '[:upper:]' '[:lower:]')
  UPGRADE_TRUST_URL=${UPGRADE_TRUST_URL:-${CONTROL_PLANE%/}/downloads/edge-agent/upgrade-trust.json}
  UPGRADE_TRUST_FALLBACK_URL=${UPGRADE_TRUST_FALLBACK_URL:-${UPGRADE_TRUST_URL}}
  valid_url "$UPGRADE_TRUST_URL" || fail '--upgrade-trust-url must be an HTTPS URL'
  valid_url "$UPGRADE_TRUST_FALLBACK_URL" || fail '--upgrade-trust-fallback-url must be an HTTPS URL'
  valid_url "$ARTIFACT_TRUST_FALLBACK_URL" || fail '--artifact-trust-fallback-url must be an HTTPS URL'
  [[ "$NODE_NAME" != *$'\n'* && "$NODE_NAME" != *$'\r'* && ${#NODE_NAME} -le 200 ]] || fail '--node-name contains invalid characters'
}

TEMP_DIR=''
NATIVE_STAGE_PARENT=''
NATIVE_STAGE=''
NATIVE_RELEASE=''
NATIVE_MANIFEST_SHA=''
NATIVE_VERSION=''
OPENRESTY_VERSION=''
NATIVE_SECURITY_ASSETS=''
ENROLLMENT_ATTEMPTED=false
AGENT_UNIT_INSTALLED=false
PACKAGING_INSTALLED=false
HELPER_UNITS_INSTALLED=false
CREATED_LINKS=()
CREATED_TARGETS=()
# >>> BEGIN package-automation (generated from scripts/lib/package-automation.sh; do not edit here)
# shellcheck shell=bash
# 系统自动更新（AUDIT-1029 ①-11），主控与节点安装器共用。
# 生产机默认停用 apt-daily.timer、apt-daily-upgrade.timer 与 unattended-upgrades.service：
# 无人值守升级会在业务运行时替换 PostgreSQL/Redis/nginx 等依赖并重启它们，安装期间还占着 dpkg 锁。
# 软件包本身保留，管理员仍可手动 apt-get update && apt-get upgrade（或 unattended-upgrade -v 手动跑一次）。
# --keep-unattended-upgrades：保留系统默认，只在安装期间暂停两个定时器、退出时由 cleanup 恢复。
# 调用方提供 log/fail/progress_line/progress_tick，并在 EXIT 时启动 PAUSED_APT_TIMERS 里的定时器。
KEEP_UNATTENDED_UPGRADES=false
PAUSED_APT_TIMERS=()
declare -F msg >/dev/null || msg() { if [ "${INSTALL_LANG:-zh}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

# apt-get update 不理会 DPkg::Lock::Timeout 就去拿 lists 锁：先停定时器，再等正在跑的自动更新结束
# （不打断正在写 dpkg 的进程），最后按开关停用或只暂停。
quiesce_package_automation() {
  local timer unit deadline=$((SECONDS + 900)) waiting='' disabled=''
  [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 || return 0
  for timer in apt-daily.timer apt-daily-upgrade.timer; do
    if systemctl is-active --quiet "$timer"; then
      systemctl stop "$timer" && PAUSED_APT_TIMERS+=("$timer")
    fi
  done
  while systemctl is-active --quiet apt-daily.service apt-daily-upgrade.service ||
    pgrep -f '/usr/bin/unattended-upgrade( |$)' >/dev/null; do
    [ "$SECONDS" -lt "$deadline" ] || fail 'package automation (apt-daily/unattended-upgrades) is still running after 15 minutes'
    [ -n "$waiting" ] || { log 'waiting for the running automatic package update to finish'; waiting=1; }
    progress_tick "$(msg '系统自动更新（apt-daily/unattended-upgrades）结束' ' the automatic package update (apt-daily/unattended-upgrades) to finish')" 900
    sleep 5
  done
  if [ "$KEEP_UNATTENDED_UPGRADES" = true ]; then
    [ "${#PAUSED_APT_TIMERS[@]}" -eq 0 ] ||
      progress_line "$(msg "已按 --keep-unattended-upgrades 保留系统自动更新：安装期间暂停 ${PAUSED_APT_TIMERS[*]}，结束后恢复" "automatic system updates kept (--keep-unattended-upgrades): ${PAUSED_APT_TIMERS[*]} paused during the installation and restored afterwards")"
  else
    # 只处理存在且启用（或正在运行）的单元；未安装、已停用或被 mask 的不动。
    for unit in apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service; do
      systemctl is-enabled --quiet "$unit" 2>/dev/null || systemctl is-active --quiet "$unit" || continue
      systemctl disable --now "$unit" >/dev/null 2>&1 || fail "cannot disable ${unit}; rerun with --keep-unattended-upgrades to keep the system default"
      disabled="$disabled $unit"
    done
    # 已停用的定时器退出时不再恢复。
    PAUSED_APT_TIMERS=()
    [ -z "$disabled" ] ||
      progress_line "$(msg "已停用系统自动更新（${disabled# }）：生产机默认关闭，避免无人值守升级在运行中替换并重启依赖服务；软件包保留，可手动 apt-get update && apt-get upgrade；恢复系统默认：systemctl enable --now${disabled}" "automatic system updates disabled (${disabled# }): off by default on production hosts so unattended upgrades cannot replace and restart dependencies while running; the packages stay, upgrade manually with apt-get update && apt-get upgrade; restore the system default: systemctl enable --now${disabled}")"
  fi
  # dnf waits on the rpm lock itself; only pause the cache timer for the install.
  if command -v dnf >/dev/null 2>&1 && systemctl is-active --quiet dnf-makecache.timer; then
    systemctl stop dnf-makecache.timer && PAUSED_APT_TIMERS+=(dnf-makecache.timer)
  fi
}
# <<< END package-automation
cleanup() {
  local status=$? index unit
  [ -z "${PROGRESS_PREFIX:-}" ] || progress_on_exit "$status"
  if "$REINSTALL_SWITCH"; then
    trap '' INT TERM HUP
    reinstall_restore || warn "$(msg '自动恢复未完成，请保留现场并按备份清单核对' 'automatic recovery incomplete; preserve and inspect the recovery map') $REINSTALL_TX/paths.json"
  fi
  if [ "$status" -ne 0 ] && ! "$INSTALL_KEEP" && ! "$REINSTALL"; then
    # First-install rollback never replaces or removes pre-existing state.
    # An attempted enrollment may have committed remotely: retain its identity
    # and recovery journal, and never claim that the token is reusable.
    if "$AGENT_UNIT_INSTALLED" || "$PACKAGING_INSTALLED"; then
      systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
      systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
    fi
    if "$HELPER_UNITS_INSTALLED"; then
      systemctl stop cdnca-edge-agent-helper.socket cdnca-edge-agent-helper.service >/dev/null 2>&1 || true
      systemctl disable cdnca-edge-agent-helper.socket >/dev/null 2>&1 || true
      rm -f -- "${SYSTEMD_PACKAGE_DIR}/cdnca-edge-agent-helper.socket" "${SYSTEMD_PACKAGE_DIR}/cdnca-edge-agent-helper.service"
    fi
    for unit in "${SERVICE_NAME}.service" cdnca-edge-agent-helper.service cdnca-edge-agent-helper.socket; do
      case "$unit" in
        "$SERVICE_NAME.service") "$AGENT_UNIT_INSTALLED" || continue ;;
        *) "$HELPER_UNITS_INSTALLED" || continue ;;
      esac
      rm -f -- "/etc/systemd/system/${unit}.d/zz-cdnca-systemd-compat.conf"
      rmdir -- "/etc/systemd/system/${unit}.d" 2>/dev/null || true
    done
    if "$AGENT_UNIT_INSTALLED" || "$PACKAGING_INSTALLED" || "$HELPER_UNITS_INSTALLED"; then
      systemctl daemon-reload || true
    fi
    # The tool is removed only if this run created it and no packaging install
    # (whose retained files call it) has started.
    if "$ED25519_TOOL_INSTALLED_NOW" && ! "$PACKAGING_INSTALLED" && ed25519_tool_matches "$ED25519_TOOL_INSTALLED"; then
      rm -f -- "$ED25519_TOOL_INSTALLED"
    fi
    for index in "${!CREATED_LINKS[@]}"; do
      if [ -L "${CREATED_LINKS[$index]}" ] && [ "$(readlink "${CREATED_LINKS[$index]}")" = "${CREATED_TARGETS[$index]}" ]; then
        rm -f -- "${CREATED_LINKS[$index]}"
      fi
    done
    if [ -n "$NATIVE_RELEASE" ]; then warn "first installation rolled back; verified release retained at ${NATIVE_RELEASE}"; fi
    if "$PACKAGING_INSTALLED"; then warn "the signed Agent package remains under ${PACKAGE_RELEASE_ROOT} and ${PACKAGING_LIBEXEC}; its service is stopped and disabled"; fi
    if "$ENROLLMENT_ATTEMPTED"; then warn 'enrollment was attempted; identity/recovery state is retained and the one-time token may already be consumed'; fi
    "$RESUME" || install_state_unfinished_hint
  fi
  if [ -n "$NATIVE_STAGE_PARENT" ] && [ -d "$NATIVE_STAGE_PARENT" ]; then rm -rf -- "$NATIVE_STAGE_PARENT"; fi
  if [ -n "$TEMP_DIR" ] && [ -d "$TEMP_DIR" ]; then rm -rf -- "$TEMP_DIR"; fi
  [ "${#PAUSED_APT_TIMERS[@]}" -eq 0 ] || systemctl start "${PAUSED_APT_TIMERS[@]}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# >>> BEGIN install-preflight (generated from scripts/lib/install-preflight.sh; do not edit here)
# shellcheck shell=bash
# CDNCA 安装前检测（主控与节点共用）。
#
# 这是唯一的源文件：scripts/install-control.sh 与 scripts/install-node.sh 以
# “BEGIN/END install-preflight” 标记之间逐字嵌入本文件（两个安装器都通过
# curl | bash 单文件下发，不能在运行时 source 外部文件）。修改后运行
#   node scripts/sync-install-preflight.mjs
# 重新嵌入；tests/install-preflight.test.mjs 校验嵌入内容与本文件一致。
#
# 支持矩阵与阈值依据：docs/install/os-support-matrix.md。
# 只读检测：不安装软件、不改系统配置。测试通过 PREFLIGHT_ROOT（替换
# /etc、/proc、/sys 读取位置）与 PATH 中的假命令模拟主机。

PREFLIGHT_ROOT=${PREFLIGHT_ROOT:-}
PREFLIGHT_ROLE=${PREFLIGHT_ROLE:-}
PREFLIGHT_ASSUME_YES=${PREFLIGHT_ASSUME_YES:-false}
PREFLIGHT_OS_ID=''
PREFLIGHT_OS_VERSION=''
PREFLIGHT_STATUS=()
PREFLIGHT_ITEM=()
PREFLIGHT_DETAIL=()
PREFLIGHT_HINT=()
# 界面语言见 install-i18n；未嵌入它的安装器与单独加载时按中文。
declare -F msg >/dev/null || msg() { if [ "${INSTALL_LANG:-zh}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

preflight_record() {
  PREFLIGHT_STATUS+=("$1")
  PREFLIGHT_ITEM+=("$2")
  PREFLIGHT_DETAIL+=("$3")
  PREFLIGHT_HINT+=("${4:-}")
}

preflight_os_release_value() {
  local key=$1 file="${PREFLIGHT_ROOT}/etc/os-release"
  [ -r "$file" ] || return 0
  awk -F= -v key="$key" '$1 == key { value = substr($0, length(key) + 2); gsub(/^"|"$/, "", value); gsub(/^\047|\047$/, "", value); print value; exit }' "$file"
}

# 分级：official（正式支持）/ compatible（兼容支持）/ unsupported:<原因>。
# 结论与依据见 docs/install/os-support-matrix.md，两处必须同步修改。
preflight_os_tier() {
  local role=$1 id=$2 version=$3 major
  major=${version%%.*}
  case "$id" in
    rocky|almalinux|rhel|centos)
      case "$id:$major" in
        centos:7|centos:8) printf "unsupported:$(msg 'CentOS %s 已停止维护；systemd、内核与 Python 版本低于当前安装器的要求' 'CentOS %s is end-of-life; its systemd, kernel and Python are older than this installer requires')\n" "$major"; return ;;
        rocky:8|rocky:9|rocky:10|almalinux:8|almalinux:9|almalinux:10|rhel:8|rhel:9|rhel:10) printf 'compatible\n'; return ;;
      esac ;;
    ubuntu)
      case "$version" in
        24.04) printf 'official\n'; return ;;
        26.04)
          if [ "$role" = node ]; then
            printf 'compatible\n'
          else
            printf 'unsupported:%s\n' "$(msg '主控暂不支持 Ubuntu 26.04，仅原生节点可用' 'the control plane does not support Ubuntu 26.04; only native nodes can use it')"
          fi
          return ;;
        22.04|20.04) printf 'compatible\n'; return ;;
        18.04)
          # Node: setpriv package + a pidfd kernel (HWE 5.4). Control waits for the
          # musl ClamAV build (build-portable-clamav-musl.sh): glibc 2.27 < 2.28.
          if [ "$role" = control ]; then
            printf 'unsupported:%s\n' "$(msg '主控暂不支持 Ubuntu 18.04：glibc 2.27 低于官方 ClamAV 1.4 构建要求的 2.28，基于 musl 的 ClamAV 构建尚未发布；节点可以安装' 'the control plane does not support Ubuntu 18.04 yet: glibc 2.27 is older than the 2.28 the official ClamAV 1.4 build needs and the musl ClamAV build is not released; nodes can be installed')"
          else
            printf 'compatible\n'
          fi
          return ;;
        16.04) printf 'unsupported:%s\n' "$(msg 'Ubuntu 16.04 的 Python 3.5 低于安装器要求的 3.6' 'Python 3.5 on Ubuntu 16.04 is older than the required 3.6')"; return ;;
      esac ;;
    debian)
      case "$major" in
        10|11|12|13) printf 'compatible\n'; return ;;
        9) printf 'unsupported:%s\n' "$(msg 'Debian 9 的 Python 3.5 低于安装器要求的 3.6' 'Python 3.5 on Debian 9 is older than the required 3.6')"; return ;;
      esac ;;
  esac
  printf "unsupported:$(msg '未适配的发行版 %s %s' 'unsupported distribution %s %s')\n" "${id:-unknown}" "${version:-unknown}"
}

preflight_check_os() {
  local role=$1 name tier versions=22.04/20.04
  PREFLIGHT_ROLE=$role
  if [ "$role" = node ]; then versions=26.04/22.04/20.04/18.04; fi
  PREFLIGHT_OS_ID=$(preflight_os_release_value ID)
  PREFLIGHT_OS_VERSION=$(preflight_os_release_value VERSION_ID)
  name=$(preflight_os_release_value PRETTY_NAME)
  if [ -z "$PREFLIGHT_OS_ID" ]; then
    preflight_record fail 操作系统 "$(msg '无法读取 /etc/os-release' 'cannot read /etc/os-release')" "$(msg '请在受支持的 Linux 发行版上安装（见支持矩阵）' 'install on a supported Linux distribution (see the support matrix)')"
    return
  fi
  tier=$(preflight_os_tier "$role" "$PREFLIGHT_OS_ID" "$PREFLIGHT_OS_VERSION")
  case "$tier" in
    official) preflight_record pass 操作系统 "${name:-$PREFLIGHT_OS_ID $PREFLIGHT_OS_VERSION}$(msg '（正式支持）' ' (officially supported)')" ;;
    compatible) preflight_record warn 操作系统 "${name:-$PREFLIGHT_OS_ID $PREFLIGHT_OS_VERSION}$(msg '（兼容支持：已在容器内验证依赖安装，整机安装未逐版本实测）' ' (compatible: dependency installation verified in containers, full installs not tested on every release)')" \
      "$(msg '生产环境建议使用 Ubuntu 24.04；继续安装请确认' 'Ubuntu 24.04 is recommended for production; confirm to continue')" ;;
    *) preflight_record fail 操作系统 "${name:-$PREFLIGHT_OS_ID $PREFLIGHT_OS_VERSION}$(msg '：' ': ')${tier#unsupported:}" \
      "$(msg "请改用 Ubuntu 24.04（推荐）、Ubuntu $versions、Debian 10–13 或 Rocky/AlmaLinux/RHEL 8/9/10" "use Ubuntu 24.04 (recommended), Ubuntu $versions, Debian 10–13 or Rocky/AlmaLinux/RHEL 8/9/10")" ;;
  esac
}

preflight_check_arch() {
  local role=$1 machine flags
  machine=$(uname -m)
  if [ "$machine" != x86_64 ]; then
    preflight_record fail CPU架构 "$machine" "$(msg '目前只提供 x86_64（amd64）安装包，请使用 x86_64 服务器' 'only x86_64 (amd64) packages are provided; use an x86_64 server')"
    return
  fi
  flags=$(awk -F: '/^flags/ { print $2; exit }' "${PREFLIGHT_ROOT}/proc/cpuinfo" 2>/dev/null || true)
  if [ "$role" = control ] && [ -n "$flags" ] && ! printf '%s\n' "$flags" | grep -qw sse4_2; then
    preflight_record fail CPU架构 "$(msg 'x86_64，但 CPU 不支持 SSE4.2' 'x86_64, but the CPU lacks SSE4.2')" "$(msg 'ClickHouse 需要 SSE4.2，请更换 CPU 型号或在虚拟化平台开启 CPU 直通（host-passthrough）' 'ClickHouse needs SSE4.2; change the CPU model or enable CPU passthrough (host-passthrough) in the hypervisor')"
    return
  fi
  preflight_record pass CPU架构 x86_64
}

# pidfd_open(getpid(), 0): ENOSYS means the kernel (or an emulator) lacks pidfd.
# Any interpreter the host already has; none at all is reported as unknown.
preflight_pidfd_probe() {
  if command -v perl >/dev/null 2>&1; then
    perl -e 'require POSIX; my $fd = syscall(434, $$, 0); exit(($fd < 0 && $! == POSIX::ENOSYS()) ? 1 : 0)' 2>/dev/null && return 0
    return 1
  fi
  local python
  for python in python3 python; do
    command -v "$python" >/dev/null 2>&1 || continue
    "$python" -c 'import ctypes, errno, os, sys
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.syscall(434, os.getpid(), 0)
sys.exit(1 if fd < 0 and ctypes.get_errno() == errno.ENOSYS else 0)' 2>/dev/null && return 0
    return 1
  done
  return 2
}

preflight_check_kernel() {
  local role=$1 release major minor probe=0
  release=$(uname -r)
  major=${release%%.*}
  minor=${release#*.}; minor=${minor%%.*}
  case "$major$minor" in *[!0-9]*|'') preflight_record warn 内核 "$(msg "无法识别内核版本 $release" "cannot parse kernel version $release")"; return ;; esac
  if [ "$role" = node ]; then
    # The Agent signals OpenResty only through pidfd (Linux 5.3+, or a vendor
    # backport): there is no PID-reuse-prone fallback.
    if [ "$major" -lt 5 ] || { [ "$major" -eq 5 ] && [ "$minor" -lt 3 ]; }; then
      preflight_pidfd_probe || probe=$?
      case "$probe" in
        0) preflight_record warn 内核 "$release$(msg '（低于 5.3，但内核提供了 pidfd_open）' ' (older than 5.3 but provides pidfd_open)')" "$(msg '未在该内核上逐版本实测；建议升级到 5.10 以上' 'not tested on this kernel; 5.10 or newer is recommended')" ;;
        2) preflight_record fail 内核 "$release$(msg '（低于 5.3），无法确认 pidfd 支持' ' (older than 5.3); cannot confirm pidfd support')" "$(msg '请安装 perl 后重试，或升级内核到 5.3 以上（CentOS 7 可用 ELRepo kernel-lt/kernel-ml，Ubuntu 用 HWE 内核）' 'install perl and retry, or upgrade the kernel to 5.3+ (ELRepo kernel-lt/kernel-ml on CentOS 7, HWE kernel on Ubuntu)')" ;;
        *) preflight_record fail 内核 "$release$(msg ' 不支持 pidfd_open（节点重载 OpenResty 依赖它）' ' lacks pidfd_open (needed to reload OpenResty on nodes)')" "$(msg '请升级内核到 5.3 以上（CentOS 7 可用 ELRepo kernel-lt/kernel-ml，Ubuntu 16.04/18.04 用 HWE 内核，Debian 9/10 用 backports 内核）' 'upgrade the kernel to 5.3+ (ELRepo kernel-lt/kernel-ml on CentOS 7, HWE kernel on Ubuntu 16.04/18.04, backports kernel on Debian 9/10)')" ;;
      esac
      [ "$probe" = 0 ] || return 0
    elif [ "$major" -eq 5 ] && [ "$minor" -lt 10 ]; then
      preflight_record warn 内核 "$release$(msg '（5.3–5.9 可用，未逐版本实测）' ' (5.3–5.9 works, not tested on every release)')" "$(msg '建议使用 5.10 以上内核' 'a 5.10+ kernel is recommended')"
    fi
    if [ ! -r "${PREFLIGHT_ROOT}/sys/fs/cgroup/cgroup.controllers" ]; then
      preflight_record warn cgroup "$(msg '未启用 cgroup v2（legacy/hybrid）' 'cgroup v2 is not enabled (legacy/hybrid)')" "$(msg 'Agent 可在 cgroup v1 下运行；IPAddressDeny 等依赖 cgroup v2 的服务限制不会生效' 'the Agent runs on cgroup v1, but service limits that need cgroup v2 (IPAddressDeny etc.) will not apply')"
    fi
    if [ "$major" -gt 5 ] || { [ "$major" -eq 5 ] && [ "$minor" -ge 10 ]; }; then
      preflight_record pass 内核 "$release"
    fi
    return 0
  fi
  if [ "$major" -lt 4 ] || { [ "$major" -eq 4 ] && [ "$minor" -lt 18 ]; }; then
    preflight_record warn 内核 "$release$(msg '（低于 4.18，未验证）' ' (older than 4.18, not verified)')"
    return
  fi
  preflight_record pass 内核 "$release"
}

preflight_check_cpu() {
  local role=$1 cores
  cores=$(grep -c '^processor' "${PREFLIGHT_ROOT}/proc/cpuinfo" 2>/dev/null || true)
  [ -n "$cores" ] && [ "$cores" -gt 0 ] 2>/dev/null || cores=$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf 0)
  # 推荐配置：主控至少 4 核 16G，节点 4 核 8G 起；低于推荐只告警。
  if [ "$cores" -lt 1 ]; then
    preflight_record warn CPU核数 "$(msg '无法识别 CPU 核数' 'cannot detect the CPU count')"
  elif [ "$role" = control ] && [ "$cores" -lt 4 ]; then
    preflight_record warn CPU核数 "$cores $(msg '核（主控推荐至少 4 核）' 'cores (4+ recommended for the control plane)')" "$(msg 'PostgreSQL、ClickHouse、ClamAV 与管理端同机运行，核数少时访问日志与统计会明显变慢' 'PostgreSQL, ClickHouse, ClamAV and the console share this host; with few cores access logs and statistics slow down noticeably')"
  elif [ "$role" = node ] && [ "$cores" -lt 4 ]; then
    preflight_record warn CPU核数 "$cores $(msg '核（节点推荐至少 4 核）' 'cores (4+ recommended for nodes)')" "$(msg 'OpenResty、WAF 与 TLS 握手按核扩展，核数少时高并发与 CC 防护能力下降' 'OpenResty, WAF and TLS handshakes scale per core; few cores reduce concurrency and CC protection')"
  else
    preflight_record pass CPU核数 "$cores $(msg '核' 'cores')"
  fi
}

preflight_meminfo_mib() {
  awk -v key="$1:" '$1 == key { printf "%d", $2 / 1024; found = 1; exit } END { if (!found) printf "0" }' "${PREFLIGHT_ROOT}/proc/meminfo" 2>/dev/null || printf 0
}

# 阈值依据见支持矩阵“最低配置”一节。云主机标称内存会少报一部分（内核保留），
# 因此按标称值的约 90% 判断：2G 机器 MemTotal 通常约 1.9G。
preflight_check_memory() {
  local role=$1 total swap fail_mib warn_mib swap_note
  total=$(preflight_meminfo_mib MemTotal)
  swap=$(preflight_meminfo_mib SwapTotal)
  # 低于 fail 不能安装；低于 warn（推荐：主控 16G、节点 8G，按标称约 90%）告警。
  if [ "$role" = control ]; then fail_mib=3500 warn_mib=14700; else fail_mib=900 warn_mib=7300; fi
  if [ "$total" -le 0 ]; then
    preflight_record warn 内存 "$(msg '无法读取 /proc/meminfo' 'cannot read /proc/meminfo')"
  elif [ "$total" -lt "$fail_mib" ]; then
    if [ "$role" = node ] && [ $((total + swap)) -ge 2800 ]; then
      preflight_record warn 内存 "${total} MiB + Swap ${swap} MiB$(msg '（节点建议 2G 以上）' ' (2G+ recommended for nodes)')" "$(msg '内存不足 2G 时需保留至少 2G Swap' 'keep at least 2G of swap when memory is below 2G')"
    else
      preflight_record fail 内存 "${total} MiB（$(if [ "$role" = control ]; then msg '主控最低 4G' 'control plane minimum 4G'; else msg '节点最低 1G，且需 2G Swap' 'node minimum 1G plus 2G swap'; fi)）" \
        "$(if [ "$role" = control ]; then msg '请升级到 4G 以上内存（推荐 16G）' 'upgrade to 4G+ memory (16G recommended)'; else msg '请升级到 2G 以上内存，或 1G 内存加 2G Swap（推荐 8G）' 'upgrade to 2G+ memory, or 1G plus 2G swap (8G recommended)'; fi)"
    fi
  elif [ "$total" -lt "$warn_mib" ]; then
    swap_note=''; [ "$swap" -le 0 ] || swap_note=" + Swap ${swap} MiB"
    preflight_record warn 内存 "${total} MiB${swap_note}$(msg '（' ' (')$(if [ "$role" = control ]; then msg '主控推荐 16G 以上' '16G+ recommended for the control plane'; else msg '节点推荐 8G 以上' '8G+ recommended for nodes'; fi)$(msg '）' ')')" \
      "$(if [ "$role" = control ]; then msg '可以安装，但访问日志多时 ClickHouse 与 ClamAV 可能内存紧张；规模大建议 8 核 32G' 'installable, but ClickHouse and ClamAV may run short with heavy access logs; 8 cores / 32G for large deployments'; else msg '可以安装；大缓存或高并发建议 4 核 16G，内存不足 2G 时需加 2G Swap' 'installable; 4 cores / 16G for large caches or high concurrency, add 2G swap below 2G memory'; fi)"
  else
    preflight_record pass 内存 "${total} MiB"
  fi
}

# 取路径本身或最近的已存在上级目录，避免 /data 等尚未创建的目录导致 df 失败。
preflight_existing_parent() {
  local path=$1
  while [ ! -e "$path" ] && [ "$path" != / ]; do path=$(dirname "$path"); done
  printf '%s\n' "$path"
}

# 未使用的整块盘：无分区、无文件系统签名、未挂载、不是只读/可移动/虚拟设备、至少 20 GiB。
# 输出 "名称 大小GiB"，按大小降序。只读：不格式化、不挂载，由用户确认后自己执行建议命令。
preflight_spare_disks() {
  command -v lsblk >/dev/null 2>&1 || return 0
  lsblk -dbnpo NAME,TYPE,SIZE,RO,RM 2>/dev/null | while read -r name type size ro rm; do
    [ "$type" = disk ] && [ "$ro" = 0 ] && [ "$rm" = 0 ] || continue
    case "$name" in /dev/loop*|/dev/zram*|/dev/ram*|/dev/sr*|/dev/fd*) continue ;; esac
    [ "${size:-0}" -ge 21474836480 ] || continue
    # 整盘及其子设备都没有文件系统/分区表/挂载点才算空盘（-n 不含表头，任何非空字段都说明在用）。
    [ -z "$(lsblk -nro FSTYPE,PTTYPE,MOUNTPOINT "$name" 2>/dev/null | tr -d ' \n')" ] || continue
    [ "$(lsblk -nro NAME "$name" 2>/dev/null | wc -l)" -eq 1 ] || continue
    printf '%s %s\n' "$name" "$((size / 1073741824))"
  done | sort -k2,2nr
}

# 主控数据（PostgreSQL、ClickHouse、NATS、对象存储、Redis）都在 /var/lib；/var/lib 所在分区空间不足、
# 又有空盘时，给出把空盘挂到 /var/lib 的命令（先拷原有内容再挂载，mkfs 会清空该盘）。
preflight_check_spare_disk() {
  local mount=$1 disk size
  read -r disk size <<<"$(preflight_spare_disks | head -1)" || true
  [ -n "${disk:-}" ] || return 0
  preflight_record warn 数据盘 "$(msg "发现未使用的磁盘 ${disk}（$size GiB，无分区、未挂载）；安装器不会自动格式化或挂载" "found an unused disk $disk ($size GiB, no partitions, not mounted); the installer never formats or mounts disks itself")" \
    "$(msg "确认 $disk 是空盘后（lsblk -f；mkfs 会清空它），把它挂到主控数据目录 /var/lib（当前在 $mount 分区）再重新安装：" "after confirming $disk is empty (lsblk -f; mkfs erases it), mount it on the control data directory /var/lib (now on $mount) and rerun the install: ")mkfs.ext4 $disk && mkdir -p /mnt/cdnca-var && mount $disk /mnt/cdnca-var && cp -a /var/lib/. /mnt/cdnca-var/ && umount /mnt/cdnca-var && echo \"UUID=\$(blkid -s UUID -o value $disk) /var/lib ext4 defaults,nofail 0 2\" >> /etc/fstab && reboot"
}

preflight_check_disk() {
  local role=$1 path existing line mount avail_mib fail_mib warn_mib seen=' ' short=' '
  local -a paths
  if [ "$role" = control ]; then
    paths=(/ /var/lib /data /usr/local)
    fail_mib=10240 warn_mib=40960
  else
    paths=(/ /opt /var/lib /usr)
    fail_mib=2048 warn_mib=10240
  fi
  for path in "${paths[@]}"; do
    existing=$(preflight_existing_parent "$path")
    line=$(df -Pm "$existing" 2>/dev/null | awk 'NR == 2 { print $6 " " $4 }') || line=''
    [ -n "$line" ] || { preflight_record warn 磁盘空间 "$(msg "无法读取 $path 所在分区的可用空间" "cannot read free space of the partition holding $path")"; continue; }
    mount=${line% *}; avail_mib=${line##* }
    case "$seen" in *" $mount "*) continue ;; esac
    seen="$seen$mount "
    [ "$avail_mib" -ge "$warn_mib" ] || short="$short$mount "
    if [ "$avail_mib" -lt "$fail_mib" ]; then
      preflight_record fail 磁盘空间 "$(msg "${path}（分区 ${mount}）可用 $((avail_mib / 1024)) GiB，低于 $((fail_mib / 1024)) GiB" "$path (partition $mount) has $((avail_mib / 1024)) GiB free, below $((fail_mib / 1024)) GiB")" "$(msg "请清理或扩容 $mount 分区" "free up or grow the $mount partition")"
    elif [ "$avail_mib" -lt "$warn_mib" ]; then
      preflight_record warn 磁盘空间 "$(msg "${path}（分区 ${mount}）可用 $((avail_mib / 1024)) GiB，建议 $((warn_mib / 1024)) GiB 以上" "$path (partition $mount) has $((avail_mib / 1024)) GiB free; $((warn_mib / 1024)) GiB+ recommended")" \
        "$(if [ "$role" = control ]; then msg '日志、分析数据和对象存储会持续增长，建议使用 100G 以上 SSD' 'logs, analytics and object storage keep growing; a 100G+ SSD is recommended'; else msg '缓存会占用磁盘，按缓存规模预留空间' 'the cache uses disk; reserve space for its size'; fi)"
    else
      preflight_record pass 磁盘空间 "$(msg "${path}（分区 ${mount}）可用 $((avail_mib / 1024)) GiB" "$path (partition $mount) has $((avail_mib / 1024)) GiB free")"
    fi
  done
  [ "$role" = control ] || return 0
  mount=$(df -Pm "$(preflight_existing_parent /var/lib)" 2>/dev/null | awk 'NR == 2 { print $6 }') || mount=''
  case "$short" in *" $mount "*) [ -z "$mount" ] || preflight_check_spare_disk "$mount" ;; esac
}

preflight_systemd_minimum() {
  case "$PREFLIGHT_OS_ID:${PREFLIGHT_OS_VERSION%%.*}" in
    ubuntu:26) printf 259 ;;
    ubuntu:24) printf 255 ;;
    ubuntu:22) printf 249 ;;
    ubuntu:20) printf 245 ;;
    ubuntu:18) printf 237 ;;
    debian:10) printf 241 ;;
    debian:11) printf 247 ;;
    rocky:8|almalinux:8|rhel:8) printf 239 ;;
    debian:12|rocky:9|almalinux:9|rhel:9) printf 252 ;;
    debian:13|rocky:10|almalinux:10|rhel:10) printf 257 ;;
    *) printf 249 ;;
  esac
}

# Hardening directives our units use; on a systemd that lacks one, systemd
# itself ignores it (see scripts/lib/systemd-compat.sh for functional ones).
PREFLIGHT_SANDBOX_DIRECTIVES=(Service.ProtectSystem Service.ReadWritePaths Service.ProtectKernelTunables Service.ProtectKernelModules
  Service.ProtectControlGroups Service.ProtectKernelLogs Service.ProtectClock Service.ProtectHostname Service.RestrictNamespaces
  Service.RestrictRealtime Service.RestrictSUIDSGID Service.LockPersonality Service.MemoryDenyWriteExecute Service.ProtectProc
  Service.IPAddressDeny Service.KeyringMode)

preflight_check_systemd() {
  local version minimum directive missing='' groups=''
  if [ ! -d "${PREFLIGHT_ROOT}/run/systemd/system" ] || ! command -v systemctl >/dev/null 2>&1; then
    preflight_record fail systemd "$(msg '本机未以 systemd 作为 init 运行（容器或 OpenVZ/LXC 精简环境常见）' 'this host does not run systemd as init (common in containers or minimal OpenVZ/LXC)')" "$(msg '请在以 systemd 启动的完整虚拟机或物理机上安装' 'install on a full VM or bare-metal host booted with systemd')"
    return
  fi
  version=$(systemctl --version 2>/dev/null | awk 'NR == 1 { print $2 }')
  version=${version%%[!0-9]*}
  minimum=$(preflight_systemd_minimum)
  if [ -z "$version" ]; then
    preflight_record fail systemd "$(msg '无法识别 systemd 版本' 'cannot detect the systemd version')"
  elif [ "$version" -lt 219 ]; then
    preflight_record fail systemd "$(msg "版本 ${version}，低于 219" "version $version is older than 219")" "$(msg '请升级系统' 'upgrade the system')"
  elif [ "$PREFLIGHT_ROLE" = node ] && [ "$version" -lt "$minimum" ]; then
    # The signed Agent package rejects older versions before installing.
    preflight_record fail systemd "$(msg "版本 $version，低于 $minimum" "version $version is older than $minimum")" "$(msg '请升级到该发行版要求的 systemd 版本' 'upgrade systemd to the version required by this distribution')"
  elif [ "$version" -lt "$minimum" ]; then
    # Older systemd: units get a compatibility drop-in (systemd-compat.sh) and
    # unknown hardening directives are ignored by systemd itself.
    if command -v systemd_compat_knows >/dev/null 2>&1; then
      for directive in "${PREFLIGHT_SANDBOX_DIRECTIVES[@]}"; do
        systemd_compat_knows "$directive" || missing="$missing ${directive#Service.}"
      done
      for directive in @system-service @chown @setuid; do
        systemd_compat_knows "$directive" || groups="$groups $directive"
      done
    fi
    preflight_record warn systemd "$(msg "版本 ${version}（低于 ${minimum}）：沙箱加固降级${missing:+，不支持:$missing}${groups:+；系统调用过滤分组缺失:${groups}，将不启用系统调用过滤}" "version $version (older than $minimum): reduced sandboxing${missing:+, unsupported:$missing}${groups:+; missing syscall filter groups:$groups, syscall filtering disabled}")" \
      "$(msg '服务可以运行，但上述隔离措施不会生效；建议使用 systemd 249 以上的系统' 'services run, but the isolation above does not apply; systemd 249+ is recommended')"
  else
    preflight_record pass systemd "$(msg "版本 $version" "version $version")"
  fi
}

preflight_check_root() {
  if [ "$(id -u)" -eq 0 ]; then
    preflight_record pass root权限 "$(msg '以 root 运行' 'running as root')"
  else
    preflight_record fail root权限 "$(msg '当前用户' 'current user') $(id -un 2>/dev/null || id -u)" "$(msg '请使用 root 运行，或在命令前加 sudo' 'run as root or prefix the command with sudo')"
  fi
}

# 从 /proc/net/tcp{,6} 读取监听端口（状态 0A），不依赖 ss/netstat。
preflight_listening_ports() {
  local file
  for file in "${PREFLIGHT_ROOT}/proc/net/tcp" "${PREFLIGHT_ROOT}/proc/net/tcp6"; do
    [ -r "$file" ] || continue
    awk 'NR > 1 && $4 == "0A" { split($2, parts, ":"); print parts[2] }' "$file"
  done | while read -r hex; do printf '%d\n' "0x$hex"; done | sort -un
}

# 参数：端口:用途 ...
preflight_check_ports() {
  local listening entry port label busy=''
  listening=" $(preflight_listening_ports | tr '\n' ' ') "
  for entry in "$@"; do
    port=${entry%%:*}; label=${entry#*:}
    case "$listening" in *" $port "*) busy="$busy${busy:+$(msg '、' ', ')}$port$(msg '（' ' (')$(preflight_label "$label")$(msg '）' ')')" ;; esac
  done
  if [ -n "$busy" ]; then
    preflight_record fail 端口占用 "$(msg '已被占用：' 'in use: ')$busy" "$(msg '用 ss -ltnp 查看占用进程；请在干净的系统上安装，或停止占用这些端口的服务' 'find the owners with ss -ltnp; install on a clean system or stop those services')"
  else
    preflight_record pass 端口占用 "$(msg '所需端口均空闲（' 'required ports are free (')$(printf '%s\n' "$@" | cut -d: -f1 | paste -sd, -)$(msg '）' ')')"
  fi
}

# 参数：必须已存在的命令 -- 安装器会自动补装的命令。a|b 表示任一即可。
preflight_check_commands() {
  local command alternative found missing='' auto='' mode=required
  for command in "$@"; do
    if [ "$command" = -- ]; then mode=auto; continue; fi
    found=false
    for alternative in ${command//|/ }; do
      if command -v "$alternative" >/dev/null 2>&1; then found=true; break; fi
    done
    [ "$found" = false ] || continue
    command=${command//|/ $(msg 或 or) }
    if [ "$mode" = required ]; then missing="$missing $command"; else auto="$auto $command"; fi
  done
  if [ -n "$missing" ]; then
    preflight_record fail 必需命令 "$(msg '缺少:' 'missing:')$missing" "$(msg '请先用系统包管理器安装这些基础工具' 'install these base tools with the system package manager first')"
  elif [ -n "$auto" ]; then
    preflight_record pass 必需命令 "$(msg '基础命令齐全；将自动安装:' 'base commands present; will install automatically:')$auto"
  else
    preflight_record pass 必需命令 "$(msg '全部已安装' 'all installed')"
  fi
}

preflight_date_epoch() {
  date -u -d "$1" +%s 2>/dev/null || true
}

# 参数：显示名 URL [备用URL]。不使用 curl -k：证书不受系统信任（curl 退出码
# 60/51/58，自签证书由安装器后续用固定指纹校验）记为“可连接”，但读不到时间。
preflight_check_remote() {
  local label=$1 url='' headers='' local_epoch remote_date remote_epoch skew untrusted=false candidate rc
  shift
  if ! command -v curl >/dev/null 2>&1; then
    preflight_record warn "连通性（${label}）" "$(msg '未安装 curl，跳过检测' 'curl is not installed; check skipped')"
    return
  fi
  for candidate in "$@"; do
    [ -n "$candidate" ] || continue
    rc=0
    headers=$(curl -sS -I -o /dev/null -D - --connect-timeout 8 --max-time 15 "$candidate" 2>/dev/null) || rc=$?
    if [ "$rc" -eq 0 ]; then url=$candidate; break; fi
    case "$rc" in 51|58|60) url=$candidate; untrusted=true; headers=''; break ;; esac
    headers=''
  done
  if [ -z "$url" ]; then
    preflight_record fail "连通性（${label}）" "$(msg '无法连接' 'cannot connect to') $*" "$(msg '请检查 DNS、出站防火墙与代理设置，确认本机能访问该 HTTPS 地址' 'check DNS, outbound firewall and proxy settings so this host can reach that HTTPS address')"
    return
  fi
  if [ "$untrusted" = true ]; then
    preflight_record pass "连通性（${label}）" "$url $(msg '可连接（证书不受系统信任，安装时用固定指纹校验）' 'reachable (certificate not trusted by the system; the install pins its fingerprint)')"
    preflight_record warn 时间偏差 "$(msg "证书不受系统信任，无法在检测阶段读取 $label 的服务器时间" "untrusted certificate: cannot read the server time of $label during the checks")" "$(msg '请确认已开启 NTP 时间同步（timedatectl set-ntp true）' 'make sure NTP time sync is on (timedatectl set-ntp true)')"
    return
  fi
  preflight_record pass "连通性（${label}）" "$url $(msg '可连接' 'reachable')"
  remote_date=$(printf '%s\n' "$headers" | tr -d '\r' | awk 'tolower($1) == "date:" { sub(/^[^:]*: */, ""); print; exit }')
  remote_epoch=$(preflight_date_epoch "$remote_date")
  local_epoch=$(date -u +%s)
  if [ -z "$remote_epoch" ]; then
    preflight_record warn 时间偏差 "$(msg "无法从 $label 读取服务器时间" "cannot read the server time from $label")" "$(msg '请确认已开启 NTP 时间同步（timedatectl set-ntp true）' 'make sure NTP time sync is on (timedatectl set-ntp true)')"
    return
  fi
  skew=$((local_epoch - remote_epoch)); [ "$skew" -ge 0 ] || skew=$((-skew))
  if [ "$skew" -gt 300 ]; then
    preflight_record fail 时间偏差 "$(msg "本机与 $label 相差 ${skew} 秒（超过 300 秒，签名校验会被拒绝）" "clock differs from $label by ${skew} s (over 300 s; signature checks will be refused)")" "$(msg '请开启 NTP 同步：timedatectl set-ntp true，或安装 chrony 后重试' 'enable NTP: timedatectl set-ntp true, or install chrony and retry')"
  elif [ "$skew" -gt 60 ]; then
    preflight_record warn 时间偏差 "$(msg "本机与 $label 相差 ${skew} 秒" "clock differs from $label by ${skew} s")" "$(msg '建议开启 NTP 同步：timedatectl set-ntp true' 'enabling NTP is recommended: timedatectl set-ntp true')"
  else
    preflight_record pass 时间偏差 "${skew} $(msg 秒 s)"
  fi
}

# 参数：显示名 主机 端口。只做 TCP 建连，失败记为警告（可能是分离部署）。
preflight_check_tcp() {
  local label=$1 host=$2 port=$3
  if timeout 6 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host" "$port" 2>/dev/null; then
    preflight_record pass "连通性（${label}）" "$host:$port $(msg '可连接' 'reachable')"
  else
    preflight_record warn "连通性（${label}）" "$host:$port $(msg '无法连接' 'unreachable')" "$(msg "请确认主控已放行 TCP ${port}，且本机出站未被拦截" "make sure the control plane allows TCP $port and outbound traffic from here is not blocked")"
  fi
}

preflight_check_selinux() {
  if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null)" = Enforcing ]; then
    preflight_record warn SELinux "$(msg '处于 Enforcing 模式（未在 Enforcing 下做整机实测）' 'Enforcing mode (full installs not tested under Enforcing)')" \
      "$(msg '安装器会对安装目录执行 restorecon；若服务无法启动，用 ausearch -m avc -ts recent 查看拒绝记录' 'the installer runs restorecon on its directories; if a service fails to start, check denials with ausearch -m avc -ts recent')"
  fi
}

# 参数：需要放行的 TCP 端口列表。只检测并提示，不修改防火墙。
preflight_check_firewall() {
  local ports="$*" commands=''
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    commands=$(for port in $ports; do printf 'ufw allow %s/tcp; ' "$port"; done)
    preflight_record warn 防火墙 "$(msg 'ufw 已启用，安装器不会修改规则' 'ufw is active; the installer does not change its rules')" "$(msg '请放行：' 'allow: ')$commands"
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    commands=$(for port in $ports; do printf 'firewall-cmd --permanent --add-port=%s/tcp; ' "$port"; done)
    preflight_record warn 防火墙 "$(msg 'firewalld 正在运行，安装器不会修改规则' 'firewalld is running; the installer does not change its rules')" "$(msg '请放行：' 'allow: ')${commands}firewall-cmd --reload"
  elif command -v iptables >/dev/null 2>&1 && iptables -S INPUT 2>/dev/null | grep -q '^-P INPUT DROP'; then
    commands=$(for port in $ports; do printf 'iptables -I INPUT -p tcp --dport %s -j ACCEPT; ' "$port"; done)
    preflight_record warn 防火墙 "$(msg 'iptables INPUT 默认策略为 DROP' 'iptables INPUT policy is DROP')" "$(msg '请放行：' 'allow: ')$commands"
  else
    preflight_record pass 防火墙 "$(msg "未检测到启用的主机防火墙；云安全组需放行 TCP ${ports// /, }" "no active host firewall; allow TCP ${ports// /, } in the cloud security group")"
  fi
}

# 主控与节点不能装在同一台机器上（端口与 OpenResty/nginx 冲突）。
preflight_check_coexistence() {
  local role=$1 path
  if [ "$role" = node ]; then
    for path in /etc/cdnca-control /usr/local/cdnca-control /data/cdnca-native-root; do
      if [ -e "${PREFLIGHT_ROOT}$path" ]; then
        preflight_record fail 主控共存 "$(msg "本机已安装主控（${path}）" "a control plane is installed here ($path)")" "$(msg '节点不能与主控装在同一台机器上，请使用另一台服务器' 'a node cannot share a host with the control plane; use another server')"
        return
      fi
    done
  else
    for path in /etc/cdnca-edge-agent /opt/cdnca-node /usr/lib/cdnca-edge-agent; do
      if [ -e "${PREFLIGHT_ROOT}$path" ]; then
        preflight_record fail 节点共存 "$(msg "本机已安装节点（${path}）" "a node is installed here ($path)")" "$(msg '主控不能与节点装在同一台机器上，请使用另一台服务器' 'the control plane cannot share a host with a node; use another server')"
        return
      fi
    done
  fi
}

# 检测项与端口用途在记录里保持中文（测试与调用方按中文匹配），报告时按界面语言显示。
preflight_label() {
  [ "${INSTALL_LANG:-zh}" = en ] || { printf '%s' "$1"; return 0; }
  case "$1" in
    连通性（*）) local inner=${1#连通性（}; printf 'Connectivity (%s)' "$(preflight_label "${inner%）}")" ;;
    '管理端网页（本机回环）') printf 'management web (loopback)' ;;
    *）) printf '%s' "$1" | sed 's/）$//' ;;
    操作系统) printf 'Operating system' ;; CPU架构) printf 'CPU architecture' ;; CPU核数) printf 'CPU cores' ;;
    内核) printf 'Kernel' ;; 内存) printf 'Memory' ;; 磁盘空间) printf 'Disk space' ;; 数据盘) printf 'Data disk' ;; root权限) printf 'Root' ;;
    端口占用) printf 'Ports' ;; 必需命令) printf 'Required commands' ;; 时间偏差) printf 'Clock skew' ;;
    防火墙) printf 'Firewall' ;; 主控共存) printf 'Control plane on this host' ;; 节点共存) printf 'Node on this host' ;;
    主控) printf 'control plane' ;; 发布站) printf 'release site' ;; 端口规划) printf 'Port plan' ;; 端口调整) printf 'Port changes' ;;
    管理端域名) printf 'Management domain' ;; 管理端网页) printf 'Management web' ;; 管理端HTTPS) printf 'management HTTPS' ;;
    节点升级下载) printf 'node upgrade downloads' ;;
    宝塔环境) printf 'BaoTa environment' ;; 宝塔站点证书) printf 'BaoTa site certificate' ;; 宝塔防火墙) printf 'BaoTa firewall' ;;
    宝塔手工步骤) printf 'BaoTa manual steps' ;; 宝塔nginx) printf 'BaoTa nginx' ;; 宝塔Apache) printf 'BaoTa Apache' ;;
    宝塔OpenLiteSpeed) printf 'BaoTa OpenLiteSpeed' ;;
    证书签发与依赖安装) printf 'certificate issuance and package installation' ;; 节点注册) printf 'node enrollment' ;;
    节点通道) printf 'node channel' ;; NATS监控) printf 'NATS monitoring' ;; Gateway健康检查) printf 'Gateway health check' ;;
    内部gRPC) printf 'internal gRPC' ;; 升级源) printf 'upgrade source' ;; 对象存储) printf 'object storage' ;;
    ClickHouse-复制) printf 'ClickHouse-replication' ;; 网关内部gRPC) printf 'Gateway internal gRPC' ;;
    网关NATS) printf 'Gateway NATS' ;; 网关Redis) printf 'Gateway Redis' ;; 网站HTTP) printf 'website HTTP' ;;
    网站HTTPS) printf 'website HTTPS' ;; 本机健康检查) printf 'local health check' ;; 本机证书服务) printf 'local certificate service' ;;
    *) printf '%s' "$1" ;;
  esac
}

preflight_tag() {
  case "$1" in pass) msg '通过' 'PASS' ;; warn) msg '警告' 'WARN' ;; *) msg '不通过' 'FAIL' ;; esac
}

# 返回 0 继续安装；有“不通过”或用户拒绝时返回 1。
preflight_report() {
  local prefix=$1 index fails=0 warns=0 answer
  printf '%s %s\n' "$prefix" "$(msg '安装前检测' 'Pre-installation checks')" >&2
  for index in "${!PREFLIGHT_STATUS[@]}"; do
    printf "%s   [%s] %s$(msg '：' ': ')%s\n" "$prefix" "$(preflight_tag "${PREFLIGHT_STATUS[$index]}")" "$(preflight_label "${PREFLIGHT_ITEM[$index]}")" "${PREFLIGHT_DETAIL[$index]}" >&2
    if [ "${PREFLIGHT_STATUS[$index]}" != pass ] && [ -n "${PREFLIGHT_HINT[$index]}" ]; then
      printf "%s          $(msg '建议：' 'Hint: ')%s\n" "$prefix" "${PREFLIGHT_HINT[$index]}" >&2
    fi
    case "${PREFLIGHT_STATUS[$index]}" in fail) fails=$((fails + 1)) ;; warn) warns=$((warns + 1)) ;; esac
  done
  if [ "$fails" -gt 0 ]; then
    printf "%s $(msg '检测结果：%d 项不通过、%d 项警告。请按上面的建议处理后重新执行安装命令；本机未做任何修改。' 'Result: %d failed, %d warnings. Fix them as suggested above and run the install command again; nothing on this host was changed.')\n" "$prefix" "$fails" "$warns" >&2
    return 1
  fi
  if [ "$warns" -eq 0 ]; then
    printf '%s %s\n' "$prefix" "$(msg '检测结果：全部通过。' 'Result: all checks passed.')" >&2
    return 0
  fi
  if [ "$PREFLIGHT_ASSUME_YES" = true ]; then
    printf "%s $(msg '检测结果：%d 项警告，已指定 --yes，继续安装。' 'Result: %d warnings; --yes given, continuing.')\n" "$prefix" "$warns" >&2
    return 0
  fi
  if { : </dev/tty; } 2>/dev/null && [ -t 2 ]; then
    printf "%s $(msg '检测结果：%d 项警告。确认继续安装？[y/N] ' 'Result: %d warnings. Continue the installation? [y/N] ')" "$prefix" "$warns" >&2
    IFS= read -r answer </dev/tty || answer=''
    case "$answer" in
      y|Y|yes|YES) return 0 ;;
      *) printf '%s %s\n' "$prefix" "$(msg '已取消安装；本机未做任何修改。如需跳过确认，请在命令末尾加 --yes。' 'Installation cancelled; nothing was changed. Add --yes to the command to skip this question.')" >&2; return 1 ;;
    esac
  fi
  printf "%s $(msg '检测结果：%d 项警告；非交互运行，继续安装（加 --yes 可省略本提示）。' 'Result: %d warnings; non-interactive run, continuing (--yes hides this note).')\n" "$prefix" "$warns" >&2
  return 0
}
# <<< END install-preflight
# >>> BEGIN ssh-guard (generated from scripts/lib/ssh-guard.sh; do not edit here)
# cdnca SSH 防爆破（"SSH 防爆破只装 fail2ban"，FINAL C13）：给本机装 fail2ban 的 sshd 监狱。
# 唯一源文件：由 scripts/sync-install-preflight.mjs 逐字嵌入各安装器的 “BEGIN/END ssh-guard” 标记之间，
# tests/install-ssh-guard.test.mjs 校验嵌入内容与本文件一致。
#
# 安装器参数（各安装器自行解析后设置变量）：
#   --ssh-guard-ignoreip "IP/CIDR ..."  不封禁的地址（运维出口与本平台各机器），写入 ignoreip；默认只有回环
#   --no-ssh-guard                      不装 fail2ban（SSH_GUARD_ENABLED=false）
# 不写死任何真实地址；已有其他 fail2ban 配置不动，只管理 jail.d/cdnca-sshd.local。
SSH_GUARD_ENABLED=${SSH_GUARD_ENABLED:-true}
SSH_GUARD_IGNOREIP=${SSH_GUARD_IGNOREIP:-}
SSH_GUARD_ROOT=${SSH_GUARD_ROOT:-}
SSH_GUARD_JAIL=${SSH_GUARD_ROOT}/etc/fail2ban/jail.d/cdnca-sshd.local

ssh_guard_log() { printf '[cdnca-ssh-guard] %s\n' "$*" >&2; }
# 未嵌 install-i18n 的安装器按中文输出。
declare -F msg >/dev/null || msg() { if [ "${INSTALL_LANG:-zh}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

# 地址列表：空格或逗号分隔的 IPv4/IPv6 地址或 CIDR；非法项返回 1。
ssh_guard_validate_ignoreip() {
  local item
  for item in ${1//,/ }; do
    [[ "$item" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/([0-9]|[12][0-9]|3[0-2]))?$ ]] ||
      [[ "$item" =~ ^[0-9A-Fa-f:]*:[0-9A-Fa-f:]*(/([0-9]{1,2}|1[01][0-9]|12[0-8]))?$ ]] || return 1
  done
}

ssh_guard_render() {
  local extra=${SSH_GUARD_IGNOREIP//,/ }
  printf '%s\n' '# cdnca：SSH 密码爆破防护，由安装器管理（scripts/lib/ssh-guard.sh），重跑安装器会覆盖。' \
    '[DEFAULT]' "ignoreip = 127.0.0.1/8 ::1${extra:+ $extra}" 'bantime = 1h' 'findtime = 10m' 'maxretry = 5' \
    'banaction = nftables-multiport' 'banaction_allports = nftables-allports' '' \
    '[sshd]' 'enabled = true' 'port = ssh' 'backend = systemd'
}

ssh_guard_install_package() {
  command -v fail2ban-client >/dev/null 2>&1 && return 0
  if command -v apt-get >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends fail2ban python3-systemd >/dev/null
  elif command -v dnf >/dev/null 2>&1; then
    dnf -y -q install epel-release >/dev/null 2>&1 || true
    dnf -y -q install fail2ban-server >/dev/null 2>&1 || dnf -y -q install fail2ban >/dev/null
  else
    return 1
  fi
}

# 安装并启用；失败只告警不中断安装（防爆破不是业务前置）。
ssh_guard_setup() {
  [ "$SSH_GUARD_ENABLED" = true ] || { ssh_guard_log "$(msg '已按 --no-ssh-guard 跳过 fail2ban' 'fail2ban skipped (--no-ssh-guard)')"; return 0; }
  ssh_guard_validate_ignoreip "$SSH_GUARD_IGNOREIP" || { ssh_guard_log "$(msg "--ssh-guard-ignoreip 含非法地址：$SSH_GUARD_IGNOREIP" "--ssh-guard-ignoreip contains an invalid address: $SSH_GUARD_IGNOREIP")"; return 1; }
  [ -n "$SSH_GUARD_IGNOREIP" ] ||
    ssh_guard_log "$(msg '提示：未给 --ssh-guard-ignoreip，只放行回环；建议加上运维出口与本平台各机器地址，避免误封' 'note: no --ssh-guard-ignoreip given, only loopback is exempt; add your admin egress and platform host addresses to avoid being banned')"
  if ! ssh_guard_install_package; then
    ssh_guard_log "$(msg '警告：无法安装 fail2ban（无 apt-get/dnf 或安装失败），SSH 防爆破未启用' 'warning: cannot install fail2ban (no apt-get/dnf or the install failed); SSH brute-force protection is off')"
    return 0
  fi
  install -d -m 0755 "${SSH_GUARD_JAIL%/*}"
  ssh_guard_render >"${SSH_GUARD_JAIL}.new"
  mv -f -- "${SSH_GUARD_JAIL}.new" "$SSH_GUARD_JAIL"
  if ! fail2ban-client -t >/dev/null 2>&1; then
    ssh_guard_log "$(msg "警告：fail2ban 配置检查失败，SSH 防爆破未启用（见 ${SSH_GUARD_JAIL}）" "warning: fail2ban configuration check failed; SSH brute-force protection is off (see $SSH_GUARD_JAIL)")"
    return 0
  fi
  systemctl enable fail2ban >/dev/null 2>&1 || true
  systemctl restart fail2ban >/dev/null 2>&1 || { ssh_guard_log "$(msg '警告：fail2ban 启动失败，SSH 防爆破未启用' 'warning: fail2ban failed to start; SSH brute-force protection is off')"; return 0; }
  ssh_guard_log "$(msg "fail2ban sshd 已启用（5 次失败/10 分钟封 1 小时；ignoreip：" 'fail2ban sshd enabled (5 failures in 10 minutes ban for 1 hour; ignoreip: ')127.0.0.1/8 ::1${SSH_GUARD_IGNOREIP:+ ${SSH_GUARD_IGNOREIP//,/ }}$(msg '）' ')')"
}
# <<< END ssh-guard

# >>> BEGIN install-progress (generated from scripts/lib/install-progress.sh; do not edit here)
# shellcheck shell=bash
# CDNCA 安装进度展示（主控与节点共用）。
#
# 唯一源文件：scripts/install-control.sh 与 scripts/install-node.sh 在
# “BEGIN/END install-progress” 标记之间逐字嵌入本文件，修改后运行
#   node scripts/sync-install-preflight.mjs
# 只做展示：不改变任何安装步骤、参数、默认值或顺序。未调用 progress_init 时
# 所有函数都原样直通（progress_run 直接执行命令），单独抽取函数的测试不受影响。
#
# 安装器在嵌入块之前定义 PROGRESS_LABEL（行前缀）、PROGRESS_ROLE（日志名）与
# PROGRESS_STAGES，每项为 “名称|最短秒|最长秒|标记”，标记 interactive 表示该
# 阶段含人工输入，不参与剩余时间校准。main 里依次调用无参的 progress_init、
# progress_stage（每次进入下一阶段）与 progress_done，不改变原有步骤。
# 输出写 stderr；stderr 是终端（且 TERM 不是 dumb）时用 \r 单行刷新，
# 否则（curl | bash 管道、SSH 无终端、CI、重定向到文件）每次一整行。
# NO_COLOR 非空时不输出颜色。完整原始输出写入 PROGRESS_LOG_DIR 下的安装日志。

PROGRESS_LOG_DIR=${PROGRESS_LOG_DIR:-/var/log}
# 界面语言见 install-i18n；单独加载本库（测试）时按中文。阶段名写成“中文^English”。
declare -F msg >/dev/null || msg() { if [ "${INSTALL_LANG:-zh}" = en ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
progress_name() { case "$1" in *^*) msg "${1%%^*}" "${1#*^}" ;; *) printf '%s' "$1" ;; esac; }
PROGRESS_LOG=''
PROGRESS_PREFIX=''
PROGRESS_TTY=false
PROGRESS_COLOR=false
PROGRESS_INLINE=false
PROGRESS_CURRENT=0
PROGRESS_PASSED=0
PROGRESS_START=0
PROGRESS_STAGE_START=0
PROGRESS_ACTUAL=0
PROGRESS_NOMINAL=0
PROGRESS_WAIT_LABEL=''
PROGRESS_WAIT_START=0
PROGRESS_WAIT_NEXT=0
PROGRESS_HEARTBEAT=''
# 安装器知道版本后设置（失败行与安装日志带上版本）。
PROGRESS_VERSION=''
# 预期的非零结束（不是失败）时由安装器设置，见 progress_on_exit。
PROGRESS_EXIT_NOTICE=''

progress_clock() { printf '%d:%02d' $(($1 / 60)) $(($1 % 60)); }

# 时间区间，不给假精确数：60 秒以内按秒，否则按分钟取整。
progress_span() {
  local low=$1 high=$2 low_minutes high_minutes
  if [ "$high" -lt 60 ]; then
    if [ "$low" -eq "$high" ]; then printf "$(msg '约 %d 秒' '~%d s')" "$high"; else printf "$(msg '约 %d–%d 秒' '~%d–%d s')" "$low" "$high"; fi
    return
  fi
  low_minutes=$((low / 60)) high_minutes=$(((high + 59) / 60))
  [ "$low_minutes" -gt 0 ] || [ "$low" -lt 15 ] || low_minutes=1
  if [ "$low_minutes" -eq 0 ]; then printf "$(msg '约 %d 分钟内' 'under %d min')" "$high_minutes"
  elif [ "$low_minutes" -ge "$high_minutes" ]; then printf "$(msg '约 %d 分钟' '~%d min')" "$high_minutes"
  else printf "$(msg '约 %d–%d 分钟' '~%d–%d min')" "$low_minutes" "$high_minutes"; fi
}

progress_bar() {
  local filled=$(($1 * 24 / 100)) bar
  bar=$(printf '%*s' "$filled" '' | tr ' ' '#')$(printf '%*s' $((24 - filled)) '' | tr ' ' '-')
  printf '[%s] %3d%%' "$bar" "$1"
}

# 一整行：先清掉 \r 单行，再写 stderr 与安装日志。第二个参数是颜色（ANSI SGR）。
progress_clear_inline() {
  if "$PROGRESS_INLINE"; then printf '\r\033[K' >&2; PROGRESS_INLINE=false; fi
}

progress_line() {
  progress_clear_inline
  if "$PROGRESS_COLOR" && [ -n "${2:-}" ]; then
    printf '%s \033[%sm%s\033[0m\n' "$PROGRESS_PREFIX" "$2" "$1" >&2
  else
    printf '%s %s\n' "$PROGRESS_PREFIX" "$1" >&2
  fi
  [ -z "$PROGRESS_LOG" ] || printf '%s %s\n' "$(date '+%F %T')" "$1" >>"$PROGRESS_LOG" 2>/dev/null || true
}

# 终端上原地刷新；非终端时由调用方节流后走 progress_line。
progress_inline() {
  printf '\r\033[K%s %s' "$PROGRESS_PREFIX" "$1" >&2
  PROGRESS_INLINE=true
}

progress_init() {
  local entry low high total_low=0 total_high=0
  PROGRESS_PREFIX=$PROGRESS_LABEL PROGRESS_TTY=false PROGRESS_COLOR=false
  if [ -t 2 ] && [ "${TERM:-}" != dumb ]; then
    PROGRESS_TTY=true
    [ -n "${NO_COLOR:-}" ] || PROGRESS_COLOR=true
  fi
  PROGRESS_LOG="${PROGRESS_LOG_DIR}/cdnca-install-${PROGRESS_ROLE}-$(date +%Y%m%d-%H%M%S).log"
  (umask 077; : >>"$PROGRESS_LOG") 2>/dev/null || PROGRESS_LOG=''
  PROGRESS_START=$SECONDS
  for entry in "${PROGRESS_STAGES[@]}"; do
    IFS='|' read -r _ low high _ <<<"$entry"
    total_low=$((total_low + low)) total_high=$((total_high + high))
  done
  progress_line "$(msg "共 ${#PROGRESS_STAGES[@]} 个步骤，预计" "${#PROGRESS_STAGES[@]} steps, expected ")$(progress_span "$total_low" "$total_high")${PROGRESS_LOG:+$(msg "；完整输出写入 ${PROGRESS_LOG}" "; full output in ${PROGRESS_LOG}")}"
}

progress_close_stage() {
  [ "$PROGRESS_CURRENT" -gt 0 ] || return 0
  local spent=$((SECONDS - PROGRESS_STAGE_START)) name low high flag
  IFS='|' read -r name low high flag <<<"${PROGRESS_STAGES[$((PROGRESS_CURRENT - 1))]}"
  name=$(progress_name "$name")
  if [ "$flag" != interactive ]; then
    PROGRESS_ACTUAL=$((PROGRESS_ACTUAL + spent)) PROGRESS_NOMINAL=$((PROGRESS_NOMINAL + (low + high) / 2))
  fi
  progress_line "✓ [${PROGRESS_CURRENT}/${#PROGRESS_STAGES[@]}] ${name} $(msg "完成（用时 $(progress_clock "$spent")）" "done ($(progress_clock "$spent"))")" 32
  PROGRESS_PASSED=$PROGRESS_CURRENT PROGRESS_CURRENT=0
}

# 进入下一阶段：标题 + 整体进度条。百分比按阶段权重（区间中值）；剩余时间 =
# 本阶段及以后各阶段区间之和，已完成的非交互阶段实际比权重慢时按比例放大。
progress_stage() {
  [ -n "$PROGRESS_PREFIX" ] || return 0
  local stage index name low high flag done_mid=0 total_mid=0 rest_low=0 rest_high=0 factor=100
  progress_close_stage
  stage=$((PROGRESS_PASSED + 1))
  PROGRESS_CURRENT=$stage PROGRESS_STAGE_START=$SECONDS
  for index in "${!PROGRESS_STAGES[@]}"; do
    IFS='|' read -r _ low high _ <<<"${PROGRESS_STAGES[$index]}"
    total_mid=$((total_mid + (low + high) / 2))
    if [ $((index + 1)) -lt "$stage" ]; then
      done_mid=$((done_mid + (low + high) / 2))
    else
      rest_low=$((rest_low + low)) rest_high=$((rest_high + high))
    fi
  done
  if [ "$PROGRESS_NOMINAL" -gt 0 ] && [ "$PROGRESS_ACTUAL" -gt "$PROGRESS_NOMINAL" ]; then
    factor=$((PROGRESS_ACTUAL * 100 / PROGRESS_NOMINAL))
  fi
  IFS='|' read -r name low high flag <<<"${PROGRESS_STAGES[$((stage - 1))]}"
  name=$(progress_name "$name")
  progress_line "[${stage}/${#PROGRESS_STAGES[@]}] ${name}$(msg "（$(progress_span "$low" "$high")）……" " ($(progress_span "$low" "$high")) ...")" 1
  progress_line "$(progress_bar $((done_mid * 100 / total_mid)))  $(msg '已用' 'elapsed') $(progress_clock $((SECONDS - PROGRESS_START)))  $(msg '预计剩余' 'remaining ')$(progress_span $((rest_low * factor / 100)) $((rest_high * factor / 100)))"
}

progress_done() {
  [ -n "$PROGRESS_PREFIX" ] || return 0
  progress_close_stage
  progress_line "$(progress_bar 100)  $(msg "全部 ${#PROGRESS_STAGES[@]} 个步骤完成，总用时 $(progress_clock $((SECONDS - PROGRESS_START)))${PROGRESS_LOG:+。安装日志：${PROGRESS_LOG}}" "all ${#PROGRESS_STAGES[@]} steps done in $(progress_clock $((SECONDS - PROGRESS_START)))${PROGRESS_LOG:+. Install log: ${PROGRESS_LOG}}")" 32
}

# 由安装器的 EXIT 清理调用：中途失败时标出失败阶段、版本与日志位置。原因与下一步
# 就是上方安装器自己的 error 行，这里不另编文案。始终返回 0。
# PROGRESS_EXIT_NOTICE 非空：本次非零退出是预期结果（如节点待主控初始化），
# 用提示色显示该文案，不标成失败。
progress_on_exit() {
  local status=$1 name
  progress_stop_heartbeat
  if [ "$status" -ne 0 ] && [ "$PROGRESS_CURRENT" -gt 0 ] && [ -n "$PROGRESS_EXIT_NOTICE" ]; then
    IFS='|' read -r name _ <<<"${PROGRESS_STAGES[$((PROGRESS_CURRENT - 1))]}"
    name=$(progress_name "$name")
    progress_line "! [${PROGRESS_CURRENT}/${#PROGRESS_STAGES[@]}] ${name} ${PROGRESS_EXIT_NOTICE}${PROGRESS_LOG:+$(msg "（安装日志：${PROGRESS_LOG}）" " (install log: ${PROGRESS_LOG})")}" 33
    PROGRESS_CURRENT=0
  elif [ "$status" -ne 0 ] && [ "$PROGRESS_CURRENT" -gt 0 ]; then
    IFS='|' read -r name _ <<<"${PROGRESS_STAGES[$((PROGRESS_CURRENT - 1))]}"
    name=$(progress_name "$name")
    progress_line "✗ [${PROGRESS_CURRENT}/${#PROGRESS_STAGES[@]}] ${name} $(msg "失败（${PROGRESS_VERSION:+版本 ${PROGRESS_VERSION}，}本步骤已用 $(progress_clock $((SECONDS - PROGRESS_STAGE_START)))，退出码 ${status}）。原因与处理办法见上方 error 行${PROGRESS_LOG:+；完整输出：${PROGRESS_LOG}}" "failed (${PROGRESS_VERSION:+version ${PROGRESS_VERSION}, }$(progress_clock $((SECONDS - PROGRESS_STAGE_START))) in this step, exit ${status}). The cause and fix are in the error line above${PROGRESS_LOG:+; full output: ${PROGRESS_LOG}}")" 31
    PROGRESS_CURRENT=0
  fi
  return 0
}

# 失败分支里调用（fail "... $(progress_keep_output FILE 标签)"）：FILE 在安装器的临时目录里，
# 退出时连同临时秘密一起删除，所以先把它并入安装日志（root 0600，退出后仍在），
# 输出可查看的位置；安装日志不可写时把 FILE 最后 30 行打到 stderr，不给出不存在的路径。
# 只用于不含秘密的子命令输出。始终返回 0，不改变调用方的失败退出码。
progress_keep_output() {
  local file=$1 label=$2
  if [ -n "$PROGRESS_LOG" ] && [ -f "$PROGRESS_LOG" ] &&
    { printf '>>> %s%s\n' "$label" "$(msg '（失败输出）' ' (failed output)')"; cat -- "$file" 2>/dev/null; } >>"$PROGRESS_LOG" 2>/dev/null; then
    printf "inspect '>>> %s' in %s before retrying" "$label" "$PROGRESS_LOG"
    return 0
  fi
  printf "$(msg '%s %s 的输出无法写入安装日志，最后 30 行：' '%s output of %s could not be added to the install log; last 30 lines:')\n" "${PROGRESS_LABEL:-}" "$label" >&2
  tail -n 30 -- "$file" 2>/dev/null | sed 's/^/    /' >&2 || true
  printf 'its output is printed above'
  return 0
}

# 轮询等待里每轮调用一次（放在 sleep 前）：同一标签从第一次调用起计时，
# 终端每轮刷新，非终端每 10 秒一行，带已等待时间与超时上限（秒）。
progress_tick() {
  [ -n "$PROGRESS_PREFIX" ] || return 0
  local label=$1 limit=$2 waited text
  if [ "$label" != "$PROGRESS_WAIT_LABEL" ] || [ $((SECONDS - PROGRESS_WAIT_START)) -gt $((limit + 30)) ]; then
    PROGRESS_WAIT_LABEL=$label PROGRESS_WAIT_START=$SECONDS PROGRESS_WAIT_NEXT=10
  fi
  waited=$((SECONDS - PROGRESS_WAIT_START))
  text="  $(msg "等待${label}……已等 $(progress_clock "$waited")，最长 $(progress_clock "$limit")" "waiting:${label} ... $(progress_clock "$waited") of up to $(progress_clock "$limit")")"
  if "$PROGRESS_TTY"; then progress_inline "$text"
  elif [ "$waited" -ge "$PROGRESS_WAIT_NEXT" ]; then PROGRESS_WAIT_NEXT=$((PROGRESS_WAIT_NEXT + 10)); progress_line "$text"; fi
}

# apt 输出里的 “N/M：包名”；看不出时输出为空。$2 为本次命令输出在文件里的起始行（默认 1），
# 只看这之后的行，下一步不会继承上一步 apt 的包名。
progress_apt_detail() {
  tail -n "+${2:-1}" "$1" 2>/dev/null | awk -v en="$([ "${INSTALL_LANG:-zh}" = en ] && echo 1)" '/ newly installed/ { for (i = 2; i <= NF; i++) if ($i == "newly") total = $(i - 1) + 0; done = 0; got = 0; name = "" }
    /^Get:[0-9]+ / { got++ }
    /^Unpacking / { name = $2 }
    /^Setting up / { done++; name = $3 }
    END {
      if (total <= 0) exit
      if (name != "") printf (en ? "  installing %d/%d: %s" : "  正在安装 %d/%d：%s"), done, total, name
      else if (got > 0) printf (en ? "  downloading packages %d/%d" : "  正在下载软件包 %d/%d"), got, total
    }' 2>/dev/null || true
}

# 后台心跳：终端每秒、非终端每 15 秒一行；安装器进程（$$）退出后自停。
progress_heartbeat() {
  local label=$1 output=$2 from=${3:-1} started=$SECONDS next=15 elapsed text
  while sleep 1 && kill -0 "$$" 2>/dev/null; do
    elapsed=$((SECONDS - started))
    text="  $(msg "仍在${label}……已用" "still running:${label} ...") $(progress_clock "$elapsed")$(progress_apt_detail "$output" "$from")"
    if "$PROGRESS_TTY"; then progress_inline "$text"
    elif [ "$elapsed" -ge "$next" ]; then next=$((next + 15)); progress_line "$text"; fi
  done
}

progress_stop_heartbeat() {
  [ -n "$PROGRESS_HEARTBEAT" ] || return 0
  kill "$PROGRESS_HEARTBEAT" 2>/dev/null || true
  wait "$PROGRESS_HEARTBEAT" 2>/dev/null || true
  PROGRESS_HEARTBEAT=''
  if "$PROGRESS_TTY"; then printf '\r\033[K' >&2; fi
}

# 运行一个输出很多或很久没输出的外部命令：命令在前台执行（Ctrl-C 照常中断），
# 原始输出进安装日志（或 PROGRESS_RUN_OUTPUT 指定的文件，结束后再并入安装
# 日志），屏幕上只显示心跳。失败时把输出最后 30 行打到 stderr，返回原退出码。
progress_run() {
  local label=$1 output=${PROGRESS_RUN_OUTPUT:-$PROGRESS_LOG} status=0 from=1
  shift
  if [ -z "$PROGRESS_PREFIX" ] || [ -z "$output" ]; then
    if [ -n "${PROGRESS_RUN_OUTPUT:-}" ]; then "$@" >"$PROGRESS_RUN_OUTPUT" 2>&1; else "$@"; fi
    return
  fi
  if [ "$output" = "$PROGRESS_LOG" ]; then
    printf '>>> %s\n' "$label" >>"$PROGRESS_LOG"
    from=$(($(wc -l <"$PROGRESS_LOG") + 1))
  else
    : >"$output"
  fi
  progress_heartbeat "$label" "$output" "$from" &
  PROGRESS_HEARTBEAT=$!
  "$@" >>"$output" 2>&1 </dev/null || status=$?
  progress_stop_heartbeat
  if [ "$output" != "$PROGRESS_LOG" ]; then
    [ -z "$PROGRESS_LOG" ] || cat "$output" >>"$PROGRESS_LOG" 2>/dev/null || true
  elif [ "$status" -ne 0 ]; then
    printf "$(msg '%s %s失败（退出码 %s），输出最后 30 行：' '%s %s failed (exit %s); last 30 lines of output:')\n" "$PROGRESS_PREFIX" "$label" "$status" >&2
    tail -n "+$from" "$PROGRESS_LOG" | tail -n 30 | sed 's/^/    /' >&2
  fi
  return "$status"
}

# 运行一次 curl 下载（参数原样传入），把 curl 自带进度表改写成：终端单行
# “百分比 已下/总量 速度”，非终端只为 1MB 以上的文件每 10% 一行。curl 的报错行照常输出。
progress_download() {
  local label=$1
  shift
  [ -n "$PROGRESS_PREFIX" ] || { "$@"; return; }
  { "$@" 2>&1 1>&3 3>&- | awk -v prefix="$PROGRESS_PREFIX" -v label="$label" -v tty="$PROGRESS_TTY" -v en="$([ "${INSTALL_LANG:-zh}" = en ] && echo 1)" '
    BEGIN { RS = "[\r\n]"; last = -10 }
    NF == 12 && $1 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ {
      pct = $3 + 0
      text = sprintf(en ? "   downloading %s: %d%% (%s/%s, %s/s)" : "   下载 %s：%d%%（%s/%s，%s/s）", label, pct, $4, $2, $12)
      if (tty == "true") { printf "\r\033[K%s%s", prefix, text; inline = 1; next }
      if ($2 !~ /[MG]$/) next
      if (pct < last) last = -10
      if (pct >= last + 10 || (pct == 100 && last != 100)) { print prefix text; last = pct - pct % 10; if (pct == 100) last = 100 }
      next
    }
    /^ *% *Total/ || /^ *Dload/ || NF == 0 { next }
    { if (inline) { printf "\r\033[K"; inline = 0 } print }
    END { if (inline) printf "\n" }' >&2; } 3>&1
}
# <<< END install-progress
# >>> BEGIN systemd-compat (generated from scripts/lib/systemd-compat.sh; do not edit here)
# shellcheck shell=bash
# systemd 兼容渲染（主控与节点共用）。
#
# 唯一源文件：由 scripts/sync-install-preflight.mjs 逐字嵌入 install-control.sh
# 与 install-node.sh 的 “BEGIN/END systemd-compat” 标记之间。
#
# 原则：单元文件本身不改（节点单元受签名清单逐字节校验，主控单元受升级器
# 校验），只在本机 systemd 不认识其中的指令时，生成
#   /etc/systemd/system/<unit>.d/zz-cdnca-systemd-compat.conf
# 把“功能性”指令换成旧版本能理解的等价写法；纯加固指令旧版本本来就会忽略，
# 这里只记录下来供安装前检测提示“沙箱加固降级”。新版 systemd 上不产生任何
# 文件，行为与原来完全一致。依据：docs/install/os-support-matrix.md 第 2 节。
#
# 本机支持哪些指令，直接从 systemd 二进制里的 gperf 表（"Section.Key"）和
# 系统调用分组名（"@group"）判断，不按发行版或版本号猜（RHEL 有大量回移植）。

SYSTEMD_COMPAT_ROOT=${SYSTEMD_COMPAT_ROOT:-}
SYSTEMD_COMPAT_DEGRADED=()

systemd_compat_binaries() {
  {
    local candidate binary
    # The directive tables live in PID 1 or in the private libraries it links
    # (libsystemd-core-NNN.so on EL9, libsystemd-shared-NNN.so on Debian/Ubuntu).
    for binary in "${SYSTEMD_COMPAT_ROOT}"/lib/systemd/systemd "${SYSTEMD_COMPAT_ROOT}"/usr/lib/systemd/systemd; do
      [ -f "$binary" ] && [ ! -L "$binary" ] || continue
      printf '%s\n' "$binary"
      [ -z "$SYSTEMD_COMPAT_ROOT" ] || continue
      ldd "$binary" 2>/dev/null | awk '$3 ~ /\/libsystemd-[a-z]+-[0-9.]+\.so$/ { print $3 }'
    done
    for candidate in "${SYSTEMD_COMPAT_ROOT}"/lib/systemd/libsystemd-*.so "${SYSTEMD_COMPAT_ROOT}"/usr/lib/systemd/libsystemd-*.so \
      "${SYSTEMD_COMPAT_ROOT}"/usr/lib64/systemd/libsystemd-*.so "${SYSTEMD_COMPAT_ROOT}"/usr/lib/x86_64-linux-gnu/systemd/libsystemd-*.so \
      "${SYSTEMD_COMPAT_ROOT}"/lib/x86_64-linux-gnu/systemd/libsystemd-*.so; do
      [ -f "$candidate" ] && [ ! -L "$candidate" ] && printf '%s\n' "$candidate"
    done
  } 2>/dev/null | sort -u
}

# 参数：Section.Key 或 @group。在 systemd 二进制的字符串表中按整词查找。
systemd_compat_knows() {
  local binaries
  binaries=$(systemd_compat_binaries)
  [ -n "$binaries" ] || return 1
  # shellcheck disable=SC2086 # one path per line, no spaces in systemd paths
  LC_ALL=C grep -aqwF -- "$1" $binaries
}

systemd_compat_version() {
  systemctl --version 2>/dev/null | awk 'NR == 1 { sub(/[^0-9].*/, "", $2); print $2 }'
}

# 打印单元需要的兼容 drop-in 内容（无需兼容时为空），并把被忽略的加固指令
# 追加到 SYSTEMD_COMPAT_DEGRADED。参数：单元文件路径。
systemd_compat_render() {
  local unit=$1 section='' line key value token version reset_filter=false exec_start='' bind=''
  local -a service=()
  version=$(systemd_compat_version)
  version=${version:-0}
  # Ubuntu 24.04 (255) is the baseline the units were written for.
  [ "$version" -lt 255 ] || return 0
  # Never downgrade on a probe that cannot see the directive tables: a key that
  # every systemd has must be found first.
  systemd_compat_knows Service.ExecStart && systemd_compat_knows Unit.Description || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      \[*\]) section=${line#[}; section=${section%]}; continue ;;
      ''|'#'*|';'*) continue ;;
      *=*) key=${line%%=*}; value=${line#*=} ;;
      *) continue ;;
    esac
    [ "$section" = Service ] && [ "$key" = ExecStart ] && exec_start=$value
    if [ "$section" = Service ] && [ "$key" = SystemCallFilter ]; then
      for token in $value; do
        token=${token#\~}
        case "$token" in
          @*) systemd_compat_knows "$token" || reset_filter=true ;;
        esac
      done
    fi
    if [ "$section" = Service ] && [ "$key" = Type ] && [ "$value" = exec ] && [ "$version" -lt 240 ]; then
      service+=('Type=simple')
    fi
    if [ "$section" = Service ] && [ "$key" = ProtectSystem ] && [ "$value" = strict ] && [ "$version" -lt 232 ]; then
      # “strict”在 232 之前是无效值，整行会被忽略；full 至少保护 /usr /boot /etc。
      service+=('ProtectSystem=full')
      SYSTEMD_COMPAT_DEGRADED+=("ProtectSystem=strict→full")
    fi
    systemd_compat_knows "$section.$key" && continue
    case "$section.$key" in
      Unit.StartLimitIntervalSec) service+=("StartLimitInterval=$value") ;;
      Unit.StartLimitBurst) service+=("StartLimitBurst=$value") ;;
      Service.BindPaths) bind=$value ;;
      Service.ReadWritePaths) service+=("ReadWriteDirectories=$value") ;;
      Service.ReadOnlyPaths) service+=("ReadOnlyDirectories=$value") ;;
      *) SYSTEMD_COMPAT_DEGRADED+=("$key") ;;
    esac
  done <"$unit"
  if [ "$reset_filter" = true ]; then
    # 旧版本不认识其中的分组时，部分生效的白名单可能拦截必需的系统调用；
    # 整体清空（加固降级）比服务被内核杀掉安全。
    service+=('SystemCallFilter=')
    SYSTEMD_COMPAT_DEGRADED+=("SystemCallFilter")
  fi
  if [ -n "$bind" ]; then
    # BindPaths（233+）之前：在同一服务进程的私有挂载命名空间（PrivateTmp/
    # ProtectSystem 已创建）内先绑定，再 exec 原程序，效果等同于 BindPaths。
    local source=${bind%%:*} rest=${bind#*:} target
    target=${rest%%:*}
    [ -n "$exec_start" ] && [ -n "$source" ] && [ -n "$target" ] || return 1
    # "$$" is a literal dollar for systemd; the shell then sees "$1".
    service+=('ExecStart=' "ExecStart=/bin/sh -c 'mount --bind \"\$\$1\" \"\$\$2\" && shift 2 && exec \"\$\$@\"' sh $source $target $exec_start")
  fi
  [ "${#service[@]}" -gt 0 ] || return 0
  printf '# Generated by the CDNCA installer for systemd %s; see docs/install/os-support-matrix.md.\n' "$version"
  printf '[Service]\n'
  printf '%s\n' "${service[@]}"
}

# 生成并安装 drop-in（只在需要时）。参数：单元文件路径 单元名。
systemd_compat_apply() {
  local unit=$1 name=$2 content directory
  content=$(systemd_compat_render "$unit") || return 1
  [ -n "$content" ] || return 0
  directory="${SYSTEMD_COMPAT_ROOT}/etc/systemd/system/${name}.d"
  install -d -m 0755 "$directory"
  printf '%s\n' "$content" >"${directory}/zz-cdnca-systemd-compat.conf"
  chmod 0644 "${directory}/zz-cdnca-systemd-compat.conf"
}
# <<< END systemd-compat

# Read-only host checks before any download, account or service change.
run_preflight() {
  preflight_check_root
  preflight_check_os node
  preflight_check_arch node
  preflight_check_kernel node
  preflight_check_cpu node
  preflight_check_memory node
  preflight_check_disk node
  preflight_check_systemd
  preflight_check_coexistence node
  if "$RESUME"; then
    preflight_record pass 端口占用 "$(msg '续装：取得安装锁后检查端口归属' 'resume: verify port owners after taking the install lock')"
  else
    conflict_collect preflight
    if conflict_any; then
      conflict_report
      preflight_record fail 端口占用 "$(msg '请核对上方的安装冲突汇总' 'see the install conflict summary above')"
    else
      preflight_record pass 端口占用 "$(msg '所需端口均空闲' 'required ports are free')"
    fi
  fi
  preflight_check_commands bash awk sed grep df uname id 'apt-get|dnf' -- curl jq openssl sha256sum systemctl file python3 \
    flock timeout getent groupadd useradd passwd ip perl setpriv od systemd-sysusers systemd-tmpfiles
  if ! valid_url "$CONTROL_PLANE"; then
    preflight_record fail 主控 "$(msg '--control-plane 不是 HTTPS 地址' '--control-plane is not an HTTPS URL')" "$(msg '请从管理端「节点安装命令」重新复制完整命令' 'copy the complete command again from the node install command in the console')"
  fi
  preflight_check_selinux
  preflight_check_firewall 80 443
  PREFLIGHT_ASSUME_YES=$ASSUME_YES
  preflight_report '[cdnca-edge]' || exit 1
}

check_control_clock_after_sync() {
  PREFLIGHT_STATUS=() PREFLIGHT_ITEM=() PREFLIGHT_DETAIL=() PREFLIGHT_HINT=()
  preflight_check_remote 主控 "${CONTROL_PLANE%/}/downloads/node-install-defaults"
  local index failed=false
  for index in "${!PREFLIGHT_STATUS[@]}"; do
    printf '[cdnca-edge] [%s] %s: %s\n' "$(preflight_tag "${PREFLIGHT_STATUS[$index]}")" \
      "${PREFLIGHT_ITEM[$index]}" "${PREFLIGHT_DETAIL[$index]}" >&2
    [ "${PREFLIGHT_STATUS[$index]}" != fail ] || failed=true
  done
  ! "$failed" || fail 'CLOCK_SYNC_CONTROL_CHECK_FAILED: time service was configured; control checks still failed'
}

# After console defaults: nodes must reach the Gateway enrollment port. A split
# Gateway may be filtered from here only temporarily, so this only warns.
check_gateway_reachable() {
  local address=$GATEWAY_ENROLLMENT_ADDRESS host port
  host=${address%:*}; port=${address##*:}; host=${host#[}; host=${host%]}
  timeout 6 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host" "$port" 2>/dev/null ||
    warn "$(msg "无法连接节点注册端口 ${address}；请确认主控已放行 TCP ${port}（以及节点通道 ${GATEWAY_ADDRESS}），否则注册会失败" "cannot reach the node enrollment port ${address}; make sure the control plane allows TCP ${port} (and the node channel ${GATEWAY_ADDRESS}) or enrollment will fail")"
}

# Take one snapshot for all required ports. Retain every listener, including
# rows without process details. Only print bounded, plain process names.
conflict_port_owners() {
  ss -ltnp 2>/dev/null | awk '
    $4 ~ /:(80|443|18080|18443)$/ {
      port = $4; sub(/^.*:/, "", port)
      data = $0; sub(/[[:space:]]+$/, "", data)
      if (!sub(/^.*[[:space:]]users:\(/, "", data)) { print port, "?"; next }
      while (match(data, /^\("[a-zA-Z0-9_.+-]+",pid=[1-9][0-9]*,fd=[0-9]+\)/)) {
        item = substr(data, 3, RLENGTH-2)
        data = substr(data, RLENGTH+1)
        sub(/",pid=/, "(pid=", item); sub(/,fd=.*/, ")", item)
        print port, item
        if (!sub(/^,/, "", data)) break
      }
      if (data != ")") print port, "?"
    }' | sort -u
}

# The Agent owns the OpenResty master. Trust an active executable inode,
# never a process name, a shared cgroup, or just a path under a release.
conflict_port_ownership() {
  local owner pid exe result=own
  [ -n "$1" ] || { printf unknown; return; }
  while read -r owner; do
    if [ "$owner" = '?' ]; then result=unknown; continue; fi
    pid=${owner##*pid=}; pid=${pid%)}
    exe="/proc/$pid/exe"
    if [ ! -e "$exe" ]; then result=unknown
    elif [ ! "$exe" -ef "$AGENT_BINARY" ] && [ ! "$exe" -ef "$NATIVE_ROOT/current/runtime/openresty/nginx/sbin/nginx" ] &&
      [ ! "$exe" -ef "$NATIVE_ROOT/current/runtime/openresty/bin/openresty" ]; then
      printf foreign; return
    fi
  done <<<"$1"
  printf '%s' "$result"
}

# Only busy ports require an early report. Check everything under the lock
# again before starting, including any changes since the preflight.
conflict_collect() {
  local listening entry port label owners ownership owner_label path unit state snapshot=unread
  CONFLICT_PORTS=() CONFLICT_OWN_PATHS=() CONFLICT_FOREIGN_PATHS=()
  CONFLICT_OWN_UNITS=() CONFLICT_FOREIGN_UNITS=() CONFLICT_UNKNOWN_UNITS=()
  listening=" $(preflight_listening_ports | tr '\n' ' ') "
  for entry in 80:网站HTTP 443:网站HTTPS 18080:本机健康检查 18443:本机证书服务; do
    port=${entry%%:*}; label=${entry#*:}
    case "$listening" in *" $port "*) ;; *) continue ;; esac
    if [ "$snapshot" = unread ]; then snapshot=$(conflict_port_owners) || snapshot=''; fi
    owners=$(awk -v port="$port" '$1 == port {print $2}' <<<"$snapshot")
    ownership=$(conflict_port_ownership "$owners")
    if "$RESUME" && [ "$ownership" = own ]; then continue; fi
    case "$ownership" in
      own) owner_label=$(msg '归属：CDNCA' 'owner: CDNCA') ;;
      foreign) owner_label=$(msg '归属：非 CDNCA' 'owner: not CDNCA') ;;
      *) owner_label=$(msg '归属：未能确认' 'owner: unconfirmed') ;;
    esac
    owners=${owners//$'\n'/,}
    CONFLICT_PORTS+=("$port$(msg '（' ' (')$(preflight_label "$label")$(msg '）' ')') [${owner_label}]${owners:+: $owners}")
  done
  if [ "${1:-}" = preflight ] && [ "${#CONFLICT_PORTS[@]}" -eq 0 ]; then return 0; fi
  for path in "$INSTALL_STATE_DIR" "$NATIVE_ROOT" "$LEGACY_INSTALL_ROOT" "$CONFIG_DIR" "$STATE_ROOT" "$NODE_MONITORING_DIR" /var/lib/cdnca-edge-agent \
    /var/lib/site-runtime /var/log/cdnca-edge-agent /usr/local/openresty /usr/local/share/cdnca /opt/cdnca/l4geo /usr/sbin/nginx \
    "$PACKAGE_RELEASE_ROOT" "$PACKAGING_LIBEXEC" "$HELPER_BINARY" /var/lib/cdnca-edge-agent-backups \
    /var/lib/cdnca-edge-agent-packaging /var/lib/cdnca-edge-agent-helper; do
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then continue; fi
    if resume_owned_path "$path"; then
      "$RESUME" || CONFLICT_OWN_PATHS+=("$path")
    elif ! "$RESUME" && [ "$path" = "$LEGACY_INSTALL_ROOT" ] && [ ! -L "$path" ]; then
      CONFLICT_OWN_PATHS+=("$path")
    else
      CONFLICT_FOREIGN_PATHS+=("$path")
    fi
  done
  # cdnca-openresty-native.service: a leftover would start a second OpenResty
  # on the ports the dynamic routing runtime binds.
  for unit in "$SERVICE_NAME.service" cdnca-openresty-native.service cdnca-openresty.service openresty.service nginx.service \
    cdnca-edge-agent-helper.service cdnca-edge-agent-helper.socket; do
    if [ -e "/etc/systemd/system/$unit" ] || [ -L "/etc/systemd/system/$unit" ]; then
      CONFLICT_FOREIGN_UNITS+=("/etc/systemd/system/$unit"); continue
    fi
    if ! state=$(systemctl show "$unit" --property=LoadState --value 2>/dev/null) || [ -z "$state" ]; then
      CONFLICT_UNKNOWN_UNITS+=("$unit"); continue
    fi
    [ "$state" != not-found ] || continue
    if "$RESUME" && [ "$state" = loaded ] && [[ "$unit" = "$SERVICE_NAME.service" || "$unit" = cdnca-edge-agent-helper.* ]]; then continue; fi
    case "$unit" in
      openresty.service|nginx.service) CONFLICT_FOREIGN_UNITS+=("$unit") ;;
      *) CONFLICT_OWN_UNITS+=("$unit") ;;
    esac
  done
}

conflict_any() {
  [ "${#CONFLICT_PORTS[@]}" -gt 0 ] || [ "${#CONFLICT_OWN_PATHS[@]}" -gt 0 ] ||
    [ "${#CONFLICT_FOREIGN_PATHS[@]}" -gt 0 ] || [ "${#CONFLICT_OWN_UNITS[@]}" -gt 0 ] ||
    [ "${#CONFLICT_FOREIGN_UNITS[@]}" -gt 0 ] || [ "${#CONFLICT_UNKNOWN_UNITS[@]}" -gt 0 ]
}

# Print every collected conflict, one per line with its owner, so one run
# shows the whole picture instead of failing on the first item, then what to
# check next. No cleanup is suggested: a port or path alone cannot tell
# whether an item still serves traffic or holds the only copy of something.
conflict_report() {
  local item
  conflict_any || return 0
  printf '[cdnca-edge] %s\n' "$(msg '安装冲突汇总（只读检查，未修改本机；仅凭端口/路径不能判断能否清理）：' 'install conflict summary (read-only check, this host was not modified; a port or path alone cannot tell whether it may be cleaned up):')" >&2
  for item in ${CONFLICT_PORTS[@]+"${CONFLICT_PORTS[@]}"}; do
    printf '[cdnca-edge]   %s %s\n' "$(msg '端口占用' 'port in use')" "$item" >&2
  done
  for item in ${CONFLICT_OWN_UNITS[@]+"${CONFLICT_OWN_UNITS[@]}"}; do
    printf '[cdnca-edge]   %s %s\n' "$(msg '服务 [归属：CDNCA]' 'service [owner: CDNCA]')" "$item" >&2
  done
  for item in ${CONFLICT_OWN_PATHS[@]+"${CONFLICT_OWN_PATHS[@]}"}; do
    printf '[cdnca-edge]   %s %s\n' "$(msg '路径 [归属：CDNCA]' 'path [owner: CDNCA]')" "$item" >&2
  done
  for item in ${CONFLICT_FOREIGN_UNITS[@]+"${CONFLICT_FOREIGN_UNITS[@]}"}; do
    printf '[cdnca-edge]   %s %s\n' "$(msg '服务 [归属：非 CDNCA]' 'service [owner: not CDNCA]')" "$item" >&2
  done
  for item in ${CONFLICT_FOREIGN_PATHS[@]+"${CONFLICT_FOREIGN_PATHS[@]}"}; do
    printf '[cdnca-edge]   %s %s\n' "$(msg '路径 [归属：非 CDNCA]' 'path [owner: not CDNCA]')" "$item" >&2
  done
  for item in ${CONFLICT_UNKNOWN_UNITS[@]+"${CONFLICT_UNKNOWN_UNITS[@]}"}; do
    printf '[cdnca-edge]   %s %s\n' "$(msg '服务 [归属：未能确认]' 'service [owner: unconfirmed]')" "$item" >&2
  done
  printf '[cdnca-edge]   %s\n' "$(msg '下一步核对：确认服务归属和业务影响，在线节点先排流并保留可恢复副本。' 'Next checks: verify ownership and impact. Drain traffic and keep a recoverable copy first.')" >&2
  if [ "${#CONFLICT_OWN_UNITS[@]}" -gt 0 ] || [ "${#CONFLICT_OWN_PATHS[@]}" -gt 0 ]; then
    printf '[cdnca-edge]   %s\n' "$(existing_node_help)" >&2
  fi
}

existing_node_help() {
  msg '使用可信脚本执行 install-node.sh check 自检。同一主控换机时，在节点列表选择「更多 → 重装此节点」获取重装命令，仅在空白机执行，注册成功即吊销旧证书。换主控先排流并保留可恢复副本，完整原生节点可在新主控注册命令末尾加 --reinstall。' 'Run install-node.sh check with a trusted installer. On the same controller, choose Nodes → More → Reinstall this node. Run the command only on a clean host. Enrollment revokes the old certificate. To change controllers, drain traffic and keep a recoverable copy. Append --reinstall to the new registration command on a complete native node.'
}

# A different controller must issue a separate identity. Never enroll over the
# running node or reuse its CA, packaging state, journals or routing data.
REINSTALL_TX=''
REINSTALL_SWITCH=false
REINSTALL_SOURCE=''
REINSTALL_UNITS=(cdnca-edge-agent.service cdnca-edge-agent-helper.socket cdnca-edge-agent-helper.service)

reinstall_check_host() {
  local unit file pid binary group current snapshot
  if [ "${#CONFLICT_FOREIGN_PATHS[@]}" -ne 0 ] || [ "${#CONFLICT_FOREIGN_UNITS[@]}" -ne 0 ] ||
    [ "${#CONFLICT_UNKNOWN_UNITS[@]}" -ne 0 ] || [ "${#CONFLICT_PORTS[@]}" -ne 0 ] || [ "${#CONFLICT_OWN_UNITS[@]}" -ne 3 ]; then
    conflict_report
    fail "$(msg '重装已停止，请先排流并核对端口和服务归属' 'reinstall refused: drain traffic and verify the ports and units first')"
  fi
  install_state_valid && install_state_has step=done && install_state_has step=packaged &&
    [ ! -e "$LEGACY_INSTALL_ROOT" ] && [ ! -L "$LEGACY_INSTALL_ROOT" ] || fail 'reinstall requires a complete native installation'
  current=$(install_state_value manifest_sha256)
  valid_sha256 "$current" && [ "$(readlink "$NATIVE_ROOT/current")" = "releases/$current" ] &&
    [ "$(sha256sum "$NATIVE_ROOT/current/release.manifest.json" | cut -d' ' -f1)" = "$current" ] || fail 'unrecognized native release'
  snapshot=$(ss -H -lntu) || fail 'cannot verify open ports'
  if awk '$5 ~ /:(80|443|18080|18443)$/ {busy=1} END {exit !busy}' <<<"$snapshot"; then fail 'drain the node and release its listeners before reinstall'; fi
  for unit in "${REINSTALL_UNITS[@]}"; do
    file="$SYSTEMD_PACKAGE_DIR/$unit"
    snapshot=$(systemctl show "$unit" -p DropInPaths,FragmentPath,LoadState,NeedDaemonReload --all | LC_ALL=C sort) &&
      [ "$snapshot" = "DropInPaths=
FragmentPath=$file
LoadState=loaded
NeedDaemonReload=no" ] || fail "unrecognized unit: $unit"
    systemctl is-active --quiet "$unit" || {
      # A replaced helper exits successfully and waits for socket activation.
      [ "$?" = 3 ] && [ "$unit" = cdnca-edge-agent-helper.service ] && [ -x "$HELPER_BINARY" ] ||
        fail "unrecognized or inactive unit: $unit"
      snapshot=$(systemctl show "$unit" -p ActiveState,ControlPID,ExecMainStatus,MainPID,NRestarts,Result,SubState,TriggeredBy | LC_ALL=C sort) &&
        [ "$snapshot" = 'ActiveState=inactive
ControlPID=0
ExecMainStatus=0
MainPID=0
NRestarts=0
Result=success
SubState=dead
TriggeredBy=cdnca-edge-agent-helper.socket' ] || fail "unconfirmed or busy service: $unit"
      group="/sys/fs/cgroup/system.slice/$unit"
      [ ! -e "$group" ] || grep -Fxq 'populated 0' "$group/cgroup.events" || fail "busy service: $unit"
      snapshot=$(systemctl show cdnca-edge-agent-helper.socket -p SubState --value) && [ "$snapshot" = listening ] ||
        fail 'helper socket is not listening'
      continue
    }
    case "$unit" in
      cdnca-edge-agent.service) binary=$AGENT_BINARY ;;
      cdnca-edge-agent-helper.service) binary=$HELPER_BINARY ;;
      *) continue ;;
    esac
    pid=$(systemctl show "$unit" -p MainPID --value)
    group=$(systemctl show "$unit" -p ControlGroup --value)
    [[ "$pid" =~ ^[1-9][0-9]*$ && "$group" = "/system.slice/$unit" ]] && [ "/proc/$pid/exe" -ef "$binary" ] &&
      [ "$(cat "/sys/fs/cgroup$group/cgroup.procs")" = "$pid" ] || fail "unconfirmed or busy service: $unit"
  done
  systemctl is-enabled --quiet "$SERVICE_NAME.service" && systemctl is-enabled --quiet cdnca-edge-agent-helper.socket || fail 'unexpected node startup settings'
  snapshot=$(find /var/lib/cdnca-edge-agent-helper/transactions -mindepth 1 -maxdepth 1 -print -quit) || fail 'unknown helper transaction state'
  [ -z "$snapshot" ] || fail 'pending helper transaction'
  for file in /var/lib/dynroute/{acme,shared,state} /var/lib/cdnca-edge-agent-backups/active-state; do
    [ -d "$file" ] && [ ! -L "$file" ] || fail "unrecognized node state: $file"
  done
  for file in transaction layout-migration toolset-refresh; do
    [ ! -e "/var/lib/cdnca-edge-agent-packaging/$file" ] && [ ! -L "/var/lib/cdnca-edge-agent-packaging/$file" ] || fail 'pending package transaction'
  done
}

# Each old entry stays on its own filesystem. Save the exact mapping before
# stopping the services. A failed move is reversible even halfway through.
reinstall_paths() {
  python3 -IB - "$1" "$REINSTALL_TX" "$NATIVE_ROOT" "$CONFIG_DIR" "$PACKAGE_RELEASE_ROOT" "$HELPER_BINARY" <<'PY_REINSTALL'
import json, os, stat, sys
from pathlib import Path
mode, tx, native, config, package, helper = sys.argv[1:]
tx = Path(tx)
paths = [native, config, package, helper, '/usr/libexec/cdnca-edge-agent', '/usr/share/doc/cdnca-edge-agent',
         '/var/log/cdnca-edge-agent', '/var/lib/cdnca-node-install', '/var/lib/cdnca-edge', '/var/lib/cdnca-node-monitoring',
         '/var/lib/cdnca-edge-agent', '/var/lib/cdnca-edge-agent-backups', '/var/lib/cdnca-edge-agent-packaging',
         '/var/lib/cdnca-edge-agent-helper', '/var/lib/dynroute', '/usr/lib/sysusers.d/cdnca-edge-agent.conf',
         '/usr/lib/tmpfiles.d/cdnca-edge-agent.conf', '/etc/logrotate.d/cdnca-edge-agent',
         '/usr/lib/systemd/system/cdnca-edge-agent.service', '/usr/lib/systemd/system/cdnca-edge-agent-helper.service',
         '/usr/lib/systemd/system/cdnca-edge-agent-helper.socket']
links = {'/usr/local/openresty':'runtime/openresty', '/usr/local/share/cdnca':'lua/share/cdnca', '/opt/cdnca/l4geo':'lua/l4geo'}
mounts = [line.split()[4] for line in Path('/proc/self/mountinfo').read_text().splitlines()]
plan = {}
for name in paths + list(links):
    p = Path(name)
    for parent in p.parents:
        s = parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid or s.st_mode & 0o022: sys.exit('unsafe parent: '+str(parent))
    if any(m == name or m.startswith(name+'/') for m in mounts): sys.exit('mounted node path: '+name)
    backup = p.parent / ('.'+tx.name) / p.name
    if mode == 'restore' and not os.path.lexists(backup): continue
    if mode == 'restore':
        if os.path.lexists(p): os.rename(p, backup.with_name('failed-'+p.name))
        os.rename(backup, p)
        continue
    s = p.lstat()
    if name in links:
        if os.readlink(p) != native+'/current/'+links[name]: sys.exit('unexpected native link: '+name)
    elif s.st_uid or s.st_mode & 0o022 or not (stat.S_ISDIR(s.st_mode) or (stat.S_ISREG(s.st_mode) and s.st_nlink == 1)):
        sys.exit('unsafe node path: '+name)
    plan[name] = [str(backup), s.st_dev, s.st_ino]
if mode == 'plan':
    with (tx/'paths.json').open('x') as f:
        json.dump(plan, f, indent=2); f.flush(); os.fsync(f.fileno())
elif mode == 'save':
    if json.loads((tx/'paths.json').read_text()) != plan: sys.exit('node changed during enrollment')
    for parent in {Path(entry[0]).parent for entry in plan.values()}: parent.mkdir(mode=0o700)
    for name, (backup, _, _) in plan.items():
        if os.path.lexists(backup): sys.exit('backup collision')
        os.rename(name, backup)
PY_REINSTALL
}

reinstall_check_release() {
  local old="$NATIVE_ROOT/current" old_id old_ca new_ca old_seq new_seq key unit source
  old_id=$(jq -er '.upgrade.installation_id | select(type=="string" and length>0)' "$CONFIG_FILE")
  old_ca=$(openssl x509 -in "$TLS_DIR/gateway-ca.pem" -noout -fingerprint -sha256)
  new_ca=$(openssl x509 -in "$GATEWAY_ROOT_CA_FILE" -noout -fingerprint -sha256)
  [ "$old_id" != "$UPGRADE_INSTALLATION_ID" ] && [ "$old_ca" != "$new_ca" ] ||
    fail "$(msg '同一主控或网关不能原机重签。换机请在空白机使用「重装此节点」。' 'same controller or Gateway CA: use Reinstall this node on a clean host')"
  cmp -s "$CONFIG_DIR/package-signing.pem" "$NATIVE_STAGE/upgrade/package-signing.pem" || fail 'different package signing key'
  key=$(jq -er .key_id "$NATIVE_STAGE/release.manifest.json")
  [ "$(jq -er .key_id "$old/release.manifest.json")" = "$key" ] || fail 'different native signer'
  jq -erj --arg k "$key" '.keys[] | select(.key_id==$k) | .public_key_pem' "$ARTIFACT_TRUST_FILE" >"$TEMP_DIR/old-signer.pem"
  { printf 'cdnca.native-node.release/v1\n'; cat "$old/release.manifest.json"; } >"$TEMP_DIR/old-message"
  base64 -d <"$old/release.manifest.sig" >"$TEMP_DIR/old-signature"
  "$ED25519_TOOL" verify "$TEMP_DIR/old-signer.pem" "$TEMP_DIR/old-message" "$TEMP_DIR/old-signature" || fail 'invalid existing node signature'
  (cd -P "$old" && jq -er '.files[] | "\(.sha256)  \(.path)"' release.manifest.json | sha256sum --strict --quiet -c -) || fail 'existing native files changed'
  cmp -s "$old/bin/edge-agent" "$AGENT_BINARY" && cmp -s "$old/bin/cdnca-edge-agent-helper" "$HELPER_BINARY" &&
    cmp -s "$old/upgrade/manifest" /var/lib/cdnca-edge-agent-packaging/accepted-manifest || fail 'existing package differs from native release'
  for unit in "${REINSTALL_UNITS[@]}"; do
    source=$unit
    if [ "$unit" = "$SERVICE_NAME.service" ]; then source=cdnca-edge-agent-root.service; fi
    cmp -s "$old/packaging/systemd/$source" "$SYSTEMD_PACKAGE_DIR/$unit" || fail "unit differs from native release: $unit"
  done
  old_seq=$(sed -n 's/^release_sequence=//p' "$old/upgrade/manifest")
  new_seq=$(sed -n 's/^release_sequence=//p' "$NATIVE_STAGE/upgrade/manifest")
  [[ "$old_seq" =~ ^[1-9][0-9]*$ && "$new_seq" =~ ^[1-9][0-9]*$ ]] &&
    { [ "$new_seq" -gt "$old_seq" ] || cmp -s "$old/upgrade/manifest" "$NATIVE_STAGE/upgrade/manifest"; } || fail 'package downgrade or sequence conflict'
  REINSTALL_SOURCE=$(printf '%s\n' "$old_id" "$UPGRADE_INSTALLATION_ID" "$new_ca" "$UPGRADE_TRUST_SHA256" "$NATIVE_MANIFEST_SHA" "$CONTROL_PLANE_ORIGIN" "$(sha256sum "$IDENTITY_DIR/identity.json")" | sha256sum | cut -d' ' -f1)
}

reinstall_restore() {
  local unit
  # A failed package install may have no unit files yet. In that case stop
  # returns 5. Always prove all units inactive before restoring any files.
  systemctl stop "${REINSTALL_UNITS[@]}" || [ "$?" = 5 ] || return 1
  for unit in "${REINSTALL_UNITS[@]}"; do [ "$(systemctl show "$unit" -p ActiveState --value)" = inactive ] || return 1; done
  reinstall_paths restore || return 1
  exec 8>&-
  systemctl daemon-reload && systemctl start cdnca-edge-agent-helper.socket cdnca-edge-agent-helper.service && systemctl start "$SERVICE_NAME" || return 1
  for unit in "${REINSTALL_UNITS[@]}"; do systemctl is-active --quiet "$unit" || return 1; done
  mv -T "$REINSTALL_TX/switching" "$REINSTALL_TX/rolled-back" || return 1
  warn "$(msg '已恢复原节点。核对旧主控心跳，使用原目标命令重试，不要重复签发。' 'old node restored; verify its heartbeat and retry the same target command without reissuing credentials')"
}

reinstall_node() {
  local pending lock=/var/lib/cdnca-edge-agent-packaging/transaction.lock unit
  require_commands || fail 'missing reinstall prerequisites'
  [ "$(stat -c '%u:%h:%a' "$lock")" = 0:1:600 ] && [ -f "$lock" ] && [ ! -L "$lock" ] || fail 'unsafe packaging lock'
  exec 8<>"$lock"
  flock -n 8 || fail 'another package operation is running'
  progress_stage
  TEMP_DIR=$(mktemp -d -t cdnca-edge-install.XXXXXX)
  load_console_defaults
  normalise_defaults
  check_gateway_reachable
  progress_stage
  prepare_control_plane_ca
  fetch_ed25519_tool
  install_upgrade_trust
  install_trust_material
  progress_stage
  download_agent
  preflight_native_runtime
  reinstall_check_release
  progress_stage
  pending="/var/lib/cdnca-reinstall-$REINSTALL_SOURCE"
  if [ ! -e "$pending" ]; then mkdir -m 0700 "$pending"; fi
  [ ! -L "$pending" ] && [ -d "$pending" ] && [ "$(stat -c '%u:%a' "$pending")" = 0:700 ] || fail 'unsafe pending identity directory'
  REINSTALL_TX=$(mktemp -d "$pending/cdnca-move.XXXXXXXXXXXX")
  reinstall_paths plan
  log "$(msg '重装恢复记录' 'reinstall recovery record') $REINSTALL_TX"
  progress_stage
  if [ -f "$pending/identity/identity.json" ]; then
    log "$(msg '复用本次新主控已签发的身份' 'reusing the identity issued for this transfer')"
  elif [ -d "$pending/identity.enrolling" ] && recover_registered_identity "$NATIVE_STAGE/bin/edge-agent" "$pending/identity"; then
    :
  else
    register_node
    enroll "$NATIVE_STAGE/bin/edge-agent" "$pending/identity"
  fi
  conflict_collect
  reinstall_check_host
  reinstall_check_release
  [ "$pending" = "/var/lib/cdnca-reinstall-$REINSTALL_SOURCE" ] || fail 'old identity changed during registration'
  printf '%s\n' "$UPGRADE_INSTALLATION_ID" >"$REINSTALL_TX/switching"
  sync -f "$REINSTALL_TX"
  trap 'exit 130' INT
  trap 'exit 143' TERM HUP
  REINSTALL_SWITCH=true
  systemctl stop "${REINSTALL_UNITS[@]}"
  for unit in "${REINSTALL_UNITS[@]}"; do [ "$(systemctl show "$unit" -p ActiveState --value)" = inactive ] || fail "unit did not stop: $unit"; done
  reinstall_paths save
  install_state_begin
  keep_installer_copy "${BASH_SOURCE[0]}"
  activate_native_package
  install_ed25519_tool
  install_agent_packaging
  cp -a -- "$pending/identity" "$IDENTITY_DIR"
  relabel_selinux
  start_packaging_helper
  write_config
  progress_stage
  detect_xdp
  progress_stage
  setup_service
  verify_agent_connected
  install_state_add step=done
  mv -T "$REINSTALL_TX/switching" "$REINSTALL_TX/complete"
  REINSTALL_SWITCH=false
  log "$(msg '新主控已连接，原节点备份清单' 'new controller connected; old node recovery map') $REINSTALL_TX/paths.json"
  node_install_summary
  node_next_steps
  progress_done
}

assert_blank_host() {
  [ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || fail 'native node first install requires Linux x86_64'
  case "$(preflight_os_tier node "$(preflight_os_release_value ID)" "$(preflight_os_release_value VERSION_ID)")" in
    official|compatible) ;;
    *) fail 'native node first install requires Ubuntu 26.04/24.04/22.04/20.04/18.04, Debian 10-13 or Rocky/AlmaLinux/RHEL 8/9/10' ;;
  esac
  if [ ! -d /run/systemd/system ] || ! command -v systemctl >/dev/null || ! command -v flock >/dev/null; then
    fail 'systemd and flock are required'
  fi
  local lock=/run/lock/cdnca-native-node-install.lock path
  if [ ! -e "$lock" ] && [ ! -L "$lock" ]; then (set -o noclobber; : >"$lock") || fail 'cannot create node install lock'; fi
  [ ! -L "$lock" ] && [ -f "$lock" ] && [ "$(stat -c '%u:%h:%a' "$lock")" = '0:1:600' ] || fail 'unsafe node install lock'
  exec 9>>"$lock"
  flock -n 9 || fail 'another node installation is running'
  for path in /var/lib/cdnca-reinstall-*/cdnca-move.*/switching; do
    if [ -e "$path" ] || [ -L "$path" ]; then
      fail "$(msg '上次切换中断，请先核对恢复清单' 'interrupted node switch; inspect the recovery map first') ${path%/*}/paths.json"
    fi
  done
  if "$RESUME"; then install_state_check_resumable; fi
  # Collect every conflict before refusing, so one run lists them all
  # (issue #20: reporting one path per run took five attempts).
  conflict_collect
  if "$REINSTALL"; then
    reinstall_check_host
    return
  fi
  if conflict_any; then
    conflict_report
    if "$RESUME"; then fail "$(msg '续装已停止，请核对上方冲突' 'resume refused: check the conflicts above')"; fi
    fail "$(msg '首次安装已停止，请核对上方冲突' 'first install refused: check the conflicts above')"
  fi
  for path in /opt /usr/local /usr/local/share /etc/systemd/system /opt/cdnca; do
    if [ -L "$path" ] || { [ -e "$path" ] && [ ! -d "$path" ]; }; then fail 'unsafe installation parent'; fi
  done
}

# Install record (PJ-E06). The file is created right after a passed blank host
# gate, so only a half install of this installer can carry one.
install_state_begin() {
  mkdir -m 0700 "$INSTALL_STATE_DIR"
  (set -o noclobber; printf '%s\n' "$INSTALL_STATE_SCHEMA" >"$INSTALL_STATE_FILE")
  chmod 0600 "$INSTALL_STATE_FILE"
}
# keep_installer_copy SOURCE: refresh INSTALLER_COPY from the running script
# (a regular file; `bash -s` from a pipe keeps no copy). Never fails the install.
keep_installer_copy() {
  [ -f "$1" ] && [ ! -L "$1" ] && [ -d "$INSTALL_STATE_DIR" ] || return 0
  [ "$1" -ef "$INSTALLER_COPY" ] && return 0
  install -m 0700 -- "$1" "${INSTALLER_COPY}.tmp" 2>/dev/null && mv -f -- "${INSTALLER_COPY}.tmp" "$INSTALLER_COPY" ||
    { rm -f -- "${INSTALLER_COPY}.tmp"; warn "could not keep a copy of the installer at ${INSTALLER_COPY}"; }
  return 0
}
# No record (a step run outside main) records nothing; --resume then refuses.
install_state_add() { [ ! -f "$INSTALL_STATE_FILE" ] || printf '%s\n' "$1" >>"$INSTALL_STATE_FILE"; }
install_state_has() { grep -Fxq -- "$1" "$INSTALL_STATE_FILE" 2>/dev/null; }
install_state_value() { sed -n "s/^$1=//p" "$INSTALL_STATE_FILE" 2>/dev/null | tail -n 1; }

install_state_valid() {
  [ ! -L "$INSTALL_STATE_DIR" ] && [ -f "$INSTALL_STATE_FILE" ] && [ ! -L "$INSTALL_STATE_FILE" ] &&
    [ "$(stat -c '%u:%h:%a' "$INSTALL_STATE_FILE")" = '0:1:600' ] && [ "$(head -n 1 "$INSTALL_STATE_FILE")" = "$INSTALL_STATE_SCHEMA" ]
}

install_state_unfinished_hint() {
  install_state_valid && ! install_state_has step=done || return 0
  warn "$(msg '上次节点安装未完成：处理错误后在原命令末尾加上 --resume（如有外层括号，放在右括号前）。已完成的步骤会跳过。' 'The previous installation is unfinished. Fix the error and append --resume inside the closing parenthesis of the original command. Completed steps are skipped.')"
}

install_state_check_resumable() {
  [ -f "$INSTALL_STATE_FILE" ] || fail "$(msg "无法续装：本机没有安装记录 ${INSTALL_STATE_FILE}，--resume 只用于本安装器上次未完成的安装" "cannot resume: no install record ${INSTALL_STATE_FILE} on this host; --resume only continues an unfinished installation by this installer")"
  install_state_valid || fail "unsafe or unknown install record ${INSTALL_STATE_FILE}"
  ! install_state_has step=done || fail "$(msg '本机节点已安装完成，无需续装。' 'This installation already finished. ')$(existing_node_help)"
  log "$(msg "续装上次未完成的节点安装（${INSTALL_STATE_FILE}）" "resuming the unfinished node installation (${INSTALL_STATE_FILE})")"
}

# resume_owned_path: a path the previous run of this installer may have left.
# Links must still point where activation put them; never a foreign runtime.
resume_owned_path() {
  case "$1" in
    "$LEGACY_INSTALL_ROOT"|/var/lib/site-runtime|/usr/sbin/nginx) return 1 ;;
    /usr/local/openresty) [ -L "$1" ] && [ "$(readlink "$1")" = "${NATIVE_ROOT}/current/runtime/openresty" ] ;;
    /usr/local/share/cdnca) [ -L "$1" ] && [ "$(readlink "$1")" = "${NATIVE_ROOT}/current/lua/share/cdnca" ] ;;
    /opt/cdnca/l4geo) [ -L "$1" ] && [ "$(readlink "$1")" = "${NATIVE_ROOT}/current/lua/l4geo" ] ;;
    "$HELPER_BINARY") [ -f "$1" ] && [ ! -L "$1" ] ;;
    *) [ -d "$1" ] && [ ! -L "$1" ] ;;
  esac
}

is_control_plane_url() {
  local url=$1
  case "$url" in
    "${CONTROL_PLANE_ORIGIN}"|"${CONTROL_PLANE_ORIGIN}"/*) return 0 ;;
    *) return 1 ;;
  esac
}

curl_download() {
  local url=$1
  shift
  local -a trust_args=()
  if [ -n "$CONTROL_PLANE_CA_FILE" ] && is_control_plane_url "$url"; then
    trust_args+=(--cacert "$CONTROL_PLANE_CA_FILE")
    # A customer may configure a publicly trusted certificate for the control
    # plane instead of the installer-generated root.  The pinned CA is still
    # used first, but must not replace the system trust store permanently.
    if curl --proto '=https' --proto-redir '=https' "${trust_args[@]}" "$@" "$url"; then
      return 0
    fi
  fi
  curl --proto '=https' --proto-redir '=https' "$@" "$url"
}

verify_ca_file() {
  local file=$1 expected actual
  [ -s "$file" ] || return 1
  openssl x509 -in "$file" -noout >/dev/null 2>&1 || return 1
  openssl x509 -in "$file" -noout -checkend 0 >/dev/null 2>&1 || return 1
  openssl x509 -in "$file" -noout -text 2>/dev/null | grep -Fq 'CA:TRUE' || return 1
  if [ -n "$CONTROL_PLANE_CA_SHA256" ]; then
    expected=$CONTROL_PLANE_CA_SHA256
    actual=$(sha256sum "$file" | awk '{print tolower($1)}')
    [ "$actual" = "$expected" ] || return 1
  fi
}

# --resume without CA flags (next-step list: `bash <installer> ... --resume </dev/null`): reuse the control-plane CA
# the first run verified against the copied pin and saved, so a private-CA console stays reachable. The command's
# own --control-plane-ca-file/--control-plane-ca-sha256 always win; a fresh install never trusts leftover files.
reuse_saved_control_plane_ca() {
  "$RESUME" && [ -z "$CONTROL_PLANE_CA_FILE" ] && [ -z "$CONTROL_PLANE_CA_SHA256" ] || return 0
  [ -s "${TLS_DIR}/control-plane-ca.pem" ] && [ ! -L "${TLS_DIR}/control-plane-ca.pem" ] || return 0
  # A temporary copy: install_trust_material later installs CONTROL_PLANE_CA_FILE onto the saved path (same file fails).
  [ -n "$TEMP_DIR" ] || TEMP_DIR=$(mktemp -d -t cdnca-edge-install.XXXXXX)
  install -m 0400 "${TLS_DIR}/control-plane-ca.pem" "${TEMP_DIR}/resume-control-plane-ca.pem"
  CONTROL_PLANE_CA_FILE="${TEMP_DIR}/resume-control-plane-ca.pem"
}

prepare_control_plane_ca() {
  [ "${CONTROL_PLANE%%:*}" = 'https' ] || return 0
  [ -n "$TEMP_DIR" ] || TEMP_DIR=$(mktemp -d -t cdnca-edge-install.XXXXXX)
  if [ -n "$CONTROL_PLANE_CA_FILE" ]; then
    verify_ca_file "$CONTROL_PLANE_CA_FILE" || fail 'control-plane CA file is invalid or does not match --control-plane-ca-sha256'
    return 0
  fi

  local candidate="${TEMP_DIR}/control-plane-ca.pem"
  # A publicly trusted management certificate needs no bootstrap exception.
  # For the generated self-signed certificate, the one-time insecure fetch is
  # allowed only when the copied command supplied an exact CA digest.
  if ! curl --proto '=https' --proto-redir '=https' -fL --connect-timeout 10 --max-time 60 --max-filesize 65536 --retry 1 --output "$candidate" "$CONTROL_PLANE_CA_URL" ||
    ! verify_ca_file "$candidate"; then
    if [ "$CONTROL_PLANE_CA_FALLBACK_URL" != "$CONTROL_PLANE_CA_URL" ] &&
      curl --proto '=https' --proto-redir '=https' -fL --connect-timeout 10 --max-time 60 --max-filesize 65536 --retry 1 --output "$candidate" "$CONTROL_PLANE_CA_FALLBACK_URL" &&
      verify_ca_file "$candidate"; then
      CONTROL_PLANE_CA_FILE=$candidate
      return 0
    fi
    [ -n "$CONTROL_PLANE_CA_SHA256" ] || fail 'management HTTPS uses an untrusted certificate; rerun with --control-plane-ca-sha256 from the management page'
    rm -f -- "$candidate"
    curl --proto '=https' --proto-redir '=https' --insecure -fL --connect-timeout 10 --max-time 60 --max-filesize 65536 --retry 1 --output "$candidate" "$CONTROL_PLANE_CA_URL" ||
      if [ "$CONTROL_PLANE_CA_FALLBACK_URL" != "$CONTROL_PLANE_CA_URL" ]; then
        curl --proto '=https' --proto-redir '=https' --insecure -fL --connect-timeout 10 --max-time 60 --max-filesize 65536 --retry 1 --output "$candidate" "$CONTROL_PLANE_CA_FALLBACK_URL"
      else
        return 1
      fi
    verify_ca_file "$candidate" || fail 'management CA bootstrap failed: downloaded certificate does not match the pinned SHA-256'
  fi
  CONTROL_PLANE_CA_FILE=$candidate
}

download_verified() {
  local primary=$1 fallback=$2 sums_primary=$3 sums_fallback=$4 output=$5 expected_name=$6
  local candidate sums expected actual index
  local -a artifact_urls=("$primary")
  local -a checksum_urls=("$sums_primary")
  if [ "$fallback" != "$primary" ]; then
    artifact_urls+=("$fallback")
    checksum_urls+=("$sums_fallback")
  fi
  for index in "${!artifact_urls[@]}"; do
    candidate="${TEMP_DIR}/download-candidate"
    sums="${TEMP_DIR}/download-checksums"
    rm -f -- "$candidate" "$sums"
    progress_download "$(msg 节点安装包 'node package')" curl_download "${artifact_urls[$index]}" -fL --connect-timeout 10 --max-time 300 --max-filesize 536870912 --retry 1 --output "$candidate" || continue
    if file "$candidate" | grep -Eqi 'HTML|text, Unicode|ASCII text'; then
      continue
    fi
    curl_download "${checksum_urls[$index]}" -fL --connect-timeout 10 --max-time 60 --max-filesize 65536 --retry 1 --output "$sums" || continue
    expected=$(awk -v name="$expected_name" '$2 == name || $2 == "./" name || $2 == "edge-agent.tar.gz" || $2 == "./edge-agent.tar.gz" || $2 == "cdnca-edge-agent.tar.gz" || $2 == "./cdnca-edge-agent.tar.gz" {print $1; exit}' "$sums")
    [[ "$expected" =~ ^[[:xdigit:]]{64}$ ]] || continue
    actual=$(sha256sum "$candidate" | awk '{print $1}')
    [ "$actual" = "$expected" ] || continue
    cp -- "$candidate" "$output"
    return 0
  done
  return 1
}

download_json_verified() {
  local primary=$1 fallback=$2 output=$3 expression=$4 candidate index
  local -a urls=("$primary")
  [ "$fallback" != "$primary" ] && urls+=("$fallback")
  for index in "${!urls[@]}"; do
    candidate="${TEMP_DIR}/json-candidate"
    rm -f -- "$candidate"
    curl_download "${urls[$index]}" -fL --connect-timeout 10 --max-time 60 --max-filesize 65536 --retry 1 --output "$candidate" || continue
    jq -e "$expression" "$candidate" >/dev/null 2>&1 || continue
    cp -- "$candidate" "$output"
    return 0
  done
  return 1
}

download_certificate_verified() {
  local primary=$1 fallback=$2 output=$3 candidate index
  local -a urls=("$primary")
  [ "$fallback" != "$primary" ] && urls+=("$fallback")
  for index in "${!urls[@]}"; do
    candidate="${TEMP_DIR}/certificate-candidate"
    rm -f -- "$candidate"
    curl_download "${urls[$index]}" -fL --connect-timeout 10 --max-time 60 --max-filesize 65536 --retry 1 --output "$candidate" || continue
    openssl x509 -in "$candidate" -noout >/dev/null 2>&1 || continue
    cp -- "$candidate" "$output"
    return 0
  done
  return 1
}

# A tool is usable only when its bytes match this installer's pin.
ed25519_tool_matches() {
  [ -f "$1" ] && [ ! -L "$1" ] && [ -x "$1" ] && [ "$(sha256sum "$1" | awk '{print $1}')" = "$CDNCA_ED25519_TOOL_SHA256" ]
}

resolve_ed25519_tool() {
  local candidate
  [ -z "$ED25519_TOOL" ] || return 0
  # Management side: the verified copy at the management path; node side: the
  # installed copy or the one fetched and pinned by fetch_ed25519_tool.
  for candidate in "${CDNCA_ED25519_TOOL_PATH:-}" "$ED25519_TOOL_INSTALLED" /usr/local/libexec/cdnca/cdnca-ed25519; do
    if [ -n "$candidate" ] && ed25519_tool_matches "$candidate"; then ED25519_TOOL=$candidate; return 0; fi
  done
  return 1
}

fetch_ed25519_tool() {
  local candidate url
  resolve_ed25519_tool && return 0
  [ -n "$TEMP_DIR" ] || TEMP_DIR=$(mktemp -d -t cdnca-edge-install.XXXXXX)
  candidate="${TEMP_DIR}/cdnca-ed25519"
  for url in "${AGENT_URL%/latest/*}/cdnca-ed25519" "${AGENT_FALLBACK_URL%/latest/*}/cdnca-ed25519"; do
    rm -f -- "$candidate"
    curl_download "$url" -fsSL --connect-timeout 10 --max-time 120 --max-filesize 16777216 --retry 1 --output "$candidate" || continue
    chmod 0500 "$candidate"
    if ed25519_tool_matches "$candidate"; then ED25519_TOOL=$candidate; return 0; fi
  done
  fail 'cannot download the Ed25519 tool matching this installer; copy a new install command from the management console'
}

# After activation: the fixed root-only copy that packaging lib.sh calls.
install_ed25519_tool() {
  if [ -e "$ED25519_TOOL_INSTALLED" ] || [ -L "$ED25519_TOOL_INSTALLED" ]; then
    [ "$(stat -c '%u:%a:%h' "$ED25519_TOOL_INSTALLED")" = 0:555:1 ] && ed25519_tool_matches "$ED25519_TOOL_INSTALLED" ||
      fail "existing ${ED25519_TOOL_INSTALLED} differs from the pinned Ed25519 tool; refusing to replace it"
  else
    ED25519_TOOL_INSTALLED_NOW=true
    install -m 0555 "$ED25519_TOOL" "$ED25519_TOOL_INSTALLED"
  fi
  ED25519_TOOL=$ED25519_TOOL_INSTALLED
  [ "$("$ED25519_TOOL" --version)" = 'cdnca-ed25519 1' ] || fail 'the Ed25519 tool does not run on this host'
}

verify_native_package() {
  # The verifier is shipped with this installer, never trusted from the archive.
  # Validate the complete signed inventory before creating the destination.
  resolve_ed25519_tool || fail 'the pinned Ed25519 tool is not available'
  python3 -I -B - "$1" "$2" "$3" "$ED25519_TOOL" "$CDNCA_CE_PACKAGE_SIGNER_SHA256" <<'PY_NATIVE_NODE'
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path

DOMAIN = b'cdnca.native-node.release/v1\n'
MAX_ARCHIVE, MAX_TOTAL, MAX_FILE = 512 << 20, 1 << 30, 256 << 20
MAX_MANIFEST, MAX_MEMBERS = 4 << 20, 32768
METADATA = {'release.manifest.json', 'release.manifest.sig'}
EXECUTABLES = {'bin/edge-agent', 'bin/cdnca-edge-agent-helper', 'runtime/openresty/nginx/sbin/nginx',
               'runtime/openresty/bin/openresty', 'runtime/lib/ld-musl-x86_64.so.1', 'runtime/bin/h3probe',
               'runtime/openresty/luajit/bin/luajit'}
# The signed packaging toolset and its manifest v2 inputs let the root helper
# upgrade this node in place. Scripts are executable; everything else is data.
PACKAGING_SCRIPTS = {f'packaging/scripts/{name}.sh' for name in
                     ('install', 'lib', 'preflight', 'rollback', 'uninstall', 'upgrade')}
PACKAGING_DATA = {
    'packaging/systemd/cdnca-edge-agent.service', 'packaging/systemd/cdnca-edge-agent-root.service',
    'packaging/systemd/cdnca-edge-agent-helper.service', 'packaging/systemd/cdnca-edge-agent-helper.socket',
    'packaging/sysusers/cdnca-edge-agent.conf', 'packaging/tmpfiles/cdnca-edge-agent.conf',
    'packaging/tmpfiles/cdnca-edge-agent-root.conf', 'packaging/logrotate/cdnca-edge-agent',
    'packaging/config/agent.env', 'packaging/config/config.example.json', 'packaging/README.md',
    'upgrade/manifest', 'upgrade/manifest.sig', 'upgrade/package-signing.pem', 'evidence/edge-agent.spdx.json',
}
REQUIRED_DATA = {
    'runtime/openresty/lualib/resty/ipmatcher.lua',
    'lua/share/cdnca/range/guard.lua', 'lua/share/cdnca/security/cdnca_waf.lua', 'lua/share/cdnca/security/cdnca_rule_interp.lua', 'lua/share/cdnca/security/cdnca_ua.lua', 'lua/share/cdnca/security/cdnca_banlist.lua', 'lua/share/cdnca/dynroute/cdnca_site.lua', 'lua/share/cdnca/dynroute/cdnca_site_admin.lua', 'lua/share/cdnca/dynroute/cdnca_tls.lua', 'lua/share/cdnca/dynroute/cdnca_origin.lua', 'lua/share/cdnca/dynroute/cdnca_originauth.lua', 'lua/share/cdnca/dynroute/cdnca_origintls.lua', 'lua/share/cdnca/dynroute/cdnca_cache.lua', 'lua/share/cdnca/dynroute/cdnca_filters.lua', 'lua/share/cdnca/dynroute/cdnca_limits.lua',
    'lua/share/cdnca/security/cc.lua', 'lua/share/cdnca/security/cc_adaptive.lua',
    'lua/share/cdnca/security/url_auth.lua', 'lua/share/cdnca/challenge/engine.lua',
    'lua/share/cdnca/challenge/crypto.lua', 'lua/share/cdnca/challenge/ip.lua',
    'lua/l4geo/engine.lua', 'lua/l4geo/cdnca_l4_geo.lua',
    'lua/share/cdnca/security/cdnca_iplib.lua', 'lua/l4geo/cdnca_iplib.lua',
    'lua/share/cdnca/httppolicy/engine.lua', 'lua/share/cdnca/firewallaction/engine.lua', 'lua/share/cdnca/siteaccess/engine.lua', 'lua/share/cdnca/errorpage/handler.lua', 'lua/share/cdnca/originauth/engine.lua', 'lua/share/cdnca/originauth/crypto.lua', 'lua/share/cdnca/dynroute/cdnca_dynroute.lua', 'lua/share/cdnca/sched302/cdnca_sched302.lua', 'lua/share/cdnca/dynroute/cdnca_telemetry.lua', 'lua/share/cdnca/dynroute/cdnca_webp.lua', 'lua/share/cdnca/dynroute/cdnca_rum.lua', 'lua/share/cdnca/dynroute/cdnca_rewrite.lua', 'lua/share/cdnca/dynroute/cdnca_content_block.lua', 'lua/share/cdnca/dynroute/cdnca_peer.lua', 'lua/share/cdnca/dynroute/cdnca_webp_codec.lua', 'lua/share/cdnca/dynroute/cdnca_security.lua', 'lua/share/cdnca/dynroute/cdnca_managed_waf.lua', 'lua/share/cdnca/dynroute/cdnca_rule_plan.lua', 'lua/share/cdnca/dynroute/cdnca_bot.lua',
}

def require(condition, reason):
    if not condition:
        raise ValueError(reason)

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON field')
        result[key] = value
    return result

def document(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object,
                      parse_constant=lambda _: require(False, 'nonfinite JSON number'))

def fields(value, expected):
    require(type(value) is dict and set(value) == set(expected.split()), 'unexpected schema fields')

def matches(pattern, value):
    return type(value) is str and re.fullmatch(pattern, value) is not None

def safe_path(value):
    require(matches(r'[A-Za-z0-9_+./-]{1,240}', value) and
            all(part not in ('', '.', '..') for part in value.split('/')), 'unsafe member path')
    require(value in METADATA or value in ('bin/edge-agent', 'bin/cdnca-edge-agent-helper', 'runtime/bin/h3probe') or
            value in PACKAGING_SCRIPTS or value in PACKAGING_DATA or
            any(value.startswith(prefix) for prefix in (
                'runtime/openresty/', 'runtime/lib/', 'runtime/usr/lib/',
                'lua/share/cdnca/', 'lua/l4geo/', 'evidence/')), 'unapproved member path')

def open_input(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    info = os.fstat(fd)
    if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            info.st_uid == os.geteuid() and info.st_mode & 0o022 == 0 and 0 < info.st_size <= limit):
        os.close(fd)
        raise ValueError('unsafe input file')
    return os.fdopen(fd, 'rb')

def ed25519_tool(arguments):
    result = subprocess.run([TOOL, *arguments], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=15, check=False, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
    require(result.returncode == 0, 'signature verification failed')
    return result.stdout

archive, trust_path, destination, TOOL, signer_pin = sys.argv[1:]
created = False
try:
    require(not os.path.lexists(destination), 'destination already exists')
    parent = Path(destination).parent
    require(parent.is_dir() and not parent.is_symlink(), 'unsafe destination parent')
    with open_input(trust_path, 65536) as source:
        trust = document(source.read())
    fields(trust, 'version keys')
    require(type(trust['version']) is int and trust['version'] == 1 and
            type(trust['keys']) is list and 0 < len(trust['keys']) <= 32, 'invalid trust document')
    keys = {}
    for key in trust['keys']:
        fields(key, 'key_id public_key_pem')
        require(matches(r'[A-Za-z0-9._-]{1,128}', key['key_id']) and
                key['key_id'] not in keys and type(key['public_key_pem']) is str and
                len(key['public_key_pem']) <= 4096, 'invalid trust key')
        keys[key['key_id']] = key['public_key_pem']

    # Content and bootstrap keys remain available to the Agent, never to this verifier.
    if signer_pin:
        pinned = {}
        for key_id, pem in keys.items():
            match = re.fullmatch(r'-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/=\n]+)-----END PUBLIC KEY-----\n?', pem)
            require(match, 'invalid trust key')
            public = base64.b64decode(match[1].replace('\n', ''), validate=True)
            if hashlib.sha256(key_id.encode('ascii') + b'\n' + public).hexdigest() == signer_pin:
                pinned[key_id] = pem
        keys = pinned
    require(len(keys) == 1, 'a dedicated trusted program signer is required')

    with tempfile.TemporaryDirectory(prefix='.native-verify-', dir=parent) as scratch:
        with open_input(archive, MAX_ARCHIVE) as compressed, tempfile.TemporaryFile(dir=scratch) as raw:
            decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
            total = 0
            for chunk in iter(lambda: compressed.read(65536), b''):
                require(not decoder.eof, 'trailing gzip data')
                while chunk:
                    block = decoder.decompress(chunk, 1 << 20)
                    chunk = decoder.unconsumed_tail
                    total += len(block)
                    require(total <= MAX_TOTAL, 'expanded package too large')
                    raw.write(block)
                    require(not decoder.unused_data, 'trailing gzip data')
            require(decoder.eof and total % 512 == 0, 'truncated package')
            raw.seek(0)
            members, metadata = {}, {}
            while True:
                header = raw.read(512)
                require(len(header) == 512, 'missing tar end')
                if header == bytes(512):
                    require(raw.read(512) == bytes(512), 'invalid tar end')
                    for padding in iter(lambda: raw.read(65536), b''):
                        require(not any(padding), 'trailing tar data')
                    break
                info = tarfile.TarInfo.frombuf(header, 'utf-8', 'strict')
                safe_path(info.name)
                require(info.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not info.linkname,
                        'nonregular tar member')
                require(info.name not in members and len(members) < MAX_MEMBERS, 'duplicate or excessive members')
                require(info.mode in (0o444, 0o555) and 0 <= info.size <= MAX_FILE, 'unsafe member metadata')
                if info.name in METADATA:
                    require(info.mode == 0o444 and info.size <= MAX_MANIFEST, 'invalid manifest member')
                start, digest, head, body = raw.tell(), hashlib.sha256(), b'', bytearray()
                remaining = info.size
                while remaining:
                    block = raw.read(min(65536, remaining))
                    require(block, 'truncated member')
                    digest.update(block)
                    head = (head + block)[:64]
                    if info.name in METADATA:
                        body.extend(block)
                    remaining -= len(block)
                padding = (512 - info.size % 512) % 512
                require(raw.read(padding) == bytes(padding), 'invalid member padding')
                members[info.name] = (start, info.size, info.mode, digest.hexdigest(), head)
                if info.name in METADATA:
                    metadata[info.name] = bytes(body)

            require(set(metadata) == METADATA, 'missing manifest or signature')
            manifest_bytes = metadata['release.manifest.json']
            manifest = document(manifest_bytes)
            fields(manifest, 'schema key_id version source platform runtime files')
            require(manifest['schema'] == DOMAIN.decode().strip() and manifest['key_id'] in keys,
                    'unknown schema or signing key')
            require(matches(r'(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})', manifest['version']),
                    'invalid stable version')
            fields(manifest['source'], 'commit tree')
            require(all(matches(r'[0-9a-f]{40}', value) for value in manifest['source'].values()), 'invalid source identity')
            fields(manifest['platform'], 'os arch')
            require(manifest['platform'] == {'os': 'linux', 'arch': 'amd64'}, 'unsupported platform')
            runtime = manifest['runtime']
            fields(runtime, 'openresty_version nginx_version source_sha256 patch_manifest_sha256 release_eligible')
            require(runtime['release_eligible'] is True and
                    matches(r'[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+', runtime['openresty_version']) and
                    matches(r'[0-9]+\.[0-9]+\.[0-9]+', runtime['nginx_version']) and
                    matches(r'[0-9a-f]{64}', runtime['source_sha256']) and
                    matches(r'[0-9a-f]{64}', runtime['patch_manifest_sha256']), 'runtime not release eligible')

            signature = metadata['release.manifest.sig']
            signature = base64.b64decode(signature[:-1] if signature.endswith(b'\n') else signature, validate=True)
            require(len(signature) == 64, 'invalid signature encoding')
            keyfile, sigfile, messagefile = (Path(scratch) / name for name in ('key.pem', 'signature', 'message'))
            keyfile.write_text(keys[manifest['key_id']], encoding='ascii')
            sigfile.write_bytes(signature)
            messagefile.write_bytes(DOMAIN + manifest_bytes)
            # check-public accepts only a single-block 44-byte Ed25519 SPKI.
            ed25519_tool(['check-public', str(keyfile)])
            ed25519_tool(['verify', str(keyfile), str(messagefile), str(sigfile)])

            require(type(manifest['files']) is list and 0 < len(manifest['files']) <= MAX_MEMBERS - 2, 'invalid file inventory')
            listed = set()
            for entry in manifest['files']:
                fields(entry, 'path size mode sha256')
                path = entry['path']
                safe_path(path)
                require(path not in METADATA and path not in listed and path in members, 'invalid file inventory')
                listed.add(path)
                require(type(entry['size']) is int and 0 <= entry['size'] <= MAX_FILE and
                        entry['mode'] in ('0444', '0555') and matches(r'[0-9a-f]{64}', entry['sha256']), 'invalid file metadata')
                _, size, mode, digest, head = members[path]
                require((size, mode, digest) == (entry['size'], int(entry['mode'], 8), entry['sha256']), 'file verification failed')
                if path in EXECUTABLES or head.startswith(b'\x7fELF'):
                    require(len(head) >= 64 and head[:7] == b'\x7fELF\x02\x01\x01' and
                            int.from_bytes(head[16:18], 'little') in (2, 3) and
                            int.from_bytes(head[18:20], 'little') == 62, 'invalid ELF platform')
                if path in EXECUTABLES or path in PACKAGING_SCRIPTS:
                    require(mode == 0o555, 'required executable mode')
                if path in REQUIRED_DATA or path in PACKAGING_DATA:
                    require(mode == 0o444, 'required data mode')
            require(listed == set(members) - METADATA and
                    EXECUTABLES | REQUIRED_DATA | PACKAGING_SCRIPTS | PACKAGING_DATA <= listed, 'incomplete package')
            require(members['upgrade/manifest.sig'][1] == 64, 'upgrade manifest signature size')
            offset, size = members['upgrade/package-signing.pem'][:2]
            raw.seek(offset)
            require(size <= 4096 and raw.read(size).rstrip(b'\n') == keys[manifest['key_id']].encode('ascii').rstrip(b'\n'),
                    'upgrade key differs from the trusted program signer')
            require(members['runtime/openresty/bin/openresty'][1:4] ==
                    members['runtime/openresty/nginx/sbin/nginx'][1:4], 'OpenResty aliases differ')
            require(not any('/'.join(path.split('/')[:index]) in listed for path in listed
                            for index in range(1, len(path.split('/')))), 'file and directory collision')

            os.mkdir(destination, 0o700)
            created = True
            for path, (offset, size, mode, digest, _) in members.items():
                output = Path(destination) / path
                output.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, 'wb') as target:
                    raw.seek(offset)
                    remaining, actual = size, hashlib.sha256()
                    while remaining:
                        block = raw.read(min(65536, remaining))
                        require(block, 'staged member truncated')
                        target.write(block)
                        actual.update(block)
                        remaining -= len(block)
                    require(actual.hexdigest() == digest, 'staged member changed')
                    target.flush()
                    os.fchmod(target.fileno(), mode)
                    os.fsync(target.fileno())
            # umask does not affect the signed file modes; directories are readable
            # by the dedicated runtime service once the private stage is published.
            for directory, _, _ in os.walk(destination, topdown=False):
                os.chmod(directory, 0o755)
                fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
    # The WAF/CC assets' digests come from the verified signed inventory: the
    # installer writes them into security_runtime (the Agent re-hashes them).
    signed = {entry['path']: entry['sha256'] for entry in manifest['files']}
    print(json.dumps({'manifest_sha256': hashlib.sha256(manifest_bytes).hexdigest(),
                      'version': manifest['version'], 'openresty_version': runtime['openresty_version'],
                      'nginx_version': runtime['nginx_version'], 'source': manifest['source'],
                      'security_assets': {name: signed[f'lua/share/cdnca/security/{file}.lua'] for name, file in
                                          (('waf', 'cdnca_waf'), ('cc', 'cc'), ('adaptive', 'cc_adaptive'))}}))
except Exception:
    if created:
        shutil.rmtree(destination)
    print('native package rejected: signature, inventory, platform or safe extraction check failed', file=sys.stderr)
    sys.exit(1)
PY_NATIVE_NODE
}

download_agent() {
  [ -n "$TEMP_DIR" ] || TEMP_DIR=$(mktemp -d -t cdnca-edge-install.XXXXXX)
  local archive="${TEMP_DIR}/edge-agent.tar.gz"
  log 'downloading signed native node release'
  download_verified "$AGENT_URL" "$AGENT_FALLBACK_URL" "$AGENT_SHA256_URL" "$AGENT_SHA256_FALLBACK_URL" \
    "$archive" 'cdnca-edge-agent.tar.gz' || fail 'unable to download a valid native node release'
  # Stage on the final filesystem without exposing a current or global alias.
  NATIVE_STAGE_PARENT=$(mktemp -d /opt/.cdnca-native-node-stage.XXXXXX)
  NATIVE_STAGE="${NATIVE_STAGE_PARENT}/release"
  verify_native_package "$archive" "$ARTIFACT_TRUST_FILE" "$NATIVE_STAGE" >"${TEMP_DIR}/native-facts.json" ||
    fail 'native node signature or package validation failed; enrollment was not attempted'
  NATIVE_MANIFEST_SHA=$(jq -er .manifest_sha256 "${TEMP_DIR}/native-facts.json")
  NATIVE_VERSION=$(jq -er .version "${TEMP_DIR}/native-facts.json")
  PROGRESS_VERSION=$NATIVE_VERSION
  progress_line "$(msg 安装版本 'Installing version') ${NATIVE_VERSION}"
  OPENRESTY_VERSION=$(jq -er .openresty_version "${TEMP_DIR}/native-facts.json")
  NATIVE_SECURITY_ASSETS=$(jq -ec '.security_assets | select((keys == ["adaptive", "cc", "waf"]) and
    all(.[]; type == "string" and test("^[0-9a-f]{64}$")))' "${TEMP_DIR}/native-facts.json") ||
    fail 'signed native package does not inventory the WAF/CC assets'
}

# Node signer trust (签名密钥泄露吊销·节点侧): the control plane publishes the
# offline-signed cdnca.edge-signer-trust/v1 document next to artifacts.json.
# Nothing in it is used before its offline root signature verifies (Codex
# 10-26 P2) against the pin the installing control plane put in the upgrade
# trust document (signer_trust_root), which the copied command pins by SHA-256;
# the check runs the pinned Ed25519 tool. A document that does not verify, or
# a control plane without the pin, stops the install before artifacts.json or
# the installation-ban gate read anything from it. Missing document = nothing
# revoked.
SIGNER_TRUST_ROOT=''
SIGNER_TRUST_DOCUMENT=''
fetch_signer_trust() {
  local url="${ARTIFACT_TRUST_URL%/*}/signer-trust.json" signed="${TEMP_DIR}/signer-trust.json"
  local document="${TEMP_DIR}/signer-trust.document.json"
  rm -f -- "$signed" "$document"
  SIGNER_TRUST_DOCUMENT=''
  if ! curl_download "$url" -fL --connect-timeout 10 --max-time 60 --max-filesize 300000 --retry 1 --output "$signed" 2>/dev/null; then
    rm -f -- "$signed"
    return 0
  fi
  [ -n "$SIGNER_TRUST_ROOT" ] || fail "the control plane publishes a node signer trust document but its install did not pin the offline root (--signer-revocation-offline-root-*); the document cannot be verified, so the install stops. Reinstall the control plane with the three --signer-revocation-offline-root-* flags (docs/runbooks/release-1.0.35.md 3.3), then copy a new node install command"
  resolve_ed25519_tool || fail 'the pinned Ed25519 tool is not available'
  verify_signer_trust "$signed" "$SIGNER_TRUST_ROOT" "$ED25519_TOOL" >"$document" ||
    fail "the node signer trust document at ${url} does not verify against the pinned offline root ($(jq -r '.key_id + " generation " + (.generation | tostring)' <<<"$SIGNER_TRUST_ROOT")); artifacts.json was not changed. Check that the license service publishes a document signed by this offline root, or that nothing between this host and the control plane alters it"
  rm -f -- "$signed"
  SIGNER_TRUST_DOCUMENT=$document
}

# verify_signer_trust SIGNED PIN TOOL: prints the verified document. The
# signature covers the canonical envelope, which binds the SHA-256 of the
# canonical document bytes (libs/entitlement/edgesignertrust Sign/Verify); the
# wire bytes are {"document":<canonical document>,"envelope":<canonical
# envelope>,"signature":"…"}, so the digest is taken over exactly those bytes.
verify_signer_trust() {
  python3 - "$1" "$2" "$3" <<'PY_SIGNER_TRUST'
import base64, hashlib, json, re, subprocess, sys, tempfile
from pathlib import Path

SPKI = bytes.fromhex('302a300506032b6570032100')
KEY_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}')

def require(condition):
    if not condition:
        raise ValueError

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result

def strict(data):
    return json.loads(data.decode('utf-8'), object_pairs_hook=unique, parse_constant=lambda _: require(False))

def b64url(value, size):
    require(type(value) is str and re.fullmatch(r'[A-Za-z0-9_-]+', value))
    decoded = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
    require(len(decoded) == size and base64.urlsafe_b64encode(decoded).rstrip(b'=').decode('ascii') == value)
    return decoded

def canonical_time(value):
    return type(value) is str and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', value)

try:
    raw = Path(sys.argv[1]).read_bytes()
    require(0 < len(raw) <= (256 << 10) + 4096)
    pin, tool = json.loads(sys.argv[2]), sys.argv[3]
    signed = strict(raw)
    require(type(signed) is dict and list(signed) == ['document', 'envelope', 'signature'])
    envelope = signed['envelope']
    require(type(envelope) is dict and list(envelope) == ['schema', 'algorithm', 'authority_kind', 'authority_key_id',
                                                          'authority_key_generation', 'document_sha256'])
    require(envelope['schema'] == 'cdnca.edge-signer-trust-envelope/v1' and envelope['algorithm'] == 'Ed25519' and
            envelope['authority_kind'] == 'offline_root')
    require(type(envelope['authority_key_id']) is str and envelope['authority_key_id'] == pin['key_id'] and
            type(envelope['authority_key_generation']) is int and envelope['authority_key_generation'] == pin['generation'])
    digest, signature = b64url(envelope['document_sha256'], 32), b64url(signed['signature'], 64)
    envelope_bytes = json.dumps(envelope, separators=(',', ':')).encode('ascii')
    prefix = b'{"document":'
    suffix = b',"envelope":' + envelope_bytes + b',"signature":"' + signed['signature'].encode('ascii') + b'"}'
    require(raw.startswith(prefix) and raw.endswith(suffix) and len(raw) > len(prefix) + len(suffix))
    document_bytes = raw[len(prefix):len(raw) - len(suffix)]
    require(hashlib.sha256(document_bytes).digest() == digest)
    with tempfile.TemporaryDirectory() as scratch:
        key, message, sig = (Path(scratch) / name for name in ('key.pem', 'message', 'signature'))
        key.write_text('-----BEGIN PUBLIC KEY-----\n' + base64.b64encode(SPKI + b64url(pin['public_key'], 32)).decode('ascii') +
                       '\n-----END PUBLIC KEY-----\n', encoding='ascii')
        message.write_bytes(envelope_bytes)
        sig.write_bytes(signature)
        for arguments in (['check-public', str(key)], ['verify', str(key), str(message), str(sig)]):
            result = subprocess.run([tool, *arguments], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
                                    check=False, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
            require(result.returncode == 0)
    document = strict(document_bytes)
    require(type(document) is dict and list(document) == ['schema', 'revision', 'issued_at', 'trusted_keys', 'revoked_keys'])
    require(document['schema'] == 'cdnca.edge-signer-trust/v1' and type(document['revision']) is int and
            0 < document['revision'] <= 1 << 53 and canonical_time(document['issued_at']))
    trusted, revoked = document['trusted_keys'], document['revoked_keys']
    require(type(trusted) is list and len(trusted) <= 64 and type(revoked) is list and len(revoked) <= 256)
    for entry in trusted:
        require(type(entry) is dict and list(entry) in (['key_id', 'public_key_pem'], ['key_id', 'public_key_pem', 'usage']))
        require(type(entry['key_id']) is str and KEY_ID.fullmatch(entry['key_id']) and type(entry['public_key_pem']) is str and
                entry.get('usage', 'installation-ban') == 'installation-ban')
    for entry in revoked:
        require(type(entry) is dict and list(entry) in (['key_id', 'revoked_at', 'reason'],
                                                        ['key_id', 'public_key_sha256', 'revoked_at', 'reason']))
        require(type(entry['key_id']) is str and KEY_ID.fullmatch(entry['key_id']) and canonical_time(entry['revoked_at']) and
                (type(entry.get('public_key_sha256', '0' * 64)) is str and re.fullmatch(r'[0-9a-f]{64}', entry.get('public_key_sha256', '0' * 64))))
    sys.stdout.write(json.dumps(document, separators=(',', ':')))
except Exception:
    print('node signer trust document rejected: offline root signature, envelope or document check failed', file=sys.stderr)
    sys.exit(1)
PY_SIGNER_TRUST
}

# artifacts.json is served unsigned and the control plane rewrites it at run
# time (edgesignertrust.PublishDownloads: drops revoked keys, adds usage=""
# trusted keys), so it cannot be pinned by digest. Instead every key in it must
# be one the installing control plane pinned (upgrade trust artifact_trust,
# authenticated by the copied SHA-256) or an artifact key of the signer trust
# document verified against the offline root. Matching is by key ID and
# SHA-256 of the PKIX public key. Revocation and rotation keep working; a key
# added by anything else stops the install before the package is verified.
ARTIFACT_TRUST_PIN=''
require_pinned_artifact_trust() {
  local unknown
  [ -n "$ARTIFACT_TRUST_PIN" ] && [ -f "$ARTIFACT_TRUST_PIN" ] || fail 'node upgrade trust carries no artifact key pin'
  unknown=$(python3 - "$1" "$ARTIFACT_TRUST_PIN" "$SIGNER_TRUST_DOCUMENT" <<'PY_ARTIFACT_PIN'
import base64, hashlib, json, re, sys
from pathlib import Path

def identity(entry):
    match = re.fullmatch(r'-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/=\n]+)-----END PUBLIC KEY-----\n?', entry['public_key_pem'])
    return entry['key_id'], hashlib.sha256(base64.b64decode(match[1].replace('\n', ''), validate=True)).hexdigest()

try:
    allowed = {identity(entry) for entry in json.loads(Path(sys.argv[2]).read_text())['keys']}
    if sys.argv[3]:
        allowed |= {identity(entry) for entry in json.loads(Path(sys.argv[3]).read_text())['trusted_keys']
                    if entry.get('usage', '') == ''}
    unknown = [entry['key_id'] for entry in json.loads(Path(sys.argv[1]).read_text())['keys'] if identity(entry) not in allowed]
except Exception:
    unknown = ['<unreadable>']
if unknown:
    print(' '.join(key_id if type(key_id) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}', key_id) else '<invalid>'
                   for key_id in unknown))
    sys.exit(1)
PY_ARTIFACT_PIN
  ) || fail "artifacts.json carries artifact keys (${unknown}) that neither the pinned upgrade trust nor the offline-root-verified signer trust document authorizes; the install stops before the package is verified. Check that nothing between this host and the control plane alters it, then copy a new install command from the management console"
}

# Drops every artifact key the verified document revokes (by key ID or SHA-256
# of the PKIX public key) before the node package is verified. Only removal:
# the document does not add artifact trust here.
apply_signer_revocations() {
  local trust=$1 document=$SIGNER_TRUST_DOCUMENT
  local revoked_ids revoked_prints entry key_id fingerprint keep='[]' removed=''
  [ -n "$document" ] || return 0
  revoked_ids=$(jq -c '[.revoked_keys[].key_id]' "$document")
  revoked_prints=$(jq -c '[.revoked_keys[] | .public_key_sha256 // empty]' "$document")
  while IFS= read -r entry; do
    key_id=$(jq -r .key_id <<<"$entry")
    fingerprint=$(jq -r .public_key_pem <<<"$entry" | openssl pkey -pubin -outform DER 2>/dev/null | sha256sum | awk '{print $1}')
    if jq -e --arg id "$key_id" --arg fp "$fingerprint" --argjson ids "$revoked_ids" --argjson fps "$revoked_prints" \
      '($ids | index($id)) != null or ($fps | index($fp)) != null' <<<'null' >/dev/null; then
      removed="${removed} ${key_id}"
      continue
    fi
    keep=$(jq -c --argjson entry "$entry" '. + [$entry]' <<<"$keep")
  done < <(jq -c '.keys[]' "$trust")
  [ -n "$removed" ] || return 0
  [ "$(jq 'length' <<<"$keep")" -gt 0 ] || fail 'every artifact trust key is revoked; refresh the control plane trust first'
  log "artifact keys revoked by the node signer trust document:${removed}"
  chmod 0600 "$trust"
  jq -n --argjson keys "$keep" '{version:1,keys:$keys}' >"${trust}.revoked"
  mv -f -- "${trust}.revoked" "$trust"
  chmod 0400 "$trust"
}

install_trust_material() {
  [ -n "$TEMP_DIR" ] || TEMP_DIR=$(mktemp -d -t cdnca-edge-install.XXXXXX)
  local trust="${TEMP_DIR}/artifacts.json" gateway_ca="${TEMP_DIR}/gateway-ca.pem"
  if [ -z "$CDNCA_CE_PACKAGE_SIGNER_SHA256" ] && [ "$ARTIFACT_TRUST_FILE" = "${TRUST_DIR}/artifacts.json" ]; then
    fail 'use the release installer or supply a dedicated local program trust file'
  fi
  if [ -f "$ARTIFACT_TRUST_FILE" ] && [ ! -L "$ARTIFACT_TRUST_FILE" ] &&
    { ! "$REINSTALL" || [ "$ARTIFACT_TRUST_FILE" != "${TRUST_DIR}/artifacts.json" ]; }; then
    install -m 0400 "$ARTIFACT_TRUST_FILE" "$trust"
  elif [ "$ARTIFACT_TRUST_FILE" = "${TRUST_DIR}/artifacts.json" ]; then
    log 'downloading edge artifact trust document'
    download_json_verified "$ARTIFACT_TRUST_URL" "$ARTIFACT_TRUST_FALLBACK_URL" "$trust" \
      '.version == 1 and (.keys | type == "array" and length > 0)' || fail 'unable to download a valid edge artifact trust document'
  else
    fail 'external artifact trust document is missing or unsafe'
  fi
  ARTIFACT_TRUST_FILE=$trust
  chmod 0400 "$ARTIFACT_TRUST_FILE"
  jq -e '.version == 1 and (.keys | type == "array" and length > 0)' "$ARTIFACT_TRUST_FILE" >/dev/null || fail 'artifact trust document is invalid'
  fetch_signer_trust
  require_pinned_artifact_trust "$ARTIFACT_TRUST_FILE"
  apply_signer_revocations "$ARTIFACT_TRUST_FILE"
  if [ -n "$GATEWAY_ROOT_CA_FILE" ]; then
    [ -f "$GATEWAY_ROOT_CA_FILE" ] && [ ! -L "$GATEWAY_ROOT_CA_FILE" ] || fail 'Gateway CA file is missing or unsafe'
    install -m 0400 "$GATEWAY_ROOT_CA_FILE" "$gateway_ca"
  else
    log 'downloading Gateway CA certificate'
    download_certificate_verified "$GATEWAY_ROOT_CA_URL" "$GATEWAY_ROOT_CA_FALLBACK_URL" "$gateway_ca" || fail 'unable to download a valid Gateway CA; pass --gateway-root-ca-file or --gateway-root-ca-url'
  fi
  GATEWAY_ROOT_CA_FILE=$gateway_ca
  chmod 0400 "$GATEWAY_ROOT_CA_FILE"
  openssl x509 -in "$GATEWAY_ROOT_CA_FILE" -noout >/dev/null 2>&1 || fail 'Gateway CA file is not a PEM certificate'
  openssl x509 -in "$GATEWAY_ROOT_CA_FILE" -noout -checkend 0 >/dev/null 2>&1 || fail 'Gateway CA is expired'
  openssl x509 -in "$GATEWAY_ROOT_CA_FILE" -noout -text 2>/dev/null | grep -Fq 'CA:TRUE' || fail 'Gateway CA lacks CA constraints'
}

download_pinned() {
  local primary=$1 fallback=$2 expected=$3 output=$4 candidate index
  local -a urls=("$primary")
  [ "$fallback" != "$primary" ] && urls+=("$fallback")
  for index in "${!urls[@]}"; do
    candidate="${TEMP_DIR}/pinned-candidate"
    rm -f -- "$candidate"
    curl_download "${urls[$index]}" -fL --connect-timeout 10 --max-time 60 --max-filesize 65536 --retry 1 --output "$candidate" || continue
    [ "$(sha256sum "$candidate" | awk '{print tolower($1)}')" = "$expected" ] || continue
    cp -- "$candidate" "$output"
    return 0
  done
  return 1
}

# Validate cdnca.edge-upgrade-trust/v1 exactly and split it into the Agent's
# execution trust stores and the artifact key pin (require_pinned_artifact_trust). The document is authenticated by the copied pin; the
# download root is the single system anchor that verifies the live endpoint.
split_upgrade_trust() {
  python3 - "$1" "$2" <<'PY_UPGRADE_TRUST'
import base64, ipaddress, json, re, sys, uuid
from pathlib import Path

SPKI = bytes.fromhex('302a300506032b6570032100')

def require(condition):
    if not condition:
        raise ValueError

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result

def store(value):
    require(type(value) is dict and set(value) == {'version', 'keys'} and value['version'] == 1 and
            type(value['version']) is int and type(value['keys']) is list and 0 < len(value['keys']) <= 8)
    seen = set()
    for key in value['keys']:
        require(type(key) is dict and set(key) == {'key_id', 'public_key_pem'})
        require(type(key['key_id']) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', key['key_id']) and key['key_id'] not in seen)
        seen.add(key['key_id'])
        match = re.fullmatch(r'-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/]{59}=)\n-----END PUBLIC KEY-----\n', key['public_key_pem'] if type(key['public_key_pem']) is str else '')
        require(match)
        der = base64.b64decode(match[1], validate=True)
        require(len(der) == 44 and der[:12] == SPKI)
    return value

# artifact_trust: the artifacts.json keys of this control plane at install time
# (package keys plus its publisher key), any PKIX public key type.
def artifact_pin(value):
    require(type(value) is dict and set(value) == {'version', 'keys'} and type(value['version']) is int and
            value['version'] == 1 and type(value['keys']) is list and 0 < len(value['keys']) <= 64)
    seen = set()
    for key in value['keys']:
        require(type(key) is dict and set(key) == {'key_id', 'public_key_pem'})
        require(type(key['key_id']) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}', key['key_id']) and key['key_id'] not in seen)
        seen.add(key['key_id'])
        match = re.fullmatch(r'-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+/=\n]+)-----END PUBLIC KEY-----\n?', key['public_key_pem'] if type(key['public_key_pem']) is str else '')
        require(match)
        base64.b64decode(match[1].replace('\n', ''), validate=True)
    return value

def host(value, addresses):
    require(type(value) is str and value == value.lower() and 'xn--' not in value and len(value) <= 253)
    try:
        literal = ipaddress.ip_address(value)
    except ValueError:
        literal = None
    if literal is not None:
        # IP literal control plane: the host pins exactly its own address.
        require(str(literal) == value and addresses == [value])
        return value
    labels = value.split('.')
    require(len(labels) >= 2 and all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels))
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError

try:
    raw = Path(sys.argv[1]).read_bytes()
    document = json.loads(raw.decode('utf-8'), object_pairs_hook=unique, parse_constant=lambda _: require(False))
    base = {'schema', 'installation_id', 'control_execution', 'edge_execution', 'download', 'artifact_trust'}
    require(type(document) is dict and set(document) in (base, base | {'signer_trust_root'}))
    # The signer revocation offline root pin of this control plane (verifies
    # signer-trust.json, fetch_signer_trust); absent when it was installed without one.
    root = document.get('signer_trust_root')
    if root is not None:
        require(type(root) is dict and set(root) == {'key_id', 'generation', 'public_key'} and
                type(root['key_id']) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:-]{0,127}', root['key_id']) and
                type(root['generation']) is int and 0 < root['generation'] < 1 << 63 and
                type(root['public_key']) is str and re.fullmatch(r'[A-Za-z0-9_-]{43}', root['public_key']) and
                len(base64.urlsafe_b64decode(root['public_key'] + '=')) == 32)
    require(document['schema'] == 'cdnca.edge-upgrade-trust/v1')
    installation = document['installation_id']
    require(type(installation) is str and installation != str(uuid.UUID(int=0)) and str(uuid.UUID(installation)) == installation)
    control, edge = store(document['control_execution']), store(document['edge_execution'])
    artifacts = artifact_pin(document['artifact_trust'])
    control_keys = {key['public_key_pem'] for key in control['keys']}
    require(not control_keys & {key['public_key_pem'] for key in edge['keys']})
    download = document['download']
    require(type(download) is dict and set(download) == {'host', 'port', 'addresses', 'root_ca'})
    # "system": a public WebPKI certificate; otherwise exactly one PEM
    # certificate (the control plane's private root CA).
    root_ca = download['root_ca']
    require(root_ca == 'system' or (type(root_ca) is str and len(root_ca) <= 16384 and
        re.fullmatch(r'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n', root_ca)))
    require(type(download['port']) is int and 1 <= download['port'] <= 65535)
    addresses = download['addresses']
    require(type(addresses) is list and 0 < len(addresses) <= 16)
    seen = set()
    for address in addresses:
        require(type(address) is str and '%' not in address)
        parsed = ipaddress.ip_address(address)
        require(str(parsed) == address and not parsed.is_unspecified and not parsed.is_multicast)
        canonical = parsed.ipv4_mapped or parsed if parsed.version == 6 else parsed
        require(canonical not in seen)
        seen.add(canonical)
    download_host = host(download['host'], addresses)
    output = Path(sys.argv[2])
    for name, value in (('control-execution.json', control), ('edge-execution.json', edge), ('artifact-trust.json', artifacts)):
        (output / name).write_text(json.dumps(value, separators=(',', ':')), encoding='ascii')
    if root_ca != 'system':
        (output / 'download-ca.pem').write_text(root_ca, encoding='ascii')
    print(json.dumps({'installation_id': installation, 'host': download_host,
                      'port': download['port'], 'addresses': addresses, 'private_root': root_ca != 'system',
                      'signer_trust_root': root}))
except Exception:
    print('upgrade trust document rejected: schema, key, installation or download policy check failed', file=sys.stderr)
    sys.exit(1)
PY_UPGRADE_TRUST
}

# Pin the one system root that verifies the live download endpoint through the
# published addresses (the Agent limits this file to 64 KiB, so the full bundle
# cannot be copied). A future change of issuing root requires reinstalling.
select_download_root() {
  local host=$1 port=$2 addresses=$3 output=$4 bundle=/etc/ssl/certs/ca-certificates.crt
  # RHEL family keeps the system bundle under /etc/pki (ca-certificates package).
  [ -f "$bundle" ] || bundle=/etc/pki/tls/certs/ca-bundle.crt
  python3 - "$host" "$port" "$addresses" "$output" "$bundle" <<'PY_DOWNLOAD_ROOT'
import json, os, re, subprocess, sys, tempfile
from pathlib import Path

host, port, addresses, output, bundle = sys.argv[1], sys.argv[2], json.loads(sys.argv[3]), Path(sys.argv[4]), Path(sys.argv[5])
PEM = re.compile(rb'-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n')

def run(arguments, data=None):
    environment = dict(os.environ, SSL_CERT_DIR='/nonexistent', SSL_CERT_FILE='/nonexistent')
    try:
        return subprocess.run(arguments, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20, check=False,
                              env=environment)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(arguments, 124, b'', b'')

try:
    roots = PEM.findall(bundle.read_bytes())
    if not roots:
        raise ValueError
    # Only the candidate root may verify: -no-CApath is 1.1.0+, -no-CAstore 3.0+;
    # SSL_CERT_DIR/FILE (below) also empty the default store on OpenSSL 1.0.2.
    version = re.match(rb'OpenSSL ([0-9]+)\.([0-9]+)', run(['openssl', 'version']).stdout)
    version = tuple(int(part) for part in version.groups()) if version else (0, 0)
    ISOLATED = (['-no-CApath'] if version >= (1, 1) else []) + (['-no-CAstore'] if version >= (3, 0) else [])
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        for address in addresses:
            target = f'[{address}]:{port}' if ':' in address else f'{address}:{port}'
            shown = run(['openssl', 's_client', '-connect', target, '-servername', host, '-showcerts'], b'')
            chain = PEM.findall(shown.stdout)
            if not chain:
                continue
            (scratch / 'leaf.pem').write_bytes(chain[0])
            (scratch / 'untrusted.pem').write_bytes(b''.join(chain[1:]) or chain[0])
            for root in roots:
                (scratch / 'root.pem').write_bytes(root)
                verified = run(['openssl', 'verify', *ISOLATED, '-CAfile', str(scratch / 'root.pem'),
                                '-untrusted', str(scratch / 'untrusted.pem'), '-purpose', 'sslserver',
                                '-verify_hostname', host, str(scratch / 'leaf.pem')])
                if verified.returncode == 0:
                    output.write_bytes(root)
                    sys.exit(0)
    raise ValueError
except SystemExit:
    raise
except Exception:
    print('upgrade download endpoint is not verified by a system root certificate', file=sys.stderr)
    sys.exit(1)
PY_DOWNLOAD_ROOT
}

install_upgrade_trust() {
  [ -n "$TEMP_DIR" ] || TEMP_DIR=$(mktemp -d -t cdnca-edge-install.XXXXXX)
  local document="${TEMP_DIR}/upgrade-trust.json" facts
  mkdir -m 0700 "${TEMP_DIR}/upgrade-trust"
  log 'downloading pinned node upgrade trust'
  download_pinned "$UPGRADE_TRUST_URL" "$UPGRADE_TRUST_FALLBACK_URL" "$UPGRADE_TRUST_SHA256" "$document" ||
    fail 'node upgrade trust is unavailable or does not match --upgrade-trust-sha256; copy a new install command from the management console'
  facts=$(split_upgrade_trust "$document" "${TEMP_DIR}/upgrade-trust") || fail 'node upgrade trust document is invalid'
  UPGRADE_INSTALLATION_ID=$(jq -er .installation_id <<<"$facts")
  UPGRADE_DOWNLOAD_HOST=$(jq -er .host <<<"$facts")
  UPGRADE_DOWNLOAD_PORT=$(jq -er .port <<<"$facts")
  UPGRADE_DOWNLOAD_ADDRESSES=$(jq -c .addresses <<<"$facts")
  SIGNER_TRUST_ROOT=$(jq -c '.signer_trust_root // empty' <<<"$facts")
  ARTIFACT_TRUST_PIN="${TEMP_DIR}/upgrade-trust/artifact-trust.json"
  if [ "$(jq -r .private_root <<<"$facts")" = true ]; then
    # The pinned document carries the control plane's private root CA.
    openssl x509 -in "${TEMP_DIR}/upgrade-trust/download-ca.pem" -noout -checkend 0 >/dev/null 2>&1 &&
      openssl x509 -in "${TEMP_DIR}/upgrade-trust/download-ca.pem" -noout -text 2>/dev/null | grep -Fq 'CA:TRUE' ||
      fail 'node upgrade download root CA is invalid or expired'
  else
    select_download_root "$UPGRADE_DOWNLOAD_HOST" "$UPGRADE_DOWNLOAD_PORT" "$UPGRADE_DOWNLOAD_ADDRESSES" \
      "${TEMP_DIR}/upgrade-trust/download-ca.pem" || fail "node upgrade download endpoint ${UPGRADE_DOWNLOAD_HOST} cannot be verified"
  fi
  chmod 0400 "${TEMP_DIR}/upgrade-trust/"*
}

preflight_native_runtime() {
  local loader="${NATIVE_STAGE}/runtime/lib/ld-musl-x86_64.so.1"
  local nginx="${NATIVE_STAGE}/runtime/openresty/nginx/sbin/nginx"
  local libs="${NATIVE_STAGE}/runtime/openresty/luajit/lib:${NATIVE_STAGE}/runtime/openresty/openssl3/lib:${NATIVE_STAGE}/runtime/openresty/pcre2/lib:${NATIVE_STAGE}/runtime/lib:${NATIVE_STAGE}/runtime/usr/lib"
  local probe="${TEMP_DIR}/runtime-preflight" output flag source probe_uid probe_gid probe_group
  # Debian/Ubuntu name GID 65534 nogroup; RHEL 9/10 name it nobody.
  probe_uid=$(id -u nobody 2>/dev/null) || fail 'native syntax probe requires nobody with UID/GID 65534'
  probe_gid=$(id -g nobody 2>/dev/null) || fail 'native syntax probe requires nobody with UID/GID 65534'
  probe_group=$(getent group 65534) || fail 'native syntax probe requires nobody with UID/GID 65534'
  [[ "$probe_uid" = 65534 && "$probe_gid" = 65534 && ( "$probe_group" = nogroup:* || "$probe_group" = nobody:* ) ]] &&
    [ "$(printf '%s\n' "$probe_group" | cut -d: -f3)" = 65534 ] ||
    fail 'native syntax probe requires nobody with UID/GID 65534'
  probe_group=${probe_group%%:*}
  mkdir -m 0700 "$probe" "$probe/logs"
  output=$(timeout 20 "$loader" --library-path "$libs" "$nginx" -V 2>&1) || fail 'native runtime version preflight failed; enrollment was not attempted'
  printf '%s\n' "$output" | grep -Fxq "nginx version: openresty/${OPENRESTY_VERSION}" || fail 'native runtime version differs from signed manifest'
  for flag in --with-stream_realip_module --with-http_v2_module --with-http_v3_module --with-http_ssl_module --with-stream --with-stream_ssl_module --with-stream_ssl_preread_module; do
    printf '%s\n' "$output" | grep -Eq -- "(^|[[:space:]])${flag}([[:space:]]|$)" || fail "native runtime required module missing: ${flag}"
  done
  # This disposable syntax probe is not a managed site configuration. No
  # current link, listener, or persistent empty configuration is fabricated.
  cat >"${probe}/nginx.conf" <<EOF
user nobody ${probe_group};
worker_processes 1;
pid ${probe}/nginx.pid;
error_log stderr;
events { worker_connections 64; }
http {
  lua_package_path '${NATIVE_STAGE}/runtime/openresty/lualib/?.lua;${NATIVE_STAGE}/runtime/openresty/lualib/?/init.lua;;';
  lua_package_cpath '${NATIVE_STAGE}/runtime/openresty/lualib/?.so;;';
}
stream { }
EOF
  timeout 30 "$loader" --library-path "$libs" "$nginx" -t -p "${probe}/" -c "${probe}/nginx.conf" >"${probe}/result" 2>&1 ||
    fail "native runtime configuration preflight failed; enrollment was not attempted; $(progress_keep_output "${probe}/result" 'openresty -t')"
  # The Agent declares HTTP_3 only after the same self-test (openresty.http3_probe).
  timeout 20 "${NATIVE_STAGE}/runtime/bin/h3probe" version >"${probe}/h3probe-version.json" 2>&1 &&
    jq -e '.schema == "cdnca.h3probe/v1" and (.go | type == "string" and length > 0) and (.quic_go | type == "string" and length > 0)' \
      "${probe}/h3probe-version.json" >/dev/null ||
    fail "packaged HTTP/3 probe (runtime/bin/h3probe) failed its self-test; $(progress_keep_output "${probe}/h3probe-version.json" 'h3probe version')"
  timeout 20 "${NATIVE_STAGE}/bin/edge-agent" --version >"${probe}/agent-version.json" 2>&1 ||
    fail "native Agent version preflight failed; $(progress_keep_output "${probe}/agent-version.json" 'edge-agent --version')"
  source=$(jq -er .source.commit "${TEMP_DIR}/native-facts.json")
  jq -e --arg version "$NATIVE_VERSION" --arg source "$source" \
    '.event == "version" and .agent_version == $version and
     (.build_id == $source or
      .build_id == ("cdnca-" + $version + "-" + ($source | .[0:7])) or
      .build_id == ("cdnca-" + $version + "-" + ($source | .[0:12])))' "${probe}/agent-version.json" >/dev/null ||
    fail 'native Agent version or source differs from signed manifest'
}

activate_native_package() {
  local recorded
  NATIVE_RELEASE="${NATIVE_ROOT}/releases/${NATIVE_MANIFEST_SHA}"
  if "$RESUME"; then
    # Continue only the package the half install started with; its retained
    # release must equal what this run downloaded and verified again.
    recorded=$(install_state_value manifest_sha256)
    [ -z "$recorded" ] || [ "$recorded" = "$NATIVE_MANIFEST_SHA" ] ||
      fail "$(msg "节点包摘要 ${NATIVE_MANIFEST_SHA} 与上次安装的 ${recorded} 不同。保留原机数据，改用上次的签名包续装，或在空白机重新安装。" "The node package digest ${NATIVE_MANIFEST_SHA} differs from ${recorded} used for the unfinished install. Preserve the original data and resume with the same signed package, or use a clean host.")"
    [ -n "$recorded" ] || install_state_add "manifest_sha256=${NATIVE_MANIFEST_SHA}"
    mkdir -p "${NATIVE_ROOT}/releases"
    chmod 0755 "$NATIVE_ROOT" "${NATIVE_ROOT}/releases"
    rm -f -- "${NATIVE_ROOT}/.current-install"
  else
    install_state_add "manifest_sha256=${NATIVE_MANIFEST_SHA}"
    # Reserve a blank installation. A first installation has no previous release.
    mkdir -m 0755 "$NATIVE_ROOT"
    mkdir -m 0755 "${NATIVE_ROOT}/releases"
  fi
  if "$RESUME" && [ -d "$NATIVE_RELEASE" ] && [ ! -L "$NATIVE_RELEASE" ]; then
    diff -r -q -- "$NATIVE_STAGE" "$NATIVE_RELEASE" >/dev/null ||
      fail "retained release ${NATIVE_RELEASE} differs from this run's verified package; refusing to resume"
    rm -rf -- "$NATIVE_STAGE"
  else
    mv -- "$NATIVE_STAGE" "$NATIVE_RELEASE"
  fi
  mkdir -p /usr/local/share /opt/cdnca
  # The installer runs under umask 0077; the L4 OpenResty (cdnca-runtime) must traverse /opt/cdnca to reach l4geo.
  chmod 0755 /opt/cdnca
  # The Agent itself is published by the packaging transaction, not linked here.
  CREATED_LINKS+=("${NATIVE_ROOT}/current" /usr/local/openresty /usr/local/share/cdnca /opt/cdnca/l4geo)
  CREATED_TARGETS+=("releases/${NATIVE_MANIFEST_SHA}" "${NATIVE_ROOT}/current/runtime/openresty" \
    "${NATIVE_ROOT}/current/lua/share/cdnca" "${NATIVE_ROOT}/current/lua/l4geo")
  local index
  ln -s "${CREATED_TARGETS[0]}" "${NATIVE_ROOT}/.current-install"
  mv -T -- "${NATIVE_ROOT}/.current-install" "${NATIVE_ROOT}/current"
  for index in 1 2 3; do
    if "$RESUME" && [ -L "${CREATED_LINKS[$index]}" ] && [ "$(readlink "${CREATED_LINKS[$index]}")" = "${CREATED_TARGETS[$index]}" ]; then continue; fi
    ln -sT "${CREATED_TARGETS[$index]}" "${CREATED_LINKS[$index]}"
  done
  if "$RESUME"; then
    mkdir -p "$CONFIG_DIR" "$TRUST_DIR" "$TLS_DIR"
    chmod 0700 "$CONFIG_DIR" "$TRUST_DIR" "$TLS_DIR"
  else
    mkdir -m 0700 "$CONFIG_DIR"
    mkdir -m 0700 "$TRUST_DIR" "$TLS_DIR"
  fi
  install -m 0400 "$ARTIFACT_TRUST_FILE" "${TRUST_DIR}/artifacts.json"
  install -m 0400 "$GATEWAY_ROOT_CA_FILE" "${TLS_DIR}/gateway-ca.pem"
  if [ -n "$CONTROL_PLANE_CA_FILE" ]; then install -m 0400 "$CONTROL_PLANE_CA_FILE" "${TLS_DIR}/control-plane-ca.pem"; fi
  install -m 0400 "${TEMP_DIR}/upgrade-trust/control-execution.json" "${TRUST_DIR}/control-execution.json"
  install -m 0400 "${TEMP_DIR}/upgrade-trust/edge-execution.json" "${TRUST_DIR}/edge-execution.json"
  install -m 0400 "${TEMP_DIR}/upgrade-trust/download-ca.pem" "${TLS_DIR}/upgrade-download-ca.pem"
  ARTIFACT_TRUST_FILE="${TRUST_DIR}/artifacts.json"
  GATEWAY_ROOT_CA_FILE="${TLS_DIR}/gateway-ca.pem"
}

# Files moved out of mktemp directories keep their tmp label under SELinux and
# systemd could not execute them. No-op where SELinux is absent or disabled.
relabel_selinux() {
  command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled || return 0
  command -v restorecon >/dev/null 2>&1 || { warn 'SELinux is enabled but restorecon is missing; service files keep their labels'; return 0; }
  restorecon -RF "$NATIVE_ROOT" "$PACKAGE_RELEASE_ROOT" "$PACKAGING_LIBEXEC" "$HELPER_BINARY" "$CONFIG_DIR" \
    "$SYSTEMD_PACKAGE_DIR" /etc/systemd/system /usr/local/openresty /usr/local/share/cdnca /opt/cdnca 2>/dev/null ||
    warn 'restorecon reported errors; check SELinux labels if services fail to start'
}

# Install the Agent through the signed packaging transaction as a root runtime
# identity: versions/<version> + current, the fixed state bind layout, the
# pinned manifest key and the root unit. The manifest v2, its signature, SBOM
# and key are members of the native package, so they were authenticated by the
# native signature before this point and are re-verified by install.sh.
install_agent_packaging() {
  local release=$NATIVE_RELEASE
  PACKAGING_INSTALLED=true
  if "$RESUME" && install_state_has step=packaged &&
    [ "$(readlink "${PACKAGE_RELEASE_ROOT}/current" 2>/dev/null)" = "versions/${NATIVE_VERSION}" ]; then
    log "$(msg "续装：签名 Agent ${NATIVE_VERSION} 已安装，跳过" "resume: signed Agent ${NATIVE_VERSION} already installed, skipped")"
    return 0
  fi
  "${release}/packaging/scripts/install.sh" --runtime-identity root \
    --artifact "${release}/bin/edge-agent" \
    --sbom "${release}/evidence/edge-agent.spdx.json" \
    --manifest "${release}/upgrade/manifest" \
    --signature "${release}/upgrade/manifest.sig" \
    --public-key "${release}/upgrade/package-signing.pem" >/dev/null ||
    fail 'signed Agent packaging install failed; enrollment was not attempted'
  [ "$(readlink "${PACKAGE_RELEASE_ROOT}/current")" = "versions/${NATIVE_VERSION}" ] ||
    fail 'packaging install did not select the signed Agent version'
  install_state_add step=packaged
}

# Start the root packaging helper and prove, before enrollment, that the root
# Agent can use it: one `current` round trip over the fixed socket must return
# an active receipt for this exact release, signed by the helper's own pinned
# receipt key. Only then is that key converted into the Agent's trust store.
start_packaging_helper() {
  local unit
  [ "$(sed -n 's/^version=//p' "${NATIVE_RELEASE}/upgrade/manifest")" = "$NATIVE_VERSION" ] ||
    fail 'signed upgrade manifest version differs from the native package'
  HELPER_UNITS_INSTALLED=true
  install -m 0555 "${NATIVE_RELEASE}/bin/cdnca-edge-agent-helper" "$HELPER_BINARY"
  for unit in cdnca-edge-agent-helper.service cdnca-edge-agent-helper.socket; do
    install -m 0644 "${NATIVE_RELEASE}/packaging/systemd/${unit}" "${SYSTEMD_PACKAGE_DIR}/${unit}"
    systemd_compat_apply "${SYSTEMD_PACKAGE_DIR}/${unit}" "$unit" || fail "cannot render systemd compatibility for ${unit}"
  done
  # StateDirectory= (systemd 235+) creates the helper state roots; older
  # systemd ignores it, so create them with the same owner and mode.
  systemd_compat_knows Service.StateDirectory ||
    install -d -o root -g root -m 0700 /var/lib/cdnca-edge-agent-helper /var/lib/cdnca-edge-agent-backups
  systemctl daemon-reload
  "$HELPER_BINARY" key-init || fail 'packaging helper receipt key initialization failed'
  systemctl enable --now cdnca-edge-agent-helper.socket >/dev/null
  # Resume: the receipt trust is derived again from the live helper.
  if "$RESUME"; then rm -f -- "${TRUST_DIR}/installer-receipt.json"; fi
  probe_packaging_helper "$HELPER_SOCKET" "$HELPER_RECEIPT_PIN" "$NATIVE_VERSION" \
    "${TRUST_DIR}/installer-receipt.json" ||
    fail 'packaging helper is unreachable or returned unverifiable facts; node upgrades cannot be enabled'
}

probe_packaging_helper() {
  python3 - "$@" "$ED25519_TOOL" <<'PY_PACKAGING_HELPER'
import base64, json, os, re, socket, stat, subprocess, sys, tempfile

SPKI = bytes.fromhex('302a300506032b6570032100')
IDENTIFIER = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')

def require(condition):
    if not condition:
        raise ValueError

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result

def b64raw(value, size):
    require(type(value) is str and re.fullmatch(r'[A-Za-z0-9+/]+', value) is not None)
    decoded = base64.b64decode(value + '=' * (-len(value) % 4), validate=True)
    require(len(decoded) == size)
    return decoded

socket_path, pin_path, expected_version, output, tool = sys.argv[1:]
try:
    info = os.lstat(pin_path)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o440 and
            info.st_nlink == 1 and 0 < info.st_size <= 4096)
    pin = json.loads(open(pin_path, 'rb').read().decode('ascii'), object_pairs_hook=unique)
    require(type(pin) is dict and list(pin) == ['schema_version', 'key_id', 'public_key'] and
            pin['schema_version'] == 1 and type(pin['schema_version']) is int and
            type(pin['key_id']) is str and IDENTIFIER.fullmatch(pin['key_id']))
    public_key = b64raw(pin['public_key'], 32)

    connection = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    connection.settimeout(10)
    connection.connect(socket_path)
    connection.send(b'{"protocol_version":1,"operation":"current"}')
    connection.shutdown(socket.SHUT_WR)
    raw = connection.recv(32768)
    connection.close()
    response = json.loads(raw.decode('ascii'), object_pairs_hook=unique)
    require(type(response) is dict and list(response) == ['protocol_version', 'ok', 'receipt'] and
            response['protocol_version'] == 1 and response['ok'] is True)
    receipt = response['receipt']
    fields = ['schema_version', 'installer_transaction_id', 'release_sequence', 'artifact_sha256',
              'current_version', 'previous_version', 'status', 'issued_at', 'signature']
    if 'previous_version' not in receipt:
        fields.remove('previous_version')
    require(type(receipt) is dict and list(receipt) == fields and receipt['schema_version'] == 1 and
            receipt['status'] == 'active' and receipt['current_version'] == expected_version)
    signature = receipt['signature']
    require(type(signature) is dict and list(signature) == ['key_id', 'value'] and signature['key_id'] == pin['key_id'])
    signed = dict(receipt)
    del signed['signature']
    signed['key_id'] = signature['key_id']
    message = json.dumps(signed, separators=(',', ':'), ensure_ascii=True).encode('ascii')
    # The helper response is canonical Go JSON; re-encoding must be byte exact.
    require(json.dumps(response, separators=(',', ':'), ensure_ascii=True).encode('ascii') == raw)
    der = SPKI + public_key
    pem = '-----BEGIN PUBLIC KEY-----\n' + base64.b64encode(der).decode('ascii') + '\n-----END PUBLIC KEY-----\n'
    with tempfile.TemporaryDirectory() as scratch:
        for name, data in (('key.pem', pem.encode('ascii')), ('message', message),
                           ('signature', b64raw(signature['value'], 64))):
            with open(os.path.join(scratch, name), 'wb') as handle:
                handle.write(data)
        verified = subprocess.run([tool, 'verify', os.path.join(scratch, 'key.pem'), os.path.join(scratch, 'message'),
                                   os.path.join(scratch, 'signature')], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=15, check=False, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        require(verified.returncode == 0)
    trust = json.dumps({'version': 1, 'keys': [{'key_id': pin['key_id'], 'public_key_pem': pem}]},
                       separators=(',', ':')).encode('ascii')
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    with os.fdopen(fd, 'wb') as handle:
        handle.write(trust)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(output, 0o400)
except Exception:
    print('packaging helper probe rejected: socket, pin, receipt or signature check failed', file=sys.stderr)
    sys.exit(1)
PY_PACKAGING_HELPER
}

prepare_native_worker_account() {
  local record group_record name _account_field runtime_uid primary_gid account_home account_shell group_name runtime_gid members status all_accounts all_groups
  record=$(getent passwd cdnca-runtime) || { [ "$?" -eq 2 ] || fail 'native worker account rejected: account lookup failed'; }
  group_record=$(getent group cdnca-runtime) || { [ "$?" -eq 2 ] || fail 'native worker account rejected: group lookup failed'; }
  [ ! -e /nonexistent ] && [ ! -L /nonexistent ] || fail 'native worker account rejected: home must not exist'
  if [ -z "$record" ] && [ -z "$group_record" ]; then
    groupadd --system cdnca-runtime || fail 'native worker account rejected: system group creation failed'
    useradd --system --gid cdnca-runtime --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin cdnca-runtime ||
      fail 'native worker account rejected: account creation failed; retain and inspect the reserved group'
    record=$(getent passwd cdnca-runtime) || fail 'native worker account rejected: created account cannot be resolved'
    group_record=$(getent group cdnca-runtime) || fail 'native worker account rejected: created group cannot be resolved'
  fi
  # Never modify an existing account to make it pass. In particular, do not
  # repurpose a login account or share another service's numeric UID/GID.
  [[ -n "$record" && -n "$group_record" && "$record" != *$'\n'* && "$group_record" != *$'\n'* ]] || fail 'native worker account rejected: incomplete or duplicate identity'
  IFS=: read -r name _account_field runtime_uid primary_gid _account_field account_home account_shell <<<"$record"
  IFS=: read -r group_name _account_field runtime_gid members <<<"$group_record"
  [[ "$name" = cdnca-runtime && "$group_name" = cdnca-runtime && "$runtime_uid" =~ ^[1-9][0-9]{0,2}$ && "$runtime_gid" =~ ^[1-9][0-9]{0,2}$ && "$primary_gid" = "$runtime_gid" ]] ||
    fail 'native worker account rejected: a private non-root system UID/GID is required'
  [[ "$account_home" = /nonexistent && ( "$account_shell" = /usr/sbin/nologin || "$account_shell" = /sbin/nologin ) ]] ||
    fail 'native worker account rejected: login shell or home is not allowed'
  [[ -z "$members" || "$members" = cdnca-runtime ]] || fail 'native worker account rejected: shared group members'
  [[ "$(id -u cdnca-runtime)" = "$runtime_uid" && "$(id -g cdnca-runtime)" = "$runtime_gid" && "$(id -G cdnca-runtime)" = "$runtime_gid" ]] ||
    fail 'native worker account rejected: mismatched identity or supplementary groups'
  status=$(passwd -S cdnca-runtime) || fail 'native worker account rejected: password lock status unavailable'
  read -r name status _account_field <<<"$status"
  # shadow-utils reports a locked password as L (Debian/Ubuntu) or LK (RHEL 9/10).
  [[ "$name" = cdnca-runtime && ( "$status" = L || "$status" = LK ) ]] || fail 'native worker account rejected: password must be locked'
  all_accounts=$(getent passwd) || fail 'native worker account rejected: account enumeration failed'
  all_groups=$(getent group) || fail 'native worker account rejected: group enumeration failed'
  printf '%s\n' "$all_accounts" | awk -F: -v uid="$runtime_uid" -v gid="$runtime_gid" '
    $3 == uid || $4 == gid {count++; if ($1 != "cdnca-runtime") bad=1} END {exit bad || count != 1}' ||
    fail 'native worker account rejected: another account shares the UID or primary GID'
  printf '%s\n' "$all_groups" | awk -F: -v gid="$runtime_gid" '
    $3 == gid {count++; if ($1 != "cdnca-runtime") bad=1} END {exit bad || count != 1}' ||
    fail 'native worker account rejected: another group shares the GID'
  if command -v sudo >/dev/null 2>&1; then
    local sudo_output sudo_host sudo_status=0
    sudo_host=$(hostname -s) || fail 'native worker account rejected: hostname lookup failed'
    [[ -n "$sudo_host" && "$sudo_host" != *$'\n'* ]] || fail 'native worker account rejected: invalid hostname'
    # A successful root -l query can report no privileges. Require that exact
    # denial, not merely a status code; unknown output and query failures stop.
    sudo_output=$(LC_ALL=C timeout --kill-after=2s 10s sudo -n -l -U cdnca-runtime 2>&1 |
      python3 -c 'import sys
expected = ("User cdnca-runtime is not allowed to run sudo on %s.\n" % sys.argv[1]).encode()
print("denied" if sys.stdin.buffer.read(len(expected) + 1) == expected else "unknown")' "$sudo_host") || sudo_status=$?
    [[ ( "$sudo_status" = 0 || "$sudo_status" = 1 ) && "$sudo_output" = denied ]] ||
      fail 'native worker account rejected: sudo privileges are present or could not be ruled out'
  fi
}

# Self-registration: the same command works on every host.
# The machine fingerprint is stable across reinstalls, so the control plane
# reuses this host's pending node instead of creating a duplicate. The key is
# sent in an owner-only request file, never in argv.
machine_fingerprint() {
  local machine product
  machine=$(tr -d '[:space:]' <"$MACHINE_ID_FILE" 2>/dev/null) || machine=''
  [ -n "$machine" ] || fail "cannot read ${MACHINE_ID_FILE}; a machine ID is required to register the node"
  product=$(tr -d '[:space:]' <"$PRODUCT_UUID_FILE" 2>/dev/null | tr '[:upper:]' '[:lower:]') || product=''
  printf 'cdnca-node-registration-v1\0%s\0%s' "$machine" "$product" | sha256sum | cut -d' ' -f1
}

# public_ip_or_empty prints the canonical form of $1 when it is a public
# unicast address (not private, shared, loopback, link-local, documentation,
# multicast or reserved), otherwise nothing.
public_ip_or_empty() {
  python3 - "$1" <<'PY' 2>/dev/null || true
import ipaddress, sys
try:
    ip = ipaddress.ip_address(sys.argv[1].strip())
except ValueError:
    sys.exit(0)
if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
    ip = ip.ipv4_mapped
if ip.is_global and not ip.is_multicast:
    print(ip)
PY
}

# interface_public_ip prints the first public address configured on a
# network interface (IPv4 first), if any.
interface_public_ip() {
  local family address
  for family in -4 -6; do
    while read -r address; do
      address=$(public_ip_or_empty "${address%%/*}")
      if [ -n "$address" ]; then printf '%s' "$address"; return 0; fi
    done < <(ip "$family" -o addr show scope global 2>/dev/null | awk '{print $4}')
  done
  return 1
}

# external_public_ip asks every echo service and prints the address at least
# two of them agree on; with a single answer, that answer.
external_public_ip() {
  local source answer best='' count=0 answers=''
  for source in $PUBLIC_IP_SOURCES; do
    answer=$(curl -fsS --proto '=https' --connect-timeout 3 --max-time 5 --max-filesize 256 "$source" 2>/dev/null | head -n 1 | tr -d '[:space:]') ||
      answer=''
    answer=$(public_ip_or_empty "$answer")
    [ -z "$answer" ] || answers+="${answer}"$'\n'
  done
  [ -n "$answers" ] || return 1
  read -r count best < <(printf '%s' "$answers" | sort | uniq -c | sort -rn | head -n 1)
  if [ "$count" -lt 2 ] && [ "$(printf '%s' "$answers" | grep -c .)" -gt 1 ]; then
    warn "external IP services disagree ($(printf '%s' "$answers" | tr '\n' ' ')); not using them"
    return 1
  fi
  [ "$count" -ge 2 ] || warn "only one external IP service answered (${best})"
  printf '%s' "$best"
}

# detect_public_ip fills PUBLIC_IP: --public-ip, a public interface address,
# agreeing external services, then the terminal. Without any of them the
# registration still runs: the control plane records the source address.
detect_public_ip() {
  local typed given=$PUBLIC_IP
  if [ -n "$given" ]; then
    # Validated here, after dependencies are installed (python3).
    PUBLIC_IP=$(public_ip_or_empty "$given")
    [ -n "$PUBLIC_IP" ] || fail "--public-ip ${given} is not a public IPv4 or IPv6 address"
    return 0
  fi
  PUBLIC_IP=$(interface_public_ip) || PUBLIC_IP=$(external_public_ip) || PUBLIC_IP=''
  if [ -z "$PUBLIC_IP" ] && [ "$ASSUME_YES" != true ] && { : </dev/tty; } 2>/dev/null && [ -t 2 ]; then
    while [ -z "$PUBLIC_IP" ]; do
      printf '[cdnca-edge] %s' "$(msg '未能自动检测本机公网 IP，请输入（直接回车跳过，由管理端按来源地址记录）: ' 'Could not detect the public IP of this host; enter it (press Enter to skip and let the console record the source address): ')" >&2
      IFS= read -r typed </dev/tty || typed=''
      [ -n "$typed" ] || break
      PUBLIC_IP=$(public_ip_or_empty "$typed")
      [ -n "$PUBLIC_IP" ] || printf "[cdnca-edge] $(msg '%s 不是公网 IP，请重新输入' '%s is not a public IP; try again')\n" "$typed" >&2
    done
  fi
  if [ -n "$PUBLIC_IP" ]; then log "$(msg "本机公网 IP：${PUBLIC_IP}" "public IP: ${PUBLIC_IP}")"; else warn "$(msg '未检测到本机公网 IP，管理端将按注册请求的来源地址记录' 'no public IP detected; the console records the source address of the registration request')"; fi
}

register_node() {
  local request="${TEMP_DIR}/registration-request.json" response="${TEMP_DIR}/registration-response.json"
  local status code fingerprint public_ip
  fingerprint=$(machine_fingerprint)
  detect_public_ip
  public_ip=$PUBLIC_IP
  log "registering this host with ${CONTROL_PLANE_ORIGIN:-$CONTROL_PLANE}"
  while :; do
    printf '%s' "$REGISTRATION_KEY" | jq -Rs --arg fingerprint "$fingerprint" \
      --arg hostname "${NODE_NAME:-$(hostname -s 2>/dev/null || true)}" \
      --arg os "$(. /etc/os-release 2>/dev/null && printf '%s' "${PRETTY_NAME:-}")" \
      --arg kernel "$(uname -r)" --arg arch "$(uname -m)" --arg public_ip "$public_ip" \
      '{credential: ., machine_fingerprint: $fingerprint, hostname: $hostname,
        os_name: $os, kernel_version: $kernel, architecture: $arch}
       + (if $public_ip == "" then {} else {public_ip: $public_ip} end)' >"$request"
    chmod 0600 "$request"
    status=$(curl_download "${CONTROL_PLANE%/}/v1/node-registrations" -sS --connect-timeout 10 --max-time 30 \
      --max-filesize 65536 -o "$response" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
      --data-binary "@${request}") || status=000
    rm -f -- "$request"
    code=$(jq -r '.error.code // empty' "$response" 2>/dev/null || true)
    # A control plane older than public_ip rejects the unknown field; send
    # the registration again without it (it records the source address).
    if [ "$status" = 400 ] && [ "$code" = invalid_request ] && [ -n "$public_ip" ]; then
      warn "$(msg '管理端版本较旧，不接收 public_ip 字段，改为按来源地址登记' 'the console is older and ignores public_ip; registering by source address')"
      public_ip=''
      continue
    fi
    break
  done
  unset REGISTRATION_KEY
  if [ "$status" = 200 ] || [ "$status" = 201 ]; then
    ENROLLMENT_TOKEN=$(jq -er '.enrollment_token.token | select(type == "string" and test("^[A-Za-z0-9._-]{16,512}$"))' "$response") ||
      fail "$(msg '主控返回的注册响应无效，请稍后重试' 'the control plane returned an invalid registration response; retry later')"
    log "$(msg '节点已注册（' 'node registered (')$(jq -r --arg name "$(msg '，名称 ' ', name ')" '"ID " + .node.display_id + $name + .node.name' "$response")$(msg '），安装完成后请到管理端「节点列表 → 待初始化」点击「初始化」' '); after the installation open Nodes -> Pending initialization in the console and click Initialize')"
    rm -f -- "$response"
    return 0
  fi
  rm -f -- "$response"
  case "$code" in
    invalid_registration_credential) fail "$(msg '节点注册凭据无效或已被重置，请从管理端「节点安装命令」重新复制最新命令' 'the node registration credential is invalid or was reset; copy the latest command from "Install node" in the console')" ;;
    node_already_registered) fail "$(msg '本机已注册。' 'This host is already registered. ')$(existing_node_help)" ;;
    node_registration_rate_limited) fail "$(msg '注册请求过于频繁，请 1 分钟后重试' 'too many registration requests; retry in a minute')" ;;
    node_registration_limit) fail "$(msg '待初始化节点过多，请先在管理端处理「待初始化」列表' 'too many pending nodes; handle the "Pending" list in the console first')" ;;
    node_registration_unavailable) fail "$(msg '管理端未启用节点注册，请检查主控配置' 'node registration is disabled on the console; check the control plane configuration')" ;;
    validation_error) fail "$(msg '注册信息无效（请检查 /etc/machine-id）' 'invalid registration data (check /etc/machine-id)')" ;;
    *) fail "$(msg "节点注册失败（HTTP ${status}${code:+，${code}}），请检查与管理端 ${CONTROL_PLANE} 的 HTTPS 连通性后重试" "node registration failed (HTTP ${status}${code:+, ${code}}); check HTTPS connectivity to ${CONTROL_PLANE} and retry")" ;;
  esac
}

# fz-x13: the previous run's Gateway enrollment may have committed on the
# controller (certificate issued) while this host never wrote its identity.
# Registering again would be refused, so fetch the issued identity with the
# registration credential and let the Agent assemble it from the pending
# keys. Returns 1 to fall back to register + enroll. Called as an if/elif
# condition (errexit is off): every step checks its own status.
recover_registered_identity() {
  local binary=${1:-$AGENT_BINARY} identity=${2:-$IDENTITY_DIR}
  local request="${TEMP_DIR}/identity-request.json" response="${TEMP_DIR}/identity-response.json"
  local csr fingerprint status code
  mkdir -p "${identity%/*}" && chmod 0700 "${identity%/*}" || return 1
  if [ -f "${identity}.enrolling/identity.json" ] && [ ! -e "${identity}.enrolling/pending.json" ]; then
    # Files written, directory rename interrupted: no controller call needed.
    : >"$response" && chmod 0600 "$response" || return 1
  else
    csr=$("$binary" enroll --print-pending-csr-sha256 --identity-dir "$identity" --machine-id-file /etc/machine-id) &&
      [[ "$csr" =~ ^[0-9a-f]{64}$ ]] || { warn "$(msg '续装：本机上次的身份申请记录不完整，按原流程注册' 'resume: the previous identity request on this host is incomplete; registering normally')"; return 1; }
    fingerprint=$(machine_fingerprint)
    printf '%s' "$REGISTRATION_KEY" | jq -Rs --arg fingerprint "$fingerprint" --arg csr "$csr" \
      '{credential: ., machine_fingerprint: $fingerprint, csr_sha256: $csr}' >"$request" && chmod 0600 "$request" || return 1
    log "$(msg "续装：向 ${CONTROL_PLANE_ORIGIN:-$CONTROL_PLANE} 查询本机已签发的身份" "resume: asking ${CONTROL_PLANE_ORIGIN:-$CONTROL_PLANE} for the identity already issued to this host")"
    status=$(curl_download "${CONTROL_PLANE%/}/v1/node-registrations/identity" -sS --connect-timeout 10 --max-time 30 \
      --max-filesize 1048576 -o "$response" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
      --data-binary "@${request}") || status=000
    rm -f -- "$request"
    if [ "$status" != 200 ]; then
      code=$(jq -r '.error.code // empty' "$response" 2>/dev/null || true)
      rm -f -- "$response"
      case "$code" in
        invalid_registration_credential) fail "$(msg '节点注册凭据无效或已被重置，请从管理端「节点安装命令」重新复制最新命令' 'the node registration credential is invalid or was reset; copy the latest command from "Install node" in the console')" ;;
        node_registration_rate_limited) fail "$(msg '注册请求过于频繁，请 1 分钟后重试' 'too many registration requests; retry in a minute')" ;;
      esac
      # 404: nothing was issued for this pending request (or an older
      # controller without the endpoint); registering again is safe.
      if [ "$status" = 404 ]; then log "$(msg '续装：主控没有本机已签发的身份，按原流程注册' 'resume: the control plane has no issued identity for this host; registering normally')"; else
        warn "$(msg "续装：查询已签发身份失败（HTTP ${status}${code:+，${code}}），按原流程注册" "resume: looking up the issued identity failed (HTTP ${status}${code:+, ${code}}); registering as usual")"
      fi
      return 1
    fi
    chmod 0600 "$response" || return 1
  fi
  if ! "$binary" enroll --recover-from-response "$response" --identity-dir "$identity" \
    --machine-id-file /etc/machine-id >"${TEMP_DIR}/enrollment-result.json"; then
    rm -f -- "$response"
    fail "$(msg '续装时发现已签发的身份与本机密钥不匹配。请核对主控、节点及原备份，保留本机待恢复的密钥。' 'The issued identity does not match the pending keys on this host. Keep the keys and verify the controller, node and original backup.')"
  fi
  rm -f -- "$response"
  [ -f "${identity}/identity.json" ] || fail 'identity recovery returned without an identity file'
  unset REGISTRATION_KEY
  log "$(msg '续装：已从主控取回本机已签发的身份，跳过注册' 'resume: recovered the issued identity from the control plane; skipping registration')"
}

# 直连优先，直连不通自动换 WebSocket，都不行再报错：直连 grpc 安装时，
# 管理端 HTTPS 入口（主控 nginx 的 /agent/v1/ 隧道，tcp/ws 两种主控安装都开着）作为注册与长连接的
# WebSocket 备用；内层 TLS 仍校验网关证书名。已有 ws 入口或已满 8 个入口时不再追加。
gateway_fallback_defaults() {
  GATEWAY_FALLBACK_TUNNEL_ADDRESS=""
  [ "${GATEWAY_TRANSPORT:-grpc}" = grpc ] || return 0
  local authority entry count=0
  authority=$(printf '%s' "${CONTROL_PLANE%/}" | sed -E 's#^[A-Za-z]+://([^/]+).*#\1#')
  [[ "$authority" =~ ^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?$ ]] || return 0
  [ -n "${BASH_REMATCH[2]}" ] || authority="${authority}:443"
  for entry in $GATEWAY_ENDPOINTS; do
    count=$((count + 1))
    [[ "$entry" != *'|ws'* ]] || return 0
  done
  [ "$count" -lt 8 ] || return 0
  GATEWAY_FALLBACK_TUNNEL_ADDRESS=$authority
  GATEWAY_ENDPOINTS="${GATEWAY_ENDPOINTS:+$GATEWAY_ENDPOINTS }${authority}|${GATEWAY_SERVER_NAME}|ws"
}

# Agent 注册失败日志（JSON 行，direct_*/tunnel_* 字段）-> 写清两种方式结果与放行端口的报错。
enrollment_failure_message() {
  local log=$1 line direct_error tunnel_error tunnel_address direct_result tunnel_result ports port
  line=$(grep -F '"enrollment_failed"' "$log" 2>/dev/null | tail -n 1)
  direct_error=$(jq -r '.direct_error // empty' <<<"$line" 2>/dev/null || true)
  tunnel_error=$(jq -r '.tunnel_error // empty' <<<"$line" 2>/dev/null || true)
  tunnel_address=$(jq -r '.tunnel_address // empty' <<<"$line" 2>/dev/null || true)
  port=${GATEWAY_ENROLLMENT_ADDRESS##*:}
  ports=$port
  [ "${GATEWAY_ADDRESS##*:}" = "$port" ] || ports="${port}$(msg '、' ', ')${GATEWAY_ADDRESS##*:}"
  case "$direct_error" in
    *refused*) direct_result=$(msg "直连 ${port} 拒绝" "direct port ${port} refused the connection") ;;
    '') direct_result=$(msg '未直连（WebSocket 安装）' 'no direct dial (WebSocket install)') ;;
    *deadline*|*timeout*|*'timed out'*) direct_result=$(msg "直连 ${port} 超时" "direct port ${port} timed out") ;;
    *) direct_result=$(msg "直连 ${port} 失败：${direct_error}" "direct port ${port} failed: ${direct_error}") ;;
  esac
  case "$direct_error" in
    # 网关域名套了 Cloudflare 等 CDN 时直连端口超时——CF 只转发 443 等标准端口。
    *deadline*|*timeout*|*'timed out'*)
      direct_result="${direct_result}$(msg '，网关可能被 CDN 代理（CF 只转发标准端口）' ', the Gateway may be behind a CDN proxy (Cloudflare forwards only standard ports)')" ;;
  esac
  if [ -n "$tunnel_error" ]; then
    case "$tunnel_error" in
      # 主控 nginx 没有 location ^~ /agent/v1/：/agent/v1/enroll 落到官网/控制台页面，答 200 HTML 而不是 101。
      *'upgrade 200'*|*'upgrade 404'*|*'upgrade 301'*|*'upgrade 302'*)
        tunnel_result=$(msg "443 WebSocket 回退也失败：主控 ${tunnel_address%:*} 缺少 /agent/v1 入口（${tunnel_error}）；请在主控以 root 执行 converge-management-web-nginx.py apply 补齐 nginx 后重试" \
          "the 443 WebSocket fallback failed too: the control plane ${tunnel_address%:*} has no /agent/v1 entry (${tunnel_error}); run converge-management-web-nginx.py apply as root on the control plane to add it, then retry") ;;
      *) tunnel_result=$(msg "443 WebSocket 回退也失败（经 ${tunnel_address}）：${tunnel_error}" "the 443 WebSocket fallback via ${tunnel_address} failed too: ${tunnel_error}") ;;
    esac
  else
    tunnel_result=$(msg '未尝试 443 WebSocket' 'WebSocket via 443 was not tried')
  fi
  msg "网关 ${GATEWAY_ENROLLMENT_ADDRESS} 不可达（${direct_result}；${tunnel_result}）。直连请在主控防火墙/云安全组放行网关端口 ${ports}（TCP），或把网关地址改为主控 IP" \
    "Gateway ${GATEWAY_ENROLLMENT_ADDRESS} is unreachable (${direct_result}; ${tunnel_result}). For a direct connection open Gateway ports ${ports} (TCP) in the control-plane firewall / cloud security group, or set the Gateway address to the control-plane IP"
}

enroll() {
  local binary=${1:-$AGENT_BINARY} identity=${2:-$IDENTITY_DIR}
  local token_file="${TEMP_DIR}/enrollment-token" enroll_log="${TEMP_DIR}/enrollment.log" status=0
  printf '%s' "$ENROLLMENT_TOKEN" >"$token_file"
  chmod 0600 "$token_file"
  unset ENROLLMENT_TOKEN
  # Keep the parent private so enrollment.Run can create the identity
  # directory itself and atomically commit it after the Gateway response.
  mkdir -p "${identity%/*}"
  chmod 0700 "${identity%/*}"
  log "enrolling this host with ${GATEWAY_ENROLLMENT_ADDRESS}"
  ENROLLMENT_ATTEMPTED=true
  "$binary" enroll \
    --gateway-address "$GATEWAY_ENROLLMENT_ADDRESS" \
    --gateway-server-name "$GATEWAY_SERVER_NAME" \
    --gateway-root-ca-file "$GATEWAY_ROOT_CA_FILE" \
    --gateway-transport "$GATEWAY_TRANSPORT" ${GATEWAY_TUNNEL_HOST:+--gateway-tunnel-host "$GATEWAY_TUNNEL_HOST"} \
    ${GATEWAY_FALLBACK_TUNNEL_ADDRESS:+--gateway-fallback-tunnel-address "$GATEWAY_FALLBACK_TUNNEL_ADDRESS"} \
    --identity-dir "$identity" \
    --machine-id-file /etc/machine-id \
    --token-file "$token_file" >/"${TEMP_DIR}/enrollment-result.json" 2>"$enroll_log" || status=$?
  rm -f -- "$token_file"
  if [ "$status" -ne 0 ]; then
    cat "$enroll_log" >&2
    if grep -Fq 'connect to enrollment endpoint' "$enroll_log"; then fail "$(enrollment_failure_message "$enroll_log")"; fi
    fail "$(msg "节点注册失败（edge-agent enroll 退出码 ${status}），详见上方日志" "node enrollment failed (edge-agent enroll exit ${status}); see the log above")"
  fi
  [ -f "${identity}/identity.json" ] || fail 'enrollment returned without an identity file'
}

# GATEWAY_ENDPOINTS -> JSON array for gateway.endpoints.
gateway_endpoints_json() {
  local entry address server transport tunnel json='[]'
  for entry in $GATEWAY_ENDPOINTS; do
    IFS='|' read -r address server transport tunnel <<<"$entry"
    [[ "$address" =~ ^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}$ ]] && [[ "$server" =~ ^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$ ]] &&
      [[ "${transport:-grpc}" =~ ^(grpc|ws)$ ]] || fail "invalid gateway endpoint: $entry"
    json=$(jq -c --arg a "$address" --arg s "$server" --arg t "${transport:-grpc}" --arg h "$tunnel" \
      '. + [{address: $a, server_name: $s, transport: $t} + (if $h == "" then {} else {tunnel_host: $h} end)]' <<<"$json")
  done
  printf '%s' "$json"
}

write_config() {
  if "$RESUME" && [ -d "$NODE_MONITORING_DIR" ] && [ ! -L "$NODE_MONITORING_DIR" ]; then :; else
    mkdir -m 0700 "$NODE_MONITORING_DIR" || fail 'node monitoring state appeared after first-install preflight; refusing to reuse it'
  fi
  # The journal and certificate roots live behind the Agent unit's state bind;
  # creating them here would populate the bind mountpoint, so the Agent does.
  mkdir -p "$CONFIG_DIR" "$STATE_ROOT"
  chmod 0700 "$CONFIG_DIR" "$STATE_ROOT"
  # Upgrade is enabled only with every runtime prerequisite in place: the
  # helper was reached and its receipt key converted (start_packaging_helper),
  # and the pinned execution trust and download root were installed.
  local trust_file
  for trust_file in "${TRUST_DIR}/control-execution.json" "${TRUST_DIR}/edge-execution.json" \
    "${TRUST_DIR}/installer-receipt.json" "${TLS_DIR}/upgrade-download-ca.pem"; do
    [ -n "$(find "$trust_file" -maxdepth 0 -type f -perm 0400 2>/dev/null)" ] ||
      fail "node upgrade cannot be enabled: ${trust_file} is missing or not an owner read-only file"
  done
  # market_probe: probe-only at install. join_market false means "follow the
  # controller" (MARKET_ROLE): the node joins the node market
  # when the seller puts its line group in an offer and leaves when no offer
  # uses it. Add "leave_market": true to keep the node out whatever the
  # controller assigns; "join_market": true keeps it in.
  # OWASP CRS engine extension (waf_engine): the node package does not contain
  # it. It arrives as an item of the node artifact set (license catalog ->
  # control plane -> node); the Agent verifies it with the platform release
  # keys of artifact_trust_file (the trust that verified this node package),
  # installs it below root (inside deployment_root, readable by the native
  # OpenResty unit) and gates the module in when a release has a site running
  # OWASP CRS rule sets. disabled=true: the module item is refused, CRS sites
  # run the self-developed detection only and the deployment status reports
  # edge_waf_crs_engine degraded. timeout is no longer used.
  # Telemetry (access/security logs to the gateway) is on: without it the
  # dynamic routing skeleton writes no node-level logs and nothing is
  # reported. The spool is the Agent default, under its state bind; the other
  # telemetry limits keep their defaults.
  jq -n \
    --arg identity "$IDENTITY_DIR" --arg trust "$ARTIFACT_TRUST_FILE" \
    --arg deployment "$STATE_ROOT" --arg journal "$JOURNAL_DIR" \
    --arg certificateRuntime "$CERT_RUNTIME_DIR" \
    --arg nodeMonitoring "$NODE_MONITORING_DIR" \
    --arg gateway "$GATEWAY_ADDRESS" --arg enrollment "$GATEWAY_ENROLLMENT_ADDRESS" --arg serverName "$GATEWAY_SERVER_NAME" \
    --arg transport "$GATEWAY_TRANSPORT" --arg tunnelHost "$GATEWAY_TUNNEL_HOST" \
    --argjson endpoints "$(gateway_endpoints_json)" \
    --arg ca "$GATEWAY_ROOT_CA_FILE" --arg openrestyVersion "$OPENRESTY_VERSION" \
    --arg upgradeInstallation "$UPGRADE_INSTALLATION_ID" --arg upgradeHost "$UPGRADE_DOWNLOAD_HOST" \
    --argjson upgradePort "$UPGRADE_DOWNLOAD_PORT" --argjson upgradeAddresses "$UPGRADE_DOWNLOAD_ADDRESSES" \
    --arg upgradeControlTrust "${TRUST_DIR}/control-execution.json" --arg upgradeEdgeTrust "${TRUST_DIR}/edge-execution.json" \
    --arg upgradeCA "${TLS_DIR}/upgrade-download-ca.pem" --arg upgradeReceiptTrust "${TRUST_DIR}/installer-receipt.json" \
    --argjson externalProbe "$EXTERNAL_PROBE" --argjson disableXDP "$DISABLE_XDP" \
    --arg securityRoot "${NATIVE_RELEASE}/lua/share/cdnca/security" --argjson securityAssets "$NATIVE_SECURITY_ASSETS" \
    '{
      version: 2, identity_dir: $identity,
      artifact_trust_file: $trust, deployment_root: $deployment, journal_dir: $journal,
      gateway: ({address: $gateway, enrollment_address: $enrollment, server_name: $serverName, root_ca_file: $ca, transport: $transport}
        + (if $tunnelHost == "" then {} else {tunnel_host: $tunnelHost} end)
        + (if ($endpoints | length) == 0 then {} else {endpoints: $endpoints} end)),
      openresty: {binary: "/usr/local/openresty/bin/openresty", config_file: "nginx.conf", health_url: "http://127.0.0.1:18080/healthz", version: $openrestyVersion, systemd_service: "cdnca-openresty-native.service", http3_probe: "/opt/cdnca-node/current/runtime/bin/h3probe"},
      certificate_runtime: {state_root: $certificateRuntime, listen_address: "127.0.0.1", listen_port: 18443},
      node_monitoring: {enabled: true, state_dir: $nodeMonitoring, default_port: 80},
      market_probe: {enabled: $externalProbe, join_market: false},
      dynamic_routing: {enabled: true, worker_group: "cdnca-runtime", chunked_range: true, purge_index: true},
      security_runtime: {enabled: true, mode: "native",
        waf: {path: ($securityRoot + "/cdnca_waf.lua"), sha256: $securityAssets.waf},
        cc: {path: ($securityRoot + "/cc.lua"), sha256: $securityAssets.cc},
        adaptive: {path: ($securityRoot + "/cc_adaptive.lua"), sha256: $securityAssets.adaptive}},
      telemetry: {enabled: true, spool_root: "/var/lib/cdnca-edge-agent/event-spool"},
      upgrade: {enabled: true, installation_id: $upgradeInstallation, root: "/var/lib/cdnca-edge-agent/upgrades",
        control_execution_trust_file: $upgradeControlTrust, edge_execution_trust_file: $upgradeEdgeTrust,
        installer_receipt_trust_file: $upgradeReceiptTrust, download_host: $upgradeHost, download_addresses: $upgradeAddresses,
        download_port: $upgradePort, download_root_ca_file: $upgradeCA, timeout: "10m",
        max_artifact_bytes: 285229182, disk_reserve_bytes: 536870912},
      limits: {max_command_bytes: 1048576, max_status_bytes: 262144, max_artifact_bytes: 134217728, max_decompressed_bytes: 134217728, max_artifact_chunk_bytes: 1048576, max_active_deployments: 128, command_queue_size: 32, max_files: 4096, max_file_bytes: 16777216, max_total_bytes: 134217728, retain_releases: 5},
      timeouts: {handshake: "10s", artifact_fetch: "2m", initial_backoff: "250ms", maximum_backoff: "30s", precheck: "15s", reload: "15s", health: "30s", health_interval: "500ms", health_request: "2s"},
      waf_engine: {disabled: false, root: ($deployment + "/extensions/waf-crs"), timeout: "2m"},
      xdp: {disabled: $disableXDP}
    }' >"$CONFIG_FILE"
  chmod 0600 "$CONFIG_FILE"
  "$AGENT_BINARY" --config "$CONFIG_FILE" --check-config >/dev/null || fail 'edge-agent rejected the generated v2 configuration'
}

# detect_xdp reports the XDP mode this machine supports (the Agent detects it
# again at every start and reports it to the control plane; the node page
# shows it). Never fails the install: without XDP the node runs nftables.
detect_xdp() {
  local result
  if [ "$DISABLE_XDP" = true ]; then
    log 'XDP kernel filter disabled (--disable-xdp): DDoS protection runs on nftables'
    return 0
  fi
  if ! result=$("$AGENT_BINARY" xdp-probe 2>/dev/null) || [ -z "$result" ]; then
    warn 'XDP detection did not run; the Agent detects it again when it starts'
    return 0
  fi
  case "$(printf '%s' "$result" | jq -r '.mode // empty')" in
    native) log "XDP kernel filter: native (driver) mode on $(printf '%s' "$result" | jq -r '.interfaces | join(", ")')" ;;
    generic) log "XDP kernel filter: generic mode on $(printf '%s' "$result" | jq -r '.interfaces | join(", ")') (the NIC driver has no native XDP)" ;;
    *) log "XDP kernel filter not supported here ($(printf '%s' "$result" | jq -r '[.reason, .detail] | map(select(. != null and . != "")) | join(": ")')); DDoS protection runs on nftables" ;;
  esac
}

setup_service() {
  local unit stable restarts
  # An Agent unit in /etc would shadow the packaged one and run a binary the
  # helper never upgrades; only the packaged root unit may define the service.
  [ ! -e "/etc/systemd/system/${SERVICE_NAME}.service" ] && [ ! -L "/etc/systemd/system/${SERVICE_NAME}.service" ] ||
    fail 'service appeared after first-install preflight; refusing to overwrite it'
  cmp -s "${SYSTEMD_PACKAGE_DIR}/${SERVICE_NAME}.service" "${NATIVE_RELEASE}/packaging/systemd/cdnca-edge-agent-root.service" ||
    fail 'the packaged root Agent unit is missing or differs from the signed release'
  AGENT_UNIT_INSTALLED=true
  mkdir -p /var/log/cdnca-edge-agent
  chmod 0700 /var/log/cdnca-edge-agent
  systemd_compat_apply "${SYSTEMD_PACKAGE_DIR}/${SERVICE_NAME}.service" "${SERVICE_NAME}.service" ||
    fail 'cannot render systemd compatibility for the node units'
  systemctl daemon-reload
  # No OpenResty unit: the Agent's dynamic routing runtime starts and owns the
  # OpenResty master (again after a reboot, when the Agent starts).
  systemctl enable "$SERVICE_NAME" >/dev/null
  AGENT_STARTED_AT=$(date '+%Y-%m-%d %H:%M:%S')
  systemctl restart "$SERVICE_NAME"
  # Require a stable active Agent (no automatic restart) rather than a single
  # sample: a crash loop would otherwise pass between restarts.
  stable=0
  for _ in $(seq 1 45); do
    if systemctl is-active --quiet "$SERVICE_NAME"; then stable=$((stable + 1)); else stable=0; fi
    restarts=$(systemctl show "$SERVICE_NAME" --property=NRestarts --value 2>/dev/null || true)
    [ -z "$restarts" ] || [ "$restarts" = 0 ] || break
    [ "$stable" -lt 5 ] || return 0
    progress_tick "$(msg ' edge-agent 稳定运行' ' edge-agent to run stably')" 90
    sleep 2
  done
  journalctl -u "$SERVICE_NAME" -n 50 --no-pager >&2 || true
  fail 'edge-agent did not become stably active'
}

# PJ-E05: an active unit is not a working node. Require that this Agent start
# held a Gateway session: the Agent sends its network inventory only after the
# GatewayHello passed (gatewayclient runSession), and a session that ended logs
# established=true. The loopback health port (OpenResty, started with the first
# release) must answer when it listens. Without a session the service is kept
# running (it keeps reconnecting) and the operator is told what to check.
verify_agent_connected() {
  local journal='' tries attempt port=${GATEWAY_ADDRESS##*:} last_error
  tries=$((GATEWAY_SESSION_WAIT_SECONDS / 3)); [ "$tries" -ge 1 ] || tries=1
  for ((attempt = 0; attempt < tries; attempt++)); do
    if ! systemctl is-active --quiet "$SERVICE_NAME"; then
      journalctl -u "$SERVICE_NAME" -n 50 --no-pager >&2 || true
      fail "$(msg 'edge-agent 启动后又退出，见上面的服务日志' 'edge-agent exited after starting; see the service log above')"
    fi
    if "$REINSTALL"; then
      local invocation pid
      invocation=$(systemctl show "$SERVICE_NAME" -p InvocationID --value)
      [[ "$invocation" =~ ^[0-9a-f]{32}$ ]] || fail 'missing Agent invocation ID'
      # A pending node can complete GatewayHello before inventory is enabled.
      # Require a live connection and a report from this exact invocation.
      pid=$(systemctl show "$SERVICE_NAME" -p MainPID --value)
      journal=$(journalctl "_SYSTEMD_INVOCATION_ID=$invocation" -o cat --no-pager 2>/dev/null |
        awk '/gateway session ended/ {report=""} /node network inventory report.*(ipv4_state=|state=rejected code=FailedPrecondition)/ {report=$0} END {print report}')
      if ! ss -Htnp state established | grep -F "pid=$pid," >/dev/null; then journal=''; fi
    else
      journal=$(journalctl -u "$SERVICE_NAME" --since "$AGENT_STARTED_AT" -o cat --no-pager 2>/dev/null || true)
    fi
    if grep -Eq 'node network inventory report|gateway session ended; reconnecting established=true' <<<"$journal"; then
      log "$(msg "已与主控网关 ${GATEWAY_ADDRESS} 建立会话" "session established with the control Gateway ${GATEWAY_ADDRESS}")"
      if timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18080' 2>/dev/null; then
        curl -fsS --max-time 3 -o /dev/null http://127.0.0.1:18080/healthz || {
          INSTALL_KEEP=true
          fail "$(msg '本机健康检查失败：http://127.0.0.1:18080/healthz 无响应；查看 journalctl -u cdnca-edge-agent 中的 OpenResty 报错' 'local health check failed: http://127.0.0.1:18080/healthz did not answer; check OpenResty errors in journalctl -u cdnca-edge-agent')"
        }
        log "$(msg '本机健康检查通过（127.0.0.1:18080/healthz）' 'local health check passed (127.0.0.1:18080/healthz)')"
      else
        log "$(msg '健康端口 127.0.0.1:18080 尚未监听：主控下发首个配置后由 Agent 启动 OpenResty' 'health port 127.0.0.1:18080 is not listening yet: the Agent starts OpenResty after the first configuration arrives')"
      fi
      return 0
    fi
    progress_tick " $(msg 连接主控网关 'connecting to the control Gateway')" "$GATEWAY_SESSION_WAIT_SECONDS"
    sleep 3
  done
  if "$REINSTALL"; then fail "$(msg '未收到新网关确认，正在恢复旧节点' 'no acknowledgement from the new Gateway; restoring the old node')"; fi
  last_error=$(grep -F 'established=false' <<<"$journal" | tail -n 1 | sed -nE 's/.*error=(.*)$/\1/p')
  INSTALL_KEEP=true
  fail "$(msg "服务已起但未连上主控网关 ${GATEWAY_ADDRESS}（等待 ${GATEWAY_SESSION_WAIT_SECONDS} 秒）${last_error:+；最近一次错误：${last_error}}。
  请检查：1) 主控防火墙/安全组已放行 TCP ${port}，本机能连通（timeout 5 bash -c 'exec 3<>/dev/tcp/${GATEWAY_ADDRESS%:*}/${port}'，IPv6 去掉方括号）；
  2) 本机时间准确（timedatectl）；3) 主控网关服务正常、证书名为 ${GATEWAY_SERVER_NAME}；4) 日志：journalctl -u ${SERVICE_NAME} -n 100。
  服务保持运行并会自动重连；修好后在原安装命令最后一个参数后面加上 --resume 重新自检" "the service is up but did not connect to the control Gateway ${GATEWAY_ADDRESS} (waited ${GATEWAY_SESSION_WAIT_SECONDS} s)${last_error:+; last error: ${last_error}}.
  Check: 1) the control firewall / security group allows TCP ${port} and this host can reach it (timeout 5 bash -c 'exec 3<>/dev/tcp/${GATEWAY_ADDRESS%:*}/${port}', drop the brackets for IPv6);
  2) the clock of this host is correct (timedatectl); 3) the control Gateway is healthy and its certificate name is ${GATEWAY_SERVER_NAME}; 4) logs: journalctl -u ${SERVICE_NAME} -n 100.
  The service keeps running and reconnects by itself; once fixed add --resume after the last argument of the original install command to rerun the self-check")"
}

# The steps the installer cannot do itself: they need the console. --resume
# of an enrolled host needs no key.
node_next_steps() {
  printf '%s\n  1) %s\n  2) %s\n  3) %s\n  4) %s\n' "$(msg '下一步：' 'Next steps:')" \
    "$(msg '主控「节点列表 → 待初始化」找到本机，点「初始化」' 'console Nodes -> Pending initialization: find this host and click Initialize')" \
    "$(msg '把本机 IP 加入线路分组（「线路分组」→ 选分组 →「配置解析」），站点才会解析到本机' 'add this host IP to a line group (Line groups -> pick a group -> Configure resolution) so sites resolve to it')" \
    "$(msg '（可选，只用于复核）初始化后在原安装命令最后一个参数后面加上 --resume 重新自检（本机已有身份，无需重新取注册密钥；直接 bash <安装器> ... --resume </dev/null 也可）；不执行也不影响节点开放' '(optional, re-check only) after initializing rerun the original install command with --resume (this host already has its identity, no need to fetch the registration key again; bash <installer> ... --resume </dev/null works too); the node opens without it')" \
    "$(msg "复核通过后可随时核对：${INSTALLER_COPY} check（应全部 OK）" "after the re-check verify any time: ${INSTALLER_COPY} check (every item must be OK)")" >&2
}
# Edge kernel baseline. Each entry is
# name:direction:value; "min" raises a smaller value, "max" lowers a larger
# one. ip_local_port_range is deliberately left alone: widening it downwards
# would let ephemeral ports collide with tenant L4 listener ports. A value the operator already set beyond the baseline is kept, and a
# key the kernel does not expose (container, older kernel) is skipped. Only
# the values this run changed are persisted in one sysctl.d drop-in so a reboot keeps them.
# tcp_mtu_probing 1: when the path to the control
# plane / gateway drops ICMP "fragmentation needed" (PMTU black hole, e.g. a
# tunnel or VPC hop with a smaller MTU), full-size segments of a large config
# sync vanish and the stream stalls; probing shrinks the MSS once a black hole
# is detected and leaves normal paths untouched.
SYSCTL_BASELINE='net.core.somaxconn:min:65535
net.ipv4.tcp_max_syn_backlog:min:65535
net.core.netdev_max_backlog:min:16384
net.ipv4.tcp_fin_timeout:max:15
net.ipv4.tcp_max_tw_buckets:min:262144
net.ipv4.tcp_syncookies:min:1
net.core.rmem_max:min:33554432
net.core.wmem_max:min:33554432
fs.file-max:min:2097152
fs.nr_open:min:2097152
vm.max_map_count:min:262144
net.ipv4.tcp_mtu_probing:min:1'

tune_sysctl() {
  local entry name direction value path current persisted='' changed=0
  [ "$SKIP_SYSCTL_TUNING" = true ] && { log 'kernel parameter tuning skipped (--skip-sysctl-tuning)'; return 0; }
  while IFS= read -r entry; do
    name=${entry%%:*}; entry=${entry#*:}; direction=${entry%%:*}; value=${entry#*:}
    path=${SYSCTL_ROOT}/${name//.//}
    [ -r "$path" ] && [ -w "$path" ] || continue
    current=$(tr -d '[:space:]' <"$path")
    case "$direction" in
      min) [[ "$current" =~ ^[0-9]+$ ]] || continue; [ "$current" -lt "$value" ] || continue ;;
      max) [[ "$current" =~ ^[0-9]+$ ]] || continue; [ "$current" -gt "$value" ] || continue ;;
      *) continue ;;
    esac
    if printf '%s\n' "$value" >"$path" 2>/dev/null; then
      log "kernel parameter ${name}: ${current} -> ${value}"
      persisted+="${name} = ${value}"$'\n'; changed=$((changed + 1))
    else
      warn "kernel parameter ${name} could not be set to ${value}"
    fi
  done <<<"$SYSCTL_BASELINE"
  [ -n "$persisted" ] || { log 'kernel parameters already meet the edge baseline'; return 0; }
  mkdir -p "$(dirname -- "$SYSCTL_CONF")"
  printf '# Written by the cdnca edge node installer; edit or delete to change.\n%s' "$persisted" >"${SYSCTL_CONF}.tmp" &&
    chmod 0644 "${SYSCTL_CONF}.tmp" && mv -f "${SYSCTL_CONF}.tmp" "$SYSCTL_CONF" ||
    warn "could not persist kernel parameters to ${SYSCTL_CONF}"
  log "kernel parameter baseline applied (${changed} changed); persisted in ${SYSCTL_CONF}"
}

# TCP BBR + fq: long-haul origin fetches and downloads gain throughput.
# Never fails the install: a kernel without bbr only gets a note, and an
# algorithm the operator chose (anything but the kernel defaults cubic/reno)
# is kept.
bbr_available() {
  grep -qw bbr "${SYSCTL_ROOT}/net/ipv4/tcp_available_congestion_control" 2>/dev/null
}

enable_bbr() {
  local current
  [ "$BBR_ENABLED" = true ] || { log "$(msg '已按 --no-bbr 保持现有 TCP 拥塞控制' 'TCP congestion control kept as it is (--no-bbr)')"; return 0; }
  [ "$SKIP_SYSCTL_TUNING" = true ] && { log "$(msg '已按 --skip-sysctl-tuning 保持现有 TCP 拥塞控制' 'TCP congestion control kept as it is (--skip-sysctl-tuning)')"; return 0; }
  current=$(tr -d '[:space:]' <"${SYSCTL_ROOT}/net/ipv4/tcp_congestion_control" 2>/dev/null) || current=''
  case "$current" in
    ''|cubic|reno|bbr) ;;
    *) warn "$(msg "当前 TCP 拥塞控制为 ${current}（管理员已设置），未改为 BBR；如需保持现状可加 --no-bbr，如需 BBR 请手动修改 net.ipv4.tcp_congestion_control" "TCP congestion control is ${current} (set by the operator) and was not switched to BBR; add --no-bbr to keep it, or change net.ipv4.tcp_congestion_control by hand for BBR")"
       return 0 ;;
  esac
  modprobe tcp_bbr >/dev/null 2>&1 || true
  if ! bbr_available; then
    warn "$(msg "内核不支持 BBR（tcp_available_congestion_control 无 bbr，modprobe tcp_bbr 失败），保持 ${current:-现有} 拥塞控制" "the kernel has no BBR (bbr is not in tcp_available_congestion_control and modprobe tcp_bbr failed); keeping ${current:-the current} congestion control")"
    return 0
  fi
  mkdir -p "$(dirname -- "$BBR_SYSCTL_CONF")" "$(dirname -- "$BBR_MODULES_CONF")" &&
    printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' >"${BBR_SYSCTL_CONF}.tmp" &&
    chmod 0644 "${BBR_SYSCTL_CONF}.tmp" && mv -f "${BBR_SYSCTL_CONF}.tmp" "$BBR_SYSCTL_CONF" &&
    printf 'tcp_bbr\n' >"${BBR_MODULES_CONF}.tmp" &&
    chmod 0644 "${BBR_MODULES_CONF}.tmp" && mv -f "${BBR_MODULES_CONF}.tmp" "$BBR_MODULES_CONF" ||
    { warn "$(msg "无法写入 ${BBR_SYSCTL_CONF} / ${BBR_MODULES_CONF}，未开启 BBR" "could not write ${BBR_SYSCTL_CONF} / ${BBR_MODULES_CONF}; BBR not enabled")"; return 0; }
  sysctl --system >/dev/null 2>&1 || true
  current=$(tr -d '[:space:]' <"${SYSCTL_ROOT}/net/ipv4/tcp_congestion_control" 2>/dev/null) || current=''
  if [ "$current" = bbr ]; then
    log "$(msg "已开启 TCP BBR + fq，持久化在 ${BBR_SYSCTL_CONF}" "TCP BBR + fq enabled; persisted in ${BBR_SYSCTL_CONF}")"
  else
    warn "$(msg "已写入 ${BBR_SYSCTL_CONF}，但当前拥塞控制仍为 ${current:-?}（其他 sysctl 配置覆盖？），重启后生效或手动检查" "${BBR_SYSCTL_CONF} written but congestion control is still ${current:-?} (overridden by another sysctl file?); check by hand or after a reboot")"
  fi
}

configure_firewall() {
  [ "$SKIP_FIREWALL" = true ] && return 0
  warn 'firewall was not changed; allow the configured Gateway/OpenResty ports in the host policy'
}

# install-node.sh check: read-only contract of a finished node. A fresh
# install must pass every item; exit 1 otherwise.
check_installed() {
  local ok=true value port version path listen qdisc
  check_ok() { log "OK   $*"; }
  check_bad() { warn "$*"; ok=false; }
  check_info() { log "     $*"; }
  for value in "$SERVICE_NAME" cdnca-edge-agent-helper.socket; do
    if systemctl is-active --quiet "$value"; then check_ok "$value active"
    else check_bad "$(msg "$value 不是 active（journalctl -u $value -n 100）" "$value is not active (journalctl -u $value -n 100)")"; fi
  done
  value=$(systemctl show "$SERVICE_NAME" -p KillMode --value 2>/dev/null)
  if [ "$value" = process ]; then check_ok "$(msg 'KillMode=process（重启 Agent 不断四层）' 'KillMode=process (an Agent restart keeps layer 4 sessions)')"
  else check_bad "$(msg "KillMode=${value:-?}，应为 process（有 drop-in 覆盖了打包单元？）" "KillMode=${value:-?}, expected process (a drop-in overrides the packaged unit?)")"; fi
  value=$(systemctl show "$SERVICE_NAME" -p FragmentPath --value 2>/dev/null)
  if [ "$value" = "${SYSTEMD_PACKAGE_DIR}/${SERVICE_NAME}.service" ]; then check_ok "$(msg "打包单元 $value" "packaged unit $value")"
  else check_bad "$(msg "Agent 单元来自 ${value:-?}，应为打包单元 ${SYSTEMD_PACKAGE_DIR}/${SERVICE_NAME}.service（/etc 下的同名单元会让 helper 升级失效）" "the Agent unit comes from ${value:-?}, expected the packaged ${SYSTEMD_PACKAGE_DIR}/${SERVICE_NAME}.service (a same-named unit under /etc defeats helper upgrades)")"; fi
  if [ -n "$(find "$CONFIG_FILE" -maxdepth 0 -type f -perm 0600 2>/dev/null)" ] &&
    jq -e '.version == 2 and .dynamic_routing.enabled == true and .upgrade.enabled == true and .security_runtime.mode == "native"' "$CONFIG_FILE" >/dev/null 2>&1; then
    check_ok "$(msg "config.json（0600，dynamic_routing、upgrade 已启用，native 运行时）" "config.json (0600, dynamic_routing and upgrade enabled, native runtime)")"
  else check_bad "$(msg "$CONFIG_FILE 缺失、权限不是 0600，或 dynamic_routing/upgrade 未启用" "$CONFIG_FILE is missing, not 0600, or dynamic_routing/upgrade is off")"; fi
  for path in "${TRUST_DIR}/artifacts.json" "${TRUST_DIR}/control-execution.json" "${TRUST_DIR}/edge-execution.json" \
    "${TRUST_DIR}/installer-receipt.json" "${TLS_DIR}/upgrade-download-ca.pem"; do
    [ -n "$(find "$path" -maxdepth 0 -type f -perm 0400 2>/dev/null)" ] ||
      check_bad "$(msg "$path 缺失或不是只读 0400（节点无法验签升级）" "$path is missing or not read-only 0400 (the node cannot verify upgrades)")"
  done
  # Gateway session: an established connection of the Agent to the configured
  # Gateway port, or this Agent start logged a passed GatewayHello.
  value=$(jq -r '.gateway.address // empty' "$CONFIG_FILE" 2>/dev/null)
  port=${value##*:}
  if [ -n "$port" ] && ss -Htnp state established 2>/dev/null | grep -F '"edge-agent"' | grep -Eq "[]:.0-9a-fA-F]:${port}[[:space:]]"; then
    check_ok "$(msg "网关会话：已连 ${value}" "Gateway session: connected to ${value}")"
  elif journalctl -u "$SERVICE_NAME" _SYSTEMD_INVOCATION_ID="$(systemctl show "$SERVICE_NAME" -p InvocationID --value 2>/dev/null)" -o cat --no-pager 2>/dev/null |
    grep -Eq 'node network inventory report|gateway session ended; reconnecting established=true'; then
    check_ok "$(msg "网关会话：本次启动已与 ${value} 握手" "Gateway session: this start completed the handshake with ${value}")"
  else check_bad "$(msg "网关会话：未连上 ${value:-?}（journalctl -u $SERVICE_NAME | grep 'gateway session'）" "Gateway session: not connected to ${value:-?} (journalctl -u $SERVICE_NAME | grep 'gateway session')")"; fi
  if install_state_has step=done; then check_ok "$(msg "install-state 记录已完成（${INSTALL_STATE_FILE}）" "install-state record finished ($INSTALL_STATE_FILE)")"
  else check_bad "$(msg "安装未完成（$INSTALL_STATE_FILE 无 step=done）：在原安装命令最后一个参数后面加上 --resume 续装" "the installation did not finish ($INSTALL_STATE_FILE has no step=done): rerun the original install command with --resume")"; fi
  version=$(/usr/local/openresty/bin/openresty -V 2>&1) || version=''
  value=$(jq -r '.openresty.version // empty' "$CONFIG_FILE" 2>/dev/null)
  if [ -n "$value" ] && grep -Fq "openresty/${value}" <<<"$version"; then check_ok "openresty ${value}"
  else check_bad "$(msg "openresty -V 不是 config.json 声明的 ${value:-?}：$(head -n 1 <<<"$version")" "openresty -V differs from ${value:-?} declared in config.json: $(head -n 1 <<<"$version")")"; fi
  if grep -Fq -- '--with-http_v3_module' <<<"$version"; then check_ok 'openresty http_v3'
  else check_bad "$(msg 'openresty 缺 http_v3 模块' 'openresty lacks the http_v3 module')"; fi
  if grep -iq ja4 <<<"$version"; then check_ok 'openresty JA4'
  else check_bad "$(msg 'openresty 缺 JA4 模块' 'openresty lacks the JA4 module')"; fi
  if [ -x "${NATIVE_ROOT}/current/runtime/openresty/luajit/bin/luajit" ]; then check_ok "$(msg 'luajit 存在（EDGE_WEBP 前提）' 'luajit present (EDGE_WEBP prerequisite)')"
  else check_bad "$(msg "${NATIVE_ROOT}/current/runtime/openresty/luajit/bin/luajit 缺失（节点不声明 EDGE_WEBP）" "${NATIVE_ROOT}/current/runtime/openresty/luajit/bin/luajit is missing (the node does not declare EDGE_WEBP)")"; fi
  # OpenResty starts with the first published site; before that 18080 is closed.
  listen=$(ss -Hltn 'sport = :18080' 2>/dev/null || true)
  if [ -z "$listen" ]; then check_info "$(msg '127.0.0.1:18080 未监听：发布首个站点后 Agent 才启动 OpenResty，届时 /healthz 应为 204' '127.0.0.1:18080 is not listening: the Agent starts OpenResty with the first published site; /healthz must then answer 204')"
  else
    value=$(curl -s -o /dev/null -m 5 -w '%{http_code}' http://127.0.0.1:18080/healthz 2>/dev/null || true)
    if [ "$value" = 204 ]; then check_ok '/healthz 204'; else check_bad "/healthz ${value:-000}$(msg '（应为 204）' ' (expected 204)')"; fi
  fi
  check_info "$(msg '节点包' 'node package') $(jq -r '(.version // "?") + " " + (.source.commit // "?")' "${NATIVE_ROOT}/current/release.manifest.json" 2>/dev/null)"
  check_info "node_id $(jq -r '.node_id // "?"' "${IDENTITY_DIR}/identity.json" 2>/dev/null)"
  value=$(ip -d link show 2>/dev/null | grep -c 'prog/xdp' || true)
  check_info "XDP: ${value:-0}"
  # BBR is advisory: --no-bbr, an operator algorithm or an old kernel is not a failure.
  value=$(tr -d '[:space:]' <"${SYSCTL_ROOT}/net/ipv4/tcp_congestion_control" 2>/dev/null) || value=''
  qdisc=$(tr -d '[:space:]' <"${SYSCTL_ROOT}/net/core/default_qdisc" 2>/dev/null) || qdisc=''
  if [ "$value" = bbr ]; then check_ok "$(msg "TCP 拥塞控制 bbr，qdisc ${qdisc:-?}" "TCP congestion control bbr, qdisc ${qdisc:-?}")"
  else check_info "$(msg "提示：TCP 拥塞控制 ${value:-?}，qdisc ${qdisc:-?}（未开启 BBR；安装时加了 --no-bbr、管理员另设算法或内核不支持）" "note: TCP congestion control ${value:-?}, qdisc ${qdisc:-?} (BBR is off: --no-bbr, an operator algorithm or no kernel support)")"; fi
  "$ok"
}

# 节点安装完成简版摘要（屏幕；不含安装令牌与注册密钥）。
node_install_summary() {
  local node_id transport
  node_id=$(jq -r '.node_id // empty' "${IDENTITY_DIR}/identity.json" 2>/dev/null) || node_id=''
  transport=$GATEWAY_TRANSPORT
  [ "$transport" != ws ] || transport="ws ($(msg 'WebSocket 隧道' 'WebSocket tunnel')${GATEWAY_TUNNEL_HOST:+, $GATEWAY_TUNNEL_HOST})"
  {
    printf '\n%s\n' '================================================================'
    printf '  %s\n' "$(msg 'CDNCA 节点安装完成' 'CDNCA node installed')"
    printf '%s\n' '================================================================'
    printf '%s %s\n' "$(msg '节点 ID：' 'Node ID:')" "${node_id:-$(msg '见' 'see') ${IDENTITY_DIR}/identity.json}"
    [ -z "$NODE_NAME" ] || printf '%s %s\n' "$(msg '节点名称：' 'Node name:')" "$NODE_NAME"
    printf '%s %s\n' "$(msg '所属主控：' 'Control plane:')" "$CONTROL_PLANE"
    printf '%s %s  %s %s\n' "$(msg '网关地址：' 'Gateway:')" "$GATEWAY_ADDRESS" "$(msg '传输方式：' 'transport:')" "$transport"
    printf '%s\n' "$(msg '需要在防火墙/云安全组放行（入站）：' 'Open inbound in the host firewall / cloud security group:')"
    printf '  TCP 80, TCP 443  %s\n' "$(msg '网站 HTTP/HTTPS' 'website HTTP/HTTPS')"
    printf '  UDP 443          %s\n' "$(msg '网站 HTTP/3（站点开启 HTTP/3 时）' 'website HTTP/3 (when enabled on a site)')"
    printf '  %s\n' "$(msg "四层转发端口按管理端配置另行放行；出站需能访问网关 ${GATEWAY_ADDRESS}。" "Open layer-4 forwarding ports as configured in the console; outbound must reach ${GATEWAY_ADDRESS}.")"
    printf '%s %s check\n' "$(msg '核对：' 'Verify:')" "$INSTALLER_COPY"
    # 18080 只在发布首个站点后由 Agent 启动的 OpenResty 监听；首装核对用 check。
    printf '%s http://127.0.0.1:18080/healthz %s\n' "$(msg '发布首个站点后的本机探针：' 'Local probe once the first site is published:')" "$(msg '（应为 204；无站点时未监听属正常）' '(expect 204; not listening before any site is normal)')"
    printf '%s journalctl -u %s%s\n' "$(msg '日志：' 'Logs:')" "$SERVICE_NAME" "${PROGRESS_LOG:+; $PROGRESS_LOG}"
    printf '%s /usr/libexec/cdnca-edge-agent/uninstall.sh\n' "$(msg '卸载：' 'Uninstall:')"
    printf '%s\n' '================================================================'
  } >&2
}

# >>> BEGIN node-time-sync (generated from scripts/lib/node-time-sync.sh; do not edit here)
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
# <<< END node-time-sync

main() {
  # Used by the signed management bundle before consuming its activation code.
  # Verification/extraction only: no enrollment, global links or service writes.
  if [ "${1:-}" = --verify-native-package ]; then
    [ "$#" -eq 4 ] || fail 'verification requires archive, independent trust and a new destination'
    verify_native_package "$2" "$3" "$4"
    return
  fi
  install_lang_init "$@"
  set -- ${INSTALL_ARGS[@]+"${INSTALL_ARGS[@]}"}
  if [ "${1:-}" = check ]; then
    [ "$#" -eq 1 ] || fail 'usage: install-node.sh check [--lang zh|en]'
    [ "$EUID" -eq 0 ] || fail 'run the check as root'
    INSTALL_KEEP=true
    check_installed
    return
  fi
  if [ "${1:-}" = repair-clock ]; then
    [ "$#" -eq 1 ] || fail 'usage: install-node.sh repair-clock'
    cdnca_prepare_time_sync
    return
  fi
  parse_args "$@"
  install_lang_prompt
  read_enrollment_token
  reuse_saved_control_plane_ca
  progress_init
  progress_stage
  run_preflight
  assert_blank_host
  if "$REINSTALL"; then
    "$REGISTRATION_KEY_STDIN" || fail "$(msg '换主控请使用新主控的注册命令' 'use the new controller registration command with --registration-key-stdin')"
    reinstall_node
    return
  fi
  "$RESUME" || install_state_begin
  keep_installer_copy "${BASH_SOURCE[0]}"
  progress_stage
  quiesce_package_automation
  # A freshly booted host runs unattended-upgrades, which holds the dpkg lock
  # for minutes; APT_CONFIG is read in addition to the system configuration.
  [ -n "$TEMP_DIR" ] || TEMP_DIR=$(mktemp -d -t cdnca-edge-install.XXXXXX)
  printf 'DPkg::Lock::Timeout "900";\n' >"$TEMP_DIR/apt-lock.conf"
  export APT_CONFIG="$TEMP_DIR/apt-lock.conf"
  if ! require_commands; then install_dependencies; fi
  require_commands || fail 'required commands are still missing after dependency installation'
  if systemd-detect-virt --container --quiet; then
    log "$(msg '容器继承宿主时间' 'container inherits host time')"
  else
    cdnca_prepare_time_sync || fail 'CLOCK_SYNC_SETUP_FAILED: see the clock recovery reason above'
  fi
  check_control_clock_after_sync
  load_console_defaults
  normalise_defaults
  check_gateway_reachable
  ssh_guard_setup
  progress_stage
  prepare_control_plane_ca
  fetch_ed25519_tool
  # The pinned upgrade trust carries the offline root pin install_trust_material verifies signer-trust.json with.
  install_upgrade_trust
  install_trust_material
  progress_stage
  download_agent
  progress_stage
  preflight_native_runtime
  prepare_native_worker_account
  activate_native_package
  install_ed25519_tool
  install_agent_packaging
  relabel_selinux
  start_packaging_helper
  progress_stage
  # Register only after every local preflight passed, so a host that cannot
  # be installed never appears in the pending list.
  if "$RESUME" && [ -f "${IDENTITY_DIR}/identity.json" ]; then
    log "$(msg '续装：本机已向网关注册（身份文件已存在），跳过注册' 'resume: this host is already registered with the Gateway (identity file exists), skipping registration')"
  elif "$RESUME" && [ -d "${IDENTITY_DIR}.enrolling" ] && [ -n "$REGISTRATION_KEY" ] && recover_registered_identity; then
    :
  else
    # A one-time token is consumed by the enrollment it started; the
    # controller cannot hand that identity back without a reusable credential.
    if "$RESUME" && [ -d "${IDENTITY_DIR}.enrolling" ] && [ -z "$REGISTRATION_KEY" ]; then
      warn "$(msg '一次性安装令牌无法取回已签发的身份。若注册未能完成，请先核对主控中的签发记录。' 'A one-time token cannot retrieve a previously issued identity. If registration fails, check the enrollment history first.')"
    fi
    if [ -n "$REGISTRATION_KEY" ]; then register_node; fi
    enroll
  fi
  write_config
  progress_stage
  detect_xdp
  configure_firewall
  tune_sysctl
  enable_bbr
  progress_stage
  setup_service
  verify_agent_connected
  install_state_add step=done
  log "edge-agent installed and enrolled; identity is ${IDENTITY_DIR}/identity.json"
  node_install_summary
  node_next_steps
  progress_done
}

main "$@"
