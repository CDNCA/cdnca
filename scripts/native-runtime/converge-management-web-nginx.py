#!/usr/bin/env python3
"""Root-operated, one-shot convergence of an installed management Web nginx.conf.

Upgrades never rewrite /etc/cdnca-control/nginx.conf (only fresh installs run
install-control.sh write_nginx_config), and the native upgrade runner is
sandboxed read-only for /etc, so existing hosts need this explicit step to get
the fresh-install gzip / HTTP/2 / hashed-asset cache settings.

  check     print the unified diff; changes nothing
  apply     CAS-convert, `nginx -t`, atomic replace, reload, local probe;
            restores the original file and reloads again on any failure
  rollback  restore the pre-convergence backup written by apply

Only the exact installer edits are made (including the website root fallback,
asset cache rule, /favicon.ico and /robots.txt, the sandboxed /site/t/ of
theme plugin page bundles, the root entry (theme bundle or built-in website,
else a redirect to /dashboard/ keeping the query string; a hand-added
unconditional root redirect is replaced by it), the node installer served
from the active release, the /dashboard console entry without a trailing
slash, the log and website content JSON gzip, the favicon fallback, dropping
the billing bridge downloads location older installers wrote,
WebSocket upgrades under /v1/ (the console SSH terminal), the public
status page's upstream Cache-Control (/v1/status-page/public), the node
WebSocket tunnel /agent/v1/ to the local Gateway, the client's own
X-Real-IP / X-Forwarded-For passed as X-Cdnca-Client-* for 源IP请求头, and brotli_static
where libnginx-mod-http-brotli-static is installed); CDN origin authentication
enabled by install-control.sh origin-auth is kept and extends to the added
locations; any other local drift is refused.
"""
import argparse
import difflib
import fcntl
import hashlib
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import time

CONFIG = Path('/etc/cdnca-control/nginx.conf')
GATEWAY_ENV = Path('/etc/cdnca-control/gateway.env')
RUNTIME = Path('/var/lib/cdnca-control/nginx-runtime')
LOCK = Path('/run/lock/cdnca-management-release.lock')
NGINX = Path('/usr/sbin/nginx')
UNIT = 'cdnca-control-web.service'
MARKER = '$cdnca_cache_control'
LIMIT = 1 << 20

HTTP_ADDITIONS = '''    gzip on;
    gzip_static on;
    gzip_vary on;
    gzip_proxied any;
    gzip_comp_level 5;
    gzip_min_length 1024;
    # API JSON is not compressed: nginx would weaken its ETag and break revision checks.
    gzip_types application/javascript text/javascript text/css image/svg+xml text/plain;

    # One server-level Cache-Control: a location add_header would drop the
    # inherited security headers. Only successful content-hashed Vite assets
    # are immutable; an empty value lets the brand-asset upstream policy pass.
    map "$status:$uri" $cdnca_cache_control {
        default "no-store";
        "~^(?:200|304):/(?:dashboard/)?assets/[^/]+-[-_A-Za-z0-9]{8,}\\.[^/]+$" "public, max-age=31536000, immutable";
        "~^(?:200|304):/v1/brand-assets/(?:favicon|logo|login_ad)$" "";
    }
'''
AUTH_LOCATION = '''        location ^~ /v1/auth/ {
            # Token-bearing credential responses are never compressed (BREACH).
            gzip off;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto https;
            proxy_pass http://127.0.0.1:8080;
        }
'''
# The control API trusts loopback as its proxy, so nginx must overwrite any
# client-supplied forwarding chain with the TCP peer instead of appending to it.
XFF_APPEND = '            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n'
XFF_PEER = '            proxy_set_header X-Forwarded-For $remote_addr;\n'
# The API refuses a request carrying both RFC 7239 Forwarded and X-Forwarded-For
# (source unknown), so every location clears the inbound Forwarded right before
# the canonical X-Forwarded-For. Convergence compares the form without it and
# adds it last, so hosts converged before this rule get it too.
FORWARDED_CLEAR = '            proxy_set_header Forwarded "";\n'
# 源IP请求头 (control-api internal/clientip) reads
# the client's own X-Real-IP / X-Forwarded-For, which nginx rewrites with its
# TCP peer: right after the canonical X-Forwarded-For every location passes
# the originals as X-Cdnca-Client-X-Real-IP / X-Cdnca-Client-X-Forwarded-For.
# Setting them replaces any of those names the client sent (an empty original
# sends none). Compared without them and added last, like FORWARDED_CLEAR.
CLIENT_HEADERS = ('            proxy_set_header X-Cdnca-Client-X-Real-IP $http_x_real_ip;\n'
                  '            proxy_set_header X-Cdnca-Client-X-Forwarded-For $http_x_forwarded_for;\n')


def strip_forwarded(text):
    return text.replace(XFF_PEER + CLIENT_HEADERS, XFF_PEER).replace(FORWARDED_CLEAR + XFF_PEER, XFF_PEER)


def render_forwarded(text):
    return strip_forwarded(text).replace(XFF_PEER, FORWARDED_CLEAR + XFF_PEER + CLIENT_HEADERS)
LISTEN = re.compile(r'(?m)^        listen ((?:\[[0-9A-Fa-f:]+\]:|[0-9.]+:)?([0-9]{1,5})) ssl( http2)?;$')
SITE_ROOT_OLD = '''        location / {
            try_files $uri $uri/ /index.html;
        }
'''
SITE_ROOT = '''        # The public website (apps/control-site, static/web/site) answers every
        # path outside the console; a release without it keeps the console entry.
        location / {
            try_files $uri /site/index.html /index.html;
        }
'''
SITE_CACHE = '        "~^(?:200|304):/site/assets/[^/]+-[-_A-Za-z0-9]{8,}\\.[^/]+$" "public, max-age=31536000, immutable";\n'
SITE_FILES = '''        location = /favicon.ico { access_log off; log_not_found off; try_files /site/favicon.ico =404; }
        location = /robots.txt { try_files /site/robots.txt =404; }
'''
SITE_FILES_ANCHOR = '        location = /downloads/gateway-ca.pem {\n'
# Theme plugin page bundles (site-theme C): /site/t/ serves the installed
# bundles (${DATA_DIR}/site-themes) under the sandbox CSP and a credential-less
# Access-Control-Allow-Origin: *; the built-in website (/site/index.html,
# /site/assets/) is unchanged and unsandboxed; location / falls back to the
# active bundle's entry (site-themes/current.html) when there is one.
SITE_THEME_ROOT_OLD = '''        # Theme plugin page bundles (/site/t/<theme-id>/<version>/, installed by
        # control-api): sandboxed without allow-same-origin, in an opaque origin
        # that cannot read the console's cookies or storage. Only here: the
        # built-in website (/site/index.html, /site/assets/) is not sandboxed.
        # Headers set here replace the server's, so those are repeated.
        # A raw /site/t/ request with a dot segment (../, %2e%2e, dot files,
        # also behind an encoded slash) is refused before nginx normalizes it
        # into a path outside the bundles.
        if ($request_uri ~ "^/site/t/(?:[^?]*(?:/|%2[fF]))?(?:\\.|%2[eE])") { return 404; }
        location ^~ /site/t/ {
            alias /var/lib/cdnca-control/site-themes/;
            limit_except GET { deny all; }
            add_header Cache-Control $cdnca_cache_control always;
            add_header X-Content-Type-Options "nosniff" always;
            add_header X-Frame-Options "DENY" always;
            add_header Referrer-Policy "strict-origin-when-cross-origin" always;
            add_header Content-Security-Policy "sandbox allow-scripts allow-forms allow-popups allow-popups-to-escape-sandbox allow-top-navigation-by-user-activation; default-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'" always;
            # Module scripts, fonts and fetches of the opaque origin are CORS
            # requests (Origin: null); never with credentials.
            add_header Access-Control-Allow-Origin "*" always;
            error_page 403 404 405 500 502 503 504 /site/t/.error;
            # Bundle paths never start a segment with a dot: those are
            # control-api's staging directories and link swaps.
            location ~ ^/site/t/(?:.*/)?\\. { return 404; }
            location = /site/t/.error {
                internal;
                default_type text/plain;
                return 200 "error\\n";
            }
        }
        # The website answers every path outside the console.
        location / {
            try_files $uri @website;
        }
        # The active page bundle's entry (control-api links site-themes/current.html
        # to it; an internal redirect into /site/t/, under its CSP), else the
        # release's built-in website, else the console entry.
        location @website {
            if (-f /var/lib/cdnca-control/site-themes/current.html) { rewrite ^ /site/t/current.html last; }
            try_files /site/index.html /index.html;
        }
'''
# The root entry: the theme bundle or the built-in website answers / when
# either exists; only without a site entry does / redirect to the console
# (the SPA's React Router basename is /dashboard, so index.html at / was a
# blank page), keeping the query string. Exact match only: /v1/, /health/*
# and /downloads/ keep their own locations. Hosts installed before this
# block carry SITE_THEME_ROOT_OLD; converging inserts it, byte for byte as
# install-control.sh write_nginx_config renders it now.
ROOT_ENTRY = '''        # The root is the website entry when a theme bundle or the built-in
        # website exists; only without either does it redirect to the
        # console (query string kept): the SPA is mounted under /dashboard
        # (React Router basename), so index.html at / is blank. Exact match
        # only, so /v1/, /health/* and /downloads/ are unaffected.
        # converge-management-web-nginx.py adds the same block to hosts
        # installed before it (upgrades never rewrite nginx.conf).
        location = / {
            if (-f /var/lib/cdnca-control/site-themes/current.html) { rewrite ^ /site/t/current.html last; }
            try_files /site/index.html @console_entry;
        }
        location @console_entry {
            absolute_redirect off;
            return 302 /dashboard/$is_args$args;
        }
'''
SITE_THEME_ROOT = SITE_THEME_ROOT_OLD.replace(
    '        # The website answers every path outside the console.\n',
    ROOT_ENTRY + '        # The website answers every path outside the console.\n', 1)
# A root redirect added by hand before this step (the blank-page workaround)
# sends / to the console even when a site entry exists; converging replaces
# that exact block with ROOT_ENTRY instead of leaving a duplicate location.
HAND_ROOT_ENTRY = re.compile(r'(?m)^[ \t]*location[ \t]+=[ \t]*/[ \t]*\{[ \t]*\n'
                             r'(?:[ \t]*absolute_redirect[ \t]+off;[ \t]*\n)?'
                             r'[ \t]*(?:rewrite[ \t]+\^[ \t]+/dashboard/[ \t]+redirect;'
                             r'|return[ \t]+30[12][ \t]+/dashboard/(?:\$is_args\$args)?;)[ \t]*\n'
                             r'[ \t]*\}[ \t]*\n')
# The node installer follows the active release (64771331e), so a management
# upgrade refreshes it; releases without it fall back to the published copy.
NODE_INSTALLER = '''        # Served from the active release so a management upgrade refreshes the
        # node installer; releases that predate it fall back to the copy
        # published at install time.
        location = /downloads/install-node.sh {
            root /data/cdnca-native-root/cdnca/current/static/web;
            default_type text/x-shellscript;
            try_files $uri @published_node_installer;
        }
        location @published_node_installer {
            root /var/lib/cdnca-control;
            default_type text/x-shellscript;
            try_files /downloads/install-node.sh =404;
        }
'''
NODE_INSTALLER_ANCHOR = '        location ^~ /downloads/ {\n'
# /dashboard without the trailing slash (bbdf331bf); hosts fixed by hand
# before this step (73, 10-27) may carry the block without the comment.
DASHBOARD_ENTRY = '''        # /dashboard without a trailing slash is the console entry too; otherwise it
        # falls to location / -> @website and serves the public website shell.
        location = /dashboard {
            rewrite ^ /index.html break;
        }
'''
DASHBOARD_ENTRY_BLOCK = re.compile(r'(?m)^[ \t]*location[ \t]+=[ \t]*/dashboard[ \t]*\{[ \t]*\n'
                                   r'[ \t]*rewrite[ \t]+\^[ \t]+/index\.html[ \t]+break;[ \t]*\n[ \t]*\}[ \t]*\n')
DASHBOARD_ANCHOR = '        location /dashboard/ {\n'
# The public status page /status/ (apps/web second entry, status/index.html).
# location / only matches files, so the directory URL fell to @website and the
# website's 404 page showed instead of the page's own "not enabled" notice
# The page itself talks to /v1/status-page/public.
STATUS_ENTRY = '''        # The public status page: /status/ is a directory, which location / does not
        # serve (try_files $uri only matches files), so it would fall to @website.
        location = /status {
            absolute_redirect off;
            return 301 /status/$is_args$args;
        }
        location = /status/ {
            rewrite ^ /status/index.html break;
        }
'''
STATUS_ANCHOR = '        location ~* ^/(?:dashboard/)?(?:assets/'
STATUS_ENTRY_BLOCK = re.compile(r'(?m)^[ \t]*location[ \t]+=[ \t]*/status/?[ \t]*\{')
# Log/list GET reads compress their JSON; inserted at the
# top of location ^~ /v1/ so it inherits the proxy headers set there.
API_GZIP_ANCHOR = '        location ^~ /v1/ {\n            proxy_http_version 1.1;\n'
API_GZIP = '''        location ^~ /v1/ {
            # Log/list reads and the public website content are the only compressed
            # API JSON: they stream nothing and carry no credential or CSRF token (API
            # auth is a Bearer header, so BREACH has no secret to recover). The logs
            # send no ETag; the website content's ETag, weakened by gzip, still
            # revalidates (control-api compares If-None-Match weakly, RFC 9110).
            # Exact GET-only routes; exports, grants and POST actions stay plain.
            location ~ ^/v1/(?:(?:admin/)?(?:analytics/(?:logs/(?:access|block-events|blocks/(?:current|current-count|history)|cc-bans|cc-coordination|[a-z-]+/geo-evidence/[^/]+)|l4-session-logs)|audit-logs(?:/categories)?|observability/logs|billing-bridge/logs)|control-site/content)$ {
                gzip_types application/json;
                proxy_pass http://127.0.0.1:8080;
            }
            proxy_http_version 1.1;
'''
# Hosts converged by api-gzip alone (logs only) get the website content too.
API_GZIP_LOGS = '''        location ^~ /v1/ {
            # Log/list reads are the only compressed API JSON: they send no ETag (gzip
            # would weaken it), stream nothing, and carry no credential or CSRF token
            # (API auth is a Bearer header, so BREACH has no secret to recover).
            # Exact GET-only routes; exports, grants and POST actions stay plain.
            location ~ ^/v1/(?:admin/)?(?:analytics/(?:logs/(?:access|block-events|blocks/(?:current|current-count|history)|cc-bans|cc-coordination|[a-z-]+/geo-evidence/[^/]+)|l4-session-logs)|audit-logs(?:/categories)?|observability/logs|billing-bridge/logs)$ {
                gzip_types application/json;
                proxy_pass http://127.0.0.1:8080;
            }
            proxy_http_version 1.1;
'''
# The favicon falls back to the console's own favicon, not the logo (cb5635c28).
FAVICON_ERROR_OLD = '''        location = /v1/brand-assets/favicon {
            proxy_intercept_errors on;
            error_page 404 = @brand_logo_fallback;
'''
FAVICON_ERROR = FAVICON_ERROR_OLD.replace('@brand_logo_fallback', '@brand_favicon_fallback')
FAVICON_FALLBACK = '''        location @brand_favicon_fallback {
            if ($request_method !~ "^(GET|HEAD)$") { return 404; }
            rewrite ^ /dashboard/favicon.png last;
        }
'''
FAVICON_FALLBACK_ANCHOR = '        location @brand_logo_fallback {\n'
# Billing integration PHP modules location older installers wrote; the community
# edition ships no billing modules, so converging removes it.
BILLING_BRIDGE = '''        # Billing integration PHP modules (ADR 0019) ship with the active release.
        location ^~ /downloads/billing-bridge/ {
            root /data/cdnca-native-root/cdnca/current/static/web;
            try_files $uri =404;
            default_type application/zip;
        }
'''
# Node WebSocket tunnel (Q20, 547f9e6f1): nodes behind a CDN that forwards
# only 443 enroll and connect through /agent/v1/ (edge-agent falls back to it
# when the direct Gateway ports do not answer). Hosts installed before it got
# none, so /agent/v1/enroll fell to the website and answered 200 HTML.
# (proxy_ssl_name, Gateway agent port) come from gateway.env, the same values
# install-control.sh wrote ($GATEWAY_HOST, $GATEWAY_AGENT_PORT).
AGENT_TUNNEL_TEMPLATE = '''        # 节点 WebSocket 隧道（Q20，套 CDN 时节点经此 443 入口）：原样转给本机网关的通道端口，网关在同一端口
        # 区分 /agent/v1/tunnel 与 /agent/v1/enroll（ADR 0013 §4.2）。直连安装也开着，网关管理页可随时切 ws。
        location ^~ /agent/v1/ {{
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_ssl_server_name on;
            proxy_ssl_name {name};
            proxy_ssl_verify off;
            proxy_read_timeout 3600s;
            proxy_send_timeout 3600s;
            proxy_buffering off;
            proxy_pass https://127.0.0.1:{port};
        }}
'''
AGENT_TUNNEL_BLOCK = re.compile(re.escape(AGENT_TUNNEL_TEMPLATE.format(name='\0', port='\1'))
                                .replace(re.escape('\0'), r'[A-Za-z0-9.:-]{1,253}').replace(re.escape('\1'), r'[0-9]{1,5}'))
DEFAULT_AGENT = ('localhost', 20407)
AGENT_HOST = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.:-]{0,252}$')


# WebSocket upgrades under /v1/ (the console SSH terminal):
# "Connection: upgrade" only when the client asked for it, so plain API
# requests keep the connection header they had before.
BRAND_CACHE = '        "~^(?:200|304):/v1/brand-assets/(?:favicon|logo|login_ad)$" "";\n'
# The public status page sets its own Cache-Control (200/304 "public,
# no-cache" with an ETag, the closed page's 404 "no-store"); an empty value
# keeps nginx from adding a second, conflicting "no-store" line.
STATUS_PAGE_CACHE = '        "~^(?:200|304|404):/v1/status-page/public$" "";\n'
WS_MAP_ANCHOR = BRAND_CACHE + STATUS_PAGE_CACHE + '    }\n'
WS_MAP = '''    # WebSocket upgrades under /v1/ (the console SSH terminal); other requests
    # keep "Connection: close" to the API exactly as before.
    map $http_upgrade $connection_upgrade {
        default upgrade;
        '' close;
    }
'''
WS_HEADERS = '            proxy_set_header Upgrade $http_upgrade;\n            proxy_set_header Connection $connection_upgrade;\n'

def agent_tunnel(agent):
    name, port = agent
    if not AGENT_HOST.match(name) or not 1 <= int(port) <= 65535:
        raise ValueError('invalid Gateway agent endpoint for /agent/v1/')
    return AGENT_TUNNEL_TEMPLATE.format(name=name, port=int(port))


def gateway_agent(path=GATEWAY_ENV):
    """(proxy_ssl_name, agent port) from the co-located Gateway's gateway.env;
    the installer defaults when there is none (standalone Gateway elsewhere)."""
    if not os.path.lexists(path):
        return DEFAULT_AGENT
    values = {}
    for line in read_owned(path)[0].decode('utf-8').splitlines():
        key, sep, value = line.partition('=')
        if sep:
            values[key] = value
    try:
        port = int(values.get('CDNCA_GATEWAY_AGENT_ADDR', '').rpartition(':')[2])
        host = values.get('CDNCA_GATEWAY_AGENT_PUBLIC_ENDPOINT', '').rpartition(':')[0].strip('[]')
    except ValueError:
        raise ValueError(f'{path} has no valid CDNCA_GATEWAY_AGENT_ADDR') from None
    agent = (host or DEFAULT_AGENT[0], port)
    agent_tunnel(agent)
    return agent


# The website's precompressed .br, where the distribution's brotli_static
# module is installed; never on a
# BaoTa host, whose own nginx cannot load it.
BROTLI_MODULE = Path('/usr/lib/nginx/modules/ngx_http_brotli_static_module.so')
BROTLI_LOAD = f'load_module {BROTLI_MODULE};\n'
STATIC_ASSETS = '''        location ~* ^/(?:dashboard/)?(?:assets/.*|.*\\.(?:css|js|mjs|map|json|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf))$ {
            rewrite ^/dashboard/(.*)$ /$1 break;
            try_files $uri =404;
'''
BROTLI_STATIC = '            brotli_static on;\n'
BAOTA_DOWNLOAD = '    # 宝塔环境节点升级下载直连端口'
# A plain host's http block ends with the empty line of node_download_server.
HTTP_END_OLD = '\n    }\n}\n'
HTTP_END = '\n    }\n\n}\n'
EDITS = (  # (exact anchor line, replacement), each anchor must occur exactly once
    ('    keepalive_timeout 65;\n', '    keepalive_timeout 65;\n' + HTTP_ADDITIONS),
    ('        add_header Cache-Control "no-store" always;\n', '        add_header Cache-Control $cdnca_cache_control always;\n'),
    ('        location ^~ /v1/ {\n', AUTH_LOCATION + '        location ^~ /v1/ {\n'),
)


# `control-api control-host bind` adds a copy of the
# management server for the bound domain between these markers, right after
# the installer's server. Convergence works on the installer's server alone
# and derives the domain copy from the converged result again.
BIND_BEGIN = '    # cdnca-host-bind begin (control-api control-host bind)\n'
BIND_END = '    # cdnca-host-bind end\n'
BIND_BLOCK = re.compile(r'\n' + re.escape(BIND_BEGIN) + r'(.*?)' + re.escape(BIND_END), re.S)
MAIN_SERVER = re.compile(r'\n    server \{\n        listen [^\n]* ssl(?: http2)?;\n        server_name _;\n.*?\n    \}\n', re.S)
CERT_LINE = re.compile(r'(?m)^        ssl_certificate(_key)? [^\n]*;\n')


# CDN origin authentication (install-control.sh origin-auth / --origin-auth,
# origin_auth_apply_nginx): the http block includes origin-auth.conf right
# after the plan source include, and every proxy location's X-Real-IP /
# X-Forwarded-For take $cdnca_client_ip, the forwarded one followed by an empty
# X-Cdnca-Origin-Key and X-Cdnca-Origin-Verified $cdnca_origin_verified, the
# map right after the include (1: key and visitor IP, key_only, 0; for
# control-api). Hosts rewritten before the map and that line have neither and
# get them here (their origin-auth.conf needs no change). Convergence works on
# the plain form and applies the same rewrite to the result, so locations it
# adds get the client IP too.
PLAN_SOURCE = '    include /etc/cdnca-upgrade/plan-source-nginx.conf;\n'
ORIGIN_AUTH_INCLUDE = '    include /etc/cdnca-control/origin-auth.conf;\n'
ORIGIN_AUTH_VERIFIED_MAP = ('    map "$cdnca_origin_ok:$cdnca_origin_peer" $cdnca_origin_verified '
                            '{ default 0; "1:" key_only; "~^1:." 1; }\n')
REAL_IP_PEER = '            proxy_set_header X-Real-IP $remote_addr;\n'
REAL_IP_CLIENT = '            proxy_set_header X-Real-IP $cdnca_client_ip;\n'
XFF_CLIENT_UNVERIFIED = '            proxy_set_header X-Forwarded-For $cdnca_client_ip;\n            proxy_set_header X-Cdnca-Origin-Key "";\n'
XFF_CLIENT = XFF_CLIENT_UNVERIFIED + '            proxy_set_header X-Cdnca-Origin-Verified $cdnca_origin_verified;\n'
ORIGIN_AUTH_TEXT = re.compile(r'cdnca_client_ip|cdnca_origin_(?:ok|peer|verified)|X-Cdnca-Origin-(?:Key|Verified)|origin-auth', re.I)


def replace_lines(text, old, new):
    """Replace whole lines only (awk's $0 == ...), never a deeper-indented one."""
    return re.sub(r'(?m)^' + re.escape(old), lambda _: new, text)


def split_origin_auth(text):
    """(plain installer text, whether origin-auth was enabled)."""
    if ORIGIN_AUTH_INCLUDE not in text:
        if ORIGIN_AUTH_TEXT.search(text):
            raise ValueError('origin-auth lines without its include; converge manually')
        return text, False
    if (text.count(ORIGIN_AUTH_INCLUDE) != 1 or text.count(PLAN_SOURCE) != 1 or
            text.count(PLAN_SOURCE + ORIGIN_AUTH_INCLUDE) != 1):
        raise ValueError('unexpected origin-auth include; converge manually')
    if text.count(ORIGIN_AUTH_VERIFIED_MAP) > 1:
        raise ValueError('unexpected origin-auth map; converge manually')
    plain = text.replace(PLAN_SOURCE + ORIGIN_AUTH_INCLUDE + ORIGIN_AUTH_VERIFIED_MAP, PLAN_SOURCE)
    plain = plain.replace(PLAN_SOURCE + ORIGIN_AUTH_INCLUDE, PLAN_SOURCE)
    plain = replace_lines(replace_lines(plain, REAL_IP_CLIENT, REAL_IP_PEER), XFF_CLIENT, XFF_PEER)
    plain = replace_lines(plain, XFF_CLIENT_UNVERIFIED, XFF_PEER)
    if ORIGIN_AUTH_TEXT.search(plain):
        raise ValueError('unexpected origin-auth lines; converge manually')
    return plain, True


def render_origin_auth(text):
    """origin_auth_apply_nginx on the converged plain text."""
    text = text.replace(PLAN_SOURCE, PLAN_SOURCE + ORIGIN_AUTH_INCLUDE + ORIGIN_AUTH_VERIFIED_MAP, 1)
    return replace_lines(replace_lines(text, REAL_IP_PEER, REAL_IP_CLIENT), XFF_PEER, XFF_CLIENT)


def split_bind(text):
    """(text without the bind block, (domain, cert, key) or None)."""
    blocks = BIND_BLOCK.findall(text)
    if not blocks:
        return text, None
    if len(blocks) != 1:
        raise ValueError('more than one bound-domain server block; converge manually')
    block = blocks[0]
    name = re.findall(r'(?m)^        server_name ([^ ;\n]+);$', block)
    cert = re.findall(r'(?m)^        ssl_certificate ([^ ;\n]+);$', block)
    key = re.findall(r'(?m)^        ssl_certificate_key ([^ ;\n]+);$', block)
    if len(name) != 1 or len(cert) != 1 or len(key) != 1:
        raise ValueError('unexpected bound-domain server block; converge manually')
    return BIND_BLOCK.sub('\n', text, count=1), (name[0], cert[0], key[0])


def render_bind(text, bound):
    """Insert the bound-domain copy of the (single) installer server."""
    if bound is None:
        return text
    domain, cert, key = bound
    servers = list(MAIN_SERVER.finditer(text))
    if len(servers) != 1:
        raise ValueError('expected exactly one installer management server for the bound domain')
    server = servers[0].group(0)[1:].replace('        server_name _;\n', f'        server_name {domain};\n', 1)
    server = CERT_LINE.sub(lambda m: f'        ssl_certificate_key {key};\n' if m[1] else f'        ssl_certificate {cert};\n', server)
    end = servers[0].end()
    return text[:end] + BIND_BEGIN + server + BIND_END + text[end:]


def converge(raw, brotli=False, agent=DEFAULT_AGENT):
    """Return (converged bytes, listen port). Raises ValueError for unknown input.
    brotli: the brotli_static module is installed on this host; agent: the
    local Gateway's (proxy_ssl_name, agent port) for a missing /agent/v1/."""
    if type(raw) is not bytes or not 1 <= len(raw) <= LIMIT or b'\r' in raw or b'\0' in raw:
        raise ValueError('unknown management nginx configuration')
    text, origin_auth = split_origin_auth(raw.decode('utf-8'))
    text, bound = split_bind(text)
    converged, port = converge_main(text.encode('utf-8'), brotli, agent)
    result = render_bind(converged.decode('utf-8'), bound)
    result = (render_origin_auth(result) if origin_auth else result).encode('utf-8')
    return (raw if result == raw else result), port


def converge_main(raw, brotli=False, agent=DEFAULT_AGENT):
    text = strip_forwarded(raw.decode('utf-8'))
    if 'proxy_set_header Forwarded' in text:
        raise ValueError('unexpected Forwarded configuration; converge manually')
    if re.search(r'X-Cdnca-Client-|\$http_x_real_ip', text, re.I):
        raise ValueError('unexpected client header forwarding; converge manually')
    if text.count('\nhttp {\n') != 1 or 'root /data/cdnca-native-root/cdnca/current/static/web;' not in text:
        raise ValueError('not an installer-generated management nginx configuration')
    listens = LISTEN.findall(text)
    if len(listens) != 1 or not 1 <= int(listens[0][1]) <= 65535:
        raise ValueError('expected exactly one public TLS listener')
    port = int(listens[0][1])
    if MARKER in text:
        before = (text.replace(SITE_CACHE, '', 1) if SITE_CACHE in text else text).replace(STATUS_PAGE_CACHE, '', 1)
        expected = (listens[0][2] == ' http2', HTTP_ADDITIONS in before, AUTH_LOCATION in text,
                    '        add_header Cache-Control $cdnca_cache_control always;\n' in text,
                    all(line == XFF_PEER for line in re.findall(r'(?m)^.*X-Forwarded-For.*\n', text)))
        if not all(expected):
            raise ValueError('partially converged configuration; refusing to guess')
        converged = converge_rest(text, brotli, agent).encode('utf-8')
        return (raw if converged == raw else converged), port
    if re.search(r'\bgzip|\bhttp2\b|location \^~ /v1/auth/', text):
        raise ValueError('local gzip/http2/auth customisation present; converge manually')
    for anchor, replacement in EDITS:
        if text.count(anchor) != 1:
            raise ValueError(f'anchor not found exactly once: {anchor.strip()}')
        text = text.replace(anchor, replacement)
    text = text.replace(XFF_APPEND, XFF_PEER)
    forwarded = re.findall(r'(?m)^.*X-Forwarded-For.*\n', text)
    if not forwarded or any(line != XFF_PEER for line in forwarded):
        raise ValueError('unexpected X-Forwarded-For configuration; converge manually')
    text = LISTEN.sub(lambda match: f'        listen {match[1]} ssl http2;', text, count=1)
    return converge_rest(text, brotli, agent).encode('utf-8'), port


def converge_rest(text, brotli, agent=DEFAULT_AGENT):
    text, tunnel = split_agent_tunnel(text, agent)
    # The status page rule goes first: WS_MAP_ANCHOR ends with it.
    text = converge_status_page_cache(text)
    text = converge_websocket(converge_api_gzip(converge_status(converge_dashboard(converge_node_installer(converge_site(text))))))
    text = drop_billing_bridge(converge_favicon(text))
    return render_forwarded(converge_http_end(converge_brotli(converge_agent_tunnel(text, tunnel), brotli)))


def converge_status_page_cache(text):
    """Leaves /v1/status-page/public's Cache-Control to control-api: one
    empty-valued map row right after the brand-asset row."""
    if STATUS_PAGE_CACHE in text:
        if text.count('/v1/status-page/public') != 1 or text.count(BRAND_CACHE + STATUS_PAGE_CACHE) != 1:
            raise ValueError('partially converged status page Cache-Control rule; converge manually')
        return text
    if '/v1/status-page/public' in text or text.count(BRAND_CACHE) != 1:
        raise ValueError('unexpected status page Cache-Control rule; converge manually')
    return text.replace(BRAND_CACHE, BRAND_CACHE + STATUS_PAGE_CACHE)


def converge_websocket(text):
    """Passes WebSocket upgrades under /v1/ (the console SSH terminal) to
    control-api; plain requests keep "Connection: close"."""
    if '$connection_upgrade' in text:
        if text.count(WS_MAP_ANCHOR + WS_MAP) != 1 or text.count(API_GZIP + WS_HEADERS) != 1 or \
                text.count('$connection_upgrade') != 2 or text.count('$http_upgrade') != 2:
            raise ValueError('partially converged /v1/ WebSocket upgrade; converge manually')
        return text
    if re.search(r'\$http_upgrade|proxy_set_header +(?:Upgrade|Connection)\b', text) or \
            text.count(WS_MAP_ANCHOR) != 1 or text.count(API_GZIP) != 1:
        raise ValueError('unexpected /v1/ upgrade headers; converge manually')
    return text.replace(WS_MAP_ANCHOR, WS_MAP_ANCHOR + WS_MAP).replace(API_GZIP, API_GZIP + WS_HEADERS)


def split_agent_tunnel(text, agent):
    """(text without the /agent/v1/ block, the block to put back): a host
    that has it keeps its own name and port; one without it gets agent's."""
    blocks = AGENT_TUNNEL_BLOCK.findall(text)
    rest = AGENT_TUNNEL_BLOCK.sub('', text, count=1)
    if len(blocks) > 1 or '/agent/v1' in rest:
        raise ValueError('unexpected /agent/v1/ location; converge manually')
    return rest, blocks[0] if blocks else agent_tunnel(agent)


def converge_agent_tunnel(text, tunnel):
    """The node WebSocket tunnel sits between the node installer locations and
    location ^~ /downloads/, as install-control.sh write_nginx_config has it."""
    if text.count(NODE_INSTALLER + NODE_INSTALLER_ANCHOR) != 1:
        raise ValueError('unexpected downloads locations for /agent/v1/; converge manually')
    return text.replace(NODE_INSTALLER + NODE_INSTALLER_ANCHOR, NODE_INSTALLER + tunnel + NODE_INSTALLER_ANCHOR)


def converge_favicon(text):
    """The favicon falls back to the console's favicon instead of the logo."""
    if '@brand_favicon_fallback' in text:
        if text.count(FAVICON_ERROR) != 1 or text.count(FAVICON_FALLBACK + FAVICON_FALLBACK_ANCHOR) != 1 or \
                text.count('@brand_favicon_fallback') != 2:
            raise ValueError('partially converged favicon fallback; converge manually')
        return text
    if text.count(FAVICON_ERROR_OLD) != 1 or text.count(FAVICON_FALLBACK_ANCHOR) != 1:
        raise ValueError('unexpected brand favicon locations; converge manually')
    return text.replace(FAVICON_ERROR_OLD, FAVICON_ERROR).replace(FAVICON_FALLBACK_ANCHOR, FAVICON_FALLBACK + FAVICON_FALLBACK_ANCHOR)


def drop_billing_bridge(text):
    """Removes the billing integration downloads location older installers
    wrote right after the node installer locations."""
    if BILLING_BRIDGE in text:
        if text.count(BILLING_BRIDGE) != 1 or text.count(NODE_INSTALLER + BILLING_BRIDGE + NODE_INSTALLER_ANCHOR) != 1:
            raise ValueError('unexpected billing bridge downloads; converge manually')
        return text.replace(BILLING_BRIDGE, '')
    if 'billing-bridge/ ' in text:
        raise ValueError('unexpected billing bridge downloads; converge manually')
    return text


def converge_brotli(text, brotli):
    """Loads brotli_static and serves the precompressed .br of static assets
    where the module is installed; a host without it keeps gzip_static only."""
    present = 'brotli' in text
    if present and not (text.startswith(BROTLI_LOAD) and text.count('brotli') == 2 and text.count(STATIC_ASSETS + BROTLI_STATIC) == 1):
        raise ValueError('unexpected brotli configuration; converge manually')
    if present or not brotli or BAOTA_DOWNLOAD in text:
        if present and not brotli:
            raise ValueError(f'brotli_static configured but {BROTLI_MODULE} is missing; converge manually')
        return text
    if text.count(STATIC_ASSETS) != 1 or 'load_module' in text:
        raise ValueError('unexpected static asset location; converge manually')
    return BROTLI_LOAD + text.replace(STATIC_ASSETS, STATIC_ASSETS + BROTLI_STATIC)


def converge_http_end(text):
    """A plain host's http block ends with the installer's empty line."""
    if BAOTA_DOWNLOAD in text or text.endswith(HTTP_END):
        return text
    if not text.endswith(HTTP_END_OLD):
        raise ValueError('unexpected end of the http block; converge manually')
    return text[:-len(HTTP_END_OLD)] + HTTP_END


def strip_hand_root_entry(text):
    """Drops a hand-added unconditional root redirect (and a standalone copy
    of ROOT_ENTRY outside its canonical place); converge_site then inserts
    the conditional root entry exactly once, in the installer's place."""
    hands = HAND_ROOT_ENTRY.findall(text)
    if len(hands) > 1:
        raise ValueError('more than one hand-added root redirect; converge manually')
    if hands:
        text = HAND_ROOT_ENTRY.sub('', text, count=1)
    if ROOT_ENTRY in text and SITE_THEME_ROOT not in text:
        if text.count(ROOT_ENTRY) != 1:
            raise ValueError('partially converged root entry; converge manually')
        text = text.replace(ROOT_ENTRY, '')
    return text


def converge_site(text):
    """Adds the public website's root fallback and asset cache rule,
    then its root favicon.ico and robots.txt, then the page bundle sandbox
    and the conditional root entry."""
    text = strip_hand_root_entry(text)
    if SITE_THEME_ROOT in text:
        if not (text.count(SITE_THEME_ROOT) == 1 and text.count(ROOT_ENTRY) == 1 and
                text.count('location = / {') == 1 and text.count('@console_entry') == 2 and
                text.count(SITE_CACHE) == 1 and text.count(SITE_FILES) == 1):
            raise ValueError('partially converged website sandbox; converge manually')
        return text
    if SITE_THEME_ROOT_OLD in text:
        # Installed (or converged) before the root entry: upgrades never
        # rewrite nginx.conf, so this step is what gives the host the
        # theme/website-or-console root instead of the blank SPA shell.
        if not (text.count(SITE_THEME_ROOT_OLD) == 1 and text.count(SITE_CACHE) == 1 and
                text.count(SITE_FILES) == 1 and 'location = / {' not in text and
                '@console_entry' not in text):
            raise ValueError('partially converged website sandbox; converge manually')
        return text.replace(SITE_THEME_ROOT_OLD, SITE_THEME_ROOT)
    if 'location = / {' in text or '@console_entry' in text:
        raise ValueError('unexpected root entry; converge manually')
    if not (SITE_ROOT in text and SITE_CACHE in text):
        if SITE_ROOT in text or SITE_CACHE in text or text.count(SITE_ROOT_OLD) != 1:
            raise ValueError('unexpected root location; converge manually')
        immutable = '        "~^(?:200|304):/(?:dashboard/)?assets/'
        lines = [line for line in text.splitlines(keepends=True) if line.startswith(immutable)]
        if len(lines) != 1:
            raise ValueError('unexpected asset cache rules; converge manually')
        text = text.replace(SITE_ROOT_OLD, SITE_ROOT).replace(lines[0], lines[0] + SITE_CACHE)
    return converge_site_files(text)


def converge_site_files(text):
    """Serves /favicon.ico and /robots.txt from the website bundle (static/web/site)."""
    if SITE_FILES not in text:
        if re.search(r'(?m)^\s*location = /(?:favicon\.ico|robots\.txt)\b', text) or text.count(SITE_FILES_ANCHOR) != 1:
            raise ValueError('unexpected favicon/robots locations; converge manually')
        text = text.replace(SITE_FILES_ANCHOR, SITE_FILES + SITE_FILES_ANCHOR)
    return converge_site_theme(text)


def converge_site_theme(text):
    """Serves the theme plugin page bundles at /site/t/ under the sandbox CSP,
    and falls back from / to the active bundle's entry when there is one."""
    if (re.search(r'Content-Security-Policy|Access-Control-|site-themes|location \^~ /(?:site|auth)/|location @website|location = / \{|@console_entry', text) or
            text.count(SITE_ROOT) != 1):
        raise ValueError('unexpected website locations or CSP; converge manually')
    return text.replace(SITE_ROOT, SITE_THEME_ROOT)


def converge_node_installer(text):
    """Serves /downloads/install-node.sh from the active release, falling back
    to the copy published at install time."""
    if NODE_INSTALLER in text:
        if text.count(NODE_INSTALLER) != 1 or (text.count(NODE_INSTALLER + NODE_INSTALLER_ANCHOR) +
                                               text.count(NODE_INSTALLER + BILLING_BRIDGE + NODE_INSTALLER_ANCHOR)) != 1:
            raise ValueError('partially converged node installer locations; converge manually')
        return text
    if re.search(r'install-node\.sh|@published_node_installer', text) or text.count(NODE_INSTALLER_ANCHOR) != 1:
        raise ValueError('unexpected node installer locations; converge manually')
    return text.replace(NODE_INSTALLER_ANCHOR, NODE_INSTALLER + NODE_INSTALLER_ANCHOR)


def converge_api_gzip(text):
    """Compresses the log/list GET reads' and the website content's JSON (no
    token; the content's weakened ETag still revalidates)."""
    if text.count(API_GZIP_LOGS) == 1 and text.count('gzip_types application/json;') == 1:
        text = text.replace(API_GZIP_LOGS, API_GZIP)
    if API_GZIP in text:
        if text.count(API_GZIP) != 1 or text.count('gzip_types application/json;') != 1:
            raise ValueError('partially converged API gzip location; converge manually')
        return text
    if 'application/json' in text or text.count(API_GZIP_ANCHOR) != 1:
        raise ValueError('unexpected /v1/ location or JSON gzip; converge manually')
    return text.replace(API_GZIP_ANCHOR, API_GZIP)


def converge_status(text):
    """Serves /status/ as the status page entry (and /status redirects to it).
    Any other hand-written /status location is drift, not overwritten."""
    if text.count(STATUS_ENTRY) == 1 and len(STATUS_ENTRY_BLOCK.findall(text)) == 2:
        return text
    if STATUS_ENTRY_BLOCK.search(text) or text.count(STATUS_ANCHOR) != 1:
        raise ValueError('unexpected /status location; converge manually')
    return text.replace(STATUS_ANCHOR, STATUS_ENTRY + STATUS_ANCHOR)


def converge_dashboard(text):
    """Serves /dashboard (no trailing slash) as the console entry; a block
    already added by hand (with or without the comment) is converged as is."""
    entries = re.findall(r'(?m)^\s*location\s*=\s*/dashboard\s*\{', text)
    if entries:
        if len(entries) != 1 or len(DASHBOARD_ENTRY_BLOCK.findall(text)) != 1:
            raise ValueError('unexpected /dashboard location; converge manually')
        return text
    if text.count(DASHBOARD_ANCHOR) != 1:
        raise ValueError('unexpected /dashboard/ location; converge manually')
    return text.replace(DASHBOARD_ANCHOR, DASHBOARD_ENTRY + DASHBOARD_ANCHOR)


def read_owned(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or
                info.st_mode & 0o022 or info.st_size > LIMIT):
            raise ValueError(f'unsafe file owner/mode/links: {path}')
        data = b''
        while chunk := os.read(fd, LIMIT + 1 - len(data)):
            data += chunk
        return data, info
    finally:
        os.close(fd)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    sync_dir(path.parent)


def replace(config, data, mode, run, nginx, runtime, expected):
    """Validate `data` with nginx -t, then atomically replace config if it still equals `expected`."""
    staged = config.with_name(f'.{config.name}.converge-{os.getpid()}')
    write_new(staged, data, mode)
    try:
        result = run([str(nginx), '-t', '-q', '-c', str(staged), '-p', str(runtime)],
                     capture_output=True, text=True, timeout=30, check=False)
        if result.returncode != 0:
            raise ValueError('nginx -t rejected the configuration; nothing changed:\n' + result.stderr.strip())
        if read_owned(config)[0] != expected:
            raise ValueError('configuration changed during preflight; nothing changed')
        os.replace(staged, config)
        sync_dir(config.parent)
    finally:
        if os.path.lexists(staged):
            os.unlink(staged)


def probe(port, h2, timeout=3.0):
    """Loopback self-check: h2 => ALPN negotiates h2; otherwise GET /healthz returns 200 ok."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # loopback readiness only; no credentials are sent
    context.set_alpn_protocols(['h2', 'http/1.1'] if h2 else ['http/1.1'])
    with socket.create_connection(('127.0.0.1', port), timeout=timeout) as raw, \
            context.wrap_socket(raw, server_hostname='localhost') as tls:
        if h2:
            return tls.selected_alpn_protocol() == 'h2'
        tls.sendall(b'GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        response = b''
        while len(response) <= 65536 and (chunk := tls.recv(4096)):
            response += chunk
    head, _, body = response.partition(b'\r\n\r\n')
    return head.startswith(b'HTTP/1.1 200 ') and body == b'ok\n'


def ready(check, port, converged, wait, sleep=time.sleep):
    deadline = time.monotonic() + wait
    while True:
        try:
            if check(port, False) and (not converged or check(port, True)):
                return True
        except OSError:
            pass
        if time.monotonic() >= deadline:
            return False
        sleep(0.5)


def reload(run, unit):
    return run(['systemctl', 'reload', unit], capture_output=True, timeout=60, check=False).returncode == 0


def locked(lock):
    fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise ValueError('unsafe management release lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise ValueError('a management release/upgrade holds the release lock; retry later') from None
    except BaseException:
        os.close(fd)
        raise
    return fd


def backup_path(config, original):
    return config.with_name(f'{config.name}.pre-converge-{hashlib.sha256(original).hexdigest()[:16]}')


def apply(config=CONFIG, runtime=RUNTIME, lock=LOCK, nginx=NGINX, unit=UNIT, run=subprocess.run, check=probe, wait=20.0, brotli=None,
          agent=None):
    brotli = BROTLI_MODULE.is_file() if brotli is None else brotli
    agent = gateway_agent() if agent is None else agent
    fd = locked(lock)
    try:
        original, info = read_owned(config)
        updated, port = converge(original, brotli, agent)
        if updated == original:
            return 'already converged'
        mode = stat.S_IMODE(info.st_mode)
        backup = backup_path(config, original)
        if not os.path.lexists(backup):
            write_new(backup, original, 0o600)
        elif read_owned(backup)[0] != original:
            raise ValueError(f'existing backup differs: {backup}')
        replace(config, updated, mode, run, nginx, runtime, original)
        if reload(run, unit) and ready(check, port, True, wait):
            return f'converged; backup {backup}'
        replace(config, original, mode, run, nginx, runtime, updated)
        if reload(run, unit) and ready(check, port, False, wait):
            raise ValueError('converged nginx failed the reload/probe; original configuration restored and healthy')
        raise ValueError(f'converged nginx failed and the restored original is NOT healthy; inspect {unit}')
    finally:
        os.close(fd)


def rollback(config=CONFIG, runtime=RUNTIME, lock=LOCK, nginx=NGINX, unit=UNIT, run=subprocess.run, check=probe, wait=20.0, brotli=None,
             agent=None):
    brotli = BROTLI_MODULE.is_file() if brotli is None else brotli
    agent = gateway_agent() if agent is None else agent
    fd = locked(lock)
    try:
        current, info = read_owned(config)
        _, port = converge(current, brotli, agent)
        candidates = sorted(config.parent.glob(f'{config.name}.pre-converge-*'))
        originals = [data for data in (read_owned(path)[0] for path in candidates)
                     if converge(data, brotli, agent)[0] == current and data != current]
        if len(originals) != 1:
            raise ValueError('no unique backup whose convergence equals the current configuration')
        replace(config, originals[0], stat.S_IMODE(info.st_mode), run, nginx, runtime, current)
        if reload(run, unit) and ready(check, port, False, wait):
            return 'original configuration restored'
        raise ValueError(f'restored configuration is not healthy; inspect {unit}')
    finally:
        os.close(fd)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('action', choices=('check', 'apply', 'rollback'))
    action = parser.parse_args(argv).action
    try:
        if action == 'check':
            original, _ = read_owned(CONFIG)
            updated, _ = converge(original, BROTLI_MODULE.is_file(), gateway_agent())
            sys.stdout.writelines(difflib.unified_diff(original.decode().splitlines(True), updated.decode().splitlines(True),
                                                       str(CONFIG), str(CONFIG) + ' (converged)'))
            print('already converged' if updated == original else 'convergence pending; run apply', file=sys.stderr)
            return 0
        if os.geteuid() != 0:
            raise ValueError('apply/rollback must run as root')
        print(apply() if action == 'apply' else rollback())
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
