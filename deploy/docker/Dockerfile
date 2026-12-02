# CDNCA Community Edition control plane / node image (Docker installation). Built only by
# scripts/ce-release/docker-images.sh from an assembled release; the build context is
#   Dockerfile, rootfs/ (this directory's rootfs at the release commit) and
#   release/ = control: install-control.sh + downloads/control-native/latest/* + downloads/control-native/artifacts.json
#              node:    install-node.sh
# The container runs systemd; the first boot runs the unmodified installer
# (cdnca-docker-firstboot). Nothing here replaces an installer step.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}

ARG ROLE
ARG VERSION
ENV container=docker LANG=C.UTF-8

# systemd plus the bootstrap tools both installers check for; the installers add
# everything else themselves. udev stays off: a privileged container shares the
# host devices. machine-id is generated on the first boot into the state volume.
RUN set -eu; \
    case "${ROLE}" in control|node) ;; *) echo "ROLE must be control|node" >&2; exit 1 ;; esac; \
    printf '%s' "${VERSION}" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update -qq; \
    apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus util-linux kmod iproute2 procps \
      ca-certificates curl jq openssl coreutils python3 file tar unzip xxd uuid-runtime git >/dev/null; \
    rm -rf /var/lib/apt/lists/*; \
    systemctl mask console-getty.service getty@.service systemd-logind.service systemd-udevd.service \
      systemd-udev-trigger.service systemd-firstboot.service >/dev/null 2>&1; \
    rm -f /etc/machine-id; touch /etc/machine-id

COPY rootfs/ /
COPY release/ /usr/lib/cdnca-docker/release/

RUN set -eu; d=/usr/lib/cdnca-docker; \
    chown -R root:root "$d" /usr/local/sbin/cdnca-docker-init /usr/local/sbin/cdnca-docker-firstboot \
      /etc/systemd/system/cdnca-docker-firstboot.service; \
    chmod 0755 "$d" "$d/release" /usr/local/sbin/cdnca-docker-init /usr/local/sbin/cdnca-docker-firstboot; \
    chmod 0644 /etc/systemd/system/cdnca-docker-firstboot.service; \
    printf '%s\n' "${ROLE}" >"$d/role"; printf '%s\n' ce >"$d/edition"; printf '%s\n' "${VERSION}" >"$d/version"; \
    chmod 0644 "$d/role" "$d/edition" "$d/version"; \
    if [ "${ROLE}" = control ]; then \
      (cd "$d/release" && sha256sum -c --quiet SHA256SUMS); \
      chmod 0644 "$d/release/SHA256SUMS" "$d/release/install.manifest.json" "$d/release/artifacts.json"; \
      chmod 0600 "$d/release/cdnca-control-native.tar"; \
      chmod 0755 "$d/release/install-control.sh"; \
    else \
      chmod 0755 "$d/release/install-node.sh"; \
    fi; \
    systemctl enable cdnca-docker-firstboot.service >/dev/null 2>&1; \
    install -d -m 0755 /var/lib/cdnca-docker /cdnca-root; install -d -m 0700 /etc/cdnca-docker /etc/cdnca-docker/secrets

LABEL org.opencontainers.image.title="cdnca-${ROLE}" org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.vendor="CDNCA"
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["/usr/local/sbin/cdnca-docker-init"]
