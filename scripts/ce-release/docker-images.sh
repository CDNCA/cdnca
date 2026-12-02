#!/usr/bin/env bash
# 社区版 Docker 安装镜像包：从已组装的 /downloads 树构建主控与节点镜像各一个（发布提交里的
# deploy/docker/Dockerfile），每个是 docker save 兼容的 tar，同目录带 SHA256SUMS：
#   <downloads>/control-native/docker/<版本>/cdnca-control-<版本>-ce-linux-amd64.tar
#   <downloads>/edge-agent/docker/<版本>/cdnca-node-<版本>-ce-linux-amd64.tar
# 不推送镜像仓库。主控镜像内嵌 downloads/control-native/latest/* 与 downloads/control-native/artifacts.json
# （这里按 SHA256SUMS 核对一次，镜像构建内再核对一次）；首次启动由安装器像脚本安装一样验签。
# 由 scripts/ce-release/build.sh 调用（CDNCA_SKIP 含 docker 时跳过）。构建器：CDNCA_DOCKER_BUILDER（默认当前构建器）。
# 用法：docker-images.sh --downloads DIR --version V --repo REPO --commit SHA --work DIR
set -Eeuo pipefail
die() { echo "ERROR: $*" >&2; exit 1; }
DOWNLOADS='' VERSION='' REPO='' COMMIT='' WORK=''
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || die "missing value for $1"
  case $1 in
    --downloads) DOWNLOADS=$2 ;; --version) VERSION=$2 ;; --repo) REPO=$2 ;; --commit) COMMIT=$2 ;; --work) WORK=$2 ;;
    *) die "unknown argument $1" ;;
  esac
  shift 2
done
[ -d "$DOWNLOADS" ] && [ -n "$REPO" ] && [ -n "$WORK" ] || die 'usage: docker-images.sh --downloads DIR --version V --repo REPO --commit SHA --work DIR'
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "invalid version $VERSION"
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || die "invalid commit $COMMIT"
CONTROL_OUT=$DOWNLOADS/control-native/docker/$VERSION NODE_OUT=$DOWNLOADS/edge-agent/docker/$VERSION
blob() { git -C "$REPO" cat-file blob "$COMMIT:$1"; }

# 基础镜像按摘要钉住（与节点 Linux 测试同一个 Ubuntu 24.04）。
BASE=$(blob tests/edge-linux/images.env | sed -n 's/^UBUNTU_24_IMAGE=//p')
[[ "$BASE" =~ ^[a-z0-9./-]+@sha256:[0-9a-f]{64}$ ]] || die "no UBUNTU_24_IMAGE digest in tests/edge-linux/images.env at $COMMIT"
(cd "$DOWNLOADS/control-native/latest" && shasum -a 256 -c SHA256SUMS >/dev/null) || die 'control-native/latest does not match its SHA256SUMS'
[ -s "$DOWNLOADS/control-native/artifacts.json" ] || die 'control-native/artifacts.json missing'

rm -rf -- "$WORK" "$CONTROL_OUT" "$NODE_OUT"
mkdir -p "$WORK" "$CONTROL_OUT" "$NODE_OUT"
# 构建上下文取发布提交的 git 对象（不读工作区）。
CTX=$WORK/context
while read -r mode _ object file; do
  dest=$CTX/${file#deploy/docker/}
  mkdir -p "$(dirname "$dest")"
  git -C "$REPO" cat-file blob "$object" >"$dest"
  if [ "$mode" = 100755 ]; then chmod 0755 "$dest"; else chmod 0644 "$dest"; fi
done < <(git -C "$REPO" ls-tree -r "$COMMIT" deploy/docker)
[ -f "$CTX/Dockerfile" ] || die "no deploy/docker/Dockerfile at $COMMIT"

build() { # <role> <输出目录> <发布文件...>
  local role=$1 out=$2 name tar
  shift 2
  name=cdnca/$role:$VERSION-ce
  tar=cdnca-$role-$VERSION-ce-linux-amd64.tar
  rm -rf -- "$CTX/release"; mkdir -p "$CTX/release"
  cp -- "$@" "$CTX/release/"
  echo "building $name"
  docker buildx build ${CDNCA_DOCKER_BUILDER:+--builder "$CDNCA_DOCKER_BUILDER"} --platform linux/amd64 --provenance=false --sbom=false \
    --build-arg BASE_IMAGE="$BASE" --build-arg ROLE="$role" --build-arg VERSION="$VERSION" \
    --output "type=docker,dest=$out/$tar,name=$name" "$CTX" >"$WORK/build-$role.log" 2>&1 ||
    { tail -20 "$WORK/build-$role.log"; die "$name build failed"; }
}
L=$DOWNLOADS/control-native/latest
build control "$CONTROL_OUT" "$DOWNLOADS/install-control.sh" "$L/cdnca-control-native.tar" "$L/install.manifest.json" "$L/SHA256SUMS" \
  "$DOWNLOADS/control-native/artifacts.json"
build node "$NODE_OUT" "$DOWNLOADS/install-node.sh"

for out in "$CONTROL_OUT" "$NODE_OUT"; do
  (cd "$out" && shasum -a 256 -- *.tar >SHA256SUMS && shasum -a 256 -c SHA256SUMS >/dev/null)
  chmod 0755 "$(dirname "$out")" "$out"; chmod 0644 "$out"/*
  echo "docker image: $out"; cat "$out/SHA256SUMS"
done
rm -rf -- "$WORK"
