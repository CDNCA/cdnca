# Docker 安装（社区版主控与节点）

官方镜像由入口脚本启动 systemd，首启服务在容器内调用 `install-control.sh` 或 `install-node.sh`。主控升级步骤见[升级](#升级)。

## 组成

| 路径 | 作用 |
|---|---|
| `Dockerfile` | 主控与节点共用（构建参数 ROLE=control/node）：Ubuntu 24.04 + systemd + 本版本安装器；主控另含签名主控整包与发布公钥 |
| `rootfs/usr/local/sbin/cdnca-docker-init` | 容器入口：把状态卷挂成 overlay 上层后启动 systemd |
| `rootfs/usr/local/sbin/cdnca-docker-firstboot` | 首次启动时按环境变量与口令文件调用安装器，装完写标记 |
| `rootfs/etc/systemd/system/cdnca-docker-firstboot.service` | 运行上面脚本的 oneshot 单元 |
| `compose.control.yaml` / `compose.node.yaml` | compose 示例 |
| `../../scripts/ce-release/docker-images.sh` | 由 `scripts/ce-release/build.sh` 调用，产出镜像包与 SHA256SUMS：主控 `downloads/control-native/docker/<版本>/`，节点 `downloads/edge-agent/docker/<版本>/` |

镜像名 `cdnca/control:<版本>-ce`、`cdnca/node:<版本>-ce`。发布站 `https://www.cdnca.com/downloads/ce` 下：
主控 `control-native/docker/<版本>/cdnca-control-<版本>-ce-linux-amd64.tar`，节点 `edge-agent/docker/<版本>/cdnca-node-<版本>-ce-linux-amd64.tar`，
同目录各有 `SHA256SUMS`。镜像只以文件发布，不推送到镜像仓库。

## 信任链

- 主控镜像里的 `cdnca-control-native.tar` 与 `artifacts.json` 取自发布目录 `control-native/`，出包与镜像构建时
  各按 `SHA256SUMS` 核对一次。首次启动时以 `--native-package-file` / `--native-trust-file` 交给 install-control.sh，
  由安装器自己的校验代码验签（与一键脚本同一代码、同一发布公钥）。节点包、依赖、RustFS、NATS CLI 照安装器原逻辑下载并校验。
- 节点镜像里的 install-node.sh 与发布目录 `install-node.sh` 同字节；Agent 包与运行时从主控下载并验签。

## 设置

环境变量（`CDNCA_*`）与口令文件（挂到 `/etc/cdnca-docker/secrets`，每个文件一行；宿主上的属主与权限不限，
首装时复制成 root 0600 再交给安装器）：

| 主控 | 说明 |
|---|---|
| `CDNCA_MASTER_HOST` | 管理端公网域名或 IP（必填） |
| `CDNCA_CERTIFICATE_EMAIL` | 证书联系邮箱（必填） |
| `CDNCA_ADMIN_USERNAME` | 首个管理员用户名（必填） |
| `secrets/admin_password` | 首个管理员密码（必填） |
| `CDNCA_RELEASE_SERVER` | 发布站，默认 `https://www.cdnca.com/downloads/ce` |
| `CDNCA_MASTER_PORT`、`CDNCA_DOMAIN`、`CDNCA_GATEWAY_PORTS`、`CDNCA_LANG` | 对应安装器同名参数 |

| 节点 | 说明 |
|---|---|
| `CDNCA_CONTROL_PLANE` | 控制台节点安装命令里 `--control-plane` 的值（必填） |
| `secrets/registration_key` | 命令开头 `printf` 输出的节点注册密钥（`nrk1.` 开头）；用一次性节点令牌时改放 `secrets/node_token` |

两者都可用 `CDNCA_INSTALL_ARGS` 追加安装器的其他参数（按空白拆分），例如节点命令里的 `--gateway-address`。
入口固定附加 `-y --no-ssh-guard`。

## 命令

在空目录中运行，将示例域名和邮箱换成实际值。

```bash
(
  set -eu
  umask 077
  V=1.0.68
  curl --proto '=https' --proto-redir '=https' -fsSLO https://www.cdnca.com/downloads/ce/control-native/docker/$V/SHA256SUMS
  curl --proto '=https' --proto-redir '=https' -fsSLO https://www.cdnca.com/downloads/ce/control-native/docker/$V/cdnca-control-$V-ce-linux-amd64.tar
  sha256sum -c SHA256SUMS
  docker load -i cdnca-control-$V-ce-linux-amd64.tar
  mkdir -m 700 secrets
  read -rsp '管理员密码: ' password
  echo
  printf '%s\n' "${password:?密码不能为空}" > secrets/admin_password
  unset password
  docker run -d --name cdnca-control --restart unless-stopped --privileged --cgroupns=private --network host \
    --tmpfs /run --tmpfs /run/lock --stop-signal SIGRTMIN+3 \
    -v cdnca-control:/var/lib/cdnca-docker -v "$PWD/secrets:/etc/cdnca-docker/secrets:ro" \
    -e CDNCA_MASTER_HOST=console.example.com -e CDNCA_CERTIFICATE_EMAIL=ops@example.com -e CDNCA_ADMIN_USERNAME=admin \
    cdnca/control:$V-ce
  docker exec cdnca-control journalctl -fu cdnca-docker-firstboot      # 安装进度
)
docker exec cdnca-control bash /var/lib/cdnca-control-install/install-control.sh check
```

节点同理：镜像包从 `edge-agent/docker/<版本>/` 下载，镜像换成 `cdnca/node:<版本>-ce`，卷名 `cdnca-node`，环境变量 `CDNCA_CONTROL_PLANE`，口令文件 `registration_key`
（或 `node_token`）。主控用私有证书（按 IP 安装）时，把控制台节点命令里的 `--control-plane-ca-sha256 <指纹>`
放进 `CDNCA_INSTALL_ARGS`，节点按指纹下载并校验主控证书。节点装完处于「待主控初始化」：到控制台「节点列表 → 待初始化」
点「初始化」，首启服务会继续安装。用 `docker exec cdnca-node journalctl -u cdnca-docker-firstboot` 查看进度，用 `docker exec cdnca-node bash /var/lib/cdnca-node-install/install-node.sh check` 核对结果。
使用 Compose 时，先设置 `CDNCA_VERSION` 为已加载镜像的版本号（例如 `1.0.68`，不带 `-ce`），再按对应的示例文件启动。

节点与主控同时启动时，主控未就绪会让节点首次注册被拒：首启服务自动重试（30 秒起翻倍、最长间隔 5 分钟，共 10 次），不用处理。
首装失败时用 `docker exec <容器> journalctl -u cdnca-docker-firstboot` 查看原因，按安装器提示处理。节点支持续装；主控仅在全新安装中途失败时，先用
`docker exec -it cdnca-control bash /usr/lib/cdnca-docker/release/install-control.sh --cleanup-failed` 清理本次失败的安装。处理后用 `docker exec <容器> systemctl restart cdnca-docker-firstboot` 重试。

## 数据

每个容器只挂一个卷到 `/var/lib/cdnca-docker`。入口脚本以镜像根为下层、卷内 `upper/` 为上层挂 overlayfs，
再切换进去启动 systemd。安装器写下的全部文件（数据库、配置、单元、密钥、程序版本目录）都在卷里；
删除容器后用同一个卷重新启动，安装与数据原样恢复，不会重复安装。一个卷只属于一种角色（主控或节点）。

## 升级

复用已有首装标记的状态卷时，首启服务会跳过安装。更换镜像标签、重建容器不会升级卷内的程序。

按[安装指南 1.6](../../docs/installation-guide.md#16-升级主控)先检查并进入官方主控容器，再在容器内执行 `install-control.sh upgrade --package` 和 `check`。传入社区版主控签名整包，不能使用 `docker load` 的镜像包。主控升级不会自动升级已有节点，请在节点列表核对实际版本。

## 运行要求

- x86_64 Linux，Docker 20.10+，cgroup v2；卷所在文件系统为 ext4 或 xfs（Docker 默认卷目录即可）。
- `--privileged --cgroupns=private --network host --tmpfs /run --tmpfs /run/lock --stop-signal SIGRTMIN+3`。
- 主控：宿主上 443、80（证书签发）与两个网关端口不被占用；PostgreSQL、Redis、ClickHouse、NATS 只监听回环。
- 节点：使用宿主网络与内核（nftables、XDP、sysctl 作用于宿主）。BBR 用宿主内核的 `tcp_bbr` 模块（宿主执行 `modprobe tcp_bbr`），或在 `CDNCA_INSTALL_ARGS` 加 `--no-bbr`。
