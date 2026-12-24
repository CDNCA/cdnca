# 安装指南（社区版）

## 概述

社区版免费，不需要激活码，也不连接授权服务：

- 社区授权内置在 control-api 里，基础功能和配额不限，商业模块不提供。
- 安装器只在本机写入安装记录（`control-api install-community --installation-id`）。
- 主控在安装后向官方匿名上报一次安装信息（安装 ID、版本、节点数、站点数），之后每 7 天一次；在 `/etc/cdnca-control/control.env` 里设 `COMMUNITY_REPORT_URL=off` 可关闭。
- 升级主控：下载新版本的程序包，在主控上执行 `install-control.sh upgrade --package <整包>`，数据保留，见 [1.6 升级主控](#16-升级主控)。

忘记主控管理员密码见 [platform-admin-recovery.md](runbooks/platform-admin-recovery.md)。

## 架构

```
┌─────────────────────┐
│     管理端           │  control-api + agent-gateway + web 控制台
│  (Control Plane)    │  - 内置社区授权，无需激活
└──────────┬──────────┘  - 生成节点注册密钥
           │
           │ 节点注册密钥（nrk1.…）
           ↓
┌─────────────────────┐
│      节点端          │  edge-agent + OpenResty
│   (Edge Nodes)      │  - 用注册密钥向管理端的 Gateway 注册
└─────────────────────┘
```

## 1. 管理端安装

下面以社区版 `1.0.68` 为例。GitHub 发行标签为 `v1.0.68-ce`，Docker 标签为 `1.0.68-ce`，官网下载目录使用 `1.0.68`。执行前请在[发行页](https://github.com/CDNCA/cdnca/releases)确认目标版本和所需文件已发布。

### 1.1 准备程序包

安装器需要签名的主控整包（`cdnca-control-native.tar`）、配对的发布公钥清单，以及同一版本的节点包。两种方式二选一：

- 发布站：`--release-server <发布目录>`，官方发布目录是 `https://www.cdnca.com/downloads/ce`。安装器从其下的 `control-native/latest/`、`edge-agent/latest/` 下载并按 `SHA256SUMS` 和发布公钥校验；只写域名（如 `https://<自建发布站>`）时按发布包的目录布局读 `/downloads/control-native/latest/`、`/downloads/edge-agent/latest/`。
- 本地文件：将 `cdnca-control-native.tar` 和独立核对过的 `control-native-artifacts.json` 上传至目标机，由 root 持有。使用 `--native-package-file <整包绝对路径> --native-trust-file <公钥清单绝对路径>` 指定这两个文件。节点包和运行依赖仍需通过 HTTPS 下载。

### 1.2 执行安装

在目标服务器上以 root 执行（下载后可用 `bash install-control.sh --help` 查看全部参数）：

```bash
curl --proto '=https' --proto-redir '=https' -fsSLO https://www.cdnca.com/downloads/ce/install-control.sh &&
  bash install-control.sh --release-server https://www.cdnca.com/downloads/ce --lang zh
```

脚本会交互询问首个管理员用户名、密码和证书联系邮箱。非交互执行时，用 `--admin-username`、`--certificate-email`，以及 root 独占文件 `--admin-password-file`。密码不会写入服务环境、日志或安装输出。

Gateway 的注册端口和 mTLS 通道端口：不传 `--gateway-ports <注册>,<通道>` 时，安装器在 20000–29999 中随机选两个本机空闲端口，安装结束时打印，并写入 `/etc/cdnca-control/gateway.env`。防火墙和 CDN 回源按这两个实际端口配置。需要固定端口时显式传入，例如 `--gateway-ports 21443,21444`。

用 IP 安装（`--master-host <IP>`）后要改用域名或换域名时，不需要重装：在主控上执行 `control-api control-host bind --domain <域名>`（系统设置 → 系统 →「管理端地址 / 绑定域名」给出命令），见 [docs/runbooks/control-host-bind-domain.md](runbooks/control-host-bind-domain.md)。

### 1.3 安装流程

1. 预检系统要求、公网端口与已有安装
2. 下载并校验主控整包、节点包与运行时依赖
3. 安装并配置 PostgreSQL、Redis、ClickHouse、NATS JetStream
4. 生成安装身份（Ed25519）、内部 PKI 与运行时密钥
5. 执行数据库迁移，写入社区版安装记录（`install-community`）
6. 创建首个管理员，初始化节点 CA 与系统配置
7. 启动 control-api、agent-gateway、Web，配置防火墙
8. 启用每日的社区身份刷新定时器（未注册时自动跳过）

### 1.4 接入节点市场 / 插件市场（可选）

社区版可以在节点市场、插件市场购买规则包、主题和插件。购买前先用免费的门户账号注册一次本机安装：

```bash
/data/cdnca-native-root/cdnca/current/bin/control-api community-register --account <门户账号> --password-stdin
```

口令从标准输入读取。注册时用本机安装私钥签名证明，拿到官方签发的社区身份（30 天有效，定时器每天刷新），同时签发访问市场用的 mTLS 客户端证书。默认官方服务地址是 `COMMUNITY_SERVICE_URL=https://auth.cdnca.com`。

### 1.5 用 Docker 安装（可选）

官方主控镜像首次启动时在容器内运行 `install-control.sh`。镜像包在发布目录 `control-native/docker/<版本>/`，设置项、Compose 写法与运行要求见 [Docker 安装说明](../deploy/docker/README.md)。在空目录执行，将示例域名和邮箱换成实际值。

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
```

安装器的其他参数（如 `--gateway-ports`、`--public-cert-file`）放进 `CDNCA_INSTALL_ARGS`。保留状态卷 `cdnca-control`。复用已完成首装的卷时，首启服务会跳过安装；仅更换镜像不会升级卷内的主控。

### 1.6 升级主控

升级前先确认有可恢复的备份，并安排服务重启时间。社区版单机主控使用 `upgrade --package`，只接受签名整包 `cdnca-control-native.tar`，不能传入增量包或 Docker 镜像。社区版与商业版使用独立的数据库迁移序列，请勿混用程序包。

- **原生安装**：以 root 登录已安装主控的服务器。
- **官方 Docker 镜像**：在宿主机执行下面的命令。它会检查容器角色、版本类型、首装标记和主控服务，成功后才进入容器。检查失败请停止，不要在宿主机执行后续升级命令。

```bash
docker exec -it --user 0 cdnca-control bash -ec '
  test "$(cat /usr/lib/cdnca-docker/role)" = control
  test "$(cat /usr/lib/cdnca-docker/edition)" = ce
  test -f /var/lib/cdnca-docker-state/installed
  systemctl is-active --quiet cdnca-control-api.service
  exec bash
'
```

在上述主控环境中执行以下命令。`latest` 指向发布站当前提供的社区版整包，不锁定为文中的示例版本。若需指定版本，请从同一发行版取得安装器和整包，核对校验和后，在两者所在目录只执行下方的 `upgrade` 和 `check` 两条命令。

```bash
(
  set -eu
  work=$(mktemp -d)
  cd "$work"
  printf '下载目录 %s\n' "$work"
  release=https://www.cdnca.com/downloads/ce
  curl --proto '=https' --proto-redir '=https' -fsSLO "$release/install-control.sh"
  curl --proto '=https' --proto-redir '=https' -fsSLO "$release/control-native/latest/cdnca-control-native.tar"
  curl --proto '=https' --proto-redir '=https' -fsSLO "$release/control-native/latest/SHA256SUMS"
  sha256sum -c SHA256SUMS
  bash install-control.sh upgrade --package "$PWD/cdnca-control-native.tar"
  bash install-control.sh check
)
```

安装器用本机已信任的发布公钥验证整包。未配置节点包同步来源时，升级命令默认补入社区版官方发布站；可在 `upgrade` 命令末尾加 `--release-server <HTTPS 发布目录>` 指定其他来源。已有配置保持不变，已安装的节点不会随主控自动升级。

升级任务在 systemd 临时单元中运行，包含数据库备份、服务切换、迁移和自检。核对终端输出中的版本、提交号及 `check` 结果。若连接中断或升级失败，在同一主控环境中用 `journalctl -u cdnca-control-local-upgrade` 核实任务进度和回滚结果。确认任务已经停止且需要续跑时，使用原下载目录里的同一整包重试。

Docker 用户完成检查后执行 `exit` 回到宿主机。再到管理端核对各节点的在线状态和实际版本。

## 2. 节点端安装

### 2.1 获取节点安装命令

1. 登录管理端控制台，进入「节点管理 → 节点列表 → 安装节点 → 复制命令安装」
2. 页面显示一条对所有节点通用的安装命令，内含作用域级节点注册密钥（`nrk1.` 开头，可在页面重置），复制即可，不需要先创建节点
3. 在节点服务器上以 root 执行；节点自注册后出现在"待初始化"，在主控上初始化并绑定线路组

### 2.2 执行节点安装命令

页面复制的命令形如：

```bash
printf '%s\n' '<注册密钥>' | bash <(curl --proto '=https' -fsSL 'https://<管理端>/downloads/install-node.sh') \
  --control-plane 'https://<管理端>' --registration-key-stdin
```

注册密钥经 stdin 传入，不出现在进程参数里。升级信任摘要、Gateway 入口（含安装时选定的实际端口）和下载备用源由 `install-node.sh` 从 `https://<管理端>/downloads/node-install-defaults` 读取。主控页面复制的命令与 SSH 远程安装会直接带上当前发布的网关入口（`--gateway-enrollment-address`、`--gateway-address`、`--gateway-server-name`，与 node-install-defaults 同值），节点直连网关 IP；网关首选入口为 ws（经 CDN）时命令不带这三个参数。自定义入口时改这三个参数即可。

**安装流程**：
1. 检查系统要求
2. 下载并校验管理端发布的 edge-agent 制品、信任清单和 Gateway CA
3. 用注册密钥通过 Gateway TLS enrollment
4. 写入 mTLS 身份和配置，启动 systemd 服务
5. 节点进入管理端"待初始化"列表，初始化后即可绑定线路组、接收配置

#### 原机更换主控

从 1.0.69 起，已完成原生安装的节点可在原机更换到另一个独立主控。先在原主控排流，确认网站、四层连接和升级任务都已结束，备好可恢复副本。在新主控复制含 `--registration-key-stdin` 的节点安装命令，在安装器参数末尾加 `--reinstall`。如有外层括号，将参数放在右括号前。

辅助服务正常退出后，可以在等待下一次连接时换控。此时 `cdnca-edge-agent-helper.socket` 必须已启用且正在监听，辅助服务不能有残留进程或待完成的升级事务。预检不会主动启动辅助服务。

安装器会先验证两端身份、签名包和本机服务归属，在隔离目录取得新证书，再停服切换。服务有自定义覆盖、业务端口有监听、旧包不完整、包签名密钥不同或存在版本倒退时会拒绝接管。不要手工删除旧身份或绕过冲突检查。同一主控换机请在空白机执行「重装此节点」。普通安装中断才使用 `--resume`。

新服务启动或握手失败时，安装器会尝试恢复旧服务。请核实旧主控心跳，再用相同目标、信任和包的原命令重试。新主控可能已经签发证书，重试会复用本批身份。若出现断电或自动恢复未完成，停止重复操作，使用终端记录的 `paths.json` 核对各文件系统中的原目录和当前服务状态。恢复目录和待用身份仅供 root 使用，请勿对外发送。

成功后在新主控初始化节点、绑定线路组并核对连续心跳，再按计划切流和退役旧证书。原主控的站点和线路不会随节点迁移。

### 2.3 用 Docker 安装节点（可选）

镜像包在发布目录 `edge-agent/docker/<版本>/`。在空目录中运行以下命令，按提示输入节点注册密钥。把 `https://console.example.com` 换成节点安装命令中 `--control-plane` 的值，把其余网关参数（如 `--gateway-address`）原样赋给变量 `NODE_ARGS`。

```bash
(
  set -eu
  umask 077
  V=1.0.68
  curl --proto '=https' --proto-redir '=https' -fsSLO https://www.cdnca.com/downloads/ce/edge-agent/docker/$V/SHA256SUMS
  curl --proto '=https' --proto-redir '=https' -fsSLO https://www.cdnca.com/downloads/ce/edge-agent/docker/$V/cdnca-node-$V-ce-linux-amd64.tar
  sha256sum -c SHA256SUMS
  docker load -i cdnca-node-$V-ce-linux-amd64.tar
  mkdir -m 700 secrets
  read -rsp '节点注册密钥: ' registration_key
  echo
  printf '%s\n' "${registration_key:?注册密钥不能为空}" > secrets/registration_key
  unset registration_key
  docker run -d --name cdnca-node --restart unless-stopped --privileged --cgroupns=private --network host \
    --tmpfs /run --tmpfs /run/lock --stop-signal SIGRTMIN+3 \
    -v cdnca-node:/var/lib/cdnca-docker -v "$PWD/secrets:/etc/cdnca-docker/secrets:ro" \
    -e CDNCA_CONTROL_PLANE=https://console.example.com -e CDNCA_INSTALL_ARGS="${NODE_ARGS:-}" \
    cdnca/node:$V-ce
)
```

节点装完出现在"待初始化"，在控制台点「初始化」后首启服务自动续装完成，不需要再执行命令；与主控同时启动、首次注册被拒时自动重试。

## 3. 关键文件

| 文件 | 用途 |
|------|------|
| `scripts/install-control.sh` | 管理端安装脚本 |
| `scripts/install-node.sh` | 节点端安装脚本 |
| `services/control-api/cmd/control-api/install_community.go` | 社区版安装记录 |
| `services/control-api/cmd/control-api/community_register.go` | 社区注册与身份刷新 |
| `services/control-api/cmd/control-api/community_report_runtime.go` | 匿名安装信息上报 |
| `apps/web/src/pages/NodeInstallCommand.tsx` | 生成和复制节点安装命令 |
| `api/openapi/v1/control.yaml` | 管理端 API |
| `proto/agent/v1/gateway_service.proto` | 节点 enrollment 与 mTLS 通信契约 |

## 4. 测试流程

### 4.1 管理端

1. 准备一台隔离的 Linux 测试服务器（x86_64，Ubuntu 24.04）
2. 用发布站或本地签名整包执行 `install-control.sh`
3. 验证数据库迁移、安装记录、管理员 bootstrap、`systemctl` 状态和 `/health/ready`

### 4.2 节点

1. 确认管理端 `/downloads/install-node.sh`、`/downloads/gateway-ca.pem` 可下载
2. 在"节点"页复制安装命令，确认注册密钥经 stdin 传入（`--registration-key-stdin`）
3. 在隔离节点服务器上执行，确认 Gateway 两个端口是主控安装结束时打印的实际值
4. 节点出现在"待初始化"，初始化并绑定线路组，验证心跳和 mTLS 长连接

## 5. 安全注意事项

1. **HTTPS 必需**：程序包与节点制品只经 HTTPS 下载，并校验 SHA-256 与发布公钥签名
2. **注册密钥保密**：节点注册密钥只经 stdin 传入；泄露后在"节点"页重置
3. **密钥安全**：安装 Ed25519 私钥只在管理端生成和保存，从不外传；社区注册与市场证书签发都只发送签名证明
4. **上报内容**：匿名上报只含安装 ID、版本、节点数、站点数，不含站点域名、用户或日志

## 6. 故障排查

### 6.1 管理端安装失败

1. 程序包校验失败：确认整包、`SHA256SUMS` 与公钥清单来自同一版本
2. 端口被占用：安装器不会改动已占用的公网端口，换端口或释放后重试
3. 依赖安装失败：查看安装器提示保留的日志路径

### 6.2 节点注册失败

1. 管理端 URL 是否正确
2. 注册密钥是否为当前值（页面重置后旧密钥失效）
3. 防火墙是否放行 Gateway 的两个实际端口
4. 管理端服务是否运行

### 6.3 社区注册失败

- `invalid_credentials`：门户账号或口令错误
- `installation_taken`：这台安装已被其他账号注册，或已换过安装密钥
- `request_expired`：本机时间与标准时间相差超过 5 分钟，校准时间后重试

## 7. 相关文档

- [架构设计](./architecture.md)
- [开发者入口](./developer/README.md)
- [协议契约](./protocol-contracts.md)

社区节点发布序号按完整 Git 历史的提交数量生成，后代提交严格递增。仅当 `git rev-parse --is-shallow-repository` 输出 `true` 时，运行 `git fetch --unshallow origin` 补齐历史。节点继续拒绝低序号或同序号不同内容的包，不清空已接受的序号来升级。
