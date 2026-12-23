# CDNCA

<p align="right"><a href="README.md"><img alt="English" src="https://img.shields.io/badge/English-555?style=for-the-badge"></a> <a href="README.zh-CN.md"><img alt="简体中文" src="https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-2563eb?style=for-the-badge"></a></p>

**CDN 节点、插件超市，一台主控运营 CDN 平台。**  
**市场能力随版本开放。**

CDNCA 是独立的开源核心（open-core）CDN 平台，控制面与边缘数据面均为自研。

社区版可自托管、**免激活**、无内置计费。官网：[https://cdnca.com](https://cdnca.com)

---

## 简介

装一台 CDNCA 主控，即可运营自己的 CDN：

- **节点**：可自建，也可在节点市场订阅供货商节点（供货商可按天 / 按 G / 按带宽 / 95 等自定计价）
- **插件**：官方与开发者可上架的插件超市（随版本开放）
- **社区版**：开源可自托管 · 完全免费 · 免激活 · 无内置套餐/支付

**市场能力随版本开放。** 请勿理解为「今日全站已可挂货交易」。

---

## 四个端，各管一摊

一台主控同时提供管理端（平台运营）和用户端（租户自助）两套界面，边缘节点由主控统一下发配置，市场入口内置在管理端里。

> 下面的截图来自前端加模拟数据（域名、IP 均为文档保留地址），数字只用于展示界面，不代表性能或运营数据。截图脚本：`scripts/ui/readme-shots.mjs`。管理端和用户端支持简体中文、繁体中文和英文，在登录页的语言菜单切换。

### 管理端（平台运营）

给 CDN 平台的运营者用：节点、线路、网站、安全策略和统计都在一个后台里。

- **一页看全平台**：运营数据、带宽峰值、请求数、拉黑 IP 数、主控 / 分析服务 / Agent 状态和 TOP10 排行集中在服务概览
- **节点集中管理**：节点列表直接显示区域、线路组、实时带宽、月流量和 XDP 过滤状态；支持待初始化、同步失败自动禁用和区域管理
- **全平台网站一览**：按租户、分组、线路组查看所有网站的 CNAME、HTTPS、源站与监听端口，批量修改、批量申请证书
- **规则统一下发**：WAF 规则库分平台规则和租户规则，平台规则可订阅、可更新，也可以只对指定用户显示
- **实时监控**：带宽、流量、访问次数、QPS，以及质量监控与回源监控

![管理端 · 服务概览](docs/images/readme/admin-overview.png)

| 节点列表 | 网站列表 |
|---|---|
| ![管理端 · 节点列表](docs/images/readme/admin-nodes.png) | ![管理端 · 网站列表](docs/images/readme/admin-sites.png) |
| **WAF 规则库** | **实时监控** |
| ![管理端 · WAF 规则库](docs/images/readme/admin-waf.png) | ![管理端 · 实时监控](docs/images/readme/admin-realtime.png) |

### 用户端（租户自助）

给平台的客户用：接入、配置、排障都能自己完成，不用找运营。

- **接入状态一眼可见**：网站详情顶部逐项检查套餐、线路、CNAME、域名解析、HTTPS 证书、是否已发布到节点，哪一步没通过直接标出来
- **配置按页签分好**：回源、HTTPS、缓存、CC 防护、WAF 防护、自动防御、高级设置，多个访问域名可批量粘贴，中文域名自动转 Punycode
- **多家 DNS 统一管理**：阿里云、Cloudflare、DNSPod、华为云等账号下的域名放在一处，记录实时读取，修改直接写入并回读确认；本平台在用的 CNAME 记录会单独标出
- **数据自己查**：域名排行、热门 URL、TLS 指纹、客户端 IP、国家 / 省份 / 运营商、浏览器与操作系统分布、热门 Referer，缓存命中率和安全事件数一并给出

| 服务概览 | 网站配置与接入检查 |
|---|---|
| ![用户端 · 服务概览](docs/images/readme/user-overview.png) | ![用户端 · 网站配置](docs/images/readme/user-site-edit.png) |
| **多家 DNS 统一解析** | **数据分析** |
| ![用户端 · 域名解析](docs/images/readme/user-dns-hub.png) | ![用户端 · 数据分析](docs/images/readme/user-analysis.png) |

### 节点（边缘）

节点由 Go 写的 `edge-agent` 加 OpenResty 边缘运行时组成，主控只负责下发，流量不经过主控。

- **主控下发、节点执行**：网站、证书、缓存、WAF / CC 规则、四层转发都由主控编译后下发，节点回报生效版本；发布失败的节点自动禁用，不会带着旧配置继续接流量
- **原生运行时**：OpenResty 1.31.1.1 从源码构建并打上自带补丁（含 JA4 指纹采集、HTTP/3），节点包和容器镜像同源
- **内核层防护**：XDP 丢包、按站点封禁、TCP 异形包过滤、四层防护规则，攻击流量在进入 OpenResty 之前就被挡掉
- **四层转发**：TCP / UDP 转发、端口范围、四层会话日志和实时连接
- **证书按需加载**：节点证书库不设固定上限，ACME HTTP-01 / DNS-01 自动签发
- **节点接入安全**：一次性注册令牌 + 双向 TLS，节点证书绑定节点 ID，不使用长期共享密钥；网关断开后自动退避重连
- **打包脚本随签名发布更新**：节点升级成功后，按签名 SBOM 里的哈希刷新已装的打包脚本和打包辅助程序，节点详情显示最近一次刷新结果；卸载先校验状态再停服务，校验失败时节点保持运行
- **站点按节点下发**：节点只运行它所在线路组的网站，网站移出线路组或换组后，旧节点自动撤下；旧版本节点照旧收到全部网站；本次配置装不下的旧节点只跳过这一台并保留旧配置，节点列表和发布记录标出「旧配置仍生效」的节点

节点的运行状态在管理端「节点列表」和「实时监控」里查看（见上方截图）。

### 市场（节点 / 插件，**市场能力随版本开放**）

- **节点市场**：其他主控可以把节点组上架供货，本站按地区、线路、计费方式（按天、按流量、按带宽、95 计费等）挑选订阅；充值直接付到供货方自己的收款账户。本机节点组也可以上架供货
- **插件商店**：规则包、主题、DNS 接入等插件统一在这里获取、购买和启用；每份购买只绑定本主控，经官方签名的按安装制品目录下发
- 社区版需免费注册一次安装身份才能连接市场：`control-api community-register`

| 节点市场 | 插件商店 |
|---|---|
| ![市场 · 节点市场](docs/images/readme/market-nodes.png) | ![市场 · 插件商店](docs/images/readme/market-plugins.png) |

---

## 社区版包含

- 网站、域名、证书（含 ACME HTTP-01/DNS-01）、回源、缓存、清缓存与预热
- 节点、线路组、四层转发、节点监控
- 多家 DNS 服务商的域名解析统一管理
- WAF、CC 防护、ACL、JS 挑战、规则包引擎（自建规则包）、快速屏蔽
- WAF 与 CC 规则的字符串集合，以及按浏览器、设备、时间段匹配的条件
- URL 鉴权：节点验签放行，密钥轮换期间旧密钥照常通过
- 挑战策略可接 Cloudflare Turnstile 与 Google reCAPTCHA v3 作第三方人机验证
- 站点 Server-Timing 响应头、内容改写、真实用户体验（RUM）
- 客户状态页：在系统设置里维护组件与事件，公开页 /status/ 展示
- 站点自动防御：CC 自动切换、WAF 攻击自动封禁、WAF 命中自动封禁
- 封禁名单：按网站汇总手动与自动封禁；由节点市场订阅节点服务的网站，名单经市场下发到供货方节点执行，每条封禁显示下发状态
- 租户与用户管理、工单、通知
- 访问日志、安全日志、CC 统计与分析（ClickHouse）
- 平台节点安全事件（DDoS / 四层防护触发）进通知中心
- 默认主题
- 内置免费模块：短信（阿里云、SUBMAIL）、邮件（阿里云、SendGrid）、备案查询、IP 情报更新、dnspup 拨测
- 可连接节点市场与插件市场购买规则包、主题和插件：需免费注册安装身份，购买后经官方签名的按安装制品目录下发并生效，主题、规则包、页面插件由主控管理员确认安装，租户级插件确认时选装给哪些租户（**市场能力随版本开放**）

每项能力的作用、开通方式与设置项见 [docs/capabilities.zh-CN.md](docs/capabilities.zh-CN.md)；官网的[插件与能力](https://www.cdnca.com/docs/capabilities/)有两个版本的全部说明。

## 社区版与商业版

| 能力 | 社区版 | 商业版 |
|--|--------|-------------------|
| 主控 + 节点、网站与四层转发、缓存、HTTP/3、ACME 证书 | ✅ | ✅ |
| 多家 DNS 统一管理、按线路拨测与智能调度 | ✅ | ✅ |
| WAF 与 CC 防护、四层防护规则、内核封禁（XDP / nftables） | ✅ | ✅ |
| 免激活 · 无内置计费 | ✅ | — |
| 节点市场（订阅供货商节点、上架自己的节点） | 免费注册安装身份后使用（市场能力随版本开放） | ✅ |
| 插件市场 | 免费注册安装身份后使用；官方商品不免费 | ✅ |
| 官方规则包（OWASP CRS 档位、高级 CC 规则组、自研检测规则集） | 在插件市场购买 | 在插件市场购买（收费） |
| 智能自动防御 | 只含 CC 自动切换与 WAF 自动封禁 | 学习、观察、告警免费；自动处置收费 |
| AI 网关接入 | 不提供 | 提供 |
| 多 CDN 聚合边缘、跨 CDN 调度、全自动保底链 | ❌ | ✅ |
| 攻击自动升级、SDK 游戏盾、CF 优选节点 | ❌ | ✅ |
| 多租户套餐与计费、在线收款、迁移导入 | ❌ | ✅ |

完整对比见官网[社区版与商业版对比](https://www.cdnca.com/docs/capabilities/#editions)。

商业版能力的代码不在本仓库，包括：智能自动防御与自适应 WAF、攻击自动升级、SDK 游戏盾、聚合边缘（对接第三方 CDN）与保底链、CF 优选节点、迁移导入；套餐、余额、充值、订单、流量包、分销、在线支付；官网前台、额外主题与白标；授权服务、插件市场卖家端、在线升级。官方规则集（高级 CC 规则组、OWASP CRS 档位、自研检测规则集）社区版可在插件市场购买。

社区版适合想先跑通、自托管的个人、小团队与 CDN 商。需要合同级支持或商业模块时，请通过官网了解（具体条款以正式说明为准）。

社区版不连接授权服务：社区授权内置在程序里，基础功能和配额不限。主控在安装后向官方匿名上报一次安装信息（安装 ID、版本、节点数、站点数），之后每 7 天一次，可以用 `COMMUNITY_REPORT_URL=off` 关闭。升级主控时下载新版本程序包，在主控上执行 `install-control.sh upgrade --package <整包>`，数据保留（见[安装指南](docs/installation-guide.md)「升级主控」）。社区版与商业版使用独立的数据库迁移序列，跨版本类型迁移需要针对当前版本验证过的迁移流程，不能只替换程序包。

---

## 架构（主控 + 节点）

| 层级 | 说明 |
|------|------|
| **主控（控制面）** | Go 实现；站点、节点、策略与运营入口，管理端与用户端 Web |
| **节点网关** | 节点注册与 gRPC 通道 |
| **边缘节点（数据面）** | Go 实现的节点 Agent + OpenResty 边缘运行时；缓存、回源与边缘执行 |

```
[ 操作者 ]
    │
    ▼
[ CDNCA 主控 · Go 控制面 ]
    │
    ├── 自建边缘节点（Go）
    └── 节点市场 · 供货商节点（随版本开放）
```

| 路径 | 内容 |
|---|---|
| `services/control-api` | 主控 API、后台任务、数据库迁移 |
| `services/agent-gateway` | 节点注册与 gRPC 通道 |
| `agents/edge-agent` | 节点 Agent（发布应用、日志、遥测、四层、内核防护） |
| `edge/openresty` | 边缘 Lua 模块与原生补丁 |
| `apps/web` | 管理端与用户端前端 |
| `libs/` | 共享库（边缘配置、规则包、授权数据结构、主题） |
| `proto/` | 主控、网关、节点之间的协议 |
| `docs/` | 架构、协议契约、开发者文档、ADR |

---

## 安装（从主控到第一个网站）

需要两台 x86_64 Linux 服务器，一台装主控，一台装节点。正式支持 Ubuntu 24.04；兼容 Ubuntu 22.04、Debian 12/13、Rocky/AlmaLinux/RHEL 9/10。Ubuntu 26.04 仅兼容原生节点安装器，要求 systemd 259 及以上，不适用于主控或独立 DEB 包。详见[系统支持矩阵](docs/install/os-support-matrix.md)。

以下命令都用 root 执行。点击截图可查看原图。终端截图按安装器真实输出生成，用时与地址为示例。安装器支持中英文：按 `--lang zh|en`，未指定时跟随系统语言。

### 第 1 步：安装主控

在主控服务器上下载并运行社区版安装脚本。[GitHub 最新发行版](https://github.com/CDNCA/cdnca/releases/latest)提供整包、Docker 镜像、SHA-256 校验值和发布公钥。使用本地文件安装或升级，请参阅[安装指南](docs/installation-guide.md)。

```bash
curl --proto '=https' --proto-redir '=https' -fsSLO https://www.cdnca.com/downloads/ce/install-control.sh &&
  bash install-control.sh --release-server https://www.cdnca.com/downloads/ce --lang zh
```

安装器共 12 步，会依次询问管理端公网域名或 IP、HTTPS 端口（默认 443）、证书联系邮箱、首个管理员用户名和密码（密码不回显）。结束时打印安装摘要（同时保存到 `/root/cdnca-install-summary.txt`，仅 root 可读），列出管理端地址与需要放行的端口：**443 和节点通道（网关）的两个端口**。之后可随时用 `install-control.sh check` 核对安装状态。

<a href="docs/images/readme/install-1-control.png"><img src="docs/images/readme/install-1-control.png" width="720" alt="主控安装进度"></a>

### 第 2 步：登录管理端

用浏览器打开安装结束时打印的 `https://<管理端域名>/dashboard/`，用刚设置的管理员账号登录。

<a href="docs/images/readme/install-2-login.png"><img src="docs/images/readme/install-2-login.png" width="720" alt="登录管理端"></a>

### 第 3 步：复制节点安装命令

打开「节点管理 → 节点列表」，点「安装节点」，复制弹窗里的安装命令。所有节点用同一条命令，不需要先在主控上添加节点；命令里含注册凭据，不要公开，泄露后点「重置注册凭据」。

<a href="docs/images/readme/install-3-node-command.png"><img src="docs/images/readme/install-3-node-command.png" width="720" alt="复制节点安装命令"></a>

### 第 4 步：在节点服务器上执行

在节点服务器上以 root 粘贴执行这条命令。安装器共 8 步，与主控网关建立会话后完成，并打印安装摘要和下一步提示；OpenResty 在主控下发首个配置后由 Agent 启动。

遇到冲突时，先核对汇总中的端口、服务和路径。已有节点可运行 `bash install-node.sh check` 自检，只有安装未完成时才用 `--resume`。同一主控换机，先排流并保留备份，再从「节点列表 → 更多 → 重装此节点」获取命令，在空白机执行；注册成功即吊销旧证书。更换主控时，请用空白机向新主控注册。

<a href="docs/images/readme/install-4-node.png"><img src="docs/images/readme/install-4-node.png" width="720" alt="节点安装进度"></a>

### 第 5 步：初始化节点

回到「节点列表」的「待初始化」页签，节点已自动注册出现在这里，点「初始化」。初始化后节点转为正常，开始同步配置。请在 24 小时内完成初始化。

<a href="docs/images/readme/install-5-node-init.png"><img src="docs/images/readme/install-5-node-init.png" width="720" alt="初始化节点"></a>

### 第 6 步：建线路组并设为平台默认

打开「节点管理 → 线路分组」，点「新增分组」，把节点加进去；解析值可以留空（自动生成），自己填时只填一段子域名标签（1 到 63 位小写字母、数字和连字符，如 `cdn`），不带域名部分。保存后点「设为平台默认」。社区版没有套餐，网站一律走平台默认线路组，没有它网站无法发布。

<a href="docs/images/readme/install-6-line-group.png"><img src="docs/images/readme/install-6-line-group.png" width="720" alt="平台默认线路组"></a>

### 第 7 步：添加网站

网站要归属一个用户：先在「系统管理 → 用户列表」点「新增用户」建一个用户。再打开「网站管理 → 网站列表」，点「添加网站」，选所属用户，填网站域名和源站地址，点「创建网站」。

<a href="docs/images/readme/install-7-site-create.png"><img src="docs/images/readme/install-7-site-create.png" width="720" alt="添加网站"></a>

### 第 8 步：发布

网站保存后系统自动发布，不需要手动操作。在网站列表点「管理」进入网站编辑页，点右上角的「查看发布记录」，在「配置发布」页能看到发布记录和下发的节点数。

<a href="docs/images/readme/install-8-publications.png"><img src="docs/images/readme/install-8-publications.png" width="720" alt="发布记录"></a>

### 第 9 步：访问验证

发布完成后，先不改 DNS，直接对节点 IP 发请求验证（把 IP 换成你的节点）：

```bash
curl -I --resolve www.example.com:80:203.0.113.11 http://www.example.com/
```

返回源站的响应（如 `HTTP/1.1 200 OK`）即说明节点回源正常。然后在域名的 DNS 服务商处把网站域名 CNAME 到网站列表里显示的 CNAME 地址；后台每 10 分钟检查一次解析，通过后状态显示「接入已就绪」。

CNAME 地址由主控通过 DNS 服务商的 API 生成：先在「节点管理 → DNS配置」填写 DNS 服务商的 API 密钥并保存，再到「CNAME域名」页签点「新增域名」，添加一个托管在该 DNS 账号下的域名（第一个添加的即默认 CNAME 域名）。配置好后，已经建好的网站会自动生成 CNAME 地址。

<a href="docs/images/readme/install-9-site-ready.png"><img src="docs/images/readme/install-9-site-ready.png" width="720" alt="网站接入已就绪"></a>

---

## 快速开始

安装包发布在 [GitHub Releases](https://github.com/CDNCA/cdnca/releases) 和 `https://www.cdnca.com/downloads/ce/`，详见 [cdnca.com](https://cdnca.com)。

全新单主控安装使用 `scripts/install-control.sh`（以 root 执行，`--help` 查看参数），不需要激活码。整包和节点包从 `--release-server` 指定的发布站下载并校验签名，也可以用 `--native-package-file` / `--native-trust-file` 指定本地文件。步骤见[安装指南](docs/installation-guide.md)；也可以用 Docker 安装主控与节点，见 [deploy/docker](deploy/docker/README.md)。

**路径 A · 自建节点**

1. 部署社区版主控
2. 安装并注册至少一台自建节点
3. 添加站点，验证缓存与回源

**路径 B · 节点市场订阅（轻资产）**

1. 部署社区版主控
2. 用免费的门户账号注册一次本机安装：`control-api community-register --account <门户账号> --password-stdin`
3. 在节点市场选择供货商并订阅（**市场能力随版本开放**），绑定域名并验证命中

---

## 本地开发

依赖：Docker（含 Compose v2）、GNU Make、Go（见 `go.work`）、Node.js 与 pnpm、Bash、curl、OpenSSL。

```sh
make help
make up
make status
```

`make up` 会启动 PostgreSQL、Redis、ClickHouse、NATS JetStream、数据库迁移、`control-api`、`agent-gateway`、Mailpit 和管理端 Web。本地密钥材料生成在仓库外。只启动基础设施：`make infra-up`、`make infra-test`。

运行测试：

```sh
go -C services/control-api test ./...
go -C agents/edge-agent test ./...
pnpm -C apps/web test
```

部分集成测试需要本地 PostgreSQL，没有时会跳过。

文档：[插件与能力](docs/capabilities.zh-CN.md) · [开发者入口](docs/developer/README.md) · [协议契约](docs/protocol-contracts.md) · [OpenAPI](api/openapi/v1) · [架构决策记录](docs/adr)

---

## 参与贡献

欢迎 Issue、讨论与文档改进。贡献指南将随社区版仓库完善。

提交前请注意：

- 对外表述须带 **「市场能力随版本开放」**（凡涉及节点/插件市场）
- 重大行为与许可证变更须经维护者确认

---

## 许可证

本仓库以 **GNU Affero General Public License v3.0（AGPL-3.0）** 授权，全文见根目录 [`LICENSE`](./LICENSE)。

简要含义：你可以自由使用、修改与再分发；若修改后通过网络对外提供服务，必须按 AGPL-3.0 第 13 条向使用者提供对应的完整源代码。

---

## 链接

- 官网：https://cdnca.com
- 本仓库：https://github.com/CDNCA/cdnca
