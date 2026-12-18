# DNS-01 解析区自动发现（Issue #14）

**状态：**代码与本地集成回归已通过；真实 Cloudflare API、完整 ACME 签发和发布包验收仍为 `UNKNOWN`。

在提交 DNS-01 订单时，如果所选的已验证租户 DNS API 下没有覆盖证书域名的本地解析区，主控会使用该租户自己的加密凭据发现其托管区，并在订单事务中保存解析区。后续订单和幂等重放复用该记录，不重复发现。

自动保存的区不成为默认 CNAME 分配区。同名活动平台区继续保留为默认区；租户解析区会退出 CNAME 分配，但仍可供该租户证书订单使用。平台管理的 DNS 凭据仍不能由租户直接用于证书订单。

## 复现与验证

- 基线 `553605101feaaf8c4cf30c855058b64de18abf78`：新建租户 DNS API 且没有本地解析区、以及租户区与平台 CNAME 区同名时，HTTP 订单请求返回 `422 certificate_dns_zone_unavailable`。
- 修复版 HTTP 集成回归：上述两种租户自有账号场景均返回 `202`；已有租户区和幂等重放不触发额外发现；同名平台区保留默认分配；未托管域名返回 `422` 且不写入解析区；平台共享账号仍返回 `409`。
- 通过：`go test ./internal/httpapi -run '^TestCertificateDNS01VerifiedAccountFindsHostedZone$' -count=1`、`go test ./internal/dnsacme ./internal/dnsproviderremote -count=1`。
- 性能边界：首次缺区订单执行一次有界的解析区发现操作；区已保存或幂等重放时不执行。测试使用离线 resolver，不能据此宣称真实服务商耗时或签发耗时。
