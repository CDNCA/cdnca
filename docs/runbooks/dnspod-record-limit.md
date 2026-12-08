# DNSPod 解析套餐记录上限

DNSPod 传统 API 在 `Record.Create` / `Record.Modify` 的 HTTP 200 响应中返回 `500025`（A 记录负载均衡超限）或 `500026`（CNAME 记录负载均衡超限）时，任务以 `dns_provider_remote_record_limit_exceeded` 永久失败，mutation claim 保存为 `not_applied`，网站保留最近可用 CNAME。网站和解析修复页显示解析套餐记录上限的原因，不进入未知写入的反复回查。

先核对任务的完整目标记录集合与 DNS 账号的实际套餐能力。`Domain.Info` 可读套餐等级，`Domain.Purview` 可读“负载均衡数量”和“记录 TTL 最低”，`Record.List` 可读同名、同类型、同线路的实际记录。调整解析套餐或 DNS 账号后，通过正常重新生成接口创建新任务。系统不会自行减少目标 IP、切换 DNS 账号或改网站套餐。

此修复只识别明确的拒绝响应，没有新增每次写入前的套餐查询。未知错误码、坏响应、响应丢失或服务器错误仍按可能已写入的流程回查，不能视为肯定未写入。

只读验收中观察到一个 DNSPod 免费域名的实际负载均衡上限为 2，而任务目标为 5 条 A 记录；原创建响应的业务码未被保存，不能将该容量证据描述为已捕获 `500025` 响应。真实生产调用与测试中的固定拒绝响应应分别记录。

官方契约：

- [添加解析记录及响应码](https://docs.dnspod.cn/api/add-record/)
- [获取域名权限](https://docs.dnspod.cn/api/get-domain-permission/)
- [获取域名信息](https://docs.dnspod.cn/dns-api/domain-info/)
