# 逐IP健康与CNAME解析

社区版迁移715更新 `node_line_endpoint_published`，对应商业版迁移735的同一发布视图，不修改线路组、节点、健康报告或CNAME历史事实。社区版前驱为714，两版分别维护连续迁移序列。

主控先按站点当前线路组配置选端点，再按运营商线路、地址族、启用状态、节点hold和主备策略计算DNS目标。节点有多个IP时，达到失败阈值且报告仍有效的本机端点不再因为同节点其他IP健康而继续发布；达到恢复阈值后重新加入。有效窗口沿用节点调度器：`失败阈值 × 探测间隔 + 探测超时 + 失败去抖`。未知或过期的探测保持原有发布行为。

IPv4/IPv6及运营商线路分别计算主备；某一线路、地址族全部不可用时保留原有最后目标兜底。停用端点不参与兜底。市场订阅节点仍遵循市场可用性、本机供给开关和站点接收门，不由本机端口探测覆盖。

CNAME名称与目标分开：名称不会随健康变化重新生成。新分配冻结当时可发布的A/AAAA；已有CNAME由retarget工作流更新目标，保留原冻结快照。DNS提供商执行主控计算出的RRset，客户端缓存仍受TTL影响。

升级前确认schema714迁移校验和完整。715用 `CREATE OR REPLACE VIEW` 保留输出列和授权。回滚715恢复501的精确视图定义，无事实数据删除；已在提供商生效的记录由恢复后的retarget流程重新协调，回滚数据库视图不会直接改远端DNS。

回归测试：`TestEndpointHealthDNSPublished`、`TestEndpointHealthDNSCompatibility`、`TestEndpointHealthDNSMigration715RoundTrip` 和 `TestCNAMEEndpointHealthFrozenAndRetarget`。真实PG覆盖同节点一好一坏、失败/恢复阈值、主备、各线路/地址族全挂兜底、停用、未知/过期、节点hold与市场门，并分别断言发布视图、初始冻结目标及后续retarget。
