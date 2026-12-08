# 节点暂停后的时间恢复

原生节点安装时沿用已有 `systemd-timesyncd` 或 chrony。timesyncd 的自有 drop-in 设置轮询为 32–64 秒；chrony 保留原 NTP 源、密钥、认证选项和注释，静态源的 `maxpoll` 不高于 6，并设置 `makestep 30 -1`，使暂停后至少 30 秒的偏差也能由 daemon 后续采样纠正。只在配置变化时重启时间服务，不定时反复重启。

chrony 的 DHCP 等动态源文件保持原样，后续动态源仍由系统维护。因此动态源的轮询间隔由原配置决定，不能保证 64 秒内恢复；持久的 `makestep` 仍允许大偏差被纠正。已有 ntpd、多个运行中的时间服务、被管理员禁用的服务或不兼容的配置会给出 `CLOCK_SYNC_*` 原因，不会停用它们或开启第二个 daemon。没有任何时间服务的首装才通过发行版官方 apt/dnf/yum 软件包安装一个 chrony。

VM 暂停可能同时冻结客户机时间，且不会触发客户机的 suspend/resume 钩子。网络恢复后，已有 daemon 会继续向原时间源采样；本方案不依赖网关、HTTP `Date`、新入站端口或放宽签名时间窗口。节点现有重连机制在时钟恢复后自然恢复有效会话，401 退避最长可能增加 5 分钟。

首次安装会先通过本机只读安全检查，再准备依赖和时间服务，等待一个真实的新样本后才执行原有主控 HTTPS 时间检查及注册。不会因为旧的 `NTPSynchronized=yes` 标志就通过：timesyncd 要求包计数增加且偏差小于一秒；systemd 237 等旧版本等待成功校时触及的持久 clock marker 发生变化；chrony 要求新的 tracking reference 和正常、小于一秒的校正量。等待有 150 秒上限，超时保留配置并报 `CLOCK_SYNC_FRESH_SAMPLE_TIMEOUT`。

从 1.0.55 页面直接升级时，旧打包工具先完成签名包升级，再刷新签名 SBOM 携带的脚本和 helper。新 helper 启动后通过固定的 root systemd 临时单元 `cdnca-node-clock-sync.service` 请求已安装工具执行 `--configure-clock-sync`。helper 的 `ProtectClock=yes`、`PrivateNetwork=yes` 保持，任务不重启 Agent，失败只记录原因，已有边缘流量继续服务。运维 `--refresh-toolset` 路径也提交同一幂等任务。

已经离线且无法通过网关升级的旧节点，需要现有 root SSH 或服务商控制台先执行可信新版安装器的维护命令：

```sh
bash /path/to/verified/install-node.sh repair-clock
```

安装器应从已核对来源和哈希的发布材料传入。此命令不需要节点安装令牌、主控登录或网关连接，不修改节点身份和 Agent 运行状态；若时间服务缺失，可安装官方包。原生容器拒绝修改宿主时间，在 Docker 宿主上执行该维护操作。

读回：

```sh
journalctl -u cdnca-node-clock-sync.service --no-pager -n 30
timedatectl timesync-status       # timesyncd，systemd 239+
chronyc tracking                  # chrony
journalctl -u cdnca-edge-agent --no-pager -n 30
```

不要只依据 active、`NTPSynchronized=yes`、TCP 可达或旧心跳判断恢复。需核对新 NTP 样本与外部可信时钟、实际 Agent 进程及主控最新有效心跳。暂停故障注入必须在专用验收 VM 执行；本地容器回归只证明旧签名工具升级衔接、配置解析和安全跳过，不证明真实 VM 的追时延迟。

官方机制依据：[systemd-timesyncd](https://www.freedesktop.org/software/systemd/man/latest/systemd-timesyncd.service.html)、[timesyncd.conf](https://www.freedesktop.org/software/systemd/man/latest/timesyncd.conf.html)、[chrony 3.5 配置](https://chrony-project.org/doc/3.5/chrony.conf.html)、[chronyc](https://chrony-project.org/doc/4.6.1/chronyc.html)。
