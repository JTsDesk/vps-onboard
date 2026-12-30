# 验收细则

## 每步在做什么

| 步骤 | 动作 | 涉及的文件 / 命令 |
|---|---|---|
| 检测系统 | 读 `/etc/os-release`，不在支持列表直接退出 | 只读 |
| 检测 SSH 端口 | `sshd -T` → `sshd_config` + `sshd_config.d` → `ssh.socket` 的 ListenStream → `ss`（sshd 持有，或 systemd 持有且端口与 ListenStream 一致），汇总全部端口并去重；都读不到就退出 | 只读；**端口绝不写死，多端口全放行** |
| 检测业务端口 | 只读读 s-ui 库拿入站端口与 Reality 回落域名（只读列白名单，跳过禁用入站；旧版库读顶层端口列与 stream_settings，新版库读 options JSON 的 listen_port 与 out_json JSON 的 tls.server_name，JSON 按不可信输入校验后才用）；`ss` 监听到的端口只列为待确认、不自动放行（确认后用 `--extra-ports` 显式传入）；SSH/面板端口与回环地址绝不进列表 | 只读 `mode=ro` 打开数据库 |
| 备份 | 改动前把要改的文件拷到 `/var/backups/vps-onboard/<时间戳>/`（含 CrowdSec keyring，覆盖前先备份），并快照 ufw 规则、默认策略与启用状态，同时生成 ufw 回滚脚本与定时保护守护脚本 | 备份目录权限 700 |
| 装基础包 | `curl gnupg ca-certificates apt-transport-https python3 python3-systemd iproute2 ufw fail2ban` | apt（系统官方源） |
| CrowdSec 仓库 | 下载 GPG 密钥 → 验完整 40 位指纹 → 只导出预期公钥写 keyring → 写源与 pin → `apt-get update` → 分别核对 crowdsec 与 bouncer 的候选版本来自官方仓库 | `packagecloud.io/crowdsec/crowdsec` |
| 装 CrowdSec | 按核验通过的官方仓库候选版本精确安装（不低于期望 1.8.2 / 0.0.38 版），装不上直接退出；已装版本达标时跳过安装须同时满足三条——policy 版本块里官方源是唯一仓库来源、apt 历史里有安装/升级/重装/降级该包到该版本的记录、在盘文件与已核验哈希的官方 .deb 逐一重哈希一致，符号链接须同为链接且目标一致、常规文件权限位与类型须一致（conffiles 除外；目录只核类型与存在，不核权限位）；任一条件不满足时不直接跳过，按官方仓库候选版重装/降级到该版本；装完再核对已装版本与来源一致 | apt |
| fail2ban | 写 `/etc/fail2ban/jail.d/vps-onboard.local`（`[sshd]` 5 次/10 分钟封 1 小时，`backend=systemd`，`journalmatch` 按 systemd 动态探测的单元名写；白名单 IP 同步进 `ignoreip`），先 `fail2ban-client -t` 校验再 enable + restart | `/etc/fail2ban/jail.d/vps-onboard.local` |
| CrowdSec 配置 | 写白名单到独立文件（仅当传入时）→ `cscli hub update` → 装 `crowdsecurity/sshd` 集合与 6 个 SSH 场景 → enable + start | `/etc/crowdsec/parsers/s02-enrich/whitelists-vps-onboard.yaml` |
| bouncer | enable + start，确认已在 `cscli bouncers list` 注册；查不到则手动注册一次 | `/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml` |
| ufw | 首次写规则前启动 300 秒定时回滚保护 → 放行 SSH 与业务端口 → 显式设置默认拒绝入站 → `ufw --force enable` → 删面板放行规则（覆盖业务端口的范围规则拆分后插回原位，无法安全拆分的报需手动处理）→ 显式拒绝 2095/2096 → 核验默认策略与业务端口 → 完整复检通过后保护不自动取消，需新 SSH 会话验证并执行备份目录里的 ufw-confirm.sh 确认（超时自动完整恢复）+ `systemctl enable ufw` | ufw 规则 |
| 复检 | 10 项逐项打勾，打印报告与分数 | 只读 |

### 各系统差异（脚本自动处理）

| 系统 | fail2ban 后端 | journalmatch | 说明 |
|---|---|---|---|
| Ubuntu 22.04 | systemd（须装 `python3-systemd`） | 动态探测 | 服务名由 `systemctl show -p Id` 探测，不再按版本硬编码 |
| Ubuntu 24.04 / 26.04 | systemd | 动态探测 | 24.04 默认启用 `ssh.socket`；规范单元名仍是 `ssh.service`，`sshd.service` 只是 alias |
| Debian 12 | systemd（无 auth.log，必须用 systemd 后端） | 动态探测 | 同上 |
| Debian 13 | systemd（无 auth.log，必须用 systemd 后端） | 动态探测 | CrowdSec 源映射 any/any（packagecloud 无 debian/trixie 仓库，2026-12-30 生产节点手动加固实测 any 源可用）；规范单元名 ssh.service |

fail2ban 配置文件统一为 `/etc/fail2ban/jail.d/vps-onboard.local`，不动系统自带的 `jail.local`。

## 评分说明

10 项检查，每项 10 分：

1. CrowdSec 已启用并运行
2. nftables bouncer 已启用、运行并注册
3. SSH 场景已启用（6 个全开得 10 分；核心 3 个（ssh-bf / ssh-slow-bf / ssh-time-based-bf）在、共 3–5 个得 5 分；核心缺失得 0 分）
4. fail2ban 已启用并运行
5. fail2ban sshd jail 参数正确（jail 在跑；`get` 核对 maxretry=5 findtime=600 bantime=3600、ignoreip 含回环；运行态核对 backend 与 journalmatch——status 的 `Journal matches:` 行与 `get sshd journalmatch`，并按 fail2ban 加载顺序折算全部 jail 配置（jail.conf → jail.d/*.conf → jail.local → jail.d/*.local），其他文件覆盖 backend/journalmatch 后不得分；`fail2ban-regex` 抽查 journal 确认 SSH 日志确实被 jail 处理；查日志确认上次启动后无 ERROR）
6. ufw 已启用、active 且默认策略为 deny（核对 `ufw status verbose` 含 `Default: deny (incoming)`）
7. ufw 放行 SSH 端口（多端口时逐个核对；按方向/地址族/来源/顺序核验实际生效规则，出站 ALLOW、排在 DENY 之后的 ALLOW、来源受限的 ALLOW 都不算放行；v4 与 v6 各自核对，仅 v4 放行不算，IPv6 关掉的机器只核 v4）
8. ufw 放行全部业务端口（未探测到业务端口时按 SKIP 计满分；核验方法同第 7 项）
9. 面板 2095/2096 不对外开放（面板端口无任何入站放行规则——全网放行、来源受限放行、接口/目标地址受限放行一律算对外开放，均不得分；宽规则与范围规则覆盖面板端口时也会检出；To 字段为应用名时经 `ufw app info` 展开端口再判定，`Anywhere/tcp`（或 `/udp`）按覆盖该协议全部端口处理；应用配置与已加载规则不一致时以已加载规则的实际端口为准（已加载规则的 `ufw-user-input` 链里实际放行的端口才是判定依据）；已加载链（`ufw-user-input`）不可读或应用展开失败时记 0 分并报告“无法确认面板已封闭”；遇到无法解析的规则（应用查不到、端口格式异常等）记 0 分并报告“无法确认面板已封闭”及规则号；且默认策略为 deny；本机 curl 自探已去掉，完整验证请从另一台机器 curl 面板端口）
10. Reality 回落可达（未发现 Reality 入站、或用 `--skip-reality-check` 跳过时按 SKIP 计满分）

## 快照机验收清单

修复后、发布前，在以下四种快照机上各跑一遍 `--check` → `--dry-run` → 正常跑：

| 系统 | 重点 |
|---|---|
| Ubuntu 22.04 | fail2ban systemd 后端（须装 `python3-systemd`）、journalmatch 动态探测 |
| Ubuntu 24.04 | `ssh.socket` 激活情形、多端口 SSH、journalmatch 动态探测 |
| Ubuntu 26.04 | 同上 |
| Debian 12 | 无 auth.log（必须用 systemd 后端）、journalmatch 动态探测 |
| Debian 13 | 无 auth.log（必须用 systemd 后端）、journalmatch 动态探测、CrowdSec 源 any/any 映射、fail2ban 1.1.0 下 CVE-2026-109786 覆盖判定 |

每台必测：

1. 新建 SSH 连接（加固后从另一终端新开连接，能进）
2. 业务端口（s-ui 入站端口逐个验证可达）
3. 面板外部访问（从另一台机器 `curl` 2095/2096，应超时/拒绝连接）
4. 重复执行（跑第二遍，复检仍满分，无报错）
5. 失败回滚（模拟中途失败，确认 300 秒定时回滚恢复原规则、默认策略与启用状态、备份目录可恢复）
6. 验证 SSH 日志确实进入 jail（v1.3.0 起复检第 5 项在脚本内做：`fail2ban-regex` 抽查 journal 里 sshd 过滤器的匹配行，并看 `fail2ban-client status sshd` 的 Total failed 计数；journal 里暂无失败登录时匹配为 0 只记备注、不扣分；快照机上也可实测一条失败登录后看失败计数在涨）
7. 双仓库同版本时装的是官方仓库的包（v1.4.0 验收点：在快照机上另加一个提供同版本 crowdsec 的仓库，已装版本达标时脚本不得直接跳过，须按官方仓库候选版重装；安装时下载的 .deb 哈希须与官方仓库 Packages 文件里的 SHA256 一致；装完 `apt-cache policy crowdsec` 的已装版本块里有 `packagecloud.io/crowdsec/crowdsec` 来源行；单官方仓库时重复运行不再重装）
8. guard 到期后满分流程不返回 0（v1.4.0 验收点：模拟复检满分但计时超过 300 秒，主流程须报告 guard 已到期/已触发并给出最终状态，不得报告“保护在运行、剩余 0 秒”并返回 0）
9. 压缩索引与 multi-arch 下的包哈希核对（v1.5.0 验收点：把官方仓库索引换成 Packages.gz 压缩形式，脚本仍能取到正确 SHA256 并装上；arm64 主机启用 amd64 外来架构时，取到的是本机架构（arm64）的 SHA256；apt-helper 不存在时回退直接读未压缩 Packages，索引都不存在时明确报错不装）
10. 本地 .deb 装的同版本包不得跳过（v1.5.0 验收点：先用本地 .deb 装一个与官方仓库同版本的 crowdsec，再跑脚本，已装版本达标时不得直接跳过，须按官方包重装；真正从官方仓库装的包重复运行可跳过）
11. Reinstall:/Downgrade: 历史可匹配（v1.6.0 验收点：history.log 里只有 Reinstall: 或 Downgrade: 记录时，重复运行不再重复重装）
12. 本地 .deb 不得跳过（v1.6.0 验收点：`apt-get install ./本地.deb` 的历史记录 + 仅列官方源的 policy 时，已装版本达标也不得跳过，须按官方包重装；在盘文件被改动、缺失、或官方 .deb 无 md5sums 清单时必须重装；真正官方安装且在盘文件全匹配时可跳过；改过 conffiles 不触发重装）
13. 索引四元匹配（v1.6.0 验收点：Bookworm 机上同时有 Jammy 与 Bookworm 索引时取 Bookworm 的 SHA256；只有 Jammy 索引时明确失败不装；后备查找同条件；组件或架构不符的索引也不得采用）
14. purge 后 diff 不误警告（v1.6.0 验收点：回滚脚本 purge 掉 ufw 后，主进程的恢复核对不再误报“规则与快照不一致”；ufw 未 purge、规则确实不一致时仍警告）
15. 空规则集不提前退出（v1.6.2 验收点：ufw 规则为空时，复检第 9 项在 `set -e` 下跑完并出报告；规则集为空 + 默认拒绝时第 9 项判 PASS）
16. IPv6 应用规则查 ufw6-user-input（v1.6.2 验收点：Debian 系机器上，IPv6 应用规则须核对 `ufw6-user-input` 链（含 IPv6 limit 链），而不是 `ufw-user-input`；应用配置与已加载端口不一致时第 9 项判无法确认）
17. mawk 下完整 IPv6 CIDR 正确解析（v1.6.2 验收点：默认 awk 为 mawk 的机器（Debian 12 / Ubuntu 22.04/24.04）上，`ufw status` 里的完整 IPv6 CIDR（如 `2001:db8::/32`）能被正确解析，不落入应用规则分支）
18. 前置失败后直接重跑（v1.6.2 验收点：安装依赖/CrowdSec 仓库前失败退出后，残留事务文件不阻塞下一次直接重跑；guard 尚未启动的事务由退出路径清理）
19. 旧事务不覆盖新事务（v1.6.2 验收点：两次运行先后登记事务时，后一次取锁后重新核对事务 ID、备份目录与状态，旧事务不得覆盖新事务；人工取消须持同一把主机级锁并先确认归属）
20. 符号链接目标不一致时重装（v1.6.2 验收点：用真实 .deb 隔离测试，常规文件相同但已安装的符号链接指向不同目标时，已装版本达标也不得跳过，须按官方包重装；链接目标一致时可跳过；链接变常规文件、常规文件变链接、链接缺失、多塞一个链接、权限位不同时均须重装；改过 conffiles 仍可跳过）
21. 状态文件缺失不提前退出（v1.6.2 验收点：guard 状态文件缺失时，`guard_expired` / `guard_expired_report` / `stop_ufw_guard` 在 `set -e` 下跑完不提前退出，过期判断与停止逻辑正常；`guard_state()` 无文件时输出空并返回 0）
22. `ufw status numbered` 失败时第 9 项 0 分并注明读取错误（v1.6.3 验收点：`ufw status` 正常但 `ufw status numbered` 退出 1 时，复检跑完出报告，第 9 项判 FAIL 0 分并注明读取失败，不得按空规则集给满分；规则集为空时仍返回 0、第 9 项判 PASS；ufw 二进制缺失时第 9 项同样 FAIL）
23. 旧回滚脚本持锁时不改防火墙（v1.6.4 验收点：新事务持有主机级锁时，直接执行旧备份的 ufw-rollback.sh，防火墙配置与规则文件均未被改动、退出码非零并打印归属不符；归属相符时回滚正常完成；guard/主流程调用时锁随继承的 fd 带过来，不额外等锁）
24. 必需链读取失败时第 9 项 0 分（v1.6.4 验收点：链可读性探测成功、判定查询失败时，第 9 项判 FAIL 0 分并注明读取错误，不得按“没有放行”给满分；链确实无放行时第 9 项正常判定；v4/v6 任一必需链读取失败时第 9 项 0 分）
25. 删规则前核对该编号全部端口（v1.6.4 验收点：同一条 UFW 应用规则同时放行 2095 与业务端口 443 时，删除后 443 仍放行（拆分成功）或删除前报告冲突且不删除（无法拆分时，需明确写出将被一并删除的业务端口）；只放行 2095 的规则删除正常；业务端口集合以脚本声明的为准）
26. 锁目录为符号链接时立即回滚正常（v1.6.5 验收点：/var/lock 指向 /run/lock 时，主流程持锁触发立即回滚能正常恢复，不被自己的锁挡住；另一事务持锁时旧回滚仍拒绝；FD 未传/已关/身份不符时拒绝）
27. 应用规则判断处读取失败时第 9 项 0 分（v1.6.5 验收点：`ufw status numbered` 恰好在判断是否存在应用规则时失败，第 9 项判 FAIL 0 分并注明读取错误，内核仍放行 2095 时不得满分；快照成功时应用规则在场走链核验、无应用规则走字面判定，三处判定一致；空规则集仍按 C7-P1-1 口径）
28. 同编号重叠范围扣除面板端口后保留业务端口（v1.6.5 验收点：同一编号含 2095/tcp + 2095:2100/udp 时，删除后 2097/udp 仍放行，余段 2096:2100/udp 仍在；无法完整重建时删除前报告冲突且不删除；只含面板端口的规则删除正常）
29. 删除列表按原始规则编号去重后降序执行（v1.6.6 验收点：应用配置重复声明 2095/tcp 时，删除只执行一次、相邻的 8080/tcp DENY 规则仍保留；v4/v6 孪生规则按编号降序删除；单条面板规则删除正常；应用规则 2095+443 时删除后 443 仍放行）
30. 持锁期外部命令不继承锁 FD 且有执行期限（v1.6.6 验收点：持锁期间调 ufw/systemctl/cscli/fail2ban-client 等外部命令时，子进程看不到锁 FD；卡住的外部命令在 120 秒内被杀死并走回滚；主进程异常退出且子进程仍存活时，回滚能拿到锁或在约 30 秒后明确拒绝、不得无限等；回滚脚本经显式传递的 UFW_INHERITED_LOCK_FD 仍能正常恢复，符号链接锁路径下亦然；$( )、<( )、管道、后台作业里的调用同样不留锁 FD（中间子 shell 先关副本），前台直接调用后主进程仍持锁；第 10 项不得用 $(http_code ...) 取值——改走临时文件，否则外层子 shell 会随 curl 最长等 10 秒才释放锁 FD）
31. 嵌套只读调用不占回滚锁且定时回滚等待有上限（v1.6.7 验收点；v1.7.0 已由 34–36 取代：沿 ufw_port_allowed 完整调用链（$( )、<( )、管道、后台作业）调只读函数时，外部 ufw 进程与外层子 shell 均不留锁 FD；规则数读取与无法解析规则拼接已改走内建计数/展开，不再经管道外部命令；其余 `$(读|sort/awk/grep)` 处的过滤命令仍会在读取期间持有 FD 副本，窗口为单次读取时长（读操作受 120 秒+10 秒强制期限约束，定时回滚等 300 秒可吸收）；主进程 kill -9 后回滚能立即拿到锁；定时回滚的 flock 等待上限 300 秒，超时后明确退出、不得无限等；只读调用后主进程仍持锁（反向回归）；第 9 项一次快照逻辑不变）
32. 回滚前等待/终止在途写操作（v1.6.7 验收点；v1.7.0 已由 34–36 取代：主进程被杀时正在执行的 ufw 写操作仍在途，回滚先等待它退出（最长执行期限+30 秒），仍不退出则先 TERM、再 KILL 并确认退出，确认不掉拒绝恢复；恢复后旧写操作不再覆盖恢复结果；写操作正常结束时回滚不误杀；PID 复用（记录 PID 已不是本次命令）时不等、不杀（group 模式：组长活着且命令行对不上时直接放行；组长已死、组里还有活进程时只等自然退出、超时拒绝）；无 setsid/timeout 分组时只等/杀该 PID 及其后代，绝不按组杀）
33. 外部命令超时后强制终止并确认进程组已空（v1.6.7 验收点；v1.7.0 已由 34–36 取代：忽略 SIGTERM 的进程在期限+10 秒强制期限内被 SIGKILL，命令及其子进程均确认退出后才释放锁/开始恢复；正常命令不受影响（120 秒内返回原码）；主流程 run_no_lock_fd 与回滚模板 _rb_run 两条路径同样覆盖；timeout -k 超时返回 137 时调用方按失败处理）
34. 软链锁目录下锁 FD 不继承（v1.7.0 验收点：/var/lock 指向 /run/lock 时，run_no_lock_fd、回滚 _rb_run、guard 启动均不留锁 FD（两处关 FD 改走 test -ef 复用 fd_holds_lock 口径）；主进程被杀后孤儿不得占锁（T3，孤儿存活断言在先）；$( )、<( )、管道、后台作业里的调用同样不留锁 FD）
35. 写后助手进程存活则拒绝且登记保留（v1.7.0 验收点：写命令返回后按 PGID 纯存活核对整组，不按命令名；组长已死、组里还有活进程时只等自然退出、超时拒绝、绝不杀身份未核实的组；僵尸组长不算活着，读 /proc/<pid>/stat 的 Z 状态判定；助手在等待期内退出则正常返回并清登记；端到端：拒绝后助手死则回滚放行）
36. 登记失败不执行、记录无法读取按失败处理、无分组不裸跑（v1.7.0 验收点：登记写失败时命令不执行；回滚时无在途记录放行、垃圾记录与残缺记录（无结尾换行）均拒绝且保留记录；无 setsid/timeout 时 run_no_lock_fd/_rb_run 直接报错退出，不以 plain 模式与主进程同组执行）

37. 写入启动时中断主流程（v1.7.1）：在写子进程登记前杀掉主流程，回滚必须等到登记完成或启动进程退出才能拿到锁。在登记后、写命令启动前杀掉主流程，回滚必须通过进程组和组长启动时刻识别该写入，等待其退出或结束该组后再恢复。两种时序都验证旧写入无法覆盖快照。
38. 在途写入登记不能被后续调用覆盖（v1.7.1）：模拟拆分规则失败且组内助手仍在写，`ufw status` 可读取但原登记完整保留，补救写入被拒绝。模拟回滚自身的禁用命令留下助手，确认助手退出前脚本不会复制快照或执行下一条写命令。
39. 新版 s-ui 库结构检测（v1.7.2 验收点）：inbounds 表为新版 schema（无顶层端口列，端口在 options JSON 的 listen_port、回落域名在 out_json JSON 的 tls.server_name）时，业务端口与回落域名能正确探测，不再判 NO_SUI；options 里 enable/enabled 为假值的入站跳过；端口为 bool/float/越界/非数字字符串时不采信，域名含制表符/换行等非法字符时不采信；旧版 schema（顶层端口列 + stream_settings）行为不变，顶层端口优先于 options 里的端口。
40. 场景清单与干净 Hub 索引一致（v1.7.2 验收点）：在干净机器上 `cscli hub update` 后，`SSH_SCENARIOS` 的 6 个名字在 `cscli scenarios list -a` 里全部存在，`SSH_SCENARIOS_CORE` 的 3 个也在其中；复检第 3 项在新清单下打分成立（清单 6 个逐项都在 10 分、核心 3 个在但六个不全 5 分、核心缺失 0 分；其他 ssh-* 场景不能凑数，缺 ssh-generic-test 不得满分，v1.7.6）。核对不得用已装机器的本地场景状态代替干净索引。
41. 复检第 5 项 ignoreip 规范化（v1.7.3 验收点）：配置写 127.0.0.1/8、fail2ban 运行时报告 127.0.0.0/8 时，第 5 项判定通过；两种写法任一与 ::1 同时出现即算含回环，缺回环段或缺 ::1 仍 FAIL。桩里 fail2ban-client 的输出必须用规范化后的真实形态，不许用配置字面量冒充。
42. CrowdSec 仓库代号映射（v1.7.4 验收点，v1.7.13 扩展）：Ubuntu 26.04（resolute，packagecloud 无此代号仓库）时源文件写 noble、apt-get update 成功、候选版本来源校验仍认官方仓库；22.04/24.04/Debian 12 用各自代号（jammy/noble/bookworm，2026-12-11 实测均存在）；Debian 13（trixie，packagecloud 无 debian/trixie 仓库）时系统段与代号一并映射 any/any，源文件写 any any、候选版本来源校验仍认官方仓库（2026-12-30 生产节点手动加固实测 any 源装上 CrowdSec 1.8.3 / bouncer 0.0.38；v1.7.13 已在该机只读 `--check` 验证识别与评分，正式加固跑待快照机验收）。系统信息打印仍显示真实代号。
43. 失败残留自愈（v1.7.5 验收点，v1.7.6 改条目级）：自有源文件里留有系统段/代号与 REPO_OS/REPO_CODENAME 不一致的 CrowdSec 仓库条目时，正式跑在首次 apt-get update 前备份并只移除该条目、随后按正确代号写入，整跑能完成；混排的其他源、注释（含前导空格与行尾注释里出现的旧地址）、空行原样保留；写源同样条目级更新，已有正确条目不重复添加；备份失败阻止修改。
44. 双协议同端口与坏入站隔离（v1.7.6 验收点）：s-ui 同时配置 VLESS 443/tcp 与 Hysteria2 443/udp 时，业务端口清单与 ufw 放行同时含 443/tcp 与 443/udp（去重键为端口+协议）；一条入站的端口为超长数字字符串时只丢该入站，正常入站照常探测，不返回 NO_SUI。
45. 复检第 5 项 ignoreip 精确匹配（v1.7.6 验收点）：ignoreip 逐 token 精确匹配回环（127.0.0.0/8 或 127.0.0.1/8，且 ::1 或 ::1/128）；运行态只有 IPv4 回环加普通 IPv6 地址（如 2001:db8::10）时第 5 项不得分，子串不算。
46. 官方索引完整仓库地址核对（v1.7.6 验收点）：indextargets 与 lists 文件名两条路径统一核对完整仓库地址（系统段 REPO_OS）、代号、组件、架构；同代号的另一系统索引排在前面也不得采用。
47. 待确认既有放行规则列出（v1.7.6 验收点）：复检报告只读列出既有 ufw 放行规则中不属于脚本管理范围（SSH 端口、业务端口、面板拒绝之外）的条目并标待确认（如 3389），不自动删除；脚本管理内的规则不列。
48. Docker 发布端口检测（v1.7.7 验收点）：面板 2095/2096 被 Docker 非回环发布（含 [::] 与覆盖面板的端口范围）时报告明确警告且第 9 项判 FAIL；绑 127.0.0.1/::1 发布不警告不扣分；Caddy 式 80/443 公网发布只列待确认不扣分；无 docker 命令时报告无 Docker 行，daemon 不可达时一行明示跳过；仅 EXPOSE 未发布的端口不算发布；容器名等字段按白名单字符集提取，不回显原始异常内容。`--check` 与正式跑报告均可见。
49. ignoreip 树形输出解析（v1.7.8 验收点）：fail2ban-client get sshd ignoreip 为多行树形（标题行 + `|- 条目` + 末行 `` `- 条目 ``）时逐行剥前缀解析，第 5 项正确判 PASS；树形缺 ::1 判 FAIL，树形含 2001:db8::10 不蒙混；旧单行格式回归通过；maxretry/findtime/bantime 取首个纯数字行，标题行混入不误判。
50. 生产 IFS 与复审边界（v1.7.9 验收点）：源条目分类与 ignoreip 解析在顶层 IFS=$'\n\t'（不含空格）下正确分词，旧代号条目能移除、正确条目不重复追加、ignoreip 单行/逗号/树形三格式第 5 项均判 PASS；Docker 非回环发布 2095/udp 与 2095/tcp 第 9 项均判 FAIL，绑回环不扣分；heal 后 ensure 连续改同一源文件时保留首次（运行前）备份；仅 arch 与本机不符、signed-by 非预期 keyring 或缺 main 组件的 CrowdSec 条目不算有效源，ensure 补规范条目；indextargets 的 Repo-URI 规范化精确比较，同前缀仿冒主机不采用；Docker daemon 不可达时总分行与结论行均标注容器发布端口未核对。
51. APT 源选项解析（v1.7.10 验收点）：`.list` 内以空格或制表符分隔选项，例如 `[arch=amd64,arm64 signed-by=/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg]`。根据 APT 的规则应用 `arch=`、`arch+=`、`arch-=`，确认最终仍包含本机架构，并要求独立的 `signed-by` 选项指向预期 keyring。用实际 APT 离线核对下载计划。

注意行为变化（v1.2）：`ss` 监听到的端口不再自动放行，只列为待确认清单（`--dry-run` 与复检报告里都会打印）；回环地址 127.0.0.0/8 与 ::1 全排除。确认是业务入口后，用 `--extra-ports` 显式传入再跑。
