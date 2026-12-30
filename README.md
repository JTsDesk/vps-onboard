# vps-onboard — VPS 新节点上线加固脚本

![version](https://img.shields.io/badge/version-v1.7.11-blue)
![license](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Ubuntu%2022.04%20%7C%2024.04%20%7C%2026.04%20%7C%20Debian%2012-111215)

把一台新 VPS 按同一套标准加固到可复检的状态，一条命令跑完。

## 它做什么

- 装 **CrowdSec**（官方仓库，期望 1.8.2 版）+ **nftables bouncer**，开 6 个 SSH 场景
- 装 **fail2ban**：10 分钟内 5 次密码失败，封 1 小时（只盯 SSH）；另写 `/etc/fail2ban/filter.d/sshd.local` 覆盖 CVE-2026-109786 过滤规则漏洞（假用户名注入封错人，上游修复 ddd879d 未进正式版；用户自有 sshd.local 不覆盖）
- 装 **ufw**：显式设置并核验默认拒绝入站，只放 SSH 端口（支持多端口）与明确配置的业务端口；首次写规则前启动 300 秒定时回滚保护（超时或复检未满分时恢复加固前状态）；复检满分后保护不自动取消，需新 SSH 会话验证并执行备份目录里的 ufw-confirm.sh 确认（持锁核对事务后取消，不得直接 kill guard PID；超时未取消则自动完整恢复）
- **s-ui 面板 2095/2096 不对外开放**（删放行规则 + 显式拒绝，按方向/地址族/来源/接口/目标地址/顺序核验实际生效规则；面板端口任何入站放行——全网、来源受限、接口/地址受限——都算对外开放，只能走 SSH 隧道进）
- **Docker 发布端口只读检测**：Docker 发布绕过 ufw，报告列出非回环发布的容器端口待确认；面板 2095/2096 被 Docker 发布时第 9 项判 FAIL，不给假满分（不改 Docker 配置）
- 跑完自动复检，打印逐项报告与分数（10 项，每项 10 分，满分 100）

![正式跑复检十项全 PASS、总分 100/100](assets/formal-100.png)

## 架构简图

```mermaid
flowchart LR
    A["外面的流量"] --> B{"ufw 防火墙<br/>默认全拒"}
    B -->|"SSH + 业务端口"| C["放行"]
    B -->|"面板 2095/2096"| D["拒绝<br/>只能走 SSH 隧道"]
    C --> E["CrowdSec + fail2ban<br/>盯着 SSH 登录"]
    E -->|"发现爆破"| F["封禁来源 IP"]
    F --> B
```

三句话：ufw 是门卫，默认谁都不让进，只放 SSH 和你声明的业务端口；面板端口永远拒绝，进面板走 SSH 隧道；CrowdSec 和 fail2ban 站在门后盯 SSH，谁爆破封谁。另外还有 300 秒回滚保护，配置写错把自己锁在门外时自动恢复。

## 它不做什么

- ❌ 不装监控探针，不碰任何监控相关的东西
- ❌ 不改 s-ui / VLESS / Reality 的任何配置（只读读库拿端口和回落域名）
- ❌ 不改 `PasswordAuthentication`，不动 root 密码
- ❌ 不做系统更新，不升内核，不重启机器（请另行安排更新与重启验证）
- ❌ 不新建用户，不加免密 sudo，不 `chmod 777`
- ❌ 脚本本身不往外传任何数据、不产生遥测（CrowdSec 服务自身的联网见「出站连接清单」末尾说明）

## 适用系统

Ubuntu 22.04 / 24.04 / 26.04，Debian 12 / 13。其他系统直接退出报错。

要求：KVM（或同等完整虚拟化）机器，能用 nftables；root 权限；能出站访问系统官方源与 CrowdSec 官方仓库。

## 交给你的 AI

把本仓库链接发给你的 AI 助手，附这段话：

```text
用 vps-onboard 给我的新 VPS 做上线加固。规则：
1. 先完整读 README 的适用边界和锁死风险，确认我的机器符合（Ubuntu 22.04/24.04/26.04 或 Debian 12/13、root、面板是 s-ui 或 2095/2096 无业务）。
2. 先跑 --check 只读体检，把十项结果和分数原样汇报给我，不要直接正式跑。
3. 我确认后才正式跑；业务端口用 --extra-ports 明确声明，不要猜。
4. 跑完新开 SSH 会话验证能登录，再执行备份目录里的 ufw-confirm.sh 取消回滚保护。
5. 不要问我密码，不要把服务器 IP、端口、密钥写进任何公开的地方。
```

## 快速开始

```bash
# 1. 先看一遍脚本（必须）
less vps-onboard.sh

# 2. 只读复检：不动系统，只出报告（已加固过的机器也能跑）
sudo ./vps-onboard.sh --check

# 3. 看一遍将要执行的命令，不实际执行
sudo ./vps-onboard.sh --dry-run

# 4. 正常加固（白名单可选；不传就是空，不写白名单文件）
sudo ./vps-onboard.sh --whitelist 203.0.113.10,203.0.113.0/24
```

白名单也可以用环境变量传入（效果一样）：

```bash
sudo VPS_ONBOARD_WHITELIST="203.0.113.10,203.0.113.0/24" ./vps-onboard.sh
```

额外放行探测不到的业务端口（比如服务当时没启动）：

```bash
sudo ./vps-onboard.sh --extra-ports 80/tcp,443/tcp
```

跳过 Reality 回落可达探测（不产生那一次出站连接）：

```bash
sudo ./vps-onboard.sh --skip-reality-check
```

退出码：`0` = 复检满分；`1` = 未满分或中途出错（看报错信息）。

## 状态与风险（跑之前看）

> 状态：v1.7.11 r3（2026-12-12，修订公开版的手动恢复与卸载说明，脚本逻辑与 v1.7.10 一致）。已真机验收：Ubuntu 22.04 / 24.04 / 26.04、Debian 12.14 各正式跑与幂等复跑满分；300 秒定时回滚、复检未满分自动回滚、强杀主进程后 guard 到期自动回滚均已真机验证。验收对应关系见 [CHANGELOG.md](CHANGELOG.md)，细则见 [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)。
>
> ⚠️ **锁死风险免责**：本脚本会修改防火墙规则，存在把自己锁在机器外面的风险。使用前请备好厂商 VNC/控制台兜底，先在测试机上跑通，并通读脚本全文——读不懂就不要跑。风险自负。
>
> **适用边界（先看这条）**：本脚本强绑定 s-ui 面板口径——2095/2096 两个端口被写死为必须封闭的面板端口（复检第 9 项强校验），业务端口只读探测 s-ui 数据库。如果你用其他面板，或 2095/2096 上跑着自己的业务，脚本会封堵该端口或判未满分触发回滚，慎用。`--panel-ports` 解耦参数列为未来项，当前版本没有。
>
> **自动回滚的覆盖范围**：300 秒定时 guard 只自动恢复 ufw 规则、默认策略与启用状态；CrowdSec、fail2ban、APT 源等其他组件不随 guard 自动回滚，按下方「回滚办法」各自恢复。

## 怎么校验脚本（跑之前必做）

脚本本身就是安全产品的一部分，校验方法写在这里，照做：

1. **核对哈希**：发布方提供的 sha256 必须与本地一致。
   ```bash
   sha256sum vps-onboard.sh
   ```
2. **逐行读一遍**：注释写清了每步在做什么。重点看这几处：
   - 没有 `curl|bash`、`wget|sh`、`eval`、`base64` 这类写法（可直接 grep 验证）
   - CrowdSec 只走官方仓库，GPG 密钥下载后先验完整 40 位指纹、只导出预期公钥再写 keyring
   - 所有外部输入（白名单、额外端口）都先校验格式再使用
   - `set -euo pipefail`，失败即停；改配置前先备份
   ```bash
   grep -nE 'curl.*\| *(ba)?sh|wget.*\| *sh|eval |base64|chmod 777|PasswordAuthentication' vps-onboard.sh | grep -vE ':[[:space:]]*#'
   # 上面这条应该没有任何输出（脚本头部的注释里会提到这些词做自我约束，已用 grep -v 排除注释行）
   ```
3. **跑 shellcheck**（有 warning 就先修掉再跑）：
   ```bash
   shellcheck -S warning vps-onboard.sh
   ```
4. **先在测试机上跑**：`--check` → `--dry-run` → 正常跑 → 看复检报告。

开发回归在有 Bash、Python 3 和 APT 的机器上运行，仓库内自包含（旧版 s-ui 输出对照用 `tests/fixtures/` 里的预期输出，真实 CLI 样本在 `golden-fixtures/`）。APT 测试使用临时源配置和 `--print-uris`，只生成下载计划。

```bash
python3 tests/test_vps_onboard.py
```

## 跑完怎么复核

脚本最后会打印复检报告与总分。满分 100 才算完成；未满分时按 FAIL 项逐项处理。

也可以随时单独复检（不动系统）：

```bash
sudo ./vps-onboard.sh --check
```

手动抽查命令（复检报告之外的第二道验证）：

```bash
systemctl is-enabled crowdsec fail2ban crowdsec-firewall-bouncer ufw
systemctl is-active crowdsec fail2ban crowdsec-firewall-bouncer
ufw status                       # 验收以这个为准（ufw 是 oneshot 服务，is-active 不可信）
cscli bouncers list
cscli scenarios list | grep ssh-
fail2ban-client status sshd
```

从另一台机器验证面板确实不通（本机自探走 lo 回环不准，脚本复检已不再做本机 curl 探测）：

```bash
curl -m 5 http://<服务器公网IP>:2095/    # 应超时/拒绝连接
curl -m 5 http://<服务器公网IP>:2096/    # 应超时/拒绝连接
```

面板从此只能走 SSH 隧道进（把 `203.0.113.10` 换成你自己的服务器地址，端口换成实际 SSH 端口）：

```bash
ssh -L 2095:127.0.0.1:2095 -L 2096:127.0.0.1:2096 root@203.0.113.10 -p 22
# 然后浏览器打开 http://127.0.0.1:2095
```

## 真机验收（如实）

| 系统 | 正式跑 | 幂等复跑 | 备注 |
|---|---|---|---|
| Ubuntu 22.04 | 100/100 | 100/100 | 2026-12-11 |
| Ubuntu 24.04 | 100/100 | 100/100 | 干净重装录制；Docker 发布面板端口演示判 FAIL 后恢复满分 |
| Ubuntu 26.04 | 100/100 | 100/100 | CrowdSec 仓库代号映射 noble |
| Debian 12.14 | 100/100 | 100/100 | fail2ban systemd 后端 |
| Debian 13 | — | — | v1.7.13 新增适配；已在生产节点（手动同栈加固）只读 `--check` 验证系统识别与评分（90/100，扣分项为手动栈未写 CVE-2026-109786 过滤覆盖）；正式加固跑待可回滚快照机验收 |
| 强杀主进程 | — | — | guard 到期自动回滚 ufw，SSH 未断（2026-12-12） |

未测：Debian 11 及更早、ARM 架构、非 s-ui 面板；Debian 13 正式加固跑未测（见上表）。桩测试 158 项，含真机采集的 golden fixtures。

## 出站连接清单

脚本运行中只产生以下出站连接，除此之外没有：

| 目的 | 连接 | 说明 |
|---|---|---|
| 系统官方源 | apt 到 Ubuntu / Debian 官方源 | 装基础包；apt 按系统默认配置校验签名 |
| CrowdSec 官方仓库 | apt 到 `packagecloud.io/crowdsec/crowdsec` | 装 CrowdSec 与 bouncer；仓库元数据由 GPG 密钥验签，密钥完整 40 位指纹先核对、只导出预期公钥 |
| CrowdSec 官方 Hub | `cscli hub update` 到 `hub.crowdsec.net` | 拉取场景定义（CrowdSec 官方分发渠道，由官方 cscli 工具拉取） |
| Reality 回落探测（可选） | 向本机 s-ui 库里记录的回落域名发一次不带数据的 HTTPS 请求 | 只验证回落目标可达、证书有效；不发送任何本地数据；可用 `--skip-reality-check` 跳过 |

脚本本身没有遥测、不上传任何数据。注意这是对脚本的限定：装好的 CrowdSec 服务可能按其自身配置与 CrowdSec Central API 交换数据（在线客户端默认行为，见 CrowdSec 官方文档的 online_client 配置），脚本不修改这项配置；介意的话按 CrowdSec 文档关闭在线客户端。

## 回滚办法

先在 `/var/backups/vps-onboard/` 中找到**该次运行**的快照目录，核对时间戳与运行记录。两个 UFW 标记文件只用于识别脚本生成的目录。在中途失败、跳过白名单配置或配置未变化的运行中，已有配置也可能没有备份。

### 恢复 UFW

确认快照对应本机和本次要撤销的运行后，调用生成的 `ufw-rollback.sh`。把命令中的 `<时间戳>` 换成实际目录名。该脚本会核对主机锁和事务登记，再恢复 UFW 规则、默认策略与启用状态。

```bash
sudo bash '/var/backups/vps-onboard/<时间戳>/ufw-rollback.sh'
```

### 恢复 fail2ban、CrowdSec 和 APT 配置

在 root 的 Bash 中执行下面的命令。替换 `SNAP` 中的时间戳，并保留你要恢复的 `restore_saved_file` 调用。每个文件先复制到目标目录中的临时文件，复制成功后才替换目标。缺少备份的文件会提示人工核对。任一步失败会中止后续恢复，已经完成的恢复会保留。

```bash
(
  set -e
  SNAP='/var/backups/vps-onboard/<时间戳>'
  if [ ! -d "$SNAP" ] || [ ! -f "$SNAP/ufw-rollback.sh" ] || [ ! -f "$SNAP/ufw-confirm.sh" ]; then
    printf '快照目录无效：%s\n' "$SNAP" >&2
    exit 1
  fi

  staged=''
  trap 'if [ -n "$staged" ]; then rm -f -- "$staged"; fi' EXIT

  restore_saved_file() {
    local backup="$SNAP/$1" target="$2"
    if [ ! -e "$backup" ] && [ ! -L "$backup" ]; then
      printf '缺少备份，跳过并请人工核对：%s\n' "$target"
      return 0
    fi
    if [ ! -f "$backup" ] && [ ! -L "$backup" ]; then
      printf '备份类型异常，停止恢复：%s\n' "$backup" >&2
      return 1
    fi

    staged="$(mktemp -- "${target%/*}/.vps-onboard-restore.XXXXXX")"
    cp -aT --remove-destination -- "$backup" "$staged"
    mv -fT -- "$staged" "$target"
    staged=''
    printf '已恢复：%s\n' "$target"
  }

  restore_saved_file _etc_fail2ban_jail.d_vps-onboard.local /etc/fail2ban/jail.d/vps-onboard.local
  restore_saved_file _etc_fail2ban_filter.d_sshd.local /etc/fail2ban/filter.d/sshd.local
  restore_saved_file _etc_crowdsec_parsers_s02-enrich_whitelists-vps-onboard.yaml \
    /etc/crowdsec/parsers/s02-enrich/whitelists-vps-onboard.yaml
  restore_saved_file _etc_apt_sources.list.d_crowdsec_crowdsec.list /etc/apt/sources.list.d/crowdsec_crowdsec.list
  restore_saved_file _etc_apt_preferences.d_crowdsec /etc/apt/preferences.d/crowdsec
  restore_saved_file _etc_apt_keyrings_crowdsec_crowdsec-archive-keyring.gpg /etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg
)
```

恢复后先检查配置差异。若改回了 APT 配置，可单独刷新索引。若恢复了 fail2ban 或 CrowdSec 配置，确认配置有效及相关服务应处于运行状态，再重载或重启对应服务。

### 停用或卸载组件

现有快照未记录 CrowdSec、bouncer 和 fail2ban 的运行前启停状态。先结合 APT 安装历史、运维记录和当前服务依赖确认组件归属，再决定要删除哪些文件、停用哪些服务或卸载哪些软件包。若能确认某个文件是本次脚本新建的，先备份当前文件，再按需要单独移除。

## 已知限制

- **不做系统更新与重启**：内核更新、待重启验证请另行安排；复检分数只覆盖本脚本管的范围。
- **CrowdSec Console 未接入**：本地防护不受影响；要接 Console 需自行去 CrowdSec 官网注册拿 enroll 码再跑 `cscli console enroll`。
- **Docker 发布的端口绕过 ufw**：发布走 FORWARD 链 + DNAT，不经 ufw 入站链。脚本只读检测容器发布端口：非回环发布（0.0.0.0、[::]、具体 IP）在复检报告里逐条列出待确认，面板 2095/2096 被发布时第 9 项判 FAIL；绑 127.0.0.1/::1 的发布视为仅本机、不列（例外：Docker 28.0.0 之前版本回环发布存在同网段可达问题，旧版 Docker 请升级或手动核对）。脚本不修改 Docker 配置、不关 Docker 防火墙功能，有意对外的容器端口（如 Caddy 80/443）只报告不扣分。docker 命令存在但 daemon 不可达时明示跳过核对（第 9 项说明里注明未核对），请手动确认 `docker ps` 的 PORTS 列。
- **业务端口探测依赖服务正在运行**：加固时没启动的服务，它的端口探测不到；`ss` 监听到的端口只列为待确认、不自动放行（回环地址 127.0.0.0/8 全排除），确认是业务入口后用 `--extra-ports` 显式传入。
- **面板复检不再本机自探**：本机访问自身公网 IP 走 lo 回环，ufw 默认放行 lo，自探必误报；复检改为按方向/地址族/来源/接口/目标地址/顺序核验实际生效规则 + 默认策略，完整验证请在另一台机器上 `curl` 面板端口。面板按声明策略验收：面板端口任何入站放行（全网、来源受限、接口/地址受限）都算对外开放，第 9 项不得分，只有“无入站放行且只能 SSH 隧道访问”才通过。
- **面板范围规则无法安全拆分时不硬删**：覆盖了业务/SSH 端口的范围规则，可安全拆分的拆分成排除面板端口的子范围后插回原位（保留原动作 ALLOW/LIMIT、接口、目标地址与原顺序；带接口或目标地址时用扩展语法 `port <段> proto <协议>`，不用 `<段>/<协议>`——后者在真实 UFW 上报 `ERROR: Bad port`，且原规则已删，会留半成品状态；无接口、无目标地址的简单规则仍用 `<段>/<协议>`；删最后一条规则后插回位置失效时改追加到末尾；单地址族的组拆不回去——ufw insert 没有地址族参数，拆回去会多出另一族放行——删除前报冲突）；来源受限、带范围但无法原样重建、或单地址族的整条保留，第 9 项记 0 分并退出 1，需手动处理（见复检报告）。
- **ufw 规则快照与回滚脚本**：备份目录里有改动前的 `ufw-status-before.txt`、`/etc/ufw/user.rules` 与 `user6.rules` 的备份、`/etc/default/ufw` 的备份（默认策略所在文件，保存后重读比对过）、自动生成的 `ufw-rollback.sh`，可直接跑回滚脚本恢复加固前状态（规则、默认策略与启用状态，恢复后逐项核对，失败时退出非零）。回滚只恢复为以下两种明确状态并在日志里写明：(a) 已安装但停用——保留软件包，恢复一份可用的初始 `/etc/default/ufw`（安装时抄存的初始文件；加固前根本不存在该文件时用 UFW 自带的默认内容重建，初始文件也丢了则走 (b)）；(b) 未安装——卸载软件包并清理其配置文件。默认走 (a)。新装 ufw 时安装步骤会把刚装好的三份文件（`user.rules`、`user6.rules`、`default-ufw`）先抄一份 `*-initial` 放在备份目录，供回滚用；回滚后再次执行脚本能正常启动，不再因缺少 `/etc/default/ufw` 报错。
- **fail2ban 与 CrowdSec 共存**：两者都管 SSH 封禁，多台生产节点上长期共存、无冲突记录；fail2ban 的默认封禁动作（banaction）本脚本不改。
- **ufw 定时回滚保护**：首次写规则前启动 300 秒定时回滚保护（与 SSH 会话完全脱离，setsid；没有 setsid 时用 nohup + 忽略 SIGHUP），超时或复检未满分时恢复加固前的 ufw 规则、默认策略与启用状态（不是简单关防火墙）；主流程在整个规则写入阶段持同一把 flock 锁（主机级固定路径 `/var/lock/vps-onboard.lock`，一台机器上两次运行共用一把锁；未确认事务登记在 `/var/lock/vps-onboard.transaction`，记录本次运行的备份目录、开始时间、guard PID 与状态，新一轮开始前先查它，有未确认事务时等旧事务确认或回滚完成，最长 360 秒，超时或状态异常时明确报错退出，不得悄悄覆盖旧快照），每次写规则前先确认 guard 未触发，触发后立即停写并报错退出；超时回滚脚本恢复前必须先拿同一把锁、持锁状态下重读状态文件（已取消或已回滚完成则不恢复，已触发才恢复），人工取消同样在持锁状态下核对 guard 所有权（只有 guard 确实是自己启动的、且未触发时才能取消）；回滚脚本执行完在 guard 状态文件里记 `rolled_back_ok`/`rolled_back_failed` 及时间与事务 ID（成功时还清掉事务登记），被信号打断时记失败并以 143 退出；guard 派生时主流程先关掉自己持有的锁 fd 再 exec——否则继承来的锁 fd 会让 guard 的 flock 永远等下去（主流程释放后锁仍被 guard 自己持有的副本续着，自死锁），300 秒超时回滚永远跑不了；**复检满分后保护不自动取消**：脚本无法用现成凭证发起 localhost 新连接探查，必须操作员新开一个 SSH 会话验证能登录，再执行备份目录里的 `ufw-confirm.sh` 确认（持锁核对事务：备份目录、guard PID、事务 ID、状态 armed 都匹配才取消；回滚已开始时拒绝确认，绝不杀掉正在执行的回滚进程；脚本结束时会打印确认命令与剩余秒数）；超时未取消则自动完整恢复，加固等于白做。脚本中途失败或 SSH 断开，300 秒后自动恢复，避免锁死；恢复失败时保护不取消，继续兜底。
- **首次运行建议用厂商控制台/VNC 兜底**：万一 SSH 端口探测或 ufw 规则出错，控制台还能进去修；不要只留一条 SSH 路。

## 密钥轮换

CrowdSec 仓库 GPG 密钥的完整 40 位指纹写在脚本里（`CROWDSEC_GPG_FPR_DEFAULT`），来源是 packagecloud 官方 GPG 信息页（2026-12-09 核对）。如果官方轮换密钥，脚本会在验指纹时直接退出，并提示期望值与实际值。这时：

1. 打开 https://packagecloud.io/app/crowdsec/crowdsec/gpg 核对新的指纹（取签名子密钥的完整 40 位指纹）
2. 二选一：用环境变量传入（`CROWDSEC_GPG_FPR=<新指纹>`），或更新脚本里的默认值
3. 不要跳过这步验签直接装包

## 场景改名

6 个 SSH 场景名写在脚本里（`SSH_SCENARIOS`，与 Hub sshd 集合 v0.9 的 6 个一致，2026-12-11 在干净机器上 `cscli hub update` 后用 `cscli scenarios list -a` 核对）。如果 CrowdSec Hub 改名或下架其中某个，脚本会在 `cscli scenarios install` 那步直接报错退出。这时：

1. 在干净机器或干净 Hub 索引上用 `cscli scenarios list -a` / Hub 网站查新名字——不要拿已装机器的本地状态核对，本地装着的场景 Hub 可能已经下架（v1.7.1 就栽在这上面：3 个 `*_user-enum` 场景本地有、Hub 索引里没有）
2. 更新脚本里的列表（`SSH_SCENARIOS` 与 `SSH_SCENARIOS_CORE` 一起），重新跑
3. 不要为了绕过报错删掉场景安装这步

## 文档

- [CHANGELOG.md](CHANGELOG.md)：版本记录与各版本真机验收对应关系
- [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)：每步动作、评分说明、快照机验收清单
- [LICENSE](LICENSE)：MIT

## 欢迎实测反馈

请在 [Issues](../../issues) 里贴你的结果（**不要贴 IP、端口、密钥、面板地址等敏感信息**）：系统版本、厂商与内存、--check 分数、正式跑分数、遇到的坑。

## 免责声明

- 本脚本会修改防火墙与安全组件配置，存在锁死、业务中断风险；使用前备好厂商控制台兜底，先在测试机验证，通读脚本后再跑。风险自负。
- 加固不等于绝对安全：密码登录、弱口令、面板自身漏洞不在本脚本覆盖范围。
- 请遵守你所在地及 VPS 所在地的法律法规和服务条款。

## License

[MIT](LICENSE)
