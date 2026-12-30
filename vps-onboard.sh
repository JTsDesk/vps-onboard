#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# vps-onboard.sh — VPS 新节点上线加固脚本 v1.7.13
#
# 作用：把一台新 VPS 按同一套标准加固到可复检的状态：
#   CrowdSec 1.8.2 + nftables bouncer、fail2ban（5 次/10 分钟封 1 小时）、
#   ufw（默认拒绝入站，只放 SSH 与业务端口）、s-ui 面板 2095/2096 不对外开放。
# 跑完自动复检并打印逐项报告与分数。
#
# 安全契约（本脚本自我约束，逐条见 README“怎么校验脚本（跑之前必做）”与“它不做什么”两节）：
#   1. 不从网上拉取并执行任何代码：没有 curl|bash、wget|sh 这类写法。
#      只用 apt 从系统官方源与 CrowdSec 官方仓库装包；CrowdSec 仓库的
#      GPG 密钥下载后先验完整 40 位指纹，只导出预期公钥再写入 keyring。
#   2. 所有输入都校验：端口必须是 1-65535 的数字，IP/CIDR 必须合格式，
#      非法输入直接退出；校验过的值只通过数组传递，绝不拼进命令字符串。
#   3. 失败即停：set -euo pipefail；任何一步装失败或服务起不来都立刻
#      报错退出，不静默跳过。
#   4. 改配置先备份：被改的文件先拷到带时间戳的备份目录。
#   5. 不做削弱安全的事：不改 PasswordAuthentication、不动 root 密码、
#      不开多余端口、不 chmod 777、不加免密 sudo、不新建用户、不外传数据。
#      除官方源装包、CrowdSec 官方 Hub（cscli）与可选的 Reality 回落
#      探测外，不产生其他出站连接。
#   6. 代码可审：无 base64、无混淆、无隐藏下载；每步都有注释。
#
# 用法：
#   sudo ./vps-onboard.sh [--check] [--dry-run]
#                         [--whitelist IP[,CIDR...]]
#                         [--extra-ports PORT[/tcp|udp][,...]]
#                         [--skip-reality-check]
# 环境变量：VPS_ONBOARD_WHITELIST、VPS_ONBOARD_EXTRA_PORTS、
#           CROWDSEC_GPG_FPR（覆盖默认的仓库密钥完整指纹，仅在密钥轮换时用）。
#
# 注意：
#   - 本脚本不装监控探针，不改 s-ui/VLESS/Reality 配置（只读），
#     不做系统更新与内核重启（请另行安排）。
#   - 白名单默认是空的：不传入 --whitelist 就不写白名单文件。
#
set -euo pipefail
IFS=$'\n\t'
export DEBIAN_FRONTEND=noninteractive
export LC_ALL=C

VERSION="1.7.13"

# ---- 可调常量 ----
# 期望版本是生产环境实测过的最低版本；安装时按核验通过的官方仓库候选版精确安装
# （不低于期望），装完再核对已装版本与来源一致。
CROWDSEC_WANT="1.8.2"
BOUNCER_WANT="0.0.38"
CROWDSEC_KEYRING="/etc/apt/keyrings/crowdsec_crowdsec-archive-keyring.gpg"
CROWDSEC_LIST="/etc/apt/sources.list.d/crowdsec_crowdsec.list"
CROWDSEC_PIN="/etc/apt/preferences.d/crowdsec"
# CrowdSec 官方仓库 APT 元数据签名密钥的完整 40 位指纹。
# 来源：packagecloud 官方 GPG 信息页
#   https://packagecloud.io/app/crowdsec/crowdsec/gpg
#   （2026-12-09 核对：APT metadata signed with
#    crowdsec-crowdsec-9EB2753BF09DFB77.pub.gpg）
# 注意：9EB2753BF09DFB77 是签名子密钥的 key ID（主密钥 key ID 是
# 376ED5326E93CD0C），其完整指纹是下面这 40 位；v1.0.0 只取 pub 行
# 的 key ID 做比对，实际上对不上这个子密钥 ID，校验会直接失败。
# 密钥轮换时，用环境变量 CROWDSEC_GPG_FPR 传入新指纹，或更新本行。
CROWDSEC_GPG_FPR_DEFAULT="C358C5638A13ACC3A665A9419EB2753BF09DFB77"
CROWDSEC_GPG_FPR="${CROWDSEC_GPG_FPR:-$CROWDSEC_GPG_FPR_DEFAULT}"
PANEL_PORTS=(2095 2096)
# 独立文件 + 独立 name：绝不覆写 CrowdSec 自带的 whitelists.yaml
#（覆写会干掉自带内网白名单，还可能破坏 hub 软链）。
WHITELIST_FILE="/etc/crowdsec/parsers/s02-enrich/whitelists-vps-onboard.yaml"
SUI_DB="/usr/local/s-ui/db/s-ui.db"
BACKUP_ROOT="/var/backups/vps-onboard"
# 6 个 SSH 场景（CrowdSec 官方 Hub sshd 集合 v0.9 的 6 个）。
# 2026-12-11 在干净机器上 cscli hub update 后用 cscli scenarios list -a
# 核对（干净 Hub 索引，不是已装机器的本地状态）：旧清单里 3 个
# *_user-enum 场景在 Hub 索引里不存在，cscli scenarios install 直接
# 报错、正式跑中断（v1.7.1 真机验收实证），故清单对齐集合的 6 个。
SSH_SCENARIOS=(
  crowdsecurity/ssh-bf
  crowdsecurity/ssh-slow-bf
  crowdsecurity/ssh-time-based-bf
  crowdsecurity/ssh-cve-2024-6387
  crowdsecurity/ssh-refused-conn
  crowdsecurity/ssh-generic-test
)
SSH_SCENARIOS_CORE=(
  crowdsecurity/ssh-bf
  crowdsecurity/ssh-slow-bf
  crowdsecurity/ssh-time-based-bf
)

# ---- 运行模式与输入（默认值；parse_args / parse_inputs 会改写）----
MODE="install"   # install | check | dry-run
WHITELIST_CSV="${VPS_ONBOARD_WHITELIST:-}"
EXTRA_PORTS_CSV="${VPS_ONBOARD_EXTRA_PORTS:-}"
SKIP_REALITY_CHECK=0
declare -a WHITELIST_IPS=()
declare -a EXTRA_PORTS=()

# ---- 运行时探测到的值 ----
OS_ID=""
OS_VERSION=""
OS_CODENAME=""
REPO_OS=""
REPO_CODENAME=""
SSH_UNIT=""
declare -a SSH_PORTS=()  # 探测到的全部 SSH 端口（去重后），ufw 逐个放行
UFW_GUARD_PID=""  # ufw 定时回滚保护的后台进程 PID（configure_ufw 内设置）
ROLLBACK_SCRIPT=""  # ufw 回滚脚本（snapshot_ufw 生成；定时保护与复检失败恢复共用）
GUARD_SCRIPT=""     # ufw 定时回滚保护的守护脚本（snapshot_ufw 生成）
CONFIRM_SCRIPT=""   # ufw 持锁确认脚本（snapshot_ufw 生成；操作员在新会话里执行，核对事务后取消保护）
GUARD_STATE_FILE="" # guard 状态文件（snapshot_ufw 生成；armed/triggered/cancelled/rolled_back_ok/rolled_back_failed，唯一状态来源）
UFW_HOST_LOCK="/var/lock/vps-onboard.lock"  # 主机级固定锁路径（Codex 第六轮复审 P1-3）：同一台机器上两次运行共用一把锁，备份目录里的旧 ufw.lock 不再用；README 写明路径与用途
UFW_TXN_FILE="/var/lock/vps-onboard.transaction"  # 未确认事务登记（Codex 第六轮复审 P1-3）：本次运行的备份目录、开始时间、guard PID、状态；新一轮开始前先查它
UFW_TXN_ID=""       # 本次运行的事务 ID（snapshot_ufw 生成；guard 状态行与确认脚本据此核对）
UFW_LOCK_FILE=""    # ufw 锁文件（snapshot_ufw 设为 $UFW_HOST_LOCK；flock，主流程/超时回滚/人工取消共用同一把锁）
UFW_LOCK_FD=""      # 主流程持锁的 fd（空表示未持锁；configure_ufw 获取，直到取消保护或进程退出）
LOCKED_CMD_TIMEOUT=120  # 持锁阶段调外部命令的执行期限（秒）：ufw/iptables/systemctl/cscli/fail2ban-client 正常几秒内完成，卡住时 timeout 杀掉、调用方按失败走回滚（Codex 第十轮 P1-2）；timeout 属 coreutils，目标系统必有
LOCKED_CMD_KILL_AFTER=10  # timeout -k 强制终止期限（秒）：TERM 后 10 秒仍不退出则 SIGKILL（Codex 第十一轮 P1-3；timeout -k 自 coreutils 7.0 起可用，目标系统均满足）
UFW_WRITE_PID_FILE=""     # 在途 UFW 写操作登记（snapshot_ufw 设为 $BACKUP_DIR/ufw-write.pid）
UFW_INSTALLED_BEFORE=0 # 快照时 ufw 是否已安装（snapshot_ufw 设定；install_prereqs 据此捕获初始文件）
UFW_PANEL_MANUAL="" # 面板规则无法安全拆分时记原因，第 9 项 0 分并提示手动处理
DOCKER_CHECK_STATE="" # Docker 发布端口检测状态：空=未检测 absent=无 docker 命令 unreachable=daemon 不可达 ok=已检测
declare -a DOCKER_PUBLIC_PORTS=() # Docker 非回环发布的端口，形如 容器名|绑定地址|宿主机端口(或范围)|协议
DOCKER_PANEL_EXPOSED="" # 面板端口被 Docker 非回环发布时的描述（非空则第 9 项判 FAIL）
declare -a PENDING_PORTS=()  # ss 监听到、但未经确认的端口（待确认，不自动放行）
CSCLI_JSON_WARNED=0  # cscli -o json 不可用时只警告一次
SUI_DETECTED=0
declare -a BIZ_PORTS=()        # 业务端口，形如 443/tcp、443/udp
declare -a REALITY_DOMAINS=()  # Reality 回落域名（只读取自本机 s-ui 库）
BACKUP_DIR=""

# ---- 临时文件（退出时清理） ----
declare -a TMP_FILES=()
declare -a TMP_DIRS=()
# 由 trap cleanup_tmp EXIT 调用；shellcheck 看不到 trap 引用，
# 会把本函数标为不可达（0.9.0 报 SC2317，0.11.0 报 SC2329）。
# 这是针对性 disable（仅本函数），不是 blanket：
# 函数只通过 trap 调用是设计本身，不是死代码。
# shellcheck disable=SC2317,SC2329
cleanup_tmp() {
  local f
  for f in "${TMP_FILES[@]}"; do
    rm -f -- "$f"
  done
  local d
  for d in "${TMP_DIRS[@]}"; do
    rm -rf -- "$d"
  done
  # guard 未启动就退出（前置安装失败）：本次事务未改任何防火墙规则，
  # 顺手清掉本次事务登记，使 APT/GPG 网络失败后可直接重跑
  # （Codex 第七轮复审 P1-3；Gemini 第七轮复审 P2）。
  # guard 已启动时绝不清理——互斥保护靠它。
  # 清理前须持锁核对 TXN_ID：另一轮可能已接管登记，删错会放行并发运行。
  # 本进程已持锁时直接核对（同进程再开 fd 抢同一把锁会自锁）；否则新开 fd
  # 拿锁，拿不到就跳过（新一轮 gate 见孤儿事务后会自行处理）。
  # 注意：exec 开锁行不得带 2>/dev/null——裸 exec 的重定向对当前 shell
  # 永久生效，会吞掉后续全部 stderr（v1.6.1 的 P1 缺陷）。
  if [ -z "${UFW_GUARD_PID:-}" ] && [ -n "${UFW_TXN_ID:-}" ] && [ -f "$UFW_TXN_FILE" ]; then
    if [ -n "${UFW_LOCK_FD:-}" ]; then
      if [ "$(txn_field TXN_ID 2>/dev/null || true)" = "$UFW_TXN_ID" ]; then
        rm -f -- "$UFW_TXN_FILE" 2>/dev/null || true
      fi
    else
      local _ct_lock_fd="" _ct_txn=""
      if exec {_ct_lock_fd}>"$UFW_HOST_LOCK"; then
        if flock -w 5 "$_ct_lock_fd" 2>/dev/null; then
          _ct_txn="$(txn_field TXN_ID 2>/dev/null || true)"
          if [ "$_ct_txn" = "$UFW_TXN_ID" ]; then
            rm -f -- "$UFW_TXN_FILE" 2>/dev/null || true
          fi
        fi
        exec {_ct_lock_fd}>&- || true
      fi
    fi
  fi
}
trap cleanup_tmp EXIT

# ---- 日志 ----
say()  { printf '[vps-onboard] %s\n' "$*"; }

# 把数组元素用空格连成一行（全局 IFS 是 \n\t，直接用 ${arr[*]} 会换行）。
join_space() {
  local IFS=' '
  printf '%s' "$*"
}

# 把数组元素用逗号连成一行（fail2ban port 列表用）。
join_comma() {
  local IFS=','
  printf '%s' "$*"
}

# 端口是否在给定列表里（用于排除 SSH/面板端口）。
port_in_list() {
  local needle="$1"
  shift
  local x
  for x in "$@"; do
    [ "$x" = "$needle" ] && return 0
  done
  return 1
}
warn() { printf '[vps-onboard] WARN: %s\n' "$*" >&2; }
die()  { printf '[vps-onboard] ERROR: %s\n' "$*" >&2; exit 1; }

# ---- 输入校验 ----
# 端口：纯数字且在 1-65535 内。10# 防止 08 这类前导零被当成八进制。
valid_port() {
  local p="$1"
  case "$p" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "${#p}" -le 5 ] || return 1
  local n=$((10#$p))
  [ "$n" -ge 1 ] && [ "$n" -le 65535 ]
}

valid_ipv4() {
  local ip="$1"
  local IFS='.'
  local -a octets=()
  read -ra octets <<< "$ip"
  [ "${#octets[@]}" -eq 4 ] || return 1
  local o n
  for o in "${octets[@]}"; do
    case "$o" in
      ''|*[!0-9]*) return 1 ;;
    esac
    [ "${#o}" -le 3 ] || return 1
    n=$((10#$o))
    [ "$n" -ge 0 ] && [ "$n" -le 255 ] || return 1
  done
  return 0
}

valid_cidr() {
  local c="$1" ip prefix
  case "$c" in
    */*) ip="${c%/*}"; prefix="${c#*/}" ;;
    *) return 1 ;;
  esac
  valid_ipv4 "$ip" || return 1
  case "$prefix" in
    ''|*[!0-9]*) return 1 ;;
  esac
  [ "${#prefix}" -le 2 ] || return 1
  local n=$((10#$prefix))
  [ "$n" -ge 0 ] && [ "$n" -le 32 ]
}

# 白名单条目：单个 IPv4 或 CIDR。
valid_whitelist_entry() {
  local e="$1"
  case "$e" in
    */*) valid_cidr "$e" ;;
    *) valid_ipv4 "$e" ;;
  esac
}

# ---- 备份 ----
init_backup_dir() {
  local ts
  ts="$(date +%Y%m%d-%H%M%S)" || die "无法获取当前时间"
  BACKUP_DIR="${BACKUP_ROOT}/${ts}"
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
  say "备份目录：$BACKUP_DIR（改前的文件都会先拷一份到这里）"
}

backup_file() {
  # backup_file <路径>：文件存在就拷一份（文件名里的 / 换成 _），不存在就跳过。
  # 同一次运行内同一文件只备份首次：heal 后 ensure 连续改同一源文件时，
  # 第二次备份会覆盖运行前的原始备份，恢复就回不到运行前状态
  # （Codex 复审 v1.7.8 边界）。首次备份即运行前状态，保留它。
  local src="$1"
  # 断链符号链接 -e 为假但 -L 为真：也要备份（Codex 第二轮 P2），
  # 否则后续 install 会把用户管理的链接路径直接替换掉。
  [ -e "$src" ] || [ -L "$src" ] || return 0
  local dest="${BACKUP_DIR}/${src//\//_}"
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    say "已备份 $src（保留首次备份，不覆盖）"
    return 0
  fi
  cp -a -- "$src" "$dest" \
    || die "备份 $src 失败"
  say "已备份 $src"
}

restore_backup() {
  # restore_backup <路径>：把备份目录里该文件的备份拷回来；
  # 改动前没有该文件，就删掉新文件（恢复到“没有”的状态）。
  local src="$1"
  local bak="${BACKUP_DIR}/${src//\//_}" staged
  # 软失败（Codex 第二轮 P1-2）：单文件恢复失败只 warn 并返回非零，
  # 不 die 中断回滚其余文件；调用方汇总失败项后再决定后续动作。
  if [ -e "$bak" ] || [ -L "$bak" ]; then
    if [ ! -f "$bak" ] && [ ! -L "$bak" ]; then
      warn "恢复备份 $src 失败（备份类型异常）"
      return 1
    fi
    staged="$(mktemp -- "${src%/*}/.vps-onboard-restore.XXXXXX")" || {
      warn "恢复备份 $src 失败（无法创建临时文件）"
      return 1
    }
    # 同目录复制成功后再替换，符号链接也按原类型恢复。
    if ! cp -aT --remove-destination -- "$bak" "$staged" || ! mv -fT -- "$staged" "$src"; then
      rm -f -- "$staged" || warn "无法删除临时恢复文件 $staged"
      warn "恢复备份 $src 失败"
      return 1
    fi
  else
    rm -f -- "$src" || { warn "恢复备份 $src 失败（无法删除新文件）"; return 1; }
  fi
}

snapshot_ufw() {
  # 改动前的 ufw 状态快照：规则、默认策略、启用状态（ufw 未装时跳过状态读取，
  # 但回滚脚本照样生成——回滚即恢复到“未启用”）。
  # 同时生成三份脚本（都在备份目录里，权限 700 的目录下）：
  #   ufw-rollback.sh：恢复加固前的 ufw 规则、默认策略与启用状态。规则文件直接拷回
  #     （/etc/ufw/user.rules、user6.rules 与 /etc/default/ufw），比逐条重建可靠；
  #     加固前 ufw 是启用带规则的状态就恢复回去，是 inactive 就恢复 inactive。
  #   ufw-guard.sh：定时回滚保护的守护进程（300 秒后执行回滚脚本），
  #     与 SSH 会话完全脱离（见 start_ufw_guard）。
  #   ufw-confirm.sh：持锁确认脚本——复检满分后操作员在新 SSH 会话里执行它取消
  #     保护（核对事务后取消，回滚已开始时拒绝；不得直接 kill guard PID）。
  local was_active="no" was_enabled="disabled"
  # 快照时 ufw 是否已装：install_prereqs 据此决定是否捕获 UFW 初始文件
  # （只在“快照时未装、脚本刚装好”的情况下捕获，文件一定是软件包默认内容）。
  if command -v ufw >/dev/null 2>&1; then UFW_INSTALLED_BEFORE=1; else UFW_INSTALLED_BEFORE=0; fi
  # 主机级固定锁：同一台机器上两次运行共用一把锁（Codex 第六轮复审 P1-3），
  # 不再用各备份目录里的 ufw.lock——旧逻辑不得残留两套锁。
  UFW_LOCK_FILE="$UFW_HOST_LOCK"
  # 在途写操作登记：新进程组建立后、放开继承的锁 FD 前登记。
  # 回滚先查本文件，确认在途写入结束后再恢复快照。
  UFW_WRITE_PID_FILE="${BACKUP_DIR}/ufw-write.pid"
  # 本次运行的事务 ID：快照时间 + 进程 PID，guard 状态行与确认脚本据此核对。
  UFW_TXN_ID="$(date +%s 2>/dev/null || echo 0)-$$"
  # 先查未确认事务再登记：有未确认事务时等待旧事务确认或回滚完成（最长 360 秒），
  # 超时或状态异常时明确报错退出——不得无限等、不得悄悄覆盖旧快照。
  # check_pending_transaction 在放行时写本次事务登记（持锁写，防两轮同时启动互相覆盖）。
  check_pending_transaction
  # 快照状态变量必须在分支前初始化：ufw 未安装时下面整个 if 块都跳过，
  # 生成回滚脚本时却无条件读取这三个变量；set -u 下会报未绑定变量
  # （Codex 第四轮复审 P1）。默认“不存在”，if 块里再按实际文件修正。
  local have_user_rules=0 have_user6_rules=0 have_default_ufw=0
  if command -v ufw >/dev/null 2>&1; then
    ufw_run status numbered > "${BACKUP_DIR}/ufw-status-before.txt" 2>&1 || true
    ufw_run status verbose > "${BACKUP_DIR}/ufw-status-verbose-before.txt" 2>&1 || true
    systemctl is-enabled ufw > "${BACKUP_DIR}/ufw-enabled-before.txt" 2>&1 || true
    # 先整段读出再判：grep -q 会提前关管子，生产端写不完就 SIGPIPE，
    # 叠加 pipefail 会让“ufw 明明 active”也被判成 no，回滚就不再恢复启用。
    local ufw_status_out
    ufw_status_out="$(ufw_run status 2>/dev/null || true)"
    case "$ufw_status_out" in *"Status: active"*) was_active="yes" ;; esac
    was_enabled="$(systemctl is-enabled ufw 2>/dev/null || echo disabled)"
    # 快照时各文件是否存在，固化进回滚脚本：恢复时不以“备份文件运行时还在不在”为准，
    # 否则备份丢了会先 rm 掉现存文件、再以“都不存在”自证成功（第三轮复审 P1 的
    # 恢复失败漏报）。快照时存在的文件，恢复时备份必须在且内容一致。
    # （变量已在分支前初始化为 0，这里只按实际文件修正。）
    [ -f /etc/ufw/user.rules ] && have_user_rules=1
    [ -f /etc/ufw/user6.rules ] && have_user6_rules=1
    [ -f /etc/default/ufw ] && have_default_ufw=1
    # 规则文件原样备份（回滚时直接拷回）；文件不存在就记“没有”，回滚时删掉。
    if [ -f /etc/ufw/user.rules ]; then
      cp -a -- /etc/ufw/user.rules "${BACKUP_DIR}/user.rules" || die "备份 /etc/ufw/user.rules 失败"
    fi
    if [ -f /etc/ufw/user6.rules ]; then
      cp -a -- /etc/ufw/user6.rules "${BACKUP_DIR}/user6.rules" || die "备份 /etc/ufw/user6.rules 失败"
    fi
    # 默认策略存在 /etc/default/ufw 里（ufw default 改的就是它），不是 user.rules：
    # 不备份它，恢复后默认策略回不到加固前（Codex 第三轮复审 P1）。
    if [ -f /etc/default/ufw ]; then
      cp -a -- /etc/default/ufw "${BACKUP_DIR}/default-ufw" || die "备份 /etc/default/ufw 失败"
    fi
    # 保存后重读比对：备份文件须与源文件一致，否则快照不可信。
    local f
    for f in user.rules user6.rules; do
      if [ -f "/etc/ufw/$f" ]; then
        cmp -s -- "/etc/ufw/$f" "${BACKUP_DIR}/$f" || die "备份 /etc/ufw/$f 后核对不一致"
      fi
    done
    if [ -f /etc/default/ufw ]; then
      cmp -s -- /etc/default/ufw "${BACKUP_DIR}/default-ufw" || die "备份 /etc/default/ufw 后核对不一致"
    fi
  fi
  ROLLBACK_SCRIPT="${BACKUP_DIR}/ufw-rollback.sh"
  cat > "$ROLLBACK_SCRIPT" <<EOF
#!/bin/bash
# vps-onboard 自动生成的 ufw 回滚脚本：恢复加固前的 ufw 规则、默认策略与启用状态。
# 由定时回滚保护（超时）或主脚本（复检未满分）调用；可重复执行。
# 每一步失败都记 fail=1（但前面已尽力恢复完所有项），退出码如实上报；
# 调用方据此决定是否保留定时保护，不得忽略失败悄悄取消保护。
# 回滚目标状态（二选一，日志里写明走的是哪一种）：
#   (a) 已安装但停用：快照时 ufw 已装 → 恢复备份文件；快照时未装、脚本刚装好
#       → 恢复安装时捕获的软件包初始文件（*-initial，内容就是 UFW 软件包自带
#       的默认内容，不是脚本编造的）。
#   (b) 未安装：既无备份又无初始文件可恢复时，卸载软件包并清理配置文件——
#       绝不能留下一个装了包却缺 /etc/default/ufw 的半成品，官方 UFW 配置
#       加载器会因缺少该文件报错（Codex 第五轮复审 P1）。
BACKUP_DIR="$BACKUP_DIR"
UFW_WAS_ACTIVE="$was_active"
UFW_WAS_ENABLED="$was_enabled"
# 快照时各文件是否存在（1=存在，0=不存在）：恢复与核验以此为准，不以备份文件
# 运行时还在不在为准——备份丢了就必须报错，不得先删现存文件再自证“都不存在”。
HAVE_USER_RULES="$have_user_rules"
HAVE_USER6_RULES="$have_user6_rules"
HAVE_DEFAULT_UFW="$have_default_ufw"
fail=0
UFW_PURGED=0
# 回滚结果记录（Codex 第六轮复审 P1-2/P1-3）：回滚完成或失败都要在 guard 状态
# 文件里记一笔（唯一状态来源），成功时还要清掉事务登记——新一轮据此知道
# 旧事务已解决。状态行格式：<rolled_back_ok|rolled_back_failed> <时间戳> <事务 ID>。
# 清登记前须持锁核对归属（Codex 第七轮复审 P1-4）：直接执行的旧备份回滚脚本
# 不得删掉新一轮登记；拿不到锁或归属不符时跳过清理，绝不无锁删文件。
TXN_ID="$UFW_TXN_ID"
GUARD_STATE_FILE="$BACKUP_DIR/guard.state"
TXN_FILE="$UFW_TXN_FILE"
LOCK_FILE="$UFW_HOST_LOCK"
# 持锁期外部命令强制终止期限（秒）与在途写操作追踪文件：生成时固化
# （Codex 第十一轮 P1-2/P1-3；_rb_run 与 _rb_wait_for_writes 共用）。
_RB_KILL_AFTER="$LOCKED_CMD_KILL_AFTER"
_RB_WRITE_PID_FILE="$BACKUP_DIR/ufw-write.pid"
txn_field() {
  local key="\$1" line
  [ -f "\$TXN_FILE" ] || return 1
  while IFS= read -r line || [ -n "\$line" ]; do
    case "\$line" in
      "\$key="*) printf '%s\n' "\${line#*=}"; return 0 ;;
    esac
  done < "\$TXN_FILE"
  return 1
}
# fd_holds_lock <fd>：该 fd 是否指向锁文件（按文件身份核对：设备号 + inode，
# test -ef，不得用路径字符串比较——/var/lock 常为指向 /run/lock 的符号链接，
# readlink /proc/\$\$/fd/N 解析出的是实际路径，与配置的符号链接路径逐字比较
# 会误判为未持锁、把自己的锁挡在门外，见 Codex 第九轮 P1-1）。
fd_holds_lock() {
  local _fd="\$1" _target
  [ -e "/proc/\$\$/fd/\$_fd" ] || return 1
  _target="\$(readlink "/proc/\$\$/fd/\$_fd" 2>/dev/null || true)"
  [ -n "\$_target" ] || return 1
  [ "\$_target" -ef "\$LOCK_FILE" ] 2>/dev/null
}

# 主流程与回滚共用执行和进程组检查函数。
$(declare -f _pgid_alive close_lock_fd_copy run_no_lock_fd run_tracked_write)

# _rb_pid_cmd_matches <PID> <命令名>：该 PID 是否活着（非僵尸）且命令行含
# "timeout" 或 <命令名>。用于核对在途写操作记录的 PID 确实是本次命令，
# 不是 PID 复用来的无关进程。
_rb_pid_cmd_matches() {
  local _pid="\$1" _cmd="\$2" _line _state _rest _cmdline
  _line="\$(cat "/proc/\$_pid/stat" 2>/dev/null || true)"
  [ -n "\$_line" ] || return 1
  _line="\${_line##*)}"
  read -r _state _rest <<< "\$_line"
  [ "\$_state" = "Z" ] && return 1
  _cmdline="\$(tr '\0' ' ' < "/proc/\$_pid/cmdline" 2>/dev/null || true)"
  [ -n "\$_cmdline" ] || return 1
  case "\$_cmdline" in
    *timeout*) return 0 ;;
  esac
  if [ -n "\$_cmd" ]; then
    case "\$_cmdline" in
      *"\$_cmd"*) return 0 ;;
    esac
  fi
  return 1
}

# 新记录用组长的 /proc 启动时刻识别写入，即使组长尚未 exec 也能识别。
# 兼容旧三字段记录（以原有命令行核对组长）。无组长的组只等自然退出。
_rb_wait_for_writes() {
  local _wf="\$_RB_WRITE_PID_FILE" _wpid _wcmd _wtimeout _wstart _extra _wait _i _line
  local -a _leader=()
  [ -e "\$_wf" ] || [ -L "\$_wf" ] || return 0
  if [ ! -f "\$_wf" ] || ! IFS=' ' read -r _wpid _wcmd _wtimeout _wstart _extra < "\$_wf" ||
     ! [[ "\$_wpid" =~ ^([2-9]|[1-9][0-9]+)$ && "\$_wtimeout" =~ ^[1-9][0-9]*$ && -n "\$_wcmd" &&
          ( -z "\$_wstart" || "\$_wstart" =~ ^[0-9]+$ ) && -z "\$_extra" ]]; then
    echo "在途写操作记录 \$_wf 无法读取或格式非法，拒绝恢复" >&2
    return 1
  fi
  _wait="\${RB_WRITE_WAIT:-\$(( _wtimeout + 30 ))}"
  case "\$_wait" in ''|*[!0-9]*) _wait=150 ;; esac
  if ! _pgid_alive "\$_wpid"; then
    rm -f -- "\$_wf"
    return
  fi
  if IFS= read -r _line 2>/dev/null < "/proc/\$_wpid/stat"; then
    IFS=' ' read -r -a _leader <<< "\${_line##*) }"
  fi
  if [ -n "\${_leader[0]:-}" ] && [ "\${_leader[0]}" != Z ]; then
    if { [ -n "\$_wstart" ] && [ "\${_leader[19]:-}" != "\$_wstart" ]; } ||
       { [ -z "\$_wstart" ] && ! _rb_pid_cmd_matches "\$_wpid" "\$_wcmd"; }; then
      echo "在途写操作记录的组长 \$_wpid 已被复用" >&2
      rm -f -- "\$_wf"
      return
    fi
    echo "等待在途写操作（进程组 \$_wpid，\$_wcmd）退出，最长 \${_wait} 秒……" >&2
    for ((_i=0; _i<_wait; _i++)); do
      _pgid_alive "\$_wpid" || { rm -f -- "\$_wf"; return; }
      sleep 1
    done
    _pgid_alive "\$_wpid" || { rm -f -- "\$_wf"; return; }
    kill -TERM -- "-\$_wpid" 2>/dev/null || true
    for _i in 1 2 3 4 5; do
      _pgid_alive "\$_wpid" || { rm -f -- "\$_wf"; return; }
      sleep 1
    done
    _pgid_alive "\$_wpid" || { rm -f -- "\$_wf"; return; }
    kill -KILL -- "-\$_wpid" 2>/dev/null || true
    for _i in 1 2 3 4 5; do
      _pgid_alive "\$_wpid" || { rm -f -- "\$_wf"; return; }
      sleep 1
    done
  else
    echo "等待在途写操作的助手进程（进程组 \$_wpid）自然退出，最长 \${_wait} 秒……" >&2
    for ((_i=0; _i<_wait; _i++)); do
      _pgid_alive "\$_wpid" || { rm -f -- "\$_wf"; return; }
      sleep 1
    done
  fi
  if ! _pgid_alive "\$_wpid"; then
    rm -f -- "\$_wf"
    return
  fi
  echo "在途写操作（进程组 \$_wpid）仍未退出，拒绝恢复" >&2
  return 1
}

# 回滚中的写命令也可能留下进程。它们退出前不能继续复制快照文件或启动下一条写命令。
_rb_run() {
  if run_tracked_write "\$_RB_WRITE_PID_FILE" "\$_rb_lock_fd" "\$LOCK_FILE" "\$_RB_KILL_AFTER" "\$@"; then
    return 0
  fi
  if ! _rb_wait_for_writes; then
    record_rollback_outcome rolled_back_failed
    exit 1
  fi
  return 1
}

record_rollback_outcome() {
  local outcome="\$1"
  printf '%s %s %s\n' "\$outcome" "\$(date +%s)" "\$TXN_ID" > "\$GUARD_STATE_FILE" 2>/dev/null || true
  if [ "\$outcome" = "rolled_back_ok" ]; then
    # 锁的来源有三条：guard 触发时由 guard 持有并随 fd 9 带过来；主流程
    # restore_ufw_snapshot 调用时由主流程持有并随继承的 fd 带过来；直接
    # 执行时本脚本自己拿锁。锁 fd 的编号随调用路径不同，不能只认 9——
    # 扫本进程已打开的 fd，看有没有指向锁文件的（按文件身份核对，
    # fd_holds_lock；不得用路径字符串比较，见 Codex 第九轮 P1-1）。
    local _rb_locked=0 _rb_self_locked=0 _rb_txn="" _rb_dir="" _rb_fd
    for _rb_fd in /proc/\$\$/fd/[0-9]*; do
      _rb_fd="\${_rb_fd##*/}"
      if fd_holds_lock "\$_rb_fd"; then _rb_locked=1; break; fi
    done
    if [ "\$_rb_locked" -eq 0 ]; then
      if exec 9>"\$LOCK_FILE"; then
        if flock -w 30 9 2>/dev/null; then
          _rb_locked=1; _rb_self_locked=1
        else
          exec 9>&- || true
        fi
      fi
    fi
    if [ "\$_rb_locked" -eq 1 ]; then
      _rb_txn="\$(txn_field TXN_ID 2>/dev/null || true)"
      _rb_dir="\$(txn_field BACKUP_DIR 2>/dev/null || true)"
      if [ -n "\$_rb_txn" ] && [ "\$_rb_txn" = "\$TXN_ID" ] && [ "\$_rb_dir" = "\$BACKUP_DIR" ]; then
        rm -f -- "\$TXN_FILE" 2>/dev/null || true
      else
        echo "回滚完成，但事务登记已不是本次事务（登记：\${_rb_txn:-缺失}，本次：\$TXN_ID），不删除；新一轮登记保留"
      fi
      if [ "\$_rb_self_locked" -eq 1 ]; then exec 9>&- || true; fi
    else
      echo "回滚完成，但未能取得主机级锁，事务登记未清理；请核对 \$TXN_FILE 后手工处理"
    fi
  fi
}
# 被信号打断（人工确认已晚时发来的 kill、或外部 kill）：记失败再退出，
# 状态仍是 triggered 的调用方不得把这次回滚当成已完成。
trap 'record_rollback_outcome rolled_back_failed; exit 143' TERM INT
# 核对一项：快照时存在的文件，备份必须存在且与目标一致；快照时不存在、
# 但有安装时捕获的初始文件时，目标须与初始文件一致；两者都没有时目标必须不存在。
# 用法：check_restored <快照时存在 1/0> <备份路径> <目标路径> [初始文件路径]
check_restored() {
  if [ "\$1" = "1" ]; then
    [ -f "\$2" ] && [ -f "\$3" ] && cmp -s -- "\$2" "\$3"
  elif [ -n "\${4:-}" ] && [ -f "\$4" ]; then
    [ -f "\$3" ] && cmp -s -- "\$4" "\$3"
  else
    [ ! -e "\$3" ]
  fi
}
# 恢复一个文件：有备份恢复备份，无备份但有初始文件恢复初始文件，都没有就删掉。
# 用法：restore_one <快照时存在 1/0> <备份路径> <目标路径> <初始文件路径> <说明>
restore_one() {
  if [ "\$1" = "1" ]; then
    cp -a -- "\$2" "\$3" 2>/dev/null || fail=1
  elif [ -n "\$4" ] && [ -f "\$4" ]; then
    echo "恢复 \$5：加固前不存在，恢复为安装时捕获的 UFW 默认内容（已安装但停用）"
    cp -a -- "\$4" "\$3" 2>/dev/null || fail=1
  else
    rm -f -- "\$3"
  fi
}
# 首次修改前必须已持锁且归属核对通过（Codex 第八轮复审 P1-1）：旧备份的回滚
# 脚本不得在另一事务持锁时改防火墙。锁的来源（按优先级）：
#  1. 显式传递的继承锁 FD（UFW_INHERITED_LOCK_FD：主流程 restore_ufw_snapshot
#     与 guard 调用时传入调用方持有的锁 fd 编号）——先验 FD 身份
#     （fd_holds_lock），再 flock -n 确认该 FD 确实持有锁（同一打开文件描述
#     的重复 flock 会成功；另一事务持锁时失败）；
#  2. 本进程已打开的其他 fd（扫描 /proc/\$\$/fd，同样先验身份、再 flock -n）；
#  3. 直接执行时本脚本自己拿锁（flock -w 30）。
# 身份核对只用文件身份（设备号 + inode，test -ef），不得用路径字符串比较——
# /var/lock 常为指向 /run/lock 的符号链接，readlink 解析出的是实际路径，
# 与配置的符号链接路径逐字比较会误判为未持锁、把自己的锁挡在门外
# （Codex 第九轮复审 P1-1）。
# 拿不到锁或归属不符时，在做任何修改之前退出，只打印原因，不碰防火墙；
# 锁一直持有到恢复与状态记录完成（进程退出时才释放）。
_rb_gate_locked=0 _rb_gate_self=0 _rb_lock_fd=""
_rb_inherited_fd="\${UFW_INHERITED_LOCK_FD:-}"
case "\$_rb_inherited_fd" in ''|*[!0-9]*) _rb_inherited_fd="" ;; esac
if [ -n "\$_rb_inherited_fd" ] && fd_holds_lock "\$_rb_inherited_fd"; then
  if flock -n "\$_rb_inherited_fd" 2>/dev/null; then
    _rb_gate_locked=1; _rb_lock_fd="\$_rb_inherited_fd"
  fi
fi
if [ "\$_rb_gate_locked" -eq 0 ]; then
  for _rb_fd in /proc/\$\$/fd/[0-9]*; do
    _rb_fd="\${_rb_fd##*/}"
    if fd_holds_lock "\$_rb_fd" && flock -n "\$_rb_fd" 2>/dev/null; then _rb_gate_locked=1; _rb_lock_fd="\$_rb_fd"; break; fi
  done
fi
if [ "\$_rb_gate_locked" -eq 0 ]; then
  if exec 9>"\$LOCK_FILE"; then
    if flock -w 30 9 2>/dev/null; then
      _rb_gate_locked=1; _rb_gate_self=1; _rb_lock_fd=9
    else
      exec 9>&- || true
    fi
  fi
fi
if [ "\$_rb_gate_locked" -eq 0 ]; then
  echo "回滚拒绝：未能取得主机级锁 \$LOCK_FILE（归属不符：锁被另一事务持有），防火墙未做任何修改" >&2
  exit 1
fi
_rb_gate_txn="\$(txn_field TXN_ID 2>/dev/null || true)"
_rb_gate_dir="\$(txn_field BACKUP_DIR 2>/dev/null || true)"
if [ -n "\$_rb_gate_txn" ] && { [ "\$_rb_gate_txn" != "\$TXN_ID" ] || [ "\$_rb_gate_dir" != "\$BACKUP_DIR" ]; }; then
  echo "回滚拒绝：事务登记归属不符（登记：\${_rb_gate_txn}，本次：\$TXN_ID），防火墙未做任何修改" >&2
  if [ "\$_rb_gate_self" -eq 1 ]; then exec 9>&- || true; fi
  exit 1
fi
UFW_LOCK_FD="\$_rb_lock_fd"
UFW_LOCK_FILE="\$LOCK_FILE"
LOCKED_CMD_KILL_AFTER="\$_RB_KILL_AFTER"
if ! _rb_wait_for_writes; then
  record_rollback_outcome rolled_back_failed
  exit 1
fi
if ! command -v ufw >/dev/null 2>&1; then
  # ufw 根本没装：没什么可恢复，记回滚完成（本次事务已解决）。
  record_rollback_outcome rolled_back_ok
  exit 0
fi
_rb_run 120 ufw --force disable 2>/dev/null || fail=1
restore_one "\$HAVE_USER_RULES" "\$BACKUP_DIR/user.rules" /etc/ufw/user.rules "\$BACKUP_DIR/user-rules-initial" "/etc/ufw/user.rules"
restore_one "\$HAVE_USER6_RULES" "\$BACKUP_DIR/user6.rules" /etc/ufw/user6.rules "\$BACKUP_DIR/user6-rules-initial" "/etc/ufw/user6.rules"
if [ "\$HAVE_DEFAULT_UFW" = "1" ]; then
  cp -a -- "\$BACKUP_DIR/default-ufw" /etc/default/ufw 2>/dev/null || fail=1
elif [ -f "\$BACKUP_DIR/default-ufw-initial" ]; then
  echo "恢复 /etc/default/ufw：加固前不存在，恢复为安装时捕获的 UFW 默认内容（已安装但停用）"
  cp -a -- "\$BACKUP_DIR/default-ufw-initial" /etc/default/ufw 2>/dev/null || fail=1
else
  # 既无备份又无初始文件：不能留下一个缺 /etc/default/ufw 的半成品包，
  # 卸载软件包并清理配置文件，恢复为“未安装”状态。
  echo "恢复 /etc/default/ufw：加固前不存在且无初始文件可恢复，卸载 ufw 软件包以恢复为未安装状态"
  rm -f -- /etc/default/ufw
  _rb_run 300 apt-get purge -y ufw 2>/dev/null || fail=1
  UFW_PURGED=1
fi
if [ "\$UFW_PURGED" = "0" ]; then
  if [ "\$UFW_WAS_ENABLED" = "enabled" ]; then
    _rb_run 120 systemctl enable ufw 2>/dev/null || fail=1
  else
    _rb_run 120 systemctl disable ufw 2>/dev/null || fail=1
  fi
  if [ "\$UFW_WAS_ACTIVE" = "yes" ]; then
    _rb_run 120 ufw --force enable 2>/dev/null || fail=1
  fi
fi
# 恢复后核验：规则文件与默认策略文件按快照时的存在性核对，启用状态须与快照一致。
if [ "\$UFW_PURGED" = "1" ]; then
  # 已卸载：purge 连 /etc/ufw/user.rules 与 user6.rules 都删了，不再按文件存在性核对；
  # 只确认 ufw 确实不在（Gemini 第六轮复审细节 2）。
  # 注意：本脚本前面调过 ufw，bash 已把它的路径记进命令哈希；purge 删了文件后
  # command -v 仍会返回缓存的旧路径，必须先 hash -r 清掉，否则必误报失败。
  hash -r 2>/dev/null || true
  command -v ufw >/dev/null 2>&1 && fail=1
else
  check_restored "\$HAVE_USER_RULES" "\$BACKUP_DIR/user.rules" /etc/ufw/user.rules "\$BACKUP_DIR/user-rules-initial" || fail=1
  check_restored "\$HAVE_USER6_RULES" "\$BACKUP_DIR/user6.rules" /etc/ufw/user6.rules "\$BACKUP_DIR/user6-rules-initial" || fail=1
  check_restored "\$HAVE_DEFAULT_UFW" "\$BACKUP_DIR/default-ufw" /etc/default/ufw "\$BACKUP_DIR/default-ufw-initial" || fail=1
fi
if [ "\$UFW_PURGED" = "0" ]; then
  if [ "\$UFW_WAS_ENABLED" = "enabled" ]; then
    [ "\$(run_no_lock_fd 120 systemctl is-enabled ufw 2>/dev/null)" = "enabled" ] || fail=1
  else
    [ "\$(run_no_lock_fd 120 systemctl is-enabled ufw 2>/dev/null)" != "enabled" ] || fail=1
  fi
fi
# 收尾：把回滚结果记进 guard 状态文件（唯一状态来源），成功时清掉事务登记。
if [ "\$fail" -eq 0 ]; then
  record_rollback_outcome rolled_back_ok
else
  record_rollback_outcome rolled_back_failed
fi
exit "\$fail"
EOF
  chmod +x -- "$ROLLBACK_SCRIPT"
  GUARD_SCRIPT="${BACKUP_DIR}/ufw-guard.sh"
  GUARD_STATE_FILE="${BACKUP_DIR}/guard.state"
  cat > "$GUARD_SCRIPT" <<EOF
#!/bin/bash
# vps-onboard 自动生成的 ufw 定时回滚保护：300 秒后执行回滚脚本。
# 收到 TERM/INT 时退出，不回滚（stop_ufw_guard 用 kill 发 TERM）。
# 启动方（start_ufw_guard）已把它与 SSH 会话完全脱离、输入输出都重定向到
# /dev/null，所以这里不再碰终端；sleep 也单独重定向，防止孤儿 sleep 占住
# 调用方的 stdout/stderr、让非交互 SSH 挂满 300 秒。
# 状态机（唯一的 guard 状态来源，主流程与本脚本共用同一文件）：
#   armed     启动时由 start_ufw_guard 写入；
#   triggered 超时到达、即将执行回滚脚本前由本脚本写入——主流程写规则前
#             检查到它就立即停止，不得与回滚并发改规则；
#   cancelled 被 kill 取消时由 TERM/INT trap 写入（只在状态仍是 armed 时写，
#             不覆盖 triggered/rolled_back_*）；
#   rolled_back_ok / rolled_back_failed 回滚脚本执行完写入（Codex 第六轮复审
#             P1-2；成功时回滚脚本还清掉事务登记）。
# 状态行格式：<状态词> <时间戳> <事务 ID>，主流程与确认脚本只读第一个词，
# 事务 ID 用于核对（确认脚本核对登记与本脚本的事务 ID 是否一致）。
# 主流程只认这个文件 + guard 进程是否还活着，不另记一套状态。
# 锁：超时恢复前必须先拿主机级固定锁 $UFW_HOST_LOCK（flock，与主流程写规则阶段
# 同一把锁；Codex 第六轮复审 P1-3），持锁状态下重读状态文件——已取消或已回滚
# 完成则不恢复；写 triggered 后再 exec 回滚脚本，锁随 fd 9 带过去，回滚全程持锁。
GUARD_STATE_FILE="$BACKUP_DIR/guard.state"
LOCK_FILE="$UFW_HOST_LOCK"
TXN_ID="$UFW_TXN_ID"
# 读状态文件的第一个词（armed/triggered/cancelled），与主流程的 guard_state() 同口径。
guard_state_word() { awk '{print \$1; exit}' "\$GUARD_STATE_FILE" 2>/dev/null || true; }
trap '' HUP
sleep 300 </dev/null >/dev/null 2>&1 &
spid=\$!
# TERM/INT（人工取消）时退出，不回滚；只在状态仍是 armed 时写 cancelled——
# 状态已是 triggered/rolled_back_* 时不得覆盖，那意味着超时回滚即将执行或已执行，取消已经晚了。
trap 'kill "\$spid" 2>/dev/null || true; if [ "\$(guard_state_word)" = "armed" ]; then printf "cancelled %s %s\\n" "\$(date +%s)" "\$TXN_ID" > "\$GUARD_STATE_FILE" 2>/dev/null || true; fi; exit 0' TERM INT
wait "\$spid" 2>/dev/null || exit 0
# 超时到达：先拿同一把锁（主流程写规则阶段持锁，拿不到最多等 300 秒，
# 绝不与主流程并发改规则），再重读状态文件——主流程若已取消（cancelled），
# 直接退出不恢复。等待上限 300 秒（Codex 第十一轮 P1-1）：锁一直被占住时
# 不得无限等，超时后明确退出——不回滚、不改状态，事务登记保留，
# 新一轮的 gate 会处理。
exec 9>"\$LOCK_FILE" || exit 1
flock -w 300 9 || exit 1
# 已取消或已回滚完成：直接退出不恢复。回滚失败时不跳过——回滚脚本是幂等的，
# 超时保护应再执行一次把它恢复完（Codex 第六轮复审 P1-2 的原场景是“回滚被杀”，
# 不是“回滚失败就放弃”）。
case "\$(guard_state_word)" in
  cancelled|rolled_back_ok) exit 0 ;;
esac
printf 'triggered %s %s\n' "\$(date +%s)" "\$TXN_ID" > "\$GUARD_STATE_FILE" 2>/dev/null || true
# 写完 triggered 就关掉 TERM trap：此后被杀也不得再把状态改回 cancelled，
# 回滚必须执行到底；锁 fd 9 不带 CLOEXEC，exec 后仍由回滚脚本持有，
# 并显式随 UFW_INHERITED_LOCK_FD=9 传过去（Codex 第九轮 P1-1）。
trap - TERM INT
UFW_INHERITED_LOCK_FD=9 exec "$ROLLBACK_SCRIPT"
EOF
  chmod +x -- "$GUARD_SCRIPT"
  CONFIRM_SCRIPT="${BACKUP_DIR}/ufw-confirm.sh"
  cat > "$CONFIRM_SCRIPT" <<EOF
#!/bin/bash
# vps-onboard 自动生成的 ufw 持锁确认脚本：新 SSH 会话验证通过后执行它取消
# 回滚保护——不是裸 kill guard PID（Codex 第六轮复审 P1-2）。
# 确认时先拿主机级锁（$UFW_HOST_LOCK），核对事务（备份目录、guard PID、
# 事务 ID、状态 armed）都匹配才取消；回滚已开始（triggered/rolled_back_*）
# 时拒绝确认，绝不杀掉正在执行的回滚进程。
set -u
BACKUP_DIR="$BACKUP_DIR"
GUARD_STATE_FILE="$BACKUP_DIR/guard.state"
TXN_FILE="$UFW_TXN_FILE"
LOCK_FILE="$UFW_HOST_LOCK"
TXN_ID="$UFW_TXN_ID"
guard_state_word() { awk '{print \$1; exit}' "\$GUARD_STATE_FILE" 2>/dev/null || true; }
txn_field() {
  local key="\$1" line
  [ -f "\$TXN_FILE" ] || return 1
  while IFS= read -r line || [ -n "\$line" ]; do
    case "\$line" in
      "\$key="*) printf '%s\n' "\${line#*=}"; return 0 ;;
    esac
  done < "\$TXN_FILE"
  return 1
}
command -v flock >/dev/null 2>&1 || { echo "确认失败：系统缺少 flock" >&2; exit 1; }
exec 9>"\$LOCK_FILE" || { echo "确认失败：打不开主机级锁 \$LOCK_FILE（须用 sudo 执行）" >&2; exit 1; }
if ! flock -w 30 9; then
  # 拿不到锁：看一眼状态文件，告诉操作员到底是“旧运行在写规则”还是“回滚已开始”。
  st="\$(guard_state_word)"
  case "\$st" in
    triggered|rolled_back_ok|rolled_back_failed)
      echo "确认失败：回滚已开始或已完成（状态：\$st），不得取消；请核对 ufw status numbered" >&2 ;;
    *)
      echo "确认失败：主机级锁被占用（另一运行正在写规则或回滚），请稍后重试" >&2 ;;
  esac
  exit 1
fi
txn_dir="\$(txn_field BACKUP_DIR 2>/dev/null || true)"
txn_id="\$(txn_field TXN_ID 2>/dev/null || true)"
guard_pid="\$(txn_field GUARD_PID 2>/dev/null || true)"
if [ -z "\$txn_dir" ] || [ "\$txn_dir" != "\$BACKUP_DIR" ]; then
  echo "确认失败：事务登记缺失或备份目录不符（登记：\${txn_dir:-缺失}，本脚本：\$BACKUP_DIR）；请核对 ufw 状态与 \$GUARD_STATE_FILE" >&2
  exit 1
fi
if [ -n "\$TXN_ID" ] && [ -n "\$txn_id" ] && [ "\$txn_id" != "\$TXN_ID" ]; then
  echo "确认失败：事务 ID 不符（登记：\$txn_id，本脚本：\$TXN_ID）；可能已有新一轮运行，请核对" >&2
  exit 1
fi
st="\$(guard_state_word)"
case "\$st" in
  triggered|rolled_back_ok|rolled_back_failed)
    echo "确认失败：回滚已开始或已完成（状态：\$st），不得取消；请核对 ufw status numbered" >&2
    exit 1 ;;
  armed) ;;
  *)
    echo "确认失败：guard 状态未知（\${st:-缺失}），请核对 ufw 状态与 \$GUARD_STATE_FILE" >&2
    exit 1 ;;
esac
if [ -z "\$guard_pid" ] || ! kill -0 "\$guard_pid" 2>/dev/null || ! tr '\\0' ' ' < "/proc/\$guard_pid/cmdline" 2>/dev/null | grep -q "ufw-guard.sh"; then
  echo "确认失败：guard 进程已不在或不是本次启动的 guard（PID：\${guard_pid:-缺失}）；请核对 ufw 状态" >&2
  exit 1
fi
kill "\$guard_pid" 2>/dev/null || true
i=0
while [ "\$i" -lt 50 ]; do
  kill -0 "\$guard_pid" 2>/dev/null || break
  sleep 0.1
  i=\$((i + 1))
done
if kill -0 "\$guard_pid" 2>/dev/null; then
  echo "确认失败：guard 进程（PID \$guard_pid）未能停止，300 秒后会自动恢复；请勿手动 kill 该进程" >&2
  exit 1
fi
if [ "\$(guard_state_word)" = "armed" ]; then
  printf 'cancelled %s %s\n' "\$(date +%s)" "\$TXN_ID" > "\$GUARD_STATE_FILE" 2>/dev/null || true
fi
rm -f -- "\$TXN_FILE" 2>/dev/null || true
echo "回滚保护已取消（guard PID \$guard_pid，事务 \$TXN_ID）；ufw 保持加固后状态。"
exit 0
EOF
  chmod +x -- "$CONFIRM_SCRIPT"
}

# ---- 参数解析 ----
usage() {
  cat <<'USAGE'
用法：
  sudo ./vps-onboard.sh [--check] [--dry-run]
                        [--whitelist IP[,CIDR...]]
                        [--extra-ports PORT[/tcp|udp][,...]]
                        [--skip-reality-check]

模式（只能选一个；都不选就是正常加固）：
  --check              只读复检：不动系统，跑完打印报告与分数后退出
  --dry-run            只打印将要执行的命令，不实际执行
  --whitelist          白名单 IP/CIDR，逗号分隔，如 203.0.113.10,203.0.113.0/24
                       也可用环境变量 VPS_ONBOARD_WHITELIST；不传就是空
  --extra-ports        探测不到、但必须放行的业务端口，如 80/tcp,443/tcp
                       也可用环境变量 VPS_ONBOARD_EXTRA_PORTS
  --skip-reality-check 跳过 Reality 回落可达探测（不产生那一次出站连接）
  --help               显示本帮助
USAGE
}

parse_args() {
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --check)
        [ "$MODE" = "install" ] || die "--check 与 --dry-run 只能二选一"
        MODE="check"
        shift
        ;;
      --dry-run)
        [ "$MODE" = "install" ] || die "--check 与 --dry-run 只能二选一"
        MODE="dry-run"
        shift
        ;;
      --whitelist)
        [ "$#" -ge 2 ] || die "--whitelist 后面要跟 IP/CIDR"
        WHITELIST_CSV="$2"
        shift 2
        ;;
      --whitelist=*)
        WHITELIST_CSV="${1#--whitelist=}"
        shift
        ;;
      --extra-ports)
        [ "$#" -ge 2 ] || die "--extra-ports 后面要跟端口"
        EXTRA_PORTS_CSV="$2"
        shift 2
        ;;
      --extra-ports=*)
        EXTRA_PORTS_CSV="${1#--extra-ports=}"
        shift
        ;;
      --skip-reality-check)
        SKIP_REALITY_CHECK=1
        shift
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      *)
        die "未知参数：$1（见 --help）"
        ;;
    esac
  done
}

# 按逗号切分 CSV，去掉空白，空段跳过；结果追加到传入的数组（nameref）。
parse_csv() {
  local csv="$1"
  local -n out_arr="$2"
  local -a parts=()
  local IFS=','
  read -ra parts <<< "$csv"
  local p
  for p in "${parts[@]}"; do
    p="${p//[[:space:]]/}"
    [ -n "$p" ] || continue
    out_arr+=("$p")
  done
}

# 解析并校验全部外部输入；非法输入直接退出，绝不进命令。
parse_inputs() {
  local -a raw_wl=() raw_ep=()
  parse_csv "$WHITELIST_CSV" raw_wl
  parse_csv "$EXTRA_PORTS_CSV" raw_ep
  local e norm
  for e in "${raw_wl[@]}"; do
    valid_whitelist_entry "$e" \
      || die "白名单条目格式不对：$e（应为 IPv4 或 CIDR，如 203.0.113.10、203.0.113.0/24）"
    WHITELIST_IPS+=("$e")
  done
  for e in "${raw_ep[@]}"; do
    norm="$(parse_extra_port "$e")" \
      || die "额外端口格式不对：$e（应为端口或 端口/tcp|udp，如 443、443/udp）"
    EXTRA_PORTS+=("$norm")
  done
  # GPG 指纹只接受 40 位十六进制（完整指纹；16 位 key ID 太短，可能撞号）。
  CROWDSEC_GPG_FPR="$(printf '%s' "$CROWDSEC_GPG_FPR" | tr 'a-f' 'A-F')"
  case "$CROWDSEC_GPG_FPR" in
    *[!0-9A-F]*) die "CROWDSEC_GPG_FPR 格式不对：$CROWDSEC_GPG_FPR（应为 40 位十六进制指纹）" ;;
  esac
  [ "${#CROWDSEC_GPG_FPR}" -eq 40 ] \
    || die "CROWDSEC_GPG_FPR 长度不对：$CROWDSEC_GPG_FPR（应为 40 位十六进制指纹）"
}

# "443" 或 "443/udp" -> 规范化的 "443/tcp" 或 "443/udp"；非法返回 1。
parse_extra_port() {
  local spec="$1" port proto
  case "$spec" in
    */*) port="${spec%/*}"; proto="${spec#*/}" ;;
    *) port="$spec"; proto="tcp" ;;
  esac
  valid_port "$port" || return 1
  case "$proto" in
    tcp|udp) ;;
    *) return 1 ;;
  esac
  printf '%s/%s' "$((10#$port))" "$proto"
}

require_root() {
  [ "$(id -u)" -eq 0 ] || die "必须用 root 运行（sudo ./vps-onboard.sh ...）"
}

# ---- 系统检测 ----
detect_os() {
  [ -r /etc/os-release ] || die "找不到 /etc/os-release，无法确认系统"
  # 只读 /etc/os-release 里明确的字段，不执行它。
  OS_ID="$(awk -F= '/^ID=/{print $2; exit}' /etc/os-release | tr -d '"')"
  OS_VERSION="$(awk -F= '/^VERSION_ID=/{print $2; exit}' /etc/os-release | tr -d '"')"
  OS_CODENAME="$(awk -F= '/^VERSION_CODENAME=/{print $2; exit}' /etc/os-release | tr -d '"')"
  case "${OS_ID}-${OS_VERSION}" in
    ubuntu-22.04|ubuntu-24.04|ubuntu-26.04|debian-12|debian-13) ;;
    *)
      die "不支持的系统：${OS_ID} ${OS_VERSION}（仅支持 Ubuntu 22.04/24.04/26.04 与 Debian 12/13）"
      ;;
  esac
  # SSH 服务单元名：不再按系统版本硬编码——直接问 systemd 拿规范名。
  # 原因：Debian 12/13 与 Ubuntu 24.04/26.04 的规范单元名仍是 ssh.service，
  # sshd.service 只是 alias；24.04 默认还启用 ssh.socket。按版本猜会写错
  # journalmatch，导致 fail2ban 服务正常、复检满分，却匹配不到任何日志。
  # systemctl show -p Id 返回规范名；拿不到时回退到按版本推断。
  local unit_id
  unit_id="$(systemctl show -p Id --value ssh.service 2>/dev/null || true)"
  case "$unit_id" in
    ssh.service) SSH_UNIT="ssh" ;;
    sshd.service) SSH_UNIT="sshd" ;;
    *)
      case "${OS_ID}-${OS_VERSION}" in
        ubuntu-22.04|debian-12|debian-13) SSH_UNIT="ssh" ;;
        *) SSH_UNIT="sshd" ;;
      esac
      warn "未能从 systemd 探测 SSH 单元名（systemctl show 返回：${unit_id:-空}），按系统版本回退为 $SSH_UNIT.service"
      ;;
  esac
  case "$OS_ID" in
    ubuntu) REPO_OS="ubuntu" ;;
    debian) REPO_OS="debian" ;;
  esac
  [ -n "$OS_CODENAME" ] || die "读不到系统代号（VERSION_CODENAME），无法配置软件源"
  # CrowdSec 仓库代号映射：packagecloud 上未必有每个系统代号的仓库
  # （2026-12-11 实测：ubuntu resolute 404，noble/jammy 与 debian
  # bookworm 均存在）。没有对应仓库的系统用最近的已发布代号，包
  # 本身跨版本可用（生产节点中的 Ubuntu 26.04 机器手动加固一直用 noble 源）。
  # Debian 13（trixie）同理：packagecloud 无 debian/trixie 仓库，
  # 2026-12-30 生产节点 Debian 13 手动加固实测 any/any 通用源可用
  # （CrowdSec 1.8.3、bouncer 0.0.38 均从该源装上），故系统段与
  # 代号一并映射为 any。仓库相关处一律用 REPO_OS/REPO_CODENAME，
  # 系统信息打印仍用 OS_CODENAME。
  case "$OS_CODENAME" in
    resolute) REPO_CODENAME="noble" ;;
    trixie) REPO_OS="any"; REPO_CODENAME="any" ;;
    *) REPO_CODENAME="$OS_CODENAME" ;;
  esac
  say "系统：$OS_ID $OS_VERSION（$OS_CODENAME），SSH 服务单元：$SSH_UNIT.service"
  if [ "$REPO_CODENAME" != "$OS_CODENAME" ]; then
    say "CrowdSec 仓库无 $OS_CODENAME 代号，改用 $REPO_OS/$REPO_CODENAME 源"
  fi
}

# ---- SSH 端口检测 ----
# 端口绝不写死：汇总四处来源的全部 SSH 端口并去重，逐个放行。
#   1. sshd -T（实际生效配置，最可信；可配多端口）
#   2. sshd_config 与 sshd_config.d/*.conf（忽略大小写；取全部 Port 行）
#   3. ssh.socket 的 ListenStream（systemd 单独持有端口时的权威来源；
#      ListenStream 为空时再试 Listen 属性；解析 "[::]:2222 (Stream)" 这类格式，
#      取冒号后端口，unix socket 路径跳过）
#   4. ss 的监听端口：sshd 持有的行，或 systemd 持有、且端口与 ListenStream
#      一致的行（socket 激活时监听进程是 systemd 而不是 sshd，只按 sshd
#      过滤会漏掉；但 systemd 还监听别的端口，不能一律当成 SSH 端口）。
# 四处都读不到合法端口就直接退出，绝不在不知道 SSH 端口的情况下开防火墙
# （会把自己锁在门外）。注意：sshd -T / ss 可能失败，pipefail 下管道失败
# 会触发 set -e，所以每条探测管道都加 || true，失败只当没探测到，
# 绝不在进入后备探测前退出。

# 从 systemd socket 监听输出里提端口：systemctl show -p ListenStream/-p Listen
# --value 的输出形如 "[::]:2222 (Stream)"、"0.0.0.0:22 (Stream)"、
# "/run/sshd.sock (Stream)"，可能多个地址空格分隔、也可能多行。
# 逐 token 处理：空白切分后 " (Stream)"/" (Datagram)" 后缀是单独的 token，
# 直接跳过；取最后一个冒号后的数字；无冒号的 token（如 unix socket 路径）
# 跳过。只输出合法端口，一行一个。v1.2.0 的 awk 只取整行冒号后一段，
# 遇到 " (Stream)" 后缀会得到 "2222 (Stream)"、多地址只取最后一个，端口全丢
# （Codex 第三轮复审 P1：Listen 输出 "[::]:2222 (Stream)" 时只剩 sshd -T 的 22）。
parse_socket_listen_ports() {
  local line tok port i
  local -a toks=()
  while IFS= read -r line || [ -n "$line" ]; do
    # 必须显式 IFS=' '：脚本顶层把 IFS 设成了换行+制表符，不写这里读不到空格分隔。
    IFS=' ' read -ra toks <<< "$line" || true
    i=0
    while [ "$i" -lt "${#toks[@]}" ]; do
      tok="${toks[$i]}"
      case "$tok" in
        '('* | '/'*) i=$((i + 1)); continue ;;
        *:*)
          # 后面跟 (Datagram) 的是 UDP 地址，不是 TCP 监听，跳过。
          if [ "$((i + 1))" -lt "${#toks[@]}" ] && [ "${toks[$((i + 1))]}" = "(Datagram)" ]; then
            i=$((i + 2)); continue
          fi
          port="${tok##*:}"
          case "$port" in ''|*[!0-9]*) ;; *)
            if [ "$port" -ge 1 ] 2>/dev/null && [ "$port" -le 65535 ] 2>/dev/null; then
              printf '%s\n' "$port"
            fi
            ;;
          esac
          ;;
      esac
      i=$((i + 1))
    done
  done
  return 0
}

detect_ssh_ports() {
  local -a found=()
  local -a tmp=()
  local -a sock_ports=()
  local p cfg
  if command -v sshd >/dev/null 2>&1; then
    mapfile -t tmp < <(sshd -T 2>/dev/null | awk '$1 == "port" {print $2}' || true)
    found+=("${tmp[@]}")
  fi
  for cfg in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
    [ -r "$cfg" ] || continue
    mapfile -t tmp < <(awk 'tolower($1) == "port" {print $2}' "$cfg" 2>/dev/null || true)
    found+=("${tmp[@]}")
  done
  # ssh.socket 的有效监听：取 ListenStream（"[::]:22" 这类，取冒号后端口），
  # 为空时再试 Listen 属性；单元不存在时 systemctl 直接返回空，不报错。
  if command -v systemctl >/dev/null 2>&1; then
    mapfile -t tmp < <(systemctl show -p ListenStream --value ssh.socket 2>/dev/null | parse_socket_listen_ports || true)
    if [ "${#tmp[@]}" -eq 0 ]; then
      mapfile -t tmp < <(systemctl show -p Listen --value ssh.socket 2>/dev/null | parse_socket_listen_ports || true)
    fi
    sock_ports+=("${tmp[@]}")
    found+=("${tmp[@]}")
  fi
  if command -v ss >/dev/null 2>&1; then
    # ss 单独传 -t 时不输出 Netid 列，本地监听地址在第 4 列（$5 是对端地址）。
    # 不只按含 sshd 的行过滤：socket 激活时监听进程是 systemd（pid 1），
    # 这类行只在端口与 ssh.socket 的 ListenStream 一致时才采信。
    local sock_csv
    sock_csv="$(join_comma "${sock_ports[@]}")"
    mapfile -t tmp < <(ss -tlnpH 2>/dev/null | awk -v socklist="$sock_csv" '
      BEGIN { n = split(socklist, a, ","); for (i = 1; i <= n; i++) is_sock[a[i]] = 1 }
      {
        n = split($4, b, ":"); port = b[n]
        if ($0 ~ /sshd/) { print port; next }
        if ($0 ~ /"systemd",pid=1/ && (port in is_sock)) print port
      }' || true)
    found+=("${tmp[@]}")
  fi
  declare -A seen=()
  for p in "${found[@]}"; do
    valid_port "$p" || continue
    p="$((10#$p))"
    if [ -z "${seen["$p"]:-}" ]; then
      seen["$p"]=1
      SSH_PORTS+=("$p")
    fi
  done
  if [ "${#SSH_PORTS[@]}" -eq 0 ]; then
    die "无法确定 SSH 端口（sshd -T / sshd_config / sshd_config.d / ssh.socket / ss 均未读到合法端口）；为防止把自己锁在门外，本脚本直接退出，不做任何改动"
  fi
  say "SSH 端口（探测到）：$(join_space "${SSH_PORTS[@]}")"
}

# ---- s-ui 入站探测（只读） ----
# 读 /usr/local/s-ui/db/s-ui.db，输出每条入站一行：
#   INBOUND <端口> <tcp|udp> <类型> <回落域名> <SNI>
# 找不到库、读不出或没有入站时，只输出 NO_SUI，不报错。
# 实现说明：只查名字含 inbound 的表，只读列白名单里的列
# （端口、协议、启用状态、stream_settings，以及新版 schema 的
# options / out_json 两个 JSON 列）；settings 列含客户端密钥，
# 绝不读；禁用（enable=0）的入站跳过；全库兜底扫描已去掉。
# 新版 s-ui 库（2026-12-11 Ubuntu 22.04 真机验收实证）inbounds 表没有
# 顶层端口列，端口在 options JSON 的 listen_port 字段，Reality 回落
# 域名在 out_json JSON 的 tls.server_name；两个 JSON 都按不可信输入
# 处理，只提取白名单字段，端口与域名值校验合法后才用，绝不回显原文。
# 数据库以只读方式打开（mode=ro），绝不写库。
detect_sui_inbounds() {
  local tmp
  tmp="$(mktemp)" || die "无法创建临时文件"
  TMP_FILES+=("$tmp")
  cat > "$tmp" <<'PYEOF'
import json
import sqlite3

DB_PATH = "/usr/local/s-ui/db/s-ui.db"
UDP_TYPES = {"hysteria2", "hysteria", "tuic"}
# 只读这几列：端口、协议、启用状态、stream_settings（旧版 Reality
# 回落信息），以及新版 schema 的 options（listen_port）与 out_json
# （tls.server_name 回落域名）。settings 列含客户端密钥，绝不读；
# 未知列一律不读；全库兜底扫描已去掉。
ALLOWED_COLS = {"port", "listen_port", "protocol", "type", "stream_settings",
                "enable", "options", "out_json"}


def reality_from_stream_settings(raw, res):
    if not isinstance(raw, str):
        return
    try:
        obj = json.loads(raw)
    except Exception:
        return
    if not isinstance(obj, dict):
        return
    reality = obj.get("reality")
    if isinstance(reality, dict):
        hs = reality.get("handshake")
        if isinstance(hs, dict):
            if isinstance(hs.get("server"), str):
                res.setdefault("reality_server", hs["server"])
            if isinstance(hs.get("server_name"), str):
                res.setdefault("reality_sni", hs["server_name"])
        if isinstance(reality.get("server_name"), str):
            res.setdefault("reality_sni", reality["server_name"])
    if isinstance(obj.get("server_name"), str):
        res.setdefault("reality_sni", obj["server_name"])


def parse_json_blob(raw):
    # options / out_json 是 JSON 文本（也可能是 bytes）：按不可信输入
    # 处理，解析不出 dict 一律当没有，不回显原文。
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = raw.decode("utf-8")
        except Exception:
            return None
    if not isinstance(raw, str):
        return None
    try:
        obj = json.loads(raw)
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def valid_port_value(val):
    # JSON 里的端口按不可信输入校验：只接受整数或纯数字字符串，
    # bool / float / 越界一律不算合法端口。
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        port = val
    elif isinstance(val, str) and len(val) <= 5 and val.isascii() \
            and val.isdigit():
        # 先限长再转换：超长数字串 int() 会抛 ValueError（Python 3.11+
        # 整数位数上限），拖垮整个探测、正常入站一并丢弃（Codex 复审
        # P1-2）。端口最多 5 位，超长直接判无效。
        port = int(val)
    else:
        return None
    return port if 1 <= port <= 65535 else None


def valid_domain_value(val):
    # 回落域名只接受主机名字符集，防止 JSON 里塞进制表符/换行
    # 污染 INBOUND 输出行的字段分隔。
    if not isinstance(val, str) or not val or len(val) > 253:
        return None
    if any(not (c.isalnum() or c in ".-") for c in val):
        return None
    if val[0] in ".-" or val[-1] in ".-" or ".." in val:
        return None
    return val


def inbound_from_options(raw, res):
    # 新版 schema：options JSON 里取 listen_port；顶层 enable/enabled
    # 若为假值按禁用处理（与旧 schema enable=0 同口径）。
    obj = parse_json_blob(raw)
    if obj is None:
        return
    for key in ("enable", "enabled"):
        if key in obj:
            val = obj[key]
            if val is False or val == 0 or val == "0" or \
                    (isinstance(val, str) and val.lower() == "false"):
                res["disabled"] = True
    port = valid_port_value(obj.get("listen_port"))
    if port:
        # 单独存：顶层端口列（旧 schema）优先，列顺序不影响结果。
        res.setdefault("port_from_options", port)


def reality_from_out_json(raw, res):
    # 新版 schema：out_json 是客户端侧配置，Reality 回落域名在
    # tls.server_name（tls.reality.enabled 为真时才取）；只提取
    # 域名本身，public_key / short_id 等一律不读不用。
    obj = parse_json_blob(raw)
    if obj is None:
        return
    tls = obj.get("tls")
    if not isinstance(tls, dict):
        return
    reality = tls.get("reality")
    if not isinstance(reality, dict) or reality.get("enabled") is not True:
        return
    dom = valid_domain_value(tls.get("server_name"))
    if dom:
        res.setdefault("reality_sni", dom)
    hs = reality.get("handshake")
    if isinstance(hs, dict):
        dom = valid_domain_value(hs.get("server"))
        if dom:
            res.setdefault("reality_server", dom)


def main():
    try:
        conn = sqlite3.connect("file:%s?mode=ro" % DB_PATH, uri=True)
    except Exception:
        print("NO_SUI db-open-failed")
        return 0
    try:
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")]
    except Exception:
        print("NO_SUI db-query-failed")
        return 0
    inbound_tables = [t for t in tables if "inbound" in t.lower()]
    if not inbound_tables:
        print("NO_SUI no-inbound-table")
        return 0
    inbounds = {}
    for table in inbound_tables:
        try:
            cols = [r[1] for r in conn.execute(
                'PRAGMA table_info("%s")' % table.replace('"', '""'))]
        except Exception:
            continue
        use_cols = [c for c in cols if c in ALLOWED_COLS]
        if "port" not in use_cols and "listen_port" not in use_cols \
                and "options" not in use_cols:
            continue
        collist = ", ".join('"%s"' % c.replace('"', '""') for c in use_cols)
        try:
            rows = conn.execute(
                'SELECT %s FROM "%s"' % (collist, table.replace('"', '""'))).fetchall()
        except Exception:
            continue
        for row in rows:
            # 单行异常只丢当前入站，绝不拖垮整表探测（Codex 复审 P1-2：
            # 一条坏入站曾让正常 443 一并丢弃、返回 NO_SUI）。
            try:
                res = {}
                for col, val in zip(use_cols, row):
                    if col == "enable":
                        if val == 0 or val == "0":
                            res["disabled"] = True
                        continue
                    if col in ("port", "listen_port") and isinstance(val, int):
                        if 1 <= val <= 65535:
                            res.setdefault("port", val)
                    elif col in ("type", "protocol") and isinstance(val, str):
                        res.setdefault("type", val)
                    elif col == "stream_settings":
                        reality_from_stream_settings(val, res)
                    elif col == "options":
                        inbound_from_options(val, res)
                    elif col == "out_json":
                        reality_from_out_json(val, res)
                if res.get("disabled"):
                    continue
                port = res.get("port") or res.get("port_from_options")
                if not port:
                    continue
                typ = (res.get("type") or "unknown").lower()
                proto = "udp" if typ in UDP_TYPES else "tcp"
                # 去重键是端口+协议：VLESS 443/tcp 与 Hysteria2 443/udp
                # 同端口双协议必须都保留（Codex 复审 P1-2）。
                slot = inbounds.setdefault((port, proto), {
                    "proto": proto, "type": typ,
                    "reality_server": res.get("reality_server", ""),
                    "reality_sni": res.get("reality_sni", ""),
                })
                if res.get("reality_server"):
                    slot["reality_server"] = res["reality_server"]
                if res.get("reality_sni"):
                    slot["reality_sni"] = res["reality_sni"]
            except Exception:
                continue
    if not inbounds:
        print("NO_SUI no-inbounds-found")
        return 0
    for port, proto in sorted(inbounds):
        info = inbounds[(port, proto)]
        print("INBOUND\t%d\t%s\t%s\t%s\t%s" % (
            port, proto, info["type"],
            info["reality_server"] or "-",
            info["reality_sni"] or "-"))
    return 0


if __name__ == "__main__":
    main()
PYEOF
  python3 "$tmp" 2>/dev/null || echo "NO_SUI python-helper-failed"
}

# ss 里非回环监听的端口（去掉 SSH 与面板端口），供业务端口探测参考。
# 回环是整个 127.0.0.0/8 段（不只 127.0.0.1），127.0.0.2 这类也排除。
# 注意：ss 单独传 -t 或 -u 时不输出 Netid 列，本地监听地址在第 4 列
# （$5 是对端地址 0.0.0.0:*，v1.0.0 取 $5 导致这里永远返回空）。
detect_listening_ports() {
  command -v ss >/dev/null 2>&1 || return 0
  local ssh_csv
  ssh_csv="$(join_comma "${SSH_PORTS[@]}")"
  ss -tlnH 2>/dev/null | awk -v sshlist="$ssh_csv" '
    BEGIN { n = split(sshlist, a, ","); for (i = 1; i <= n; i++) is_ssh[a[i]] = 1 }
    {
      n = split($4, b, ":")
      port = b[n]
      addr = $4
      sub(/:[0-9]+$/, "", addr)
      if (addr ~ /^127\./ || addr == "::1" || addr == "[::1]") next
      if (port !~ /^[0-9]+$/) next
      if ((port in is_ssh) || port == 2095 || port == 2096) next
      print port "/tcp"
    }' || true
  ss -ulnH 2>/dev/null | awk -v sshlist="$ssh_csv" '
    BEGIN { n = split(sshlist, a, ","); for (i = 1; i <= n; i++) is_ssh[a[i]] = 1 }
    {
      n = split($4, b, ":")
      port = b[n]
      addr = $4
      sub(/:[0-9]+$/, "", addr)
      if (addr ~ /^127\./ || addr == "::1" || addr == "[::1]") next
      if (port !~ /^[0-9]+$/) next
      if ((port in is_ssh) || port == 2095 || port == 2096) next
      print port "/udp"
    }' || true
}

# 汇总业务端口：只自动放行明确配置的业务入口（s-ui 库里的已启用入站 +
# 操作员传入的额外端口），去重；ss 监听端口只列为待确认，不自动放行
# （监听不等于业务入口，回环服务更不该进防火墙）。
# 面板端口与 SSH 端口绝不进这个列表。
detect_business_ports() {
  declare -A seen=()
  local port proto reality_server reality_sni spec
  local sui_out
  sui_out="$(detect_sui_inbounds)"
  if [ -n "$sui_out" ] && ! grep -q '^NO_SUI' <<<"$sui_out"; then
    SUI_DETECTED=1
    while IFS=$'\t' read -r _ port proto _ reality_server reality_sni; do
      valid_port "$port" || continue
      case "$proto" in tcp|udp) ;; *) proto="tcp" ;; esac
      # SSH 端口与面板端口绝不进业务端口列表（库里也可能配着 22 或面板端口）。
      if port_in_list "$port" "${SSH_PORTS[@]}" || [ "$port" = "2095" ] || [ "$port" = "2096" ]; then
        continue
      fi
      if [ -z "${seen["$port/$proto"]:-}" ]; then
        seen["$port/$proto"]=1
        BIZ_PORTS+=("$port/$proto")
      fi
      # Reality 回落域名：优先 SNI，没有 SNI 再用 handshake server。
      local dom=""
      if [ "$reality_sni" != "-" ] && [ -n "$reality_sni" ]; then
        dom="$reality_sni"
      elif [ "$reality_server" != "-" ] && [ -n "$reality_server" ]; then
        dom="$reality_server"
      fi
      if [ -n "$dom" ]; then
        local dup=0 d
        for d in "${REALITY_DOMAINS[@]}"; do
          [ "$d" = "$dom" ] && dup=1
        done
        [ "$dup" -eq 0 ] && REALITY_DOMAINS+=("$dom")
      fi
    done <<< "$sui_out"
  else
    say "未检测到 s-ui 入站（$SUI_DB 不存在或无入站）；ss 监听端口仅列为待确认，不自动放行"
  fi
  # 先合并显式端口（--extra-ports）与 s-ui 入站，再计算待确认列表：
  # 显式端口若先进了待确认集合，会因去重被跳过、最终放行列表为空
  # （Codex 第三轮复审 P1：--extra-ports 443/tcp + 监听场景）。
  # 操作员传入的额外端口（与 SSH/面板端口冲突的跳过并提示）。
  for spec in "${EXTRA_PORTS[@]}"; do
    port="${spec%/*}"
    if port_in_list "$port" "${SSH_PORTS[@]}" || [ "$port" = "2095" ] || [ "$port" = "2096" ]; then
      warn "额外端口 $spec 与 SSH/面板端口冲突，已跳过"
      continue
    fi
    if [ -z "${seen["$spec"]:-}" ]; then
      seen["$spec"]=1
      BIZ_PORTS+=("$spec")
    fi
  done
  # ss 监听端口只列为待确认，不自动放行：监听不等于“明确配置的业务入口”
  # （如数据库 0.0.0.0:5432、回环服务都不该自动进防火墙；Codex 复审 P1）。
  # 已在业务端口列表里的监听不再重复进待确认（上面已合并显式端口与 s-ui 入站）。
  while read -r spec; do
    [ -n "$spec" ] || continue
    if [ -z "${seen["$spec"]:-}" ]; then
      seen["$spec"]=1
      PENDING_PORTS+=("$spec")
    fi
  done <<< "$(detect_listening_ports)"
  if [ "${#PENDING_PORTS[@]}" -gt 0 ]; then
    warn "以下监听端口未自动放行（待确认：确认是业务入口后，用 --extra-ports 显式传入再跑）：$(join_space "${PENDING_PORTS[@]}")"
  fi
  if [ "${#BIZ_PORTS[@]}" -eq 0 ]; then
    warn "未探测到任何业务端口：ufw 将只放行 SSH 端口。如有业务服务未启动，请先启动再跑，或用 --extra-ports 传入。"
  else
    say "业务端口（探测到）：$(join_space "${BIZ_PORTS[@]}")"
  fi
  if [ "${#REALITY_DOMAINS[@]}" -gt 0 ]; then
    say "Reality 回落域名（只读读库得到）：$(join_space "${REALITY_DOMAINS[@]}")"
  fi
}

# ---- 上线前基线（只读） ----
baseline_audit() {
  echo "---------- 上线前基线（只读，未改动任何东西） ----------"
  printf '系统：%s %s（%s），SSH 服务单元：%s.service\n' \
    "$OS_ID" "$OS_VERSION" "$OS_CODENAME" "$SSH_UNIT"
  printf 'SSH 端口：%s\n' "$(join_space "${SSH_PORTS[@]}")"
  if command -v ss >/dev/null 2>&1; then
    echo "监听端口（非回环）："
    ss -tlnH 2>/dev/null | awk '{a = $4; sub(/:[0-9]+$/, "", a); if (a ~ /^127\./ || a == "::1" || a == "[::1]") next; print "  TCP " $4}' || true
    ss -ulnH 2>/dev/null | awk '{a = $4; sub(/:[0-9]+$/, "", a); if (a ~ /^127\./ || a == "::1" || a == "[::1]") next; print "  UDP " $4}' || true
  fi
  echo "服务现状："
  local s
  for s in crowdsec crowdsec-firewall-bouncer fail2ban ufw; do
    printf '  %-28s enabled=%s active=%s\n' "$s" \
      "$(systemctl is-enabled "$s" 2>/dev/null || echo '?')" \
      "$(systemctl is-active "$s" 2>/dev/null || echo '?')"
  done
  echo "ufw 现状："
  if command -v ufw >/dev/null 2>&1; then
    ufw_run status 2>/dev/null | sed 's/^/  /' || true
  else
    echo "  未安装"
  fi
  if [ "$SUI_DETECTED" -eq 1 ]; then
    echo "s-ui：已检测到（$SUI_DB）"
  else
    echo "s-ui：未检测到"
  fi
  if [ "${#BIZ_PORTS[@]}" -eq 0 ]; then
    echo "业务端口：无"
  else
    printf '业务端口：'
    printf ' %s' "${BIZ_PORTS[@]}"
    echo
  fi
  echo "--------------------------------------------------------"
}

# ---- dry-run 计划 ----
print_plan() {
  echo "========== DRY-RUN 计划（只打印，不实际执行） =========="
  printf '系统：%s %s；SSH 端口：%s；业务端口：' "$OS_ID" "$OS_VERSION" "$(join_space "${SSH_PORTS[@]}")"
  if [ "${#BIZ_PORTS[@]}" -eq 0 ]; then echo "无"; else printf ' %s' "${BIZ_PORTS[@]}"; echo; fi
  if [ "${#PENDING_PORTS[@]}" -gt 0 ]; then
    printf '待确认端口（监听中、未自动放行）：'
    printf ' %s' "${PENDING_PORTS[@]}"
    echo "（确认是业务入口后，用 --extra-ports 显式传入）"
  fi
  echo "1. apt-get update；安装缺失的基础包：curl gnupg ca-certificates apt-transport-https python3 python3-systemd iproute2 ufw fail2ban"
  echo "2. 下载 CrowdSec GPG 密钥并验完整 40 位指纹（期望 $CROWDSEC_GPG_FPR），只导出该指纹对应的公钥写入 keyring，配置官方仓库 + pin，再 apt-get update，分别核对 crowdsec 与 bouncer 的候选版本来自官方仓库"
  echo "3. 按核验通过的官方仓库候选版精确安装 crowdsec（不低于期望 $CROWDSEC_WANT 版）与 crowdsec-firewall-bouncer-nftables（不低于期望 $BOUNCER_WANT 版）；已装版本达标但来源未知时按官方仓库候选版重装；装完核对已装版本与来源一致"
  echo "4. 写 /etc/fail2ban/jail.d/vps-onboard.local（[sshd] 5 次/10 分钟封 1 小时，backend=systemd，journalmatch _SYSTEMD_UNIT=$SSH_UNIT.service），校验配置后 enable+restart（白名单 IP 同步进 ignoreip）；另写 /etc/fail2ban/filter.d/sshd.local 覆盖 CVE-2026-109786 过滤规则（用户自有文件不覆盖）"
  if [ "${#WHITELIST_IPS[@]}" -gt 0 ]; then
    echo "5. 写 CrowdSec 白名单 $WHITELIST_FILE（传入的 ${#WHITELIST_IPS[@]} 个 IP/CIDR），重启验证，失败则恢复备份"
  else
    echo "5. 白名单：未传入，跳过（不写白名单文件）"
  fi
  echo "6. cscli hub update；安装 crowdsecurity/sshd 集合与 6 个 SSH 场景；enable+start crowdsec 与 bouncer，确认 bouncer 已注册"
  printf '7. ufw：首次写规则前启动 300 秒定时回滚保护 → 放行 SSH 端口（%s）与业务端口 → 显式设置默认拒绝入站 → ufw --force enable → 删面板放行规则（覆盖业务端口的范围规则拆分后插回原位，无法安全拆分的报需手动处理）→ 显式拒绝 2095/2096 → 核验默认策略与业务端口 → 完整复检通过后才取消保护，systemctl enable ufw\n' "$(join_space "${SSH_PORTS[@]}")"
  echo "8. 自动复检并打印报告与分数"
  echo "注意：本模式不改动系统；上面的检测步骤（读配置、读库）已真实执行。"
  echo "=========================================================="
}
# ---- 安装 ----
apt_update() {
  say "刷新软件源 ..."
  apt-get update || die "apt-get update 失败（检查网络与软件源）"
}

ensure_pkg() {
  # 缺失才装；包名是脚本里的常量，不接受外部传入。
  local pkg="$1" pkg_status
  if pkg_status="$(dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null)" &&
      grep -qFx "install ok installed" <<<"$pkg_status"; then
    say "已安装：$pkg"
  else
    say "安装：$pkg"
    apt-get install -y -- "$pkg" || die "安装 $pkg 失败"
  fi
}

# crowdsec_source_entry_kind <行>：分类自有源文件的一行，输出
# blank|comment|other|correct-deb|correct-src|stale。CrowdSec 条目
# 只认 deb/deb-src 行的 URI 字段（跳过 [options] 后第一个字段）为
# 官方仓库地址；注释（含前导空格）与行尾注释里出现旧地址不算条目
# （Codex 复审 P1-1：整份移除会误伤混排的其他源与注释）。
# correct = 系统段与代号都与 REPO_OS/REPO_CODENAME 一致；
# stale = 官方仓库条目但系统段或代号不一致（apt-get update 会被
# 它拖死）。
crowdsec_source_entry_kind() {
  local line="$1" trimmed
  trimmed="${line#"${line%%[![:space:]]*}"}"
  case "$trimmed" in
    '') echo blank; return 0 ;;
    '#'*) echo comment; return 0 ;;
  esac
  local -a f=()
  # 必须显式 IFS 空格+制表符：脚本顶层 IFS=$'\n\t' 不含空格，
  # 不写这里整行只切成一个字段，条目分类全错、自愈失效
  # （Codex 复审 v1.7.8 P1-1；桩此前用默认 IFS 抽函数测，漏检）。
  IFS=$' \t' read -r -a f <<< "$trimmed"
  local kind_word="${f[0]:-}"
  case "$kind_word" in
    deb|deb-src) ;;
    *) echo other; return 0 ;;
  esac
  local i=1
  # APT .list 用空白分隔选项，逗号只分隔同一选项的值：
  # [arch=amd64,arm64 signed-by=/path]。
  local -a opts=()
  case "${f[1]:-}" in
    '['*)
      while [ "$i" -lt "${#f[@]}" ]; do
        local _opt="${f[$i]}" _last=0
        case "$_opt" in
          *']') _last=1 ;;
        esac
        _opt="${_opt#\[}"; _opt="${_opt%\]}"
        if [ -n "$_opt" ]; then opts+=("$_opt"); fi
        i=$((i + 1))
        [ "$_last" -eq 1 ] && break
      done
      ;;
  esac
  local uri="${f[$i]:-}" codename="${f[$((i + 1))]:-}" os_seg=""
  case "$uri" in
    https://packagecloud.io/crowdsec/crowdsec/*|http://packagecloud.io/crowdsec/crowdsec/*)
      os_seg="${uri##*/crowdsec/crowdsec/}"
      os_seg="${os_seg%%/*}"
      ;;
    https://packagecloud.io/crowdsec/crowdsec|http://packagecloud.io/crowdsec/crowdsec)
      os_seg=""
      ;;
    *)
      echo other
      return 0
      ;;
  esac
  # correct 还须同时满足（Codex 复审 v1.7.8 边界）：arch 无限制或含
  # 本机架构（仅 arm64 的条目在 amd64 机上装不了包，不得挡住规范
  # 条目补写）、signed-by 指向预期 keyring、组件含 main。任一不满足
  # 按 stale 处理：移除后由 ensure 补规范条目（本文件归脚本管理）。
  local host_arch="${HOST_ARCH:-}"
  if [ -z "$host_arch" ]; then
    host_arch="$(dpkg --print-architecture)" || die "无法读取本机 APT 架构"
  fi
  [ -n "$host_arch" ] || die "本机 APT 架构为空"
  local arch_base="$host_arch" arch_add="" arch_remove="" signed_by=""
  local arch_ok=0 comp_ok=0 _o _j
  for _o in ${opts[@]+"${opts[@]}"}; do
    if [[ "$_o" != ?*=* ]] || [ -z "${_o#*=}" ]; then
      echo stale
      return 0
    fi
    case "$_o" in
      arch=*) arch_base="${_o#*=}" ;;
      arch+=*) arch_add="${_o#*=}" ;;
      arch-=*) arch_remove="${_o#*=}" ;;
      signed-by=*) signed_by="${_o#*=}" ;;
    esac
  done
  # APT 对同名选项取末值，再依次应用替换、添加和移除。
  if [[ ",$arch_base,$arch_add," == *",$host_arch,"* &&
        ",$arch_remove," != *",$host_arch,"* ]]; then
    arch_ok=1
  fi
  for ((_j = i + 2; _j < ${#f[@]}; _j++)); do
    case "${f[$_j]}" in
      '#'*) break ;;
      main) comp_ok=1 ;;
    esac
  done
  if [ "$os_seg" = "$REPO_OS" ] && [ "$codename" = "$REPO_CODENAME" ] \
      && [ "$arch_ok" -eq 1 ] && [ "$signed_by" = "$CROWDSEC_KEYRING" ] && [ "$comp_ok" -eq 1 ]; then
    if [ "$kind_word" = "deb" ]; then
      echo correct-deb
    else
      echo correct-src
    fi
  else
    echo stale
  fi
}

# update_crowdsec_source_file <heal|ensure>：条目级更新自有源文件，
# 自愈与写源共用（Codex 复审 P1-1）。只动确认归属的 CrowdSec 条目：
# stale 条目移除；ensure 模式下无 correct 的 deb 条目时补一条规范
# 条目（已有不重复添加）；其他源、注释、空行原样保留。heal 模式
# 只移除不补——此时 keyring 可能还没写好，补一条 signed-by 指向
# 不存在文件的条目会再次拖死 apt-get update；规范条目由
# setup_crowdsec_repo 在 keyring 就绪后补。无改动时不写文件；
# 改前 backup_file 备份（备份失败 die，阻止修改）；写文件走同目录
# 临时文件 + mv，权限 644。是否改动记在 CROWDSEC_SOURCE_CHANGED。
CROWDSEC_SOURCE_CHANGED=0
update_crowdsec_source_file() {
  local mode="$1"
  CROWDSEC_SOURCE_CHANGED=0
  local canonical="deb [signed-by=$CROWDSEC_KEYRING] https://packagecloud.io/crowdsec/crowdsec/$REPO_OS $REPO_CODENAME main"
  local dir tmp
  dir="$(dirname -- "$CROWDSEC_LIST")"
  if [ ! -f "$CROWDSEC_LIST" ]; then
    [ "$mode" = "heal" ] && return 0
    tmp="$(mktemp "$dir/.crowdsec-list.XXXXXX")" || die "无法在 $dir 创建临时文件"
    printf '%s\n' "$canonical" > "$tmp" || { rm -f -- "$tmp"; die "写 CrowdSec 源文件失败"; }
    chmod 644 "$tmp"
    mv -- "$tmp" "$CROWDSEC_LIST" || { rm -f -- "$tmp"; die "写 CrowdSec 源文件失败"; }
    CROWDSEC_SOURCE_CHANGED=1
    return 0
  fi
  local -a kept=()
  local line kind has_correct_deb=0
  while IFS= read -r line || [ -n "$line" ]; do
    kind="$(crowdsec_source_entry_kind "$line")"
    case "$kind" in
      stale)
        CROWDSEC_SOURCE_CHANGED=1
        ;;
      correct-deb)
        has_correct_deb=1
        kept+=("$line")
        ;;
      *)
        kept+=("$line")
        ;;
    esac
  done < "$CROWDSEC_LIST"
  if [ "$mode" = "ensure" ] && [ "$has_correct_deb" -eq 0 ]; then
    kept+=("$canonical")
    CROWDSEC_SOURCE_CHANGED=1
  fi
  [ "$CROWDSEC_SOURCE_CHANGED" -eq 0 ] && return 0
  backup_file "$CROWDSEC_LIST"
  tmp="$(mktemp "$dir/.crowdsec-list.XXXXXX")" || die "无法在 $dir 创建临时文件"
  if [ "${#kept[@]}" -gt 0 ]; then
    printf '%s\n' "${kept[@]}" > "$tmp" || { rm -f -- "$tmp"; die "写 CrowdSec 源文件失败"; }
  else
    : > "$tmp" || { rm -f -- "$tmp"; die "写 CrowdSec 源文件失败"; }
  fi
  chmod 644 "$tmp"
  mv -- "$tmp" "$CROWDSEC_LIST" || { rm -f -- "$tmp"; die "写 CrowdSec 源文件失败"; }
  return 0
}

heal_stale_crowdsec_source() {
  # 自愈：上次运行若在写源后失败（如仓库代号不存在），会留下一个指向
  # 不存在仓库的源条目，之后每次 apt-get update 都被它拖死，连重跑
  # 都进不了写源那一步（2026-12-11 Ubuntu 26.04 真机验收实证）。首次刷新
  # 前条目级检查自有源文件：只移除系统段/代号不一致的 CrowdSec
  # 条目，其他源与注释原样保留（Codex 复审 P1-1）；规范条目稍后由
  # setup_crowdsec_repo 在 keyring 就绪后写入。
  [ -f "$CROWDSEC_LIST" ] || return 0
  update_crowdsec_source_file heal
  if [ "$CROWDSEC_SOURCE_CHANGED" -eq 1 ]; then
    warn "发现上次运行残留的 CrowdSec 源条目（与 $REPO_OS/$REPO_CODENAME 不一致），已备份并移除该条目，其他源与注释保留；稍后按正确代号写入"
  fi
}

install_prereqs() {
  heal_stale_crowdsec_source
  apt_update
  # python3-systemd 是 fail2ban 的 systemd 后端必需的（Ubuntu 22.04 默认没装，
  # 缺了它后端直接起不来；24.04+/Debian 同样需要）。
  local p
  for p in curl gnupg ca-certificates apt-transport-https python3 python3-systemd iproute2 ufw fail2ban; do
    ensure_pkg "$p"
  done
  # 快照时 ufw 未装、这里刚装好：立刻捕获软件包初始文件（内容就是 UFW 软件包
  # 自带的默认内容），回滚时“已安装但停用”就恢复它们；不捕获的话回滚只能删掉
  # /etc/default/ufw，留下一个缺配置文件的半成品包（Codex 第五轮复审 P1）。
  # 快照时 ufw 已装则不捕获——那时已有备份文件，回滚走备份。
  if [ "$UFW_INSTALLED_BEFORE" -eq 0 ] && command -v ufw >/dev/null 2>&1; then
    [ -f /etc/ufw/user.rules ] && [ ! -f "${BACKUP_DIR}/user-rules-initial" ] \
      && cp -a -- /etc/ufw/user.rules "${BACKUP_DIR}/user-rules-initial" 2>/dev/null || true
    [ -f /etc/ufw/user6.rules ] && [ ! -f "${BACKUP_DIR}/user6-rules-initial" ] \
      && cp -a -- /etc/ufw/user6.rules "${BACKUP_DIR}/user6-rules-initial" 2>/dev/null || true
    [ -f /etc/default/ufw ] && [ ! -f "${BACKUP_DIR}/default-ufw-initial" ] \
      && cp -a -- /etc/default/ufw "${BACKUP_DIR}/default-ufw-initial" 2>/dev/null || true
  fi
}

# verified_candidate <包名>：返回核验通过的候选版本（来自官方仓库完整路径
# packagecloud.io/crowdsec/crowdsec），否则退出。只打印版本号到 stdout，
# 供调用方用 $() 捕获（不要在这里 say，stdout 会被调用方拿走）。
verified_candidate() {
  local pkg="$1" cand cand_esc policy_out cand_src
  policy_out="$(apt-cache policy "$pkg" 2>/dev/null)" || die "无法查询 $pkg 的 APT 候选版本与来源"
  cand="$(awk '$1 == "Candidate:" {print $2; exit}' <<<"$policy_out")"
  [ -n "$cand" ] && [ "$cand" != "(none)" ] || die "apt 里没有 $pkg 候选版本"
  cand_esc="$(printf '%s' "$cand" | sed 's/[][\\.^$*+?(){}|]/\\&/g')"
  # 版本表里候选版本行的下一行就是最高优先级来源，必须是官方仓库完整路径。
  cand_src="$(grep -A1 -E "^[ *]*${cand_esc} [0-9]+" <<<"$policy_out" || true)"
  if ! grep -qF "packagecloud.io/crowdsec/crowdsec" <<<"$cand_src"; then
    die "$pkg 候选版本 $cand 不是来自 CrowdSec 官方仓库（packagecloud.io/crowdsec/crowdsec）"
  fi
  printf '%s' "$cand"
}

# verify_pkg_origin <包名>：核验并打印候选版本与来源（供安装前展示）。
verify_pkg_origin() {
  local pkg="$1" cand
  cand="$(verified_candidate "$pkg")"
  say "$pkg 候选版本：$cand（packagecloud.io/crowdsec/crowdsec）"
}

# verify_installed_origin <包名> <版本>：装完复核已装版本的来源。
# 文件来源的绑定在安装前已完成（install_versioned 里下载 .deb 并用官方
# 仓库 Packages 文件的 SHA256 核对过，装的就是那个文件）；这里只复核：
# 已装版本块里至少有一行官方仓库来源（dpkg 状态行不算来源）。
# 注意：apt-cache policy 的版本块会列出所有提供该版本的仓库，所以
# “块内全是官方”不能作为装完的判定口径——双仓库同版本时块内必然还有
# 另一仓库的行；只核“官方源在块内”（v1.4.0，Codex 第四轮复审 P1）。
# 跳过安装的判定用 installed_origin_verified（policy 官方源唯一 + apt 历史
# 记录 + 在盘文件与官方 .deb 重哈希比对，三者缺一不可），见 install_versioned；
# 任一条件不满足时一律重装，不做 md5sums 清单记录比对。
verify_installed_origin() {
  local pkg="$1" ver="$2" in_block=0 line first second _
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in '*** '*) line="${line#\*\*\* }" ;; esac
    [ -n "$line" ] || continue
    IFS=' ' read -r first second _ <<< "$line" || true
    # 版本行：第一字段是版本号、第二字段是优先级数字；任何版本行都结束当前块。
    if [ -n "$first" ] && [ -n "$second" ]; then
      case "$second" in *[!0-9]* | '') ;; *)
        in_block=0
        [ "$first" = "$ver" ] && in_block=1
        continue
        ;;
      esac
    fi
    if [ "$in_block" -eq 1 ]; then
      case "$line" in
        *packagecloud.io/crowdsec/crowdsec*) return 0 ;;
      esac
    fi
  done < <(apt-cache policy "$pkg" 2>/dev/null || true)
  die "$pkg 已装版本 $ver 的版本块里没有 CrowdSec 官方仓库来源（packagecloud.io/crowdsec/crowdsec）"
}

# installed_policy_official_only <包名> <版本>：apt-cache policy 的已装版本块里，
# 官方仓库是否是唯一的仓库来源（忽略 dpkg 状态行）。双仓库提供同一版本、
# 其他仓库提供同版本时返回失败——policy 输出本身无法区分安装包到底从哪个
# 仓库来（Codex 第三轮复审 P1）。注意：/var/lib/dpkg/status 行是 dpkg 已安装
# 状态记录，不是外部仓库来源，解析时忽略；纯本地 .deb 因此 total=0，仍返回
# 失败（Gemini 第四轮复审 P1：不忽略它会让单官方仓库也误判为来源未验证，
# 每次重复运行都强制重装，破坏幂等性）。
# 注意：本函数单独成立不代表“来源已验证”——本地 .deb 装的同版本包在 policy
# 里与仓库装的长得一样（官方源行 + 100 /var/lib/dpkg/status），必须再有
# installed_in_apt_history 的记录与 installed_files_match_official 的在盘
# 文件比对，三者缺一不可才算验证；任一条件不满足时一律重装
# （Codex 第五轮复审 P2、第六轮复审 P2-1；md5sums 清单记录比对分支已移除，
# 见 installed_origin_verified）。
installed_policy_official_only() {
  local pkg="$1" ver="$2" line first second _ total=0 official=0 in_ver=0
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in '*** '*) line="${line#\*\*\* }" ;; esac
    [ -n "$line" ] || continue
    IFS=' ' read -r first second _ <<< "$line" || true
    # 版本行：第一字段是版本号、第二字段是优先级数字；任何版本行都结束当前块。
    if [ -n "$first" ] && [ -n "$second" ]; then
      case "$second" in *[!0-9]* | '') ;; *)
        in_ver=0
        [ "$first" = "$ver" ] && in_ver=1
        continue
        ;;
      esac
    fi
    if [ "$in_ver" -eq 1 ]; then
      case "$line" in
        [0-9]*)
          case "$line" in
            *'/var/lib/dpkg/status'*)
              # dpkg 已安装状态记录，不是外部仓库来源：忽略（不计 total）。
              # 忽略后纯本地 .deb 的 total=0，仍被末尾 [ "$total" -gt 0 ] 拦截。
              ;;
            *'://'*)
              total=$((total + 1))
              case "$line" in *packagecloud.io/crowdsec/crowdsec*) official=$((official + 1)) ;; esac
              ;;
            *)
              # 数字开头的非 URL 行（如本地 .deb 路径）：算作一个未验证来源。
              total=$((total + 1))
              ;;
          esac
          ;;
        *) in_ver=0 ;;
      esac
    fi
  done < <(apt-cache policy "$pkg" 2>/dev/null || true)
  [ "$total" -gt 0 ] && [ "$official" -eq "$total" ]
}

# installed_in_apt_history <包名> <版本>：/var/log/apt/history.log（及轮转的
# .gz）里是否有 apt 安装/升级/重装/降级该包到该版本的记录。dpkg -i 直接装的
# 本地 .deb 不会进 history.log，但 apt-get install ./本地.deb 会（记为
# Install:），所以历史记录本身不能证明来源——有记录只说明该版本是经 apt
# 装的，须再结合 installed_policy_official_only（官方源是唯一仓库来源）
# 与 installed_files_match_official（在盘文件与官方 .deb 重哈希比对）
# 才算可验证。重装/降级也要匹配：脚本对本地 .deb 或非官方包执行
# apt-get install -y --allow-downgrades --reinstall 后，APT 写的是
# Reinstall:（或 Downgrade:），只匹配 Install:/Upgrade: 会让下次重复运行
# 查不到记录而再次重装（Gemini 第六轮复审 P2）。
# APT_HISTORY_LOG 仅供桩测试覆盖，生产默认 /var/log/apt/history.log。
installed_in_apt_history() {
  local pkg="$1" ver="$2" esc_ver hist_text n
  local hist="${APT_HISTORY_LOG:-/var/log/apt/history.log}"
  local -a hist_files=()
  [ -f "$hist" ] && hist_files+=("$hist")
  local f
  for f in "$hist".*.gz; do [ -f "$f" ] && hist_files+=("$f"); done
  [ "${#hist_files[@]}" -gt 0 ] || return 1
  esc_ver="$(printf '%s' "$ver" | sed -e 's/[.[\*^$+?(){}|]/\\&/g')"
  # 注意：不用 grep -q（读到第一行就退出会让 zgrep 写管道时 SIGPIPE 141，
  # set -o pipefail 下整个管道会被判失败，见 v1.2.0 的同类教训）；改用
  # grep -c 读完全部输入再计数。
  hist_text="$(zgrep -h -E '^(Install|Upgrade|Reinstall|Downgrade):' "${hist_files[@]}" 2>/dev/null || true)"
  n="$(printf '%s' "$hist_text" | grep -E -c "(^|[ ,])${pkg}:[^ ,]* \\([^)]*${esc_ver}[,)]" || true)"
  [ "$n" -gt 0 ]
}

# installed_files_match_official <包名> <版本>：在盘文件与官方 .deb 逐一重哈希比对。
# 跳过安装的证据必须与实际安装的包绑定——apt 历史只能证明曾执行安装，policy
# 只能证明官方源是唯一候选来源；`apt-get install ./本地.deb` 的历史记录 +
# 仅列官方源的 policy 能同时满足这两条（Codex 第六轮复审 P2-1），所以再加
# 这一道：在盘文件的实际内容必须与已核验哈希的官方 .deb 一致。
# 做法：apt-get download 取官方候选版 .deb，先用官方仓库 Packages 的 SHA256
# 核对该 .deb 文件本身（与 install_versioned 同一绑定）；再从该 .deb 的 control
# 区取内嵌的文件哈希清单（md5sums），对磁盘上的实际文件逐个重算 md5 比对。
# conffiles 除外——配置文件本就是给本地改的（CrowdSec 配置也会改它们），改过
# 不代表包被换过。双向核对：官方清单里的每个非 conffiles 文件在盘上须存在且
# 哈希一致；`dpkg -L` 列出的每个在盘常规文件也须在官方清单里且哈希一致
# （本地 .deb 多塞一个木马文件也会被发现）。任一文件缺失、哈希不符、取不到
# 官方清单、或官方 .deb 本身核不过时返回失败，调用方按官方包重装。
# md5sums 只覆盖常规文件，符号链接不在其中——只比哈希会漏掉链接目标被换
# （Codex 第七轮复审 P2）。链接目标、文件类型、权限位另从 `dpkg-deb -c`
# 的内容清单核对：官方链接在盘上须是链接且目标一致，多塞的链接、目标被换、
# 链接与常规文件互换都走重装；常规文件权限位须与清单一致。目录只核对类型
# 与存在，不核对权限位——目录常为多包共有，dpkg 对已存在的目录不一定重设
# 权限，强制比对会在重复运行时反复重装。
# 注意：这不是 v1.5.0 删掉的 md5sums 清单比对——那次是两个清单记录的比对，
# 不对在盘文件重哈希，伪造的 md5sums 能过；本次是对磁盘实际文件逐个重算哈希
# 再与官方 .deb 内嵌清单比对，伪造清单改不了在盘文件的哈希结果。
# PKG_FILES_ROOT 仅供桩测试覆盖，生产默认 /。
installed_files_match_official() {
  local pkg="$1" ver="$2" root="${PKG_FILES_ROOT:-/}"
  local dl_dir deb_file want_sha deb_sha ctrl_dir
  local -A want_md5=()
  local -A is_conffile=()
  dl_dir="$(mktemp -d)" || die "无法创建临时目录"
  chmod 700 "$dl_dir"
  TMP_DIRS+=("$dl_dir")
  (cd "$dl_dir" && apt-get download -- "$pkg=$ver" >/dev/null 2>&1) || return 1
  deb_file=""
  for deb_file in "$dl_dir"/"$pkg"_*.deb; do [ -f "$deb_file" ] && break; done
  [ -n "$deb_file" ] && [ -f "$deb_file" ] || return 1
  want_sha="$(official_repo_sha256 "$pkg" "$ver" || true)"
  [ -n "$want_sha" ] || return 1
  deb_sha="$(sha256sum -- "$deb_file" | awk '{print $1}')"
  [ "$deb_sha" = "$want_sha" ] || return 1
  ctrl_dir="$(mktemp -d)" || die "无法创建临时目录"
  chmod 700 "$ctrl_dir"
  TMP_DIRS+=("$ctrl_dir")
  dpkg-deb -e "$deb_file" "$ctrl_dir" 2>/dev/null || return 1
  [ -f "$ctrl_dir/md5sums" ] || return 1
  local line hash path
  # conffiles：control 区的 conffiles 文件，一行一个绝对路径。
  if [ -f "$ctrl_dir/conffiles" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      [ -n "$line" ] || continue
      is_conffile["${line#/}"]=1
    done < "$ctrl_dir/conffiles"
  fi
  # md5sums：`<md5><空格><空格|*> <相对路径>`，一行一个。
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    hash="${line%% *}"
    path="${line#* }"
    path="${path# }"
    case "$path" in '*'*) path="${path#\*}" ;; esac
    [ -n "$hash" ] && [ -n "$path" ] || return 1
    want_md5["$path"]="$hash"
  done < "$ctrl_dir/md5sums"
  # 官方清单里至少要有一条可比对的哈希，否则无法绑定，直接失败。
  [ "${#want_md5[@]}" -gt 0 ] || return 1
  # 官方 .deb 的完整内容清单（dpkg-deb -c）：类型/权限/路径/链接目标。
  # 取不到清单时按证据不足走重装，不得默认通过。
  local -A official_type=() official_mode=() official_link=()
  local content content_line c_type c_mode c_path c_target c_rest
  content="$(dpkg-deb -c "$deb_file" 2>/dev/null || true)"
  [ -n "$content" ] || return 1
  while IFS= read -r content_line || [ -n "$content_line" ]; do
    [ -n "$content_line" ] || continue
    # dpkg-deb -c：`<权限> <属主/组> <大小> <日期> <时间> <路径>[ -> <目标>]`，
    # 前 5 个字段不含空格，路径从第 6 个字段起（awk 的 sub 只去前 5 段，
    # 路径里有空格也不怕；花括号量词一个不用，mawk/gawk 通用）。
    c_mode="${content_line%% *}"
    c_rest="$(printf '%s' "$content_line" | awk '{ rest=$0; if (sub(/^[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ +/, "", rest) == 0) rest=""; print rest }')"
    [ -n "$c_rest" ] || return 1
    case "$c_rest" in
      *' -> '*) c_path="${c_rest% -> *}"; c_target="${c_rest##* -> }" ;;
      *) c_path="$c_rest"; c_target="" ;;
    esac
    c_path="${c_path#./}"
    c_path="${c_path%/}"
    [ -n "$c_path" ] || continue
    c_type="${c_mode:0:1}"
    case "$c_type" in
      l) official_link["$c_path"]="$c_target" ;;
      d) official_type["$c_path"]="d"; official_mode["$c_path"]="$c_mode" ;;
      -) official_type["$c_path"]="f"; official_mode["$c_path"]="$c_mode" ;;
      *) return 1 ;;
    esac
  done <<< "$content"
  local f actual actual_mode link_target
  # 方向一：官方清单里的每个非 conffiles 文件，在盘上须存在且哈希一致。
  for path in "${!want_md5[@]}"; do
    [ -n "${is_conffile["$path"]:-}" ] && continue
    f="$root/$path"
    [ -f "$f" ] && [ ! -L "$f" ] || return 1
    actual="$(md5sum -- "$f" 2>/dev/null | awk '{print $1}' || true)"
    [ "$actual" = "${want_md5["$path"]}" ] || return 1
    # 权限位须与官方 .deb 内容清单一致（conffiles 除外，见上）。
    [ -n "${official_mode["$path"]:-}" ] || return 1
    actual_mode="$(stat -c %A -- "$f" 2>/dev/null || true)"
    [ "$actual_mode" = "${official_mode["$path"]}" ] || return 1
  done
  # 方向一补充：官方清单里的每条符号链接，在盘上须是链接且目标一致；
  # 每个目录须存在且确为目录（链接被换成常规文件、目标被换、缺失都走重装）。
  for path in "${!official_link[@]}"; do
    f="$root/$path"
    [ -L "$f" ] || return 1
    link_target="$(readlink -- "$f" 2>/dev/null || true)"
    [ "$link_target" = "${official_link["$path"]}" ] || return 1
  done
  for path in "${!official_type[@]}"; do
    [ "${official_type["$path"]}" = "d" ] || continue
    f="$root/$path"
    [ -d "$f" ] && [ ! -L "$f" ] || return 1
  done
  # 方向二：dpkg -L 列出的每个在盘常规文件，须在官方清单里且哈希一致。
  local installed_list
  installed_list="$(dpkg -L "$pkg" 2>/dev/null || true)"
  [ -n "$installed_list" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    path="${line#/}"
    [ -n "${is_conffile["$path"]:-}" ] && continue
    f="$root/$path"
    if [ -L "$f" ]; then
      # 在盘符号链接：须在官方链接清单里且目标一致（多塞的链接、目标被换都走重装）。
      [ -n "${official_link["$path"]:-}" ] || return 1
      link_target="$(readlink -- "$f" 2>/dev/null || true)"
      [ "$link_target" = "${official_link["$path"]}" ] || return 1
      continue
    fi
    [ -f "$f" ] || continue
    [ -n "${want_md5["$path"]:-}" ] || return 1
    actual="$(md5sum -- "$f" 2>/dev/null | awk '{print $1}' || true)"
    [ "$actual" = "${want_md5["$path"]}" ] || return 1
    [ -n "${official_mode["$path"]:-}" ] || return 1
    actual_mode="$(stat -c %A -- "$f" 2>/dev/null || true)"
    [ "$actual_mode" = "${official_mode["$path"]}" ] || return 1
  done <<< "$installed_list"
  return 0
}

# installed_origin_verified <包名> <版本>：已装版本的来源是否已验证为官方仓库。
# 跳过安装的唯一条件（见 install_versioned），三条缺一不可：
#   1. policy 版本块里官方仓库是唯一仓库来源（installed_policy_official_only）；
#   2. apt 历史里有安装/升级/重装/降级该包到该版本的记录（installed_in_apt_history）；
#   3. 在盘文件与已核验哈希的官方 .deb 逐一重哈希一致（installed_files_match_official）。
# 只有 policy 口径（官方源是唯一仓库来源）而无历史记录时，标为来源未知，
# 调用方按官方包重装，不得直接跳过——本地 .deb 装的同版本包在 policy 里与
# 仓库装的长得一样（官方源行 + 100 /var/lib/dpkg/status），只看 policy 会
# 误判为已验证（Codex 第五轮复审 P2）。而历史 + policy 两条都满足仍不够：
# `apt-get install ./本地.deb` 也会在 history.log 里留下 Install: 记录
# （Codex 第六轮复审 P2-1），所以必须再有第 3 条——在盘文件的实际哈希与
# 官方 .deb 内嵌清单逐一比对，任一文件缺失或不符就重装。
# 注意：md5sums 清单记录比对分支已移除（独立核查后：该比对是两个 md5sums 清单的
# 记录比对，不是对在盘文件重新哈希，刻意伪造 md5sums 的恶意 .deb 理论上能
# 通过；本次的比对是对磁盘实际文件逐个重算哈希，不是一回事）。
installed_origin_verified() {
  installed_policy_official_only "$1" "$2" && installed_in_apt_history "$1" "$2" && installed_files_match_official "$1" "$2"
}

# 配置 CrowdSec 官方仓库：下载 GPG 密钥 -> 验完整指纹 -> 只导出预期公钥写 keyring
# -> 写源与 pin。全程不执行下载到的任何内容；密钥只是公钥文件。
setup_crowdsec_repo() {
  # 系统识别守卫：REPO_OS/REPO_CODENAME 为空时不得写源——否则写出 URL 段
  # 为空的残缺源，之后全部 apt 命令报 Malformed entry 直至删掉该文件
  # （核查 O-1）。主流程里 detect_os 必然先跑且代号为空时直接 die，
  # 这里是防直接调用与后人改动。
  [ -n "$REPO_OS" ] && [ -n "$REPO_CODENAME" ] || die "系统识别未完成（REPO_OS/REPO_CODENAME 为空），请先执行 detect_os"
  say "配置 CrowdSec 官方仓库（packagecloud.io/crowdsec/crowdsec）..."
  local key_tmp gnupg_home fpr
  key_tmp="$(mktemp)" || die "无法创建临时文件"
  TMP_FILES+=("$key_tmp")
  curl -fsSL --max-time 30 "https://packagecloud.io/crowdsec/crowdsec/gpgkey" -o "$key_tmp" \
    || die "下载 CrowdSec GPG 密钥失败"
  # 先导入临时 keyring，再按指纹核对、只导出预期那一把公钥：
  # 即使下载文件里混进别的密钥，也不会进系统 keyring。
  # 注意：签名密钥是子密钥（key ID 9EB2753BF09DFB77），核对的是它的完整指纹。
  gnupg_home="$(mktemp -d)" || die "无法创建临时目录"
  chmod 700 "$gnupg_home"
  TMP_DIRS+=("$gnupg_home")
  GNUPGHOME="$gnupg_home" gpg --batch --quiet --import "$key_tmp" 2>/dev/null \
    || die "导入下载的 GPG 密钥失败"
  fpr="$(GNUPGHOME="$gnupg_home" gpg --batch --list-keys --with-colons 2>/dev/null \
    | awk -F: '$1 == "fpr" {print $10}' | grep -x "$CROWDSEC_GPG_FPR" || true)"
  [ -n "$fpr" ] || die "下载的 GPG 密钥里没有期望的指纹 $CROWDSEC_GPG_FPR（密钥可能已轮换，见 README 密钥轮换一节）"
  say "GPG 密钥指纹已核对：$fpr"
  install -d -m 755 /etc/apt/keyrings
  # 覆盖 keyring 前先备份原文件（加固前已有 keyring 时，升级失败或卸载要能恢复）。
  backup_file "$CROWDSEC_KEYRING"
  # gpg --export 默认已是二进制格式，不需要 --dearmor；第二段管道没设
  # GNUPGHOME 会顺带创建 /root/.gnupg，所以直接导出到文件。
  GNUPGHOME="$gnupg_home" gpg --batch --yes --export -o "$CROWDSEC_KEYRING" "$fpr" \
    || die "生成 CrowdSec keyring 失败"
  chmod 644 "$CROWDSEC_KEYRING"
  backup_file "$CROWDSEC_PIN"
  # 条目级写源（与自愈共用 update_crowdsec_source_file）：只移除
  # stale 的 CrowdSec 条目、无 correct deb 条目时补规范条目，其他
  # 源与注释原样保留，不再整份重写（Codex 复审 P1-1）。
  update_crowdsec_source_file ensure
  printf 'Package: crowdsec crowdsec-firewall-bouncer-nftables\nPin: origin "packagecloud.io"\nPin-Priority: 1001\n' > "$CROWDSEC_PIN"
  chmod 644 "$CROWDSEC_PIN"
  apt_update
  # 分别确认两个包的候选版本确实来自 CrowdSec 官方仓库（而不是系统自带的老版本）。
  verify_pkg_origin crowdsec
  verify_pkg_origin crowdsec-firewall-bouncer-nftables
}

# read_packages_index <索引文件> <包名> <版本> <本机架构>：从一个 Packages 索引
# （未压缩，或 .gz/.xz/.lz4/.zst/.bz2 压缩）里取指定包、版本、架构的 SHA256。
# 有 /usr/lib/apt/apt-helper 时用它 cat-file 读取（自动解压）；没有时只能直接
# 读未压缩文件，压缩文件跳过（不得把二进制当文本解析，更不得静默放行）。
# 架构过滤：只取 Architecture 与本机架构一致或为 all 的记录——multi-arch 下
# binary-amd64 的文件按字母序排在 binary-arm64 前，不按架构过滤会取到错误
# 架构的 SHA256（Gemini 第五轮复审 P2）。awk 不提前 exit（读完全部输入再
# 输出），避免上游 printf 写管道时 SIGPIPE 141（set -o pipefail 下的同类教训
# 见 v1.2.0 的 ufw status | grep -q）。
# APT_HELPER 仅供桩测试覆盖，生产默认 /usr/lib/apt/apt-helper。
read_packages_index() {
  local f="$1" pkg="$2" ver="$3" target_arch="$4" content=""
  local apt_helper="${APT_HELPER:-/usr/lib/apt/apt-helper}"
  if [ -x "$apt_helper" ]; then
    content="$("$apt_helper" cat-file "$f" 2>/dev/null || true)"
  else
    case "$f" in *.gz|*.xz|*.lz4|*.zst|*.bz2) return 1 ;; esac
    content="$(cat "$f" 2>/dev/null || true)"
  fi
  [ -n "$content" ] || return 1
  printf '%s' "$content" | awk -v pkg="$pkg" -v ver="$ver" -v arch="$target_arch" '
    BEGIN { RS=""; FS="\n"; found="" }
    {
      p=""; v=""; s=""; a=""
      for (i=1; i<=NF; i++) {
        if ($i ~ /^Package: /) p=substr($i, 10)
        else if ($i ~ /^Version: /) v=substr($i, 10)
        else if ($i ~ /^SHA256: /) s=substr($i, 9)
        else if ($i ~ /^Architecture: /) a=substr($i, 15)
      }
      if (found == "" && p == pkg && v == ver && s != "" && (a == arch || a == "all")) found = s
    }
    END { if (found != "") print found }'
}

# apt_get_official_index <本机架构>：用 apt-get indextargets 定位 CrowdSec
# 官方仓库、发行版、本机架构对应的 Packages 索引文件（本机路径），找不到返回
# 失败。Filename 字段是 indextargets 给出的本机路径；缺失时按 URI 推导
# （去掉 scheme、斜杠换下划线，拼到 lists 目录下）。四元匹配（Codex 第六轮
# 复审 P2-2）：仓库 URL 是官方源的本系统段
# （packagecloud.io/crowdsec/crowdsec/<REPO_OS>，完整仓库地址核对，
# 同代号的另一系统索引不得采用，Codex 复审 P2-2）、发行版 Codename 与
# 仓库代号一致、组件为 main（本脚本源文件里写的组件）、架构为本机架构
# 或 all——四条同时满足才取；Bookworm 机上排在前面的 Jammy 索引
# （Codename 不符）不得采用。与后备路径 official_index_filename_matches
# 用同一套条件。awk 不提前 exit，理由同 read_packages_index（避免
# apt-get indextargets 写管道时 SIGPIPE 141）。
apt_get_official_index() {
  local target_arch="$1"
  local lists_dir="${APT_LISTS_DIR:-/var/lib/apt/lists}"
  apt-get indextargets 2>/dev/null | awk -v arch="$target_arch" -v dir="$lists_dir" -v codename="$REPO_CODENAME" -v repo_os="$REPO_OS" '
    BEGIN { RS=""; FS="\n"; found="" }
    {
      uri=""; file=""; id=""; a=""; code=""; comp=""
      for (i=1; i<=NF; i++) {
        if ($i ~ /^Repo-URI: /) uri=substr($i, 11)
        else if ($i ~ /^Filename: /) file=substr($i, 11)
        else if ($i ~ /^Identifier: /) id=substr($i, 13)
        else if ($i ~ /^Architecture: /) a=substr($i, 15)
        else if ($i ~ /^Codename: /) code=substr($i, 11)
        else if ($i ~ /^Component: /) comp=substr($i, 12)
      }
      # Repo-URI 规范化后精确比较（去尾斜杠），不用子串/正则匹配：
      # 子串会把 packagecloud.io.evil.example 这类同前缀主机也放进来
      # （Codex 复审 v1.7.8 边界）。
      sub(/\/$/, "", uri)
      if (found == "" && id == "Packages" && (a == arch || a == "all") && code == codename && comp == "main" && (uri == "https://packagecloud.io/crowdsec/crowdsec/" repo_os || uri == "http://packagecloud.io/crowdsec/crowdsec/" repo_os)) {
        if (file != "") found = file
        else if (uri != "") {
          sub(/^https?:\/\//, "", uri)
          gsub(/\//, "_", uri)
          found = dir "/" uri
        }
      }
    }
    END { if (found != "") print found }'
}

# official_index_filename_matches <lists 文件名> <本机架构>：后备查找的四元匹配——
# 文件名须同时满足：官方仓库（packagecloud.io/crowdsec/crowdsec + 本脚本源
# 文件里写的系统段 REPO_OS）、发行版与仓库代号 REPO_CODENAME 一致、
# 组件 main、架构为本机架构。
# 与 apt_get_official_index 用同一套条件（Codex 第六轮复审 P2-2）。
official_index_filename_matches() {
  case "${1##*/}" in
    packagecloud.io_crowdsec_crowdsec_"${REPO_OS}"_dists_"${REPO_CODENAME}"_main_binary-"${2}"_Packages*) return 0 ;;
  esac
  return 1
}

# official_repo_sha256 <包名> <版本>：从官方仓库的 Packages 索引里取该版本
# .deb 的 SHA256。优先用 apt-get indextargets 定位官方仓库、发行版、本机架构
# 对应的索引，再用 apt-helper cat-file 读取（自动解压，兼容 Packages.gz /
# Packages.lz4 等压缩索引）；indextargets 找不到或文件里没有该记录时，回退
# 直接遍历 lists 目录下的官方仓库 Packages（含压缩后缀），后备查找同样只取
# 四元匹配的文件（见 official_index_filename_matches），无符合条件的索引时
# 明确失败，不得退而取先出现的其他发行版索引；apt-helper 不存在
# 时只能读未压缩文件。全部候选都找不到时返回失败，调用方直接退出，不静默
# 放行（Codex 第五轮复审 P1、Gemini 第五轮复审 P2、Codex 第六轮复审 P2-2）。
# APT_LISTS_DIR 仅供桩测试覆盖，生产默认 /var/lib/apt/lists。
official_repo_sha256() {
  local pkg="$1" ver="$2" f sha target_arch idx_file
  local lists_dir="${APT_LISTS_DIR:-/var/lib/apt/lists}"
  target_arch="$(dpkg --print-architecture 2>/dev/null || true)"
  if [ -z "$target_arch" ]; then
    warn "无法确定本机架构（dpkg --print-architecture 失败），无法核对官方包哈希"
    return 1
  fi
  idx_file="$(apt_get_official_index "$target_arch" || true)"
  if [ -n "$idx_file" ] && [ -f "$idx_file" ]; then
    sha="$(read_packages_index "$idx_file" "$pkg" "$ver" "$target_arch" || true)"
    if [ -n "$sha" ]; then
      printf '%s' "$sha"
      return 0
    fi
  fi
  for f in "$lists_dir"/*packagecloud.io_crowdsec_crowdsec*Packages*; do
    [ -f "$f" ] || continue
    official_index_filename_matches "$f" "$target_arch" || continue
    sha="$(read_packages_index "$f" "$pkg" "$ver" "$target_arch" || true)"
    if [ -n "$sha" ]; then
      printf '%s' "$sha"
      return 0
    fi
  done
  return 1
}

# install_versioned <包名> <期望版本>：
# 核验与安装必须锁死同一个精确版本：先核验官方仓库候选版（verified_candidate），
# 候选版不低于期望才按该精确版本安装；装完再核对已装版本与来源一致。
# 精确版本装不上直接退出，绝不悄悄装另一源的版本（v1.1.0 的 madison 前缀
# 匹配 + 候选版回退会在此脱节：验的是 1.8.3-1，装的却是另一源的 1.8.2-1）。
# 安装时绑定官方包文件：先 apt-get download 取得候选版 .deb，再用官方仓库
# Packages 文件的 SHA256 核对，通过后才装这个文件（v1.4.0，Codex 第四轮
# 复审 P1）；装完核对已装版本 + 版本块里有官方源，文件来源靠安装前的哈希绑定。
install_versioned() {
  local pkg="$1" want="$2" ver="" installed=""
  installed="$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null || echo "")"
  if [ -n "$installed" ] && dpkg --compare-versions "$installed" ge "$want" 2>/dev/null; then
    # 已装版本达标时也不能只凭 policy 直接跳过：本地 .deb 装的同版本包在
    # policy 里与仓库装的长得一样（官方源行 + 100 /var/lib/dpkg/status），
    # 只有三条都满足才算来源已验证——policy 版本块里官方源是唯一仓库来源、
    # history.log 里有 apt 安装/升级/重装/降级该包到该版本的记录、在盘文件
    # 与已核验哈希的官方 .deb 逐一重哈希一致（conffiles 除外）。任一条件
    # 不满足都标为来源未知，下载官方包核对哈希后直接重装，本地 .deb 一律
    # 重装，无例外（Codex 第五轮复审 P2、第六轮复审 P2-1；见
    # installed_origin_verified）。
    if installed_origin_verified "$pkg" "$installed"; then
      say "已装 $pkg $installed（不低于期望 $want，来源已验证为官方仓库：apt 历史记录 + 官方源唯一），跳过安装"
      return 0
    fi
    warn "已装 $pkg $installed（不低于期望 $want），但无可验证的官方安装记录；下载官方包核对哈希后重装"
  fi
  ver="$(verified_candidate "$pkg")"
  if ! dpkg --compare-versions "$ver" ge "$want" 2>/dev/null; then
    die "$pkg 官方仓库候选版本 $ver 低于期望 $want，无法安装"
  fi
  say "安装 $pkg=$ver（核验通过的官方仓库候选版，期望 $want）"
  # 安装包绑定到官方仓库记录：先 apt-get download 取得候选版 .deb，
  # 再用官方仓库 Packages 文件里的 SHA256 核对——双仓库同版本时，
  # apt 自己的校验只认它下载的那个源，额外这一步才确认文件内容就是
  # 官方仓库发布的那一个；哈希对不上直接退出，不装。
  # 注意：哈希核对的是下载到的这个 .deb 文件本身，装的就是它
  # （apt-get install 直接传 .deb 路径），装完再核版本 + 版本块里有官方源。
  local dl_dir deb_file deb_sha want_sha
  dl_dir="$(mktemp -d)" || die "无法创建临时目录"
  chmod 700 "$dl_dir"
  TMP_DIRS+=("$dl_dir")
  (cd "$dl_dir" && apt-get download -- "$pkg=$ver" >/dev/null) \
    || die "下载 $pkg=$ver 失败（apt-get download）"
  deb_file=""
  for deb_file in "$dl_dir"/"$pkg"_*.deb; do [ -f "$deb_file" ] && break; done
  [ -n "$deb_file" ] && [ -f "$deb_file" ] || die "下载 $pkg=$ver 后未找到 .deb 文件"
  want_sha="$(official_repo_sha256 "$pkg" "$ver" || true)"
  [ -n "$want_sha" ] || die "官方仓库 Packages 文件里找不到 $pkg=$ver 的 SHA256，无法绑定官方包文件"
  deb_sha="$(sha256sum -- "$deb_file" | awk '{print $1}')"
  [ "$deb_sha" = "$want_sha" ] || die "$pkg=$ver 下载的 .deb 哈希与官方仓库 Packages 记录不一致（可能来自非官方仓库），拒绝安装"
  say "$pkg=$ver .deb 哈希已核对（官方仓库 Packages 记录）"
  if [ -n "$installed" ]; then
    # 已装过：--reinstall 强制重装下载到的这个官方 .deb 文件（同版本也重装）；
    # 已装版本高于候选版时 --allow-downgrades 允许降到核验过的官方候选版。
    apt-get install -y --allow-downgrades --reinstall -- "$deb_file" || die "安装 $pkg=$ver 失败"
  else
    apt-get install -y -- "$deb_file" || die "安装 $pkg=$ver 失败"
  fi
  installed="$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null || echo "未知")"
  [ "$installed" = "$ver" ] || die "$pkg 已装版本 $installed 与核验版本 $ver 不一致"
  verify_installed_origin "$pkg" "$ver"
  say "$pkg 已装版本：$installed（已核对来自官方仓库）"
}

install_crowdsec() {
  install_versioned crowdsec "$CROWDSEC_WANT"
  local ver
  ver="$(dpkg-query -W -f='${Version}' crowdsec 2>/dev/null || echo "未知")"
  if ! dpkg --compare-versions "$ver" ge "1.8.0"; then
    die "crowdsec 版本过旧：$ver（要求至少 1.8.0）"
  fi
  if ! dpkg --compare-versions "$ver" ge "$CROWDSEC_WANT"; then
    warn "crowdsec 版本 $ver 低于生产环境实测的 $CROWDSEC_WANT，继续安装但请留意"
  fi
  install_versioned crowdsec-firewall-bouncer-nftables "$BOUNCER_WANT"
  command -v cscli >/dev/null 2>&1 || die "cscli 未装好"
}

verify_service() {
  # 服务必须同时满足 enabled（开机自启）与 active（正在运行），只看一个不够。
  local svc="$1"
  [ "$(run_no_lock_fd "$LOCKED_CMD_TIMEOUT" systemctl is-enabled "$svc" 2>/dev/null)" = "enabled" ] || return 1
  [ "$(run_no_lock_fd "$LOCKED_CMD_TIMEOUT" systemctl is-active "$svc" 2>/dev/null)" = "active" ] || return 1
  return 0
}

# 由 fail2ban 自己读取完整配置，复检时再核对运行态。
sshd_filter_cve_state() {
  local base="$1" scope="$2"
  run_no_lock_fd "$LOCKED_CMD_TIMEOUT" /usr/bin/python3 -I - "$base" "$scope" 2>/dev/null <<'PYEOF' || printf '%s\n' 'unverified 无法运行 fail2ban 原生配置核对'
import ast
import configparser
import re
import subprocess
import sys
from pathlib import Path

from fail2ban.client.configreader import ConfigReaderUnshared
from fail2ban.client.configparserinc import SafeConfigParserWithIncludes
from fail2ban.helpers import extractOptions
from fail2ban.server.failregex import Regex

base = Path(sys.argv[1]).absolute()
scope = sys.argv[2]
filter_dir = base / "filter.d"
conf = filter_dir / "sshd.conf"
local = filter_dir / "sshd.local"
fixed = {
    "__on_port_opt": r"(?: port \d+)?",
    "__suff": r"%(__on_port_opt)s(?: \[preauth\])?\s*",
}


class Unverified(Exception):
    pass


def client(*args):
    return subprocess.run(
        ["fail2ban-client", "-c", str(base), *args],
        capture_output=True, text=True, check=True,
    ).stdout


def compile_plan():
    patterns = []
    opts = {"usedns": "warn", "maxlines": 1, "prefregex": ""}
    for line in client("-d").splitlines():
        if not line.startswith("["):
            continue
        cmd = ast.literal_eval(line)
        if len(cmd) >= 4 and cmd[:2] == ["set", "sshd"] and cmd[2] in opts:
            opts[cmd[2]] = cmd[3]
        elif cmd[:3] == ["set", "sshd", "addfailregex"]:
            patterns.append(cmd[3])
        elif cmd[:3] == ["multi-set", "sshd", "addfailregex"]:
            patterns.extend(cmd[3])

    suffix = fixed["__suff"] % fixed
    if not any(suffix in expression for expression in patterns):
        raise Unverified("展开后的 sshd 规则中未找到修复后的定义")

    def expanded(expression):
        return Regex(
            expression, multiline=int(opts["maxlines"]) > 1,
            useDns=opts["usedns"],
        ).getRegex()
    return [expanded(expression) for expression in patterns], (
        expanded(opts["prefregex"]) if opts["prefregex"] else ""
    )


def runtime_matches():
    expected, expected_prefix = compile_plan()
    lines = client("get", "sshd", "failregex").splitlines()
    if not lines or lines[0] != "The following regular expression are defined:":
        return False
    loaded = []
    for number, line in enumerate(lines[1:]):
        marker = "`-" if number == len(lines) - 2 else "|-"
        prefix = f"{marker} [{number}]: "
        if not line.startswith(prefix):
            return False
        loaded.append(line[len(prefix):])
    return (loaded == expected and
            client("get", "sshd", "prefregex").rstrip("\n") == expected_prefix)


def check():
    jail = ConfigReaderUnshared(basedir=str(base))
    if not jail.read("jail") or not jail.has_section("sshd"):
        raise Unverified("无法读取 sshd jail 的生效配置")
    name, options = extractOptions(jail.get("sshd", "filter"))
    if name != "sshd" or set(options) - {"mode"}:
        raise Unverified("sshd jail 采用了自定义过滤器或过滤器参数")
    if any(jail.get("sshd", key, fallback="").strip()
           for key in ("failregex", "prefregex")):
        raise Unverified("sshd jail 覆盖了过滤表达式")

    if not conf.is_file() or (local.is_symlink() and not local.is_file()):
        raise Unverified("缺少可读的 sshd 过滤配置")
    if any(filter_dir.glob("sshd.d/*.conf")) or any(filter_dir.glob("sshd.d/*.local")):
        raise Unverified("存在 sshd.d 自定义过滤配置")

    paths = [str(conf)]
    if local.is_file():
        # 管理员的本地补丁可以只定义一项，其余值由基础配置提供。
        local_def = configparser.ConfigParser(interpolation=None, strict=False)
        with local.open(encoding="utf-8") as stream:
            local_def.read_file(stream)
        local_keys = set(local_def["Definition"]) if local_def.has_section("Definition") else set()
        if (set(local_def.sections()) - {"Definition"} or local_def.defaults()
                or local_keys - fixed.keys()):
            raise Unverified("sshd.local 包含自定义过滤配置")
        paths.append(str(local))

    reader = SafeConfigParserWithIncludes()
    loaded = set(reader.read(paths))
    allowed = set(paths) | {str(filter_dir / "common.conf")}
    if not set(paths) <= loaded <= allowed:
        raise Unverified("额外过滤配置或必需文件未通过核对")
    if any(reader.get("Definition", key, raw=True, fallback=None) != value
           for key, value in fixed.items()):
        return "none 生效配置的过滤定义与修复值不一致"

    if scope == "running":
        if not runtime_matches():
            raise Unverified("运行中的 sshd 过滤表达式与修复后配置不一致或无法读取")
        return "fixed 运行中的 sshd 过滤表达式与已展开的修复配置一致"
    return "fixed 磁盘配置的过滤定义匹配修复值"


try:
    print(check())
except Unverified as exc:
    print(f"unverified {exc}")
except Exception:
    print("unverified fail2ban 未能完整读取配置或运行态")
PYEOF
}

# sshd_local_is_ours <sshd.local>：本脚本生成文件的严格判定（Codex 复审
# v1.7.12 P1-2）。须同时满足：首行是明确生成标记
# "# vps-onboard.sh vX.Y.Z 生成"，且全文为已知生成形态（仅注释/空行、
# [Definition] 段、修复两行，无其他段或自定义键）。注释里提到
# vps-onboard、标记不在首行、带自定义键，一律视为用户文件不覆盖。
sshd_local_is_ours() {
  local f="$1"
  [ -f "$f" ] || return 1
  awk '
    function trim(s) {
      sub(/^[[:space:]]+/, "", s)
      sub(/[[:space:]]+$/, "", s)
      return s
    }
    NR == 1 {
      if ($0 !~ /^# vps-onboard\.sh v[0-9]+\.[0-9]+\.[0-9]+ /) bad = 1
      next
    }
    {
      t = trim($0)
      if (t == "") next
      c = substr(t, 1, 1)
      if (c == "#" || c == ";") next
      if (t == "[Definition]") { section = 1; next }
      if (!section) { bad = 1; next }
      eq = index($0, "=")
      if (eq == 0) { bad = 1; next }
      key = trim(substr($0, 1, eq - 1))
      val = trim(substr($0, eq + 1))
      if (key == "__on_port_opt" && val == "(?: port \\d+)?") seen_on = 1
      else if (key == "__suff" && val == "%(__on_port_opt)s(?: \\[preauth\\])?\\s*") seen_suff = 1
      else bad = 1
    }
    END { exit !(NR >= 1 && !bad && seen_on && seen_suff) }
  ' "$f" 2>/dev/null
}

fail2ban_rollback() {
  local jail="$1" old_jail="$2" old_jail_removed="$3" filter_local="${4:-}"
  warn "fail2ban 配置/启用/健康检查失败，恢复原文件并尝试用旧配置重新启动"
  # 逐项尝试、汇总失败（Codex 第二轮 P1-2）：单文件恢复失败不中断
  # 其余文件；全部尝试完再决定是否重启——有未恢复项时配置处于
  # 半恢复状态，不盲目重启，明示哪项没恢复、请手动检查。
  local failed=""
  restore_backup "$jail" || failed="$failed $jail"
  if [ -n "$filter_local" ]; then
    restore_backup "$filter_local" || failed="$failed $filter_local"
  fi
  if [ "$old_jail_removed" -eq 1 ]; then
    restore_backup "$old_jail" || failed="$failed $old_jail"
  fi
  if [ -n "$failed" ]; then
    warn "回滚未完全恢复，以下文件恢复失败：$failed；不自动重启 fail2ban，请手动检查后重启"
    # 返回 0 让调用方的 die 正常打印失败原因（set -e 下非零会提前退出）。
    return 0
  fi
  systemctl restart fail2ban || warn "用旧配置重启 fail2ban 也失败，请手动检查"
}

# ---- fail2ban 配置 ----
# 写独立的 jail.d 文件，不动系统自带的 jail.local；先写临时文件、装好后
# 用 fail2ban-client -t 校验，失败就整体恢复原样（新 jail.d 文件 + 被迁移
# 的旧 jail.local）再退出。服务状态只在校验通过后才动。
# 白名单 IP 同步进 ignoreip，避免误封操作员固定 IP。
configure_fail2ban() {
  say "配置 fail2ban ..."
  local jail="/etc/fail2ban/jail.d/vps-onboard.local"
  local jail_tmp ignoreip
  jail_tmp="$(mktemp)" || die "无法创建临时文件"
  TMP_FILES+=("$jail_tmp")
  ignoreip="127.0.0.1/8 ::1"
  if [ "${#WHITELIST_IPS[@]}" -gt 0 ]; then
    ignoreip="$ignoreip $(join_space "${WHITELIST_IPS[@]}")"
  fi
  cat > "$jail_tmp" <<EOF
# vps-onboard.sh v$VERSION 生成
# 规则：10 分钟内 5 次密码失败，封 1 小时。只盯 SSH。
# 注意：本文件不改 PasswordAuthentication、不动 root 密码。
[sshd]
enabled = true
port = $(join_comma "${SSH_PORTS[@]}")
filter = sshd
backend = systemd
journalmatch = _SYSTEMD_UNIT=$SSH_UNIT.service
ignoreip = $ignoreip
findtime = 600
maxretry = 5
bantime = 3600
EOF
  chmod 644 "$jail_tmp"
  # v1.0.0 写的 jail.local 是本脚本的旧位置：备份后移除，避免两个 [sshd] 并存；
  # 系统自带或用户自己的 jail.local（不含本脚本标记）绝不动。
  # 移除要记下来：后面校验或重启失败时，旧文件也要恢复回去。
  # CVE-2026-109786：sshd 过滤规则宽松 on \S+ 可被假用户名注入封错人；
  # 上游修复 ddd879d 未进正式版，用 filter.d/sshd.local 本地覆盖。
  # 已有 sshd.local 不含本脚本标记 = 用户自己的，不覆盖；先判它是否已含
  # 修复，已含只 say 告知，未含才 warn（Gemini 审 v1.7.12 P2-2）。
  local old_jail="/etc/fail2ban/jail.local" old_jail_removed=0 old_jail_ours=0
  local filter_local="/etc/fail2ban/filter.d/sshd.local" filter_written=""
  local filter_tmp="" filter_user_owned=0
  if [ -f "$old_jail" ] && grep -q "vps-onboard.sh" "$old_jail" 2>/dev/null; then
    old_jail_ours=1
  fi
  # 符号链接（含断链）视为用户管理路径（Codex 第二轮 P2）：不覆盖、
  # 不替换，哪怕链接目标恰好是本脚本生成形态。
  if [ -L "$filter_local" ]; then
    filter_user_owned=1
    warn "$filter_local 是符号链接，视为用户管理路径，不覆盖不替换；CVE-2026-109786 覆盖跳过，请自行确认过滤规则"
  elif [ -f "$filter_local" ] && ! sshd_local_is_ours "$filter_local"; then
    filter_user_owned=1
    local filter_state
    filter_state="$(sshd_filter_cve_state /etc/fail2ban disk)"
    if [ "${filter_state%% *}" = "fixed" ]; then
      say "保留用户管理的 $filter_local，磁盘配置符合修复定义，复检将核对运行态"
    else
      warn "保留用户管理的 $filter_local，请核对 CVE-2026-109786 过滤规则"
    fi
  else
    filter_tmp="$(mktemp)" || die "无法创建临时文件"
    TMP_FILES+=("$filter_tmp")
    cat > "$filter_tmp" <<EOF2
# vps-onboard.sh v$VERSION 生成
# CVE-2026-109786 本地覆盖：上游修复 ddd879d（2026-10-08）未进正式版，
# 去掉 sshd 过滤规则里宽松的 on 匹配，防假用户名注入封错人。
[Definition]
__on_port_opt = (?: port \d+)?
__suff = %(__on_port_opt)s(?: \[preauth\])?\s*
EOF2
    chmod 644 "$filter_tmp"
  fi
  # 先完成全部备份，再做删除/写入（Gemini 审 v1.7.12 P1-2）：任一备份
  # 失败时原文件都还没被改；删除/写入任一步失败统一回滚后 die，
  # 不留半改状态。用户自有 sshd.local 不备份、回滚也不碰它
  # （filter_written 为空）；旧 jail.local 只处理含本脚本标记的。
  [ "$old_jail_ours" -eq 1 ] && backup_file "$old_jail"
  [ "$filter_user_owned" -eq 0 ] && backup_file "$filter_local"
  backup_file "$jail"
  if [ "$old_jail_ours" -eq 1 ]; then
    old_jail_removed=1
    if ! rm -f -- "$old_jail"; then
      fail2ban_rollback "$jail" "$old_jail" "$old_jail_removed" "$filter_written"
      die "移除旧 $old_jail 失败"
    fi
    say "已移除 v1.0.0 留下的 $old_jail（配置已迁移到 $jail）"
  fi
  if [ "$filter_user_owned" -eq 0 ]; then
    # install 失败也可能已部分写入，先置 filter_written 让回滚恢复它。
    filter_written="$filter_local"
    if ! install -m 644 "$filter_tmp" "$filter_local"; then
      fail2ban_rollback "$jail" "$old_jail" "$old_jail_removed" "$filter_written"
      die "写入 $filter_local 失败"
    fi
    say "已写 $filter_local（CVE-2026-109786 过滤规则覆盖）"
  fi
  if ! install -m 644 "$jail_tmp" "$jail"; then
    fail2ban_rollback "$jail" "$old_jail" "$old_jail_removed" "$filter_written"
    die "写入 $jail 失败"
  fi
  # 先校验配置再重启服务，配置错了直接退出，不带病运行；
  # 校验失败时恢复原文件（之前没有就删掉新文件），被迁移的旧 jail.local 也恢复。
  if ! fail2ban-client -t; then
    fail2ban_rollback "$jail" "$old_jail" "$old_jail_removed" "$filter_written"
    die "fail2ban 配置校验失败"
  fi
  # enable --now 对已运行的服务不会重载配置，必须显式 restart。
  if ! systemctl enable fail2ban; then
    fail2ban_rollback "$jail" "$old_jail" "$old_jail_removed" "$filter_written"
    die "fail2ban 开机自启设置失败"
  fi
  if ! systemctl restart fail2ban; then
    fail2ban_rollback "$jail" "$old_jail" "$old_jail_removed" "$filter_written"
    die "fail2ban 重启失败"
  fi
  sleep 1
  if ! verify_service fail2ban; then
    fail2ban_rollback "$jail" "$old_jail" "$old_jail_removed" "$filter_written"
    die "fail2ban 未达到 enabled+active"
  fi
  say "fail2ban 已启用（sshd jail，5 次/10 分钟封 1 小时）"
}

# ---- CrowdSec 白名单 ----
# 只在传入了 IP/CIDR 时写；内容没变就不重写、不重启。
# 写独立文件 whitelists-vps-onboard.yaml（独立 name），绝不覆写自带的
# whitelists.yaml——覆写会干掉 CrowdSec 自带内网白名单，还可能破坏 hub 软链。
# 白名单格式一旦写错 CrowdSec 会起不来（生产环境里真实踩过）：
# 写完重启验证，起不来就恢复原文件再重启一次，然后报错退出。
write_whitelist() {
  local tmp prev=""
  tmp="$(mktemp)" || die "无法创建临时文件"
  TMP_FILES+=("$tmp")
  {
    printf '# vps-onboard.sh v%s 生成\n' "$VERSION"
    printf '# 放行 IP（由操作员传入，非脚本写死）\n'
    printf 'name: crowdsecurity/whitelists-vps-onboard\n'
    printf 'description: "Whitelist trusted IPs (managed by vps-onboard.sh)"\n'
    printf 'whitelist:\n'
    printf '  reason: "operator trusted IPs"\n'
    local ips=() cidrs=() e
    for e in "${WHITELIST_IPS[@]}"; do
      case "$e" in
        */*) cidrs+=("$e") ;;
        *) ips+=("$e") ;;
      esac
    done
    if [ "${#ips[@]}" -gt 0 ]; then
      printf '  ip:\n'
      for e in "${ips[@]}"; do printf '    - "%s"\n' "$e"; done
    fi
    if [ "${#cidrs[@]}" -gt 0 ]; then
      printf '  cidr:\n'
      for e in "${cidrs[@]}"; do printf '    - "%s"\n' "$e"; done
    fi
  } > "$tmp"
  if [ -f "$WHITELIST_FILE" ] && cmp -s "$tmp" "$WHITELIST_FILE"; then
    say "白名单内容无变化，跳过"
    return 0
  fi
  backup_file "$WHITELIST_FILE"
  if [ -f "$WHITELIST_FILE" ]; then
    prev="$(mktemp)" || die "无法创建临时文件"
    TMP_FILES+=("$prev")
    cp -a -- "$WHITELIST_FILE" "$prev"
  fi
  install -m 644 "$tmp" "$WHITELIST_FILE"
  if systemctl is-active crowdsec >/dev/null 2>&1; then
    systemctl restart crowdsec || true
    sleep 2
  fi
  if ! verify_service crowdsec; then
    warn "CrowdSec 在新白名单下未达到 enabled+active，恢复白名单"
    if [ -n "$prev" ]; then
      cp -a -- "$prev" "$WHITELIST_FILE"
    else
      rm -f -- "$WHITELIST_FILE"
    fi
    systemctl restart crowdsec || true
    die "白名单格式有问题，已恢复原文件；请检查传入的 IP/CIDR"
  fi
  say "白名单已写入并生效（${#WHITELIST_IPS[@]} 条）"
}

reload_crowdsec() {
  if systemctl reload crowdsec 2>/dev/null; then
    sleep 2
  else
    systemctl restart crowdsec || die "CrowdSec 重启失败"
    sleep 2
  fi
  verify_service crowdsec || die "CrowdSec 重载后未达到 enabled+active"
}

# bouncer 注册：包自带的注册通常已生效；查不到再手动注册一次。
ensure_bouncer_registered() {
  if bouncer_registered; then
    say "bouncer 已在 cscli 注册"
    return 0
  fi
  warn "bouncer 未在 cscli 注册，手动注册一次"
  local key_file="/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml"
  [ -f "$key_file" ] || die "bouncer 配置文件不存在：$key_file（请检查 bouncer 包是否装好）"
  backup_file "$key_file"
  local api_key add_out
  # -o raw 直接输出纯 API key，不用再从大段输出里 grep；拿不到时回退到
  # 普通输出再提取。失败时绝不打印原始输出（里面含密钥）。
  api_key="$(cscli bouncers add crowdsec-firewall-bouncer -o raw 2>/dev/null || true)"
  if [ -z "$api_key" ]; then
    add_out="$(cscli bouncers add crowdsec-firewall-bouncer 2>&1 || true)"
    api_key="$(printf '%s\n' "$add_out" | grep -Eo '[A-Za-z0-9_-]{32,}' | tail -n 1 || true)"
  fi
  [ -n "$api_key" ] || die "cscli bouncers add 失败（原始输出已隐藏，避免泄露密钥）"
  case "$api_key" in
    *[!A-Za-z0-9_-]*) die "注册 bouncer 后拿到的 API key 格式异常" ;;
  esac
  [ "${#api_key}" -ge 32 ] || die "注册 bouncer 后拿到的 API key 过短"
  if grep -q '^api_key:' "$key_file"; then
    sed -i "s|^api_key:.*|api_key: $api_key|" "$key_file" \
      || die "写 bouncer API key 失败"
  else
    printf 'api_key: %s\n' "$api_key" >> "$key_file" \
      || die "写 bouncer API key 失败"
  fi
  chmod 600 "$key_file"
  systemctl restart crowdsec-firewall-bouncer || die "bouncer 重启失败"
  sleep 2
  verify_service crowdsec-firewall-bouncer || die "bouncer 重启后未达到 enabled+active"
  bouncer_registered \
    || die "bouncer 手动注册后仍未出现在 cscli bouncers list 里"
  say "bouncer 已手动注册"
}

configure_crowdsec() {
  say "配置 CrowdSec ..."
  systemctl enable --now crowdsec || die "crowdsec 启动失败"
  verify_service crowdsec || die "crowdsec 未达到 enabled+active"
  if [ "${#WHITELIST_IPS[@]}" -gt 0 ]; then
    write_whitelist
  else
    warn "未传入白名单（--whitelist 或 VPS_ONBOARD_WHITELIST），跳过白名单；如需放行固定 IP，请重跑并传入"
  fi
  # 场景定义来自 CrowdSec 官方 Hub，由官方 cscli 工具拉取。
  cscli hub update || die "cscli hub update 失败"
  cscli collections install crowdsecurity/sshd || die "安装 crowdsecurity/sshd 集合失败"
  local sc
  for sc in "${SSH_SCENARIOS[@]}"; do
    cscli scenarios install "$sc" || die "安装场景 $sc 失败（Hub 可能已改名，见 README 场景改名一节）"
  done
  reload_crowdsec
  systemctl enable --now crowdsec-firewall-bouncer || die "bouncer 启动失败"
  verify_service crowdsec-firewall-bouncer || die "bouncer 未达到 enabled+active"
  ensure_bouncer_registered
  say "CrowdSec 已启用（6 个 SSH 场景 + nftables bouncer）"
}

# ---- ufw 配置 ----
# 顺序：启动定时回滚保护（首次写规则前）→ 放行 SSH 与业务端口 →
# 显式设置默认策略 → ufw --force enable → 删面板放行规则 →
# 显式拒绝面板端口 → 逐项核验 → 完整复检通过后才取消保护。
# 注意：删面板规则必须在 enable 之后——ufw inactive 时 status numbered 为空，
# 历史放行规则看不见也删不掉，还会排在新 DENY 前面继续生效。
# 定时回滚保护：首次写规则前启动，与 SSH 会话完全脱离（setsid，
# 没有 setsid 时用 nohup + trap 忽略 SIGHUP + 全部重定向到 /dev/null）；
# 300 秒超时或复检未满分时，恢复加固前的 ufw 规则与启用状态
# （不是简单 ufw disable）；脚本中途失败或 SSH 断开，300 秒后自动恢复，
# 避免把自己锁在门外。

# restore_ufw_snapshot：执行 snapshot_ufw 生成的回滚脚本，恢复加固前的
# ufw 规则与启用状态；恢复后尽力核对规则与快照一致，不一致只警告。
restore_ufw_snapshot() {
  [ -n "$ROLLBACK_SCRIPT" ] && [ -x "$ROLLBACK_SCRIPT" ] \
    || die "内部错误：回滚脚本未生成，无法恢复 ufw 状态"
  say "正在恢复加固前的 ufw 状态（规则、默认策略与启用状态）……"
  # 锁 FD 显式随回滚调用传递（Codex 第九轮 P1-1）：回滚入口先验证该 FD 的
  # 身份与持有情况，不得只靠扫描路径猜测；未持锁时传空，回滚脚本自行拿锁。
  if ! UFW_INHERITED_LOCK_FD="${UFW_LOCK_FD:-}" bash "$ROLLBACK_SCRIPT"; then
    warn "回滚脚本执行失败（可能已部分恢复），请核对 ufw status 与 /etc/default/ufw"
    return 1
  fi
  # 回滚脚本可能已 purge ufw：父 shell 里 command -v 的哈希缓存还是旧路径，
  # 不先 hash -r 会误判 ufw 还在、进 diff 分支后 ufw status 失败、误警告
  # “规则与快照不一致”（第一批回滚脚本里的同类处理，见 ufw-rollback.sh）。
  hash -r 2>/dev/null || true
  if [ -f "${BACKUP_DIR}/ufw-status-before.txt" ] && command -v ufw >/dev/null 2>&1; then
    if ! diff <(grep -v '^Status:' "${BACKUP_DIR}/ufw-status-before.txt" 2>/dev/null || true) \
              <(ufw_run status numbered 2>/dev/null | grep -v '^Status:' || true) >/dev/null 2>&1; then
      warn "恢复后的 ufw 规则与快照不完全一致，请人工核对 ufw status numbered"
      return 1
    fi
  fi
  return 0
}

start_ufw_guard() {
  [ -n "$GUARD_SCRIPT" ] && [ -x "$GUARD_SCRIPT" ] \
    || die "内部错误：回滚保护脚本未生成"
  UFW_GUARD_PID=""
  if command -v setsid >/dev/null 2>&1; then
    # guard 不得继承主流程的 ufw 锁 fd：flock 锁与打开的文件描述关联，
    # 继承来的锁 fd 会让 guard 的 flock 永远等下去——主流程释放后锁仍被
    # guard 自己持有的副本续着（自死锁），300 秒超时回滚永远跑不了。
    # 子 shell 里先关掉该 fd 再 exec，PID 不变（exec 不换进程）。
    ( close_lock_fd_copy; exec setsid "$GUARD_SCRIPT" </dev/null >/dev/null 2>&1 ) &
    UFW_GUARD_PID=$!
    sleep 0.2
    # setsid 在非组长进程上直接 exec（不 fork），$! 就是守护进程本身；
    # 若拿到的 PID 不对（已死或 cmdline 不符），杀掉残留、回退到 nohup 路线。
    if ! kill -0 "$UFW_GUARD_PID" 2>/dev/null \
        || ! grep -qa "ufw-guard.sh" "/proc/$UFW_GUARD_PID/cmdline" 2>/dev/null; then
      kill "$UFW_GUARD_PID" 2>/dev/null || true
      UFW_GUARD_PID=""
    fi
  fi
  if [ -z "$UFW_GUARD_PID" ]; then
    # 先清掉可能残留的 setsid 分支守护进程（正常不会走到这里），避免双守护。
    local p pid
    for p in /proc/[0-9]*; do
      pid="${p#/proc/}"
      [ "$pid" != "$$" ] || continue
      if grep -qaF "$GUARD_SCRIPT" "$p/cmdline" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
      fi
    done
    ( close_lock_fd_copy; exec nohup "$GUARD_SCRIPT" </dev/null >/dev/null 2>&1 ) &
    UFW_GUARD_PID=$!
    sleep 0.2
    kill -0 "$UFW_GUARD_PID" 2>/dev/null || die "ufw 定时回滚保护启动失败"
  fi
  UFW_GUARD_START="$(date +%s 2>/dev/null || echo 0)"
  # 状态文件写 armed：唯一的 guard 状态来源；超时触发与取消分别由
  # guard 脚本的 triggered 标记与 TERM trap 的 cancelled 标记更新。
  # 状态行第三列是事务 ID，确认脚本据此核对（Codex 第六轮复审 P1-2）。
  if [ -n "$GUARD_STATE_FILE" ]; then
    printf 'armed %s %s\n' "$UFW_GUARD_START" "$UFW_TXN_ID" > "$GUARD_STATE_FILE" 2>/dev/null || true
  fi
  # 事务登记补 guard PID（主流程持锁中写，确认脚本与新一轮的 gate 据此核对）。
  update_txn_field GUARD_PID "$UFW_GUARD_PID" || true
  say "ufw 定时回滚保护已启动（300 秒后自动完整恢复加固前状态，PID $UFW_GUARD_PID）；复检满分后不自动取消，需新 SSH 会话验证并执行 ${CONFIRM_SCRIPT} 确认，不得直接 kill guard PID"
}

# guard_state：读 guard 状态文件的第一个词
# （armed/triggered/cancelled/rolled_back_ok/rolled_back_failed），
# 无文件或读不到时输出空并返回 0。正常的无结果是成功，不是错误——
# 调用方直接用命令替换赋值，返回 1 会在 set -e 下提前退出
# （Codex 第七轮复审 P1-1 同类问题）。主流程与 guard 脚本共用这一个状态来源。
guard_state() {
  close_lock_fd_copy
  if [ -n "${GUARD_STATE_FILE:-}" ] && [ -f "$GUARD_STATE_FILE" ]; then
    awk '{print $1; exit}' "$GUARD_STATE_FILE" 2>/dev/null || true
  fi
  return 0
}

# guard_expired：guard 是否已到期或已触发（超时回滚与人工确认互斥的判断口径）：
# 状态文件为 triggered，或启动后已过 300 秒，或 guard 进程已不在且状态不是
# cancelled（已触发、被外部杀掉或异常退出——都不能再当“保护在运行”）。
guard_expired() {
  local st now elapsed
  st="$(guard_state)"
  [ "$st" = "triggered" ] && return 0
  if [ -n "${UFW_GUARD_START:-}" ] && [ "$UFW_GUARD_START" -gt 0 ] 2>/dev/null; then
    now="$(date +%s 2>/dev/null || echo 0)"
    elapsed=$((now - UFW_GUARD_START))
    [ "$elapsed" -ge 300 ] && return 0
  fi
  if [ -n "${UFW_GUARD_PID:-}" ] && ! kill -0 "$UFW_GUARD_PID" 2>/dev/null \
      && [ "$st" != "cancelled" ]; then
    return 0
  fi
  return 1
}

# guard_check_not_triggered：写规则前必调——guard 已到期/已触发就立即
# 停止写规则并退出报错，不得与超时回滚并发改规则。
guard_check_not_triggered() {
  local st
  if guard_expired; then
    st="$(guard_state)"
    die "ufw 定时回滚保护已到期或已触发（状态：${st:-未知}），停止写规则；请核对 ufw 状态后重新运行"
  fi
}

# guard_expired_report <启动后经过秒数>：guard 已到期/已触发时报最终状态
# （调用方负责 exit 1）：guard 状态、启动后经过秒数、当前规则与快照是否一致。
# 规则比对复用 restore_ufw_snapshot 的口径（去掉 Status: 行后 diff）。
guard_expired_report() {
  local elapsed="${1:--1}" st
  st="$(guard_state)"
  warn "加固完成、复检满分，但 ufw 定时回滚保护已到期或已触发——不报告成功。"
  echo "最终状态：guard=${st:-未知}（PID ${UFW_GUARD_PID:-未知}，启动后已过 ${elapsed} 秒，超时 300 秒）。"
  # 同 restore_ufw_snapshot：回滚可能已 purge ufw，先 hash -r 再查 command -v，
  # 否则缓存的旧路径会让 diff 分支误报“规则与快照不一致”。
  hash -r 2>/dev/null || true
  if [ -f "${BACKUP_DIR}/ufw-status-before.txt" ] && command -v ufw >/dev/null 2>&1; then
    if diff <(grep -v '^Status:' "${BACKUP_DIR}/ufw-status-before.txt" 2>/dev/null || true) \
              <(ufw_run status numbered 2>/dev/null | grep -v '^Status:' || true) >/dev/null 2>&1; then
      echo "当前 ufw 规则与加固前快照一致：回滚已把规则恢复到加固前状态，加固等于白做。"
    else
      echo "当前 ufw 规则与加固前快照不一致：可能仍是加固后状态、部分恢复，或回滚正在进行；请人工核对 ufw status numbered。"
    fi
  else
    echo "无加固前快照可比对（ufw-status-before.txt 缺失或 ufw 不在），请人工核对 ufw status numbered。"
  fi
  echo "请勿断开当前 SSH 会话；核对 ufw 状态后决定是否重新运行脚本。"
  echo "回滚结果见备份目录的 guard.state（rolled_back_ok/rolled_back_failed）；事务登记见 $UFW_TXN_FILE。"
}

# ---- 未确认事务登记（主机级，Codex 第六轮复审 P1-3）----
# 事务登记 $UFW_TXN_FILE 记录本次运行的备份目录、开始时间、主进程 PID、
# guard PID、状态（active/confirmed/rolled_back_ok/rolled_back_failed），
# 供新一轮开始前的 gate 与确认脚本核对。写入是原子的（写临时文件再 mv），
# 读方只看到完整的新旧记录，不会读到半写文件。
# 状态更新者（都持主机级锁写，串行化）：
#   主流程：snapshot_ufw 写 active；start_ufw_guard 补 GUARD_PID；
#           stop_ufw_guard 成功取消后删文件（已确认解决）。
#   确认脚本：成功取消后删文件（已确认解决）。
#   回滚脚本：成功时删文件；失败时留文件（新一轮看到 rolled_back_failed 就报错）。

# txn_field <字段名>：读事务登记文件的指定字段（键=值格式），无文件或无该字段返回 1。
txn_field() {
  local key="$1" line
  [ -f "$UFW_TXN_FILE" ] || return 1
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      "$key="*) printf '%s\n' "${line#*=}"; return 0 ;;
    esac
  done < "$UFW_TXN_FILE"
  return 1
}

# write_txn_record：写本次运行的事务登记（TXN_ID、备份目录、开始时间、
# 主进程 PID、guard PID、状态 active）。调用方须持主机级锁（见
# check_pending_transaction），防两个同时启动的运行互相覆盖。
write_txn_record() {
  local tmp
  tmp="${UFW_TXN_FILE}.tmp.$$"
  {
    printf 'TXN_ID=%s\n' "$UFW_TXN_ID"
    printf 'BACKUP_DIR=%s\n' "$BACKUP_DIR"
    printf 'START=%s\n' "$(date +%s 2>/dev/null || echo 0)"
    printf 'PID=%s\n' "$$"
    printf 'GUARD_PID=%s\n' "${UFW_GUARD_PID:-}"
    printf 'STATE=%s\n' "active"
  } > "$tmp" || return 1
  mv -- "$tmp" "$UFW_TXN_FILE" || { rm -f -- "$tmp"; return 1; }
}

# update_txn_field <字段名> <值>：改事务登记的一个字段（sed 整行替换 + 原子 mv）。
# 调用方须持主机级锁。值里不得含 | 与 &（本脚本只写 PID 与状态词，都是安全的）。
update_txn_field() {
  local key="$1" val="$2" tmp
  [ -f "$UFW_TXN_FILE" ] || return 1
  tmp="${UFW_TXN_FILE}.tmp.$$"
  sed "s|^${key}=.*|${key}=${val}|" "$UFW_TXN_FILE" > "$tmp" || { rm -f -- "$tmp"; return 1; }
  mv -- "$tmp" "$UFW_TXN_FILE" || { rm -f -- "$tmp"; return 1; }
}

# check_pending_transaction：新一轮开始前检查主机级未确认事务（Codex 第六轮复审
# P1-3）。有未确认事务时等待旧事务确认或回滚完成（最长 360 秒），超时或状态
# 异常时明确报错退出——不得无限等、不得悄悄覆盖旧快照。
# 放行时写本次事务登记（持锁写，防两轮同时启动互相覆盖）；调用方是 snapshot_ufw，
# 此时 UFW_TXN_ID 与 BACKUP_DIR 已设定。
check_pending_transaction() {
  local deadline now old_state old_dir old_guard old_pid old_txn st gate_fd
  deadline=$(( $(date +%s 2>/dev/null || echo 0) + 360 ))
  while true; do
    # 无登记：取锁写本次登记（串行化两个同时启动的运行）。
    if [ ! -f "$UFW_TXN_FILE" ]; then
      exec {gate_fd}>"$UFW_HOST_LOCK" || die "打开主机级锁文件失败：$UFW_HOST_LOCK"
      if flock -w 10 "$gate_fd"; then
        if [ ! -f "$UFW_TXN_FILE" ]; then
          write_txn_record || { exec {gate_fd}>&-; die "写事务登记失败：$UFW_TXN_FILE"; }
          exec {gate_fd}>&-
          return 0
        fi
        exec {gate_fd}>&-
        # 另一运行刚写了登记：继续走下面的“有登记”分支。
      else
        exec {gate_fd}>&-
        now="$(date +%s 2>/dev/null || echo 0)"
        if [ "$now" -ge "$deadline" ]; then
          die "上一轮 vps-onboard 事务仍在进行（主机级锁被占用超过 360 秒），请稍后重试；锁文件 $UFW_HOST_LOCK"
        fi
        sleep 5
        continue
      fi
    fi
    # 有登记：读状态（读不需锁，写是 mv 原子的）。
    # 取锁后必须重新核对事务 ID、备份目录、状态三者（Codex 第七轮复审 P1-4）：
    # 只复查 STATE 会覆盖取锁前读到的旧事务之后、中途登记的新事务。
    old_state="$(txn_field STATE 2>/dev/null || true)"
    old_dir="$(txn_field BACKUP_DIR 2>/dev/null || true)"
    old_guard="$(txn_field GUARD_PID 2>/dev/null || true)"
    old_pid="$(txn_field PID 2>/dev/null || true)"
    old_txn="$(txn_field TXN_ID 2>/dev/null || true)"
    # 已解决的残留记录（正常路径会删文件）：持锁删掉再写本次登记。
    case "$old_state" in
      confirmed|rolled_back_ok)
        exec {gate_fd}>"$UFW_HOST_LOCK" || die "打开主机级锁文件失败：$UFW_HOST_LOCK"
        if flock -w 10 "$gate_fd"; then
          if [ "$(txn_field TXN_ID 2>/dev/null || true)" = "$old_txn" ] \
              && [ "$(txn_field BACKUP_DIR 2>/dev/null || true)" = "$old_dir" ] \
              && [ "$(txn_field STATE 2>/dev/null || true)" = "$old_state" ]; then
            rm -f -- "$UFW_TXN_FILE" 2>/dev/null || true
            write_txn_record || { exec {gate_fd}>&-; die "写事务登记失败：$UFW_TXN_FILE"; }
            exec {gate_fd}>&-
            return 0
          fi
          exec {gate_fd}>&-
          continue
        fi
        exec {gate_fd}>&-
        sleep 5
        continue ;;
      rolled_back_failed)
        die "上一轮 vps-onboard 事务回滚失败（备份目录 ${old_dir:-未知}），请先核对 ufw 状态并重新执行该目录的 ufw-rollback.sh，成功后再运行本脚本" ;;
    esac
    # STATE=active：看旧事务的 guard 状态文件（唯一状态来源）。
    st=""
    if [ -n "$old_dir" ] && [ -f "$old_dir/guard.state" ]; then
      st="$(awk '{print $1; exit}' "$old_dir/guard.state" 2>/dev/null || true)"
    fi
    case "$st" in
      cancelled|rolled_back_ok)
        exec {gate_fd}>"$UFW_HOST_LOCK" || die "打开主机级锁文件失败：$UFW_HOST_LOCK"
        if flock -w 10 "$gate_fd"; then
          if [ "$(txn_field TXN_ID 2>/dev/null || true)" = "$old_txn" ] \
              && [ "$(txn_field BACKUP_DIR 2>/dev/null || true)" = "$old_dir" ] \
              && [ "$(txn_field STATE 2>/dev/null || true)" = "active" ]; then
            rm -f -- "$UFW_TXN_FILE" 2>/dev/null || true
            write_txn_record || { exec {gate_fd}>&-; die "写事务登记失败：$UFW_TXN_FILE"; }
            exec {gate_fd}>&-
            return 0
          fi
          exec {gate_fd}>&-
          continue
        fi
        exec {gate_fd}>&-
        sleep 5
        continue ;;
      rolled_back_failed)
        die "上一轮 vps-onboard 事务回滚失败（备份目录 ${old_dir:-未知}），请先核对 ufw 状态并重新执行该目录的 ufw-rollback.sh，成功后再运行本脚本" ;;
    esac
    # 仍在 pending：guard 活着 → 等一轮；主进程活着但 guard 未启动 → 等一轮；
    # 两者都死了 → 旧事务已孤儿化，报错（不得悄悄接管）。
    if [ -n "$old_guard" ] && kill -0 "$old_guard" 2>/dev/null; then
      now="$(date +%s 2>/dev/null || echo 0)"
      if [ "$now" -ge "$deadline" ]; then
        die "上一轮 vps-onboard 事务仍未确认（备份目录 ${old_dir:-未知}，guard PID $old_guard），等待 360 秒仍未解决；请先用该目录的 ufw-confirm.sh 确认，或等 300 秒超时回滚完成后再运行"
      fi
      sleep 5
      continue
    fi
    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
      now="$(date +%s 2>/dev/null || echo 0)"
      if [ "$now" -ge "$deadline" ]; then
        die "上一轮 vps-onboard 事务仍未确认（备份目录 ${old_dir:-未知}），等待 360 秒仍未解决；请先核对该目录的 guard.state 再运行"
      fi
      sleep 5
      continue
    fi
    # 旧事务从未启动 guard（登记里 GUARD_PID 为空且无 guard.state 文件）：
    # 旧运行死在前置安装阶段（GPG/APT 网络失败），未改任何防火墙规则——
    # 持锁复核归属（TXN_ID、备份目录、状态三者与读到的快照一致，且登记里
    # 仍无 guard PID）后清理登记、写本次登记，直接重跑
    # （Codex 第七轮复审 P1-3；Gemini 第七轮复审 P2）。
    # guard.state 存在时不走这条：guard 一旦启动过，规则状态已不可信，只能人工核对。
    if [ -z "$old_guard" ] && { [ -z "$old_dir" ] || [ ! -f "$old_dir/guard.state" ]; }; then
      exec {gate_fd}>"$UFW_HOST_LOCK" || die "打开主机级锁文件失败：$UFW_HOST_LOCK"
      if flock -w 10 "$gate_fd"; then
        if [ "$(txn_field TXN_ID 2>/dev/null || true)" = "$old_txn" ] \
            && [ "$(txn_field BACKUP_DIR 2>/dev/null || true)" = "$old_dir" ] \
            && [ "$(txn_field STATE 2>/dev/null || true)" = "active" ] \
            && [ -z "$(txn_field GUARD_PID 2>/dev/null || true)" ]; then
          rm -f -- "$UFW_TXN_FILE" 2>/dev/null || true
          write_txn_record || { exec {gate_fd}>&-; die "写事务登记失败：$UFW_TXN_FILE"; }
          exec {gate_fd}>&-
          return 0
        fi
        exec {gate_fd}>&-
        now="$(date +%s 2>/dev/null || echo 0)"
        if [ "$now" -ge "$deadline" ]; then
          die "上一轮 vps-onboard 事务状态在复核中变化，等待 360 秒仍未解决；请核对 $UFW_TXN_FILE 后再运行"
        fi
        sleep 5
        continue
      fi
      exec {gate_fd}>&-
      now="$(date +%s 2>/dev/null || echo 0)"
      if [ "$now" -ge "$deadline" ]; then
        die "上一轮 vps-onboard 事务仍在进行（主机级锁被占用超过 360 秒），请稍后重试；锁文件 $UFW_HOST_LOCK"
      fi
      sleep 5
      continue
    fi
    die "上一轮 vps-onboard 事务状态未知（备份目录 ${old_dir:-未知}，主进程与 guard 均已不在，状态文件显示 ${st:-缺失}），请先核对 ufw 状态与该目录的 guard.state，确认无误后删除 $UFW_TXN_FILE 再运行"
  done
}

# ufw 锁（flock，主机级固定路径 /var/lock/vps-onboard.lock）：主流程、超时回滚、
# 人工取消共用同一把锁，协调三者互斥（Codex 第五轮复审 P1；第六轮 P1-3 把
# 锁从各备份目录的 ufw.lock 迁到主机级固定路径——两次运行各用各的备份目录锁
# 时，第二轮仍能取得自己的锁，第一轮超时还可能用旧快照覆盖第二轮的变更）。
#   主流程：configure_ufw 开始时非阻塞获取，整个写规则阶段持有，直到取消
#     保护或进程退出（fd 关闭即自动释放；主流程死了锁就没了，不会卡住回滚）。
#   超时回滚（guard 脚本）：超时后阻塞获取，持锁状态下重读状态文件——
#     已取消则不恢复；否则写 triggered 再 exec 回滚脚本，锁随 fd 带过去。
#   人工取消（stop_ufw_guard）：在主流程已持有的锁下核对所有权与状态，
#     只有 guard 确实是自己启动的、且未触发时才能取消。
# 锁只保证“检查状态”与“写规则/恢复”之间没有第三方插进来；每条写规则命令
# 前仍要调 guard_check_not_triggered 再确认一次状态（桩测试注入的状态翻转
# 靠它拦住）。
# close_lock_fd_copy：只读子 shell 入口关锁 FD 副本（Codex 第十一轮 P1-1）。
# $( ) / <( ) / 管道 / 后台作业里跑的只读函数，入口先关本进程的锁 FD 副本：
# 沿 ufw_port_allowed 完整调用链测试，外部 ufw 进程本身没有锁 FD，但外层
# Bash 子 shell 仍保留副本——主进程被杀后，回滚方拿不到锁。只关副本，
# 不影响父进程持锁；主进程本体（BASHPID == $$）绝不关；重复关闭返回 0
# （set -e 下安全）。只读函数不靠锁 FD 做任何事，关掉无影响；
# 回滚/守卫的锁 FD 传递只发生在主流程直接调用处（restore_ufw_snapshot、
# start_ufw_guard），不在任何只读子 shell 里。
# close_lock_fd_copy：只读子 shell 入口关本进程的锁 FD 副本。
# 必须先核对 FD 确实指向锁文件再关：FD 号被释放后 bash 会复用它（例如进程
# 替换里 `> file` 重定向时把旧 stdout 存到该号上），盲关会关掉管道写端、
# 让读取方立即读到 EOF（ufw_port_allowed 0 秒返回“无规则”）；FD 不存在时
# exec 重定向失败会让特殊内建 exec 直接退出整个 shell。核对不到一律不关。
# 也不带 2>/dev/null：exec 的重定向会作用于当前 shell，把 stderr 指到
# /dev/null 是副作用；核对通过后关闭不会失败，不需要它。
close_lock_fd_copy() {
  if [ "${BASHPID:-$$}" != "$$" ] && [ -n "${UFW_LOCK_FD:-}" ] && [ -n "${UFW_LOCK_FILE:-}" ]; then
    local _clf_link
    _clf_link="$(readlink "/proc/self/fd/${UFW_LOCK_FD}" 2>/dev/null || true)"
    if [ -n "$_clf_link" ] && [ "$_clf_link" -ef "$UFW_LOCK_FILE" ] 2>/dev/null; then
      exec {UFW_LOCK_FD}>&- || true
    fi
  fi
}

# _pgid_alive <进程组 ID>：该进程组里是否还有非僵尸进程（不核命令行，
# 只算存活；命令返回后确认组已空时用。僵尸不算：kill -0 对僵尸返回成功，
# 但僵尸不占锁、不写防火墙，等 init 回收即可）。
# 不核命令名：助手进程命令名与写命令不同正是 Codex 第十二轮 P1-2 的漏网点——
# 组里只要还有活进程，就一律视为可能在途写操作（v1.7.0）。
# 组归属按 /proc/<pid>/stat 第 5 字段（pgrp）核对；comm 含空格/括号时用
# ${var##*)} 去掉 "pid (comm)" 前缀后再数（去掉前缀后字段 1=state、2=ppid、3=pgrp）。
# 注意：脚本顶层 IFS=$'\n\t' 不含空格，read 必须显式 IFS=' ' 才能按空格分词
# （缺了它整行进 _state、_grp 恒空，函数恒返回 1，进程组确认成死代码——F1/F2）。
_pgid_alive() {
  local _pg="$1" _p _line _state _ppid _grp _rest
  for _p in /proc/[0-9]*; do
    _line=""
    IFS= read -r -d '' _line 2>/dev/null < "$_p/stat" || [ -n "$_line" ] || continue
    IFS=' ' read -r _state _ppid _grp _rest <<< "${_line##*) }"
    [ "$_grp" = "$_pg" ] && [ "$_state" != Z ] && return 0
  done
  return 1
}

# 只读命令限时执行，连同中间子 shell 一起关闭锁 FD 副本。
run_no_lock_fd() {
  local _t="$1"; shift
  local -a _launcher=()
  close_lock_fd_copy
  if command -v setsid >/dev/null 2>&1; then
    _launcher+=(setsid)
  fi
  if command -v timeout >/dev/null 2>&1; then
    _launcher+=(timeout -k "$LOCKED_CMD_KILL_AFTER" "$_t")
  fi
  if [ "${#_launcher[@]}" -eq 0 ]; then
    echo "内部错误：系统缺少 setsid 与 timeout，无法隔离外部命令" >&2
    return 1
  fi
  ( close_lock_fd_copy; exec "${_launcher[@]}" "$@" )
}

# 写命令在 Bash 建好的独立进程组中启动。启动子进程暂持父进程的锁 FD 副本，
# 确认组号并以不可覆盖方式登记后才关锁 FD、exec 真正的写命令。
# 父进程若先退出，回滚拿到锁时，写入方已经登记完毕或根本没获准写入。
run_tracked_write() {
  local _wf="$1" _fd="$2" _lock="$3" _kill_after="$4" _t="$5"; shift 5
  local _pid _record_pid _rc=0 _i _line _monitor=0
  local -a _stat=() _launcher=()

  if [ "$BASHPID" != "$$" ] || [ -z "$_wf" ] || [ -z "$_fd" ] ||
     ! [ "/proc/$BASHPID/fd/$_fd" -ef "$_lock" ]; then
    echo "写操作拒绝：缺少主流程或回滚进程持有的锁与登记路径" >&2
    return 1
  fi
  if [ -e "$_wf" ] || [ -L "$_wf" ]; then
    echo "写操作拒绝：已有在途写操作登记 $_wf" >&2
    return 1
  fi
  if command -v timeout >/dev/null 2>&1; then
    _launcher=(timeout -k "$_kill_after" "$_t")
  elif ! command -v setsid >/dev/null 2>&1; then
    echo "内部错误：系统缺少 setsid 与 timeout，无法隔离外部命令" >&2
    return 1
  fi

  # monitor 模式使 Bash 在执行子 shell 前设好 PGID。只在启动时打开。
  if [[ $- == *m* ]]; then _monitor=1; fi
  set -m
  (
    IFS= read -r _line < "/proc/$BASHPID/stat" || exit 1
    IFS=' ' read -r -a _stat <<< "${_line##*) }"
    [ "${_stat[2]:-}" = "$BASHPID" ] && [ -n "${_stat[19]:-}" ] || exit 1
    set -C
    printf '%s %s %s %s\n' "$BASHPID" "${1##*/}" "$_t" "${_stat[19]}" > "$_wf" || exit 1
    exec {_fd}>&- || exit 1
    exec "${_launcher[@]}" "$@"
  ) <&0 &
  _pid=$!
  [ "$_monitor" -eq 1 ] || set +m
  wait "$_pid" || _rc=$?

  # 只清理本次写入登记，整个进程组退出前保留登记阻止后续写入。
  [ -e "$_wf" ] || return "$_rc"
  if ! IFS=' ' read -r _record_pid _ < "$_wf" || [ "$_record_pid" != "$_pid" ]; then
    return 1
  fi
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    _pgid_alive "$_pid" || break
    sleep 1
  done
  if _pgid_alive "$_pid"; then
    echo "外部命令进程组 $_pid 在命令返回 10 秒后仍有进程，登记保留" >&2
    return 1
  fi
  rm -f -- "$_wf" || return 1
  return "$_rc"
}

# ufw 读取走普通执行入口，其余命令一律作为写入登记。
ufw_run() {
  case "${1:-}:${2:-}" in
    status:*|app:info) run_no_lock_fd "$LOCKED_CMD_TIMEOUT" ufw "$@" ;;
    *) run_tracked_write "$UFW_WRITE_PID_FILE" "$UFW_LOCK_FD" "$UFW_LOCK_FILE" \
         "$LOCKED_CMD_KILL_AFTER" "$LOCKED_CMD_TIMEOUT" ufw "$@" ;;
  esac
}

ufw_lock_acquire() {
  # 同一进程重复调用直接返回（已持锁）；flock 锁与打开的文件描述关联，
  # 同一进程再开一个 fd 去抢同一文件会自锁，必须先判已持有。
  if [ -n "${UFW_LOCK_FD:-}" ]; then return 0; fi
  command -v flock >/dev/null 2>&1 || die "内部错误：系统缺少 flock，无法协调 ufw 回滚保护"
  [ -n "${UFW_LOCK_FILE:-}" ] || die "内部错误：ufw 锁文件未设定"
  exec {UFW_LOCK_FD}>"$UFW_LOCK_FILE" || die "打开 ufw 锁文件失败：$UFW_LOCK_FILE"
  flock -n "$UFW_LOCK_FD" || die "ufw 锁被占用（另一进程正在恢复 ufw 状态），请稍后重试"
}

# ufw_lock_release：释放写规则阶段的锁（取消保护成功后调用；不调用也不会
# 残留——进程退出时 fd 关闭、锁自动释放）。
ufw_lock_release() {
  if [ -n "${UFW_LOCK_FD:-}" ]; then
    exec {UFW_LOCK_FD}>&- || true
    UFW_LOCK_FD=""
  fi
}

stop_ufw_guard() {
  # 人工取消必须在持锁状态下核对所有权与状态：只有 guard 确实是自己启动的、
  # 且未触发时才能取消（Codex 第五轮复审 P1）。主流程在 configure_ufw 已持锁，
  # 这里的 acquire 只是确认持有，不会重复抢锁。
  if [ -z "${UFW_GUARD_PID:-}" ]; then
    warn "ufw 定时回滚保护未启动，无需取消"
    return 1
  fi
  ufw_lock_acquire
  # 回滚已开始或已完成时拒绝取消：guard 进程此时就是回滚脚本本身（同一 PID），
  # 杀掉它等于打断回滚（Codex 第六轮复审 P1-2）。状态已是 rolled_back_ok 或
  # cancelled 时回滚/取消已完成，无需再取消，直接返回。
  case "$(guard_state)" in
    triggered|rolled_back_failed)
      warn "ufw 定时回滚保护已触发（正在恢复或回滚失败），拒绝取消；请核对 ufw 状态"
      return 1 ;;
    rolled_back_ok|cancelled)
      say "ufw 定时回滚保护已结束（状态：$(guard_state)），无需取消"
      return 0 ;;
  esac
  local was_alive=0
  # 所有权核对：PID 活着且 cmdline 确实是本次生成的 ufw-guard.sh，
  # 不是同名或 PID 复用的别的进程。
  if kill -0 "$UFW_GUARD_PID" 2>/dev/null \
      && grep -qa "ufw-guard.sh" "/proc/$UFW_GUARD_PID/cmdline" 2>/dev/null; then
    was_alive=1
  fi
  if [ "$was_alive" -eq 1 ]; then
    kill "$UFW_GUARD_PID" 2>/dev/null || true
    # 等守护进程退出（它的 TERM trap 会杀掉里面的 sleep）；绝不用 kill -9，
    # 否则 trap 不执行、sleep 会成孤儿。
    local i
    for ((i = 0; i < 50; i++)); do
      kill -0 "$UFW_GUARD_PID" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$UFW_GUARD_PID" 2>/dev/null; then
      warn "ufw 定时回滚保护未能取消（PID $UFW_GUARD_PID），300 秒后会自动恢复加固前状态；请执行 ${CONFIRM_SCRIPT} 确认，不得直接 kill 该进程"
      return 1
    else
      say "ufw 定时回滚保护已取消"
      # 确实杀掉了活着的 guard 才写 cancelled：只在状态仍是 armed 时写，
      # 不覆盖 triggered/rolled_back_*（guard 脚本的 TERM trap 也会写，
      # 两者一致；回滚一旦开始，取消已晚）。
      if [ -n "${GUARD_STATE_FILE:-}" ] \
          && [ "$(guard_state)" = "armed" ]; then
        printf 'cancelled %s %s\n' "$(date +%s 2>/dev/null || echo 0)" "$UFW_TXN_ID" > "$GUARD_STATE_FILE" 2>/dev/null || true
      fi
      # 本次事务已确认解决：清掉事务登记（持锁中删，新一轮据此知道旧事务已解决）。
      rm -f -- "$UFW_TXN_FILE" 2>/dev/null || true
      ufw_lock_release
    fi
  else
    warn "ufw 定时回滚保护进程已不在或不是本次启动的 guard（PID $UFW_GUARD_PID），无法取消"
    return 1
  fi
  UFW_GUARD_PID=""
}

# ufw_app_ports <应用名>：展开 ufw 应用配置的端口列表，一行一个“起始|结束|协议”。
# ufw app info 输出的 Port:/Ports: 节后是端口项（如 22/tcp、80,443/tcp、
# 8000:8010/udp）；找不到应用、没有端口段或端口格式异常时不输出任何行
# （调用方按无法解析处理）。只读，不改系统。
ufw_app_ports() {
  close_lock_fd_copy
  local app="$1"
  ufw_run app info "$app" 2>/dev/null | awk '
    function emit(tok,    n, parts, i, item, pr, lo, hi, r) {
      # 一组端口项用逗号或 | 分隔，协议后缀写在最后一项上，适用整组。
      n = split(tok, parts, /[,|]/)
      pr = ""
      for (i = n; i >= 1; i--) {
        if (parts[i] ~ /\//) { pr = substr(parts[i], index(parts[i], "/") + 1); break }
      }
      for (i = 1; i <= n; i++) {
        item = parts[i]
        sub(/\/[a-z]+$/, "", item)
        if (item ~ /^[0-9]+$/) { lo = item + 0; hi = lo }
        else if (item ~ /^[0-9]+:[0-9]+$/) { split(item, r, ":"); lo = r[1] + 0; hi = r[2] + 0 }
        else continue
        if (lo < 1 || hi > 65535 || lo > hi) continue
        printf "%d|%d|%s\n", lo, hi, pr
      }
    }
    BEGIN { in_ports = 0 }
    /^[Pp]orts?:[[:space:]]*$/ { in_ports = 1; next }
    /^[Pp]orts?:[[:space:]]+/ {
      in_ports = 1
      sub(/^[Pp]orts?:[[:space:]]+/, "")
      for (k = 1; k <= NF; k++) {
        if ($k ~ /^[0-9][0-9,:|/a-z]*$/) emit($k)
      }
      next
    }
    in_ports && /^[[:space:]]*$/ { in_ports = 0; next }
    in_ports {
      for (k = 1; k <= NF; k++) {
        if ($k ~ /^[0-9][0-9,:|/a-z]*$/) emit($k)
      }
    }'
}

# ufw_list_rules：解析 ufw status numbered，输出规范化规则记录（唯一的
# ufw 规则解析入口，删除与复检共用；改一处就两处都改）：
#   编号|起始端口|结束端口|协议|方向|动作|来源|地址族|接口|目标地址|应用名
# 方向：IN/OUT（动作词后的词）；宽规则（To 列为 Anywhere 或 Anywhere/tcp|udp）
# 覆盖全部端口 1-65535；来源 Anywhere 表示不限来源；地址族看行里有无 (v6)；
# 端口号按字段精确匹配（2095 不会匹配上 12095）；协议为空时裸端口与任意协议都算覆盖。
# 接口/目标地址：真实 ufw status numbered 里目标 IP/CIDR 位于 To 列第 1 字段
# 且没有 to 关键字（如 [ 1] 10.0.0.5 22/tcp ALLOW IN Anywhere），必须先认出来
# 再看端口；只有目标地址/接口、没有端口时，规则覆盖该目标的全部端口；
# "on <接口>" 与 "to <地址>" 的兼容写法也保留。缺省为空表示不限；核验与拆分
# 必须原样保留这两项，带接口/地址的放行不得算全网放行
# （Codex 第四轮复审 P1；Gemini 第五轮复审 P1）。
# 应用配置：To 列为应用名（如 OpenSSH）时，用 ufw app info 展开其端口列表再
# 判定覆盖；展开失败或端口格式异常时，该规则按“无法解析”处理（见下）。
# 无法解析的规则：输出 lo=0、hi=0、proto=? 的标记记录，不覆盖任何端口；
# 调用方用 ufw_has_unparseable_rules / ufw_unparseable_rules 检出，第 9 项
# 不得给满分（Gemini 第五轮复审 P1；Codex 第五轮复审 P1）。
# 输出格式（11 列）：编号|lo|hi|协议|方向|动作|来源|地址族|接口|目标地址|应用名；
# 第 11 列为空表示字面规则，非空表示由应用名展开——第 9 项据此区分字面规则与
# 应用展开，应用展开的实际端口须按已加载规则核验（Codex 第六轮复审 P1-1）。
# 返回码：ufw 不可用或 `ufw status numbered` 失败时返回 1（B4：不得静默当空
# 规则集）；成功时返回 0，输出为空即真正的空规则集。调用方须按返回码区分
# 空规则集与读取失败，返回 1 不得当空值用。
ufw_list_rules() {
  close_lock_fd_copy
  command -v ufw >/dev/null 2>&1 || return 1
  local num spec dest iface action dir src fam app
  local lo hi proto base
  # numbered 输出先落临时文件再解析：进程替换拿不到生产者的退出状态，
  # 管道末尾的 `|| true` 会把 `ufw status numbered` 的失败吞掉（B4 的根因）。
  # numbered 失败直接返回 1；awk 解析失败同样返回 1，不得当空规则集。
  local _lr_tmp _lr_parsed _lr_rc
  _lr_tmp="$(mktemp)" || return 1
  _lr_parsed="$(mktemp)" || { rm -f -- "$_lr_tmp"; return 1; }
  if ! ufw_run status numbered > "$_lr_tmp" 2>/dev/null; then
    rm -f -- "$_lr_tmp" "$_lr_parsed"
    return 1
  fi
  if ! awk '
    match($0, /^\[[[:space:]]*[0-9]+\]/) {
      mstart = RSTART; mlen = RLENGTH
      num = substr($0, mstart + 1, mlen - 2) + 0
      rest = substr($0, mstart + mlen)
      n = split(rest, f)
      ai = 0
      for (i = 1; i <= n; i++) {
        if (f[i] == "ALLOW" || f[i] == "DENY" || f[i] == "LIMIT" || f[i] == "REJECT") { ai = i; break }
      }
      if (ai == 0) next
      action = f[ai]
      dir = (ai + 1 <= n) ? f[ai+1] : "IN"
      if (dir != "IN" && dir != "OUT") dir = "IN"
      src = ""
      for (i = ai + 2; i <= n; i++) {
        if (f[i] ~ /^#/) break
        if (f[i] == "(v6)" || f[i] == "(out)") continue
        src = (src == "" ? f[i] : src " " f[i])
      }
      if (src == "") src = "Anywhere"
      fam = ($0 ~ /\(v6\)/) ? "v6" : "v4"
      # To 列（动作词之前的全部字段）逐个认：端口、Anywhere[/协议]、目标 IP/CIDR、
      # "on <接口>"、"to <地址>"、应用名（可能多词，如 Apache Full）。只扫动作词
      # 之前的词，From 列里的词不会被误认。
      spec = ""; dest = ""; iface = ""; app = ""
      for (j = 1; j < ai; j++) {
        t = f[j]
        if (t == "on" && j + 1 < ai) { iface = f[j+1]; j++; continue }
        if (t == "to" && j + 1 < ai) { dest = f[j+1]; j++; continue }
        if (t == "(v6)" || t == "(out)") continue
        if (t ~ /^([0-9]+(:[0-9]+)?(\/[a-z]+)?|Anywhere(\/[a-z]+)?)$/) { spec = t; continue }
        if (t ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(\/[0-9]+)?$/ || t ~ /::/ || t ~ /^[0-9a-fA-F]*:[0-9a-fA-F]*:[0-9a-fA-F:]*(\/[0-9]+)?$/) { dest = t; continue }
        app = (app == "" ? t : app " " t)
      }
      # 只有目标地址/接口、没有端口时，规则覆盖该目标的全部端口。
      if (spec == "" && app == "") spec = "Anywhere"
      # 中间格式：编号|spec|目标|接口|动作|方向|来源|地址族|应用名
      printf "%d|%s|%s|%s|%s|%s|%s|%s|%s\n", num, spec, dest, iface, action, dir, src, fam, app
    }' "$_lr_tmp" > "$_lr_parsed"; then
    rm -f -- "$_lr_tmp" "$_lr_parsed"
    return 1
  fi
  rm -f -- "$_lr_tmp"
  while IFS='|' read -r num spec dest iface action dir src fam app; do
    if [ -n "$app" ]; then
      # 应用名与端口规格同时出现：真实 ufw 不会输出这种格式，无法解析。
      if [ -n "$spec" ]; then
        printf '%s|0|0|?|%s|%s|%s|%s|%s|%s|%s\n' "$num" "$dir" "$action" "$src" "$fam" "$iface" "$dest" "$app"
        continue
      fi
      # 应用配置展开：ufw app info 的端口列表，一条规则可能展开成多条记录。
      local expanded=0
      while IFS='|' read -r lo hi proto; do
        printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$num" "$lo" "$hi" "$proto" "$dir" "$action" "$src" "$fam" "$iface" "$dest" "$app"
        expanded=1
      done < <(ufw_app_ports "$app" 2>/dev/null || true)
      if [ "$expanded" -eq 0 ]; then
        printf '%s|0|0|?|%s|%s|%s|%s|%s|%s|%s\n' "$num" "$dir" "$action" "$src" "$fam" "$iface" "$dest" "$app"
      fi
      continue
    fi
    proto=""
    if [ "$spec" = "Anywhere" ]; then
      lo=1; hi=65535
    elif [ "${spec#Anywhere/}" != "$spec" ]; then
      lo=1; hi=65535; proto="${spec#Anywhere/}"
    else
      base="${spec%%/*}"
      case "$spec" in */*) proto="${spec#*/}" ;; esac
      case "$base" in
        *:*)
          lo="${base%%:*}"; hi="${base##*:}"
          ;;
        *)
          lo="$base"; hi="$base"
          ;;
      esac
      case "$lo" in ''|*[!0-9]*) lo=0 ;; esac
      case "$hi" in ''|*[!0-9]*) hi=0 ;; esac
      if [ "$lo" -lt 1 ] || [ "$hi" -gt 65535 ] || [ "$lo" -gt "$hi" ] 2>/dev/null; then
        printf '%s|0|0|?|%s|%s|%s|%s|%s|%s|%s\n' "$num" "$dir" "$action" "$src" "$fam" "$iface" "$dest" "$app"
        continue
      fi
    fi
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$num" "$lo" "$hi" "$proto" "$dir" "$action" "$src" "$fam" "$iface" "$dest" "$app"
  done < "$_lr_parsed"
  _lr_rc=$?
  rm -f -- "$_lr_parsed"
  return "$_lr_rc"
}

# ufw_has_unparseable_rules：是否存在无法解析的 ufw 规则（lo=0、hi=0、proto=? 的
# 标记记录）。有则返回 0、无则返回 1；`ufw status numbered` 读取失败时返回 2——
# 调用方不得把失败当成“无无法解析规则”（B4 同类缺口：两次读取之间失败会
# 多加一条无效 DENY，见 D6）。
ufw_has_unparseable_rules() {
  close_lock_fd_copy
  local _out _rc=0
  _out="$(ufw_unparseable_rules 2>/dev/null)" || _rc=$?
  if [ "$_rc" -ne 0 ]; then return 2; fi
  [ -n "$_out" ]
}

# ufw_unparseable_rules [快照文本]：打印无法解析的 ufw 规则编号，一行一个（供第 9 项写进报告）。
# `ufw status numbered` 失败时管道在 set -o pipefail 下返回 1（B4）；调用方
# 不得只看输出空就当成“无无法解析规则”，须查返回码（第 9 项与删规则处已查）。
# 第 1 参数是调用方已读过的快照文本时共用它，不重新读（Codex 第九轮 P1-2）。
ufw_unparseable_rules() {
  close_lock_fd_copy
  if [ "$#" -ge 1 ]; then
    printf '%s\n' "$1" | awk -F'|' '$2 == 0 && $3 == 0 && $4 == "?" { print $1 }'
  else
    ufw_list_rules 2>/dev/null | awk -F'|' '$2 == 0 && $3 == 0 && $4 == "?" { print $1 }'
  fi
}

# ufw_first_rule <端口> [协议] [v4|v6|any] [world-only: 0|1]：
# 首条覆盖该端口的入站规则记录（编号|...|地址族|接口|目标地址），无匹配返回 1。
# 返回 1 同时覆盖“无匹配”与“读取失败”两种情况：调用方（ufw_port_allowed /
# ufw_port_denied）把 1 都按 fail-closed 处理——放行核验判未放行（第 7/8 项
# 记 0 分）、拒绝核验判未拒绝（照常写 DENY 规则），不得把返回 1 当成“已确认
# 无规则”给满分（B4 同类口径）。
# world-only=1 时只看全网生效的规则：来源不限（Anywhere）且不限接口、
# 不限目标地址——带接口/地址/来源限制的放行只影响它自己的范围，世界流量
# 会落到后面的规则或默认策略（Codex 第四轮复审 P1：仅限 eth1 的 SSH 放行
# 不得算全网放行）。
ufw_first_rule() {
  close_lock_fd_copy
  local port="$1" proto="${2:-}" family="${3:-any}" world_only="${4:-0}"
  local num lo hi rproto dir action source fam iface dest app
  while IFS='|' read -r num lo hi rproto dir action source fam iface dest app; do
    [ "$dir" = "IN" ] || continue
    if [ "$world_only" -eq 1 ]; then
      [ "$source" = "Anywhere" ] || continue
      [ -z "$iface" ] || continue
      [ -z "$dest" ] || continue
    fi
    case "$family" in
      v4) [ "$fam" = "v4" ] || continue ;;
      v6) [ "$fam" = "v6" ] || continue ;;
    esac
    [ "$port" -ge "$lo" ] && [ "$port" -le "$hi" ] || continue
    if [ -n "$proto" ] && [ -n "$rproto" ] && [ "$rproto" != "$proto" ]; then continue; fi
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$num" "$lo" "$hi" "$rproto" "$dir" "$action" "$source" "$fam" "$iface" "$dest" "$app"
    return 0
  done < <(ufw_list_rules 2>/dev/null || true)
  return 1
}

# ufw_world_rule <端口> [协议] [v4|v6|any]：
# 首条对“全世界”生效的入站规则记录，无匹配返回 1。
ufw_world_rule() {
  close_lock_fd_copy
  ufw_first_rule "$1" "${2:-}" "${3:-any}" 1
}

# ufw_first_covering_rule <端口> [协议] [v4|v6|any]：
# 首条覆盖该端口的入站规则记录（不限来源），无匹配返回 1；只用于提示与测试。
# shellcheck disable=SC2329  # 脚本内终核已改按覆盖算，本函数仅供回归测试直接调用
ufw_first_covering_rule() {
  close_lock_fd_copy
  ufw_first_rule "$1" "${2:-}" "${3:-any}" 0
}

# ufw_port_allowed <端口> [协议] [v4|v6|any]：
# 首条全网生效的入站规则是 ALLOW/LIMIT 才算真正放行。
ufw_port_allowed() {
  close_lock_fd_copy
  local rec action
  rec="$(ufw_world_rule "$1" "${2:-}" "${3:-any}")" || return 1
  IFS='|' read -r _ _ _ _ _ action _ _ _ _ _ <<< "$rec"
  case "$action" in ALLOW|LIMIT) return 0 ;; *) return 1 ;; esac
}

# ufw_port_denied <端口> [协议] [v4|v6|any]：
# 首条全网生效的入站规则是 DENY/REJECT 才算真正拒绝。
ufw_port_denied() {
  close_lock_fd_copy
  local rec action
  rec="$(ufw_world_rule "$1" "${2:-}" "${3:-any}")" || return 1
  IFS='|' read -r _ _ _ _ _ action _ _ _ _ _ <<< "$rec"
  case "$action" in DENY|REJECT) return 0 ;; *) return 1 ;; esac
}

# ufw_ipv6_enabled：/etc/default/ufw 里 IPV6=yes（缺省即 yes）时返回 0。
# v6 核验只在 IPv6 启用时要求：IPv6 关掉的机器上没有 v6 规则，
# 要求 v6 放行会永远误判失败。
ufw_ipv6_enabled() {
  close_lock_fd_copy
  local v
  v="$(grep -E '^IPV6=' /etc/default/ufw 2>/dev/null | tail -n 1 | cut -d= -f2 || true)"
  case "$v" in
    no|NO) return 1 ;;
    *) return 0 ;;
  esac
}

# ufw_port_allowed_families <端口> [协议]：
# v4 必须放行；IPv6 启用时 v6 也必须放行——仅 v4 放行不算
# （Codex 第三轮复审 P1：v4 放行 + v6 拒绝时旧检查照样通过）。
ufw_port_allowed_families() {
  close_lock_fd_copy
  local port="$1" proto="${2:-}"
  ufw_port_allowed "$port" "$proto" v4 || return 1
  if ufw_ipv6_enabled; then
    ufw_port_allowed "$port" "$proto" v6 || return 1
  fi
  return 0
}

# ufw_port_denied_families <端口> [协议]：同上，拒绝也要 v4/v6 各自核对。
ufw_port_denied_families() {
  close_lock_fd_copy
  local port="$1" proto="${2:-}"
  ufw_port_denied "$port" "$proto" v4 || return 1
  if ufw_ipv6_enabled; then
    ufw_port_denied "$port" "$proto" v6 || return 1
  fi
  return 0
}

# ufw_port_allowed_anywhere <端口> [协议]：
# 任一地址族、任一协议（协议为空时 tcp/udp 都算）有全网放行即返回 0。
# 删面板规则后的最终核验曾用它；现终核按覆盖算（来源/接口受限的放行也算），
# 本函数保留作“全网放行”口径的查询 helper 与回归测试入口。
# shellcheck disable=SC2329  # 脚本内已无调用，仅供回归测试直接调用
ufw_port_allowed_anywhere() {
  close_lock_fd_copy
  local port="$1" proto="${2:-}"
  local fam pr
  if [ -n "$proto" ]; then
    for fam in v4 v6; do
      ufw_port_allowed "$port" "$proto" "$fam" && return 0
    done
  else
    for fam in v4 v6; do
      for pr in tcp udp; do
        ufw_port_allowed "$port" "$pr" "$fam" && return 0
      done
    done
  fi
  return 1
}

# ufw_insert_rule <位置> <动作> <规则参数...>：
# 拆分后插回子范围：位置有效（<= 当前规则数）时用 ufw insert 保持顺序，
# 否则（原规则是最后一条、删完已无规则）用 ufw <动作> 追加到末尾——
# ufw insert 在无规则时报 ERROR: Invalid position（Gemini 第三轮复审 P1）。
# 动作按原规则保留（ALLOW/LIMIT/DENY），不得悄悄改成 ALLOW。
ufw_insert_rule() {
  guard_check_not_triggered
  local ins="$1" action="$2"; shift 2
  local cur _ins_rc=0 _rules_text="" _rule_lines=()
  # 规则数读不到时不得当成“0 条规则”追加写入：位置算错会把子范围插到错误
  # 位置。读取失败直接返回 1、不写任何规则；调用方（拆分回插）收到 1 后
  # 走恢复原规则 + die，主流程由定时回滚兜底（B4 同类）。
  # 规则数不用 `| wc -l`：管道右侧的外部命令会从 $( ) 子 shell 继承锁 FD
  # 副本、占住回滚锁直到读取结束（O1 同类）；先整段读出，再用 mapfile 内建
  # 计数——$( ) 里只有 ufw_list_rules 自身，它入口已关 FD 副本。
  _rules_text="$(ufw_list_rules 2>/dev/null)" || _ins_rc=$?
  if [ "$_ins_rc" -ne 0 ]; then
    warn "ufw 规则数读取失败（ufw status numbered 失败），不写入规则"
    return 1
  fi
  if [ -z "$_rules_text" ]; then
    cur=0
  else
    mapfile -t _rule_lines <<< "$_rules_text"
    cur=${#_rule_lines[@]}
  fi
  action="${action,,}"  # 小写化：内建展开，不用 printf | tr 管道（同 O1 类）
  if [ "$ins" -le "$cur" ]; then
    ufw_run insert "$ins" "$action" "$@"
  else
    ufw_run "$action" "$@"
  fi
}

# ufw_covering_allow_rules <端口> [协议] [快照文本]：
# 覆盖该端口的全部入站放行规则记录（ALLOW/LIMIT，含来源受限与宽规则），
# 按编号从大到小输出；删面板规则时用。
# 第 3 参数（可选）是调用方已读过一次的 numbered 快照文本：给了就共用它，
# 不重新读 ufw——第 9 项的三个判定（无法解析、应用规则、字面覆盖）必须基于
# 同一份快照，分开重读时应用规则判断处恰好失败会跳过链核验、给满分
# （Codex 第九轮 P1-2）。不给快照时照常实时读。
# 返回码：实时读时 ufw_list_rules 失败返回 1（B4：不得当成“无覆盖规则”）；
# 成功时返回 0，输出为空即真正的无覆盖。
ufw_covering_allow_rules() {
  close_lock_fd_copy
  local port="$1" proto="${2:-}"
  local num lo hi rproto dir action source fam iface dest app
  local rules
  if [ "$#" -ge 3 ]; then
    rules="$(printf '%s\n' "$3" | sort -t'|' -k1,1nr)"
  else
    rules="$(ufw_list_rules 2>/dev/null | sort -t'|' -k1,1nr)" || return 1
  fi
  while IFS='|' read -r num lo hi rproto dir action source fam iface dest app; do
    [ "$dir" = "IN" ] || continue
    case "$action" in ALLOW|LIMIT) ;; *) continue ;; esac
    [ "$port" -ge "$lo" ] && [ "$port" -le "$hi" ] || continue
    if [ -n "$proto" ] && [ -n "$rproto" ] && [ "$rproto" != "$proto" ]; then continue; fi
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$num" "$lo" "$hi" "$rproto" "$dir" "$action" "$source" "$fam" "$iface" "$dest" "$app"
  done <<< "$rules"
  return 0
}

# ufw_first_covering_line <端口> [协议] [快照文本]：首条（编号最大）覆盖指定端口的入站放行记录，
# 读完全部输出再取首行——不得用 `| head -n 1`，否则 set -o pipefail 下 SIGPIPE
# 会让调用方误判（Gemini 第六轮复审 P1 同类隐患）。无覆盖时输出为空值并返回 0：
# 正常的无匹配是成功，不是错误——调用方直接用命令替换赋值，返回 1 会在
# set -e 下提前退出、连评分报告都不生成（Codex 第七轮复审 P1-1）。
# 读取错误单独处理：ufw 命令不可用或 `ufw status numbered` 失败时返回 1，
# 不得当成“无覆盖”（B4：numbered 失败时第 9 项照常满分的残留缺口）。
# 第 3 参数是调用方已读过的快照文本时共用它，不重新读（Codex 第九轮 P1-2）。
ufw_first_covering_line() {
  close_lock_fd_copy
  local all first
  command -v ufw >/dev/null 2>&1 || return 1
  if [ "$#" -ge 3 ]; then
    all="$(ufw_covering_allow_rules "$1" "${2:-}" "$3")" || return 1
  else
    all="$(ufw_covering_allow_rules "$1" "${2:-}")" || return 1
  fi
  first="${all%%$'\n'*}"
  [ -n "$first" ] && printf '%s\n' "$first"
  return 0
}

# ufw_literal_covering_line <端口> [协议] [快照文本]：首条字面规则（非应用展开）的入站放行记录，
# 读完全部输出再取首行。应用展开的记录不走这里——实际端口须按已加载规则核验
# （第 9 项，Codex 第六轮复审 P1-1）。无覆盖时输出为空值并返回 0，ufw 命令
# 不可用或 `ufw status numbered` 失败时返回 1（同 ufw_first_covering_line，
# Codex 第七轮复审 P1-1；B4）。
# 第 3 参数是调用方已读过的快照文本时共用它，不重新读（Codex 第九轮 P1-2）。
ufw_literal_covering_line() {
  close_lock_fd_copy
  local all first
  command -v ufw >/dev/null 2>&1 || return 1
  if [ "$#" -ge 3 ]; then
    all="$(ufw_covering_allow_rules "$1" "${2:-}" "$3" | awk -F'|' '$11 == ""')" || return 1
  else
    all="$(ufw_covering_allow_rules "$1" "${2:-}" | awk -F'|' '$11 == ""')" || return 1
  fi
  first="${all%%$'\n'*}"
  [ -n "$first" ] && printf '%s\n' "$first"
  return 0
}

# ufw_has_app_allow_rules [快照文本]：是否存在入站放行（ALLOW/LIMIT）且由应用名展开的规则。
# 第 9 项用它判断是否须按已加载规则核验实际端口。
# 第 1 参数是调用方已读过的快照文本时共用它，不重新读（Codex 第九轮 P1-2）。
# 返回码：存在返回 0；不存在返回 1；实时读时 `ufw status numbered` 失败同样返回 1——
# 调用方不得把返回 1 当成“已确认无应用规则”，第 9 项以覆盖检查的返回码为准
# 判定读取失败（B4 同类）。
ufw_has_app_allow_rules() {
  close_lock_fd_copy
  local num lo hi rproto dir action source fam iface dest app
  local rules
  if [ "$#" -ge 1 ]; then
    rules="$1"
  else
    rules="$(ufw_list_rules 2>/dev/null)" || return 1
  fi
  while IFS='|' read -r num lo hi rproto dir action source fam iface dest app; do
    [ "$dir" = "IN" ] || continue
    case "$action" in ALLOW|LIMIT) ;; *) continue ;; esac
    [ -n "$app" ] && return 0
  done <<< "$rules"
  return 1
}

# ufw_loaded_chain_rules <v4|v6>：把 iptables/ip6tables 的已加载链里的
# 放行（-j ACCEPT）与限流放行（-j ufw-user-limit* / ufw6-user-limit*）规则解析成
# lo|hi|协议|来源，一行一条。LIMIT 规则在 user-input 链里跳向 ufw-user-limit，
# 不算 ACCEPT 也得算放行（status 口径里 LIMIT 就是放行）。
# 链名按地址族区分：Debian 官方 UFW 的 IPv4 链是 ufw-user-input，IPv6 链是
# ufw6-user-input，限流链同理是 ufw-user-limit / ufw6-user-limit——向 ip6tables
# 查 ufw-user-input 永远读不到 v6 规则（Codex 第七轮复审 P1-2）。
ufw_loaded_chain_rules() {
  close_lock_fd_copy
  local fam="$1" cmd chain limit_prefix
  if [ "$fam" = "v6" ]; then cmd="ip6tables"; chain="ufw6-user-input"; limit_prefix="ufw6-user-limit";
  else cmd="iptables"; chain="ufw-user-input"; limit_prefix="ufw-user-limit"; fi
  command -v "$cmd" >/dev/null 2>&1 || return 1
  run_no_lock_fd "$LOCKED_CMD_TIMEOUT" "$cmd" -S "$chain" 2>/dev/null | awk -v chain="$chain" -v lim="$limit_prefix" '
    $0 ~ ("-A " chain) && ($NF == "ACCEPT" || $NF ~ ("^" lim)) {
      proto=""; src="Anywhere"; n=0
      for (i=1; i<=NF; i++) {
        if ($i == "-p") proto=$(i+1)
        if ($i == "-s") src=$(i+1)
        if ($i == "--dport") { n++; ports[n]=$(i+1) }
        if ($i == "--dports") { split($(i+1), arr, ","); for (k in arr) { n++; ports[n]=arr[k] } }
      }
      for (j=1; j<=n; j++) {
        split(ports[j], r, ":")
        lo=r[1]+0; hi=(r[2] != "" ? r[2]+0 : lo)
        if (lo >= 1 && hi <= 65535 && lo <= hi) printf "%d|%d|%s|%s\n", lo, hi, proto, src
      }
    }'
}

# ufw_chain_rules_accept <已加载链解析文本> <端口> [协议]：
# ufw_loaded_chain_rules 输出的 lo|hi|协议|来源行里是否有放行该端口的记录。
# 只解析传入的文本，不再调 iptables——调用方一次读取、各处共用（Codex 第八轮
# 复审 P1-2：链可读性探测与判定查询若分两次读，探测成功后查询仍可能失败，
# 失败会被当成“没有放行”给满分）。空文本即无放行，返回 1。
# 原先的 ufw_loaded_chain_available / ufw_loaded_accepts_fam / ufw_loaded_accepts
# 已删掉：它们就是“探测一次、判定再读一次”的旧路径，且 accepts_fam 里
# 的 `|| true` 会把读取失败吞成“没有放行”；第 9 项现只走一次读取。
ufw_chain_rules_accept() {
  close_lock_fd_copy
  local rules="$1" port="$2" proto="${3:-}"
  local lo hi pr src
  while IFS='|' read -r lo hi pr src; do
    [ -n "$lo" ] || continue
    [ "$port" -ge "$lo" ] && [ "$port" -le "$hi" ] || continue
    if [ -n "$proto" ] && [ -n "$pr" ] && [ "$pr" != "$proto" ]; then continue; fi
    return 0
  done <<< "$rules"
  return 1
}

ufw_allow() {
  guard_check_not_triggered
  local port="$1" proto="$2"
  valid_port "$port" || die "内部错误：非法端口 $port"
  if ufw_port_allowed_families "$port" "$proto"; then
    say "ufw 已放行：$port/$proto，跳过"
  else
    ufw_run allow "$port/$proto" || die "ufw allow $port/$proto 失败"
    say "ufw 放行：$port/$proto"
  fi
}

ufw_deny() {
  guard_check_not_triggered
  local port="$1" proto="$2"
  valid_port "$port" || die "内部错误：非法端口 $port"
  if ufw_port_denied_families "$port" "$proto"; then
    say "ufw 已拒绝：$port/$proto，跳过"
  else
    ufw_run deny "$port/$proto" || die "ufw deny $port/$proto 失败"
    say "ufw 拒绝：$port/$proto"
  fi
}

# rule_covers_biz_or_ssh <lo> <hi> [协议]：该端口范围是否覆盖任一 SSH 或业务端口。
rule_covers_biz_or_ssh() {
  local lo="$1" hi="$2" rproto="${3:-}"
  local p
  for p in "${SSH_PORTS[@]}"; do
    if [ "$p" -ge "$lo" ] && [ "$p" -le "$hi" ]; then
      if [ -z "$rproto" ] || [ "$rproto" = "tcp" ]; then return 0; fi
    fi
  done
  local spec port proto
  for spec in "${BIZ_PORTS[@]}"; do
    port="${spec%/*}"; proto="${spec#*/}"
    if [ "$port" -ge "$lo" ] && [ "$port" -le "$hi" ]; then
      if [ -z "$rproto" ] || [ "$rproto" = "$proto" ]; then return 0; fi
    fi
  done
  return 1
}

# ufw_split_segments <lo> <hi> [端口...]：把 [lo,hi] 按给定端口切成子范围，一行一个
# （"2000" 单端口不带冒号，"2000:2094" 范围带冒号；无剩余段时不输出）。
# 不给端口时按全部面板端口切（默认行为不变）；给端口时只扣那些端口——
# 同编号下同样覆盖面板端口的记录按本次要删的端口扣除后保留剩余段
# （Codex 第九轮 P1-3），不得顺带扣掉其他面板端口（后续删那个端口时再处理）。
ufw_split_segments() {
  local lo="$1" hi="$2"
  local start="$lo" p
  local -a sorted_panels=()
  if [ "$#" -gt 2 ]; then
    mapfile -t sorted_panels < <(printf '%s\n' "${@:3}" | sort -n)
  else
    mapfile -t sorted_panels < <(printf '%s\n' "${PANEL_PORTS[@]}" | sort -n)
  fi
  for p in "${sorted_panels[@]}"; do
    if [ "$p" -ge "$start" ] && [ "$p" -le "$hi" ]; then
      if [ "$((p - 1))" -ge "$start" ]; then
        if [ "$((p - 1))" -eq "$start" ]; then printf '%s\n' "$start"; else printf '%s:%s\n' "$start" "$((p - 1))"; fi
      fi
      start="$((p + 1))"
    fi
  done
  if [ "$start" -le "$hi" ]; then
    if [ "$start" -eq "$hi" ]; then printf '%s\n' "$start"; else printf '%s:%s\n' "$start" "$hi"; fi
  fi
}

# ufw_split_allow_rule <插回位置> <lo> <hi> [协议] [原动作] [接口] [目标地址] [已切分段]：
# 把排除面板端口后的子范围插回原位（顺序不变，后面的 DENY 仍排在后面；
# 子范围之间是同一动作，相互顺序不影响结果）。
# 第 8 参数（可选）：已切好的段列表（空格分隔，如 "2096:2100"），按原样插回，
# 不再按面板端口重切——同编号下同样覆盖面板端口的记录按本次端口扣除后的
# 剩余段走这里（Codex 第九轮 P1-3）。
# 协议为空表示 tcp/udp 都要拆；动作按原规则保留（ALLOW/LIMIT/DENY，
# 缺省 ALLOW），不得把 LIMIT 悄悄改成 ALLOW（Codex 第三轮复审 P1）。
# 接口/目标地址按原规则原样继承：有接口时插回命令带 "in on <接口>"，
# 有目标地址时带 "to <地址>"（都没有时带 "to any" 只是为了补齐语法，
# 语义仍是不限地址）；缺省为空表示不限。
# 地址族不在这里处理：ufw insert 没有地址族参数，单地址族的组拆不回去，
# 调用方已在删除前判定为无法安全拆分并报冲突，本函数只接双地址族的组
# （或 IPv6 已关时的纯 v4 组），插回时 ufw 会按 IPV6 开关重建同样的族。
# 调用方已确认来源不限且可安全拆分。
ufw_split_allow_rule() {
  local num="$1" lo="$2" hi="$3" rproto="${4:-}" action="${5:-ALLOW}"
  local iface="${6:-}" dest="${7:-}"
  local -a segs=()
  if [ -n "${8:-}" ]; then
    # $8 是空格分隔段列表；顶层 IFS 不含空格，必须显式 IFS=' '
    # （v1.7.9 全脚本 IFS 审计发现的同类第四处）。
    IFS=' ' read -ra segs <<< "$8"
  else
    mapfile -t segs < <(ufw_split_segments "$lo" "$hi")
  fi
  [ "${#segs[@]}" -gt 0 ] || die "内部错误：拆分规则无剩余段"
  # 继承原规则的范围属性：有接口/目标地址时，插回命令必须带上它们，
  # 否则子范围会被悄悄放宽到全接口/全地址。
  local -a scope_args=()
  if [ -n "$iface" ] || [ -n "$dest" ]; then
    scope_args=(in)
    [ -n "$iface" ] && scope_args+=(on "$iface")
    if [ -n "$dest" ]; then scope_args+=(to "$dest"); else scope_args+=(to any); fi
    scope_args+=(port)
  fi
  local seg proto ins="$num" ok=1
  local -a args=()
  # 插回参数形式（Gemini 第五轮复审 P1）：扩展语法（带 in/on/to/port）下，
  # port 后不能接 /tcp，必须拆成 "port <段> proto <协议>"；只有简单语法
  # （无接口、无目标地址）才能用 "<段>/<协议>"。拼错会在真实 UFW 上报
  # ERROR: Bad port，而此时原规则已被删除，留半成品状态。
  if [ -z "$rproto" ]; then
    for proto in tcp udp; do
      for seg in "${segs[@]}"; do
        if [ "${#scope_args[@]}" -gt 0 ]; then
          args=("${scope_args[@]}" "$seg" proto "$proto")
        else
          args=("$seg/$proto")
        fi
        ufw_insert_rule "$ins" "$action" "${args[@]}" || { ok=0; break 2; }
        ins=$((ins + 1))
      done
    done
  else
    for seg in "${segs[@]}"; do
      if [ "${#scope_args[@]}" -gt 0 ]; then
        args=("${scope_args[@]}" "$seg" proto "$rproto")
      else
        args=("$seg/$rproto")
      fi
      ufw_insert_rule "$ins" "$action" "${args[@]}" || { ok=0; break; }
      ins=$((ins + 1))
    done
  fi
  if [ "$ok" -eq 0 ]; then
    # 插回失败：原规则已被删除，尽力恢复原规则（同位置、同范围、同动作）
    # 再报错退出，不得留半成品状态；恢复本身也可能失败，最终由定时回滚兜底。
    local orig_seg="$lo"
    [ "$lo" -ne "$hi" ] && orig_seg="$lo:$hi"
    if [ "${#scope_args[@]}" -gt 0 ]; then
      if [ -n "$rproto" ]; then
        ufw_insert_rule "$num" "$action" "${scope_args[@]}" "$orig_seg" proto "$rproto" 2>/dev/null || true
      else
        ufw_insert_rule "$num" "$action" "${scope_args[@]}" "$orig_seg" 2>/dev/null || true
      fi
    else
      if [ -n "$rproto" ]; then
        ufw_insert_rule "$num" "$action" "$orig_seg/$rproto" 2>/dev/null || true
      else
        ufw_insert_rule "$num" "$action" "$orig_seg" 2>/dev/null || true
      fi
    fi
    die "拆分回插 ufw 规则失败，已尽力恢复原规则（$lo-$hi${rproto:+/$rproto}），请核对 ufw status numbered"
  fi
}

# ufw_rule_sibling_records <编号> <lo> <hi> <协议> <来源> <动作> <接口> <目标地址> <应用名>：
# 同一 ufw 规则编号下、不属于该组（同范围/协议/来源/动作/接口/目标地址/
# 应用名）的展开记录，一行一条。应用规则一条编号可展开成多条不同端口的
# 记录——只看覆盖面板端口的那条就按编号删整条，会连同编号下其他端口的放行
# 一起删掉（Codex 第八轮复审 P1-3）。读取失败返回 1，调用方须按 fail-closed
# 处理，不得当成“无其他记录”。
ufw_rule_sibling_records() {
  close_lock_fd_copy
  local want_num="$1" lo="$2" hi="$3" rproto="$4" source="$5" action="$6" iface="$7" dest="$8" app="$9"
  local num l2 h2 rp2 dir a2 s2 fam i2 d2 ap2
  local rules
  rules="$(ufw_list_rules 2>/dev/null)" || return 1
  while IFS='|' read -r num l2 h2 rp2 dir a2 s2 fam i2 d2 ap2; do
    [ "$num" = "$want_num" ] || continue
    if [ "$l2" = "$lo" ] && [ "$h2" = "$hi" ] && [ "$rp2" = "$rproto" ] \
        && [ "$s2" = "$source" ] && [ "$a2" = "$action" ] \
        && [ "$i2" = "$iface" ] && [ "$d2" = "$dest" ] && [ "$ap2" = "$app" ]; then
      continue
    fi
    printf '%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n' "$num" "$l2" "$h2" "$rp2" "$dir" "$a2" "$s2" "$fam" "$i2" "$d2" "$ap2"
  done <<< "$rules"
  return 0
}

# ufw_range_biz_ports <lo> <hi> [协议]：该范围覆盖的 SSH/业务端口列表
# （空格分隔，如 "22/tcp 443/tcp"，去重后输出），无则输出空。口径与
# rule_covers_biz_or_ssh 一致（SSH 端口只算 tcp）。
ufw_range_biz_ports() {
  local lo="$1" hi="$2" rproto="${3:-}"
  local out="" p spec port proto
  for p in "${SSH_PORTS[@]}"; do
    if [ "$p" -ge "$lo" ] && [ "$p" -le "$hi" ]; then
      if [ -z "$rproto" ] || [ "$rproto" = "tcp" ]; then
        case " $out " in *" $p/tcp "*) ;; *) out="$out $p/tcp" ;; esac
      fi
    fi
  done
  for spec in "${BIZ_PORTS[@]}"; do
    port="${spec%/*}"; proto="${spec#*/}"
    if [ "$port" -ge "$lo" ] && [ "$port" -le "$hi" ]; then
      if [ -z "$rproto" ] || [ "$rproto" = "$proto" ]; then
        case " $out " in *" $spec "*) ;; *) out="$out $spec" ;; esac
      fi
    fi
  done
  printf '%s' "${out# }"
}

# ufw_split_feasible <来源> <has_v4 0/1> <has_v6 0/1> <族名>：
# 该组能否用 ufw insert 原样重建（来源必须不限；双族须 IPv6 开；单 v4 须
# IPv6 关；单 v6 永远重建不出）。可行返回 0、无输出；不可行返回 1 并输出原因。
ufw_split_feasible() {
  local source="$1" has_v4="$2" has_v6="$3" fam="$4"
  if [ "$source" != "Anywhere" ]; then
    printf '来源 %s 受限' "$source"
    return 1
  fi
  if [ "$has_v4" -eq 1 ] && [ "$has_v6" -eq 1 ]; then
    if ufw_ipv6_enabled; then
      return 0
    fi
    printf 'v4/v6 双族规则，但 IPv6 已关，插回重建不出 v6'
    return 1
  fi
  if [ "$has_v4" -eq 1 ] && ! ufw_ipv6_enabled; then
    return 0
  fi
  printf '仅 %s 单地址族，ufw insert 重建不出同族规则' "$fam"
  return 1
}

# ufw_norm_delete_nums <编号...>：删除列表去重后按降序输出，一行一个。
# 同一编号不得删两次——应用配置重复声明同一端口时，一条编号会展开成多条
# 记录（ufw_list_rules 经 ufw app info 展开），不去重时第二次按同一编号
# 删除会删掉递补上来的无关规则（如 8080/tcp DENY，Codex 第十轮 P1-1）；
# 降序执行则删高编号不影响低编号的位置，删完编号前移也不会错删
# （同组 v4/v6 孪生规则也一样）。非法编号直接丢弃；空输入输出空、返回 0。
ufw_norm_delete_nums() {
  local -A _seen=()
  local -a _uniq=()
  local _n
  for _n in "$@"; do
    case "$_n" in ''|*[!0-9]*) continue ;; esac
    if [ -z "${_seen[$_n]:-}" ]; then _seen[$_n]=1; _uniq+=("$_n"); fi
  done
  if [ "${#_uniq[@]}" -gt 0 ]; then
    printf '%s\n' "${_uniq[@]}" | sort -nr
  fi
  return 0
}

# 删掉指定端口的全部入站放行规则（ALLOW/LIMIT，来源不限或受限都删）。
# 每次改动后重新查询编号（删完编号会前移）；同组（同范围/协议/来源/动作/
# 接口/目标地址）的 v4/v6 孪生规则一次处理完。覆盖了业务/SSH 端口的范围
# 规则不整条删：可安全拆分的拆分成排除面板端口的子范围后插回原位（继承
# 原规则的动作、接口、目标地址与地址族）；来源受限、带接口/地址但无法
# 原样重建、或单地址族的，删除前就记 UFW_PANEL_MANUAL、不动它，第 9 项
# 0 分并退出 1（Codex 第四轮复审 P1：ufw insert 没有地址族参数，单 v6
# 的 LIMIT 范围规则拆回去会多出 v4 放行，只能报冲突，不能悄悄放宽）。
# 同编号的其他展开记录也要先查：一编号可展开成多条不同端口的记录（如应用
# 规则同时放行 2095 与 443），只看覆盖面板端口的那条就按编号删整条，会连
# 同编号下其他端口的放行一起删掉（Codex 第八轮复审 P1-3）。不覆盖面板端口
# 的同编号记录整段保留（重建得出才删、插回保留段；重建不出先报冲突、不动它）。
# 协议为空表示 tcp/udp 都删（删面板规则时传 ""）。
ufw_delete_allow_by_number() {
  local port="$1" proto="$2"
  local -a recs=()
  local -a group_nums=()
  local rec num lo hi rproto dir action source fam iface dest app
  local r n2 l2 h2 rp2 a2 s2 f2 i2 d2 ap2 g min_num has_v4 has_v6
  # 无法解析的规则在场时无法确认面板是否已封闭：不动任何规则，直接记手动处理，
  # 第 9 项 0 分并退出 1（主流程随后恢复快照）。
  local unp unp_rc=0
  # 不用 `| tr`：管道右侧的外部命令会从 $( ) 子 shell 继承锁 FD 副本（O1 同类）；
  # 内建展开换行转空格，等价（$( ) 已剥掉末尾换行）。
  unp="$(ufw_unparseable_rules 2>/dev/null)" || unp_rc=$?
  unp="${unp//$'\n'/ }"
  unp="${unp% }"
  if [ "$unp_rc" -ne 0 ]; then
    UFW_PANEL_MANUAL="ufw 规则读取失败（ufw status numbered 失败），无法确认面板端口 $port 已封闭"
    warn "面板端口 $port：$UFW_PANEL_MANUAL；未写入任何改动，需手动处理"
    return 0
  fi
  if [ -n "$unp" ]; then
    UFW_PANEL_MANUAL="存在无法解析的 ufw 规则（#${unp// /, #}），无法确认面板端口 $port 已封闭"
    warn "面板端口 $port：$UFW_PANEL_MANUAL；未写入任何改动，需手动处理"
    return 0
  fi
  while true; do
    guard_check_not_triggered
    mapfile -t recs < <(ufw_covering_allow_rules "$port" "$proto")
    [ "${#recs[@]}" -gt 0 ] || break
    rec="${recs[0]}"
    IFS='|' read -r num lo hi rproto dir action source fam iface dest app <<< "$rec"
    # 同组编号（同范围/协议/来源/动作/接口/目标地址）：v4/v6 孪生规则一起处理，
    # 只拆一次，不重复插回。接口/目标地址不同就是不同组，不得混拆。
    group_nums=("$num")
    has_v4=0; has_v6=0
    case "$fam" in v4) has_v4=1 ;; v6) has_v6=1 ;; esac
    for r in "${recs[@]:1}"; do
      IFS='|' read -r n2 l2 h2 rp2 _ a2 s2 f2 i2 d2 ap2 <<< "$r"
      if [ "$l2" = "$lo" ] && [ "$h2" = "$hi" ] && [ "$rp2" = "$rproto" ] \
          && [ "$s2" = "$source" ] && [ "$a2" = "$action" ] \
          && [ "$i2" = "$iface" ] && [ "$d2" = "$dest" ] && [ "$ap2" = "$app" ]; then
        group_nums+=("$n2")
        case "$f2" in v4) has_v4=1 ;; v6) has_v6=1 ;; esac
      fi
    done
    # 同一编号不得删两次：应用配置重复声明同一端口时，一条编号展开成多条
    # 记录，group 里会带重复编号；不去重时第二次按同一编号删除会删掉递补
    # 上来的无关规则（Codex 第十轮 P1-1）。去重后按编号降序删：删高编号
    # 不影响低编号的位置。
    mapfile -t group_nums < <(ufw_norm_delete_nums "${group_nums[@]}")
    # 同编号其他展开记录（Codex 第八轮复审 P1-3）：一条 ufw 规则编号可展开
    # 成多条不同端口的记录（如应用规则同时放行 2095 与业务端口 443）。
    # 只看覆盖面板端口的那条就按编号删整条，会连同编号下其他端口的放行
    # 一起删掉。删除前必须先查该编号的全部展开记录。
    local _sib_out _sib_rc=0 _sib
    local -a _sib_all=()
    for g in "${group_nums[@]}"; do
      _sib_out="$(ufw_rule_sibling_records "$g" "$lo" "$hi" "$rproto" "$source" "$action" "$iface" "$dest" "$app" 2>/dev/null)" || _sib_rc=1
      [ "$_sib_rc" -ne 0 ] && break
      while IFS= read -r _sib; do
        [ -n "$_sib" ] && _sib_all+=("$_sib")
      done <<< "$_sib_out"
    done
    if [ "$_sib_rc" -ne 0 ]; then
      UFW_PANEL_MANUAL="ufw 规则读取失败（ufw status numbered 失败），无法确认规则 #${num} 覆盖的全部端口"
      warn "面板端口 $port：$UFW_PANEL_MANUAL；未写入任何改动，需手动处理"
      return 0
    fi
    # 需保留的组：覆盖记录本身的范围若覆盖业务/SSH 端口，保留其非面板子范围；
    # 不覆盖面板端口的同编号记录，整段保留。每组按“lo|hi|协议|来源|动作|
    # 接口|目标地址|应用名|has_v4|has_v6|族名”归并，v4/v6 孪生记一处。
    # 任一组重建不出时，删除前报告冲突、不写任何改动。
    local _need_preserve=0 _lost_biz=""
    local -a _preserve_groups=()
    local _sn _sl _sh _sp _sd _sa _ss _sf _si _sde _sap
    local -a _segs=()
    local _found _pi2 _plo _phi _pp _ps _pa _pi _pd _pap _pv4 _pv6 _pf _pverb _seg _seg_lo _seg_hi _verbatim _vseg
    if rule_covers_biz_or_ssh "$lo" "$hi" "$rproto"; then
      _need_preserve=1
      _preserve_groups+=("$lo|$hi|$rproto|$source|$action|$iface|$dest|$app|$has_v4|$has_v6|$fam|0")
      _lost_biz="$(ufw_range_biz_ports "$lo" "$hi" "$rproto")"
    fi
    for _sib in "${_sib_all[@]}"; do
      IFS='|' read -r _sn _sl _sh _sp _sd _sa _ss _sf _si _sde _sap <<< "$_sib"
      # 只保留 IN 方向的 ALLOW/LIMIT 记录。
      [ "$_sd" = "IN" ] || continue
      case "$_sa" in ALLOW|LIMIT) ;; *) continue ;; esac
      # 同编号下同样覆盖面板端口的记录：不能整段丢弃——按本次要删的端口
      # 扣除后保留剩余段（Codex 第九轮 P1-3：2095/tcp + 2095:2100/udp 同编号
      # 时，UDP 范围扣除 2095 后余 2096:2100/udp，2097/udp 不得随整条规则
      # 被删掉）。只扣本次的端口，不扣其他面板端口（后续删那个端口时再处理）；
      # 剩余段按原样插回（verbatim=1），不得再按全部面板端口重切。
      # 不覆盖面板端口的记录仍按全部面板端口切分后保留（原行为不变）。
      _verbatim=0
      if [ "$port" -ge "$_sl" ] && [ "$port" -le "$_sh" ] \
          && { [ -z "$proto" ] || [ -z "$_sp" ] || [ "$_sp" = "$proto" ]; }; then
        _verbatim=1
        mapfile -t _segs < <(ufw_split_segments "$_sl" "$_sh" "$port")
      else
        mapfile -t _segs < <(ufw_split_segments "$_sl" "$_sh")
      fi
      # 拆分后无剩余段（整个范围都是面板端口）时不用保留。
      [ "${#_segs[@]}" -gt 0 ] || continue
      _need_preserve=1
      # 每段一个保留组（同组键的 v4/v6 孪生记一处；verbatim 组按原样插回）。
      for _seg in "${_segs[@]}"; do
        case "$_seg" in
          *:* ) _seg_lo="${_seg%%:*}"; _seg_hi="${_seg##*:}" ;;
          * ) _seg_lo="$_seg"; _seg_hi="$_seg" ;;
        esac
        _found=0
        for _pi2 in "${!_preserve_groups[@]}"; do
          IFS='|' read -r _plo _phi _pp _ps _pa _pi _pd _pap _pv4 _pv6 _pf _pverb <<< "${_preserve_groups[$_pi2]}"
          if [ "$_plo" = "$_seg_lo" ] && [ "$_phi" = "$_seg_hi" ] && [ "$_pp" = "$_sp" ] \
              && [ "$_ps" = "$_ss" ] && [ "$_pa" = "$_sa" ] && [ "$_pi" = "$_si" ] \
              && [ "$_pd" = "$_sde" ] && [ "$_pap" = "$_sap" ] && [ "${_pverb:-0}" = "$_verbatim" ]; then
            case "$_sf" in v4) _pv4=1 ;; v6) _pv6=1 ;; esac
            _preserve_groups[$_pi2]="$_plo|$_phi|$_pp|$_ps|$_pa|$_pi|$_pd|$_pap|$_pv4|$_pv6|$_pf|$_pverb"
            _found=1
            break
          fi
        done
        if [ "$_found" -eq 0 ]; then
          local _nv4=0 _nv6=0
          case "$_sf" in v4) _nv4=1 ;; v6) _nv6=1 ;; esac
          _preserve_groups+=("$_seg_lo|$_seg_hi|$_sp|$_ss|$_sa|$_si|$_sde|$_sap|$_nv4|$_nv6|$_sf|$_verbatim")
        fi
        # 冲突报告里写清将被一并删掉的业务/SSH 端口（展示时去重；只算剩余段里的）。
        _lost_biz="$_lost_biz $(ufw_range_biz_ports "$_seg_lo" "$_seg_hi" "$_sp")" || true
      done
    done
    if [ "$_need_preserve" -eq 1 ]; then
      # 可行性判定在删除前做：任一保留组重建不出就报冲突、不写任何改动。
      local _freason="" _pg
      for _pg in "${_preserve_groups[@]}"; do
        IFS='|' read -r _plo _phi _pp _ps _pa _pi _pd _pap _pv4 _pv6 _pf _pverb <<< "$_pg"
        if ! _freason="$(ufw_split_feasible "$_ps" "$_pv4" "$_pv6" "$_pf" 2>/dev/null)"; then
          break
        fi
        _freason=""
      done
      if [ -z "$_freason" ]; then
        say "拆分 ufw 放行规则（$lo-$hi${rproto:+/$rproto} 覆盖面板端口 $port，保留同编号其他端口与业务/SSH 端口）"
        min_num="${group_nums[0]}"
        for g in "${group_nums[@]}"; do
          [ "$g" -lt "$min_num" ] && min_num="$g"
        done
        for g in "${group_nums[@]}"; do
          ufw_run --force delete "$g" || die "删除 ufw 规则 #$g 失败"
        done
        for _pg in "${_preserve_groups[@]}"; do
          IFS='|' read -r _plo _phi _pp _ps _pa _pi _pd _pap _pv4 _pv6 _pf _pverb <<< "$_pg"
          if [ "${_pverb:-0}" = "1" ]; then
            # 已按本次端口切好的剩余段：按原样插回，不得再按全部面板端口重切。
            _vseg="$_plo"
            [ "$_plo" -ne "$_phi" ] && _vseg="$_plo:$_phi"
            ufw_split_allow_rule "$min_num" "$_plo" "$_phi" "$_pp" "$_pa" "$_pi" "$_pd" "$_vseg"
          else
            ufw_split_allow_rule "$min_num" "$_plo" "$_phi" "$_pp" "$_pa" "$_pi" "$_pd"
          fi
        done
      else
        local _lost_disp
        _lost_disp="$(printf '%s' "$_lost_biz" | tr ' ' '\n' | awk 'NF && !seen[$0]++' | tr '\n' ' ')" || true
        _lost_disp="${_lost_disp% }"
        if [ -n "$_lost_disp" ]; then
          UFW_PANEL_MANUAL="规则 #${num}（${lo}-${hi}${rproto:+/$rproto}）覆盖面板端口 $port 与业务/SSH 端口（${_lost_disp}），${_freason}，无法安全拆分"
        else
          UFW_PANEL_MANUAL="规则 #${num}（${lo}-${hi}${rproto:+/$rproto}）覆盖面板端口 $port 与同编号其他端口，${_freason}，无法安全拆分"
        fi
        warn "面板端口 $port：$UFW_PANEL_MANUAL；该范围规则未写入任何改动，需手动处理"
        return 0
      fi
    else
      for g in "${group_nums[@]}"; do
        say "删除 ufw 放行规则 #$g（$port${proto:+/$proto}）"
        ufw_run --force delete "$g" || die "删除 ufw 规则 #$g 失败"
      done
    fi
  done
  # 删完再核一次：任一地址族、任一协议、任一来源/接口/地址还有入站放行，
  # 就说明有解析不出的规则，直接报错，不悄悄放过（TCP 拒绝掩盖 UDP 放行、
  # 来源受限或接口受限放行被全网检查漏掉时也不能漏检）。
  # 覆盖检查返回 1 是读取失败，不得当成“已删干净”（B4 同类）。
  local _del_cover _del_rc=0
  _del_cover="$(ufw_first_covering_line "$port" "$proto")" || _del_rc=$?
  if [ "$_del_rc" -ne 0 ]; then
    die "面板端口 $port${proto:+/$proto}：ufw 规则读取失败，无法确认放行规则已删掉，请手动处理"
  fi
  if [ -n "$_del_cover" ]; then
    die "面板端口 $port${proto:+/$proto} 的放行规则删不掉，请手动处理"
  fi
  # 无法解析规则终核：须区分“无”（1）、“有”（0）与“读取失败”（2）——
  # 读取失败不得当成“无”放过（B4 同类缺口 D6）。
  local _unp_rc=0
  ufw_has_unparseable_rules || _unp_rc=$?
  if [ "$_unp_rc" -eq 2 ]; then
    die "面板端口 $port${proto:+/$proto}：ufw 规则读取失败，无法确认面板已封闭，请手动处理"
  elif [ "$_unp_rc" -eq 0 ]; then
    die "面板端口 $port${proto:+/$proto}：存在无法解析的 ufw 规则，无法确认面板已封闭，请手动处理"
  fi
}

configure_ufw() {
  say "配置 ufw ..."
  local p spec port proto
  # 整个写规则阶段持同一把锁（flock）：超时回滚与人工取消必须先拿同一把锁
  # 才能恢复/取消，主流程写规则前在持锁状态下确认 guard 未触发——三者互斥，
  # 不存在“检查时未触发、写规则时已触发”的竞态（Codex 第五轮复审 P1）。
  # 回滚保护必须在首次写规则前启动（计时器在首批规则写入后才启动，
  # 等于没保护最危险的那几步）。
  ufw_lock_acquire
  start_ufw_guard
  for p in "${SSH_PORTS[@]}"; do
    ufw_allow "$p" tcp
  done
  for spec in "${BIZ_PORTS[@]}"; do
    port="${spec%/*}"
    proto="${spec#*/}"
    ufw_allow "$port" "$proto"
  done
  # 默认策略必须显式设置并核验：只看 Status: active 会给全端口放行的机器打满分。
  # 三条命令各写各的，每条执行前都再确认一次 guard 未触发——只在第一条前
  # 检查一次的话，中间状态翻转后仍会继续写规则（Codex 第五轮复审 P1 的原场景）。
  guard_check_not_triggered
  ufw_run default deny incoming || die "ufw default deny incoming 设置失败"
  guard_check_not_triggered
  ufw_run default allow outgoing || die "ufw default allow outgoing 设置失败"
  guard_check_not_triggered
  ufw_run --force enable || die "ufw enable 失败"
  # 面板端口：删掉已有的放行规则，再显式拒绝。
  # 默认拒绝下显式拒绝本是多余，但写明意图，且能防住以后有人改默认策略。
  # 删不掉的（无法安全拆分的范围规则）不加无用的 DENY，第 9 项会记 0 分。
  for p in "${PANEL_PORTS[@]}"; do
    ufw_delete_allow_by_number "$p" ""
    # 终核按覆盖算：来源/接口/地址受限的放行也算对外开放（第 9 项同口径），
    # 残留就跳过显式拒绝并告警，不加一条排在放行之后的无用 DENY。
    # 覆盖检查返回 1 是读取失败：不得当成“已删干净”去加 DENY，记手动处理、
    # 跳过显式拒绝，第 9 项将记 0 分（B4 同类）。
    local _pc_cover _pc_rc=0
    _pc_cover="$(ufw_first_covering_line "$p" "")" || _pc_rc=$?
    # 无法解析规则终核：须区分“无”（1）、“有”（0）与“读取失败”（2）——
    # 读取失败不得当成“无”去加 DENY（B4 同类缺口 D6）。
    local _unp_rc=0
    ufw_has_unparseable_rules || _unp_rc=$?
    if [ "$_pc_rc" -ne 0 ]; then
      UFW_PANEL_MANUAL="ufw 规则读取失败（ufw status numbered 失败），无法确认面板端口 $p 已封闭"
      warn "面板端口 $p：$UFW_PANEL_MANUAL；跳过显式拒绝，第 9 项将记 0 分"
    elif [ -n "$_pc_cover" ]; then
      warn "面板端口 $p 仍对外放行（${UFW_PANEL_MANUAL:-规则删不掉，原因未知}），跳过显式拒绝，第 9 项将记 0 分"
    elif [ "$_unp_rc" -eq 2 ]; then
      UFW_PANEL_MANUAL="ufw 规则读取失败（ufw status numbered 失败），无法确认面板端口 $p 已封闭"
      warn "面板端口 $p：$UFW_PANEL_MANUAL；跳过显式拒绝，第 9 项将记 0 分"
    elif [ "$_unp_rc" -eq 0 ]; then
      warn "面板端口 $p：存在无法解析的 ufw 规则，无法确认面板已封闭，跳过显式拒绝，第 9 项将记 0 分"
    else
      ufw_deny "$p" tcp
    fi
  done
  # ufw 是 oneshot 服务，is-active 不可信；开机自启必须单独确认。
  guard_check_not_triggered
  run_tracked_write "$UFW_WRITE_PID_FILE" "$UFW_LOCK_FD" "$UFW_LOCK_FILE" \
    "$LOCKED_CMD_KILL_AFTER" "$LOCKED_CMD_TIMEOUT" systemctl enable ufw || die "ufw 开机自启设置失败"
  # 先整段读出再判（同 snapshot_ufw：grep -q + pipefail 会误判）。
  local ufw_status_out ufw_verbose_out
  ufw_status_out="$(ufw_run status 2>/dev/null || true)"
  case "$ufw_status_out" in *"Status: active"*) ;; *) die "ufw 未处于 active" ;; esac
  ufw_verbose_out="$(ufw_run status verbose 2>/dev/null || true)"
  case "$ufw_verbose_out" in *"Default: deny (incoming)"*) ;; *) die "ufw 默认策略不是 deny incoming" ;; esac
  # 面板处理完立即核验业务端口：拆分或删除若误伤业务端口，
  # 在这里发现并恢复快照，而不是等复检报告、更不是悄悄断业务。
  for p in "${SSH_PORTS[@]}"; do
    ufw_port_allowed_families "$p" tcp || { restore_ufw_snapshot || warn "ufw 状态恢复失败（定时回滚保护仍在，300 秒后会自动再次恢复）"; die "面板规则处理后 SSH 端口 $p 未放行，需手动处理"; }
  done
  for spec in "${BIZ_PORTS[@]}"; do
    port="${spec%/*}"
    proto="${spec#*/}"
    ufw_port_allowed_families "$port" "$proto" || { restore_ufw_snapshot || warn "ufw 状态恢复失败（定时回滚保护仍在，300 秒后会自动再次恢复）"; die "面板规则处理后业务端口 $spec 未放行，需手动处理"; }
  done
  say "ufw 已启用（默认拒绝入站，只放 SSH 与业务端口）"
}

# ---- 复检 ----
# 10 项检查，每项 10 分，满分 100。不适用项按 SKIP 计满分并注明原因。
declare -a CHECK_LINES=()
SCORE=0

record_check() {
  # record_check <名称> <PASS|FAIL|SKIP> <得分> <说明>
  local name="$1" result="$2" pts="$3" note="$4"
  CHECK_LINES+=("${result}|${name}|${pts}|${note}")
  SCORE=$((SCORE + pts)) || true
}

# ---- cscli JSON 解析 ----
# cscli 输出优先用 -o json + python3 解析，避免表格格式变化影响正则。
# 某版本不支持 -o json 时回退到文本解析，并只警告一次。
cscli_json_warn_once() {
  if [ "$CSCLI_JSON_WARNED" -eq 0 ]; then
    CSCLI_JSON_WARNED=1
    warn "cscli -o json 不可用，改用文本解析（正则可能随表格格式变化而失效）"
  fi
}

# cscli_json_names <模式> <cscli 参数...>：跑 cscli ... -o json，打印名字列表。
# 模式 enabled：status 为 enabled 的项；模式 bouncer：名字含 firewall-bouncer 的项。
# JSON 不可用或解析失败返回 1（调用方回退文本解析）。
# 空列表是合法成功（新机器无 bouncer/场景），调用方不得把空列表当成
# JSON 不可用而误报 WARN。
cscli_json_names() {
  local mode="$1"
  shift
  local tmp py
  tmp="$(mktemp)" || die "无法创建临时文件"
  TMP_FILES+=("$tmp")
  py="$(mktemp)" || die "无法创建临时文件"
  TMP_FILES+=("$py")
  run_no_lock_fd "$LOCKED_CMD_TIMEOUT" cscli "$@" -o json > "$tmp" 2>/dev/null || return 1
  cat > "$py" <<'PYEOF'
import json
import sys

mode = sys.argv[1]
path = sys.argv[2]
try:
    data = json.load(open(path))
except Exception:
    sys.exit(1)
found = []


def walk(o):
    if isinstance(o, dict):
        name = o.get("name")
        if isinstance(name, str):
            if mode == "enabled" and o.get("status") == "enabled":
                found.append(name)
            elif mode == "bouncer" and "firewall-bouncer" in name:
                found.append(name)
        for v in o.values():
            walk(v)
    elif isinstance(o, list):
        for v in o:
            walk(v)


walk(data)
for n in found:
    print(n)
PYEOF
  python3 "$py" "$mode" "$tmp" 2>/dev/null || return 1
  return 0
}

# bouncer 是否已在 cscli 注册（JSON 优先，失败回退文本）。
bouncer_registered() {
  local list
  if list="$(cscli_json_names bouncer bouncers list 2>/dev/null)"; then
    grep -q "firewall-bouncer" <<<"$list"
    return $?
  fi
  cscli_json_warn_once
  local rc=0
  list="$(run_no_lock_fd "$LOCKED_CMD_TIMEOUT" cscli bouncers list 2>/dev/null)" || rc=$?
  [ "$rc" -eq 0 ] && grep -q "firewall-bouncer" <<<"$list"
}

scenario_enabled() {
  # 场景名必须完整匹配（ssh-bf 不能匹配上 ssh-bf_user-enum），
  # 且状态必须是 enabled（disabled 里含 enabled 子串，要用 -w 排除）。
  local name="$1" list
  if list="$(cscli_json_names enabled scenarios list 2>/dev/null)"; then
    grep -qx "$name" <<<"$list"
    return $?
  fi
  cscli_json_warn_once
  local rc=0 enabled_list
  list="$(run_no_lock_fd "$LOCKED_CMD_TIMEOUT" cscli scenarios list 2>/dev/null)" || rc=$?
  [ "$rc" -eq 0 ] || return "$rc"
  enabled_list="$(grep -w "enabled" <<<"$list" || true)"
  grep -Eq "${name}([[:space:]]|$)" <<<"$enabled_list"
}


# check_ssh_scenarios：复检第 3 项。满分须清单六个场景逐项都在
# （其他 ssh-* 场景不能凑数、缺 ssh-generic-test 不得满分，Codex
# 复审 P2-3）；核心三场景在但六个不全给半分；核心缺失 0 分。
check_ssh_scenarios() {
  if ! command -v cscli >/dev/null 2>&1; then
    record_check "SSH 场景已启用" FAIL 0 "cscli 未安装"
    return 0
  fi
  local sc core_ok=1 all_ok=1 missing=""
  for sc in "${SSH_SCENARIOS[@]}"; do
    if ! scenario_enabled "$sc"; then
      all_ok=0
      missing="$missing ${sc#crowdsecurity/}"
    fi
  done
  for sc in "${SSH_SCENARIOS_CORE[@]}"; do
    scenario_enabled "$sc" || core_ok=0
  done
  if [ "$all_ok" -eq 1 ]; then
    record_check "SSH 场景已启用" PASS 10 "清单 6 个 SSH 场景逐项已启用"
  elif [ "$core_ok" -eq 1 ]; then
    record_check "SSH 场景已启用" PASS 5 "核心 3 个已启用，清单未满 6 个（缺：$missing）"
  else
    record_check "SSH 场景已启用" FAIL 0 "核心场景（ssh-bf / ssh-slow-bf / ssh-time-based-bf）有缺失（缺：$missing）"
  fi
}

valid_domain() {
  local d="$1"
  [ -n "$d" ] || return 1
  case "$d" in
    *[!A-Za-z0-9.-]*) return 1 ;;
    -*|*-|*..*|.*|*.) return 1 ;;
  esac
  case "$d" in
    *.*) return 0 ;;
    *) return 1 ;;
  esac
}

# curl 探一次 URL，只返回 HTTP 状态码；连不上返回 000。
http_code() {
  local url="$1" timeout_s="$2" code
  code="$(run_no_lock_fd "$timeout_s" curl -s -o /dev/null -w '%{http_code}' --max-time "$timeout_s" "$url" 2>/dev/null || true)"
  [ -z "$code" ] && code="000"
  printf '%s' "$code"
}

# effective_jail_sshd [配置目录]：折算 fail2ban 实际加载的全部 jail 配置里
# [sshd] 的生效 backend 与 journalmatch。加载顺序 jail.conf -> jail.d/*.conf ->
# jail.local -> jail.d/*.local，后读到的覆盖先读到的（jail.local 优先级高于
# jail.d/*.conf，与上游 fail2ban 一致；v1.4.0，Codex 第四轮复审 P2）；[sshd]
# 的值优先于 [DEFAULT]。输出四行：BACKEND <值或->、BACKEND_FROM <文件>、JM <值或->、JM_FROM <文件>。
# 只用于复检核对，不改任何文件。
# shellcheck disable=SC2120 # 配置目录参数供桩测试注入，生产调用用默认值
effective_jail_sshd() {
  local base="${1:-/etc/fail2ban}" tmp
  tmp="$(mktemp)" || die "无法创建临时文件"
  TMP_FILES+=("$tmp")
  cat > "$tmp" <<'PYEOF'
import glob
import os
import sys

base = sys.argv[1] if len(sys.argv) > 1 else "/etc/fail2ban"
files = [os.path.join(base, "jail.conf")]
files += sorted(glob.glob(os.path.join(base, "jail.d", "*.conf")))
files += [os.path.join(base, "jail.local")]
files += sorted(glob.glob(os.path.join(base, "jail.d", "*.local")))
be_d = jm_d = None
be_s = jm_s = None
be_from = jm_from = ""
section = ""
for f in files:
    if not os.path.isfile(f):
        continue
    try:
        text = open(f, encoding="utf-8", errors="replace").read()
    except Exception:
        continue
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip().lower()
        val = val.strip()
        if "#" in val:
            val = val.split("#", 1)[0].strip()
        if section == "DEFAULT":
            if key == "backend":
                be_d = val
                be_from = f
            elif key == "journalmatch":
                jm_d = val
                jm_from = f
        elif section == "sshd":
            if key == "backend":
                be_s = val
                be_from = f
            elif key == "journalmatch":
                jm_s = val
                jm_from = f
be = be_s if be_s is not None else be_d
jm = jm_s if jm_s is not None else jm_d
print("BACKEND %s" % (be if be is not None else "-"))
print("BACKEND_FROM %s" % be_from)
print("JM %s" % (jm if jm is not None else "-"))
print("JM_FROM %s" % jm_from)
PYEOF
  python3 "$tmp" "$base" 2>/dev/null || true
}

# ---- 第 5 项复检：fail2ban sshd jail 参数（查实际生效值） ----
# 注意：上游 fail2ban-client 没有 "get sshd backend" 接口（0.11.2/1.0.2/1.1.0
# 均无），不要用它。backend 的运行态证据是 status 里的 "Journal matches:" 行
# （文件型后端显示的是 "File list:" 行）；journalmatch 用 "get sshd journalmatch"
# 核对（1.0.2 手册有该接口；拿不到时回退到 status 的 Journal matches 行）。
# 另外用 effective_jail_sshd() 折算 fail2ban 实际加载的全部 jail 配置，
# 其他文件覆盖后也不能得分（Codex 第三轮复审 P2：只读脚本自己生成的文件不够）。
# 最后用 fail2ban-regex 对 journal 做一次过滤器抽查：有匹配行才是日志确实被
# 处理的证据；journal 里暂无失败登录时匹配为 0，只记备注、不扣分。
# ignoreip_has_loopback <ignoreip 原始输出>：逐 token 精确匹配回环
# （127.0.0.0/8 或 127.0.0.1/8，且 ::1 或 ::1/128）。子串不算：
# 普通 IPv6 地址 2001:db8::10 里含 ::1 字面量也不能蒙混（Codex
# 复审 P2-1）。配置写 127.0.0.1/8、fail2ban 运行时规范化成
# 127.0.0.0/8 报告（0.11.2 真机实测），两种写法都接受。
ignoreip_has_loopback() {
  # 输出形态两种都要认：旧版单行空格分隔；新版（Ubuntu 24.04 干净装
  # 实测）多行树形，首行标题 "These IP addresses/networks are ignored:"，
  # 后续每行 "|- <条目>"、末行 "`- <条目>"。逐行剥树形前缀后逐 token
  # 精确匹配；标题行 token 与回环字面量永不相等，不会误判。只读第一行
  # 会拿到标题误判 FAIL（2026-12-12 Ubuntu 24.04 测试机录制重跑实证，90/100）。
  local raw="$1" line tok v4_ok=0 v6_ok=0
  local -a toks=()
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in
      '|- '*) line="${line#'|- '}" ;;
      '`- '*) line="${line#'`- '}" ;;
      '|-'*) line="${line#'|-'}" ;;
      '`-'*) line="${line#'`-'}" ;;
    esac
    toks=()
    # 显式空格+制表符分词：顶层 IFS 不含空格，单行格式
    # "127.0.0.0/8 ::1" 切不开会误判 0 分（Codex 复审 v1.7.8 P1-2）。
    IFS=$' \t' read -r -a toks <<< "${line//,/ }"
    for tok in ${toks[@]+"${toks[@]}"}; do
      case "$tok" in
        127.0.0.0/8|127.0.0.1/8) v4_ok=1 ;;
        ::1|::1/128) v6_ok=1 ;;
      esac
    done
  done <<< "$raw"
  [ "$v4_ok" -eq 1 ] && [ "$v6_ok" -eq 1 ]
}

check_fail2ban_jail() {
  local st_out=""
  if command -v fail2ban-client >/dev/null 2>&1; then
    st_out="$(run_no_lock_fd "$LOCKED_CMD_TIMEOUT" fail2ban-client status sshd 2>/dev/null || true)"
  fi
  if [ -z "$st_out" ]; then
    record_check "fail2ban sshd jail 参数正确" FAIL 0 "sshd jail 未运行"
    return 0
  fi
  local mr ft bt ig_raw ig_ok=0 be_ok=0 jm_ok=0 log_ok=1 log_note="" proc_note=""
  local override_ok=1 override_note="" eff eff_be eff_be_from eff_jm eff_jm_from
  local f2b_log="/var/log/fail2ban.log" log_tail last_start
  local jm_raw total_failed matched regex_out ig_disp
  mr="$(run_no_lock_fd "$LOCKED_CMD_TIMEOUT" fail2ban-client get sshd maxretry 2>/dev/null | awk '/^[[:space:]]*[0-9]+[[:space:]]*$/ { gsub(/[[:space:]]/, ""); print; exit }' || true)"
  ft="$(run_no_lock_fd "$LOCKED_CMD_TIMEOUT" fail2ban-client get sshd findtime 2>/dev/null | awk '/^[[:space:]]*[0-9]+[[:space:]]*$/ { gsub(/[[:space:]]/, ""); print; exit }' || true)"
  bt="$(run_no_lock_fd "$LOCKED_CMD_TIMEOUT" fail2ban-client get sshd bantime 2>/dev/null | awk '/^[[:space:]]*[0-9]+[[:space:]]*$/ { gsub(/[[:space:]]/, ""); print; exit }' || true)"
  ig_raw="$(run_no_lock_fd "$LOCKED_CMD_TIMEOUT" fail2ban-client get sshd ignoreip 2>/dev/null || true)"
  # ignoreip 只核对必须含回环（127.0.0.0/8 与 ::1），不等值比对：
  # 加固时传了 --whitelist 的机器，生效值里会多出白名单 IP。
  # 逐 token 精确匹配（ignoreip_has_loopback），子串不算。
  if ignoreip_has_loopback "$ig_raw"; then
    ig_ok=1
  fi
  ig_disp="$(printf '%s' "$ig_raw" | tr '\n' ' ' | sed 's/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//')"
  # journalmatch：优先用 get 接口拿运行态值；拿不到时回退到 status 的行。
  jm_raw="$(run_no_lock_fd "$LOCKED_CMD_TIMEOUT" fail2ban-client get sshd journalmatch 2>/dev/null || true)"
  if [ -z "$jm_raw" ]; then
    jm_raw="$(printf '%s' "$st_out" | grep -F 'Journal matches:' | sed 's/^.*Journal matches:[[:space:]]*//' || true)"
  fi
  case "$jm_raw" in *"_SYSTEMD_UNIT=${SSH_UNIT}.service"*) jm_ok=1 ;; esac
  # backend：运行态证据是 status 里的 "Journal matches:" 行；
  # 文件型后端显示的是 "File list:" 行。
  case "$st_out" in
    *"Journal matches:"*) be_ok=1 ;;
  esac
  # 生效配置扫描：折算 fail2ban 实际加载的全部 jail 配置，其他文件覆盖后也不能得分。
  if command -v python3 >/dev/null 2>&1; then
    eff="$(effective_jail_sshd 2>/dev/null || true)"
    if [ -z "$eff" ]; then
      override_note="生效配置扫描无输出，跳过"
    else
      eff_be="$(printf '%s\n' "$eff" | sed -n 's/^BACKEND //p')"
      eff_be_from="$(printf '%s\n' "$eff" | sed -n 's/^BACKEND_FROM //p')"
      eff_jm="$(printf '%s\n' "$eff" | sed -n 's/^JM //p')"
      eff_jm_from="$(printf '%s\n' "$eff" | sed -n 's/^JM_FROM //p')"
      if [ -n "$eff_be" ] && [ "$eff_be" != "-" ]; then
        case "$eff_be" in
          systemd|auto) ;;
          *) override_ok=0; override_note="生效 backend=$eff_be（来自 $eff_be_from），不是 systemd/auto" ;;
        esac
      fi
      if [ -n "$eff_jm" ] && [ "$eff_jm" != "-" ]; then
        case "$eff_jm" in
          *"_SYSTEMD_UNIT=${SSH_UNIT}.service"*) ;;
          *) override_ok=0; override_note="${override_note:+$override_note；}生效 journalmatch=$eff_jm（来自 $eff_jm_from），不含 _SYSTEMD_UNIT=${SSH_UNIT}.service" ;;
        esac
      fi
    fi
  else
    override_note="python3 不可用，生效配置扫描跳过"
  fi
  # 日志确实被 jail 处理的证据：fail2ban-regex 对 journal 做过滤器抽查。
  # 有匹配行才是正证据；0 行匹配（暂无失败登录）或工具不可用/超时都只记备注、不扣分。
  if command -v fail2ban-regex >/dev/null 2>&1; then
    regex_out="$(run_no_lock_fd 60 fail2ban-regex systemd-journal sshd 2>/dev/null || true)"
    matched="$(printf '%s' "$regex_out" | awk '/^Lines:/ { for (i = 1; i <= NF; i++) if ($i == "matched,") { print $(i-1); exit } }')"
    if [ -n "$matched" ] && [ "$matched" -gt 0 ] 2>/dev/null; then
      proc_note="fail2ban-regex 抽查 journal：$matched 行匹配 sshd 过滤器"
    elif [ -n "$matched" ]; then
      proc_note="fail2ban-regex 抽查 journal：0 行匹配（暂无失败登录记录可供核对）"
    else
      proc_note="fail2ban-regex 未能输出匹配统计（可能超时），处理核对跳过"
    fi
  else
    proc_note="fail2ban-regex 不可用，处理核对跳过"
  fi
  total_failed="$(printf '%s' "$st_out" | awk -F'Total failed:' '{print $2}' | tr -d '[:space:]' || true)"
  if [ -n "$total_failed" ] && [ "$total_failed" -gt 0 ] 2>/dev/null; then
    proc_note="${proc_note:+$proc_note；}status 显示 Total failed=$total_failed"
  fi
  if [ -f "$f2b_log" ]; then
    last_start="$(grep -n "Jail 'sshd' started" "$f2b_log" 2>/dev/null | tail -n 1 | cut -d: -f1 || true)"
    if [ -n "$last_start" ]; then
      # 先整段读出再判：tail | grep -q 会让 tail 收 SIGPIPE，叠加 pipefail 误判。
      log_tail="$(tail -n +"$last_start" "$f2b_log" 2>/dev/null || true)"
      case "$log_tail" in
        *"ERROR"*) log_ok=0; log_note="fail2ban 日志里 sshd jail 上次启动后有 ERROR" ;;
      esac
    else
      log_note="日志里无 sshd jail 启动记录（可能已轮转），日志核对跳过"
    fi
  else
    log_note="未找到 /var/log/fail2ban.log，日志核对跳过"
  fi
  local cve_ok=0 cve_state cve_reason cve_note
  cve_state="$(sshd_filter_cve_state /etc/fail2ban running)"
  cve_reason="${cve_state#* }"
  case "${cve_state%% *}" in
    fixed) cve_ok=1; cve_note="CVE-2026-109786 状态：已修复（依据：$cve_reason）" ;;
    none) cve_note="CVE-2026-109786 状态：未修复（$cve_reason）" ;;
    *) cve_note="CVE-2026-109786 状态：未核对（$cve_reason）" ;;
  esac
  if [ "$mr" = "5" ] && [ "$ft" = "600" ] && [ "$bt" = "3600" ] \
      && [ "$ig_ok" -eq 1 ] && [ "$be_ok" -eq 1 ] && [ "$jm_ok" -eq 1 ] \
      && [ "$override_ok" -eq 1 ] && [ "$log_ok" -eq 1 ] && [ "$cve_ok" -eq 1 ]; then
    record_check "fail2ban sshd jail 参数正确" PASS 10 "maxretry=5 findtime=600 bantime=3600；ignoreip 含 127.0.0.0/8 与 ::1；运行态 journalmatch 含 _SYSTEMD_UNIT=$SSH_UNIT.service；status 显示 Journal matches（systemd 后端）；生效配置无覆盖冲突；$cve_note${override_note:+；$override_note}${log_note:+；$log_note}${proc_note:+；$proc_note}"
  else
    record_check "fail2ban sshd jail 参数正确" FAIL 0 "maxretry=$mr findtime=$ft bantime=$bt（期望 5/600/3600）；ignoreip=$ig_disp（须含 127.0.0.0/8 与 ::1）；运行态 backend（Journal matches 行）=${be_ok} journalmatch=${jm_ok}（期望含 _SYSTEMD_UNIT=$SSH_UNIT.service）；生效配置覆盖=${override_ok}${override_note:+（$override_note）}；$cve_note${log_note:+；$log_note}${proc_note:+；$proc_note}"
  fi
}

run_checks() {
  CHECK_LINES=()
  SCORE=0
  # Docker 发布端口只读检测（第 9 项与报告共用同一份结果，只检测一次）。
  detect_docker_published_ports

  # 1. CrowdSec
  if command -v crowdsec >/dev/null 2>&1 && verify_service crowdsec; then
    record_check "CrowdSec 已启用并运行" PASS 10 ""
  else
    record_check "CrowdSec 已启用并运行" FAIL 0 "systemctl is-enabled/is-active 未通过"
  fi

  # 2. nftables bouncer
  if command -v cscli >/dev/null 2>&1 && verify_service crowdsec-firewall-bouncer \
      && bouncer_registered; then
    record_check "nftables bouncer 已启用、运行并注册" PASS 10 ""
  else
    record_check "nftables bouncer 已启用、运行并注册" FAIL 0 "服务状态或 cscli bouncers list 未通过"
  fi

  # 3. SSH 场景（清单六个逐项核对，见 check_ssh_scenarios）
  check_ssh_scenarios

  # 4. fail2ban 服务
  if verify_service fail2ban; then
    record_check "fail2ban 已启用并运行" PASS 10 ""
  else
    record_check "fail2ban 已启用并运行" FAIL 0 "systemctl is-enabled/is-active 未通过"
  fi

  # 5. fail2ban sshd jail 参数（见 check_fail2ban_jail，查实际生效值）
  check_fail2ban_jail

  # 6. ufw 启用状态（验收以 ufw status 为准；ufw 是 oneshot 服务，is-active 不可信）
  # 必须同时核对默认策略：只看 Status: active 会给全端口放行的机器打满分。
  # 先整段读出再判（同 snapshot_ufw：grep -q + pipefail 会误判）。
  local ufw6_status ufw6_verbose ufw6_ok=0
  ufw6_status="$(ufw_run status 2>/dev/null || true)"
  ufw6_verbose="$(ufw_run status verbose 2>/dev/null || true)"
  case "$ufw6_status" in
    *"Status: active"*)
      case "$ufw6_verbose" in *"Default: deny (incoming)"*) ufw6_ok=1 ;; esac
      ;;
  esac
  if command -v ufw >/dev/null 2>&1 \
      && [ "$(run_no_lock_fd "$LOCKED_CMD_TIMEOUT" systemctl is-enabled ufw 2>/dev/null)" = "enabled" ] \
      && [ "$ufw6_ok" -eq 1 ]; then
    record_check "ufw 已启用、active 且默认策略为 deny" PASS 10 "默认策略 deny (incoming)"
  else
    record_check "ufw 已启用、active 且默认策略为 deny" FAIL 0 "systemctl is-enabled、ufw status 或默认策略未通过"
  fi

  # 7. ufw 放行全部 SSH 端口：v4 与 v6 各自核对（仅 v4 放行不算，
  # Codex 第三轮复审 P1）；IPv6 关掉的机器只核 v4。
  local missing_ssh="" p
  if command -v ufw >/dev/null 2>&1; then
    for p in "${SSH_PORTS[@]}"; do
      ufw_port_allowed "$p" tcp v4 || missing_ssh="$missing_ssh $p(v4)"
      if ufw_ipv6_enabled; then
        ufw_port_allowed "$p" tcp v6 || missing_ssh="$missing_ssh $p(v6)"
      fi
    done
  else
    missing_ssh="（ufw 未安装）"
  fi
  if [ -z "$missing_ssh" ]; then
    record_check "ufw 放行 SSH 端口" PASS 10 "已放行：$(join_space "${SSH_PORTS[@]}")"
  else
    record_check "ufw 放行 SSH 端口" FAIL 0 "未放行：$missing_ssh"
  fi

  # 8. ufw 放行全部业务端口
  if [ "${#BIZ_PORTS[@]}" -eq 0 ]; then
    record_check "ufw 放行全部业务端口" SKIP 10 "未探测到业务端口"
  elif command -v ufw >/dev/null 2>&1; then
    local missing="" spec port proto
    for spec in "${BIZ_PORTS[@]}"; do
      port="${spec%/*}"
      proto="${spec#*/}"
      if ! ufw_port_allowed "$port" "$proto" v4; then
        missing="$missing $spec(v4)"
      elif ufw_ipv6_enabled && ! ufw_port_allowed "$port" "$proto" v6; then
        missing="$missing $spec(v6)"
      fi
    done
    if [ -z "$missing" ]; then
      record_check "ufw 放行全部业务端口" PASS 10 "已放行：$(join_space "${BIZ_PORTS[@]}")"
    else
      record_check "ufw 放行全部业务端口" FAIL 0 "未放行：$missing"
    fi
  else
    record_check "ufw 放行全部业务端口" FAIL 0 "ufw 未安装"
  fi

  # 9. 面板端口不对外开放：按声明的面板访问策略验收——面板只能走 SSH 隧道
  #    访问，所以面板端口的任何入站放行（ALLOW/LIMIT）都不得分：全网放行、
  #    来源受限放行、接口/目标地址受限放行一律算对外开放（Codex 第四轮复审 P1）。
  #    只看“全网 ALLOW”会漏掉来源受限的面板放行，与 README 的策略声明不一致。
  #    核对时按覆盖算（宽规则与范围规则覆盖面板端口也检出），再加默认策略
  #    deny incoming。TCP 拒绝掩盖 UDP 放行、v4 放行掩盖 v6 放行时也不能漏检。
  #    v1.0.0 的本机 curl 自探已去掉：本机访问自身公网 IP 走 lo 回环，
  #    ufw 默认放行 lo，只要 s-ui 监听在 0.0.0.0:2095 就永远连得通，必现误报。
  #    完整验证请从另一台机器 curl 面板端口（见 README）。
  local panel_ok=1 panel_note=""
  local p
  # 面板规则无法安全拆分时（configure_ufw 已记 UFW_PANEL_MANUAL），
  # 该项直接 0 分并提示手动处理，不再假装已封死。
  if [ -n "$UFW_PANEL_MANUAL" ]; then
    panel_ok=0
    panel_note="需手动处理：$UFW_PANEL_MANUAL"
  fi
  # 第 9 项只读一次 numbered 快照（Codex 第九轮 P1-2）：无法解析检查、应用规则
  # 判断、字面覆盖判定三者共用同一份快照——分开重读时，应用规则判断处恰好
  # 读取失败会跳过链核验、给满分。快照失败时整项 0 分，不再往下判。
  local _snap_rules="" _snap_rc=0
  if [ "$panel_ok" -eq 1 ] && command -v ufw >/dev/null 2>&1; then
    _snap_rules="$(ufw_list_rules 2>/dev/null)" || _snap_rc=$?
    if [ "$_snap_rc" -ne 0 ]; then
      panel_ok=0
      panel_note="无法确认面板已封闭：ufw 规则读取失败（ufw status numbered 失败），请手动核对 ufw status numbered"
    fi
  fi
  # 无法解析的规则在场时无法确认面板已封闭：直接 0 分，并写明是哪条规则。
  # 快照已在上面读过，这里只解析快照、不重新读（读取失败已在快照处判 0 分）。
  if [ "$panel_ok" -eq 1 ] && command -v ufw >/dev/null 2>&1; then
    local unp_nums
    # 不用 `| tr`（O1 同类，见上）：内建展开换行转空格。
    unp_nums="$(ufw_unparseable_rules "$_snap_rules" 2>/dev/null)"
    unp_nums="${unp_nums//$'\n'/ }"
    unp_nums="${unp_nums% }"
    if [ -n "$unp_nums" ]; then
      panel_ok=0
      panel_note="无法确认面板已封闭：ufw 规则 #${unp_nums// /, #} 无法解析（目标地址/应用配置/端口格式异常），请手动核对 ufw status numbered"
    fi
  fi
  # 应用展开的入站放行规则是否在场：只算一次（解析同一份快照，不重新读）。
  # 在场时面板端口的实际状态须按已加载规则核验——当前应用配置可能已改，
  # `ufw app info` 的端口不是已加载规则的实际端口（Codex 第六轮复审 P1-1）。
  local has_app_allow=0
  if command -v ufw >/dev/null 2>&1 && ufw_has_app_allow_rules "$_snap_rules"; then has_app_allow=1; fi
  for p in "${PANEL_PORTS[@]}"; do
    if [ "$panel_ok" -eq 0 ]; then break; fi
    if command -v ufw >/dev/null 2>&1; then
      local first_cover num lo hi rproto _dir action source fam iface dest app
      # ufw_literal_covering_line 无覆盖时返回 0、输出空；返回 1 是读取错误
      # （ufw 命令不可用），不得当成“无覆盖”给满分，也不得让 set -e 静默退出。
      # 解析同一份快照，不重新读（Codex 第九轮 P1-2）。
      if ! first_cover="$(ufw_literal_covering_line "$p" "" "$_snap_rules")"; then
        panel_ok=0
        panel_note="无法确认面板已封闭：ufw 规则读取失败（ufw 命令不可用），请手动核对 ufw status numbered"
      elif [ -n "$first_cover" ]; then
        IFS='|' read -r num lo hi rproto _dir action source fam iface dest app <<< "$first_cover"
        panel_ok=0
        panel_note="面板端口 $p 仍有入站放行规则 #${num}（${lo}-${hi}${rproto:+/$rproto}，${action}，来源 ${source}，IPv${fam#v}${iface:+，接口 $iface}${dest:+，目标 $dest}）"
      elif [ "$has_app_allow" -eq 1 ]; then
        # 应用展开的记录在场：第 9 项只信已加载规则的实际端口。v4/v6 链各读
        # 一次，结果同时用于“链可读”探测与放行判定——不得先探测成功、再查询
        # 失败（Codex 第八轮复审 P1-2：分两次读时第二次失败会被当成“没有放行”
        # 给满分）。任何必需链读取失败时 0 分并注明读取错误。
        local _lc_v4 _lc_v6 _lc_rc=0 _lc_hit=0
        _lc_v4="$(ufw_loaded_chain_rules v4 2>/dev/null)" || _lc_rc=1
        if ufw_ipv6_enabled; then
          _lc_v6="$(ufw_loaded_chain_rules v6 2>/dev/null)" || _lc_rc=1
        fi
        if [ "$_lc_rc" -ne 0 ]; then
          panel_ok=0
          panel_note="无法确认面板已封闭：存在应用规则（实际端口可能与当前应用配置不一致），但已加载规则的 ufw-user-input / ufw6-user-input 链读取失败（iptables/ip6tables 失败或 ufw 未启用），请手动核对"
        else
          if ufw_chain_rules_accept "$_lc_v4" "$p" tcp; then _lc_hit=1; fi
          if ufw_chain_rules_accept "$_lc_v4" "$p" udp; then _lc_hit=1; fi
          if ufw_ipv6_enabled; then
            if ufw_chain_rules_accept "$_lc_v6" "$p" tcp; then _lc_hit=1; fi
            if ufw_chain_rules_accept "$_lc_v6" "$p" udp; then _lc_hit=1; fi
          fi
          if [ "$_lc_hit" -eq 1 ]; then
            panel_ok=0
            panel_note="面板端口 $p 实际放行：已加载规则的 ufw-user-input / ufw6-user-input 链里有放行该端口的规则（应用配置已改也不能信当前 ufw app info）"
          fi
        fi
      fi
    else
      panel_ok=0
      panel_note="ufw 未安装"
    fi
  done
  if [ "$panel_ok" -eq 1 ]; then
    # 先整段读出再判（同 snapshot_ufw：grep -q + pipefail 会误判）。
    local ufw9_verbose
    ufw9_verbose="$(ufw_run status verbose 2>/dev/null || true)"
    case "$ufw9_verbose" in
      *"Default: deny (incoming)"*) ;;
      *)
        panel_ok=0
        panel_note="默认策略不是 deny incoming"
        ;;
    esac
  fi
  # 可选：s-ui 面板若监听在非回环地址上，只作提示（不扣分）——
  # 面板监听 0.0.0.0 是默认行为，靠 ufw 封堵；想彻底隔离可改绑 127.0.0.1。
  if [ "$panel_ok" -eq 1 ] && [ "$SUI_DETECTED" -eq 1 ] && command -v ss >/dev/null 2>&1; then
    local panel_listen non_loopback addr
    panel_listen="$(ss -tlnH 2>/dev/null | awk '{n = split($4, a, ":"); port = a[n]; if (port == 2095 || port == 2096) print $4}' || true)"
    if [ -n "$panel_listen" ]; then
      non_loopback=""
      while read -r addr; do
        case "$addr" in
          127.0.0.1:*|\[::1\]:*) ;;
          *) non_loopback="$non_loopback $addr" ;;
        esac
      done <<< "$panel_listen"
      if [ -n "$non_loopback" ]; then
        panel_note="面板监听在非回环地址（$non_loopback），靠 ufw 封堵；请从另一台机器 curl 复核"
      fi
    fi
  fi
  # Docker 发布端口绕过 ufw（FORWARD 链 + DNAT，不走 ufw 入站链）：
  # 面板端口被 Docker 非回环发布时，ufw 侧封得再严也是假封闭，第 9 项
  # 直接判 FAIL。daemon 不可达时无法核对，只在说明里明示未核对。
  if [ -n "$DOCKER_PANEL_EXPOSED" ]; then
    if [ "$panel_ok" -eq 1 ]; then
      panel_ok=0
      panel_note="面板端口被 Docker 公网发布（$DOCKER_PANEL_EXPOSED），Docker 发布绕过 ufw，面板封闭失效；请把发布改绑 127.0.0.1 或停止发布后重跑（本脚本不改 Docker 配置）"
    else
      panel_note="$panel_note；另：面板端口被 Docker 公网发布（$DOCKER_PANEL_EXPOSED），Docker 发布绕过 ufw"
    fi
  elif [ "$DOCKER_CHECK_STATE" = "unreachable" ] && [ "$panel_ok" -eq 1 ]; then
    panel_note="${panel_note:+$panel_note；}Docker daemon 不可达，容器发布端口未核对"
  fi
  if [ "$panel_ok" -eq 1 ]; then
    if [ -n "$panel_note" ]; then
      record_check "面板 2095/2096 不对外开放" PASS 10 "ufw 无入站放行规则（来源/接口/地址受限的放行也算对外开放），默认策略 deny；提示：$panel_note"
    else
      record_check "面板 2095/2096 不对外开放" PASS 10 "ufw 无入站放行规则（来源/接口/地址受限的放行也算对外开放），默认策略 deny"
    fi
  else
    record_check "面板 2095/2096 不对外开放" FAIL 0 "$panel_note"
  fi

  # 10. Reality 回落可达（只读验证：向回落域名发一次不带数据的 HTTPS 请求）。
  if [ "$SKIP_REALITY_CHECK" -eq 1 ]; then
    record_check "Reality 回落可达" SKIP 10 "操作员跳过（--skip-reality-check）"
  elif [ "${#REALITY_DOMAINS[@]}" -eq 0 ]; then
    record_check "Reality 回落可达" SKIP 10 "未发现 Reality 入站"
  else
    local all_ok=1 note="" d code _hc_tmp
    for d in "${REALITY_DOMAINS[@]}"; do
      if ! valid_domain "$d"; then
        all_ok=0
        note="回落域名格式异常：$d"
        continue
      fi
      # 不用 $(http_code ...) 直接取值：$( ) 的中间子 shell 会继承锁 FD 副本、随 curl
      # 最长等 10 秒才释放；改走临时文件，http_code 在主进程直接跑、其内的 curl 经
      # run_no_lock_fd（中间子 shell 关 FD），锁 FD 无残留副本。
      _hc_tmp="$(mktemp)" || { all_ok=0; note="无法创建临时文件"; continue; }
      http_code "https://${d}/" 10 > "$_hc_tmp" 2>/dev/null || true
      code="$(<"$_hc_tmp")"
      [ -z "$code" ] && code="000"
      rm -f -- "$_hc_tmp"
      if [ "$code" = "000" ]; then
        all_ok=0
        note="回落域名不可达：$d"
      fi
    done
    if [ "$all_ok" -eq 1 ]; then
      record_check "Reality 回落可达" PASS 10 "回落域名：$(join_space "${REALITY_DOMAINS[@]}")"
    else
      record_check "Reality 回落可达" FAIL 0 "$note"
    fi
  fi
}

# ---- Docker 发布端口只读检测 ----
# Docker 发布端口时自插防火墙规则（FORWARD 链 + DNAT），绕过 ufw
# 入站规则：面板跑在 Docker 里并发布 2095/2096 时，ufw 侧的显式
# 拒绝不起作用，复检若只看 ufw 会给假满分。本节只读检测与报告，
# 不修改任何 Docker 配置、不关 Docker 防火墙功能。
# docker_port_covers_panel <宿主机端口或范围>：覆盖 2095/2096 返回 0。
docker_port_covers_panel() {
  local hp="$1" lo hi pp
  case "$hp" in
    *-*) lo="${hp%%-*}"; hi="${hp#*-}" ;;
    *) lo="$hp"; hi="$hp" ;;
  esac
  valid_port "$lo" && valid_port "$hi" || return 1
  for pp in "${PANEL_PORTS[@]}"; do
    if [ "$((10#$lo))" -le "$pp" ] && [ "$pp" -le "$((10#$hi))" ]; then
      return 0
    fi
  done
  return 1
}

# detect_docker_published_ports：只检测一次，结果存全局变量。
# 无 docker 命令记 absent；daemon 不可达（未启动/无权限/超时）记
# unreachable 并明示跳过，不报错退出。docker ps 输出按不可信输入
# 处理：容器名只保留白名单字符，绑定地址与端口校验合法才采用，
# 解析不出的发布条目按非回环发布记录（绑定显示“未知”），绝不把
# 原始异常内容回显进报告。仅 EXPOSE 未发布的端口（无 ->）不算发布。
detect_docker_published_ports() {
  [ -n "$DOCKER_CHECK_STATE" ] && return 0
  DOCKER_PUBLIC_PORTS=()
  DOCKER_PANEL_EXPOSED=""
  if ! command -v docker >/dev/null 2>&1; then
    DOCKER_CHECK_STATE="absent"
    return 0
  fi
  local out
  if ! out="$(run_no_lock_fd 15 docker ps --format '{{.Names}}|{{.Ports}}' 2>/dev/null)"; then
    DOCKER_CHECK_STATE="unreachable"
    return 0
  fi
  DOCKER_CHECK_STATE="ok"
  local -A seen=()
  local line name ports entry hostpart rest proto hostport bind bind_disp lo hi key
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    name="${line%%|*}"
    ports="${line#*|}"
    [ "$ports" = "$line" ] && ports=""
    name="${name//[!A-Za-z0-9_.-]/}"
    name="${name:0:64}"
    [ -n "$name" ] || name="unknown"
    while [ -n "$ports" ]; do
      case "$ports" in
        *,*) entry="${ports%%,*}"; ports="${ports#*,}" ;;
        *) entry="$ports"; ports="" ;;
      esac
      entry="${entry# }"
      case "$entry" in
        *"->"*) ;;
        *) continue ;;
      esac
      hostpart="${entry%%->*}"
      rest="${entry#*->}"
      proto="${rest##*/}"
      case "$proto" in
        tcp|udp) ;;
        *) continue ;;
      esac
      hostport="${hostpart##*:}"
      bind="${hostpart%:*}"
      [ "$bind" = "$hostpart" ] && bind=""
      case "$hostport" in
        *-*) lo="${hostport%%-*}"; hi="${hostport#*-}" ;;
        *) lo="$hostport"; hi="$hostport" ;;
      esac
      if ! valid_port "$lo" || ! valid_port "$hi" \
          || [ "$((10#$lo))" -gt "$((10#$hi))" ]; then
        continue
      fi
      # 绑定地址去括号后校验：合法 IPv4 或 IPv6 形态才采用原文，
      # 否则按未知绑定处理（仍算非回环发布，不假装安全）。
      case "$bind" in
        \[*\]) bind="${bind#\[}"; bind="${bind%\]}" ;;
      esac
      if valid_ipv4 "$bind"; then
        bind_disp="$bind"
        case "$bind" in
          127.*) continue ;; # 回环发布，仅本机可达
        esac
      elif [ "${#bind}" -le 45 ] && [ -n "$bind" ] \
          && [ -z "${bind//[0-9a-fA-F:]/}" ]; then
        case "$bind" in
          *:*)
            [ "$bind" = "::1" ] && continue # 回环发布
            bind_disp="[$bind]"
            ;;
          *) bind_disp="未知" ;;
        esac
      else
        bind_disp="未知"
      fi
      key="$name|$bind_disp|$hostport|$proto"
      [ -n "${seen[$key]:-}" ] && continue
      seen["$key"]=1
      DOCKER_PUBLIC_PORTS+=("$key")
      # tcp 与 udp 都判：第 9 项口径是面板端口双协议不对外，
      # 只查 tcp 时 2095/udp 公网发布仍满分（Codex 复审 v1.7.8 P1-3）。
      if docker_port_covers_panel "$hostport"; then
        DOCKER_PANEL_EXPOSED="${DOCKER_PANEL_EXPOSED:+$DOCKER_PANEL_EXPOSED；}容器 $name $bind_disp:$hostport/$proto"
      fi
    done
  done <<< "$out"
  return 0
}

# docker_report_lines：报告剩余风险段的 Docker 行。无 docker 或无
# 非回环发布时不打印（不制造噪音）；daemon 不可达时一行明示跳过；
# 有非回环发布时逐条列出待确认，面板端口条目标警告。不自动处理。
docker_report_lines() {
  case "$DOCKER_CHECK_STATE" in
    unreachable)
      echo "  - Docker 端口核对跳过：docker 命令存在但 daemon 不可达（未启动或无权限），容器发布端口未核对，请手动确认 docker ps 的 PORTS 列。"
      ;;
    ok)
      if [ "${#DOCKER_PUBLIC_PORTS[@]}" -gt 0 ]; then
        echo "  - Docker 公网发布端口（发布绕过 ufw，未自动处理，请确认是否有意对外；面板端口被发布时第 9 项已判 FAIL）："
        local e n b hp pr
        for e in "${DOCKER_PUBLIC_PORTS[@]}"; do
          IFS='|' read -r n b hp pr <<< "$e"
          if docker_port_covers_panel "$hp"; then
            echo "      警告：容器 $n $b:$hp/$pr（面板端口，封闭被 Docker 绕过）"
          else
            echo "      容器 $n $b:$hp/$pr"
          fi
        done
      fi
      ;;
  esac
  return 0
}

# unmanaged_allow_rules <ufw_list_rules 快照>：打印不属于脚本管理
# 范围的既有入站放行规则——ALLOW/LIMIT IN 中端口/协议与 SSH 端口、
# 业务端口不精确对应的条目（面板拒绝是 DENY，不在此列）。一行一条，
# 只读列出供操作员确认，不自动删除（3389 案例，Codex/Gemini 复审
# 一致建议）。无协议字段的规则覆盖 tcp+udp 两者都算管理内才不列；
# 范围规则与应用规则一律列出待确认。
unmanaged_allow_rules() {
  local snap="$1"
  local -A managed=()
  local p spec
  for p in "${SSH_PORTS[@]}"; do
    managed["$p/tcp"]=1
  done
  for spec in "${BIZ_PORTS[@]}"; do
    managed["$spec"]=1
  done
  local num lo hi proto dir action src fam iface dest app
  while IFS='|' read -r num lo hi proto dir action src fam iface dest app; do
    [ "$dir" = "IN" ] || continue
    case "$action" in
      ALLOW|LIMIT) ;;
      *) continue ;;
    esac
    if [ "$lo" = "$hi" ] && [ "$lo" != "0" ]; then
      if [ -n "$proto" ]; then
        [ -n "${managed["$lo/$proto"]:-}" ] && continue
      elif [ -n "${managed["$lo/tcp"]:-}" ] && [ -n "${managed["$lo/udp"]:-}" ]; then
        continue
      fi
    fi
    printf '#%s %s-%s%s %s 来源 %s IPv%s%s%s\n' "$num" "$lo" "$hi" \
      "${proto:+/$proto}" "$action" "$src" "${fam#v}" \
      "${iface:+ 接口 $iface}" "${app:+ 应用 $app}"
  done <<< "$snap"
  return 0
}

print_report() {
  # 先检测 Docker（幂等，只测一次）：daemon 不可达时总分行与结论行
  # 也要带未核对标记，不能只在第 9 项说明与剩余风险段里提
  # （Codex 复审 v1.7.8 边界）。
  detect_docker_published_ports
  local docker_unchecked=""
  if [ "$DOCKER_CHECK_STATE" = "unreachable" ]; then
    docker_unchecked="（Docker daemon 不可达，容器发布端口未核对）"
  fi
  echo
  echo "========== vps-onboard 复检报告 =========="
  local line result name pts note
  for line in "${CHECK_LINES[@]}"; do
    IFS='|' read -r result name pts note <<< "$line"
    printf '[%s] %s（%s 分） %s\n' "$result" "$name" "$pts" "$note"
  done
  echo "----------------------------------------"
  printf '总分：%s / 100%s\n' "$SCORE" "$docker_unchecked"
  if [ "$SCORE" -eq 100 ]; then
    echo "结论：全部检查通过。$docker_unchecked"
  else
    echo "结论：未满分，请按上面 FAIL 项逐项处理（备份目录：${BACKUP_DIR:-未生成}）。$docker_unchecked"
  fi
  echo "剩余风险（本脚本不处理，请另行安排）："
  echo "  - 密码登录与 root 密码保持原状（操作员决定），本脚本未改动。"
  echo "  - CrowdSec Console 未接入（可选，需操作员自行注册拿 enroll 码）。"
  echo "  - 系统更新与内核重启不在本脚本范围内；请另行做更新并重启验证。"
  if [ "${#PENDING_PORTS[@]}" -gt 0 ]; then
    echo "  - 待确认端口未放行：$(join_space "${PENDING_PORTS[@]}")（监听中但未经确认；确认是业务入口后，用 --extra-ports 显式传入再跑）。"
  fi
  # Docker 非回环发布端口只读列出待确认（面板被发布已在第 9 项判 FAIL；
  # 检测已在函数开头做过，这里只打印）。
  docker_report_lines
  # 既有放行规则中不属于脚本管理范围的，只读列出待确认、不自动删除。
  if command -v ufw >/dev/null 2>&1; then
    local _pr_snap _pr_list
    if _pr_snap="$(ufw_list_rules 2>/dev/null)"; then
      _pr_list="$(unmanaged_allow_rules "$_pr_snap")"
      if [ -n "$_pr_list" ]; then
        echo "  - 待确认的既有放行规则（非脚本管理范围，未自动删除，请操作员确认是否保留）："
        printf '%s\n' "$_pr_list" | sed 's/^/      /'
      fi
    else
      echo "  - 既有放行规则核对跳过：ufw 规则读取失败，请手动核对 ufw status numbered。"
    fi
  fi
  echo "========================================"
}

# ---- 主流程 ----
main() {
  parse_args "$@"
  require_root
  detect_os
  parse_inputs
  detect_ssh_ports
  detect_business_ports

  if [ "$MODE" = "check" ]; then
    baseline_audit
    run_checks
    print_report
    if [ "$SCORE" -eq 100 ]; then
      exit 0
    else
      exit 1
    fi
  fi

  # dry-run 在任何持久写入之前分支：只读系统状态、打印计划，
  # 不创建备份目录、不写任何文件、不改任何状态。
  if [ "$MODE" = "dry-run" ]; then
    baseline_audit
    print_plan
    exit 0
  fi

  init_backup_dir
  snapshot_ufw
  baseline_audit

  # 正常加固：下面任何一步失败都会立刻报错退出（set -e + 各步的 || die）。
  install_prereqs
  setup_crowdsec_repo
  install_crowdsec
  configure_fail2ban
  configure_crowdsec
  configure_ufw
  run_checks
  print_report
  if [ "$SCORE" -eq 100 ]; then
    # 满分也不自动取消回滚保护：脚本无法用现成凭证发起 localhost 新连接
    # 探查，真取消了等于没验收。保持 guard armed，操作员新 SSH 会话验证
    # 通过后手动取消；300 秒内未取消则自动完整恢复（Codex 第三轮复审 P1）。
    # 但先核对 guard 实际状态：超时回滚与人工确认互斥——guard 已到期或
    # 已触发时不得报告成功、不得返回 0（Codex 第四轮复审 P1）。到期后
    # 定时回滚可能已恢复旧状态或正与主流程并发改规则，报成功是错的。
    local guard_now guard_elapsed=-1
    guard_now="$(date +%s 2>/dev/null || echo 0)"
    if [ -n "${UFW_GUARD_START:-}" ] && [ "$UFW_GUARD_START" -gt 0 ] 2>/dev/null; then
      guard_elapsed=$((guard_now - UFW_GUARD_START))
    fi
    if guard_expired; then
      guard_expired_report "$guard_elapsed"
      exit 1
    fi
    # 到这里 guard 一定还在运行且未超时：剩余时间至少 1 秒，绝不出现
    # “保护在运行、剩余 0 秒”这种自相矛盾的文案。
    local remain_s="300"
    if [ "$guard_elapsed" -ge 0 ]; then
      remain_s="$((300 - guard_elapsed))"
    fi
    say "加固完成，复检满分。"
    echo "回滚保护仍在运行（guard PID ${UFW_GUARD_PID:-未知}，剩余约 ${remain_s} 秒后自动完整恢复加固前 ufw 状态）。"
    echo "请立即开一个新 SSH 会话验证能正常登录："
    echo "  1. 新开一个终端/会话，用平时的 SSH 方式连这台机器，确认能登录；"
    echo "  2. 确认后，在任意会话执行以下命令取消回滚保护（持锁核对事务后取消）："
    echo "     sudo ${CONFIRM_SCRIPT:-<备份目录>/ufw-confirm.sh}"
    echo "     # 不得直接 kill guard PID：回滚一旦开始，kill 会打断回滚进程（Codex 第六轮复审 P1-2）"
    echo "  3. ${remain_s} 秒内未取消，保护会自动把 ufw 恢复到加固前状态（规则、默认策略与启用状态，不是简单关防火墙），加固等于白做。"
    echo "新会话验证通过前不要断开当前连接。"
    exit 0
  else
    warn "加固步骤已执行完，但复检未满分（$SCORE/100），正在恢复加固前的 ufw 状态……"
    if restore_ufw_snapshot; then
      stop_ufw_guard
    else
      warn "ufw 状态恢复失败，定时回滚保护仍在（PID ${UFW_GUARD_PID:-未知}），300 秒后会自动再次恢复；请核对 ufw status 与 /etc/default/ufw"
    fi
    exit 1
  fi
}

main "$@"
