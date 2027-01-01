#!/usr/bin/env bash
# =============================================================================
#  deploy.sh — 服务器安全加固
#  项目地址：https://github.com/Xrotor-dev/server-hardening
#
#  内容：系统更新、防火墙（UFW / firewalld）、SSH 端口、SSH 密钥登录、
#        Fail2ban、时间同步
#  支持系统：Debian 12 / 13，Ubuntu 22.04 / 24.04 / 26.04，AlmaLinux 9 / 10
#
#  用法：全新安装系统后，以 root 首次运行一次：bash deploy.sh
# =============================================================================

if [ -z "${BASH_VERSION:-}" ]; then
  echo "请使用 bash 运行：bash deploy.sh" >&2
  exit 1
fi

set -Eeuo pipefail
umask 022

# ============================ 固定配置 ======================================
# Fail2ban 白名单 IP，多个用空格分隔（例如家里或公司的固定 IP）
F2B_WHITELIST=""
# ============================================================================

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
export DEBIAN_FRONTEND=noninteractive

OS_SUPPORTED="Debian 12 / 13，Ubuntu 22.04 / 24.04 / 26.04，AlmaLinux 9 / 10"
SSHD_CONFIG="/etc/ssh/sshd_config"
SSHD_DIR="/etc/ssh/sshd_config.d"
SSHD_PORT_FILE="${SSHD_DIR}/00-server-hardening-port.conf"
SSHD_AUTH_FILE="${SSHD_DIR}/00-server-hardening-auth.conf"
SSHD_RUN_DIR="/run/sshd"
ROOT_SSH_DIR="/root/.ssh"
AUTHORIZED_KEYS="${ROOT_SSH_DIR}/authorized_keys"
# 服务器生成的私钥：供用户下载，验证成功或放弃后立即删除
SERVER_KEY="/root/deploy_ed25519"
F2B_JAIL_FILE="/etc/fail2ban/jail.d/99-server-hardening.local"
F2B_MAIN_FILE="/etc/fail2ban/fail2ban.d/99-server-hardening.local"
STATE_DIR="/var/lib/server-hardening"
LOG_FILE="/var/log/server-hardening.log"
APT_OPTS=(-y -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold)

# ----------------------------- 运行状态 ---------------------------------------
ERRMSG=""
OS_FAMILY=""
OS_PRETTY=""
FW_TOOL="ufw"
FW_MODE="none"
OPEN_WEB=false
OLD_PORT_RULE=false
SSH_SERVICE="ssh"
SSH_PORTS="22"
ORIG_SSH_PORT="22"
CUR_SSH_PORT="22"
SSH_PORT=""
SSH_AUTH_MODE="unknown"
SSH_AUTH_METHODS=""
SSH_PUBKEY_AUTH=""
SELINUX_PORT_ADDED=""
CLIENT_IP=""
SERVER_IP=""

KEY_SETUP=false
KEY_SOURCE=""
KEY_ALIAS=""
SSH_PUBKEY=""
KEY_FP=""
KEY_DESC=""
LOCAL_KEY_FILE=""
KEY_ADDED_LINE=""
KEY_PENDING=0
KEY_AUTH_CHANGED=0
KEY_JOURNAL_CURSOR=""
KEY_JOURNAL_SINCE=""
KEY_RESULT=""
KEY_VERIFY_UNKNOWN=false
F2B_EXTRA_IGNORE=""
TIME_SYNCED=false
LOG_PID=""

# ----------------------------- 输出与交互 -------------------------------------
# 输出风格：[信息] 蓝、[完成] 绿、[注意] 黄、[错误] 红；「==> 标题」为步骤；「? 」开头为需要输入
RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'
BLUE=$'\033[0;34m'; BOLD=$'\033[1m'; NC=$'\033[0m'
LINE='------------------------------------------------------------'
banner() { printf '\n%s%s==\n   %s\n%s==%s\n' "$BOLD" "${LINE//-/=}" "$*" "${LINE//-/=}" "$NC"; }
# sub 标题：步骤内的小标题
sub()   { printf '\n  %s：\n' "$*"; }
step()  { printf '\n%s==> %s%s\n' "$BLUE$BOLD" "$*" "$NC"; }
# hint 文本：步骤内的说明（缩进两格，不带标签）
hint()  { printf '  %s\n' "$*"; }
info()  { printf '%s %s\n' "${BLUE}[信息]${NC}" "$*"; }
# 摘要框：frame_open 标题 [颜色]、frame_close [颜色]
frame_open()  { printf '\n%s==================== %s ====================%s\n' "${2:-$BOLD}" "$1" "$NC"; }
frame_close() { printf '%s==================================================%s\n' "${1:-$BOLD}" "$NC"; }
ok()    { printf '%s %s\n' "${GREEN}[完成]${NC}" "$*"; }
warn()  { printf '%s %s\n' "${YELLOW}[注意]${NC}" "$*" >&2; }
err()   { printf '%s %s\n' "${RED}[错误]${NC}" "$*" >&2; }
die()   { err "$*"; exit 1; }
# 输出一行供复制执行的命令
cmd()   { printf '      %s\n' "$1"; }

trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "$s"
}

# 读取一行终端输入（去掉回车与首尾空白）。用法：read_line 提示 变量名
read_line() {
  local __reply=""
  if ! IFS= read -rp "${BOLD}?${NC} $1" __reply </dev/tty; then
    echo
    die "输入已中断。"
  fi
  __reply="${__reply//$'\r'/}"
  printf -v "$2" '%s' "$(trim "$__reply")"
}

# 读取输入（带默认值）。用法：ask 提示 默认值 变量名
ask() {
  local __input
  read_line "$1 [默认: $2]: " __input
  printf -v "$3" '%s' "${__input:-$2}"
}

# 是/否选择，返回 0 表示是。用法：ask_yn 提示 Y|N
ask_yn() {
  local reply hint
  if [[ "$2" == Y ]]; then hint="Y/n"; else hint="y/N"; fi
  while true; do
    read_line "$1 [${hint}]: " reply
    reply="${reply:-$2}"
    case "${reply,,}" in
      y|yes|是) return 0 ;;
      n|no|否) return 1 ;;
    esac
    warn "请输入 y 或 n"
  done
}

# 在编号选项中选择。用法：ask_choice 提示 默认值 最大编号 变量名
ask_choice() {
  while true; do
    ask "$1" "$2" "$4"
    if [[ "${!4}" =~ ^[1-9]$ ]] && (( ${!4} <= $3 )); then
      return 0
    fi
    warn "请输入 1～$3 之间的整数。"
  done
}

# ----------------------------- 错误与中断 -------------------------------------
on_error() {
  local code=$? line="$1" command="$2"
  trap - ERR
  if (( BASH_SUBSHELL > 0 )); then
    exit "$code"
  fi
  err "脚本在第 ${line} 行出错（状态码 ${code}）：${command}"
  exit "$code"
}

on_interrupt() {
  echo >&2
  warn "操作已中断。"
  exit 130
}

# SSH 连接断开后终端已不可用：输出改写到日志后退出（退出时仍会还原未完成的密钥登录设置）
on_hangup() {
  exec >>"$LOG_FILE" 2>&1
  exit 129
}

# 无论正常结束、出错、Ctrl+C 还是断线，未完成的密钥登录设置都会在这里还原
on_exit() {
  local code=$?
  set +e
  trap - ERR
  if [[ "$KEY_PENDING" == 1 ]]; then
    key_rollback
  fi
  flush_log
  exit "$code"
}

# 之后的输出同时写入日志
start_logging() {
  install -d -m 0700 "$STATE_DIR"
  touch "$LOG_FILE"
  chmod 600 "$LOG_FILE"
  printf '\n===== %s deploy.sh =====\n' "$(date '+%F %T')" >> "$LOG_FILE"
  exec > >(tee -i -a "$LOG_FILE") 2>&1
  LOG_PID=$!
}

# 等待日志进程写完剩余输出，避免结尾内容在脚本退出后才显示（最多等待 2 秒）
flush_log() {
  local i
  if [[ -z "$LOG_PID" ]]; then
    return 0
  fi
  exec >/dev/null 2>&1
  for (( i = 0; i < 20; i++ )); do
    if ! kill -0 "$LOG_PID" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done
}

# ----------------------------- 系统检测 ---------------------------------------
require_root_tty() {
  [[ $EUID -eq 0 ]] || die "请以 root 身份运行（可先执行 sudo -i 切换到 root）。"
  { true </dev/tty; } 2>/dev/null || die "请在交互式终端中运行：将脚本保存到服务器后执行 bash deploy.sh。"
}

detect_os() {
  local info id ver
  # shellcheck disable=SC1091
  info="$(. /etc/os-release 2>/dev/null; printf '%s|%s|%s' "${ID:-}" "${VERSION_ID:-}" "${PRETTY_NAME:-未知系统}")" || info=""
  IFS='|' read -r id ver OS_PRETTY <<< "$info"
  case "${id}:${ver}" in
    debian:12|debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04)
      OS_FAMILY=debian
      FW_TOOL=ufw
      ;;
    almalinux:9|almalinux:9.*|almalinux:10|almalinux:10.*)
      OS_FAMILY=rhel
      FW_TOOL=firewalld
      ;;
    *) die "不支持当前系统：${OS_PRETTY}。支持：${OS_SUPPORTED}。" ;;
  esac
  command -v systemctl >/dev/null 2>&1 || die "需要由 systemd 管理的系统。"
  info "系统：${OS_PRETTY}"
  # Debian / Ubuntu 的服务名为 ssh，AlmaLinux 为 sshd
  if systemctl cat ssh.service >/dev/null 2>&1; then SSH_SERVICE=ssh; else SSH_SERVICE=sshd; fi
}

pkg_installed() {
  if [[ "$OS_FAMILY" == rhel ]]; then
    rpm -q --quiet "$1" 2>/dev/null
  else
    [[ "$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null || true)" == "install ok installed" ]]
  fi
}

pkg_install() {
  if [[ "$OS_FAMILY" == rhel ]]; then
    dnf -y install "$@"
  else
    apt-get "${APT_OPTS[@]}" install "$@"
  fi
}

selinux_enabled() {
  command -v getenforce >/dev/null 2>&1 && [[ "$(getenforce 2>/dev/null)" != Disabled ]]
}

# 系统后台更新（apt-daily、unattended-upgrades）或其他 apt / dpkg 进程是否在运行
apt_busy() {
  local unit state
  for unit in apt-daily.service apt-daily-upgrade.service; do
    state="$(systemctl show -p ActiveState --value "$unit" 2>/dev/null)" || state=""
    case "$state" in active|activating|deactivating|reloading) return 0 ;; esac
  done
  command -v pgrep >/dev/null 2>&1 && pgrep -x 'apt|apt-get|dpkg' >/dev/null 2>&1
}

# 刚开机的系统常在后台更新软件源，等它结束后再操作，避免 apt 因锁定而失败
wait_apt_idle() {
  local waited=0
  if ! apt_busy; then
    return 0
  fi
  info "系统正在后台更新软件包，等待结束（最长 15 分钟）……"
  while apt_busy; do
    if (( waited >= 900 )); then
      die "后台更新超过 15 分钟仍未结束，系统未修改。请稍后重新执行 bash deploy.sh。"
    fi
    sleep 5
    waited=$(( waited + 5 ))
  done
  ok "后台更新已结束"
}

# TCP 端口是否处于监听状态
port_listening() { [[ -n "$(ss -ltnH "sport = :$1" 2>/dev/null)" ]]; }

wait_port() {
  local i
  for (( i = 0; i < 5; i++ )); do
    if port_listening "$1"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

# 是否为公网 IPv4（排除内网、CGNAT、回环、链路本地、组播与保留地址）
is_public_v4() {
  local o='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])' a b c
  [[ "$1" =~ ^${o}\.${o}\.${o}\.${o}$ ]] || return 1
  a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[2]}; c=${BASH_REMATCH[3]}
  if (( a == 0 || a == 10 || a == 127 || a >= 224 )); then return 1; fi
  case "${a}.${b}" in
    169.254|192.168|198.18|198.19) return 1 ;;
    100.*) if (( b >= 64 && b <= 127 )); then return 1; fi ;;
    172.*) if (( b >= 16 && b <= 31 )); then return 1; fi ;;
  esac
  case "${a}.${b}.${c}" in
    192.0.0|192.0.2|192.88.99|198.51.100|203.0.113) return 1 ;;
  esac
  return 0
}

# 本机网卡上的公网 IPv4：默认路由使用的地址优先，其次是其他网卡上的地址；没有时返回 1
nic_public_v4() {
  local ip
  while read -r ip; do
    if is_public_v4 "$ip"; then
      printf '%s' "$ip"
      return 0
    fi
  done < <(
    ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}' || true
    ip -4 -o addr show scope global 2>/dev/null | awk '{split($4, p, "/"); print p[1]}' || true
  )
  return 1
}

# 公网出口 IPv4（云服务器常见 NAT，网卡上只有内网地址）：依次查询多个外部服务，
# 其中 4.ipw.cn、myip.ipip.net 在中国大陆可用；全部失败时返回 1
query_public_v4() {
  local url text ip
  for url in https://api.ipify.org https://4.ipw.cn https://myip.ipip.net https://ipv4.icanhazip.com https://ifconfig.me/ip; do
    if command -v curl >/dev/null 2>&1; then
      text="$(curl --noproxy '*' -4 -fsS --connect-timeout 3 --max-time 5 "$url" 2>/dev/null)" || continue
    elif command -v wget >/dev/null 2>&1; then
      text="$(wget --no-proxy -4 -qO- -T 5 -t 1 "$url" 2>/dev/null)" || continue
    else
      return 1
    fi
    while read -r ip; do
      if is_public_v4 "$ip"; then
        printf '%s' "$ip"
        return 0
      fi
    done < <(grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' <<< "$text" || true)
  done
  return 1
}

# 服务器公网 IPv4，用于生成本地执行的命令（私钥下载、登录测试、SSH 配置）和默认的本地名称
resolve_server_ip() {
  if SERVER_IP="$(nic_public_v4)"; then
    return 0
  fi
  info "本机网卡无公网 IPv4，正在查询公网出口地址……"
  if SERVER_IP="$(query_public_v4)"; then
    info "公网出口地址：${SERVER_IP}"
    return 0
  fi
  warn "公网出口地址查询失败，请手动输入。"
  while true; do
    read_line "服务器公网 IPv4（请与服务商控制台核对）: " SERVER_IP
    if is_public_v4 "$SERVER_IP"; then
      break
    fi
    warn "请输入有效的公网 IPv4 地址。"
  done
}

# 当前 SSH 会话的客户端 IP：测试密钥期间临时加入 Fail2ban 白名单
detect_client_ip() {
  local ip="${SSH_CONNECTION:-${SSH_CLIENT:-}}"
  ip="${ip%% *}"
  ip="${ip#::ffff:}"
  if [[ "$ip" =~ ^[0-9A-Fa-f.:]+$ && "$ip" == *[.:]* ]]; then CLIENT_IP="$ip"; else CLIENT_IP=""; fi
}

# ----------------------------- 防火墙 -----------------------------------------
fw_label() {
  if [[ "$FW_TOOL" == firewalld ]]; then printf 'firewalld'; else printf 'UFW'; fi
}

fw_active() {
  if [[ "$FW_TOOL" == firewalld ]]; then
    systemctl is-active --quiet firewalld 2>/dev/null
  else
    command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"
  fi
}

# firewalld 中放行或取消 SSH 端口（22 端口对应 ssh 服务）。用法：fwd_ssh add|remove 端口
fwd_ssh() {
  if [[ "$2" == 22 ]]; then
    firewall-cmd --permanent "--$1-service=ssh" >/dev/null
  else
    firewall-cmd --permanent "--$1-port=$2/tcp" >/dev/null
  fi
}

# 关闭系统自带的防火墙。firewalld 可能只设置了开机启动而尚未运行，
# 两种状态都要关闭，否则重启后会拦截新的 SSH 端口和其他服务。没有需要关闭的防火墙时返回 1
fw_disable() {
  if [[ "$FW_TOOL" == firewalld ]]; then
    if ! fw_active && ! systemctl is-enabled --quiet firewalld 2>/dev/null; then
      return 1
    fi
    systemctl disable --now firewalld >/dev/null 2>&1 || die "无法关闭 firewalld，查看状态：systemctl status firewalld"
  else
    fw_active || return 1
    ufw --force disable >/dev/null || die "无法关闭 UFW，查看状态：ufw status"
  fi
}

setup_firewall() {
  local opened="SSH ${SSH_PORT}/tcp"
  step "配置防火墙（$(fw_label)）"
  if [[ "$FW_MODE" == none ]]; then
    if fw_disable; then
      ok "已关闭系统自带的 $(fw_label)，入站规则由服务商云防火墙 / 安全组控制"
    else
      ok "不启用 $(fw_label)，入站规则由服务商云防火墙 / 安全组控制"
    fi
    return 0
  fi
  if [[ "$OPEN_WEB" == true ]]; then
    opened+="、80/tcp、443/tcp"
  fi
  if [[ "$SSH_PORT" != "$ORIG_SSH_PORT" ]]; then
    # 原端口临时放行，新端口验证后删除
    OLD_PORT_RULE=true
  fi
  if [[ "$FW_TOOL" == ufw ]]; then
    ufw --force reset >/dev/null
    ufw default deny incoming >/dev/null
    ufw default allow outgoing >/dev/null
    ufw limit "${SSH_PORT}/tcp" comment 'SSH' >/dev/null
    if [[ "$OLD_PORT_RULE" == true ]]; then
      ufw allow "${ORIG_SSH_PORT}/tcp" comment 'old SSH (temporary)' >/dev/null
    fi
    if [[ "$OPEN_WEB" == true ]]; then
      ufw allow 80/tcp comment 'HTTP' >/dev/null
      ufw allow 443/tcp comment 'HTTPS' >/dev/null
    fi
    ufw --force enable >/dev/null
  else
    systemctl enable --now firewalld >/dev/null 2>&1 || die "firewalld 启动失败，查看日志：journalctl -u firewalld -n 50"
    # 默认区域只保留需要的规则：关闭 AlmaLinux 默认放行的 cockpit（9090）
    firewall-cmd --permanent --remove-service=cockpit >/dev/null 2>&1 || true
    if [[ "$SSH_PORT" != 22 && "$ORIG_SSH_PORT" != 22 ]]; then
      fwd_ssh remove 22
    fi
    if [[ "$OLD_PORT_RULE" == true ]]; then
      fwd_ssh add "$ORIG_SSH_PORT"
    fi
    fwd_ssh add "$SSH_PORT"
    if [[ "$OPEN_WEB" == true ]]; then
      firewall-cmd --permanent --add-service=http --add-service=https >/dev/null
    fi
    firewall-cmd --reload >/dev/null
  fi
  ok "$(fw_label) 已启用：仅放行 ${opened}"
}

# 端口修改失败时撤销新端口的放行规则
fw_revert_new_port() {
  if [[ "$FW_MODE" == none ]]; then
    return 0
  fi
  if [[ "$FW_TOOL" == ufw ]]; then
    ufw delete limit "${SSH_PORT}/tcp" >/dev/null 2>&1 || true
    if [[ "$OLD_PORT_RULE" == true ]]; then
      ufw delete allow "${ORIG_SSH_PORT}/tcp" >/dev/null 2>&1 || true
      ufw limit "${ORIG_SSH_PORT}/tcp" comment 'SSH' >/dev/null
    fi
  else
    fwd_ssh remove "$SSH_PORT" || true
    firewall-cmd --reload >/dev/null || true
  fi
  OLD_PORT_RULE=false
}

# 新端口已通过密钥登录验证时，自动删除原端口的临时规则
cleanup_old_port_rule() {
  if [[ "$OLD_PORT_RULE" != true || "$KEY_RESULT" != done ]]; then
    return 0
  fi
  if [[ "$FW_TOOL" == ufw ]]; then
    ufw delete allow "${ORIG_SSH_PORT}/tcp" >/dev/null 2>&1 || true
  else
    fwd_ssh remove "$ORIG_SSH_PORT" || true
    firewall-cmd --reload >/dev/null || true
  fi
  OLD_PORT_RULE=false
  ok "新端口已验证，已删除 $(fw_label) 中原端口 ${ORIG_SSH_PORT} 的临时规则"
}

# ----------------------------- SSH 端口 ---------------------------------------
detect_ssh_ports() {
  local ports
  mkdir -p "$SSHD_RUN_DIR"
  ports="$(sshd -T 2>/dev/null | awk '$1 == "port" {print $2}' | sort -un | paste -sd ',' -)" || ports=""
  SSH_PORTS="${ports:-22}"
  ORIG_SSH_PORT="${SSH_PORTS%%,*}"
  CUR_SSH_PORT="$ORIG_SSH_PORT"
}

# sshd 实际生效的端口（可能有多个）
sshd_ports() {
  { sshd -T 2>/dev/null || true; } | awk '$1 == "port" {print $2}' | sort -un | paste -sd ',' -
}

# ListenAddress 中直接写了端口时，Port 设置不起作用，保持现有端口
listen_address_has_port() {
  grep -hsE '^[[:space:]]*ListenAddress[[:space:]]+(\[[^]]+\]|[0-9.]+|[A-Za-z0-9.-]+):[0-9]+[[:space:]]*$' \
    "$SSHD_CONFIG" "$SSHD_DIR"/*.conf >/dev/null 2>&1
}

check_ssh_port() {
  local p="$1"
  if [[ ! "$p" =~ ^[0-9]{1,5}$ ]] || (( 10#$p < 1 || 10#$p > 65535 )); then
    ERRMSG="端口须为 1～65535 之间的整数。"
    return 1
  fi
  p=$(( 10#$p ))
  if [[ "$p" == 80 || "$p" == 443 ]]; then
    ERRMSG="80 和 443 是 HTTP / HTTPS 端口，请更换端口。"
    return 1
  fi
  if [[ ",${SSH_PORTS}," != *",${p},"* ]] && port_listening "$p"; then
    ERRMSG="端口 $p 已被其他程序占用，请更换端口。"
    return 1
  fi
}

# SELinux 只允许 sshd 监听标记为 ssh_port_t 的端口（AlmaLinux 默认开启）
selinux_allow_ssh_port() {
  local p="$1"
  if ! selinux_enabled || [[ "$p" == 22 ]]; then
    return 0
  fi
  if ! command -v semanage >/dev/null 2>&1; then
    warn "缺少 semanage（policycoreutils-python-utils），无法让 SELinux 放行端口 ${p}。"
    return 1
  fi
  if semanage port -l 2>/dev/null | awk -v p="$p" '$1 == "ssh_port_t" && $2 == "tcp" {for (i = 3; i <= NF; i++) {v = $i; gsub(/,/, "", v); if (v == p) found = 1}} END {exit !found}'; then
    return 0
  fi
  if semanage port -a -t ssh_port_t -p tcp "$p" 2>/dev/null; then
    SELINUX_PORT_ADDED="$p"
    return 0
  fi
  # 端口已被策略定义为其他类型时，改为修改其类型
  semanage port -m -t ssh_port_t -p tcp "$p"
}

selinux_remove_added_port() {
  if [[ -n "$SELINUX_PORT_ADDED" ]]; then
    semanage port -d -t ssh_port_t -p tcp "$SELINUX_PORT_ADDED" >/dev/null 2>&1 || true
    SELINUX_PORT_ADDED=""
  fi
}

# 确保主配置在开头读取 sshd_config.d 目录（sshd 以首次出现的设置为准）
ensure_sshd_include() {
  mkdir -p "$SSHD_DIR"
  if awk -v dir="${SSHD_DIR}/" '$1 == "Include" && index($0, dir) {found = 1} END {exit !found}' "$SSHD_CONFIG"; then
    return 0
  fi
  install -d -m 0700 "${STATE_DIR}/backup"
  cp -p "$SSHD_CONFIG" "${STATE_DIR}/backup/sshd_config.$(date +%Y%m%d-%H%M%S)"
  sed -i "1i Include ${SSHD_DIR}/*.conf" "$SSHD_CONFIG"
}

# 让 SSH 重新读取端口设置的命令（供 VNC 恢复时执行）：Ubuntu 24.04 起默认由 ssh.socket 监听端口，
# 只重启 ssh 服务不会改变端口，需要重新生成 socket 配置
ssh_port_reload_cmd() {
  if [[ "$SSH_SERVICE" == ssh ]] && systemctl is-active --quiet ssh.socket 2>/dev/null; then
    printf 'systemctl daemon-reload && systemctl stop ssh.service && systemctl restart ssh.socket'
  else
    printf 'systemctl restart %s' "$SSH_SERVICE"
  fi
}

# 恢复端口 22 时一并放行 22 的命令（本机防火墙只放行新端口，原端口规则可能已删除）
fw_allow_22_cmd() {
  case "$FW_MODE:$FW_TOOL" in
    new:ufw) printf 'ufw allow 22/tcp && ' ;;
    new:firewalld) printf 'firewall-cmd --permanent --add-service=ssh && firewall-cmd --reload && ' ;;
  esac
}

restart_ssh() {
  # $1 = 期望监听的端口。重启只结束 sshd 主进程，已建立的会话不受影响
  if [[ "$SSH_SERVICE" == ssh ]] && systemctl is-active --quiet ssh.socket 2>/dev/null; then
    # Ubuntu 24.04 起默认由 ssh.socket 监听端口：重新生成 socket 配置后重启
    systemctl daemon-reload
    systemctl stop ssh.service 2>/dev/null || true
    systemctl restart ssh.socket || true
  else
    systemctl restart "$SSH_SERVICE" || true
  fi
  if wait_port "$1"; then
    return 0
  fi
  if [[ "$SSH_SERVICE" == ssh ]] && systemctl is-active --quiet ssh.socket 2>/dev/null; then
    warn "ssh.socket 未在端口 $1 上监听，改由 ssh.service 监听。"
    systemctl disable --now ssh.socket >/dev/null 2>&1 || true
    systemctl enable ssh.service >/dev/null 2>&1 || true
    systemctl restart ssh.service || true
    if wait_port "$1"; then
      return 0
    fi
  fi
  return 1
}

# 修改 SSH 端口；失败时恢复原配置并返回 1。已建立的 SSH 连接不会断开
change_ssh_port() {
  local old="$ORIG_SSH_PORT" new="$SSH_PORT" tmp ports
  if ! selinux_allow_ssh_port "$new"; then
    return 1
  fi
  tmp="$(mktemp -d)"
  cp -p "$SSHD_CONFIG" "${tmp}/sshd_config"
  if [[ -f "$SSHD_PORT_FILE" ]]; then
    cp -p "$SSHD_PORT_FILE" "${tmp}/port.conf"
  fi
  install -d -m 0700 "${STATE_DIR}/backup"
  cp -p "$SSHD_CONFIG" "${STATE_DIR}/backup/sshd_config.$(date +%Y%m%d-%H%M%S)"
  ensure_sshd_include
  # Port 可以写多次且同时生效，所以注释掉主配置中原有的 Port
  sed -Ei 's/^([[:space:]]*)([Pp][Oo][Rr][Tt][[:space:]])/\1# \2/' "$SSHD_CONFIG"
  printf '# 由 deploy.sh 管理：SSH 端口\nPort %s\n' "$new" > "$SSHD_PORT_FILE"

  if sshd -t 2>/dev/null; then
    ports="$(sshd_ports)"
    if [[ "$ports" == "$new" ]]; then
      if restart_ssh "$new"; then
        rm -rf "$tmp"
        CUR_SSH_PORT="$new"
        SSH_PORTS="$new"
        return 0
      fi
      warn "SSH 未在新端口 ${new} 上监听。"
    else
      warn "其他配置文件中也设置了端口（实际生效：${ports:-未知}），请检查 ${SSHD_DIR}/ 中的 Port。"
    fi
  else
    warn "SSH 配置未通过检查（sshd -t）。"
  fi
  cp -p "${tmp}/sshd_config" "$SSHD_CONFIG"
  if [[ -f "${tmp}/port.conf" ]]; then
    cp -p "${tmp}/port.conf" "$SSHD_PORT_FILE"
  else
    rm -f "$SSHD_PORT_FILE"
  fi
  rm -rf "$tmp"
  restart_ssh "$old" || warn "还原配置后 SSH 未在端口 ${old} 上监听。请勿关闭当前窗口，并执行以下命令检查：systemctl status ${SSH_SERVICE}"
  selinux_remove_added_port
  return 1
}

# ----------------------------- SSH 登录方式 -----------------------------------
# 读取 sshd 对外部来源的 root 登录实际生效的设置（已应用 Match 规则），写入 SSH_AUTH_MODE：
#   password：root 可以用密码登录   key：root 只能用密钥登录
#   noroot：禁止 root 登录          unknown：无法读取 sshd 配置
detect_ssh_auth() {
  local out permit password kbd
  SSH_AUTH_MODE="unknown"
  SSH_AUTH_METHODS=""
  SSH_PUBKEY_AUTH=""
  command -v sshd >/dev/null 2>&1 || return 0
  mkdir -p "$SSHD_RUN_DIR" 2>/dev/null || true
  # 198.51.100.1 是文档保留地址，代表任意外部来源；同时提供 laddr、lport，
  # 否则配置中有 Match LocalAddress / LocalPort 时 sshd -T 会直接报错
  out="$(sshd -T -C "user=root,host=unknown,addr=198.51.100.1,laddr=0.0.0.0,lport=${CUR_SSH_PORT}" 2>/dev/null)" || return 0
  permit="$(awk '$1 == "permitrootlogin" {print $2}' <<< "$out")"
  password="$(awk '$1 == "passwordauthentication" {print $2}' <<< "$out")"
  kbd="$(awk '$1 == "kbdinteractiveauthentication" {print $2}' <<< "$out")"
  SSH_AUTH_METHODS="$(awk '$1 == "authenticationmethods" {print $2}' <<< "$out")"
  SSH_PUBKEY_AUTH="$(awk '$1 == "pubkeyauthentication" {print $2}' <<< "$out")"
  case "$permit" in
    '') ;;
    no) SSH_AUTH_MODE=noroot ;;
    yes)
      if [[ "$password" == yes || "$kbd" == yes ]]; then SSH_AUTH_MODE=password; else SSH_AUTH_MODE=key; fi
      ;;
    *) SSH_AUTH_MODE=key ;;
  esac
}

ssh_auth_label() {
  case "$SSH_AUTH_MODE" in
    password) printf '允许 root 密码登录' ;;
    key) printf '仅密钥登录' ;;
    noroot) printf '禁止 root 登录' ;;
    *) printf '未知' ;;
  esac
}

# 脚本能否设置密钥登录；不能时把原因写入 ERRMSG
ssh_key_supported() {
  if ! command -v sshd >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then
    ERRMSG="未检测到 OpenSSH 服务端（sshd、ssh-keygen）。"
    return 1
  fi
  case "$SSH_AUTH_MODE" in
    noroot) ERRMSG="sshd 禁止 root 登录（PermitRootLogin no），本脚本仅支持为 root 配置密钥登录。"; return 1 ;;
    unknown) ERRMSG="无法读取 SSH 配置（sshd -T 执行失败），请先运行 sshd -t 检查。"; return 1 ;;
  esac
  if [[ -n "$SSH_AUTH_METHODS" && "$SSH_AUTH_METHODS" != any ]]; then
    ERRMSG="sshd 设置了 AuthenticationMethods ${SSH_AUTH_METHODS}，为避免无法登录，保持现有设置。"
    return 1
  fi
}

# 输出 ssh-keygen -l 的结果：位数 指纹 注释 (类型)
pubkey_fingerprint_line() {
  local tmp out
  tmp="$(mktemp)"
  printf '%s\n' "$1" > "$tmp"
  out="$(ssh-keygen -l -f "$tmp" 2>/dev/null)" || out=""
  rm -f "$tmp"
  printf '%s' "$out"
}

# 只接受 .pub 文件中的单行公钥（不带 command= 等选项），拒绝私钥、DSA 和不足 2048 位的 RSA
check_pubkey() {
  local k="$1" info bits
  local re='^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)[[:space:]]+[A-Za-z0-9+/]+={0,3}([[:space:]]+[^[:cntrl:]]*)?$'
  if [[ -z "$k" ]]; then
    ERRMSG="公钥不能为空。"
    return 1
  fi
  if [[ "$k" == *"PRIVATE KEY"* ]]; then
    ERRMSG="输入内容是私钥。请粘贴 .pub 文件中的公钥；私钥须保密，不得提供给他人。"
    return 1
  fi
  if [[ ! "$k" =~ $re ]]; then
    ERRMSG="公钥格式不正确：应为 .pub 文件中的一整行，以 ssh-ed25519、ssh-rsa 或 ecdsa-sha2- 开头。"
    return 1
  fi
  info="$(pubkey_fingerprint_line "$k")"
  if [[ -z "$info" ]]; then
    ERRMSG="公钥无效，请确认完整复制了 .pub 文件的整行内容。"
    return 1
  fi
  bits="${info%% *}"
  if [[ "$k" == ssh-rsa[[:space:]]* && "$bits" =~ ^[0-9]+$ ]] && (( bits < 2048 )); then
    ERRMSG="RSA 密钥长度为 ${bits} 位，低于最低要求 2048 位（推荐使用 ed25519）。"
    return 1
  fi
}

set_key_info() {
  local info
  info="$(pubkey_fingerprint_line "$1")"
  KEY_FP="$(awk '{print $2}' <<< "$info")"
  KEY_DESC="$(awk '{t = $NF; gsub(/[()]/, "", t); print t, $2}' <<< "$info")"
}

# 判断 authorized_keys 中是否已有同一把密钥（按密钥数据比较，忽略注释和选项）
authorized_key_present() {
  local blob
  blob="$(awk '{print $2}' <<< "$1")"
  [[ -f "$AUTHORIZED_KEYS" ]] || return 1
  awk -v b="$blob" '{for (i = 1; i <= NF; i++) if ($i == b) found = 1} END {exit !found}' "$AUTHORIZED_KEYS"
}

# 写入公钥并修正权限（sshd 的 StrictModes 与 SELinux 要求）；本次新写入的行记录到 KEY_ADDED_LINE，放弃时移除
install_authorized_key() {
  local key="$1"
  install -d -m 0700 "$ROOT_SSH_DIR"
  chown root:root "$ROOT_SSH_DIR"
  chmod 0700 "$ROOT_SSH_DIR"
  if [[ ! -f "$AUTHORIZED_KEYS" ]]; then
    install -m 0600 /dev/null "$AUTHORIZED_KEYS"
  fi
  chown root:root "$AUTHORIZED_KEYS"
  chmod 0600 "$AUTHORIZED_KEYS"
  if ! authorized_key_present "$key"; then
    if [[ -s "$AUTHORIZED_KEYS" && -n "$(tail -c 1 "$AUTHORIZED_KEYS")" ]]; then
      printf '\n' >> "$AUTHORIZED_KEYS"
    fi
    printf '%s\n' "$key" >> "$AUTHORIZED_KEYS"
    KEY_ADDED_LINE="$key"
  fi
  if command -v restorecon >/dev/null 2>&1; then
    restorecon -R "$ROOT_SSH_DIR" >/dev/null 2>&1 || true
  fi
}

remove_authorized_key_line() {
  local tmp
  if [[ -z "$1" || ! -f "$AUTHORIZED_KEYS" ]]; then
    return 0
  fi
  tmp="$(mktemp)"
  grep -vxF -- "$1" "$AUTHORIZED_KEYS" > "$tmp" || true
  cat "$tmp" > "$AUTHORIZED_KEYS"
  rm -f "$tmp"
}

remove_server_key() {
  if [[ -f "$SERVER_KEY" ]]; then
    shred -u "$SERVER_KEY" 2>/dev/null || rm -f "$SERVER_KEY"
  fi
  rm -f "${SERVER_KEY}.pub"
}

# 写入“只允许密钥登录”并重启 SSH（已建立的连接不受影响）。失败返回 1，由 key_rollback 还原
apply_key_only_auth() {
  KEY_AUTH_CHANGED=1
  ensure_sshd_include
  cat > "$SSHD_AUTH_FILE" <<'EOF'
# 由 deploy.sh 管理：只允许密钥登录（root 密码仍可用于服务商控制台的 VNC 登录）
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
EOF
  if ! sshd -t >/dev/null 2>&1; then
    warn "SSH 配置未通过检查（sshd -t）。"
    return 1
  fi
  detect_ssh_auth
  if [[ "$SSH_AUTH_MODE" != key || "$SSH_PUBKEY_AUTH" != yes ]]; then
    warn "SSH 登录设置未生效（当前：$(ssh_auth_label)），可能被 ${SSHD_CONFIG} 中 Include 之前的设置或 Match 规则覆盖。"
    return 1
  fi
  if ! restart_ssh "$CUR_SSH_PORT"; then
    warn "SSH 重启后未在端口 ${CUR_SSH_PORT} 上监听。"
    return 1
  fi
}

# 系统关闭了密钥认证（PubkeyAuthentication no）时，测试前先开启，密码登录不变；
# 放弃或中断时由 restore_ssh_auth 删除，恢复原样。失败返回 1
enable_pubkey_auth() {
  local src
  if [[ "$SSH_PUBKEY_AUTH" != no ]]; then
    return 0
  fi
  KEY_AUTH_CHANGED=1
  ensure_sshd_include
  cat > "$SSHD_AUTH_FILE" <<'EOF'
# 由 deploy.sh 管理：测试密钥登录期间开启密钥认证（密码登录不变）
PubkeyAuthentication yes
EOF
  if ! sshd -t >/dev/null 2>&1; then
    warn "开启密钥认证后 SSH 配置未通过检查（sshd -t）。"
    return 1
  fi
  detect_ssh_auth
  if [[ "$SSH_PUBKEY_AUTH" != yes ]]; then
    src="$(grep -lisE '^[[:space:]]*PubkeyAuthentication[[:space:]]+no' "$SSHD_CONFIG" "$SSHD_DIR"/*.conf 2>/dev/null | paste -sd ' ' -)" || src=""
    warn "系统关闭了 SSH 密钥认证（PubkeyAuthentication no），脚本无法开启：该设置位于 ${SSHD_CONFIG} 的 Include 之前、更靠前的配置文件或 Match 规则中${src:+（${src}）}。"
    return 1
  fi
  if ! restart_ssh "$CUR_SSH_PORT"; then
    warn "SSH 重启后未在端口 ${CUR_SSH_PORT} 上监听。"
    return 1
  fi
  info "已开启 SSH 密钥认证（系统默认设置为 PubkeyAuthentication no），密码登录不变"
}

# 删除本次写入的登录方式配置，还原登录方式
restore_ssh_auth() {
  if [[ "$KEY_AUTH_CHANGED" == 1 ]]; then
    rm -f "$SSHD_AUTH_FILE"
    if ! { sshd -t >/dev/null 2>&1 && restart_ssh "$CUR_SSH_PORT"; }; then
      warn "还原 SSH 配置后服务异常。请勿关闭当前窗口，并执行以下命令检查：sshd -t && systemctl status ${SSH_SERVICE}"
    fi
    KEY_AUTH_CHANGED=0
  fi
  detect_ssh_auth
}

# 记录系统日志的当前位置，之后只在新产生的日志中查找登录记录
journal_cursor() {
  local out
  out="$(journalctl -q -n 1 -o export 2>/dev/null)" || out=""
  awk '/^__CURSOR=/ {sub(/^__CURSOR=/, ""); print; exit}' <<< "$out"
}

# 系统日志中是否有 root 使用该密钥（按指纹）登录成功的记录
key_login_seen() {
  local log
  if [[ -n "$KEY_JOURNAL_CURSOR" ]]; then
    log="$(journalctl -q --after-cursor="$KEY_JOURNAL_CURSOR" -o cat 2>/dev/null)" || log=""
  else
    log="$(journalctl -q --since "$KEY_JOURNAL_SINCE" -o cat 2>/dev/null)" || log=""
  fi
  awk -v fp="$KEY_FP" 'index($0, "Accepted publickey for root ") && index($0, fp) {found = 1} END {exit !found}' <<< "$log"
}

# 从本机连接 SSH，查看服务器对 root 提供的认证方式。返回 0：只接受密钥；1：仍接受密码；2：无法判断
check_password_offered() {
  local out methods re='Permission denied \(([^)]*)\)'
  command -v ssh >/dev/null 2>&1 || return 2
  out="$(ssh -F /dev/null -o BatchMode=yes -o PubkeyAuthentication=no -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 \
    -p "$CUR_SSH_PORT" root@127.0.0.1 true 2>&1)" || true
  [[ "$out" =~ $re ]] || return 2
  methods="${BASH_REMATCH[1]}"
  if [[ "$methods" == *password* || "$methods" == *keyboard-interactive* ]]; then
    return 1
  fi
  return 0
}

# ----------------------------- Fail2ban ---------------------------------------
# Fail2ban 时间格式转中文，例如 1h → 1 小时
human_time() {
  local n="${1%[smhdw]}"
  case "${1: -1}" in
    s) printf '%s 秒' "$n" ;;
    m) printf '%s 分钟' "$n" ;;
    h) printf '%s 小时' "$n" ;;
    d) printf '%s 天' "$n" ;;
    w) printf '%s 周' "$n" ;;
    *) printf '%s 秒' "$1" ;;
  esac
}

# SSH 的 Fail2ban 规则（maxretry findtime bantime maxtime）：
# 允许密码登录时用严格规则防止暴力破解；仅密钥登录时只用于拦截扫描
f2b_ssh_profile() {
  if [[ "$1" == key ]]; then
    printf '5 10m 1h 1w'
  else
    printf '3 1h 1d 4w'
  fi
}

f2b_rule_text() {
  local maxretry findtime bantime maxtime
  read -r maxretry findtime bantime maxtime <<< "$(f2b_ssh_profile "$1")"
  printf '%s内失败 %s 次封禁 %s，重复违规翻倍，最长 %s' \
    "$(human_time "$findtime")" "$maxretry" "$(human_time "$bantime")" "$(human_time "$maxtime")"
}

# 封禁方式：AlmaLinux 启用 firewalld 时使用 firewalld（EPEL 版 Fail2ban 的默认方式），
# 其余情况使用 nftables
f2b_banaction() {
  if [[ "$OS_FAMILY" == rhel ]] && systemctl is-active --quiet firewalld 2>/dev/null; then
    printf 'banaction = firewallcmd-rich-rules\n'
  else
    printf 'banaction = nftables-multiport\nbanaction_allports = nftables-allports\n'
  fi
}

render_fail2ban_config() {
  local maxretry findtime bantime maxtime
  read -r maxretry findtime bantime maxtime <<< "$(f2b_ssh_profile "$SSH_AUTH_MODE")"
  cat <<EOF
# 由 deploy.sh 生成
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 ${F2B_WHITELIST} ${F2B_EXTRA_IGNORE}
$(f2b_banaction)

# 当前登录方式：$(ssh_auth_label)
[sshd]
enabled = true
port = ${CUR_SSH_PORT}
backend = systemd
mode = aggressive
maxretry = ${maxretry}
findtime = ${findtime}
bantime = ${bantime}
bantime.increment = true
bantime.maxtime = ${maxtime}
EOF
}

# 按当前登录方式写入 Fail2ban 配置并重启；失败时返回 1
apply_fail2ban() {
  mkdir -p "$(dirname "$F2B_JAIL_FILE")" "$(dirname "$F2B_MAIN_FILE")"
  render_fail2ban_config > "$F2B_JAIL_FILE"
  # 封禁记录保留 4 周（默认 1 天），使间隔数天的重复违规仍能累加封禁时长
  printf '# 由 deploy.sh 管理\n[DEFINITION]\ndbpurgeage = 4w\n' > "$F2B_MAIN_FILE"
  if fail2ban-client -t >/dev/null 2>&1 && systemctl enable fail2ban >/dev/null 2>&1 && systemctl restart fail2ban; then
    return 0
  fi
  warn "Fail2ban 启动失败，查看日志：journalctl -u fail2ban -n 50"
  return 1
}

# OpenSSH 9.8 起由 sshd-session 记录登录日志，检查 Fail2ban 的过滤规则能否识别
f2b_filter_mismatch() {
  [[ -e /usr/lib/openssh/sshd-session || -e /usr/libexec/openssh/sshd-session ]] \
    && ! grep -qsE 'sshd-session|sshd\(\?:-session\)' /etc/fail2ban/filter.d/sshd.conf /etc/fail2ban/filter.d/sshd.local
}

# ----------------------------- 交互设置 ---------------------------------------
collect_firewall() {
  local choice
  step "防火墙设置"
  hint "防火墙方式："
  hint "  1) 启用 $(fw_label)（推荐）：拒绝所有入站连接，仅放行 SSH 与所选端口"
  if fw_active; then
    hint "  2) 不启用：关闭系统自带的 $(fw_label)，仅使用服务商云防火墙 / 安全组"
  else
    hint "  2) 不启用：仅使用服务商云防火墙 / 安全组"
  fi
  ask_choice "请选择" 1 2 choice
  if [[ "$choice" == 2 ]]; then
    FW_MODE=none
    return 0
  fi
  FW_MODE=new
  if ask_yn "同时放行 80、443（HTTP / HTTPS）？" Y; then
    OPEN_WEB=true
  fi
}

collect_ssh_port() {
  step "SSH 端口设置"
  if listen_address_has_port; then
    warn "sshd 的 ListenAddress 已指定端口，保持现有 SSH 端口（当前：${ORIG_SSH_PORT}）。"
    SSH_PORT="$ORIG_SSH_PORT"
    return 0
  fi
  hint "使用非 22 端口可减少自动扫描，建议 10000～65000；直接回车保持不变。"
  while true; do
    ask "SSH 端口" "$ORIG_SSH_PORT" SSH_PORT
    if check_ssh_port "$SSH_PORT"; then
      break
    fi
    warn "$ERRMSG"
  done
  SSH_PORT=$(( 10#$SSH_PORT ))
}

collect_key_details() {
  local choice default_alias
  sub "密钥"
  hint "密钥来源："
  hint "  1) 由服务器生成（推荐）：在本地电脑执行命令下载私钥"
  hint "  2) 使用已有密钥：粘贴本地 .pub 文件的内容（私钥不经过服务器）"
  ask_choice "请选择" 1 2 choice
  if [[ "$choice" == 1 ]]; then
    KEY_SOURCE=gen
  else
    KEY_SOURCE=paste
    hint "查看本地公钥的命令："
    hint "  Windows（PowerShell）：type \$env:USERPROFILE\\.ssh\\id_ed25519.pub"
    hint "  macOS / Linux：cat ~/.ssh/id_ed25519.pub"
    while true; do
      read_line "公钥（粘贴完整的一行）: " SSH_PUBKEY
      if check_pubkey "$SSH_PUBKEY"; then
        break
      fi
      warn "$ERRMSG"
    done
    set_key_info "$SSH_PUBKEY"
    ok "公钥有效：${KEY_DESC}"
  fi

  # 本地名称用作 SSH 别名和私钥文件名；默认取服务器公网 IP，管理多台服务器时不会重名
  default_alias="$(printf '%s' "$SERVER_IP" | tr -c 'A-Za-z0-9' '_')"
  default_alias="${default_alias:-server}"
  while true; do
    ask "SSH 别名（配置后可用 ssh <别名> 登录）" "$default_alias" KEY_ALIAS
    if [[ "$KEY_ALIAS" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]]; then
      break
    fi
    warn "格式不正确：只能包含字母、数字、点、下划线、连字符，且首位须为字母或数字。"
  done

  if [[ "$KEY_SOURCE" == gen ]]; then
    LOCAL_KEY_FILE="${KEY_ALIAS}-ed25519"
  else
    case "$(awk '{print $1}' <<< "$SSH_PUBKEY")" in
      ssh-rsa) LOCAL_KEY_FILE="id_rsa" ;;
      ecdsa-sha2-*) LOCAL_KEY_FILE="id_ecdsa" ;;
      sk-ssh-ed25519@openssh.com) LOCAL_KEY_FILE="id_ed25519_sk" ;;
      sk-ecdsa-sha2-*) LOCAL_KEY_FILE="id_ecdsa_sk" ;;
      *) LOCAL_KEY_FILE="id_ed25519" ;;
    esac
  fi
}

collect_ssh_login() {
  local choice
  step "SSH 登录方式设置"
  KEY_SETUP=false
  if ! ssh_key_supported; then
    warn "${ERRMSG}保持现有登录方式。"
    return 0
  fi
  if [[ "$SSH_AUTH_MODE" == key ]]; then
    info "系统当前仅允许密钥登录，保持不变"
    return 0
  fi
  hint "登录方式："
  hint "  1) 密钥登录（推荐）：验证密钥可用后关闭密码登录"
  hint "  2) 保留密码登录：由 Fail2ban 限制尝试次数"
  ask_choice "请选择" 1 2 choice
  if [[ "$choice" == 1 ]]; then
    collect_key_details
    KEY_SETUP=true
  fi
}

print_plan() {
  local web=""
  if [[ "$OPEN_WEB" == true ]]; then web="、80/tcp、443/tcp"; fi
  frame_open "配置摘要"
  echo "  系统         : ${OS_PRETTY}"
  echo "  服务器地址   : ${SERVER_IP}（用于生成本地电脑执行的命令）"
  echo "  系统更新     : 更新全部软件包"
  case "$FW_MODE" in
    new)
      echo "  防火墙       : 启用 $(fw_label)，仅放行 SSH ${SSH_PORT}/tcp${web}"
      if [[ "$FW_TOOL" == firewalld ]]; then
        echo "                 （同时关闭 AlmaLinux 默认放行的 cockpit 9090）"
      fi
      ;;
    none)
      if fw_active; then
        echo "  防火墙       : 关闭系统自带的 $(fw_label)（使用服务商云防火墙 / 安全组）"
      else
        echo "  防火墙       : 不启用（使用服务商云防火墙 / 安全组）"
      fi
      ;;
  esac
  if [[ "$SSH_PORT" == "$ORIG_SSH_PORT" ]]; then
    echo "  SSH 端口     : ${SSH_PORT}（不变）"
  else
    echo "  SSH 端口     : ${ORIG_SSH_PORT} → ${SSH_PORT}"
    if [[ "$OS_FAMILY" == rhel ]] && selinux_enabled; then
      echo "                 （同时在 SELinux 中放行新端口）"
    fi
  fi
  if [[ "$KEY_SETUP" == true ]]; then
    if [[ "$KEY_SOURCE" == gen ]]; then
      echo "  SSH 登录     : 密钥登录（服务器生成密钥），验证后关闭密码登录"
    else
      echo "  SSH 登录     : 密钥登录（${KEY_DESC}），验证后关闭密码登录"
    fi
    echo "  SSH 别名     : ${KEY_ALIAS}（配置后可用 ssh ${KEY_ALIAS} 登录）"
    echo "  Fail2ban     : 关闭密码登录前：$(f2b_rule_text password)"
    echo "                 之后：$(f2b_rule_text key)"
  else
    echo "  SSH 登录     : $(ssh_auth_label)（不变）"
    echo "  Fail2ban     : $(f2b_rule_text "$SSH_AUTH_MODE")"
  fi
  if [[ -n "$F2B_WHITELIST" ]]; then
    echo "  白名单       : ${F2B_WHITELIST}"
  fi
  echo "  时间同步     : 开启 NTP"
  frame_close
}

confirm_plan() {
  if [[ "$SSH_PORT" != "$ORIG_SSH_PORT" ]]; then
    echo
    warn "SSH 端口将改为 ${SSH_PORT}。服务商启用了云防火墙 / 安全组时，须先在控制台放行 TCP ${SSH_PORT}，否则当前连接断开后将无法登录。"
    if ! ask_yn "确认已放行 TCP ${SSH_PORT}，或服务商未启用云防火墙 / 安全组？" N; then
      info "已取消，系统未修改"
      exit 0
    fi
  fi
  echo
  if ! ask_yn "开始执行？" Y; then
    info "已取消，系统未修改"
    exit 0
  fi
}

# ----------------------------- 执行 -------------------------------------------
install_packages() {
  local -a pkgs=()
  local p has_time=false
  step "更新系统并安装依赖"
  if [[ "$OS_FAMILY" == rhel ]]; then
    # Fail2ban 位于 EPEL 软件源。fail2ban 是组合包，会连带安装 firewalld 并设为开机启动，
    # 所以只安装核心的 fail2ban-server，启用 firewalld 时再加上 fail2ban-firewalld
    dnf -y install epel-release
    dnf -y upgrade --refresh
    pkgs=(curl ca-certificates openssh-clients iproute fail2ban-server python3-systemd nftables chrony)
    if [[ "$FW_MODE" == new ]]; then
      pkgs+=(firewalld fail2ban-firewalld)
    fi
    if selinux_enabled; then
      pkgs+=(policycoreutils-python-utils fail2ban-selinux)
    fi
  else
    wait_apt_idle
    apt-get update
    apt-get "${APT_OPTS[@]}" full-upgrade
    pkgs=(curl ca-certificates openssh-client iproute2 fail2ban python3-systemd nftables)
    if [[ "$FW_MODE" == new ]]; then
      pkgs+=(ufw)
    fi
    # 没有任何时间同步服务时安装 systemd-timesyncd（与 chrony 等互斥，已有时不装）
    for p in chrony ntp ntpsec openntpd systemd-timesyncd; do
      if pkg_installed "$p"; then has_time=true; fi
    done
    if [[ "$has_time" == false ]]; then
      pkgs+=(systemd-timesyncd)
    fi
  fi
  pkg_install "${pkgs[@]}"
  ok "系统已更新，依赖已安装"
}

setup_ssh_port() {
  if [[ "$SSH_PORT" == "$ORIG_SSH_PORT" ]]; then
    return 0
  fi
  step "修改 SSH 端口"
  if change_ssh_port; then
    ok "SSH 已在新端口 ${SSH_PORT} 上运行，当前连接不受影响"
    return 0
  fi
  warn "SSH 端口修改失败，已还原为 ${ORIG_SSH_PORT}。"
  fw_revert_new_port
  SSH_PORT="$ORIG_SSH_PORT"
}

setup_fail2ban() {
  step "配置 Fail2ban"
  if apply_fail2ban; then
    ok "Fail2ban 已启动：SSH $(f2b_rule_text "$SSH_AUTH_MODE")"
  fi
}

# 在本地执行的私钥下载与登录测试命令
print_key_test_steps() {
  local ip="${SERVER_IP:-服务器IP}" port="$CUR_SSH_PORT"
  local win_dir='$env:USERPROFILE\.ssh'
  local win_key="${win_dir}\\${LOCAL_KEY_FILE}"
  local unix_key="~/.ssh/${LOCAL_KEY_FILE}"
  # accept-new：首次连接自动记录服务器指纹；指纹变化时仍会拒绝连接
  local hk="-o StrictHostKeyChecking=accept-new"
  local test_opts="-o IdentitiesOnly=yes -o PreferredAuthentications=publickey ${hk}"
  local login="-p ${port} root@${ip}"
  local remote known
  remote="root@${ip}:${SERVER_KEY}"
  if [[ "$port" == 22 ]]; then known="$ip"; else known="[${ip}]:${port}"; fi

  echo
  hint "请勿关闭当前窗口。在本地电脑上打开新的终端窗口，按所用系统执行以下命令："
  sub "Windows（PowerShell）"
  if [[ "$KEY_SOURCE" == gen ]]; then
    hint "  1. 下载私钥（按提示输入服务器 root 密码，输入内容不显示）"
    cmd "New-Item -ItemType Directory -Force \"${win_dir}\" | Out-Null"
    cmd "scp -P ${port} ${hk} -o PreferredAuthentications=password ${remote} \"${win_key}\""
    hint "  2. 测试密钥登录（成功时不会要求输入服务器密码）"
  else
    hint "  测试密钥登录（成功时不会要求输入服务器密码）"
  fi
  cmd "ssh -i \"${win_key}\" ${test_opts} ${login}"
  sub "macOS / Linux"
  if [[ "$KEY_SOURCE" == gen ]]; then
    hint "  1. 下载私钥（按提示输入服务器 root 密码，输入内容不显示）"
    cmd "mkdir -p ~/.ssh && scp -P ${port} ${hk} -o PreferredAuthentications=password ${remote} ${unix_key} && chmod 600 ${unix_key}"
    hint "  2. 测试密钥登录（成功时不会要求输入服务器密码）"
  else
    hint "  测试密钥登录（成功时不会要求输入服务器密码）"
  fi
  cmd "ssh -i ${unix_key} ${test_opts} ${login}"
  sub "故障排查"
  if [[ "$KEY_SOURCE" != gen ]]; then
    hint "  - 私钥文件名不是 ${LOCAL_KEY_FILE} 时，将命令中的文件名替换为实际文件名"
    hint "  - 提示 Enter passphrase 时，输入本地私钥的保护密码，而非服务器密码"
  fi
  hint "  - 提示 REMOTE HOST IDENTIFICATION HAS CHANGED（服务器重装系统后会出现）：执行以下命令后重试"
  cmd "ssh-keygen -R \"${known}\""
  if [[ "$KEY_SOURCE" == gen ]]; then
    hint "  - Windows 提示 Permissions ... are too open：执行以下命令后重试第 2 步"
    cmd "icacls \"${win_key}\" /inheritance:r /grant:r \"\${env:USERNAME}:F\""
  fi
  echo
  hint "登录成功后，在新窗口执行 exit，然后返回当前窗口继续。"
  echo
}

# 等待用户测试，并在系统日志中确认。返回 0：可以关闭密码登录；1：放弃
verify_key_login() {
  KEY_JOURNAL_CURSOR="$(journal_cursor)"
  KEY_JOURNAL_SINCE="$(date '+%F %T')"
  print_key_test_steps
  while true; do
    if ask_yn "新窗口是否已通过密钥登录成功（未要求输入服务器密码）？" N; then
      if key_login_seen; then
        ok "已在系统日志中确认该密钥登录成功（${KEY_FP}）"
        return 0
      fi
      warn "系统日志中未找到该密钥的登录记录（${KEY_FP}）。请确认测试命令中的私钥文件正确。"
      if ask_yn "仍要关闭密码登录？（不推荐：密钥不可用时只能通过服务商控制台 VNC 恢复）" N; then
        return 0
      fi
    fi
    if ! ask_yn "重新测试？（选择 n 将放弃密钥登录，并还原登录方式）" Y; then
      return 1
    fi
  done
}

# 关闭密码登录并复查。失败返回 1，由 key_rollback 还原
finish_key_login() {
  local rc=0
  if ! apply_key_only_auth; then
    return 1
  fi
  check_password_offered || rc=$?
  if [[ "$rc" == 1 ]]; then
    warn "关闭密码登录后，检测到 SSH 仍接受密码认证。"
    return 1
  fi
  if [[ "$rc" == 2 ]]; then
    KEY_VERIFY_UNKNOWN=true
  fi
  KEY_PENDING=0
  KEY_ADDED_LINE=""
  KEY_AUTH_CHANGED=0
  ok "已关闭 SSH 密码登录，只允许密钥登录"
  if [[ "$KEY_SOURCE" == gen ]]; then
    remove_server_key
    ok "已删除服务器上的私钥副本"
  fi
  F2B_EXTRA_IGNORE=""
  apply_fail2ban || true
}

# 放弃或中断时恢复到开始前的状态（也由 on_exit 调用，因此每一步都不能中途退出）
key_rollback() {
  if [[ "$KEY_PENDING" != 1 ]]; then
    return 0
  fi
  KEY_PENDING=0
  warn "密钥登录未完成，正在还原登录方式……"
  restore_ssh_auth
  if [[ -n "$KEY_ADDED_LINE" ]]; then
    remove_authorized_key_line "$KEY_ADDED_LINE" || true
    KEY_ADDED_LINE=""
    info "已移除本次添加的公钥"
  fi
  if [[ "$KEY_SOURCE" == gen ]]; then
    remove_server_key || true
  fi
  F2B_EXTRA_IGNORE=""
  if command -v fail2ban-client >/dev/null 2>&1; then
    apply_fail2ban >/dev/null 2>&1 || true
  fi
  info "已还原登录方式：$(ssh_auth_label)"
}

# 写入公钥 → 用户在新窗口测试 → 在系统日志中按指纹确认 → 关闭密码登录 → 复查。
# 关闭密码登录之前任何一步放弃、出错或中断（Ctrl+C、SSH 断开），都恢复到开始前的状态。
setup_key_login() {
  if [[ "$KEY_SETUP" != true ]]; then
    return 0
  fi
  step "配置密钥登录"
  detect_ssh_auth
  if ! ssh_key_supported; then
    warn "${ERRMSG}跳过密钥登录设置。"
    return 0
  fi
  KEY_PENDING=1
  KEY_ADDED_LINE=""
  KEY_AUTH_CHANGED=0

  if [[ "$KEY_SOURCE" == gen ]]; then
    ssh-keygen -q -t ed25519 -N '' -C "$KEY_ALIAS" -f "$SERVER_KEY"
    chmod 0600 "$SERVER_KEY"
    SSH_PUBKEY="$(cat "${SERVER_KEY}.pub")"
    set_key_info "$SSH_PUBKEY"
    ok "已生成密钥：${KEY_DESC}"
  fi
  install_authorized_key "$SSH_PUBKEY"
  ok "公钥已写入 ${AUTHORIZED_KEYS}，验证完成前保留密码登录"

  F2B_EXTRA_IGNORE="$CLIENT_IP"
  if apply_fail2ban && [[ -n "$CLIENT_IP" ]]; then
    info "测试期间 Fail2ban 不封禁当前客户端 IP（${CLIENT_IP}），测试结束后取消此例外"
  fi

  if enable_pubkey_auth && verify_key_login && finish_key_login; then
    KEY_RESULT=done
  else
    key_rollback
    KEY_RESULT=aborted
  fi
}

setup_time_sync() {
  local i
  step "配置时间同步"
  if [[ "$OS_FAMILY" == rhel ]]; then
    systemctl enable --now chronyd >/dev/null 2>&1 || true
  fi
  timedatectl set-ntp true >/dev/null 2>&1 || true
  for (( i = 0; i < 15; i++ )); do
    if timedatectl status 2>/dev/null | grep -qiE '(System clock|NTP) synchronized: yes'; then
      TIME_SYNCED=true
      break
    fi
    sleep 2
  done
  if [[ "$TIME_SYNCED" == true ]]; then
    ok "系统时间已同步"
  else
    warn "系统时间尚未同步，处理方法见「安全加固完成」中的说明。"
  fi
}

reboot_needed() {
  local latest rc=0
  if [[ -f /var/run/reboot-required ]]; then
    return 0
  fi
  if [[ "$OS_FAMILY" == rhel ]] && dnf needs-restarting --help >/dev/null 2>&1; then
    # needs-restarting -r：需要重启时返回 1，不需要时返回 0
    dnf needs-restarting -r >/dev/null 2>&1 || rc=$?
    [[ "$rc" == 1 ]]
    return
  fi
  latest="$(find /boot -maxdepth 1 -name 'vmlinuz-*' ! -name '*rescue*' -printf '%f\n' 2>/dev/null \
    | sed 's/^vmlinuz-//' | sort -V | tail -n1 || true)"
  [[ -n "$latest" && "$latest" != "$(uname -r)" ]]
}

print_ssh_config() {
  local block
  block="$(printf 'Host %s\n    HostName %s\n    Port %s\n    User root\n    IdentityFile ~/.ssh/%s\n    IdentitiesOnly yes' \
    "$KEY_ALIAS" "${SERVER_IP:-服务器IP}" "$CUR_SSH_PORT" "$LOCAL_KEY_FILE")"
  sub "本地 SSH 配置（在本地电脑执行一次，之后可用 ssh ${KEY_ALIAS} 登录）"
  hint "  - 本地配置中已有 Host ${KEY_ALIAS} 时，先删除该配置段"
  if [[ "$KEY_SOURCE" != gen ]]; then
    hint "  - 私钥文件名不是 ${LOCAL_KEY_FILE} 时，修改 IdentityFile 一行"
  fi
  sub "Windows（PowerShell），复制以下整段执行"
  echo '@"'
  echo
  echo "$block"
  echo '"@ | Add-Content "$env:USERPROFILE\.ssh\config"'
  sub "macOS / Linux，复制以下整段执行"
  echo "cat >> ~/.ssh/config <<'EOF'"
  echo
  echo "$block"
  echo "EOF"
}

print_summary() {
  local ssh_cmd port_opt=""
  if [[ "$CUR_SSH_PORT" != 22 ]]; then port_opt="-p ${CUR_SSH_PORT} "; fi
  if [[ "$KEY_RESULT" == done ]]; then
    ssh_cmd="ssh ${KEY_ALIAS}（需先完成下方的本地 SSH 配置）"
  else
    ssh_cmd="ssh ${port_opt}root@${SERVER_IP:-服务器IP}"
  fi

  frame_open "安全加固完成" "$GREEN$BOLD"
  echo "  SSH 登录     : ${ssh_cmd}"
  echo "  SSH 认证     : $(ssh_auth_label)"
  case "$FW_MODE" in
    new)
      if [[ "$FW_TOOL" == ufw ]]; then
        echo "  防火墙       : UFW（查看规则：ufw status）"
      else
        echo "  防火墙       : firewalld（查看规则：firewall-cmd --list-all）"
      fi
      ;;
    none) echo "  防火墙       : 服务商云防火墙 / 安全组（未启用 $(fw_label)）" ;;
  esac
  echo "  封禁状态     : fail2ban-client status sshd"
  echo "  解除封禁     : fail2ban-client set sshd unbanip <IP>"
  echo "  日志文件     : ${LOG_FILE}（包含以上及以下全部信息）"

  if [[ "$KEY_RESULT" == done ]]; then
    sub "私钥"
    hint "  - 位置：Windows 为 %USERPROFILE%\\.ssh\\${LOCAL_KEY_FILE}；macOS / Linux 为 ~/.ssh/${LOCAL_KEY_FILE}"
    if [[ "$KEY_SOURCE" == gen ]]; then
      hint "  - 服务器上的私钥副本已删除，请自行备份本地私钥"
      hint "  - 设置私钥保护密码（可选）：ssh-keygen -p -f <私钥位置>"
    fi
    hint "  - 私钥丢失时：通过服务商控制台 VNC 以 root 密码登录，执行以下命令恢复密码登录"
    cmd "rm -f ${SSHD_AUTH_FILE} && systemctl restart ${SSH_SERVICE}"
    print_ssh_config
    if [[ "$KEY_VERIFY_UNKNOWN" == true ]]; then
      echo
      warn "未能自动确认密码登录已关闭。请在本地电脑执行以下命令，应返回 Permission denied (publickey)："
      cmd "ssh -o PubkeyAuthentication=no -p ${CUR_SSH_PORT} root@${SERVER_IP:-服务器IP}"
    fi
  elif [[ "$KEY_RESULT" == aborted ]]; then
    echo
    warn "密钥登录未完成，当前登录方式：$(ssh_auth_label)。"
  fi

  if [[ "$FW_MODE" == none ]]; then
    sub "服务商云防火墙 / 安全组"
    hint "  - 入站须放行 TCP ${CUR_SSH_PORT}（SSH），以及后续部署的服务所需的端口"
  fi

  if [[ "$CUR_SSH_PORT" != "$ORIG_SSH_PORT" ]]; then
    echo
    warn "SSH 端口已由 ${ORIG_SSH_PORT} 改为 ${CUR_SSH_PORT}。"
    if [[ "$KEY_RESULT" == done ]]; then
      hint "  - 新端口已通过密钥登录测试"
    else
      hint "  - 关闭当前窗口前，请在新窗口确认可以登录：ssh -p ${CUR_SSH_PORT} root@${SERVER_IP:-服务器IP}"
    fi
    if [[ "$OLD_PORT_RULE" == true ]]; then
      hint "  - 确认可以登录后，在服务器上删除原端口的临时放行规则："
      if [[ "$FW_TOOL" == ufw ]]; then
        cmd "ufw delete allow ${ORIG_SSH_PORT}/tcp"
      elif [[ "$ORIG_SSH_PORT" == 22 ]]; then
        cmd "firewall-cmd --permanent --remove-service=ssh && firewall-cmd --reload"
      else
        cmd "firewall-cmd --permanent --remove-port=${ORIG_SSH_PORT}/tcp && firewall-cmd --reload"
      fi
    fi
    hint "  - 确认可以登录后，可删除服务商云防火墙 / 安全组中原端口 ${ORIG_SSH_PORT} 的规则"
    hint "  - 无法登录时，通过服务商控制台 VNC 执行以下命令，恢复为端口 22："
    cmd "rm -f ${SSHD_PORT_FILE} && $(fw_allow_22_cmd)$(ssh_port_reload_cmd)"
  fi

  if [[ "$TIME_SYNCED" != true ]]; then
    echo
    warn "时间同步尚未完成。"
    hint "  - 稍后执行 timedatectl 检查，System clock synchronized 应为 yes"
    hint "  - 仍未同步时，检查服务商云防火墙 / 安全组是否拦截 NTP 响应（入站 UDP，源端口 123）"
  fi

  if f2b_filter_mismatch; then
    echo
    warn "Fail2ban 的过滤规则可能无法识别 sshd-session 的登录日志。"
    hint "  - 执行 fail2ban-client status sshd 检查：有登录失败记录而 Total failed 始终为 0 时，SSH 封禁未生效"
  fi

  if reboot_needed; then
    echo
    warn "系统更新需要重启后生效。完成上述步骤后，请执行 reboot。"
  fi
  frame_close "$GREEN$BOLD"
}

security_flow() {
  banner "服务器安全加固"

  step "准备工作"
  detect_os
  detect_ssh_ports
  detect_ssh_auth
  detect_client_ip
  resolve_server_ip
  info "共 3 项设置，直接回车使用默认值；确认配置摘要前不修改系统"

  collect_firewall
  collect_ssh_port
  collect_ssh_login
  print_plan
  confirm_plan

  start_logging
  install_packages
  setup_firewall
  setup_ssh_port
  setup_fail2ban
  setup_key_login
  cleanup_old_port_rule
  setup_time_sync
  print_summary
}

trap 'on_error "$LINENO" "$BASH_COMMAND"' ERR
trap on_interrupt INT TERM
trap on_hangup HUP PIPE
trap on_exit EXIT

if [[ "${DEPLOY_LIB:-0}" != 1 ]]; then
  require_root_tty
  security_flow
fi
