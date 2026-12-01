#!/bin/bash
# sb (sing-box edition) - multi-protocol manager
# - VLESS Vision REALITY (TCP)
# - Shadowsocks 2022
# - Safe config check + rollback
# - Script self-update (GitHub raw)

RED='\033[31m'
GREEN='\033[32m'
YELLOW='\033[33m'
BLUE='\033[36m'
TITLE='\033[1;36m'
PLAIN='\033[0m'

SCRIPT_VERSION="1.2.0"
SHORTCUT_NAME="sb"
INSTALL_PATH="/usr/local/bin/${SHORTCUT_NAME}"

# ✅ your GitHub raw
SCRIPT_URL="https://raw.githubusercontent.com/white-u/vps_script/main/sb.sh"

SB_BIN="/usr/local/bin/sing-box"
SB_CONF_DIR="/usr/local/etc/sing-box"
SB_CONF_FILE="${SB_CONF_DIR}/config.json"
SYSTEMD_FILE="/etc/systemd/system/sing-box.service"
OPENRC_FILE="/etc/init.d/sing-box"
OPENRC_LOG_FILE="/var/log/sing-box.log"
WORK_DIR="/var/lib/sing-box"

# ✅ store metadata (pbk etc.) OUTSIDE sing-box config to avoid schema/strict parsing issues
META_FILE="${SB_CONF_DIR}/nodes_meta.json"
SB_LOCK_FILE="/run/sing-box-manager.lock"

# Optional sing-box target version (without v prefix), e.g. "1.14.0"; config checks still apply.
PINNED_SB_VERSION=""
LOCAL_SB_VERSION="1.14.7"
SS2022_METHOD="2022-blake3-aes-128-gcm"
SS2022_KEY_BYTES=16

SNI_LIST=(
  "addons.mozilla.org"
  "www.microsoft.com"
  "www.amazon.com"
  "swdist.apple.com"
  "updates.cdn-apple.com"
)

_CLEANUP_FILES=()
_SB_TX_DIR=""
_SB_TX_ACTIVE=false
_SB_TX_FILES=()

cleanup() {
  local f
  for f in "${_CLEANUP_FILES[@]+"${_CLEANUP_FILES[@]}"}"; do
    [[ "$_SB_TX_ACTIVE" == true && "$f" == "$_SB_TX_DIR" ]] && continue
    rm -rf -- "$f" 2>/dev/null
  done
}

interrupt_sb() {
  trap '' INT TERM HUP
  sb_warn "sing-box 操作已中断。"
  if [[ "$_SB_TX_ACTIVE" == true ]]; then
    rollback_sb_transaction || true
  fi
  exit "$1"
}

set_sb_signal_traps() {
  trap 'interrupt_sb 130' INT
  trap 'interrupt_sb 143' TERM
  trap 'interrupt_sb 129' HUP
}

trap cleanup EXIT
set_sb_signal_traps

strip_cr() { printf '%s\n' "${1//$'\r'/}"; }

sb_diagnostic() {
  local color=$1 label=$2
  shift 2
  [[ -t 2 ]] || color=''
  printf '%b%s%b%s\n' "$color" "$label" "${color:+$PLAIN}" "$*" >&2
}
sb_error() { sb_diagnostic "$RED" '错误：' "$@"; }
sb_warn() { sb_diagnostic "$YELLOW" '警告：' "$@"; }
sb_success() { printf '%b完成：%b%s\n' "$GREEN" "$PLAIN" "$*"; }
sb_confirm() {
  local answer
  read -rp "$1 [y/N] " answer && [[ $(strip_cr "$answer") == [yY] ]]
}

fresh_script_url() {
  printf '%s?t=%s-%s' "$SCRIPT_URL" "$(date +%s)" "$$"
}

validate_script_candidate() {
  local file=$1
  local version
  [[ -s "$file" ]] || return 1
  head -n 1 "$file" | grep -qx '#!/bin/bash' || return 1
  grep -q '^SCRIPT_VERSION="' "$file" || return 1
  version=$(grep '^SCRIPT_VERSION=' "$file" | head -1 | cut -d'"' -f2)
  [[ "$version" =~ ^[0-9]+([.][0-9]+)*$ ]] || return 1
  bash -n "$file"
}

version_is_older() {
  local candidate=$1 current=$2 i candidate_part current_part
  local IFS=.
  local -a candidate_parts current_parts
  read -ra candidate_parts <<< "$candidate"
  read -ra current_parts <<< "$current"
  for ((i=0; i<${#candidate_parts[@]} || i<${#current_parts[@]}; i++)); do
    candidate_part=${candidate_parts[i]:-0}; current_part=${current_parts[i]:-0}
    ((10#$candidate_part < 10#$current_part)) && return 0
    ((10#$candidate_part > 10#$current_part)) && return 1
  done
  return 1
}

run_menu_action() {
  local label=$1
  shift
  local rc=0
  "$@" || rc=$?
  if [[ $rc -ne 0 ]]; then
    sb_error "${label}未完成（退出码 ${rc}）。"
  fi
  return 0
}

pause_to_menu() {
  echo
  read -rp '按回车返回… ' || return 0
}

with_sb_lock() {
  {
    flock -n 9 || { sb_error "无法取得 sing-box 管理锁，请稍后重试。"; return 1; }
    "$@"
  } 9>> "$SB_LOCK_FILE"
}

check_root() {
  [[ $EUID -ne 0 ]] && { sb_error "此操作需要 root 权限。"; exit 1; }
}

detect_pkg_mgr() {
  if command -v apt-get >/dev/null 2>&1; then echo "apt"; return; fi
  if command -v yum >/dev/null 2>&1; then echo "yum"; return; fi
  if command -v dnf >/dev/null 2>&1; then echo "dnf"; return; fi
  if command -v apk >/dev/null 2>&1; then echo "apk"; return; fi
  echo "unknown"
}

check_deps() {
  local pm d
  pm=$(detect_pkg_mgr)
  local deps=(tar jq openssl qrencode ss flock)
  local -a network_packages=()
  if [[ ${VT_SB_OFFLINE:-false} != true ]]; then
    deps+=(curl)
    network_packages=(curl ca-certificates)
  fi
  if [[ "$pm" == "apk" ]]; then
    deps+=("bash" "rc-service" "rc-update" "pgrep")
  fi
  local missing=()
  for d in "${deps[@]}"; do
    command -v "$d" >/dev/null 2>&1 || missing+=("$d")
  done

  if [[ ${VT_SB_OFFLINE:-false} != true &&
        ! -s /etc/ssl/certs/ca-certificates.crt && ! -s /etc/pki/tls/certs/ca-bundle.crt ]]; then
    missing+=(ca-certificates)
  fi
  if [[ ${#missing[@]} -eq 0 ]]; then return; fi

  printf '正在安装缺少的依赖：%s\n' "${missing[*]}"
  case "$pm" in
    apt)
      if ! apt-get update -y; then
        sb_warn "部分 APT 软件源刷新失败；将使用现有索引继续安装依赖。请检查上方报错的软件源。"
      fi
      apt-get install -y "${network_packages[@]}" tar jq openssl qrencode iproute2 util-linux || true
      ;;
    yum)
      yum install -y "${network_packages[@]}" tar jq openssl qrencode iproute util-linux
      ;;
    dnf)
      dnf install -y "${network_packages[@]}" tar jq openssl qrencode iproute util-linux
      ;;
    apk)
      apk add --no-cache bash "${network_packages[@]}" tar jq openssl iproute2 openrc procps flock || true
      if ! apk add --no-cache libqrencode-tools; then
        sb_warn "qrencode 安装失败，节点仍可使用，但不显示二维码。请确认 Alpine community 仓库已启用。"
      fi
      ;;
    *)
      sb_error "无法识别包管理器，请手动安装所缺依赖。"
      ;;
  esac

  local hard=(tar jq openssl ss flock)
  if [[ ${VT_SB_OFFLINE:-false} != true ]]; then hard+=(curl); fi
  if [[ "$pm" == "apk" ]]; then
    hard+=("bash" "rc-service" "rc-update" "pgrep")
  fi
  local failed=()
  for d in "${hard[@]}"; do command -v "$d" >/dev/null 2>&1 || failed+=("$d"); done
  if [[ ${VT_SB_OFFLINE:-false} != true &&
        ! -s /etc/ssl/certs/ca-certificates.crt && ! -s /etc/pki/tls/certs/ca-bundle.crt ]]; then
    failed+=(ca-certificates)
  fi
  if [[ ${#failed[@]} -gt 0 ]]; then
    sb_error "依赖安装失败: ${failed[*]}，请手动安装后重试。"
    exit 1
  fi
}

detect_service_manager() {
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    echo "systemd"
  elif command -v rc-service >/dev/null 2>&1 && command -v rc-update >/dev/null 2>&1; then
    echo "openrc"
  else
    echo "unknown"
  fi
}

require_service_manager() {
  local manager
  manager=$(detect_service_manager)
  if [[ "$manager" == "unknown" ]]; then
    sb_error "未检测到可用的 systemd 或 OpenRC，无法管理 sing-box 服务。"
    return 1
  fi
}

service_is_active() {
  case "$(detect_service_manager)" in
    systemd) systemctl is-active --quiet sing-box 2>/dev/null ;;
    openrc)
      rc-service sing-box status >/dev/null 2>&1 || return 1
      # OpenRC 的 started 可能仅表示监督进程存活，核心已退出并等待重启。
      local supervisor_pid
      read -r supervisor_pid 2>/dev/null < /run/sing-box.pid || return 1
      [[ "$supervisor_pid" =~ ^[1-9][0-9]*$ ]] || return 1
      pgrep -P "$supervisor_pid" -f -x "$SB_BIN run -c $SB_CONF_FILE" >/dev/null 2>&1
      ;;
    *)       return 1 ;;
  esac
}

service_restart() (
  # OpenRC supervision must not inherit the manager lock.
  exec 9>&-
  case "$(detect_service_manager)" in
    systemd) systemctl restart sing-box ;;
    openrc)  rc-service sing-box restart ;;
    *) return 1 ;;
  esac
)

service_stop() {
  case "$(detect_service_manager)" in
    systemd)
      systemctl stop sing-box && return 0
      # 首次安装失败后可能只有配置；仅容许明确不存在且未运行的服务。
      local state
      state=$(systemctl show sing-box -p LoadState -p ActiveState 2>/dev/null) || return 1
      [[ "$state" == *"LoadState=not-found"* && "$state" == *"ActiveState=inactive"* ]]
      ;;
    openrc)
      [[ ! -e "$OPENRC_FILE" && ! -e /run/sing-box.pid ]] && return 0
      rc-service sing-box stop
      ;;
    *)       return 1 ;;
  esac
}

service_disable() {
  case "$(detect_service_manager)" in
    systemd) systemctl disable sing-box >/dev/null 2>&1 ;;
    openrc)
      # 已禁用自启也算完成，允许用户手动禁用后卸载或在清理失败后重试。
      if [[ -e /etc/runlevels/default/sing-box || -L /etc/runlevels/default/sing-box ]]; then
        rc-update del sing-box default >/dev/null 2>&1
      fi
      ;;
    *)       return 1 ;;
  esac
}

remove_service_definition() {
  local manager
  manager=$(detect_service_manager)
  if [[ -e "$SYSTEMD_FILE" || -e "$OPENRC_FILE" || "$manager" == openrc ]]; then
    service_disable || return 1
  fi
  rm -f "$SYSTEMD_FILE" "$OPENRC_FILE" /run/sing-box.pid || return 1
  if [[ "$manager" == "systemd" ]]; then
    systemctl daemon-reload >/dev/null 2>&1 || return 1
  fi
}

service_log_hint() {
  if [[ "$(detect_service_manager)" == "openrc" ]]; then
    echo "tail -n 30 $OPENRC_LOG_FILE"
  else
    echo "journalctl -u sing-box -n 30 --no-pager"
  fi
}

map_arch_sb() {
  case $(uname -m) in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64|armv8*) echo "arm64" ;;
    *) sb_error "不支持的架构: $(uname -m)"; exit 1 ;;
  esac
}

is_musl_system() {
  [[ -f /etc/alpine-release ]] && return 0
  ldd --version 2>&1 | grep -qi 'musl'
}

get_release_asset_name() {
  local version=$1 arch=$2 libc_suffix=""
  is_musl_system && libc_suffix="-musl"
  echo "sing-box-${version}-linux-${arch}${libc_suffix}.tar.gz"
}

network_mode_for_type() {
  case "$1:${2:-}" in
    vless:*|shadowsocks:tcp) echo tcp ;;
    shadowsocks:udp) echo udp ;;
    *) echo both ;;
  esac
}

get_sb_ver_from_bin() {
  local bin=$1
  local ver
  [[ -x "$bin" ]] || return 1
  ver=$("$bin" version 2>/dev/null | sed -nE 's/^sing-box version v?([^[:space:]]+).*/\1/p' | head -1)
  [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] || return 1
  echo "$ver"
}

get_current_sb_ver() {
  [[ -x "$SB_BIN" ]] || { echo "none"; return; }
  get_sb_ver_from_bin "$SB_BIN" || echo "unknown"
}

get_latest_sb_tag() {
  local tag=""
  tag=$(curl -sL --max-time 8 "https://api.github.com/repos/SagerNet/sing-box/releases/latest" | jq -r .tag_name 2>/dev/null)
  if [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "$tag"
    return 0
  fi

  local final
  final=$(curl -sI --max-time 8 -o /dev/null -w "%{url_effective}" "https://github.com/SagerNet/sing-box/releases/latest")
  tag="${final##*/}"
  if [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "$tag"
    return 0
  fi
  return 1
}

get_release_asset_digest() {
  local tag=$1 asset_name=$2 digest
  digest=$(curl -fsSL --max-time 10 "https://api.github.com/repos/SagerNet/sing-box/releases/tags/${tag}" |
    jq -r --arg name "$asset_name" '.assets[]? | select(.name == $name) | .digest // empty' 2>/dev/null) || return 1
  digest=${digest#sha256:}
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || return 1
  echo "$digest"
}

local_release_asset_digest() {
  # SHA-256 from the immutable upstream release. Keyed by the exact archive name.
  case "$1" in
    sing-box-1.14.7-linux-amd64.tar.gz) echo f75e976ec0159c7d4734708d66247303a3f5c923614aa37c5764bfd82e57b97a ;;
    sing-box-1.14.7-linux-arm64.tar.gz) echo 281d1ac13395622b14c79db146403fdae6d16b1eb7ac421dfbc29e55a6e0d54a ;;
    sing-box-1.14.7-linux-amd64-musl.tar.gz) echo eeefe94753321ecf679d5f12e5e7c287889304be50a7185b975a55a6e900fc39 ;;
    sing-box-1.14.7-linux-arm64-musl.tar.gz) echo bac1ea2997b5483704d851bc734a88bad97843c026f3458b6440b064ecc2594f ;;
    *) return 1 ;;
  esac
}

init_meta_if_missing() {
  mkdir -p "$SB_CONF_DIR" "$WORK_DIR" || return 1
  if [[ ! -f "$META_FILE" ]] || [[ ! -s "$META_FILE" ]]; then
    echo '{}' > "$META_FILE" || return 1
    chmod 600 "$META_FILE" || return 1
  fi
}

# Resolve domains, reject private targets, then apply final routing actions.
ensure_private_reject_rule() {
  local json_file=$1
  local stage="${json_file}.guard"
  if jq '
    (.route.rules // []) as $rules |
    ($rules | map(select(.action? == "resolve" and (keys == ["action"]))) | first
      // {"action": "resolve"}) as $resolver |
    ($rules | map(select(
      .ip_is_private? == true and .action? == "reject" and
      (keys == ["action", "ip_is_private"])
    )) | first
      // {"ip_is_private": true, "action": "reject"}) as $guard |
    .route.rules = ([$resolver, $guard] +
      ($rules | map(select(
        ((.action? == "resolve" and (keys == ["action"])) or
         (.ip_is_private? == true and .action? == "reject" and
          (keys == ["action", "ip_is_private"]))) | not
      ))))
  ' "$json_file" > "$stage" && mv "$stage" "$json_file"; then
    return
  fi
  rm -f "$stage"
  return 1
}

init_config_if_missing() {
  mkdir -p "$SB_CONF_DIR" "$WORK_DIR" || return 1
  if [[ ! -f "$SB_CONF_FILE" ]] || [[ ! -s "$SB_CONF_FILE" ]]; then
    cat > "$SB_CONF_FILE" <<EOF
{
  "log": { "level": "warn", "timestamp": true },
  "inbounds": [],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ],
  "route": {
    "final": "direct",
    "rules": [
      { "action": "resolve" },
      { "ip_is_private": true, "action": "reject" }
    ]
  }
}
EOF
    chmod 640 "$SB_CONF_FILE" || return 1
  fi
}

write_systemd_service() {
  local tmp_service
  tmp_service=$(mktemp "${SYSTEMD_FILE}.new.XXXXXX") || {
    sb_error "无法创建 systemd 服务临时文件。"
    return 1
  }
  _CLEANUP_FILES+=("$tmp_service")
  cat > "$tmp_service" <<EOF
[Unit]
Description=sing-box Service
Documentation=https://sing-box.sagernet.org
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
User=root
WorkingDirectory=$WORK_DIR
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=$SB_BIN run -c $SB_CONF_FILE
Restart=on-failure
RestartSec=10
LimitNOFILE=51200

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "$tmp_service" || return 1
  mv -f "$tmp_service" "$SYSTEMD_FILE" || return 1
  if ! systemctl daemon-reload; then
    sb_error "systemd 配置重载失败。"
    return 1
  fi
  # 已启用的服务保留原目标链接，避免更新单元后额外创建自启入口。
  if [[ "$_SB_TX_ACTIVE" == true && "$_SB_TX_BOOT" =~ ^enabled(-runtime)?$ ]]; then
    return 0
  fi
  if ! systemctl enable sing-box >/dev/null 2>&1; then
    sb_error "sing-box 开机启动设置失败。"
    return 1
  fi
}

write_openrc_service() {
  local tmp_service
  tmp_service=$(mktemp "${OPENRC_FILE}.new.XXXXXX") || {
    sb_error "无法创建 OpenRC 服务临时文件。"
    return 1
  }
  _CLEANUP_FILES+=("$tmp_service")
  cat > "$tmp_service" <<EOF
#!/sbin/openrc-run

name="sing-box"
description="sing-box Service"
supervisor="supervise-daemon"
command="$SB_BIN"
command_args="run -c $SB_CONF_FILE"
directory="$WORK_DIR"
pidfile="/run/sing-box.pid"
output_log="$OPENRC_LOG_FILE"
error_log="$OPENRC_LOG_FILE"
respawn_delay=10
respawn_max=0
retry="TERM/10/KILL/5"
stopgroup=true
no_new_privs=true
umask=027

depend() {
  need net
}

start_pre() {
  checkpath --directory --mode 0755 "$WORK_DIR"
  ulimit -n 51200
  "$SB_BIN" check -c "$SB_CONF_FILE"
}
EOF
  chmod 755 "$tmp_service" || return 1
  mv -f "$tmp_service" "$OPENRC_FILE" || return 1
  if ! rc-update add sing-box default >/dev/null 2>&1; then
    sb_error "sing-box OpenRC 开机启动设置失败。"
    return 1
  fi
}

write_service() {
  case "$(detect_service_manager)" in
    systemd) write_systemd_service ;;
    openrc)  write_openrc_service ;;
    *)
      sb_error "未检测到可用的 systemd 或 OpenRC。"
      return 1
      ;;
  esac
}

atomic_replace_file() {
  local source=$1 destination=$2 mode=$3
  local stage
  stage=$(mktemp "${destination}.new.XXXXXX") || return 1
  _CLEANUP_FILES+=("$stage")
  cp "$source" "$stage" || return 1
  chmod "$mode" "$stage" || return 1
  mv -f "$stage" "$destination"
}

begin_sb_transaction() {
  local kind=$1 state path i
  _SB_TX_FILES=("$SB_CONF_FILE")
  case "$kind" in
    metadata) _SB_TX_FILES=("$META_FILE") ;;
    node) _SB_TX_FILES+=("$META_FILE") ;;
  esac
  _SB_TX_MANAGER=""
  _SB_TX_UNIT=""
  _SB_TX_BOOT=""
  _SB_TX_RUNNING=false
  if [[ "$kind" != file && "$kind" != metadata ]]; then
    _SB_TX_MANAGER=$(detect_service_manager)
    case "$_SB_TX_MANAGER" in
      systemd)
        state=$(systemctl show sing-box -p LoadState -p ActiveState) || return 1
        case $'\n'"$state"$'\n' in
          *$'\nActiveState=active\n'*) _SB_TX_RUNNING=true ;;
          *$'\nActiveState=inactive\n'*|*$'\nActiveState=failed\n'*) ;;
          *) sb_error "无法确认 sing-box 原运行状态，请在服务稳定后重试。"; return 1 ;;
        esac
        if [[ "$kind" == core ]]; then
          _SB_TX_UNIT=$SYSTEMD_FILE
          if [[ "$state" == *LoadState=not-found* ]]; then
            _SB_TX_BOOT=disabled
          else
            _SB_TX_BOOT=$(systemctl is-enabled sing-box 2>/dev/null)
            case "$_SB_TX_BOOT" in
              enabled|enabled-runtime|disabled|static) ;;
              *) sb_error "无法保留 sing-box 原开机启动状态，已停止安装。"; return 1 ;;
            esac
          fi
        fi ;;
      openrc)
        # 即使核心正在等待重试，原本已启动的 supervisor 也必须恢复。
        rc-service sing-box status >/dev/null 2>&1 && _SB_TX_RUNNING=true
        if [[ "$kind" == core ]]; then
          _SB_TX_UNIT=$OPENRC_FILE
          _SB_TX_BOOT=disabled
          if [[ -e /etc/runlevels/default/sing-box || -L /etc/runlevels/default/sing-box ]]; then
            _SB_TX_BOOT=enabled
          fi
        fi ;;
      *) sb_error "未检测到可用的服务管理器，无法保存原运行状态。"; return 1 ;;
    esac
  fi
  if [[ "$kind" == core ]]; then
    _SB_TX_FILES+=("$SB_BIN" "$_SB_TX_UNIT")
    # 只有独立的在线安装会替换已有快捷命令。
    if [[ ${VT_SB_FROM_TOOLBOX:-} != 1 && ${VT_SB_OFFLINE:-false} != true ]]; then
      _SB_TX_FILES+=("$INSTALL_PATH")
    fi
  fi
  _SB_TX_DIR=$(mktemp -d "${SB_CONF_DIR}/.sb-recovery.XXXXXX") || return 1
  _CLEANUP_FILES+=("$_SB_TX_DIR")
  for i in "${!_SB_TX_FILES[@]}"; do
    path=${_SB_TX_FILES[i]}
    printf '%s\t%s\n' "$i" "$path" >> "$_SB_TX_DIR/paths.tsv" || return 1
    if [[ -e "$path" || -L "$path" ]]; then
      if [[ -d "$path" ]] || ! cp -a -- "$path" "$_SB_TX_DIR/$i"; then
        sb_error "无法备份 ${path}，原文件保持不变。"
        return 1
      fi
    fi
  done
  _SB_TX_ACTIVE=true
}

rollback_sb_transaction() {
  local i path saved stage failed=false
  echo "正在恢复 sing-box 原文件和服务状态..." >&2
  if [[ -n "$_SB_TX_MANAGER" ]] && ! service_stop; then
    sb_error "无法停止 sing-box，备份位于 ${_SB_TX_DIR}。请检查 $(service_log_hint)。"
    return 1
  fi
  if [[ -n "$_SB_TX_UNIT" && ! "$_SB_TX_BOOT" =~ ^enabled(-runtime)?$ ]] \
      && [[ -e "$_SB_TX_UNIT" || -L "$_SB_TX_UNIT" ]]; then
    service_disable || failed=true
  fi
  for i in "${!_SB_TX_FILES[@]}"; do
    path=${_SB_TX_FILES[i]}
    saved="$_SB_TX_DIR/$i"
    if [[ -e "$saved" || -L "$saved" ]]; then
      if [[ -d "$path" ]] || ! stage=$(mktemp -d "${path}.restore.XXXXXX"); then
        failed=true
        continue
      fi
      if ! cp -a -- "$saved" "$stage/original" || ! mv -f -- "$stage/original" "$path"; then
        failed=true
      fi
      rm -rf -- "$stage"
    else
      rm -f -- "$path" || failed=true
    fi
  done
  if [[ -n "$_SB_TX_UNIT" && "$_SB_TX_MANAGER" == systemd ]]; then
    systemctl daemon-reload || failed=true
  fi
  if [[ "$failed" == false && "$_SB_TX_RUNNING" == true ]]; then
    # 候选服务触发 systemd 启动限流时，先解除限制再恢复原运行状态。
    if [[ "$_SB_TX_MANAGER" == systemd &&
          $(systemctl show --property=Result --value sing-box 2>/dev/null) == start-limit-hit ]] &&
        ! systemctl reset-failed sing-box; then
      failed=true
    else
      restart_singbox_checked || failed=true
    fi
  fi
  if [[ "$failed" == true ]]; then
    sb_error "sing-box 回滚未完成，备份位于 ${_SB_TX_DIR}。请检查 $(service_log_hint)。"
    return 1
  fi
  _SB_TX_ACTIVE=false
  rm -rf -- "$_SB_TX_DIR"
  echo "已恢复 sing-box 原文件和服务状态。" >&2
  return 0
}

run_sb_transaction() {
  local kind=$1
  shift
  # 核心升级中的配置迁移复用外层备份，任一步骤失败都由外层恢复。
  if [[ "$_SB_TX_ACTIVE" == true ]]; then
    "$@"
    return $?
  fi
  begin_sb_transaction "$kind" || return 1
  if "$@"; then
    _SB_TX_ACTIVE=false
    rm -rf -- "$_SB_TX_DIR"
    return 0
  fi
  trap '' INT TERM HUP
  rollback_sb_transaction || exit 1
  set_sb_signal_traps
  return 1
}

read_service_logs() {
  if [[ "$(detect_service_manager)" == "openrc" ]]; then
    if [[ -s "$OPENRC_LOG_FILE" ]]; then
      tail -30 "$OPENRC_LOG_FILE"
    else
      rc-service sing-box status 2>&1 || true
      sb_warn "尚无服务日志（$OPENRC_LOG_FILE）。"
    fi
  else
    journalctl -u sing-box --no-pager -n 30
  fi
}

show_service_logs() {
  if [[ -z "$PLAIN" ]]; then
    (
      set -o pipefail
      read_service_logs | LC_ALL=C sed -E $'s/\033\\[[0-?]*[ -/]*[@-~]//g'
    )
  else
    read_service_logs
  fi
}

show_status_and_logs() {
  sb_heading '状态与日志'
  if [[ ! -x "$SB_BIN" ]]; then
    sb_warn '尚未安装 sing-box，请先在「组件维护」安装。'
    return 0
  fi

  local ver out rc=0
  ver=$(get_current_sb_ver)
  printf '核心版本：%s\n' "$ver"
  if service_is_active; then
    printf '服务状态：%b运行中%b\n' "$GREEN" "$PLAIN"
  else
    printf '服务状态：%b已停止或启动异常%b\n' "$YELLOW" "$PLAIN"
  fi

  echo
  sb_heading '配置检查'
  if [[ ! -s "$SB_CONF_FILE" ]]; then
    sb_error "配置文件不存在或为空，无法检查。"
    rc=1
  elif out=$("$SB_BIN" check -c "$SB_CONF_FILE" 2>&1); then
    [[ -z "$out" ]] || printf '%s\n' "$out"
    sb_success '配置检查通过。'
  else
    sb_error "配置检查失败。"
    printf '%s\n' "$out" >&2
    rc=1
  fi

  echo
  sb_heading '最近日志'
  if ! show_service_logs; then
    sb_error "服务日志读取失败，请检查上方报错。"
    rc=1
  fi
  return "$rc"
}

restart_singbox_checked() {
  if ! service_restart; then
    sb_error "sing-box 重启命令失败。"
    show_service_logs
    return 1
  fi
  sleep 1
  if ! service_is_active; then
    sb_error "sing-box 重启后未处于运行状态。"
    show_service_logs
    return 1
  fi
  return 0
}

# 保留安全路由补全与历史出口清理；符合当前要求时不改写配置。
migrate_config_if_needed() {
  [[ -x "$SB_BIN" && -s "$SB_CONF_FILE" ]] || return 0
  local needs_guard=0 has_removed_exit=0
  if ! jq -e '
    (.route.rules[0] | .action? == "resolve" and (keys == ["action"])) and
    (.route.rules[1] | .ip_is_private? == true and .action? == "reject" and
      (keys == ["action", "ip_is_private"]))
  ' "$SB_CONF_FILE" >/dev/null 2>&1; then
    needs_guard=1
  fi
  if jq -e '
    any(.inbounds[]?; ((.tag // "") | startswith("relay_"))) or
    any(.outbounds[]?; .tag == "chain_proxy") or
    any(.route.rules[]?; .outbound? == "chain_proxy")
  ' "$SB_CONF_FILE" >/dev/null 2>&1; then
    has_removed_exit=1
  fi
  [[ "$needs_guard" -eq 0 && "$has_removed_exit" -eq 0 ]] && return 0

  local tmp stage
  tmp=$(mktemp /tmp/sb_cfg.json.XXXXXX) || return 1
  _CLEANUP_FILES+=("$tmp")
  cp "$SB_CONF_FILE" "$tmp" || return 1
  if [[ "$has_removed_exit" -eq 1 ]]; then
    stage="${tmp}.legacy"
    _CLEANUP_FILES+=("$stage")
    if ! jq '
      .inbounds = [.inbounds[]? | select(((.tag // "") | startswith("relay_")) | not)] |
      .outbounds = [.outbounds[]? | select(.tag != "chain_proxy")] |
      .route.rules = [.route.rules[]? | select(.outbound? != "chain_proxy")]
    ' "$tmp" > "$stage" || ! mv "$stage" "$tmp"; then
      sb_error "旧跨机出口配置清理失败，原配置未改动。"
      return 1
    fi
  fi
  ensure_private_reject_rule "$tmp" || return 1
  if [[ "$has_removed_exit" -eq 1 ]]; then
    printf '正在清理旧版跨机出口及关联路由…\n'
  else
    printf '正在更新旧版安全路由…\n'
  fi
  if service_is_active; then
    if safe_save_config "$tmp"; then
      [[ "$has_removed_exit" -eq 1 ]] && sb_success '旧版跨机出口已清理。'
      return 0
    fi
    return 1
  fi

  local out
  out=$("$SB_BIN" check -c "$tmp" 2>&1) || {
    sb_error "配置迁移校验失败，原配置未改动。"
    printf '%s\n' "$out" | tail -12 >&2
    return 1
  }
  run_sb_transaction file atomic_replace_file "$tmp" "$SB_CONF_FILE" 640 || return 1
  if [[ "$has_removed_exit" -eq 1 ]]; then
    sb_success '已在服务停止状态下清理旧版跨机出口。'
  else
    sb_success '已在服务停止状态下更新安全路由。'
  fi
}

safe_save_config() {
  local tmp_json=$1 tmp_meta=${2:-} kind=config
  [[ -z "$tmp_meta" ]] || kind=node

  if ! jq . "$tmp_json" >/dev/null 2>&1; then
    sb_error "JSON 语法校验失败，未保存。"
    return 1
  fi

  if [[ -x "$SB_BIN" ]]; then
    local out
    out=$("$SB_BIN" check -c "$tmp_json" 2>&1)
    if [[ $? -ne 0 ]]; then
      sb_error "sing-box 配置校验失败，未保存。"
      printf '%s\n' "$out" | tail -12 >&2
      return 1
    fi
  fi

  if run_sb_transaction "$kind" apply_sb_config "$tmp_json" "$tmp_meta"; then
    sb_success '配置已应用，服务已重启。'
    return 0
  fi
  return 1
}

apply_sb_config() {
  if ! atomic_replace_file "$1" "$SB_CONF_FILE" 640; then
    sb_error "配置文件原子替换失败。"
    return 1
  fi
  if [[ -n ${2:-} ]] && ! atomic_replace_file "$2" "$META_FILE" 600; then
    sb_error "节点元数据保存失败。"
    return 1
  fi
  restart_singbox_checked
}

install_shortcut_cmd() {
  [[ ${VT_SB_FROM_TOOLBOX:-} != 1 ]] || return 0
  if [[ "$(realpath "$0" 2>/dev/null)" == "$INSTALL_PATH" ]]; then return; fi
  if [[ ${VT_SB_OFFLINE:-false} == true && ( -e "$INSTALL_PATH" || -L "$INSTALL_PATH" ) ]]; then
    return 0
  fi
  local tmp_script remote_ver
  tmp_script=$(mktemp "${INSTALL_PATH}.install.XXXXXX") || {
    sb_error "无法创建快捷命令安装临时文件。"
    return 1
  }
  _CLEANUP_FILES+=("$tmp_script")
  if [[ ${VT_SB_OFFLINE:-false} != true ]] &&
      curl -fL --progress-bar -o "$tmp_script" --connect-timeout 8 --max-time 20 "$(fresh_script_url)" \
      && validate_script_candidate "$tmp_script"; then
    remote_ver=$(grep '^SCRIPT_VERSION=' "$tmp_script" | head -1 | cut -d'"' -f2)
    if ! version_is_older "$remote_ver" "$SCRIPT_VERSION"; then
      if ! chmod 755 "$tmp_script" || ! mv -f "$tmp_script" "$INSTALL_PATH"; then
        sb_error "快捷命令安装失败，现有文件未被覆盖。"
        return 1
      fi
      sb_success "已安装快捷命令 $SHORTCUT_NAME（$INSTALL_PATH）。"
      return 0
    fi
    sb_warn "远端脚本 v${remote_ver} 低于当前 v${SCRIPT_VERSION}，改用当前脚本安装。"
  fi
  if [[ -f "$0" ]] && validate_script_candidate "$0"; then
    if ! cp "$0" "$tmp_script" || ! chmod 755 "$tmp_script"; then
      sb_error "快捷命令本地安装失败，现有文件未被覆盖。"
      return 1
    fi
    if [[ ${VT_SB_OFFLINE:-false} == true ]]; then
      ln -T -- "$tmp_script" "$INSTALL_PATH" || {
        [[ -e "$INSTALL_PATH" || -L "$INSTALL_PATH" ]] && return 0
        sb_error "快捷命令本地安装失败，现有文件未被覆盖。"
        return 1
      }
    elif ! mv -f "$tmp_script" "$INSTALL_PATH"; then
      sb_error "快捷命令本地安装失败，现有文件未被覆盖。"
      return 1
    fi
    sb_success '已从当前脚本安装快捷命令。'
  else
    sb_error "快捷命令安装失败，现有文件未被覆盖。"
    return 1
  fi
}

install_singbox() {
  sb_heading '安装或更新核心'

  local arch
  arch=$(map_arch_sb) || return 1

  local offline=${VT_SB_OFFLINE:-false} latest_tag="" latest_ver=""

  if [[ "$offline" == true ]]; then
    latest_ver=$LOCAL_SB_VERSION
  elif [[ -n "$PINNED_SB_VERSION" ]]; then
    if ! [[ "$PINNED_SB_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      sb_error "固定版本格式无效（${PINNED_SB_VERSION}）。"
      return 1
    fi
    latest_ver="$PINNED_SB_VERSION"
    latest_tag="v${PINNED_SB_VERSION}"
    printf '使用固定版本：%s\n' "$latest_tag"
  else
    latest_tag=$(get_latest_sb_tag) || true
    if [[ -z "$latest_tag" ]]; then
      sb_error "无法获取 sing-box 最新版本（API/重定向都失败）。"
      sb_warn '可设置 PINNED_SB_VERSION 指定版本后重试。'
      return 1
    fi
    latest_ver="${latest_tag#v}"
  fi

  local curr_ver
  curr_ver=$(get_current_sb_ver)

  local current_release="$curr_ver"
  if [[ "$offline" == true && "$curr_ver" =~ ^([0-9]+\.[0-9]+\.[0-9]+) ]]; then
    current_release=${BASH_REMATCH[1]}
  fi
  if [[ ( "$offline" == true || -z "$PINNED_SB_VERSION" ) &&
        "$current_release" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] &&
     version_is_older "$latest_ver" "$current_release"; then
    sb_error "拒绝核心降级：安装版本 ${latest_ver} 低于当前 ${curr_ver}。"
    return 1
  fi

  if [[ "$offline" != true && "$curr_ver" == "$latest_ver" ]]; then
    printf '已是目标版本 v%s，正在验证配置和服务。\n' "$curr_ver"
    init_meta_if_missing && init_config_if_missing || return 1
    local current_check
    current_check=$("$SB_BIN" check -c "$SB_CONF_FILE" 2>&1) || {
      sb_error "现有配置无法通过 sing-box ${curr_ver} 校验，已取消重启。"
      printf '%s\n' "$current_check" | tail -20 >&2
      return 1
    }
    run_sb_transaction core apply_sb_core ""
    return $?
  fi

  local asset_name url expected_digest="" actual_digest
  asset_name=$(get_release_asset_name "$latest_ver" "$arch")
  local tmp_tgz tmp_dir
  tmp_tgz=$(mktemp /tmp/sb.tgz.XXXXXX) || return 1
  _CLEANUP_FILES+=("$tmp_tgz")
  tmp_dir=$(mktemp -d /tmp/sb.dir.XXXXXX) || return 1
  _CLEANUP_FILES+=("$tmp_dir")

  if [[ "$offline" == true ]]; then
    local bundle_dir=${VT_SB_BUNDLE_DIR:-} archive
    if [[ -z "$bundle_dir" ]]; then
      bundle_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || return 1
      if [[ ! -e "$bundle_dir/$asset_name" ]]; then bundle_dir=$PWD; fi
    fi
    archive="$bundle_dir/$asset_name"
    if [[ ! -f "$archive" ]]; then
      sb_error "未找到 sing-box 安装包，请将 ${asset_name} 放入本地目录：${bundle_dir}。"
      return 1
    fi
    expected_digest=$(local_release_asset_digest "$asset_name") || {
      sb_error "该 sing-box 安装包缺少预置校验值。"
      return 1
    }
    cp -- "$archive" "$tmp_tgz" || { sb_error "无法读取本地 sing-box 安装包：${archive}。"; return 1; }
    printf '使用本地 sing-box 安装包：%s\n' "$asset_name"
  else
    printf '正在下载 sing-box v%s（%s）…\n' "$latest_ver" "$arch"
    url="https://github.com/SagerNet/sing-box/releases/download/${latest_tag}/${asset_name}"
    if ! download_sb_release "$url" "$tmp_tgz"; then
      # 旧版 sing-box 尚未单列 musl 资产，当时的通用 Linux 构建为静态链接。
      if [[ "$asset_name" == *-musl.tar.gz ]]; then
        asset_name="sing-box-${latest_ver}-linux-${arch}.tar.gz"
        url="https://github.com/SagerNet/sing-box/releases/download/${latest_tag}/${asset_name}"
        sb_warn '该版本缺少独立 musl 安装包，正在尝试通用静态构建。'
        if ! download_sb_release "$url" "$tmp_tgz"; then
          sb_error "下载失败：${url}"
          return 1
        fi
      else
        sb_error "下载失败：${url}"
        return 1
      fi
    fi
    expected_digest=$(get_release_asset_digest "$latest_tag" "$asset_name") || expected_digest=""
  fi

  printf '正在校验安装包…\n'
  if [[ -n "$expected_digest" ]]; then
    actual_digest=$(openssl dgst -sha256 "$tmp_tgz" 2>/dev/null | awk '{print $NF}')
    if [[ "$actual_digest" != "$expected_digest" ]]; then
      sb_error "安装包 SHA-256 校验失败，拒绝安装。"
      return 1
    fi
    sb_success '发行包 SHA-256 校验通过。'
  else
    sb_warn "无法取得 GitHub 发布文件摘要，将继续执行版本和配置校验。"
  fi

  if ! tar -xzf "$tmp_tgz" -C "$tmp_dir"; then
    sb_error "解压失败。"
    return 1
  fi

  local extracted
  extracted=$(find "$tmp_dir" -type f -name "sing-box" | head -1)
  if [[ -z "$extracted" ]]; then
    sb_error "未找到 sing-box 可执行文件。"
    return 1
  fi

  chmod 755 "$extracted" || {
    sb_error "无法设置候选核心的执行权限。"
    return 1
  }

  local candidate_ver
  candidate_ver=$(get_sb_ver_from_bin "$extracted") || {
    sb_error "无法读取候选核心版本，拒绝安装。"
    return 1
  }
  if [[ "$candidate_ver" != "$latest_ver" ]]; then
    sb_error "候选核心版本不匹配: 期望 ${latest_ver}，实际 ${candidate_ver}。"
    return 1
  fi

  init_meta_if_missing && init_config_if_missing || return 1
  local candidate_check
  candidate_check=$("$extracted" check -c "$SB_CONF_FILE" 2>&1) || {
    sb_error "现有配置无法通过 sing-box ${candidate_ver} 校验，已取消替换核心。"
    printf '%s\n' "$candidate_check" | tail -20 >&2
    return 1
  }

  if run_sb_transaction core apply_sb_core "$extracted"; then
    sb_success "sing-box v${latest_ver} 已启动。"
    return 0
  fi
  return 1
}

download_sb_release() {
  curl -fL --progress-bar --connect-timeout 15 --max-time 120 "${1}?t=$(date +%s)" -o "$2"
}

apply_sb_core() {
  if [[ -n "$1" ]] && ! atomic_replace_file "$1" "$SB_BIN" 755; then
    sb_error "核心文件原子替换失败。"
    return 1
  fi
  write_service && restart_singbox_checked && migrate_config_if_needed && install_shortcut_cmd
}

gen_uuid() {
  if [[ -x "$SB_BIN" ]]; then
    "$SB_BIN" generate uuid 2>/dev/null && return
  fi
  if [[ -r /proc/sys/kernel/random/uuid ]]; then cat /proc/sys/kernel/random/uuid; return; fi
  openssl rand -hex 16 | sed -E 's/(.{8})(.{4})(.{4})(.{4})(.{12})/\1-\2-\3-\4-\5/'
}

get_random_port() {
  local port attempt
  for ((attempt=0; attempt<100; attempt++)); do
    port=$(((RANDOM * 32768 + RANDOM) % 55000 + 10000))
    if is_port_available "$port" >/dev/null 2>&1; then echo "$port"; return; fi
  done
  sb_error '未找到可用的随机端口。'
  return 1
}

is_port_available() {
  local port=$1 sockets existing
  if ! [[ "$port" =~ ^[0-9]+$ ]] || [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    sb_warn '端口号无效，请输入 1–65535。'
    return 1
  fi
  sockets=$(ss -H -tuln) || { sb_error '无法检查系统端口。'; return 1; }
  if grep -Eq ":${port}[[:space:]]" <<< "$sockets"; then
    sb_warn "端口 $port 已被系统占用。"
    return 1
  fi
  if [[ -f "$SB_CONF_FILE" ]]; then
    existing=$(jq -r '.inbounds[]?.listen_port // empty' "$SB_CONF_FILE") || return 1
    if echo "$existing" | grep -q "^${port}$"; then
      sb_warn "端口 $port 已在 sing-box 配置中使用。"
      return 1
    fi
  fi
  return 0
}

prompt_node_port() {
  local default_port=$1 label=$2 current_port=${3:-} port
  while true; do
    if ! read -rp "请输入节点端口（${label}${default_port}，0 取消）： " port; then
      return 2
    fi
    port=$(strip_cr "$port")
    [[ -n "$port" ]] || port=$default_port
    if [[ ! "$port" =~ ^[0-9]{1,5}$ ]]; then
      sb_warn '端口号无效，请输入 1–65535。'
      echo "请重新输入端口，或输入 0 取消。" >&2
      continue
    fi
    port=$((10#$port))
    if [[ "$port" == "0" ]]; then
      return 2
    fi
    if [[ "$port" == "$current_port" ]] || is_port_available "$port" >&2; then
      echo "$port"
      return 0
    fi
    echo "请重新输入端口，或输入 0 取消。" >&2
  done
}

validate_reality_target() {
  local target=$1 label
  local LC_ALL=C
  target=$(printf '%s' "$target" | tr '[:upper:]' '[:lower:]')
  # Accept DNS names only, never URLs, ports, IP literals or curl URL syntax.
  if [[ ${#target} -gt 253 || "$target" != *.* || "$target" == *[!a-zA-Z0-9.-]* ||
        "${target##*.}" != *[a-zA-Z]* ]]; then
    echo "请输入完整域名，不要包含协议、端口或路径（国际化域名请使用 Punycode）。" >&2
    return 1
  fi
  local -a labels
  IFS=. read -ra labels <<< "$target"
  for label in "${labels[@]}"; do
    if [[ -z "$label" || ${#label} -gt 63 || "$label" == -* || "$label" == *- ]]; then
      echo "域名标签不能为空、超过 63 字符或以连字符开头/结尾。" >&2
      return 1
    fi
  done
  # read drops a trailing delimiter, so check the final dot separately.
  [[ "$target" != *. ]] || { echo "域名末尾请勿带点。" >&2; return 1; }

  local probe http_version http_code redirect_url redirect_host
  local request_url="https://${target}/" deadline=$((SECONDS + 8)) remaining redirects=0
  # Disable curlrc and environment proxies: REALITY dials the target directly.
  # --http2 can fall back to HTTP/1.1, so inspect the negotiated version below.
  while true; do
    remaining=$((deadline - SECONDS))
    if [[ "$remaining" -le 0 ]]; then
      printf '目标 %s 的验证超过 8 秒总时限。\n' "$target" >&2
      return 1
    fi
    if ! probe=$(curl -q --globoff --proxy '' --noproxy '*' --proto '=https' \
        --tlsv1.3 --tls-max 1.3 --http2 --head \
        --connect-timeout 3 --max-time "$remaining" --silent --show-error --output /dev/null \
        --write-out '%{http_version}\n%{http_code}\n%{redirect_url}' \
        "$request_url" 2>&1); then
      printf '目标 %s 的 TLS 1.3 / HTTP/2 检查失败；请检查网络、证书及 curl 的 TLS 1.3 / HTTP/2 支持：\n%s\n' "$target" "$probe" >&2
      return 1
    fi
    { IFS= read -r http_version; IFS= read -r http_code; IFS= read -r redirect_url || true; } <<< "$probe"
    if [[ "$http_version" != "2" || ! "$http_code" =~ ^[1-5][0-9][0-9]$ ]]; then
      printf '目标 %s 未实际使用 HTTP/2（HTTP 版本: %s，状态码: %s）。\n' "$target" "$http_version" "$http_code" >&2
      return 1
    fi
    [[ "$http_code" == 3?? && -n "$redirect_url" ]] || return 0
    # Follow only same-host HTTPS paths; a later hop must not escape validation.
    redirect_host=${redirect_url#https://}
    redirect_host=${redirect_host%%[/?#]*}
    redirect_host=$(printf '%s' "$redirect_host" | tr '[:upper:]' '[:lower:]')
    if [[ "$redirect_url" != https://* ||
          ( "$redirect_host" != "$target" && "$redirect_host" != "${target}:443" ) ]]; then
      printf '目标 %s 重定向到 %s；请改用最终的 HTTPS 域名并重新验证。\n' "$target" "$redirect_url" >&2
      return 1
    fi
    if [[ "$redirects" -ge 3 ]]; then
      printf '目标 %s 的同域跳转超过 3 次，可能存在重定向循环。\n' "$target" >&2
      return 1
    fi
    redirects=$((redirects + 1))
    request_url=$redirect_url
  done
}

pick_sni() {
  local sni idx target i default_idx=1 manual_target=""
  local manual=$(( ${#SNI_LIST[@]} + 1 ))
  if ! command -v curl >/dev/null 2>&1; then
    sb_error 'Reality 目标验证需要 curl，请从当前软件源安装 curl 和 CA 证书。'
    return 1
  fi
  while true; do
    if [[ ${VT_SB_OFFLINE:-false} == true ]]; then
      if ! read -rp '请输入可达的 Reality 目标域名（TLS 1.3 / HTTP/2，0 返回）： ' target; then
        echo "输入已结束，已取消添加节点，返回主菜单。" >&2
        return 2
      fi
      target=$(strip_cr "$target")
      if [[ "$target" == 0 ]]; then return 2; fi
      if [[ -z "$target" ]]; then
        sb_warn '请输入目标域名，或输入 0 返回。'
        continue
      fi
    else
      sb_heading '选择 Reality 目标' >&2
      i=0
      for sni in "${SNI_LIST[@]}"; do
        i=$((i + 1))
        sb_option "$i" "$sni" >&2
      done
      sb_option "$manual" '手动输入' >&2
      sb_option 0 '取消添加' >&2
      if ! read -rp "请选择编号（默认 ${default_idx}）： " idx; then
        echo "输入已结束，已取消添加节点，返回主菜单。" >&2
        return 2
      fi
      idx=$(strip_cr "$idx")
      [[ -n "$idx" ]] || idx=$default_idx
      if [[ ! "$idx" =~ ^[0-9]+$ || ${#idx} -gt 2 ]]; then
        sb_warn '无效选项，请按菜单输入编号。'
        continue
      fi
      idx=$((10#$idx))
      if [[ "$idx" -eq 0 ]]; then
        echo "已取消添加节点，返回主菜单。" >&2
        return 2
      elif [[ "$idx" -ge 1 && "$idx" -le "${#SNI_LIST[@]}" ]]; then
        target="${SNI_LIST[$((idx-1))]}"
      elif [[ "$idx" -eq "$manual" ]]; then
        if ! read -rp "请输入域名（${manual_target:-如 www.apple.com}，0 返回）： " target; then
          echo "输入已结束，已取消添加节点，返回主菜单。" >&2
          return 2
        fi
        target=$(strip_cr "$target")
        if [[ "$target" == "0" ]]; then
          echo "已返回 Reality 目标选择。" >&2
          continue
        fi
        [[ -n "$target" ]] || target=$manual_target
        manual_target=$target
      else
        sb_warn '无效选项，请按菜单输入编号。'
        continue
      fi
      default_idx=$idx
    fi
    printf '正在验证 Reality 目标：%s\n' "$target" >&2
    if validate_reality_target "$target"; then
      sb_success 'Reality 目标验证通过。' >&2
      echo "$target"
      return 0
    fi
    sb_warn '目标验证失败，请重新选择或输入域名。'
  done
}

gen_reality_keypair() {
  [[ -x "$SB_BIN" ]] || return 1
  "$SB_BIN" generate reality-keypair 2>/dev/null
}

# 标签用于关联路由和元数据。编辑端口后，原端口可用于创建新节点。
new_node_tag() {
  local base=$1 tag=$1 suffix=2 tags
  tags=$(jq -r '.inbounds[]?.tag // empty' "$SB_CONF_FILE") || return 1
  while grep -Fxq -- "$tag" <<< "$tags"; do
    tag="${base}_${suffix}"
    ((suffix+=1))
  done
  printf '%s\n' "$tag"
}

stage_node_metadata() {
  local target=$1 tag=$2 remark=$3 pubkey=${4:-}
  jq -es --arg tag "$tag" --arg remark "$remark" --arg pk "$pubkey" '
    if length != 1 or (.[0] | type) != "object" then error("节点元数据格式无效") else .[0] end |
    if $pk != "" then .[$tag].public_key = $pk else . end |
    if $remark != "" then .[$tag].remark = $remark
    else if has($tag) then del(.[$tag].remark) else . end end
  ' "$META_FILE" > "$target"
}

meta_get_pubkey() {
  local tag=$1
  [[ -f "$META_FILE" ]] || { echo ""; return; }
  jq -r --arg t "$tag" '.[$t].public_key // empty' "$META_FILE" 2>/dev/null
}

meta_get_remark() {
  jq -rs --arg tag "$1" '
    if length != 1 or (.[0] | type) != "object" then error("节点元数据格式无效") else .[0] end |
    (.[$tag] | objects | .remark | strings) // "" | gsub("[[:cntrl:]]"; " ")
  ' "$META_FILE"
}

read_node_remark() {
  local prompt=$1 LC_ALL=C.UTF-8
  while read -rp "$prompt"; do
    REPLY=${REPLY%$'\r'}
    if [[ "$REPLY" == *[[:cntrl:]]* || ${#REPLY} -gt 240 ]]; then
      sb_warn '备注最多 240 字符，请移除控制字符后重试。'
    else
      return 0
    fi
  done
  return 1
}

valid_share_address() {
  local address=$1 part rest count=0
  local -a parts
  if [[ "$address" != *:* ]]; then
    [[ "$address" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    IFS=. read -r -a parts <<< "$address"
    for part in "${parts[@]}"; do
      [[ "$part" == 0 || "$part" != 0* ]] && ((10#$part <= 255)) || return 1
    done
    return 0
  fi
  if [[ "$address" == *.* ]]; then
    valid_share_address "${address##*:}" || return 1
    address="${address%:*}:0:0"
  fi
  [[ "$address" =~ ^[0-9a-fA-F:]+$ && "$address" != *:::* ]] || return 1
  [[ "$address" != :* || "$address" == ::* ]] || return 1
  [[ "$address" != *: || "$address" == *:: ]] || return 1
  rest=${address/::/}
  [[ "$rest" != *::* ]] || return 1
  IFS=: read -r -a parts <<< "$address"
  for part in "${parts[@]}"; do
    [[ -n "$part" ]] || continue
    [[ ${#part} -le 4 ]] || return 1
    count=$((count + 1))
  done
  if [[ "$address" == *::* ]]; then
    ((count < 8))
  else
    ((count == 8))
  fi
}

get_public_ip() {
  local ip url
  if [[ ${VT_SB_OFFLINE:-false} == true ]]; then
    printf '%s\n' YOUR_IP
    return
  fi
  for url in "https://api.ipify.org" "https://ip.sb" "https://checkip.amazonaws.com"; do
    if ip=$(curl -q -fsS4 --max-time 3 "$url" 2>/dev/null) && valid_share_address "$ip"; then
      printf '%s\n' "$ip"
      return
    fi
  done
  for url in "https://api64.ipify.org" "https://ip.sb"; do
    if ip=$(curl -q -fsS6 --max-time 3 "$url" 2>/dev/null) && valid_share_address "$ip"; then
      printf '%s\n' "$ip"
      return
    fi
  done
  printf '%s\n' YOUR_IP
}

urlencode() {
  local LC_ALL=C input="$1" output="" char encoded byte i
  for ((i=0; i<${#input}; i++)); do
    char=${input:i:1}
    case "$char" in
      [a-zA-Z0-9.~_-]) output+="$char" ;;
      *)
        printf -v byte '%d' "'$char"
        printf -v encoded '%%%02X' "$((byte & 255))"
        output+="$encoded"
        ;;
    esac
  done
  printf '%s' "$output"
}

show_node_info() {
  local tag=$1 node ip=${3:-}
  node=$(get_sb_node "$tag" "${2:-}") || return 1
  if [[ -z "$ip" ]]; then ip=$(get_public_ip); fi
  local display_ip="$ip"
  [[ "$ip" == *:* ]] && display_ip="[$ip]"

  local port proto network remark share_name
  port=$(echo "$node" | jq -r '.listen_port')
  proto=$(echo "$node" | jq -r '.type')
  network=$(echo "$node" | jq -r '.network // ""')
  if ! remark=$(meta_get_remark "$tag" 2>/dev/null); then
    remark=''
    sb_warn '无法读取节点备注。'
  fi
  share_name=$(urlencode "$tag")
  case $(network_mode_for_type "$proto" "$network") in
    tcp) network=TCP ;;
    udp) network=UDP ;;
    both) network='TCP / UDP' ;;
  esac

  sb_heading '节点详情'
  printf '节点标签：%s\n备注：%s\n地址：%s\n端口：%s\n协议：%s\n监听：%s\n' \
    "$tag" "${remark:-未填写}" "$ip" "$port" "$proto" "$network"

  if [[ "$proto" == "vless" ]]; then
    local uuid flow sni sid pubk
    uuid=$(echo "$node" | jq -r '.users[0].uuid')
    flow=$(echo "$node" | jq -r '.users[0].flow')
    sni=$(echo "$node" | jq -r '.tls.reality.handshake.server')
    sid=$(echo "$node" | jq -r '.tls.reality.short_id[0]')
    pubk=$(meta_get_pubkey "$tag")

    printf 'UUID：%s\nFlow：%s\nSNI：%s\nSID：%s\nPBK：%s\n' \
      "$uuid" "$flow" "$sni" "$sid" "${pubk:-未保存}"

    if [[ -n "$pubk" ]]; then
      local link="vless://${uuid}@${display_ip}:${port}?encryption=none&flow=${flow}&security=reality&sni=${sni}&fp=chrome&pbk=${pubk}&sid=${sid}&type=tcp&headerType=none#${share_name}"
      sb_heading '分享链接'
      printf '%s\n' "$link"
      show_node_qr "$link"
    else
      sb_warn "节点缺少 Reality 公钥，无法生成分享链接（${META_FILE}）。"
    fi

  elif [[ "$proto" == "shadowsocks" ]]; then
    local method pass link
    method=$(echo "$node" | jq -r '.method')
    pass=$(echo "$node" | jq -r '.password')
    # SIP022: Shadowsocks 2022 userinfo 使用明文方法名和百分号编码密码。
    link="ss://$(urlencode "$method"):$(urlencode "$pass")@${display_ip}:${port}#${share_name}"
    printf '加密方式：%s\n密码：%s\n' "$method" "$pass"
    sb_heading '分享链接'
    printf '%s\n' "$link"
    show_node_qr "$link"
  fi
  if [[ "$ip" == YOUR_IP ]]; then
    sb_warn '请用服务器可访问的地址替换 YOUR_IP。'
  fi
  echo
}

show_node_qr() {
  local format=UTF8
  command -v qrencode >/dev/null 2>&1 || return 0
  [[ -z "$PLAIN" ]] || format=ANSIUTF8
  sb_heading '二维码'
  qrencode -t "$format" "$1"
}

add_reality() {
  sb_heading '添加 Reality 节点'
  [[ -x "$SB_BIN" ]] || { sb_error "未安装 sing-box，请先在「组件维护」安装。"; return 1; }

  local port sni rc remark tag meta
  port=$(prompt_node_port 443 "默认") || {
    rc=$?
    [[ "$rc" -eq 2 ]] && return 0
    return "$rc"
  }
  printf '已选择端口：%s\n' "$port"
  sni=$(pick_sni) || {
    rc=$?
    [[ "$rc" -eq 2 ]] && return 0
    sb_error "未选择通过验证的 Reality 目标，节点未创建。"
    return "$rc"
  }
  read_node_remark '备注（可留空）： ' || return 0
  remark=$REPLY
  local uuid; uuid=$(gen_uuid)

  local keypair; keypair=$(gen_reality_keypair)
  [[ -z "$keypair" ]] && { sb_error "生成 Reality keypair 失败。"; return 1; }

  local privk pubk
  privk=$(echo "$keypair" | awk -F': *' 'tolower($1)~/(privatekey|private key)/{print $2}' | head -1 | tr -d '\r" ')
  pubk=$(echo "$keypair" | awk -F': *' 'tolower($1)~/(publickey|public key)/{print $2}' | head -1 | tr -d '\r" ')
  [[ -z "$privk" || -z "$pubk" ]] && { sb_error "解析 Reality keypair 失败。"; return 1; }

  local sid; sid=$(openssl rand -hex 4)
  tag=$(new_node_tag "reality_${port}") || return 1

  local tmp; tmp=$(mktemp /tmp/sb_cfg.json.XXXXXX) || return 1
  _CLEANUP_FILES+=("$tmp")
  _CLEANUP_FILES+=("${tmp}.1")
  cp "$SB_CONF_FILE" "$tmp" || return 1

  ensure_private_reject_rule "$tmp" || {
    sb_error "无法生成基础安全路由规则。"
    return 1
  }

  if ! jq --arg tag "$tag" --arg port "$port" --arg uuid "$uuid" --arg sni "$sni" --arg privk "$privk" --arg sid "$sid" '
    .inbounds += [{
      "type": "vless",
      "tag": $tag,
      "listen": "::",
      "listen_port": ($port|tonumber),
      "users": [{
        "uuid": $uuid,
        "flow": "xtls-rprx-vision"
      }],
      "tls": {
        "enabled": true,
        "server_name": $sni,
        "reality": {
          "enabled": true,
          "handshake": { "server": $sni, "server_port": 443 },
          "private_key": $privk,
          "short_id": [$sid]
        }
      }
    }]
  ' "$tmp" > "${tmp}.1" || ! mv "${tmp}.1" "$tmp"; then
    sb_error "Reality 配置生成失败。"
    return 1
  fi

  meta=$(mktemp "${META_FILE}.stage.XXXXXX") || return 1
  _CLEANUP_FILES+=("$meta")
  stage_node_metadata "$meta" "$tag" "$remark" "$pubk" || return 1
  if safe_save_config "$tmp" "$meta"; then
    rm -f "$tmp" "$meta"
    show_node_info "$tag"
  else
    rm -f "$tmp" "$meta"
    return 1
  fi
}

add_ss2022() {
  sb_heading '添加 SS2022 节点'
  [[ -x "$SB_BIN" ]] || { sb_error "未安装 sing-box，请先在「组件维护」安装。"; return 1; }
  local port default_port rc remark tag meta
  default_port=$(get_random_port) || return 1
  port=$(prompt_node_port "$default_port" "随机") || {
    rc=$?
    [[ "$rc" -eq 2 ]] && return 0
    return "$rc"
  }
  read_node_remark '备注（可留空）： ' || return 0
  remark=$REPLY

  local method="$SS2022_METHOD"
  local key; key=$("$SB_BIN" generate rand --base64 "$SS2022_KEY_BYTES" 2>/dev/null)
  [[ -n "$key" ]] || { sb_error "生成 Shadowsocks-2022 密钥失败。"; return 1; }
  tag=$(new_node_tag "ss_${port}") || return 1

  local tmp; tmp=$(mktemp /tmp/sb_cfg.json.XXXXXX) || return 1
  _CLEANUP_FILES+=("$tmp")
  _CLEANUP_FILES+=("${tmp}.1")
  cp "$SB_CONF_FILE" "$tmp" || return 1

  ensure_private_reject_rule "$tmp" || {
    sb_error "无法生成基础安全路由规则。"
    return 1
  }

  # Official schema: omitting network enables both TCP and UDP.
  if ! jq --arg tag "$tag" --arg port "$port" --arg method "$method" --arg key "$key" '
    .inbounds += [{
      "type": "shadowsocks",
      "tag": $tag,
      "listen": "::",
      "listen_port": ($port|tonumber),
      "method": $method,
      "password": $key
    }]
  ' "$tmp" > "${tmp}.1" || ! mv "${tmp}.1" "$tmp"; then
    sb_error "Shadowsocks-2022 配置生成失败。"
    return 1
  fi

  meta=$(mktemp "${META_FILE}.stage.XXXXXX") || return 1
  _CLEANUP_FILES+=("$meta")
  stage_node_metadata "$meta" "$tag" "$remark" || return 1
  if safe_save_config "$tmp" "$meta"; then
    rm -f "$tmp" "$meta"
    show_node_info "$tag"
  else
    rm -f "$tmp" "$meta"
    return 1
  fi
}

load_sb_nodes() {
  local metadata=$META_FILE
  SB_NODE_COUNT=0
  if ! jq -es 'length == 1 and (.[0] | type == "object")' "$metadata" >/dev/null 2>&1; then
    sb_warn '节点元数据无法读取，列表显示原有标签。'
    metadata=/dev/null
  fi
  SB_NODES=$(jq -ce --slurpfile meta "$metadata" '
      [.inbounds[]? |
       select((.type == "vless" and ((.tag // "") | startswith("reality_"))) or
              (.type == "shadowsocks" and ((.tag // "") | startswith("ss_")))) |
       {tag, port: .listen_port, config: ., label: (if .type == "vless" then "Reality" else "SS2022" end),
        remark: (($meta[0][.tag] | objects | .remark | strings) // "")}]
  ' "$SB_CONF_FILE") || { SB_NODES='[]'; return 1; }
  SB_NODE_COUNT=$(jq -r 'length' <<< "$SB_NODES")
}

sb_terminal_columns() {
  local columns=80 size
  if [[ -t 0 ]]; then
    size=$(stty size 2>/dev/null) || size=''
    if [[ "$size" =~ ^[0-9]+[[:space:]]+([1-9][0-9]{0,4})$ ]]; then
      columns=${BASH_REMATCH[1]}
    fi
  fi
  printf '%s\n' "$columns"
}

short_node_label() {
  local text=$1 limit=$2 LC_ALL=C.UTF-8
  local i char code width columns=0 preview=''
  if (( limit < 3 )); then return; fi
  text=${text//[[:cntrl:]]/ }
  for ((i=0; i<${#text}; i++)); do
    char=${text:i:1}
    printf -v code '%d' "'$char"
    width=1
    # Terminal cells for combining marks and common full-width characters.
    if (( (code >= 0x0300 && code <= 0x036f) || code == 0x200d ||
          (code >= 0xfe00 && code <= 0xfe0f) )); then
      width=0
    elif (( (code >= 0x1100 && code <= 0x115f) || (code >= 0x2e80 && code <= 0xa4cf) ||
            (code >= 0xac00 && code <= 0xd7a3) || (code >= 0xf900 && code <= 0xfaff) ||
            (code >= 0xfe10 && code <= 0xfe6f) || (code >= 0xff01 && code <= 0xff60) ||
            (code >= 0xffe0 && code <= 0xffe6) || (code >= 0x1f300 && code <= 0x1faff) ||
            (code >= 0x20000 && code <= 0x3fffd) )); then
      width=2
    fi
    ((columns+=width))
    if (( columns > limit )); then
      printf '%s…' "$preview"
      return
    fi
    if (( columns < limit )); then preview+=$char; fi
  done
  printf '%s' "$text"
}

list_nodes() {
  local columns rows id type port note
  if (( SB_NODE_COUNT == 0 )); then
    printf '%b暂无节点。%b\n' "$YELLOW" "$PLAIN"
    return
  fi
  columns=$(sb_terminal_columns)
  if (( columns >= 48 )); then
    printf '%s\n' 'ID    协议      端口   备注 / 节点标签'
  fi
  rows=$(jq -r 'to_entries[] |
    [(.key + 1 | tostring), .value.label, (.value.port | tostring),
     (if .value.remark != "" then .value.remark else .value.tag end | gsub("[[:cntrl:]]"; " "))] |
    join("\u001f")' <<< "$SB_NODES") || return 1
  while IFS=$'\x1f' read -r id type port note; do
    if (( columns >= 48 )); then
      printf '#%-4s %-9s %-6s %s\n' "$id" "$type" "$port" "$(short_node_label "$note" "$((columns - 23))")"
    else
      printf '#%s  %s  %s\n  %s\n' "$id" "$type" "$port" "$(short_node_label "$note" "$((columns - 3))")"
    fi
  done <<< "$rows"
}

select_node_id() {
  local id
  (( SB_NODE_COUNT > 0 )) || return 1
  while read -rp '输入节点序号（0 返回）： ' id; do
    id=$(strip_cr "$id")
    if [[ "$id" =~ ^[0-9]{1,9}$ ]]; then
      id=$((10#$id))
      (( id > 0 )) || return 1
      if (( id <= SB_NODE_COUNT )); then
        printf '%s\n' "$id"
        return
      fi
    fi
    sb_warn '节点序号无效。'
  done
  return 1
}

get_sb_node() {
  local node expected=${2:-}
  node=$(jq -ce --arg tag "$1" '
    [.inbounds[]? | select(.tag == $tag)] |
    if length == 1 then .[0] else error("节点不存在或标签重复") end
  ' "$SB_CONF_FILE") || return 1
  if [[ -n "$expected" && "$node" != "$expected" ]]; then
    sb_error '节点已发生变化，请返回列表重新选择。'
    return 1
  fi
  printf '%s\n' "$node"
}

edit_node() {
  local tag=$1 node port new_port old_remark new_remark tmp meta='' rc
  node=$(get_sb_node "$tag" "${2:-}") || return 1
  port=$(jq -er '.listen_port' <<< "$node") || return 1
  old_remark=$(meta_get_remark "$tag") || return 1
  printf '当前端口：%s\n当前备注：%s\n' "$port" "${old_remark:-未填写}"
  new_port=$(prompt_node_port "$port" "回车保留 " "$port") || {
    rc=$?
    [[ "$rc" -eq 2 ]] && return 0
    return "$rc"
  }
  read_node_remark '新备注（回车保留，输入 - 清空）： ' || return 0
  case "$REPLY" in
    '') new_remark=$old_remark ;;
    -) new_remark='' ;;
    *) new_remark=$REPLY ;;
  esac
  if [[ "$new_port" == "$port" && "$new_remark" == "$old_remark" ]]; then
    printf '没有修改。\n'
    return 0
  fi
  if [[ "$new_port" != "$port" ]]; then
    printf '端口  %s → %s\n' "$port" "$new_port"
  fi
  if [[ "$new_remark" != "$old_remark" ]]; then
    printf '备注  %s → %s\n' "${old_remark:-未填写}" "${new_remark:-未填写}"
  fi
  sb_confirm '保存修改？' || { printf '已取消。\n'; return 0; }

  if [[ "$new_remark" != "$old_remark" ]]; then
    meta=$(mktemp "${META_FILE}.stage.XXXXXX") || return 1
    _CLEANUP_FILES+=("$meta")
    stage_node_metadata "$meta" "$tag" "$new_remark" || return 1
  fi
  if [[ "$new_port" == "$port" ]]; then
    run_sb_transaction metadata atomic_replace_file "$meta" "$META_FILE" 600 || return 1
    rm -f -- "$meta"
    sb_success '备注已保存。'
    return
  fi

  tmp=$(mktemp "${SB_CONF_FILE}.stage.XXXXXX") || return 1
  _CLEANUP_FILES+=("$tmp")
  jq --arg tag "$tag" --argjson port "$new_port" \
    '(.inbounds[] | select(.tag == $tag)).listen_port = $port' "$SB_CONF_FILE" > "$tmp" || return 1
  is_port_available "$new_port" || return 1
  safe_save_config "$tmp" "$meta" || return 1
  rm -f -- "$tmp"
  [[ -z "$meta" ]] || rm -f -- "$meta"
  printf '请在客户端更新端口，或从「查看与分享」复制新链接。\n'
}

delete_node() {
  local tag=$1 node port tmp meta
  node=$(get_sb_node "$tag" "${2:-}") || return 1
  port=$(jq -er '.listen_port' <<< "$node") || return 1
  sb_confirm "删除端口 $port 上的节点？" || { printf '已取消。\n'; return 0; }
  tmp=$(mktemp "${SB_CONF_FILE}.stage.XXXXXX") || return 1
  meta=$(mktemp "${META_FILE}.stage.XXXXXX") || { rm -f -- "$tmp"; return 1; }
  _CLEANUP_FILES+=("$tmp" "$meta")
  jq --arg tag "$tag" '
    del(.inbounds[] | select(.tag == $tag)) |
    if .route.rules then .route.rules |= map(
      if .inbound == $tag then empty
      elif (.inbound | type) == "array" and (.inbound | index($tag)) != null
      then .inbound -= [$tag] | select(.inbound | length > 0)
      else . end)
    else . end
  ' "$SB_CONF_FILE" > "$tmp" || return 1
  jq -es --arg tag "$tag" '
    if length != 1 or (.[0] | type) != "object" then error("节点元数据格式无效") else .[0] end |
    del(.[$tag])
  ' "$META_FILE" > "$meta" || return 1
  safe_save_config "$tmp" "$meta" || return 1
  rm -f -- "$tmp" "$meta"
  sb_success '节点已删除。'
}

update_script() {
  sb_heading '更新管理脚本'
  local tmp
  tmp=$(mktemp "${INSTALL_PATH}.update.XXXXXX") || {
    sb_error "无法创建更新临时文件，现有脚本未被覆盖。"
    return 1
  }
  _CLEANUP_FILES+=("$tmp")

  if ! curl -fL --progress-bar -o "$tmp" --connect-timeout 8 --max-time 20 "$(fresh_script_url)"; then
    sb_error "下载失败：${SCRIPT_URL}，现有脚本未被覆盖。"
    return 1
  fi
  if ! validate_script_candidate "$tmp"; then
    sb_error "远程脚本格式或 Bash 语法校验失败，现有脚本未被覆盖。"
    return 1
  fi

  local new_ver installed_ver=''
  new_ver=$(grep -E '^SCRIPT_VERSION=' "$tmp" | head -1 | cut -d'"' -f2)
  if [[ -f "$INSTALL_PATH" ]]; then
    installed_ver=$(grep -E '^SCRIPT_VERSION=' "$INSTALL_PATH" | head -1 | cut -d'"' -f2)
  fi
  if version_is_older "$new_ver" "$SCRIPT_VERSION" ||
     { [[ "$installed_ver" =~ ^[0-9]+([.][0-9]+)*$ ]] && version_is_older "$new_ver" "$installed_ver"; }; then
    sb_error "拒绝降级：远端 v${new_ver} 低于当前运行或已安装版本。"
    return 1
  fi
  if [[ "$new_ver" == "$SCRIPT_VERSION" ]] && cmp -s "$tmp" "$INSTALL_PATH"; then
    printf '已是最新版本 v%s。\n' "$SCRIPT_VERSION"
    return 0
  fi
  if [[ "$new_ver" == "$SCRIPT_VERSION" ]]; then
    printf '正在应用同版本脚本的更新…\n'
  fi

  if ! chmod 755 "$tmp" || ! mv -f "$tmp" "$INSTALL_PATH"; then
    sb_error "替换脚本失败，现有脚本保持不变。"
    return 1
  fi
  sb_success "管理脚本已更新（v${SCRIPT_VERSION} → v${new_ver}）。"
  exec 9>&-
  exec "$INSTALL_PATH"
}

uninstall_all() {
  local cf
  sb_heading '卸载 sing-box'
  sb_warn '将删除核心和全部节点配置。'
  if ! read -rp '请输入 yes 确认卸载： ' cf || [[ $(strip_cr "$cf") != [yY][eE][sS] ]]; then
    printf '已取消。\n'
    return 0
  fi

  if ! service_stop; then
    sb_error "sing-box 停止失败；为避免服务状态与清理结果不一致，已取消卸载。"
    return 1
  fi

  remove_service_definition || { sb_error '服务清理失败，卸载未完成。'; return 1; }
  rm -rf "$SB_CONF_DIR" "$WORK_DIR" || { sb_error '配置删除失败，卸载未完成。'; return 1; }
  rm -f "$SB_BIN" "$OPENRC_LOG_FILE" || { sb_error '程序或日志删除失败，卸载未完成。'; return 1; }
  rm -f "$INSTALL_PATH" || { sb_error '快捷命令删除失败，卸载未完成。'; return 1; }

  sb_success 'sing-box 已卸载。'
  exit 0
}

configure_menu_colors() {
  local colors
  if [[ -t 0 && -t 1 && -z ${NO_COLOR+x} && -n ${TERM:-} && $TERM != dumb && $TERM != *-mono ]]; then
    if command -v tput >/dev/null && colors=$(tput colors 2>/dev/null) && [[ "$colors" =~ ^-?[0-9]+$ ]]; then
      (( colors < 8 )) || return 0
    else
      case ${TERM:-} in
        *-mono) ;;
        *color*|xterm*|screen*|tmux*|linux|rxvt*|alacritty*|foot*|kitty|wezterm) return 0 ;;
      esac
    fi
  fi
  RED='' GREEN='' YELLOW='' BLUE='' TITLE='' PLAIN=''
}

sb_heading() {
  printf '\n%b%s%b\n' "$TITLE" "$1" "$PLAIN"
}

sb_option() {
  printf '  %b%2s.%b %b%s%b\n' "$BLUE" "$1" "$PLAIN" "${3:-}" "$2" "$PLAIN"
}

sb_rule() {
  printf '%b%s%b\n' "$BLUE" '--------------------------------' "$PLAIN"
}

read_sb_choice() {
  read -rp '请选择编号： ' REPLY || return 1
  REPLY=$(strip_cr "$REPLY")
}

show_sb_home() {
  local version state tint
  sb_heading 'sing-box 管理'
  if [[ ! -x "$SB_BIN" ]]; then
    version='未安装' state='核心未安装' tint=$YELLOW
  else
    version=$(get_current_sb_ver)
    if [[ "$version" == unknown ]]; then version='版本未知'; else version="v$version"; fi
    if service_is_active; then
      state='运行中' tint=$GREEN
    else
      state='已停止' tint=$YELLOW
    fi
  fi
  printf '核心 %s · %b%s%b · %s 个节点\n' "$version" "$tint" "$state" "$PLAIN" "$SB_NODE_COUNT"
  sb_rule
  list_nodes
  sb_rule
  sb_option 1 '添加节点'
  sb_option 2 '管理节点'
  sb_option 3 '查看与分享'
  sb_option 4 '状态与日志'
  sb_option 5 '组件维护'
  printf '\n'
  if [[ ${VT_SB_FROM_TOOLBOX:-} == 1 ]]; then
    sb_option 0 '返回代理服务'
  else
    sb_option 0 '退出'
  fi
}

add_node_menu() {
  while true; do
    sb_heading '添加节点'
    sb_option 1 Reality
    sb_option 2 SS2022
    sb_option 0 '返回 sing-box 管理'
    read_sb_choice || return 0
    case "$REPLY" in
      1) run_menu_action '添加 Reality 节点' with_sb_lock add_reality; pause_to_menu ;;
      2) run_menu_action '添加 SS2022 节点' with_sb_lock add_ss2022; pause_to_menu ;;
      0) return 0 ;;
      *) sb_warn '无效选项，请按菜单输入编号。' ;;
    esac
  done
}

node_action_menu() {
  local id=$1 selection=$2 tag node port remark proto
  tag=$(jq -r '.tag' <<< "$selection") || return 1
  node=$(jq -c '.config' <<< "$selection") || return 1
  port=$(jq -r '.port' <<< "$selection") || return 1
  proto=$(jq -r '.label' <<< "$selection") || return 1
  remark=$(jq -r '.remark' <<< "$selection") || return 1
  while true; do
    sb_heading "管理节点 #$id · $proto · $port"
    printf '%s\n' "$(short_node_label "${remark:-$tag}" "$(sb_terminal_columns)")"
    sb_option 1 '编辑端口和备注'
    sb_option 2 '删除节点' "$RED"
    sb_option 0 '返回节点列表'
    read_sb_choice || return 0
    case "$REPLY" in
      1) run_menu_action '编辑节点' with_sb_lock edit_node "$tag" "$node"; pause_to_menu; return 0 ;;
      2) run_menu_action '删除节点' with_sb_lock delete_node "$tag" "$node"; pause_to_menu; return 0 ;;
      0) return 0 ;;
      *) sb_warn '无效选项，请按菜单输入编号。' ;;
    esac
  done
}

manage_nodes_menu() {
  local id selection
  while true; do
    load_sb_nodes || return 1
    sb_heading '管理节点'
    list_nodes || return 1
    if (( SB_NODE_COUNT == 0 )); then
      pause_to_menu
      return 0
    fi
    id=$(select_node_id) || return 0
    selection=$(jq -c --argjson id "$id" '.[$id - 1]' <<< "$SB_NODES") || return 1
    node_action_menu "$id" "$selection" || return 1
  done
}

share_node_menu() {
  local id selection tag node ip
  if (( SB_NODE_COUNT == 0 )); then
    printf '暂无节点。\n'
    return 0
  fi
  # 保留首页显示的序号与标签对应关系。
  id=$(select_node_id) || return 0
  selection=$(jq -c --argjson id "$id" '.[$id - 1]' <<< "$SB_NODES") || return 1
  tag=$(jq -r '.tag' <<< "$selection") || return 1
  node=$(jq -c '.config' <<< "$selection") || return 1
  # 公网查询可能耗时，取得结果后再持锁校验并读取节点。
  ip=$(get_public_ip)
  with_sb_lock show_node_info "$tag" "$node" "$ip" || return 1
  pause_to_menu
}

maintenance_menu() {
  while true; do
    sb_heading '组件维护'
    if [[ ${VT_SB_OFFLINE:-} == true ]]; then
      sb_option 1 '从本地安装或更新核心'
    elif [[ -x "$SB_BIN" ]]; then
      sb_option 1 '检查或更新核心'
      sb_option 2 '更新管理脚本'
    else
      sb_option 1 '安装核心'
      sb_option 2 '更新管理脚本'
    fi
    sb_option 3 '卸载 sing-box' "$RED"
    sb_option 0 '返回 sing-box 管理'
    read_sb_choice || return 0
    case "$REPLY" in
      1) run_menu_action '安装或更新核心' with_sb_lock install_singbox; pause_to_menu ;;
      2)
        if [[ ${VT_SB_OFFLINE:-} == true ]]; then
          sb_warn '无效选项，请按菜单输入编号。'
        else
          run_menu_action '更新管理脚本' with_sb_lock update_script
          pause_to_menu
        fi ;;
      3) run_menu_action '卸载 sing-box' with_sb_lock uninstall_all; pause_to_menu ;;
      0) return 0 ;;
      *) sb_warn '无效选项，请按菜单输入编号。' ;;
    esac
  done
}

prepare_sb_menu() {
  if [[ ! -x "$SB_BIN" ]]; then
    printf '正在安装 sing-box 核心…\n'
    install_singbox || return 1
  else
    init_meta_if_missing && init_config_if_missing || return 1
    if ! migrate_config_if_needed; then
      sb_error '配置迁移失败，请查看上方诊断。'
      pause_to_menu
    fi
  fi
}

main_menu() {
  while true; do
    load_sb_nodes || sb_error '无法读取节点列表。'
    show_sb_home
    read_sb_choice || return 0
    case "$REPLY" in
      1) add_node_menu ;;
      2) run_menu_action '读取节点' manage_nodes_menu ;;
      3) run_menu_action '查看与分享' share_node_menu ;;
      4) run_menu_action '查看状态与日志' show_status_and_logs; pause_to_menu ;;
      5) maintenance_menu ;;
      0) return 0 ;;
      *) sb_warn '无效选项，请按菜单输入编号。' ;;
    esac
  done
}

sb_main() {
  case "${1:-}" in
    --offline) VT_SB_OFFLINE=true; shift ;;
    --help|-h) printf '用法：bash sb.sh [--offline]\n'; return 0 ;;
  esac
  if (( $# )); then sb_error '用法：bash sb.sh [--offline]'; return 2; fi
  configure_menu_colors
  check_root
  require_service_manager || exit 1
  check_deps
  with_sb_lock prepare_sb_menu || exit 1
  main_menu
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then sb_main "$@"; fi
