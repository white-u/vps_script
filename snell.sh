#!/bin/bash
#
# Snell 多实例管理脚本
# - 支持单机运行多个 Snell 实例 (不同端口)
# - 支持 Systemd 模板化管理 (snell@port)
# - 自动配置快捷命令 'snell'
#
# Usage: bash <(curl -fsSL https://raw.githubusercontent.com/white-u/vps_script/main/snell.sh)

set -Eeuo pipefail

# 临时资源清理 (Ctrl+C / 异常退出时自动清理)
_CLEANUP_FILES=()
cleanup() {
    for f in "${_CLEANUP_FILES[@]+"${_CLEANUP_FILES[@]}"}"; do
        rm -rf "$f" 2>/dev/null
    done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

CURRENT_ACTION="初始化"
unexpected_error() {
    local rc=${1:-1} line=${2:-?}
    snell_error "${CURRENT_ACTION:-脚本执行}异常结束（第 $line 行，退出码 $rc）。"
}
trap 'unexpected_error "$?" "$LINENO"' ERR

# ==================== 变量定义 ====================
RED="\033[31m"
GREEN="\033[32m"
YELLOW="\033[33m"
BLUE="\033[36m"
TITLE="\033[1;36m"
PLAIN="\033[0m"

SCRIPT_VERSION="1.1.0"
SNELL_VERSION="" # 每次安装时从官方发布页解析
RELEASE_URL="https://kb.nssurge.com/surge-knowledge-base/release-notes/snell.md"

SNELL_BIN="/usr/local/bin/snell-server"
SNELL_CONF_DIR="/etc/snell"
SYSTEMD_DIR="/etc/systemd/system"
SERVICE_FILE="${SYSTEMD_DIR}/snell@.service"
DL_BASE="https://dl.nssurge.com/snell"
USER_MARKER="${SNELL_CONF_DIR}/.user-created-by-snell-script"
SNELL_LOCK_FILE=/run/snell-manager.lock

# 旧版官方发行包 SHA256，用于校验及识别缺少元数据的旧安装
SNELL_AMD64_ARCHIVE_SHA256="9bea1c2b9e35b73b31634856c04d18c393072b9e5dcde6a32781d8b8f908c539"
SNELL_AMD64_BINARY_SHA256="5b2e221f2c6e29b1db8e47053e1221be29d5627da807cb932b089f514a3609f0"
SNELL_AARCH64_ARCHIVE_SHA256="2f178bf5ac468ce1a130454efa40a0603fbbe4e47ecc4880a989f4abc7f824cf"
SNELL_AARCH64_BINARY_SHA256="c9e1cc1f1a86e7d2958f2bc41ff9dc668edf479455a651ea05c6db2c18cd2e4e"

# 快捷命令路径
SCRIPT_PATH="/usr/local/bin/snell"
# 脚本远程地址 (用于管道运行时自动下载安装快捷命令)
SCRIPT_URL="https://raw.githubusercontent.com/white-u/vps_script/main/snell.sh"

with_snell_lock() {
    {
        flock -n 9 || { snell_error '无法取得 Snell 管理锁，请稍后重试。'; return 1; }
        "$@"
    } 9>> "$SNELL_LOCK_FILE"
}

# 读取已安装的 Snell 主版本号
get_installed_major_ver() {
    local full_ver
    full_ver=$(get_installed_full_ver)
    if [[ "$full_ver" =~ ^([0-9]+) ]]; then
        echo "${BASH_REMATCH[1]}"
        return 0
    fi

    # 元数据缺失时仅信任脚本内已知发行版的二进制哈希。
    local version arch archive_sha binary_sha
    for version in 6.0.0 5.0.1; do
        if [[ -x "$SNELL_BIN" ]] \
            && IFS=$'\t' read -r arch archive_sha binary_sha < <(SNELL_VERSION="$version" get_stable_asset_info) \
            && printf '%s  %s\n' "$binary_sha" "$SNELL_BIN" | sha256sum -c - >/dev/null 2>&1; then
            echo "${version%%.*}"
            return 0
        fi
    done
}

# 读取完整版本号
get_installed_full_ver() {
    local ver_file="${SNELL_CONF_DIR}/.version"
    if [[ -f "$ver_file" && ! -L "$ver_file" ]]; then
        local ver
        ver=$(head -n 1 "$ver_file" | tr -d '\r[:space:]')
        if [[ "$ver" =~ ^[0-9]+([.][0-9]+)+([a-z]+[0-9]*)?$ ]]; then
            echo "$ver"
        else
            echo ""
        fi
    else
        echo ""
    fi
}

# 获取实例运行状态
get_instance_status() {
    local port=$1
    if systemctl is-active --quiet "snell@${port}" 2>/dev/null; then
        printf '%b运行中%b\n' "$GREEN" "$PLAIN"
    else
        printf '%b已停止%b\n' "$YELLOW" "$PLAIN"
    fi
}

# ==================== 基础函数 ====================
snell_diagnostic() {
    local color=$1 label=$2
    shift 2
    [[ -t 2 ]] || color=''
    printf '%b%s%b%s\n' "$color" "$label" "${color:+${PLAIN:-}}" "$*" >&2
}
snell_error() { snell_diagnostic "${RED:-}" '错误：' "$@"; }
err() { snell_error "$@"; exit 1; }
info() { printf '%s\n' "$*"; }
warn() { snell_diagnostic "$YELLOW" '警告：' "$@"; }
snell_success() { printf '%b完成：%b%s\n' "$GREEN" "$PLAIN" "$*"; }
snell_confirm() {
    local answer
    read -rp "$1 [y/N] " answer && [[ $(strip_cr "$answer") == [yY] ]]
}
strip_cr() { printf '%s\n' "${1//$'\r'/}"; }

run_menu_action() {
    local label=$1
    shift
    local rc=0
    "$@" || rc=$?
    [[ "$rc" != 2 ]] || return 0
    if [[ $rc -ne 0 ]]; then
        snell_error "${label}未完成（退出码 ${rc}）。"
    fi
    return 0
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        err '此操作需要 root 权限。'
    fi
}

check_platform() {
    [[ "$(uname -s)" == "Linux" ]] || err "Snell 服务端脚本仅支持 Linux"
    [[ ! -f /etc/alpine-release ]] || err "Snell 依赖 systemd 与 glibc，不支持 Alpine/OpenRC"
    case $(uname -m) in x86_64|amd64|aarch64|arm64) ;; *) err "不支持的架构: $(uname -m)" ;; esac
    command -v systemctl &>/dev/null || err "未找到 systemctl，当前系统不支持"
    [[ -d /run/systemd/system ]] || err "systemd 未运行，无法管理 Snell 服务"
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

# 同步快捷命令 (入口处调用, 确保 /usr/local/bin/snell 与运行版本一致)
sync_script() {
    [[ ${VT_SNELL_FROM_TOOLBOX:-} != 1 ]] || return 0
    local current_real target_real
    current_real=$(realpath "$0" 2>/dev/null || true)
    target_real=$(realpath "$SCRIPT_PATH" 2>/dev/null || true)
    if [[ "$0" == "$SCRIPT_PATH" ]] || \
       [[ -n "$current_real" && -n "$target_real" && "$current_real" == "$target_real" ]]; then
        return 0
    fi

    local tmp_script
    tmp_script=$(mktemp "${SCRIPT_PATH}.sync.XXXXXX") || {
        warn "无法创建快捷命令同步临时文件，继续运行当前脚本。"
        return 0
    }
    _CLEANUP_FILES+=("$tmp_script")

    if [[ -f "$0" ]] && [[ "$(basename "$0")" != "bash" ]] && [[ "$(basename "$0")" != "sh" ]]; then
        cp "$0" "$tmp_script" 2>/dev/null || true
    elif [[ ${VT_SNELL_OFFLINE:-false} != true ]]; then
        curl -fL --progress-bar -o "$tmp_script" --connect-timeout 8 --max-time 20 "$(fresh_script_url)" || true
    fi

    local candidate_ver installed_ver=""
    candidate_ver=$(grep '^SCRIPT_VERSION=' "$tmp_script" 2>/dev/null | head -1 | cut -d'"' -f2 || true)
    if [[ -f "$SCRIPT_PATH" ]]; then
        installed_ver=$(grep '^SCRIPT_VERSION=' "$SCRIPT_PATH" 2>/dev/null | head -1 | cut -d'"' -f2 || true)
    fi

    if validate_script_candidate "$tmp_script" \
        && { [[ -z "$installed_ver" ]] || ! version_is_older "$candidate_ver" "$installed_ver"; } \
        && chmod 755 "$tmp_script" && mv -f "$tmp_script" "$SCRIPT_PATH"; then
        return 0
    fi
    if [[ "$installed_ver" =~ ^[0-9]+([.][0-9]+)*$ ]] \
        && [[ "$candidate_ver" =~ ^[0-9]+([.][0-9]+)*$ ]] \
        && version_is_older "$candidate_ver" "$installed_ver"; then
        warn "拒绝用旧脚本 v${candidate_ver} 覆盖现有快捷命令 v${installed_ver}。"
    else
        warn "快捷命令同步失败，继续运行当前脚本；现有快捷命令未被覆盖。"
    fi
    return 0
}

# 已知版本校验值；后续版本通过官方 HTTPS 下载、ZIP 完整性及运行版本验证。
get_stable_asset_info() {
    local arch archive_sha="-" binary_sha="-"
    case $(uname -m) in
        x86_64|amd64) arch=amd64 ;;
        aarch64|arm64) arch=aarch64 ;;
        *) return 1 ;;
    esac
    case "${SNELL_VERSION}:${arch}" in
        5.0.1:amd64) archive_sha=$SNELL_AMD64_ARCHIVE_SHA256; binary_sha=$SNELL_AMD64_BINARY_SHA256 ;;
        5.0.1:aarch64) archive_sha=$SNELL_AARCH64_ARCHIVE_SHA256; binary_sha=$SNELL_AARCH64_BINARY_SHA256 ;;
        6.0.0:amd64)
            archive_sha=8a9c4463ca87cfa5eaa37c6af0d37ab93ea275aa12391985bb2a375ca3abd7f2
            binary_sha=27d8bead8dd7a33f2207b58c7bb6b4c274f67f537b621dcbee7112ffd22e23e6 ;;
        6.0.0:aarch64)
            archive_sha=a0b2915cbc77dc3baf8fa069e741c20808d8a10c3a8a93e709a0a580645c3bd7
            binary_sha=316c924cb2f7bea75278303265cf004c66379244e101c64ab672a1c987bf8041 ;;
    esac
    printf '%s\t%s\t%s\n' "$arch" "$archive_sha" "$binary_sha"
}

# 仅接受官方域名、当前架构、纯数字版本的实际下载链接，不猜测下载地址。
resolve_latest_release() {
    local page links url version latest="" arch unused
    IFS=$'\t' read -r arch unused < <(get_stable_asset_info) || return 1
    if ! page=$(curl -fLsS --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 30 "$RELEASE_URL"); then
        snell_error "无法读取 Snell 官方发布页，已取消更新。"
        return 1
    fi
    links=$(printf '%s\n' "$page" | grep -oE "https://dl[.]nssurge[.]com/snell/snell-server-v[0-9]+[.][0-9]+[.][0-9]+-linux-${arch}[.]zip" | sort -u) || true
    while IFS= read -r url; do
        [[ -n "$url" ]] || continue
        version=${url##*/snell-server-v}; version=${version%-linux-*}
        if [[ -z "$latest" ]] || version_is_older "$latest" "$version"; then latest=$version; fi
    done <<< "$links"
    if [[ -z "$latest" ]]; then
        snell_error "官方发布页未找到当前架构的有效版本，已取消更新。"
        return 1
    fi
    SNELL_VERSION=$latest
    if [[ "${latest%%.*}" != 6 ]]; then
        snell_error "检测到 Snell v${latest}，此主版本尚未适配，请先更新管理脚本。"
        return 1
    fi
    info "官方最新下载版本: v${SNELL_VERSION} (${arch})"
}

# v6 配置需去除旧混淆字段，并显式记录默认模式。
core_configs_need_migration() {
    [[ "${SNELL_VERSION%%.*}" == 6 ]] || return 1
    local conf
    for conf in "$SNELL_CONF_DIR/"*.conf; do
        [[ -f "$conf" && ! -L "$conf" && "${conf##*/}" =~ ^[0-9]+[.]conf$ ]] || continue
        if grep -Eq '^[[:space:]]*obfs(-host|-uri)?[[:space:]]*=' "$conf" \
            || [[ -z "$(read_config_value "$conf" mode)" ]]; then return 0; fi
    done
    return 1
}

# 依赖检查
check_deps() {
    local deps=(unzip ss sha256sum install realpath cmp find timeout flock getent useradd userdel groupdel)
    local missing=() network_packages=() dep
    if [[ ${VT_SNELL_OFFLINE:-false} != true ]]; then
        deps+=(curl)
        network_packages=(curl ca-certificates)
    fi
    for dep in "${deps[@]}"; do
        command -v "$dep" &>/dev/null || missing+=("$dep")
    done
    if (( ${#network_packages[@]} )) && [[ ! -s /etc/ssl/certs/ca-certificates.crt && ! -s /etc/pki/tls/certs/ca-bundle.crt ]]; then missing+=(ca-certificates); fi
    [[ ${#missing[@]} -eq 0 ]] && return 0

    info "安装必要依赖 (${missing[*]})..."
    if [[ -f /etc/debian_version ]]; then
        if ! apt-get update; then
            warn "部分 APT 软件源刷新失败；将使用现有索引继续安装依赖。请检查上方报错的软件源。"
        fi
        apt-get install -y "${network_packages[@]}" unzip iproute2 coreutils diffutils findutils util-linux libc-bin passwd || true
    elif [[ -f /etc/redhat-release ]]; then
        local rpm_pm=yum
        command -v dnf &>/dev/null && rpm_pm=dnf
        "$rpm_pm" install -y "${network_packages[@]}" unzip iproute coreutils diffutils findutils util-linux glibc-common shadow-utils || true
    else
        err "不支持当前系统的自动依赖安装，缺少: ${missing[*]}"
    fi

    missing=()
    for dep in "${deps[@]}"; do
        command -v "$dep" &>/dev/null || missing+=("$dep")
    done
    if (( ${#network_packages[@]} )) && [[ ! -s /etc/ssl/certs/ca-certificates.crt && ! -s /etc/pki/tls/certs/ca-bundle.crt ]]; then missing+=(ca-certificates); fi
    [[ ${#missing[@]} -eq 0 ]] || err "依赖安装失败，缺少: ${missing[*]}"
}

# ==================== 核心逻辑 ====================

remove_created_account() {
    local failed=false
    if id -u snell &>/dev/null; then userdel snell >/dev/null 2>&1 || failed=true; fi
    if getent group snell >/dev/null 2>&1; then groupdel snell >/dev/null 2>&1 || failed=true; fi
    [[ "$failed" == "false" ]]
}

ensure_snell_user() {
    local user_created=false had_conf_dir=false
    if [[ -L "$SNELL_CONF_DIR" || ( -e "$SNELL_CONF_DIR" && ! -d "$SNELL_CONF_DIR" ) ]]; then
        snell_error "拒绝使用非普通目录: ${SNELL_CONF_DIR}"
        return 1
    fi
    [[ -d "$SNELL_CONF_DIR" ]] && had_conf_dir=true
    if ! id -u snell &>/dev/null; then
        local nologin_shell
        nologin_shell=$(command -v nologin 2>/dev/null || echo /usr/sbin/nologin)
        if ! useradd -r -U -s "$nologin_shell" snell; then
            snell_error "创建 snell 系统用户失败"
            return 1
        fi
        user_created=true
    fi
    if ! getent group snell >/dev/null 2>&1; then
        warn "snell 用户存在但缺少同名用户组，未修改现有账户。"
        if [[ "$user_created" == "true" ]]; then
            remove_created_account || warn "清理刚创建的 Snell 账户失败"
        fi
        return 1
    fi

    if ! mkdir -p "$SNELL_CONF_DIR"; then
        warn "创建 Snell 配置目录失败"
        if [[ "$user_created" == "true" ]]; then
            remove_created_account || warn "清理刚创建的 Snell 账户失败"
        fi
        return 1
    fi
    if [[ "$user_created" == "true" ]]; then
        if [[ -e "$USER_MARKER" || -L "$USER_MARKER" ]]; then
            warn "用户归属标记已异常存在，未覆盖该文件。"
            [[ "$had_conf_dir" == "true" ]] || rmdir "$SNELL_CONF_DIR" >/dev/null 2>&1 || true
            remove_created_account || snell_error "清理刚创建的 Snell 账户失败"
            return 1
        fi
        if ! : > "$USER_MARKER" || ! chown root:root "$USER_MARKER" || ! chmod 600 "$USER_MARKER"; then
            warn "记录 Snell 用户归属失败"
            rm -f "$USER_MARKER" || true
            [[ "$had_conf_dir" == "true" ]] || rmdir "$SNELL_CONF_DIR" >/dev/null 2>&1 || true
            remove_created_account || snell_error "清理刚创建的 Snell 账户失败"
            return 1
        fi
    fi
    if ! install -d -o root -g snell -m 750 "$SNELL_CONF_DIR"; then
        warn "设置 Snell 配置目录权限失败"
        if [[ "$user_created" == "true" ]]; then
            if [[ "$had_conf_dir" == "true" ]]; then
                warn "已保留新建 snell 用户及归属标记，避免现有配置的用户组失效。"
            else
                rm -f "$USER_MARKER" || true
                rmdir "$SNELL_CONF_DIR" >/dev/null 2>&1 || true
                remove_created_account || warn "清理刚创建的 Snell 账户失败"
            fi
        fi
        return 1
    fi
}

secure_config_permissions() {
    install -d -o root -g snell -m 750 "$SNELL_CONF_DIR" || return 1
    local configs=() conf
    shopt -s nullglob
    configs=("$SNELL_CONF_DIR"/*.conf)
    shopt -u nullglob
    for conf in "${configs[@]+"${configs[@]}"}"; do
        if [[ ! -f "$conf" || -L "$conf" ]]; then
            snell_error "拒绝处理非普通配置文件: ${conf}"
            return 1
        fi
        chown root:snell "$conf" || return 1
        chmod 640 "$conf" || return 1
    done
    if [[ -f "${SNELL_CONF_DIR}/.version" ]]; then
        [[ ! -L "${SNELL_CONF_DIR}/.version" ]] || { snell_error "版本文件不能是符号链接"; return 1; }
        chown root:root "${SNELL_CONF_DIR}/.version" || return 1
        chmod 644 "${SNELL_CONF_DIR}/.version" || return 1
    fi
    if [[ -f "$USER_MARKER" ]]; then
        [[ ! -L "$USER_MARKER" ]] || { snell_error "用户归属标记不能是符号链接"; return 1; }
        chown root:root "$USER_MARKER" || return 1
        chmod 600 "$USER_MARKER" || return 1
    fi
}

remove_new_user_on_abort() {
    local had_user=$1 had_conf_dir=$2
    [[ "$had_user" == "false" ]] || return 0
    if [[ "$had_conf_dir" == "false" ]]; then
        rm -f "$USER_MARKER" || true
        if rmdir "$SNELL_CONF_DIR" >/dev/null 2>&1; then
            remove_created_account || warn "清理刚创建的 Snell 账户失败"
        else
            : > "$USER_MARKER" 2>/dev/null || true
        fi
    else
        warn "配置目录原已存在，保留新建 snell 用户及归属标记以维持配置权限。"
    fi
}

write_service_candidate() {
    local file=$1
    if ! cat > "$file" <<EOF
[Unit]
Description=Snell Proxy Service on Port %i
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=snell
Group=snell
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ExecStart=${SNELL_BIN} -c ${SNELL_CONF_DIR}/%i.conf
Restart=on-failure
RestartSec=3
LimitNOFILE=51200
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF
    then
        return 1
    fi
    chmod 644 "$file"
}

rollback_core_install() {
    local backup_dir=$1 had_bin=$2 had_service=$3 had_version=$4
    local had_user=$5 had_conf_dir=$6
    shift 6
    local active_ports=("$@") port failed=false

    if [[ -n ${first_port:-} ]]; then
        if [[ "$first_start_attempted" == true ]]; then
            if ! systemctl stop "snell@$first_port" || ! systemctl disable "snell@$first_port"; then
                snell_error "无法清理首次安装的实例 snell@$first_port。"
                return 1
            fi
        fi
        if [[ "$SNELL_CONF_DIR/$first_port.conf" -ef "$first_stage_config" ]]; then
            rm -f -- "$SNELL_CONF_DIR/$first_port.conf" || failed=true
        fi
        if [[ -n "$first_stage_remark" && "$SNELL_CONF_DIR/.$first_port.remark" -ef "$first_stage_remark" ]]; then
            rm -f -- "$SNELL_CONF_DIR/.$first_port.remark" || failed=true
        fi
    fi

    for port in "${active_ports[@]+"${active_ports[@]}"}"; do
        systemctl stop "snell@${port}" >/dev/null 2>&1 || true
    done

    if [[ "$had_bin" == "true" ]]; then
        cp -a "${backup_dir}/snell-server" "$SNELL_BIN" || failed=true
    else
        rm -f "$SNELL_BIN" || failed=true
    fi
    if [[ "$had_service" == "true" ]]; then
        cp -a "${backup_dir}/snell@.service" "$SERVICE_FILE" || failed=true
    else
        rm -f "$SERVICE_FILE" || failed=true
    fi
    if [[ "$had_version" == "true" ]]; then
        cp -a "${backup_dir}/version" "${SNELL_CONF_DIR}/.version" || failed=true
    else
        rm -f "${SNELL_CONF_DIR}/.version" || failed=true
    fi

    local conf
    for conf in "${backup_dir}/configs/"*.conf; do
        [[ -f "$conf" ]] || continue
        cp -a "$conf" "${SNELL_CONF_DIR}/${conf##*/}" || failed=true
    done
    systemctl daemon-reload >/dev/null 2>&1 || failed=true
    for port in "${active_ports[@]+"${active_ports[@]}"}"; do
        systemctl start "snell@${port}" >/dev/null 2>&1 || failed=true
    done

    if [[ "$had_conf_dir" == false ]]; then
        rm -rf -- "$staged_conf_dir" || failed=true
        rm -f -- "$new_version" || failed=true
    fi

    if [[ "$had_user" == "false" ]]; then
        if [[ "$had_conf_dir" == "false" ]]; then
            rm -f "$USER_MARKER" || true
            if rmdir "$SNELL_CONF_DIR" >/dev/null 2>&1; then
                remove_created_account || failed=true
            else
                : > "$USER_MARKER" 2>/dev/null || true
                failed=true
            fi
        else
            warn "已保留新建 snell 用户及归属标记，以维持原配置目录的权限。"
        fi
    fi

    [[ "$failed" == "false" ]]
}

# 回滚不完整时保留安装目录中的备份，供人工恢复。
preserve_core_backup() {
    local preserve_dir=$1 item
    local remaining=()
    for item in "${_CLEANUP_FILES[@]+"${_CLEANUP_FILES[@]}"}"; do
        [[ "$item" == "$preserve_dir" ]] || remaining+=("$item")
    done
    _CLEANUP_FILES=("${remaining[@]+"${remaining[@]}"}")
    warn "恢复备份已保留在: ${preserve_dir}/backup"
}

# 仅在停服/替换事务内使用；变量来自 install_core 的动态作用域。
interrupt_core_install() {
    local rc=$1
    trap '' INT TERM HUP
    warn "核心安装或更新被中断，正在恢复原状态..."
    if rollback_core_install "$backup_dir" "$had_bin" "$had_service" "$had_version" \
        "$had_user" "$had_conf_dir" "${active_ports[@]+"${active_ports[@]}"}"; then
        warn "已恢复旧核心、配置及原运行状态。"
    else
        warn "中断后的自动回滚不完整，请检查 Snell 文件和服务。"
        preserve_core_backup "$tmp_dir"
    fi
    exit "$rc"
}

# 1. 安装/更新 Snell 核心二进制
install_core() {
    CURRENT_ACTION="安装或更新 Snell 核心"
    local arch archive_sha binary_sha local_zip='' zip_name
    if [[ ${VT_SNELL_OFFLINE:-false} == true ]]; then
        read -rp 'Snell 官方 ZIP 路径（回车取消）： ' local_zip || return 2
        local_zip=$(strip_cr "$local_zip")
        [[ -n "$local_zip" ]] || return 2
        zip_name=${local_zip##*/}
        if [[ ! -f "$local_zip" || ! "$zip_name" =~ ^snell-server-v(6[.][0-9]+[.][0-9]+)-linux-(amd64|aarch64)[.]zip$ ]]; then
            snell_error "请使用原文件名的 Snell v6 官方 Linux ZIP。"
            return 1
        fi
        SNELL_VERSION=${BASH_REMATCH[1]}
    else
        resolve_latest_release || return 1
    fi
    if ! IFS=$'\t' read -r arch archive_sha binary_sha < <(get_stable_asset_info) \
        || [[ -z "$arch" || -z "$archive_sha" || -z "$binary_sha" ]]; then
        snell_error "当前架构没有 Snell v${SNELL_VERSION} 官方版本。"
        return 1
    fi
    if [[ -n "$local_zip" ]] && {
        [[ "$zip_name" != "snell-server-v${SNELL_VERSION}-linux-${arch}.zip" ]] ||
        [[ "$archive_sha" == "-" || "$binary_sha" == "-" ]]
    }; then
        snell_error "安装包架构不匹配，或管理脚本没有该版本的预置校验值。"
        return 1
    fi

    local current_ver current_binary_sha=""
    current_ver=$(get_installed_full_ver)
    if [[ -x "$SNELL_BIN" ]]; then
        current_binary_sha=$(sha256sum "$SNELL_BIN" 2>/dev/null | awk '{print $1}' || true)
    fi

    # 未预置哈希的版本使用上次成功安装时记录的本地哈希检查是否被修改。
    local installed_sha=""
    if [[ "$archive_sha" == "-" && -f "${SNELL_CONF_DIR}/.version" && ! -L "${SNELL_CONF_DIR}/.version" ]]; then
        installed_sha=$(sed -n '2p' "${SNELL_CONF_DIR}/.version")
        [[ "$installed_sha" =~ ^[a-f0-9]{64}$ ]] && binary_sha=$installed_sha
    fi
    local expected_service
    expected_service=$(mktemp /tmp/snell_service.XXXXXX) || { snell_error "无法创建服务临时文件"; return 1; }
    _CLEANUP_FILES+=("$expected_service")
    write_service_candidate "$expected_service" || { snell_error "无法生成 systemd 服务"; return 1; }

    if [[ "$current_ver" == "$SNELL_VERSION" ]] \
        && [[ "$current_binary_sha" == "$binary_sha" ]] \
        && [[ -f "$SERVICE_FILE" ]] && cmp -s "$expected_service" "$SERVICE_FILE" \
        && ! core_configs_need_migration; then
        ensure_snell_user || return 1
        secure_config_permissions || { snell_error "修复配置权限失败"; return 1; }
        info "Snell v${SNELL_VERSION} 已是最新，无需更新。"
        return 0
    fi

    if [[ -n "$current_ver" && "${current_ver%%.*}" -gt "${SNELL_VERSION%%.*}" ]]; then
        snell_error "官方页面版本低于已安装主版本，拒绝跨主版本降级，请检查官方发布页。"
        return 1
    fi
    local current_is_newer=false
    if [[ "$current_ver" =~ ^([0-9]+) ]] && [[ "${BASH_REMATCH[1]}" -gt "${SNELL_VERSION%%.*}" ]]; then
        current_is_newer=true
    elif [[ "$current_ver" =~ ^[0-9]+([.][0-9]+)*$ ]] \
        && version_is_older "$SNELL_VERSION" "$current_ver"; then
        current_is_newer=true
    fi

    if [[ -x "$SNELL_BIN" && -z "$current_ver" ]]; then
        warn "已安装核心版本未知，将使用官方版本 v${SNELL_VERSION} 替换。"
        snell_confirm '替换当前核心？' || { printf '已取消。\n'; return 0; }
    elif [[ "$current_is_newer" == "true" ]]; then
        warn "当前为 v${current_ver}，官方最新版本为 v${SNELL_VERSION}；继续将切换版本。"
        snell_confirm '切换核心版本？' || { printf '已取消。\n'; return 0; }
    fi

    if [[ -n "$current_ver" && "${current_ver%%.*}" != "${SNELL_VERSION%%.*}" ]]; then
        warn "即将跨主版本升级至 v${SNELL_VERSION}，请同步升级 Surge 客户端并使用新的客户端配置。v6 不再支持旧 obfs 和 QUIC Proxy Mode。"
        snell_confirm '升级核心？' || { printf '已取消。\n'; return 0; }
    fi

    snell_heading "安装或更新核心 · v${SNELL_VERSION} · ${arch}"
    local tmp_dir archive candidate
    tmp_dir=$(mktemp -d /tmp/snell_install.XXXXXX) || { snell_error "无法创建安装临时目录"; return 1; }
    _CLEANUP_FILES+=("$tmp_dir")
    archive="${tmp_dir}/snell.zip"
    candidate="${tmp_dir}/snell-server"

    local url="${DL_BASE}/snell-server-v${SNELL_VERSION}-linux-${arch}.zip"
    if [[ -n "$local_zip" ]]; then
        cp -- "$local_zip" "$archive" || { snell_error "无法读取本地 Snell 安装包。"; return 1; }
    elif ! curl -fL --proto '=https' --proto-redir '=https' --progress-bar --connect-timeout 15 --max-time 120 -o "$archive" "$url"; then
        snell_error "Snell 下载失败；现有核心和实例未改动。"
        return 1
    fi
    info "正在校验 Snell 发行包..."
    if [[ "$archive_sha" != "-" ]] && ! printf '%s  %s\n' "$archive_sha" "$archive" | sha256sum -c - >/dev/null 2>&1; then
        snell_error "Snell 官方发行包 SHA256 校验失败，已拒绝安装。"
        return 1
    fi
    info "校验通过，正在解压并检查核心..."
    if ! unzip -tq "$archive" >/dev/null 2>&1 || ! unzip -q "$archive" snell-server -d "$tmp_dir" || [[ ! -s "$candidate" ]]; then
        snell_error "Snell 发行包解压失败或缺少二进制。"
        return 1
    fi
    if [[ "$archive_sha" != "-" ]] && ! printf '%s  %s\n' "$binary_sha" "$candidate" | sha256sum -c - >/dev/null 2>&1; then
        snell_error "Snell 二进制 SHA256 校验失败，已拒绝安装。"
        return 1
    fi
    chmod 755 "$candidate" || { snell_error "无法设置 Snell 二进制权限"; return 1; }

    if [[ "$archive_sha" == "-" ]]; then
        warn "此版本尚无脚本预置 SHA256；来源依赖官方 HTTPS，ZIP 完整性检查不等同于发行方签名验证。"
    fi
    local reported_ver
    if ! reported_ver=$(timeout 10 "$candidate" --version 2>&1) \
        || ! printf '%s\n' "$reported_ver" | grep -Eq "(^|[[:space:]])snell-server v${SNELL_VERSION//./\\.}([[:space:]]|$)"; then
        warn "核心无法执行或报告版本与 v${SNELL_VERSION} 不一致，已拒绝安装。"
        printf '%s\n' "$reported_ver" | sed 's/^/  /' >&2
        return 1
    fi
    binary_sha=$(sha256sum "$candidate" | awk '{print $1}')

    local had_bin=false had_service=false had_version=false had_user=false had_conf_dir=false
    [[ -f "$SNELL_BIN" ]] && had_bin=true
    [[ -f "$SERVICE_FILE" ]] && had_service=true
    [[ -f "${SNELL_CONF_DIR}/.version" ]] && had_version=true
    id -u snell &>/dev/null && had_user=true
    [[ -d "$SNELL_CONF_DIR" ]] && had_conf_dir=true

    local first_port='' first_remark='' first_stage_config='' first_stage_remark='' first_start_attempted=false
    if [[ "$had_bin" == false ]]; then
        load_snell_instances || return 1
        if (( ${#SNELL_PORTS[@]} == 0 )); then
            info "首次安装需要创建并启动一个 Snell 实例。"
            first_port=$(read_snell_port) || return $?
            if [[ -e "$SNELL_CONF_DIR/$first_port.conf" || -L "$SNELL_CONF_DIR/$first_port.conf" ||
                  -e "$SNELL_CONF_DIR/.$first_port.remark" || -L "$SNELL_CONF_DIR/.$first_port.remark" ]] ||
               systemctl is-enabled --quiet "snell@$first_port" 2>/dev/null; then
                snell_error "端口 $first_port 已有实例配置或开机启动记录。"
                return 1
            fi
            snell_port_is_free "$first_port" || return 1
            read_snell_remark '备注（可留空）： ' || return 2
            first_remark=$REPLY
        fi
    fi

    local backup_dir="${tmp_dir}/backup"
    mkdir -p "$backup_dir" || { snell_error "无法创建核心备份目录"; return 1; }
    if [[ "$had_bin" == "true" ]] && ! cp -a "$SNELL_BIN" "${backup_dir}/snell-server"; then
        snell_error "无法备份现有 Snell 核心"; return 1
    fi
    if [[ "$had_service" == "true" ]] && ! cp -a "$SERVICE_FILE" "${backup_dir}/snell@.service"; then
        snell_error "无法备份现有 systemd 服务"; return 1
    fi
    if [[ "$had_version" == "true" ]] && ! cp -a "${SNELL_CONF_DIR}/.version" "${backup_dir}/version"; then
        snell_error "无法备份现有版本记录"; return 1
    fi

    # 所有待替换文件先在目标文件系统中准备好，停服后只执行原子重命名。
    local new_bin new_service new_version
    new_bin=$(mktemp "$(dirname "$SNELL_BIN")/.snell-server.new.XXXXXX") \
        || { snell_error "无法创建核心临时文件"; return 1; }
    new_service=$(mktemp "${SYSTEMD_DIR}/.snell@.service.XXXXXX") \
        || { rm -f "$new_bin"; snell_error "无法创建服务临时文件"; return 1; }
    _CLEANUP_FILES+=("$new_bin" "$new_service")
    if ! install -m 755 "$candidate" "$new_bin" \
        || ! install -m 644 "$expected_service" "$new_service"; then
        rm -f "$new_bin" "$new_service"
        snell_error "准备 Snell 核心或 systemd 服务失败"
        return 1
    fi

    if ! ensure_snell_user; then
        rm -f "$new_bin" "$new_service"
        return 1
    fi
    if ! secure_config_permissions; then
        rm -f "$new_bin" "$new_service"
        remove_new_user_on_abort "$had_user" "$had_conf_dir"
        snell_error "配置目录或权限检查失败，现有核心和服务未改动。"
        return 1
    fi
    new_version=$(mktemp "${SNELL_CONF_DIR}/.version.new.XXXXXX") \
        || {
            rm -f "$new_bin" "$new_service"
            remove_new_user_on_abort "$had_user" "$had_conf_dir"
            snell_error "无法创建版本临时文件"
            return 1
        }
    _CLEANUP_FILES+=("$new_version")
    if ! printf '%s\n%s\n' "$SNELL_VERSION" "$binary_sha" > "$new_version" || ! chmod 644 "$new_version"; then
        rm -f "$new_bin" "$new_service" "$new_version"
        remove_new_user_on_abort "$had_user" "$had_conf_dir"
        snell_error "准备版本文件失败"
        return 1
    fi

    local configs=() active_ports=() conf port
    mkdir -p "${backup_dir}/configs" || return 1
    # 配置也在目标文件系统中准备，避免 /tmp 为独立挂载时 mv 退化为复制。
    local staged_conf_dir
    staged_conf_dir=$(mktemp -d "${SNELL_CONF_DIR}/.core-configs.XXXXXX") \
        || { snell_error "无法创建配置暂存目录"; return 1; }
    _CLEANUP_FILES+=("$staged_conf_dir")
    shopt -s nullglob
    configs=("$SNELL_CONF_DIR"/*.conf)
    shopt -u nullglob
    for conf in "${configs[@]+"${configs[@]}"}"; do
        [[ -f "$conf" && ! -L "$conf" ]] || continue
        port=$(basename "$conf" .conf)
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        if [[ "${SNELL_VERSION%%.*}" == 6 ]]; then
            cp -a "$conf" "${backup_dir}/configs/${port}.conf" || return 1
            cp -a "$conf" "${staged_conf_dir}/${port}.conf" || return 1
            if ! sed -E '/^[[:space:]]*obfs(-host|-uri)?[[:space:]]*=/d' "$conf" > "${staged_conf_dir}/${port}.conf"; then return 1; fi
            if [[ -z "$(read_config_value "$conf" mode)" ]]; then
                printf '\nmode = default\n' >> "${staged_conf_dir}/${port}.conf" || return 1
            fi
        fi
        systemctl is-active --quiet "snell@${port}" 2>/dev/null && active_ports+=("$port")
    done

    if [[ -n "$first_port" ]]; then
        first_stage_config="$staged_conf_dir/.first.conf"
        if [[ -n "$first_remark" ]]; then first_stage_remark="$staged_conf_dir/.first.remark"; fi
        if ! write_snell_instance_config "$first_stage_config" "$first_port" "${SNELL_VERSION%%.*}" ||
            { [[ -n "$first_stage_remark" ]] &&
              ! (umask 077; printf '%s\n' "$first_remark" > "$first_stage_remark"); }; then
            rm -rf -- "$staged_conf_dir"
            rm -f -- "$new_version"
            remove_new_user_on_abort "$had_user" "$had_conf_dir"
            snell_error "准备首个实例配置失败。"
            return 1
        fi
    fi

    trap 'interrupt_core_install 130' INT
    trap 'interrupt_core_install 143' TERM
    trap 'interrupt_core_install 129' HUP
    if [[ ${#active_ports[@]} -gt 0 ]]; then
        warn "正在短暂停止 ${#active_ports[@]} 个运行实例以更新核心..."
        for port in "${active_ports[@]+"${active_ports[@]}"}"; do
            if ! systemctl stop "snell@${port}"; then
                warn "实例 ${port} 停止失败，已取消更新。"
                local restore_failed=false
                for port in "${active_ports[@]+"${active_ports[@]}"}"; do
                    systemctl start "snell@${port}" >/dev/null 2>&1 || restore_failed=true
                done
                if [[ "$restore_failed" == "true" ]]; then
                    warn "部分实例运行状态恢复失败，请立即检查。"
                    preserve_core_backup "$tmp_dir"
                fi
                trap 'exit 130' INT
                trap 'exit 143' TERM
                trap - HUP
                return 1
            fi
        done
    fi

    local install_failed=false
    for conf in "${staged_conf_dir}/"*.conf; do
        [[ -f "$conf" ]] || continue
        mv -f "$conf" "${SNELL_CONF_DIR}/${conf##*/}" || install_failed=true
    done
    [[ "$install_failed" == "false" ]] && mv -f "$new_bin" "$SNELL_BIN" || install_failed=true
    [[ "$install_failed" == "false" ]] && mv -f "$new_service" "$SERVICE_FILE" || install_failed=true
    [[ "$install_failed" == "false" ]] && mv -f "$new_version" "${SNELL_CONF_DIR}/.version" || install_failed=true
    [[ "$install_failed" == "false" ]] && systemctl daemon-reload || install_failed=true

    if [[ "$install_failed" == false && -n "$first_port" ]] && ! start_first_snell_instance; then
        install_failed=true
    fi

    if [[ "$install_failed" == "false" ]]; then
        for port in "${active_ports[@]+"${active_ports[@]}"}"; do
            if ! systemctl start "snell@${port}"; then install_failed=true; fi
        done
    fi
    if [[ ${#active_ports[@]} -gt 0 ]]; then sleep 1; fi
    if [[ "$install_failed" == "false" ]]; then
        for port in "${active_ports[@]+"${active_ports[@]}"}"; do
            systemctl is-active --quiet "snell@${port}" || install_failed=true
        done
    fi

    if [[ "$install_failed" == "true" ]]; then
        snell_error '核心安装或服务启动失败，正在恢复原状态。'
        journalctl -u 'snell@*' -n 20 --no-pager 2>/dev/null | sed 's/^/  /' >&2 || true
        rm -f "$new_bin" "$new_service" "$new_version" || true
        trap '' INT TERM HUP
        if rollback_core_install "$backup_dir" "$had_bin" "$had_service" "$had_version" \
            "$had_user" "$had_conf_dir" "${active_ports[@]+"${active_ports[@]}"}"; then
            warn "更新失败，已恢复旧核心及原运行状态。"
        else
            warn "自动回滚不完整，请立即检查 Snell 文件和服务。"
            preserve_core_backup "$tmp_dir"
        fi
        trap 'exit 130' INT
        trap 'exit 143' TERM
        trap - HUP
        return 1
    fi

    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap - HUP
    if [[ -n "$first_port" ]]; then
        snell_success "Snell v${SNELL_VERSION} 已安装，实例 $first_port 已启动。"
        show_single_config "$first_port" || warn "客户端配置展示失败，可从「查看与分享」获取。"
    else
        snell_success "Snell v${SNELL_VERSION} 已安装。请运行 snell list 查看客户端配置。"
    fi
}

start_first_snell_instance() {
    local unit="snell@$first_port" main_pid sockets
    snell_port_is_free "$first_port" || return 1
    ln -T -- "$first_stage_config" "$SNELL_CONF_DIR/$first_port.conf" || return 1
    if [[ -n "$first_stage_remark" ]]; then
        ln -T -- "$first_stage_remark" "$SNELL_CONF_DIR/.$first_port.remark" || return 1
    fi
    first_start_attempted=true
    systemctl enable "$unit" >/dev/null || return 1
    systemctl start "$unit" || return 1
    sleep 1
    systemctl is-active --quiet "$unit" || return 1
    main_pid=$(systemctl show -p MainPID --value "$unit") || return 1
    [[ "$main_pid" =~ ^[1-9][0-9]*$ ]] || return 1
    sockets=$(ss -H -ltnp "sport = :$first_port") || return 1
    grep -Fq "pid=$main_pid," <<< "$sockets"
}

read_snell_port() {
    local port
    while read -rp '请输入实例端口（1–65535，0 取消）： ' port; do
        port=$(strip_cr "$port")
        if [[ "$port" =~ ^[0-9]{1,5}$ ]]; then
            port=$((10#$port))
            (( port != 0 )) || return 2
            if (( port <= 65535 )); then printf '%s\n' "$port"; return 0; fi
        fi
        warn '端口号无效，请输入 1–65535。'
    done
    return 2
}

snell_port_is_free() {
    local port=$1 occupied
    if ! occupied=$(ss -H -ltnup "sport = :$port"); then
        snell_error "无法检查端口 $port 是否被占用。"
        return 1
    fi
    if [[ -n "$occupied" ]]; then
        warn "端口 $port 已被其他进程占用。"
        printf '%s\n' "$occupied" | sed 's/^/  /'
        return 1
    fi
}

write_snell_instance_config() {
    local path=$1 port=$2 major=$3 psk
    local protocol_settings="obfs = off" listen_address="::0:$port"
    psk=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null | head -c 32 || true)
    if [[ ${#psk} -ne 32 ]]; then
        snell_error "PSK 生成失败，请检查 /dev/urandom 是否可用。"
        return 1
    fi
    if [[ "$major" == 6 ]]; then
        protocol_settings=$'mode = default\ndns-ip-preference = default'
        listen_address="0.0.0.0:$port,[::]:$port"
    fi
    if ! cat > "$path" <<EOF
[snell-server]
listen = ${listen_address}
psk = ${psk}
ipv6 = true
tfo = true
${protocol_settings}
dns = 1.1.1.1, 8.8.8.8, 2001:4860:4860::8888
EOF
    then
        return 1
    fi
    chown root:snell "$path" && chmod 640 "$path"
}

read_snell_remark() {
    local LC_ALL=C.UTF-8
    while read -rp "$1"; do
        REPLY=${REPLY%$'\r'}
        if [[ "$REPLY" != *[[:cntrl:]]* && ${#REPLY} -le 240 ]]; then return 0; fi
        warn "备注最多 240 字符，请移除控制字符。"
    done
    return 1
}

snell_remark() {
    local file="$SNELL_CONF_DIR/.$1.remark" note='' LC_ALL=C.UTF-8
    if [[ -e "$file" || -L "$file" ]]; then
        [[ -f "$file" && ! -L "$file" ]] && note=$(cat -- "$file") || return 1
    fi
    printf '%s\n' "${note//[[:cntrl:]]/ }"
}

stage_snell_remark() {
    local stage
    stage=$(mktemp "$SNELL_CONF_DIR/.remark.XXXXXX") || return 1
    if ! printf '%s\n' "$1" > "$stage"; then rm -f -- "$stage"; return 1; fi
    printf '%s\n' "$stage"
}

rewrite_snell_listen_port() {
    # 只改唯一的 listen 项。支持旧单地址和 v6 多地址，每个地址须使用原端口。
    awk -v old="$2" -v new="$3" '
        /^[[:space:]]*listen[[:space:]]*=/ {
            seen++
            split_at = index($0, "=")
            count = split(substr($0, split_at + 1), addresses, ",")
            for (i = 1; i <= count; i++) {
                if (addresses[i] !~ (":" old "[[:space:]]*$")) exit 1
                sub(":" old "[[:space:]]*$", ":" new, addresses[i])
            }
            printf "%s", substr($0, 1, split_at)
            for (i = 1; i <= count; i++) printf "%s%s", (i > 1 ? "," : ""), addresses[i]
            printf "\n"
            next
        }
        { print }
        END { if (seen != 1 || count == 0) exit 1 }
    ' "$1"
}

# 迁移时先验证新实例，再停旧实例。旧文件留在同文件系统的恢复目录直到提交。
rollback_snell_move() {
    local failed=false
    if [[ "$new_start_attempted" == true ]] && ! systemctl stop "$new_unit"; then
        failed=true
    fi
    if [[ "$new_enable_attempted" == true ]] && ! systemctl disable "${enable_args[@]}" "$new_unit"; then
        failed=true
    fi
    if [[ "$failed" == false ]]; then
        if [[ "$new_conf" -ef "$recovery/new.conf" ]]; then rm -f -- "$new_conf" || failed=true; fi
        if [[ "$new_note" -ef "$recovery/new.remark" ]]; then rm -f -- "$new_note" || failed=true; fi
    fi
    if [[ -f "$recovery/old.conf" ]]; then
        mv -fT -- "$recovery/old.conf" "$old_conf" || failed=true
    fi
    if [[ -f "$recovery/old.remark" ]]; then
        mv -fT -- "$recovery/old.remark" "$old_note" || failed=true
    fi
    if [[ "$old_disable_attempted" == true ]] && ! systemctl enable "${enable_args[@]}" "$old_unit"; then
        failed=true
    fi
    if [[ "$old_stop_attempted" == true ]] && ! systemctl start "$old_unit"; then
        failed=true
    fi
    if [[ "$failed" == true ]]; then
        snell_error "回滚未完成，请检查 $old_unit、$new_unit 和恢复目录 $recovery。"
        return 1
    fi
    rm -rf -- "$recovery" || return 1
    snell_success '原实例配置和服务状态已恢复。'
}

interrupt_snell_move() {
    trap '' INT TERM HUP
    rollback_snell_move || true
    exit "$1"
}

apply_snell_move() {
    # 标记在外部命令之前设置，以覆盖命令部分成功后返回失败的情况。
    ln -T -- "$recovery/new.conf" "$new_conf" || return 1
    if [[ -f "$recovery/new.remark" ]]; then
        ln -T -- "$recovery/new.remark" "$new_note" || return 1
    fi
    if [[ "$old_active" == active ]]; then
        new_start_attempted=true
        systemctl start "$new_unit" || return 1
        sleep 1
        systemctl is-active --quiet "$new_unit" || return 1
        local sockets
        sockets=$(ss -H -ltn "sport = :$new_port") && [[ -n "$sockets" ]] || return 1
    fi
    if [[ "$old_enabled" == enabled* ]]; then
        new_enable_attempted=true
        systemctl enable "${enable_args[@]}" "$new_unit" || return 1
    fi
    if [[ "$old_active" == active ]]; then
        old_stop_attempted=true
        systemctl stop "$old_unit" || return 1
    fi
    if [[ "$old_enabled" == enabled* ]]; then
        old_disable_attempted=true
        systemctl disable "${enable_args[@]}" "$old_unit" || return 1
    fi
    if [[ -f "$old_note" ]]; then
        mv -fT -- "$old_note" "$recovery/old.remark" || return 1
    fi
    mv -fT -- "$old_conf" "$recovery/old.conf" || return 1
}

move_snell_instance() {
    local old_port=$1 new_port=$2 remark=$3
    local old_conf="$SNELL_CONF_DIR/$old_port.conf" new_conf="$SNELL_CONF_DIR/$new_port.conf"
    local old_note="$SNELL_CONF_DIR/.$old_port.remark" new_note="$SNELL_CONF_DIR/.$new_port.remark"
    local old_unit="snell@$old_port.service" new_unit="snell@$new_port.service"
    local old_def new_def old_active new_active old_enabled new_enabled recovery occupied
    local new_start_attempted=false new_enable_attempted=false old_stop_attempted=false old_disable_attempted=false
    local -a enable_args=()
    [[ ! -e "$new_conf" && ! -L "$new_conf" && ! -e "$new_note" && ! -L "$new_note" ]] || {
        snell_error "新端口已有实例配置或备注。"; return 1;
    }
    old_def=$(systemctl show -p FragmentPath -p DropInPaths "$old_unit") &&
        new_def=$(systemctl show -p FragmentPath -p DropInPaths "$new_unit") || return 1
    if [[ "$old_def" != "$new_def" ]] || ! grep -Fxq "FragmentPath=$SERVICE_FILE" <<< "$old_def"; then
        snell_error "两端口使用了不同的 systemd 实例定义，请手动迁移。"
        return 1
    fi
    old_active=$(systemctl show -p ActiveState --value "$old_unit") &&
        new_active=$(systemctl show -p ActiveState --value "$new_unit") &&
        old_enabled=$(systemctl show -p UnitFileState --value "$old_unit") &&
        new_enabled=$(systemctl show -p UnitFileState --value "$new_unit") || return 1
    if [[ ! "$old_active" =~ ^(active|inactive|failed)$ || "$new_active" != inactive ||
        ! "$old_enabled" =~ ^(enabled|enabled-runtime|disabled|static|indirect)$ ||
        ! "$new_enabled" =~ ^(disabled|static|indirect)$ ]]; then
        snell_error "无法安全继承当前服务状态，暂未迁移。"
        return 1
    fi
    [[ "$old_enabled" != enabled-runtime ]] || enable_args=(--runtime)
    if ! occupied=$(ss -H -ltnu "sport = :$new_port"); then
        snell_error "无法检查新端口占用。"
        return 1
    fi
    if [[ -n "$occupied" ]]; then
        snell_error "新端口 $new_port 已被占用。"
        return 1
    fi
    recovery=$(mktemp -d "$SNELL_CONF_DIR/.port-move.XXXXXX") || return 1
    if ! rewrite_snell_listen_port "$old_conf" "$old_port" "$new_port" > "$recovery/new.conf" ||
        ! chown --reference="$old_conf" "$recovery/new.conf" ||
        ! chmod --reference="$old_conf" "$recovery/new.conf" ||
        { [[ -n "$remark" ]] && ! (umask 077; printf '%s\n' "$remark" > "$recovery/new.remark"); }; then
        rm -rf -- "$recovery"
        snell_error "无法生成新配置。listen 中的地址必须使用同一原端口。"
        return 1
    fi

    trap 'interrupt_snell_move 130' INT
    trap 'interrupt_snell_move 143' TERM
    trap 'interrupt_snell_move 129' HUP
    local rc=0
    if ! apply_snell_move; then
        trap '' INT TERM HUP
        rollback_snell_move || true
        rc=1
    fi
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap - HUP
    (( rc == 0 )) || return "$rc"
    rm -rf -- "$recovery" || warn "迁移成功，恢复目录清理失败：$recovery"
    snell_success "端口已改为 $new_port，请更新客户端配置。"
}

edit_snell_instance() {
    local port=$1 expected=$2 note="$SNELL_CONF_DIR/.$1.remark"
    local current_remark remark new_port occupied stage
    validate_instance_selection "$port" "$expected" || return 1
    current_remark=$(snell_remark "$port") || { snell_error "无法读取当前备注。"; return 1; }
    printf '当前端口：%s\n当前备注：%s\n' "$port" "${current_remark:-未填写}"
    while read -rp "新端口（回车保留 $port，0 取消）： " new_port; do
        new_port=$(strip_cr "$new_port")
        new_port=${new_port:-$port}
        if [[ "$new_port" =~ ^[0-9]{1,5}$ ]]; then
            new_port=$((10#$new_port))
            (( new_port != 0 )) || return 2
            if (( new_port <= 65535 )); then break; fi
        fi
        warn '端口号无效，请输入 1–65535。'
    done
    [[ "$new_port" =~ ^[0-9]{1,5}$ ]] && (( new_port >= 1 && new_port <= 65535 )) || return 2
    if [[ "$new_port" != "$port" ]]; then
        occupied=$(ss -H -ltnu "sport = :$new_port") || { snell_error "无法检查端口占用。"; return 1; }
        if [[ -n "$occupied" || -e "$SNELL_CONF_DIR/$new_port.conf" || -L "$SNELL_CONF_DIR/$new_port.conf" ]]; then
            snell_error "新端口 $new_port 已被占用。"
            return 1
        fi
    fi
    read_snell_remark '新备注（回车保留，输入 - 清空）： ' || return 2
    case "$REPLY" in
        '') remark=$current_remark ;;
        -) remark='' ;;
        *) remark=$REPLY ;;
    esac
    if [[ "$new_port" == "$port" && "$remark" == "$current_remark" ]]; then
        printf '没有修改。\n'
        return 0
    fi
    if [[ "$new_port" != "$port" ]]; then printf '端口  %s → %s\n' "$port" "$new_port"; fi
    if [[ "$remark" != "$current_remark" ]]; then
        printf '备注  %s → %s\n' "${current_remark:-未填写}" "${remark:-未填写}"
    fi
    snell_confirm '保存修改？' || { printf '已取消。\n'; return 2; }
    validate_instance_selection "$port" "$expected" || return 1
    if [[ "$new_port" != "$port" ]]; then
        move_snell_instance "$port" "$new_port" "$remark"
    else
        if [[ -n "$remark" ]]; then
            stage=$(stage_snell_remark "$remark") || return 1
            _CLEANUP_FILES+=("$stage")
            mv -fT -- "$stage" "$note" || return 1
        else
            rm -f -- "$note" || return 1
        fi
        snell_success '备注已保存。'
    fi
}

# 2. 添加新实例 (多实例逻辑)
add_instance() {
    CURRENT_ACTION="添加 Snell 实例"
    if [[ ! -x "$SNELL_BIN" || ! -f "$SERVICE_FILE" ]]; then
        snell_error "Snell 核心或 systemd 服务未安装，请先在「组件维护」安装。"
        return 1
    fi
    snell_heading '添加实例'

    # 端口输入与检查
    local port conf existing=false
    while true; do
        port=$(read_snell_port) || return $?
        conf="${SNELL_CONF_DIR}/${port}.conf"

        if [[ -f "$conf" ]]; then
            warn "端口 $port 的配置文件已存在!"
            if snell_confirm '覆盖原实例？'; then
                existing=true
                break
            fi
        else
            snell_port_is_free "$port" || return 1
            break
        fi
    done

    ensure_snell_user || return 1
    secure_config_permissions || { snell_error "无法确认配置目录权限"; return 1; }

    local tmp_conf backup_conf remark='' tmp_remark=''
    tmp_conf=$(mktemp "${SNELL_CONF_DIR}/.${port}.conf.new.XXXXXX") \
        || { snell_error "无法创建配置临时文件"; return 1; }
    backup_conf=$(mktemp /tmp/snell_conf_backup.XXXXXX) \
        || { snell_error "无法创建配置备份"; return 1; }
    _CLEANUP_FILES+=("$tmp_conf" "$backup_conf")

    if [[ ${1:-} == menu ]]; then
        read_snell_remark '备注（可留空）： ' || return 2
        remark=$REPLY
    fi
    if [[ -n "$remark" ]]; then
        tmp_remark=$(stage_snell_remark "$remark") || return 1
        _CLEANUP_FILES+=("$tmp_remark")
    fi

    if [[ "$existing" == "true" ]] && ! cp -a "$conf" "$backup_conf"; then
        snell_error "无法备份端口 ${port} 的原配置"
        return 1
    fi

    if ! write_snell_instance_config "$tmp_conf" "$port" "$(get_installed_major_ver)"; then
        snell_error "生成端口 ${port} 配置失败。"
        return 1
    fi

    local was_active=false was_enabled=false
    systemctl is-active --quiet "snell@${port}" 2>/dev/null && was_active=true
    systemctl is-enabled --quiet "snell@${port}" 2>/dev/null && was_enabled=true

    if ! mv -f "$tmp_conf" "$conf"; then
        snell_error "替换端口 ${port} 配置失败"
        return 1
    fi

    local start_failed=false
    systemctl enable "snell@${port}" >/dev/null 2>&1 || start_failed=true
    [[ "$start_failed" == "false" ]] && systemctl restart "snell@${port}" || start_failed=true
    sleep 1
    [[ "$start_failed" == "false" ]] \
        && systemctl is-active --quiet "snell@${port}" || start_failed=true

    if [[ "$start_failed" == false && -n "$tmp_remark" ]] &&
        ! mv -fT -- "$tmp_remark" "$SNELL_CONF_DIR/.$port.remark"; then
        warn "保存实例备注失败。"
        start_failed=true
    fi
    if [[ "$start_failed" == "true" ]]; then
        snell_error "实例 ${port} 启动失败，正在恢复原状态。"
        systemctl stop "snell@${port}" >/dev/null 2>&1 || true
        if [[ "$existing" == "true" ]]; then
            cp -a "$backup_conf" "$conf" || warn "原配置恢复失败"
        else
            rm -f "$conf" || warn "失败配置清理失败"
        fi
        if [[ "$was_enabled" == "true" ]]; then
            systemctl enable "snell@${port}" >/dev/null 2>&1 || warn "原开机启动状态恢复失败"
        else
            systemctl disable "snell@${port}" >/dev/null 2>&1 || true
        fi
        if [[ "$was_active" == "true" ]]; then
            systemctl start "snell@${port}" >/dev/null 2>&1 || warn "原实例运行状态恢复失败"
        fi
        journalctl -u "snell@${port}" -n 20 --no-pager 2>/dev/null | sed 's/^/  /' >&2 || true
        return 1
    fi

    snell_success "实例 $port 已启动。"
    [[ "$existing" == "true" ]] && warn "PSK 已更换，请同步更新客户端配置。"
    show_single_config "$port" || warn "实例已运行，但客户端配置展示失败。"
}

# 3. 删除实例
del_instance() {
    CURRENT_ACTION="删除 Snell 实例"
    local target_port=${1:-} expected=${2:-} choice
    if [[ -z "$target_port" ]]; then
        load_snell_instances || return 1
        list_snell_instances || return 1
        choice=$(select_snell_instance) || return 0
        target_port=${SNELL_PORTS[choice - 1]}
        expected=${SNELL_SNAPSHOTS[choice - 1]}
    fi
    validate_instance_selection "$target_port" "$expected" || return 1

    if snell_confirm "删除端口 $target_port 上的实例？"; then
        validate_instance_selection "$target_port" "$expected" || return 1
        local was_active=false was_enabled=false
        systemctl is-active --quiet "snell@${target_port}" 2>/dev/null && was_active=true
        systemctl is-enabled --quiet "snell@${target_port}" 2>/dev/null && was_enabled=true

        if [[ "$was_active" == "true" ]] && ! systemctl stop "snell@${target_port}"; then
            snell_error "实例 ${target_port} 停止失败，配置未删除。"
            return 1
        fi
        if [[ "$was_enabled" == "true" ]] \
            && ! systemctl disable "snell@${target_port}" >/dev/null 2>&1; then
            warn "实例 ${target_port} 取消开机启动失败，配置未删除。"
            if [[ "$was_active" == "true" ]] \
                && ! systemctl start "snell@${target_port}" >/dev/null 2>&1; then
                warn "实例 ${target_port} 原运行状态恢复失败，请立即检查。"
            fi
            return 1
        fi
        if ! rm -f "${SNELL_CONF_DIR}/${target_port}.conf"; then
            warn "实例 ${target_port} 配置删除失败，正在恢复服务状态。"
            if [[ "$was_enabled" == "true" ]]; then
                systemctl enable "snell@${target_port}" >/dev/null 2>&1 || warn "原开机启动状态恢复失败"
            fi
            if [[ "$was_active" == "true" ]]; then
                systemctl start "snell@${target_port}" >/dev/null 2>&1 || warn "原运行状态恢复失败"
            fi
            return 1
        fi
        if ! rm -f -- "$SNELL_CONF_DIR/.$target_port.remark"; then
            snell_error "实例已删除，备注清理失败。"
            return 1
        fi
        snell_success "实例 $target_port 已删除。"
    else
        echo "已取消。"
    fi
}

validate_ipv4() {
    local ip=$1 octet
    [[ "$ip" =~ ^[0-9]+([.][0-9]+){3}$ ]] || return 1
    local IFS=.
    local -a octets
    read -ra octets <<< "$ip"
    [[ ${#octets[@]} -eq 4 ]] || return 1
    for octet in "${octets[@]}"; do
        [[ ${#octet} -le 3 ]] || return 1
        ((10#$octet <= 255)) || return 1
    done
}

get_public_ipv4() {
    local endpoint ip
    if [[ ${VT_SNELL_OFFLINE:-false} == true ]]; then
        printf '%s\n' YOUR_IP
        return
    fi
    for endpoint in https://api.ipify.org https://ip.sb; do
        ip=$(curl -fsS4 --connect-timeout 3 --max-time 5 "$endpoint" 2>/dev/null || true)
        ip=$(printf '%s' "$ip" | tr -d '\r\n[:space:]')
        if validate_ipv4 "$ip"; then
            echo "$ip"
            return 0
        fi
    done
    echo "YOUR_IP"
}

read_config_value() {
    local file=$1 key=$2
    grep -m1 -E "^[[:space:]]*${key}[[:space:]]*=" "$file" 2>/dev/null \
        | cut -d= -f2- | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' || true
}

format_client_config() {
    local port=$1 ip=$2 display=${3:-surge}
    local conf="${SNELL_CONF_DIR}/${port}.conf"
    local key snell_ver obfs extra=""
    key=$(read_config_value "$conf" psk)
    snell_ver=$(get_installed_major_ver)
    obfs=$(read_config_value "$conf" obfs)

    if [[ -z "$key" || ! "$snell_ver" =~ ^[56]$ ]]; then
        warn "端口 ${port} 的 PSK 无效或核心版本不受支持，请先检查并更新核心。" >&2
        return 1
    fi
    if [[ "$snell_ver" == 6 ]]; then
        [[ "${obfs:-off}" == off ]] || { warn "v6 不支持 obfs，请更新核心以迁移配置。" >&2; return 1; }
        local mode
        mode=$(read_config_value "$conf" mode)
        case "${mode:-default}" in
            default|unshaped|unsafe-raw) extra=", mode=${mode:-default}" ;;
            *) warn "端口 ${port} 的 mode 无效: ${mode}" >&2; return 1 ;;
        esac
    else
        case "${obfs:-off}" in
            off) ;;
            http) extra=", obfs=http" ;;
            *) warn "端口 ${port} 使用 v5 不支持的混淆模式: ${obfs}" >&2; return 1 ;;
        esac
    fi

    if [[ "$display" == details ]]; then
        printf '地址：%s\n端口：%s\nPSK：%s\n' "$ip" "$port" "$key"
        if [[ "$snell_ver" == 6 ]]; then
            printf 'Mode：%s\n' "${mode:-default}"
        else
            printf 'Obfs：%s\n' "${obfs:-off}"
        fi
        printf '\n客户端配置\n'
    fi
    printf 'snell-%s = snell, %s, %s, psk=%s, version=%s, tfo=true, reuse=true%s\n' \
        "$port" "$ip" "$port" "$key" "$snell_ver" "$extra"
}

# 4. 查看所有配置
show_all_configs() {
    local configs=()
    shopt -s nullglob
    configs=("$SNELL_CONF_DIR"/*.conf)
    shopt -u nullglob
    if [[ ${#configs[@]} -eq 0 ]]; then
        warn "暂无实例配置。"
        return 0
    fi

    local ip
    ip=$(get_public_ipv4)

    snell_heading '客户端配置'
    for conf in "${configs[@]+"${configs[@]}"}"; do
        [[ -f "$conf" && ! -L "$conf" ]] || continue
        local p
        p=$(basename "$conf" .conf)
        [[ "$p" =~ ^[0-9]+$ ]] || continue
        local status
        status=$(get_instance_status "$p")

        printf '端口：%s  状态：%b\n' "$p" "$status"
        if format_client_config "$p" "$ip" details; then
            echo
        fi
        snell_rule
    done
    [[ "$ip" == "YOUR_IP" ]] && warn "未能获取公网 IPv4，请自行确认服务器地址。"
    return 0
}

show_single_config() {
    local port=$1 expected=${2:-}
    local conf="${SNELL_CONF_DIR}/${port}.conf"
    local ip remark
    [[ -f "$conf" && ! -L "$conf" ]] || return 1
    ip=$(get_public_ipv4)
    if [[ -n "$expected" ]]; then validate_instance_selection "$port" "$expected" || return 1; fi
    remark=$(snell_remark "$port") || remark='备注无法读取'

    snell_heading "端口 $port 客户端配置"
    printf '备注：%s\n' "${remark:-未填写}"
    format_client_config "$port" "$ip" details || return 1
    if [[ "$ip" == "YOUR_IP" ]]; then
        warn "请用服务器可访问的地址替换 YOUR_IP。"
    fi
    return 0
}

# 更新管理脚本
update_script() {
    CURRENT_ACTION="更新 Snell 管理脚本"
    if [[ ${VT_SNELL_OFFLINE:-false} == true ]]; then
        snell_error "管理脚本在线更新需要 GitHub，请上传新版 snell.sh。"
        return 1
    fi
    echo
    snell_heading '更新管理脚本'
    printf '当前版本：v%s\n远程地址：%s\n' "$SCRIPT_VERSION" "$SCRIPT_URL"
    echo

    local tmp_script
    tmp_script=$(mktemp "${SCRIPT_PATH}.update.XXXXXX") \
        || { snell_error "无法创建更新临时文件"; return 1; }
    _CLEANUP_FILES+=("$tmp_script")

    if ! curl -fL --progress-bar -o "$tmp_script" --connect-timeout 8 --max-time 30 "$(fresh_script_url)"; then
        snell_error "下载失败，请检查网络；现有脚本未被覆盖。"
        return 1
    fi
    if ! validate_script_candidate "$tmp_script"; then
        snell_error "远程脚本格式或 Bash 语法校验失败，现有脚本未被覆盖。"
        return 1
    fi

    # 提取远程版本号
    local remote_ver installed_ver=""
    remote_ver=$(grep '^SCRIPT_VERSION=' "$tmp_script" | head -1 | cut -d'"' -f2 || true)
    if [[ -f "$SCRIPT_PATH" ]]; then
        installed_ver=$(grep '^SCRIPT_VERSION=' "$SCRIPT_PATH" 2>/dev/null | head -1 | cut -d'"' -f2 || true)
    fi

    if version_is_older "$remote_ver" "$SCRIPT_VERSION" \
        || { [[ "$installed_ver" =~ ^[0-9]+([.][0-9]+)*$ ]] \
            && version_is_older "$remote_ver" "$installed_ver"; }; then
        rm -f "$tmp_script"
        snell_error "拒绝降级：远端 v${remote_ver} 低于当前或已安装版本。"
        return 1
    fi

    if [[ "$remote_ver" == "$SCRIPT_VERSION" ]] && cmp -s "$tmp_script" "$SCRIPT_PATH"; then
        info "已是最新版本 (v${SCRIPT_VERSION})，无需更新。"
        rm -f "$tmp_script"
        return
    elif [[ "$remote_ver" == "$SCRIPT_VERSION" ]]; then
        warn "检测到同版本内容修订，将继续更新。"
    else
        info "发现新版本 v${remote_ver}。"
    fi

    if ! chmod 755 "$tmp_script" || ! mv -f "$tmp_script" "$SCRIPT_PATH"; then
        snell_error "脚本替换失败，原快捷命令未完整更新。"
        return 1
    fi
    snell_success '管理脚本已更新，正在重新加载。'
    echo
    exec 9>&-
    exec "$SCRIPT_PATH" || { snell_error "新脚本启动失败，请手动运行: ${SCRIPT_PATH}"; return 1; }
}

# 彻底卸载
uninstall_all() {
    CURRENT_ACTION="卸载 Snell"
    if [[ -L "$SNELL_CONF_DIR" || ( -e "$SNELL_CONF_DIR" && ! -d "$SNELL_CONF_DIR" ) ]]; then
        snell_error "拒绝卸载：Snell 配置路径不是普通目录，请先人工检查 ${SNELL_CONF_DIR}。"
        return 1
    fi
    local confirm
    snell_heading '卸载 Snell'
    warn '将删除核心和全部实例配置。'
    if ! read -rp '请输入 yes 确认卸载： ' confirm || [[ $(strip_cr "$confirm") != [yY][eE][sS] ]]; then
        printf '已取消。\n'
        return 0
    fi
    
    local configs=() ports=() active_ports=() enabled_ports=() conf port
    shopt -s nullglob
    configs=("$SNELL_CONF_DIR"/*.conf)
    shopt -u nullglob
    for conf in "${configs[@]+"${configs[@]}"}"; do
        [[ -f "$conf" && ! -L "$conf" ]] || continue
        port=$(basename "$conf" .conf)
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        ports+=("$port")
    done
    local unit link
    while read -r link; do
        unit=$(basename "$link")
        if [[ "$unit" =~ ^snell@([0-9]+)[.]service$ ]]; then
            port="${BASH_REMATCH[1]}"
            local known=false known_port
            for known_port in "${ports[@]+"${ports[@]}"}"; do
                [[ "$known_port" == "$port" ]] && known=true
            done
            [[ "$known" == "true" ]] || ports+=("$port")
        fi
    done < <(find "$SYSTEMD_DIR" -type l -name 'snell@*.service' 2>/dev/null)
    while read -r unit; do
        if [[ "$unit" =~ ^snell@([0-9]+)[.]service$ ]]; then
            port="${BASH_REMATCH[1]}"
            local known=false known_port
            for known_port in "${ports[@]+"${ports[@]}"}"; do
                [[ "$known_port" == "$port" ]] && known=true
            done
            [[ "$known" == "true" ]] || ports+=("$port")
        fi
    done < <(systemctl list-units 'snell@*.service' --all --no-legend 2>/dev/null | awk '{print $1}')
    for port in "${ports[@]+"${ports[@]}"}"; do
        systemctl is-active --quiet "snell@${port}" 2>/dev/null && active_ports+=("$port")
        systemctl is-enabled --quiet "snell@${port}" 2>/dev/null && enabled_ports+=("$port")
    done

    for port in "${active_ports[@]+"${active_ports[@]}"}"; do
        if ! systemctl stop "snell@${port}"; then
            warn "实例 ${port} 停止失败，已取消卸载；任何文件都未删除。"
            local restore_failed=false
            for port in "${active_ports[@]+"${active_ports[@]}"}"; do
                systemctl start "snell@${port}" >/dev/null 2>&1 || restore_failed=true
            done
            [[ "$restore_failed" == "true" ]] && snell_error "部分实例运行状态恢复失败，请立即检查。"
            return 1
        fi
    done
    for port in "${enabled_ports[@]+"${enabled_ports[@]}"}"; do
        if ! systemctl disable "snell@${port}" >/dev/null 2>&1; then
            warn "实例 ${port} 取消开机启动失败，已取消卸载。"
            local restore_failed=false
            for port in "${enabled_ports[@]+"${enabled_ports[@]}"}"; do
                systemctl enable "snell@${port}" >/dev/null 2>&1 || restore_failed=true
            done
            for port in "${active_ports[@]+"${active_ports[@]}"}"; do
                systemctl start "snell@${port}" >/dev/null 2>&1 || restore_failed=true
            done
            [[ "$restore_failed" == "true" ]] && snell_error "部分实例原状态恢复失败，请立即检查。"
            return 1
        fi
    done

    local remove_user=false failed=false
    [[ -f "$USER_MARKER" && ! -L "$USER_MARKER" ]] && remove_user=true

    rm -f "$SERVICE_FILE" || failed=true
    systemctl daemon-reload >/dev/null 2>&1 || failed=true
    systemctl reset-failed 'snell@*' >/dev/null 2>&1 || true
    rm -rf "$SNELL_CONF_DIR" || failed=true
    rm -f "$SNELL_BIN" || failed=true
    rm -f "$SCRIPT_PATH" || failed=true

    if [[ "$remove_user" == "true" ]]; then
        if ! remove_created_account; then
            warn "删除脚本创建的 snell 系统账户失败，已保留归属标记供重试。"
            if install -d -o root -g root -m 700 "$SNELL_CONF_DIR" \
                && : > "$USER_MARKER" \
                && chown root:root "$USER_MARKER" \
                && chmod 600 "$USER_MARKER"; then
                :
            else
                warn "恢复 Snell 用户归属标记失败，请手动检查 snell 用户和用户组。"
            fi
            failed=true
        fi
    elif id -u snell &>/dev/null; then
        info "保留既有 snell 用户（无法确认由本脚本创建）。"
    fi

    [[ ! -e "$SERVICE_FILE" && ! -e "$SNELL_CONF_DIR" \
        && ! -e "$SNELL_BIN" && ! -e "$SCRIPT_PATH" ]] || failed=true
    for port in "${ports[@]+"${ports[@]}"}"; do
        systemctl is-active --quiet "snell@${port}" 2>/dev/null && failed=true
    done
    if find "$SYSTEMD_DIR" -type l -name 'snell@*.service' -print -quit 2>/dev/null | grep -q .; then
        warn "检测到 Snell 实例开机启动链接残留。"
        failed=true
    fi

    if [[ "$failed" == "true" ]]; then
        snell_error "Snell 卸载未完全完成，请根据上方信息检查残留。"
        return 1
    fi

    snell_success 'Snell 已卸载。'
    exit 0
}

configure_snell_colors() {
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

snell_columns() {
    local size
    if [[ -t 0 ]] && size=$(stty size 2>/dev/null) &&
        [[ "$size" =~ ^[0-9]+[[:space:]]+([1-9][0-9]{0,4})$ ]]; then
        printf '%s\n' "${BASH_REMATCH[1]}"
    else
        printf '80\n'
    fi
}

short_snell_remark() {
    local text=$1 limit=$2 width low=0 high mid
    local -x LC_ALL=C.UTF-8
    (( limit > 1 )) || return 0
    width=$(printf '%s' "$text" | wc -L) || return 1
    if (( width <= limit )); then
        printf '%s' "$text"
        return
    fi
    high=${#text}
    while (( low < high )); do
        mid=$(((low + high + 1) / 2))
        width=$(printf '%s' "${text:0:mid}" | wc -L) || return 1
        if (( width < limit )); then low=$mid; else high=$((mid - 1)); fi
    done
    printf '%s…' "${text:0:low}"
}

load_snell_instances() {
    SNELL_PORTS=()
    SNELL_SNAPSHOTS=()
    local conf port snapshot
    for conf in "$SNELL_CONF_DIR"/*.conf; do
        [[ -f "$conf" && ! -L "$conf" ]] || continue
        port=${conf##*/}; port=${port%.conf}
        [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || continue
        snapshot=$(sha256sum -- "$conf") || return 1
        SNELL_PORTS+=("$port")
        SNELL_SNAPSHOTS+=("$snapshot")
    done
}

validate_instance_selection() {
    local port=$1 expected=$2 conf="$SNELL_CONF_DIR/$1.conf" snapshot
    if [[ "$port" =~ ^[1-9][0-9]{0,4}$ && -f "$conf" && ! -L "$conf" ]] &&
        snapshot=$(sha256sum -- "$conf") && [[ "$snapshot" == "$expected" ]]; then
        return 0
    fi
    snell_error "实例已发生变化，请返回列表重新选择。"
    return 1
}

list_snell_instances() {
    local columns i port status remark
    if (( ${#SNELL_PORTS[@]} == 0 )); then
        printf '%b暂无实例。%b\n' "$YELLOW" "$PLAIN"
        return
    fi
    columns=$(snell_columns)
    if (( columns >= 42 )); then printf 'ID    端口   状态    备注\n'; fi
    for i in "${!SNELL_PORTS[@]}"; do
        port=${SNELL_PORTS[i]}
        status=$(get_instance_status "$port") || return 1
        remark=$(snell_remark "$port") || remark='备注无法读取'
        if (( columns >= 42 )); then
            printf '#%-4s %-6s %b  %s\n' "$((i + 1))" "$port" "$status" "$(short_snell_remark "${remark:--}" "$((columns - 22))")"
        else
            printf '#%s  %s  %b\n' "$((i + 1))" "$port" "$status"
            if [[ -n "$remark" ]]; then printf '  %s\n' "$(short_snell_remark "$remark" "$((columns - 3))")"; fi
        fi
    done
}

select_snell_instance() {
    local choice
    (( ${#SNELL_PORTS[@]} > 0 )) || return 1
    while read -rp '输入实例序号（0 返回）： ' choice; do
        choice=$(strip_cr "$choice")
        if [[ "$choice" =~ ^[0-9]{1,9}$ ]]; then
            choice=$((10#$choice))
            (( choice > 0 )) || return 1
            if (( choice <= ${#SNELL_PORTS[@]} )); then printf '%s\n' "$choice"; return; fi
        fi
        warn "实例序号无效。" >&2
    done
    return 1
}

snell_heading() {
    printf '\n%b%s%b\n' "$TITLE" "$1" "$PLAIN"
}

snell_option() {
    printf '  %b%2s.%b %b%s%b\n' "$BLUE" "$1" "$PLAIN" "${3:-}" "$2" "$PLAIN"
}

snell_rule() {
    printf '%b%s%b\n' "$BLUE" '--------------------------------' "$PLAIN"
}

pause_snell_menu() {
    printf '\n'
    read -rp '按回车返回… ' || return 0
}

read_snell_choice() {
    read -rp '请选择编号： ' REPLY || return 1
    REPLY=$(strip_cr "$REPLY")
}

show_service_status() {
    CURRENT_ACTION="查看 Snell 服务状态与日志"
    load_snell_instances || return 1
    snell_heading '状态与日志'
    list_snell_instances || return 1
    snell_heading '最近日志'
    if ! journalctl -u 'snell@*' -n 20 --no-pager 2>/dev/null |
        LC_ALL=C sed -E $'s/\033\\[[0-?]*[ -/]*[@-~]//g; s/^/  /'; then
        snell_error '无法读取 Snell 服务日志。'
        return 1
    fi
}

manage_snell_instances() {
    local id port expected
    while true; do
        load_snell_instances || return 1
        snell_heading '管理实例'
        list_snell_instances || return 1
        if (( ${#SNELL_PORTS[@]} == 0 )); then pause_snell_menu; return 0; fi
        id=$(select_snell_instance) || return 0
        port=${SNELL_PORTS[id - 1]}
        expected=${SNELL_SNAPSHOTS[id - 1]}
        while true; do
            snell_heading "管理实例 #$id · $port"
            snell_option 1 '编辑端口和备注'
            snell_option 2 '删除实例' "$RED"
            snell_option 0 '返回实例列表'
            read_snell_choice || return 0
            case "$REPLY" in
                1) run_menu_action '编辑实例' with_snell_lock edit_snell_instance "$port" "$expected"; pause_snell_menu; break ;;
                2) run_menu_action '删除实例' with_snell_lock del_instance "$port" "$expected"; pause_snell_menu; break ;;
                0) break ;;
                *) warn '无效选项，请按菜单输入编号。' ;;
            esac
        done
    done
}

share_snell_instance() {
    local id
    if (( ${#SNELL_PORTS[@]} == 0 )); then printf '暂无实例。\n'; pause_snell_menu; return 0; fi
    id=$(select_snell_instance) || return 0
    show_single_config "${SNELL_PORTS[id - 1]}" "${SNELL_SNAPSHOTS[id - 1]}"
    local rc=$?
    pause_snell_menu
    return "$rc"
}

snell_maintenance_menu() {
    while true; do
        snell_heading '组件维护'
        if [[ -x "$SNELL_BIN" ]]; then snell_option 1 '检查或更新核心'; else snell_option 1 '安装核心'; fi
        if [[ ${VT_SNELL_OFFLINE:-false} == true ]]; then
            snell_option 2 '更新管理脚本（需 GitHub）' "$YELLOW"
        else
            snell_option 2 '更新管理脚本'
        fi
        snell_option 3 '卸载 Snell' "$RED"
        snell_option 0 '返回 Snell 管理'
        read_snell_choice || return 0
        case "$REPLY" in
            1) run_menu_action '安装或更新核心' with_snell_lock install_core; pause_snell_menu ;;
            2) run_menu_action '更新管理脚本' with_snell_lock update_script; pause_snell_menu ;;
            3) run_menu_action '卸载 Snell' with_snell_lock uninstall_all; pause_snell_menu ;;
            0) return 0 ;;
            *) warn '无效选项，请按菜单输入编号。' ;;
        esac
    done
}

main_menu() {
    local version
    while true; do
        CURRENT_ACTION="读取 Snell 管理菜单"
        load_snell_instances || return 1
        snell_heading 'Snell 管理'
        version=$(get_installed_full_ver)
        if [[ -n "$version" ]]; then version="v$version"
        elif [[ -x "$SNELL_BIN" ]]; then version='版本未知'
        else version='未安装'
        fi
        printf '核心 %s · %s 个实例\n' "$version" "${#SNELL_PORTS[@]}"
        snell_rule
        list_snell_instances || return 1
        snell_rule
        snell_option 1 '添加实例'
        snell_option 2 '管理实例'
        snell_option 3 '查看与分享'
        snell_option 4 '状态与日志'
        snell_option 5 '组件维护'
        printf '\n'
        if [[ ${VT_SNELL_FROM_TOOLBOX:-} == 1 ]]; then snell_option 0 '返回代理服务'; else snell_option 0 '退出'; fi
        read_snell_choice || return 0
        case "$REPLY" in
            1) run_menu_action '添加实例' with_snell_lock add_instance menu; pause_snell_menu ;;
            2) run_menu_action '管理实例' manage_snell_instances ;;
            3) run_menu_action '查看与分享' share_snell_instance ;;
            4) run_menu_action '查看状态与日志' show_service_status; pause_snell_menu ;;
            5) snell_maintenance_menu ;;
            0) return 0 ;;
            *) warn '无效选项，请按菜单输入编号。' ;;
        esac
    done
}

show_help() {
    echo
    echo " snell.sh — Snell 多实例管理器 v${SCRIPT_VERSION}"
    echo
    echo " 用法:"
    echo "   snell                交互菜单"
    echo "   snell --offline      本地模式，从官方 ZIP 安装或更新核心"
    echo "   snell install        首次安装并启动实例，或更新 Snell 核心"
    echo "   snell add            添加实例"
    echo "   snell list           查看客户端配置"
    echo "   snell status         查看服务状态与日志"
    echo "   snell delete         删除实例"
    echo "   snell update         更新 Snell 脚本"
    echo "   snell uninstall      卸载全部"
    echo
}

snell_main() {
    if [[ "${1:-}" =~ ^(-h|--help|help)$ ]]; then
        show_help
        return
    fi
    if [[ "${1:-}" == --offline ]]; then
        VT_SNELL_OFFLINE=true
        shift
    fi

    configure_snell_colors
    check_root
    check_platform
    check_deps
    sync_script

    local rc=0
    if (( $# > 0 )); then
        case "$1" in
            install) with_snell_lock install_core || rc=$? ;;
            add) with_snell_lock add_instance || rc=$? ;;
            list|ls) show_all_configs || rc=$? ;;
            status) show_service_status || rc=$? ;;
            delete|del|rm) with_snell_lock del_instance || rc=$? ;;
            update) with_snell_lock update_script || rc=$? ;;
            uninstall) with_snell_lock uninstall_all || rc=$? ;;
            *) snell_error "未知命令: $1（使用 snell help 查看帮助）"; return 1 ;;
        esac
        [[ "$rc" != 2 ]] || return 0
        return "$rc"
    fi

    if [[ ! -x "$SNELL_BIN" ]]; then
        info '正在安装 Snell 核心…'
        with_snell_lock install_core || rc=$?
        [[ "$rc" != 2 ]] || return 0
        (( rc == 0 )) || return "$rc"
        if [[ ! -x "$SNELL_BIN" ]]; then
            snell_error "Snell 核心尚未安装，请重新进入完成安装。"
            return 1
        fi
    fi
    main_menu
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then snell_main "$@"; fi
