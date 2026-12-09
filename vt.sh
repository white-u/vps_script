#!/bin/bash
# VPS 工具箱的菜单、组件调度和入口维护。

VT_VERSION="1.3.0"
VT_COMMAND=vt
BIN_DIR=/usr/local/bin
VT_LOCK_FILE=/run/vt-maintenance.lock
SOURCE_REPO=white-u/vps_script
SOURCE_REF=
PM_CONFIG_DIR=/etc/port_monitor
TB_CONFIG_DIR=/etc/traffic-balance
SCRIPT_DIR=
OFFLINE=false
MENU_COLOR=false

menu_diagnostic() {
    local color=$1 label=$2
    shift 2
    if [[ -t 2 ]]; then menu_text "$color" "$label"; else printf '%s' "$label"; fi >&2
    printf '%s\n' "$*" >&2
}
menu_error() { menu_diagnostic 31 '错误：' "$@"; }
fail() { menu_error "$@"; return 1; }
menu_warn() { menu_diagnostic 33 '警告：' "$@"; }

terminal_has_color() {
    local colors
    [[ -t 0 && -t 1 && -z ${NO_COLOR+x} ]] || return 1
    case ${TERM:-} in ''|dumb|*-mono) return 1 ;; esac
    if command -v tput >/dev/null && colors=$(tput colors 2>/dev/null) && [[ $colors =~ ^-?[0-9]+$ ]]; then
        (( colors >= 8 ))
        return
    fi
    case $TERM in
        *color*|xterm*|screen*|tmux*|linux|rxvt*|alacritty*|foot*|kitty|wezterm|st-*) return 0 ;;
        *) return 1 ;;
    esac
}

menu_text() {
    if [[ $MENU_COLOR == true && -n $1 ]]; then
        printf '\033[%sm%s\033[0m' "$1" "$2"
    else
        printf '%s' "$2"
    fi
}

menu_heading() {
    printf '\n'
    menu_text '1;36' "$1"
    printf '\n'
}

menu_option() {
    local number
    printf -v number '%2s.' "$1"
    printf '  '
    menu_text 36 "$number"
    printf ' '
    menu_text "${3:-}" "$2"
    printf '\n'
}

menu_rule() {
    menu_text 36 '--------------------------------'
    printf '\n'
}

require_root() { [[ $EUID -eq 0 ]] || fail '此操作需要 root 权限。'; }

read_choice() {
    IFS= read -r -p "$1" "$2" || return 1
    printf -v "$2" '%s' "${!2//$'\r'/}"
}

confirm() {
    local answer
    read_choice "$1 [y/N] " answer && [[ $answer == [yY] ]]
}

pause() { local ignored; printf '\n'; read_choice '按回车返回… ' ignored; }

read_platform() {
    local ID= PRETTY_NAME= machine
    [[ $(uname -s) == Linux && -r /etc/os-release ]] || { fail '工具箱需要 Linux 和 /etc/os-release。'; return 1; }
    . /etc/os-release
    case $ID in
        debian|ubuntu|alpine) OS_ID=$ID ;;
        *) fail "暂未支持此系统（${ID:-未知}）。"; return 1 ;;
    esac
    OS_NAME=${PRETTY_NAME:-$OS_ID}
    machine=$(uname -m) || return 1
    case $machine in
        x86_64|amd64) ARCH=amd64 ;;
        aarch64|arm64) ARCH=arm64 ;;
        *) fail "暂未支持此架构（${machine}），需要 amd64 或 arm64。"; return 1 ;;
    esac
}

has_systemd() { command -v systemctl >/dev/null && [[ -d /run/systemd/system ]]; }
has_openrc() { command -v rc-service >/dev/null && command -v rc-update >/dev/null; }

require_service_manager() {
    if [[ $OS_ID == alpine ]]; then
        has_openrc || fail '需要可用的 OpenRC 才能管理 sing-box。'
    else
        has_systemd || fail '此功能需要正在运行的 systemd。'
    fi
}

ensure_downloader() {
    local -a missing=()
    local install
    command -v curl >/dev/null || missing+=(curl)
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || missing+=(ca-certificates)
    (( ${#missing[@]} )) || return 0

    if [[ $OS_ID == alpine ]]; then
        install="apk add --no-cache ${missing[*]}"
    else
        install="apt-get update && apt-get install -y ${missing[*]}"
    fi
    fail "在线下载缺少 ${missing[*]}。请用 root 运行 ${install} 后重试。"
}

script_version() {
    local file=$1 key=$2 line pattern
    pattern="^${key}=\"([0-9]+([.][0-9]+)*)\"$"
    while IFS= read -r line; do
        if [[ $line =~ $pattern ]]; then
            printf '%s\n' "${BASH_REMATCH[1]}"
            return 0
        fi
    done < "$file"
    return 1
}

validate_script_file() {
    local file=$1 key=$2 header
    [[ -f $file && -s $file ]] && IFS= read -r header < "$file" || return 1
    [[ $header == '#!/bin/bash' || $header == '#!/usr/bin/env bash' ]] || return 1
    [[ -z $key ]] || script_version "$file" "$key" >/dev/null || return 1
    bash -n -- "$file"
}

read_vt_version() {
    local file=$1
    [[ -f $file && ! -L $file ]] || return 1
    grep -Fxq 'main_menu() {' "$file" || return 1
    validate_script_file "$file" VT_VERSION >/dev/null 2>&1 || return 1
    script_version "$file" VT_VERSION
}

version_is_older() {
    local i candidate_part current_part
    local IFS=. LC_ALL=C
    local -a candidate current
    read -ra candidate <<< "$1"
    read -ra current <<< "$2"
    for ((i=0; i<${#candidate[@]} || i<${#current[@]}; i++)); do
        candidate_part=${candidate[i]:-0}
        current_part=${current[i]:-0}
        candidate_part=${candidate_part#"${candidate_part%%[!0]*}"}
        current_part=${current_part#"${current_part%%[!0]*}"}
        if (( ${#candidate_part} != ${#current_part} )); then
            (( ${#candidate_part} < ${#current_part} ))
            return
        fi
        if [[ $candidate_part != "$current_part" ]]; then
            [[ $candidate_part < $current_part ]]
            return
        fi
    done
    return 1
}

# 按 main 最新提交号下载，避开 GitHub 缓存节点返回旧内容；查询失败时退回 main。
resolve_source_ref() {
    [[ -z $SOURCE_REF ]] || return 0
    SOURCE_REF=$(curl -q -fsS --proto '=https' --connect-timeout 8 --max-time 15 \
        -H 'Accept: application/vnd.github.sha' "https://api.github.com/repos/${SOURCE_REPO}/commits/main" 2>/dev/null) || SOURCE_REF=
    [[ $SOURCE_REF =~ ^[0-9a-f]{40}$ ]] || SOURCE_REF=main
}

download_script() {
    local file=$1 target=$2
    ensure_downloader || return 1
    resolve_source_ref
    curl -q -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 8 --max-time 30 \
        -o "$target" "https://raw.githubusercontent.com/${SOURCE_REPO}/${SOURCE_REF}/${file}" || fail "无法下载 ${file}，可把脚本上传到 vt.sh 同目录后重试。"
}

install_script() (
    local source=$1 file=$2 target=$3 key=$4 replace=${5:-false}
    local tmp candidate current
    mkdir -p -- "$BIN_DIR" || { fail "无法创建命令目录 $BIN_DIR。"; return 1; }
    tmp=$(mktemp "${target}.install.XXXXXX") || { fail '无法创建安装临时文件。'; return 1; }
    trap 'rm -f -- "$tmp"' EXIT
    if [[ -n $source ]]; then
        cp -- "$source" "$tmp" || { fail "无法读取 $file。"; return 1; }
    else
        download_script "$file" "$tmp" || return 1
    fi
    validate_script_file "$tmp" "$key" || { fail "${file} 校验失败，现有文件保留。"; return 1; }
    chmod 755 "$tmp" || { fail '无法设置命令权限。'; return 1; }
    if [[ $replace == true ]]; then
        candidate=$(read_vt_version "$tmp") || { fail '安装文件不是有效的 vt 脚本。'; return 1; }
        if [[ -z $source ]] && version_is_older "$candidate" "$VT_VERSION"; then
            fail "拒绝从当前 vt v${VT_VERSION} 降级到 v${candidate}。"; return 1
        fi
        if [[ -e $target || -L $target ]]; then
            current=$(read_vt_version "$target") || {
                fail "无法确认 $target 属于 vt，已保留原文件。"; return 1;
            }
            if version_is_older "$candidate" "$current"; then
                fail "拒绝将 vt 从 v${current} 降级到 v${candidate}。"; return 1
            fi
            if [[ -x $target ]] && cmp -s "$tmp" "$target"; then
                printf '已安装相同的 %s v%s。\n' "$VT_COMMAND" "$current"
                return 0
            fi
        fi
        mv -fT -- "$tmp" "$target" || { fail "无法替换 $target，已保留原文件。"; return 1; }
        printf '已安装 %s v%s（%s）。\n' "$VT_COMMAND" "$candidate" "$target"
    else
        # 临时文件与目标位于同一目录，链接失败时保留并行安装或已有的目标。
        ln -T -- "$tmp" "$target" || { fail "无法安装 ${target}，现有文件保留。"; return 1; }
        printf '已安装 %s。\n' "$target"
    fi
)

with_vt_lock() {
    command -v flock >/dev/null || { fail '缺少 flock，请从当前软件源安装 util-linux 后重试。'; return 1; }
    {
        flock -n 9 || { fail '有其他 vt 维护操作正在执行，请稍后重试。'; return 1; }
        "$@"
    } 9>>"$VT_LOCK_FILE"
}

install_self() {
    local source=${BASH_SOURCE[0]}
    require_root || return 1
    if [[ ! -f $source ]]; then
        # 通过 bash <(curl …) 运行时脚本来自管道，改为在线获取。
        [[ $VT_COMMAND == vt && $OFFLINE == false ]] || { fail '请先将脚本保存到本地文件，再安装命令。'; return 1; }
        source=
    fi
    with_vt_lock install_script "$source" vt.sh "$BIN_DIR/$VT_COMMAND" VT_VERSION true
}

# 一键运行时自动安装或升级 vt 命令；从本地文件运行时保持原样。
auto_install_self() {
    local current
    [[ $VT_COMMAND == vt && $OFFLINE == false && $EUID -eq 0 && ! -f ${BASH_SOURCE[0]} ]] || return 0
    if current=$(read_vt_version "$BIN_DIR/vt" 2>/dev/null) && ! version_is_older "$current" "$VT_VERSION"; then
        return 0
    fi
    install_self || menu_warn '未能安装 vt 命令，本次继续使用菜单。'
}

update_self() {
    require_root || return 1
    [[ $OFFLINE == false ]] || { fail '本地模式请上传新版 vt.sh，再运行 bash vt.sh --install。'; return 1; }
    with_vt_lock update_installed_vt
}

update_installed_vt() {
    if [[ ! -e $BIN_DIR/vt && ! -L $BIN_DIR/vt ]]; then
        fail '请先安装 vt 命令。'
        return 1
    fi
    read_vt_version "$BIN_DIR/vt" >/dev/null || { fail '无法确认该文件属于 vt，已保留。'; return 1; }
    install_script '' vt.sh "$BIN_DIR/vt" VT_VERSION true
}

remove_vt_file() {
    local target=$1 expected=$2 current
    current=$(read_vt_version "$target") || { fail 'vt 文件已变化，未执行卸载。'; return 1; }
    [[ $current == "$expected" ]] || { fail 'vt 版本已变化，请重新确认卸载。'; return 1; }
    rm -- "$target" || { fail "无法移除 $target。"; return 1; }
    printf '已卸载 %s 命令。\n' "$VT_COMMAND"
}

uninstall_self() {
    local target="$BIN_DIR/$VT_COMMAND" version
    require_root || return 1
    if [[ ! -e $target && ! -L $target ]]; then
        printf '%s 命令未安装。\n' "$VT_COMMAND"
        return 0
    fi
    version=$(read_vt_version "$target") || { fail "无法确认该文件属于 $VT_COMMAND，已保留。"; return 1; }
    confirm "卸载 $VT_COMMAND v$version（$target）？" || return 0
    with_vt_lock remove_vt_file "$target" "$version"
}

show_vt_version() {
    local target="$BIN_DIR/$VT_COMMAND" version state tone
    if [[ ! -e $target && ! -L $target ]]; then
        state='未安装'; tone=33
    elif version=$(read_vt_version "$target"); then
        if [[ -x $target ]]; then
            state="已安装 v$version"; tone=32
        else
            state="已安装 v$version（缺少执行权限）"; tone=33
        fi
    else
        state='命令路径已占用'; tone=33
    fi
    printf '  当前 v%s · ' "$VT_VERSION"
    menu_text "$tone" "$state"
    printf '\n'
}

component_installed() {
    case $1 in
        sb) [[ -x $BIN_DIR/sing-box ]] ;;
        snell) [[ -x $BIN_DIR/snell-server ]] ;;
        fw) [[ -x $BIN_DIR/realm ]] ;;
        fw-intranet) [[ -x $BIN_DIR/realm-intranet ]] ;;
        pm) [[ -f $PM_CONFIG_DIR/config.json ]] ;;
        tb) [[ -f $TB_CONFIG_DIR/config.json ]] && has_shortcut tb ;;
        bk) [[ -x $BIN_DIR/bk ]] ;;
        *) return 1 ;;
    esac
}

component_config_inaccessible() {
    local directory
    case $1 in
        pm) directory=$PM_CONFIG_DIR ;;
        tb) directory=$TB_CONFIG_DIR ;;
        *) return 1 ;;
    esac
    [[ -d $directory && ! -x $directory ]]
}

has_shortcut() {
    local target="$BIN_DIR/$1"
    if [[ $1 == tb ]]; then target="$BIN_DIR/traffic-balance"; fi
    [[ -f $target && -x $target && -s $target ]]
}

service_status() {
    local unit=$1 state line load='' active=''
    has_systemd || { printf '状态未知（systemd 不可用）'; return; }
    if [[ $unit == 'snell@*.service' ]]; then
        if state=$(systemctl list-units --all --plain --no-legend --no-pager "$unit" 2>&1); then
            local active failed=false changing=false
            while read -r _ _ active _; do
                case $active in
                    active) printf '运行中'; return ;;
                    failed) failed=true ;;
                    inactive|'') ;;
                    *) changing=true ;;
                esac
            done <<< "$state"
            if [[ $changing == true ]]; then printf '状态未知（有实例正在切换状态）'
            elif [[ $failed == true ]]; then printf '已停止（有失败实例）'
            else printf '已停止'; fi
        else
            printf '状态未知（无法查询 Snell 实例）'
        fi
        return
    fi
    if ! state=$(systemctl show --property=LoadState --property=ActiveState "$unit" 2>/dev/null); then
        printf '状态未知（systemd 查询失败）'
        return
    fi
    while IFS= read -r line; do
        case $line in
            LoadState=*) load=${line#*=} ;;
            ActiveState=*) active=${line#*=} ;;
        esac
    done <<< "$state"
    case "$load:$active" in
        not-found:*) printf '服务缺失' ;;
        *:active) printf '运行中' ;;
        masked:*) printf '服务已屏蔽' ;;
        loaded:inactive) printf '已停止' ;;
        loaded:failed) printf '已停止（服务失败）' ;;
        loaded:activating) printf '启动中' ;;
        loaded:deactivating) printf '停止中' ;;
        loaded:reloading) printf '重载中' ;;
        *) printf '状态未知（状态不可识别）' ;;
    esac
}

traffic_status() {
    local component=$1 state
    if component_config_inaccessible "$component"; then
        printf '需 root 查看'
    elif ! component_installed "$component"; then
        if [[ $component == tb && -f $TB_CONFIG_DIR/config.json ]]; then
            printf '管理程序缺失'
        elif [[ $OFFLINE == true ]] && first_install_needs_online "$component"; then
            printf '缺少本地安装文件'
        else
            printf '未配置'
        fi
    elif [[ $component == pm ]]; then
        state=$(service_status cron)
        case $state in
            运行中) printf '已配置' ;;
            已停止*|服务缺失|服务已屏蔽) printf 'Cron 未运行' ;;
            *) printf '状态未知（Cron）' ;;
        esac
    else
        service_status traffic-balance
    fi
}

pm_schedule_status() {
    local jobs line task="* * * * * $BIN_DIR/pm --monitor"
    if ! has_shortcut pm; then printf '管理程序缺失'; return; fi
    if [[ $EUID != 0 ]]; then printf '已配置'; return; fi
    if ! command -v crontab >/dev/null; then printf '状态未知（缺少 crontab）'; return; fi
    if jobs=$(LC_ALL=C crontab -l 2>&1); then
        while IFS= read -r line; do
            if [[ $line == "$task" || $line == "$task >> "* ]]; then
                printf '定时任务已登记'
                return
            fi
        done <<< "$jobs"
    elif [[ $jobs != 'no crontab for root' && $jobs != 'crontab: no crontab for root' ]]; then
        printf '状态未知（无法读取 Cron 任务）'
        return
    fi
    printf '未登记定时任务'
}

show_status() {
    local component label unit state tone
    local -a components=(sb snell fw pm tb bk)
    if [[ $VT_COMMAND == vt-intranet ]]; then
        components=(sb snell fw-intranet)
    elif [[ $OFFLINE == true ]]; then
        components=(sb snell fw fw-intranet pm tb bk)
    fi
    menu_heading '组件状态'
    menu_rule
    for component in "${components[@]}"; do
        case $component in
            sb) label=sing-box; unit=sing-box ;;
            snell) label=Snell; unit='snell@*.service' ;;
            fw) label='公网 Realm'; unit=realm ;;
            fw-intranet) label='内网 Realm'; unit=realm-intranet ;;
            pm) label='端口流量管理'; unit= ;;
            tb) label='每日流量调节'; unit= ;;
            bk) label='本机备份'; unit= ;;
        esac
        if [[ $component == bk ]]; then
            state=$(backup_status client)
        elif [[ $component == pm || $component == tb ]]; then
            state=$(traffic_status "$component")
            if [[ $component == pm && $state == 已配置 ]]; then state=$(pm_schedule_status); fi
            if [[ $state == '缺少本地安装文件' ]]; then state='未配置'; fi
        elif ! component_installed "$component"; then
            state=未安装
        else
            state=$(service_status "$unit")
        fi
        case $state in
            运行中|已配置*|定时任务已登记|已接入) tone=32 ;;
            状态未知*|Cron*|管理程序缺失|服务缺失|服务已屏蔽|未登记定时任务|需\ root*|启动中|停止中|重载中) tone=33 ;;
            已停止*失败*) tone=31 ;;
            *) tone= ;;
        esac
        printf '  %s · ' "$label"
        menu_text "$tone" "$state"
        printf '\n'
    done
}

# 一次性功能直接执行。需要固定快捷命令的组件先校验并安装管理脚本。
dispatch() (
    local file=$1 shortcut=${2:-} source= tmp= rc=0
    local target="$BIN_DIR/$shortcut" version installed_version tb_use_launcher=false
    if [[ -n $SCRIPT_DIR && -f $SCRIPT_DIR/$file ]]; then source=$SCRIPT_DIR/$file; fi
    if [[ $file == network_audit.sh ]]; then
        export VT_NETWORK_OFFLINE="$OFFLINE"
        if [[ $OFFLINE == true && -n $source ]]; then
            if ! version=$(script_version "$source" SCRIPT_VERSION) || version_is_older "$version" 1.1.0; then
                fail '本地模式需要新版 network_audit.sh，请上传到 vt.sh 同目录。'
                return 1
            fi
        fi
    fi
    case $shortcut in
        sb)
            export VT_SB_FROM_TOOLBOX=1 VT_SB_OFFLINE="$OFFLINE" VT_SB_BUNDLE_DIR="$SCRIPT_DIR"
            if [[ $OFFLINE == true && -f ${source:-$target} ]]; then
                local min_version=1.2.0
                if [[ $VT_COMMAND == vt ]] && component_installed sb; then min_version=1.1.0; fi
                if ! version=$(script_version "${source:-$target}" SCRIPT_VERSION) || version_is_older "$version" "$min_version"; then
                    fail "sing-box 本地模式需要 sb.sh v${min_version} 或以上，请将新版脚本放到上传目录。"
                    return 1
                fi
            fi ;;
        pm)
            export VT_PM_OFFLINE="$OFFLINE"
            if [[ $OFFLINE == true && -n $source ]]; then
                version=$(script_version "$source" SCRIPT_VERSION) || version=
                if [[ -z $version ]] || version_is_older "$version" 1.1.0; then
                    menu_warn '同目录的 pm.sh 版本不支持本地模式。'
                    source=
                elif has_shortcut pm && installed_version=$(script_version "$target" SCRIPT_VERSION) \
                    && version_is_older "$version" "$installed_version"; then
                    menu_warn '同目录的 pm.sh 低于已安装版本，使用已安装的 PM。'
                    source=
                fi
            fi
            if [[ $OFFLINE == true && -z $source ]]; then
                version=$(script_version "$target" SCRIPT_VERSION 2>/dev/null) || version=
                if ! has_shortcut pm || [[ -z $version ]] || version_is_older "$version" 1.1.0; then
                    fail '本地模式需要 PM v1.1.0 或以上，请上传新版 pm.sh 到 vt.sh 同目录。'
                    return 1
                fi
            fi ;;
        tb)
            export VT_TB_OFFLINE="$OFFLINE"
            target="$BIN_DIR/traffic-balance"
            if [[ $OFFLINE == true ]] && { ! has_shortcut tb || ! grep -Fq 'VT_TB_OFFLINE =' "$target"; }; then
                if [[ -z $source ]] || ! version=$(script_version "$source" TB_LAUNCHER_VERSION) \
                    || version_is_older "$version" 1.2.0 || [[ ! -f $SCRIPT_DIR/traffic_balance.py ]]; then
                    fail '本地模式需要新版 tb.sh 和与之配套的 traffic_balance.py。'
                    return 1
                fi
                tb_use_launcher=true
            fi ;;
        snell)
            export VT_SNELL_FROM_TOOLBOX=1 VT_SNELL_OFFLINE="$OFFLINE"
            if [[ $OFFLINE == true && -f ${source:-$target} ]]; then
                if ! version=$(script_version "${source:-$target}" SCRIPT_VERSION) || version_is_older "$version" 1.1.0; then
                    fail 'Snell 本地模式需要 v1.1.0 或以上的管理脚本，请将新版 snell.sh 上传到 vt.sh 同目录。'
                    return 1
                fi
            fi ;;
    esac
    if [[ $OFFLINE == true && ( $shortcut == sb || $shortcut == snell || $shortcut == pm ) && -n $source ]] && has_shortcut "$shortcut"; then
        validate_script_file "$source" SCRIPT_VERSION || { fail "${file} 校验失败。"; return 1; }
        bash "$source" || rc=$?
    elif [[ -n $shortcut && $tb_use_launcher == false ]] && has_shortcut "$shortcut"; then
        if [[ $shortcut == fw-intranet && -n $SCRIPT_DIR && $SCRIPT_DIR != "$BIN_DIR" ]]; then
            # 已有快捷命令仍可发现上传到工具箱目录的 Realm 安装包。
            cd -- "$SCRIPT_DIR" || return 1
        fi
        "$target" || rc=$?
    elif [[ -n $shortcut && $shortcut != tb && $shortcut != fw-intranet ]]; then
        if [[ -z $source && $OFFLINE == true ]]; then
            fail "本地模式缺少 ${file}，请上传至 ${VT_COMMAND}.sh 同目录。"; return 1
        fi
        install_script "$source" "$file" "$target" SCRIPT_VERSION || return 1
        "$target" || rc=$?
    else
        if [[ -z $source ]]; then
            if [[ $OFFLINE == true ]]; then
                fail "缺少 ${file}，请上传至 ${VT_COMMAND}.sh 同目录。"; return 1
            fi
            tmp=$(mktemp "${TMPDIR:-/tmp}/vt-script.XXXXXX") || return 1
            trap 'rm -f -- "$tmp"' EXIT
            download_script "$file" "$tmp" || return 1
            source=$tmp
        fi
        local key=
        if [[ $shortcut == fw-intranet ]]; then key=SCRIPT_VERSION; fi
        validate_script_file "$source" "$key" || { fail "${file} 校验失败。"; return 1; }
        bash "$source" || rc=$?
    fi
    if (( rc != 0 )); then menu_error "$file 未完成（退出码 $rc）。"; fi
    return "$rc"
)

first_install_needs_online() {
    case $1 in
        fw) return 0 ;;
        tb) [[ -z $SCRIPT_DIR || ! -f $SCRIPT_DIR/tb.sh || ! -f $SCRIPT_DIR/traffic_balance.py ]] ;;
        *) return 1 ;;
    esac
}

show_component_option() {
    local number=$1 label=$2 shortcut=$3 text tone
    if component_config_inaccessible "$shortcut"; then
        text="打开${label}（需 root）"; tone=33
    elif component_installed "$shortcut"; then
        if has_shortcut "$shortcut"; then
            text="管理${label}"; tone=32
        else
            text="安装管理入口并打开${label}"; tone=33
        fi
    elif [[ $OFFLINE == true ]] && first_install_needs_online "$shortcut"; then
        text="${label# }（首次安装需联网）"; tone=33
    else
        text="安装并打开${label}"; tone=33
    fi
    menu_option "$number" "$text" "$tone"
}

show_proxy_option() {
    local number=$1 label=$2 shortcut=$3 state tone unit supervisor
    if ! component_installed "$shortcut"; then
        state=未安装
        if [[ $OFFLINE == true ]]; then
            state='首次安装需本地包'
        fi
    elif [[ $OS_ID == alpine && $shortcut == sb ]]; then
        if ! has_openrc || ! command -v pgrep >/dev/null; then
            state='状态未知'
        elif rc-service sing-box status >/dev/null 2>&1 &&
            read -r supervisor 2>/dev/null < /run/sing-box.pid &&
            [[ $supervisor =~ ^[1-9][0-9]*$ ]] &&
            pgrep -P "$supervisor" -f -x "$BIN_DIR/sing-box run -c /usr/local/etc/sing-box/config.json" >/dev/null; then
            state=运行中
        else
            state=已停止
        fi
    else
        unit=sing-box
        if [[ $shortcut == snell ]]; then unit='snell@*.service'; fi
        state=$(service_status "$unit")
        if [[ $state == 状态未知* ]]; then state='状态未知'; fi
    fi
    case $state in
        运行中) tone=32 ;;
        已停止*失败*) tone=31 ;;
        *) tone=33 ;;
    esac
    menu_option "$number" "$(printf '%-9s ' "$label"; menu_text "$tone" "$state")"
}

show_traffic_option() {
    local number=$1 label=$2 component=$3 state tone
    state=$(traffic_status "$component")
    case $state in
        运行中|已配置) tone=32 ;;
        已停止*失败*) tone=31 ;;
        *) tone=33 ;;
    esac
    menu_option "$number" "$label · $state" "$tone"
}

open_component() {
    local shortcut=$1 label=${2# }
    require_root || return 1
    require_service_manager || return 1
    if [[ $shortcut == tb && -f $TB_CONFIG_DIR/config.json ]] && ! has_shortcut tb; then
        fail '每日流量调节管理程序缺失，现有配置与流量记录已保留。请恢复原程序后重试。'
        return 1
    fi
    if ! component_installed "$shortcut"; then
        if [[ $OFFLINE == true ]] && first_install_needs_online "$shortcut"; then
            if [[ $shortcut == tb ]]; then
                fail '请把 tb.sh 和配套的 traffic_balance.py 上传到 vt.sh 同目录。'
                return 1
            fi
            fail "$label 的首次安装需要在线获取发布包。"; return 1
        fi
        confirm "安装并打开 $label？" || return 0
    elif ! has_shortcut "$shortcut"; then
        confirm "安装管理入口并打开 $label？" || return 0
    fi
    dispatch "$shortcut.sh" "$shortcut"
}

backup_status() {
    local state
    if [[ $1 == server ]]; then
        if [[ ! -x $BIN_DIR/bk-server ]]; then printf '未安装'
        elif [[ ! -f /etc/cron.d/bk-server ]]; then printf '定时检查缺失'
        else printf '已安装'; fi
        return
    fi
    if [[ ! -x $BIN_DIR/bk ]]; then printf '未接入'; return; fi
    if [[ $EUID != 0 ]]; then printf '需 root 查看'; return; fi
    if [[ ! -f /etc/bk/password ]]; then printf '未连接总服务器'; return; fi
    state=$(service_status bk.timer)
    case $state in
        运行中) printf '已接入' ;;
        *) printf '定时备份%s' "$state" ;;
    esac
}

show_backup_option() {
    local number=$1 label=$2 role=$3 state tone
    state=$(backup_status "$role")
    case $state in
        已接入|已安装) tone=32 ;;
        *) tone=33 ;;
    esac
    menu_option "$number" "$(printf '%-9s ' "$label"; menu_text "$tone" "$state")"
}

# bk 与 bk-server 是 Python 脚本：首次安装时取同目录文件或在线下载，校验后交给脚本自身安装。
fetch_python_script() {
    local file=$1 target=$2 header
    if [[ -n $SCRIPT_DIR && -f $SCRIPT_DIR/$file ]]; then
        cp -- "$SCRIPT_DIR/$file" "$target" || { fail "无法读取 $file。"; return 1; }
    elif [[ $OFFLINE == true ]]; then
        fail "本地模式缺少 ${file}，请上传至 vt.sh 同目录。"; return 1
    else
        download_script "$file" "$target" || return 1
    fi
    IFS= read -r header < "$target" || header=
    [[ $header == '#!/usr/bin/env python3' ]] && grep -Eq '^VERSION = "[0-9.]+"$' "$target" \
        && python3 -c 'import ast, sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$target" \
        || { fail "${file} 校验失败。"; return 1; }
}

open_backup() (
    local role=$1 command=bk file=bk.py tmp rc=0
    export VT_BK_FROM_TOOLBOX=1
    if [[ $role == server ]]; then command=bk-server; file=bk-server.py; fi
    require_root || return 1
    has_systemd || { fail '备份需要正在运行的 systemd。'; return 1; }
    command -v python3 >/dev/null || { fail '备份需要 Python 3，请用 root 运行 apt-get install -y python3 后重试。'; return 1; }
    if [[ ! -x $BIN_DIR/$command ]]; then
        if [[ $role == server ]]; then
            confirm '安装备份总服务器？将修改 sshd 配置' || return 0
        fi
        tmp=$(mktemp -d "${TMPDIR:-/tmp}/vt-bk.XXXXXX") || return 1
        trap 'rm -rf -- "$tmp"' EXIT
        fetch_python_script "$file" "$tmp/$file" || return 1
        # 本机名称和总服务器地址由 bk 询问，名称默认取主机名。
        python3 "$tmp/$file" install || rc=$?
        if (( rc != 0 )); then menu_error "$file 未完成（退出码 $rc）。"; return 1; fi
        [[ -x $BIN_DIR/$command ]] || return 0
    fi
    "$BIN_DIR/$command" || rc=$?
    if (( rc != 0 )); then menu_error "$command 未完成（退出码 $rc）。"; fi
    return "$rc"
)

run_task() {
    local file=$1 prompt=$2
    if [[ $file == init*.sh ]]; then
        require_root && require_service_manager || return 1
    fi
    confirm "$prompt" || return 0
    dispatch "$file"
}

show_menu() {
    local title='VPS 工具箱 · 公网版'
    if [[ $VT_COMMAND == vt-intranet ]]; then
        title='VPS 工具箱 · 内网版'
    elif [[ $OFFLINE == true ]]; then
        title='VPS 工具箱'
    fi
    menu_heading "$title v${VT_VERSION}"
    printf '%s / %s\n' "$OS_NAME" "$ARCH"
    if [[ $OFFLINE == true && $VT_COMMAND == vt ]]; then
        menu_text 33 '本地模式'
        printf '\n'
    fi
    menu_rule
    if [[ $OS_ID == alpine ]]; then
        menu_option 2 '代理服务（sing-box）'
    else
        menu_option 1 '系统初始化'
        menu_option 2 '代理服务'
        if [[ $VT_COMMAND == vt-intranet ]]; then
            menu_option 3 'Realm 转发'
        else
            menu_option 3 '端口转发'
            menu_option 4 '流量管理'
            menu_option 5 '网络诊断'
            menu_option 6 '备份'
        fi
        menu_option 9 '工具箱维护'
    fi
    printf '\n'
    menu_option 0 '退出'
    printf '\n'
}

show_submenu() {
    case $1 in
        1)
            menu_heading '系统初始化'
            menu_rule
            if [[ $OFFLINE == true ]]; then
                menu_option 1 '公网版初始化（需联网）' 33
                menu_option 2 '内网版初始化'
            else
                menu_option 1 '公网版初始化'
            fi ;;
        2)
            menu_heading '代理服务'
            menu_rule
            show_proxy_option 1 sing-box sb
            if [[ $OS_ID != alpine ]]; then show_proxy_option 2 Snell snell; fi ;;
        3)
            menu_heading '端口转发'
            menu_rule
            show_component_option 1 '公网 Realm 转发' fw
            if [[ $OFFLINE == true ]]; then
                show_component_option 2 '内网 Realm 转发' fw-intranet
            fi ;;
        4)
            menu_heading '流量管理'
            menu_rule
            show_traffic_option 1 '端口流量管理（PM）' pm
            show_traffic_option 2 '每日流量调节（TB）' tb ;;
        5)
            menu_heading '网络诊断'
            menu_rule
            menu_option 1 '链路检测' ;;
        6)
            menu_heading '备份'
            menu_rule
            show_backup_option 1 本机备份 client
            show_backup_option 2 总服务器 server ;;
        9)
            menu_heading '工具箱维护'
            show_vt_version
            menu_rule
            menu_option 1 '查看组件状态'
            if [[ $VT_COMMAND == vt ]]; then
                if [[ $OFFLINE == true ]]; then
                    menu_option 2 '更新 vt（需联网）' 33
                else
                    menu_option 2 '在线更新 vt'
                fi
            fi
            menu_option 3 "卸载 $VT_COMMAND" 31
            menu_option 4 "从当前文件安装或更新 $VT_COMMAND" ;;
    esac
    printf '\n'
    menu_option 0 '返回主菜单'
    printf '\n'
}

submenu() {
    local section=$1 choice
    while true; do
        show_submenu "$section"
        read_choice '请选择编号： ' choice || return 0
        case $section:$choice in
            *:0) return 0 ;;
            1:1)
                if [[ $OFFLINE == true ]]; then fail '本地模式下请使用内网版初始化。'
                else run_task init.sh '开始公网版初始化？将更新系统软件包并进入系统配置'; fi
                pause ;;
            1:2)
                if [[ $OFFLINE == true ]]; then
                    run_task init-intranet.sh '开始内网版初始化？将更新系统软件包并进入系统配置'; pause
                else menu_warn '无效选项，请按菜单输入编号。'; fi ;;
            2:1) open_component sb ' sing-box' || pause ;;
            2:2)
                if [[ $OS_ID == alpine ]]; then menu_warn '无效选项，请按菜单输入编号。'
                else open_component snell ' Snell' || pause; fi ;;
            3:1) open_component fw '公网 Realm 转发' || pause ;;
            3:2)
                if [[ $OFFLINE == true ]]; then open_component fw-intranet '内网 Realm 转发' || pause
                else menu_warn '无效选项，请按菜单输入编号。'; fi ;;
            4:1) open_component pm '端口流量管理（PM）' || pause ;;
            4:2) open_component tb '每日流量调节（TB）' || pause ;;
            5:1) dispatch network_audit.sh || pause ;;
            6:1) open_backup client || pause ;;
            6:2) open_backup server || pause ;;
            9:1) show_status; pause ;;
            9:2)
                if [[ $VT_COMMAND == vt ]]; then update_self; pause
                else menu_warn '无效选项，请按菜单输入编号。'; fi ;;
            9:3) uninstall_self; pause ;;
            9:4) install_self; pause ;;
            *) menu_warn '无效选项，请按菜单输入编号。' ;;
        esac
    done
}

main_menu() {
    local choice
    while true; do
        show_menu
        read_choice '请选择编号： ' choice || return 0
        case $choice in
            0) return 0 ;;
            2) submenu "$choice" ;;
            1|3|4|5|6|9)
                if [[ $OS_ID == alpine ]]; then menu_warn '无效选项，请按菜单输入编号。'
                elif [[ $VT_COMMAND == vt-intranet && $choice != 9 ]]; then
                    case $choice in
                        1) run_task init-intranet.sh '开始内网版初始化？将更新系统软件包并进入系统配置'; pause ;;
                        3) open_component fw-intranet '内网 Realm 转发' || pause ;;
                        *) menu_warn '无效选项，请按菜单输入编号。' ;;
                    esac
                else submenu "$choice"; fi ;;
            *) menu_warn '无效选项，请按菜单输入编号。' ;;
        esac
    done
}

show_help() {
    if [[ $VT_COMMAND == vt-intranet ]]; then
        cat <<'HELP'
用法：bash vt-intranet.sh [--install | --help | --version]
      vt-intranet --bundle <目录>
  --install  从本地文件安装或更新 /usr/local/bin/vt-intranet
  --bundle   从指定目录读取组件脚本和安装包
  --help     显示帮助
  --version  显示版本
HELP
        return
    fi
    cat <<'HELP'
用法：bash vt.sh [--offline | --install | --help | --version]
  --offline  本地模式，vt 只使用已安装命令及 vt.sh 同目录的脚本
  --install  从当前文件安装或更新 /usr/local/bin/vt
  --help     显示帮助
  --version  显示版本
HELP
}

main() {
    if terminal_has_color; then MENU_COLOR=true; else MENU_COLOR=false; fi
    if [[ $VT_COMMAND == vt-intranet && ${1:-} == --bundle ]]; then
        if (( $# != 2 )) || [[ -z $2 ]]; then fail '请用 --bundle 指定一个本地目录。'; return 2; fi
        SCRIPT_DIR=$(CDPATH= cd -- "$2" && pwd -P) || { fail "无法读取本地目录：$2"; return 1; }
        shift 2
    fi
    if (( $# > 1 )); then fail '参数过多，请使用 --help 查看用法。'; return 2; fi
    case ${1:-} in
        --help|-h) show_help; return 0 ;;
        --version) printf '%s\n' "$VT_VERSION"; return 0 ;;
        --offline) OFFLINE=true ;;
        --install|'') ;;
        *) fail "未知参数 $1，请使用 --help 查看用法。"; return 2 ;;
    esac
    if (( BASH_VERSINFO[0] < 4 )); then fail '需要 Bash 4 或以上版本。'; return 1; fi
    read_platform || return 1
    if [[ ${1:-} == --install ]]; then install_self; return $?; fi
    if [[ -z $SCRIPT_DIR && -f ${BASH_SOURCE[0]} ]]; then
        SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || return 1
    fi
    auto_install_self
    main_menu
}

intranet_main() {
    VT_COMMAND=vt-intranet
    OFFLINE=true
    main "$@"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    if [[ ${0##*/} == vt-intranet ]]; then intranet_main "$@"
    else main "$@"; fi
fi
