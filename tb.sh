#!/usr/bin/env bash
# 每日流量调节入口，支持同目录上传包和在线下载。
set -euo pipefail
umask 077

# The launcher and Python payload ship together. Every channel must match this digest.
SOURCE_REF='main'
SOURCE_SHA256='236275c605ebf647328f3c121c87bfa7bc1a247f615329028e42b66acd60f8d5'
TB_LAUNCHER_VERSION="1.2.0"
SOURCE_URLS=(
    "https://raw.githubusercontent.com/white-u/vps_script/$SOURCE_REF/traffic_balance.py"
    "https://api.github.com/repos/white-u/vps_script/contents/traffic_balance.py?ref=$SOURCE_REF"
    "https://cdn.jsdelivr.net/gh/white-u/vps_script@$SOURCE_REF/traffic_balance.py"
)
TASK_TMP=''
TB_OFFLINE=${VT_TB_OFFLINE:-false}

cleanup() {
    if [[ -n "$TASK_TMP" && -d "$TASK_TMP" ]]; then
        rm -rf -- "$TASK_TMP"
    fi
}

check_platform() {
    if [[ $EUID -ne 0 ]]; then
        echo '需要 root 安装依赖与管理服务；尚未安装，请用 root 重新运行。' >&2
        return 1
    fi
    if [[ $(uname -s) != Linux || ! -f /etc/os-release || ! -d /run/systemd/system ]]; then
        echo '仅支持使用 systemd 的 Debian/Ubuntu；尚未安装，请在支持的服务器上运行。' >&2
        return 1
    fi
    # This is the operating system's own metadata, not downloaded content.
    . /etc/os-release
    if [[ ${ID:-} != debian && ${ID:-} != ubuntu ]]; then
        echo '仅支持 Debian/Ubuntu；尚未安装，请在支持的服务器上运行。' >&2
        return 1
    fi
}

ensure_dependencies() {
    local -a packages=()
    command -v python3 >/dev/null 2>&1 || packages+=(python3)
    command -v ip >/dev/null 2>&1 || packages+=(iproute2)
    if [[ $1 == online ]]; then
        command -v curl >/dev/null 2>&1 || packages+=(curl)
        [[ -s /etc/ssl/certs/ca-certificates.crt ]] || packages+=(ca-certificates)
    fi
    if (( ${#packages[@]} )); then
        echo '正在安装启动菜单所需的基础工具……'
        apt-get update || echo 'APT 索引刷新失败，尝试使用当前索引。' >&2
        if ! apt-get install -y "${packages[@]}"; then
            echo '基础工具安装失败；未启动任务，请检查 APT 软件源后重试。' >&2
            return 1
        fi
    fi
    if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'; then
        echo '需要 Python 3.8 或以上版本；未启动任务，请升级 Python 或使用较新的系统。' >&2
        return 1
    fi
}

verify_payload() {
    python3 -c 'import hashlib, pathlib, sys
path = pathlib.Path(sys.argv[1])
data = path.read_bytes()
if hashlib.sha256(data).hexdigest() != sys.argv[2]:
    sys.exit("每日流量调节脚本摘要不匹配")
compile(data, str(path), "exec")' "$1" "$SOURCE_SHA256"
}

download_script() {
    local target=$1 url attempt=0
    for url in "${SOURCE_URLS[@]}"; do
        attempt=$((attempt+1))
        printf '正在尝试下载通道 %d/%d……\n' "$attempt" "${#SOURCE_URLS[@]}"
        : > "$target"
        if curl -q --fail --show-error --location --progress-bar \
            --proto '=https' --proto-redir '=https' --connect-timeout 5 --max-time 20 \
            --header 'Accept: application/vnd.github.raw+json' \
            --output "$target" "$url" && verify_payload "$target"; then
            return 0
        fi
        echo '当前通道下载或校验未成功，尝试下一通道。' >&2
    done
    echo '所有通道均下载失败或校验不通过；未执行脚本，请更换网络或手动上传。' >&2
    return 1
}

main() {
    case ${1:-} in
        --offline) TB_OFFLINE=true ;;
        '') ;;
        *) echo '用法：bash tb.sh [--offline]' >&2; return 2 ;;
    esac
    if (($# > 1)); then echo '用法：bash tb.sh [--offline]' >&2; return 2; fi
    export VT_TB_OFFLINE="$TB_OFFLINE"

    check_platform
    if [[ -f /etc/traffic-balance/config.json ]]; then
        if [[ ! -x /usr/local/bin/traffic-balance ]]; then
            echo '每日流量调节管理程序缺失，现有配置与流量记录已保留，请恢复原程序后重试。' >&2
            return 1
        fi
        if [[ $TB_OFFLINE == true ]] && grep -Fq 'VT_TB_OFFLINE =' /usr/local/bin/traffic-balance; then
            exec /usr/local/bin/traffic-balance
        fi
    fi

    local local_payload='' mode=online
    if [[ -f ${BASH_SOURCE[0]} ]]; then
        local_payload="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/traffic_balance.py"
    fi
    if [[ -f $local_payload ]]; then
        mode=local
    elif [[ $TB_OFFLINE == true ]]; then
        echo '本地安装需要把 traffic_balance.py 放在 tb.sh 同目录。' >&2
        return 1
    fi
    ensure_dependencies "$mode"
    TASK_TMP=$(mktemp -d "${TMPDIR:-/tmp}/tb-install.XXXXXXXX")
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    local payload="$TASK_TMP/traffic_balance.py"
    if [[ $mode == local ]]; then
        if ! cp -- "$local_payload" "$payload" || ! verify_payload "$payload"; then
            echo '本地脚本校验失败，请重新上传与 tb.sh 配套的 traffic_balance.py。' >&2
            return 1
        fi
        echo '本地脚本校验通过。'
    else
        download_script "$payload"
    fi
    if [[ -f /etc/traffic-balance/config.json && $TB_OFFLINE != true ]]; then
        python3 "$payload" --apply-update
    else
        if [[ ! -f /etc/traffic-balance/config.json ]]; then
            echo '选择 1 配置并启动，之后可用 tb 打开。'
        fi
        python3 "$payload"
    fi
}

main "$@"
