#!/bin/bash
# 中转机与落地机之间的链路诊断。
SCRIPT_VERSION="1.1.0"
OFFLINE=${VT_NETWORK_OFFLINE:-false}
GREEN='\033[32m'
YELLOW='\033[33m'
RED='\033[31m'
CYAN='\033[36m'
RESET='\033[0m'
if [[ ! -t 1 || -z ${TERM:-} || $TERM == dumb || $TERM == *-mono || ${NO_COLOR+x} ]]; then
    GREEN='' YELLOW='' RED='' CYAN='' RESET=''
fi
export LC_ALL=C

heading() { printf '\n%b%s%b\n' "$CYAN" "$*" "$RESET"; }
warn() { printf '%b警告：%s%b\n' "$YELLOW" "$*" "$RESET" >&2; }
fail() { printf '%b错误：%s%b\n' "$RED" "$*" "$RESET" >&2; return 1; }

read_input() {
    local input_value
    printf '%s' "$1"
    IFS= read -r input_value || { printf '\n'; return 1; }
    if [[ ! -t 0 ]]; then printf '\n'; fi
    printf -v "$2" '%s' "${input_value//$'\r'/}"
}

valid_ipv4() {
    local ip=$1 octet
    local -a octets
    [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    IFS=. read -ra octets <<< "$ip"
    for octet in "${octets[@]}"; do
        # 拒绝有歧义的前导零。
        [[ "$octet" == 0 || "$octet" != 0* ]] || return 1
        ((10#$octet <= 255)) || return 1
    done
}

valid_ip() {
    local ip=$1 tail rest group count=0
    [[ "$ip" == *:* ]] || { valid_ipv4 "$ip"; return; }
    if [[ "$ip" == *.* ]]; then
        tail=${ip##*:}
        valid_ipv4 "$tail" || return 1
        ip="${ip%:*}:0:0"
    fi
    [[ "$ip" =~ ^[0-9a-fA-F:]+$ && "$ip" != *:::* ]] || return 1
    [[ "$ip" != :* || "$ip" == ::* ]] || return 1
    [[ "$ip" != *: || "$ip" == *:: ]] || return 1
    rest=${ip/::/}
    [[ "$rest" != *::* ]] || return 1
    for group in ${ip//:/ }; do
        [[ ${#group} -le 4 ]] || return 1
        count=$((count + 1))
    done
    if [[ "$ip" == *::* ]]; then
        ((count < 8))
    else
        ((count == 8))
    fi
}

valid_target() {
    local name=${1%.} label
    local -a labels
    if valid_ip "$1"; then return 0; fi
    [[ -n "$name" && ${#name} -le 253 && "$name" != .* && "$name" != *..* && "$name" != *. ]] || return 1
    [[ ! "$name" =~ ^[0-9.]+$ ]] || return 1
    IFS=. read -ra labels <<< "$name"
    for label in "${labels[@]}"; do
        [[ "$label" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$ ]] || return 1
    done
}

get_public_ip() {
    local endpoint ip
    command -v curl >/dev/null || { warn '缺少 curl，请手动填写回程目标'; return 1; }
    for endpoint in https://ipconfig.io https://ifconfig.me; do
        if ip=$(curl -q -fsSL --proto '=https' --proto-redir '=https' \
            --connect-timeout 5 --max-time 10 "$endpoint" 2>/dev/null) && valid_ip "$ip"; then
            printf '%s\n' "$ip"
            return 0
        fi
    done
    warn '查询公网 IP 失败，请手动填写回程目标'
    return 1
}

ensure_tools() {
    local answer
    local -a packages=()
    command -v "$1" >/dev/null || packages+=(iputils-ping)
    if ! command -v "$2" >/dev/null && { [[ "$OFFLINE" == true ]] || ! command -v nexttrace >/dev/null; }; then
        packages+=(traceroute)
    fi
    if (("${#packages[@]}")); then
        if [[ -f /etc/debian_version && $EUID == 0 ]] && command -v apt-get >/dev/null; then
            if read_input "通过当前 APT 源安装 ${packages[*]}？[y/N] " answer && [[ $answer == [yY] ]]; then
                apt-get update || warn 'APT 索引刷新失败，尝试使用现有索引'
                apt-get install -y "${packages[@]}" || warn '依赖安装失败，请检查 APT 软件源'
            fi
        else
            warn "缺少工具：${packages[*]}。Debian/Ubuntu 可用 apt-get install ${packages[*]}"
        fi
    fi
}

ping_measure() {
    local cmd=$1 target=$2 size=$3 platform=$4 output
    if [[ "$platform" == Darwin ]]; then
        if [[ "$cmd" == ping6 ]]; then
            output=$(run_bounded 15 "$cmd" -s "$size" -c 10 -q "$target" 2>&1) || true
        else
            output=$("$cmd" -s "$size" -c 10 -W 2000 -t 12 -q "$target" 2>&1) || true
        fi
    else
        output=$(run_bounded 15 "$cmd" -s "$size" -c 10 -W 2 -w 12 -q "$target" 2>&1) || true
    fi

    local avg loss
    avg=$(awk '/min\/avg\/max/ { sub(/^.*= /, ""); split($0, rtt, "/"); print rtt[2] }' <<< "$output")
    loss=$(awk -F ', ' '{ for(i=1;i<=NF;i++) if ($i ~ /% packet loss/) { sub(/ packet loss.*/, "", $i); print $i } }' <<< "$output")
    if [[ -z $avg && -z $loss && -n $output ]]; then
        warn "${size} B ICMP：${output%%$'\n'*}"
    fi
    printf '%s|%s\n' "${avg:-—}" "${loss:-—}"
}

run_bounded() {
    local seconds=$1
    shift
    if command -v timeout >/dev/null; then timeout "$seconds" "$@"; else "$@"; fi
}

trace_route() {
    local target=$1 trace=$2
    if [[ "$OFFLINE" != true ]] && command -v nexttrace >/dev/null; then
        if run_bounded 45 nexttrace -g cn --dot-server aliyun "$target"; then return 0; fi
        warn 'NextTrace 未完成，尝试 traceroute'
    fi
    if command -v "$trace" >/dev/null; then
        run_bounded 70 "$trace" -n -m 30 -q 1 -w 2 "$target" || warn '去程路由未完成'
    else
        warn "缺少 $trace，跳过去程路由"
    fi
}

show_return_route() {
    local source prompt='回程目标 IP（回车跳过）：'
    if [[ "$OFFLINE" != true ]]; then prompt='回程目标 IP（输入 a 查询本机公网 IP，回车跳过）：'; fi
    while read_input "$prompt" source && [[ -n $source ]]; do
        if [[ "$OFFLINE" != true && $source == [aA] ]]; then
            source=$(get_public_ip) || continue
        fi
        if valid_ip "$source"; then
            printf '在落地机运行：traceroute -n %q\n' "$source"
            return 0
        fi
        warn '请输入有效的 IPv4 或 IPv6 地址'
    done
}

read_port() {
    local value
    while read_input 'iperf3 端口 [5201，0 跳过]：' value; do
        value=${value:-5201}
        value=${value#"${value%%[!0]*}"}
        [[ -n $value ]] || return 1
        if [[ $value =~ ^[0-9]{1,5}$ ]] && ((10#$value <= 65535)); then
            printf -v "$1" '%d' "$((10#$value))"
            return 0
        fi
        warn '端口须为 1～65535'
    done
    return 1
}

measure_speed() {
    local label=$1 role=$2 target=$3 port=$4
    shift 4
    local output speed retrans rc detail
    output=$(run_bounded 25 iperf3 -c "$target" -p "$port" -t 10 -P 1 --connect-timeout 5000 "$@" 2>&1) || {
        rc=$?
        detail=${output%%$'\n'*}
        if (( rc == 124 )); then detail='测量超时'; fi
        warn "${label}吞吐未完成：${detail:-退出码 $rc}"
        return 1
    }
    speed=$(awk -v role="$role" '$NF == role {
        for(i=2;i<NF;i++) if ($i ~ /bits\/sec$/) speed=$(i-1) " " $i
    } END {if (speed != "") print speed}' <<< "$output")
    retrans=$(awk '$NF == "sender" && $(NF-1) ~ /^[0-9]+$/ && $(NF-2) ~ /bits\/sec$/ {count=$(NF-1)}
        END {if (count != "") print count}' <<< "$output")
    if [[ -z $speed ]]; then
        warn "${label}吞吐结果缺少带宽数据"
        return 1
    fi
    printf '%b%s%b %s' "$GREEN" "$label" "$RESET" "$speed"
    [[ -z $retrans ]] || printf ' · 重传 %s' "$retrans"
    printf '\n'
}

throughput() {
    local target=$1 port answer
    read_input '运行 10 秒吞吐测量（落地机已运行 iperf3 -s）？[y/N] ' answer || return 0
    [[ $answer == [yY] ]] || return 0
    if ! command -v iperf3 >/dev/null; then
        warn '缺少 iperf3。Debian/Ubuntu 可用 apt-get install iperf3'
        return 0
    fi
    read_port port || return 0
    measure_speed 正向 sender "$target" "$port" || true
    if read_input '测量反向吞吐？[y/N] ' answer && [[ $answer == [yY] ]]; then
        measure_speed 反向 receiver "$target" "$port" -R || true
    fi
}

main() {
    case "${1:-}" in
        --offline) OFFLINE=true ;;
        -h|--help) printf '用法：bash network_audit.sh [--offline]\n'; return 0 ;;
        '') ;;
        *) fail '用法：bash network_audit.sh [--offline]'; return 2 ;;
    esac
    if (($# > 1)); then fail '用法：bash network_audit.sh [--offline]'; return 2; fi

    local target platform ping_cmd=ping trace_cmd=traceroute
    local small large small_loss large_loss small_unit='' large_unit=''
    heading "链路检测 · v${SCRIPT_VERSION}"
    printf '%b--------------------------------%b\n' "$CYAN" "$RESET"
    while true; do
        read_input '落地机 IP 或域名（0 返回）：' target || return 0
        [[ $target != 0 ]] || return 0
        if valid_target "$target"; then break; fi
        warn '请输入有效的 IP 地址或域名'
    done

    platform=$(uname -s) || return 1
    if [[ "$platform" == Darwin && "$target" == *:* ]]; then
        ping_cmd=ping6 trace_cmd=traceroute6
    fi
    ensure_tools "$ping_cmd" "$trace_cmd"

    heading '延迟与丢包'
    if command -v "$ping_cmd" >/dev/null; then
        IFS='|' read -r small small_loss < <(ping_measure "$ping_cmd" "$target" 64 "$platform")
        IFS='|' read -r large large_loss < <(ping_measure "$ping_cmd" "$target" 1400 "$platform")
        [[ $small == '—' ]] || small_unit=' ms'
        [[ $large == '—' ]] || large_unit=' ms'
        printf '  64 B · RTT %s%s · 丢包 %s\n' "$small" "$small_unit" "$small_loss"
        printf '1400 B · RTT %s%s · 丢包 %s\n' "$large" "$large_unit" "$large_loss"
        if [[ "$small" =~ ^[0-9]+([.][0-9]+)?$ && "$large" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
            awk -v s="$small" -v l="$large" 'BEGIN {
                if (s > 0) {
                    ratio = l/s
                    printf "大包 RTT 为小包的 %.2f 倍", ratio
                    if (ratio > 1.2) printf "（可能受拥塞或 QoS 影响）"
                    print ""
                }
            }'
        fi
    else
        warn "缺少 $ping_cmd，跳过 ICMP 测量"
    fi

    heading '去程路由'
    trace_route "$target" "$trace_cmd"
    heading '回程路由'
    show_return_route
    heading '吞吐测量'
    throughput "$target"
}

if [[ -z ${BASH_SOURCE[0]:-} || ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
