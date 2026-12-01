#!/bin/bash
# 从随包的 vt.sh 启动内网版菜单。

entry_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
if [[ ! -r $entry_dir/vt.sh ]]; then
    printf '错误：缺少 vt.sh，请把两个入口文件放在同一目录。\n' >&2
    exit 1
fi

source "$entry_dir/vt.sh" || exit 1
if ! declare -F intranet_main >/dev/null; then
    printf '错误：vt.sh 版本过旧，请与 vt-intranet.sh 一起更新。\n' >&2
    exit 1
fi
intranet_main "$@"
