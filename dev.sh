#!/usr/bin/env bash
# =============================================================================
# CRA-AGENT 本地运行脚本
# =============================================================================
# 本地（非 Docker）开发用。Docker 相关的命令在 run.sh。
#
# 用法：
#   ./dev.sh list                    查看可用的服务
#   ./dev.sh check                   启动前自检（等价于 scripts/check_setup.py）
#   ./dev.sh start all               启动 agent + 面板（推荐的完整体验）
#   ./dev.sh start dashboard         只启动面板
#   ./dev.sh start agent             只启动 agent（内含 webhook）
#   ./dev.sh start agent-github      只启动 GitHub 轮询模式
#   ./dev.sh start webhook           只启动 webhook 服务
#   ./dev.sh status                  查看各服务状态
#   ./dev.sh logs dashboard [-f]     查看日志（-f 持续跟踪）
#   ./dev.sh restart all             重启
#   ./dev.sh stop [all]              停止
#
# 面板地址可按需指定（覆盖 .streamlit/config.toml，其默认是 0.0.0.0）：
#   ./dev.sh start dashboard --address 192.168.20.129
#   ./dev.sh start dashboard --address 127.0.0.1 --port 8502
#
# 为什么 all 不等于「全部服务」：
#   `python -m src.main`（本地模式）内部已经同时启动轮询循环和 webhook 服务，
#   占用 8080。因此 agent 与独立 webhook 二选一，同时启动会端口冲突。
#   all = agent + dashboard，这是完整体验所需的最小组合。
# =============================================================================

set -uo pipefail

cd "$(dirname "$0")" || exit 1

RUN_DIR="data/run"
mkdir -p "$RUN_DIR"

# 由 main() 解析后填入；在此初始化，因为 port_of 等函数会读它
OPT_ADDRESS=""
OPT_PORT=""

# 颜色
if [ -t 1 ]; then
    R=$'\033[31m'; G=$'\033[32m'; Y=$'\033[33m'; B=$'\033[34m'; D=$'\033[2m'; N=$'\033[0m'
else
    R=''; G=''; Y=''; B=''; D=''; N=''
fi

info()  { printf '%s\n' "${B}[信息]${N} $1"; }
ok()    { printf '%s\n' "${G}[完成]${N} $1"; }
warn()  { printf '%s\n' "${Y}[注意]${N} $1"; }
err()   { printf '%s\n' "${R}[错误]${N} $1" >&2; }

# -----------------------------------------------------------------------------
# 服务定义
# -----------------------------------------------------------------------------
# 每个服务由若干函数描述：命令、端口、说明。用函数而非关联数组，方便取值。

ALL_SERVICES=(dashboard agent agent-github webhook)

port_of() {
    case "$1" in
        dashboard) echo "${OPT_PORT:-8501}" ;;
        agent) echo 8080 ;;
        webhook) echo 8080 ;;
        *) echo "" ;;
    esac
}

desc_of() {
    case "$1" in
        dashboard)    echo "Web 界面（Streamlit）" ;;
        agent)        echo "本地轮询 + webhook（占用 8080）" ;;
        agent-github) echo "GitHub API 轮询（不占端口，无需 webhook）" ;;
        webhook)      echo "仅 webhook 服务（与 agent 互斥）" ;;
        *)            echo "" ;;
    esac
}

pid_file()  { echo "$RUN_DIR/$1.pid"; }
log_file()  { echo "$RUN_DIR/$1.log"; }
port_file() { echo "$RUN_DIR/$1.port"; }

# 端口在启动时才最终确定（--port 可覆盖默认值），因此记录下来供 status 使用。
# 否则重启到别的端口后，状态表仍显示默认端口。
recorded_port() { cat "$(port_file "$1")" 2>/dev/null; }

effective_port() {
    local recorded
    recorded="$(recorded_port "$1")"
    echo "${recorded:-$(port_of "$1")}"
}

# -----------------------------------------------------------------------------
# 进程工具
# -----------------------------------------------------------------------------

is_running() {
    local svc="$1" pf pid
    pf="$(pid_file "$svc")"
    [ -f "$pf" ] || return 1
    pid="$(cat "$pf" 2>/dev/null)"
    [ -n "$pid" ] || return 1
    if kill -0 "$pid" 2>/dev/null; then
        return 0
    fi
    # pid 文件存在但进程已不在：清理陈旧文件
    rm -f "$pf"
    return 1
}

running_pid() { cat "$(pid_file "$1")" 2>/dev/null; }

port_in_use() {
    local port="$1"
    [ -n "$port" ] || return 1
    ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${port}$"
}

# 谁占了端口（用于给出可操作的错误信息）
port_owner() {
    local port="$1"
    ss -ltnp 2>/dev/null | grep -E "[:.]${port}\b" | head -1 |
        sed -E 's/.*users:\(\("([^"]+)".*/\1/' || true
}

# -----------------------------------------------------------------------------
# 启动前的公共检查
# -----------------------------------------------------------------------------

preflight_python() {
    # 依赖缺失时给出可操作的提示 —— 最常见的原因是忘记激活 conda 环境
    if ! python -c 'import streamlit, uvicorn, langgraph, fastapi' 2>/dev/null; then
        err "Python 环境不完整，缺少依赖。"
        if [ "${CONDA_DEFAULT_ENV:-}" != "cra-agent" ]; then
            warn "当前 conda 环境是 '${CONDA_DEFAULT_ENV:-无}'，看起来没有激活。试试："
            printf '        conda activate cra-agent\n'
        fi
        printf '      或者安装依赖： pip install -e ".[dev]"\n'
        return 1
    fi
    return 0
}

# -----------------------------------------------------------------------------
# start
# -----------------------------------------------------------------------------

build_cmd() {
    # 输出要执行的命令；额外参数由调用方通过全局变量传入
    local svc="$1"
    case "$svc" in
        dashboard)
            printf 'streamlit run src/dashboard/app.py'
            [ -n "$OPT_ADDRESS" ] && printf ' --server.address %s' "$OPT_ADDRESS"
            [ -n "$OPT_PORT" ] && printf ' --server.port %s' "$OPT_PORT"
            ;;
        agent)        printf 'python -m src.main' ;;
        agent-github) printf 'python -m src.main --mode github' ;;
        webhook)
            printf 'uvicorn src.webhook.server:app --host %s --port %s' \
                "${WEBHOOK_HOST:-0.0.0.0}" "${WEBHOOK_PORT:-8080}"
            ;;
        *) return 1 ;;
    esac
}

start_one() {
    local svc="$1"
    if [ -z "$(desc_of "$svc")" ]; then
        err "未知服务：$svc（用 ./dev.sh list 查看可用服务）"
        return 1
    fi

    if is_running "$svc"; then
        warn "$svc 已在运行（pid $(running_pid "$svc")），跳过。"
        return 0
    fi

    # agent 与 webhook 都占 8080，只能有一个
    local port; port="$(port_of "$svc")"
    if [ "$svc" = "webhook" ] || [ "$svc" = "agent" ]; then
        local other
        other=$([ "$svc" = "agent" ] && echo webhook || echo agent)
        if is_running "$other"; then
            err "$other 正在运行且占用 ${port} 端口，$svc 无法同时启动。"
            printf '      两者都提供 webhook 服务。先停掉一个：\n'
            printf '        ./dev.sh stop %s\n' "$other"
            return 1
        fi
    fi

    if port_in_use "$port" && ! is_running "$svc"; then
        err "端口 ${port} 已被占用（${svc} 需要它）。"
        local owner; owner="$(port_owner "$port")"
        [ -n "$owner" ] && printf '      占用进程：%s\n' "$owner"
        printf '      用 ss -ltnp | grep :%s 查看，或先停掉它。\n' "$port"
        return 1
    fi

    local cmd; cmd="$(build_cmd "$svc")"
    local lf; lf="$(log_file "$svc")"

    info "启动 $svc：$cmd"
    # setsid 让进程脱离当前终端，脚本退出后继续运行
    setsid bash -c "exec $cmd" >"$lf" 2>&1 < /dev/null &
    local pid=$!
    echo "$pid" > "$(pid_file "$svc")"

    # 等一小会儿，确认没有立刻退出（配置错误时会在这一步暴露）
    sleep 3
    if ! kill -0 "$pid" 2>/dev/null; then
        err "$svc 启动后立即退出。日志末尾："
        tail -n 15 "$lf" 2>/dev/null | sed 's/^/      /'
        rm -f "$(pid_file "$svc")" "$(port_file "$svc")"
        return 1
    fi

    if [ -n "$port" ]; then
        echo "$port" > "$(port_file "$svc")"
        ok "$svc 已启动（pid ${pid}，端口 ${port}，日志 ${lf}）"
    else
        ok "$svc 已启动（pid ${pid}，日志 ${lf}）"
    fi
    return 0
}

cmd_start() {
    local targets=("$@")
    if [ ${#targets[@]} -eq 0 ]; then
        targets=(all)
    fi
    if [ "${targets[0]}" = "all" ]; then
        # all = agent + dashboard；webhook 与 agent 冲突，不包含
        targets=(agent dashboard)
    fi

    preflight_python || return 1

    local failed=0
    for svc in "${targets[@]}"; do
        start_one "$svc" || failed=1
    done

    if [ "$failed" -eq 0 ]; then
        printf '\n'
        cmd_status
        if [[ " ${targets[*]} " == *" dashboard "* ]]; then
            local addr="${OPT_ADDRESS:-$(grep -oP 'address\s*=\s*"\K[^"]+' .streamlit/config.toml 2>/dev/null)}"
            addr="${addr:-0.0.0.0}"
            local p="${OPT_PORT:-8501}"
            printf '\n'
            if [ "$addr" = "0.0.0.0" ]; then
                info "面板地址（本机）：http://127.0.0.1:${p}"
                local ip; ip="$(ip -4 addr show scope global 2>/dev/null | grep -oP 'inet \K[\d.]+' | head -1)"
                [ -n "$ip" ] && info "面板地址（其他设备）：http://${ip}:${p}"
            else
                info "面板地址：http://${addr}:${p}"
            fi
        fi
    fi
    return "$failed"
}

# -----------------------------------------------------------------------------
# stop / restart
# -----------------------------------------------------------------------------

stop_one() {
    local svc="$1"
    if ! is_running "$svc"; then
        info "$svc 未在运行。"
        return 0
    fi

    local pid; pid="$(running_pid "$svc")"
    info "停止 $svc（pid ${pid}）…"

    # SIGTERM 让服务走优雅关闭（agent 和 uvicorn 都注册了处理器）
    kill -TERM "$pid" 2>/dev/null
    local i
    for i in $(seq 1 20); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.5
    done

    if kill -0 "$pid" 2>/dev/null; then
        warn "$svc 未在 10 秒内退出，强制结束。"
        kill -KILL "$pid" 2>/dev/null
        sleep 1
    fi

    rm -f "$(pid_file "$svc")" "$(port_file "$svc")"
    ok "$svc 已停止。"
    return 0
}

cmd_stop() {
    local targets=("$@")
    if [ ${#targets[@]} -eq 0 ] || [ "${targets[0]}" = "all" ]; then
        targets=("${ALL_SERVICES[@]}")
    fi
    for svc in "${targets[@]}"; do
        stop_one "$svc"
    done
}

cmd_restart() {
    cmd_stop "$@"
    printf '\n'
    cmd_start "$@"
}

# -----------------------------------------------------------------------------
# status / list / logs
# -----------------------------------------------------------------------------

cmd_status() {
    # 由 python 渲染：CJK 字符占 2 个显示列却占 3 个字节，printf 的 %-Ns 按字节
    # 补齐会让中英文混排的列错位。这里按显示宽度计算。
    local rows=()
    local svc pid port desc running
    for svc in "${ALL_SERVICES[@]}"; do
        port="$(effective_port "$svc")"
        desc="$(desc_of "$svc")"
        if is_running "$svc"; then
            pid="$(running_pid "$svc")"
            running="1"
        else
            pid="-"
            running="0"
        fi
        rows+=("${svc}|${running}|${pid}|${port:--}|${desc}")
    done

    printf '%s\n' "${rows[@]}" | python3 -c "$(cat <<'PYEOF'
import sys
import unicodedata


def width(text):
    """Display columns, counting East Asian wide characters as two."""
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def pad(text, size):
    return text + " " * max(0, size - width(text))


GREEN, DIM, RESET = "\033[32m", "\033[2m", "\033[0m"
columns = [("服务", 14), ("状态", 6), ("PID", 9), ("端口", 6), ("说明", 0)]
print(DIM + " ".join(pad(h, w) for h, w in columns).rstrip() + RESET)

for line in sys.stdin:
    name, running, pid, port, desc = line.rstrip("\n").split("|", 4)
    state, colour = ("运行中", GREEN) if running == "1" else ("已停止", DIM)
    print(
        pad(name, 14)
        + " "
        + colour
        + pad(state, 6)
        + RESET
        + " "
        + pad(pid, 9)
        + " "
        + pad(port, 6)
        + " "
        + desc
    )
PYEOF
)"
}

cmd_list() {
    printf '可用服务：\n\n'
    for svc in "${ALL_SERVICES[@]}"; do
        printf '  %-14s %s' "$svc" "$(desc_of "$svc")"
        [ -n "$(port_of "$svc")" ] && printf '  %s' "${D}端口 $(port_of "$svc")${N}"
        printf '\n'
        printf '  %-14s %s\n' "" "${D}$(build_cmd "$svc")${N}"
    done
    printf '\n%s\n' "组合："
    printf '  %-14s %s\n' "all" "agent + dashboard（推荐；webhook 已含在 agent 内）"
}

cmd_logs() {
    local svc="${1:-}"
    shift || true
    local follow=""
    [ "${1:-}" = "-f" ] && follow="-f"

    if [ -z "$svc" ]; then
        err "用法：./dev.sh logs <服务> [-f]"
        return 1
    fi
    local lf; lf="$(log_file "$svc")"
    if [ ! -f "$lf" ]; then
        err "$svc 还没有日志（$lf 不存在）。"
        return 1
    fi
    if [ -n "$follow" ]; then
        info "跟踪 $lf（Ctrl+C 退出，不会停止服务）"
        tail -f "$lf"
    else
        tail -n 60 "$lf"
    fi
}

cmd_check() {
    # 参数透传，例如 ./dev.sh check --offline
    info "运行启动前自检…"
    printf '\n'
    python scripts/check_setup.py "$@"
}

# -----------------------------------------------------------------------------
# 入口
# -----------------------------------------------------------------------------

usage() {
    sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
}

main() {
    local command="${1:-help}"
    shift || true

    # 解析面板相关的可选参数（其余参数按服务名处理）
    OPT_ADDRESS=""; OPT_PORT=""
    local positional=()
    while [ $# -gt 0 ]; do
        case "$1" in
            --address) OPT_ADDRESS="${2:-}"; shift 2 ;;
            --port)    OPT_PORT="${2:-}"; shift 2 ;;
            -h|--help) usage; return 0 ;;
            *)         positional+=("$1"); shift ;;
        esac
    done

    case "$command" in
        start)   cmd_start "${positional[@]}" ;;
        stop)    cmd_stop "${positional[@]}" ;;
        restart) cmd_restart "${positional[@]}" ;;
        status)  cmd_status ;;
        list)    cmd_list ;;
        logs)    cmd_logs "${positional[@]}" ;;
        check)   cmd_check "${positional[@]}" ;;
        help|-h|--help) usage ;;
        *)
            err "未知命令：$command"
            printf '\n'
            usage
            return 1
            ;;
    esac
}

main "$@"
