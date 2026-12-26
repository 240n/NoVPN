#!/usr/bin/env bash
# novpn-steam-watch UID — let Steam games bypass the VPN when Steam does.
#
# Since the Steam client update of 2026-11-11 (64-bit client in a Steam Runtime
# container), steam-launch-wrapper puts every game into its own systemd scope,
#   user@UID.service/app.slice/app-steam-app<AppID>-<pid>.scope
# (env STEAM_LAUNCH_WRAPPER_SCOPE=1). The game leaves novpn.slice, so it no
# longer inherits the bypass from Steam, and "novpn %command%" in the launch
# options does not help either: the wrapper runs first, then Steam re-scopes.
#
# The launch shell keeps direct games in novpn.slice from socket creation.
# This fallback watcher monitors app.slice for new app-steam-app*.scope cgroups and decides
# per game, in this order:
#   1. NOVPN_ROUTE in the game's environment: "vpn" (set by viavpn in the launch
#      options) or "direct" (set by novpn);
#   2. AppID listed in NOVPN_STEAM_VIA_VPN (/etc/novpn.conf) -> through the VPN;
#   3. otherwise the game follows whoever launched it: if the first process
#      outside the scope (Steam's launcher service) is in novpn.slice -> direct.
# For "direct" scopes it attaches the socket-mark BPF program (novpn-bpf) to the
# scope's cgroup and adds an nft rule "socket cgroupv2 ... -> mark" in chain
# steam<UID> of table inet novpn, same as novpn-mark@ does for novpn.slice.
# State for "novpn --list": /run/novpn/steam-<UID>.

set -uo pipefail

CONF=${NOVPN_CONF:-/etc/novpn.conf}
NOVPN_MARK=0x2024
NOVPN_STEAM_GAMES=1
NOVPN_STEAM_VIA_VPN=""
# shellcheck source=/dev/null
[[ -r $CONF ]] && . "$CONF"

U=${1:-}
[[ $U =~ ^[0-9]+$ ]] || { echo "usage: ${0##*/} UID" >&2; exit 2; }

# Overridable for tests.
CGROUP_ROOT=${NOVPN_CGROUP_ROOT:-/sys/fs/cgroup}
PROC=${NOVPN_PROC:-/proc}
BPF_FS=${NOVPN_BPF_FS:-/sys/fs/bpf}
PIN_DIR=$BPF_FS/nvsteam
BPF_HELPER=${NOVPN_BPF_HELPER:-$(dirname "$(readlink -f "$0")")/novpn-bpf}
NFT=${NOVPN_NFT:-nft}
STATE_DIR=${NOVPN_STATE_DIR:-/run/novpn}
STATE=$STATE_DIR/steam-$U
INTERVAL=${NOVPN_STEAM_INTERVAL:-0.5}
# Wake immediately on cgroup changes. Periodic scans cover missed events.

NFT_TABLE=novpn
CHAIN=steam$U
REL_BASE=user.slice/user-$U.slice/user@$U.service/app.slice
BASE=$CGROUP_ROOT/$REL_BASE

log() { echo "novpn-steam: $*"; }

if [[ $NOVPN_STEAM_GAMES != 1 ]]; then
    log "NOVPN_STEAM_GAMES=$NOVPN_STEAM_GAMES, not watching Steam games"
    exit 0
fi

declare -A ROUTE=()   # scope name -> direct | vpn
declare -A TRIES=()   # scope name -> attempts while it had no processes
NFT_DIRTY=1

bpf_ok=0
if command -v python3 >/dev/null && [[ ${NOVPN_BPF:-1} == 1 && -x $BPF_HELPER ]]; then
    if [[ $(stat -f -c %T "$BPF_FS" 2>/dev/null) == bpf_fs ]] || [[ -n ${NOVPN_BPF_FS:-} ]]; then
        mkdir -p "$PIN_DIR" 2>/dev/null && bpf_ok=1
    fi
fi
((bpf_ok)) || log "warning: BPF socket mark unavailable, using nft marking only"

env_route() { # $1 = pid -> prints direct|vpn|""
    tr '\0' '\n' <"$PROC/$1/environ" 2>/dev/null |
        awk -F= '$1 == "NOVPN_ROUTE" { v = $2 } END { print v }'
}

ppid_of() { awk '/^PPid:/ { print $2 }' "$PROC/$1/status" 2>/dev/null; }
cgroup_of() { sed -n 's/^0:://p' "$PROC/$1/cgroup" 2>/dev/null; }

in_list() { # $1 = word, $2 = space separated list
    local w
    for w in $2; do [[ $w == "$1" ]] && return 0; done
    return 1
}

# Is a "steam" process of this user running in novpn.slice? (fallback)
steam_in_novpn() {
    local p
    for p in "$PROC"/[0-9]*; do
        [[ $(cat "$p/comm" 2>/dev/null) == steam ]] || continue
        [[ $(awk '/^Uid:/ { print $2 }' "$p/status" 2>/dev/null) == "$U" ]] || continue
        [[ $(cgroup_of "${p##*/}") == */novpn.slice/* ]] && return 0
    done
    return 1
}

# decide NAME -> prints "direct reason" | "vpn reason" | "retry"
decide() {
    local name=$1 appid pid r p pp cg i own
    appid=${name#app-steam-app}
    appid=${appid%%-*}
    pid=$(head -n 1 "$BASE/$name/cgroup.procs" 2>/dev/null)
    if [[ -z $pid ]]; then
        echo retry
        return
    fi

    r=$(env_route "$pid")
    case $r in
        vpn) echo "vpn NOVPN_ROUTE=vpn (viavpn in launch options)"; return ;;
        direct) echo "direct NOVPN_ROUTE=direct (novpn)"; return ;;
    esac

    if in_list "$appid" "$NOVPN_STEAM_VIA_VPN"; then
        echo "vpn AppID $appid is in NOVPN_STEAM_VIA_VPN"
        return
    fi

    own="/$REL_BASE/$name"
    p=$pid
    for ((i = 0; i < 25; i++)); do
        pp=$(ppid_of "$p")
        [[ -n $pp && $pp -gt 1 ]] || break
        cg=$(cgroup_of "$pp")
        if [[ $cg != "$own" ]]; then
            if [[ $cg == */novpn.slice/* ]]; then
                echo "direct launched from novpn.slice (pid $pp)"
            else
                echo "vpn launched from ${cg:-?} (pid $pp)"
            fi
            return
        fi
        p=$pp
    done

    if steam_in_novpn; then
        echo "direct Steam runs in novpn.slice"
    else
        echo "vpn Steam is not in novpn.slice"
    fi
}

# bpffs reserves dots. Use a UID prefix and drop the .scope suffix.
pin_of() { printf '%s/u%s-%s\n' "$PIN_DIR" "$U" "${1%.scope}"; }

bpf_attach() {
    ((bpf_ok)) || return 0
    "$BPF_HELPER" attach "$BASE/$1" "$NOVPN_MARK" "$(pin_of "$1")" ||
        log "warning: BPF attach failed for $1 (nft marking still applies)"
}

bpf_detach() {
    [[ -e $(pin_of "$1") ]] || return 0
    "$BPF_HELPER" detach "$BASE/$1" "$(pin_of "$1")" 2>/dev/null || rm -f "$(pin_of "$1")"
}

# Rebuild chain steam<UID> from the live "direct" scopes.
nft_rebuild() {
    local name script level
    $NFT list table inet "$NFT_TABLE" >/dev/null 2>&1 || return 1
    level=$(($(awk -F/ '{ print NF }' <<<"$REL_BASE") + 1))
    script="add chain inet $NFT_TABLE $CHAIN"$'\n'"flush chain inet $NFT_TABLE $CHAIN"$'\n'
    for name in "${!ROUTE[@]}"; do
        [[ ${ROUTE[$name]} == direct && -d $BASE/$name ]] || continue
        script+="add rule inet $NFT_TABLE $CHAIN socket cgroupv2 level $level \"$REL_BASE/$name\" meta mark set $NOVPN_MARK ct mark set $NOVPN_MARK"$'\n'
    done
    $NFT -f - <<<"$script" || return 1
    if ! grep -qw "jump $CHAIN" <<<"$($NFT list chain inet "$NFT_TABLE" session 2>/dev/null)"; then
        $NFT add rule inet "$NFT_TABLE" session jump "$CHAIN" || return 1
    fi
    return 0
}

write_state() {
    local name tmp
    mkdir -p "$STATE_DIR"
    tmp=$(mktemp "$STATE_DIR/.steam-$U.XXXXXX") || return
    for name in "${!ROUTE[@]}"; do echo "$name ${ROUTE[$name]}"; done >"$tmp"
    chmod 644 "$tmp"
    mv -f "$tmp" "$STATE"
}

cleanup() {
    local name
    if [[ -n ${EVENT_PID:-} ]]; then kill "$EVENT_PID" 2>/dev/null || true; fi
    for name in "${!ROUTE[@]}"; do bpf_detach "$name"; done
    if $NFT list chain inet "$NFT_TABLE" "$CHAIN" >/dev/null 2>&1; then
        $NFT flush chain inet "$NFT_TABLE" "$CHAIN" 2>/dev/null
    fi
    rm -f "$STATE"
    log "stopped"
    exit 0
}
trap cleanup TERM INT

log "watching $BASE (mark $NOVPN_MARK, via VPN AppIDs: ${NOVPN_STEAM_VIA_VPN:-none})"
shopt -s nullglob
# inotify is optional. Keep the periodic fallback if cgroupfs lacks it.
EVENT_PID=
if [[ -d $BASE ]] && command -v python3 >/dev/null; then
    coproc NOTIFIER { exec python3 -I -u -c '
import ctypes, os, sys
libc = ctypes.CDLL(None)
fd = libc.inotify_init1(os.O_CLOEXEC)
if fd < 0 or libc.inotify_add_watch(fd, os.fsencode(sys.argv[1]), 0xfc0) < 0:
    sys.exit(1)
print("ready")
while True:
    data = os.read(fd, 65536)
    if not data: break
    print("scan")
' "$BASE"; }
    EVENT_PID=$NOTIFIER_PID
    exec {EVENT_FD}<&"${NOTIFIER[0]}"
    if ! read -r -t 1 -u "$EVENT_FD" reply || [[ $reply != ready ]]; then
        kill "$EVENT_PID" 2>/dev/null || true
        EVENT_PID=
    else
        log "cgroup event monitoring active"
    fi
fi
next_check=0
while :; do
    changed=0

    for d in "$BASE"/app-steam-app*.scope; do
        name=${d##*/}
        [[ $name =~ ^app-steam-app[0-9]+-[0-9]+\.scope$ && -d $d ]] || continue
        [[ -n ${ROUTE[$name]:-} ]] && continue
        res=$(decide "$name")
        if [[ $res == retry ]]; then
            TRIES[$name]=$((${TRIES[$name]:-0} + 1))
            continue
        fi
        ROUTE[$name]=${res%% *}
        unset "TRIES[$name]"
        log "$name -> ${res%% *}: ${res#* }"
        if [[ ${ROUTE[$name]} == direct ]]; then
            bpf_attach "$name"
            NFT_DIRTY=1
        fi
        changed=1
    done

    for name in "${!ROUTE[@]}"; do
        [[ -d $BASE/$name ]] && continue
        [[ ${ROUTE[$name]} == direct ]] && { bpf_detach "$name"; NFT_DIRTY=1; }
        log "$name ended"
        unset "ROUTE[$name]"
        changed=1
    done
    for name in "${!TRIES[@]}"; do
        [[ -d $BASE/$name ]] || unset "TRIES[$name]"
    done

    # Every ~5 s re-check that our chain survived (novpn-route restart recreates the table).
    if ((SECONDS >= next_check)); then
        next_check=$((SECONDS + 5))
        if ! live=$($NFT list chain inet "$NFT_TABLE" "$CHAIN" 2>/dev/null) ||
            ! grep -qw "jump $CHAIN" <<<"$($NFT list chain inet "$NFT_TABLE" session 2>/dev/null)"; then
            NFT_DIRTY=1
        else
            for name in "${!ROUTE[@]}"; do
                if [[ ${ROUTE[$name]} == direct && $live != *"$name"* ]]; then NFT_DIRTY=1; fi
            done
        fi
    fi
    if ((NFT_DIRTY)) && nft_rebuild; then
        NFT_DIRTY=0
    fi
    ((changed)) && write_state

    if [[ -n $EVENT_PID ]]; then
        delay=$INTERVAL
        # A new scope can be created just before its first PID arrives.
        if (( ${#TRIES[@]} )); then delay=0.025; fi
        if read -r -t "$delay" -u "$EVENT_FD" reply; then
            continue
        elif (( $? > 128 )); then
            continue
        fi
        log "cgroup event source closed, returning to periodic scans"
        EVENT_PID=
    fi
    sleep "$INTERVAL" &
    wait $!
done
