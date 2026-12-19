#!/bin/sh
# trafficgen.sh: client-side traffic generator for the wrt-priority v2 R3 lab runs.
#
# Runs ON lab2 (copy to /tmp, no install). Requests are bound to lab2's Wi-Fi
# station interface (default phy0-sta0, source 172.22.1.153, which is NOT in
# lab1's TPROXY src_exclude_v4) so they traverse lab1's capture like a user.
# Read-only on routing and firewall: it only runs curl and writes /tmp files.
#
# Usage:
#   trafficgen.sh probe   [IFACE]   loop every 2 s until SIGTERM
#   trafficgen.sh long    [IFACE]   one long download, bytes/s every 5 s
#   trafficgen.sh summary [LOG...]  failure windows from the logs
#   trafficgen.sh stop    MODE      TERM the running probe or long instance
#
# Logs: /tmp/trafficgen-<mode>.log, one line per event, epoch seconds first:
#   <epoch> probe <target> <http_code> <time_total> <bytes>   (000 = failure)
#   <epoch> egress loc=<CC> warp=<on|off>                     (every 30 s, no IP)
#   <epoch> long <rate_Bps> <iface_rx_bytes>                  (every 5 s)
#   <epoch> long-stop curl_exit=<n> http=<code> bytes=<n> avg_Bps=<n>
#   <epoch> start|stop <mode> iface=<if>
# Environment overrides: BLOCKED_URL, CONTROL_URL, PROBE_RANGE_BYTES, LONG_URL.
# BusyBox ash compatible (no arrays, no bashisms).

BLOCKED_URL=${BLOCKED_URL:-https://meduza.io/}
CONTROL_URL=${CONTROL_URL:-https://www.gstatic.com/generate_204}
# The blocked probe asks for the first 64 KiB (above TSPU's 16 KiB cutoff). If the
# server ignores Range, curl reads the whole page (~590 KB) every 2 s; acceptable.
PROBE_RANGE_BYTES=${PROBE_RANGE_BYTES:-65536}
TRACE_URL=${TRACE_URL:-https://www.cloudflare.com/cdn-cgi/trace}
LONG_URL=${LONG_URL:-https://speed.cloudflare.com/__down?bytes=209715200}

die() { echo "trafficgen: $*" >&2; exit 2; }

need_iface() {
    [ -d "/sys/class/net/$1" ] || die "no interface $1"
    command -v curl >/dev/null 2>&1 || die "curl not found"
}

# one_probe LOG IFACE URL RANGE -> appends one line
one_probe() {
    _log=$1; _if=$2; _url=$3; _range=$4
    _t=$(date +%s)
    if [ -n "$_range" ]; then
        _out=$(curl -sS -o /dev/null --interface "$_if" --connect-timeout 5 --max-time 8 \
            -r "0-$((_range - 1))" -w '%{http_code} %{time_total} %{size_download}' "$_url" 2>/dev/null)
    else
        _out=$(curl -sS -o /dev/null --interface "$_if" --connect-timeout 5 --max-time 8 \
            -w '%{http_code} %{time_total} %{size_download}' "$_url" 2>/dev/null)
    fi
    [ -n "$_out" ] || _out="000 0 0"
    echo "$_t probe $_url $_out" >> "$_log"
}

egress() {
    _log=$1; _if=$2
    _tr=$(curl -sS --interface "$_if" --connect-timeout 5 --max-time 8 "$TRACE_URL" 2>/dev/null)
    _loc=$(echo "$_tr" | sed -n 's/^loc=//p' | head -n 1)
    _warp=$(echo "$_tr" | sed -n 's/^warp=//p' | head -n 1)
    echo "$(date +%s) egress loc=${_loc:-none} warp=${_warp:-none}" >> "$_log"
}

cleanup() {
    for _p in $(jobs -p 2>/dev/null); do kill "$_p" 2>/dev/null; done
    echo "$(date +%s) stop $MODE iface=$IF" >> "$LOG"
    rm -f "$PIDF"
}

mode_probe() {
    n=0
    while :; do
        one_probe "$LOG" "$IF" "$BLOCKED_URL" "$PROBE_RANGE_BYTES" &
        one_probe "$LOG" "$IF" "$CONTROL_URL" "" &
        if [ $((n % 15)) -eq 0 ]; then egress "$LOG" "$IF" & fi
        wait
        n=$((n + 1))
        sleep 2
    done
}

mode_long() {
    rxf=/sys/class/net/$IF/statistics/rx_bytes
    res=/tmp/trafficgen-long.result
    rm -f "$res"
    curl -sS -o /dev/null --interface "$IF" --connect-timeout 10 \
        -w '%{http_code} %{size_download} %{speed_download}' "$LONG_URL" > "$res" 2>/dev/null &
    cpid=$!
    prev=$(cat "$rxf")
    while kill -0 "$cpid" 2>/dev/null; do
        sleep 5
        cur=$(cat "$rxf")
        # Interface rx delta: includes any other traffic on this interface
        # (keep the probe loop on a different interface or accept the noise).
        echo "$(date +%s) long $(( (cur - prev) / 5 )) $cur" >> "$LOG"
        prev=$cur
    done
    wait "$cpid"; rc=$?
    set -- $(cat "$res" 2>/dev/null)
    echo "$(date +%s) long-stop curl_exit=$rc http=${1:-000} bytes=${2:-0} avg_Bps=${3:-0}" >> "$LOG"
    # Not an error that restarts anything: one download per run.
}

mode_summary() {
    [ $# -gt 0 ] || set -- /tmp/trafficgen-probe.log /tmp/trafficgen-long.log
    for f in "$@"; do [ -r "$f" ] || echo "trafficgen: skip unreadable $f" >&2; done
    cat "$@" 2>/dev/null | sort -n | awk '
    function hms(e,   s) { s = (e + 10800) % 86400; return sprintf("%02d:%02d:%02d", s/3600, (s%3600)/60, s%60) }
    function close_win(k, end, open) {
        printf "%-34s start=%s (%d) end=%s (%d) duration=%ds fails=%d%s\n", k, hms(st[k]), st[k], hms(end), end, end - st[k], cnt[k], open ? " OPEN" : ""
        nwin++; if (end - st[k] > maxd) maxd = end - st[k]
        infail[k] = 0
    }
    {
        e = $1; kind = $2; last = e
        if (kind == "probe") { k = $3; sub(/^https?:\/\//, "", k); k = substr(k, 1, 34); bad = ($4 !~ /^2/) }
        else if (kind == "long") { k = "long-download"; bad = ($3 + 0 == 0) }
        else if (kind == "long-stop") { k = "long-download"; bad = 1 }
        else if (kind == "egress") { eg++; if (prevloc != $3 && prevloc != "") print "egress change at " hms(e) ": " prevloc " -> " $3 " " $4; prevloc = $3; next }
        else next
        seen[k] = 1
        if (bad) { if (!infail[k]) { infail[k] = 1; st[k] = e; cnt[k] = 0 } cnt[k]++ }
        else if (infail[k]) close_win(k, e, 0)
    }
    END {
        for (k in infail) if (infail[k]) close_win(k, last, 1)
        if (!nwin) print "no failure windows"
        else printf "windows=%d longest=%ds (time is MSK; duration = first failing request to first success; OPEN = still failing at log end)\n", nwin, maxd
    }'
}

mode_stop() {
    [ -n "$1" ] || die "stop needs a mode"
    pf=/tmp/trafficgen-$1.pid
    [ -r "$pf" ] || die "no $pf"
    kill -TERM "$(cat "$pf")" && echo "sent TERM to $(cat "$pf")"
}

MODE=${1:-}
case "$MODE" in
    summary) shift; mode_summary "$@"; exit 0 ;;
    stop) mode_stop "$2"; exit 0 ;;
    probe|long) ;;
    *) die "usage: $0 probe|long [IFACE] | summary [LOG...] | stop MODE" ;;
esac
IF=${2:-phy0-sta0}
need_iface "$IF"
LOG=/tmp/trafficgen-$MODE.log
PIDF=/tmp/trafficgen-$MODE.pid
[ ! -r "$PIDF" ] || ! kill -0 "$(cat "$PIDF")" 2>/dev/null || die "$MODE already running (pid $(cat "$PIDF"))"
echo $$ > "$PIDF"
trap 'cleanup; exit 0' TERM INT
echo "$(date +%s) start $MODE iface=$IF" >> "$LOG"
"mode_$MODE"
cleanup
