#!/bin/bash
# Measure, on a real board, how much CPU time Dropbear and ferrisftp each
# use for an SFTP transfer, how fast it is with each cipher and with other
# receive windows of Dropbear, and how fast ferrisftp hashes files there.
#
# usage (as root): measure-board.sh
#
# Environment:
#   SIZE_MIB  size of the test file (default: 512, less if RAM is short)
#   RUNS      runs per test; the median is reported (default 3)
#   PORT      local port for the test Dropbear (default 2299)
#
# What it does to the system, all of it undone at the end, also after
# Ctrl-C:
#   - starts a second Dropbear on 127.0.0.1, with its own host key. The
#     running SSH server and its settings are not touched.
#   - creates the user "ferrisbench", which can only log in with a key made
#     for this run, and only while this script runs.
#   - keeps its files in RAM (/dev/shm), so that an SD card neither limits
#     the result nor wears out.
#
# Needs: Dropbear with ferrisftp installed (scripts/install.sh) and the
# OpenSSH client (apt install openssh-client). The client runs on the same
# board, so it competes for CPU and memory: speeds over a network can
# differ, but the CPU time of each process is its own.

set -euo pipefail

RUNS=${RUNS:-3}
PORT=${PORT:-2299}
USER_NAME=ferrisbench
CIPHERS="chacha20-poly1305@openssh.com aes128-gcm@openssh.com aes128-ctr aes256-ctr"

die() { echo "error: $*" >&2; exit 1; }

# --- checks before anything is changed ------------------------------------

[ "$(id -u)" = 0 ] || die "please run as root"
command -v dropbear > /dev/null || die "Dropbear is not installed"
command -v dropbearkey > /dev/null || die "dropbearkey is missing (package dropbear-bin)"
command -v sftp > /dev/null || die "the sftp client is missing: apt install openssh-client"
! id "$USER_NAME" > /dev/null 2>&1 ||
    die "user $USER_NAME exists already, from an aborted run? remove it: userdel $USER_NAME"

# The path of the SFTP server is compiled into Dropbear.
SFTP_SERVER=$(grep -ao '/[A-Za-z0-9/._-]*sftp-server' "$(command -v dropbear)" | head -n 1)
[ -x "$SFTP_SERVER" ] || die "$SFTP_SERVER does not exist; install ferrisftp first"
VERSION=$("$SFTP_SERVER" -V 2>&1 < /dev/null | head -n 1 || true)
case $VERSION in
    ferrisftp*) ;;
    *) die "$SFTP_SERVER is not ferrisftp" ;;
esac

# The test file and its uploaded copy are both in RAM at the same time.
# Take at most a quarter of what is free for each.
ram=$(awk '/^MemAvailable:/ {print int($2 / 1024 / 4)}' /proc/meminfo)
shm=$(df -m /dev/shm | awk 'NR == 2 {print int($4 / 3)}')
SIZE_MIB=${SIZE_MIB:-512}
[ "$SIZE_MIB" -le "$ram" ] || SIZE_MIB=$ram
[ "$SIZE_MIB" -le "$shm" ] || SIZE_MIB=$shm
[ "$SIZE_MIB" -ge 16 ] || die "not enough free memory"

# The receive window: how much data a client may send before it has to wait
# for Dropbear to ask for more. A small one slows down uploads. Debian and
# DietPi set it in /etc/default/dropbear; Dropbear's own default is 24576.
# The transfers below use the window of the board's real SSH server.
real_window() {
    local w=
    # The option of a running Dropbear counts most.
    w=$(pgrep -a dropbear | grep -oE -- '-W *[0-9]+' | grep -oE '[0-9]+' | head -n 1 || true)
    if [ -z "$w" ] && [ -r /etc/default/dropbear ]; then
        w=$(sed -nE 's/^[^#]*DROPBEAR_RECEIVE_WINDOW="?([0-9]+).*/\1/p' /etc/default/dropbear | tail -n 1)
    fi
    echo "${w:-24576}"
}
WINDOW=$(real_window)

# --- set up ---------------------------------------------------------------

WORK=$(mktemp -d /dev/shm/ferrisbench.XXXXXX)
LISTENER=
cleanup() {
    trap - EXIT INT TERM
    [ -z "$LISTENER" ] || kill "$LISTENER" 2> /dev/null || true
    pkill -u "$USER_NAME" 2> /dev/null || true
    userdel "$USER_NAME" > /dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

HOME_DIR=$WORK/home
useradd --no-create-home --home-dir "$HOME_DIR" --shell /bin/sh "$USER_NAME"
chmod 711 "$WORK"
mkdir -p "$HOME_DIR/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$WORK/key"
cp "$WORK/key.pub" "$HOME_DIR/.ssh/authorized_keys"
head -c $((SIZE_MIB * 1048576)) /dev/urandom > "$WORK/src.bin"
chmod 644 "$WORK/src.bin"
chown -R "$USER_NAME" "$HOME_DIR"
chmod 700 "$HOME_DIR" "$HOME_DIR/.ssh"

dropbearkey -t ed25519 -f "$WORK/host" > /dev/null 2>&1
# start_dropbear WINDOW [COMMAND...]: (re)start the test Dropbear with that
# receive window, through COMMAND if given. -s: no password logins.
start_dropbear() {
    local window=$1
    shift
    if [ -n "$LISTENER" ]; then
        kill "$LISTENER" 2> /dev/null || true
        wait "$LISTENER" 2> /dev/null || true
    fi
    "$@" dropbear -F -E -s -W "$window" -p "127.0.0.1:$PORT" -r "$WORK/host" -P "$WORK/pid" 2> "$WORK/log" &
    LISTENER=$!
    sleep 1
    kill -0 "$LISTENER" 2> /dev/null || { cat "$WORK/log"; die "the test Dropbear did not start"; }
}
start_dropbear "$WINDOW"

# --- measuring ------------------------------------------------------------

# Prints "start_ns end_ns dropbear_ticks sftp_ticks peak_rss_kib anon_kib" for the
# session that is open right now. sftp runs this with its "!" command
# before and after a transfer, while both server processes still exist.
# Looking through /proc takes a moment on a small board, hence two times:
# the transfer lies between the end of the first and the start of the
# second snapshot.
cat > "$WORK/snap" << 'EOF'
#!/bin/bash
# usage: snap LISTENER_PID
start=$(date +%s%N)
todo=$1 dropbear=0 sftp=0 peak=0 anon=0
while [ -n "$todo" ]; do
    next=
    for parent in $todo; do
        for stat in /proc/[0-9]*/stat; do
            { read -r line < "$stat"; } 2> /dev/null || continue
            # The name in parentheses can hold spaces: split after it.
            name=${line#*(} name=${name%)*}
            read -r -a f <<< "${line##*) }" # f[1] ppid, f[11] utime, f[12] stime
            [ "${f[1]}" = "$parent" ] || continue
            pid=${line%% *}
            next="$next $pid"
            case $name in
                dropbear) dropbear=$((dropbear + f[11] + f[12])) ;;
                sftp-server | ferrisftp)
                    sftp=$((sftp + f[11] + f[12]))
                    peak=$(awk '/^VmHWM:/ {print $2}' "/proc/$pid/status")
                    anon=$(awk '/^RssAnon:/ {print $2}' "/proc/$pid/status")
                    ;;
            esac
        done
    done
    todo=$next
done
echo "$start $(date +%s%N) $dropbear $sftp $peak $anon"
EOF
chmod +x "$WORK/snap"

HZ=$(getconf CLK_TCK)
OPTS=(-q -P "$PORT" -i "$WORK/key" -o StrictHostKeyChecking=no
    -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o BatchMode=yes
    -o LogLevel=ERROR -F /dev/null)

# transfer CIPHER get|put: prints "MiB/s dropbear_s/GiB sftp_s/GiB peak anon"
transfer() {
    local cipher=$1 cmd
    if [ "$2" = get ]; then
        cmd="get $WORK/src.bin /dev/null"
    else
        cmd="put $WORK/src.bin $HOME_DIR/up.bin"
    fi
    printf '!%s %s > %s\n%s\n!%s %s > %s\n' \
        "$WORK/snap" "$LISTENER" "$WORK/a" "$cmd" \
        "$WORK/snap" "$LISTENER" "$WORK/b" > "$WORK/batch"
    sftp "${OPTS[@]}" -c "$cipher" -b "$WORK/batch" "$USER_NAME@127.0.0.1" > /dev/null 2> "$WORK/err" || return 1
    if [ "$2" = put ]; then
        cmp -s "$WORK/src.bin" "$HOME_DIR/up.bin" || die "uploaded data differs"
        rm -f "$HOME_DIR/up.bin"
    fi
    cat "$WORK/a" "$WORK/b" | awk -v mib="$SIZE_MIB" -v hz="$HZ" '
        NR == 1 { t = $2; d = $3; s = $4 }
        NR == 2 { g = 1024 / mib / hz
                  printf "%.0f %.2f %.3f %d %d\n", mib / (($1 - t) / 1e9), ($3 - d) * g, ($4 - s) * g, $5, $6 }'
}

# median COLUMN < rows
median() { awk -v c="$1" '{print $c}' | sort -n | awk '{a[NR] = $1} END {print a[int((NR + 1) / 2)]}'; }

echo "### ferrisftp board measurement"
echo "date:     $(date -u +%F)"
echo "board:    $({ tr -d '\0' < /proc/device-tree/model; } 2> /dev/null | grep . || sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo | head -n 1)"
# shellcheck disable=SC1091 # exists on every current distribution
echo "system:   $(. /etc/os-release; echo "$PRETTY_NAME"), kernel $(uname -r), $(uname -m)"
echo "CPUs:     $(nproc), governor $(cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2> /dev/null | sort | uniq -c | awk '{printf "%s%s x%s", s, $2, $1; s = ", "} END {if (!s) printf "unknown"}')"
echo "max MHz:  $(cat /sys/devices/system/cpu/cpu*/cpufreq/cpuinfo_max_freq 2> /dev/null | awk '{printf "%d ", $1 / 1000} END {if (!NR) printf "unknown"}')"
echo "crypto:   $(grep -m 1 -E '^(Features|flags)' /proc/cpuinfo | tr ' ' '\n' | grep -xE 'aes|pmull|sha1|sha2|sha_ni|vaes' | tr '\n' ' ')"
echo "servers:  $(dropbear -V 2>&1 | head -n 1), $VERSION"
echo "client:   $(ssh -V 2>&1)"
echo "window:   $WINDOW bytes (receive window of this board's SSH server)"
echo "test:     $SIZE_MIB MiB in RAM, median of $RUNS runs, client on the same board"
echo
echo "CPU time in seconds per GiB transferred:"
echo
echo "| Cipher | Direction | Speed | Dropbear | ferrisftp | ferrisftp's share |"
echo "|---|---|---|---|---|---|"
peak=0 anon=0 worked=0
for cipher in $CIPHERS; do
    for op in get put; do
        : > "$WORK/rows"
        ok=1
        for _ in $(seq "$RUNS"); do
            transfer "$cipher" "$op" >> "$WORK/rows" || { ok=0; break; }
        done
        if [ $ok = 0 ]; then
            echo "| $cipher | - | not available: $(head -n 1 "$WORK/err" | tr -d '\r' | tr '|' ' ' | cut -c 1-60) | | | |"
            break
        fi
        worked=1
        speed=$(median 1 < "$WORK/rows") d=$(median 2 < "$WORK/rows") s=$(median 3 < "$WORK/rows")
        p=$(median 4 < "$WORK/rows") a=$(median 5 < "$WORK/rows")
        [ "$p" -le "$peak" ] || peak=$p
        [ "$a" -le "$anon" ] || anon=$a
        share=$(awk -v d="$d" -v s="$s" 'BEGIN {printf("%.0f", (d + s > 0) ? 100 * s / (d + s) : 0)}')
        dir=download
        [ "$op" = get ] || dir=upload
        echo "| $cipher | $dir | $speed MiB/s | $d s | $s s | $share % |"
    done
done
[ $worked = 1 ] || { cat "$WORK/log"; die "no transfer worked"; }

# Uploads with other receive windows, and with Dropbear on the fastest
# cores only. The latter shows whether the scheduler or the CPU frequency
# is what holds a slow upload back, rather than the window.
echo
echo "Uploads with the first cipher, by receive window:"
echo
echo "| Receive window | Speed | Dropbear | ferrisftp |"
echo "|---|---|---|---|"
cipher=${CIPHERS%% *}
upload_row() { # upload_row LABEL WINDOW [COMMAND...]
    local label=$1
    shift
    start_dropbear "$@"
    : > "$WORK/rows"
    for _ in $(seq "$RUNS"); do
        transfer "$cipher" put >> "$WORK/rows" || { echo "| $label | failed | | |"; return 0; }
    done
    echo "| $label | $(median 1 < "$WORK/rows") MiB/s | $(median 2 < "$WORK/rows") s | $(median 3 < "$WORK/rows") s |"
}
for w in 24576 65536 262144 1048576; do
    upload_row "$w" "$w"
done
# The cores with the highest maximum frequency, if they are not all alike.
fast=$(for c in /sys/devices/system/cpu/cpu[0-9]*/cpufreq/cpuinfo_max_freq; do
    [ -r "$c" ] || continue
    n=${c#*/cpu/cpu}
    echo "$(cat "$c") ${n%%/*}"
done | awk '{f[$2] = $1; if ($1 > max) max = $1}
            END {for (n in f) if (f[n] == max) {l = l s n; s = ","} else slow = 1
                 if (slow) print l}')
if [ -n "$fast" ] && command -v taskset > /dev/null; then
    upload_row "24576, Dropbear on fast cores ($fast)" 24576 taskset -c "$fast"
    upload_row "1048576, Dropbear on fast cores ($fast)" 1048576 taskset -c "$fast"
fi

echo
echo "ferrisftp memory during transfers: peak RSS $peak KiB, own memory $anon KiB"

# Server-side SHA-256 (check-file), without SSH: one hand-made request.
# shellcheck disable=SC2059 # the format string is built from octal escapes
# be32 N prints N as four bytes, as SFTP wants numbers.
be32() { printf "\\$(printf %03o $(($1 >> 24 & 255)))\\$(printf %03o $(($1 >> 16 & 255)))\\$(printf %03o $(($1 >> 8 & 255)))\\$(printf %03o $(($1 & 255)))"; }
sftp_string() { be32 ${#1}; printf %s "$1"; }
{
    be32 5; printf '\001'; be32 3 # INIT, version 3
    path=$WORK/src.bin
    # type, id, three strings, start and length (8 bytes each), block size
    be32 $((1 + 4 + 4 + 15 + 4 + ${#path} + 4 + 6 + 20))
    printf '\310'; be32 1
    sftp_string check-file-name; sftp_string "$path"; sftp_string sha256
    be32 0; be32 0; be32 0; be32 0; be32 0
} > "$WORK/request"
: > "$WORK/rows"
want=$(sha256sum < "$WORK/src.bin" | cut -d ' ' -f 1)
for _ in $(seq "$RUNS"); do
    t0=$(date +%s%N)
    "$SFTP_SERVER" < "$WORK/request" > "$WORK/reply"
    t1=$(date +%s%N)
    got=$(tail -c 32 "$WORK/reply" | od -An -v -tx1 | tr -d ' \n')
    [ "$got" = "$want" ] || die "wrong hash from check-file"
    awk -v ns=$((t1 - t0)) -v mib="$SIZE_MIB" 'BEGIN {printf "%.0f\n", mib / (ns / 1e9)}' >> "$WORK/rows"
done
echo "server-side SHA-256: $(median 1 < "$WORK/rows") MiB/s"
echo "temperature at the end: $(cat /sys/class/thermal/thermal_zone*/temp 2> /dev/null | sort -n | tail -n 1 | awk '{t = sprintf("%.0f C", $1 / 1000)} END {print t ? t : "unknown"}')"
echo "### end"
