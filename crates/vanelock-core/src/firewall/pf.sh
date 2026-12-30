#!/bin/sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 022
base='/Library/Application Support/VaneLock'
dir="$base/pf"
plist=/Library/LaunchDaemons/com.vanelock.pf.plist
# Two-phase deadline: $3 is the authorization expiry (epoch secs), $4 is the
# post-authorization PF execution budget (seconds). Manual offline calls omit
# both and receive a fresh 10-second execution budget.
now=$(date +%s)
auth_deadline=${3:-$((now + 10))}
exec_budget=${4:-10}
case "$auth_deadline" in ''|*[!0-9]*) exit 1;; esac
case "$exec_budget" in ''|*[!0-9]*) exit 1;; esac
[ "$now" -lt "$auth_deadline" ] || exit 124
hard_deadline=$((auth_deadline + exec_budget + 5))
command_deadline=$((now + exec_budget))
if [ "$command_deadline" -gt "$hard_deadline" ]; then
    command_deadline=$hard_deadline
fi
[ "$now" -lt "$command_deadline" ] || exit 124
for p in "$base" "$dir"; do
    if [ ! -e "$p" ]; then mkdir -m 755 "$p"; fi
    [ ! -L "$p" ] && [ -d "$p" ] && [ "$(stat -f '%u:%Lp' "$p")" = 0:755 ] || exit 1
done
cd "$dir"
# Each privileged PF command has a bounded lifetime, including commands invoked
# after the authorization dialog. Child stdio goes to private root-owned temp
# files inside $dir so an uninterruptible kernel D-state pfctl can never hold
# osascript's pipe open or trap the shell in wait().
run_bounded() {
    if [ "$(date +%s)" -ge "$command_deadline" ]; then
        return 124
    fi
    tmp_out=$(umask 077; mktemp "$dir/.pfout.XXXXXXXX") || return 1
    tmp_err=$(umask 077; mktemp "$dir/.pferr.XXXXXXXX") || { rm -f "$tmp_out"; return 1; }
    command "$@" </dev/null >"$tmp_out" 2>"$tmp_err" &
    command_pid=$!
    timed_out=0
    while kill -0 "$command_pid" 2>/dev/null; do
        if [ "$(date +%s)" -ge "$command_deadline" ]; then
            timed_out=1
            kill -TERM "$command_pid" 2>/dev/null || :
            sleep 0.2
            kill -KILL "$command_pid" 2>/dev/null || :
            break
        fi
        sleep 0.1
    done
    if [ "$timed_out" -eq 1 ]; then
        cat "$tmp_err" >&2 2>/dev/null || :
        rm -f "$tmp_out" "$tmp_err"
        return 124
    fi
    rc=0
    wait "$command_pid" || rc=$?
    cat "$tmp_out" 2>/dev/null || :
    cat "$tmp_err" >&2 2>/dev/null || :
    rm -f "$tmp_out" "$tmp_err"
    return "$rc"
}
run_pf() { run_bounded pfctl "$@"; }
boot=$(run_bounded sysctl -n kern.bootsessionuuid)
release() {
    if [ -s pf.token ] && [ "$(cat boot.id)" = "$boot" ]; then
        run_pf -X "$(cat pf.token)" || return 1
    fi
    rm -f pf.token boot.id
}
clear_rules() {
    [ "$(date +%s)" -lt "$command_deadline" ] || return 124
    echo "$boot" > transaction.pending
    rm -f "$plist" || return 1
    main=$(run_pf -sr) || return 1
    run_pf -a com.vanelock -F rules || return 1
    run_pf -a com.vanelock -F Tables || return 1
    # Leave the now-empty entry in place; reloading the primary rules would discard other software state.
    release || return 1
    rules=$(run_pf -a com.vanelock -sr) || return 1
    main=$(run_pf -sr) || return 1
    [ -z "$rules" ] || return 1
    rm -f mode.state kernel.rules vanelock.anchor.conf pf.wrapper.conf manage.sh tun.index binding.boot.id transaction.pending
}
has_safe_anchor() {
    printf '%s\n' "$1" | awk '
        /^[[:space:]]*$/ { next }
        /^[[:space:]]*(scrub-anchor|scrub|dummynet-anchor|nat-anchor|rdr-anchor)[[:space:]]/ { next }
        { ok = ($0 ~ /^[[:space:]]*anchor "com[.]vanelock"( all)?[[:space:]]*$/); exit (ok ? 0 : 1) }
        END { if (!ok) exit 1 }
    '
}
verify() {
    info=$(run_pf -s info)
    echo "$info" | grep -Eq '^Status: Enabled'
    main=$(run_pf -sr)
    has_safe_anchor "$main"
    rules=$(run_pf -a com.vanelock -sr)
    # Compare physical table members with the compiled policy, not a disk copy.
    # PF can print IPv6 compressed or expanded, and pads each member with spaces.
    normalize_networks() {
        awk '
        function invalid() { exit 1 }
        function component(text, max, base,    value, i, digit) {
            if (text == "" || (base==16 && length(text)>4)) invalid()
            value=0
            for (i=1; i<=length(text); i++) {
                digit=index("0123456789abcdef", tolower(substr(text,i,1)))-1
                if (digit<0 || digit>=base) invalid()
                value=value*base+digit
            }
            if (value>max) invalid()
            return value
        }
        function masked(value, remaining, width,    factor) {
            if (remaining<=0) return 0
            if (remaining>=width) return value
            factor=2^(width-remaining)
            return int(value/factor)*factor
        }
        NF {
            if (NF!=1) invalid()
            count=split($1, parts, "/")
            if (count>2 || parts[1]=="") invalid()
            ipv6=index(parts[1], ":")>0
            prefix=(count==1 ? (ipv6 ? 128 : 32) : parts[2])
            if (prefix !~ /^[0-9]+$/ || prefix>(ipv6 ? 128 : 32)) invalid()
            prefix+=0
            if (!ipv6) {
                if (split(parts[1], octets, ".")!=4) invalid()
                for (i=1; i<=4; i++) values[i]=masked(component(octets[i],255,10),prefix-(i-1)*8,8)
                printf "%d.%d.%d.%d/%d\n",values[1],values[2],values[3],values[4],prefix
            } else {
                text=parts[1]; gap=index(text,"::")
                if (gap) {
                    left=substr(text,1,gap-1); right=substr(text,gap+2)
                    if (index(right,"::")) invalid()
                    before=(left=="" ? 0 : split(left,a,":"))
                    after=(right=="" ? 0 : split(right,b,":"))
                    if (before+after>=8) invalid()
                    for (i=1;i<=8;i++) words[i]="0"
                    for (i=1;i<=before;i++) words[i]=a[i]
                    for (i=1;i<=after;i++) words[8-after+i]=b[i]
                } else {
                    if (split(text,words,":")!=8) invalid()
                }
                for (i=1;i<=8;i++) {
                    value=masked(component(words[i],65535,16),prefix-(i-1)*16,16)
                    printf "%s%04x",(i==1 ? "" : ":"),value
                }
                printf "/%d\n",prefix
            }
        }'
    }
    table=$(run_pf -a com.vanelock -t lan -T show) || return 1
    actual_lan=$(printf '%s\n' "$table" | normalize_networks) || return 1
    expected_lan=$(printf '%s\n' '@EXPECTED_LAN@' | normalize_networks) || return 1
    actual_lan=$(printf '%s\n' "$actual_lan" | LC_ALL=C sort -u)
    expected_lan=$(printf '%s\n' "$expected_lan" | LC_ALL=C sort -u)
    [ "$actual_lan" = "$expected_lan" ] || return 1
    echo "$rules" | grep -Eq '^block (drop )?out quick inet all'
    echo "$rules" | grep -Eq '^block (drop )?out quick inet6 all'
    # run_pf expands protocol/port lists and prints users as "user = 0".
    # Check policy invariants against those compiled forms, not source formatting.
    echo "$rules" | awk '
        /^pass / {
            passes++
            if ($0 !~ / no state([[:space:]]|$)/ || $0 ~ / flags S\/SA([[:space:]]|$)/) bad=1
        }
        /^block / { if ($0 !~ /^block (drop )?out quick /) bad=1 }
        END { exit (bad || !passes) }
    '
    echo "$rules" | grep -Eq '^pass quick on lo0 all .*no state( |$)'
    if grep -q '^table <lan>' vanelock.anchor.conf; then
        echo "$rules" | grep -Eq '^block (drop )?out quick .*to <lan>.*port (= )?(53|domain)( |$)'
        echo "$rules" | grep -Eq '^block (drop )?out quick .*to <lan>.*port (= )?(853|domain-s)( |$)'
        if grep -q '^pass out quick to <lan>' vanelock.anchor.conf; then
            echo "$rules" | grep -Eq '^pass out quick .*to <lan>.*no state'
        fi
    fi
    if [ "$1" = armed ]; then
        dev=$(awk '/^pass quick on utun[0-9]+ all( no state)?$/ {print $4}' vanelock.anchor.conf)
        case "$dev" in ''|*[!a-z0-9]*) return 1;; esac
        echo "$rules" | grep -Eq "^pass quick on $dev all .*no state( |$)"
        echo "$rules" | grep -Eq '^pass out quick .*user (= )?(root|0)( |$).*no state'
    elif [ "$1" = hard_blocked ]; then
        if echo "$rules" | grep -Eq 'on utun|user '; then return 1; fi
    else return 1; fi
}
case "$1" in
 clear) clear_rules; exit ;;
 verify) [ ! -e transaction.pending ]; verify "$(cat mode.state)"; [ "$rules" = "$(cat kernel.rules)" ]; echo "$rules"; exit ;;
 # P0 safety: never reload legacy `user root` PF rules on reboot. Clear any
 # leftover boot plist and rules so reboot always restores clean networking.
 boot) clear_rules; exit ;;
 armed|hard_blocked) echo "macOS PF 武装已暂停（规避 XNU user 规则内核死锁）" >&2; exit 1 ;;
 *) exit 1;;
esac
