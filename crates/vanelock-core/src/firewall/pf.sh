#!/bin/sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 022
base='/Library/Application Support/VaneLock'
dir="$base/pf"
plist=/Library/LaunchDaemons/com.vanelock.pf.plist
command_deadline=${3:-$(($(date +%s) + 8))}
[ "$(date +%s)" -lt "$command_deadline" ] || exit 124
for p in "$base" "$dir"; do
    if [ ! -e "$p" ]; then mkdir -m 755 "$p"; fi
    [ ! -L "$p" ] && [ -d "$p" ] && [ "$(stat -f '%u:%Lp' "$p")" = 0:755 ] || exit 1
done
cd "$dir"
# Each privileged PF command has a bounded lifetime, including commands invoked
# after the authorization dialog. Rust separately enforces the request deadline.
run_bounded() {
    remaining=$((command_deadline - $(date +%s)))
    [ "$remaining" -gt 0 ] || return 124
    command "$@" &
    command_pid=$!
    ( sleep "$remaining"; kill -TERM "$command_pid" 2>/dev/null || :; sleep 1; kill -KILL "$command_pid" 2>/dev/null || : ) >/dev/null 2>&1 &
    watchdog_pid=$!
    rc=0
    wait "$command_pid" || rc=$?
    kill "$watchdog_pid" 2>/dev/null || :
    wait "$watchdog_pid" 2>/dev/null || :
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
 boot) mode=$(cat mode.state);;
 armed|hard_blocked) mode=$1;;
 *) exit 1;;
esac
# Snapshot before replacing any file. An update failure must restore the existing
# anchor without flushing its rules, releasing its token, or reloading the main ruleset.
had_protection=no
previous_rules=$(run_pf -a com.vanelock -sr)
main_rules=$(run_pf -sr)
if [ -n "$previous_rules" ] || [ -f mode.state ] || [ -f vanelock.anchor.conf ]; then had_protection=yes; fi
backup=$(mktemp -d "$dir/rollback.XXXXXXXX")
for file in mode.state kernel.rules vanelock.anchor.conf pf.wrapper.conf manage.sh tun.index binding.boot.id; do
    if [ -f "$file" ]; then cp -p "$file" "$backup/$file"; fi
done
if [ -f "$plist" ]; then cp -p "$plist" "$backup/plist"; fi
rollback() {
    trap - EXIT
    if [ "$had_protection" = yes ]; then
        for file in mode.state kernel.rules vanelock.anchor.conf pf.wrapper.conf manage.sh tun.index binding.boot.id; do
            if [ -f "$backup/$file" ]; then cp -p "$backup/$file" "$file"; else rm -f "$file"; fi
        done
        if [ -f "$backup/plist" ]; then cp -p "$backup/plist" "$plist"; else rm -f "$plist"; fi
        if [ -f "$backup/vanelock.anchor.conf" ]; then
            run_pf -a com.vanelock -f vanelock.anchor.conf && rm -f transaction.pending || echo '恢复旧防护失败，现有拒绝规则未主动清除' >&2
        else
            # A pre-versioned installation may have no saved config. Preserve the
            # captured kernel rules rather than treating it as an initial arm.
            echo "$previous_rules" > "$backup/previous.rules"
            run_pf -a com.vanelock -f "$backup/previous.rules" || echo '旧防护无法重载，规则未主动清除' >&2
        fi
    else
        clear_rules || echo '撤防失败，请执行离线急救命令' >&2
    fi
    rm -rf "$backup"
    exit 1
}
trap rollback EXIT
# A crash at any later stage leaves an explicit unverified transaction.
echo "$boot" > transaction.pending
# BEGIN_INSTALL
if [ "$1" != boot ]; then
    cat > manage.sh.new <<'END_MANAGER'
@MANAGER@
END_MANAGER
    chmod 444 manage.sh.new
    mv manage.sh.new manage.sh
    cat > vanelock.anchor.conf.new <<'RULES'
@RULES@
RULES
    # Insert our entry before all filter/anchor rules, keeping system options first.
    awk '
        !inserted && $0 ~ /^[[:space:]]*(anchor|pass|block|antispoof)[[:space:]]/ {
            print "anchor \"com.vanelock\""; inserted=1
        }
        { print }
        END { if (!inserted) print "anchor \"com.vanelock\"" }
    ' /etc/pf.conf > pf.wrapper.conf
    run_pf -n -a com.vanelock -f vanelock.anchor.conf.new
    mv vanelock.anchor.conf.new vanelock.anchor.conf
    printf '%s\n' '@TUN_INDEX@' > tun.index
    echo "$boot" > binding.boot.id
fi
# END_INSTALL
if [ ! -s pf.token ] || [ "$(cat boot.id 2>/dev/null || :)" != "$boot" ]; then
    echo "$boot" > boot.id
    result=$(run_pf -E 2>&1)
    token=$(echo "$result" | awk '/Token/ {print $NF}')
    case "$token" in ''|*[!0-9]*) echo "无法取得 PF token" >&2; exit 1;; esac
    (umask 077; echo "$token" > pf.token)
fi
check_identity() {
    [ "$mode" != armed ] && return 0
    [ "$1" = boot ] && return 0
    dev=$(awk '/^pass quick on utun[0-9]+ all no state$/ {print $4}' vanelock.anchor.conf)
    expected=$(cat tun.index)
    actual=$(run_bounded osascript -l JavaScript -e 'ObjC.bindFunction("if_nametoindex", ["unsigned int", ["char *"]]); function run(argv) { return $.if_nametoindex(argv[0]); }' "$dev")
    [ -n "$expected" ] && [ "$expected" = "$actual" ]
}
check_identity "$1"
if has_safe_anchor "$main_rules"; then
    run_pf -a com.vanelock -f vanelock.anchor.conf
else
    run_pf -f pf.wrapper.conf
    run_pf -a com.vanelock -f vanelock.anchor.conf
fi
check_identity "$1"
if [ "$mode" = hard_blocked ]; then
    run_pf -k 0.0.0.0/0
    run_pf -K 0.0.0.0/0
    run_pf -k ::/0
    run_pf -K ::/0
fi
verify "$mode"
echo "$rules" > kernel.rules
echo "$mode" > mode.state
if [ "$1" != boot ]; then
    if [ "$2" = keep ]; then
        cat > "$plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>com.vanelock.pf</string>
<key>RunAtLoad</key><true/>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>/Library/Application Support/VaneLock/pf/manage.sh</string><string>boot</string></array>
</dict></plist>
PLIST
        chmod 444 "$plist"
    else rm -f "$plist"; fi
fi
rm -f transaction.pending
trap - EXIT
rm -rf "$backup"
