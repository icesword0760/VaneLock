#!/bin/sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 022
base='/Library/Application Support/VaneLock'
dir="$base/pf"
plist=/Library/LaunchDaemons/com.vanelock.pf.plist
for p in "$base" "$dir"; do
    if [ ! -e "$p" ]; then mkdir -m 755 "$p"; fi
    [ ! -L "$p" ] && [ -d "$p" ] && [ "$(stat -f '%u:%Lp' "$p")" = 0:755 ] || exit 1
done
cd "$dir"
boot=$(sysctl -n kern.bootsessionuuid)
release() {
    if [ -s pf.token ] && [ "$(cat boot.id)" = "$boot" ]; then
        pfctl -X "$(cat pf.token)" || return 1
    fi
    rm -f pf.token boot.id
}
clear_rules() {
    rm -f "$plist" || return 1
    main=$(pfctl -sr) || return 1
    pfctl -a com.vanelock -F rules || return 1
    pfctl -a com.vanelock -F Tables || return 1
    if echo "$main" | grep -q 'anchor "com.vanelock"'; then
        pfctl -f /etc/pf.conf || return 1
    fi
    release || return 1
    rules=$(pfctl -a com.vanelock -sr) || return 1
    main=$(pfctl -sr) || return 1
    [ -z "$rules" ] && ! echo "$main" | grep -q 'anchor "com.vanelock"' || return 1
    rm -f mode.state kernel.rules vanelock.anchor.conf pf.wrapper.conf manage.sh tun.index binding.boot.id
}
verify() {
    info=$(pfctl -s info)
    echo "$info" | grep -Eq '^Status: Enabled'
    main=$(pfctl -sr)
    echo "$main" | grep -q 'anchor "com.vanelock"'
    rules=$(pfctl -a com.vanelock -sr)
    echo "$rules" | grep -Eq '^block (drop )?out quick inet all'
    echo "$rules" | grep -Eq '^block (drop )?out quick inet6 all'
    # pfctl expands protocol/port lists and prints users as "user = 0".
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
        echo "$rules" | grep -Eq '^pass out quick .*to <lan>.*no state'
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
 verify) verify "$(cat mode.state)"; [ "$rules" = "$(cat kernel.rules)" ]; echo "$rules"; exit ;;
 boot) mode=$(cat mode.state);;
 armed|hard_blocked) mode=$1;;
 *) exit 1;;
esac
# Snapshot before replacing any file. An update failure must restore the existing
# anchor without flushing its rules, releasing its token, or reloading the main ruleset.
had_protection=no
previous_rules=$(pfctl -a com.vanelock -sr)
main_rules=$(pfctl -sr)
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
            pfctl -a com.vanelock -f vanelock.anchor.conf || echo '恢复旧防护失败，现有拒绝规则未主动清除' >&2
        else
            # A pre-versioned installation may have no saved config. Preserve the
            # captured kernel rules rather than treating it as an initial arm.
            echo "$previous_rules" > "$backup/previous.rules"
            pfctl -a com.vanelock -f "$backup/previous.rules" || echo '旧防护无法重载，规则未主动清除' >&2
        fi
    else
        clear_rules || echo '撤防失败，请执行离线急救命令' >&2
    fi
    rm -rf "$backup"
    exit 1
}
trap rollback EXIT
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
    cat > pf.wrapper.conf <<'WRAPPER'
include "/etc/pf.conf"
anchor "com.vanelock"
load anchor "com.vanelock" from "/Library/Application Support/VaneLock/pf/vanelock.anchor.conf"
WRAPPER
    pfctl -n -a com.vanelock -f vanelock.anchor.conf.new
    mv vanelock.anchor.conf.new vanelock.anchor.conf
    printf '%s\n' '@TUN_INDEX@' > tun.index
    echo "$boot" > binding.boot.id
fi
# END_INSTALL
if [ ! -s pf.token ] || [ "$(cat boot.id 2>/dev/null || :)" != "$boot" ]; then
    echo "$boot" > boot.id
    result=$(pfctl -E 2>&1)
    token=$(echo "$result" | awk '/Token/ {print $NF}')
    case "$token" in ''|*[!0-9]*) echo "无法取得 PF token" >&2; exit 1;; esac
    (umask 077; echo "$token" > pf.token)
fi
if [ "$had_protection" = yes ] && echo "$main_rules" | grep -q 'anchor "com.vanelock"'; then
    pfctl -a com.vanelock -f vanelock.anchor.conf
else
    pfctl -f pf.wrapper.conf
fi
if [ "$mode" = hard_blocked ]; then
    pfctl -k 0.0.0.0/0
    pfctl -K 0.0.0.0/0
    pfctl -k ::/0
    pfctl -K ::/0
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
trap - EXIT
rm -rf "$backup"
