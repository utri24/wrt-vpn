#!/bin/sh
# Runs inside the OpenWrt rootfs container (see run-tests). /files is image/files,
# /tests is this directory. The rootfs has no radios, so the Wi-Fi generator
# /lib/wifi/mac80211.uc is replaced by a stand-in that prints `uci batch` commands in
# the shape of the real one (OpenWrt 25.12): radios without a disabled option,
# interfaces with disabled='1'. check-image asserts that the real generator keeps the
# one `uci.cursor()` call the defaults script rewrites.

fails=0
ok()   { echo "ok    $*"; }
fail() { echo "FAIL  $*"; fails=$((fails + 1)); }
expect() { # <description> <command...>
	d="$1"; shift
	if "$@" >/dev/null 2>&1; then ok "$d"; else fail "$d"; fi
}
refute() { d="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$d"; else ok "$d"; fi; }

DEFAULTS=/files/etc/uci-defaults/90-wrt-vpn-defaults
mkdir -p /usr/lib/wrt-vpn /lib/wifi /etc/rc.d
cp /setup-wifi.env /usr/lib/wrt-vpn/setup-wifi.env
printf "config system\n\toption hostname OpenWrt\n" > /etc/config/system
cp /etc/config/firewall /tmp/firewall.orig

cat > /lib/wifi/mac80211.uc <<'X'
import * as uci from 'uci';
let config = uci.cursor().get_all("wireless") ?? {};
for (let idx in [0, 1]) {
	let name = "radio" + idx;
	if (config[name]) continue;
	let band = idx == 0 ? "2g" : "5g";
	print(`set wireless.${name}=wifi-device
set wireless.${name}.type='mac80211'
set wireless.${name}.path='platform/soc/pci${idx}'
set wireless.${name}.band='${band}'
set wireless.${name}.channel='${idx == 0 ? "1" : "36"}'
set wireless.${name}.htmode='${idx == 0 ? "HT20" : "VHT80"}'
set wireless.${name}.country=''

set wireless.default_${name}=wifi-iface
set wireless.default_${name}.device='${name}'
set wireless.default_${name}.network='lan'
set wireless.default_${name}.mode='ap'
set wireless.default_${name}.ssid='OpenWrt'
set wireless.default_${name}.encryption='none'
set wireless.default_${name}.key=''
set wireless.default_${name}.disabled='1'

`);
}
print("commit wireless\n");
X

gen_wifi() { : > /etc/config/wireless; ucode /lib/wifi/mac80211.uc | uci -q batch; }
run_defaults() { sh "$DEFAULTS" >/dev/null 2>&1; }
wl() { uci -q get "wireless.$1"; }

# ---------------------------------------------------------------- Wi-Fi guard
gen_wifi
run_defaults
[ "$(wl default_radio0.ssid)" = wrt-setup ] && [ "$(wl default_radio1.encryption)" = psk2 ] && [ -z "$(wl default_radio0.disabled)" ] && [ "$(wl radio1.country)" = RU ] \
	&& ok "generated default config receives the setup Wi-Fi (both radios, enabled)" || fail "generated default config did not receive the setup Wi-Fi"
cp /etc/config/wireless /tmp/wl.applied
run_defaults
expect "second run changes nothing" cmp -s /etc/config/wireless /tmp/wl.applied

gen_wifi; uci set wireless.radio0.channel=11; uci commit wireless; cp /etc/config/wireless /tmp/wl.before
run_defaults
expect "changed channel, interfaces still disabled: left alone" cmp -s /etc/config/wireless /tmp/wl.before

gen_wifi; uci set wireless.radio1.htmode=VHT40; uci commit wireless; cp /etc/config/wireless /tmp/wl.before
run_defaults
expect "changed htmode: left alone" cmp -s /etc/config/wireless /tmp/wl.before

gen_wifi; uci set wireless.default_radio0.ssid=Mine; uci commit wireless; cp /etc/config/wireless /tmp/wl.before
run_defaults
expect "changed SSID: left alone" cmp -s /etc/config/wireless /tmp/wl.before

gen_wifi; uci set wireless.radio0.country=DE; uci commit wireless; cp /etc/config/wireless /tmp/wl.before
run_defaults
expect "country set: left alone" cmp -s /etc/config/wireless /tmp/wl.before

gen_wifi; uci set wireless.default_radio1.disabled=0; uci commit wireless; cp /etc/config/wireless /tmp/wl.before
run_defaults
expect "interface enabled by hand: left alone" cmp -s /etc/config/wireless /tmp/wl.before

gen_wifi; uci set wireless.extra=wifi-iface; uci set wireless.extra.device=radio0; uci commit wireless; cp /etc/config/wireless /tmp/wl.before
run_defaults
expect "extra interface section: left alone" cmp -s /etc/config/wireless /tmp/wl.before

# ----------------------------------------------------------------- WAN SSH rule
fw_reset() { cp /tmp/firewall.orig /etc/config/firewall; }
# 0-based position of a section among all sections of the firewall file
sec_pos() { uci -q show firewall | awk -v n="$1" '/^firewall\.[^.=]+=/ { split($0,a,"="); if (substr(a[1],10)==n) { print c; exit } c++ }'; }
first_rule_pos() { uci -q show firewall | awk '/^firewall\.[^.=]+=/ { split($0,a,"="); if (a[2]=="rule") { print c; exit } c++ }'; }
own_ok() { # exactly our options, first rule
	[ "$(uci -q get firewall.wrt_vpn_wan_ssh.name)" = Allow-SSH-WAN ] && [ "$(uci -q get firewall.wrt_vpn_wan_ssh.dest_port)" = 22 ] \
	&& [ "$(uci -q get firewall.wrt_vpn_wan_ssh.target)" = ACCEPT ] && [ "$(uci -q get firewall.wrt_vpn_wan_ssh.src)" = wan ] \
	&& [ "$(uci -q show firewall.wrt_vpn_wan_ssh | grep -c '\.')" = 7 ] \
	&& [ "$(sec_pos wrt_vpn_wan_ssh)" = "$(first_rule_pos)" ]
}
fw_reset; run_defaults
own_ok && ok "wrt_vpn_wan_ssh created with exactly its options, first among the rules" || fail "wrt_vpn_wan_ssh missing or wrong"
cp /etc/config/firewall /tmp/fw.once; run_defaults
expect "second run changes nothing" cmp -s /etc/config/firewall /tmp/fw.once
fw_reset
r=rejectssh; uci set "firewall.$r=rule"; uci set "firewall.$r.name=Reject-SSH"; uci set "firewall.$r.src=wan"; uci set "firewall.$r.proto=tcp"; uci set "firewall.$r.dest_port=22"; uci set "firewall.$r.target=REJECT"
uci reorder "firewall.$r=$(first_rule_pos)"; uci commit firewall
[ "$(sec_pos "$r")" = "$(first_rule_pos)" ] || fail "test setup: REJECT rule not first"
run_defaults
own_ok && [ "$(sec_pos wrt_vpn_wan_ssh)" -lt "$(sec_pos "$r")" ] && ok "an earlier REJECT of port 22 ends up after the image rule" || fail "REJECT rule still shadows the image rule"
[ "$(uci -q get "firewall.$r.target")" = REJECT ] && ok "foreign rule untouched" || fail "foreign rule changed"
fw_reset
r=foreignssh; uci set "firewall.$r=rule"; uci set "firewall.$r.name=Allow-SSH-WAN"; uci set "firewall.$r.src=lan"; uci set "firewall.$r.dest_port=2222"; uci set "firewall.$r.target=ACCEPT"; uci commit firewall
run_defaults
[ "$(uci -q get "firewall.$r.src")" = lan ] && [ "$(uci -q get "firewall.$r.dest_port")" = 2222 ] && own_ok && ok "foreign rule named Allow-SSH-WAN left alone" || fail "foreign Allow-SSH-WAN rule touched or ours missing"
fw_reset
uci set firewall.wrt_vpn_wan_ssh=rule; uci set firewall.wrt_vpn_wan_ssh.src_ip=192.0.2.1; uci set firewall.wrt_vpn_wan_ssh.target=DROP; uci set firewall.wrt_vpn_wan_ssh.enabled=0; uci commit firewall
run_defaults
own_ok && ok "a damaged image rule is rewritten to exactly its options" || fail "damaged image rule not repaired"

# --------------------------------------------------------------------- dropbear
db() { printf '%b' "$1" > /etc/config/dropbear; run_defaults; }
db "config dropbear 'main'\n\toption PasswordAuth 'on'\n\toption Port '22'\n\toption Interface 'lan'\n"
[ -z "$(uci -q get dropbear.main.Interface)" ] && [ "$(uci get dropbear.main.PasswordAuth)" = off ] && [ "$(uci get dropbear.main.RootPasswordAuth)" = off ] \
	&& ok "dropbear: key-only, Interface released on port 22" || fail "dropbear: port 22 section not opened"
db "config dropbear 'main'\n\toption Port '2222'\n\toption Interface 'lan'\n"
[ -z "$(uci -q get dropbear.main.Interface)" ] && [ "$(uci get dropbear.main.Port)" = 22 ] \
	&& ok "dropbear: only listener restricted to port 2222 is reopened on port 22" || fail "dropbear: no listener left on port 22"
db "config dropbear 'main'\n\toption Port '2222'\n"
[ "$(uci get dropbear.main.Port)" = 22 ] && ok "dropbear: global port 2222 moved to 22" || fail "dropbear: global listener not on 22"
db "config dropbear 'main'\n\toption Interface 'lan'\n\nconfig dropbear 'extra'\n\toption Port '2222'\n\toption Interface 'lan'\n"
[ -z "$(uci -q get dropbear.main.Interface)" ] && [ "$(uci get dropbear.extra.Port)" = 2222 ] && [ "$(uci get dropbear.extra.Interface)" = lan ] \
	&& ok "dropbear: extra LAN listener on another port is left alone" || fail "dropbear: extra listener touched"

# ------------------------------------------------- wrt-capture relay set (enabled)
mkdir -p /files-tpl; sed -n '/^management_set() {/,/^}/p' /templates/tproxy-capture/wrt-capture > /tmp/mgmt.sh
cat > /etc/config/reverse_ssh <<'X'
config relay 'a'
	option route 'wan'
	option host '192.0.2.1'
config relay 'b'
	option route 'wan'
	option enabled 'false'
	option host '192.0.2.2'
config relay 'c'
	option route 'wan'
	option enabled 'off'
	option host '192.0.2.3'
config relay 'd'
	option route 'wan'
	option enabled 'yes'
	option host '192.0.2.4'
config relay 'e'
	option route 'wan'
	option enabled '0'
	option host '192.0.2.5'
config relay 'f'
	option route 'tailscale'
	option host '100.64.0.9'
X
got=$(sh -c 'nft() { echo "$*"; }; . /tmp/mgmt.sh; management_set' | sed 's/.*{ \(.*\) }/\1/' | tr '\n' ' ')
[ "$got" = "192.0.2.1 192.0.2.4 " ] && ok "capture relay set: enabled parsed like reverse_ssh (false/off/0 disabled)" || fail "capture relay set wrong: $got"

# --------------------------------------------------------------- wrt-vpn-services
cp /files/etc/init.d/wrt-vpn-services /etc/init.d/wrt-vpn-services; chmod 755 /etc/init.d/wrt-vpn-services
mkfake() { # <name> <START>
	printf '#!/bin/sh /etc/rc.common\nSTART=%s\nEXTRA_COMMANDS=running\nstart() { echo %s >> /tmp/order; }\nrunning() { return 1; }\nstop() { :; }\n' "$2" "$1" > "/etc/init.d/$1"
	chmod 755 "/etc/init.d/$1"
}
mkfake svc-cap 100; mkfake svc-early 18; mkfake svc-mid 20; mkfake svc-late 99; mkfake svc-done 50
/etc/init.d/svc-done enable
mkdir -p /etc/wrt-vpn; rm -f /tmp/order
# blank line, comment, trailing comment, CRLF, unknown name, no final newline
printf 'svc-late\n\n# comment\nsvc-cap  # trailing\r\nnope\nsvc-done\nsvc-mid\nsvc-early' > /etc/wrt-vpn/enabled-services
/etc/init.d/wrt-vpn-services start >/dev/null 2>&1
[ "$(tr '\n' ' ' < /tmp/order)" = "svc-cap svc-early svc-mid svc-late " ] \
	&& ok "services started in rc.d link order (S100 before S18), final unterminated line read, enabled one skipped" \
	|| fail "service order/list handling wrong: $(tr '\n' ' ' < /tmp/order)"
expect "listed services are enabled for later boots" test -e /etc/rc.d/S18svc-early -a -e /etc/rc.d/S99svc-late -a -e /etc/rc.d/S100svc-cap
refute "unknown service is not created" test -e /etc/init.d/nope
rm -f /etc/wrt-vpn/enabled-services /tmp/order
/etc/init.d/wrt-vpn-services start >/dev/null 2>&1
[ ! -e /tmp/order ] && ok "no list file: nothing is started" || fail "started without a list"

echo
[ "$fails" -eq 0 ] && echo "image tests: all passed" || { echo "image tests: $fails FAILED"; exit 1; }
