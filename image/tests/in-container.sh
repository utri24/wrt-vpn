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
count_allow() { uci show firewall | grep -c "\.name='Allow-SSH-WAN'"; }
add_rule() { # <name> [option value]...
	r=$(uci add firewall rule); uci set "firewall.$r.name=$1"; shift
	uci set "firewall.$r.src=wan"; uci set "firewall.$r.proto=tcp"; uci set "firewall.$r.dest_port=22"; uci set "firewall.$r.target=ACCEPT"
	while [ $# -ge 2 ]; do uci set "firewall.$r.$1=$2"; shift 2; done
	uci commit firewall
}
fw_reset; run_defaults
[ "$(count_allow)" = 1 ] && ok "no ssh rule: Allow-SSH-WAN added" || fail "no ssh rule: Allow-SSH-WAN not added"
run_defaults
[ "$(count_allow)" = 1 ] && ok "second run adds no duplicate" || fail "duplicate Allow-SSH-WAN"
fw_reset; add_rule my-ssh; run_defaults
[ "$(count_allow)" = 0 ] && ok "unrestricted foreign ssh rule counts" || fail "unrestricted foreign rule ignored"
for restr in "src_ip 192.0.2.1" "src_mac 00:11:22:33:44:55" "src_port 1000" "family ipv4" "limit 5/minute" "extra --foo" "enabled 0" "dest_ip 192.0.2.9" "weekdays Mon" "mark 0x1"; do
	fw_reset; add_rule restricted $restr; run_defaults
	[ "$(count_allow)" = 1 ] && ok "rule with '$restr' does not count" || fail "rule with '$restr' counted as unrestricted"
done
fw_reset; add_rule udponly; uci set "firewall.@rule[-1].proto=udp"; uci commit firewall; run_defaults
[ "$(count_allow)" = 1 ] && ok "udp-only rule does not count" || fail "udp-only rule counted"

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
