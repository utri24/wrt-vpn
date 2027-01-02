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
perm() { ls -ld "$1" | awk '{print substr($1, 2, 9)}'; }
refute() { d="$1"; shift; if "$@" >/dev/null 2>&1; then fail "$d"; else ok "$d"; fi; }

DEFAULTS=/files/etc/uci-defaults/90-wrt-vpn-defaults
mkdir -p /usr/lib/wrt-vpn /lib/wifi /etc/rc.d
cp /setup-wifi.env /usr/lib/wrt-vpn/setup-wifi.env
cp /files/usr/lib/wrt-vpn/invariants.sh /usr/lib/wrt-vpn/invariants.sh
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

# ---------------------------------------------------------------- mwan3 line
mkdir -p /lib/mwan3
printf '\t\t$IP4 route | awk '\''{print $1}'\''\n\t\t$IP4 route list table 0 | awk '\''{print $2}'\''\n' > /lib/mwan3/mwan3.sh
run_defaults; cp /lib/mwan3/mwan3.sh /tmp/mwan3.once; run_defaults
collect() { printf '%s\n' "throw 198.51.100.0/24 proto 198" "local 192.0.2.1 dev lo" "broadcast 192.0.2.255 dev lo" | sh -c "$(sed -n 's/.*table 0 | //p' /lib/mwan3/mwan3.sh)" | tr '\n' ' '; }
[ "$(collect)" = "192.0.2.1 192.0.2.255 " ] && ok "mwan3: throw routes are skipped, other routes are kept" || fail "mwan3 line: '$(collect)'"
cmp -s /lib/mwan3/mwan3.sh /tmp/mwan3.once && ok "mwan3: a second run changes nothing" || fail "mwan3 line changed twice"
rm -rf /lib/mwan3 /tmp/mwan3.once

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
mkfake() { # <name> <START>: records start/stop in /tmp/order, running = marker file
	printf '#!/bin/sh /etc/rc.common\nSTART=%s\nEXTRA_COMMANDS=running\nstart() { echo %s >> /tmp/order; touch /tmp/run.%s; }\nstop() { echo stop-%s >> /tmp/order; rm -f /tmp/run.%s; }\nrunning() { [ -e /tmp/run.%s ]; }\n' "$2" "$1" "$1" "$1" "$1" "$1" > "/etc/init.d/$1"
	chmod 755 "/etc/init.d/$1"
}
mkfake svc-cap 100; mkfake svc-early 18; mkfake svc-mid 20; mkfake svc-late 99; mkfake svc-done 50
/etc/init.d/svc-done enable
mkdir -p /etc/wrt-vpn; rm -f /tmp/order /tmp/run.*
# blank line, comment, trailing comment, CRLF, unknown name, no final newline
printf 'svc-late\n\n# comment\nsvc-cap  # trailing\r\nnope\nsvc-done\nsvc-mid\nsvc-early' > /etc/wrt-vpn/enabled-services
/etc/init.d/wrt-vpn-services start >/dev/null 2>&1
[ "$(tr '\n' ' ' < /tmp/order)" = "svc-cap svc-early svc-mid svc-done svc-late " ] \
	&& ok "services started in rc.d link order (S100 before S18), final unterminated line read, enabled-but-stopped one started" \
	|| fail "service order/list handling wrong: $(tr '\n' ' ' < /tmp/order)"
expect "listed services are enabled for later boots" test -e /etc/rc.d/S18svc-early -a -e /etc/rc.d/S99svc-late -a -e /etc/rc.d/S100svc-cap
refute "unknown service is not created" test -e /etc/init.d/nope
rm -f /tmp/order
/etc/init.d/wrt-vpn-services start >/dev/null 2>&1
[ ! -e /tmp/order ] && ok "second run: running services are not started again" || fail "running services restarted: $(tr '\n' ' ' < /tmp/order)"
rm -f /etc/wrt-vpn/enabled-services /tmp/order /tmp/run.*
/etc/init.d/wrt-vpn-services start >/dev/null 2>&1
[ ! -e /tmp/order ] && ok "no list file: nothing is started" || fail "started without a list"

# one-shot table, disabled services stopped, dnsmasq restart after wrt-dns
for n in wrt-ts-exit utri-socks wrt-dns dnsmasq; do mkfake "$n" 50; done
printf '#!/bin/sh /etc/rc.common\nSTART=19\nEXTRA_COMMANDS=running\nstart() { echo dnsmasq-start >> /tmp/order; }\nrestart() { echo dnsmasq-restart >> /tmp/order; }\nrunning() { return 0; }\nstop() { :; }\n' > /etc/init.d/dnsmasq
mkfake xray 90; touch /tmp/run.wrt-ts-exit /tmp/run.utri-socks /tmp/run.xray
printf 'wrt-ts-exit\nwrt-dns\n' > /etc/wrt-vpn/enabled-services
rm -f /tmp/order
/etc/init.d/wrt-vpn-services start >/dev/null 2>&1
grep -qx wrt-ts-exit /tmp/order && ok "one-shot wrt-ts-exit is started although it reports running" || fail "wrt-ts-exit not run on this boot"
grep -qx stop-utri-socks /tmp/order && grep -qx stop-xray /tmp/order && ok "running services missing from the list are stopped" || fail "disabled services still running"
grep -qx dnsmasq-restart /tmp/order && ok "dnsmasq restarted after wrt-dns was started" || fail "no dnsmasq restart after wrt-dns"
rm -f /tmp/order; /etc/init.d/wrt-vpn-services start >/dev/null 2>&1
grep -qx dnsmasq-restart /tmp/order && fail "dnsmasq restarted although wrt-dns was already running" || ok "dnsmasq not restarted when wrt-dns already runs"
rm -f /etc/wrt-vpn/enabled-services /tmp/order /tmp/run.* /etc/init.d/xray /etc/init.d/utri-socks /etc/init.d/wrt-dns /etc/init.d/wrt-ts-exit /etc/init.d/dnsmasq
rm -f /etc/rc.d/*svc-* /etc/rc.d/*wrt-ts-exit /etc/rc.d/*wrt-dns /etc/rc.d/*xray

# ------------------------------------------------------------ Tailscale enrolment
mkdir -p /tmp/fakebin /etc/tailscale
cat > /usr/sbin/tailscale <<'X'
#!/bin/sh
# fake tailscale: state in /tmp/ts.state, calls logged in /tmp/ts.calls
echo "$*" >> /tmp/ts.calls
case "$1" in
status) printf '{"BackendState": "%s"}\n' "$(cat /tmp/ts.state)" ;;
up) [ -e /tmp/ts.upfail ] && exit 1; echo Running > /tmp/ts.state ;;
set) : ;;
esac
X
chmod 755 /usr/sbin/tailscale
printf '#!/bin/sh\nprintf "tcp 0 0 127.0.0.1:1083 0.0.0.0:* LISTEN\\ntcp 0 0 127.0.0.1:19090 0.0.0.0:* LISTEN\\n"\n' > /tmp/fakebin/netstat; chmod 755 /tmp/fakebin/netstat
printf 'config settings settings\n\toption port 41651\nconfig prefs prefs\n\toption hostname lab-a\n\toption exit_node 100.64.0.1\n\toption accept_routes 1\n' > /etc/config/tailscale
export WRT_TS_LOOP_INTERVAL=1 WRT_TS_LOOP_TRIES=4
tsloop() { rm -f /tmp/ts.calls /var/run/wrt-vpn-ts-loop.pid; /etc/init.d/wrt-vpn-services tailscale_loop >/dev/null 2>&1; }
echo NeedsLogin > /tmp/ts.state; printf 'FAKE-KEY\n' > /etc/tailscale/authkey
PATH=/tmp/fakebin:$PATH tsloop
grep -q '^up --auth-key=file:/etc/tailscale/authkey' /tmp/ts.calls && grep -q '^set .*--hostname=lab-a' /tmp/ts.calls && grep -q -- '--exit-node=100.64.0.1' /tmp/ts.calls \
	&& [ ! -e /etc/tailscale/authkey ] && ok "tailscale: enrols with the key file, applies preferences, deletes the key only afterwards" || fail "tailscale enrolment sequence wrong: $(tr '\n' '|' < /tmp/ts.calls)"
printf 'FAKE-KEY\n' > /etc/tailscale/authkey; echo NeedsLogin > /tmp/ts.state; touch /tmp/ts.upfail
PATH=/tmp/fakebin:$PATH tsloop
[ -f /etc/tailscale/authkey ] && ! grep -q '^set ' /tmp/ts.calls && ok "tailscale: failed enrolment keeps the key file" || fail "key file removed or set run after a failed up"
rm -f /tmp/ts.upfail; echo NeedsLogin > /tmp/ts.state
tsloop   # no fake netstat: the container has no listener on 1083
! grep -q '^up' /tmp/ts.calls 2>/dev/null && ok "tailscale: nothing is run before the xray-ts and xray listeners are up" || fail "tailscale up ran without listeners"
rm -f /etc/tailscale/authkey; echo Running > /tmp/ts.state
PATH=/tmp/fakebin:$PATH tsloop
grep -q '^set ' /tmp/ts.calls && ! grep -q '^up' /tmp/ts.calls && ok "tailscale: enrolled node gets only tailscale set (identity keep)" || fail "enrolled node handling wrong"
echo NeedsLogin > /tmp/ts.state
PATH=/tmp/fakebin:$PATH tsloop
! grep -q '^up' /tmp/ts.calls && ! grep -q '^set' /tmp/ts.calls && ok "tailscale: needs login without a key: nothing run" || fail "tailscale acted without a key"
echo Running > /tmp/ts.state
printf 'config settings settings\n\toption port 41650\n' > /etc/config/tailscale
PATH=/tmp/fakebin:$PATH tsloop
! grep -q '^set' /tmp/ts.calls 2>/dev/null && ok "tailscale: no prefs section (router without bundle prefs): tailscale set is not run, exit node kept" || fail "tailscale set ran without a prefs section: $(tr '\n' '|' < /tmp/ts.calls)"
unset WRT_TS_LOOP_INTERVAL WRT_TS_LOOP_TRIES
rm -f /usr/sbin/tailscale /tmp/ts.* /tmp/fakebin/netstat /etc/config/tailscale

# ------------------------------------------------------------ Tailscale UDP port
tsport() { uci -q get tailscale.settings.port; }
in_range() { case "$1" in ''|*[!0-9]*) return 1 ;; esac; [ "$1" -ge 20000 ] && [ "$1" -le 29999 ]; }
pick() { sh -c '. /usr/lib/wrt-vpn/invariants.sh; wrt_vpn_tailscale_port' >/dev/null 2>&1; }
TSF=/etc/wrt-vpn/tailscale-port
tsconf() { rm -f "$TSF"; printf 'config settings settings\n%b' "$1" > /etc/config/tailscale; }
expect "image tailscale config ships no port" sh -c '! grep -q "option port" /files/etc/config/tailscale'
for c in '' "\toption port ''\n" "\toption port '41641'\n" "\toption port 'x'\n"; do
	tsconf "$c"; pick
	in_range "$(tsport)" && [ "$(cat "$TSF")" = "$(tsport)" ] && ok "tailscale port: picked for [$c]" || fail "no port picked for [$c]: $(tsport)"
done
p=$(tsport); cp /etc/config/tailscale /tmp/ts.conf; pick
[ "$(tsport)" = "$p" ] && cmp -s /etc/config/tailscale /tmp/ts.conf && ok "tailscale port: second run changes nothing" || fail "port changed on the second run"
printf 'config settings settings\n' > /etc/config/tailscale; pick
[ "$(tsport)" = "$p" ] && ok "tailscale port: a replaced config without a port gets the same port again" || fail "port not remembered: $(tsport) != $p"
tsconf "\toption port '41651'\n"; pick
[ "$(tsport)" = 41651 ] && [ "$(cat "$TSF" 2>/dev/null)" = 41651 ] && ok "tailscale port: a configured port is kept and remembered" || fail "configured port: uci $(tsport), saved $(cat "$TSF" 2>/dev/null)"
printf 'config settings settings\n' > /etc/config/tailscale; pick
[ "$(tsport)" = 41651 ] && ok "tailscale port: a later config without a port gets the configured one again" || fail "configured port not remembered: $(tsport)"
tsconf "\toption port '41651'\n"; pick
[ "$(cat "$TSF" 2>/dev/null)" = 41651 ] && ok "tailscale port: a missing saved file is repaired" || fail "saved file not repaired"
echo 20005 > "$TSF"; pick
[ "$(tsport)" = 41651 ] && [ "$(cat "$TSF")" = 41651 ] && ok "tailscale port: the configured port wins over the saved one" || fail "saved file: $(cat "$TSF"), uci $(tsport)"
ino=$(ls -i "$TSF" 2>/dev/null); pick
[ -n "$ino" ] && [ "$(ls -i "$TSF")" = "$ino" ] && [ ! -e "$TSF.tmp" ] && ok "tailscale port: an unchanged saved file is not rewritten" || fail "saved file rewritten or missing"
# the relay-only snippet of an upgraded router still names the old default
NFT=/etc/nftables.d/10-tailscale-force-derp.nft
mkdir -p /etc/nftables.d
snippet() { # <comment port> <sport>
	printf '# UDP sport %s\n\tip daddr @hub udp sport %s counter accept\n\toifname "wan" udp sport %s counter drop\n\tudp dport 41641 udp sport %s0 accept\n' "$1" "$2" "$2" 41641
}
for c in '' "\toption port '41641'\n"; do
	tsconf "$c"; snippet 41641 41641 > "$NFT"; pick
	p=$(tsport)
	# only the exact number after "udp sport": the comment, dport and 416410 stay
	snippet 41641 "$p" > /tmp/nft.want
	in_range "$p" && cmp -s "$NFT" /tmp/nft.want && [ ! -e "$NFT.tmp" ] && ok "tailscale port: the snippet follows the picked port [$c]" || fail "snippet not rewritten [$c]: $(tr '\n' '|' < "$NFT")"
done
# interrupted after the uci commit: the next call fixes the snippet
tsconf "\toption port '41651'\n"; snippet 41641 41641 > "$NFT"; pick
snippet 41641 41651 > /tmp/nft.want
cmp -s "$NFT" /tmp/nft.want && ok "tailscale port: a leftover 41641 snippet is fixed on a later call" || fail "leftover snippet not fixed"
tsconf ''; snippet 41649 41649 > "$NFT"; cp "$NFT" /tmp/nft.want; ino=$(ls -i "$NFT"); pick
cmp -s "$NFT" /tmp/nft.want && [ "$(ls -i "$NFT")" = "$ino" ] && ok "tailscale port: a snippet with another port is untouched" || fail "snippet changed"
rm -f "$NFT"; tsconf ''; pick
in_range "$(tsport)" && [ ! -e "$NFT" ] && ok "tailscale port: no snippet is fine" || fail "no-snippet case failed"
rm -f /tmp/nft.want
# 20000 (0x4E20) is bound: it is skipped
mkdir -p /tmp/tsnet
tsconf ''
sh -c '. /usr/lib/wrt-vpn/invariants.sh
	cat() { case "$1" in /proc/net/udp) printf "  sl  local_address rem_address\n   1: 00000000:4E20 00000000:0000 07\n" ;; *) command cat "$@" ;; esac; }
	_ts_port_random() { if [ -e /tmp/tsnet/n ]; then echo 20001; else : > /tmp/tsnet/n; echo 20000; fi; }
	wrt_vpn_tailscale_port' >/dev/null 2>&1
[ "$(tsport)" = 20001 ] && ok "tailscale port: a bound port is skipped" || fail "bound port not skipped: $(tsport)"
tsconf ''; rm -f /etc/config/tailscale
pick
in_range "$(tsport)" && ok "tailscale port: a missing config file is created" || fail "no config created"
# the init never starts tailscaled on 41641 and asks for a port first
tsconf "\toption port '41641'\n"
cp /usr/lib/wrt-vpn/invariants.sh /tmp/invariants.keep
printf '#!/bin/sh\nexit 0\n' > /usr/sbin/tailscaled; chmod 755 /usr/sbin/tailscaled
tsinit() {
	sh -c '. /lib/functions.sh
		config_load() { :; }
		config_get() { case "$3" in port) eval "$1=\$(uci -q get tailscale.settings.port)" ;; *) eval "$1=\$4" ;; esac; }
		config_get_bool() { eval "$1=\$4"; }
		procd_open_instance() { :; }; procd_close_instance() { :; }; procd_set_param() { :; }
		procd_append_param() { echo "$*"; }
		[ -z "$1" ] || uci() { case "$*" in *commit*) return 1 ;; esac; command uci "$@"; }
		. /templates/tailscale-control-proxy/tailscale.init; start_service' sh "$@" 2>/dev/null
}
out=$(tsinit)
p=$(tsport)
in_range "$p" && echo "$out" | grep -qx "command --port $p" && ok "tailscale init: 41641 is replaced before tailscaled starts" || fail "init port handling: $p / $out"
# without the image helper (the template installed by hand) tailscaled still starts
rm -f /usr/lib/wrt-vpn/invariants.sh
passed() { echo "$1" | sed -n 's/^command --port //p'; }
for c in 41641 0 70000; do
	tsconf "\toption port '$c'\n"; out=$(tsinit); p=$(passed "$out")
	in_range "$p" && [ "$(tsport)" = "$p" ] && ok "tailscale init: no helper and port $c: starts with a new port, stored in uci" || fail "init without a helper, port $c: passed '$p', uci $(tsport)"
done
p=$(tsport); out=$(tsinit)
in_range "$p" && [ "$(passed "$out")" = "$p" ] && ok "tailscale init: a second start keeps the port" || fail "second start: passed '$(passed "$out")', uci $p"
tsconf "\toption port '41641'\n"; out=$(tsinit commit-fails); p=$(passed "$out")
in_range "$p" && ok "tailscale init: starts with a new port when uci commit fails" || fail "commit failing: passed '$p'"
uci -q revert tailscale
cp /tmp/invariants.keep /usr/lib/wrt-vpn/invariants.sh
rm -rf /usr/sbin/tailscaled /tmp/tsnet /tmp/ts.conf /tmp/invariants.keep "$TSF" /etc/config/tailscale

# ---------------------------------------------------------- ts-exit health recovery
mkdir -p /tmp/ts-health-bin /var/run
cat > /tmp/ts-health-bin/timeout <<'X'
#!/bin/sh
shift
exec "$@"
X
cat > /tmp/ts-health-bin/ip <<'X'
#!/bin/sh
case "$*" in
"rule show") printf '5255: rule\n5260: rule\n5261: rule\n5265: rule\n' ;;
"-4 route show table all") cat /tmp/ts-health-routes ;;
esac
X
cat > /tmp/ts-health-bin/tailscale <<'X'
#!/bin/sh
printf '{"BackendState": "%s"}\n' "$(cat /tmp/ts-health-state)"
X
chmod +x /tmp/ts-health-bin/*
sed 's@/proc/uptime@/tmp/ts-health-uptime@' /templates/ts-exit/wrt-ts-exit.init > /etc/init.d/wrt-ts-exit
chmod +x /etc/init.d/wrt-ts-exit
cat > /etc/init.d/tailscale <<'X'
#!/bin/sh
echo restart >> /tmp/ts-health-restarts
/etc/init.d/wrt-ts-exit ensure
X
chmod +x /etc/init.d/tailscale
health() { PATH=/tmp/ts-health-bin:$PATH /etc/init.d/wrt-ts-exit ensure; }
rm -f /var/run/wrt-ts-exit-empty-since /var/run/wrt-ts-exit-last-restart /tmp/ts-health-restarts
printf 'Running\n' > /tmp/ts-health-state; printf 'default dev tailscale0 table 53\n192.0.2.0/24 dev eth0 table 52\n' > /tmp/ts-health-routes
printf '1000.00 0\n' > /tmp/ts-health-uptime; health
printf '1119.00 0\n' > /tmp/ts-health-uptime; health
[ ! -e /tmp/ts-health-restarts ] && ok "ts-exit: empty table has grace period" || fail "ts-exit: restarted during grace"
printf '1120.00 0\n' > /tmp/ts-health-uptime; health
sleep 3
[ "$(wc -l < /tmp/ts-health-restarts)" -eq 1 ] && ok "ts-exit: empty table triggers one nonrecursive restart" || fail "ts-exit: restart missing or recursive"
printf '1200.00 0\n' > /tmp/ts-health-uptime; health
[ "$(wc -l < /tmp/ts-health-restarts)" -eq 1 ] && ok "ts-exit: restart rate limited" || fail "ts-exit: rate limit failed"
printf 'default dev tailscale0 table 52\n' > /tmp/ts-health-routes; health
[ ! -e /var/run/wrt-ts-exit-empty-since ] && ok "ts-exit: routes reset grace" || fail "ts-exit: grace not reset"
printf 'NeedsLogin\n' > /tmp/ts-health-state; : > /tmp/ts-health-routes; health
[ ! -e /var/run/wrt-ts-exit-empty-since ] && ok "ts-exit: stopped backend ignored" || fail "ts-exit: stopped backend counted"
rm -f /etc/init.d/wrt-ts-exit /etc/init.d/tailscale /var/run/wrt-ts-exit-empty-since /var/run/wrt-ts-exit-last-restart

# ------------------------------------------------------------------ wrt-vpn-early
cp /files/etc/init.d/wrt-vpn-early /etc/init.d/wrt-vpn-early; chmod 755 /etc/init.d/wrt-vpn-early
cp /files/usr/sbin/wrt-bundle-apply /usr/sbin/wrt-bundle-apply; chmod 755 /usr/sbin/wrt-bundle-apply
for n in xray reverse_ssh tailscale other-svc; do mkfake "$n" 50; done
/etc/init.d/xray enable; /etc/init.d/other-svc enable
printf 'reverse_ssh\n' > /etc/wrt-vpn/enabled-services
run_early() { /etc/init.d/wrt-vpn-early start >/dev/null 2>&1; }
run_early
expect "early: listed service is enabled" /etc/init.d/reverse_ssh enabled
refute "early: image service missing from the list is disabled" /etc/init.d/xray enabled
expect "early: a service outside the image's set is untouched" /etc/init.d/other-svc enabled
# Newly enabled early services run before network and are not started again at S99.
rm -f /etc/rc.d/*qmi-bearer-reset /etc/rc.d/*mwan3
for n in qmi-bearer-reset mwan3; do mkfake "$n" 18; done
printf 'qmi-bearer-reset\nmwan3\n' > /etc/wrt-vpn/enabled-services
rm -f /tmp/order /var/run/wrt-vpn-early-qmi-bearer-reset /var/run/wrt-vpn-early-mwan3
run_early
[ -e /var/run/wrt-vpn-early-qmi-bearer-reset ] && [ -e /var/run/wrt-vpn-early-mwan3 ] && ok "early: QMI and mwan3 started" || fail "early services not started"
/etc/init.d/wrt-vpn-services start >/dev/null 2>&1
[ "$(grep -cx qmi-bearer-reset /tmp/order)" -eq 1 ] && [ "$(grep -cx mwan3 /tmp/order)" -eq 1 ] && ok "early: S99 does not start them again" || fail "early services started twice"
# Journal recovery may recreate links before _links sees them.
rm -f /etc/rc.d/*qmi-bearer-reset /etc/rc.d/*mwan3 /var/run/wrt-vpn-early-qmi-bearer-reset /var/run/wrt-vpn-early-mwan3 /etc/wrt-vpn/enabled-services /tmp/order
mv /usr/sbin/wrt-bundle-apply /usr/sbin/wrt-bundle-apply.real
cat > /usr/sbin/wrt-bundle-apply <<'X'
#!/bin/sh
/etc/init.d/qmi-bearer-reset enable
/etc/init.d/mwan3 enable
printf 'qmi-bearer-reset\nmwan3\n' > /tmp/wrt-vpn-recovered-services
X
chmod 755 /usr/sbin/wrt-bundle-apply
run_early
[ "$(grep -cx qmi-bearer-reset /tmp/order)" -eq 1 ] && [ "$(grep -cx mwan3 /tmp/order)" -eq 1 ] && ok "early: journal-restored links started before network" || fail "early: journal-restored links missed"
mv /usr/sbin/wrt-bundle-apply.real /usr/sbin/wrt-bundle-apply
rm -f /tmp/wrt-vpn-recovered-services
rm -f /etc/rc.d/*qmi-bearer-reset /etc/rc.d/*mwan3 /etc/init.d/qmi-bearer-reset /etc/init.d/mwan3 /var/run/wrt-vpn-early-qmi-bearer-reset /var/run/wrt-vpn-early-mwan3
rm -f /etc/wrt-vpn/enabled-services; /etc/init.d/tailscale enable; run_early
expect "early: no list file: no link is changed" /etc/init.d/tailscale enabled
rm -f /etc/rc.d/*tailscale /etc/rc.d/*reverse_ssh /etc/rc.d/*xray /etc/init.d/xray /etc/init.d/reverse_ssh /etc/init.d/tailscale /etc/rc.d/*other-svc /etc/init.d/other-svc /etc/init.d/svc-*
# invariants before the services start
printf "config dropbear 'main'\n\toption PasswordAuth 'on'\n\toption Port '22'\n\toption Interface 'lan'\n" > /etc/config/dropbear
cp /tmp/firewall.orig /etc/config/firewall
run_early
[ "$(uci -q get dropbear.main.PasswordAuth)" = off ] && [ -z "$(uci -q get dropbear.main.Interface)" ] && [ "$(uci -q get firewall.wrt_vpn_wan_ssh.dest_port)" = 22 ] \
	&& ok "early: image invariants applied (dropbear key-only, WAN SSH rule)" || fail "early did not apply the invariants"
# root password
HASH='$6$wrtsalt$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP'
printf '%s\n' "$HASH" > /etc/wrt-vpn/root-password-hash
run_early
[ "$(awk -F: '$1=="root"{print $2}' /etc/shadow)" = "$HASH" ] && [ "$(awk -F: '$1=="daemon"{print $2}' /etc/shadow)" = '*' ] && [ "$(perm /etc/shadow)" = rw------- ] \
	&& ok "early: root password hash written, other accounts and mode untouched" || fail "root hash not applied correctly"
printf 'plain:text with space\n' > /etc/wrt-vpn/root-password-hash; cp /etc/shadow /tmp/shadow.before
run_early
expect "early: an invalid hash is ignored" cmp -s /etc/shadow /tmp/shadow.before
rm -f /etc/wrt-vpn/root-password-hash

# ----------------------------------------------------------- wrt-bundle-apply
FX=/fixtures
export WRT_BUNDLE_FOREGROUND=1 WRT_BUNDLE_REBOOT=/tmp/fake-reboot WRT_BUNDLE_REBOOT_DELAY=0
printf '#!/bin/sh\necho reboot >> /tmp/reboots\n' > /tmp/fake-reboot; chmod 755 /tmp/fake-reboot
printf 'IMAGE_VERSION=img-0.2.0\n' > /usr/lib/wrt-vpn/build-info
APPLY=/usr/sbin/wrt-bundle-apply
reset_bundle_state() {
	rm -rf /etc/wrt-vpn /etc/xray /etc/wrt-capture.conf /etc/nftables.d/10-test.nft /etc/tailscale /etc/wrt-dns.json /var/lock/wrt-bundle.lock /var/run/wrt-bundle-confirm.pid /tmp/reboots
	mkdir -p /etc/wrt-vpn
}
tree_hash() { find /etc -type f ! -path '/etc/wrt-vpn/backup/*' | sort | xargs md5sum | md5sum; }
apply() { sh "$APPLY" "$@" >/tmp/apply.out 2>&1; }
reset_bundle_state
before=$(tree_hash)
apply "$FX/a1.tgz"; rc=$?
[ $rc -ne 0 ] && [ "$(tree_hash)" = "$before" ] && [ ! -e /tmp/reboots ] && ok "apply: a router without bundle-info needs --force-router" || fail "apply without --force-router was not refused"
apply --force-router "$FX/a1.tgz"; rc=$?
[ $rc -eq 0 ] && [ "$(cat /etc/xray/config.json)" = '{"fake": "one"}' ] && [ -f /etc/nftables.d/10-test.nft ] && [ "$(perm /etc/tailscale/authkey)" = rw------- ] \
	&& [ -f /etc/wrt-vpn/confirm.pending ] && [ ! -e /etc/wrt-vpn/apply.journal ] && [ -s /tmp/reboots ] \
	&& ok "apply: first bundle (--force-router) staged with modes, confirm.pending set, journal removed, reboot requested" || { fail "first apply failed (rc=$rc)"; cat /tmp/apply.out; }
b1=$(ls /etc/wrt-vpn/backup/*.tgz 2>/dev/null | head -n 1)
[ -n "$b1" ] && [ -f "${b1%.tgz}.absent" ] && grep -qx etc/xray/config.json "${b1%.tgz}.absent" && ok "backup written with recorded absences" || fail "backup or absence record missing"
grep -q FAKE-KEY /tmp/apply.out && fail "a secret value was printed" || ok "apply output never shows secret file contents"
snapA=$(tree_hash)
apply "$FX/a2.tgz"; rc=$?
[ $rc -ne 0 ] && [ "$(tree_hash)" = "$snapA" ] && ok "apply: refused while the previous bundle is unconfirmed" || fail "second apply not refused while pending"
sh "$APPLY" --confirm >/dev/null 2>&1
[ ! -e /etc/wrt-vpn/confirm.pending ] && ok "--confirm removes confirm.pending" || fail "confirm.pending still there"
before=$(tree_hash)
apply "$FX/b1.tgz"; rc=$?
[ $rc -ne 0 ] && [ "$(tree_hash)" = "$before" ] && grep -q "bundle is for router" /tmp/apply.out && ok "apply: bundle for another router refused, nothing written" || fail "wrong-router bundle not refused"
apply --force-router "$FX/imgmin.tgz"; rc=$?
[ $rc -ne 0 ] && grep -q image_min /tmp/apply.out && [ "$(tree_hash)" = "$before" ] && ok "apply: image older than image_min refused" || fail "image_min not enforced"
rm -rf /etc/wrt-vpn/confirm.pending
for bad in bad-path traversal absolute dotslash symlink hardlink dir dup mode owner nested badvpn badhash noinfo notgz; do
	apply "$FX/$bad.tgz"; rc=$?
	[ $rc -ne 0 ] && [ "$(tree_hash)" = "$before" ] && [ ! -e /etc/wrt-vpn/apply.journal ] && ok "apply: $bad refused before anything was written" || fail "apply: $bad was not refused cleanly"
done
# fresh identity, removals, rollback
printf 'STATE\n' > /etc/tailscale/tailscaled.state; printf 'HOSTKEY\n' > /etc/dropbear/dropbear_ed25519_host_key
snapA=$(tree_hash)
rm -f /tmp/reboots; apply "$FX/a2.tgz"; rc=$?
[ $rc -eq 0 ] && [ "$(cat /etc/xray/config.json)" = '{"fake": "two"}' ] && [ ! -e /etc/wrt-capture.conf ] && [ ! -e /etc/nftables.d/10-test.nft ] && [ -f /etc/wrt-dns.json ] \
	&& ok "apply: files of the previous bundle removed, new ones written" || { fail "second bundle state wrong"; cat /tmp/apply.out; }
[ ! -e /etc/tailscale/tailscaled.state ] && [ ! -e /etc/dropbear/dropbear_ed25519_host_key ] && [ ! -e /etc/tailscale/authkey ] && ok "apply: identity=fresh removes Tailscale state and host keys (and the old key file)" || fail "fresh identity removals missing"
sh "$APPLY" --rollback >/tmp/apply.out 2>&1; rc=$?
[ $rc -eq 0 ] && [ "$(tree_hash)" = "$snapA" ] && [ ! -e /etc/wrt-vpn/confirm.pending ] && [ ! -e /etc/wrt-vpn/restore.journal ] && ok "--rollback restores files, recorded absences and identity exactly" || { fail "rollback did not restore the previous state"; cat /tmp/apply.out; }
# identity paths that did not exist are recorded as absent: rollback removes what appeared later
reset_bundle_state; rm -rf /etc/tailscale
apply --force-router "$FX/a2.tgz"
mkdir -p /etc/tailscale; printf 'NEW-STATE\n' > /etc/tailscale/tailscaled.state
sh "$APPLY" --rollback >/tmp/apply.out 2>&1
[ ! -e /etc/tailscale/tailscaled.state ] && ok "rollback removes a Tailscale state created after the apply" || fail "state created after apply survived the rollback"
# a protected identity: a keep bundle without the identity files does not delete them
reset_bundle_state; apply --force-router "$FX/a1.tgz"; sh "$APPLY" --confirm >/dev/null 2>&1
printf 'STATE\n' > /etc/tailscale/tailscaled.state
printf 'etc/tailscale/tailscaled.state\n' >> /etc/wrt-vpn/bundle-files
apply "$FX/imgok.tgz" >/dev/null 2>&1; sh "$APPLY" --confirm >/dev/null 2>&1
[ -f /etc/tailscale/tailscaled.state ] && ok "apply: identity files of a previous bundle are never removed by a keep bundle" || fail "identity file removed"

# journal recovery after an interrupted extract
reset_bundle_state; apply --force-router "$FX/a1.tgz"; sh "$APPLY" --confirm >/dev/null 2>&1
snapA=$(tree_hash)
real_tar=$(command -v tar)
cat > /tmp/fakebin/tar <<X
#!/bin/sh
# interrupt the transaction's extraction (tar ... -C /) after one member
case "\$*" in *"-C /") $real_tar -xzf "\$2" -C / etc/xray/config.json; exit 1 ;; esac
exec $real_tar "\$@"
X
chmod 755 /tmp/fakebin/tar
PATH=/tmp/fakebin:$PATH apply "$FX/a2.tgz"; rc=$?
rm -f /tmp/fakebin/tar
[ $rc -ne 0 ] && [ -f /etc/wrt-vpn/apply.journal ] && [ "$(cat /etc/xray/config.json)" = '{"fake": "two"}' ] && ok "interrupted extract leaves apply.journal and a half-written state" || { fail "interruption simulation failed"; cat /tmp/apply.out; }
rm -f /tmp/reboots
run_early
[ ! -e /etc/wrt-vpn/apply.journal ] && [ "$(tree_hash)" = "$snapA" ] && ok "early: apply.journal restores the backup at boot (files, absences)" || fail "boot recovery of apply.journal incomplete"
# interrupted restore resumes
apply "$FX/a2.tgz"; bk=$(sed -n 's/^backup=//p' /etc/wrt-vpn/confirm.pending)
printf 'backup=%s\n' "$bk" > /etc/wrt-vpn/restore.journal; rm -f /etc/xray/config.json
run_early
[ ! -e /etc/wrt-vpn/restore.journal ] && [ ! -e /etc/wrt-vpn/confirm.pending ] && [ "$(tree_hash)" = "$snapA" ] && ok "early: restore.journal is resumed idempotently" || fail "restore.journal not resumed"

# confirm timer
reset_bundle_state; apply --force-router "$FX/a1.tgz"; sh "$APPLY" --confirm >/dev/null 2>&1
snapA=$(tree_hash)
apply "$FX/a2.tgz"; rm -f /tmp/reboots
WRT_BUNDLE_CONFIRM_SECS=2 sh "$APPLY" --boot >/dev/null 2>&1
[ -f /etc/wrt-vpn/confirm.pending ] && ok "early: the confirm timer is armed while confirm.pending exists" || fail "pending lost at boot"
sleep 5
[ ! -e /etc/wrt-vpn/confirm.pending ] && [ "$(tree_hash)" = "$snapA" ] && [ -s /tmp/reboots ] && ok "unconfirmed bundle: timer expiry restores the previous bundle and reboots once" || fail "timer expiry did not restore"
rm -f /tmp/reboots
WRT_BUNDLE_CONFIRM_SECS=2 sh "$APPLY" --boot >/dev/null 2>&1; sleep 4
[ ! -s /tmp/reboots ] && ok "no pending marker after the restore: no second restore or reboot loop" || fail "restore looped"
apply "$FX/a2.tgz"; rm -f /tmp/reboots
WRT_BUNDLE_CONFIRM_SECS=3 sh "$APPLY" --boot >/dev/null 2>&1
sh "$APPLY" --confirm >/dev/null 2>&1; snapB=$(tree_hash); sleep 5
[ "$(tree_hash)" = "$snapB" ] && [ ! -s /tmp/reboots ] && ok "--confirm stops the timer: the new bundle stays" || fail "confirm did not stop the timer"
# lock: an exclusive flock; a held lock refuses a second operation, the confirm timer retries
reset_bundle_state
( flock -n 9 && sleep 4 ) 9>/var/lock/wrt-bundle.lock &
sleep 1
mkdir -p /tmp/wrt-bundle.OTHER1; : > /tmp/wrt-bundle.OTHER1/bundle.tgz
apply --force-router "$FX/a1.tgz" >/dev/null 2>&1; rc=$?
[ $rc -ne 0 ] && grep -q "another wrt-bundle operation" /tmp/apply.out && grep -q "busy: another wrt-bundle operation is running; nothing changed" /tmp/apply.out && [ ! -e /etc/wrt-vpn/confirm.pending ] && ok "a held lock refuses a second operation as busy, nothing changed" || fail "lock not honoured"
[ -f /tmp/wrt-bundle.OTHER1/bundle.tgz ] && ok "a lock refusal leaves another request's staging directory alone" || fail "foreign staging directory deleted"
rm -rf /tmp/wrt-bundle.OTHER1
wait
apply --force-router "$FX/a1.tgz"; sh "$APPLY" --confirm >/dev/null 2>&1
snapA=$(tree_hash)
apply "$FX/a2.tgz"; rm -f /tmp/reboots
( flock -n 9 && sleep 4 ) 9>/var/lock/wrt-bundle.lock &
sleep 1
WRT_BUNDLE_CONFIRM_SECS=1 WRT_BUNDLE_LOCK_RETRY_SECS=1 sh "$APPLY" --boot >/dev/null 2>&1
sleep 9
[ "$(tree_hash)" = "$snapA" ] && [ -s /tmp/reboots ] && ok "confirm timer retries the lock and still restores the previous bundle" || fail "timer gave up on a busy lock"
wait

# the TIMER itself meets a busy lock when it fires
apply "$FX/a2.tgz"; rm -f /tmp/reboots
WRT_BUNDLE_CONFIRM_SECS=3 WRT_BUNDLE_LOCK_RETRY_SECS=1 sh "$APPLY" --boot >/dev/null 2>&1
( flock -n 9 && sleep 6 ) 9>/var/lock/wrt-bundle.lock &
sleep 12
[ "$(tree_hash)" = "$snapA" ] && [ -s /tmp/reboots ] && ok "confirm timer firing while the lock is busy waits and then restores" || fail "timer abandoned the rollback on contention"
wait

# staging copy: validation and extraction never read the uploaded path again
reset_bundle_state
cat > /tmp/fakebin/tar <<X
#!/bin/sh
echo "\$*" >> /tmp/tar.log
exec $real_tar "\$@"
X
chmod 755 /tmp/fakebin/tar; rm -f /tmp/tar.log
cp "$FX/a1.tgz" /tmp/upload.tgz
PATH=/tmp/fakebin:$PATH apply --force-router /tmp/upload.tgz
rm -f /tmp/fakebin/tar
grep -q 'upload.tgz' /tmp/tar.log && fail "the uploaded path was read by tar" || ok "apply reads only its private copy"
ls -d /tmp/wrt-bundle.?????? >/dev/null 2>&1 && fail "staging directory left behind" || ok "staging directory is removed"

# marker write failures
reset_bundle_state; before=$(tree_hash)
export WRT_BUNDLE_FAIL_AT=apply.journal; apply --force-router "$FX/a1.tgz"; rc=$?; unset WRT_BUNDLE_FAIL_AT
[ $rc -ne 0 ] && [ "$(tree_hash)" = "$before" ] && [ ! -s /tmp/reboots ] && ok "apply.journal write failure aborts before anything is changed" || fail "apply continued after an apply.journal failure"
rm -f /tmp/reboots
export WRT_BUNDLE_FAIL_AT=confirm.pending; apply --force-router "$FX/a1.tgz"; rc=$?; unset WRT_BUNDLE_FAIL_AT
[ $rc -ne 0 ] && [ -f /etc/wrt-vpn/apply.journal ] && [ ! -s /tmp/reboots ] && ok "confirm.pending write failure keeps apply.journal and does not reboot" || fail "confirm.pending failure handled wrongly"
sh "$APPLY" --boot >/dev/null 2>&1
[ ! -e /etc/wrt-vpn/apply.journal ] && [ "$(tree_hash)" = "$before" ] && ok "boot recovery then restores the previous state" || fail "recovery after confirm.pending failure incomplete"
reset_bundle_state; apply --force-router "$FX/a1.tgz"; sh "$APPLY" --confirm >/dev/null 2>&1; apply "$FX/a2.tgz"
snapB=$(tree_hash)
export WRT_BUNDLE_FAIL_AT=restore.journal; sh "$APPLY" --rollback >/dev/null 2>&1; rc=$?; unset WRT_BUNDLE_FAIL_AT
[ $rc -ne 0 ] && [ "$(tree_hash)" = "$snapB" ] && ok "restore.journal write failure: the restore does not start half-way" || fail "restore proceeded without its journal"

# rollback of a first apply restores the service links too
reset_bundle_state; mkfake reverse_ssh 99; rm -f /etc/rc.d/*reverse_ssh
apply --force-router "$FX/a1.tgz"
WRT_BUNDLE_CONFIRM_SECS=600 /etc/init.d/wrt-vpn-early start >/dev/null 2>&1
/etc/init.d/reverse_ssh enabled || fail "test setup: link not created by wrt-vpn-early"
sh "$APPLY" --rollback >/dev/null 2>&1
! /etc/init.d/reverse_ssh enabled && ok "rollback of the first apply disables the links the bundle had enabled" || fail "link survived the rollback"
rm -f /etc/init.d/reverse_ssh /etc/rc.d/*reverse_ssh /tmp/run.*

# A restore of pre-list state can recreate links after rc took its snapshot.
reset_bundle_state
mkfake reverse_ssh 99; mkfake utri-socks 98; mkfake svc-foreign 50
/etc/init.d/reverse_ssh enable; /etc/init.d/utri-socks enable
rm -f /tmp/order /tmp/run.* /tmp/wrt-vpn-recovered-services
apply --force-router "$FX/a1.tgz"
bk=$(sed -n 's/^backup=//p' /etc/wrt-vpn/confirm.pending)
printf 'svc-foreign\n' >> "${bk%.tgz}.links"
/etc/init.d/reverse_ssh disable; /etc/init.d/utri-socks disable
touch /tmp/run.utri-socks
printf 'backup=%s\n' "$bk" > /etc/wrt-vpn/restore.journal
run_early
[ ! -e /etc/wrt-vpn/enabled-services ] && grep -qx reverse_ssh /tmp/wrt-vpn-recovered-services && ! grep -qx svc-foreign /tmp/wrt-vpn-recovered-services \
	&& ok "legacy boot recovery exposes only restored image services" || fail "legacy recovery list wrong"
/etc/init.d/wrt-vpn-services start >/dev/null 2>&1
grep -qx reverse_ssh /tmp/order && ! grep -qx utri-socks /tmp/order && ! grep -qx svc-foreign /tmp/order && [ ! -e /tmp/wrt-vpn-recovered-services ] && [ ! -e /etc/wrt-vpn/enabled-services ] \
	&& ok "legacy recovery starts missing service once without managing later boots" || fail "legacy recovery service startup wrong"
rm -f /tmp/order
/etc/init.d/wrt-vpn-services start >/dev/null 2>&1
[ ! -e /tmp/order ] && ok "legacy recovery list is consumed" || fail "legacy list reused"
rm -f /etc/init.d/reverse_ssh /etc/init.d/utri-socks /etc/init.d/svc-foreign /etc/rc.d/*reverse_ssh /etc/rc.d/*utri-socks /etc/rc.d/*svc-foreign /tmp/run.*

# native restore (sysupgrade -f / LuCI restore = plain extract), then the common boot
reset_bundle_state
rm -f /tmp/order /tmp/run.*
for spec in xray:90 xray-ts:79 tailscale:80 wrt-priority2:99 wrt-capture:95 wrt-ts-exit:79 reverse_ssh:99 utri-socks:98 wrt-dns-vpn-endpoint:99 wrt-dns:18; do mkfake "${spec%%:*}" "${spec##*:}"; rm -f "/etc/rc.d/"*"${spec%%:*}"; done
printf '#!/bin/sh /etc/rc.common\nSTART=19\nEXTRA_COMMANDS=running\nstart() { echo dnsmasq-start >> /tmp/order; }\nrestart() { echo dnsmasq-restart >> /tmp/order; }\nrunning() { return 0; }\nstop() { :; }\n' > /etc/init.d/dnsmasq; chmod 755 /etc/init.d/dnsmasq
tar -xzf "$FX/golden.tgz" -C /
[ -f /etc/wrt-vpn/bundle-info ] && [ ! -e /etc/wrt-vpn/confirm.pending ] && ok "native restore: plain extract leaves no apply state" || fail "native restore left apply state"
/etc/init.d/wrt-vpn-early start >/dev/null 2>&1
want=$(cat /etc/wrt-vpn/enabled-services); linkbad=""
for svc in $want; do /etc/init.d/"$svc" enabled || linkbad="$linkbad $svc"; done
[ -z "$linkbad" ] && ! /etc/init.d/utri-socks enabled && ok "native boot: wrt-vpn-early enables exactly the listed services (utri-socks stays off: the controller owns SOCKS)" || fail "links wrong:$linkbad"
/etc/init.d/wrt-vpn-services start >/dev/null 2>&1
missing=""; for svc in $want; do grep -qx "$svc" /tmp/order || missing="$missing $svc"; done
[ -z "$missing" ] && ! grep -qx utri-socks /tmp/order && ok "native boot: every listed service started, utri-socks not" || fail "services not started:$missing"
grep -q "option serversfile" /etc/config/dhcp && grep -qx wrt-dns /etc/wrt-vpn/enabled-services && [ "$(grep -n -x -e wrt-dns -e dnsmasq-restart /tmp/order | sed 's/^[0-9]*://' | tr '\n' ' ')" = "wrt-dns dnsmasq-restart " ] \
	&& ok "native boot: dnsmasq reads the wrt-dns servers file and is restarted after wrt-dns" || fail "wrt-dns/dnsmasq coupling wrong: $(tr '\n' ' ' < /tmp/order)"
[ ! -e /etc/utri-socks.conf ] && ok "native boot: no utri-socks.conf when the controller owns SOCKS" || fail "utri-socks.conf rendered"
rm -f /etc/init.d/dnsmasq /etc/init.d/xray /etc/init.d/xray-ts /etc/init.d/tailscale /etc/init.d/wrt-priority2 /etc/init.d/wrt-capture /etc/init.d/wrt-ts-exit /etc/init.d/reverse_ssh /etc/init.d/utri-socks /etc/init.d/wrt-dns-vpn-endpoint /etc/init.d/wrt-dns /etc/rc.d/*

# golden bundle from the real builder
if [ -f "$FX/golden.tgz" ]; then
	reset_bundle_state
	apply --force-router "$FX/golden.tgz"; rc=$?
	[ $rc -eq 0 ] && [ -f /etc/config/network ] && [ -f /etc/xray/config.json ] && ok "the golden bundle of tooling/bundle passes validation and applies" || { fail "golden bundle rejected"; cat /tmp/apply.out; }
else
	fail "golden bundle fixture missing"
fi
unset WRT_BUNDLE_FOREGROUND WRT_BUNDLE_REBOOT WRT_BUNDLE_REBOOT_DELAY

# ----------------------------------------------- QMI LTE, mwan3 hook, uplink reconnect
# The lab2-like bundle (QMI modem, mwan3) applies: /etc/mwan3.user and /etc/config/wrt_lte
# are allowed members and the derived service list names the LTE services and mwan3.
if [ -f "$FX/golden-lte.tgz" ]; then
	reset_bundle_state
	apply --force-router "$FX/golden-lte.tgz"; rc=$?
	[ $rc -eq 0 ] && [ -f /etc/mwan3.user ] && [ -f /etc/config/mwan3 ] && [ -f /etc/config/wrt_lte ] && [ -f /etc/wrt-ts-exit.conf ] \
		&& grep -qx mwan3 /etc/wrt-vpn/enabled-services && grep -qx qmi-lte-watchdog /etc/wrt-vpn/enabled-services && grep -qx qmi-bearer-reset /etc/wrt-vpn/enabled-services \
		&& ok "the QMI/mwan3 bundle passes validation and applies (mwan3.user, wrt_lte, mwan3, wrt-ts-exit.conf, LTE services)" \
		|| { fail "QMI/mwan3 bundle rejected"; cat /tmp/apply.out; }
	expect "the rendered mwan3 config parses with uci" uci -q show mwan3
	[ "$(uci -q get mwan3.wan_failover.use_member | wc -w)" = 2 ] && [ "$(uci -q get mwan3.lte.track_ip | wc -w)" = 2 ] \
		&& ok "mwan3 policy and trackers read back through uci" || fail "mwan3 config reads back wrong"
	[ "$(uci -q get network.lte.proto)" = qmi ] && [ "$(uci -q get network.lte.peerdns)" = 0 ] && [ "$(uci -q get network.uplink.defaultroute)" = 0 ] \
		&& ok "network: QMI interface, peerdns and the STA defaultroute read back through uci" || fail "network options read back wrong"
	[ "$(uci -q get wrt_lte.main.device)" = /dev/cdc-wdm0 ] && [ "$(uci -q get wrt_lte.main.interface)" = lte ] && ok "wrt_lte config reads back through uci" || fail "wrt_lte wrong"
	cp /etc/mwan3.user /tmp/mwan3.user.bundle
else
	fail "QMI/mwan3 golden bundle fixture missing"
fi
reset_bundle_state
if [ -f "$FX/golden-wg.tgz" ]; then
	apply --force-router "$FX/golden-wg.tgz"; rc=$?
	[ $rc -eq 0 ] && [ "$(perm /etc/wrt-wg/key)" = rw------- ] && sh -n /etc/mwan3.user \
		&& ok "the wg bundle applies (tunnel key mode 600, mwan3.user parses)" || { fail "wg bundle rejected"; cat /tmp/apply.out; }
else
	fail "wg golden bundle fixture missing"
fi
reset_bundle_state
rm -rf /etc/wrt-wg

for f in hotplug-net-rename-wwan qmi-bearer-reset.init qmi-lte-watchdog.init qmi-lte-recover wrt-ts-reconnect; do
	expect "lte-qmi/$f has valid shell syntax" sh -n /templates/lte-qmi/$f
done
expect "the rendered mwan3.user has valid shell syntax" sh -n /tmp/mwan3.user.bundle

STUBS=/tmp/lte-stubs; rm -rf $STUBS /tmp/lte.log; mkdir -p $STUBS /tmp/lte-ubus
for c in logger ifup ifdown; do
	printf '#!/bin/sh\necho "%s $*" >> /tmp/lte.log\n' "$c" > $STUBS/$c; chmod 755 $STUBS/$c
done
printf '#!/bin/sh\nexit 0\n' > $STUBS/sleep; chmod 755 $STUBS/sleep
printf '#!/bin/sh\ncat /tmp/lte-ubus/uqmi 2>/dev/null\n' > $STUBS/uqmi; chmod 755 $STUBS/uqmi
# ubus call network.interface.<name> status -> /tmp/lte-ubus/<name>.json (absent: empty)
printf '#!/bin/sh\ncat "/tmp/lte-ubus/${2#network.interface.}.json" 2>/dev/null\n' > $STUBS/ubus; chmod 755 $STUBS/ubus
lte_conf() { printf "config lte 'main'\n\toption interface 'lte'\n\toption device '/dev/null'\n%s" "$1" > /etc/config/wrt_lte; }
lte_state() { # <bearer-json> <up:true|false>
	printf '%s\n' "$1" > /tmp/lte-ubus/uqmi
	printf '{"up": %s}\n' "$2" > /tmp/lte-ubus/lte.json
	if [ "$2" = true ]; then printf '{"up": true, "ipv4-address": [{"address": "10.9.8.7"}]}\n' > /tmp/lte-ubus/lte_4.json; else printf '{"up": false}\n' > /tmp/lte-ubus/lte_4.json; fi
}
recover() { PATH=$STUBS:$PATH sh /templates/lte-qmi/qmi-lte-recover "$@"; }

# watch: two recoveries in ONE process (the lock must not stay held after the first)
rm -rf /tmp/qmi-lte-recover /tmp/qmi-lte-recover.lock /tmp/lte.log
lte_conf "	option verify_attempts '1'
	option fail_threshold '1'
	option cooldown '0'
	option boot_grace '0'
	option interval '0'
"
lte_state '"disconnected"' false
WRT_LTE_MAX_CYCLES=3 recover watch >/dev/null 2>&1
[ "$(grep -c 'starting LTE recovery' /tmp/lte.log)" = 3 ] && [ ! -d /tmp/qmi-lte-recover.lock ] \
	&& ok "qmi-lte-recover watch: repeated recoveries in one process (lock released after each)" || fail "watch recovered $(grep -c 'starting LTE recovery' /tmp/lte.log) times, lock: $(ls -d /tmp/qmi-lte-recover.lock 2>&1)"
rm -rf /tmp/qmi-lte-recover /tmp/lte.log

# rename hotplug: only with a bundle-written wrt_lte, only wwan*, only on add
printf '#!/bin/sh\necho "ip $*" >> /tmp/lte.log\n' > $STUBS/ip; chmod 755 $STUBS/ip
rm -f /tmp/lte.log /etc/config/wrt_lte
PATH=$STUBS:$PATH ACTION=add DEVICENAME=wwan0 sh /templates/lte-qmi/hotplug-net-rename-wwan
[ ! -e /tmp/lte.log ] && ok "rename hotplug: nothing without /etc/config/wrt_lte" || fail "rename hotplug acted without wrt_lte"
lte_conf ""
PATH=$STUBS:$PATH ACTION=add DEVICENAME=wwan0 sh /templates/lte-qmi/hotplug-net-rename-wwan
grep -qx 'ip link set wwan0 name modem' /tmp/lte.log && grep -qx 'ip link set wwan0 down' /tmp/lte.log && ok "rename hotplug: wwan0 is renamed to modem (left down for netifd)" || fail "rename hotplug did not rename: $(cat /tmp/lte.log 2>/dev/null)"
rm -f /tmp/lte.log
PATH=$STUBS:$PATH ACTION=add DEVICENAME=usb0 sh /templates/lte-qmi/hotplug-net-rename-wwan
PATH=$STUBS:$PATH ACTION=remove DEVICENAME=wwan0 sh /templates/lte-qmi/hotplug-net-rename-wwan
PATH=$STUBS:$PATH ACTION=add DEVICENAME=eth0 sh /templates/lte-qmi/hotplug-net-rename-wwan
[ ! -e /tmp/lte.log ] && ok "rename hotplug: other devices and other actions are left alone" || fail "rename hotplug touched another device"

# qmi-lte-recover: structural check, threshold, cooldown, configuration from wrt_lte
rm -f /etc/config/wrt_lte; recover status >/dev/null 2>&1; rc=$?
[ $rc -eq 3 ] && ok "qmi-lte-recover refuses to run without wrt_lte.main.device" || fail "qmi-lte-recover without config exited $rc"
lte_conf "	option verify_attempts '1'
"
rm -rf /tmp/qmi-lte-recover /tmp/qmi-lte-recover.lock /tmp/lte.log
lte_state '"connected"' true
out=$(recover status)
case "$out" in *"device=present bearer=connected interface=lte up=yes dynamic_up=yes address=10.9.8.7 failures=0"*) ok "qmi-lte-recover status: healthy line" ;; *) fail "status line wrong: $out" ;; esac
recover check --reason test; [ "$(cat /tmp/qmi-lte-recover/failures)" = 0 ] && [ ! -e /tmp/lte.log ] && ok "qmi-lte-recover check: healthy resets the failure count, no action" || fail "healthy check acted"
lte_state '"disconnected"' false
recover check --reason test; rc=$?
[ "$(cat /tmp/qmi-lte-recover/failures)" = 1 ] && [ $rc -ne 0 ] && ! grep -q '^ifdown' /tmp/lte.log && grep -q 'structural check failed 1/2 (reason=test)' /tmp/lte.log \
	&& ok "qmi-lte-recover check: first failure is only counted (threshold 2)" || fail "first failed check wrong: $(cat /tmp/lte.log)"
recover check --reason test
grep -q 'structural check failed 2/2' /tmp/lte.log && grep -q 'starting LTE recovery (reason=test)' /tmp/lte.log && grep -qx 'ifdown lte' /tmp/lte.log && grep -qx 'ifup lte' /tmp/lte.log \
	&& grep -q 'interface cycle failed; escalating to USB re-enumeration' /tmp/lte.log && grep -q 'cannot discover USB parent for /dev/null' /tmp/lte.log \
	&& ok "qmi-lte-recover check: second failure cycles the interface, then escalates to USB re-enumeration (device from wrt_lte)" || fail "recovery sequence wrong: $(cat /tmp/lte.log)"
rm -f /tmp/lte.log
now=$(cut -d. -f1 /proc/uptime); echo $((now - 10)) > /tmp/qmi-lte-recover/last_attempt
recover check --reason test
grep -q 'recovery suppressed by cooldown' /tmp/lte.log && ! grep -q '^ifdown' /tmp/lte.log && ok "qmi-lte-recover: the cooldown suppresses a second recovery" || fail "cooldown not honoured: $(cat /tmp/lte.log)"
rm -rf /tmp/qmi-lte-recover /tmp/lte.log
lte_conf "	option verify_attempts '1'
	option fail_threshold '1'
"
recover check --reason test
grep -q 'structural check failed 1/1' /tmp/lte.log && grep -qx 'ifdown lte' /tmp/lte.log && ok "qmi-lte-recover: fail_threshold comes from wrt_lte" || fail "threshold option ignored: $(cat /tmp/lte.log)"
printf '#!/bin/sh\necho "ip $*" >> /tmp/lte.log\n' > $STUBS/ip

# qmi-bearer-reset: configuration from wrt_lte, once per boot
mkdir -p /var/run; rm -f /var/run/qmi-bearer-reset.done /tmp/lte.log /etc/config/wrt_lte
cp /templates/lte-qmi/qmi-bearer-reset.init /etc/init.d/qmi-bearer-reset; chmod 755 /etc/init.d/qmi-bearer-reset
PATH=$STUBS:$PATH /etc/init.d/qmi-bearer-reset start
[ ! -e /tmp/lte.log ] && [ ! -e /var/run/qmi-bearer-reset.done ] && ok "qmi-bearer-reset: nothing without wrt_lte" || fail "qmi-bearer-reset acted without config"
lte_conf ""
PATH=$STUBS:$PATH /etc/init.d/qmi-bearer-reset start
grep -q 'found /dev/null but could not discover its USB parent' /tmp/lte.log && [ -e /var/run/qmi-bearer-reset.done ] && ok "qmi-bearer-reset: device taken from wrt_lte, stamp written" || fail "qmi-bearer-reset wrong: $(cat /tmp/lte.log 2>/dev/null)"
rm -f /tmp/lte.log
PATH=$STUBS:$PATH /etc/init.d/qmi-bearer-reset start
[ ! -e /tmp/lte.log ] && ok "qmi-bearer-reset: runs once per boot" || fail "qmi-bearer-reset ran twice"
rm -f /etc/init.d/qmi-bearer-reset /var/run/qmi-bearer-reset.done /etc/config/wrt_lte

# mwan3.user (rendered by the bundle) calls the uplink helpers on the right events only
mkdir -p /usr/local/sbin
for h in wrt-ts-reconnect qmi-lte-recover; do printf '#!/bin/sh\necho "%s $*" >> /tmp/lte.log\n' "$h" > /usr/local/sbin/$h; chmod 755 /usr/local/sbin/$h; done
hook() { rm -f /tmp/lte.log; env -i ACTION="$1" INTERFACE="$2" DEVICE=x /bin/sh /tmp/mwan3.user.bundle; sleep 1; cat /tmp/lte.log 2>/dev/null; }
[ "$(hook disconnected wan)" = "wrt-ts-reconnect wan:disconnected" ] && [ "$(hook connected wan)" = "wrt-ts-reconnect wan:connected" ] \
	&& ok "mwan3.user: wan events reconnect tailscaled (empty environment, PATH set by the hook)" || fail "wan events wrong: $(hook disconnected wan)"
out=$(hook disconnected lte)
case "$out" in *"qmi-lte-recover check --reason mwan3-disconnected"*"wrt-ts-reconnect lte:disconnected"*|*"wrt-ts-reconnect lte:disconnected"*"qmi-lte-recover check --reason mwan3-disconnected"*) ok "mwan3.user: lte disconnected asks the LTE recovery and reconnects tailscaled" ;; *) fail "lte disconnected wrong: $out" ;; esac
[ -z "$(hook connected lte)" ] && [ -z "$(hook ifup wan)" ] && [ -z "$(hook connected other)" ] && ok "mwan3.user: lte connected, ifup and unknown interfaces do nothing" || fail "unexpected hook action"
rm -f /usr/local/sbin/wrt-ts-reconnect /usr/local/sbin/qmi-lte-recover

# wrt-ts-reconnect: rate limit with one trailing run; no-op without tailscaled
rm -f $STUBS/sleep   # the rate limit needs real time
for c in tailscale pidof; do printf '#!/bin/sh\necho "%s $*" >> /tmp/lte.log\n' "$c" > $STUBS/$c; chmod 755 $STUBS/$c; done
printf '#!/bin/sh\nexit 1\n' > $STUBS/pidof.no; printf '#!/bin/sh\nexit 0\n' > $STUBS/pidof; chmod 755 $STUBS/pidof $STUBS/pidof.no
printf '#!/bin/sh\necho "xray-ts $*" >> /tmp/lte.log\n' > /etc/init.d/xray-ts; chmod 755 /etc/init.d/xray-ts
reconnect() { PATH=$STUBS:$PATH WRT_TS_DELAY=0 WRT_TS_MIN_INTERVAL=3 sh /templates/lte-qmi/wrt-ts-reconnect "$1"; }
rm -f /tmp/lte.log /tmp/wrt-ts-reconnect.*
reconnect a; sleep 1
[ "$(grep -c 'tailscale debug rebind' /tmp/lte.log)" = 1 ] && grep -qx 'xray-ts restart' /tmp/lte.log && ok "wrt-ts-reconnect: first event rebinds and restarts xray-ts" || fail "first reconnect wrong: $(cat /tmp/lte.log)"
reconnect b; reconnect c; sleep 1
grep -q 'b rate-limited, trailing run in' /tmp/lte.log && grep -q 'c folded into pending run' /tmp/lte.log && [ "$(grep -c 'tailscale debug rebind' /tmp/lte.log)" = 1 ] \
	&& ok "wrt-ts-reconnect: events inside the window are rate limited and folded" || fail "rate limit wrong: $(cat /tmp/lte.log)"
sleep 5
[ "$(grep -c 'tailscale debug rebind' /tmp/lte.log)" = 2 ] && [ "$(grep -c '^xray-ts restart' /tmp/lte.log)" = 2 ] && ok "wrt-ts-reconnect: one trailing run at the end of the window" || fail "trailing run wrong: $(cat /tmp/lte.log)"
# events around the trailing run: e runs at once, f is pending, g (inside the window) is folded,
# h (after the trailing run, inside its window) is pending again: exactly 3 runs, no marker left
printf '#!/bin/sh\nexit 0\n' > $STUBS/pidof; rm -f /tmp/lte.log /tmp/wrt-ts-reconnect.*
reconnect e; reconnect f; sleep 1; reconnect g; sleep 4; reconnect h; sleep 6
n=$(grep -c 'tailscale debug rebind' /tmp/lte.log)
[ "$n" = 3 ] && [ ! -e /tmp/wrt-ts-reconnect.pending ] && grep -q 'g folded into pending run' /tmp/lte.log \
	&& ok "wrt-ts-reconnect: folded event costs no run, a later event gets its own trailing run (3 runs, marker cleared)" || fail "reconnect sequence wrong ($n runs): $(cat /tmp/lte.log)"
cp $STUBS/pidof.no $STUBS/pidof; rm -f /tmp/lte.log /tmp/wrt-ts-reconnect.*
reconnect d; sleep 1
! grep -q 'rebind' /tmp/lte.log 2>/dev/null && ok "wrt-ts-reconnect: does nothing without tailscaled" || fail "reconnect ran without tailscaled"
rm -f /etc/init.d/xray-ts /tmp/wrt-ts-reconnect.* /tmp/lte.log; rm -rf $STUBS /tmp/lte-ubus

echo
[ "$fails" -eq 0 ] && echo "image tests: all passed" || { echo "image tests: $fails FAILED"; exit 1; }
