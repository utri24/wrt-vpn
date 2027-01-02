#!/bin/sh
# In-guest checks of the qemu boot test (image/tests/qemu/boot-test, run-boot-test).
# Installed in the malta image as /root/qemu-test/guest.sh; the driver runs
#   sh /root/qemu-test/guest.sh <phase>
# on the serial console after each boot. Prints "ok    ..." and "FAIL  ..." lines and
# a final "PHASE <name> fails=<n>". The phases are the boot stages of boot-test.
# Wording in the check texts is the contract of the test, not of the image.

FX=/root/qemu-test
W=/etc/wrt-vpn
OURS="xray xray-ts tailscale wrt-priority2 wrt-capture wrt-ts-exit reverse_ssh utri-socks wrt-dns-vpn-endpoint wrt-dns mwan3 qmi-bearer-reset qmi-lte-watchdog"
fails=0
ok()   { echo "ok    $*"; }
fail() { echo "FAIL  $*"; fails=$((fails + 1)); }
expect() { d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else fail "$d"; fi; }
refute() { d=$1; shift; if "$@" >/dev/null 2>&1; then fail "$d"; else ok "$d"; fi; }

info_get() { sed -n "s/^$2=//p" "$1" | head -n 1; }
ts_port() { uci -q get tailscale.settings.port; }
ts_port_picked() { p=$(ts_port); [ -n "$p" ] && [ "$p" -ge 20000 ] && [ "$p" -le 29999 ]; }
link_of() { ls /etc/rc.d/ 2>/dev/null | grep -E "^S[0-9]+$1\$" | head -n 1; }

dropbear_key_only() { # config and the running daemon's command line
	local pid args
	[ "$(uci -q get dropbear.@dropbear[0].PasswordAuth)" = off ] && [ "$(uci -q get dropbear.@dropbear[0].RootPasswordAuth)" = off ] || return 1
	pid=$(pidof dropbear | awk '{print $1}')
	[ -n "$pid" ] || return 1
	args=$(tr '\0' ' ' < "/proc/$pid/cmdline")
	case "$args" in *" -s "*) ;; *) return 1 ;; esac    # no password logins
	case "$args" in *" -g "*) ;; *) return 1 ;; esac    # no root password logins
	netstat -ltn 2>/dev/null | grep -q ':22 '
}

wan_ssh_rule() { # the uci section and the loaded nftables rule
	[ "$(uci -q get firewall.wrt_vpn_wan_ssh.dest_port)" = 22 ] && [ "$(uci -q get firewall.wrt_vpn_wan_ssh.src)" = wan ] &&
		[ "$(uci -q get firewall.wrt_vpn_wan_ssh.target)" = ACCEPT ] || return 1
	nft list chain inet fw4 input_wan 2>/dev/null | grep -q 'tcp dport 22 .*accept'
}

no_vpn_running() {
	local p bad=""
	for p in xray tailscaled wrt-priority2; do pidof "$p" >/dev/null 2>&1 && bad="$bad $p"; done
	ps w 2>/dev/null | grep -E '[s]sh .*-(R|D|N) ' >/dev/null && bad="$bad ssh-tunnel"
	[ -z "$bad" ] || { echo "running:$bad"; return 1; }
}

common_bare() {
	local s bad=""
	for s in $OURS; do
		[ -x "/etc/init.d/$s" ] || { bad="$bad missing:$s"; continue; }
		/etc/init.d/"$s" enabled && bad="$bad enabled:$s"
		[ -z "$(link_of "$s")" ] || bad="$bad link:$s"
	done
	[ -z "$bad" ] && ok "no image service has a startup link" || fail "image services:$bad"
	[ ! -e "$W/enabled-services" ] && ok "no enabled-services file on the bare image" || fail "enabled-services present"
	[ -x /usr/sbin/babeld ] && ! /etc/init.d/babeld enabled && [ -z "$(link_of babeld)" ] && ! pidof babeld >/dev/null && ok "babeld is installed, has no startup link and is not running" || fail "babeld missing, enabled or running"
	no_vpn_running > /tmp/novpn.out 2>&1 && ok "no VPN, relay or Tailscale process is running" || fail "VPN process running: $(cat /tmp/novpn.out)"
	[ -n "$(link_of wrt-vpn-early)" ] && [ -n "$(link_of wrt-vpn-services)" ] && ok "wrt-vpn-early and wrt-vpn-services have their startup links" || fail "startup links missing: $(ls /etc/rc.d | grep wrt-vpn | tr '\n' ' ')"
	[ "$(link_of wrt-vpn-early)" = S15wrt-vpn-early ] && [ "$(link_of wrt-vpn-services)" = S99wrt-vpn-services ] && ok "wrt-vpn-early is S15, wrt-vpn-services S99" || fail "unexpected start orders"
	dropbear_key_only && ok "dropbear: key-only in config and in the running daemon's arguments, listening on 22" || fail "dropbear is not key-only on 22: $(tr '\0' ' ' < /proc/$(pidof dropbear | awk '{print $1}')/cmdline 2>/dev/null)"
	wan_ssh_rule && ok "wrt_vpn_wan_ssh: uci section present and rule loaded into the firewall" || fail "wrt_vpn_wan_ssh missing"
	[ "$(uci -q get system.@system[0].timezone)" = MSK-3 ] && ok "time zone MSK-3" || fail "time zone not MSK-3"
}

phase_bare() {
	# first boot of the image: uci-defaults ran (and was removed on success)
	[ ! -e /etc/uci-defaults/90-wrt-vpn-defaults ] && ok "first-boot defaults script ran and was consumed" || fail "90-wrt-vpn-defaults still in /etc/uci-defaults (failed or never ran)"
	common_bare
	ts_port_picked && ok "a Tailscale port was picked at first boot: $(ts_port)" || fail "Tailscale port: '$(ts_port)'"
	ts_port > /root/qemu-test/ts-port
	# no radios: the setup Wi-Fi logic must skip quietly
	[ -z "$(ls /sys/class/ieee80211 2>/dev/null)" ] && ok "the machine has no Wi-Fi radio" || fail "unexpected radio"
	[ "$(uci -q show wireless 2>/dev/null | grep -c '=wifi-device')" = 0 ] && ok "no wifi-device sections generated" || fail "wifi-device sections without radios"
	logread 2>/dev/null | grep -q 'setup Wi-Fi applied' && fail "setup Wi-Fi was applied without radios" || ok "setup Wi-Fi not applied (skipped without radios)"
	logread 2>/dev/null | grep -E 'wrt-vpn-(defaults|early|services)' | grep -iE 'error|fail' >/tmp/err.out && fail "image scripts logged errors: $(head -n 3 /tmp/err.out | tr '\n' '|')" || ok "image scripts logged no errors"
	[ -f /usr/lib/wrt-vpn/build-info ] && ok "build-info present: $(tr '\n' ' ' < /usr/lib/wrt-vpn/build-info | cut -c1-60)" || fail "no build-info"
	dnsmasq --version 2>/dev/null | grep -qE "(^| )nftset( |$)" && pidof dnsmasq >/dev/null && ok "dnsmasq runs and has nftset support" || fail "dnsmasq not running or without nftset"
	grep -qF '$1 != "throw" {print $2}' /lib/mwan3/mwan3.sh && sh -n /lib/mwan3/mwan3.sh && ok "mwan3 skips throw routes" || fail "mwan3 takes throw routes for connected networks"
	# the pinned binaries run on a real kernel (softfloat mipsle)
	"/usr/bin/xray" version 2>&1 | head -n 1 | grep -q Xray && ok "xray runs on the guest kernel" || fail "xray does not run"
	/usr/sbin/tailscaled --version 2>&1 | head -n 1 | grep -qE '^[0-9]' && ok "tailscaled runs on the guest kernel" || fail "tailscaled does not run"
	/usr/bin/wrt-priority2 version 2>&1 | head -n 1 | grep -q . && ok "wrt-priority2 runs on the guest kernel" || fail "wrt-priority2 does not run"
}

phase_tamper() {
	# undo what wrt-vpn-early must redo at every boot (uci-defaults will not run again)
	uci set dropbear.@dropbear[0].PasswordAuth=on
	uci set dropbear.@dropbear[0].RootPasswordAuth=on
	uci commit dropbear
	uci delete firewall.wrt_vpn_wan_ssh
	uci commit firewall
	sync
	[ "$(uci -q get dropbear.@dropbear[0].PasswordAuth)" = on ] && [ -z "$(uci -q get firewall.wrt_vpn_wan_ssh)" ] && ok "invariants tampered with, rebooting" || fail "tampering failed"
}

phase_repaired() {
	ok "second boot of the bare image"
	common_bare
	[ "$(ts_port)" = "$(cat $FX/ts-port)" ] && ok "the Tailscale port is the same after a reboot" || fail "Tailscale port changed: $(cat $FX/ts-port) -> $(ts_port)"
	ok "wrt-vpn-early repaired dropbear and the WAN SSH rule before dropbear and firewall started"
	# Install harmless init stubs before the native restore. The rc loop's network
	# sentinel was present in its snapshot, while the two service links were not.
	for s in qmi-bearer-reset mwan3; do
		cp "/etc/init.d/$s" "$FX/$s.real"
		[ "$s" = qmi-bearer-reset ] && n=18 || n=19
		printf '#!/bin/sh /etc/rc.common\nSTART=%s\n%s\nstart() { echo %s >> /tmp/qemu-early-order; }\n' "$n" "$(sed -n '/^STOP=/p' "$FX/$s.real")" "$s" > "/etc/init.d/$s"
		chmod 755 "/etc/init.d/$s"
		/etc/init.d/"$s" disable
	done
	printf '#!/bin/sh\necho before-network >> /tmp/qemu-early-order\n' > /etc/init.d/qemu-network-sentinel
	chmod 755 /etc/init.d/qemu-network-sentinel
	ln -sf ../init.d/qemu-network-sentinel /etc/rc.d/S19zz-qemu-network-sentinel
}

phase_restored() {
	local s want order exp m
	[ "$(cat /tmp/qemu-early-order 2>/dev/null | sort | tr '\n' ' ')" = "before-network mwan3 qmi-bearer-reset " ] &&
		[ "$(tail -n 1 /tmp/qemu-early-order)" = before-network ] && ok "new QMI and mwan3 links start once before network" || fail "early boot order: $(cat /tmp/qemu-early-order 2>/dev/null | tr '\n' ' ')"
	for s in qmi-bearer-reset mwan3; do cp "$FX/$s.real" "/etc/init.d/$s"; done
	rm -f /etc/rc.d/S19zz-qemu-network-sentinel /etc/init.d/qemu-network-sentinel
	[ -f "$W/bundle-info" ] && [ "$(info_get $W/bundle-info router)" = lab1 ] && ok "native restore: golden bundle-info present (router lab1)" || fail "bundle-info missing or wrong"
	[ ! -e "$W/confirm.pending" ] && [ ! -e "$W/apply.journal" ] && [ ! -e "$W/restore.journal" ] && ok "native restore left no confirm or journal state" || fail "apply state after a native restore"
	want=$(sed 's/#.*//' "$W/enabled-services" | tr -d '\r' | awk 'NF { print $1 }')
	m=""; for s in $want; do [ -x "/etc/init.d/$s" ] || { m="$m $s"; continue; }; /etc/init.d/"$s" enabled || m="$m $s"; [ -n "$(link_of "$s")" ] || m="$m $s(link)"; done
	[ -z "$m" ] && ok "enabled-services links created for: $(echo $want)" || fail "links missing:$m"
	refute "services outside the list stay disabled (utri-socks)" /etc/init.d/utri-socks enabled
	# started by wrt-vpn-services, in rc link order (S<START><name>, lexicographic)
	exp=$(for s in $want; do n=$(sed -n 's/^START=\([0-9][0-9]*\).*/\1/p' "/etc/init.d/$s" | head -n 1); echo "S${n:-50}$s $s"; done | LC_ALL=C sort | awk '{print $2}' | tr '\n' ' ')
	order=$(logread 2>/dev/null | sed -n 's/.*wrt-vpn-services: \([A-Za-z0-9_.-]*\): ensured.*/\1/p' | awk '!seen[$0]++' | tr '\n' ' ')
	[ "$order" = "$exp" ] && ok "wrt-vpn-services ensured every listed service in rc order: $order" || fail "service order: got '$order' want '$exp'"
	logread 2>/dev/null | grep -E ' user\.[a-z]+ wrt-vpn-services: .*(failed|invalid|skipped)' > /tmp/err.out && fail "wrt-vpn-services errors: $(head -n 3 /tmp/err.out | tr '\n' '|')" || ok "wrt-vpn-services logged no failures"
	# procd really has them: instances registered with procd (the processes may exit later,
	# there is no network hub; only that they were started is asserted)
	m=""
	for s in xray xray-ts tailscale wrt-priority2; do
		ubus call service list "{\"name\":\"$s\"}" 2>/dev/null | grep -q '"instances"' || m="$m $s"
	done
	[ -z "$m" ] && ok "procd registered xray, xray-ts, tailscale and wrt-priority2 (started, not asserted healthy)" || fail "not registered with procd:$m ($(ubus call service list 2>/dev/null | grep -oE '^\s+"[a-z0-9_.-]+"' | tr -d ' \n'))"
	p=$(tar -xzOf $FX/golden.tgz etc/config/tailscale | sed -n "s/.*option port '\([0-9]*\)'.*/\1/p")
	ubus call service list '{"name":"tailscale"}' 2>/dev/null | jsonfilter -e '@.tailscale.instances.*.command[*]' | tr '\n' ' ' | grep -q -- "--port $p " && ok "procd passes the bundle's port $p to tailscaled" || fail "tailscaled command does not carry the bundle's port '$p'"
	# the root password hash of the bundle is in /etc/shadow
	[ "$(awk -F: '$1=="root"{print $2}' /etc/shadow)" = "$(head -n 1 $W/root-password-hash)" ] && ok "root password hash applied from the bundle" || fail "root hash not applied"
	# the tunnel key is part of the kept configuration, with its mode
	mkdir -p /etc/wrt-wg && (umask 077; echo test > /etc/wrt-wg/key)
	sysupgrade -b /tmp/keep.tgz >/dev/null 2>&1; rm -rf /etc/wrt-wg
	sysupgrade -r /tmp/keep.tgz >/dev/null 2>&1
	[ "$(cat /etc/wrt-wg/key 2>/dev/null)" = test ] && [ "$(ls -l /etc/wrt-wg/key | cut -c1-10)" = -rw------- ] && ok "a settings backup and restore keep /etc/wrt-wg/key and its mode" || fail "tunnel key not kept: $(ls -l /etc/wrt-wg 2>&1)"
	rm -rf /etc/wrt-wg /tmp/keep.tgz
	# every file the bundle lists is in place
	m=""; n=0; while read -r p; do [ -n "$p" ] || continue; n=$((n + 1)); [ -e "/$p" ] || m="$m $p"; done < "$W/bundle-files"
	[ -z "$m" ] && [ "$n" -gt 10 ] && ok "all $n files of bundle-files are present" || fail "bundle-files missing:$m"
	dropbear_key_only && wan_ssh_rule && ok "invariants hold after the restore (dropbear key-only, WAN SSH rule)" || fail "invariants broken after the restore"
	[ "$(uci -q get wireless.default_radio0.ssid)" != wrt-setup ] && ok "restored wireless config untouched by the setup Wi-Fi logic" || fail "setup Wi-Fi overwrote the restored config"
	# Remove test-only LTE entries and links before the subsequent bundle cycle.
	sed -i '/^qmi-bearer-reset$/d; /^mwan3$/d' "$W/enabled-services"
	/etc/init.d/qmi-bearer-reset disable
	/etc/init.d/mwan3 disable
}

phase_staged() {
	local m=""
	[ "$(info_get $W/bundle-info router)" = lab3 ] && ok "second bundle (lab3) staged and the router rebooted into it" || fail "bundle-info not lab3"
	[ -f "$W/confirm.pending" ] && [ ! -e "$W/apply.journal" ] && ok "confirm.pending set, apply.journal removed" || fail "pending/journal state wrong"
	b=$(sed -n 's/^backup=//p' "$W/confirm.pending")
	[ -f "$b" ] && ok "backup of the previous state exists" || fail "no backup"
	tp=$(cat /var/run/wrt-bundle-confirm.pid 2>/dev/null); [ -n "$tp" ] && kill -0 "$tp" 2>/dev/null && ok "wrt-vpn-early armed the confirm timer at boot" || fail "no confirm timer running"
	[ ! -e /etc/wrt-priority.json ] && [ ! -e /etc/xray/config.json ] && ok "files of the previous bundle removed" || fail "old bundle files remain"
	[ "$(tr -d ' \n' < $W/enabled-services)" = reverse_ssh ] && /etc/init.d/reverse_ssh enabled && ! /etc/init.d/xray enabled && ok "links follow the new list (reverse_ssh on, xray off)" || fail "links do not follow the new list"
	pidof xray >/dev/null 2>&1 && fail "xray still running although the new bundle does not list it" || ok "xray stopped by wrt-vpn-services (not in the new list)"
}

phase_rearm() {
	# the production timer is 10 minutes; re-arm it with the documented test hook
	local pid
	pid=$(cat /var/run/wrt-bundle-confirm.pid 2>/dev/null)
	[ -n "$pid" ] && kill "$pid" 2>/dev/null
	sleep 1
	WRT_BUNDLE_CONFIRM_SECS=15 /usr/sbin/wrt-bundle-apply --boot
	sleep 2
	pid=$(cat /var/run/wrt-bundle-confirm.pid 2>/dev/null)
	[ -n "$pid" ] && kill -0 "$pid" 2>/dev/null && ok "confirm timer re-armed with WRT_BUNDLE_CONFIRM_SECS=15, no confirmation will be given" || fail "timer not running"
}

phase_rolledback() {
	local g
	[ "$(info_get $W/bundle-info router)" = lab1 ] && ok "unconfirmed bundle: the previous bundle (lab1) was restored by the timer" || fail "bundle-info is $(info_get $W/bundle-info router)"
	[ ! -e "$W/confirm.pending" ] && [ ! -e "$W/apply.journal" ] && [ ! -e "$W/restore.journal" ] && ok "no pending or journal state after the restore" || fail "marker state left"
	g=$(tar -xzOf $FX/golden.tgz etc/xray/config.json | sha256sum | awk '{print $1}')
	[ "$(sha256sum /etc/xray/config.json | awk '{print $1}')" = "$g" ] && [ -f /etc/wrt-priority.json ] && ok "files of the previous bundle are back, byte for byte" || fail "previous bundle files not restored"
	/etc/init.d/xray enabled && ! /etc/init.d/utri-socks enabled && ok "service links of the previous bundle are back" || fail "links not restored"
	ubus call service list '{"name":"xray"}' 2>/dev/null | grep -q '"instances"' && ok "xray started again by procd after the rollback boot" || fail "xray not started after the rollback"
	[ "$(awk -F: '$1=="root"{print $2}' /etc/shadow)" = "$(head -n 1 $W/root-password-hash)" ] && ok "root hash still the bundle's" || fail "root hash changed"
	dropbear_key_only && wan_ssh_rule && ok "invariants hold after the rollback boot" || fail "invariants broken"
}

phase_$1 2>&1
echo "PHASE $1 fails=$fails"
