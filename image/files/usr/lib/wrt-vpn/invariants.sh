#!/bin/sh
# Image invariants, shared by /etc/uci-defaults/90-wrt-vpn-defaults (first boot of a
# new image) and /etc/init.d/wrt-vpn-early (every boot, before network, firewall and
# dropbear start). Sourced, not executed. Idempotent: running it twice changes nothing.
#   - dropbear: key-only on every interface, one listener serving all addresses on 22
#   - system time zone (fleet-wide rule)
#   - firewall rule wrt_vpn_wan_ssh: tcp 22 from wan, ACCEPT, first among the rules
#   - tailscale.settings.port: never the shared default 41641 (see wrt_vpn_tailscale_port)
# Needs /lib/functions.sh (config_load, config_foreach) and uci.

. /lib/functions.sh

# Dropbear: key-only on every interface. At least one listener must serve all
# addresses on port 22. A section with an Interface restriction is released only
# when its Port is unset or 22 (a deliberate extra listener on another port is
# left alone); a section without Interface gets Port 22. If no section ends up
# open on port 22, the first one is made so.
_dropbear_section() {
	local s="$1" v port iface
	[ -n "$DB_FIRST" ] || DB_FIRST="$s"
	v=$(uci -q get "dropbear.$s.PasswordAuth"); [ "$v" = off ] || uci set "dropbear.$s.PasswordAuth=off"
	v=$(uci -q get "dropbear.$s.RootPasswordAuth"); [ "$v" = off ] || uci set "dropbear.$s.RootPasswordAuth=off"
	port=$(uci -q get "dropbear.$s.Port")
	iface=$(uci -q get "dropbear.$s.Interface")
	if [ -n "$iface" ]; then
		if [ -z "$port" ] || [ "$port" = 22 ]; then
			uci delete "dropbear.$s.Interface"
			DB_OPEN=1
		fi
	else
		[ -z "$port" ] || [ "$port" = 22 ] || uci set "dropbear.$s.Port=22"
		DB_OPEN=1
	fi
	return 0
}

# Tailscale UDP port. Avoid the shared default port: several devices behind one public
# address need different ports. A configured port other than 41641 is kept. Otherwise the
# remembered port, or a random unbound port of 20000-29999 (below the Linux ephemeral
# range), is stored in uci. The port in use, configured or picked, is remembered in
# /etc/wrt-vpn (kept across sysupgrade), so a config replaced by one without a port gets
# it again. A relay-only nft snippet still naming 41641 is changed to the port in use:
# this runs from uci-defaults (boot, START=10) and wrt-vpn-early (START=15), both before
# the firewall (START=19) loads it. tailscaled's init calls this too. Returns 1 when
# there is still no usable port.
TS_PORT_FILE=/etc/wrt-vpn/tailscale-port
TS_NFT=/etc/nftables.d/10-tailscale-force-derp.nft

_ts_port_ok() {
	case "$1" in ''|*[!0-9]*) return 1 ;; esac
	[ "${#1}" -le 5 ] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ] && [ "$1" -ne 41641 ]
}
_ts_port_random() {
	local n
	n=$(hexdump -n 4 -e '1/4 "%u"' /dev/urandom 2>/dev/null)
	case "$n" in ''|*[!0-9]*) return 1 ;; esac
	echo $((20000 + n % 10000))
}
_ts_port_bound() {
	cat /proc/net/udp /proc/net/udp6 2>/dev/null |
		awk -v p="$(printf '%04X' "$1")" '{ n = split($2, a, ":"); if (n == 2 && a[2] == p) found = 1 } END { exit !found }'
}

# Written only when the content changes (flash wear), and atomically.
_ts_port_save() {
	[ "$(cat "$TS_PORT_FILE" 2>/dev/null)" != "$1" ] || return 0
	mkdir -p "${TS_PORT_FILE%/*}" && echo "$1" > "$TS_PORT_FILE.tmp" && sync &&
		mv "$TS_PORT_FILE.tmp" "$TS_PORT_FILE" && sync
}
# Only the exact number 41641 after "udp sport"; cp -p keeps the mode.
_ts_port_nft() {
	[ -f "$TS_NFT" ] && grep -Eq 'udp sport 41641([^0-9]|$)' "$TS_NFT" || return 0
	cp -p "$TS_NFT" "$TS_NFT.tmp" &&
		sed -E "s/udp sport 41641([^0-9]|\$)/udp sport $1\1/g" "$TS_NFT" > "$TS_NFT.tmp" && sync &&
		mv "$TS_NFT.tmp" "$TS_NFT" && sync
}

wrt_vpn_tailscale_port() {
	local port i
	port=$(uci -q get tailscale.settings.port)
	if _ts_port_ok "$port"; then
		_ts_port_save "$port"
	else
		port=$(cat "$TS_PORT_FILE" 2>/dev/null)
		if ! _ts_port_ok "$port"; then
			port=
			i=0
			while [ "$i" -lt 50 ]; do
				i=$((i + 1))
				port=$(_ts_port_random) || break
				_ts_port_bound "$port" || break
				port=
			done
			[ -n "$port" ] || { logger -t wrt-vpn-tailscale-port "no port could be chosen"; return 1; }
		fi
		_ts_port_save "$port"
		[ -f /etc/config/tailscale ] || : > /etc/config/tailscale
		uci -q get tailscale.settings >/dev/null || uci set tailscale.settings=settings
		uci set "tailscale.settings.port=$port" && uci commit tailscale || return 1
		logger -t wrt-vpn-tailscale-port "tailscale port set to $port"
	fi
	_ts_port_nft "$port"
	return 0
}

wrt_vpn_invariants() {
	local pos SSH_RULE
	DB_OPEN=0
	DB_FIRST=
	config_load dropbear
	config_foreach _dropbear_section dropbear
	if [ "$DB_OPEN" != 1 ] && [ -n "$DB_FIRST" ]; then
		uci -q delete "dropbear.$DB_FIRST.Interface"
		uci set "dropbear.$DB_FIRST.Port=22"
	fi
	uci -q changes dropbear | grep -q . && uci commit dropbear

	# System timezone (fleet-wide rule).
	if [ "$(uci -q get system.@system[0].timezone)" != "MSK-3" ] ||
		[ "$(uci -q get system.@system[0].zonename)" != "Europe/Moscow" ]; then
		uci set system.@system[0].timezone='MSK-3'
		uci set system.@system[0].zonename='Europe/Moscow'
		uci commit system
	fi

	# WAN SSH. The image owns ONE named firewall section, wrt_vpn_wan_ssh: tcp dport 22
	# from zone wan, ACCEPT, no other option. It is recreated on every run and moved
	# in front of every other rule, so a foreign rule (even an earlier REJECT of port
	# 22) can neither shadow nor be confused with it. Foreign rules are not touched.
	# uci reorder takes a position among ALL sections of the file (zones, forwardings
	# and rules alike), so the position is the number of sections before the first
	# foreign rule, counted after our own section was removed.
	SSH_RULE=wrt_vpn_wan_ssh
	uci -q delete "firewall.$SSH_RULE"
	uci set "firewall.$SSH_RULE=rule"
	uci set "firewall.$SSH_RULE.name=Allow-SSH-WAN"
	uci set "firewall.$SSH_RULE.src=wan"
	uci set "firewall.$SSH_RULE.proto=tcp"
	uci set "firewall.$SSH_RULE.dest_port=22"
	uci set "firewall.$SSH_RULE.target=ACCEPT"
	uci set "firewall.$SSH_RULE.enabled=1"
	pos=$(uci -q show firewall | awk -v own="$SSH_RULE" '
		/^firewall\.[^.=]+=/ {
			split($0, a, "="); name = substr(a[1], 10)
			if (name == own) next
			if (a[2] == "rule") { print n + 0; exit }
			n++
		}' | head -n 1)
	[ -z "$pos" ] || uci reorder "firewall.$SSH_RULE=$pos"
	uci commit firewall

	# Before tailscaled first starts (uci-defaults, then wrt-vpn-early on every boot).
	# Without the file there is no tailscale section to serve; the init covers it.
	[ ! -f /etc/config/tailscale ] || wrt_vpn_tailscale_port
	return 0
}
