#!/bin/sh
# Image invariants, shared by /etc/uci-defaults/90-wrt-vpn-defaults (first boot of a
# new image) and /etc/init.d/wrt-vpn-early (every boot, before network, firewall and
# dropbear start). Sourced, not executed. Idempotent: running it twice changes nothing.
#   - dropbear: key-only on every interface, one listener serving all addresses on 22
#   - system time zone (fleet-wide rule)
#   - firewall rule wrt_vpn_wan_ssh: tcp 22 from wan, ACCEPT, first among the rules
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
	return 0
}
