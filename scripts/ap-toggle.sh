#!/usr/bin/env bash
# AP toggle script for MITM interception.
# Starts/stops hostapd + dnsmasq and applies/removes iptables NAT rules.
#
# Prerequisites (one-time manual setup, see README):
#   - /etc/hostapd/hostapd.conf configured
#   - /etc/dnsmasq.d/mitm.conf configured
#   - Static IP for wlan0 configured
#   - IP forwarding enabled: net.ipv4.ip_forward=1
#
# Usage: ap-toggle.sh start [--passthrough]|stop
#
# start              -- AP + NAT + REDIRECT 80/443/8883 to mitmproxy ($PROXY_PORT)
# start --passthrough -- AP + NAT only (plain pass-through AP, no interception)
# stop               -- tear down (idempotent for both modes)

set -euo pipefail

WLAN_IF="${MITM_WLAN_IF:-wlan0}"
PROXY_PORT="${MITM_PROXY_PORT:-8080}"
NM_AP_CONN="${MITM_NM_CONN:-mitm-ap}"
IW="$(command -v iw 2>/dev/null || echo /usr/sbin/iw)"

iptables_rules() {
    local action="$1"   # -A, -I, or -D
    local intercept="${2:-1}"  # 1 = include REDIRECT to mitmproxy, 0 = NAT only
    # NAT: masquerade outbound traffic from wlan0 clients
    sudo iptables -t nat "$action" POSTROUTING -o eth0 -j MASQUERADE
    # FORWARD: allow wlan0 <-> eth0 traffic. Required on hosts where the
    # FORWARD policy is DROP (e.g., Docker installed). Inserted at the top
    # of the FORWARD chain so user rules run before any -j DOCKER-USER jump.
    # Harmless on hosts where FORWARD policy is already ACCEPT.
    if [ "$action" = "-A" ]; then
        sudo iptables -I FORWARD 1 -i "$WLAN_IF" -o eth0 -j ACCEPT
        sudo iptables -I FORWARD 1 -i eth0 -o "$WLAN_IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    else
        sudo iptables -D FORWARD -i "$WLAN_IF" -o eth0 -j ACCEPT 2>/dev/null || true
        sudo iptables -D FORWARD -i eth0 -o "$WLAN_IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    fi
    if [ "$intercept" = "1" ]; then
        # Redirect HTTP/HTTPS/MQTT-TLS through mitmproxy
        sudo iptables -t nat "$action" PREROUTING -i "$WLAN_IF" -p tcp --dport 80 -j REDIRECT --to-port "$PROXY_PORT"
        sudo iptables -t nat "$action" PREROUTING -i "$WLAN_IF" -p tcp --dport 443 -j REDIRECT --to-port "$PROXY_PORT"
        sudo iptables -t nat "$action" PREROUTING -i "$WLAN_IF" -p tcp --dport 8883 -j REDIRECT --to-port "$PROXY_PORT"
    fi
}

start_ap() {
    local intercept="${1:-1}"
    if [ "$intercept" = "0" ]; then
        echo "Starting AP on $WLAN_IF (passthrough mode, no mitmproxy redirect)..."
    else
        echo "Starting AP on $WLAN_IF..."
    fi

    # Unmask services in case setup hasn't run or a system update re-masked them
    sudo systemctl unmask hostapd dnsmasq 2>/dev/null || true

    # Clean slate: stop hostapd if running, then fully release the interface
    sudo systemctl stop hostapd 2>/dev/null || true
    sudo systemctl stop dnsmasq 2>/dev/null || true
    sudo nmcli device disconnect "$WLAN_IF" 2>/dev/null || true
    sudo nmcli device set "$WLAN_IF" managed no 2>/dev/null || true

    # Wait for NM to actually release the interface. Without this,
    # hostapd races with NM and fails to take over the radio.
    for i in 1 2 3 4 5; do
        if ! $IW dev "$WLAN_IF" info 2>/dev/null | grep -q "type managed"; then
            break
        fi
        # NM may still hold wlan0 in managed/connected state; poke it again
        sudo nmcli device disconnect "$WLAN_IF" 2>/dev/null || true
        echo "Waiting for NM to release $WLAN_IF (attempt $i)..."
        sleep 1
    done

    # Assign the static AP gateway address
    sudo ip addr flush dev "$WLAN_IF" 2>/dev/null || true
    AP_GW=$(nmcli -g ipv4.addresses connection show "$NM_AP_CONN" 2>/dev/null || echo "192.168.4.1/24")
    sudo ip addr add "$AP_GW" dev "$WLAN_IF" 2>/dev/null || true
    sudo ip link set "$WLAN_IF" up

    # Start hostapd and verify it took over the radio.
    # First attempt may fail if NM hasn't fully released the interface;
    # the retry loop handles this.
    sudo systemctl start hostapd 2>/dev/null || true
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if $IW dev "$WLAN_IF" info 2>/dev/null | grep -q "type AP"; then
            break
        fi
        if [ "$i" -eq 1 ]; then
            echo "Waiting for AP mode on $WLAN_IF..."
        fi
        # If hostapd died, restart it
        if ! sudo systemctl is-active --quiet hostapd; then
            echo "  hostapd not running, restarting (attempt $i)..."
            sudo systemctl start hostapd 2>/dev/null || true
        fi
        sleep 1
    done
    if ! $IW dev "$WLAN_IF" info 2>/dev/null | grep -q "type AP"; then
        echo "Error: $WLAN_IF not in AP mode after 10 attempts" >&2
        sudo journalctl -u hostapd --no-pager -n 5 >&2
        exit 1
    fi

    sudo systemctl start dnsmasq
    iptables_rules -A "$intercept"
    if [ "$intercept" = "0" ]; then
        echo "AP started in passthrough mode. NAT only, no traffic interception."
    else
        echo "AP started. SSID and config from /etc/hostapd/hostapd.conf"
    fi
}

stop_ap() {
    echo "Stopping AP on $WLAN_IF..."
    iptables_rules -D 2>/dev/null || true
    sudo systemctl stop hostapd 2>/dev/null || true
    sudo systemctl stop dnsmasq 2>/dev/null || true

    # Remove the static AP address and restore NetworkManager management.
    # NM will reconnect wlan0 to the previously configured WiFi network.
    sudo ip addr flush dev "$WLAN_IF" 2>/dev/null || true
    sudo nmcli device set "$WLAN_IF" managed yes 2>/dev/null || true
    echo "AP stopped. NetworkManager will reconnect wlan0."
}

case "${1:-}" in
    start)
        intercept=1
        case "${2:-}" in
            "")                          : ;;
            --passthrough|--no-redirect) intercept=0 ;;
            *)  echo "Unknown option: $2" >&2
                echo "Usage: $0 start [--passthrough]|stop" >&2
                exit 1 ;;
        esac
        start_ap "$intercept"
        ;;
    stop)   stop_ap ;;
    *)      echo "Usage: $0 start [--passthrough]|stop" >&2; exit 1 ;;
esac
