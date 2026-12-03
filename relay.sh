#!/bin/sh
# Driveport SMB relay, for a small server with a public IPv4 address (a VPS running Debian or similar).
# The NAS opens a WireGuard tunnel to this server, which forwards its TCP port 445 to the NAS through it:
# the iPhone Files app connects to this server, and nothing is opened on the home router.
#   sudo sh relay.sh                 -> sets up the relay, prints what to enter in Driveport
#   sudo sh relay.sh <NAS key>       -> authorizes the NAS (key shown in Driveport after the first step)
#   sudo sh relay.sh remove          -> removes the relay
# The client address is kept (no NAT on the way in), so Driveport's bans still apply. New connections are also
# limited to 20 per minute per address.
set -eu
PORT="${RELAY_PORT:-51820}"; NET=10.66.0; CONF=/etc/wireguard/driveport.conf
[ "$(id -u)" = 0 ] || { echo "Run as root (sudo)."; exit 1; }
if [ "${1:-}" = remove ]; then systemctl disable --now wg-quick@driveport 2>/dev/null || true; rm -f "$CONF" /etc/wireguard/driveport.key; echo "Relay removed."; exit 0; fi
command -v wg >/dev/null || { apt-get update -qq && apt-get install -y -qq wireguard-tools iptables >/dev/null; }
IF=$(ip route show default | awk '{print $5; exit}')
IP=$(ip -4 addr show "$IF" | awk '/inet /{split($2,a,"/"); print a[1]; exit}')
umask 077
[ -f /etc/wireguard/driveport.key ] || wg genkey > /etc/wireguard/driveport.key
PUB=$(wg pubkey < /etc/wireguard/driveport.key)
PEER=""
if [ -n "${1:-}" ]; then
  echo "$1" | grep -Eq '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$' || { echo "That is not a WireGuard public key."; exit 1; }
  PEER="$1"
elif [ -f "$CONF" ]; then PEER=$(awk '/^PublicKey/{print $3}' "$CONF"); fi
RULES="-t nat -A PREROUTING -i $IF -p tcp --dport 445 -j DNAT --to-destination $NET.2:445
-I FORWARD -i $IF -o %i -p tcp -d $NET.2 --dport 445 -j ACCEPT
-I FORWARD -i %i -o $IF -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-I FORWARD -i $IF -o %i -p tcp --dport 445 -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 20/min --hashlimit-burst 20 --hashlimit-mode srcip --hashlimit-name driveport -j DROP"
# Docker sets the FORWARD policy to DROP: the rules go in DOCKER-USER when it exists
HAS_DU=$(iptables -S DOCKER-USER >/dev/null 2>&1 && echo 1 || echo 0)
{
  echo "# Driveport SMB relay (relay.sh)"
  echo "[Interface]"
  echo "Address = $NET.1/24"
  echo "ListenPort = $PORT"
  echo "PostUp = echo 1 > /proc/sys/net/ipv4/ip_forward"
  echo "$RULES" | while IFS= read -r r; do
    [ "$HAS_DU" = 1 ] && r=$(echo "$r" | sed 's/^-I FORWARD /-I DOCKER-USER /')
    echo "PostUp = iptables $r"
    echo "PostDown = iptables $(echo "$r" | sed 's/^\(-t nat \)\{0,1\}-[AI] /\1-D /')"
  done
  echo "PrivateKey = $(cat /etc/wireguard/driveport.key)"
  if [ -n "$PEER" ]; then echo; echo "[Peer]"; echo "PublicKey = $PEER"; echo "AllowedIPs = $NET.2/32"; fi
} > "$CONF"
chmod 600 "$CONF"
systemctl enable -q wg-quick@driveport
systemctl restart wg-quick@driveport
echo
echo "Relay ready. In Driveport > Settings > Connections > SMB from the Internet > Relay server:"
echo "  address:    $IP:$PORT"
echo "  public key: $PUB"
[ -n "$PEER" ] && echo "NAS authorized. iPhone: Files > Connect to Server > smb://$IP" || echo "Then run: sudo sh relay.sh <key of the NAS shown in Driveport>"
echo "Open UDP $PORT and TCP 445 in your provider's firewall if it has one."
