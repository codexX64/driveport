#!/bin/sh
# Driveport SMB from the Internet. Driveport copies this script to config/smb-wan/entry.sh and the "smb-wan"
# container runs it, only while the switch is on in Settings > Connections. Encryption required; failed sign-ins
# are reported to Driveport, which bans the address.
#  - relay mode (config/smb-wan/wg.conf present): a WireGuard tunnel to a relay server with a public address,
#    which forwards its port 445 here. Samba answers only on the tunnel; nothing is opened on the home router.
#  - direct mode: Samba on port 4445 of the container, published by Docker, for a router port forward.
# The container restarts by itself when this script or the relay settings change.
set -u
PORT=4445
SELF=$(md5sum /smb/entry.sh | cut -c1-32)
WG=$(md5sum /smb/wg.conf 2>/dev/null | cut -c1-32)
command -v smbd >/dev/null || apk add --no-cache samba-server samba-common-tools >/dev/null || { sleep 30; exit 1; }
if [ -s /smb/wg.conf ]; then
  command -v wg >/dev/null && [ -x /sbin/ip ] && /sbin/ip -V 2>&1 | grep -q iproute2 || apk add --no-cache wireguard-tools-wg iproute2 >/dev/null || { sleep 30; exit 1; }
  ADDR=; EP=; read -r ADDR EP < /smb/relay || true
  case "$ADDR" in 10.*) ;; *) ADDR=10.66.0.2;; esac
  ip link del wg0 2>/dev/null
  GW=$(ip route show default | awk '{print $3; exit}')
  # kernel WireGuard (the kernel loads its module on demand); the container only has NET_ADMIN in its own network
  ip link add wg0 type wireguard || { echo "[smb-wan] WireGuard is not available in this NAS kernel" >&2; printf '{"smbd":false,"wg":"unavailable","t":%s}\n' "$(date +%s)" > /status/status.json; sleep 60; exit 1; }
  wg setconf wg0 /smb/wg.conf
  ip addr add "$ADDR/32" dev wg0
  ip link set wg0 mtu 1420 up
  [ -n "$GW" ] && [ -n "$EP" ] && ip route replace "$EP/32" via "$GW" dev eth0
  # replies to SMB clients go back through the relay (two halves, so the container's own default route stays)
  ip route replace 0.0.0.0/1 dev wg0; ip route replace 128.0.0.0/1 dev wg0
fi
mkdir -p /var/lib/samba/private /var/log/samba /run/samba /var/cache/samba /status
until [ -f /smb/owner ] && [ -f /smb/smb.conf ]; do sleep 3; done
read -r OUID OGID < /smb/owner
chown "$OUID:$OGID" /status 2>/dev/null || true   # Driveport collects the reports written here
PUID="${PUID:-$OUID}"; PGID="${PGID:-$OGID}"
GROUP=$(awk -F: -v g="$PGID" '$3==g{print $1; exit}' /etc/group)
[ -n "$GROUP" ] || { addgroup -g "$PGID" nasgroup; GROUP=nasgroup; }
[ "$GROUP" = nasgroup ] || sed -i "s/^$GROUP:/nasgroup:/" /etc/group
OLD=$(awk -F: -v u="$PUID" '$3==u{print $1; exit}' /etc/passwd)
if [ -z "$OLD" ]; then adduser -D -H -s /sbin/nologin -u "$PUID" -G nasgroup nasuser; elif [ "$OLD" != nasuser ]; then sed -i "s/^$OLD:/nasuser:/" /etc/passwd; fi

users() {
  [ -f /smb/users ] || return 0
  while read -r name uid; do
    case "$name" in ''|*[!a-z0-9._-]*) continue;; esac
    case "$uid" in ''|*[!0-9]*) continue;; esac
    id -u "$name" >/dev/null 2>&1 || adduser -D -H -s /sbin/nologin -u "$uid" "$name" >/dev/null 2>&1 || true
  done < /smb/users
}
conf() { sed "s/^  smb ports = .*/  smb ports = $PORT/" /smb/smb.conf > /run/samba/smb.conf; }
running() { pgrep -x smbd >/dev/null 2>&1; }
status() {
  up=false; running && up=true
  ips=$(ip -4 addr show 2>/dev/null | awk '/inet /{split($2,a,"/"); printf "%s ", a[1]}')
  hs=""; [ -n "$WG" ] && hs=$(wg show wg0 latest-handshakes 2>/dev/null | awk '{print $2; exit}')
  printf '{"smbd":%s,"port":%s,"ips":"%s","wg":"%s","t":%s}\n' "$up" "$PORT" "$ips" "${hs:-}" "$(date +%s)" > /status/.s && chmod 644 /status/.s && mv /status/.s /status/status.json
  if $up && smbstatus -b --json --configfile=/run/samba/smb.conf > /status/.j 2>/dev/null; then chmod 644 /status/.j; mv /status/.j /status/sessions.json; else echo '{}' > /status/sessions.json; fi
}
# reads Samba's log: each failed sign-in becomes "<time> <address>" in /status/fails
watch() {
  while IFS= read -r l; do
    case "$l" in
      *"status [NT_STATUS_OK]"*) ;;
      *"Auth: ["*"status [NT_STATUS_"*"remote host [ipv"*)
        r=${l#*remote host \[ipv}; r=${r#*:}; r=${r%%]*}; ip=${r%:*}
        case "$ip" in ''|*[!0-9a-fA-F:.]*) ;; *) echo "$(date +%s) $ip" >> /status/fails;; esac;;
    esac
  done
}
start() {
  users; conf
  ( smbd --foreground --no-process-group --debug-stdout --configfile=/run/samba/smb.conf < /dev/null 2>&1 | watch ) &
  sleep 1
}
stop() { pkill -x smbd 2>/dev/null; for i in 1 2 3 4 5; do running || break; sleep 1; done; pkill -9 -x smbd 2>/dev/null; }

last=$(cat /smb/stamp 2>/dev/null || echo 0); bans=$(md5sum /smb/bans 2>/dev/null | cut -c1-32)
while :; do
  [ "$(md5sum /smb/entry.sh 2>/dev/null | cut -c1-32)" = "$SELF" ] || { stop; exit 0; }
  [ "$(md5sum /smb/wg.conf 2>/dev/null | cut -c1-32)" = "$WG" ] || { stop; exit 0; }
  on=$(cat /smb/enabled 2>/dev/null || echo 0)
  if [ "$on" = 1 ]; then
    cur=$(cat /smb/stamp 2>/dev/null || echo 0); b=$(md5sum /smb/bans 2>/dev/null | cut -c1-32)
    if ! running; then start; last=$cur; bans=$b
    elif [ "$b" != "$bans" ]; then stop; start; last=$cur; bans=$b   # a new ban drops the connections already open
    elif [ "$cur" != "$last" ]; then last=$cur; users; conf; smbcontrol --configfile=/run/samba/smb.conf smbd reload-config >/dev/null 2>&1 || true
    fi
  elif running; then stop
  fi
  status; sleep 5
done
