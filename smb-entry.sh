#!/bin/sh
# Driveport SMB server (optional, "tailscale" profile). Serves the Samba config written by Driveport in config/smb,
# only on the Tailscale interface. Reloads by itself when Driveport changes the config.
set -eu
IFACE="${SMB_IFACE:-tailscale0}"
apk add --no-cache samba-server samba-common-tools >/dev/null
mkdir -p /status
until [ -f /smb/smb.conf ] && [ -f /smb/owner ]; do sleep 3; done
read -r OUID OGID < /smb/owner
PUID="${PUID:-$OUID}"; PGID="${PGID:-$OGID}"
GROUP=$(awk -F: -v g="$PGID" '$3==g{print $1; exit}' /etc/group)
[ -n "$GROUP" ] || { addgroup -g "$PGID" nasgroup; GROUP=nasgroup; }
[ "$GROUP" = nasgroup ] || sed -i "s/^$GROUP:/nasgroup:/" /etc/group
OLD=$(awk -F: -v u="$PUID" '$3==u{print $1; exit}' /etc/passwd)
if [ -z "$OLD" ]; then adduser -D -H -s /sbin/nologin -u "$PUID" -G nasgroup nasuser; elif [ "$OLD" != nasuser ]; then sed -i "s/^$OLD:/nasuser:/" /etc/passwd; fi
mkdir -p /var/lib/samba/private /var/log/samba /run/samba /var/cache/samba /status

status() {
  ip=$(ip -4 -o addr show "$IFACE" 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -1)
  up=false; pgrep -x smbd >/dev/null 2>&1 && up=true
  printf '{"smbd":%s,"ip":"%s","t":%s}\n' "$up" "${ip:-}" "$(date +%s)" > /status/.s && chmod 644 /status/.s && mv /status/.s /status/status.json
  if $up && smbstatus -b --json --configfile=/run/samba/smb.conf > /status/.j 2>/dev/null; then chmod 644 /status/.j; mv /status/.j /status/sessions.json; fi
}
users() {
  [ -f /smb/users ] || return 0
  while read -r name uid; do
    case "$name" in ''|*[!a-z0-9-]*) continue;; esac
    id -u "$name" >/dev/null 2>&1 || adduser -D -H -s /sbin/nologin -u "$uid" "$name" >/dev/null 2>&1 || true
  done < /smb/users
}

# wait for the Tailscale interface: SMB is never offered anywhere else
until ip -4 -o addr show "$IFACE" 2>/dev/null | grep -q inet; do status; sleep 3; done
users
sed "s/^  interfaces = .*/  interfaces = $IFACE/" /smb/smb.conf > /run/samba/smb.conf
smbd --foreground --no-process-group --debug-stdout --configfile=/run/samba/smb.conf < /dev/null &
PID=$!
last=$(cat /smb/stamp 2>/dev/null || echo 0)
while kill -0 "$PID" 2>/dev/null; do
  cur=$(cat /smb/stamp 2>/dev/null || echo 0)
  if [ "$cur" != "$last" ]; then
    last=$cur; users
    sed "s/^  interfaces = .*/  interfaces = $IFACE/" /smb/smb.conf > /run/samba/smb.conf
    smbcontrol --configfile=/run/samba/smb.conf smbd reload-config >/dev/null 2>&1 || true
  fi
  status; sleep 5
done
