#!/bin/sh
# Driveport SMB from the Internet. Driveport copies this script to config/smb-wan/entry.sh and the "smb-wan"
# container runs it: Samba on its own port (SMB_PORT, 4445 by default), encryption required, only while the
# switch is on in Settings > Connections. Failed sign-ins are reported to Driveport, which bans the address.
# The container restarts by itself when a Driveport update ships a new version of this script.
set -u
PORT="${SMB_PORT:-4445}"
case "$PORT" in ''|*[!0-9]*) PORT=4445;; esac
SELF=$(md5sum /smb/entry.sh | cut -c1-32)
command -v smbd >/dev/null || apk add --no-cache samba-server samba-common-tools >/dev/null || { sleep 30; exit 1; }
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
  printf '{"smbd":%s,"port":%s,"ips":"%s","t":%s}\n' "$up" "$PORT" "$ips" "$(date +%s)" > /status/.s && chmod 644 /status/.s && mv /status/.s /status/status.json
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
