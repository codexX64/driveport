#!/bin/sh
# Driveport Tailscale helper. Idle until Tailscale is turned on in Driveport (Settings > Connections):
# then it joins your tailnet and shows a sign-in link in Driveport. Nothing is exposed until you sign in.
set -u
SOCK=/var/run/tailscale/tailscaled.sock
CTL=/control/tailscale.json
OUT=/status/tailscale.json
mkdir -p /var/run/tailscale /var/lib/tailscale /status
tailscaled --state=/var/lib/tailscale/tailscaled.state --statedir=/var/lib/tailscale --socket="$SOCK" --tun=tailscale0 >/dev/null 2>&1 &
TD=$!
ts() { tailscale --socket="$SOCK" "$@"; }
val() { sed -n "s/.*\"$1\": *\"\{0,1\}\([A-Za-z0-9.-]*\)\"\{0,1\}.*/\1/p" "$2" 2>/dev/null | head -1; }
put() { printf '{"state":"%s","ip":"%s","url":"%s","host":"%s","t":%s}\n' "$1" "$2" "$3" "$4" "$(date +%s)" > "$OUT.tmp" && chmod 644 "$OUT.tmp" && mv "$OUT.tmp" "$OUT"; }
UP=""; LASTOUT=""; LASTHOST=""
sleep 2
while kill -0 "$TD" 2>/dev/null; do
  want=$(val enabled "$CTL"); host=$(val host "$CTL"); out=$(val logout "$CTL")
  [ -n "$host" ] || host=driveport
  js=$(ts status --json 2>/dev/null)
  state=$(printf '%s' "$js" | grep -o '"BackendState": *"[A-Za-z]*"' | head -1 | sed 's/.*"\([A-Za-z]*\)"$/\1/')
  url=$(printf '%s' "$js" | grep -o '"AuthURL": *"[^"]*"' | head -1 | sed 's/.*"\(https[^"]*\)"$/\1/')
  case "$url" in https://login.tailscale.com/*) ;; *) url="";; esac
  # unlink this NAS from the tailnet when asked
  if [ -n "$out" ] && [ "$out" != "$LASTOUT" ]; then
    [ -z "$LASTOUT" ] || ts logout >/dev/null 2>&1 || true
    LASTOUT="$out"
  fi
  if [ "$want" = "true" ]; then
    if [ "$state" = "Running" ]; then
      if [ "$host" != "$LASTHOST" ]; then ts set --hostname="$host" >/dev/null 2>&1 && LASTHOST="$host"; fi
      put Running "$(ts ip -4 2>/dev/null | head -1)" "" "$host"
    else
      if [ -z "$UP" ] || ! kill -0 "$UP" 2>/dev/null; then
        ts up --hostname="$host" --accept-dns=false --accept-routes=false --reset --timeout=0 >/tmp/up.log 2>&1 &
        UP=$!
      fi
      [ -n "$url" ] || url=$(grep -o 'https://login.tailscale.com/[^ ]*' /tmp/up.log 2>/dev/null | head -1)
      if [ -n "$url" ]; then put NeedsLogin "" "$url" "$host"; else put Starting "" "" "$host"; fi
    fi
  else
    if [ -n "$UP" ]; then kill "$UP" 2>/dev/null; UP=""; fi
    [ "$state" = "Running" ] && ts down >/dev/null 2>&1
    put Off "" "" "$host"
  fi
  sleep 3
done
