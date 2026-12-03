#!/bin/bash
# Publishes a new Driveport version as a signed GitHub release.
#   ./release.sh                     -> next patch version (2.2.0 -> 2.2.1)
#   ./release.sh 2.3.0 "What's new"
# Needs git, the GitHub CLI (gh, signed in) and ssh-keygen.
set -euo pipefail
cd "$(dirname "$0")"
KEY="${DRIVEPORT_KEY:-$HOME/.ssh/driveport_release}"
command -v gh >/dev/null || { echo "Install the GitHub CLI first (https://cli.github.com), then run: gh auth login"; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "Sign in to the GitHub CLI: gh auth login"; exit 1; }

# dedicated signing key (created once, never leaves this machine)
if [ ! -f "$KEY" ]; then
  ssh-keygen -q -t ed25519 -N "" -C "driveport-release" -f "$KEY"
  echo "Signing key created: $KEY. Keep it safe and never share it."
fi
cp "$KEY.pub" app/release-key.pub

CUR=$(tr -d '[:space:]' < app/VERSION)
V="${1:-}"
if [ -z "$V" ]; then IFS=. read -r a b c <<<"$CUR"; V="$a.$b.$((c+1))"; fi
NOTES="${2:-Version $V}"
if git rev-parse "v$V" >/dev/null 2>&1; then echo "Version $V already exists."; exit 1; fi
echo "$V" > app/VERSION

mkdir -p dist
T="dist/driveport-app-$V.tar.gz"
rm -f "$T" "$T.sig"
COPYFILE_DISABLE=1 tar --exclude='.DS_Store' --exclude='._*' -czf "$T" -C app .
ssh-keygen -Y sign -f "$KEY" -n driveport-release "$T" >/dev/null 2>&1
ssh-keygen -Y check-novalidate -n driveport-release -s "$T.sig" < "$T" >/dev/null

git add app compose.yaml smb-entry.sh tailscale-entry.sh relay.sh README.md LICENSE release.sh bundle.sh .gitignore .env.example 2>/dev/null || true
git commit -qm "Driveport $V" || true
git tag "v$V"
git push -q origin HEAD --tags
gh release create "v$V" "$T" "$T.sig" --title "Driveport $V" --notes "$NOTES"
echo "Driveport $V published. Installs pick it up within 6 hours (or right away with Settings > Updates > Check)."
