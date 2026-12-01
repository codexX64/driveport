#!/bin/bash
# Builds dist/driveport-nas.zip: a ready-to-upload folder for NAS web UIs (no terminal needed on the NAS).
#   ./bundle.sh                   -> updates from this repository's GitHub remote
#   UPDATE_TOKEN=github_pat_... ./bundle.sh   -> only needed if the repository is private
set -euo pipefail
cd "$(dirname "$0")"
REPO=$(git remote get-url origin 2>/dev/null | sed -E 's#^(https://github\.com/|git@github\.com:)##; s#\.git$##') || true
TOKEN="${UPDATE_TOKEN:-}"

rm -rf dist/nas && mkdir -p dist/nas/driveport
cp -R app smb-entry.sh tailscale-entry.sh .env.example dist/nas/driveport/
sed -e "s|\${UPDATE_REPO:-}|${REPO:-}|" -e "s|\${UPDATE_TOKEN:-}|$TOKEN|" compose.yaml > dist/nas/driveport/compose.yaml
rm -f dist/driveport-nas.zip
(cd dist/nas && COPYFILE_DISABLE=1 zip -qrX ../driveport-nas.zip driveport -x '*.DS_Store' '*/._*')
rm -rf dist/nas
echo "Ready: dist/driveport-nas.zip${TOKEN:+ (contains your token: do not share it)}"
