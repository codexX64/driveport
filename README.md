# Driveport

Self-hosted access to your NAS: a web file manager plus a network drive (WebDAV) that mounts in Finder, File Explorer or any Linux file manager. It runs as one small Docker container next to your files, and can be published on your own domain through a Cloudflare Tunnel, with no port opened on your router.

Node.js, zero dependencies. Works on any NAS or server that runs Docker (UGREEN, Synology, QNAP, TrueNAS, a plain Linux box…).

## Features
- **Web interface**: browse, upload (files or whole folders, chunked, no size limit), preview, rename, move, copy, delete, trash with automatic purge.
- **Network drive**: WebDAV at `/dav/<drive name>`, mountable on macOS, Windows and Linux.
- **Per-device access**: each device gets its own generated login, a folder (the whole NAS or any subfolder), read-only or read-write, and optional blocked subfolders. Revoke one device without touching the others.
- **Folder restrictions**: read-only, hidden or read-write rules on any folder, enforced by the server.
- **Security**: scrypt password hashing, optional TOTP two-factor authentication, rate limiting, HttpOnly/SameSite=Strict cookies, no access outside the shared volume (symlinks included), system folders (`docker`, `lost+found`, `@…`, dot folders) never exposed, read-only container without privileges running as the NAS user.
- **Signed updates**: one-click updates from GitHub releases, verified with an ed25519 signature, with automatic rollback if a version fails to start.

## Install

### With Docker Compose
```bash
git clone https://github.com/<owner>/driveport.git && cd driveport
cp .env.example .env      # optional: adjust NAS_PATH, LOCAL_PORT, TZ…
docker compose up -d
```
Open `http://<nas-ip>:8080` from your local network, create the admin account, then add your devices in the **Access** tab.

### From a NAS web interface (no terminal)
1. On a computer, run `./bundle.sh`: it builds `dist/driveport-nas.zip`.
2. In your NAS file manager, upload the zip to the folder that holds your Docker projects (often `docker`) and extract it.
3. In your NAS Docker app, create a Compose project from the `driveport` folder and deploy it.

Driveport starts as root only long enough to find the owner of the NAS files, hands its `config/` folder to that user, then drops root and every capability.

### Setup over the Internet
From the local network, setup needs nothing else. If the first visit comes from the Internet, Driveport asks for the setup code written to `config/SETUP-CODE.txt`; the code disappears once the account exists.

## Remote access with a Cloudflare Tunnel
1. In Cloudflare Zero Trust, create a tunnel and copy its token.
2. Add a public hostname (for example `files.example.com`) pointing to `http://driveport:8080`.
3. In `.env`, set `TUNNEL_TOKEN=<token>` and `COMPOSE_PROFILES=tunnel`, then `docker compose up -d`.

## Mounting the drive
When you add a device, Driveport shows its address, login and password, with the steps for each system.
- **macOS**: Finder > Go > Connect to Server, then paste the address.
- **Windows**: HTTPS is required (use your domain). Raise the WebClient 50 MB file limit once, then map the drive (both commands are shown in the interface).
- **Linux**: any WebDAV client (`davfs2`, GNOME Files, Dolphin…).

## Updates
Driveport checks the GitHub repository set in **Settings > Updates** (or `UPDATE_REPO` in `.env`) every 6 hours. A banner offers new versions; **Install automatically** is off by default.

Each update is downloaded, its signature checked against the key of the installed version, then installed into `config/releases/<version>` and started. If it fails to start 3 times in a row, Driveport rolls back to the previous version. `boot.js` and `compose.yaml` are not updated this way.

A private repository needs a fine-grained token limited to it, with **Contents: read-only**.

### Publishing your own releases (fork)
```bash
./release.sh                          # next patch version
./release.sh 2.3.0 "Release notes"    # specific version
```
The script creates a dedicated signing key on first use (`~/.ssh/driveport_release`), signs the archive, commits, tags and publishes the GitHub release. Installs only accept releases signed with the key they already have: keep this key safe.

## Files
- `app/server.js`: web interface API, WebDAV, accounts, devices, permissions, trash, activity log.
- `app/public/index.html`: the whole interface, in one file.
- `app/boot.js`: launcher, starts the installed update or rolls back.
- `app/updater.js`: signed updates from GitHub releases.
- `app/release-key.pub`: public key that signs the releases.
- `compose.yaml`, `.env.example`: container setup.
- `release.sh`, `bundle.sh`: publish a release, build a NAS upload bundle.
- `config/` (created on first start): state, sessions, activity log. Back it up.

## Limits
- Through Cloudflare's free plan, a single request is limited to 100 MB: copying a larger file to the mounted drive fails. Web uploads are chunked and have no limit.
- No zip download of a whole folder from the web interface yet.

## License
MIT
