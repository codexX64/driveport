# Driveport

Self-hosted access to your NAS: a web file manager plus a network drive (WebDAV) that mounts in Finder, File Explorer or any Linux file manager. It runs as one small Docker container next to your files, and can be published on your own domain through a Cloudflare Tunnel, with no port opened on your router.

Node.js, zero dependencies. Works on any NAS or server that runs Docker (UGREEN, Synology, QNAP, TrueNAS, a plain Linux box…).

## Features
- **Web interface**: browse, upload (files or whole folders, chunked, no size limit), preview, rename, move, copy, delete, trash with automatic purge.
- **One address for everything**: `https://your-domain` opens the web interface in a browser and is also the network drive (WebDAV) for Finder, File Explorer, Linux and WebDAV apps (`/dav/<drive name>` keeps working).
- **Users and devices**: create a user (login, password, folder, access) and connect as many devices as you like with it. An assistant shows exactly what to type on each kind of device and tells you when it is connected; each user card shows which devices are online. The same login signs in to the web interface on a phone, limited to the user's folder.
- **Passkeys**: sign in to the admin interface with Face ID, Touch ID or Windows Hello (WebAuthn), or with your password.
- **Per-device access**: each device gets its own generated login and the most secure connection for its type (WebDAV over HTTPS, or SMB for the iPhone and iPad Files app, over Tailscale or from the Internet), a folder (the whole NAS or any subfolder), read-only or read-write, and optional blocked subfolders. Revoke one device without touching the others.
- **Folder restrictions**: read-only, hidden or read-write rules on any folder, enforced by the server.
- **Security**: scrypt password hashing, passkeys, optional TOTP two-factor authentication, rate limiting, HttpOnly/SameSite=Strict cookies, no access outside the shared volume (symlinks included), system folders (`docker`, `lost+found`, `@…`, dot folders) never exposed, read-only container without privileges running as the NAS user.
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

## Connections
When you add a device, you pick its type and Driveport turns on the most secure connection that works natively on it. You can change it later in **Access > ⋯ > Connections**, and turn options on or off in **Settings > Connections**.

| Device | Default connection |
|---|---|
| Mac, Windows, Linux | WebDAV over HTTPS (built into the system) |
| Android | WebDAV over HTTPS, in a file manager app |
| iPhone / iPad | SMB in the Files app when SMB is on (from the Internet or over Tailscale); otherwise the web interface in Safari |

### SMB over Tailscale (optional)
SMB is never exposed on your local network or the Internet: a Tailscale helper container joins your tailnet and a Samba container answers only on that interface. SMB3 only, signing required, one login per device. Both containers stay idle until you turn Tailscale on.

1. In **Settings > Connections**, turn on **Tailscale**, then click **Sign in to Tailscale** to link the NAS to your account (once). In the Tailscale admin console, turn off key expiry for this machine.
2. Turn on **SMB over Tailscale**.
3. On the phone, install Tailscale, then connect the Files app to `smb://driveport` (or the machine name you chose).

### SMB from the Internet (optional)
For the Files app on iPhone and iPad from anywhere, with nothing to install on the phone. A Samba container answers only while the switch is on: SMB3 with encryption required, one login per user, and any address that gets the password wrong 5 times in 15 minutes is banned for 24 hours (the list is in Settings, with an Unban button). Use long passwords and keep it off if you don't need it.

When you turn it on, Driveport adds the `smb-wan` service to its own compose file (the original is kept as `.before-smb`): redeploy the project once from your Docker app. Then pick one of two ways in:

- **Through a relay server, nothing opened at home** (recommended): a small server with a public IPv4 address (any cheap VPS) receives SMB on its port 445 and sends it to the NAS through a WireGuard tunnel that the NAS opens itself. On the server, run `sudo sh relay.sh`, enter the address and key it prints in **Settings > Connections > Relay server**, then run `sudo sh relay.sh <key of the NAS>` with the key Driveport shows. The iPhone connects to `smb://<server address>` (or a domain name pointing to it). The client address reaches the NAS unchanged, so bans keep working; the relay also limits new connections to 20 per minute per address.
- **Port forward**: forward TCP port 445 of your router to port 4445 of the NAS (Settings shows the exact addresses). Some providers share one IPv4 address between customers and don't give you port 445.

Then turn SMB on for the user (**Users > Access > Connections**), and on the iPhone: Files → ⋯ → **Connect to Server**.

SMB is offered only to devices limited to a specific folder with no blocked subfolders or restrictions inside it, since Samba cannot enforce Driveport's per-folder rules. Deletions over SMB are permanent (they skip the Driveport trash).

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

Each update is downloaded, its signature checked against the key of the installed version, then installed into `config/releases/<version>` and started. If it fails to start 3 times in a row, Driveport rolls back to the previous version. `boot.js`, `compose.yaml` and the `*-entry.sh` scripts are not updated this way: redeploy the project when they change.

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
- `compose.yaml`, `.env.example`, `smb-entry.sh`, `tailscale-entry.sh`: container setup (Driveport, optional Cloudflare Tunnel, Tailscale and SMB helpers).
- `app/smb-wan-entry.sh`, `app/compose.js`, `relay.sh`: SMB from the Internet (container script kept up to date by Driveport, compose update, relay server setup).
- `app/smb.js`: Samba configuration written for the optional SMB container.
- `app/passkey.js`: passkey (WebAuthn) registration and sign-in.
- `release.sh`, `bundle.sh`: publish a release, build a NAS upload bundle.
- `config/` (created on first start): state, sessions, activity log. Back it up.

## Limits
- Through Cloudflare's free plan, a single request is limited to 100 MB: copying a larger file to the mounted drive fails. Web uploads are chunked and have no limit.
- No zip download of a whole folder from the web interface yet.

## License
MIT
