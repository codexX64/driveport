'use strict';
// Driveport launcher: starts the version installed by an update (in /config/releases),
// or the bundled version. If a new version crashes on startup 3 times, roll back to the previous one.
const fs = require('fs');
const path = require('path');
const CONF = path.resolve(process.env.CONFIG_DIR || '/config');

// Started as root (e.g. installed from a NAS Docker app, without .env): guess the user
// that owns the NAS files, give it /config, then drop root for good.
if (process.getuid && process.getuid() === 0) {
  let uid = +process.env.PUID || 0, gid = +process.env.PGID || 0;
  if (!uid) {
    const NAS = path.resolve(process.env.NAS_DIR || '/nas'), seen = {};
    const look = (d, depth) => {
      let list = []; try { list = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
      for (const e of list.slice(0, 200)) {
        if (e.name.startsWith('.') || e.name.startsWith('@')) continue;
        const f = path.join(d, e.name);
        try { const s = fs.lstatSync(f); if (s.uid >= 1000 && s.uid < 60000) { const k = s.uid + ':' + s.gid; seen[k] = (seen[k] || 0) + 1; } } catch { }
        if (depth < 2 && e.isDirectory()) look(f, depth + 1);
      }
    };
    look(NAS, 0);
    const best = Object.entries(seen).sort((a, b) => b[1] - a[1])[0];
    [uid, gid] = best ? best[0].split(':').map(Number) : [1000, 100];
  }
  if (!gid) gid = 100;
  const own = d => { try { fs.lchownSync(d, uid, gid); } catch { } try { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const f = path.join(d, e.name); e.isDirectory() && !e.isSymbolicLink() ? own(f) : (() => { try { fs.lchownSync(f, uid, gid); } catch { } })(); } } catch { } };
  try { fs.mkdirSync(CONF, { recursive: true }); } catch { }
  // folders shared with the helper containers: created here so they belong to the NAS user, not to Docker's root
  for (const d of ['smb', 'smb-status', 'smb-wan', 'smb-wan-status', 'tailscale-control', 'tailscale-status']) { try { fs.mkdirSync(path.join(CONF, d), { recursive: true }); } catch { } }
  own(CONF);
  try { process.setgroups([gid]); } catch { }
  process.setgid(gid); process.setuid(uid);
  console.log(`[driveport] running as ${uid}:${gid}`);
}
const REL = path.join(CONF, 'releases');
const ST = path.join(REL, 'state.json');
let st = {};
try { st = JSON.parse(fs.readFileSync(ST, 'utf8')); } catch { }
if (st.pending) {
  st.tries = (st.tries || 0) + 1;
  if (st.tries > 3) {
    console.error(`[driveport] version ${st.pending} fails to start: rolling back to ${st.previous || "the bundled version"}`);
    st.failed = st.pending; st.current = st.previous || null; st.previous = null; st.pending = null; st.tries = 0;
  }
  try { fs.writeFileSync(ST, JSON.stringify(st, null, 1)); } catch { }
}
let entry = path.join(__dirname, 'server.js');
if (st.current) {
  const e = path.join(REL, st.current, 'server.js');
  if (fs.existsSync(e)) entry = e;
}
process.env.DRIVEPORT_APP_DIR = path.dirname(entry);
process.env.DRIVEPORT_BASE_DIR = __dirname;
require(entry);
