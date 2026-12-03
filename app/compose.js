'use strict';
// Adds the "smb-wan" service to Driveport's own compose file, so turning on "SMB from the Internet" only needs
// one redeploy from the NAS Docker app (no file to edit by hand). Driveport finds its project folder through
// the NAS volume: the folder whose config/state.json is the very file mounted as /config/state.json.
// The original file is kept next to it as <name>.before-smb.
const fs = require('fs');
const path = require('path');

const NAMES = ['compose.yaml', 'compose.yml', 'docker-compose.yaml', 'docker-compose.yml'];
const SKIP = new Set(['proc', 'sys', 'dev', 'node_modules', '.git', 'lost+found', '#recycle', '@eaDir', '.Trash', 'Photos', 'Music', 'Movies']);

function findProject(NAS, CONF) {
  let me; try { me = fs.statSync(path.join(CONF, 'state.json')); } catch { return null; }
  const same = f => { try { const s = fs.statSync(f); return s.ino === me.ino && s.size === me.size && s.mtimeMs === me.mtimeMs; } catch { return false; } };
  let budget = 4000;
  const walk = (dir, depth) => {
    if (budget-- <= 0) return null;
    if (same(path.join(dir, 'config', 'state.json'))) { const f = NAMES.map(n => path.join(dir, n)).find(x => fs.existsSync(x)); if (f) return { dir, file: f }; }
    if (depth >= 4) return null;
    let list = []; try { list = fs.readdirSync(dir, { withFileTypes: true }); } catch { return null; }
    // the usual Docker project folders first
    list.sort((a, b) => (/docker/i.test(b.name) ? 1 : 0) - (/docker/i.test(a.name) ? 1 : 0));
    for (const e of list) {
      if (!e.isDirectory() || e.isSymbolicLink() || SKIP.has(e.name) || e.name === 'config' && depth > 0) continue;
      const r = walk(path.join(dir, e.name), depth + 1); if (r) return r;
    }
    return null;
  };
  return walk(NAS, 0);
}

// returns the new text, or null when the service is already there
function addSmbWan(text) {
  if (/^\s+smb-wan:\s*$/m.test(text)) return null;
  const lines = text.replace(/\r\n/g, '\n').split('\n');
  const si = lines.findIndex(l => /^services:\s*(#.*)?$/.test(l));
  if (si < 0) throw new Error('no "services:" section in the compose file');
  const svc = lines.slice(si + 1).find(l => /^\s+[\w.-]+:\s*(#.*)?$/.test(l));
  const ind = svc ? svc.match(/^(\s+)/)[1] : '  ';
  // same NAS folder as the driveport service
  const nasLine = lines.find(l => /:\/nas["']?\s*(#.*)?$/.test(l) && /^\s*-\s/.test(l));
  let host = '/volume1';
  if (nasLine) { const m = nasLine.match(/-\s*["']?(.+?):\/nas["']?\s*(#.*)?$/); if (m) host = m[1]; }
  if (/[\r\n"]/.test(host)) throw new Error('unexpected NAS path in the compose file');
  const I = n => ind.repeat(n);
  const block = [
    '',
    `${I(1)}# SMB from the Internet (added by Driveport): idle until turned on in Settings > Connections`,
    `${I(1)}smb-wan:`,
    `${I(2)}image: alpine:3.20`,
    `${I(2)}container_name: driveport-smb-wan`,
    `${I(2)}network_mode: host`,
    `${I(2)}restart: unless-stopped`,
    `${I(2)}command: ["sh", "-c", "until [ -f /smb/entry.sh ]; do sleep 3; done; exec sh /smb/entry.sh"]`,
    `${I(2)}environment:`,
    `${I(3)}SMB_PORT: "\${SMB_PORT:-4445}"`,
    `${I(2)}volumes:`,
    `${I(3)}- ./config/smb-wan:/smb:ro`,
    `${I(3)}- ./config/smb-wan-status:/status`,
    `${I(3)}- "${host}:/nas"`,
    `${I(2)}cap_drop: [ALL]`,
    `${I(2)}cap_add: [CHOWN, FOWNER, SETUID, SETGID, DAC_READ_SEARCH]`,
    `${I(2)}security_opt: ["no-new-privileges:true"]`,
  ];
  // insert at the end of the services section (before the next top-level key, if any)
  let end = lines.length;
  for (let i = si + 1; i < lines.length; i++) if (/^[^\s#][^:]*:/.test(lines[i])) { end = i; break; }
  while (end > si + 1 && lines[end - 1].trim() === '') end--;
  lines.splice(end, 0, ...block);
  return lines.join('\n').replace(/\n*$/, '\n');
}

function ensureSmbWan(NAS, CONF) {
  const p = findProject(NAS, CONF);
  if (!p) return { ok: false, why: 'Driveport could not find its compose file on the NAS volume' };
  const text = fs.readFileSync(p.file, 'utf8');
  const next = addSmbWan(text);
  if (next === null) return { ok: true, file: p.file, changed: false };
  const bak = p.file + '.before-smb';
  if (!fs.existsSync(bak)) fs.writeFileSync(bak, text);
  const st = fs.statSync(p.file), tmp = p.file + '.tmp-driveport';
  fs.writeFileSync(tmp, next, { mode: st.mode & 0o777 });
  fs.renameSync(tmp, p.file);
  return { ok: true, file: p.file, changed: true };
}

module.exports = { findProject, addSmbWan, ensureSmbWan };
