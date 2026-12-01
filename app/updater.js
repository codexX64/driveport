'use strict';
// Updates from GitHub releases, signed with an ed25519 SSH key (ssh-keygen -Y sign).
// The expected public key is the one shipped with the installed version (release-key.pub): a release
// published by anyone else, even with access to the repository, is rejected.
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const zlib = require('zlib');
const crypto = require('crypto');

const NAMESPACE = 'driveport-release';
const MAX_SIZE = 60 * 1024 * 1024;

function cmpVer(a, b) {
  const pa = String(a).replace(/^v/, '').split(/[.-]/).map(n => parseInt(n, 10) || 0);
  const pb = String(b).replace(/^v/, '').split(/[.-]/).map(n => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) { const d = (pa[i] || 0) - (pb[i] || 0); if (d) return d > 0 ? 1 : -1; }
  return 0;
}

// ---------- SSH signature (SSHSIG format) ----------
function readStr(buf, o) { const n = buf.readUInt32BE(o); return [buf.subarray(o + 4, o + 4 + n), o + 4 + n]; }
function sshStr(b) { const l = Buffer.alloc(4); l.writeUInt32BE(b.length); return Buffer.concat([l, b]); }
function parsePubKey(text) {
  const parts = String(text || '').trim().split(/\s+/);
  if (parts[0] !== 'ssh-ed25519' || !parts[1]) throw new Error('invalid signing key');
  return Buffer.from(parts[1], 'base64');
}
function verifySSHSig(data, sigText, pubText) {
  const pinned = parsePubKey(pubText);
  const m = /-----BEGIN SSH SIGNATURE-----([\s\S]+?)-----END SSH SIGNATURE-----/.exec(String(sigText));
  if (!m) throw new Error('unreadable signature');
  const blob = Buffer.from(m[1].replace(/\s+/g, ''), 'base64');
  if (blob.subarray(0, 6).toString() !== 'SSHSIG') throw new Error('unreadable signature');
  let o = 10; // magic + version
  let pub, ns, reserved, hashAlg, sig;
  [pub, o] = readStr(blob, o); [ns, o] = readStr(blob, o); [reserved, o] = readStr(blob, o); [hashAlg, o] = readStr(blob, o); [sig, o] = readStr(blob, o);
  if (!pub.equals(pinned)) throw new Error("signed with a different key than the installed version");
  if (ns.toString() !== NAMESPACE) throw new Error('signature made for another purpose');
  const h = hashAlg.toString();
  if (h !== 'sha512' && h !== 'sha256') throw new Error('unsupported signature algorithm');
  let so = 0, sigType, sigRaw;
  [sigType, so] = readStr(sig, so); [sigRaw, so] = readStr(sig, so);
  if (sigType.toString() !== 'ssh-ed25519') throw new Error('unsupported signature type');
  let po = 0, kt, raw;
  [kt, po] = readStr(pinned, po); [raw, po] = readStr(pinned, po);
  const key = crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: raw.toString('base64url') }, format: 'jwk' });
  const digest = crypto.createHash(h).update(data).digest();
  const signed = Buffer.concat([Buffer.from('SSHSIG'), sshStr(Buffer.from(NAMESPACE)), sshStr(reserved), sshStr(hashAlg), sshStr(digest)]);
  if (!crypto.verify(null, signed, key, sigRaw)) throw new Error('bad signature: archive modified or forged');
  return true;
}

// ---------- tar.gz extraction (files and folders only) ----------
async function extractTarGz(buf, dest) {
  const tar = zlib.gunzipSync(buf, { maxOutputLength: MAX_SIZE * 2 });
  let o = 0, longName = null, paxPath = null; const out = [];
  while (o + 512 <= tar.length) {
    const h = tar.subarray(o, o + 512);
    if (h.every(b => b === 0)) break;
    const field = (s, l) => h.subarray(s, s + l).toString('utf8').replace(/\0[\s\S]*$/, '');
    let name = field(0, 100);
    const prefix = field(345, 155);
    if (prefix) name = prefix + '/' + name;
    const size = parseInt(field(124, 12).trim() || '0', 8);
    const type = String.fromCharCode(h[156] || 48);
    const body = tar.subarray(o + 512, o + 512 + size);
    o += 512 + Math.ceil(size / 512) * 512;
    if (type === 'x') { const mm = /\d+ path=([^\n]+)\n/.exec(body.toString('utf8')); paxPath = mm ? mm[1] : null; continue; }
    if (type === 'L') { longName = body.toString('utf8').replace(/\0+$/, ''); continue; }
    if (type === 'g') continue;
    if (paxPath) { name = paxPath; paxPath = null; }
    if (longName) { name = longName; longName = null; }
    name = name.replace(/^\.\/+/, '');
    if (!name || name === '.') continue;
    const segs = name.split('/').filter(Boolean);
    if (segs.some(s => s === '..') || path.isAbsolute(name) || segs.some(s => s.startsWith('._') || s === '.DS_Store')) continue;
    const target = path.join(dest, ...segs);
    if (!target.startsWith(dest + path.sep)) continue;
    if (type === '5') { await fsp.mkdir(target, { recursive: true }); continue; }
    if (type !== '0' && type !== '\0') continue; // links and others: ignored
    await fsp.mkdir(path.dirname(target), { recursive: true });
    await fsp.writeFile(target, body, { mode: 0o644 });
    out.push(segs.join('/'));
  }
  return out;
}

module.exports = function createUpdater({ conf, appDir, version, act }) {
  const REL = path.join(conf, 'releases');
  const STATE = path.join(REL, 'state.json');
  const SETTINGS = path.join(conf, 'update.json');
  const U = {
    repo: (process.env.UPDATE_REPO || '').trim(),
    token: (process.env.UPDATE_TOKEN || '').trim(),
    api: (process.env.UPDATE_API || 'https://api.github.com').replace(/\/+$/, ''),
    latest: null, checked: 0, error: null, busy: false, step: null,
  };
  let settings = { auto: false, repo: '', token: '', key: '' };
  try { settings = Object.assign(settings, JSON.parse(fs.readFileSync(SETTINGS, 'utf8'))); } catch { }
  const saveSettings = () => fs.writeFileSync(SETTINGS, JSON.stringify(settings), { mode: 0o600 });
  // the NAS .env takes priority; otherwise the repository and token entered in Settings
  if (!U.repo) U.repo = settings.repo || '';
  if (!U.token) U.token = settings.token || '';
  const readState = () => { try { return JSON.parse(fs.readFileSync(STATE, 'utf8')); } catch { return {}; } };
  const writeState = s => { fs.mkdirSync(REL, { recursive: true }); fs.writeFileSync(STATE, JSON.stringify(s, null, 1)); };
  const pubKey = () => { try { return fs.readFileSync(path.join(appDir, 'release-key.pub'), 'utf8'); } catch { return settings.key || null; } };
  const headers = accept => {
    const h = { 'User-Agent': 'driveport/' + version, Accept: accept || 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
    if (U.token) h.Authorization = 'Bearer ' + U.token;
    return h;
  };

  async function check() {
    if (!U.repo) { U.error = null; return null; }
    try {
      const r = await fetch(`${U.api}/repos/${U.repo}/releases/latest`, { headers: headers(), signal: AbortSignal.timeout(15000) });
      if (r.status === 404) throw new Error(U.token ? 'repository or release not found: check the repository name and token' : "no release found (private repository? add a token)");
      if (r.status === 401 || r.status === 403) throw new Error('GitHub denied access: invalid or expired token');
      if (!r.ok) throw new Error('GitHub responded ' + r.status);
      const j = await r.json();
      const ver = String(j.tag_name || '').replace(/^v/, '');
      const tar = (j.assets || []).find(a => /^driveport-app-.+\.tar\.gz$/.test(a.name));
      const sig = tar && (j.assets || []).find(a => a.name === tar.name + '.sig');
      const failed = readState().failed === ver;
      U.latest = { version: ver, notes: String(j.body || '').slice(0, 4000), date: j.published_at, url: j.html_url, newer: cmpVer(ver, version) > 0, ok: !!(tar && sig), failed, tar, sig };
      U.checked = Date.now(); U.error = null;
      if (U.latest.newer && settings.auto && U.latest.ok && !failed && !U.busy) apply().catch(() => { });
      return U.latest;
    } catch (e) { U.error = e.name === 'TimeoutError' ? 'GitHub is not responding' : e.message; U.checked = Date.now(); return null; }
  }

  async function download(asset) {
    const r = await fetch(asset.url, { headers: headers('application/octet-stream'), redirect: 'follow', signal: AbortSignal.timeout(300000) });
    if (!r.ok) throw new Error(`download of ${asset.name} refused (${r.status})`);
    const b = Buffer.from(await r.arrayBuffer());
    if (b.length > MAX_SIZE) throw new Error('archive too large');
    return b;
  }

  async function apply() {
    if (U.busy) throw new Error('update already in progress');
    const L = U.latest;
    if (!L || !L.newer) throw new Error('no new version');
    if (!L.ok) throw new Error('the release does not contain the expected signed archive');
    let pk = pubKey(), firstKey = false;
    U.busy = true; U.error = null;
    const dir = path.join(REL, L.version), tmp = dir + '.tmp-' + process.pid;
    try {
      U.step = 'Downloading';
      const [tarBuf, sigBuf] = await Promise.all([download(L.tar), download(L.sig)]);
      await fsp.rm(tmp, { recursive: true, force: true });
      await fsp.mkdir(tmp, { recursive: true });
      if (!pk) {
        // first update of an install without a key: adopt the key shipped in the release
        // (read over HTTPS from the configured repository), check it against the signature, then pin it.
        await extractTarGz(tarBuf, tmp);
        try { pk = await fsp.readFile(path.join(tmp, 'release-key.pub'), 'utf8'); } catch { throw new Error('the release does not contain a signing key (publish it with release.sh)'); }
        await fsp.rm(tmp, { recursive: true, force: true }); await fsp.mkdir(tmp, { recursive: true });
        firstKey = true;
      }
      U.step = 'Verifying signature';
      verifySSHSig(tarBuf, sigBuf.toString('utf8'), pk);
      U.step = 'Installing';
      const files = await extractTarGz(tarBuf, tmp);
      if (!files.includes('server.js') || !files.includes('public/index.html')) throw new Error('incomplete archive');
      const v = (await fsp.readFile(path.join(tmp, 'VERSION'), 'utf8')).trim();
      if (v !== L.version) throw new Error(`the archive says version ${v} instead of ${L.version}`);
      await fsp.rm(dir, { recursive: true, force: true });
      await fsp.rename(tmp, dir);
      if (firstKey) { settings.key = pk.trim(); saveSettings(); }
      const st = readState();
      writeState({ current: L.version, previous: st.current || null, pending: L.version, tries: 0, installedAt: Date.now() });
      act && act('web', 'update', `${version} → ${L.version}`);
      U.step = 'Restarting';
      setTimeout(() => process.exit(0), 800); // Docker restarts the container on the new version
      return { ok: true, version: L.version };
    } catch (e) {
      U.busy = false; U.step = null; U.error = e.message;
      await fsp.rm(tmp, { recursive: true, force: true }).catch(() => { });
      act && act('web', 'update', `${version} → ${L.version}`, 0, false, e.message);
      throw e;
    }
  }

  // the newly installed version has run for 60 s: confirm it and clean up
  function confirmHealthy() {
    setTimeout(async () => {
      const st = readState();
      if (st.current === version) {
        if (st.pending === st.current) { st.pending = null; st.tries = 0; writeState(st); }
        try { for (const d of await fsp.readdir(REL)) { if (d !== 'state.json' && d !== st.current && d !== st.previous) await fsp.rm(path.join(REL, d), { recursive: true, force: true }); } } catch { }
      }
    }, 60000).unref();
  }

  function status() {
    const st = readState();
    const L = U.latest && { version: U.latest.version, notes: U.latest.notes, date: U.latest.date, url: U.latest.url, newer: U.latest.newer, ok: U.latest.ok, failed: U.latest.failed };
    return { current: version, repo: U.repo || null, repoFromEnv: !!process.env.UPDATE_REPO, hasToken: !!U.token, signed: !!pubKey(), latest: L, checked: U.checked, problem: U.error, busy: U.busy, step: U.step, auto: settings.auto, rolledBack: st.failed || null };
  }
  function setAuto(v) { settings.auto = !!v; saveSettings(); }
  async function configure({ repo, token }) {
    if (process.env.UPDATE_REPO) throw new Error('the repository is set in the NAS .env file');
    repo = String(repo || '').trim().replace(/^https?:\/\/github\.com\//, '').replace(/\.git$|\/+$/g, '');
    if (repo && !/^[\w.-]+\/[\w.-]+$/.test(repo)) throw new Error('repository expected as owner/driveport');
    settings.repo = repo; U.repo = repo;
    if (token !== undefined && token !== null && String(token).trim() !== '') { settings.token = String(token).trim(); U.token = settings.token; }
    if (!repo) { settings.token = ''; U.token = ''; U.latest = null; }
    saveSettings();
    return repo ? check() : null;
  }

  confirmHealthy();
  setTimeout(check, 10000).unref();
  setInterval(check, 6 * 3600e3).unref();
  return { check, apply, status, setAuto, configure, _verify: verifySSHSig, _extract: extractTarGz, _cmp: cmpVer };
};
