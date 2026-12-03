'use strict';
// Driveport server: NAS access from the browser and as a WebDAV drive. Node.js, zero dependencies.
const http = require('http');
const fs = require('fs');
const fsp = fs.promises;
const path = require('path');
const crypto = require('crypto');
const { pipeline } = require('stream/promises');
const SMB = require('./smb');
const COMPOSE = require('./compose');
const PK = require('./passkey');
const PKS = PK.makeStore();

const APP_DIR = process.env.DRIVEPORT_APP_DIR || __dirname;
const VERSION = (() => { try { return fs.readFileSync(path.join(APP_DIR, 'VERSION'), 'utf8').trim(); } catch { return '2.1.0'; } })();
const PORT = +process.env.PORT || 8080;
const NAS = path.resolve(process.env.NAS_DIR || '/nas');
const CONF = path.resolve(process.env.CONFIG_DIR || '/config');
const PUBLIC = path.join(APP_DIR, 'public');
const INTERNAL = '.driveport';            // prefix of internal files (hidden everywhere)
const TRASH = '.driveport-trash';
const SESSION_DAYS = 30;

fs.mkdirSync(CONF, { recursive: true, mode: 0o700 });

// ---------------------------------------------------------------- persistent state
const STATE_FILE = path.join(CONF, 'state.json');
const SESS_FILE = path.join(CONF, 'sessions.json');
const TRASH_FILE = path.join(CONF, 'trash.json');
let S = { owner: null, root: null, volume: 'NAS', devices: [], rules: [], settings: { trash: true, trashDays: 30 } };
let SESS = {};
let TRASHIDX = [];
const readJSON = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
Object.assign(S, readJSON(STATE_FILE, {}));
S.settings = Object.assign({ trash: true, trashDays: 30, tailscale: { enabled: false, host: 'driveport' }, smb: true }, S.settings || {});
S.settings.smbWan = Object.assign({ enabled: false, host: '', port: 445 }, S.settings.smbWan || {});
SESS = readJSON(SESS_FILE, {});
TRASHIDX = readJSON(TRASH_FILE, []);
function writeAtomic(file, data) {
  const tmp = file + '.' + process.pid + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 1), { mode: 0o600 });
  fs.renameSync(tmp, file);
}
let SMB_READY = false;
const smbHelpers = () => ({ within, normRel, isInternal });
const writeSmb = () => { if (!SMB_READY) return; try { SMB.writeSmb(S, CONF, smbHelpers()); SMB.writeTailscale(S, CONF); } catch (e) { console.error('[driveport] smb config:', e.message); } };
const save = () => { writeAtomic(STATE_FILE, S); writeSmb(); };
const saveSess = () => writeAtomic(SESS_FILE, SESS);
const saveTrash = () => writeAtomic(TRASH_FILE, TRASHIDX);
// root = the whole NAS volume, always; each device then gets its own folder
if (S.root !== '/') {
  const old = S.root;
  if (old) {
    for (const d of S.devices) d.base = path.posix.join(old, d.base || '/');
    for (const r of S.rules) r.path = path.posix.join(old, r.path);
    for (const t of TRASHIDX) if (!t.base) { t.base = t.root || '/'; t.rel = path.posix.join(t.base, t.rel); }
    saveTrash();
  }
  S.root = '/'; save();
}

// setup code (required when setup is done over the Internet rather than from the local network)
let SETUP_CODE = null;
if (!S.owner) {
  SETUP_CODE = crypto.randomInt(100000, 999999).toString();
  fs.writeFileSync(path.join(CONF, 'SETUP-CODE.txt'), SETUP_CODE + '\n', { mode: 0o600 });
  console.log(`[driveport] first start, setup code: ${SETUP_CODE}`);
}

// ---------------------------------------------------------------- helpers
const rid = (n = 16) => crypto.randomBytes(n).toString('hex');
const sha256 = s => crypto.createHash('sha256').update(s).digest('hex');
class HttpErr extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const E = (c, m) => new HttpErr(c, m);
function scryptP(pw, salt) {
  return new Promise((res, rej) => crypto.scrypt(pw, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 96 * 1024 * 1024 }, (e, k) => e ? rej(e) : res(k)));
}
async function hashPw(pw) { const salt = crypto.randomBytes(16); return 's2$' + salt.toString('base64') + '$' + (await scryptP(pw, salt)).toString('base64'); }
async function checkPw(pw, h) {
  if (!h || typeof pw !== 'string') return false;
  const [, s, k] = h.split('$');
  const d = await scryptP(pw, Buffer.from(s, 'base64'));
  const kb = Buffer.from(k, 'base64');
  return kb.length === d.length && crypto.timingSafeEqual(d, kb);
}
// TOTP (RFC 6238)
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function b32enc(buf) { let bits = 0, v = 0, o = ''; for (const b of buf) { v = (v << 8) | b; bits += 8; while (bits >= 5) { o += B32[(v >>> (bits - 5)) & 31]; bits -= 5; } v &= (1 << bits) - 1; } if (bits) o += B32[(v << (5 - bits)) & 31]; return o; }
function b32dec(s) { let bits = 0, v = 0; const out = []; for (const c of String(s).toUpperCase().replace(/[^A-Z2-7]/g, '')) { v = (v << 5) | B32.indexOf(c); bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } v &= (1 << bits) - 1; } return Buffer.from(out); }
function totpAt(secret, counter) { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(counter)); const h = crypto.createHmac('sha1', b32dec(secret)).update(b).digest(); const o = h[19] & 15; return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0'); }
function totpCheck(secret, code, lastCounter) {
  code = String(code || '').replace(/\D/g, '');
  const now = Math.floor(Date.now() / 30000);
  for (const d of [0, -1, 1]) { const c = now + d; if (c > (lastCounter || 0) && totpAt(secret, c) === code) return c; }
  return 0;
}
// rate limiting
const RL = new Map();
function rlCheck(key, max, ms) { const n = Date.now(); let e = RL.get(key); if (!e || n > e.reset) { e = { n: 0, reset: n + ms }; RL.set(key, e); } return e.n < max; }
function rlHit(key, ms) { const n = Date.now(); let e = RL.get(key); if (!e || n > e.reset) { e = { n: 0, reset: n + ms }; RL.set(key, e); } e.n++; }
setInterval(() => { const n = Date.now(); for (const [k, e] of RL) if (n > e.reset) RL.delete(k); }, 60000).unref();
const isPrivate = a => /^(::ffff:)?(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)|^::1$|^fc|^fd/.test(a || '');
function clientIP(req) {
  const ra = req.socket.remoteAddress || '';
  const cf = req.headers['cf-connecting-ip'];
  return (cf && isPrivate(ra)) ? String(cf) : ra.replace(/^::ffff:/, '');
}
const viaInternet = req => !!req.headers['cf-connecting-ip'] || !isPrivate(req.socket.remoteAddress);
const isHttps = req => req.headers['x-forwarded-proto'] === 'https' || /https/.test(req.headers['cf-visitor'] || '');
function cookies(req) { const o = {}; for (const p of (req.headers.cookie || '').split(';')) { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); } return o; }

// ---------------------------------------------------------------- activity log and stats
const ACT_FILE = path.join(CONF, 'activity.log');
let ACT = [];
try { ACT = fs.readFileSync(ACT_FILE, 'utf8').trim().split('\n').slice(-2000).map(l => JSON.parse(l)); } catch { }
function act(who, op, p, bytes = 0, ok = true, err) {
  const ev = { t: Date.now(), who, op, path: p, bytes, ok }; if (err) ev.err = String(err).slice(0, 200);
  ACT.push(ev); if (ACT.length > 2500) ACT = ACT.slice(-2000);
  fs.appendFile(ACT_FILE, JSON.stringify(ev) + '\n', { mode: 0o600 }, () => { });
}
const UPDATER = require('./updater')({ conf: CONF, appDir: APP_DIR, version: VERSION, act: (...a) => act(...a) });
setInterval(() => { try { if (fs.statSync(ACT_FILE).size > 10e6) { fs.renameSync(ACT_FILE, ACT_FILE + '.1'); } } catch { } }, 3600e3).unref();
const LIVE = new Map(); let liveSeq = 0;
const RATE = { up: new Array(60).fill(0), down: new Array(60).fill(0), cur: { up: 0, down: 0 }, totals: { up: 0, down: 0, day: new Date().toDateString() } };
setInterval(() => {
  RATE.up.push(RATE.cur.up); RATE.up.shift(); RATE.down.push(RATE.cur.down); RATE.down.shift(); RATE.cur = { up: 0, down: 0 };
  const d = new Date().toDateString(); if (d !== RATE.totals.day) RATE.totals = { up: 0, down: 0, day: d };
}, 1000).unref();
function track(op, who, p, size) {
  const t = { id: ++liveSeq, op, who, path: p, size: size || 0, done: 0, start: Date.now() };
  LIVE.set(t.id, t);
  return { add(n) { t.done += n; const k = op === 'upload' ? 'up' : 'down'; RATE.cur[k] += n; RATE.totals[k] += n; }, end() { LIVE.delete(t.id); return t; } };
}

// ---------------------------------------------------------------- paths
const rootDir = () => S.root ? path.join(NAS, S.root) : null;
function normRel(rel) {
  rel = '/' + String(rel || '').replace(/\\/g, '/');
  const n = path.posix.normalize(rel);
  if (n.split('/').includes('..')) throw E(400, 'invalid path');
  return n.length > 1 ? n.replace(/\/+$/, '') : '/';
}
// NAS system folders, never visible (docker holds container secrets, including Driveport's own)
const SYSTEM_TOP = new Set(['docker', 'lost+found']);
// hidden everywhere: NAS recycle bins and metadata (#recycle, @eaDir…), dot files and folders (.stfolder, .stignore…),
// except the system junk files that Mac and Windows clients write while copying, handled separately (isJunk)
const isInternal = rel => {
  const p = String(rel).split('/');
  if (p[1] && (SYSTEM_TOP.has(p[1].toLowerCase()) || /^[$]/.test(p[1]))) return true;
  if (p.some(s => s.startsWith(INTERNAL) || /^[#@]/.test(s))) return true;
  return p.some(s => s.startsWith('.') && s !== '.' && s !== '..') && !isJunk(rel);
};
async function absPath(rel, base = rootDir()) {
  if (!base) throw E(409, 'no root folder');
  rel = normRel(rel);
  if (isInternal(rel)) throw E(404, 'not found');
  const p = path.join(base, rel);
  const r = path.relative(base, p);
  if (r.startsWith('..') || path.isAbsolute(r)) throw E(403, 'outside the root folder');
  // a symbolic link must never lead outside the root
  const realBase = await fsp.realpath(base);
  let q = p;
  for (; ;) {
    try {
      const real = await fsp.realpath(q);
      const rr = path.relative(realBase, real);
      if (rr.startsWith('..') || path.isAbsolute(rr)) throw E(403, 'link outside the root folder');
      break;
    } catch (e) {
      if (e.code === 'ENOENT') { const up = path.dirname(q); if (up === q) break; q = up; continue; }
      throw e;
    }
  }
  return p;
}
const statOr = async p => { try { return await fsp.stat(p); } catch { return null; } };

// ---------------------------------------------------------------- permissions
const ACC = { none: 0, ro: 1, rw: 2 };
const accOf = s => s === 'rw' ? 2 : s === 'ro' ? 1 : 0;
const within = (rel, base) => base === '/' || rel === base || rel.startsWith(base + '/');
function access(dev, rel) {
  if (!dev) return 2; // owner's web session
  rel = normRel(rel);
  if (isInternal(rel)) return 0;
  const d = accOf(dev.access);
  if (!d) return 0;
  // device folder: the device only sees this folder (and the path down to it, read-only)
  const base = normRel(dev.base || '/');
  if (base !== '/' && !within(rel, base)) return within(base, rel) ? 1 : 0;
  let best = -1, bestLen = -1, bestSpec = false;
  for (const r of S.rules) {
    const spec = r.devices.includes(dev.id);
    if (!spec && !r.devices.includes('*')) continue;
    const rp = normRel(r.path);
    if (!within(rel, rp)) continue;
    const l = rp === '/' ? 0 : rp.length;
    if (l > bestLen || (l === bestLen && spec && !bestSpec)) { best = accOf(r.access); bestLen = l; bestSpec = spec; }
  }
  return best >= 0 ? Math.min(best, d) : d;
}
function subtreeRestricted(dev, rel) {
  if (!dev) return false;
  rel = normRel(rel);
  if (rel === '/') return true;
  return S.rules.some(r => (r.devices.includes('*') || r.devices.includes(dev.id)) && within(normRel(r.path), rel) && normRel(r.path) !== rel && accOf(r.access) < 2);
}

// ---------------------------------------------------------------- trash
async function toTrash(abs, rel, who) {
  // trash at the top of the shared folder (same volume: no copy)
  const segs = normRel(rel).split('/').filter(Boolean);
  const tbase = segs.length > 1 ? '/' + segs[0] : '/';
  const tdir = path.join(NAS, tbase, TRASH);
  await fsp.mkdir(tdir, { recursive: true });
  const id = Date.now().toString(36) + rid(3);
  const dest = path.join(tdir, id);
  const st = await fsp.stat(abs);
  try { await fsp.rename(abs, dest); }
  catch (e) { if (e.code !== 'EXDEV') throw e; await fsp.cp(abs, dest, { recursive: true }); await fsp.rm(abs, { recursive: true, force: true }); }
  TRASHIDX.push({ id, rel, name: path.basename(rel), dir: st.isDirectory(), size: st.isDirectory() ? 0 : st.size, t: Date.now(), who, base: tbase, root: '/' });
  saveTrash();
}
async function removePath(abs, rel, who) {
  if (S.settings.trash) return toTrash(abs, rel, who);
  await fsp.rm(abs, { recursive: true, force: true });
}
async function purgeTrash(all) {
  const limit = Date.now() - (S.settings.trashDays || 30) * 864e5;
  const keep = [];
  for (const t of TRASHIDX) {
    if (all || t.t < limit) { try { await fsp.rm(path.join(NAS, t.base || t.root || '/', TRASH, t.id), { recursive: true, force: true }); } catch { } }
    else keep.push(t);
  }
  TRASHIDX = keep; saveTrash();
}
setInterval(() => purgeTrash(false).catch(() => { }), 6 * 3600e3).unref();

// ---------------------------------------------------------------- responses
const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
};
function send(res, code, body, headers = {}) {
  const b = typeof body === 'string' || Buffer.isBuffer(body) ? body : JSON.stringify(body);
  res.writeHead(code, Object.assign({ 'Content-Type': typeof body === 'object' && !Buffer.isBuffer(body) ? 'application/json; charset=utf-8' : 'text/plain; charset=utf-8', 'Content-Length': Buffer.byteLength(b), 'Cache-Control': 'no-store' }, headers));
  res.end(b);
}
async function readBody(req, max = 1 << 20) {
  const chunks = []; let n = 0;
  for await (const c of req) { n += c.length; if (n > max) throw E(413, 'request too large'); chunks.push(c); }
  return Buffer.concat(chunks);
}
async function readJSONBody(req) { const b = await readBody(req); try { return b.length ? JSON.parse(b) : {}; } catch { throw E(400, 'invalid JSON'); } }
const MIME = { html: 'text/html', htm: 'text/html', txt: 'text/plain', md: 'text/markdown', css: 'text/css', js: 'text/javascript', json: 'application/json', pdf: 'application/pdf', png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', svg: 'image/svg+xml', heic: 'image/heic', mp4: 'video/mp4', mov: 'video/quicktime', mkv: 'video/x-matroska', webm: 'video/webm', mp3: 'audio/mpeg', m4a: 'audio/mp4', wav: 'audio/wav', flac: 'audio/flac', zip: 'application/zip', docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', xlsx: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', pptx: 'application/vnd.openxmlformats-officedocument.presentationml.presentation' };
const mimeOf = n => MIME[path.extname(n).slice(1).toLowerCase()] || 'application/octet-stream';

// send a file, with Range support
async function serveFile(req, res, abs, st, { inline = false, name, who, rel } = {}) {
  const size = st.size;
  const etag = `"${st.mtimeMs.toString(36)}-${size.toString(36)}"`;
  const h = { 'Accept-Ranges': 'bytes', 'Last-Modified': st.mtime.toUTCString(), 'ETag': etag, 'Content-Type': mimeOf(name || abs) };
  if (name) h['Content-Disposition'] = `${inline ? 'inline' : 'attachment'}; filename="${name.replace(/[^\x20-\x7e]|"/g, '_')}"; filename*=UTF-8''${encodeURIComponent(name)}`;
  if (inline) h['Content-Security-Policy'] = "default-src 'none'; img-src 'self'; media-src 'self'; style-src 'unsafe-inline'; sandbox";
  if (req.headers['if-none-match'] === etag) { res.writeHead(304, h); return res.end(); }
  let start = 0, end = size - 1, code = 200;
  const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
  if (m && (!req.headers['if-range'] || req.headers['if-range'] === etag)) {
    if (m[1] === '') { start = Math.max(0, size - (+m[2])); } else { start = +m[1]; if (m[2] !== '') end = Math.min(+m[2], size - 1); }
    if (start > end || start >= size) { res.writeHead(416, { 'Content-Range': `bytes */${size}` }); return res.end(); }
    code = 206; h['Content-Range'] = `bytes ${start}-${end}/${size}`;
  }
  h['Content-Length'] = size ? end - start + 1 : 0;
  res.writeHead(code, h);
  if (req.method === 'HEAD' || !size) return res.end();
  const tr = track('read', who, rel, end - start + 1);
  const rs = fs.createReadStream(abs, { start, end });
  rs.on('data', c => tr.add(c.length));
  try { await pipeline(rs, res); if (start === 0 && end === size - 1) act(who, 'read', rel, size); }
  catch { } finally { tr.end(); }
}

// ================================================================ WEB API
// ---------- passkeys: the site's own origin and RP ID
const rpOf = req => { const host = String(req.headers.host || '').toLowerCase(); const name = host.replace(/:\d+$/, ''); if (!/^[a-z0-9.-]+$/.test(name)) throw E(400, 'invalid host'); return { rpId: name, origin: `${isHttps(req) ? 'https' : 'http'}://${host}` }; };
const ownerSession = (req, res, ip, via) => {
  const tok = rid(32);
  SESS[sha256(tok)] = { exp: Date.now() + SESSION_DAYS * 864e5, created: Date.now(), ua: String(req.headers['user-agent'] || '').slice(0, 160), ip };
  saveSess(); setCookie(req, res, tok, SESSION_DAYS * 86400); act('web', via, ip, 0);
};
// ---------- devices seen for each user (one per client program), shown live in Users
const osFromUA = ua => /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? 'Android' : /Windows|Microsoft-WebDAV/i.test(ua) ? 'Windows' : /Macintosh|WebDAVFS|Mac OS X/.test(ua) ? 'Mac' : /Linux|davfs|gvfs|KIO|X11/i.test(ua) ? 'Linux' : /CFNetwork|Darwin/.test(ua) ? 'Apple device' : 'Device';
function trackClient(dev, req, kind) {
  const ua = String(req.headers['user-agent'] || '').slice(0, 200), now = Date.now();
  const id = sha256(kind + '|' + ua).slice(0, 12);
  dev.clients = dev.clients || [];
  let c = dev.clients.find(x => x.id === id);
  if (!c) { c = { id, kind, os: osFromUA(ua), first: now, last: 0 }; dev.clients.push(c); dev.clients.sort((a, b) => b.last - a.last); dev.clients.splice(20); act(dev.name, 'new device', `${c.os} (${kind === 'web' ? 'browser' : 'drive'})`, 0); saveSoon(); }
  if (now - c.last > 60e3) saveSoon();
  c.last = now; c.ip = clientIP(req);
}
const ONLINE_MS = 120e3;
// SMB sessions are not HTTP requests: the smb containers list them, one "Files app (SMB)" client per user
function trackSmb(dev, ip, via) {
  const now = Date.now(), id = sha256('smb|' + dev.id).slice(0, 12);
  dev.clients = dev.clients || [];
  let c = dev.clients.find(x => x.id === id);
  if (!c) { c = { id, kind: 'smb', os: 'Files app (SMB)', first: now, last: 0 }; dev.clients.push(c); dev.clients.sort((a, b) => b.last - a.last); dev.clients.splice(20); act(dev.name, 'new device', `SMB (${via})`, 0); saveSoon(); }
  if (now - c.last > 60e3) saveSoon();
  c.last = now; c.ip = ip; dev.lastSeen = now; dev.lastIp = ip;
}
setInterval(() => {
  try {
    for (const x of SMB.smbSessions(CONF)) { const d = S.devices.find(d => d.login === x.user); if (d) trackSmb(d, x.ip, x.via); }
    importRelay();
    const f = SMB.smbWanFails(S, CONF);
    for (const ip of f.banned) act('smb', 'address banned', `${ip} (5 failed SMB sign-ins)`, 0);
    if (f.changed) save();
  } catch (e) { console.error('[driveport] smb watch:', e.message); }
}, 5000).unref();
// relay server for SMB from the Internet: set in Settings, or dropped by the admin as config/smb-relay.json
// ({"endpoint":"203.0.113.7:51820","pub":"<relay WireGuard public key>"}), picked up and deleted within 5 s
function setRelay(r) {
  const w = S.settings.smbWan;
  if (!r) { delete w.relay; return; }
  if (!SMB.validEndpoint(r.endpoint)) throw E(400, 'relay address: IPv4:port, e.g. 203.0.113.7:51820');
  if (!SMB.validWgKey(r.pub)) throw E(400, 'relay key: the WireGuard public key of the relay (44 characters)');
  const keep = w.relay && w.relay.key ? { key: w.relay.key, pubSelf: w.relay.pubSelf } : SMB.wgKeys();
  w.relay = Object.assign(keep, { endpoint: r.endpoint, pub: r.pub, addr: /^10\.\d+\.\d+\.\d+$/.test(r.addr || '') ? r.addr : '10.66.0.2' });
}
function importRelay() {
  const f = path.join(CONF, 'smb-relay.json');
  let r; try { r = JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return; }
  try { fs.unlinkSync(f); } catch { }
  try { setRelay(r); save(); act('admin', 'SMB relay set', r.endpoint, 0); } catch (e) { console.error('[driveport] smb-relay.json:', e.message); }
}
// SMB from the Internet needs the smb-wan container: when it is missing, Driveport adds it to its own compose file
let COMPOSE_ST = null;
function ensureSmbWanService() {
  if (!SMB.smbWan(S) || SMB.smbWanStatus(CONF).present) return;
  try { COMPOSE_ST = COMPOSE.ensureSmbWan(NAS, CONF); if (COMPOSE_ST.changed) act('web', 'compose file updated', 'smb-wan service added', 0); }
  catch (e) { COMPOSE_ST = { ok: false, why: e.code === 'EACCES' || e.code === 'EPERM' ? 'Driveport is not allowed to edit its compose file' : e.message }; }
}
setTimeout(ensureSmbWanService, 20e3).unref();
// public address of the NAS (for the SMB-from-the-Internet instructions), cached 10 minutes
let PUB = { ip: '', t: 0 };
function publicIp() {
  if (Date.now() - PUB.t < 600e3) return Promise.resolve(PUB.ip);
  return new Promise(ok => {
    const r = require('https').get('https://1.1.1.1/cdn-cgi/trace', { timeout: 5000 }, res => {
      let t = ''; res.on('data', c => { t += c; if (t.length > 4096) res.destroy(); });
      res.on('end', () => { const m = /^ip=([0-9a-f:.]+)$/m.exec(t); PUB = { ip: m ? m[1] : '', t: Date.now() }; ok(PUB.ip); });
    });
    r.on('timeout', () => r.destroy()); r.on('error', () => { PUB = { ip: '', t: Date.now() - 540e3 }; ok(''); });
  });
}
const smbAddr = () => {
  const w = S.settings.smbWan;
  const rl = SMB.relayOf(S);
  if (SMB.smbWan(S) && rl) return `smb://${w.host || rl.endpoint.replace(/:\d+$/, '')}`;
  if (SMB.smbWan(S)) { const h = w.host || PUB.ip || 'your-public-ip'; return `smb://${h.includes(':') ? '[' + h + ']' : h}${+w.port && +w.port !== 445 ? ':' + w.port : ''}`; }
  return SMB.smbTs(S) ? `smb://${S.settings.tailscale.host || 'driveport'}` : '';
};
// a device's folder is its root: device paths <-> NAS paths
const devBaseOf = dev => normRel((dev && dev.base) || '/');
const devToNas = (dev, r) => { const b = devBaseOf(dev); r = normRel(r || '/'); return b === '/' ? r : (r === '/' ? b : b + r); };
const nasToDev = (dev, r) => { const b = devBaseOf(dev); return b === '/' ? r : (r === b ? '/' : r.startsWith(b + '/') ? r.slice(b.length) : '/'); };
// device web sessions: same folder and access as the device's drive login
const DEV_API = new Set(['/logout', '/me', '/list', '/mkdir', '/rename', '/move', '/delete']);
function sessDev(sess) {
  if (!sess || !sess.dev) return null;
  const d = S.devices.find(x => x.id === sess.dev);
  if (!d || d.access === 'blocked' || !protoOf(d).webdav) { delete SESS[sess.key]; saveSess(); throw E(401, 'not signed in'); }
  return d;
}
function session(req) {
  const tok = cookies(req).dp;
  if (!tok) return null;
  const k = sha256(tok);
  const s = SESS[k];
  if (!s || s.exp < Date.now()) return null;
  s.last = Date.now(); s.ip = clientIP(req);
  return Object.assign({ key: k }, s);
}
setInterval(() => { let ch = false; const n = Date.now(); for (const k in SESS) if (SESS[k].exp < n) { delete SESS[k]; ch = true; } if (ch) saveSess(); }, 3600e3).unref();
setInterval(() => saveSess(), 300e3).unref();

function setCookie(req, res, tok, maxAge) {
  res.setHeader('Set-Cookie', `dp=${tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${isHttps(req) ? '; Secure' : ''}`);
}
const protoOf = d => d.proto || { webdav: true, smb: false };
const pubDevice = d => { const el = SMB.smbEligible(S, d, smbHelpers()), now = Date.now(); const clients = (d.clients || []).map(c => ({ id: c.id, os: c.os, kind: c.kind, first: c.first, last: c.last, online: now - c.last < ONLINE_MS })); return { id: d.id, name: d.name, login: d.login, os: d.os || '', access: d.access, created: d.created, lastSeen: d.lastSeen || 0, lastIp: d.lastIp || '', base: d.base || '/', proto: protoOf(d), smbOk: el.ok, smbWhy: el.why || '', smbPw: !!d.nt, share: SMB.shareName(d.login), clients, online: clients.filter(c => c.online).length }; };
const OSES = ['ios', 'android', 'mac', 'windows', 'linux', 'autre'];
// most secure connection that works natively on each kind of device
const defaultProto = (os, d) => (os === 'ios' && SMB.smbOn(S) && SMB.smbEligible(S, d, smbHelpers()).ok) ? { webdav: true, smb: true } : { webdav: true, smb: false };
async function devBase(v) {
  const rp = normRel(v || '/');
  if (rp === '/') return '/';
  if (isInternal(rp)) throw E(400, 'invalid folder');
  const st = await statOr(await absPath(rp)); if (!st || !st.isDirectory()) throw E(400, 'this folder does not exist');
  return rp;
}
const slug = s => String(s).toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 24) || 'device';
function checkNewPw(p) { p = String(p); if (p.length < 12 || p.length > 128) throw E(400, 'password: 12 to 128 characters'); if (/^(.)\1+$/.test(p)) throw E(400, 'password too weak'); return p; }
function genPassword() { const a = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789'; let s = ''; for (let i = 0; i < 20; i++) { s += a[crypto.randomInt(a.length)]; if (i % 5 === 4 && i < 19) s += '-'; } return s; }
async function uniqueName(dir, name) {
  if (!await statOr(path.join(dir, name))) return name;
  const ext = path.extname(name), base = name.slice(0, name.length - ext.length);
  for (let i = 1; i < 1000; i++) { const n = `${base} (${i})${ext}`; if (!await statOr(path.join(dir, n))) return n; }
  throw E(409, 'too many duplicates');
}
const validName = n => typeof n === 'string' && n.length > 0 && n.length < 256 && !/[\/\\\0]/.test(n) && !/^[.#@]/.test(n);

async function api(req, res, url) {
  const p = url.pathname.slice(4); // after /api
  const ip = clientIP(req);
  if (req.method !== 'GET' && req.headers['x-dp'] !== '1') throw E(403, 'request refused');
  // ---------- unauthenticated
  if (p === '/status') {
    return send(res, 200, { version: VERSION, setup: !!S.owner, needSetupCode: !S.owner && viaInternet(req), user: session(req) ? S.owner.user : null, passkey: !!(S.owner && (S.owner.passkeys || []).length) });
  }
  if (p === '/passkey/login/begin' && req.method === 'POST') {
    if (!S.owner || !(S.owner.passkeys || []).length) throw E(404, 'no passkey');
    if (!rlCheck('login:' + ip, 8, 900e3)) throw E(429, 'too many attempts, try again in 15 minutes');
    return send(res, 200, PK.loginOptions(PKS, rpOf(req)));
  }
  if (p === '/passkey/login/finish' && req.method === 'POST') {
    if (!S.owner) throw E(409, 'not set up yet');
    if (!rlCheck('login:' + ip, 8, 900e3)) throw E(429, 'too many attempts, try again in 15 minutes');
    const b = await readJSONBody(req);
    try { PK.loginFinish(PKS, rpOf(req), b, S.owner.passkeys || []); }
    catch (e) { rlHit('login:' + ip, 900e3); act('web', 'passkey sign-in refused', ip, 0, false, e.message); throw E(401, 'passkey refused: ' + e.message); }
    save(); ownerSession(req, res, ip, 'passkey sign-in');
    return send(res, 200, { ok: true });
  }
  if (p === '/setup' && req.method === 'POST') {
    if (S.owner) throw E(409, 'already set up');
    const b = await readJSONBody(req);
    if (viaInternet(req) && String(b.code || '') !== SETUP_CODE) { rlHit('setup:' + ip, 900e3); throw E(403, 'wrong setup code'); }
    if (!/^[a-zA-Z0-9._-]{3,32}$/.test(b.user || '')) throw E(400, 'username: 3 to 32 characters (letters, digits, . _ -)');
    if (typeof b.pass !== 'string' || b.pass.length < 12) throw E(400, 'password: at least 12 characters');
    S.owner = { user: b.user, pw: await hashPw(b.pass), totp: null, totpLast: 0, created: Date.now() };
    save(); SETUP_CODE = null; try { fs.unlinkSync(path.join(CONF, 'SETUP-CODE.txt')); } catch { }
    const tok = rid(32); SESS[sha256(tok)] = { exp: Date.now() + SESSION_DAYS * 864e5, created: Date.now(), ua: String(req.headers['user-agent'] || '').slice(0, 160), ip };
    saveSess(); setCookie(req, res, tok, SESSION_DAYS * 86400);
    act('web', 'setup', '/', 0);
    return send(res, 200, { ok: true });
  }
  if (p === '/login' && req.method === 'POST') {
    if (!S.owner) throw E(409, 'not set up yet');
    if (!rlCheck('login:' + ip, 8, 900e3)) throw E(429, 'too many attempts, try again in 15 minutes');
    const b = await readJSONBody(req);
    const ok = b.user === S.owner.user && await checkPw(b.pass, S.owner.pw);
    if (!ok) {
      // a device login also opens the web interface, limited to that device's folder and access
      const d = S.devices.find(x => x.login === String(b.user || '').trim().toLowerCase());
      if (d && d.access !== 'blocked' && protoOf(d).webdav && typeof b.pass === 'string' && await checkPw(b.pass, d.pw)) {
        const tok = rid(32);
        SESS[sha256(tok)] = { exp: Date.now() + SESSION_DAYS * 864e5, created: Date.now(), ua: String(req.headers['user-agent'] || '').slice(0, 160), ip, dev: d.id };
        saveSess(); setCookie(req, res, tok, SESSION_DAYS * 86400);
        act(d.name, 'web sign-in', ip, 0); trackClient(d, req, 'web');
        return send(res, 200, { ok: true });
      }
      rlHit('login:' + ip, 900e3); act('web', 'sign-in refused', ip, 0, false); throw E(401, 'wrong username or password');
    }
    if (S.owner.totp) {
      if (!b.code) return send(res, 200, { needCode: true });
      const c = totpCheck(S.owner.totp, b.code, S.owner.totpLast);
      if (!c) { rlHit('login:' + ip, 900e3); throw E(401, 'wrong verification code'); }
      S.owner.totpLast = c; save();
    }
    const tok = rid(32);
    const days = b.remember === false ? 1 : SESSION_DAYS;
    SESS[sha256(tok)] = { exp: Date.now() + days * 864e5, created: Date.now(), ua: String(req.headers['user-agent'] || '').slice(0, 160), ip };
    saveSess(); setCookie(req, res, tok, days * 86400);
    act('web', 'sign-in', ip, 0);
    return send(res, 200, { ok: true });
  }
  // ---------- authenticated
  const sess = session(req);
  if (!sess) throw E(401, 'not signed in');
  const dev = sessDev(sess);
  if (dev && !DEV_API.has(p)) throw E(403, 'not available with a device login');
  if (dev) trackClient(dev, req, 'web');
  const who = dev ? dev.name : 'web';
  const need = (rel, lvl) => { if (!dev) return; const a = access(dev, rel); if (a < lvl) throw a === 0 ? E(404, 'not found') : E(403, 'this device has read-only access here'); };
  const b = req.method === 'POST' ? await readJSONBody(req) : null;
  const q = k => { const v = url.searchParams.get(k); return dev && k === 'path' && v != null ? devToNas(dev, v) : v; };
  if (dev && b) { if (b.path != null) b.path = devToNas(dev, b.path); if (b.to != null) b.to = devToNas(dev, b.to); if (Array.isArray(b.items)) b.items = b.items.map(x => devToNas(dev, x)); }
  switch (p) {
    case '/logout': delete SESS[sess.key]; saveSess(); setCookie(req, res, '', 0); return send(res, 200, { ok: true });
    case '/me': return send(res, 200, dev ? { user: dev.name, device: true, access: dev.access, base: '/', root: '/', rootName: devBaseOf(dev) === '/' ? S.volume : path.basename(devBaseOf(dev)), volume: S.volume, settings: { trash: S.settings.trash, trashDays: S.settings.trashDays }, version: VERSION } : meJSON(req, sess));
    case '/stats': {
      return send(res, 200, { up: RATE.up, down: RATE.down, totals: RATE.totals, live: [...LIVE.values()], disk: await diskInfo() });
    }
    // ----- NAS folders
    case '/nas': {
      const rel = normRel(q('path') || '/');
      const dir = await absPath(rel, NAS);
      const ents = await fsp.readdir(dir, { withFileTypes: true });
      const dirs = ents.filter(e => e.isDirectory() && !isInternal(path.posix.join(rel, e.name))).map(e => ({ name: e.name, path: path.posix.join(rel, e.name) })).sort((a, z) => a.name.localeCompare(z.name));
      return send(res, 200, { path: rel, dirs });
    }
    case '/root': throw E(410, 'the root is always the whole NAS');
    // ----- files
    case '/list': {
      const rel = normRel(q('path') || '/');
      if (isInternal(rel)) throw E(404, 'not found');
      need(rel, 1);
      const dir = await absPath(rel);
      const ents = await fsp.readdir(dir, { withFileTypes: true });
      const out = [];
      await Promise.all(ents.map(async e => {
        if (isInternal(path.posix.join(rel, e.name))) return;
        if (dev && access(dev, path.posix.join(rel, e.name)) === 0) return;
        try { const st = await fsp.stat(path.join(dir, e.name)); out.push({ name: e.name, dir: st.isDirectory(), size: st.isDirectory() ? 0 : st.size, mtime: st.mtimeMs }); } catch { }
      }));
      return send(res, 200, { path: dev ? nasToDev(dev, rel) : rel, items: out });
    }
    case '/mkdir': {
      const rel = normRel(b.path); const name = b.name;
      if (!validName(name)) throw E(400, 'invalid name');
      need(path.posix.join(rel, name), 2);
      const abs = path.join(await absPath(rel), name);
      if (await statOr(abs)) throw E(409, 'an item with this name already exists');
      try { await fsp.mkdir(abs); } catch (e) {
        if ((e.code === 'EACCES' || e.code === 'EPERM') && rel === '/') throw E(403, 'the top level holds the NAS shared folders: create a shared folder in your NAS settings, or open a folder and create it inside');
        throw e;
      }
      act(who, 'folder created', path.posix.join(rel, name));
      return send(res, 200, { ok: true });
    }
    case '/rename': {
      const rel = normRel(b.path); if (rel === '/') throw E(400, 'impossible');
      if (!validName(b.name)) throw E(400, 'invalid name');
      need(rel, 2); need(path.posix.join(path.posix.dirname(rel), b.name), 2);
      const abs = await absPath(rel); const dest = path.join(path.dirname(abs), b.name);
      if (await statOr(dest) && dest.toLowerCase() !== abs.toLowerCase()) throw E(409, 'an item with this name already exists');
      await fsp.rename(abs, dest); act(who, 'renamed', rel + ' → ' + b.name);
      return send(res, 200, { ok: true });
    }
    case '/move': {
      const to = normRel(b.to); const dirAbs = await absPath(to);
      const st = await statOr(dirAbs); if (!st || !st.isDirectory()) throw E(404, 'destination not found');
      let n = 0;
      for (const f of b.items || []) {
        const rel = normRel(f); if (rel === '/' || within(to, rel)) throw E(400, 'cannot move a folder into itself');
        need(rel, b.copy ? 1 : 2); need(path.posix.join(to, path.posix.basename(rel)), 2);
        const abs = await absPath(rel);
        const dest = path.join(dirAbs, await uniqueName(dirAbs, path.basename(abs)));
        if (b.copy) await fsp.cp(abs, dest, { recursive: true, errorOnExist: true, force: false });
        else { try { await fsp.rename(abs, dest); } catch (e) { if (e.code !== 'EXDEV') throw e; await fsp.cp(abs, dest, { recursive: true }); await fsp.rm(abs, { recursive: true }); } }
        act(who, b.copy ? 'copied' : 'moved', rel + ' → ' + to); n++;
      }
      return send(res, 200, { ok: true, n });
    }
    case '/delete': {
      for (const f of b.items || []) {
        const rel = normRel(f); if (rel === '/') throw E(400, 'impossible');
        need(rel, 2);
        const abs = await absPath(rel); const st = await statOr(abs); if (!st) continue;
        await removePath(abs, rel, who); act(who, S.settings.trash ? 'moved to trash' : 'deleted', rel, st.isDirectory() ? 0 : st.size);
      }
      return send(res, 200, { ok: true });
    }
    case '/trash': return send(res, 200, { items: TRASHIDX.slice().reverse(), days: S.settings.trashDays, enabled: S.settings.trash });
    case '/trash/restore': {
      const t = TRASHIDX.find(x => x.id === b.id); if (!t) throw E(404, 'not found');
      const parentRel = path.posix.dirname(t.rel);
      let parent = await absPath(parentRel); if (!await statOr(parent)) await fsp.mkdir(parent, { recursive: true });
      const dest = path.join(parent, await uniqueName(parent, t.name));
      await fsp.rename(path.join(NAS, t.base || t.root || '/', TRASH, t.id), dest);
      TRASHIDX = TRASHIDX.filter(x => x !== t); saveTrash(); act(who, 'restored', t.rel);
      return send(res, 200, { ok: true });
    }
    case '/trash/empty': await purgeTrash(true); act(who, 'trash emptied', '/'); return send(res, 200, { ok: true });
    // ----- devices (drive logins)
    case '/devices': return send(res, 200, { devices: S.devices.map(pubDevice), rules: S.rules });
    case '/devices/create': {
      const name = String(b.name || '').trim().slice(0, 40); if (!name) throw E(400, 'give this device a name');
      let login;
      if (b.login) {
        login = String(b.login).trim().toLowerCase();
        if (!/^[a-z0-9][a-z0-9._-]{2,31}$/.test(login)) throw E(400, 'login: 3 to 32 characters (letters, digits, . _ -)');
        if (S.devices.some(d => d.login === login)) throw E(409, 'this login is already used by another device');
      } else { let i = 2; login = slug(name); while (S.devices.some(d => d.login === login)) login = slug(name) + '-' + i++; }
      const base = await devBase(b.base);
      const pw = b.password ? checkNewPw(b.password) : genPassword();
      const d = { id: rid(6), name, login, base, os: OSES.includes(b.os) ? b.os : 'autre', access: ['rw', 'ro'].includes(b.access) ? b.access : 'rw', pw: await hashPw(pw), created: Date.now() };
      d.proto = defaultProto(d.os, d); if (d.proto.smb) d.nt = SMB.ntHash(pw);
      S.devices.push(d); save(); act(who, 'device added', name);
      return send(res, 200, { device: pubDevice(d), password: pw });
    }
    case '/devices/update': {
      const d = S.devices.find(x => x.id === b.id); if (!d) throw E(404, 'unknown device');
      if (b.access && ['rw', 'ro', 'blocked'].includes(b.access)) { d.access = b.access; act(who, 'access changed', `${d.name} → ${{ rw: 'read and write', ro: 'read only', blocked: 'blocked' }[b.access]}`); }
      if (b.name) d.name = String(b.name).trim().slice(0, 40);
      if (b.base !== undefined) { d.base = await devBase(b.base); act(who, 'folder changed', `${d.name} → ${d.base}`); }
      authCache.clear(); save();
      return send(res, 200, { device: pubDevice(d) });
    }
    case '/devices/reset': {
      const d = S.devices.find(x => x.id === b.id); if (!d) throw E(404, 'unknown device');
      const pw = b.password ? checkNewPw(b.password) : genPassword(); d.pw = await hashPw(pw); if (protoOf(d).smb) d.nt = SMB.ntHash(pw); else delete d.nt;
      authCache.clear(); save(); act(who, 'password regenerated', d.name);
      return send(res, 200, { device: pubDevice(d), password: pw });
    }
    case '/devices/protocols': {
      const d = S.devices.find(x => x.id === b.id); if (!d) throw E(404, 'unknown device');
      const webdav = !!b.webdav, smb = !!b.smb;
      if (!webdav && !smb) throw E(400, 'keep at least one connection on');
      if (smb && !SMB.smbOn(S)) throw E(400, 'turn on SMB in Settings > Connections first');
      if (smb) { const el = SMB.smbEligible(S, d, smbHelpers()); if (!el.ok) throw E(400, 'SMB not available for this device: ' + el.why); }
      let pw = null;
      d.proto = { webdav, smb };
      if (smb && !d.nt) {
        // SMB needs the password itself (never stored): set it again, or generate a new one
        if (b.password) { const np = checkNewPw(b.password); d.pw = await hashPw(np); d.nt = SMB.ntHash(np); act(who, 'password set', d.name); }
        else { pw = genPassword(); d.pw = await hashPw(pw); d.nt = SMB.ntHash(pw); act(who, 'password regenerated', d.name); }
      }
      if (!smb) delete d.nt;
      authCache.clear(); save(); act(who, 'connections changed', `${d.name} → ${[webdav && 'WebDAV', smb && 'SMB'].filter(Boolean).join(' + ')}`);
      return send(res, 200, { device: pubDevice(d), password: pw });
    }
    case '/devices/clients/forget': {
      const d = S.devices.find(x => x.id === b.id); if (!d) throw E(404, 'unknown device');
      d.clients = (d.clients || []).filter(c => c.id !== b.client); save();
      return send(res, 200, { device: pubDevice(d) });
    }
    case '/smb/status': return send(res, 200, Object.assign({ enabled: SMB.smbTs(S), host: S.settings.tailscale.host }, SMB.smbStatus(CONF)));
    case '/tailscale/status': return send(res, 200, Object.assign({ enabled: !!S.settings.tailscale.enabled, smb: SMB.smbTs(S) ? SMB.smbStatus(CONF) : null }, SMB.tailscaleStatus(CONF)));
    case '/smb/wan/status': {
      const w = S.settings.smbWan, st = SMB.smbWanStatus(CONF), pub = await publicIp();
      let dns = null;
      if (w.host) { try { const ips = await require('dns').promises.resolve4(w.host); dns = { ips, ok: !!pub && ips.includes(pub) }; } catch { dns = { ips: [], ok: false }; } }
      const bans = Object.entries(S.smbBans || {}).map(([ip, until]) => ({ ip, until })).sort((a, b) => b.until - a.until);
      const rl = SMB.relayOf(S);
      return send(res, 200, Object.assign({ enabled: SMB.smbWan(S), host: w.host, port: +w.port || 445, relay: rl ? { endpoint: rl.endpoint, pub: rl.pub, self: rl.pubSelf, addr: rl.addr } : null, publicIp: pub, dns, bans, addr: smbAddr(), compose: st.present ? null : COMPOSE_ST && { ok: COMPOSE_ST.ok, changed: !!COMPOSE_ST.file, why: COMPOSE_ST.why || '' } }, st));
    }
    case '/smb/wan/unban': { if (S.smbBans) delete S.smbBans[String(b.ip || '')]; save(); act(who, 'address unbanned', String(b.ip || '').slice(0, 45)); return send(res, 200, { ok: true }); }
    case '/tailscale/unlink': S.settings.tailscale = Object.assign({}, S.settings.tailscale, { enabled: false, logout: Date.now() }); save(); act(who, 'Tailscale unlinked', '-'); return send(res, 200, meJSON(req, sess));
    case '/devices/delete': {
      const d = S.devices.find(x => x.id === b.id); if (!d) throw E(404, 'unknown device');
      S.devices = S.devices.filter(x => x !== d);
      for (const r of S.rules) { r.devices = r.devices.filter(x => x !== d.id); if (!r.devices.length) r.devices = ['*']; }
      authCache.clear(); save(); act(who, 'device removed', d.name);
      return send(res, 200, { ok: true });
    }
    case '/rules/save': {
      const rp = normRel(b.path); if (!['rw', 'ro', 'hidden'].includes(b.access)) throw E(400, 'invalid access');
      const devs = Array.isArray(b.devices) && b.devices.length ? b.devices.filter(x => x === '*' || S.devices.some(d => d.id === x)) : ['*'];
      const key = x => x.path + '|' + [...x.devices].sort().join(',');
      const ex = (b.id && S.rules.find(r => r.id === b.id)) || S.rules.find(r => key(r) === key({ path: rp, devices: devs.length ? devs : ['*'] }));
      if (ex) Object.assign(ex, { path: rp, access: b.access, devices: devs });
      else S.rules.push({ id: rid(5), path: rp, access: b.access, devices: devs.length ? devs : ['*'] });
      save(); act(who, 'rule', `${rp} → ${{ rw: 'read and write', ro: 'read only', hidden: 'hidden' }[b.access]}`);
      return send(res, 200, { rules: S.rules });
    }
    case '/rules/delete': S.rules = S.rules.filter(r => r.id !== b.id); save(); return send(res, 200, { rules: S.rules });
    // ----- activity
    case '/activity': {
      const f = q('filter') || '';
      let ev = ACT.slice().reverse();
      if (f === 'upload') ev = ev.filter(e => e.op === 'upload'); else if (f === 'read') ev = ev.filter(e => e.op === 'read'); else if (f === 'denied') ev = ev.filter(e => !e.ok);
      return send(res, 200, { events: ev.slice(0, 400), live: [...LIVE.values()] });
    }
    // ----- account and settings
    case '/settings': {
      if (typeof b.trash === 'boolean') S.settings.trash = b.trash;
      if (b.trashDays && +b.trashDays >= 1 && +b.trashDays <= 365) S.settings.trashDays = +b.trashDays;
      if (b.volume && /^[\w .-]{1,32}$/.test(b.volume)) S.volume = b.volume.trim();
      if (b.tailscale && typeof b.tailscale === 'object') {
        const t = Object.assign({}, S.settings.tailscale);
        if (typeof b.tailscale.enabled === 'boolean') t.enabled = b.tailscale.enabled;
        if (b.tailscale.host !== undefined) { const h = String(b.tailscale.host).trim().toLowerCase(); if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(h)) throw E(400, 'Tailscale name: letters, digits and dashes'); t.host = h; }
        S.settings.tailscale = t;
      }
      if (typeof b.smb === 'boolean') S.settings.smb = b.smb;
      if (b.smbWan && typeof b.smbWan === 'object') {
        const w = Object.assign({}, S.settings.smbWan);
        if (typeof b.smbWan.enabled === 'boolean') { w.enabled = b.smbWan.enabled; act(who, 'SMB from the Internet', w.enabled ? 'on' : 'off'); if (w.enabled) setTimeout(ensureSmbWanService, 10); }
        if (b.smbWan.host !== undefined) { const h = String(b.smbWan.host).trim().toLowerCase().replace(/\.$/, ''); if (h && !/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(h)) throw E(400, 'address: a domain name like smb.example.com, or leave empty'); w.host = h; }
        if (b.smbWan.relay !== undefined) { S.settings.smbWan = w; setRelay(b.smbWan.relay && b.smbWan.relay.endpoint ? b.smbWan.relay : null); act(who, 'SMB relay', w.relay ? w.relay.endpoint : 'off'); }
        if (b.smbWan.port !== undefined) { const n = +b.smbWan.port; if (!Number.isInteger(n) || n < 1 || n > 65535) throw E(400, 'port: 1 to 65535'); w.port = n; }
        S.settings.smbWan = w;
      }
      save(); return send(res, 200, meJSON(req, sess));
    }
    case '/password': {
      if (!await checkPw(b.current, S.owner.pw)) throw E(401, 'wrong current password');
      if (typeof b.next !== 'string' || b.next.length < 12) throw E(400, 'new password: at least 12 characters');
      S.owner.pw = await hashPw(b.next);
      for (const k in SESS) if (k !== sess.key) delete SESS[k];
      save(); saveSess(); act(who, 'password changed', '-');
      return send(res, 200, { ok: true });
    }
    case '/totp/begin': {
      const secret = b32enc(crypto.randomBytes(20)); S.owner.totpPending = secret; save();
      const label = encodeURIComponent(`Driveport:${S.owner.user}`);
      return send(res, 200, { secret, uri: `otpauth://totp/${label}?secret=${secret}&issuer=Driveport&digits=6&period=30` });
    }
    case '/totp/confirm': {
      const sec = S.owner.totpPending; if (!sec) throw E(400, 'no activation in progress');
      const c = totpCheck(sec, b.code, 0); if (!c) throw E(400, "wrong code: check your phone's clock");
      S.owner.totp = sec; S.owner.totpLast = c; delete S.owner.totpPending; save(); act(who, 'two-factor authentication on', '-');
      return send(res, 200, meJSON(req, sess));
    }
    case '/passkey/register/begin': {
      if (!S.owner.pkUser) { S.owner.pkUser = PK.b64u(crypto.randomBytes(16)); save(); }
      return send(res, 200, PK.registerOptions(PKS, Object.assign(rpOf(req), { userId: S.owner.pkUser, userName: S.owner.user, exclude: (S.owner.passkeys || []).map(k => k.id) })));
    }
    case '/passkey/register/finish': {
      let key; try { key = PK.registerFinish(PKS, rpOf(req), b.credential || {}); } catch (e) { throw E(400, 'passkey not added: ' + e.message); }
      key.name = String(b.name || 'Passkey').trim().slice(0, 40) || 'Passkey';
      S.owner.passkeys = (S.owner.passkeys || []).filter(k => k.id !== key.id).concat(key); save(); act(who, 'passkey added', key.name);
      return send(res, 200, meJSON(req, sess));
    }
    case '/passkey/delete': {
      S.owner.passkeys = (S.owner.passkeys || []).filter(k => k.id !== b.id); save(); act(who, 'passkey removed', '-');
      return send(res, 200, meJSON(req, sess));
    }
    case '/totp/disable': {
      if (!S.owner.totp) return send(res, 200, meJSON(req, sess));
      if (!totpCheck(S.owner.totp, b.code, 0)) throw E(400, 'wrong code');
      S.owner.totp = null; save(); act(who, 'two-factor authentication off', '-');
      return send(res, 200, meJSON(req, sess));
    }
    case '/update': return send(res, 200, UPDATER.status());
    case '/update/check': await UPDATER.check(); return send(res, 200, UPDATER.status());
    case '/update/apply': await UPDATER.apply().catch(e => { throw E(400, e.message); }); return send(res, 200, UPDATER.status());
    case '/update/auto': UPDATER.setAuto(!!b.auto); return send(res, 200, UPDATER.status());
    case '/update/config': await UPDATER.configure(b).catch(e => { throw E(400, e.message); }); return send(res, 200, UPDATER.status());
    case '/sessions': return send(res, 200, { sessions: Object.entries(SESS).map(([k, s]) => ({ id: k.slice(0, 12), current: k === sess.key, ua: s.ua, ip: s.ip, created: s.created, last: s.last || s.created })) });
    case '/sessions/revoke': { for (const k of Object.keys(SESS)) if (k.startsWith(b.id) && k !== sess.key) delete SESS[k]; saveSess(); return send(res, 200, { ok: true }); }
  }
  throw E(404, 'inconnu');
}
async function diskInfo() {
  try { const s = await fsp.statfs(rootDir() || NAS); return { total: s.blocks * s.bsize, free: s.bavail * s.bsize }; } catch { return null; }
}
// settings as shown to the admin interface: never the WireGuard private key
function pubSettings() {
  const w = S.settings.smbWan || {}, r = w.relay;
  return Object.assign({}, S.settings, { smbWan: Object.assign({}, w, { relay: r ? { endpoint: r.endpoint, pub: r.pub, addr: r.addr, self: r.pubSelf } : null }) });
}
function meJSON(req, sess) {
  return {
    user: S.owner.user, totp: !!S.owner.totp, root: S.root, rootName: S.volume, volume: S.volume,
    passkeys: (S.owner.passkeys || []).map(k => ({ id: k.id, name: k.name, created: k.created, used: k.used || 0 })),
    settings: pubSettings(), version: VERSION, devices: S.devices.length, pending: 0, smbAddr: smbAddr(), smbOn: SMB.smbOn(S), smbWan: SMB.smbWan(S),
  };
}

// ---------------------------------------------------------------- chunked upload (web interface)
// PUT /api/upload?path=/folder&name=f.ext&id=xxx&offset=0&total=N  (chunks < 100 MB for Cloudflare)
const UPLOADS = new Map();
setInterval(async () => {
  const n = Date.now();
  for (const [id, u] of UPLOADS) if (n - u.last > 6 * 3600e3) { UPLOADS.delete(id); fsp.rm(u.tmp, { force: true }).catch(() => { }); }
}, 600e3).unref();
async function upload(req, res, url) {
  if (req.headers['x-dp'] !== '1') throw E(403, 'request refused');
  const us = session(req); if (!us) throw E(401, 'not signed in');
  const udev = sessDev(us);
  const q = k => url.searchParams.get(k);
  const id = String(q('id') || '').replace(/[^a-zA-Z0-9]/g, '').slice(0, 40);
  const offset = +q('offset'), total = +q('total');
  if (!id || !Number.isFinite(offset) || !Number.isFinite(total) || offset < 0 || total < 0) throw E(400, 'invalid parameters');
  let u = UPLOADS.get(id);
  if (u && u.dev !== (udev ? udev.id : null)) throw E(403, 'request refused');
  if (!u) {
    if (offset !== 0) throw E(409, 'unknown upload, start again');
    const rel = udev ? devToNas(udev, q('path')) : normRel(q('path')); const name = q('name');
    if (!validName(name)) throw E(400, 'invalid name');
    if (udev && access(udev, path.posix.join(rel, name)) < 2) throw E(403, 'this device has read-only access here');
    const dir = await absPath(rel); const st = await statOr(dir); if (!st || !st.isDirectory()) throw E(404, 'folder not found');
    u = { rel, name, dir, tmp: path.join(dir, `${INTERNAL}-upload-${id}`), total, got: 0, last: Date.now(), dev: udev ? udev.id : null, tr: track('upload', udev ? udev.name : 'web', path.posix.join(rel, name), total) };
    UPLOADS.set(id, u);
  }
  if (offset !== u.got) throw E(409, `expected offset ${u.got}`);
  const fh = await fsp.open(u.tmp, offset === 0 ? 'w' : 'r+');
  try {
    let pos = offset;
    for await (const c of req) { if (pos + c.length > u.total) throw E(400, 'too much data'); await fh.write(c, 0, c.length, pos); pos += c.length; u.tr.add(c.length); }
    u.got = pos; u.last = Date.now();
  } finally { await fh.close(); }
  if (u.got === u.total) {
    UPLOADS.delete(id); u.tr.end();
    const final = q('overwrite') === '1' ? u.name : await uniqueName(u.dir, u.name);
    await fsp.rename(u.tmp, path.join(u.dir, final));
    act(udev ? udev.name : 'web', 'upload', path.posix.join(u.rel, final), u.total);
    return send(res, 200, { done: true, name: final });
  }
  return send(res, 200, { done: false, got: u.got });
}

// ================================================================ WEBDAV
const authCache = new Map();
async function davAuth(req) {
  const h = req.headers.authorization || '';
  if (!h.startsWith('Basic ')) return null;
  const raw = Buffer.from(h.slice(6), 'base64').toString('utf8');
  const i = raw.indexOf(':'); if (i < 0) return null;
  const login = raw.slice(0, i), pw = raw.slice(i + 1);
  const ck = sha256(raw);
  const c = authCache.get(ck);
  const ip = clientIP(req);
  let dev = c && c.exp > Date.now() ? S.devices.find(d => d.id === c.id) : null;
  if (!dev) {
    if (!rlCheck('dav:' + ip, 20, 900e3)) return { limited: true };
    const d = S.devices.find(x => x.login === login.toLowerCase());
    if (!d || !await checkPw(pw, d.pw)) { rlHit('dav:' + ip, 900e3); act(login.slice(0, 40), 'drive: login refused', ip, 0, false); return null; }
    authCache.set(ck, { id: d.id, exp: Date.now() + 600e3 }); dev = d;
  }
  if (protoOf(dev).webdav === false) { act(dev.name, 'drive: WebDAV is off for this device', ip, 0, false); return null; }
  trackClient(dev, req, 'drive');
  if (Date.now() - (dev.lastSeen || 0) > 60e3) { dev.lastSeen = Date.now(); dev.lastIp = ip; if (/Darwin|Mac/i.test(req.headers['user-agent'] || '') && dev.os === 'autre') dev.os = 'mac'; if (/Microsoft/i.test(req.headers['user-agent'] || '') && dev.os === 'autre') dev.os = 'windows'; saveSoon(); }
  return dev;
}
let saveT = null; const saveSoon = () => { clearTimeout(saveT); saveT = setTimeout(save, 5000); };

const isJunk = rel => rel.split('/').some(s => s === '.DS_Store' || s.startsWith('._') || s === '.TemporaryItems' || s === '.Trashes' || s === '.fseventsd' || s === '.Spotlight-V100' || s.startsWith('.metadata_never_index') || s === 'desktop.ini' || s === 'Thumbs.db');
const junkBase = dev => path.join(CONF, 'local-only', dev.id);
const xmlEsc = s => String(s).replace(/[<>&'"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', "'": '&apos;', '"': '&quot;' }[c]));
const hrefOf = (prefix, rel, dir) => { let h = (prefix + (rel === '/' ? '/' : rel)).split('/').map(encodeURIComponent).join('/'); if (dir && !h.endsWith('/')) h += '/'; return h; };

function propXML(href, name, st, want) {
  const dir = st.isDirectory();
  const known = {
    displayname: `<D:displayname>${xmlEsc(name)}</D:displayname>`,
    resourcetype: dir ? '<D:resourcetype><D:collection/></D:resourcetype>' : '<D:resourcetype/>',
    getlastmodified: `<D:getlastmodified>${st.mtime.toUTCString()}</D:getlastmodified>`,
    creationdate: `<D:creationdate>${(st.birthtime || st.mtime).toISOString()}</D:creationdate>`,
    supportedlock: '<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock>',
    lockdiscovery: '<D:lockdiscovery/>',
  };
  if (!dir) {
    known.getcontentlength = `<D:getcontentlength>${st.size}</D:getcontentlength>`;
    known.getcontenttype = `<D:getcontenttype>${mimeOf(name)}</D:getcontenttype>`;
    known.getetag = `<D:getetag>"${st.mtimeMs.toString(36)}-${st.size.toString(36)}"</D:getetag>`;
  }
  let ok = '', missing = '';
  if (!want) ok = Object.values(known).join('');
  else for (const [ns, local] of want) {
    if (ns === 'DAV:' && known[local]) ok += known[local];
    else if (ns === 'DAV:' && (local === 'quota-available-bytes' || local === 'quota-used-bytes') && dir && st.quota) ok += `<D:${local}>${st.quota[local]}</D:${local}>`;
    else missing += ns === 'DAV:' ? `<D:${local}/>` : ns ? `<x:${local} xmlns:x="${xmlEsc(ns)}"/>` : `<${local} xmlns=""/>`;
  }
  let s = `<D:response><D:href>${xmlEsc(href)}</D:href>`;
  if (ok) s += `<D:propstat><D:prop>${ok}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>`;
  if (missing) s += `<D:propstat><D:prop>${missing}</D:prop><D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>`;
  return s + '</D:response>';
}
// very simple <propfind> parsing: returns null (allprop) or a list of [ns, name]
function wellFormed(xml) {
  xml = xml.replace(/<\?xml[\s\S]*?\?>/, '').replace(/<!--[\s\S]*?-->/g, '').trim();
  if (!xml.startsWith('<')) return false;
  const stack = []; let last = 0, seenRoot = false;
  for (const m of xml.matchAll(/<(\/?)([\w:.-]+)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>/g)) {
    const between = xml.slice(last, m.index); last = m.index + m[0].length;
    if (/[<>]/.test(between) || (!stack.length && between.trim())) return false;
    if (/\sxmlns:[\w.-]+\s*=\s*(""|'')/.test(m[3])) return false;
    if (m[1]) { if (stack.pop() !== m[2]) return false; }
    else if (!m[4]) { if (!stack.length && seenRoot) return false; stack.push(m[2]); seenRoot = true; }
    else seenRoot = true;
  }
  return !stack.length && !xml.slice(last).trim() && seenRoot;
}
// simple <propfind> parsing: null = all properties, otherwise a list of [namespace, name]
function parsePropfind(xml) {
  if (!xml || !xml.trim()) return null;
  if (!wellFormed(xml)) throw E(400, 'invalid XML');
  if (/<([\w-]+:)?(allprop|propname)\b/.test(xml)) return null;
  const ns = {}; for (const m of xml.matchAll(/xmlns(?::([\w-]+))?="([^"]*)"/g)) ns[m[1] || ''] = m[2];
  const pm = /<([\w-]+:)?prop(\s[^>]*)?>([\s\S]*?)<\/([\w-]+:)?prop>/.exec(xml);
  if (!pm) return null;
  const out = [];
  for (const m of pm[3].matchAll(/<([\w-]+:)?([\w.-]+)(\s[^>]*?)?\/?>/g)) {
    let space = ns[(m[1] || '').replace(':', '')];
    const local = /xmlns="([^"]*)"/.exec(m[3] || ''); if (local && !m[1]) space = local[1];
    out.push([space === undefined ? '' : space, m[2]]);
  }
  return out;
}
function multi(res, parts) {
  const b = `<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">${parts.join('')}</D:multistatus>`;
  res.writeHead(207, { 'Content-Type': 'application/xml; charset=utf-8', 'Content-Length': Buffer.byteLength(b), DAV: '1, 2' }); res.end(b);
}

async function dav(req, res, url, rootMode) {
  // rootMode: the drive is served at the site root (https://your-domain), otherwise at /dav/<drive name>
  const parts = rootMode ? ['', 'dav', S.volume, ...url.pathname.split('/').slice(1)] : url.pathname.split('/'); // ['', 'dav', vol, ...]
  if (req.method === 'OPTIONS') { res.writeHead(200, { DAV: '1, 2', 'MS-Author-Via': 'DAV', Allow: 'OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK', 'Content-Length': 0 }); return res.end(); }
  const dev = await davAuth(req);
  if (dev && dev.limited) return send(res, 429, 'too many attempts');
  if (!dev) { res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="Driveport", charset="UTF-8"', 'Content-Length': 0 }); return res.end(); }
  if (dev.access === 'blocked') return send(res, 403, 'device blocked');
  if (!S.root) return send(res, 503, 'no root folder');
  let vol, rel;
  try { vol = rootMode ? S.volume : decodeURIComponent(parts[2] || ''); rel = normRel(parts.slice(3).map(decodeURIComponent).join('/')); } catch { return send(res, 400, 'invalid path'); }
  const who = dev.name;
  const dbase = devBaseOf(dev), toDev = r => nasToDev(dev, r);
  rel = devToNas(dev, rel);
  if (!vol) { // /dav: listing that contains the volume
    if (req.method !== 'PROPFIND') return send(res, 405, '');
    const st = await fsp.stat(rootDir());
    const out = [propXML('/dav/', 'dav', st, null)];
    if (req.headers.depth !== '0') out.push(propXML(`/dav/${encodeURIComponent(S.volume)}/`, S.volume, st, null));
    return multi(res, out);
  }
  const prefix = rootMode ? '' : '/dav/' + vol;
  const A = access(dev, rel);
  const deny = () => { act(who, 'drive: denied', rel, 0, false, 'read only'); return send(res, 403, 'read-only access'); };
  const junk = isJunk(rel);
  const absOf = async r => isJunk(r) ? path.join(junkBase(dev), r) : absPath(r);
  if (A === 0) return send(res, 404, 'not found');
  const abs = await absOf(rel);
  switch (req.method) {
    case 'PROPFIND': {
      const body = (await readBody(req)).toString('utf8');
      let want; try { want = parsePropfind(body); } catch { return send(res, 400, 'invalid XML'); }
      const st = await statOr(abs);
      if (!st) return send(res, 404, 'not found');
      if (rel === dbase) { const di = await diskInfo(); if (di) st.quota = { 'quota-available-bytes': di.free, 'quota-used-bytes': di.total - di.free }; }
      const out = [propXML(hrefOf(prefix, toDev(rel), st.isDirectory()), rel === dbase ? (dbase === '/' ? S.volume : path.basename(dbase)) : path.basename(rel), st, want)];
      if (st.isDirectory() && req.headers.depth !== '0') {
        const seen = new Set();
        if (!junk) for (const e of await fsp.readdir(abs)) {
          const child = path.posix.join(rel, e);
          if (e.startsWith(INTERNAL) || isJunk(child) || access(dev, child) === 0) continue;
          const cs = await statOr(path.join(abs, e)); if (!cs) continue;
          seen.add(e); out.push(propXML(hrefOf(prefix, toDev(child), cs.isDirectory()), e, cs, want));
        }
        try { for (const e of await fsp.readdir(path.join(junkBase(dev), rel))) { const child = path.posix.join(rel, e); if (seen.has(e) || !isJunk(child)) continue; const cs = await statOr(path.join(junkBase(dev), child)); if (cs) out.push(propXML(hrefOf(prefix, toDev(child), cs.isDirectory()), e, cs, want)); } } catch { }
      }
      return multi(res, out);
    }
    case 'GET': case 'HEAD': {
      const st = await statOr(abs); if (!st) return send(res, 404, 'not found');
      if (st.isDirectory()) return send(res, 200, '', { 'Content-Type': 'text/html' });
      return serveFile(req, res, abs, st, { who, rel: junk ? null : rel, name: path.basename(rel), inline: true });
    }
    case 'PUT': {
      if (rel === dbase) return send(res, 405, '');
      if (A < 2) return deny();
      const parent = path.dirname(abs);
      if (junk) await fsp.mkdir(parent, { recursive: true });
      const ps = await statOr(parent); if (!ps || !ps.isDirectory()) return send(res, 409, 'parent folder not found');
      const existed = await statOr(abs); if (existed && existed.isDirectory()) return send(res, 405, '');
      const tmp = path.join(parent, `${INTERNAL}-dav-${rid(6)}`);
      const tr = junk ? null : track('upload', who, rel, +req.headers['content-length'] || +req.headers['x-expected-entity-length'] || 0);
      let n = 0;
      try {
        const ws = fs.createWriteStream(tmp);
        req.on('data', c => { n += c.length; tr && tr.add(c.length); });
        await pipeline(req, ws);
        await fsp.rename(tmp, abs);
      } catch (e) { await fsp.rm(tmp, { force: true }); tr && tr.end(); act(who, 'upload', rel, n, false, e.message); return send(res, 500, 'upload interrupted'); }
      if (tr) { tr.end(); act(who, 'upload', rel, n); }
      res.writeHead(existed ? 204 : 201, { 'Content-Length': 0 }); return res.end();
    }
    case 'MKCOL': {
      if (+req.headers['content-length'] > 0) return send(res, 415, '');
      if (A < 2) return deny();
      if (await statOr(abs)) return send(res, 405, 'already exists');
      if (junk) { await fsp.mkdir(abs, { recursive: true }); res.writeHead(201, { 'Content-Length': 0 }); return res.end(); }
      const ps = await statOr(path.dirname(abs)); if (!ps || !ps.isDirectory()) return send(res, 409, 'parent folder not found');
      await fsp.mkdir(abs); act(who, 'folder created', rel);
      res.writeHead(201, { 'Content-Length': 0 }); return res.end();
    }
    case 'DELETE': {
      if (rel === dbase) return send(res, 403, '');
      if (A < 2) return deny();
      const st = await statOr(abs); if (!st) return send(res, 404, 'not found');
      if (st.isDirectory() && subtreeRestricted(dev, rel)) return send(res, 403, 'this folder contains a protected area');
      if (junk) await fsp.rm(abs, { recursive: true, force: true });
      else { await removePath(abs, rel, who); act(who, S.settings.trash ? 'moved to trash' : 'deleted', rel, st.isDirectory() ? 0 : st.size); }
      res.writeHead(204); return res.end();
    }
    case 'MOVE': case 'COPY': {
      let dst;
      try { const du = new URL(req.headers.destination || '', 'http://x'); const dp = du.pathname.split('/'); if (rootMode) { if (dp[1] === 'api') throw 0; dst = normRel(dp.slice(1).map(decodeURIComponent).join('/')); } else { if (dp[1] !== 'dav') throw 0; dst = normRel(dp.slice(3).map(decodeURIComponent).join('/')); } } catch { return send(res, 502, 'destination outside the drive'); }
      dst = devToNas(dev, dst);
      if (rel === dbase || dst === dbase || dst === rel || within(dst, rel)) return send(res, 403, '');
      if (req.method === 'MOVE' && A < 2) return deny();
      if (access(dev, dst) < 2) return deny();
      const src = await statOr(abs); if (!src) return send(res, 404, 'not found');
      if (req.method === 'MOVE' && src.isDirectory() && subtreeRestricted(dev, rel)) return send(res, 403, 'protected area');
      const dabs = await absOf(dst);
      const dps = await statOr(path.dirname(dabs));
      if (!dps) { if (isJunk(dst)) await fsp.mkdir(path.dirname(dabs), { recursive: true }); else return send(res, 409, 'destination folder not found'); }
      const existed = await statOr(dabs);
      if (existed) {
        if (req.headers.overwrite === 'F') return send(res, 412, '');
        if (existed.isDirectory() && subtreeRestricted(dev, dst)) return send(res, 403, 'protected area');
        if (isJunk(dst)) await fsp.rm(dabs, { recursive: true, force: true }); else await removePath(dabs, dst, who);
      }
      if (req.method === 'MOVE') {
        try { await fsp.rename(abs, dabs); } catch (e) { if (e.code !== 'EXDEV') throw e; await fsp.cp(abs, dabs, { recursive: true }); await fsp.rm(abs, { recursive: true, force: true }); }
        if (!junk || !isJunk(dst)) act(who, 'moved', `${rel} → ${dst}`, src.isDirectory() ? 0 : src.size);
      } else {
        if (src.isDirectory() && req.headers.depth === '0') await fsp.mkdir(dabs);
        else await fsp.cp(abs, dabs, { recursive: true });
        if (!junk) act(who, 'copied', `${rel} → ${dst}`, src.isDirectory() ? 0 : src.size);
      }
      res.writeHead(existed ? 204 : 201, { 'Content-Length': 0 }); return res.end();
    }
    case 'LOCK': {
      const lb = (await readBody(req)).toString('utf8');
      if (A < 2) return deny();
      // advisory locks: a refresh (no body, If header) returns the same token
      const ifTok = /<(opaquelocktoken:[^>]+)>/.exec(req.headers.if || '');
      const tok = (!lb.trim() && ifTok) ? ifTok[1] : 'opaquelocktoken:' + crypto.randomUUID();
      const scope = /<([\w-]+:)?shared\s*\/?>/.test(lb) ? 'shared' : 'exclusive';
      const b = `<?xml version="1.0" encoding="utf-8"?><D:prop xmlns:D="DAV:"><D:lockdiscovery><D:activelock><D:locktype><D:write/></D:locktype><D:lockscope><D:${scope}/></D:lockscope><D:depth>0</D:depth><D:owner>${xmlEsc(who)}</D:owner><D:timeout>Second-3600</D:timeout><D:locktoken><D:href>${tok}</D:href></D:locktoken><D:lockroot><D:href>${xmlEsc(hrefOf(prefix, toDev(rel), false))}</D:href></D:lockroot></D:activelock></D:lockdiscovery></D:prop>`;
      res.writeHead(200, { 'Lock-Token': `<${tok}>`, 'Content-Type': 'application/xml; charset=utf-8', 'Content-Length': Buffer.byteLength(b) }); return res.end(b);
    }
    case 'UNLOCK': res.writeHead(204); return res.end();
    case 'PROPPATCH': {
      const body = (await readBody(req)).toString('utf8');
      const props = [...body.matchAll(/<(?:[\w-]+:)?prop>([\s\S]*?)<\/(?:[\w-]+:)?prop>/g)].flatMap(m => [...m[1].matchAll(/<([\w-]+:)?([\w.-]+)[\s>\/]/g)].map(x => x[2]));
      const st = await statOr(abs); if (!st) return send(res, 404, 'not found');
      return multi(res, [`<D:response><D:href>${xmlEsc(hrefOf(prefix, toDev(rel), st.isDirectory()))}</D:href><D:propstat><D:prop>${[...new Set(props)].map(p => `<x:${p} xmlns:x="urn:x"/>`).join('')}</D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>`]);
    }
  }
  return send(res, 405, '');
}

// ================================================================ server
let INDEX = null;
function index() { if (!INDEX || process.env.DEV) INDEX = fs.readFileSync(path.join(PUBLIC, 'index.html')); return INDEX; }
const DAV_METHODS = new Set(['OPTIONS', 'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK', 'PUT', 'DELETE']);
const server = http.createServer(async (req, res) => {
  for (const [k, v] of Object.entries(SEC_HEADERS)) res.setHeader(k, v);
  if (isHttps(req)) res.setHeader('Strict-Transport-Security', 'max-age=31536000');
  let url;
  try { url = new URL(req.url, 'http://localhost'); } catch { return send(res, 400, 'invalid URL'); }
  try {
    if (url.pathname === '/dav' || url.pathname.startsWith('/dav/')) return await dav(req, res, url);
    // the drive also answers at the site root: WebDAV methods, and GET/HEAD from clients that send a drive login
    if (!url.pathname.startsWith('/api/') && url.pathname !== '/healthz' && (DAV_METHODS.has(req.method) || ((req.method === 'GET' || req.method === 'HEAD') && /^Basic /i.test(req.headers.authorization || '')))) return await dav(req, res, url, true);
    if (url.pathname === '/api/upload' && req.method === 'PUT') return await upload(req, res, url);
    if (url.pathname === '/api/dl') {
      const ds = session(req); if (!ds) throw E(401, 'not signed in');
      const ddev = sessDev(ds);
      const rel = ddev ? devToNas(ddev, url.searchParams.get('path')) : normRel(url.searchParams.get('path'));
      if (isInternal(rel)) throw E(404, 'not found');
      if (ddev && access(ddev, rel) < 1) throw E(404, 'not found');
      const abs = await absPath(rel); const st = await statOr(abs);
      if (!st || st.isDirectory()) throw E(404, 'not found');
      return await serveFile(req, res, abs, st, { inline: url.searchParams.get('inline') === '1', name: path.basename(rel), who: 'web', rel });
    }
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (url.pathname === '/healthz') return send(res, 200, 'ok');
    if (req.method === 'GET' && (url.pathname === '/' || !url.pathname.includes('.'))) {
      const b = index();
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': 'no-cache',
        'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; media-src 'self' blob:; frame-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" });
      return res.end(b);
    }
    send(res, 404, 'not found');
  } catch (e) {
    const code = e instanceof HttpErr ? e.code : e.code === 'ENOENT' ? 404 : e.code === 'EEXIST' ? 409 : e.code === 'EACCES' || e.code === 'EPERM' ? 403 : 500;
    if (code === 500) console.error('[driveport]', req.method, url.pathname, e);
    const msg = e instanceof HttpErr ? e.message : code === 404 ? 'not found' : code === 403 ? 'the NAS does not allow Driveport to write here' : code === 409 ? 'already exists' : 'internal error';
    if (!res.headersSent) send(res, code, url.pathname.startsWith('/api/') ? { error: msg } : msg); else res.destroy();
  }
});
server.requestTimeout = 0; server.headersTimeout = 60e3; server.keepAliveTimeout = 65e3;
SMB_READY = true; writeSmb(); publicIp();
server.listen(PORT, () => console.log(`[driveport] ${VERSION} ready on port ${PORT}, NAS=${NAS} CONFIG=${CONF}`));
process.on('SIGTERM', () => { saveSess(); process.exit(0); });
