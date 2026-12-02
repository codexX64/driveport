'use strict';
// Passkeys (WebAuthn) for the admin account, zero dependencies.
// Registration accepts "none" attestation; sign-in checks origin, RP ID, user presence + verification,
// the signature over authenticatorData || SHA-256(clientDataJSON), and the signature counter.
const crypto = require('crypto');

const b64u = b => Buffer.from(b).toString('base64url');
const unb64u = s => Buffer.from(String(s || ''), 'base64url');
const sha = b => crypto.createHash('sha256').update(b).digest();

// ---------- minimal CBOR decoder (what WebAuthn needs)
function cborDecode(buf) {
  let i = 0;
  const len = ai => {
    if (ai < 24) return ai;
    if (ai === 24) return buf[i++];
    if (ai === 25) { const v = buf.readUInt16BE(i); i += 2; return v; }
    if (ai === 26) { const v = buf.readUInt32BE(i); i += 4; return v; }
    if (ai === 27) { const v = Number(buf.readBigUInt64BE(i)); i += 8; return v; }
    throw new Error('unsupported CBOR length');
  };
  const item = () => {
    if (i >= buf.length) throw new Error('truncated CBOR');
    const b = buf[i++], mt = b >> 5, ai = b & 31;
    switch (mt) {
      case 0: return len(ai);
      case 1: return -1 - len(ai);
      case 2: { const n = len(ai); const v = buf.subarray(i, i + n); if (v.length < n) throw new Error('truncated CBOR'); i += n; return Buffer.from(v); }
      case 3: { const n = len(ai); const v = buf.toString('utf8', i, i + n); i += n; return v; }
      case 4: { const n = len(ai); const a = []; for (let k = 0; k < n; k++) a.push(item()); return a; }
      case 5: { const n = len(ai); const m = new Map(); for (let k = 0; k < n; k++) { const key = item(); m.set(key, item()); } return m; }
      case 7: if (ai === 20) return false; if (ai === 21) return true; if (ai === 22) return null; throw new Error('unsupported CBOR value');
      default: throw new Error('unsupported CBOR type');
    }
  };
  const v = item();
  return { value: v, end: i };
}

// COSE public key -> JWK + algorithm
function coseToJwk(m) {
  const kty = m.get(1), alg = m.get(3);
  if (kty === 2 && alg === -7 && m.get(-1) === 1) return { alg, jwk: { kty: 'EC', crv: 'P-256', x: b64u(m.get(-2)), y: b64u(m.get(-3)) } };
  if (kty === 1 && alg === -8 && m.get(-1) === 6) return { alg, jwk: { kty: 'OKP', crv: 'Ed25519', x: b64u(m.get(-2)) } };
  if (kty === 3 && alg === -257) return { alg, jwk: { kty: 'RSA', n: b64u(m.get(-1)), e: b64u(m.get(-2)) } };
  throw new Error('unsupported key type');
}

function parseAuthData(ad) {
  if (ad.length < 37) throw new Error('authenticator data too short');
  const out = { rpIdHash: ad.subarray(0, 32), flags: ad[32], counter: ad.readUInt32BE(33) };
  if (out.flags & 0x40) {
    const credLen = ad.readUInt16BE(53);
    out.credId = ad.subarray(55, 55 + credLen);
    const { value } = cborDecode(ad.subarray(55 + credLen));
    out.coseKey = value;
  }
  return out;
}

function checkClientData(raw, type, challenge, origin) {
  let c; try { c = JSON.parse(raw.toString('utf8')); } catch { throw new Error('invalid client data'); }
  if (c.type !== type) throw new Error('wrong ceremony');
  if (c.challenge !== challenge) throw new Error('challenge mismatch');
  if (c.origin !== origin) throw new Error('origin mismatch');
}

function makeStore() {
  const pending = new Map(); // challenge -> { kind, exp }
  const add = kind => { const c = b64u(crypto.randomBytes(32)); pending.set(c, { kind, exp: Date.now() + 120e3 }); for (const [k, v] of pending) if (v.exp < Date.now()) pending.delete(k); return c; };
  const take = (c, kind) => { const p = pending.get(c); pending.delete(c); if (!p || p.kind !== kind || p.exp < Date.now()) throw new Error('expired, try again'); };
  return { add, take };
}

// ---------- registration
function registerOptions(store, { rpId, userId, userName, exclude }) {
  return {
    challenge: store.add('create'),
    rp: { name: 'Driveport', id: rpId },
    user: { id: userId, name: userName, displayName: userName },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -8 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
    attestation: 'none', timeout: 120000,
    excludeCredentials: exclude.map(id => ({ type: 'public-key', id })),
  };
}
function registerFinish(store, { rpId, origin }, cred) {
  const clientData = unb64u(cred.response && cred.response.clientDataJSON);
  const c = JSON.parse(clientData.toString('utf8') || '{}');
  store.take(c.challenge, 'create');
  checkClientData(clientData, 'webauthn.create', c.challenge, origin);
  const { value: att } = cborDecode(unb64u(cred.response.attestationObject));
  if (!(att instanceof Map) || !Buffer.isBuffer(att.get('authData'))) throw new Error('invalid attestation');
  const ad = parseAuthData(att.get('authData'));
  if (!ad.rpIdHash.equals(sha(rpId))) throw new Error('wrong site');
  if (!(ad.flags & 0x01) || !(ad.flags & 0x04)) throw new Error('user verification required');
  if (!ad.credId || !ad.coseKey) throw new Error('no credential');
  const { alg, jwk } = coseToJwk(ad.coseKey);
  crypto.createPublicKey({ key: jwk, format: 'jwk' }); // must load
  return { id: b64u(ad.credId), alg, jwk, counter: ad.counter, created: Date.now() };
}

// ---------- sign-in
function loginOptions(store, { rpId }) {
  return { challenge: store.add('get'), rpId, userVerification: 'required', timeout: 120000, allowCredentials: [] };
}
function loginFinish(store, { rpId, origin }, cred, keys) {
  const clientData = unb64u(cred.response && cred.response.clientDataJSON);
  const c = JSON.parse(clientData.toString('utf8') || '{}');
  store.take(c.challenge, 'get');
  checkClientData(clientData, 'webauthn.get', c.challenge, origin);
  const key = keys.find(k => k.id === cred.id);
  if (!key) throw new Error('unknown passkey');
  const authData = unb64u(cred.response.authenticatorData);
  const ad = parseAuthData(authData);
  if (!ad.rpIdHash.equals(sha(rpId))) throw new Error('wrong site');
  if (!(ad.flags & 0x01) || !(ad.flags & 0x04)) throw new Error('user verification required');
  const data = Buffer.concat([authData, sha(clientData)]);
  const pub = crypto.createPublicKey({ key: key.jwk, format: 'jwk' });
  const sig = unb64u(cred.response.signature);
  const ok = key.alg === -8 ? crypto.verify(null, data, pub, sig)
    : key.alg === -257 ? crypto.verify('sha256', data, { key: pub, padding: crypto.constants.RSA_PKCS1_PADDING }, sig)
    : crypto.verify('sha256', data, { key: pub, dsaEncoding: 'der' }, sig);
  if (!ok) throw new Error('bad signature');
  if ((key.counter || ad.counter) && ad.counter <= (key.counter || 0)) throw new Error('passkey counter went backwards');
  key.counter = ad.counter; key.used = Date.now();
  return key;
}

module.exports = { makeStore, registerOptions, registerFinish, loginOptions, loginFinish, cborDecode, b64u };
