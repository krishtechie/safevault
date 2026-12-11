// Core logic: key derivation, vault encryption, generator, leak check, sync merge.
// No DOM access in this file so it can be unit tested outside the browser.
import WORDS from '../vendor/wordlist.js';

const te = new TextEncoder();
const td = new TextDecoder();

export const b64 = {
  enc(u8) {
    let s = '';
    for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode(...u8.subarray(i, i + 0x8000));
    return btoa(s);
  },
  dec(str) {
    const bin = atob(str);
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    return u8;
  },
};

export function randomBytes(n) {
  const u8 = new Uint8Array(n);
  crypto.getRandomValues(u8);
  return u8;
}

/* ---------- Key derivation ---------- */

export const KDF_DEFAULT = Object.freeze({ alg: 'argon2id', m: 65536, t: 3, p: 1 });

// The server supplies the KDF settings at sign-in. Refuse anything weak so a
// tampered server cannot talk the client into a cheap, crackable derivation.
export function checkKdf(kdf) {
  const ok = kdf && kdf.alg === 'argon2id'
    && Number.isInteger(kdf.m) && kdf.m >= 19456 && kdf.m <= 1048576
    && Number.isInteger(kdf.t) && kdf.t >= 2 && kdf.t <= 20
    && Number.isInteger(kdf.p) && kdf.p >= 1 && kdf.p <= 4;
  if (!ok) throw new Error('Unsafe key derivation settings, refusing to continue.');
  const out = { alg: kdf.alg, m: kdf.m, t: kdf.t, p: kdf.p };
  if (kdf.sk === 1) out.sk = 1; // the account also needs its secret key
  return out;
}

let argon2idImpl = null;
export function setArgon2(fn) { argon2idImpl = fn; }

const hkdfParams = (info, salt = new Uint8Array(0)) => ({ name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) });
const aesKey = (hk, info, salt) => crypto.subtle.deriveKey(
  hkdfParams(info, salt), hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

// master password -> Argon2id -> HKDF -> three separate keys:
//   kek       wraps the vault key (stays on device)
//   legacyRaw the vault key of accounts created before key wrapping (stays on device)
//   auth      sign-in key (sent to server, which stores only a hash of it)
//
// With a secret key on the account (kdf.sk), the Argon2id output is mixed with that key before the split.
// The secret key is random, lives only on the person's devices and on paper, and never reaches the server.
// So neither a stolen copy of the server's files nor a stolen master password is enough by itself:
// guessing passwords against the server's data is pointless without the 125 random bits.
export async function deriveKeys(password, saltB64, kdfIn, secretKey = null) {
  const kdf = checkKdf(kdfIn);
  const salt = b64.dec(saltB64);
  if (salt.length < 16) throw new Error('Bad salt.');
  let sk = null;
  if (kdf.sk) {
    if (!secretKey) throw new Error('need_secret_key');
    sk = te.encode('vault-secret-key-v1|' + normalizeSecretKey(secretKey));
  }
  let master = await argon2idImpl({
    password: password.normalize('NFKC'),
    salt,
    parallelism: kdf.p,
    iterations: kdf.t,
    memorySize: kdf.m,
    hashLength: 32,
    outputType: 'binary',
  });
  if (sk) {
    const mac = await crypto.subtle.importKey('raw', sk, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const mixed = new Uint8Array(await crypto.subtle.sign('HMAC', mac, master));
    master.fill(0);
    master = mixed;
  }
  const hk = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey', 'deriveBits']);
  master.fill(0);
  const kek = await aesKey(hk, 'vault-kek-v1');
  const legacyRaw = new Uint8Array(await crypto.subtle.deriveBits(hkdfParams('vault-enc-v1'), hk, 256));
  const authBits = await crypto.subtle.deriveBits(hkdfParams('vault-auth-v1'), hk, 256);
  return { kek, legacyRaw, auth: b64.enc(new Uint8Array(authBits)) };
}

/* ---------- Vault key and key wrapping ---------- */

// The vault key encrypts the vault and never changes. Changing the master password or
// recovering the account only re-wraps this key, so the vault data itself is never rewritten.
export const newVaultKeyRaw = () => randomBytes(32);

export function importVaultKey(raw) {
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

const wrapAad = (kind, username) => te.encode(`vault-wrap-v1|${kind}|${username}`);

// kind is 'pw' (wrapped by the master password key) or 'rec' (wrapped by the recovery key).
export async function wrapKey(kek, username, raw, kind = 'pw') {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: wrapAad(kind, username) }, kek, raw);
  return JSON.stringify({ v: 1, iv: b64.enc(iv), ct: b64.enc(new Uint8Array(ct)) });
}

export async function unwrapKey(kek, username, wrap, kind = 'pw') {
  const o = JSON.parse(wrap);
  if (o.v !== 1) throw new Error('Unknown key format.');
  const raw = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64.dec(o.iv), additionalData: wrapAad(kind, username) }, kek, b64.dec(o.ct));
  if (raw.byteLength !== 32) throw new Error('Bad key.');
  return new Uint8Array(raw);
}

// Small strings (the sign-in key) encrypted under the vault key for the stay-unlocked feature.
export async function sealText(key, text) {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, te.encode(text));
  return { iv: b64.enc(iv), ct: b64.enc(new Uint8Array(ct)) };
}
export async function openText(key, sealed) {
  return td.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64.dec(sealed.iv) }, key, b64.dec(sealed.ct)));
}

/* ---------- Quick unlock: PIN and Face ID / Touch ID ---------- */

// Six digits, and not an obvious one.
export function checkPin(pin) {
  if (!/^\d{6}$/.test(pin)) throw new Error('pin_format');
  if (/^(\d)\1{5}$/.test(pin) || '01234567890123456789'.includes(pin) || '98765432109876543210'.includes(pin)) throw new Error('pin_simple');
  return pin;
}

// What the server checks. It is salted with a random value kept only on this device, so a
// stolen server file alone cannot be used to guess the PIN.
export async function derivePinAuth(pin, kdev) {
  const slow = await argon2idImpl({
    password: pin, salt: kdev.slice(0, 16), parallelism: 1, iterations: 2, memorySize: 19456, hashLength: 32, outputType: 'binary',
  });
  const hk = await crypto.subtle.importKey('raw', slow, 'HKDF', false, ['deriveBits']);
  slow.fill(0);
  return b64.enc(new Uint8Array(await crypto.subtle.deriveBits(hkdfParams('vault-pin-auth-v1', kdev), hk, 256)));
}

// The key that wraps the vault key for PIN unlock is built from two random halves: one stored
// on the device, one held by the server and released only for the right PIN (three tries).
export async function pinKek(kdev, ksrv) {
  if (kdev.length !== 32 || ksrv.length !== 32) throw new Error('Bad key.');
  const ikm = new Uint8Array(64);
  ikm.set(kdev, 0);
  ikm.set(ksrv, 32);
  const hk = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveKey']);
  ikm.fill(0);
  return aesKey(hk, 'vault-pin-kek-v1');
}

// Face ID / Touch ID: the device's secure hardware returns a secret only after a successful
// face or fingerprint check (WebAuthn PRF). That secret becomes the wrapping key.
export async function bioKek(secret) {
  const bytes = new Uint8Array(secret);
  if (bytes.length < 32) throw new Error('Bad key.');
  const hk = await crypto.subtle.importKey('raw', bytes, 'HKDF', false, ['deriveKey']);
  return aesKey(hk, 'vault-bio-kek-v1');
}

/* ---------- Recovery key ---------- */

// 160 random bits shown as 8 groups of 4 characters. No I, L, O or U, to avoid misreading.
const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export function generateRecoveryCode() {
  const bytes = randomBytes(20);
  let bits = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i < 160; i += 5) out += B32[parseInt(bits.slice(i, i + 5), 2)];
  return out.match(/.{4}/g).join('-');
}

// The secret key: 25 characters, 125 random bits, shown in groups of five.
export function generateSecretKey() {
  const bytes = randomBytes(16);
  let bits = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i < 125; i += 5) out += B32[parseInt(bits.slice(i, i + 5), 2)];
  return out.match(/.{5}/g).join('-');
}
export function normalizeSecretKey(input) {
  const s = String(input).toUpperCase().replace(/[^0-9A-Z]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (s.length !== 25 || [...s].some((c) => !B32.includes(c))) throw new Error('bad_secret_key');
  return s;
}
export const formatSecretKey = (input) => normalizeSecretKey(input).match(/.{5}/g).join('-');

export function normalizeRecoveryCode(input) {
  const s = String(input).toUpperCase().replace(/[^0-9A-Z]/g, '').replace(/O/g, '0').replace(/[IL]/g, '1');
  if (s.length !== 32 || [...s].some((c) => !B32.includes(c))) throw new Error('bad_recovery_code');
  return s;
}

// The recovery code has 160 bits of entropy, so a plain HKDF is enough (no slow hashing needed).
export async function deriveRecoveryKeys(code, username) {
  const hk = await crypto.subtle.importKey('raw', te.encode(normalizeRecoveryCode(code)), 'HKDF', false, ['deriveKey', 'deriveBits']);
  const salt = te.encode('vault-recovery|' + username);
  const kek = await aesKey(hk, 'vault-rec-kek-v1', salt);
  const authBits = await crypto.subtle.deriveBits(hkdfParams('vault-rec-auth-v1', salt), hk, 256);
  return { kek, auth: b64.enc(new Uint8Array(authBits)) };
}

/* ---------- Vault encryption (AES-256-GCM) ---------- */

const aad = (username) => te.encode('vault-v1|' + username);

// Raised whenever entries gain a field that an older copy of the app would silently drop.
// A device running older code then refuses to open (and overwrite) a newer vault and asks for a reload.
export const VAULT_FORMAT = 5;

export async function encryptVault(encKey, username, items) {
  const iv = randomBytes(12); // fresh nonce on every save
  const pt = te.encode(JSON.stringify({ fmt: VAULT_FORMAT, items }));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(username) }, encKey, pt);
  return JSON.stringify({ v: 1, iv: b64.enc(iv), ct: b64.enc(new Uint8Array(ct)) });
}

export async function decryptVault(encKey, username, blob) {
  const o = JSON.parse(blob);
  if (o.v !== 1) throw new Error('Unknown vault version.');
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64.dec(o.iv), additionalData: aad(username) }, encKey, b64.dec(o.ct));
  const data = JSON.parse(td.decode(pt));
  if (Number.isInteger(data.fmt) && data.fmt > VAULT_FORMAT) throw new Error('newer_format');
  return sanitizeItems(data.items);
}

/* ---------- Authenticator codes stored in entries (TOTP, RFC 6238) ---------- */

const B32_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// Accepts the key a website shows during two-factor setup, or the otpauth:// link behind its QR code.
// Returns the bare key in upper case, or '' for empty input.
export function normalizeTotp(input) {
  const raw = String(input ?? '').trim();
  if (!raw) return '';
  let key = raw;
  if (/^otpauth:/i.test(raw)) {
    if (!/^otpauth:\/\/totp\//i.test(raw)) throw new Error('totp_unsupported');
    const param = (name) => {
      const m = raw.match(new RegExp('[?&]' + name + '=([^&#]*)', 'i'));
      return m ? decodeURIComponent(m[1]) : '';
    };
    key = param('secret');
    // Only the settings nearly every site uses are supported: SHA-1, 6 digits, 30 seconds.
    if ((param('algorithm') || 'SHA1').toUpperCase() !== 'SHA1' || (param('digits') || '6') !== '6' || (param('period') || '30') !== '30') {
      throw new Error('totp_unsupported');
    }
  }
  key = key.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase();
  if (!/^[A-Z2-7]{16,128}$/.test(key)) throw new Error('bad_totp_secret');
  return key;
}

function b32Bytes(key) {
  let bits = '';
  for (const c of key) bits += B32_STD.indexOf(c).toString(2).padStart(5, '0');
  const out = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  return out;
}

// The current 6-digit code and how many seconds it stays valid.
export async function totpNow(key, nowMs = Date.now()) {
  const step = Math.floor(nowMs / 30000);
  const msg = new Uint8Array(8);
  new DataView(msg.buffer).setUint32(4, step >>> 0);
  new DataView(msg.buffer).setUint32(0, Math.floor(step / 0x100000000));
  const k = await crypto.subtle.importKey('raw', b32Bytes(normalizeTotp(key)), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, msg));
  const o = h[19] & 0x0f;
  const n = (((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1000000;
  return { code: String(n).padStart(6, '0'), left: 30 - Math.floor((nowMs / 1000) % 30) };
}

/* ---------- List order ---------- */

// Favourites first, then the entries used most recently on this device, then everything else by name.
// recents maps entry id to the time it was last used here. Returns [{ label, items }] with empty groups left out.
export function groupForList(items, recents = {}, maxRecent = 5) {
  const byName = (a, b) => (a.title || '').localeCompare(b.title || '', undefined, { sensitivity: 'base' });
  const favs = items.filter((it) => it.fav).sort(byName);
  const rest = items.filter((it) => !it.fav);
  const recent = rest.filter((it) => recents[it.id] > 0).sort((a, b) => recents[b.id] - recents[a.id]).slice(0, maxRecent);
  const inRecent = new Set(recent.map((it) => it.id));
  const others = rest.filter((it) => !inRecent.has(it.id)).sort(byName);
  return [
    { label: 'Favourites', items: favs },
    { label: 'Recently used', items: recent },
    { label: favs.length || recent.length ? 'All passwords' : '', items: others },
  ].filter((g) => g.items.length);
}

/* ---------- Field rules ---------- */

// Characters that never belong in a credential: control codes, zero-width characters and
// text-direction overrides (used to disguise text).
const HIDDEN_SRC = '\\u0000-\\u001f\\u007f-\\u009f\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u2069\\ufeff';
const NOTES_SRC = '\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f-\\u009f\\u200b-\\u200f\\u2028-\\u202e\\u2060-\\u2069\\ufeff';
const hidden = (v) => new RegExp('[' + HIDDEN_SRC + ']').test(v);
const hiddenNotes = (v) => new RegExp('[' + NOTES_SRC + ']').test(v); // notes may keep line breaks and tabs
export const LIMITS = Object.freeze({ title: 100, username: 254, password: 256, url: 2048, notes: 5000 });

// Returns '' for empty input or a normalized http(s) address. Anything else (javascript:, data:, file:) is refused.
export function normalizeUrl(input) {
  const raw = String(input ?? '').trim();
  if (!raw) return '';
  if (raw.length > LIMITS.url || hidden(raw) || /\s/.test(raw)) throw new Error('bad_url');
  let u;
  try { u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : 'https://' + raw); } catch { throw new Error('bad_url'); }
  if ((u.protocol !== 'https:' && u.protocol !== 'http:') || !u.hostname.includes('.') || u.username || u.password) throw new Error('bad_url');
  return u.href;
}

// Checks what was typed into the entry form. Throws an error code naming the first problem.
/* ---------- Tags ---------- */

export const TAG_MAX = 6;     // per entry
export const TAG_LEN = 24;    // characters per tag
// Accepts what was typed ("Work, Banking") or a stored list. Returns a clean list: trimmed, single spaces,
// no repeats (ignoring upper and lower case). strict = true refuses what does not fit instead of trimming it.
export function normalizeTags(input, strict = false) {
  const parts = Array.isArray(input) ? input : String(input ?? '').split(/[,;\n]/);
  const out = [];
  const seen = new Set();
  for (const raw of parts) {
    if (typeof raw !== 'string') continue;
    let tag = raw.replace(new RegExp('[' + HIDDEN_SRC + '<>]', 'g'), ' ').replace(/\s+/g, ' ').trim();
    if (!tag) continue;
    if ([...tag].length > TAG_LEN) {
      if (strict) throw new Error('bad_tags');
      tag = [...tag].slice(0, TAG_LEN).join('').trim();
    }
    const key = tag.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(tag);
  }
  if (out.length > TAG_MAX) {
    if (strict) throw new Error('too_many_tags');
    out.length = TAG_MAX;
  }
  return out;
}
// Every tag in use on live entries with how many entries carry it, A to Z. Spelling follows the first entry seen.
export function allTags(items) {
  const map = new Map();
  for (const it of items) {
    if (it.deleted || it.trashedAt) continue;
    for (const tag of it.tags || []) {
      const key = tag.toLowerCase();
      if (!map.has(key)) map.set(key, { tag, count: 0 });
      map.get(key).count++;
    }
  }
  return [...map.values()].sort((a, b) => a.tag.localeCompare(b.tag, undefined, { sensitivity: 'base' }));
}
export const hasTag = (it, tag) => (it.tags || []).some((t) => t.toLowerCase() === String(tag).toLowerCase());

export function validateEntry(d) {
  const title = String(d.title ?? '').trim();
  const username = String(d.username ?? '').trim();
  const password = String(d.password ?? '');
  const notes = String(d.notes ?? '');
  if (!title) throw new Error('need_title');
  if (title.length > LIMITS.title || hidden(title)) throw new Error('bad_title');
  if (username.length > LIMITS.username || hidden(username) || /[\s<>"`\\]/.test(username)) throw new Error('bad_username_field');
  if (!password) throw new Error('need_password');
  if (password.length > LIMITS.password || hidden(password)) throw new Error('bad_password');
  if (password !== password.trim()) throw new Error('password_spaces');
  if (notes.length > LIMITS.notes || hiddenNotes(notes)) throw new Error('bad_notes');
  const out = { title, username, password, url: normalizeUrl(d.url), notes };
  const totp = normalizeTotp(d.totp);
  if (totp) out.totp = totp;
  const tags = normalizeTags(d.tags, true);
  if (tags.length) out.tags = tags;
  return out;
}

// Everything read from the server, the device copy or a backup file passes through here:
// unknown fields are dropped, text is cleaned and cut to length, unsafe addresses are blanked.
// How many earlier passwords an entry remembers. They live inside the encrypted entry like everything else.
export const PW_HISTORY = 5;
// The history an entry should carry once its password has been replaced: the outgoing password goes on top.
// Changing a password to itself, or to and from blank, adds nothing.
export function pushPasswordHistory(prev, nextPassword) {
  const hist = Array.isArray(prev.hist) ? prev.hist : [];
  if (!prev.password || prev.password === nextPassword) return hist;
  const at = prev.pwAt || prev.updatedAt || 0;
  return [{ p: prev.password, at }, ...hist.filter((h) => h.p !== prev.password)].slice(0, PW_HISTORY);
}

export function sanitizeItems(items) {
  const out = [];
  const seen = new Set();
  const text = (v, max, src = HIDDEN_SRC) => (typeof v === 'string' ? v.replace(new RegExp('[' + src + ']', 'g'), '').slice(0, max) : '');
  const time = (v) => (Number.isFinite(v) && v > 0 ? Math.floor(v) : 0);
  for (const it of Array.isArray(items) ? items : []) {
    if (!it || typeof it !== 'object' || typeof it.id !== 'string' || !/^[A-Za-z0-9_+/=-]{1,64}$/.test(it.id) || seen.has(it.id)) continue;
    seen.add(it.id);
    if (it.deleted === true) { out.push({ id: it.id, deleted: true, updatedAt: time(it.updatedAt) }); continue; }
    let url = '';
    try { url = normalizeUrl(it.url); } catch { /* blank it */ }
    const clean = {
      id: it.id,
      title: text(it.title, LIMITS.title).trim(),
      username: text(it.username, LIMITS.username).trim(),
      password: text(it.password, LIMITS.password),
      url,
      notes: text(it.notes, LIMITS.notes, NOTES_SRC),
      createdAt: time(it.createdAt),
      updatedAt: time(it.updatedAt),
      deleted: false,
    };
    // Optional fields are present only when set, so older entries keep their exact shape.
    if (it.fav === true) clean.fav = true;
    if (it.prot === true) clean.prot = true; // asks who is holding the device again before it opens
    if (time(it.trashedAt)) clean.trashedAt = time(it.trashedAt); // in Recently deleted since this time
    if (time(it.pwAt)) clean.pwAt = time(it.pwAt);                // when the password itself was last set
    try { const key = normalizeTotp(it.totp); if (key) clean.totp = key; } catch { /* drop an unusable key */ }
    const tags = normalizeTags(Array.isArray(it.tags) ? it.tags : []);
    if (tags.length) clean.tags = tags;
    // Earlier passwords of this entry, newest first: { p: the password, at: when it was set }.
    const hist = (Array.isArray(it.hist) ? it.hist : [])
      .filter((h) => h && typeof h === 'object')
      .map((h) => ({ p: text(h.p, LIMITS.password), at: time(h.at) }))
      .filter((h) => h.p)
      .slice(0, PW_HISTORY);
    if (hist.length) clean.hist = hist;
    out.push(clean);
  }
  return out;
}

/* ---------- Sync merge ---------- */

// Per-entry last-write-wins. Deletions are kept as tombstones so they sync too.
export function mergeItems(local, remote) {
  const map = new Map();
  for (const it of remote) map.set(it.id, it);
  for (const it of local) {
    const other = map.get(it.id);
    if (!other || (it.updatedAt || 0) > (other.updatedAt || 0)) map.set(it.id, it);
  }
  return [...map.values()];
}

export function newId() {
  return crypto.randomUUID ? crypto.randomUUID() : b64.enc(randomBytes(16));
}

/* ---------- Generator ---------- */

// Unbiased integer in [0, n) using rejection sampling.
export function randomInt(n) {
  if (!(n > 0) || n > 0xffffffff) throw new Error('range');
  const limit = Math.floor(0x100000000 / n) * n;
  const buf = new Uint32Array(1);
  do { crypto.getRandomValues(buf); } while (buf[0] >= limit);
  return buf[0] % n;
}

export const CHARSETS = Object.freeze({
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.?/',
  // The few symbols nearly every site accepts. Many sign-up forms reject brackets, slashes and the like.
  simple: '!@#$&*',
});

export function generatePassword({ length = 20, lower = true, upper = true, digits = true, symbols = true, simple = false } = {}) {
  const sets = [];
  if (lower) sets.push(CHARSETS.lower);
  if (upper) sets.push(CHARSETS.upper);
  if (digits) sets.push(CHARSETS.digits);
  if (symbols) sets.push(simple ? CHARSETS.simple : CHARSETS.symbols);
  if (!sets.length) sets.push(CHARSETS.lower);
  length = Math.max(sets.length, Math.min(128, length | 0));
  const pool = sets.join('');
  for (;;) {
    let out = '';
    for (let i = 0; i < length; i++) out += pool[randomInt(pool.length)];
    // Re-roll whole candidates until every chosen set is present (keeps the result uniform).
    if (sets.every((s) => [...out].some((c) => s.includes(c)))) {
      return { value: out, bits: Math.round(length * Math.log2(pool.length)) };
    }
  }
}

export function generatePassphrase({ words = 6, separator = '-', capitalize = false, number = false } = {}) {
  words = Math.max(3, Math.min(12, words | 0));
  const parts = [];
  for (let i = 0; i < words; i++) {
    let w = WORDS[randomInt(WORDS.length)];
    if (capitalize) w = w[0].toUpperCase() + w.slice(1);
    parts.push(w);
  }
  let bits = words * Math.log2(WORDS.length);
  if (number) { parts.push(String(randomInt(10))); bits += Math.log2(10); }
  return { value: parts.join(separator), bits: Math.round(bits) };
}

/* ---------- Strength estimate for stored passwords ---------- */

export function estimateBits(pw) {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 32;
  const unique = new Set(pw).size;
  // Repeated characters add little, so count unique characters at full value and repeats at a quarter.
  const effective = unique + (pw.length - unique) * 0.25;
  return Math.round(effective * Math.log2(pool || 1));
}

export const isWeak = (pw, minLen = 12) => pw.length < minLen || estimateBits(pw) < 60;

/* ---------- Leak check (Have I Been Pwned, k-anonymity) ---------- */

export async function sha1Hex(str) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-1', te.encode(str)));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

export function parseRange(text, suffix) {
  for (const line of text.split('\n')) {
    const [suf, count] = line.trim().split(':');
    if (suf && suf.toUpperCase() === suffix) return parseInt(count, 10) || 0;
  }
  return 0;
}

// Only the first 5 characters of the SHA-1 hash leave the device.
// Returns how many times the password appears in known breaches (0 = not found).
export async function pwnedCount(password, fetchFn = fetch) {
  const hash = await sha1Hex(password);
  const res = await fetchFn('https://api.pwnedpasswords.com/range/' + hash.slice(0, 5), {
    credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store',
  });
  if (!res.ok) throw new Error('Leak check service unavailable (' + res.status + ').');
  return parseRange(await res.text(), hash.slice(5));
}

export function findReused(items) {
  const byPw = new Map();
  for (const it of items) {
    if (it.deleted || it.trashedAt || !it.password) continue;
    if (!byPw.has(it.password)) byPw.set(it.password, []);
    byPw.get(it.password).push(it);
  }
  return [...byPw.values()].filter((g) => g.length > 1);
}

/* ---------- Access log helpers ---------- */

// Turns a browser's user-agent text into something readable, such as "iPhone · Safari".
export function describeDevice(ua) {
  const s = String(ua || '');
  const device = /iPhone/.test(s) ? 'iPhone' : /iPad/.test(s) ? 'iPad' : /Android/.test(s) ? 'Android'
    : /Macintosh|Mac OS X/.test(s) ? 'Mac' : /Windows/.test(s) ? 'Windows PC' : /CrOS/.test(s) ? 'Chromebook'
      : /Linux/.test(s) ? 'Linux' : 'Unknown device';
  const browser = /Edg\//.test(s) ? 'Edge' : /OPR\//.test(s) ? 'Opera' : /Firefox\/|FxiOS/.test(s) ? 'Firefox'
    : /CriOS|Chrome\//.test(s) ? 'Chrome' : /Safari\//.test(s) ? 'Safari'
      : /curl|python|wget|bot|http/i.test(s) ? 'Script or tool' : 'Unknown browser';
  return device + ' · ' + browser;
}

// kind: ok (normal), fail (someone got it wrong), change (a security setting changed), save (vault edits)
export const LOG_EVENTS = Object.freeze({
  register: ['Account created', 'change'],
  login_ok: ['Signed in with master password', 'ok'],
  login_renew: ['Session renewed by the app (no password typed)', 'ok'],
  login_fail: ['Failed sign-in: wrong master password', 'fail'],
  logout: ['Signed out', 'ok'],
  pin_ok: ['Unlocked with PIN', 'ok'],
  pin_fail: ['Wrong PIN entered', 'fail'],
  pin_locked: ['PIN turned off after 3 wrong tries', 'fail'],
  pin_set: ['PIN unlock turned on', 'change'],
  pin_clear: ['PIN unlock turned off', 'change'],
  bio_ok: ['Unlocked with Face ID or Touch ID', 'ok'],
  bio_on: ['Face ID or Touch ID turned on', 'change'],
  bio_off: ['Face ID or Touch ID turned off', 'change'],
  rekey: ['Master password changed', 'change'],
  recovery_set: ['Recovery key created', 'change'],
  recovery_clear: ['Recovery key removed', 'change'],
  recover_ok: ['Account recovered with the recovery key', 'change'],
  recover_fail: ['Failed recovery attempt: wrong recovery key', 'fail'],
  save: ['Vault changes saved', 'save'],
  restore: ['Vault restored from a device after the server copy went backwards', 'change'],
  rollback_seen: ['A device found an older or swapped vault copy on the server', 'fail'],
  totp_on: ['Two-factor sign-in turned on', 'change'],
  totp_off: ['Two-factor sign-in turned off', 'change'],
  totp_fail: ['Wrong authenticator code after a correct master password', 'fail'],
  device_trusted: ['New device approved with an authenticator code', 'change'],
  device_off: ['A device was signed out from another device', 'change'],
  device_new: ['Signed in on a new device', 'change'],
  backup_used: ['Signed in with a two-factor backup code', 'change'],
  backup_new: ['New two-factor backup codes created', 'change'],
  sk_on: ['Secret key turned on', 'change'],
  sk_off: ['Secret key turned off', 'change'],
  device_off_all: ['All other devices signed out', 'change'],
  policy_set: ['Password rules changed', 'change'],
  export_plain: ['Passwords exported as a plain file', 'change'],
  export_data: ['Account data file downloaded', 'ok'],
  backup_drill: ['Backup test-opened', 'ok'],
  account_deleted: ['Account deleted', 'change'],
  gate_fail: ['Wrong answer at a protected entry', 'fail'],
  key_add: ['Security key added', 'change'],
  key_remove: ['Security key removed', 'change'],
  key_used: ['New device approved with a security key', 'ok'],
  key_fail: ['Security key check failed', 'fail'],
  history_restore: ['Vault restored to an earlier version', 'change'],
  device_refused: ['A signed-out device tried to connect and was refused', 'fail'],
  login_blocked: ['Sign-in blocked for 15 minutes after 5 wrong tries', 'fail'],
  recover_blocked: ['Recovery blocked for 15 minutes after 5 wrong tries', 'fail'],
  // The lines below reach only the server owner: attempts on names that do not exist or on other accounts.
  login_fail_unknown: ['Failed sign-in: no account with that username', 'fail'],
  login_blocked_unknown: ['Sign-in blocked for 15 minutes: repeated tries on a username that does not exist', 'fail'],
  login_bad_name: ['Failed sign-in: text that cannot be a username', 'fail'],
  recover_fail_unknown: ['Failed recovery attempt: no recovery key for that username', 'fail'],
  recover_blocked_unknown: ['Recovery blocked for 15 minutes: repeated tries on an unknown username', 'fail'],
  register_bad_invite: ['Sign-up attempt with a wrong invite code', 'fail'],
});

// type: all | signin | fail | change | save.  days: 0 means no time limit.
export function filterLog(entries, { type = 'all', days = 0, text = '', now = Date.now() } = {}) {
  const q = text.trim().toLowerCase();
  const since = days > 0 ? now / 1000 - days * 86400 : 0;
  return entries.filter((en) => {
    const [label, kind] = LOG_EVENTS[en.e] || ['Other activity', 'ok'];
    if (type === 'signin' && !['login_ok', 'pin_ok', 'bio_ok', 'logout', 'register'].includes(en.e)) return false;
    if (type !== 'all' && type !== 'signin' && kind !== type) return false;
    if (en.t < since) return false;
    return !q || [label, en.ip, describeDevice(en.ua), en.ua, en.u || '', en.where || ''].some((v) => String(v).toLowerCase().includes(q));
  });
}

/* ---------- Import from other password managers (CSV) ---------- */

// Reads CSV text into rows of cells. Handles quoted cells, doubled quotes, commas and line breaks inside quotes.
export function parseCsv(text) {
  const src = String(text).replace(/^﻿/, '');
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (quoted) {
      if (c === '"') {
        if (src[i + 1] === '"') { cell += '"'; i++; } else quoted = false;
      } else cell += c;
    } else if (c === '"' && cell === '') quoted = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && src[i + 1] === '\n') i++;
      row.push(cell);
      cell = '';
      if (row.some((v) => v !== '')) rows.push(row);
      row = [];
    } else cell += c;
  }
  row.push(cell);
  if (row.some((v) => v !== '')) rows.push(row);
  return rows;
}

// Column names used by Google/Chrome, Safari and iCloud, Firefox, Edge, Bitwarden, 1Password, LastPass, Dashlane and NordPass.
const CSV_COLUMNS = {
  title: ['name', 'title', 'account', 'item name', 'site name'],
  url: ['url', 'website', 'login_uri', 'web site', 'uri', 'login url', 'site', 'origin'],
  username: ['username', 'login_username', 'user name', 'login', 'email', 'user', 'login name'],
  password: ['password', 'login_password', 'pass'],
  notes: ['note', 'notes', 'extra', 'comment', 'comments'],
  totp: ['login_totp', 'otpauth', 'totp', 'otp', 'one-time password'],
  tags: ['folder', 'grouping', 'group', 'tags', 'tag', 'category'],
};

// Turns an export file into entries. existing = entries already in the vault, used to skip duplicates.
// Returns { items, duplicates, skipped: [{ line, reason }] } and throws 'csv_no_password_column' for a file it cannot read.
export function importCsv(text, existing = []) {
  const rows = parseCsv(text);
  if (rows.length < 2) throw new Error('csv_empty');
  const header = rows[0].map((h) => h.trim().toLowerCase());
  const col = {};
  for (const [field, names] of Object.entries(CSV_COLUMNS)) col[field] = header.findIndex((h) => names.includes(h));
  if (col.password < 0) throw new Error('csv_no_password_column');
  if (rows.length > 5001) throw new Error('csv_too_big');
  const keyOf = (it) => [it.url || it.title.toLowerCase(), it.username.toLowerCase(), it.password].join('\u0001');
  const seen = new Set(existing.filter((it) => !it.deleted && !it.trashedAt).map(keyOf));
  const items = [];
  const skipped = [];
  let duplicates = 0;
  const now = Date.now();
  rows.slice(1).forEach((r, n) => {
    const get = (f) => (col[f] >= 0 ? String(r[col[f]] ?? '') : '');
    const password = get('password');
    if (!password.trim()) { skipped.push({ line: n + 2, reason: 'no password' }); return; }
    if (password.length > LIMITS.password) { skipped.push({ line: n + 2, reason: 'password longer than 256 characters' }); return; }
    let url = '';
    try { url = normalizeUrl(get('url')); } catch { /* app links such as android:// have no web address */ }
    let title = get('title').trim();
    if (!title && url) title = new URL(url).hostname.replace(/^www\./, '');
    if (!title) title = get('username').trim() || 'Imported entry';
    // sanitizeItems applies the same cleaning as every other data source.
    const [clean] = sanitizeItems([{
      id: newId(), title, username: get('username'), password, url, notes: get('notes'), totp: get('totp'), tags: normalizeTags(get('tags').replace(/[\\/]/g, ',')), createdAt: now, updatedAt: now,
    }]);
    if (!clean.password) { skipped.push({ line: n + 2, reason: 'no usable password' }); return; }
    const key = keyOf(clean);
    if (seen.has(key)) { duplicates++; return; }
    seen.add(key);
    items.push(clean);
  });
  return { items, duplicates, skipped };
}

/* ---------- Rollback detection ---------- */

// The access log is a chain: each entry carries its number, the fingerprint of the entry before it, and its own
// fingerprint over every field. The app recomputes all of them instead of taking the server's word for it.
export const auditHash = (e) => sha256Hex([e.n, e.t, e.e, e.ip, e.ua, e.u === undefined ? '' : e.u, e.p].join('\n'));

// Checks the entries the server sent (any order). `remembered` is the newest entry this device saw last time,
// { n, h }, or null. Returns what was found:
//   ok        every fingerprint is right and the log continues from what this device remembers
//   empty     nothing to check yet
//   broken    an entry was changed, or one is missing from the middle (at = its number)
//   rewritten the entry this device remembers now has a different fingerprint
//   truncated the log ends before the entry this device remembers
// `head` is the newest checked entry, to remember for next time. `legacy` counts entries from before the chain.
export async function verifyLog(entries, remembered = null) {
  const own = entries.filter((e) => e.s !== 'server');
  const chain = own.filter((e) => Number.isInteger(e.n) && typeof e.h === 'string').sort((a, b) => a.n - b.n);
  const out = { state: 'ok', checked: 0, legacy: own.length - chain.length, head: null, at: null, server: 0 };
  let prev = null;
  for (const e of chain) {
    const linked = !prev || (e.n === prev.n + 1 && e.p === prev.h);
    if (!linked || (await auditHash(e)) !== e.h) return { ...out, state: 'broken', at: linked ? e.n : prev.n + 1 };
    prev = e;
    out.checked++;
  }
  // The server-wide entries (owner only) arrive with gaps, because attempts on this account are listed above.
  // Each is still checked on its own, and against its neighbour where the numbers run on.
  const others = entries.filter((e) => e.s === 'server' && Number.isInteger(e.n) && typeof e.h === 'string').sort((a, b) => a.n - b.n);
  prev = null;
  for (const e of others) {
    if ((await auditHash(e)) !== e.h || (prev && e.n === prev.n + 1 && e.p !== prev.h)) return { ...out, state: 'broken', at: e.n, where: 'server' };
    prev = e;
    out.server++;
  }
  if (chain.length) out.head = { n: chain[chain.length - 1].n, h: chain[chain.length - 1].h };
  if (remembered && Number.isInteger(remembered.n)) {
    if (!chain.length || remembered.n > out.head.n) return { ...out, state: 'truncated', at: remembered.n };
    const same = chain.find((e) => e.n === remembered.n);
    if (same && same.h !== remembered.h) return { ...out, state: 'rewritten', at: remembered.n };
  }
  if (!chain.length && !others.length) out.state = 'empty';
  return out;
}

export async function sha256Hex(text) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', te.encode(text)));
  return [...d].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Compares what this device last saw with what the server now offers.
// 'older'   the server's version number went backwards (an old copy was put back)
// 'swapped' same version number, different content
// null      normal: the server copy is the same or newer
export function checkRollback(localRev, localHash, remoteRev, remoteHash) {
  if (remoteRev < localRev) return 'older';
  if (remoteRev === localRev && localHash && remoteHash !== localHash) return 'swapped';
  return null;
}

/* ---------- Two-factor sign-in ---------- */

const B32_RFC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// A new 160-bit authenticator secret, in the base32 form authenticator apps expect.
export function newTotpSecret() {
  let bits = '';
  for (const b of randomBytes(20)) bits += b.toString(2).padStart(8, '0');
  let out = '';
  for (let i = 0; i < 160; i += 5) out += B32_RFC[parseInt(bits.slice(i, i + 5), 2)];
  return out;
}

// The address a QR code or "add to authenticator" link carries.
export function otpauthUri(secret, username, issuer = 'Vault') {
  return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(username)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

/* ---------- Recently deleted ---------- */

export const TRASH_DAYS = 30;
const DAY = 86400000;

// Entries that have sat in Recently deleted for 30 days are removed for good. What remains is a small
// marker (id and time) so the removal reaches the other devices.
export function purgeTrash(items, now = Date.now()) {
  let purged = 0;
  const out = items.map((it) => {
    if (it.deleted || !it.trashedAt || now - it.trashedAt < TRASH_DAYS * DAY) return it;
    purged++;
    return { id: it.id, deleted: true, updatedAt: now };
  });
  return { items: out, purged };
}
export const trashDaysLeft = (it, now = Date.now()) => Math.max(0, Math.ceil((it.trashedAt + TRASH_DAYS * DAY - now) / DAY));

/* ---------- Health summary ---------- */

export const OLD_DAYS = 365;

// Everything the Health tab can say without contacting anyone. breach = results of the last breach check
// kept on this device as { id: [timesSeen, updatedAtWhenChecked] }; a result is ignored once its entry has been edited.
export function healthFindings(items, breach = {}, now = Date.now(), minLen = 12) {
  const liveItems = items.filter((it) => !it.deleted && !it.trashedAt && it.password);
  const leaked = liveItems.filter((it) => Array.isArray(breach[it.id]) && breach[it.id][0] > 0 && breach[it.id][1] === it.updatedAt)
    .map((it) => ({ it, count: breach[it.id][0] }));
  const reused = findReused(liveItems);
  const weak = liveItems.filter((it) => isWeak(it.password, minLen));
  const old = liveItems.filter((it) => it.pwAt > 0 && now - it.pwAt > OLD_DAYS * DAY);
  const ids = new Set([...leaked.map((x) => x.it.id), ...reused.flat().map((it) => it.id), ...weak.map((it) => it.id), ...old.map((it) => it.id)]);
  return { leaked, reused, weak, old, total: ids.size, checked: liveItems.length };
}

/* ---------- Breached sites ---------- */

// Compares the websites saved in the vault with the public catalogue of breached sites, on the device.
// It answers "has this site had a known breach, and is my password older than it?". It cannot say whether this
// person's own account was in the breach: that needs a lookup by email address, which the app does not do.
//   level 'high'   the breach exposed passwords and the saved password was set before it
//   level 'check'  the breach exposed passwords and the age of the saved password is unknown (imported entries)
//   level 'info'   the password was changed since, or the breach did not expose passwords
// `breaches` is the trimmed list from the server: { n, t, d, b, pw, dc, c, v }.
export function siteHost(it) {
  if (!it || !it.url) return '';
  try { return new URL(it.url).hostname.toLowerCase().replace(/^www\./, ''); } catch { return ''; }
}
const SITE_RANK = { info: 0, check: 1, high: 2 };
export function breachedSites(items, breaches) {
  const byDomain = new Map();
  const byName = new Map();
  for (const b of Array.isArray(breaches) ? breaches : []) {
    if (!b || typeof b.d !== 'string' || !b.d) continue;
    if (!byDomain.has(b.d)) byDomain.set(b.d, []);
    byDomain.get(b.d).push(b);
    for (const name of [b.t, b.n]) {
      const k = String(name || '').trim().toLowerCase();
      if (k.length < 3) continue;
      if (!byName.has(k)) byName.set(k, new Set());
      byName.get(k).add(b);
    }
  }
  const out = [];
  for (const it of items) {
    if (it.deleted || it.trashedAt || !it.password) continue;
    const host = siteHost(it);
    const found = new Set();
    if (host) {
      // the saved site itself, or any parent of it: login.example.com matches a breach of example.com
      const parts = host.split('.');
      for (let i = 0; i < parts.length - 1; i++) for (const b of byDomain.get(parts.slice(i).join('.')) || []) found.add(b);
    } else {
      // no website saved: fall back to an exact match on the entry's name
      for (const b of byName.get(String(it.title || '').trim().toLowerCase()) || []) found.add(b);
    }
    if (!found.size) continue;
    const since = it.pwAt > 0 ? it.pwAt : 0;
    const hits = [...found].map((b) => {
      const when = Date.parse(b.b + 'T00:00:00Z');
      const changed = since > 0 && since > when + DAY;
      const level = !b.pw || changed ? 'info' : (since > 0 ? 'high' : 'check');
      return { name: b.t || b.n, domain: b.d, date: b.b, when, pw: !!b.pw, classes: b.dc || [], changed, level };
    }).sort((a, b) => SITE_RANK[b.level] - SITE_RANK[a.level] || b.when - a.when);
    out.push({ it, hits, level: hits[0].level });
  }
  return out.sort((a, b) => SITE_RANK[b.level] - SITE_RANK[a.level] || b.hits[0].when - a.hits[0].when || String(a.it.title).localeCompare(String(b.it.title)));
}
export const breachMonth = (date) => {
  const [y, m] = String(date).split('-').map(Number);
  return `${['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'][m - 1] || ''} ${y}`.trim();
};
// The entries that need a new password because of a breached site, grouped by the email or username they sign in with.
export function sitesByAccount(matches) {
  const groups = new Map();
  for (const m of matches) {
    if (m.level === 'info') continue;
    const key = String(m.it.username || '').trim().toLowerCase();
    if (!groups.has(key)) groups.set(key, { account: String(m.it.username || '').trim(), rows: [] });
    groups.get(key).rows.push(m);
  }
  return [...groups.values()].sort((a, b) => b.rows.length - a.rows.length || a.account.localeCompare(b.account));
}

// Which entries to change first. A score per entry from what is wrong with it, highest first:
// leaked password 50, breached site with an older password 40 (age unknown 20), reused 10 plus 3 per other entry
// sharing it up to 20, weak 10, and 15 more when the entry is marked protected, since those are the ones that matter.
export function changeFirst(items, breach = {}, matches = [], limit = 10, minLen = 12) {
  const f = healthFindings(items, breach, Date.now(), minLen);
  const score = new Map();
  const bump = (it, pts, why) => {
    if (!score.has(it.id)) score.set(it.id, { it, score: 0, why: [] });
    const s = score.get(it.id); s.score += pts; s.why.push(why);
  };
  for (const { it } of f.leaked) bump(it, 50, 'leaked password');
  for (const m of matches) {
    if (m.level === 'high') bump(m.it, 40, `${m.hits[0].name} breach, ${breachMonth(m.hits[0].date)}`);
    else if (m.level === 'check') bump(m.it, 20, `${m.hits[0].name} breach, ${breachMonth(m.hits[0].date)}`);
  }
  for (const g of f.reused) for (const it of g) bump(it, 10 + Math.min(20, 3 * (g.length - 1)), `shared by ${g.length} entries`);
  for (const it of f.weak) bump(it, 10, 'weak');
  for (const s of score.values()) if (s.it.prot) { s.score += 15; s.why.push('protected entry'); }
  return [...score.values()].sort((a, b) => b.score - a.score || String(a.it.title).localeCompare(String(b.it.title))).slice(0, limit);
}

/* ---------- Privacy and recovery ---------- */

// Every saved entry as a plain CSV, for moving to another password manager. The columns are ones that this app and
// the common managers read back. Values are written exactly as stored: a password must not be altered to suit a
// spreadsheet, so this file is for importing, not for opening in one.
export const EXPORT_COLUMNS = ['name', 'url', 'username', 'password', 'note', 'totp', 'tags'];
export function itemsToCsv(items) {
  const cell = (v) => '"' + String(v ?? '').replace(/"/g, '""') + '"';
  const rows = items.filter((it) => !it.deleted && !it.trashedAt)
    .sort((a, b) => String(a.title).localeCompare(String(b.title), undefined, { sensitivity: 'base' }))
    .map((it) => [it.title, it.url, it.username, it.password, it.notes, it.totp, (it.tags || []).join(',')].map(cell).join(','));
  return [EXPORT_COLUMNS.join(','), ...rows].join('\r\n') + '\r\n';
}

// What a test-opened backup holds, set against the vault as it is now. Nothing is changed by this.
export function compareBackup(current, backup) {
  const alive = (list) => list.filter((it) => !it.deleted && !it.trashedAt);
  const now = new Map(alive(current).map((it) => [it.id, it]));
  const then = new Map(alive(backup).map((it) => [it.id, it]));
  let same = 0;
  let changed = 0;
  for (const [id, it] of then) {
    const cur = now.get(id);
    if (!cur) continue;
    if (['title', 'username', 'password', 'url', 'notes', 'totp'].every((k) => (cur[k] || '') === (it[k] || ''))) same++; else changed++;
  }
  return { entries: then.size, same, changed, onlyInBackup: [...then.keys()].filter((id) => !now.has(id)).length, onlyInVault: [...now.keys()].filter((id) => !then.has(id)).length };
}

// Everything the server holds about the account, in one readable file. It never contains a password, a key,
// a code or the vault's contents: those exist only encrypted, and the encrypted backup is the way to take them.
export function accountDataFile({ username, account, devices, log, versions, items, kdf, policy, now, build }) {
  const iso = (sec) => (sec ? new Date(sec * 1000).toISOString() : null);
  const a = account || {};
  return {
    format: 'vault-account-data-v1',
    generated: new Date(now).toISOString(),
    appBuild: String(build),
    about: 'A copy of what the server stores about this account. Passwords and all other vault contents are stored only in encrypted form and are not in this file; use "Download encrypted backup" for those.',
    account: {
      username,
      twoFactor: !!a.totp,
      backupCodesLeft: a.totp ? (a.backup || 0) : 0,
      securityKeys: (a.keys || []).map((k) => ({ name: k.name || '', added: iso(k.at), lastUsed: iso(k.last) })),
      recoveryKeySet: !!a.recovery,
      secretKeyOn: !!(kdf && kdf.sk),
      keyDerivation: kdf ? { algorithm: kdf.alg, memoryKiB: kdf.m, passes: kdf.t, parallelism: kdf.p } : null,
      passwordRules: policy ? { minLength: policy.minLen, noReuse: policy.reuse, notLeaked: policy.leaked, changedAfterSiteBreach: policy.sites, maxAgeDays: policy.maxAgeDays, saved: policy.at ? iso(policy.at) : null } : null,
    },
    devices: (devices || []).map((d) => ({ name: d.name || '', browser: d.ua || '', firstSeen: iso(d.first), lastSeen: iso(d.last), thisDevice: !!d.current, pin: !!d.pin })),
    accessLog: (log || []).filter((e) => e.s !== 'server').map((e) => ({ number: e.n ?? null, time: iso(e.t), event: e.e, label: (LOG_EVENTS[e.e] || [e.e])[0], ip: e.ip || '', browser: e.ua || '', place: e.where || '', fingerprint: e.h || null })),
    versionHistory: (versions || []).map((v) => ({ revision: v.rev, saved: iso(v.at), bytes: v.size })),
    vault: { entries: (items || []).filter((it) => !it.deleted && !it.trashedAt).length, inRecentlyDeleted: (items || []).filter((it) => !it.deleted && it.trashedAt).length, storedAs: 'AES-256-GCM encrypted blob; the server cannot read it' },
    storedOnServer: [
      'Account record: username, a verifier for the master sign-in (not the password), key-derivation settings, the wrapped vault key, two-factor settings, devices, password rules',
      'Encrypted vault and up to 35 earlier encrypted versions',
      'Access log: time, event, IP address and browser for each sign-in and change',
      'A PIN record per device that has a PIN (half of a key; useless without the device)',
    ],
    storedOnThisDeviceOnly: ['Unlocked vault while open', 'Quick-unlock data (PIN half, Face ID or Touch ID handle)', 'Secret key, if turned on', 'Breach check results, last backup date'],
  };
}

/* ---------- Clean up ---------- */

// Finds entries saved more than once. Two entries are the same account when they share a website (or, with no
// website saved, a name) and a username.
//   dupes      same account, same password, and nothing in the extra copy that the kept one lacks: safe to remove
//   review     same account saved with different passwords or different notes: a person has to choose
// Protected entries are never offered for removal here; they can only be deleted from the entry itself.
const accountKey = (it) => {
  const where = siteHost(it) || (it.title ? 'name:' + it.title.trim().toLowerCase() : '');
  return where ? where + '|' + String(it.username || '').trim().toLowerCase() : '';
};
const richness = (it) => (it.prot ? 8 : 0) + (it.fav ? 4 : 0) + (it.totp ? 4 : 0) + (it.notes ? 2 : 0) + (it.url ? 1 : 0) + ((it.tags || []).length ? 1 : 0) + ((it.hist || []).length ? 1 : 0);
export function cleanupPlan(items) {
  const groups = new Map();
  for (const it of items) {
    if (it.deleted || it.trashedAt || !it.password) continue;
    const k = accountKey(it);
    if (!k) continue;
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k).push(it);
  }
  const dupes = [];
  const review = [];
  for (const g of groups.values()) {
    if (g.length < 2) continue;
    const byPw = new Map();
    for (const it of g) { if (!byPw.has(it.password)) byPw.set(it.password, []); byPw.get(it.password).push(it); }
    const left = [];
    for (const same of byPw.values()) {
      same.sort((a, b) => richness(b) - richness(a) || (b.pwAt || 0) - (a.pwAt || 0) || b.updatedAt - a.updatedAt || a.id.localeCompare(b.id));
      const keep = same[0];
      const drop = [];
      left.push(keep);
      for (const it of same.slice(1)) {
        // a copy is only disposable when it holds nothing the kept one lacks
        const adds = it.prot || (it.notes && it.notes !== keep.notes) || (it.totp && it.totp !== keep.totp);
        if (adds) left.push(it); else drop.push(it);
      }
      if (drop.length) dupes.push({ keep, drop });
    }
    if (left.length > 1) review.push(left.sort((a, b) => (b.pwAt || 0) - (a.pwAt || 0) || b.updatedAt - a.updatedAt));
  }
  const byTitle = (a, b) => String(a.title).localeCompare(String(b.title));
  dupes.sort((a, b) => byTitle(a.keep, b.keep));
  review.sort((a, b) => byTitle(a[0], b[0]));
  return { dupes, review, dropCount: dupes.reduce((n, d) => n + d.drop.length, 0) };
}
// Moves many entries to Recently deleted in one go. Protected entries and anything not live are left alone.
export function trashMany(items, ids, now = Date.now()) {
  const want = new Set(ids);
  const done = [];
  const out = items.map((it) => {
    if (!want.has(it.id) || it.deleted || it.trashedAt || it.prot) return it;
    done.push(it.id);
    return { ...it, trashedAt: now, updatedAt: now };
  });
  return { items: out, done };
}
export function untrashMany(items, ids, now = Date.now()) {
  const want = new Set(ids);
  return items.map((it) => {
    if (!want.has(it.id) || it.deleted || !it.trashedAt) return it;
    const { trashedAt, ...kept } = it;
    return { ...kept, updatedAt: now };
  });
}

/* ---------- Password policy and risk register ---------- */

// The account's own password rules. Kept with the account on the server (they are not secret), so every device
// applies the same ones. No expiry by default: forced rotation is not recommended unless a password is compromised.
export const POLICY_LENGTHS = [8, 12, 14, 16, 20];
export const POLICY_AGES = [0, 365, 730];
export const POLICY_DEFAULT = Object.freeze({ minLen: 14, reuse: true, leaked: true, sites: true, maxAgeDays: 0, at: 0 });
export function normalizePolicy(p) {
  const d = POLICY_DEFAULT;
  if (!p || typeof p !== 'object') return { ...d };
  const flag = (v, dflt) => (typeof v === 'boolean' ? v : dflt);
  return {
    minLen: POLICY_LENGTHS.includes(p.minLen) ? p.minLen : d.minLen,
    reuse: flag(p.reuse, d.reuse), leaked: flag(p.leaked, d.leaked), sites: flag(p.sites, d.sites),
    maxAgeDays: POLICY_AGES.includes(p.maxAgeDays) ? p.maxAgeDays : d.maxAgeDays,
    at: Number.isFinite(p.at) && p.at > 0 ? p.at : 0,
  };
}
const years = (d) => (d === 365 ? '1 year' : `${d / 365} years`);
export function policyText(p) {
  return [`at least ${p.minLen} characters`, p.reuse && 'no password used twice', p.leaked && 'none found in leak lists',
    p.sites && 'changed after a breach of its site', p.maxAgeDays ? `changed every ${years(p.maxAgeDays)}` : 'no expiry'].filter(Boolean).join(', ');
}
// Which entries meet the rules. A rule that is on but could not be judged (breach check not run, site list not
// loaded) has count null and breaks nothing, so the result never claims more than was checked.
export function checkPolicy(items, policy, breach = {}, matches = [], { breachRun = false, sitesLoaded = false } = {}, now = Date.now()) {
  const liveItems = items.filter((it) => !it.deleted && !it.trashedAt && it.password);
  const f = healthFindings(items, breach, now, policy.minLen);
  const breaks = new Map(liveItems.map((it) => [it.id, []]));
  const mark = (it, text) => { if (breaks.has(it.id)) breaks.get(it.id).push(text); };
  const rules = [];
  const short = liveItems.filter((it) => it.password.length < policy.minLen);
  for (const it of short) mark(it, `shorter than ${policy.minLen} characters`);
  rules.push({ id: 'minLen', label: `At least ${policy.minLen} characters`, on: true, count: short.length });
  if (policy.reuse) for (const g of f.reused) for (const it of g) mark(it, 'password used on more than one entry');
  rules.push({ id: 'reuse', label: 'No password used twice', on: policy.reuse, count: policy.reuse ? f.reused.flat().length : null });
  if (policy.leaked && breachRun) for (const { it } of f.leaked) mark(it, 'password found in leak lists');
  rules.push({ id: 'leaked', label: 'None found in leak lists', on: policy.leaked, count: policy.leaked && breachRun ? f.leaked.length : null });
  const hot = matches.filter((m) => m.level !== 'info');
  if (policy.sites && sitesLoaded) for (const m of hot) mark(m.it, 'not changed since a breach of its site');
  rules.push({ id: 'sites', label: 'Changed after a breach of its site', on: policy.sites, count: policy.sites && sitesLoaded ? hot.length : null });
  const aged = policy.maxAgeDays ? liveItems.filter((it) => it.pwAt > 0 && now - it.pwAt > policy.maxAgeDays * DAY) : [];
  for (const it of aged) mark(it, `older than ${years(policy.maxAgeDays)}`);
  rules.push({ id: 'maxAge', label: policy.maxAgeDays ? `Changed every ${years(policy.maxAgeDays)}` : 'No expiry', on: policy.maxAgeDays > 0, count: policy.maxAgeDays ? aged.length : null });
  const ok = [...breaks.values()].filter((b) => !b.length).length;
  return { checked: liveItems.length, ok, pct: liveItems.length ? Math.floor(100 * ok / liveItems.length) : 100, rules, breaks };
}

// A risk register: one row per entry that has something wrong with it. Likelihood comes from what is wrong,
// impact from whether the entry is marked protected, and the rating from the two together. No passwords in it.
const RISK_WORD = { 1: 'Low', 2: 'Medium', 3: 'High' };
export const riskRating = (score) => (score >= 9 ? 'Critical' : score >= 6 ? 'High' : score >= 4 ? 'Medium' : 'Low');
export function riskRegister(items, policy, breach = {}, matches = [], now = Date.now()) {
  const f = healthFindings(items, breach, now, policy.minLen);
  const rows = new Map();
  const add = (it, likelihood, finding) => {
    if (!rows.has(it.id)) rows.set(it.id, { it, likelihood: 1, findings: [] });
    const r = rows.get(it.id); r.likelihood = Math.max(r.likelihood, likelihood); r.findings.push(finding);
  };
  for (const { it } of f.leaked) add(it, 3, 'Password appears in leaked password lists');
  for (const m of matches) {
    if (m.level === 'info') continue;
    const h = m.hits[0];
    add(m.it, m.level === 'high' ? 3 : 2, `${h.name} breach (${breachMonth(h.date)}), ${m.level === 'high' ? 'password older than the breach' : 'password age unknown'}`);
  }
  for (const g of f.reused) for (const it of g) add(it, 2, `Password shared by ${g.length} entries`);
  for (const it of f.weak) add(it, 2, it.password.length < policy.minLen ? `Shorter than ${policy.minLen} characters` : 'Simple enough to guess');
  if (policy.maxAgeDays) for (const it of items) {
    if (!it.deleted && !it.trashedAt && it.password && it.pwAt > 0 && now - it.pwAt > policy.maxAgeDays * DAY) add(it, 1, `Not changed for over ${years(policy.maxAgeDays)}`);
  }
  const out = [...rows.values()].map((r) => {
    const impact = r.it.prot ? 3 : 2;
    const score = r.likelihood * impact;
    return { asset: r.it.title || '(no name)', site: siteHost(r.it), account: r.it.username || '', findings: r.findings,
      likelihood: RISK_WORD[r.likelihood], impact: RISK_WORD[impact], score, rating: riskRating(score),
      treatment: r.likelihood === 3 ? 'Change the password now to a unique generated one' : 'Change the password to a unique generated one', status: 'Open' };
  }).sort((a, b) => b.score - a.score || a.asset.localeCompare(b.asset));
  out.forEach((r, i) => { r.id = 'R-' + String(i + 1).padStart(3, '0'); });
  return out;
}
export const RISK_COLUMNS = ['id', 'asset', 'site', 'account', 'findings', 'likelihood', 'impact', 'rating', 'treatment', 'status'];
export function riskReport(rows, meta) {
  const cell = (v) => String(v).replace(/\|/g, '/').replace(/\s+/g, ' ').trim();
  const n = (rating) => rows.filter((r) => r.rating === rating).length;
  const lines = ['# Vault password risk register', '',
    `- Account: ${cell(meta.account)}`, `- Generated: ${new Date(meta.now).toISOString()}`, `- App build: ${cell(meta.build)}`,
    `- Password rules: ${cell(meta.policy)}`, `- Entries checked: ${meta.checked}, meeting the rules: ${meta.ok} (${meta.pct}%)`,
    `- Open risks: ${rows.length} (${n('Critical')} critical, ${n('High')} high, ${n('Medium')} medium, ${n('Low')} low)`, '',
    'Made by the app from the saved entries on the device named above. It holds entry names, websites and account names, and no passwords.',
    'Likelihood comes from what is wrong with the password. Impact is High for entries marked protected and Medium for the rest.', '',
    '| ID | Asset | Site | Account | Findings | Likelihood | Impact | Rating | Treatment | Status |', '| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |'];
  for (const r of rows) lines.push(`| ${r.id} | ${cell(r.asset)} | ${cell(r.site)} | ${cell(r.account)} | ${cell(r.findings.join('; '))} | ${r.likelihood} | ${r.impact} | ${r.rating} | ${r.treatment} | ${r.status} |`);
  return lines.join('\n') + '\n';
}

/* ---------- Security posture ---------- */

// A self-assessment of the account's security controls, worked out from live settings. Each control is filed under
// a NIST Cybersecurity Framework 2.0 function and category, has a status, and says what the status rests on.
//   pass, warn, fail   scored: in place, partly in place, not in place
//   builtin            always on by design, listed for completeness, not scored
//   manual             cannot be seen from inside the app, to be confirmed by the person
//   unknown            could not be read just now
//   na                 does not apply to this account as it is set up
// `f` holds plain facts gathered by the app; anything it could not read is left undefined or null.
export const CSF = { GV: 'Govern', ID: 'Identify', PR: 'Protect', DE: 'Detect', RS: 'Respond', RC: 'Recover' };
export const POSTURE_STATUS = { pass: 'In place', warn: 'Partly', fail: 'Not in place', builtin: 'Built in', manual: 'Check by hand', unknown: 'Not read', na: 'Not applicable' };
const plural = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;

const POSTURE_ISSUE = {
  'GV-1': 'Account sign-up is still open',
  'GV-3': 'Password rules have not been reviewed',
  'ID-1': 'Some devices have not been used for 90 days',
  'ID-2': { fail: 'Leaked passwords are in use', warn: 'Breach check not run yet' },
  'ID-3': 'Weak or reused passwords are in use',
  'ID-4': { fail: 'Breached sites still have their old password', warn: 'Breached sites with a password of unknown age' },
  'PR-1': 'Secret key is off',
  'PR-2': 'Two-factor sign-in is off',
  'PR-3': { fail: 'No second step at sign-in', warn: 'No security key is set up' },
  'PR-4': 'Auto-lock is slow or off',
  'PR-5': 'No entry is marked protected',
  'PR-6': 'Encryption settings are below the current default',
  'PR-7': 'The connection is not encrypted',
  'DE-1': { fail: 'The access log does not match', warn: 'The access log has no fingerprints yet' },
  'DE-2': 'Security changes are not emailed',
  'DE-3': 'Breach check is overdue',
  'DE-4': 'Sign-ins were blocked in the last 7 days',
  'RS-2': { fail: 'No backup codes left', warn: 'Few backup codes left' },
  'RC-1': 'No recovery key',
  'RC-2': 'No earlier version kept yet',
  'RC-3': 'No recent backup download',
  'RC-4': 'No backup has been test-opened lately',
};

export function assessPosture(f, now = Date.now()) {
  const DAY = 86400000;
  const out = [];
  const add = (id, ref, title, status, evidence, fix = '') => out.push({ id, fn: id.slice(0, 2), ref, title, status, evidence, fix });
  const days = (t) => Math.floor((now - t) / DAY);
  const known = (v) => v !== undefined && v !== null;

  // Govern
  if (!known(f.reg)) add('GV-1', 'GV.PO', 'Account sign-up is closed', 'unknown', 'The server could not be asked.');
  else add('GV-1', 'GV.PO', 'Account sign-up is closed', f.reg ? 'fail' : 'pass',
    f.reg ? 'The server still accepts new accounts from anyone holding the invite code. Set allow_registration to false in config.php.' : 'The server accepts no new accounts.');
  add('GV-2', 'GV.PO', 'Log retention is defined', known(f.keep) ? 'pass' : 'unknown',
    known(f.keep) ? `The server keeps the latest ${f.keep} access log entries per account.` : 'The server could not be asked.');

  const pol = f.policy;
  if (!pol) add('GV-3', 'GV.PO', 'Password rules are set and reviewed', 'unknown', 'The password rules could not be read.', 'polEdit');
  else add('GV-3', 'GV.PO', 'Password rules are set and reviewed', pol.at ? 'pass' : 'warn',
    `${pol.at ? 'Rules' : 'Default rules, not yet reviewed'}: ${pol.text}. ${pol.pct}% of entries meet them.`, 'polEdit');

  // Identify
  if (!Array.isArray(f.devices)) add('ID-1', 'ID.AM', 'Devices with access are known and in use', 'unknown', 'The device list could not be read.', 'devFold');
  else {
    const active = f.devices.filter((d) => !d.off);
    const stale = active.filter((d) => d.last && now - d.last * 1000 > 90 * DAY).length;
    add('ID-1', 'ID.AM', 'Devices with access are known and in use', stale ? 'warn' : 'pass',
      `${plural(active.length, 'device')} signed in.` + (stale ? ` ${stale} not seen for over 90 days: sign ${stale === 1 ? 'it' : 'them'} out.` : ' All seen within 90 days.'), 'devFold');
  }
  const h = f.health || { leaked: 0, weak: 0, reused: 0, checked: 0 };
  add('ID-2', 'ID.RA', 'No saved password is known to be leaked', h.leaked ? 'fail' : (f.breachAt ? 'pass' : 'warn'),
    h.leaked ? `${plural(h.leaked, 'entry', 'entries')} ${h.leaked === 1 ? 'uses' : 'use'} a password found in known leaks.`
      : (f.breachAt ? `None of ${plural(h.checked, 'password')} was found in known leaks at the last check.` : 'The breach check has not been run on this device.'), h.leaked ? 'hgLeaked' : 'healthBtn');
  add('ID-3', 'ID.RA', 'No weak or reused passwords', h.weak || h.reused ? 'warn' : 'pass',
    h.weak || h.reused ? `${plural(h.weak, 'weak password')}, ${h.reused} reused, out of ${h.checked}.` : `All ${plural(h.checked, 'password')} are strong and unique.`, h.reused ? 'hgReused' : 'hgWeak');

  const st = f.sites;
  if (!st || !st.loaded) add('ID-4', 'ID.RA', 'No saved site has a breach newer than its password', 'unknown', 'The list of breached sites could not be loaded.', 'hgSites');
  else add('ID-4', 'ID.RA', 'No saved site has a breach newer than its password', st.high ? 'fail' : (st.check ? 'warn' : 'pass'),
    st.high || st.check ? `${plural(st.high, 'entry', 'entries')} on a breached site with a password older than the breach, ${st.check} more with a password of unknown age.`
      : 'No saved site has a known breach newer than its password.', 'hgSites');

  // Protect
  add('PR-1', 'PR.AA', 'Secret key is on', f.sk ? 'pass' : 'fail',
    f.sk ? 'A new device needs the secret key as well as the master password.' : 'The master password alone signs a new device in.', 'skStatus');
  add('PR-2', 'PR.AA', 'Two-factor sign-in is on', f.totp ? 'pass' : 'fail',
    f.totp ? 'A new device must pass a second step.' : 'A new device is not asked for a second step.', 'tfaStatus');
  add('PR-3', 'PR.AA', 'A phishing-resistant second step is set up', f.totp && f.keys > 0 ? 'pass' : (f.totp ? 'warn' : 'fail'),
    f.totp && f.keys > 0 ? `${plural(f.keys, 'security key')} added. The typed code still works beside ${f.keys === 1 ? 'it' : 'them'}.`
      : (f.totp ? 'No security key is added, so the second step is a typed code, which a look-alike site could capture.' : 'Two-factor sign-in is off.'), 'keyAdd');
  const slow = !(f.lockMin > 0) || f.lockMin > 15;
  add('PR-4', 'PR.AA', 'The app locks itself when left alone', slow ? 'warn' : 'pass',
    f.lockMin > 0 ? `This device locks after ${plural(f.lockMin, 'minute')} without use.` + (slow ? ' 15 minutes or less is safer.' : '') : 'Auto-lock is off on this device.', 'lockMin');
  add('PR-5', 'PR.AA', 'Sensitive entries ask again before opening', f.prot > 0 ? 'pass' : 'warn',
    f.prot > 0 ? `${plural(f.prot, 'entry', 'entries')} marked protected.` : 'No entry is marked protected. Mark your bank and main email.', 'vault');
  const k = f.kdf || {};
  const strong = k.alg === 'argon2id' && k.m >= 65536 && k.t >= 3;
  add('PR-6', 'PR.DS', 'The vault is encrypted with current settings', strong ? 'pass' : 'warn',
    `Key from Argon2id, ${Math.round((k.m || 0) / 1024)} MiB, ${k.t || 0} passes. Data sealed with AES-256-GCM on the device.` + (strong ? '' : ' These settings are below the current default: change the master password to renew them.'), 'cpCur');
  add('PR-7', 'PR.DS', 'The connection to the server is encrypted', f.https ? 'pass' : 'fail', f.https ? 'The app was loaded over HTTPS.' : 'The app was not loaded over HTTPS.');

  add('PR-8', 'PR.PS', 'The code is checked on every push', 'manual', 'Tests, a secret scan of the files and history, third-party file verification and code scanning run on GitHub for every push. Confirm the latest Security checks run there is green.');

  // Detect
  const lg = f.log;
  if (!lg) add('DE-1', 'DE.CM', 'The access log is intact', 'unknown', 'The access log could not be read.', 'logRefresh');
  else if (['broken', 'rewritten', 'truncated'].includes(lg.state)) add('DE-1', 'DE.CM', 'The access log is intact', 'fail', `The log on the server does not match what this device checked before (${lg.state}, entry #${lg.at}).`, 'logRefresh');
  else if (lg.state === 'empty') add('DE-1', 'DE.CM', 'The access log is intact', 'warn', 'No fingerprinted entries yet. Entries are chained from the next event on.', 'logRefresh');
  else add('DE-1', 'DE.CM', 'The access log is intact', 'pass', `${plural(lg.checked, 'entry', 'entries')} checked on this device, every fingerprint matches, up to entry #${lg.head ? lg.head.n : 0}.`, 'logRefresh');
  if (!known(f.alerts)) add('DE-2', 'DE.CM', 'Security changes are emailed to you', 'unknown', 'The server could not be asked.');
  else add('DE-2', 'DE.CM', 'Security changes are emailed to you', f.alerts ? 'pass' : 'fail',
    f.alerts ? 'The server emails you about new devices and changes to sign-in.' : 'No alert address is set in config.php, so nothing is emailed.');
  const stale = !f.breachAt || now - f.breachAt > 30 * DAY;
  add('DE-3', 'DE.CM', 'Passwords are checked against leaks regularly', stale ? 'warn' : 'pass',
    f.breachAt ? `Last checked on this device ${days(f.breachAt) === 0 ? 'today' : plural(days(f.breachAt), 'day') + ' ago'}.` + (stale ? ' Run it at least monthly.' : '') : 'Never run on this device.', 'healthBtn');
  if (lg && known(lg.blocked7)) add('DE-4', 'DE.AE', 'No sign-in was blocked in the last 7 days', lg.blocked7 ? 'warn' : 'pass',
    `${plural(lg.failed7 || 0, 'wrong attempt')} and ${plural(lg.blocked7, 'block')} in the last 7 days.` + (lg.blocked7 ? ' Review the access log.' : ''), 'logRefresh');
  else add('DE-4', 'DE.AE', 'No sign-in was blocked in the last 7 days', 'unknown', 'The access log could not be read.', 'logRefresh');
  add('DE-5', 'DE.CM', 'The live site matches the published code', 'manual', 'Checked from outside the app by a scheduled job on GitHub. Confirm the latest run there is green.');

  // Respond
  add('RS-1', 'RS.MI', 'A lost device can be cut off from anywhere', 'builtin', 'Any device can be signed out remotely, or all others at once. A signed-out device erases its copy.', 'devFold');
  if (!f.totp) add('RS-2', 'RS.MA', 'Spare codes exist for a lost authenticator', 'na', 'Not applicable while two-factor sign-in is off.', 'tfaStatus');
  else add('RS-2', 'RS.MA', 'Spare codes exist for a lost authenticator', f.backup >= 4 ? 'pass' : (f.backup > 0 ? 'warn' : 'fail'),
    `${plural(f.backup || 0, 'backup code')} left.` + (f.backup >= 4 ? '' : ' Create a new set.'), 'tfaStatus');
  add('RS-3', 'RS.MA', 'Every security event is recorded', 'builtin', 'Sign-ins, failures and changes are written to a chained log and can be exported.', 'logRefresh');

  // Recover
  add('RC-1', 'RC.RP', 'A recovery key exists', f.recovery ? 'pass' : 'fail',
    f.recovery ? 'A forgotten master password can be replaced with the recovery key.' : 'A forgotten master password would lock the vault for good.', 'recStatus');
  if (!known(f.versions)) add('RC-2', 'RC.RP', 'Earlier versions of the vault are kept', 'unknown', 'Version history could not be read.', 'histFold');
  else add('RC-2', 'RC.RP', 'Earlier versions of the vault are kept', f.versions > 0 ? 'pass' : 'warn',
    f.versions > 0 ? `${plural(f.versions, 'earlier version')} on the server.` : 'No earlier version yet. One is kept at the next save.', 'histFold');
  const oldBackup = !f.backupAt || now - f.backupAt > 30 * DAY;
  add('RC-3', 'RC.RP', 'An encrypted backup was downloaded recently', oldBackup ? 'warn' : 'pass',
    f.backupAt ? `Last downloaded on this device ${days(f.backupAt) === 0 ? 'today' : plural(days(f.backupAt), 'day') + ' ago'}.` + (oldBackup ? ' Download a fresh one.' : '') : 'No backup has been downloaded on this device.', 'exportBtn');

  const oldDrill = !f.drillAt || now - f.drillAt > 90 * DAY;
  add('RC-4', 'RC.RP', 'A backup has been test-opened recently', oldDrill ? 'warn' : 'pass',
    f.drillAt ? `A backup was last test-opened on this device ${days(f.drillAt) === 0 ? 'today' : plural(days(f.drillAt), 'day') + ' ago'}.` + (oldDrill ? ' Test one at least every 90 days.' : '') : 'No backup has been test-opened on this device, so it is not proven that one restores.', 'drillBtn');
  add('RC-5', 'RC.RP', 'Account data can be exported and erased', 'builtin', 'Everything the server holds can be downloaded as one file, passwords can be exported for another manager, and the account can be deleted with all its data.', 'dataBtn');

  // `title` states the goal ("No saved password is known to be leaked"), which reads as a contradiction beside a
  // failing status. `shown` is what the app displays: the goal when it is met, the finding when it is not.
  for (const c of out) {
    const issue = POSTURE_ISSUE[c.id];
    c.shown = ['warn', 'fail'].includes(c.status) && issue ? (typeof issue === 'string' ? issue : issue[c.status]) : c.title;
  }
  const scored = out.filter((c) => ['pass', 'warn', 'fail'].includes(c.status));
  const count = (s) => out.filter((c) => c.status === s).length;
  const score = scored.length ? Math.round(100 * (count('pass') + 0.5 * count('warn')) / scored.length) : 0;
  const next = [...out.filter((c) => c.status === 'fail'), ...out.filter((c) => c.status === 'warn')];
  return { controls: out, score, scored: scored.length, pass: count('pass'), warn: count('warn'), fail: count('fail'), next };
}

// The assessment as a document someone else can read: Markdown, one table per function.
export function postureReport(p, meta) {
  const cell = (v) => String(v).replace(/\|/g, '/').replace(/\s+/g, ' ').trim();
  const lines = [
    '# Vault security posture report', '',
    `- Account: ${cell(meta.account)}`,
    `- Generated: ${new Date(meta.now).toISOString()}`,
    `- App build: ${cell(meta.build)}`,
    `- Score: ${p.score}% (${p.pass} in place, ${p.warn} partly, ${p.fail} not in place, of ${p.scored} scored controls)`, '',
    'This is a self-assessment made by the app from live settings on the device named above. It is not an independent audit.',
    'Controls are filed under NIST Cybersecurity Framework 2.0 categories. "Built in" controls are always on by design and are not scored.',
    '"Check by hand" controls cannot be seen from inside the app.', '',
  ];
  for (const [fn, name] of Object.entries(CSF)) {
    const rows = p.controls.filter((c) => c.fn === fn);
    if (!rows.length) continue;
    lines.push(`## ${name}`, '', '| Control | NIST CSF | Status | Evidence |', '| --- | --- | --- | --- |');
    for (const c of rows) lines.push(`| ${c.id} ${cell(c.title)} | ${c.ref} | ${POSTURE_STATUS[c.status]} | ${cell(c.evidence)} |`);
    lines.push('');
  }
  return lines.join('\n');
}

/* ---------- Version history ---------- */

// What going back to an earlier copy would do, without doing it.
// returns: entries that would come back or revert, and entries added since that would move to Recently deleted.
export function snapshotDiff(current, snapshot) {
  const alive = (list) => list.filter((it) => !it.deleted && !it.trashedAt);
  const now = new Map(alive(current).map((it) => [it.id, it]));
  const then = new Map(alive(snapshot).map((it) => [it.id, it]));
  const same = (a, b) => ['title', 'username', 'password', 'url', 'notes', 'totp'].every((k) => (a[k] || '') === (b[k] || ''))
    && !!a.fav === !!b.fav && (a.tags || []).join('\n') === (b.tags || []).join('\n');
  let back = 0, changed = 0, removed = 0;
  for (const [id, it] of then) { if (!now.has(id)) back++; else if (!same(it, now.get(id))) changed++; }
  for (const id of now.keys()) if (!then.has(id)) removed++;
  return { total: then.size, back, changed, removed };
}
// Goes back to an earlier copy. Every entry of that copy returns exactly as it was, stamped with the present time so
// it wins on the other devices. Entries added since are not destroyed: they move to Recently deleted.
export function restoreSnapshot(current, snapshot, now = Date.now()) {
  const then = new Map(snapshot.filter((it) => !it.deleted).map((it) => [it.id, it]));
  const out = [];
  const seen = new Set();
  for (const it of current) {
    seen.add(it.id);
    if (then.has(it.id)) out.push({ ...then.get(it.id), updatedAt: now });
    else if (it.deleted || it.trashedAt) out.push(it);
    else out.push({ ...it, trashedAt: now, updatedAt: now });
  }
  for (const [id, it] of then) if (!seen.has(id)) out.push({ ...it, updatedAt: now });
  return out;
}
