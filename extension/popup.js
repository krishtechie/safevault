// The whole extension lives in this popup. It signs in to the person's own Vault server, decrypts the vault here with
// the same code the app uses, and fills a sign-in form only when asked, and only in the tab being looked at.
// The one place it changes the vault is change.js: adding a login or replacing a login's password.
import * as core from './js/core.js';
import { pageInfo, matchEntries, searchEntries, relation } from './match.js';
import { inPage } from './fill.js';
import { findExisting, saveChange } from './change.js';

core.setArgon2(globalThis.hashwasm.argon2id);

const $ = (id) => document.getElementById(id);
const LOCK_MINUTES = 5;

let cfg = {};        // kept on disk: server address, username, this extension's device id, trusted-device token, secret key
let S = null;        // kept in memory only (chrome.storage.session): the unlocked vault key and the encrypted copy
let items = [];
let tab = null;
let page = { host: '', ok: false, why: '' };
let pending = null;  // an action waiting for a confirmation
let sid = '';        // this extension's own server session, kept in memory with S

const ERRORS = {
  offline: 'Could not reach your Vault. Check the connection and the address.',
  bad_credentials: 'Wrong username, master password or secret key.',
  bad_username: 'That username is not valid.',
  totp_required: 'Enter the 6-digit code from your authenticator app, or a backup code.',
  bad_totp: 'That code is not right, or it was already used. Wait for the next code and try again.',
  need_secret_key: 'This account uses a secret key. Enter it once. You can see it in Vault under Settings, Secret key.',
  bad_secret_key: 'That does not look like a secret key. It is 25 letters and digits, in five groups of five.',
  bad_origin: 'Your Vault server does not know this extension yet. Add its address to extension_origins in config.php, then try again.',
  slow_down: 'Too many attempts. Wait a few minutes and try again.',
  login_blocked: 'Too many wrong attempts. Sign-in is paused for a while.',
  device_revoked: 'This extension was signed out from another device. Connect it again to use it.',
  account_deleted: 'This account was deleted. The extension has been disconnected.',
};
const say = (e) => ERRORS[e.message] || (e.offline ? ERRORS.offline : 'That did not work. Try again.');

function show(id) {
  for (const m of ['setup', 'locked', 'open']) $(m).hidden = m !== id;
  $('lockBtn').hidden = id !== 'open';
}
function status(text, bad = false) {
  $('status').textContent = text;
  $('status').className = 'status' + (bad ? ' bad' : '');
}
async function saveCfg(patch) {
  Object.assign(cfg, patch);
  await chrome.storage.local.set({ cfg });
}
async function touch() {
  if (!S) return;
  S.at = Date.now();
  await chrome.storage.session.set({ S });
  chrome.alarms.create('lock', { delayInMinutes: LOCK_MINUTES });
}
const newDeviceId = () => core.b64.enc(crypto.getRandomValues(new Uint8Array(16)));

async function forget(message, keepAddress = true) {
  await chrome.storage.session.clear();
  sid = '';
  chrome.alarms.clear('lock');
  S = null;
  items = [];
  cfg = keepAddress && cfg.base ? { base: cfg.base, did: newDeviceId() } : {};
  await chrome.storage.local.set({ cfg });
  if (cfg.base) { showLocked(message); } else { show('setup'); $('setupMsg').textContent = message || ''; }
}

async function api(action, body, query = '') {
  // No cookies: the website in this same browser has its own. The extension's session is named in a header.
  const opt = { method: body ? 'POST' : 'GET', headers: { 'X-Vault-Client': '1', 'X-Vault-Device': cfg.did, 'X-Vault-Session': sid || 'new' }, credentials: 'omit', cache: 'no-store' };
  if (body) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  let res;
  try { res = await fetch(`${cfg.base}/api/index.php?a=${action}${query}`, opt); }
  catch { const e = new Error('offline'); e.offline = true; throw e; }
  let data = {};
  try { data = await res.json(); } catch { /* not JSON: an error page */ }
  if (data.error === 'device_revoked' || data.error === 'account_deleted') await forget(ERRORS[data.error]);
  if (!res.ok) { const e = new Error(data.error || 'http_' + res.status); e.status = res.status; throw e; }
  return data;
}

/* ---------- Connecting to the server ---------- */

function cleanBase(input) {
  let u;
  try { u = new URL(input.trim()); } catch { return null; }
  const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) return null;
  const path = u.pathname.replace(/\/(index\.html)?$/, '').replace(/\/+$/, '');
  return { base: u.origin + path, origin: u.origin + '/*' };
}
$('connectBtn').addEventListener('click', async () => {
  $('setupMsg').textContent = '';
  const c = cleanBase($('base').value);
  if (!c) { $('setupMsg').textContent = 'Enter the full address, starting with https://'; return; }
  let ok = false;
  try { ok = await chrome.permissions.contains({ origins: [c.origin] }) || await chrome.permissions.request({ origins: [c.origin] }); } catch { ok = false; }
  if (!ok) { $('setupMsg').textContent = 'The extension needs your permission to talk to that address. Nothing was changed.'; return; }
  await saveCfg({ base: c.base, did: cfg.did || newDeviceId() });
  showLocked('');
});

/* ---------- Unlocking ---------- */

function showLocked(message) {
  show('locked');
  $('user').value = cfg.username || '';
  $('pass').value = '';
  $('code').value = '';
  $('sk').value = '';
  $('skField').hidden = true;
  $('codeField').hidden = true;
  $('lockMsg').textContent = message || '';
  ($('user').value ? $('pass') : $('user')).focus();
}
async function unlock() {
  const msg = $('lockMsg');
  msg.textContent = '';
  const username = $('user').value.trim().toLowerCase();
  const password = $('pass').value;
  if (!username || !password) { msg.textContent = 'Enter your username and master password.'; return; }
  $('unlockBtn').disabled = true;
  try {
    const pre = await api('prelogin', { username });
    const typed = $('sk').value.trim();
    const secret = pre.kdf && pre.kdf.sk ? (typed || (cfg.username === username ? cfg.sk : '') || '') : null;
    if (pre.kdf && pre.kdf.sk && !secret) { $('skField').hidden = false; $('sk').focus(); throw new Error('need_secret_key'); }
    const keys = await core.deriveKeys(password, pre.salt, pre.kdf, secret);
    const body = { username, auth: keys.auth };
    if (cfg.trust && cfg.username === username) body.trust = cfg.trust;
    if (!$('codeField').hidden && $('code').value.trim()) body.totp = $('code').value.trim();
    let r;
    sid = '';
    try { r = await api('login', body); }
    catch (e) {
      if (e.message === 'totp_required' || e.message === 'bad_totp') { $('codeField').hidden = false; $('code').focus(); }
      if (e.message === 'bad_credentials' && secret && !typed) $('skField').hidden = false; // let a wrong stored key be retyped
      throw e;
    }
    sid = r.sid || '';
    const vkRaw = r.wrap ? await core.unwrapKey(keys.kek, username, r.wrap) : keys.legacyRaw;
    const v = await api('vault');
    items = await core.decryptVault(await core.importVaultKey(vkRaw), username, v.blob);
    await saveCfg({ username, trust: r.trust || (cfg.username === username ? cfg.trust : undefined), sk: secret ? core.normalizeSecretKey(secret) : undefined });
    S = { username, vk: core.b64.enc(new Uint8Array(vkRaw)), blob: v.blob, rev: v.rev, salt: pre.salt, kdf: pre.kdf, auth: keys.auth, sid, at: Date.now() };
    await touch();
    $('pass').value = '';
    await showOpen();
  } catch (e) {
    if (!$('locked').hidden) msg.textContent = say(e);
  } finally {
    $('unlockBtn').disabled = false;
  }
}
$('unlockBtn').addEventListener('click', unlock);
for (const id of ['user', 'pass', 'sk', 'code']) $(id).addEventListener('keydown', (e) => { if (e.key === 'Enter') unlock(); });

async function lock(message = '') {
  await chrome.storage.session.clear();
  sid = '';
  chrome.alarms.clear('lock');
  S = null;
  items = [];
  $('list').replaceChildren();
  showLocked(message);
}
$('lockBtn').addEventListener('click', () => lock());
let forgetArmed = 0;
$('forgetBtn').addEventListener('click', async () => {
  if (Date.now() - forgetArmed > 4000) { forgetArmed = Date.now(); $('forgetBtn').textContent = 'Click again to disconnect and forget this extension'; return; }
  $('forgetBtn').textContent = 'Disconnect this extension';
  await forget('', false);
});

// Runs a call, and if the server session has run out, signs in again quietly and runs it once more.
async function authed(fn) {
  try { return await fn(); }
  catch (e) {
    if (e.message !== 'signed_out' || !S) throw e;
    sid = '';
    try { sid = (await api('login', { username: S.username, auth: S.auth, trust: cfg.trust, auto: true })).sid || ''; }
    catch (e2) {
      if (e2.message === 'bad_credentials' || e2.message === 'totp_required') await lock('Your sign-in has changed. Unlock again.');
      throw e2;
    }
    S.sid = sid;
    await chrome.storage.session.set({ S });
    return fn();
  }
}
const vaultKey = () => core.importVaultKey(core.b64.dec(S.vk));

// Picks up changes made in the app since the last unlock. The copy in memory stays usable if this fails.
async function refresh() {
  let v;
  try { v = await authed(() => api('vault', null, `&rev=${S.rev}`)); } catch { return; }
  if (!S || !v || v.unchanged || !v.blob) return;
  try {
    items = await core.decryptVault(await vaultKey(), S.username, v.blob);
    S.blob = v.blob;
    S.rev = v.rev;
    await chrome.storage.session.set({ S });
    render();
  } catch { /* keep the copy already open */ }
}

/* ---------- The open view ---------- */

async function currentTab() {
  const asked = new URLSearchParams(location.search).get('tab'); // set only when this page is opened as a tab for testing
  try { return asked ? await chrome.tabs.get(Number(asked)) : (await chrome.tabs.query({ active: true, currentWindow: true }))[0]; } catch { return null; }
}
async function showOpen() {
  show('open');
  tab = await currentTab();
  page = pageInfo(tab && tab.url ? tab.url : '');
  $('site').textContent = page.host || 'No website on this tab';
  $('siteNote').textContent = page.why;
  $('siteNote').hidden = !page.why;
  $('q').value = '';
  closeConfirm();
  closeAdd();
  $('addBtn').hidden = !page.ok;
  status('');
  render();
  refresh();
}

function mini(text, label, run) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = 'mini';
  b.textContent = text;
  b.setAttribute('aria-label', label);
  b.addEventListener('click', run);
  return b;
}
function row(it) {
  const el = document.createElement('div');
  el.className = 'entry';
  const who = document.createElement('div');
  who.className = 'who';
  const name = document.createElement('strong');
  name.textContent = it.title || '(no name)';
  const sub = document.createElement('div');
  sub.className = 'sub';
  sub.textContent = [it.username, core.siteHost(it), it.prot ? 'protected' : ''].filter(Boolean).join(' \u00b7 ');
  who.append(name, sub);
  const acts = document.createElement('div');
  acts.className = 'acts';
  const title = it.title || 'entry';
  if (it.username) acts.append(mini('User', `Copy username of ${title}`, () => copy(it.username, 'Username copied.')));
  if (it.password) acts.append(mini('Pass', `Copy password of ${title}`, () => guard(it, false, () => copy(it.password, 'Password copied. It stays on the clipboard until you copy something else.'))));
  if (it.totp) acts.append(mini('Code', `Copy one-time code of ${title}`, () => guard(it, false, async () => copy((await core.totpNow(it.totp)).code, 'Code copied.'))));
  const fill = document.createElement('button');
  fill.type = 'button';
  fill.className = 'btn small primary';
  fill.textContent = 'Fill';
  fill.setAttribute('aria-label', `Fill ${title}`);
  fill.disabled = !page.ok;
  fill.addEventListener('click', () => guard(it, true, () => doFill(it)));
  acts.append(fill);
  el.append(who, acts);
  return el;
}
function group(label, list) {
  const frag = document.createDocumentFragment();
  if (!list.length) return frag;
  const h = document.createElement('p');
  h.className = 'group';
  h.textContent = label;
  frag.append(h, ...list.map(row));
  return frag;
}
function render() {
  const m = matchEntries(items, page.host);
  const q = $('q').value.trim();
  const list = $('list');
  if (q) {
    const hits = searchEntries(m.all, q).slice(0, 50);
    list.replaceChildren(group('Search results', hits));
    $('empty').hidden = hits.length > 0;
    $('empty').textContent = 'Nothing matches.';
    return;
  }
  list.replaceChildren(group('For this site', m.exact), group('Related sites', m.related));
  const none = !m.exact.length && !m.related.length;
  $('empty').hidden = !none;
  $('empty').textContent = page.host ? `No saved login for ${page.host}. Search to find one.` : 'Search to find a login.';
}
$('q').addEventListener('input', () => { closeConfirm(); render(); touch(); });

async function copy(text, done) {
  try { await navigator.clipboard.writeText(text); status(done); } catch { status('Could not copy.', true); }
  touch();
}

// Anything that is not a plain fill on the exact saved site goes through here first.
function guard(it, filling, run) {
  const saved = core.siteHost(it);
  const mismatch = filling && relation(saved, page.host) !== 'exact';
  status('');
  if (!mismatch && !it.prot) { run(); return; }
  const lines = [];
  if (mismatch) lines.push(`This login is saved for ${saved || 'no website'}. You are on ${page.host}. Continue only if you are sure this is the right site.`);
  if (it.prot) lines.push('This entry is protected. Enter your master password to use it.');
  $('confirmText').textContent = lines.join(' ');
  $('confirmPassField').hidden = !it.prot;
  $('confirmPass').value = '';
  $('confirmMsg').textContent = '';
  $('confirmYes').textContent = mismatch ? 'Fill anyway' : 'Continue';
  $('confirm').hidden = false;
  pending = { it, run };
  (it.prot ? $('confirmPass') : $('confirmNo')).focus();
}
function closeConfirm() {
  pending = null;
  $('confirm').hidden = true;
  $('confirmPass').value = '';
}
$('confirmNo').addEventListener('click', closeConfirm);
async function confirmYes() {
  if (!pending) return;
  const { it, run } = pending;
  if (it.prot) {
    $('confirmYes').disabled = true;
    let good = false;
    try { good = (await core.deriveKeys($('confirmPass').value, S.salt, S.kdf, cfg.sk || null)).auth === S.auth; } catch { good = false; }
    $('confirmYes').disabled = false;
    if (!good) { $('confirmMsg').textContent = 'Wrong master password.'; return; }
  }
  closeConfirm();
  run();
}
$('confirmYes').addEventListener('click', confirmYes);
$('confirmPass').addEventListener('keydown', (e) => { if (e.key === 'Enter') confirmYes(); });

async function doFill(it) {
  touch();
  if (!tab || !page.ok) { status('The extension cannot fill on this page.', true); return; }
  // The tab may have moved to another site while the popup was open: check again at the last moment.
  let now = null;
  try { now = await chrome.tabs.get(tab.id); } catch { now = null; }
  if (!now || pageInfo(now.url || '').host !== page.host) { status('The page changed. Close this and open it again.', true); return; }
  let res;
  try {
    [res] = await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: false }, world: 'ISOLATED', func: inPage, args: ['fill', it.username || '', it.password || ''] });
  } catch {
    status('Chrome does not allow extensions on this page. Use the copy buttons.', true);
    return;
  }
  const did = res && res.result ? res.result.filled : 'none';
  if (did === 'both') status('Filled the username and password.');
  else if (did === 'user') status('Filled the username. Continue on the page, then click Fill again for the password.');
  else if (did === 'pass') status('Filled the password.');
  else status('No sign-in field found on this page. Use the copy buttons.', true);
}

/* ---------- Saving a login ---------- */

const SAVE_ERRORS = {
  need_title: 'Give it a name.',
  bad_title: 'That name is too long or has characters that cannot be shown.',
  need_password: 'Enter a password, or generate one.',
  bad_password: 'That password is too long or has characters that cannot be shown.',
  password_spaces: 'A password cannot start or end with a space.',
  bad_username_field: 'A username cannot contain spaces, quotes or angle brackets.',
  bad_url: 'This page has an address the vault cannot save.',
  busy: 'Your vault is being changed on another device right now. Try again in a moment.',
};
let generated = false;
const siteUrl = () => { try { return new URL(tab.url).origin + '/'; } catch { return ''; } };
async function runInPage(action, username = '', password = '') {
  try {
    const [res] = await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: false }, world: 'ISOLATED', func: inPage, args: [action, username, password] });
    return (res && res.result) || null;
  } catch { return null; }
}
function closeAdd() {
  $('addPanel').hidden = true;
  $('addPass').value = '';
  $('addPass').type = 'password';
  $('addShow').textContent = 'Show';
  $('addMsg').textContent = '';
  generated = false;
}
function addState() {
  const old = findExisting(items, siteUrl(), $('addUser').value);
  $('addYes').textContent = old ? 'Update password' : 'Save';
  $('addTitle').disabled = !!old;
  if (old) $('addTitle').value = old.title;
  $('addNote').textContent = old ? `This replaces the password saved for ${old.title}. The old one is kept in its history.` : 'Saved encrypted to your vault, like an entry made in the app.';
  $('addFillRow').hidden = !generated;
}
$('addBtn').addEventListener('click', async () => {
  if (!$('addPanel').hidden) { closeAdd(); return; }
  closeConfirm();
  status('');
  const typed = (await runInPage('read')) || {};
  $('addTitle').disabled = false;
  $('addTitle').value = page.host;
  $('addUser').value = typed.username || '';
  $('addPass').value = typed.password || '';
  $('addPanel').hidden = false;
  addState();
  ($('addUser').value ? ($('addPass').value ? $('addYes') : $('addPass')) : $('addUser')).focus();
  touch();
});
$('addNo').addEventListener('click', closeAdd);
$('addUser').addEventListener('input', addState);
$('addPass').addEventListener('input', () => { generated = false; addState(); });
$('addShow').addEventListener('click', () => {
  const show = $('addPass').type === 'password';
  $('addPass').type = show ? 'text' : 'password';
  $('addShow').textContent = show ? 'Hide' : 'Show';
});
$('addGen').addEventListener('click', () => {
  $('addPass').value = core.generatePassword({ length: 20, simple: true }).value;
  $('addPass').type = 'text';
  $('addShow').textContent = 'Hide';
  generated = true;
  $('addFill').checked = true;
  addState();
});
async function doSave() {
  const change = { title: $('addTitle').value, username: $('addUser').value, password: $('addPass').value, url: siteUrl() };
  const fillAfter = generated && $('addFill').checked;
  $('addYes').disabled = true;
  $('addMsg').textContent = '';
  let blob = '';
  try {
    const key = await vaultKey();
    const r = await saveChange({
      get: async () => { const v = await authed(() => api('vault')); return { rev: v.rev, items: await core.decryptVault(key, S.username, v.blob) }; },
      put: async (baseRev, list) => { blob = await core.encryptVault(key, S.username, list); return authed(() => api('save', { baseRev, blob })); },
    }, change);
    items = r.items;
    if (r.kind !== 'same') { S.blob = blob; S.rev = r.rev; }
    await touch();
    const name = (items.find((it) => it.id === r.id) || {}).title || 'this site';
    closeAdd();
    render();
    let done = r.kind === 'added' ? 'Saved to your vault.' : r.kind === 'updated' ? `Password updated for ${name}.` : 'That password is already saved.';
    if (fillAfter) {
      const res = await runInPage('new', change.username.trim(), change.password);
      done += res && res.filled === 'pass' ? ' It was put into the page.' : ' No new-password field was found on the page: use Pass to copy it.';
    }
    status(done);
  } catch (e) {
    if (!$('open').hidden) $('addMsg').textContent = SAVE_ERRORS[e.message] || say(e);
  } finally {
    $('addYes').disabled = false;
  }
}
$('addYes').addEventListener('click', () => {
  const old = findExisting(items, siteUrl(), $('addUser').value);
  if (old && old.prot) guard(old, false, doSave); else doSave();
});

/* ---------- Start ---------- */

(async () => {
  cfg = (await chrome.storage.local.get('cfg')).cfg || {};
  if (!cfg.base || !cfg.did) { show('setup'); return; }
  if (!(await chrome.permissions.contains({ origins: [new URL(cfg.base).origin + '/*'] }).catch(() => false))) { $('base').value = cfg.base; show('setup'); return; }
  S = (await chrome.storage.session.get('S')).S || null;
  if (S && Date.now() - S.at > LOCK_MINUTES * 60000) { await chrome.storage.session.clear(); S = null; }
  if (!S) { showLocked(''); return; }
  sid = S.sid || '';
  try {
    items = await core.decryptVault(await core.importVaultKey(core.b64.dec(S.vk)), S.username, S.blob);
  } catch { await lock('Unlock again.'); return; }
  await touch();
  await showOpen();
})();
