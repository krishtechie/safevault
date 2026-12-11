// Run with: node --test tests/core.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import * as core from '../js/core.js';

const require = createRequire(import.meta.url);
core.setArgon2(require('../vendor/argon2.umd.min.js').argon2id);
const salt = core.b64.enc(core.randomBytes(16));
const kdf = { alg: 'argon2id', m: 19456, t: 2, p: 1 }; // minimum allowed, keeps tests fast

test('Argon2id output matches libsodium for the app default settings', async () => {
  // Expected value produced independently with libsodium (PHP sodium_crypto_pwhash, ARGON2ID13, t=3, m=64 MiB).
  const hex = await require('../vendor/argon2.umd.min.js').argon2id({
    password: 'correct horse battery staple', salt: new Uint8Array(16).fill(2),
    parallelism: 1, iterations: 3, memorySize: 65536, hashLength: 32, outputType: 'hex',
  });
  assert.equal(hex, '1096810449d933301800a640fd5cade6dfa0a9d07987e909a9fde0235baa5309');
});

test('same password and salt give the same keys, different password does not', async () => {
  const a = await core.deriveKeys('correct horse battery staple', salt, kdf);
  const b = await core.deriveKeys('correct horse battery staple', salt, kdf);
  const c = await core.deriveKeys('correct horse battery stapl3', salt, kdf);
  assert.equal(a.auth, b.auth);
  assert.notEqual(a.auth, c.auth);
  assert.deepEqual(a.legacyRaw, b.legacyRaw);
  assert.equal(core.b64.dec(a.auth).length, 32);
  assert.equal(a.kek.extractable, false);
  assert.notEqual(core.b64.enc(a.legacyRaw), a.auth); // sign-in key and vault key are unrelated
});

test('vault round trip, wrong key, wrong user and tampering all behave', async () => {
  const a = await core.importVaultKey(core.newVaultKeyRaw());
  const b = await core.importVaultKey(core.newVaultKeyRaw());
  assert.equal(a.extractable, false);
  const items = core.sanitizeItems([{ id: '1', title: 'Bank', password: 'p@ss ünïcode 🔑', updatedAt: 1 }]);
  const blob = await core.encryptVault(a, 'user', items);
  assert.ok(!blob.includes('Bank'));
  assert.deepEqual(await core.decryptVault(a, 'user', blob), items);
  await assert.rejects(core.decryptVault(b, 'user', blob));
  await assert.rejects(core.decryptVault(a, 'other', blob));
  const o = JSON.parse(blob); const ct = core.b64.dec(o.ct); ct[0] ^= 1; o.ct = core.b64.enc(ct);
  await assert.rejects(core.decryptVault(a, 'user', JSON.stringify(o)));
  const blob2 = await core.encryptVault(a, 'user', items);
  assert.notEqual(JSON.parse(blob).iv, JSON.parse(blob2).iv); // fresh nonce each save
});

test('vaults made before key wrapping still open (same key bytes as the old derivation)', async () => {
  // The first release derived the vault key directly with HKDF deriveKey. Rebuild that here.
  const master = await require('../vendor/argon2.umd.min.js').argon2id({
    password: 'old account password', salt: core.b64.dec(salt), parallelism: 1, iterations: 2, memorySize: 19456, hashLength: 32, outputType: 'binary',
  });
  const hk = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  const oldKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode('vault-enc-v1') },
    hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const items = core.sanitizeItems([{ id: 'x', title: 'From v1', updatedAt: 5 }]);
  const oldBlob = await core.encryptVault(oldKey, 'user', items);
  const keys = await core.deriveKeys('old account password', salt, kdf);
  assert.deepEqual(await core.decryptVault(await core.importVaultKey(keys.legacyRaw), 'user', oldBlob), items);
});

test('key wrapping: password change and recovery re-wrap the same vault key', async () => {
  const vkRaw = core.newVaultKeyRaw();
  const blob = await core.encryptVault(await core.importVaultKey(vkRaw), 'user', [{ id: '1', updatedAt: 1 }]);
  const oldPw = await core.deriveKeys('old master password!', salt, kdf);
  const wrap = await core.wrapKey(oldPw.kek, 'user', vkRaw);
  assert.ok(!wrap.includes(core.b64.enc(vkRaw)));
  assert.deepEqual(await core.unwrapKey(oldPw.kek, 'user', wrap), vkRaw);
  // change password: new salt and key, same vault key, vault blob untouched
  const salt2 = core.b64.enc(core.randomBytes(16));
  const newPw = await core.deriveKeys('new master password!', salt2, kdf);
  const wrap2 = await core.wrapKey(newPw.kek, 'user', await core.unwrapKey(oldPw.kek, 'user', wrap));
  await assert.rejects(core.unwrapKey(oldPw.kek, 'user', wrap2));
  await assert.rejects(core.unwrapKey(newPw.kek, 'other', wrap2));
  await assert.rejects(core.unwrapKey(newPw.kek, 'user', wrap2, 'rec')); // a password wrap cannot pass as a recovery wrap
  const vk2 = await core.importVaultKey(await core.unwrapKey(newPw.kek, 'user', wrap2));
  assert.equal((await core.decryptVault(vk2, 'user', blob)).length, 1);
});

test('recovery key: format, tolerant entry, and independent keys', async () => {
  const code = core.generateRecoveryCode();
  assert.match(code, /^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.notEqual(code, core.generateRecoveryCode());
  const a = await core.deriveRecoveryKeys(code, 'user');
  const b = await core.deriveRecoveryKeys(' ' + code.toLowerCase().replaceAll('-', ' ') + ' ', 'user');
  assert.equal(a.auth, b.auth);
  assert.notEqual(a.auth, (await core.deriveRecoveryKeys(code, 'other')).auth);
  assert.equal(core.normalizeRecoveryCode('oOiIlL' + '0'.repeat(26)), '001111' + '0'.repeat(26));
  await assert.rejects(core.deriveRecoveryKeys('too-short', 'user'));
  await assert.rejects(core.deriveRecoveryKeys('U'.repeat(32), 'user'));
  const vkRaw = core.newVaultKeyRaw();
  const recWrap = await core.wrapKey(a.kek, 'user', vkRaw, 'rec');
  assert.deepEqual(await core.unwrapKey(b.kek, 'user', recWrap, 'rec'), vkRaw);
  const wrong = await core.deriveRecoveryKeys(core.generateRecoveryCode(), 'user');
  await assert.rejects(core.unwrapKey(wrong.kek, 'user', recWrap, 'rec'));
});

test('sealed text round trip', async () => {
  const k = await core.importVaultKey(core.newVaultKeyRaw());
  const sealed = await core.sealText(k, 'sign-in-key');
  assert.equal(await core.openText(k, sealed), 'sign-in-key');
  await assert.rejects(core.openText(await core.importVaultKey(core.newVaultKeyRaw()), sealed));
});

test('weak KDF settings from a server are refused', async () => {
  await assert.rejects(core.deriveKeys('x', salt, { alg: 'argon2id', m: 8, t: 1, p: 1 }));
  await assert.rejects(core.deriveKeys('x', salt, { alg: 'pbkdf2', m: 65536, t: 3, p: 1 }));
  await assert.rejects(core.deriveKeys('x', core.b64.enc(new Uint8Array(4)), kdf));
});

test('merge keeps the newest version of each entry and syncs deletions', () => {
  const local = [{ id: 'a', title: 'old', updatedAt: 1 }, { id: 'b', title: 'mine', updatedAt: 9 }, { id: 'd', deleted: true, updatedAt: 8 }];
  const remote = [{ id: 'a', title: 'new', updatedAt: 5 }, { id: 'c', title: 'theirs', updatedAt: 2 }, { id: 'd', title: 'alive', updatedAt: 3 }];
  const m = Object.fromEntries(core.mergeItems(local, remote).map((i) => [i.id, i]));
  assert.equal(m.a.title, 'new'); assert.equal(m.b.title, 'mine'); assert.equal(m.c.title, 'theirs'); assert.equal(m.d.deleted, true);
  assert.equal(Object.keys(m).length, 4);
});

test('generator honours options and randomInt is in range and roughly uniform', () => {
  for (let i = 0; i < 300; i++) {
    const { value, bits } = core.generatePassword({ length: 20 });
    assert.equal(value.length, 20); assert.ok(bits >= 125);
    for (const set of ['lower', 'upper', 'digits', 'symbols'].map((k) => core.CHARSETS[k])) assert.ok([...value].some((c) => set.includes(c)));
  }
  assert.match(core.generatePassword({ length: 16, upper: false, symbols: false, lower: false }).value, /^[0-9]{16}$/);
  const p = core.generatePassphrase({ words: 6 });
  assert.equal(p.value.split('-').length, 6); assert.equal(p.bits, 78);
  assert.match(core.generatePassphrase({ words: 4, capitalize: true, number: true }).value, /^([A-Z][a-z-]*-){4}[0-9]$/);
  const seen = new Set(); for (let i = 0; i < 200; i++) seen.add(core.generatePassword().value); assert.equal(seen.size, 200);
  const buckets = new Array(6).fill(0); for (let i = 0; i < 60000; i++) buckets[core.randomInt(6)]++;
  for (const b of buckets) assert.ok(b > 9400 && b < 10600, 'bucket ' + b);
});

test('leak check sends only a 5 character hash prefix and reads the count', async () => {
  assert.equal(await core.sha1Hex('password'), '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
  let asked;
  const fake = async (url) => { asked = url; return { ok: true, text: async () => '0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:52256179\r\n' }; };
  assert.equal(await core.pwnedCount('password', fake), 52256179);
  assert.equal(asked, 'https://api.pwnedpasswords.com/range/5BAA6');
  assert.equal(await core.pwnedCount('some-other-password', fake), 0);
  await assert.rejects(core.pwnedCount('x', async () => ({ ok: false, status: 503 })));
});

test('weak and reused detection', () => {
  assert.ok(core.isWeak('summer2024')); assert.ok(core.isWeak('aaaaaaaaaaaaaaaaaaaa')); assert.ok(!core.isWeak(core.generatePassword().value));
  const groups = core.findReused([{ id: 1, password: 'x' }, { id: 2, password: 'x' }, { id: 3, password: 'y' }, { id: 4, password: 'x', deleted: true }]);
  assert.equal(groups.length, 1); assert.equal(groups[0].length, 2);
});

test('entry form rules: each field accepts only what belongs in it', () => {
  const ok = { title: ' Bank ', username: " o'brien+tag@example.com ", password: 'correct horse battery', url: 'example.com/login', notes: 'line one\nline two\ttabbed' };
  assert.deepEqual(core.validateEntry(ok), { title: 'Bank', username: "o'brien+tag@example.com", password: 'correct horse battery', url: 'https://example.com/login', notes: 'line one\nline two\ttabbed' });
  const bad = (patch, code) => assert.throws(() => core.validateEntry({ ...ok, ...patch }), { message: code });
  bad({ title: '   ' }, 'need_title');
  bad({ title: 'x'.repeat(101) }, 'bad_title');
  bad({ title: 'Bank‮gnp.exe' }, 'bad_title'); // right-to-left override used to disguise text
  bad({ username: 'two words' }, 'bad_username_field');
  bad({ username: '<script>alert(1)</script>' }, 'bad_username_field');
  bad({ username: 'a​b@example.com' }, 'bad_username_field'); // zero-width space
  bad({ password: '' }, 'need_password');
  bad({ password: 'has\nnewline' }, 'bad_password');
  bad({ password: 'x'.repeat(257) }, 'bad_password');
  bad({ password: ' padded ' }, 'password_spaces');
  bad({ notes: 'null\u0000byte' }, 'bad_notes');
  for (const u of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'data:text/html,<script>alert(1)</script>', 'file:///etc/passwd', 'vbscript:x', 'https://user:pw@example.com', 'https://exa mple.com', 'localhost', 'ftp://example.com']) bad({ url: u }, 'bad_url');
  assert.equal(core.validateEntry({ ...ok, url: '' }).url, '');
  assert.equal(core.validateEntry({ ...ok, url: 'HTTP://Example.COM' }).url, 'http://example.com/');
});

test('incoming data is cleaned: unknown fields dropped, hidden characters removed, unsafe links blanked', () => {
  const dirty = [
    { id: 'a1', title: '<img src=x onerror=alert(1)>', username: 'me\u0000@x.com', password: 'p​w', url: 'javascript:alert(1)', notes: 'ok\nline\u0007', updatedAt: 5.9, evil: { nested: true }, __proto__: { polluted: 1 } },
    { id: 'a1', title: 'duplicate id is dropped' },
    { id: '../../etc', title: 'bad id is dropped' },
    { id: 'b2', deleted: true, updatedAt: 9, title: 'tombstones keep no content', password: 'x' },
    { id: 'c3', title: 'T'.repeat(500), password: 42, url: 'example.com' },
    null, 'string', 7, { title: 'no id' },
  ];
  const clean = core.sanitizeItems(dirty);
  assert.equal(clean.length, 3);
  assert.deepEqual(clean[0], { id: 'a1', title: '<img src=x onerror=alert(1)>', username: 'me@x.com', password: 'pw', url: '', notes: 'ok\nline', createdAt: 0, updatedAt: 5, deleted: false });
  assert.deepEqual(clean[1], { id: 'b2', deleted: true, updatedAt: 9 });
  assert.equal(clean[2].title.length, 100); assert.equal(clean[2].password, ''); assert.equal(clean[2].url, 'https://example.com/');
  assert.equal({}.polluted, undefined);
  assert.deepEqual(core.sanitizeItems('not an array'), []);
});

test('PIN rules and PIN unlock keys', async () => {
  assert.equal(core.checkPin('284951'), '284951');
  for (const p of ['12345', '1234567', 'abcdef', '', '12 456']) assert.throws(() => core.checkPin(p), { message: 'pin_format' });
  for (const p of ['000000', '777777', '123456', '456789', '987654', '890123']) assert.throws(() => core.checkPin(p), { message: 'pin_simple' });
  const kdev = core.randomBytes(32); const ksrv = core.randomBytes(32);
  const a = await core.derivePinAuth('284951', kdev);
  assert.equal(a, await core.derivePinAuth('284951', kdev));
  assert.notEqual(a, await core.derivePinAuth('284952', kdev));
  assert.notEqual(a, await core.derivePinAuth('284951', core.randomBytes(32))); // useless without the device half
  assert.equal(core.b64.dec(a).length, 32);
  const vkRaw = core.newVaultKeyRaw();
  const wrap = await core.wrapKey(await core.pinKek(kdev, ksrv), 'user', vkRaw, 'pin');
  assert.deepEqual(await core.unwrapKey(await core.pinKek(kdev, ksrv), 'user', wrap, 'pin'), vkRaw);
  await assert.rejects(async () => core.unwrapKey(await core.pinKek(kdev, core.randomBytes(32)), 'user', wrap, 'pin')); // server half missing
  await assert.rejects(async () => core.unwrapKey(await core.pinKek(core.randomBytes(32), ksrv), 'user', wrap, 'pin')); // device half missing
  await assert.rejects(async () => core.unwrapKey(await core.pinKek(kdev, ksrv), 'user', wrap, 'pw'));
  await assert.rejects(core.pinKek(kdev, new Uint8Array(8)));
});

test('Face ID key: same device secret opens, a different one does not', async () => {
  const secret = core.randomBytes(32).buffer; const vkRaw = core.newVaultKeyRaw();
  const wrap = await core.wrapKey(await core.bioKek(secret), 'user', vkRaw, 'bio');
  assert.deepEqual(await core.unwrapKey(await core.bioKek(secret), 'user', wrap, 'bio'), vkRaw);
  await assert.rejects(async () => core.unwrapKey(await core.bioKek(core.randomBytes(32).buffer), 'user', wrap, 'bio'));
  await assert.rejects(core.bioKek(new Uint8Array(4).buffer));
});

test('access log: readable device names and filters', () => {
  assert.equal(core.describeDevice('Mozilla/5.0 (iPhone; CPU iPhone OS 27_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.0 Mobile/15E148 Safari/604.1'), 'iPhone · Safari');
  assert.equal(core.describeDevice('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36'), 'Mac · Chrome');
  assert.equal(core.describeDevice('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36 Edg/140.0'), 'Windows PC · Edge');
  assert.equal(core.describeDevice('python-requests/2.32'), 'Unknown device · Script or tool');
  assert.equal(core.describeDevice(''), 'Unknown device · Unknown browser');
  const now = 1_800_000_000_000; const sec = now / 1000;
  const log = [
    { t: sec - 60, e: 'login_ok', ip: '203.0.113.5', ua: 'iPhone Safari/604' },
    { t: sec - 3600, e: 'login_fail', ip: '198.51.100.9', ua: 'python-requests/2.32' },
    { t: sec - 2 * 86400, e: 'pin_locked', ip: '203.0.113.5', ua: 'iPhone Safari/604' },
    { t: sec - 10 * 86400, e: 'rekey', ip: '203.0.113.5', ua: 'Macintosh Chrome/140' },
    { t: sec - 40 * 86400, e: 'save', ip: '203.0.113.5', ua: 'Macintosh Chrome/140' },
    { t: sec - 30, e: 'something_new', ip: '203.0.113.5', ua: '' },
  ];
  const f = (o) => core.filterLog(log, { now, ...o }).map((x) => x.e);
  assert.deepEqual(f({}), log.map((x) => x.e));
  assert.deepEqual(f({ days: 1 }), ['login_ok', 'login_fail', 'something_new']);
  assert.deepEqual(f({ days: 7 }), ['login_ok', 'login_fail', 'pin_locked', 'something_new']);
  assert.deepEqual(f({ type: 'fail' }), ['login_fail', 'pin_locked']);
  assert.deepEqual(f({ type: 'change' }), ['rekey']);
  assert.deepEqual(f({ type: 'save' }), ['save']);
  assert.deepEqual(f({ type: 'signin' }), ['login_ok']);
  assert.deepEqual(f({ text: '198.51' }), ['login_fail']);
  assert.deepEqual(f({ text: 'script' }), ['login_fail']);
  assert.deepEqual(f({ text: 'wrong pin' }), []);
  assert.deepEqual(f({ text: 'MASTER PASSWORD CHANGED' }), ['rekey']);
  assert.deepEqual(f({ type: 'fail', days: 1, text: 'python' }), ['login_fail']);
  const owner = [
    { t: sec - 5, e: 'login_fail_unknown', ip: '198.51.100.9', ua: 'x', u: 'admin', where: 'Lagos, Nigeria' },
    { t: sec - 6, e: 'login_blocked', ip: '198.51.100.9', ua: 'x', where: '' },
    { t: sec - 7, e: 'register_bad_invite', ip: '203.0.113.5', ua: 'x', u: 'mallory', where: 'Toronto, Ontario, Canada' },
  ];
  const g = (o) => core.filterLog(owner, { now, ...o }).map((x) => x.e);
  assert.deepEqual(g({ type: 'fail' }), ['login_fail_unknown', 'login_blocked', 'register_bad_invite']);
  assert.deepEqual(g({ text: 'ADMIN' }), ['login_fail_unknown']);
  assert.deepEqual(g({ text: 'toronto' }), ['register_bad_invite']);
  assert.deepEqual(g({ text: '15 minutes' }), ['login_blocked']);
  for (const k of ['login_fail_unknown', 'login_blocked_unknown', 'login_bad_name', 'recover_fail_unknown', 'recover_blocked', 'recover_blocked_unknown', 'register_bad_invite', 'login_blocked']) assert.equal(core.LOG_EVENTS[k][1], 'fail');
});

test('CSV parser: quotes, commas, line breaks, doubled quotes, BOM, blank lines', () => {
  const csv = '﻿name,url,note\r\n"Smith, John",https://a.com,"line one\nline two"\r\n\r\nplain,"say ""hi""",\n';
  assert.deepEqual(core.parseCsv(csv), [['name', 'url', 'note'], ['Smith, John', 'https://a.com', 'line one\nline two'], ['plain', 'say "hi"', '']]);
  assert.deepEqual(core.parseCsv(''), []);
  assert.deepEqual(core.parseCsv('a,b'), [['a', 'b']]);
});

test('CSV import: Google, Safari, Bitwarden, LastPass and Firefox layouts', () => {
  const pick = (r) => r.items.map((i) => [i.title, i.username, i.password, i.url, i.notes]);
  const google = 'name,url,username,password,note\nexample.com,https://example.com/login,me@example.com,"p,ass""word",my note\n,https://shop.test/,bob,secret123,\nandroid app,android://abc==@com.app.x/,me,apppass,\n';
  assert.deepEqual(pick(core.importCsv(google)), [
    ['example.com', 'me@example.com', 'p,ass"word', 'https://example.com/login', 'my note'],
    ['shop.test', 'bob', 'secret123', 'https://shop.test/', ''],
    ['android app', 'me', 'apppass', '', ''],
  ]);
  const safari = 'Title,URL,Username,Password,Notes,OTPAuth\nBank (me),https://bank.test/,me,Tr0ub4dor,,\n';
  assert.deepEqual(pick(core.importCsv(safari)), [['Bank (me)', 'me', 'Tr0ub4dor', 'https://bank.test/', '']]);
  const bitwarden = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Mail,hello,,0,https://mail.test,me@x.com,pw1,\n';
  assert.deepEqual(pick(core.importCsv(bitwarden)), [['Mail', 'me@x.com', 'pw1', 'https://mail.test/', 'hello']]);
  const lastpass = 'url,username,password,totp,extra,name,grouping,fav\nhttps://lp.test,u,pw2,,note here,LP Site,,0\n';
  assert.deepEqual(pick(core.importCsv(lastpass)), [['LP Site', 'u', 'pw2', 'https://lp.test/', 'note here']]);
  const firefox = '"url","username","password","httpRealm","formActionOrigin","guid"\n"https://ff.test","u","pw3",,"https://ff.test","{x}"\n';
  assert.deepEqual(pick(core.importCsv(firefox)), [['ff.test', 'u', 'pw3', 'https://ff.test/', '']]);
});

test('CSV import: skips, duplicates, cleaning and bad files', () => {
  const csv = 'name,url,username,password,note\nA,https://a.test,me,pw-a,\nA,https://a.test,ME,pw-a,\nNoPw,https://b.test,me,,\nBig,https://c.test,me,' + 'x'.repeat(300) + ',\n<img src=x onerror=alert(1)>,javascript:alert(1),me​,pw\u0000d,\nExisting,https://e.test,me,pw-e,\n';
  const existing = core.sanitizeItems([{ id: 'e1', title: 'Old name', username: 'me', password: 'pw-e', url: 'https://e.test', updatedAt: 1 }, { id: 'e2', deleted: true, updatedAt: 2 }]);
  const r = core.importCsv(csv, existing);
  assert.equal(r.items.length, 2);
  assert.equal(r.duplicates, 2); // same site and password twice in the file, and one already in the vault
  assert.deepEqual(r.skipped, [{ line: 4, reason: 'no password' }, { line: 5, reason: 'password longer than 256 characters' }]);
  const evil = r.items[1];
  assert.equal(evil.title, '<img src=x onerror=alert(1)>'); // kept as text, shown as text
  assert.equal(evil.url, ''); assert.equal(evil.username, 'me'); assert.equal(evil.password, 'pwd');
  assert.ok(r.items.every((i) => /^[A-Za-z0-9-]{8,64}$/.test(i.id) && i.updatedAt > 0 && i.deleted === false));
  assert.equal(new Set(r.items.map((i) => i.id)).size, 2);
  assert.equal(core.importCsv(csv, existing.concat(r.items)).items.length, 0); // importing the same file twice adds nothing
  assert.throws(() => core.importCsv('just some text'), { message: 'csv_empty' });
  assert.throws(() => core.importCsv('a,b\n1,2\n'), { message: 'csv_no_password_column' });
  assert.throws(() => core.importCsv('password\n' + 'x\n'.repeat(5001)), { message: 'csv_too_big' });
});

test('rollback detection: older and swapped copies are flagged, normal updates are not', async () => {
  assert.equal(core.checkRollback(7, 'aa', 8, 'bb'), null);   // newer copy from another device
  assert.equal(core.checkRollback(7, 'aa', 7, 'aa'), null);   // nothing changed
  assert.equal(core.checkRollback(7, 'aa', 6, 'cc'), 'older');
  assert.equal(core.checkRollback(7, 'aa', 0, ''), 'older');
  assert.equal(core.checkRollback(7, 'aa', 7, 'zz'), 'swapped');
  assert.equal(core.checkRollback(7, '', 7, 'zz'), null);     // a device upgraded from an older release has no fingerprint yet
  assert.equal(core.checkRollback(0, '', 1, 'aa'), null);     // a brand new device has nothing to compare
  assert.equal(await core.sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('two-factor setup: secret format and authenticator link', () => {
  const a = core.newTotpSecret();
  assert.match(a, /^[A-Z2-7]{32}$/);
  assert.notEqual(a, core.newTotpSecret());
  assert.equal(core.otpauthUri('JBSWY3DPEHPK3PXP', 'me@x'), 'otpauth://totp/Vault:me%40x?secret=JBSWY3DPEHPK3PXP&issuer=Vault&algorithm=SHA1&digits=6&period=30');
  for (const k of ['totp_on', 'totp_off', 'totp_fail', 'device_trusted', 'restore', 'rollback_seen']) assert.ok(core.LOG_EVENTS[k]);
});

test('authenticator codes in entries: key formats and the RFC 6238 reference values', async () => {
  const KEY = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'; // "12345678901234567890"
  assert.equal(core.normalizeTotp(''), '');
  assert.equal(core.normalizeTotp(' gezd gnbv-gy3t qojq gezd gnbv gy3t qojq== '), KEY);
  assert.equal(core.normalizeTotp('otpauth://totp/Example:me%40x.com?secret=' + KEY.toLowerCase() + '&issuer=Example'), KEY);
  assert.equal(core.normalizeTotp('otpauth://totp/x?issuer=A&secret=' + KEY + '&algorithm=SHA1&digits=6&period=30'), KEY);
  for (const bad of ['short', 'not base32 !!!!!!!!!!!!', '1111111111111111', 'otpauth://totp/x?issuer=A']) assert.throws(() => core.normalizeTotp(bad), { message: 'bad_totp_secret' });
  for (const odd of ['otpauth://hotp/x?secret=' + KEY, 'otpauth://totp/x?secret=' + KEY + '&digits=8', 'otpauth://totp/x?secret=' + KEY + '&period=60', 'otpauth://totp/x?secret=' + KEY + '&algorithm=SHA256']) assert.throws(() => core.normalizeTotp(odd), { message: 'totp_unsupported' });
  // RFC 6238 appendix B (SHA-1), last six digits of each published value
  for (const [t, code] of [[59, '287082'], [1111111109, '081804'], [1111111111, '050471'], [1234567890, '005924'], [2000000000, '279037'], [20000000000, '353130']]) {
    assert.equal((await core.totpNow(KEY, t * 1000)).code, code);
  }
  assert.equal((await core.totpNow(KEY, 59 * 1000)).left, 1);
  assert.equal((await core.totpNow(KEY, 60 * 1000)).left, 30);
  await assert.rejects(core.totpNow('nonsense'));
});

test('entries keep favourite and authenticator key through cleaning, and old entries keep their shape', () => {
  const KEY = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const [a, b, c] = core.sanitizeItems([
    { id: 'a', title: 'A', password: 'p', fav: true, totp: KEY.toLowerCase(), updatedAt: 1 },
    { id: 'b', title: 'B', password: 'p', fav: 'yes', totp: '<script>', updatedAt: 1 },
    { id: 'c', title: 'C', password: 'p', updatedAt: 1 },
  ]);
  assert.equal(a.fav, true); assert.equal(a.totp, KEY);
  assert.ok(!('fav' in b) && !('totp' in b));
  assert.deepEqual(Object.keys(c), ['id', 'title', 'username', 'password', 'url', 'notes', 'createdAt', 'updatedAt', 'deleted']);
  const ok = { title: 'T', username: 'u', password: 'pw', url: '', notes: '' };
  assert.equal(core.validateEntry({ ...ok, totp: 'gezd gnbv gy3t qojq' }).totp, 'GEZDGNBVGY3TQOJQ');
  assert.ok(!('totp' in core.validateEntry({ ...ok, totp: '  ' })));
  assert.throws(() => core.validateEntry({ ...ok, totp: 'abc' }), { message: 'bad_totp_secret' });
  const csv = 'name,url,username,password,note,otpauth\nSite,https://s.test,u,pw,,otpauth://totp/Site:u?secret=' + KEY + '\nOther,https://o.test,u,pw2,,garbage\n';
  const r = core.importCsv(csv);
  assert.equal(r.items[0].totp, KEY); assert.ok(!('totp' in r.items[1])); assert.equal(r.items.length, 2);
});

test('list order: favourites, then recently used on this device, then the rest by name', () => {
  const items = ['delta', 'Alpha', 'charlie', 'Bravo', 'echo', 'foxtrot'].map((t, i) => ({ id: 'i' + i, title: t }));
  items[4].fav = true; items[1].fav = true; // echo, Alpha
  const shape = (g) => g.map((x) => [x.label, x.items.map((i) => i.title)]);
  assert.deepEqual(shape(core.groupForList(items, { i0: 50, i3: 90, i4: 99, gone: 5 })), [
    ['Favourites', ['Alpha', 'echo']],
    ['Recently used', ['Bravo', 'delta']],
    ['All passwords', ['charlie', 'foxtrot']],
  ]);
  assert.deepEqual(shape(core.groupForList(items.filter((i) => !i.fav))), [['', ['Bravo', 'charlie', 'delta', 'foxtrot']]]);
  assert.deepEqual(shape(core.groupForList(items.filter((i) => !i.fav), { i0: 1, i2: 2, i3: 3, i5: 4 }, 2)), [['Recently used', ['foxtrot', 'Bravo']], ['All passwords', ['charlie', 'delta']]]);
  assert.deepEqual(core.groupForList([]), []);
  const flat = core.groupForList(items, { i0: 1 }).flatMap((g) => g.items); assert.equal(new Set(flat).size, items.length); // every entry appears exactly once
});

test('recently deleted: entries keep their content for 30 days, then become removal markers', () => {
  const DAY = 86400000, now = 1800000000000;
  const items = core.sanitizeItems([
    { id: 'a', title: 'Fresh', password: 'pw-a', updatedAt: 5, trashedAt: now - 29 * DAY },
    { id: 'b', title: 'Expired', password: 'pw-b', updatedAt: 5, trashedAt: now - 30 * DAY },
    { id: 'c', title: 'Live', password: 'pw-c', updatedAt: 5, trashedAt: 'soon', pwAt: -4 },
    { id: 'd', deleted: true, updatedAt: 9, trashedAt: 3 },
  ]);
  assert.equal(items[0].trashedAt, now - 29 * DAY);
  assert.equal(items[0].password, 'pw-a'); // content kept while in the trash
  assert.ok(!('trashedAt' in items[2]) && !('pwAt' in items[2])); // malformed values dropped
  assert.deepEqual(items[3], { id: 'd', deleted: true, updatedAt: 9 });
  const { items: out, purged } = core.purgeTrash(items, now);
  assert.equal(purged, 1);
  assert.deepEqual(out[1], { id: 'b', deleted: true, updatedAt: now }); // nothing of the entry is left
  assert.equal(out[0], items[0]);
  assert.equal(out[2], items[2]);
  assert.equal(core.purgeTrash(out, now).purged, 0);
  assert.equal(core.trashDaysLeft(items[0], now), 1);
  assert.equal(core.trashDaysLeft({ trashedAt: now }, now), 30);
  // A trashed entry does not count as reused, and does not block importing the same login again.
  assert.deepEqual(core.findReused([{ id: 'x', password: 'same' }, { id: 'y', password: 'same', trashedAt: 1 }]), []);
  const csv = 'name,url,username,password\nFresh,,,pw-a\n';
  assert.equal(core.importCsv(csv, items).items.length, 1);
  // Deleting on one device and restoring on another: the later action wins.
  const trashed = { id: 'm', title: 'M', password: 'p', updatedAt: 10, trashedAt: 10 };
  const restored = { id: 'm', title: 'M', password: 'p', updatedAt: 20 };
  assert.ok(!core.mergeItems([trashed], [restored])[0].trashedAt);
  assert.ok(!core.mergeItems([restored], [trashed])[0].trashedAt);
  assert.equal(core.mergeItems([restored], [{ ...trashed, updatedAt: 30, trashedAt: 30 }])[0].trashedAt, 30);
});

test('health summary: counts each entry once and ignores trashed, deleted and edited entries', () => {
  const DAY = 86400000, now = 1800000000000;
  const strong = (n) => `Zq7!vK2#mX9$pL4@-${n}`;
  const items = [
    { id: 'leak', title: 'Leaked', password: strong(1), updatedAt: 100 },
    { id: 'edited', title: 'Edited since check', password: strong(2), updatedAt: 200 },
    { id: 'r1', title: 'Reuse 1', password: strong(3), updatedAt: 1 },
    { id: 'r2', title: 'Reuse 2', password: strong(3), updatedAt: 1 },
    { id: 'weakold', title: 'Weak and old', password: 'abc123', updatedAt: 1, pwAt: now - 400 * DAY },
    { id: 'young', title: 'Young', password: strong(4), updatedAt: 1, pwAt: now - 364 * DAY },
    { id: 'noage', title: 'Imported, age unknown', password: strong(5), updatedAt: 1 },
    { id: 'bin', title: 'In trash', password: 'abc123', updatedAt: 100, trashedAt: 5, pwAt: 1 },
    { id: 'gone', deleted: true, updatedAt: 1 },
  ];
  const breach = { leak: [1010, 100], edited: [5, 100], bin: [9, 100], young: [0, 1] };
  const f = core.healthFindings(items, breach, now);
  assert.deepEqual(f.leaked.map((x) => [x.it.id, x.count]), [['leak', 1010]]);
  assert.deepEqual(f.reused.map((g) => g.map((it) => it.id)), [['r1', 'r2']]);
  assert.deepEqual(f.weak.map((it) => it.id), ['weakold']);
  assert.deepEqual(f.old.map((it) => it.id), ['weakold']);
  assert.equal(f.total, 4); // leak, r1, r2, weakold (weak and old, counted once)
  assert.equal(f.checked, 7);
  assert.equal(core.healthFindings(items.slice(5, 7), {}, now).total, 0);
  assert.equal(core.healthFindings([], undefined, now).total, 0);
});

test('vault format: a copy written by a newer app version is refused instead of being opened and trimmed', async () => {
  const key = await core.importVaultKey(core.randomBytes(32));
  const blob = await core.encryptVault(key, 'u', [{ id: '1', title: 'A', password: 'p', updatedAt: 1, trashedAt: 7, pwAt: 3 }]);
  const back = await core.decryptVault(key, 'u', blob);
  assert.equal(back[0].trashedAt, 7);
  assert.equal(back[0].pwAt, 3);
  // Build a blob the way a future version would, with a higher format number.
  const seal = async (obj) => {
    const iv = core.randomBytes(12);
    const k = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt']);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode('vault-v1|u') }, k, new TextEncoder().encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, iv: core.b64.enc(iv), ct: core.b64.enc(new Uint8Array(ct)) });
  };
  const raw = core.randomBytes(32);
  const k2 = await core.importVaultKey(raw.slice());
  await assert.rejects(core.decryptVault(k2, 'u', await seal({ fmt: core.VAULT_FORMAT + 1, items: [] })), /newer_format/);
  assert.deepEqual(await core.decryptVault(k2, 'u', await seal({ items: [{ id: 'o', title: 'Old format', updatedAt: 1 }] })), core.sanitizeItems([{ id: 'o', title: 'Old format', updatedAt: 1 }]));
});

test('tags: cleaned, limited, matched without regard to case, and kept through encrypt and import', async () => {
  assert.deepEqual(core.normalizeTags(' Work ,banking;  work , Side   project\n​Hidden<b> '), ['Work', 'banking', 'Side project', 'Hidden b']);
  assert.deepEqual(core.normalizeTags(''), []);
  assert.deepEqual(core.normalizeTags(undefined), []);
  assert.deepEqual(core.normalizeTags(['ok', 7, null, { a: 1 }, 'OK', 'two']), ['ok', 'two']);
  assert.equal(core.normalizeTags('x'.repeat(40))[0].length, core.TAG_LEN);
  assert.throws(() => core.normalizeTags('x'.repeat(25), true), /bad_tags/);
  assert.equal(core.normalizeTags('a,b,c,d,e,f,g,h').length, core.TAG_MAX);
  assert.throws(() => core.normalizeTags('a,b,c,d,e,f,g', true), /too_many_tags/);
  const base = { title: 'T', username: '', password: 'pw-123456', url: '', notes: '' };
  assert.deepEqual(core.validateEntry({ ...base, tags: 'Work, Banking' }).tags, ['Work', 'Banking']);
  assert.ok(!('tags' in core.validateEntry(base)));
  assert.throws(() => core.validateEntry({ ...base, tags: 'y'.repeat(30) }), /bad_tags/);
  const items = core.sanitizeItems([
    { id: '1', title: 'A', password: 'p', updatedAt: 1, tags: ['Work', '<img src=x>', 'work', 5] },
    { id: '2', title: 'B', password: 'p2', updatedAt: 1, tags: 'not a list' },
    { id: '3', title: 'C', password: 'p3', updatedAt: 1, tags: ['WORK', 'Bank'] },
    { id: '4', title: 'D', password: 'p4', updatedAt: 1, tags: ['Bank'], trashedAt: 9 },
  ]);
  assert.deepEqual(items[0].tags, ['Work', 'img src=x']);
  assert.ok(!('tags' in items[1]));
  assert.deepEqual(core.allTags(items), [{ tag: 'Bank', count: 1 }, { tag: 'img src=x', count: 1 }, { tag: 'Work', count: 2 }]);
  assert.ok(core.hasTag(items[2], 'work') && !core.hasTag(items[1], 'work'));
  const key = await core.importVaultKey(core.randomBytes(32));
  assert.deepEqual((await core.decryptVault(key, 'u', await core.encryptVault(key, 'u', items)))[2].tags, ['WORK', 'Bank']);
  const bw = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork/Clients,,login,Acme,,,0,https://acme.test,me,pw-acme-1,\n,,login,Plain,,,0,,me,pw-plain-1,\n';
  const got = core.importCsv(bw, []).items;
  assert.deepEqual(got[0].tags, ['Work', 'Clients']);
  assert.ok(!('tags' in got[1]));
  assert.ok(!('tags' in core.importCsv('name,url,username,password,note\nG,https://g.test,me,pw-g-12345,\n', []).items[0])); // Google export has no folders
});

test('version history: going back restores the old copy and moves newer entries to Recently deleted', () => {
  const e = (id, title, extra = {}) => ({ id, title, username: '', password: 'pw-' + title, url: '', notes: '', createdAt: 1, updatedAt: 5, deleted: false, ...extra });
  const snapshot = [e('a', 'Alpha'), e('b', 'Bravo', { tags: ['Work'] }), e('c', 'Charlie'), e('t', 'Was in trash', { trashedAt: 3 }), { id: 'x', deleted: true, updatedAt: 2 }];
  const current = [
    e('a', 'Alpha'),                               // untouched
    e('b', 'Bravo', { password: 'changed', updatedAt: 50 }), // edited since
    { id: 'c', deleted: true, updatedAt: 60 },     // deleted for good since
    e('n', 'New since'),                           // added since
    e('g', 'Already in trash', { trashedAt: 40 }),
    { id: 'z', deleted: true, updatedAt: 9 },
  ];
  assert.deepEqual(core.snapshotDiff(current, snapshot), { total: 3, back: 1, changed: 1, removed: 1 });
  assert.deepEqual(core.snapshotDiff(snapshot, snapshot), { total: 3, back: 0, changed: 0, removed: 0 });
  const now = 1000;
  const out = core.restoreSnapshot(current, snapshot, now);
  const by = Object.fromEntries(out.map((it) => [it.id, it]));
  assert.equal(new Set(out.map((it) => it.id)).size, out.length);
  assert.equal(by.b.password, 'pw-Bravo'); assert.deepEqual(by.b.tags, ['Work']); assert.equal(by.b.updatedAt, now);
  assert.ok(!by.c.deleted && by.c.title === 'Charlie' && by.c.updatedAt === now); // back from permanent deletion
  assert.equal(by.n.trashedAt, now); assert.equal(by.n.title, 'New since');           // kept, recoverable
  assert.equal(by.g.trashedAt, 40);                                                   // left alone
  assert.deepEqual(by.z, { id: 'z', deleted: true, updatedAt: 9 });
  assert.equal(by.t.trashedAt, 3);                                                    // as it was in the old copy
  assert.ok(!('x' in by)); // an old removal marker for something this device never had is not brought back
  // The restored state wins over what any other device still holds.
  const merged = core.mergeItems(current, out);
  assert.equal(merged.find((it) => it.id === 'b').password, 'pw-Bravo');
  assert.equal(core.snapshotDiff(out, snapshot).back + core.snapshotDiff(out, snapshot).changed + core.snapshotDiff(out, snapshot).removed, 0);
  assert.deepEqual(core.restoreSnapshot([], [], now), []);
});

/* ---------- Secret key ---------- */

test('a secret key is 25 characters in five groups and is different every time', () => {
  const a = core.generateSecretKey();
  const b = core.generateSecretKey();
  assert.match(a, /^([0-9A-HJKMNP-TV-Z]{5}-){4}[0-9A-HJKMNP-TV-Z]{5}$/);
  assert.notEqual(a, b);
});

test('a typed secret key is tolerant of case, spacing and look-alike letters', () => {
  const key = '0O1IL-ABCDE-FGHJK-MNPQR-STVWX';
  assert.equal(core.normalizeSecretKey(key), '00111ABCDEFGHJKMNPQRSTVWX');
  assert.equal(core.normalizeSecretKey(' 0o1il abcde fghjk mnpqr stvwx '), '00111ABCDEFGHJKMNPQRSTVWX');
  assert.equal(core.formatSecretKey('00111abcdefghjkmnpqrstvwx'), '00111-ABCDE-FGHJK-MNPQR-STVWX');
  for (const bad of ['', 'ABCDE', 'ABCDE-FGHJK-MNPQR-STVWX-YZ', 'UUUUU-UUUUU-UUUUU-UUUUU-UUUUU', '0'.repeat(26)]) {
    assert.throws(() => core.normalizeSecretKey(bad), /bad_secret_key/, bad);
  }
});

test('with a secret key on, the keys depend on both the password and the secret key', async () => {
  const on = { ...kdf, sk: 1 };
  const k1 = core.generateSecretKey();
  const k2 = core.generateSecretKey();
  const plain = await core.deriveKeys('correct horse battery staple', salt, kdf);
  const a = await core.deriveKeys('correct horse battery staple', salt, on, k1);
  const again = await core.deriveKeys('correct horse battery staple', salt, on, k1.toLowerCase().replace(/-/g, ' '));
  const otherKey = await core.deriveKeys('correct horse battery staple', salt, on, k2);
  const otherPw = await core.deriveKeys('correct horse battery stapl3', salt, on, k1);
  assert.equal(a.auth, again.auth);
  assert.notEqual(a.auth, plain.auth);
  assert.notEqual(a.auth, otherKey.auth);
  assert.notEqual(a.auth, otherPw.auth);
  assert.notDeepEqual(a.legacyRaw, plain.legacyRaw);
  // the vault key wrapped with the secret key on cannot be opened with the password alone
  const vk = core.newVaultKeyRaw();
  const wrap = await core.wrapKey(a.kek, 'alice', vk);
  assert.deepEqual(await core.unwrapKey(again.kek, 'alice', wrap), vk);
  await assert.rejects(core.unwrapKey(plain.kek, 'alice', wrap));
  await assert.rejects(core.unwrapKey(otherKey.kek, 'alice', wrap));
});

test('an account with a secret key refuses to derive keys without one, and ignores one when it is off', async () => {
  const on = { ...kdf, sk: 1 };
  await assert.rejects(core.deriveKeys('correct horse battery staple', salt, on), /need_secret_key/);
  await assert.rejects(core.deriveKeys('correct horse battery staple', salt, on, 'not a key'), /bad_secret_key/);
  const plain = await core.deriveKeys('correct horse battery staple', salt, kdf);
  const ignored = await core.deriveKeys('correct horse battery staple', salt, kdf, core.generateSecretKey());
  assert.equal(plain.auth, ignored.auth);
});

test('the secret key flag survives the safety check on key settings, and only as 1', () => {
  assert.deepEqual(core.checkKdf({ ...kdf, sk: 1 }), { ...kdf, sk: 1 });
  assert.deepEqual(core.checkKdf({ ...kdf, sk: 0 }), kdf);
  assert.deepEqual(core.checkKdf({ ...kdf, sk: true, extra: 9 }), kdf);
});

/* ---------- Password history ---------- */

test('replacing a password keeps the outgoing one, newest first, five at most', () => {
  let it = { password: 'p0', pwAt: 100, updatedAt: 100 };
  for (let n = 1; n <= 7; n++) {
    const hist = core.pushPasswordHistory(it, 'p' + n);
    it = { password: 'p' + n, pwAt: 100 + n, updatedAt: 100 + n, hist };
  }
  assert.deepEqual(it.hist.map((h) => h.p), ['p6', 'p5', 'p4', 'p3', 'p2']);
  assert.deepEqual(it.hist.map((h) => h.at), [106, 105, 104, 103, 102]);
  assert.equal(core.PW_HISTORY, 5);
});

test('history ignores a password set to itself or from blank, and never lists one twice', () => {
  assert.deepEqual(core.pushPasswordHistory({ password: 'same', pwAt: 5 }, 'same'), []);
  assert.deepEqual(core.pushPasswordHistory({ password: '', pwAt: 5 }, 'new'), []);
  const hist = core.pushPasswordHistory({ password: 'a', pwAt: 9, hist: [{ p: 'b', at: 3 }, { p: 'a', at: 1 }] }, 'c');
  assert.deepEqual(hist, [{ p: 'a', at: 9 }, { p: 'b', at: 3 }]);
  assert.deepEqual(core.pushPasswordHistory({ password: 'x', updatedAt: 7 }, 'y'), [{ p: 'x', at: 7 }]);
});

test('history survives cleaning, bounded and stripped of anything unexpected', () => {
  const base = { id: 'a1', title: 'T', username: '', password: 'now', url: '', notes: '', createdAt: 1, updatedAt: 2 };
  const many = Array.from({ length: 9 }, (_, i) => ({ p: 'old' + i, at: i + 1, extra: 'x' }));
  const [clean] = core.sanitizeItems([{ ...base, hist: [...many.slice(0, 2), null, 'junk', { p: '', at: 4 }, { p: 5 }, ...many.slice(2)] }]);
  assert.equal(clean.hist.length, 5);
  assert.deepEqual(clean.hist[0], { p: 'old0', at: 1 });
  assert.ok(clean.hist.every((h) => Object.keys(h).join() === 'p,at'));
  const [long] = core.sanitizeItems([{ ...base, hist: [{ p: 'x'.repeat(400), at: -3 }] }]);
  assert.deepEqual(long.hist, [{ p: 'x'.repeat(256), at: 0 }]);
  for (const none of [undefined, [], 'nope', [{ p: '' }]]) assert.ok(!('hist' in core.sanitizeItems([{ ...base, hist: none }])[0]));
});

test('history travels through encryption and is carried by a merge', async () => {
  const vk = await core.importVaultKey(core.newVaultKeyRaw());
  const it = { id: 'h1', title: 'T', username: 'u', password: 'now', url: '', notes: '', createdAt: 1, updatedAt: 9, deleted: false, pwAt: 9, hist: [{ p: 'before', at: 4 }] };
  const back = await core.decryptVault(vk, 'alice', await core.encryptVault(vk, 'alice', [it]));
  assert.deepEqual(back[0].hist, [{ p: 'before', at: 4 }]);
  const merged = core.mergeItems([{ ...it, hist: undefined, password: 'older', updatedAt: 3 }], back);
  assert.deepEqual(merged.find((x) => x.id === 'h1').hist, [{ p: 'before', at: 4 }]);
});

/* ---------- Protected entries ---------- */

test('the protected mark is kept only when it is exactly true, and travels through encryption', async () => {
  const base = { id: 'p1', title: 'Bank', username: '', password: 'x', url: '', notes: '', createdAt: 1, updatedAt: 2 };
  assert.equal(core.sanitizeItems([{ ...base, prot: true }])[0].prot, true);
  for (const v of [false, 1, 'true', null, undefined, {}]) assert.ok(!('prot' in core.sanitizeItems([{ ...base, prot: v }])[0]), String(v));
  const vk = await core.importVaultKey(core.newVaultKeyRaw());
  const back = await core.decryptVault(vk, 'alice', await core.encryptVault(vk, 'alice', [{ ...base, deleted: false, prot: true }]));
  assert.equal(back[0].prot, true);
});

/* ---------- Access log chain ---------- */

async function chainOf(count, start = 1, prev = '0'.repeat(64)) {
  const out = [];
  let p = prev;
  for (let i = 0; i < count; i++) {
    const e = { n: start + i, t: 1000 + i, e: i % 2 ? 'login_ok' : 'login_fail', ip: '10.0.0.' + i, ua: 'Mozilla/5.0 test', s: 'account', p };
    if (i % 3 === 0) e.u = 'someone';
    e.h = await core.auditHash(e);
    p = e.h;
    out.push(e);
  }
  return out;
}

test('an untouched log checks out, in any order, and reports its newest entry', async () => {
  const log = await chainOf(6);
  const r = await core.verifyLog([...log].reverse());
  assert.equal(r.state, 'ok');
  assert.equal(r.checked, 6);
  assert.deepEqual(r.head, { n: 6, h: log[5].h });
  assert.equal((await core.verifyLog(log, { n: 4, h: log[3].h })).state, 'ok');
  assert.equal((await core.verifyLog([])).state, 'empty');
});

test('the fingerprint covers every field of an entry', async () => {
  const [e] = await chainOf(1);
  for (const [k, v] of [['n', 2], ['t', 5], ['e', 'rekey'], ['ip', '10.9.9.9'], ['ua', 'other'], ['u', 'else'], ['p', 'f'.repeat(64)]]) {
    assert.notEqual(await core.auditHash({ ...e, [k]: v }), e.h, k);
  }
  const { u, ...noUser } = e;
  assert.notEqual(await core.auditHash(noUser), e.h);
});

test('a changed, removed or reordered entry is found, with its number', async () => {
  const log = await chainOf(6);
  const edited = log.map((e) => (e.n === 3 ? { ...e, e: 'login_ok', ip: '1.2.3.4' } : e));
  assert.deepEqual([(await core.verifyLog(edited)).state, (await core.verifyLog(edited)).at], ['broken', 3]);
  const removed = log.filter((e) => e.n !== 4);
  assert.deepEqual([(await core.verifyLog(removed)).state, (await core.verifyLog(removed)).at], ['broken', 4]);
  const swapped = log.map((e) => (e.n === 2 ? { ...log[4], n: 2 } : e));
  assert.equal((await core.verifyLog(swapped)).state, 'broken');
});

test('a log rewritten with fresh fingerprints, or cut short, is caught by what the device remembers', async () => {
  const log = await chainOf(6);
  const remembered = { n: 6, h: log[5].h };
  // an attacker removes entry 3 and recomputes everything after it: the chain is perfect again
  const forged = [...log.slice(0, 2), ...(await chainOf(3, 3, log[1].h))];
  assert.equal((await core.verifyLog(forged)).state, 'ok');
  assert.deepEqual([(await core.verifyLog(forged, remembered)).state, (await core.verifyLog(forged, remembered)).at], ['truncated', 6]);
  const same = [...log.slice(0, 2), ...(await chainOf(4, 3, log[1].h)).map((e) => ({ ...e, t: e.t + 50 }))];
  for (const e of same.slice(2)) { e.p = same[same.indexOf(e) - 1].h; e.h = await core.auditHash(e); }
  assert.deepEqual([(await core.verifyLog(same, remembered)).state, (await core.verifyLog(same, remembered)).at], ['rewritten', 6]);
  assert.equal((await core.verifyLog(log.slice(0, 4), remembered)).state, 'truncated');
  assert.equal((await core.verifyLog([], remembered)).state, 'truncated');
});

test('retention dropping old entries from the front is not an alarm', async () => {
  const log = await chainOf(10);
  const kept = log.slice(4);
  assert.equal((await core.verifyLog(kept)).state, 'ok');
  assert.equal((await core.verifyLog(kept, { n: 2, h: log[1].h })).state, 'ok');
  assert.equal((await core.verifyLog(kept, { n: 8, h: log[7].h })).state, 'ok');
});

test('entries from before the chain are counted, not failed, and server-wide entries are checked with gaps', async () => {
  const log = await chainOf(3);
  const legacy = [{ t: 5, e: 'login_ok', ip: '10.0.0.1', ua: 'x', s: 'account' }, { t: 6, e: 'login_ok', ip: '10.0.0.1', ua: 'x', s: 'account' }];
  const r = await core.verifyLog([...legacy, ...log]);
  assert.deepEqual([r.state, r.checked, r.legacy], ['ok', 3, 2]);
  assert.equal((await core.verifyLog(legacy)).state, 'empty');
  const server = (await chainOf(6)).map((e) => ({ ...e, s: 'server' })).filter((e) => e.n !== 3);
  const both = await core.verifyLog([...log, ...server]);
  assert.deepEqual([both.state, both.checked, both.server], ['ok', 3, 5]);
  const bad = server.map((e) => (e.n === 5 ? { ...e, ip: '6.6.6.6' } : e));
  const found = await core.verifyLog([...log, ...bad]);
  assert.deepEqual([found.state, found.at, found.where], ['broken', 5, 'server']);
});

/* ---------- Security posture ---------- */

const NOW = 1_800_000_000_000;
const DAYMS = 86400000;
const strongFacts = () => ({
  reg: false, keep: 2000, alerts: true,
  devices: [{ last: NOW / 1000 - 3600, current: true }, { last: NOW / 1000 - 5 * 86400 }, { last: NOW / 1000 - 400 * 86400, off: 1 }],
  health: { leaked: 0, weak: 0, reused: 0, checked: 40 }, breachAt: NOW - 2 * DAYMS,
  sites: { loaded: true, high: 0, check: 0 }, policy: { at: 1, text: 'at least 14 characters, no expiry', pct: 100 }, sk: true, totp: true, keys: 2, backup: 10, recovery: true, lockMin: 5, prot: 3,
  kdf: { alg: 'argon2id', m: 65536, t: 3, p: 1, sk: 1 }, https: true,
  log: { state: 'ok', checked: 120, head: { n: 120, h: 'x' }, failed7: 1, blocked7: 0 }, versions: 6, backupAt: NOW - 3 * DAYMS, drillAt: NOW - 5 * DAYMS,
});
const statusOf = (p, id) => p.controls.find((c) => c.id === id).status;

test('a fully set up account scores 100, with built-in and by-hand controls left out of the score', () => {
  const p = core.assessPosture(strongFacts(), NOW);
  assert.equal(p.score, 100);
  assert.deepEqual([p.fail, p.warn, p.next.length], [0, 0, 0]);
  assert.equal(p.scored, p.pass);
  assert.equal(statusOf(p, 'DE-5'), 'manual');
  assert.equal(statusOf(p, 'RS-1'), 'builtin');
  assert.ok(p.controls.length > p.scored);
  // every control is filed under a real function and carries a category, a title and evidence
  for (const c of p.controls) {
    assert.ok(core.CSF[c.fn], c.id);
    assert.match(c.ref, /^(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}$/, c.id);
    assert.equal(c.ref.slice(0, 2), c.fn, c.id);
    assert.ok(c.title && c.evidence && core.POSTURE_STATUS[c.status], c.id);
  }
  assert.equal(new Set(p.controls.map((c) => c.id)).size, p.controls.length);
  assert.deepEqual([...new Set(p.controls.map((c) => c.fn))], ['GV', 'ID', 'PR', 'DE', 'RS', 'RC']);
});

test('each weakness moves exactly its own control', () => {
  const cases = [
    ['GV-1', { reg: true }, 'fail'], ['ID-2', { health: { leaked: 2, weak: 0, reused: 0, checked: 40 } }, 'fail'],
    ['ID-2', { breachAt: 0 }, 'warn'], ['ID-3', { health: { leaked: 0, weak: 3, reused: 2, checked: 40 } }, 'warn'],
    ['GV-3', { policy: { at: 0, text: 'x', pct: 40 } }, 'warn'], ['ID-4', { sites: { loaded: true, high: 2, check: 5 } }, 'fail'], ['ID-4', { sites: { loaded: true, high: 0, check: 5 } }, 'warn'],
    ['PR-1', { sk: false }, 'fail'], ['PR-3', { keys: 0 }, 'warn'], ['PR-4', { lockMin: 60 }, 'warn'], ['PR-4', { lockMin: 0 }, 'warn'],
    ['PR-5', { prot: 0 }, 'warn'], ['PR-6', { kdf: { alg: 'argon2id', m: 19456, t: 2, p: 1 } }, 'warn'], ['PR-7', { https: false }, 'fail'],
    ['DE-1', { log: { state: 'rewritten', at: 7, checked: 9 } }, 'fail'], ['DE-1', { log: { state: 'empty', checked: 0 } }, 'warn'],
    ['DE-2', { alerts: false }, 'fail'], ['DE-3', { breachAt: NOW - 45 * DAYMS }, 'warn'],
    ['DE-4', { log: { state: 'ok', checked: 5, head: { n: 5 }, failed7: 9, blocked7: 1 } }, 'warn'],
    ['RS-2', { backup: 2 }, 'warn'], ['RS-2', { backup: 0 }, 'fail'], ['RC-1', { recovery: false }, 'fail'],
    ['RC-2', { versions: 0 }, 'warn'], ['RC-3', { backupAt: 0 }, 'warn'], ['RC-3', { backupAt: NOW - 40 * DAYMS }, 'warn'], ['RC-4', { drillAt: 0 }, 'warn'], ['RC-4', { drillAt: NOW - 100 * DAYMS }, 'warn'],
  ];
  const base = core.assessPosture(strongFacts(), NOW);
  for (const [id, change, want] of cases) {
    const p = core.assessPosture({ ...strongFacts(), ...change }, NOW);
    assert.equal(statusOf(p, id), want, id + ' ' + JSON.stringify(change));
    const moved = p.controls.filter((c, i) => c.status !== base.controls[i].status).map((c) => c.id);
    assert.ok(moved.includes(id) && moved.every((m) => m === id || (id === 'ID-2' && m === 'DE-3') || (id === 'DE-3' && m === 'ID-2') || (id.startsWith('DE-') && m.startsWith('DE-'))), id + ' moved ' + moved);
    assert.ok(p.score < 100, id);
  }
});

test('turning two-factor off fails it, fails the key control and makes backup codes not applicable', () => {
  const p = core.assessPosture({ ...strongFacts(), totp: false, keys: 0, backup: 0 }, NOW);
  assert.deepEqual([statusOf(p, 'PR-2'), statusOf(p, 'PR-3'), statusOf(p, 'RS-2')], ['fail', 'fail', 'na']);
});

test('a device not seen for 90 days is flagged, a signed-out one is ignored', () => {
  const f = strongFacts();
  f.devices[1].last = NOW / 1000 - 120 * 86400;
  const p = core.assessPosture(f, NOW);
  assert.equal(statusOf(p, 'ID-1'), 'warn');
  assert.match(p.controls.find((c) => c.id === 'ID-1').evidence, /^2 devices signed in\. 1 not seen/);
});

test('what could not be read is marked so, never passed or failed, and stays out of the score', () => {
  const p = core.assessPosture({ ...strongFacts(), reg: undefined, keep: undefined, alerts: undefined, devices: null, log: null, versions: null, sites: null, policy: null }, NOW);
  for (const id of ['GV-3', 'ID-4', 'GV-1', 'GV-2', 'ID-1', 'DE-1', 'DE-2', 'DE-4', 'RC-2']) assert.equal(statusOf(p, id), 'unknown', id);
  assert.equal(p.score, 100);
  assert.ok(p.scored < core.assessPosture(strongFacts(), NOW).scored);
});

test('the score is half credit for partly, none for not in place, and failures come first in what to fix', () => {
  const p = core.assessPosture({ ...strongFacts(), sk: false, recovery: false, prot: 0, keys: 0 }, NOW);
  assert.deepEqual([p.fail, p.warn], [2, 2]);
  assert.equal(p.score, Math.round(100 * (p.pass + 1) / p.scored));
  assert.deepEqual(p.next.map((c) => c.status), ['fail', 'fail', 'warn', 'warn']);
  assert.ok(p.next.every((c) => c.fix));
});

test('the report is a readable document with one table per function and no broken table cells', () => {
  const p = core.assessPosture({ ...strongFacts(), sk: false }, NOW);
  const md = core.postureReport(p, { account: 'alice|x', now: NOW, build: '31' });
  assert.match(md, /^# Vault security posture report/);
  assert.ok(md.includes('- Account: alice/x') && md.includes('- App build: 31') && md.includes('2027-01-15T08:00:00.000Z'));
  assert.ok(md.includes('It is not an independent audit'));
  for (const name of Object.values(core.CSF)) assert.ok(md.includes('## ' + name), name);
  const rows = md.split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| Control') && !l.startsWith('| ---'));
  assert.equal(rows.length, p.controls.length);
  for (const r of rows) assert.equal(r.split('|').length, 6, r);
  assert.ok(rows.some((r) => r.includes('PR-1 Secret key is on | PR.AA | Not in place |')));
});

test('simple symbols: only the six symbols most sites accept, every chosen kind still present', () => {
  for (let i = 0; i < 300; i++) {
    const { value, bits } = core.generatePassword({ length: 14, simple: true });
    assert.match(value, /^[A-Za-z0-9!@#$&*]{14}$/);
    assert.ok(/[a-z]/.test(value) && /[A-Z]/.test(value) && /[0-9]/.test(value) && /[!@#$&*]/.test(value), value);
    assert.equal(bits, Math.round(14 * Math.log2(68)));
  }
  assert.match(core.generatePassword({ length: 12, simple: true, symbols: false }).value, /^[A-Za-z0-9]{12}$/);
  const wide = new Set(); for (let i = 0; i < 300; i++) for (const ch of core.generatePassword({ length: 30 }).value) wide.add(ch);
  assert.ok(wide.has(']') || wide.has('/') || wide.has('{'), 'the full set is still used when simple is off');
});

test('posture buttons point at the list that shows the entries, not just the check button', () => {
  const fixOf = (change, id) => core.assessPosture({ ...strongFacts(), ...change }, NOW).controls.find((c) => c.id === id);
  const leaked = fixOf({ health: { leaked: 3, weak: 0, reused: 0, checked: 40 } }, 'ID-2');
  assert.equal(leaked.fix, 'hgLeaked');
  assert.equal(leaked.evidence, '3 entries use a password found in known leaks.');
  assert.equal(fixOf({ health: { leaked: 1, weak: 0, reused: 0, checked: 40 } }, 'ID-2').evidence, '1 entry uses a password found in known leaks.');
  assert.equal(fixOf({ breachAt: 0 }, 'ID-2').fix, 'healthBtn');
  assert.equal(fixOf({ health: { leaked: 0, weak: 2, reused: 4, checked: 40 } }, 'ID-3').fix, 'hgReused');
  assert.equal(fixOf({ health: { leaked: 0, weak: 2, reused: 0, checked: 40 } }, 'ID-3').fix, 'hgWeak');
  assert.equal(fixOf({ prot: 0 }, 'PR-5').fix, 'vault');
});

test('a control shows its goal when met and the finding when not, so the heading never contradicts the status', () => {
  const ok = core.assessPosture(strongFacts(), NOW);
  for (const c of ok.controls) assert.equal(c.shown, c.title, c.id);
  const bad = core.assessPosture({ ...strongFacts(), reg: true, alerts: false, sk: false, totp: false, keys: 0, backup: 0, recovery: false, prot: 0, lockMin: 0, https: false,
    versions: 0, backupAt: 0, drillAt: 0, breachAt: NOW - 45 * DAYMS, kdf: { alg: 'argon2id', m: 19456, t: 2 },
    policy: { at: 0, text: 'x', pct: 10 }, sites: { loaded: true, high: 1, check: 0 }, health: { leaked: 2, weak: 1, reused: 2, checked: 40 }, log: { state: 'broken', at: 3, checked: 9, failed7: 5, blocked7: 2 } }, NOW);
  for (const c of bad.controls.filter((x) => ['warn', 'fail'].includes(x.status))) {
    assert.notEqual(c.shown, c.title, c.id);
    assert.ok(typeof c.shown === 'string' && c.shown.length > 5, c.id);
  }
  const shown = (p, id) => p.controls.find((c) => c.id === id).shown;
  assert.equal(shown(bad, 'ID-2'), 'Leaked passwords are in use');
  assert.equal(shown(core.assessPosture({ ...strongFacts(), breachAt: 0 }, NOW), 'ID-2'), 'Breach check not run yet');
  assert.equal(shown(core.assessPosture({ ...strongFacts(), backup: 2 }, NOW), 'RS-2'), 'Few backup codes left');
  assert.equal(shown(core.assessPosture({ ...strongFacts(), keys: 0 }, NOW), 'PR-3'), 'No security key is set up');
  // the exported report keeps the goal wording next to the status
  assert.ok(core.postureReport(bad, { account: 'a', now: NOW, build: '35' }).includes('| ID-2 No saved password is known to be leaked | ID.RA | Not in place |'));
});

/* ---------- Breached sites ---------- */

const T = (d) => Date.parse(d + 'T00:00:00Z');
const CAT = [
  { n: 'Shopco', t: 'ShopCo', d: 'shopco.com', b: '2023-03-10', pw: true, dc: ['Email addresses', 'Passwords'], c: 5, v: true },
  { n: 'Shopco2', t: 'ShopCo (2019)', d: 'shopco.com', b: '2019-01-05', pw: true, dc: ['Passwords'], c: 5, v: true },
  { n: 'Newsy', t: 'Newsy', d: 'newsy.io', b: '2022-06-01', pw: false, dc: ['Email addresses'], c: 5, v: true },
  { n: 'Adobe', t: 'Adobe', d: 'adobe.com', b: '2013-10-04', pw: true, dc: ['Passwords'], c: 5, v: true },
];
const entry = (o) => ({ id: o.title, title: o.title, username: 'me@x.com', password: 'Zq7!vK2#mX9-' + o.title, url: '', updatedAt: 1, ...o });

test('breached sites: matches by saved website or parent domain, and judges the password by its age', () => {
  const items = [
    entry({ title: 'Shop old', url: 'https://www.shopco.com/login', pwAt: T('2022-01-01') }),
    entry({ title: 'Shop new', url: 'https://login.shopco.com/', pwAt: T('2024-01-01') }),
    entry({ title: 'Shop imported', url: 'https://shopco.com' }),
    entry({ title: 'News', url: 'https://newsy.io', pwAt: T('2020-01-01') }),
    entry({ title: 'Adobe' }),
    entry({ title: 'Unrelated', url: 'https://notshopco.com', pwAt: T('2020-01-01') }),
    entry({ title: 'Lookalike', url: 'https://shopco.com.evil.net', pwAt: T('2020-01-01') }),
    entry({ title: 'Trashed', url: 'https://shopco.com', pwAt: T('2020-01-01'), trashedAt: 5 }),
    entry({ title: 'No password', url: 'https://shopco.com', password: '' }),
  ];
  const m = core.breachedSites(items, CAT);
  const lvl = Object.fromEntries(m.map((x) => [x.it.title, x.level]));
  assert.deepEqual(lvl, { 'Shop old': 'high', 'Shop imported': 'check', Adobe: 'check', 'Shop new': 'info', News: 'info' });
  assert.deepEqual(m.map((x) => x.level), ['high', 'check', 'check', 'info', 'info']);
  const old = m.find((x) => x.it.title === 'Shop old');
  assert.deepEqual(old.hits.map((h) => [h.name, h.level]), [['ShopCo', 'high'], ['ShopCo (2019)', 'info']]);
  assert.equal(m.find((x) => x.it.title === 'Shop new').hits.every((h) => h.changed), true);
  assert.equal(core.breachMonth('2023-03-10'), 'Mar 2023');
  assert.deepEqual(core.breachedSites(items, null), []);
  assert.deepEqual(core.breachedSites(items, [{ d: '' }, null, { n: 'x' }]), []);
  assert.equal(core.siteHost({ url: 'https://WWW.Example.com/a' }), 'example.com');
});

test('breached sites are grouped by the email they sign in with, most affected first, resolved ones left out', () => {
  const items = [
    entry({ title: 'A', url: 'https://shopco.com', username: 'One@x.com' }),
    entry({ title: 'B', url: 'https://adobe.com', username: 'one@x.com' }),
    entry({ title: 'C', url: 'https://shopco.com', username: 'two@x.com' }),
    entry({ title: 'D', url: 'https://shopco.com', username: 'two@x.com', pwAt: T('2025-01-01') }),
    entry({ title: 'E', url: 'https://adobe.com', username: '' }),
  ];
  const g = core.sitesByAccount(core.breachedSites(items, CAT));
  assert.deepEqual(g.map((x) => [x.account, x.rows.map((r) => r.it.title).sort()]), [['One@x.com', ['A', 'B']], ['', ['E']], ['two@x.com', ['C']]]);
});

test('change first: ranks by leaked, breached site, reuse and weakness, and lifts protected entries', () => {
  const items = [
    entry({ title: 'Leaked bank', password: 'hunter2hunter2', prot: true }),
    entry({ title: 'Leaked forum', password: 'hunter2hunter2' }),
    entry({ title: 'Breached shop', url: 'https://shopco.com', pwAt: T('2020-01-01') }),
    entry({ title: 'Weak only', password: 'abc' }),
    entry({ title: 'Fine', password: 'Zq7!vK2#mX9-fine-and-long' }),
  ];
  const res = { 'Leaked bank': [9, 1], 'Leaked forum': [9, 1] };
  const top = core.changeFirst(items, res, core.breachedSites(items, CAT));
  assert.deepEqual(top.map((x) => x.it.title).slice(0, 2), ['Leaked bank', 'Leaked forum']);
  assert.ok(top.map((x) => x.it.title).indexOf('Breached shop') < top.map((x) => x.it.title).indexOf('Weak only'));
  assert.ok(top[0].why.includes('leaked password') && top[0].why.includes('shared by 2 entries') && top[0].why.at(-1) === 'protected entry');
  assert.equal(top[0].score - top[1].score, 15);
  assert.deepEqual(top.find((x) => x.it.title === 'Breached shop').why, ['ShopCo breach, Mar 2023']);
  assert.ok(!top.some((x) => x.it.title === 'Fine'));
  assert.equal(core.changeFirst(items, res, [], 2).length, 2);
  assert.deepEqual(core.changeFirst([entry({ title: 'Fine', password: 'Zq7!vK2#mX9-fine-and-long', prot: true })]), []);
});

/* ---------- Password policy and risk register ---------- */

test('policy: defaults, and anything malformed falls back to them field by field', () => {
  assert.deepEqual(core.normalizePolicy(null), { minLen: 14, reuse: true, leaked: true, sites: true, maxAgeDays: 0, at: 0 });
  assert.deepEqual(core.normalizePolicy({ minLen: 20, reuse: false, leaked: 'yes', sites: false, maxAgeDays: 365, at: 77 }), { minLen: 20, reuse: false, leaked: true, sites: false, maxAgeDays: 365, at: 77 });
  assert.deepEqual(core.normalizePolicy({ minLen: 13, maxAgeDays: 90, at: -5 }), core.normalizePolicy('junk'));
  assert.equal(core.policyText(core.normalizePolicy(null)), 'at least 14 characters, no password used twice, none found in leak lists, changed after a breach of its site, no expiry');
  assert.equal(core.policyText(core.normalizePolicy({ minLen: 8, reuse: false, leaked: false, sites: false, maxAgeDays: 730 })), 'at least 8 characters, changed every 2 years');
});

const POL = core.normalizePolicy(null);
const polItems = () => [
  entry({ title: 'Good', password: 'Zq7!vK2#mX9-good-long-one', pwAt: NOW - 10 * DAYMS }),
  entry({ title: 'Short', password: 'Zq7!vK2#mX9-a', pwAt: NOW - 10 * DAYMS }),
  entry({ title: 'Twin A', password: 'Zq7!vK2#mX9-twin-password', pwAt: NOW - 10 * DAYMS }),
  entry({ title: 'Twin B', password: 'Zq7!vK2#mX9-twin-password', pwAt: NOW - 10 * DAYMS, prot: true }),
  entry({ title: 'Leaky', password: 'Zq7!vK2#mX9-leaky-password', pwAt: NOW - 10 * DAYMS, prot: true }),
  entry({ title: 'Shoppy', password: 'Zq7!vK2#mX9-shoppy-password', url: 'https://shopco.com', pwAt: T('2020-01-01') }),
  entry({ title: 'Ancient', password: 'Zq7!vK2#mX9-ancient-password', pwAt: NOW - 800 * DAYMS }),
  entry({ title: 'Gone', password: 'x', trashedAt: 5 }),
];
const polRes = { Leaky: [3, 1] };

test('policy: counts the entries that meet every rule and says which rule each one breaks', () => {
  const items = polItems();
  const m = core.breachedSites(items, CAT);
  const c = core.checkPolicy(items, POL, polRes, m, { breachRun: true, sitesLoaded: true }, NOW);
  assert.deepEqual([c.checked, c.ok, c.pct], [7, 2, 28]);
  assert.deepEqual(c.rules.map((r) => [r.id, r.on, r.count]), [['minLen', true, 1], ['reuse', true, 2], ['leaked', true, 1], ['sites', true, 1], ['maxAge', false, null]]);
  assert.deepEqual(c.breaks.get('Short'), ['shorter than 14 characters']);
  assert.deepEqual(c.breaks.get('Twin A'), ['password used on more than one entry']);
  assert.deepEqual(c.breaks.get('Shoppy'), ['not changed since a breach of its site']);
  assert.deepEqual([c.breaks.get('Good'), c.breaks.get('Ancient')], [[], []]);
  assert.equal(c.breaks.has('Gone'), false);
});

test('policy: a rule that could not be judged counts nothing and is reported as not checked', () => {
  const items = polItems();
  const c = core.checkPolicy(items, POL, polRes, core.breachedSites(items, CAT), { breachRun: false, sitesLoaded: false }, NOW);
  assert.deepEqual(c.rules.filter((r) => ['leaked', 'sites'].includes(r.id)).map((r) => r.count), [null, null]);
  assert.equal(c.ok, 4);
});

test('policy: switching rules off, a longer minimum and an expiry each change who complies', () => {
  const items = polItems();
  const m = core.breachedSites(items, CAT);
  const loose = core.checkPolicy(items, core.normalizePolicy({ minLen: 8, reuse: false, leaked: false, sites: false, maxAgeDays: 0 }), polRes, m, { breachRun: true, sitesLoaded: true }, NOW);
  assert.deepEqual([loose.ok, loose.pct], [7, 100]);
  const strict = core.checkPolicy(items, core.normalizePolicy({ minLen: 20, maxAgeDays: 730 }), polRes, m, { breachRun: true, sitesLoaded: true }, NOW);
  assert.deepEqual(strict.breaks.get('Short'), ['shorter than 20 characters']);
  assert.deepEqual(strict.breaks.get('Ancient'), ['older than 2 years']);
  assert.ok(strict.breaks.get('Shoppy').includes('older than 2 years'));
  assert.equal(strict.rules.at(-1).count, 2);
  assert.equal(core.checkPolicy([], POL).pct, 100);
});

test('risk register: one row per entry with a problem, rated by likelihood and impact, worst first, no passwords', () => {
  const items = polItems();
  const rows = core.riskRegister(items, POL, polRes, core.breachedSites(items, CAT), NOW);
  assert.deepEqual(rows.map((r) => [r.id, r.asset, r.likelihood, r.impact, r.rating]), [
    ['R-001', 'Leaky', 'High', 'High', 'Critical'], ['R-002', 'Shoppy', 'High', 'Medium', 'High'], ['R-003', 'Twin B', 'Medium', 'High', 'High'],
    ['R-004', 'Short', 'Medium', 'Medium', 'Medium'], ['R-005', 'Twin A', 'Medium', 'Medium', 'Medium']]);
  assert.deepEqual(rows[1].findings, ['ShopCo breach (Mar 2023), password older than the breach']);
  assert.equal(rows[1].site, 'shopco.com');
  assert.deepEqual(rows[3].findings, ['Shorter than 14 characters']);
  assert.ok(rows.every((r) => r.status === 'Open' && r.treatment.startsWith('Change the password')));
  assert.ok(!JSON.stringify(rows).includes('Zq7!vK2'));
  assert.deepEqual([9, 6, 4, 3, 2].map(core.riskRating), ['Critical', 'High', 'Medium', 'Low', 'Low']);
  const aged = core.riskRegister(items, core.normalizePolicy({ maxAgeDays: 730 }), {}, [], NOW);
  assert.deepEqual(aged.find((r) => r.asset === 'Ancient').findings, ['Not changed for over 2 years']);
  assert.equal(aged.find((r) => r.asset === 'Ancient').rating, 'Low');
  assert.deepEqual(core.riskRegister([polItems()[0]], POL), []);
});

test('risk register report: a readable table with a summary and unbroken cells', () => {
  const items = polItems();
  items[1].title = 'Sh|ort';
  const rows = core.riskRegister(items, POL, polRes, core.breachedSites(items, CAT), NOW);
  const md = core.riskReport(rows, { account: 'alice', now: NOW, build: '37', policy: core.policyText(POL), checked: 7, ok: 2, pct: 28 });
  assert.match(md, /^# Vault password risk register/);
  assert.ok(md.includes('- Open risks: 5 (1 critical, 2 high, 2 medium, 0 low)') && md.includes('meeting the rules: 2 (28%)') && md.includes('no passwords'));
  const lines = md.split('\n').filter((l) => l.startsWith('| R-'));
  assert.equal(lines.length, 5);
  for (const l of lines) assert.equal(l.split('|').length, 12, l);
  assert.ok(!md.includes('Zq7!vK2') && md.includes('Sh/ort'));
  assert.deepEqual(core.RISK_COLUMNS.every((c) => c in rows[0]), true);
});

test('the Weak list follows the minimum length in the rules', () => {
  const items = [entry({ title: 'Thirteen', password: 'Zq7!vK2#mX9-a' })];
  assert.equal(core.healthFindings(items).weak.length, 0);
  assert.equal(core.healthFindings(items, {}, NOW, 14).weak.length, 1);
  assert.equal(core.isWeak('Zq7!vK2#mX9-a'), false);
  assert.equal(core.isWeak('Zq7!vK2#mX9-a', 16), true);
});

/* ---------- Clean up ---------- */

const dup = (id, o = {}) => ({ id, title: 'Shop', username: 'me@x.com', password: 'Zq7!vK2#mX9-shop', url: 'https://shop.test/login', notes: '', createdAt: 1, updatedAt: 10, deleted: false, ...o });

test('clean up: exact copies are found and the richest one is kept', () => {
  const items = [dup('a'), dup('b', { fav: true, updatedAt: 5 }), dup('c', { url: 'https://www.shop.test/', username: 'ME@x.com' }),
    dup('other', { username: 'you@x.com' }), dup('single', { url: 'https://solo.test' }), dup('gone', { trashedAt: 5 }), dup('dead', { deleted: true })];
  const p = core.cleanupPlan(items);
  assert.equal(p.dupes.length, 1);
  assert.equal(p.dupes[0].keep.id, 'b');
  assert.deepEqual(p.dupes[0].drop.map((x) => x.id).sort(), ['a', 'c']);
  assert.deepEqual([p.dropCount, p.review.length], [2, 0]);
});

test('clean up: a copy that holds something the kept one lacks is never offered for removal', () => {
  const items = [dup('a', { notes: 'security answers' }), dup('b', { notes: 'different note' }), dup('c'), dup('d', { totp: 'JBSWY3DPEHPK3PXP' }), dup('e', { prot: true })];
  const p = core.cleanupPlan(items);
  assert.equal(p.dupes.length, 1);
  assert.equal(p.dupes[0].keep.id, 'e');
  assert.deepEqual(p.dupes[0].drop.map((x) => x.id), ['c']);
  assert.deepEqual(p.review[0].map((x) => x.id).sort(), ['a', 'b', 'd', 'e']);
});

test('clean up: the same account with different passwords goes to review, newest password first', () => {
  const items = [dup('old', { password: 'Old-pass-1111-aaaa', pwAt: 100 }), dup('new', { password: 'New-pass-2222-bbbb', pwAt: 900 }), dup('new2', { password: 'New-pass-2222-bbbb', pwAt: 900, updatedAt: 1 }),
    { ...dup('n1', { url: '', title: 'Wifi', username: '' }) }, { ...dup('n2', { url: '', title: 'wifi ', username: '' }) }, dup('blank', { url: '', title: '', username: 'x' }), dup('blank2', { url: '', title: '', username: 'x' })];
  const p = core.cleanupPlan(items);
  assert.deepEqual(p.review.map((g) => g.map((x) => x.id)), [['new', 'old']]);
  assert.deepEqual(p.dupes.map((d) => [d.keep.id, d.drop.map((x) => x.id)]), [['new', ['new2']], ['n1', ['n2']]]);
});

test('clean up: moving many to Recently deleted skips protected and missing entries, and can be undone exactly', () => {
  const items = [dup('a'), dup('b', { prot: true }), dup('c', { trashedAt: 3 }), dup('d', { deleted: true }), dup('e')];
  const r = core.trashMany(items, ['a', 'b', 'c', 'd', 'zzz'], 500);
  assert.deepEqual(r.done, ['a']);
  assert.deepEqual(r.items.map((x) => x.trashedAt || 0), [500, 0, 3, 0, 0]);
  assert.equal(r.items[0].updatedAt, 500);
  assert.equal(r.items[4], items[4]);
  const back = core.untrashMany(r.items, r.done, 600);
  assert.deepEqual(back[0], { ...items[0], updatedAt: 600 });
  assert.equal(back[2].trashedAt, 3);
  assert.deepEqual(core.sanitizeItems(r.items).map((x) => x.id), items.map((x) => x.id));
});

test('posture lists the pipeline checks as something to confirm by hand, outside the score', () => {
  const p = core.assessPosture(strongFacts(), NOW);
  const c = p.controls.find((x) => x.id === 'PR-8');
  assert.deepEqual([c.status, c.ref, c.fn], ['manual', 'PR.PS', 'PR']);
  assert.equal(p.score, 100);
});

/* ---------- Privacy and recovery ---------- */

test('plain export: every live entry, values exactly as stored, and it reads back in through the importer', () => {
  const items = [
    { id: 'a', title: 'Bank, "main"', username: 'me@x.com', password: '=SUM(1)"\'x', url: 'https://bank.test', notes: 'line one\nline two', totp: 'JBSWY3DPEHPK3PXP', tags: ['money', 'home'], updatedAt: 1 },
    { id: 'b', title: 'alpha', username: 'u', password: 'p,w;d', url: '', notes: '', updatedAt: 1 },
    { id: 'c', title: 'Trashed', username: 'u', password: 'x', trashedAt: 5, updatedAt: 1 },
    { id: 'd', title: 'Gone', username: 'u', password: 'x', deleted: true, updatedAt: 1 },
  ];
  const csv = core.itemsToCsv(items);
  assert.ok(csv.startsWith('name,url,username,password,note,totp,tags\r\n'));
  assert.ok(!csv.includes('Trashed') && !csv.includes('Gone'));
  assert.ok(csv.includes('"=SUM(1)""\'x"'), 'a password is never altered');
  const back = core.importCsv(csv, []);
  const got = Object.fromEntries(back.items.map((it) => [it.title, it]));
  assert.deepEqual(Object.keys(got).sort(), ['Bank, "main"', 'alpha']);
  const bank = got['Bank, "main"'];
  assert.deepEqual([bank.username, bank.password, bank.url, bank.notes, bank.totp, bank.tags], ['me@x.com', '=SUM(1)"\'x', 'https://bank.test/', 'line one\nline two', 'JBSWY3DPEHPK3PXP', ['money', 'home']]);
  assert.equal(got.alpha.password, 'p,w;d');
  assert.equal(core.itemsToCsv([]), 'name,url,username,password,note,totp,tags\r\n');
});

test('backup test: reports what the backup holds against the vault without changing either', () => {
  const e = (id, o = {}) => ({ id, title: id, username: 'u', password: 'p-' + id, url: '', notes: '', updatedAt: 1, ...o });
  const vault = [e('same'), e('edited', { password: 'new' }), e('newer'), e('binned', { trashedAt: 5 })];
  const backup = [e('same'), e('edited'), e('lost'), e('binned'), e('dead', { deleted: true })];
  const before = JSON.stringify([vault, backup]);
  assert.deepEqual(core.compareBackup(vault, backup), { entries: 4, same: 1, changed: 1, onlyInBackup: 2, onlyInVault: 1 });
  assert.equal(JSON.stringify([vault, backup]), before);
  assert.deepEqual(core.compareBackup([], []), { entries: 0, same: 0, changed: 0, onlyInBackup: 0, onlyInVault: 0 });
});

test('account data file: readable, complete, and free of anything secret', () => {
  const items = [{ id: 'a', title: 'Bank', username: 'me@x.com', password: 'SUPER-SECRET-PW', notes: 'SECRET-NOTE', totp: 'JBSWY3DPEHPK3PXP', updatedAt: 1 }, { id: 'b', title: 'x', password: 'y', trashedAt: 3, updatedAt: 1 }];
  const f = core.accountDataFile({
    username: 'alice', now: NOW, build: '40', items, kdf: { alg: 'argon2id', m: 65536, t: 3, p: 1, sk: 1 }, policy: core.normalizePolicy({ at: 1700000000 }),
    account: { totp: true, backup: 7, recovery: true, keys: [{ id: 'KEYID-SECRET', name: 'iPhone', at: 1700000000, last: 0 }], wrap: 'WRAP-SECRET' },
    devices: [{ id: 'DEVICE-ID-SECRET', name: 'Mac', ua: 'Chrome on macOS', first: 1700000000, last: 1700000500, current: true, pin: true }],
    log: [{ n: 4, t: 1700000100, e: 'login_ok', ip: '203.0.113.5', ua: 'Chrome', s: 'account', h: 'abc', p: 'PREV' }, { t: 1700000200, e: 'login_fail', ip: '198.51.100.9', s: 'server', u: 'someone-else' }],
    versions: [{ rev: 12, at: 1700000300, size: 4096 }],
  });
  const text = JSON.stringify(f);
  for (const secret of ['SUPER-SECRET-PW', 'SECRET-NOTE', 'JBSWY3DPEHPK3PXP', 'WRAP-SECRET', 'KEYID-SECRET', 'DEVICE-ID-SECRET', 'someone-else', '198.51.100.9', 'me@x.com']) assert.ok(!text.includes(secret), secret);
  assert.equal(f.format, 'vault-account-data-v1');
  assert.deepEqual([f.account.username, f.account.twoFactor, f.account.backupCodesLeft, f.account.recoveryKeySet, f.account.secretKeyOn], ['alice', true, 7, true, true]);
  assert.deepEqual(f.account.securityKeys, [{ name: 'iPhone', added: '2023-11-14T22:13:20.000Z', lastUsed: null }]);
  assert.deepEqual(f.account.keyDerivation, { algorithm: 'argon2id', memoryKiB: 65536, passes: 3, parallelism: 1 });
  assert.equal(f.account.passwordRules.minLength, 14);
  assert.deepEqual(f.devices, [{ name: 'Mac', browser: 'Chrome on macOS', firstSeen: '2023-11-14T22:13:20.000Z', lastSeen: '2023-11-14T22:21:40.000Z', thisDevice: true, pin: true }]);
  assert.equal(f.accessLog.length, 1);
  assert.deepEqual([f.accessLog[0].number, f.accessLog[0].event, f.accessLog[0].label, f.accessLog[0].ip, f.accessLog[0].fingerprint], [4, 'login_ok', core.LOG_EVENTS.login_ok[0], '203.0.113.5', 'abc']);
  assert.deepEqual(f.versionHistory, [{ revision: 12, saved: '2023-11-14T22:18:20.000Z', bytes: 4096 }]);
  assert.deepEqual([f.vault.entries, f.vault.inRecentlyDeleted], [1, 1]);
  assert.ok(f.storedOnServer.length >= 4 && f.about.includes('not in this file'));
  const empty = core.accountDataFile({ username: 'bob', now: NOW, build: '40' });
  assert.deepEqual([empty.devices, empty.accessLog, empty.versionHistory, empty.vault.entries, empty.account.keyDerivation], [[], [], [], 0, null]);
});

test('posture: a backup test within 90 days passes, and export and erasure are listed as built in', () => {
  const p = core.assessPosture(strongFacts(), NOW);
  const c = (id) => p.controls.find((x) => x.id === id);
  assert.deepEqual([c('RC-4').status, c('RC-5').status, c('RC-4').fix], ['pass', 'builtin', 'drillBtn']);
  assert.match(c('RC-4').evidence, /5 days ago/);
  assert.equal(core.assessPosture({ ...strongFacts(), drillAt: 0 }, NOW).controls.find((x) => x.id === 'RC-4').shown, 'No backup has been test-opened lately');
  for (const e of ['export_plain', 'export_data', 'backup_drill', 'account_deleted']) assert.ok(core.LOG_EVENTS[e], e);
});
