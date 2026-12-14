// The browser extension: its site-matching rule, and the promises its manifest makes. The fill function and the
// whole flow are exercised against a real browser separately; these run anywhere.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { pageInfo, relation, matchEntries, searchEntries } from '../extension/match.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => fs.readFileSync(path.join(root, f));
const manifest = JSON.parse(read('extension/manifest.json'));

test('a login is offered freely only on the exact site it was saved for', () => {
  assert.equal(relation('example.com', 'example.com'), 'exact');
  for (const [saved, page] of [['example.com', 'login.example.com'], ['accounts.example.com', 'example.com'], ['a.b.example.co.uk', 'b.example.co.uk']]) assert.equal(relation(saved, page), 'related', `${saved} on ${page}`);
  const never = [['example.com', 'example.com.evil.net'], ['example.com', 'notexample.com'], ['example.com', 'evilexample.com'], ['example.com', 'example.org'],
    ['me.github.io', 'evil.github.io'], ['github.io', 'evil.github.io'], ['myapp.vercel.app', 'vercel.app'], ['com', 'example.com'], ['uk', 'bank.co.uk'],
    ['2.3.4', '1.2.3.4'], ['0.0.1', '127.0.0.1'], ['', 'example.com'], ['example.com', '']];
  for (const [saved, page] of never) assert.equal(relation(saved, page), 'other', `${saved} on ${page}`);
});

test('the page is judged before anything is offered: https, or http on this computer only', () => {
  assert.deepEqual(pageInfo('https://www.Example.com/login?x=1'), { host: 'example.com', ok: true, why: '' });
  assert.equal(pageInfo('http://localhost:8080/').ok, true);
  assert.equal(pageInfo('http://127.0.0.1/a').ok, true);
  const plain = pageInfo('http://example.com/login');
  assert.deepEqual([plain.host, plain.ok], ['example.com', false]);
  assert.match(plain.why, /not encrypted/);
  for (const u of ['chrome://extensions', 'about:blank', 'file:///etc/passwd', 'javascript:alert(1)', 'data:text/html,x', '', 'not a url']) assert.equal(pageInfo(u).ok, false, u);
});

test('entries are grouped by how they relate to the page, and the bin and blanks are left out', () => {
  const e = (title, url, o = {}) => ({ id: title, title, username: 'u', password: 'p', url, ...o });
  const items = [e('Zed', 'https://example.com/a'), e('Alpha', 'https://www.example.com'), e('Sub', 'https://id.example.com'), e('Other', 'https://other.test'),
    e('Binned', 'https://example.com', { trashedAt: 5 }), e('Dead', 'https://example.com', { deleted: true }), e('Empty', 'https://example.com', { username: '', password: '' }), e('No site', '')];
  const m = matchEntries(items, 'example.com');
  assert.deepEqual(m.exact.map((x) => x.title), ['Alpha', 'Zed']);
  assert.deepEqual(m.related.map((x) => x.title), ['Sub']);
  assert.deepEqual(m.all.map((x) => x.title), ['Alpha', 'No site', 'Other', 'Sub', 'Zed']);
  assert.deepEqual(matchEntries(items, '').exact, []);
  assert.deepEqual(searchEntries(m.all, 'OTH').map((x) => x.title), ['Other']);
  assert.deepEqual(searchEntries(m.all, 'id.example').map((x) => x.title), ['Sub']);
  assert.equal(searchEntries(m.all, '  ').length, 5);
});

test('the manifest asks for the least it can: the active tab on a click, and no standing access to any site', () => {
  assert.equal(manifest.manifest_version, 3);
  assert.deepEqual([...manifest.permissions].sort(), ['activeTab', 'alarms', 'scripting', 'storage']);
  assert.equal(manifest.host_permissions, undefined, 'no site may be granted at install');
  assert.equal(manifest.content_scripts, undefined, 'nothing runs in pages by itself');
  assert.deepEqual(manifest.optional_host_permissions, ['https://*/*', 'http://localhost/*', 'http://127.0.0.1/*']);
  assert.equal(manifest.externally_connectable, undefined);
  assert.equal(manifest.web_accessible_resources, undefined, 'no page may load the extension\'s files');
  const csp = manifest.content_security_policy.extension_pages;
  assert.ok(csp.includes("default-src 'none'") && csp.includes("script-src 'self' 'wasm-unsafe-eval'") && csp.includes("frame-ancestors 'none'"));
  assert.ok(!csp.includes("'unsafe-inline'") && !csp.includes("'unsafe-eval'"));
});

test('the extension ships the same encryption code and third-party files as the app, byte for byte', () => {
  assert.ok(read('extension/js/core.js').equals(read('js/core.js')), 'extension/js/core.js differs from js/core.js: copy it again');
  for (const f of ['argon2.umd.min.js', 'wordlist.js']) assert.ok(read('extension/vendor/' + f).equals(read('vendor/' + f)), f);
});

test('the popup has no inline code, and the fill function stays self-contained', () => {
  const html = read('extension/popup.html').toString();
  assert.ok(!/<script(?![^>]*\ssrc=)[^>]*>/i.test(html) && !/\son[a-z]+\s*=/i.test(html) && !/\sstyle="/i.test(html));
  for (const m of html.matchAll(/\s(?:src|href)="([^"]+)"/g)) assert.ok(!/^[a-z]+:|^\/\//i.test(m[1]), m[1]);
  const fill = read('extension/fill.js').toString();
  assert.ok(!/^import /m.test(fill), 'fill.js is serialised into the page and cannot import anything');
  assert.ok(/window\.top !== window/.test(fill), 'it must refuse to run inside a frame');
  assert.equal((fill.match(/^export function /gm) || []).length, 1, 'one self-contained function only');
  const popup = read('extension/popup.js').toString();
  assert.ok(popup.includes('allFrames: false') && popup.includes("credentials: 'omit'"));
  assert.ok(!/chrome\.storage\.local\.set\(\{[^}]*\b(vk|auth|password|items)\b/.test(popup), 'nothing secret may be written to disk');
});

/* ---------- Saving from the extension ---------- */

const { applyChange, findExisting, saveChange } = await import('../extension/change.js');
const core = await import('../js/core.js');
const T0 = 1_800_000_000_000;
const saved = (o) => ({ id: o.title, title: o.title, username: 'me@x.com', password: 'Old-Pass-1111-aa', url: 'https://shop.test/', notes: 'keep me', createdAt: 1, updatedAt: 5, pwAt: 5, deleted: false, ...o });

test('saving a login for a site that has none adds one entry and touches nothing else', () => {
  const items = [saved({ title: 'Shop' }), saved({ title: 'Other', url: 'https://other.test/' })];
  const before = JSON.stringify(items);
  const r = applyChange(items, { title: 'New site', username: 'me@x.com', password: 'New-Pass-2222-bb', url: 'https://new.test/signup?x=1' }, T0);
  assert.equal(r.kind, 'added');
  assert.equal(JSON.stringify(items), before, 'the list passed in is never changed in place');
  assert.deepEqual(r.items.slice(0, 2), items);
  const e = r.items[2];
  assert.deepEqual([e.title, e.username, e.password, e.url, e.notes, e.createdAt, e.updatedAt, e.pwAt, e.deleted], ['New site', 'me@x.com', 'New-Pass-2222-bb', 'https://new.test/signup?x=1', '', T0, T0, T0, false]);
  assert.ok(e.id && e.id === r.id && e.id.length >= 16);
  assert.deepEqual(core.sanitizeItems(r.items), r.items, 'what the extension writes is exactly what the app accepts');
});

test('saving a different password for a login that exists updates it, keeps the old one in history and everything else as it was', () => {
  const items = [saved({ title: 'Shop', totp: 'JBSWY3DPEHPK3PXP', tags: ['money'], fav: true, prot: true }), saved({ title: 'Shop two', username: 'other@x.com' })];
  const r = applyChange(items, { title: 'ignored name', username: 'ME@x.com ', password: 'New-Pass-2222-bb', url: 'https://www.shop.test/account' }, T0);
  assert.equal(r.kind, 'updated');
  const e = r.items[0];
  assert.deepEqual([e.id, e.title, e.username, e.password, e.url, e.notes, e.totp, e.tags, e.fav, e.prot, e.createdAt, e.updatedAt, e.pwAt],
    ['Shop', 'Shop', 'me@x.com', 'New-Pass-2222-bb', 'https://shop.test/', 'keep me', 'JBSWY3DPEHPK3PXP', ['money'], true, true, 1, T0, T0]);
  assert.deepEqual(e.hist.map((h) => h.p), ['Old-Pass-1111-aa']);
  assert.equal(r.items[1], items[1]);
  assert.equal(r.items.length, 2);
});

test('the same password again changes nothing, and entries in the bin are not matched', () => {
  const items = [saved({ title: 'Shop' }), saved({ title: 'Binned', url: 'https://bin.test/', trashedAt: 3 })];
  const same = applyChange(items, { title: 'x', username: 'me@x.com', password: 'Old-Pass-1111-aa', url: 'https://shop.test/' }, T0);
  assert.deepEqual([same.kind, same.items], ['same', items]);
  assert.equal(applyChange(items, { title: 'Bin again', username: 'me@x.com', password: 'p-1234567890', url: 'https://bin.test/' }, T0).kind, 'added');
  assert.equal(findExisting(items, 'https://shop.test/x', 'ME@X.COM').id, 'Shop');
  assert.equal(findExisting(items, 'https://shop.test.evil.net/', 'me@x.com'), null);
  assert.equal(findExisting(items, '', 'me@x.com'), null);
});

test('values the app would refuse are refused here too, with the same codes', () => {
  const ok = { title: 'T', username: 'u', password: 'p-1234567890', url: 'https://a.test/' };
  for (const [patch, code] of [[{ password: '' }, 'need_password'], [{ title: ' ' }, 'need_title'], [{ url: 'javascript:alert(1)' }, 'bad_url'], [{ password: ' padded ' }, 'password_spaces'], [{ username: 'a b' }, 'bad_username_field']]) {
    assert.throws(() => applyChange([], { ...ok, ...patch }, T0), { message: code }, code);
  }
});

test('a save never overwrites a change made elsewhere: it starts again from the newer copy', async () => {
  let rev = 7;
  let stored = [saved({ title: 'Shop' })];
  let puts = 0;
  const server = {
    get: async () => ({ rev, items: stored }),
    put: async (baseRev, items) => {
      puts++;
      if (puts === 1) { // another device saves first
        stored = [...stored, saved({ title: 'Added elsewhere', url: 'https://elsewhere.test/' })];
        rev++;
      }
      if (baseRev !== rev) { const e = new Error('conflict'); e.status = 409; throw e; }
      stored = items; rev++;
      return { rev };
    },
  };
  const r = await saveChange(server, { title: 'Mine', username: 'me@x.com', password: 'Mine-Pass-3333-cc', url: 'https://mine.test/' });
  assert.deepEqual([r.kind, puts, rev, r.rev], ['added', 2, 9, 9]);
  assert.deepEqual(stored.map((x) => x.title), ['Shop', 'Added elsewhere', 'Mine']);
  // a server that always answers "someone saved first" ends in an error, not in a forced write
  const stuck = { get: async () => ({ rev: 1, items: [] }), put: async () => { const e = new Error('conflict'); e.status = 409; throw e; } };
  await assert.rejects(() => saveChange(stuck, { title: 'x', username: 'u', password: 'p-1234567890', url: 'https://a.test/' }), { message: 'busy' });
  // any other failure is passed on untouched
  const down = { get: async () => ({ rev: 1, items: [] }), put: async () => { const e = new Error('offline'); e.offline = true; throw e; } };
  await assert.rejects(() => saveChange(down, { title: 'x', username: 'u', password: 'p-1234567890', url: 'https://a.test/' }), { message: 'offline' });
  const noop = await saveChange({ get: async () => ({ rev: 3, items: [saved({ title: 'Shop' })] }), put: async () => { throw new Error('must not be called'); } }, { title: 'x', username: 'me@x.com', password: 'Old-Pass-1111-aa', url: 'https://shop.test/' });
  assert.equal(noop.kind, 'same');
});
