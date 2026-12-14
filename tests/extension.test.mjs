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
  const popup = read('extension/popup.js').toString();
  assert.ok(popup.includes('allFrames: false') && popup.includes("credentials: 'omit'"));
  assert.ok(!/chrome\.storage\.local\.set\(\{[^}]*\b(vk|auth|password|items)\b/.test(popup), 'nothing secret may be written to disk');
});
