// Checks on the repository itself rather than on the app's behaviour: third-party files are the pinned ones,
// nothing is loaded from another origin, risky code patterns stay out, and no secret or personal detail is committed.
// Runs with the unit tests on every push. No network needed.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { scanText, RULES, isTextFile } from './scan-secrets.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => fs.readFileSync(path.join(root, f), 'utf8');
const sha256 = (f) => crypto.createHash('sha256').update(fs.readFileSync(path.join(root, f))).digest('hex');
function walk(dir, out = []) {
  for (const e of fs.readdirSync(path.join(root, dir), { withFileTypes: true })) {
    if (e.name === '.git' || e.name === 'node_modules') continue;
    const p = path.posix.join(dir, e.name);
    if (e.isDirectory()) walk(p, out); else out.push(p.replace(/^\.\//, ''));
  }
  return out;
}
const files = walk('.');
const manifest = JSON.parse(read('vendor/manifest.json'));

test('every third-party file is listed in the manifest and matches its pinned hash', () => {
  const shipped = files.filter((f) => f.startsWith('vendor/') && f.endsWith('.js')).sort();
  assert.deepEqual(manifest.files.map((x) => x.file).sort(), shipped);
  for (const x of manifest.files) {
    assert.match(x.sha256, /^[0-9a-f]{64}$/, x.file);
    assert.equal(sha256(x.file), x.sha256, `${x.file} does not match the hash pinned in vendor/manifest.json`);
    assert.ok(x.package && x.version && x.licence, x.file);
    if (x.registry) assert.match(x.registry, /^https:\/\/registry\.npmjs\.org\/[a-z0-9-]+\/-\/[a-z0-9-]+-\d+\.\d+\.\d+\.tgz$/, x.file);
  }
});

test('the page loads code, styles and images from its own origin only', () => {
  const html = read('index.html');
  const refs = [...html.matchAll(/\s(?:src|href)="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(refs.length > 5);
  for (const r of refs) assert.ok(!/^(?:[a-z]+:)?\/\//i.test(r) || r.startsWith('data:'), `index.html points outside the site: ${r}`);
  assert.ok(!/<script(?![^>]*\ssrc=)[^>]*>/i.test(html), 'index.html has an inline script');
  assert.ok(!/\son[a-z]+\s*=/i.test(html.replace(/<meta[^>]*>/g, '')), 'index.html has an inline event handler');
  assert.ok(!/\sstyle="/i.test(html), 'index.html has an inline style');
});

test('the content security policy stays strict', () => {
  const csp = read('index.html').match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
  const rule = Object.fromEntries(csp.split(';').map((s) => s.trim().split(/\s+/)).map(([k, ...v]) => [k, v]));
  assert.deepEqual(rule['default-src'], ["'none'"]);
  assert.deepEqual(rule['script-src'], ["'self'", "'wasm-unsafe-eval'"]);
  assert.deepEqual(rule['style-src'], ["'self'"]);
  assert.deepEqual(rule['connect-src'], ["'self'", 'https://api.pwnedpasswords.com']);
  assert.deepEqual([rule['base-uri'], rule['form-action']], [["'none'"], ["'none'"]]);
  assert.ok(!csp.includes("'unsafe-inline'") && !csp.includes("'unsafe-eval'") && !csp.includes('*'));
});

test('the app code avoids the patterns that turn text into code or markup', () => {
  const banned = [/\beval\s*\(/, /\bnew\s+Function\s*\(/, /\.innerHTML\s*[+]?=/, /\.outerHTML\s*[+]?=/, /insertAdjacentHTML/, /document\.write/, /setTimeout\s*\(\s*['"`]/, /setInterval\s*\(\s*['"`]/, /\bimport\s*\(\s*[^'"`)]/];
  for (const f of files.filter((x) => /^(js\/.*\.js|sw\.js|extension\/[^/]+\.js)$/.test(x))) {
    const src = read(f);
    for (const re of banned) assert.ok(!re.test(src), `${f} uses ${re}`);
  }
});

test('the server code avoids functions that run commands, load remote code or unpack untrusted objects', () => {
  const banned = /(?<![\w>$])(eval|exec|shell_exec|system|passthru|popen|proc_open|pcntl_exec|assert|create_function|unserialize|extract|parse_str)\s*\(|`[^`\n]*\$[^`\n]*`|\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)|\$\$\w/;
  const php = files.filter((x) => x.endsWith('.php'));
  assert.ok(php.includes('api/index.php'));
  for (const f of php) {
    const code = read(f).split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*|#)/.test(l)).join('\n');
    const hit = code.match(banned);
    assert.ok(!hit, `${f} uses ${hit && hit[0]}`);
  }
});

test('the real server settings are never committed', () => {
  assert.ok(read('.gitignore').split('\n').map((l) => l.trim()).includes('api/config.php'));
  assert.ok(files.includes('api/config.sample.php'));
});

test('no secret, private key or real email address is in any file', () => {
  const problems = [];
  for (const f of files.filter((x) => isTextFile(x) && !x.startsWith('vendor/') && x !== 'api/config.php')) {
    for (const hit of scanText(read(f), f)) problems.push(`${f}:${hit.line} ${hit.rule}`);
  }
  assert.deepEqual(problems, []);
});

test('the secret scanner catches what it is meant to catch, and leaves ordinary text alone', () => {
  const key = ['-----BEGIN', 'RSA PRIVATE', 'KEY-----'].join(' ');
  const samples = [key, 'AKIA' + 'IOSFODNN7EXAMPLE', 'gh' + 'p_' + 'a'.repeat(36), 'github' + '_pat_' + 'b'.repeat(70), 'xox' + 'b-123456789012-abcdefghij', 'AIza' + 'c'.repeat(35), 'sk' + '_live_' + 'd'.repeat(24), 'someone@' + 'realmail.io'];
  for (const s of samples) assert.equal(scanText(`const x = '${s}';`, 'a.js').length, 1, s.slice(0, 12));
  assert.equal(scanText("mail('me@x.com'); // owner@example.com, a@b.test, user@example.org", 'a.js').length, 0);
  assert.equal(scanText('nothing to see here, version 1.2.3 at 10:30', 'a.md').length, 0);
  assert.equal(scanText('line one\nline two\nsk' + '_live_' + 'e'.repeat(24), 'a.js')[0].line, 3);
  assert.deepEqual(scanText('Call Maria about the Example-Corp site', 'a.md', ['maria', 'example-corp']).map((h) => h.rule), ['a term on the private list', 'a term on the private list']);
  assert.equal(scanText('primary marianas', 'a.md', ['maria']).length, 1);
  assert.ok(RULES.length >= 8);
  assert.deepEqual([isTextFile('a.png'), isTextFile('a.js'), isTextFile('x/y.php'), isTextFile('.htaccess')], [false, true, true, true]);
});
