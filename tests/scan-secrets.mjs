// Looks for secrets and personal details in the files of this repository and in every line its history ever added.
//   node tests/scan-secrets.mjs            scan the current files
//   node tests/scan-secrets.mjs --history  also scan every commit (needs a full clone)
// HYGIENE_TERMS, when set, is a comma-separated list of words that must never appear in this public repository,
// such as real names or the site's address. It is kept as a repository secret so the words themselves are not
// written here. Exits with 1 when anything is found. Findings name the file and line, never the matched text.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const RULES = [
  ['a private key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['an AWS access key', /\bAKIA[0-9A-Z]{16}\b/],
  ['a GitHub token', /\bgh[pousr]_[A-Za-z0-9]{36,}\b/],
  ['a GitHub fine-grained token', /\bgithub_pat_[A-Za-z0-9_]{60,}\b/],
  ['a Slack token', /\bxox[baprs]-[A-Za-z0-9-]{10,}/],
  ['a Google API key', /\bAIza[0-9A-Za-z_-]{35}\b/],
  ['a Stripe live key', /\bsk_live_[0-9a-zA-Z]{20,}\b/],
  ['a JSON web token', /\beyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{10,}/],
];
// Addresses that are plainly placeholders. Anything else that looks like an email address is reported.
const SAFE_MAIL = /@(?:(?:[a-z0-9-]+\.)*example\.(?:com|org|net|test)|[a-z0-9-]+\.(?:test|example|invalid|localhost)|[a-z]\.com|users\.noreply\.github\.com)$/i;
const MAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g;
const TEXT = /\.(?:js|mjs|json|html|css|php|md|txt|yml|yaml|svg|webmanifest|htaccess|gitignore|gitattributes|LICENSE)$/i;
export const isTextFile = (f) => TEXT.test(f) || /(?:^|\/)\.[a-z]+$/.test(f);

export function scanText(text, file = '', terms = []) {
  const hits = [];
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.length > 5000) continue; // minified or embedded data, not hand-written text
    for (const [rule, re] of RULES) if (re.test(line)) hits.push({ file, line: i + 1, rule });
    for (const m of line.match(MAIL) || []) if (!SAFE_MAIL.test(m)) hits.push({ file, line: i + 1, rule: 'an email address that is not a placeholder' });
    const low = line.toLowerCase();
    for (const t of terms) if (t && low.includes(t)) hits.push({ file, line: i + 1, rule: 'a term on the private list' });
  }
  return hits;
}

export const termsFromEnv = (v = process.env.HYGIENE_TERMS) => String(v || '').split(',').map((t) => t.trim().toLowerCase()).filter((t) => t.length >= 3);

function main() {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const git = (...a) => execFileSync('git', a, { cwd: root, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  const terms = termsFromEnv();
  const skip = (f) => !isTextFile(f) || f.startsWith('vendor/');
  const found = [];
  for (const f of git('ls-files').split('\n').filter(Boolean)) {
    if (skip(f)) continue;
    for (const h of scanText(fs.readFileSync(path.join(root, f), 'utf8'), f, terms)) found.push(`${h.file}:${h.line}  ${h.rule}`);
  }
  let commits = 0;
  if (process.argv.includes('--history')) {
    for (const c of git('rev-list', '--all').split('\n').filter(Boolean)) {
      commits++;
      let file = '';
      const added = [];
      for (const l of git('show', '--format=', '--unified=0', '--no-color', c).split('\n')) {
        if (l.startsWith('+++ ')) { file = l.slice(6); continue; }
        if (l.startsWith('+') && !l.startsWith('+++') && file && !skip(file)) added.push([file, l.slice(1)]);
      }
      for (const [f, l] of added) for (const h of scanText(l, f, terms)) found.push(`${c.slice(0, 7)} ${f}  ${h.rule}`);
      const msg = git('show', '-s', '--format=%B', c);
      for (const h of scanText(msg, 'commit message', terms).filter((x) => x.rule !== 'an email address that is not a placeholder')) found.push(`${c.slice(0, 7)} commit message  ${h.rule}`);
    }
  }
  const unique = [...new Set(found)];
  console.log(`Scanned the current files${commits ? ` and ${commits} commits` : ''}. Private terms checked: ${terms.length}.`);
  if (!unique.length) { console.log('Nothing found.'); return; }
  for (const f of unique) console.log(process.env.GITHUB_ACTIONS ? `::error::${f}` : f);
  console.log(`${unique.length} finding(s). The matched text is not printed.`);
  process.exit(1);
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
