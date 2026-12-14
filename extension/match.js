// Decides which saved entries belong to the page in front of the person. This is the anti-phishing rule of the
// extension: a login is offered freely only on the exact site it was saved for.
//   exact     the page's host is the saved host (ignoring a leading "www.")
//   related   one is a sub-site of the other (login.example.com and example.com); filled only after a confirmation
//             that shows both names
//   other     anything else; reachable by search, filled only after the same confirmation
import { siteHost } from './js/core.js';

// Hosts under these belong to different owners, so "sub-site of" means nothing there.
const SHARED = ['github.io', 'gitlab.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev', 'workers.dev', 'web.app', 'firebaseapp.com',
  'appspot.com', 'blogspot.com', 'wordpress.com', 'azurewebsites.net', 'cloudfront.net', 'amazonaws.com', 'onrender.com', 'fly.dev', 'glitch.me', 'repl.co'];

export function pageInfo(url) {
  let u;
  try { u = new URL(url); } catch { return { host: '', ok: false, why: 'This page has no address the extension can read.' }; }
  const host = u.hostname.toLowerCase().replace(/^www\./, '');
  const local = host === 'localhost' || host === '127.0.0.1';
  if (u.protocol === 'https:' || (u.protocol === 'http:' && local)) return { host, ok: true, why: '' };
  if (u.protocol === 'http:') return { host, ok: false, why: 'This page is not encrypted (http), so the extension will not fill a password into it. You can still copy.' };
  return { host: '', ok: false, why: 'The extension cannot fill on this kind of page.' };
}

// An IP address has no sub-sites: 1.2.3.4 is not part of 2.3.4.
const isIp = (h) => /^[\d.]+$/.test(h) || h.includes(':');
const subOf = (a, b) => a.endsWith('.' + b) && b.includes('.') && !SHARED.includes(b) && !isIp(a) && !isIp(b);

export function relation(entryHost, pageHost) {
  if (!entryHost || !pageHost) return 'other';
  if (entryHost === pageHost) return 'exact';
  if (subOf(pageHost, entryHost) || subOf(entryHost, pageHost)) return 'related';
  return 'other';
}

export function matchEntries(items, pageHost) {
  const live = items.filter((it) => !it.deleted && !it.trashedAt && (it.password || it.username));
  const byTitle = (a, b) => String(a.title).localeCompare(String(b.title), undefined, { sensitivity: 'base' });
  const exact = [];
  const related = [];
  for (const it of live) {
    const r = relation(siteHost(it), pageHost);
    if (r === 'exact') exact.push(it); else if (r === 'related') related.push(it);
  }
  return { exact: exact.sort(byTitle), related: related.sort(byTitle), all: live.sort(byTitle) };
}

export function searchEntries(items, q) {
  const s = q.trim().toLowerCase();
  if (!s) return items;
  return items.filter((it) => [it.title, it.username, it.url].some((v) => String(v || '').toLowerCase().includes(s)));
}
