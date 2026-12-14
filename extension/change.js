// The only code in the extension that changes the vault: adding one login, or replacing one login's password.
// It is written so that it can never undo someone else's change. Each attempt starts from the newest copy on the
// server, applies the one change to it, and saves on the condition that nothing was saved in between. If something
// was, the server says so and the attempt starts again from that newer copy.
import * as core from './js/core.js';

const sameUser = (a, b) => String(a || '').trim().toLowerCase() === String(b || '').trim().toLowerCase();

// The saved login this change would replace: same site, same username. None means the change adds a new entry.
export function findExisting(items, url, username) {
  const host = core.siteHost({ url });
  if (!host) return null;
  return items.filter((it) => !it.deleted && !it.trashedAt && core.siteHost(it) === host && sameUser(it.username, username))
    .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0))[0] || null;
}

// Returns the new list and what happened: 'added', 'updated' or 'same'. Throws the app's own error codes
// ('need_password', 'bad_url', ...) when the values would not be accepted by the app either.
export function applyChange(items, change, now = Date.now()) {
  const clean = core.validateEntry({ title: change.title, username: change.username, password: change.password, url: change.url, notes: '', totp: '', tags: '' });
  const old = findExisting(items, clean.url, clean.username);
  if (!old) {
    const entry = { id: core.newId(), createdAt: now, ...clean, updatedAt: now, deleted: false, pwAt: now };
    return { kind: 'added', id: entry.id, items: [...items, entry] };
  }
  if (old.password === clean.password) return { kind: 'same', id: old.id, items };
  const next = { ...old, password: clean.password, updatedAt: now, pwAt: now };
  const hist = core.pushPasswordHistory(old, clean.password); // the outgoing password is kept, newest first
  if (hist.length) next.hist = hist;
  return { kind: 'updated', id: old.id, items: items.map((it) => (it.id === old.id ? next : it)) };
}

// `server.get()` resolves to { rev, items }; `server.put(baseRev, items)` resolves to { rev } or rejects with an
// error whose status is 409 when another device saved first.
export async function saveChange(server, change, tries = 4) {
  for (let i = 0; i < tries; i++) {
    const latest = await server.get();
    const r = applyChange(latest.items, change);
    if (r.kind === 'same') return { kind: 'same', id: r.id, rev: latest.rev, items: latest.items };
    try {
      const saved = await server.put(latest.rev, r.items);
      return { kind: r.kind, id: r.id, rev: saved.rev, items: r.items };
    } catch (e) {
      if (e.status !== 409) throw e;
    }
  }
  throw new Error('busy');
}
