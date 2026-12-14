// The one function that runs inside a web page. It is injected into the top frame of the active tab, only after the
// person clicks a button in the popup, and it returns what it did.
//   'fill'  put a saved username and password into the sign-in fields
//   'read'  report the username and password typed into the form, so they can be saved
//   'new'   put a newly generated password into the new-password fields
// It must stay self-contained: the browser serialises it, so it cannot use anything defined outside itself.
export function inPage(action, username, password) {
  if (window.top !== window) return { filled: 'none', why: 'frame' };
  const seen = (el) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    if (el.disabled || el.readOnly) return false;
    if (r.width < 8 || r.height < 8) return false;
    if (s.visibility === 'hidden' || s.display === 'none' || parseFloat(s.opacity) < 0.1) return false;
    if (r.right <= 0 || r.left >= window.innerWidth || r.bottom + window.scrollY <= 0) return false;
    // an input scrolled into view must be the thing actually drawn at its own centre, not covered by something else
    if (r.top >= 0 && r.bottom <= window.innerHeight) {
      const top = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
      if (top && top !== el && !el.contains(top) && !top.contains(el) && !(top.closest && top.closest('label') && top.closest('label').contains(el))) return false;
    }
    return true;
  };
  const put = (el, value) => {
    el.focus();
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const texty = (i) => ['text', 'email', 'tel', ''].includes((i.getAttribute('type') || '').toLowerCase());
  const hint = (i) => `${i.autocomplete || ''} ${i.name || ''} ${i.id || ''}`.toLowerCase();
  const isNew = (i) => /new-password/.test(i.autocomplete || '');
  const inputs = [...document.querySelectorAll('input')].filter(seen);
  const allPw = inputs.filter((i) => i.type === 'password');
  // the username field that belongs to a password field: the nearest text field before it, in the same form
  const userFor = (pw) => {
    const pool = (pw && pw.form ? inputs.filter((i) => i.form === pw.form) : inputs).filter(texty);
    if (pw) {
      const before = pool.filter((i) => pw.compareDocumentPosition(i) & Node.DOCUMENT_POSITION_PRECEDING);
      return before.find((i) => /username|email/.test(i.autocomplete || '')) || before[before.length - 1] || null;
    }
    const open = pool.filter((i) => !/search/.test(hint(i)) && i.getAttribute('role') !== 'searchbox');
    return open.find((i) => i === document.activeElement) || open.find((i) => /username|email/.test(i.autocomplete || '')) || open.find((i) => i.type === 'email')
      || open.find((i) => /user|email|login|account/.test(hint(i))) || null;
  };

  if (action === 'read') {
    const typed = allPw.filter((i) => i.value);
    // on a change-password form the new one is wanted, not the current one
    const pw = typed.find(isNew) || (typed.length >= 3 ? typed[1] : typed[0]) || null;
    const user = userFor(pw || allPw[0] || null);
    return { username: user ? user.value : '', password: pw ? pw.value : '', fields: allPw.length };
  }

  if (action === 'new') {
    let targets = allPw.filter(isNew);
    if (!targets.length) targets = allPw.filter((i) => !i.value).slice(0, 2);
    if (!targets.length && allPw.length === 1) targets = allPw;
    for (const t of targets) put(t, password);
    const user = userFor(targets[0] || null);
    if (user && username && !user.value) put(user, username);
    return { filled: targets.length ? 'pass' : 'none', count: targets.length, why: targets.length ? '' : 'nofield' };
  }

  // 'fill': a field meant for a NEW password (sign-up, change password) is left alone
  const pws = allPw.filter((i) => !isNew(i));
  const pw = pws.find((i) => i === document.activeElement) || pws[0] || null;
  const user = userFor(pw);
  let did = 'none';
  if (user && username) { put(user, username); did = 'user'; }
  if (pw && password) { put(pw, password); did = did === 'user' ? 'both' : 'pass'; }
  return { filled: did, why: did === 'none' ? 'nofield' : '' };
}
