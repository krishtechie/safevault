// The one function that runs inside a web page. It is injected into the top frame of the active tab, only after the
// person clicks Fill, and it returns what it did. It reads nothing from the page beyond the layout of its inputs.
// It must stay self-contained: the browser serialises it, so it cannot use anything defined outside itself.
export function fillLogin(username, password) {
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
  const inputs = [...document.querySelectorAll('input')].filter(seen);
  // a field meant for a NEW password (sign-up, change password) is left alone
  const pws = inputs.filter((i) => i.type === 'password' && !/new-password/.test(i.autocomplete || ''));
  const pw = pws.find((i) => i === document.activeElement) || pws[0] || null;
  let user = null;
  if (pw) {
    const pool = (pw.form ? inputs.filter((i) => i.form === pw.form) : inputs).filter(texty);
    const before = pool.filter((i) => pw.compareDocumentPosition(i) & Node.DOCUMENT_POSITION_PRECEDING);
    user = before.find((i) => /username|email/.test(i.autocomplete || '')) || before[before.length - 1] || null;
  } else {
    const pool = inputs.filter(texty).filter((i) => !/search/.test(hint(i)) && i.getAttribute('role') !== 'searchbox');
    user = pool.find((i) => i === document.activeElement) || pool.find((i) => /username|email/.test(i.autocomplete || '')) || pool.find((i) => i.type === 'email')
      || pool.find((i) => /user|email|login|account/.test(hint(i))) || null;
  }
  let did = 'none';
  if (user && username) { put(user, username); did = 'user'; }
  if (pw && password) { put(pw, password); did = did === 'user' ? 'both' : 'pass'; }
  return { filled: did, why: did === 'none' ? 'nofield' : '' };
}
