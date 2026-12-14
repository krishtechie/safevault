# Vault

A self-hosted, zero-knowledge password manager. It generates strong passwords, stores them encrypted, syncs across devices, and checks them against known data breaches.

Runs on ordinary shared hosting (PHP 8.1+, no database). The front end is plain JavaScript with no build step.

## How it protects your data

| Area | Design |
|---|---|
| Master password | Never stored and never sent to the server |
| Key derivation | Argon2id (64 MiB, 3 passes), then HKDF-SHA256 splits the result into a key-wrapping key and a separate sign-in key |
| Vault encryption | AES-256-GCM in the browser (Web Crypto) with a random vault key, fresh random nonce on every save, username bound as associated data |
| Key wrapping | The vault key is stored only in wrapped (encrypted) form. Changing the master password re-wraps the key and never rewrites the vault |
| Recovery | Optional recovery key (160 random bits, shown once). It wraps the same vault key, so a forgotten master password can be replaced without the server ever being able to open the vault. Two-factor sign-in stays on after a recovery unless you say the authenticator is lost too |
| PIN unlock | Optional, per device. The key that opens the vault is split in two random halves: one on the device, one on the server. The server releases its half only for the right PIN and destroys it after three wrong tries, after which the master password is required. Needs a connection |
| Face ID / Touch ID | Optional, per device. Uses a passkey with the WebAuthn PRF extension: the device's secure hardware releases a secret only after a successful face or fingerprint check. Works offline |
| Access log | The server records each sign-in, failed attempt and security change with time, address and browser (latest 500 per account). Settings shows it in plain words with filters by type, period and search. It never contains keys or passwords. The server owner (the first account, or `owner` in config) also sees failed attempts on usernames that do not exist and on other accounts, with the name that was tried. A city and country are shown for each address through a lookup service, which can be switched off with `geo_url` in config |
| Import | CSV exports from Google or Chrome, Safari, Firefox, Edge, Bitwarden, 1Password and LastPass are read on the device, cleaned by the same field rules, de-duplicated against the vault, and encrypted before anything is sent |
| Two-factor sign-in | Optional. A new device needs the master password and a 6-digit authenticator code (TOTP, RFC 6238). Codes cannot be reused, five wrong codes block further tries, and the secret is stored encrypted on the server. Devices that passed once hold a random token and are not asked again. The recovery key is the way back in if the authenticator is lost |
| Rollback detection | Each device remembers the vault version and a fingerprint of the copy it last saw. If the server offers an older copy, a different copy under the same version, or no vault at all, syncing pauses with a warning and the device can restore its copy |
| Everyday use | Favourites first, then entries used recently on that device, then the rest. One tap copies a username or password from the list, and an entry can copy its password and open its site in one step. The recently used list holds entry ids only and never leaves the device |
| Recently deleted | Deleting moves an entry to Recently deleted with an Undo, on every device. It can be restored for 30 days, then it is removed for good and only an id and a time remain so the removal syncs |
| Health at a glance | The Health tab shows a count of entries that are reused, weak, older than a year or found in the last breach check. All of it is worked out on the device. The last breach result is remembered on the device as entry ids and counts only, and is wiped on sign out |
| Version safety | The encrypted vault records its format version. A device still running older code refuses to open or overwrite a newer vault and asks for a reload, so it cannot drop fields it does not know |
| Tags | Entries can carry up to 6 tags. Chips above the list filter by tag, search finds tags, and folder columns in Bitwarden or LastPass exports become tags on import. Tags live inside the encrypted vault, so the server never sees them |
| Devices | Settings lists every browser signed in, with a name you can change. Signing one out from another device ends its session at once, destroys its PIN record and two-factor trust, and makes it erase its vault copy the next time it connects. The server stores a hash of each device id, a name, the browser and two times |
| Safe updates | The page and the script carry a build number. If a browser holds one of them from before an update, the app fetches fresh copies and reloads once instead of failing |
| Version history | Every save first files the encrypted copy it replaces: the last 5, then older ones at least an hour apart, 35 in all. A copy is opened on the device with the vault key, the app shows what going back would change, and going back moves newer entries to Recently deleted instead of destroying them |
| Email alerts | Optional. With `alert_email` set in `config.php`, the server emails only when the vault is opened on a new device, the master password changes, the account is recovered, two-factor is turned off, the recovery key is removed, or sign-in is blocked after repeated wrong tries. Everything else stays in the Access log; `alert_level` set to `all` emails every event. Capped at 40 an hour. The messages hold no secrets, and the address never reaches the repository |
| Backup codes | With two-factor on, ten single-use codes can be created for signing in without the authenticator. Only a keyed hash of each is stored. Creating new ones cancels the old ones, and each use is logged |
| Tamper-evident access log | Every log entry carries a number, the SHA-256 fingerprint of the entry before it, and its own fingerprint over all of its fields. The app recomputes every fingerprint itself and remembers the newest entry it has checked, so an entry that was edited or deleted, a log that was cut short, and a log rewritten with fresh fingerprints are each reported. Alert emails quote the entry number and fingerprint, which leaves a copy outside the server. The log exports as CSV or JSON Lines with the chain fields. Retention is set with `log_keep` |
| Security posture | The Health page scores the account's own security controls from live settings: secret key, two-factor, security keys, auto-lock, devices, log integrity, alert emails, leaked or weak passwords, backup codes, recovery key, version history and backups. Each control is filed under a NIST Cybersecurity Framework 2.0 function and category, states the evidence its status rests on, and links to the setting that fixes it. The result exports as a Markdown report or CSV. It is a self-assessment by the app, not an independent audit; controls it cannot see from inside are marked to check by hand and left out of the score. |
| Breached sites and what to change first | The server downloads the public catalogue of breached websites from Have I Been Pwned once a day (CC BY 4.0) and the app compares it, on the device, with the websites saved in the vault. An entry is flagged when its site had a breach that exposed passwords and the saved password is older than the breach, or its age is unknown. Results are grouped by the email used to sign in. A Change first list ranks entries by leaked password, breached site, reuse and weakness, with protected entries lifted. The browser never contacts that service for this and nothing about the vault is sent. |
| Password rules and risk register | The account has its own password rules: a minimum length, no reuse, none in leak lists, changed after a breach of its site, and an optional expiry that is off by default in line with NIST SP 800-63B. The rules are kept with the account so every device applies the same ones, and each change is written to the access log. The Health page shows how many entries meet them, rule by rule. A risk register lists every entry with a problem, rated by likelihood and impact, and exports as CSV or a Markdown report. It holds entry names, websites and account names, and no passwords. |
| Clean up | Finds entries saved more than once. Exact copies (same site, username and password, with nothing extra in the copy) are removed together, keeping the richest one. The same account saved with different passwords or notes is listed for a person to decide. Any number of entries can be picked with a filter and removed at once. Nothing is deleted for good: everything goes to Recently deleted for 30 days and each step offers Undo. Protected entries are never removed this way. |
| Security checks on every push | A GitHub workflow runs the unit tests, checks that the server code parses, scans the files and the whole commit history for secrets and private details, verifies that each third-party file is byte-for-byte the version published on the npm registry, and runs CodeQL code scanning. Third-party files are pinned by SHA-256 in `vendor/manifest.json`, workflow actions are pinned to exact commits, and Dependabot proposes updates to them. See `SECURITY.md` for how to report a problem. |
| Privacy and recovery | A backup can be test-opened: it is decrypted and compared with the vault without changing anything, which proves it would restore. Everything the server stores about the account downloads as one readable file with no passwords in it. Every entry can be exported as a plain CSV for another manager, behind the master password and a second tap. The account can be deleted with its vault, earlier versions, devices and access log, behind the username, the master password and a second tap; its other devices erase their copies when they next connect. Each of these is written to the access log, and a plain export or a deletion emails the owner. |
| Browser extension | A Chrome extension in `extension/` fills sign-in forms from the vault: only on a click, only in the top page of the active tab, and freely only on the exact site a login was saved for. It asks for no standing access to any site, keeps the unlocked key in memory only, and holds its own session with the server so it never disturbs the website's. The server accepts it only when its identifier is listed in `config.php`. It can also save a new login or update a changed password, always by applying the one change to the newest copy on the server so nothing saved elsewhere is overwritten. See `extension/README.md`. |
| Protected entries | An entry can be marked protected. The app then asks for Face ID or Touch ID, the PIN, or the master password again before that entry opens or its password is copied, even though the vault is unlocked. One answer covers two minutes and locking ends it. This guards an unlocked device in someone else's hands. It is a check in the app, not a second layer of encryption |
| Sign out everywhere | One button signs every other device out. Their sessions end at once, their PINs and two-factor trust are removed, and each erases its copy of the vault when it next connects. The device you are on keeps working |
| Password history | When an entry's password is replaced, the outgoing one is kept inside the same encrypted entry, newest first, five at most. Each stays hidden until shown and can be copied or forgotten. Nothing about it is visible to the server |
| Secret key | Optional. A random 125-bit key is created on the device and mixed into key derivation after Argon2id (HMAC-SHA256), so the sign-in key and the key that wraps the vault key depend on both the master password and the secret key. It is stored only on the person's devices and shown for writing down; the server holds a flag saying one is needed and never the key. A new device must be given it once. A stolen master password, or a stolen copy of the server's files, is not enough without it. It can only be turned on once a recovery key exists |
| Security keys | With two-factor on, up to five security keys or passkeys (WebAuthn, FIDO2) can be added. On a new device the key signs a one-time server challenge in place of a typed code. The answer is bound to this site's address, so a look-alike page gets nothing it can reuse. The server stores only public keys, checks the signature, the site, that a person was present and the key's use counter, and each challenge works once |
| Code integrity | Every hour, and after every push, a GitHub Actions job fetches the live site from outside and compares each file the app loads, byte for byte, with this repository. It also checks that the content policy header is intact and that `.git`, `.htaccess` and the tests are not readable. A mismatch fails the run and GitHub emails the owner. The check lives outside the app on purpose: tampered code could fake a check built into itself |
| Authenticator codes | An entry can hold a site's two-factor key. The key is stored inside the encrypted vault and the 6-digit code is computed on the device (TOTP, RFC 6238) |
| Stay unlocked | Optional. The vault key is held as a non-extractable browser key until the auto-lock time passes, so a page reload does not ask for the password again. Closing and reopening the app always asks to unlock, with Face ID offered at once when it is on |
| Server knowledge | Only a bcrypt hash of the sign-in key and the encrypted vault blob. A full server breach exposes no passwords |
| Sync | Revision numbers with conflict detection. Devices merge per entry (newest edit wins, deletions sync) |
| Offline | An encrypted copy is kept on each device, so the vault opens without internet. An offline notice shows, and changes sync by themselves once the connection returns |
| Leak check | Have I Been Pwned range API with k-anonymity: only the first 5 characters of a SHA-1 hash leave the device |
| Generator | `crypto.getRandomValues` with rejection sampling (no modulo bias). Random characters or EFF wordlist passphrases |
| Field rules | Every entry field is validated (no hidden or control characters, usernames without spaces or markup, website addresses limited to http and https). Data read from the server or a backup is cleaned the same way before use |
| Script injection | All text is written to the page as plain text, never as HTML. Combined with the Content Security Policy, pasted or imported markup cannot run |
| Browser hardening | Strict Content Security Policy, no third-party scripts, no inline code, auto-lock, clipboard cleared after a set time (1 minute by default, 30 seconds to 5 minutes) |
| API hardening | Invite-only sign-up, login throttling, HttpOnly SameSite=Strict session cookie, cross-site requests rejected, account enumeration blocked, data folder forced outside the web root |

## Deploy (cPanel)

1. Create a **dedicated subdomain** for it (for example `vault.yourdomain.com`) with HTTPS on. A separate subdomain keeps the vault isolated from every other site you host.
2. Deploy this repository into that subdomain's folder (cPanel Git, same as any other site).
3. In cPanel File Manager, copy `api/config.sample.php` to `vault-data/config.php` (the folder beside the website folder, outside the web root), set its permissions to 600, and set:
   - `data_dir`: a folder outside the web root, for example `/home/YOUR_CPANEL_USER/vault-data`
   - `server_secret`: a long random string (32+ characters)
   - `invite_code`: a private code (12+ characters) needed to create an account
4. Open the site, choose "Create an account", and enter the invite code.
5. Set `allow_registration` to `false` in `config.php` once your accounts exist.
6. On your phone, open the site and use "Add to Home Screen" to install it as an app.

`config.php` is in `.gitignore`, so real settings never reach GitHub.

## Tests

```
node --test tests/*.test.mjs
```

Covers key derivation (cross-checked against libsodium), encryption round trips and tamper detection, key wrapping, recovery keys, compatibility with vaults from the first release, merge rules, generator output, and the leak-check protocol. A second file tests the live-site check itself: a changed byte, a missing file, an exposed hidden path and a weakened content policy must each be reported.

## Checking the live site

`.github/workflows/integrity.yml` runs the comparison on GitHub. It needs one repository secret, `SITE_URL`, holding the full address of your site (Settings, Secrets and variables, Actions). The address is kept as a secret so it stays out of the public repository and its logs. To run the same check from a computer:

```
node tests/check-live.mjs https://your-site.example
```

## Limits to know about

- This project has not had an independent security audit. Keep an encrypted backup (Settings) and a second copy of critical passwords until you trust it.
- A forgotten master password can only be replaced with the recovery key. With neither, the vault cannot be opened by anyone.
- Not in this version: browser autofill.
- Rollback detection needs a device that has seen the newer copy. A brand new device has nothing to compare against.
- PIN unlock protects against someone who has the device but not the PIN. Someone holding both the device's storage and the server's files could try all PINs, so the master password remains the real key.
- The live-site check compares what the host serves to GitHub. It cannot see server-side PHP, files added next to the app, or a host that serves a clean copy to GitHub and a changed one to you. It runs hourly, so a change can go unnoticed for up to an hour.
- The secret key sits on each device beside the encrypted vault copy, so it guards against remote attackers, not against someone holding an unlocked device. A backup file made while a secret key was on needs that same key to be opened later.
- The access log check proves the log was not altered since a device last looked. It cannot prove anything about entries from before the chain existed, and someone who controls the server could stop writing entries. A device that has never opened the log has nothing to compare against yet.
- Passwords are in memory while the vault is unlocked, so a compromised device or malicious browser extension can still read them. That is true of every password manager.
- The security posture score reflects settings as seen from the device that ran it. Auto-lock time, the last breach check and the last backup download are per device, so two devices can show different scores for the same account.
- The breached-site check works by website, not by account. It shows that a site was breached and that the saved password predates it. It cannot confirm that your own account was in that breach; only a lookup by email address can, and the app does not do one.
- In the risk register, impact is High only for entries marked protected and Medium for everything else, because the app has no other way to know which accounts matter most. Mark the important ones protected for a truer rating.
- After an account is deleted the server keeps, for 90 days, the identifiers of the devices that were signed in and nothing else, so each can be told to erase its copy. One line in the server-wide log records that an account of that name was removed. Backups the owner downloaded earlier are files on their own devices and are not affected.

## Third-party code

- `vendor/argon2.umd.min.js`: hash-wasm (MIT)
- `vendor/wordlist.js`: EFF large wordlist (CC BY 3.0 US)
