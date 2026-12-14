# Vault browser extension

Fills sign-in forms from your own Vault, in Chrome on a computer, and saves new logins and changed passwords back to it.

## What it does

- Click the Vault button on a sign-in page. It lists the logins saved for that exact site. Click **Fill**.
- **User**, **Pass** and **Code** copy the username, the password and the current one-time code.
- **Search all entries** finds any login. Filling one saved for a different site asks you to confirm, and shows both site names.
- A protected entry asks for your master password before it is copied, filled or updated.
- **Save a login for this site** picks up the username and password typed on the page. For a new account, **Generate a password** makes one, saves it and puts it into the page's new-password fields.
- If the site and username already have an entry, the same button becomes **Update password**. The old password is kept in the entry's history.
- It locks after 5 minutes without use, with the **Lock** button, and whenever the browser closes.

## How it is kept safe

| Rule | Why |
| --- | --- |
| Fills only when you click, never by itself | A page cannot trigger it |
| Offers a login freely only on the exact site it was saved for | A look-alike address gets nothing without a warning |
| Fills the top page only, never a frame inside it | Hidden frames are the usual trick against password managers |
| Skips fields that are hidden, transparent, off-screen, tiny or covered | Same reason |
| Fills https pages only (and this computer's own `localhost`) | A password must not travel unencrypted |
| Checks the tab's address again at the moment of filling | The page may have changed while the popup was open |
| Asks Chrome for the active tab on a click, and for no site in advance | It cannot read or change any page you have not clicked it on |
| Talks to one server only: the address you give it | Chrome asks you to allow exactly that address |
| Keeps the unlocked vault key in memory only | It is never written to disk and is gone when the browser closes |
| Keeps its own session with the server, apart from the website's | Signing in with one never disturbs the other |
| Saves by applying one change to the newest copy on the server, on the condition that nothing was saved in between | It can never overwrite a change made on another device |
| Writes entries through the app's own validation and format | What the extension saves is exactly what the app would have saved |

It runs the same encryption code as the app (`js/core.js`), copied byte for byte and checked by the tests.

## Install

1. **Server, once.** In `config.php` on your server add this line, then save:

   ```php
   'extension_origins' => ['chrome-extension://abfocnjmhkmmfiekifgphpdeabeiodma'],
   ```

   Without it the server refuses every extension, this one included.
2. **Chrome.** Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked** and choose this `extension` folder. The identifier shown must be `abfocnjmhkmmfiekifgphpdeabeiodma`.
3. Pin the Vault button to the toolbar, click it, and enter the address you open Vault at. Chrome asks to allow that one address.
4. Unlock with your username and master password. The first time it also asks for your secret key and an authenticator or backup code, because the extension is a new device. It appears under Settings, Devices in the app, where it can be signed out.

To update it, pull the repository and click the reload arrow on the extension's card.

## Limits

- Chrome on a computer only. Phones do not allow this kind of extension.
- It saves a login and updates a password. Notes, tags, authenticator keys, favourites and the protected mark are set in the app.
- It does not offer to save by itself after you sign in somewhere. You click **Save a login for this site**.
- A security key cannot be used to sign the extension in; use an authenticator code or a backup code.
- A copied password stays on the clipboard until you copy something else. The extension cannot clear it after its popup closes.
- On a page that signs in inside a frame, or that Chrome protects (its own pages, the Web Store), use the copy buttons.
- The secret key and the trusted-device token are kept in the extension's storage on this computer, as the app keeps them in the browser's storage. **Disconnect this extension** on its lock screen removes them.
