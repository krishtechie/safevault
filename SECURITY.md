# Security

Vault is a personal, self-hosted password manager. This page says how to report a problem and what is checked automatically.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's private reporting instead: on this repository, open the **Security** tab and choose **Report a vulnerability**. Describe what you found, how to reproduce it, and what an attacker could do with it.

This is a one-person project, so replies are best effort. You can expect an acknowledgement within a week. Fixes for confirmed problems are published here with a note in the commit history.

## Scope

In scope: the code in this repository, meaning the web app, the server API in `api/`, the service worker, the browser extension in `extension/` and the build of third-party files in `vendor/`.

Out of scope: the hosting provider, denial of service by flooding, and anything that needs a device that is already unlocked and in the attacker's hands.

## What is checked on every push

The **Security checks** workflow in `.github/workflows/security.yml` runs:

| Check | What it does |
| --- | --- |
| Unit and repository tests | The app's own tests, plus rules on the repository: strict content security policy, nothing loaded from another origin, no code patterns that turn text into code or markup, no command-running functions in the server code |
| Server code parses | `php -l` on every PHP file |
| Secret scan | Looks for keys, tokens, private keys and real email addresses in the current files and in every line the commit history ever added |
| Third-party files | Each file in `vendor/` is pinned by SHA-256 in `vendor/manifest.json` and compared byte for byte with the version published on the npm registry |
| Code scanning | CodeQL with the extended security queries; results appear under Security, Code scanning |

A separate workflow, **Live site matches repository**, fetches the live site from outside and compares every file the app loads with this repository.

Workflow actions are pinned to exact commits, and Dependabot proposes updates to them weekly.

## Design notes

How the encryption, sign-in and recovery work, and the known limits, are described in `README.md`.
