# Prahari — security summary

One page, for an IT reviewer or a purchase committee. Every claim here can be
checked in the source, which ships in the binary and in the source release.

## What it is

A single Windows console that discovers, monitors and reports on one office LAN.
It runs on your hardware and stores data on your disk. The cloud portal (one view of every location) is optional: a site can run fully offline with a licence file.
There is no agent on the monitored devices and no telemetry to the vendor.

## Authentication and sessions

- Passwords: PBKDF2-SHA256, per-user random salt. Windows domain/local sign-in is
  used where available, so no second password is stored.
- Two-factor: TOTP, standard authenticator apps.
- Sessions: random tokens in `HttpOnly; SameSite=Strict` cookies, `Secure` when
  TLS is on, 12-hour default expiry, ended by sign-out and by restart.
- Lockout on repeated wrong passwords per source address.
- Roles: viewer, engineer, administrator, enforced server-side on every action.
- Single sign-on: OIDC (Entra ID, Google Workspace, Keycloak), with group-to-role
  mapping.

## Transport

- HTTPS: `--make-cert` creates a certificate, or point it at your own PKI
  (`--tls-cert` / `--tls-key`). Recommended whenever the console is opened from other PCs.
- By default the console listens on `127.0.0.1` only; it is reachable from the LAN
  only when you start it with `--lan`.
- Reports to the Prahari portal go over HTTPS, authenticated with the organisation key.

## Secrets at rest

- SMTP password, Telegram token, SNMPv3 auth/privacy keys and the OIDC client
  secret are encrypted with AES-GCM using a key kept beside the database with
  owner-only permissions.
- Secrets are never sent back to a browser: the dashboard shows a mask, and a
  masked value cannot overwrite a real one.
- API tokens are hashed at rest and scoped.

## Update integrity

- Releases are signed with Ed25519. The manifest pins the SHA-256 of every file.
  A tampered or unsigned release is refused by the console and by the branch that
  downloads it.

## Blast radius

The two features that act on devices rather than watch them — the
factory-password check and PoE power-cycling — refuse any address that is not a
private LAN address, run in dry-run mode until a named administrator turns that
off, and record who turned it on and when. Scanning is limited to the networks
you configure.

## What leaves the building

Only what you switch on: the portal (if you use it), your SMTP/Slack/Teams/
Telegram/ntfy endpoints, the public-IP lookup services, GitHub for updates, your
identity provider, and Anthropic if you enable AI with your own key. Nothing else.

## Known limits, stated by us

`LIMITS.md` ships with the product and lists what has not been proven on real
hardware, what is a design choice, and what is missing outright. We would rather
you read it before you buy than discover it after.

## Not claimed

- No external penetration test has been carried out. [Date/plan if you have one.]
- The exe is [signed with an OV certificate / not yet code-signed].
- The event log is operational, not forensic evidence: an administrator with
  database access can change it.
