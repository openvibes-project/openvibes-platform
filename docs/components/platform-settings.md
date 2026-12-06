# platform-settings

The settings the console changes for the whole platform: each one's key,
section, wording, type, range, default and whether a change is live or needs
a restart. No database code and no I/O: the console checks a new value with
`Definition::check`, and a service that takes settings from the database
applies the same keys over its file, so both agree on what is valid.

## Interfaces

- `all()` (display order) and `find(key)`.
- `Definition { key, section, label, help, kind, applies }`; `Kind` is
  `Bool`, `Int { min, max, default }`, `Text { check, default }` or `Secret`;
  `Text` is `HttpsUrl`, `HttpsUrlOrEmpty` (empty turns a source off),
  `ProxyOrEmpty` or `Arch`. `Applies::Live` reaches the service within about
  a minute, `Applies::Restart` at its next start.
- `Definition::check(&Value) -> Result<(), String>` (the words for the
  field), `default_value()`, `is_secret()`, `kind_name()`.
- `vulns_keys::*`: the `vulns.*` key names the vulnerability service reads.

## Keys

Agent connections (`ingest.*`, 7 numbers: certificate lifetime, requests at
once, inventory deadline and uploads at once, findings kept, request
deadline, open connections) and Rule distribution (`distribution.*`, 3:
requests at once, request deadline, open connections) are all `Restart`:
the service reads them once at start. General (console reads them itself): `suppressions.require_approval`,
the single sign-on ones (`sso.*`, 8, all `Live`: `enabled`, `idp_entity_id`,
`idp_sso_url`, `idp_certificates` (PEM text, at most three certificates,
checked for shape here and parsed by the console), the group, name and email
attribute names, and `remove_inactive_days`; since #690 the protocol and OpenID Connect's seven; since #691 `password_signin`, on as shipped, which the console lets turn off only while single sign-on is on), two-step sign-in (#691: `two_step.required`, a choice of `nobody`, `everyone` or `roles`, and `two_step.required_roles`, `Text::RoleListOrEmpty`: role ids separated by commas; `two_step.apps` and `two_step.keys`, on as shipped, which allow setting an authenticator app or a security key up as the second step (ones already set up keep working); the console keeps at least one allowed). Vulnerability feeds (all live): feed mirror address
(`vulns.feed_mirror_url`, empty by default), check interval,
metalink URL, architecture, proxy, largest download (MiB), KEV, EPSS, NVD,
EUVD and OSV addresses, largest OSV download (MiB), and the NVD API key (a
secret, stored in `service_secrets`, never shown again). Text must be one
line without spaces. Assistant (`assistant.*`, 15, all `Restart`: the console
builds the assistant once at start): on/off, backend address and model, the
API key (a secret, kept in `console_secrets`, which the console role can read
and no other service role can), hardware profile, lookup mode and data
location and pseudonymization (choices: `Kind::Choice` lists the allowed words),
conversation retention, lookups per question, questions per person per hour,
concurrency, allow-remote, proxy and request deadline. Certificate and key
file paths stay in `[assistant]` of `console.toml`. Text must be one
line without spaces; an address must be HTTPS (plain HTTP only on loopback) and may not carry a user name and password (the value is shown again and audited). A secret is trimmed by the console and may hold visible ASCII only (it goes into an HTTP header).

## How to test

`cargo test -p platform-settings`.
