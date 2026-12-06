# src/access/two_step

Two-step sign-in (#691): after a right password, a code from an authenticator app, a security key or passkey (WebAuthn), or a single-use recovery code; who must use it (nobody, everyone, chosen roles) and which methods are allowed, set up at the next sign-in when required. Single sign-on leaves the second step to the identity provider.

| File | What it does |
|---|---|
| `mod.rs` | Who must use it, which methods are allowed, what comes after the password, setting an app up and confirming it, checking a code. |
| `totp.rs` | RFC 6238 codes (HMAC-SHA-1, 6 digits, 30 s, one step either side, never a step twice), the secret, base32 and the `otpauth://` link. |
| `qr.rs` | The QR code as one SVG path the page draws. |
| `recovery.rs` | Ten recovery codes and their hashes; a typed code's hash. |
| `step.rs` | `/auth/v1/second-step` and its set-up: the step cookie, the lockout, the session at the end. |
| `keys.rs` | WebAuthn through webauthn-rs: the relying party (none for an IP address), adding a key and signing in with one. |
| `step_keys.rs` | `/auth/v1/second-step/key…`: a key as the second step, and adding one when it is required. |
| `account.rs` | Your own (`/api/v1/session/two-step…`) and an administrator's reset (`DELETE /api/v1/users/{id}/two-step`). |
| `account_keys.rs` | Your own keys: add (`…/keys/start`, `…/keys`) and remove. |
| `tests.rs` | Who must use it. |

More: [docs/components/console-auth-http.md](../../../../../docs/components/console-auth-http.md#two-step-sign-in-691)
