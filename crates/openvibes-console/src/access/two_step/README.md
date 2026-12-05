# src/access/two_step

Two-step sign-in (#691): after a right password, a code from an authenticator app or a single-use recovery code; who must use it (nobody, everyone, chosen roles), set up at the next sign-in when required. Single sign-on leaves the second step to the identity provider.

| File | What it does |
|---|---|
| `mod.rs` | Who must use it, what comes after the password, setting an app up and confirming it, checking a code. |
| `totp.rs` | RFC 6238 codes (HMAC-SHA-1, 6 digits, 30 s, one step either side, never a step twice), the secret, base32 and the `otpauth://` link. |
| `qr.rs` | The QR code as one SVG path the page draws. |
| `recovery.rs` | Ten recovery codes and their hashes; a typed code's hash. |
| `step.rs` | `/auth/v1/second-step` and its set-up: the step cookie, the lockout, the session at the end. |
| `account.rs` | Your own (`/api/v1/session/two-step…`) and an administrator's reset (`DELETE /api/v1/users/{id}/two-step`). |
| `tests.rs` | Who must use it. |

More: [docs/components/console-auth-http.md](../../../../../docs/components/console-auth-http.md#two-step-sign-in-691)
