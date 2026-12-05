# src/sso/oidc

Single sign-on through OpenID Connect (#690): the authorization code flow with PKCE against one provider, chosen instead of SAML. People, roles, sessions and the audit log are the SAML adapter's (`../signin.rs`).

| File | What it does |
|---|---|
| `mod.rs` | The module list. |
| `discovery.rs` | Fetches and checks the provider's configuration and signing keys (https only, the issuer exactly as configured), keeps them an hour, fetches the keys again for an unknown key; the words of a passing check. |
| `check.rs` | `POST /api/v1/sso/oidc/check` for the settings card, and what turning OpenID Connect on needs (its values and a provider that answers). |
| `flow.rs` | `/auth/oidc/start` (state, nonce and PKCE verifier remembered, single use) and `/auth/oidc/callback` (the code exchanged with the client secret, the ID token checked, the person signed in), the redirect URI and scopes. |
| `jwt.rs` | The ID token check: signature with one of the provider's keys (no `none`, no HMAC), issuer, audience, times with skew, nonce. |
| `jwt_tests.rs` | Tokens signed here with Ed25519, ECDSA and RSA keys; every check's refusal. |

More: [docs/components/console-sso.md](../../../../../docs/components/console-sso.md)
