# Console single sign-on (SAML 2.0 and OpenID Connect)

People can sign in through an identity provider (Entra ID, Keycloak, Okta and
the like) instead of a password. Settings are in
[console-settings.md](console-settings.md); storage is in
[platform-store.md](platform-store.md) (`console_sso`). Spec:
`planning/saml-sso-spec-2026-10-29.md`.

## What it does

- The login page asks `GET /auth/v1/sso` and, when single sign-on is on and
  complete, shows "Sign in with single sign-on" above the password form.
- `GET /auth/saml/start` makes a request with a random ID, remembers it for
  five minutes (single use, tied to this browser by the cookie
  `__Host-openvibes-saml`, `SameSite=None` because the response arrives in a
  cross-site POST), and redirects to the sign-in address (HTTP-Redirect).
- `POST /auth/saml/acs` (HTTP-POST) takes the response. A response the
  identity provider started on its own is refused.
- The local `admin` account always signs in with its password. Signing out is
  local only.

## Checks (all must pass)

The request must be ours, unused, unexpired and from the same browser. The
response is at most 256 KiB and has no `<!DOCTYPE` or `<!ENTITY`. Signed with
a certificate that is valid now (RSA or ECDSA with SHA-256, 384 or 512; SHA-1
is refused), over the element we read; Issuer is the stored entity ID;
Destination and Recipient are our reply URL; Audience is our entity ID;
`InResponseTo` is our request; NotBefore and NotOnOrAfter hold (two minutes of
skew), bearer confirmation, success status, no encrypted assertion; a NameID
is present; the assertion ID has not been seen. Missing entity ID, sign-in
address or current certificate means no sign-in at all (never "unsigned is
fine").

## Who gets in

The person is linked by issuer and NameID, never by email or username, so
renaming or reusing an email cannot take over an account. Roles come from the
group attribute (`sso.group_attribute`): a group whose name equals a role's
display name (case-insensitive) gives that role, and the roles are set again
at every sign-in (roles added by hand are kept). Someone in no matching group
is refused and not created. An existing person whose groups no longer match
loses their identity-provider roles and can still sign in while they hold a
role granted by hand; with none left they are refused. A disabled person is refused.
New people get the username `sso.` plus 16 hex digits, the display name from
`sso.name_attribute` (fallback email, then NameID) and the email from
`sso.email_attribute` when it looks like an address. Audit: `user.created`,
`rbac.binding.created/revoked` (actor `console-sso`), `auth.login.succeeded`
with method `saml`.

## Refusals

Every failure sends the person to `/login?sso=failed`, the same page, with
one generic sentence. The audit log holds `auth.saml.refused` with a reason
code only (`incomplete`, `other_browser`, `unknown_request`, `sso_off`,
`too_large`, `bad_signature`, `wrong_request`, `wrong_destination`,
`wrong_audience`, `wrong_issuer`, `expired`, `idp_refused`,
`invalid_response`, `replay`, `no_role`, `disabled`, `unavailable`); never the
response itself.

## Build and packages

samael with the `xmlsec` feature links the C libraries xmlsec1 and libxml2:
the build needs `xmlsec1-devel`, `xmlsec1-openssl-devel`, `libxml2-devel`,
`clang` and `pkgconf-pkg-config` (Fedora) or `libxmlsec1-dev`, `libxml2-dev`,
`libclang-dev` and `pkg-config` (Ubuntu CI); the console RPM needs
`xmlsec1-openssl` and the offline kit gets it with the dependency closure.

## How to test

`cargo test -p openvibes-console --test sso_signin_http` (signed responses
made with samael's own identity provider, then broken one way at a time),
`cargo test -p openvibes-console sso` and
`cargo test -p platform-store --test console_sso` (need
`OPENVIBES_TEST_DATABASE_URL`), `npx vitest run src/shell/SignIn.test.tsx`.

## Housekeeping, locks and the off switch

- `openvibes-admin maintenance` (the daily timer) forgets expired sign-in
  requests and remembered assertions, and removes single sign-on people with
  no sign-in for `sso.remove_inactive_days` days (default 90; a person never
  signed in counts from when they were created). A person that cases, alarms
  or triage still point at cannot be deleted: they keep their row but lose
  every role (however given) and their sessions; the next sign-in sets the
  group roles again. Deleted people are audited `user.removed`, the others
  `user.access_removed` (actor `console-sso`).
- Switching `sso.enabled` from on to off (console settings, Reset to default
  or `openvibes-admin sso off`) ends every live session of single sign-on
  people in the same transaction; the count is in the `settings.changed`
  audit detail as `sso_sessions_revoked`. Local accounts are untouched.
- People page: for someone who signs in this way the name, email and roles
  are locked (409 `managed_by_sso` on `PATCH /api/v1/users/{id}`, adding a
  role and password reset; removing a role is still allowed; the page hides Edit details, Add role and Remove). Their picture
  and Disable still work.
- Turning it off without the console: `openvibes-admin sso status` prints
  `on`, `off` or `not set up`; `openvibes-admin sso off` sets the stored
  switch off (audited as `settings.changed`; `already off` or `not set up`
  change nothing; `off` also turns password sign-in on again). The TUI's
  Maintenance › Console sign-in shows the state on its Single sign-on row,
  where Enter turns it off (helper verb `sso-off`, asks for the sudo
  password like the password reset).
- Password sign-in (#691, `sso.password_signin`): on as shipped; off only
  while single sign-on is on, and then nobody signs in with a password,
  the local admin included; the login page shows only the single sign-on
  button. Turning single sign-on off turns it on again, and so does the
  TUI's Password sign-in row (helper verb `passwords-on`, `openvibes-admin
  sso passwords-on`) when the identity provider breaks. The login page puts
  single sign-on below the password form. See
  [console-auth-http.md](console-auth-http.md#two-step-sign-in-691).

## OpenID Connect (#690)

The second adapter, chosen instead of SAML with `sso.protocol` (`saml` or
`oidc`; one at a time, each keeping its own values). Settings:
`sso.oidc_issuer`, `sso.oidc_client_id`, `sso.oidc_client_secret` (a
secret in `console_secrets`, which the console reads), and the claims
`sso.oidc_groups_claim` (`groups`), `sso.oidc_name_claim` (`name`) and
`sso.oidc_email_claim` (`email`). Code: `crates/openvibes-console/src/sso/oidc/`.

- **Discovery** (`discovery.rs`): `/.well-known/openid-configuration` under
  the issuer and its JWKS, with a 10 s timeout, no redirects and a 512 KiB
  limit. The issuer it names must equal the configured one exactly, and
  every endpoint must be https (plain http only to this machine, for
  tests). It's kept for an hour and fetched again when a token names a key
  we don't have (at most once a minute).
  A failed fetch reads "The OpenID configuration at URL cannot be reached:"
  (or "The signing keys at …") and then names the cause with the host
  (#779): not found in DNS, or the DNS server did not answer ("check the
  platform's DNS server"); no answer within 10 s; connection refused; no
  route; a certificate that isn't trusted, is for another name or has
  expired. Any other failure keeps the library's own text.
- **Check the provider** (`POST /api/v1/sso/oidc/check`, `settings.manage`):
  reads both now and answers `{ok, message}`, for example "Keycloak at … ·
  2 signing keys · PKCE supported · it lists a groups claim". Turning
  `sso.enabled` on with OpenID Connect chosen needs the issuer, client ID
  and secret, and runs the same check (the settings handler, `check.rs`).
  While single sign-on is on, the protocol, issuer and client ID can't
  change.
- **Sign-in** (`flow.rs`):
  - The login button goes to `GET /auth/sso/start`, which sends the browser
    on to the chosen protocol.
  - `GET /auth/oidc/start` stores a `state` (as a hash), a `nonce` and a
    PKCE verifier in `console_saml_requests` (single use, 5 minutes, tied
    to the browser by `__Host-openvibes-oidc`, SameSite=Lax). It sends the
    browser to the authorization endpoint with the code challenge (S256),
    scopes `openid profile email` and the redirect URI
    `{public_origin}/auth/oidc/callback`.
  - The callback takes up that request and exchanges the code at the token
    endpoint (client secret as HTTP Basic, with the verifier).
  - It then checks the ID token (`jwt.rs`):
    - signature with a JWKS key: RS256/384/512, PS256, ES256/384, EdDSA; no
      `none`, no HMAC, and the key's own `alg` and `use` must agree;
    - `iss`, `aud`, and `azp` when there are several audiences;
    - `exp`, `iat` and `nbf`, with 2 minutes of skew;
    - `nonce`;
    - a non-empty `sub`.
- **Who gets in:** as with SAML (`console_sso::sign_in`):
  - People are linked by issuer and `sub`, never by email.
  - Roles come from the groups claim (a list or one name, lower case, at
    most 200), set again at each sign-in. No matching group is refused and
    nobody is created.
  - The token's SHA-256 is remembered against a second use.
  - The session and `auth.login.succeeded` carry method `oidc`.
- **Refusals:** the same login page; `auth.oidc.refused` with one reason:
  `provider_error`, `incomplete`, `other_browser`, `sso_off`,
  `unknown_request`, `provider_unreachable`, `token_refused`,
  `invalid_token`, `unknown_key`, `bad_algorithm`, `bad_signature`,
  `wrong_issuer`, `wrong_audience`, `expired`, `not_yet_valid`,
  `wrong_nonce`, `too_many_groups`, `replay`, `no_role`, `disabled` or
  `unavailable`.
- **Session view:** a single sign-on session reports the protocol chosen
  now. Sessions don't store how they began, so one from before a switch of
  protocol shows the new one for the rest of its eight hours.
- **The off switch:** `openvibes-admin sso off`, `sso status` (with OpenID
  Connect, "set up" means issuer and client ID) and the TUI work for both.
- **Tests:**
  - `src/sso/oidc/jwt_tests.rs`: Ed25519, ECDSA and RSA tokens, and every
    check's reason.
  - `tests/sso_oidc_http.rs`: a provider served on 127.0.0.1. It covers a
    good sign-in (PKCE and the secret at the token endpoint, method
    `oidc`, issuer and `sub` stored), every refusal path, and the switch
    that needs a provider that answers.
  - Not yet tried against a real Keycloak or hosted provider.

## Known limits

- `GET /auth/saml/start` needs no sign-in; at most 2,000 sign-ins can wait at
  once (5 minutes each), so someone who can reach the console could keep the
  table full and make single sign-on answer 503. The local `admin` password
  still works. A per-source rate limit is a later hardening.
- Group names match role display names case-insensitively; display names are
  not unique, so two roles named alike would both be granted. A group named
  like the Administrator role gives that role, as the spec says.
- Every `AudienceRestriction` must name our entity ID.
