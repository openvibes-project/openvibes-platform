//! Single sign-on through OpenID Connect (#690, rbac-ui approved.md 33,
//! Decision #359): the authorization code flow with PKCE against one
//! provider, beside SAML and chosen instead of it. The ID token is checked
//! here; people, roles, sessions and the audit log are the SAML adapter's.

pub(crate) mod check;
pub(super) mod discovery;
pub(crate) mod flow;
pub(super) mod jwt;
