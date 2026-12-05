use crate::{Applies, Definition, Kind, Text};

/// Whether single sign-on is on.
pub const ENABLED: &str = "sso.enabled";
/// The identity provider's entity ID.
pub const IDP_ENTITY_ID: &str = "sso.idp_entity_id";
/// Where the browser is sent to sign in.
pub const IDP_SSO_URL: &str = "sso.idp_sso_url";
/// The identity provider's signing certificates (PEM).
pub const IDP_CERTIFICATES: &str = "sso.idp_certificates";
/// The attribute that carries the groups.
pub const GROUP_ATTRIBUTE: &str = "sso.group_attribute";
/// The attribute that carries the display name.
pub const NAME_ATTRIBUTE: &str = "sso.name_attribute";
/// The attribute that carries the email address.
pub const EMAIL_ATTRIBUTE: &str = "sso.email_attribute";
/// Days without a sign-in before a single sign-on user is removed.
pub const REMOVE_INACTIVE_DAYS: &str = "sso.remove_inactive_days";
/// SAML or OpenID Connect (#690): one provider at a time.
pub const PROTOCOL: &str = "sso.protocol";
/// The OpenID Connect provider's issuer.
pub const OIDC_ISSUER: &str = "sso.oidc_issuer";
/// The console's client ID there.
pub const OIDC_CLIENT_ID: &str = "sso.oidc_client_id";
/// The console's client secret there (a secret the console reads).
pub const OIDC_CLIENT_SECRET: &str = "sso.oidc_client_secret";
/// The ID token claim that lists the groups.
pub const OIDC_GROUPS_CLAIM: &str = "sso.oidc_groups_claim";
/// The ID token claim with the display name.
pub const OIDC_NAME_CLAIM: &str = "sso.oidc_name_claim";
/// The ID token claim with the email address.
pub const OIDC_EMAIL_CLAIM: &str = "sso.oidc_email_claim";
/// Whether usernames and passwords sign in too (#691); off only while
/// single sign-on is on.
pub const PASSWORD_SIGNIN: &str = "sso.password_signin";

const SECTION: &str = "Single sign-on";

pub(crate) static DEFINITIONS: [Definition; 16] = [
    Definition {
        key: ENABLED,
        section: SECTION,
        label: "Single sign-on",
        help: "Needs the entity ID, sign-in address and a current certificate below (SAML), or the issuer, client ID and secret and a passing check (OpenID Connect). The login page then offers single sign-on below the password form. Turning it off turns password sign-in on again.",
        kind: Kind::Bool { default: false },
        applies: Applies::Live,
    },
    Definition {
        key: PROTOCOL,
        section: SECTION,
        label: "Protocol",
        help: "SAML or OpenID Connect, one at a time. Each keeps its own values: switching back finds them again.",
        kind: Kind::Choice {
            options: &["saml", "oidc"],
            default: "saml",
        },
        applies: Applies::Live,
    },
    Definition {
        key: PASSWORD_SIGNIN,
        section: SECTION,
        label: "Password sign-in",
        help: "On: the login page also takes usernames and passwords, the local admin's included. Off: single sign-on only. Turning single sign-on off turns passwords on again, and the admin tool can do it too (Maintenance › Console sign-in, over SSH or at the console).",
        kind: Kind::Bool { default: true },
        applies: Applies::Live,
    },
    Definition {
        key: IDP_ENTITY_ID,
        section: SECTION,
        label: "Identity provider entity ID",
        help: "The identity provider's name for itself, from its metadata (Issuer).",
        kind: Kind::Text {
            check: Text::Plain,
            default: "",
        },
        applies: Applies::Live,
    },
    Definition {
        key: IDP_SSO_URL,
        section: SECTION,
        label: "Sign-in address",
        help: "The identity provider's single sign-on address (https; plain http only for this machine, for testing).",
        kind: Kind::Text {
            check: Text::HttpsUrlOrEmpty,
            default: "",
        },
        applies: Applies::Live,
    },
    Definition {
        key: IDP_CERTIFICATES,
        section: SECTION,
        label: "Identity provider signing certificates",
        help: "Public certificate(s) in PEM form that sign its responses. Add the new one before the old one expires (up to three).",
        kind: Kind::Text {
            check: Text::CertificatesOrEmpty,
            default: "",
        },
        applies: Applies::Live,
    },
    Definition {
        key: GROUP_ATTRIBUTE,
        section: SECTION,
        label: "Group attribute name",
        help: "The attribute that lists a person's groups. A group named like a role gives that role.",
        kind: Kind::Text {
            check: Text::Plain,
            default: "groups",
        },
        applies: Applies::Live,
    },
    Definition {
        key: NAME_ATTRIBUTE,
        section: SECTION,
        label: "Name attribute name",
        help: "The attribute that holds the person's display name.",
        kind: Kind::Text {
            check: Text::Plain,
            default: "displayName",
        },
        applies: Applies::Live,
    },
    Definition {
        key: EMAIL_ATTRIBUTE,
        section: SECTION,
        label: "Email attribute name",
        help: "The attribute that holds the person's email address.",
        kind: Kind::Text {
            check: Text::Plain,
            default: "email",
        },
        applies: Applies::Live,
    },
    Definition {
        key: OIDC_ISSUER,
        section: SECTION,
        label: "Issuer",
        help: "The provider's address. Its endpoints and signing keys are read from /.well-known/openid-configuration under it.",
        kind: Kind::Text {
            check: Text::HttpsUrlOrEmpty,
            default: "",
        },
        applies: Applies::Live,
    },
    Definition {
        key: OIDC_CLIENT_ID,
        section: SECTION,
        label: "Client ID",
        help: "The application's ID in the provider.",
        kind: Kind::Text {
            check: Text::Plain,
            default: "",
        },
        applies: Applies::Live,
    },
    Definition {
        key: OIDC_CLIENT_SECRET,
        section: SECTION,
        label: "Client secret",
        help: "Stored like the console's other secrets; shown only as set or not set.",
        kind: Kind::Secret,
        applies: Applies::Live,
    },
    Definition {
        key: OIDC_GROUPS_CLAIM,
        section: SECTION,
        label: "Groups claim",
        help: "The ID token claim that lists a person's groups. A group named like a role gives that role.",
        kind: Kind::Text {
            check: Text::Plain,
            default: "groups",
        },
        applies: Applies::Live,
    },
    Definition {
        key: OIDC_NAME_CLAIM,
        section: SECTION,
        label: "Name claim",
        help: "The claim that holds the person's display name.",
        kind: Kind::Text {
            check: Text::Plain,
            default: "name",
        },
        applies: Applies::Live,
    },
    Definition {
        key: OIDC_EMAIL_CLAIM,
        section: SECTION,
        label: "Email claim",
        help: "The claim that holds the person's email address.",
        kind: Kind::Text {
            check: Text::Plain,
            default: "email",
        },
        applies: Applies::Live,
    },
    Definition {
        key: REMOVE_INACTIVE_DAYS,
        section: SECTION,
        label: "Remove inactive single sign-on users",
        help: "Days without a sign-in before a single sign-on user is removed. Takes effect once single sign-on is set up.",
        kind: Kind::Int {
            min: 1,
            max: 3650,
            default: 90,
        },
        applies: Applies::Live,
    },
];
