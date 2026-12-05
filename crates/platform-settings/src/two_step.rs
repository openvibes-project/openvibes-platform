use crate::{Applies, Definition, Kind, Text};

/// Who must use two-step sign-in: `nobody`, `everyone` or `roles`.
pub const REQUIRED: &str = "two_step.required";
/// The roles that must, when `REQUIRED` is `roles` (comma-separated ids).
pub const REQUIRED_ROLES: &str = "two_step.required_roles";
/// Whether an authenticator app may be the second step.
pub const APPS: &str = "two_step.apps";
/// Whether a security key or passkey may be the second step.
pub const KEYS: &str = "two_step.keys";

const SECTION: &str = "Two-step sign-in";

pub(crate) static DEFINITIONS: [Definition; 4] = [
    Definition {
        key: REQUIRED,
        section: SECTION,
        label: "Required for",
        help: "Nobody, everyone who signs in with a password, or only people with chosen roles. Those who must have it are asked to set it up at their next sign-in and cannot go on without it.",
        kind: Kind::Choice {
            options: &["nobody", "everyone", "roles"],
            default: "nobody",
        },
        applies: Applies::Live,
    },
    Definition {
        key: REQUIRED_ROLES,
        section: SECTION,
        label: "Roles",
        help: "Everyone with one of these roles.",
        kind: Kind::Text {
            check: Text::RoleListOrEmpty,
            default: "",
        },
        applies: Applies::Live,
    },
    Definition {
        key: APPS,
        section: SECTION,
        label: "Authenticator apps (TOTP)",
        help: "Allowed as a second step.",
        kind: Kind::Bool { default: true },
        applies: Applies::Live,
    },
    Definition {
        key: KEYS,
        section: SECTION,
        label: "Security keys and passkeys (WebAuthn)",
        help: "Allowed as a second step.",
        kind: Kind::Bool { default: true },
        applies: Applies::Live,
    },
];
