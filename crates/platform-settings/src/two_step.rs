use crate::{Applies, Definition, Kind, Text};

/// Who must use two-step sign-in: `nobody`, `everyone` or `roles`.
pub const REQUIRED: &str = "two_step.required";
/// The roles that must, when `REQUIRED` is `roles` (comma-separated ids).
pub const REQUIRED_ROLES: &str = "two_step.required_roles";

const SECTION: &str = "Two-step sign-in";

pub(crate) static DEFINITIONS: [Definition; 2] = [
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
];
