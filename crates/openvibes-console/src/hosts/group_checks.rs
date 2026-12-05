//! Checks and answers of the host-group handlers: a proposed rule or pick
//! of hosts, the share checks on reaching roles and preview people, and
//! the store's outcomes as HTTP answers.

use axum::{
    extract::Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use platform_store::host_group_writes::{self as writes, GroupContent, GroupWrite};
use platform_store::host_groups::Condition;

use super::groups_types::{GroupCondition, HostGroupView};
use crate::Permission;
use crate::access::catalogue::{Scope, def};
use crate::access::editor::{Editor, roles_fit};
use crate::access::people::{all_roles, held};
use crate::access::share::{RoleReach, fits, refusal_message};
use crate::http::failure::{Failure, Handled};
use crate::http::problem::{FieldError, ProblemDetails, problem_response};
use platform_store::{console_people, console_roles};
use std::collections::HashSet;

/// Picked hosts in one manual group, at most.
const MAX_PICKED: usize = 10_000;

/// A group's proposed content, owned.
pub(super) enum Content {
    Rule(Vec<Condition>),
    Manual(Vec<String>),
}

impl Content {
    pub(super) fn rule(conditions: Vec<GroupCondition>) -> Self {
        Self::Rule(conditions.into_iter().map(Into::into).collect())
    }

    /// Itself when valid; otherwise 422 `invalid_condition` naming the
    /// field (or `conditions`), or 400 for too many picked hosts or a bad id.
    pub(super) fn checked(self) -> Result<Self, ProblemDetails> {
        match &self {
            Self::Rule(conditions) => {
                if let Some(part) = invalid_rule(conditions) {
                    return Err(condition_problem(&part));
                }
            }
            Self::Manual(picked) => {
                if picked.len() > MAX_PICKED {
                    return Err(invalid("agent_ids", "Pick at most 10000 hosts"));
                }
                if picked.iter().any(|id| !(1..=255).contains(&id.len())) {
                    return Err(invalid("agent_ids", "Host ids are 1–255 characters"));
                }
            }
        }
        Ok(self)
    }

    pub(super) fn as_ref(&self) -> GroupContent<'_> {
        match self {
            Self::Rule(conditions) => GroupContent::Rule(conditions),
            Self::Manual(picked) => GroupContent::Manual(picked),
        }
    }
}

/// The malformed part of a rule: `conditions` when there are none or more
/// than 16, else the first bad condition's field. The store checks the
/// values of each field; a distribution must also read `<id> <release>`.
fn invalid_rule(conditions: &[Condition]) -> Option<String> {
    if conditions.is_empty() {
        return Some("conditions".into());
    }
    let distribution = |v: &str| {
        let ok = |part: &str| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        };
        v.split_once(' ')
            .is_some_and(|(id, release)| ok(id) && ok(release))
    };
    if let Some(c) = conditions
        .iter()
        .find(|c| c.field == "distribution" && !c.values.iter().all(|v| distribution(v)))
    {
        return Some(c.field.clone());
    }
    writes::invalid_content(&GroupContent::Rule(conditions))
}

pub(super) fn answer(
    status: StatusCode,
    written: Result<GroupWrite, platform_store::StoreError>,
) -> Handled {
    match written? {
        GroupWrite::Saved(group) => Ok((status, Json(HostGroupView::from(group))).into_response()),
        GroupWrite::NameTaken => Ok(conflict("group_name_taken", "Another group has this name")),
        GroupWrite::Stale => Ok(conflict(
            "stale_group",
            "The group changed since you read it",
        )),
        GroupWrite::NotFound => Ok(group_not_found()),
        GroupWrite::InUse(roles) => {
            let mut problem = ProblemDetails::new(
                StatusCode::CONFLICT,
                "group_in_use",
                "Roles still use this group",
            );
            problem.extra.roles = Some(roles);
            Ok(problem_response(problem))
        }
        GroupWrite::UnknownHost(agent_id) => {
            let mut problem = ProblemDetails::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "unknown_host",
                "A picked host does not exist",
            );
            problem.field_errors = Some(vec![FieldError {
                field: "agent_ids".into(),
                code: "unknown_host".into(),
                message: format!("No active host {agent_id}"),
            }]);
            Ok(problem_response(problem))
        }
        GroupWrite::Invalid(part) if part == "name" => Ok(problem_response(invalid(
            "name",
            "Use 1 to 128 characters, without control characters",
        ))),
        GroupWrite::Invalid(part) if part == "description" => Ok(problem_response(invalid(
            "description",
            "Use at most 500 characters",
        ))),
        GroupWrite::Invalid(part) => Ok(invalid_condition(&part)),
    }
}

pub(super) fn invalid(field: &str, message: &str) -> ProblemDetails {
    let mut problem = ProblemDetails::new(
        StatusCode::BAD_REQUEST,
        "invalid_group",
        "The host group is invalid",
    );
    problem.field_errors = Some(vec![FieldError {
        field: field.to_owned(),
        code: "invalid".to_owned(),
        message: message.to_owned(),
    }]);
    problem
}

pub(super) fn invalid_condition(field: &str) -> Response {
    problem_response(condition_problem(field))
}

fn condition_problem(field: &str) -> ProblemDetails {
    let mut problem = ProblemDetails::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_condition",
        "A condition is invalid",
    );
    problem.field_errors = Some(vec![FieldError {
        field: field.to_owned(),
        code: "invalid".to_owned(),
        message: "Use 1 to 16 conditions on os_family, distribution, hostname or ip, \
                  each with 1 to 64 valid values"
            .to_owned(),
    }]);
    problem
}

fn conflict(code: &'static str, title: &'static str) -> Response {
    problem_response(ProblemDetails::new(StatusCode::CONFLICT, code, title))
}

pub(super) fn group_not_found() -> Response {
    problem_response(ProblemDetails::not_found(
        "group_not_found",
        "No such host group",
    ))
}

/// The people the editor may see, as the people routes decide: themselves,
/// and everyone whose roles all fit inside the editor's share. Previews
/// name only them; their totals still count everyone.
// ponytail: filters the store's first 50 of each list, so fewer may show
// while more in-share people exist; page the store lists if that matters.
pub(super) async fn people_in_share(
    client: &platform_store::Client,
    editor: &Editor,
) -> Result<HashSet<String>, Failure> {
    let roles = all_roles(client).await?;
    let people = console_people::people(client).await?;
    Ok(people
        .into_iter()
        .filter(|p| p.user_id == editor.actor || roles_fit(editor, &held(&p.role_ids, &roles)))
        .map(|p| p.user_id)
        .collect())
}

/// A membership change can widen the reach of every role reaching the
/// group, so each role's host permissions must fit inside the editor's
/// own on every host (§4.4); Administrators pass. A stored permission id
/// the catalogue does not know is refused. The store rechecks, inside its
/// write transaction, that the same roles still reach the group.
pub(super) async fn reaching_roles_fit(
    client: &platform_store::Client,
    editor: &Editor,
    roles: &[(String, String)],
) -> Result<(), Failure> {
    if editor.admin {
        return Ok(());
    }
    for (role_id, _) in roles {
        let role = match console_roles::role(client, role_id).await? {
            Some(role) => role,
            None => continue,
        };
        let mut host = Vec::new();
        for id in &role.permissions {
            match Permission::from_id(id) {
                Some(p) if def(p).scope == Scope::Host => host.push(p),
                Some(_) => {}
                None => {
                    return Err(Failure::from(denied(format!(
                        "A role using this group holds a permission this console does not know ({id})"
                    ))));
                }
            }
        }
        if let Err(refusal) = fits(&editor.capabilities, &host, RoleReach::All) {
            return Err(Failure::from(denied(refusal_message(&refusal))));
        }
    }
    Ok(())
}

fn denied(title: String) -> Response {
    let mut problem = ProblemDetails::new(StatusCode::FORBIDDEN, "permission_denied", "");
    problem.title = title;
    problem_response(problem)
}
