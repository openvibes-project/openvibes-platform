//! Removing one optional part (the agent) after the plan no longer lists
//! it: its data and account go with it, nothing else. Split from
//! `remove.rs` (size).

use platform_host::{
    StepState,
    runner::{
        Program::{Groupdel, Userdel},
        Runner,
    },
};

use super::{Ctx, remove_file_or_dir};

use crate::setup::plan::{Component, Plan};

/// Only the agent, no longer in the plan.
pub(super) fn is_part_removal(plan: &Plan, components: &[Component]) -> bool {
    !components.is_empty()
        && components
            .iter()
            .all(|c| *c == Component::Agent && !plan.has(*c))
}

fn account<R: Runner>(ctx: &Ctx<R>, name: &str) -> Result<(), String> {
    let has = |file: &str| {
        ctx.read(file)
            .is_ok_and(|text| text.lines().any(|l| l.starts_with(&format!("{name}:"))))
    };
    if has("/etc/passwd") {
        ctx.ok(Userdel, &[name])?;
    }
    if has("/etc/group") {
        // userdel already removed a user's own group on most hosts.
        let _ = ctx.ok(Groupdel, &[name]);
    }
    Ok(())
}

fn wipe<R: Runner>(ctx: &Ctx<R>, paths: &[&str]) -> Result<(), String> {
    paths
        .iter()
        .try_for_each(|path| remove_file_or_dir(&ctx.path(path)))
}

pub(super) fn purge<R: Runner>(
    ctx: &Ctx<R>,
    components: &[Component],
) -> Result<StepState, String> {
    let mut done = Vec::new();
    if components.contains(&Component::Agent) {
        wipe(ctx, &["/etc/openvibes-agent", "/var/lib/openvibes-agent"])?;
        account(ctx, "openvibes_agent")?;
        done.push("removed the agent's data and account");
    }
    Ok(StepState::Done(done.join("; ")))
}
