//! Removing one optional part: its data and account go, nothing else.
use platform_host::{RemoveStep, StepState};

use super::{RemoveArgs, run, tests::args};
use crate::setup::{
    fake::{Fake, plan},
    plan::Component::*,
};

fn purge(fake: &Fake, plan: &crate::setup::plan::Plan, args: &RemoveArgs) -> StepState {
    run(&fake.ctx(plan), RemoveStep::Purge, args)
}

fn seed(fake: &Fake) {
    fake.answer(
        &["/usr/bin/rpm", "-q", "--quiet", "openvibes-console"],
        0,
        "",
    );
    fake.answer(&["/usr/sbin/userdel"], 0, "");
    fake.answer(&["/usr/sbin/groupdel"], 0, "");
    fake.answer(&["/usr/bin/systemctl", "try-restart"], 0, "");
    for file in [
        "/etc/openvibes-agent/agent.toml",
        "/var/lib/openvibes-agent/queue",
    ] {
        fake.file(file, "x");
    }
}

#[test]
fn removing_the_agent_removes_its_data_and_account() {
    let fake = Fake::new("part-agent");
    seed(&fake);
    let state = purge(&fake, &plan(&[Ingest]), &args(&[Agent], None));
    assert_eq!(
        state,
        StepState::Done("removed the agent's data and account".into())
    );
    assert!(!fake.root.join("etc/openvibes-agent").exists());
    assert!(!fake.root.join("var/lib/openvibes-agent").exists());
    assert_eq!(
        fake.call(&["/usr/sbin/userdel"])[1],
        "openvibes_agent",
        "{:?}",
        fake.call(&["/usr/sbin/userdel"])
    );
}
