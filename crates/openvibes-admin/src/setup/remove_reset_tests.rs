//! The appliance's Reset (#667) against the fake runner.
use platform_host::{RemoveStep, StepState};

use super::{
    RemoveArgs, run,
    tests::{PG, args},
};
use crate::setup::{
    fake::{Fake, plan},
    plan::Component::*,
};

const HOST: &str = "platform.example.com";
const OLD: &str = "/srv/backup/openvibes-0.3.1-2026-11-01-1000.dump";

/// An appliance with data, settings and earlier backups.
fn appliance(name: &str) -> Fake {
    let fake = Fake::new(name);
    for (file, text) in [
        ("/etc/openvibes/appliance", ""),
        ("/etc/openvibes/first-account", "lime\n"),
        ("/etc/openvibes/os-updates", "total=0\n"),
        ("/etc/openvibes/backup.toml", "folder = \"/srv/backup\"\n"),
        (
            "/etc/openvibes/drop-keys",
            "# added 2026-12-05\nssh-ed25519 AAAA x\n",
        ),
        ("/etc/openvibes/admin.toml", "x"),
        ("/etc/openvibes/setup.toml", "x"),
        ("/etc/openvibes/console.toml", "x"),
        ("/etc/openvibes/tls/server.pem", "x"),
        ("/var/lib/openvibes-ingest/intermediate.key", "x"),
        ("/var/lib/openvibes-appliance/repo/repodata/repomd.xml", "x"),
        ("/var/lib/systemd/timers/stamp-openvibes-cleanup.timer", ""),
        ("/var/backups/openvibes/pre-migrate.dump", "x"),
        (OLD, "x"),
        (&format!("{OLD}.roles.sql"), "x"),
        ("/srv/backup/notes.txt", "mine"),
    ] {
        fake.file(file, text);
    }
    fake.answer(
        &[&PG[..], &["/usr/bin/psql"]].concat(),
        0,
        "openvibes-ingest\n",
    );
    fake.answer(&[&PG[..], &["/usr/bin/dropdb"]].concat(), 0, "");
    fake.answer(&[&PG[..], &["/usr/bin/dropuser"]].concat(), 0, "");
    fake.answer(
        &["/usr/bin/rpm", "-q", "--quiet", "postgresql-server"],
        0,
        "",
    );
    fake.file(
        "/etc/passwd",
        "openvibes-ingest:x:990:990::/:/sbin/nologin\nopenvibes-admin:x:991:991::/:/sbin/nologin\n",
    );
    fake.file(
        "/etc/group",
        "openvibes-ingest:x:990:\nopenvibes-operators:x:992:lime\n",
    );
    fake.answer(&["/usr/sbin/userdel"], 0, "");
    fake.answer(&["/usr/sbin/groupdel"], 0, "");
    fake
}

fn reset(delete_old_backups: bool, backup: Option<&str>) -> RemoveArgs {
    RemoveArgs {
        reset: true,
        delete_old_backups,
        backup: backup.map(Into::into),
        ..args(&[Ingest, Console], Some(HOST))
    }
}

#[test]
fn reset_deletes_the_data_keeps_the_appliance_and_opens_setup() {
    let fake = appliance("reset");
    let plan = plan(&[Ingest, Console]);
    let state = run(&fake.ctx(&plan), RemoveStep::Purge, &reset(false, None));
    assert!(matches!(state, StepState::Done(_)), "{state:?}");
    assert!(
        state.detail().ends_with("the appliance is reset"),
        "{state:?}"
    );
    assert!(fake.called(&[&PG[..], &["/usr/bin/dropdb", "--if-exists", "openvibes"]].concat()));
    for gone in [
        "etc/openvibes/setup.toml",
        "etc/openvibes/console.toml",
        "etc/openvibes/tls",
        "var/lib/openvibes-ingest",
        "var/lib/systemd/timers/stamp-openvibes-cleanup.timer",
    ] {
        assert!(!fake.root.join(gone).exists(), "{gone} stays");
    }
    for kept in [
        "etc/openvibes/appliance",
        "etc/openvibes/first-account",
        "etc/openvibes/os-updates",
        "etc/openvibes/backup.toml",
        "etc/openvibes/drop-keys",
        "etc/openvibes/admin.toml",
        "var/lib/openvibes-appliance/repo/repodata/repomd.xml",
        // Earlier backups stay unless asked.
        "var/backups/openvibes/pre-migrate.dump",
        &OLD[1..],
    ] {
        assert!(fake.root.join(kept).exists(), "{kept} is gone");
    }
    // The service accounts go; the tool's own account and group stay.
    assert!(fake.called(&["/usr/sbin/userdel", "openvibes-ingest"]));
    assert!(!fake.called(&["/usr/sbin/userdel", "openvibes-admin"]));
    assert!(!fake.called(&["/usr/sbin/groupdel", "openvibes-operators"]));
    // The job is over.
    assert!(!fake.root.join("run/openvibes-admin/job").exists());
}

#[test]
fn delete_old_backups_takes_earlier_ones_and_keeps_the_new_one() {
    let fake = appliance("reset-backups");
    let new = "/srv/backup/openvibes-0.3.2-2026-12-05-1200.dump";
    fake.file(new, "x");
    fake.file(&format!("{new}.roles.sql"), "x");
    let plan = plan(&[Ingest, Console]);
    let state = run(&fake.ctx(&plan), RemoveStep::Purge, &reset(true, Some(new)));
    assert!(
        state.detail().ends_with("3 earlier backups deleted"),
        "{state:?}"
    );
    assert!(!fake.root.join(&OLD[1..]).exists());
    assert!(!fake.root.join(format!("{}.roles.sql", &OLD[1..])).exists());
    assert!(!fake.root.join("var/backups/openvibes").exists());
    assert!(
        fake.root.join(&new[1..]).exists(),
        "the backup made now stays"
    );
    assert!(fake.root.join(format!("{}.roles.sql", &new[1..])).exists());
    assert_eq!(fake.text("/srv/backup/notes.txt"), "mine");
}

#[test]
fn without_this_runs_backup_the_remembered_folder_is_cleared() {
    let fake = appliance("reset-remembered");
    let plan = plan(&[Ingest, Console]);
    let state = run(&fake.ctx(&plan), RemoveStep::Purge, &reset(true, None));
    assert!(matches!(state, StepState::Done(_)), "{state:?}");
    assert!(!fake.root.join(&OLD[1..]).exists());
    assert_eq!(fake.text("/srv/backup/notes.txt"), "mine");
}

#[test]
fn reset_keeps_the_tool_and_is_only_for_the_appliance() {
    let fake = appliance("reset-admin");
    let plan = plan(&[Ingest, Console]);
    let state = run(&fake.ctx(&plan), RemoveStep::Admin, &reset(false, None));
    assert!(matches!(state, StepState::Skipped(_)), "{state:?}");
    assert!(!fake.called(&["/usr/bin/rpm", "-e"]));

    let fake = Fake::new("reset-elsewhere");
    for step in RemoveStep::ALL {
        let state = run(&fake.ctx(&plan), step, &reset(false, None));
        assert!(matches!(state, StepState::Failed(_)), "{step:?}: {state:?}");
    }
}

#[test]
fn reset_needs_the_host_name_and_old_backups_need_reset() {
    let no_name = RemoveArgs {
        confirm: None,
        ..reset(false, None)
    };
    assert!(no_name.check().is_err());
    let not_reset = RemoveArgs {
        reset: false,
        ..reset(true, None)
    };
    assert!(not_reset.check().is_err());
    assert!(reset(true, None).check().is_ok());
}
