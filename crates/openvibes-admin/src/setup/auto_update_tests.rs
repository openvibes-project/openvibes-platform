//! The appliance's automatic updates against a scripted host.
use chrono::{NaiveDate, NaiveDateTime};
use platform_host::updates::{OsChoice, Updates};

use super::{STAMP, SetArgs, run, run_set};
use crate::setup::{
    fake::{Fake, plan},
    plan::Component::*,
};

const CURL: [&str; 1] = ["/usr/bin/curl"];
const UPGRADE: [&str; 2] = ["/usr/bin/systemd-run", "--unit=openvibes-os-update"];
const NEEDS: [&str; 3] = ["/usr/bin/dnf", "-q", "needs-restarting"];

fn at(h: u32, m: u32) -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2026, 12, 5)
        .unwrap()
        .and_hms_opt(h, m, 0)
        .unwrap()
}

/// An appliance whose latest release is the one installed.
fn appliance(test: &str) -> Fake {
    appliance_needing(test, false)
}

/// As `appliance`; `restart`: `needs-restarting -r` says a restart is due.
fn appliance_needing(test: &str, restart: bool) -> Fake {
    let fake = host(test, restart);
    let tag = env!("CARGO_PKG_VERSION");
    fake.answer(
        &CURL,
        0,
        &format!(
            r#"{{"tag_name":"v{tag}","assets":[{{"name":"openvibes-appliance-update-{tag}.tar","size":1}}]}}"#
        ),
    );
    fake
}

/// The appliance's dnf, systemd-run and systemctl, without a release.
fn host(test: &str, restart: bool) -> Fake {
    let fake = Fake::new(test);
    fake.file("/etc/openvibes/appliance", "");
    fake.answer(&NEEDS, i32::from(restart), "");
    fake.answer(&["/usr/bin/dnf"], 0, "");
    fake.answer(&["/usr/bin/systemd-run"], 0, "");
    // No OS update is running when the restart is asked for.
    fake.answer(&["/usr/bin/systemctl", "is-active"], 3, "");
    fake.answer(&["/usr/bin/systemctl"], 0, "");
    fake
}

fn words(updates: &Updates) -> SetArgs {
    let yes = |on: bool| if on { "yes" } else { "no" }.to_owned();
    SetArgs {
        releases: yes(updates.releases),
        os: updates.os.word().into(),
        window: updates.window.to_string().replace('–', "-"),
        restart: yes(updates.restart),
    }
}

#[test]
fn outside_the_window_only_the_newest_release_is_looked_up_every_6_hours() {
    let fake = appliance("auto-outside");
    let plan = plan(&[Ingest]);
    let log = run(&fake, &fake.root, Some(&plan), || at(12, 0));
    let tag = env!("CARGO_PKG_VERSION");
    assert_eq!(
        log,
        [
            "outside the window 03:00–05:00".to_owned(),
            format!("OpenVIBES: {tag} is the latest release")
        ]
    );
    assert_eq!(fake.calls.borrow().len(), 1, "GitHub only, no dnf");
    assert_eq!(super::latest_seen(&fake.root).as_deref(), Some(tag));
    let log = run(&fake, &fake.root, Some(&plan), || at(17, 59));
    assert_eq!(log, ["outside the window 03:00–05:00"]);
    let log = run(&fake, &fake.root, Some(&plan), || at(18, 0));
    assert_eq!(log.len(), 2, "6 hours later it looks again");
    // Before Setup there is nothing to update: no lookup.
    let fake = appliance("auto-outside-unset");
    assert_eq!(run(&fake, &fake.root, None, || at(12, 0)).len(), 1);
}

#[test]
fn off_the_appliance_nothing_runs() {
    let fake = Fake::new("auto-elsewhere");
    let log = run(&fake, &fake.root, None, || at(3, 10));
    assert_eq!(log, ["not the appliance: nothing to do"]);
    assert!(fake.calls.borrow().is_empty());
}

#[test]
fn inside_the_window_security_fixes_then_the_release_once_a_day() {
    let fake = appliance("auto-once");
    let plan = plan(&[Ingest]);
    let log = run(&fake, &fake.root, Some(&plan), || at(3, 10));
    assert!(log[0].starts_with("operating system: "), "{log:?}");
    assert!(log[1].ends_with("is the newest"), "{log:?}");
    let upgrade = fake.call(&UPGRADE);
    assert!(
        upgrade.ends_with(&["upgrade".into(), "--security".into()]),
        "{upgrade:?}"
    );
    assert_eq!(fake.text(STAMP), "2026-12-05\n");
    let calls = fake.calls.borrow().len();
    let again = run(&fake, &fake.root, Some(&plan), || at(4, 10));
    assert_eq!(again, ["already done in the window of 2026-12-05"]);
    assert_eq!(fake.calls.borrow().len(), calls, "nothing ran again");
}

#[test]
fn a_failure_is_tried_again_in_the_next_hour() {
    let fake = host("auto-fail", false);
    fake.fail(&CURL, "curl: (6) Could not resolve host: api.github.com");
    let plan = plan(&[Ingest]);
    let log = run(&fake, &fake.root, Some(&plan), || at(3, 10));
    assert!(log[1].contains("GitHub cannot be reached"), "{log:?}");
    assert!(
        !fake.root.join(&STAMP[1..]).exists(),
        "no stamp: next hour tries again"
    );
}

#[test]
fn everything_none_and_off_follow_the_settings() {
    let fake = appliance("auto-settings");
    let mine = Updates {
        releases: false,
        os: OsChoice::Nothing,
        ..Updates::default()
    };
    run_set(&fake.root, &words(&mine)).unwrap();
    let log = run(&fake, &fake.root, None, || at(3, 10));
    assert_eq!(log, ["operating system: off", "OpenVIBES: off"]);
    assert!(!fake.called(&UPGRADE) && !fake.called(&CURL));

    let fake = appliance("auto-everything");
    let all = Updates {
        os: OsChoice::Everything,
        ..Updates::default()
    };
    run_set(&fake.root, &words(&all)).unwrap();
    let log = run(&fake, &fake.root, None, || at(3, 10));
    assert_eq!(log[1], "OpenVIBES: not set up yet");
    assert_eq!(
        fake.call(&UPGRADE).last().map(String::as_str),
        Some("upgrade")
    );
}

#[test]
fn a_restart_happens_only_inside_the_window() {
    let fake = appliance_needing("auto-restart", true);
    let plan = plan(&[Ingest]);
    // Still inside: restarts.
    run(&fake, &fake.root, Some(&plan), || at(3, 10));
    assert!(fake.called(&["/usr/bin/systemctl", "reboot"]));

    let fake = appliance_needing("auto-restart-late", true);
    let clock = std::cell::Cell::new(at(4, 50));
    let log = run(&fake, &fake.root, Some(&plan), || {
        // The update took until after the window.
        let now = clock.get();
        clock.set(at(5, 20));
        now
    });
    assert!(!fake.called(&["/usr/bin/systemctl", "reboot"]), "{log:?}");
    assert!(
        log.last().unwrap().contains("the window is over"),
        "{log:?}"
    );
}

#[test]
fn a_window_past_midnight_counts_from_its_start() {
    let fake = appliance("auto-midnight");
    let late = Updates {
        window: platform_host::updates::Window::parse("23:00–01:00").unwrap(),
        ..Updates::default()
    };
    run_set(&fake.root, &words(&late)).unwrap();
    run(&fake, &fake.root, None, || at(0, 30));
    assert_eq!(fake.text(STAMP), "2026-12-04\n");
}

#[test]
fn updates_set_saves_a_checked_choice() {
    let fake = Fake::new("updates-set");
    let bad = SetArgs {
        window: "03:00-03:30".into(),
        ..words(&Updates::default())
    };
    assert!(run_set(&fake.root, &bad).is_err());
    assert!(!fake.root.join("etc/openvibes/updates.toml").exists());
    assert_eq!(
        run_set(&fake.root, &words(&Updates::default())),
        Ok("done\tset".into())
    );
    assert_eq!(Updates::load(&fake.root), Updates::default());
}

#[test]
fn outside_the_window_the_drop_is_looked_at_every_hour_without_github() {
    let fake = host("auto-drop", false);
    fake.file(
        "/var/lib/openvibes-drop/upload/openvibes-appliance-update-99.0.0.tar",
        "x",
    );
    let plan = plan(&[Ingest]);
    let log = run(&fake, &fake.root, Some(&plan), || at(12, 0));
    // The first look also asks GitHub (never asked yet), which is not scripted.
    assert!(log.len() == 2, "{log:?}");
    let log = run(&fake, &fake.root, Some(&plan), || at(13, 0));
    assert_eq!(log[1], "OpenVIBES: 99.0.0 is in the drop", "{log:?}");
    assert_eq!(super::latest_seen(&fake.root).as_deref(), Some("99.0.0"));
}
