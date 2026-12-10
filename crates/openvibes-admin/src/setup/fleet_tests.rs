use platform_host::{Step, StepState};

use super::rules_check;
use crate::setup::{
    fake::{Fake, plan},
    plan::Component::*,
    run_step,
};

/// #84: the console's "Enroll a host" steps use the paths and owner
/// the agent package uses, so a hand enrollment works.
#[test]
fn the_console_enrollment_steps_match_the_packaged_agent() {
    let panel =
        include_str!("../../../openvibes-console/web/src/panels/admin/EnrollmentTokenPanel.tsx");
    for want in [
        "/etc/openvibes-agent/agent.toml".to_owned(),
        "/etc/openvibes-agent/platform-ca.crt".to_owned(),
        "-o openvibes_agent -g openvibes_agent -m 0600 /dev/stdin /etc/openvibes-agent/token"
            .to_owned(),
        crate::setup::pki::ROOT_CERT.to_owned(),
        "systemctl restart openvibes-agent".to_owned(),
    ] {
        assert!(panel.contains(&want), "the console snippet lacks {want}");
    }
    assert!(!panel.contains("/etc/openvibes/agent.toml"));
    assert!(!panel.contains("/etc/openvibes/enrollment-token"));
}

const ADMIN: [&str; 5] = [
    "/usr/sbin/runuser",
    "-u",
    "openvibes-admin",
    "--",
    "/usr/bin/openvibes-admin",
];
const KEY: &str = "baseline org.rules AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn admin(rest: &[&str]) -> Vec<&'static str> {
    ADMIN
        .iter()
        .chain(rest)
        .map(|s| &*Box::leak((*s).to_owned().into_boxed_str()))
        .collect()
}

#[test]
fn rules_are_skipped_until_their_package_exists() {
    let fake = Fake::new("rules-missing");
    fake.answer(&admin(&["rules", "list"]), 0, "");
    fake.answer(&["/usr/bin/rpm"], 1, "");
    std::fs::create_dir_all(fake.root.join("srv/rpms")).unwrap();
    let mut plan = plan(&[Ingest, Distribution, Rules]);
    plan.repo_dir = Some("/srv/rpms".into());
    let state = run_step(&fake.ctx(&plan), Step::Rules);
    assert!(matches!(state, StepState::Skipped(_)), "{state:?}");
}

#[test]
fn rules_are_trusted_and_published() {
    let fake = Fake::new("rules");
    fake.answer(&admin(&["rules", "list"]), 0, "");
    fake.answer(
        &["/usr/bin/rpm", "-q", "--quiet", "openvibes-rules-baseline"],
        0,
        "",
    );
    fake.file(
        "/usr/share/openvibes/rules/baseline.key",
        &format!("{KEY}\n"),
    );
    fake.answer(&admin(&["rules", "trust", "add"]), 0, "trusted\n");
    fake.answer(&admin(&["rules", "publish"]), 0, "published baseline v1\n");
    let state = run_step(
        &fake.ctx(&plan(&[Ingest, Distribution, Rules])),
        Step::Rules,
    );
    assert!(matches!(state, StepState::Done(_)), "{state:?}");
    assert_eq!(
        fake.call(&admin(&["rules", "trust"]))[5..],
        [
            "rules",
            "trust",
            "add",
            "baseline",
            "org.rules",
            "--",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        ]
    );
    assert_eq!(
        fake.call(&admin(&["rules", "publish"]))[7],
        "/usr/share/openvibes/rules/baseline.json"
    );
}

/// A platform with `baseline v1` published and the package's
/// envelope at `installed`.
fn rules_at(test: &str, installed: u64) -> Fake {
    let fake = Fake::new(test);
    fake.answer(
        &admin(&["rules", "list"]),
        0,
        "baseline v1 keys 1 expires 2028-09-27T00:00:00Z\n",
    );
    fake.file(
        "/usr/share/openvibes/rules/baseline.key",
        &format!("{KEY}\n"),
    );
    fake.file(
        "/usr/share/openvibes/rules/baseline.json",
        &format!("{{\"rule_set_version\":{installed},\"payload\":\"x\"}}"),
    );
    fake
}

#[test]
fn the_published_version_is_done() {
    let fake = rules_at("rules-current", 1);
    let state = rules_check(&fake.ctx(&plan(&[Ingest, Distribution, Rules]))).unwrap();
    assert_eq!(
        state,
        StepState::Done("rule set baseline v1 published".into())
    );
}

#[test]
fn a_newer_installed_package_is_todo_and_gets_published() {
    let fake = rules_at("rules-newer", 2);
    let plan = plan(&[Ingest, Distribution, Rules]);
    assert_eq!(rules_check(&fake.ctx(&plan)).unwrap(), StepState::Todo);
    fake.answer(
        &["/usr/bin/rpm", "-q", "--quiet", "openvibes-rules-baseline"],
        0,
        "",
    );
    fake.answer(&admin(&["rules", "trust", "add"]), 0, "already trusted\n");
    fake.answer(&admin(&["rules", "publish"]), 0, "published baseline v2\n");
    let state = run_step(&fake.ctx(&plan), Step::Rules);
    assert!(matches!(state, StepState::Done(_)), "{state:?}");
    assert_eq!(
        fake.call(&admin(&["rules", "publish"]))[7],
        "/usr/share/openvibes/rules/baseline.json"
    );
}

/// Tester: an admin who retired `baseline` chose to stop serving it; a
/// newer package must not turn the step into a failure it can never fix
/// (`rules publish` refuses a retired set).
#[test]
fn a_retired_baseline_is_not_todo_after_a_newer_package() {
    let fake = Fake::new("rules-retired");
    fake.answer(
        &admin(&["rules", "list"]),
        0,
        "baseline v1 keys 1 expires 2028-09-27T00:00:00Z retired\n",
    );
    fake.file(
        "/usr/share/openvibes/rules/baseline.key",
        &format!("{KEY}\n"),
    );
    fake.file(
        "/usr/share/openvibes/rules/baseline.json",
        "{\"rule_set_version\":2,\"payload\":\"x\"}",
    );
    let state = rules_check(&fake.ctx(&plan(&[Ingest, Distribution, Rules]))).unwrap();
    assert_ne!(
        state,
        StepState::Todo,
        "Repair would fail forever: {state:?}"
    );
}

const ALARMS_KEY: &str = "baseline-alarms org.rules BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

/// Rules v2 carries the alarm rules: both sets are trusted and published,
/// and the step stays Todo until the alarm set is published too.
#[test]
fn the_alarm_rule_set_is_published_beside_the_baseline() {
    let fake = rules_at("rules-alarms", 1);
    fake.file(
        "/usr/share/openvibes/rules/alarms.key",
        &format!("{ALARMS_KEY}\n"),
    );
    fake.file(
        "/usr/share/openvibes/rules/alarms.json",
        "{\"rule_set_version\":1,\"payload\":\"x\"}",
    );
    let plan = plan(&[Ingest, Distribution, Rules]);
    assert_eq!(rules_check(&fake.ctx(&plan)).unwrap(), StepState::Todo);
    fake.answer(
        &["/usr/bin/rpm", "-q", "--quiet", "openvibes-rules-baseline"],
        0,
        "",
    );
    fake.answer(&admin(&["rules", "trust", "add"]), 0, "trusted\n");
    fake.answer(&admin(&["rules", "publish"]), 0, "published\n");
    let state = run_step(&fake.ctx(&plan), Step::Rules);
    assert!(
        state.detail().contains("baseline-alarms published"),
        "{state:?}"
    );
    let published: Vec<String> = fake
        .calls
        .borrow()
        .iter()
        .filter(|call| call.get(6).is_some_and(|word| word == "publish"))
        .map(|call| call[7].clone())
        .collect();
    assert_eq!(
        published,
        [
            "/usr/share/openvibes/rules/baseline.json",
            "/usr/share/openvibes/rules/alarms.json"
        ]
    );
}

const L1_KEY: &str = "hardening-linux-l1 openvibes-1 CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";

/// Rules v5 carries hardening L1 (L2 later): every stem present is
/// trusted and published after the alarms, an absent one is skipped,
/// and the step stays Todo until each present set is published.
#[test]
fn the_hardening_sets_are_published_when_present() {
    let fake = Fake::new("rules-hardening");
    fake.answer(
        &admin(&["rules", "list"]),
        0,
        "baseline v1 keys 1\nbaseline-alarms v1 keys 1\n",
    );
    let rules = "/usr/share/openvibes/rules";
    for (stem, key) in [
        ("baseline", KEY),
        ("alarms", ALARMS_KEY),
        ("hardening-linux-l1", L1_KEY),
    ] {
        fake.file(&format!("{rules}/{stem}.key"), &format!("{key}\n"));
        fake.file(&format!("{rules}/{stem}.json"), "{\"rule_set_version\":1}");
    }
    let plan = plan(&[Ingest, Distribution, Rules]);
    assert_eq!(rules_check(&fake.ctx(&plan)).unwrap(), StepState::Todo);
    fake.answer(
        &["/usr/bin/rpm", "-q", "--quiet", "openvibes-rules-baseline"],
        0,
        "",
    );
    fake.answer(&admin(&["rules", "trust", "add"]), 0, "trusted\n");
    fake.answer(&admin(&["rules", "publish"]), 0, "published\n");
    let state = run_step(&fake.ctx(&plan), Step::Rules);
    assert!(
        state
            .detail()
            .ends_with("baseline-alarms published, hardening-linux-l1 published"),
        "{state:?}"
    );
    let calls = fake.calls.borrow();
    let trusted: Vec<&str> = calls
        .iter()
        .filter(|call| call.get(6).is_some_and(|word| word == "trust"))
        .map(|call| call[8].as_str())
        .collect();
    assert_eq!(
        trusted,
        ["baseline", "baseline-alarms", "hardening-linux-l1"]
    );
    let published: Vec<&str> = calls
        .iter()
        .filter(|call| call.get(6).is_some_and(|word| word == "publish"))
        .map(|call| call[7].as_str())
        .collect();
    assert_eq!(
        published,
        [
            "/usr/share/openvibes/rules/baseline.json",
            "/usr/share/openvibes/rules/alarms.json",
            "/usr/share/openvibes/rules/hardening-linux-l1.json"
        ]
    );
}

#[test]
fn a_malformed_alarms_key_fails_the_rules_step() {
    let fake = rules_at("rules-alarms-bad", 1);
    fake.file("/usr/share/openvibes/rules/alarms.json", "{}");
    fake.file("/usr/share/openvibes/rules/alarms.key", "only-two fields\n");
    let error = rules_check(&fake.ctx(&plan(&[Ingest, Distribution, Rules]))).unwrap_err();
    assert!(error.contains("alarms.key"), "{error}");
}
