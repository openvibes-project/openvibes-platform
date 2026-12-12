//! The console step: its origin, admin account, signer and proxy (#749).

use platform_host::{Step, StepState};

use crate::setup::{
    fake::{Fake, plan},
    plan::Component::*,
    run_step,
};

const ADMIN: [&str; 5] = [
    "/usr/sbin/runuser",
    "-u",
    "openvibes-admin",
    "--",
    "/usr/bin/openvibes-admin",
];

fn console(fake: &Fake) {
    fake.file(
        "/etc/openvibes/console.toml",
        &format!(
            "# kept by Setup\n{}",
            include_str!("../../../../packaging/rpm/console.toml")
        ),
    );
    fake.answer(&["/usr/bin/systemctl", "try-restart"], 0, "");
    fake.answer(
        &[&ADMIN[..], &["user", "list"]].concat(),
        0,
        "USERNAME\tSTATUS\tROLES\tDISPLAY NAME\tLAST SEEN\n",
    );
    fake.answer(
        &[&ADMIN[..], &["user", "create"]].concat(),
        0,
        "created admin\n",
    );
}

#[test]
fn the_origin_is_set_and_an_admin_created_with_a_generated_password() {
    let fake = Fake::new("console");
    console(&fake);
    let state = run_step(&fake.ctx(&plan(&[Ingest, Console])), Step::Console);
    assert!(matches!(state, StepState::Done(_)), "{state:?}");
    assert!(
        fake.text("/etc/openvibes/console.toml")
            .contains("public_origin = \"https://platform.example.com\"")
    );
    assert!(
        fake.text("/etc/openvibes/console.toml")
            .contains("# kept by Setup"),
        "comments kept"
    );
    assert!(
        fake.text("/etc/openvibes/console.toml")
            .contains("[agent_install]\nplatform = \"platform.example.com\""),
        "the install package knows where agents reach the platform"
    );
    let create = fake.call(&[&ADMIN[..], &["user", "create"]].concat());
    assert_eq!(
        create[5..],
        [
            "user",
            "create",
            "--username",
            "admin",
            "--display-name",
            "Administrator",
            "--role",
            "admin",
            "--password-stdin",
            "--must-change"
        ],
        "generated: one-time (#740)"
    );
    let password = fake.inputs.borrow()[0].trim_end().to_owned();
    assert_eq!(password.len(), 19, "readable: 4 groups of 4 (#740)");
    assert!(
        password
            .split('-')
            .all(|group| group.len() == 4 && !group.contains(['0', 'O', '1', 'l', 'I'])),
        "{password}"
    );
    assert!(
        state.detail().contains(&password),
        "the generated password is shown once"
    );
}

#[test]
fn a_password_file_is_used_and_not_shown() {
    let fake = Fake::new("console-password-file");
    console(&fake);
    fake.file("/root/admin-password", "correct horse battery staple\n");
    let mut plan = plan(&[Ingest, Console]);
    plan.admin_password_file = Some("/root/admin-password".into());
    let state = run_step(&fake.ctx(&plan), Step::Console);
    assert_eq!(fake.inputs.borrow()[0], "correct horse battery staple\n");
    assert!(!state.detail().contains("correct horse"), "{state:?}");
    let create = fake.call(&[&ADMIN[..], &["user", "create"]].concat());
    assert!(
        !create.iter().any(|arg| arg == "--must-change"),
        "a chosen password is kept"
    );
}

#[test]
fn a_chosen_port_is_listened_on_and_in_the_origin() {
    let fake = Fake::new("console-port");
    console(&fake);
    let mut plan = plan(&[Ingest, Console]);
    plan.console_port = 8443;
    let state = run_step(&fake.ctx(&plan), Step::Console);
    let toml = fake.text("/etc/openvibes/console.toml");
    assert!(
        toml.contains("development_listen = \"0.0.0.0:8443\""),
        "{toml}"
    );
    // Board #72: both IP versions where the kernel binds them together.
    fake.file("/proc/sys/net/ipv6/bindv6only", "0\n");
    run_step(&fake.ctx(&plan), Step::Console);
    let toml = fake.text("/etc/openvibes/console.toml");
    assert!(
        toml.contains("development_listen = \"[::]:8443\""),
        "{toml}"
    );
    assert!(
        fake.called(&["/usr/bin/systemctl", "try-restart", "openvibes-console"]),
        "a running console reads it only on a restart"
    );
    assert!(
        toml.contains("public_origin = \"https://platform.example.com:8443\""),
        "{toml}"
    );
    assert!(
        state
            .detail()
            .starts_with("https://platform.example.com:8443 "),
        "{state:?}"
    );
}

/// #749: what people open, and whose word is taken for who they are.
#[test]
fn a_proxy_and_a_public_name_are_set_and_taken_away_again() {
    let fake = Fake::new("console-proxy");
    console(&fake);
    let mut plan = plan(&[Ingest, Console]);
    run_step(&fake.ctx(&plan), Step::Console);
    let before = fake.text("/etc/openvibes/console.toml");
    plan.trusted_proxies = vec!["10.0.0.2".into(), "10.9.0.0/24".into()];
    plan.public_name = Some("vibes.example.com".into());
    let state = run_step(&fake.ctx(&plan), Step::Console);
    assert!(state.detail().starts_with("https://vibes.example.com "));
    let toml: toml::Table = toml::from_str(&fake.text("/etc/openvibes/console.toml")).unwrap();
    assert_eq!(
        toml["public_origin"].as_str(),
        Some("https://vibes.example.com")
    );
    assert_eq!(
        toml["trusted_proxy_addresses"],
        toml::Value::from(vec!["10.0.0.2", "10.9.0.0/24"])
    );
    assert_eq!(
        toml["agent_install"]["platform"].as_str(),
        Some("platform.example.com"),
        "agents do not go through the proxy"
    );
    plan.trusted_proxies.clear();
    plan.public_name = None;
    run_step(&fake.ctx(&plan), Step::Console);
    assert_eq!(fake.text("/etc/openvibes/console.toml"), before);
}

#[test]
fn without_the_console_the_step_is_skipped() {
    let fake = Fake::new("console-skipped");
    assert!(matches!(
        run_step(&fake.ctx(&plan(&[Ingest])), Step::Console),
        StepState::Skipped(_)
    ));
}

/// Board #107: with the signer chosen, the console step creates the
/// site key and version state as the signer's user and lets the console
/// reach its socket; once both are in place it does neither again.
#[test]
fn the_signer_gets_its_key_and_the_console_its_socket_group() {
    let fake = Fake::new("console-signer");
    console(&fake);
    fake.file("/etc/group", "openvibes-signer-clients:x:991:\n");
    let key = "A".repeat(43);
    let trust = format!("site site.key {key}\nsite-alarms site.key {key}\n");
    fake.answer(&["/usr/sbin/runuser", "-u", "openvibes-signer"], 0, &trust);
    fake.answer(
        &[&ADMIN[..], &["rules", "trust", "add"]].concat(),
        0,
        "trusted\n",
    );
    fake.answer(&["/usr/sbin/usermod"], 0, "");
    let plan = plan(&[Ingest, Console, Distribution, Signer]);
    let state = run_step(&fake.ctx(&plan), Step::Console);
    assert!(state.detail().contains("rule signer ready"), "{state:?}");
    assert_eq!(
        fake.call(&["/usr/sbin/runuser", "-u", "openvibes-signer"])[1..],
        [
            "-u",
            "openvibes-signer",
            "-g",
            "openvibes-signer-clients",
            "--",
            "/usr/bin/openvibes-signer",
            "seed",
            "--min-version",
            "1"
        ]
    );
    let added: Vec<String> = fake
        .calls
        .borrow()
        .iter()
        .filter(|call| call[0] == "/usr/sbin/usermod")
        .map(|call| call[3].clone())
        .collect();
    assert_eq!(added, ["openvibes-console", "openvibes-admin"]);
    let trusted: Vec<String> = fake
        .calls
        .borrow()
        .iter()
        .filter(|call| call.get(5..8) == Some(&["rules".into(), "trust".into(), "add".into()][..]))
        .map(|call| call[8].clone())
        .collect();
    assert_eq!(
        trusted,
        ["site", "site-alarms"],
        "distribution trusts the key"
    );
    assert_eq!(
        fake.text("/etc/openvibes/site-rules.trust"),
        trust,
        "saved for agent command"
    );

    // Once both are in place, the step finds it done and runs neither.
    let done = Fake::new("console-signer-done");
    done.answer(
        &[&ADMIN[..], &["user", "list"]].concat(),
        0,
        "USERNAME\tSTATUS\nadmin\tactive\n",
    );
    console(&done);
    done.file(
        "/etc/openvibes/console.toml",
        &fake.text("/etc/openvibes/console.toml"),
    );
    done.file(
        "/etc/group",
        "openvibes-signer-clients:x:991:alice,openvibes-console,openvibes-admin\n",
    );
    done.file("/var/lib/openvibes-signer/site.key", "k");
    done.file("/var/lib/openvibes-signer/versions.json", "{}");
    done.file("/etc/openvibes/site-rules.trust", &trust);
    let state = run_step(&done.ctx(&plan), Step::Console);
    assert!(matches!(state, StepState::Done(_)), "{state:?}");
    assert!(!done.called(&["/usr/sbin/runuser", "-u", "openvibes-signer"]));
    assert!(!done.called(&["/usr/sbin/usermod"]));
}
