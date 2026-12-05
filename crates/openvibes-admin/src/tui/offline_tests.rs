//! Appliance settings › Offline updates, key by key (offline.py #1 to #8).

use crate::tui::{
    app::{App, Key},
    nav::Screen,
    script_host::{SetupHost, screen, set_up},
};

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl lime@laptop";

/// The appliance's TUI, as root (no password).
fn appliance() -> App<SetupHost> {
    let mut app = set_up(vec![]);
    app.host.appliance.set(true);
    app.host.root = true;
    app.packages = Some(Ok(Vec::new()));
    app
}

fn opened() -> App<SetupHost> {
    let mut app = appliance();
    app.nav.go(Screen::Offline);
    app.open_offline();
    app
}

fn calls(app: &App<SetupHost>) -> Vec<String> {
    app.host
        .calls
        .borrow()
        .iter()
        .map(|c| c.0.clone())
        .collect()
}

#[test]
fn appliance_settings_lists_offline_updates_under_updates() {
    let mut app = appliance();
    app.open_system();
    let text = screen(&app);
    assert!(
        text.contains("Offline updates") && text.contains("off · an SFTP account for update files"),
        "{text}"
    );
}

#[test]
fn off_as_shipped_and_space_turns_it_on_wanting_a_key() {
    let mut app = opened();
    let text = screen(&app);
    for want in [
        "Appliance settings › Offline updates",
        "upload the update file to this appliance over SFTP",
        "[ ] SFTP drop account",
        "openvibes-drop, that only takes files",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
    app.key(Key::Char(' '));
    let text = screen(&app);
    assert!(
        text.contains("* [x] SFTP drop account") && text.contains("none yet"),
        "{text}"
    );
    assert!(text.contains("add a key first"), "{text}");
    app.nav.row = 2;
    app.key(Key::Enter);
    assert!(app.question.is_none(), "no key, no question");
}

#[test]
fn a_pasted_key_is_checked_added_and_applied() {
    let mut app = opened();
    app.key(Key::Char(' '));
    app.key(Key::Down);
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::OfflineKeys);
    app.key(Key::Paste("ssh-ed25519 broken".into()));
    assert!(screen(&app).contains("damaged"), "{}", screen(&app));
    app.key(Key::ClearLine);
    app.key(Key::Paste(KEY.into()));
    assert!(
        screen(&app).contains("✓ ed25519 · lime@laptop"),
        "{}",
        screen(&app)
    );
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Offline);
    let text = screen(&app);
    assert!(
        text.contains("1 · lime@laptop") && text.contains("1 change: turn it on"),
        "{text}"
    );
    app.key(Key::Enter);
    assert!(screen(&app).contains("Turn on the SFTP drop?"));
    app.key(Key::Enter);
    assert_eq!(calls(&app), [format!("drop-set --on yes --key {KEY}")]);
    let text = screen(&app);
    for want in [
        "The SFTP drop is on",
        "any SFTP client",
        "user openvibes-drop",
        "top folder",
        "deleted after 24 hours",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
}

#[test]
fn a_key_is_removed_after_a_question_on_no() {
    let mut app = opened();
    let key = platform_host::drop::parse_key(KEY).unwrap();
    app.maint.offline.saved.on = true;
    app.maint.offline.on = true;
    app.maint.offline.saved.keys = vec![key.clone()];
    app.maint.offline.keys = vec![key];
    app.nav.row = 1;
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::OfflineKeys);
    assert!(screen(&app).contains("Add a key"));
    app.key(Key::Enter);
    assert!(screen(&app).contains("Remove the key lime@laptop?"));
    assert_eq!(
        app.question.as_ref().map(|q| q.1),
        Some(false),
        "starts on No"
    );
    app.key(Key::Left);
    app.key(Key::Enter);
    assert!(app.maint.offline.keys.is_empty());
}

#[test]
fn turning_it_off_asks_on_no() {
    let mut app = opened();
    app.maint.offline.saved.on = true;
    app.maint.offline.on = true;
    app.key(Key::Char(' '));
    app.nav.row = 1;
    let text = screen(&app);
    assert!(text.contains("1 change: turn it off"), "{text}");
    app.key(Key::Enter);
    assert!(screen(&app).contains("Turn off the SFTP drop?"));
    assert_eq!(app.question.as_ref().map(|q| q.1), Some(false));
}
