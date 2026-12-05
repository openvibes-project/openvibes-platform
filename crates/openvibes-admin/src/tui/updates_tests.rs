//! Appliance settings › Updates, key by key (updates.py #2 to #6).

use platform_host::updates::{OsChoice, Updates};

use crate::tui::{
    app::{App, Key},
    nav::Screen,
    script_host::{SetupHost, screen, set_up, type_text},
};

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
    app.nav.go(Screen::Updates);
    app.open_updates();
    app
}

#[test]
fn appliance_settings_lists_updates_under_ssh_with_what_and_when() {
    let mut app = appliance();
    app.open_system();
    let text = screen(&app);
    assert!(
        text.contains("Updates") && text.contains("OpenVIBES and security fixes · 03:00–05:00"),
        "{text}"
    );
}

#[test]
fn as_shipped_both_are_on_with_security_fixes_from_three_to_five() {
    let mut app = opened();
    let text = screen(&app);
    for want in [
        "Appliance settings › Updates",
        "[x] New OpenVIBES releases",
        "backed up first, then installed",
        "security fixes only",
        "03:00–05:00",
        "[x] Restart when needed",
        "Checked against OpenVIBES' key",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
    // Apply is the last row, below at 80 by 24.
    app.nav.row = 4;
    assert!(screen(&app).contains("nothing changed"), "{}", screen(&app));
}

#[test]
fn space_steps_the_os_choice_and_marks_the_change() {
    let mut app = opened();
    app.key(Key::Down);
    app.key(Key::Char(' '));
    let text = screen(&app);
    assert!(
        text.contains("* Operating system") && text.contains("everything"),
        "{text}"
    );
    app.nav.row = 4;
    assert!(screen(&app).contains("1 change: the operating system"));
    app.nav.row = 1;
    app.key(Key::Char(' '));
    assert_eq!(app.maint.updates.choice.os, OsChoice::Nothing);
    app.key(Key::Char(' '));
    assert_eq!(app.maint.updates.choice.os, OsChoice::Security);
    app.nav.row = 4;
    assert!(screen(&app).contains("nothing changed"));
}

#[test]
fn the_window_is_typed_in_place_and_checked() {
    let mut app = opened();
    app.nav.row = 2;
    app.key(Key::Enter);
    app.key(Key::ClearLine);
    type_text(&mut app, "02:00–02:30");
    app.key(Key::Enter);
    assert!(
        screen(&app).contains("at least an hour"),
        "{}",
        screen(&app)
    );
    assert!(app.maint.updates.typing.is_some(), "still typing");
    app.key(Key::ClearLine);
    type_text(&mut app, "02:00-04:00");
    app.key(Key::Enter);
    assert!(app.maint.updates.typing.is_none());
    assert!(screen(&app).contains("02:00–04:00"));
    // Esc while typing keeps what was there.
    app.key(Key::Enter);
    type_text(&mut app, "x");
    app.key(Key::Esc);
    assert_eq!(app.maint.updates.choice.window.to_string(), "02:00–04:00");
}

#[test]
fn apply_asks_then_saves_through_the_helper() {
    let mut app = opened();
    app.nav.row = 4;
    app.key(Key::Enter);
    assert!(app.question.is_none(), "nothing to apply");
    app.nav.row = 1;
    app.key(Key::Char(' '));
    app.nav.row = 4;
    app.key(Key::Enter);
    assert!(screen(&app).contains("Change the updates?"));
    app.key(Key::Enter);
    let calls: Vec<String> = app
        .host
        .calls
        .borrow()
        .iter()
        .map(|c| c.0.clone())
        .collect();
    assert_eq!(
        calls,
        ["updates-set --releases yes --os everything --window 03:00-05:00 --restart yes"]
    );
}

#[test]
fn home_says_when_a_newer_release_installs() {
    let mut app = appliance();
    app.maint.updates.latest = Some("99.0.0".into());
    let text = screen(&app);
    // The fake host has no services, so its line is long and is cut here.
    assert!(text.contains("▲ 99.0.0 installs tonight, 03:00"), "{text}");
    app.maint.updates.saved = Updates {
        releases: false,
        ..Updates::default()
    };
    assert!(!screen(&app).contains("installs tonight"));
    app.maint.updates.saved = Updates::default();
    app.maint.updates.latest = Some(env!("CARGO_PKG_VERSION").into());
    assert!(!screen(&app).contains("installs tonight"), "not newer");
}
