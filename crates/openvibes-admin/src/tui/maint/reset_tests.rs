//! The appliance's Reset (#667, reset.py), key by key.

use crate::tui::{
    app::{App, Key},
    install::Stage,
    maint::Page,
    nav::Screen,
    script_host::{SetupHost, screen, set_up, type_text},
};

const ALL: &str = "--components ingest,console,distribution,vulns,rules --remember-choice";

/// The appliance's TUI, as root (no password).
fn appliance() -> App<SetupHost> {
    let mut app = set_up(vec![]);
    app.host.appliance.set(true);
    app.host.root = true;
    app.packages = Some(Ok(Vec::new()));
    app
}

/// Types the host name and asks: rows are Back up first, Delete old
/// backups, the name, Reset.
fn confirm_and_ask(app: &mut App<SetupHost>) {
    app.nav.row = 2;
    app.key(Key::Enter);
    type_text(app, "platform.example.com");
    app.key(Key::Enter);
    app.key(Key::Down);
    app.key(Key::Enter);
}

#[test]
fn on_the_appliance_uninstall_is_reset() {
    let mut app = appliance();
    app.nav.go(Screen::Maintenance);
    app.nav.row = 7; // the last: Shell and Operating system are not here
    let text = screen(&app);
    assert!(text.contains("Reset"), "{text}");
    assert!(!text.contains("Uninstall"), "{text}");
    app.open_page(Page::Uninstall);
    assert_eq!(app.nav.screen, Screen::Maint(Page::Reset));
    let text = screen(&app);
    for want in [
        "OpenVIBES › Reset",
        "Deletes findings, alarms, cases, users, certificates, keys, settings.",
        "Stays: this menu, its accounts, the appliance settings, the packages.",
        "[ ] Back up first",
        "[ ] Delete old backups",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
    assert!(!text.contains("Keep the data"), "{text}");
}

#[test]
fn reset_asks_on_no_runs_five_steps_and_opens_setup() {
    let mut app = appliance();
    app.open_page(Page::Reset);
    confirm_and_ask(&mut app);
    assert!(screen(&app).contains("Reset this appliance?"));
    app.key(Key::Enter);
    assert!(app.host.calls.borrow().is_empty(), "No is where it starts");
    app.nav.row = 3;
    app.key(Key::Enter);
    app.key(Key::Char('y'));
    let calls: Vec<String> = app
        .host
        .calls
        .borrow()
        .iter()
        .map(|c| c.0.clone())
        .collect();
    assert_eq!(calls.len(), 5, "{calls:?}");
    let args = format!("{ALL} --confirm platform.example.com --reset");
    assert_eq!(calls[0], format!("remove-step backup {args}"));
    assert_eq!(calls[4], format!("remove-step purge {args}"));
    let text = screen(&app);
    for want in [
        "The appliance is reset",
        "Delete the data and settings",
        "Agents must be enrolled again.",
        "Open Setup",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
    assert!(!app.gone(), "the tool stays");
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Install(Stage::Welcome));
    let text = screen(&app);
    assert!(text.contains("    Log out"), "{text}");
}

#[test]
fn delete_old_backups_counts_them_and_is_passed_on() {
    let mut app = appliance();
    let folder = app.root.join("srv/backup");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("openvibes-0.3.1-2026-11-01-1000.dump"), "x").unwrap();
    std::fs::write(folder.join("notes.txt"), "mine").unwrap();
    let etc = app.root.join("etc/openvibes");
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::write(etc.join("backup.toml"), "folder = \"/srv/backup\"\n").unwrap();
    app.open_page(Page::Reset);
    assert!(
        screen(&app).contains("1 in /srv/backup"),
        "{}",
        screen(&app)
    );
    app.nav.row = 1;
    app.key(Key::Char(' '));
    assert!(screen(&app).contains("[x] Delete old backups"));
    assert!(screen(&app).contains("The backup made now always stays."));
    confirm_and_ask(&mut app);
    app.key(Key::Char('y'));
    let first = app.host.calls.borrow()[0].0.clone();
    assert!(first.ends_with("--reset --delete-old-backups"), "{first}");
}
