//! The appliance's Home, Appliance and Power pages, key by key (menus.py,
//! approved.md 70; system.py).

use platform_host::HostError;

use super::{
    app::{App, Key},
    nav::Screen,
    script_host::{SetupHost, body, screen, set_up, type_text},
};

fn appliance(answers: Vec<Result<String, HostError>>) -> App<SetupHost> {
    let app = set_up(answers);
    app.host.appliance.set(true);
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

fn password(app: &mut App<SetupHost>) {
    type_text(app, "pw");
    app.key(Key::Enter);
}

#[test]
fn a_normal_host_has_no_appliance_entries_and_still_quits() {
    let app = set_up(vec![]);
    let text = body(&app);
    assert!(
        text.contains("Quit") && text.contains("OpenVIBES"),
        "{text}"
    );
    for gone in ["Appliance", "Accounts", "Power", "Log out"] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
}

#[test]
fn the_appliance_home_has_one_kind_of_thing_per_entry_and_ends_in_log_out() {
    let mut app = appliance(vec![]);
    let text = body(&app);
    for want in [
        "Status",
        "OpenVIBES",
        "Appliance",
        "Accounts",
        "Shell",
        "Power",
        "Log out",
    ] {
        assert!(text.contains(want), "{want}: {text}");
    }
    for _ in 0..6 {
        app.key(Key::Down);
    }
    assert!(screen(&app).contains("Enter  Log out"));
    app.key(Key::Enter);
    assert!(app.quit);
}

/// Home › Power, from the top.
fn power(app: &mut App<SetupHost>) {
    for _ in 0..5 {
        app.key(Key::Down);
    }
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Power);
}

#[test]
fn appliance_holds_settings_only() {
    let mut app = appliance(vec![]);
    app.key(Key::Down);
    app.key(Key::Down);
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::System);
    let text = screen(&app);
    assert!(text.contains("platform.lab · Appliance"), "{text}");
    assert!(
        text.contains("Updates") && text.contains("Operating system"),
        "{text}"
    );
    for gone in [
        "Restart",
        "Shut down",
        "SSH",
        "Offline updates",
        "Login password",
        "OS access",
    ] {
        assert!(!text.contains(gone), "{gone}: {text}");
    }
    // Operating system opens there, under Appliance.
    app.key(Key::Down);
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Maint(crate::tui::maint::Page::Os));
    assert!(screen(&app).contains("· Appliance › Operating system"));
    app.key(Key::Esc);
    app.key(Key::Esc);
    assert_eq!(app.nav.screen, Screen::Home);
}

#[test]
fn openvibes_has_no_operating_system_on_the_appliance() {
    let mut app = appliance(vec![]);
    app.key(Key::Down);
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(
        text.contains("━━ OpenVIBES") && !text.contains("Operating system"),
        "{text}"
    );
}

#[test]
fn restart_asks_on_no_then_runs_the_verb() {
    let mut app = appliance(vec![Ok("done\trestarting\n".into())]);
    power(&mut app);
    let text = screen(&app);
    assert!(
        text.contains("Restart") && text.contains("Shut down"),
        "{text}"
    );
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(text.contains("Restart the appliance?"), "{text}");
    assert_eq!(app.question.as_ref().map(|q| q.1), Some(false));
    app.key(Key::Left);
    app.key(Key::Enter);
    password(&mut app);
    assert_eq!(calls(&app), ["os-restart"]);
}

#[test]
fn shut_down_asks_and_declining_runs_nothing() {
    let mut app = appliance(vec![]);
    power(&mut app);
    app.key(Key::Down);
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(text.contains("Shut the appliance down?"), "{text}");
    app.key(Key::Enter);
    assert!(calls(&app).is_empty());
}

#[test]
fn a_failed_shut_down_says_why_and_can_be_tried_again() {
    let mut app = appliance(vec![
        Err(HostError::Failed(
            "An update is running; restart when it is done".into(),
        )),
        Ok("done\tshutting down\n".into()),
    ]);
    power(&mut app);
    app.key(Key::Down);
    app.key(Key::Enter);
    app.key(Key::Left);
    app.key(Key::Enter);
    password(&mut app);
    let text = screen(&app);
    assert!(text.contains("An update is running"), "{text}");
    assert!(text.contains("Enter  Try again"), "{text}");
    app.key(Key::Enter);
    password(&mut app);
    assert_eq!(calls(&app), ["os-power-off", "os-power-off"]);
}

#[test]
fn a_failed_restart_does_not_hide_the_entries_when_the_page_is_opened_again() {
    let mut app = appliance(vec![Err(HostError::Failed(
        "An update is running; restart when it is done".into(),
    ))]);
    power(&mut app);
    app.key(Key::Enter);
    app.key(Key::Left);
    app.key(Key::Enter);
    password(&mut app);
    assert!(screen(&app).contains("An update is running"));
    app.key(Key::Esc);
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(
        text.contains("Restart") && text.contains("Shut down"),
        "{text}"
    );
    assert!(!text.contains("An update is running"), "{text}");
    app.key(Key::Down);
    app.key(Key::Enter);
    assert!(screen(&app).contains("Shut the appliance down?"));
}

#[test]
fn a_failed_shut_down_does_not_show_on_the_operating_system_page() {
    let mut app = appliance(vec![Err(HostError::Failed("no".into()))]);
    power(&mut app);
    app.key(Key::Down);
    app.key(Key::Enter);
    app.key(Key::Left);
    app.key(Key::Enter);
    password(&mut app);
    app.key(Key::Esc);
    app.nav.go(Screen::System);
    app.open_page(crate::tui::maint::Page::Os);
    let text = screen(&app);
    assert!(
        !text.contains("The shutdown failed") && !text.contains("Try again"),
        "{text}"
    );
}
