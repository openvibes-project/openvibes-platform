//! Maintenance › Console sign-in, key by key (maint2b.py #24-25).

use platform_host::HostError;

use crate::tui::{
    app::{App, Key},
    maint::Page,
    nav::Screen,
    script_host::{SetupHost, screen, set_up, type_text},
};

const PASSWORD: &str = "Tz4m-W8qH-n2cR-7kLp";

fn page(answers: Vec<Result<String, HostError>>) -> App<SetupHost> {
    let mut app = set_up(answers);
    app.nav.go(Screen::Maintenance);
    app.open_page(Page::SignIn);
    app
}

/// Enter, Yes, the password: the reset has run.
fn reset(app: &mut App<SetupHost>) {
    app.key(Key::Enter);
    app.key(Key::Enter);
    type_text(app, "pw");
    app.key(Key::Enter);
}

fn ok() -> Vec<Result<String, HostError>> {
    vec![Ok(format!("done\t{PASSWORD}\n"))]
}

#[test]
fn the_page_offers_the_reset() {
    let text = screen(&page(vec![]));
    for want in [
        "Enter  Reset the admin password",
        "For when nobody can sign in to the console any more.",
        "Reset the admin password",
        "a new password, shown once",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
}

#[test]
fn enter_asks_the_question() {
    let mut app = page(vec![]);
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(text.contains("Reset the admin password?"), "{text}");
    assert!(text.contains("old one stops"), "{text}");
    assert!(text.contains("[ Yes ]  No "), "Yes is chosen: {text}");
    assert_eq!(app.question.as_ref().map(|q| q.1), Some(true));
}

#[test]
fn yes_and_password_show_the_new_password_once() {
    let mut app = page(ok());
    reset(&mut app);
    let text = screen(&app);
    for want in [
        "Sign in as",
        "admin",
        PASSWORD,
        "shown only now",
        "You are asked to change it at the next sign-in.",
        "Done",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
    assert!(!text.contains("Move"), "no ⭡⭣ while it shows: {text}");
    assert_eq!(app.host.calls.borrow()[0].0, "admin-reset");
}

#[test]
fn the_password_is_gone_after_leaving() {
    let mut app = page(ok());
    reset(&mut app);
    app.key(Key::Enter);
    assert!(app.maint.signin.is_none());
    assert_eq!(app.nav.screen, Screen::Maintenance);
    app.open_page(Page::SignIn);
    let text = screen(&app);
    assert!(!text.contains(PASSWORD), "{text}");
    assert!(text.contains("a new password, shown once"), "{text}");
    // Esc leaves too.
    let mut app = page(ok());
    reset(&mut app);
    app.key(Key::Esc);
    assert!(app.maint.signin.is_none());
    app.open_page(Page::SignIn);
    assert!(!screen(&app).contains(PASSWORD));
}

#[test]
fn help_and_back_keep_the_password() {
    let mut app = page(ok());
    reset(&mut app);
    app.key(Key::Char('?'));
    app.key(Key::Esc);
    assert_eq!(app.nav.screen, Screen::Maint(Page::SignIn));
    assert!(screen(&app).contains(PASSWORD));
}

#[test]
fn a_password_that_arrived_while_away_is_shown_on_reopening() {
    let mut app = page(ok());
    reset(&mut app);
    // The run ended while the page was off screen (no key clears it).
    app.nav.pop();
    app.open_page(Page::SignIn);
    assert!(screen(&app).contains(PASSWORD));
}

#[test]
fn a_failed_reset_shows_no_password() {
    let mut app = page(vec![Err(HostError::Failed(
        "no local user named admin".into(),
    ))]);
    reset(&mut app);
    let text = screen(&app);
    assert!(text.contains("✗ no local user named admin"), "{text}");
    assert!(!text.contains("Sign in as"), "{text}");
    assert!(text.contains("Try again"), "{text}");
}

#[test]
fn the_helpers_failed_line_shows_its_reason_whole() {
    let mut app = page(vec![Ok(
        "failed\tDatabase schema 12 is newer than this platform. Repair first.\n".into(),
    )]);
    reset(&mut app);
    let text = screen(&app);
    assert!(
        text.contains("✗ Database schema 12 is newer than this platform. Repair first."),
        "{text}"
    );
    assert!(text.contains("Try again"), "{text}");
}

#[test]
fn an_empty_done_is_a_failure() {
    let mut app = page(vec![Ok("done\t\n".into())]);
    reset(&mut app);
    let text = screen(&app);
    assert!(!text.contains("Sign in as"), "{text}");
    assert!(text.contains("Try again"), "{text}");
    // Enter tries again rather than going back.
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Maint(Page::SignIn));
}

#[test]
fn the_menu_lists_console_sign_in_after_database() {
    let names = crate::tui::maint::names();
    let at = names.iter().position(|n| *n == "Database").unwrap();
    assert_eq!(names[at + 1], "Console sign-in");
}

fn with_sso(state: &str, answers: Vec<Result<String, HostError>>) -> App<SetupHost> {
    let mut app = set_up(answers);
    *app.host.sso.borrow_mut() = Some(state.into());
    app.nav.go(Screen::Maintenance);
    app.open_page(Page::SignIn);
    app
}

#[test]
fn the_page_says_whether_single_sign_on_is_on() {
    for (state, want) in [
        ("on", "on · through the identity provider"),
        ("off", "Single sign-on"),
        ("not set up", "not set up"),
    ] {
        let text = screen(&with_sso(state, vec![]));
        assert!(text.contains(want), "{state}: {text}");
    }
    assert!(screen(&page(vec![])).contains("cannot be read"));
}

#[test]
fn the_second_row_turns_it_off_after_a_question() {
    let mut app = with_sso("on", vec![Ok("done\toff\n".into())]);
    app.key(Key::Down);
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(text.contains("Turn single sign-on off?"), "{text}");
    assert!(text.contains("passwords only"), "{text}");
    app.key(Key::Enter);
    type_text(&mut app, "pw");
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(
        text.contains("Single sign-on is off. People sign in with their passwords."),
        "{text}"
    );
    assert_eq!(app.host.calls.borrow()[0].0, "sso-off");
    // Enter again clears the result and stays on the page
    *app.host.sso.borrow_mut() = Some("off".into());
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Maint(Page::SignIn));
    assert!(!screen(&app).contains("identity provider"));
}

#[test]
fn nothing_is_asked_when_it_is_not_on() {
    let mut app = with_sso("off", vec![]);
    app.key(Key::Down);
    app.key(Key::Enter);
    assert!(app.question.is_none());
    assert!(app.host.calls.borrow().is_empty());
}

#[test]
fn a_failed_turn_off_says_so_and_can_be_tried_again() {
    let mut app = with_sso("on", vec![Ok("failed\tDatabase is down.\n".into())]);
    app.key(Key::Down);
    app.key(Key::Enter);
    app.key(Key::Enter);
    type_text(&mut app, "pw");
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(text.contains("✗ Database is down."), "{text}");
    assert!(text.contains("Try again"), "{text}");
}

/// Single sign-on on, password sign-in off, the admin with an app (#691).
fn locked_out(answers: Vec<Result<String, HostError>>) -> App<SetupHost> {
    let mut app = set_up(answers);
    *app.host.sso.borrow_mut() = Some("on".into());
    *app.host.passwords.borrow_mut() = Some("off".into());
    *app.host.two_step.borrow_mut() = Some("app".into());
    app.nav.go(Screen::Maintenance);
    app.open_page(Page::SignIn);
    app
}

#[test]
fn password_sign_in_off_says_the_admin_cannot_use_its_password() {
    let mut app = locked_out(vec![]);
    let text = screen(&app);
    for want in [
        "Password sign-in",
        "off · single sign-on only",
        "Two-step sign-in",
        "the admin: app",
    ] {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
    app.key(Key::Down);
    app.key(Key::Down);
    let text = screen(&app);
    assert!(text.contains("Enter  Turn password sign-in on"), "{text}");
    assert!(
        text.contains("Single sign-on only: the local admin cannot sign in with its password."),
        "{text}"
    );
}

#[test]
fn password_sign_in_turns_on_after_a_question_that_starts_on_yes() {
    let mut app = locked_out(vec![Ok("done\ton\n".into())]);
    app.key(Key::Down);
    app.key(Key::Down);
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(text.contains("Turn password sign-in on again?"), "{text}");
    assert!(
        matches!(&app.question, Some((crate::tui::app::Question::Maint { detail, .. }, _))
            if detail == "the local admin can sign in")
    );
    assert_eq!(app.question.as_ref().map(|q| q.1), Some(true));
    app.key(Key::Enter);
    type_text(&mut app, "pw");
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(
        text.contains("✓ Password sign-in is on. Sign in as admin, then fix single sign-on."),
        "{text}"
    );
    assert!(text.contains("on · usernames and passwords too"), "{text}");
    assert_eq!(app.host.calls.borrow()[0].0, "passwords-on");
    // The next key reads the page again.
    *app.host.passwords.borrow_mut() = Some("on".into());
    app.key(Key::Up);
    assert!(app.run.is_none());
    assert_eq!(app.maint.passwords.as_deref(), Some("on"));
}

#[test]
fn nothing_is_asked_when_password_sign_in_is_on() {
    let mut app = locked_out(vec![]);
    *app.host.passwords.borrow_mut() = Some("on".into());
    app.open_page(Page::SignIn);
    app.key(Key::Down);
    app.key(Key::Down);
    app.key(Key::Enter);
    assert!(app.question.is_none());
}

#[test]
fn the_admins_two_step_resets_after_a_question_that_starts_on_no() {
    let mut app = locked_out(vec![Ok("done\treset\n".into())]);
    for _ in 0..3 {
        app.key(Key::Down);
    }
    let text = screen(&app);
    assert!(
        text.contains("The admin sets a new one up at the next sign-in when it is required."),
        "{text}"
    );
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(
        text.contains("Reset the admin's two-step sign-in?"),
        "{text}"
    );
    assert_eq!(app.question.as_ref().map(|q| q.1), Some(false));
    app.key(Key::Left);
    app.key(Key::Enter);
    type_text(&mut app, "pw");
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(
        text.contains("✓ The admin's two-step sign-in is reset."),
        "{text}"
    );
    assert!(text.contains("the admin: not set up"), "{text}");
    assert_eq!(app.host.calls.borrow()[0].0, "two-step-reset");
}

#[test]
fn a_failed_change_says_why_and_enter_tries_again() {
    let mut app = locked_out(vec![
        Ok("failed\tDatabase is down.\n".into()),
        Ok("done\ton\n".into()),
    ]);
    app.key(Key::Down);
    app.key(Key::Down);
    app.key(Key::Enter);
    app.key(Key::Enter);
    type_text(&mut app, "pw");
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(text.contains("✗ Database is down."), "{text}");
    assert!(text.contains("Try again"), "{text}");
}
