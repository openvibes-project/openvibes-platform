//! Import from your PKI's screens (certs4b.py), reached from Maintenance ›
//! Certificates › Replace since the install asks nothing about the CA
//! (Decision #743): the certificate chain and its key pasted and checked
//! at once. Sending them is in `maint/replace_import_tests.rs`.

use super::{Stage, Which, steps_tests::calls};
use crate::tui::{
    app::{App, Key},
    maint::{
        Page,
        certs_page_tests::put,
        certs_tests::{app_with, pems, plan_text},
    },
    nav::Screen,
    script_host::{SetupHost, screen, type_text},
};

/// The Replace page, where these screens are: Certificate, Key, Replace.
pub(super) const PAGE: Screen = Screen::Maint(Page::Replace);

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../../../../platform-pki/tests/fixtures/", $name))
    };
}
pub(super) const ROOT: &str = fixture!("root.crt");
pub(super) const ISSUING: &str = fixture!("issuing.crt");
pub(super) const OURS: &str = fixture!("ours-ec.crt");
pub(super) const OURS_KEY: &str = fixture!("ours-ec.pkcs8.pem");
const LOCKED_KEY: &str = fixture!("ours-ec.enc.pem");
const OTHER_KEY: &str = fixture!("ours-rsa.key");
const OLD: &str = fixture!("ours-rsa.crt");
pub(super) const PASSWORD: &str = "correct horse";

pub(super) fn chain() -> String {
    format!("{OURS}{ISSUING}{ROOT}")
}

/// A host that imported `OLD` from your PKI, on Replace.
pub(super) fn import() -> App<SetupHost> {
    let leaf = pems(10).remove(0);
    let mut app = app_with(vec![
        leaf,
        ("/etc/openvibes/pki/intermediate.crt", OLD.into()),
    ]);
    app.host.plan = plan_text().replace("quick", "import");
    put(&app, "/etc/openvibes/pki/root.crt", ROOT);
    put(&app, "/etc/openvibes/pki/chain.crt", ISSUING);
    app.install.home = Some("/home/u".into());
    app.open_page(Page::Certificates);
    app.key(Key::Down);
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, PAGE);
    app
}

/// From the Replace page: open `which`'s row, Paste it, and paste `text`.
pub(super) fn paste(app: &mut App<SetupHost>, which: Which, text: &str) {
    app.nav.row = if which == Which::Cert { 0 } else { 1 };
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Install(Stage::Add(which)));
    app.key(Key::Enter);
    app.key(Key::Paste(text.to_owned()));
}

/// Import chosen, the chain pasted and used.
pub(super) fn with_chain() -> App<SetupHost> {
    let mut app = import();
    paste(&mut app, Which::Cert, &chain());
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, PAGE);
    app
}

pub(super) const IMPORTED: &str =
    "imported\tLime Lab OpenVIBES CA\tLime Lab Issuing CA › Lime Lab Root CA\t2046-01-01\n";

#[test]
fn pasting_the_chain_fills_the_certificate_row() {
    let mut app = import();
    paste(&mut app, Which::Cert, &chain());
    let text = screen(&app);
    for line in [
        "Paste the certificate",
        "Our intermediate first, then each CA above it, ending with the root.",
        "✓ Lime Lab OpenVIBES CA · may sign certificates · valid until 2046-01-01",
        "✓ Chain: Lime Lab Issuing CA › Lime Lab Root CA (root, also added)",
        "Enter  Use it",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, PAGE);
    let text = screen(&app);
    assert!(text.contains("✓ added · Lime Lab OpenVIBES CA"), "{text}");
    assert!(calls(&app).is_empty(), "nothing is sent before Replace");
}

#[test]
fn a_gap_shows_the_missing_ca_and_use_it_does_nothing() {
    let mut app = import();
    // The root without the CA between: P1, the root must be there too.
    paste(&mut app, Which::Cert, &format!("{OURS}{ROOT}"));
    let text = screen(&app);
    assert!(
        text.contains("✓ Lime Lab OpenVIBES CA · may sign certificates · valid until 2046-01-01"),
        "{text}"
    );
    assert!(
        text.contains("✗ Signed by Lime Lab Issuing CA, missing here: paste it below this one."),
        "{text}"
    );
    assert!(!text.contains("Use it"), "{text}");
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Install(Stage::Add(Which::Cert)));
    assert!(app.install.imported.is_none());
    // No root at all: the same line for the root.
    app.key(Key::ClearLine);
    app.key(Key::Paste(format!("{OURS}{ISSUING}")));
    assert!(
        screen(&app).contains("✗ Signed by Lime Lab Root CA, missing here"),
        "{}",
        screen(&app)
    );
}

#[test]
fn a_locked_key_asks_its_password_in_the_bar() {
    let mut app = with_chain();
    paste(&mut app, Which::Key, LOCKED_KEY);
    let text = screen(&app);
    for line in [
        "Replace › Private key",
        "Paste the private key",
        "It stays on this host, readable by root only.",
        "Its password:",
        "Enter  Unlock",
        "✓ A private key, locked with a password",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
    type_text(&mut app, "wrong");
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(text.contains("Wrong password."), "{text}");
    assert!(text.contains("Its password:"), "still asked\n{text}");
    app.key(Key::ClearLine);
    type_text(&mut app, PASSWORD);
    assert!(!screen(&app).contains(PASSWORD));
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(
        text.contains("✓ An EC P-256 key, locked with a password"),
        "{text}"
    );
    assert!(text.contains("Enter  Use it"), "{text}");
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, PAGE);
    assert!(
        screen(&app).contains("✓ added · matches the certificate"),
        "{}",
        screen(&app)
    );
}

/// Esc in the bar forgets the password and the key's text.
#[test]
fn esc_in_the_bar_forgets_the_locked_key() {
    let mut app = with_chain();
    paste(&mut app, Which::Key, LOCKED_KEY);
    type_text(&mut app, "corr");
    app.key(Key::Esc);
    assert!(app.install.secret.is_none());
    assert!(app.install.locked.is_none());
    assert!(app.install.paste.is_none());
    assert_eq!(app.nav.screen, Screen::Install(Stage::Add(Which::Key)));
}

#[test]
fn a_wrong_key_is_red() {
    let mut app = with_chain();
    paste(&mut app, Which::Key, OTHER_KEY);
    let text = screen(&app);
    assert!(
        text.contains("✗ Not the key of Lime Lab OpenVIBES CA: paste the key it was made with."),
        "{text}"
    );
    assert!(!text.contains("Use it"), "{text}");
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Install(Stage::Add(Which::Key)));
    assert!(app.install.imported.as_ref().unwrap().key.is_none());
}

#[test]
fn the_key_is_checked_again_only_when_something_changes() {
    let mut app = with_chain();
    paste(&mut app, Which::Key, OURS_KEY);
    let text = app.install.paste.clone().unwrap();
    assert!(screen(&app).contains("An EC P-256 key"));
    // Another draw takes the last check: a stand-in shows it is not redone.
    let seen = app.install.seen(Which::Key, &text);
    *app.install.checked.borrow_mut() = Some((seen, Some(Ok(vec!["kept".into()]))));
    assert!(screen(&app).contains("kept"), "{}", screen(&app));
    // Another text, or another chain, is checked again.
    assert!(matches!(
        app.install.check(Which::Key, OTHER_KEY),
        Some(Err(_))
    ));
    assert_ne!(app.install.seen(Which::Cert, &text), seen);
}
