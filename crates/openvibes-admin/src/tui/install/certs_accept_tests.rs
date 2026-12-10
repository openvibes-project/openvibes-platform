//! Your own CA on Replace: a refused `ca-accept` forgets the certificates
//! added (the rows never claim "✓ added" for certificates the helper did
//! not keep). Replace forgets them too each time it opens.

use platform_host::HostError;

use super::{
    Which,
    certs_tests::{paste, pki, requested},
    steps_tests::answer,
};
use crate::tui::{
    app::Key,
    maint::Page,
    nav::Screen,
    script_host::{screen, type_text},
};

#[test]
fn a_refused_accept_says_why_and_next_stays_disabled() {
    let pki = pki();
    let mut app = requested(&pki);
    paste(&mut app, Which::Signed, &pki.cert);
    app.key(Key::Enter);
    answer(
        &app,
        Err(HostError::Failed(
            "openvibes-admin helper: There is no request here: make one first.".into(),
        )),
    );
    paste(&mut app, Which::Root, &pki.root);
    app.key(Key::Enter);
    type_text(&mut app, "pw");
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(text.contains("There is no request here"), "{text}");
    assert!(app.install.signed.is_none());
    // Both rows can be added again: neither claims what was refused.
    assert!(!text.contains("✓ added"), "{text}");
    assert!(app.install.cert.is_none() && app.install.root_pem.is_none());
    assert!(app.install.root_added.is_none());
    app.nav.row = 3;
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Maint(Page::Replace));
}
