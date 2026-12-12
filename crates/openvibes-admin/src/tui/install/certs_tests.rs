//! Your own CA's screens (ca2.py), reached from Maintenance › Certificates
//! › Replace since the install asks nothing about the CA (Decision #743):
//! the request made, and the two certificates added by paste, typed lines
//! or a file, checked at once.

use platform_host::HostError;

use super::{
    Stage, Which,
    steps_tests::{answer, calls},
};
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

/// The Replace page, where these screens are: your own CA's rows.
const PAGE: Screen = Screen::Maint(Page::Replace);

/// A request, the root that signs it, and its answer.
pub(super) struct Pki {
    pub(super) csr: String,
    pub(super) root: String,
    pub(super) cert: String,
}

pub(super) fn pki() -> Pki {
    let now = chrono::Utc::now();
    let (csr, _key) = platform_pki::intermediate_request().unwrap();
    let root = platform_pki::generate_root(now).unwrap();
    let cert = platform_pki::sign_intermediate(&root, &csr, now).unwrap();
    Pki {
        csr,
        root: root.cert_pem,
        cert,
    }
}

/// A host on your own CA (`root` kept), in `home`: Replace, the password,
/// and the request made (`answer`).
fn replace_in(home: &str, root: &str, answer: Result<String, HostError>) -> App<SetupHost> {
    let mut app = app_with(pems(10));
    app.host.plan = plan_text().replace("quick", "careful");
    put(&app, "/etc/openvibes/pki/root.crt", root);
    app.install.home = Some(home.into());
    self::answer(&app, answer);
    app.open_page(Page::Certificates);
    app.key(Key::Down);
    app.key(Key::Enter);
    type_text(&mut app, "pw");
    app.key(Key::Enter);
    app
}

/// Replace with your own CA: the request made (its copy beside another
/// file the helper found), and the kept CA certificate to add again (Esc
/// on it), so both are added before the helper gets them.
pub(super) fn requested(pki: &Pki) -> App<SetupHost> {
    let copy = "copy\t/home/u/openvibes-intermediate-2.csr";
    let mut app = replace_in(
        "/home/u",
        &pki.root,
        Ok(format!("request\n{copy}\n{}", pki.csr)),
    );
    assert_eq!(app.nav.screen, PAGE);
    app.nav.row = 2;
    app.key(Key::Enter);
    app.key(Key::Esc);
    assert!(screen(&app).contains("not added yet"), "{}", screen(&app));
    app.nav.row = 0;
    app
}

/// From the request rows: open `which`, Paste it, and paste `text`.
pub(super) fn paste(app: &mut App<SetupHost>, which: Which, text: &str) {
    app.nav.row = if which == Which::Signed { 1 } else { 2 };
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Install(Stage::Add(which)));
    app.key(Key::Enter);
    app.key(Key::Paste(text.to_owned()));
}

#[test]
fn a_refused_request_shows_only_its_sentence() {
    let app = replace_in(
        "/home/u",
        &pki().root,
        Err(HostError::Failed(
            "openvibes-admin helper: That file already exists: /home/u/x.csr. Choose another name."
                .into(),
        )),
    );
    let text = screen(&app);
    assert!(text.contains("That file already exists"), "{text}");
    assert!(!text.contains("helper"), "{text}");
    assert!(app.install.request.is_none());
}

#[test]
fn request_screen_shows_pem_and_saved_path() {
    let pki = pki();
    let mut app = requested(&pki);
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Install(Stage::Request));
    let text = screen(&app);
    for row in [
        "The signing request",
        "Also saved as ~/openvibes-intermediate-2.csr",
        "-----BEGIN CERTIFICATE REQUEST-----",
        "-----END CERTIFICATE REQUEST-----",
        "Scroll",
    ] {
        assert!(text.contains(row), "{row}\n{text}");
    }
    app.key(Key::Esc);
    assert_eq!(app.nav.screen, PAGE);
}

#[test]
fn paste_checked_at_once_then_use_it() {
    let pki = pki();
    let mut app = requested(&pki);
    app.nav.row = 1;
    app.key(Key::Enter);
    let text = screen(&app);
    for row in [
        "Add the signed certificate",
        "Paste it",
        "paste the PEM text into this terminal",
        "From the upload folder",
        "a .pem file, uploaded over SFTP",
        "Enter  Paste it",
    ] {
        assert!(text.contains(row), "{row}\n{text}");
    }
    app.key(Key::Enter);
    app.key(Key::Paste(pki.cert.clone()));
    let until = platform_pki::check_signed_request(&pki.csr, &pki.cert, chrono::Utc::now())
        .unwrap()
        .not_after;
    let text = screen(&app);
    for row in [
        "Paste the signed certificate",
        "Paste the whole block, BEGIN to END lines included.",
        "-----BEGIN CERTIFICATE-----",
        "-----END CERTIFICATE-----",
        "✓ Intermediate for limebox.lan · signed by OpenVIBES Root CA",
        &format!("✓ Matches the request · valid until {until}"),
        "Enter  Use it",
        "Esc  Cancel",
    ] {
        assert!(text.contains(row), "{row}\n{text}");
    }
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, PAGE);
    assert!(app.install.cert.is_some());
    // One certificate: nothing is sent yet.
    assert_eq!(calls(&app).len(), 1);
}

#[test]
fn paste_of_chain_says_two_certificates() {
    let pki = pki();
    let mut app = requested(&pki);
    paste(
        &mut app,
        Which::Signed,
        &format!("{}{}", pki.cert, pki.root),
    );
    let text = screen(&app);
    assert!(
        text.contains("That is 2 certificates: paste only the one signed for"),
        "{text}"
    );
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Install(Stage::Add(Which::Signed)));
    assert!(app.install.cert.is_none());
}

#[test]
fn paste_wrong_request_and_wrong_root_say_why() {
    let pki = pki();
    let other = self::pki();
    let mut app = requested(&pki);
    paste(&mut app, Which::Signed, &other.cert);
    let text = screen(&app);
    assert!(
        text.contains("This certificate was signed for a different request"),
        "{text}"
    );
    app.key(Key::Enter);
    assert!(app.install.cert.is_none());
    app.key(Key::Esc);
    app.key(Key::Esc);
    paste(&mut app, Which::Signed, &pki.cert);
    app.key(Key::Enter);
    paste(&mut app, Which::Root, &other.root);
    // Another root of the same name did not sign it.
    let missing = "Signed by OpenVIBES Root CA, missing here: paste it below this one.";
    let text = screen(&app);
    assert!(text.contains(missing), "{text}");
    app.key(Key::Enter);
    assert!(app.install.root_added.is_none());
    app.key(Key::Esc);
    app.key(Key::Enter);
    app.key(Key::Paste(pki.cert.clone()));
    assert!(screen(&app).contains(missing), "{}", screen(&app));
}

#[test]
fn typed_lines_without_bracketed_paste_end_at_end_line() {
    let pki = pki();
    let mut app = requested(&pki);
    paste(&mut app, Which::Signed, "");
    let lines: Vec<&str> = pki.cert.lines().collect();
    for line in &lines {
        type_text(&mut app, line);
        assert_eq!(app.nav.screen, Screen::Install(Stage::Add(Which::Signed)));
        app.key(Key::Enter);
    }
    // The last Enter came after the END line: Use it.
    assert_eq!(app.nav.screen, PAGE);
    assert_eq!(
        app.install.cert.as_ref().map(|c| c.0.trim()),
        Some(pki.cert.trim())
    );
}

#[test]
fn file_pick_lists_files_and_reads_one() {
    let pki = pki();
    let mut app = replace_in("/", &pki.root, Ok(format!("request\n{}", pki.csr)));
    // Only the upload folder (#781): its certificate and key files, no
    // folders, no `..`, no other file.
    let up = crate::tui::script_host::uploads(&app);
    std::fs::create_dir_all(up.join("sub")).unwrap();
    std::fs::write(up.join("signed.crt"), &pki.cert).unwrap();
    std::fs::write(
        up.join("big.crt"),
        format!("{}{}", pki.cert, "x".repeat(100 * 1024)),
    )
    .unwrap();
    std::fs::write(up.join("openvibes-appliance-update-0.3.3.tar"), "tar").unwrap();
    app.nav.row = 1;
    app.key(Key::Enter);
    app.key(Key::Down);
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(text.contains("Choose an uploaded file"), "{text}");
    assert!(
        text.contains("Deleted from the folder once used."),
        "{text}"
    );
    let rows: Vec<String> = app
        .install
        .pick
        .as_ref()
        .unwrap()
        .rows()
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    let mut sorted = rows.clone();
    sorted.sort();
    assert_eq!(sorted, ["big.crt", "signed.crt"], "{text}");
    assert!(text.contains("101 KB · uploaded "), "{text}");
    let at = |app: &App<SetupHost>, name: &str| {
        app.install
            .pick
            .as_ref()
            .unwrap()
            .rows()
            .iter()
            .position(|(n, _)| n == name)
            .unwrap()
    };
    // At most 64 KiB is read; the file is gone once picked.
    app.nav.row = at(&app, "big.crt");
    app.key(Key::Enter);
    assert_eq!(app.install.paste.as_ref().unwrap().len(), 64 * 1024);
    assert!(!up.join("big.crt").exists());
    app.key(Key::Esc);
    app.key(Key::Down);
    app.key(Key::Enter);
    app.nav.row = at(&app, "signed.crt");
    app.key(Key::Enter);
    assert!(!up.join("signed.crt").exists());
    assert!(up.join("openvibes-appliance-update-0.3.3.tar").exists());
    assert!(screen(&app).contains("✓ Matches the request"));
    app.key(Key::Enter);
    assert!(app.install.cert.is_some());
}

/// An empty upload folder says how to put a file there: with the drop off,
/// where to turn it on; with it on, where to upload, and `r` looks again.
#[test]
fn an_empty_upload_folder_says_how_to_upload() {
    let pki = pki();
    let mut app = replace_in("/", &pki.root, Ok(format!("request\n{}", pki.csr)));
    app.nav.row = 1;
    app.key(Key::Enter);
    app.key(Key::Down);
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(text.contains("No files uploaded yet."), "{text}");
    assert!(
        text.contains("turn on Appliance settings › Offline updates."),
        "{text}"
    );
    app.key(Key::Esc);
    put(&app, "/etc/ssh/sshd_config.d/20-openvibes-drop.conf", "");
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(
        text.contains("Upload over SFTP: openvibes-drop @ "),
        "{text}"
    );
    assert!(text.contains("r  Look again"), "{text}");
    std::fs::write(
        crate::tui::script_host::uploads(&app).join("signed.crt"),
        &pki.cert,
    )
    .unwrap();
    app.key(Key::Char('r'));
    assert!(screen(&app).contains("signed.crt"));
}

#[test]
fn both_added_calls_ca_accept() {
    let pki = pki();
    let mut app = requested(&pki);
    paste(&mut app, Which::Signed, &pki.cert);
    app.key(Key::Enter);
    answer(&app, Ok(format!("signed\tOpenVIBES Root CA\n{}", pki.csr)));
    paste(&mut app, Which::Root, &pki.root);
    assert!(screen(&app).contains("✓ OpenVIBES Root CA"));
    app.key(Key::Enter);
    // Both added: the helper checks and keeps them, with the password.
    type_text(&mut app, "pw");
    app.key(Key::Enter);
    let calls = calls(&app);
    assert!(calls[1].starts_with("ca-accept --cert "), "{calls:?}");
    assert_eq!(app.install.signed.as_deref(), Some("OpenVIBES Root CA"));
    let text = screen(&app);
    assert!(
        text.contains("✓ added · signed by OpenVIBES Root CA"),
        "{text}"
    );
    assert!(text.contains("✓ added · OpenVIBES Root CA"), "{text}");
}
