//! Accounts (#782), key by key against the mockup (accounts.py, approved.md 71).

use crate::tui::{
    app::{App, Key},
    nav::Screen,
    script_host::{SetupHost, body, screen, set_up, type_text},
};

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl lime@laptop";
const NAS: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGk3p2c3VtY2tzZXJ2ZXJrZXlleGFtcGxlb25seQ nas@nas01";

/// An appliance with lime (password and a key, signed in), anna (a key)
/// and nas (an upload account), on Accounts.
fn accounts(answers: Vec<Result<String, platform_host::HostError>>) -> App<SetupHost> {
    let mut app = set_up(answers);
    app.host.appliance.set(true);
    let put = |p: &str, text: &str| {
        let p = app.root.join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    put(
        "etc/passwd",
        "root:x:0:0::/root:/bin/bash\nlime:x:1000:1000::/home/lime:/bin/bash\n\
         anna:x:1001:1001::/home/anna:/bin/bash\nnas:x:979:980::/upload:/sbin/nologin\n",
    );
    put("etc/group", "wheel:x:10:lime,anna\nopenvibes-drop:x:980:\n");
    put("etc/shadow", "lime:$6$x:1::::::\nanna:!:1::::::\n");
    put(
        "home/lime/.ssh/authorized_keys",
        &format!("# added 2026-12-03\n{KEY}\n"),
    );
    put("home/anna/.ssh/authorized_keys", &format!("{KEY}\n"));
    put(
        "etc/openvibes/upload-keys/nas",
        &format!("# added 2026-12-10\n{NAS}\n"),
    );
    // Home › Accounts.
    for _ in 0..3 {
        app.key(Key::Down);
    }
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Accounts);
    app.maint.accounts.me = Some("lime".into());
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

/// Yes to the bar's question, then the sudo password.
fn yes(app: &mut App<SetupHost>) {
    app.key(Key::Left);
    app.key(Key::Enter);
    password(app);
}

fn password(app: &mut App<SetupHost>) {
    type_text(app, "pw");
    app.key(Key::Enter);
}

fn open(app: &mut App<SetupHost>, row: usize) {
    app.nav.row = row;
    app.key(Key::Enter);
}

#[test]
fn every_account_its_kind_and_keys() {
    let app = accounts(vec![]);
    let text = body(&app);
    for (name, value) in [
        ("anna", "administrator · 1 key"),
        ("lime", "administrator · password and 1 key"),
        ("nas", "upload · 1 key"),
        ("Add an account", "administrator or upload"),
    ] {
        let want = format!("{name:<16} {value}");
        assert!(text.contains(&want), "{want}: {text}");
    }
    assert!(text.contains("SSH sign-in"), "{text}");
    assert!(screen(&app).contains("· Accounts"));
}

#[test]
fn the_signed_in_account_shows_its_password_and_cannot_be_removed() {
    let mut app = accounts(vec![]);
    open(&mut app, 1);
    let text = screen(&app);
    for want in [
        "━━ lime · administrator".to_owned(),
        format!("{:<20} ed25519 · lime@laptop · added 3 Dec", "Key"),
        format!("{:<20} set · change it", "Password"),
        "Add a key".to_owned(),
        "You are signed in as lime: it cannot be removed here.".to_owned(),
        "Enter  Remove this key".to_owned(),
    ] {
        assert!(text.contains(&want), "{want}: {text}");
    }
    assert!(!text.contains("Remove the account"), "{text}");
    open(&mut app, 1);
    assert_eq!(app.nav.screen, Screen::LoginPassword);
}

#[test]
fn a_key_is_removed_after_asking_and_a_last_key_only_with_a_password() {
    let mut app = accounts(vec![]);
    open(&mut app, 0);
    // anna has no password: her one key stays.
    app.key(Key::Enter);
    assert!(screen(&app).contains("remove the account instead"));
    assert!(app.question.is_none());
    app.key(Key::Esc);
    open(&mut app, 1);
    app.key(Key::Enter);
    assert!(screen(&app).contains("Remove the key lime@laptop?"));
    assert_eq!(app.question.as_ref().map(|q| q.1), Some(false));
    yes(&mut app);
    assert_eq!(
        calls(&app),
        [format!("account-key --name lime --remove {KEY}")]
    );
    assert!(screen(&app).contains("The key lime@laptop is removed"));
}

#[test]
fn an_upload_account_says_where_to_upload_and_is_removed_after_asking() {
    let mut app = accounts(vec![]);
    open(&mut app, 2);
    let text = screen(&app);
    assert!(text.contains("━━ nas · upload"), "{text}");
    assert!(
        text.contains("SFTP only, into the upload folder: no shell, no reading, no listing."),
        "{text}"
    );
    assert!(
        text.contains("Upload with any SFTP client: nas @ platform.lab, port 22."),
        "{text}"
    );
    open(&mut app, 2);
    assert!(screen(&app).contains("Remove nas?"));
    yes(&mut app);
    assert_eq!(calls(&app), ["account-remove nas"]);
    // Done (the scripted helper changed nothing: do it here): back to the
    // list, read again.
    let passwd = app.root.join("etc/passwd");
    let text = std::fs::read_to_string(&passwd).unwrap();
    std::fs::write(
        &passwd,
        text.replace("nas:x:979:980::/upload:/sbin/nologin\n", ""),
    )
    .unwrap();
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Accounts);
}

/// Accounts › Add an account › KIND › NAME.
fn add(app: &mut App<SetupHost>, upload: bool, name: &str) {
    open(app, 3);
    assert!(screen(app).contains("signs in to this menu over SSH"));
    if upload {
        app.key(Key::Down);
    }
    app.key(Key::Enter);
    let text = screen(app);
    assert!(text.contains("No password: keys only."), "{text}");
    type_text(app, name);
    app.key(Key::Enter);
}

#[test]
fn an_administrator_is_added_with_a_pasted_key() {
    let mut app = accounts(vec![]);
    add(&mut app, false, "bo");
    let text = screen(&app);
    assert!(
        text.contains("━━ bo · first key") && text.contains("Generate a key pair"),
        "{text}"
    );
    app.key(Key::Enter);
    app.key(Key::Paste(NAS.into()));
    let text = screen(&app);
    assert!(
        text.contains("✓ ed25519 · nas@nas01") && text.contains("Enter  Add the account"),
        "{text}"
    );
    app.key(Key::Enter);
    password(&mut app);
    assert_eq!(
        calls(&app),
        [format!("account-add --kind admin --name bo --key {NAS}")]
    );
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Accounts);
    assert!(app.maint.accounts.adding.is_none());
}

#[test]
fn a_taken_or_bad_name_is_said_and_esc_leaves_with_nothing_made() {
    let mut app = accounts(vec![]);
    add(&mut app, false, "anna");
    assert!(screen(&app).contains("anna is already an account on this host"));
    // `?` and `_` are not name characters: typed, they do nothing.
    type_text(&mut app, "?_");
    assert_eq!(
        app.maint.accounts.adding.as_ref().map(|a| a.name.as_str()),
        Some("anna")
    );
    app.key(Key::Esc);
    assert_eq!(app.nav.screen, Screen::Accounts);
    assert!(app.maint.accounts.adding.is_none() && calls(&app).is_empty());
}

#[test]
fn a_generated_pair_shows_the_private_key_once_then_adds_the_public_key() {
    let mut app = accounts(vec![]);
    add(&mut app, true, "nas2");
    app.key(Key::Down);
    app.key(Key::Enter);
    let text = screen(&app);
    assert!(
        text.contains("-----BEGIN OPENSSH PRIVATE KEY-----"),
        "{text}"
    );
    assert!(
        text.contains("Shown once.") && text.contains("Enter  I have copied it"),
        "{text}"
    );
    assert!(calls(&app).is_empty(), "nothing made before it is copied");
    app.key(Key::Enter);
    password(&mut app);
    let call = &calls(&app)[0];
    assert!(
        call.starts_with("account-add --kind upload --name nas2 --key ssh-ed25519 "),
        "{call}"
    );
    assert!(call.ends_with(" nas2@platform.lab"), "{call}");
    assert!(
        app.maint
            .accounts
            .adding
            .as_ref()
            .is_some_and(|a| a.pair.is_none()),
        "gone from memory"
    );
    assert!(!screen(&app).contains("PRIVATE KEY"));
}

#[test]
fn a_key_is_added_to_an_account() {
    let mut app = accounts(vec![]);
    open(&mut app, 1);
    open(&mut app, 2);
    assert!(screen(&app).contains("· Accounts › lime › Add a key"));
    app.key(Key::Enter);
    app.key(Key::Paste(KEY.into()));
    assert!(screen(&app).contains("This key is already there"));
    app.key(Key::ClearLine);
    app.key(Key::Paste(NAS.into()));
    app.key(Key::Enter);
    password(&mut app);
    assert_eq!(
        calls(&app),
        [format!("account-key --name lime --add {NAS}")]
    );
}
