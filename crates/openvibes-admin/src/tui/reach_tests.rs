//! The host name's DNS check, screen by screen (dnsname.py).

use std::time::Instant;

use super::{Found, Seen, judge};
use crate::tui::{
    app::{App, Key},
    install::{Stage, steps},
    maint::{Page, certs_tests},
    nav::Screen,
    script_host::{SetupHost, fresh_app, screen, type_text},
};

const IP: &str = "192.168.1.50";

fn list(addresses: &[&str]) -> Vec<String> {
    addresses.iter().map(|a| (*a).to_owned()).collect()
}

fn with_dns(mut app: App<SetupHost>, dns: Option<&[&str]>) -> App<SetupHost> {
    app.host.addresses = list(&["fd00::5", IP]);
    *app.host.dns.borrow_mut() = dns.map(list);
    app.install.hostname = "openvibes-va.lime.lab".into();
    app
}

fn on(stage: Stage, dns: Option<&[&str]>) -> App<SetupHost> {
    let mut app = with_dns(fresh_app(), dns);
    app.nav.screen = Screen::Install(stage);
    app.tick(Instant::now());
    app
}

fn seen(found: Found) -> Seen {
    Seen {
        own: Some(IP.into()),
        found: Some(found),
    }
}

fn has(app: &App<SetupHost>, wanted: &[&str]) {
    let text = screen(app);
    for want in wanted {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
}

#[test]
fn the_answer_is_judged_against_the_hosts_own_addresses() {
    let own = list(&["fd00::5", IP]);
    let here = |a: &str| Some(Found::Here(a.into()));
    assert_eq!(judge(&list(&["192.168.1.20", IP]), &own), here(IP));
    // The same IPv6 address, written another way.
    assert_eq!(judge(&list(&["fd00:0::5"]), &own), here("fd00::5"));
    assert_eq!(judge(&[], &own), Some(Found::Missing(Some(IP.into()))));
    assert_eq!(judge(&[], &[]), Some(Found::Missing(None)));
    let other = Found::Elsewhere {
        got: "192.168.1.20".into(),
        own: IP.into(),
    };
    assert_eq!(
        judge(&list(&["fd00::9", "192.168.1.20"]), &own),
        Some(other)
    );
    // The network is down: nothing to compare with.
    assert_eq!(judge(&list(&["192.168.1.20"]), &[]), None);
}

#[test]
fn quick_install_says_the_name_leads_here_on_its_own_row() {
    let mut app = on(Stage::Quick, Some(&[IP]));
    has(&app, &["✓ DNS leads to this host (192.168.1.50)."]);
    app.key(Key::Down);
    has(&app, &["More names browsers may use, comma-separated."]);
}

#[test]
fn a_name_not_in_dns_warns_on_every_row_and_install_still_starts() {
    let mut app = on(Stage::Quick, Some(&[]));
    let warning = [
        "▲ DNS does not know this name. Add it with the address 192.168.1.50,",
        "  or open the console at https://192.168.1.50.",
    ];
    has(&app, &warning);
    app.key(Key::Down);
    has(&app, &warning);
    app.key(Key::Down);
    // A moved port is said too.
    app.install.port_note = Some("443 is in use by nginx: the console uses 8443".into());
    has(&app, &warning);
    has(&app, &["443 is in use by nginx"]);
    app.key(Key::Enter);
    assert!(app.asking.is_some(), "{}", screen(&app));
}

#[test]
fn the_console_is_opened_at_its_own_port() {
    let mut app = on(Stage::Quick, Some(&[]));
    app.install.console_port = "8443".into();
    has(&app, &["or open the console at https://192.168.1.50:8443."]);
}

#[test]
fn another_address_is_named_beside_this_hosts() {
    let app = on(Stage::Quick, Some(&["192.168.1.20"]));
    has(
        &app,
        &[
            "▲ DNS gives 192.168.1.20, not this host (192.168.1.50). Correct it there,",
            "  unless that is your proxy.",
        ],
    );
}

#[test]
fn no_answer_from_dns_says_nothing() {
    let app = on(Stage::Quick, None);
    has(
        &app,
        &["The name browsers use. Agents use this host's address, 192.168.1.50."],
    );
    assert!(!screen(&app).contains("DNS"));
}

/// Nothing is looked up while the name is typed; the new one is after Enter,
/// and a name that cannot be one is flagged instead.
#[test]
fn a_typed_name_is_looked_up_once_it_is_kept() {
    let mut app = on(Stage::Quick, Some(&[]));
    app.key(Key::Enter);
    type_text(&mut app, "x");
    app.tick(Instant::now());
    assert!(!screen(&app).contains("DNS"), "{}", screen(&app));
    *app.host.dns.borrow_mut() = Some(list(&[IP]));
    app.key(Key::Enter);
    app.tick(Instant::now());
    has(&app, &["✓ DNS leads to this host"]);

    app.key(Key::Enter);
    type_text(&mut app, " !");
    app.key(Key::Enter);
    app.tick(Instant::now());
    has(&app, &["✗ Host name: Not a DNS name"]);
}

/// The screen waits for a slow DNS without stopping, and an answer for a
/// name that has changed meanwhile is dropped.
#[test]
fn a_slow_answer_is_taken_when_it_comes_and_only_for_its_name() {
    let mut app = with_dns(fresh_app(), None);
    let (asked, names) = std::sync::mpsc::channel();
    app.lookup = Some(Box::new(move |name| {
        let (send, receive) = std::sync::mpsc::channel();
        asked.send((name, send)).unwrap();
        receive
    }));
    app.nav.screen = Screen::Install(Stage::Quick);
    app.tick(Instant::now());
    app.tick(Instant::now());
    let (name, old) = names.try_recv().unwrap();
    assert_eq!(name, "openvibes-va.lime.lab");
    assert!(names.try_recv().is_err(), "asked once");
    has(
        &app,
        &["The name browsers use. Agents use this host's address."],
    );

    app.install.hostname = "new.lime.lab".into();
    app.tick(Instant::now());
    let (_, new) = names.try_recv().unwrap();
    assert!(old.send(seen(Found::Missing(None))).is_err());
    new.send(seen(Found::Here(IP.into()))).unwrap();
    app.tick(Instant::now());
    has(&app, &["✓ DNS leads to this host"]);
}

#[test]
fn the_names_step_warns_and_next_goes_on() {
    let mut app = on(Stage::Step(steps::NAMES), Some(&[]));
    has(&app, &["▲ DNS does not know this name.", "ports"]);
    app.key(Key::Down);
    app.key(Key::Down);
    has(&app, &["▲ DNS does not know this name."]);
    app.key(Key::Enter);
    assert_eq!(app.nav.screen, Screen::Install(Stage::Step(steps::PORTS)));
}

#[test]
fn names_warns_but_apply_says_what_it_does() {
    let mut app = with_dns(certs_tests::app_with(certs_tests::pems(10)), Some(&[]));
    app.open_page(Page::Names);
    app.tick(Instant::now());
    has(
        &app,
        &["› Names", "▲ DNS does not know this name.", "· automatic"],
    );
    // A changed host name is looked up too, before Apply.
    app.key(Key::Enter);
    type_text(&mut app, "x");
    *app.host.dns.borrow_mut() = Some(list(&["192.168.1.20"]));
    app.key(Key::Enter);
    app.tick(Instant::now());
    has(&app, &["▲ DNS gives 192.168.1.20"]);
    app.nav.row = 5;
    has(
        &app,
        &["Apply", "stop connecting: they need the new install"],
    );
}
