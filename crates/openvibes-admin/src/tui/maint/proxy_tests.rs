//! Maintenance › Ports and addresses › Reverse proxy, key by key
//! (proxy.py, #749).

use crate::{
    setup::plan::plan_of,
    tui::{
        app::{App, Key},
        maint::Page,
        script_host::{PLAN, SetupHost, screen, set_up, type_text},
    },
};

fn has(app: &App<SetupHost>, wants: &[&str]) {
    let text = screen(app);
    for want in wants {
        assert!(text.contains(want), "missing {want:?} in\n{text}");
    }
}

/// Ports and addresses, the cursor on Reverse proxy.
fn ports() -> App<SetupHost> {
    let mut app = set_up(vec![]);
    app.open_page(Page::Ports);
    app.nav.row = 4;
    app
}

/// Enter on `row`, its value replaced by `text`.
fn type_in(app: &mut App<SetupHost>, row: usize, text: &str) {
    app.nav.row = row;
    app.key(Key::Enter);
    app.key(Key::ClearLine);
    type_text(app, text);
}

#[test]
fn ports_and_addresses_lists_it_last() {
    let app = ports();
    has(
        &app,
        &[
            "▸ Reverse proxy",
            "none",
            "For a web proxy in front of the console, on another machine.",
            "Enter  Open",
        ],
    );
}

#[test]
fn the_page_says_what_each_value_is() {
    let mut app = ports();
    app.key(Key::Enter);
    has(
        &app,
        &[
            "Maintenance › Reverse proxy",
            "Proxy address          none",
            "Public name            platform.example.com · the host name",
            "Where the proxy connects from. Sign-ins through it show the user's own",
            "Enter  Change",
        ],
    );
    assert!(!screen(&app).contains("Apply"));
    app.nav.row = 1;
    has(
        &app,
        &["What people open in the browser. Links and single sign-on use it."],
    );
}

#[test]
fn what_is_typed_is_checked_as_it_is_typed() {
    let mut app = ports();
    app.key(Key::Enter);
    type_in(&mut app, 0, "proxy.lan");
    has(
        &app,
        &[
            "proxy.lan█",
            "✗ an IP address or a network, such as 192.168.1.20 or 10.0.0.0/24.",
            "Proxy address: type it",
        ],
    );
    app.key(Key::Enter);
    assert!(app.maint.editing(), "a wrong value is not taken");
    app.key(Key::ClearLine);
    type_text(&mut app, "0.0.0.0/0");
    has(
        &app,
        &["✗ a network of /8 or smaller: a wider one would believe anyone."],
    );
    app.key(Key::ClearLine);
    type_text(&mut app, "192.168.1.20, 10.9.0.0/24");
    has(&app, &["Where the proxy connects from."]);
    app.key(Key::Enter);
    assert!(!app.maint.editing());
    type_in(&mut app, 1, "vibes.example.com:x");
    has(&app, &["✗ After the name, a port from 1 to 65535."]);
    app.key(Key::ClearLine);
    type_text(&mut app, "Vibes Example");
    has(&app, &["✗ Not a DNS name or an address"]);
    app.key(Key::Esc);
    has(&app, &["platform.example.com · the host name"]);
}

#[test]
fn a_new_public_name_warns_and_asks_no_first() {
    let mut app = ports();
    app.key(Key::Enter);
    type_in(&mut app, 0, "192.168.1.20");
    app.key(Key::Enter);
    type_in(&mut app, 1, "vibes.example.com");
    app.key(Key::Enter);
    app.nav.row = 2;
    has(
        &app,
        &[
            "192.168.1.20 · was none",
            "vibes.example.com · was the host name",
            "Apply                  the console restarts",
            "▲ Single sign-on must allow the address https://vibes.example.com.",
            "Security keys made for the old name stop working: add them again.",
            "Enter  Apply",
        ],
    );
    app.key(Key::Enter);
    has(&app, &["Change the public name?", "[ No ]"]);
    app.key(Key::Enter);
    assert!(app.host.calls.borrow().is_empty(), "No changes nothing");
    app.key(Key::Enter);
    app.key(Key::Left);
    app.key(Key::Enter);
    type_text(&mut app, "pw");
    app.key(Key::Enter);
    let mut plan = plan_of(PLAN).unwrap();
    plan.trusted_proxies = vec!["192.168.1.20".into()];
    plan.public_name = Some("vibes.example.com".into());
    let calls: Vec<String> = app
        .host
        .calls
        .borrow()
        .iter()
        .map(|c| c.0.clone())
        .collect();
    assert_eq!(
        calls,
        [
            format!("setup-plan {}", plan.args().join(" ")),
            "setup-step console --repair".into(),
            "setup-step ready --repair".into(),
            "setup-status".into(),
        ]
    );
    has(
        &app,
        &[
            "Save the settings",
            "Restart the console",
            "Saved · people open https://vibes.example.com",
        ],
    );
    // Back on Ports and addresses, which shows the plan as saved now.
    app.host.plan = format!(
        "{PLAN}trusted_proxies = [\"192.168.1.20\"]\npublic_name = \"vibes.example.com\"\n"
    );
    app.proxy_ended();
    app.key(Key::Enter);
    has(
        &app,
        &["Reverse proxy          vibes.example.com · through 192.168.1.20"],
    );
}

#[test]
fn only_the_proxy_asks_yes_first_and_says_nothing_more() {
    let mut app = ports();
    app.key(Key::Enter);
    type_in(&mut app, 0, "10.0.0.2");
    app.key(Key::Enter);
    app.nav.row = 2;
    assert!(!screen(&app).contains("Single sign-on"));
    app.key(Key::Enter);
    has(
        &app,
        &[
            "Change the reverse proxy?",
            "the console restarts",
            "[ Yes ]",
        ],
    );
}

#[test]
fn an_empty_value_turns_each_one_off() {
    let mut app = set_up(vec![]);
    app.host.plan =
        format!("{PLAN}trusted_proxies = [\"10.0.0.2\"]\npublic_name = \"vibes.example.com\"\n");
    app.open_page(Page::Proxy);
    type_in(&mut app, 0, "");
    app.key(Key::Enter);
    type_in(&mut app, 1, "");
    app.key(Key::Enter);
    has(
        &app,
        &[
            "none · was 10.0.0.2",
            "platform.example.com · was vibes.example.com",
        ],
    );
}
