//! Maintenance › Ports and addresses › Reverse proxy (proxy.py, #749): a
//! web proxy on another machine in front of the console. Its address is
//! whose word the console takes for who signs in; the public name is what
//! people open. Apply saves the plan and restarts the console.

use platform_host::{Host, Step};
use ratatui::{
    Frame,
    text::{Line, Span},
    widgets::Paragraph,
};

use super::{Then, failure, ports_run::draw as draw_run};
use crate::{
    setup::plan::Plan,
    setup::plan_names::{proxies, public_name},
    tui::{
        app::{App, Key, Question},
        run::{Call, Kind, Run, Work},
        status::wrap,
        ui::{
            bar::Bar,
            frame,
            list::{self, Row},
            logo::Header,
        },
    },
};

const ADDRESS: &str = "Where the proxy connects from. Sign-ins through it show the user's own address, not the proxy's.";
const PUBLICLY: &str = "What people open in the browser. Links and single sign-on use it.";

/// The page's state: the saved plan, the plan with the edits, the value
/// being typed.
#[derive(Debug, Default)]
pub struct Proxy {
    saved: Option<Plan>,
    now: Option<Plan>,
    error: Option<String>,
    typing: Option<String>,
    note: Option<Result<(), String>>,
}

/// The proxies, or `none`.
fn listed(plan: &Plan) -> String {
    match plan.trusted_proxies.as_slice() {
        [] => "none".into(),
        list => list.join(", "),
    }
}

/// The public name, or the host name (with a port that is not 443).
fn named(plan: &Plan) -> String {
    match &plan.public_name {
        Some(name) => name.clone(),
        None => plan.direct_address().trim_start_matches("https://").into(),
    }
}

/// Maintenance › Ports and addresses' value for the Reverse proxy row.
pub(super) fn summary(plan: &Plan) -> String {
    match (&plan.public_name, plan.trusted_proxies.is_empty()) {
        (None, true) => "none".into(),
        (None, false) => format!("through {}", listed(plan)),
        (Some(name), true) => name.clone(),
        (Some(name), false) => format!("{name} · through {}", listed(plan)),
    }
}

impl Proxy {
    pub fn typing(&self) -> bool {
        self.typing.is_some()
    }

    fn changed(&self) -> bool {
        self.saved != self.now
    }

    fn renamed(&self) -> bool {
        let (Some(was), Some(now)) = (&self.saved, &self.now) else {
            return false;
        };
        was.public_name != now.public_name
    }

    fn rows(&self) -> usize {
        if self.changed() { 3 } else { 2 }
    }

    /// What is wrong with `typed` for `row`, if anything.
    fn check(row: usize, typed: &str) -> Result<(), String> {
        if row == 0 {
            let list = typed.split(',').map(str::trim).filter(|p| !p.is_empty());
            return proxies(list).map(drop).map_err(|e| format!("✗ {e}."));
        }
        if typed.is_empty() {
            return Ok(());
        }
        public_name(typed).map(drop).map_err(|_| {
            let host = typed.split(':').next().unwrap_or("");
            if typed.contains(':') && public_name(host).is_ok() {
                "✗ After the name, a port from 1 to 65535.".into()
            } else {
                "✗ Not a DNS name or an address: letters, digits, dots and dashes.".into()
            }
        })
    }

    fn work(&self) -> Option<Work> {
        let plan = self.now.as_ref()?;
        let groups = vec![
            (
                "Save the settings".to_owned(),
                vec![Call::SetupPlan(plan.args())],
            ),
            (
                "Restart the console".to_owned(),
                vec![Call::Repair(Step::Console)],
            ),
            (
                "Ready".to_owned(),
                vec![Call::Repair(Step::Ready), Call::Status],
            ),
        ];
        let done = format!("Saved · people open {}", plan.web_address());
        Some(Work::grouped(Kind::Proxy { done }, groups))
    }
}

fn proxy_run<H: Host>(app: &App<H>) -> Option<&Run> {
    app.run
        .as_ref()
        .filter(|r| matches!(r.work.kind, Kind::Proxy { .. }))
}

fn row<H: Host>(app: &App<H>, proxy: &Proxy, at: usize) -> Row {
    let t = &app.theme;
    let (Some(was), Some(now)) = (&proxy.saved, &proxy.now) else {
        return Row::entry("", "");
    };
    let name = ["Proxy address", "Public name", "Apply"][at];
    let value = match (at, &proxy.typing) {
        (2, _) => "the console restarts".into(),
        (_, Some(text)) if app.nav.row == at => format!("{text}█"),
        (0, _) if was.trusted_proxies != now.trusted_proxies => {
            format!("{} · was {}", listed(now), listed(was))
        }
        (0, _) => listed(now),
        (_, _) if was.public_name != now.public_name => {
            let old = was.public_name.as_deref().unwrap_or("the host name");
            format!("{} · was {old}", named(now))
        }
        (_, _) if now.public_name.is_none() => format!("{} · the host name", named(now)),
        (_, _) => named(now),
    };
    Row::Entry {
        name: vec![Span::raw(name)],
        value: vec![Span::styled(value, t.dim())],
    }
}

fn help<H: Host>(app: &App<H>, proxy: &Proxy) -> Vec<Line<'static>> {
    let t = &app.theme;
    if let Some(Err(why)) = &proxy.note {
        return vec![Line::styled(format!("    {why}"), t.red())];
    }
    let dim = |text: &str| -> Vec<Line<'static>> {
        wrap(text, 72, 2)
            .into_iter()
            .map(|l| Line::styled(format!("    {l}"), t.dim()))
            .collect()
    };
    match app.nav.row {
        0 => dim(ADDRESS),
        1 => dim(PUBLICLY),
        _ if proxy.renamed() => {
            let to = proxy
                .now
                .as_ref()
                .map(Plan::web_address)
                .unwrap_or_default();
            vec![
                Line::styled(
                    format!("    ▲ Single sign-on must allow the address {to}."),
                    t.yellow(),
                ),
                Line::styled(
                    "      Security keys made for the old name stop working: add them again.",
                    t.yellow(),
                ),
            ]
        }
        _ => Vec::new(),
    }
}

pub fn draw<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    if let Some(run) = proxy_run(app) {
        return draw_run(frame, head, app, run);
    }
    let t = &app.theme;
    let proxy = &app.maint.proxy;
    let bar = if proxy.error.is_some() {
        Bar::act(&[])
    } else if proxy.typing.is_some() {
        let label = ["Proxy address", "Public name"][app.nav.row.min(1)];
        Bar::edit(label, "type it", &[("Enter", "Done")])
    } else if app.nav.row == 2 {
        Bar::keys(&[("Enter", "Apply")])
    } else {
        Bar::keys(&[("Enter", "Change")])
    };
    let area = frame::draw(frame, t, head, Some("Reverse proxy"), &app.bar(bar));
    if let Some(error) = &proxy.error {
        let lines = failure(t, error, "Nothing was changed.");
        return frame.render_widget(Paragraph::new(lines), area);
    }
    let rows: Vec<Row> = (0..proxy.rows()).map(|i| row(app, proxy, i)).collect();
    let mut scroll = app.nav.scroll.get();
    let height = 2 * rows.len() as u16 + 1;
    let mut lines = list::lines(t, &rows, app.nav.row, &mut scroll, height, 22);
    app.nav.scroll.set(scroll);
    lines.extend(help(app, proxy));
    frame.render_widget(Paragraph::new(lines), area);
}

impl<H: Host> App<H> {
    pub(super) fn open_proxy(&mut self) {
        self.nav.row = 0;
        if proxy_run(self).is_some_and(Run::ok) {
            self.run = None;
        }
        self.maint.proxy = match super::read_plan(&self.host) {
            Ok(plan) => Proxy {
                saved: Some(plan.clone()),
                now: Some(plan),
                ..Proxy::default()
            },
            Err(error) => Proxy {
                error: Some(error),
                ..Proxy::default()
            },
        };
    }

    fn proxy_typed(&mut self, key: Key) {
        let row = self.nav.row.min(1);
        let proxy = &mut self.maint.proxy;
        let Some(text) = proxy.typing.as_mut() else {
            return;
        };
        match key {
            Key::Char(c) if !c.is_control() && text.len() < 400 => text.push(c),
            Key::Backspace => {
                text.pop();
            }
            Key::ClearLine => text.clear(),
            Key::Esc => {
                proxy.typing = None;
                proxy.note = None;
                return;
            }
            Key::Enter => {
                if Proxy::check(row, text).is_err() {
                    return;
                }
                let typed = proxy.typing.take().unwrap_or_default();
                proxy.note = None;
                let Some(now) = proxy.now.as_mut() else {
                    return;
                };
                if row == 0 {
                    let list = typed.split(',').map(str::trim).filter(|p| !p.is_empty());
                    now.trusted_proxies = proxies(list).unwrap_or_default();
                } else {
                    now.public_name = public_name(&typed).ok().filter(|_| !typed.is_empty());
                }
                return;
            }
            _ => return,
        }
        proxy.note = Some(Proxy::check(row, text));
    }

    pub(super) fn proxy_key(&mut self, key: Key) {
        if self.maint.proxy.typing() {
            return self.proxy_typed(key);
        }
        if let Some(run) = proxy_run(self) {
            if run.running() || key != Key::Enter {
                return;
            }
            if run.ok() {
                self.run = None;
                self.back();
            } else if let Some(at) = run.stopped_at() {
                let work = run.work.clone();
                self.begin(work, at);
            }
            return;
        }
        let count = self.maint.proxy.rows();
        if self.maint.proxy.now.is_none() || self.move_row(&key, count) || key != Key::Enter {
            return;
        }
        let proxy = &mut self.maint.proxy;
        let now = proxy.now.as_ref().expect("a plan");
        proxy.typing = Some(match self.nav.row {
            0 => now.trusted_proxies.join(", "),
            1 => now.public_name.clone().unwrap_or_default(),
            _ => return self.ask_proxy(),
        });
    }

    fn ask_proxy(&mut self) {
        if let Some(why) = super::cannot_ask(self, self.maint.proxy.saved.as_ref()) {
            self.outcome = Some((false, why));
            return;
        }
        // A new name breaks single sign-on and security keys: No first.
        let renamed = self.maint.proxy.renamed();
        let (text, detail) = if renamed {
            ("Change the public name?", "")
        } else {
            ("Change the reverse proxy?", "the console restarts")
        };
        self.question = Some((
            Question::Maint {
                text: text.into(),
                detail: detail.into(),
                then: Then::Proxy,
            },
            !renamed,
        ));
    }

    pub(super) fn proxy_yes(&mut self) {
        if let Some(work) = self.maint.proxy.work() {
            self.begin(work, 0);
        }
    }

    /// A finished change: Ports and addresses shows the plan as saved now.
    pub(super) fn proxy_ended(&mut self) {
        if proxy_run(self).is_some_and(Run::ok) {
            self.reload_ports();
        }
    }
}
