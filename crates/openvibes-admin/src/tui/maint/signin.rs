//! Maintenance › Console sign-in (maint2b.py; mfa.py, approved.md 64): a
//! new one-time password for the console's `admin`, shown once; single
//! sign-on off; password sign-in on again; the admin's two-step sign-in
//! reset. Over SSH or at the console, the way back when single sign-on
//! breaks with passwords off. The password lives in a `Zeroizing<String>`
//! that is taken out of the run's result as soon as the run ends and
//! dropped when the page is left; it is never journalled.

use platform_host::{Database, Host, StepState};
use ratatui::{
    Frame,
    text::{Line, Span},
    widgets::Paragraph,
};
use zeroize::Zeroizing;

use super::{Then, failure, info};
use crate::tui::{
    app::{App, Key, Question},
    run::{Call, Kind, Run, Work},
    ui::{
        bar::Bar,
        frame,
        list::{self, Row},
        logo::Header,
    },
};

/// The new password; its `Debug` is redacted so no derive can print it.
pub struct Shown(Zeroizing<String>);

impl std::fmt::Debug for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Shown(..)")
    }
}

pub fn work() -> Work {
    Work::new(Kind::SignIn, vec![Call::AdminReset])
}

fn sso_work() -> Work {
    Work::new(Kind::SsoOff, vec![Call::SsoOff])
}

fn sso_run<H: Host>(app: &App<H>) -> Option<&Run> {
    app.run.as_ref().filter(|r| r.work.kind == Kind::SsoOff)
}

/// A run of the two newer rows (#691), shown under the menu.
fn change_run<H: Host>(app: &App<H>) -> Option<&Run> {
    app.run
        .as_ref()
        .filter(|r| matches!(r.work.kind, Kind::PasswordsOn | Kind::TwoStepReset))
}

/// What the CLI said, once the change ran.
fn said(run: &Run) -> &str {
    run.states[0].as_ref().map_or("", StepState::detail)
}

/// Password sign-in, `on` or `off`, as the page shows it: on once turned
/// on, until the page reads it again.
fn passwords<H: Host>(app: &App<H>) -> Option<&str> {
    match change_run(app) {
        Some(r) if r.work.kind == Kind::PasswordsOn && r.ok() => Some("on"),
        _ => app.maint.passwords.as_deref(),
    }
}

/// Whether the admin has an app or a key to reset.
fn set_up<H: Host>(app: &App<H>) -> bool {
    admin_two_step(app).is_some_and(|s| s != "not set up")
}

fn admin_two_step<H: Host>(app: &App<H>) -> Option<&str> {
    match change_run(app) {
        Some(r) if r.work.kind == Kind::TwoStepReset && r.ok() => Some("not set up"),
        _ => app.maint.admin_two_step.as_deref(),
    }
}

fn rows<H: Host>(app: &App<H>) -> [Row; 4] {
    let t = &app.theme;
    let value = |main: (&str, ratatui::style::Style), rest: &str| -> Vec<Span<'static>> {
        let mut spans = vec![Span::styled(main.0.to_owned(), main.1)];
        if !rest.is_empty() {
            spans.push(Span::styled(format!(" · {rest}"), t.dim()));
        }
        spans
    };
    let unknown = || value(("cannot be read", t.dim()), "");
    let sso = match app.maint.sso.as_deref() {
        Some("on") => value(("on", t.green()), "through the identity provider"),
        Some(state @ ("off" | "not set up")) => value((state, t.dim()), ""),
        _ => unknown(),
    };
    let passwords = match passwords(app) {
        Some("off") => value(("off", t.yellow()), "single sign-on only"),
        Some("on") => value(("on", t.green()), "usernames and passwords too"),
        _ => unknown(),
    };
    let two_step = match admin_two_step(app) {
        Some(state) => value((&format!("the admin: {state}"), t.dim()), ""),
        None => unknown(),
    };
    let entry = |name: &str, value| Row::Entry {
        name: vec![Span::raw(name.to_owned())],
        value,
    };
    [
        Row::entry("Reset the admin password", "a new password, shown once"),
        entry("Single sign-on", sso),
        entry("Password sign-in", passwords),
        entry("Two-step sign-in", two_step),
    ]
}

/// The line under the menu: how a change went, or what the row means.
fn foot<H: Host>(app: &App<H>) -> Option<Line<'static>> {
    let t = &app.theme;
    if let Some(r) = change_run(app) {
        let passwords = r.work.kind == Kind::PasswordsOn;
        return Some(if r.running() {
            Line::styled(format!("    {}…", r.work.kind.doing()), t.dim())
        } else if !r.ok() {
            let why = said(r);
            Line::styled(
                format!("    ✗ {}", why.strip_prefix("failed: ").unwrap_or(why)),
                t.red(),
            )
        } else {
            let words = match (passwords, said(r)) {
                (true, "already on") => "Password sign-in was already on.",
                (true, _) => "✓ Password sign-in is on. Sign in as admin, then fix single sign-on.",
                (false, "not set up") => "The admin has no two-step sign-in to reset.",
                (false, _) => "✓ The admin's two-step sign-in is reset.",
            };
            Line::styled(format!("    {words}"), t.green())
        });
    }
    let words = match app.nav.row {
        2 if passwords(app) == Some("off") => {
            "Single sign-on only: the local admin cannot sign in with its password."
        }
        3 => "The admin sets a new one up at the next sign-in when it is required.",
        _ => return None,
    };
    Some(Line::styled(format!("    {words}"), t.dim()))
}

/// The bar for the menu when nothing runs.
fn menu_bar<H: Host>(app: &App<H>) -> Bar {
    match app.nav.row {
        0 => Bar::keys(&[("Enter", "Reset the admin password")]),
        1 if app.maint.sso.as_deref() == Some("on") => {
            Bar::keys(&[("Enter", "Turn single sign-on off")])
        }
        2 if passwords(app) == Some("off") => Bar::keys(&[("Enter", "Turn password sign-in on")]),
        3 if set_up(app) => Bar::keys(&[("Enter", "Reset the two-step sign-in")]),
        _ => Bar::keys(&[]),
    }
}

fn signin_run<H: Host>(app: &App<H>) -> Option<&Run> {
    app.run.as_ref().filter(|r| r.work.kind == Kind::SignIn)
}

pub fn draw<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    let t = &app.theme;
    let run = signin_run(app);
    let shown = app.maint.signin.as_ref();
    let sso = sso_run(app);
    let change = change_run(app);
    let bar = match run {
        _ if sso.is_some_and(Run::running) => Bar::Busy {
            text: "Turning single sign-on off…".into(),
            tick: app.tick_count,
        },
        _ if sso.is_some_and(Run::ok) => Bar::only(&[("Enter", "Done")]),
        _ if sso.is_some() => Bar::act(&[("Enter", "Try again")]),
        _ if change.is_some_and(Run::running) => Bar::Busy {
            text: format!(
                "{}…",
                change.map(|r| r.work.kind.doing()).unwrap_or_default()
            ),
            tick: app.tick_count,
        },
        _ if change.is_some_and(|r| !r.ok()) => Bar::act(&[("Enter", "Try again")]),
        Some(r) if r.running() => Bar::Busy {
            text: "Resetting the admin password…".into(),
            tick: app.tick_count,
        },
        Some(r) if r.ok() && shown.is_some() => Bar::only(&[("Enter", "Done")]),
        Some(r) if !r.ok() => Bar::act(&[("Enter", "Try again")]),
        _ => menu_bar(app),
    };
    let area = frame::draw(frame, t, head, Some("Console sign-in"), &app.bar(bar));
    let mut lines = vec![
        Line::raw(""),
        Line::styled(
            "    For when nobody can sign in to the console any more.",
            t.dim(),
        ),
        Line::raw(""),
    ];
    match (run, shown) {
        _ if sso.is_some() => {
            let r = sso.expect("checked");
            if r.running() {
                lines.push(Line::styled("    Turning single sign-on off…", t.dim()));
            } else if r.ok() {
                let said = r.states[0].as_ref().map_or("", StepState::detail);
                let words = match said {
                    "off" => "✓ Single sign-on is off. People sign in with their passwords.",
                    "already off" => "Single sign-on was already off.",
                    _ => "Single sign-on is not set up, so there is nothing to turn off.",
                };
                lines.push(Line::raw(format!("    {words}")));
            } else {
                let why = r.states[0].as_ref().map_or("", StepState::detail);
                let why = why.strip_prefix("failed: ").unwrap_or(why);
                lines.extend(failure(
                    t,
                    &format!("✗ {why}"),
                    "Single sign-on is as it was. Try again when that is fixed.",
                ));
            }
        }
        (Some(r), Some(password)) if r.ok() => {
            lines.push(info("Sign in as", vec![Span::raw("admin")]));
            // Borrowed: no plain copy of the password is made per frame.
            lines.push(Line::from(vec![
                Span::raw(format!("    {:<26} ", "New password")),
                Span::styled(password.0.as_str(), t.bold()),
                Span::styled("  shown only now", t.dim()),
            ]));
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "    You are asked to change it at the next sign-in.",
                t.dim(),
            ));
        }
        (Some(r), _) if !r.running() && !r.ok() => {
            let why = r.states[0].as_ref().map_or("", StepState::detail);
            // The helper's own words, without HostError's "failed: ".
            let why = why.strip_prefix("failed: ").unwrap_or(why);
            lines.extend(failure(
                t,
                &format!("✗ {why}"),
                "No new password was shown. Try again when that is fixed.",
            ));
        }
        _ => {
            // The list's hint lines, empty when it all fits, are the empty
            // lines above it and above the line under it.
            lines.pop();
            let rows = rows(app);
            let foot = foot(app);
            let mut scroll = app.nav.scroll.get();
            let used = lines.len() + usize::from(foot.is_some());
            let room = area
                .height
                .saturating_sub(u16::try_from(used).unwrap_or(u16::MAX));
            lines.extend(list::lines(t, &rows, app.nav.row, &mut scroll, room, 26));
            app.nav.scroll.set(scroll);
            lines.extend(foot);
        }
    }
    frame.render_widget(Paragraph::new(lines), area);
}

impl<H: Host> App<H> {
    pub(super) fn open_signin(&mut self) {
        self.nav.row = 0;
        self.sso_status();
        // A password nobody has seen yet (the run ended while the page was
        // off screen) is shown now; a seen result is not news.
        if self.maint.signin.is_none() && signin_run(self).is_some_and(|r| !r.running()) {
            self.run = None;
        }
    }

    /// Leaving the page: the password is dropped (zeroized).
    pub(in crate::tui) fn signin_left(&mut self) {
        self.maint.signin = None;
    }

    /// Reads whether single sign-on and password sign-in are on, and the
    /// admin's two-step sign-in (no password; quick database reads).
    fn sso_status(&mut self) {
        let read = |app: &Self, what| {
            app.host
                .database(what)
                .ok()
                .map(|text| text.trim().to_owned())
        };
        self.maint.sso = read(self, Database::SsoStatus);
        self.maint.passwords = read(self, Database::Passwords);
        self.maint.admin_two_step = read(self, Database::AdminTwoStep);
    }

    pub(super) fn signin_key(&mut self, key: Key) {
        if let Some((running, ok)) = sso_run(self).map(|r| (r.running(), r.ok())) {
            if key == Key::Enter && !running {
                if ok {
                    self.run = None;
                    self.sso_status();
                } else {
                    self.begin(sso_work(), 0);
                }
            }
            return;
        }
        // A change that ran: Enter tries a failed one again; any other key
        // reads the page again and then does what it does.
        if let Some((running, ok, work)) =
            change_run(self).map(|r| (r.running(), r.ok(), r.work.clone()))
        {
            if running {
                return;
            }
            if !ok && key == Key::Enter {
                return self.begin(work, 0);
            }
            self.run = None;
            self.sso_status();
        }
        if signin_run(self).is_none() && self.move_row(&key, 4) {
            return;
        }
        if key != Key::Enter {
            return;
        }
        if signin_run(self).is_none() && self.nav.row > 0 {
            return self.ask_change();
        }
        match signin_run(self) {
            Some(r) if r.running() => {}
            Some(r) if r.ok() => {
                self.signin_left();
                self.run = None;
                self.back();
            }
            Some(r) => {
                let work = r.work.clone();
                self.begin(work, 0);
            }
            None => {
                self.question = Some((
                    Question::Maint {
                        text: "Reset the admin password?".into(),
                        detail: "old one stops".into(),
                        then: Then::SignIn,
                    },
                    true,
                ));
            }
        }
    }

    /// Enter on Single sign-on, Password sign-in or Two-step sign-in.
    fn ask_change(&mut self) {
        let (text, detail, then, yes_first) = match self.nav.row {
            1 if self.maint.sso.as_deref() == Some("on") => (
                "Turn single sign-on off?",
                "passwords only",
                Then::SsoOff,
                true,
            ),
            // Starts on Yes: it only lets more in.
            2 if passwords(self) == Some("off") => (
                "Turn password sign-in on again?",
                "the local admin can sign in",
                Then::PasswordsOn,
                true,
            ),
            3 if set_up(self) => (
                "Reset the admin's two-step sign-in?",
                "app, keys and recovery codes go",
                Then::TwoStepReset,
                false,
            ),
            _ => return,
        };
        self.question = Some((
            Question::Maint {
                text: text.into(),
                detail: detail.into(),
                then,
            },
            yes_first,
        ));
    }

    pub(super) fn sso_off_yes(&mut self) {
        self.begin(sso_work(), 0);
    }

    pub(super) fn passwords_on_yes(&mut self) {
        self.begin(Work::new(Kind::PasswordsOn, vec![Call::PasswordsOn]), 0);
    }

    pub(super) fn two_step_reset_yes(&mut self) {
        self.begin(Work::new(Kind::TwoStepReset, vec![Call::TwoStepReset]), 0);
    }

    pub(super) fn signin_yes(&mut self) {
        self.begin(work(), 0);
    }

    /// A reset ended: the password moves out of the run into the page.
    pub(super) fn signin_ended(&mut self) {
        let Some(run) = self
            .run
            .as_mut()
            .filter(|r| r.work.kind == Kind::SignIn && !r.running())
        else {
            return;
        };
        // An empty Done shows nothing to sign in with: it is a failure.
        if matches!(&run.states[0], Some(StepState::Done(text)) if text.is_empty()) {
            run.states[0] = Some(StepState::Failed("the reset gave no password".into()));
        }
        if let Some(StepState::Done(text)) = run.states[0].as_mut() {
            self.maint.signin = Some(Shown(Zeroizing::new(std::mem::take(text))));
        }
    }
}
