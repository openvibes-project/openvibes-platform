//! Status (spec §4): what needs attention first, then the installed
//! services (name, state, ready, since), then the checks that are fine.
//! The line under the list gives the highlighted problem or check in
//! full. There is no boot switch: a unit not enabled at boot is a problem whose Enter
//! fixes it.

use platform_host::{Host, ServiceStatus, Unit};
use ratatui::{
    Frame,
    text::{Line, Span},
    widgets::Paragraph,
};

use super::{
    app::{App, Key},
    database::Check,
    nav::Screen,
    ui::{
        bar::Bar,
        frame,
        list::{self, Row},
        logo::Header,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fix {
    Start(Unit),
    Enable(Unit),
    /// Finish a half-done job on its Maintenance page.
    Finish(super::maint::Page),
    /// Go to a Maintenance page that can act on it.
    Open(super::maint::Page),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Item {
    Problem {
        text: String,
        fix: Option<Fix>,
        /// Drawn red instead of amber.
        red: bool,
        /// Shown under the list instead of the text.
        help: Option<String>,
    },
    Service(Unit),
    /// A health check that is fine.
    Check(String),
}

/// Idle by design while stopped: the maintenance and certificate timers'
/// services between runs.
fn idles(unit: Unit) -> bool {
    matches!(unit, Unit::Maintenance | Unit::Certificates)
}

/// Unit problems, then health problems, then the installed services, then
/// the checks that are fine.
pub fn items(services: &[ServiceStatus], checks: &[Check]) -> Vec<Item> {
    let installed = || services.iter().filter(|s| s.installed);
    let mut out = Vec::new();
    for s in installed() {
        if s.last_run_failed {
            // The timer goes on; its last run failed (platform-host).
            out.push(Item::Problem {
                text: "certificate renewal failed: see Status › certificate renewal › Logs".into(),
                fix: None,
                red: false,
                help: None,
            });
        } else if !idles(s.unit) && matches!(s.active.as_str(), "failed" | "inactive") {
            out.push(Item::Problem {
                text: format!("{} is stopped", s.unit.label()),
                fix: Some(Fix::Start(s.unit)),
                red: false,
                help: None,
            });
        } else if !s.enabled {
            out.push(Item::Problem {
                text: format!("{} does not start at boot", s.unit.label()),
                fix: Some(Fix::Enable(s.unit)),
                red: false,
                help: None,
            });
        }
    }
    out.extend(checks.iter().filter(|c| c.problem).map(|c| Item::Problem {
        text: c.text.clone(),
        fix: None,
        red: c.red,
        help: c.help.clone(),
    }));
    out.extend(installed().map(|s| Item::Service(s.unit)));
    out.extend(
        checks
            .iter()
            .filter(|c| !c.problem)
            .map(|c| Item::Check(c.text.clone())),
    );
    out
}

/// A problem drawn red: one that has happened, or a stopped unit.
fn red(item: &Item) -> bool {
    matches!(
        item,
        Item::Problem { red: true, .. }
            | Item::Problem {
                fix: Some(Fix::Start(_)),
                ..
            }
    )
}

/// How a unit's state reads on Status and Service.
pub fn state_word(active: &str) -> &str {
    match active {
        "active" => "running",
        "inactive" => "stopped",
        other => other,
    }
}

pub fn draw<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    let items = app.status_items();
    let enter = match items.get(app.nav.row) {
        Some(Item::Service(unit)) => Some(format!("Open {}", unit.label())),
        Some(Item::Problem {
            fix: Some(Fix::Start(unit)),
            ..
        }) => Some(format!("Start {}", unit.label())),
        Some(Item::Problem {
            fix: Some(Fix::Enable(unit)),
            ..
        }) => Some(format!("Fix {}", unit.label())),
        Some(Item::Problem {
            fix: Some(Fix::Finish(_)),
            ..
        }) => Some("Finish it".to_owned()),
        Some(Item::Problem {
            fix: Some(Fix::Open(page)),
            ..
        }) => Some(format!("Open {}", page.title())),
        _ => None,
    };
    let keys: Vec<(&str, &str)> = enter.iter().map(|l| ("Enter", l.as_str())).collect();
    let area = frame::draw(
        frame,
        &app.theme,
        head,
        Some("Status"),
        &app.bar(Bar::keys(&keys)),
    );
    let t = &app.theme;
    let mut rows = Vec::new();
    let heading = |rows: &mut Vec<Row>, text: &str, right: String| {
        rows.push(Row::Heading {
            text: text.into(),
            right,
        });
    };
    if items.iter().any(|i| matches!(i, Item::Problem { .. })) {
        heading(&mut rows, "Needs attention", String::new());
    }
    for item in &items {
        if let Item::Problem { text, .. } = item {
            let (mark, style) = if red(item) {
                ("■ ".to_owned(), t.red())
            } else {
                (format!("{} ", t.warn()), t.yellow())
            };
            rows.push(Row::Entry {
                name: vec![Span::styled(mark, style), Span::raw(text.clone())],
                value: Vec::new(),
            });
        }
    }
    let installed: Vec<&ServiceStatus> = app.services.iter().filter(|s| s.installed).collect();
    // As wide as the longest unit's mark and name, so the states line up.
    let name_w = installed
        .iter()
        .map(|s| s.unit.label().chars().count() + 2)
        .fold(18, usize::max);
    let running = installed.iter().filter(|s| s.active == "active").count();
    heading(
        &mut rows,
        "Services",
        format!("{running} of {} running", installed.len()),
    );
    for s in installed {
        let dot = if s.active == "active" {
            Span::styled("● ", t.green())
        } else {
            Span::styled("■ ", t.red())
        };
        let ready = match s.ready {
            Some(true) => "ready",
            Some(false) => "not ready",
            None => "–",
        };
        let mut value = vec![Span::raw(format!(
            "{:<9} {:<9} ",
            state_word(&s.active),
            ready
        ))];
        if let Some(raw) = &s.since {
            value.push(Span::styled(format!("since {}", since(raw)), t.dim()));
        }
        rows.push(Row::Entry {
            name: vec![dot, Span::raw(s.unit.label().to_owned())],
            value,
        });
    }
    let ok: Vec<&String> = items
        .iter()
        .filter_map(|i| {
            if let Item::Check(c) = i {
                Some(c)
            } else {
                None
            }
        })
        .collect();
    if !ok.is_empty() {
        heading(&mut rows, "Checks", format!("{} ok", ok.len()));
    }
    for text in ok {
        rows.push(Row::Entry {
            name: vec![Span::styled("● ", t.green()), Span::raw(text.clone())],
            value: Vec::new(),
        });
    }
    let mut scroll = app.nav.scroll.get();
    let mut lines = list::lines(
        t,
        &rows,
        app.nav.row,
        &mut scroll,
        area.height.saturating_sub(HELP_LINES),
        name_w,
    );
    // Under the list: the highlighted problem or check in full, wrapped
    // over up to HELP_LINES lines.
    let under = match items.get(app.nav.row) {
        Some(Item::Problem {
            help: Some(help), ..
        }) => Some(help),
        Some(Item::Problem { text, .. } | Item::Check(text)) => Some(text),
        _ => None,
    };
    if let Some(text) = under {
        lines.extend(
            wrap(text, 72, usize::from(HELP_LINES))
                .into_iter()
                .map(|l| Line::styled(format!("    {l}"), t.dim())),
        );
    }
    app.nav.scroll.set(scroll);
    frame.render_widget(Paragraph::new(lines), area);
}

/// Lines under the list for the highlighted entry's full text.
const HELP_LINES: u16 = 3;

/// `text` wrapped at word boundaries to `width` columns, at most `max`
/// lines; what does not fit ends the last line with "…".
pub(super) fn wrap(text: &str, width: usize, max: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        let mut word = word.to_owned();
        loop {
            let len = word.chars().count();
            if let Some(l) = lines.last_mut()
                && l.chars().count() + 1 + len <= width
            {
                l.push(' ');
                l.push_str(&word);
                break;
            }
            if len <= width {
                lines.push(word);
                break;
            }
            // A word longer than a line is broken.
            let at = word.char_indices().nth(width).map_or(0, |(i, _)| i);
            let rest = word.split_off(at);
            lines.push(word);
            word = rest;
        }
    }
    if lines.len() > max {
        lines.truncate(max);
        let last = &mut lines[max - 1];
        let kept: String = last.chars().take(width - 1).collect();
        *last = format!("{kept}…");
    }
    lines
}

/// systemd's `Sat 2026-10-10 12:56:13 CEST` as `12:56` when that day is
/// today, else `2026-10-10`; text that does not parse is returned as it is.
pub fn since(raw: &str) -> String {
    since_on(raw, chrono::Local::now().date_naive())
}

pub(super) fn since_on(raw: &str, today: chrono::NaiveDate) -> String {
    let mut parts = raw.split_whitespace();
    let parsed = parts
        .by_ref()
        .find_map(|p| chrono::NaiveDate::parse_from_str(p, "%Y-%m-%d").ok())
        .zip(
            parts
                .next()
                .and_then(|t| t.get(..5))
                .filter(|t| t.as_bytes()[2] == b':'),
        );
    match parsed {
        Some((day, time)) if day == today => time.to_owned(),
        Some((day, _)) => day.to_string(),
        None => raw.to_owned(),
    }
}

impl<H: Host> App<H> {
    pub(super) fn status_items(&self) -> Vec<Item> {
        let mut out = items(&self.services, &self.database.health);
        if self.restart_needed {
            out.insert(
                0,
                Item::Problem {
                    text: "A restart is needed for the updates".into(),
                    fix: Some(Fix::Open(super::maint::Page::Os)),
                    red: false,
                    help: None,
                },
            );
        }
        if let Some(problem) = super::maint::half_done_problem(self.half_done.as_deref()) {
            out.insert(0, problem);
        }
        out
    }

    /// Home's one-line summary: a failed refresh first, then no services,
    /// then the problems, red as on Status when one of them is.
    pub(super) fn status_line(&self) -> Line<'static> {
        let items = self.status_items();
        let problems = items
            .iter()
            .filter(|i| matches!(i, Item::Problem { .. }))
            .count();
        let any_red = items.iter().any(red);
        let installed = self.services.iter().filter(|s| s.installed).count();
        let (mark, style, text) = if let Some(error) = &self.message {
            ("✗ ".to_owned(), self.theme.red(), error.clone())
        } else if installed == 0 {
            (
                format!("{} ", self.theme.warn()),
                self.theme.yellow(),
                "No services installed · see Status".to_owned(),
            )
        } else if problems == 0 {
            (
                "● ".to_owned(),
                self.theme.green(),
                format!("All {installed} services running"),
            )
        } else {
            let things = if problems == 1 {
                "1 thing needs"
            } else {
                &format!("{problems} things need")
            };
            let (mark, style) = if any_red {
                ("■ ".to_owned(), self.theme.red())
            } else {
                (format!("{} ", self.theme.warn()), self.theme.yellow())
            };
            (mark, style, format!("{things} attention · see Status"))
        };
        let mut spans = vec![
            Span::raw("    "),
            Span::styled(mark, style),
            if self.message.is_some() {
                Span::styled(text, style)
            } else {
                Span::raw(text)
            },
        ];
        // The appliance: when a newer release installs by itself (#675).
        if let Some(note) = self.maint.updates.home_note() {
            spans.push(Span::styled(
                format!("   {} ", self.theme.warn()),
                self.theme.yellow(),
            ));
            spans.push(Span::raw(note));
        }
        Line::from(spans)
    }

    /// Remembers the highlighted item before Status is left.
    pub(super) fn hold_status_item(&mut self) {
        if self.nav.screen == Screen::Status {
            self.held = self.status_items().get(self.nav.row).cloned();
        }
    }

    /// Back on Status: the remembered item, wherever it is now, else the
    /// old row clamped.
    pub(super) fn find_held_status_item(&mut self) {
        let held = self.held.take();
        if self.nav.screen != Screen::Status {
            return;
        }
        let items = self.status_items();
        self.nav.row = held
            .and_then(|held| items.iter().position(|i| *i == held))
            .unwrap_or(self.nav.row)
            .min(items.len().saturating_sub(1));
    }

    pub(super) fn status_key(&mut self, key: Key) {
        let items = self.status_items();
        if self.move_row(&key, items.len()) || key != Key::Enter {
            return;
        }
        match items.get(self.nav.row) {
            Some(Item::Service(unit)) => {
                let unit = *unit;
                self.hold_status_item();
                self.nav.go(Screen::Service(unit));
                self.selected = self
                    .services
                    .iter()
                    .position(|s| s.unit == unit)
                    .unwrap_or(0);
                self.load_logs();
            }
            Some(Item::Problem { fix: Some(fix), .. }) => self.ask_fix(*fix),
            _ => {}
        }
    }
}
