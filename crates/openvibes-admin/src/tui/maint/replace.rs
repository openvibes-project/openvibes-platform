//! Maintenance › Certificates › Replace the agent CA (certs2.py #3-4,
//! certs4a.py #2-9, #744 noca3.py): a new intermediate, trusted beside
//! the old one until agents move over (`helper ca-replace`). With your own
//! CA the request, paste and file screens add the signed certificate, the
//! root kept; when OpenVIBES made the CA, its root key is kept on this host
//! (Decision #743), or on an older host the root key file kept offline is
//! picked and checked here first, as the helper checks it again; an
//! imported one comes through the Import rows (`import`). Replace asks,
//! then the password, then the step list and one result line.

use std::path::PathBuf;

use chrono::{NaiveDate, Utc};
use platform_host::{Host, StepState};
use platform_pki::Issuer;
use ratatui::{
    Frame,
    text::{Line, Span},
    widgets::Paragraph,
};

use super::{Page, Then, folder::Browse};
use crate::{
    setup::{
        pki::ROOT_CERT,
        pki_import::CHAIN,
        plan::plan_of,
        replace::{NOT_THE_KEY, PROGRESS},
    },
    tui::{
        app::{App, Key, Question},
        ca_request::{self, Picked, pick},
        install::{Stage, Which},
        nav::Screen,
        run::{Call, Kind, Run, Work},
        status::wrap,
        ui::{
            bar::Bar,
            frame,
            list::{self, Row},
            logo::Header,
            steps,
        },
    },
};

/// What Issuing the server certificates issues, said while it runs.
const ISSUED: &str = "ingest, distribution";
const STEPS: [&str; 4] = [
    "Making the new agent CA",
    "Trusting the old and the new one",
    "Issuing the server certificates",
    "Restarting the services",
];

/// The page's state; your own CA's request is the install's (`app.install`).
#[derive(Debug, Default)]
pub struct Replace {
    /// This host's root: its PEM and name, or why it cannot be read.
    /// With your own CA, `CHAIN`'s CAs follow the root's PEM.
    root: Option<Result<(String, String), String>>,
    /// Your own CA: its certificates added again, not the kept ones.
    readded: bool,
    /// The root key file picked, and its check.
    key: Option<(PathBuf, Result<(), String>)>,
    pub(super) pick: Option<Browse>,
    /// Imported: the days agents take to move over, and the intermediate
    /// in use (its bundle).
    days: i64,
    in_use: Option<String>,
}

impl Replace {
    /// The file browser is open: every key is its own.
    pub fn picking(&self) -> bool {
        self.pick.is_some()
    }

    fn key_ok(&self) -> bool {
        matches!(self.key, Some((_, Ok(()))))
    }
}

fn replace_run<H: Host>(app: &App<H>) -> Option<&Run> {
    app.run
        .as_ref()
        .filter(|r| matches!(r.work.kind, Kind::Replace { .. }))
}

fn line(t: &crate::tui::ui::theme::Theme, said: Result<&str, &str>) -> Vec<Line<'static>> {
    let (text, style) = match said {
        Ok(ok) => (format!("✓ {ok}"), t.green()),
        Err(why) => (format!("✗ {why}"), t.red()),
    };
    let mut lines = vec![Line::raw("")];
    // The whole width: the result line of certs4a.py #9 is 78 columns.
    lines.extend(
        wrap(&text, 76, 2)
            .into_iter()
            .map(|l| Line::styled(format!("    {l}"), style)),
    );
    lines
}

/// The line under the rows, owned (an import's is made from its chain).
fn owned(said: Option<Result<&str, &str>>) -> Option<Result<String, String>> {
    said.map(|r| r.map(str::to_owned).map_err(str::to_owned))
}

fn draw_run<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>, run: &Run) {
    let t = &app.theme;
    let all = &STEPS[usize::from(!app.maint.certs.quick())..];
    // One helper call does every step (an import's `ca-import` comes
    // first). Done: the lines it printed; until then, or when it failed,
    // the progress file it writes as it goes, once it started.
    let last = run.states.len() - 1;
    let said = match &run.states[last] {
        Some(StepState::Done(out)) => out.clone(),
        _ if last > 0 && !matches!(run.states[0], Some(StepState::Done(_))) => String::new(),
        _ => std::fs::read_to_string(app.root.join(PROGRESS)).unwrap_or_default(),
    };
    let finished = all
        .iter()
        .take_while(|step| said.lines().any(|l| l == **step))
        .count();
    let failed = run.states.iter().flatten().find(|s| !s.finished());
    let running = Some(finished).filter(|i| run.running() && *i < all.len());
    let titles: Vec<String> = all
        .iter()
        .enumerate()
        .map(|(i, step)| match running {
            Some(at) if at == i && *step == STEPS[2] => format!("{step}  {ISSUED}"),
            _ => (*step).to_owned(),
        })
        .collect();
    let states: Vec<Option<StepState>> = (0..all.len())
        .map(|i| match failed {
            _ if i < finished => Some(StepState::Done(String::new())),
            Some(why) if i == finished => Some(why.clone()),
            _ => None,
        })
        .collect();
    let bar = match running {
        Some(i) => Bar::Busy {
            text: format!("Step {} of {}: {}", i + 1, all.len(), all[i]),
            tick: app.tick_count,
        },
        None if run.running() => Bar::Busy {
            text: "Finishing…".into(),
            tick: app.tick_count,
        },
        None => Bar::only(&[("Enter", "Back")]),
    };
    let area = frame::draw(frame, t, head, Some(&run.work.kind.doing()), &app.bar(bar));
    let mut lines = vec![Line::raw("")];
    lines.extend(steps::lines(
        t,
        &titles,
        &states,
        running,
        app.tick_count,
        10,
    ));
    match failed {
        _ if run.running() => {}
        Some(state) => lines.extend(line(t, Err(&ca_request::sentence(state.detail())))),
        None => lines.extend(line(
            t,
            Ok(&format!("{}{}", run.work.kind.done(), run.took())),
        )),
    }
    frame.render_widget(Paragraph::new(lines), area);
}

pub fn draw<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    if let Some(run) = replace_run(app) {
        return draw_run(frame, head, app, run);
    }
    let replace = &app.maint.replace;
    if let Some(browse) = &replace.pick {
        return super::folder::draw_browse(frame, head, app, browse);
    }
    let t = &app.theme;
    let row = app.nav.row;
    let quick = app.maint.certs.quick();
    let install = &app.install;
    let root = replace
        .root
        .as_ref()
        .map(|r| r.as_ref().map(|(_, name)| name));
    let (note, rows, enter, said) = if app.maint.certs.imported() {
        import::page(app)
    } else if quick && app.maint.certs.kept_key {
        let rows = vec![
            Row::Entry {
                name: vec![Span::raw("Root key")],
                value: vec![
                    Span::styled("✓", t.green()),
                    Span::raw(" kept on this host"),
                ],
            },
            Row::entry("Replace", "a new agent CA, signed here"),
        ];
        let enter = (row == 1).then_some("Replace");
        let said = root.and_then(|r| r.err()).map(|why| Err(why.as_str()));
        ("Nothing changes until Replace.", rows, enter, owned(said))
    } else if quick {
        let file = match &replace.key {
            None => vec![Span::styled("not added yet", t.yellow())],
            Some((path, checked)) => vec![
                match checked {
                    Ok(()) => Span::styled("✓", t.green()),
                    Err(_) => Span::styled("✗", t.red()),
                },
                Span::raw(format!(
                    " {}",
                    path.file_name()
                        .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
                )),
            ],
        };
        let ready = replace.key_ok();
        let rows = vec![
            Row::Entry {
                name: vec![Span::raw("Root key file")],
                value: file,
            },
            Row::entry(
                "Replace",
                if ready {
                    "a new agent CA, signed here"
                } else {
                    "once the root key file is added"
                },
            ),
        ];
        let enter = match (row, &replace.key) {
            (0, None) => Some("Pick the file"),
            (0, Some(_)) => Some("Pick another file"),
            _ => ready.then_some("Replace"),
        };
        let said = match (&replace.key, root) {
            (Some((_, Ok(()))), _) => Some(Ok("The key matches the OpenVIBES root on this host.")),
            (Some((_, Err(why))), _) => Some(Err(why.as_str())),
            (None, Some(Err(why))) => Some(Err(why.as_str())),
            _ => None,
        };
        let note = "Needs the root key kept offline at install. Nothing changes until Replace.";
        (note, rows, enter, owned(said))
    } else {
        own::page(app)
    };
    // While the request is made or the certificates are kept.
    let busy = app
        .run
        .as_ref()
        .filter(|r| r.running() && matches!(r.work.kind, Kind::Ca { .. }))
        .map(|r| Bar::Busy {
            text: format!("{}…", r.work.kind.doing()),
            tick: app.tick_count,
        });
    let keys: Vec<(&str, &str)> = enter.map(|e| ("Enter", e)).into_iter().collect();
    let bar = app.bar(busy.unwrap_or_else(|| Bar::keys(&keys)));
    let area = frame::draw(frame, t, head, Some("Replace the agent CA"), &bar);
    let mut lines = vec![Line::raw(""), Line::styled(format!("    {note}"), t.dim())];
    let height = 2 * rows.len() as u16 + 1;
    let mut scroll = app.nav.scroll.get();
    lines.extend(list::lines(t, &rows, row, &mut scroll, height, 26));
    app.nav.scroll.set(scroll);
    if let Some(said) = said {
        // The list's last line is the blank one before it.
        lines.pop();
        lines.extend(line(t, said.as_deref().map_err(String::as_str)));
    }
    if let Some(hint) = install.p12_hint().filter(|_| app.maint.certs.imported()) {
        lines.extend(
            wrap(&hint, 76, 2)
                .into_iter()
                .map(|l| Line::styled(format!("    {l}"), t.dim())),
        );
    }
    frame.render_widget(Paragraph::new(lines), area);
}

impl<H: Host> App<H> {
    pub(super) fn open_replace(&mut self) {
        // A replacement running is shown; one that ended is not news.
        if let Some(run) = replace_run(self) {
            if run.running() {
                return;
            }
            self.run = None;
        }
        let read = |abs: &str| std::fs::read_to_string(self.root.join(abs.trim_start_matches('/')));
        let root = read(ROOT_CERT)
            .map_err(|e| format!("{ROOT_CERT}: {e}"))
            .and_then(|pem| {
                let name = platform_pki::issuer_common_name(&pem)
                    .map_err(|e| format!("{ROOT_CERT}: {e:?}"))?
                    .unwrap_or_else(|| "your CA".into());
                Ok((pem.trim().to_owned(), name))
            });
        self.maint.replace = Replace {
            root: Some(root),
            ..Replace::default()
        };
        // The rows check an intermediate here, never the console's own.
        self.install.server = None;
        if self.maint.certs.imported() {
            return self.open_import();
        }
        if self.maint.certs.quick() {
            // A kept root key needs nothing picked: Replace is ready.
            self.nav.row = usize::from(self.maint.certs.kept_key);
            return;
        }
        // Your own CA: the install's request, made again or reused, for
        // this host's names; the root stays the one agents trust. The CAs
        // between go to ca-accept with it.
        if let (Some(Ok((pem, _))), Ok(chain)) = (&mut self.maint.replace.root, read(CHAIN))
            && !chain.trim().is_empty()
        {
            *pem = format!("{pem}\n{}", chain.trim());
        }
        let install = &mut self.install;
        install.request = None;
        install.signed = None;
        install.cert = None;
        install.root_pem = None;
        install.root_added = None;
        install.paste = None;
        install.pick = None;
        install.error = None;
        if let Some(plan) = self.host.setup_plan().ok().and_then(|t| plan_of(&t).ok()) {
            install.hostname = plan.hostname;
        }
        self.nav.row = 1;
        if matches!(self.maint.replace.root, Some(Ok(_))) {
            self.make_request();
        }
    }

    pub(super) fn replace_key(&mut self, key: Key) {
        if self.maint.replace.picking() {
            return self.root_key_picked(key);
        }
        if let Some(run) = replace_run(self) {
            if !run.running() && key == Key::Enter {
                self.back();
                self.read_certs();
            }
            return;
        }
        if self.maint.certs.imported() {
            return self.import_key(key);
        }
        let quick = self.maint.certs.quick();
        if self.move_row(&key, if quick { 2 } else { 4 }) || key != Key::Enter {
            return;
        }
        let made = self.install.request.is_some();
        let kept = self.maint.certs.kept_key;
        match (quick, self.nav.row) {
            (true, 1) if kept => self.ask_replace(),
            (true, _) if kept => {}
            (true, 0) => {
                self.maint.replace.pick = Some(crate::tui::ca_request::uploads(self));
                self.nav.row = 0;
            }
            (true, _) if self.maint.replace.key_ok() => self.ask_replace(),
            (false, 0 | 1) if !made => self.make_request(),
            (false, 0) => self.nav.go(Screen::Install(Stage::Request)),
            (false, 1) => {
                // The kept CAs go with the signed certificate (ca-accept),
                // unless they were added again.
                if let Some(Ok((pem, name))) = &self.maint.replace.root
                    && !self.maint.replace.readded
                {
                    self.install.root_pem = Some(pem.clone());
                    self.install.root_added = Some(name.clone());
                }
                self.nav.go(Screen::Install(Stage::Add(Which::Signed)));
            }
            // A new intermediate may come from another CA under the root.
            (false, 2) => {
                self.maint.replace.readded = true;
                self.install.root_pem = None;
                self.install.root_added = None;
                self.nav.go(Screen::Install(Stage::Add(Which::Root)));
            }
            (false, 3) if self.install.accepted() => self.ask_replace(),
            _ => {}
        }
    }

    /// The file browser's keys; a file picked is checked at once against
    /// this host's root (at most 64 KiB read, as the operator).
    fn root_key_picked(&mut self, key: Key) {
        let replace = &mut self.maint.replace;
        let path = match pick(&mut replace.pick, &mut self.nav.row, &self.nav.scroll, key) {
            Picked::Nothing => return,
            Picked::Closed => {
                self.nav.row = 0;
                return;
            }
            Picked::File(path) => path,
        };
        let checked = match &replace.root {
            Some(Ok((root, _))) => ca_request::read(&path)
                .map_err(|e| format!("{}: {e}", path.display()))
                .and_then(|key| {
                    Issuer::load(root, &key)
                        .map(|_| ())
                        .map_err(|_| NOT_THE_KEY.to_owned())
                }),
            Some(Err(why)) => Err(why.clone()),
            None => Err(NOT_THE_KEY.to_owned()),
        };
        self.nav.row = usize::from(checked.is_ok());
        replace.key = Some((path, checked));
        replace.pick = None;
    }

    fn ask_replace(&mut self) {
        self.question = Some((
            Question::Maint {
                text: "Replace it?".into(),
                detail: "agents keep working".into(),
                then: Then::Replace,
            },
            true,
        ));
    }

    pub(super) fn replace_yes(&mut self) {
        if self.maint.certs.imported() {
            return self.import_yes();
        }
        let key = match &self.maint.replace.key {
            Some((path, Ok(()))) if self.maint.certs.quick() => Some(path.display().to_string()),
            _ => None,
        };
        let done = "Replaced".to_owned();
        let work = Work::new(Kind::Replace { done }, vec![Call::CaReplace(key)]);
        self.begin(work, 0);
    }

    /// A run ended: your own CA's certificate kept goes to Replace; a
    /// replacement says when agents have moved over.
    pub(super) fn replace_ended(&mut self) {
        let offline = self.maint.certs.quick() && !self.maint.certs.kept_key;
        let Some(run) = self.run.as_mut() else { return };
        if matches!(run.work.kind, Kind::Replace { .. }) {
            // Sent or not, no copy of an imported key stays.
            run.work.wipe();
            self.install.forget_key();
        }
        match &mut run.work.kind {
            Kind::Ca { .. }
                if self.nav.screen == Screen::Maint(Page::Replace) && self.install.accepted() =>
            {
                self.nav.row = 3;
            }
            Kind::Replace { done } => {
                let Some(StepState::Done(out)) = run.states.last().and_then(Option::as_ref) else {
                    return;
                };
                // `done<TAB>NEW UNTIL<TAB>PREVIOUS UNTIL`; the old one is
                // trusted one day longer than an agent certificate lasts.
                let until = out
                    .lines()
                    .find_map(|l| l.strip_prefix("done\t"))
                    .and_then(|l| l.split('\t').nth(1))
                    .and_then(|d| NaiveDate::parse_from_str(d.trim(), "%Y-%m-%d").ok());
                if let Some(until) = until {
                    let days = (until - Utc::now().date_naive()).num_days() - 1;
                    *done = format!("Replaced · agents move over in {days} days");
                }
                if offline {
                    done.push_str(" · put the key offline again");
                }
                // The root key file came from the upload folder (#781): it
                // goes once the helper has used it.
                if let Some((path, Ok(()))) = &self.maint.replace.key
                    && let Err(why) = crate::tui::ca_request::take(path)
                {
                    done.push_str(&format!(" · {why}"));
                }
            }
            _ => {}
        }
    }
}

#[path = "replace_import.rs"]
mod import;

#[path = "replace_own.rs"]
mod own;
