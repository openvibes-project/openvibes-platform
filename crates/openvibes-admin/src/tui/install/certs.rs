//! Your own CA's screens (ca2.py), which Maintenance › Certificates ›
//! Replace uses since the install asks nothing about the CA (Decision
//! #743): the request made (`ca-request`) and shown to copy, and the two
//! certificates added (`paste.rs`); once both are, the helper checks and
//! keeps them (`ca-accept`).

use platform_host::{Host, StepState};
use ratatui::{Frame, text::Line, widgets::Paragraph};

use super::{Install, Which, steps::tilde};
use crate::{
    setup::request::RequestState,
    tui::{
        app::{App, Key},
        ca_request::sentence,
        run::{Call, Kind, Work},
        ui::{
            bar::Bar,
            frame,
            list::{self, Row, Scroll},
            logo::Header,
        },
    },
};

impl Install {
    /// The request's PEM, whatever its state.
    pub(super) fn csr(&self) -> Option<&str> {
        match &self.request {
            Some(RequestState::Request { csr } | RequestState::Signed { csr, .. }) => Some(csr),
            None => None,
        }
    }

    /// The certificates added and not (yet) kept by the helper.
    fn forget_added(&mut self) {
        self.cert = None;
        self.root_pem = None;
        self.root_added = None;
    }
}

/// The helper's answer: `request` or `signed<TAB>ISSUER`, then
/// `copy<TAB>PATH` when it saved a copy, then the request.
fn read_state(out: &str) -> Option<(RequestState, Option<String>)> {
    let (first, rest) = out.split_once('\n')?;
    let (copy, csr) = match rest.strip_prefix("copy\t").and_then(|r| r.split_once('\n')) {
        Some((path, csr)) => (Some(path.to_owned()), csr.to_owned()),
        None => (None, rest.to_owned()),
    };
    let state = match first.trim_end().split_once('\t') {
        None if first.trim_end() == "request" => RequestState::Request { csr },
        Some(("signed", issuer)) => RequestState::Signed {
            csr,
            issuer: issuer.to_owned(),
        },
        _ => return None,
    };
    Some((state, copy))
}

/// The request to copy (ca2.py `request`): the PEM, scrolled with ⭡⭣.
pub(super) fn draw_request<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    let t = &app.theme;
    let bar = app.bar(Bar::act(&[(t.up_down(), "Scroll")]));
    let area = frame::draw(frame, t, head, Some("The signing request"), &bar);
    let install = &app.install;
    let saved = install.copy.as_ref().map_or(String::new(), |path| {
        format!(" Also saved as {}", tilde(path, install.home.as_deref()))
    });
    let mut lines = vec![
        Line::raw(""),
        Line::styled(
            "    Select and copy it with your terminal; sign it as an intermediate",
            t.dim(),
        ),
        Line::styled(format!("    (CA:TRUE, pathlen 0).{saved}"), t.dim()),
        Line::raw(""),
    ];
    let pem: Vec<&str> = install.csr().unwrap_or_default().trim().lines().collect();
    let room = usize::from(area.height).saturating_sub(lines.len()).max(3);
    let n = pem.len();
    let row = |l: &str| Line::raw(format!("    {l}"));
    // The first line shown, kept for the keys.
    let top = app.nav.row.min((n + 1).saturating_sub(room));
    app.nav.scroll.set(Scroll { top });
    if n <= room {
        lines.extend(pem.iter().map(|l| row(l)));
    } else {
        // The END line stays in view; "… N more lines" stands for the rest.
        let end = top + room - 2;
        if end + 1 >= n {
            lines.extend(pem[top..].iter().map(|l| row(l)));
        } else {
            lines.extend(pem[top..end].iter().map(|l| row(l)));
            lines.push(Line::styled(
                format!("    … {} more lines", n - 1 - end),
                t.dim(),
            ));
            lines.push(row(pem[n - 1]));
        }
    }
    frame.render_widget(Paragraph::new(lines), area);
}

/// Add the signed certificate, or your CA's (ca2.py `how`).
pub(super) fn draw_add<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>, which: Which) {
    if let Some(browse) = &app.install.pick {
        return crate::tui::maint::folder::draw_browse(frame, head, app, browse);
    }
    if app.install.paste.is_some() {
        return super::paste::draw(frame, head, app, which);
    }
    let title = match which {
        Which::Signed => "Add the signed certificate",
        Which::Root => "Add your CA's certificate",
        Which::Cert | Which::Key => return super::import::draw_how(frame, head, app, which),
    };
    let t = &app.theme;
    let enter = if app.nav.row == 0 {
        "Paste it"
    } else {
        "Choose a file"
    };
    let area = frame::draw(
        frame,
        t,
        head,
        Some(title),
        &app.bar(Bar::keys(&[("Enter", enter)])),
    );
    let rows = [
        Row::entry("Paste it", "paste the PEM text into this terminal"),
        Row::entry(
            "From a file on this host",
            "copied here with scp or a USB stick",
        ),
    ];
    let mut scroll = app.nav.scroll.get();
    let lines = list::lines(t, &rows, app.nav.row, &mut scroll, area.height, 26);
    app.nav.scroll.set(scroll);
    frame.render_widget(Paragraph::new(lines), area);
}

impl<H: Host> App<H> {
    /// `ca-request`, with a copy in the operator's home: the helper takes
    /// its own copy again, or writes one beside another file, and says
    /// where.
    pub(in crate::tui) fn make_request(&mut self) {
        let base =
            (self.install.home.as_ref()).map(|home| format!("{home}/openvibes-intermediate.csr"));
        let call = Call::CaRequest(base);
        self.begin(Work::new(Kind::Ca { accept: false }, vec![call]), 0);
    }

    /// Both certificates added: the helper checks and keeps them.
    pub(super) fn accept_both(&mut self) {
        if let (Some((cert, _)), Some(root)) = (&self.install.cert, &self.install.root_pem) {
            let call = Call::CaAccept(cert.clone(), root.clone());
            self.begin(Work::new(Kind::Ca { accept: true }, vec![call]), 0);
        }
    }

    /// The request's keys: ⭡⭣ scroll from where the last draw stopped,
    /// Esc back.
    pub(super) fn request_key(&mut self, key: Key) {
        let top = self.nav.scroll.get().top;
        match key {
            Key::Down | Key::Char('j') => self.nav.row = top + 1,
            Key::Up | Key::Char('k') => self.nav.row = top.saturating_sub(1),
            Key::Esc => {
                self.nav.pop();
            }
            _ => {}
        }
    }

    /// Add a certificate: Paste it, or From a file on this host.
    pub(super) fn add_key(&mut self, which: Which, key: Key) {
        let import = matches!(which, Which::Cert | Which::Key);
        if self.install.secret.is_some() {
            return self.secret_key(key);
        }
        if self.install.pick.is_some() && import {
            return self.import_pick(which, key);
        }
        if self.install.pick.is_some() {
            return self.pick_key(key);
        }
        if self.install.paste.is_some() {
            return self.paste_key(which, key);
        }
        if self.move_row(&key, 2) {
            return;
        }
        match (key, self.nav.row) {
            (Key::Esc, _) => {
                // A refused .p12 is said here only.
                if import {
                    self.install.error = None;
                }
                self.nav.pop();
            }
            (Key::Enter, 0) => {
                self.install.paste = Some(String::new());
                self.install.paste_file = None;
            }
            (Key::Enter, _) => {
                let home = self.install.home.clone().unwrap_or_else(|| "/".into());
                self.install.pick = Some(crate::tui::maint::folder::Browse::files_at(&home));
                self.nav.row = 0;
            }
            _ => {}
        }
    }

    /// A CA call ended: the request's state, or why the helper refused.
    pub(super) fn ca_ended(&mut self) {
        let Some(run) = &self.run else { return };
        let Kind::Ca { accept } = run.work.kind else {
            return;
        };
        let install = &mut self.install;
        match &run.states[0] {
            Some(StepState::Done(out)) => match read_state(out) {
                Some((state, copy)) => {
                    if copy.is_some() {
                        install.copy = copy;
                    }
                    if let RequestState::Signed { issuer, .. } = &state {
                        install.signed = Some(issuer.clone());
                        // Signed before (a restart): the CA that signed it.
                        install.root_added.get_or_insert_with(|| issuer.clone());
                        // Both PEMs stay (public): one added again sends
                        // both to ca-accept again.
                    } else if accept {
                        install.error = Some("The helper did not keep the certificates.".into());
                        install.forget_added();
                        return;
                    }
                    install.request = Some(state);
                    install.error = None;
                }
                None => install.error = Some(format!("Unexpected helper output: {}", out.trim())),
            },
            Some(state) if !state.finished() => {
                install.error = Some(sentence(state.detail()));
                // Refused: neither row claims "✓ added", both can be added again.
                if accept {
                    install.forget_added();
                }
            }
            _ => {}
        }
    }
}
