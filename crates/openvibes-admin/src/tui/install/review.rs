//! Steps 2 and 3 of Choose what to install (advanced.py, #744 noca2.py):
//! Ports, each checked as typed and a taken default moved with its reason
//! in yellow, and Review, every choice on one screen; Enter on a line goes
//! back to its step, Install asks for the password once (when sudo asks one).

use platform_host::Host;
use ratatui::{Frame, text::Span};

use super::{
    Install, fields, install_help,
    steps::{INSTALL_ROW, PORTS, REVIEW, Step, draw_step, typed},
};
use crate::{
    setup::plan::plan_of,
    tui::{
        app::App,
        maint::ports::{PortRow, port_note},
        ui::{bar::Bar, list::Row, logo::Header},
    },
};

const PORT_HELP: [&str; 6] = [
    "The console's port; the web address follows it.",
    "The port agents send their findings to.",
    "The port agents fetch their rules from.",
    "Network devices send their logs here.",
    "The port you sign in on; the firewall opens it, the ports above, nothing else.",
    "Go on to the review.",
];

impl Install {
    /// Row `row`'s port: the console, ingest, distribution.
    pub(super) fn port(&self, row: usize) -> &str {
        [
            &self.console_port,
            &self.ingest_port,
            &self.distribution_port,
        ][row]
    }

    /// What the line under Ports says of the port typed on `row`.
    pub(super) fn port_check<H: Host>(&self, host: &H, row: usize) -> Result<String, String> {
        if row == 4 {
            return self.ssh_check(host);
        }
        let n = |row: usize| self.port(row).trim().parse::<u16>().unwrap_or(0);
        // The typed row counts as 0 in the plan: nothing is ours yet, so
        // every port is looked up.
        let ports: Vec<u16> = (0..3).map(|r| if r == row { 0 } else { n(r) }).collect();
        let plan = plan_of(&format!(
            "components = []\nhostname = \"\"\nca = \"quick\"\nconsole_port = {}\n\
             ingest_port = {}\ndistribution_port = {}\n",
            ports[0], ports[1], ports[2]
        ))?;
        let which = [PortRow::Console, PortRow::Ingest, PortRow::Distribution][row];
        port_note(host, &plan, which, self.port(row).trim())
    }

    /// What the line under Ports says of the SSH port typed (#561).
    fn ssh_check<H: Host>(&self, host: &H) -> Result<String, String> {
        let Ok(port) = self.ssh_port.trim().parse::<u16>() else {
            return Err("✗ a port is a number from 1 to 65535.".into());
        };
        let n = |r: usize| self.port(r).trim().parse::<u16>().unwrap_or(0);
        if let Err(why) = crate::setup::ports::check_ssh_port(port, [n(0), n(1), n(2)]) {
            return Err(format!("✗ {why}."));
        }
        if port == 22 {
            return Ok("22 is SSH's usual port.".into());
        }
        let seen = host.listeners(port).map_err(|e| format!("✗ {e}."))?;
        if !seen.trim().is_empty() {
            return Err(format!(
                "✗ {port} is used by another program on this host: choose another."
            ));
        }
        Ok(format!("SSH moves to {port}: sign in there from now on."))
    }

    /// Why Install cannot start yet: the names.
    pub(super) fn not_ready(&self) -> Option<String> {
        fields::check_names(&self.hostname, &self.sans)
            .err()
            .map(|why| format!("✗ Names: {why}"))
    }

    /// The helper kept both certificates of your own CA.
    pub(in crate::tui) fn accepted(&self) -> bool {
        matches!(
            self.request,
            Some(crate::setup::request::RequestState::Signed { .. })
        )
    }
}

pub(super) fn draw_ports<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    let t = &app.theme;
    let install = &app.install;
    let row = app.nav.row;
    let names = ["Console", "Agent connections", "Rule distribution"];
    let mut rows: Vec<Row> = (0..3)
        .map(|r| {
            let port = install.port(r);
            let typing = install.editing.is_some() && row == r;
            let value = match (&install.proposed[r], typing) {
                (Some(why), false) => vec![
                    Span::styled(why.clone(), t.yellow()),
                    Span::styled(format!(" · {port} proposed"), t.dim()),
                ],
                _ => vec![Span::styled(typed(port, typing), t.dim())],
            };
            Row::Entry {
                name: vec![Span::raw(names[r])],
                value,
            }
        })
        .collect();
    rows.push(Row::entry("Network devices", "514/udp"));
    // The appliance's SSH port (#561): typed as the ports above.
    let ssh = app.host.is_appliance();
    if ssh {
        let typing = install.editing.is_some() && row == 4;
        rows.push(Row::entry("SSH", &typed(&install.ssh_port, typing)));
    }
    let next = rows.len();
    rows.push(Row::entry("Next", "review"));
    let (help, red) = match (&install.port_check, row) {
        (Some(Err(why)), _) if install.editing.is_some() => (why.clone(), true),
        (Some(Ok(ok)), _) if install.editing.is_some() => (ok.clone(), false),
        (_, r) if r < 3 && install.proposed[r].is_some() => (
            format!("Enter to keep {} or type another port.", install.port(r)),
            false,
        ),
        _ if row == next => (PORT_HELP[5].to_owned(), false),
        _ => (PORT_HELP[row.min(4)].to_owned(), false),
    };
    let bar = match (install.editing.is_some(), row) {
        (true, 4) => Bar::edit("SSH", "type a port", &[("Enter", "Done")]),
        (true, _) => Bar::edit(names[row.min(2)], "type a port", &[("Enter", "Done")]),
        (_, r) if r == next => Bar::keys(&[("Enter", "Next")]),
        (_, 3) => Bar::keys(&[]),
        _ => Bar::keys(&[("Enter", "Change")]),
    };
    let step = Step {
        at: PORTS,
        rows,
        help: &help,
        red,
        said: None,
        bar,
        width: 22,
    };
    draw_step(frame, head, app, step);
}

pub(super) fn draw_review<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    let install = &app.install;
    let row = app.nav.row;
    let names: Vec<&str> = std::iter::once(install.hostname.trim())
        .chain(install.sans.split(',').map(str::trim))
        .filter(|s| !s.is_empty())
        .collect();
    let mut ports = format!(
        "{}, {}, {}, 514/udp",
        install.console_port, install.ingest_port, install.distribution_port
    );
    if app.host.is_appliance() {
        ports.push_str(&format!(", SSH {}", install.ssh_port.trim()));
    }
    let rows = vec![
        Row::entry("Names", &names.join(", ")),
        Row::entry("Ports", &ports),
        Row::entry(
            "Install",
            if app.host.needs_password() {
                "asks for your password once"
            } else {
                "install now"
            },
        ),
    ];
    let refused = (row == INSTALL_ROW).then(|| install.not_ready()).flatten();
    let help = match &refused {
        Some(why) => why.as_str(),
        None if row == INSTALL_ROW => install_help(app.host.needs_password()),
        None => "Enter goes back to this step to change it.",
    };
    let bar = if row == INSTALL_ROW {
        Bar::keys(&[("Enter", "Install")])
    } else {
        Bar::keys(&[("Enter", "Change")])
    };
    let step = Step {
        at: REVIEW,
        rows,
        help,
        red: refused.is_some(),
        said: None,
        bar,
        width: 22,
    };
    draw_step(frame, head, app, step);
}
