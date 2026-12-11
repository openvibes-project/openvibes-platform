//! Whether DNS leads from the host name to this host (#746, dnsname.py):
//! said under the name on Quick install, the install's Names step and
//! Certificates › Agent names. A warning, never a refusal: the name may be
//! added to DNS later, and agents can use the address.

use std::{
    net::IpAddr,
    sync::mpsc::{Receiver, TryRecvError},
};

use platform_host::Host;
use ratatui::text::{Line, Span};

use super::{
    app::App,
    install::{Stage, steps},
    maint::Page,
    nav::Screen,
    status::wrap,
    ui::theme::Theme,
};
use crate::setup::plan::check_name;

/// Looks a name up on another thread (`run` sets it; tests leave it out and
/// `poll_reach` asks the TUI's own host): DNS may take half a minute to fail.
pub type Lookup = Box<dyn Fn(String) -> Receiver<Option<Found>>>;

/// What DNS says of the name, beside the host's own address.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Found {
    Here(String),
    /// Not in DNS; the address to add, when the host has one.
    Missing(Option<String>),
    Elsewhere {
        got: String,
        own: String,
    },
}

/// The name on the screen, and what was found.
#[derive(Default)]
pub struct Reach {
    name: String,
    running: Option<Receiver<Option<Found>>>,
    found: Option<Found>,
}

/// `None`: DNS did not answer, or it names other addresses and the host has
/// none now, so there is nothing to say.
pub fn look_up<H: Host>(host: &H, name: &str) -> Option<Found> {
    judge(&host.dns_lookup(name)?, &host.addresses())
}

fn judge(got: &[String], own: &[String]) -> Option<Found> {
    let parsed = |text: &String| text.parse::<IpAddr>().ok();
    let first = |list: &[String]| {
        let v4 = list.iter().find(|a| parsed(a).is_some_and(|a| a.is_ipv4()));
        v4.or(list.first()).cloned()
    };
    let Some(answer) = first(got) else {
        return Some(Found::Missing(first(own)));
    };
    let here = own
        .iter()
        .find(|a| got.iter().any(|g| parsed(g) == parsed(a)));
    match here {
        Some(address) => Some(Found::Here(address.clone())),
        None => Some(Found::Elsewhere {
            got: answer,
            own: first(own)?,
        }),
    }
}

impl Found {
    fn lines(&self, t: &Theme) -> Vec<Line<'static>> {
        let (first, second) = match self {
            Found::Here(address) => {
                return vec![Line::from(vec![
                    Span::styled("    ✓ ", t.green()),
                    Span::styled(format!("DNS leads to this host ({address})."), t.dim()),
                ])];
            }
            Found::Missing(address) => (
                match address {
                    Some(address) => {
                        format!("DNS does not know this name. Add it with the address {address},")
                    }
                    None => "DNS does not know this name. Add it with this host's address,".into(),
                },
                "or let agents use the address.",
            ),
            Found::Elsewhere { got, own } => (
                format!("DNS gives {got}, not this host ({own}). Correct it there,"),
                "unless that is your proxy: agents then use the address.",
            ),
        };
        let mut lines = wrap(&first, 72, 2);
        lines.push(second.to_owned());
        lines
            .into_iter()
            .enumerate()
            .map(|(i, l)| {
                let mark = if i == 0 { "▲" } else { " " };
                Line::styled(format!("    {mark} {l}"), t.yellow())
            })
            .collect()
    }
}

impl<H: Host> App<H> {
    /// The host name the screen shows, once it is typed and can be one.
    fn name_shown(&self) -> Option<String> {
        let row = self.nav.row;
        let name = match self.nav.screen {
            Screen::Install(Stage::Quick | Stage::Step(steps::NAMES)) => {
                let typing = self.install.editing.is_some() && row == 0;
                (!typing).then_some(self.install.hostname.trim())
            }
            Screen::Maint(Page::Names) => self.maint.names.host_shown(row),
            _ => None,
        }?;
        check_name(name).is_ok().then(|| name.to_owned())
    }

    /// Looks up the name on the screen when it is new there, and takes the
    /// answer. Leaving the screen forgets it, so opening it asks again.
    pub(super) fn poll_reach(&mut self) {
        let Some(name) = self.name_shown() else {
            self.reach = Reach::default();
            return;
        };
        if self.reach.name != name {
            let (running, found) = match &self.lookup {
                Some(lookup) => (Some(lookup(name.clone())), None),
                None => (None, look_up(&self.host, &name)),
            };
            self.reach = Reach {
                name,
                running,
                found,
            };
        }
        if let Some(rx) = &self.reach.running {
            match rx.try_recv() {
                Ok(found) => {
                    self.reach.found = found;
                    self.reach.running = None;
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => self.reach.running = None,
            }
        }
    }

    /// The lines in place of the help: a warning on every row, good news
    /// only on the host name's (row 0).
    pub(super) fn reach_lines(&self) -> Option<Vec<Line<'static>>> {
        let found = self.reach.found.as_ref()?;
        (self.nav.row == 0 || !matches!(found, Found::Here(_))).then(|| found.lines(&self.theme))
    }
}

#[cfg(test)]
#[path = "reach_tests.rs"]
mod tests;
