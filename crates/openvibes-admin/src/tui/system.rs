//! Appliance, on the appliance only (#782; menus.py, approved.md 70; was
//! Appliance settings, system.py, approved.md 43): its settings only.
//! Network, Time, Updates and Operating system (the Maintenance page that
//! moved here). Restart and Shut down are under Power, SSH and the
//! password under Accounts, OS access is Home's Shell.

use platform_host::Host;
use ratatui::{Frame, widgets::Paragraph};

use super::{
    app::{App, Key},
    maint::Page,
    nav::Screen,
    ui::{
        bar::Bar,
        frame,
        list::{self, Row},
        logo::Header,
    },
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Entry {
    Network,
    Time,
    Updates,
    Os,
}

/// The page's entries: (entry, name, value). Network only where
/// NetworkManager has a wired connection (read when the page opens).
fn entries<H: Host>(app: &App<H>) -> Vec<(Entry, &'static str, String)> {
    let mut all = Vec::new();
    if let Some(line) = &app.maint.net.menu {
        all.push((Entry::Network, "Network", line.clone()));
    }
    if let Some(line) = &app.maint.time.menu {
        all.push((Entry::Time, "Time", line.clone()));
    }
    // Read when the page opens (#675).
    all.push((
        Entry::Updates,
        "Updates",
        app.maint.updates.saved.menu_line(),
    ));
    all.push((
        Entry::Os,
        "Operating system",
        super::maint::os_summary(&app.host),
    ));
    all
}

pub fn draw<H: Host>(frame: &mut Frame, head: &Header, app: &App<H>) {
    let t = &app.theme;
    let all = entries(app);
    let bar = app.bar(Bar::keys(&[("Enter", "Open")]));
    let area = frame::draw(frame, t, head, Some("Appliance"), &bar);
    let rows: Vec<Row> = all.iter().map(|(_, n, v)| Row::entry(n, v)).collect();
    let mut scroll = app.nav.scroll.get();
    let lines = list::lines(t, &rows, app.nav.row, &mut scroll, area.height, 18);
    app.nav.scroll.set(scroll);
    frame.render_widget(Paragraph::new(lines), area);
}

impl<H: Host> App<H> {
    pub(super) fn open_system(&mut self) {
        self.maint.net.menu = self
            .host
            .network_info()
            .map(|info| super::network::menu_line(&info));
        self.maint.time.menu = self
            .host
            .time_info()
            .map(|info| super::time::menu_line(&info));
        self.maint.updates.saved = platform_host::updates::Updates::load(&self.root);
        self.nav.go(Screen::System);
    }

    pub(super) fn system_key(&mut self, key: Key) {
        let all = entries(self);
        if self.move_row(&key, all.len()) || key != Key::Enter {
            return;
        }
        let Some((entry, ..)) = all.get(self.nav.row) else {
            return;
        };
        match entry {
            Entry::Network => {
                self.nav.go(Screen::Network);
                self.open_network();
            }
            Entry::Time => {
                self.nav.go(Screen::Time);
                self.open_time();
            }
            Entry::Updates => {
                self.nav.go(Screen::Updates);
                self.open_updates();
            }
            Entry::Os => self.open_page(Page::Os),
        }
    }
}

/// What Help says here.
pub const HELP: &str = "Enter opens the highlighted setting.";
