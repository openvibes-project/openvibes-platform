//! The names a plan may hold, and what is known of a reverse proxy in front
//! of the console (#749): whose word is taken, and the name people open.

use std::net::{IpAddr, Ipv4Addr};

use platform_config::TrustedProxy;

use super::plan::Plan;

/// A lowercase DNS name.
pub fn check_name(name: &str) -> Result<(), String> {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let numeric_top = name
        .rsplit('.')
        .next()
        .is_some_and(|last| !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()));
    if name.len() <= 253 && name.split('.').all(label_ok) && !numeric_top {
        Ok(())
    } else {
        Err(format!("{name:?} is not a lowercase DNS name"))
    }
}

/// Most extra names a plan holds.
pub(crate) const MAX_SANS: usize = 16;

/// An IP address or a lowercase DNS name.
pub(crate) fn check_san(san: &str) -> Result<(), String> {
    if san.parse::<IpAddr>().is_ok() {
        Ok(())
    } else {
        check_name(san)
    }
}

/// The name people open, with a port when it is not 443, as saved:
/// lowercase, `:443` left out (a browser never sends it). A DNS name or an
/// IPv4 address.
pub(crate) fn public_name(text: &str) -> Result<String, String> {
    let text = text.to_ascii_lowercase();
    let (host, port) = match text.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (text.as_str(), None),
    };
    if host.parse::<Ipv4Addr>().is_err() {
        check_name(host)?;
    }
    match port {
        None => Ok(text),
        Some("443") => Ok(host.to_owned()),
        // As a browser writes it: no sign, no leading zero.
        Some(port) => match port.parse::<u16>() {
            Ok(n) if n > 0 && n.to_string() == port => Ok(text),
            _ => Err(format!("{port:?} is not a port")),
        },
    }
}

/// Trusted proxies as saved: each once, as typed.
pub(crate) fn proxies<'a>(given: impl Iterator<Item = &'a str>) -> Result<Vec<String>, String> {
    let mut list: Vec<String> = Vec::new();
    for one in given {
        one.parse::<TrustedProxy>().map_err(|e| e.to_string())?;
        if !list.iter().any(|p| p == one) {
            list.push(one.to_owned());
        }
    }
    if list.len() > MAX_PROXIES {
        return Err(format!("at most {MAX_PROXIES} proxies"));
    }
    Ok(list)
}

/// Most trusted proxies a plan holds (the console takes more).
const MAX_PROXIES: usize = 16;

impl Plan {
    /// The console at its host name: `https://`, the port only when it is
    /// not HTTPS's own.
    pub fn direct_address(&self) -> String {
        match self.console_port {
            443 => format!("https://{}", self.hostname),
            port => format!("https://{}:{port}", self.hostname),
        }
    }

    /// What people open: the public name, else the host name.
    pub fn web_address(&self) -> String {
        match &self.public_name {
            Some(name) => format!("https://{name}"),
            None => self.direct_address(),
        }
    }

    /// The public name without its port.
    pub fn public_host(&self) -> Option<&str> {
        self.public_name.as_deref()?.split(':').next()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_public_name_is_what_a_browser_sends() {
        for (typed, saved) in [
            ("Vibes.Example.com", "vibes.example.com"),
            ("vibes.example.com:443", "vibes.example.com"),
            ("vibes.example.com:8443", "vibes.example.com:8443"),
            ("203.0.113.5", "203.0.113.5"),
        ] {
            assert_eq!(public_name(typed).as_deref(), Ok(saved));
        }
        for bad in [
            "",
            "https://vibes.example.com",
            "vibes.example.com/",
            "a b",
            "x:0",
            "x:",
            "x:+80",
            "x:080",
            "x:70000",
            "x:1:2",
            "999.1.1.1",
        ] {
            assert!(public_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn proxies_are_checked_and_listed_once() {
        let list = ["10.0.0.2", "10.0.0.2", "10.9.0.0/24"];
        assert_eq!(
            proxies(list.into_iter()).unwrap(),
            ["10.0.0.2", "10.9.0.0/24"]
        );
        assert!(proxies(["proxy.lan"].into_iter()).is_err());
        assert!(proxies(["0.0.0.0/0"].into_iter()).is_err());
        let many: Vec<String> = (0..17).map(|n| format!("10.0.0.{n}")).collect();
        assert!(proxies(many.iter().map(String::as_str)).is_err());
    }
}
