//! The addresses agents can connect to (decision #766: by address, never by
//! name): those in the agent server's certificate, the likeliest first.

use std::net::{Ipv4Addr, UdpSocket};
use std::path::Path;

use crate::AgentInstallConfig;

/// Written by the container image's start script.
const CONTAINER: &str = "/etc/openvibes/container-image";

/// What `config` offers, never empty: the configured name is the last
/// resort, when no address is known (a container is told its host's
/// addresses in `OPENVIBES_EXTRA_NAMES`).
pub(crate) fn offered(config: &AgentInstallConfig) -> Vec<String> {
    let names = std::fs::read_to_string(&config.server_certificate_file)
        .ok()
        .and_then(|pem| platform_pki::subject_alt_names(&pem).ok())
        .unwrap_or_default();
    choose(
        &config.platform,
        &names,
        route_address(),
        |address| UdpSocket::bind((address, 0)).is_ok(),
        Path::new(CONTAINER).exists(),
    )
}

/// This host's own address on the way out. Connecting a UDP socket only
/// picks a route; nothing is sent.
fn route_address() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(address) => Some(address),
        std::net::IpAddr::V6(_) => None,
    }
}

/// The IPv4 addresses among `names` (the installers take no IPv6): the
/// configured one, then the default route's, then this host's others, then
/// the rest (a router's, say). Inside a container its own addresses lead
/// nowhere from another host, so they are left out.
fn choose(
    platform: &str,
    names: &[String],
    route: Option<Ipv4Addr>,
    local: impl Fn(Ipv4Addr) -> bool,
    container: bool,
) -> Vec<String> {
    let configured = platform.parse::<Ipv4Addr>().ok();
    let mut found: Vec<Ipv4Addr> = names.iter().filter_map(|name| name.parse().ok()).collect();
    found.retain(|address| {
        !address.is_loopback()
            && !address.is_unspecified()
            && !address.is_link_local()
            && (Some(*address) == configured || !(container && local(*address)))
    });
    found.sort_by_key(|address| {
        (
            Some(*address) != configured,
            Some(*address) != route,
            !local(*address),
        )
    });
    let mut offered: Vec<String> = Vec::new();
    for address in found {
        let address = address.to_string();
        if !offered.contains(&address) {
            offered.push(address);
        }
    }
    if offered.is_empty() {
        offered.push(platform.to_owned());
    }
    offered
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pick(platform: &str, names: &[&str], container: bool) -> Vec<String> {
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        let own = [Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(192, 168, 1, 50)];
        choose(
            platform,
            &names,
            Some(own[1]),
            |address| own.contains(&address),
            container,
        )
    }

    #[test]
    fn addresses_from_the_certificate_the_default_route_first() {
        let names = [
            "vibes.lan",
            "localhost",
            "127.0.0.1",
            "203.0.113.7",
            "10.0.0.5",
            "192.168.1.50",
            "fd00::5",
            "169.254.3.4",
            "10.0.0.5",
        ];
        assert_eq!(
            pick("vibes.lan", &names, false),
            ["192.168.1.50", "10.0.0.5", "203.0.113.7"]
        );
        assert_eq!(
            pick("10.0.0.5", &names, false),
            ["10.0.0.5", "192.168.1.50", "203.0.113.7"],
            "the configured address comes first"
        );
    }

    #[test]
    fn a_container_never_offers_its_own_address() {
        assert_eq!(
            pick("vibes.lan", &["vibes.lan", "10.0.0.5", "192.168.1.9"], true),
            ["192.168.1.9"]
        );
        assert_eq!(
            pick("vibes.lan", &["vibes.lan", "10.0.0.5"], true),
            ["vibes.lan"]
        );
    }

    #[test]
    fn without_any_address_the_name_is_left() {
        assert_eq!(
            pick("vibes.lan", &["vibes.lan", "127.0.0.1"], false),
            ["vibes.lan"]
        );
        assert_eq!(pick("vibes.lan", &[], false), ["vibes.lan"]);
    }
}
