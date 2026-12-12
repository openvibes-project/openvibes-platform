//! A reverse proxy whose word is taken for where a request came from
//! (#749): an address or a network, shared by the console, which checks
//! peers against it, and the admin tool, which checks what is typed.

use std::{fmt, net::IpAddr, str::FromStr};

use serde::Deserialize;

/// The shortest network prefix accepted. A wider network (`0.0.0.0/0`)
/// would take anyone's word.
const MIN_PREFIX: u8 = 8;

/// Most entries a list may hold.
pub const MAX_TRUSTED_PROXIES: usize = 64;

/// `ADDRESS` or `ADDRESS/PREFIX`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(try_from = "String")]
pub struct TrustedProxy {
    address: IpAddr,
    prefix: u8,
}

/// Why a text is not a [`TrustedProxy`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustedProxyError {
    /// Not an IP address, or not `ADDRESS/PREFIX`.
    Invalid,
    /// A network wider than `/8`.
    TooWide,
}

impl fmt::Display for TrustedProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "an IP address or a network, such as 192.168.1.20 or 10.0.0.0/24",
            Self::TooWide => "a network of /8 or smaller: a wider one would believe anyone",
        })
    }
}

impl std::error::Error for TrustedProxyError {}

fn width(address: IpAddr) -> u8 {
    if address.is_ipv4() { 32 } else { 128 }
}

/// The address as a number, at the top of 128 bits.
fn bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(v4) => u128::from(v4.to_bits()) << 96,
        IpAddr::V6(v6) => v6.to_bits(),
    }
}

impl TrustedProxy {
    /// Whether `peer` is this address or in this network. An IPv4 peer on a
    /// socket open for both families (`::ffff:192.0.2.1`) counts as IPv4.
    pub fn contains(&self, peer: IpAddr) -> bool {
        let peer = peer.to_canonical();
        // The prefix is at least 8, so the shift stays below 128.
        peer.is_ipv4() == self.address.is_ipv4()
            && (bits(peer) ^ bits(self.address)) >> (128 - u32::from(self.prefix)) == 0
    }

    /// Whether every address in it is this machine's own.
    pub fn is_loopback(&self) -> bool {
        self.address.is_loopback() && (self.address.is_ipv4() || self.prefix == 128)
    }
}

impl FromStr for TrustedProxy {
    type Err = TrustedProxyError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().map_err(|_| TrustedProxyError::Invalid)?;
        // `::ffff:192.0.2.1` would never match: peers are compared as IPv4.
        if address != address.to_canonical() {
            return Err(TrustedProxyError::Invalid);
        }
        let prefix = match prefix {
            None => width(address),
            Some(prefix) => prefix
                .parse()
                .ok()
                .filter(|p| *p <= width(address))
                .ok_or(TrustedProxyError::Invalid)?,
        };
        if prefix < MIN_PREFIX {
            return Err(TrustedProxyError::TooWide);
        }
        Ok(Self { address, prefix })
    }
}

impl TryFrom<String> for TrustedProxy {
    type Error = TrustedProxyError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(text: &str) -> TrustedProxy {
        text.parse().unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_address_is_only_itself() {
        let one = proxy("192.168.1.20");
        assert!(one.contains(ip("192.168.1.20")));
        assert!(one.contains(ip("::ffff:192.168.1.20")), "a socket for both");
        assert!(!one.contains(ip("192.168.1.21")));
        let six = proxy("2001:db8::1");
        assert!(six.contains(ip("2001:db8::1")));
        assert!(!six.contains(ip("2001:db8::2")));
    }

    #[test]
    fn a_network_is_every_address_in_it() {
        let net = proxy("10.1.2.3/24");
        assert!(net.contains(ip("10.1.2.0")) && net.contains(ip("10.1.2.255")));
        assert!(!net.contains(ip("10.1.3.0")));
        assert!(!net.contains(ip("a01:200::")), "the same bits, as IPv6");
        assert!(proxy("10.0.0.0/8").contains(ip("10.255.0.1")));
        let six = proxy("fd00:1::/32");
        assert!(six.contains(ip("fd00:1:ffff::9")) && !six.contains(ip("fd00:2::1")));
    }

    #[test]
    fn what_would_believe_anyone_or_no_one_is_refused() {
        for wide in ["0.0.0.0/0", "::/0", "128.0.0.0/1", "10.0.0.0/7", "2000::/3"] {
            assert_eq!(
                wide.parse::<TrustedProxy>(),
                Err(TrustedProxyError::TooWide)
            );
        }
        for bad in [
            "",
            "proxy.lan",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/-1",
            "10.0.0",
            "::1/129",
            "::ffff:10.0.0.1",
            "10.0.0.1 ",
            "10.0.0.1:443",
        ] {
            assert_eq!(
                bad.parse::<TrustedProxy>(),
                Err(TrustedProxyError::Invalid),
                "{bad}"
            );
        }
    }

    #[test]
    fn loopback_is_this_machine_only() {
        assert!(proxy("127.0.0.1").is_loopback() && proxy("::1").is_loopback());
        assert!(!proxy("10.0.0.1").is_loopback() && !proxy("::1/64").is_loopback());
    }
}
