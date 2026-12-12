//! Behind a reverse proxy: which peers are the trusted proxy, and the
//! client address it forwards.

use std::{collections::HashSet, net::IpAddr, sync::Arc};

use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware,
    response::{IntoResponse, Response},
};
use platform_config::TrustedProxy;

use super::listeners::TrustedPeer;

/// Client address parsed from a header supplied by an authenticated proxy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TrustedProxyClient {
    pub source: Option<IpAddr>,
}

pub(super) struct TrustedProxyPeers {
    pub(super) addresses: Vec<TrustedProxy>,
    pub(super) uids: HashSet<u32>,
}

impl TrustedProxyPeers {
    /// Adds the client a trusted proxy names to its request; whether the
    /// peer is one. Anyone else's header is never read.
    fn mark(&self, request: &mut axum::extract::Request) -> bool {
        let trusted = request
            .extensions()
            .get::<ConnectInfo<TrustedPeer>>()
            .is_some_and(|ConnectInfo(peer)| peer.is_allowed(&self.addresses, &self.uids));
        if trusted {
            let source = forwarded_client(request.headers(), &self.addresses);
            request
                .extensions_mut()
                .insert(TrustedProxyClient { source });
        }
        trusted
    }
}

/// Reverse-proxy mode: only the trusted proxy may connect.
pub(super) async fn trusted_proxy_only(
    State(allowed): State<Arc<TrustedProxyPeers>>,
    mut request: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    if allowed.mark(&mut request) {
        next.run(request).await
    } else {
        let mut response = StatusCode::FORBIDDEN.into_response();
        response
            .headers_mut()
            .insert("cache-control", HeaderValue::from_static("no-store"));
        response
    }
}

/// Direct TLS: anyone may connect; a trusted proxy's client is taken (#749).
pub(super) async fn proxied_client(
    State(allowed): State<Arc<TrustedProxyPeers>>,
    mut request: axum::extract::Request,
    next: middleware::Next,
) -> Response {
    allowed.mark(&mut request);
    next.run(request).await
}

/// The last address in `X-Forwarded-For` that is not a trusted proxy's own:
/// each proxy adds the peer it saw at the end, so what is before the last
/// untrusted one may be made up. When all are proxies, the first of them
/// (someone on a proxy's machine). `None` when an entry up to there is not
/// an address.
fn forwarded_client(headers: &HeaderMap, proxies: &[TrustedProxy]) -> Option<IpAddr> {
    let mut first = None;
    for value in headers.get_all("x-forwarded-for").iter().rev() {
        for hop in value.to_str().ok()?.rsplit(',') {
            let hop = hop.trim().parse::<IpAddr>().ok()?.to_canonical();
            if !proxies.iter().any(|proxy| proxy.contains(hop)) {
                return Some(hop);
            }
            first = Some(hop);
        }
    }
    first
}

#[cfg(test)]
mod tests {
    use super::forwarded_client;
    use axum::http::{HeaderMap, HeaderValue};

    /// The client for these headers, with the proxies 10.0.0.2 and
    /// 10.9.0.0/24.
    fn client(values: &[&str]) -> Option<String> {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append("x-forwarded-for", HeaderValue::from_str(value).unwrap());
        }
        let proxies = ["10.0.0.2", "10.9.0.0/24"].map(|p| p.parse().unwrap());
        forwarded_client(&headers, &proxies).map(|ip| ip.to_string())
    }

    #[test]
    fn the_last_address_that_is_not_a_proxy_is_the_client() {
        let is = |values: &[&str], want: &str| {
            assert_eq!(client(values).as_deref(), Some(want), "{values:?}");
        };
        is(&["192.0.2.8, 198.51.100.4"], "198.51.100.4");
        is(&["198.51.100.23", "192.0.2.8"], "192.0.2.8");
        is(&["1.1.1.1, 192.0.2.8, 10.9.0.7, 10.0.0.2"], "192.0.2.8");
        is(&["1.1.1.1, 192.0.2.8", "10.9.0.7"], "192.0.2.8");
        is(&["::ffff:192.0.2.8"], "192.0.2.8");
        is(&["10.9.0.9, 10.0.0.2"], "10.9.0.9");
    }

    #[test]
    fn an_entry_that_is_not_an_address_names_no_one() {
        assert_eq!(client(&[]), None);
        assert_eq!(client(&["host.invalid"]), None);
        assert_eq!(client(&["192.0.2.8, invalid"]), None);
        assert_eq!(client(&["192.0.2.8, "]), None);
        assert_eq!(client(&["192.0.2.8, unknown, 10.0.0.2"]), None);
    }

    /// Who the audit log names for a request from `peer` claiming to come
    /// from 192.0.2.8, on a console with direct TLS that trusts 10.0.0.2.
    async fn named(peer: &str) -> String {
        use crate::TrustedPeer;
        use axum::{Router, body::Body, extract::ConnectInfo, http::Extensions, routing::get};
        use tower::ServiceExt;
        let proxies = std::sync::Arc::new(super::TrustedProxyPeers {
            addresses: vec!["10.0.0.2".parse().unwrap()],
            uids: Default::default(),
        });
        let who = |extensions: Extensions| async move {
            crate::access::issue::audit_source(&extensions).unwrap()
        };
        let response = Router::new()
            .route("/", get(who))
            .layer(axum::middleware::from_fn_with_state(
                proxies,
                super::proxied_client,
            ))
            .oneshot(
                axum::http::Request::get("/")
                    .header("x-forwarded-for", "192.0.2.8")
                    .extension(ConnectInfo(TrustedPeer::new(peer.parse().unwrap())))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "anyone may connect");
        let body = axum::body::to_bytes(response.into_body(), 100).await;
        String::from_utf8(body.unwrap().to_vec()).unwrap()
    }

    #[tokio::test]
    async fn only_the_trusted_proxys_word_is_taken() {
        assert_eq!(named("10.0.0.2:40000").await, "192.0.2.8");
        assert_eq!(named("[::ffff:10.0.0.2]:40000").await, "192.0.2.8");
        assert_eq!(named("10.0.0.3:40000").await, "10.0.0.3");
        assert_eq!(named("[::ffff:10.0.0.3]:40000").await, "10.0.0.3");
    }
}
