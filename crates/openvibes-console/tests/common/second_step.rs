//! The password half of a sign-in with a second step, and a software
//! security key (WebAuthn, ES256, attestation "none") for the key tests.

use std::net::SocketAddr;

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
    response::Response,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openvibes_console::TrustedPeer;
use ring::{
    digest,
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::http::{ORIGIN, PASSWORD, body};

pub fn cookie(response: &Response, name: &str) -> Option<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with(name) && !v.contains("Max-Age=0"))
        .map(|v| v.split(';').next().unwrap().to_owned())
}

pub fn request(uri: &str, cookies: &str, csrf: &str, json: Option<Value>) -> Request<Body> {
    let address: SocketAddr = "127.0.0.1:4242".parse().unwrap();
    Request::builder()
        .method("POST")
        .uri(uri)
        .header(header::ORIGIN, ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("x-csrf-token", csrf)
        .header(header::COOKIE, cookies)
        .header(header::CONTENT_TYPE, "application/json")
        .extension(ConnectInfo(TrustedPeer::new(address)))
        .body(Body::from(json.unwrap_or(Value::Null).to_string()))
        .unwrap()
}

/// The password half: the login's answer, and the cookies the second step
/// sends (step and browser) with its CSRF token, when one is asked for.
pub struct Half {
    pub status: StatusCode,
    pub body: Value,
    pub session: Option<String>,
    pub step: Option<(String, String)>,
}

pub async fn password(router: &axum::Router, username: &str) -> Half {
    let preauth = router
        .clone()
        .oneshot(
            Request::get("/auth/v1/preauth")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let preauth_cookie = cookie(&preauth, "__Host-openvibes-preauth=").unwrap();
    let browser = cookie(&preauth, "__Host-openvibes-browser=").unwrap();
    let csrf = body(preauth).await["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let login = router
        .clone()
        .oneshot(request(
            "/auth/v1/login",
            &format!("{preauth_cookie}; {browser}"),
            &csrf,
            Some(json!({"username": username, "password": PASSWORD})),
        ))
        .await
        .unwrap();
    let status = login.status();
    let session = cookie(&login, "__Host-openvibes-session=");
    let step_cookie = cookie(&login, "__Host-openvibes-step=");
    let body = body(login).await;
    let step = step_cookie.map(|step| {
        let csrf = body["second_step"]["csrf_token"]
            .as_str()
            .unwrap()
            .to_owned();
        (format!("{step}; {browser}"), csrf)
    });
    Half {
        status,
        body,
        session,
        step,
    }
}

/// POSTs `json` within the second step.
pub async fn step_post(router: &axum::Router, half: &Half, uri: &str, json: Value) -> Response {
    let (cookies, csrf) = half.step.as_ref().unwrap();
    router
        .clone()
        .oneshot(request(uri, cookies, csrf, Some(json)))
        .await
        .unwrap()
}

/// A software security key: one P-256 credential and its counter.
pub struct SoftKey {
    pair: EcdsaKeyPair,
    pub id: Vec<u8>,
    counter: u32,
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A CBOR head: major type and length or value.
fn head(out: &mut Vec<u8>, major: u8, value: usize) {
    let major = major << 5;
    match value {
        0..=23 => out.push(major | value as u8),
        24..=255 => out.extend([major | 24, value as u8]),
        _ => {
            out.push(major | 25);
            out.extend((value as u16).to_be_bytes());
        }
    }
}

fn int(out: &mut Vec<u8>, value: i64) {
    if value >= 0 {
        head(out, 0, value as usize);
    } else {
        head(out, 1, (-1 - value) as usize);
    }
}

fn bytes(out: &mut Vec<u8>, data: &[u8]) {
    head(out, 2, data.len());
    out.extend(data);
}

fn text(out: &mut Vec<u8>, data: &str) {
    head(out, 3, data.len());
    out.extend(data.as_bytes());
}

fn client_data(kind: &str, challenge: &str) -> Vec<u8> {
    json!({"type": kind, "challenge": challenge, "origin": ORIGIN, "crossOrigin": false})
        .to_string()
        .into_bytes()
}

impl SoftKey {
    pub fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let id = digest::digest(&digest::SHA256, pkcs8.as_ref()).as_ref()[..16].to_vec();
        Self {
            pair,
            id,
            counter: 0,
        }
    }

    /// Authenticator data for the relying party: user present and verified.
    fn auth_data(&mut self, rp_id: &str, attested: bool) -> Vec<u8> {
        self.counter += 1;
        let mut data = digest::digest(&digest::SHA256, rp_id.as_bytes())
            .as_ref()
            .to_vec();
        data.push(if attested { 0x45 } else { 0x05 });
        data.extend(self.counter.to_be_bytes());
        if attested {
            data.extend([0; 16]);
            data.extend((self.id.len() as u16).to_be_bytes());
            data.extend(&self.id);
            let point = self.pair.public_key().as_ref();
            let mut cose = Vec::new();
            head(&mut cose, 5, 5);
            for (k, v) in [(1, 2), (3, -7), (-1, 1)] {
                int(&mut cose, k);
                int(&mut cose, v);
            }
            int(&mut cose, -2);
            bytes(&mut cose, &point[1..33]);
            int(&mut cose, -3);
            bytes(&mut cose, &point[33..65]);
            data.extend(cose);
        }
        data
    }

    /// The answer to `navigator.credentials.create()` with `options`.
    pub fn create(&mut self, options: &Value) -> Value {
        let rp_id = options["publicKey"]["rp"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        let mut attestation = Vec::new();
        head(&mut attestation, 5, 3);
        text(&mut attestation, "fmt");
        text(&mut attestation, "none");
        text(&mut attestation, "attStmt");
        head(&mut attestation, 5, 0);
        text(&mut attestation, "authData");
        let data = self.auth_data(&rp_id, true);
        bytes(&mut attestation, &data);
        json!({
            "id": b64(&self.id),
            "rawId": b64(&self.id),
            "type": "public-key",
            "response": {
                "attestationObject": b64(&attestation),
                "clientDataJSON": b64(&client_data("webauthn.create", challenge)),
            },
            "clientExtensionResults": {},
        })
    }

    /// The answer to `navigator.credentials.get()` with `options`.
    pub fn get(&mut self, options: &Value) -> Value {
        let rp_id = options["publicKey"]["rpId"].as_str().unwrap().to_owned();
        let challenge = options["publicKey"]["challenge"].as_str().unwrap();
        let data = self.auth_data(&rp_id, false);
        let client = client_data("webauthn.get", challenge);
        let mut signed = data.clone();
        signed.extend(digest::digest(&digest::SHA256, &client).as_ref());
        let signature = self.pair.sign(&SystemRandom::new(), &signed).unwrap();
        json!({
            "id": b64(&self.id),
            "rawId": b64(&self.id),
            "type": "public-key",
            "response": {
                "authenticatorData": b64(&data),
                "clientDataJSON": b64(&client),
                "signature": b64(signature.as_ref()),
                "userHandle": null,
            },
            "clientExtensionResults": {},
        })
    }
}
