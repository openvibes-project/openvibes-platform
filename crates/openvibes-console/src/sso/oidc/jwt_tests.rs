//! The ID token check against tokens signed here with real keys.
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ring::{
    rand::SystemRandom,
    signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair},
};
use serde_json::{Value, json};

use super::{Expected, Jwk, key_for, verify};

/// A throwaway 2048-bit RSA key (PKCS#1 DER), made for these tests only.
const RSA_PKCS1: &str = "MIIEowIBAAKCAQEAsfIl8j/3qRgoiLJz75V2UU/T7LlWXpQiMds02C0+JcxgLxNSdRPHYSOK9xqTcwNf6+pfRnridaYFzaCYP9f7+3AP1JwOaaDlL7vuiXvjFdJkDz73cQZqMe8SJ3ujUAf4SeTuZ0srS6vdSrvA4Xa2VxyOLqlagahnwpkMUgKE4jgVsQVLTuADejDD/V3zm7rmExqX0t4VhH0jLaCK+2okBLPwRV6p64Syui7IjbF4YDe0d3z33ccF1haFQIWgMLX+wLOhM6VNKT1vtFhX21wcnfTD8XiZyTLwXHAXRr7PXabCP31jgqFM7TLjF+IEqnRHA4w5X+2BWXYOcAacQVRVHQIDAQABAoIBAAVtxo1tOQGk6HRWg2sjXhx4HmuksjdI9tZwDQeXsRjHSIZEeo8dVxzGJZLJMgc/1VuVxynX4mml8saK+Cd3JVYkCADxG48f7EC9pPb3ULPapcMBpVwX+WyZZ1j320E8DlhiHl7dis4wdFwiaG2d06LKjtDqyZrWjTHWkwBmg3DWVEOjm8Xm9YTYk2wlts8izAmIHtlL7RYgwcb2TgbZ6SY6VgIJ4s4B+MuhNbybt5ua8VJC3JzstXyl92fNT4FIljJR7GXkHpL4fZdrRH+rAYepTGm4fw2CRVPfQxcYzCFMRpUQbJqFqWJPK+e0NVU84DwrRg34/lu74Z8IlzkGjaECgYEA7c7D5qx/ttSWOj8gk4HkWsa1yEVAO4/IrFxITDYjFtjDCTTfzlDkea2VnTRX7+pk6Dx2HGZq1JdwKpFS6jphQnpM65BwhE9srgM+p5YYUwawZYTgetAR6yqZ2oYeZEOMdl0cZC36uLNp688bTySvDye90F67ZR56rTzG+V0ebCECgYEAv48MJse7vSRZNx6qmMmORCclkJ9uk/HNLUOmdMLU3Qh/dpxAT3AlZW7jPBTH7UqCIgr3zsO5pkzAJZmQaolDcTmdNwAVmeyeNLaBsopycUF2GhI2Iy0n9IrM+FhgPhsg36juldA8nmiN4ZvLPS9cccdyflAMxurwR8N/iWsgaX0CgYB+cEoOcrbw4bUCQSAz7YMZlL+APPm68Wbz5Zj3FG2xrwx776XzT2U7IMUEsZjz0b9XDxaJYRb5847Kwzu/l8ywiNAvCzwXzRbuqoD8n7xNIKhXQcAM7GYqkBr/agHss1GSeU0oIp5E5/ewTgyqFsoRF8M/b67ZQ8xcIY11dkI/oQKBgBrZkBh3cocmayLgt4TG65v96LQGxNcT03B+xPwkuvVoVYVojVMVIwi+rDclqohGI0tmQinHIWR/6YbbqXRlXQCn1LN63Yw/sEUvN6qw4S2iwU0SNGhl0e3i7qv4pzTNVKRE53w0PeruOMTgs3IWC10fWZr+2WugTqGgc2XtkBN5AoGBAL7GnCmuFFOPB7vEVhgPs5kTe7NE7QneU9Q1HIgrL75GB3SsrNzaAbHTB91+NAI8CCxNnMeXmEeK9iB8nsmjaL4QXdqhH3/EkR6f7EfhIHOC3hTgLzyBIOakl/DYzOY77+b8k6mFzpRCw+yhvc1nF5h8kvC5QgbcvTcZ5Zg0+gFp";

const NOW: i64 = 1_800_000_000;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn claims() -> Value {
    json!({
        "iss": "https://id.example.com/realms/lime",
        "aud": "openvibes",
        "sub": "f3c1a9e0",
        "exp": NOW + 300,
        "iat": NOW - 5,
        "nonce": "n-123",
        "groups": ["analysts"],
    })
}

fn expected() -> Expected<'static> {
    Expected {
        issuer: "https://id.example.com/realms/lime",
        client_id: "openvibes",
        nonce: "n-123",
        now: NOW,
    }
}

fn jwk(value: Value) -> Jwk {
    serde_json::from_value(value).unwrap()
}

/// A token over `claims` signed by `sign` with header `alg`/`kid`.
fn token(alg: &str, kid: &str, claims: &Value, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
    let head = b64(json!({"alg": alg, "kid": kid, "typ": "JWT"})
        .to_string()
        .as_bytes());
    let body = b64(claims.to_string().as_bytes());
    let message = format!("{head}.{body}");
    format!("{message}.{}", b64(&sign(message.as_bytes())))
}

fn ed25519() -> (Ed25519KeyPair, Jwk) {
    let rng = SystemRandom::new();
    let pair =
        Ed25519KeyPair::from_pkcs8(Ed25519KeyPair::generate_pkcs8(&rng).unwrap().as_ref()).unwrap();
    let key = jwk(
        json!({"kty": "OKP", "crv": "Ed25519", "kid": "ed", "x": b64(pair.public_key().as_ref())}),
    );
    (pair, key)
}

fn ed_token(pair: &Ed25519KeyPair, claims: &Value) -> String {
    token("EdDSA", "ed", claims, |m| pair.sign(m).as_ref().to_vec())
}

#[test]
fn a_good_token_from_each_kind_of_key_passes() {
    let (pair, key) = ed25519();
    let checked = verify(&ed_token(&pair, &claims()), &key, &expected()).unwrap();
    assert_eq!(checked["sub"], "f3c1a9e0");

    let rng = SystemRandom::new();
    let alg = &signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let ec = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
    let point = ec.public_key().as_ref();
    let key = jwk(
        json!({"kty": "EC", "crv": "P-256", "kid": "ec", "x": b64(&point[1..33]), "y": b64(&point[33..])}),
    );
    let t = token("ES256", "ec", &claims(), |m| {
        ec.sign(&rng, m).unwrap().as_ref().to_vec()
    });
    verify(&t, &key, &expected()).unwrap();

    let rsa = RsaKeyPair::from_der(&STANDARD.decode(RSA_PKCS1).unwrap()).unwrap();
    let public = signature::RsaPublicKeyComponents::<Vec<u8>>::from(rsa.public());
    let key = jwk(
        json!({"kty": "RSA", "kid": "rsa", "alg": "RS256", "n": b64(&public.n), "e": b64(&public.e)}),
    );
    let t = token("RS256", "rsa", &claims(), |m| {
        let mut sig = vec![0; rsa.public().modulus_len()];
        rsa.sign(&signature::RSA_PKCS1_SHA256, &rng, m, &mut sig)
            .unwrap();
        sig
    });
    verify(&t, &key, &expected()).unwrap();
    assert_eq!(
        key_for(&t, std::slice::from_ref(&key))
            .unwrap()
            .map(|k| k.kid.clone()),
        Some(Some("rsa".into()))
    );
}

#[test]
fn none_hmac_and_a_mismatched_key_are_refused() {
    let (pair, key) = ed25519();
    let good = ed_token(&pair, &claims());
    let body = good.split('.').nth(1).unwrap();
    let none = format!("{}.{body}.", b64(br#"{"alg":"none"}"#));
    assert_eq!(verify(&none, &key, &expected()), Err("bad_algorithm"));
    let hmac = format!("{}.{body}.c2ln", b64(br#"{"alg":"HS256","kid":"ed"}"#));
    assert_eq!(verify(&hmac, &key, &expected()), Err("bad_algorithm"));
    let (_, other) = ed25519();
    assert_eq!(verify(&good, &other, &expected()), Err("bad_signature"));
    // A body changed after signing.
    let mut changed = claims();
    changed["sub"] = "someone-else".into();
    let forged = format!(
        "{}.{}.{}",
        good.split('.').next().unwrap(),
        b64(changed.to_string().as_bytes()),
        good.split('.').nth(2).unwrap()
    );
    assert_eq!(verify(&forged, &key, &expected()), Err("bad_signature"));
    assert_eq!(
        verify("not.a.token.at-all", &key, &expected()),
        Err("invalid_token")
    );
}

#[test]
fn every_claim_check_has_its_reason() {
    let (pair, key) = ed25519();
    let cases: [(&str, Value, &str); 9] = [
        ("iss", json!("https://evil.example.com"), "wrong_issuer"),
        ("aud", json!("someone-else"), "wrong_audience"),
        ("aud", json!(["openvibes", "other"]), "wrong_audience"),
        ("exp", json!(NOW - 300), "expired"),
        ("exp", Value::Null, "expired"),
        ("iat", json!(NOW + 3600), "not_yet_valid"),
        ("nbf", json!(NOW + 3600), "not_yet_valid"),
        ("nonce", json!("replayed"), "wrong_nonce"),
        ("sub", json!(""), "invalid_token"),
    ];
    for (name, value, reason) in cases {
        let mut c = claims();
        c[name] = value;
        assert_eq!(
            verify(&ed_token(&pair, &c), &key, &expected()),
            Err(reason),
            "{name}"
        );
    }
    // Several audiences pass when azp names this client.
    let mut c = claims();
    c["aud"] = json!(["openvibes", "other"]);
    c["azp"] = json!("openvibes");
    assert!(verify(&ed_token(&pair, &c), &key, &expected()).is_ok());
}

#[test]
fn the_key_is_found_by_kid_or_as_the_only_one() {
    let (pair, key) = ed25519();
    let t = ed_token(&pair, &claims());
    let (_, mut other) = ed25519();
    other.kid = Some("other".into());
    assert!(
        key_for(&t, &[other.clone(), key.clone()])
            .unwrap()
            .is_some()
    );
    assert!(
        key_for(&t, &[other]).unwrap().is_none(),
        "unknown kid: fetch the keys again"
    );
}
