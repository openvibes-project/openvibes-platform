use platform_settings::{Kind, all, find};
use serde_json::json;

#[test]
fn keys_are_unique_and_shaped_like_the_table_allows() {
    let keys: Vec<&str> = all().map(|d| d.key).collect();
    for key in &keys {
        // console_settings.key: ^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$
        assert!(key.contains('.'), "{key}");
        assert!(
            key.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.'),
            "{key}"
        );
        assert!(key.as_bytes()[0].is_ascii_lowercase(), "{key}");
    }
    let mut sorted = keys.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), keys.len());
}

#[test]
fn every_default_passes_its_own_check() {
    for definition in all().filter(|d| !d.is_secret()) {
        assert_eq!(
            definition.check(&definition.default_value()),
            Ok(()),
            "{}",
            definition.key
        );
    }
}

#[test]
fn a_secret_has_no_default_and_must_be_one_clean_line() {
    let key = find("vulns.nvd_api_key").unwrap();
    assert!(matches!(key.kind, Kind::Secret));
    assert!(key.default_value().is_null());
    assert!(key.check(&json!("abc-123")).is_ok());
    for bad in [
        json!(""),
        json!("a b"),
        json!("a\nb"),
        json!("kéy"),
        json!("x".repeat(513)),
        json!(7),
    ] {
        assert!(key.check(&bad).is_err(), "{bad}");
    }
}

#[test]
fn urls_must_be_https_or_empty_where_empty_turns_the_source_off() {
    let kev = find("vulns.kev_url").unwrap();
    for good in [
        "",
        "https://example.org/kev.json",
        "http://127.0.0.1:8080/x",
        "http://localhost/x",
    ] {
        assert!(kev.check(&json!(good)).is_ok(), "{good}");
    }
    for bad in [
        "http://example.org/x",
        "ftp://x",
        "https://",
        "https://a b",
        "example.org",
        "http://127.0.0.1.evil.org/x",
    ] {
        assert!(kev.check(&json!(bad)).is_err(), "{bad}");
    }
    let mirror = find("vulns.metalink_url").unwrap();
    assert!(mirror.check(&json!("")).is_err());
}

#[test]
fn the_proxy_may_be_empty_or_http() {
    let proxy = find("vulns.proxy_url").unwrap();
    for good in ["", "http://proxy.example:3128", "https://proxy.example"] {
        assert!(proxy.check(&json!(good)).is_ok(), "{good}");
    }
    assert!(proxy.check(&json!("socks5://p:1")).is_err());
}

#[test]
fn the_interval_and_sizes_have_ranges() {
    let every = find("vulns.check_interval_minutes").unwrap();
    assert!(every.check(&json!(15)).is_ok() && every.check(&json!(1440)).is_ok());
    assert!(every.check(&json!(14)).is_err() && every.check(&json!(1441)).is_err());
    assert!(every.check(&json!("60")).is_err());
    assert!(find("vulns.arch").unwrap().check(&json!("x86 64")).is_err());
    assert!(find("vulns.arch").unwrap().check(&json!("aarch64")).is_ok());
}

#[test]
fn the_consoles_own_settings_are_still_there() {
    assert!(find("suppressions.require_approval").is_some());
    assert!(
        find("sso.remove_inactive_days")
            .unwrap()
            .check(&json!(3651))
            .is_err()
    );
}

#[test]
fn an_address_may_not_carry_a_user_name_and_password() {
    let proxy = find("vulns.proxy_url").unwrap();
    assert!(proxy.check(&json!("http://proxy.example:3128")).is_ok());
    for bad in [
        "http://user:pass@proxy.example:3128",
        "https://u@proxy.example",
    ] {
        assert!(proxy.check(&json!(bad)).is_err(), "{bad}");
    }
    let kev = find("vulns.kev_url").unwrap();
    assert!(
        kev.check(&json!("https://user:pw@example.org/kev.json"))
            .is_err()
    );
    // an @ in the path is not credentials
    assert!(kev.check(&json!("https://example.org/a@b.json")).is_ok());
}

#[test]
fn a_choice_accepts_only_its_words() {
    let profile = find("assistant.profile").unwrap();
    assert_eq!(profile.options(), Some(&["small", "medium", "large"][..]));
    assert_eq!(profile.default_value(), json!("small"));
    assert_eq!(profile.kind_name(), "choice");
    for good in ["small", "medium", "large"] {
        assert!(profile.check(&json!(good)).is_ok(), "{good}");
    }
    for bad in [json!("huge"), json!(""), json!(1), json!(null)] {
        assert!(profile.check(&bad).is_err(), "{bad}");
    }
    assert!(find("vulns.arch").unwrap().options().is_none());
}

#[test]
fn the_assistant_key_is_a_secret_and_the_address_may_be_http() {
    assert!(find("assistant.backend.api_key").unwrap().is_secret());
    let url = find("assistant.backend.url").unwrap();
    for good in ["", "http://127.0.0.1:8080/v1", "https://llm.example/v1"] {
        assert!(url.check(&json!(good)).is_ok(), "{good}");
    }
    for bad in ["ftp://x", "llm.example", "http://u:p@h/v1", "http://a b"] {
        assert!(url.check(&json!(bad)).is_err(), "{bad}");
    }
}

#[test]
fn certificate_text_holds_up_to_three_pem_blocks_and_nothing_else() {
    let certificates = find("sso.idp_certificates").unwrap();
    let block = "-----BEGIN CERTIFICATE-----\nAAAA\nBBBB==\n-----END CERTIFICATE-----";
    assert!(certificates.check(&json!("")).is_ok());
    assert!(certificates.check(&json!(block)).is_ok());
    assert!(
        certificates
            .check(&json!(format!("{block}\n{block}\n{block}\n")))
            .is_ok()
    );
    for bad in [
        format!("{block}\n{block}\n{block}\n{block}"),
        "-----BEGIN CERTIFICATE-----\nAAAA".to_string(),
        "hello".to_string(),
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----".to_string(),
        "-----BEGIN CERTIFICATE-----\nAA AA!\n-----END CERTIFICATE-----".to_string(),
        "x".repeat(20_000),
    ] {
        assert!(certificates.check(&json!(bad)).is_err(), "{bad}");
    }
    assert!(find("sso.enabled").unwrap().check(&json!(true)).is_ok());
    assert!(
        find("sso.idp_sso_url")
            .unwrap()
            .check(&json!("http://idp.example"))
            .is_err()
    );
}

#[test]
fn two_step_roles_are_role_ids_separated_by_commas() {
    let roles = find("two_step.required_roles").unwrap();
    for good in ["", "admin", "admin,analyst", "soc_lead,admin2"] {
        assert!(roles.check(&json!(good)).is_ok(), "{good}");
    }
    for bad in [
        "Admin",
        "admin,",
        ",admin",
        "admin analyst",
        "1admin",
        "a-b",
    ] {
        assert!(roles.check(&json!(bad)).is_err(), "{bad}");
    }
    let required = find("two_step.required").unwrap();
    assert_eq!(required.default_value(), json!("nobody"));
    assert_eq!(
        find("sso.password_signin").unwrap().default_value(),
        json!(true)
    );
    for key in ["two_step.apps", "two_step.keys"] {
        assert_eq!(find(key).unwrap().default_value(), json!(true), "{key}");
    }
}
