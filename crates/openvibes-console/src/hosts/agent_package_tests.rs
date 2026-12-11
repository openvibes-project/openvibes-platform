//! Tests of the install lines and the package's scripts.

use super::*;

fn root() -> String {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("key");
    let mut params = rcgen::CertificateParams::new(vec![]).expect("params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        rcgen::DnValue::Utf8String("Test root".into()),
    );
    params.self_signed(&key).expect("cert").pem()
}

fn trust(set: &str) -> RuleTrust {
    RuleTrust {
        set: set.into(),
        issuer: "issuer-1".into(),
        key: "A".repeat(43),
    }
}

#[test]
fn script_carries_the_fleet_token_and_installer_arguments() {
    let pem = root();
    let script = render(&PackageSpec {
        platform: "vibes.example.com",
        ingest_port: DEFAULT_INGEST_PORT,
        distribution_port: DEFAULT_DISTRIBUTION_PORT,
        root_cert_pem: &pem,
        rules: Some(trust("baseline")),
        alarm_rules: Some(trust("baseline-alarms")),
        token: "tok_en-123",
        installer_sha256: None,
    })
    .expect("renders");
    assert!(script.starts_with("#!/bin/sh\n"));
    assert!(script.contains("TOKEN='tok_en-123'"));
    assert!(script.contains("--platform vibes.example.com --token \"$TOKEN\" --ca-sha256 "));
    assert!(script.contains(" --rules baseline,issuer-1,"));
    assert!(script.contains(" --alarm-rules baseline-alarms,issuer-1,"));
    assert!(!script.contains("--distribution-port"));
}

#[test]
fn non_default_ports_are_named() {
    let pem = root();
    let script = render(&PackageSpec {
        platform: "10.0.0.5",
        ingest_port: 9000,
        distribution_port: 9001,
        root_cert_pem: &pem,
        rules: Some(trust("baseline")),
        alarm_rules: None,
        token: "abc",
        installer_sha256: None,
    })
    .expect("renders");
    assert!(script.contains("--platform 10.0.0.5:9000 "));
    assert!(script.contains("--distribution-port 9001"));
    assert!(!script.contains("--alarm-rules"));
}

#[test]
fn hostile_input_is_refused() {
    let pem = root();
    let base = PackageSpec {
        platform: "ok.example",
        ingest_port: DEFAULT_INGEST_PORT,
        distribution_port: DEFAULT_DISTRIBUTION_PORT,
        root_cert_pem: &pem,
        rules: None,
        alarm_rules: None,
        token: "abc",
        installer_sha256: None,
    };
    let bad = |spec: PackageSpec<'_>| render(&spec).expect_err("refused");
    assert_eq!(
        bad(PackageSpec {
            platform: "x; rm -rf /",
            ..base.clone()
        }),
        PackageError::Platform
    );
    assert_eq!(
        bad(PackageSpec {
            token: "a'$(id)",
            installer_sha256: None,
            ..base.clone()
        }),
        PackageError::Token
    );
    assert_eq!(
        bad(PackageSpec {
            root_cert_pem: "not a certificate",
            ..base.clone()
        }),
        PackageError::RootCertificate
    );
    assert_eq!(
        bad(PackageSpec {
            alarm_rules: Some(trust("baseline-alarms")),
            ..base.clone()
        }),
        PackageError::Rules
    );
    assert_eq!(
        bad(PackageSpec {
            rules: Some(RuleTrust {
                set: "a b".into(),
                ..trust("x")
            }),
            ..base
        }),
        PackageError::Rules
    );
}

/// With the installer the platform carries (#391), the script fetches it
/// from the distribution service, checks its pinned SHA-256, and only then
/// runs it; nothing from the internet.
#[test]
fn with_the_platform_installer_nothing_comes_from_the_internet() {
    let pem = root();
    let sum = "c".repeat(64);
    let spec = PackageSpec {
        platform: "h.example",
        distribution_port: 9443,
        rules: Some(trust("baseline")),
        installer_sha256: Some(&sum),
        ..line_spec(&pem)
    };
    let url = "https://h.example:9443/v1/agent-packages/openvibes-agent-install";
    let script = render(&spec).unwrap();
    assert!(!script.contains("github.io"), "{script}");
    // curl checks the server against the platform's CA before the token
    // goes out: never -k.
    assert!(
        !script.contains("-fsSk") && !script.contains(" -k "),
        "{script}"
    );
    for part in [
        format!("curl -fsS -K - --cacert \"$work/ca.pem\" {url} -o"),
        format!("<<'CA'\n{pem}CA\n"),
        format!("echo \"{sum}  $work/install\" | sha256sum -c --quiet -"),
        "sh \"$work/install\" --platform h.example --token \"$TOKEN\" ".to_owned(),
    ] {
        assert!(script.contains(&part), "{part} in {script}");
    }
    for bad in [
        "C".repeat(64),
        "c".repeat(63),
        format!("{}'", "c".repeat(63)),
    ] {
        let spec = PackageSpec {
            installer_sha256: Some(&bad),
            ..spec.clone()
        };
        assert_eq!(render(&spec), Err(PackageError::Installer), "{bad}");
    }
}

/// 32 bytes, as every standing token; starts with a dash, as one in 64 does.
const TOKEN: &str = "-bcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";

fn line_spec(pem: &str) -> PackageSpec<'_> {
    PackageSpec {
        platform: "192.168.1.50",
        ingest_port: DEFAULT_INGEST_PORT,
        distribution_port: DEFAULT_DISTRIBUTION_PORT,
        root_cert_pem: pem,
        rules: None,
        alarm_rules: None,
        token: TOKEN,
        installer_sha256: None,
    }
}

fn project(set: &str) -> RuleTrust {
    RuleTrust {
        set: set.into(),
        issuer: PROJECT_ISSUER.into(),
        key: PROJECT_KEY.into(),
    }
}

/// The website's installers take these apart (install.sh, install.ps1).
#[test]
fn the_lines_are_an_address_and_one_key() {
    let pem = root();
    let spec = PackageSpec {
        rules: Some(project("baseline")),
        alarm_rules: Some(project("baseline-alarms")),
        ..line_spec(&pem)
    };
    let line = linux_line(&spec).unwrap();
    let key = line
        .strip_prefix("curl -fsSL https://openvibes-project.github.io/install.sh | sudo sh -s -- 192.168.1.50 ")
        .unwrap_or_else(|| panic!("{line}"));
    assert_eq!(key.len(), 86, "{line}");
    assert_eq!(&key[..43], TOKEN);
    assert_eq!(
        URL_SAFE_NO_PAD.decode(&key[43..]).unwrap(),
        platform_pki::sha256_fingerprint(&pem).unwrap()
    );
    let line = windows_line(&spec).unwrap().unwrap();
    let key = line
        .strip_prefix("& ([scriptblock]::Create((irm https://openvibes-project.github.io/install.ps1))) 192.168.1.50 '")
        .and_then(|rest| rest.strip_suffix('\''))
        .unwrap_or_else(|| panic!("{line}"));
    assert_eq!(&key[..43], TOKEN);
    assert_eq!(
        URL_SAFE_NO_PAD.decode(&key[43..]).unwrap(),
        platform_pki::der_of(&pem).unwrap()
    );
    for token in ["T0k", "-bcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP'"] {
        let spec = PackageSpec {
            token,
            ..spec.clone()
        };
        assert_eq!(linux_line(&spec), Err(PackageError::Token));
        assert_eq!(windows_line(&spec), Err(PackageError::Token));
    }
}

#[test]
fn the_lines_name_only_what_an_agent_cannot_know() {
    let pem = root();
    let spec = PackageSpec {
        ingest_port: 18500,
        rules: Some(project("baseline")),
        alarm_rules: Some(trust("baseline-alarms")),
        ..line_spec(&pem)
    };
    let line = linux_line(&spec).unwrap();
    assert!(line.contains(" -- 192.168.1.50:18500 "), "{line}");
    let k = "A".repeat(43);
    assert!(
        line.ends_with(&format!(
            " --rules baseline,openvibes-1,{PROJECT_KEY} --alarm-rules baseline-alarms,issuer-1,{k}"
        )),
        "another signer's rules are named: {line}"
    );
    assert!(
        windows_line(&spec)
            .unwrap()
            .unwrap()
            .contains(" 192.168.1.50:18500 '")
    );
    let moved = PackageSpec {
        distribution_port: 18501,
        ..line_spec(&pem)
    };
    assert!(
        linux_line(&moved)
            .unwrap()
            .ends_with(" --distribution-port 18501")
    );
    assert_eq!(windows_line(&moved), Ok(None));
    assert_eq!(windows_script(&moved, "a.msi"), Ok(None));
}

#[test]
fn the_windows_script_installs_from_its_own_folder() {
    let pem = root();
    let spec = line_spec(&pem);
    let script = windows_script(&spec, "openvibes-agent-0.3.1-x64.msi")
        .unwrap()
        .unwrap();
    assert!(!script.contains('@') || script.starts_with("@echo off\r\n"));
    assert_eq!(
        script.matches('@').count(),
        1,
        "nothing left to fill in: {script}"
    );
    assert_eq!(script.matches('\n').count(), script.matches("\r\n").count());
    let fp = fingerprint(&pem).unwrap().replace(':', "");
    for part in [
        "set \"MSI=%~dp0openvibes-agent-0.3.1-x64.msi\"".to_owned(),
        format!(
            "PLATFORM_URL=https://192.168.1.50 PLATFORM_CA_SHA256={fp} ENROLLMENT_TOKEN={TOKEN}\r\n"
        ),
    ] {
        assert!(script.contains(&part), "{part} in {script}");
    }
    assert!(
        !script.contains("http://") && !script.contains("github"),
        "{script}"
    );
    let other = root();
    let bundle = format!("{pem}{other}");
    assert_eq!(
        ca_file(&PackageSpec {
            root_cert_pem: &bundle,
            ..spec
        })
        .unwrap(),
        pem,
        "its own certificate alone"
    );
}
