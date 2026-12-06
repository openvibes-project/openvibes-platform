//! The agent install package: one shell script that installs and enrolls an
//! agent, the same on every host. Rendering is pure; the router supplies the
//! platform's name, root certificate, rule trust and the fleet token.

use std::fmt::Write as _;

/// A rule set's trust line, as the installer's `--rules` / `--alarm-rules`
/// take it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleTrust {
    /// Rule set id.
    pub set: String,
    /// Issuer key id.
    pub issuer: String,
    /// Public key, base64url (43 characters).
    pub key: String,
}

impl RuleTrust {
    fn valid(&self) -> bool {
        let id = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".:_-".contains(&b))
        };
        id(&self.set)
            && id(&self.issuer)
            && self.key.len() == 43
            && self
                .key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }

    fn arg(&self) -> String {
        format!("{},{},{}", self.set, self.issuer, self.key)
    }
}

/// What the package is built from.
#[derive(Clone, Debug)]
pub struct PackageSpec<'a> {
    /// The platform's name as agents reach it.
    pub platform: &'a str,
    /// Agent port on the platform.
    pub ingest_port: u16,
    /// Rule distribution port on the platform.
    pub distribution_port: u16,
    /// The root certificate agents trust, PEM.
    pub root_cert_pem: &'a str,
    /// Trust for the baseline rule set, when the platform serves it.
    pub rules: Option<RuleTrust>,
    /// Trust for the alarm rule set, when served (needs `rules`).
    pub alarm_rules: Option<RuleTrust>,
    /// The fleet enrollment token.
    pub token: &'a str,
    /// The SHA-256 of the installer this platform release carries (#391):
    /// with it, the command and the script fetch the installer from the
    /// platform and check it; without, they use the website's `install.sh`.
    pub installer_sha256: Option<&'a str>,
}

/// Why a package cannot be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageError {
    /// The platform name is not a host name or address.
    Platform,
    /// The root certificate is not a single valid certificate.
    RootCertificate,
    /// The token has characters a token never has.
    Token,
    /// A rule trust line is malformed.
    Rules,
    /// The installer's SHA-256 is not 64 lowercase hex digits.
    Installer,
}

const DEFAULT_INGEST_PORT: u16 = 18423;
const DEFAULT_DISTRIBUTION_PORT: u16 = 18424;

fn valid_platform(name: &str) -> bool {
    name.parse::<std::net::IpAddr>().is_ok()
        || (!name.is_empty()
            && name.len() <= 253
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
}

fn fingerprint(pem: &str) -> Option<String> {
    let digest = platform_pki::sha256_fingerprint(pem).ok()?;
    Some(
        digest
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// The installer command line the script runs (what `openvibes-admin agent
/// command` prints), with the token read from a variable, so it is not in a
/// process list longer than the installer needs it.
fn installer_args(spec: &PackageSpec<'_>, fingerprint: &str, token: &str) -> String {
    let platform = if spec.ingest_port == DEFAULT_INGEST_PORT {
        spec.platform.to_owned()
    } else {
        format!("{}:{}", spec.platform, spec.ingest_port)
    };
    let mut args =
        format!("--agent --platform {platform} --token {token} --ca-sha256 {fingerprint}");
    if let Some(rules) = &spec.rules {
        let _ = write!(args, " --rules {}", rules.arg());
        if spec.distribution_port != DEFAULT_DISTRIBUTION_PORT {
            let _ = write!(args, " --distribution-port {}", spec.distribution_port);
        }
        if let Some(alarms) = &spec.alarm_rules {
            let _ = write!(args, " --alarm-rules {}", alarms.arg());
        }
    }
    args
}

/// Checks the spec; the root certificate's fingerprint.
fn checked(spec: &PackageSpec<'_>) -> Result<String, PackageError> {
    if !valid_platform(spec.platform) {
        return Err(PackageError::Platform);
    }
    if spec.token.is_empty()
        || spec.token.len() > 128
        || !spec
            .token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PackageError::Token);
    }
    if spec
        .rules
        .iter()
        .chain(&spec.alarm_rules)
        .any(|r| !r.valid())
        || (spec.alarm_rules.is_some() && spec.rules.is_none())
    {
        return Err(PackageError::Rules);
    }
    if spec.installer_sha256.is_some_and(|sum| {
        sum.len() != 64
            || !sum
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        return Err(PackageError::Installer);
    }
    fingerprint(spec.root_cert_pem).ok_or(PackageError::RootCertificate)
}

/// The platform installer's arguments (`openvibes-agent-install`): those of
/// `install.sh --agent` without `--agent`, and the distribution port
/// whenever it is not the default (the packages come from there too).
fn platform_installer_args(spec: &PackageSpec<'_>, fingerprint: &str, token: &str) -> String {
    let platform = if spec.ingest_port == DEFAULT_INGEST_PORT {
        spec.platform.to_owned()
    } else {
        format!("{}:{}", spec.platform, spec.ingest_port)
    };
    let mut args = format!("--platform {platform} --token {token} --ca-sha256 {fingerprint}");
    if let Some(rules) = &spec.rules {
        let _ = write!(args, " --rules {}", rules.arg());
        if let Some(alarms) = &spec.alarm_rules {
            let _ = write!(args, " --alarm-rules {}", alarms.arg());
        }
    }
    if spec.distribution_port != DEFAULT_DISTRIBUTION_PORT {
        let _ = write!(args, " --distribution-port {}", spec.distribution_port);
    }
    args
}

/// The root certificate as one PEM block with `\n` written out, for
/// `printf '%b'`: only its own lines, so nothing else in the file is
/// carried. Base64 and the armour lines need no shell quoting inside single
/// quotes; `None` when a line holds anything else.
fn ca_escaped(pem: &str) -> Option<String> {
    let mut lines = Vec::new();
    let mut inside = false;
    for line in pem.lines().map(str::trim_end) {
        if line == "-----BEGIN CERTIFICATE-----" {
            inside = true;
        }
        if inside {
            lines.push(line);
            if line == "-----END CERTIFICATE-----" {
                break;
            }
        }
    }
    let ok = lines.len() > 2
        && lines.last() == Some(&"-----END CERTIFICATE-----")
        && lines[1..lines.len() - 1].iter().all(|l| {
            !l.is_empty()
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        });
    ok.then(|| format!("{}\\n", lines.join("\\n")))
}

/// Where the distribution service serves the installer (protocol P23).
fn installer_url(spec: &PackageSpec<'_>) -> String {
    let host = if spec.platform.contains(':') {
        format!("[{}]", spec.platform)
    } else {
        spec.platform.to_owned()
    };
    format!(
        "https://{host}:{}/v1/agent-packages/openvibes-agent-install",
        spec.distribution_port
    )
}

/// The one-line install command (what `openvibes-admin agent command`
/// prints), token inline: the console's Enrollment page offers it to copy.
/// The token's characters are checked, so it needs no shell quoting.
///
/// With the platform's installer (#391) nothing comes from the internet:
/// the line carries the platform's root certificate, so curl checks the
/// server before it sends the token (a config line on stdin, from the
/// shell's own `printf`, never in a process's arguments); `sha256sum` checks
/// the installer against its pinned SHA-256, and only then does it run.
pub fn command(spec: &PackageSpec<'_>) -> Result<String, PackageError> {
    let fingerprint = checked(spec)?;
    if let Some(sum) = spec.installer_sha256 {
        let ca = ca_escaped(spec.root_cert_pem).ok_or(PackageError::RootCertificate)?;
        return Ok(format!(
            "d=$(mktemp -d) && printf '%b' '{ca}' > \"$d/ca.pem\" && \
             printf 'user = \"enroll:{token}\"\\n' | curl -fsS -K - --cacert \"$d/ca.pem\" {url} -o \"$d/install\" && \
             echo \"{sum}  $d/install\" | sha256sum -c --quiet - && sudo sh \"$d/install\" {args}; rm -rf \"$d\"",
            token = spec.token,
            url = installer_url(spec),
            args = platform_installer_args(spec, &fingerprint, spec.token),
        ));
    }
    Ok(format!(
        "curl -fsSL https://openvibes-project.github.io/install.sh | sudo sh -s -- {}",
        installer_args(spec, &fingerprint, spec.token)
    ))
}

/// `https://host[:port]`, an IPv6 address in brackets.
fn platform_url(platform: &str, port: u16) -> String {
    let host = if platform.contains(':') {
        format!("[{platform}]")
    } else {
        platform.to_owned()
    };
    if port == DEFAULT_INGEST_PORT {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    }
}

/// The Windows install line (agent MSI, preview; #540), for PowerShell as
/// administrator in the folder holding the agent MSI and the CA saved as
/// `openvibes-platform-ca.crt` (the console's download, `/api/v1/agent-ca`),
/// which the MSI looks for beside itself:
/// no path in it, since a quoted path breaks `msiexec` from PowerShell when
/// it has a space, and the MSI takes the CA from beside itself, only if it
/// matches `PLATFORM_CA_SHA256` (agent #136), as `--ca-sha256` on Linux. `Out-Null`
/// makes PowerShell wait for `msiexec`. `None` when the distribution port is
/// not the default: the MSI has no setting for it yet, and a line without it
/// would point the agent at the wrong port.
pub fn windows_command(spec: &PackageSpec<'_>) -> Result<Option<String>, PackageError> {
    let fingerprint = checked(spec)?;
    if spec.distribution_port != DEFAULT_DISTRIBUTION_PORT {
        return Ok(None);
    }
    Ok(Some(format!(
        "msiexec /i (Get-Item .\\openvibes-agent-*-x64.msi).FullName /qn PLATFORM_URL={} \
         PLATFORM_CA_SHA256={fingerprint} ENROLLMENT_TOKEN={} | Out-Null",
        platform_url(spec.platform, spec.ingest_port),
        spec.token
    )))
}

/// The platform's CA for the console's download, checked as for the
/// installers (one valid certificate).
pub fn ca(spec: &PackageSpec<'_>) -> Result<String, PackageError> {
    checked(spec)?;
    Ok(spec.root_cert_pem.to_owned())
}

/// Renders the install script.
pub fn render(spec: &PackageSpec<'_>) -> Result<String, PackageError> {
    let fingerprint = checked(spec)?;
    if let Some(sum) = spec.installer_sha256 {
        let args = platform_installer_args(spec, &fingerprint, "\"$TOKEN\"");
        return Ok(format!(
            "#!/bin/sh\n\
             # OpenVIBES agent install package for {platform}.\n\
             # The same file installs and enrolls the agent on any number of hosts:\n\
             #   sudo sh {name}\n\
             # It holds the fleet enrollment token; keep the file private (mode 0600)\n\
             # and rotate the token in the console if it leaks. Everything comes from\n\
             # the platform: the installer, checked against its SHA-256, and the agent;\n\
             # curl checks the platform's certificate before it sends the token.\n\
             set -eu\n\
             if [ \"$(id -u)\" -ne 0 ]; then\n\
             \x20   echo 'run as root: sudo sh '\"$0\" >&2\n\
             \x20   exit 1\n\
             fi\n\
             TOKEN='{token}'\n\
             umask 077\n\
             work=$(mktemp -d)\n\
             trap 'rm -rf \"$work\"' EXIT\n\
             cat > \"$work/ca.pem\" <<'CA'\n{ca}CA\n\
             printf 'user = \"enroll:%s\"\\n' \"$TOKEN\" | curl -fsS -K - --cacert \"$work/ca.pem\" {url} -o \"$work/install\"\n\
             echo \"{sum}  $work/install\" | sha256sum -c --quiet -\n\
             sh \"$work/install\" {args}\n",
            platform = spec.platform,
            name = FILE_NAME,
            token = spec.token,
            url = installer_url(spec),
            ca = ca_escaped(spec.root_cert_pem)
                .ok_or(PackageError::RootCertificate)?
                .replace("\\n", "\n"),
        ));
    }
    let args = installer_args(spec, &fingerprint, "\"$TOKEN\"");
    Ok(format!(
        "#!/bin/sh\n\
         # OpenVIBES agent install package for {platform}.\n\
         # The same file installs and enrolls the agent on any number of hosts:\n\
         #   sudo sh {name}\n\
         # It holds the fleet enrollment token; keep the file private (mode 0600)\n\
         # and rotate the token in the console if it leaks.\n\
         set -eu\n\
         if [ \"$(id -u)\" -ne 0 ]; then\n\
         \x20   echo 'run as root: sudo sh '\"$0\" >&2\n\
         \x20   exit 1\n\
         fi\n\
         TOKEN='{token}'\n\
         umask 077\n\
         work=$(mktemp -d)\n\
         trap 'rm -rf \"$work\"' EXIT\n\
         curl -fsSL https://openvibes-project.github.io/install.sh -o \"$work/install.sh\"\n\
         sh \"$work/install.sh\" {args}\n",
        platform = spec.platform,
        name = FILE_NAME,
        token = spec.token,
    ))
}

/// The download's file name.
pub const FILE_NAME: &str = "openvibes-agent-install.sh";

#[cfg(test)]
mod tests {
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

    /// The console's copyable command is the line `openvibes-admin agent
    /// command` prints (setup/command_tests.rs), token inline.
    #[test]
    fn command_is_the_admin_cli_line() {
        let pem = root();
        let spec = PackageSpec {
            platform: "h.example",
            ingest_port: DEFAULT_INGEST_PORT,
            distribution_port: DEFAULT_DISTRIBUTION_PORT,
            root_cert_pem: &pem,
            rules: Some(trust("baseline")),
            alarm_rules: Some(trust("baseline-alarms")),
            token: "T0k",
            installer_sha256: None,
        };
        let fp = fingerprint(&pem).unwrap();
        let k = "A".repeat(43);
        assert_eq!(
            command(&spec).unwrap(),
            format!(
                "curl -fsSL https://openvibes-project.github.io/install.sh | sudo sh -s -- \
                 --agent --platform h.example --token T0k --ca-sha256 {fp} \
                 --rules baseline,issuer-1,{k} --alarm-rules baseline-alarms,issuer-1,{k}"
            )
        );
        let bad = PackageSpec {
            token: "x'y",
            installer_sha256: None,
            ..spec
        };
        assert_eq!(command(&bad), Err(PackageError::Token));
    }

    #[test]
    fn windows_line_has_no_path_and_names_the_ports() {
        let pem = root();
        let spec = PackageSpec {
            platform: "h.example",
            ingest_port: DEFAULT_INGEST_PORT,
            distribution_port: DEFAULT_DISTRIBUTION_PORT,
            root_cert_pem: &pem,
            rules: None,
            alarm_rules: None,
            token: "T0k",
            installer_sha256: None,
        };
        let fp = fingerprint(&pem).unwrap();
        assert_eq!(
            windows_command(&spec).unwrap().unwrap(),
            format!(
                "msiexec /i (Get-Item .\\openvibes-agent-*-x64.msi).FullName /qn \
                 PLATFORM_URL=https://h.example PLATFORM_CA_SHA256={fp} ENROLLMENT_TOKEN=T0k | Out-Null"
            )
        );
        let v6 = PackageSpec {
            platform: "fd00::5",
            ingest_port: 9000,
            ..spec.clone()
        };
        assert!(
            windows_command(&v6)
                .unwrap()
                .unwrap()
                .contains("PLATFORM_URL=https://[fd00::5]:9000 ")
        );
        let other_rules_port = PackageSpec {
            distribution_port: 9001,
            ..spec.clone()
        };
        assert_eq!(windows_command(&other_rules_port), Ok(None));
        assert_eq!(ca(&spec).unwrap(), pem);
        let bad = PackageSpec {
            token: "x y",
            installer_sha256: None,
            ..spec
        };
        assert_eq!(windows_command(&bad), Err(PackageError::Token));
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

    /// With the installer the platform carries (#391), the command and the
    /// script fetch it from the distribution service, check its pinned
    /// SHA-256, and only then run it; nothing from the internet.
    #[test]
    fn with_the_platform_installer_nothing_comes_from_the_internet() {
        let pem = root();
        let sum = "c".repeat(64);
        let spec = PackageSpec {
            platform: "h.example",
            ingest_port: DEFAULT_INGEST_PORT,
            distribution_port: 9443,
            root_cert_pem: &pem,
            rules: Some(trust("baseline")),
            alarm_rules: None,
            token: "T0k",
            installer_sha256: Some(&sum),
        };
        let fp = fingerprint(&pem).unwrap();
        let k = "A".repeat(43);
        let url = "https://h.example:9443/v1/agent-packages/openvibes-agent-install";
        assert_eq!(
            command(&spec).unwrap(),
            format!(
                "d=$(mktemp -d) && printf '%b' '{ca}' > \"$d/ca.pem\" && \
                 printf 'user = \"enroll:T0k\"\\n' | curl -fsS -K - --cacert \"$d/ca.pem\" {url} -o \"$d/install\" && \
                 echo \"{sum}  $d/install\" | sha256sum -c --quiet - && sudo sh \"$d/install\" \
                 --platform h.example --token T0k --ca-sha256 {fp} \
                 --rules baseline,issuer-1,{k} --distribution-port 9443; rm -rf \"$d\"",
                ca = ca_escaped(&pem).unwrap(),
            )
        );
        // curl checks the server against the platform's CA before the token
        // goes out: never -k.
        let line = command(&spec).unwrap();
        assert!(!line.contains("-fsSk") && !line.contains(" -k "), "{line}");
        let ca = ca_escaped(&pem).unwrap();
        assert!(ca.starts_with("-----BEGIN CERTIFICATE-----\\n"), "{ca}");
        assert!(ca.ends_with("-----END CERTIFICATE-----\\n"), "{ca}");
        assert!(!ca.contains('\'') && !ca.contains('\n'), "one quoted word");
        assert_eq!(ca_escaped("not a certificate"), None);
        assert_eq!(
            ca_escaped("-----BEGIN CERTIFICATE-----\nAB'C\n-----END CERTIFICATE-----\n"),
            None,
            "a quote never reaches the line"
        );
        let script = render(&spec).unwrap();
        assert!(!script.contains("github.io"), "{script}");
        assert!(!script.contains("-fsSk"), "{script}");
        assert!(
            script.contains(&format!(
                "curl -fsS -K - --cacert \"$work/ca.pem\" {url} -o"
            )),
            "{script}"
        );
        assert!(
            script.contains("<<'CA'\n-----BEGIN CERTIFICATE-----\n"),
            "{script}"
        );
        assert!(script.contains(&format!(
            "echo \"{sum}  $work/install\" | sha256sum -c --quiet -"
        )));
        assert!(
            script.contains("sh \"$work/install\" --platform h.example --token \"$TOKEN\" "),
            "{script}"
        );
        for bad in [
            "C".repeat(64),
            "c".repeat(63),
            format!("{}'", "c".repeat(63)),
        ] {
            let spec = PackageSpec {
                installer_sha256: Some(&bad),
                ..spec.clone()
            };
            assert_eq!(command(&spec), Err(PackageError::Installer), "{bad}");
        }
    }
}
