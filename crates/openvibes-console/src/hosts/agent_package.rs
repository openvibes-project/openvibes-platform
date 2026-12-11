//! Installing agents from the console (#747): the short lines for Linux and
//! Windows, and the install package's two scripts. Each is the same on every
//! host. Rendering is pure; the router supplies the platform's address, root
//! certificate, rule trust and the fleet token.

use std::fmt::Write as _;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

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

    /// Whether agents trust it with nothing in their config: the project's
    /// own sets and key are built in (protocol P20).
    fn built_in(&self) -> bool {
        self.issuer == PROJECT_ISSUER && self.key == PROJECT_KEY
    }

    fn arg(&self) -> String {
        format!("{},{},{}", self.set, self.issuer, self.key)
    }
}

/// What the package is built from.
#[derive(Clone, Debug)]
pub struct PackageSpec<'a> {
    /// The address agents connect to (decision #766); a name only when the
    /// platform knows no address of its own.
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
    /// with it, the package fetches the installer from the platform and
    /// checks it; without, it uses the website's `install.sh`.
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

/// The OpenVIBES project's rule key, as the agent has it built in.
const PROJECT_ISSUER: &str = "openvibes-1";
const PROJECT_KEY: &str = "pKYklRzoYShX_heLdRF9-2opdn36L-L1__T_ZdfvW3I";

const SITE: &str = "https://openvibes-project.github.io";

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
    let platform = platform_arg(spec);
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
    let platform = platform_arg(spec);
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

/// `address[:port]`, as the installers take the platform.
fn platform_arg(spec: &PackageSpec<'_>) -> String {
    if spec.ingest_port == DEFAULT_INGEST_PORT {
        spec.platform.to_owned()
    } else {
        format!("{}:{}", spec.platform, spec.ingest_port)
    }
}

/// What both short lines' key starts with: the enrollment token, whose
/// length (43 characters, 32 bytes) tells the installers where it ends.
fn key_token<'a>(spec: &PackageSpec<'a>) -> Result<&'a str, PackageError> {
    match URL_SAFE_NO_PAD.decode(spec.token) {
        Ok(bytes) if bytes.len() == 32 => Ok(spec.token),
        _ => Err(PackageError::Token),
    }
}

/// The line that installs an agent on Linux from the internet: the address
/// and one key, the token and the SHA-256 of the platform's CA. Rule sets
/// are named only when they are not the project's own, ports only when they
/// are not the defaults.
pub fn linux_line(spec: &PackageSpec<'_>) -> Result<String, PackageError> {
    checked(spec)?;
    let digest = platform_pki::sha256_fingerprint(spec.root_cert_pem)
        .map_err(|_| PackageError::RootCertificate)?;
    let mut line = format!(
        "curl -fsSL {SITE}/install.sh | sudo sh -s -- {} {}{}",
        platform_arg(spec),
        key_token(spec)?,
        URL_SAFE_NO_PAD.encode(digest)
    );
    if let Some(rules) = &spec.rules
        && !(rules.built_in() && spec.alarm_rules.as_ref().is_none_or(RuleTrust::built_in))
    {
        let _ = write!(line, " --rules {}", rules.arg());
        if let Some(alarms) = &spec.alarm_rules {
            let _ = write!(line, " --alarm-rules {}", alarms.arg());
        }
    }
    if spec.distribution_port != DEFAULT_DISTRIBUTION_PORT {
        let _ = write!(line, " --distribution-port {}", spec.distribution_port);
    }
    Ok(line)
}

/// The same for Windows, for PowerShell as administrator. Its key carries
/// the whole CA certificate: Windows before 11 and Server 2022 has no TLS
/// 1.3, so the script cannot fetch it from the platform. A script block
/// runs under every execution policy; the quotes keep a key that starts with
/// `-` from being read as a parameter. `None` when the distribution port is
/// not the default: the MSI has no setting for it yet.
pub fn windows_line(spec: &PackageSpec<'_>) -> Result<Option<String>, PackageError> {
    checked(spec)?;
    if spec.distribution_port != DEFAULT_DISTRIBUTION_PORT {
        return Ok(None);
    }
    Ok(Some(format!(
        "& ([scriptblock]::Create((irm {SITE}/install.ps1))) {} '{}{}'",
        platform_arg(spec),
        key_token(spec)?,
        URL_SAFE_NO_PAD.encode(ca_der(spec)?)
    )))
}

fn ca_der(spec: &PackageSpec<'_>) -> Result<Vec<u8>, PackageError> {
    platform_pki::der_of(spec.root_cert_pem).map_err(|_| PackageError::RootCertificate)
}

/// The platform's CA as a file: its own certificate and nothing else.
pub fn ca_file(spec: &PackageSpec<'_>) -> Result<String, PackageError> {
    platform_pki::first_certificate(spec.root_cert_pem).map_err(|_| PackageError::RootCertificate)
}

/// The package's Windows script: `msi` and the CA from its own folder, so
/// nothing from the internet. It asks for administrator rights itself.
/// `/q` (deployment tools) never asks, waits or elevates. `None` as for
/// [`windows_line`]. CRLF: cmd misreads labels without it.
pub fn windows_script(spec: &PackageSpec<'_>, msi: &str) -> Result<Option<String>, PackageError> {
    let fingerprint = checked(spec)?;
    if spec.distribution_port != DEFAULT_DISTRIBUTION_PORT {
        return Ok(None);
    }
    let script = WINDOWS_SCRIPT
        .replace("@MSI@", msi)
        .replace("@CA@", CA_FILE_NAME)
        .replace("@URL@", &platform_url(spec.platform, spec.ingest_port))
        .replace("@FINGERPRINT@", &fingerprint.replace(':', ""))
        .replace("@TOKEN@", spec.token);
    Ok(Some(script.replace('\n', "\r\n")))
}

const WINDOWS_SCRIPT: &str = include_str!("install-windows.cmd");

/// Renders the package's Linux script.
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
            name = LINUX_NAME,
            token = spec.token,
            url = installer_url(spec),
            ca = ca_file(spec)?,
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
        name = LINUX_NAME,
        token = spec.token,
    ))
}

/// The Linux script's name in the package.
pub const LINUX_NAME: &str = "install-linux.sh";
/// The Windows script's name in the package.
pub const WINDOWS_NAME: &str = "install-windows.cmd";
/// The CA's name in the package: the MSI looks for it beside itself.
pub const CA_FILE_NAME: &str = "openvibes-platform-ca.crt";

#[cfg(test)]
#[path = "agent_package_tests.rs"]
mod tests;
