use serde_json::Value;

/// When a changed value reaches the service that uses it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Applies {
    /// Within about a minute, without a restart.
    Live,
    /// At the service's next start.
    Restart,
}

/// What a text setting must look like.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Text {
    /// An HTTPS address.
    HttpsUrl,
    /// An HTTPS address; empty turns the source off.
    HttpsUrlOrEmpty,
    /// An `http://` or `https://` address; empty means none.
    ProxyOrEmpty,
    /// An architecture name such as `x86_64`.
    Arch,
    /// An `http://` or `https://` address; empty means none.
    HttpUrlOrEmpty,
    /// One line of text without spaces; empty means none.
    Plain,
    /// Up to three PEM certificates (several lines); empty means none.
    CertificatesOrEmpty,
    /// Role ids separated by commas; empty means none.
    RoleListOrEmpty,
}

/// A setting's type and limits.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// On or off.
    Bool {
        /// The value when nobody changed it.
        default: bool,
    },
    /// A whole number.
    Int {
        /// Smallest value.
        min: i64,
        /// Largest value.
        max: i64,
        /// The value when nobody changed it.
        default: i64,
    },
    /// A line of text.
    Text {
        /// What it must look like.
        check: Text,
        /// The value when nobody changed it (the service's built-in one).
        default: &'static str,
    },
    /// One of a fixed list of words.
    Choice {
        /// The allowed values, in display order.
        options: &'static [&'static str],
        /// The value when nobody changed it.
        default: &'static str,
    },
    /// A secret: stored apart, never shown again.
    Secret,
}

/// One setting.
#[derive(Clone, Copy, Debug)]
pub struct Definition {
    /// The key, such as `vulns.check_interval_minutes`.
    pub key: &'static str,
    /// The section it is shown under.
    pub section: &'static str,
    /// Short name.
    pub label: &'static str,
    /// One-sentence explanation.
    pub help: &'static str,
    /// Its type.
    pub kind: Kind,
    /// When a change reaches the service.
    pub applies: Applies,
}

const MAX_TEXT: usize = 2048;
const MAX_SECRET: usize = 512;

impl Definition {
    /// The default as JSON; a secret has none.
    #[must_use]
    pub fn default_value(&self) -> Value {
        match self.kind {
            Kind::Bool { default } => default.into(),
            Kind::Int { default, .. } => default.into(),
            Kind::Text { default, .. } | Kind::Choice { default, .. } => default.into(),
            Kind::Secret => Value::Null,
        }
    }

    /// The allowed words of a choice.
    #[must_use]
    pub fn options(&self) -> Option<&'static [&'static str]> {
        match self.kind {
            Kind::Choice { options, .. } => Some(options),
            _ => None,
        }
    }

    /// Whether this setting is a secret.
    #[must_use]
    pub fn is_secret(&self) -> bool {
        matches!(self.kind, Kind::Secret)
    }

    /// The kind's name in the API.
    #[must_use]
    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            Kind::Bool { .. } => "bool",
            Kind::Int { .. } => "int",
            Kind::Text { .. } => "text",
            Kind::Choice { .. } => "choice",
            Kind::Secret => "secret",
        }
    }

    /// Whether `value` fits this setting's type and range.
    ///
    /// # Errors
    /// The words to show next to the field.
    pub fn check(&self, value: &Value) -> Result<(), String> {
        match self.kind {
            Kind::Bool { .. } if value.is_boolean() => Ok(()),
            Kind::Bool { .. } => Err("Use true or false".into()),
            Kind::Int { min, max, .. } => match value.as_i64() {
                Some(n) if (min..=max).contains(&n) => Ok(()),
                _ => Err(format!("Use a whole number from {min} to {max}")),
            },
            Kind::Text { check, .. } => match value.as_str() {
                Some(text) => check_text(check, text),
                None => Err("Use text".into()),
            },
            Kind::Choice { options, .. } => match value.as_str() {
                Some(text) if options.contains(&text) => Ok(()),
                _ => Err(format!("Use one of: {}", options.join(", "))),
            },
            Kind::Secret => match value.as_str() {
                Some("") => Err("Type the value, or remove it".into()),
                // A key goes into an HTTP header: visible ASCII only.
                Some(text)
                    if text.len() > MAX_SECRET || !text.bytes().all(|b| b.is_ascii_graphic()) =>
                {
                    Err(
                        "Use letters, digits and symbols without spaces, at most 512 characters"
                            .into(),
                    )
                }
                Some(_) => Ok(()),
                None => Err("Use text".into()),
            },
        }
    }
}

fn check_text(check: Text, text: &str) -> Result<(), String> {
    if check == Text::CertificatesOrEmpty {
        return check_certificates(text);
    }
    if text.len() > MAX_TEXT || text.chars().any(|c| c.is_control() || c == ' ') {
        return Err("Use one line without spaces".into());
    }
    if has_userinfo(text) {
        // The value is shown again and written to the audit log.
        return Err("Leave out the user name and password".into());
    }
    match check {
        Text::HttpsUrl if text.is_empty() => Err("This cannot be empty".into()),
        Text::HttpsUrl | Text::HttpsUrlOrEmpty => match text {
            "" => Ok(()),
            _ if is_https(text) || is_loopback_http(text) => Ok(()),
            _ => Err(
                "Use an address that starts with https://, or leave it empty to turn it off".into(),
            ),
        },
        Text::ProxyOrEmpty => match text {
            "" => Ok(()),
            _ if text.starts_with("http://") || text.starts_with("https://") => Ok(()),
            _ => Err("Use an address like http://proxy.example:3128, or leave it empty".into()),
        },
        Text::HttpUrlOrEmpty => match text {
            "" => Ok(()),
            _ if text.starts_with("http://") || text.starts_with("https://") => Ok(()),
            _ => Err("Use an address like https://llm.example:8443/v1, or leave it empty".into()),
        },
        Text::Plain => Ok(()),
        Text::CertificatesOrEmpty => Ok(()),
        Text::RoleListOrEmpty => check_roles(text),
        Text::Arch => {
            if !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                Ok(())
            } else {
                Err("Use an architecture name like x86_64".into())
            }
        }
    }
}

/// Most certificates a text setting may hold (a rollover needs two).
pub const MAX_CERTIFICATES: usize = 3;
const MAX_CERTIFICATES_TEXT: usize = 16 * 1024;

/// PEM `CERTIFICATE` blocks and nothing else; the console parses them.
/// Role ids (`[a-z][a-z0-9_]{0,63}`) separated by commas, at most 64.
fn check_roles(text: &str) -> Result<(), String> {
    let id = |role: &str| {
        role.len() <= 64
            && role.starts_with(|c: char| c.is_ascii_lowercase())
            && role
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    if text.is_empty() || (text.split(',').count() <= 64 && text.split(',').all(id)) {
        Ok(())
    } else {
        Err("Use role ids separated by commas".into())
    }
}

fn check_certificates(text: &str) -> Result<(), String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let wrong = || {
        Err(format!(
            "Paste up to {MAX_CERTIFICATES} certificates in PEM form (-----BEGIN CERTIFICATE-----)"
        ))
    };
    if text.len() > MAX_CERTIFICATES_TEXT {
        return wrong();
    }
    let mut blocks = 0;
    let mut inside = false;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        match (inside, line) {
            (false, BEGIN) => {
                inside = true;
                blocks += 1;
            }
            (true, END) => inside = false,
            (true, body)
                if body
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=')) => {}
            _ => return wrong(),
        }
    }
    if inside || blocks > MAX_CERTIFICATES {
        return wrong();
    }
    Ok(())
}

/// `scheme://user:password@host`: credentials in the address.
fn has_userinfo(text: &str) -> bool {
    text.split_once("://").is_some_and(|(_, rest)| {
        rest.split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .contains('@')
    })
}

fn is_https(text: &str) -> bool {
    text.strip_prefix("https://")
        .is_some_and(|rest| !rest.is_empty())
}

/// Plain HTTP only on loopback (the services' own rule, for their tests).
fn is_loopback_http(text: &str) -> bool {
    ["http://127.0.0.1", "http://localhost", "http://[::1]"]
        .iter()
        .any(|prefix| {
            text.strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/']))
        })
}
