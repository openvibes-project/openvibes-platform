//! Authenticator app codes (RFC 6238 as the apps do it): HMAC-SHA-1 over
//! the 30-second step, 6 digits, accepted one step either side of now, and
//! never for a step already taken. The secret is 20 random bytes, shown as
//! base32 (the typed key) and in an `otpauth://` link (the QR code).

use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

const STEP_SECONDS: i64 = 30;
const DIGITS: u32 = 6;
/// Steps either side of now still accepted, for a clock a little off.
const DRIFT: i64 = 1;

/// A new secret.
pub(super) fn new_secret() -> Option<Zeroizing<[u8; 20]>> {
    let mut secret = Zeroizing::new([0_u8; 20]);
    SystemRandom::new().fill(&mut *secret).ok()?;
    Some(secret)
}

/// RFC 4648 base32 without padding (20 bytes make exactly 32 letters).
pub(super) fn base32(bytes: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 8 / 5 + 1));
    let (mut buffer, mut bits) = (0_u32, 0);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The typed key in groups of four, as apps show it.
pub(super) fn grouped(key: &str) -> Zeroizing<String> {
    let chars: Vec<char> = key.chars().collect();
    Zeroizing::new(
        chars
            .chunks(4)
            .map(|group| group.iter().collect::<String>())
            .collect::<Vec<_>>()
            .join(" "),
    )
}

/// The link an app reads from the QR code.
pub(super) fn otpauth_uri(secret: &[u8], username: &str) -> Zeroizing<String> {
    let label: String = username
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"._-".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    Zeroizing::new(format!(
        // SHA-1, 6 digits and 30 s are every app's defaults: left out, the
        // QR code is a size smaller and scans more easily (#703).
        "otpauth://totp/OpenVIBES:{label}?secret={}&issuer=OpenVIBES",
        *base32(secret)
    ))
}

/// The step `unix_seconds` falls in.
pub(super) fn step_at(unix_seconds: i64) -> i64 {
    unix_seconds.div_euclid(STEP_SECONDS)
}

/// The 6-digit code of `step`.
pub(super) fn code(secret: &[u8], step: i64) -> u32 {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &step.to_be_bytes());
    let digest = tag.as_ref();
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let value = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    value % 10_u32.pow(DIGITS)
}

/// The step whose code `typed` is (spaces allowed), near `now`, later than
/// `taken`; `None` when it is none of them.
pub(super) fn matching_step(
    secret: &[u8],
    typed: &str,
    unix_seconds: i64,
    taken: Option<i64>,
) -> Option<i64> {
    let digits: String = typed.chars().filter(|c| !c.is_whitespace()).collect();
    if digits.len() != DIGITS as usize || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let typed: u32 = digits.parse().ok()?;
    let now = step_at(unix_seconds);
    // Every candidate is computed, so the time taken says nothing about
    // which one matched.
    let mut found = None;
    for step in (now - DRIFT)..=(now + DRIFT) {
        let same = subtle::ConstantTimeEq::ct_eq(&code(secret, step), &typed);
        if bool::from(same) && taken.is_none_or(|t| step > t) && found.is_none() {
            found = Some(step);
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238 appendix B, SHA-1, cut to 6 digits.
    #[test]
    fn the_rfc_vectors_give_their_codes() {
        let secret = b"12345678901234567890";
        for (time, eight) in [
            (59, 94_287_082),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
            (20_000_000_000, 65_353_130),
        ] {
            assert_eq!(code(secret, step_at(time)), eight % 1_000_000, "{time}");
        }
    }

    #[test]
    fn a_code_works_one_step_either_side_and_never_twice() {
        let secret = b"12345678901234567890";
        let now = 1_111_111_111;
        let step = step_at(now);
        let typed = |s: i64| format!("{:06}", code(secret, s));
        assert_eq!(matching_step(secret, &typed(step), now, None), Some(step));
        assert_eq!(
            matching_step(secret, &typed(step - 1), now, None),
            Some(step - 1)
        );
        assert_eq!(
            matching_step(secret, &typed(step + 1), now, None),
            Some(step + 1)
        );
        assert_eq!(matching_step(secret, &typed(step - 2), now, None), None);
        assert_eq!(matching_step(secret, &typed(step), now, Some(step)), None);
        assert_eq!(
            matching_step(secret, &typed(step + 1), now, Some(step)),
            Some(step + 1)
        );
        let spaced = format!("{} {}", &typed(step)[..3], &typed(step)[3..]);
        assert_eq!(matching_step(secret, &spaced, now, None), Some(step));
        for bad in ["", "12345", "1234567", "abcdef", "12 34 5"] {
            assert_eq!(matching_step(secret, bad, now, None), None, "{bad}");
        }
    }

    #[test]
    fn the_key_is_base32_and_the_link_names_the_person() {
        assert_eq!(
            *base32(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        assert_eq!(*base32(b"f"), "MY");
        assert_eq!(*grouped("ABCDEFGHIJ"), "ABCD EFGH IJ");
        let uri = otpauth_uri(b"12345678901234567890", "ann@lab");
        assert!(uri.starts_with("otpauth://totp/OpenVIBES:ann%40lab?secret=GEZDGNBV"));
        assert!(
            uri.ends_with("&issuer=OpenVIBES"),
            "defaults left out (#703)"
        );
    }
}
