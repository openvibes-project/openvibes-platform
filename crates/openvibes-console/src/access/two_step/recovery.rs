//! Recovery codes: ten single-use codes like `k7m2p-qx9rt-4hw8c-ne3ja`
//! (about 99 bits each, so a plain hash keeps them safe), shown once and
//! stored as hashes. Typed back, case, spaces and dashes do not matter.

use ring::digest;

const HOW_MANY: usize = 10;

/// Ten new codes and their hashes.
pub(super) fn new_codes() -> Option<(Vec<String>, Vec<[u8; 32]>)> {
    let codes: Vec<String> = (0..HOW_MANY)
        .map(|_| crate::access::users::one_time_password())
        .collect::<Option<_>>()?;
    let hashes = codes.iter().map(|c| digest(c)).collect::<Option<_>>()?;
    Some((codes, hashes))
}

/// The hash of a typed code; `None` when it cannot be one.
pub(super) fn digest(typed: &str) -> Option<[u8; 32]> {
    let plain: String = typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if plain.len() != 20 || !plain.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let mut input = b"openvibes-console-recovery-code-v1\0".to_vec();
    input.extend_from_slice(plain.as_bytes());
    let mut out = [0; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, &input).as_ref());
    Some(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn codes_are_distinct_and_typed_back_loosely() {
        let (codes, hashes) = super::new_codes().unwrap();
        assert_eq!(codes.len(), 10);
        let mut unique = hashes.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 10);
        let first = &codes[0];
        assert_eq!(super::digest(first), Some(hashes[0]));
        let loose = first.to_uppercase().replace('-', " ");
        assert_eq!(super::digest(&loose), Some(hashes[0]));
        assert_eq!(super::digest("123456"), None);
        assert_eq!(super::digest(""), None);
    }
}
