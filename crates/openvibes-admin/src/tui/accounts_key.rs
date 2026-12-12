//! Generate a key pair (#782, accounts.py #8): an ed25519 key made here, in
//! memory. The private key is shown once, in OpenSSH's own file format, and
//! never written anywhere; only the public key reaches the helper.

use base64::{Engine, engine::general_purpose::STANDARD};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

/// An SSH string: its length, then its bytes.
fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend(u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend(bytes);
}

/// A new key pair: the public key's line (`ssh-ed25519 BASE64 COMMENT`) and
/// the private key file's text (`-----BEGIN OPENSSH PRIVATE KEY-----`…),
/// unencrypted, its base64 in lines of 70 as `ssh-keygen` writes them.
pub fn generate(comment: &str) -> Result<(String, Zeroizing<String>), String> {
    let rng = SystemRandom::new();
    let mut seed = Zeroizing::new([0u8; 32]);
    rng.fill(seed.as_mut())
        .map_err(|_| "the system has no randomness to make a key".to_owned())?;
    let mut check = [0u8; 4];
    rng.fill(&mut check)
        .map_err(|_| "the system has no randomness to make a key".to_owned())?;
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();

    let mut blob = Vec::new();
    put(&mut blob, b"ssh-ed25519");
    put(&mut blob, &public);
    let line = format!("ssh-ed25519 {} {comment}", STANDARD.encode(&blob));

    // The private section: a check number twice, the key, the comment, and
    // padding 1, 2, 3… to a whole block of 8 (cipher "none").
    let mut private = Zeroizing::new(Vec::new());
    private.extend(check);
    private.extend(check);
    put(&mut private, b"ssh-ed25519");
    put(&mut private, &public);
    let mut pair = Zeroizing::new([0u8; 64]);
    pair[..32].copy_from_slice(seed.as_ref());
    pair[32..].copy_from_slice(&public);
    put(&mut private, pair.as_ref());
    put(&mut private, comment.as_bytes());
    let mut pad = 1u8;
    while private.len() % 8 != 0 {
        private.push(pad);
        pad += 1;
    }

    let mut file = Zeroizing::new(b"openssh-key-v1\0".to_vec());
    put(&mut file, b"none");
    put(&mut file, b"none");
    put(&mut file, b"");
    file.extend(1u32.to_be_bytes());
    put(&mut file, &blob);
    put(&mut file, &private);
    let encoded = Zeroizing::new(STANDARD.encode(file.as_slice()));
    let mut text = Zeroizing::new(String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    for chunk in encoded.as_bytes().chunks(70) {
        text.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        text.push('\n');
    }
    text.push_str("-----END OPENSSH PRIVATE KEY-----\n");
    Ok((line, text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_pair_is_a_valid_public_key_and_its_private_file() {
        let (public, private) = generate("nas@openvibes-va").unwrap();
        let key = platform_host::drop::parse_key(&public).unwrap();
        assert_eq!(
            (key.kind.as_str(), key.name()),
            ("ed25519", "nas@openvibes-va")
        );
        let lines: Vec<&str> = private.lines().collect();
        assert_eq!(lines[0], "-----BEGIN OPENSSH PRIVATE KEY-----");
        assert_eq!(lines[lines.len() - 1], "-----END OPENSSH PRIVATE KEY-----");
        assert!(lines[1..lines.len() - 1].iter().all(|l| l.len() <= 70));
        let body: String = lines[1..lines.len() - 1].concat();
        let file = STANDARD.decode(body).unwrap();
        assert!(file.starts_with(b"openssh-key-v1\0"));
        // The public key inside is the one on the line.
        let blob = STANDARD.decode(public.split(' ').nth(1).unwrap()).unwrap();
        assert!(file.windows(blob.len()).any(|w| w == blob));
        assert_ne!(generate("x").unwrap().0, generate("x").unwrap().0, "random");
    }
}
