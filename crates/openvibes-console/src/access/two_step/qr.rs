//! The QR code an authenticator app scans, as one SVG path the page draws
//! itself (the page's policy allows no `data:` images), so the browser
//! needs no QR library.

use qrcodegen::{QrCode, QrCodeEcc};

/// The drawing: its side in modules, with the quiet zone, and the path of
/// the dark modules.
pub(super) struct Drawing {
    pub(super) size: i32,
    pub(super) path: String,
}

/// The drawing of `text`; `None` if it does not fit a QR code.
pub(super) fn draw(text: &str) -> Option<Drawing> {
    let qr = QrCode::encode_text(text, QrCodeEcc::Medium).ok()?;
    let border = 4;
    // One rectangle per run of dark modules in a row: no seams between
    // neighbours, and a shorter path.
    let mut path = String::new();
    for y in 0..qr.size() {
        let mut x = 0;
        while x < qr.size() {
            if !qr.get_module(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < qr.size() && qr.get_module(x, y) {
                x += 1;
            }
            let run = x - start;
            path.push_str(&format!(
                "M{},{}h{run}v1h-{run}z",
                start + border,
                y + border
            ));
        }
    }
    Some(Drawing {
        size: qr.size() + border * 2,
        path,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_link_becomes_squares_inside_the_quiet_zone() {
        let drawing = super::draw("otpauth://totp/OpenVIBES:ann?secret=GEZDGNBV").unwrap();
        // Version 3 (29 modules) plus four on each side.
        assert!(drawing.size >= 29 + 8, "{}", drawing.size);
        assert!(
            drawing.path.starts_with("M4,4h7v1h-7z"),
            "the finder's top edge, as one run"
        );
    }

    #[test]
    fn a_typical_link_stays_small() {
        // A 32-character secret and a long username: at most version 6
        // (41 modules), drawn at 4 px each by the page (#703).
        let link = format!(
            "otpauth://totp/OpenVIBES:{}?secret={}&issuer=OpenVIBES",
            "firstname.lastname",
            "A".repeat(32)
        );
        assert!(super::draw(&link).unwrap().size <= 41 + 8);
    }
}
