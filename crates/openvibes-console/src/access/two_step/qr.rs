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
    let mut path = String::new();
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                path.push_str(&format!("M{},{}h1v1h-1z", x + border, y + border));
            }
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
            drawing.path.starts_with("M4,4h1v1h-1z"),
            "the finder's corner"
        );
    }
}
