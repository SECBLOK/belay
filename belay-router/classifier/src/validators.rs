//! Checksum and shape validators for Stage 0 detectors (TECH_SPEC §4).
//!
//! Each validator answers "is this candidate structurally a real value?", so a
//! regex hit that fails its checksum (a random 16-digit number, a mistyped
//! IBAN) is not reported.

/// Luhn mod-10 over the ASCII digits of `s` (separators ignored). Requires
/// 13..=19 digits, the PAN length range.
pub fn luhn_valid(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = *d;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

/// Publicly documented test card numbers (Stripe, Adyen, Braintree, PayPal
/// sandboxes). They pass Luhn but are not sensitive, so they are treated as a
/// known-safe hit rather than a span.
pub fn is_public_test_card(digits: &str) -> bool {
    const TEST_CARDS: &[&str] = &[
        "4242424242424242",
        "4000056655665556",
        "5555555555554444",
        "2223003122003222",
        "5200828282828210",
        "5105105105105100",
        "378282246310005",
        "371449635398431",
        "6011111111111117",
        "6011000990139424",
        "3056930009020004",
        "36227206271667",
        "3566002020360505",
        "6200000000000005",
        "4111111111111111",
        "4012888888881881",
        "4000000000000002",
        "4000000000009995",
        "4000000000000077",
        "5454545454545454",
    ];
    TEST_CARDS.contains(&digits)
}

/// IBAN ISO 13616 mod-97 check. Accepts spaces; letters are case-insensitive.
pub fn iban_valid(s: &str) -> bool {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes = compact.as_bytes();
    if !(15..=34).contains(&bytes.len()) {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic()
        || !bytes[1].is_ascii_alphabetic()
        || !bytes[2].is_ascii_digit()
        || !bytes[3].is_ascii_digit()
    {
        return false;
    }
    if !bytes.iter().all(|b| b.is_ascii_alphanumeric()) {
        return false;
    }
    // Move the first four chars to the end, map letters A=10..Z=35, mod 97.
    let rearranged = compact[4..].chars().chain(compact[..4].chars());
    let mut rem: u32 = 0;
    for c in rearranged {
        let v = if c.is_ascii_digit() {
            c as u32 - '0' as u32
        } else {
            c.to_ascii_uppercase() as u32 - 'A' as u32 + 10
        };
        rem = if v >= 10 { (rem * 100 + v) % 97 } else { (rem * 10 + v) % 97 };
    }
    rem == 1
}

/// ABA routing transit number checksum: 3*(d1+d4+d7) + 7*(d2+d5+d8) + (d3+d6+d9) ≡ 0 mod 10.
pub fn aba_routing_valid(s: &str) -> bool {
    let d: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if d.len() != 9 || s.chars().filter(|c| c.is_ascii_digit()).count() != 9 {
        return false;
    }
    // First two digits: 00-12, 21-32, 61-72, 80 per the Fed's prefix table.
    let prefix = d[0] * 10 + d[1];
    if !matches!(prefix, 0..=12 | 21..=32 | 61..=72 | 80) {
        return false;
    }
    let sum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8]);
    sum.is_multiple_of(10) && d.iter().any(|x| *x != 0)
}

/// US SSN shape rules: area not 000/666/9xx, group not 00, serial not 0000,
/// and not one of the famous advertising/sample numbers.
pub fn ssn_plausible(area: &str, group: &str, serial: &str) -> bool {
    let (Ok(a), Ok(g), Ok(s)) = (area.parse::<u32>(), group.parse::<u32>(), serial.parse::<u32>())
    else {
        return false;
    };
    if a == 0 || a == 666 || a >= 900 || g == 0 || s == 0 {
        return false;
    }
    let full = format!("{area}-{group}-{serial}");
    !matches!(full.as_str(), "078-05-1120" | "219-09-9999" | "123-45-6789")
}

/// Shannon entropy in bits per char.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    let mut n = 0u32;
    for b in s.bytes() {
        counts[b as usize] += 1;
        n += 1;
    }
    let n = n as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// A PEM block is private key material when its BEGIN label ends in
/// `PRIVATE KEY` (RSA/EC/DSA/OPENSSH/ENCRYPTED/plain PKCS#8) or is a PGP
/// private key block.
pub fn pem_label_is_private(label: &str) -> bool {
    let l = label.trim();
    l.ends_with("PRIVATE KEY") || l == "PGP PRIVATE KEY BLOCK"
}

/// Documentation/sample values that look like secrets but are published
/// placeholders (AWS docs' `...EXAMPLE` keys, `xxxx` fills, `changeme`).
pub fn is_known_placeholder(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    if upper.contains("EXAMPLE") || upper.contains("PLACEHOLDER") || upper.contains("REDACTED") {
        return true;
    }
    if value.contains("⟦BELAY:") || value.starts_with("${") || value.starts_with("{{") {
        return true;
    }
    let lower = value.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "changeme" | "password" | "secret" | "your-api-key" | "your_api_key" | "<token>" | "none"
            | "null" | "true" | "false"
    ) {
        return true;
    }
    // Long runs of one char: "xxxxxxxx", "********", "00000000".
    let first = value.chars().next();
    if value.len() >= 6 && first.is_some_and(|f| value.chars().all(|c| c == f)) {
        return true;
    }
    false
}

/// Minimal standard/URL-safe base64 decoder (padding optional). Returns `None`
/// on any non-alphabet byte. Used for the bounded "decode obvious blobs" pass.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        Some(match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        })
    }
    let trimmed = s.trim_end_matches('=');
    let mut out = Vec::with_capacity(trimmed.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for b in trimmed.bytes() {
        acc = (acc << 6) | val(b)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn() {
        assert!(luhn_valid("4539 1488 0343 6467"));
        assert!(luhn_valid("4242-4242-4242-4242"));
        assert!(!luhn_valid("4539 1488 0343 6468"));
        assert!(!luhn_valid("1234"));
        assert!(is_public_test_card("4242424242424242"));
        assert!(!is_public_test_card("4539148803436467"));
    }

    #[test]
    fn iban() {
        assert!(iban_valid("GB82 WEST 1234 5698 7654 32"));
        assert!(iban_valid("DE89370400440532013000"));
        assert!(!iban_valid("GB82 WEST 1234 5698 7654 33"));
        assert!(!iban_valid("XX00"));
    }

    #[test]
    fn aba() {
        assert!(aba_routing_valid("011000015")); // Federal Reserve Bank of Boston
        assert!(aba_routing_valid("121000358")); // Bank of America (CA)
        assert!(!aba_routing_valid("121000359"));
        assert!(!aba_routing_valid("000000000"));
    }

    #[test]
    fn ssn() {
        assert!(ssn_plausible("536", "22", "1945"));
        assert!(!ssn_plausible("000", "22", "1945"));
        assert!(!ssn_plausible("666", "22", "1945"));
        assert!(!ssn_plausible("912", "22", "1945"));
        assert!(!ssn_plausible("536", "00", "1945"));
        assert!(!ssn_plausible("078", "05", "1120"));
    }

    #[test]
    fn pem_labels() {
        assert!(pem_label_is_private("RSA PRIVATE KEY"));
        assert!(pem_label_is_private("OPENSSH PRIVATE KEY"));
        assert!(pem_label_is_private("ENCRYPTED PRIVATE KEY"));
        assert!(pem_label_is_private("PGP PRIVATE KEY BLOCK"));
        assert!(!pem_label_is_private("CERTIFICATE"));
        assert!(!pem_label_is_private("PUBLIC KEY"));
    }

    #[test]
    fn entropy_and_placeholders() {
        assert!(shannon_entropy("aaaaaaaa") < 0.1);
        assert!(shannon_entropy("q8Zr2LmX9vKp4TnW") > 3.5);
        assert!(is_known_placeholder(concat!("AKIA", "IOSFODNN7EXAMPLE")));
        assert!(is_known_placeholder("xxxxxxxxxxxx"));
        assert!(is_known_placeholder("${DB_PASSWORD}"));
        assert!(!is_known_placeholder("q8Zr2LmX9vKp4TnW"));
    }

    #[test]
    fn base64() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVsbG8").unwrap(), b"hello");
        assert!(base64_decode("not base64!").is_none());
    }
}
