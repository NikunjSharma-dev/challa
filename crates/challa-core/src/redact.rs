use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;

/// Masks secret values, and common encodings of them, in text.
#[derive(Default)]
pub struct Redactor {
    /// (pattern, label), longest patterns first.
    pats: Vec<(String, String)>,
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, name: &str, value: &str) {
        if value.is_empty() {
            return;
        }
        let variants = [
            value.to_string(),
            STANDARD.encode(value),
            URL_SAFE_NO_PAD.encode(value),
            percent_encode(value),
            hex::encode(value),
        ];
        for v in variants {
            if !self.pats.iter().any(|(p, _)| *p == v) {
                self.pats.push((v, name.to_string()));
            }
        }
        self.pats.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
    }

    /// Returns the masked text and how many replacements were made.
    pub fn apply(&self, text: &str) -> (String, usize) {
        let mut out = text.to_string();
        let mut count = 0;
        for (pat, label) in &self.pats {
            let n = out.matches(pat.as_str()).count();
            if n > 0 {
                count += n;
                out = out.replace(pat.as_str(), &format!("[REDACTED:{label}]"));
            }
        }
        (out, count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_raw_and_encoded_forms() {
        let secret = "sk-test/abc+123";
        let mut r = Redactor::new();
        r.add("KEY", secret);
        let text = format!(
            "raw {secret} b64 {} url {} hex {}",
            STANDARD.encode(secret),
            percent_encode(secret),
            hex::encode(secret)
        );
        let (out, n) = r.apply(&text);
        assert_eq!(n, 4);
        assert!(!out.contains(secret));
        assert!(!out.contains(&STANDARD.encode(secret)));
        assert_eq!(out.matches("[REDACTED:KEY]").count(), 4);
    }

    #[test]
    fn leaves_clean_text_alone() {
        let mut r = Redactor::new();
        r.add("KEY", "supersecret");
        let (out, n) = r.apply("nothing to see");
        assert_eq!((out.as_str(), n), ("nothing to see", 0));
    }

    #[test]
    fn empty_value_is_ignored() {
        let mut r = Redactor::new();
        r.add("KEY", "");
        assert_eq!(r.apply("abc").1, 0);
    }
}
