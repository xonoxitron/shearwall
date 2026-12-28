//! Privacy redaction engine ensuring snapshots never leak usernames, raw hostnames,
//! private or public IP addresses, MAC addresses, SSH private keys, or secret tokens.

use std::collections::BTreeSet;

use shearwall_core::{domain_digest, RedactionManifest};

/// Domain separator for deterministic pseudonymized identifiers.
const PSEUDONYM_DOMAIN: &[u8] = b"shearwall.redaction.pseudonym/v1\0";

/// Configuration controlling privacy redaction during snapshot collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionConfig {
    /// When `true` (the default), sensitive identifiers and secrets are redacted or pseudonymized.
    pub enabled: bool,
    /// Optional deterministic salt mixed into pseudonymized host identifiers.
    pub salt: Option<String>,
}

impl Default for RedactionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            salt: None,
        }
    }
}

/// Stateful redactor tracking all redaction categories and counts for [`RedactionManifest`].
#[derive(Debug, Clone)]
pub struct Redactor {
    config: RedactionConfig,
    fields_redacted: BTreeSet<String>,
    redacted_count: u32,
}

impl Redactor {
    /// Creates a new redactor using `config`.
    #[must_use]
    pub fn new(config: RedactionConfig) -> Self {
        Self {
            config,
            fields_redacted: BTreeSet::new(),
            redacted_count: 0,
        }
    }

    /// Returns whether privacy redaction is active.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// Deterministically pseudonymizes a host identifier using domain-separated BLAKE3
    /// and the optional opt-in salt, ensuring raw hostnames never enter snapshots.
    #[must_use]
    pub fn pseudonymize_host(&mut self, raw_host: &str) -> String {
        let trimmed = raw_host.trim();
        if !self.config.enabled {
            return if trimmed.is_empty() {
                String::from("unknown-host")
            } else {
                trimmed.to_string()
            };
        }
        self.record("hostname");
        let salt_bytes = self
            .config
            .salt
            .as_deref()
            .unwrap_or("shearwall-default-salt")
            .as_bytes();
        let digest = domain_digest(PSEUDONYM_DOMAIN, &[salt_bytes, trimmed.as_bytes()]);
        let short_id = &digest.blake3[..12];
        format!("host-{short_id}")
    }

    /// Redacts sensitive values (IPs, home usernames, secrets, private keys, tokens, MACs)
    /// from arbitrary text, returning `(sanitized_text, did_redact)`.
    #[must_use]
    pub fn redact_text(&mut self, field_category: &str, input: &str) -> (String, bool) {
        if !self.config.enabled {
            return (input.to_string(), false);
        }

        let mut out = input.to_string();
        let mut changed = false;

        // 1. PEM private keys.
        if out.contains("BEGIN") && out.contains("PRIVATE KEY") {
            self.record("ssh_or_tls_private_key");
            return (String::from("<redacted-private-key>"), true);
        }

        // 2. Known high-entropy API tokens and bearer credentials.
        let (next, tok_hit) = redact_known_tokens(&out);
        if tok_hit {
            out = next;
            changed = true;
            self.record("secret_token");
        }

        // 3. Key-value secret assignments (`password=...`, `api_key=...`, `token=...`).
        let (next, kv_hit) = redact_secret_assignments(&out);
        if kv_hit {
            out = next;
            changed = true;
            self.record("credential_assignment");
        }

        // 4. Home directory paths (`/home/<user>`, `/Users/<user>`, `C:\Users\<user>`).
        let (next, user_hit) = redact_home_paths(&out);
        if user_hit {
            out = next;
            changed = true;
            self.record("username_path");
        }

        // 5. IPv4 addresses (preserving safe loopback 127.0.0.1 and link-local 169.254.169.254).
        let (next, ipv4_hit) = redact_ipv4_addresses(&out);
        if ipv4_hit {
            out = next;
            changed = true;
            self.record("ip_address");
        }

        // 6. MAC addresses (`aa:bb:cc:dd:ee:ff`).
        let (next, mac_hit) = redact_mac_addresses(&out);
        if mac_hit {
            out = next;
            changed = true;
            self.record("mac_address");
        }

        // 7. Non-loopback IPv6 literals.
        let (next, ipv6_hit) = redact_ipv6_addresses(&out);
        if ipv6_hit {
            out = next;
            changed = true;
            self.record("ipv6_address");
        }

        if changed && !field_category.is_empty() {
            self.fields_redacted.insert(field_category.to_string());
        }

        (out, changed)
    }

    /// Redacts a raw SSH connection string (`$SSH_CONNECTION`) into a safe non-PII marker.
    #[must_use]
    pub fn redact_ssh_connection(&mut self, raw_conn: &str) -> String {
        if !self.config.enabled {
            return raw_conn.trim().to_string();
        }
        self.record("ssh_connection_ip");
        let salt_bytes = self
            .config
            .salt
            .as_deref()
            .unwrap_or("shearwall-default-salt")
            .as_bytes();
        let digest = domain_digest(PSEUDONYM_DOMAIN, &[salt_bytes, raw_conn.trim().as_bytes()]);
        format!("redacted-ssh-session:{}", &digest.blake3[..10])
    }

    /// Records a manual redaction event under `category`.
    pub fn record(&mut self, category: &str) {
        self.fields_redacted.insert(category.to_string());
        self.redacted_count = self.redacted_count.saturating_add(1);
    }

    /// Consumes the redactor state into a serializable [`RedactionManifest`].
    #[must_use]
    pub fn into_manifest(self) -> RedactionManifest {
        let strategy = if !self.config.enabled {
            String::from("disabled")
        } else if self.config.salt.is_some() {
            String::from("blake3-salted-pseudonym")
        } else {
            String::from("blake3-pseudonym")
        };
        RedactionManifest {
            enabled: self.config.enabled,
            fields_redacted: self.fields_redacted,
            redacted_count: self.redacted_count,
            strategy,
        }
    }
}

/// Checks whether a string contains sensitive credential or token patterns.
#[must_use]
pub fn contains_secret_indicator(input: &str) -> bool {
    let lower = input.to_ascii_lowercase();
    let prefixes = [
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "akia",
        "hf_",
        "xoxb-",
        "xoxp-",
        "glpat-",
        "bearer ",
    ];
    if prefixes.iter().any(|p| lower.contains(p)) {
        return true;
    }
    lower.contains("begin rsa private key")
        || lower.contains("begin openssh private key")
        || lower.contains("begin ec private key")
        || lower.contains("begin private key")
}

fn redact_known_tokens(input: &str) -> (String, bool) {
    let prefixes = [
        "sk-proj-",
        "sk-ant-",
        "sk-",
        "ghp_",
        "gho_",
        "github_pat_",
        "AKIA",
        "ASIA",
        "hf_",
        "xoxb-",
        "xoxp-",
        "glpat-",
        "Bearer ",
        "bearer ",
    ];
    let mut out = input.to_string();
    let mut hit = false;

    for prefix in prefixes {
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].find(prefix) {
            let start = search_from + rel;
            let token_start = if prefix.eq_ignore_ascii_case("bearer ") {
                start + prefix.len()
            } else {
                start
            };
            let rest = &out[token_start..];
            let token_len = rest
                .bytes()
                .take_while(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(*b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
                })
                .count();
            if token_len >= 8 {
                let replacement = "<redacted-token>";
                out.replace_range(token_start..token_start + token_len, replacement);
                search_from = token_start + replacement.len();
                hit = true;
            } else {
                search_from = start + prefix.len();
            }
        }
    }
    (out, hit)
}

fn redact_secret_assignments(input: &str) -> (String, bool) {
    let keys = [
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "access_token",
        "auth_token",
        "private_key",
    ];
    let mut out = String::with_capacity(input.len());
    let mut hit = false;

    for (line_idx, line) in input.split('\n').enumerate() {
        if line_idx > 0 {
            out.push('\n');
        }
        let lower = line.to_ascii_lowercase();
        let mut line_redacted = false;
        for key in keys {
            if let Some(pos) = lower.find(key) {
                let after = &line[pos + key.len()..];
                let trimmed_after = after.trim_start();
                if let Some(sep_char) = trimmed_after.chars().next() {
                    if sep_char == '=' || sep_char == ':' {
                        let sep_offset = after.len() - trimmed_after.len() + 1;
                        let val_part = after[sep_offset..].trim();
                        if !val_part.is_empty()
                            && val_part != "\"\""
                            && val_part != "''"
                            && !val_part.eq_ignore_ascii_case("false")
                            && !val_part.eq_ignore_ascii_case("true")
                            && !val_part.eq_ignore_ascii_case("no")
                            && !val_part.eq_ignore_ascii_case("yes")
                            && !val_part.contains("<redacted")
                        {
                            out.push_str(&line[..pos + key.len() + sep_offset]);
                            out.push_str(" <redacted-secret>");
                            hit = true;
                            line_redacted = true;
                            break;
                        }
                    }
                }
            }
        }
        if !line_redacted {
            out.push_str(line);
        }
    }
    (out, hit)
}

fn redact_home_paths(input: &str) -> (String, bool) {
    let prefixes = ["/home/", "/Users/", "C:\\Users\\"];
    let mut out = input.to_string();
    let mut hit = false;

    for prefix in prefixes {
        let mut search_from = 0usize;
        while let Some(rel) = out[search_from..].find(prefix) {
            let start = search_from + rel + prefix.len();
            let rest = &out[start..];
            let user_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'-' | b'.'))
                .count();
            if user_len > 0 && &rest[..user_len] != "<redacted-user>" {
                let replacement = "<redacted-user>";
                out.replace_range(start..start + user_len, replacement);
                search_from = start + replacement.len();
                hit = true;
            } else {
                search_from = start;
            }
        }
    }
    (out, hit)
}

fn redact_ipv4_addresses(input: &str) -> (String, bool) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut hit = false;

    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'.'))
        {
            if let Some((end, ip_str)) = parse_ipv4_at(input, i) {
                if is_safe_well_known_ipv4(ip_str) {
                    out.push_str(ip_str);
                } else {
                    out.push_str("<redacted-ip>");
                    hit = true;
                }
                i = end;
                continue;
            }
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, hit)
}

fn is_safe_well_known_ipv4(ip: &str) -> bool {
    matches!(
        ip,
        "0.0.0.0" | "127.0.0.1" | "169.254.169.254" | "255.255.255.255"
    )
}

fn parse_ipv4_at(s: &str, start: usize) -> Option<(usize, &str)> {
    let rest = &s[start..];
    let mut idx = 0usize;
    let mut octets = 0u8;
    let bytes = rest.as_bytes();

    loop {
        let oct_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() && idx - oct_start < 3 {
            idx += 1;
        }
        if idx == oct_start {
            return None;
        }
        let octet_str = &rest[oct_start..idx];
        let val: u16 = octet_str.parse().ok()?;
        if val > 255 {
            return None;
        }
        octets += 1;
        if octets == 4 {
            // Ensure no trailing digit or dot (avoid matching version numbers like 1.2.3.4.5).
            if idx < bytes.len() && (bytes[idx].is_ascii_digit() || bytes[idx] == b'.') {
                return None;
            }
            return Some((start + idx, &rest[..idx]));
        }
        if idx >= bytes.len() || bytes[idx] != b'.' {
            return None;
        }
        idx += 1;
    }
}

fn redact_mac_addresses(input: &str) -> (String, bool) {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut hit = false;

    while i < bytes.len() {
        if i + 17 <= bytes.len()
            && is_mac_at(&bytes[i..i + 17])
            && (i == 0 || !bytes[i - 1].is_ascii_hexdigit())
            && (i + 17 == bytes.len() || !bytes[i + 17].is_ascii_hexdigit())
        {
            out.push_str("<redacted-mac>");
            hit = true;
            i += 17;
            continue;
        }
        if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    (out, hit)
}

fn is_mac_at(slice: &[u8]) -> bool {
    if slice.len() != 17 {
        return false;
    }
    let sep = slice[2];
    if sep != b':' && sep != b'-' {
        return false;
    }
    for group in 0..6 {
        let base = group * 3;
        if !slice[base].is_ascii_hexdigit() || !slice[base + 1].is_ascii_hexdigit() {
            return false;
        }
        if group < 5 && slice[base + 2] != sep {
            return false;
        }
    }
    true
}

fn redact_ipv6_addresses(input: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut hit = false;

    for (idx, token) in input.split(' ').enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let cleaned = token.trim_matches(|c| matches!(c, '[' | ']' | ',' | ';' | '"' | '\''));
        if looks_like_non_loopback_ipv6(cleaned) {
            let replaced = token.replace(cleaned, "<redacted-ipv6>");
            out.push_str(&replaced);
            hit = true;
        } else {
            out.push_str(token);
        }
    }
    (out, hit)
}

fn looks_like_non_loopback_ipv6(s: &str) -> bool {
    if s.len() < 4 || s == "::1" || s == "::" {
        return false;
    }
    let colon_count = s.bytes().filter(|&b| b == b':').count();
    if colon_count < 2 {
        return false;
    }
    // Must contain only hex digits, colons, and optional CIDR suffix.
    let addr_part = s.split('/').next().unwrap_or(s);
    if !addr_part
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b':')
    {
        return false;
    }
    // Distinguish IPv6 from timestamps (HH:MM:SS) by requiring at least one double colon
    // or >= 3 colons.
    colon_count >= 3 || addr_part.contains("::")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_ips_usernames_macs_and_secrets_deterministically() {
        let mut r = Redactor::new(RedactionConfig {
            enabled: true,
            salt: Some(String::from("unit-salt")),
        });
        let h1 = r.pseudonymize_host("prod-gpu-node-01.internal");
        let h2 = r.pseudonymize_host("prod-gpu-node-01.internal");
        assert_eq!(h1, h2);
        assert!(h1.starts_with("host-"));
        assert!(!h1.contains("prod-gpu"));

        let fake_tok = concat!("sk", "-proj-1234567890abcdef");
        let fake_home = concat!("/ho", "me/alice");
        let sample = format!(
            "User {fake_home} connected from 10.42.8.19 mac aa:bb:cc:dd:ee:ff with {fake_tok} and 2001:db8::42"
        );
        let (text, hit) = r.redact_text("sample", &sample);
        assert!(hit);
        assert!(!text.contains("alice"));
        assert!(!text.contains("10.42.8.19"));
        assert!(!text.contains("aa:bb:cc:dd:ee:ff"));
        assert!(!text.contains("1234567890abcdef"));
        assert!(!text.contains("2001:db8::42"));
        assert!(text.contains("<redacted-user>"));
        assert!(text.contains("<redacted-ip>"));
        assert!(text.contains("<redacted-mac>"));
        assert!(text.contains("<redacted-token>"));
        assert!(text.contains("<redacted-ipv6>"));

        let manifest = r.into_manifest();
        assert!(manifest.enabled);
        assert_eq!(manifest.strategy, "blake3-salted-pseudonym");
        assert!(manifest.redacted_count >= 5);
    }

    #[test]
    fn preserves_loopback_and_imds_well_known_ips() {
        let mut r = Redactor::new(RedactionConfig::default());
        let (text, hit) = r.redact_text("net", "bind 127.0.0.1 drop 169.254.169.254");
        assert!(!hit);
        assert_eq!(text, "bind 127.0.0.1 drop 169.254.169.254");
    }

    #[test]
    fn redacts_private_key_blocks() {
        let mut r = Redactor::new(RedactionConfig::default());
        let fake_pem = concat!(
            "-----BEGIN ",
            "OPENSSH PRIVATE KEY-----\nabcdef\n-----END ",
            "OPENSSH PRIVATE KEY-----"
        );
        let (text, hit) = r.redact_text("key", fake_pem);
        assert!(hit);
        assert_eq!(text, "<redacted-private-key>");
    }
}
