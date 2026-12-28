//! Deterministic escaping, civil-date formatting, digest helpers, and playbook
//! lookup utilities shared across all 20 emitters.

use std::collections::BTreeMap;

use shearwall_core::canonical::{blake3_hex, domain_digest};
use shearwall_core::{Control, ControlDisposition, PlaybookStep, RemediationArtifact, SourceRef};

use crate::types::EmitContext;

/// Escapes all HTML-significant characters (`&`, `<`, `>`, `"`, `'`) to defend
/// standalone HTML dashboards and archival dossiers against XSS injection.
#[must_use]
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len().saturating_add(16));
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

/// Escapes a field according to RFC 4180 CSV rules.
#[must_use]
pub fn csv_escape(input: &str) -> String {
    let needs_quote =
        input.contains(',') || input.contains('"') || input.contains('\n') || input.contains('\r');
    if !needs_quote {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len() + 4);
    out.push('"');
    for ch in input.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
    out
}

/// Quotes a string safely as a double-quoted YAML scalar without external YAML dependencies.
#[must_use]
pub fn yaml_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Escapes a string literal for C99 string constants.
#[must_use]
pub fn c_string_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {}
            c => out.push(c),
        }
    }
    out
}

/// Sanitizes an arbitrary identifier into lowercase ASCII `[a-z0-9._-]` safe for
/// unit names, file tags, and HCL labels.
#[must_use]
pub fn sanitize_unit_name(input: &str, fallback: &str) -> String {
    let cleaned: String = input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '-' || c == '.');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// Formats a UNIX epoch second timestamp as deterministic UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`)
/// using Howard Hinnant's proleptic Gregorian civil-from-days algorithm (zero external date crates).
#[must_use]
pub fn format_unix_iso8601(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Formats basis points (`0..=10000`) as a fixed two-decimal percentage string (e.g. `"94.50%"`).
#[must_use]
pub fn format_bps_pct(bps: u16) -> String {
    let clamped = bps.min(10_000);
    let whole = clamped / 100;
    let frac = clamped % 100;
    format!("{whole}.{frac:02}%")
}

/// Formats signed basis-point delta as a fixed signed two-decimal percentage string (e.g. `"+12.50%"`).
#[must_use]
pub fn format_signed_bps_delta(delta_bps: i32) -> String {
    let sign = if delta_bps > 0 {
        "+"
    } else if delta_bps < 0 {
        "-"
    } else {
        ""
    };
    let mag = delta_bps.unsigned_abs();
    let whole = mag / 100;
    let frac = mag % 100;
    format!("{sign}{whole}.{frac:02}%")
}

/// Safely returns up to `max_chars` ASCII/UTF-8 prefix characters of a hex digest.
#[must_use]
pub fn short_digest(digest: &str, max_chars: usize) -> String {
    if digest.is_empty() {
        return String::from("<none>");
    }
    digest.chars().take(max_chars).collect()
}

/// Renders an ASCII progress bar of exact width `width` for percentage `0..=100`.
#[must_use]
pub fn ascii_bar(pct: u8, width: usize) -> String {
    if width == 0 {
        return String::new();
    }
    let clamped = usize::from(pct.min(100));
    let filled = (clamped * width) / 100;
    let empty = width.saturating_sub(filled);
    let mut out = String::with_capacity(width + 2);
    out.push('[');
    for _ in 0..filled {
        out.push('#');
    }
    for _ in 0..empty {
        out.push('-');
    }
    out.push(']');
    out
}

/// Generates a deterministic RFC 4122 version-5-shaped UUID string derived from
/// domain-separated BLAKE3 hashing, guaranteeing bit-reproducible OSCAL UUIDs.
#[must_use]
pub fn deterministic_uuid(namespace: &str, name: &str) -> String {
    let d = domain_digest(
        b"shearwall.emit.uuid/v1\0",
        &[namespace.as_bytes(), name.as_bytes()],
    );
    let bytes = blake3::hash(d.blake3.as_bytes());
    let raw = bytes.as_bytes();
    let mut b = [0u8; 16];
    b.copy_from_slice(&raw[..16]);
    // Set RFC 4122 version 5 and variant 1 bits.
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Collects playbook remediation artifacts matching any target format alias.
#[must_use]
pub fn collect_playbook_snippets<'a>(
    ctx: &'a EmitContext<'_>,
    format_aliases: &[&str],
) -> Vec<(&'a PlaybookStep, &'a RemediationArtifact)> {
    let mut matched = Vec::new();
    for step in &ctx.assessment.playbook.steps {
        for rem in &step.remediations {
            let fmt_lower = rem.target_format.to_ascii_lowercase();
            if format_aliases
                .iter()
                .any(|alias| fmt_lower == *alias || fmt_lower.contains(alias))
            {
                matched.push((step, rem));
            }
        }
    }
    matched
}

/// Collects a deterministically sorted deduplicated bibliography of [`SourceRef`] citations
/// referenced by controls in the context.
#[must_use]
pub fn collect_unique_sources<'a>(ctx: &'a EmitContext<'_>) -> Vec<&'a SourceRef> {
    let mut by_id: BTreeMap<&'a str, &'a SourceRef> = BTreeMap::new();
    for ctrl in ctx.controls {
        for src in &ctrl.sources {
            by_id.entry(src.id.as_str()).or_insert(src);
        }
    }
    by_id.into_values().collect()
}

/// Indexes controls by ID for deterministic `O(log n)` lookup.
#[must_use]
pub fn index_controls(controls: &[Control]) -> BTreeMap<&str, &Control> {
    controls.iter().map(|c| (c.id.as_str(), c)).collect()
}

/// Human-readable label for a [`ControlDisposition`].
#[must_use]
pub const fn disposition_label(d: ControlDisposition) -> &'static str {
    match d {
        ControlDisposition::Enforced => "ENFORCED",
        ControlDisposition::Adapted => "ADAPTED",
        ControlDisposition::DowngradedToAudit => "AUDIT_ONLY",
        ControlDisposition::GatedRequiresQuorum => "GATED_QUORUM",
        ControlDisposition::WaivedWithCompensation => "WAIVED_COMPENSATED",
        ControlDisposition::NotApplicable => "NOT_APPLICABLE",
    }
}

/// Builds a short deterministic fingerprint for a SARIF result.
#[must_use]
pub fn sarif_fingerprint(control_id: &str, tier: &str, expected: &str) -> String {
    blake3_hex(format!("shearwall.sarif/v1|{control_id}|{tier}|{expected}").as_bytes())
}

/// Formats an optional `String` field cleanly for report tables.
#[must_use]
pub fn opt_display(value: Option<&str>) -> &str {
    match value {
        Some(v) if !v.trim().is_empty() => v,
        _ => "Not specified",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_iso8601_formats_epoch_and_leap_dates() {
        assert_eq!(format_unix_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_iso8601(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_unix_iso8601(1_766_916_246), "2025-12-28T10:04:06Z");
    }

    #[test]
    fn escaping_helpers_cover_special_chars() {
        assert_eq!(
            html_escape("<script>\"a\" & 'b'</script>"),
            "&lt;script&gt;&quot;a&quot; &amp; &#x27;b&#x27;&lt;/script&gt;"
        );
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a, \"b\"\nc"), "\"a, \"\"b\"\"\nc\"");
        assert_eq!(yaml_quote("a\"b\\c\n"), "\"a\\\"b\\\\c\\n\"");
        assert_eq!(c_string_escape("host\"1\\2"), "host\\\"1\\\\2");
    }

    #[test]
    fn deterministic_uuid_has_rfc4122_v5_structure() {
        let u1 = deterministic_uuid("ns", "item-1");
        let u2 = deterministic_uuid("ns", "item-1");
        let u3 = deterministic_uuid("ns", "item-2");
        assert_eq!(u1, u2);
        assert_ne!(u1, u3);
        assert_eq!(u1.len(), 36);
        assert_eq!(&u1[14..15], "5");
        let variant = u1.chars().nth(19).expect("variant nibble");
        assert!(matches!(variant, '8' | '9' | 'a' | 'b'));
    }

    #[test]
    fn formatting_and_utf8_short_digest_helpers_are_safe() {
        assert_eq!(format_bps_pct(0), "0.00%");
        assert_eq!(format_bps_pct(9450), "94.50%");
        assert_eq!(format_bps_pct(10_000), "100.00%");
        assert_eq!(format_signed_bps_delta(1250), "+12.50%");
        assert_eq!(format_signed_bps_delta(-325), "-3.25%");
        assert_eq!(format_signed_bps_delta(0), "0.00%");
        assert_eq!(ascii_bar(50, 10), "[#####-----]");
        assert_eq!(short_digest("", 8), "<none>");
        assert_eq!(short_digest("abcdef123456", 6), "abcdef");
    }
}
