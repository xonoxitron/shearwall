//! Terminal color ergonomics (`NO_COLOR` & TTY aware) and ASCII progress-bar formatters.

use std::io::IsTerminal;

use owo_colors::OwoColorize;

/// Determines whether ANSI SGR colors should be emitted on `stdout`.
#[must_use]
pub fn should_use_color(no_color_flag: bool) -> bool {
    if no_color_flag {
        return false;
    }
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if std::env::var("CLICOLOR_FORCE")
        .map(|v| v != "0" && !v.is_empty())
        .unwrap_or(false)
    {
        return true;
    }
    std::io::stdout().is_terminal()
}

/// Formats a bold teal/cyan brand heading.
#[must_use]
pub fn heading(text: &str, color: bool) -> String {
    if color {
        format!("{}", text.bright_cyan().bold())
    } else {
        text.to_string()
    }
}

/// Formats a green covered / pass label.
#[must_use]
pub fn green_bold(text: &str, color: bool) -> String {
    if color {
        format!("{}", text.bright_green().bold())
    } else {
        text.to_string()
    }
}

/// Formats an amber / yellow partial or warning label.
#[must_use]
pub fn amber_bold(text: &str, color: bool) -> String {
    if color {
        format!("{}", text.bright_yellow().bold())
    } else {
        text.to_string()
    }
}

/// Formats a red uncovered / fail / critical label.
#[must_use]
pub fn red_bold(text: &str, color: bool) -> String {
    if color {
        format!("{}", text.bright_red().bold())
    } else {
        text.to_string()
    }
}

/// Formats a muted dim label.
#[must_use]
pub fn muted(text: &str, color: bool) -> String {
    if color {
        format!("{}", text.bright_black())
    } else {
        text.to_string()
    }
}

/// Renders a fixed-width ASCII progress bar (`[########............]`).
#[must_use]
pub fn ascii_bar(pct: u8, width: usize) -> String {
    let clamped = usize::from(pct.min(100));
    let filled = (clamped * width) / 100;
    let empty = width.saturating_sub(filled);
    format!("[{}{}]", "#".repeat(filled), ".".repeat(empty))
}

/// Formats basis points (`0..=10000`) as a two-decimal percentage string (`"84.25%"`).
#[must_use]
pub fn format_bps(bps: u16) -> String {
    format!("{}.{:02}%", bps / 100, bps % 100)
}

/// Shortens a hex digest safely to `len` characters.
#[must_use]
pub fn short_hex(digest: &str, len: usize) -> &str {
    let end = digest.len().min(len);
    if digest.is_char_boundary(end) {
        &digest[..end]
    } else {
        digest
    }
}
