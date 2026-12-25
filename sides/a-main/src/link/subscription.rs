//! Subscriptions: a text with a link per line, as it is or in base64.

use super::stream::decode_base64;
use super::{Link, LinkError};

/// The links of a subscription, in order: each with its text and what came of it.
pub type Subscription = Vec<(String, Result<Link, LinkError>)>;

/// Reads a subscription. Blank lines and `#` or `//` comments are skipped.
#[must_use]
pub fn parse_subscription(text: &str) -> Subscription {
    let text = text.trim_start_matches('\u{feff}').trim();
    let decoded = if text.contains("://") {
        None
    } else {
        decode_base64(text).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    };
    decoded
        .as_deref()
        .unwrap_or(text)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
        .map(|line| (line.to_owned(), Link::parse(line)))
        .collect()
}
