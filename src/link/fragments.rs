//! The parameter `fm` (Xray's `finalmask` in JSON): how the first bytes to the server are cut.
//!
//! Only masks of the type `fragment` in `tcp`. Whatever else is asked for is refused by name.

use serde_json::{Map, Value};

use super::LinkError;
use super::parameters::Parameters;
use super::stream::{is_empty, no_old_fragment};
use crate::client::settings::{Fragment, Packets, Span};

pub(super) fn fragments(parameters: &mut Parameters) -> Result<Vec<Fragment>, LinkError> {
    no_old_fragment(parameters)?;
    let Some(text) = parameters.take("fm") else {
        return Ok(Vec::new());
    };
    let masks = match serde_json::from_str(&text) {
        Ok(Value::Null) => Map::new(),
        Ok(Value::Object(masks)) => masks,
        _ => return Err(LinkError::bad("fm", &text)),
    };
    let mut fragments = Vec::new();
    for (name, value) in masks.iter().filter(|(_, value)| !is_empty(value)) {
        match value {
            Value::Array(items) if name == "tcp" => {
                for item in items {
                    fragments.push(fragment(item)?);
                }
            }
            _ => return Err(unsupported(name, value)),
        }
    }
    Ok(fragments)
}

fn fragment(mask: &Value) -> Result<Fragment, LinkError> {
    let object = mask.as_object().ok_or_else(|| bad("tcp", mask))?;
    let kind = object.get("type").unwrap_or(&Value::Null);
    if kind != "fragment" {
        return Err(unsupported("type", kind));
    }
    known(object, &["type", "settings"])?;
    let settings = object
        .get("settings")
        .and_then(Value::as_object)
        .ok_or_else(|| bad("settings", mask))?;
    known(settings, &["packets", "lengths", "delays", "maxSplit"])?;
    let lengths = spans(settings, "lengths")?;
    // With 0 for all further pieces it would never end.
    if lengths.last().is_none_or(|last| last.low == 0) {
        return Err(bad(
            "lengths",
            settings.get("lengths").unwrap_or(&Value::Null),
        ));
    }
    let max_split = match settings.get("maxSplit") {
        Some(value) if !is_empty(value) => span(value).ok_or_else(|| bad("maxSplit", value))?,
        _ => Span { low: 0, high: 0 },
    };
    // The reference client looks at the setting, not at the pauses it draws.
    let in_one_write = match settings.get("delays") {
        None | Some(Value::Null) => true,
        Some(Value::Array(delays)) => match &delays[..] {
            [] => true,
            [only] => range(only) == Some((0, 0)),
            _ => false,
        },
        Some(_) => false,
    };
    let packets = settings.get("packets").unwrap_or(&Value::Null);
    Ok(Fragment {
        packets: packets
            .as_str()
            .and_then(|text| parse_packets(text, in_one_write))
            .ok_or_else(|| bad("packets", packets))?,
        lengths,
        delays: spans(settings, "delays")?,
        max_split,
    })
}

/// `tlshello`, or the numbers of writes from 1: `2`, `1-3`.
fn parse_packets(text: &str, in_one_write: bool) -> Option<Packets> {
    if text.eq_ignore_ascii_case("tlshello") {
        return Some(Packets::Hello { in_one_write });
    }
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    let (first, last) = (number(first)?, number(last)?);
    (1 <= first && first <= last).then_some(Packets::Writes { first, last })
}

fn spans(settings: &Map<String, Value>, name: &str) -> Result<Vec<Span>, LinkError> {
    match settings.get(name) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| span(item).ok_or_else(|| bad(name, item)))
            .collect(),
        Some(other) => Err(bad(name, other)),
    }
}

/// `5`, `"5"` or `"5-9"`. The reference client never draws the upper end of a range.
fn span(value: &Value) -> Option<Span> {
    let (low, high) = range(value)?;
    Some(Span {
        low,
        high: high.saturating_sub(1).max(low),
    })
}

/// Both ends as they are written.
fn range(value: &Value) -> Option<(u32, u32)> {
    let text = match value {
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        _ => return None,
    };
    let (low, high) = text.split_once('-').unwrap_or((&text, &text));
    let (low, high) = (number(low)?, number(high)?);
    (low <= high).then_some((low, high))
}

/// Digits only, within what the reference client can hold.
fn number(text: &str) -> Option<u32> {
    let is_plain = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let value: i32 = is_plain.then(|| text.parse().ok())??;
    u32::try_from(value).ok()
}

fn known(object: &Map<String, Value>, names: &[&str]) -> Result<(), LinkError> {
    match object
        .iter()
        .find(|(name, value)| !names.contains(&name.as_str()) && !is_empty(value))
    {
        Some((name, value)) => Err(unsupported(name, value)),
        None => Ok(()),
    }
}

fn unsupported(name: &str, value: &Value) -> LinkError {
    LinkError::unsupported(
        &format!("fm {}", super::shown_name(name)),
        &value.to_string(),
    )
}

fn bad(name: &str, value: &Value) -> LinkError {
    LinkError::bad(&format!("fm {name}"), &value.to_string())
}
