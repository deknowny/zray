//! A link's named parameters, each of which must be asked for before the end.

use super::LinkError;
use super::uri::percent_decode;

/// Parameters known to carry no meaning for the connection: comments, counters and advertising
/// that link collectors add.
const DECORATION: &[&str] = &[
    "name",
    "remark",
    "remarks",
    "description",
    "descriptions",
    "nonce",
    "rand",
    "t",
    "seq",
    "telegram",
    "freeinternet",
    "burmalda",
    "hiddify",
    "providerid",
    "sourcename",
    "appclientid",
    "testname",
    "nation",
    "serverport",
    "serverdescription",
    "survivedpasses",
    "subtag",
];

/// Named values with bookkeeping of what was used.
#[derive(Debug, Default)]
pub(super) struct Parameters {
    /// Name as written, folded name, value.
    entries: Vec<(String, String, String)>,
    ignored: Vec<String>,
}

/// Clients disagree on `allowInsecure`, `allow_insecure` and `allow-insecure`: compare names
/// without case and separators.
fn fold(name: &str) -> String {
    name.chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .flat_map(char::to_lowercase)
        .collect()
}

impl Parameters {
    pub fn from_query(query: &str) -> Result<Self, LinkError> {
        let mut parameters = Self::default();
        // Links copied out of HTML.
        let query = query.replace("&amp;", "&");
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let name = percent_decode(&name.replace('+', " "))?;
            let value = percent_decode(&value.replace('+', " "))?;
            parameters.insert(&name, &value)?;
        }
        Ok(parameters)
    }

    /// Adds a parameter; a second one must say the same.
    pub fn insert(&mut self, name: &str, value: &str) -> Result<(), LinkError> {
        let folded = fold(name);
        let value = value.trim();
        match self.entries.iter_mut().find(|entry| entry.1 == folded) {
            None => self
                .entries
                .push((name.to_owned(), folded, value.to_owned())),
            Some(entry) if entry.2.is_empty() => entry.2 = value.to_owned(),
            Some(entry) if value.is_empty() || entry.2 == value => {}
            Some(_) => return Err(LinkError::bad(&super::shown_name(name), value)),
        }
        Ok(())
    }

    /// Takes a parameter; an empty value counts as absent.
    pub fn take(&mut self, name: &str) -> Option<String> {
        let folded = fold(name);
        let at = self.entries.iter().position(|entry| entry.1 == folded)?;
        Some(self.entries.swap_remove(at).2).filter(|value| !value.is_empty())
    }

    /// Takes a parameter whose value does not matter, and says so.
    pub fn ignore(&mut self, name: &str) {
        if self.take(name).is_some() {
            self.ignored.push(name.to_owned());
        }
    }

    pub fn flag(&mut self, name: &str) -> Result<bool, LinkError> {
        self.same_flag(&[name])
    }

    /// Takes a flag that has several names: those that are there must agree.
    pub fn same_flag(&mut self, names: &[&str]) -> Result<bool, LinkError> {
        let mut known = None;
        for name in names {
            let Some(value) = self.take(name) else {
                continue;
            };
            let is_on = match value.to_ascii_lowercase().as_str() {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => return Err(LinkError::bad(name, &value)),
            };
            if known.is_some_and(|known| known != is_on) {
                return Err(LinkError::bad(name, &value));
            }
            known = Some(is_on);
        }
        Ok(known.unwrap_or(false))
    }

    pub fn number<T: std::str::FromStr>(&mut self, name: &str) -> Result<Option<T>, LinkError> {
        self.take(name)
            .map(|value| value.parse().map_err(|_| LinkError::bad(name, &value)))
            .transpose()
    }

    /// Takes a comma-separated list.
    pub fn list(&mut self, name: &str) -> Vec<String> {
        self.take(name)
            .map(|value| {
                value
                    .split(',')
                    .map(|item| item.trim().to_owned())
                    .filter(|item| !item.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Ends the parsing: whatever nobody asked for must be decoration or empty. Returns the
    /// names left out.
    pub fn finish(mut self) -> Result<Vec<String>, LinkError> {
        for (name, folded, value) in std::mem::take(&mut self.entries) {
            // `x_`: what a converter noted for itself.
            let is_advertising =
                name.contains("://") || name.contains('@') || name.starts_with("x_");
            if value.is_empty() || is_advertising || DECORATION.contains(&folded.as_str()) {
                self.ignored.push(super::shown_name(&name));
            } else {
                return Err(LinkError::UnknownParameter(super::shown_name(&name)));
            }
        }
        Ok(self.ignored)
    }
}
