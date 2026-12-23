//! Which browser a REALITY client imitates.
//!
//! Links (`fp`) and JSON (`fingerprint`) name a browser; `zray-browser-tls` has a ClientHello for
//! only some of them. [`BrowserChoice`] keeps both the name asked for and the hello that will be
//! sent, so that a caller can warn when the two are different browsers.

use thiserror::Error;
use zray_browser_tls::Profile;

/// The hello a name leads to.
#[derive(Clone, Copy)]
enum Hello {
    /// The hello belongs to the named browser or to its engine family.
    Kin(Profile),
    /// No hello of the named browser exists; this one is sent instead.
    StandIn(Profile),
}

/// Every accepted name.
const NAMES: [(&str, Hello); 11] = [
    ("360", Hello::Kin(Profile::Chrome)),
    ("android", Hello::Kin(Profile::Chrome)),
    ("chrome", Hello::Kin(Profile::Chrome)),
    ("edge", Hello::Kin(Profile::Edge)),
    ("firefox", Hello::Kin(Profile::Firefox)),
    ("ios", Hello::Kin(Profile::Safari)),
    ("qq", Hello::Kin(Profile::Chrome)),
    ("random", Hello::StandIn(Profile::Chrome)),
    ("randomized", Hello::StandIn(Profile::Chrome)),
    ("randomizednoalpn", Hello::StandIn(Profile::Chrome)),
    ("safari", Hello::Kin(Profile::Safari)),
];

/// The name used when the setting is absent or empty.
const UNSPECIFIED: &str = "chrome";

/// A setting that names no browser zray knows.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("{parameter}: unknown browser {value:?}")]
pub struct UnknownBrowser {
    /// The parameter as the user wrote it: `fp` in a link, `fingerprint` in JSON.
    pub parameter: &'static str,
    /// The rejected value.
    pub value: String,
}

/// A browser name together with the hello that represents it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserChoice {
    /// The accepted name in lower case.
    pub name: &'static str,
    /// The ClientHello to send.
    pub profile: Profile,
    /// `true` when `profile` is a different browser than `name` asks for. Worth a warning: the
    /// connection works but does not look the way the user requested.
    pub stand_in: bool,
}

impl BrowserChoice {
    /// Reads a setting, ignoring ASCII case. `parameter` only labels the error.
    pub fn from_setting(
        parameter: &'static str,
        value: Option<&str>,
    ) -> Result<Self, UnknownBrowser> {
        let wanted = value.filter(|text| !text.is_empty()).unwrap_or(UNSPECIFIED);
        let (name, hello) = NAMES
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
            .ok_or_else(|| UnknownBrowser {
                parameter,
                value: wanted.to_owned(),
            })?;
        let (profile, stand_in) = match hello {
            Hello::Kin(profile) => (profile, false),
            Hello::StandIn(profile) => (profile, true),
        };
        Ok(Self {
            name,
            profile,
            stand_in,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choose(value: &str) -> BrowserChoice {
        BrowserChoice::from_setting("fp", Some(value)).unwrap()
    }

    #[test]
    fn names_lead_to_the_available_hellos() {
        for name in ["chrome", "android", "360", "qq"] {
            let expected = BrowserChoice {
                name,
                profile: Profile::Chrome,
                stand_in: false,
            };
            assert_eq!(choose(name), expected);
        }
        for name in ["safari", "ios"] {
            let expected = BrowserChoice {
                name,
                profile: Profile::Safari,
                stand_in: false,
            };
            assert_eq!(choose(name), expected);
        }
        for (name, profile) in [("edge", Profile::Edge), ("firefox", Profile::Firefox)] {
            let expected = BrowserChoice {
                name,
                profile,
                stand_in: false,
            };
            assert_eq!(choose(name), expected);
        }
        for name in ["random", "randomized", "randomizednoalpn"] {
            let expected = BrowserChoice {
                name,
                profile: Profile::Chrome,
                stand_in: true,
            };
            assert_eq!(choose(name), expected);
        }
    }

    #[test]
    fn case_is_ignored_and_the_name_comes_back_in_lower_case() {
        assert_eq!(choose("SaFaRi"), choose("safari"));
        assert_eq!(choose("RandomizedNoALPN").name, "randomizednoalpn");
    }

    #[test]
    fn absent_and_empty_mean_chrome() {
        assert_eq!(
            BrowserChoice::from_setting("fp", None).unwrap(),
            choose("chrome")
        );
        assert_eq!(choose(""), choose("chrome"));
    }

    #[test]
    fn anything_else_is_named_in_the_error() {
        for value in ["netscape", " chrome", "chrome ", "chrome_131", "хром", "\0"] {
            let error = BrowserChoice::from_setting("fingerprint", Some(value)).unwrap_err();
            assert_eq!(
                error,
                UnknownBrowser {
                    parameter: "fingerprint",
                    value: value.into()
                }
            );
        }
        let error = BrowserChoice::from_setting("fp", Some("netscape")).unwrap_err();
        assert_eq!(error.to_string(), "fp: unknown browser \"netscape\"");
    }
}
