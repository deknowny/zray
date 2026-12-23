//! A configuration document from anywhere.
#![no_main]

use libfuzzer_sys::fuzz_target;
use zray::config::{Config, XrayConfig};

fuzz_target!(|data: &str| {
    if let Ok(raw) = XrayConfig::from_json(data) {
        let _ = Config::normalize(raw);
    }
});
