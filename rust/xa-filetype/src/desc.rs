//! Human-readable description used by the CLI; not exported through the bridge.

#![forbid(unsafe_code)]

use crate::port;

/// The rule engine's description of the content, with the WPS marker the source relies on.
pub fn describe(content: &[u8]) -> Result<String, String> {
    let mut text = port::magic_message(content)?;
    if port::written_by_wps(content) {
        text.push_str(", Name of Creating Application: WPS");
    }
    Ok(text)
}
