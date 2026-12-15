//! XML text escaping shared by protocol request builders.

/// Escapes XML text content and attribute values for the five predefined entities.
pub(crate) fn escape_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_all_predefined_xml_text_entities_without_changing_other_unicode() {
        assert_eq!(escape_text("<&>\"' café"), "&lt;&amp;&gt;&quot;&apos; café");
    }
}
