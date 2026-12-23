//! Byte sizes as people type them: `5242880`, `5M`, `5 MiB`.

/// Parses digits with an optional unit; units are powers of 1024 and their
/// case does not matter. `name` is what the errors call the setting.
pub fn parse_byte_size(value: &str, name: &str) -> Result<u64, String> {
    let value = value.trim();
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return Err(format!("Invalid {name} '{value}'."));
    }
    let unit: u64 = match value[digits..].trim_start().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "K" | "KB" | "KIB" => 1 << 10,
        "M" | "MB" | "MIB" => 1 << 20,
        "G" | "GB" | "GIB" => 1 << 30,
        _ => return Err(format!("Invalid unit suffix in {name} '{value}'.")),
    };
    value[..digits]
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(unit))
        .ok_or_else(|| format!("{name} '{value}' is out of range."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_digits_with_an_optional_unit() {
        for (text, bytes) in [
            ("0", 0),
            (" 12 ", 12),
            ("7b", 7),
            ("2K", 2048),
            ("2KB", 2048),
            ("2 KiB", 2048),
            ("5M", 5 << 20),
            ("3gib", 3 << 30),
        ] {
            assert_eq!(parse_byte_size(text, "size"), Ok(bytes), "{text}");
        }
    }

    #[test]
    fn refuses_what_is_not_a_size_or_does_not_fit() {
        for (text, error) in [
            ("", "Invalid size ''."),
            ("x", "Invalid size 'x'."),
            ("-1", "Invalid size '-1'."),
            ("5Q", "Invalid unit suffix in size '5Q'."),
            ("999999999999999999999999", "size '999999999999999999999999' is out of range."),
            ("18446744073709551615K", "size '18446744073709551615K' is out of range."),
        ] {
            assert_eq!(parse_byte_size(text, "size"), Err(error.to_string()));
        }
    }
}
