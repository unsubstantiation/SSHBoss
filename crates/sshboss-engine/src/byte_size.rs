//! Shared parser for human-entered byte sizes.
//!
//! Callers own their accepted suffix vocabulary and user-facing error text;
//! this module owns the otherwise-identical `digits + suffix` splitting and
//! checked scaling.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteSizeParseError {
    MissingDigits,
    NumberOutOfRange,
    InvalidSuffix,
    Overflow,
}

#[derive(Debug, Clone, Copy)]
pub struct ByteSizeSyntax<'a> {
    pub suffixes: &'a [(&'a str, u32)],
    pub trim_suffix_whitespace: bool,
}

pub fn parse_byte_size(value: &str, syntax: ByteSizeSyntax<'_>) -> Result<u64, ByteSizeParseError> {
    let trimmed = value.trim();
    let digits = trimmed
        .bytes()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits == 0 {
        return Err(ByteSizeParseError::MissingDigits);
    }
    let base: u64 = trimmed[..digits]
        .parse()
        .map_err(|_| ByteSizeParseError::NumberOutOfRange)?;
    let raw_suffix = &trimmed[digits..];
    let raw_suffix = if syntax.trim_suffix_whitespace {
        raw_suffix.trim()
    } else {
        raw_suffix
    };
    let suffix = raw_suffix.to_ascii_uppercase();
    let shift = syntax
        .suffixes
        .iter()
        .find(|(candidate, _)| *candidate == suffix)
        .map(|(_, shift)| *shift)
        .ok_or(ByteSizeParseError::InvalidSuffix)?;
    base.checked_shl(shift).ok_or(ByteSizeParseError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASIC: &[(&str, u32)] = &[("", 0), ("B", 0), ("KB", 10), ("KIB", 10)];

    #[test]
    fn parses_digits_and_preserves_suffix_policy() {
        let no_space = ByteSizeSyntax {
            suffixes: BASIC,
            trim_suffix_whitespace: false,
        };
        assert_eq!(parse_byte_size(" 2KB", no_space).unwrap(), 2048);
        assert_eq!(parse_byte_size("2KiB", no_space).unwrap(), 2048);
        assert_eq!(
            parse_byte_size("2 KiB", no_space),
            Err(ByteSizeParseError::InvalidSuffix)
        );
        assert_eq!(
            parse_byte_size(
                "2 KiB",
                ByteSizeSyntax {
                    suffixes: BASIC,
                    trim_suffix_whitespace: true,
                },
            )
            .unwrap(),
            2048
        );
        assert_eq!(
            parse_byte_size("x", no_space),
            Err(ByteSizeParseError::MissingDigits)
        );
        assert_eq!(
            parse_byte_size("999999999999999999999999", no_space),
            Err(ByteSizeParseError::NumberOutOfRange)
        );
        assert_eq!(
            parse_byte_size("18446744073709551615K", no_space),
            Err(ByteSizeParseError::InvalidSuffix)
        );
        // `checked_shl` preserves the callers' historical shift semantics;
        // an actual shift-count overflow is still reported distinctly.
        let huge_shift = ByteSizeSyntax {
            suffixes: &[("HUGE", 64)],
            trim_suffix_whitespace: false,
        };
        assert_eq!(
            parse_byte_size("1HUGE", huge_shift),
            Err(ByteSizeParseError::Overflow)
        );
    }
}
