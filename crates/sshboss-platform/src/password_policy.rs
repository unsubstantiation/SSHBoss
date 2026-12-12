//! Policy for new application-vault and encrypted-export passwords.
//! Existing encrypted material is opened using its original compatibility bounds.

pub const NEW_PASSWORD_ERROR: &str = "Password must be at least 8 characters and at most 1024 UTF-16 units.";

/// Count Unicode scalar values for the minimum, retaining the existing UTF-16
/// upper bound used by the vault formats and browser input controls.
pub fn validate_new_password(password: &str) -> Result<(), &'static str> {
    if password.chars().count() < 8 || password.encode_utf16().count() > 1024 {
        Err(NEW_PASSWORD_ERROR)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts_characters_not_bytes_or_utf16_units() {
        assert!(validate_new_password("1234567").is_err());
        assert!(validate_new_password("12345678").is_ok());
        assert!(validate_new_password("😀😀😀😀").is_err());
        assert!(validate_new_password("😀😀😀😀😀😀😀😀").is_ok());
        assert!(validate_new_password(&"é".repeat(1024)).is_ok());
        assert!(validate_new_password(&"😀".repeat(513)).is_err());
    }
}
