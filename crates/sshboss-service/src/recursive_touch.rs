//! Shared safety bounds for local and remote recursive timestamp operations.

pub(super) const MAX_TOUCH_DEPTH: usize = 64;
pub(super) const MAX_TOUCH_ITEMS: usize = 10_000;
