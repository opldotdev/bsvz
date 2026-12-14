//! Fee model error set.

/// Errors shared by fee models: `NoUnlockingScript` when an input has no
/// unlocking script to size.
pub const Error = error{
    NoUnlockingScript,
};
