//! GitHub App manifest input and local browser callback boundaries.
pub mod admin;
pub mod create;
pub mod loopback;
pub mod manifest;
pub mod output;
pub mod status;

pub use loopback::{Loopback, WaitError};
pub use manifest::{InvalidInput, Manifest, OrgLogin};

pub fn valid_slug(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 100
        && (value.as_bytes()[0].is_ascii_lowercase() || value.as_bytes()[0].is_ascii_digit())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
